/* The tracer that gambatte.py attaches to the Gambatte core (build_core.sh
 * compiles this file into the same shared library).
 *
 * The core is used unpatched: it already calls back for every opcode fetch,
 * memory read and write, and reports ROM accesses by file offset (so the bank
 * is known). Kept in C because those callbacks run millions of times a second.
 * It keeps:
 *
 *   cdl[]     one flag byte per ROM byte (by file offset): CODE (an opcode was
 *             fetched here), OPERAND, DATA (the CPU read it), TARGET (reached
 *             by `jp hl` or by a `ret` that did not return to a call site)
 *   reader[]  for each DATA byte, the file offset of the first instruction that
 *             read it (NOREADER when that instruction ran from RAM)
 *   edges[]   (from, to, kind): INDIRECT jumps, and FAR calls and jumps from
 *             the fixed bank into a switchable one, which is how the
 *             disassembler learns which bank such a call meant
 *   count[]   executions per opcode offset, while counting is on
 *   events[]  reads, writes and executions inside the watched bus ranges, with
 *             the instruction's address and offset, the value, and the registers
 *
 * One traced core per process: the core's callbacks carry no user pointer.
 * The input getter does, so any number of plain cores can run side by side.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct GB GB;
extern void gambatte_setreadcallback(GB *, void (*)(int32_t, int64_t));
extern void gambatte_setwritecallback(GB *, void (*)(int32_t, int64_t));
extern void gambatte_setexeccallback(GB *, void (*)(int32_t, int64_t));
extern void gambatte_setcdcallback(GB *, void (*)(int32_t, int32_t, int32_t));
extern int gambatte_getmemoryarea(GB *, int, unsigned char **, int *);
extern unsigned char gambatte_cpuread(GB *, unsigned short);
extern void gambatte_getregs(GB *, int *);

enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
enum { CODE = 1, DATA = 2, TARGET = 4, OPERAND = 8 };
enum { INDIRECT = 1, FAR = 2 };
#define NOREADER 0xffffffffu
#define NOWHERE (-1)

typedef struct {
    uint32_t frame, pc, pcoff, addr, value;
    uint8_t type, pad[3];
    uint16_t af, bc, de, hl, sp, pad2;
} Event;

typedef struct { uint32_t buttons, polls; } Input;

static GB *gb;
static const uint8_t *rom;
static uint32_t romsize;
static uint8_t *cdl;
static uint32_t *reader;
static uint32_t *count;
static int counting;
static uint32_t frame;

static int32_t prev_off = NOWHERE;      /* instruction before the current one */
static int32_t cur_off = NOWHERE;       /* current instruction: file offset, or NOWHERE in RAM / boot ROM */
static uint32_t cur_pc;                 /* and its bus address */
static int have_cur, in_write;

static uint32_t (*edges)[3];
static uint32_t nedges, capedges;
static uint32_t *edge_hash;             /* open addressing over edge indexes + 1 */
static uint32_t edge_hash_size;

static struct { uint32_t lo, hi; int mask; } watch[32];
static int nwatch;
static Event *events;
static uint32_t nevents, capevents, dropped;

unsigned rob_input(void *p)
{
    Input *in = p;
    in->polls++;
    return in->buttons;
}

static uint32_t edge_slot(uint32_t from, uint32_t to)
{
    uint32_t h = (from * 2654435761u) ^ (to * 40503u);
    return h & (edge_hash_size - 1);
}

static void add_edge(uint32_t from, uint32_t to, uint32_t kind)
{
    uint32_t i, s;
    if (!edge_hash_size || nedges * 2 >= edge_hash_size) {
        edge_hash_size = edge_hash_size ? edge_hash_size * 2 : 4096;
        free(edge_hash);
        edge_hash = calloc(edge_hash_size, sizeof *edge_hash);
        for (i = 0; i < nedges; i++) {
            s = edge_slot(edges[i][0], edges[i][1]);
            while (edge_hash[s]) s = (s + 1) & (edge_hash_size - 1);
            edge_hash[s] = i + 1;
        }
    }
    s = edge_slot(from, to);
    while (edge_hash[s]) {
        i = edge_hash[s] - 1;
        if (edges[i][0] == from && edges[i][1] == to) return;
        s = (s + 1) & (edge_hash_size - 1);
    }
    if (nedges == capedges) {
        capedges = capedges ? capedges * 2 : 1024;
        edges = realloc(edges, capedges * sizeof *edges);
    }
    edges[nedges][0] = from; edges[nedges][1] = to; edges[nedges][2] = kind;
    edge_hash[s] = ++nedges;
}

static void log_event(int type, uint32_t addr)
{
    Event *e;
    int r[10];
    if (nevents == capevents) { dropped++; return; }
    e = &events[nevents++];
    e->frame = frame; e->pc = cur_pc; e->pcoff = (uint32_t)cur_off; e->addr = addr;
    e->type = type;
    e->value = gambatte_cpuread(gb, addr);
    gambatte_getregs(gb, r);
    e->af = r[2] << 8 | r[7]; e->bc = r[3] << 8 | r[4]; e->de = r[5] << 8 | r[6];
    e->hl = r[8] << 8 | r[9]; e->sp = r[1];
}

static void check_watch(int type, uint32_t addr)
{
    int i;
    for (i = 0; i < nwatch; i++)
        if ((watch[i].mask & type) && addr >= watch[i].lo && addr <= watch[i].hi) {
            log_event(type, addr);
            return;
        }
}

static int after_call(uint32_t off)
{
    uint8_t b;
    if (off >= 3) {
        b = rom[off - 3];
        if (b == 0xcd || b == 0xc4 || b == 0xcc || b == 0xd4 || b == 0xdc) return 1;
    }
    if (off >= 1) {
        b = rom[off - 1];
        if ((b & 0xc7) == 0xc7) return 1;       /* rst */
    }
    return 0;
}

/* Where interrupts broke in. Some games leave one with `ei` and a plain `ret`: that is a return, not a jump. */
static uint16_t broke_at[8];
static int nbroke;

static void interrupt_entry(void)
{
    int r[10], sp;
    gambatte_getregs(gb, r);
    sp = r[1] & 0xffff;
    if (nbroke == 8) memmove(broke_at, broke_at + 1, 7 * sizeof broke_at[0]), nbroke--;
    broke_at[nbroke++] = gambatte_cpuread(gb, sp) | gambatte_cpuread(gb, (sp + 1) & 0xffff) << 8;
}

static int back_from_interrupt(void)
{
    int i;
    for (i = nbroke - 1; i >= 0; i--)
        if (broke_at[i] == cur_pc) { nbroke = i; return 1; }
    return 0;
}

/* The instruction at prev_off has run and control is now at cur_off. */
static void transition(void)
{
    uint8_t op;
    uint32_t to = (uint32_t)cur_off, target;
    if (cur_pc >= 0x40 && cur_pc <= 0x60 && !(cur_pc & 7)) { interrupt_entry(); return; }     /* most likely an interrupt */
    if (prev_off < 0 || cur_off < 0) return;
    op = rom[prev_off];
    if (op == 0xd9) back_from_interrupt();                              /* reti */
    if (op == 0xe9) {                                                   /* jp hl */
        cdl[to] |= TARGET;
        add_edge(prev_off, to, INDIRECT);
    } else if (op == 0xc9 || op == 0xc0 || op == 0xc8 || op == 0xd0 || op == 0xd8) {
        if (!back_from_interrupt() && to != (uint32_t)prev_off + 1 && !after_call(to)) {          /* ret used as a jump */
            cdl[to] |= TARGET;
            add_edge(prev_off, to, INDIRECT);
        }
    } else if (prev_off < 0x4000 && (uint32_t)prev_off + 2 < romsize &&
               (op == 0xc3 || op == 0xcd || (op & 0xe7) == 0xc2 || (op & 0xe7) == 0xc4)) {
        target = rom[prev_off + 1] | rom[prev_off + 2] << 8;
        if (target == cur_pc && target >= 0x4000 && target < 0x8000)
            add_edge(prev_off, to, FAR);
    }
}

static void on_exec(int32_t p, int64_t cycle)
{
    (void)cycle;
    in_write = 0;
    if (have_cur) prev_off = cur_off;
    have_cur = 1;
    cur_pc = p & 0xffff;
    cur_off = NOWHERE;                  /* the code/data callback that follows fills it in for ROM */
    if (cur_pc >= 0x8000) {             /* no callback follows for RAM: handle the step here */
        if (nwatch) check_watch(T_EXEC, cur_pc);
    }
}

static void on_read(int32_t p, int64_t cycle)
{
    (void)cycle;
    in_write = 0;
    if (!nwatch) return;
    p &= 0xffff;
    if (p < 0x100) {
        /* the core reports `ldh a, [n]` and `ldh a, [c]` with the low byte only */
        uint8_t op = cur_off >= 0 ? rom[cur_off] : gambatte_cpuread(gb, cur_pc);
        if (op == 0xf0 || op == 0xf2) p |= 0xff00;
    }
    check_watch(T_READ, p);
}

static void on_write(int32_t p, int64_t cycle)
{
    (void)cycle;
    in_write = 1;                       /* the core reports a write to ROM space (a mapper register) as data: skip it */
    if (nwatch) check_watch(T_WRITE, p & 0xffff);
}

static void on_cd(int32_t addr, int32_t type, int32_t flags)
{
    if (in_write) { in_write = 0; return; }
    if (type != 0 || (uint32_t)addr >= romsize) return;
    if (flags == 1) {
        cur_off = addr;
        cdl[addr] |= CODE;
        if (counting) count[addr]++;
        transition();
        if (nwatch) check_watch(T_EXEC, cur_pc);
    } else if (flags == 2) {
        cdl[addr] |= OPERAND;
    } else if (!(cdl[addr] & DATA)) {
        cdl[addr] |= DATA;
        reader[addr] = cur_off < 0 ? NOREADER : (uint32_t)cur_off;
    }
}

void rob_trace_init(GB *g, uint32_t event_cap)
{
    unsigned char *p;
    int n;
    gb = g;
    gambatte_getmemoryarea(g, 1, &p, &n);
    rom = p; romsize = (uint32_t)n;
    cdl = calloc(romsize + 4, 1);
    reader = calloc(romsize + 4, sizeof *reader);
    count = calloc(romsize + 4, sizeof *count);
    capevents = event_cap;
    events = malloc((size_t)event_cap * sizeof *events);
    gambatte_setexeccallback(g, on_exec);
    gambatte_setreadcallback(g, on_read);
    gambatte_setwritecallback(g, on_write);
    gambatte_setcdcallback(g, on_cd);
}

/* Call after loading a state or resetting: the next instruction did not follow the last one traced. */
void rob_trace_break(void) { have_cur = 0; prev_off = cur_off = NOWHERE; in_write = 0; }

uint32_t rob_trace_romsize(void) { return romsize; }
uint8_t *rob_trace_cdl(void) { return cdl; }
void rob_trace_clear_data(void)
{
    uint32_t i;
    for (i = 0; i < romsize; i++) cdl[i] &= ~DATA;
}
uint32_t *rob_trace_reader(void) { return reader; }
uint32_t *rob_trace_count(void) { return count; }
void rob_trace_counting(int on, int clear)
{
    counting = on;
    if (clear) memset(count, 0, (romsize + 4) * sizeof *count);
}
uint32_t rob_trace_edges(uint32_t **out) { *out = (uint32_t *)edges; return nedges; }
void rob_trace_frame(uint32_t f) { frame = f; }
uint32_t rob_trace_pc(void) { return cur_pc; }

int rob_trace_watch(uint32_t lo, uint32_t hi, int mask)
{
    int i;
    for (i = 0; i < nwatch; i++)
        if (watch[i].lo == lo && watch[i].hi == hi && watch[i].mask == mask) return i;
    if (nwatch == 32) return -1;
    watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch].mask = mask;
    return nwatch++;
}
void rob_trace_unwatch(void) { nwatch = 0; }
uint32_t rob_trace_events(Event **out, uint32_t *lost)
{
    *out = events; *lost = dropped;
    return nevents;
}
void rob_trace_clear_events(void) { nevents = 0; dropped = 0; }
