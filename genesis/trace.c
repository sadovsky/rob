/* The CPU hook that retro.py installs in the hooked Genesis Plus GX core.
 *
 * Kept in C because the core calls it for every instruction and every memory
 * access. It keeps:
 *
 *   cdl[]     one flag byte per ROM byte: CODE (an instruction started here),
 *             DATA (the CPU read it), TARGET (reached by an indirect jmp/jsr)
 *   reader[]  for each DATA byte, the PC of the first instruction that read it,
 *             and reader2[] the first other one (a boot checksum reads every
 *             byte first; the second reader is the one that means something)
 *   z80       writes of the 68000 to Z80 RAM ($A00000-$A01FFF): how many, the
 *             range, and the instructions that made them (the sound driver's loader)
 *   edges[]   (from, to) for every indirect jmp/jsr seen
 *   count[]   executions per instruction address, while counting is on
 *   events[]  reads, writes and executions inside the watched ranges, with
 *             the PC and, for executions, D0-D7/A0-A7
 *
 * retro.py compiles this file on first use (cc -O2 -shared -fPIC).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
enum { CODE = 1, DATA = 2, TARGET = 4 };

typedef struct {
    uint32_t frame, pc, addr, value;
    uint8_t type, width, pad[2];
    uint32_t regs[16];
} Event;

static const uint8_t *rom;
static uint32_t romsize;
static uint8_t *cdl;
static uint32_t *reader, *reader2;
static uint32_t ncode, ndata;
static uint32_t pcrel_due, pcrel_seen, pcrel_missed;   /* does the core report PC-relative reads? */
static struct { uint32_t count, lo, hi, npc, pc[32]; } z80w;
static uint32_t *count;
static int counting;
static uint32_t pc, prev_indirect;
static uint32_t frame;

static uint32_t (*edges)[2];
static uint32_t nedges, capedges;

static struct { uint32_t lo, hi; int mask; } watch[32];
static int nwatch;
static Event *events;
static uint32_t nevents, capevents, dropped;
static void (*get_regs)(uint32_t *);

static void add_edge(uint32_t from, uint32_t to)
{
    uint32_t i;
    for (i = 0; i < nedges; i++)
        if (edges[i][0] == from && edges[i][1] == to) return;
    if (nedges == capedges) {
        capedges = capedges ? capedges * 2 : 1024;
        edges = realloc(edges, capedges * sizeof *edges);
    }
    edges[nedges][0] = from;
    edges[nedges][1] = to;
    nedges++;
}

static void log_event(int type, int width, uint32_t addr, uint32_t value)
{
    Event *e;
    if (nevents == capevents) { dropped++; return; }
    e = &events[nevents++];
    e->frame = frame; e->pc = pc; e->addr = addr; e->value = value;
    e->type = type; e->width = width;
    if (type == T_EXEC && get_regs) get_regs(e->regs);
}

static void check_watch(int type, int width, uint32_t addr, uint32_t value)
{
    int i;
    uint32_t last = addr + (width ? width - 1 : 0);
    for (i = 0; i < nwatch; i++)
        if ((watch[i].mask & type) && last >= watch[i].lo && addr <= watch[i].hi) {
            log_event(type, width, addr, value);
            return;
        }
}

void rob_hook(int type, int width, unsigned int addr, unsigned int value)
{
    addr &= 0xffffff;
    if (type == T_EXEC) {
        if (addr < romsize) {
            unsigned op = rom[addr] << 8 | rom[addr + 1], mode, reg;
            unsigned top;
            if (!(cdl[addr] & CODE)) { cdl[addr] |= CODE; ncode++; }
            if (pcrel_due) { pcrel_missed++; pcrel_due = 0; }
            /* move, or, sub, cmp, and, add with a PC-relative source: a read of the ROM must follow */
            top = rom[addr] >> 4;
            if ((rom[addr + 1] & 0x3e) == 0x3a && (top == 1 || top == 2 || top == 3 || top == 8 || top == 9 ||
                                                  top == 0xb || top == 0xc || top == 0xd))
                pcrel_due = 1;
            if (prev_indirect) { cdl[addr] |= TARGET; add_edge(pc, addr); }
            if (counting) count[addr >> 1]++;
            /* jsr/jmp through a register or an index: (An) d16(An) d8(An,Xn) d8(PC,Xn) */
            mode = (op >> 3) & 7; reg = op & 7;
            prev_indirect = (op & 0xff80) == 0x4e80 &&
                (mode == 2 || mode == 5 || mode == 6 || (mode == 7 && reg == 3));
        } else
            prev_indirect = 0;
        pc = addr;
        if (nwatch) check_watch(T_EXEC, 0, addr, 0);
    } else if (type == T_READ) {
        if (addr < romsize) {
            int i;
            if (pcrel_due) { pcrel_seen++; pcrel_due = 0; }
            for (i = 0; i < width && addr + i < romsize; i++)
                if (!(cdl[addr + i] & DATA)) { cdl[addr + i] |= DATA; reader[addr + i] = pc; ndata++; }
                else if (reader[addr + i] != pc && !reader2[addr + i]) reader2[addr + i] = pc;
        }
        if (nwatch) check_watch(T_READ, width, addr, value);
    } else if (type == T_WRITE) {
        if (addr >= 0xa00000 && addr < 0xa02000) {
            uint32_t i;
            if (!z80w.count || addr < z80w.lo) z80w.lo = addr;
            if (!z80w.count || addr + width - 1 > z80w.hi) z80w.hi = addr + width - 1;
            z80w.count += width;
            for (i = 0; i < z80w.npc && z80w.pc[i] != pc; i++) ;
            if (i == z80w.npc && z80w.npc < 32) z80w.pc[z80w.npc++] = pc;
        }
        if (nwatch) check_watch(T_WRITE, width, addr, value);
    }
}

void rob_trace_init(const uint8_t *rom_bytes, uint32_t size, void (*regs)(uint32_t *), uint32_t event_cap)
{
    rom = rom_bytes; romsize = size; get_regs = regs;
    cdl = calloc(size + 4, 1);
    reader = calloc(size + 4, sizeof *reader);
    reader2 = calloc(size + 4, sizeof *reader2);
    count = calloc(size / 2 + 2, sizeof *count);
    capevents = event_cap;
    events = malloc((size_t)event_cap * sizeof *events);
}

uint8_t *rob_trace_cdl(void) { return cdl; }
void rob_trace_clear_data(void)
{
    uint32_t i;
    for (i = 0; i < romsize; i++) cdl[i] &= ~DATA;
}
uint32_t *rob_trace_reader(void) { return reader; }
uint32_t *rob_trace_reader2(void) { return reader2; }
uint32_t rob_trace_covered(void) { return ncode; }
uint32_t rob_trace_data_seen(void) { return ndata; }
uint32_t rob_trace_pcrel(int missed) { return missed ? pcrel_missed : pcrel_seen; }
uint32_t *rob_trace_z80(void) { return (uint32_t *)&z80w; }
uint32_t *rob_trace_count(void) { return count; }
void rob_trace_counting(int on, int clear)
{
    counting = on;
    if (clear) memset(count, 0, (romsize / 2 + 2) * sizeof *count);
}
uint32_t rob_trace_edges(uint32_t **out) { *out = (uint32_t *)edges; return nedges; }
void rob_trace_frame(uint32_t f) { frame = f; }
uint32_t rob_trace_pc(void) { return pc; }

int rob_trace_watch(uint32_t lo, uint32_t hi, int mask)
{
    int i;
    for (i = 0; i < nwatch; i++)       /* asking again for the same watch adds nothing */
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
