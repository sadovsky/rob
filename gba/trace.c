/* The tracer that mgba.py attaches to mGBA (build_core.sh compiles this file into the
 * same shared library; mgba-hook.patch adds the calls). Off until rob_trace_init, and then
 * it costs the core nothing but time: it only looks. All addresses are bus addresses, with
 * the ROM's three mirrors folded onto $08000000. It keeps:
 *
 *   cdl[]      one flag byte per ROM byte: ARM or THUMB (an instruction starts here and ran),
 *              R8 R16 R32 (a CPU load of that width starts here), DMA (copied by DMA),
 *              BIOS (read by a BIOS call), TARGET (reached by a computed jump)
 *   reader[]   per ROM byte where a read starts: the first instruction that read it. For a DMA the
 *              one that started it (roughly: the last to run before it), for a BIOS call the SWI
 *   edges[]    (from, to, lr): computed jumps and calls. Returns are left out: bx lr, mov pc,lr,
 *              pop {pc}, and pop {rN} / bx rN, the way older compilers return
 *   ramop[]    code that ran from RAM: the first opcode seen at each halfword of work RAM, so that it can be
 *              found again in the ROM; RAMVAR where another opcode turned up later (overlays)
 *   events[]   reads, writes and executions inside the watched address ranges, with registers
 */
#include <mgba/internal/arm/arm.h>
#include <mgba/internal/gba/gba.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define EXP __attribute__((visibility("default")))
enum { ARM = 1, THUMB = 2, R8 = 4, R16 = 8, R32 = 16, DMA = 32, BIOS = 64, TARGET = 128 };
enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
enum { RAMARM = 1, RAMTHUMB = 2, RAMVAR = 4 };
#define IW 0x8000u
#define EW 0x40000u
typedef struct { uint32_t frame, pc, addr, value; uint8_t type, size, thumb, pad; uint32_t r[16]; } Event;

int rob_on;
static uint8_t *cdl; static uint32_t *reader, *count, romsize; static int counting;
static uint32_t ramop[(IW + EW) / 2]; static uint8_t ramfl[(IW + EW) / 2];
static uint32_t frame, cur, prev, prevop, pop_regs; static int curthumb, have, indirect;
static uint32_t (*edges)[3], nedges, capedges, *hash, hsize;
static struct { uint32_t lo, hi; int mask; } watch[32]; static int nwatch;
static Event *events; static uint32_t nevents, capevents, dropped;

static inline uint32_t norm(uint32_t a) { unsigned r = a >> 24; return r >= 8 && r < 14 ? 0x08000000 | (a & 0x01FFFFFF) : r == 3 ? 0x03000000 | (a & (IW - 1)) : r == 2 ? 0x02000000 | (a & (EW - 1)) : a; }
static inline int in_rom(uint32_t a) { return a >> 25 == 4 && (a & 0x01FFFFFF) < romsize; }
static uint32_t slot(uint32_t f, uint32_t t) { uint32_t h = f * 2654435761u ^ t * 40503u; h ^= h >> 15; return h & (hsize - 1); }
static void add_edge(uint32_t f, uint32_t t, uint32_t lr) {
    if (!hsize || nedges * 2 >= hsize) {
        hsize = hsize ? hsize * 2 : 4096; free(hash); hash = calloc(hsize, 4);
        for (uint32_t i = 0; i < nedges; i++) { uint32_t s = slot(edges[i][0] ^ edges[i][2] * 7, edges[i][1]); while (hash[s]) s = (s + 1) & (hsize - 1); hash[s] = i + 1; }
    }
    uint32_t s = slot(f ^ lr * 7, t);
    while (hash[s]) { uint32_t *e = edges[hash[s] - 1]; if (e[0] == f && e[1] == t && e[2] == lr) return; s = (s + 1) & (hsize - 1); }
    if (nedges == capedges) { capedges = capedges ? capedges * 2 : 1024; edges = realloc(edges, capedges * sizeof *edges); }
    edges[nedges][0] = f; edges[nedges][1] = t; edges[nedges][2] = lr; hash[s] = ++nedges;
}
static void event(struct ARMCore *cpu, int type, uint32_t addr, int size, uint32_t value) {
    for (int i = 0; i < nwatch; i++) if ((watch[i].mask & type) && addr + size > watch[i].lo && addr <= watch[i].hi) {
        if (nevents == capevents) { dropped++; return; }
        Event *e = &events[nevents++]; e->frame = frame; e->pc = cur; e->addr = addr; e->value = value; e->type = type; e->size = size; e->thumb = curthumb;
        memcpy(e->r, cpu->gprs, 64); e->r[15] = cur; return;
    }
}
/* Is this a computed jump, and not a return? *lr says whether lr holds the caller (a call through a register). */
static int computed(uint32_t op, int thumb) {
    if (thumb) {
        if ((op & 0xFF87) == 0x4700) { int r = op >> 3 & 15; return r != 14 && !(pop_regs >> r & 1); }
        return ((op & 0xFF87) == 0x4687 && (op >> 3 & 15) != 14) || (op & 0xFF87) == 0x4487;
    }
    if ((op & 0x0FFFFFF0) == 0x012FFF10) { int r = op & 15; return r != 14 && !(pop_regs >> r & 1); }
    if ((op & 0x0C50F000) == 0x0410F000) return (op & 0x0FFF0000) != 0x049D0000 && (op & 0x0FFF0000) != 0x04BD0000;   /* ldr pc, not from the stack */
    if ((op & 0x0C00F000) == 0x0000F000 && (op & 0x01900000) != 0x01000000 && (op & 0x02000090) != 0x90) return (op & 0x0FFFFFFF) != 0x01A0F00E && !((op & 0x02000000) && (op >> 16 & 15) == 14);
    return 0;
}
void rob_exec(struct ARMCore *cpu, uint32_t addr, uint32_t op, int thumb) {
    addr = norm(addr);
    if (addr < 0x4000) {                /* the BIOS: cur stays at the caller, so that reads are charged to it */
        indirect = 0; return;
    }
    if (have && indirect && addr != prev + (curthumb ? 2 : 4)) {
        add_edge(prev, addr | (uint32_t) thumb, cpu->gprs[ARM_LR]); if (in_rom(addr)) cdl[addr & 0x01FFFFFF] |= TARGET;
    }
    if (in_rom(addr)) { uint32_t o = addr & 0x01FFFFFF; cdl[o] |= thumb ? THUMB : ARM; if (counting) count[o >> 1]++; }
    else {
        unsigned r = addr >> 24; int i = r == 3 ? (addr & (IW - 1)) >> 1 : r == 2 ? (IW + (addr & (EW - 1))) >> 1 : -1;
        if (i >= 0) { if (!ramfl[i]) { ramop[i] = op; ramfl[i] = thumb ? RAMTHUMB : RAMARM; } else if (ramop[i] != op) ramfl[i] |= RAMVAR; }
    }
    cur = prev = addr; curthumb = thumb; have = 1; prevop = op; indirect = computed(op, thumb);
    pop_regs = thumb ? (op & 0xFE00) == 0xBC00 ? op & 0xFF : 0 : (op & 0x0FFF0000) == 0x08BD0000 ? op & 0x7FFF : (op & 0x0FFF0FFF) == 0x049D0004 ? 1u << (op >> 12 & 15) : 0;
    if (nwatch) event(cpu, T_EXEC, addr, 1, op);
}
void rob_read(struct ARMCore *cpu, uint32_t addr, int size, int n) {
    struct GBA *gba = (struct GBA *) cpu->master; addr = norm(addr & ~(uint32_t) (size - 1));
    if (addr >> 25 == 4) {
        int f = gba->performingDMA ? DMA : cpu->gprs[ARM_PC] < 0x4000 ? BIOS : 0; f |= size == 1 ? R8 : size == 2 ? R16 : R32;
        for (int k = 0; k < n; k++) { uint32_t o = (addr & 0x01FFFFFF) + k * size; if (o >= romsize) break; if (!(cdl[o] & 0x7C)) reader[o] = cur; cdl[o] |= f; }
    }
    if (nwatch) for (int k = 0; k < n; k++) event(cpu, T_READ, addr + k * size, size, 0);
}
void rob_write(struct ARMCore *cpu, uint32_t addr, int size, uint32_t value) { if (nwatch) event(cpu, T_WRITE, norm(addr & ~(uint32_t) (size - 1)), size, value); }

EXP void rob_trace_init(uint32_t size, uint32_t cap) { romsize = size; cdl = calloc(size + 4, 1); reader = malloc((size + 4) * 4ul); memset(reader, 255, (size + 4) * 4ul); count = calloc(size / 2 + 2, 4); events = malloc(cap * sizeof *events); capevents = cap; rob_on = 0; }
EXP void rob_trace_on(int v) { rob_on = v && cdl; have = 0; }          /* on only while a frame runs: peeks from outside are no reads of the game */
EXP void rob_trace_break(void) { have = 0; }
EXP void rob_trace_frame(uint32_t f) { frame = f; }
EXP void rob_trace_counting(int on, int clear) { counting = on; if (clear) memset(count, 0, (romsize / 2 + 2) * 4ul); }
EXP uint8_t *rob_trace_cdl(void) { return cdl; }
EXP uint32_t *rob_trace_reader(void) { return reader; }
EXP uint32_t *rob_trace_count(void) { return count; }
EXP uint32_t rob_trace_edges(uint32_t **p) { *p = (uint32_t *) edges; return nedges; }
EXP void rob_trace_ram(uint32_t **op, uint8_t **fl) { *op = ramop; *fl = ramfl; }
EXP uint32_t rob_trace_covered(void) { uint32_t n = 0; for (uint32_t i = 0; i < romsize; i += 2) n += (cdl[i] & (ARM | THUMB)) != 0; return n; }
EXP int rob_trace_watch(uint32_t lo, uint32_t hi, int mask) { if (nwatch == 32) return 0; watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch++].mask = mask; return 1; }
EXP void rob_trace_unwatch(void) { nwatch = 0; }
EXP uint32_t rob_trace_events(Event **p, uint32_t *d) { *p = events; *d = dropped; return nevents; }
EXP void rob_trace_clear_events(void) { nevents = dropped = 0; }
