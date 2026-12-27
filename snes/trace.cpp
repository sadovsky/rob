/* The tracer that snes/snes9x.py attaches to Snes9x (build_core.sh compiles this file into
 * the libretro core as rob.cpp; snes9x-hook.patch adds the calls). Off until rob_trace_on,
 * and then it costs the core nothing but time: it only looks. It follows the main CPU; the
 * SA-1's second 65C816 and the Super FX have their own loops and are not traced.
 *
 * ROM positions are file offsets (after any copier header), found through the core's own
 * memory map, so every mirror and mapper lands on the same byte. It keeps:
 *
 *   cdl[]      one flag byte per ROM byte, in the layout of Mesen's code/data log (cdl.py reads
 *              it): CODE (opcode and operand bytes that ran), DATA (read by the CPU or a DMA),
 *              JUMP and SUB (reached by a jump or branch / by a call or an interrupt), X8 and M8
 *              (index / accumulator 8 bits wide when the opcode ran, emulation mode included)
 *   ext[]      more per byte: OPCODE (an instruction starts here), EMU (it ran in emulation
 *              mode), DMA / HDMA (source of a transfer / part of an HDMA table), SPC (sent to the
 *              sound CPU's ports), PTR (read by JMP (a), JMP (a,X), JSR (a,X), JML [a]: a code
 *              pointer), TARGET (reached by such a jump, or by an RTS / RTL that returns to no
 *              call), WORD (a 16-bit read starts here)
 *   var[]      MXVAR, DBVAR, DVAR: the instruction also ran with other widths, another data
 *              bank, another direct page than the first time (db[] and dp[] hold the first)
 *   reader[]   per data byte the bus address of the first instruction that read it or started
 *              the DMA; R_INT for a vector fetch, R_HDMA for HDMA
 *   edges[]    (from, to, kind): computed jumps and calls, returns to no call, interrupts
 *   dmas[]     (source, bytes, B-bus register | step << 8, instruction): distinct transfers from ROM
 *   ram*[]     code that ran from work RAM: the bytes seen at each address and how they ran
 *   events[]   reads, writes and executions inside the watched address ranges, with registers
 */
#include "snes9x.h"
#include "memmap.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define EXP extern "C" __attribute__((visibility("default")))
enum { CODE = 1, DATA = 2, JUMP = 4, SUB = 8, X8 = 16, M8 = 32 };
enum { OPCODE = 1, EMU = 2, DMA = 4, HDMA = 8, SPC = 16, PTR = 32, TARGET = 64, WORD = 128 };
enum { MXVAR = 1, DBVAR = 2, DVAR = 4 };
enum { RAMOP = 1, RAMARG = 2, RAMX8 = 16, RAMM8 = 32, RAMVAR = 128 };
enum { K_JMP = 1, K_CALL = 2, K_RTS = 3, K_RTL = 4, K_INT = 5 };
enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
#define NONE 0xFFFFFFFFu
#define R_INT 0xFFFFFFFEu
#define R_HDMA 0xFFFFFFFDu
#define RAMSIZE 0x20000u
typedef struct { uint32_t frame, pc, addr, value; uint8_t type, size, p, db; uint16_t a, x, y, s, d, e; } Event;

int rob_on;
static const char LEN[257] =
    "222222221M1133342222222213113334" "324222221M1133342222222213113334"
    "122232221M1133342222322213114334" "123222221M1133342222222213113334"
    "223222221M1133342222222213113334" "X2X222221M1133342222222213113334"
    "X22222221M1133342222222213113334" "X22222221M1133342222322213113334";
static uint8_t *cdl, *ext, *var, *db; static uint16_t *dp; static uint32_t *reader, *count, romsize; static int counting;
static uint8_t ramop[RAMSIZE], ramfl[RAMSIZE];
static uint32_t frame, cur = NONE, cur_len, pend, covered, datacov, total, low_bank, elsewhere; static int32_t cur_off = -1; static uint8_t cur_op;
static int have, interrupt;
static uint32_t (*edges)[3], nedges, capedges, *hash, hsize;
static uint32_t (*dmas)[4], ndmas, capdmas;
static struct { uint32_t lo, hi; int mask; } watch[32]; static int nwatch;
static Event *events; static uint32_t nevents, capevents, dropped;
static struct { int32_t off; uint32_t at; uint8_t v; } ring[8]; static unsigned ringpos;

/* bus address -> offset in the ROM image, or -1 */
static inline int32_t rom_off(uint32_t a) {
    uint8_t *p = Memory.Map[(a & 0xffffff) >> MEMMAP_SHIFT];
    if (p < (uint8_t *) CMemory::MAP_LAST) return -1;
    p += a & 0xffff;
    return p >= Memory.ROM && p < Memory.ROM + romsize ? (int32_t) (p - Memory.ROM) : -1;
}
/* bus address -> offset in work RAM, or -1 */
static inline int32_t ram_off(uint32_t a) {
    uint8_t *p = Memory.Map[(a & 0xffffff) >> MEMMAP_SHIFT];
    if (p < (uint8_t *) CMemory::MAP_LAST) return -1;
    p += a & 0xffff;
    return p >= Memory.RAM && p < Memory.RAM + RAMSIZE ? (int32_t) (p - Memory.RAM) : -1;
}
/* fold the mirrors of work RAM onto $7E0000; everything else stays as the game addressed it */
static inline uint32_t norm(uint32_t a) { int32_t r = ram_off(a); return r >= 0 ? 0x7E0000u + r : a & 0xffffff; }
static inline uint32_t next_in_bank(uint32_t a, uint32_t k) { return (a & 0xff0000) | ((a + k) & 0xffff); }

static uint32_t slot(uint32_t f, uint32_t t) { uint32_t h = f * 2654435761u ^ t * 40503u; h ^= h >> 15; return h & (hsize - 1); }
static void add_edge(uint32_t f, uint32_t t, uint32_t kind) {
    if (!hsize || nedges * 2 >= hsize) {
        hsize = hsize ? hsize * 2 : 4096; free(hash); hash = (uint32_t *) calloc(hsize, 4);
        for (uint32_t i = 0; i < nedges; i++) { uint32_t s = slot(edges[i][0], edges[i][1]); while (hash[s]) s = (s + 1) & (hsize - 1); hash[s] = i + 1; }
    }
    uint32_t s = slot(f, t);
    while (hash[s]) { uint32_t *e = edges[hash[s] - 1]; if (e[0] == f && e[1] == t) return; s = (s + 1) & (hsize - 1); }
    if (nedges == capedges) { capedges = capedges ? capedges * 2 : 1024; edges = (uint32_t (*)[3]) realloc(edges, capedges * sizeof *edges); }
    edges[nedges][0] = f; edges[nedges][1] = t; edges[nedges][2] = kind; hash[s] = ++nedges;
}
static void event(int type, uint32_t addr, int size, uint32_t value) {
    for (int i = 0; i < nwatch; i++) if ((watch[i].mask & type) && addr + size > watch[i].lo && addr <= watch[i].hi) {
        if (nevents == capevents) { dropped++; return; }
        Event *e = &events[nevents++]; e->frame = frame; e->pc = cur; e->addr = addr; e->value = value; e->type = type; e->size = size;
        e->p = Registers.PL; e->db = Registers.DB; e->a = Registers.A.W; e->x = Registers.X.W; e->y = Registers.Y.W; e->s = Registers.S.W;
        e->d = Registers.D.W; e->e = CheckEmulation() ? 1 : 0; return;
    }
}
static inline int peek(uint32_t a) { int32_t o = rom_off(a); if (o >= 0) return Memory.ROM[o]; o = ram_off(a); return o >= 0 ? Memory.RAM[o] : -1; }

void rob_interrupt(void) { interrupt = 1; cur = R_INT; cur_off = -1; cur_len = 0; cur_op = 0; pend = 0; have = 0; }

void rob_exec(uint8 op) {
    uint32_t pc = Registers.PBPC & 0xffffff; int e = CheckEmulation() != 0;
    int m8 = e || CheckMemory(), x8 = e || CheckIndex();
    uint32_t len = LEN[op] == 'M' ? 3 - m8 : LEN[op] == 'X' ? 3 - x8 : (uint32_t) (LEN[op] - '0');
    int32_t off = rom_off(pc); uint8_t reach = 0, target = 0;
    if (interrupt) { add_edge(NONE, norm(pc), K_INT); reach = SUB; interrupt = 0; }
    else if (have) {
        if (pend == K_JMP || pend == K_CALL) { add_edge(cur, norm(pc), pend); target = TARGET; reach = pend == K_CALL ? SUB : JUMP; }
        else if (pend == K_RTS) { int b = peek(next_in_bank(pc, 0xfffd)); if (b != 0x20 && b != 0xFC) { add_edge(cur, norm(pc), pend); target = TARGET; reach = JUMP; } }
        else if (pend == K_RTL) { if (peek(next_in_bank(pc, 0xfffc)) != 0x22) { add_edge(cur, norm(pc), pend); target = TARGET; reach = JUMP; } }
        else if (cur_op == 0x20 || cur_op == 0x22) reach = SUB;
        else if (pc != next_in_bank(cur, cur_len) && cur_op != 0x40) reach = JUMP;
    }
    total++; if (!(pc & 0x800000)) low_bank++;
    if (off >= 0) {
        if (!(ext[off] & OPCODE)) {
            covered++;
            cdl[off] |= CODE | (m8 ? M8 : 0) | (x8 ? X8 : 0); ext[off] |= OPCODE | (e ? EMU : 0);
            db[off] = Registers.DB; dp[off] = Registers.D.W;
            for (uint32_t k = 1; k < len; k++) { int32_t o = rom_off(next_in_bank(pc, k)); if (o >= 0) cdl[o] |= CODE; }
        } else {
            if (((cdl[off] & M8) != 0) != m8 || ((cdl[off] & X8) != 0) != x8) var[off] |= MXVAR;
            if (db[off] != Registers.DB) var[off] |= DBVAR;
            if (dp[off] != Registers.D.W) var[off] |= DVAR;
        }
        cdl[off] |= reach; ext[off] |= target;
        if (counting) count[off]++;
    } else {
        int32_t r = ram_off(pc);
        if (r >= 0) {
            uint8_t f = RAMOP | (m8 ? RAMM8 : 0) | (x8 ? RAMX8 : 0);
            for (uint32_t k = 0; k < len; k++) {
                int32_t o = ram_off(next_in_bank(pc, k)); if (o < 0) break;
                if (ramfl[o] && ramop[o] != Memory.RAM[o]) ramfl[o] |= RAMVAR;
                if (!ramfl[o]) ramop[o] = Memory.RAM[o];
                ramfl[o] |= k ? RAMARG : f;
            }
        } else elsewhere++;
    }
    cur = norm(pc); cur_off = off; cur_len = len; cur_op = op; have = 1;
    pend = op == 0x6C || op == 0x7C || op == 0xDC ? K_JMP : op == 0xFC ? K_CALL : op == 0x60 ? K_RTS : op == 0x6B ? K_RTL : 0;
    if (nwatch) event(T_EXEC, cur, 1, op);
}

void rob_read(uint32 addr, int size) {
    int32_t off = rom_off(addr);
    if (off >= 0) {
        if (CPU.InDMAorHDMA) {
            uint8_t f = CPU.InDMA ? DMA : HDMA;
            if (!(cdl[off] & DATA)) { reader[off] = CPU.InDMA ? cur : R_HDMA; datacov++; }
            cdl[off] |= DATA; ext[off] |= f;
        } else if (!(cur_off >= 0 && off >= cur_off && off < cur_off + (int32_t) cur_len)) {     /* not its own operand */
            uint8_t f = cur_op == 0x7C || cur_op == 0xFC || cur_op == 0x6C || cur_op == 0xDC ? PTR : 0;
            for (int k = 0; k < size; k++) {
                int32_t o = k ? rom_off(addr + k) : off; if (o < 0) break;
                if (!(cdl[o] & DATA)) { reader[o] = cur; datacov++; }
                cdl[o] |= DATA; ext[o] |= f;
                ring[ringpos & 7].off = o; ring[ringpos & 7].at = total; ring[ringpos & 7].v = Memory.ROM[o]; ringpos++;
            }
            if (size == 2) ext[off] |= WORD;
        }
    }
    if (nwatch) event(T_READ, norm(addr), size, 0);
}

void rob_write(uint32 addr, int size, uint32 value) {
    if ((addr & 0xffc0) == 0x2140 && !(addr & 0x400000)) {       /* the sound CPU's ports: was this byte read from the ROM a moment ago (the wait for the echo lies between)? */
        for (int k = 0; k < size; k++) {
            uint8_t b = value >> (8 * k);
            for (int i = 0; i < 8; i++) if (ring[i].off >= 0 && total - ring[i].at <= 2048 && ring[i].v == b) ext[ring[i].off] |= SPC;
        }
    }
    if (nwatch) event(T_WRITE, norm(addr), size, value);
}

void rob_dma(int bank, int address, int n, int inc, int target, int reverse) {
    if (reverse) return;
    uint32_t src = (uint32_t) bank << 16 | (address & 0xffff); int any = 0;
    for (int i = 0; i < (inc ? n : 1); i++) {
        int32_t o = rom_off((uint32_t) bank << 16 | ((address + i * inc) & 0xffff)); if (o < 0) continue;
        if (!(cdl[o] & DATA)) { reader[o] = cur; datacov++; }
        cdl[o] |= DATA; ext[o] |= DMA; any = 1;
    }
    if (!any) return;
    for (uint32_t i = ndmas; i-- > 0 && ndmas - i < 64;) if (dmas[i][0] == src && dmas[i][1] == (uint32_t) n) return;
    if (ndmas == capdmas) { if (capdmas >= 1u << 18) return; capdmas = capdmas ? capdmas * 2 : 1024; dmas = (uint32_t (*)[4]) realloc(dmas, capdmas * sizeof *dmas); }
    dmas[ndmas][0] = src; dmas[ndmas][1] = n; dmas[ndmas][2] = (target & 0xff) | (inc & 0xff) << 8; dmas[ndmas][3] = cur; ndmas++;
}

EXP uint32_t rob_trace_init(uint32_t cap) {
    romsize = Memory.CalculatedSize; size_t n = romsize + 8;
    cdl = (uint8_t *) calloc(n, 1); ext = (uint8_t *) calloc(n, 1); var = (uint8_t *) calloc(n, 1); db = (uint8_t *) calloc(n, 1);
    dp = (uint16_t *) calloc(n, 2); reader = (uint32_t *) malloc(n * 4); memset(reader, 255, n * 4); count = (uint32_t *) calloc(n, 4);
    events = (Event *) malloc(cap * sizeof *events); capevents = cap; rob_on = 0;
    for (int i = 0; i < 8; i++) ring[i].off = -1;
    return romsize;
}
EXP void rob_trace_on(int v) { rob_on = v && cdl; have = 0; pend = 0; }      /* on only while a frame runs */
EXP void rob_trace_break(void) { have = 0; pend = 0; interrupt = 0; cur = NONE; cur_off = -1; cur_len = 0; cur_op = 0; for (int i = 0; i < 8; i++) ring[i].off = -1; }
EXP void rob_trace_frame(uint32_t f) { frame = f; }
EXP void rob_trace_counting(int on, int clear) { counting = on; if (clear) memset(count, 0, (romsize + 8) * 4ul); }
EXP uint8_t *rob_trace_rom(void) { return Memory.ROM; }
EXP uint8_t *rob_trace_cdl(void) { return cdl; }
EXP uint8_t *rob_trace_ext(void) { return ext; }
EXP uint8_t *rob_trace_var(void) { return var; }
EXP uint8_t *rob_trace_db(void) { return db; }
EXP uint16_t *rob_trace_dp(void) { return dp; }
EXP uint32_t *rob_trace_reader(void) { return reader; }
EXP uint32_t *rob_trace_count(void) { return count; }
EXP uint32_t rob_trace_edges(uint32_t **p) { *p = (uint32_t *) edges; return nedges; }
EXP uint32_t rob_trace_dmas(uint32_t **p) { *p = (uint32_t *) dmas; return ndmas; }
EXP void rob_trace_ram(uint8_t **op, uint8_t **fl) { *op = ramop; *fl = ramfl; }
EXP uint32_t rob_trace_covered(void) { return covered; }
EXP uint32_t rob_trace_covered_data(void) { return datacov; }      /* ROM bytes read as data so far */
EXP void rob_trace_totals(uint32_t *out) { out[0] = total; out[1] = low_bank; out[2] = elsewhere; }
EXP int32_t rob_trace_offset(uint32_t addr) { return rom_off(addr); }
EXP void rob_trace_regs(uint32_t *out) {
    out[0] = Registers.PBPC & 0xffffff; out[1] = Registers.A.W; out[2] = Registers.X.W; out[3] = Registers.Y.W; out[4] = Registers.S.W;
    out[5] = Registers.D.W; out[6] = Registers.DB; out[7] = Registers.PL; out[8] = CheckEmulation() ? 1 : 0;
}
EXP int rob_trace_watch(uint32_t lo, uint32_t hi, int mask) { if (nwatch == 32) return 0; watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch++].mask = mask; return 1; }
EXP void rob_trace_unwatch(void) { nwatch = 0; }
EXP uint32_t rob_trace_events(Event **p, uint32_t *d) { *p = events; *d = dropped; return nevents; }
EXP void rob_trace_clear_events(void) { nevents = dropped = 0; }
