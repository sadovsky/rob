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
 * Code in work RAM is no ROM code. What runs there is counted (ramrun[]), so that the
 * tools can say what they did not log. A game that copies itself to RAM can be given
 * a window (rob_trace_map): what runs and is read there counts at its place in the
 * ROM, as long as the bytes in RAM are still those of the ROM.
 *
 * With a core that has the Z80 hooks (rob_set_z80_hooks) also
 *
 *   images[]  one entry per program that ran in Z80 RAM: what ran, was read and
 *             written there, by whom, the bytes of the program, and which
 *             instructions of the 68000 touch the same RAM (the mailboxes)
 *   cdl[]     ZREAD and ZEXEC for ROM bytes the Z80 took through its window
 *   zread[]   for each of those the Z80 instruction and the image that read it first
 *   chip log  every write to the YM2612 and the PSG with its time in master
 *             clocks since the log was opened, 16 bytes each, into a file
 *
 * retro.py compiles this file on first use (cc -O2 -shared -fPIC).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
enum { CODE = 1, DATA = 2, TARGET = 4, ZREAD = 8, ZEXEC = 16 };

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

static const uint8_t *wram;             /* 64 KB of work RAM, 16-bit words in host order */
static struct { uint32_t lo, hi, at; } windows[8];
static int nwindows;
static uint32_t ramrun[0x8000];         /* executions in RAM that were not logged as ROM code, per word */

static uint32_t full(uint32_t addr) { return addr >= 0xe00000 ? addr | 0xff0000 : addr; }    /* RAM has mirrors */

/* The place in the ROM of a RAM address inside a window, or ~0. */
static uint32_t in_window(uint32_t addr)
{
    int i;
    addr = full(addr);
    for (i = 0; i < nwindows; i++)
        if (addr >= windows[i].lo && addr <= windows[i].hi) return addr - windows[i].lo + windows[i].at;
    return ~0u;
}
static int same_byte(uint32_t at, uint32_t addr) { return at < romsize && wram && rom[at] == wram[(addr & 0xffff) ^ 1]; }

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

static int check_watch(int type, int width, uint32_t addr, uint32_t value)
{
    int i;
    uint32_t last = addr + (width ? width - 1 : 0);
    for (i = 0; i < nwatch; i++)
        if ((watch[i].mask & type) && last >= watch[i].lo && addr <= watch[i].hi) {
            log_event(type, width, addr, value);
            return 1;
        }
    return 0;
}

static void z80_side(int write, int width, uint32_t addr);
static void chip_mail(uint32_t addr, uint32_t value);
static void chip_watched(unsigned int a, unsigned int v);

void rob_hook(int type, int width, unsigned int addr, unsigned int value)
{
    uint32_t at = ~0u, bus;
    addr &= 0xffffff;
    bus = addr;                         /* a watch may name the place in RAM or the one in the ROM */
    if (nwindows && addr >= 0xe00000) at = in_window(addr);
    if (type == T_EXEC) {
        if (at != ~0u && same_byte(at, addr) && same_byte(at + 1, addr + 1)) addr = at;
        if (addr >= 0xe00000 && ramrun[(addr & 0xffff) >> 1] != ~0u) ramrun[(addr & 0xffff) >> 1]++;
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
        if (nwatch && !check_watch(T_EXEC, 0, addr, 0) && bus != addr) check_watch(T_EXEC, 0, bus, 0);
    } else if (type == T_READ) {
        if (addr < romsize) {
            int i;
            if (pcrel_due) { pcrel_seen++; pcrel_due = 0; }
            for (i = 0; i < width && addr + i < romsize; i++)
                if (!(cdl[addr + i] & DATA)) { cdl[addr + i] |= DATA; reader[addr + i] = pc; ndata++; }
                else if (reader[addr + i] != pc && !reader2[addr + i]) reader2[addr + i] = pc;
        } else if (at != ~0u) {
            int i;
            if (pcrel_due) { pcrel_seen++; pcrel_due = 0; }
            for (i = 0; i < width; i++)
                if (!same_byte(at + i, addr + i)) continue;     /* a variable, or changed since it was copied */
                else if (!(cdl[at + i] & DATA)) { cdl[at + i] |= DATA; reader[at + i] = pc; ndata++; }
                else if (reader[at + i] != pc && !reader2[at + i]) reader2[at + i] = pc;
        }
        if (addr >= 0xa00000 && addr < 0xa04000) z80_side(0, width, addr);
        if (nwatch && !check_watch(T_READ, width, addr, value) && at != ~0u) check_watch(T_READ, width, at, value);
    } else if (type == T_WRITE) {
        if (addr >= 0xa00000 && addr < 0xa02000) {
            uint32_t i;
            if (!z80w.count || addr < z80w.lo) z80w.lo = addr;
            if (!z80w.count || addr + width - 1 > z80w.hi) z80w.hi = addr + width - 1;
            z80w.count += width;
            for (i = 0; i < z80w.npc && z80w.pc[i] != pc; i++) ;
            if (i == z80w.npc && z80w.npc < 32) z80w.pc[z80w.npc++] = pc;
        }
        if (addr >= 0xa00000 && addr < 0xa04000) { z80_side(1, width, addr); if (width == 1) chip_mail(addr, value); }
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

void rob_trace_ram(const uint8_t *work) { wram = work; }
/* Work RAM lo..hi holds a copy of the ROM from `at` on. Returns -1 if there is no room, or the ROM is shorter. */
int rob_trace_map(uint32_t lo, uint32_t hi, uint32_t at)
{
    if (nwindows == 8 || lo < 0xff0000 || hi > 0xffffff || hi < lo || at > romsize || hi - lo >= romsize - at) return -1;
    windows[nwindows].lo = lo; windows[nwindows].hi = hi; windows[nwindows].at = at;
    return nwindows++;
}
uint32_t *rob_trace_ramrun(void) { return ramrun; }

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

/* ---- the Z80 ------------------------------------------------------------ */

enum { ZR = 0x2000, WHO = 8, MAXIMG = 64, MAXZEDGE = 8192 };
enum { ZF_EXEC = 1, ZF_READ = 2, ZF_WRITE = 4, ZF_INT = 8, ZF_CHANGED = 16 };

typedef struct { uint32_t r[ZR][WHO], w[ZR][WHO]; } Side;      /* instructions of the 68000 that touch Z80 RAM */

typedef struct {
    uint8_t flags[ZR];
    uint8_t mem[ZR];            /* the RAM when the program first ran; each byte as it was when first run or read */
    uint16_t rd[ZR], wr[ZR];    /* the first Z80 instruction that read / wrote the byte */
    uint32_t count[ZR];
    uint32_t nexec, changed, ints, loads;
    uint32_t first_frame, io;   /* io: 1 YM2612, 2 PSG, 4 bank register, 8 68000 RAM read, 16 68000 RAM written */
    Side side;
} Image;

static const uint8_t *zram;
static const uint32_t *zbank;
static Image *images[MAXIMG];
static int nimages, cur = -1, images_lost;
static Side *pend;
static uint32_t zdirty, zpc, zprev, zint_from;
static int zprev_kind;                  /* 1 jump through a register, 2 return */
static uint32_t *zread;
static uint32_t zedges[MAXZEDGE][3];
static uint32_t nzedges;
static uint8_t *zwork;                  /* 64 KB of 68000 RAM: 1 read, 2 written by the Z80 */

static void note(uint32_t *who, uint32_t v)
{
    int i;
    for (i = 0; i < WHO; i++) {
        if (who[i] == v) return;
        if (!who[i]) { who[i] = v; return; }
    }
}

static void z80_side(int write, int width, uint32_t addr)
{
    int i;
    if (!zram) return;
    for (i = 0; i < width; i++)
        note(write ? pend->w[(addr + i) & 0x1fff] : pend->r[(addr + i) & 0x1fff], pc);
    if (write) zdirty += width;
}

/* After the 68000 wrote a stretch of Z80 RAM: is this a program seen before, or a new one? The bytes
 * that ran decide; variables and song data may differ. */
static void pick_image(void)
{
    int i, k, best = -1;
    uint32_t bestdiff = ~0u;
    for (i = 0; i < nimages; i++) {
        Image *g = images[i];
        uint32_t n = 0, diff = 0;
        if (g->nexec >= 16) {
            for (k = 0; k < ZR; k++)
                if ((g->flags[k] & (ZF_EXEC | ZF_CHANGED)) == ZF_EXEC) { n++; diff += g->mem[k] != zram[k]; }
        } else
            for (k = 0; k < ZR; k++)
                if (g->mem[k]) { n++; diff += g->mem[k] != zram[k]; }
        if (diff * 50 <= n && diff < bestdiff) { best = i; bestdiff = diff; }
    }
    if (best < 0) {
        if (nimages == MAXIMG) { images_lost++; return; }
        best = nimages++;
        images[best] = calloc(1, sizeof(Image));
        memcpy(images[best]->mem, zram, ZR);
        images[best]->first_frame = frame;
    }
    cur = best;
    images[cur]->loads++;
}

static void merge_pending(void)
{
    int k, i;
    Side *s;
    if (cur < 0) return;
    s = &images[cur]->side;
    for (k = 0; k < ZR; k++) {
        for (i = 0; i < WHO && pend->r[k][i]; i++) note(s->r[k], pend->r[k][i]);
        for (i = 0; i < WHO && pend->w[k][i]; i++) note(s->w[k], pend->w[k][i]);
    }
    memset(pend, 0, sizeof *pend);
}

static void zedge(uint32_t from, uint32_t to)
{
    uint32_t i;
    for (i = 0; i < nzedges; i++)
        if (zedges[i][0] == (uint32_t)cur && zedges[i][1] == from && zedges[i][2] == to) return;
    if (nzedges == MAXZEDGE) return;
    zedges[nzedges][0] = cur; zedges[nzedges][1] = from; zedges[nzedges][2] = to;
    nzedges++;
}

void rob_z80_exec_hook(unsigned int a)
{
    Image *g;
    uint32_t k, op;
    zpc = a;
    if (a >= 0x8000) {                                          /* runs straight from the ROM */
        uint32_t r = (*zbank | (a & 0x7fff)) & 0xffffff;
        if (r < romsize) cdl[r] |= ZEXEC;
        zprev_kind = 0;
        return;
    }
    if (zdirty >= 32 || cur < 0) {
        merge_pending();
        pick_image();
        merge_pending();
        zdirty = 0;
        zprev_kind = 0;
    }
    if (cur < 0) return;
    g = images[cur];
    a &= 0x1fff;
    if (!(g->flags[a] & ZF_EXEC)) {
        g->flags[a] |= ZF_EXEC;
        g->nexec++;
        for (k = 0; k < 4; k++)
            if (!(g->flags[(a + k) & 0x1fff] & ZF_EXEC) || !k) g->mem[(a + k) & 0x1fff] = zram[(a + k) & 0x1fff];
    } else if (g->mem[a] != zram[a] && !(g->flags[a] & ZF_CHANGED)) {
        g->flags[a] |= ZF_CHANGED;                              /* other code now runs at this address */
        g->changed++;
    }
    g->count[a]++;
    if (zprev_kind == 1) zedge(zprev, a);
    else if (zprev_kind == 2) {
        /* a return that does not come back behind a call or to the interrupted place is a jump through the stack */
        uint32_t c3 = zram[(a - 3) & 0x1fff], c1 = zram[(a - 1) & 0x1fff];
        int call = c3 == 0xcd || (c3 & 0xc7) == 0xc4 || (c1 & 0xc7) == 0xc7;
        if (!call && a != zint_from && a != ((zint_from + 1) & 0x1fff)) zedge(zprev, a);
    }
    op = zram[a];
    zprev = a;
    zprev_kind = 0;
    if (op == 0xe9) zprev_kind = 1;
    else if ((op == 0xdd || op == 0xfd) && zram[(a + 1) & 0x1fff] == 0xe9) zprev_kind = 1;
    else if (op == 0xc9 || (op == 0xed && (zram[(a + 1) & 0x1fff] & 0xc7) == 0x45)) zprev_kind = 2;
}

void rob_z80_mem_hook(int type, unsigned int a, unsigned int v)
{
    Image *g = cur < 0 ? 0 : images[cur];
    if (type == 4) chip_watched(a, v);
    if (a < 0x4000) {
        if (!g) return;
        a &= 0x1fff;
        if (type == 2) {
            if (!(g->flags[a] & (ZF_READ | ZF_WRITE | ZF_EXEC))) g->mem[a] = zram[a];
            if (!(g->flags[a] & ZF_READ)) { g->flags[a] |= ZF_READ; g->rd[a] = zpc; }
        } else if (!(g->flags[a] & ZF_WRITE)) { g->flags[a] |= ZF_WRITE; g->wr[a] = zpc; }
    } else if (a >= 0x8000) {
        uint32_t r = (*zbank | (a & 0x7fff)) & 0xffffff;
        if (type == 2 && r < romsize) {
            if (!(cdl[r] & ZREAD)) { cdl[r] |= ZREAD; zread[r] = (uint32_t)(cur < 0 ? 0 : cur) << 16 | (zpc & 0xffff); }
        } else if (r >= 0xe00000) {
            zwork[r & 0xffff] |= type == 2 ? 1 : 2;
            if (g) g->io |= type == 2 ? 8 : 16;
        }
    } else if (g)
        g->io |= a < 0x6000 ? 1 : a < 0x6100 ? 4 : (a & 0xff00) == 0x7f00 ? 2 : 0;
}

void rob_z80_int_hook(unsigned int vector, unsigned int from)
{
    if (cur >= 0) {
        images[cur]->ints++;
        images[cur]->flags[vector & 0x1fff] |= ZF_INT;
    }
    zint_from = from & 0x1fff;
    zprev_kind = 0;
}

void rob_z80_init(const uint8_t *z80_ram, const uint32_t *bank)
{
    zram = z80_ram; zbank = bank;
    pend = calloc(1, sizeof *pend);
    zread = calloc(romsize + 4, sizeof *zread);
    zwork = calloc(0x10000, 1);
}
int rob_z80_images(int *lost) { merge_pending(); *lost = images_lost; return nimages; }
/* part 0 flags, 1 mem, 2 rd, 3 wr, 4 count, 5 numbers (nexec changed ints loads first_frame io), 6 side.r, 7 side.w */
void *rob_z80_image(int i, int part)
{
    Image *g = images[i];
    switch (part) {
    case 0: return g->flags;
    case 1: return g->mem;
    case 2: return g->rd;
    case 3: return g->wr;
    case 4: return g->count;
    case 5: return &g->nexec;
    case 6: return g->side.r;
    case 7: return g->side.w;
    }
    return 0;
}
uint32_t rob_z80_edges(uint32_t **out) { *out = (uint32_t *)zedges; return nzedges; }
uint32_t *rob_z80_readers(void) { return zread; }
uint8_t *rob_z80_work(void) { return zwork; }
/* A state was loaded: the RAM may hold another program now. */
void rob_z80_check(void) { zdirty = 1 << 20; zprev_kind = 0; }

/* ---- the chip log ------------------------------------------------------- */

typedef struct { uint64_t clock; uint32_t pc; uint8_t port, value, who, image; } ChipWrite;
static FILE *chipfile;
static uint64_t chip_last;
static uint64_t chip_clock;             /* master clocks up to the start of this frame */
static uint32_t chip_count;
static const int *chip_cycles;          /* the 68000's clock in this frame, if the core gives it */
static int chip_dac = 1, chip_latch, chip_mailbox = -1, chip_watch = -1;

void rob_chip_hook(int who, int port, unsigned int cycles, unsigned int value)
{
    ChipWrite w;
    if (!chipfile) return;
    if (port == 0 || port == 2) chip_latch = value;
    if (!chip_dac && who && ((port == 0 && value == 0x2a) || (port == 1 && chip_latch == 0x2a))) return;
    w.clock = chip_last = chip_clock + cycles;
    w.pc = who ? zpc : pc;
    w.port = port; w.value = value; w.who = who; w.image = cur < 0 ? 255 : cur;
    fwrite(&w, sizeof w, 1, chipfile);
    chip_count++;
}
void rob_chip_frame(unsigned int cycles) { chip_clock += cycles; }
/* The 68000 wrote a byte into Z80 RAM: the command mailbox goes into the log too, with its time. A core
 * without the clock (built before rob_ptr 9): the time of the write before it. */
static void chip_mail(uint32_t addr, uint32_t value)
{
    ChipWrite w;
    if (!chipfile || (int)(addr & 0x1fff) != chip_mailbox) return;
    w.clock = chip_cycles ? chip_clock + *chip_cycles : chip_last; w.pc = pc; w.port = 6; w.value = value; w.who = 0; w.image = cur < 0 ? 255 : cur;
    fwrite(&w, sizeof w, 1, chipfile);
    chip_count++;
}
void rob_chip_cycles(const int *at) { chip_cycles = at; }
void rob_chip_options(int dac, int mailbox) { chip_dac = dac; chip_mailbox = mailbox; }

/* A word in the Z80's RAM whose writes by the Z80 go into the log as well, such as the driver's clock. The time is
 * the 68000's, so right to about a line; the place among the chip writes is exact. */
void rob_chip_watch(int at) { chip_watch = at; }
static void chip_watched(unsigned int a, unsigned int v)
{
    ChipWrite w;
    if (!chipfile || chip_watch < 0 || a >= 0x4000 || ((a - chip_watch) & 0x1fff) > 1) return;
    w.clock = chip_cycles ? chip_clock + *chip_cycles : chip_last; w.pc = zpc; w.port = 7 + ((a - chip_watch) & 1); w.value = v; w.who = 1; w.image = cur < 0 ? 255 : cur;
    fwrite(&w, sizeof w, 1, chipfile);
    chip_count++;
}
int rob_chip_open(const char *path)
{
    if (chipfile) fclose(chipfile);
    chipfile = path ? fopen(path, "wb") : 0;
    chip_clock = chip_last = 0; chip_count = 0;
    return chipfile != 0;
}
uint32_t rob_chip_written(uint64_t *clock) { *clock = chip_clock; if (chipfile) fflush(chipfile); return chip_count; }
