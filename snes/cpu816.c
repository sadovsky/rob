/* A 65C816 interpreter that runs a LoROM game's own code on a copy of its memory.
 *
 * Not an emulator of the console: there is no video, no sound chip and no timing.
 * The processor is exact, work RAM and the ROM are mapped, and the few hardware
 * registers that game logic depends on are answered (multiply and divide, the
 * mode 7 multiplier, the work RAM port, controller 1, an echoing sound port).
 * Interrupts: either the caller decides (run() returns when the code sits in a loop
 * that changes nothing, and nmi() delivers one), or set_timed() makes run() deliver
 * NMI itself once a frame by a rough clock (bus accesses and DMA bytes are counted),
 * jumping the clock forward whenever the code waits. The clock matters where work
 * outlasts a frame: the game then gets an interrupt in the middle of it.
 * Driven from Python by cpu816.py.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

enum { FC = 1, FZ = 2, FI = 4, FD = 8, FX = 16, FM = 32, FV = 64, FN = 128 };
enum { STOP_LIMIT = 0, STOP_PC = 1, STOP_SPIN = 2, STOP_WAI = 3, STOP_STP = 4, STOP_BAD = 5 };

#define LINE 1364
#define FRAME (LINE * 262)
#define VBLANK (LINE * 37)        /* NMI at line 225; the frame ends at 262 */

typedef struct {
    u16 a, x, y, s, d, pc;
    u8 pbr, dbr, p, e;
    u8 mul_a, m7_latch, apu_started, vblank, apu_last;
    u16 dividend, quotient, product, m7a, joy1;
    u8 m7b;
    u32 wram_addr;
    u32 writes;                /* count of memory writes, for the spin test */
    u32 spin_pc, spin_writes;  /* last backward branch target and state there */
    u16 spin_a, spin_x, spin_y;
    u8 spin_p, spin_count;
    u8 timed;                  /* deliver NMI by the clock (see run) */
    uint64_t clock, next_nmi;  /* master clock cycles; 1364 a line, 262 lines a frame */
    uint64_t next_irq;         /* when the H/V timer next matches, if it is on */
    u32 apu_wait;              /* cycles the sound chip takes to echo an uploaded byte */
    u8 irq_pending;
    u8 io[0x4000];             /* $2000-$5FFF as last written */
    u8 sram[0x8000];
    u8 ram[0x20000];
} Machine;

static const u8 *rom;
static u32 rom_mask;

void set_rom(const u8 *data, u32 size) {
    rom = data;
    rom_mask = 1;
    while (rom_mask < size) rom_mask <<= 1;
    rom_mask -= 1;
}

static u8 io_read(Machine *m, u16 a) {
    switch (a) {
    case 0x2134: return (u8)((int32_t)(int16_t)m->m7a * (int8_t)m->m7b);
    case 0x2135: return (u8)(((int32_t)(int16_t)m->m7a * (int8_t)m->m7b) >> 8);
    case 0x2136: return (u8)(((int32_t)(int16_t)m->m7a * (int8_t)m->m7b) >> 16);
    case 0x2140: case 0x2141: case 0x2142: case 0x2143:
        /* 0: waiting for an upload, says AA BB. 1: upload, echoes. 2: the upload's last
         * echo is due. 3: the sound program runs; it acknowledges by echoing too. */
        if (!m->apu_started) return a == 0x2140 ? 0xAA : a == 0x2141 ? 0xBB : 0;
        if (m->apu_started == 2 && a == 0x2140) m->apu_started = 3;
        if (m->apu_started == 1 && a == 0x2140) m->clock += m->apu_wait;   /* the echo takes a while */
        return m->io[a - 0x2000];
    case 0x2180: { u8 v = m->ram[m->wram_addr & 0x1FFFF]; m->wram_addr++; return v; }
    case 0x4210: return 0x82;
    case 0x4211: { u8 v = m->irq_pending ? 0x80 : 0; m->irq_pending = 0; return v; }
    case 0x4212:
        if (m->timed) {
            uint64_t since = m->clock - (m->next_nmi - FRAME);      /* since vertical blank began */
            return (since < VBLANK ? 0x80 : 0) | (since < 3 * LINE && (m->io[0x2200] & 1) ? 1 : 0);
        }
        m->vblank ^= 0x80;
        return m->vblank;                                           /* never "auto-read busy" */
    case 0x4214: return (u8)m->quotient;
    case 0x4215: return (u8)(m->quotient >> 8);
    case 0x4216: return (u8)m->product;
    case 0x4217: return (u8)(m->product >> 8);
    case 0x4218: return (u8)m->joy1;
    case 0x4219: return (u8)(m->joy1 >> 8);
    }
    return 0;
}

static u8 rd(Machine *m, u32 a);

static void dma(Machine *m, u8 mask) {
    for (int c = 0; c < 8; c++) {
        if (!(mask & (1 << c))) continue;
        u8 *r = &m->io[0x4300 - 0x2000 + c * 16];
        u8 ctrl = r[0], dest = r[1];
        u32 src = r[2] | r[3] << 8 | r[4] << 16;
        u32 n = r[5] | r[6] << 8;
        if (n == 0) n = 0x10000;
        m->clock += 8 * (uint64_t)n;                       /* a DMA byte takes 8 cycles */
        if (!(ctrl & 0x80) && dest == 0x80) {              /* into work RAM through $2180 */
            int step = (ctrl & 8) ? 0 : (ctrl & 16) ? -1 : 1;
            while (n--) {
                m->ram[m->wram_addr & 0x1FFFF] = rd(m, src);
                m->wram_addr++;
                src = (src & 0xFF0000) | ((src + step) & 0xFFFF);
            }
            m->writes++;
        }
        r[5] = r[6] = 0;
    }
}

/* The H/V timer ($4200 bits 4-5, $4207-$420A): when it next matches, from now. */
static void schedule_irq(Machine *m) {
    u8 mode = m->io[0x2200] & 0x30;
    if (!mode || !m->timed) { m->next_irq = ~(uint64_t)0; return; }
    u32 h = (m->io[0x2207] | (m->io[0x2208] & 1) << 8) * 4;
    u32 v = m->io[0x2209] | (m->io[0x220A] & 1) << 8;
    uint64_t line0 = m->next_nmi - (uint64_t)LINE * 225;       /* start of this frame's line 0 */
    while (line0 > m->clock) line0 -= FRAME;
    if (mode == 0x10) {                                        /* every line, at H */
        uint64_t t = line0 + h;
        while (t <= m->clock) t += LINE;
        m->next_irq = t;
    } else {                                                   /* at line V (and H if both) */
        uint64_t t = line0 + (uint64_t)v * LINE + (mode == 0x30 ? h : 0);
        while (t <= m->clock) t += FRAME;
        m->next_irq = t;
    }
}

static void io_write(Machine *m, u16 a, u8 v) {
    m->io[a - 0x2000] = v;
    if (a == 0x4200 || (a >= 0x4207 && a <= 0x420A)) schedule_irq(m);
    switch (a) {
    case 0x211B: m->m7a = (u16)(v << 8 | m->m7_latch); m->m7_latch = v; break;
    case 0x211C: m->m7b = v; m->m7_latch = v; break;
    /* An upload starts with CC in port 0 and is echoed byte by byte. Its last block
     * header has 0 in port 1 (written just before the kick in port 0); after that the
     * sound program is ready for the next upload and says AA BB again. */
    case 0x2140:
        if (!m->apu_started) { if (v == 0xCC) m->apu_started = 1; }
        else if (m->apu_started == 1) { if (m->apu_last == 0x41 && m->io[0x141] == 0) m->apu_started = 2; }
        else if (v == 0xFF) m->apu_started = 0;               /* the game asks for a new upload */
        m->apu_last = 0x40;
        break;
    case 0x2141: m->apu_last = (m->apu_last == 0x43) ? 0x41 : 0x40; break;   /* 41: a block header */
    case 0x2143: m->apu_last = 0x43; break;
    case 0x2180: m->ram[m->wram_addr & 0x1FFFF] = v; m->wram_addr++; break;
    case 0x2181: m->wram_addr = (m->wram_addr & 0x1FF00) | v; break;
    case 0x2182: m->wram_addr = (m->wram_addr & 0x100FF) | v << 8; break;
    case 0x2183: m->wram_addr = (m->wram_addr & 0x0FFFF) | (v & 1) << 16; break;
    case 0x4202: m->mul_a = v; break;
    case 0x4203: m->product = (u16)(m->mul_a * v); break;
    case 0x4204: m->dividend = (m->dividend & 0xFF00) | v; break;
    case 0x4205: m->dividend = (m->dividend & 0x00FF) | v << 8; break;
    case 0x4206:
        if (v) { m->quotient = m->dividend / v; m->product = m->dividend % v; }
        else { m->quotient = 0xFFFF; m->product = m->dividend; }
        break;
    case 0x420B: dma(m, v); break;
    }
}

/* Master clock cycles one bus access takes: 8 for work RAM and slow ROM, 6 for most
 * registers and for ROM in banks $80 up once FastROM is switched on, 12 for $4000-$41FF. */
static inline void tick(Machine *m, u8 bank, u16 lo) {
    if (bank == 0x7E || bank == 0x7F) { m->clock += 8; return; }
    if (lo >= 0x8000) { m->clock += (bank >= 0x80 && (m->io[0x220D] & 1)) ? 6 : 8; return; }
    if ((bank & 0x7F) < 0x40) {
        if (lo < 0x2000) m->clock += 8;
        else if (lo >= 0x4000 && lo < 0x4200) m->clock += 12;
        else m->clock += 6;
        return;
    }
    m->clock += 8;
}

static u8 rd(Machine *m, u32 a) {
    u8 bank = a >> 16;
    u16 lo = (u16)a;
    tick(m, bank, lo);
    if (bank == 0x7E || bank == 0x7F) return m->ram[a & 0x1FFFF];
    if (lo >= 0x8000) return rom[(((u32)(bank & 0x7F)) << 15 | (lo & 0x7FFF)) & rom_mask];
    if ((bank & 0x7F) < 0x40) {
        if (lo < 0x2000) return m->ram[lo];
        if (lo < 0x6000) return io_read(m, lo);
        return 0;
    }
    if ((bank & 0x7F) >= 0x70 && (bank & 0x7F) < 0x7E) return m->sram[lo & 0x1FFF];   /* 8 KB, mirrored */
    return 0;
}

static void wr(Machine *m, u32 a, u8 v) {
    u8 bank = a >> 16;
    u16 lo = (u16)a;
    m->writes++;
    tick(m, bank, lo);
    if (bank == 0x7E || bank == 0x7F) { m->ram[a & 0x1FFFF] = v; return; }
    if (lo >= 0x8000) return;
    if ((bank & 0x7F) < 0x40) {
        if (lo < 0x2000) m->ram[lo] = v;
        else if (lo < 0x6000) io_write(m, lo, v);
        return;
    }
    if ((bank & 0x7F) >= 0x70 && (bank & 0x7F) < 0x7E) m->sram[lo & 0x1FFF] = v;
}

/* 16-bit data access wraps inside the bank for most modes; the difference only
 * matters at bank edges, where the real chip does not wrap for absolute modes. */
static u16 rd16(Machine *m, u32 a) { return rd(m, a) | rd(m, (a + 1) & 0xFFFFFF) << 8; }
static void wr16(Machine *m, u32 a, u16 v) { wr(m, a, (u8)v); wr(m, (a + 1) & 0xFFFFFF, v >> 8); }
static u16 rd16dp(Machine *m, u16 a) { return rd(m, a) | rd(m, (u16)(a + 1)) << 8; }
static u32 rd24dp(Machine *m, u16 a) { return rd(m, a) | rd(m, (u16)(a + 1)) << 8 | rd(m, (u16)(a + 2)) << 16; }

static u8 fetch(Machine *m) { u8 v = rd(m, (u32)m->pbr << 16 | m->pc); m->pc++; return v; }
static u16 fetch16(Machine *m) { u16 v = fetch(m); return v | fetch(m) << 8; }

static void push(Machine *m, u8 v) { wr(m, m->s, v); m->s--; if (m->e) m->s = 0x100 | (m->s & 0xFF); }
static u8 pull(Machine *m) { m->s++; if (m->e) m->s = 0x100 | (m->s & 0xFF); return rd(m, m->s); }
static void push16(Machine *m, u16 v) { push(m, v >> 8); push(m, (u8)v); }
static u16 pull16(Machine *m) { u16 v = pull(m); return v | pull(m) << 8; }

#define M8 (m->p & FM)
#define X8 (m->p & FX)

static void nz8(Machine *m, u8 v) { m->p = (m->p & ~(FN | FZ)) | (v & 0x80) | (v ? 0 : FZ); }
static void nz16(Machine *m, u16 v) { m->p = (m->p & ~(FN | FZ)) | ((v >> 8) & 0x80) | (v ? 0 : FZ); }

static void set_p(Machine *m, u8 v) {
    m->p = v;
    if (m->e) m->p |= FM | FX;
    if (m->p & FX) { m->x &= 0xFF; m->y &= 0xFF; }
}

enum { IMP, IMM, DP, DPX, DPY, IDP, IDX, IDY, IDL, IDLY, SR, SRY, AB, ABX, ABY, ABL, ALX };

static u32 ea(Machine *m, int mode) {
    u32 db = (u32)m->dbr << 16;
    switch (mode) {
    case DP:  return (u16)(m->d + fetch(m));
    case DPX: return (u16)(m->d + fetch(m) + m->x);
    case DPY: return (u16)(m->d + fetch(m) + m->y);
    case IDP: return db | rd16dp(m, (u16)(m->d + fetch(m)));
    case IDX: return db | rd16dp(m, (u16)(m->d + fetch(m) + m->x));
    case IDY: return (db + rd16dp(m, (u16)(m->d + fetch(m))) + m->y) & 0xFFFFFF;
    case IDL: return rd24dp(m, (u16)(m->d + fetch(m)));
    case IDLY: return (rd24dp(m, (u16)(m->d + fetch(m))) + m->y) & 0xFFFFFF;
    case SR:  return (u16)(m->s + fetch(m));
    case SRY: return (db + rd16dp(m, (u16)(m->s + fetch(m))) + m->y) & 0xFFFFFF;
    case AB:  return db | fetch16(m);
    case ABX: return (db + fetch16(m) + m->x) & 0xFFFFFF;
    case ABY: return (db + fetch16(m) + m->y) & 0xFFFFFF;
    case ABL: { u32 a = fetch16(m); return a | (u32)fetch(m) << 16; }
    case ALX: { u32 a = fetch16(m); a |= (u32)fetch(m) << 16; return (a + m->x) & 0xFFFFFF; }
    }
    return 0;
}

/* operand value for accumulator-width and index-width reads */
static u16 val_m(Machine *m, int mode) {
    if (mode == IMM) return M8 ? fetch(m) : fetch16(m);
    u32 a = ea(m, mode);
    return M8 ? rd(m, a) : rd16(m, a);
}
static u16 val_x(Machine *m, int mode) {
    if (mode == IMM) return X8 ? fetch(m) : fetch16(m);
    u32 a = ea(m, mode);
    return X8 ? rd(m, a) : rd16(m, a);
}

static void adc(Machine *m, u16 v) {
    u32 c = m->p & FC;
    if (M8) {
        u8 a = (u8)m->a; u32 r;
        if (m->p & FD) {
            r = (a & 0x0F) + (v & 0x0F) + c;
            if (r > 9) r += 6;
            r = (a & 0xF0) + (v & 0xF0) + (r > 0x0F ? 0x10 : 0) + (r & 0x0F);
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x80) ? FV : 0);
            if (r > 0x9F) r += 0x60;
        } else {
            r = a + v + c;
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x80) ? FV : 0);
        }
        m->p = (m->p & ~FC) | (r > 0xFF ? FC : 0);
        m->a = (m->a & 0xFF00) | (u8)r;
        nz8(m, (u8)r);
    } else {
        u16 a = m->a; u32 r;
        if (m->p & FD) {
            r = (a & 0x000F) + (v & 0x000F) + c;
            if (r > 0x0009) r += 0x0006;
            r = (a & 0x00F0) + (v & 0x00F0) + (r > 0x000F ? 0x0010 : 0) + (r & 0x000F);
            if (r > 0x009F) r += 0x0060;
            r = (a & 0x0F00) + (v & 0x0F00) + (r > 0x00FF ? 0x0100 : 0) + (r & 0x00FF);
            if (r > 0x09FF) r += 0x0600;
            r = (a & 0xF000) + (v & 0xF000) + (r > 0x0FFF ? 0x1000 : 0) + (r & 0x0FFF);
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x8000) ? FV : 0);
            if (r > 0x9FFF) r += 0x6000;
        } else {
            r = a + v + c;
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x8000) ? FV : 0);
        }
        m->p = (m->p & ~FC) | (r > 0xFFFF ? FC : 0);
        m->a = (u16)r;
        nz16(m, (u16)r);
    }
}

static void sbc(Machine *m, u16 v) {
    u32 c = m->p & FC;
    if (M8) {
        u8 a = (u8)m->a; int32_t r;
        v ^= 0xFF;
        if (m->p & FD) {
            r = (a & 0x0F) + (v & 0x0F) + c;
            if (r <= 0x0F) r -= 6;
            r = (a & 0xF0) + (v & 0xF0) + (r > 0x0F ? 0x10 : 0) + (r & 0x0F);
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x80) ? FV : 0);
            if (r <= 0xFF) r -= 0x60;
        } else {
            r = a + v + c;
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x80) ? FV : 0);
        }
        m->p = (m->p & ~FC) | (r > 0xFF ? FC : 0);
        m->a = (m->a & 0xFF00) | (u8)r;
        nz8(m, (u8)r);
    } else {
        u16 a = m->a; int32_t r;
        v ^= 0xFFFF;
        if (m->p & FD) {
            r = (a & 0x000F) + (v & 0x000F) + c;
            if (r <= 0x000F) r -= 0x0006;
            r = (a & 0x00F0) + (v & 0x00F0) + (r > 0x000F ? 0x0010 : 0) + (r & 0x000F);
            if (r <= 0x00FF) r -= 0x0060;
            r = (a & 0x0F00) + (v & 0x0F00) + (r > 0x00FF ? 0x0100 : 0) + (r & 0x00FF);
            if (r <= 0x0FFF) r -= 0x0600;
            r = (a & 0xF000) + (v & 0xF000) + (r > 0x0FFF ? 0x1000 : 0) + (r & 0x0FFF);
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x8000) ? FV : 0);
            if (r <= 0xFFFF) r -= 0x6000;
        } else {
            r = a + v + c;
            m->p = (m->p & ~FV) | ((~(a ^ v) & (a ^ r) & 0x8000) ? FV : 0);
        }
        m->p = (m->p & ~FC) | (r > 0xFFFF ? FC : 0);
        m->a = (u16)r;
        nz16(m, (u16)r);
    }
}

static void cmp(Machine *m, u16 reg, u16 v, int eight) {
    if (eight) {
        u16 r = (u8)reg - (u8)v;
        m->p = (m->p & ~FC) | ((u8)reg >= (u8)v ? FC : 0);
        nz8(m, (u8)r);
    } else {
        u32 r = reg - v;
        m->p = (m->p & ~FC) | (reg >= v ? FC : 0);
        nz16(m, (u16)r);
    }
}

static void lda(Machine *m, u16 v) {
    if (M8) { m->a = (m->a & 0xFF00) | (u8)v; nz8(m, (u8)v); } else { m->a = v; nz16(m, v); }
}
static void sta(Machine *m, u32 a) { if (M8) wr(m, a, (u8)m->a); else wr16(m, a, m->a); }
static void st(Machine *m, u32 a, u16 v, int eight) { if (eight) wr(m, a, (u8)v); else wr16(m, a, v); }
static void ld_x(Machine *m, u16 *reg, u16 v) {
    if (X8) { *reg = (u8)v; nz8(m, (u8)v); } else { *reg = v; nz16(m, v); }
}

/* read-modify-write on memory, accumulator width */
static void rmw(Machine *m, u32 a, int op) {
    u16 v = M8 ? rd(m, a) : rd16(m, a), r = v;
    u16 top = M8 ? 0x80 : 0x8000;
    u8 c = m->p & FC;
    switch (op) {
    case 0: m->p = (m->p & ~FC) | ((v & top) ? FC : 0); r = v << 1; break;                 /* ASL */
    case 1: m->p = (m->p & ~FC) | (v & 1); r = v >> 1; break;                              /* LSR */
    case 2: m->p = (m->p & ~FC) | ((v & top) ? FC : 0); r = (v << 1) | c; break;           /* ROL */
    case 3: m->p = (m->p & ~FC) | (v & 1); r = (v >> 1) | (c ? top : 0); break;            /* ROR */
    case 4: r = v + 1; break;                                                              /* INC */
    case 5: r = v - 1; break;                                                              /* DEC */
    case 6: m->p = (m->p & ~FZ) | (((M8 ? (u8)m->a : m->a) & v) ? 0 : FZ); r = v | m->a; break;   /* TSB */
    case 7: m->p = (m->p & ~FZ) | (((M8 ? (u8)m->a : m->a) & v) ? 0 : FZ); r = v & ~m->a; break;  /* TRB */
    }
    if (M8) { r &= 0xFF; wr(m, a, (u8)r); if (op < 6) nz8(m, (u8)r); }
    else { wr16(m, a, r); if (op < 6) nz16(m, r); }
}

static void rmw_a(Machine *m, int op) {
    u16 v = M8 ? (u8)m->a : m->a, r = v;
    u16 top = M8 ? 0x80 : 0x8000;
    u8 c = m->p & FC;
    switch (op) {
    case 0: m->p = (m->p & ~FC) | ((v & top) ? FC : 0); r = v << 1; break;
    case 1: m->p = (m->p & ~FC) | (v & 1); r = v >> 1; break;
    case 2: m->p = (m->p & ~FC) | ((v & top) ? FC : 0); r = (v << 1) | c; break;
    case 3: m->p = (m->p & ~FC) | (v & 1); r = (v >> 1) | (c ? top : 0); break;
    case 4: r = v + 1; break;
    case 5: r = v - 1; break;
    }
    if (M8) { m->a = (m->a & 0xFF00) | (u8)r; nz8(m, (u8)r); } else { m->a = r; nz16(m, r); }
}

static void bit(Machine *m, u16 v, int imm) {
    u16 a = M8 ? (u8)m->a : m->a;
    m->p = (m->p & ~FZ) | ((a & v) ? 0 : FZ);
    if (!imm) {
        if (M8) m->p = (m->p & ~(FN | FV)) | (v & 0xC0);
        else m->p = (m->p & ~(FN | FV)) | ((v >> 8) & 0xC0);
    }
}

/* A branch back to where we were, with nothing changed since, is a wait loop. */
static int branch(Machine *m, int taken) {
    int8_t off = (int8_t)fetch(m);
    if (!taken) return 0;
    m->pc += off;
    if (off < 0) {
        u32 here = (u32)m->pbr << 16 | m->pc;
        if (here == m->spin_pc && m->writes == m->spin_writes && m->a == m->spin_a &&
            m->x == m->spin_x && m->y == m->spin_y && m->p == m->spin_p) {
            if (++m->spin_count >= 3) { m->spin_count = 0; return 1; }
        } else {
            m->spin_pc = here; m->spin_writes = m->writes; m->spin_a = m->a;
            m->spin_x = m->x; m->spin_y = m->y; m->spin_p = m->p; m->spin_count = 0;
        }
    }
    return 0;
}

void nmi(Machine *m) {
    push(m, m->pbr);
    push16(m, m->pc);
    push(m, m->p);
    m->p = (m->p | FI) & ~FD;
    m->pbr = 0;
    m->pc = rd16(m, 0x00FFEA);
    m->spin_pc = 0xFFFFFFFF;
}

void irq(Machine *m) {
    push(m, m->pbr);
    push16(m, m->pc);
    push(m, m->p);
    m->p = (m->p | FI) & ~FD;
    m->pbr = 0;
    m->pc = rd16(m, 0x00FFEE);
    m->spin_pc = 0xFFFFFFFF;
}

#define ALU(base, fn) \
    case base + 0x01: fn(m, val_m(m, IDX)); break; case base + 0x03: fn(m, val_m(m, SR)); break; \
    case base + 0x05: fn(m, val_m(m, DP)); break;  case base + 0x07: fn(m, val_m(m, IDL)); break; \
    case base + 0x09: fn(m, val_m(m, IMM)); break; case base + 0x0D: fn(m, val_m(m, AB)); break; \
    case base + 0x0F: fn(m, val_m(m, ABL)); break; case base + 0x11: fn(m, val_m(m, IDY)); break; \
    case base + 0x12: fn(m, val_m(m, IDP)); break; case base + 0x13: fn(m, val_m(m, SRY)); break; \
    case base + 0x15: fn(m, val_m(m, DPX)); break; case base + 0x17: fn(m, val_m(m, IDLY)); break; \
    case base + 0x19: fn(m, val_m(m, ABY)); break; case base + 0x1D: fn(m, val_m(m, ABX)); break; \
    case base + 0x1F: fn(m, val_m(m, ALX)); break;

static void ora(Machine *m, u16 v) { lda(m, (M8 ? (u8)m->a : m->a) | v); }
static void and_(Machine *m, u16 v) { lda(m, (M8 ? (u8)m->a : m->a) & v); }
static void eor(Machine *m, u16 v) { lda(m, (M8 ? (u8)m->a : m->a) ^ v); }
static void cmpa(Machine *m, u16 v) { cmp(m, m->a, v, M8); }

/* Run until `limit` instructions, the program counter reaching stop_pc (a 24-bit
 * address, or -1), or a wait loop. Returns the reason; *done gets the count. */
int run(Machine *m, u32 limit, int32_t stop_pc, u32 *done) {
    u32 n = 0;
    int why = STOP_LIMIT;
    while (n < limit) {
        if (stop_pc >= 0 && ((u32)m->pbr << 16 | m->pc) == (u32)stop_pc && n) { why = STOP_PC; break; }
        if (m->timed && m->clock >= m->next_nmi) {
            m->next_nmi += FRAME;
            if (m->io[0x2200] & 0x80) nmi(m);
        }
        if (m->clock >= m->next_irq) { m->irq_pending = 1; schedule_irq(m); }
        if (m->irq_pending && !(m->p & FI)) irq(m);
        u8 op = fetch(m);
        n++;
        m->clock += 6;                 /* about one internal cycle an instruction */
        switch (op) {
        ALU(0x00, ora) ALU(0x20, and_) ALU(0x40, eor) ALU(0x60, adc)
        ALU(0xA0, lda) ALU(0xC0, cmpa) ALU(0xE0, sbc)
        /* STA */
        case 0x81: sta(m, ea(m, IDX)); break; case 0x83: sta(m, ea(m, SR)); break;
        case 0x85: sta(m, ea(m, DP)); break;  case 0x87: sta(m, ea(m, IDL)); break;
        case 0x8D: sta(m, ea(m, AB)); break;  case 0x8F: sta(m, ea(m, ABL)); break;
        case 0x91: sta(m, ea(m, IDY)); break; case 0x92: sta(m, ea(m, IDP)); break;
        case 0x93: sta(m, ea(m, SRY)); break; case 0x95: sta(m, ea(m, DPX)); break;
        case 0x97: sta(m, ea(m, IDLY)); break; case 0x99: sta(m, ea(m, ABY)); break;
        case 0x9D: sta(m, ea(m, ABX)); break; case 0x9F: sta(m, ea(m, ALX)); break;
        case 0x89: bit(m, val_m(m, IMM), 1); break;
        /* shifts and INC/DEC on memory and accumulator */
        case 0x06: rmw(m, ea(m, DP), 0); break;  case 0x0E: rmw(m, ea(m, AB), 0); break;
        case 0x16: rmw(m, ea(m, DPX), 0); break; case 0x1E: rmw(m, ea(m, ABX), 0); break;
        case 0x0A: rmw_a(m, 0); break;
        case 0x46: rmw(m, ea(m, DP), 1); break;  case 0x4E: rmw(m, ea(m, AB), 1); break;
        case 0x56: rmw(m, ea(m, DPX), 1); break; case 0x5E: rmw(m, ea(m, ABX), 1); break;
        case 0x4A: rmw_a(m, 1); break;
        case 0x26: rmw(m, ea(m, DP), 2); break;  case 0x2E: rmw(m, ea(m, AB), 2); break;
        case 0x36: rmw(m, ea(m, DPX), 2); break; case 0x3E: rmw(m, ea(m, ABX), 2); break;
        case 0x2A: rmw_a(m, 2); break;
        case 0x66: rmw(m, ea(m, DP), 3); break;  case 0x6E: rmw(m, ea(m, AB), 3); break;
        case 0x76: rmw(m, ea(m, DPX), 3); break; case 0x7E: rmw(m, ea(m, ABX), 3); break;
        case 0x6A: rmw_a(m, 3); break;
        case 0xE6: rmw(m, ea(m, DP), 4); break;  case 0xEE: rmw(m, ea(m, AB), 4); break;
        case 0xF6: rmw(m, ea(m, DPX), 4); break; case 0xFE: rmw(m, ea(m, ABX), 4); break;
        case 0x1A: rmw_a(m, 4); break;
        case 0xC6: rmw(m, ea(m, DP), 5); break;  case 0xCE: rmw(m, ea(m, AB), 5); break;
        case 0xD6: rmw(m, ea(m, DPX), 5); break; case 0xDE: rmw(m, ea(m, ABX), 5); break;
        case 0x3A: rmw_a(m, 5); break;
        case 0x04: rmw(m, ea(m, DP), 6); break;  case 0x0C: rmw(m, ea(m, AB), 6); break;
        case 0x14: rmw(m, ea(m, DP), 7); break;  case 0x1C: rmw(m, ea(m, AB), 7); break;
        /* BIT */
        case 0x24: bit(m, val_m(m, DP), 0); break;  case 0x2C: bit(m, val_m(m, AB), 0); break;
        case 0x34: bit(m, val_m(m, DPX), 0); break; case 0x3C: bit(m, val_m(m, ABX), 0); break;
        /* STZ, STX, STY */
        case 0x64: st(m, ea(m, DP), 0, M8); break;  case 0x74: st(m, ea(m, DPX), 0, M8); break;
        case 0x9C: st(m, ea(m, AB), 0, M8); break;  case 0x9E: st(m, ea(m, ABX), 0, M8); break;
        case 0x86: st(m, ea(m, DP), m->x, X8); break; case 0x8E: st(m, ea(m, AB), m->x, X8); break;
        case 0x96: st(m, ea(m, DPY), m->x, X8); break;
        case 0x84: st(m, ea(m, DP), m->y, X8); break; case 0x8C: st(m, ea(m, AB), m->y, X8); break;
        case 0x94: st(m, ea(m, DPX), m->y, X8); break;
        /* LDX, LDY */
        case 0xA2: ld_x(m, &m->x, val_x(m, IMM)); break; case 0xA6: ld_x(m, &m->x, val_x(m, DP)); break;
        case 0xAE: ld_x(m, &m->x, val_x(m, AB)); break;  case 0xB6: ld_x(m, &m->x, val_x(m, DPY)); break;
        case 0xBE: ld_x(m, &m->x, val_x(m, ABY)); break;
        case 0xA0: ld_x(m, &m->y, val_x(m, IMM)); break; case 0xA4: ld_x(m, &m->y, val_x(m, DP)); break;
        case 0xAC: ld_x(m, &m->y, val_x(m, AB)); break;  case 0xB4: ld_x(m, &m->y, val_x(m, DPX)); break;
        case 0xBC: ld_x(m, &m->y, val_x(m, ABX)); break;
        /* CPX, CPY */
        case 0xE0: cmp(m, m->x, val_x(m, IMM), X8); break; case 0xE4: cmp(m, m->x, val_x(m, DP), X8); break;
        case 0xEC: cmp(m, m->x, val_x(m, AB), X8); break;
        case 0xC0: cmp(m, m->y, val_x(m, IMM), X8); break; case 0xC4: cmp(m, m->y, val_x(m, DP), X8); break;
        case 0xCC: cmp(m, m->y, val_x(m, AB), X8); break;
        /* index INC/DEC */
        case 0xE8: ld_x(m, &m->x, m->x + 1); break; case 0xC8: ld_x(m, &m->y, m->y + 1); break;
        case 0xCA: ld_x(m, &m->x, m->x - 1); break; case 0x88: ld_x(m, &m->y, m->y - 1); break;
        /* transfers */
        case 0xAA: ld_x(m, &m->x, m->a); break; case 0xA8: ld_x(m, &m->y, m->a); break;
        case 0x8A: lda(m, m->x); break; case 0x98: lda(m, m->y); break;
        case 0x9B: ld_x(m, &m->y, m->x); break; case 0xBB: ld_x(m, &m->x, m->y); break;
        case 0xBA: ld_x(m, &m->x, m->s); break;
        case 0x9A: m->s = m->e ? (0x100 | (m->x & 0xFF)) : m->x; break;
        case 0x5B: m->d = m->a; nz16(m, m->d); break;
        case 0x7B: m->a = m->d; nz16(m, m->a); break;
        case 0x1B: m->s = m->e ? (0x100 | (m->a & 0xFF)) : m->a; break;
        case 0x3B: m->a = m->s; nz16(m, m->a); break;
        case 0xEB: m->a = (u16)(m->a << 8 | m->a >> 8); nz8(m, (u8)m->a); break;
        /* stack */
        case 0x48: if (M8) push(m, (u8)m->a); else push16(m, m->a); break;
        case 0x68: lda(m, M8 ? pull(m) : pull16(m)); break;
        case 0xDA: if (X8) push(m, (u8)m->x); else push16(m, m->x); break;
        case 0xFA: ld_x(m, &m->x, X8 ? pull(m) : pull16(m)); break;
        case 0x5A: if (X8) push(m, (u8)m->y); else push16(m, m->y); break;
        case 0x7A: ld_x(m, &m->y, X8 ? pull(m) : pull16(m)); break;
        case 0x08: push(m, m->p); break;
        case 0x28: set_p(m, pull(m)); break;
        case 0x8B: push(m, m->dbr); break;
        case 0xAB: m->dbr = pull(m); nz8(m, m->dbr); break;
        case 0x0B: push16(m, m->d); break;
        case 0x2B: m->d = pull16(m); nz16(m, m->d); break;
        case 0x4B: push(m, m->pbr); break;
        case 0xF4: push16(m, fetch16(m)); break;                               /* PEA */
        case 0xD4: push16(m, rd16dp(m, (u16)(m->d + fetch(m)))); break;        /* PEI */
        case 0x62: { u16 o = fetch16(m); push16(m, (u16)(m->pc + o)); break; } /* PER */
        /* flags */
        case 0x18: m->p &= ~FC; break; case 0x38: m->p |= FC; break;
        case 0x58: m->p &= ~FI; break; case 0x78: m->p |= FI; break;
        case 0xD8: m->p &= ~FD; break; case 0xF8: m->p |= FD; break;
        case 0xB8: m->p &= ~FV; break;
        case 0xC2: set_p(m, m->p & ~fetch(m)); break;                          /* REP */
        case 0xE2: set_p(m, m->p | fetch(m)); break;                           /* SEP */
        case 0xFB: { u8 c = m->p & FC; m->p = (m->p & ~FC) | (m->e ? FC : 0); m->e = c;
                     if (m->e) { set_p(m, m->p); m->s = 0x100 | (m->s & 0xFF); } break; }
        /* branches */
        case 0x10: if (branch(m, !(m->p & FN))) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0x30: if (branch(m, m->p & FN)) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0x50: if (branch(m, !(m->p & FV))) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0x70: if (branch(m, m->p & FV)) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0x90: if (branch(m, !(m->p & FC))) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0xB0: if (branch(m, m->p & FC)) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0xD0: if (branch(m, !(m->p & FZ))) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0xF0: if (branch(m, m->p & FZ)) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0x80: if (branch(m, 1)) { if (!m->timed) { why = STOP_SPIN; goto out; } m->clock += LINE; }   /* waiting: skip a scan line */ break;
        case 0x82: { u16 o = fetch16(m); m->pc += o; break; }                  /* BRL */
        /* jumps and calls */
        case 0x4C: m->pc = fetch16(m); break;
        case 0x5C: { u16 a = fetch16(m); m->pbr = fetch(m); m->pc = a; break; }
        case 0x6C: m->pc = rd16(m, fetch16(m)); break;
        case 0x7C: m->pc = rd16(m, (u32)m->pbr << 16 | (u16)(fetch16(m) + m->x)); break;
        case 0xDC: { u16 a = fetch16(m); m->pc = rd16(m, a); m->pbr = rd(m, (u16)(a + 2)); break; }
        case 0x20: { u16 a = fetch16(m); push16(m, (u16)(m->pc - 1)); m->pc = a; break; }
        case 0xFC: { u16 a = fetch16(m); push16(m, (u16)(m->pc - 1));
                     m->pc = rd16(m, (u32)m->pbr << 16 | (u16)(a + m->x)); break; }
        case 0x22: { u16 a = fetch16(m); u8 b = fetch(m); push(m, m->pbr); push16(m, (u16)(m->pc - 1));
                     m->pbr = b; m->pc = a; break; }
        case 0x60: m->pc = pull16(m) + 1; break;
        case 0x6B: m->pc = pull16(m) + 1; m->pbr = pull(m); break;
        case 0x40: set_p(m, pull(m)); m->pc = pull16(m); if (!m->e) m->pbr = pull(m); break;
        /* block moves */
        case 0x54: case 0x44: {
            u8 dst = fetch(m), src = fetch(m);
            m->dbr = dst;
            wr(m, (u32)dst << 16 | m->y, rd(m, (u32)src << 16 | m->x));
            if (op == 0x54) { m->x++; m->y++; } else { m->x--; m->y--; }
            if (X8) { m->x &= 0xFF; m->y &= 0xFF; }
            if (m->a-- != 0) m->pc -= 3;
            break;
        }
        case 0xEA: break;
        case 0x42: fetch(m); break;                                            /* WDM */
        case 0xCB: why = STOP_WAI; goto out;
        case 0xDB: why = STOP_STP; goto out;
        default:                                                               /* BRK, COP */
            m->pc--;
            why = STOP_BAD;
            goto out;
        }
    }
out:
    if (done) *done = n;
    return why;
}

void set_joy(Machine *m, u16 v) { m->joy1 = v; }
void set_apu_wait(Machine *m, u32 cycles) { m->apu_wait = cycles; }
void set_timed(Machine *m, int on) { m->timed = (u8)on; if (on && !m->next_nmi) m->next_nmi = m->clock + (uint64_t)LINE * 225; schedule_irq(m); }
u32 machine_size(void) { return sizeof(Machine); }
u32 ram_offset(void) { return (u32)offsetof(Machine, ram); }
u32 sram_offset(void) { return (u32)offsetof(Machine, sram); }

/* Batch stepping for searches. Each parent is a whole Machine (stride bytes
 * apart). For every (parent, value) pair: copy the parent, give it the
 * controller word (also in A when set_a, for a stop site that sits after the
 * read), run to stop_pc, and report words of work RAM. Nothing is kept, so a
 * search can look at all children, choose, and then have just the chosen
 * ones made with batch_make. Runs on all cores when built with OpenMP. */
void batch_look(const u8 *parents, u32 n, u32 stride, const u16 *values, u32 nv,
                int32_t stop_pc, u32 limit, int set_a,
                const u32 *fields, u32 nf, u16 *out, u8 *why) {
    long total = (long)n * nv;
#pragma omp parallel
    {
        Machine *m = malloc(sizeof(Machine));
#pragma omp for schedule(dynamic, 8)
        for (long k = 0; k < total; k++) {
            u32 i = (u32)(k / nv), j = (u32)(k % nv);
            memcpy(m, parents + (size_t)i * stride, sizeof(Machine));
            m->joy1 = values[j];
            if (set_a) m->a = values[j];
            why[k] = (u8)run(m, limit, stop_pc, 0);
            for (u32 f = 0; f < nf; f++) {
                u32 a = fields[f] & 0x1FFFF;
                out[(size_t)k * nf + f] = (u16)(m->ram[a] | m->ram[(a + 1) & 0x1FFFF] << 8);
            }
        }
        free(m);
    }
}

/* Make the chosen children: pair k is (parent index, controller word). */
void batch_make(const u8 *parents, u32 stride, const u32 *parent_of, const u16 *value_of, u32 count,
                int32_t stop_pc, u32 limit, int set_a, u8 *out, u32 out_stride) {
#pragma omp parallel for schedule(dynamic, 8)
    for (long k = 0; k < (long)count; k++) {
        Machine *m = (Machine *)(out + (size_t)k * out_stride);
        memcpy(m, parents + (size_t)parent_of[k] * stride, sizeof(Machine));
        m->joy1 = value_of[k];
        if (set_a) m->a = value_of[k];
        run(m, limit, stop_pc, 0);
    }
}
