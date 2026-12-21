/* rob's side of the Stella core (build_core.sh compiles this file with the
 * core's sources into one shared library): a plain C interface for stella.py
 * and the tracer.
 *
 * The core's libretro front end is included, not linked, so the library still
 * works as a libretro core and the functions here share its console. One
 * console per process: the front end keeps it in a static.
 *
 * The tracer sees every bus access through the three hooks of
 * stella-hook.patch. It collects the accesses of one instruction and looks at
 * them when the next one starts, because the 6502 makes extra reads that mean
 * nothing (the unindexed address of `lda $80,x`, the wrong page of `lda
 * $F0F0,x`, the double write of `inc`): those are dropped by addressing mode.
 * It keeps, per byte of the cartridge file:
 *
 *   cdl[]     CODE (an opcode was fetched here), OPERAND, DATA (read by an
 *             instruction), TARGET (reached by jmp (ind), a rts that did not
 *             return from a jsr, or brk/rti)
 *   reader[]  for a DATA byte, the file offset of the first instruction that read it
 *   use[]     what the byte was used for after it was read (U_ bits below): a
 *             value is followed from the ROM byte through A, X, Y and RAM to
 *             the register it is written to. `<< 16` when and/ora/eor/shifts
 *             changed it on the way. adc and sbc end the trail.
 *   addr[]    the bus address it was last fetched or read at
 *   beam      for each opcode: scanlines (a bit set), first and last colour
 *             clock, and in which part of the frame it ran
 *   branch[]  1 the branch was taken, 2 it was not
 *   slots[]   for E0 cartridges, the slices mapped when the opcode ran
 */
#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#define private public
#define protected public
#include "libretro.cxx"
#include "M6502.hxx"
#include "System.hxx"
#include "Random.hxx"
#include "TIATables.hxx"
#include "CartE0.hxx"
#include "Driving.hxx"
#include "SoundSDL.hxx"
#undef private
#undef protected
#include "optable.h"

extern "C" {
extern void (*rob_on_exec)(unsigned);
extern void (*rob_on_read)(unsigned, unsigned, unsigned);
extern void (*rob_on_write)(unsigned, unsigned);
}

/* ---- the console -------------------------------------------------------- */

struct Input {
    uint8_t joy[2];         /* 1 up, 2 down, 4 left, 8 right, 16 fire */
    uint8_t reset, select;
    uint8_t color, diff[2]; /* levers: color 1 = colour; diff 1 = A (pro), 0 = B */
    uint8_t padfire;        /* bit per paddle 0-3 */
    int16_t paddle[4];      /* 0-255, or -1 to leave the core's own emulation from the joystick */
};

static bool no_env(unsigned, void *) { return true; }
static std::string scheme, info_text;
static const uint8_t *image;
static int image_size;
static uint32_t file_size;
static bool is_fe, is_e0, last_fixed, low_is_rom;       /* what cart_offset has to know about the scheme */

static Random &rng() { return *console->system().myRandom; }

extern "C" int rob_load(const uint8_t *data, uint32_t size, const char *left, const char *right, const char *type)
{
    if (console || size >= 96 * 1024) return 0;
    environ_cb = no_env;
    std::string md5 = MD5(data, size);
    Properties props;
    osystem.propSet().getMD5(md5, props);
    if (left && *left) props.set(Controller_Left, left);
    if (right && *right) props.set(Controller_Right, right);
    if (type && *type) props.set(Cartridge_Type, type);
    std::string ctype = props.get(Cartridge_Type), id;
    settings = new Settings(&osystem);
    settings->setValue("romloadcount", false);
    cartridge = Cartridge::create(data, size, md5, ctype, id, osystem, *settings);
    if (!cartridge) return 0;
    console = new Console(&osystem, cartridge, props);
    osystem.myConsole = console;
    console->initializeVideo();
    console->initializeAudio();
    image = cartridge->getImage(image_size);
    file_size = size;
    scheme = cartridge->name();
    if (scheme.compare(0, 9, "Cartridge") == 0) scheme = scheme.substr(9);
    is_fe = scheme == "FE"; is_e0 = scheme == "E0";
    last_fixed = is_e0 || scheme == "E7";
    low_is_rom = scheme == "F8" || scheme == "F6" || scheme == "F4";
    std::ostringstream o;
    o << "scheme=" << scheme << "\nabout=" << console->about().BankSwitch << "\nname=" << props.get(Cartridge_Name)
      << "\nmd5=" << md5 << "\nleft=" << console->controller(Controller::Left).name()
      << "\nright=" << console->controller(Controller::Right).name() << "\nformat=" << console->about().DisplayFormat
      << "\nystart=" << console->tia().ystart() << "\nswitches=" << (int)console->switches().read() << "\n";
    info_text = o.str();
    return 1;
}
extern "C" const char *rob_info(void) { return info_text.c_str(); }

static void trace_frame_start();
static void trace_flush();
static void trace_frame_end();

extern "C" void rob_run(const Input *in)
{
    Event &ev = osystem.eventHandler().event();
    static const Event::Type joy[2][5] = {
        { Event::JoystickZeroUp, Event::JoystickZeroDown, Event::JoystickZeroLeft, Event::JoystickZeroRight, Event::JoystickZeroFire },
        { Event::JoystickOneUp, Event::JoystickOneDown, Event::JoystickOneLeft, Event::JoystickOneRight, Event::JoystickOneFire } };
    for (int p = 0; p < 2; p++)
        for (int b = 0; b < 5; b++) ev.set(joy[p][b], in->joy[p] >> b & 1);
    ev.set(Event::ConsoleReset, in->reset);
    ev.set(Event::ConsoleSelect, in->select);
    ev.set(Event::ConsoleColor, in->color);
    ev.set(Event::ConsoleBlackWhite, !in->color);
    ev.set(Event::ConsoleLeftDiffA, in->diff[0]);
    ev.set(Event::ConsoleLeftDiffB, !in->diff[0]);
    ev.set(Event::ConsoleRightDiffA, in->diff[1]);
    ev.set(Event::ConsoleRightDiffB, !in->diff[1]);
    Controller *c[2] = { &console->controller(Controller::Left), &console->controller(Controller::Right) };
    c[0]->update();
    c[1]->update();
    console->switches().update();
    for (int i = 0; i < 4; i++) {
        Controller &k = *c[i >> 1];
        if (k.type() != Controller::Paddles) continue;
        if (in->paddle[i] >= 0)
            k.myAnalogPinValue[i & 1 ? Controller::Five : Controller::Nine] =
                std::max(341, (int)(1400000 * (255 - in->paddle[i]) / 255));
        if (in->padfire >> i & 1)
            k.myDigitalPinState[i & 1 ? Controller::Three : Controller::Four] = false;
    }
    trace_frame_start();
    console->tia().update();
    trace_flush();
    trace_frame_end();
    ((SoundSDL &)osystem.sound()).myRegWriteQueue.clear();
}

extern "C" uint8_t *rob_ram(void) { return console->system().m6532().myRAM; }

/* 128 or more bytes of RAM in the cartridge, or null */
extern "C" uint8_t *rob_cart_ram(uint32_t *size)
{
    *size = 0;
    if (scheme.size() < 2 || scheme.substr(scheme.size() - 2) != "SC") return 0;
    *size = 128;
    return console->system().getPageAccess(0x1080 >> console->system().pageShift()).directPeekBase;
}

extern "C" void rob_size(uint32_t *w, uint32_t *h)
{
    *w = console->tia().width(); *h = console->tia().height();
}
extern "C" void rob_picture(uint32_t *out)
{
    TIA &t = console->tia();
    const uint32_t *pal = console->getPalette(0);
    const uint8_t *fb = t.currentFrameBuffer();
    int n = t.width() * t.height();
    for (int i = 0; i < n; i++) out[i] = pal[fb[i]];
}
extern "C" uint32_t rob_scanlines(void) { return console->tia().myScanlineCountForLastFrame; }
extern "C" void rob_regs(uint32_t *r)
{
    M6502 &c = console->system().m6502();
    r[0] = c.PC; r[1] = c.A; r[2] = c.X; r[3] = c.Y; r[4] = c.SP; r[5] = c.PS();
}

/* The core's own state leaves out the random number generator, the input
 * latches, the drawing masks and both picture buffers. They follow it here, so
 * that play from a state is the same as play that never stopped. */
struct Extra {
    uint32_t random, start_scanline, frame_clocks, switches;
    int32_t p0, p1, m0, m1, bl, pf;
    uint8_t inpt4, inpt5, partial, pad;
    int32_t ctrl[2][8];
};

static void controller_state(int port, int32_t *v, bool store)
{
    Controller &c = console->controller(port ? Controller::Right : Controller::Left);
    if (store) memset(v, 0, 8 * sizeof *v);
    if (c.type() == Controller::Driving) {
        Driving &d = (Driving &)c;
        if (store) { v[0] = d.myCounter; v[1] = d.myGrayIndex; v[2] = d.myLastYaxis; }
        else { d.myCounter = v[0]; d.myGrayIndex = v[1]; d.myLastYaxis = v[2]; }
        return;
    }
    if (c.type() != Controller::Paddles) return;
    Paddles &p = (Paddles &)c;
    if (store) {
        v[0] = p.myKeyRepeat0; v[1] = p.myKeyRepeat1; v[2] = p.myPaddleRepeat0; v[3] = p.myPaddleRepeat1;
        v[4] = p.myCharge[0]; v[5] = p.myCharge[1]; v[6] = p.myLastCharge[0]; v[7] = p.myLastCharge[1];
    } else {
        p.myKeyRepeat0 = v[0]; p.myKeyRepeat1 = v[1]; p.myPaddleRepeat0 = v[2]; p.myPaddleRepeat1 = v[3];
        p.myCharge[0] = v[4]; p.myCharge[1] = v[5]; p.myLastCharge[0] = v[6]; p.myLastCharge[1] = v[7];
    }
}

enum { FB = 160 * 320 };

extern "C" uint32_t rob_save(uint8_t *out, uint32_t cap)
{
    Serializer s;
    if (!stateManager.saveState(s)) return 0;
    std::string d = s.get();
    uint32_t n = d.size(), need = 4 + n + sizeof(Extra) + 2 * FB;
    if (!out || cap < need) return need;
    TIA &t = console->tia();
    Extra e;
    memset(&e, 0, sizeof e);
    e.random = rng().myValue;
    e.start_scanline = t.myStartScanline;
    e.frame_clocks = t.myFramePointerClocks;
    e.p0 = t.myP0Mask - &TIATables::PxMask[0][0][0]; e.p1 = t.myP1Mask - &TIATables::PxMask[0][0][0];
    e.m0 = t.myM0Mask - &TIATables::MxMask[0][0][0]; e.m1 = t.myM1Mask - &TIATables::MxMask[0][0][0];
    e.bl = t.myBLMask - &TIATables::BLMask[0][0]; e.pf = t.myPFMask - &TIATables::PFMask[0][0];
    e.inpt4 = t.myINPT4; e.inpt5 = t.myINPT5; e.partial = t.myPartialFrameFlag;
    controller_state(0, e.ctrl[0], true);
    controller_state(1, e.ctrl[1], true);
    memcpy(out, &n, 4);
    memcpy(out + 4, d.data(), n);
    memcpy(out + 4 + n, &e, sizeof e);
    memcpy(out + 4 + n + sizeof e, t.myCurrentFrameBuffer, FB);
    memcpy(out + 4 + n + sizeof e + FB, t.myPreviousFrameBuffer, FB);
    return need;
}

extern "C" void rob_trace_break(void);

extern "C" int rob_restore(const uint8_t *in, uint32_t size)
{
    uint32_t n;
    memcpy(&n, in, 4);
    if (size != 4 + n + sizeof(Extra) + 2 * FB) return 0;
    Serializer s;
    s.set(std::string((const char *)in + 4, n));
    if (!stateManager.loadState(s)) return 0;
    Extra e;
    memcpy(&e, in + 4 + n, sizeof e);
    TIA &t = console->tia();
    rng().myValue = e.random;
    t.myStartScanline = e.start_scanline;
    t.myFramePointerClocks = e.frame_clocks;
    t.myP0Mask = &TIATables::PxMask[0][0][0] + e.p0; t.myP1Mask = &TIATables::PxMask[0][0][0] + e.p1;
    t.myM0Mask = &TIATables::MxMask[0][0][0] + e.m0; t.myM1Mask = &TIATables::MxMask[0][0][0] + e.m1;
    t.myBLMask = &TIATables::BLMask[0][0] + e.bl; t.myPFMask = &TIATables::PFMask[0][0] + e.pf;
    t.myINPT4 = e.inpt4; t.myINPT5 = e.inpt5; t.myPartialFrameFlag = e.partial;
    controller_state(0, e.ctrl[0], false);
    controller_state(1, e.ctrl[1], false);
    memcpy(t.myCurrentFrameBuffer, in + 4 + n + sizeof e, FB);
    memcpy(t.myPreviousFrameBuffer, in + 4 + n + sizeof e + FB, FB);
    t.myFramePointer = t.myCurrentFrameBuffer + (e.partial ? e.frame_clocks : 0);
    rob_trace_break();
    return 1;
}

/* ---- the tracer --------------------------------------------------------- */

enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
enum { CODE = 1, DATA = 2, TARGET = 4, OPERAND = 8 };
enum { INDIRECT = 1, FAR = 2 };
enum { U_GRP0 = 1, U_GRP1 = 2, U_PF = 4, U_COLUP = 8, U_COLUPF = 16, U_COLUBK = 32, U_AUDIO = 64, U_MOTION = 128,
       U_CONTROL = 256, U_PTR = 512, U_JUMP = 1024, U_TIMER = 2048 };
enum { P_VSYNC = 1, P_VBLANK = 2, P_PICTURE = 4, P_OVERSCAN = 8 };
enum { LINES = 384, NOWHERE = -1 };
#define NOREADER 0xffffffffu

struct REvent {
    uint32_t frame, pc, pcoff, addr, value;
    int32_t off;                    /* file offset of the byte accessed, or -1 */
    uint16_t line, clock;
    uint8_t type, a, x, y, sp, p, pad[2];
};
struct Beam { uint32_t lines[LINES / 32]; uint8_t clo, chi, phase, seen; };
struct Tag { int32_t off[2]; uint8_t derived; };     /* where a value came from: up to two ROM bytes */
struct Access { uint32_t addr; int32_t off; uint32_t cycles; uint8_t value, w, flags; };

static bool tracing;
static uint8_t *cdl, *branches;
static uint32_t *reader, *counts, *uses, *slots;
static uint16_t *addrs;
static Beam *beams, *odd_beams;     /* in regular frames, in the others */
struct Beat { int32_t off; uint16_t line; uint8_t clock, phase; };
static std::vector<Beat> beats;     /* this frame's instructions, sorted into one of the two when it ends */
static uint32_t lengths[LINES];     /* how many frames had each length */
static bool good_start = true, vsync_cleared;
static int counting;
static uint32_t frame_no;
static bool picture_seen;
static uint8_t cur_vsync, cur_vblank;
static void set_vsync(uint8_t v)
{
    if (cur_vsync & 2 && !(v & 2)) vsync_cleared = true;
    cur_vsync = v;
}

static int32_t cur_off = NOWHERE;
static uint32_t cur_pc, cur_line, cur_clock;
static uint8_t cur_op;
static bool have_cur, have_op;
static Tag ind_lo, ind_hi;          /* the pointer of the last jmp (ind) */
static uint8_t cur_regs[5];
static Access acc[16];
static int nacc;

static Tag tagA, tagX, tagY, tagRAM[128];
static const Tag NONE = { { -1, -1 }, 0 };
static uint8_t callmark[128];       /* 1: this stack byte was pushed by jsr; 2: not known (state loaded) */

static std::map<std::pair<uint32_t, uint32_t>, uint32_t> edge_map;
static std::vector<uint32_t> edge_out;
static std::set<std::vector<uint32_t> > jump_set;
static std::vector<uint32_t> jump_out;

static struct { uint32_t lo, hi; int mask, rom; } watch[32];
static int nwatch;
static REvent *events;
static uint32_t nevents, capevents, dropped;

/* File offset behind a cartridge address as mapped now, or -1 (cartridge RAM, coprocessor registers). */
static int32_t cart_offset(uint32_t a)
{
    if (!(a & 0x1000)) return NOWHERE;
    uint32_t lo = a & 0xfff;
    if (is_fe) return lo + (a & 0x2000 ? 0 : 0x1000);
    const System::PageAccess &p = console->system().getPageAccess((a & 0x1fff) >> 6);
    if (p.directPeekBase) {
        const uint8_t *b = p.directPeekBase + (a & 63);
        if (b < image || b >= image + image_size) return NOWHERE;
        return b - image < (long)file_size ? b - image : NOWHERE;
    }
    if (lo < 0x100 && !low_is_rom) return NOWHERE;
    int32_t off;
    if (last_fixed) off = image_size - 0x1000 + lo;
    else off = cartridge->bank() * 0x1000 + lo;
    return off < (int32_t)file_size ? off : NOWHERE;
}

static uint32_t norm(uint32_t a, bool w)
{
    a &= 0x1fff;
    if (a & 0x1000) return a;
    if (!(a & 0x80)) return w ? a & 0x3f : a & 0x0f;
    if (!(a & 0x200)) return 0x80 | (a & 0x7f);
    if (!w) return a & 4 ? 0x284 | (a & 1) : 0x280 | (a & 3);
    return a & 4 ? (a & 0x10 ? 0x294 | (a & 3) : 0x284 | (a & 1)) : 0x280 | (a & 3);
}

static void log_event(int type, uint32_t addr, int32_t off, uint32_t value, uint32_t cycles)
{
    if (nevents == capevents) { dropped++; return; }
    REvent *e = &events[nevents++];
    uint32_t clk = cycles * 3 - console->tia().myClockWhenFrameStarted;
    memset(e, 0, sizeof *e);
    e->frame = frame_no; e->pc = cur_pc; e->pcoff = (uint32_t)cur_off; e->addr = addr; e->off = off; e->value = value;
    e->line = clk / 228; e->clock = clk % 228; e->type = type;
    e->a = cur_regs[0]; e->x = cur_regs[1]; e->y = cur_regs[2]; e->sp = cur_regs[3]; e->p = cur_regs[4];
}

static void check_watch(int type, uint32_t addr, int32_t off, uint32_t value, uint32_t cycles)
{
    for (int i = 0; i < nwatch; i++) {
        if (!(watch[i].mask & type)) continue;
        int64_t k = watch[i].rom ? (int64_t)off : (int64_t)addr;
        if (k >= watch[i].lo && k <= watch[i].hi) { log_event(type, addr, off, value, cycles); return; }
    }
}

static void mark_use(const Tag &t, uint32_t bits)
{
    for (int i = 0; i < 2; i++)
        if (t.off[i] >= 0) uses[t.off[i]] |= t.derived ? bits << 16 : bits;
}

static uint32_t register_use(uint32_t r)
{
    switch (r) {
    case 0x1b: return U_GRP0;
    case 0x1c: return U_GRP1;
    case 0x0d: case 0x0e: case 0x0f: return U_PF;
    case 0x06: case 0x07: return U_COLUP;
    case 0x08: return U_COLUPF;
    case 0x09: return U_COLUBK;
    case 0x15: case 0x16: case 0x17: case 0x18: case 0x19: case 0x1a: return U_AUDIO;
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: return U_MOTION;
    case 0x04: case 0x05: case 0x0a: case 0x0b: case 0x0c: case 0x1d: case 0x1e: case 0x1f:
    case 0x25: case 0x26: case 0x27: case 0x28: case 0x29: return U_CONTROL;
    case 0x294: case 0x295: case 0x296: case 0x297: return U_TIMER;
    }
    return 0;
}

static Tag merge(Tag a, const Tag &m)
{
    int32_t extra = m.off[0];
    if (a.off[0] < 0) { a = m; }
    else if (extra >= 0 && extra != a.off[0]) a.off[1] = extra;
    a.derived = 1;
    return a;
}

static Tag tag_at(const Access &a)
{
    Tag t = NONE;
    if (a.off >= 0) { t.off[0] = a.off; return t; }
    uint32_t n = norm(a.addr, false);
    return n >= 0x80 && n < 0x100 ? tagRAM[n & 0x7f] : NONE;
}

static bool is_store(int i)
{
    return i == I_sta || i == I_stx || i == I_sty || i == I_sax || i == I_sha || i == I_shx || i == I_shy || i == I_shs;
}
static bool is_rmw(int i, int m)
{
    if (m == M_acc) return false;
    return i == I_asl || i == I_lsr || i == I_rol || i == I_ror || i == I_inc || i == I_dec || i == I_slo || i == I_rla ||
           i == I_sre || i == I_rra || i == I_dcp || i == I_isb;
}

static void add_edge(int32_t from, int32_t to, uint32_t kind)
{
    edge_map.insert(std::make_pair(std::make_pair((uint32_t)from, (uint32_t)to), kind));
}

static void data_read(const Access &a)
{
    if (a.off >= 0) {
        if (!(cdl[a.off] & DATA)) {
            cdl[a.off] |= DATA;
            reader[a.off] = (uint32_t)cur_off;
            if (!(cdl[a.off] & (CODE | OPERAND))) addrs[a.off] = a.addr;
        }
    }
    if (nwatch) check_watch(T_READ, norm(a.addr, false), a.off, a.value, a.cycles);
}

/* The current instruction has finished: sort out what it did. */
static void trace_flush()
{
    if (!tracing || !have_op) return;
    have_op = false;
    int ins = op_table[cur_op][0], mode = op_table[cur_op][1];
    Access *r[16], *w[16];
    int nr = 0, nw = 0;
    for (int i = 0; i < nacc; i++) {
        if (acc[i].w) w[nw++] = &acc[i];
        else if (acc[i].flags == 2) r[nr++] = &acc[i];
    }
    bool store = is_store(ins), rmw = is_rmw(ins, mode);
    Access *eff = 0, *ptr = 0, *out = 0;
    switch (mode) {
    case M_zp: case M_abs:
        if (nr && !store) eff = r[nr - 1];
        break;
    case M_zpx: case M_zpy: case M_abx: case M_aby:
        if (nr && !store) eff = r[nr - 1];
        break;
    case M_inx: if (nr >= 3) { ptr = r[1]; if (!store && nr > 3) eff = r[nr - 1]; } break;
    case M_iny: if (nr >= 2) { ptr = r[0]; if (!store && nr > 2) eff = r[nr - 1]; } break;
    case M_ind: if (nr >= 2) ptr = r[0]; break;
    default: break;
    }
    if (ptr) {
        /* an address: its two bytes, and through them the ROM bytes they came from */
        data_read(ptr[0]);
        data_read(*(mode == M_inx ? r[2] : r[1]));
        Tag lo = tag_at(ptr[0]), hi = tag_at(*(mode == M_inx ? r[2] : r[1]));
        mark_use(lo, mode == M_ind ? U_JUMP : U_PTR);
        mark_use(hi, mode == M_ind ? U_JUMP : U_PTR);
        if (mode == M_ind) { ind_lo = lo; ind_hi = hi; }
    }
    if (eff) data_read(*eff);
    if (store || rmw) out = nw ? w[nw - 1] : 0;
    Tag mem = eff ? tag_at(*eff) : NONE;

    /* follow values through the registers */
    Tag wrote = NONE;
    switch (ins) {
    case I_lda: tagA = mem; break;
    case I_ldx: tagX = mem; break;
    case I_ldy: tagY = mem; break;
    case I_lax: tagA = tagX = mem; break;
    case I_tax: tagX = tagA; break;
    case I_tay: tagY = tagA; break;
    case I_txa: tagA = tagX; break;
    case I_tya: tagA = tagY; break;
    case I_and: case I_ora: case I_eor: tagA = merge(tagA, mem); break;
    case I_asl: case I_lsr: case I_rol: case I_ror:
        if (mode == M_acc) tagA.derived = 1; else { wrote = mem; wrote.derived = 1; }
        break;
    case I_anc: case I_asr: case I_arr: tagA.derived = 1; break;
    case I_slo: case I_rla: case I_sre: wrote = mem; wrote.derived = 1; tagA = merge(tagA, mem); break;
    case I_adc: case I_sbc: case I_ane: case I_lxa: case I_rra: case I_isb: tagA = NONE; break;
    case I_inx: case I_dex: case I_tsx: case I_sbx: tagX = NONE; break;
    case I_iny: case I_dey: tagY = NONE; break;
    case I_las: tagA = tagX = NONE; break;
    case I_sta: wrote = tagA; break;
    case I_stx: wrote = tagX; break;
    case I_sty: wrote = tagY; break;
    case I_sax: wrote = merge(tagA, tagX); break;
    case I_pha: wrote = tagA; break;
    case I_pla: {
        int s = (cur_regs[3] + 1) & 0xff;
        tagA = s >= 0x80 ? tagRAM[s & 0x7f] : NONE;
        break; }
    default: break;
    }
    if ((mode == M_zpx || mode == M_zpy) && nacc && cur_off >= 0) {
        /* `sta $00,x` reaches a register or, with x a RAM pointer, RAM: the last access says which */
        uint32_t n = norm(acc[nacc - 1].addr, acc[nacc - 1].w);
        branches[cur_off] |= n >= 0x80 && n < 0x100 ? 8 : 4;
    }
    if (ins == I_pla || ins == I_plp) {
        /* the last read is the pull; it is flagged as no particular kind of access */
        for (int i = nacc - 1; i >= 0; i--)
            if (!acc[i].w && acc[i].flags == 0) { data_read(acc[i]); break; }
    }
    if (out) {
        uint32_t n = norm(out->addr, true);
        if (n < 0x80 || n >= 0x280) {
            uint32_t u = register_use(n);
            if (u && n < 0x1000) mark_use(wrote, u);
            if (n == 0) set_vsync(out->value);
            if (n == 1) cur_vblank = out->value;
        } else if (n < 0x100) {
            tagRAM[n & 0x7f] = wrote;
            callmark[n & 0x7f] = 0;
        }
        if (nwatch) check_watch(T_WRITE, n, out->off, out->value, out->cycles);
    } else {
        for (int i = 0; i < nw; i++) {          /* jsr, pha, php, brk */
            uint32_t n = norm(w[i]->addr, true);
            if (n >= 0x80 && n < 0x100) {
                tagRAM[n & 0x7f] = ins == I_pha ? wrote : NONE;
                callmark[n & 0x7f] = ins == I_jsr;
            } else if (n < 0x80) {              /* pha used to write a TIA register */
                uint32_t u = register_use(n);
                if (u) mark_use(wrote, u);
                if (n == 0) set_vsync(w[i]->value);
                if (n == 1) cur_vblank = w[i]->value;
            }
            if (nwatch) check_watch(T_WRITE, n, w[i]->off, w[i]->value, w[i]->cycles);
        }
    }
}

/* Control went from the instruction at `from` to the one at `to`. */
static void transition(int32_t from, uint32_t from_pc, uint8_t op, uint8_t sp, int32_t to, uint32_t to_pc)
{
    int ins = op_table[op][0], mode = op_table[op][1], len = op_len[mode];
    if (from < 0 || to < 0) return;
    if (mode == M_rel) {
        uint32_t next = (from_pc + 2) & 0x1fff;
        branches[from] |= (to_pc & 0x1fff) == next ? 2 : 1;
        return;
    }
    if (ins == I_rts) {
        uint8_t s1 = sp + 1, s2 = sp + 2;
        int m1 = s1 >= 0x80 ? callmark[s1 & 0x7f] : 0, m2 = s2 >= 0x80 ? callmark[s2 & 0x7f] : 0;
        if (m1 == 1 && m2 == 1) return;
        if ((m1 == 2 || m2 == 2) && to >= 3 && image[to - 3] == 0x20) return;
        cdl[to] |= TARGET;
        add_edge(from, to, INDIRECT);
        Tag lo = s1 >= 0x80 ? tagRAM[s1 & 0x7f] : NONE, hi = s2 >= 0x80 ? tagRAM[s2 & 0x7f] : NONE;
        mark_use(lo, U_JUMP); mark_use(hi, U_JUMP);
        if (lo.off[0] >= 0 && hi.off[0] >= 0 && !lo.derived && !hi.derived) {
            uint32_t j[5] = { (uint32_t)from, (uint32_t)lo.off[0], (uint32_t)hi.off[0], (uint32_t)to, 1 };
            jump_set.insert(std::vector<uint32_t>(j, j + 5));
        }
    } else if (mode == M_ind) {
        cdl[to] |= TARGET;
        add_edge(from, to, INDIRECT);
        if (ind_lo.off[0] >= 0 && ind_hi.off[0] >= 0 && !ind_lo.derived && !ind_hi.derived) {
            uint32_t j[5] = { (uint32_t)from, (uint32_t)ind_lo.off[0], (uint32_t)ind_hi.off[0], (uint32_t)to, 0 };
            jump_set.insert(std::vector<uint32_t>(j, j + 5));
        }
    } else if (ins == I_rti || ins == I_brk) {
        cdl[to] |= TARGET;
        add_edge(from, to, INDIRECT);
    } else if (ins == I_jmp || ins == I_jsr) {
        if (file_size > 4096) add_edge(from, to, FAR);
    } else if (to != from + len) {
        add_edge(from, to, FAR);                /* the bank changed under the program (or the PC wrapped) */
    }
}

static int32_t last_off = NOWHERE;
static uint32_t last_pc;
static uint8_t last_op, last_sp;
static bool have_last;

static void on_exec(unsigned pc)
{
    trace_flush();
    last_off = cur_off; last_pc = cur_pc; last_op = cur_op; last_sp = cur_regs[3]; have_last = have_cur;
    M6502 &c = console->system().m6502();
    TIA &t = console->tia();
    cur_pc = pc;
    cur_regs[0] = c.A; cur_regs[1] = c.X; cur_regs[2] = c.Y; cur_regs[3] = c.SP; cur_regs[4] = c.PS();
    uint32_t clk = console->system().cycles() * 3 - t.myClockWhenFrameStarted;
    cur_line = clk / 228; cur_clock = clk % 228;
    nacc = 0;
    have_op = false;
    have_cur = true;
    cur_off = NOWHERE;
}

static void on_read(unsigned address, unsigned value, unsigned flags)
{
    uint32_t cyc = console->system().cycles();
    if (have_cur && !have_op) {
        /* the opcode fetch */
        have_op = true;
        cur_op = value;
        cur_off = cart_offset(address);
        if (cur_off >= 0) {
            cdl[cur_off] |= CODE;
            addrs[cur_off] = address;
            if (counting) counts[cur_off]++;
            int ph;
            if (cur_vsync & 2) ph = P_VSYNC;
            else if (!(cur_vblank & 2)) { ph = P_PICTURE; if (cur_line >= 20) picture_seen = true; }
            else ph = picture_seen ? P_OVERSCAN : P_VBLANK;
            Beat bt = { cur_off, (uint16_t)(cur_line < LINES ? cur_line : LINES - 1), (uint8_t)cur_clock, (uint8_t)ph };
            beats.push_back(bt);
            if (is_e0) {
                CartridgeE0 &e = *(CartridgeE0 *)cartridge;
                uint32_t s = 1u << 31 | e.myCurrentSlice[0] | e.myCurrentSlice[1] << 4 | e.myCurrentSlice[2] << 8;
                uint32_t old = slots[cur_off];
                for (int i = 0; old && i < 3; i++)      /* a window that has held several slices is marked f */
                    if ((old >> i * 4 & 15) != (s >> i * 4 & 15)) s |= 15u << i * 4;
                slots[cur_off] = s;
            }
        }
        if (have_last) transition(last_off, last_pc, last_op, last_sp, cur_off, cur_pc);
        if (nwatch) check_watch(T_EXEC, norm(address, false), cur_off, value, cyc);
        return;
    }
    if (flags == 1) {
        uint32_t d = (address - cur_pc) & 0xffff;
        if (d && d < op_len[op_table[cur_op][1]]) {
            int32_t o = cart_offset(address);
            if (o >= 0) cdl[o] |= OPERAND;
        }
        return;                 /* else the read rts makes before it returns */
    }
    if (nacc < 16) {
        Access &a = acc[nacc++];
        a.addr = address; a.off = cart_offset(address); a.cycles = cyc; a.value = value; a.w = 0; a.flags = flags;
    }
}

static void on_write(unsigned address, unsigned value)
{
    if (nacc < 16) {
        Access &a = acc[nacc++];
        a.addr = address; a.off = cart_offset(address); a.cycles = console->system().cycles(); a.value = value;
        a.w = 1; a.flags = 0;
    }
}

static void trace_frame_start() { picture_seen = false; vsync_cleared = false; beats.clear(); }

/* A frame is regular when it began and ended with the game's own vertical sync and has about the length most
 * frames have. Lines counted in any other (power-on, a restart that clears RAM first) are off by some amount
 * and would blur the ranges, so they are kept apart. */
static void trace_frame_end()
{
    if (!tracing) return;
    uint32_t n = console->tia().myScanlineCountForLastFrame, usual = 262;
    if (n >= LINES) n = LINES - 1;
    if (good_start && vsync_cleared) lengths[n]++;
    for (uint32_t i = 200; i < LINES; i++) if (lengths[i] > lengths[usual]) usual = i;
    bool regular = good_start && vsync_cleared && n + 10 >= usual && n <= usual + 10;
    good_start = vsync_cleared;
    for (size_t i = 0; i < beats.size(); i++) {
        const Beat &t = beats[i];
        Beam &b = (regular ? beams : odd_beams)[t.off];
        b.lines[t.line >> 5] |= 1u << (t.line & 31);
        if (!b.seen) { b.clo = b.chi = t.clock; b.seen = 1; }
        else { if (t.clock < b.clo) b.clo = t.clock; if (t.clock > b.chi) b.chi = t.clock; }
        b.phase |= t.phase;
    }
    beats.clear();
}

/* Call after loading a state: the next instruction did not follow the last one traced. */
extern "C" void rob_trace_break(void)
{
    if (!tracing) return;
    good_start = true;
    have_cur = have_op = have_last = false;
    cur_off = last_off = NOWHERE;
    tagA = tagX = tagY = NONE;
    for (int i = 0; i < 128; i++) { tagRAM[i] = NONE; callmark[i] = 2; }
    cur_vsync = console->tia().myVSYNC; cur_vblank = console->tia().myVBLANK;
}

extern "C" void rob_trace_init(uint32_t event_cap)
{
    uint32_t n = std::max<uint32_t>(file_size, image_size) + 16;
    cdl = (uint8_t *)calloc(n, 1); branches = (uint8_t *)calloc(n, 1);
    reader = (uint32_t *)calloc(n, 4); counts = (uint32_t *)calloc(n, 4);
    uses = (uint32_t *)calloc(n, 4); slots = (uint32_t *)calloc(n, 4);
    addrs = (uint16_t *)calloc(n, 2); beams = (Beam *)calloc(n, sizeof(Beam));
    odd_beams = (Beam *)calloc(n, sizeof(Beam));
    capevents = event_cap;
    events = (REvent *)malloc((size_t)event_cap * sizeof *events);
    tracing = true;
    rob_trace_break();
    rob_on_exec = on_exec; rob_on_read = on_read; rob_on_write = on_write;
}

extern "C" {
uint8_t *rob_trace_cdl(void) { return cdl; }
uint8_t *rob_trace_branches(void) { return branches; }
uint32_t *rob_trace_reader(void) { return reader; }
uint32_t *rob_trace_count(void) { return counts; }
uint32_t *rob_trace_uses(void) { return uses; }
uint32_t *rob_trace_slots(void) { return slots; }
uint16_t *rob_trace_addrs(void) { return addrs; }
Beam *rob_trace_beams(int odd) { return odd ? odd_beams : beams; }
void rob_trace_clear_data(void)
{
    for (uint32_t i = 0; i < file_size; i++) { cdl[i] &= ~DATA; uses[i] = 0; }
}
void rob_trace_counting(int on, int clear)
{
    counting = on;
    if (clear) memset(counts, 0, file_size * 4);
}
uint32_t rob_trace_edges(uint32_t **out)
{
    edge_out.clear();
    for (std::map<std::pair<uint32_t, uint32_t>, uint32_t>::iterator i = edge_map.begin(); i != edge_map.end(); ++i) {
        edge_out.push_back(i->first.first); edge_out.push_back(i->first.second); edge_out.push_back(i->second);
    }
    *out = edge_out.empty() ? 0 : &edge_out[0];
    return edge_out.size() / 3;
}
/* (from, offset of the low byte, of the high byte, target, 1 for rts / 0 for jmp (ind)): dispatches through an
 * address whose two bytes were read from ROM unchanged */
uint32_t rob_trace_jumps(uint32_t **out)
{
    jump_out.clear();
    for (std::set<std::vector<uint32_t> >::iterator i = jump_set.begin(); i != jump_set.end(); ++i)
        jump_out.insert(jump_out.end(), i->begin(), i->end());
    *out = jump_out.empty() ? 0 : &jump_out[0];
    return jump_out.size() / 5;
}
void rob_trace_frame(uint32_t f) { frame_no = f; }
int rob_trace_watch(uint32_t lo, uint32_t hi, int mask, int rom)
{
    if (nwatch == 32) return -1;
    watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch].mask = mask; watch[nwatch].rom = rom;
    return nwatch++;
}
void rob_trace_unwatch(void) { nwatch = 0; }
uint32_t rob_trace_events(REvent **out, uint32_t *lost) { *out = events; *lost = dropped; return nevents; }
void rob_trace_clear_events(void) { nevents = 0; dropped = 0; }
}
