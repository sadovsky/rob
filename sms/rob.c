/* rob's front end and Z80 tracer for Genesis Plus GX in its Master System and
 * Game Gear modes. build_core.sh compiles this file into the core itself, so
 * that running many frames costs no trips through Python.
 *
 * The tracer hangs on the hooks z80-hook.patch adds. ROM addresses are file
 * offsets: the page table of the core says which byte of the cartridge is
 * behind a bus address at that moment, whatever the mapper. It keeps:
 *
 *   cdl[]     one flag byte per ROM byte: CODE (an instruction started here),
 *             DATA (the CPU read it), TARGET (reached by `jp (hl)` or by a
 *             `ret` that did not return to a call site)
 *   reader[]  for each DATA byte, the offset of the first instruction that
 *             read it (NOREADER when that instruction ran from RAM)
 *   edges[]   (from, to, kind): INDIRECT jumps, and FAR direct calls and jumps
 *             from one 16 KB slot into another, which is how the disassembler
 *             learns which bank such a call meant
 *   slots[]   for each 16 KB bank, how often code ran or data was read with
 *             the bank mapped at $0000, $4000 and $8000
 *   count[]   executions per offset, while counting is on
 *   events[]  reads, writes, executions and port accesses inside the watched
 *             ranges, with the instruction and the registers
 *
 * All state is global: one core and one tracer per loaded copy of the library.
 */
#include "shared.h"
#include "../../libretro/libretro-common/include/libretro.h"

extern void (*rob_z80_exec)(unsigned int);
extern void (*rob_z80_int)(unsigned int);
extern void (*rob_z80_mem)(int, unsigned int, unsigned int);

enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4, T_IN = 8, T_OUT = 16 };
enum { CODE = 1, DATA = 2, TARGET = 4 };
enum { INDIRECT = 1, FAR = 2 };
#define NOREADER 0xffffffffu
#define NOWHERE (-1)

typedef struct {
    uint32_t frame, pc, pcoff, addr, value;
    uint8_t type, pad[3];
    uint16_t af, bc, de, hl, ix, iy, sp, pad2;
} Event;

/* ---- front end ---------------------------------------------------------- */
static uint32_t buttons[2], frame, input_frames;
static uint8_t picture[720 * 576 * 4];
static unsigned pic_w, pic_h, pic_bpp = 2;
static int want_video;
static const char *vars[64][2];
static int nvars;
static const char *sysdir = ".";
static struct retro_game_info_ext game;

static void quiet(enum retro_log_level l, const char *f, ...) { (void)l; (void)f; }

static bool env(unsigned cmd, void *data)
{
    int i;
    struct retro_variable *v;
    switch (cmd & 0xffff) {
    case RETRO_ENVIRONMENT_SET_PIXEL_FORMAT:
        pic_bpp = *(int *)data == RETRO_PIXEL_FORMAT_XRGB8888 ? 4 : 2;
        return true;
    case RETRO_ENVIRONMENT_GET_SYSTEM_DIRECTORY:
    case RETRO_ENVIRONMENT_GET_SAVE_DIRECTORY:
        *(const char **)data = sysdir;
        return true;
    case RETRO_ENVIRONMENT_GET_VARIABLE:
        v = data;
        for (i = 0; i < nvars; i++)
            if (!strcmp(vars[i][0], v->key)) { v->value = vars[i][1]; return true; }
        v->value = 0;
        return false;
    case RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE:
        *(bool *)data = false;
        return true;
    case RETRO_ENVIRONMENT_GET_INPUT_BITMASKS & 0xffff:
        return true;
    case RETRO_ENVIRONMENT_GET_GAME_INFO_EXT:
        *(const struct retro_game_info_ext **)data = &game;
        return true;
    case RETRO_ENVIRONMENT_GET_LOG_INTERFACE:
        ((struct retro_log_callback *)data)->log = quiet;
        return true;
    }
    return false;
}

static void video(const void *d, unsigned w, unsigned h, size_t pitch)
{
    unsigned y;
    if (!want_video || !d || (size_t)w * h * pic_bpp > sizeof picture) return;
    pic_w = w; pic_h = h;
    for (y = 0; y < h; y++)
        memcpy(picture + y * w * pic_bpp, (const uint8_t *)d + y * pitch, w * pic_bpp);
}
static void audio1(int16_t l, int16_t r) { (void)l; (void)r; }
static size_t audio(const int16_t *d, size_t n) { (void)d; return n; }
static void poll(void) { }
/* our bits: U=1 D=2 L=4 R=8 button1=10 button2=20 pause/start=40 */
static int16_t pad_state(unsigned port, unsigned dev, unsigned idx, unsigned id)
{
    static const uint8_t bit[16] = { 0x10, 0, 0, 0x40, 1, 2, 4, 8, 0x20 };
    int i, m = 0;
    (void)idx;
    if (port > 1 || (dev & 0xff) != RETRO_DEVICE_JOYPAD) return 0;
    if (id != RETRO_DEVICE_ID_JOYPAD_MASK) return id < 16 && (buttons[port] & bit[id]) ? 1 : 0;
    for (i = 0; i < 9; i++) if (buttons[port] & bit[i]) m |= 1 << i;
    return m;
}

void rob_var(const char *key, const char *value)
{
    if (nvars < 64) { vars[nvars][0] = strdup(key); vars[nvars][1] = strdup(value); nvars++; }
}

int rob_open(const char *path, const void *data, uint32_t size, const char *dir)
{
    struct retro_game_info g;
    memset(&g, 0, sizeof g);
    sysdir = strdup(dir);
    retro_set_environment(env);
    retro_set_video_refresh(video);
    retro_set_audio_sample(audio1);
    retro_set_audio_sample_batch(audio);
    retro_set_input_poll(poll);
    retro_set_input_state(pad_state);
    retro_init();
    g.path = path; g.data = data; g.size = size;
    game.full_path = strdup(path); game.dir = sysdir; game.name = "game"; game.ext = strdup(strrchr(path, '.') + 1);
    game.data = data; game.size = size;
    if (!retro_load_game(&g)) return 0;             /* reads the ROM from `game` */
    retro_set_controller_port_device(0, RETRO_DEVICE_SUBCLASS(RETRO_DEVICE_JOYPAD, 2));     /* 2-button pads */
    retro_set_controller_port_device(1, RETRO_DEVICE_SUBCLASS(RETRO_DEVICE_JOYPAD, 2));
    return system_hw;
}

void rob_run(uint32_t p1, uint32_t p2, uint32_t frames)
{
    buttons[0] = p1; buttons[1] = p2;
    while (frames--) { retro_run(); frame++; }
}
void rob_set_frame(uint32_t f) { frame = f; }
void rob_video(int on) { want_video = on; }
uint8_t *rob_picture(unsigned *w, unsigned *h, unsigned *bpp) { *w = pic_w; *h = pic_h; *bpp = pic_bpp; return picture; }
int rob_mapper(void) { return z80_writemem ? system_hw : 0; }
void *rob_area(int which)
{
    switch (which) {
    case 0: return work_ram;
    case 1: return vram;
    case 2: return cram;
    case 3: return reg;
    case 4: return sram.sram;
    }
    return 0;
}

/* ---- tracer -------------------------------------------------------------- */
static uint32_t romsize;
static uint8_t *cdl;
static uint32_t *reader, *count;
static uint32_t (*slots)[4];
static int counting;
static int32_t prev_off, cur_off;       /* file offset, or NOWHERE outside the cartridge */
static uint32_t cur_pc, prev_pc;

/* stack pointers left by interrupts still being served, so that the `ret`
 * ending a handler is not taken for a jump. Saved with states. */
static struct { int32_t n; uint32_t sp[8]; } ints;
extern uint8 pause_b;                   /* Pause was held: decides whether a press is a new one */

static uint32_t (*edges)[3];
static uint32_t nedges, capedges, *edge_hash, edge_hash_size;
static struct { uint32_t lo, hi; int mask; } watch[32];
static int nwatch;
static Event *events;
static uint32_t nevents, capevents, dropped;

static int32_t rom_off(uint32_t a)
{
    int64_t d = &z80_readmap[a >> 10][a & 0x3ff] - cart.rom;
    return d >= 0 && d < (int64_t)romsize ? (int32_t)d : NOWHERE;
}

static uint32_t edge_slot(uint32_t from, uint32_t to)
{
    return ((from * 2654435761u) ^ (to * 40503u)) & (edge_hash_size - 1);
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

static void check_watch(int type, uint32_t addr, uint32_t value)
{
    int i;
    Event *e;
    for (i = 0; i < nwatch; i++)
        if ((watch[i].mask & type) && addr >= watch[i].lo && addr <= watch[i].hi) break;
    if (i == nwatch) return;
    if (nevents == capevents) { dropped++; return; }
    e = &events[nevents++];
    e->frame = frame; e->pc = cur_pc; e->pcoff = (uint32_t)cur_off; e->addr = addr; e->value = value; e->type = type;
    e->af = Z80.af.w.l; e->bc = Z80.bc.w.l; e->de = Z80.de.w.l; e->hl = Z80.hl.w.l;
    e->ix = Z80.ix.w.l; e->iy = Z80.iy.w.l; e->sp = Z80.sp.w.l;
}

static int after_call(uint32_t off)
{
    const uint8_t *rom = cart.rom;
    if (off >= 3 && (rom[off - 3] == 0xcd || (rom[off - 3] & 0xc7) == 0xc4)) return 1;
    return off >= 1 && (rom[off - 1] & 0xc7) == 0xc7;       /* rst */
}

/* The instruction at prev_off has run and control is now at cur_off. */
static void transition(void)
{
    const uint8_t *rom = cart.rom;
    uint32_t from = prev_off, to = cur_off, target;
    uint8_t op, op2;
    int ret;
    if (prev_off < 0) return;
    op = rom[from];
    op2 = from + 1 < romsize ? rom[from + 1] : 0;
    ret = op == 0xc9 || (op & 0xc7) == 0xc0 || (op == 0xed && (op2 & 0xc7) == 0x45);
    if (ret && cur_pc != prev_pc + 1 && ints.n && ints.sp[ints.n - 1] == ((Z80.sp.w.l - 2) & 0xffff)) {
        ints.n--;                                           /* back from an interrupt */
        return;
    }
    if (cur_off < 0) return;
    if (op == 0xe9 || ((op == 0xdd || op == 0xfd) && op2 == 0xe9)) {
        cdl[to] |= TARGET;
        add_edge(from, to, INDIRECT);
    } else if (ret) {
        if (cur_pc != prev_pc + 1 && !after_call(to)) {     /* ret used as a jump */
            cdl[to] |= TARGET;
            add_edge(from, to, INDIRECT);
        }
    } else if (from + 2 < romsize && (op == 0xc3 || op == 0xcd || (op & 0xc7) == 0xc2 || (op & 0xc7) == 0xc4)) {
        target = op2 | rom[from + 2] << 8;
        if (target == cur_pc && target >= 0x4000 && target < 0xc000 && target >> 14 != prev_pc >> 14)
            add_edge(from, to, FAR);
    }
}

static void on_exec(unsigned int pc)
{
    prev_off = cur_off; prev_pc = cur_pc;
    cur_pc = pc & 0xffff;
    cur_off = rom_off(cur_pc);
    transition();
    if (cur_off >= 0) {
        cdl[cur_off] |= CODE;
        if (cur_pc < 0xc000) slots[cur_off >> 14][cur_pc >> 14]++;
        if (counting) count[cur_off]++;
    }
    if (nwatch) check_watch(T_EXEC, cur_pc, cur_off >= 0 ? cart.rom[cur_off] : 0);
}

static void on_int(unsigned int vector)
{
    (void)vector;
    cur_off = NOWHERE;                  /* the handler did not follow from the last instruction */
    while (ints.n && ints.sp[ints.n - 1] <= Z80.sp.w.l) ints.n--;     /* handlers that never returned */
    if (ints.n < 8) ints.sp[ints.n++] = Z80.sp.w.l;
}

static void on_mem(int type, unsigned int addr, unsigned int value)
{
    int32_t off;
    addr &= 0xffff;
    if (type == T_READ && addr < 0xc000 && (off = rom_off(addr)) >= 0) {
        if (!(cdl[off] & DATA)) {
            cdl[off] |= DATA;
            reader[off] = cur_off < 0 ? NOREADER : (uint32_t)cur_off;
        }
        slots[off >> 14][addr >> 14]++;
    }
    if (nwatch) check_watch(type, addr, value);
}

/* A state is what the core saves, then what it leaves out: the interrupts being
 * served, whether Pause was held, the last opcode fetched and the save RAM. */
#define AUX (sizeof ints + 4 + 0x8000)
uint32_t rob_state_max(void) { return STATE_SIZE + AUX; }
uint32_t rob_state_save(uint8_t *p)
{
    uint32_t n = state_save(p);
    memcpy(p + n, &ints, sizeof ints); n += sizeof ints;
    p[n] = pause_b; p[n + 1] = z80_last_fetch; p[n + 2] = p[n + 3] = 0; n += 4;
    memcpy(p + n, sram.sram, 0x8000);
    return n + 0x8000;
}
int rob_state_load(const uint8_t *p, uint32_t size)
{
    uint32_t n = size - AUX;
    if (size <= AUX || !state_load((uint8_t *)p)) return 0;
    memcpy(&ints, p + n, sizeof ints); n += sizeof ints;
    pause_b = p[n]; z80_last_fetch = p[n + 1]; n += 4;
    memcpy(sram.sram, p + n, 0x8000);
    cur_off = NOWHERE;
    return 1;
}

void rob_trace_init(uint32_t size, uint32_t event_cap)
{
    romsize = size;
    cdl = calloc(size + 4, 1);
    reader = calloc(size + 4, sizeof *reader);
    count = calloc(size + 4, sizeof *count);
    slots = calloc((size >> 14) + 1, sizeof *slots);
    capevents = event_cap;
    events = malloc((size_t)event_cap * sizeof *events);
    prev_off = cur_off = NOWHERE;
    rob_z80_exec = on_exec;
    rob_z80_int = on_int;
    rob_z80_mem = on_mem;
}
/* After loading a state or resetting: the next instruction did not follow the last one traced. */
void rob_trace_break(void) { cur_off = NOWHERE; }
uint8_t *rob_trace_cdl(void) { return cdl; }
uint32_t *rob_trace_reader(void) { return reader; }
uint32_t *rob_trace_slots(void) { return (uint32_t *)slots; }
uint32_t *rob_trace_count(void) { return count; }
void rob_trace_clear_data(void) { uint32_t i; for (i = 0; i < romsize; i++) cdl[i] &= ~DATA; }
void rob_trace_counting(int on, int clear)
{
    counting = on;
    if (clear) memset(count, 0, (romsize + 4) * sizeof *count);
}
uint32_t rob_trace_covered(void)
{
    uint32_t i, n = 0;
    for (i = 0; i < romsize; i++) n += cdl[i] & CODE;
    return n;
}
uint32_t rob_trace_edges(uint32_t **out) { *out = (uint32_t *)edges; return nedges; }
int rob_trace_watch(uint32_t lo, uint32_t hi, int mask)
{
    if (nwatch == 32) return -1;
    watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch].mask = mask;
    return nwatch++;
}
void rob_trace_unwatch(void) { nwatch = 0; }
uint32_t rob_trace_events(Event **out, uint32_t *lost) { *out = events; *lost = dropped; return nevents; }
void rob_trace_clear_events(void) { nevents = 0; dropped = 0; }
