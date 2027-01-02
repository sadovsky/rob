/* A libretro face for the Genesis core of an older BizHawk (waterbox/gpgx), so that
 * retro.py plays movies made in that version. The core is started and stepped by
 * BizHawk's own cinterface.c, with the settings GPGX.cs gives it; this file only
 * carries the ROM, the pads and the picture between the two, and adds the tracing
 * exports of gpgx-bizhawk.patch.
 *
 * States are a copy of the library's whole writable data, so nothing is left out,
 * but they hold addresses: they are good only inside the process that made them.
 */
#define _GNU_SOURCE
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "shared.h"
#include "emulibc.h"

#define EX __attribute__((visibility("default"))) __attribute__((used))

/* ---- what the waterbox gives a core ---- */
void *alloc_sealed(size_t n) { return calloc(1, n); }
void *alloc_invisible(size_t n) { return calloc(1, n); }
void *alloc_plain(size_t n) { return calloc(1, n); }
void _debug_puts(const char *s) { (void)s; }

/* ---- the hook of trace.c ---- */
void (*rob_cpu_hook)(int type, int width, unsigned int addr, unsigned int value);
EX void set_cpu_hook(void *f) { rob_cpu_hook = f; }
void (*rob_chip)(int who, int port, unsigned int cycles, unsigned int value);
static void (*frame_end)(unsigned int cycles);
EX void rob_set_chip_hooks(void *chip, void *end) { rob_chip = chip; frame_end = end; }

/* ---- cinterface.c ---- */
#ifdef ROB_OLD_INIT                        /* up to BizHawk 2.4.2 */
struct InitSettings { uint8_t Filter; uint16_t LowPassRange; int16_t LowFreq, HighFreq, LowGain, MidGain, HighGain; uint32_t BackdropColor; };
int gpgx_init(const char *ext, int (*load)(const char *, unsigned char *, int), int sixbutton, char a, char b, int region, struct InitSettings *s);
#else
struct InitSettings { uint32_t BackdropColor; int Region; uint16_t LowPassRange; int16_t LowFreq, HighFreq, LowGain, MidGain, HighGain;
                      uint8_t Filter; char InputSystemA, InputSystemB, SixButton, ForceSram; };
int gpgx_init(const char *ext, int (*load)(const char *, unsigned char *, int), struct InitSettings *s);
#endif
void gpgx_advance(void);
void gpgx_reset(int hard);
int gpgx_put_control(t_input *src, int bytes);
void gpgx_get_video(int *w, int *h, int *pitch, void **buffer);
void gpgx_invalidate_pattern_cache(void);
void *gpgx_get_sram(int *size);
void gpgx_set_input_callback(void (*fecb)(void));

/* ---- libretro ---- */
typedef struct { const char *key, *value; } Var;
typedef struct { const char *path; const void *data; size_t size; const char *meta; } Game;
static int (*env_cb)(unsigned, void *);
static void (*video_cb)(const void *, unsigned, unsigned, size_t);
static void (*poll_cb)(void);
static int16_t (*state_cb)(unsigned, unsigned, unsigned, unsigned);
static const uint8_t *rom_data;
static size_t rom_len;
static int six[2], started, lagged;
static char *seg;
static size_t seg_len;

EX void retro_set_environment(void *f) { env_cb = f; }
EX void retro_set_video_refresh(void *f) { video_cb = f; }
EX void retro_set_audio_sample(void *f) { (void)f; }
EX void retro_set_audio_sample_batch(void *f) { (void)f; }
EX void retro_set_input_poll(void *f) { poll_cb = f; }
EX void retro_set_input_state(void *f) { state_cb = f; }
EX void retro_init(void) { int fmt = 1; env_cb(10, &fmt); }

static int load_file(const char *name, unsigned char *buf, int max)
{
    if (strcmp(name, "PRIMARY_ROM") || (int)rom_len > max) return 0;
    memcpy(buf, rom_data, rom_len);
    return rom_len;
}

static void polled(void) { lagged = 0; }

static int find_segment(struct dl_phdr_info *info, size_t size, void *me)
{
    int i, found = 0;
    (void)size;
    for (i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        char *lo = (char *)info->dlpi_addr + p->p_vaddr;
        if (p->p_type == PT_LOAD && (p->p_flags & PF_W) && (char *)me >= lo && (char *)me < lo + p->p_memsz) {
            seg = lo; seg_len = p->p_memsz;
            found = 1;
        }
    }
    /* the linker's own tables at the front are read-only once the library is loaded */
    for (i = 0; found && i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        char *end = (char *)info->dlpi_addr + p->p_vaddr + p->p_memsz;
        if (p->p_type == PT_GNU_RELRO && end > seg && end < seg + seg_len) { seg_len -= end - seg; seg = end; }
    }
    return found;
}

/* the pads are known only after the game is "loaded": start at the first call that needs the core */
static int start(void)
{
    struct InitSettings s;
    Var v = { "genesis_plus_gx_region_detect", 0 };
    int region = 0, ok;
    if (started) return 1;
    if (env_cb(15, &v) && v.value)
        region = !strcmp(v.value, "ntsc-u") ? 1 : !strcmp(v.value, "pal") ? 2 : !strcmp(v.value, "ntsc-j") ? 3 : 0;
    memset(&s, 0, sizeof s);
    s.Filter = 1; s.LowPassRange = 0x6666; s.LowFreq = 880; s.HighFreq = 5000;
    s.BackdropColor = 0xffff00ff;
#ifdef ROB_OLD_INIT
    s.LowGain = s.MidGain = s.HighGain = 1;
    ok = gpgx_init("GEN", load_file, six[0], SYSTEM_MD_GAMEPAD, SYSTEM_MD_GAMEPAD, region, &s);
#else
    s.LowGain = s.MidGain = s.HighGain = 100;
    s.Region = region; s.SixButton = six[0]; s.InputSystemA = s.InputSystemB = SYSTEM_MD_GAMEPAD;
    ok = gpgx_init("GEN", load_file, &s);
#endif
    gpgx_set_input_callback(polled);
    started = ok;
    dl_iterate_phdr(find_segment, &started);
    return ok;
}

EX uint8_t retro_load_game(const Game *g) { rom_data = g->data; rom_len = g->size; return 1; }
EX void retro_set_controller_port_device(unsigned port, unsigned dev) { if (port < 2) six[port] = dev == 513; }

EX void retro_run(void)
{
    /* RetroPad ids of retro.py's buttons, from Genesis Plus GX's libretro front end: Y A, B B, A C, L X, X Y, R Z, SELECT Mode */
    static const struct { int id, key; } map[12] = {
        { 4, INPUT_UP }, { 5, INPUT_DOWN }, { 6, INPUT_LEFT }, { 7, INPUT_RIGHT }, { 1, INPUT_A }, { 0, INPUT_B },
        { 8, INPUT_C }, { 3, INPUT_START }, { 10, INPUT_X }, { 9, INPUT_Y }, { 11, INPUT_Z }, { 2, INPUT_MODE } };
    int port, i, w, h, pitch;
    void *buf;
    if (!start()) return;
    poll_cb();
    for (port = 0; port < 2; port++) {
        int v = 0, m = state_cb(port, 1, 0, 256);
        for (i = 0; i < (six[0] ? 12 : 8); i++)
            if (m >> map[i].id & 1) v |= map[i].key;
        input.pad[port * 4] = v;                    /* the second port's first device is number 4 */
    }
    lagged = 1;
    gpgx_advance();
    if (frame_end) frame_end(lines_per_frame * MCYCLES_PER_LINE);
    gpgx_get_video(&w, &h, &pitch, &buf);
    video_cb(buf, w, h, pitch);
}
EX int rob_lag(void) { return lagged; }             /* did the last frame pass without the game reading a pad? */

EX void retro_reset(void) { if (start()) gpgx_reset(0); }
EX void rob_power(void) { if (start()) gpgx_reset(1); }

EX size_t retro_serialize_size(void) { start(); return seg_len; }
EX uint8_t retro_serialize(void *out, size_t n) { if (n < seg_len) return 0; memcpy(out, seg, seg_len); return 1; }
EX uint8_t retro_unserialize(const void *in, size_t n)
{
    void (*hook)(int, int, unsigned, unsigned) = rob_cpu_hook;
    if (n < seg_len) return 0;
    memcpy(seg, in, seg_len);
    rob_cpu_hook = hook;
    gpgx_invalidate_pattern_cache();
    return 1;
}
EX void *retro_get_memory_data(unsigned id) { start(); return id == 2 ? work_ram : id == 0 && sram.on ? sram.sram : 0; }
EX size_t retro_get_memory_size(unsigned id)
{
    int n = 0;
    start();
    if (id == 2) return 0x10000;
    if (id == 0 && sram.on) gpgx_get_sram(&n);
    return n;
}

/* ---- registers and memory areas for retro.py ---- */
EX void rob_m68k_regs(unsigned int *out)
{
    int i;
    for (i = 0; i < 16; i++) out[i] = m68k.dar[i];
    out[16] = m68k.pc;
    out[17] = m68k_get_reg(M68K_REG_SR);
}
EX void rob_m68k_set_reg(int i, unsigned int v)
{
    if (i < 16) m68k.dar[i] = v;
    else if (i == 16) m68k_set_reg(M68K_REG_PC, v);
    else if (i == 17) m68k_set_reg(M68K_REG_SR, v);
}
EX void *rob_ptr(int which)
{
    switch (which) {
        case 0: return work_ram;
        case 1: return vram;
        case 2: return cram;
        case 3: return vsram;
        case 4: return reg;
        case 5: return zram;
        case 6: return sram.sram;
        case 7: return cart.rom;
    }
    return 0;
}
