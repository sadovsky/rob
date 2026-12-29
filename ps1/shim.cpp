/* Runs BizHawk's Nymashock core (Mednafen PSX) as a plain Linux library.
 *
 * BizHawk builds this core for its own sandbox ("waterbox"). Here the same
 * sources are compiled natively and this file stands in for the sandbox and
 * for the C# front end: memory, settings, the disc, controllers, states.
 *
 * Exact states: everything the core can change lives in two places, the arena
 * below (all malloc/new of the core) and the library's own writable data. A
 * state is a copy of both. Both sit at fixed addresses, so a state file is good
 * in any process that loads the same build of the library.
 * Things that belong to the process and not to the machine (file handles, the
 * picture and sound buffers, hooks) are in `host`, outside of both.
 */
#include <src/types.h>
#include <src/mednafen.h>
#include <src/psx/psx.h>
#include <src/psx/spu.h>
#include <src/psx/frontio.h>
#include "nyma.h"
#include <emulibc.h>
#include <waterboxcore.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>
#include <new>

using namespace Mednafen;
using namespace MDFN_IEN_PSX;

#define API extern "C" __attribute__((visibility("default"))) __attribute__((used))

/* ---- the arena ---- */

static uint8_t *const ARENA = (uint8_t *)0x100000000000ull;
enum : size_t { ARENA_SIZE = 256u << 20, HDR = 16 };
struct Arena { size_t top; void *freelist[48]; };      /* sits at the start of the arena */
#define A ((Arena *)ARENA)

static void arena_init()
{
    static bool done;
    if (done) return;
    done = true;
    if (mmap(ARENA, ARENA_SIZE, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) != ARENA)
        abort();
    A->top = (sizeof(Arena) + 63) & ~(size_t)63;
}

static int size_class(size_t n) { int c = 5; while (((size_t)1 << c) < n + HDR) c++; return c; }

extern "C" {
void *__real_malloc(size_t); void __real_free(void *); void *__real_realloc(void *, size_t);

void *__wrap_malloc(size_t n)
{
    arena_init();
    int c = size_class(n);
    uint8_t *p = (uint8_t *)A->freelist[c];
    if (p)
        A->freelist[c] = *(void **)(p + HDR);
    else {
        /* big blocks take only what they need; they are never freed in practice */
        size_t want = c >= 16 ? (n + HDR + 63) & ~(size_t)63 : (size_t)1 << c;
        if (A->top + want > ARENA_SIZE) abort();
        p = ARENA + A->top;
        A->top += want;
        ((uint32_t *)p)[1] = (uint32_t)(want - HDR);
    }
    ((uint32_t *)p)[0] = c;
    return p + HDR;
}
static bool ours(void *p) { return (uint8_t *)p >= ARENA && (uint8_t *)p < ARENA + ARENA_SIZE; }
void __wrap_free(void *q)
{
    if (!q) return;
    if (!ours(q)) { __real_free(q); return; }
    uint8_t *p = (uint8_t *)q - HDR;
    int c = ((uint32_t *)p)[0];
    if (c >= 16) return;                    /* sizes in one class differ: leave it */
    *(void **)q = A->freelist[c];
    A->freelist[c] = p;
}
void *__wrap_calloc(size_t a, size_t b) { void *p = __wrap_malloc(a * b); memset(p, 0, a * b); return p; }
void *__wrap_realloc(void *q, size_t n)
{
    if (!q) return __wrap_malloc(n);
    if (!ours(q)) return __real_realloc(q, n);
    size_t have = ((uint32_t *)((uint8_t *)q - HDR))[1];
    if (n <= have) return q;
    void *p = __wrap_malloc(n);
    memcpy(p, q, have);
    __wrap_free(q);
    return p;
}
int __wrap_posix_memalign(void **out, size_t al, size_t n)
{
    uintptr_t p = (uintptr_t)__wrap_calloc(1, n + al);
    *out = (void *)((p + al - 1) & ~(uintptr_t)(al - 1));   /* never freed */
    return 0;
}
void *alloc_sealed(size_t n) { return __wrap_calloc(1, n); }
void *alloc_plain(size_t n) { return __wrap_calloc(1, n); }
void *alloc_invisible(size_t n)
{
    /* not part of a state, but at the same address in every process */
    static uint8_t *next = (uint8_t *)0x110000000000ull;
    void *p = mmap(next, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != next) abort();
    next += (n + 0x1fffff) & ~(size_t)0x1fffff;
    return p;
}
void _debug_puts(const char *s) { fputs(s, stderr); }
}

void *operator new(size_t n) { return __wrap_calloc(1, n); }
void *operator new[](size_t n) { return __wrap_calloc(1, n); }
void operator delete(void *p) noexcept { __wrap_free(p); }
void operator delete[](void *p) noexcept { __wrap_free(p); }
void operator delete(void *p, size_t) noexcept { __wrap_free(p); }
void operator delete[](void *p, size_t) noexcept { __wrap_free(p); }

/* ---- what belongs to the process ---- */

struct Run {                    /* a stretch of sectors of the disc */
    int32_t lba, count;         /* where, how many */
    int32_t fd;                 /* the image file, -1 for a gap that is made up */
    int32_t data;               /* 1: a data track, 0: audio */
    int64_t offset;             /* into the file */
    int32_t track, index, control, rel;     /* subchannel Q: rel = the first sector's time in the track */
};
struct Host {
    Run runs[256];
    int nruns, leadout, leadout_control, tracks_first, tracks_last, disc_type;
    int32_t toc[101][4];
    uint32_t *video;
    int16_t *sound;
    char settings[64][2][256];
    int nsettings;
    int sectors_read;
};
static Host *host;
static void *data_lo;           /* the library's writable segment, after what the loader wrote */
static size_t data_len;

extern "C" {
extern void (*rob_exec_hook)(const uint32 *, uint32, uint32, unsigned, int32);
extern void (*rob_dma_hook)(unsigned, uint32, uint32, int32, int32);
void PreInit(); bool InitCd(int); void SetFrontendSettingQuery(void (*)(const char *, char *));
void SetFrontendFirmwareNotify(void (*)(const char *)); void SetInputDevices(const char **);
void GetMemoryAreas(MemoryArea *);
struct NymaTOC { int32_t FirstTrack, LastTrack, DiskType; int32_t Tracks[101][4]; };
void SetCDCallbacks(void (*)(int, NymaTOC *), void (*)(int, int, uint8 *));
}
struct MyFrameInfo : public FrameInfo {
    int32_t BizhawkFlags, Command;
    uint8_t *InputPortData;
    int64_t FrontendTime;
    int32_t DiskIndex;
};
extern "C" void FrameAdvance(MyFrameInfo &);
namespace MDFN_IEN_PSX { extern PS_GPU GPU; extern FrontIO *FIO; extern MultiAccessSizeMem<512 * 1024, false> *BIOSROM; }

static void set_setting(const char *k, const char *v)
{
    int i;
    for (i = 0; i < host->nsettings; i++) if (!strcmp(host->settings[i][0], k)) break;
    if (i == 64) abort();
    if (i == host->nsettings) host->nsettings++;
    snprintf(host->settings[i][0], 256, "%s", k);
    snprintf(host->settings[i][1], 256, "%s", v);
}
static void query(const char *name, char *dest)
{
    memset(dest, 0, 256);
    for (int i = 0; i < host->nsettings; i++)
        if (!strcmp(host->settings[i][0], name)) { strcpy(dest, host->settings[i][1]); return; }
    for (auto s = MDFNGameInfo->Settings; s->name; s++)
        if (!strcmp(s->name, name)) { snprintf(dest, 256, "%s", s->default_value ? s->default_value : ""); return; }
    fprintf(stderr, "unknown setting %s\n", name);
}

/* ---- the disc, sector for sector as BizHawk's DiscSystem hands it over ---- */

static uint8_t bcd(int n) { return (uint8_t)(n / 10 << 4 | n % 10); }
static void msf(uint8_t *d, int n) { if (n < 0) n = -n; d[0] = bcd(n / 4500); d[1] = bcd(n / 75 % 60); d[2] = bcd(n % 75); }

static void subcode(uint8_t *d, int control, int track, int index, int rel, int abs, bool pause)
{
    uint8_t q[12] = { (uint8_t)(1 | control << 4), (uint8_t)track, (uint8_t)index };
    uint16_t crc = 0;
    msf(q + 3, rel); q[6] = 0; msf(q + 7, abs);
    for (int i = 0; i < 10; i++) {
        crc ^= q[i] << 8;
        for (int b = 0; b < 8; b++) crc = crc & 0x8000 ? crc << 1 ^ 0x1021 : crc << 1;
    }
    q[10] = ~(crc >> 8); q[11] = ~crc;
    for (int i = 0; i < 96; i++)
        d[i] = (pause ? 0x80 : 0) | (q[i >> 3] >> (7 - (i & 7)) & 1) << 6;
}
static uint32_t edc(const uint8_t *p, int n)
{
    uint32_t e = 0;
    while (n--) { e ^= *p++; for (int b = 0; b < 8; b++) e = e & 1 ? e >> 1 ^ 0xD8018001u : e >> 1; }
    return e;
}
static void gap(uint8_t *d, int lba, bool data)
{
    memset(d, 0, 2352);
    if (!data) return;
    d[18] = d[22] = 0x20;
    memset(d + 1, 0xFF, 10);
    msf(d + 12, lba + 150); d[15] = 2;
    uint32_t e = edc(d + 16, 2332);
    memcpy(d + 2348, &e, 4);
}
static void read_sector(int, int lba, uint8 *d)
{
    host->sectors_read++;
    if (lba >= host->leadout) {
        gap(d, lba, host->leadout_control & 4);
        subcode(d + 2352, host->leadout_control, 0xAA, 1, lba - host->leadout, lba, true);
        return;
    }
    for (int i = 0; i < host->nruns; i++) {
        Run *r = &host->runs[i];
        int n = lba - r->lba;
        if (n < 0 || n >= r->count) continue;
        if (r->fd < 0) gap(d, lba, r->data);
        else {
            memset(d, 0, 2352);
            if (pread(r->fd, d, 2352, r->offset + (int64_t)n * 2352) < 0) memset(d, 0, 2352);
        }
        subcode(d + 2352, r->control, bcd(r->track), bcd(r->index), r->rel + n, lba + 150, r->index == 0);
        return;
    }
    memset(d, 0, 2448);
}
static void read_toc(int, NymaTOC *t)
{
    t->FirstTrack = host->tracks_first; t->LastTrack = host->tracks_last; t->DiskType = host->disc_type;
    memcpy(t->Tracks, host->toc, sizeof host->toc);
}

/* ---- what lab.py and friends call ---- */

static int find_data(struct dl_phdr_info *in, size_t, void *)
{
    uintptr_t me = (uintptr_t)&data_lo, relro = 0;
    for (int i = 0; i < in->dlpi_phnum; i++)
        if (in->dlpi_phdr[i].p_type == PT_GNU_RELRO)
            relro = in->dlpi_addr + in->dlpi_phdr[i].p_vaddr + in->dlpi_phdr[i].p_memsz;
    for (int i = 0; i < in->dlpi_phnum; i++) {
        auto &p = in->dlpi_phdr[i];
        uintptr_t lo = in->dlpi_addr + p.p_vaddr, hi = lo + p.p_memsz;
        if (p.p_type != PT_LOAD || me < lo || me >= hi) continue;
        if (relro > lo && relro <= hi) lo = relro;
        data_lo = (void *)lo;
        data_len = hi - lo;
        return 1;
    }
    return 0;
}

/* runs: nruns rows of 9 int64 in the order of struct Run; toc: 101 rows of adr, control, lba, valid */
API int psx_init(const char *const *settings, const int64_t *runs, int nruns, const int32_t *toc,
                 int first, int last, int disc_type, int leadout, int leadout_control, const char *const *devices)
{
    host = (Host *)alloc_invisible(sizeof(Host));
    for (int i = 0; settings[i]; i += 2) set_setting(settings[i], settings[i + 1]);
    for (int i = 0; i < nruns; i++, runs += 9)
        host->runs[i] = { (int32_t)runs[0], (int32_t)runs[1], (int32_t)runs[2], (int32_t)runs[3], runs[4],
                          (int32_t)runs[5], (int32_t)runs[6], (int32_t)runs[7], (int32_t)runs[8] };
    host->nruns = nruns; host->leadout = leadout; host->leadout_control = leadout_control;
    host->tracks_first = first; host->tracks_last = last; host->disc_type = disc_type;
    memcpy(host->toc, toc, sizeof host->toc);
    PreInit();
    SetFrontendFirmwareNotify([](const char *) {});
    SetFrontendSettingQuery(query);
    SetCDCallbacks(read_toc, read_sector);
    if (!InitCd(1)) return 0;
    host->video = (uint32_t *)alloc_invisible(MDFNGameInfo->fb_width * MDFNGameInfo->fb_height * 4);
    host->sound = (int16_t *)alloc_invisible(22050 * 4);
    SetInputDevices((const char **)devices);
    dl_iterate_phdr(find_data, 0);
    return 1;
}

/* out: width, height, samples, lagged, cycles (low, high) */
API void psx_frame(const uint8_t *input, int render, int command, int flags, int disk, int32_t *out)
{
    MyFrameInfo f;
    memset((void *)&f, 0, sizeof f);
    f.VideoBuffer = host->video; f.SoundBuffer = host->sound;
    f.BizhawkFlags = (render ? 0 : 1) | flags;
    f.Command = command;
    f.InputPortData = (uint8_t *)input;
    f.FrontendTime = 1262304000;
    f.DiskIndex = disk;
    FrameAdvance(f);
    out[0] = f.Width; out[1] = f.Height; out[2] = f.Samples; out[3] = f.Lagged;
    memcpy(out + 4, &f.Cycles, 8);
}
API const uint32_t *psx_video() { return host->video; }
API const int16_t *psx_sound() { return host->sound; }
API int psx_sectors_read() { return host->sectors_read; }

/* Text: one line an input of the device in PORT: setting name, name, type, bit offset, bit size, the two ends of an axis. */
API int psx_inputs(int port, const char *device, char *out, int size)
{
    int n = 0, bytes = 0;
    for (auto &d : MDFNGameInfo->PortInfo[port].DeviceInfo)
        if (!strcmp(d.ShortName, device)) {
            bytes = d.IDII.InputByteSize;
            for (auto &i : d.IDII) {
                bool ax = i.Type == IDIT_AXIS;
                n += snprintf(out + n, size - n, "%s\t%s\t%d\t%d\t%d\t%s\t%s\n", i.SettingName ? i.SettingName : "",
                              i.Name ? i.Name : "", (int)i.Type, i.BitOffset, i.BitSize,
                              ax ? i.Axis.sname_dir[0] : "", ax ? i.Axis.sname_dir[1] : "");
            }
        }
    return bytes;
}

API void *psx_memory(const char *name, int64_t *size)
{
    MemoryArea m[32];
    memset(m, 0, sizeof m);
    GetMemoryAreas(m);
    for (int i = 0; m[i].Name; i++)
        if (!strcmp(m[i].Name, name)) { *size = m[i].Size; return m[i].Data; }
    return 0;
}

/* 0-31 the registers, 32 LO, 33 HI, 34 PC, 35 next PC, 36 SR, 37 CAUSE, 38 EPC, 39 the pending load's register (32: none), 40 its value */
API void psx_regs(uint32_t *r)
{
    memcpy(r, CPU->GPR, 32 * 4);
    r[0] = 0; r[32] = CPU->LO; r[33] = CPU->HI; r[34] = CPU->BACKED_PC; r[35] = CPU->BACKED_new_PC;
    r[36] = CPU->CP0.SR; r[37] = CPU->CP0.CAUSE; r[38] = CPU->CP0.EPC; r[39] = CPU->BACKED_LDWhich; r[40] = CPU->BACKED_LDValue;
}

API void psx_hooks(void *exec, void *dma)
{
    rob_exec_hook = (decltype(rob_exec_hook))exec;
    rob_dma_hook = (decltype(rob_dma_hook))dma;
}

/* ---- states ---- */

struct StateHead { char magic[8]; uint64_t data_at, data_len, arena_len, build; };
static uint64_t build_id() { return (uint64_t)(uintptr_t)&psx_init ^ data_len << 32; }

API uint64_t psx_base() { return (uint64_t)(uintptr_t)data_lo; }
API int64_t psx_state_size() { return sizeof(StateHead) + data_len + A->top; }
API void psx_save(uint8_t *out)
{
    StateHead h = { "robpsx1", (uint64_t)(uintptr_t)data_lo, data_len, A->top, build_id() };
    auto e = rob_exec_hook; auto d = rob_dma_hook;
    rob_exec_hook = 0; rob_dma_hook = 0;            /* not the machine's: a state is the same with and without a tracer */
    memcpy(out, &h, sizeof h);
    memcpy(out + sizeof h, data_lo, data_len);
    rob_exec_hook = e; rob_dma_hook = d;
    memcpy(out + sizeof h + data_len, ARENA, A->top);
}
API int psx_load(const uint8_t *in, int64_t size)
{
    StateHead h;
    if (size < (int64_t)sizeof h) return 0;
    memcpy(&h, in, sizeof h);
    if (memcmp(h.magic, "robpsx1", 8) || h.data_at != (uint64_t)(uintptr_t)data_lo || h.data_len != data_len
        || h.build != build_id() || size != (int64_t)(sizeof h + h.data_len + h.arena_len) || h.arena_len > ARENA_SIZE)
        return 0;
    Host *keep = host;
    auto e = rob_exec_hook; auto d = rob_dma_hook;
    memcpy(data_lo, in + sizeof h, h.data_len);
    memcpy(ARENA, in + sizeof h + h.data_len, h.arena_len);
    host = keep; rob_exec_hook = e; rob_dma_hook = d;
    return 1;
}
