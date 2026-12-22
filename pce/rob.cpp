/* rob's front end and HuC6280 tracer for Mednafen's PC Engine module, the core
 * BizHawk calls TurboNyma. It stands in for BizHawk's NymaCore.cpp and
 * Interfaces.cpp (which it follows for settings, input and frame boundaries)
 * and supplies what the module expects from the rest of Mednafen, so nothing
 * but the module and its libraries is linked. HuCards only, no CD.
 *
 * The tracer hangs on the hooks huc6280-hook.patch adds. ROM addresses are
 * file offsets: the CPU's page pointers say which byte of the card is behind a
 * bus address at that moment. It keeps:
 *
 *   cdl[]     one flag byte per ROM byte: CODE (an instruction started here),
 *             DATA (the CPU read it), TARGET (reached by `jmp (abs)`,
 *             `jmp (abs,x)` or an `rts` that did not return to a call site)
 *   reader[]  for each DATA byte, the offset of the first instruction that
 *             read it (NOREADER when that instruction ran from RAM)
 *   edges[]   (from, to, kind): INDIRECT jumps; FAR direct calls and jumps
 *             into another 8 KB slot; READ from an instruction to the first
 *             byte it read in each bank
 *   slots[]   for each 8 KB bank, how often code ran in it at each of the
 *             eight slots, then how often data was read from it there
 *   count[]   executions per offset, while counting is on
 *   events[]  reads, writes and executions inside the watched bus ranges, with
 *             the instruction, the registers and the bank registers
 *
 * All state is global: one core and one tracer per loaded copy of the library.
 */
#include "mednafen/src/mednafen.h"
#include "mednafen/src/general.h"
#include "mednafen/src/state.h"
#include "mednafen/src/settings.h"
#include "mednafen/src/mempatcher.h"
#include "mednafen/src/mednafen-driver.h"
#include "mednafen/src/player.h"
#include "mednafen/src/Time.h"
#include "mednafen/src/MemoryStream.h"
#include "mednafen/src/NativeVFS.h"
#include "mednafen/src/git.h"
#include "mednafen/src/cdrom/CDInterface.h"
#include "mednafen/src/pce/pce.h"
#include "mednafen/src/pce/huc.h"
#include "mednafen/src/pce/vce.h"
#include <map>
#include <string>
#include <vector>

using namespace Mednafen;
extern Mednafen::MDFNGI EmulatedPCE;
#define API extern "C" __attribute__((visibility("default")))

/* ---- what the module wants from Mednafen --------------------------------- */
static std::map<std::string, std::string> overrides;

namespace Mednafen
{
MDFNGI *MDFNGameInfo = NULL;
NativeVFS NVFS;
std::vector<SUBCHEAT> SubCheats[8];
bool SubCheatsOn;

/* a state is the values in the order the module lists them: same build only */
struct StateMem { std::vector<uint8> *out; const uint8 *in, *end; bool bad; };

static void walk(StateMem *sm, bool load, const SFORMAT *sf)
{
    for (; sf->size || sf->name; sf++) {
        if (!sf->size || !sf->data) continue;
        if (sf->size == ~0U) { walk(sm, load, (const SFORMAT *)sf->data); continue; }
        size_t n = sf->size * (sf->type ? 1 : sizeof(bool));
        uint8 *p = (uint8 *)sf->data;
        for (uint32 i = 0; i <= sf->repcount; i++, p += sf->repstride) {
            if (!load) sm->out->insert(sm->out->end(), p, p + n);
            else if ((size_t)(sm->end - sm->in) < n) { sm->bad = true; return; }
            else { memcpy(p, sm->in, n); sm->in += n; }
        }
    }
}
bool MDFNSS_StateAction(StateMem *sm, const unsigned load, const bool, const SFORMAT *sf, const char *, const bool) noexcept
{
    walk(sm, load != 0, sf);
    return !sm->bad;
}
void MDFNSS_SaveSM(Stream *, bool, const MDFN_Surface *, const MDFN_Rect *, const int32 *) { abort(); }
void MDFNSS_LoadSM(Stream *, bool, const int) { abort(); }

static const MDFNSetting *setting(const char *name)
{
    for (const MDFNSetting *s = MDFNGameInfo->Settings; s->name; s++)
        if (!strcmp(s->name, name)) return s;
    return NULL;
}
std::string MDFN_GetSettingS(const char *name)
{
    auto o = overrides.find(name);
    if (o != overrides.end()) return o->second;
    const MDFNSetting *s = setting(name);
    return s && s->default_value ? s->default_value : "";
}
uint64 MDFN_GetSettingUI(const char *name)
{
    const MDFNSetting *s = setting(name);
    std::string v = MDFN_GetSettingS(name);
    if (s && s->type == MDFNST_ENUM)
        for (int i = 0; s->enum_list[i].string; i++)
            if (v == s->enum_list[i].string) return s->enum_list[i].number;
    return strtoull(v.c_str(), NULL, 10);
}
int64 MDFN_GetSettingI(const char *name)
{
    const MDFNSetting *s = setting(name);
    return s && s->type == MDFNST_ENUM ? (int64)MDFN_GetSettingUI(name) : strtoll(MDFN_GetSettingS(name).c_str(), NULL, 10);
}
double MDFN_GetSettingF(const char *name) { return strtod(MDFN_GetSettingS(name).c_str(), NULL); }
bool MDFN_GetSettingB(const char *name) { return MDFN_GetSettingUI(name) != 0; }
std::vector<uint64> MDFN_GetSettingMultiUI(const char *) { return std::vector<uint64>(); }
std::vector<int64> MDFN_GetSettingMultiI(const char *) { return std::vector<int64>(); }
uint64 MDFN_GetSettingMultiM(const char *name) { return MDFN_GetSettingUI(name); }

uint8 CDInterface::ReadSectors(uint8 *, int32, uint32) { return 0; }   /* no CDs */
std::string MDFN_MakeFName(MakeFName_Type, int, const char *) { return "/nonexistent/rob"; }
void MDFN_indent(int) {}
void MDFN_printf(const char *, ...) noexcept {}
void MDFND_OutputNotice(MDFN_NoticeType, const char *) noexcept {}
void MDFND_OutputInfo(const char *) noexcept {}
void MDFN_Notify(MDFN_NoticeType, const char *, ...) noexcept {}
void MDFN_MidSync(EmulateSpecStruct *, const unsigned) {}
void MDFN_MidLineUpdate(EmulateSpecStruct *, int) {}

static std::map<uint32, std::pair<uint8 *, uint32> > areas;
void MDFNMP_Init(uint32, uint32) {}
void MDFNMP_AddRAM(uint32 size, uint32 address, uint8 *p, bool) { areas[address] = std::make_pair(p, size); }
void MDFNMP_RegSearchable(uint32, uint32) {}
void MDFNMP_Kill(void) {}
void MDFN_LoadGameCheats(Stream *) {}
void MDFNMP_InstallReadPatches(void) {}
void MDFNMP_RemoveReadPatches(void) {}
void MDFNMP_ApplyPeriodicCheats(void) {}
void Player_Init(int, const std::string &, const std::string &, const std::string &, const std::vector<std::string> &, bool) {}
void Player_Draw(MDFN_Surface *, MDFN_Rect *, int, int16 *, int32) {}
namespace Time
{
void Time_Init() {}
int64 EpochTime() { return 1555555555555; }
int64 MonoUS() { return 1555555555555; }
struct tm UTCTime(const int64 t) { struct tm o; time_t tt = t; gmtime_r(&tt, &o); return o; }
struct tm LocalTime(const int64 t) { return UTCTime(t); }
}
}

namespace MDFN_IEN_PCE
{
void (*rob_mem)(int, uint32, uint32);
void (*rob_exec)(uint32);
void (*rob_int)(void);
extern VCE *vce;
}
using namespace MDFN_IEN_PCE;

/* ---- front end ------------------------------------------------------------ */
static uint8 ports[5][16];
static MDFN_Surface *surf;
static uint32 *pixels;
static int32 *widths;
static EmulateSpecStruct *es;
static int16 *samples;
static int want_video;
static uint32 frame;
static uint8 *ram;
static std::vector<uint8> picture;

API void rob_setting(const char *name, const char *value) { overrides[name] = value; }

API int rob_open(const uint8 *data, uint32 size, int sgx)
{
    try {
        MDFNGameInfo = &EmulatedPCE;
        overrides.insert(std::make_pair("pce.disable_bram_hucard", "1"));   /* BizHawk's default */
        std::unique_ptr<Stream> st(new MemoryStream(size, true));
        st->write(data, size);
        st->seek(0, SEEK_SET);
        GameFile gf({ &NVFS, "", "game", st.get(), sgx ? "sgx" : "pce", "game", { &NVFS, "", "game" } });
        MDFNGameInfo->Load(&gf);
        MDFNGI *g = MDFNGameInfo;
        pixels = (uint32 *)calloc(g->fb_width * g->fb_height, 4);
        surf = new MDFN_Surface(pixels, g->fb_width, g->fb_height, g->fb_width, MDFN_PixelFormat(MDFN_COLORSPACE_RGB, 4, 16, 8, 0, 24));
        widths = new int32[g->fb_height];
        memset(widths, 0xff, g->fb_height * sizeof *widths);
        samples = (int16 *)calloc(22050 * 2, sizeof *samples);
        es = new EmulateSpecStruct();
        es->surface = surf; es->LineWidths = widths;
        es->SoundBuf = samples; es->SoundBufMaxSize = 22050; es->SoundRate = 0;   /* no sound: no resampler */
        if (g->FormatsChanged) g->FormatsChanged(es);
        for (unsigned p = 0; p < 5 && p < g->PortInfo.size(); p++) g->SetInput(p, "gamepad", ports[p]);
        ram = areas.count(0xf8 * 8192) ? areas[0xf8 * 8192].first : NULL;
        return ram ? 1 : 0;
    } catch (std::exception &e) {
        fprintf(stderr, "rob: %s\n", e.what());
        return 0;
    }
}

/* our bits: U=1 D=2 L=4 R=8 I=10 II=20 Select=40 Run=80 */
static void set_pad(int port, uint32 v)
{
    static const uint8 to[8] = { 4, 6, 7, 5, 0, 1, 2, 3 };      /* bit of each in Mednafen's gamepad */
    uint32 m = 0;
    for (int i = 0; i < 8; i++) if (v >> i & 1) m |= 1 << to[i];
    ports[port][0] = m; ports[port][1] = m >> 8;
}

API void rob_run(uint32 p1, uint32 p2, uint32 frames)
{
    set_pad(0, p1); set_pad(1, p2);
    while (frames--) {
        es->skip = !want_video;
        es->SoundBuf = NULL;                                /* nobody listens: skips the resampler, changes nothing else */
        if (MDFNGameInfo->TransformInput) MDFNGameInfo->TransformInput();
        MDFNGameInfo->Emulate(es);
        frame++;
    }
}
API void rob_power(void) { MDFNGameInfo->DoSimpleCommand(MDFN_MSC_POWER); }
API void rob_set_frame(uint32 f) { frame = f; }
API void rob_video(int on) { want_video = on; }
API uint8 *rob_ram(void) { return ram; }
API uint32 rob_ram_size(void) { return areas[0xf8 * 8192].second; }
/* VRAM as 32K little-endian words */
API uint8 *rob_vram(void) { return (uint8 *)vce->vdc[0].VRAM; }
API uint8 *rob_card_ram(uint32 *size)       /* Populous has RAM on the card */
{
    auto a = areas.find(0x40 * 8192);
    *size = a == areas.end() ? 0 : a->second.second;
    return a == areas.end() ? NULL : a->second.first;
}
API void rob_mpr(uint8 *out) { memcpy(out, HuCPU.MPR, 8); }
/* The last frame as 24-bit RGB, every line stretched to the widest one's width. */
API uint8 *rob_picture(uint32 *w, uint32 *h)
{
    int lo = es->DisplayRect.y, hi = lo + es->DisplayRect.h, wide = 0;
    bool multi = widths[0] != -1;
    for (int y = lo; y < hi; y++) wide = std::max(wide, multi ? widths[y] : es->DisplayRect.w);
    picture.assign((size_t)wide * (hi - lo) * 3 + 3, 0);
    uint8 *o = &picture[0];
    for (int y = lo; y < hi; y++) {
        int lw = multi ? widths[y] : es->DisplayRect.w;
        const uint32 *src = pixels + y * MDFNGameInfo->fb_width + es->DisplayRect.x;
        for (int x = 0; x < wide; x++) {
            uint32 c = lw > 0 ? src[(int64)x * lw / wide] : 0;
            *o++ = c >> 16; *o++ = c >> 8; *o++ = c;
        }
    }
    *w = wide; *h = hi - lo;
    return &picture[0];
}

static std::vector<uint8> state;
API uint32 rob_state_save(uint8 **out)
{
    StateMem sm = { &state, NULL, NULL, false };
    state.clear();
    MDFNGameInfo->StateAction(&sm, 0, true);
    *out = &state[0];
    return state.size();
}
static void trace_break(void);
API int rob_state_load(const uint8 *p, uint32 size)
{
    StateMem sm = { NULL, p, p + size, false };
    MDFNGameInfo->StateAction(&sm, MEDNAFEN_VERSION_NUMERIC, true);
    trace_break();
    return !sm.bad && sm.in == sm.end;
}

/* ---- tracer ----------------------------------------------------------------- */
enum { T_EXEC = 1, T_READ = 2, T_WRITE = 4 };
enum { CODE = 1, DATA = 2, TARGET = 4 };
enum { INDIRECT = 1, FAR = 2, READ = 3 };
#define NOREADER 0xffffffffu
#define NOWHERE (-1)

typedef struct {
    uint32_t frame, pc, pcoff, addr, value;
    uint8_t type, a, x, y, s, p, mpr[8], pad[2];
} Event;

static const uint8_t *rom;
static uint32_t romsize;
static uint8_t *cdl;
static uint32_t *reader, *count_;
static uint32_t (*slots)[16];
static uint32_t *lastbank;              /* per instruction, 1 + the bank it last read data from: keeps READ edges cheap */
static int counting;
static int32_t prev_off = NOWHERE, cur_off = NOWHERE;
static uint32_t cur_pc, prev_pc;

static uint32_t (*edges)[3];
static uint32_t nedges, capedges, *edge_hash, edge_hash_size;
static struct { uint32_t lo, hi; int mask; } watch[32];
static int nwatch;
static Event *events;
static uint32_t nevents, capevents, dropped;

static inline int32_t rom_off(uint32_t a)
{
    a &= 0xffff;
    const uint8_t *page = HuCPU.FastMap[HuCPU.MPR[a >> 13]];
    int64_t d = page - rom;
    return page && d >= 0 && d < (int64_t)romsize ? (int32_t)(d + (a & 0x1fff)) : NOWHERE;
}

static uint32_t edge_slot(uint32_t from, uint32_t to) { return ((from * 2654435761u) ^ (to * 40503u)) & (edge_hash_size - 1); }

static void add_edge(uint32_t from, uint32_t to, uint32_t kind)
{
    uint32_t i, s;
    if (!edge_hash_size || nedges * 2 >= edge_hash_size) {
        edge_hash_size = edge_hash_size ? edge_hash_size * 2 : 4096;
        free(edge_hash);
        edge_hash = (uint32_t *)calloc(edge_hash_size, sizeof *edge_hash);
        for (i = 0; i < nedges; i++) {
            s = edge_slot(edges[i][0], edges[i][1]);
            while (edge_hash[s]) s = (s + 1) & (edge_hash_size - 1);
            edge_hash[s] = i + 1;
        }
    }
    s = edge_slot(from, to);
    while (edge_hash[s]) {
        i = edge_hash[s] - 1;
        if (edges[i][0] == from && edges[i][1] == to && edges[i][2] == kind) return;
        s = (s + 1) & (edge_hash_size - 1);
    }
    if (nedges == capedges) {
        capedges = capedges ? capedges * 2 : 1024;
        edges = (uint32_t (*)[3])realloc(edges, capedges * sizeof *edges);
    }
    edges[nedges][0] = from; edges[nedges][1] = to; edges[nedges][2] = kind;
    edge_hash[s] = ++nedges;
}

static void check_watch(int type, uint32_t addr, uint32_t value)
{
    int i;
    for (i = 0; i < nwatch; i++)
        if ((watch[i].mask & type) && addr >= watch[i].lo && addr <= watch[i].hi) break;
    if (i == nwatch) return;
    if (nevents == capevents) { dropped++; return; }
    Event *e = &events[nevents++];
    e->frame = frame; e->pc = cur_pc; e->pcoff = (uint32_t)cur_off; e->addr = addr; e->value = value; e->type = type;
    e->a = HuCPU.A; e->x = HuCPU.X; e->y = HuCPU.Y; e->s = HuCPU.S; e->p = HuCPU.P;
    memcpy(e->mpr, HuCPU.MPR, 8);
}

/* The instruction at prev_off has run and control is now at cur_off. */
static void transition(void)
{
    uint32_t from = prev_off, to = cur_off;
    int32_t b;
    if (prev_off < 0 || cur_off < 0) return;
    uint8_t op = rom[from];
    if (op == 0x6c || op == 0x7c) {
        cdl[to] |= TARGET;
        add_edge(from, to, INDIRECT);
    } else if (op == 0x60) {
        b = rom_off(cur_pc - 3);
        if (b >= 0 && rom[b] == 0x20) return;               /* jsr */
        b = rom_off(cur_pc - 2);
        if (b >= 0 && rom[b] == 0x44) return;               /* bsr */
        cdl[to] |= TARGET;                                  /* rts used as a jump */
        add_edge(from, to, INDIRECT);
    } else if ((op == 0x20 || op == 0x4c) && cur_pc >> 13 != prev_pc >> 13)
        add_edge(from, to, FAR);
}

static void on_exec(uint32 pc)
{
    prev_off = cur_off; prev_pc = cur_pc;
    cur_pc = pc & 0xffff;
    cur_off = rom_off(cur_pc);
    transition();
    if (cur_off >= 0) {
        cdl[cur_off] |= CODE;
        slots[cur_off >> 13][cur_pc >> 13]++;
        if (counting) count_[cur_off]++;
    }
    if (nwatch) check_watch(T_EXEC, cur_pc, cur_off >= 0 ? rom[cur_off] : 0);
}

static void trace_break(void) { cur_off = NOWHERE; }

static void on_mem(int type, uint32 addr, uint32 value)
{
    int32_t off;
    if (type == T_READ && (off = rom_off(addr)) >= 0) {
        if (!(cdl[off] & DATA)) {
            cdl[off] |= DATA;
            reader[off] = cur_off < 0 ? NOREADER : (uint32_t)cur_off;
        }
        slots[off >> 13][8 + (addr >> 13)]++;
        if (cur_off >= 0 && lastbank[cur_off] != 1u + (off >> 13)) {
            lastbank[cur_off] = 1 + (off >> 13);
            add_edge(cur_off, off & ~0x1fff, READ);
        }
    }
    if (nwatch) check_watch(type, addr, value);
}

API void rob_trace_init(uint32_t size, uint32_t event_cap)
{
    rom = HuCPU.FastMap[0];
    romsize = size;
    cdl = (uint8_t *)calloc(size + 4, 1);
    reader = (uint32_t *)calloc(size + 4, 4);
    count_ = (uint32_t *)calloc(size + 4, 4);
    lastbank = (uint32_t *)calloc(size + 4, 4);
    slots = (uint32_t (*)[16])calloc((size >> 13) + 1, sizeof *slots);
    capevents = event_cap;
    events = (Event *)malloc((size_t)event_cap * sizeof *events);
    rob_exec = on_exec;
    rob_int = trace_break;              /* the handler did not follow from the last instruction */
    rob_mem = on_mem;
}
API uint8_t *rob_trace_cdl(void) { return cdl; }
API uint32_t *rob_trace_reader(void) { return reader; }
API uint32_t *rob_trace_slots(void) { return (uint32_t *)slots; }
API uint32_t *rob_trace_count(void) { return count_; }
API void rob_trace_clear_data(void) { for (uint32_t i = 0; i < romsize; i++) cdl[i] &= ~DATA; }
API void rob_trace_counting(int on, int clear)
{
    counting = on;
    if (clear) memset(count_, 0, (romsize + 4) * sizeof *count_);
}
API uint32_t rob_trace_covered(void)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < romsize; i++) n += cdl[i] & CODE;
    return n;
}
API uint32_t rob_trace_edges(uint32_t **out) { *out = (uint32_t *)edges; return nedges; }
API int rob_trace_watch(uint32_t lo, uint32_t hi, int mask)
{
    if (nwatch == 32) return -1;
    watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch].mask = mask;
    return nwatch++;
}
API void rob_trace_unwatch(void) { nwatch = 0; }
API uint32_t rob_trace_events(Event **out, uint32_t *lost) { *out = events; *lost = dropped; return nevents; }
API void rob_trace_clear_events(void) { nevents = 0; dropped = 0; }
