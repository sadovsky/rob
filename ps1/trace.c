/* The hooks that psx.py installs in the PlayStation core.
 *
 * The core calls exec() before every instruction with the registers as the
 * instruction will see them (a load still in its delay slot has not landed),
 * so the address and value of every load and store follow from the
 * instruction word; and dma() for every word a DMA channel writes to RAM.
 * Kept here, a word (4 bytes) being the unit:
 *
 *   ram[]     flags of each word of main RAM: EXEC, READ, WRITE, TARGET
 *   wpc[]     the instruction that last stored to the word; 0 when a DMA
 *             wrote it later or nobody did
 *   src[]     where on the disc the word came from, if a CD DMA wrote it:
 *             1 + index of the word on the disc (2048 bytes a sector)
 *   disc[]    flags of each word of the disc, set through src[] as long as no
 *             store changed the word in RAM: this tells overlays apart that
 *             share an address. discva[]: the RAM address it was last loaded to
 *   bios[]    EXEC flags of the BIOS
 *   edges     (from, to, count) of every indirect jump but "jr ra"
 *   made      every execution of a word that a store wrote (once a write): code
 *             the program made, moved, unpacked, or data it fell into
 *   events    reads, writes, executions in the watched ranges
 *
 * psx.py compiles this file on first use (cc -O2 -shared -fPIC).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

enum { EXEC = 1, READ = 2, WRITE = 4, TARGET = 8, SEEN = 128 };
enum { WORDS = 0x80000 };

typedef struct { uint32_t frame, pc, addr, value, type, width, ra, sp; } Event;
typedef struct { uint32_t from, to, count, frame, fromsrc, tosrc; } Edge;     /* src[] of both ends: overlays share addresses */
typedef struct { uint32_t frame, pc, instr, writer, from; } Made;

uint8_t ram[WORDS], bios[0x20000];
uint32_t wpc[WORDS], src[WORDS];
uint8_t *disc;
uint32_t *discva, discwords;
Edge *edges;
uint32_t nedges;
Made *made;
uint32_t nmade, capmade, madelost;
Event *events;
uint32_t nevents, capevents, dropped;
uint32_t frame;
uint32_t *count;                /* executions a word of RAM, while counting is on */
int counting;
uint64_t steps;

static struct { uint32_t lo, hi, mask; } watch[32];
static int nwatch;
static uint32_t jumped, jumper, prev;

enum { EH = 1 << 18 };

int trace_init(uint32_t sectors, uint32_t maxevents)
{
    discwords = sectors * 512;
    disc = mmap(0, discwords, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    discva = mmap(0, discwords * 4ul, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    edges = calloc(EH, sizeof *edges);
    capmade = 1 << 18; made = malloc(capmade * sizeof *made);
    capevents = maxevents; events = malloc((size_t)capevents * sizeof *events);
    count = calloc(WORDS, 4);
    return disc != MAP_FAILED && discva != MAP_FAILED && edges && made && events && count;
}
/* RAM was replaced by a state's: who wrote what is not known any more */
void trace_forget(void) { memset(wpc, 0, sizeof wpc); memset(src, 0, sizeof src); jumped = 0; }
void trace_watch(uint32_t lo, uint32_t hi, uint32_t mask) { if (nwatch < 32) { watch[nwatch].lo = lo; watch[nwatch].hi = hi; watch[nwatch++].mask = mask; } }
void trace_unwatch(void) { nwatch = 0; }

/* an address in main RAM (any mirror), or ~0 */
static inline uint32_t main_ram(uint32_t a)
{
    uint32_t p = a >= 0x80000000u && a < 0xC0000000u ? a & 0x1fffffff : a;
    return p < 0x800000 ? p & 0x1fffff : ~0u;
}

static void edge(uint32_t from, uint32_t to)
{
    uint32_t p = main_ram(from), q = main_ram(to);
    uint32_t fs = p == ~0u || wpc[p >> 2] ? 0 : src[p >> 2], ts = q == ~0u || wpc[q >> 2] ? 0 : src[q >> 2];
    uint32_t h = (from * 2654435761u ^ to * 40503u ^ (fs + ts * 7) * 97u) >> 14;
    while (edges[h & (EH - 1)].count) {
        Edge *e = &edges[h & (EH - 1)];
        if (e->from == from && e->to == to && e->fromsrc == fs && e->tosrc == ts) { e->count++; return; }
        h++;
    }
    if (nedges > EH / 2) return;
    edges[h & (EH - 1)] = (Edge){ from, to, 1, frame, fs, ts };
    nedges++;
}

static inline void check(const uint32_t *r, uint32_t pc, uint32_t a, uint32_t v, unsigned type, unsigned width)
{
    for (int i = 0; i < nwatch; i++)
        if (watch[i].mask & type && a + width > watch[i].lo && a <= watch[i].hi) {
            if (nevents < capevents) events[nevents++] = (Event){ frame, pc, a, v, type, width, r ? r[31] : 0, r ? r[29] : 0 };
            else dropped++;
            return;
        }
}

static const uint8_t width_of[16] = { 1, 2, 4, 4, 1, 2, 4, 0, 1, 2, 4, 4, 0, 0, 4, 0 };

void trace_exec(const uint32_t *r, uint32_t pc, uint32_t in, unsigned bdbt, int32_t ts)
{
    uint32_t a = main_ram(pc), op = in >> 26;
    steps++;
    if (jumped && !(bdbt & 2)) {                   /* the slot is over: this is where the jump went */
        edge(jumper, pc);
        if (a != ~0u) ram[a >> 2] |= TARGET;
        jumped = 0;
    }
    if (a != ~0u) {
        uint32_t w = a >> 2;
        ram[w] |= EXEC;
        if (counting) count[w]++;
        if (wpc[w]) {
            if (!(ram[w] & SEEN)) {
                ram[w] |= SEEN;
                if (nmade < capmade) made[nmade++] = (Made){ frame, pc, in, wpc[w], prev };
                else madelost++;
            }
        } else if (src[w]) disc[src[w] - 1] |= EXEC;
    } else if ((pc & 0x1ff80000) == 0x1fc00000) bios[(pc & 0x7ffff) >> 2] |= EXEC;
    if (nwatch) check(r, pc, a == ~0u ? pc : a | 0x80000000u, in, EXEC, 4);
    if (op == 0 && ((in & 63) == 9 || ((in & 63) == 8 && (in >> 21 & 31) != 31))) { jumped = 1; jumper = pc; }
    else if (op >= 32) {
        uint32_t k = op & 15, b, w4 = width_of[k], ea = r[in >> 21 & 31] + (int32_t)(int16_t)in;
        int store = op >= 40;
        if (op >= 48) { store = op >= 56; w4 = 4; }
        if (!store && k == 4) w4 = 1;
        if (!store && k == 5) w4 = 2;
        b = main_ram(ea);
        if (b != ~0u) {
            uint32_t w = b >> 2;
            if (store) {
                ram[w] = (ram[w] | WRITE) & ~SEEN;
                wpc[w] = pc;
            } else {
                ram[w] |= READ;
                if (src[w] && !wpc[w]) disc[src[w] - 1] |= READ;
            }
        }
        if (nwatch) check(r, pc, b == ~0u ? ea : b | 0x80000000u, store ? r[in >> 16 & 31] : 0, store ? WRITE : READ, w4);
    }
    prev = pc;
}

void trace_dma(unsigned ch, uint32_t addr, uint32_t value, int32_t lba, int32_t offs)
{
    uint32_t w = (addr & 0x1fffff) >> 2;
    ram[w] = (ram[w] | WRITE) & ~SEEN;
    wpc[w] = 0;
    src[w] = 0;
    if (ch == 3 && lba >= 0 && offs >= 24 && offs < 2072) {
        uint32_t d = lba * 512u + (offs - 24) / 4;
        if (d < discwords) { src[w] = d + 1; discva[d] = addr | 0x80000000u; }
    }
    if (nwatch) check(0, ch, addr | 0x80000000u, value, WRITE, 4);
}
