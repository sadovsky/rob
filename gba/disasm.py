#!/usr/bin/env python3
"""Annotated listing of a Game Boy Advance cartridge: ARM and Thumb code, literal pools, jump tables.

    disasm.py game.gba [--trace game.trace.json] [--labels game.labels.json] --json game.json [--text game.txt]
    disasm.py game.gba --trace game.trace.json --score     # grade static analysis against the trace
    disasm.py --listing game.json show 08001234 [-n 60]    # print part of a listing (address or name)
    disasm.py --listing game.json refs 03001234            # who names this address
    disasm.py --listing game.json find "swi"               # search instruction text

Addresses are bus addresses: ROM from 08000000, EWRAM 02000000, IWRAM 03000000, hardware 04000000.
Internally ROM addresses are file offsets.

Code is found in three tiers, strongest first:

  ran    what the tracer executed (lab.py cover / explore write the trace), also code it ran in RAM and that
         was found again in the ROM, and everything statically reachable from it
  flow   reachable from the entry point, from jump tables, and from function pointers in literal pools that
         lead to a routine's usual beginning, `push {..., lr}`
  guess  routines nobody was seen calling: pointers in data to a `push {..., lr}`, and the gaps between known
         routines, accepted only if everything reachable from there decodes cleanly to a return; `?` in the tier column

Bytes the trace saw read as data are never decoded as code by the two weaker tiers. Literal pools, jump
tables, tables of function pointers and text are shown as such. The rest of the data is not printed: a Game Boy
Advance cartridge holds megabytes of it, so a run is one line with its size and what the trace knows about its readers.

Labels file (hand edited):

    {"_meta": {"title": "...", "notes": ["..."]},
     "rom": {"08001234": {"name": "Player_Update", "comment": "...", "pre": ["lines above"]}},
     "ram": {"03001234": {"name": "gPlayerX", "size": 4, "comment": "..."}}}

A "rom" entry may carry "code": "thumb" or "arm" to force a decode from there, and "data": "w" / "h" / "b" with
"count": N to print that many words, halfwords or bytes.
"""
import argparse
import bisect
import heapq
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arm7  # noqa: E402

BASE = 0x08000000
RAN, FLOW, GUESS = 1, 2, 3
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
R8, R16, R32, DMA, BIOS = 4, 8, 16, 32, 64
FREE, HEAD, TAIL, LIT, TABLE = 0, 1, 2, 3, 4
HW = {}
for _a, _n in ((0, "DISPCNT"), (4, "DISPSTAT"), (6, "VCOUNT"), (0x40, "WIN0H"), (0x42, "WIN1H"), (0x44, "WIN0V"), (0x46, "WIN1V"),
               (0x48, "WININ"), (0x4A, "WINOUT"), (0x4C, "MOSAIC"), (0x50, "BLDCNT"), (0x52, "BLDALPHA"), (0x54, "BLDY"),
               (0x60, "SOUND1CNT_L"), (0x62, "SOUND1CNT_H"), (0x64, "SOUND1CNT_X"), (0x68, "SOUND2CNT_L"), (0x6C, "SOUND2CNT_H"),
               (0x70, "SOUND3CNT_L"), (0x72, "SOUND3CNT_H"), (0x74, "SOUND3CNT_X"), (0x78, "SOUND4CNT_L"), (0x7C, "SOUND4CNT_H"),
               (0x80, "SOUNDCNT_L"), (0x82, "SOUNDCNT_H"), (0x84, "SOUNDCNT_X"), (0x88, "SOUNDBIAS"), (0x90, "WAVE_RAM"),
               (0xA0, "FIFO_A"), (0xA4, "FIFO_B"), (0x120, "SIODATA32"), (0x128, "SIOCNT"), (0x12A, "SIODATA8"), (0x130, "KEYINPUT"),
               (0x132, "KEYCNT"), (0x134, "RCNT"), (0x140, "JOYCNT"), (0x200, "IE"), (0x202, "IF"), (0x204, "WAITCNT"),
               (0x208, "IME"), (0x300, "POSTFLG"), (0x301, "HALTCNT")):
    HW[0x04000000 + _a] = _n
for _k in range(4):
    HW[0x04000008 + _k * 2] = "BG%dCNT" % _k
    HW[0x04000010 + _k * 4], HW[0x04000012 + _k * 4] = "BG%dHOFS" % _k, "BG%dVOFS" % _k
    HW[0x04000100 + _k * 4], HW[0x04000102 + _k * 4] = "TM%dCNT_L" % _k, "TM%dCNT_H" % _k
    HW[0x040000B0 + _k * 12], HW[0x040000B4 + _k * 12] = "DMA%dSAD" % _k, "DMA%dDAD" % _k
    HW[0x040000B8 + _k * 12], HW[0x040000BA + _k * 12] = "DMA%dCNT_L" % _k, "DMA%dCNT_H" % _k
for _k in (2, 3):
    for _i, _n in enumerate(("PA", "PB", "PC", "PD", "X", "", "Y")):
        if _n:
            HW[0x04000000 + _k * 16 + _i * 2] = "BG%d%s" % (_k, _n)
SWI = {0: "SoftReset", 1: "RegisterRamReset", 2: "Halt", 3: "Stop", 4: "IntrWait", 5: "VBlankIntrWait", 6: "Div", 7: "DivArm", 8: "Sqrt",
       9: "ArcTan", 10: "ArcTan2", 11: "CpuSet", 12: "CpuFastSet", 13: "GetBiosChecksum", 14: "BgAffineSet", 15: "ObjAffineSet",
       16: "BitUnPack", 17: "LZ77UnCompWram", 18: "LZ77UnCompVram", 19: "HuffUnComp", 20: "RLUnCompWram", 21: "RLUnCompVram",
       22: "Diff8bitUnFilterWram", 23: "Diff8bitUnFilterVram", 24: "Diff16bitUnFilter", 25: "SoundBias", 26: "SoundDriverInit",
       27: "SoundDriverMode", 28: "SoundDriverMain", 29: "SoundDriverVSync", 30: "SoundChannelClear", 31: "MidiKey2Freq", 32: "MusicPlayerOpen",
       33: "MusicPlayerStart", 34: "MusicPlayerStop", 35: "MusicPlayerContinue", 36: "MusicPlayerFadeOut", 37: "MultiBoot", 40: "SoundDriverVSyncOff",
       41: "SoundDriverVSyncOn", 42: "SoundGetJumpList"}


def fmt(off):
    return "%08X" % (BASE + off)


def parse(t):
    """'08001234' (or a file offset) -> file offset"""
    v = int(t, 16)
    return v - BASE if v >= BASE else v


# ---- traces ----------------------------------------------------------------
def load_trace(path):
    """{"arm": [[lo, hi]...], "thumb": [[lo, hi]...]   instructions that ran, as runs of consecutive ones (hi: the last)
    "reads": [[lo, hi, width, reader, flags]...]       runs of equal reads: DMA = 32, BIOS = 64
    "edges": [[from, to|thumb, lr]...], "ram": [[address, thumb, hex, changed]...]}   code run from RAM"""
    if not path or not os.path.exists(path):
        return {"arm": [], "thumb": [], "reads": [], "edges": [], "ram": []}
    with open(path) as f:
        return json.load(f)


def _expand(runs, step):
    s = set()
    for lo, hi in runs:
        s.update(range(lo, hi + 1, step))
    return s


def _runs(s, step):
    out = []
    for a in sorted(s):
        if out and a == out[-1][1] + step:
            out[-1][1] = a
        else:
            out.append([a, a])
    return out


def save_trace(path, cdl, readers, edges, ram, old=None):
    """Merge a tracer's findings into the trace file at `path`."""
    old = old or load_trace(path)
    arm, thumb = _expand(old["arm"], 4), _expand(old["thumb"], 2)
    reads = {}
    for lo, hi, w, rd, fl in old["reads"]:
        for a in range(lo, hi + 1, w):
            reads[a] = (w, rd, fl)
    for m in re.finditer(rb"[^\0]", cdl):
        a, b = m.start(), cdl[m.start()]
        if b & 1:
            arm.add(a)
        if b & 2:
            thumb.add(a)
        if b & (R8 | R16 | R32) and a not in reads:
            reads[a] = (1 if b & R8 else 2 if b & R16 else 4, readers.get(a, 0), b & (DMA | BIOS))
    rr = []
    for a in sorted(reads):
        w, rd, fl = reads[a]
        if rr and rr[-1][2:] == [w, rd, fl] and a == rr[-1][1] + w:
            rr[-1][1] = a
        else:
            rr.append([a, a, w, rd, fl])
    ed = sorted(set(tuple(e) for e in old["edges"]) | set(tuple(e) for e in edges))
    blocks = {(a, t): [a, t, h, c] for a, t, h, c in old["ram"]}
    for b in ram_blocks(ram):
        k = (b[0], b[1])
        if k not in blocks or len(b[2]) > len(blocks[k][2]):
            blocks[k] = b
    out = {"arm": _runs(arm, 4), "thumb": _runs(thumb, 2), "reads": rr, "edges": [list(e) for e in ed], "ram": sorted(blocks.values())}
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(out, f, separators=(",", ":"))
    os.replace(tmp, path)
    return out


def ram_blocks(ram):
    """{address: (opcode, thumb, changed)} -> [[address, thumb, hex, changed]...] runs without a hole"""
    out = []
    for a in sorted(ram):
        op, t, ch = ram[a]
        n = 2 if t else 4
        h = (op & (0xFFFF if t else 0xFFFFFFFF)).to_bytes(n, "little").hex()
        if out and out[-1][1] == int(t) and out[-1][0] + len(out[-1][2]) // 2 == a:
            out[-1][2] += h
            out[-1][3] |= int(ch)
        else:
            out.append([a, int(t), h, int(ch)])
    return out


# ---- analysis ----------------------------------------------------------------
class Listing:
    def __init__(self, rom, trace=None, labels=None, guess=True):
        self.rom, self.size = rom, len(rom)
        self.trace = trace or load_trace(None)
        self.labels = labels or {}
        self.map = bytearray(self.size)         # what each byte is: FREE, HEAD of an instruction, TAIL of one, LIT, TABLE
        self.isdata = bytearray(self.size)      # read as data in the trace
        for lo, hi, w, rd, fl in self.trace["reads"]:
            self.isdata[lo:hi + w] = b"\1" * (min(hi + w, self.size) - lo)
        self.tier, self.thumb = {}, {}          # instruction offset -> tier, -> Thumb?
        self.tables = {}                        # start -> (entries, instruction that uses it, relative?)
        self.funcs = {}                         # routine start -> how it is known
        self.jumps = set()
        self.lits = {}                          # offset of a literal -> width
        self.ptrs = {}                          # start of a table of routine pointers -> count
        self.clash = 0
        self.ramcode = {}                       # ROM offset -> (RAM address, length)
        self._ins = {}
        self._bad = set()                       # blocks that run into bytes that are no code
        self._failed = set()                    # places that did not decode cleanly: not tried again
        self._analyze(guess)

    def word(self, a):
        return struct.unpack_from("<I", self.rom, a)[0]

    def half(self, a):
        return self.rom[a] | self.rom[a + 1] << 8

    def in_rom(self, v):
        return BASE <= v < BASE + self.size

    def ins(self, a, t):
        i = self._ins.get((a, t))
        if i is None:
            i = self._ins[a, t] = arm7.decode(self.rom, a, BASE + a, t)
        return i

    def _follow(self, seeds, tier, strict=False):
        """Decode everything reachable from [(offset, thumb)]. strict: take it all back and say False unless all of it is clean."""
        # Lowest address first, and what follows a bl waits its turn: Thumb code loads only from pools ahead of it, so by
        # then the pool behind a bl that never comes back (GCC's long jump) is known for what it is.
        work, new, lits, calls, tabs, rets = [(a, t, False) for a, t in seeds], [], [], [], [], 0
        heapq.heapify(work)
        m, size = self.map, self.size
        ok = True
        while work and ok:
            a, t, after_bl = heapq.heappop(work)
            if after_bl and (m[a] == LIT or m[a:a + 3] == b"\0\0\3" and self.half(a) == 0):
                continue
            if strict and (a, t) in self._bad:
                ok = False
                break
            n0, a0 = 0, a
            while True:
                if a < 0 or a + (2 if t else 4) > size or a & (1 if t else 3):
                    ok = not strict
                    break
                if m[a] == HEAD:
                    if self.thumb[a] != t:
                        ok = not strict
                    break
                i = self.ins(a, t)
                n = i.size
                if n == 4 and t and m[a + 2] == HEAD:       # the second half of a bl ran by itself? leave it
                    n = 2
                if any(m[a + k] for k in range(n)):
                    self.clash += 1
                    ok = not strict
                    if strict:
                        own = set(lits)
                        for x, k in new:
                            own.update(range(x, x + k))
                        for x in tabs:
                            own.update(range(x, x + 4 * len(self.tables[x][0])))
                        if any(m[a + k] and a + k not in own for k in range(n)):
                            self._bad.add((a0, t))          # what was there before stays there
                    break
                if i.kind == "bad" or (strict and (self.isdata[a] or (t and i.op == 0 and n0))) or (tier != RAN and self.isdata[a]):
                    ok = not strict
                    if strict:
                        self._bad.add((a0, t))              # whoever gets here fails too
                    break
                n0 = t and i.op == 0
                m[a] = HEAD
                for k in range(1, n):
                    m[a + k] = TAIL
                self.tier[a], self.thumb[a] = tier, t
                new.append((a, n))
                if strict and i.kind == "swi" and (i.op & 255 if t else i.op >> 16 & 255) > 0x2A:
                    ok = False
                    break
                if i.lit is not None:
                    q, w = i.lit - BASE, 4
                    if not t and i.op & 0x0E000090 == 0x90:
                        w = 2
                    if 0 <= q <= size - 4:
                        if m[q] in (FREE, LIT):
                            for k in range(w):
                                if m[q + k] == FREE:
                                    m[q + k] = LIT
                                    lits.append(q + k)
                            self.lits.setdefault(q, w)
                        elif strict:
                            ok = False
                            break
                    elif strict:
                        ok = False
                        break
                kd = i.kind
                if kd in ("b", "bc", "bl"):
                    d = i.target - BASE
                    if 0 <= d < size:
                        heapq.heappush(work, (d, t, False))
                        if kd == "bl":
                            calls.append(d)
                        else:
                            self.jumps.add(d)
                    elif strict:
                        ok = False
                        break
                    if kd == "b":
                        break
                    if kd == "bl" and t and a + n + 4 <= size:
                        heapq.heappush(work, (a + n, t, True))
                        break
                elif kd == "ret":
                    rets += 1
                    if not i.cond:
                        break
                elif kd in ("bx", "jmp"):
                    rets += 1
                    if t and i.op == 0x4778:                # bx pc: goes on in ARM
                        heapq.heappush(work, (a + 4 & ~3, False, False))
                        break
                    tb = self._table(a, i, t)
                    if tb:
                        tabs.append(tb[0])
                        for d in tb[1]:
                            heapq.heappush(work, (d, t, False))
                    if not i.cond:
                        # mov lr, pc / bx rN is a call in ARM
                        if t or a < 4 or self.word(a - 4) & 0x0FFFFFFF != 0x01A0E00F:
                            break
                a += n
        if strict and (not ok or not rets):
            for a, n in new:
                m[a:a + n] = bytes(n)
                del self.tier[a], self.thumb[a]
            for q in lits:
                m[q] = FREE
                self.lits.pop(q, None)
            for s in tabs:
                e = self.tables.pop(s)[0]
                m[s:s + 4 * len(e)] = bytes(4 * len(e))
            return False
        for d in calls:
            self.funcs.setdefault(d, "call")
        return True

    def _table(self, a, i, t):
        """The jump table behind a computed jump: (offset, targets), marked in the map; or None"""
        m = self.map
        start = count = None
        if t:
            if i.op & 0xFF87 != 0x4687:                      # mov pc, rN
                return None
            for k in range(1, 9):
                b = a - 2 * k
                if b < 0 or m[b] != HEAD or not self.thumb.get(b):
                    break
                j = self.ins(b, True)
                if j.lit is not None and self.in_rom(j.lit):
                    v = self.word(j.lit - BASE)
                    if self.in_rom(v) and not v & 3 and 0 <= v - BASE - a < 0x1000:
                        start = v - BASE
                        break
            for k in range(1, 14):                           # cmp rN, #max with bhi before it says how many
                b = a - 2 * k
                if start is None or b < 0 or m[b] != HEAD:
                    break
                if self.half(b) >> 8 == 0xD8 and b >= 2 and self.half(b - 2) >> 11 == 5:
                    count = (self.half(b - 2) & 255) + 1
                    break
        else:
            k = i.op & 0x0FFFFFF0
            if k in (0x079FF100, 0x008FF100) and a >= 4:     # ldr pc, [pc, rN, lsl #2] / add pc, pc, rN, lsl #2
                for b in (a - 4, a - 8):
                    if b >= 0 and self.word(b) & 0x0FF0F000 == 0x03500000 and self.word(b) & 0xF00 == 0:
                        count = (self.word(b) & 255) + 1
                        break
                if count is None:
                    return None
                if k == 0x008FF100:
                    return self._ladder(a, count)
                start = a + 8
        if start is None:
            return None
        out, p = [], start
        while p + 4 <= self.size and (count is None or len(out) < count) and len(out) < 1024:
            v = self.word(p) & (~1 if t else ~0)
            if not self.in_rom(v) or v & (1 if t else 3) or abs(v - BASE - a) > 0x8000 or m[p] not in (FREE, LIT, TABLE):
                break
            if count is None and out and p >= min(out):
                break
            out.append(v - BASE)
            p += 4
        if not out or start in self.tables:
            return None
        for q in range(start, p):
            m[q] = TABLE
        self.tables[start] = (out, a)
        return start, out

    def _ladder(self, a, count):
        """add pc, pc, rN: a row of branches follows"""
        for n in range(count):
            if a + 8 + 4 * n < self.size:
                self.jumps.add(a + 8 + 4 * n)
        self._ladders.append([(a + 8 + 4 * n, False) for n in range(count) if a + 8 + 4 * n < self.size])
        return None

    def _is_entry(self, v):
        """Does this word look like the address of a Thumb routine: odd, in ROM, on a push {..., lr}?"""
        d = v - BASE - 1
        return v & 1 and 0 <= d < self.size - 2 and self.rom[d + 1] == 0xB5 and not self.isdata[d]

    def _analyze(self, guess):
        self._ladders = []
        tr = self.trace
        seeds = [(a, False) for a in sorted(_expand(tr["arm"], 4))] + [(a, True) for a in sorted(_expand(tr["thumb"], 2))]
        seeds = [s for s in seeds if s[0] < self.size]
        # code that ran in RAM: the same bytes in the ROM
        for addr, t, h, changed in tr["ram"]:
            b = bytes.fromhex(h)
            if len(b) < 12:
                continue
            p = self.rom.find(b)
            while p >= 0 and p & (1 if t else 3):
                p = self.rom.find(b, p + 1)
            if p < 0 and len(b) > 32:                       # patched or overlaid in places: its beginning may do
                p = self.rom.find(b[:32])
                b = b[:32]
            if p >= 0 and not p & (1 if t else 3):
                self.ramcode[p] = (addr, len(b))
                seeds += [(p + k, bool(t)) for k in range(0, len(b), 2 if t else 4)]
        ran = set(seeds)
        self.ran = ran
        # exactly what ran first, so that nothing found by following can sit across it
        for a, t in sorted(ran):
            i = self.ins(a, t)
            n = 2 if t and i.size == 4 and self.half(a) & 0xF800 == 0xF800 else i.size
            if any(self.map[a + k] for k in range(n)):
                if self.map[a] != HEAD and not (t and self.half(a) & 0xF800 == 0xF800):      # the second half of a bl is traced too
                    self.clash += 1
                continue
            if t and i.size == 2 and i.kind == "bad" and self.half(a) & 0xF800 == 0xF800:
                continue                                    # second half of a bl, traced on its own
            self.map[a] = HEAD
            for k in range(1, n):
                self.map[a + k] = TAIL
            self.tier[a], self.thumb[a] = RAN, t
        for a, t in ran:                                    # their pools
            i = self.ins(a, t)
            if t and i.lit is not None and 0 <= i.lit - BASE <= self.size - 4:
                q = i.lit - BASE
                if self.map[q:q + 4] == bytes(4):
                    self.map[q:q + 4] = bytes([LIT]) * 4
                    self.lits[q] = 4
        for a, t in sorted(ran):                            # now what those lead to
            if self.map[a] == HEAD:
                self._after(a, t)
        for f, to, lr in tr["edges"]:
            if self.in_rom(to):
                d = to - BASE & ~1
                self.funcs.setdefault(d, "pointer") if self._called(f, to, lr) else self.jumps.add(d)
        self._flow([(0, False)], FLOW)
        for k, v in self.labels.get("rom", {}).items():
            if v.get("code"):
                self._flow([(parse(k), v["code"] != "arm")], RAN)
                self.funcs.setdefault(parse(k), "label")
        self._pointers()
        if guess:
            self._guess()

    def _called(self, f, to, lr):
        """Was a computed jump a call? The return address alone does not say: it may be left from an earlier call. It counts if
        it points right behind the jump (mov lr, pc / bx rN), or behind a bl to the small stub that holds the jump."""
        a, r = (f & ~1) - BASE, (lr & ~1) - BASE
        if not (0 <= a < self.size and 4 <= r < self.size):
            return False
        t = self.thumb.get(a, bool(f & 1))
        if t and self.half(a) & 0xFF87 == 0x4687:            # mov pc, rN: a jump table
            return False
        if r == a + (2 if t else 4):
            return True
        for th, b in ((True, r - 4), (False, r - 4)):
            if b & (1 if th else 3):
                continue
            if (self.half(b) & 0xF800 == 0xF000 and self.half(b + 2) & 0xF800 == 0xF800) if th else self.word(b) >> 24 & 15 == 11:
                d = self.ins(b, th).target
                if d is not None and 0 <= a - (d - BASE) <= 16:
                    return True
        return False

    def _after(self, a, t):
        """What a single traced instruction leads to."""
        i = self.ins(a, t)
        self.map[a] = FREE                                  # let _follow take it again, and go on from there
        for k in range(1, i.size):
            if self.map[a + k] == TAIL:
                self.map[a + k] = FREE
        self._flow([(a, t)], RAN)
        if self.map[a] == FREE:
            self.map[a] = HEAD
            for k in range(1, 2 if t else 4):
                self.map[a + k] = TAIL
            self.tier[a], self.thumb[a] = RAN, t

    def _flow(self, seeds, tier, strict=False):
        if strict:
            if seeds[0][0] in self._failed:
                return False
            if not self._follow(seeds, tier, True):
                self._failed.add(seeds[0][0])
                self._ladders.clear()
                return False
            r = True
        else:
            r = self._follow(seeds, tier)
        while self._ladders:
            self._follow(self._ladders.pop(), tier)
        return r

    def _pointers(self):
        """Routine addresses in literal pools, until no more turn up."""
        done = set()
        while True:
            todo = [q for q in self.lits if q not in done]
            if not todo:
                return
            for q in todo:
                done.add(q)
                if self.lits.get(q) != 4:
                    continue
                v = self.word(q)
                d = (v & ~1) - BASE
                if self._is_entry(v) and self.map[d] in (FREE, HEAD):
                    if self.map[d] == HEAD or self._flow([(d, True)], FLOW, True):
                        self.funcs.setdefault(d, "pointer")

    def _guess(self):
        """Tables of routine pointers in data, then the gaps between routines."""
        cand = [m.start() for m in re.finditer(rb"(?=[\x01-\xFF]..[\x08\x09])", self.rom, re.S)]
        cand = [q for q in cand if not q & 3 and self._is_entry(self.word(q))]
        while True:
            before = len(self.tier)
            run = []
            for q in cand:
                if self.map[q] in (FREE, TABLE):
                    d = self.word(q) - BASE - 1
                    if self.map[d] == HEAD and self.thumb[d] or self.map[d] == FREE and self._flow([(d, True)], GUESS, True):
                        self.funcs.setdefault(d, "pointer")
                        run.append(q)
            self.ptrs = {}
            for q in run:
                s = getattr(self, "_last", None)
                if s is not None and s in self.ptrs and q == s + 4 * self.ptrs[s]:
                    self.ptrs[s] += 1
                else:
                    self.ptrs[q] = 1
                    self._last = q
            self._pointers()
            self._gaps()
            self._pointers()
            if len(self.tier) == before:
                break
        # one pointer by itself in unread data may be chance; it is still shown when the trace read it as a word
        self.ptrs = {s: n for s, n in self.ptrs.items() if n > 1 or self.isdata[s]}

    def _gaps(self):
        heads = sorted(self.tier)
        for x, y in zip(heads, heads[1:]):
            a = x + self.ins(x, self.thumb[x]).size
            if y - a < 4 or y - a > 0x10000 or not self.thumb[x]:
                continue
            tries = 0
            while a < y - 1 and tries < 400:
                if self.map[a] != FREE or self.isdata[a]:
                    a += 1
                    continue
                a += a & 1
                if a >= y:
                    break
                if self.rom[a:a + 2] in (b"\0\0", b"\xC0\x46"):         # padding: lsl r0, r0, #0 and nop
                    a += 2
                    continue
                op = self.half(a)
                tries += 1
                if (op & 0xFF00 == 0xB500 or (not a & 3 and y - a < 0x400)) and self._flow([(a, True)], GUESS, True):
                    self.funcs.setdefault(a, "gap")
                a += 2

    # ---- output ------------------------------------------------------------
    def _names(self):
        self.names, self.ramnames = {}, {}
        for k, v in self.labels.get("ram", {}).items():
            if v.get("name"):
                self.ramnames[int(k, 16)] = v["name"]
        for k, v in self.labels.get("rom", {}).items():
            if v.get("name"):
                self.names[parse(k)] = v["name"]
        for a in self.funcs:
            if self.map[a] == HEAD:
                self.names.setdefault(a, "fn_" + fmt(a))
        for a in self.jumps:
            if self.map[a] == HEAD:
                self.names.setdefault(a, "loc_" + fmt(a))
        for s in self.tables:
            self.names.setdefault(s, "jtbl_" + fmt(s))
            for d in self.tables[s][0]:
                if self.map[d] == HEAD:
                    self.names.setdefault(d, "loc_" + fmt(d))
        for s in self.ptrs:
            self.names.setdefault(s, "ptrs_" + fmt(s))
        self.names.setdefault(0, "Start")

    def value(self, v):
        """What a 32-bit value names, or None."""
        if self.in_rom(v):
            d = v - BASE
            if d in self.names:
                return self.names[d]
            if v & 1 and d - 1 in self.names and self.map[d - 1] == HEAD:
                return self.names[d - 1] + "+1"
            return None
        if v in self.ramnames:
            return self.ramnames[v]
        return HW.get(v)

    def sym(self, v):
        if self.in_rom(v) and v - BASE in self.names:
            return self.names[v - BASE]
        return "0x%08X" % v

    def items(self):
        """[offset, size, kind, text, comment]; kind: "c" + tier + T or A for code, "w" words, "d" bytes or text, "r" raw run"""
        self._names()
        out, self.xrefs = [], {}
        a, m = 0, self.map
        ram_starts = {p: v for p, v in self.ramcode.items()}

        def ref(v, frm, kind):
            self.xrefs.setdefault(v, []).append((frm, kind))
        while a < self.size:
            k = m[a]
            note = "runs at %08X" % ram_starts[a][0] if a in ram_starts else ""
            if k == HEAD:
                t = self.thumb[a]
                i = self.ins(a, t)
                n = i.size
                if n > 2 and t and m[a + 2] == HEAD:
                    n = 2
                    i = arm7.Ins(".inst 0x%04X" % self.half(a), 2, "bad", op=self.half(a))
                elif i.kind != "bad" and not i.text.startswith(".inst") and (i.target is not None or i.lit is not None):
                    i = arm7.decode(self.rom, a, BASE + a, t, self.sym)
                c = ""
                if i.lit is not None and self.in_rom(i.lit) and self.lits.get(i.lit - BASE) == 4 and i.lit - BASE <= self.size - 4:
                    v = self.word(i.lit - BASE)
                    c = "= " + (self.value(v) or "0x%X" % v)
                    ref(v & ~1 if self.in_rom(v) and v & 1 and v - 1 - BASE in self.names else v, a, "p")
                elif i.kind == "swi":
                    s = i.op & 255 if t else i.op >> 16 & 255
                    c = SWI.get(s, "")
                if i.target is not None:
                    ref(i.target, a, "c" if i.kind == "bl" else "j")
                out.append([a, n, "c" + TIER[self.tier[a]] + ("T" if t else "A"), i.text, "; ".join(x for x in (note, c) if x)])
                a += n
                continue
            if k == LIT and not a & 3 and self.lits.get(a) == 4 and m[a:a + 4] == bytes([LIT]) * 4:
                v = self.word(a)
                out.append([a, 4, "w", ".word 0x%08X" % v, self.value(v) or ""])
                a += 4
                continue
            if a in self.tables:
                for d in self.tables[a][0]:
                    v = self.word(a)
                    out.append([a, 4, "w", ".word 0x%08X" % v, self.value(v) or ""])
                    ref(BASE + d, a, "t")
                    a += 4
                continue
            if a in self.ptrs and all(m[a + q] == FREE for q in range(4)):
                for _ in range(self.ptrs[a]):
                    if any(m[a + q] != FREE for q in range(4)):
                        break
                    v = self.word(a)
                    out.append([a, 4, "w", ".word 0x%08X" % v, self.value(v) or ""])
                    ref(v & ~1, a, "t")
                    a += 4
                continue
            e = a + 1
            while e < self.size and m[e] == k and m[e] not in (HEAD, TABLE) and e not in self.ptrs and e not in self.names and e - a < (1 << 30) and e not in self.lits:
                e += 1
            out += self._data(a, e)
            a = e
        for f, to, lr in self.trace["edges"]:
            fr = f - BASE
            if self.in_rom(lr) and self._called(f, to, lr):
                fr = (lr & ~1) - BASE - 4
            if 0 <= fr < self.size:
                ref(to & ~1, fr, "d")
        return out

    def _data(self, a, e):
        """Rows for data between two offsets: what the labels ask for, text, short runs as bytes, the rest as one line."""
        out = []
        lab = self.labels.get("rom", {}).get(fmt(a), {})
        if lab.get("data") in ("w", "h", "b"):
            w = {"w": 4, "h": 2, "b": 1}[lab["data"]]
            stop, per = min(e, a + w * lab.get("count", 1)), 16 // w if w < 4 else 1
            while a + w <= stop:
                q = min(stop, a + per * w)
                v = [int.from_bytes(self.rom[x:x + w], "little") for x in range(a, q - w + 1, w)]
                out.append([a, len(v) * w, "w" if w == 4 else "d", {4: ".word ", 2: ".hword ", 1: ".byte "}[w] + ", ".join("0x%0*X" % (2 * w, x) for x in v),
                            (self.value(v[0]) or "") if w == 4 else ""])
                a += len(v) * w
        if e - a <= 48:
            z = self.rom[a:e]
            if e - a > 3 and len(set(z)) == 1:
                out.append([a, e - a, "d", ".fill %d, 0x%02X" % (e - a, z[0]), ""])
                return out
            while a < e:
                q = min(e, (a | 15) + 1)
                out.append([a, q - a, "d", ".byte " + ", ".join("0x%02X" % x for x in self.rom[a:q]), ""])
                a = q
            return out
        p = a
        for g in _TEXT.finditer(self.rom, a, e):
            s = g.group(0)
            if len(s) < 12 or sum(ch in b"etaoinsrhldcu ETAOINSRHLDCU" for ch in s) < len(s) * .55:
                continue
            if g.start() > p:
                out.append(self._raw(p, g.start()))
            out.append([g.start(), len(s), "d", '.ascii "%s"' % s.decode("ascii").replace("\\", "\\\\").replace('"', '\\"'), ""])
            p = g.end()
        if p < e:
            out.append(self._raw(p, e))
        return out

    def _raw(self, a, e):
        note, i = [], bisect.bisect_left(self._rstart, a)
        i = max(0, i - 1)
        got, by = 0, {}
        while i < len(self._reads) and self._reads[i][0] < e:
            lo, hi, w, rd, fl = self._reads[i]
            if hi >= a:
                n = min(hi + w, e) - max(lo, a)
                got += n
                k = (rd, w, fl)
                by[k] = by.get(k, 0) + n
            i += 1
        z = self.rom[a:e]
        if len(set(z[:64])) == 1 and z == z[:1] * len(z):
            return [a, e - a, "r", ".fill %d, 0x%02X" % (e - a, z[0]), ""]
        if got:
            top = sorted(by.items(), key=lambda kv: -kv[1])[:4]
            note = "read: %d bytes, by %s" % (got, ", ".join("%s%s (%d-bit%s)" % (
                self._at(rd), "", w * 8, ", DMA" if fl & DMA else ", BIOS call" if fl & BIOS else "") for (rd, w, fl), _ in top))
            if len(by) > 4:
                note += " and %d more" % (len(by) - 4)
        return [a, e - a, "r", ".raw %d" % (e - a), note or ""]

    def _at(self, bus):
        """An instruction's address with the routine it is in."""
        if not self.in_rom(bus):
            return "%08X" % bus
        i = bisect.bisect_right(self._fstart, bus - BASE) - 1
        if i >= 0 and bus - BASE - self._fstart[i] < 0x2000:
            s = self._fstart[i]
            d = bus - BASE - s
            return self.names[s] + ("+%X" % d if d else "")
        return "%08X" % bus

    def comment_block(self, a):
        lines = ["; " + x for x in self.labels.get("rom", {}).get(fmt(a), {}).get("pre", [])]
        by = {}
        for f, k in self.xrefs.get(BASE + a, []):
            by.setdefault(k, []).append(f)
        word = {"c": "called from", "j": "jumped to from", "d": "called or jumped to through a register from", "t": "in the table at", "p": "address taken at"}
        for k in "cjdtp":
            if k in by:
                fs = sorted(set(by[k]))
                lines.append("; %s %s%s" % (word[k], ", ".join(fmt(f) for f in fs[:10]), " and %d more" % (len(fs) - 10) if len(fs) > 10 else ""))
        return lines

    def to_json(self):
        self._reads = self.trace["reads"]
        self._rstart = [r[0] for r in self._reads]
        self._names()
        self._fstart = sorted(a for a in self.funcs if a in self.names)
        items = self.items()
        lab = {parse(k): v for k, v in self.labels.get("rom", {}).items()}
        for it in items:
            c = lab.get(it[0], {}).get("comment")
            if c:
                it[4] = c + (" (%s)" % it[4] if it[4] else "")
        counts = {t: 0 for t in (RAN, FLOW, GUESS)}
        for it in items:
            if it[2][0] == "c":
                counts[self.tier[it[0]]] += it[1]
        pre = {}
        for a in sorted(set(self.names) | set(lab)):
            b = self.comment_block(a)
            if b:
                pre[fmt(a)] = b
        named = set(BASE + a for a in self.names) | set(self.ramnames)
        return {"_meta": dict(self.labels.get("_meta", {}), size=self.size, header_title=self.rom[0xA0:0xAC].split(b"\0")[0].decode("ascii", "replace"),
                              game_code=self.rom[0xAC:0xB0].decode("ascii", "replace"), maker=self.rom[0xB0:0xB2].decode("ascii", "replace"), revision=self.rom[0xBC],
                              code_bytes={"ran": counts[RAN], "flow": counts[FLOW], "guess": counts[GUESS]}, traced_instructions=len(self.ran),
                              thumb=sum(self.thumb.values()), arm=len(self.thumb) - sum(self.thumb.values()), routines=len(self._fstart), jump_tables=len(self.tables),
                              pointer_tables=len(self.ptrs), ram_code=[[fmt(p), "%08X" % v[0], v[1]] for p, v in sorted(self.ramcode.items())],
                              inst=sum(1 for it in items if it[2][0] == "c" and it[3].startswith(".inst")), clashes=self.clash),
                "names": {fmt(a): n for a, n in sorted(self.names.items())}, "pre": pre,
                "xrefs": {"%08X" % v: [[fmt(f), k] for f, k in sorted(set(r))][:200] for v, r in sorted(self.xrefs.items())
                          if v in named or v >> 24 in (2, 3, 4)},
                "ram": self.labels.get("ram", {}), "items": items}


_TEXT = re.compile(rb"[ -~\n]{12,}")


def render(j, lo=0, hi=None, rom=None, limit=None):
    """Text lines of a listing dict between two file offsets."""
    names, pre, items = j["names"], j["pre"], j["items"]
    starts = [it[0] for it in items]
    i = max(0, bisect.bisect_right(starts, lo) - 1)
    out, mode, n = [], None, 0
    if lo == 0 and limit is None:
        m = j["_meta"]
        out += ["; %s (%s, revision %d), %d KB" % (m.get("title") or m["header_title"], m["game_code"], m["revision"], m["size"] >> 10)]
        out += ["; " + x for x in m.get("notes", [])]
        for p, r, k in m["ram_code"]:
            out.append("; %d bytes from %s run at %s" % (k, p, r))
    while i < len(items) and (hi is None or items[i][0] < hi) and (limit is None or n < limit):
        a, size, kind, text, comment = items[i]
        key = fmt(a)
        if kind[0] == "c" and kind[2] != mode:
            mode = kind[2]
            out.append(".thumb" if mode == "T" else ".arm")
        if key in names or key in pre:
            out.append("")
            out += pre.get(key, [])
            if key in names:
                out.append(names[key] + ":")
        tier = kind[1] if kind[0] == "c" else " "
        raw = "%-9s" % (rom[a:a + 4].hex() if size == 4 else rom[a:a + size].hex() if size < 4 else "") if rom is not None else ""
        line = "%s %s %s%s" % (key, tier, raw, text)
        out.append("%-58s ; %s" % (line, comment) if comment else line)
        i += 1
        n += 1
    return out


def score(rom, trace):
    """How much of what the tracer ran does static analysis find by itself?"""
    l = Listing(rom, None, {})
    full = _expand(trace["thumb"], 2)
    full = {a for a in full if rom[a + 1] & 0xF8 != 0xF8}
    hit = sum(1 for a in full if l.map[a] == HEAD)
    isdata = bytearray(len(rom))
    for lo, hi, w, rd, fl in trace["reads"]:
        isdata[lo:hi + w] = b"\1" * (hi + w - lo)
    bad = {t: 0 for t in (FLOW, GUESS)}
    for a, t in l.tier.items():
        bad[t] += isdata[a]
    print("static analysis alone: %d of %d executed Thumb instructions found (%.1f%%); %d of its %d instructions lie on bytes read as data (flow %d, guess %d)" % (
        hit, len(full), 100 * hit / max(1, len(full)), sum(bad.values()), len(l.tier), bad[FLOW], bad[GUESS]))


def load_listing(path):
    if path.endswith(".gz"):
        import gzip
        with gzip.open(path, "rt") as f:
            return json.load(f)
    with open(path) as f:
        return json.load(f)


def where(j, t):
    """An address or a name -> file offset"""
    for k, n in j["names"].items():
        if n == t:
            return parse(k)
    return parse(t)


def query(path, cmd, n):
    j = load_listing(path)
    if not cmd:
        print(json.dumps(j["_meta"], indent=1))
    elif cmd[0] == "show":
        print("\n".join(render(j, where(j, cmd[1]), limit=n)))
    elif cmd[0] == "refs":
        t = cmd[1].upper()
        for k, name in list(j["names"].items()) + [(k, v.get("name")) for k, v in j["ram"].items()]:
            if name == cmd[1]:
                t = k
        for v, name in HW.items():
            if name == t:
                t = "%08X" % v
        by = {fmt(it[0]): it for it in j["items"] if it[2][0] in "cw"}
        word = {"c": "call", "j": "jump", "d": "computed", "t": "table", "p": "address"}
        for f, k in j["xrefs"].get(t, []):
            print("%s  %-9s %s" % (f, word[k], by[f][3] if f in by else ""))
    elif cmd[0] == "find":
        for it in j["items"]:
            if cmd[1] in it[3] or cmd[1] in it[4]:
                print("%s  %s%s" % (fmt(it[0]), it[3], "  ; " + it[4] if it[4] else ""))
    else:
        sys.exit("unknown command " + cmd[0])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom", nargs="?")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--json")
    ap.add_argument("--text")
    ap.add_argument("--listing")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--no-guess", action="store_true")
    ap.add_argument("-n", type=int, default=40, help="rows to show")
    ap.add_argument("cmd", nargs="*")
    a = ap.parse_args()
    if a.listing:
        return query(a.listing, ([a.rom] if a.rom else []) + a.cmd, a.n)
    rom = open(a.rom, "rb").read()
    if a.score:
        return score(rom, load_trace(a.trace))
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    j = Listing(rom, load_trace(a.trace), labels, guess=not a.no_guess).to_json()
    print(json.dumps({k: v for k, v in j["_meta"].items() if k != "ram_code"}))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(j, f, separators=(",", ":"))
    if a.text:
        with open(a.text, "w") as f:
            f.write("\n".join(render(j, rom=rom)) + "\n")


if __name__ == "__main__":
    sys.exit(main())
