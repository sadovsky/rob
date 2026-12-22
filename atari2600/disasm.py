#!/usr/bin/env python3
"""Annotated 6507 listing of an Atari 2600 ROM, bank by bank.

    disasm.py game.a26 [--trace game.trace.json] [--labels game.labels.json]
              --json game.json [--text game.txt]
    disasm.py game.a26 --trace game.trace.json --score    # grade static analysis against the trace
    disasm.py --listing game.json show 0:F123 [-n 60]     # print part of a listing
    disasm.py --listing game.json refs 80                 # who names this address (80, w:1B, r:0C, 0:F123)
    disasm.py --listing game.json find "sta  GRP0"        # search instruction text

ROM addresses are written bank:address (`1:F4A2`), in the address the game
itself runs the bank at; any mirror of it is accepted on input. A bank is 4 KB
(2 KB in a 2 KB game, a 1 KB slice in an E0 one). Internally everything is a
file offset. The scheme comes from the trace (Stella's detection), --scheme, or
the file size.

Code is found in three tiers, strongest first:

  ran    every instruction the tracer executed (lab.py cover / explore write
         the trace); tier column blank
  flow   shown with `.`: statically reachable from the reset vector or from code
         that ran, such as the target of a branch the trace never saw taken, or
         the code behind one always taken when it runs on into known code
  guess  shown with `?`: what follows a branch that was always taken (or a jsr
         that never came back) when it decodes cleanly but does not lead back
         into known code. 2600 programs use `bne` as a two-byte `jmp` with data
         behind it, so this can be data. Also untraced entries of a jump table
         whose other entries ran, and bytes after a routine's end that decode
         cleanly and jump or call into code already known.

Bytes the trace saw read as data are never decoded as code unless they ran.
An instruction whose operand is itself executed (`bit $xxxx` to skip two bytes)
is shown as `db` with the skip in the comment, then the inner instruction.

The beam column of an instruction that ran says where the beam was when it
started: part of the frame, scanlines, colour clocks.

    P 40-191 c0-68       S vertical sync, V vertical blank, P picture (VBLANK
                         off), O overscan; scanlines counted from the end of
                         VSYNC; colour clocks 0-227 (0-67 horizontal blank,
                         68 the leftmost pixel); x: ran only in irregular
                         frames (power-on, a restart without vertical sync),
                         so the lines are not places on the screen

Lines are the union over everything traced, gaps of up to 8 lines closed
(the JSON keeps them all). A label is headed "kernel" when an instruction under
it wrote graphics, colour or WSYNC in the picture on at least 4 lines.

Data rows say what the bytes were used for, as far as the tracer could follow
them from the table to a register: "player 0 graphics", or "(altered)" when the
value was masked, shifted or combined on the way. "not read" bytes were not
touched in the trace. A row without a note continues the one above it.

An operand that names a register, RAM or ROM through a mirror address carries
the address as written: `lda INPT4@3C`, `jmp loc_F123@D123`.

Labels file (hand edited):

    {"_meta": {"title": "...", "notes": ["..."]},
     "rom": {"1:F4A2": {"name": "Draw_Player", "comment": "...", "pre": ["lines above"]}},
     "ram": {"80": {"name": "PlayerX", "size": 1, "comment": "..."},
             "S10": {"name": "Row_Colours", "size": 16}}}       (S00-S7F: cartridge RAM)

A RAM key with a bank, "1:A6", is a name that only the code of that bank uses
and goes before the plain one: for programs whose banks share the same cells.

A "rom" entry may carry "data": "b" to end the row before it and show plain
bytes, and "code": true to force a decode from that address.
"""
import argparse
import bisect
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m6502  # noqa: E402

RAN, FLOW, GUESS = 1, 2, 3
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
INDIRECT, FAR = 1, 2
VSYNC, VBLANK, PICTURE, OVERSCAN, IRREGULAR = 1, 2, 4, 8, 16
USES = ["GRP0", "GRP1", "PF", "COLUP", "COLUPF", "COLUBK", "audio", "motion", "control", "pointer", "jump", "timer"]
USE_TEXT = {"GRP0": "player 0 graphics", "GRP1": "player 1 graphics", "PF": "playfield", "COLUP": "player colour",
            "COLUPF": "playfield colour", "COLUBK": "background colour", "audio": "sound", "motion": "HMxx motion",
            "control": "TIA control", "pointer": "address bytes", "jump": "jump address bytes", "timer": "timer"}

TIA_W = dict(enumerate(
    "VSYNC VBLANK WSYNC RSYNC NUSIZ0 NUSIZ1 COLUP0 COLUP1 COLUPF COLUBK CTRLPF REFP0 REFP1 PF0 PF1 PF2 RESP0 RESP1 "
    "RESM0 RESM1 RESBL AUDC0 AUDC1 AUDF0 AUDF1 AUDV0 AUDV1 GRP0 GRP1 ENAM0 ENAM1 ENABL HMP0 HMP1 HMM0 HMM1 HMBL "
    "VDELP0 VDELP1 VDELBL RESMP0 RESMP1 HMOVE HMCLR CXCLR".split()))
TIA_R = dict(enumerate(
    "CXM0P CXM1P CXP0FB CXP1FB CXM0FB CXM1FB CXBLPF CXPPMM INPT0 INPT1 INPT2 INPT3 INPT4 INPT5".split()))
RIOT_W = {0x280: "SWCHA", 0x281: "SWACNT", 0x282: "SWCHB", 0x283: "SWBCNT", 0x284: "PA7NEG", 0x285: "PA7POS",
          0x294: "TIM1T", 0x295: "TIM8T", 0x296: "TIM64T", 0x297: "T1024T"}
RIOT_R = {0x280: "SWCHA", 0x281: "SWACNT", 0x282: "SWCHB", 0x283: "SWBCNT", 0x284: "INTIM", 0x285: "TIMINT"}
WRITE_REGS = {**TIA_W, **RIOT_W}
READ_REGS = {**TIA_R, **RIOT_R}
GRAPHICS = {0x02, 0x06, 0x07, 0x08, 0x09, 0x0D, 0x0E, 0x0F, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F}
KERNEL_LINES = 4
VECTORS = {0xFFA: "NMI", 0xFFC: "RESET", 0xFFE: "IRQ/BRK"}

# scheme -> (bank size, {low 12 bits of a hotspot: bank it maps})
SCHEMES = {"2K": (0x800, {}), "4K": (0x1000, {}), "F8": (0x1000, {0xFF8: 0, 0xFF9: 1}),
           "F6": (0x1000, {0xFF6: 0, 0xFF7: 1, 0xFF8: 2, 0xFF9: 3}),
           "F4": (0x1000, {0xFF4 + _i: _i for _i in range(8)}), "FE": (0x1000, {}), "E0": (0x400, {}),
           "DPC": (0x1000, {0xFF8: 0, 0xFF9: 1})}


def norm(addr, write):
    """An address below the cartridge with its mirrors folded away (the tracer does the same)."""
    a = addr & 0x1FFF
    if a & 0x1000:
        return a
    if not a & 0x80:
        return a & 0x3F if write else a & 0x0F
    if not a & 0x200:
        return 0x80 | (a & 0x7F)
    if not write:
        return 0x280 | (a & 7 if a & 4 == 0 else 4 | (a & 1))
    return (0x294 | (a & 3) if a & 0x10 else 0x284 | (a & 1)) if a & 4 else 0x280 | (a & 3)


class Space:
    """File offsets and the addresses they are written as."""

    def __init__(self, size, scheme, org=None, rom=None):
        self.size, self.scheme = size, scheme
        base = scheme[:-2] if scheme.endswith("SC") else scheme
        self.sc = scheme.endswith("SC")
        self.bank_size, self.hotspots = SCHEMES.get(base, (min(0x1000, size), {}))
        if size < self.bank_size:
            self.bank_size = size
        self.banks = -(-size // self.bank_size)
        self.org = list(org or [])
        while len(self.org) < self.banks:
            self.org.append(self._default_org(len(self.org), rom))

    def _default_org(self, b, rom):
        """Where a bank runs when no trace says: where its reset vector points, else the top of memory."""
        if self.scheme == "FE":
            return 0xD000 if b else 0xF000
        if self.scheme == "E0":
            return 0xFC00 if b == 7 else 0xF000
        end = (b + 1) * self.bank_size
        if rom and self.bank_size >= 0x800 and end <= len(rom):
            v = rom[end - 4] | rom[end - 3] << 8
            if v & 0x1000:
                return v & ~(self.bank_size - 1)
        return 0x10000 - self.bank_size

    def bus(self, off):
        return self.org[off // self.bank_size] | (off % self.bank_size)

    def fmt(self, off):
        return "%X:%04X" % (off // self.bank_size, self.bus(off))

    def parse(self, text):
        if ":" in text:
            b, a = text.split(":")
            return int(b, 16) * self.bank_size + int(a, 16) % self.bank_size
        return int(text, 16)

    def bank(self, off):
        return off // self.bank_size


def load_trace(path):
    """What lab.py cover / explore wrote:
    scheme  the bank-switching scheme Stella chose
    code    [offset of each executed instruction...]
    data    [[lo, hi, reader or null]...]
    edges   [[from, to, 1 indirect / 2 other bank]...], jumps [[from, lo, hi, target, 1 rts / 0 jmp ()]...]
    org     per bank {address the bank ran at: instructions seen there}
    taken, passed   branches that went, and that fell through
    ram, register   instructions indexed from page zero (`lda $02,x`) that reached RAM, or a register
    use     {offset: use bits}, beam {offset: [phases, first clock, last clock, [[lo, hi] lines...]]}
    slots   E0: {offset: [slice in window 0, 1, 2]}"""
    if not path or not os.path.exists(path):
        return empty_trace()
    with open(path) as f:
        t = json.load(f)
    for k in ("use", "beam", "slots"):
        t[k] = {int(a): v for a, v in t[k].items()}
    return t


def empty_trace():
    return {"scheme": None, "code": [], "data": [], "edges": [], "jumps": [], "org": {}, "ram": [], "register": [],
            "taken": [], "passed": [], "use": {}, "beam": {}, "slots": {}}


def runs_of(bits):
    """A line bit set as [[lo, hi]...]."""
    out, i = [], 0
    while bits >> i:
        if bits >> i & 1:
            j = i
            while bits >> j + 1 & 1:
                j += 1
            out.append([i, j])
            i = j + 1
        i += 1
    return out


def lines_of(runs):
    v = 0
    for lo, hi in runs:
        v |= (1 << hi + 1) - (1 << lo)
    return v


def save_trace(path, core, old=None):
    """Merge what a traced core has seen into the trace file at `path`."""
    old = old or load_trace(path)
    if old["scheme"] not in (None, core.scheme):
        sys.exit("%s was made with scheme %s, this run used %s" % (path, old["scheme"], core.scheme))
    cdl, br, addrs = core.cdl(), core.branches(), core.addrs()
    new = {"scheme": core.scheme}
    new["code"] = sorted(set(old["code"]) | set(a for a, b in enumerate(cdl) if b & 1))
    data = {}
    for lo, hi, rd in old["data"]:
        for a in range(lo, hi + 1):
            data[a] = rd
    for a, rd in core.readers().items():
        data.setdefault(a, rd)
    runs = []
    for a in sorted(data):
        if runs and runs[-1][1] == a - 1 and runs[-1][2] == data[a]:
            runs[-1][1] = a
        else:
            runs.append([a, a, data[a]])
    new["data"] = runs
    new["edges"] = [list(e) for e in sorted(set(map(tuple, old["edges"])) | set(core.edges()))]
    new["jumps"] = [list(e) for e in sorted(set(map(tuple, old["jumps"])) | set(core.jumps()))]
    new["taken"] = sorted(set(old["taken"]) | set(a for a, b in enumerate(br) if b & 1))
    for k, bit in (("ram", 8), ("register", 4)):
        new[k] = sorted(set(old.get(k, [])) | set(a for a, b in enumerate(br) if b & bit))
    new["passed"] = sorted(set(old["passed"]) | set(a for a, b in enumerate(br) if b & 2))
    # where each bank runs: opcodes count, data only when the bank has no code
    bs = Space(len(core.rom), core.scheme).bank_size
    org = {}
    for a, b in enumerate(cdl):
        if b & 3 and addrs[a]:
            k = "%04X" % (addrs[a] & ~(bs - 1) & 0xFFFF)
            v = org.setdefault(str(a // bs), {})
            v[k] = v.get(k, 0) + (100 if b & 1 else 1)
    for b, v in old["org"].items():
        for k, n in v.items():
            d = org.setdefault(b, {})
            d[k] = max(d.get(k, 0), n)
    new["org"] = org
    use = dict(old["use"])
    for a, v in core.uses().items():
        use[a] = use.get(a, 0) | v
    new["use"] = {a: use[a] for a in sorted(use)}
    beam = dict(old["beam"])
    for a, (ph, lo, hi, bits) in core.beams().items():
        if a in beam:
            p = beam[a]
            if (p[0] ^ ph) & IRREGULAR:         # lines from regular frames replace the others
                if ph & IRREGULAR:
                    continue
                p = [ph, lo, hi, []]
            ph, lo, hi, bits = ph | p[0], min(lo, p[1]), max(hi, p[2]), bits | lines_of(p[3])
        beam[a] = [ph, lo, hi, runs_of(bits)]
    new["beam"] = {a: beam[a] for a in sorted(beam)}
    slots = dict(old["slots"])
    for a, v in core.slots().items():
        p = slots.get(a)
        slots[a] = [x if not p or x == y else None for x, y in zip(v, p or v)]
    new["slots"] = {a: slots[a] for a in sorted(slots)}
    with open(path, "w") as f:
        json.dump(new, f, separators=(",", ":"))
    return new


def beam_text(b, gap=8):
    """`P 40-191 c0-68` for a beam record."""
    ph = "".join(ch for bit, ch in ((VSYNC, "S"), (VBLANK, "V"), (PICTURE, "P"), (OVERSCAN, "O"),
                                      (IRREGULAR, "x")) if b[0] & bit)
    runs = []
    for lo, hi in b[3]:
        if runs and lo - runs[-1][1] <= gap:
            runs[-1][1] = hi
        else:
            runs.append([lo, hi])
    if len(runs) > 3:
        text = "%d-%d~" % (runs[0][0], runs[-1][1])     # ~: in several bands
    else:
        text = ",".join("%d" % lo if lo == hi else "%d-%d" % (lo, hi) for lo, hi in runs)
    return "%s %s c%s" % (ph, text, b[1] if b[1] == b[2] else "%d-%d" % (b[1], b[2]))


class Listing:
    def __init__(self, rom, trace=None, labels=None, guess=True, scheme=None):
        self.rom, self.size = rom, len(rom)
        self.trace = t = trace or empty_trace()
        self.labels = labels or {}
        self.guess = guess
        scheme = scheme or t["scheme"] or {0x800: "2K", 0x1000: "4K", 0x2000: "F8", 0x4000: "F6"}.get(self.size, "4K")
        org = []
        sp = Space(self.size, scheme, rom=rom)
        for b in range(sp.banks):
            v = t["org"].get(str(b))
            org.append(int(max(sorted(v), key=lambda k: v[k]), 16) if v else sp.org[b])
        self.sp = Space(self.size, scheme, org)
        self.isdata = bytearray(self.size)
        self.reader = {}
        for lo, hi, rd in t["data"]:
            for a in range(lo, min(hi, self.size - 1) + 1):
                self.isdata[a] = 1
                self.reader[a] = rd
        self._ran = set(a for a in t["code"] if a < self.size)
        self.far, self.ind = {}, {}
        for f, to, kind in t["edges"]:
            (self.far if kind == FAR else self.ind).setdefault(f, set()).add(to)
        self.targets = set(x for ts in self.ind.values() for x in ts)
        self.taken, self.passed = set(t["taken"]), set(t["passed"])
        self.to_ram, self.to_reg = set(t.get("ram", ())), set(t.get("register", ()))
        self.rom_lab = {self.sp.parse(k): v for k, v in self.labels.get("rom", {}).items()}
        self.analyze()

    # ---- addresses ---------------------------------------------------------
    def resolve(self, off, addr, bank=None):
        """The file offset a cartridge address means to the instruction at `off`, or None when not known."""
        if not addr & 0x1000:
            return None
        sp, lo = self.sp, addr & 0xFFF
        if sp.sc and lo < 0x100:
            return None
        if sp.scheme == "FE":
            t = lo + (0 if addr & 0x2000 else 0x1000)
        elif sp.scheme == "E0":
            w = lo >> 10
            if w == 3:
                s = 7
            else:
                s = (self.slots.get(off) or (None,) * 3)[w]
                if s is None and sp.bank(off) != 7 and sp.org[sp.bank(off)] >> 10 & 3 == w:
                    s = sp.bank(off)            # its own window
            if s is None:
                return None
            t = s * 0x400 + (lo & 0x3FF)
        else:
            if sp.scheme == "DPC" and lo < 0x80:
                return None
            t = (sp.bank(off) if bank is None else bank) * sp.bank_size + lo % sp.bank_size
        return t if t < self.size else None

    def _next(self, a, ins):
        """Where the instruction after the one at `a` is: elsewhere when this one touches a hotspot."""
        n = a + ins.size
        for t in self.far.get(a, ()):
            if ins.flow is None and t != n:
                return t
        if ins.mode in ("abs", "abx", "aby") and ins.arg & 0x1000 and self.sp.hotspots:
            b = self.sp.hotspots.get(ins.arg & 0xFFF)
            if b is not None and ins.mode == "abs":
                n = b * self.sp.bank_size + n % self.sp.bank_size
        if self.sp.scheme == "E0" and ins.mode == "abs" and ins.arg & 0x1000 and 0xFE0 <= ins.arg & 0xFFF < 0xFF8:
            w = (ins.arg & 0x1F) >> 3
            here = self.slots.get(a)
            if here and n not in self.slots:
                s = list(here)
                s[w] = ins.arg & 7
                self.slots[n] = s
                if self.sp.bank(a) != 7 and self.sp.org[self.sp.bank(a)] >> 10 & 3 == w:
                    n = (ins.arg & 7) * 0x400 + n % 0x400
        elif self.sp.scheme == "E0" and a in self.slots:
            self.slots.setdefault(n, self.slots[a])
        return n

    # ---- code discovery ----------------------------------------------------
    def _always(self, prev, ins):
        """Is this branch taken every time, judging by the instruction before it?"""
        if prev is None:
            return False
        p, m = prev, ins.mnem
        if p.mnem == "clc" and m == "bcc" or p.mnem == "sec" and m == "bcs" or p.mnem == "clv" and m == "bvc":
            return True
        if p.mode == "imm" and p.mnem in ("lda", "ldx", "ldy"):
            return {"bne": p.arg != 0, "beq": p.arg == 0, "bpl": p.arg < 0x80, "bmi": p.arg >= 0x80}.get(m, False)
        return False

    def _descend(self, seeds, tier, strict=0, min_count=2):
        """Follow code from the seeds. strict 1 (one side of a branch the trace
        never saw, table entries): the whole reach is dropped if any of it
        fails to decode, uses an undocumented opcode or brk, or collides with
        data or other code. strict 2 (guesses): also dropped if it holds
        filler or never jumps or calls to a place known code already uses."""
        work = [(s, None) for s in seeds]
        added, ok, anchored, count = [], True, False, 0
        self.joined = False             # the first stretch ran on into code known before
        mine, first = set(), True
        rom = self.rom
        while work:
            a, prev = work.pop()
            while True:
                if a in self.ins:
                    if first and self.tier[a] != GUESS and a not in mine:
                        self.joined = True
                    break
                if a < 0 or a >= self.size or self.owner[a]:
                    ok = False
                    break
                ins = m6502.decode(rom, a, self.sp.bus(a))
                ran = a in self._ran
                if ins is None:
                    ok = False
                    break
                if not ran:
                    span = range(a, a + ins.size)
                    if any(self.isdata[x] or self.owner[x] for x in span) or ins.flow in ("brk", "jam") or \
                            self.sp.bank(a) != self.sp.bank(a + ins.size - 1) or a >= self.vec:
                        ok = False
                        break
                    if any(x in self._ran for x in span[1:]) or strict and ins.undoc or \
                            strict == 2 and rom[a] in (0x00, 0xFF, 0xEA):
                        ok = False
                        break
                inner = [k for k in range(1, ins.size) if a + k in self._ran]
                self.ins[a] = ins
                self.tier[a] = tier if not ran else RAN
                n = inner[0] if inner else ins.size
                if inner:
                    self.skips[a] = n
                for k in range(n):
                    self.owner[a + k] = 1
                added.append((a, n))
                mine.add(a)
                count += 1
                nxt = self._next(a, ins)
                t = None
                if ins.flow in ("branch", "jsr", "jmp"):
                    seen = self.far.get(a)
                    if ins.flow == "branch":
                        t = a + ins.size + ((ins.arg - self.sp.bus(a) - 2 + 0x8000 & 0xFFFF) - 0x8000)
                    elif seen and len(seen) == 1:
                        t = next(iter(seen))
                    elif not seen:
                        t = self.resolve(a, ins.arg)
                    if t is not None and 0 <= t < self.size:
                        self.tgt[a] = t
                        if t in self._anchors and ins.size == 3:
                            anchored = True
                        if ins.flow == "branch" and a in self.passed and a not in self.taken and t not in self._ran:
                            self._maybe.append((t, True))
                        elif strict and (self.isdata[t] or self.owner[t] and t not in self.ins):
                            ok = False
                            break
                        else:
                            work.append((t, None))
                    elif strict:
                        ok = False
                        break
                for t2 in self.far.get(a, ()):
                    if ins.flow in ("jsr", "jmp"):
                        work.append((t2, None))
                if ins.flow in m6502.ENDS:
                    break
                if ins.flow == "branch" and nxt not in self._ran:
                    if a in self.taken and a not in self.passed:
                        self._maybe.append((nxt, False))    # always went: what follows may be data
                        break
                    if self._always(prev, ins):
                        break
                if ins.flow == "jsr" and ran and nxt not in self._ran:
                    self._maybe.append((nxt, False))    # called and never came back
                    break
                a, prev = nxt, ins
            first = False
            if strict and not ok:
                break
        if strict and (not ok or strict == 2 and not anchored or count < min_count):
            for a, n in added:
                del self.ins[a], self.tier[a]
                self.tgt.pop(a, None)
                self.skips.pop(a, None)
                for k in range(n):
                    self.owner[a + k] = 0
            return False
        return True

    def analyze(self):
        self.ins, self.tier, self.tgt, self.skips = {}, {}, {}, {}
        self.owner = bytearray(self.size)   # 1 instruction byte
        self.slots = dict(self.trace["slots"])
        self.dref, self.names, self.xrefs = {}, {}, {}
        self.entries, self._anchors, self._maybe = set(), set(), []
        self.vectors = {}                   # offset of a vector word -> its target
        self.jump_entries = {}              # low byte offset -> (high byte offset, target, from)
        # the last bytes of a 2 KB or 4 KB bank are the vectors; the reset one is code's entry point
        top = self.size if self.sp.scheme != "DPC" else 0x2000
        self.vec = top - 6 if top >= 0x800 else top
        starts = [b for b in range(self.sp.banks) if self.sp.bank_size >= 0x800] or [self.sp.banks - 1]
        entry = []
        for b in starts:
            end = min((b + 1) * self.sp.bank_size, self.size)
            if end % 0x800 or self.sp.scheme == "DPC" and b > 1:
                continue
            for lo, name in ((end - 4, "RESET"), (end - 2, "IRQ/BRK")):
                w = self.rom[lo] | self.rom[lo + 1] << 8
                t = self.resolve(lo, w)
                if t is not None:
                    self.vectors[lo] = t
                    if name == "RESET":
                        entry.append(t)
        for o in self.vectors:
            for k in (0, 1):
                self.isdata[o + k] = self.isdata[o + k] or 1
        self._descend(sorted(self._ran), RAN)
        self._descend([a for a, v in self.rom_lab.items() if v.get("code")], RAN)
        # a bank the trace never started in: its reset vector is only plausible
        for e in entry:
            if not self._ran:
                self._descend([e], FLOW)
            else:
                self._descend([e], FLOW, strict=1)
        self._anchors = set(self.tgt.values())
        self._tables()
        for _ in range(12):
            todo, self._maybe = self._maybe, []
            if not todo:
                break
            for a, sure in sorted(set(todo)):
                if a in self.ins:
                    continue
                before = set(self.ins)
                if self._descend([a], FLOW, strict=1, min_count=1) and not sure:
                    new = set(self.ins) - before
                    if not self.joined or len(new) < 2:
                        for x in new:
                            self.tier[x] = GUESS
        if self.guess:
            self._anchors = set(self.tgt.values())
            for a in sorted(a + self.ins[a].size for a in list(self.ins) if self.ins[a].flow in m6502.ENDS):
                if a < self.size and not self.owner[a] and not self.isdata[a]:
                    self._descend([a], GUESS, strict=2)
        self._xref()
        self._name()

    def _tables(self):
        """Dispatch through addresses read from ROM: the entries seen, and the
        rows between them, which are tried as code when the trace did not reach them."""
        groups = {}
        for f, lo, hi, t, rts in self.trace["jumps"]:
            self.jump_entries[lo] = (hi, t, f)
            groups.setdefault((f, hi - lo, rts), []).append(lo)
        for (f, d, rts), los in groups.items():
            step = 2 if abs(d) == 1 else 1
            for lo in range(min(los), max(los) + 1, step):
                hi = lo + d
                if lo in self.jump_entries or not 0 <= hi < self.size or self.owner[lo] or self.owner[hi]:
                    continue
                w = (self.rom[lo] | self.rom[hi] << 8) + rts
                t = self.resolve(self.jump_entries[los[0]][1], w)
                if t is not None and (t in self.ins or self._descend([t], GUESS, strict=1, min_count=1)):
                    self.jump_entries[lo] = (hi, t, f)

    # ---- cross-references and names ----------------------------------------
    def _xref(self):
        x = self.xrefs
        for a, ins in self.ins.items():
            t = self.tgt.get(a)
            ts = set(self.far.get(a, ())) if ins.flow in ("jsr", "jmp") else set()
            if t is not None:
                ts.add(t)
            for t in ts:
                x.setdefault(t, []).append((a, "c" if ins.flow == "jsr" else "j"))
                if ins.flow == "jsr":
                    self.entries.add(t)
            if ins.flow is None:
                for t in self.far.get(a, ()):
                    x.setdefault(t, []).append((a, "b"))
                n = self._next(a, ins)
                if n != a + ins.size and n not in self.far.get(a, ()):
                    x.setdefault(n, []).append((a, "b"))
            if ins.rw or ins.flow == "jmpi":
                rw = ins.rw or "r"
                if ins.arg & 0x1000:
                    lo = ins.arg & 0xFFF
                    if self.sp.sc and lo < 0x100:
                        x.setdefault("S%02X" % (lo & 0x7F), []).append((a, rw))
                        continue
                    t = self.resolve(a, ins.arg)
                    if t is not None:
                        self.dref[a] = t
                        x.setdefault(t, []).append((a, "r" if rw == "r" else "w"))
                else:
                    n = norm(ins.arg, rw != "r")
                    if self._pointer(a):
                        continue
                    if 0x80 <= n < 0x100:
                        x.setdefault("%02X" % n, []).append((a, rw))
                    else:
                        x.setdefault("%s:%02X" % ("r" if rw == "r" else "w", n), []).append((a, rw))
        for f, ts in self.ind.items():
            for t in ts:
                x.setdefault(t, []).append((f, "d"))
        for lo, (hi, t, f) in self.jump_entries.items():
            x.setdefault(t, []).append((lo, "t"))
        for o, t in self.vectors.items():
            x.setdefault(t, []).append((o, "v"))

    def _tag(self, a):
        b = self.sp.bus(a)
        return "%X_%04X" % (self.sp.bank(a), b) if self.sp.banks > 1 else "%04X" % b

    def _name(self):
        names = self.names
        for key, refs in self.xrefs.items():
            if not isinstance(key, int):
                continue
            if key in self.ins:
                kinds = set(k for _, k in refs)
                if kinds <= {"b"} and key - 1 >= 0 and self.owner[key - 1]:
                    continue
                names[key] = ("sub_" if key in self.entries else "loc_") + self._tag(key)
            elif self.owner[key] != 1:
                names[key] = "dat_" + self._tag(key)
        for o, t in self.vectors.items():
            if t in self.ins and (o + 4) % self.sp.bank_size == 0:
                names[t] = "Reset" if self.sp.banks == 1 else "Reset_%X" % self.sp.bank(t)
        for a, v in self.rom_lab.items():
            if v.get("name"):
                names[a] = v["name"]
        self.ram_names = {}
        for k, v in self.labels.get("ram", {}).items():
            if v.get("name"):
                self.ram_names[k.upper()] = v
        seen = {}
        for a in sorted(names):
            if names[a] in seen:
                names[a] = "%s_%s" % (names[a], self._tag(a))
            seen[names[a]] = a

    def _ram_sym(self, key, i, bank=None):
        if bank is not None:                    # a cell may have a name of its own in one bank
            got = self._ram_sym("%X:%s" % (bank, key), i)
            if got:
                return got
        v = self.ram_names.get(key % i)
        if v:
            return v["name"], i
        for back in range(1, 128):
            v = self.ram_names.get(key % (i - back)) if i >= back else None
            if v:
                return ("%s+%d" % (v["name"], back), i) if v.get("size", 1) > back else None
        return None

    def _pointer(self, off):
        """Is this `lda $02,x` with a RAM address in x, so that $02 is an offset and not a register?"""
        ins = self.ins[off]
        if ins.mode not in ("zpx", "zpy") or ins.arg >= 0x40:
            return False
        return off in self.to_ram or off not in self.to_reg and ins.arg < 3

    def symbol(self, off):
        """The naming function for the operand of the instruction at `off`."""
        ins = self.ins[off]

        def sym(addr):
            write = ins.rw in ("w", "m")
            if ins.flow in ("branch", "jsr", "jmp"):
                t = self.tgt.get(off)
                got = (self.names[t], self.sp.bus(t)) if t in self.names else None
            elif not addr & 0x1000 and self._pointer(off):
                got = None
            elif not addr & 0x1000:
                n = norm(addr, write)
                if 0x80 <= n < 0x100:
                    got = self._ram_sym("%02X", n, self.sp.bank(off))
                else:
                    r = (WRITE_REGS if write else READ_REGS).get(n)
                    got = (r, n) if r else None
            elif self.sp.sc and addr & 0xFFF < 0x100:
                got = self._ram_sym("S%02X", addr & 0x7F)
                if got:
                    got = got[0], 0xF000 | (addr & 0xFFF)
            else:
                t = self.dref.get(off)
                got = (self.names[t], self.sp.bus(t)) if t in self.names else None
            if not got:
                return None
            return got[0] if got[1] == addr else ("%s@%0*X" % (got[0], 4 if addr > 0xFF else 2, addr))
        return sym

    # ---- output ------------------------------------------------------------
    def _ins_comment(self, a):
        ins, c = self.ins[a], []
        seen = self.far.get(a)
        if ins.flow is None and seen:
            c.append("bank switch: continues at " + ", ".join(self.sp.fmt(t) for t in sorted(seen)))
        elif ins.flow is None and self._next(a, ins) != a + ins.size:
            c.append("bank switch: continues at " + self.sp.fmt(self._next(a, ins)))
        elif ins.flow in ("jsr", "jmp") and seen and len(seen) > 1:
            c.append("bank varies: " + ", ".join(self.sp.fmt(t) for t in sorted(seen)))
        elif ins.flow in ("jsr", "jmp") and a not in self.tgt:
            c.append("into RAM" if not ins.arg & 0x1000 else "bank not known")
        if ins.mode in ("zpx", "zpy") and ins.arg < 0x40:
            if a in self.to_ram:
                c.append("reaches RAM and registers" if a in self.to_reg else "RAM, %s is the pointer" % ins.mode[2])
            elif a not in self.to_reg:
                c.append("RAM if %s is a pointer: not traced" % ins.mode[2])
        if self.sp.scheme == "E0" and ins.arg is not None and ins.rw and ins.arg & 0x1000 and \
                0xFE0 <= ins.arg & 0xFFF < 0xFF8:
            c.append("E0: slice %d into $%04X" % (ins.arg & 7, 0xF000 + ((ins.arg & 0x1F) >> 3) * 0x400))
        if ins.flow in ("rts", "jmpi") and self.ind.get(a):
            ts = sorted(self.ind[a])
            c.append("goes to " + ", ".join(self.names.get(t, self.sp.fmt(t)) for t in ts[:6]) +
                     (" and %d more" % (len(ts) - 6) if len(ts) > 6 else ""))
        if any(self.isdata[a + k] for k in range(ins.size)) and a < self.vec:
            rd = sorted(set(self.reader.get(a + k) for k in range(ins.size)) - {None})
            if rd:
                c.append("also read as data by " + self.sp.fmt(rd[0]))
        return "; ".join(c)

    def items(self):
        """[offset, size, kind, text, comment] for the whole ROM, in order.
        kind: c + tier for code, k an opcode byte whose operand is code itself, d data, v vector."""
        out, sp = [], self.sp
        marks = set(a for a in self.names) | set(self.rom_lab) | set(range(0, self.size, sp.bank_size))
        key = [self._data_key(a) for a in range(self.size)]
        a = 0
        while a < self.size:
            if a in self.ins:
                ins = self.ins[a]
                text = ins.text(self.symbol(a))
                if a in self.skips:
                    n = self.skips[a]
                    out.append([a, n, "k", "db   " + ", ".join("$%02X" % b for b in self.rom[a:a + n]),
                                "runs as `%s`, skipping into the next row" % " ".join(text.split())])
                    a += n
                    continue
                out.append([a, ins.size, "c" + TIER[self.tier[a]], text, self._ins_comment(a)])
                a += ins.size
                continue
            if a in self.vectors and not self.owner[a + 1]:
                w = self.rom[a] | self.rom[a + 1] << 8
                n = self.names.get(self.vectors[a])
                b = sp.bus(self.vectors[a])
                out.append([a, 2, "v", "dw   " + ("$%04X" % w if not n else n if b == w else "%s@%04X" % (n, w)),
                            VECTORS[0xFFF & (a % sp.bank_size | 0x1000 - sp.bank_size)] + " vector"])
                a += 2
                continue
            e = a + 1
            while e < self.size and not self.owner[e] and e not in marks and e not in self.vectors and key[e] == key[a]:
                e += 1
            out.extend(self._data(a, e))
            a = e
        return out

    def _data_key(self, a):
        """Bytes in one data row share this: read or not, and what they were used for."""
        if a in self.jump_entries:
            return "jump"
        return (1, self.trace["use"].get(a, 0) or self._near_use(a)) if self.isdata[a] else "no"

    def _near_use(self, a):
        """A byte that was read but never written to a register before the trace
        ended counts with its neighbours in the same table (a blank row of a sprite, say)."""
        for d in (-1, 1):
            b = a + d
            if 0 <= b < self.size and self.isdata[b]:
                u = self.trace["use"].get(b, 0)
                if u:
                    return u
        return 0

    def use_text(self, u):
        plain = [USE_TEXT[n] for i, n in enumerate(USES) if u >> i & 1]
        masked = [USE_TEXT[n] + " (altered)" for i, n in enumerate(USES) if u >> 16 + i & 1
                  and not u >> i & 1]
        return ", ".join(plain + masked)

    def _data(self, a, end):
        rom = self.rom
        if self.isdata[a]:
            u = self._data_key(a)
            rds = sorted(set(self.reader.get(x) for x in range(a, end)) - {None})
            note = "read by " + ", ".join(self.sp.fmt(r) for r in rds[:3]) + (" and more" if len(rds) > 3 else "") \
                if rds else "read by code in RAM"
            if u != "jump" and u[1]:
                note = self.use_text(u[1]) + ": " + note
        else:
            note = "not read" if self.trace["data"] else ""
        if a in self.jump_entries:
            note = "low byte of the address of %s" % self.names.get(self.jump_entries[a][1], "?")
            return [[a, 1, "d", "db   $%02X" % rom[a], note]] + (self._data(a + 1, end) if end > a + 1 else [])
        out = []
        while a < end:
            b, j = rom[a], a
            while j < end and rom[j] == b:
                j += 1
            if j - a >= 16:
                out.append([a, j - a, "d", "ds   %d, $%02X" % (j - a, b), note])
            else:
                j = min(end, a + 16)
                for k in range(a + 1, j):
                    if k + 16 <= end and rom[k:k + 16] == bytes([rom[k]]) * 16:
                        j = k
                        break
                out.append([a, j - a, "d", "db   " + ", ".join("$%02X" % x for x in rom[a:j]), note])
            note = ""
            a = j
        return out

    def blocks(self):
        """{label offset: phases, lines and kernel flag of the code under it, up to the next label}."""
        out, cur = {}, None
        for a in sorted(self.ins):
            if a in self.names:
                cur = out.setdefault(a, {"phase": 0, "lines": 0, "kernel": False, "end": a})
            if cur is None or a not in self.trace["beam"] or a > cur["end"] and a not in self.names:
                if cur is not None and a > cur["end"]:
                    cur = None
                if cur is None:
                    continue
            cur["end"] = max(cur["end"], a + self.skips.get(a, self.ins[a].size))
            b = self.trace["beam"].get(a)
            if b and b[0] & IRREGULAR:
                cur["odd"] = True
            elif b:
                cur["phase"] |= b[0]
                cur["lines"] |= lines_of(b[3])
                ins = self.ins[a]
                if b[0] & PICTURE and ins.rw in ("w", "m") and not ins.arg & 0x1000 and norm(ins.arg, True) in GRAPHICS:
                    # one such write on several visible lines: setup code touches these registers too, but once
                    cur["kernel"] = cur["kernel"] or bin(lines_of(b[3]) >> 30).count("1") >= KERNEL_LINES
        return out

    def comment_block(self, addr, blocks):
        """Lines shown above a labelled address."""
        lines = ["; " + ln for ln in self.rom_lab.get(addr, {}).get("pre", [])]
        b = blocks.get(addr)
        if b and not b["lines"] and b.get("odd"):
            lines.append("; runs only in irregular frames (power-on, restart)")
        elif b and b["lines"]:
            parts = [n for bit, n in ((VSYNC, "vertical sync"), (VBLANK, "vertical blank"), (PICTURE, "the picture"),
                                      (OVERSCAN, "overscan")) if b["phase"] & bit]
            t = beam_text([0, 0, 0, runs_of(b["lines"])]).split()[0]
            lines.append("; %sruns in %s, line%s %s" % ("kernel: " if b["kernel"] else "", " and ".join(parts),
                                                        "" if t.isdigit() else "s",
                                                        t.replace("~", " in several bands")))
        refs = self.xrefs.get(addr)
        if refs:
            by = {}
            for f, k in refs:
                by.setdefault(k, []).append(f)
            word = {"c": "called from", "j": "jumped to from", "b": "bank switched into from", "d": "dispatched from",
                    "t": "address in a table at", "v": "vector at", "r": "read by", "w": "written by"}
            for k in "cjbdtvrw":
                if k in by:
                    fs = sorted(set(by[k]))
                    lines.append("; %s %s%s" % (word[k], ", ".join(self.sp.fmt(f) for f in fs[:12]),
                                                " and %d more" % (len(fs) - 12) if len(fs) > 12 else ""))
        return lines

    def coverage(self):
        """Bytes of the file: code by tier, data the CPU read, vectors, the rest unknown."""
        n = {"ran": 0, "flow": 0, "guess": 0, "data": 0, "unknown": 0}
        word = {RAN: "ran", FLOW: "flow", GUESS: "guess"}
        kind = [None] * self.size
        for a, ins in self.ins.items():
            for k in range(self.skips.get(a, ins.size)):
                kind[a + k] = word[self.tier[a]]
        for a in range(self.size):
            n[kind[a] or ("data" if self.isdata[a] else "unknown")] += 1
        return n

    def to_json(self):
        fmt = self.sp.fmt
        items = self.items()
        for it in items:
            c = self.rom_lab.get(it[0], {}).get("comment")
            if c:
                it[4] = c if not it[4] else c + " (" + it[4] + ")"
        cov = self.coverage()
        blocks = self.blocks()
        labelled = set(self.names) | set(self.rom_lab)
        pre = {fmt(a): self.comment_block(a, blocks) for a in sorted(labelled)}
        used = {}
        for a, u in self.trace["use"].items():
            for i, n in enumerate(USES):
                if u >> i & 1 or u >> 16 + i & 1:
                    used[n] = used.get(n, 0) + 1
        return {
            "_meta": dict(self.labels.get("_meta", {}), size=self.size, scheme=self.sp.scheme, banks=self.sp.banks,
                          bank_size=self.sp.bank_size, org=["%04X" % o for o in self.sp.org],
                          code_bytes={k: cov[k] for k in ("ran", "flow", "guess")}, data_bytes=cov["data"],
                          unknown_bytes=cov["unknown"], traced_instructions=len(self._ran),
                          undocumented=sum(1 for i in self.ins.values() if i.undoc), skips=len(self.skips),
                          jump_table_entries=len(self.jump_entries), used_as=used,
                          kernels=[fmt(a) for a in sorted(blocks) if blocks[a]["kernel"]]),
            "names": {fmt(a): n for a, n in sorted(self.names.items())},
            "pre": {k: v for k, v in pre.items() if v},
            "xrefs": {(fmt(a) if isinstance(a, int) else a): [[fmt(f), k] for f, k in sorted(set(v))]
                      for a, v in sorted(self.xrefs.items(), key=lambda kv: (isinstance(kv[0], str), str(kv[0]) if
                                                                             isinstance(kv[0], str) else kv[0]))},
            "ram": self.labels.get("ram", {}),
            "beam": {fmt(a): v for a, v in sorted(self.trace["beam"].items())},
            "items": items,
        }


def space_of(listing_json):
    m = listing_json["_meta"]
    return Space(m["size"], m["scheme"], [int(o, 16) for o in m["org"]])


def render(listing_json, lo=0, hi=None, rom=None):
    """Text lines of a listing dict between two file offsets."""
    j = listing_json
    names, pre, items, beam = j["names"], j["pre"], j["items"], j["beam"]
    sp = space_of(j)
    starts = [it[0] for it in items]
    i = bisect.bisect_left(starts, lo)
    if i and (i == len(items) or items[i][0] > lo):
        i -= 1
    out = []
    while i < len(items) and (hi is None or items[i][0] < hi):
        a, size, kind, text, comment = items[i]
        key = sp.fmt(a)
        if not a % sp.bank_size and sp.banks > 1:
            out.extend(["", "; ---- bank %X, runs at $%04X " % (sp.bank(a), sp.org[sp.bank(a)]) + "-" * 50])
        if key in names or key in pre:
            if key in names and (kind[0] != "c" or not names[key].startswith("loc_")):
                out.append("")
            out.extend(pre.get(key, []))
            if key in names:
                out.append("%s:" % names[key])
        tier = kind[1] if len(kind) > 1 else " "
        b = beam_text(beam[key]) if key in beam and kind[0] in "ck" else ""
        line = "%s %s %s" % (key, tier, "%-9s" % rom[a:a + 3].hex() if rom is not None and kind[0] in "ck" else
                             "" if rom is None else " " * 9)
        if rom is not None and kind[0] in "ck":
            line = "%s %s %-9s" % (key, tier, rom[a:a + size].hex())
        line = "%s%-28s" % (line, text)
        if b:
            line = "%s | %-22s" % (line, b)
        elif comment:
            line += " " * (25 if kind[0] == "c" else 0)
        if comment:
            line += " ; " + comment
        out.append(line.rstrip())
        i += 1
    return out


def score(rom, trace):
    """How much of what the tracer ran does static analysis find by itself?"""
    full = set(a for a in trace["code"] if a < len(rom))
    bare = dict(empty_trace(), scheme=trace["scheme"], org=trace["org"])
    lst = Listing(rom, bare, {})
    found = sum(1 for a in full if a in lst.ins)
    wrong = sum(1 for a in full if a not in lst.ins and lst.owner[a] == 1)
    isdata = bytearray(len(rom))
    for lo, hi, _ in trace["data"]:
        for a in range(lo, hi + 1):
            isdata[a] = 1
    as_code = sum(1 for a, i in lst.ins.items() if a not in full and any(isdata[a + k] for k in range(i.size)))
    print("static analysis alone: %d of %d executed instructions found (%.1f%%), %d decoded misaligned, "
          "%d instructions placed on bytes the CPU read as data" % (
              found, len(full), 100.0 * found / max(1, len(full)), wrong, as_code))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom", nargs="?")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--scheme", help="bank-switching scheme, when there is no trace to say")
    ap.add_argument("--json")
    ap.add_argument("--text")
    ap.add_argument("--listing")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--no-guess", action="store_true")
    ap.add_argument("-n", type=int, default=40, help="rows to show")
    ap.add_argument("cmd", nargs="*")
    a = ap.parse_args()
    if a.listing:
        return query(a.listing, a.cmd if a.rom is None else [a.rom] + a.cmd, a.n)
    with open(a.rom, "rb") as f:
        rom = f.read()
    if a.score:
        return score(rom, load_trace(a.trace))
    labels = {}
    if a.labels and os.path.exists(a.labels):
        with open(a.labels) as f:
            labels = json.load(f)
    j = Listing(rom, load_trace(a.trace), labels, guess=not a.no_guess, scheme=a.scheme).to_json()
    m = j["_meta"]
    c = m["code_bytes"]
    print("%s, %d bytes: code ran %d, flow %d, guess %d; data read %d; unknown %d; %d names, %d kernel blocks" % (
        m["scheme"], len(rom), c["ran"], c["flow"], c["guess"], m["data_bytes"], m["unknown_bytes"], len(j["names"]),
        len(m["kernels"])))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(j, f, separators=(",", ":"))
    if a.text:
        with open(a.text, "w") as f:
            f.write("\n".join(render(j, rom=rom)) + "\n")


def load_listing(path):
    """A listing written by --json or by batch.py (plain or .gz)."""
    if path.endswith(".gz"):
        import gzip
        with gzip.open(path, "rt") as f:
            return json.load(f)
    with open(path) as f:
        return json.load(f)


def query(path, cmd, n=40):
    j = load_listing(path)
    sp = space_of(j)
    if not cmd:
        print(json.dumps(j["_meta"], indent=1))
        return
    by_name = {v: k for k, v in j["names"].items()}
    if cmd[0] == "show":
        lo = sp.parse(by_name.get(cmd[1], cmd[1]))
        i = bisect.bisect_left([it[0] for it in j["items"]], lo)
        last = j["items"][min(i + n, len(j["items"]) - 1)][0]
        print("\n".join(render(j, lo, last)))
    elif cmd[0] == "refs":
        key = by_name.get(cmd[1], cmd[1])
        for k, v in j["ram"].items():
            if v.get("name") == key:
                key = k.split(":")[-1]
        for table, w in ((WRITE_REGS, "w"), (READ_REGS, "r")):
            for a, nm in table.items():
                if nm == key and "%s:%02X" % (w, a) in j["xrefs"]:
                    query(path, ["refs", "%s:%02X" % (w, a)])
        if ":" in key and key[0] not in "rw":
            key = sp.fmt(sp.parse(key))
        word = {"c": "call", "j": "jump", "b": "bank", "d": "dispatch", "t": "table", "v": "vector", "r": "read",
                "w": "write", "m": "modify"}
        by = {it[0]: it for it in j["items"]}
        for f, k in j["xrefs"].get(key if key[0] in "rw" else key.upper(), []):
            it = by.get(sp.parse(f))
            b = j["beam"].get(f)
            print("%s  %-9s %-28s %s" % (f, word.get(k, k), it[3] if it else "", beam_text(b) if b else ""))
    elif cmd[0] == "find":
        for it in j["items"]:
            if cmd[1] in it[3]:
                print("%s  %s" % (sp.fmt(it[0]), it[3]))
    else:
        sys.exit("unknown command " + cmd[0])


if __name__ == "__main__":
    sys.exit(main())
