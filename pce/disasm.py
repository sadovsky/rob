#!/usr/bin/env python3
"""Annotated HuC6280 listing of a TurboGrafx-16 / PC Engine HuCard, bank by bank.

    disasm.py game.pce [--trace game.trace.json] [--labels game.labels.json]
              --json game.json [--text game.txt]
    disasm.py game.pce --trace game.trace.json --score     # grade static analysis against the trace
    disasm.py --listing game.json show 03:4A2F [-n 60]     # print part of a listing
    disasm.py --listing game.json refs 20A0                # who names this address
    disasm.py --listing game.json find "tam  #$04"         # search instruction text

ROM addresses are written bank:address (`03:4A2F`), 8 KB banks counted from the
start of the file. The CPU sees eight 8 KB slots and `tam` maps any bank into
any of them; each bank is listed at the slot it ran at most, or was read at
most if it never ran. Bank 0 holds the vectors and starts out at $E000. Work
RAM is at $2000 and the hardware at $0000 in practice, and the listing takes
that for granted. Internally everything is a file offset.

Code is found in three tiers, strongest first:

  ran    every instruction the tracer executed (lab.py cover / explore write
         the trace), and everything statically reachable from one
  flow   reachable from the vectors, and entries of `jmp (table, x)` tables
  guess  the bytes after a routine's end, accepted only if they decode cleanly
         to a terminator and jump or call into code already known; shown with
         `?` in the tier column. Most bytes are HuC6280 opcodes, so "decodes
         cleanly" alone proves nothing.

An operand that points into another slot does not say which bank it means. The
listing takes it from the trace (the tracer logs where each such transfer
landed and which banks each instruction read), then from the code (`lda #N`,
`tam #mask`), then from slots that only ever held one bank; otherwise the
operand stays a bare number and, for a jump or call, the comment says so.

Bytes the trace saw read as data are never decoded as code. Everything else
is data: `db` rows, `dw` rows for jump tables, text where it reads as text.

Labels file (hand edited):

    {"_meta": {"title": "...", "notes": ["..."], "slots": {"5": 2}},
     "rom": {"03:4A2F": {"name": "Enemy_Update", "comment": "...", "pre": ["lines above"]}},
     "ram": {"20A0": {"name": "zPlayerX", "size": 2, "comment": "..."}}}

A "rom" entry may carry "data": "w" / "b" / "text" to say how the bytes there
are shown, and "code": true to force a decode from that address. `slots` moves
a bank to another slot.
"""
import argparse
import bisect
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import huc6280  # noqa: E402

RAN, FLOW, GUESS = 1, 2, 3
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
INDIRECT, FAR, READ = 1, 2, 3
HW = {0x0000: "VDC_Select", 0x0002: "VDC_DataLo", 0x0003: "VDC_DataHi", 0x0400: "VCE_Ctrl", 0x0402: "VCE_AddrLo",
      0x0403: "VCE_AddrHi", 0x0404: "VCE_DataLo", 0x0405: "VCE_DataHi", 0x0800: "PSG_Channel", 0x0801: "PSG_Balance",
      0x0802: "PSG_FreqLo", 0x0803: "PSG_FreqHi", 0x0804: "PSG_Ctrl", 0x0805: "PSG_ChBalance", 0x0806: "PSG_Wave",
      0x0807: "PSG_Noise", 0x0808: "PSG_LfoFreq", 0x0809: "PSG_LfoCtrl", 0x0C00: "Timer_Count", 0x0C01: "Timer_Ctrl",
      0x1000: "Joypad", 0x1402: "IRQ_Disable", 0x1403: "IRQ_Status"}
VDC_REG = ("MAWR write address", "MARR read address", "VRAM data", "", "", "CR control", "RCR raster line", "BXR scroll x",
           "BYR scroll y", "MWR memory width", "HSR", "HDR", "VPR", "VDW", "VCR", "DCR DMA control", "SOUR DMA source",
           "DESR DMA destination", "LENR DMA length", "DVSSR sprite table")
VECTORS = {0x1FF6: "Int_IRQ2", 0x1FF8: "Int_VDC", 0x1FFA: "Int_Timer", 0x1FFC: "Int_NMI", 0x1FFE: "Reset"}
# instructions that leave A alone (for following `lda #bank` to `tam`)
_KEEPS_A = {"nop", "sei", "cli", "cld", "clc", "sec", "csh", "csl", "pha", "phx", "phy", "tax", "tay", "ldx", "ldy",
            "stx", "sty", "stz", "sta", "inx", "iny", "dex", "dey", "clx", "cly", "tam", "st0", "st1", "st2",
            "tii", "tia", "tai", "tin", "tdd", "cmp", "cpx", "cpy", "bit", "tst"}


class Banks:
    """Where each 8 KB bank is listed: file offsets to and from bank:address."""
    def __init__(self, slots=None):
        self.slots = {int(k): v for k, v in (slots or {}).items()}

    def slot(self, off):
        b = off >> 13
        return self.slots.get(b, 2 if b else 7)

    def bus(self, off):
        return self.slot(off) << 13 | off & 0x1FFF

    def fmt(self, off):
        return "%02X:%04X" % (off >> 13, self.bus(off))

    def tag(self, off):
        return "%02X_%04X" % (off >> 13, self.bus(off))


def parse(text):
    """'bb:aaaa' -> file offset. A bare hex number is a file offset already."""
    if ":" in text:
        b, a = text.split(":")
        return int(b, 16) << 13 | int(a, 16) & 0x1FFF
    return int(text, 16)


def slot_of(use):
    """The slot a bank is listed at: where it ran most, else where it was read most."""
    code, data = use[:8], use[8:]
    best = code if any(code) else data
    return max(range(8), key=lambda i: best[i])


def load_trace(path):
    """{"code": [offset...], "data": [[lo, hi, reader or null]...], "edges": [[from, to, kind]...],
    "slots": {bank: [code runs at each slot, then data reads at each slot]}}"""
    if not path or not os.path.exists(path):
        return {"code": [], "data": [], "edges": [], "slots": {}}
    with open(path) as f:
        return json.load(f)


def save_trace(path, cdl, readers, edges, slots, old=None):
    """Merge a tracer's flags into the trace file at `path`."""
    old = old or load_trace(path)
    code = set(old["code"])
    code.update(a for a, b in enumerate(cdl) if b & 1)
    data = {}
    for lo, hi, rd in old["data"]:
        for a in range(lo, hi + 1):
            data[a] = rd
    for a, rd in readers.items():
        if a not in data:
            data[a] = rd
    runs = []
    for a in sorted(data):
        if runs and runs[-1][1] == a - 1 and runs[-1][2] == data[a]:
            runs[-1][1] = a
        else:
            runs.append([a, a, data[a]])
    es = sorted(set(map(tuple, old["edges"])) | set(map(tuple, edges)))
    sl = {int(k): list(v) for k, v in old.get("slots", {}).items()}
    for b, use in slots.items():
        if any(use):
            sl[b] = [x + y for x, y in zip(sl.get(b, [0] * 16), use)]
    out = {"code": sorted(code), "data": runs, "edges": [list(e) for e in es], "slots": {str(b): sl[b] for b in sorted(sl)}}
    with open(path, "w") as f:
        json.dump(out, f, separators=(",", ":"))
    return out


class Listing:
    def __init__(self, rom, trace=None, labels=None, guess=True):
        self.rom = rom
        self.size = len(rom)
        self.trace = trace or load_trace(None)
        self.labels = labels or {}
        self.guess = guess
        slots = {int(b): slot_of(use) for b, use in self.trace.get("slots", {}).items()}
        slots.update({int(b): x for b, x in self.labels.get("_meta", {}).get("slots", {}).items()})
        self.bk = Banks(slots)
        held = [set() for _ in range(8)]
        for b, use in self.trace.get("slots", {}).items():
            for i in range(8):
                if use[i] or use[8 + i]:
                    held[i].add(int(b))
        # the bank in each slot that only ever held one
        self.fixed = [next(iter(h)) if len(h) == 1 else None for h in held]
        if not held[7]:
            self.fixed[7] = 0
        self.ins = {}               # offset -> Ins
        self.tier = {}
        self.owner = bytearray(self.size)   # 1 instruction byte, 2 jump-table word
        self.isdata = bytearray(self.size)
        self.reader = {}            # data offset -> reader offset (None: read from RAM code)
        for lo, hi, rd in self.trace["data"]:
            for a in range(lo, min(hi, self.size - 1) + 1):
                self.isdata[a] = 1
            self.reader[lo] = rd
        self._ran = set(a for a in self.trace["code"] if a < self.size)
        self.far, self.ind, self.reads = {}, {}, {}
        for e in self.trace["edges"]:
            f, t, kind = e[0], e[1], e[2] if len(e) > 2 else INDIRECT
            {FAR: self.far, READ: self.reads}.get(kind, self.ind).setdefault(f, set()).add(t)
        self.targets = set(t for ts in self.ind.values() for t in ts)
        self.noreturn = set()       # call instructions that do not come back (inline data follows)
        self._stops = set()         # jump and call targets of the previous pass: a jump table ends at one
        self.analyze()

    # ---- addresses ---------------------------------------------------------
    def resolve(self, off, addr, banks=None):
        """ROM offset that bus address `addr` means for the instruction at
        `off`; `banks` is what is known to be mapped at the eight slots."""
        s = addr >> 13
        if s < 2:
            return None
        own = self.bk.slot(off)
        if s == own:
            b = off >> 13
        else:
            b = banks[s] if banks else None
            if b is None:
                b = self.fixed[s]
            if b is None:           # code that spans banks: the neighbour, if it was seen sitting next door
                n = (off >> 13) + s - own
                if self.bk.slots.get(n) == s and abs(s - own) < 3:
                    b = n
        if b is None:
            return None
        t = b << 13 | addr & 0x1FFF
        return t if t < self.size else None

    def _ref_of(self, off, addr, banks):
        """ROM offset of a memory operand: from the banks the trace saw it read, else like resolve()."""
        seen = self.reads.get(off)
        if addr >> 13 >= 2 and seen and addr >> 13 != self.bk.slot(off):
            return next(iter(seen)) | addr & 0x1FFF if len(seen) == 1 else None
        return self.resolve(off, addr, banks)

    def _target_of(self, off, ins, bank):
        """Where the direct jump or call at `off` goes: one offset, from the trace or from the bank state."""
        if ins.target is None:
            return None
        seen = self.far.get(off)
        if seen:
            if len(seen) == 1:
                return next(iter(seen))
            return None             # the same call reaches several banks: listed in the comment
        return self.resolve(off, ins.target, bank)

    # ---- code discovery ----------------------------------------------------
    def _descend(self, seeds, tier, strict=0, min_count=2):
        """Follow code from the seeds. strict 1 (table entries the trace never
        reached): the whole reach is dropped if any of it fails to decode or
        collides with data or other code. strict 2 (guesses): also dropped if
        it holds filler, has a transfer whose bank is not known, or never
        calls or jumps to a place known code already calls or jumps to."""
        work = [(s, None) for s in seeds]
        added, ok, anchored, count = [], True, False, 0
        mine = set()
        rom, size = self.rom, self.size
        while work:
            a, bank = work.pop()
            aval = None             # A, when the last load was of a number
            while True:
                if a in self.ins:
                    break
                if a < 0 or a >= size:
                    ok = False
                    break
                if self.owner[a]:
                    ok = False      # lands inside another instruction or a table
                    if not strict and a in self._ran:
                        self.misaligned += 1
                    break
                ins = huc6280.decode(rom, a, self.bk.bus(a))
                if ins is None or a + ins.size > size:
                    ok = False
                    break
                if ins.flow == "odd":
                    ok = False
                    if strict:
                        break
                if any(self.owner[a + k] for k in range(1, ins.size)):
                    ok = False
                    break
                if a not in self._ran and any(self.isdata[a + k] for k in range(ins.size)):
                    ok = False
                    break
                if (strict == 2 or strict and not count) and (rom[a] in (0x00, 0xFF) or ins.flow == "odd"):
                    ok = False      # filler and no-op moves: almost always data
                    break
                if (a & 0x1FFF) + ins.size > 0x2000 and a + ins.size < size and self.bk.slot(a + 0x2000) != self.bk.slot(a) + 1:
                    ok = False      # runs off the end of its bank
                    if strict:
                        break
                self.ins[a] = ins
                self.tier[a] = tier
                for k in range(ins.size):
                    self.owner[a + k] = 1
                added.append(a)
                mine.add(a)
                count += 1
                # which banks are mapped, for transfers and pointers into another slot
                if ins.mnem == "lda" and ins.args == "b":
                    aval = ins.vals[0]
                elif ins.mnem == "cla":
                    aval = 0
                elif ins.mnem == "inc" and ins.tpl == "a" and aval is not None:
                    aval = aval + 1 & 0xFF
                elif ins.mnem == "tam":
                    # a bank register past the ROM's end reaches a mirror; $F8 is work RAM
                    to = aval if aval is not None and aval << 13 < size else None
                    bank = tuple(to if ins.vals[0] >> i & 1 else (bank[i] if bank else None) for i in range(8))
                elif ins.mnem not in _KEEPS_A and ins.flow != "jrc":
                    aval = None
                if bank is not None:
                    self.bank_after[a] = bank
                t = self._target_of(a, ins, bank)
                if ins.target is not None:
                    if t is None:
                        if ins.target >= 0x4000:
                            self.unknown_bank.add(a)
                        if strict == 2:
                            ok = False
                            break
                    else:
                        if ins.size == 3 and ins.flow != "jrc" and t in self._anchors:
                            anchored = True
                        self.tgt[a] = t
                        if strict and self.isdata[t] and t not in self._ran:
                            ok = False
                            break
                        work.append((t, bank))
                for t2 in self.far.get(a, ()):
                    work.append((t2, None))
                if ins.table is not None and ins.table >= 0x4000:
                    x = self._ref_of(a, ins.table, bank)
                    if x is not None and x not in self.tables and not self.owner[x]:
                        self._table(x, a, tier, work, bank)
                if ins.flow in huc6280.ENDS and not (ins.flow == "odd" and a in self._ran):
                    break
                nxt = a + ins.size
                if ins.flow == "call" and t is not None:
                    if a in self.noreturn:
                        break
                a = nxt
            if strict and not ok:
                break
        if strict and (not ok or (strict == 2 and not anchored) or count < min_count):
            self._undo(added)
            return False
        return True

    def _undo(self, added):
        for a in added:
            if isinstance(a, tuple):
                t = self.tables.pop(a[1])
                for k in range(len(t) * 2):
                    self.owner[a[1] + k] = 0
                continue
            ins = self.ins.pop(a)
            del self.tier[a]
            self.tgt.pop(a, None)
            self.unknown_bank.discard(a)
            self.bank_after.pop(a, None)
            for k in range(ins.size):
                self.owner[a + k] = 0

    def _table(self, start, site, tier, work, banks=None):
        """A table of code addresses: entries until something else starts."""
        if start in self.tables:
            return
        entries = []
        a = start
        seen = self.ind_targets_by_bus
        first = None                # the lowest entry after the table: the table cannot reach it
        while a + 1 < self.size and (a & 0x1FFF) < 0x1FFF:
            if a != start and (a in self._ran or a in self.ins or a in self._jump_targets):
                break
            if first is not None and a >= first:
                break
            if self.owner[a] or self.owner[a + 1]:
                break
            w = self.rom[a] | self.rom[a + 1] << 8
            if w < 0x4000:
                break
            t = self.resolve(site, w, banks)
            if t is None:
                cands = [x for x in seen.get(w, ())]
                t = cands[0] if len(cands) == 1 else None
            if t is not None and t not in self._ran and t not in self.ins and not self._plausible(t):
                break
            entries.append(t)
            if t is not None and t > start and (first is None or t < first):
                first = t
            a += 2
        if not entries:
            return
        # an entry in a slot whose bank is not known goes where the other entries in that slot went
        for i, t in enumerate(entries):
            if t is None:
                w = self.rom[start + i * 2] | self.rom[start + i * 2 + 1] << 8
                where = {x >> 13 for x in entries if x is not None and self.bk.slot(x) == w >> 13}
                if len(where) == 1:
                    t = where.pop() << 13 | w & 0x1FFF
                    if t < self.size and self._plausible(t):
                        entries[i] = t
        self.tables[start] = entries
        for k in range(len(entries) * 2):
            self.owner[start + k] = 2
        for t in entries:
            if t is not None:
                self._jump_targets.add(t)
                if t in self._ran:
                    work.append((t, None))
                else:
                    self._deferred.append(t)    # has to stand as code on its own: tried after the traced code

    def _plausible(self, t):
        """Could a routine start here? Eight instructions, or up to its end, with nothing odd in them."""
        a = t
        for n in range(8):
            ins = huc6280.decode(self.rom, a)
            if ins is None or ins.flow == "odd" or self.isdata[a] and a not in self._ran:
                return False
            if not n and self.rom[a] in (0x00, 0xFF):
                return False
            if ins.flow in huc6280.ENDS:
                break
            a += ins.size
        return True

    def _reset(self):
        self.ins = {}               # offset -> Ins
        self.tier = {}
        self.owner = bytearray(self.size)   # 1 instruction byte, 2 jump-table word
        self.tgt = {}               # instruction offset -> offset its jump/call goes to
        self.dref = {}              # instruction offset -> {operand address: ROM offset}
        self.unknown_bank = set()   # instructions whose operand in $4000-$7FFF has no known bank
        self.tables = {}            # offset of first word -> [target offset or None, ...]
        self.bank_after = {}        # instruction offset -> ROM banks known to be mapped after it, by slot
        self.names = {}
        self.xrefs = {}             # key (offset int, or "ram:XXXX") -> [(from offset, kind)]
        self.entries = set()
        self.misaligned = 0
        self._jump_targets = set(self.targets) | self._stops
        self._deferred = []
        self._anchors = set()

    def analyze(self):
        """Passes until no new jump targets turn up: a table ends where one of them starts."""
        size = self.size
        self.ind_targets_by_bus = {}
        for t in self.targets:
            self.ind_targets_by_bus.setdefault(self.bk.bus(t), set()).add(t)
        self._find_inline_data()
        forced = [parse(k) for k, v in self.labels.get("rom", {}).items() if v.get("code")]
        for _ in range(6):
            self._reset()
            entries = []
            for v in VECTORS:
                w = self.rom[v] | self.rom[v + 1] << 8
                t = w & 0x1FFF if w >> 13 == 7 else self.resolve(v, w)
                entries.append(t)
            self.tables[0x1FF6] = entries
            for k in range(10):
                self.owner[0x1FF6 + k] = 2
            self._descend(sorted(self._ran), RAN)
            self._descend(forced, RAN)
            if entries[-1] is not None:
                self._descend([entries[-1]], FLOW)
            for t in entries[:-1]:
                if t is not None and t not in self.ins:
                    self._descend([t], FLOW, strict=1, min_count=1)
            k = 0
            while k < len(self._deferred):
                if self._deferred[k] not in self.ins and self._deferred[k] < size:
                    self._descend([self._deferred[k]], FLOW, strict=1, min_count=1)
                k += 1
            stops = set(self.tgt.values()) - self._stops
            if not stops:
                break
            self._stops |= stops
        if self.guess:
            self._guess()
        self._xref()
        self._name()

    def _find_inline_data(self):
        """Calls that do not come back to the next byte: the trace saw it read, never run."""
        for a in self._ran:
            r = a + 3
            if self.rom[a] == 0x20 and r < self.size and r not in self._ran and self.isdata[r]:
                self.noreturn.add(a)

    def _guess(self):
        """Bytes after a routine's end that decode to code anchored on known code."""
        self._anchors = set(self.tgt.values())
        ends = sorted(a + i.size for a, i in self.ins.items() if i.flow in huc6280.ENDS)
        for a in ends:
            if a >= self.size or self.owner[a] or self.isdata[a] or a in self.ins:
                continue
            self._descend([a], GUESS, strict=2)

    # ---- cross-references and names ----------------------------------------
    def _xref(self):
        x = self.xrefs
        for a, ins in self.ins.items():
            t = self.tgt.get(a)
            if t is not None:
                kind = "c" if ins.flow == "call" else "j"
                x.setdefault(t, []).append((a, kind))
                if kind == "c":
                    self.entries.add(t)
            for t2 in self.far.get(a, ()):
                if t2 != t:
                    x.setdefault(t2, []).append((a, "c" if ins.flow == "call" else "j"))
                    if ins.flow == "call":
                        self.entries.add(t2)
            for addr, rw in ins.refs + ([(ins.table, "r")] if ins.table is not None else []):
                if addr < 0x4000:
                    x.setdefault("ram:%04X" % addr, []).append((a, rw))
                elif rw == "r":
                    t = self._ref_of(a, addr, self.bank_after.get(a))
                    if t is not None and self.owner[t] != 1:
                        self.dref.setdefault(a, {})[addr] = t
                        x.setdefault(t, []).append((a, "r"))
        for f, ts in self.ind.items():
            for t in ts:
                x.setdefault(t, []).append((f, "d"))
        for start, entries in self.tables.items():
            for i, t in enumerate(entries):
                if t is not None:
                    x.setdefault(t, []).append((start + i * 2, "t"))

    def _name(self):
        names = self.names
        for v, n in VECTORS.items():
            t = self.tables[0x1FF6][(v - 0x1FF6) // 2]
            if t is not None and t in self.ins and t not in names:
                names[t] = n
        names[0x1FF6] = "Vectors"
        for key, refs in self.xrefs.items():
            if not isinstance(key, int) or key in names:
                continue
            tag = self.bk.tag(key)
            if key in self.ins:
                names[key] = ("sub_" if key in self.entries else "loc_") + tag
            elif self.owner[key] != 1:
                names[key] = ("jtbl_" if key in self.tables else "dat_") + tag
        for t in self.tables:
            names.setdefault(t, "jtbl_" + self.bk.tag(t))
        for k, v in self.labels.get("rom", {}).items():
            if v.get("name"):
                names[parse(k)] = v["name"]
        self.ram_names = {}
        for k, v in self.labels.get("ram", {}).items():
            if v.get("name") and ":" not in k:
                self.ram_names[int(k, 16)] = v
        # every name must be unique for the listing to assemble back
        seen = {}
        for a in sorted(names):
            n = names[a]
            if n in seen:
                names[a] = n + "_" + self.bk.tag(a)
            seen[names[a]] = a

    def ram_sym(self, addr):
        if addr in HW:
            return HW[addr]
        v = self.ram_names.get(addr)
        if v:
            return v["name"]
        for back in range(1, 16):
            v = self.ram_names.get(addr - back)
            if v:
                return "%s+%d" % (v["name"], back) if v.get("size", 1) > back else None
        return None

    def sym_at(self, off):
        """The naming function for the instruction at `off`."""
        def sym(addr, kind):
            if kind != "t" and addr < 0x4000:
                return self.ram_sym(addr)
            t = self.tgt.get(off) if kind == "t" else self.dref.get(off, {}).get(addr)
            # not when the bank is listed at another slot than the one this instruction means
            return self.names.get(t) if t is not None and self.bk.bus(t) == addr else None
        return sym

    # ---- output ------------------------------------------------------------
    def items(self):
        """[offset, size, kind, text, comment] for the whole ROM, in order.
        kind: c + tier for code, d data, t jump-table word."""
        out = []
        rom_lab = {parse(k): v for k, v in self.labels.get("rom", {}).items()}
        marks = sorted(set(a for a in self.names if isinstance(a, int)) | set(self.reader) | set(rom_lab) |
                       set(range(0x2000, self.size, 0x2000)))
        starts = sorted(set(self.ins) | set(self.tables))
        a = 0
        while a < self.size:
            if a in self.ins:
                ins = self.ins[a]
                c = ""
                if a in self.unknown_bank:
                    seen = self.far.get(a)
                    c = "bank varies: " + ", ".join(self.bk.fmt(t) for t in sorted(seen)) if seen else "bank not known"
                elif a in self.tgt and self.bk.slot(a) != self.bk.slot(self.tgt[a]) and self.tgt[a] not in self.names:
                    c = "-> " + self.bk.fmt(self.tgt[a])
                for t, addr in [(self.tgt.get(a), ins.target)] + [(t, x) for x, t in self.dref.get(a, {}).items()]:
                    if not c and t is not None and self.bk.bus(t) != addr:
                        c = "%s, with bank %02X at $%04X" % (self.names.get(t, self.bk.fmt(t)), t >> 13, addr & 0xE000)
                if not c and ins.mnem == "st0":
                    c = "VDC " + VDC_REG[ins.vals[0]] if ins.vals[0] < len(VDC_REG) else ""
                if not c and ins.mnem == "tam":
                    c = "bank at " + ", ".join("$%X000" % (i * 2) for i in range(8) if ins.vals[0] >> i & 1)
                out.append([a, ins.size, "c" + TIER[self.tier[a]], ins.text(self.sym_at(a)), c])
                a += ins.size
                continue
            if a in self.tables:
                for i, t in enumerate(self.tables[a]):
                    w = self.rom[a + i * 2] | self.rom[a + i * 2 + 1] << 8
                    n = self.names.get(t) if t is not None and self.bk.bus(t) == w else None
                    out.append([a + i * 2, 2, "t", "dw   %s" % (n or "$%04X" % w),
                                "" if t is not None else "bank not known"])
                a += len(self.tables[a]) * 2
                continue
            k = bisect.bisect_right(starts, a)
            end = starts[k] if k < len(starts) else self.size
            i = bisect.bisect_right(marks, a)
            if i < len(marks) and marks[i] < end:
                end = marks[i]
            out.extend(self._data(a, end, rom_lab.get(a, {}).get("data")))
            a = end
        return out

    def _data(self, a, end, how):
        rom = self.rom
        rd = self.reader.get(a, "none")
        note = "" if rd == "none" else ("read by %s" % self.bk.fmt(rd) if rd is not None else "read by code in RAM")
        out = []
        if how == "w":
            while a + 1 < end:
                out.append([a, 2, "d", "dw   $%04X" % (rom[a] | rom[a + 1] << 8), note])
                note = ""
                a += 2
        while a < end:
            # a long run of one byte
            b = rom[a]
            j = a
            while j < end and rom[j] == b:
                j += 1
            if j - a >= 16:
                out.append([a, j - a, "d", "ds   %d, $%02X" % (j - a, b), note])
                note = ""
                a = j
                continue
            # text
            j = a
            while j < end and 32 <= rom[j] < 127 and rom[j] not in (0x22, 0x5C):
                j += 1
            if (how == "text" and j > a) or _texty(rom[a:j]):
                j = min(j, a + 48)
                out.append([a, j - a, "d", 'db   "%s"' % rom[a:j].decode("ascii"), note])
                note = ""
                a = j
                continue
            j = min(end, a + 16)
            # do not swallow the start of a long run or of text into this row
            for k in range(a + 1, j):
                if rom[k:k + 16] == bytes([rom[k]]) * 16 and k + 16 <= end:
                    j = k
                    break
            out.append([a, j - a, "d", "db   " + ", ".join("$%02X" % x for x in rom[a:j]), note])
            note = ""
            a = j
        return out

    def comment_block(self, addr):
        """Lines shown above a labelled address."""
        lines = []
        lab = self.labels.get("rom", {}).get(self.bk.fmt(addr), {})
        for ln in lab.get("pre", []):
            lines.append("; " + ln)
        refs = self.xrefs.get(addr)
        if refs:
            by = {}
            for f, k in refs:
                by.setdefault(k, []).append(f)
            word = {"c": "called from", "j": "jumped to from", "d": "dispatched from", "t": "table entry at",
                    "r": "read by", "i": "address loaded at"}
            for k in "cjdtri":
                if k in by:
                    fs = sorted(set(by[k]))
                    lines.append("; %s %s%s" % (word[k], ", ".join(self.bk.fmt(f) for f in fs[:12]),
                                                " and %d more" % (len(fs) - 12) if len(fs) > 12 else ""))
        return lines

    def to_json(self):
        rom_lab = {parse(k): v for k, v in self.labels.get("rom", {}).items()}
        items = self.items()
        for it in items:
            c = rom_lab.get(it[0], {}).get("comment")
            if c:
                it[4] = c if not it[4] else c + " (" + it[4] + ")"
        counts = {t: 0 for t in (RAN, FLOW, GUESS)}
        for a, t in self.tier.items():
            counts[t] += self.ins[a].size
        labelled = set(a for a in self.names if isinstance(a, int)) | set(rom_lab)
        return {
            "_meta": dict(self.labels.get("_meta", {}), size=self.size, banks=self.size + 0x1FFF >> 13,
                          slots={str(b): self.bk.slot(b << 13) for b in range(self.size + 0x1FFF >> 13)},
                          code_bytes={"ran": counts[RAN], "flow": counts[FLOW], "guess": counts[GUESS]},
                          traced_instructions=len(self._ran), jump_tables=len(self.tables) - 1,
                          unknown_bank_transfers=len(self.unknown_bank), misaligned=self.misaligned),
            "names": {self.bk.fmt(a): n for a, n in sorted(self.names.items())},
            "pre": {self.bk.fmt(a): self.comment_block(a) for a in sorted(labelled) if self.comment_block(a)},
            "xrefs": {(self.bk.fmt(a) if isinstance(a, int) else a[4:]): [[self.bk.fmt(f), k] for f, k in sorted(set(v))]
                      for a, v in sorted(self.xrefs.items(), key=lambda kv: (isinstance(kv[0], str), kv[0]))},
            "ram": self.labels.get("ram", {}),
            "items": items,
        }


def _texty(run):
    if len(run) < 6:
        return False
    letters = sum(1 for b in run if 65 <= b <= 90 or 97 <= b <= 122 or b == 32)
    return letters >= len(run) * 0.75


def render(listing_json, lo=0, hi=None, rom=None, fold=0):
    """Text lines of a listing dict between two file offsets. With fold=N, a
    run of more than N plain `db` rows (no label, no comment but "read by")
    keeps its first two rows and the rest become one line giving the byte
    count and the first readers: graphics and level data are most of a ROM
    and say nothing as hex. The JSON keeps every row."""
    bk = Banks(listing_json["_meta"].get("slots"))
    names, pre, items = listing_json["names"], listing_json["pre"], listing_json["items"]
    starts = [it[0] for it in items]
    i = bisect.bisect_left(starts, lo)
    if i and i < len(items) and items[i][0] > lo:
        i -= 1
    out = []
    plain = 0

    def plainrow(k):
        a, size, kind, text, comment = items[k]
        return kind == "d" and text.startswith("db   $") and a & 0x1FFF and \
            (not comment or comment.startswith("read by ")) and bk.fmt(a) not in names and bk.fmt(a) not in pre
    while i < len(items) and (hi is None or items[i][0] < hi):
        a, size, kind, text, comment = items[i]
        key = bk.fmt(a)
        if fold:
            if plainrow(i):
                plain += 1
                if plain > 2:
                    # count the rest of the run
                    k, nbytes, readers = i, 0, []
                    while k < len(items) and plainrow(k):
                        nbytes += items[k][1]
                        for r in items[k][4][8:].split():
                            if r not in readers:
                                readers.append(r)
                        k += 1
                    if k - i + 2 > fold:
                        line = "%s   ... %d more bytes of data" % (key, nbytes)
                        if readers:
                            line += ", read by " + " ".join(readers[:4])
                            if len(readers) > 4:
                                line += " and %d more" % (len(readers) - 4)
                        out.append(line)
                        i = k
                        plain = 0
                        continue
            else:
                plain = 0
        if a and not a & 0x1FFF:
            out.extend(["", "; ---- bank %02X " % (a >> 13) + "-" * 60])
        if key in names or key in pre:
            if kind[0] == "c" and key in names and not names[key].startswith("loc_"):
                out.append("")
            out.extend(pre.get(key, []))
            if key in names:
                out.append("%s:" % names[key])
        raw = rom[a:a + min(size, 8)].hex() if rom is not None else ""
        tier = kind[1] if len(kind) > 1 else " "
        line = "%s %s %-16s %s" % (key, tier, raw, text) if rom is not None else "%s %s %s" % (key, tier, text)
        if comment:
            line = "%-60s ; %s" % (line, comment)
        out.append(line)
        i += 1
    return out


def score(rom, trace):
    """How much of what the tracer ran does static analysis find by itself?"""
    full = set(a for a in trace["code"] if a < len(rom))
    lst = Listing(rom, None, {})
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
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom", nargs="?")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--json")
    ap.add_argument("--text")
    ap.add_argument("--listing")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--no-guess", action="store_true")
    ap.add_argument("-n", type=int, default=40, help="instructions to show")
    ap.add_argument("cmd", nargs="*")
    a = ap.parse_args()
    if a.listing:
        cmd = a.cmd if a.rom is None else [a.rom] + a.cmd
        return query(a.listing, cmd, a.n)
    rom = open(a.rom, "rb").read()
    if len(rom) & 0x1FFF == 512:
        rom = rom[512:]             # copier header
    if a.score:
        return score(rom, load_trace(a.trace))
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    lst = Listing(rom, load_trace(a.trace), labels, guess=not a.no_guess)
    j = lst.to_json()
    m = j["_meta"]
    print("code bytes: ran %d, flow %d, guess %d of %d; %d names, %d jump tables, %d transfers with unknown bank" % (
        m["code_bytes"]["ran"], m["code_bytes"]["flow"], m["code_bytes"]["guess"], len(rom), len(j["names"]),
        m["jump_tables"], m["unknown_bank_transfers"]))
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
    bk = Banks(j["_meta"].get("slots"))
    if not cmd:
        print(json.dumps(j["_meta"], indent=1))
        return
    if cmd[0] == "show":
        lo = parse(cmd[1])
        shown = 0
        for ln in render(j, lo):
            print(ln)
            if len(ln) > 8 and ln[2] == ":" and ln[7] == " ":
                shown += 1
                if shown >= n:
                    break
    elif cmd[0] == "refs":
        key = cmd[1].upper()
        word = {"c": "call", "j": "jump", "d": "dispatch", "t": "table", "r": "read", "w": "write", "i": "immediate"}
        by = {it[0]: it for it in j["items"]}
        for f, k in j["xrefs"].get(key, []):
            it = by.get(parse(f))
            print("%s  %-9s %s" % (f, word.get(k, k), it[3] if it else ""))
    elif cmd[0] == "find":
        for it in j["items"]:
            if cmd[1] in it[3]:
                print("%s  %s" % (bk.fmt(it[0]), it[3]))
    else:
        sys.exit("unknown command " + cmd[0])


if __name__ == "__main__":
    sys.exit(main())
