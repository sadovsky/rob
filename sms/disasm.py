#!/usr/bin/env python3
"""Annotated Z80 listing of a Master System or Game Gear ROM, bank by bank.

    disasm.py game.sms [--trace game.trace.json] [--labels game.labels.json]
              --json game.json [--text game.txt]
    disasm.py game.sms --trace game.trace.json --score     # grade static analysis against the trace
    disasm.py --listing game.json show 03:8A2F [-n 60]     # print part of a listing
    disasm.py --listing game.json refs C0A0                # who names this address (io:BF for a port)
    disasm.py --listing game.json find "($FFFF), a"        # search instruction text

ROM addresses are written bank:address (`03:8A2F`), 16 KB banks. Any bank can
be mapped into any of three slots ($0000, $4000, $8000); each is listed at the
slot it was seen running or being read in most, and without a trace bank 0 at
$0000, bank 1 at $4000 and the rest at $8000. Internally everything is a file
offset.

Code is found in three tiers, strongest first:

  ran    every instruction the tracer executed (lab.py cover / explore write
         the trace), and everything statically reachable from one
  flow   reachable from the start address and the interrupt vectors, entries
         of jump tables, and routine addresses pushed as return addresses
  guess  the bytes after a routine's end, accepted only if they decode cleanly
         to a terminator and jump or call into code already known; shown with
         `?` in the tier column. Nearly every byte is a Z80 opcode, so
         "decodes cleanly" alone proves nothing.

A call or jump into $8000-$BFFF from outside it does not say which bank it
means. The listing takes it from the trace (the tracer logs where each such
transfer landed), then from the code (`ld a, N` followed by a write to $FFFF,
directly or through a routine that does only that); otherwise the operand
stays a bare number and the comment says the bank is unknown.

Bytes the trace saw read as data are never decoded as code. Everything else
is data: `db` rows, `dw` rows for jump tables, text where it reads as text.

Labels file (hand edited):

    {"_meta": {"title": "...", "notes": ["..."], "bank_switch": ["00:07B5"], "slots": {"5": 1}},
     "rom": {"03:8A2F": {"name": "Enemy_Update", "comment": "...", "pre": ["lines above"]}},
     "ram": {"C0A0": {"name": "wPlayerX", "size": 2, "comment": "..."}}}

A "rom" entry may carry "data": "w" / "b" / "text" to say how the bytes there
are shown, and "code": true to force a decode from that address.
`bank_switch` lists routines that map the bank in A at $8000; `slots` moves a
bank to another slot.
"""
import argparse
import bisect
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import z80  # noqa: E402

RAN, FLOW, GUESS = 1, 2, 3
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
INDIRECT, FAR = 1, 2
HW = {0xFFFC: "rMapperCtl", 0xFFFD: "rBank0", 0xFFFE: "rBank1", 0xFFFF: "rBank2"}
# ports mean one thing read and another written
PORT_R = {0x7E: "pVCounter", 0x7F: "pHCounter", 0xBD: "pVDPStatus_BD", 0xBE: "pVDPData", 0xBF: "pVDPStatus",
          0xC0: "pPad1_C0", 0xC1: "pPad2_C1", 0xDC: "pPad1", 0xDD: "pPad2", 0xF2: "pFMDetect"}
PORT_W = {0x3E: "pMemCtl", 0x3F: "pIOCtl", 0x7E: "pPSG_7E", 0x7F: "pPSG", 0xBD: "pVDPCtl_BD", 0xBE: "pVDPData",
          0xBF: "pVDPCtl", 0xF0: "pFMReg", 0xF1: "pFMData", 0xF2: "pFMDetect"}
PORT_GG = {0x00: "pStart", 0x01: "pExtData", 0x02: "pExtDir", 0x03: "pSerialTx", 0x04: "pSerialRx",
           0x05: "pSerialCtl", 0x06: "pStereo"}
VECTORS = {0x38: "Int_VDP", 0x66: "Int_Pause"}
HEADER = ((0x7FF0, 8, "Header", ""), (0x7FF8, 2, "Header_Reserved", ""), (0x7FFA, 2, "Header_Checksum", ""),
          (0x7FFC, 3, "Header_Product", "product code, version"), (0x7FFF, 1, "Header_Region", "region, ROM size"))
# instructions that leave A alone (for following `ld a, BANK` to the mapper write)
_KEEPS_A = {"nop", "di", "ei", "push", "inc", "dec", "bit", "res", "set"}


class Banks:
    """Where each 16 KB bank is listed: file offsets to and from bank:address."""
    def __init__(self, slots=None):
        self.slots = {int(k): v for k, v in (slots or {}).items()}

    def slot(self, off):
        b = off >> 14
        return self.slots.get(b, min(b, 2))

    def bus(self, off):
        return self.slot(off) << 14 | off & 0x3FFF

    def fmt(self, off):
        return "%02X:%04X" % (off >> 14, self.bus(off))

    def tag(self, off):
        return "%02X_%04X" % (off >> 14, self.bus(off))


def parse(text):
    """'bb:aaaa' -> file offset. A bare hex number is a file offset already."""
    if ":" in text:
        b, a = text.split(":")
        return int(b, 16) << 14 | int(a, 16) & 0x3FFF
    return int(text, 16)


def canon(addr):
    """The address RAM is listed under: $C000-$DFFF, mirrored at $E000; the mapper registers keep theirs."""
    return addr if addr >= 0xFFFC or addr < 0xC000 else 0xC000 | addr & 0x1FFF


def port_name(port, rw, gg):
    return (PORT_R if rw == "r" else PORT_W).get(port) or (PORT_GG.get(port) if gg else None)


def load_trace(path):
    """{"code": [offset...], "data": [[lo, hi, reader or null]...], "edges": [[from, to, kind]...],
    "slots": {bank: [uses at $0000, $4000, $8000]}}"""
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
            sl[b] = [x + y for x, y in zip(sl.get(b, [0, 0, 0]), use)]
    out = {"code": sorted(code), "data": runs, "edges": [list(e) for e in es], "slots": {str(b): sl[b] for b in sorted(sl)}}
    with open(path, "w") as f:
        json.dump(out, f, separators=(",", ":"))
    return out


class Listing:
    def __init__(self, rom, trace=None, labels=None, guess=True, gg=False):
        self.rom = rom
        self.size = len(rom)
        self.trace = trace or load_trace(None)
        self.labels = labels or {}
        self.guess = guess
        self.gg = gg
        self.linear = self.size <= 0xC000
        w = [rom[a] | rom[a + 1] << 8 for a in (0x7FE6, 0x7FE8)] if self.size >= 0x8000 else [0, 0]
        self.codemasters = w[0] != 0 and w[0] + w[1] == 0x10000     # their header: checksum and its complement
        self.bankreg = {0x4000: 1, 0x8000: 2} if self.codemasters else {0xFFFE: 1, 0xFFFF: 2}     # register -> slot
        slots = {}
        for b, use in self.trace.get("slots", {}).items():
            slots[int(b)] = max(range(3), key=lambda i: (use[i], i == min(int(b), 2)))
        slots.update({int(b): s for b, s in self.labels.get("_meta", {}).get("slots", {}).items()})
        self.bk = Banks(slots)
        # the bank at $4000 when only one was ever there
        in1 = [int(b) for b, use in self.trace.get("slots", {}).items() if use[1]]
        self.fixed1 = 1 if not in1 else in1[0] if len(in1) == 1 else None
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
        self.far, self.ind = {}, {}
        for e in self.trace["edges"]:
            f, t, kind = e[0], e[1], e[2] if len(e) > 2 else INDIRECT
            (self.far if kind == FAR else self.ind).setdefault(f, set()).add(t)
        self.targets = set(t for ts in self.ind.values() for t in ts)
        self.table_callees_trace = set()
        self.table_callees_static = set()
        self.noreturn = set()       # call instructions that do not come back (inline data follows)
        self.switchers_given = set(parse(s) for s in self.labels.get("_meta", {}).get("bank_switch", []))
        self.switchers_found = set()
        self._stops = set()         # jump and call targets of the previous pass: a jump table ends at one
        self.analyze()

    # ---- addresses ---------------------------------------------------------
    def resolve(self, off, addr, banks=None):
        """ROM offset that bus address `addr` means for the instruction at
        `off`; `banks` is what is known to be mapped: (at $4000, at $8000)."""
        if addr >= 0xC000:
            return None
        if self.linear:
            return addr if addr < self.size else None
        s = addr >> 14
        if s == self.bk.slot(off):
            b = off >> 14
        elif s == 0:
            b = 0
        else:
            b = banks[s - 1] if banks else None
            if b is None and s == 1:
                b = self.fixed1
        if b is None:
            return None
        t = b << 14 | addr & 0x3FFF
        return t if t < self.size else None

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
            aval = hlval = None     # A and HL, when the last load was of a number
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
                ins = z80.decode(rom, a, self.bk.bus(a))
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
                if (strict == 2 or strict and not count) and (rom[a] in (0x00, 0xFF, 0x76) or "." in ins.mnem or
                                                       (ins.mnem == "ld" and len(ins.ops) == 2 and ins.ops[0] == ins.ops[1])):
                    ok = False      # filler and no-op moves: almost always data
                    break
                if (a & 0x3FFF) + ins.size > 0x4000 and a + ins.size < size and a >= 0x4000 and not self.linear:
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
                slot = to = None
                if ins.mnem == "ld" and ins.ops == ("a", "@"):
                    aval = ins.vals[0]
                elif ins.mnem == "ld" and ins.ops == ("hl", "@"):
                    hlval = ins.imm16
                elif ins.mnem == "ld" and ins.ops in (("(hl)", "@"), ("(hl)", "a")) and hlval in self.bankreg:
                    slot, to = self.bankreg[hlval], ins.vals[0] if ins.vals else aval
                elif ins.mem in self.bankreg and ins.ops == ("(@)", "a"):
                    slot, to = self.bankreg[ins.mem], aval
                elif ins.flow in ("call", "rst") and self._target_of(a, ins, bank) in self.switchers:
                    slot, to = 2, aval
                elif ins.flow or not (ins.mnem in _KEEPS_A and "a" not in ins.ops[:1]) and \
                        not (ins.mnem == "ld" and ins.ops and ins.ops[0] != "a"):
                    aval = None
                if "hl" in ins.ops[:1] and ins.ops != ("hl", "@") or ins.flow:
                    hlval = None
                if slot:
                    to = None if to is None or to << 14 >= size and not self.linear else to
                    bank = (to, bank[1] if bank else None) if slot == 1 else (bank[0] if bank else None, to)
                if bank is not None:
                    self.bank_after[a] = bank
                t = self._target_of(a, ins, bank)
                if ins.target is not None:
                    if t is None:
                        if ins.target < 0xC000:
                            self.unknown_bank.add(a)
                        if strict == 2:
                            ok = False
                            break
                    else:
                        if ins.size == 3 and t in self._anchors:
                            anchored = True
                        elif strict == 2 and ins.flow == "rst" and t not in self._anchors:
                            ok = False      # a restart nothing else uses
                            break
                        self.tgt[a] = t
                        if strict and self.isdata[t] and t not in self._ran:
                            ok = False
                            break
                        work.append((t, bank))
                for t2 in self.far.get(a, ()):
                    work.append((t2, None))
                if ins.flow in z80.ENDS and not (ins.flow == "odd" and a in self._ran):
                    break
                nxt = a + ins.size
                if ins.flow in ("call", "rst") and t is not None:
                    if t in self.table_callees:
                        self._table(nxt, a, tier, work)
                        break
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
        while a + 1 < self.size and (a & 0x3FFF) < 0x3FFF:
            if a != start and (a in self._ran or a in self.ins or a in self._jump_targets):
                break
            if first is not None and a >= first:
                break
            if self.owner[a] or self.owner[a + 1]:
                break
            w = self.rom[a] | self.rom[a + 1] << 8
            if w >= 0xC000 or w < 0x08:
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
                where = {x >> 14 for x in entries if x is not None and self.bk.slot(x) == w >> 14}
                if len(where) == 1:
                    t = where.pop() << 14 | w & 0x3FFF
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
            ins = z80.decode(self.rom, a)
            if ins is None or ins.flow == "odd" or "." in ins.mnem or self.isdata[a] and a not in self._ran:
                return False
            if not n and self.rom[a] in (0x00, 0xFF, 0x76):
                return False
            if ins.flow in z80.ENDS:
                break
            a += ins.size
        return True

    def _loaded_pointers(self):
        """Addresses loaded into a register pair that turn out to be code or a
        table of code: `ld hl, X` / `push hl` leaves X as a return address;
        `ld hl, X`, reads through it and `jp (hl)` make X a jump table;
        `ld hl, X` / `jp (hl)` makes X a routine. Returns ([(table, site,
        bank)], [routines]) not known yet."""
        tables, code = [], []
        for a in sorted(self.ins):
            ins = self.ins[a]
            if ins.imm16 is None or ins.ops[0] == "sp" or not 0x08 <= ins.imm16 < 0xC000:
                continue
            reg = ins.ops[0]
            x, reads, back = a + ins.size, 0, None
            for n in range(40):
                i = self.ins.get(x)
                if i is None:
                    break
                if i.mnem == "push" and i.ops == (reg,) and n == 0:
                    t = self.resolve(a, ins.imm16, self.bank_after.get(a))
                    if t is not None and t not in self.ins:
                        code.append(t)
                    break
                if i.flow == "jphl":
                    bank = self.bank_after.get(a)
                    t = self.resolve(a, ins.imm16, bank)
                    if t is None or t in self.ins or t in self.tables:
                        break
                    if not reads:
                        if i.ops == ("(%s)" % reg,):
                            code.append(t)
                        break
                    seen = self.ind.get(x)
                    if seen:
                        words = {self.rom[t + k] | self.rom[t + k + 1] << 8 for k in range(0, 256, 2) if t + k + 1 < self.size}
                        if not words & {self.bk.bus(s) for s in seen}:
                            break
                    s = self.bk.slot(t)
                    if s and not (bank and bank[s - 1] is not None):
                        bank = (t >> 14, bank[1] if bank else None) if s == 1 else (bank[0] if bank else None, t >> 14)
                    tables.append((t, x, bank))
                    break
                if i.imm16 is not None and i.ops[0] == reg:
                    break                                   # loaded with something else
                if any(o in ("(hl)", "(de)", "(bc)") or o.startswith("(i") for o in i.ops[1:]):
                    reads += 1
                if i.flow in ("jp", "jr"):
                    x = self.tgt.get(x)
                elif i.flow in ("call", "rst") and back is None and self.tgt.get(x) is not None:
                    back, x = x + i.size, self.tgt[x]
                elif i.flow == "ret":
                    if back is None:
                        break
                    x, back = back, None
                else:
                    x += i.size
                if x is None:
                    break
        return tables, code

    def _reset(self):
        self.ins = {}               # offset -> Ins
        self.tier = {}
        self.owner = bytearray(self.size)   # 1 instruction byte, 2 jump-table word
        self.tgt = {}               # instruction offset -> offset its jump/call goes to
        self.dref = {}              # instruction offset -> ROM offset of its memory operand / pointer
        self.unknown_bank = set()   # instructions whose operand in $4000-$7FFF has no known bank
        self.tables = {}            # offset of first word -> [target offset or None, ...]
        self.bank_after = {}        # instruction offset -> ROM banks known to be mapped after it: (at $4000, at $8000)
        self.names = {}
        self.xrefs = {}             # key (offset int, or "ram:XXXX") -> [(from offset, kind)]
        self.entries = set()
        self.misaligned = 0
        self.table_callees = self.table_callees_trace | self.table_callees_static
        self.switchers = self.switchers_given | self.switchers_found
        self._jump_targets = set(self.targets) | self._stops
        self._deferred = []
        self._pointed = set()       # code whose address is loaded as a number
        self._anchors = set()

    def analyze(self):
        """Passes until nothing new is learned: a pass can find a table-jump
        routine or a bank-switch routine, and code decoded before that was
        known has to be decoded again (the words after `rst TableJump` are not
        instructions; `ld a, 3 / call SwitchBank / call $8000` means bank 3)."""
        size = self.size
        self.ind_targets_by_bus = {}
        for t in self.targets:
            self.ind_targets_by_bus.setdefault(self.bk.bus(t), set()).add(t)
        self._reset()
        self._find_special_callees()
        forced = [parse(k) for k, v in self.labels.get("rom", {}).items() if v.get("code")]
        for _ in range(6):
            self._reset()
            self._descend(sorted(self._ran), RAN)
            self._descend(forced, RAN)
            self._descend([0], FLOW)
            for v in sorted(VECTORS):
                if v < size and v not in self.ins:
                    self._descend([v], FLOW, strict=1, min_count=1)
            tried = set()
            k = 0
            while True:
                while k < len(self._deferred):
                    if self._deferred[k] not in self.ins:
                        self._descend([self._deferred[k]], FLOW, strict=1, min_count=1)
                    k += 1
                tables, code = self._loaded_pointers()
                new = [t for t in tables if t[0] not in tried] + [t for t in code if t not in tried]
                if not new:
                    break
                for t in new:
                    if isinstance(t, tuple):
                        tried.add(t[0])
                        work = []
                        if not self.owner[t[0]]:
                            self._table(t[0], t[1], FLOW, work, t[2])
                        self._descend([w[0] for w in work], FLOW)
                    else:
                        tried.add(t)
                        self._pointed.add(t)
                        self._deferred.append(t)
            tj = self._static_table_callees() - self.table_callees
            sw = self._static_switchers() - self.switchers
            stops = set(self.tgt.values()) - self._stops
            if not tj and not sw and not stops:
                break
            self.table_callees_static |= tj
            self.switchers_found |= sw
            self._stops |= stops
        if self.guess:
            self._guess()
        self._xref()
        self._name()

    def _find_special_callees(self):
        """From the trace: routines whose callers are followed by data (the byte
        after the call was read, never run). If the first word there is a place
        the routine's `jp hl` went, it is a table jump; otherwise the call just
        does not come back to that byte."""
        rom = self.rom
        votes = {}
        for a in self._ran:
            op = rom[a]
            if op == 0xCD or (op & 0xC7) == 0xC4:
                size = 3
                target = rom[a + 1] | rom[a + 2] << 8 if a + 2 < self.size else None
            elif (op & 0xC7) == 0xC7:
                size, target = 1, op & 0x38
            else:
                continue
            r = a + size
            if r + 1 >= self.size or target is None:
                continue
            seen = self.far.get(a)
            t = next(iter(seen)) if seen and len(seen) == 1 else self.resolve(a, target)
            if t is None:
                continue
            v = votes.setdefault(t, [0, 0, 0])
            if r in self._ran:
                v[0] += 1
            elif self.isdata[r]:
                v[1] += 1
                self.noreturn.add(a)
                w = rom[r] | rom[r + 1] << 8
                if any(x in self.targets for x in self.ind_targets_by_bus.get(w, ())):
                    v[2] += 1
        for t, (ret, data, jump) in votes.items():
            if data and not ret and jump:
                self.table_callees_trace.add(t)

    def _static_switchers(self):
        """Routines that only map the bank in A at $8000 and return."""
        found = set()
        for a in self.entries_static():
            if self.bk.slot(a) == 2:
                continue
            x, n, hit = a, 0, False
            while x in self.ins and n < 8:
                ins = self.ins[x]
                if self.bankreg.get(ins.mem) == 2 and ins.ops == ("(@)", "a"):
                    hit = True
                elif ins.flow == "ret":
                    if hit:
                        found.add(a)
                    break
                elif ins.flow or not (ins.mnem in ("push", "pop", "nop", "di", "ei") or
                                      (ins.mnem == "ld" and ins.ops[0] == "(@)")):
                    break
                x += ins.size
                n += 1
        return found

    def _static_table_callees(self):
        """Routines that take their return address as a table: `pop hl` with
        nothing pushed before it, some arithmetic, `jp hl`."""
        found = set()
        for a in self.entries_static():
            x, n, popped = a, 0, False
            while x in self.ins and n < 14:
                ins = self.ins[x]
                if ins.mnem == "pop" and ins.ops == ("hl",):
                    popped = True
                elif ins.flow == "jphl":
                    if popped:
                        found.add(a)
                    break
                elif ins.mnem == "push" and not popped:
                    break
                elif ins.flow or ins.mnem == "pop" and not popped:
                    break
                x += ins.size
                n += 1
        return found

    def entries_static(self):
        out = set()
        for a, ins in self.ins.items():
            if ins.flow in ("call", "callc", "rst") and a in self.tgt:
                out.add(self.tgt[a])
        return out

    def _guess(self):
        """Bytes after a routine's end that decode to code anchored on known code."""
        self._anchors = set(self.tgt.values())
        ends = sorted(a + i.size for a, i in self.ins.items() if i.flow in z80.ENDS)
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
                kind = "c" if ins.flow in ("call", "callc", "rst") else "j"
                x.setdefault(t, []).append((a, kind))
                if kind == "c":
                    self.entries.add(t)
            for t2 in self.far.get(a, ()):
                if t2 != t:
                    x.setdefault(t2, []).append((a, "c" if ins.flow in ("call", "callc") else "j"))
                    if ins.flow in ("call", "callc"):
                        self.entries.add(t2)
            if ins.mem is not None:
                if ins.mem >= 0xC000 or ins.rw == "w":
                    x.setdefault("ram:%04X" % canon(ins.mem), []).append((a, ins.rw))
                elif ins.rw == "r":
                    t = self.resolve(a, ins.mem, self.bank_after.get(a))
                    if t is not None and not (self.owner[t] == 1):
                        self.dref[a] = t
                        x.setdefault(t, []).append((a, "r"))
            if ins.port is not None:
                x.setdefault("ram:io:%02X" % ins.port, []).append((a, ins.rw))
            if ins.imm16 is not None and ins.imm16 >= 0xC000:
                x.setdefault("ram:%04X" % canon(ins.imm16), []).append((a, "i"))
            if ins.imm16 is not None and 0x68 <= ins.imm16 < 0xC000 and ins.ops[0] != "sp":
                t = self.resolve(a, ins.imm16, self.bank_after.get(a))
                if t is not None and (self.owner[t] == 2 or t in self.ins and t in self._pointed or not self.owner[t] and
                                      (self.isdata[t] or ins.imm16 >= 0x1000)):
                    self.dref[a] = t
                    x.setdefault(t, []).append((a, "i"))
        for f, ts in self.ind.items():
            for t in ts:
                x.setdefault(t, []).append((f, "d"))
        for start, entries in self.tables.items():
            for i, t in enumerate(entries):
                if t is not None:
                    x.setdefault(t, []).append((start + i * 2, "t"))

    def _name(self):
        names = self.names
        for a in range(0, 0x40, 8):
            if a in self.ins and a in self.xrefs:
                names[a] = "Rst%02X" % a
        for a, n in VECTORS.items():
            if a in self.ins:
                names[a] = n
        if 0 in self.ins:
            names[0] = "Entry"
        self.header = HEADER if self.rom[0x7FF0:0x7FF8] == b"TMR SEGA" else ()
        for a, _, n, _ in self.header:
            if not self.owner[a]:
                names[a] = n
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
        ins = self.ins[off]

        def at(t, addr):
            """The name, unless the bank is listed at another slot than the one this instruction means."""
            return self.names.get(t) if t is not None and self.bk.bus(t) == addr else None

        def sym(addr, kind):
            if kind in "tv":
                return at(self.tgt.get(off), addr)
            if kind == "i":
                return port_name(addr, ins.rw, self.gg)
            if addr >= 0xC000:
                return self.ram_sym(addr)
            if kind == "m":
                if ins.rw == "w":
                    return {0: "cmBank0", 0x4000: "cmBank1", 0x8000: "cmBank2"}.get(addr) if self.codemasters else None
                return at(self.dref.get(off), addr)
            if kind == "w":
                return at(self.dref.get(off), addr)
            return None
        return sym

    # ---- output ------------------------------------------------------------
    def items(self):
        """[offset, size, kind, text, comment] for the whole ROM, in order.
        kind: c + tier for code, d data, t jump-table word."""
        out = []
        rom_lab = {parse(k): v for k, v in self.labels.get("rom", {}).items()}
        marks = sorted(set(a for a in self.names if isinstance(a, int)) | set(self.reader) | set(rom_lab) |
                       set(range(0x4000, self.size, 0x4000)))
        starts = sorted(set(self.ins) | set(self.tables))
        hdr = {a: (n, c) for a, n, _, c in self.header}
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
                for t, addr in ((self.tgt.get(a), ins.target), (self.dref.get(a), ins.mem or ins.imm16)):
                    if not c and t is not None and addr is not None and self.bk.bus(t) != addr:
                        c = "%s, with bank %02X at $%04X" % (self.names.get(t, self.bk.fmt(t)), t >> 14, addr & 0xC000)
                if not c and ins.mem is not None and ins.mem != canon(ins.mem):
                    c = "mirror of $%04X" % canon(ins.mem)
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
            out.extend(self._data(a, end, rom_lab.get(a, {}).get("data"), hdr.get(a)))
            a = end
        return out

    def _data(self, a, end, how, hdr):
        rom = self.rom
        rd = self.reader.get(a, "none")
        note = "" if rd == "none" else ("read by %s" % self.bk.fmt(rd) if rd is not None else "read by code in RAM")
        if hdr and hdr[1]:
            note = hdr[1]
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
            "_meta": dict(self.labels.get("_meta", {}), size=self.size, banks=self.size + 0x3FFF >> 14,
                          system="Game Gear" if self.gg else "Master System",
                          mapper="none" if self.linear else "Codemasters" if self.codemasters else "Sega",
                          slots={str(b): self.bk.slot(b << 14) for b in range(self.size + 0x3FFF >> 14)},
                          region=self.rom[0x7FFF] >> 4 if self.header else None,
                          code_bytes={"ran": counts[RAN], "flow": counts[FLOW], "guess": counts[GUESS]},
                          traced_instructions=len(self._ran), jump_tables=len(self.tables),
                          unknown_bank_transfers=len(self.unknown_bank), misaligned=self.misaligned,
                          bank_switch_routines=sorted(self.bk.fmt(s) for s in self.switchers),
                          table_jump_routines=sorted(self.bk.fmt(s) for s in self.table_callees)),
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
        return kind == "d" and text.startswith("db   $") and a & 0x3FFF and \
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
        if a and not a & 0x3FFF:
            out.extend(["", "; ---- bank %02X " % (a >> 14) + "-" * 60])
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
    if len(rom) & 0x3FFF == 512:
        rom = rom[512:]             # copier header
    if a.score:
        return score(rom, load_trace(a.trace))
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    lst = Listing(rom, load_trace(a.trace), labels, guess=not a.no_guess, gg=a.rom.lower().endswith(".gg"))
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
        if key.startswith("IO:"):
            key = "io:" + key[3:]
        elif ":" not in key and int(key, 16) < 0xC000:
            key = bk.fmt(int(key, 16))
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
