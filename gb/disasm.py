#!/usr/bin/env python3
"""Annotated SM83 listing of a Game Boy / Game Boy Color ROM, bank by bank.

    disasm.py game.gb [--trace game.trace.json] [--labels game.labels.json]
              --json game.json [--text game.txt]
    disasm.py game.gb --trace game.trace.json --score     # grade static analysis against the trace
    disasm.py --listing game.json show 03:4A2F [-n 60]    # print part of a listing
    disasm.py --listing game.json refs C0A0               # who names this address
    disasm.py --listing game.json find "ld   [rSVBK]"     # search instruction text

ROM addresses are written bank:address (`03:4A2F`; bank 00 is $0000-$3FFF,
every other bank sits at $4000-$7FFF). Internally everything is a file offset.

Code is found in three tiers, strongest first:

  ran    every instruction the tracer executed (lab.py cover / explore.py write
         the trace), and everything statically reachable from one
  flow   reachable from the entry point and the interrupt vectors, and entries
         of jump tables that follow a call to a table-jump routine
  guess  the bytes after a routine's end, accepted only if they decode cleanly
         to a terminator and jump or call into code already known; shown with
         `?` in the tier column. The SM83 has only 11 undefined opcodes, so
         "decodes cleanly" alone proves nothing.

A call or jump from bank 00 into $4000-$7FFF does not say which bank it means.
The listing takes it from the trace (the tracer logs where each such transfer
landed), then from the code (`ld a, N` followed by a write to the mapper's
bank register, directly or through a routine that does only that); otherwise
the operand stays a bare number and the comment says the bank is unknown.

Bytes the trace saw read as data are never decoded as code. Everything else
is data: `db` rows, `dw` rows for jump tables, text where it reads as text.

Labels file (hand edited):

    {"_meta": {"title": "...", "notes": ["..."], "bank_switch": ["00:07B5"]},
     "rom": {"03:4A2F": {"name": "Enemy_Update", "comment": "...", "pre": ["lines above"]}},
     "ram": {"C0A0": {"name": "wPlayerX", "size": 2, "comment": "..."},
             "3:D120": {"name": "wLevelBuf"}}}          (WRAM bank 3 on a Game Boy Color)

A "rom" entry may carry "data": "w" / "b" / "text" to say how the bytes there
are shown, and "code": true to force a decode from that address.
`bank_switch` lists routines that map the ROM bank held in A.
"""
import argparse
import bisect
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sm83  # noqa: E402

RAN, FLOW, GUESS = 1, 2, 3
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
INDIRECT, FAR = 1, 2
HW = {
    0xFF00: "rP1", 0xFF01: "rSB", 0xFF02: "rSC", 0xFF04: "rDIV", 0xFF05: "rTIMA", 0xFF06: "rTMA", 0xFF07: "rTAC",
    0xFF0F: "rIF", 0xFF10: "rNR10", 0xFF11: "rNR11", 0xFF12: "rNR12", 0xFF13: "rNR13", 0xFF14: "rNR14",
    0xFF16: "rNR21", 0xFF17: "rNR22", 0xFF18: "rNR23", 0xFF19: "rNR24", 0xFF1A: "rNR30", 0xFF1B: "rNR31",
    0xFF1C: "rNR32", 0xFF1D: "rNR33", 0xFF1E: "rNR34", 0xFF20: "rNR41", 0xFF21: "rNR42", 0xFF22: "rNR43",
    0xFF23: "rNR44", 0xFF24: "rNR50", 0xFF25: "rNR51", 0xFF26: "rNR52", 0xFF40: "rLCDC", 0xFF41: "rSTAT",
    0xFF42: "rSCY", 0xFF43: "rSCX", 0xFF44: "rLY", 0xFF45: "rLYC", 0xFF46: "rDMA", 0xFF47: "rBGP",
    0xFF48: "rOBP0", 0xFF49: "rOBP1", 0xFF4A: "rWY", 0xFF4B: "rWX", 0xFF4D: "rKEY1", 0xFF4F: "rVBK",
    0xFF51: "rHDMA1", 0xFF52: "rHDMA2", 0xFF53: "rHDMA3", 0xFF54: "rHDMA4", 0xFF55: "rHDMA5", 0xFF56: "rRP",
    0xFF68: "rBCPS", 0xFF69: "rBCPD", 0xFF6A: "rOCPS", 0xFF6B: "rOCPD", 0xFF70: "rSVBK", 0xFFFF: "rIE",
}
for _i in range(16):
    HW[0xFF30 + _i] = "rWave%X" % _i
VECTORS = {0x40: "Int_VBlank", 0x48: "Int_Stat", 0x50: "Int_Timer", 0x58: "Int_Serial", 0x60: "Int_Joypad"}
HEADER = [(0x104, 0x30, "Hdr_Logo", "the Nintendo logo the boot ROM checks"),
          (0x134, 0x0F, "Hdr_Title", ""), (0x143, 1, "Hdr_CGB", "$80 works on both models, $C0 Game Boy Color only"),
          (0x144, 2, "Hdr_NewLicensee", ""), (0x146, 1, "Hdr_SGB", ""), (0x147, 1, "Hdr_CartType", ""),
          (0x148, 1, "Hdr_RomSize", ""), (0x149, 1, "Hdr_RamSize", ""), (0x14A, 1, "Hdr_Region", ""),
          (0x14B, 1, "Hdr_OldLicensee", ""), (0x14C, 1, "Hdr_Version", ""),
          (0x14D, 1, "Hdr_HeaderChecksum", ""), (0x14E, 2, "Hdr_GlobalChecksum", "big-endian")]
CART = {0: "ROM only", 1: "MBC1", 2: "MBC1", 3: "MBC1", 5: "MBC2", 6: "MBC2", 0x0F: "MBC3", 0x10: "MBC3",
        0x11: "MBC3", 0x12: "MBC3", 0x13: "MBC3", 0x19: "MBC5", 0x1A: "MBC5", 0x1B: "MBC5", 0x1C: "MBC5",
        0x1D: "MBC5", 0x1E: "MBC5", 0xFC: "Pocket Camera", 0xFE: "HuC3", 0xFF: "HuC1"}
# instructions that leave A alone (for following `ld a, BANK` to the mapper write)
_KEEPS_A = {"nop", "di", "ei", "push", "ldh", "inc", "dec", "bit", "res", "set"}


def fmt(off):
    """File offset -> 'bb:aaaa'."""
    if off < 0x4000:
        return "00:%04X" % off
    return "%02X:%04X" % (off >> 14, 0x4000 | (off & 0x3FFF))


def parse(text):
    """'bb:aaaa' -> file offset. A bare hex number is a file offset too."""
    if ":" in text:
        b, a = text.split(":")
        b, a = int(b, 16), int(a, 16)
        return a if a < 0x4000 else (b << 14) | (a & 0x3FFF)
    return int(text, 16)


def bus(off):
    return off if off < 0x4000 else 0x4000 | (off & 0x3FFF)


def load_trace(path):
    """{"code": [offset...], "data": [[lo, hi, reader or null]...], "edges": [[from, to, kind]...]}"""
    if not path or not os.path.exists(path):
        return {"code": [], "data": [], "edges": []}
    with open(path) as f:
        return json.load(f)


def save_trace(path, cdl, readers, edges, old=None):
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
    out = {"code": sorted(code), "data": runs, "edges": [list(e) for e in es]}
    with open(path, "w") as f:
        json.dump(out, f, separators=(",", ":"))
    return out


class Listing:
    def __init__(self, rom, trace=None, labels=None, guess=True):
        self.rom = rom
        self.size = len(rom)
        self.trace = trace or {"code": [], "data": [], "edges": []}
        self.labels = labels or {}
        self.guess = guess
        self.mbc = CART.get(rom[0x147], "cart type $%02X" % rom[0x147]) if self.size > 0x147 else "?"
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
        self.interrupt_returns = self._interrupt_returns()
        for f in self.interrupt_returns:
            del self.ind[f]
        self.targets = set(t for ts in self.ind.values() for t in ts)
        self.table_callees_trace = set()
        self.table_callees_static = set()
        self.far_callees = {}       # routine that takes an address and a bank from the 3 bytes after its call -> does it come back?
        self.noreturn = set()       # call instructions that do not come back (inline data follows)
        self.switchers_given = set(parse(s) for s in self.labels.get("_meta", {}).get("bank_switch", []))
        self.switchers_found = set()
        self._stops = set()         # jump and call targets of the previous pass: a jump table ends at one
        self.analyze()

    def _interrupt_returns(self):
        """Plain `ret`s that end an interrupt (`ei` ... `ret`). Older traces list them as jumps to wherever the interrupt broke in:
        many places, most of them reached anyway by the instruction before. Such a `ret` follows `pop af` or stands at the vector."""
        many = [f for f, ts in self.ind.items() if len(ts) >= 25 and self.rom[f] in (0xC9, 0xC0, 0xC8, 0xD0, 0xD8)]
        if not many:
            return []
        after = set()
        for a in self._ran:
            if self.rom[a] not in (0xC3, 0x18, 0xC9, 0xD9, 0xE9):
                after.add(a + sm83.decode(self.rom, a).size)
        return sorted(f for f in many if (self.rom[f - 1] == 0xF1 or f < 0x68 or len(self.ind[f]) >= 400) and
                      sum(t in after for t in self.ind[f]) >= 0.8 * len(self.ind[f]))

    # ---- addresses ---------------------------------------------------------
    def resolve(self, off, addr, known_bank=None):
        """ROM offset that bus address `addr` means for the instruction at `off`."""
        if addr < 0x4000:
            return addr
        if addr >= 0x8000:
            return None
        if self.size <= 0x8000:
            return addr if addr < self.size else None
        if off >= 0x4000:
            t = (off & ~0x3FFF) | (addr & 0x3FFF)
        elif known_bank:
            t = (known_bank << 14) | (addr & 0x3FFF)
        else:
            return None
        return t if t < self.size else None

    def _target_of(self, off, ins, bank):
        """Where the direct jump or call at `off` goes: one offset, from the trace or from the bank state."""
        if ins.target is None:
            return None
        seen = self.far.get(off)
        if seen and off < 0x4000 and ins.target >= 0x4000:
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
            aval = None             # value of A, when a `ld a, n` is still in force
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
                ins = sm83.decode(rom, a)
                if ins is None or a + ins.size > size:
                    ok = False
                    break
                if ins.flow == "bad":
                    ok = False
                    if strict:
                        break
                if any(self.owner[a + k] for k in range(1, ins.size)):
                    ok = False
                    break
                if a not in self._ran and any(self.isdata[a + k] for k in range(ins.size)):
                    ok = False
                    break
                if (strict == 2 or strict and not count) and (rom[a] in (0x00, 0xFF, 0x10, 0x76) or (ins.mnem == "ld" and len(ins.ops) == 2
                                                                      and ins.ops[0] == ins.ops[1])):
                    ok = False      # filler and no-op moves: almost always data
                    break
                if (a & 0x3FFF) + ins.size > 0x4000 and a + ins.size < size:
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
                # bank bookkeeping for code in bank 00
                if a < 0x4000:
                    if ins.mnem == "ld" and ins.ops == ("a", "@"):
                        aval = ins.arg
                    elif ins.mnem == "ld" and ins.ops == ("[@]", "a") and 0x2000 <= ins.arg < 0x4000:
                        if aval is not None and not (self.mbc == "MBC5" and ins.arg >= 0x3000):
                            bank = aval or (1 if self.mbc != "MBC5" else 0)
                    elif ins.flow in ("call", "rst") and self._target_of(a, ins, bank) in self.switchers:
                        if aval is not None:
                            bank = aval
                    elif ins.flow or not (ins.mnem in _KEEPS_A and "a" not in ins.ops[:1]) and \
                            not (ins.mnem == "ld" and ins.ops and ins.ops[0] != "a"):
                        aval = None
                    if bank is not None:
                        self.bank_after[a] = bank
                t = self._target_of(a, ins, bank)
                if ins.target is not None:
                    if t is None:
                        if ins.target < 0x8000:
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
                        work.append((t, bank if t < 0x4000 else None))
                for t2 in self.far.get(a, ()):
                    work.append((t2, None))
                if ins.flow in sm83.ENDS:
                    break
                nxt = a + ins.size
                if ins.flow in ("call", "rst") and t is not None:
                    if t in self.far_callees:
                        if self._inline(nxt, work, added) and self.far_callees[t]:
                            a = nxt + 3
                            continue
                        break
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
            if isinstance(a, tuple) and a[0] == "i":
                del self.inlines[a[1]]
                for k in range(3):
                    self.owner[a[1] + k] = 0
                continue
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

    def _far_target(self, a):
        """The place that an address and a bank number at `a` name, or None."""
        if a + 2 >= self.size:
            return None
        w = self.rom[a] | self.rom[a + 1] << 8
        if w < 0x4000:
            return w if w >= 0x40 else None
        t = self.rom[a + 2] * 0x4000 + (w & 0x3FFF)
        return t if w < 0x8000 and self.rom[a + 2] and t < self.size else None

    def _inline(self, start, work, added):
        """The address and bank after a call to a far-call routine."""
        t = self._far_target(start)
        if t is None or any(self.owner[start + k] for k in range(3)):
            return False
        self.inlines[start] = t
        for k in range(3):
            self.owner[start + k] = 2
        added.append(("i", start))
        self._jump_targets.add(t)
        if t in self._ran:
            work.append((t, None))
        else:
            self._deferred.append(t)
        return True

    def _table(self, start, site, tier, work):
        """The words after a call to a table-jump routine: entries until something else starts."""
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
            if w >= 0x8000 or w < 0x40:
                break
            t = self.resolve(site, w)
            if t is None:
                cands = [x for x in seen.get(w, ())]
                t = cands[0] if len(cands) == 1 else None
            entries.append(t)
            if t is not None and t > start and (first is None or t < first):
                first = t
            a += 2
        if not entries:
            return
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

    def _reset(self):
        self.ins = {}               # offset -> Ins
        self.tier = {}
        self.owner = bytearray(self.size)   # 1 instruction byte, 2 jump-table word
        self.tgt = {}               # instruction offset -> offset its jump/call goes to
        self.dref = {}              # instruction offset -> ROM offset of its memory operand / pointer
        self.unknown_bank = set()   # instructions whose operand in $4000-$7FFF has no known bank
        self.tables = {}            # offset of first word -> [target offset or None, ...]
        self.inlines = {}           # offset of the address and bank after a far call -> target offset
        self.bank_after = {}        # instruction offset -> ROM bank known to be mapped after it
        self.names = {}
        self.xrefs = {}             # key (offset int, or "ram:XXXX") -> [(from offset, kind)]
        self.entries = set()
        self.misaligned = 0
        self.table_callees = (self.table_callees_trace | self.table_callees_static) - set(self.far_callees)
        self.switchers = self.switchers_given | self.switchers_found
        self._jump_targets = set(self.targets) | self._stops
        self._deferred = []
        self._anchors = set()

    def analyze(self):
        """Passes until nothing new is learned: a pass can find a table-jump
        routine or a bank-switch routine, and code decoded before that was
        known has to be decoded again (the words after `rst TableJump` are not
        instructions; `ld a, 3 / call SwitchBank / call $4000` means bank 3)."""
        rom, size = self.rom, self.size
        self.ind_targets_by_bus = {}
        for t in self.targets:
            self.ind_targets_by_bus.setdefault(bus(t), set()).add(t)
        self._reset()
        self._find_special_callees()
        forced = [parse(k) for k, v in self.labels.get("rom", {}).items() if v.get("code")]
        for _ in range(6):
            self._reset()
            self._descend(sorted(self._ran), RAN)
            self._descend(forced, RAN)
            for v in [0x100] + sorted(VECTORS):
                if v < size and rom[v] not in (0xFF, 0x00) or v == 0x100:
                    self._descend([v], FLOW)
            k = 0
            while k < len(self._deferred):
                if self._deferred[k] not in self.ins:
                    self._descend([self._deferred[k]], FLOW, strict=1, min_count=1)
                k += 1
            tj = self._static_table_callees() - self.table_callees - set(self.far_callees)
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
        votes, far = {}, {}
        for a in self._ran:
            op = rom[a]
            if op == 0xCD or (op & 0xE7) == 0xC4:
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
            if r not in self._ran and self.isdata[r]:
                n = far.setdefault(t, [0, 0, 0, 0])
                x = self._far_target(r)
                n[0] += 1
                n[1] += x in self._ran and self.isdata[r + 2]
                n[2] += r + 3 in self._ran
                # a table instead: a fixed-bank first word, or a second word that was jumped to as well
                w2 = rom[r + 2] | rom[r + 3] << 8 if r + 3 < self.size else 0
                n[3] += rom[r + 1] < 0x40 or any(y in self.targets for y in self.ind_targets_by_bus.get(w2, ()))
            if r in self._ran:
                v[0] += 1
            elif self.isdata[r]:
                v[1] += 1
                self.noreturn.add(a)
                w = rom[r] | rom[r + 1] << 8
                if any(x in self.targets for x in self.ind_targets_by_bus.get(w, ())):
                    v[2] += 1
        for t, (ret, data, jump) in votes.items():
            n, hits, back, table = far.get(t, (0, 0, 0, 0))
            # Address and bank: they name a place that ran, at every call seen. Code behind the 3 bytes settles it (a table
            # has an even size); without that, several calls that cannot be tables.
            if data and not ret and hits == n and n and (back or n > 1 and not table and self.size > 0x8000):
                self.far_callees[t] = back > 0
            elif data and not ret and jump:
                self.table_callees_trace.add(t)

    def _static_switchers(self):
        """Routines in bank 00 that only map the ROM bank in A and return."""
        found = set()
        for a in self.entries_static():
            if a >= 0x4000:
                continue
            x, n, hit = a, 0, False
            while x in self.ins and n < 8:
                ins = self.ins[x]
                if ins.mnem == "ld" and ins.ops == ("[@]", "a") and 0x2000 <= ins.arg < 0x3000:
                    hit = True
                elif ins.flow == "ret":
                    if hit:
                        found.add(a)
                    break
                elif ins.flow or not (ins.mnem in ("ldh", "push", "pop", "nop", "di", "ei") or
                                      (ins.mnem == "ld" and ins.ops[0] == "[@]")):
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
        ends = sorted(a + i.size for a, i in self.ins.items() if i.flow in sm83.ENDS)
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
                if ins.mem >= 0x8000:
                    x.setdefault("ram:%04X" % ins.mem, []).append((a, ins.rw))
                elif ins.rw == "r":
                    t = self.resolve(a, ins.mem, self.bank_after.get(a))
                    if t is not None and not (self.owner[t] == 1):
                        self.dref[a] = t
                        x.setdefault(t, []).append((a, "r"))
            if ins.imm16 is not None and 0x150 <= ins.imm16 < 0x8000:
                t = self.resolve(a, ins.imm16, self.bank_after.get(a))
                if t is not None and not self.owner[t] and (self.isdata[t] or ins.imm16 >= 0x4000):
                    self.dref[a] = t
                    x.setdefault(t, []).append((a, "i"))
        for f, ts in self.ind.items():
            for t in ts:
                x.setdefault(t, []).append((f, "d"))
        for start, t in self.inlines.items():
            x.setdefault(t, []).append((start, "c"))
            self.entries.add(t)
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
        if 0x100 in self.ins:
            names[0x100] = "Entry"
        if self.size >= 0x150:
            for a, _, n, _ in HEADER:
                names[a] = n
        for key, refs in self.xrefs.items():
            if not isinstance(key, int) or key in names:
                continue
            tag = "%02X_%04X" % (key >> 14 if key >= 0x4000 else 0, bus(key))
            if key in self.ins:
                names[key] = ("sub_" if key in self.entries else "loc_") + tag
            elif self.owner[key] != 1:
                names[key] = "dat_" + tag
        for t in self.tables:
            names.setdefault(t, "jtbl_%02X_%04X" % (t >> 14 if t >= 0x4000 else 0, bus(t)))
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
                names[a] = "%s_%02X_%04X" % (n, a >> 14 if a >= 0x4000 else 0, bus(a))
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

        def sym(addr, kind):
            if kind in "tv":
                t = self.tgt.get(off)
                return self.names.get(t) if t is not None else None
            if kind == "h":
                return self.ram_sym(addr)
            if kind == "m":
                if addr >= 0x8000:
                    return self.ram_sym(addr)
                if ins.rw == "w":
                    return self.mapper_reg(addr)
                t = self.dref.get(off)
                return self.names.get(t) if t is not None else None
            if kind == "w":
                t = self.dref.get(off)
                return self.names.get(t) if t is not None else None
            return None
        return sym

    def mapper_reg(self, addr):
        if self.mbc == "ROM only":
            return None
        if addr < 0x2000:
            return "MBC_RamEnable" if addr == 0 else None
        if addr < 0x4000:
            if self.mbc == "MBC5":
                return {0x2000: "MBC5_RomBankLo", 0x2100: "MBC5_RomBankLo_2100", 0x3000: "MBC5_RomBankHi"}.get(addr)
            return {0x2000: "MBC_RomBank", 0x2100: "MBC_RomBank_2100"}.get(addr)
        if addr < 0x6000:
            return "MBC_RamBank" if addr == 0x4000 else None
        return "MBC_Mode" if addr == 0x6000 else None

    # ---- output ------------------------------------------------------------
    def items(self):
        """[offset, size, kind, text, comment] for the whole ROM, in order.
        kind: c + tier for code, d data, t jump-table word."""
        out = []
        rom_lab = {parse(k): v for k, v in self.labels.get("rom", {}).items()}
        marks = sorted(set(a for a in self.names if isinstance(a, int)) | set(self.reader) | set(rom_lab) |
                       set(range(0x4000, self.size, 0x4000)))
        starts = sorted(set(self.ins) | set(self.tables) | set(self.inlines))
        hdr = {a: (n, c) for a, n, _, c in HEADER}
        a = 0
        while a < self.size:
            if a in self.ins:
                ins = self.ins[a]
                c = ""
                if a in self.unknown_bank:
                    seen = self.far.get(a)
                    c = "bank varies: " + ", ".join(fmt(t) for t in sorted(seen)) if seen else "bank not known"
                elif a in self.tgt and a < 0x4000 and self.tgt[a] >= 0x4000 and self.tgt[a] not in self.names:
                    c = "-> " + fmt(self.tgt[a])
                out.append([a, ins.size, "c" + TIER[self.tier[a]], ins.text(self.sym_at(a)), c])
                a += ins.size
                continue
            if a in self.inlines:
                t = self.inlines[a]
                out.append([a, 2, "t", "dw   %s" % (self.names.get(t) or "$%04X" % (self.rom[a] | self.rom[a + 1] << 8)), "-> " + fmt(t)])
                out.append([a + 2, 1, "t", "db   $%02X" % self.rom[a + 2], "its bank"])
                a += 3
                continue
            if a in self.tables:
                for i, t in enumerate(self.tables[a]):
                    w = self.rom[a + i * 2] | self.rom[a + i * 2 + 1] << 8
                    n = self.names.get(t) if t is not None else None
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
        note = "" if rd == "none" else ("read by %s" % fmt(rd) if rd is not None else "read by code in RAM")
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
        lab = self.labels.get("rom", {}).get(fmt(addr), {})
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
                    lines.append("; %s %s%s" % (word[k], ", ".join(fmt(f) for f in fs[:12]),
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
        title = self.rom[0x134:0x143].split(b"\0")[0].decode("ascii", "replace").strip()
        labelled = set(a for a in self.names if isinstance(a, int)) | set(rom_lab)
        return {
            "_meta": dict(self.labels.get("_meta", {}), size=self.size, banks=self.size >> 14, mapper=self.mbc,
                          header_title=title, cgb=bool(self.rom[0x143] & 0x80),
                          code_bytes={"ran": counts[RAN], "flow": counts[FLOW], "guess": counts[GUESS]},
                          traced_instructions=len(self._ran), jump_tables=len(self.tables),
                          unknown_bank_transfers=len(self.unknown_bank), misaligned=self.misaligned,
                          bank_switch_routines=sorted(fmt(s) for s in self.switchers),
                          table_jump_routines=sorted(fmt(s) for s in self.table_callees),
                          far_call_routines=sorted(fmt(s) for s in self.far_callees),
                          interrupt_returns=[fmt(s) for s in self.interrupt_returns]),
            "names": {fmt(a): n for a, n in sorted(self.names.items())},
            "pre": {fmt(a): self.comment_block(a) for a in sorted(labelled) if self.comment_block(a)},
            "xrefs": {(fmt(a) if isinstance(a, int) else a[4:]): [[fmt(f), k] for f, k in sorted(set(v))]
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
            (not comment or comment.startswith("read by ")) and fmt(a) not in names and fmt(a) not in pre
    while i < len(items) and (hi is None or items[i][0] < hi):
        a, size, kind, text, comment = items[i]
        key = fmt(a)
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
    lst = Listing(rom, {"code": [], "data": [], "edges": []}, {})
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
    if a.score:
        return score(rom, load_trace(a.trace))
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    lst = Listing(rom, load_trace(a.trace), labels, guess=not a.no_guess)
    j = lst.to_json()
    m = j["_meta"]
    print("code bytes: ran %d, flow %d, guess %d of %d; %d names, %d jump tables, %d transfers with unknown bank" % (
        m["code_bytes"]["ran"], m["code_bytes"]["flow"], m["code_bytes"]["guess"], len(rom), len(j["names"]),
        m["jump_tables"], m["unknown_bank_transfers"]))
    lost = sorted(x for x in lst._ran if x not in lst.ins)
    if lost:
        print("warning: %d traced addresses overlap other traced code or do not decode (first: %s). One bad address, from a "
              "run that crashed after a poke, can cost all jump tables: check these and the code just before them." % (
                  len(lost), ", ".join(fmt(x) for x in lost[:6])))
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
        if ":" not in key and int(key, 16) < 0x4000:
            key = fmt(int(key, 16))
        word = {"c": "call", "j": "jump", "d": "dispatch", "t": "table", "r": "read", "w": "write", "i": "immediate"}
        by = {it[0]: it for it in j["items"]}
        for f, k in j["xrefs"].get(key, []):
            it = by.get(parse(f))
            print("%s  %-9s %s" % (f, word.get(k, k), it[3] if it else ""))
    elif cmd[0] == "find":
        for it in j["items"]:
            if cmd[1] in it[3]:
                print("%s  %s" % (fmt(it[0]), it[3]))
    else:
        sys.exit("unknown command " + cmd[0])


if __name__ == "__main__":
    sys.exit(main())
