#!/usr/bin/env python3
"""A listing of a SNES game made by running it: the annotation disasm.py renders, built from a trace.

    listing.py game.sfc --trace game.trace.json [--labels game.labels.json] --json game.json.gz [--text game.txt] [--html DIR]
    listing.py game.sfc --trace game.trace.json --score known.json.gz   # grade it against an annotation known to be right
    listing.py --listing game.json.gz show 80A07B [-n 60]               # part of a listing (address or name)
    listing.py --listing game.json.gz refs 7E09C2                       # who names this address
    listing.py --listing game.json.gz find "JSL.L sub_80"               # search the text
    listing.py --test                                                   # a made-up cartridge through all of it

The 65816 cannot be decoded without the width of the accumulator and the index registers, and a trace has
them for every instruction that ran. Code comes in three tiers, strongest first:

  ran    what the tracer executed, with the M, X and E flags, data bank and direct page it ran with; also
         code it ran in work RAM and that was found again in the ROM by its bytes
  flow   reached by following code that ran: the side of a branch never taken, a call's target, what follows
         a call. The flags are those of the instruction it was reached from, carried through REP / SEP, PHP / PLP
         and the flags each routine was seen to return with. `.` in the tier column
  guess  entries of a jump table that were never taken, and what is reached from them: the table is a fact,
         its end is an estimate. `?` in the tier column

Bytes the trace saw read as data are never decoded as code by the two weaker tiers, and a weaker path that
runs into data, into the middle of an instruction or onto BRK / COP / STP / WDM is taken back to the last call.

Data: bytes read by the CPU are rows of `db` / `dw` (a 16-bit read makes a word) with the instruction that
read them; words that point at code reached by a computed jump are `dw name`, and so are four or more words
in a row that rise and each point, in their own bank, at data the game read (a table of pointers to data). Sources of DMA (graphics,
palettes), blocks sent to the sound CPU (the SPC700 program and its music), long streams read by one piece of
code and long stretches nothing touched are one row each, with a size and what the trace knows.

Names: `sub_` entered by a call or an interrupt, `loc_` by a jump or through a table, `.loc_` a branch
target inside a routine, `tbl_` a table of code pointers, `data_` what an operand names, `gfx_` `pal_` `oam_`
`dma_` DMA sources by where they go, `spc_` sound uploads, `hdma_` HDMA tables.

Labels file (hand edited; names and comments override the generated ones):

    {"_meta": {"title": "...", "notes": ["..."]},
     "rom": {"80A07B": {"name": "Player_Update", "comment": "...", "pre": ["lines above"]}},
     "ram": {"7E09C2": {"name": "player_x", "size": 2, "comment": "..."}}}

A "rom" entry may carry "code": "8,16" (accumulator and index width) to force a decode from there, or
"data": "w" / "b" / "l" with "count": N to print that many words, bytes or 24-bit pointers.
"""
import argparse
import bisect
import gzip
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cpu  # noqa: E402
import hw  # noqa: E402
import rom as rommod  # noqa: E402
import trace as tracefile  # noqa: E402
from trace import (M8, X8, EMU, SUB, TARGET, MXVAR, DBVAR, DVAR, DMA, HDMA, SPC, PTR, WORD, READ,  # noqa: E402
                   K_CALL, K_RTS, K_RTL, K_INT, NONE, R_INT, R_HDMA, RAMOP, RAMM8, RAMX8, RAMVAR)

_RUN = [re.compile(bytes([c]) + b"+") for c in range(4)]
RAN, FLOW, GUESS = 0, 1, 2
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
TIER_NAME = {RAN: "ran", FLOW: "flow", GUESS: "guess"}
SUSPECT = {"BRK", "COP", "STP", "WDM"}
VECTOR_LABELS = {
    "RESET": "Reset", "NMI": "NMI", "IRQ": "IRQ", "COP": "COP_Handler", "BRK": "BRK_Handler",
    "ABORT": "Abort_Handler", "NMI (emulation)": "NMI_Emu", "IRQ/BRK (emulation)": "IRQ_Emu",
    "COP (emulation)": "COP_Emu", "ABORT (emulation)": "Abort_Emu",
}
DMA_TO = {0x18: ("gfx", "video RAM"), 0x19: ("gfx", "video RAM"), 0x22: ("pal", "the palette"), 0x04: ("oam", "the sprite table"),
          0x80: ("dma", "work RAM")}
BLOCK = 64            # a DMA source, sound upload or untouched stretch this long is one row
STREAM = 1024         # so is data read by the CPU with no name inside it, from this length
DATA_MODES = {"abs", "abx", "aby"}
DP_MODES = {"dp", "dpx", "dpy", "idp", "idx", "idy", "idl", "idly"}


class Ins:
    __slots__ = ("n", "m", "x", "tier", "db", "dp", "f", "mne", "mode", "v")

    def __init__(self, n, m, x, tier, db, dp, f, mne, mode, v):
        self.n, self.m, self.x, self.tier, self.db, self.dp, self.f, self.mne, self.mode, self.v = n, m, x, tier, db, dp, f, mne, mode, v


def fmt(a):
    return "%02X:%04X" % (a >> 16, a & 0xFFFF)


class Builder:
    def __init__(self, rom, trace=None, labels=None, guess=True):
        self.rom = rom
        self.data = rom.data
        self.size = rom.size
        self.trace = trace or tracefile.Trace(rom.size)
        if self.trace.size != rom.size:
            raise ValueError("the trace is of a ROM image of %d bytes, this one has %d" % (self.trace.size, rom.size))
        if not rom.hirom:
            rom.low = self.trace.low()
        self.labels = labels or {}
        self.guess = guess
        self.ins = {}
        self.owner = bytearray(self.size)      # 1 an instruction starts here, 2 inside one
        self.dfl = self.trace.dfl
        self.exits = {}                        # callee offset -> {(m, x) at the call: (m, x) after it}
        self.inline = {}                       # callee offset -> bytes of arguments seen after calls to it (-1: unknown)
        self.kind = {}                         # offset -> 'sub' | 'loc' | 'branch' (strongest wins)
        self.tables = {}                       # table offset -> {'entries': [(entry offset, target offset)], 'adj', 'by'}
        self.ptr = {}                          # offset of a word in a table -> (target offset, adjust)
        self.ramcode = {}                      # ROM offset -> work RAM address it runs at
        self.ram_notes = []
        self.ram_listing = []                  # [address, bytes as hex, instruction] for code in RAM that is not in the ROM
        self.stats = {"overlap": 0, "ambiguous": 0, "conflicts": 0, "taken_back": 0}
        self.traced_mnemonics = set()
        self.build()

    # ---- code ------------------------------------------------------------
    def put(self, off, m, x, tier, db, dp, f=0):
        """Decode one instruction at `off` into the table; None when it does not fit."""
        d = cpu.decode(self.data, off, m, x)
        if d is None:
            return None
        mne, mode, n, v = d
        if (off ^ (off + n - 1)) & ~(self.rom.bank_size() - 1):
            return None                        # runs over the end of its bank
        if any(self.owner[off:off + n]):
            return None
        i = Ins(n, m, x, tier, db, dp, f, mne, mode, v)
        self.ins[off] = i
        self.owner[off] = 1
        for k in range(off + 1, off + n):
            self.owner[k] = 2
        return i

    def drop(self, off):
        i = self.ins.pop(off)
        for k in range(off, off + i.n):
            self.owner[k] = 0

    def mark(self, off, kind):
        order = ("branch", "loc", "sub")
        old = self.kind.get(off)
        if old is None or order.index(kind) > order.index(old):
            self.kind[off] = kind

    def traced(self):
        t = self.trace
        for off in sorted(t.ins):
            f, db, dp = t.ins[off]
            if self.owner[off]:
                self.stats["overlap"] += 1     # ran, but inside an instruction that also ran: the first is listed
                continue
            i = self.put(off, bool(f & M8), bool(f & X8), RAN, None if f & DBVAR else db, None if f & DVAR else dp, f)
            if i is None:
                self.stats["overlap"] += 1
                continue
            self.traced_mnemonics.add(i.mne)
            if f & MXVAR and i.mode in ("immm", "immx"):
                self.stats["ambiguous"] += 1
            if f & SUB:
                self.mark(off, "sub")
            elif f & TARGET:
                self.mark(off, "loc")
        for (frm, to), k in t.edges.items():
            o = self.rom.offset(to)
            if o is not None and o in self.ins:
                self.mark(o, "sub" if k in (K_CALL, K_INT) else "loc")

    def ram_code(self):
        """Code that ran in work RAM: find each run of it in the ROM and list it there."""
        ram = self.trace.ram
        addrs = sorted(ram)
        i = 0
        while i < len(addrs):
            j = i
            while j + 1 < len(addrs) and addrs[j + 1] == addrs[j] + 1:
                j += 1
            run = addrs[i:j + 1]
            i = j + 1
            raw = bytes(ram[a][0] for a in run)
            changed = any(ram[a][1] & RAMVAR for a in run)
            p = self.data.find(raw) if len(raw) >= 6 and not changed else -1
            if p >= 0 and self.data.find(raw, p + 1) < 0 and not any(self.owner[p:p + len(raw)]):
                for k, a in enumerate(run):
                    fl = ram[a][1]
                    if fl & RAMOP and not self.owner[p + k]:
                        if self.put(p + k, bool(fl & RAMM8), bool(fl & RAMX8), RAN, None, None, 0):
                            self.ramcode[p + k] = a
                self.mark(p, "loc")
                continue
            text, k = [], 0
            while k < len(run):
                fl = ram[run[k]][1]
                if not fl & RAMOP:
                    k += 1
                    continue
                d = cpu.decode(raw, k, bool(fl & RAMM8), bool(fl & RAMX8))
                if d is None:
                    break
                mne, mode, n, v = d
                sym = "$%04X" % (cpu.target(run[k], mode, n, v) & 0xFFFF) if mode in ("rel", "rell") else None
                opnd = cpu.fmt_operand(mode, n, v, sym)
                line = mne + cpu.suffix(mode, n) + (" " + opnd if opnd else "")
                text.append(line)
                self.ram_listing.append([run[k], raw[k:k + n].hex(), line])
                k += n
            self.ram_notes.append("$%s, %d bytes%s: %s%s" % (fmt(run[0]), len(run), ", rewritten while it ran" if changed else "",
                                                             "; ".join(text[:8]), " ..." if len(text) > 8 else ""))

    def learn_exits(self):
        """What M and X are after each call, from the calls that ran and returned."""
        for off, i in list(self.ins.items()):
            if i.tier != RAN or i.mne not in cpu.CALLS or i.mode not in ("abs", "abl"):
                continue
            nxt = self.ins.get(off + i.n)
            dest = self.rom.offset(i.v if i.mode == "abl" else self.rom.addr(off) & 0xFF0000 | i.v)
            if dest is None:
                continue
            if nxt is None or nxt.tier != RAN:
                # nothing ran after this call. Did the routine read the bytes there? Then they are its arguments,
                # and it returns behind them.
                p = off + i.n
                k = 0
                while k < 16 and p + k < self.size and self.dfl[p + k] & READ and not self.owner[p + k]:
                    k += 1
                if k:
                    after = self.ins.get(p + k)
                    self.inline.setdefault(dest, set()).add(k if after is not None and after.tier == RAN else -1)
                continue
            self.inline.setdefault(dest, set()).add(0)
            self.exits.setdefault(dest, {}).setdefault((i.m, i.x), (nxt.m, nxt.x))

    def after_call(self, dest, m, x):
        seen = self.exits.get(dest)
        if seen:
            if (m, x) in seen:
                return seen[(m, x)]
            outs = set(seen.values())
            if len(outs) == 1:
                return next(iter(outs))
        return m, x

    def bad(self, off, n=1):
        """May a weaker tier not decode here?"""
        if off is None or off + n > self.size:
            return True
        if any(self.owner[off:off + n]):
            return True
        if any(b & READ for b in self.dfl[off:off + n]):
            return True
        four = self.data[off:off + 4]
        return four in (b"\xff\xff\xff\xff", b"\0\0\0\0")

    def walk(self, seeds, tier):
        """Follow code from (offset, m, x, db, dp) seeds; what is found gets `tier`."""
        rom, data = self.rom, self.data
        work = list(seeds)
        while work:
            off, m, x, db, dp = work.pop()
            run, pend, stack, keep, keep_pend = [], [], [], 0, 0
            ok = True
            while True:
                if off is None or off >= self.size:
                    ok = False
                    break
                if off in self.ins:
                    have = self.ins[off]
                    if (have.m, have.x) != (m, x) and have.tier != RAN:
                        self.stats["conflicts"] += 1
                    break
                op = data[off]
                n = cpu.length(op, m, x)
                if self.bad(off, n):
                    ok = False
                    break
                i = self.put(off, m, x, tier, db, dp)
                if i is None:
                    ok = False
                    break
                run.append(off)
                mne, mode, v = i.mne, i.mode, i.v
                pc = rom.addr(off)
                if mne in SUSPECT and mne not in self.traced_mnemonics:
                    ok = False
                    break
                if mne == "REP":
                    m, x = m and not v & 0x20, x and not v & 0x10
                elif mne == "SEP":
                    m, x = m or bool(v & 0x20), x or bool(v & 0x10)
                elif mne == "PHP":
                    stack = (stack + [(m, x)])[-8:]
                elif mne == "PLP":
                    if stack:
                        m, x = stack.pop()
                elif mne in ("PLB", "MVN", "MVP"):
                    db = None
                elif mne in ("PLD", "TCD"):
                    dp = None
                elif mne == "XCE":
                    pass                       # into or out of emulation mode: the widths are kept, which is right for CLC XCE
                if mne in cpu.RETURNS:
                    break
                dest = None
                if mode in ("rel", "rell") and mne != "PER":
                    dest = rom.offset(cpu.target(pc, mode, n, v))
                elif mne in ("JMP", "JSR") and mode == "abs":
                    dest = rom.offset(pc & 0xFF0000 | v)
                elif mne in ("JML", "JSL") and mode == "abl":
                    dest = rom.offset(v)
                if mne in cpu.CALLS:
                    skip = 0
                    if dest is not None:
                        pend.append((dest, m, x, db, dp, "sub"))
                        m, x = self.after_call(dest, m, x)
                        args = self.inline.get(dest, {0}) - {0}
                        if args:
                            # the routine takes arguments from behind the call: step over them when every call
                            # seen had as many, stop when not
                            if len(args) > 1 or -1 in args:
                                break
                            skip = next(iter(args))
                    keep = len(run)            # a path that goes wrong later is taken back to here
                    keep_pend = len(pend)
                    off += skip
                elif dest is not None:
                    if mne in cpu.CONDITIONAL:
                        pend.append((dest, m, x, db, dp, "branch"))
                    else:
                        pend.append((dest, m, x, db, dp, "branch" if mode in ("rel", "rell") else "loc"))
                        break
                elif mne in ("JMP", "JML", "BRA", "BRL"):
                    if mode in ("rel", "rell", "abs", "abl"):
                        ok = False             # jumps out of the ROM
                    break
                if mne in cpu.STOPS:
                    break
                off += n
            if not ok:
                self.stats["taken_back"] += len(run) - keep
                for o in run[keep:]:
                    self.drop(o)
                pend = pend[:keep_pend] if keep else []
            for dest, dm, dx, ddb, ddp, kind in pend:
                if self.owner[dest] == 2 or (dest not in self.ins and self.bad(dest)):
                    continue
                self.mark(dest, kind)
                if dest not in self.ins:
                    work.append((dest, dm, dx, ddb, ddp))

    def frontier(self):
        """Where code that ran leads to code that did not."""
        rom = self.rom
        seeds = []
        for off, i in self.ins.items():
            m, x = i.m, i.x
            if i.mne == "REP":
                m, x = m and not i.v & 0x20, x and not i.v & 0x10
            elif i.mne == "SEP":
                m, x = m or bool(i.v & 0x20), x or bool(i.v & 0x10)
            pc = rom.addr(off)
            dest = None
            if i.mode in ("rel", "rell") and i.mne != "PER":
                dest = rom.offset(cpu.target(pc, i.mode, i.n, i.v))
                if dest is not None and not self.owner[dest] == 2:
                    self.mark(dest, "branch")
            elif i.mne in ("JMP", "JSR") and i.mode == "abs":
                dest = rom.offset(pc & 0xFF0000 | i.v)
            elif i.mne in ("JML", "JSL") and i.mode == "abl":
                dest = rom.offset(i.v)
            if dest is not None and i.mne in cpu.CALLS:
                self.mark(dest, "sub")
            elif dest is not None and i.mne in ("JMP", "JML"):
                self.mark(dest, "loc")
            if dest is not None and dest not in self.ins and not self.owner[dest]:
                seeds.append((dest, m, x, i.db, i.dp))
            if i.mne not in cpu.STOPS and i.mne not in cpu.RETURNS and i.mne not in SUSPECT:
                nxt = off + i.n
                if nxt < self.size and nxt not in self.ins and not self.owner[nxt]:
                    if i.mne in cpu.CALLS and dest is not None:
                        m, x = self.after_call(dest, m, x)
                    seeds.append((nxt, m, x, i.db, i.dp))
        return seeds

    # ---- tables of code pointers -------------------------------------------
    def plausible(self, off, m, x):
        """Does what starts here decode like code for a while?"""
        data = self.data
        for _ in range(12):
            if off in self.ins:
                return True
            if off >= self.size or self.owner[off]:
                return False
            n = cpu.length(data[off], m, x)
            if self.bad(off, n):
                return False
            mne, mode = cpu.OPCODES[data[off]]
            if mne in SUSPECT and mne not in self.traced_mnemonics:
                return False
            if mne in ("REP", "SEP"):
                v = data[off + 1]
                if mne == "REP":
                    m, x = m and not v & 0x20, x and not v & 0x10
                else:
                    m, x = m or bool(v & 0x20), x or bool(v & 0x10)
            if mne in cpu.RETURNS or mne in ("JMP", "JML", "BRA", "BRL"):
                return True
            off += n
        return True

    def table(self, base, bank, adj, by, taken):
        """Read a table of 16-bit code pointers at `base`: the entries the trace saw used (`taken`, offsets),
        the ones between them, and what follows while it still looks like the table. Returns new seeds."""
        rom, data = self.rom, self.data
        t = self.tables.setdefault(base, {"entries": [], "adj": adj, "by": by, "taken": 0})
        if t["entries"]:
            return []
        last_taken = max(taken) if taken else base - 2
        state = None
        for o in sorted(taken):
            tgt = rom.offset(bank << 16 | ((data[o] | data[o + 1] << 8) + adj) & 0xFFFF)
            if tgt in self.ins:
                i = self.ins[tgt]
                state = (i.m, i.x, i.db, i.dp)
                break
        if state is None:
            i = self.ins.get(by)
            state = (i.m, i.x, i.db, i.dp) if i else (True, True, None, None)
        seeds, entries = [], []
        limit = self.size
        o = base
        while o + 1 < limit and len(entries) < 512:
            if self.owner[o] or self.owner[o + 1]:
                break
            if o != base and (o in self.tables or o in self.forced):
                break
            w = (data[o] | data[o + 1] << 8) + adj & 0xFFFF
            tgt = rom.offset(bank << 16 | w)
            known = o in taken
            if not known:
                if o > last_taken + 128 or not self.guess:
                    break
                if tgt is None or self.owner[tgt] == 2 or (not rom.hirom and w < 0x8000):
                    if o > last_taken:
                        break
                    o += 2
                    continue                   # a hole between entries that were used
                if self.dfl[o] & READ and not self.dfl[o] & (PTR | WORD) and o > last_taken:
                    break
                if tgt not in self.ins and not self.plausible(tgt, state[0], state[1]):
                    if o > last_taken:
                        break
                    o += 2
                    continue
            if tgt is not None and self.owner[tgt] != 2:
                entries.append((o, tgt))
                self.ptr[o] = (tgt, adj)
                if tgt > base:
                    limit = min(limit, tgt)    # a table cannot run into what it points at
                self.mark(tgt, "sub" if self.ins.get(by) and self.ins[by].mne == "JSR" else "loc")
                if tgt not in self.ins:
                    seeds.append((tgt,) + state)
            o += 2
        t["entries"] = entries
        t["taken"] = sum(1 for o, _ in entries if o in taken)
        if not entries:
            del self.tables[base]
        return seeds

    def find_tables(self):
        rom, data, dfl = self.rom, self.data, self.dfl
        seeds = []
        # JMP (a,X) and JSR (a,X): the operand is the table
        for off, i in list(self.ins.items()):
            if i.mode != "iax":
                continue
            bank = rom.addr(off) >> 16
            base = rom.offset(bank << 16 | i.v)
            if base is None or base in self.tables:
                continue
            taken, o = set(), base
            for o in range(base, min(self.size - 1, base + 1024), 2):
                if dfl[o] & PTR and dfl[o + 1] & PTR:
                    taken.add(o)
            # only the entries that lead to the first gap of more than 64 unused ones belong to this table
            near = set()
            prev = base - 2
            for o in sorted(taken):
                if o - prev > 130:
                    break
                near.add(o)
                prev = o
            seeds += self.table(base, bank, 0, off, near)
        # words read as data that hold the address of something a computed jump or a return reached
        want = {}
        for (frm, to), k in self.trace.edges.items():
            if k == K_INT or frm >= 0xFFFFFFFD:
                continue
            tgt = rom.offset(to)
            if tgt is None or tgt not in self.ins:
                continue
            adj = 1 if k in (K_RTS, K_RTL) else 0
            want.setdefault(((to & 0xFFFF) - adj & 0xFFFF, to >> 16), (tgt, adj, rom.offset(frm)))
        if want:
            values = {}
            for (w, bank), v in want.items():
                values.setdefault(w, []).append((bank, v))
            hits = {}
            for m in re.finditer(rb"[\x80-\xff]+", dfl):
                for o in range(m.start(), m.end()):
                    if not dfl[o] & WORD or o + 1 >= self.size or self.owner[o] or self.owner[o + 1] or dfl[o] & (DMA | SPC):
                        continue
                    for bank, (tgt, adj, by) in values.get(data[o] | data[o + 1] << 8, ()):
                        rd = self.trace.reader[o]
                        # the pointer has no bank: the reader, the table or the jump must be in the bank of the target
                        if bank in (rom.addr(o) >> 16, rd >> 16, (rom.addr(by) >> 16) if by is not None else -1) or \
                                (bank ^ rd >> 16) & 0x7F == 0:
                            hits[o] = (tgt, adj, by, bank)
            # group hits into tables: neighbours two bytes apart
            for o in sorted(hits):
                if o in self.ptr:
                    continue
                tgt, adj, by, bank = hits[o]
                run = [o]
                while run[-1] + 2 in hits and hits[run[-1] + 2][1] == adj:
                    run.append(run[-1] + 2)
                if len(run) == 1 and not (o - 2 in self.ptr or dfl[o + 2:o + 3] and dfl[o + 2] & WORD):
                    self.ptr[o] = (tgt, adj)   # a single pointer, not a table
                    continue
                seeds += self.table(o, bank, adj, by if by is not None else -1, set(run))
        return seeds

    def data_pointers(self):
        """Tables of pointers to data: four or more words read in a row whose values rise and, taken in the
        table's own bank, each land on data the game read, outside the table."""
        rom, data, dfl = self.rom, self.data, self.dfl
        self.dptr = {}
        for m in re.finditer(rb"[\x80-\xff]+", dfl):
            o, end = m.start(), m.end()
            while o + 1 < end:
                if not dfl[o] & WORD or self.owner[o] or o in self.ptr:
                    o += 1
                    continue
                run = [o]
                while run[-1] + 3 < end and dfl[run[-1] + 2] & WORD and not self.owner[run[-1] + 2] and run[-1] + 2 not in self.ptr:
                    run.append(run[-1] + 2)
                bank = rom.addr(o) >> 16
                vals = [data[p] | data[p + 1] << 8 for p in run]
                # the longest stretch from the start that keeps rising and keeps landing on read data
                good = []
                for p, v in zip(run, vals):
                    t = rom.offset(bank << 16 | v)
                    if t is None or v < 0x100 or self.owner[t] or not dfl[t] & READ or dfl[t] & (DMA | SPC) or \
                            (good and t <= good[-1][1]) or run[0] <= t < run[-1] + 2:
                        break
                    good.append((p, t))
                if len(good) >= 4 and good[-1][1] - good[0][1] >= 8:
                    for p, t in good:
                        self.dptr[p] = t
                    o = good[-1][0] + 2
                else:
                    o = run[0] + 2 if len(run) > 1 else o + 1

    # ---- putting it together -------------------------------------------------
    def forced_code(self):
        """Decodes the labels file asks for."""
        seeds = []
        for k, v in self.labels.get("rom", {}).items():
            if "code" in v:
                o = self.rom.offset(int(k, 16))
                a, _, x = str(v["code"]).partition(",")
                if o is not None:
                    seeds.append((o, a.strip() == "8", (x or a).strip() == "8", None, None))
                    self.mark(o, "sub")
        return seeds

    def build(self):
        rom = self.rom
        self.forced = {}
        for k, v in self.labels.get("rom", {}).items():
            o = rom.offset(int(k, 16))
            if o is not None and "data" in v:
                self.forced[o] = v
        self.traced()
        self.ram_code()
        self.learn_exits()
        if not self.ins:
            # no trace: all there is to start from are the vectors
            seeds = [(rom.offset(a), True, True, 0, 0) for a in rom.vectors().values()]
            self.walk([s for s in seeds if s[0] is not None], FLOW)
        self.walk(self.forced_code(), FLOW)
        self.walk(self.frontier(), FLOW)
        for _ in range(4):
            seeds = self.find_tables()
            if not seeds:
                break
            self.walk(seeds, GUESS)
        for name, addr in rom.vectors().items():
            o = rom.offset(addr)
            if o in self.ins:
                self.mark(o, "sub")
        self.data_pointers()
        self.name_all()
        self.cls = bytes(self.dfl).translate(bytes(3 if b & SPC else 2 if b & DMA else 1 if b & READ else 0 for b in range(256)))
        self.cut_list = sorted(set(self.shown) | set(self.forced) | set(self.ptr))
        self.items = self.make_items()

    # ---- names ---------------------------------------------------------------
    def user(self, off):
        return self.user_rom.get(off, {})

    def name_all(self):
        rom = self.rom
        self.user_rom = {}
        for k, v in self.labels.get("rom", {}).items():
            o = rom.offset(int(k, 16))
            if o is not None:
                self.user_rom[o] = v
        self.user_ram = {}
        self.memory = []
        for k, v in sorted(self.labels.get("ram", {}).items()):
            a = rom.canon(int(k, 16))
            if v.get("name"):
                self.user_ram[a] = v["name"]
                self.memory.append([a, v.get("size", 1), v["name"], v.get("comment", ""), v.get("pre", []), v.get("group", ""), False])
        names = {}                              # offset -> name; of vectors that share a handler the first of these names it
        order = ["RESET", "NMI", "IRQ", "BRK", "COP", "ABORT"]
        for name, addr in sorted(rom.vectors().items(), key=lambda kv: (order.index(kv[0]) if kv[0] in order else 9, kv[0])):
            o = rom.offset(addr)
            if o in self.ins:
                names.setdefault(o, VECTOR_LABELS.get(name, name))
        # data an operand names, with the data bank and direct page the instruction ran with
        self.operand = {}                       # instruction offset -> address its operand names
        dma_at = {}
        for (src, n), (reg, step, pc) in self.trace.dmas.items():
            o = rom.offset(src)
            if o is not None and not self.owner[o]:
                dma_at.setdefault(o, (reg, n, pc))
        self.dma_at = dma_at
        data_names = {}
        for off, i in self.ins.items():
            a = self.operand_address(off, i)
            if a is None:
                continue
            self.operand[off] = a
            o = rom.offset(a)
            if o is None or self.owner[o] == 2 or o in self.ins:
                continue
            if i.mode in DATA_MODES or i.mode in ("abl", "alx") or (i.mode in ("iax", "ind", "ial")):
                data_names.setdefault(o, "tbl" if o in self.tables else "data")
        for o in self.tables:
            data_names[o] = "tbl"
        for o, (reg, n, pc) in dma_at.items():
            data_names.setdefault(o, DMA_TO.get(reg, ("dma", ""))[0])
        # the start of every stretch sent to the sound CPU, and of every HDMA table
        dfl = self.dfl
        for bit, word in ((SPC, "spc"), (HDMA, "hdma")):
            for m in re.finditer(rb"\x01+", bytes(1 if b & bit else 0 for b in dfl)):
                if m.end() - m.start() >= (BLOCK if bit == SPC else 2) and not self.owner[m.start()]:
                    data_names.setdefault(m.start(), word)
        for o, v in self.forced.items():
            data_names.setdefault(o, "data")
        for o, t in self.dptr.items():
            data_names.setdefault(t, "data")
        self.full = {}                          # offset -> full label name
        self.shown = {}                         # offset -> label as written
        for o in sorted(set(self.kind) | set(data_names) | set(names) | set(self.user_rom)):
            a = rom.addr(o)
            u = self.user(o).get("name")
            if u:
                self.full[o] = self.shown[o] = u
            elif o in names:
                self.full[o] = self.shown[o] = names[o]
            elif o in self.ins:
                kind = self.kind.get(o)
                if kind is None:
                    continue
                if kind == "branch":
                    self.shown[o] = ".loc_%04X" % (a & 0xFFFF)
                else:
                    self.full[o] = self.shown[o] = "%s_%06X" % (kind, a)
            elif o in data_names and not self.owner[o]:
                self.full[o] = self.shown[o] = "%s_%06X" % (data_names[o], a)
        # local labels belong to the routine above them
        parent = None
        bs = rom.bank_size()
        for o in sorted(self.shown):
            if o in self.full:
                if o in self.ins:
                    parent = (o // bs, self.full[o])
                continue
            if parent is None or parent[0] != o // bs:
                parent = (o // bs, "bank_%02X" % (rom.addr(o) >> 16))
            self.full[o] = parent[1] + self.shown[o]

    def operand_address(self, off, i):
        """The 24-bit address an instruction's operand names, when the instruction and its state decide it."""
        pc = self.rom.addr(off)
        mode, v = i.mode, i.v
        if mode in ("rel", "rell"):
            return cpu.target(pc, mode, i.n, v)
        if mode in ("abl", "alx"):
            return v
        if mode in ("abs", "iax") and i.mne in ("JMP", "JSR"):
            return pc & 0xFF0000 | v
        if mode in ("ind", "ial"):
            return v                            # the pointer is in bank 0
        if mode in DATA_MODES and i.db is not None and i.mne not in ("JMP", "JSR"):
            return i.db << 16 | v
        if mode in DP_MODES and i.dp is not None and not i.dp & 0xFF:
            return i.dp + v & 0xFFFF
        return None

    def sym(self, a, here=None):
        """(token, [address, full name]) for an address that has a name, or None."""
        o = self.rom.offset(a)
        if o is not None:
            if o in self.shown:
                return self.shown[o], [self.rom.addr(o), self.full[o]]
            return None
        c = self.rom.canon(a)
        n = self.user_ram.get(c)
        return (n, [c, n]) if n else None

    # ---- rows ----------------------------------------------------------------
    def code_item(self, off, i):
        rom = self.rom
        refs, token, shown = {}, None, None
        a = self.operand.get(off)
        if a is not None:
            s = self.sym(a)
            if s:
                token, ref = s
                refs[token] = ref
                if i.mode in ("abl", "alx") and ref[0] != a:
                    # the operand goes through another mirror of the ROM than the one the name stands for
                    d = a - ref[0]
                    shown = token + ("-$%X" % -d if d < 0 else "+$%X" % d)
            elif i.mode in ("rel", "rell"):
                token = "$%04X" % (a & 0xFFFF)       # a branch (and PER) is written with where it goes
        text = i.mne + cpu.suffix(i.mode, i.n)
        opnd = cpu.fmt_operand(i.mode, i.n, i.v, shown or token)
        if opnd:
            text += " " + opnd
        notes = []
        u = self.user(off)
        if u.get("comment"):
            notes.append(u["comment"])
        if i.f & MXVAR and i.mode in ("immm", "immx"):
            notes.append("also ran with the other register width: then the operand is a byte %s" % ("longer" if i.n == 2 else "shorter"))
        if off in self.ramcode:
            notes.append("runs in work RAM at $%s" % fmt(self.ramcode[off]))
        if a is not None and token is None and i.mode not in ("rel", "rell"):
            reg = rom.area(a)
            if reg == "sram":
                notes.append("save RAM")
        extra = {"tier": TIER_NAME[i.tier]} if i.tier else {}
        return [rom.addr(off), i.n, "c", text, "; ".join(notes), self.pre(off, i), refs] + ([extra] if extra else [])

    def pre(self, off, i=None):
        """What stands before the row at `off`: the labels file's lines, a note on a routine's state, the label."""
        out = []
        if off not in self.shown:
            return out
        top = not self.shown[off].startswith(".")
        for ln in self.user(off).get("pre", []):
            out.append(["c", " " + ln])
        if i is not None and top:
            if i.tier == RAN:
                st = "A %d-bit, X/Y %d-bit" % (8 if i.m else 16, 8 if i.x else 16)
                if i.f & EMU:
                    st += ", emulation mode"
                if i.f & MXVAR:
                    st += " (other widths seen too)"
                st += "; data bank %s; direct page %s" % ("$%02X" % i.db if i.db is not None else "varies",
                                                           "$%04X" % i.dp if i.dp is not None else "varies")
            else:
                st = "never ran in the trace; decoded with A %d-bit, X/Y %d-bit" % (8 if i.m else 16, 8 if i.x else 16)
            out.append(["c", " " + st])
        elif off in self.tables:
            t = self.tables[off]
            by = "$%s" % fmt(self.rom.addr(t["by"])) if t["by"] is not None and t["by"] >= 0 else "a computed jump"
            out.append(["c", " table of code pointers%s used by %s: %d entries, %d of them taken in the trace" % (
                " (each one less than the address, for RTS)" if t["adj"] else "", by, len(t["entries"]), t["taken"])])
        out.append(["l", self.shown[off], self.full[off]])
        return out

    def reader_note(self, o):
        r = self.trace.reader[o]
        if r == R_INT:
            return "read when an interrupt is taken"
        if r == R_HDMA:
            return "read by HDMA"
        if r == NONE:
            return ""
        ro = self.rom.offset(r)
        return "read at $%s" % fmt(self.rom.addr(ro) if ro is not None else r)

    def header_items(self):
        rom, data = self.rom, self.data
        h = rom.header_offset()
        if h + 0x40 > self.size or any(self.owner[h:h + 0x40]):
            return []
        A = rom.addr
        out = []
        title = data[h:h + 21]
        if all(32 <= b < 127 and b not in (34, 92) for b in title):
            out.append([A(h), 21, "d", 'db "%s"' % title.decode("ascii"), "cartridge header: title", [["l", "Header", "Header"]], {}])
        else:
            out.append([A(h), 21, "d", "db " + ",".join("$%02X" % b for b in title), "cartridge header: title", [["l", "Header", "Header"]], {}])
        for k, what in ((0x15, "mapping and speed: %s, %s" % ("HiROM" if rom.hirom else "LoROM", "FastROM" if rom.fast else "SlowROM")),
                        (0x16, "cartridge type"), (0x17, "ROM size: 1 KB shifted left by this"),
                        (0x18, "save RAM size: %d KB" % (rom.sram_size() >> 10)), (0x19, "region"), (0x1A, "publisher"), (0x1B, "version")):
            out.append([A(h + k), 1, "d", "db $%02X" % data[h + k], what, [], {}])
        out.append([A(h + 0x1C), 2, "d", "dw $%04X" % (data[h + 0x1C] | data[h + 0x1D] << 8), "checksum complement", [], {}])
        out.append([A(h + 0x1E), 2, "d", "dw $%04X" % (data[h + 0x1E] | data[h + 0x1F] << 8), "checksum", [], {}])
        vec = {a: n for a, n in rommod.VECTOR_NAMES}
        for k in range(0x20, 0x40, 2):
            w = data[h + k] | data[h + k + 1] << 8
            name = vec.get(0xFFC0 + k)
            refs, text = {}, "dw $%04X" % w
            o = rom.offset(w) if w >= 0x8000 else None
            if name and o is not None and o in self.shown:
                text = "dw " + self.shown[o]
                refs[self.shown[o]] = [rom.addr(o), self.full[o]]
            out.append([A(h + k), 2, "d", text, (name + " vector") if name else "", [], refs])
        return out

    def data_items(self, lo, hi):
        """Rows for the bytes between two instructions."""
        rom, data, dfl = self.rom, self.data, self.dfl
        out = []
        A = rom.addr
        # cut at every name; each piece is of one class
        i0, i1 = bisect.bisect_left(self.cut_list, lo), bisect.bisect_left(self.cut_list, hi)
        bounds = sorted(set([lo, hi] + self.cut_list[i0:i1]))
        for s, e in zip(bounds, bounds[1:]):
            first = True
            o = s
            lab = self.forced.get(s)
            if lab:
                w = {"w": 2, "b": 1, "l": 3}[lab["data"]]
                for _ in range(int(lab.get("count", 1))):
                    if o + w > e:
                        break
                    out.append(self.data_row(o, w, 1, first))
                    first = False
                    o += w
            if o == s and o in self.ptr and o + 2 <= e and not self.owner[o + 1]:
                out.append(self.data_row(o, 2, 1, first))
                first = False
                o += 2
            while o < e:
                cls = ("none", "read", "dma", "spc")[self.cls[o]]
                k = _RUN[self.cls[o]].match(self.cls, o, e).end()
                n = k - o
                pre = self.pre(o) if first else []
                if cls in ("spc", "dma") and n >= BLOCK:
                    if cls == "spc":
                        note = "sent to the sound CPU; " + self.reader_note(o)
                    else:
                        d = self.dma_at.get(o)
                        note = "DMA to %s%s" % (DMA_TO.get(d[0], ("", "$21%02X" % d[0]))[1] if d else "the B bus",
                                                ", started at $%s" % fmt(self.rom.canon(d[2])) if d and d[2] < 0xFFFFFFFD else "")
                    out.append([A(o), n, "b", "%s %d" % ("sound" if cls == "spc" else "graphics" if pre and pre[-1][1].startswith(("gfx", "pal", "oam")) else "binary", n),
                                note, pre, {}])
                elif cls == "none" and n >= BLOCK and len(set(data[o:k])) > 1:
                    out.append([A(o), n, "b", "binary %d" % n, "never read or run in the trace", pre, {}])
                elif cls == "read" and n >= STREAM and o == s and k == e:
                    out.append([A(o), n, "b", "binary %d" % n, "read as data; first " + self.reader_note(o), pre, {}])
                elif cls == "none":
                    if pre:
                        out.append(self.data_row(o, 1, min(n, 16), True))
                        k = o + min(n, 16)
                    # the rest is left out: disasm.py lists what no row covers as plain bytes or fill
                else:
                    p = o
                    last = None
                    while p < k:
                        word = bool(dfl[p] & WORD) and p + 1 < k
                        if p in self.ptr and p + 1 < k:
                            row = self.data_row(p, 2, 1, first and p == o)
                            p += 2
                        elif word:
                            c = 1
                            while c < 8 and p + 2 * c + 1 < k and dfl[p + 2 * c] & WORD and p + 2 * c not in self.ptr:
                                c += 1
                            row = self.data_row(p, 2, c, first and p == o)
                            p += 2 * c
                        else:
                            c = 1
                            while c < 16 and p + c < k and not dfl[p + c] & WORD and p + c not in self.ptr:
                                c += 1
                            row = self.data_row(p, 1, c, first and p == o)
                            p += c
                        p0 = p - row[1]
                        r = self.trace.reader[p0]
                        if r != last and not row[4]:
                            row[4] = self.reader_note(p0)
                        last = r
                        out.append(row)
                first = False
                o = k
        return out

    def data_row(self, o, width, count, with_pre):
        data, rom = self.data, self.rom
        refs, vals = {}, []
        for c in range(count):
            p = o + c * width
            v = int.from_bytes(data[p:p + width], "little")
            t = self.ptr.get(p) if width == 2 else None
            if t is None and width == 2 and p in self.dptr:
                t = (self.dptr[p], 0)
            if width == 3:
                to = rom.offset(v)
                t = (to, 0) if to is not None and to in self.shown else None
            if t and t[0] in self.shown and not self.shown[t[0]].startswith("."):
                name = self.shown[t[0]]
                refs[name] = [rom.addr(t[0]), self.full[t[0]]]
                vals.append(name + ("-1" if t[1] else ""))
            else:
                vals.append("$%0*X" % (width * 2, v))
        u = self.user(o)
        return [rom.addr(o), width * count, "d", {1: "db ", 2: "dw ", 3: "dl "}[width] + ",".join(vals), u.get("comment", ""),
                self.pre(o) if with_pre else [], refs]

    def make_items(self):
        items = []
        header = self.header_items()
        h0 = self.rom.header_offset() if header else None
        pos = 0
        for off in sorted(self.ins):
            if off > pos:
                items += self.span(pos, off, header, h0)
            items.append(self.code_item(off, self.ins[off]))
            pos = off + self.ins[off].n
        if pos < self.size:
            items += self.span(pos, self.size, header, h0)
        return items

    def span(self, lo, hi, header, h0):
        """Data rows between two instructions, with the cartridge header where it lies."""
        if h0 is not None and lo <= h0 and h0 + 0x40 <= hi:
            return self.data_items(lo, h0) + header + self.data_items(h0 + 0x40, hi)
        return self.data_items(lo, hi)

    # ---- output ----------------------------------------------------------------
    def meta(self):
        t = self.trace
        code = {"ran": 0, "flow": 0, "guess": 0}
        count = {"ran": 0, "flow": 0, "guess": 0}
        for i in self.ins.values():
            code[TIER_NAME[i.tier]] += i.n
            count[TIER_NAME[i.tier]] += 1
        free = bytes(b if not w else 0 for b, w in zip(self.dfl, self.owner))
        n = lambda bit: free.translate(bytes(1 if b & bit else 0 for b in range(256))).count(1)
        routines = sum(1 for o in self.full if o in self.ins and not self.shown[o].startswith("."))
        notes = list(self.labels.get("_meta", {}).get("notes", []))
        notes.append(
            "<b>Machine-generated from a run of the game.</b> %s instructions ran in %s frames of play and are decoded with the "
            "register widths they ran with; %s more were reached by following that code and %s through jump tables "
            "(marked in the listing, never run). Bytes the game read as data are rows of <code>db</code> / <code>dw</code>; "
            "DMA sources, sound uploads and stretches nothing touched are one row each. Names are generated: <code>sub_</code> "
            "called, <code>loc_</code> jumped to, <code>tbl_</code> tables of code pointers, <code>data_</code> named by an "
            "operand, <code>gfx_</code> <code>pal_</code> <code>spc_</code> <code>hdma_</code> by use." % (
                format(count["ran"], ","), format(t.frames, ","), format(count["flow"], ","), format(count["guess"], ",")))
        sound = [(it[1], it[0]) for it in self.items if it[2] == "b" and it[3].startswith("sound")]
        if sound:
            big = max(sound)
            notes.append("Sound: %s bytes in %d blocks went to the sound CPU (the SPC700 program, samples and music); the largest, "
                         "%s bytes, is at $%s." % (format(sum(n for n, _ in sound), ","), len(sound), format(big[0], ","), fmt(big[1])))
        if self.ram_notes:
            notes.append("Code that ran in work RAM and is not in the ROM as such (built, unpacked or changed while the game "
                         "runs; the listing file and the text have all of it): <code>" +
                         "</code>; <code>".join(self.ram_notes[:12]) + "</code>")
        if self.stats["ambiguous"]:
            notes.append("%d instructions with an immediate operand ran with both register widths; the listing shows the width "
                         "seen first." % self.stats["ambiguous"])
        m = dict(self.labels.get("_meta", {}))
        m.update({"title": m.get("title") or self.rom.title, "notes": notes, "size": self.size, "rom": self.rom.describe(),
                  "generated": "trace", "frames": t.frames, "code_bytes": code, "instructions": count,
                  "traced_instructions": len(t.ins), "routines": routines,
                  "jump_tables": len(self.tables), "table_entries": sum(len(v["entries"]) for v in self.tables.values()),
                  "data_pointers": len(self.dptr),
                  "data_bytes": {"read": n(READ), "dma": n(DMA), "hdma": n(HDMA), "sound": n(SPC)},
                  "ram_code_bytes": len(t.ram), "ram_code": self.ram_listing, "low_mirror": bool(self.rom.low), "stats": self.stats})
        return m

    def annotation(self):
        return {"_meta": self.meta(), "memory": self.memory, "items": self.items, "macros": []}


# ---- text ---------------------------------------------------------------------
def render(annot, rom=None):
    """The listing as text lines: address, tier, bytes (with a ROM), instruction or data, comment."""
    m = annot.get("_meta", {})
    out = ["; %s" % m.get("title", ""), ";"]
    for n in m.get("notes", []):
        out.append("; " + re.sub(r"<[^>]+>", "", n))
    out.append("")
    for it in annot["items"]:
        a, n, kind, text, comment, pre, refs = it[:7]
        extra = it[7] if len(it) > 7 else {}
        if any(p[0] == "l" and not p[1].startswith(".") for p in pre or ()):
            out.append("")
        for p in pre or ():
            if p[0] == "b":
                out.append("")
            elif p[0] == "c":
                out.append(";" + p[1])
            elif p[1].startswith("."):
                out.append("  %s:" % p[1])
            else:
                out.append("%s:" % p[1])
        tier = {"flow": ".", "guess": "?"}.get(extra.get("tier"), " ")
        raw = ""
        if rom is not None and kind != "b":
            o = rom.offset(a)
            raw = " ".join("%02X" % b for b in rom.data[o:o + min(n, 4)]) + ("+" if n > 4 else "")
        if kind == "b":
            text = ".raw %d" % n
        if kind == "c" and "$" in text and "#" not in text:
            mm = re.search(r"\$(?:00)?(21[0-8][0-9A-F]|4[0-3][0-9A-F]{2})\b", text)
            if mm and int(mm.group(1), 16) in hw.REGISTERS:
                comment = (comment + "  " if comment else "") + "{%s}" % hw.REGISTERS[int(mm.group(1), 16)][0]
        line = "%s %s %-12s %s" % (fmt(a), tier, raw, text)
        if comment:
            line = "%-58s ; %s" % (line, comment)
        out.append(line)
    if m.get("ram_code"):
        out += ["", "; Code that ran in work RAM and is not in the ROM as such: the bytes are those it had when it first ran there.", ""]
        last = None
        for a, hx, text in m["ram_code"]:
            if last is not None and a != last:
                out.append("")
            raw = bytes.fromhex(hx)
            out.append("%s   %-12s %s" % (fmt(a), " ".join("%02X" % b for b in raw), text))
            last = a + len(raw)
    return out


def load_listing(path):
    with (gzip.open if path.endswith(".gz") else open)(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def save_listing(path, annot):
    data = json.dumps(annot, separators=(",", ":")).encode()
    if path.endswith(".gz"):
        tmp = path + ".tmp"
        with open(tmp, "wb") as raw, gzip.GzipFile(path, "wb", mtime=0, fileobj=raw) as f:
            f.write(data)
        os.replace(tmp, path)
    else:
        with open(path, "wb") as f:
            f.write(data)


def names_of(annot):
    """{name: address} for every label and memory name of a listing."""
    out = {}
    for it in annot["items"]:
        for p in it[5] or ():
            if p[0] == "l" and p[2]:
                out[p[2]] = it[0]
    for m in annot.get("memory", ()):
        out[m[2]] = m[0]
    return out


def score(rom, builder, truth_annot=None, truth_trace=None):
    """Grade a built listing tier by tier: against an annotation known to be right, or against a second,
    longer trace (then only what that trace ran or read can be judged; the rest counts as "nothing")."""
    truth = {}
    kinds = bytearray(rom.size)            # 1 code, 2 data or binary, per the reference
    if truth_trace is not None:
        for off, (f, db, dp) in truth_trace.ins.items():
            n = cpu.length(rom.data[off], bool(f & M8), bool(f & X8))
            truth[off] = n
            kinds[off:off + n] = b"\x01" * n
        for m in re.finditer(rb"[\x80-\xff]+", truth_trace.dfl):
            for o in range(m.start(), m.end()):
                if not kinds[o]:
                    kinds[o] = 2
    for it in (truth_annot or {}).get("items", ()):
        off = rom.offset(it[0])
        if off is None:
            continue
        if it[2] == "c":
            truth[off] = it[1]
            kinds[off:off + it[1]] = b"\x01" * it[1]
        else:
            kinds[off:off + it[1]] = b"\x02" * it[1]
    out = {"instructions": len(truth), "tiers": {}}
    for tier in (RAN, FLOW, GUESS):
        r = {"found": 0, "wrong_width": 0, "misaligned": 0, "in_data": 0, "unlisted": 0, "examples": []}
        for off, i in builder.ins.items():
            if i.tier != tier:
                continue
            if off in truth:
                if truth[off] == i.n:
                    r["found"] += 1
                    continue
                what = "wrong_width"
            else:
                what = {1: "misaligned", 2: "in_data", 0: "unlisted"}[kinds[off]]
            r[what] += 1
            if what != "unlisted" and len(r["examples"]) < 12:
                r["examples"].append("%s %s" % (fmt(rom.addr(off)), what))
        out["tiers"][TIER_NAME[tier]] = r
    return out


def selftest():
    """A made-up 64 KB cartridge and a made-up trace of it: is every tier found, are the tables, names and
    data rows right, and does the listing assemble back to the image?"""
    import roundtrip
    src = [  # (label, text, accumulator 8-bit, index 8-bit, ran)
        ("Reset", "SEI", 1, 1, 1), (None, "CLC", 1, 1, 1), (None, "XCE", 1, 1, 1), (None, "REP #$30", 1, 1, 1),
        (None, "LDX.W #$0002", 0, 0, 1), (None, "JSR.W (Table,X)", 0, 0, 1), (None, "SEP #$20", 0, 0, 1),
        (None, "LDA.B #$01", 1, 0, 1), (None, "BEQ Never", 1, 0, 1), (None, "LDA.L Bytes,X", 1, 0, 1),
        (None, "JSL.L Far", 1, 0, 1), (None, "LDA.W #$1234", 0, 0, 1), ("Loop", "BRA Loop", 0, 0, 1),
        ("Never", "LDA.B #$02", 1, 0, 0), (None, "JSR.W Unseen", 1, 0, 0), (None, "RTS", 1, 0, 0),
        ("Unseen", "REP #$20", 1, 0, 0), (None, "LDA.W #$BEEF", 0, 0, 0), (None, "RTS", 0, 0, 0),
        ("H0", "LDA.W #$0000", 0, 0, 0), (None, "RTS", 0, 0, 0),
        ("H1", "LDA.W #$1111", 0, 0, 1), (None, "RTS", 0, 0, 1),
        ("H2", "LDA.W #$2222", 0, 0, 0), (None, "RTS", 0, 0, 0),
        ("Far", "REP #$20", 1, 0, 1), (None, "RTL", 0, 0, 1),
    ]
    base, sym = 0x808000, {}
    for final in (False, True):                       # two passes: sizes first, then names
        pc, code, where = base, b"", []
        for label, text, m, x, ran in src:
            if label:
                sym[label] = pc
            raw = cpu.assemble(text, pc, sym.get if final else lambda name: sym.get(name, pc))
            where.append((pc, len(raw), m, x, ran))
            code += raw
            pc += len(raw)
        sym["Table"] = pc
        sym["Bytes"] = pc + 6
    table = b"".join((sym[h] & 0xFFFF).to_bytes(2, "little") for h in ("H0", "H1", "H2"))
    data = bytes(range(0x40, 0x50))
    image = bytearray(b"\xff" * 0x10000)
    body = code + table + data
    image[0:len(body)] = body
    image[0x4000:0x4100] = bytes((7 * k + 3) & 0xFF for k in range(256))       # "graphics", fetched by DMA
    image[0x7FC0:0x7FD5] = b"ROB SELF TEST".ljust(21)
    image[0x7FD5:0x7FE0] = bytes([0x30, 0, 6, 0, 1, 0, 0, 0xAA, 0x55, 0x55, 0xAA])
    image[0x7FE0:0x8000] = (base & 0xFFFF).to_bytes(2, "little") * 16
    rom = rommod.Rom(bytes(image), False)
    t = tracefile.Trace(rom.size)
    t.frames = 1
    t.executed = [100, 0]
    for pc, n, m, x, ran in where:
        if ran:
            f = (M8 if m else 0) | (X8 if x else 0)
            if pc in (sym["H1"], sym["Far"], sym["Reset"]):
                f |= SUB | (TARGET if pc == sym["H1"] else 0)
            t.ins[pc - base] = [f, 0x80, 0]
    jsr = next(pc for (pc, n, m, x, ran), row in zip(where, src) if row[1].startswith("JSR.W (Table"))
    lda = next(pc for (pc, n, m, x, ran), row in zip(where, src) if row[1].startswith("LDA.L Bytes"))
    to, bo = sym["Table"] - base, sym["Bytes"] - base
    for o in (to + 2, to + 3):
        t.dfl[o] = READ | PTR | (WORD if o == to + 2 else 0)
        t.reader[o] = jsr
    for o in range(bo, bo + 16):
        t.dfl[o] = READ
        t.reader[o] = lda
    for o in range(0x4000, 0x4100):
        t.dfl[o] = READ | DMA
        t.reader[o] = lda
    t.dmas[(0x80C000, 0x100)] = (0x18, 1, lda)
    t.edges[(jsr, sym["H1"])] = K_CALL
    t.edges[(NONE, sym["Reset"])] = K_INT
    t = tracefile.Trace.from_json(json.loads(json.dumps(t.to_json())))          # through the file format
    b = Builder(rom, t)
    annot = b.annotation()
    text = "\n".join(render(annot, rom))
    tier = {pc: b.ins[pc - base].tier for pc, n, m, x, ran in where if pc - base in b.ins}
    fails = []

    def expect(what, ok):
        if not ok:
            fails.append(what)
    expect("every instruction is listed", len(tier) == len(where))
    expect("what ran is in the first tier", all(tier.get(pc) == RAN for pc, n, m, x, ran in where if ran))
    expect("the branch never taken and the call it leads to are flow", tier.get(sym["Never"]) == FLOW and tier.get(sym["Unseen"]) == FLOW)
    expect("widths follow REP in code that never ran", b.ins[sym["Unseen"] - base + 2].n == 3)
    expect("table entries never taken are guesses", tier.get(sym["H0"]) == GUESS and tier.get(sym["H2"]) == GUESS)
    expect("the table has three entries", len(b.tables.get(to, {}).get("entries", ())) == 3)
    expect("the table row names its target", "dw sub_%06X" % sym["H1"] in text)
    expect("the data is named by the instruction that reads it", "LDA.L data_%06X,X" % sym["Bytes"] in text)
    expect("the DMA source is one row", "gfx_80C000:" in text and ".raw 256" in text)
    expect("the vector is named", "dw Reset" in text and "\nReset:" in text)
    rows, bad, out = roundtrip.check_listing(rom, annot)
    expect("the listing assembles back to the image (%s)" % "; ".join(out[:3]), bad == 0)
    s = score(rom, b, truth_trace=t)
    expect("grading against its own trace finds every instruction that ran", s["tiers"]["ran"]["found"] == len(t.ins))
    for f in fails:
        print("FAILED: " + f)
    print("%d rows, %d instructions in three tiers, %d checks failed" % (rows, len(b.ins), len(fails)))
    return 1 if fails else 0


def main():
    if "--test" in sys.argv:
        return selftest()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("args", nargs="*", metavar="ROM | show ADDR | refs ADDR | find TEXT")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--json", help="write the listing as an annotation (.json or .json.gz) that disasm.py --annot reads")
    ap.add_argument("--text", help="write the listing as text")
    ap.add_argument("--html", metavar="DIR", help="write the linked pages (disasm.py)")
    ap.add_argument("--no-guess", action="store_true", help="leave out jump table entries the trace never saw taken")
    ap.add_argument("--score", metavar="ANNOT", help="grade against an annotation known to be right")
    ap.add_argument("--score-trace", metavar="TRACE", help="grade against a second trace: what it ran and read is the truth")
    ap.add_argument("--listing", help="a listing written with --json, for show / refs / find")
    ap.add_argument("-n", type=int, default=40)
    a = ap.parse_args()
    if a.listing:
        if len(a.args) != 2 or a.args[0] not in ("show", "refs", "find"):
            ap.error("with --listing: show ADDR, refs ADDR or find TEXT")
        return query(load_listing(a.listing), a.args[0], a.args[1], a.n)
    if len(a.args) != 1:
        ap.error("a ROM, or --listing")
    rom = rommod.load(a.args[0])
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    trace = tracefile.Trace.load(a.trace) if a.trace else None
    b = Builder(rom, trace, labels, guess=not a.no_guess)
    annot = b.annotation()
    m = annot["_meta"]
    c = m["code_bytes"]
    print("%s: %d KB %s; code %s bytes ran, %s flow, %s guess (%.1f%% of the ROM); %d routines, %d jump tables; data read %s, DMA %s, sound %s" % (
        m["title"], rom.size >> 10, "HiROM" if rom.hirom else "LoROM", format(c["ran"], ","), format(c["flow"], ","), format(c["guess"], ","),
        100.0 * sum(c.values()) / rom.size, m["routines"], m["jump_tables"], format(m["data_bytes"]["read"], ","),
        format(m["data_bytes"]["dma"], ","), format(m["data_bytes"]["sound"], ",")))
    if a.json:
        save_listing(a.json, annot)
    if a.text:
        with open(a.text, "w") as f:
            f.write("\n".join(render(annot, rom)) + "\n")
    if a.html:
        import disasm
        disasm.Listing(rom, annot).write(a.html)
    if a.score or a.score_trace:
        import disasm
        if a.score:
            rom.low = False                 # annotations made from a disassembly use the upper mirror
            s = score(rom, b, disasm.load_annot(a.score))
        else:
            s = score(rom, b, truth_trace=tracefile.Trace.load(a.score_trace))
        print("the reference has %s instructions" % format(s["instructions"], ","))
        for tier, r in s["tiers"].items():
            tot = sum(v for k, v in r.items() if k != "examples")
            print("  %-5s %7s instructions: %s agree (%.1f%% of the reference), %d with another width, %d inside one of its instructions, "
                  "%d where it has data, %d where it has nothing" % (tier, format(tot, ","), format(r["found"], ","),
                                                                    100.0 * r["found"] / max(1, s["instructions"]), r["wrong_width"],
                                                                    r["misaligned"], r["in_data"], r["unlisted"]))
            if r["examples"]:
                print("        " + ", ".join(r["examples"]))
    return 0


def query(annot, cmd, what, n):
    names = names_of(annot)
    items = annot["items"]
    if cmd == "find":
        w = what.lower()
        hits = [it for it in items if w in it[3].lower() or w in (it[4] or "").lower() or
                any(p[0] == "l" and p[2] and w in p[2].lower() for p in it[5] or ())]
        for it in hits[:n]:
            print("%s  %-40s %s" % (fmt(it[0]), it[3], "; " + it[4] if it[4] else ""))
        print("%d rows" % len(hits))
        return 0
    try:
        addr = names[what] if what in names else int(what.replace(":", "").replace("$", ""), 16)
    except ValueError:
        sys.exit("no such name or address: %s" % what)
    if cmd == "show":
        k = next((k for k, it in enumerate(items) if it[0] <= addr < it[0] + it[1]), None)
        if k is None:
            k = next((k for k, it in enumerate(items) if it[0] >= addr), len(items))
        for ln in render({"_meta": {}, "items": items[k:k + n]})[3:]:
            print(ln)
        return 0
    # refs: rows whose operand names the address, by name or as a number
    lo16 = "$%04X" % (addr & 0xFFFF)
    long = "$%06X" % addr
    count = 0
    for it in items:
        hit = any(r[0] == addr for r in (it[6] or {}).values())
        if not hit and it[2] == "c" and (long in it[3] or (lo16 in it[3] and "#" not in it[3] and (addr >> 16 in (0, 0x7E) and addr & 0xFFFF < 0x2000))):
            hit = True
        if hit:
            print("%s  %-40s %s" % (fmt(it[0]), it[3], "; " + it[4] if it[4] else ""))
            count += 1
    print("%d rows" % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
