#!/usr/bin/env python3
"""Annotated 68000 listing of a Genesis / Mega Drive ROM.

    disasm.py game.md [--trace game.trace.json] [--labels game.labels.json]
              --json game.json [--text game.txt [--part-mb 45]]
    disasm.py --listing game.json show 00A2F4 [-n 60]     # print part of a listing
    disasm.py --listing game.json refs FFC100             # who names this address
    disasm.py --listing game.json find "jsr     (a0)"     # search instruction text
    disasm.py --test                                      # a small made-up cartridge through all of it

Code is found in four tiers, strongest first (the mark in the second column):

  ran     (blank) every instruction the tracer executed (lab.py explore and
          cover write the trace)
  reached  +  not seen running, but a branch, jump or call of code that ran
          leads there, or it follows such code
  flow     .  reachable from the exception vectors, and entries of tables:
          `jmp T(pc,dn)` with word offsets or bra.w rows, word offsets from a
          base worked out from where the trace saw an indexed jump land, and
          tables of longs that hold the addresses of routines it went to
  guess    ?  the bytes after a routine's end, or the place a long immediate
          points at, accepted only if they decode cleanly to a terminator
          without touching known code or data

Bytes the trace saw read as data are never decoded as code. Everything else
is data: the vectors and the cartridge header field by field, tables by name,
text as text, `dc.b`/`dc.w`/`dc.l`, and long runs as `hex` lines of 32 bytes.
Every byte of the ROM is in the listing; roundtrip.py builds the ROM from it.

Labels file (hand edited, or by lab.py):

    {"_meta": {"title": "...", "notes": ["..."],
             "trap_tables": {"1": "00161C"},      (trap #1 + word = call through a table of longs;
                                                   only needed where disasm.py does not find it itself)
             "trap_words": [0, 1],                (these traps are followed by a word of data; found by itself
                                                   where the trace or the handler shows it)
             "numbers": ["018000"],               (these long immediates are numbers, a speed or a score, where
                                                   they do not go straight into an address register)
             "no_tables": [["011980", "15EE63"]]},   (from the first to the last address, both included, rows of longs
                                                   that only look like tables of routines are left as data: for
                                                   pictures and scripts. A table the trace saw in use stays one)
     "rom": {"00A2F4": {"name": "Battle_RollDamage", "comment": "...", "pre": ["lines above"]}},
     "ram": {"FFC100": {"name": "Gold", "size": 4, "comment": "..."}}}

A "rom" entry may carry "data": "w" / "l" / "b" / "text" to say how the bytes
there should be shown, and "code": true to force a decode from that address.
"""
import argparse
import bisect
import gzip
import json
import os
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m68k  # noqa: E402

RAN, REACH, FLOW, GUESS = 1, 2, 3, 4
SMALL = 0x10000         # a long below this in a data register may as well be a number
TIER = {RAN: " ", REACH: "+", FLOW: ".", GUESS: "?"}
VECTORS = ["InitialSP", "Reset", "BusError", "AddressError", "IllegalInstruction", "ZeroDivide", "CHK", "TRAPV",
           "PrivilegeViolation", "Trace", "LineA", "LineF"] + ["Reserved%02X" % i for i in range(12, 24)] + \
          ["Spurious", "IRQ1", "IRQ2_Ext", "IRQ3", "IRQ4_HBlank", "IRQ5", "IRQ6_VBlank", "IRQ7"] + \
          ["Trap%X" % i for i in range(16)] + ["Reserved%02X" % i for i in range(48, 64)]
HW = {
    0xA00000: "Z80_RAM", 0xA04000: "YM2612_A0", 0xA04001: "YM2612_D0", 0xA04002: "YM2612_A1", 0xA04003: "YM2612_D1",
    0xA06000: "Z80_Bank",
    0xA10001: "IO_Version", 0xA10003: "IO_Data1", 0xA10005: "IO_Data2", 0xA10007: "IO_DataExt",
    0xA10009: "IO_Ctrl1", 0xA1000B: "IO_Ctrl2", 0xA1000D: "IO_CtrlExt",
    0xA10000: "IO_Versionw", 0xA10002: "IO_Data1w", 0xA10004: "IO_Data2w", 0xA10006: "IO_DataExtw",
    0xA10008: "IO_Ctrl1w", 0xA1000A: "IO_Ctrl2w", 0xA1000C: "IO_CtrlExtw",
    0xA1000F: "IO_TxData1", 0xA10011: "IO_RxData1", 0xA10013: "IO_SCtrl1",
    0xA10015: "IO_TxData2", 0xA10017: "IO_RxData2", 0xA10019: "IO_SCtrl2",
    0xA1001B: "IO_TxDataExt", 0xA1001D: "IO_RxDataExt", 0xA1001F: "IO_SCtrlExt",
    0xA11000: "Mem_Mode", 0xA11100: "Z80_BusReq", 0xA11200: "Z80_Reset",
    0xA130F1: "SRAM_Ctrl", 0xA130F3: "Bank_080000", 0xA130F5: "Bank_100000", 0xA130F7: "Bank_180000",
    0xA130F9: "Bank_200000", 0xA130FB: "Bank_280000", 0xA130FD: "Bank_300000", 0xA130FF: "Bank_380000",
    0xA14000: "TMSS", 0xA14101: "TMSS_Cart",
    0xC00000: "VDP_Data", 0xC00002: "VDP_Data2", 0xC00004: "VDP_Ctrl", 0xC00006: "VDP_Ctrl2", 0xC00008: "VDP_HV",
    0xC00011: "PSG", 0xC0001C: "VDP_Debug",
}


def load_trace(path):
    """{"code": [addr...], "data": [[lo, hi, reader]...], "edges": [[from, to]...]}, and from lab.py explore
    "z80": what was loaded into Z80 RAM, "runs": one entry per exploration."""
    if not path or not os.path.exists(path):
        return {"code": [], "data": [], "edges": []}
    with open(path) as f:
        return json.load(f)


def save_trace(path, cdl, readers, edges, old=None, readers2=None, z80=None, run=None):
    """Merge a tracer's flags into the trace file at `path`.

    An instruction, or a short row of them, that was the first to read most of the
    ROM is a checksum at start-up: its reads say nothing. A byte it read counts as data only if
    something else read it too (readers2), and that one is named as its reader."""
    old = old or load_trace(path)
    code = set(old["code"])
    code.update(a for a, b in enumerate(cdl) if b & 1)
    data = {}
    for lo, hi, rd in old["data"]:
        for a in range(lo, hi + 1):
            data[a] = rd
    count = {}
    for a, b in enumerate(cdl):
        if b & 2:
            count[readers[a]] = count.get(readers[a], 0) + 1
    # the loop may be unrolled: the reads of instructions in a row (within 128 bytes) count together
    bulk, order = set(), sorted(count)
    for i, first in enumerate(order):
        row = [pc for pc in order[i:i + 64] if pc < first + 128 and count[pc] * 4 >= max(count[first], 1)]
        if sum(count[pc] for pc in row) >= len(cdl) * 0.6 and count[first] >= len(cdl) * 0.01:
            bulk.update(pc for pc in row if count[pc] >= len(cdl) * 0.01)
    for a, b in enumerate(cdl):
        if b & 2 and a not in data:
            rd = readers[a]
            if rd in bulk:
                rd = readers2[a] if readers2 else 0
                if not rd or rd in bulk:
                    continue
            data[a] = rd
    runs = []
    for a in sorted(data):
        if runs and runs[-1][1] == a - 1 and runs[-1][2] == data[a]:
            runs[-1][1] = a
        else:
            runs.append([a, a, data[a]])
    es = sorted(set(map(tuple, old["edges"])) | set(edges))
    out = dict(old, code=sorted(code), data=runs, edges=[list(e) for e in es])
    if bulk:
        out["checksum"] = sorted(set(out.get("checksum", [])) | bulk)
    if z80:
        was = out.get("z80")
        if was:
            z80 = dict(z80, loaders=sorted(set(was["loaders"]) | set(z80["loaders"])))
        out["z80"] = z80
    if run:
        out.setdefault("runs", []).append(run)
    if path:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(out, f, separators=(",", ":"))
        os.replace(tmp, path)
    return out


HEADER = [   # offset, size, how, what
    (0x100, 16, "text", "console"), (0x110, 16, "text", "copyright and date"), (0x120, 48, "text", "title (Japan)"),
    (0x150, 48, "text", "title (overseas)"), (0x180, 14, "text", "serial number"), (0x18E, 2, "w", "checksum"),
    (0x190, 16, "text", "devices"), (0x1A0, 4, "l", "ROM start"), (0x1A4, 4, "l", "ROM end"),
    (0x1A8, 4, "l", "RAM start"), (0x1AC, 4, "l", "RAM end"), (0x1B0, 2, "text", "extra memory: RA if any"),
    (0x1B2, 2, "b", "its kind (bit 6: kept by a battery; bits 3-4: 16 bit, even or odd bytes)"),
    (0x1B4, 4, "l", "extra memory start"), (0x1B8, 4, "l", "extra memory end"), (0x1BC, 12, "text", "modem"),
    (0x1C8, 40, "text", "memo"), (0x1F0, 16, "text", "regions")]


def header(rom):
    """The cartridge header as a dict, or None if there is none."""
    if len(rom) < 0x200 or b"SEGA" not in rom[0x100:0x110]:
        return None

    def text(lo, n):
        return " ".join(rom[lo:lo + n].decode("ascii", "replace").replace("\ufffd", "?").split())

    words = sum(int.from_bytes(rom[i:i + 2], "big") for i in range(0x200, len(rom) & ~1, 2)) & 0xFFFF
    h = {"console": text(0x100, 16), "copyright": text(0x110, 16), "title_japan": text(0x120, 48),
         "title": text(0x150, 48), "serial": text(0x180, 14), "devices": text(0x190, 16), "regions": text(0x1F0, 16),
         "checksum": "%04X" % int.from_bytes(rom[0x18E:0x190], "big"), "checksum_right": words == int.from_bytes(rom[0x18E:0x190], "big"),
         "rom_end": "%06X" % int.from_bytes(rom[0x1A4:0x1A8], "big"), "sram": None}
    if rom[0x1B0:0x1B2] == b"RA":
        kind = rom[0x1B2]
        lo, hi = int.from_bytes(rom[0x1B4:0x1B8], "big"), int.from_bytes(rom[0x1B8:0x1BC], "big")
        h["sram"] = {"start": "%06X" % (lo & 0xFFFFFF), "end": "%06X" % (hi & 0xFFFFFF), "battery": bool(kind & 0x40),
                     "kind": "eeprom" if rom[0x1B3] == 0x40 else "ram",
                     "bytes": {0: "both", 1: "serial", 2: "even", 3: "odd"}[kind >> 3 & 3],
                     "inside_rom": (lo & 0xFFFFFF) < len(rom)}
    return h


class Listing:
    def __init__(self, rom, trace=None, labels=None):
        self.rom = rom
        self.size = len(rom)
        self.trace = trace or {"code": [], "data": [], "edges": []}
        self.labels = labels or {}
        self.ins = {}                   # addr -> m68k.Ins
        self.tier = {}                  # addr -> RAN / REACH / FLOW / GUESS
        self.owner = bytearray(self.size)   # 1 where a decoded instruction covers the byte
        self.isdata = bytearray(self.size)  # 1 where the trace saw a data read
        self.reader = {}
        self.xrefs = {}                 # addr -> [(from, kind)]
        self.tables = {}                # addr -> (kind, count, base): offsets / branches / longs
        self.breaks = set()             # where a data row must begin
        self.names = {}
        self.entries = set()            # call targets
        self.undecoded = 0              # traced addresses that are no 68000 instruction
        self._tabled, self._sought, self._tried = set(), set(), set()
        self._intable = bytearray(self.size)
        self._byreader = None
        self._numbered = set()
        self._runs = sorted(list(r) for r in self.trace["data"])
        self.header = header(rom)
        self.fields = {lo: (how, what) for lo, n, how, what in HEADER} if self.header else {}
        self.sram = None
        if self.header and self.header["sram"]:
            self.sram = (int(self.header["sram"]["start"], 16), int(self.header["sram"]["end"], 16))
        for lo, hi, rd in self.trace["data"]:
            for a in range(lo, min(hi, self.size - 1) + 1):
                self.isdata[a] = 1
            self.reader[lo] = rd
        self._ran = set(a for a in self.trace["code"] if a < self.size - 1)
        ran = self._ran
        # `trap #n` followed by an inline argument word: known when the trace
        # saw the word after an executed trap read as data (by the handler)
        self.trap_inline = set()
        self.inline = set()             # addresses of such argument words
        for a in ran:
            if rom[a] == 0x4E and rom[a + 1] & 0xF0 == 0x40 and a + 3 < self.size and self.isdata[a + 2]:
                self.trap_inline.add(rom[a + 1] & 15)
        meta = self.labels.get("_meta", {})
        self.trap_inline.update(n for n in range(16) if self._trap_takes_word(n))
        self.trap_inline.update(int(n) for n in meta.get("trap_words", []))
        self.trap_tables = {int(n): int(t, 16) for n, t in meta.get("trap_tables", {}).items()}
        for n in sorted(self.trap_inline - set(self.trap_tables)):
            table = self._trap_table(n)
            if table is not None:
                self.trap_tables[n] = table
        self.analyze()

    # ---- code discovery --------------------------------------------------
    def _descend(self, seeds, tier, strict=False):
        """Follow code from the seeds. With strict, a seed's whole reach is
        dropped if any of it fails to decode or collides (used for guesses)."""
        work = list(seeds)
        added = []
        ok = True
        while work:
            a = work.pop()
            while True:
                if a in self.ins:
                    break
                if a & 1 or a < 0 or a >= self.size:
                    ok = False
                    break
                if self.owner[a]:
                    ok = False      # lands inside another instruction
                    break
                ins = m68k.decode(self.rom, a)
                if ins is None or ins.mnem == "illegal" and strict:
                    ok = False
                    break
                if any(self.owner[a + k] for k in range(ins.size) if a + k < self.size):
                    ok = False
                    break
                if a not in self._ran and any(self.isdata[a + k] for k in range(ins.size) if a + k < self.size):
                    ok = False
                    break
                if strict and ins.target is not None and (ins.target >= self.size or self._inside(ins.target)):
                    ok = False
                    break
                self.ins[a] = ins
                self.tier[a] = RAN if a in self._ran else tier
                for k in range(ins.size):
                    self.owner[a + k] = 1
                added.append(a)
                if ins.target is not None and ins.target < self.size:
                    work.append(ins.target)
                if ins.flow in ("jmp", "bra", "ret", "stop"):
                    break
                a += ins.size
                if ins.mnem == "trap" and ins.ops[0].value in self.trap_inline and a + 1 < self.size:
                    if self.owner[a] or self.owner[a + 1]:
                        ok = False
                        break
                    self.inline.add(a)
                    self.owner[a] = self.owner[a + 1] = 2
                    added.append(("inline", a))
                    tgt = self.trap_target(ins.ops[0].value, a)
                    if tgt is not None:
                        ins.refs.append((tgt, "c"))
                        work.append(tgt)
                    a += 2
            if strict and not ok:
                break
        if strict and not ok:
            for a in added:
                if isinstance(a, tuple):
                    self.inline.discard(a[1])
                    self.owner[a[1]] = self.owner[a[1] + 1] = 0
                    continue
                ins = self.ins.pop(a)
                del self.tier[a]
                for k in range(ins.size):
                    self.owner[a + k] = 0
            return False
        return True

    def trap_target(self, n, arg_addr):
        """Where `trap #n` with the inline word at arg_addr goes: a long in the table its handler
        reads. The labels file can name the table (_meta.trap_tables {"1": "00161C"})."""
        table = self.trap_tables.get(n)
        if table is None:
            return None
        at = table + int.from_bytes(self.rom[arg_addr:arg_addr + 2], "big")
        tgt = int.from_bytes(self.rom[at:at + 4], "big")
        return tgt if 0x200 <= tgt < self.size and not tgt & 1 else None

    def _trap_takes_word(self, n):
        """True if the handler of `trap #n` takes one word behind the trap and steps over it: the return
        address in the exception frame goes up by exactly 2. Followed in a straight line, with the
        depth of the stack; a handler that cannot be followed so says nothing."""
        a = int.from_bytes(self.rom[0x80 + n * 4:0x84 + n * 4], "big")
        depth, holds, grown = 0, {}, 0      # holds: address register -> how far it is past the return address
        for _ in range(48):
            ins = m68k.decode(self.rom, a) if 0x200 <= a < self.size and not a & 1 else None
            if ins is None or ins.flow in ("jmp", "bra", "ret", "stop"):
                break
            size = {"b": 1, "w": 2, "l": 4}.get(ins.mnem.rpartition(".")[2], 0)
            src, dst = (ins.ops + [None, None])[:2]

            def slot(op):               # does the operand name the return address on the stack?
                return op is not None and op.reg == 7 and (
                    op.kind == "disp" and op.value == depth + 2)

            if ins.mnem in ("addq.l", "addi.l") and slot(dst):
                grown += src.value
            elif ins.mnem == "movea.l" and slot(src):
                holds[dst.reg] = grown
            elif ins.mnem == "move.l" and slot(dst) and src.kind == "an" and src.reg in holds:
                grown = holds[src.reg]
            else:
                for op in ins.ops:      # a word read through a copy of the return address
                    if op.kind == "postinc" and op.reg in holds:
                        holds[op.reg] += size
                if ins.mnem in ("addq.l", "addq.w", "adda.l", "adda.w") and dst.kind == "an" and dst.reg in holds and \
                        src.kind == "imm":
                    holds[dst.reg] += src.value
                elif dst is not None and dst.kind == "an" and ins.mnem.startswith(("movea", "lea")):
                    holds.pop(dst.reg, None)
                if ins.mnem.startswith("movem"):
                    count = sum(bin(op.value).count("1") * size for op in ins.ops if op.kind == "reglist")
                    if dst.kind == "predec" and dst.reg == 7:
                        depth += count
                    elif src.kind == "postinc" and src.reg == 7:
                        depth -= count
                elif dst is not None and dst.kind == "predec" and dst.reg == 7:
                    depth += max(size, 2)
                elif src is not None and src.kind == "postinc" and src.reg == 7:
                    depth -= max(size, 2)
            a += ins.size
        return grown == 2

    def _trap_table(self, n):
        """The table of longs behind `trap #n` + word, read off its handler: the first long the handler
        loads through an index register, off a fixed base. Believed only if nearly every such trap
        that ran leads by it to code that ran."""
        a = int.from_bytes(self.rom[0x80 + n * 4:0x84 + n * 4], "big")
        base, table = {}, None
        for _ in range(32):
            ins = m68k.decode(self.rom, a) if 0x200 <= a < self.size and not a & 1 else None
            if ins is None or ins.flow in ("jmp", "bra", "ret", "stop"):
                return None
            src = ins.ops[0] if ins.ops else None
            if ins.mnem == "lea":
                base[ins.ops[1].reg] = src.addr if src.kind in ("pcdisp", "absl", "absw") else None
            elif ins.mnem == "movea.l" and src.kind == "pcindex":
                table = src.addr
            elif ins.mnem == "movea.l" and src.kind == "index" and base.get(src.reg) is not None:
                table = base[src.reg] + (src.value or 0)
            if table is not None:
                break
            a += ins.size
        if table is None or not 0x200 <= table < self.size:
            return None
        good = total = 0
        for a in self._ran:
            if self.rom[a] == 0x4E and self.rom[a + 1] == 0x40 | n and a + 3 < self.size and self.isdata[a + 2]:
                at = table + int.from_bytes(self.rom[a + 2:a + 4], "big")
                total += 1
                good += int.from_bytes(self.rom[at:at + 4], "big") in self._ran
        return table if total and good >= total * 0.9 else None

    def _inside(self, a):
        """True if `a` is inside an instruction but not at its start."""
        return a < self.size and self.owner[a] and a not in self.ins

    def analyze(self):
        rom, size = self.rom, self.size
        # what ran first, each instruction on its own: nothing else may claim its bytes
        for a in sorted(self._ran):
            if a in self.ins:
                continue
            ins = m68k.decode(rom, a)
            if ins is None or any(self.owner[a + k] for k in range(ins.size) if a + k < size):
                self.undecoded += 1
                continue
            self.ins[a] = ins
            self.tier[a] = RAN
            for k in range(ins.size):
                self.owner[a + k] = 1
        for a in sorted(self._ran):     # then what they lead to
            ins = self.ins.get(a)
            if ins is None:
                continue
            seeds = [ins.target] if ins.target is not None and ins.target < size else []
            nxt = a + ins.size
            if ins.flow not in ("jmp", "bra", "ret", "stop"):
                if ins.mnem == "trap" and ins.ops[0].value in self.trap_inline and nxt + 1 < size and not self.owner[nxt]:
                    self.inline.add(nxt)
                    self.owner[nxt] = self.owner[nxt + 1] = 2
                    tgt = self.trap_target(ins.ops[0].value, nxt)
                    if tgt is not None:
                        ins.refs.append((tgt, "c"))
                        seeds.append(tgt)
                    nxt += 2
                seeds.append(nxt)
            self._descend([s for s in seeds if s not in self.ins and not (s < size and self.owner[s])], REACH)
        forced = [int(k, 16) for k, v in self.labels.get("rom", {}).items() if v.get("code")]
        self._descend(forced, REACH)
        vectors = []
        for i in range(1, 64):
            v = int.from_bytes(rom[i * 4:i * 4 + 4], "big")
            if 0x200 <= v < size and not v & 1:
                vectors.append(v)
        self._descend(vectors, FLOW)
        self._descend([t for f, t in self.trace["edges"] if t < size], REACH)
        # tables and guesses, until nothing new turns up
        while True:
            n = len(self.ins)
            self._jump_tables()
            self._pointer_tables()
            self._offset_tables()
            if len(self.ins) == n:      # the weaker evidence only when the stronger finds nothing more
                self._long_runs()
            self._guess()
            self._guess_pointers()
            if len(self.ins) == n:
                break
        self._xref()
        self._name()

    def _jump_tables(self):
        """`jmp T(pc,dn)` / `jsr T(pc,dn)`: T is a row of bra.w/jmp instructions,
        or the instruction before it loaded a word offset from a table.
        `lea T,an` and, a few instructions on, `jsr (an,dn)`: a row too, if T begins with two branches."""
        for a in sorted(self.ins):
            ins = self.ins[a]
            if ins.flow not in ("jmp", "jsr") or ins.ops[0].kind not in ("pcindex", "index"):
                continue
            loaded = ins.ops[0].kind == "index"
            base = self._loaded_row(a, ins.ops[0]) if loaded else ins.ops[0].addr
            if base is None or base in self.tables:
                continue
            # a table of word offsets read by the instruction just before
            prev = self._prev(a)
            if not loaded and prev and prev.mnem == "move.w" and prev.ops[0].kind == "pcindex":
                if self._offsets(prev.ops[0].addr, base, prev.addr):
                    continue
            # a row of branches: decode forward while they are bra.w / jmp abs
            at, count = base, 0
            while at < self.size:
                got = self.ins.get(at) or m68k.decode(self.rom, at)
                if got is None or got.flow not in ("bra", "jmp") or got.target is None:
                    break
                if at not in self.ins:
                    if self.owner[at] or not self._descend([at], FLOW, strict=loaded):
                        break
                at += got.size
                count += 1
                if count > 256:
                    break
            if count:
                self.tables[base] = ("branches", count, base)

    def _loaded_row(self, a, op):
        """For the `jsr (an,dn)` at a: the address a `lea` put into an up to six instructions before, if two
        branches stand there. None if something else may have changed an in between."""
        if op.value:
            return None
        for _ in range(6):
            p = self._prev(a)
            if p is None or p.flow != "seq":
                return None
            a = p.addr
            if len(p.ops) > 1 and p.ops[1].kind == "an" and p.ops[1].reg == op.reg:
                base = p.ops[0].addr if p.mnem == "lea" and p.ops[0].kind in ("absl", "absw", "pcdisp") else None
                if base is None or base & 1 or not 0x200 <= base < self.size - 8:
                    return None
                first = m68k.decode(self.rom, base)
                second = first and m68k.decode(self.rom, base + first.size)
                return base if second and all(i.flow in ("bra", "jmp") and i.target is not None for i in (first, second)) else None
        return None

    def _read_by(self, reader):
        """[(first, last)...]: the bytes the trace saw this instruction read."""
        if self._byreader is None:
            self._byreader = {}
            for lo, hi, rd in self._runs:
                self._byreader.setdefault(rd, []).append((lo, hi))
        return self._byreader.get(reader, []) if reader else []

    def _reads(self, reader, t):
        """The end of what the instruction `reader` read from t on, in the trace; t if nothing."""
        return max([hi + 1 for lo, hi in self._read_by(reader) if t <= lo and hi < t + 4096], default=t)

    def _offsets(self, t, base, reader=None):
        """A table of word offsets at t, each added to base: its entries are code. True if there is one.
        reader is the instruction that loads the offset, if it can read nothing but this table: then every
        word up to the last one the trace saw it read is an entry, even one whose code does not follow cleanly."""
        if t in self.tables:
            return True
        known = self._reads(reader, t) if reader is not None else t
        targets = []
        low = self.size
        at = t
        while at + 1 < min(low, self.size) and len(targets) <= 512:
            if self.owner[at] or self.owner[at + 1] or self._intable[at]:
                break
            off = int.from_bytes(self.rom[at:at + 2], "big")
            off -= 0x10000 if off & 0x8000 else 0
            tgt = base + off
            if tgt & 1 or not 0x200 <= tgt < self.size or self._inside(tgt) or t <= tgt < at + 2:
                break
            if tgt not in self.ins and not self._descend([tgt], FLOW, strict=True) and at >= known:
                break
            targets.append(tgt)
            if tgt > t:
                low = min(low, tgt)
            at += 2
        if not targets:
            return False
        self.tables[t] = ("offsets", len(targets), base)
        for k in range(len(targets) * 2):
            self.isdata[t + k] = 1
        for i, tgt in enumerate(targets):
            self.xrefs.setdefault(tgt, []).append((t + i * 2, "t"))
        return True

    def _offset_tables(self):
        """`jmp (a1,d0.w)` and the like, where the trace saw the jump land: the words read just before
        it, added to one base, give the places it went. That base and those words are the table."""
        by = {}
        for f, t in self.trace["edges"]:
            by.setdefault(f, set()).add(t)
        if not by:
            return
        runs = sorted((rd, lo, hi) for lo, hi, rd in self.trace["data"])
        keys = [r[0] for r in runs]
        for f, targets in sorted(by.items()):
            ins = self.ins.get(f)
            if ins is None or ins.ops[0].kind != "index" or f in self._tabled:
                continue
            words = []
            for rd, lo, hi in runs[bisect.bisect_left(keys, f - 16):bisect.bisect_left(keys, f)]:
                if hi - lo < 4096:
                    words.extend(range(lo & ~1, hi, 2))
            if not words:
                continue
            votes = {}
            for w in words[:2048]:
                off = int.from_bytes(self.rom[w:w + 2], "big")
                off -= 0x10000 if off & 0x8000 else 0
                for t in targets:
                    votes.setdefault(t - off, set()).add(t)
            base, hit = max(votes.items(), key=lambda kv: (len(kv[1]), -abs(kv[0] - min(words))))
            if len(hit) < min(2, len(targets)) or base & 1 or not 0 <= base < self.size:
                continue
            mine = [w for w in words if base + _s16(self.rom, w) in targets]
            # one landing place proves little: then the offsets must be counted from the table itself
            if len(hit) < 2 and base != min(mine):
                continue
            self._tabled.add(f)
            self._offsets(min(mine), base)

    def _pointer_tables(self):
        """Longs in data that hold the address of a routine an indirect jump went to, and their
        neighbors that point at code as well: tables of routine addresses."""
        by = {}
        for f, t in self.trace["edges"]:
            if 0x200 <= t < self.size:
                by.setdefault(t, []).append(f)
        runs = self._runs
        for t in sorted(set(by) - self._sought):
            self._sought.add(t)
            needle = t.to_bytes(4, "big")
            at = self.rom.find(needle)
            while at >= 0:
                if not at & 1 and self.isdata[at] and not any(self.owner[at:at + 4]) and not self._intable[at]:
                    # read by the instructions that lead up to the jump, not by something that copies pictures
                    i = bisect.bisect_right(runs, [at, self.size, 0]) - 1
                    rd = runs[i][2] if i >= 0 and runs[i][1] >= at else None
                    if rd is not None and any(f - 64 <= rd <= f for f in by[t]):
                        self._long_table(at, rd)
                at = self.rom.find(needle, at + 1)

    def _long_runs(self):
        """Rows of longs in data that nobody was seen to jump through: where two neighbors hold addresses of
        known instructions, it is a table of routines (objects by number, scenes by number). The entries
        beside them that read as clean code are taken as guesses."""
        rom, ins = self.rom, self.ins
        top = self.size >> 16
        closed = []
        for pair in self.labels.get("_meta", {}).get("no_tables", ()):
            lo, hi = (int(str(x), 16) for x in pair)
            if lo > hi:
                raise ValueError("labels file, no_tables: %06X to %06X runs backward" % (lo, hi))
            closed.append((lo, hi))

        def value(at):
            if any(lo <= at + 3 and at <= hi for lo, hi in closed):
                return None
            if at < 0x200 or at + 4 > self.size or rom[at] or rom[at + 1] > top or rom[at + 3] & 1:
                return None
            v = int.from_bytes(rom[at:at + 4], "big")
            if not 0x200 <= v < self.size or any(self.owner[at:at + 4]) or self._intable[at] or self._inside(v):
                return None
            return v

        at = rom.find(b"\0", 0x200)
        while 0 <= at < self.size - 8:
            if at & 1 or value(at) not in ins or value(at + 4) not in ins:
                at = rom.find(b"\0", at + 1)
                continue
            lo, hi = at, at + 8
            while lo - 4 >= at - 4096 and self._run_entry(value(lo - 4), lo - 4):
                lo -= 4
            while hi < at + 4096 and self._run_entry(value(hi), hi):
                hi += 4
            for k in range(lo, hi, 4):
                self._intable[k] = 1
                self.xrefs.setdefault(int.from_bytes(rom[k:k + 4], "big"), []).append((k, "t"))
            for k in range(lo, hi):
                self.isdata[k] = 1
            self.tables[lo] = ("longs", (hi - lo) // 4, 0)
            self.breaks.update((lo, hi))
            at = rom.find(b"\0", hi)

    def _run_entry(self, v, at):
        if v is None or at - 2 < v < at + 4:
            return False
        if v in self.ins:
            return True
        return not self.isdata[v] and self.rom[v:v + 2] not in (b"\0\0", b"\xff\xff") and self._descend([v], GUESS, strict=True)

    def _long_table(self, seed, reader=None):
        """The table of routine addresses around the long at `seed`. A 0 is an entry without a routine, if
        a good entry follows within four. If the reader is a `movea.l T(pc,dn)`, which can read nothing but
        its table, all the longs it read belong to one table."""
        def free(at):
            return at >= 0x200 and at + 4 <= self.size and not any(self.owner[at:at + 4]) and not self._intable[at]

        def good(at):
            if not free(at):
                return False
            v = int.from_bytes(self.rom[at:at + 4], "big")
            if v & 1 or not 0x200 <= v < self.size or self._inside(v) or at - 2 < v < at + 4:
                return False
            return v in self.ins or self._descend([v], FLOW, strict=True)

        def step(at, way):
            """The next good entry from `at` on, zeros skipped, or None."""
            for k in range(1, 6):
                to = at + 4 * k * way
                if good(to):
                    return to
                if not free(to) or any(self.rom[to:to + 4]):
                    return None
            return None

        def plausible(at):
            v = int.from_bytes(self.rom[at:at + 4], "big")
            return free(at) and (v == 0 or not v & 1 and 0x200 <= v < self.size and not self._inside(v))

        lo = hi = seed
        ins = self.ins.get(reader)
        if ins is not None and ins.mnem == "movea.l" and ins.ops[0].kind == "pcindex":
            read = [a for a, b in self._read_by(reader) if abs(a - seed) < 4096] + \
                   [b - 3 for a, b in self._read_by(reader) if abs(b - seed) < 4096]
            first, last = min(read, default=seed), max(read, default=seed)
            if not (seed - first) & 3 and not (last - seed) & 3 and all(plausible(a) for a in range(first, last + 1, 4)):
                lo, hi = first, last
                for a in range(lo, hi + 1, 4):
                    v = int.from_bytes(self.rom[a:a + 4], "big")
                    if v and v not in self.ins:
                        self._descend([v], FLOW, strict=True)
        while hi - lo < 4096:
            to = step(hi, 1)
            if to is None:
                break
            hi = to
        while hi - lo < 4096:
            to = step(lo, -1)
            if to is None:
                break
            lo = to
        for a in range(lo, hi + 1, 4):
            self._intable[a] = 1
        n = (hi - lo) // 4 + 1
        self.tables[lo] = ("longs", n, 0)
        self.breaks.update((lo, hi + 4))
        for i in range(n):
            v = int.from_bytes(self.rom[lo + i * 4:lo + i * 4 + 4], "big")
            if v:
                self.xrefs.setdefault(v, []).append((lo + i * 4, "t"))
                self.entries.add(v)
            for k in range(4):
                self.isdata[lo + i * 4 + k] = 1

    def _prev(self, a):
        for back in (2, 4, 6, 8, 10):
            p = self.ins.get(a - back)
            if p and p.size == back:
                return p
        return None

    def _guess(self):
        """Try the first unknown even address after each routine end."""
        ends = sorted(a + i.size for a, i in self.ins.items() if i.flow in ("jmp", "bra", "ret"))
        for a in ends:
            # skip padding
            while a + 1 < self.size and not self.owner[a] and self.rom[a:a + 2] in (b"\x4e\x71",):
                a += 2
            self._try(a)

    def _try(self, a):
        if a & 1 or a >= self.size - 1 or self.owner[a] or self.isdata[a] or a in self.ins or a in self._tried:
            return
        self._tried.add(a)
        # zero words decode as ori.b #0,d0: never start a guess on them
        if self.rom[a:a + 2] in (b"\0\0", b"\xff\xff") or m68k.decode(self.rom, a) is None:
            return
        self._descend([a], GUESS, strict=True)

    def _numbers(self):
        """Small long immediates that go into a data register (a sound number, a count) are numbers, unless the
        code then uses the register as an address. They get no name and point nowhere. So are the values that
        the labels file lists under _meta.numbers, of any size and wherever they go but an address register."""
        mine = {int(str(n), 16) for n in self.labels.get("_meta", {}).get("numbers", ())}
        for a, ins in self.ins.items():
            if mine and a not in self._numbered and len(ins.ops) == 2 and ins.ops[0].kind == "imm" and \
                    ins.ops[0].size == "l" and ins.ops[0].value in mine and ins.ops[1].kind != "an":
                self._numbered.add(a)
                ins.ops[0].number = True
                ins.refs = [r for r in ins.refs if r[1] != "i"]
                continue
            if len(ins.ops) != 2 or ins.ops[0].kind != "imm" or ins.ops[1].kind != "dn" or a in self._numbered:
                continue
            self._numbered.add(a)
            op = ins.ops[0]
            if op.size != "l" or not 0x200 <= op.value < SMALL:
                continue
            fate = None                             # masks and compared values are never addresses
            if ins.mnem.startswith(("move", "addi", "add.", "subi", "sub.")):
                fate = self._becomes_address(a + ins.size, ins.ops[1].reg)
            if not fate and not (fate is None and ins.mnem.startswith("move")):
                op.number = True
                ins.refs = [r for r in ins.refs if r[1] != "i"]

    def _becomes_address(self, a, reg, depth=0):
        """Does the code from `a` on move data register `reg` into an address register, before it changes it?
        Follows jumps, and looks into called routines, two deep. A byte or a word of it used is a number's
        use, and so is a long that is compared or added to memory. None: the routine ends, or the trail does,
        with the value still in the register."""
        for _ in range(40):
            ins = self.ins.get(a)
            if ins is None:
                return None
            src, dst = (ins.ops + [None, None])[:2]
            if src is not None and src.kind == "dn" and src.reg == reg and dst is not None and dst.kind == "an" and \
                    ins.mnem in ("movea.l", "adda.l"):
                return True
            if any(op.kind in ("index", "pcindex") and op.xreg == "d%d.l" % reg for op in ins.ops):
                return True
            if any(op.kind == "dn" and op.reg == reg for op in ins.ops) and ins.mnem.endswith((".w", ".b")) or \
                    any(op.kind in ("index", "pcindex") and op.xreg == "d%d.w" % reg for op in ins.ops):
                return False
            if src is not None and src.kind == "dn" and src.reg == reg and dst is not None and \
                    dst.kind not in ("dn", "an") and ins.mnem in ("add.l", "sub.l") or \
                    dst is not None and dst.kind == "dn" and dst.reg == reg and ins.mnem in ("cmpi.l", "cmp.l", "andi.l"):
                return False
            if ins.flow in ("jsr", "bsr"):
                if depth < 2 and ins.target is not None and self._becomes_address(ins.target, reg, depth + 1):
                    return True
                if reg < 2:                         # work registers: what comes back is something else
                    return False
            elif ins.flow in ("jmp", "bra"):
                if ins.target is None:
                    return None
                a = ins.target
                continue
            elif ins.flow in ("ret", "stop"):
                return None
            if dst is not None and dst.kind == "dn" and dst.reg == reg and ins.mnem.startswith(("move.l", "moveq")):
                return False
            a += ins.size
        return None

    def _guess_pointers(self):
        """A long immediate or a pushed address that points at bytes that read as a routine: a routine
        kept in a variable, or a return address."""
        self._numbers()
        for a in sorted(self.ins):
            ins = self.ins[a]
            for addr, kind in ins.refs:
                if 0x200 <= addr < self.size and (kind == "i" or kind == "p" and ins.mnem == "pea"):
                    self._try(addr)

    def _xref(self):
        self._numbers()
        for a, ins in self.ins.items():
            for addr, kind in ins.refs:
                self.xrefs.setdefault(addr, []).append((a, kind))
                if kind == "c":
                    self.entries.add(addr)
        for f, t in self.trace["edges"]:
            self.xrefs.setdefault(t, []).append((f, "d"))
            if f in self.ins and self.ins[f].flow == "jsr":
                self.entries.add(t)

    def _name(self):
        names = self.names
        for a, n in HW.items():
            names[a] = n
        if self.sram and self.sram[0] >= self.size:
            names[self.sram[0]] = "EEPROM" if self.header["sram"]["kind"] == "eeprom" else "SRAM"
        # the entry points: reset and the interrupts by what they are, the rest by the first vector that names them
        used = {}
        for i in range(1, 64):
            v = int.from_bytes(self.rom[i * 4:i * 4 + 4], "big")
            if v in self.ins:
                used.setdefault(v, []).append(i)
        special = {1: "Reset", 30: "VBlank", 28: "HBlank", 26: "ExtInt"}
        for v, idx in used.items():
            own = [special[i] for i in idx if i in special]
            if len(idx) >= 8 and (not own or len(own) > 1):
                names[v] = "Vec_Unused"         # one handler for the errors and everything not wanted
            elif own:
                names[v] = own[0]
            else:
                names[v] = "Vec_" + VECTORS[idx[0]]
            self.entries.add(v)
        for addr, refs in self.xrefs.items():
            if addr in names:
                continue
            if addr < self.size:
                if addr in self.ins:
                    kinds = {k for _, k in refs}
                    if "c" in kinds or addr in self.entries:
                        names[addr] = "sub_%06X" % addr
                    else:
                        names[addr] = "loc_%06X" % addr
                elif not self.owner[addr]:
                    names[addr] = "dat_%06X" % addr
        for t, (kind, count, base) in self.tables.items():
            if kind == "longs":
                if count > 1:
                    names.setdefault(t, "ptbl_%06X" % t)
            else:
                if names.get(t, "dat_").startswith("dat_"):
                    names[t] = "jtbl_%06X" % t
                if base < self.size and not self._inside(base):
                    names.setdefault(base, "dat_%06X" % base)
        z = self.trace.get("z80")
        if z and z.get("rom") is not None and not self.owner[z["rom"]]:
            names[z["rom"]] = "Z80_Program"
        for k, v in self.labels.get("rom", {}).items():
            if v.get("name"):
                names[int(k, 16)] = v["name"]
        for k, v in self.labels.get("ram", {}).items():
            if v.get("name"):
                names[int(k, 16)] = v["name"]
        # one name, one address: the listing is assembled by name
        seen = {}
        for a in sorted(names):
            if names[a] in seen:
                names[a] = "%s_%06X" % (names[a], a)
            seen[names[a]] = a

    def sym(self, addr):
        n = self.names.get(addr)
        if n:
            return n
        if 0xA00000 < addr < 0xA02000:
            return "Z80_RAM+$%X" % (addr - 0xA00000)
        if self.sram and self.size <= self.sram[0] < addr <= self.sram[1]:
            return "%s+$%X" % (self.names[self.sram[0]], addr - self.sram[0])
        # inside a named RAM variable
        if addr >= 0xFF0000:
            for back in (1, 2, 3):
                v = self.labels.get("ram", {}).get("%06X" % (addr - back))
                if v and v.get("name") and v.get("size", 1) > back:
                    return "%s+%d" % (v["name"], back)
        return None

    def _long(self, v):
        """A long in data: by name when it is the plain form of a named address."""
        name = self.sym(v & 0xFFFFFF) if v >= 0x200 and m68k.plain(v) else None
        return name or "$%08X" % v

    # ---- output ------------------------------------------------------------
    def items(self):
        """[addr, size, kind, text, comment] for the whole ROM, in order.
        kind: c code (tier in text column), d data."""
        out = []
        rom_lab = self.labels.get("rom", {})
        a = 0
        marks = sorted(set(self.names) | set(self.reader) | {int(k, 16) for k in rom_lab} | self.breaks |
                       set(self.fields) | {0x100, 0x200})
        starts = sorted(set(self.ins) | self.inline)
        while a < self.size:
            if a in self.ins:
                ins = self.ins[a]
                out.append([a, ins.size, "c" + TIER[self.tier[a]], ins.text(self.sym), ""])
                a += ins.size
                continue
            if a in self.inline:
                prev = self.ins.get(a - 2)
                tgt = self.trap_target(prev.ops[0].value, a) if prev and prev.mnem == "trap" else None
                out.append([a, 2, "d", "dc.w    $%04X" % int.from_bytes(self.rom[a:a + 2], "big"),
                            "-> %s" % (self.sym(tgt) or "%06X" % tgt) if tgt is not None else "argument of the trap"])
                a += 2
                continue
            if a < 0x100 and not a & 3 and not any(self.owner[a:a + 4]):
                out.append([a, 4, "d", "dc.l    %s" % self._long(int.from_bytes(self.rom[a:a + 4], "big")), VECTORS[a >> 2]])
                a += 4
                continue
            if self.tables.get(a, ("branches",))[0] != "branches" and self.labels.get("rom", {}).get(
                    "%06X" % a, {}).get("data") != "text":
                rows = self._table_rows(a)
                if rows:
                    out.extend(rows)
                    a = rows[-1][0] + rows[-1][1]
                    continue
            # data up to the next instruction or label
            k = bisect.bisect_right(starts, a)
            end = starts[k] if k < len(starts) else self.size
            i = bisect.bisect_right(marks, a)
            if i < len(marks) and marks[i] < end:
                end = marks[i]
            out.extend(self._data(a, end))
            a = end
        return out

    def _table_rows(self, t):
        """One row for each entry of the table at t. The trace may have seen several instructions read it:
        the note says so where the reader changes, and the table stays one block."""
        kind, count, base = self.tables[t]
        width, out, last = 4 if kind == "longs" else 2, [], None
        for i in range(count):
            a = t + i * width
            if any(self.owner[a:a + width]) or a + width > self.size:
                break
            rd = self.reader.get(a, last)
            note = ["%d" % i] if width == 2 else []
            if rd and rd != last:
                note.append("read by %06X" % rd)
                last = rd
            v = int.from_bytes(self.rom[a:a + width], "big")
            if any(a + k in self.names for k in range(1, width)):       # a name inside the entry: bytes, so it is shown
                cuts = [0] + [k for k in range(1, width) if a + k in self.names] + [width]
                for lo, hi in zip(cuts, cuts[1:]):
                    out.append([a + lo, hi - lo, "d", "dc.b    " + ",".join("$%02X" % b for b in self.rom[a + lo:a + hi]),
                                ", ".join(note) if not lo else ""])
                continue
            if width == 4:
                text = "dc.l    %s" % self._long(v)
            else:
                tgt = base + _s16(self.rom, a)
                text = "dc.w    %s-%s" % (self.sym(tgt) or "$%06X" % tgt, self.sym(base) or "$%06X" % base)
            out.append([a, width, "d", text, ", ".join(note)])
        return out

    def _data(self, a, end):
        rom = self.rom
        how = self.labels.get("rom", {}).get("%06X" % a, {}).get("data")
        if how not in ("b", "w", "l", "text"):
            how = None
        rd = self.reader.get(a)
        note = "read by %06X" % rd if rd is not None else ""
        if a in self.fields:
            how, note = how or self.fields[a][0], self.fields[a][1]
        out = []
        # all zero / all FF runs
        run = rom[a:end]
        if len(run) >= 32 and len(set(run)) == 1:
            return [[a, end - a, "d", "dcb.b   %d,$%02X" % (end - a, run[0]), note]]
        if how == "text" or (how is None and _texty(run)):
            at = a
            while at < end:
                n = min(48, end - at)
                s = "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else "\\x%02X" % b for b in rom[at:at + n])
                out.append([at, n, "d", 'dc.b    "%s"' % s, note if at == a else ""])
                at += n
            return out
        if a % 2 == 0 and (end - a) % 4 == 0 and (how == "l" or how is None and (
self._pointers(a, end))):
            for at in range(a, end - 3, 4):
                out.append([at, 4, "d", "dc.l    %s" % self._long(int.from_bytes(rom[at:at + 4], "big")), note if at == a else ""])
            return out
        if how == "w" and a % 2 == 0:
            at = a
            while at + 1 < end:
                n = min(16, end - at) & ~1
                out.append([at, n, "d", "dc.w    " + ",".join("$%04X" % int.from_bytes(rom[i:i + 2], "big")
                                                               for i in range(at, at + n, 2)), note if at == a else ""])
                at += n
            if at < end:
                out.append([at, 1, "d", "dc.b    $%02X" % rom[at], ""])
            return out
        at = a
        if end - a >= 64 and how is None:           # a long run of plain data: 32 bytes to the line, bare hex
            while at < end:
                n = min(32, end - at)
                out.append([at, n, "d", "hex     " + rom[at:at + n].hex().upper(), note if at == a else ""])
                at += n
            return out
        while at < end:
            n = min(16, end - at)
            out.append([at, n, "d", "dc.b    " + ",".join("$%02X" % b for b in rom[at:at + n]), note if at == a else ""])
            at += n
        return out

    def _pointers(self, a, end):
        """A run of longs that all point at known code or labeled places."""
        if end - a > 4096:
            return False
        for at in range(a, end, 4):
            v = int.from_bytes(self.rom[at:at + 4], "big")
            if v < 0x200 or not m68k.plain(v) or (v not in self.ins and v not in self.names):
                return False
        return True

    def comment_block(self, addr):
        """Lines shown above a labeled address."""
        lines = []
        lab = self.labels.get("rom", {}).get("%06X" % addr, {})
        for ln in lab.get("pre", []):
            lines.append("; " + ln)
        refs = self.xrefs.get(addr)
        if refs:
            by = {}
            for f, k in refs:
                by.setdefault(k, []).append(f)
            word = {"c": "called from", "j": "jumped to from", "d": "dispatched from", "t": "table entry at",
                    "r": "read by", "w": "written by", "m": "modified by", "p": "pointer taken at", "i": "address loaded at"}
            for k in "cjdtprwmi":
                if k in by:
                    fs = sorted(set(by[k]))
                    lines.append("; %s %s%s" % (word[k], ", ".join("%06X" % f for f in fs[:12]),
                                                " and %d more" % (len(fs) - 12) if len(fs) > 12 else ""))
        return lines

    def split(self, items):
        """What the ROM is made of, as far as trace and listing can tell, in bytes:

          code          instructions seen running, or reached from them, the vectors or a table
          code_guessed  instructions of the guess tier: never seen, nothing known leads there
          header        vectors and cartridge header
          graphics      data read by a routine that also names a VDP port
          sound         the Z80 program where it lies unpacked, and data read by a routine that
                        names the YM2612, the PSG, Z80 RAM or the Z80 bus lines, or by the loader
          text          rows of plain ASCII
          tables        jump and pointer tables
          read_other    data some other routine read (packed pictures that go through RAM first,
                        maps, scripts, numbers: the trace cannot tell them apart)
          filler        runs of one value of 32 bytes or more
          unknown       never read, never run

        A routine is the stretch from one call target to the next."""
        out = dict.fromkeys(("code", "code_guessed", "header", "graphics", "sound", "text", "tables", "read_other",
                             "filler", "unknown"), 0)
        starts = sorted(e for e in self.entries if e in self.ins)
        kind = {}                       # routine start -> "graphics" / "sound"

        def routine(pc):
            i = bisect.bisect_right(starts, pc) - 1
            return starts[i] if i >= 0 else None

        for a, ins in self.ins.items():
            for addr, _ in ins.refs:
                what = "graphics" if 0xC00000 <= addr < 0xC00010 else \
                    "sound" if 0xA00000 <= addr < 0xA10000 or addr in (0xA11100, 0xA11200, 0xC00011) else None
                if what:
                    kind.setdefault(routine(a), what)
        z = self.trace.get("z80") or {}
        for pc in z.get("loaders", []):
            kind[routine(pc)] = "sound"
        cls = bytearray(self.size)      # 0 nothing, 1 graphics, 2 sound, 3 other reader
        for lo, hi, rd in self.trace["data"]:
            c = {"graphics": 1, "sound": 2}.get(kind.get(routine(rd)), 3)
            for a in range(lo, min(hi, self.size - 1) + 1):
                cls[a] = c
        if z.get("rom") is not None:
            for a in range(z["rom"], min(z["rom"] + z.get("same", 0), self.size)):
                cls[a] = 2
        tables = bytearray(self.size)
        for t, (k, count, base) in self.tables.items():
            if k != "branches":
                for a in range(t, min(t + count * (4 if k == "longs" else 2), self.size)):
                    tables[a] = 1
        for a, size, k, text, _ in items:
            if k[0] == "c":
                out["code_guessed" if k == "c?" else "code"] += size
            elif a < 0x200:
                out["header"] += size
            elif tables[a]:
                out["tables"] += size
            elif text.startswith('dc.b    "'):
                out["text"] += size
            elif text.startswith("dcb.b"):
                out["filler"] += size
            else:
                for b in range(a, a + size):
                    out[("unknown", "graphics", "sound", "read_other")[cls[b]]] += 1
        return out

    def to_json(self):
        rom_lab = self.labels.get("rom", {})
        items = self.items()
        prev = None
        for it in items:                # say it in words at the start of each stretch of guessed code
            if it[2] == "c?" and prev != "c?":
                it[4] = "GUESS: not seen running, nothing known leads here"
            prev = it[2]
        for it in items:
            c = rom_lab.get("%06X" % it[0], {}).get("comment")
            if c:
                it[4] = c if not it[4] else c + " (" + it[4] + ")"
        counts = {t: 0 for t in (RAN, REACH, FLOW, GUESS)}
        for a, t in self.tier.items():
            counts[t] += self.ins[a].size
        meta = dict(self.labels.get("_meta", {}), size=self.size,
                    code_bytes={"ran": counts[RAN], "reached": counts[REACH], "flow": counts[FLOW], "guess": counts[GUESS]},
                    guessed_share_of_code=round(counts[GUESS] / max(1, sum(counts.values())), 3),
                    split=self.split(items),
                    traced_instructions=len(self._ran), traced_undecoded=self.undecoded,
                    jump_tables=len(self.tables), routines=len([e for e in self.entries if e in self.ins]),
                    header=self.header)
        if self.header and not meta.get("title"):
            meta["title"] = self.header["title"] or self.header["title_japan"]
        for k in ("z80", "runs", "checksum"):
            if k in self.trace:
                meta[k if k != "checksum" else "checksum_code"] = self.trace[k]
        return {
            "_meta": meta,
            "names": {"%06X" % a: n for a, n in sorted(self.names.items())},
            "pre": {"%06X" % a: self.comment_block(a) for a in sorted(set(self.names) | {int(k, 16) for k in rom_lab})
                    if a < self.size and self.comment_block(a)},
            "xrefs": {"%06X" % a: [["%06X" % f, k] for f, k in sorted(set(v))] for a, v in sorted(self.xrefs.items())},
            "ram": self.labels.get("ram", {}),
            "items": items,
        }


def _s16(rom, at):
    v = int.from_bytes(rom[at:at + 2], "big")
    return v - 0x10000 if v & 0x8000 else v


def _texty(run):
    if len(run) < 8:
        return False
    good = sum(1 for b in run if 32 <= b < 127)
    letters = sum(1 for b in run if 65 <= b <= 90 or 97 <= b <= 122 or b == 32)
    return good >= len(run) * 0.92 and letters >= len(run) * 0.7


def render(listing_json, lo=0, hi=None, rom=None):
    """Text lines of a listing dict between two addresses."""
    names, pre, items = listing_json["names"], listing_json["pre"], listing_json["items"]
    starts = [it[0] for it in items]
    i = bisect.bisect_left(starts, lo)
    if i and i < len(items) and items[i][0] > lo:
        i -= 1
    out = []
    programs = listing_json.get("z80", ())
    if lo == 0 and hi is None:
        c = listing_json["_meta"].get("code_bytes")
        out += ["; second column: blank = seen running, + = reached from code that ran, . = reached from a vector or a table,",
                ";                ? = GUESS (decodes cleanly, but never seen and nothing known leads there)"]
        if c:
            out.append("; code bytes: %d ran, %d reached, %d by vector or table, %d guessed" % (
                c["ran"], c["reached"], c["flow"], c["guess"]))
        out.append("")
    while i < len(items) and (hi is None or items[i][0] < hi):
        a, size, kind, text, comment = items[i]
        key = "%06X" % a
        if key in names or key in pre:
            if kind[0] == "c" and key in names and not names[key].startswith("loc_"):
                out.append("")
            out.extend(pre.get(key, []))
            if key in names:
                out.append("%s:" % names[key])
        if kind[0] == "z":
            g = next(g for g in programs if g["rom"] <= a < g["rom"] + g["size"])
            if a == g["rom"]:
                out += ["", "; ---- Z80 %s, %d bytes; the Z80 has it at %04X ----" % (g["name"], g["size"], g["z80"])]
                out += ["; " + x for n in g.get("notes", []) for x in textwrap.wrap(n, 110, break_long_words=False)]
            zkey = "%04X" % (a - g["rom"] + g["z80"])
            out += g["pre"].get(zkey, [])
            if zkey in g["names"]:
                out.append("%s:%s" % (g["names"][zkey], "" if g["z80"] == g["rom"] else "    ; Z80 " + zkey))
        raw = ""
        if rom is not None and kind[0] in "cz":
            raw = rom[a:a + min(size, 10)].hex()
        tier = kind[1] if len(kind) > 1 and kind != "zd" else " "
        line = "%06X %s %-20s %s" % (a, tier, raw, text) if rom is not None else "%06X %s %s" % (a, tier, text)
        if comment:
            line = "%-64s ; %s" % (line, comment)
        out.append(line)
        i += 1
    return out


def _test_numbers():
    """What the listing makes of a small long in a data register: (code, is it a number?) for each case."""
    bad = []
    listed = {"_meta": {"numbers": ["018000"]}}          # the labels file says so
    for number, code, *labels in ((True, ["move.l  #$428,d0", "jsr     ($000400).l", "rts"]), (True, ["andi.l  #$FFFF,d3", "rts"]),
                         (True, ["addi.l  #$4000,d1", "move.l  d1,$2A(a2)", "rts"]),
                         (True, ["move.l  #$2000,d4", "add.l   d4,$8(a0)", "rts"]),
                         (True, ["move.l  #$2000,d4", "move.w  d4,d2", "movea.l d4,a1", "rts"]),
                         (False, ["move.l  #$2000,d4", "add.l   d2,d4", "movea.l d4,a1", "rts"]),
                         (False, ["addi.l  #$2000,d0", "movea.l d0,a0", "rts"]), (False, ["move.l  #$2000,d4", "rts"]),
                         (False, ["move.l  #$2000,d0", "adda.l  d0,a3", "rts"]), (False, ["move.l  #$12000,d0", "jsr     ($000400).l", "rts"]),
                         (False, ["move.l  #$18000,$2C(a0)", "rts"]), (True, ["move.l  #$18000,$2C(a0)", "rts"], listed),
                         (True, ["cmpi.l  #$18000,d1", "rts"], listed), (False, ["movea.l #$18000,a0", "rts"], listed),
                         (False, ["move.l  #$18004,$2C(a0)", "rts"], listed)):
        lst, pc, rom = object.__new__(Listing), 0x200, bytes(0x200)
        for text in code:
            rom += m68k.assemble(text, pc, lambda n: None)
            pc = len(rom)
        lst.ins, lst._numbered, lst.labels, pc = {}, set(), labels[0] if labels else {}, 0x200
        while pc < len(rom):
            lst.ins[pc] = m68k.decode(rom + bytes(8), pc)
            pc += lst.ins[pc].size
        lst._numbers()
        first = lst.ins[0x200]
        if first.ops[0].number != number or any(k == "i" for a, k in first.refs) == number:
            bad.append("%s should be %s" % (" / ".join(code), "a number" if number else "an address"))
    return bad


def test():
    """A made-up cartridge: is each kind of code found in its tier, are the tables found, do the names of the
    entry points come out, and does the listing build the same bytes again?"""
    import roundtrip
    sym = {}
    src = [     # (label or None, text); labels are resolved in a second pass
        ("Reset", "moveq   #0,d0"), (None, "move.w  jt(pc,d0.w),d0"), ("jump", "jmp     jt(pc,d0.w)"),
        ("jt", "dc.w A-jt"), (None, "dc.w bad-jt"), (None, "dc.w B-jt"),
        ("A", "tst.w   ($FFFF8000).w"), (None, "beq.s   G"), ("load", "movea.l pt(pc,d0.w),a1"), ("call", "jsr     (a1)"),
        (None, "move.b  #1,($A130F1).l"), (None, "move.w  #$8F02,($C00004).l"), (None, "move.l  #$00FF0010,d1"),
        ("trap", "trap    #1"), (None, "dc.w 0"),
        ("stay", "bra.s   stay"),
        ("B", "trap    #1"), (None, "dc.w 4"), (None, "bsr.s   C"), (None, "rts"), ("C", "rts"), ("G", "lea     (row).l,a0"), (None, "add.w   d0,d0"), ("rowcall", "jsr     (a0,d0.w)"), (None, "rts"),
        ("pt", "dc.l D"), (None, "dc.l 0"), (None, "dc.l E"), ("bad", "dc.w -1"), ("D", "rts"), ("E", "nop"), (None, "rts"),
        ("F", "moveq   #1,d0"), (None, "rts"), ("VB", "rte"), ("Err", "bra.s   Err"),
        ("TH", "movea.l tt(pc,d0.w),a1"), (None, "jsr     (a1)"), (None, "rte"),
        ("T2", "movem.l d0/a0,-(sp)"), (None, "movea.l $A(sp),a0"), (None, "move.w  (a0),d0"), (None, "addq.l  #2,$A(sp)"),
        (None, "movem.l (sp)+,d0/a0"), (None, "rte"),
        ("T3", "move.l  a5,-(sp)"), (None, "movea.l $6(sp),a5"), (None, "move.w  (a5)+,d1"), (None, "move.l  a5,$6(sp)"),
        (None, "movea.l (sp)+,a5"), (None, "rte"),
        ("T4", "move.l  a5,-(sp)"), (None, "movea.l $6(sp),a5"), (None, "move.w  (a5),d1"), (None, "movea.l (sp)+,a5"),
        (None, "rte"),
        ("tt", "dc.l D"), (None, "dc.l X"), ("X", "moveq   #2,d0"), (None, "rts"),
        ("rt", "dc.l G"), (None, "dc.l C"), (None, "dc.l Y"), ("Y", "moveq   #3,d0"), (None, "rts"),
        ("row", "bra.w   R1"), ("row2", "bra.w   R2"), ("R1", "rts"), ("R2", "nop"), (None, "rts")]
    for final in (False, True):
        out, pc = bytearray(), 0x200
        for label, text in src:
            if label:
                sym[label] = pc
            if text.startswith("dc."):
                got = roundtrip.row_bytes("d", text.replace("dc.w ", "dc.w    ").replace("dc.l ", "dc.l    "), pc,
                                          lambda n: sym.get(n, 0x200))
            else:
                got = m68k.assemble(text, pc, lambda n: sym.get(n, pc + 4))
            out += got
            pc += len(got)
    head = bytearray(0x200)
    head[0:4] = (0xFFFFFE00).to_bytes(4, "big")
    for i in range(1, 64):
        head[i * 4:i * 4 + 4] = sym["VB" if i == 30 else "TH" if i == 33 else "T%d" % (i - 32) if i in (34, 35, 36) else "Reset" if i == 1 else "Err"].to_bytes(4, "big")
    head[0x100:0x110] = b"SEGA GENESIS    "
    head[0x110:0x200] = b" " * 0xF0
    head[0x150:0x15C] = b"ROB SELFTEST"
    head[0x1A4:0x1A8] = (0x200 + len(out) + 63).to_bytes(4, "big")
    head[0x1B0:0x1BC] = b"RA\xf8\x20" + (0x200001).to_bytes(4, "big") + (0x203FFF).to_bytes(4, "big")
    head[0x1F0:0x1F3] = b"JUE"
    rom = bytes(head) + bytes(out) + bytes(range(64))
    ran = ["Reset", sym["Reset"] + 2, "jump", "A", sym["A"] + 4, "load", "call", "D", "trap", "TH"]
    trace = {"code": sorted(sym.get(a, a) for a in ran), "data": [[sym["jt"], sym["jt"] + 1, sym["Reset"] + 2],
                                                                   [sym["jt"] + 4, sym["jt"] + 5, sym["Reset"] + 2],
                                                                   [sym["pt"] + 8, sym["pt"] + 9, sym["A"]],
                                                                   [sym["pt"], sym["pt"] + 3, sym["load"]],
                                                                   [sym["trap"] + 2, sym["trap"] + 3, sym["TH"]]],
             "edges": [[sym["jump"], sym["A"]], [sym["call"], sym["D"]]]}
    lst = Listing(rom, trace, {})
    j = lst.to_json()
    bad = _test_numbers()

    def want(what, ok):
        if not ok:
            bad.append(what)

    for label, tier in (("Reset", RAN), ("A", RAN), ("D", RAN), ("G", REACH), ("stay", REACH), ("B", FLOW), ("C", FLOW),
                        ("E", FLOW), ("VB", FLOW), ("F", GUESS), ("X", FLOW), ("Y", GUESS)):
        want("%s should be in tier %d, is in %s" % (label, tier, lst.tier.get(sym[label])), lst.tier.get(sym[label]) == tier)
    want("table of offsets", lst.tables.get(sym["jt"], ("",))[0] == "offsets" and lst.tables[sym["jt"]][1] == 3)
    want("table of longs", lst.tables.get(sym["pt"], ("",))[0] == "longs" and lst.tables[sym["pt"]][1] == 3)
    want("row of branches behind lea", lst.tables.get(sym["row"], ("",))[:2] == ("branches", 2) and lst.tier.get(sym["R2"]) == FLOW)
    want("table behind trap #1", lst.trap_tables.get(1) == sym["tt"])
    want("traps that take a word, from the handlers", [n for n in range(16) if lst._trap_takes_word(n)] == [2, 3])
    want("row of routines without a reader", lst.tables.get(sym["rt"], ("",))[0] == "longs" and lst.tables[sym["rt"]][1] == 3)
    for what, lo, hi, kept in (("over it", sym["rt"], sym["rt"] + 11, None), ("from its last byte on", sym["rt"] + 11, sym["rt"] + 20, 2),
                               ("behind it", sym["rt"] + 12, sym["rt"] + 20, 3), ("over the whole cartridge", 0, len(rom) - 1, None)):
        shut = Listing(rom, trace, {"_meta": {"no_tables": [["%06X" % lo, "%06X" % hi]]}})
        want("no_tables %s: the row without a reader" % what, shut.tables.get(sym["rt"], ("", None))[1] == kept)
        want("no_tables %s: a table in use stays" % what, shut.tables.get(sym["pt"]) == lst.tables[sym["pt"]])
        built, problems = roundtrip.build(shut.to_json())
        want("no_tables %s: round trip: %s" % (what, problems[:3]), not problems and built == rom)
    names = lst.names
    want("names of the entry points", names.get(sym["Reset"]) == "Reset" and names.get(sym["VB"]) == "VBlank" and
         names.get(sym["Err"]) == "Vec_Unused")
    text = "\n".join(render(j, rom=rom))
    for piece in ("(SRAM_Ctrl).l", "(VDP_Ctrl).l", "#$FF0010", "dc.l    Reset", '"SEGA GENESIS    "', "; checksum",
                  "dc.w    loc_%06X-jtbl_%06X" % (sym["B"], sym["jt"]), "hex     000102", "dc.w    dat_%06X-jtbl_%06X" % (sym["bad"], sym["jt"]),
                  "dc.l    $00000000", "dc.l    sub_%06X" % sym["E"]):
        want("the listing should have %r" % piece, piece in text)
    want("header", j["_meta"]["header"]["title"] == "ROB SELFTEST" and j["_meta"]["header"]["sram"]["start"] == "200001")
    built, problems = roundtrip.build(j)
    want("round trip: %s" % problems[:3], not problems and built == rom)
    size = 4096                                       # a checksum loop of eight reads, and one real read
    cdl, first, second = bytearray(b"\2" * size), [0x300 + a // 2 % 8 * 2 for a in range(size)], [0] * size
    first[0:0x300], second[0x800:0x804] = [0x500] * 0x300, [0x500] * 4
    got = save_trace(None, cdl, first, [], {"code": [], "data": [], "edges": []}, second)
    want("unrolled checksum loop: %s" % got["data"][:3], got["data"] == [[0, 0x2FF, 0x500], [0x800, 0x803, 0x500]])
    for b in bad:
        print("FAILED: " + b)
    print("%d rows, %d bytes of code in four tiers, %d tables: %s" % (
        len(j["items"]), sum(j["_meta"]["code_bytes"].values()), len(lst.tables), "all as expected" if not bad else "%d failures" % len(bad)))
    return len(bad)


def write_text(path, lines, part_mb=0):
    """The listing as text. With part_mb, a file that would be longer is cut in front of a named place:
    game.txt keeps the beginning, game.2.txt and so on go on, and each says where the next one starts."""
    limit = part_mb * 1000000
    parts, part, size, cut, row = [], [], 0, 0, False
    for ln in lines:
        if limit and size > limit:
            parts.append(part[:cut] if cut else part)
            part = part[cut:] if cut else []
            size, cut = sum(len(x) + 1 for x in part), 0
        head = not ln or ln[0] == ";" or ln.endswith(":") and " " not in ln
        if head and row:                # the empty line, the notes or the name in front of a named place
            cut = len(part)
        row = not head
        part.append(ln)
        size += len(ln.encode()) + 1
    parts.append(part)
    base, ext = os.path.splitext(path)
    files = [path] + ["%s.%d%s" % (base, i, ext) for i in range(2, len(parts) + 1)]

    def first(part):
        return next((x[:6] for x in part if len(x) > 7 and x[6] == " " and all(c in "0123456789ABCDEF" for c in x[:6])), "")

    for i, (name, part) in enumerate(zip(files, parts)):
        if i:
            part = ["; part %d of %d, before it: %s" % (i + 1, len(parts), os.path.basename(files[i - 1]))] + part
        elif len(parts) > 1:
            part = ["; part 1 of %d" % len(parts)] + part
        if i + 1 < len(parts):
            part = part + ["", "; goes on at %s in %s" % (first(parts[i + 1]), os.path.basename(files[i + 1]))]
        with open(name, "w") as f:
            f.write("\n".join(part) + "\n")
    n = len(files) + 1                  # parts left over from an earlier, longer listing
    while limit and os.path.exists("%s.%d%s" % (base, n, ext)):
        print("not written this time, please delete: %s.%d%s" % (base, n, ext))
        n += 1
    return files


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom", nargs="?")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--z80", help="what the Z80 ran (lab.py --z80): its programs join the listing where they lie in the ROM")
    ap.add_argument("--json")
    ap.add_argument("--text")
    ap.add_argument("--part-mb", type=float, default=0, help="cut the text into files of about this many million bytes "
                    "(45 keeps them under the size GitHub warns at)")
    ap.add_argument("--listing")
    ap.add_argument("-n", type=int, default=40, help="instructions to show")
    ap.add_argument("cmd", nargs="*")
    ap.add_argument("--test", action="store_true", help="check the tools on a small made-up cartridge")
    a = ap.parse_args()
    if a.test:
        return 1 if test() else 0
    if a.listing:
        cmd = a.cmd if a.rom is None else [a.rom] + a.cmd
        return query(a.listing, cmd, a.n)
    rom = open(a.rom, "rb").read()
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    lst = Listing(rom, load_trace(a.trace), labels)
    j = lst.to_json()
    m = j["_meta"]
    c = m["code_bytes"]
    print("code bytes: ran %d, reached %d, flow %d, guess %d of %d; %d tables, %d routines, %d names" % (
        c["ran"], c["reached"], c["flow"], c["guess"], len(rom), m["jump_tables"], m["routines"], len(j["names"])))
    if a.z80:
        import z80list
        import z80trace
        print("\n".join(z80list.join(j, z80trace.load(a.z80), rom, labels.get("z80", []))))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(j, f, separators=(",", ":"))
    if a.text:
        files = write_text(a.text, render(j, rom=rom), a.part_mb)
        if len(files) > 1:
            print("text in %d parts: %s" % (len(files), ", ".join(os.path.basename(x) for x in files)))


def load_listing(path):
    """A listing written by --json, gzipped or not."""
    with (gzip.open(path, "rt") if path.endswith(".gz") else open(path)) as f:
        return json.load(f)


def query(path, cmd, n=40):
    j = load_listing(path)
    if not cmd:
        print(json.dumps(j["_meta"], indent=1))
        return
    if cmd[0] == "show":
        lo = int(cmd[1], 16)
        lines = render(j, lo)
        shown = 0
        for ln in lines:
            print(ln)
            if ln[:6].strip() and ln[6:7] == " " and len(ln) > 7 and ln[0] in "0123456789ABCDEF":
                shown += 1
                if shown >= n:
                    break
    elif cmd[0] == "refs":
        key = "%06X" % int(cmd[1], 16)
        word = {"c": "call", "j": "jump", "d": "dispatch", "t": "table", "r": "read", "w": "write", "m": "modify",
                "p": "lea/pea", "i": "immediate"}
        by = {it[0]: it for it in j["items"]}
        for f, k in j["xrefs"].get(key, []):
            it = by.get(int(f, 16))
            print("%s  %-9s %s" % (f, word.get(k, k), it[3] if it else ""))
    elif cmd[0] == "find":
        for it in j["items"]:
            if cmd[1] in it[3]:
                print("%06X  %s" % (it[0], it[3]))
    else:
        sys.exit("unknown command " + cmd[0])


if __name__ == "__main__":
    sys.exit(main())
