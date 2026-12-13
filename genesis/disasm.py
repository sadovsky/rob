#!/usr/bin/env python3
"""Annotated 68000 listing of a Genesis / Mega Drive ROM.

    disasm.py game.md [--trace game.trace.json] [--labels game.labels.json]
              --json game.json [--text game.txt]
    disasm.py --listing game.json show 00A2F4 [-n 60]     # print part of a listing
    disasm.py --listing game.json refs FFC100             # who names this address
    disasm.py --listing game.json find "jsr     (a0)"     # search instruction text

Code is found in three tiers, strongest first:

  ran    every instruction the tracer executed (lab.py cover writes the trace),
         and everything statically reachable from one
  flow   reachable from the exception vectors, and entries of jump tables
         (`jmp T(pc,dn)` with word offsets or bra.w rows; targets the trace saw)
  guess  the bytes after a routine's end, accepted only if they decode
         cleanly to a terminator without touching known code or data; shown
         with `?` in the tier column

Bytes the trace saw read as data are never decoded as code. Everything else
is data, listed as dc.b/dc.w with the instruction that read it when known.

Labels file (hand edited, or by lab.py):

    {"_meta": {"title": "...", "notes": ["..."],
             "trap_tables": {"1": "00161C"}},     (trap #1 + word = call through a table of longs)
     "rom": {"00A2F4": {"name": "Battle_RollDamage", "comment": "...", "pre": ["lines above"]}},
     "ram": {"FFC100": {"name": "Gold", "size": 4, "comment": "..."}}}

A "rom" entry may carry "data": "w" / "l" / "b" / "text" to say how the bytes
there should be shown, and "code": true to force a decode from that address.
"""
import argparse
import bisect
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m68k  # noqa: E402

RAN, FLOW, GUESS = 1, 2, 3
TIER = {RAN: " ", FLOW: ".", GUESS: "?"}
VECTORS = ["InitialSP", "Reset", "BusError", "AddressError", "IllegalInstruction", "ZeroDivide", "CHK", "TRAPV",
           "PrivilegeViolation", "Trace", "LineA", "LineF"] + ["Reserved%02X" % i for i in range(12, 24)] + \
          ["Spurious", "IRQ1", "IRQ2_Ext", "IRQ3", "IRQ4_HBlank", "IRQ5", "IRQ6_VBlank", "IRQ7"] + \
          ["Trap%X" % i for i in range(16)] + ["Reserved%02X" % i for i in range(48, 64)]
HW = {
    0xA00000: "Z80_RAM", 0xA04000: "YM2612_A0", 0xA04001: "YM2612_D0", 0xA04002: "YM2612_A1", 0xA04003: "YM2612_D1",
    0xA10001: "IO_Version", 0xA10003: "IO_Data1", 0xA10005: "IO_Data2", 0xA10007: "IO_DataExt",
    0xA10009: "IO_Ctrl1", 0xA1000B: "IO_Ctrl2", 0xA1000D: "IO_CtrlExt",
    0xA10002: "IO_Data1w", 0xA10004: "IO_Data2w", 0xA10008: "IO_Ctrl1w", 0xA1000A: "IO_Ctrl2w", 0xA1000C: "IO_CtrlExtw",
    0xA11100: "Z80_BusReq", 0xA11200: "Z80_Reset", 0xA14000: "TMSS",
    0xC00000: "VDP_Data", 0xC00004: "VDP_Ctrl", 0xC00008: "VDP_HV", 0xC00011: "PSG",
}


def load_trace(path):
    """{"code": [addr...], "data": [[lo, hi, reader]...], "edges": [[from, to]...]}"""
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
    for a, b in enumerate(cdl):
        if b & 2 and a not in data:
            data[a] = readers[a]
    runs = []
    for a in sorted(data):
        if runs and runs[-1][1] == a - 1 and runs[-1][2] == data[a]:
            runs[-1][1] = a
        else:
            runs.append([a, a, data[a]])
    es = sorted(set(map(tuple, old["edges"])) | set(edges))
    out = {"code": sorted(code), "data": runs, "edges": [list(e) for e in es]}
    with open(path, "w") as f:
        json.dump(out, f, separators=(",", ":"))
    return out


class Listing:
    def __init__(self, rom, trace=None, labels=None):
        self.rom = rom
        self.size = len(rom)
        self.trace = trace or {"code": [], "data": [], "edges": []}
        self.labels = labels or {}
        self.ins = {}                   # addr -> m68k.Ins
        self.tier = {}                  # addr -> RAN / FLOW / GUESS
        self.owner = bytearray(self.size)   # 1 where a decoded instruction covers the byte
        self.isdata = bytearray(self.size)  # 1 where the trace saw a data read
        self.reader = {}
        self.xrefs = {}                 # addr -> [(from, kind)]
        self.tables = {}                # addr -> (kind, count) for jump tables
        self.names = {}
        self.entries = set()            # call targets
        for lo, hi, rd in self.trace["data"]:
            for a in range(lo, min(hi, self.size - 1) + 1):
                self.isdata[a] = 1
            self.reader[lo] = rd
        ran = set(self.trace["code"])
        for a in ran:                   # an executed byte is code even if something also read it
            pass
        self._ran = ran
        # `trap #n` followed by an inline argument word: known when the trace
        # saw the word after an executed trap read as data (by the handler)
        self.trap_inline = set()
        self.inline = set()             # addresses of such argument words
        for a in ran:
            if rom[a] == 0x4E and rom[a + 1] & 0xF0 == 0x40 and a + 3 < self.size and self.isdata[a + 2]:
                self.trap_inline.add(rom[a + 1] & 15)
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
                self.tier[a] = tier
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
        """Where `trap #n` with the inline word at arg_addr goes, when the labels
        file names a table of longs for that trap: _meta.trap_tables {"1": "00161C"}."""
        table = self.labels.get("_meta", {}).get("trap_tables", {}).get(str(n))
        if table is None:
            return None
        at = int(table, 16) + int.from_bytes(self.rom[arg_addr:arg_addr + 2], "big")
        tgt = int.from_bytes(self.rom[at:at + 4], "big")
        return tgt if 0x200 <= tgt < self.size and not tgt & 1 else None

    def _inside(self, a):
        """True if `a` is inside an instruction but not at its start."""
        return a < self.size and self.owner[a] and a not in self.ins

    def analyze(self):
        rom, size = self.rom, self.size
        self._descend(sorted(self._ran), RAN)
        forced = [int(k, 16) for k, v in self.labels.get("rom", {}).items() if v.get("code")]
        self._descend(forced, RAN)
        vectors = []
        for i in range(1, 64):
            v = int.from_bytes(rom[i * 4:i * 4 + 4], "big")
            if 0x200 <= v < size and not v & 1:
                vectors.append(v)
        self._descend(vectors, FLOW)
        self._descend([t for f, t in self.trace["edges"] if t < size], RAN)
        # jump tables, then guesses, until nothing new turns up
        while True:
            n = len(self.ins)
            self._jump_tables()
            self._guess()
            if len(self.ins) == n:
                break
        self._xref()
        self._name()

    def _jump_tables(self):
        """`jmp T(pc,dn)` / `jsr T(pc,dn)`: T is a row of bra.w/jmp instructions,
        or the instruction before it loaded a word offset from a table."""
        for a in sorted(self.ins):
            ins = self.ins[a]
            if ins.flow not in ("jmp", "jsr") or ins.ops[0].kind != "pcindex":
                continue
            base = ins.ops[0].addr
            if base in self.tables:
                continue
            # a table of word offsets read by the instruction just before
            prev = self._prev(a)
            if prev and prev.mnem == "move.w" and prev.ops[0].kind == "pcindex":
                t = prev.ops[0].addr
                targets = []
                low = size_limit = self.size
                at = t
                while at + 1 < min(low, size_limit):
                    if at != t and (at in self.ins or self.owner[at]):
                        break
                    off = int.from_bytes(self.rom[at:at + 2], "big")
                    off -= 0x10000 if off & 0x8000 else 0
                    tgt = base + off
                    if tgt & 1 or not 0x200 <= tgt < self.size or self._inside(tgt):
                        break
                    targets.append(tgt)
                    if tgt > t:
                        low = min(low, tgt)
                    at += 2
                    if len(targets) > 512:
                        break
                if targets:
                    self.tables[t] = ("offsets", len(targets), base)
                    for k in range(len(targets) * 2):
                        self.isdata[t + k] = 1
                    self._descend(targets, FLOW)
                    for i, tgt in enumerate(targets):
                        self.xrefs.setdefault(tgt, []).append((t + i * 2, "t"))
                    continue
            # a row of branches: decode forward while they are bra.w / jmp abs
            at, count = base, 0
            while at < self.size:
                got = self.ins.get(at) or m68k.decode(self.rom, at)
                if got is None or got.flow not in ("bra", "jmp") or got.target is None:
                    break
                if at not in self.ins:
                    if self.owner[at] or not self._descend([at], FLOW):
                        break
                at += got.size
                count += 1
                if count > 256:
                    break
            if count:
                self.tables[base] = ("branches", count, base)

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
            if a >= self.size - 1 or self.owner[a] or self.isdata[a] or a in self.ins:
                continue
            first = m68k.decode(self.rom, a)
            if first is None:
                continue
            # zero words decode as ori.b #0,d0: never start a guess on them
            if self.rom[a:a + 2] in (b"\0\0", b"\xff\xff"):
                continue
            self._descend([a], GUESS, strict=True)

    def _xref(self):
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
        for i in range(1, 64):
            v = int.from_bytes(self.rom[i * 4:i * 4 + 4], "big")
            if v in self.ins and v not in names:
                names[v] = "Vec_" + VECTORS[i]
        for addr, refs in self.xrefs.items():
            if addr in names:
                continue
            if addr < self.size:
                if addr in self.ins:
                    kinds = {k for _, k in refs}
                    if "c" in kinds or addr in self.entries:
                        names[addr] = "sub_%06X" % addr
                    elif kinds & {"j", "d", "t"}:
                        names[addr] = "loc_%06X" % addr
                    else:
                        names[addr] = "loc_%06X" % addr
                elif not self.owner[addr]:
                    names[addr] = "dat_%06X" % addr
        for t, (kind, count, base) in self.tables.items():
            names.setdefault(t, "jtbl_%06X" % t)
        for k, v in self.labels.get("rom", {}).items():
            if v.get("name"):
                names[int(k, 16)] = v["name"]
        for k, v in self.labels.get("ram", {}).items():
            if v.get("name"):
                names[int(k, 16)] = v["name"]

    def sym(self, addr):
        n = self.names.get(addr)
        if n:
            return n
        # inside a named RAM variable
        if addr >= 0xFF0000:
            for back in (1, 2, 3):
                v = self.labels.get("ram", {}).get("%06X" % (addr - back))
                if v and v.get("name") and v.get("size", 1) > back:
                    return "%s+%d" % (v["name"], back)
        return None

    # ---- output ------------------------------------------------------------
    def items(self):
        """[addr, size, kind, text, comment] for the whole ROM, in order.
        kind: c code (tier in text column), d data."""
        out = []
        rom_lab = self.labels.get("rom", {})
        a = 0
        marks = sorted(set(self.names) | set(self.reader) | {int(k, 16) for k in rom_lab})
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
            # data up to the next instruction or label
            k = bisect.bisect_right(starts, a)
            end = starts[k] if k < len(starts) else self.size
            i = bisect.bisect_right(marks, a)
            if i < len(marks) and marks[i] < end:
                end = marks[i]
            out.extend(self._data(a, end))
            a = end
        return out

    def _data(self, a, end):
        rom = self.rom
        how = self.labels.get("rom", {}).get("%06X" % a, {}).get("data")
        rd = self.reader.get(a)
        note = "read by %06X" % rd if rd is not None else ""
        out = []
        if a == 0 and end >= 0x100:
            for i in range(64):
                v = int.from_bytes(rom[i * 4:i * 4 + 4], "big")
                out.append([i * 4, 4, "d", "dc.l    %s" % (self.sym(v) or "$%08X" % v), VECTORS[i]])
            return out + self._data(0x100, end)
        if a in self.tables and self.tables[a][0] == "offsets":
            kind, count, base = self.tables[a]
            for i in range(count):
                if a + i * 2 >= end:
                    break
                off = int.from_bytes(rom[a + i * 2:a + i * 2 + 2], "big")
                off -= 0x10000 if off & 0x8000 else 0
                tgt = base + off
                out.append([a + i * 2, 2, "d", "dc.w    %s-%s" % (self.sym(tgt) or "$%06X" % tgt,
                                                                  self.sym(base) or "$%06X" % base), "%d" % i])
            a += min(count * 2, end - a)
            if a >= end:
                return out
            return out + self._data(a, end)
        # all zero / all FF runs
        run = rom[a:end]
        if len(run) >= 32 and len(set(run)) == 1:
            return [[a, end - a, "d", "dcb.b   %d,$%02X" % (end - a, run[0]), note]]
        if how == "text" or (how is None and _texty(run)):
            at = a
            while at < end:
                n = min(48, end - at)
                s = "".join(chr(b) if 32 <= b < 127 and b != 34 else "\\x%02X" % b for b in rom[at:at + n])
                out.append([at, n, "d", 'dc.b    "%s"' % s, note if at == a else ""])
                at += n
            return out
        if how == "l" or (how is None and (end - a) % 4 == 0 and a % 2 == 0 and self._pointers(a, end)):
            for at in range(a, end - 3, 4):
                v = int.from_bytes(rom[at:at + 4], "big")
                out.append([at, 4, "d", "dc.l    %s" % (self.sym(v & 0xFFFFFF) or "$%08X" % v), note if at == a else ""])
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
        while at < end:
            n = min(16, end - at)
            out.append([at, n, "d", "dc.b    " + ",".join("$%02X" % b for b in rom[at:at + n]), note if at == a else ""])
            at += n
        return out

    def _pointers(self, a, end):
        """A run of longs that all point at known code or labelled places."""
        if end - a > 4096:
            return False
        for at in range(a, end, 4):
            v = int.from_bytes(self.rom[at:at + 4], "big")
            if v not in self.ins and v not in self.names:
                return False
            if v < 0x200:
                return False
        return True

    def comment_block(self, addr):
        """Lines shown above a labelled address."""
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

    def to_json(self):
        rom_lab = self.labels.get("rom", {})
        items = self.items()
        for it in items:
            c = rom_lab.get("%06X" % it[0], {}).get("comment")
            if c:
                it[4] = c if not it[4] else c + " (" + it[4] + ")"
        counts = {t: 0 for t in (RAN, FLOW, GUESS)}
        for a, t in self.tier.items():
            counts[t] += self.ins[a].size
        return {
            "_meta": dict(self.labels.get("_meta", {}), size=self.size,
                          code_bytes={"ran": counts[RAN], "flow": counts[FLOW], "guess": counts[GUESS]},
                          traced_instructions=len(self._ran)),
            "names": {"%06X" % a: n for a, n in sorted(self.names.items())},
            "pre": {"%06X" % a: self.comment_block(a) for a in sorted(set(self.names) | {int(k, 16) for k in rom_lab})
                    if a < self.size and self.comment_block(a)},
            "xrefs": {"%06X" % a: [["%06X" % f, k] for f, k in sorted(set(v))] for a, v in sorted(self.xrefs.items())},
            "ram": self.labels.get("ram", {}),
            "items": items,
        }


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
    while i < len(items) and (hi is None or items[i][0] < hi):
        a, size, kind, text, comment = items[i]
        key = "%06X" % a
        if key in names or key in pre:
            if kind[0] == "c" and key in names and not names[key].startswith("loc_"):
                out.append("")
            out.extend(pre.get(key, []))
            if key in names:
                out.append("%s:" % names[key])
        raw = ""
        if rom is not None:
            raw = rom[a:a + min(size, 10)].hex()
        tier = kind[1] if len(kind) > 1 else " "
        line = "%06X %s %-20s %s" % (a, tier, raw, text) if rom is not None else "%06X %s %s" % (a, tier, text)
        if comment:
            line = "%-64s ; %s" % (line, comment)
        out.append(line)
        i += 1
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom", nargs="?")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--json")
    ap.add_argument("--text")
    ap.add_argument("--listing")
    ap.add_argument("-n", type=int, default=40, help="instructions to show")
    ap.add_argument("cmd", nargs="*")
    a = ap.parse_args()
    if a.listing:
        cmd = a.cmd if a.rom is None else [a.rom] + a.cmd
        return query(a.listing, cmd, a.n)
    rom = open(a.rom, "rb").read()
    labels = json.load(open(a.labels)) if a.labels and os.path.exists(a.labels) else {}
    lst = Listing(rom, load_trace(a.trace), labels)
    j = lst.to_json()
    m = j["_meta"]
    print("code bytes: ran %d, flow %d, guess %d of %d; %d names" % (
        m["code_bytes"]["ran"], m["code_bytes"]["flow"], m["code_bytes"]["guess"], len(rom), len(j["names"])))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(j, f, separators=(",", ":"))
    if a.text:
        with open(a.text, "w") as f:
            f.write("\n".join(render(j, rom=rom)) + "\n")


def query(path, cmd, n=40):
    j = json.load(open(path))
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
