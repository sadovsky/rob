#!/usr/bin/env python3
"""List the Z80 program a Genesis game loads for its sound.

    z80list.py game.z80.json [--image N] [--labels game.labels.json] [--main game.json]
               [--text out.txt] [--json out.json]        # from a trace of the Z80 (z80trace.py, lab.py --z80)
    z80list.py game.z80.bin [--text out.txt]             # from a bare image of Z80 RAM, without a trace
    z80list.py --check out.json                          # assemble every row and compare with the image
    z80list.py --test                                    # a made-up program through all of it

The marks are those of the 68000 listing: blank ran, `+` a branch or call of
code that ran leads there, `.` reached from an interrupt entry or through a
table, `?` a guess: the bytes after a routine's end that decode cleanly to a
return or jump. Bytes the Z80 read as data are never listed as code. Without a
trace there is no "ran": code is followed from 0000, 0038 and 0066.

Tables behind `jp (hl)` and the like are found from where the trace saw the
jumps land: words read as data that hold those places, and their neighbors.

--main names the 68000 side: a byte that both processors touch is a mailbox,
and the listing says which routine of the game writes or reads it.

Labels live in the game's labels file:

    "z80": [{"at0": "F331FD1F", "name": "SamplePlayer", "notes": ["..."],
             "labels": {"0028": {"name": "WaitCommand", "comment": "..."},
                        "1FFD": {"name": "zBusy", "size": 1, "comment": "..."}}}]

"at0" is how the program starts (hex bytes at address 0), so the labels find
their image whatever its number. An entry may carry "data": "b", "w" or
"text", "code": true, and "pre": [lines above].
"""
import argparse
import bisect
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sms"))
import z80  # noqa: E402
import z80trace  # noqa: E402

ZR = 0x2000
RAN, REACH, FLOW, GUESS = 1, 2, 3, 4
TIER = {RAN: " ", REACH: "+", FLOW: ".", GUESS: "?"}
HW = {0x4000: "YM2612_A0", 0x4001: "YM2612_D0", 0x4002: "YM2612_A1", 0x4003: "YM2612_D1", 0x6000: "BankReg",
      0x7F11: "PSG", 0x8000: "BankWindow"}
WORD = {"c": "called from", "j": "jumped to from", "d": "dispatched from", "t": "table entry at", "r": "read by",
        "w": "written by", "i": "address loaded at", "R": "68000 reads it at", "W": "68000 writes it at"}


class Program:
    def __init__(self, mem, image=None, labels=None, main=None):
        """mem: the bytes from Z80 address 0. image: its entry in the trace file. labels: the "z80" list of
        the labels file. main: the listing of the 68000 side (for the names of its routines)."""
        self.mem = mem = bytes(mem)
        self.image = image
        self.labels = {}
        self.about = {}
        for lab in labels or []:
            if mem.startswith(bytes.fromhex(lab["at0"])):
                self.about = lab
                self.labels = {int(k, 16): v for k, v in lab.get("labels", {}).items()}
        n = self.size = len(mem)
        self.ins, self.tier, self.owner = {}, {}, bytearray(n)
        self.isdata, self.reader, self.writer = bytearray(n), {}, {}
        self.tables, self.names = {}, {}
        self.end = len(mem.rstrip(b"\0"))
        ran = [a for a in image["ran"] if a < n] if image else []
        self.changed = set(image["changed"]) if image else set()
        if image:
            for rows, into in ((image["read"], self.reader), (image["written"], self.writer)):
                into.update({a: v for a, v in z80trace.spread(rows).items() if a < n})
            covered = z80trace.code_bytes(mem, ran)
            for a in self.reader:
                if a not in covered:
                    self.isdata[a] = 1
        for a in ran:
            self._add(a, RAN)
        if image:
            for a in ran:
                self._follow(a, REACH, into=False)
        # with a trace an interrupt entry is one that was seen taken; without, one that is not empty
        entries = [0] + ([] if image else [a for a in (0x38, 0x66) if a < n and mem[a] not in (0, 0xFF)])
        self.entries = set(entries) | set(image["ints"] if image else ())
        for a in sorted(self.entries) + [a for a, v in self.labels.items() if v.get("code")]:
            self._follow(a, FLOW)
        self._edges = image["edges"] if image else []
        self._find_tables()
        if any(t for t in self.tier.values()):
            self._guess()
        self._xrefs()
        self._name(main)

    # ---- code ----------------------------------------------------------
    def _add(self, a, tier):
        i = z80.decode(self.mem, a, a)
        if i is None or any(self.owner[a:a + i.size]):
            return None
        self.ins[a], self.tier[a] = i, tier
        self.owner[a:a + i.size] = b"\1" * i.size
        return i

    def _follow(self, start, tier, into=True):
        """Everything code at `start` leads to that is not listed yet."""
        work = [start]
        first = True
        while work:
            a = work.pop()
            while 0 <= a < self.size:
                i = self.ins.get(a)
                if i is not None and not (first and not into):
                    break
                if i is None:
                    if a >= self.end or any(self.isdata[a:a + 4][:1]):
                        break
                    i = z80.decode(self.mem, a, a)
                    if i is None or i.flow == "odd" or any(self.owner[a:a + i.size]) or any(self.isdata[a:a + i.size]):
                        break
                    self._add(a, tier)
                first = False
                if i.target is not None and i.target < self.size:
                    work.append(i.target)
                if i.flow in z80.ENDS:
                    break
                a += i.size

    def _clean(self, a):
        """The instructions from a to a return or jump, or None if that is not clean code."""
        got, at = [], a
        while len(got) < 96:
            if at in self.ins:
                return got
            if at >= self.end or self.owner[at]:
                return None
            i = z80.decode(self.mem, at, at)
            if i is None or i.flow in ("odd", "rst") or any(self.owner[at:at + i.size]) or any(self.isdata[at:at + i.size]) \
                    or self.mem[at:at + i.size] in (b"\0", b"\xff", b"\x7f"):
                return None
            if i.target is not None and (i.target >= self.end or (self.owner[i.target] and i.target not in self.ins)):
                return None
            if i.mem is not None and self.size <= i.mem < 0x4000:
                return None
            got.append((at, i))
            at += i.size
            if i.flow in z80.ENDS:
                return got
        return None

    def _word(self, a):
        return self.mem[a] | self.mem[a + 1] << 8 if a + 1 < self.size else -1

    def _find_tables(self):
        """Tables of routine addresses, from the places jumps through a register or the stack landed."""
        goals = {}
        for a, b in self._edges:
            goals.setdefault(b, set()).add(a)
        spots = {}
        for a in range(self.size - 1):
            w = self._word(a)
            if w in goals and self.isdata[a] and self.isdata[a + 1]:
                spots[a] = goals[w]

        def entry(a):
            w = self._word(a)
            return 0 <= a and not self.owner[a] and not self.owner[a + 1] and 0 < w < self.end and \
                not self.isdata[w] and (w in self.ins or not self.owner[w] and self._clean(w))
        for a in sorted(spots):
            if any(t <= a < t + 2 * n for t, (n, _) in self.tables.items()):
                continue
            lo = hi = a
            while hi + 3 < self.size and entry(hi + 2):
                hi += 2
            while lo >= 2 and entry(lo - 2):
                lo -= 2
            self.tables[lo] = ((hi - lo) // 2 + 1, sorted(spots[a]))
            for k in range(lo, hi + 2, 2):
                self.isdata[k] = self.isdata[k + 1] = 1
            for k in range(lo, hi + 2, 2):
                self._follow(self._word(k), FLOW)

    def _guess(self):
        grew = True
        while grew:
            grew = False
            for a in sorted(a + i.size for a, i in self.ins.items() if i.flow in z80.ENDS):
                got = self._clean(a) if a < self.end and a not in self.ins else None
                if got and len(got) > 1:
                    grew = True
                    for at, _ in got:
                        self._add(at, GUESS)

    # ---- names -----------------------------------------------------------
    def _xrefs(self):
        x = self.xrefs = {}

        def add(to, frm, kind):
            x.setdefault(to, set()).add((frm, kind))
        for a, i in self.ins.items():
            if i.target is not None:
                add(i.target, a, "c" if i.flow in ("call", "callc", "rst") else "j")
            if i.mem is not None:
                add(i.mem, a, i.rw)
            if i.imm16 is not None and i.ops[0] != "bc" and (self._known(i.imm16) or i.imm16 in self.labels or i.imm16 in HW):
                add(i.imm16, a, "i")
        for a, b in self._edges:
            add(b, a, "d")
        for t, (n, who) in self.tables.items():
            for k in range(n):
                add(self._word(t + 2 * k), t + 2 * k, "t")
        for rows, kind in ((self.reader, "r"), (self.writer, "w")):
            last, here = -2, set()          # a row of bytes is named once for each instruction that uses it
            for a in sorted(rows):
                if a != last + 1:
                    here = set()
                if rows[a] not in here or a in self.labels:
                    here.add(rows[a])
                    add(a, rows[a], kind)
                last = a
        self.sides = {}
        if self.image:
            loaders = self._loaders()
            for rows, kind in ((self.image["side_r"], "R"), (self.image["side_w"], "W")):
                for lo, hi, who in rows:
                    who = [pc for pc in who if pc not in loaders]
                    if who:
                        for pc in who:
                            add(lo, pc, kind)
                        self.sides.setdefault(lo, []).append((hi, kind, who))

    def _loaders(self):
        """Instructions of the 68000 that wrote 256 bytes of the RAM or more: they load, they don't command."""
        n = {}
        for lo, hi, who in self.image["side_w"]:
            for pc in who:
                n[pc] = n.get(pc, 0) + hi - lo + 1
        return {pc for pc, k in n.items() if k >= 256}

    def _known(self, a):
        """Is this number likely an address here: read, written or run in the trace?"""
        return 0x40 <= a < self.size and (a in self.ins or a in self.reader or a in self.writer)

    def _name(self, main):
        self.main = {}
        if main:
            import bisect
            starts = sorted((int(k, 16), n) for k, n in main["names"].items() if not n.startswith(("loc_", "dat_")))
            keys = [s[0] for s in starts]
            for refs in self.xrefs.values():
                for f, k in refs:
                    if k in "RW" and f not in self.main:
                        i = bisect.bisect_right(keys, f) - 1
                        self.main[f] = starts[i][1] if i >= 0 else ""
        nm = self.names
        for a, refs in self.xrefs.items():
            if a in HW:
                nm[a] = HW[a]
            elif a < self.size:
                if a in self.ins:
                    nm[a] = ("sub_%04X" if any(k == "c" for _, k in refs) else "loc_%04X") % a
                elif not self.owner[a]:
                    nm[a] = ("jtbl_%04X" if a in self.tables else "ram_%04X" if a in self.writer or
                             any(k == "W" for _, k in refs) else "dat_%04X") % a
        for a, n in ((0, "Start"), (0x38, "Interrupt"), (0x66, "NMI")):
            if a in self.entries and a in self.ins:
                nm[a] = n
        for a, v in self.labels.items():
            if v.get("name"):
                nm[a] = v["name"]
        used = {}
        for a in sorted(nm):
            if nm[a] in used or nm[a] in z80._REGS:
                nm[a] = "%s_%04X" % (nm[a], a)
            used[nm[a]] = a

    def sym(self, v, kind):
        if kind == "i":
            return None
        if kind == "w" and not self._known(v) and v not in self.labels and v not in HW:
            return None
        return self.names.get(v)

    # ---- output -------------------------------------------------------------
    def items(self):
        """[address, size, kind, text, comment] for the whole image; kind c + tier, or d."""
        out, a = [], 0
        marks = sorted(set(self.names) | set(self.labels) | set(self.tables))
        while a < self.size:
            if a in self.ins:
                i = self.ins[a]
                note = "other code ran here later" if a in self.changed else ""
                out.append([a, i.size, "c" + TIER[self.tier[a]], i.text(self.sym), note])
                a += i.size
                continue
            if a in self.tables:
                n, who = self.tables[a]
                for k in range(n):
                    w = self._word(a + 2 * k)
                    out.append([a + 2 * k, 2, "d", "dw   %s" % self.names.get(w, "$%04X" % w), "%d" % k])
                a += 2 * n
                continue
            stop = a + 1
            while stop < self.size and stop not in self.ins and stop not in self.tables:
                stop += 1
            i = bisect.bisect_right(marks, a)
            if i < len(marks):
                stop = min(stop, marks[i])
            how = self.labels.get(a, {}).get("data", "b")
            zeros = len(self.mem[a:stop]) - len(self.mem[a:stop].lstrip(b"\0"))
            if zeros >= 16 or zeros == stop - a and zeros > 2:
                out.append([a, zeros, "d", "ds   %d" % zeros, ""])
                a += zeros
                continue
            step = 16 if how != "text" else 48
            end = min(stop, a + step)
            z = self.mem.find(b"\0" * 16, a, stop)
            if a < z < end:
                end = z
            row = self.mem[a:end]
            if how == "w" and len(row) >= 2:
                row = row[:len(row) & ~1]
                text = "dw   " + ",".join(self.names.get(w, "$%04X" % w) for w in (row[k] | row[k + 1] << 8 for k in range(0, len(row), 2)))
            elif how == "text":
                text = 'db   "%s"' % "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else "\\x%02X" % b for b in row)
            else:
                text = "db   " + ",".join("$%02X" % b for b in row)
            out.append([a, len(row), "d", text, ""])
            a += len(row)
        for it in out:
            c = self.labels.get(it[0], {}).get("comment")
            if c:
                it[4] = c + (" (" + it[4] + ")" if it[4] else "")
        return out

    def above(self, a):
        lines = ["; " + ln for ln in self.labels.get(a, {}).get("pre", [])]
        by = {}
        for f, k in self.xrefs.get(a, ()):
            by.setdefault(k, set()).add(f)
        for k in "cjdtrwiRW":
            if k in by:
                fs = sorted(by[k])
                show = ["%06X%s" % (f, " " + self.main[f] if self.main.get(f) else "") for f in fs] if k in "RW" else ["%04X" % f for f in fs]
                lines.append("; %s %s%s" % (WORD[k], ", ".join(show[:10]), " and %d more" % (len(fs) - 10) if len(fs) > 10 else ""))
        return lines

    def counts(self):
        c = dict.fromkeys((RAN, REACH, FLOW, GUESS), 0)
        for a, t in self.tier.items():
            c[t] += self.ins[a].size
        return {"ran": c[RAN], "reached": c[REACH], "flow": c[FLOW], "guess": c[GUESS]}

    def to_json(self):
        g = self.image or {}
        return {"_meta": {"name": self.about.get("name", ""), "notes": self.about.get("notes", []), "size": self.size,
                          "code_bytes": self.counts(), "tables": len(self.tables), "rom": g.get("rom", []),
                          "hardware": [n for b, n in z80trace.IO.items() if g.get("io", 0) & b],
                          "interrupts": g.get("interrupts"), "changed": sorted(self.changed)},
                "mem": self.mem.hex(),
                "names": {"%04X" % a: n for a, n in sorted(self.names.items())},
                "pre": {"%04X" % a: self.above(a) for a in sorted(set(self.names) | set(self.labels)) if self.above(a)},
                "labels": {"%04X" % a: v for a, v in sorted(self.labels.items())},
                "xrefs": {"%04X" % a: [["%04X" % f, k] for f, k in sorted(v)] for a, v in sorted(self.xrefs.items())},
                "items": self.items()}


def render(j):
    m = j["_meta"]
    c = m["code_bytes"]
    mem = bytes.fromhex(j["mem"])
    out = ["; Z80 program%s" % (" " + m["name"] if m["name"] else "")] + ["; " + n for n in m["notes"]]
    out += ["; second column: blank = seen running, + = reached from code that ran, . = reached from an entry or a table,",
            ";                ? = GUESS (decodes cleanly, but never seen and nothing known leads there)",
            "; code bytes: %d ran, %d reached, %d by entry or table, %d guessed" % (c["ran"], c["reached"], c["flow"], c["guess"])]
    if m["rom"]:
        out.append("; in the ROM: " + ", ".join("%06X (%d bytes from Z80 %04X)" % (r, n, z) for z, r, n in m["rom"]))
    if m["hardware"]:
        out.append("; hardware: " + ", ".join(m["hardware"]))
    for a, n in j["names"].items():         # hardware that the program names
        if int(a, 16) >= m["size"]:
            out.append("%-20s = $%s" % (n, a))
    out.append("")
    for a, size, kind, text, comment in j["items"]:
        key = "%04X" % a
        if key in j["names"] or key in j["pre"]:
            if not j["names"].get(key, "loc_").startswith("loc_"):
                out.append("")
            out += j["pre"].get(key, [])
            if key in j["names"]:
                out.append(j["names"][key] + ":")
        line = "%s %s %-9s %s" % (key, kind[1] if kind[0] == "c" else " ", mem[a:a + size].hex() if kind[0] == "c" else "", text)
        out.append(line.rstrip() if not comment else "%-52s ; %s" % (line, comment))
    return out


def row_bytes(kind, text, at, resolve):
    """The bytes of one row."""
    if kind[0] in "cz":
        return z80.assemble(text, at, resolve)
    op, _, rest = text.partition(" ")
    rest = rest.strip()
    if op == "ds":
        return bytes(int(rest))
    if op == "db" and rest.startswith('"'):
        return re.sub(r"\\x([0-9A-F]{2})", lambda m: chr(int(m.group(1), 16)), rest[1:-1]).encode("latin-1")
    if op == "db":
        return bytes(int(x[1:], 16) for x in rest.split(","))
    if op == "dw":
        return b"".join((int(x[1:], 16) if x[0] == "$" else resolve(x)).to_bytes(2, "little") for x in rest.split(","))
    raise ValueError("unknown row %r" % op)


def check(j):
    """(rows, problems): is every row the bytes of the image, and is nothing left out?"""
    mem, sym = bytes.fromhex(j["mem"]), {n: int(a, 16) for a, n in j["names"].items()}
    pos, bad = 0, []
    for a, size, kind, text, _ in j["items"]:
        if a != pos:
            bad.append("%04X: rows do not join (expected %04X)" % (a, pos))
        try:
            got = row_bytes(kind, text, a, sym.get)
        except (ValueError, TypeError) as e:
            got = b""
            bad.append("%04X: %r: %s" % (a, text, e))
        if got != mem[a:a + size]:
            bad.append("%04X: %r gives %s, the image has %s" % (a, text, got.hex(), mem[a:a + size].hex()))
        pos = a + size
    if pos != len(mem):
        bad.append("the listing ends at %04X, the image at %04X" % (pos, len(mem)))
    return len(j["items"]), bad


def join(j, trace, rom, labels=(), least=64):
    """Put the Z80 programs that lie unpacked in the ROM into the 68000 listing `j` (disasm.py), row by row, and
    mark the ROM the Z80 reads as data. Rows of kind "z" + mark are Z80 code, "zd" its data; their names are in
    j["z80"], [{"rom", "z80", "size", "name", "notes", "names"}], because the Z80 has addresses of its own.
    68000 code is never replaced. Returns what was done, as lines."""
    items, said = j["items"], []
    j["z80"] = []

    def cut(at):
        """Make a row begin at `at`; False inside code."""
        i = bisect.bisect_right([it[0] for it in items], at) - 1
        a, size, kind, text, comment = items[i]
        if a == at or at >= a + size:
            return True
        if kind[0] != "d":
            return False
        dump = [[p, min(16, e - p), "d", "dc.b    " + ",".join("$%02X" % b for b in rom[p:min(p + 16, e)]), ""]
                for s, e in ((a, at), (at, a + size)) for p in range(s, e, 16)]
        dump[0][4] = comment
        items[i:i + 1] = dump
        return True

    for n, g in enumerate(trace["images"]):
        p = Program(bytes.fromhex(g["mem"]), g, labels, None)
        name = p.about.get("name", "") or "program %d" % n
        for z, at, size in g["rom"]:
            if size < least:
                continue
            end = at + size
            if any(it[2][0] != "d" for it in items if it[0] < end and it[0] + it[1] > at) or not (cut(at) and cut(end)):
                said.append("Z80 %s at %06X: not joined, 68000 code or another program lies there" % (name, at))
                continue
            new = []
            for a, length, kind, text, comment in p.items():
                if a < z or a + length > z + size:
                    if a + length <= z or a >= z + size:
                        continue
                    lo, hi = max(a, z), min(a + length, z + size)
                    new.append([at + lo - z, hi - lo, "zd", "db   " + ",".join("$%02X" % b for b in rom[at + lo - z:at + hi - z]), ""])
                    continue
                here = at + a - z
                if rom[here:here + length] != p.mem[a:a + length]:         # a variable: the ROM has its first value
                    for k in range(0, length, 16):
                        row = rom[here + k:here + min(k + 16, length)]
                        new.append([here + k, len(row), "zd", "db   " + ",".join("$%02X" % b for b in row), comment if not k else ""])
                    continue
                new.append([here, length, "z" + kind[1] if kind[0] == "c" else "zd", text, comment])
            starts = [it[0] for it in items]
            items[bisect.bisect_left(starts, at):bisect.bisect_left(starts, end)] = new
            names = {"%04X" % a: s for a, s in sorted(p.names.items())}
            j["z80"].append({"rom": at, "z80": z, "size": size, "name": name, "notes": p.about.get("notes", []), "names": names,
                             "pre": {"%04X" % a: p.above(a) for a in p.names if p.above(a)}})
            said.append("Z80 %s: %d bytes at %06X" % (name, size, at))
    reads = []
    for lo, hi, image, reader in sorted(trace["rom"]):
        if reads and lo - reads[-1][1] <= 16 and reads[-1][2] == image:
            reads[-1][1] = max(hi, reads[-1][1])
        else:
            reads.append([lo, hi, image])
    for lo, hi, image in reads:
        if lo < len(rom) and cut(lo):
            j["pre"].setdefault("%06X" % lo, []).append("; the Z80 reads this as data, %06X-%06X (program %d)" % (lo, hi, image))
    said.append("%d stretches of ROM read by the Z80, %d bytes" % (len(reads), sum(b - a + 1 for a, b, _ in reads)))
    return said


def listing(image):
    """(lines, code bytes, guessed bytes) for a bare Z80 RAM image that starts at address 0."""
    p = Program(image)
    c = p.counts()
    return render(p.to_json()), c["ran"] + c["reached"] + c["flow"], c["guess"]


def test():
    src = [("", "di"), ("", "ld   sp, $1F00"), ("loop", "ld   a, ($1F80)"), ("", "or   a"), ("", "jr   z, loop"),
           ("", "ld   hl, tab"), ("", "ld   e, (hl)"), ("", "inc  hl"), ("", "ld   d, (hl)"), ("", "ex   de, hl"), ("jump", "jp   (hl)"),
           ("tab", "dw one"), ("", "dw two"), ("one", "ld   (ix+$05), a"), ("", "call sub"), ("", "jr   loop"),
           ("two", "ld   ($4000), a"), ("", "jr   loop"), ("sub", "ret"), ("dead", "inc  a"), ("", "ret"), ("end", "db $FF,$12")]
    sym = {}
    for _ in range(2):
        out, where = bytearray(), {}
        for lab, text in src:
            if lab:
                sym[lab] = len(out)
            where[text] = len(out)
            if text.startswith("d") and text[1] in "bw":
                out += row_bytes("d", text, len(out), lambda n: sym.get(n, 0))
            else:
                out += z80.assemble(text, len(out), lambda n: sym.get(n, len(out)))
    starts, a = [], 0
    while a < sym["tab"]:
        starts.append(a)
        a += z80.decode(bytes(out), a, a).size
    a = sym["one"]
    while a < sym["two"]:
        starts.append(a)
        a += z80.decode(bytes(out), a, a).size
    starts.append(sym["sub"])
    g = {"ran": starts, "ints": [], "changed": [], "read": [[sym["tab"], sym["tab"] + 1, 13]], "written": [],
         "side_r": [], "side_w": [[0x1F80, 0x1F80, [0x1234]]], "edges": [[sym["jump"], sym["one"]]], "io": 1, "interrupts": 0, "rom": []}
    p = Program(bytes(out).ljust(0x2000, b"\0"), g, [{"at0": bytes(out[:4]).hex(), "labels": {"1F80": {"name": "zCommand"}}}],
                {"names": {"001200": "Sound_Play"}})
    j = p.to_json()
    text = "\n".join(render(j))
    bad = []

    def want(what, ok):
        if not ok:
            bad.append(what)
    want("table of two", p.tables == {sym["tab"]: (2, [sym["jump"]])})
    want("tiers", [p.tier.get(sym[k]) for k in ("one", "two", "sub", "dead", "end")] == [RAN, FLOW, RAN, GUESS, None])
    want("mailbox", "68000 writes it at 001234 Sound_Play" in text and "ld   a, (zCommand)" in text)
    want("hardware name", "ld   (YM2612_A0), a" in text)
    want("round trip", not check(j)[1])
    broken = json.loads(json.dumps(j))
    k = next(i for i, it in enumerate(broken["items"]) if it[3].startswith("ld   sp"))
    broken["items"][k][3] = "ld   sp, $1F01"
    want("the check notices a changed row", len(check(broken)[1]) == 1)
    print("z80list: " + ("FAILED: " + "; ".join(bad) if bad else "OK"))
    if bad:
        print(text)
    return 1 if bad else 0


def main():
    if sys.argv[1:] == ["--test"]:
        return test()
    if sys.argv[1:2] == ["--check"]:
        n, bad = check(json.load(open(sys.argv[2])))
        print("\n".join(bad[:20] + ["%d rows, %d mismatches: %s" % (n, len(bad), "FAILED" if bad else "round trip OK")]))
        return 1 if bad else 0
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image_file")
    ap.add_argument("--image", type=int, help="which program (default: the one with the most code)")
    ap.add_argument("--labels")
    ap.add_argument("--main", help="listing of the 68000 side")
    ap.add_argument("--text")
    ap.add_argument("--json")
    a = ap.parse_args()
    labels = json.load(open(a.labels)).get("z80", []) if a.labels else []
    main_listing = None
    if a.main:
        import disasm
        main_listing = disasm.load_listing(a.main)
    if a.image_file.endswith(".json"):
        t = z80trace.load(a.image_file)
        n = a.image if a.image is not None else max(range(len(t["images"])), key=lambda i: len(t["images"][i]["ran"]))
        g = t["images"][n]
        p = Program(bytes.fromhex(g["mem"]), g, labels, main_listing)
    else:
        p = Program(open(a.image_file, "rb").read(), None, labels, main_listing)
    j = p.to_json()
    rows, bad = check(j)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(j, f, separators=(",", ":"))
    text = "\n".join(render(j)) + "\n"
    if a.text:
        with open(a.text, "w") as f:
            f.write(text)
    elif not a.json:
        print(text, end="")
    c = p.counts()
    print("%d bytes: code %d ran, %d reached, %d by entry or table, %d guessed; %d rows, round trip %s" % (
        p.size, c["ran"], c["reached"], c["flow"], c["guess"], rows, "OK" if not bad else "FAILED: " + "; ".join(bad[:5])), file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
