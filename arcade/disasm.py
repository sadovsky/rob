#!/usr/bin/env python3
"""The annotated listing of one processor of an arcade board, from its ROMs, a trace and a labels file.

    disasm.py dkong main --roms DIR [--trace dkong.trace.json] [--labels dkong.labels.json]
              --json out.json [--text out.txt]        # also assembles every row and compares with the ROM
    disasm.py --check out.json --roms DIR             # only that comparison
    disasm.py --listing out.json show 2C8F [-n 40]    # part of a listing
    disasm.py --test                                  # a made-up program through all of it
    disasm.py --listing out.json refs 6215            # who names this address, and who reached it in the trace

The marks are those of the other listings in this repository: blank ran, `+` a branch or call of code that
ran leads there, `.` reached from an entry or through a table, `?` a guess (decodes cleanly to an end and only
jumps to known code). Bytes read as data are never listed as code.

Labels: {"_meta": {"title", "notes": []}, "main": {"rom": {"2C8F": {"name", "comment", "pre": [], "data": "b"|"w"|"text",
"size": n, "row": n, "code": true, "plain": true}}, "ram": {"6203": {"name", "size", "comment"}}}, "sound": {...}}
"plain" is for an instruction whose word is a number, not an address.

Banks ("banks" in the machine file): the addresses of a listing get the number of the bank in front. An instruction
in a bank that names an address in the window means its own bank. One in the fixed part means the bank that the trace saw;
if it saw none, or more than one, "far": n in the labels says it, and without that the address stays a number.
"""
import argparse
import bisect
import importlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(1, os.path.join(HERE, "..", "sms"))
import machine  # noqa: E402

CPUS = {"z80": "z80", "mcs48": "mcs48", "6502": "m6502", "68000": "m68000", "mcs51": "mcs51",
        "6809": "m6809", "6309": "m6309", "6800": "m6800", "6801": "m6801", "6301": "m6301"}
RAN, REACH, FLOW, GUESS = 1, 2, 3, 4
UNKNOWN = 0xF00000           # in front of an address in a window of banks when nothing says which bank
TIER = {RAN: " ", REACH: "+", FLOW: ".", GUESS: "?"}
WORD = (("c", "called from"), ("j", "jumped to from"), ("t", "table entry at"), ("d", "dispatched from"),
        ("r", "read by"), ("i", "address loaded at"))


def opcode_table(spec, back=False):
    """256 bytes: what the processor sees for an opcode byte of the ROM, or the other way around."""
    t = machine.bit_table(spec["bits"])
    return bytes(t.index(v) for v in range(256)) if back else t


def opcode_bytes(first):
    """How many bytes of a Z80 instruction are fetched as opcodes; operands, and all after DD CB and FD CB, are not."""
    return 2 if first in (0xCB, 0xED, 0xDD, 0xFD) else 1


class Listing:
    def __init__(self, mac, cpu, mem, trace=None, labels=None):
        self.cpu, self.mem, self.tag = cpu, mem, cpu["tag"]
        self.core = importlib.import_module(CPUS[cpu["cpu"]])
        self.opcodes = None                     # some boards scramble the opcodes and nothing else
        if cpu.get("opcodes"):
            t = opcode_table(cpu["opcodes"])
            image = bytearray(mem.translate(t))
            for a in cpu["opcodes"].get("plain", []):
                image[int(a, 16)] = mem[int(a, 16)]
            self.opcodes = bytes(image)
        self.big = getattr(self.core, "BIG", False)
        self.longs68 = getattr(self.core, "LONGS", False)
        self.dp = [(int(lo, 16), int(hi, 16), int(v, 16)) for lo, hi, v in cpu.get("dp", [])]    # direct page of a 6809
        self.holes = [(int(lo, 16), int(hi, 16)) for lo, hi in cpu.get("holes", [])]             # places between the ROMs
        over = cpu.get("overlay")           # RAM under a ROM: the trace and this listing give its addresses a 1 in front
        self.under = int(over["size"], 16) if over else 0
        self.banks = cpu.get("banks")       # banks of ROM in a window: the number of the bank stands in front of their addresses
        if self.banks:
            self.win = int(self.banks["lo"], 16), int(self.banks["hi"], 16)
            self.holes += [(k * 0x10000 + (self.win[1] + 1 if k else 0x10000), (k + 1) * 0x10000 + self.win[0] - 1) for k in range(self.banks["count"] - 1)]
        self.labels = (labels or {}).get(self.tag, {})
        self.meta = (labels or {}).get("_meta", {})
        self.title = mac["title"]
        self.mirror = int(cpu.get("mirror", "FFFFFF"), 16)
        self.base = int(cpu.get("base", "0"), 16)   # where the ROM starts; RAM and registers lie below
        t = (trace or {}).get("cpus", {}).get(self.tag, {})
        self.frames = (trace or {}).get("frames", 0)
        n = len(mem)
        self.known = {}                         # instruction in the fixed part -> addresses in banks it was seen to reach
        if self.banks:
            for kind in ("edge", "rd"):
                for k, v in t.get(kind, {}).items():
                    if int(k, 16) > self.win[1]:
                        self.known.setdefault(int(k, 16), set()).update(b for b in v if self.win[0] <= b & 0xFFFF <= self.win[1])
        self.code = {}                          # address -> (Ins, tier)
        self.owner = [0] * n                    # 1 + start of the instruction that holds this byte
        self.isread = {}                        # data address -> set of readers
        self.refs = {}                          # address -> {kind: set of places}
        self.tables = {}                        # address of a word table -> number of words
        self.longs = {}                         # address of a long that holds an address in the ROM -> "c" code, "d" data
        self.clash = []
        ign = [(int(a, 16), int(b, 16)) for a, b in cpu.get("ignore_reads", [])]
        self.start = int(cpu.get("start", "0"), 16)     # end of the vectors of a 68000
        ran = sorted({a & self.mirror for a in t.get("ran", [])})
        self.mark(ran, RAN)
        self.touch = {}                         # RAM or register -> {"r": set, "w": set}
        ahead = getattr(self.core, "AHEAD", 1 if cpu["cpu"] == "6502" else 0)
        dummy = getattr(self.core, "DUMMY", ())
        adders = {int(k, 16) for k in cpu.get("checksums", [])}
        pairs = {}                              # words read by one instruction: two in a row may be a long
        for kind, out in (("rd", "r"), ("rw", "r"), ("wr", "w")):
            for k, v in t.get(kind, {}).items():
                pc = int(k, 16) & self.mirror
                if pc not in self.code or out == "r" and (getattr(self.code[pc][0], "mnem", None) in dummy or pc in adders):
                    continue
                size = self.code[pc][0].size
                for a in v:
                    if out == "r" and pc <= (a & self.mirror) < pc + size + ahead:
                        continue
                    b = a & self.mirror
                    if self.rom(b) and out == "r":
                        if self.longs68 and (self.owner[b] or b < self.start or self.code[pc][0].flow != "seq"):
                            # the next instruction fetched, a vector, or what stands at the other end of a branch
                            continue
                        self.isread.setdefault(b, set()).add(pc)
                        if kind == "rw":
                            self.isread.setdefault(b + 1, set()).add(pc)
                            pairs.setdefault(pc, set()).add(b)
                    elif not any(lo <= a <= hi for lo, hi in ign):
                        self.touch.setdefault(a, {}).setdefault(out, set()).add(pc)
        for k, v in t.get("edge", {}).items():
            a = int(k, 16) & self.mirror
            if a in self.code and self.code[a][0].flow in ("jphl", "callhl", "ret", "retc", "reti"):
                for b in v:
                    b &= self.mirror
                    ins = self.code[a][0]
                    if b in self.code and ins.flow in ("jphl", "callhl"):
                        self.ref(b, "d", a)
        self.follow([(s, REACH) for a in ran if a in self.code for s in self.succ(a)])   # code run from RAM is not in the ROM
        for k in cpu.get("entries", {}):
            self.follow([(int(k, 16), FLOW)])
        for a in range(0, self.start, 4):
            v = self.long(a)
            if a != 0 and self.start <= v < n:
                self.longs[a] = "c"
                self.ref(v, "t", a)
                self.follow([(v, FLOW)])
        for k, v in self.labels.get("rom", {}).items():
            if v.get("code"):
                self.follow([(int(k, 16), FLOW)])
            if v.get("data") == "w":
                a = int(k, 16)
                self.tables[a] = v.get("size", 2) // 2
                if v.get("targets", True):
                    self.table(a)
            if v.get("data") in ("lc", "ld"):   # a table of longs: addresses of code, or of data
                for a in range(int(k, 16), int(k, 16) + v.get("size", 4), 4):
                    self.pointer(a, v["data"][1])
        if self.longs68:
            self.find_longs(pairs)
        self.guess()
        self.collect()

    def rom(self, a):
        return self.base <= a < len(self.mem) and not any(lo <= a <= hi for lo, hi in self.holes)

    def ref(self, a, kind, src):
        self.refs.setdefault(a, {}).setdefault(kind, set()).add(src)

    def far(self, v, a):
        """The address in the listing for the 16-bit address `v` that stands at `a`."""
        if v is None or not self.banks or not self.win[0] <= v <= self.win[1]:
            return v
        if self.win[0] <= a & 0xFFFF <= self.win[1]:
            return a & 0xFF0000 | v
        k = self.labels.get("rom", {}).get("%04X" % a, {}).get("far")
        hit = {k << 16 | v} if k is not None else {b for b in self.known.get(a, ()) if b & 0xFFFF == v}
        return hit.pop() if len(hit) == 1 else UNKNOWN | v

    def decode(self, a):
        if self.banks:
            ins = self.core.decode(self.mem, a, a & 0xFFFF, *[v for lo, hi, v in self.dp if lo <= a <= hi][:1])
            if ins is not None:
                for k in ("target", "mem", "imm16", "val"):
                    setattr(ins, k, self.far(getattr(ins, k), a))
            return ins
        if self.opcodes is None:
            for lo, hi, v in self.dp:
                if lo <= a <= hi:
                    return self.core.decode(self.mem, a, a, v)
            return self.core.decode(self.mem, a, a)
        b = bytearray(self.mem[a:a + 8])
        n = opcode_bytes(self.opcodes[a])
        b[:n] = self.opcodes[a:a + n]
        return self.core.decode(bytes(b), 0, a)

    def put(self, a, tier):
        """Make the instruction at `a` code. None if it cannot be."""
        if not self.rom(a):
            return None
        if a in self.code:
            return self.code[a][0]
        ins = self.decode(a)
        if ins is None or ins.flow == "odd":
            return None
        span = range(a, a + ins.size)
        if any(self.owner[b] for b in span) or (tier != RAN and not (self.longs68 and tier == REACH) and any(b in self.isread for b in span)):
            self.clash.append((a, tier))
            return None
        self.code[a] = (ins, tier)
        for b in span:
            self.owner[b] = a + 1
        return ins

    def mark(self, ran, tier):
        for a in ran:
            self.put(a, tier)

    def succ(self, a):
        """Where control can go from the instruction at `a`, tables after the call included."""
        ins = self.code[a][0]
        out = []
        nxt = a + ins.size
        special = self.cpu.get("inline", {}).get("%04X" % ins.target) if ins.target is not None and ins.flow in ("call", "rst") else None
        if ins.target is not None:
            out.append(ins.target & self.mirror)
        if special == "jumptable":
            if nxt not in self.tables:
                self.tables[nxt] = self.measure(nxt)
            out += self.table(nxt)
        elif isinstance(special, int):          # so many bytes of data behind the call, which the routine skips
            out.append(nxt + special)
        elif ins.flow not in self.core.ENDS:
            out.append(nxt)
        return out

    def word(self, a):
        return self.far(self.mem[a] << 8 | self.mem[a + 1] if self.big else self.mem[a] | self.mem[a + 1] << 8, a)

    def long(self, a):
        return int.from_bytes(self.mem[a:a + 4], "big")

    def pointer(self, a, kind):
        v = self.long(a)
        self.longs[a] = kind
        if self.start <= v < len(self.mem):
            if kind == "c":
                self.follow([(v, FLOW)])
                if v not in self.code:
                    return
            self.ref(v, "t", a)

    def runs(self, a, count=3):
        """Does code that makes sense start at `a`: known, or some instructions in a row."""
        if a & 1 or a in self.code:
            return a in self.code
        for _ in range(count):
            if a + 1 >= len(self.mem) or self.owner[a] or a in self.isread:
                return a in self.code
            ins = self.decode(a)
            if ins is None or ins.flow == "odd":
                return False
            if ins.flow in self.core.ENDS:
                return True
            a += ins.size
        return True

    def find_longs(self, pairs):
        """Longs in the ROM that hold addresses: read as one long in the trace, and the target ran or was read.
        A table of code addresses is followed to both sides as long as its entries still lead to code."""
        n = len(self.mem)
        seen = {a for s in pairs.values() for a in s if a + 2 in s and a + 3 < n and not self.owner[a] and not self.owner[a + 2]}
        ok = {}
        for a in sorted(seen):
            v = self.long(a)
            if self.start <= v < n and a - 2 not in ok:
                if v in self.code:
                    ok[a] = "c"
                elif v in self.isread and not v & 1:
                    ok[a] = "d"
        for a, k in sorted(ok.items()):
            self.pointer(a, k)
        for a, k in sorted(ok.items()):
            for step in (4, -4) if k == "c" else ():
                b = a + step
                while self.start <= b < n - 3 and b not in self.longs and not any(self.owner[b:b + 4]) and b not in self.isread:
                    v = self.long(b)
                    if not self.start <= v < n or not self.runs(v):
                        break
                    self.pointer(b, "c")
                    b += step

    def measure(self, a):
        """Number of words of a jump table without a count: it ends where known code or its first target starts."""
        n, stop = 0, len(self.mem)
        while a + 2 * n + 1 < stop and not self.owner[a + 2 * n] and not self.owner[a + 2 * n + 1]:
            w = self.word(a + 2 * n)
            if w >= len(self.mem) or (w and w < max(8, self.base)) or self.banks and w and not self.rom(w):
                break
            if w > a:
                stop = min(stop, w)
            n += 1
        return n

    def table(self, a):
        out = []
        for i in range(self.tables[a]):
            w = self.word(a + 2 * i)
            if w and self.base <= w < len(self.mem):
                self.ref(w, "t", a + 2 * i)
                out.append(w)
        return out

    def follow(self, todo):
        todo = list(todo)
        while todo:
            a, tier = todo.pop()
            if a in self.code:
                continue
            if self.put(a, tier):
                todo += [(s, tier) for s in self.succ(a)]

    def guess(self):
        """Stretches nobody reached that decode cleanly to an end and only jump to known code. In the program of a 6309
        that has so far used nothing of its own, a stretch with an instruction that the 6809 lacks is data."""
        n, a = len(self.mem), self.base
        old = None
        if self.cpu["cpu"] == "6309":
            import m6809
            same = lambda x, i: (lambda k: k is not None and k.size == i.size and k.mnem == i.mnem)(m6809.decode(self.mem, x, x & 0xFFFF))
            if all(same(x, i) for x, (i, tier) in self.code.items() if tier in (RAN, REACH)):
                old = same
        taken = bytearray(n)
        for t, c in [(t, 2 * c) for t, c in self.tables.items()] + [(t, 4) for t in self.longs] + \
                [(int(k, 16), v.get("size", 1)) for k, v in self.labels.get("rom", {}).items() if v.get("data")]:
            taken[t:t + c] = b"\1" * len(taken[t:t + c])
        for lo, hi in self.holes if self.banks else ():
            taken[lo:hi + 1] = b"\1" * (hi + 1 - lo)
        while a < n:
            if self.owner[a] or a in self.isread or taken[a]:
                a += 1
                continue
            if a and not self.owner[a - 1]:     # only right behind code
                a += 1
                continue
            b, run, ok = a, [], False
            while b < n and len(run) < 200:
                ins = self.decode(b)
                if ins is None or ins.flow == "odd" or old and not old(b, ins) or any(self.owner[x] or x in self.isread for x in range(b, min(n, b + ins.size))):
                    break
                run.append((b, ins))
                b += ins.size
                if ins.flow in self.core.ENDS:
                    ok = True
                    break
            starts = {x for x, _ in run}
            if ok and len(run) > 2 and len({self.mem[x] for x, _ in run}) > 2 and \
                    all(i.target is None or i.target & self.mirror in self.code or i.target in starts for _, i in run):
                for x, _ in run:
                    self.put(x, GUESS)
                a = b
            else:
                a += 1

    def collect(self):
        """Names: the labels file, then the entries, then one for every place something refers to."""
        n = len(self.mem)
        for a in sorted(self.code):
            ins, tier = self.code[a]
            if ins.target is not None and ins.target & self.mirror < n:
                self.ref(ins.target & self.mirror, "c" if ins.flow in ("call", "callc", "rst") else "j", a)
            for m, rw in ins.refs if hasattr(ins, "refs") else [(ins.mem, ins.rw)] if ins.mem is not None else []:
                if self.under and m < self.under and rw in ("w", "m"):
                    m += 0x10000
                if self.banks and m >= UNKNOWN:
                    continue
                if self.rom(m):
                    self.ref(m, "r", a)
                else:
                    for k in {"m": "rw", "p": ""}.get(rw, rw or "r"):
                        self.touch.setdefault(m, {}).setdefault(k, set()).add(a)
            if ins.imm16 is not None and self.rom(ins.imm16) and not self.labels.get("rom", {}).get("%04X" % a, {}).get("plain") and (ins.imm16 in self.isread or ins.imm16 in self.code and ins.imm16 > 0x100 and
                                                          tier != GUESS and "%04X" % ins.imm16 in self.labels.get("rom", {})):
                if ins.imm16 >= self.start and (not self.owner[ins.imm16] or ins.imm16 in self.code):
                    self.ref(ins.imm16, "i", a)
        self.names = {}
        for k, v in self.cpu.get("entries", {}).items():
            self.names[int(k, 16)] = v
        for k, v in self.labels.get("rom", {}).items():
            if v.get("name"):
                self.names[int(k, 16)] = v["name"]
        for a, k in self.refs.items():
            if a in self.names or not self.rom(a) or (self.owner[a] and a not in self.code):
                continue
            self.names[a] = ("sub_%04X" if "c" in k else "loc_%04X" if a in self.code else "dat_%04X") % a
        lost = [k for k in self.labels.get("rom", {}) if int(k, 16) >= n or self.owner[int(k, 16)] and int(k, 16) not in self.code]
        if lost:
            print("labels inside an instruction or outside the ROM: " + ", ".join(lost))
        self.ram = {int(k, 16): v for k, v in self.labels.get("ram", {}).items()}
        self.ramstart = sorted(self.ram)
        self.hw = {int(k, 16): v for k, v in self.cpu.get("hw", {}).items()}
        dup = {}
        for a, x in self.names.items():
            dup.setdefault(x, []).append(a)
        for a, v in self.ram.items():
            dup.setdefault(v["name"], []).append(a)
        bad = {x: v for x, v in dup.items() if len(v) > 1}
        if bad:
            raise SystemExit("names used twice: %s" % {x: ["%04X" % a for a in v] for x, v in bad.items()})

    def sym(self, v, kind, rw=None):
        if kind in "tv":
            return self.names.get(v & self.mirror)
        if v in self.hw:
            h = self.hw[v]
            return h if isinstance(h, str) else h.get(rw or "w")
        if self.under and v < self.under and kind == "m" and rw in ("w", "m"):
            v += 0x10000
        if self.rom(v):
            if kind == "m" or v in self.refs and "i" in self.refs[v] or "%04X" % v in self.labels.get("rom", {}):
                return self.names.get(v)
            return None
        i = bisect.bisect_right(self.ramstart, v) - 1
        if i >= 0:
            b = self.ramstart[i]
            if v < b + self.ram[b].get("size", 1):
                return self.ram[b]["name"] + ("+%d" % (v - b) if v > b else "")
        return None

    def decoded(self, chunk):
        cs = self.cpu.get("charset")
        if not cs:
            return ""
        f = int(cs["from"], 16)
        return "".join(cs["chars"][b - f] if 0 <= b - f < len(cs["chars"]) else "~" for b in chunk)

    def build(self):
        items, a, n = [], self.base, len(self.mem)
        lab = self.labels.get("rom", {})
        forced = {int(k, 16): v for k, v in lab.items() if v.get("data")}
        places = sorted(forced)
        words = {}
        for t, c in self.tables.items():
            for i in range(c):
                words[t + 2 * i] = True
        longs = {a: k for a, k in self.longs.items() if not any(self.owner[a:a + 4])}
        words.update({a: True for a in longs})
        while a < n:
            note = lab.get("%04X" % a, {}).get("comment", "")
            hole = next((hi for lo, hi in self.holes if lo <= a <= hi), None)
            if hole is not None:
                items.append([a, hole + 1 - a, "h", "ds   %d, $00" % (hole + 1 - a), "no ROM here"])
                a = hole + 1
                continue
            if a in self.code:
                ins, tier = self.code[a]
                plain = lab.get("%04X" % a, {}).get("plain")
                text = ins.text(lambda v, k: None if plain and k == "w" else self.sym(v, k, ins.rw))
                if not note and ins.mem is not None and self.ram.get(ins.mem, {}).get("brief"):
                    note = self.ram[ins.mem]["brief"]
                items.append([a, ins.size, "c" + TIER[tier], text, note])
                a += ins.size
                continue
            if a in longs:
                v = self.long(a)
                name = self.names.get(v) if v < n and (v in self.code or not self.owner[v]) else None
                items.append([a, 4, "w" if a in self.isread or a < self.start else "-", "dl   " + (name or "$%08X" % v), note])
                a += 4
                continue
            if a in words and not self.owner[a] and not self.owner[a + 1]:
                w = self.word(a)
                items.append([a, 2, "w", "dw   " + (w and w in self.code and self.names.get(w) or "$%04X" % (w & 0xFFFF if self.banks else w)), note])
                a += 2
                continue
            i = bisect.bisect_right(places, a) - 1
            f = places[i] if i >= 0 and a < places[i] + forced[places[i]].get("size", 1) else None
            end = f + forced[f].get("size", 1) if f is not None else n
            row = forced[f].get("row", 16) if f is not None else 16
            b = a
            while b < end and self.rom(b) and b - a < row and not self.owner[b] and \
                    (b == a or b not in words and not (b in self.names or "%04X" % b in lab or f is None and b in forced)):
                b += 1
            chunk = self.mem[a:b]
            if f is None and len(set(chunk)) == 1 and not (b in self.names):
                while b < n and self.rom(b) and not self.owner[b] and b not in words and b not in self.names and self.mem[b] == chunk[0] and b not in forced:
                    b += 1
            if b - a > 16 and len(set(self.mem[a:b])) == 1:
                text = "ds   %d, $%02X" % (b - a, chunk[0])
            else:
                text = "db   " + ", ".join("$%02X" % x for x in chunk)
                if f is not None and forced[f]["data"] == "text":
                    note = (note + "  " if note else "") + '"%s"' % self.decoded(chunk)
            seen = sum(x in self.isread for x in range(a, b))
            items.append([a, b - a, "d" if seen else "-", text, note])
            a = b
        code = {k: sum(i.size for i, t in self.code.values() if t == v) for k, v in
                (("ran", RAN), ("reached", REACH), ("table", FLOW), ("guess", GUESS))}
        unseen = sum(s for _, s, k, _, _ in items if k == "-")
        pre = {}
        for x in sorted(self.names):
            if self.refs.get(x):
                r = self.refs[x]
                lines = []
                for k, w in WORD:
                    if k in r:
                        s = sorted(r[k])
                        lines.append("; %s %s%s" % (w, ", ".join("%04X" % q for q in s[:8]), " and %d more" % (len(s) - 8) if len(s) > 8 else ""))
                pre["%04X" % x] = lines
        for k, v in lab.items():
            if v.get("pre"):
                pre[k] = ["; " + s if s else ";" for s in v["pre"]] + pre.get(k, [])
        ram = []
        for x in sorted(set(self.touch) | set(self.ram)):
            i = bisect.bisect_right(self.ramstart, x) - 1
            base = self.ramstart[i] if i >= 0 and x < self.ramstart[i] + self.ram[self.ramstart[i]].get("size", 1) else None
            if base is not None and base != x:
                continue
            t = {"r": set(), "w": set()}
            for y in range(x, x + (self.ram[x].get("size", 1) if x in self.ram else 1)):
                for k, s in self.touch.get(y, {}).items():
                    t[k] |= s
            h = self.hw.get(x)
            nm = self.ram[x]["name"] if x in self.ram else h if isinstance(h, str) else "/".join(h.values()) if h else ""
            ram.append(["%04X" % x, nm, self.ram.get(x, {}).get("size", 1), self.ram.get(x, {}).get("comment", ""),
                        ["%04X" % q for q in sorted(t["r"])], ["%04X" % q for q in sorted(t["w"])]])
        extra = {"opcodes": self.cpu["opcodes"]} if self.cpu.get("opcodes") else {}
        return {"_meta": {**extra, "title": self.title, "processor": self.tag, "cpu": self.cpu["cpu"], "machine": self.meta.get("machine", ""),
                          "size": n - self.base - sum(hi + 1 - lo for lo, hi in self.holes), "base": self.base, "frames": self.frames, "code_bytes": code, "data_read": sum(x in self.isread for x in range(n)),
                          "never_seen": unseen, "mirror": self.cpu.get("mirror"), "map": self.cpu.get("map", []),
                          "notes": self.meta.get("notes", []) + self.labels.get("notes", [])},
                "hw": self.cpu.get("hw", {}), "names": {"%04X" % a: x for a, x in sorted(self.names.items())},
                "pre": pre, "items": items, "ram": ram}


def row_bytes(core, kind, text, at, resolve):
    if kind[0] == "c":
        return core.assemble(text, at, resolve)
    op, _, rest = text.partition(" ")
    rest = rest.strip()
    if op == "ds":
        k, v = rest.split(",")
        return bytes([int(v.strip()[1:], 16)]) * int(k)
    if op == "db":
        return bytes(int(x.strip()[1:], 16) for x in rest.split(","))
    if op == "dw":
        return (int(rest[1:], 16) if rest[0] == "$" else resolve(rest) & 0xFFFF).to_bytes(2, "big" if getattr(core, "BIG", False) else "little")
    if op == "dl":
        return (int(rest[1:], 16) if rest[0] == "$" else resolve(rest)).to_bytes(4, "big")
    raise ValueError("unknown row %r" % op)


def check(j, mem):
    """(rows, problems): is every row the bytes of the ROM, and is nothing left out?"""
    core = importlib.import_module(CPUS[j["_meta"]["cpu"]])
    sym = {n: int(a, 16) for a, n in j["names"].items()}
    for a, n in j["hw"].items():
        for x in ([n] if isinstance(n, str) else n.values()):
            sym[x] = int(a, 16)
    for r in j["ram"]:
        if r[1] and "/" not in r[1]:
            sym[r[1]] = int(r[0], 16)

    def resolve(x):
        b, plus, k = x.partition("+")
        return sym[b] + (int(k) if plus else 0) if b in sym else None
    pos, bad = j["_meta"].get("base", 0), []
    spec = j["_meta"].get("opcodes")
    back = opcode_table(spec, True) if spec else None
    plain = {int(a, 16) for a in spec.get("plain", [])} if spec else ()
    for a, size, kind, text, _ in j["items"]:
        if a != pos:
            bad.append("%04X: rows do not join (expected %04X)" % (a, pos))
        try:
            got = row_bytes(core, kind, text, a, resolve)
        except (ValueError, TypeError) as e:
            got = b""
            bad.append("%04X: %r: %s" % (a, text, e))
        if spec and kind[0] == "c" and got:      # scramble the opcodes again
            n = opcode_bytes(got[0])
            got = bytes(back[x] if i < n and a + i not in plain else x for i, x in enumerate(got))
        if got != mem[a:a + size]:
            bad.append("%04X: %r gives %s, the ROM has %s" % (a, text, got.hex(), mem[a:a + size].hex()))
        pos = a + size
    if pos != len(mem):
        bad.append("the listing ends at %04X, the ROM at %04X" % (pos, len(mem)))
    return len(j["items"]), bad


def render(j, mem, lo=0, hi=1 << 30):
    m, c, out = j["_meta"], j["_meta"]["code_bytes"], []
    if lo == 0:
        out += ["; %s, processor %s (%s)" % (m["title"], m["processor"], m["cpu"])] + ["; " + n for n in m["notes"]]
        out += ["; second column: blank = seen running, + = reached from code that ran, . = reached from an entry or a table,",
                ";                ? = GUESS (decodes cleanly, but never seen and nothing known leads there)",
                "; data rows: a - in that column means no byte of the row was read in the trace",
                "; code bytes: %d ran, %d reached, %d by entry or table, %d guessed; %d data bytes were read, %d are in rows nobody read"
                % (c["ran"], c["reached"], c["table"], c["guess"], m["data_read"], m["never_seen"])]
        out += ["; %s-%s %s" % tuple(x) for x in m["map"]]
        if m.get("opcodes"):
            out.append("; the opcodes of this ROM are scrambled: the bytes are shown as in the ROM, the text is what the processor sees")
        out.append("")
        if j["ram"]:
            out.append("; ---- memory and registers: address, name, size, read by, written by ----")
            for a, nm, size, note, r, w in j["ram"]:
                who = " ".join(x + ":" + ",".join(y[:5]) + ("+%d" % (len(y) - 5) if len(y) > 5 else "") for x, y in (("r", r), ("w", w)) if y)
                if nm or note:
                    out.append("; %s %-22s %3d  %s%s" % (a, nm, size, note + "  " if note else "", "[" + who + "]" if who else ""))
            out.append("")
    for a, size, kind, text, comment in j["items"]:
        if not lo <= a < hi:
            continue
        key = "%04X" % a
        if key in j["names"] or key in j["pre"]:
            if not re.match(r"(loc|dat)_", j["names"].get(key, "loc_")):
                out.append("")
            out += j["pre"].get(key, [])
            if key in j["names"]:
                out.append(j["names"][key] + ":")
        line = "%s %s %-9s %s" % (key, kind[1] if kind[0] == "c" else "-" if kind == "-" else " ",
                                 mem[a:a + size].hex() if kind[0] == "c" else "", text)
        out.append("%-52s ; %s" % (line, comment) if comment else line.rstrip())
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("machine", nargs="?")
    ap.add_argument("tag", nargs="?")
    ap.add_argument("--roms")
    ap.add_argument("--trace")
    ap.add_argument("--labels")
    ap.add_argument("--json")
    ap.add_argument("--text")
    ap.add_argument("--check")
    a = ap.parse_args()
    mac, cpu, mem = machine.open_cpu(a.machine, a.tag, a.roms)
    if a.check:
        j = json.load(open(a.check))
    else:
        li = Listing(mac, cpu, mem, json.load(open(a.trace)) if a.trace else None, json.load(open(a.labels)) if a.labels else None)
        j = li.build()
        for x, t in li.clash[:10]:
            print("not listed as code, in conflict with other code or with data that was read: %04X (%s)" % (x, TIER[t]))
        if a.json:
            json.dump(j, open(a.json, "w"), separators=(",", ":"))
        if a.text:
            open(a.text, "w").write("\n".join(render(j, mem)) + "\n")
        print(j["_meta"]["code_bytes"], "data read", j["_meta"]["data_read"], "in rows never read", j["_meta"]["never_seen"])
    rows, bad = check(j, mem)
    print("\n".join(bad[:20] + ["%d rows, %d mismatches: %s" % (rows, len(bad), "FAILED" if bad else "round trip OK")]))
    return 1 if bad else 0


def test():
    """A made-up Z80 program: a jump table behind a call, a table read in the trace, a guess, names, the round trip."""
    z = [0xC3, 0x10, 0x00] + [0] * 13
    z += [0x3A, 0x00, 0x60, 0xCD, 0x30, 0x00, 0x1A, 0x00, 0x1E, 0x00]                    # 0010 ld a,(6000) / call 0030 / dw 001A, 001E
    z += [0x21, 0x28, 0x00, 0x7E, 0xC9, 0x00, 0xC9, 0x00]                                # 001A ld hl,0028 / ld a,(hl) / ret
    z = z[:0x1E] + [0x3C, 0xC9] + [0x04, 0x0C, 0x14, 0xC9] + [0xFF] * 4 + [1, 2, 3, 4] + [0xFF] * 4 + [0xE1, 0xE9]
    mem = bytes(z)
    mac = {"title": "test"}
    cpu = {"tag": "main", "cpu": "z80", "entries": {"0000": "Reset"}, "inline": {"0030": "jumptable"}, "hw": {"7000": {"r": "In", "w": "Out"}}}
    trace = {"frames": 1, "cpus": {"main": {"ran": [0, 0x10, 0x13, 0x30, 0x31, 0x1A, 0x1D, 0x1E], "rd": {"001D": [0x28, 0x29], "0010": [0x11, 0x12, 0x6000]},
                                            "edge": {"0031": [0x1A]}}}}
    lab = {"main": {"rom": {"001A": {"name": "First", "comment": "x"}}, "ram": {"6000": {"name": "Number", "size": 2}}}}
    j = Listing(mac, cpu, mem, trace, lab).build()
    rows, bad = check(j, mem)
    text = "\n".join(render(j, mem))
    assert not bad, bad
    for want in ("ld   a, (Number)", "dw   First", "dw   loc_001E", "ld   hl, dat_0028", "0020 ? 04", "001E   3c", "001F + c9"):
        assert want in text, want + "\n" + text
    broken = json.loads(json.dumps(j))
    next(r for r in broken["items"] if r[0] == 0x1E)[3] = "dec  a"
    assert check(broken, mem)[1], "a wrong row was not noticed"
    print("disasm: test OK (%d rows)" % rows)
    spec = {"bits": "32147650", "plain": ["0000"]}
    back = opcode_table(spec, True)
    plain = bytes.fromhex("F3 DD21 0160 DDCB05C6 CB3F ED44 3A1200 C9 5A5A")
    z = bytearray(plain)
    for a in (1, 2, 5, 6, 9, 10, 11, 12, 13, 16):
        z[a] = back[z[a]]
    j = Listing(mac, {"tag": "main", "cpu": "z80", "opcodes": spec, "entries": {"0000": "Reset"}}, bytes(z), None, None).build()
    rows, bad = check(j, bytes(z))
    assert not bad and [r[3] for r in j["items"]][:3] == ["di", "ld   ix, $6001", "set  0, (ix+$05)"], (bad, j["items"])
    print("disasm: scrambled opcodes test OK (%d rows)" % rows)
    half = bytes.fromhex("C31100") + bytes(13) + bytes.fromhex("00C9FFFF")       # a table word whose second byte is an instruction that ran
    j = Listing(mac, {"tag": "main", "cpu": "z80", "entries": {"0000": "Reset"}}, half, {"frames": 1, "cpus": {"main": {"ran": [0, 0x11]}}},
                {"main": {"rom": {"0010": {"data": "w", "size": 2}}}}).build()
    rows, bad = check(j, half)
    assert not bad and [r[1] for r in j["items"] if r[0] in (0x10, 0x11)] == [1, 1], (bad, j["items"])
    print("disasm: half a word test OK (%d rows)" % rows)


def test68():
    """A made-up 68000 program: vectors, a table of routines read as longs, the read-ahead after a branch."""
    z = bytearray(0x440)
    z[0:8] = bytes.fromhex("00FFFF0000000400")
    z[0x400:0x41C] = bytes.fromhex("41FA0016" "3038C000" "20700000" "4ED0" "4E75" "4E71" "67FA" "4E75" "4E71")
    z[0x418:0x424] = bytes.fromhex("00000424" "0000042C" "00000430")      # three entries, the trace saw the middle one
    z[0x424:0x434] = bytes.fromhex("70014E75" "FFFFFFFF" "70024E75" "70034E75")
    mem = bytes(z)
    trace = {"frames": 1, "cpus": {"main": {"ran": [0x400, 0x404, 0x408, 0x40C, 0x42C, 0x42E], "rw": {"0408": [0x41C, 0x41E], "0404": [0xFFC000], "042E": [0x430]}}}}
    lab = {"main": {"ram": {"FFC000": {"name": "State"}}}}
    j = Listing({"title": "test"}, {"tag": "main", "cpu": "68000", "start": "400"}, mem, trace, lab).build()
    rows, bad = check(j, mem)
    text = "\n".join(render(j, mem))
    assert not bad, bad
    for want in ("move.w  (State).w,d0", "dl   loc_0424", "dl   loc_042C", "dl   loc_0430", "0430 . 7003"):
        assert want in text, want + "\n" + text
    print("disasm: 68000 test OK (%d rows)" % rows)


def test6809():
    """A made-up 6809 program: direct page, data that a call skips, a place without ROM, RAM under the ROM, a dummy read, a ROM sum."""
    z = bytearray(b"\xFF" * 0x50)
    z[0:0x10] = bytes.fromhex("BD0020" "1234" "9610" "B70030" "3602" "A684" "20FE")
    z[0x40:0x48] = bytes(8)
    z[0x20:0x26] = bytes.fromhex("3262" "AB84" "39" "FF")
    mem = bytes(z)
    cpu = {"tag": "main", "cpu": "6809", "entries": {"0000": "Reset"}, "inline": {"0020": 2}, "dp": [["0", "4F", "9C"]], "holes": [["40", "47"]],
           "overlay": {"lo": "C900", "hi": "C9FF", "bit": 0, "size": "50"}, "checksums": ["0022"]}
    trace = {"frames": 1, "cpus": {"main": {"ran": [0, 5, 7, 0xA, 0xC, 0xE, 0x20, 0x22, 0x24], "rd": {"000A": [0x31], "0022": [0x32], "000C": [0x33]}, "wr": {"0007": [0x10030]}}}}
    lab = {"main": {"ram": {"9C10": {"name": "Wave"}, "10030": {"name": "Dot"}}}}
    j = Listing({"title": "test"}, cpu, mem, trace, lab).build()
    rows, bad = check(j, mem)
    text = "\n".join(render(j, mem))
    assert not bad, bad
    for want in ("db   $12, $34", "lda   <Wave", "sta   Dot", "no ROM here"):
        assert want in text, want + "\n" + text
    assert j["_meta"]["data_read"] == 1, "only the lda at 000C reads data"
    print("disasm: 6809 test OK (%d rows)" % rows)


def testbanks():
    """A made-up 6309 program with two banks: a call the trace saw, one it didn't, one that a label settles, a bank that reads itself."""
    rom = bytearray(b"\xFF" * 0xC000)
    rom[0x0020:0x0023] = bytes.fromhex("1F1039")                                # bank 0, 6020: tfr x,d / rts
    rom[0x2010:0x2014] = bytes.fromhex("B6603039")                              # bank 1, 6010: lda $6030 / rts
    rom[0x2030] = 0x55
    rom[0x4000:0x4014] = bytes.fromhex("8601B77000" "BD6010" "BD6020" "BD6020" "20FE" "A1CE4F39")     # 8000; 8010 would be cmpa w,u / clra / rts
    spec = {"lo": "6000", "hi": "7FFF", "reg": "7000", "mask": "0F", "count": 2, "fixed": ["8000", "4000"]}
    mem = machine.banked(spec, bytes(rom))
    cpu = {"tag": "main", "cpu": "6309", "base": "6000", "entries": {"8000": "Reset"}, "banks": spec}
    trace = {"frames": 1, "cpus": {"main": {"ran": [0x8000, 0x8002, 0x8005, 0x8008, 0x16010, 0x16013], "rd": {"16010": [0x16030]}, "edge": {"8005": [0x16010]}}}}
    lab = {"main": {"rom": {"8008": {"far": 0}, "16030": {"name": "Own"}}}}
    j = Listing({"title": "test"}, cpu, mem, trace, lab).build()
    rows, bad = check(j, mem)
    text = "\n".join(render(j, mem))
    assert not bad, bad
    for want in ("16010   b66030", "lda   Own", "jsr   sub_16010", "jsr   sub_6020", "jsr   $6020", "6020 + 1f10"):
        assert want in text, want + "\n" + text
    assert "no ROM here" in text
    assert "w,u" not in text, "a guess with an instruction of the 6309 in a program that uses none"
    print("disasm: banks test OK (%d rows)" % rows)


def query():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listing")
    ap.add_argument("--roms")
    ap.add_argument("cmd", choices=("show", "refs"))
    ap.add_argument("where")
    ap.add_argument("-n", type=int, default=40)
    a = ap.parse_args()
    j = json.load(open(a.listing))
    x = next((int(k, 16) for k, v in j["names"].items() if v == a.where), None)
    x = int(a.where, 16) if x is None else x
    if a.cmd == "refs":
        key = "%04X" % x
        print("\n".join(j["pre"].get(key, [])))
        print("\n".join(str(r) for r in j["ram"] if r[0] == key))
        return
    n = 0
    for at, _, kind, text, note in j["items"]:
        if at >= x and n < a.n:
            n += 1
            k = "%04X" % at
            if k in j["names"]:
                print(j["names"][k] + ":")
            print(k, kind[-1], text, "; " + note if note else "")


if __name__ == "__main__":
    sys.exit((test() or test68() or test6809() or testbanks()) if sys.argv[1:] == ["--test"] else query() if "--listing" in sys.argv else main())
