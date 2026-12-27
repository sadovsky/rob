#!/usr/bin/env python3
"""The execution trace of a SNES game: what snes9x.py's tracer saw, as a file that grows.

    trace.py game.trace.json                     # what it holds
    trace.py game.trace.json --cdl out.cdl       # the same in Mesen's code/data log format (for cdl.py)
    trace.py a.trace.json --merge b.trace.json   # add b to a

A trace file is JSON; positions are ROM file offsets (no copier header), instructions and
readers are bus addresses with work RAM folded onto $7E0000:

    size, sha1   of the ROM image it belongs to
    frames       video frames played to make it
    ins          [[offset, flags, data bank, direct page], ...] one per instruction that ran:
                 flags 1 M (8-bit accumulator), 2 X (8-bit index), 4 emulation mode, 8 entered by
                 a call or interrupt, 16 by a jump or taken branch, 32 by a computed jump,
                 64 / 128 / 256 it also ran with other widths / data bank / direct page
    data         [[offset, length, reader, flags], ...] runs of bytes read as data: flags 1 DMA
                 source, 2 HDMA table, 4 sent to the sound CPU, 8 a code pointer read by an
                 indirect jump; reader is the first instruction that read them
    words        [[offset, count], ...] 16-bit reads starting at offset, offset + 2, ...
    edges        [[from, to, kind], ...] 1 computed jump, 2 computed call, 3 RTS and 4 RTL to
                 somewhere no call stands before, 5 interrupt entry (from is null)
    dmas         [[source, bytes, B-bus register, step, instruction], ...]
    ram          [[address, bytes as hex, flags as hex], ...] code that ran from work RAM
    executed     [instructions executed, of them in banks below $80]
"""
import argparse
import array
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# flags of an instruction
M8, X8, EMU, SUB, JUMP, TARGET, MXVAR, DBVAR, DVAR = (1 << i for i in range(9))
# flags of a data byte
DMA, HDMA, SPC, PTR, WORD, READ = 1, 2, 4, 8, 16, 128
K_JMP, K_CALL, K_RTS, K_RTL, K_INT = 1, 2, 3, 4, 5
NONE, R_INT, R_HDMA = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
RAMOP, RAMARG, RAMX8, RAMM8, RAMVAR = 1, 2, 16, 32, 128
_REACH = SUB | JUMP | TARGET | MXVAR | DBVAR | DVAR


class Trace:
    def __init__(self, size, sha1=None):
        self.size = size
        self.sha1 = sha1
        self.frames = 0
        self.ins = {}                          # offset -> [flags, data bank, direct page]
        self.dfl = bytearray(size)             # data flags per byte
        self.reader = array.array("I", [NONE]) * size
        self.edges = {}                        # (from, to) -> kind
        self.dmas = {}                         # (source, bytes) -> (register, step, instruction)
        self.ram = {}                          # work RAM address -> (byte, flags)
        self.executed = [0, 0]

    # ---- from a running core ---------------------------------------------
    @classmethod
    def from_core(cls, core):
        t = cls(core.romsize, hashlib.sha1(core.rom).hexdigest())
        ar = core.arrays()
        cdl, ext, var, db = ar["cdl"], ar["ext"], ar["var"], ar["db"]
        dp = array.array("H", ar["dp"])
        rd = array.array("I", ar["reader"])
        for m in re.finditer(rb"[\x01-\xff]+", ext):
            for o in range(m.start(), m.end()):
                e, c = ext[o], cdl[o]
                if e & 1:
                    v = var[o]
                    t.ins[o] = [(M8 if c & 32 else 0) | (X8 if c & 16 else 0) | (EMU if e & 2 else 0) | (SUB if c & 8 else 0) |
                                (JUMP if c & 4 else 0) | (TARGET if e & 64 else 0) | (MXVAR if v & 1 else 0) |
                                (DBVAR if v & 2 else 0) | (DVAR if v & 4 else 0), db[o], dp[o]]
        dfl, reader = t.dfl, t.reader
        for m in re.finditer(rb"[\x02\x03\x06\x07\x0a\x0b\x0e\x0f\x12\x13\x16\x17\x1a\x1b\x1e\x1f"
                             rb"\x22\x23\x26\x27\x2a\x2b\x2e\x2f\x32\x33\x36\x37\x3a\x3b\x3e\x3f]+", cdl):
            for o in range(m.start(), m.end()):
                e = ext[o]
                dfl[o] = READ | (DMA if e & 4 else 0) | (HDMA if e & 8 else 0) | (SPC if e & 16 else 0) | (PTR if e & 32 else 0) | \
                    (WORD if e & 128 else 0)
                reader[o] = rd[o]
        t.edges = {(f, to): k for f, to, k in core.edges()}
        t.dmas = {(s, n): (reg, step, pc) for s, n, reg, step, pc in core.dmas()}
        t.ram = core.ram_code()
        tot = core.totals()
        t.executed = [tot[0], tot[1]]
        return t

    # ---- merging ---------------------------------------------------------
    def merge(self, other):
        if other.size != self.size or (self.sha1 and other.sha1 and self.sha1 != other.sha1):
            raise ValueError("the traces are of different ROM images")
        self.sha1 = self.sha1 or other.sha1
        for o, (f, db, dp) in other.ins.items():
            mine = self.ins.get(o)
            if mine is None:
                self.ins[o] = [f, db, dp]
                continue
            mine[0] |= f & _REACH
            if (mine[0] ^ f) & (M8 | X8):
                mine[0] |= MXVAR
            if mine[1] != db:
                mine[0] |= DBVAR
            if mine[2] != dp:
                mine[0] |= DVAR
        dfl, reader = self.dfl, self.reader
        for m in re.finditer(rb"[\x01-\xff]+", other.dfl):
            for o in range(m.start(), m.end()):
                if not dfl[o]:
                    reader[o] = other.reader[o]
                dfl[o] |= other.dfl[o]
        for k, v in other.edges.items():
            self.edges.setdefault(k, v)
        for k, v in other.dmas.items():
            self.dmas.setdefault(k, v)
        for a, (b, f) in other.ram.items():
            mine = self.ram.get(a)
            self.ram[a] = (b, f) if mine is None else (mine[0], mine[1] | f | (RAMVAR if mine[0] != b else 0))
        self.frames += other.frames
        self.executed = [self.executed[0] + other.executed[0], self.executed[1] + other.executed[1]]
        return self

    # ---- file ------------------------------------------------------------
    def to_json(self):
        data, words = [], []
        dfl, reader = self.dfl, self.reader
        for m in re.finditer(rb"[\x01-\xff]+", dfl):
            o, end = m.start(), m.end()
            while o < end:
                f, r = dfl[o] & ~WORD, reader[o]
                e = o + 1
                while e < end and dfl[e] & ~WORD == f and reader[e] == r:
                    e += 1
                data.append([o, e - o, None if r == NONE else r, f & 15])
                o = e
            starts = [k for k in range(m.start(), end) if dfl[k] & WORD]
            left = set(starts)
            for k in starts:
                if k in left:
                    n = 0
                    while k + 2 * n in left:
                        left.discard(k + 2 * n)
                        n += 1
                    words.append([k, n])
        ram, addrs = [], sorted(self.ram)
        i = 0
        while i < len(addrs):
            j = i
            while j + 1 < len(addrs) and addrs[j + 1] == addrs[j] + 1:
                j += 1
            run = addrs[i:j + 1]
            ram.append([run[0], bytes(self.ram[a][0] for a in run).hex(), bytes(self.ram[a][1] for a in run).hex()])
            i = j + 1
        return {"size": self.size, "sha1": self.sha1, "frames": self.frames,
                "ins": [[o] + v for o, v in sorted(self.ins.items())],
                "data": data, "words": words,
                "edges": sorted(([None if f == NONE else f, t, k] for (f, t), k in self.edges.items()), key=lambda e: (e[0] or -1, e[1])),
                "dmas": sorted([s, n, reg, step, pc] for (s, n), (reg, step, pc) in self.dmas.items()),
                "ram": ram, "executed": self.executed}

    @classmethod
    def from_json(cls, j):
        t = cls(j["size"], j.get("sha1"))
        t.frames = j.get("frames", 0)
        t.ins = {o: [f, db, dp] for o, f, db, dp in j["ins"]}
        for o, n, r, f in j["data"]:
            t.dfl[o:o + n] = bytes([f | READ]) * n
            t.reader[o:o + n] = array.array("I", [NONE if r is None else r]) * n
        for o, n in j.get("words", ()):
            for k in range(n):
                t.dfl[o + 2 * k] |= WORD
        t.edges = {(NONE if f is None else f, to): k for f, to, k in j.get("edges", ())}
        t.dmas = {(s, n): (reg, step, pc) for s, n, reg, step, pc in j.get("dmas", ())}
        for a, hx, fl in j.get("ram", ()):
            for i, (b, f) in enumerate(zip(bytes.fromhex(hx), bytes.fromhex(fl))):
                t.ram[a + i] = (b, f)
        t.executed = list(j.get("executed", [0, 0]))
        return t

    def save(self, path):
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.to_json(), f, separators=(",", ":"))
            f.write("\n")
        os.replace(tmp, path)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls.from_json(json.load(f))

    # ---- views -----------------------------------------------------------
    def low(self):
        """Did the game run in the banks below $80 (the slow mirror) most of the time?"""
        return self.executed[0] > 0 and self.executed[1] * 2 > self.executed[0]

    def cdl(self, rom_data):
        """One flag byte per ROM byte in Mesen's layout: 1 code, 2 data, 4 jump target, 8 subroutine, 16 X, 32 M."""
        import cpu
        out = bytearray(self.size)
        for o, (f, db, dp) in self.ins.items():
            n = cpu.length(rom_data[o], bool(f & M8), bool(f & X8))
            for k in range(o, min(o + n, self.size)):
                out[k] |= 1
            out[o] |= (32 if f & M8 else 0) | (16 if f & X8 else 0) | (8 if f & SUB else 0) | (4 if f & JUMP else 0)
        for m in re.finditer(rb"[\x01-\xff]+", self.dfl):
            for o in range(m.start(), m.end()):
                out[o] |= 2
        return bytes(out)

    def summary(self):
        ins = self.ins.values()
        dfl = self.dfl
        n = lambda bit: sum(1 for b in dfl if b & bit)
        return ("%d frames; %d instructions (%d in emulation mode, %d ran with more than one width); %d bytes read as data, "
                "%d by DMA, %d HDMA, %d sent to the sound CPU, %d code pointers; %d computed jumps and calls, %d interrupt entries; "
                "%d DMA transfers; %d bytes of code in RAM" % (
                    self.frames, len(self.ins), sum(1 for v in ins if v[0] & EMU), sum(1 for v in ins if v[0] & MXVAR),
                    n(READ), n(DMA), n(HDMA), n(SPC), n(PTR), sum(1 for k in self.edges.values() if k != K_INT),
                    sum(1 for k in self.edges.values() if k == K_INT), len(self.dmas), len(self.ram)))


class Session:
    """A trace file that a running core is merged into, as often as wanted: each save holds the file as it
    was when the session began plus everything the core's tracer has seen since."""

    def __init__(self, path):
        self.path = path
        self.base = Trace.load(path) if os.path.exists(path) else None
        self.frames0 = self.base.frames if self.base else 0
        self.executed0 = list(self.base.executed) if self.base else [0, 0]

    def save(self, core, frames):
        """`frames`: video frames played in this session so far."""
        t = Trace.from_core(core)
        if self.base:
            t = self.base.merge(t)
        t.frames = self.frames0 + frames
        tot = core.totals()
        t.executed = [self.executed0[0] + tot[0], self.executed0[1] + tot[1]]
        t.save(self.path)
        return t


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("trace")
    ap.add_argument("--cdl", metavar="OUT", help="write a Mesen-format code/data log; needs --rom")
    ap.add_argument("--rom")
    ap.add_argument("--merge", metavar="TRACE", nargs="*", default=[])
    a = ap.parse_args()
    t = Trace.load(a.trace)
    for other in a.merge:
        t.merge(Trace.load(other))
    if a.merge:
        t.save(a.trace)
    print(t.summary())
    if a.cdl:
        import rom as rommod
        if not a.rom:
            ap.error("--cdl needs --rom")
        with open(a.cdl, "wb") as f:
            f.write(t.cdl(rommod.load(a.rom).data))


if __name__ == "__main__":
    sys.exit(main())
