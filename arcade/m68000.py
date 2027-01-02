#!/usr/bin/env python3
"""The 68000 of genesis/m68k.py with the interface of the other processors here (see mcs48.py), and what the
lister has to know about it: words are big-endian, tables may hold longs, and the processor reads ahead."""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "genesis"))
import m68k  # noqa: E402

ENDS = ("jp", "ret", "jphl", "odd")
BIG = True              # byte order of words in tables
LONGS = True            # it reads ahead, and its tables may hold longs
AHEAD = 4               # bytes read past the end of an instruction
FLOW = {"jmp": "jp", "bra": "jp", "jsr": "call", "bsr": "call", "ret": "ret", "stop": "odd", "bcc": "bcc", "seq": "seq"}


class Ins:
    """refs: [(address, "r"/"w"/"m"/"p")] of memory named by absolute and pc-relative operands."""

    def __init__(self, i):
        self.i, self.size, self.target = i, i.size, i.target
        self.flow = FLOW[i.flow]
        if i.flow in ("jmp", "jsr") and i.target is None:
            self.flow = "jphl" if i.flow == "jmp" else "callhl"
        self.mem, self.rw = None, None
        self.refs = [(a, k) for a, k in i.refs if k in "rwmp"]
        self.imm16 = next((a for a, k in i.refs if k == "i"), None)

    def text(self, sym):
        return self.i.text(lambda a: sym(a, "t" if a == self.target else "w" if a == self.imm16 else "m"))


def decode(rom, offset, pc):
    i = m68k.decode(rom, offset)
    return Ins(i) if i and i.mnem != "illegal" else None


assemble = m68k.assemble
