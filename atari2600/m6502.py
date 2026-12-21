#!/usr/bin/env python3
"""The 6507 as the Atari 2600 tools see it: decode and assemble, all 256 opcodes.

The documented opcodes come from rob's top-level disasm.py; the undocumented
ones, common in 2600 games, are added here with DASM's names. Text is
DASM-like, with two additions so that every line assembles back to the same
bytes:

  sta.w $0002      absolute addressing of an address below $0100 (one cycle
                   longer than `sta $02`; kernels use it for timing)
  nop.1a           an opcode byte that is not the first one for its mnemonic
                   and addressing mode (`nop.80 #$05`, `sbc.eb #$10`)

    m6502.py --c-table        # print optable.h for the tracer
"""
import importlib.util
import os
import re
import sys

_TOP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "disasm.py")
_spec = importlib.util.spec_from_file_location("rob_nes_disasm", _TOP)
_top = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_top)

OPCODES = dict(_top.OPCODES)
MODE_LEN = dict(_top.MODE_LEN)
BRANCH_OPS = frozenset(_top.BRANCH_OPS)
UNDOC = {}


def _undoc():
    u = UNDOC
    for name, base in (("slo", 0x00), ("rla", 0x20), ("sre", 0x40), ("rra", 0x60), ("dcp", 0xC0), ("isb", 0xE0)):
        for off, mode in ((0x03, "inx"), (0x07, "zp"), (0x0F, "abs"), (0x13, "iny"), (0x17, "zpx"), (0x1B, "aby"),
                          (0x1F, "abx")):
            u[base + off] = (name, mode)
    for op, mode in ((0x83, "inx"), (0x87, "zp"), (0x8F, "abs"), (0x97, "zpy")):
        u[op] = ("sax", mode)
    for op, mode in ((0xA3, "inx"), (0xA7, "zp"), (0xAF, "abs"), (0xB3, "iny"), (0xB7, "zpy"), (0xBF, "aby")):
        u[op] = ("lax", mode)
    for op, name in ((0x0B, "anc"), (0x2B, "anc"), (0x4B, "asr"), (0x6B, "arr"), (0x8B, "ane"), (0xAB, "lxa"),
                     (0xCB, "sbx"), (0xEB, "sbc")):
        u[op] = (name, "imm")
    u.update({0x93: ("sha", "iny"), 0x9F: ("sha", "aby"), 0x9B: ("shs", "aby"), 0x9C: ("shy", "abx"),
              0x9E: ("shx", "aby"), 0xBB: ("las", "aby")})
    for ops, mode in (((0x1A, 0x3A, 0x5A, 0x7A, 0xDA, 0xFA), "imp"), ((0x80, 0x82, 0x89, 0xC2, 0xE2), "imm"),
                      ((0x04, 0x44, 0x64), "zp"), ((0x14, 0x34, 0x54, 0x74, 0xD4, 0xF4), "zpx"), ((0x0C,), "abs"),
                      ((0x1C, 0x3C, 0x5C, 0x7C, 0xDC, 0xFC), "abx")):
        for op in ops:
            u[op] = ("nop", mode)
    for op in (0x02, 0x12, 0x22, 0x32, 0x42, 0x52, 0x62, 0x72, 0x92, 0xB2, 0xD2, 0xF2):
        u[op] = ("jam", "imp")
    assert not set(u) & set(OPCODES)
    OPCODES.update(u)
    assert len(OPCODES) == 256


_undoc()

STORES = frozenset(("sta", "stx", "sty", "sax", "sha", "shx", "shy", "shs"))
RMW = frozenset(("asl", "lsr", "rol", "ror", "inc", "dec", "slo", "rla", "sre", "rra", "dcp", "isb"))
ENDS = frozenset(("jmp", "jmpi", "rts", "rti", "brk", "jam"))      # flow kinds after which the next byte is not reached
MEMMODES = frozenset(("zp", "zpx", "zpy", "abs", "abx", "aby", "inx", "iny", "ind"))

# (mnemonic, mode) -> opcode for plain text; the documented opcode wins, then the lowest
_PLAIN = {}
for _op in sorted(OPCODES, key=lambda o: (o in UNDOC, o)):
    _PLAIN.setdefault(OPCODES[_op], _op)


class Ins:
    """One instruction. `arg` is the operand value (the target address for a
    branch), `rw` "r", "w" or "m" (read and write) for a memory operand,
    `flow` one of None, branch, jsr, jmp, jmpi, rts, rti, brk, jam."""
    __slots__ = ("op", "mnem", "mode", "size", "arg", "rw", "flow", "undoc")

    def __init__(self, op, arg):
        self.op, self.arg = op, arg
        self.mnem, self.mode = OPCODES[op]
        self.size = MODE_LEN[self.mode]
        self.undoc = op in UNDOC
        self.rw = None
        if self.mode in MEMMODES and self.mnem not in ("jmp", "jsr"):
            self.rw = "w" if self.mnem in STORES else "m" if self.mnem in RMW else "r"
        m = self.mnem
        self.flow = "branch" if m in BRANCH_OPS else "jmpi" if self.mode == "ind" else \
            m if m in ("jsr", "jmp", "rts", "rti", "brk", "jam") else None

    def text(self, name=None):
        """`name(arg)` may return a symbol for the operand."""
        m = self.mnem
        if _PLAIN[m, self.mode] != self.op:
            m += ".%02x" % self.op
        if self.mode in ("abs", "abx", "aby") and self.arg < 0x100:
            m += ".w"
        if self.mode in ("imp", "acc"):
            return m if self.mode == "imp" else m + "  a"
        s = name(self.arg) if name and self.mode != "imm" else None
        if s is None:
            wide = self.mode in ("abs", "abx", "aby", "ind", "rel")
            s = ("$%04X" if wide else "$%02X") % self.arg
        return "%-5s%s" % (m if len(m) < 5 else m + " ", _FORMAT[self.mode] % s)


_FORMAT = {"imm": "#%s", "zp": "%s", "zpx": "%s,x", "zpy": "%s,y", "abs": "%s", "abx": "%s,x", "aby": "%s,y",
           "ind": "(%s)", "inx": "(%s,x)", "iny": "(%s),y", "rel": "%s"}


def decode(rom, off, pc):
    """The instruction at file offset `off`, running at bus address `pc`; None when it runs off the end."""
    op = rom[off]
    mode = OPCODES[op][1]
    n = MODE_LEN[mode]
    if off + n > len(rom):
        return None
    arg = None
    if n == 2:
        arg = rom[off + 1]
        if mode == "rel":
            arg = (pc + 2 + (arg - 256 if arg & 0x80 else arg)) & 0xFFFF
    elif n == 3:
        arg = rom[off + 1] | rom[off + 2] << 8
    return Ins(op, arg)


_SHAPES = [(re.compile(p), modes) for p, modes in (
    (r"^#(\S+)$", ("imm",)), (r"^\((\S+),x\)$", ("inx",)), (r"^\((\S+)\),y$", ("iny",)), (r"^\((\S+)\)$", ("ind",)),
    (r"^(\S+),x$", ("zpx", "abx")), (r"^(\S+),y$", ("zpy", "aby")), (r"^(\S+)$", ("zp", "abs")))]


def assemble(text, pc, resolve):
    """One instruction's text back to bytes. `resolve(name)` gives a symbol's address or None."""
    head, _, rest = text.strip().partition(" ")
    rest = rest.strip()
    parts = head.split(".")
    m = parts[0]
    force, wide = None, False
    for p in parts[1:]:
        if p == "w":
            wide = True
        else:
            force = int(p, 16)
    if not rest or rest == "a":
        op = force if force is not None else _PLAIN.get((m, "acc" if rest else "imp"))
        if op is None:
            raise ValueError("cannot assemble %r" % text)
        return bytes([op])

    def value(s):
        if s.startswith("$"):
            return int(s[1:], 16)
        v = resolve(s)
        if v is None:
            raise ValueError("unknown symbol %r" % s)
        return v

    for rx, modes in _SHAPES:
        g = rx.match(rest)
        if not g:
            continue
        v = value(g.group(1))
        if m in BRANCH_OPS:
            d = (v - pc - 2) & 0xFFFF
            d = d - 0x10000 if d & 0x8000 else d
            if not -128 <= d <= 127:
                raise ValueError("branch out of range in %r" % text)
            return bytes([_PLAIN[m, "rel"], d & 0xFF])
        if len(modes) == 2:
            short = v < 0x100 and not wide and ((m, modes[0]) in _PLAIN)
            mode = modes[0] if short else modes[1]
        else:
            mode = modes[0]
        op = force if force is not None else _PLAIN.get((m, mode))
        if op is None or OPCODES[op] != (m, mode):
            raise ValueError("cannot assemble %r" % text)
        return bytes([op, v & 0xFF]) if MODE_LEN[mode] == 2 else bytes([op, v & 0xFF, v >> 8])
    raise ValueError("cannot assemble %r" % text)


def c_table():
    names = sorted(set(m for m, _ in OPCODES.values()))
    modes = sorted(MODE_LEN)
    print("/* Generated by m6502.py --c-table: mnemonic and addressing mode of all 256 opcodes. */")
    print("enum { %s };" % ", ".join("I_" + n for n in names))
    print("enum { %s };" % ", ".join("M_" + n for n in modes))
    print("static const unsigned char op_len[%d] = { %s };" % (len(modes), ", ".join(str(MODE_LEN[m]) for m in modes)))
    print("static const unsigned char op_table[256][2] = {")
    for i in range(0, 256, 4):
        print("    " + " ".join("{ I_%s, M_%s }," % OPCODES[k] for k in range(i, i + 4)))
    print("};")


if __name__ == "__main__":
    if sys.argv[1:] == ["--c-table"]:
        c_table()
    else:
        sys.exit(__doc__)
