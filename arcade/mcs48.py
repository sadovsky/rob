#!/usr/bin/env python3
"""Decoder and assembler for the MCS-48 family (8035, 8039, 8048, 8049, MB8884): the small
sound processor of many arcade boards. Same interface as sms/z80.py:

    ins = decode(rom, offset, pc);  ins.size, ins.flow, ins.target, ins.text(sym)
    assemble("mov  a, #$05", pc)

Jumps and calls carry 11 address bits; the 12th comes from `sel mb0` / `sel mb1`, which the
decoder cannot see. It takes the 2 KB bank the instruction is in. Conditional jumps stay in the
256-byte page of their second byte. Undefined opcodes are `db.XX` with flow "odd".

    mcs48.py --test      # every opcode to text and back
"""
import sys

ENDS = ("jp", "ret", "jphl", "odd")
RI = ("@r0", "@r1")
R = tuple("r%d" % i for i in range(8))


def _table():
    t = {}

    def one(code, mnem, *ops, flow="", arg=""):
        t[code] = (mnem, ops, flow, arg)
    for c, m in ((0x00, "nop"), (0x05, "en.i"), (0x15, "dis.i"), (0x25, "en.tcnti"), (0x35, "dis.tcnti"),
                 (0x45, "strt.cnt"), (0x55, "strt.t"), (0x65, "stop.tcnt"), (0x75, "ent0.clk")):
        one(c, m)
    for c, m, o in ((0x07, "dec", "a"), (0x17, "inc", "a"), (0x27, "clr", "a"), (0x37, "cpl", "a"), (0x47, "swap", "a"),
                    (0x57, "da", "a"), (0x67, "rrc", "a"), (0x77, "rr", "a"), (0xE7, "rl", "a"), (0xF7, "rlc", "a"),
                    (0x97, "clr", "c"), (0xA7, "cpl", "c"), (0x85, "clr", "f0"), (0x95, "cpl", "f0"), (0xA5, "clr", "f1"),
                    (0xB5, "cpl", "f1"), (0xC5, "sel", "rb0"), (0xD5, "sel", "rb1"), (0xE5, "sel", "mb0"), (0xF5, "sel", "mb1")):
        one(c, m, o)
    for c, m, a, b in ((0x02, "outl", "bus", "a"), (0x08, "ins", "a", "bus"), (0x09, "in", "a", "p1"), (0x0A, "in", "a", "p2"),
                       (0x39, "outl", "p1", "a"), (0x3A, "outl", "p2", "a"), (0x42, "mov", "a", "t"), (0x62, "mov", "t", "a"),
                       (0xC7, "mov", "a", "psw"), (0xD7, "mov", "psw", "a"), (0xA3, "movp", "a", "@a"), (0xE3, "movp3", "a", "@a")):
        one(c, m, a, b)
    for c, m in ((0x03, "add"), (0x13, "addc"), (0x23, "mov"), (0x43, "orl"), (0x53, "anl"), (0xD3, "xrl")):
        one(c, m, "a", "#", arg="b")
    for i, p in enumerate(("bus", "p1", "p2")):
        one(0x88 + i, "orl", p, "#", arg="b")
        one(0x98 + i, "anl", p, "#", arg="b")
    for i in range(4):
        p = "p%d" % (4 + i)
        one(0x0C + i, "movd", "a", p)
        one(0x3C + i, "movd", p, "a")
        one(0x8C + i, "orld", p, "a")
        one(0x9C + i, "anld", p, "a")
    for hi, m in ((0x20, "xch"), (0x40, "orl"), (0x50, "anl"), (0x60, "add"), (0x70, "addc"), (0xD0, "xrl"), (0xF0, "mov")):
        for i in range(2):
            one(hi + i, m, "a", RI[i])
        for i in range(8):
            one(hi + 8 + i, m, "a", R[i])
    for i in range(2):
        one(0x10 + i, "inc", RI[i])
        one(0x30 + i, "xchd", "a", RI[i])
        one(0x80 + i, "movx", "a", RI[i])
        one(0x90 + i, "movx", RI[i], "a")
        one(0xA0 + i, "mov", RI[i], "a")
        one(0xB0 + i, "mov", RI[i], "#", arg="b")
    for i in range(8):
        one(0x18 + i, "inc", R[i])
        one(0xA8 + i, "mov", R[i], "a")
        one(0xB8 + i, "mov", R[i], "#", arg="b")
        one(0xC8 + i, "dec", R[i])
        one(0xE8 + i, "djnz", R[i], "@", flow="jrc", arg="p")
        one(0x04 + i * 32, "jmp", "@", flow="jp", arg="t")
        one(0x14 + i * 32, "call", "@", flow="call", arg="t")
        one(0x12 + i * 32, "jb%d" % i, "@", flow="jrc", arg="p")
    for c, m in ((0x16, "jtf"), (0x26, "jnt0"), (0x36, "jt0"), (0x46, "jnt1"), (0x56, "jt1"), (0x76, "jf1"), (0x86, "jni"),
                 (0x96, "jnz"), (0xB6, "jf0"), (0xC6, "jz"), (0xE6, "jnc"), (0xF6, "jc")):
        one(c, m, "@", flow="jrc", arg="p")
    one(0x83, "ret", flow="ret")
    one(0x93, "retr", flow="ret")
    one(0xB3, "jmpp", "@a", flow="jphl")
    for c in range(256):
        if c not in t:
            one(c, "db.%02x" % c, flow="odd")
    return t


TABLE = _table()
_ASM = {}
for _c, (_m, _o, _f, _a) in TABLE.items():
    _ASM.setdefault((_m, len(_o)), []).append((_c, _o, _a))


class Ins:
    __slots__ = ("size", "mnem", "ops", "flow", "target", "mem", "rw", "port", "imm16", "val")

    def __init__(self, size, mnem, ops, flow, target, val):
        self.size, self.mnem, self.ops, self.flow, self.target, self.val = size, mnem, ops, flow, target, val
        self.mem = self.rw = self.port = self.imm16 = None

    def text(self, sym=None):
        out = []
        for o in self.ops:
            if o == "#":
                o = "#$%02X" % self.val
            elif o == "@":
                o = (sym(self.target, "t") if sym else None) or "$%04X" % self.target
            out.append(o)
        return ("%-4s %s" % (self.mnem, ", ".join(out))) if out else self.mnem


def decode(rom, off, pc=None):
    if off < 0 or off >= len(rom):
        return None
    pc = off if pc is None else pc
    b = rom[off]
    m, ops, flow, arg = TABLE[b]
    if not arg:
        return Ins(1, m, ops, flow, None, None)
    if off + 1 >= len(rom):
        return None
    v = rom[off + 1]
    t = None
    if arg == "t":
        t = (pc + 1 & 0x800) | (b & 0xE0) << 3 | v
    elif arg == "p":
        t = (pc + 1 & 0xF00) | v
    return Ins(2, m, ops, flow, t, v)


def assemble(text, pc=0, resolve=None):
    mnem, _, rest = text.strip().partition(" ")
    opnds = [o.strip() for o in rest.split(",")] if rest.strip() else []

    def val(s):
        if s.startswith("$"):
            return int(s[1:], 16)
        v = resolve(s) if resolve else None
        if v is None:
            raise ValueError("unknown symbol %r" % s)
        return v
    for code, tpl, arg in _ASM.get((mnem, len(opnds)), ()):
        v = None
        for t, o in zip(tpl, opnds):
            if t == "#":
                if not o.startswith("#"):
                    break
                v = val(o[1:])
            elif t == "@":
                v = val(o)
            elif t != o:
                break
        else:
            if not arg:
                return bytes([code])
            if arg == "b":
                return bytes([code, v & 255])
            if arg == "p":
                if v >> 8 != pc + 1 >> 8:
                    raise ValueError("jump out of its page in %r" % text)
                return bytes([code, v & 255])
            if v & 0x800 != pc + 1 & 0x800:
                raise ValueError("jump out of its bank in %r" % text)
            return bytes([(code & 0x1F) | (v >> 3 & 0xE0), v & 255])
    raise ValueError("cannot assemble %r" % text)


def test():
    n = 0
    for c in range(256):
        for v in (0, 0x42, 0xFF):
            for pc in (0x120, 0x1FE, 0x1FF, 0x9AB):
                rom = bytes([c, v])
                i = decode(rom, 0, pc)
                got = assemble(i.text(), pc)
                assert got == rom[:i.size], (hex(c), i.text(), got.hex())
                n += 1
    print("mcs48: %d forms to text and back" % n)


if __name__ == "__main__":
    test() if sys.argv[1:] == ["--test"] else print(__doc__)
