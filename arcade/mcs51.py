#!/usr/bin/env python3
"""Decoder and assembler for the MCS-51 family (8031, 8051, 8751): the helper processor of many
arcade boards. Same interface as mcs48.py:

    ins = decode(rom, offset, pc);  ins.size, ins.flow, ins.target, ins.text(sym)
    assemble("mov  a, #$05", pc)

Internal RAM is written [30], special registers by name (p1, dptr's halves dpl and dph), bits as [20].3 or
p1.4. `ajmp` and `acall` stay in the 2 KB page of the next instruction. Opcode A5 is undefined: flow "odd".

    mcs51.py --test      # every opcode to text and back
"""
import re
import sys

ENDS = ("jp", "ret", "jphl", "odd")
SFR = {0x80: "p0", 0x81: "sp", 0x82: "dpl", 0x83: "dph", 0x87: "pcon", 0x88: "tcon", 0x89: "tmod", 0x8A: "tl0", 0x8B: "tl1",
       0x8C: "th0", 0x8D: "th1", 0x90: "p1", 0x98: "scon", 0x99: "sbuf", 0xA0: "p2", 0xA8: "ie", 0xB0: "p3", 0xB8: "ip",
       0xD0: "psw", 0xE0: "acc", 0xF0: "b"}
ADDR = {n: a for a, n in SFR.items()}


def _table():
    """opcode -> (mnemonic, operands, flow). Operands in brackets take bytes, in the order they stand in the ROM:
    <d> direct, <D> direct that stands first in the ROM but second in the text, <b> bit, <#> data, <w> 16-bit data,
    <r> relative, <l> 16-bit target, <a> 11-bit target."""
    t = {}

    def one(c, m, *o, flow="seq"):
        t[c] = (m, o, flow)
    for c, m, o in ((0x00, "nop", ()), (0x03, "rr", ("a",)), (0x13, "rrc", ("a",)), (0x23, "rl", ("a",)), (0x33, "rlc", ("a",)),
                    (0x04, "inc", ("a",)), (0x14, "dec", ("a",)), (0x84, "div", ("ab",)), (0xA4, "mul", ("ab",)), (0xA3, "inc", ("dptr",)),
                    (0x83, "movc", ("a", "@a+pc")), (0x93, "movc", ("a", "@a+dptr")), (0x90, "mov", ("dptr", "<w>")),
                    (0xC0, "push", ("<d>",)), (0xD0, "pop", ("<d>",)), (0xC4, "swap", ("a",)), (0xD4, "da", ("a",)), (0xE4, "clr", ("a",)), (0xF4, "cpl", ("a",)),
                    (0xC2, "clr", ("<b>",)), (0xC3, "clr", ("c",)), (0xD2, "setb", ("<b>",)), (0xD3, "setb", ("c",)), (0xB2, "cpl", ("<b>",)), (0xB3, "cpl", ("c",)),
                    (0xE0, "movx", ("a", "@dptr")), (0xF0, "movx", ("@dptr", "a")), (0x92, "mov", ("<b>", "c")), (0xA2, "mov", ("c", "<b>")),
                    (0x72, "orl", ("c", "<b>")), (0xA0, "orl", ("c", "/<b>")), (0x82, "anl", ("c", "<b>")), (0xB0, "anl", ("c", "/<b>")),
                    (0x05, "inc", ("<d>",)), (0x15, "dec", ("<d>",)), (0x75, "mov", ("<d>", "<#>")), (0x85, "mov", ("<d>", "<D>")),
                    (0xC5, "xch", ("a", "<d>")), (0xE5, "mov", ("a", "<d>")), (0xF5, "mov", ("<d>", "a")), (0x74, "mov", ("a", "<#>"))):
        one(c, m, *o)
    for c, m, o in ((0x10, "jbc", ("<b>", "<r>")), (0x20, "jb", ("<b>", "<r>")), (0x30, "jnb", ("<b>", "<r>")), (0x40, "jc", ("<r>",)), (0x50, "jnc", ("<r>",)),
                    (0x60, "jz", ("<r>",)), (0x70, "jnz", ("<r>",)), (0xD5, "djnz", ("<d>", "<r>")), (0xB4, "cjne", ("a", "<#>", "<r>")), (0xB5, "cjne", ("a", "<d>", "<r>"))):
        one(c, m, *o, flow="jrc")
    one(0x02, "ljmp", "<l>", flow="jp")
    one(0x12, "lcall", "<l>", flow="call")
    one(0x80, "sjmp", "<r>", flow="jp")
    one(0x22, "ret", flow="ret")
    one(0x32, "reti", flow="ret")
    one(0x73, "jmp", "@a+dptr", flow="jphl")
    for i in range(8):
        one(0x01 + i * 32, "ajmp", "<a>", flow="jp")
        one(0x11 + i * 32, "acall", "<a>", flow="call")
    for c, m in ((0x20, "add"), (0x30, "addc"), (0x40, "orl"), (0x50, "anl"), (0x60, "xrl"), (0x90, "subb")):
        one(c + 4, m, "a", "<#>")
        one(c + 5, m, "a", "<d>")
        for i in range(6, 16):
            one(c + i, m, "a", "@r%d" % (i - 6) if i < 8 else "r%d" % (i - 8))
        if m in ("orl", "anl", "xrl"):
            one(c + 2, m, "<d>", "a")
            one(c + 3, m, "<d>", "<#>")
    for i in range(6, 16):
        r = "@r%d" % (i - 6) if i < 8 else "r%d" % (i - 8)
        one(0x00 + i, "inc", r)
        one(0x10 + i, "dec", r)
        one(0x70 + i, "mov", r, "<#>")
        one(0x80 + i, "mov", "<d>", r)
        one(0xA0 + i, "mov", r, "<d>")
        one(0xB0 + i, "cjne", r, "<#>", "<r>", flow="jrc")
        one(0xC0 + i, "xch", "a", r)
        one(0xE0 + i, "mov", "a", r)
        one(0xF0 + i, "mov", r, "a")
        if i < 8:
            one(0xD0 + i, "xchd", "a", r)
            one(0xE0 + i - 4, "movx", "a", r)
            one(0xF0 + i - 4, "movx", r, "a")
        else:
            one(0xD0 + i, "djnz", r, "<r>", flow="jrc")
    one(0xA5, "db.a5", flow="odd")
    return t


TABLE = _table()
SIZE = {"<d>": 1, "<D>": 1, "<b>": 1, "<#>": 1, "<r>": 1, "<w>": 2, "<l>": 2, "<a>": 1}
_ASM = {}
for _c, (_m, _o, _f) in TABLE.items():
    _ASM.setdefault((_m, len(_o)), []).append((_c, _o))
HOLE = re.compile(r"<.>")


def _order(ops):
    """The operands that take bytes, in the order of the ROM. `mov d, d` (85) has its source first."""
    h = [o for o in ops if HOLE.search(o)]
    return h[::-1] if "<D>" in h else h


def _direct(v):
    return SFR.get(v, "[%02X]" % v)


def _bit(v):
    return "%s.%d" % (_direct(v & 0xF8) if v & 0x80 else "[%02X]" % (0x20 + (v >> 3)), v & 7)


class Ins:
    __slots__ = ("size", "mnem", "ops", "flow", "target", "mem", "rw", "port", "imm16", "val")

    def __init__(self, size, mnem, ops, flow, target, val):
        self.size, self.mnem, self.ops, self.flow, self.target, self.val = size, mnem, ops, flow, target, val
        self.mem = self.rw = self.port = None
        self.imm16 = val.get("<w>")

    def text(self, sym=None):
        out = []
        for o in self.ops:
            m = HOLE.search(o)
            if m:
                k = m.group()
                v = self.val[k]
                if k in ("<d>", "<D>"):
                    s = _direct(v)
                elif k == "<b>":
                    s = _bit(v)
                elif k == "<#>":
                    s = "#$%02X" % v
                elif k == "<w>":
                    s = "#" + ((sym(v, "w") if sym else None) or "$%04X" % v)
                else:
                    s = (sym(self.target, "t") if sym else None) or "$%04X" % self.target
                o = o.replace(k, s)
            out.append(o)
        return ("%-5s %s" % (self.mnem, ", ".join(out))) if out else self.mnem


def decode(rom, off, pc=None):
    if off < 0 or off >= len(rom):
        return None
    pc = off if pc is None else pc
    c = rom[off]
    m, ops, flow = TABLE[c]
    holes = [HOLE.search(o).group() for o in _order(ops)]
    size = 1 + sum(SIZE[h] for h in holes)
    if off + size > len(rom):
        return None
    val, at, target = {}, off + 1, None
    for h in holes:
        v = rom[at] if SIZE[h] == 1 else rom[at] << 8 | rom[at + 1]
        at += SIZE[h]
        val[h] = v
        if h == "<r>":
            target = pc + size + (v - 256 if v > 127 else v) & 0xFFFF
        elif h == "<l>":
            target = v
        elif h == "<a>":
            target = pc + size & 0xF800 | (c & 0xE0) << 3 | v
    return Ins(size, m, ops, flow, target, val)


def _read(hole, text, resolve):
    """The value of an operand, or None if the text is not of this kind."""
    def num(s):
        if s.startswith("$"):
            return int(s[1:], 16)
        v = resolve(s) if resolve else None
        if v is None:
            raise ValueError("unknown symbol %r" % s)
        return v
    if hole in ("<d>", "<D>"):
        return ADDR.get(text, int(text[1:3], 16) if re.fullmatch(r"\[[0-9A-F]{2}\]", text) else None)
    if hole == "<b>":
        b, dot, n = text.rpartition(".")
        v = _read("<d>", b, resolve) if dot and n in tuple("01234567") else None
        if v is None or not (v >= 0x80 and not v & 7 or 0x20 <= v < 0x30):
            return None
        return (v if v & 0x80 else (v - 0x20) << 3) | int(n)
    if hole in ("<#>", "<w>"):
        return num(text[1:]) if text.startswith("#") else None
    return num(text)


def assemble(text, pc=0, resolve=None):
    mnem, _, rest = text.strip().partition(" ")
    opnds = [o.strip() for o in rest.split(",")] if rest.strip() else []
    for code, tpl in _ASM.get((mnem, len(opnds)), ()):
        if any(t != o for t, o in zip(tpl, opnds) if not HOLE.search(t)):
            continue
        if any(t.startswith("/") != o.startswith("/") for t, o in zip(tpl, opnds)):
            continue
        val = {HOLE.search(t).group(): _read(HOLE.search(t).group(), o.lstrip("/"), resolve) for t, o in zip(tpl, opnds) if HOLE.search(t)}
        if None in val.values():
            continue
        holes = [HOLE.search(t).group() for t in _order(tpl)]
        size, out = 1 + sum(SIZE[h] for h in holes), bytearray([code])
        for h in holes:
            v = val[h]
            if h == "<r>":
                d = v - (pc + size)
                d = d - 0x10000 if d > 0x7FFF else d + 0x10000 if d < -0x8000 else d
                if not -128 <= d < 128:
                    raise ValueError("jump too far in %r" % text)
                out.append(d & 255)
            elif h == "<a>":
                if (v ^ pc + size) & 0xF800:
                    raise ValueError("jump out of its page in %r" % text)
                out[0] = code & 0x1F | v >> 3 & 0xE0
                out.append(v & 255)
            elif SIZE[h] == 2:
                out += v.to_bytes(2, "big")
            else:
                out.append(v)
        return bytes(out)
    raise ValueError("cannot assemble %r" % text)


def test():
    assert sorted(TABLE) == list(range(256))
    n = 0
    for c in range(256):
        for x in (0, 0x25, 0x42, 0x90, 0xE3, 0xFF):
            for y in (0, 0x31, 0x88, 0xFF):
                for pc in (0x120, 0x7FD, 0x7FE, 0x9AB, 0xF80):
                    rom = bytes([c, x, y])
                    i = decode(rom, 0, pc)
                    got = assemble(i.text(), pc)
                    assert got == rom[:i.size], (hex(c), i.text(), got.hex(), rom.hex())
                    n += 1
    for hexa, text in (("758130", "mov   sp, #$30"), ("853040", "mov   [40], [30]"), ("20230a", "jb    [24].3, $010D"), ("d5f0fd", "djnz  b, $0100"),
                       ("b2e7", "cpl   acc.7"), ("a0d7", "orl   c, /psw.7"), ("3142", "acall $0142"), ("e2", "movx  a, @r0"), ("120abc", "lcall $0ABC")):
        b = bytes.fromhex(hexa)
        assert decode(b, 0, 0x100).text() == text and assemble(text, 0x100) == b, (hexa, decode(b, 0, 0x100).text())
    print("mcs51: %d forms to text and back" % n)


if __name__ == "__main__":
    test() if sys.argv[1:] == ["--test"] else print(__doc__)
