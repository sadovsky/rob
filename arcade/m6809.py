#!/usr/bin/env python3
"""Decoder and assembler for the Motorola 6809 and, as m6309.py, for Hitachi's 6309 with its added instructions.
Same interface as mcs51.py:

    ins = decode(rom, offset, pc, dp);  ins.size, ins.flow, ins.target, ins.mem, ins.rw, ins.imm16, ins.text(sym)
    assemble("lda  <$45", pc)

Writing: `<$45` is an address in the direct page, `$1234` a full one. Before an index register `$05` is the 5-bit
offset, `$45` or `-$45` the 8-bit one (`<$05` where the 5-bit one would have done), and four digits or a name the
16-bit one. `$1234,pcr` names the address itself, `<$1234,pcr` the same with a short offset. `dp`, if known, is the
high byte of the direct page: then ins.mem is the full address and a name can stand behind the `<`.
A bit of the 6309 (`band a.1, <$45.3`) is given with its register or address; for stbt the order of the two bit
numbers in the ROM follows MAME's unidasm and was not checked elsewhere.
What is no instruction has flow "odd"; so has every byte sequence that would not assemble back to itself.

    m6809.py --test [UNIDASM]     # every opcode and index byte to text and back, for both processors;
                                  # with the path of MAME's unidasm, also compared with what that prints
"""
import re
import sys

ENDS = ("jp", "ret", "reti", "jphl", "odd")
BIG = True              # byte order of words in tables
DUMMY = ("pshs", "pshu", "clr")     # these read a place before they write it: no data is used
REGS = ("d", "x", "y", "u", "s", "pc", None, None, "a", "b", "cc", "dp", None, None, None, None)
REGS63 = ("d", "x", "y", "u", "s", "pc", "w", "v", "a", "b", "cc", "dp", "0", "0.d", "e", "f")
IDX = ("x", "y", "u", "s")
STACK = ("cc", "a", "b", "dp", "x", "y", None, "pc")      # bit 6 is the other stack pointer
STORES = ("sta", "stb", "std", "stx", "sty", "stu", "sts", "clr", "ste", "stf", "stw", "stq")
CHANGES = ("neg", "com", "lsr", "ror", "asr", "asl", "rol", "dec", "inc", "oim", "aim", "eim")
BRANCH = "bra brn bhi bls bcc bcs bne beq bvc bvs bpl bmi bge blt bgt ble".split()
BITOPS = "band biand bor bior beor bieor ldbt stbt".split()


def _table(hd):
    """opcode with its prefix -> (mnemonic, mode)"""
    t = {}

    def one(c, m, mode="inh"):
        assert c not in t, hex(c)
        t[c] = (m, mode)

    def four(c, m, imm="imm8", to="dxe"):       # immediate, direct, indexed, extended: 80 90 A0 B0
        if imm:
            one(c, m, imm)
        for k, (at, mode) in {"d": (0x10, "dir"), "x": (0x20, "idx"), "e": (0x30, "ext")}.items():
            if k in to:
                one(c + at, m, mode)
    for c, m in zip((0, 3, 4, 6, 7, 8, 9, 10, 12, 13, 14, 15), ("neg", "com", "lsr", "ror", "asr", "asl", "rol", "dec", "inc", "tst", "jmp", "clr")):
        for hi, mode in ((0x00, "dir"), (0x60, "idx"), (0x70, "ext")):
            one(hi + c, m, mode)
        if m != "jmp":
            one(0x40 + c, m + "a")
            one(0x50 + c, m + "b")
    for c, m in ((0x12, "nop"), (0x13, "sync"), (0x19, "daa"), (0x1D, "sex"), (0x39, "rts"), (0x3A, "abx"), (0x3B, "rti"), (0x3D, "mul"), (0x3F, "swi"),
                 (0x103F, "swi2"), (0x113F, "swi3")):
        one(c, m)
    one(0x16, "lbra", "rel16")
    one(0x17, "lbsr", "rel16")
    one(0x8D, "bsr", "rel8")
    for c, m in ((0x1A, "orcc"), (0x1C, "andcc"), (0x3C, "cwai")):
        one(c, m, "imm8")
    one(0x1E, "exg", "pair")
    one(0x1F, "tfr", "pair")
    for i, m in enumerate(BRANCH):
        one(0x20 + i, m, "rel8")
        if i:
            one(0x1020 + i, "l" + m, "rel16")
    for i, r in enumerate(("x", "y", "s", "u")):
        one(0x30 + i, "lea" + r, "idx")
    for c, m in ((0x34, "pshs"), (0x35, "puls"), (0x36, "pshu"), (0x37, "pulu")):
        one(c, m, "stack")
    for hi, r in ((0x80, "a"), (0xC0, "b")):
        for c, m in ((0, "sub"), (1, "cmp"), (2, "sbc"), (4, "and"), (5, "bit"), (6, "ld"), (8, "eor"), (9, "adc"), (10, "or"), (11, "add")):
            four(hi + c, m + r)
        four(hi + 7, "st" + r, None)
    for c, m in ((0x83, "subd"), (0xC3, "addd"), (0x8C, "cmpx"), (0x8E, "ldx"), (0xCC, "ldd"), (0xCE, "ldu"), (0x1083, "cmpd"), (0x108C, "cmpy"), (0x108E, "ldy"),
                 (0x10CE, "lds"), (0x1183, "cmpu"), (0x118C, "cmps")):
        four(c, m, "imm16")
    four(0x8D, "jsr", None)
    for c, m in ((0x8F, "stx"), (0xCD, "std"), (0xCF, "stu"), (0x108F, "sty"), (0x10CF, "sts")):
        four(c, m, None)
    if not hd:
        return t
    for c, m in ((1, "oim"), (2, "aim"), (5, "eim"), (11, "tim")):
        for hi, mode in ((0x00, "dir"), (0x60, "idx"), (0x70, "ext")):
            one(hi + c, m, "imm8+" + mode)
    one(0x14, "sexw")
    one(0xCD, "ldq", "imm32")
    for i, m in enumerate("addr adcr subr sbcr andr orr eorr cmpr".split()):
        one(0x1030 + i, m, "pair")
    for i, m in enumerate("pshsw pulsw pshuw puluw".split()):
        one(0x1038 + i, m)
    for c, m in ((0, "neg"), (3, "com"), (4, "lsr"), (6, "ror"), (7, "asr"), (8, "asl"), (9, "rol"), (10, "dec"), (12, "inc"), (13, "tst"), (15, "clr")):
        one(0x1040 + c, m + "d")
        if c in (3, 4, 6, 9, 10, 12, 13, 15):
            one(0x1050 + c, m + "w")
        if c in (3, 10, 12, 13, 15):
            one(0x1140 + c, m + "e")
            one(0x1150 + c, m + "f")
    for c, m in ((0, "subw"), (1, "cmpw"), (2, "sbcd"), (4, "andd"), (5, "bitd"), (6, "ldw"), (8, "eord"), (9, "adcd"), (10, "ord"), (11, "addw")):
        four(0x1080 + c, m, "imm16")
    four(0x1087, "stw", None)
    four(0x10CC, "ldq", None)
    four(0x10CD, "stq", None)
    for i, m in enumerate(BITOPS):
        one(0x1130 + i, m, "bit")
    for i in range(4):
        one(0x1138 + i, "tfm", "tfm%d" % i)
    one(0x113C, "bitmd", "imm8")
    one(0x113D, "ldmd", "imm8")
    for hi, r in ((0x1180, "e"), (0x11C0, "f")):
        for c, m in ((0, "sub"), (1, "cmp"), (6, "ld"), (11, "add")):
            four(hi + c, m + r)
        four(hi + 7, "st" + r, None)
    four(0x118D, "divd", "imm8")
    four(0x118E, "divq", "imm16")
    four(0x118F, "muld", "imm16")
    return t


TFM = (("+", "+"), ("-", "-"), ("+", ""), ("", "+"))


def _s8(v):
    return v - 256 if v > 127 else v


def _num(v):
    return ("-$%02X" % -v) if v < 0 else "$%02X" % v


class Ins:
    __slots__ = ("size", "mnem", "form", "flow", "target", "mem", "rw", "port", "imm16", "val", "kind", "parts")

    def text(self, sym=None):
        """`form` with %s for the one operand that may have a name (value `val`, asked for as `kind`)."""
        if self.val is None:
            s = self.form
        else:
            s = self.form % ((sym(self.val, self.kind) if sym else None) or self.parts)
        return "%-5s %s" % (self.mnem, s) if s else self.mnem


class Core:
    def __init__(self, hd):
        self.hd = hd
        self.table = _table(hd)
        self.regs = REGS63 if hd else REGS
        self.asm = {}
        for c, (m, mode) in self.table.items():
            self.asm.setdefault(m, []).append((c, mode))

    def _index(self, rom, at, end):
        """(size, text with %s, 16-bit value or None, its kind, is it an address in memory) of an index byte at `at`; end(n): address behind n more bytes."""
        p = rom[at]
        r = IDX[p >> 5 & 3]
        if p < 0x80:
            v = p & 31
            return 1, "%s,%s" % (_num(v - 32 if v > 15 else v), r), None, None
        ind, k = p & 0x10, p & 15
        box = "[%s]" if ind else "%s"
        if self.hd and p in (0x8F, 0xAF, 0xCF, 0xEF, 0x90, 0xB0, 0xD0, 0xF0):
            n = p >> 5 & 3
            if n == 1:
                return 3, box % "%s,w", rom[at + 1] << 8 | rom[at + 2], "w"
            return 1, box % (",w", "", ",w++", ",--w")[n], None, None
        if k == 15:
            return (3, "[%s]", rom[at + 1] << 8 | rom[at + 2], "m") if p == 0x9F else None
        if k in (0, 2) and ind or k in (7, 10, 14) and not self.hd:
            return None
        if k in (12, 13) and p & 0x60:
            return None
        if k == 8:
            v = _s8(rom[at + 1])
            return 2, box % (("<" if -16 <= v < 16 and not ind else "") + _num(v) + "," + r), None, None
        if k == 9:
            return 3, box % ("%s," + r), rom[at + 1] << 8 | rom[at + 2], "w"
        if k == 12:
            return 2, box % "<%s,pcr", end(2) + _s8(rom[at + 1]) & 0xFFFF, "m"
        if k == 13:
            return 3, box % "%s,pcr", end(3) + (rom[at + 1] << 8 | rom[at + 2]) & 0xFFFF, "m"
        return 1, box % {0: ",%s+", 1: ",%s++", 2: ",-%s", 3: ",--%s", 4: ",%s", 5: "b,%s", 6: "a,%s", 7: "e,%s", 10: "f,%s", 11: "d,%s", 14: "w,%s"}[k] % r, None, None

    def decode(self, rom, off, pc=None, dp=None):
        if off < 0 or off >= len(rom):
            return None
        pc = off if pc is None else pc
        rom = bytes(rom[off:off + 8])
        n = len(rom)
        rom += bytes(8)
        i = self._decode(rom, pc, dp)
        if i and i.size > n:
            return None
        if i is None or self.assemble(i.text(), pc) != rom[:i.size]:
            i = Ins()
            i.size, i.mnem, i.form, i.flow = 1, "db.%02x" % rom[0], "", "odd"
            i.target = i.mem = i.rw = i.port = i.imm16 = i.val = i.kind = i.parts = None
        return i

    def _decode(self, rom, pc, dp):
        c, at = rom[0], 1
        if c in (0x10, 0x11):
            c, at = c << 8 | rom[1], 2
        if c not in self.table:
            return None
        i = Ins()
        i.mnem, mode = self.table[c]
        i.target = i.mem = i.rw = i.port = i.imm16 = i.val = i.kind = i.parts = None
        i.flow = {"rts": "ret", "rti": "reti", "jmp": "jp", "jsr": "call", "bsr": "call", "lbsr": "call", "bra": "jp", "lbra": "jp"}.get(i.mnem, "")
        i.form, lead = "", ""
        if mode.startswith("imm8+"):
            lead, mode, at = "#$%02X, " % rom[at], mode[5:], at + 1
        if mode == "imm8":
            i.form, i.size = "#$%02X" % rom[at], at + 1
        elif mode == "imm16":
            i.val = i.imm16 = rom[at] << 8 | rom[at + 1]
            i.form, i.kind, i.parts, i.size = "#%s", "w", "$%04X" % i.val, at + 2
        elif mode == "imm32":
            i.form, i.size = "#$" + rom[at:at + 4].hex().upper(), at + 4
        elif mode in ("rel8", "rel16"):
            i.size = at + (1 if mode == "rel8" else 2)
            i.target = i.val = pc + i.size + (_s8(rom[at]) if mode == "rel8" else rom[at] << 8 | rom[at + 1]) & 0xFFFF
            i.form, i.kind, i.parts = "%s", "t", "$%04X" % i.val
            if not i.flow:
                i.flow = "jrc"
        elif mode == "dir":
            i.form, i.parts, i.size, i.kind = lead + "<%s", "$%02X" % rom[at], at + 1, "m"
            if dp is None:
                i.form %= i.parts
            else:
                i.mem = i.val = dp << 8 | rom[at]
        elif mode == "ext":
            i.val = i.mem = rom[at] << 8 | rom[at + 1]
            i.form, i.kind, i.parts, i.size = lead + "%s", "m", "$%04X" % i.val, at + 2
        elif mode == "idx":
            x = self._index(rom, at, lambda k: pc + at + k)
            if x is None:
                return None
            k, s, i.val, i.kind = x
            i.size, i.form = at + k, lead + s
            if i.val is not None:
                i.parts = "$%04X" % i.val
                if i.kind == "w" or i.mnem.startswith("lea"):
                    i.imm16 = i.val
                else:
                    i.mem = i.val
        elif mode == "pair":
            a, b = self.regs[rom[at] >> 4], self.regs[rom[at] & 15]
            if a is None or b is None:
                return None
            i.form, i.size = a + ", " + b, at + 1
            if b == "pc" or i.mnem == "exg" and a == "pc":
                i.flow = "jphl"
        elif mode == "stack":
            other = "u" if i.mnem[3] == "s" else "s"
            i.form, i.size = ", ".join(s or other for b, s in enumerate(STACK) if rom[at] >> b & 1) or "-", at + 1
            if rom[at] & 0x80 and i.mnem[:3] == "pul":
                i.flow = "ret"
        elif mode == "bit":
            p = rom[at]
            if p >> 6 == 3:
                return None
            i.form, i.size = "%s.%d, <$%02X.%d" % (("cc", "a", "b")[p >> 6], p & 7, rom[at + 1], p >> 3 & 7), at + 2
        elif mode[:3] == "tfm":
            a, b = self.regs[rom[at] >> 4], self.regs[rom[at] & 15]
            if rom[at] >> 4 > 4 or rom[at] & 15 > 4:
                return None
            f = TFM[int(mode[3])]
            i.form, i.size = "%s%s, %s%s" % (a, f[0], b, f[1]), at + 1
        else:
            i.size = at
        if i.mnem in ("jmp", "jsr"):
            if mode in ("ext", "dir") and i.mem is not None:
                i.target, i.kind, i.mem = i.mem, "t", None
            elif i.mnem == "jmp" or mode == "dir":
                i.flow = "jphl" if i.mnem == "jmp" else "callhl"
            else:
                i.flow = "callhl"
        if i.mem is not None:
            i.rw = "r" if "[" in i.form else "w" if i.mnem in STORES else "m" if i.mnem in CHANGES else "r"
        return i

    def assemble(self, text, pc=0, resolve=None):
        mnem, _, rest = text.strip().partition(" ")
        rest = rest.replace(" ", "")

        def num(s):
            neg = s.startswith("-")
            s = s[1:] if neg else s
            if s.startswith("$"):
                return -int(s[1:], 16) if neg else int(s[1:], 16)
            v = resolve(s) if resolve else None
            if v is None:
                raise ValueError("unknown symbol %r" % s)
            return v & 0xFFFF      # RAM under a ROM is named with a 1 in front

        def index(s, at):
            ind = 0
            if s[0] == "[":
                ind, s = 0x10, s[1:-1]
                if "," not in s:
                    return bytes([0x9F]) + num(s).to_bytes(2, "big")
            a, _, r = s.partition(",")
            if r == "pcr":
                if a[0] == "<":
                    d = num(a[1:]) - (at + 2) + 0x8000 & 0xFFFF
                    if not 0x7F80 <= d < 0x8080:
                        raise ValueError("too far: %r" % text)
                    return bytes([0x8C | ind, d - 0x8000 & 255])
                return bytes([0x8D | ind]) + (num(a) - (at + 3) & 0xFFFF).to_bytes(2, "big")
            if r.strip("+-") == "w":
                n = {("", "w"): 0, ("", "w++"): 2, ("", "--w"): 3}.get((a, r), 1)
                p = (0x90 if ind else 0x8F) | n << 5
                return bytes([p]) + (num(a).to_bytes(2, "big") if n == 1 else b"")
            base = 0x80 | IDX.index(r.strip("+-")) << 5 | ind
            if not a:
                return bytes([base | {"": 4, "+": 0, "++": 1, "-": 2, "--": 3}[r.replace(r.strip("+-"), "")]])
            if a in ("a", "b", "d", "e", "f", "w"):
                return bytes([base | {"b": 5, "a": 6, "e": 7, "f": 10, "d": 11, "w": 14}[a]])
            short = a[0] == "<"
            a = a.lstrip("<")
            m = re.fullmatch(r"-?\$([0-9A-Fa-f]+)", a)
            v = num(a)
            if not m or len(m.group(1)) == 4:
                return bytes([base | 9]) + (v & 0xFFFF).to_bytes(2, "big")
            if -16 <= v < 16 and not short and not ind:
                return bytes([base & 0x60 | v & 31])
            if not -128 <= v < 128:
                raise ValueError("offset too large in %r" % text)
            return bytes([base | 8, v & 255])

        for c, mode in self.asm.get(mnem, ()):
            out, s = bytearray(c.to_bytes(2, "big") if c > 255 else [c]), rest
            if mode.startswith("imm8+"):
                a, _, s = s.partition(",")
                out.append(num(a[1:]))
                mode = mode[5:]
            kind = "inh" if not s else "imm" if s[0] == "#" else "idx" if "," in s or s[0] == "[" else "dir" if s[0] == "<" else "ext"
            if mode in ("dir", "ext", "idx", "inh") and mode != kind or (mode[:3] == "imm") != (kind == "imm"):
                continue
            if mode[:3] == "imm":
                v, k = num(s[1:]), int(mode[3:]) // 8
                out += v.to_bytes(k, "big")
            elif mode[:3] == "rel":
                k = int(mode[3:]) // 8
                d = (num(s) - (pc + len(out) + k) + 0x8000 & 0xFFFF) - 0x8000
                if k == 1 and not -128 <= d < 128:
                    raise ValueError("branch too far in %r" % text)
                out += (d & (255 if k == 1 else 0xFFFF)).to_bytes(k, "big")
            elif mode == "dir":
                out.append(num(s[1:]) & 255)
            elif mode == "ext":
                out += num(s).to_bytes(2, "big")
            elif mode == "idx":
                out += index(s, pc + len(out))
            elif mode == "pair":
                a, b = s.split(",")
                out.append(self.regs.index(a) << 4 | self.regs.index(b))
            elif mode == "stack":
                other = "u" if mnem[3] == "s" else "s"
                out.append(sum(1 << (6 if x == other else STACK.index(x)) for x in s.split(",") if x != "-"))
            elif mode == "bit":
                m = re.fullmatch(r"(cc|a|b)\.(\d),<\$(..)\.(\d)", s)
                out += bytes([("cc", "a", "b").index(m.group(1)) << 6 | int(m.group(4)) << 3 | int(m.group(2)), int(m.group(3), 16)])
            elif mode[:3] == "tfm":
                a, b = s.split(",")
                if (a.strip("dxyus"), b.strip("dxyus")) != TFM[int(mode[3])]:
                    continue
                out.append(self.regs.index(a.rstrip("+-")) << 4 | self.regs.index(b.rstrip("+-")))
            return bytes(out)
        raise ValueError("cannot assemble %r" % text)


_CORE = Core(False)
decode, assemble = _CORE.decode, _CORE.assemble


def samples(core):
    """Every opcode with every byte behind it, and some values behind that."""
    for c in range(0x300):
        head = bytes([c]) if c < 256 else bytes([0x10 + (c >> 8) - 1, c & 255])
        if c in (0x10, 0x11):
            continue
        for p in range(256):
            for tail in ((0x00, 0x05, 0x80, 0xFE), (0xFF, 0xF3, 0x12, 0x34)):
                yield head + bytes([p]) + bytes(tail)


def plain(s):
    """The text of this module and the one of unidasm in one form: no spaces, no $, no case, no marks for the length."""
    s = s.lower()
    for a, b in ((" ", ""), ("<", ""), (">", ""), ("pcr", "pc"), (";", ","), ("0.d", "0")):
        s = s.replace(a, b)
    s = re.sub(r"\$([89a-f][0-9a-f]{3})(?=,[xyusw]\b)", lambda m: "-$%x" % (0x10000 - int(m.group(1), 16)), s)      # a 16-bit offset with its sign
    s = re.sub(r"^(b\w+|ldbt|stbt)(cc|a|b)\.(\d),(\$..)\.(\d)$", r"\1\2,\5,\3,\4", s)
    m = re.fullmatch(r"((?:psh|pul)[su])([a-z,]*)-?", s)
    if m:                                       # a list of registers in any order, a and b also as d
        return m.group(1) + ",".join(sorted(m.group(2).replace("dp", "@").replace("d", "a,b").split(",")))
    return re.sub(r"\$0*(?=[0-9a-f])", "", s)


def undocumented(core, s):
    """Does unidasm give a meaning to these bytes that the data sheet does not? An opcode left out of the table, a
    register number without a register, or an index byte whose unused bits are not zero."""
    c, at = (s[0] << 8 | s[1], 2) if s[0] in (0x10, 0x11) else (s[0], 1)
    if c not in core.table:
        return True
    mode = core.table[c][1]
    at += mode.startswith("imm8+")
    p = s[at]
    if mode.endswith("idx") and p & 0x80:
        return p & 15 in (7, 10, 14) or p & 15 in (12, 13) and p & 0x60 or p & 15 == 15 and p != 0x9F or p & 0x1D == 0x10
    return mode == "pair" and None in (core.regs[p >> 4], core.regs[p & 15]) or mode[:3] == "tfm" or mode == "bit" and p >> 6 == 3


def test(unidasm=None):
    import os
    import subprocess
    import tempfile
    for core, arch in ((Core(False), "m6809"), (Core(True), "hd6309")):
        pc, rom, rows = 0x4000, bytearray(), []
        good = odd = 0
        for s in samples(core):
            i = core.decode(s, 0, pc)
            if i.flow == "odd":
                odd += 1
                continue
            assert core.assemble(i.text(), pc) == s[:i.size]
            good += 1
        for hexa, text in (("a645", "lda   $05,u"), ("a68845", "lda   $45,x"), ("a68805", "lda   <$05,x"), ("ae9f1234", "ldx   [$1234]"), ("108e1234", "ldy   #$1234"),
                           ("3596", "puls  a, b, x, pc"), ("a68cfd", "lda   <$4000,pcr"), ("9645", "lda   <$45"), ("27fe", "beq   $4000"), ("1f8b", "tfr   a, dp"),
                           ("a7c0", "sta   ,u+"), ("eca9fff0", "ldd   $FFF0,y"), ("edf1", "std   [,s++]")):
            b = bytes.fromhex(hexa)
            assert core.decode(b, 0, pc).text() == text and core.assemble(text, pc) == b, (hexa, core.decode(b, 0, pc).text())
        print("%s: %d forms to text and back, %d are no instructions" % (arch, good, odd))
        if not unidasm:
            continue
        cells = list(samples(core))             # unidasm reads on from where an instruction ends: a file of cells of 16 bytes, one call
        fd, name = tempfile.mkstemp(dir=".", suffix=".bin")
        pad = 0x12                              # nop
        with os.fdopen(fd, "wb") as f:
            for s in cells:
                f.write(s + bytes([pad]) * (16 - len(s)))
        out = subprocess.run([unidasm, os.path.basename(name), "-arch", arch, "-norawbytes"], capture_output=True, text=True).stdout
        os.unlink(name)
        theirs = {}
        for ln in out.splitlines():
            a, _, t = ln.partition(":")
            theirs[int(a, 16)] = t.strip()
        bad, n, ill = {}, 0, 0
        for k, s in enumerate(cells):
            i, t = core.decode(s, 0, k * 16 & 0xFFFF), theirs.get(k * 16)
            size = next(j for j in range(1, 17) if k * 16 + j in theirs or k * 16 + j == len(cells) * 16)
            mine = i.text()
            if i.flow == "odd":
                ill += 1
                if not t.lower().startswith("fcb") and not undocumented(core, s):
                    bad.setdefault((s[:2].hex() if s[0] in (0x10, 0x11) else s[:1].hex(), "only theirs"), (s.hex(), t))
                continue
            n += 1
            if plain(mine) != plain(t) or i.size != size:
                bad.setdefault((s[:2].hex() if s[0] in (0x10, 0x11) else s[:1].hex(), "other text"), (s.hex(), mine, t, i.size, size))
        print("%s: %d forms compared with unidasm, %d are no instructions; %d opcodes differ" % (arch, n, ill, len(bad)))
        for k, v in list(bad.items())[:20]:
            print("  ", *k, *v)


if __name__ == "__main__":
    test(*sys.argv[2:]) if sys.argv[1:2] == ["--test"] else print(__doc__)
