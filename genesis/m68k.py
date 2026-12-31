#!/usr/bin/env python3
"""Motorola 68000 instruction decoder (the plain 68000 of the Genesis: no
68010/68020 forms, which are reported as illegal).

    ins = decode(rom, 0x200)            # None if the bytes are not an instruction
    ins.size, ins.mnem, ins.ops         # 4, "move.w", [Operand, Operand]
    ins.flow                            # "seq" "jmp" "jsr" "bra" "bcc" "bsr" "ret" "stop"
    ins.target                          # static branch/jump/call target, or None
    ins.refs                            # [(address, kind)]: r read, w write, m modify,
                                        #   p pointer taken (lea/pea), c call, j jump, i immediate
    ins.text(sym)                       # "move.w  (Table,pc,d0.w),d1"; sym(addr) names addresses

    assemble(text, pc, resolve)         # the bytes of that text again (resolve: name -> address)

Addresses are 24-bit bus addresses: absolute short operands are sign-extended
and masked, so work RAM shows as $FFxxxx however it was written. A long whose
top byte is not the usual one for its address (00 below $E00000, FF from
there) is written with all eight digits and never by name, so that the text
always gives the same bytes back.

    m68k.py --test                      every opcode with random extension words to text and back
    m68k.py game.md 000200 [24]         decode from an address
"""
import re

SIZES = "bwl"
CC = ["t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le"]


def ext32(addr):
    """The long an assembler writes for a 24-bit bus address."""
    return addr | 0xFF000000 if addr >= 0xE00000 else addr


def plain(value):
    """True if a long is the usual way to write its 24-bit address."""
    return ext32(value & 0xFFFFFF) == value


class Operand:
    """kind: dn an ind postinc predec disp index absw absl pcdisp pcindex imm
    reglist ccr sr usp; addr is the bus address for abs and pc forms. number: this long immediate is no address."""
    __slots__ = ("kind", "reg", "value", "addr", "xreg", "size", "number")

    def __init__(self, kind, reg=None, value=None, addr=None, xreg=None, size=None):
        self.kind, self.reg, self.value, self.addr, self.xreg, self.size = kind, reg, value, addr, xreg, size
        self.number = False

    def text(self, sym=None):
        k = self.kind
        if k == "dn":
            return "d%d" % self.reg
        if k == "an":
            return "a%d" % self.reg if self.reg < 7 else "sp"
        an = "a%d" % self.reg if self.reg is not None and self.reg < 7 else "sp"
        if k == "ind":
            return "(%s)" % an
        if k == "postinc":
            return "(%s)+" % an
        if k == "predec":
            return "-(%s)" % an
        if k == "disp":
            return "%s(%s)" % (_shex(self.value), an)
        if k == "index":
            return "%s(%s,%s)" % (_shex(self.value) if self.value else "", an, self.xreg)
        if k == "absl" and not plain(self.value):
            return "($%08X).l" % self.value
        if k in ("absw", "absl"):
            name = sym(self.addr) if sym else None
            return "(%s).%s" % (name or "$%06X" % self.addr, k[-1])
        if k == "pcdisp":
            name = sym(self.addr) if sym else None
            return "%s(pc)" % (name or "$%06X" % self.addr)
        if k == "pcindex":
            name = sym(self.addr) if sym else None
            return "%s(pc,%s)" % (name or "$%06X" % self.addr, self.xreg)
        if k == "imm":
            if self.size == "l" and sym and not self.number and self.value >= 0x200 and plain(self.value):
                name = sym(self.value & 0xFFFFFF)
                if name:
                    return "#" + name
            if self.size == "b" and self.value > 0xFF:      # a negative byte written as a whole word
                return "#-$%X" % (0x10000 - self.value)
            return "#$%X" % self.value if self.value > 9 else "#%d" % self.value
        if k == "reglist":
            return _reglist(self.value)
        if k == "target":
            name = sym(self.addr) if sym else None
            return name or "$%06X" % self.addr
        return k                                            # ccr sr usp


def _shex(v):
    return "-$%X" % -v if v < 0 else "$%X" % v


def _reglist(mask):
    """Register list for movem, bit 0 = d0 ... bit 15 = a7."""
    names = ["d%d" % i for i in range(8)] + ["a%d" % i for i in range(7)] + ["sp"]
    out, i = [], 0
    while i < 16:
        if mask >> i & 1:
            j = i
            while j + 1 < 16 and mask >> (j + 1) & 1 and (j + 1) // 8 == i // 8:
                j += 1
            out.append(names[i] if i == j else "%s-%s" % (names[i], names[j]))
            i = j + 1
        else:
            i += 1
    return "/".join(out)


class Ins:
    __slots__ = ("addr", "size", "mnem", "ops", "flow", "target", "refs")

    def __init__(self, addr, size, mnem, ops, flow="seq", target=None, refs=()):
        self.addr, self.size, self.mnem, self.ops = addr, size, mnem, ops
        self.flow, self.target, self.refs = flow, target, list(refs)

    def text(self, sym=None):
        if not self.ops:
            return self.mnem
        return "%-8s%s" % (self.mnem, ",".join(o.text(sym) for o in self.ops))

    def __repr__(self):
        return "%06X  %s" % (self.addr, self.text())


class _Bad(Exception):
    pass


class _Reader:
    def __init__(self, mem, pc, base=0):
        self.mem, self.pc, self.start, self.base = mem, pc, pc, base

    def word(self):
        o = self.pc - self.base
        if o < 0 or o + 2 > len(self.mem):
            raise _Bad
        self.pc += 2
        return self.mem[o] << 8 | self.mem[o + 1]

    def long(self):
        return self.word() << 16 | self.word()


def _s8(v):
    return v - 0x100 if v & 0x80 else v


def _s16(v):
    return v - 0x10000 if v & 0x8000 else v


# effective address classes: which (mode, reg) pairs are allowed
def _allowed(mode, reg, cls):
    m = mode if mode < 7 else 7 + reg
    if m > 11:
        return False
    # m: 0 dn 1 an 2 ind 3 postinc 4 predec 5 disp 6 index 7 absw 8 absl 9 pcdisp 10 pcindex 11 imm
    return m in {
        "all": (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
        "data": (0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
        "dataalt": (0, 2, 3, 4, 5, 6, 7, 8),
        "datanoimm": (0, 2, 3, 4, 5, 6, 7, 8, 9, 10),
        "alt": (0, 1, 2, 3, 4, 5, 6, 7, 8),
        "memalt": (2, 3, 4, 5, 6, 7, 8),
        "control": (2, 5, 6, 7, 8, 9, 10),
        "controlalt": (2, 5, 6, 7, 8),
        "movem_to_mem": (2, 4, 5, 6, 7, 8),
        "movem_to_reg": (2, 3, 5, 6, 7, 8, 9, 10),
    }[cls]


def _ea(r, mode, reg, size, cls):
    if not _allowed(mode, reg, cls):
        raise _Bad
    if mode == 0:
        return Operand("dn", reg)
    if mode == 1:
        if size == "b":
            raise _Bad
        return Operand("an", reg)
    if mode == 2:
        return Operand("ind", reg)
    if mode == 3:
        return Operand("postinc", reg)
    if mode == 4:
        return Operand("predec", reg)
    if mode == 5:
        return Operand("disp", reg, _s16(r.word()))
    if mode == 6:
        ext = r.word()
        if ext & 0x0700:
            raise _Bad
        return Operand("index", reg, _s8(ext & 0xFF), xreg=_xreg(ext))
    if reg == 0:
        return Operand("absw", addr=_s16(r.word()) & 0xFFFFFF)
    if reg == 1:
        v = r.long()
        return Operand("absl", addr=v & 0xFFFFFF, value=v)
    if reg == 2:
        base = r.pc
        return Operand("pcdisp", addr=(base + _s16(r.word())) & 0xFFFFFF)
    if reg == 3:
        base = r.pc
        ext = r.word()
        if ext & 0x0700:
            raise _Bad
        return Operand("pcindex", addr=(base + _s8(ext & 0xFF)) & 0xFFFFFF, xreg=_xreg(ext))
    if size == "b":
        v = r.word()
        if v & 0xFF00 and v < 0xFF80:
            raise _Bad                                      # assemblers leave the upper byte clear, or sign-extend
        return Operand("imm", value=v, size=size)
    if size == "w":
        return Operand("imm", value=r.word(), size=size)
    return Operand("imm", value=r.long(), size=size)


def _xreg(ext):
    return "%s%d.%s" % ("a" if ext & 0x8000 else "d", ext >> 12 & 7, "l" if ext & 0x800 else "w")


_MEM = ("absw", "absl", "pcdisp", "pcindex")


def decode(mem, pc, base=0):
    """Decode the instruction at bus address `pc`; `mem[0]` is bus address `base`."""
    if pc & 1:
        return None
    r = _Reader(mem, pc, base)
    try:
        got = _decode(r)
    except _Bad:
        return None
    if got is None:
        return None
    mnem, ops, flow, target, access = got
    ins = Ins(pc, r.pc - pc, mnem, ops, flow, target)
    # access: per operand r/w/m/p (or None) for memory references
    for op, how in zip(ops, access):
        if op.kind in _MEM and how:
            ins.refs.append((op.addr, how))
        elif op.kind == "imm" and op.size == "l" and op.value >= 0x200 and plain(op.value):
            ins.refs.append((op.value & 0xFFFFFF, "i"))
    if target is not None:
        ins.refs.append((target, "c" if flow in ("jsr", "bsr") else "j"))
    return ins


def _decode(r):
    op = r.word()
    top = op >> 12
    mode, reg = op >> 3 & 7, op & 7
    r9 = op >> 9 & 7
    szbits = op >> 6 & 3

    if top == 0:
        if op & 0x100:
            if mode == 1:                                   # movep
                size = "l" if op & 0x40 else "w"
                mem = Operand("disp", reg, _s16(r.word()))
                dn = Operand("dn", r9)
                return ("movep." + size, [dn, mem] if op & 0x80 else [mem, dn], "seq", None, (None, None))
            name = ("btst", "bchg", "bclr", "bset")[szbits]
            ea = _ea(r, mode, reg, "b", "data" if szbits == 0 else "dataalt")
            return (name, [Operand("dn", r9), ea], "seq", None, (None, "r" if szbits == 0 else "m"))
        if r9 == 4:                                         # bit number in an immediate word
            name = ("btst", "bchg", "bclr", "bset")[szbits]
            n = r.word()
            if n & 0xFF00:
                raise _Bad
            ea = _ea(r, mode, reg, "b", "datanoimm" if szbits == 0 else "dataalt")
            return (name, [Operand("imm", value=n, size="b"), ea], "seq", None, (None, "r" if szbits == 0 else "m"))
        if r9 == 7 or szbits == 3:
            raise _Bad
        name = ("ori", "andi", "subi", "addi", None, "eori", "cmpi")[r9]
        size = SIZES[szbits]
        if mode == 7 and reg == 4:                          # to ccr / sr
            if name not in ("ori", "andi", "eori") or size == "l":
                raise _Bad
            imm = _ea(r, 7, 4, size, "all")
            return (name, [imm, Operand("ccr" if size == "b" else "sr")], "seq", None, (None, None))
        imm = _ea(r, 7, 4, size, "all")
        ea = _ea(r, mode, reg, size, "dataalt")
        return (name + "." + size, [imm, ea], "seq", None, (None, "r" if name == "cmpi" else "m"))

    if top in (1, 2, 3):                                    # move
        size = {1: "b", 3: "w", 2: "l"}[top]
        src = _ea(r, mode, reg, size, "all")
        dmode, dreg = op >> 6 & 7, r9
        if dmode == 1:
            if size == "b":
                raise _Bad
            return ("movea." + size, [src, Operand("an", dreg)], "seq", None, ("r", None))
        dst = _ea(r, dmode, dreg, size, "dataalt")
        return ("move." + size, [src, dst], "seq", None, ("r", "w"))

    if top == 4:
        if op == 0x4AFC:
            return ("illegal", [], "stop", None, ())
        if op & 0x100:
            if szbits == 3:
                return ("lea", [_ea(r, mode, reg, "l", "control"), Operand("an", r9)], "seq", None, ("p", None))
            if szbits == 2:
                return ("chk", [_ea(r, mode, reg, "w", "data"), Operand("dn", r9)], "seq", None, ("r", None))
            raise _Bad
        sub = op >> 8 & 0xF
        if sub in (0, 2, 4, 6):
            if szbits == 3:
                if sub == 0:
                    return ("move", [Operand("sr"), _ea(r, mode, reg, "w", "dataalt")], "seq", None, (None, "w"))
                if sub == 4:
                    return ("move", [_ea(r, mode, reg, "w", "data"), Operand("ccr")], "seq", None, ("r", None))
                if sub == 6:
                    return ("move", [_ea(r, mode, reg, "w", "data"), Operand("sr")], "seq", None, ("r", None))
                raise _Bad
            name = {0: "negx", 2: "clr", 4: "neg", 6: "not"}[sub]
            size = SIZES[szbits]
            return (name + "." + size, [_ea(r, mode, reg, size, "dataalt")], "seq", None,
                    ("w" if name == "clr" else "m",))
        if sub == 8:
            if szbits == 0:
                return ("nbcd", [_ea(r, mode, reg, "b", "dataalt")], "seq", None, ("m",))
            if szbits == 1:
                if mode == 0:
                    return ("swap", [Operand("dn", reg)], "seq", None, (None,))
                return ("pea", [_ea(r, mode, reg, "l", "control")], "seq", None, ("p",))
            size = "l" if szbits == 3 else "w"
            if mode == 0:
                return ("ext." + size, [Operand("dn", reg)], "seq", None, (None,))
            mask = r.word()
            ea = _ea(r, mode, reg, size, "movem_to_mem")
            if mode == 4:                                   # predecrement: the mask is reversed
                mask = int("{:016b}".format(mask)[::-1], 2)
            return ("movem." + size, [Operand("reglist", value=mask), ea], "seq", None, (None, "w"))
        if sub == 0xA:
            if szbits == 3:
                return ("tas", [_ea(r, mode, reg, "b", "dataalt")], "seq", None, ("m",))
            size = SIZES[szbits]
            return ("tst." + size, [_ea(r, mode, reg, size, "dataalt")], "seq", None, ("r",))
        if sub == 0xC:
            if szbits < 2:
                raise _Bad
            size = "l" if szbits == 3 else "w"
            mask = r.word()
            ea = _ea(r, mode, reg, size, "movem_to_reg")
            return ("movem." + size, [ea, Operand("reglist", value=mask)], "seq", None, ("r", None))
        if sub == 0xE:
            if szbits == 2:
                ea = _ea(r, mode, reg, "l", "control")
                return ("jsr", [ea], "jsr", ea.addr if ea.kind in ("absw", "absl", "pcdisp") else None, (None,))
            if szbits == 3:
                ea = _ea(r, mode, reg, "l", "control")
                return ("jmp", [ea], "jmp", ea.addr if ea.kind in ("absw", "absl", "pcdisp") else None, (None,))
            if szbits == 0:
                raise _Bad
            low = op & 0x3F
            if low < 0x10:
                return ("trap", [Operand("imm", value=low, size="b")], "seq", None, (None,))
            if low < 0x18:
                return ("link", [Operand("an", reg), Operand("imm", value=r.word(), size="w")], "seq", None, (None, None))
            if low < 0x20:
                return ("unlk", [Operand("an", reg)], "seq", None, (None,))
            if low < 0x28:
                return ("move", [Operand("an", reg), Operand("usp")], "seq", None, (None, None))
            if low < 0x30:
                return ("move", [Operand("usp"), Operand("an", reg)], "seq", None, (None, None))
            if low == 0x30:
                return ("reset", [], "seq", None, ())
            if low == 0x31:
                return ("nop", [], "seq", None, ())
            if low == 0x32:
                return ("stop", [Operand("imm", value=r.word(), size="w")], "seq", None, (None,))
            if low == 0x33:
                return ("rte", [], "ret", None, ())
            if low == 0x35:
                return ("rts", [], "ret", None, ())
            if low == 0x36:
                return ("trapv", [], "seq", None, ())
            if low == 0x37:
                return ("rtr", [], "ret", None, ())
            raise _Bad
        raise _Bad

    if top == 5:
        if szbits == 3:
            cc = CC[op >> 8 & 0xF]
            if mode == 1:                                   # dbcc
                base = r.pc
                target = (base + _s16(r.word())) & 0xFFFFFF
                if target & 1:
                    raise _Bad
                name = "dbra" if cc == "f" else "db" + cc
                return (name, [Operand("dn", reg), Operand("target", addr=target)], "bcc", target, (None, None))
            return ("s" + cc, [_ea(r, mode, reg, "b", "dataalt")], "seq", None, ("w",))
        size = SIZES[szbits]
        ea = _ea(r, mode, reg, size, "alt")
        return (("subq." if op & 0x100 else "addq.") + size,
                [Operand("imm", value=r9 or 8, size="b"), ea], "seq", None, (None, "m"))

    if top == 6:
        cc = op >> 8 & 0xF
        base = r.pc
        d = op & 0xFF
        if d == 0:
            disp, suffix = _s16(r.word()), ".w"
        elif d == 0xFF:
            raise _Bad
        else:
            disp, suffix = _s8(d), ".s"
        target = (base + disp) & 0xFFFFFF
        if target & 1:
            raise _Bad
        name = ("bra", "bsr")[cc] if cc < 2 else "b" + CC[cc]
        flow = "bra" if cc == 0 else "bsr" if cc == 1 else "bcc"
        return (name + suffix, [Operand("target", addr=target)], flow, target, (None,))

    if top == 7:
        if op & 0x100:
            raise _Bad
        v = op & 0xFF
        o = Operand("imm", value=v, size="b")
        if v & 0x80:
            o = _Neg(v - 0x100)
        return ("moveq", [o, Operand("dn", r9)], "seq", None, (None, None))

    if top in (8, 0xC):
        name = "or" if top == 8 else "and"
        opmode = op >> 6 & 7
        if opmode == 3 or opmode == 7:
            n = ("div" if top == 8 else "mul") + ("u" if opmode == 3 else "s")
            return (n, [_ea(r, mode, reg, "w", "data"), Operand("dn", r9)], "seq", None, ("r", None))
        if opmode == 4 and mode < 2:
            n = "sbcd" if top == 8 else "abcd"
            k = "predec" if mode else "dn"
            return (n, [Operand(k, reg), Operand(k, r9)], "seq", None, (None, None))
        if top == 0xC and mode < 2 and opmode in (5, 6):
            if opmode == 5:
                k = "an" if mode else "dn"
                return ("exg", [Operand(k, r9), Operand(k, reg)], "seq", None, (None, None))
            if mode == 1:
                return ("exg", [Operand("dn", r9), Operand("an", reg)], "seq", None, (None, None))
            raise _Bad
        size = SIZES[opmode & 3]
        if opmode < 3:
            return (name + "." + size, [_ea(r, mode, reg, size, "data"), Operand("dn", r9)], "seq", None, ("r", None))
        return (name + "." + size, [Operand("dn", r9), _ea(r, mode, reg, size, "memalt")], "seq", None, (None, "m"))

    if top in (9, 0xD):
        name = "sub" if top == 9 else "add"
        opmode = op >> 6 & 7
        if opmode in (3, 7):
            size = "w" if opmode == 3 else "l"
            return (name + "a." + size, [_ea(r, mode, reg, size, "all"), Operand("an", r9)], "seq", None, ("r", None))
        size = SIZES[opmode & 3]
        if opmode < 3:
            return (name + "." + size, [_ea(r, mode, reg, size, "all"), Operand("dn", r9)], "seq", None, ("r", None))
        if mode < 2:
            k = "predec" if mode else "dn"
            return (name + "x." + size, [Operand(k, reg), Operand(k, r9)], "seq", None, (None, None))
        return (name + "." + size, [Operand("dn", r9), _ea(r, mode, reg, size, "memalt")], "seq", None, (None, "m"))

    if top == 0xB:
        opmode = op >> 6 & 7
        if opmode in (3, 7):
            size = "w" if opmode == 3 else "l"
            return ("cmpa." + size, [_ea(r, mode, reg, size, "all"), Operand("an", r9)], "seq", None, ("r", None))
        size = SIZES[opmode & 3]
        if opmode < 3:
            return ("cmp." + size, [_ea(r, mode, reg, size, "all"), Operand("dn", r9)], "seq", None, ("r", None))
        if mode == 1:
            return ("cmpm." + size, [Operand("postinc", reg), Operand("postinc", r9)], "seq", None, (None, None))
        return ("eor." + size, [Operand("dn", r9), _ea(r, mode, reg, size, "dataalt")], "seq", None, (None, "m"))

    if top == 0xE:
        left = "l" if op & 0x100 else "r"
        if szbits == 3:
            if op & 0x800:
                raise _Bad
            name = ("as", "ls", "rox", "ro")[r9 & 3] + left
            return (name + ".w", [_ea(r, mode, reg, "w", "memalt")], "seq", None, ("m",))
        name = ("as", "ls", "rox", "ro")[op >> 3 & 3] + left + "." + SIZES[szbits]
        src = Operand("dn", r9) if op & 0x20 else Operand("imm", value=r9 or 8, size="b")
        return (name, [src, Operand("dn", reg)], "seq", None, (None, None))

    raise _Bad                                              # line A, line F


class _Neg(Operand):
    """moveq with a negative value."""

    def __init__(self, v):
        Operand.__init__(self, "imm", value=v & 0xFFFFFFFF, size="b")
        self._v = v

    def text(self, sym=None):
        return "#-$%X" % -self._v if self._v < -9 else "#%d" % self._v


# ---- the way back: text to bytes ------------------------------------------

_AREG = {"a%d" % i: i for i in range(7)}
_AREG["sp"] = 7
_DREG = {"d%d" % i: i for i in range(8)}
_IMMOPS = {"ori": 0, "andi": 1, "subi": 2, "addi": 3, "eori": 5, "cmpi": 6}
_BITOPS = {"btst": 0, "bchg": 1, "bclr": 2, "bset": 3}
_BRANCH = dict({"bra": 0, "bsr": 1}, **{"b" + c: i for i, c in enumerate(CC) if i > 1})
_DBCC = dict({"dbra": 1}, **{"db" + c: i for i, c in enumerate(CC) if i != 1})
_SCC = {"s" + c: i for i, c in enumerate(CC)}
_SHIFT = {n + d: (k, d == "l") for k, n in enumerate(("as", "ls", "rox", "ro")) for d in "lr"}
_ONE = {"negx": 0x4000, "clr": 0x4200, "neg": 0x4400, "not": 0x4600, "tst": 0x4A00}
_PLAIN = {"illegal": 0x4AFC, "reset": 0x4E70, "nop": 0x4E71, "rte": 0x4E73, "rts": 0x4E75, "trapv": 0x4E76,
          "rtr": 0x4E77}


def _split(s):
    """Operands of an instruction: commas outside parentheses and quotes."""
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and not depth:
            out.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    out.append(cur)
    return [o.strip() for o in out]


def number(s, resolve=None):
    """$hex, decimal, a name, or a name with +offset; a leading minus allowed."""
    s = s.strip()
    if s.startswith("-"):
        return -number(s[1:], resolve)
    if s.startswith("$"):
        return int(s[1:], 16)
    if s.isdigit():
        return int(s)
    v = resolve(s) if resolve else None
    if v is None and "+" in s:
        name, _, off = s.rpartition("+")
        v = resolve(name) if resolve else None
        if v is not None:
            v += number(off)
    if v is None:
        raise ValueError("unknown name %r" % s)
    return v


def _operand(s, resolve, reglist=False):
    """(kind, reg, value, xreg) for one operand's text."""
    if s in _DREG and not reglist:
        return ("dn", _DREG[s], None, None)
    if s in _AREG and not reglist:
        return ("an", _AREG[s], None, None)
    if s in ("ccr", "sr", "usp"):
        return (s, None, None, None)
    if reglist:
        mask = 0
        for part in s.split("/") if s else []:
            a, _, b = part.partition("-")
            lo = _DREG[a] if a in _DREG else 8 + _AREG[a]
            hi = lo if not b else _DREG[b] if b in _DREG else 8 + _AREG[b]
            for k in range(lo, hi + 1):
                mask |= 1 << k
        return ("reglist", None, mask, None)
    if s.startswith("#"):
        body = s[1:]
        v = number(body, resolve)
        named = not re.match(r"-?(\$[0-9A-Fa-f]+|\d+)$", body)
        return ("imm", None, ext32(v) if named else v, None)
    if s.startswith("-(") and s.endswith(")") and s[2:-1] in _AREG:
        return ("predec", _AREG[s[2:-1]], None, None)
    if s.startswith("(") and s.endswith(")+") and s[1:-2] in _AREG:
        return ("postinc", _AREG[s[1:-2]], None, None)
    if s.startswith("(") and s[-3:] in (").w", ").l"):
        body = s[1:-3]
        v = number(body, resolve)
        if s[-1] == "l" and not re.match(r"\$[0-9A-Fa-f]{8}$", body):
            v = ext32(v)
        return ("abs" + s[-1], None, v, None)
    if s.endswith(")"):
        i = s.rindex("(")
        head, inner = s[:i], [p.strip() for p in s[i + 1:-1].split(",")]
        if inner[0] == "pc":
            return ("pcdisp" if len(inner) == 1 else "pcindex", None, number(head, resolve), inner[1] if len(inner) > 1 else None)
        if inner[0] in _AREG:
            if len(inner) == 2:
                return ("index", _AREG[inner[0]], number(head) if head else 0, inner[1])
            if not head:
                return ("ind", _AREG[inner[0]], None, None)
            return ("disp", _AREG[inner[0]], number(head), None)
    return ("target", None, number(s, resolve), None)


def _fit(v, bits, what):
    if not -(1 << (bits - 1)) <= v < (1 << (bits - 1)):
        raise ValueError("%s does not fit in %d bits" % (what, bits))
    return v & ((1 << bits) - 1)


class _Asm:
    def __init__(self, pc):
        self.pc, self.words = pc, [0]

    def here(self):
        return self.pc + 2 * len(self.words)

    def long(self, v):
        self.words += [v >> 16 & 0xFFFF, v & 0xFFFF]

    def index(self, xreg, disp):
        m = re.match(r"([ad])([0-7])\.([wl])$", xreg)
        if not m:
            raise ValueError("bad index register %r" % xreg)
        self.words.append((0x8000 if m.group(1) == "a" else 0) | int(m.group(2)) << 12 |
                          (0x800 if m.group(3) == "l" else 0) | _fit(disp, 8, "index displacement"))

    def imm(self, o, size):
        v = o[2]
        if size == "l":
            self.long(v & 0xFFFFFFFF)
        elif size == "b":
            self.words.append(v & 0xFFFF if v < 0 else v & 0xFF)
        else:
            self.words.append(v & 0xFFFF)

    def ea(self, o, size=None):
        """Mode and register bits of an operand; its extension words are added."""
        kind, reg, v, xreg = o
        if kind == "dn":
            return reg
        if kind == "an":
            return 0x08 | reg
        if kind == "ind":
            return 0x10 | reg
        if kind == "postinc":
            return 0x18 | reg
        if kind == "predec":
            return 0x20 | reg
        if kind == "disp":
            self.words.append(_fit(v, 16, "displacement"))
            return 0x28 | reg
        if kind == "index":
            self.index(xreg, v)
            return 0x30 | reg
        if kind == "absw":
            v &= 0xFFFFFF
            if not (v < 0x8000 or v >= 0xFF8000):
                raise ValueError("$%06X is out of reach of a short address" % v)
            self.words.append(v & 0xFFFF)
            return 0x38
        if kind == "absl":
            self.long(v & 0xFFFFFFFF)
            return 0x39
        if kind == "pcdisp":
            self.words.append(_fit(v - self.here(), 16, "PC displacement"))
            return 0x3A
        if kind == "pcindex":
            self.index(xreg, v - self.here())
            return 0x3B
        if kind == "imm":
            self.imm(o, size)
            return 0x3C
        raise ValueError("no such operand here: %s" % kind)


def assemble(text, pc, resolve=None):
    """The bytes of one instruction as Ins.text() writes it. `resolve` turns a
    name into its address (or None). Raises ValueError for anything else."""
    parts = text.split(None, 1)
    mnem = parts[0]
    base, _, size = mnem.partition(".")
    movem = base == "movem"
    raw = _split(parts[1]) if len(parts) > 1 else []
    if movem:
        ops = [_operand(o, resolve, reglist=not (o.endswith(")") or o.endswith(")+") or o[-2:] in (".w", ".l")))
               for o in raw]
    else:
        ops = [_operand(o, resolve) for o in raw]
    a = _Asm(pc)
    w = a.words
    sz = SIZES.index(size) if size in ("b", "w", "l") else None
    k = [o[0] for o in ops]

    if mnem in _PLAIN:
        w[0] = _PLAIN[mnem]
    elif base in _IMMOPS and sz is None:                    # to ccr / sr
        w[0] = _IMMOPS[base] << 9 | (0x3C if k[1] == "ccr" else 0x7C)
        a.imm(ops[0], "b" if k[1] == "ccr" else "w")
    elif base in _IMMOPS:
        a.imm(ops[0], size)
        w[0] = _IMMOPS[base] << 9 | sz << 6 | a.ea(ops[1])
    elif base in _BITOPS and not size:
        if k[0] == "dn":
            w[0] = 0x0100 | ops[0][1] << 9 | _BITOPS[base] << 6 | a.ea(ops[1], "b")
        else:
            a.imm(ops[0], "b")
            w[0] = 0x0800 | _BITOPS[base] << 6 | a.ea(ops[1])
    elif base == "movep":
        mem, dn = (ops[1], ops[0]) if k[0] == "dn" else (ops[0], ops[1])
        w[0] = 0x0108 | dn[1] << 9 | (0x40 if size == "l" else 0) | (0x80 if k[0] == "dn" else 0) | mem[1]
        w.append(_fit(mem[2] or 0, 16, "displacement"))
    elif base in ("move", "movea") and sz is not None:
        top = {"b": 1, "w": 3, "l": 2}[size]
        src = a.ea(ops[0], size)
        dst = a.ea(ops[1])
        w[0] = top << 12 | (dst & 7) << 9 | (dst >> 3) << 6 | src
    elif mnem == "move":
        if k[0] == "sr":
            w[0] = 0x40C0 | a.ea(ops[1])
        elif k[1] == "ccr":
            w[0] = 0x44C0 | a.ea(ops[0], "w")
        elif k[1] == "sr":
            w[0] = 0x46C0 | a.ea(ops[0], "w")
        elif k[1] == "usp":
            w[0] = 0x4E60 | ops[0][1]
        elif k[0] == "usp":
            w[0] = 0x4E68 | ops[1][1]
        else:
            raise ValueError("move without a size")
    elif mnem == "lea":
        w[0] = 0x41C0 | ops[1][1] << 9 | a.ea(ops[0])
    elif mnem == "chk":
        w[0] = 0x4180 | ops[1][1] << 9 | a.ea(ops[0], "w")
    elif base in _ONE and sz is not None:
        w[0] = _ONE[base] | sz << 6 | a.ea(ops[0])
    elif mnem == "nbcd":
        w[0] = 0x4800 | a.ea(ops[0])
    elif mnem == "swap":
        w[0] = 0x4840 | ops[0][1]
    elif mnem == "pea":
        w[0] = 0x4840 | a.ea(ops[0])
    elif base == "ext":
        w[0] = (0x48C0 if size == "l" else 0x4880) | ops[0][1]
    elif movem:
        long_ = 0x40 if size == "l" else 0
        if k[0] == "reglist":
            mask = ops[0][2]
            if k[1] == "predec":
                mask = int("{:016b}".format(mask)[::-1], 2)
            w.append(mask)
            w[0] = 0x4880 | long_ | a.ea(ops[1])
        else:
            w.append(ops[1][2])
            w[0] = 0x4C80 | long_ | a.ea(ops[0])
    elif mnem == "tas":
        w[0] = 0x4AC0 | a.ea(ops[0])
    elif mnem in ("jsr", "jmp"):
        w[0] = (0x4E80 if mnem == "jsr" else 0x4EC0) | a.ea(ops[0])
    elif mnem == "trap":
        w[0] = 0x4E40 | ops[0][2] & 15
    elif mnem == "link":
        w[0] = 0x4E50 | ops[0][1]
        w.append(ops[1][2] & 0xFFFF)
    elif mnem == "unlk":
        w[0] = 0x4E58 | ops[0][1]
    elif mnem == "stop":
        w[0] = 0x4E72
        w.append(ops[0][2] & 0xFFFF)
    elif mnem in _DBCC:
        w[0] = 0x50C8 | _DBCC[mnem] << 8 | ops[0][1]
        w.append(_fit(ops[1][2] - (pc + 2), 16, "branch"))
    elif mnem in _SCC:
        w[0] = 0x50C0 | _SCC[mnem] << 8 | a.ea(ops[0])
    elif base in ("addq", "subq"):
        w[0] = 0x5000 | (ops[0][2] & 7) << 9 | (0x100 if base == "subq" else 0) | sz << 6 | a.ea(ops[1])
    elif base in _BRANCH and size in ("s", "w"):
        d = ops[0][2] - (pc + 2)
        if size == "s":
            if d in (0, -1):
                raise ValueError("a short branch cannot go there")
            w[0] = 0x6000 | _BRANCH[base] << 8 | _fit(d, 8, "branch")
        else:
            w[0] = 0x6000 | _BRANCH[base] << 8
            w.append(_fit(d, 16, "branch"))
    elif mnem == "moveq":
        w[0] = 0x7000 | ops[1][1] << 9 | ops[0][2] & 0xFF
    elif mnem in ("divu", "divs", "mulu", "muls"):
        w[0] = (0x8000 if mnem[0] == "d" else 0xC000) | ops[1][1] << 9 | (0x1C0 if mnem[3] == "s" else 0xC0) | a.ea(ops[0], "w")
    elif mnem in ("sbcd", "abcd"):
        w[0] = (0x8100 if mnem[0] == "s" else 0xC100) | ops[1][1] << 9 | (8 if k[0] == "predec" else 0) | ops[0][1]
    elif mnem == "exg":
        if k[0] == k[1]:
            w[0] = (0xC140 if k[0] == "dn" else 0xC148) | ops[0][1] << 9 | ops[1][1]
        else:
            w[0] = 0xC188 | ops[0][1] << 9 | ops[1][1]
    elif base in ("or", "and", "sub", "add") and sz is not None:
        top = {"or": 0x8000, "sub": 0x9000, "and": 0xC000, "add": 0xD000}[base]
        if k[1] == "dn":
            w[0] = top | ops[1][1] << 9 | sz << 6 | a.ea(ops[0], size)
        else:
            w[0] = top | ops[0][1] << 9 | (4 + sz) << 6 | a.ea(ops[1])
    elif base in ("suba", "adda", "cmpa"):
        top = {"suba": 0x9000, "cmpa": 0xB000, "adda": 0xD000}[base]
        w[0] = top | ops[1][1] << 9 | (0x1C0 if size == "l" else 0xC0) | a.ea(ops[0], size)
    elif base in ("subx", "addx"):
        w[0] = (0x9100 if base == "subx" else 0xD100) | ops[1][1] << 9 | sz << 6 | (8 if k[0] == "predec" else 0) | ops[0][1]
    elif base == "cmp":
        w[0] = 0xB000 | ops[1][1] << 9 | sz << 6 | a.ea(ops[0], size)
    elif base == "cmpm":
        w[0] = 0xB108 | ops[1][1] << 9 | sz << 6 | ops[0][1]
    elif base == "eor":
        w[0] = 0xB100 | ops[0][1] << 9 | sz << 6 | a.ea(ops[1])
    elif base in _SHIFT:
        kind, left = _SHIFT[base]
        if len(ops) == 1:
            w[0] = 0xE0C0 | kind << 9 | (0x100 if left else 0) | a.ea(ops[0])
        else:
            w[0] = 0xE000 | (ops[0][1] if k[0] == "dn" else ops[0][2] & 7) << 9 | (0x100 if left else 0) | sz << 6 | \
                (0x20 if k[0] == "dn" else 0) | kind << 3 | ops[1][1]
    else:
        raise ValueError("unknown instruction %r" % mnem)
    return b"".join(x.to_bytes(2, "big") for x in w)


def test(rounds=3, seed=1):
    """Every first word with random extension words: decode, write as text, assemble, compare. Once with
    plain numbers and once with every address replaced by a name."""
    import random
    rng = random.Random(seed)
    names = {}

    def sym(addr):
        return names.setdefault(addr, "L_%06X" % addr)

    def resolve(name):
        return int(name[2:], 16) if name.startswith("L_") else None

    bad = decoded = 0
    pc = 0x012340
    for op in range(0x10000):
        for _ in range(rounds):
            mem = op.to_bytes(2, "big") + bytes(rng.randrange(256) for _ in range(8))
            if rng.random() < 0.5:                          # small extension words: short addresses, byte immediates
                mem = mem[:2] + bytes(b if i & 1 else rng.choice((0, 0, 0xFF)) for i, b in enumerate(mem[2:]))
            ins = decode(mem, pc, pc)
            if ins is None:
                continue
            decoded += 1
            for s in (None, sym):
                text = ins.text(s)
                try:
                    got = assemble(text, pc, resolve)
                except (ValueError, KeyError, IndexError, TypeError) as e:
                    got = repr(e)
                if got != mem[:ins.size]:
                    bad += 1
                    if bad <= 20:
                        print("%s  %-40s -> %s" % (mem[:ins.size].hex(), text, got.hex() if isinstance(got, bytes) else got))
    print("%d instructions decoded, %d did not come back" % (decoded, bad))
    return bad


if __name__ == "__main__":
    import sys
    if sys.argv[1:2] == ["--test"]:
        sys.exit(1 if test() else 0)
    data = open(sys.argv[1], "rb").read()
    at = int(sys.argv[2], 16)
    for _ in range(int(sys.argv[3]) if len(sys.argv) > 3 else 24):
        ins = decode(data, at)
        if ins is None:
            print("%06X  dc.w    $%04X" % (at, data[at] << 8 | data[at + 1]))
            at += 2
            continue
        print("%06X  %-20s %s" % (at, data[at:at + ins.size].hex(), ins.text()))
        at += ins.size
