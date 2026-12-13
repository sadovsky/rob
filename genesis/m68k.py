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

Addresses are 24-bit bus addresses: absolute short operands are sign-extended
and masked, so work RAM shows as $FFxxxx however it was written.
"""

SIZES = "bwl"
CC = ["t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le"]


class Operand:
    """kind: dn an ind postinc predec disp index absw absl pcdisp pcindex imm
    reglist ccr sr usp; addr is the bus address for abs and pc forms."""
    __slots__ = ("kind", "reg", "value", "addr", "xreg", "size")

    def __init__(self, kind, reg=None, value=None, addr=None, xreg=None, size=None):
        self.kind, self.reg, self.value, self.addr, self.xreg, self.size = kind, reg, value, addr, xreg, size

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
            if self.size == "l" and sym and self.value >= 0x200:
                name = sym(self.value & 0xFFFFFF) if (self.value >> 24) in (0, 0xFF) else None
                if name:
                    return "#" + name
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
        return Operand("absl", addr=r.long() & 0xFFFFFF)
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
        if v & 0xFF00:
            raise _Bad                                      # assemblers leave the upper byte clear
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
        elif op.kind == "imm" and op.size == "l" and op.value >= 0x200:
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


if __name__ == "__main__":
    import sys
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
