#!/usr/bin/env python3
"""Decoder and assembler for the Zilog Z80 (Master System, Game Gear).

    ins = decode(rom, offset, pc)   # None past the end of the ROM; pc is the bus address
    ins.size, ins.mnem, ins.ops     # 3, "ld", ("a", "(@)") as templates
    ins.flow                        # "" | jp | jpc | jr | jrc | call | callc | rst | ret | retc | reti | jphl | odd
    ins.target                      # bus address of a direct jump or call
    ins.mem, ins.rw                 # bus address of a direct memory operand, and "r" / "w"
    ins.port, ins.rw                # port of `in a, (n)` / `out (n), a`
    ins.imm16                       # the word of `ld rr, nn` (a possible pointer)
    ins.text(sym)                   # Zilog syntax; sym(addr, kind) may name an address

    assemble("ld a, ($C0A0)")       # -> b"\\x3a\\xa0\\xc0"; roundtrip.py checks a listing with it

Every opcode is described once, in build(); the assembler is that table read
backwards. The undocumented opcodes real chips run are decoded too (`sll`,
`ixh`, `rl (ix+3), b`, `in f, (c)`). Where two encodings mean the same thing,
the less usual one carries its opcode in the mnemonic (`ld.ed6b hl, ($C000)`)
so that a listing assembles back to the same bytes. Flow "odd" marks bytes
that are no instruction (`nop.dd`: a prefix with nothing to act on; undefined
ED opcodes), a sign that the bytes are data.
"""

R8 = ("b", "c", "d", "e", "h", "l", "(hl)", "a")
R16 = ("bc", "de", "hl", "sp")
R16S = ("bc", "de", "hl", "af")
CC = ("nz", "z", "nc", "c", "po", "pe", "p", "m")
ALU = ("add", "adc", "sub", "sbc", "and", "xor", "or", "cp")
ROT = ("rlc", "rrc", "rl", "rr", "sla", "sra", "sll", "srl")
ENDS = ("jp", "jr", "ret", "reti", "jphl", "odd")      # control never falls through
BLOCK = {0xA0: "ldi", 0xA1: "cpi", 0xA2: "ini", 0xA3: "outi", 0xA8: "ldd", 0xA9: "cpd", 0xAA: "ind", 0xAB: "outd",
         0xB0: "ldir", 0xB1: "cpir", 0xB2: "inir", 0xB3: "otir", 0xB8: "lddr", 0xB9: "cpdr", 0xBA: "indr",
         0xBB: "otdr"}


class Op:
    """One opcode: its bytes, and what follows. `args` is a string of argument
    kinds in the order their bytes come: b byte, w immediate word, m memory
    word, t jump word, r relative jump, i port, d index displacement."""
    __slots__ = ("code", "mnem", "ops", "flow", "args", "rw", "fixed", "tail")

    def __init__(self, code, mnem, ops=(), flow="", args="", rw=None, fixed=None, tail=b""):
        self.code, self.mnem, self.ops, self.flow, self.args = bytes(code), mnem, tuple(ops), flow, args
        self.rw, self.fixed, self.tail = rw, fixed, bytes(tail)


WIDTH = {"b": 1, "w": 2, "m": 2, "t": 2, "r": 1, "i": 1, "d": 1}


def _base(op):
    """An unprefixed opcode as (mnem, ops, flow, args, rw, fixed target)."""
    x, y, z = op >> 6, op >> 3 & 7, op & 7
    p, q = y >> 1, y & 1
    if x == 1:
        return ("halt",) if op == 0x76 else ("ld", (R8[y], R8[z]))
    if x == 2:
        return ALU[y], ("a", R8[z]) if y in (0, 1, 3) else (R8[z],)
    if x == 0:
        if z == 0:
            if y == 0:
                return ("nop",)
            if y == 1:
                return "ex", ("af", "af'")
            if y == 2:
                return "djnz", ("@",), "jrc", "r"
            if y == 3:
                return "jr", ("@",), "jr", "r"
            return "jr", (CC[y - 4], "@"), "jrc", "r"
        if z == 1:
            return ("ld", (R16[p], "@"), "", "w") if not q else ("add", ("hl", R16[p]))
        if z == 2:
            return (("ld", ("(bc)", "a")), ("ld", ("a", "(bc)")), ("ld", ("(de)", "a")), ("ld", ("a", "(de)")),
                    ("ld", ("(@)", "hl"), "", "m", "w"), ("ld", ("hl", "(@)"), "", "m", "r"),
                    ("ld", ("(@)", "a"), "", "m", "w"), ("ld", ("a", "(@)"), "", "m", "r"))[y]
        if z == 3:
            return "dec" if q else "inc", (R16[p],)
        if z in (4, 5):
            return "inc" if z == 4 else "dec", (R8[y],)
        if z == 6:
            return "ld", (R8[y], "@"), "", "b"
        return (("rlca", "rrca", "rla", "rra", "daa", "cpl", "scf", "ccf")[y],)
    if z == 0:
        return "ret", (CC[y],), "retc"
    if z == 1:
        if not q:
            return "pop", (R16S[p],)
        return (("ret", (), "ret"), ("exx",), ("jp", ("(hl)",), "jphl"), ("ld", ("sp", "hl")))[p]
    if z == 2:
        return "jp", (CC[y], "@"), "jpc", "t"
    if z == 3:
        return (("jp", ("@",), "jp", "t"), None, ("out", ("(@)", "a"), "", "i", "w"), ("in", ("a", "(@)"), "", "i", "r"),
                ("ex", ("(sp)", "hl")), ("ex", ("de", "hl")), ("di",), ("ei",))[y]
    if z == 4:
        return "call", (CC[y], "@"), "callc", "t"
    if z == 5:
        return ("push", (R16S[p],)) if not q else ("call", ("@",), "call", "t") if p == 0 else None
    if z == 6:
        return ALU[y], ("a", "@") if y in (0, 1, 3) else ("@",), "", "b"
    return "rst", ("@",), "rst", "", None, y * 8


def _ed(op):
    x, y, z = op >> 6, op >> 3 & 7, op & 7
    p, q = y >> 1, y & 1
    if op in BLOCK:
        return (BLOCK[op],)
    if x != 1:
        return None
    if z == 0:
        return "in", ("f" if y == 6 else R8[y], "(c)")
    if z == 1:
        return "out", ("(c)", "0" if y == 6 else R8[y])
    if z == 2:
        return "adc" if q else "sbc", ("hl", R16[p])
    if z == 3:
        return ("ld", (R16[p], "(@)"), "", "m", "r") if q else ("ld", ("(@)", R16[p]), "", "m", "w")
    if z == 4:
        return ("neg",)
    if z == 5:
        return ("reti" if y == 1 else "retn", (), "reti")
    if z == 6:
        return "im", (("0", "0", "1", "2")[y & 3],)
    return (("ld", ("i", "a")), ("ld", ("r", "a")), ("ld", ("a", "i")), ("ld", ("a", "r")), ("rrd",), ("rld",), None, None)[y]


def build():
    ops, seen = [], set()

    def add(op):
        sig = (op.mnem, op.ops, op.args, op.fixed)
        if sig in seen:
            op.mnem += "." + (op.code + op.tail).hex()
            sig = (op.mnem, op.ops, op.args, op.fixed)
        seen.add(sig)
        ops.append(op)

    for o in range(256):
        if o in (0xCB, 0xDD, 0xED, 0xFD):
            continue
        b = _base(o)
        add(Op([o], *b))
    for o in range(256):
        x, y, z = o >> 6, o >> 3 & 7, o & 7
        add(Op([0xCB, o], ROT[y], (R8[z],)) if x == 0 else Op([0xCB, o], ("bit", "res", "set")[x - 1], (str(y), R8[z])))
    # `ld hl, (nn)` and the like have a short form already: the ED one gets the suffix
    order = sorted(range(256), key=lambda o: (o not in (0x44, 0x45, 0x4D, 0x46, 0x56, 0x5E), o))
    for o in order:
        b = _ed(o)
        add(Op([0xED, o], *b) if b else Op([0xED, o], "nop.ed%02x" % o, (), "odd"))
    for pre, reg in ((0xDD, "ix"), (0xFD, "iy")):
        idx = "(%s+@)" % reg
        for o in range(256):
            if o in (0xCB, 0xDD, 0xED, 0xFD):
                continue
            b = list(_base(o)) + [(), "", "", None, None][len(_base(o)) - 1:]
            mnem, opnds, flow, args, rw, fixed = b
            if mnem == "ex" and opnds == ("de", "hl") or o == 0x76:
                continue
            if "(hl)" in opnds and flow != "jphl":
                # with a displacement the other operand keeps its name: ld h, (ix+1)
                add(Op([pre, o], mnem, [idx if x == "(hl)" else x for x in opnds], flow, "d" + args, rw))
                continue
            new = [{"hl": reg, "(hl)": "(%s)" % reg, "h": reg + "h", "l": reg + "l"}.get(x, x) for x in opnds]
            if tuple(new) != tuple(opnds):
                add(Op([pre, o], mnem, new, flow, args, rw))
        for o in range(256):
            x, y, z = o >> 6, o >> 3 & 7, o & 7
            if x == 1:
                add(Op([pre, 0xCB], "bit", (str(y), idx), "", "d", tail=[o]))
                continue
            opnds = [idx] if x == 0 else [str(y), idx]
            if z != 6:
                opnds.append(R8[z])
            add(Op([pre, 0xCB], ROT[y] if x == 0 else "res" if x == 2 else "set", opnds, "", "d", tail=[o]))
    return ops


OPS = build()
_T1 = {o.code[0]: o for o in OPS if len(o.code) == 1}
_T2 = {o.code: o for o in OPS if len(o.code) == 2 and not o.tail}
_T4 = {(o.code[0], o.tail[0]): o for o in OPS if o.tail}
_NOP = {p: Op([p], "nop.%02x" % p, (), "odd") for p in (0xDD, 0xFD)}


def _s8(b):
    return b - 256 if b & 0x80 else b


class Ins:
    __slots__ = ("size", "mnem", "ops", "flow", "args", "vals", "target", "mem", "rw", "port", "imm16")

    def __init__(self, op, size, vals):
        self.size, self.mnem, self.ops, self.flow, self.args, self.vals = size, op.mnem, op.ops, op.flow, op.args, vals
        self.target = self.mem = self.port = self.imm16 = None
        self.rw = op.rw
        for k, v in zip(op.args, vals):
            if k in "tr":
                self.target = v
            elif k == "m":
                self.mem = v
            elif k == "i":
                self.port = v
            elif k == "w":
                self.imm16 = v
        if op.fixed is not None:
            self.target, self.args, self.vals = op.fixed, "v", (op.fixed,)

    def text(self, sym=None):
        """Kinds passed to sym: t jump target, v rst vector, m memory, w immediate word, i port."""
        vals = list(zip(self.args, self.vals))
        out = []
        for o in self.ops:
            while "@" in o:
                k, v = vals.pop(0)
                if k == "r":
                    k = "t"
                name = sym(v, k) if sym and k in "tvmwi" else None
                if k == "d":
                    o = o.replace("+@", "%s$%02X" % ("-" if v < 0 else "+", abs(v)), 1)
                    continue
                if name is None:
                    name = "$%02X" % v if k in "bvi" else "$%04X" % v
                o = o.replace("@", name, 1)
            out.append(o)
        return "%-4s %s" % (self.mnem, ", ".join(out)) if out else self.mnem


def decode(rom, off, pc=None):
    n = len(rom)
    if off < 0 or off >= n:
        return None
    pc = off if pc is None else pc
    b = rom[off]
    if b in (0xCB, 0xED, 0xDD, 0xFD):
        if off + 1 >= n:
            return None
        b2 = rom[off + 1]
        if b in (0xDD, 0xFD) and b2 == 0xCB:
            if off + 3 >= n:
                return None
            return Ins(_T4[(b, rom[off + 3])], 4, (_s8(rom[off + 2]),))
        op = _T2.get(rom[off:off + 2]) or _NOP[b]
    else:
        op = _T1[b]
    a = off + len(op.code)
    size = len(op.code) + sum(WIDTH[k] for k in op.args)
    if off + size > n:
        return None
    vals = []
    for k in op.args:
        if WIDTH[k] == 2:
            vals.append(rom[a] | rom[a + 1] << 8)
        elif k == "d":
            vals.append(_s8(rom[a]))
        elif k == "r":
            vals.append((pc + size + _s8(rom[a])) & 0xFFFF)
        else:
            vals.append(rom[a])
        a += WIDTH[k]
    return Ins(op, size, tuple(vals))


# ---- assembler -------------------------------------------------------------
_FIXED, _OPEN = {}, {}
for _o in OPS + list(_NOP.values()):
    _FIXED.setdefault((_o.mnem, len(_o.ops)), []).append(_o)


_REGS = set(R8) | set(R16S) | {"sp", "ix", "iy", "ixh", "ixl", "iyh", "iyl", "i", "r"}


def _value(text, resolve):
    if text.startswith("$"):
        return int(text[1:], 16)
    v = resolve(text) if resolve else None
    if v is None:
        raise ValueError("unknown symbol %r" % text)
    return v


def assemble(text, pc=0, resolve=None):
    """Bytes of one instruction as Ins.text writes it."""
    mnem, _, rest = text.strip().partition(" ")
    opnds = [o.strip() for o in rest.split(",")] if rest.strip() else []
    for op in _FIXED.get((mnem, len(opnds)), ()):
        got = []
        for tpl, o in zip(op.ops, opnds):
            if "@" not in tpl:
                if tpl != o:
                    break
                continue
            if tpl[-2:] == "@)" and "+" in tpl:
                reg = tpl[:3]
                if not (o.startswith(reg) and o[3:4] in "+-" and o.endswith(")")):
                    break
                got.append(int(o[5:-1], 16) * (-1 if o[3] == "-" else 1))
            elif tpl == "(@)":
                if not (o.startswith("(") and o.endswith(")")) or o[1:-1] in _REGS or \
                        o[1:3] in ("ix", "iy") and o[3] in "+-":
                    break
                got.append(_value(o[1:-1], resolve))
            else:
                if o.startswith("(") or o in _REGS:
                    break
                got.append(o)
        else:
            if op.fixed is not None:
                if _value(got[0], resolve) != op.fixed:
                    continue
                return op.code
            got = [g if isinstance(g, int) else _value(g, resolve) for g in got]
            out = bytearray(op.code)
            for k, v in zip(op.args, got):
                if WIDTH[k] == 2:
                    out += bytes([v & 0xFF, v >> 8 & 0xFF])
                elif k == "r":
                    d = (v - pc - len(op.code) - 1 + 0x8000 & 0xFFFF) - 0x8000
                    if not -128 <= d < 128:
                        raise ValueError("relative jump out of range in %r" % text)
                    out.append(d & 0xFF)
                else:
                    out.append(v & 0xFF)
            return bytes(out + op.tail)
    raise ValueError("cannot assemble %r" % text)
