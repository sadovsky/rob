#!/usr/bin/env python3
"""Decoder and assembler for the HuC6280, the TurboGrafx-16 / PC Engine CPU: a
65C02 with bit instructions, block moves, bank registers and a few more.

    ins = decode(rom, offset, pc)   # None past the end of the ROM; pc is the bus address
    ins.size, ins.mnem, ins.args, ins.vals
    ins.flow                        # "" | jp | jr | jrc | call | jpind | ret | reti | brk | odd
    ins.target                      # bus address of a direct jump, call or branch
    ins.refs                        # [(bus address, "r" / "w" / "m")] named by the operands
    ins.table                       # the address in `jmp ($1234, x)`
    ins.text(sym)                   # sym(addr, kind) may name an address

    assemble("lda  $20A0, x")       # -> bytes; roundtrip.py checks a listing with it

6502 syntax, with `<` in front of a zero page operand (`lda <$12`; the zero
page is $2000-$20FF, the stack $2100-$21FF), and Hudson's names for the CPU's
own instructions: tii/tdd/tin/tia/tai source, dest, length; tam/tma #mask;
st0/st1/st2 #n; bbr0-7, bbs0-7, rmb0-7, smb0-7; tst #n, address. Undefined
opcodes decode as one byte with flow "odd".
"""

ENDS = ("jp", "jr", "jpind", "ret", "reti", "brk", "odd")       # control never falls through
WIDTH = {"b": 1, "z": 1, "m": 2, "t": 2, "p": 2, "x": 2, "r": 1, "n": 2}
# argument kinds: b number, z zero page, m memory, t jump target, p pointer of jmp (abs), x table of jmp (abs, x),
# r branch target, n length

_MODES = {"imp": ("", ""), "acc": ("a", ""), "imm": ("#@", "b"), "zp": ("<@", "z"), "zpx": ("<@, x", "z"),
          "zpy": ("<@, y", "z"), "abs": ("@", "m"), "abx": ("@, x", "m"), "aby": ("@, y", "m"), "izp": ("(<@)", "z"),
          "inx": ("(<@, x)", "z"), "iny": ("(<@), y", "z"), "rel": ("@", "r")}

OPS = {}


class Op:
    __slots__ = ("code", "mnem", "tpl", "args", "flow", "rw")

    def __init__(self, code, mnem, tpl="", args="", flow="", rw=""):
        self.code, self.mnem, self.tpl, self.args, self.flow, self.rw = code, mnem, tpl, args, flow, rw


def _build():
    def add(code, mnem, mode, flow="", rw=None):
        tpl, args = _MODES[mode]
        if rw is None:
            rw = "" if mode in ("imp", "acc", "imm", "rel") else "r"
            if mode in ("izp", "inx", "iny"):
                rw = "r"                            # the pointer is read, whatever happens through it
            elif mnem in ("sta", "stx", "sty", "stz"):
                rw = "w"
            elif mnem in ("asl", "lsr", "rol", "ror", "inc", "dec", "trb", "tsb"):
                rw = "m"
        assert code not in OPS
        OPS[code] = Op(code, mnem, tpl, args, flow, rw)

    for i, m in enumerate(("ora", "and", "eor", "adc", "sta", "lda", "cmp", "sbc")):
        for off, mode in ((0x01, "inx"), (0x05, "zp"), (0x09, "imm"), (0x0D, "abs"), (0x11, "iny"), (0x12, "izp"),
                          (0x15, "zpx"), (0x19, "aby"), (0x1D, "abx")):
            if m == "sta" and mode == "imm":
                add(0x89, "bit", "imm")
            else:
                add(i << 5 | off, m, mode)
    for i, m in enumerate(("asl", "rol", "lsr", "ror")):
        for off, mode in ((0x06, "zp"), (0x0A, "acc"), (0x0E, "abs"), (0x16, "zpx"), (0x1E, "abx")):
            add(i << 5 | off, m, mode)
    for base, m in ((0xC0, "dec"), (0xE0, "inc")):
        for off, mode in ((0x06, "zp"), (0x0E, "abs"), (0x16, "zpx"), (0x1E, "abx")):
            add(base | off, m, mode)
    add(0x1A, "inc", "acc")
    add(0x3A, "dec", "acc")
    for code, m, mode in ((0x86, "stx", "zp"), (0x8E, "stx", "abs"), (0x96, "stx", "zpy"), (0x84, "sty", "zp"),
                          (0x8C, "sty", "abs"), (0x94, "sty", "zpx"), (0xA2, "ldx", "imm"), (0xA6, "ldx", "zp"),
                          (0xAE, "ldx", "abs"), (0xB6, "ldx", "zpy"), (0xBE, "ldx", "aby"), (0xA0, "ldy", "imm"),
                          (0xA4, "ldy", "zp"), (0xAC, "ldy", "abs"), (0xB4, "ldy", "zpx"), (0xBC, "ldy", "abx"),
                          (0xE0, "cpx", "imm"), (0xE4, "cpx", "zp"), (0xEC, "cpx", "abs"), (0xC0, "cpy", "imm"),
                          (0xC4, "cpy", "zp"), (0xCC, "cpy", "abs"), (0x24, "bit", "zp"), (0x2C, "bit", "abs"),
                          (0x34, "bit", "zpx"), (0x3C, "bit", "abx"), (0x64, "stz", "zp"), (0x74, "stz", "zpx"),
                          (0x9C, "stz", "abs"), (0x9E, "stz", "abx"), (0x04, "tsb", "zp"), (0x0C, "tsb", "abs"),
                          (0x14, "trb", "zp"), (0x1C, "trb", "abs"), (0x03, "st0", "imm"), (0x13, "st1", "imm"),
                          (0x23, "st2", "imm"), (0x43, "tma", "imm"), (0x53, "tam", "imm")):
        add(code, m, mode)
    for code, m in ((0x08, "php"), (0x28, "plp"), (0x48, "pha"), (0x68, "pla"), (0x5A, "phy"), (0x7A, "ply"),
                    (0xDA, "phx"), (0xFA, "plx"), (0x18, "clc"), (0x38, "sec"), (0x58, "cli"), (0x78, "sei"),
                    (0xB8, "clv"), (0xD8, "cld"), (0xF8, "sed"), (0x88, "dey"), (0xC8, "iny"), (0xCA, "dex"),
                    (0xE8, "inx"), (0x8A, "txa"), (0x98, "tya"), (0xA8, "tay"), (0xAA, "tax"), (0x9A, "txs"),
                    (0xBA, "tsx"), (0xEA, "nop"), (0x02, "sxy"), (0x22, "sax"), (0x42, "say"), (0x54, "csl"),
                    (0xD4, "csh"), (0x62, "cla"), (0x82, "clx"), (0xC2, "cly"), (0xF4, "set")):
        add(code, m, "imp")
    for code, m in ((0x10, "bpl"), (0x30, "bmi"), (0x50, "bvc"), (0x70, "bvs"), (0x90, "bcc"), (0xB0, "bcs"),
                    (0xD0, "bne"), (0xF0, "beq")):
        add(code, m, "rel", "jrc")
    add(0x80, "bra", "rel", "jr")
    add(0x44, "bsr", "rel", "call")
    for code, m, flow in ((0x00, "brk", "brk"), (0x40, "rti", "reti"), (0x60, "rts", "ret")):
        add(code, m, "imp", flow)
    OPS[0x20] = Op(0x20, "jsr", "@", "t", "call")
    OPS[0x4C] = Op(0x4C, "jmp", "@", "t", "jp")
    OPS[0x6C] = Op(0x6C, "jmp", "(@)", "p", "jpind", "r")
    OPS[0x7C] = Op(0x7C, "jmp", "(@, x)", "x", "jpind")
    for code, m in ((0x73, "tii"), (0xC3, "tdd"), (0xD3, "tin"), (0xE3, "tia"), (0xF3, "tai")):
        OPS[code] = Op(code, m, "@, @, @", "mmn", "", "rw")
    for code, tpl, a in ((0x83, "#@, <@", "bz"), (0x93, "#@, @", "bm"), (0xA3, "#@, <@, x", "bz"), (0xB3, "#@, @, x", "bm")):
        OPS[code] = Op(code, "tst", tpl, a, "", "r")
    for i in range(8):
        OPS[i << 4 | 0x07] = Op(i << 4 | 0x07, "rmb%d" % i, "<@", "z", "", "m")
        OPS[i << 4 | 0x87] = Op(i << 4 | 0x87, "smb%d" % i, "<@", "z", "", "m")
        OPS[i << 4 | 0x0F] = Op(i << 4 | 0x0F, "bbr%d" % i, "<@, @", "zr", "jrc", "r")
        OPS[i << 4 | 0x8F] = Op(i << 4 | 0x8F, "bbs%d" % i, "<@, @", "zr", "jrc", "r")
    for code in range(256):
        if code not in OPS:
            OPS[code] = Op(code, "nop.%02x" % code, "", "", "odd")


_build()


class Ins:
    __slots__ = ("size", "op", "mnem", "tpl", "args", "vals", "flow", "target", "refs", "table")

    def __init__(self, op, vals):
        self.op, self.mnem, self.tpl, self.args, self.vals, self.flow = op.code, op.mnem, op.tpl, op.args, vals, op.flow
        self.size = 1 + sum(WIDTH[k] for k in op.args)
        self.target = self.table = None
        self.refs = []
        rw = op.rw if len(op.rw) > 1 else op.rw * 2
        for k, v in zip(op.args, vals):
            if k in "tr":
                self.target = v
            elif k == "x":
                self.table = v
            elif k in "zmp" and rw:
                self.refs.append((0x2000 | v if k == "z" else v, rw[0]))
                rw = rw[1:]

    def text(self, sym=None):
        """Kinds passed to sym: t jump target, z zero page (as its bus address), m memory, p pointer, x jump table."""
        o = self.tpl
        for k, v in zip(self.args, self.vals):
            name = sym(0x2000 | v if k == "z" else v, "t" if k == "r" else k) if sym and k in "trzmpx" else None
            if name is None:
                name = "$%02X" % v if k in "bz" else "$%04X" % v
            o = o.replace("@", name, 1)
        return "%-4s %s" % (self.mnem, o) if o else self.mnem


def decode(rom, off, pc=None):
    n = len(rom)
    if off < 0 or off >= n:
        return None
    pc = off if pc is None else pc
    op = OPS[rom[off]]
    size = 1 + sum(WIDTH[k] for k in op.args)
    if off + size > n:
        return None
    vals = []
    a = off + 1
    for k in op.args:
        if WIDTH[k] == 2:
            vals.append(rom[a] | rom[a + 1] << 8)
        elif k == "r":
            d = rom[a]
            vals.append(pc + size + (d - 256 if d & 0x80 else d) & 0xFFFF)
        else:
            vals.append(rom[a])
        a += WIDTH[k]
    return Ins(op, tuple(vals))


# ---- assembler -------------------------------------------------------------
_BY_SHAPE = {}
for _o in OPS.values():
    _BY_SHAPE[_o.mnem, "".join(_o.tpl.split())] = _o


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
    rest = "".join(rest.split())
    shape, got, word = "", [], ""
    for ch in rest + "\0":
        if ch in "#<(),\0":
            if word:
                if word in ("x", "y", "a"):
                    shape += word
                else:
                    shape += "@"
                    got.append(word)
                word = ""
            shape += ch if ch != "\0" else ""
        else:
            word += ch
    op = _BY_SHAPE.get((mnem, shape))
    if op is None or len(got) != len(op.args):
        raise ValueError("cannot assemble %r" % text)
    out = bytearray([op.code])
    size = 1 + sum(WIDTH[k] for k in op.args)
    for k, w in zip(op.args, got):
        v = _value(w, resolve)
        if WIDTH[k] == 2:
            out += bytes([v & 0xFF, v >> 8 & 0xFF])
        elif k == "r":
            d = (v - pc - size + 0x8000 & 0xFFFF) - 0x8000
            if not -128 <= d < 128:
                raise ValueError("branch out of range in %r" % text)
            out.append(d & 0xFF)
        elif k == "z" and v > 0xFF and v & 0xFF00 != 0x2000:
            raise ValueError("not in the zero page: %r" % text)
        else:
            out.append(v & 0xFF)
    return bytes(out)
