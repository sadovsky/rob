#!/usr/bin/env python3
"""Decoder and assembler for the 6502 (and the RP2A03 of the NES, which some boards use for sound).
Same interface as sms/z80.py: decode(rom, offset, pc) -> ins with size, flow, target, mem, rw, imm16, text(sym);
assemble(text, pc, resolve). An absolute operand below $100 is written with a `.w` on the mnemonic (`lda.w $0012`),
so that it assembles back to the same bytes. Undefined opcodes are `db.XX` with flow "odd".

    m6502.py --test      # every opcode to text and back
"""
import sys

ENDS = ("jp", "ret", "reti", "jphl", "odd")
T = """brk imp 00|ora izx 01 zp 05 imm 09 abs 0d izy 11 zpx 15 aby 19 abx 1d|asl zp 06 acc 0a abs 0e zpx 16 abx 1e|php imp 08
bpl rel 10|clc imp 18|jsr abs 20|and izx 21 zp 25 imm 29 abs 2d izy 31 zpx 35 aby 39 abx 3d|bit zp 24 abs 2c
rol zp 26 acc 2a abs 2e zpx 36 abx 3e|plp imp 28|bmi rel 30|sec imp 38|rti imp 40|eor izx 41 zp 45 imm 49 abs 4d izy 51 zpx 55 aby 59 abx 5d
lsr zp 46 acc 4a abs 4e zpx 56 abx 5e|pha imp 48|jmp abs 4c ind 6c|bvc rel 50|cli imp 58|rts imp 60
adc izx 61 zp 65 imm 69 abs 6d izy 71 zpx 75 aby 79 abx 7d|ror zp 66 acc 6a abs 6e zpx 76 abx 7e|pla imp 68|bvs rel 70|sei imp 78
sta izx 81 zp 85 abs 8d izy 91 zpx 95 aby 99 abx 9d|sty zp 84 abs 8c zpx 94|stx zp 86 abs 8e zpy 96|dey imp 88|txa imp 8a|bcc rel 90
tya imp 98|txs imp 9a|ldy imm a0 zp a4 abs ac zpx b4 abx bc|lda izx a1 zp a5 imm a9 abs ad izy b1 zpx b5 aby b9 abx bd
ldx imm a2 zp a6 abs ae zpy b6 aby be|tay imp a8|tax imp aa|bcs rel b0|clv imp b8|tsx imp ba|cpy imm c0 zp c4 abs cc
cmp izx c1 zp c5 imm c9 abs cd izy d1 zpx d5 aby d9 abx dd|dec zp c6 abs ce zpx d6 abx de|iny imp c8|dex imp ca|bne rel d0|cld imp d8
cpx imm e0 zp e4 abs ec|sbc izx e1 zp e5 imm e9 abs ed izy f1 zpx f5 aby f9 abx fd|inc zp e6 abs ee zpx f6 abx fe|inx imp e8|nop imp ea
beq rel f0|sed imp f8"""
SIZE = dict(imp=1, acc=1, imm=2, zp=2, zpx=2, zpy=2, izx=2, izy=2, rel=2, abs=3, abx=3, aby=3, ind=3)
TABLE, _ASM = {}, {}
for _e in T.replace("\n", "|").split("|"):
    _p = _e.split()
    for _m, _c in zip(_p[1::2], _p[2::2]):
        TABLE[int(_c, 16)] = (_p[0], _m)
        _ASM[(_p[0], _m)] = int(_c, 16)
WRITES = ("sta", "stx", "sty", "inc", "dec", "asl", "lsr", "rol", "ror")
FORM = dict(imp="", acc="a", imm="#%s", zp="%s", zpx="%s,x", zpy="%s,y", izx="(%s,x)", izy="(%s),y", rel="%s", abs="%s", abx="%s,x", aby="%s,y", ind="(%s)")


class Ins:
    __slots__ = ("size", "mnem", "mode", "flow", "target", "mem", "rw", "port", "imm16", "val", "ops")

    def text(self, sym=None):
        if self.mode in ("imp", "acc"):
            return (self.mnem + " " + FORM[self.mode]).strip()
        if self.mode == "imm":
            return "%s #$%02X" % (self.mnem, self.val)
        name = sym(self.val, "t" if self.target is not None else "m") if sym else None
        wide = SIZE[self.mode] == 3
        m = self.mnem + (".w" if wide and self.val < 256 else "")
        return m + " " + FORM[self.mode] % (name or ("$%04X" if wide or self.mode == "rel" else "$%02X") % self.val)


def decode(rom, off, pc=None):
    if off < 0 or off >= len(rom):
        return None
    pc = off if pc is None else pc
    i = Ins()
    b = rom[off]
    i.mnem, i.mode = TABLE.get(b, ("db.%02x" % b, "imp"))
    i.size = SIZE[i.mode]
    if off + i.size > len(rom):
        return None
    i.ops, i.target, i.mem, i.rw, i.port, i.imm16, i.val = (), None, None, None, None, None, None
    i.flow = {"jsr": "call", "rts": "ret", "rti": "reti", "brk": "odd"}.get(i.mnem, "")
    if b not in TABLE:
        i.flow = "odd"
    if i.size == 2:
        i.val = rom[off + 1]
    elif i.size == 3:
        i.val = rom[off + 1] | rom[off + 2] << 8
    if i.mode == "rel":
        i.val = (pc + 2 + i.val - (i.val & 128) * 2) & 0xFFFF
        i.target, i.flow = i.val, "jrc"
    elif i.mnem == "jmp":
        i.flow = "jp" if i.mode == "abs" else "jphl"
        if i.mode == "abs":
            i.target = i.val
    elif i.mnem == "jsr":
        i.target = i.val
    if i.target is None and i.mode not in ("imp", "acc", "imm"):
        i.mem, i.rw = i.val, "w" if i.mnem in WRITES else "r"
    return i


def assemble(text, pc=0, resolve=None):
    m, _, o = text.strip().partition(" ")
    o = o.strip()
    wide = m.endswith(".w")
    m = m[:3] if wide else m

    def val(s):
        if s.startswith("$"):
            return int(s[1:], 16)
        v = resolve(s) if resolve else None
        if v is None:
            raise ValueError("unknown symbol %r" % s)
        return v

    def put(mode, v=0):
        c = _ASM.get((m, mode))
        if c is None:
            raise ValueError("cannot assemble %r" % text)
        return bytes([c]) + (v & 0xFFFF).to_bytes(2, "little")[:SIZE[mode] - 1]
    if m.startswith("db."):
        return bytes([int(m[3:], 16)])
    if not o:
        return put("imp")
    if o == "a":
        return put("acc")
    if o[0] == "#":
        return put("imm", val(o[1:]))
    if o.endswith(",x)"):
        return put("izx", val(o[1:-3]))
    if o.endswith("),y"):
        return put("izy", val(o[1:-3]))
    if o[0] == "(":
        return put("ind", val(o[1:-1]))
    ix = o[-1] if o[-2:] in (",x", ",y") else ""
    v = val(o[:-2] if ix else o)
    if (m, "rel") in _ASM:
        d = v - pc - 2
        if not -128 <= d < 128:
            raise ValueError("branch too far in %r" % text)
        return put("rel", d & 255)
    short = v < 256 and not wide and (m, "zp" + ix) in _ASM
    return put("zp" + ix if short else "ab" + (ix or "s"), v)


def test():
    n = 0
    for c in range(256):
        for lo, hi in ((0, 0), (0x42, 0), (0xFF, 0x12), (0x80, 0xE0)):
            rom = bytes([c, lo, hi])
            i = decode(rom, 0, 0x8100)
            # zero page,y exists for ldx/stx alone: `lda $0042,y` is absolute anyway and carries .w
            got = assemble(i.text(), 0x8100)
            assert got == rom[:i.size], (hex(c), i.text(), got.hex())
            n += 1
    print("m6502: %d forms to text and back, %d opcodes" % (n, len(TABLE)))


if __name__ == "__main__":
    test() if sys.argv[1:] == ["--test"] else print(__doc__)
