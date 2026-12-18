#!/usr/bin/env python3
"""Decoder and assembler for the Game Boy's CPU (Sharp SM83, the LR35902).

    ins = decode(rom, offset)       # None past the end of the ROM
    ins.size, ins.mnem, ins.ops     # 3, "ld", ("a", "[$C0A0]") as templates
    ins.flow                        # "" | jp | jpc | jr | jrc | call | callc | rst | ret | retc | reti | jphl | bad
    ins.target                      # bus address of a direct jump or call
    ins.mem, ins.rw                 # bus address of a direct memory operand, and "r" / "w"
    ins.imm16                       # the word of `ld rr, n16` (a possible pointer)
    ins.text(sym)                   # rgbds syntax; sym(addr, kind) may name an address

    assemble("ld a, [$C0A0]")       # -> b"\\xfa\\xa0\\xc0"; roundtrip.py checks a listing with it

Syntax follows rgbds: `ld a, [hl+]`, `ldh a, [$FF44]`, `jr nz, $1234`.
Invalid opcodes decode as one byte with flow "bad".
"""

R8 = ("b", "c", "d", "e", "h", "l", "[hl]", "a")
R16 = ("bc", "de", "hl", "sp")
R16S = ("bc", "de", "hl", "af")
CC = ("nz", "z", "nc", "c")
ALU = ("add", "adc", "sub", "sbc", "and", "xor", "or", "cp")
ROT = ("rlc", "rrc", "rl", "rr", "sla", "sra", "swap", "srl")
ENDS = ("jp", "jr", "ret", "reti", "jphl", "bad")      # control never falls through


class Ins:
    __slots__ = ("size", "mnem", "ops", "flow", "target", "mem", "rw", "imm16", "arg", "kind")

    def __init__(self, size, mnem, ops=(), flow="", arg=None, kind=None):
        self.size, self.mnem, self.ops, self.flow, self.arg, self.kind = size, mnem, ops, flow, arg, kind
        self.target = self.mem = self.rw = self.imm16 = None

    def text(self, sym=None):
        """kind tells how `arg` is shown: t jump target, m memory, h ldh memory,
        w immediate word, b immediate byte, s signed offset, v rst vector."""
        ops = []
        for o in self.ops:
            if "@" not in o:
                ops.append(o)
                continue
            a, k = self.arg, self.kind
            name = sym(a, k) if sym and k in "tmhwv" else None
            if name is None:
                if k == "b":
                    name = "$%02X" % a
                elif k == "s":
                    name = "%d" % a if a < 0 else "$%02X" % a
                elif k == "v":
                    name = "$%02X" % a
                else:
                    name = "$%04X" % a
            ops.append(o.replace("@", name))
        return "%-4s %s" % (self.mnem, ", ".join(ops)) if ops else self.mnem


def _s8(b):
    return b - 256 if b & 0x80 else b


def decode(rom, off, pc=None):
    """Decode the instruction at file offset `off`. `pc` is its bus address
    (worked out from the offset if not given), needed for jr targets."""
    n = len(rom)
    if off >= n:
        return None
    if pc is None:
        pc = off if off < 0x4000 else 0x4000 | (off & 0x3FFF)
    op = rom[off]
    b1 = rom[off + 1] if off + 1 < n else 0
    b2 = rom[off + 2] if off + 2 < n else 0
    w = b1 | b2 << 8
    x, y, z = op >> 6, (op >> 3) & 7, op & 7
    p, q = y >> 1, y & 1

    def jr(cond=None):
        i = Ins(2, "jr", ("@",) if cond is None else (cond, "@"), "jr" if cond is None else "jrc",
                (pc + 2 + _s8(b1)) & 0xFFFF, "t")
        i.target = i.arg
        return i

    def mem(size, mnem, ops, addr, rw, kind="m"):
        i = Ins(size, mnem, ops, "", addr, kind)
        i.mem, i.rw = addr, rw
        return i

    if x == 0:
        if z == 0:
            if y == 0:
                return Ins(1, "nop")
            if y == 1:
                return mem(3, "ld", ("[@]", "sp"), w, "w")
            if y == 2:
                # the byte after stop is skipped; rgbds takes it as an operand
                return Ins(2, "stop", ("@",), "", b1, "b") if b1 else Ins(2, "stop")
            if y == 3:
                return jr()
            return jr(CC[y - 4])
        if z == 1:
            if q == 0:
                i = Ins(3, "ld", (R16[p], "@"), "", w, "w")
                i.imm16 = w
                return i
            return Ins(1, "add", ("hl", R16[p]))
        if z == 2:
            m = ("[bc]", "[de]", "[hl+]", "[hl-]")[p]
            return Ins(1, "ld", (m, "a") if q == 0 else ("a", m))
        if z == 3:
            return Ins(1, "inc" if q == 0 else "dec", (R16[p],))
        if z == 4:
            return Ins(1, "inc", (R8[y],))
        if z == 5:
            return Ins(1, "dec", (R8[y],))
        if z == 6:
            return Ins(2, "ld", (R8[y], "@"), "", b1, "b")
        return Ins(1, ("rlca", "rrca", "rla", "rra", "daa", "cpl", "scf", "ccf")[y])
    if x == 1:
        if op == 0x76:
            return Ins(1, "halt")
        return Ins(1, "ld", (R8[y], R8[z]))
    if x == 2:
        return Ins(1, ALU[y], ("a", R8[z]))
    # x == 3
    if z == 0:
        if y < 4:
            return Ins(1, "ret", (CC[y],), "retc")
        if y == 4:
            return mem(2, "ldh", ("[@]", "a"), 0xFF00 | b1, "w", "h")
        if y == 5:
            return Ins(2, "add", ("sp", "@"), "", _s8(b1), "s")
        if y == 6:
            return mem(2, "ldh", ("a", "[@]"), 0xFF00 | b1, "r", "h")
        return Ins(2, "ld", ("hl", "sp+@"), "", _s8(b1), "s")
    if z == 1:
        if q == 0:
            return Ins(1, "pop", (R16S[p],))
        if p == 0:
            return Ins(1, "ret", (), "ret")
        if p == 1:
            return Ins(1, "reti", (), "reti")
        if p == 2:
            return Ins(1, "jp", ("hl",), "jphl")
        return Ins(1, "ld", ("sp", "hl"))
    if z == 2:
        if y < 4:
            i = Ins(3, "jp", (CC[y], "@"), "jpc", w, "t")
            i.target = w
            return i
        if y == 4:
            return Ins(1, "ldh", ("[c]", "a"))
        if y == 5:
            return mem(3, "ld", ("[@]", "a"), w, "w")
        if y == 6:
            return Ins(1, "ldh", ("a", "[c]"))
        return mem(3, "ld", ("a", "[@]"), w, "r")
    if z == 3:
        if y == 0:
            i = Ins(3, "jp", ("@",), "jp", w, "t")
            i.target = w
            return i
        if y == 1:
            cx, cy, cz = b1 >> 6, (b1 >> 3) & 7, b1 & 7
            if cx == 0:
                return Ins(2, ROT[cy], (R8[cz],))
            return Ins(2, ("", "bit", "res", "set")[cx], (str(cy), R8[cz]))
        if y == 6:
            return Ins(1, "di")
        if y == 7:
            return Ins(1, "ei")
        return Ins(1, "db", ("$%02X" % op,), "bad")
    if z == 4:
        if y < 4:
            i = Ins(3, "call", (CC[y], "@"), "callc", w, "t")
            i.target = w
            return i
        return Ins(1, "db", ("$%02X" % op,), "bad")
    if z == 5:
        if q == 0:
            return Ins(1, "push", (R16S[p],))
        if p == 0:
            i = Ins(3, "call", ("@",), "call", w, "t")
            i.target = w
            return i
        return Ins(1, "db", ("$%02X" % op,), "bad")
    if z == 6:
        return Ins(2, ALU[y], ("a", "@"), "", b1, "b")
    i = Ins(1, "rst", ("@",), "rst", y * 8, "v")
    i.target = y * 8
    return i


# ---- assembler (the inverse of text(), for round-trip checks) ---------------
_templates = None


def _build_templates():
    """{(mnem, ops with @ for the argument): (opcode bytes, kind, size)}"""
    t = {}
    for op in range(256):
        if op == 0xCB:
            for b in range(256):
                i = decode(bytes([0xCB, b, 0]), 0)
                t[(i.mnem, i.ops)] = (bytes([0xCB, b]), None, 2)
            continue
        i = decode(bytes([op, 0, 0]), 0, 0)
        if i.flow == "bad":
            continue
        t.setdefault((i.mnem, i.ops), (bytes([op]), i.kind, i.size))
    return t


def _num(s, resolve):
    s = s.strip()
    if s.startswith("$"):
        return int(s[1:], 16)
    if s.lstrip("-").isdigit():
        return int(s)
    v = resolve(s) if resolve else None
    if v is None:
        raise ValueError("unknown symbol %r" % s)
    return v


def assemble(text, pc=0, resolve=None):
    """Bytes for one line as text() writes it. `resolve(name)` gives the bus
    address of a symbol; `pc` is the instruction's bus address (for jr)."""
    global _templates
    if _templates is None:
        _templates = _build_templates()
    text = text.strip()
    mnem, _, rest = text.partition(" ")
    ops = tuple(o.strip() for o in rest.split(",")) if rest.strip() else ()
    if mnem == "db" and len(ops) == 1:
        return bytes([_num(ops[0], resolve)])
    if mnem == "stop" and len(ops) == 1:
        return bytes([0x10, _num(ops[0], resolve) & 0xFF])
    if (mnem, ops) in _templates and "@" not in "".join(ops):
        code, kind, size = _templates[(mnem, ops)]
        return code + bytes(size - len(code))
    # one operand holds the argument: try it in each position
    for k in range(len(ops)):
        o = ops[k]
        if o.startswith("[") and o.endswith("]"):
            pat, val = "[@]", o[1:-1]
        elif o.startswith("sp+") or o.startswith("sp-"):
            pat, val = "sp+@", o[3:] if o[2] == "+" else o[2:]
        else:
            pat, val = "@", o
        key = (mnem, ops[:k] + (pat,) + ops[k + 1:])
        if key not in _templates:
            continue
        code, kind, size = _templates[key]
        v = _num(val, resolve)
        if kind == "b":
            return code + bytes([v & 0xFF])
        if kind == "s":
            return code + bytes([v & 0xFF])
        if kind == "h":
            return code + bytes([v & 0xFF])
        if kind == "v":
            return bytes([0xC7 | v])
        if mnem == "jr":
            return code + bytes([(v - (pc + 2)) & 0xFF])
        return code + bytes([v & 0xFF, (v >> 8) & 0xFF])
    raise ValueError("cannot assemble %r" % text)


if __name__ == "__main__":
    # self-test: every opcode decodes, prints, and assembles back to itself
    import itertools
    bad = 0
    cases = [bytes([op, 0x34, 0x12]) for op in range(256) if op != 0xCB] + [bytes([0xCB, b, 0]) for b in range(256)]
    cases.append(b"\x10\x00\x00")
    for raw in cases:
        i = decode(raw, 0, 0x150)
        back = assemble(i.text(), 0x150)
        want = raw[:i.size]
        if back != want:
            bad += 1
            print("mismatch", raw.hex(), i.text(), back.hex())
    print("%d opcodes checked, %d mismatches" % (len(cases), bad))
