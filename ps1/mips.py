#!/usr/bin/env python3
"""MIPS R3000A (PlayStation) words to text and back.

    text(word, pc)      -> "addiu   sp,sp,-0x18"; the text always assembles back to the same word
    word(line, pc)      -> the word (labels: pass a dict of names)
    mips.py --test      every opcode, random fields, there and back

Plain GNU-style names. A word that is no instruction, or that has bits set in fields its
instruction ignores, reads ".word 0x...", so that nothing is lost.
"""
import re, sys

REG = "zero at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp fp ra".split()
RN = {n: i for i, n in enumerate(REG)}; RN["s8"] = 30
C0 = {3: "BPC", 5: "BDA", 6: "TAR", 7: "DCIC", 8: "BadA", 9: "BDAM", 11: "BPCM", 12: "SR", 13: "CAUSE", 14: "EPC", 15: "PRID"}
C0N = {v: k for k, v in C0.items()}
SPECIAL = {0: "sll", 2: "srl", 3: "sra", 4: "sllv", 6: "srlv", 7: "srav", 8: "jr", 9: "jalr", 12: "syscall", 13: "break",
           16: "mfhi", 17: "mthi", 18: "mflo", 19: "mtlo", 24: "mult", 25: "multu", 26: "div", 27: "divu", 32: "add", 33: "addu",
           34: "sub", 35: "subu", 36: "and", 37: "or", 38: "xor", 39: "nor", 42: "slt", 43: "sltu"}
OP = {2: "j", 3: "jal", 4: "beq", 5: "bne", 6: "blez", 7: "bgtz", 8: "addi", 9: "addiu", 10: "slti", 11: "sltiu", 12: "andi",
      13: "ori", 14: "xori", 15: "lui", 32: "lb", 33: "lh", 34: "lwl", 35: "lw", 36: "lbu", 37: "lhu", 38: "lwr", 40: "sb",
      41: "sh", 42: "swl", 43: "sw", 46: "swr", 50: "lwc2", 58: "swc2"}
REGIMM = {0: "bltz", 1: "bgez", 16: "bltzal", 17: "bgezal"}
GTE = {0x01: "rtps", 0x06: "nclip", 0x0C: "op", 0x10: "dpcs", 0x11: "intpl", 0x12: "mvmva", 0x13: "ncds", 0x14: "cdp",
       0x16: "ncdt", 0x1B: "nccs", 0x1C: "cc", 0x1E: "ncs", 0x20: "nct", 0x28: "sqr", 0x29: "dcpl", 0x2A: "dpct",
       0x2D: "avsz3", 0x2E: "avsz4", 0x30: "rtpt", 0x3D: "gpf", 0x3E: "gpl", 0x3F: "ncct"}
SPN, OPN, RIN, GTN = ({v: k for k, v in d.items()} for d in (SPECIAL, OP, REGIMM, GTE))
LOADS = {"lb": 1, "lh": 2, "lwl": 4, "lw": 4, "lbu": 1, "lhu": 2, "lwr": 4, "lwc2": 4}
STORES = {"sb": 1, "sh": 2, "swl": 4, "sw": 4, "swr": 4, "swc2": 4}
MEM = {**LOADS, **STORES}


def s16(x): return x - 0x10000 if x & 0x8000 else x
def _imm(x): return ("-0x%x" % -x) if x < 0 else "0x%x" % x


def split(w): return w >> 26, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63


def _parts(w, pc):
    """(name, operands) with branch targets as ints, or None"""
    op, rs, rt, rd, sh, fn = split(w); R = REG
    if w == 0: return "nop", []
    if op == 0:
        n = SPECIAL.get(fn)
        if fn in (0, 2, 3): return n, [R[rd], R[rt], "%d" % sh]
        if fn in (4, 6, 7): return n, [R[rd], R[rt], R[rs]]
        if fn == 8: return n, [R[rs]]
        if fn == 9: return n, [R[rs]] if rd == 31 else [R[rd], R[rs]]
        if fn in (12, 13): return n, ["0x%x" % (w >> 6 & 0xFFFFF)] if w >> 6 else []
        if fn in (16, 18): return n, [R[rd]]
        if fn in (17, 19): return n, [R[rs]]
        if fn in (24, 25, 26, 27): return n, [R[rs], R[rt]]
        if n:
            if fn == 33 and rt == 0: return "move", [R[rd], R[rs]]
            return n, [R[rd], R[rs], R[rt]]
        return None
    if op == 1: return (REGIMM[rt], [R[rs], pc + 4 + s16(w & 0xFFFF) * 4 & 0xFFFFFFFF]) if rt in REGIMM else None
    if op in (2, 3): return OP[op], [(pc + 4 & 0xF0000000) | (w & 0x3FFFFFF) << 2]
    if op in (4, 5):
        t = pc + 4 + s16(w & 0xFFFF) * 4 & 0xFFFFFFFF
        if op == 4 and rs == rt == 0: return "b", [t]
        if rt == 0: return OP[op] + "z", [R[rs], t]
        return OP[op], [R[rs], R[rt], t]
    if op in (6, 7): return OP[op], [R[rs], pc + 4 + s16(w & 0xFFFF) * 4 & 0xFFFFFFFF]
    if op in (8, 9, 10, 11):
        if op == 9 and rs == 0: return "li", [R[rt], _imm(s16(w & 0xFFFF))]
        return OP[op], [R[rt], R[rs], _imm(s16(w & 0xFFFF))]
    if op in (12, 13, 14): return OP[op], [R[rt], R[rs], "0x%x" % (w & 0xFFFF)]
    if op == 15: return "lui", [R[rt], "0x%x" % (w & 0xFFFF)]
    if op in OP: return OP[op], ["$%d" % rt if op in (50, 58) else R[rt], "%s(%s)" % (_imm(s16(w & 0xFFFF)), R[rs])]
    if op == 16:
        if w == 0x42000010: return "rfe", []
        if rs in (0, 4): return ("mfc0" if rs == 0 else "mtc0"), [R[rt], C0.get(rd, "$%d" % rd)]
    if op == 18:
        if rs & 16: return "cop2", ["0x%x" % (w & 0x1FFFFFF)]
        if rs in (0, 2, 4, 6): return {0: "mfc2", 2: "cfc2", 4: "mtc2", 6: "ctc2"}[rs], [R[rt], "$%d" % rd]
    return None


def decode(w, pc=0):
    p = _parts(w, pc)
    if p and _encode(p[0], p[1], pc) == w: return p
    return ".word", ["0x%08x" % w]


def note(w):
    """the name of a GTE command, for a comment"""
    return GTE.get(w & 63) if w >> 25 == 0x25 else None


def text(w, pc=0, name=lambda a: "0x%08x" % a):
    n, a = decode(w, pc)
    return ("%-7s %s" % (n, ",".join(name(x) if isinstance(x, int) else x for x in a))).rstrip()


def _encode(n, a, pc):
    r = lambda i: RN[a[i]]
    num = lambda s: s if isinstance(s, int) else int(s, 0)
    def br(t):
        d = num(t) - (pc + 4)
        d = (d + 0x80000000 & 0xFFFFFFFF) - 0x80000000
        if d & 3 or not -0x20000 <= d < 0x20000: raise ValueError("branch out of range")
        return d >> 2 & 0xFFFF
    def lo(s, signed=True):
        v = num(s)
        if not (-0x8000 <= v < 0x8000 if signed else 0 <= v < 0x10000): raise ValueError("immediate " + str(s))
        return v & 0xFFFF
    if n == "nop": return 0
    if n == ".word": return num(a[0])
    if n == "move": return r(1) << 21 | r(0) << 11 | 33
    if n == "li": return 9 << 26 | r(0) << 16 | lo(a[1])
    if n == "b": return 4 << 26 | br(a[0])
    if n in ("beqz", "bnez"): return (4 if n == "beqz" else 5) << 26 | r(0) << 21 | br(a[1])
    if n in SPN:
        f = SPN[n]
        if f in (0, 2, 3): return r(1) << 16 | r(0) << 11 | num(a[2]) << 6 | f
        if f in (4, 6, 7): return r(2) << 21 | r(1) << 16 | r(0) << 11 | f
        if f in (8, 17, 19): return r(0) << 21 | f
        if f == 9: return (r(0) << 21 | 31 << 11 | f) if len(a) == 1 else r(1) << 21 | r(0) << 11 | f
        if f in (12, 13): return (num(a[0]) if a else 0) << 6 | f
        if f in (16, 18): return r(0) << 11 | f
        if f in (24, 25, 26, 27): return r(0) << 21 | r(1) << 16 | f
        return r(1) << 21 | r(2) << 16 | r(0) << 11 | f
    if n in RIN: return 1 << 26 | r(0) << 21 | RIN[n] << 16 | br(a[1])
    if n in OPN:
        o = OPN[n]
        if o in (2, 3): return o << 26 | num(a[0]) >> 2 & 0x3FFFFFF
        if o in (4, 5): return o << 26 | r(0) << 21 | r(1) << 16 | br(a[2])
        if o in (6, 7): return o << 26 | r(0) << 21 | br(a[1])
        if o == 15: return o << 26 | r(0) << 16 | lo(a[1], False)
        if o < 16: return o << 26 | r(1) << 21 | r(0) << 16 | lo(a[2], o < 12)
        m = re.fullmatch(r"(.*)\((\w+)\)", a[1])
        return o << 26 | RN[m[2]] << 21 | (int(a[0][1:]) if o in (50, 58) else r(0)) << 16 | lo(m[1] or "0")
    if n == "rfe": return 0x42000010
    if n in ("mfc0", "mtc0"): return 16 << 26 | (4 if n[1] == "t" else 0) << 21 | r(0) << 16 | (C0N[a[1]] if a[1] in C0N else int(a[1][1:])) << 11
    if n in ("mfc2", "cfc2", "mtc2", "ctc2"): return 18 << 26 | {"mf": 0, "cf": 2, "mt": 4, "ct": 6}[n[:2]] << 21 | r(0) << 16 | int(a[1][1:]) << 11
    if n == "cop2": return 0x25 << 25 | num(a[0])
    raise ValueError("no such instruction: " + n)


def word(line, pc=0, labels={}):
    n, _, rest = line.split("#")[0].strip().partition(" ")
    a = [x.strip() for x in rest.split(",")] if rest.strip() else []
    return _encode(n, [labels.get(x, x) for x in a], pc)


def flow(w, pc):
    """(kind, target): "" | "branch" | "jump" | "call" | "jr" | "ret" | "jalr"; every one of them has a delay slot"""
    op, rs, rt, rd, sh, fn = split(w)
    if op == 0 and fn == 8: return ("ret" if rs == 31 else "jr"), None
    if op == 0 and fn == 9: return "jalr", None
    if op in (2, 3): return ("jump" if op == 2 else "call"), (pc + 4 & 0xF0000000) | (w & 0x3FFFFFF) << 2
    if op == 1 and rt in REGIMM or op in (4, 5, 6, 7):
        t = pc + 4 + s16(w & 0xFFFF) * 4 & 0xFFFFFFFF
        if op == 1 and rt >= 16: return "call", t
        return ("jump" if op == 4 and rs == rt else "branch"), t
    return "", None


def test():
    import random
    R = random.Random(1); n = m = 0
    for op in range(64):
        for _ in range(4000):
            w = op << 26 | R.getrandbits(26)
            if op == 0 and R.random() < .8: w &= ~(31 << 6) & 0xFFFFFFFF
            pc = 0x80010000 + R.randrange(0x40000) * 4
            t = text(w, pc); n += 1; m += t.startswith(".word")
            assert word(t, pc) == w, (hex(w), t)
    print(n, "words there and back,", m, "of them no instruction")


if __name__ == "__main__":
    if sys.argv[1:] == ["--test"]: test()
    else:
        for x in sys.argv[1:]: print(text(int(x, 16)))
