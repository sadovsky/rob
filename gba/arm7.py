#!/usr/bin/env python3
"""ARM7TDMI instructions, both sets: decode to text, and assemble that text back.

    decode(data, off, addr, thumb) -> Ins     assemble(text, addr, thumb, resolve) -> bytes

Text is the assembler syntax of the time (`add r0, r1, #4`, `ldmia r0!, {r1-r3}`, `bxne lr`), numbers in 0x
hex, branch targets as names or addresses. `bl` in Thumb is one 4-byte instruction. Opcodes with no meaning
on this CPU, or with fields set that the text cannot show, come out as `.inst 0x...`, which is exact as well.

    arm7.py --test     every Thumb opcode and random ARM ones there and back; against Capstone when it is installed
"""
import re
import sys

R = ["r%d" % i for i in range(13)] + ["sp", "lr", "pc"]
RN = {n: i for i, n in enumerate(R)}
CC = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "nv"]
ALU = ["and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror", "tst", "neg", "cmp", "cmn", "orr", "mul", "bic", "mvn"]
DP = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"]
SH = ["lsl", "lsr", "asr", "ror"]


class Ins:
    """text, size; kind: "" plain, "b" jump, "bc" conditional jump, "bl" call, "blr" call through a register (after mov lr,pc),
    "ret" return, "bx"/"jmp" computed jump, "swi"; target: where b/bc/bl go; lit: address of a pc-relative load; cond: runs on a condition"""
    __slots__ = ("text", "size", "kind", "target", "lit", "cond", "op")

    def __init__(self, text, size, kind="", target=None, lit=None, cond=False, op=0):
        self.text, self.size, self.kind, self.target, self.lit, self.cond, self.op = text, size, kind, target, lit, cond, op


def _reglist(m):
    out, i = [], 0
    while i < 16:
        if m >> i & 1:
            j = i
            while j < 12 and m >> (j + 1) & 1:
                j += 1
            out.append(R[i] if j == i else "%s-%s" % (R[i], R[j]))
            i = j
        i += 1
    return "{%s}" % ", ".join(out)


def _unlist(s):
    m = 0
    for p in s.strip("{} ").split(","):
        p = p.strip()
        if not p:
            continue
        a, _, b = p.partition("-")
        for i in range(RN[a], RN[b or a] + 1):
            m |= 1 << i
    return m


def _n(v):
    return "#0x%X" % v if v > 9 else "#%d" % v


# ---- Thumb ---------------------------------------------------------------
def thumb(op, op2, a, sym):
    """(text, size, kind, target, lit, cond), or None for no such instruction"""
    d, s, n = R[op & 7], R[op >> 3 & 7], R[op >> 6 & 7]
    t = op >> 12
    i5 = op >> 6 & 31
    if t < 2:
        o = op >> 11 & 3
        if o < 3:
            return ("%s %s, %s, %s" % (SH[o], d, s, _n(i5 or (32 if o else 0))),)      # lsr and asr by 0 mean 32
        return ("%s %s, %s, %s" % ("sub" if op & 0x200 else "add", d, s, _n(op >> 6 & 7) if op & 0x400 else n),)
    if t < 4:
        return ("%s %s, %s" % (("mov", "cmp", "add", "sub")[op >> 11 & 3], R[op >> 8 & 7], _n(op & 255)),)
    if t == 4:
        if op & 0x800:
            lit = (a + 4 & ~3) + (op & 255) * 4
            return ("ldr %s, [%s]" % (R[op >> 8 & 7], sym(lit)), 2, "", None, lit)
        if not op & 0x400:
            return ("%s %s, %s" % (ALU[op >> 6 & 15], d, s),)
        o, h, g = op >> 8 & 3, (op & 7) | (op >> 4 & 8), op >> 3 & 15
        if o == 3:
            if op & 0x87:
                return None
            return ("bx %s" % R[g], 2, "ret" if g == 14 else "bx")
        if not op & 0xC0:
            return None                                     # both low: undefined on this CPU
        k = "" if o == 1 or h != 15 else "ret" if o == 2 and g == 14 else "jmp"
        return ("%s %s, %s" % (("add", "cmp", "mov")[o], R[h], R[g]), 2, k)
    if t == 5:
        return ("%s %s, [%s, %s]" % (("str", "strh", "strb", "ldsb", "ldr", "ldrh", "ldrb", "ldsh")[op >> 9 & 7], d, s, n),)
    if t in (6, 7, 8):
        o = ("str", "ldr", "strb", "ldrb", "strh", "ldrh")[(t - 6) * 2 + (op >> 11 & 1)]
        k = i5 * (4, 1, 2)[t - 6]
        return ("%s %s, [%s%s]" % (o, d, s, ", " + _n(k) if k else ""),)
    if t == 9:
        k = (op & 255) * 4
        return ("%s %s, [sp%s]" % ("ldr" if op & 0x800 else "str", R[op >> 8 & 7], ", " + _n(k) if k else ""),)
    if t == 10:
        if op & 0x800:
            return ("add %s, sp, %s" % (R[op >> 8 & 7], _n((op & 255) * 4)),)
        return ("add %s, pc, %s" % (R[op >> 8 & 7], _n((op & 255) * 4)),)
    if t == 11:
        if op & 0xF00 == 0:
            return ("%s sp, %s" % ("sub" if op & 128 else "add", _n((op & 127) * 4)),)
        if op & 0x600 == 0x400:
            m = op & 255 | ((0x8000 if op & 0x800 else 0x4000) if op & 256 else 0)
            if not m:
                return None
            return ("%s %s" % ("pop" if op & 0x800 else "push", _reglist(m)), 2, "ret" if m & 0x8000 else "")
        return None
    if t == 12:
        if not op & 255:
            return None
        return ("%s %s!, %s" % ("ldmia" if op & 0x800 else "stmia", R[op >> 8 & 7], _reglist(op & 255)),)
    if t == 13:
        c = op >> 8 & 15
        if c == 15:
            return ("swi %s" % _n(op & 255), 2, "swi")
        if c == 14:
            return None
        t = a + 4 + ((op & 255) - (op & 128) * 2) * 2 & 0xFFFFFFFF
        return ("b%s %s" % (CC[c], sym(t)), 2, "bc", t, None, True)
    if t == 14:
        if op & 0x800:
            return None
        t = a + 4 + ((op & 0x7FF) - (op & 0x400) * 2) * 2 & 0xFFFFFFFF
        return ("b %s" % sym(t), 2, "b", t)
    if not op & 0x800 and op2 is not None and op2 & 0xF800 == 0xF800:
        t = a + 4 + ((op & 0x7FF) - (op & 0x400) * 2 << 12) + (op2 & 0x7FF) * 2 & 0xFFFFFFFF
        return ("bl %s" % sym(t), 4, "bl", t)
    return None


# ---- ARM -------------------------------------------------------------------
def _shift(op):
    r, k, ty = R[op & 15], op >> 7 & 31, op >> 5 & 3
    if op & 16:
        return "%s, %s %s" % (r, SH[ty], R[op >> 8 & 15])
    if not k:
        return r if ty == 0 else "%s, rrx" % r if ty == 3 else "%s, %s #0x20" % (r, SH[ty])
    return "%s, %s %s" % (r, SH[ty], _n(k))


def arm(op, a, sym):
    c = op >> 28
    if c == 15:
        return None
    cc, cond = CC[c], c != 14
    rn, rd, rs, rm = R[op >> 16 & 15], R[op >> 12 & 15], R[op >> 8 & 15], R[op & 15]
    k = op >> 25 & 7
    if op & 0x0FFFFFF0 == 0x012FFF10:
        return ("bx%s %s" % (cc, rm), 4, "ret" if op & 15 == 14 else "bx", None, None, cond)
    if k == 0 and op & 0x90 == 0x90:
        o = op >> 5 & 3
        if o == 0:
            s = "s" if op >> 20 & 1 else ""
            h = op >> 21 & 15
            if h == 0 and not op & 0xF000:
                return ("mul%s%s %s, %s, %s" % (cc, s, rn, rm, rs), 4, "", None, None, cond)
            if h == 1:
                return ("mla%s%s %s, %s, %s, %s" % (cc, s, rn, rm, rs, rd), 4, "", None, None, cond)
            if 4 <= h < 8:
                return ("%s%s%s %s, %s, %s, %s" % (("umull", "umlal", "smull", "smlal")[h - 4], cc, s, rd, rn, rm, rs), 4, "", None, None, cond)
            if op & 0x0FB00FF0 == 0x01000090:
                return ("swp%s%s %s, %s, [%s]" % (cc, "b" if op & 0x400000 else "", rd, rm, rn), 4, "", None, None, cond)
            return None
        ld = op >> 20 & 1
        if not ld and o != 1:
            return None
        nm = ("ldr" if ld else "str") + cc + ("", "h", "sb", "sh")[o]
        sg = "" if op >> 23 & 1 else "-"
        if op >> 22 & 1:
            v = op >> 4 & 0xF0 | op & 15
            off = "#%s0x%X" % (sg, v)
            z = not v and not sg
        else:
            if op & 0xF00:
                return None
            off, z = sg + rm, False
        return _mem(op, nm, rd, rn, off, z, a, sym, cond, bool(op >> 22 & 1), (op >> 4 & 0xF0 | op & 15), 8 if ld else 0)
    if k in (0, 1):
        o, s = op >> 21 & 15, op >> 20 & 1
        if 8 <= o < 12 and not s:
            if op & 0x0FBF0FFF == 0x010F0000:
                return ("mrs%s %s, %s" % (cc, rd, "spsr" if op >> 22 & 1 else "cpsr"), 4, "", None, None, cond)
            if op & 0x0DB0F000 == 0x0120F000 and (k or not op & 0xFF0):
                f = "".join(ch for i, ch in enumerate("cxsf") if op >> (16 + i) & 1)
                if not f:
                    return None
                v = "#0x%X" % _ror(op & 255, op >> 7 & 30) if k else rm
                return ("msr%s %s_%s, %s" % (cc, "spsr" if op >> 22 & 1 else "cpsr", f, v), 4, "", None, None, cond)
            return None
        v = "#0x%X" % _ror(op & 255, op >> 7 & 30) if k else _shift(op)
        nm = DP[o] + cc + ("s" if s and not 8 <= o < 12 else "")
        if 8 <= o < 12:
            return ("%s%s %s, %s" % (nm, "p" if op >> 12 & 15 == 15 else "", rn, v), 4, "", None, None, cond)
        kind = "" if op >> 12 & 15 != 15 else "ret" if o == 13 and v == "lr" or o == 2 and op >> 16 & 15 == 14 else "jmp"
        if o in (13, 15):
            if op >> 16 & 15:
                return None
            return ("%s %s, %s" % (nm, rd, v), 4, kind, None, None, cond)
        return ("%s %s, %s, %s" % (nm, rd, rn, v), 4, kind, None, None, cond)
    if k in (2, 3):
        if k == 3 and op & 16:
            return None
        nm = ("ldr" if op >> 20 & 1 else "str") + cc + ("b" if op >> 22 & 1 else "")
        sg = "" if op >> 23 & 1 else "-"
        off = "#%s0x%X" % (sg, op & 0xFFF) if k == 2 else sg + _shift(op)
        kind = "" if not (op >> 20 & 1 and op >> 12 & 15 == 15) else "ret" if op >> 16 & 15 == 13 else "jmp"
        r = _mem(op, nm, rd, rn, off, k == 2 and not op & 0xFFF and not sg, a, sym, cond, k == 2, op & 0xFFF, op >> 20 & 1)
        return r[:2] + (kind,) + r[3:]
    if k == 4:
        if not op & 0xFFFF:
            return None
        nm = ("ldm" if op >> 20 & 1 else "stm") + cc + ("da", "ia", "db", "ib")[op >> 23 & 3]
        kind = "ret" if op >> 20 & 1 and op & 0x8000 else ""
        return ("%s %s%s, %s%s" % (nm, rn, "!" if op >> 21 & 1 else "", _reglist(op & 0xFFFF), "^" if op >> 22 & 1 else ""), 4, kind, None, None, cond)
    if k == 5:
        t = a + 8 + ((op & 0xFFFFFF) - (op & 0x800000) * 2) * 4 & 0xFFFFFFFF
        lk = op >> 24 & 1
        return ("b%s%s %s" % ("l" if lk else "", cc, sym(t)), 4, "bl" if lk else "bc" if cond else "b", t, None, cond)
    if op >> 24 & 15 == 15:
        return ("swi%s %s" % (cc, _n(op & 0xFFFFFF)), 4, "swi", None, None, cond)
    return None


def _mem(op, nm, rd, rn, off, zero, a, sym, cond, imm, v, load):
    p, w = op >> 24 & 1, op >> 21 & 1
    if p:
        if imm and op >> 16 & 15 == 15 and not w:
            lit = a + 8 + (v if op >> 23 & 1 else -v)
            return ("%s %s, [%s]" % (nm, rd, sym(lit)) if op >> 23 & 1 or v else "%s %s, [pc, #-0x0]" % (nm, rd), 4, "", None, lit if load else None, cond)
        return ("%s %s, [%s%s]%s" % (nm, rd, rn, "" if zero else ", " + off, "!" if w else ""), 4, "", None, None, cond)
    if w:
        nm += "t"
    return ("%s %s, [%s], %s" % (nm, rd, rn, off), 4, "", None, None, cond)


def _ror(v, n):
    return (v >> n | v << 32 - n) & 0xFFFFFFFF if n else v


def _plain(t):
    return "0x%08X" % t


def decode(data, off, addr, is_thumb, sym=_plain):
    """One instruction at data[off:], which sits at addr. Always gives something: `.inst` if it is none."""
    if is_thumb:
        op = data[off] | data[off + 1] << 8
        op2 = data[off + 2] | data[off + 3] << 8 if off + 3 < len(data) else None
        r = thumb(op, op2, addr, sym)
        if not r:
            return Ins(".inst 0x%04X" % op, 2, "bad", op=op)
    else:
        op = int.from_bytes(data[off:off + 4], "little")
        r = arm(op, addr, sym)
        if not r:
            return Ins(".inst 0x%08X" % op, 4, "bad", op=op)
        size, text = 4, r[0]
        # a text that assembles to another encoding of the same thing would not be exact
        if off + 4 <= len(data) and sym is _plain and not _exact(text, addr, op):
            return Ins(".inst 0x%08X" % op, size, r[2] if len(r) > 2 else "", *(r[3:5] if len(r) > 3 else ()), op=op)
    return Ins(*r, op=op) if len(r) > 1 else Ins(r[0], 2, op=op)


def _exact(text, addr, op):
    try:
        return assemble(text, addr, False) == op.to_bytes(4, "little")
    except (ValueError, KeyError):
        return False


# ---- assembling -------------------------------------------------------------
def _num(s, resolve=None):
    s = s.strip()
    neg = s.startswith("-")
    t = s[1:] if neg else s
    if re.fullmatch(r"0x[0-9A-Fa-f]+|\d+", t):
        v = int(t, 0)
        return -v if neg else v
    v = resolve(s) if resolve else None
    if v is None:
        raise ValueError("unknown symbol %r" % s)
    return v


def _split(s):
    """Operands at top-level commas."""
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch in "[{") - (ch in "]}")
        if ch == "," and not depth:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def assemble(text, addr, is_thumb, resolve=None):
    m, _, rest = text.strip().partition(" ")
    if m == ".inst":
        return int(rest, 16).to_bytes((len(rest) - 2) // 2, "little")
    v = (_athumb if is_thumb else _aarm)(m, _split(rest), addr, resolve)
    if isinstance(v, tuple):
        return b"".join(x.to_bytes(2, "little") for x in v)
    return v.to_bytes(2 if is_thumb else 4, "little")


def _rel(o, base, resolve, unit, bits):
    d = (_num(o, resolve) - base + (1 << 31) & 0xFFFFFFFF) - (1 << 31)
    if d % unit or not -(1 << bits - 1) <= d // unit < 1 << bits - 1:
        raise ValueError("branch out of range: %s" % o)
    return d // unit & (1 << bits) - 1


def _fit(v, unit, bits):
    if v % unit or not 0 <= v // unit < 1 << bits:
        raise ValueError("value does not fit: %#x" % v)
    return v // unit


def _athumb(m, o, a, res):
    imm = [x.startswith("#") for x in o]
    n = [(_num(x[1:]) if x.startswith("#") else None) for x in o]
    r = [RN.get(x) for x in o]
    lo = [x is not None and x < 8 for x in r]
    if m == "bl":
        d = _rel(o[0], a + 4, res, 2, 22)
        return (0xF000 | d >> 11, 0xF800 | d & 0x7FF)
    if m == "b":
        return 0xE000 | _rel(o[0], a + 4, res, 2, 11)
    if m == "bx":
        return 0x4700 | r[0] << 3
    if m == "swi":
        return 0xDF00 | n[0]
    if m[0] == "b" and m[1:] in CC[:14]:
        return 0xD000 | CC.index(m[1:]) << 8 | _rel(o[0], a + 4, res, 2, 8)
    if m in ("push", "pop"):
        l = _unlist(o[0])
        return (0xBC00 if m == "pop" else 0xB400) | l & 255 | (256 if l >> 8 else 0)
    if m in ("ldmia", "stmia"):
        return (0xC800 if m == "ldmia" else 0xC000) | RN[o[0][:-1]] << 8 | _unlist(o[1])
    if o[-1].startswith("["):
        p = _split(o[1][1:-1])
        if len(p) == 1 and p[0] not in RN:
            return 0x4800 | r[0] << 8 | _fit(_num(p[0], res) - (a + 4 & ~3), 4, 8)
        b = RN[p[0]]
        if len(p) == 2 and p[1] in RN:
            return 0x5000 | ("str", "strh", "strb", "ldsb", "ldr", "ldrh", "ldrb", "ldsh").index(m) << 9 | RN[p[1]] << 6 | b << 3 | r[0]
        k = _num(p[1][1:]) if len(p) == 2 else 0
        if b == 13:
            return (0x9800 if m == "ldr" else 0x9000) | r[0] << 8 | _fit(k, 4, 8)
        base, u = {"str": (0x6000, 4), "ldr": (0x6800, 4), "strb": (0x7000, 1), "ldrb": (0x7800, 1), "strh": (0x8000, 2), "ldrh": (0x8800, 2)}[m]
        return base | _fit(k, u, 5) << 6 | b << 3 | r[0]
    if o[0] == "sp" and imm[1]:
        return 0xB000 | (128 if m == "sub" else 0) | _fit(n[1], 4, 7)
    if len(o) == 3:
        if m == "add" and o[1] in ("sp", "pc"):
            return (0xA800 if o[1] == "sp" else 0xA000) | r[0] << 8 | _fit(n[2], 4, 8)
        if m in ("add", "sub"):
            return 0x1800 | (0x400 if imm[2] else 0) | (0x200 if m == "sub" else 0) | (n[2] if imm[2] else r[2]) << 6 | r[1] << 3 | r[0]
        return SH.index(m) << 11 | _fit(n[2] % 32 if m != "lsl" else n[2], 1, 5) << 6 | r[1] << 3 | r[0]
    if imm[1]:
        return 0x2000 | ("mov", "cmp", "add", "sub").index(m) << 11 | r[0] << 8 | _fit(n[1], 1, 8)
    if m in ("add", "mov") or m == "cmp" and not (lo[0] and lo[1]):
        return 0x4400 | ("add", "cmp", "mov").index(m) << 8 | (r[0] & 8) << 4 | r[1] << 3 | r[0] & 7
    return 0x4000 | ALU.index(m) << 6 | r[1] << 3 | r[0]


def _rot(v):
    for k in range(16):
        x = _ror(v, 32 - 2 * k) if k else v
        if x < 256:
            return k << 8 | x
    raise ValueError("no rotated immediate gives %#x" % v)


def _op2(p):
    if p[0].startswith("#"):
        return 1 << 25 | _rot(_num(p[0][1:]))
    v = RN[p[0]]
    if len(p) == 1:
        return v
    if p[1] == "rrx":
        return v | 0x60
    s, k = p[1].split()
    ty = SH.index(s) << 5
    if k in RN:
        return v | ty | 16 | RN[k] << 8
    return v | ty | (_num(k[1:]) & 31) << 7


_AM = re.compile(r"^(umull|umlal|smull|smlal|mul|mla|swp|swi|mrs|msr|ldm|stm|ldr|str|bx|and|eor|sub|rsb|add|adc|sbc|rsc|tst|teq|cmp|cmn|orr|mov|bic|mvn|bl|b)"
                 r"(eq|ne|cs|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?(sb|sh|bt|da|ia|db|ib|[bhstp])?$")


def _aarm(m, o, a, res):
    g = _AM.match(m)
    if g and g.group(1) == "bl" and g.group(2) is None and g.group(3) == "t":
        g = re.match(r"^(b)(lt)()$", m)                      # blt is b + lt, bllt is bl + lt
    if g is None or (g.group(1) == "bl" and g.group(3)):
        g = re.match(r"^(b)(ls|le|lt)()$", m)
    if not g:
        raise ValueError("unknown instruction %r" % m)
    b, cc, x = g.group(1), g.group(2) or "", g.group(3) or ""
    v = CC.index(cc) << 28
    if b in ("b", "bl"):
        return v | 0x0A000000 | (b == "bl") << 24 | _rel(o[0], a + 8, res, 4, 24)
    if b == "bx":
        return v | 0x012FFF10 | RN[o[0]]
    if b == "swi":
        return v | 0x0F000000 | _num(o[0][1:])
    if b in ("mul", "mla"):
        r = [RN[q] for q in o] + [0]
        return v | (b == "mla") << 21 | (x == "s") << 20 | r[0] << 16 | r[3] << 12 | r[2] << 8 | 0x90 | r[1]
    if b in ("umull", "umlal", "smull", "smlal"):
        r = [RN[q] for q in o]
        return v | (4 + ("umull", "umlal", "smull", "smlal").index(b)) << 21 | (x == "s") << 20 | r[1] << 16 | r[0] << 12 | r[3] << 8 | 0x90 | r[2]
    if b == "swp":
        return v | 0x01000090 | (x == "b") << 22 | RN[o[2].strip("[]")] << 16 | RN[o[0]] << 12 | RN[o[1]]
    if b == "mrs":
        return v | 0x010F0000 | (o[1] == "spsr") << 22 | RN[o[0]] << 12
    if b == "msr":
        w, f = o[0].split("_")
        q = 1 << 25 | _rot(_num(o[1][1:])) if o[1].startswith("#") else RN[o[1]]
        return v | 0x0120F000 | (w == "spsr") << 22 | sum(1 << 16 + "cxsf".index(ch) for ch in f) | q
    if b in ("ldm", "stm"):
        w = o[0].endswith("!")
        return v | 0x08000000 | ("da", "ia", "db", "ib").index(x) << 23 | o[1].endswith("^") << 22 | w << 21 | (b == "ldm") << 20 | RN[o[0].rstrip("!")] << 16 | _unlist(o[1].rstrip("^"))
    if b in ("ldr", "str"):
        t = x in ("t", "bt")
        x = x.rstrip("t")
        w = o[1].endswith("!")
        p = _split(o[1].rstrip("!")[1:-1])
        post = len(o) > 2
        tail = o[2:] if post else p[1:]
        up, val, imm = 1, 0, True
        if p[0] in RN:
            rn = RN[p[0]]
            if tail and tail[0].startswith("#"):
                up, val = 0 if tail[0][1] == "-" else 1, abs(_num(tail[0][1:]))
            elif tail:
                imm = False
                up = 0 if tail[0][0] == "-" else 1
                val = _op2([tail[0].lstrip("-")] + tail[1:])
        else:
            rn, d = 15, _num(p[0], res) - (a + 8)
            up, val = d >= 0, abs(d)
        v |= (not post) << 24 | int(up) << 23 | (w or t) << 21 | (b == "ldr") << 20 | rn << 16 | RN[o[0]] << 12
        if x in ("h", "sb", "sh"):
            if imm:
                _fit(val, 1, 8)
            return v | imm << 22 | {"h": 0xB0, "sb": 0xD0, "sh": 0xF0}[x] | ((val & 0xF0) << 4 | val & 15 if imm else val)
        if imm:
            _fit(val, 1, 12)
        return v | 0x04000000 | (not imm) << 25 | (x == "b") << 22 | val
    i = DP.index(b)
    if 8 <= i < 12:
        return v | i << 21 | 1 << 20 | RN[o[0]] << 16 | (15 if x == "p" else 0) << 12 | _op2(o[1:])
    v |= i << 21 | (x == "s") << 20 | RN[o[0]] << 12
    return v | _op2(o[1:]) if i in (13, 15) else v | RN[o[1]] << 16 | _op2(o[2:])


def test():
    import random
    bad = inst = 0
    a = 0x08001000
    for op in range(0x10000):
        i = decode(bytes([op & 255, op >> 8, 0x56, 0xFA]), 0, a, True)
        inst += i.text.startswith(".inst")
        if assemble(i.text, a, True)[:2] != op.to_bytes(2, "little"):
            bad += 1
            print("thumb %04X %s" % (op, i.text))
    rng = random.Random(1)
    for _ in range(20000):
        d = (0xF000 | rng.randrange(2048)).to_bytes(2, "little") + (0xF800 | rng.randrange(2048)).to_bytes(2, "little")
        bad += assemble(decode(d, 0, a, True).text, a, True) != d
    print("Thumb: 65536 opcodes and 20000 bl, %d do not come back; %d are no instruction" % (bad, inst))
    bad = inst = 0
    N = 100000
    for _ in range(N):
        op = rng.getrandbits(28) | rng.choice((14, 14, rng.randrange(16))) << 28
        t = decode(op.to_bytes(4, "little"), 0, a, False).text
        inst += t.startswith(".inst")
        bad += assemble(t, a, False) != op.to_bytes(4, "little")
    print("ARM: %d random opcodes, %d do not come back; %d shown as .inst" % (N, bad, inst))
    try:
        import capstone
    except ImportError:
        return bad
    odd = {}
    for is_thumb, count in ((True, 65536), (False, 60000)):
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if is_thumb else capstone.CS_MODE_ARM)
        same = 0
        for k in range(count):
            op = k if is_thumb else rng.getrandbits(28) | rng.randrange(15) << 28
            d = op.to_bytes(2, "little") + b"\x56\xFA" if is_thumb else op.to_bytes(4, "little")
            t = decode(d, 0, a, is_thumb).text
            c = next(md.disasm(d, a), None)
            u, w = _canon(t, True, is_thumb), _canon("%s %s" % (c.mnemonic, c.op_str) if c else ".inst")
            if t.startswith(".inst") and not c:
                same += 1
                continue
            if u == w:
                same += 1
            else:
                odd.setdefault((is_thumb, re.sub("(%s)$" % "|".join(CC[:14] + ["hs", "lo"]), "", u.split()[0]), re.sub("(%s)$" % "|".join(CC[:14] + ["hs", "lo"]), "", w.split()[0])), []).append("%X: %s | %s" % (op, t, "%s %s" % (c.mnemonic, c.op_str) if c else "none"))
        print("against Capstone, %s: %d of %d the same" % ("Thumb" if is_thumb else "ARM", same, count))
    for k, v in sorted(odd.items(), key=lambda kv: -len(kv[1]))[:60]:
        print(len(v), v[0], "||", v[-1])
    return bad


def _canon(t, ours=False, is_thumb=False, a=0):
    """One spelling for the two disassemblers. Ours is turned into the newer syntax Capstone writes."""
    m, _, o = t.lower().partition(" ")
    o = _split(o)
    if ours:
        g = _AM.match(m)
        if is_thumb:
            m = {"swi": "svc", "ldsb": "ldrsb", "ldsh": "ldrsh", "ldmia": "ldm", "stmia": "stm", "neg": "rsbs"}.get(m, m)
            if m == "rsbs":
                o.append("#0")
            if m in ("add", "sub", "mov", "lsl", "lsr", "asr", "ror", "and", "eor", "adc", "sbc", "orr", "mul", "bic", "mvn") and \
                    not any(x in ("sp", "pc", "lr") or re.fullmatch(r"r(8|9|1\d)", x) for x in o):
                m += "s"
            if m == "movs" and len(o) == 2 and o[1].startswith("r"):
                m = "mov"
            if m == "lsls" and o[-1] == "#0":
                m, o = "movs", o[:2]
        elif g and not (g.group(1) == "bl" and g.group(3)):
            b, c, x = g.groups()
            m = {"swi": "svc"}.get(b, b) + ("" if b in ("ldm", "stm") and x == "ia" else x or "") + (c or "")
            if b in ("ldr", "str") and x in ("bt", "t"):
                m = b + x + (c or "")
    m = re.sub("cs$", "hs", re.sub("cc$", "lo", m)) if m not in ("bics", "bcs") or m == "bcs" else m
    t = m + " " + ",".join(o)
    t = re.sub(r"0x[0-9a-f]+", lambda q: str(int(q.group(0), 16)), t)
    for x, y in (("fp", "r11"), ("ip", "r12"), ("sl", "r10"), ("sb", "r9")):
        t = re.sub(r"(?<=[ {\[,-])%s\b" % x, y, t)
    t = re.sub(r"r(\d+)-r(\d+)", lambda q: ",".join("r%d" % k for k in range(int(q.group(1)), int(q.group(2)) + 1)), t)
    return re.sub(r"\s+", " ", t.replace("#", "").replace(", ", ",").replace("-0]", "0]")).strip()


if __name__ == "__main__":
    sys.exit(1 if test() else 0)
