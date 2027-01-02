#!/usr/bin/env python3
"""Decoder and assembler for the Motorola 6800 and its relatives: the 6802 and 6808 (the same instructions), and by
m6801.py and m6301.py the 6801/6803 and Hitachi's 6301/6303 with the instructions they add. Interface as in mcs51.py.

`<$45` is an address in the first 256 bytes, `$1234` a full one, `$05,x` the one indexed form.
What is no instruction has flow "odd".

    m6800.py --test [UNIDASM]     # every opcode to text and back for the three; with the path of MAME's
                                  # unidasm, also compared with what that prints
"""
import sys

ENDS = ("jp", "ret", "reti", "jphl", "odd")
BIG = True              # byte order of words in tables
STORES = ("sta", "stb", "std", "stx", "sts", "clr")
CHANGES = ("neg", "com", "lsr", "ror", "asr", "asl", "rol", "dec", "inc", "aim", "oim", "eim")
BRANCH = {0x20: "bra", 0x22: "bhi", 0x23: "bls", 0x24: "bcc", 0x25: "bcs", 0x26: "bne", 0x27: "beq", 0x28: "bvc", 0x29: "bvs", 0x2A: "bpl", 0x2B: "bmi",
          0x2C: "bge", 0x2D: "blt", 0x2E: "bgt", 0x2F: "ble", 0x8D: "bsr"}
INH = {0x01: "nop", 0x06: "tap", 0x07: "tpa", 0x08: "inx", 0x09: "dex", 0x0A: "clv", 0x0B: "sev", 0x0C: "clc", 0x0D: "sec", 0x0E: "cli", 0x0F: "sei", 0x10: "sba",
       0x11: "cba", 0x16: "tab", 0x17: "tba", 0x19: "daa", 0x1B: "aba", 0x30: "tsx", 0x31: "ins", 0x32: "pula", 0x33: "pulb", 0x34: "des", 0x35: "txs", 0x36: "psha",
       0x37: "pshb", 0x39: "rts", 0x3B: "rti", 0x3E: "wai", 0x3F: "swi"}
INH01 = {0x04: "lsrd", 0x05: "asld", 0x38: "pulx", 0x3A: "abx", 0x3C: "pshx", 0x3D: "mul"}
INH63 = {0x18: "xgdx", 0x1A: "slp"}
UNDOCUMENTED = (0x12, 0x13, 0x21, 0x87, 0x8F, 0x9D, 0xC7, 0xCD, 0xCF)       # unidasm names them on a processor whose data sheet does not
SIZE = {"inh": 1, "imm8": 2, "imm16": 3, "dir": 2, "ext": 3, "idx": 2, "rel": 2, "imm+dir": 3, "imm+idx": 3}


def _table(kind):
    t = {c: (m, "inh") for c, m in INH.items()}
    t.update({c: (m, "rel") for c, m in BRANCH.items()})

    def four(c, m, imm="imm8", modes=("dir", "idx", "ext")):
        if imm:
            t[c] = (m, imm)
        for k, mode in enumerate(("dir", "idx", "ext")):
            if mode in modes:
                t[c + 16 * (k + 1)] = (m, mode)
    for c, m in zip((0, 3, 4, 6, 7, 8, 9, 10, 12, 13, 15), ("neg", "com", "lsr", "ror", "asr", "asl", "rol", "dec", "inc", "tst", "clr")):
        t[0x40 + c], t[0x50 + c], t[0x60 + c], t[0x70 + c] = (m + "a", "inh"), (m + "b", "inh"), (m, "idx"), (m, "ext")
    t[0x6E], t[0x7E] = ("jmp", "idx"), ("jmp", "ext")
    for hi, r in ((0x80, "a"), (0xC0, "b")):
        for c, m in ((0, "sub"), (1, "cmp"), (2, "sbc"), (4, "and"), (5, "bit"), (6, "ld"), (8, "eor"), (9, "adc"), (10, "or"), (11, "add")):
            four(hi + c, m + r)
        four(hi + 7, "st" + r, None)
    four(0x8C, "cmpx", "imm16")
    four(0x8D, "jsr", None, ("idx", "ext") if kind == 0 else ("dir", "idx", "ext"))
    four(0x8E, "lds", "imm16")
    four(0x8F, "sts", None)
    four(0xCE, "ldx", "imm16")
    four(0xCF, "stx", None)
    if kind:
        t.update({c: (m, "inh") for c, m in INH01.items()})
        t[0x21] = ("brn", "rel")
        four(0x83, "subd", "imm16")
        four(0xC3, "addd", "imm16")
        four(0xCC, "ldd", "imm16")
        four(0xCD, "std", None)
    if kind == 2:
        t.update({c: (m, "inh") for c, m in INH63.items()})
        for c, m in ((1, "aim"), (2, "oim"), (5, "eim"), (11, "tim")):
            t[0x60 + c], t[0x70 + c] = (m, "imm+idx"), (m, "imm+dir")
    return t


class Ins:
    __slots__ = ("size", "mnem", "mode", "lead", "flow", "target", "mem", "rw", "port", "imm16", "val")

    def text(self, sym=None):
        v, mode = self.val, self.mode
        if mode == "inh":
            return self.mnem
        if mode == "imm8":
            s = "#$%02X" % v
        elif mode == "idx":
            s = "$%02X,x" % v
        else:
            kind = "t" if self.target is not None else "w" if mode == "imm16" else "m"
            name = sym(v, kind) if sym else None
            s = {"imm16": "#", "dir": "<"}.get(mode, "") + (name or ("$%02X" if mode == "dir" else "$%04X") % v)
        return "%-5s %s%s" % (self.mnem, self.lead, s)


class Core:
    def __init__(self, kind):
        self.table = _table(kind)
        self.asm = {v: c for c, v in self.table.items()}

    def decode(self, rom, off, pc=None, dp=None):
        if off < 0 or off >= len(rom):
            return None
        pc = off if pc is None else pc
        c = rom[off]
        i = Ins()
        i.mnem, mode = self.table.get(c, ("db.%02x" % c, "inh"))
        i.size, i.lead = SIZE[mode], ""
        i.target = i.mem = i.rw = i.port = i.imm16 = i.val = None
        if off + i.size > len(rom):
            return None
        i.flow = "odd" if c not in self.table else {"rts": "ret", "rti": "reti", "jmp": "jp", "bra": "jp", "jsr": "call", "bsr": "call"}.get(i.mnem, "jrc" if mode == "rel" else "")
        at = off + 1
        if mode[:4] == "imm+":
            i.lead, mode, at = "#$%02X, " % rom[at], mode[4:], at + 1
        i.mode = mode
        if mode == "rel":
            i.val = i.target = pc + 2 + rom[at] - (rom[at] & 128) * 2 & 0xFFFF
        elif mode in ("imm16", "ext"):
            i.val = rom[at] << 8 | rom[at + 1]
        elif mode != "inh":
            i.val = rom[at]
        if mode == "imm16":
            i.imm16 = i.val
        elif mode in ("dir", "ext"):
            if i.mnem in ("jmp", "jsr"):
                i.target = i.val
            else:
                i.mem, i.rw = i.val, "w" if i.mnem in STORES else "m" if i.mnem in CHANGES else "r"
        elif mode == "idx" and i.mnem in ("jmp", "jsr"):
            i.flow = "jphl" if i.mnem == "jmp" else "callhl"
        return i

    def assemble(self, text, pc=0, resolve=None):
        mnem, _, rest = text.strip().partition(" ")
        rest = rest.replace(" ", "")

        def num(s):
            if s.startswith("$"):
                return int(s[1:], 16)
            v = resolve(s) if resolve else None
            if v is None:
                raise ValueError("unknown symbol %r" % s)
            return v
        lead, mode = b"", ""
        if rest.startswith("#") and "," in rest:
            a, _, rest = rest.partition(",")
            lead, mode = bytes([num(a[1:])]), "imm+"
        mode += "inh" if not rest else "imm" if rest[0] == "#" else "idx" if rest.endswith(",x") else "dir" if rest[0] == "<" else "ext"
        if mode == "ext" and (mnem, "rel") in self.asm:
            d = num(rest) - pc - 2
            if not -128 <= d < 128:
                raise ValueError("branch too far in %r" % text)
            return bytes([self.asm[mnem, "rel"], d & 255])
        if mode == "imm":
            mode = "imm16" if (mnem, "imm16") in self.asm else "imm8"
        if (mnem, mode) not in self.asm:
            raise ValueError("cannot assemble %r" % text)
        out = bytes([self.asm[mnem, mode]]) + lead
        v = rest.strip("#<")
        if mode == "inh":
            return out
        if mode.endswith("idx"):
            return out + bytes([num(v[:-2])])
        return out + (num(v).to_bytes(2, "big") if mode in ("imm16", "ext") else bytes([num(v)]))


_CORE = Core(0)
decode, assemble = _CORE.decode, _CORE.assemble


def plain(s):
    s = s.lower()
    for a, b in ((" ", ""), ("$", ""), ("<", ""), (";", ","), ("(", ""), (")", ""), ("x+", "+x")):
        s = s.replace(a, b)
    return s


def test(unidasm=None):
    import os
    import subprocess
    import tempfile
    for kind, arch in ((0, "m6800"), (1, "m6803"), (2, "hd6301")):
        core = Core(kind)
        cells = [bytes([c, x, y]) for c in range(256) for x, y in ((0, 0), (5, 0x45), (0x45, 5), (0x7F, 0x80), (0x80, 0x7F), (0xFE, 0xFF), (0xFF, 1))]
        for s in cells:
            i = core.decode(s, 0, 0x4000)
            assert i.flow == "odd" or core.assemble(i.text(), 0x4000) == s[:i.size], (s.hex(), i.text())
        print("%s: %d opcodes to text and back" % (arch, len(core.table)))
        if not unidasm:
            continue
        fd, name = tempfile.mkstemp(dir=".", suffix=".bin")
        with os.fdopen(fd, "wb") as f:
            for s in cells:
                f.write(s + b"\x01" * (8 - len(s)))
        out = subprocess.run([unidasm, os.path.basename(name), "-arch", arch, "-norawbytes"], capture_output=True, text=True).stdout
        os.unlink(name)
        theirs = {int(ln.partition(":")[0], 16): ln.partition(":")[2].strip() for ln in out.splitlines() if ":" in ln}
        bad = {}
        for k, s in enumerate(cells):
            i, t = core.decode(s, 0, k * 8), theirs.get(k * 8, "")
            size = next(j for j in range(1, 9) if k * 8 + j in theirs or k * 8 + j == len(cells) * 8)
            if i.flow == "odd" and ("ill" in t.lower() or s[0] in UNDOCUMENTED):
                continue
            if i.flow == "odd" or plain(i.text()) != plain(t) or i.size != size:
                bad.setdefault("%02x" % s[0], (i.text(), t, i.size, size))
        print("%s: compared with unidasm, %d opcodes differ" % (arch, len(bad)))
        for k, v in bad.items():
            print("  ", k, *v)


if __name__ == "__main__":
    test(*sys.argv[2:]) if sys.argv[1:2] == ["--test"] else print(__doc__)
