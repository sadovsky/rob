#!/usr/bin/env python3
"""Build a ROM from a listing alone, and compare it with the real one.

    roundtrip.py game.md game.json          # every row assembled and compared
    roundtrip.py --build out.md game.json   # the ROM the listing describes; no ROM is read

Every instruction's text goes through m68k.assemble with the listing's own
names resolved back to addresses, and every data row is parsed (`dc.b`, `dc.w`,
`dc.l`, `dcb.b`, `hex`, text, table entries written as `dc.w Target-Base`). So
this catches a wrong decode, a wrong size, a name on the wrong address, and a
gap or overlap between rows. The listing holds every byte: what --build writes
is the cartridge, byte for byte, when the check says OK.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm  # noqa: E402
import m68k  # noqa: E402
import z80list  # noqa: E402


def resolver(j):
    sym = {}
    for k, n in j["names"].items():
        sym.setdefault(n, int(k, 16))
    return sym.get


def z80_resolver(j):
    """{ROM address of a program: (where it ends, its Z80 address, its names)} for z80_row."""
    return [(g["rom"], g["rom"] + g["size"], g["z80"], {n: int(a, 16) for a, n in g["names"].items()}.get) for g in j.get("z80", ())]


def z80_row(kind, text, addr, programs):
    """The bytes of a row of a Z80 program: assembled at the address the Z80 has it at."""
    for lo, hi, at, names in programs:
        if lo <= addr < hi:
            return z80list.row_bytes("d" if kind == "zd" else "c", text, addr - lo + at, names)
    raise ValueError("a Z80 row outside every Z80 program")


def row_bytes(kind, text, addr, resolve):
    """The bytes of one row of a listing."""
    if kind[0] == "c":
        return m68k.assemble(text, addr, resolve)
    op, _, rest = text.partition(" ")
    rest = rest.strip()
    if op == "hex":
        return bytes.fromhex(rest)
    if op == "dcb.b":
        n, v = rest.split(",")
        return bytes([m68k.number(v)]) * int(n)
    if op == "dc.b" and rest.startswith('"'):
        return re.sub(r"\\x([0-9A-F]{2})", lambda m: chr(int(m.group(1), 16)), rest[1:-1]).encode("latin-1")
    if op == "dc.b":
        return bytes(m68k.number(x) for x in rest.split(","))
    if op == "dc.w":
        out = b""
        for x in rest.split(","):
            if "-" in x[1:]:                # Target-Base, an entry of a table of offsets
                a, _, b = x.rpartition("-")
                v = m68k.number(a, resolve) - m68k.number(b, resolve)
            else:
                v = m68k.number(x, resolve)
            out += (v & 0xFFFF).to_bytes(2, "big")
        return out
    if op == "dc.l":
        out = b""
        for x in rest.split(","):
            v = m68k.number(x, resolve)
            if not x.startswith("$"):
                v = m68k.ext32(v)
            out += (v & 0xFFFFFFFF).to_bytes(4, "big")
        return out
    raise ValueError("unknown row %r" % op)


def build(j):
    """(bytes, problems): the ROM a listing describes."""
    resolve, programs = resolver(j), z80_resolver(j)
    out, problems, pos = bytearray(), [], 0
    for off, size, kind, text, _ in j["items"]:
        if off != pos:
            problems.append("%06X: rows do not join (expected %06X)" % (off, pos))
            out += b"\0" * (off - pos) if off > pos else b""
            del out[off:]
        try:
            got = z80_row(kind, text, off, programs) if kind[0] == "z" else row_bytes(kind, text, off, resolve)
        except (ValueError, KeyError, IndexError, TypeError) as e:
            problems.append("%06X: %r: %s" % (off, text[:60], e))
            got = b"\0" * size
        if len(got) != size:
            problems.append("%06X: %r is %d bytes, the row says %d" % (off, text[:60], len(got), size))
            got = got[:size].ljust(size, b"\0")
        out += got
        pos = off + size
    return bytes(out), problems


def check(rom, j):
    """(mismatched rows, messages)."""
    built, out = build(j)
    bad = len(out)
    if len(built) != len(rom):
        bad += 1
        out.append("listing ends at %06X, ROM at %06X" % (len(built), len(rom)))
    if built != rom:
        for off, size, kind, text, _ in j["items"]:
            if built[off:off + size] != rom[off:off + size]:
                bad += 1
                if len(out) < 40:
                    out.append("%06X: %r gives %s, ROM has %s" % (off, text[:60], built[off:off + 16].hex(), rom[off:off + min(size, 16)].hex()))
    return bad, out


def main():
    if sys.argv[1:2] == ["--build"]:
        built, problems = build(disasm.load_listing(sys.argv[3]))
        for ln in problems[:20]:
            print(ln)
        with open(sys.argv[2], "wb") as f:
            f.write(built)
        print("%d bytes written%s" % (len(built), ", %d problems" % len(problems) if problems else ""))
        return 1 if problems else 0
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    rom = open(sys.argv[1], "rb").read()
    j = disasm.load_listing(sys.argv[2])
    bad, out = check(rom, j)
    for ln in out[:20]:
        print(ln)
    print("%d rows, %d mismatches: %s" % (len(j["items"]), bad, "round trip OK" if not bad else "FAILED"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
