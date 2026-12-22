#!/usr/bin/env python3
"""Check a listing against its ROM: assemble every line back to bytes and compare.

    roundtrip.py game.gba game.json

Every instruction's text goes through arm7.assemble with the listing's own names resolved back to addresses,
and every data row is parsed, so this catches a wrong decode, a wrong size, a name on the wrong address, and a
gap or overlap between rows. `.raw` rows show no bytes: there only the size is checked, and that the rows join.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arm7  # noqa: E402
import disasm  # noqa: E402


def check(rom, j):
    sym = {n: int(k, 16) for k, n in j["names"].items()}
    bad, pos, out = 0, 0, []
    for off, size, kind, text, _ in j["items"]:
        if off != pos:
            out.append("%s: rows do not join (expected %s)" % (disasm.fmt(off), disasm.fmt(pos)))
            bad += 1
        pos = off + size
        if text.startswith(".raw "):
            if int(text[5:]) != size:
                bad += 1
                out.append("%s: %r is %d bytes long" % (disasm.fmt(off), text, size))
            continue
        want = rom[off:off + size]
        try:
            got = arm7.assemble(text, disasm.BASE + off, kind[2] == "T", sym.get) if kind[0] == "c" else data_bytes(text)
        except (ValueError, KeyError, IndexError, TypeError) as e:
            got = None
            out.append("%s: %r: %s" % (disasm.fmt(off), text, e))
        if got != want:
            bad += 1
            if got is not None:
                out.append("%s: %r gives %s, ROM has %s" % (disasm.fmt(off), text[:60], got[:16].hex(), want[:16].hex()))
    if pos != len(rom):
        bad += 1
        out.append("listing ends at %s, ROM at %s" % (disasm.fmt(pos), disasm.fmt(len(rom))))
    return bad, out


def data_bytes(text):
    op, _, rest = text.partition(" ")
    if op == ".fill":
        n, v = rest.split(",")
        return bytes([int(v, 16)]) * int(n)
    if op == ".ascii":
        return re.sub(r"\\(.)", r"\1", rest[1:-1], flags=re.S).encode("ascii")
    w = {".word": 4, ".hword": 2, ".byte": 1}[op]
    return b"".join(int(x, 16).to_bytes(w, "little") for x in rest.split(","))


def main():
    rom = open(sys.argv[1], "rb").read()
    j = disasm.load_listing(sys.argv[2])
    bad, out = check(rom, j)
    for ln in out[:20]:
        print(ln)
    print("%d rows, %d mismatches: %s" % (len(j["items"]), bad, "round trip OK" if not bad else "FAILED"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
