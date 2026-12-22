#!/usr/bin/env python3
"""Check a listing against its ROM: assemble every line of the listing back
to bytes and compare.

    roundtrip.py game.sms game.json

Every instruction's text goes through z80.assemble with the listing's own
names resolved back to addresses, and every data row is parsed, so this
catches a wrong decode, a wrong size, a name on the wrong address, and a gap
or overlap between rows. Prints the first mismatches and exits 1 on any.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm  # noqa: E402
import z80  # noqa: E402


def check(rom, j):
    sym = {"cmBank0": 0, "cmBank1": 0x4000, "cmBank2": 0x8000}
    bk = disasm.Banks(j["_meta"].get("slots"))
    for table in (disasm.PORT_R, disasm.PORT_W, disasm.PORT_GG):
        for a, n in table.items():
            sym[n] = a
    for a, n in disasm.HW.items():
        sym[n] = a
    for k, v in j.get("ram", {}).items():
        if v.get("name") and ":" not in k:
            sym[v["name"]] = int(k, 16)
    for k, n in j["names"].items():
        sym[n] = bk.bus(disasm.parse(k))

    def resolve(name):
        base, plus, n = name.partition("+")
        if base in sym:
            return sym[base] + (int(n) if plus else 0)
        return None

    bad, pos, out = 0, 0, []
    for off, size, kind, text, _ in j["items"]:
        if off != pos:
            out.append("%s: rows do not join (expected %s)" % (bk.fmt(off), bk.fmt(pos)))
            bad += 1
        pos = off + size
        want = rom[off:off + size]
        try:
            if kind[0] == "c":
                got = z80.assemble(text, bk.bus(off), resolve)
            else:
                got = data_bytes(text, resolve)
        except ValueError as e:
            got = None
            out.append("%s: %s" % (bk.fmt(off), e))
        if got != want:
            bad += 1
            if got is not None:
                out.append("%s: %r gives %s, ROM has %s" % (bk.fmt(off), text, got.hex(), want.hex()))
    if pos != len(rom):
        bad += 1
        out.append("listing ends at %s, ROM at %s" % (bk.fmt(pos), bk.fmt(len(rom))))
    return bad, out


def data_bytes(text, resolve):
    op, _, rest = text.partition(" ")
    rest = rest.strip()
    if op == "ds":
        n, _, v = rest.partition(",")
        return bytes([int(v.strip()[1:], 16)]) * int(n)
    if op == "dw":
        out = bytearray()
        for w in rest.split(","):
            w = w.strip()
            v = int(w[1:], 16) if w.startswith("$") else resolve(w)
            if v is None:
                raise ValueError("unknown symbol %r" % w)
            out += bytes([v & 0xFF, v >> 8])
        return bytes(out)
    if op == "db":
        m = re.fullmatch(r'"(.*)"', rest)
        if m:
            return m.group(1).encode("ascii")
        return bytes(int(b.strip()[1:], 16) for b in rest.split(","))
    raise ValueError("unknown data row %r" % text)


def main():
    rom = open(sys.argv[1], "rb").read()
    if len(rom) & 0x3FFF == 512:
        rom = rom[512:]
    j = disasm.load_listing(sys.argv[2])
    bad, out = check(rom, j)
    for ln in out[:20]:
        print(ln)
    print("%d rows, %d mismatches: %s" % (len(j["items"]), bad, "round trip OK" if not bad else "FAILED"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
