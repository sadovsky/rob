#!/usr/bin/env python3
"""Check a listing against its ROM: assemble every line of the listing back
to bytes and compare.

    roundtrip.py game.a26 game.json

Every instruction's text goes through m6502.assemble with the listing's own
names resolved back to addresses, and every data row is parsed, so this
catches a wrong decode, a wrong size, a name on the wrong address, and a gap
or overlap between rows. Prints the first mismatches and exits 1 on any.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm  # noqa: E402
import m6502  # noqa: E402


def check(rom, j):
    sp = disasm.space_of(j)
    sym = {}
    for table in (disasm.WRITE_REGS, disasm.READ_REGS):
        for a, n in table.items():
            sym[n] = a
    sc = set()
    for k, v in j.get("ram", {}).items():
        if v.get("name"):
            if k[0] in "Ss":
                sc.add(v["name"])
                sym[v["name"]] = 0xF000 | int(k[1:], 16)
            else:
                sym[v["name"]] = int(k.split(":")[-1], 16)   # "1:A6": a name for bank 1 only
    for k, n in j["names"].items():
        sym[n] = sp.bus(sp.parse(k))

    def resolver(mnem):
        def resolve(name):
            name, at, written = name.partition("@")
            base, plus, n = name.partition("+")
            if base not in sym:
                return None
            v = sym[base] + (int(n) if plus else 0)
            if base in sc and mnem not in m6502.STORES:
                v += 0x80               # cartridge RAM is read 128 bytes above where it is written
            if not at:
                return v
            w = int(written, 16)
            store = mnem in m6502.STORES or mnem in m6502.RMW
            if v < 0x1000:              # the address as written must be a mirror of the name's
                same = disasm.norm(w, store) == disasm.norm(v, store)
            elif base in sc:
                same = (w - v) & 0xFFF in (0, 0x80, 0xF80)
            else:
                same = (w - v) % min(sp.bank_size, 0x1000) == 0
            return w if same else None
        return resolve

    bad, pos, out = 0, 0, []
    for off, size, kind, text, _ in j["items"]:
        if off != pos:
            out.append("%s: rows do not join (expected %s)" % (sp.fmt(off), sp.fmt(pos)))
            bad += 1
        pos = off + size
        want = rom[off:off + size]
        try:
            if kind[0] == "c":
                mnem = text.split()[0].split(".")[0]
                got = m6502.assemble(text, sp.bus(off), resolver(mnem))
            else:
                got = data_bytes(text, resolver(""))
        except (ValueError, KeyError) as e:
            got = None
            out.append("%s: %s" % (sp.fmt(off), e))
        if got != want:
            bad += 1
            if got is not None:
                out.append("%s: %r gives %s, ROM has %s" % (sp.fmt(off), text, got.hex(), want.hex()))
    if pos != len(rom):
        bad += 1
        out.append("listing ends at offset %d, ROM at %d" % (pos, len(rom)))
    return bad, out


def data_bytes(text, resolve):
    op, _, rest = text.partition(" ")
    rest = rest.strip()
    if op == "ds":
        n, _, v = rest.partition(",")
        return bytes([int(v.strip()[1:], 16)]) * int(n)
    if op == "dw":
        v = int(rest[1:], 16) if rest.startswith("$") else resolve(rest)
        if v is None:
            raise ValueError("unknown symbol %r" % rest)
        return bytes([v & 0xFF, v >> 8])
    if op == "db":
        return bytes(int(b.strip()[1:], 16) for b in rest.split(","))
    raise ValueError("unknown data row %r" % text)


def main():
    with open(sys.argv[1], "rb") as f:
        rom = f.read()
    j = disasm.load_listing(sys.argv[2])
    bad, out = check(rom, j)
    for ln in out[:20]:
        print(ln)
    print("%d rows, %d mismatches: %s" % (len(j["items"]), bad, "round trip OK" if not bad else "FAILED"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
