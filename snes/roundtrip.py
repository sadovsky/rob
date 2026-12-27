#!/usr/bin/env python3
"""Check that a listing reproduces the ROM.

    python3 snes/roundtrip.py game.sfc LISTING_DIR      # the pages disasm.py wrote
    python3 snes/roundtrip.py game.sfc game.json.gz     # a listing from listing.py or batch.py

Pages: every row of every bank page is read back: rows that list their bytes
must match the image at their address, binary blocks are compared by SHA-1,
fill rows by value, and together the rows must cover the ROM once, with no
gap and no overlap.

A listing file holds no bytes, so there the text is assembled: every
instruction goes through cpu.assemble with the listing's own names resolved
back to addresses, every data row is parsed, and the result is compared with
the ROM. That catches a wrong decode, a wrong width, a name on the wrong
address, and rows that overlap. Rows of binary data show no bytes: only
their size is checked, and that the rows join.
"""
import glob
import hashlib
import os
import re
import sys

try:
    from . import cpu, rom as rommod
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import cpu
    import rom as rommod

ROW = re.compile(r'^<span id="a([0-9A-F]{6})"([^>]*)>[0-9A-F]{6}</span>  (.{12})')
ATTR = re.compile(r'data-([a-z])="([^"]*)"')


def check(rom, directory):
    covered = bytearray(rom.size)
    bad = rows = 0
    for path in sorted(glob.glob(os.path.join(directory, 'bank_*.html'))):
        with open(path, encoding='utf-8') as f:
            for line in f:
                m = ROW.match(line)
                if not m:
                    continue
                rows += 1
                addr = int(m.group(1), 16)
                attrs = dict(ATTR.findall(m.group(2)))
                off = rom.offset(addr)
                if off is None:
                    bad += 1
                    print(f'{addr:06X}: not a ROM address')
                    continue
                if 'h' in attrs:
                    n = int(attrs['n'])
                    ok = hashlib.sha1(rom.data[off:off + n]).hexdigest() == attrs['h']
                elif 'f' in attrs:
                    n = int(attrs['n'])
                    ok = rom.data[off:off + n] == bytes([int(attrs['f'], 16)]) * n
                else:
                    data = bytes.fromhex(attrs['b']) if 'b' in attrs else bytes.fromhex(m.group(3))
                    n = len(data)
                    ok = rom.data[off:off + n] == data
                if not ok:
                    bad += 1
                    if bad <= 10:
                        print(f'{addr:06X}: listing does not match the ROM')
                for i in range(off, off + n):
                    covered[i] += 1
    gaps = covered.count(0)
    twice = sum(1 for c in covered if c > 1)
    return rows, bad, gaps, twice


def data_bytes(text, resolve):
    """Bytes of a data row: db / dw / dl with numbers, names (and name-1) or a quoted string."""
    op, _, rest = text.partition(" ")
    if op == "db" and rest.startswith('"'):
        return rest[1:-1].encode("ascii")
    w = {"db": 1, "dw": 2, "dl": 3}[op]
    out = b""
    for tok in rest.split(","):
        m = re.fullmatch(r"(.+?)([+-](?:\$[0-9A-Fa-f]+|\d+))?", tok.strip())
        base, adj = m.group(1), cpu._adjust(m.group(2))
        v = int(base[1:], 16) if base.startswith("$") else resolve(base)
        if v is None:
            raise ValueError("unknown name %r" % base)
        out += (v + adj & (1 << 8 * w) - 1).to_bytes(w, "little")
    return out


def check_listing(rom, annot):
    """(rows, mismatches, messages) for an annotation: assemble it and compare with the ROM."""
    try:
        from . import disasm
    except ImportError:
        import disasm
    rows = []
    for bank_rows in disasm.Listing(rom, annot).rows.values():
        rows += bank_rows
    rows.sort(key=lambda r: r["o"])
    bad, pos, out = 0, 0, []
    for r in rows:
        off, n = r["o"], r["n"]
        if off != pos:
            bad += 1
            out.append("%06X: rows do not join (expected %06X)" % (rom.addr(off), rom.addr(pos) if pos < rom.size else pos))
        pos = off + n
        if r["k"] == "b":
            continue
        want = rom.data[off:off + n]
        refs = r.get("refs") or {}
        resolve = lambda name: refs[name][0] if name in refs else None
        try:
            if r["k"] == "c":
                got = cpu.assemble(r["t"], r["a"], resolve)
            elif r["k"] == "f":
                got = bytes([int(r["t"].split()[1][1:], 16)]) * n
            elif r.get("part"):
                got = want                  # a data row cut at the end of a bank
            else:
                got = data_bytes(r["t"], resolve)
        except (ValueError, KeyError, IndexError, AttributeError) as e:
            got = None
            out.append("%06X: %r: %s" % (r["a"], r["t"][:60], e))
        if got != want:
            bad += 1
            if got is not None:
                out.append("%06X: %r gives %s, the ROM has %s" % (r["a"], r["t"][:60], got[:8].hex(), want[:8].hex()))
    if pos != rom.size:
        bad += 1
        out.append("the listing ends at offset %06X, the ROM at %06X" % (pos, rom.size))
    return len(rows), bad, out


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    rom = rommod.load(sys.argv[1])
    if not os.path.isdir(sys.argv[2]):
        try:
            from . import disasm
        except ImportError:
            import disasm
        annot = disasm.load_annot(sys.argv[2])
        rom.low = bool(annot.get("_meta", {}).get("low_mirror"))
        n, bad, out = check_listing(rom, annot)
        for ln in out[:20]:
            print(ln)
        print(f'{n:,} rows, {bad} mismatches: ' + ('round trip OK' if not bad else 'FAILED'))
        sys.exit(1 if bad else 0)
    rows, bad, gaps, twice = check(rom, sys.argv[2])
    print(f'{rows:,} rows; {bad} do not match; {gaps:,} ROM bytes not listed; '
          f'{twice:,} listed more than once')
    if bad or gaps or twice:
        sys.exit(1)
    print(f'round trip OK: the listing reproduces all {rom.size:,} bytes')


if __name__ == '__main__':
    main()
