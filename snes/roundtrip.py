#!/usr/bin/env python3
"""Check that a listing written by snes/disasm.py reproduces the ROM.

    python3 snes/roundtrip.py game.sfc LISTING_DIR

Every row of every bank page is read back: rows that list their bytes must
match the image at their address, binary blocks are compared by SHA-1, fill
rows by value, and together the rows must cover the ROM once, with no gap
and no overlap.
"""
import glob
import hashlib
import os
import re
import sys

try:
    from . import rom as rommod
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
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


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    rom = rommod.load(sys.argv[1])
    rows, bad, gaps, twice = check(rom, sys.argv[2])
    print(f'{rows:,} rows; {bad} do not match; {gaps:,} ROM bytes not listed; '
          f'{twice:,} listed more than once')
    if bad or gaps or twice:
        sys.exit(1)
    print(f'round trip OK: the listing reproduces all {rom.size:,} bytes')


if __name__ == '__main__':
    main()
