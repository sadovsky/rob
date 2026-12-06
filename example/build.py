#!/usr/bin/env python3
"""build.py: assemble skyfall.s and write skyfall.nes (NROM, 16 KB program,
8 KB graphics) and skyfall.labels.json (the names, for the listing tools). The graphics are drawn here from the small bitmaps below;
nothing is taken from another game."""
import json
import os
import re

import asm

HERE = os.path.dirname(os.path.abspath(__file__))

# 5x7 glyphs for the characters the game prints, placed at their ASCII codes.
FONT = {
    '0': '01110 10001 10011 10101 11001 10001 01110',
    '1': '00100 01100 00100 00100 00100 00100 01110',
    '2': '01110 10001 00001 00110 01000 10000 11111',
    '3': '11110 00001 00001 01110 00001 00001 11110',
    '4': '00010 00110 01010 10010 11111 00010 00010',
    '5': '11111 10000 11110 00001 00001 10001 01110',
    '6': '00110 01000 10000 11110 10001 10001 01110',
    '7': '11111 00001 00010 00100 01000 01000 01000',
    '8': '01110 10001 10001 01110 10001 10001 01110',
    '9': '01110 10001 10001 01111 00001 00010 01100',
    'A': '01110 10001 10001 11111 10001 10001 10001',
    'C': '01110 10001 10000 10000 10000 10001 01110',
    'E': '11111 10000 10000 11110 10000 10000 11111',
    'F': '11111 10000 10000 11110 10000 10000 10000',
    'G': '01110 10001 10000 10111 10001 10001 01111',
    'I': '01110 00100 00100 00100 00100 00100 01110',
    'K': '10001 10010 10100 11000 10100 10010 10001',
    'L': '10000 10000 10000 10000 10000 10000 11111',
    'M': '10001 11011 10101 10101 10001 10001 10001',
    'O': '01110 10001 10001 10001 10001 10001 01110',
    'P': '11110 10001 10001 11110 10000 10000 10000',
    'R': '11110 10001 10001 11110 10100 10010 10001',
    'S': '01111 10000 10000 01110 00001 00001 11110',
    'T': '11111 00100 00100 00100 00100 00100 00100',
    'V': '10001 10001 10001 10001 10001 01010 00100',
    'Y': '10001 10001 01010 00100 00100 00100 00100',
}

# Sprites, 8x8, digits are colour numbers 0-3.
SPRITES = {
    1: ['00000000', '10000000', '11000000', '11111111',
        '12222222', '11222222', '01111111', '00000000'],   # basket, left half
    2: ['00000000', '00000001', '00000011', '11111111',
        '22222221', '22222211', '11111110', '00000000'],   # basket, right half
    3: ['00022000', '00022000', '22222222', '02222220',
        '00222200', '02222220', '02200220', '00000000'],   # star
    4: ['00111100', '01122110', '11211211', '11122111',
        '11211121', '11121211', '01112110', '00111100'],   # rock
}


def tile(rows):
    lo = bytes(sum(((int(c) & 1) << (7 - x)) for x, c in enumerate(r)) for r in rows)
    hi = bytes(sum(((int(c) >> 1) << (7 - x)) for x, c in enumerate(r)) for r in rows)
    return lo + hi


def graphics():
    chr_rom = bytearray(0x2000)
    for ch, rows in FONT.items():
        rows = ['0' + r + '00' for r in rows.split()] + ['00000000']
        for table in (0, 0x1000):
            chr_rom[table + ord(ch) * 16:table + ord(ch) * 16 + 16] = tile(rows)
    for n, rows in SPRITES.items():
        chr_rom[n * 16:n * 16 + 16] = tile(rows)
    return bytes(chr_rom)


def labels(source, syms):
    """The label file for the listing tools, straight from the source: every
    RAM name and code label, with the comment written beside or above it."""
    doc = {'_meta': {'title': 'Skyfall (example)', 'notes': [
        'Skyfall is a small original game written for the R.O.B. repository. '
        'Names and comments here come from its source, example/skyfall.s, so '
        'this listing can be checked against what the author meant.']}}
    above = []
    for raw in source.splitlines():
        line = raw.strip()
        if line.startswith(';'):
            above.append(line.lstrip('; ').strip())
            continue
        code, _, note = line.partition(';')
        m = re.match(r'^(\w+)\s*=', code) or re.match(r'^(\w+):', code)
        if m and m.group(1) in syms:
            name, v = m.group(1), syms[m.group(1)]
            text = note.strip() or ' '.join(t for t in above if not t.startswith('----'))
            if (v < 0x800 and not name.isupper()) or v >= 0xc000:   # not constants
                doc.setdefault(f'${v:04x}', [name, text])
        if line:
            above = []
    return doc


def main():
    source = open(os.path.join(HERE, 'skyfall.s')).read()
    prg, syms = asm.assemble(source)
    with open(os.path.join(HERE, 'skyfall.labels.json'), 'w') as f:
        json.dump(labels(source, syms), f, indent=1)
        f.write('\n')
    header = b'NES\x1a' + bytes([1, 1, 0, 0]) + bytes(8)
    with open(os.path.join(HERE, 'skyfall.nes'), 'wb') as f:
        f.write(header + prg + graphics())
    end = max(v for k, v in syms.items() if 0xc000 <= v < 0xfffa)
    print(f'wrote skyfall.nes: {end - 0xc000} bytes of program before the vectors')


if __name__ == '__main__':
    main()
