#!/usr/bin/env python3
"""Round-trip check: parse the address+bytes column out of the generated
listing and verify that reconstructing those 32 KB byte-for-byte reproduces
the original PRG. This catches line-emission bugs (skipped bytes,
double-emit, off-by-one addresses) regardless of how the rest of the line
is formatted.

Usage: python3 roundtrip.py rom.nes [listing.html]
"""

import os
import re
import sys

ROM = sys.argv[1] if len(sys.argv) > 1 else sys.exit(__doc__)
LISTING = sys.argv[2] if len(sys.argv) > 2 else os.path.splitext(ROM)[0] + '.html'
_raw = open(ROM, 'rb').read()
_off = 16 + (512 if _raw[6] & 4 else 0)
PRG = _raw[_off:_off + _raw[4] * 16384]
if os.environ.get('ROB_HEADER_FIXES'):     # a damaged dump repaired on loading
    import disasm
    _body = _raw[_off:_off + _raw[4] * 16384 + _raw[5] * 8192]
    PRG = disasm.patched(_body, disasm.header_fix(_body))[:len(PRG)]
SIZE = len(PRG)
# Where the rows that follow live: (ROM offset, CPU address) of a range.
# Fixed-PRG listings have one range; bank-switched ones announce each with
# a "; ---- ROM $xxxxx-$xxxxx at $aaaa-$aaaa ----" line.
rom_base, cpu_base = 0, 0x10000 - min(SIZE, 0x8000)
MARK = re.compile(r'^; ---- ROM \$([0-9a-f]+)-\$[0-9a-f]+ at \$([0-9a-f]{4})-')
TAG = re.compile(r'<[^>]*>')

# Each disassembly line begins with: "xxxx: bb bb bb..." (4-hex addr + colon
# + space, then space-separated 2-hex bytes; possibly trailing " ..").
LINE = re.compile(r'^([0-9a-f]{4}): ((?:[0-9a-f]{2} )+)')

reconstructed = bytearray(SIZE)
seen = bytearray(SIZE)  # 1 if this byte was emitted somewhere
errors = []

for lineno, line in enumerate(open(LISTING), 1):
    line = TAG.sub('', line)       # labels/links/dimming are markup only
    # The "bb .." abbreviation hides bytes for big data rows. To validate
    # round-trip we want every byte present, so look for either the bytes
    # column directly, OR the operand column ".byte $aa, $bb, $cc, ..." for
    # data rows.
    mk = MARK.match(line)
    if mk:
        rom_base, cpu_base = int(mk.group(1), 16), int(mk.group(2), 16)
        continue
    m = LINE.match(line)
    if not m:
        continue
    addr = int(m.group(1), 16)
    if addr < 0x8000 or addr > 0xffff:
        continue

    # Try operand-column data form first: ".byte $hh, $hh, ..."
    op_match = re.search(r'\.byte\s+((?:\$[0-9a-f]{2}(?:,\s*)?)+)', line)
    if op_match:
        bytes_list = [int(b[1:], 16)
                      for b in re.findall(r'\$[0-9a-f]{2}', op_match.group(1))]
    elif '.word' in line:
        # Vector entries: read the bytes column directly (always 2 bytes).
        bytes_list = [int(b, 16) for b in m.group(2).split()]
    else:
        # Code instruction: the bytes column lists every byte (no "..").
        bytes_list = [int(b, 16) for b in m.group(2).split()]

    for i, b in enumerate(bytes_list):
        off = rom_base + addr + i - cpu_base
        if off < 0 or off >= SIZE:
            errors.append(f'line {lineno}: addr ${addr+i:04x} out of PRG range')
            continue
        if seen[off]:
            errors.append(f'line {lineno}: byte ${addr+i:04x} double-emitted '
                          f'(was ${reconstructed[off]:02x}, now ${b:02x})')
        seen[off] = 1
        reconstructed[off] = b

# Compare against the original PRG.
mismatches = [(off, PRG[off], reconstructed[off])
              for off in range(SIZE)
              if seen[off] and PRG[off] != reconstructed[off]]
unseen = [off for off in range(SIZE) if not seen[off]]

print(f'lines parsed: {sum(seen)} bytes covered out of {SIZE}')
print(f'mismatches:   {len(mismatches)}')
print(f'unseen bytes: {len(unseen)}')
if mismatches:
    print('first 10 mismatches:')
    for off, want, got in mismatches[:10]:
        print(f'  +${off:05x}: want ${want:02x}, got ${got:02x}')
if unseen:
    print('first 20 unseen offsets:')
    print('  ' + ' '.join(f'+${o:05x}' for o in unseen[:20]))
if errors:
    print(f'{len(errors)} parse errors; first 10:')
    for e in errors[:10]:
        print('  ' + e)

ok = (not mismatches) and (not unseen) and (not errors)
print()
print('ROUND-TRIP', 'PASSED' if ok else 'FAILED')
sys.exit(0 if ok else 1)
