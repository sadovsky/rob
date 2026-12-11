#!/usr/bin/env python3
"""Read an emulator's code/data log of an SNES ROM and compare it with an
annotation.

    cdl.py game.sfc run.cdl [more.cdl ...] [--annot a.json.gz] [--report out.txt]

A code/data log has one byte per ROM byte, written by an emulator's debugger
while the game runs: which bytes were executed, which were read as data, and
for executed opcodes whether the accumulator and index registers were 8 bits
wide. It is ground truth for the part of the game that was played. The format
read here is Mesen 2's: 0x01 code, 0x02 data, 0x04 jump target, 0x08
subroutine entry, 0x10 index 8-bit, 0x20 accumulator 8-bit. A file may start
with Mesen's "CDLv2" header (9 bytes), which is skipped. Several logs are
OR-ed together.

With --annot the report says how much of the annotation's code the run
reached, routine by routine, and lists every place the two disagree: an
executed byte the annotation calls data, an instruction that starts inside
one of the annotation's, or one decoded with a different operand width.
Other tools use `instructions()` as seeds for static analysis
(analyze.py --cdl) so the listing starts from what really ran.
"""
import argparse
import bisect
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cpu  # noqa: E402
import rom as romlib  # noqa: E402

CODE, DATA, JUMP, SUB, X8, M8 = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def load(paths, size):
    """One flag byte per ROM byte, the logs OR-ed together."""
    out = bytearray(size)
    for path in paths if isinstance(paths, (list, tuple)) else [paths]:
        with open(path, 'rb') as f:
            data = f.read()
        if data[:5] == b'CDLv2':
            data = data[9:]
        if len(data) < size:
            raise SystemExit(f'{path}: {len(data):,} bytes, the ROM has {size:,}')
        for i in range(0, size, 65536):
            a = int.from_bytes(out[i:i + 65536], 'little') | int.from_bytes(data[i:i + 65536], 'little')
            out[i:i + 65536] = a.to_bytes(len(out[i:i + 65536]), 'little')
    return out


def instructions(rom, flags):
    """{offset: (length, m8, x8)} for every instruction the log shows was
    executed. The first executed byte of a run is an opcode; the rest follow
    from each opcode's length under the widths logged for it."""
    out = {}
    data, size = rom.data, len(flags)
    off = 0
    while off < size:
        f = flags[off]
        if not f & CODE:
            off += 1
            continue
        m8, x8 = bool(f & M8), bool(f & X8)
        n = cpu.length(data[off], m8, x8)
        out[off] = (n, m8, x8)
        off += n
    return out


def seeds(rom, flags):
    """(offset, m8, x8) entries for the static analyser."""
    return [(off, m8, x8) for off, (n, m8, x8) in instructions(rom, flags).items()]


def compare(rom, flags, annot):
    ins = instructions(rom, flags)
    truth, kinds = {}, {}
    routines = []                              # (offset, name)
    for it in annot.get('items', ()):
        off = rom.offset(it[0])
        if off is None:
            continue
        if it[2] == 'c':
            truth[off] = it[1]
        kinds[off] = (it[1], it[2])
        for p in it[5] or ():
            if p[0] == 'l' and p[2] and not p[1].startswith('.'):
                routines.append((off, p[2]))
    routines.sort()
    starts = sorted(kinds)
    inside = bytearray(len(flags))             # 1 code, 2 data/binary per the annotation
    for off, (n, k) in kinds.items():
        inside[off:off + n] = bytes([1 if k == 'c' else 2]) * n
    r = {'executed': len(ins), 'annot_code': len(truth), 'agree': 0, 'width': [], 'misaligned': [],
         'in_data': [], 'unlisted': [], 'data_read': sum(1 for f in flags if f & DATA and not f & CODE),
         'data_in_code': 0}
    for off, (n, m8, x8) in ins.items():
        if off in truth:
            if truth[off] == n:
                r['agree'] += 1
            else:
                r['width'].append((off, n, truth[off]))
        elif inside[off] == 1:
            r['misaligned'].append(off)
        elif inside[off] == 2:
            r['in_data'].append(off)
        else:
            r['unlisted'].append(off)
    for off, f in enumerate(flags):
        if f & DATA and not f & CODE and inside[off] == 1:
            r['data_in_code'] += 1
    # coverage by routine: code instructions between one top-level label and the next
    cov = []
    code_offs = sorted(truth)
    bounds = [o for o, _ in routines]
    for i, (o, name) in enumerate(routines):
        end = bounds[i + 1] if i + 1 < len(bounds) else len(flags)
        lo, hi = bisect.bisect_left(code_offs, o), bisect.bisect_left(code_offs, end)
        if hi > lo:
            ran = sum(1 for k in range(lo, hi) if code_offs[k] in ins)
            cov.append((o, name, ran, hi - lo))
    r['routines'] = cov
    del starts
    return r


def report(rom, r):
    A = lambda off: f'${rom.addr(off):06X}'
    out = []
    pct = 100 * r['agree'] / max(1, r['annot_code'])
    out.append(f'instructions executed in the log:        {r["executed"]:>8,}')
    out.append(f'instructions in the annotation:          {r["annot_code"]:>8,}')
    out.append(f'executed and the annotation agrees:      {r["agree"]:>8,}  ({pct:.1f}% of the annotation)')
    out.append(f'same address, different operand width:   {len(r["width"]):>8,}')
    out.append(f'starts inside an annotated instruction:  {len(r["misaligned"]):>8,}')
    out.append(f'executed where the annotation has data:  {len(r["in_data"]):>8,}')
    out.append(f'executed outside every annotated row:    {len(r["unlisted"]):>8,}')
    out.append(f'ROM bytes read as data (not executed):   {r["data_read"]:>8,}')
    out.append(f'  of those inside annotated code:        {r["data_in_code"]:>8,}')
    cov = r['routines']
    ran = [c for c in cov if c[2]]
    full = [c for c in cov if c[2] == c[3]]
    out.append(f'routines with code: {len(cov):,}; reached: {len(ran):,}; '
               f'every instruction run: {len(full):,}; never reached: {len(cov) - len(ran):,}')
    for title, rows in (('different operand width (address, log, annotation)',
                         [f'  {A(o)}  {n} vs {t}' for o, n, t in r['width']]),
                        ('starts inside an annotated instruction', [f'  {A(o)}' for o in r['misaligned']]),
                        ('executed where the annotation has data', [f'  {A(o)}' for o in r['in_data']])):
        if rows:
            out.append('')
            out.append(f'== {title} ==')
            out += rows[:200]
            if len(rows) > 200:
                out.append(f'  ... {len(rows) - 200} more')
    banks = {}
    for o, name, a, b in cov:
        t = banks.setdefault(rom.addr(o) >> 16, [0, 0, 0, 0])
        t[0] += a; t[1] += b; t[2] += 1 if a else 0; t[3] += 1
    out.append('')
    out.append('== by bank: instructions run / annotated, routines reached / with code ==')
    for b in sorted(banks):
        a, n, rr, rn = banks[b]
        out.append(f'  ${b:02X}  {a:>7,} / {n:>7,}  ({100 * a / n:5.1f}%)   {rr:>5,} / {rn:>5,}')
    out.append('')
    out.append('== routines never reached ==')
    out += [f'  {A(o)}  {name}  ({n} instructions)' for o, name, a, n in cov if not a]
    out.append('')
    out.append('== routines partly run (instructions run / total) ==')
    out += [f'  {A(o)}  {name}  {a}/{n}' for o, name, a, n in cov if 0 < a < n]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('rom')
    ap.add_argument('cdl', nargs='+')
    ap.add_argument('--annot')
    ap.add_argument('--report')
    args = ap.parse_args()
    rom = romlib.load(args.rom)
    flags = load(args.cdl, len(rom.data))
    code = sum(1 for f in flags if f & CODE)
    print(f'{code:,} bytes executed, {sum(1 for f in flags if f & DATA):,} read as data, '
          f'{len(rom.data) - sum(1 for f in flags if f):,} untouched')
    if not args.annot:
        return
    import gzip
    import json
    opener = gzip.open if args.annot.endswith('.gz') else open
    with opener(args.annot, 'rt', encoding='utf-8') as f:
        annot = json.load(f)
    lines = report(rom, compare(rom, flags, annot))
    if args.report:
        with open(args.report, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
        print('\n'.join(lines[:10]))
    else:
        print('\n'.join(lines))


if __name__ == '__main__':
    main()
