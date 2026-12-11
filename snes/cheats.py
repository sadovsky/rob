#!/usr/bin/env python3
"""Cheat codes as evidence: decode SNES Game Genie and Pro Action Replay
codes, find the byte each one changes, and say what the annotation has there.

    cheats.py game.sfc file.cht [file.cht ...] --annot a.json.gz
              [--report out.txt] [--merge]

A Game Genie code (XXXX-XXXX) replaces one ROM byte; a Pro Action Replay code
(AAAAAAVV) holds one byte, almost always in RAM. Whoever found a code watched
its effect in the game, so its description is an independent statement of what
that byte does. Files are RetroArch .cht files (cheatN_desc / cheatN_code,
codes joined by "+").

The report lists every code beside the instruction or RAM name it lands on.
--merge writes the descriptions into the annotation: before the row a ROM code
patches, and under the RAM name a RAM code holds (source key "cheat").
"""
import argparse
import gzip
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom as romlib  # noqa: E402

GG_DIGITS = 'DF4709156BC8A23E'
# the 24 address bits of a Game Genie code, in the order they are written
GG_ORDER = 'ijklqrstopabcduvwxefghmn'
ADDR_ORDER = 'abcdefghijklmnopqrstuvwx'
_GG = re.compile(r'^[0-9A-F]{4}-[0-9A-F]{4}$')
_RAW = re.compile(r'^[0-9A-F]{8}$')


def decode(code):
    """(address, value, kind) for one code; kind is 'gg' or 'par'. None if the
    text is not a code this reads."""
    code = code.strip().upper().replace(':', '')
    if _GG.match(code):
        n = [GG_DIGITS.index(c) for c in code.replace('-', '')]
        value = n[0] << 4 | n[1]
        bits = {}
        packed = 0
        for d in n[2:]:
            packed = packed << 4 | d
        for i, name in enumerate(GG_ORDER):
            bits[name] = packed >> (23 - i) & 1
        addr = 0
        for name in ADDR_ORDER:
            addr = addr << 1 | bits[name]
        return addr, value, 'gg'
    if _RAW.match(code):
        return int(code[:6], 16), int(code[6:], 16), 'par'
    return None


def read_cht(path):
    """[(description, [code text, ...])] from a RetroArch cheat file."""
    desc, codes = {}, {}
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.match(r'\s*cheat(\d+)_(desc|code)\s*=\s*"?(.*?)"?\s*$', line)
            if m:
                (desc if m.group(2) == 'desc' else codes)[int(m.group(1))] = m.group(3)
    return [(desc.get(i, ''), [c for c in re.split(r'[+\s,;]+', codes[i]) if c])
            for i in sorted(codes) if codes[i]]


def is_ram(addr):
    bank, lo = addr >> 16, addr & 0xFFFF
    return bank in (0x7E, 0x7F) or (lo < 0x2000 and (bank < 0x40 or 0x80 <= bank < 0xC0)) \
        or (0x70 <= bank < 0x7E and lo < 0x8000)          # battery RAM on LoROM boards


def ram_key(addr):
    return addr if 0x70 <= addr >> 16 < 0x80 else 0x7E0000 | (addr & 0xFFFF)


class Finder:
    def __init__(self, rom, annot):
        self.rom = rom
        self.items = sorted((rom.offset(i[0]), i) for i in annot.get('items', ())
                            if rom.offset(i[0]) is not None)
        self.offs = [o for o, _ in self.items]
        self.mem = []
        for e in annot.get('memory', ()):
            a = e[0]
            if a < 0x10000:
                a |= 0x7E0000
            if 0x70 <= a >> 16 < 0x80 and e[2] not in ('LowRAM', 'HighRAM'):
                self.mem.append((a, e))
        self.labels = []           # (offset, top-level label) in order
        for o, i in self.items:
            for p in i[5] or ():
                if p[0] == 'l' and p[2] and not p[1].startswith('.'):
                    self.labels.append((o, p[2]))

    def item(self, off):
        import bisect
        k = bisect.bisect_right(self.offs, off) - 1
        if k >= 0:
            o, i = self.items[k]
            if o <= off < o + i[1]:
                return o, i
        return None, None

    def routine(self, off):
        import bisect
        k = bisect.bisect_right([o for o, _ in self.labels], off) - 1
        return self.labels[k][1] if k >= 0 else None

    def memory(self, addr):
        """The most specific named entry holding this RAM address: a plain
        name before a struct field, a small one before a large one."""
        best = None
        for a, e in self.mem:
            size = max(e[1], 1)
            if a <= addr < a + size:
                key = (bool(e[6]), size)
                if best is None or key < best[0]:
                    best = (key, a, e)
        return (best[1], best[2]) if best else (None, None)


def locate(finder, rom, addr, value, kind):
    """One record describing where a decoded code lands."""
    r = {'addr': addr, 'value': value, 'kind': kind}
    if is_ram(addr):
        a = ram_key(addr)
        base, e = finder.memory(a)
        r.update(where='ram', addr=a)
        if e:
            r.update(name=e[2], comment=e[3], plus=a - base, entry=e)
        return r
    off = rom.offset(addr)
    if off is None or off >= len(rom.data):
        r['where'] = 'unmapped'
        return r
    o, i = finder.item(off)
    r.update(where='rom', off=off, old=rom.data[off])
    if i:
        r.update(item=i, at=off - o, text=i[3], comment=i[4], row=rom.addr(o),
                 routine=finder.routine(off), ikind=i[2])
    return r


def describe(r):
    code = r['code']
    if r['where'] == 'ram':
        if 'name' in r:
            plus = f'+{r["plus"]}' if r['plus'] else ''
            c = f'  ; {r["comment"]}' if r.get('comment') else ''
            return f'{code}  RAM ${r["addr"]:06X} = ${r["value"]:02X}  {r["name"]}{plus}{c}'
        kind = 'battery RAM' if r['addr'] >> 16 < 0x7E else 'RAM'
        return f'{code}  {kind} ${r["addr"]:06X} = ${r["value"]:02X}  (no name in the annotation)'
    if r['where'] == 'unmapped':
        return f'{code}  ${r["addr"]:06X}: not RAM and not in the ROM'
    head = f'{code}  ROM ${r["addr"]:06X}: ${r["old"]:02X} -> ${r["value"]:02X}'
    if 'item' not in r:
        return head + '  (not in any listed row)'
    part = 'opcode' if r['at'] == 0 and r['ikind'] == 'c' else \
        f'operand byte {r["at"]}' if r['ikind'] == 'c' else f'data byte {r["at"]}'
    c = f'  ; {r["comment"]}' if r.get('comment') else ''
    return f'{head}  {part} of  {r["text"]}{c}  [in {r["routine"] or "?"}]'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('rom')
    ap.add_argument('cht', nargs='+')
    ap.add_argument('--annot', required=True)
    ap.add_argument('--report')
    ap.add_argument('--merge', action='store_true',
                    help='write the descriptions into the annotation file')
    args = ap.parse_args()

    rom = romlib.load(args.rom)
    opener = gzip.open if args.annot.endswith('.gz') else open
    with opener(args.annot, 'rt', encoding='utf-8') as f:
        annot = json.load(f)
    finder = Finder(rom, annot)

    out = []
    stats = {'cheats': 0, 'codes': 0, 'rom': 0, 'ram': 0, 'unread': 0, 'unmapped': 0,
             'rom_no_change': 0, 'rom_on_commented_row': 0, 'rom_on_uncommented_row': 0,
             'rom_opcode': 0, 'rom_operand': 0, 'rom_data': 0, 'ram_named': 0, 'ram_unnamed': 0}
    notes_rom, notes_ram = {}, {}       # id(item) / id(entry) -> [(obj, line)]
    seen = set()
    for path in args.cht:
        src = os.path.basename(path)
        out.append(f'===== {src} =====')
        for desc, codes in read_cht(path):
            stats['cheats'] += 1
            out.append('')
            out.append(desc or '(no description)')
            for code in codes:
                d = decode(code)
                if d is None:
                    stats['unread'] += 1
                    out.append(f'  {code}  (not a Game Genie or raw code)')
                    continue
                stats['codes'] += 1
                r = locate(finder, rom, *d)
                r['code'] = code
                out.append('  ' + describe(r))
                stats[r['where']] += 1
                dup = (r['addr'], r['value']) in seen       # the same poke under another name
                seen.add((r['addr'], r['value']))
                if r['where'] == 'rom':
                    if r['old'] == r['value']:
                        stats['rom_no_change'] += 1
                        out.append('    (the ROM already holds this value: the code is for another version)')
                        continue
                    if 'item' in r:
                        stats['rom_on_commented_row' if r.get('comment') else 'rom_on_uncommented_row'] += 1
                        stats['rom_opcode' if r['at'] == 0 and r['ikind'] == 'c' else
                              'rom_operand' if r['ikind'] == 'c' else 'rom_data'] += 1
                        if not dup:
                            line = (f' Cheat {code} "{desc}": byte {r["at"]} here '
                                    f'${r["old"]:02X} -> ${r["value"]:02X}')
                            notes_rom.setdefault(id(r['item']), []).append((r['item'], line))
                elif r['where'] == 'ram':
                    stats['ram_named' if 'name' in r else 'ram_unnamed'] += 1
                    if 'entry' in r and not dup:
                        plus = f' (+{r["plus"]})' if r['plus'] else ''
                        line = f'Cheat {code} "{desc}": holds ${r["value"]:02X}{plus}'
                        notes_ram.setdefault(id(r['entry']), []).append((r['entry'], line))

    out.append('')
    out.append('===== summary =====')
    for k, v in stats.items():
        out.append(f'{k:<24}{v:>6}')
    text = '\n'.join(out) + '\n'
    if args.report:
        with open(args.report, 'w', encoding='utf-8') as f:
            f.write(text)
        print('\n'.join(out[-len(stats) - 1:]))
    else:
        sys.stdout.write(text)

    if args.merge:
        for lst in notes_rom.values():
            item = lst[0][0]
            pre = [p for p in item[5] if not (p[0] == 'c' and len(p) > 2 and p[2] == 'cheat')]
            pre += [['c', line, 'cheat'] for _, line in lst]
            item[5] = pre
        for lst in notes_ram.values():
            e = lst[0][0]
            while len(e) < 7:
                e.append(None)
            if len(e) < 8 or not e[7]:
                e[7:] = [{'post': []}]
            post = [x for x in e[7].setdefault('post', []) if not x.startswith('Cheat ')]
            e[7]['post'] = post + [line for _, line in lst]
        annot.setdefault('_meta', {}).setdefault('sources', {})['cheat'] = \
            'Published cheat codes: ' + ', '.join(os.path.basename(p) for p in args.cht)
        with opener(args.annot, 'wt', encoding='utf-8') as f:
            json.dump(annot, f, separators=(',', ':'))
        print(f'merged: {len(notes_rom)} rows, {len(notes_ram)} RAM names')


if __name__ == '__main__':
    main()
