#!/usr/bin/env python3
"""Listings of Famicom Disk System games.

A disk game's code is not at fixed addresses: the BIOS loads files from
the disk into RAM, and a game may load different files to the same
addresses at different times (overlays). So the listing's unit is the
disk file. For each side, in disk order:

    the disk info block and the file count block,
    every file: its header (number, id, name, load address, size, kind)
    and its data, at the address it loads to (PRG files are disassembled;
    CHR and nametable files are shown as bytes),
    whatever follows the last file on the side.

Which bytes of a PRG file are code comes from tracing the game (cdl.Tracer
with the disk in the drive): when the BIOS has read a file's data block
and the RAM it loads to holds that data, the RAM there belongs to that
file, and code run there is that file's, until another file is loaded over
it. Static decoding then follows branches and calls from the executed code
within the file. Calls into the BIOS are named (nesdev.org/wiki/FDS_BIOS);
the BIOS itself is not listed.

The listing holds every byte of the image, so the image can be built back
from it byte for byte (--roundtrip). Rows carry the CPU address the byte
loads to; a marker line before each block says where on the disk the
block lies:

    ; ---- side 0 disk $003a-$0049 at $003a-$0049: file 0 header ----
    ; ---- side 0 disk $004b-$0b4a at $6000-$6aff: file 3 'MAIN' PRG ----

Names and comments come from a label file (--labels), a JSON object:

    "$0018":     ["GameMode", "comment"]    RAM, any address below $6000 (or
                                            adapter RAM no PRG file loads to)
    "s0f06:c123": ["ReadPads", "comment"]   side 0, file 6 (index on the side),
                                            at the address it loads to
    "any:6000":  ["StageHeader", "comment"] an address several overlays load
                                            to, as seen from other files
    "_meta": {"title": ..., "annotation": [html, ...],
              "table_calls": ["d002"],      routines like the BIOS's JumpEngine:
                                            a code address table follows the jsr
              "code": ["s1f04:7000", ...],  more places to decode from
              "words": {"s0f06:c200": 12}}  runs of address words

Usage:
    fdslist.py DISK.fds [--script S] [--labels L] [-o out.html] [--json out.json]
    fdslist.py DISK.fds --roundtrip out.html
$ROB_FDS_BIOS names the BIOS (DISKSYS.ROM) for tracing.
"""
import argparse
import collections
import hashlib
import html
import json
import os
import re
import sys

import cdl
import disasm
import fds

# BIOS entry points games call (nesdev.org/wiki/FDS_BIOS; addresses are
# the same in every BIOS revision games rely on).
BIOS = {
    0xe149: 'Delay131', 0xe153: 'Delayms', 0xe161: 'DisPFObj', 0xe16b: 'EnPFObj',
    0xe171: 'DisObj', 0xe178: 'EnObj', 0xe17e: 'DisPF', 0xe185: 'EnPF',
    0xe1b2: 'VINTWait', 0xe1f8: 'LoadFiles', 0xe237: 'AppendFile', 0xe239: 'WriteFile',
    0xe2b7: 'CheckFileCount', 0xe2bb: 'AdjustFileCount', 0xe301: 'SetFileCount1',
    0xe305: 'SetFileCount', 0xe32a: 'GetDiskInfo', 0xe445: 'CheckDiskHeader',
    0xe484: 'GetNumFiles', 0xe492: 'SetNumFiles', 0xe4a0: 'FileMatchTest',
    0xe4da: 'SkipFiles', 0xe7bb: 'VRAMStructWrite', 0xe844: 'FetchDirectPtr',
    0xe86a: 'WriteVRAMBuffer', 0xe8b3: 'ReadVRAMBuffer', 0xe8d2: 'PrepareVRAMString',
    0xe8e1: 'PrepareVRAMStrings', 0xe94f: 'GetVRAMBufferByte', 0xe97d: 'Pixel2NamConv',
    0xe997: 'Nam2PixelConv', 0xe9b1: 'Random', 0xe9c8: 'SpriteDMA',
    0xe9d3: 'CounterLogic', 0xe9eb: 'ReadPads', 0xea0d: 'OrPads',
    0xea1a: 'ReadDownPads', 0xea1f: 'ReadOrDownPads', 0xea36: 'ReadDownVerifyPads',
    0xea4c: 'ReadOrDownVerifyPads', 0xea68: 'ReadDownExpPads', 0xea84: 'VRAMFill',
    0xead2: 'MemFill', 0xeaea: 'SetScroll', 0xeafd: 'JumpEngine',
    0xeb13: 'ReadKeyboard', 0xebaf: 'LoadTileset', 0xec22: 'UploadObject',
}
# Calls followed by inline pointers (the BIOS steps the return address over
# them): LoadFiles/AppendFile/WriteFile take the disk ID and the file list
# or header; the file-count calls and GetDiskInfo one pointer; so does
# VRAMStructWrite (through FetchDirectPtr). Checked in the BIOS code
# ($e3e7: one pointer, a second when A = $ff).
INLINE_WORDS = {0xe1f8: 2, 0xe237: 2, 0xe239: 2, 0xe2b7: 1, 0xe2bb: 1, 0xe301: 1,
                0xe305: 1, 0xe32a: 1, 0xe7bb: 1}
JUMP_ENGINE = 0xeafd                # a table of code addresses follows the call
# The game's vectors, in RAM: the BIOS's NMI, reset and IRQ handlers pass
# control through them ($0100/$0101 pick which NMI vector).
VECTORS = {0xdff6: 'NMI1', 0xdff8: 'NMI2', 0xdffa: 'NMI3', 0xdffc: 'Reset', 0xdffe: 'IRQ'}
HW = {0x2000: 'PPUCTRL', 0x2001: 'PPUMASK', 0x2002: 'PPUSTATUS', 0x2003: 'OAMADDR',
      0x2004: 'OAMDATA', 0x2005: 'PPUSCROLL', 0x2006: 'PPUADDR', 0x2007: 'PPUDATA',
      0x4014: 'OAMDMA', 0x4015: 'SND_CHN', 0x4016: 'JOY1', 0x4017: 'JOY2',
      0x4020: 'FDS_TIMER_LO', 0x4021: 'FDS_TIMER_HI', 0x4022: 'FDS_TIMER_CTRL',
      0x4023: 'FDS_IO_ENABLE', 0x4024: 'FDS_WRITE', 0x4025: 'FDS_CTRL',
      0x4026: 'FDS_EXT_OUT', 0x4030: 'FDS_STATUS', 0x4031: 'FDS_READ',
      0x4032: 'FDS_DRIVE', 0x4033: 'FDS_EXT_IN', 0x4080: 'FDS_VOL_ENV',
      0x4082: 'FDS_FREQ_LO', 0x4083: 'FDS_FREQ_HI', 0x4084: 'FDS_MOD_ENV',
      0x4085: 'FDS_MOD_POS', 0x4086: 'FDS_MOD_FREQ_LO', 0x4087: 'FDS_MOD_FREQ_HI',
      0x4088: 'FDS_MOD_TABLE', 0x4089: 'FDS_WAVE_CTRL', 0x408a: 'FDS_ENV_SPEED',
      0x4090: 'FDS_VOL_GAIN', 0x4092: 'FDS_MOD_GAIN'}
RAM_LO, RAM_HI = 0x6000, 0xe000         # the adapter's RAM


def file_key(side, index):
    return f's{side}f{index:02d}'


# ---------------------------------------------------------------------
# Tracing: which file each executed byte belongs to
# ---------------------------------------------------------------------
class Provenance:
    """Follows a tracer as the BIOS loads files and attributes the code
    run in the adapter's RAM to the file loaded there."""

    def __init__(self, t, disk):
        self.t = t
        self.disk = disk
        self.owner = [None] * (RAM_HI - RAM_LO)     # file key per RAM byte
        self.code = collections.defaultdict(set)    # key -> offsets run as opcodes
        self.data = collections.defaultdict(set)    # key -> offsets read as data
        self.loads = collections.Counter()          # key -> times loaded
        self.unowned = set()                        # RAM addresses run, no file there
        self._pending = []
        self.files = {}                             # (side, data block start) -> key
        self.info = {}
        for s, side in enumerate(disk['sides']):
            for i, f in enumerate(side['files']):
                k = file_key(s, i)
                self.files[(s, f['offset'] - 1)] = k
                self.info[k] = f
        d = t.fds
        read = d.read

        def watch(addr, now, bus):
            before = d.diskaddr
            val = read(addr, now, bus)
            # the read that brought in the data block's last byte (the
            # BIOS reads on past it, for the CRC)
            if addr == 0x4031 and d.block == 4 and before < d.blocklen == d.diskaddr \
                    and d.inserted is not None:
                self._pending.append((d.inserted, d.blockstart))
            return val
        d.read = watch

    def frame_done(self):
        """Call after each frame: take up the files whose loading ended."""
        mem = self.t.mem
        for side, start in self._pending:
            k = self.files.get((side, start))
            if k is None:
                continue
            f = self.info[k]
            lo, n = f['load'], f['size']
            if f['kind'] != 0 or n == 0 or lo < RAM_LO or lo + n > RAM_HI:
                continue
            got = mem[lo:lo + n]
            same = sum(1 for a, b in zip(got, f['data']) if a == b)
            if same * 10 < n * 9:           # not (mostly) what the file holds
                continue
            self._flush(lo, lo + n)
            for a in range(lo, lo + n):
                self.owner[a - RAM_LO] = k
            self.loads[k] += 1
        self._pending = []

    def _flush(self, lo, hi):
        """Move the trace's marks for [lo, hi) to the files owning them."""
        t = self.t
        for a in [a for a in t.ram_exec if lo <= a < hi]:
            own = self.owner[a - RAM_LO]
            if own:
                self.code[own].add(a - self.info[own]['load'])
            else:
                self.unowned.add(a)
            del t.ram_exec[a]
        a0, a1 = max(lo, 0x8000), min(hi, RAM_HI)
        for marks, store in ((t.code, self.code), (t.data, self.data)):
            if a1 <= a0:
                continue
            i = marks.find(1, a0 - 0x8000, a1 - 0x8000)
            while i >= 0:
                a = 0x8000 + i
                own = self.owner[a - RAM_LO]
                if own:
                    store[own].add(a - self.info[own]['load'])
                elif marks is t.code:
                    self.unowned.add(a)
                marks[i] = 0
                i = marks.find(1, i + 1, a1 - 0x8000)

    def finish(self):
        self._flush(RAM_LO, RAM_HI)

    def log(self):
        def ranges(offs):
            out, run = [], None
            for o in sorted(offs):
                if run and o == run[1] + 1:
                    run[1] = o
                else:
                    run = [o, o]
                    out.append(run)
            return out
        return {'format': 'rob-fds-cdl-1',
                'files': {k: {'code': ranges(self.code.get(k, ())),
                              'data': ranges(self.data.get(k, ())),
                              'loads': self.loads.get(k, 0)}
                          for k in sorted(set(self.code) | set(self.data) | set(self.loads))},
                'unowned': sorted(self.unowned)}


def trace(rom, script, progress=None):
    """Run `script` (lab.py's input language) and return the log."""
    import lab
    t = cdl.Tracer(rom['prg'], b'', cdl.FDS, disk=rom['fds'])
    disk = fds.parse(rom['fds_image'])
    p = Provenance(t, disk)
    n = 0
    for tok, kind, a, b in lab.parse_script(script):
        if kind == 'disk':
            t.disk(a)
        elif kind == 'poke':
            t.mem[a] = b
        elif kind == 'play':
            for _ in range(b):
                t.frame(a)
                p.frame_done()
                n += 1
                if progress and n % 600 == 0:
                    progress(n)
    p.finish()
    out = p.log()
    out['frames'] = n
    out['script'] = script
    return out


def unpack(log):
    """A saved log -> {key: (code offsets, data offsets)}."""
    def expand(rs):
        return {o for lo, hi in rs for o in range(lo, hi + 1)}
    return {k: (expand(v['code']), expand(v['data'])) for k, v in log['files'].items()}


# ---------------------------------------------------------------------
# Decoding one file
# ---------------------------------------------------------------------
TERMINATORS = {'rts', 'rti', 'jmp', 'brk'}


def decode(data, load, starts, table_calls=(), extra=(), word_runs=None):
    """Instruction starts in `data` (loaded at `load`): `starts` (offsets
    known to be opcodes) and what static flow reaches from them inside
    the file. Returns ({offset: 'run'|'static'}, {offset: words} for
    inline pointer arguments and jump tables)."""
    n = len(data)
    code = {}
    covered = bytearray(n)
    words = {}
    for o, k in (word_runs or {}).items():
        words[o] = k
        for j in range(o, min(n, o + 2 * k)):
            covered[j] = 1
    work = [(o, 'static') for o in extra] + [(o, 'run') for o in sorted(starts, reverse=True)]
    while work:
        off, how = work.pop()
        while 0 <= off < n:
            if off in code:
                if how == 'run':
                    code[off] = 'run'
                break
            info = disasm.OPCODES.get(data[off])
            if info is None:
                break
            mnem, mode = info
            ln = disasm.MODE_LEN[mode]
            if off + ln > n or any(covered[off:off + ln]):
                break
            code[off] = how if off not in starts else 'run'
            for k in range(off, off + ln):
                covered[k] = 1
            how_next = 'run' if off + ln in starts else 'static'
            if mode == 'rel':
                d = data[off + 1]
                tgt = off + 2 + (d - 256 if d & 0x80 else d)
                if 0 <= tgt < n:
                    work.append((tgt, 'run' if tgt in starts else 'static'))
            if ln == 3:
                ea = data[off + 1] | data[off + 2] << 8
                if mnem in ('jsr', 'jmp') and mode == 'abs' and load <= ea < load + n:
                    work.append((ea - load, 'run' if ea - load in starts else 'static'))
                if mnem == 'jsr' and ea in INLINE_WORDS:
                    k = INLINE_WORDS[ea]
                    if off + 3 + 2 * k <= n:
                        words[off + 3] = k
                        for j in range(off + 3, off + 3 + 2 * k):
                            covered[j] = 1
                    off += 3 + 2 * k
                    how = how_next
                    continue
                if mnem == 'jsr' and (ea == JUMP_ENGINE or ea in table_calls):
                    # a table of code addresses: as far as the entries
                    # point into the file and are not code already
                    j = off + 3
                    cnt = 0
                    low = 0x10000
                    while j + 2 <= n and not covered[j] and not covered[j + 1]:
                        w = data[j] | data[j + 1] << 8
                        if not RAM_LO <= w < RAM_HI or (ea == JUMP_ENGINE and not load <= w < load + n):
                            break
                        if j + load >= low:
                            break           # the first routine it names starts here
                        if off + 3 + load < w < low:
                            low = w
                        if load <= w < load + n:
                            if data[w - load] not in disasm.OPCODES or w - load == j:
                                break
                            work.append((w - load, 'run' if w - load in starts else 'static'))
                        cnt += 1
                        j += 2
                    if cnt:
                        words[off + 3] = cnt
                        for q in range(off + 3, off + 3 + 2 * cnt):
                            covered[q] = 1
                    break
            if mnem in TERMINATORS:
                break
            off += ln
            how = how_next
    return code, words


# ---------------------------------------------------------------------
# The listing
# ---------------------------------------------------------------------
class Book:
    def __init__(self, path, log=None, labels=None):
        raw = open(path, 'rb').read()
        self.raw = raw
        self.disk = fds.parse(raw)
        self.title = os.path.splitext(os.path.basename(path))[0]
        self.log = log
        self.marks = unpack(log) if log else {}
        self.readers = {k: {int(o): int(pc, 16) for o, pc in v.get('readers', {}).items()}
                        for k, v in (log or {'files': {}})['files'].items()}
        labels = labels or {}
        self.meta = labels.get('_meta', {})
        self.title = self.meta.get('title', self.title)
        self.ram, self.any, self.hand = {}, {}, {}      # address (or (s, i, addr)) -> (name, comment)
        for k, v in labels.items():
            if k.startswith('$'):
                self.ram[int(k[1:], 16)] = tuple(v)
            elif k.startswith('any:'):
                self.any[int(k[4:], 16)] = tuple(v)
            elif not k.startswith('_'):
                self.hand[self._key(k)] = tuple(v)
        table_calls = {int(a, 16) for a in self.meta.get('table_calls', ())}
        extra = collections.defaultdict(list)
        for k in self.meta.get('code', ()):
            s_, i_, a_ = self._key(k)
            extra[(s_, i_)].append(a_)
        runs = collections.defaultdict(dict)
        for k, cnt in self.meta.get('words', {}).items():
            s_, i_, a_ = self._key(k)
            runs[(s_, i_)][a_] = cnt
        prg = [(s, i, f) for s, side in enumerate(self.disk['sides'])
               for i, f in enumerate(side['files']) if f['kind'] == 0]
        # Files whose address ranges meet another PRG file's are overlays:
        # their labels carry the side and file number.
        self.overlay = set()
        for s, i, f in prg:
            for s2, i2, g in prg:
                if (s, i) != (s2, i2) and f['load'] < g['load'] + g['size'] \
                        and g['load'] < f['load'] + f['size'] and f['size'] and g['size']:
                    self.overlay.add((s, i))
        self.decoded = {}
        for s, i, f in prg:
            code, data = self.marks.get(file_key(s, i), (set(), set()))
            starts = set(code)
            # the game's vectors, where the file holds them
            for v in VECTORS:
                o = v - f['load']
                if 0 <= o and o + 2 <= f['size']:
                    w = f['data'][o] | f['data'][o + 1] << 8
                    if f['load'] <= w < f['load'] + f['size']:
                        starts.add(w - f['load'])
            dec, words = decode(f['data'], f['load'], starts, table_calls,
                                [a - f['load'] for a in extra[(s, i)]],
                                {a - f['load']: c for a, c in runs[(s, i)].items()})
            self.decoded[(s, i)] = (dec, words, data)
        # labels: (side, file) -> {addr: name}
        self.labels = {}
        spans = [(s, i, f['load'], f['load'] + f['size']) for s, i, f in prg]
        self.private = set()            # (side, file, addr) names only that file uses
        for (s, i), (dec, words, _) in self.decoded.items():
            f = self.disk['sides'][s]['files'][i]
            names = {}
            def tagof(a, s=s, i=i):
                # addresses another PRG file also loads to carry the file
                return f'{s}{i:02x}' if any(
                    (s2, i2) != (s, i) and lo <= a < hi for s2, i2, lo, hi in spans) else ''
            for off in dec:
                info = disasm.OPCODES[f['data'][off]]
                mnem, mode = info
                tgt = None
                if mode == 'rel':
                    d = f['data'][off + 1]
                    tgt = off + 2 + (d - 256 if d & 0x80 else d)
                elif mnem in ('jsr', 'jmp') and mode == 'abs':
                    tgt = (f['data'][off + 1] | f['data'][off + 2] << 8) - f['load']
                if tgt is not None and tgt in dec:
                    a = f['load'] + tgt
                    names[a] = f'L{tagof(a)}_{a:04x}'
            for off in dec:
                mnem, mode = disasm.OPCODES[f['data'][off]]
                if mode in ('abs', 'abx', 'aby') and mnem not in ('jsr', 'jmp'):
                    a = f['data'][off + 1] | f['data'][off + 2] << 8
                    if f['load'] <= a < f['load'] + f['size'] and a - f['load'] not in dec:
                        names.setdefault(a, f'D{tagof(a)}_{a:04x}')
            for o, k in words.items():
                for j in range(k):
                    w = f['data'][o + 2 * j] | f['data'][o + 2 * j + 1] << 8
                    if f['load'] <= w < f['load'] + f['size'] and w - f['load'] in dec:
                        names.setdefault(w, f'L{tagof(w)}_{w:04x}')
            for v, nm in VECTORS.items():
                o = v - f['load']
                if 0 <= o and o + 2 <= f['size']:
                    tag = tagof(v)
                    names[v] = nm + (f'_{tag}' if tag else '')
                    w = f['data'][o] | f['data'][o + 1] << 8
                    if f['load'] <= w < f['load'] + f['size'] and w - f['load'] in dec:
                        tag = tagof(w)
                        names[w] = f'{nm}Handler' + (f'_{tag}' if tag else '')
            for (hs, hi, a), (nm, _) in self.hand.items():
                if (hs, hi) == (s, i):
                    if not f['load'] <= a < f['load'] + f['size']:
                        raise SystemExit(f'label {nm}: ${a:04x} is not in file s{s}f{i:02d}')
                    names[a] = nm
            self.labels[(s, i)] = names
            for a in names:
                if tagof(a):
                    self.private.add((s, i, a))
        # BIOS calls in the decoded code
        self.bios_calls = collections.Counter()
        for (s, i), (dec, words, _) in self.decoded.items():
            data = self.disk['sides'][s]['files'][i]['data']
            for off in dec:
                if data[off] in (0x20, 0x4c):
                    a = data[off + 1] | data[off + 2] << 8
                    if a in BIOS:
                        self.bios_calls[BIOS[a]] += 1
        # Plain (non-overlay) names are shared: any file may call them.
        self.shared = {}
        for (s, i), names in self.labels.items():
            self.shared.update({a: n for a, n in names.items() if (s, i, a) not in self.private})

    @staticmethod
    def _key(k):
        m = re.fullmatch(r's(\d+)f(\d+):([0-9a-f]{4})', k)
        if not m:
            raise SystemExit(f'label key {k!r}: want $ADDR, any:ADDR or sSfNN:ADDR')
        return int(m[1]), int(m[2]), int(m[3], 16)

    def index_refs(self):
        """(side, file, addr) -> [(side, file, pc)] and RAM addr -> the
        same, for every reference the decoded code makes."""
        self.refs = collections.defaultdict(list)
        self.ram_refs = collections.defaultdict(list)
        for (s, i), (dec, words, _) in self.decoded.items():
            f = self.disk['sides'][s]['files'][i]
            data, load = f['data'], f['load']
            for off in sorted(dec):
                mnem, mode = disasm.OPCODES[data[off]]
                if mode in ('imp', 'acc', 'imm'):
                    continue
                if mode == 'rel':
                    d = data[off + 1]
                    ea = load + off + 2 + (d - 256 if d & 0x80 else d)
                else:
                    ea = data[off + 1] | (data[off + 2] << 8 if disasm.MODE_LEN[mode] == 3 else 0)
                self._ref(ea, (s, i), load + off, mode)
            for o, k in words.items():
                for j in range(k):
                    if o + 2 * j + 1 < len(data):
                        self._ref(data[o + 2 * j] | data[o + 2 * j + 1] << 8, (s, i), load + o + 2 * j, 'word')

    def _ref(self, ea, here, pc, mode):
        if ea in self.labels.get(here, {}):
            self.refs[here + (ea,)].append(here + (pc,))
        elif ea in self.shared:
            for key, names in self.labels.items():
                if ea in names:
                    self.refs[key + (ea,)].append(here + (pc,))
        elif ea < RAM_LO and not 0x2000 <= ea < RAM_LO:
            self.ram_refs[ea].append(here + (pc,))

    def where(self, s, i, pc):
        """'Name+$3 (FILE)' for a code address."""
        names = self.labels[(s, i)]
        base = max((a for a in names if a <= pc), default=None)
        return (names[base] + (f'+${pc - base:x}' if pc > base else '')) if base is not None else f'${pc:04x}'

    def _refs_note(self, refs, here=None, cap=8):
        seen = []
        for s, i, pc in refs:
            t = self.where(s, i, pc)
            if here != (s, i):
                t = self.disk['sides'][s]['files'][i]['name'].strip(' \0') + ':' + t
            if t not in seen:
                seen.append(t)
        return ', '.join(seen[:cap]) + (f' and {len(seen) - cap} more' if len(seen) > cap else '')

    def name(self, addr, here):
        """(text, anchor) for an operand address, seen from file `here`."""
        own = self.labels.get(here, {})
        if addr in own:
            return own[addr], f'{here[0]}_{here[1]}_{own[addr]}'
        if addr in self.shared:
            return self.shared[addr], self._anchor_shared(addr)
        if addr in self.any:
            return self.any[addr][0], f'any_{addr:04x}'
        if addr in self.ram:
            return self.ram[addr][0], f'ram_{addr:04x}'
        if addr in BIOS:
            return BIOS[addr], None
        if addr in HW:
            return HW[addr], None
        return None, None

    def _anchor_shared(self, addr):
        for (s, i), names in self.labels.items():
            if addr in names and (s, i, addr) not in self.private:
                return f'{s}_{i}_{names[addr]}'
        return None

    # -- rows ---------------------------------------------------------
    def rows(self):
        """Yield ('mark'|'row'|'note', ...) for the whole image."""
        self.index_refs()
        d = self.disk
        if self.ram:
            yield ('note', '; ======== RAM ========', None, None, None)
            for a, (nm, com) in sorted(self.ram.items()):
                yield ('ram', f'; ${a:04x} {nm}', nm, f'ram_{a:04x}', None)
                yield from self._comment(com)
                if self.ram_refs.get(a):
                    yield from self._comment('used by: ' + self._refs_note(self.ram_refs[a]))
        if self.any:
            yield ('note', '\n; ======== Overlay addresses (what each file loaded there keeps at them) ========', None, None, None)
            for a, (nm, com) in sorted(self.any.items()):
                yield ('ram', f'; ${a:04x} {nm}', nm, f'any_{a:04x}', None)
                yield from self._comment(com)
        yield ('note', '', None, None, None)
        if d['header'] is not None:
            yield ('mark', '; ---- image header: 16 bytes ----', None, None, None)
            yield from self._bytes_rows(d['header'], 0, 'fwNES header')
        for s, side in enumerate(d['sides']):
            yield ('note', f'; ======== side {s}: {fds.side_label(side["info"])} ========', None, None, None)
            yield ('mark', f'; ---- side {s} disk $0000-$0037 at $0000-$0037: disk info block ----', None, None, None)
            yield from self._bytes_rows(side['info'], 0, 'DiskInfo')
            yield ('mark', f'; ---- side {s} disk $0038-$0039 at $0038-$0039: file count block ----', None, None, None)
            yield from self._bytes_rows(bytes((2, side['count'])), 0x38, 'FileCount')
            for i, f in enumerate(side['files']):
                h = f['offset'] - 17
                kind = fds.KINDS.get(f['kind'], f'kind {f["kind"]}')
                desc = (f'file {f["number"]} id ${f["id"]:02x} {f["name"]!r} {kind} '
                        f'${f["load"]:04x}-${(f["load"] + f["size"] - 1) & 0xffff:04x}'
                        f' (${f["size"]:04x} bytes){" hidden" if f["hidden"] else ""}')
                yield ('note', f'\n; ==== {desc}', None, None, None)
                yield ('mark', f'; ---- side {s} disk ${h:04x}-${h + 16:04x} at ${h:04x}-${h + 16:04x}: '
                       f'file {i} header and data block id ----', None, None, None)
                yield from self._bytes_rows(f['header'] + b'\x04', h, None)
                if not f['size']:
                    continue
                o = f['offset']
                end = f['load'] + f['size'] - 1
                yield ('mark', f'; ---- side {s} disk ${o:04x}-${o + f["size"] - 1:04x} at '
                       f'${f["load"]:04x}-${end & 0xffff:04x}: file {i} {f["name"]!r} {kind} ----', None, None, None)
                if f['kind'] == 0 and (s, i) in self.decoded:
                    yield from self._prg_rows(s, i, f)
                else:
                    yield from self._bytes_rows(f['data'], f['load'], None)
            t = side['tail']
            if t:
                a = side['tail_at']
                yield ('mark', f'; ---- side {s} disk ${a:04x}-${fds.SIDE - 1:04x} at '
                       f'${a:04x}-${fds.SIDE - 1:04x}: after the last file ----', None, None, None)
                if not any(t):
                    yield ('row', f'{a:04x}: 00 ..           .fill   {len(t)}, $00', None, None, None)
                else:
                    yield from self._bytes_rows(t, a, None)

    @staticmethod
    def _comment(text, width=100):
        import textwrap
        for ln in textwrap.wrap(text, width):
            yield ('note', f';     {ln}', None, None, None)

    def _heading(self, s, i, a):
        """The comment lines above a label's row."""
        h = self.hand.get((s, i, a))
        refs = self.refs.get((s, i, a))
        if h:
            yield ('note', '', None, None, None)
            if len(h) > 1 and h[1]:
                yield from self._comment(h[1])
        if refs and (h or a not in range(0)):
            t = self._refs_note(refs, (s, i))
            if h or len(refs) > 0:
                yield ('note', f'; from {t}', None, None, None)

    def _bytes_rows(self, data, base, label, per=16):
        for k in range(0, len(data), per):
            chunk = data[k:k + per]
            lab = label if k == 0 and label else ''
            col = ' '.join(f'{b:02x}' for b in chunk[:4]) + (' ..' if len(chunk) > 4 else '')
            yield ('row', f'{(base + k) & 0xffff:04x}: {col:<14} {lab:<15} .byte   '
                   + ', '.join(f'${b:02x}' for b in chunk), lab or None, None, None)

    def _prg_rows(self, s, i, f):
        dec, words, read = self.decoded[(s, i)]
        data, load, n = f['data'], f['load'], f['size']
        names = self.labels[(s, i)]
        here = (s, i)
        rd = self.readers.get(file_key(s, i), {})
        off = 0
        while off < n:
            a = load + off
            lab = names.get(a, '')
            if lab:
                yield from self._heading(s, i, a)
            if off in dec:
                mnem, mode = disasm.OPCODES[data[off]]
                ln = disasm.MODE_LEN[mode]
                b = data[off:off + ln]
                opnd, ref = self._operand(mnem, mode, b, a, here)
                note = '' if dec[off] == 'run' else '   ; (not seen run)'
                yield ('row', f'{a & 0xffff:04x}: {" ".join(f"{x:02x}" for x in b):<14} '
                       f'{lab:<15} {mnem:<7} {opnd}{note}', lab or None, here, ref)
                off += ln
                continue
            if off in words:
                for j in range(words[off]):
                    w = data[off] | data[off + 1] << 8
                    nm, anc = self.name(w, here)
                    yield ('row', f'{(load + off) & 0xffff:04x}: {data[off]:02x} {data[off + 1]:02x}'
                           f'{"":9} {(lab if j == 0 else ""):<15} .word   {nm or f"${w:04x}"}',
                           (lab if j == 0 else None) or None, here, (nm, anc) if anc else None)
                    off += 2
                continue
            # data up to the next instruction, word run or label
            k = off + 1
            while k < n and k not in dec and k not in words and load + k not in names \
                    and k - off < 8:
                k += 1
            chunk = data[off:k]
            col = ' '.join(f'{x:02x}' for x in chunk[:4]) + (' ..' if len(chunk) > 4 else '')
            yield ('row', f'{a & 0xffff:04x}: {col:<14} {lab:<15} .byte   '
                   + ', '.join(f'${x:02x}' for x in chunk) + self._read_by(rd, off, k, s, i),
                   lab or None, here, None)
            off = k

    def _read_by(self, rd, lo, hi, s, i):
        """'   ; read by X' where the reading instruction changes."""
        pcs = sorted({rd[o] for o in range(lo, hi) if o in rd})
        if not pcs or set(pcs) == {rd.get(lo - 1)}:
            return ''
        out = []
        for pc in pcs[:3]:
            f = self.disk['sides'][s]['files'][i]
            if f['load'] <= pc < f['load'] + f['size']:
                out.append(self.where(s, i, pc))
            else:
                hits = [k for k, (dec, _, _) in self.decoded.items()
                        if pc - self.disk['sides'][k[0]]['files'][k[1]]['load'] in dec]
                out.append(self.where(*hits[0], pc) if len(hits) == 1 else f'${pc:04x}')
        return '   ; read by ' + ', '.join(dict.fromkeys(out))

    def _operand(self, mnem, mode, b, pc, here):
        if mode in ('imp',):
            return '', None
        if mode == 'acc':
            return 'a', None
        if mode == 'imm':
            return f'#${b[1]:02x}', None
        if mode == 'rel':
            d = b[1]
            ea = (pc + 2 + (d - 256 if d & 0x80 else d)) & 0xffff
        elif len(b) == 3:
            ea = b[1] | b[2] << 8
        else:
            ea = b[1]
        nm, anc = self.name(ea, here)
        txt = nm or (f'${ea:04x}' if len(b) == 3 or mode == 'rel' else f'${ea:02x}')
        return {'zp': '{}', 'zpx': '{},X', 'zpy': '{},Y', 'abs': '{}', 'abx': '{},X',
                'aby': '{},Y', 'ind': '({})', 'inx': '({},X)', 'iny': '({}),Y',
                'rel': '{}'}[mode].format(txt), ((nm, anc) if anc else None)

    # -- output -------------------------------------------------------
    def text(self):
        out = [f'; {self.title}: Famicom Disk System image, {len(self.disk["sides"])} side(s)',
               '; Generated by rob fdslist.py. The BIOS is not listed; calls to it are named.']
        if self.bios_calls:
            out.append('; BIOS calls: ' + ', '.join(f'{n} x{c}' for n, c in self.bios_calls.most_common()))
        if self.log:
            out.append(f'; Execution log: {self.log.get("frames", 0)} frames traced.')
        out.append('')
        for kind, line, *_ in self.rows():
            out.append(line)
        return '\n'.join(out) + '\n'

    def html(self):
        rows = []
        for kind, line, lab, here, ref in self.rows():
            esc = html.escape(line)
            if kind == 'row' and ref:
                t, anc = ref
                k = esc.rfind(html.escape(t))
                esc = esc[:k] + f'<a href="#{anc}">{html.escape(t)}</a>' + esc[k + len(html.escape(t)):]
            if kind == 'row' and lab:
                idp = f' id="{here[0]}_{here[1]}_{lab}"' if here else ''
                esc = esc.replace(html.escape(lab), f'<span{idp} class="l">{html.escape(lab)}</span>', 1)
            elif kind == 'ram':
                esc = f'<span class="c">; {line[2:7]} </span><span id="{here}" class="l">{html.escape(lab)}</span>'
            elif kind in ('mark', 'note'):
                esc = f'<span class="c">{esc}</span>'
            rows.append(esc)
        stats = self.stats()
        notes = ''.join(f'<li>{n}</li>' for n in self.meta.get('annotation', ()))
        if notes:
            notes = '<p><b>Annotation.</b></p><ul>' + notes + '</ul>'
        pre = '\n'.join(rows)
        return f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8"/>
    <title>{html.escape(self.title)} — disassembly</title>
    <meta name="viewport" content="width=device-width, initial-scale=1"/>
    <style>
      body {{ font-family: ui-monospace, Menlo, Consolas, monospace;
             background: #fafafa; color: #222; margin: 1.5em; }}
      h1 {{ font-family: system-ui, sans-serif; }}
      pre {{ font-size: 13px; line-height: 1.35; white-space: pre; }}
      .preamble {{ font-family: system-ui, sans-serif; max-width: 60em;
                  background: #fff; border: 1px solid #ddd; padding: 1em 1.5em;
                  border-radius: 6px; }}
      .l {{ color: #0a6e0a; font-weight: 600; }}
      .c {{ color: #6a737d; }}
      a {{ color: #1a4fb0; text-decoration: none; }}
      a:hover {{ text-decoration: underline; }}
      :target {{ background: #fff3a8; }}
    </style>
</head>
<body>
<h1>{html.escape(self.title)} — disassembly</h1>
<div class="preamble">
<p><b>{'Annotated' if self.hand else 'Machine-generated'} disassembly</b> of a Famicom Disk System image, one section per
disk file, in disk order. {stats["code_bytes"]:,} bytes of {stats["prg_bytes"]:,} in PRG files
are decoded as 6502 code ({stats["run_bytes"]:,} of them seen run), from an execution log of
{(self.log or {}).get("frames", 0):,} frames. Each file is shown at the address it loads to;
files loaded to the same addresses (overlays) keep their own labels, tagged with side and file
number. Calls into the BIOS are named after the nesdev wiki's FDS BIOS page; the BIOS itself is
not listed. The listing holds every byte of the image: <code>fdslist.py --roundtrip</code>
builds it back.</p>
<p><b>Research project.</b> This is a research project about annotated assembly: how to recover
and explain the structure of old software.</p>
{notes}</div>
<pre>
{pre}
</pre>
</body>
</html>
'''

    def stats(self):
        code = run = prg = 0
        for (s, i), (dec, words, _) in self.decoded.items():
            f = self.disk['sides'][s]['files'][i]
            prg += f['size']
            for off, how in dec.items():
                ln = disasm.MODE_LEN[disasm.OPCODES[f['data'][off]][1]]
                code += ln
                if how == 'run':
                    run += ln
        return {'code_bytes': code, 'run_bytes': run, 'prg_bytes': prg,
                'ram_names': len(self.ram), 'file_names': len(self.hand), 'overlay_names': len(self.any)}

    def json(self):
        files = []
        for s, side in enumerate(self.disk['sides']):
            for i, f in enumerate(side['files']):
                e = {'side': s, 'index': i, 'number': f['number'], 'id': f['id'],
                     'name': f['name'], 'load': f'{f["load"]:04x}', 'size': f['size'],
                     'kind': fds.KINDS.get(f['kind'], f['kind']), 'hidden': f['hidden'],
                     'disk_offset': f'{f["offset"]:04x}', 'overlay': (s, i) in self.overlay}
                if (s, i) in self.decoded:
                    dec, words, _ = self.decoded[(s, i)]
                    e['labels'] = {f'{a:04x}': n for a, n in sorted(self.labels[(s, i)].items())}
                    e['code'] = [f'{f["load"] + o:04x}' for o in sorted(dec) if dec[o] == 'run']
                    e['static_code'] = [f'{f["load"] + o:04x}' for o in sorted(dec) if dec[o] != 'run']
                files.append(e)
        return {'format': 'rob-fds-listing-1', 'title': self.title,
                'image': {'sides': len(self.disk['sides']),
                          'md5': hashlib.md5(self.raw).hexdigest(),
                          'header': self.disk['header'] is not None},
                'stats': self.stats(), 'files': files,
                'ram': {f'{a:04x}': list(v) for a, v in sorted(self.ram.items())},
                'names': {f'{file_key(s, i)}:{a:04x}': list(v) for (s, i, a), v in sorted(self.hand.items())},
                'bios_calls': dict(self.bios_calls.most_common()),
                'bios_names': {f'{a:04x}': n for a, n in BIOS.items()},
                'listing': self.text().splitlines()}


# ---------------------------------------------------------------------
# Round trip: the image from the listing
# ---------------------------------------------------------------------
MARK = re.compile(r'^; ---- (?:side (\d+) disk \$([0-9a-f]{4})-\$[0-9a-f]{4} at \$([0-9a-f]{4})-'
                  r'|image header)')
ROW = re.compile(r'^([0-9a-f]{4}): ')
TAG = re.compile(r'<[^>]*>')


def rebuild(listing_text):
    """The .fds image the listing's rows describe."""
    header = bytearray()
    sides = {}
    where = None                    # ('h',) or (side, disk base, cpu base)
    for line in listing_text.splitlines():
        line = html.unescape(TAG.sub('', line))
        m = MARK.match(line)
        if m:
            where = ('h',) if m.group(1) is None else (
                int(m.group(1)), int(m.group(2), 16), int(m.group(3), 16))
            continue
        r = ROW.match(line)
        if not r or where is None:
            continue
        addr = int(r.group(1), 16)
        if '.fill' in line:
            mm = re.search(r'\.fill\s+(\d+),\s*\$([0-9a-f]{2})', line)
            vals = [int(mm.group(2), 16)] * int(mm.group(1))
        elif '.byte' in line:
            vals = [int(x, 16) for x in re.findall(r'\$([0-9a-f]{2})\b', line.split('.byte', 1)[1])]
        else:
            vals = [int(x, 16) for x in line[6:20].split()]
        if where[0] == 'h':
            header[addr:addr + len(vals)] = bytes(vals)
            continue
        side, dbase, cbase = where
        buf = sides.setdefault(side, bytearray(fds.SIDE))
        at = dbase + ((addr - cbase) & 0xffff)
        buf[at:at + len(vals)] = bytes(vals)
    return bytes(header) + b''.join(bytes(sides[k]) for k in sorted(sides))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('disk')
    ap.add_argument('--script', help='input script to trace (lab.py language)')
    ap.add_argument('--cdl', help='execution log to read, or (with --script) to write')
    ap.add_argument('--labels', help='names and comments (JSON, see above)')
    ap.add_argument('-o', '--out', help='listing (.html, or text for any other name)')
    ap.add_argument('--json')
    ap.add_argument('--roundtrip', metavar='LISTING')
    args = ap.parse_args()
    if args.roundtrip:
        raw = open(args.disk, 'rb').read()
        got = rebuild(open(args.roundtrip).read())
        ok = got == raw
        diff = next((k for k in range(min(len(got), len(raw))) if got[k] != raw[k]), None)
        print(f'rebuilt {len(got)} bytes of {len(raw)}: ' + ('IDENTICAL' if ok else
              f'DIFFERENT (first at byte {diff})'))
        sys.exit(0 if ok else 1)
    log = None
    if args.script:
        rom = disasm.load_ines(args.disk)
        log = trace(rom, args.script, lambda n: print(f'  {n} frames', file=sys.stderr))
        if args.cdl:
            json.dump(log, open(args.cdl, 'w'))
    elif args.cdl:
        log = json.load(open(args.cdl))
    book = Book(args.disk, log, json.load(open(args.labels)) if args.labels else None)
    if args.out:
        with open(args.out, 'w') as f:
            f.write(book.html() if args.out.endswith('.html') else book.text())
    if args.json:
        with open(args.json, 'w') as f:
            json.dump(book.json(), f)
    st = book.stats()
    print(f'{book.title}: {st["code_bytes"]} code bytes ({st["run_bytes"]} seen run) '
          f'in {st["prg_bytes"]} bytes of PRG files')


if __name__ == '__main__':
    main()
