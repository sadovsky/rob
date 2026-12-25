#!/usr/bin/env python3
"""Annotated 6502 disassembler for NROM-256 (mapper 0) NES ROMs.

Code discovery works in tiers, strongest evidence first:

  1. proven   - recursive descent from the NMI/RESET/IRQ vectors and, when
                an execution log from cdl.py is available, from every
                opcode the CPU actually ran and every dispatch target it
                actually reached.
  2. table    - entries of pointer tables that decoded code visibly
                indexes (push/push/RTS dispatch, `jmp (ptr)`, split lo/hi
                tables). Handles the address-1 encoding the RTS trick uses.
  3. guess    - heuristics: bytes after a routine terminator and runs of
                plausible code pointers. Each guess is traced as an
                all-or-nothing hypothesis and thrown away if it collides
                with decoded code, known data, or decodes badly.

The HTML listing is laid out like a classic hand-made disassembly
(address, bytes, label, mnemonic, operand, comment) with
hyperlinked names, comment blocks carrying label descriptions and
cross-references, and pointer tables rendered as `.word` rows.
"""

import argparse
import bisect
import hashlib
import html
import json
import os
import re
import sys
import textwrap
from collections import defaultdict

# ---------------------------------------------------------------------------
# 6502 opcode table.
# Each entry: (mnemonic, addressing_mode).
# Addressing modes determine instruction length and operand format.
#   imp = implied, acc = accumulator, imm = immediate, zp = zero page,
#   zpx/zpy = zero page indexed, abs = absolute, abx/aby = absolute indexed,
#   ind = indirect, inx = (zp,X), iny = (zp),Y, rel = PC-relative branch.
# Undefined opcodes (NMOS 6502) are absent — they get rendered as raw bytes.
# ---------------------------------------------------------------------------
OPCODES = {
    0x00: ('brk', 'imp'), 0x01: ('ora', 'inx'), 0x05: ('ora', 'zp'),
    0x06: ('asl', 'zp'),  0x08: ('php', 'imp'), 0x09: ('ora', 'imm'),
    0x0a: ('asl', 'acc'), 0x0d: ('ora', 'abs'), 0x0e: ('asl', 'abs'),
    0x10: ('bpl', 'rel'), 0x11: ('ora', 'iny'), 0x15: ('ora', 'zpx'),
    0x16: ('asl', 'zpx'), 0x18: ('clc', 'imp'), 0x19: ('ora', 'aby'),
    0x1d: ('ora', 'abx'), 0x1e: ('asl', 'abx'),
    0x20: ('jsr', 'abs'), 0x21: ('and', 'inx'), 0x24: ('bit', 'zp'),
    0x25: ('and', 'zp'),  0x26: ('rol', 'zp'),  0x28: ('plp', 'imp'),
    0x29: ('and', 'imm'), 0x2a: ('rol', 'acc'), 0x2c: ('bit', 'abs'),
    0x2d: ('and', 'abs'), 0x2e: ('rol', 'abs'),
    0x30: ('bmi', 'rel'), 0x31: ('and', 'iny'), 0x35: ('and', 'zpx'),
    0x36: ('rol', 'zpx'), 0x38: ('sec', 'imp'), 0x39: ('and', 'aby'),
    0x3d: ('and', 'abx'), 0x3e: ('rol', 'abx'),
    0x40: ('rti', 'imp'), 0x41: ('eor', 'inx'), 0x45: ('eor', 'zp'),
    0x46: ('lsr', 'zp'),  0x48: ('pha', 'imp'), 0x49: ('eor', 'imm'),
    0x4a: ('lsr', 'acc'), 0x4c: ('jmp', 'abs'), 0x4d: ('eor', 'abs'),
    0x4e: ('lsr', 'abs'),
    0x50: ('bvc', 'rel'), 0x51: ('eor', 'iny'), 0x55: ('eor', 'zpx'),
    0x56: ('lsr', 'zpx'), 0x58: ('cli', 'imp'), 0x59: ('eor', 'aby'),
    0x5d: ('eor', 'abx'), 0x5e: ('lsr', 'abx'),
    0x60: ('rts', 'imp'), 0x61: ('adc', 'inx'), 0x65: ('adc', 'zp'),
    0x66: ('ror', 'zp'),  0x68: ('pla', 'imp'), 0x69: ('adc', 'imm'),
    0x6a: ('ror', 'acc'), 0x6c: ('jmp', 'ind'), 0x6d: ('adc', 'abs'),
    0x6e: ('ror', 'abs'),
    0x70: ('bvs', 'rel'), 0x71: ('adc', 'iny'), 0x75: ('adc', 'zpx'),
    0x76: ('ror', 'zpx'), 0x78: ('sei', 'imp'), 0x79: ('adc', 'aby'),
    0x7d: ('adc', 'abx'), 0x7e: ('ror', 'abx'),
    0x81: ('sta', 'inx'), 0x84: ('sty', 'zp'),  0x85: ('sta', 'zp'),
    0x86: ('stx', 'zp'),  0x88: ('dey', 'imp'), 0x8a: ('txa', 'imp'),
    0x8c: ('sty', 'abs'), 0x8d: ('sta', 'abs'), 0x8e: ('stx', 'abs'),
    0x90: ('bcc', 'rel'), 0x91: ('sta', 'iny'), 0x94: ('sty', 'zpx'),
    0x95: ('sta', 'zpx'), 0x96: ('stx', 'zpy'), 0x98: ('tya', 'imp'),
    0x99: ('sta', 'aby'), 0x9a: ('txs', 'imp'), 0x9d: ('sta', 'abx'),
    0xa0: ('ldy', 'imm'), 0xa1: ('lda', 'inx'), 0xa2: ('ldx', 'imm'),
    0xa4: ('ldy', 'zp'),  0xa5: ('lda', 'zp'),  0xa6: ('ldx', 'zp'),
    0xa8: ('tay', 'imp'), 0xa9: ('lda', 'imm'), 0xaa: ('tax', 'imp'),
    0xac: ('ldy', 'abs'), 0xad: ('lda', 'abs'), 0xae: ('ldx', 'abs'),
    0xb0: ('bcs', 'rel'), 0xb1: ('lda', 'iny'), 0xb4: ('ldy', 'zpx'),
    0xb5: ('lda', 'zpx'), 0xb6: ('ldx', 'zpy'), 0xb8: ('clv', 'imp'),
    0xb9: ('lda', 'aby'), 0xba: ('tsx', 'imp'), 0xbc: ('ldy', 'abx'),
    0xbd: ('lda', 'abx'), 0xbe: ('ldx', 'aby'),
    0xc0: ('cpy', 'imm'), 0xc1: ('cmp', 'inx'), 0xc4: ('cpy', 'zp'),
    0xc5: ('cmp', 'zp'),  0xc6: ('dec', 'zp'),  0xc8: ('iny', 'imp'),
    0xc9: ('cmp', 'imm'), 0xca: ('dex', 'imp'), 0xcc: ('cpy', 'abs'),
    0xcd: ('cmp', 'abs'), 0xce: ('dec', 'abs'),
    0xd0: ('bne', 'rel'), 0xd1: ('cmp', 'iny'), 0xd5: ('cmp', 'zpx'),
    0xd6: ('dec', 'zpx'), 0xd8: ('cld', 'imp'), 0xd9: ('cmp', 'aby'),
    0xdd: ('cmp', 'abx'), 0xde: ('dec', 'abx'),
    0xe0: ('cpx', 'imm'), 0xe1: ('sbc', 'inx'), 0xe4: ('cpx', 'zp'),
    0xe5: ('sbc', 'zp'),  0xe6: ('inc', 'zp'),  0xe8: ('inx', 'imp'),
    0xe9: ('sbc', 'imm'), 0xea: ('nop', 'imp'), 0xec: ('cpx', 'abs'),
    0xed: ('sbc', 'abs'), 0xee: ('inc', 'abs'),
    0xf0: ('beq', 'rel'), 0xf1: ('sbc', 'iny'), 0xf5: ('sbc', 'zpx'),
    0xf6: ('inc', 'zpx'), 0xf8: ('sed', 'imp'), 0xf9: ('sbc', 'aby'),
    0xfd: ('sbc', 'abx'), 0xfe: ('inc', 'abx'),
}

MODE_LEN = {'imp': 1, 'acc': 1, 'imm': 2, 'zp': 2, 'zpx': 2, 'zpy': 2,
            'abs': 3, 'abx': 3, 'aby': 3, 'ind': 3, 'inx': 2, 'iny': 2,
            'rel': 2}

BRANCH_OPS = {'bpl', 'bmi', 'bvc', 'bvs', 'bcc', 'bcs', 'bne', 'beq'}

# Known NES hardware register addresses + names.
HW_REGS = {
    0x2000: 'PPUCTRL',   0x2001: 'PPUMASK',   0x2002: 'PPUSTATUS',
    0x2003: 'OAMADDR',   0x2004: 'OAMDATA',   0x2005: 'PPUSCROLL',
    0x2006: 'PPUADDR',   0x2007: 'PPUDATA',
    0x4000: 'SQ1_VOL',   0x4001: 'SQ1_SWEEP', 0x4002: 'SQ1_LO',
    0x4003: 'SQ1_HI',    0x4004: 'SQ2_VOL',   0x4005: 'SQ2_SWEEP',
    0x4006: 'SQ2_LO',    0x4007: 'SQ2_HI',    0x4008: 'TRI_LINEAR',
    0x400a: 'TRI_LO',    0x400b: 'TRI_HI',    0x400c: 'NOISE_VOL',
    0x400e: 'NOISE_LO',  0x400f: 'NOISE_HI',  0x4010: 'DMC_FREQ',
    0x4011: 'DMC_RAW',   0x4012: 'DMC_START', 0x4013: 'DMC_LEN',
    0x4014: 'OAMDMA',    0x4015: 'SND_CHN',   0x4016: 'JOY1',
    0x4017: 'JOY2',
}

# Per-game RAM labels live in the labels file now; this stays as an empty
# base table so tools that do `dict(disasm.RAM_LABELS)` keep working.
RAM_LABELS = {}

# Vector labels.
VECTOR_LABELS = {
    0xfffa: ('NMIVector',   'NMI vector'),
    0xfffc: ('ResetVector', 'RESET vector'),
    0xfffe: ('IRQVector',   'IRQ/BRK vector'),
}


# ---------------------------------------------------------------------------
# Label overlay. Format: {"$0711": ["Fire_Cooldown", "comment"], ...}.
# Keys are hex strings; values are [name, comment]. An address may be RAM,
# a code entry point, a data table, or a byte *inside* an instruction (an
# operand worth naming, e.g. a Game Genie patch site) — the renderer works
# out which from the disassembly. The optional "_meta" key carries
# per-game presentation: {"title": ..., "banner": ..., "notes": [html, ...]}.
# ---------------------------------------------------------------------------
def _read_labels_file(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def load_user_labels(path='labels.json'):
    labels = {}
    for k, v in _read_labels_file(path).items():
        if k.startswith('_'):
            continue
        addr = int(k.lstrip('$'), 16)      # tolerate "$0711" or "0711"
        if not (isinstance(v, list) and len(v) >= 1):
            sys.exit(f'{path}: value for {k} must be [name, comment]')
        labels[addr] = (v[0], v[1] if len(v) >= 2 else '')
    return labels


def load_meta(path='labels.json'):
    return _read_labels_file(path).get('_meta', {})


# ---------------------------------------------------------------------------
# iNES loader
# ---------------------------------------------------------------------------
def is_nes2(header):
    """Is this a NES 2.0 header? (Bytes 8-15 then have defined meanings; in
    the older iNES format they are unused, and old dumps keep junk there.)
    Byte 9 is nonzero only for ROMs past 4 MB, so there it means junk."""
    return header[7] & 0x0c == 0x08 and header[9] == 0


def header_mapper(header):
    """The mapper number a 16-byte iNES or NES 2.0 header names."""
    if is_nes2(header):
        return (header[6] >> 4) | (header[7] & 0xf0) | ((header[8] & 0x0f) << 8)
    if any(header[12:16]):             # old dumps keep junk in bytes 7-15
        return header[6] >> 4
    return (header[6] >> 4) | (header[7] & 0xf0)


def load_ines(path):
    with open(path, 'rb') as f:
        data = f.read()
    if data[:4] == b'FDS\x1a' or data[:15] == b'\x01*NINTENDO-HVC*':
        return load_fds(data)
    if data[:4] != b'NES\x1a':
        sys.exit('not an iNES file: bad magic')
    prg_banks = data[4]
    chr_banks = data[5]
    flags6 = data[6]
    flags7 = data[7]
    mapper = header_mapper(data)
    nes2 = is_nes2(data)
    has_trainer = bool(flags6 & 0x04)
    prg_size = prg_banks * 16384
    chr_size = chr_banks * 8192
    off = 16 + (512 if has_trainer else 0)
    prg = data[off:off + prg_size]
    chr_rom = data[off + prg_size:off + prg_size + chr_size]
    rom = {
        'mapper': mapper, 'prg_banks': prg_banks, 'chr_banks': chr_banks,
        'flags6': flags6, 'flags7': flags7, 'header': data[:16],
        'prg': prg, 'chr': chr_rom,
    }
    # TV system from the header: NES 2.0 byte 12 (0 NTSC, 1 PAL, 2 both,
    # 3 Dendy), else iNES byte 9 bit 0 when bytes 12-15 are clean (old
    # dumps keep junk there). Few dumps set it; cdl.region_for lets the
    # caller say otherwise.
    if nes2:
        rom['region'] = 'pal' if data[12] & 3 == 1 else 'ntsc'
    elif not any(data[12:16]):
        rom['region'] = 'pal' if data[9] & 1 else 'ntsc'
    if nes2:
        rom['submapper'] = data[8] >> 4
        # Byte 10: work RAM in the low half, battery RAM in the high half,
        # each 64 << n bytes. Only a size above the usual 8 KB matters here.
        kb = sum(64 << n for n in (data[10] & 15, data[10] >> 4) if n) >> 10
        if kb > 8:
            rom['prg_ram'] = kb
    fix = header_fix(prg + chr_rom)
    if fix:
        # The board, and so how the tools run the game, from the
        # corrections file; the listing still reproduces the file's header.
        if 'mapper' in fix and fix['mapper'] != mapper:
            print(f'header fix: mapper {fix["mapper"]} (header says {mapper})',
                  file=sys.stderr)
            rom['mapper'] = fix['mapper']
        m = fix.get('mirror')
        if m in ('h', 'v', '4'):
            rom['flags6'] = (flags6 & ~9) | {'h': 0, 'v': 1, '4': 8}[m]
        if 'prg_ram' in fix:
            rom['prg_ram'] = fix['prg_ram']
        if 'submapper' in fix:
            rom['submapper'] = fix['submapper']
        if fix.get('region') in ('ntsc', 'pal'):
            rom['region'] = fix['region']
        if 'patch' in fix:
            body = patched(prg + chr_rom, fix)
            rom['prg'], rom['chr'] = body[:len(prg)], body[len(prg):]
            print(f'header fix: {len(fix["patch"])} damaged place(s) repaired',
                  file=sys.stderr)
        rom['header_fix'] = fix
    return rom


def load_fds(data):
    """A Famicom Disk System image as a ROM dict: mapper 20, prg the
    BIOS (from $ROB_FDS_BIOS: it is not part of rob), the sides of the
    disk in 'fds' (as the drive reads them) and the image in 'fds_image'."""
    import fds
    return {'mapper': 20, 'prg_banks': 0, 'chr_banks': 0, 'flags6': 0, 'flags7': 0,
            'header': data[:16] if data[:4] == b'FDS\x1a' else b'',
            'prg': fds.load_bios(), 'chr': b'', 'fds': fds.sides_raw(data),
            'fds_image': bytes(data), 'region': 'ntsc'}


_FIXES = None


def header_fix(body):
    """Board corrections for dumps whose iNES header is wrong, from the
    JSON file named by $ROB_HEADER_FIXES: {"<crc32 of PRG+CHR, 8 hex
    digits>": {"mapper": N, "mirror": "h"|"v"|"4", "prg_ram": KB,
    "submapper": N,
    "region": "ntsc"|"pal", "patch": {...}}} (see patched). Emulators keep such lists; rob reads one
    only when given it."""
    global _FIXES
    if _FIXES is None:
        path = os.environ.get('ROB_HEADER_FIXES')
        _FIXES = {}
        if path:
            import json
            with open(path) as f:
                _FIXES = {k.lower(): v for k, v in json.load(f).items()
                          if not k.startswith('_')}
    if not _FIXES:
        return None
    import zlib
    return _FIXES.get('%08x' % zlib.crc32(body))


def patched(body, fix):
    """PRG+CHR with a correction's "patch" applied: {"<hex offset into
    PRG+CHR>": "<hex bytes>"}, for a dump damaged in known places."""
    out = bytearray(body)
    for off, new in ((fix or {}).get('patch') or {}).items():
        off, new = int(off, 16), bytes.fromhex(new)
        if off + len(new) > len(out):
            sys.exit(f'header fix: patch at {off:x} is outside the ROM')
        out[off:off + len(new)] = new
    return bytes(out)



# ---------------------------------------------------------------------------
# Code discovery
# ---------------------------------------------------------------------------
# How a code byte was established, weakest last. Rendered so the reader can
# tell proven code from guesses.
ORIGIN_NONE = 0
ORIGIN_PROVEN = 1    # reachable from a vector or from executed code
ORIGIN_TABLE = 2     # entry of a pointer table that code provably dispatches on
ORIGIN_GUESS = 3     # heuristic: looks like a routine, nothing proves it
ORIGIN_NAMES = {ORIGIN_PROVEN: 'proven', ORIGIN_TABLE: 'table',
                ORIGIN_GUESS: 'guess'}

TERMINATORS = {0x60, 0x40, 0x4c, 0x6c}      # rts, rti, jmp abs, jmp ind

# Minimum instruction counts for speculative traces to be accepted.
MIN_FOLLOWER_INSNS = 4
MIN_SCAN_INSNS = 3
MIN_SCAN_RUN = 3


class Table:
    """A pointer table found in PRG.

    kind:   'code' (entries are routine addresses), 'rts' (entries are
            routine address - 1, for the push/push/RTS dispatch trick) or
            'data' (entries point at data).
    layout: 'words' (lo,hi pairs at `lo`) or 'split' (parallel lo/hi
            byte tables at `lo` and `hi`; with stride 2 and hi = lo - 1,
            high-byte-first pairs).
    """

    def __init__(self, lo, hi, layout, kind, src, origin, stride=1):
        self.lo = lo
        self.hi = hi
        self.stride = stride
        self.layout = layout
        self.kind = kind
        self.src = src            # pc of the instruction that indexes it
        self.origin = origin
        self.targets = []         # resolved target per entry (None = null)

    @property
    def base(self):
        return self.lo

    @property
    def count(self):
        return len(self.targets)

    def entry_addrs(self, i):
        if self.layout == 'words':
            return (self.lo + 2 * i, self.lo + 2 * i + 1)
        return (self.lo + self.stride * i, self.hi + self.stride * i)



def _executed_len(op):
    """Length of an instruction the trace saw run; undocumented opcodes
    are counted with their real length."""
    import cdl
    return cdl._op_len(op)

# Instructions that leave N, Z, C and V alone: an always-taken branch
# test may look past them to the instruction that set the flags.
# Instructions that leave the carry alone (branches other than bcc/bcs
# included: falling through one says nothing about the carry).
CARRY_NEUTRAL = {'lda', 'ldx', 'ldy', 'sta', 'stx', 'sty', 'tax', 'tay',
                 'txa', 'tya', 'tsx', 'txs', 'inx', 'iny', 'dex', 'dey',
                 'inc', 'dec', 'and', 'ora', 'eor', 'bit', 'nop', 'pha',
                 'pla', 'php', 'sei', 'cli', 'cld', 'sed', 'clv',
                 'beq', 'bne', 'bmi', 'bpl', 'bvc', 'bvs'}
FLAG_NEUTRAL = {'sta', 'stx', 'sty', 'nop', 'pha', 'php', 'sei', 'cli',
                'sed', 'cld', 'txs'}


class Disassembler:
    def __init__(self, prg, cdl=None, heuristics=True, present=None,
                 home=None, seeds=None, soft_vectors=False, joined=None):
        """`present`/`home`/`seeds`/`soft_vectors` are for bank-switched
        ROMs (see banked.py), where `prg` is one arrangement of banks:
        `present[slot]` says which 8 KB slots hold a bank at all, and
        `home[slot]` which of those this pass is responsible for. Control
        flow from a non-home bank into a home one is not trusted (the
        target might belong to a different bank that shares the address).
        `seeds` maps entry addresses found by other arrangements to
        (origin, is_call)."""
        self.present = list(present) if present else [True] * 4
        self.home = list(home) if home else list(self.present)
        self.partial = not all(self.present)
        self.xbank = self.home != self.present
        self.seeds = seeds or {}
        self.soft_vectors = soft_vectors
        # Per slot: is the bank in the next slot the one that follows this
        # one in the ROM? Code may be linked to run on from one to the other.
        self.joined = list(joined) if joined else [False] * 4
        if len(prg) not in (0x4000, 0x8000):
            raise ValueError(f'expected 16 or 32 KB of fixed PRG, got {len(prg)}')
        # A 16 KB PRG is mirrored at $8000 and $c000. We keep a 32 KB image
        # so offsets stay addr-$8000, treat $c000-$ffff as the canonical
        # copy, and fold every reference to the low mirror up into it.
        self.size = len(prg)
        self.base = 0x10000 - len(prg)
        self.prg = bytes(prg) * (0x8000 // len(prg))
        self.cdl = cdl                          # optional execution log
        self.heuristics = heuristics
        # Routines that never return to their caller (they discard the
        # return address, e.g. a coroutine "kill self"). Code after a JSR
        # to one of these is not reachable through that JSR.
        self.noreturn = set()
        self._reset()

    def _reset(self):
        cdl = self.cdl
        self._nr_found = set()
        # "BIT skip" bytes: a lone $2c (or $24) opcode whose operand bytes
        # are a complete instruction that other code jumps to. Falling
        # into the $2c executes a harmless BIT and skips that instruction.
        # We list the byte as data and decode the hidden instruction.
        self.skip_bytes = {}                    # addr -> hidden insn length
        self.nofall = set()                     # branches treated as always taken
        self._nofall_mid = {}                   # insn between flag setter and such a branch -> branch
        self._dispatchers = {}                  # call target -> engine shape or False
        self.inline_sites = {}                  # pc of `jsr <jump engine>` -> shape
        self._argfns = {}                       # routine -> inline argument bytes
        self.is_code = bytearray(0x8000)        # 1 = start of an instruction
        self.is_op_byte = bytearray(0x8000)     # 1 = part of an instruction
        self.origin = bytearray(0x8000)         # ORIGIN_* per instruction byte
        self.known_data = bytearray(0x8000)     # 1 = proven data (never code)
        self.code_xref = defaultdict(set)       # target_addr -> {source_addrs}
        self.data_xref = defaultdict(set)       # target_addr -> {source_addrs}
        self.write_sites = defaultdict(list)    # target_addr -> [pc, ...] for STA/STX/STY
        self.entry_points = set()               # explicit roots (vectors, etc.)
        self.jump_targets = set()               # branch/jmp/jsr destinations
        self.call_targets = set()               # jsr / dispatch destinations
        self.tables = {}                        # lo addr -> Table
        self.table_at = {}                      # byte addr -> (Table, index, 'lo'|'hi')
        self.table_xref = defaultdict(list)     # target -> [(Table, index)]
        self.zp_pointers = set()                # zp addrs used as (zp),Y / (zp,X) / jmp ()
        self.warnings = []
        self.cross = {}                         # untrusted entry -> [(src, is_call)]
        self._cross_done = set()
        if cdl is not None:
            for off in range(0x8000):
                if cdl.data[off] and not cdl.code[off]:
                    self.known_data[off] = 1

    # -- small helpers -------------------------------------------------
    def writes_to(self, addr):
        """Return PCs of all STA/STX/STY instructions that write to `addr`."""
        return list(self.write_sites.get(addr, ()))

    def read(self, addr):
        return self.prg[addr - 0x8000]

    def canon(self, addr):
        """Fold an address in the low PRG mirror onto the canonical copy."""
        if 0x8000 <= addr < self.base:
            return addr + (self.base - 0x8000)
        return addr

    def read_word(self, addr):
        return self.canon(self.read(addr) | (self.read(addr + 1) << 8))

    def in_prg(self, addr):
        if self.partial:
            return 0x8000 <= addr <= 0xffff and self.present[(addr >> 13) & 3]
        return self.base <= addr <= 0xffff

    def is_home(self, addr):
        """Is addr in a bank this pass is responsible for?"""
        return 0x8000 <= addr <= 0xffff and self.home[(addr >> 13) & 3]

    def _untrusted(self, src, target):
        """An edge from a bank we are only borrowing into another slot,
        which the execution log does not confirm."""
        ts, ss = (target >> 13) & 3, (src >> 13) & 3
        if self.home[ss] or ts == ss:
            return False
        # Into a home bank, or from one borrowed bank into another: which
        # bank sits there when the source runs is not this pass's to say.
        return not (self.cdl is not None and self.cdl.code[target - 0x8000])

    def _foreign_tail(self, pc, length):
        """Does the instruction at pc start in a bank we are only borrowing
        and end in the next slot? Unless the next bank follows it in the
        ROM, the bank that completes it when it runs is not this pass's to
        say, so its tail must not claim the first bytes of the bank that
        happens to be there."""
        last = pc + length - 1
        return (self.xbank and (last >> 13) != (pc >> 13) and last <= 0xffff
                and not self.joined[(pc >> 13) & 3] and self._untrusted(pc, last))

    def insn(self, pc):
        """(mnemonic, mode, length) at pc, or None for an undefined opcode."""
        info = OPCODES.get(self.prg[pc - 0x8000])
        if info is None:
            return None
        return info[0], info[1], MODE_LEN[info[1]]

    def operand(self, pc, mode):
        if mode in ('abs', 'abx', 'aby', 'ind'):
            return self.read_word(pc + 1)
        if mode in ('zp', 'zpx', 'zpy', 'inx', 'iny', 'imm'):
            return self.read(pc + 1)
        if mode == 'rel':
            off = self.read(pc + 1)
            return pc + 2 + (off - 0x100 if off >= 0x80 else off)
        return None

    def code_starts(self):
        return [0x8000 + off for off in range(0x8000) if self.is_code[off]]

    # -- driver --------------------------------------------------------
    def disassemble(self):
        for _ in range(6):
            self._disassemble_once()
            new = self._nr_found - self.noreturn
            if not new:
                break
            # Learned that some routines never return: what we decoded
            # after calls to them is suspect, so start over knowing it.
            self.noreturn |= new
            self._reset()

    def _disassemble_once(self):
        roots = []
        for vec in (0xfffc, 0xfffa, 0xfffe):
            if not self.present[3]:
                break
            target = self.read_word(vec)
            if not self.in_prg(target):
                continue
            # Plenty of games never use IRQ and leave that vector pointing
            # at filler, so it only counts if it decodes as real code.
            # The same goes for every vector of a bank that might never
            # be the one mapped when the interrupt arrives.
            if (vec == 0xfffe or self.soft_vectors) and target not in roots \
                    and not (self.cdl is not None
                             and self.cdl.code[target - 0x8000]) \
                    and not self._try(target, 3, commit=False):
                continue
            self.entry_points.add(target)
            self.jump_targets.add(target)
            self.call_targets.add(target)
            roots.append(target)

        # Stage 1: everything provable. Vectors, plus (with an execution
        # log) every opcode the CPU actually ran and every dispatch target
        # it actually jumped to. Descent from executed code also proves the
        # untaken sides of its branches.
        if self.cdl is not None:
            for target, srcs in self.cdl.indirect.items():
                if self.in_prg(target):
                    self.jump_targets.add(target)
                    self.call_targets.add(target)
                    for _kind, src in srcs:
                        self.code_xref[target].add(src)
                    roots.append(target)
            roots += [0x8000 + off for off in range(0x8000) if self.cdl.code[off]]
        # Entry points other bank arrangements found in banks we share.
        later = []
        for target, (origin, is_call) in sorted(self.seeds.items()):
            if not self.in_prg(target):
                continue
            if origin == ORIGIN_PROVEN:
                self.jump_targets.add(target)
                if is_call:
                    self.call_targets.add(target)
                roots.append(target)
            else:
                later.append((origin, target, is_call))
        self._descend(roots)
        for origin, target, is_call in sorted(later):
            if origin == ORIGIN_GUESS and not self.heuristics:
                continue
            if self._try(target, 1, origin=origin):
                self.jump_targets.add(target)
                if is_call:
                    self.call_targets.add(target)

        # Stage 2: iterate table detection and (optionally) speculation to
        # a fixed point. Tables first — they are backed by code that
        # visibly indexes them — and guesses only when tables run dry.
        for _ in range(64):
            if self._find_tables():
                continue
            if self.heuristics and (self._speculate_cross()
                                    or self._speculate_pointer_runs()
                                    or self._speculate_followers()):
                continue
            break

    # -- sound descent -------------------------------------------------
    def _commit(self, pc, mnemonic, mode, length, origin):
        off = pc - 0x8000
        self.is_code[off] = 1
        for i in range(length):
            self.is_op_byte[off + i] = 1
            self.origin[off + i] = origin
        if mode in ('abs', 'abx', 'aby', 'zp', 'zpx', 'zpy'):
            target = self.operand(pc, mode)
            if mnemonic in ('sta', 'stx', 'sty'):
                self.write_sites[target].append(pc)
            # (a store to ROM is a mapper register write, not a data ref)
            if self.in_prg(target) and mnemonic not in (
                    'jmp', 'jsr', 'sta', 'stx', 'sty'):
                self.data_xref[target].add(pc)
        elif mode in ('inx', 'iny', 'ind'):
            self.zp_pointers.add(self.operand(pc, mode))
        if mnemonic == 'jsr':
            for i in range(self._args_at(pc, self.read_word(pc + 1)) or 0):
                if self.in_prg(pc + 3 + i):
                    self.known_data[off + 3 + i] = 1

    def _flow(self, pc, mnemonic, mode, length):
        """Return (successor_targets, falls_through, is_call) for an insn."""
        if mode == 'rel':
            return [self.operand(pc, mode)], True, False
        if (mnemonic in ('jmp', 'jsr') and mode == 'abs' and self.cdl is not None
                and pc in getattr(self.cdl, 'ram_run', ())
                and (self.read_word(pc + 1) >> 13) & 3
                not in getattr(self.cdl, 'ram_fixed', ())):
            # run from a RAM copy, under banks this view does not know
            return [], mnemonic == 'jsr', False
        if self.cdl is not None and pc in getattr(self.cdl, 'switch_out', ()):
            # the log saw the CPU go on in another bank after this (a
            # whole-bank switch): flow stops here in this bank
            if mnemonic in ('jsr', 'jmp') and mode == 'abs':
                return [self.read_word(pc + 1)], False, mnemonic == 'jsr'
            return [], False, False
        if (mnemonic in ('jsr', 'jmp') and self.cdl is not None
                and pc in getattr(self.cdl, 'away', ())):
            # the log saw this run with another bank in, whose target
            # differs from this one's: not followed here
            return [], self.cdl.away[pc], False
        if mnemonic == 'jmp':
            return ([self.read_word(pc + 1)] if mode == 'abs' else []), False, False
        if mnemonic == 'jsr':
            target = self.read_word(pc + 1)
            shape = self._inline_dispatcher(target)
            if shape:
                self.inline_sites[pc] = shape
                return [target], False, True
            return [target], target not in self.noreturn, True
        if mnemonic in ('rts', 'rti', 'brk'):
            return [], False, False
        return [], True, False

    def _carry_taken(self, csrc, mnemonic):
        """Is a carry branch certain to be taken, judging by the last
        instruction on this path that could change the carry? `sec`/`clc`,
        or the opposite carry branch we just fell through (`bcs x / dex /
        bcc y`): nothing since has touched the carry."""
        if csrc is None or mnemonic not in ('bcc', 'bcs'):
            return False
        op = self.prg[csrc - 0x8000]
        want = {'bcs': (0x38, 0x90), 'bcc': (0x18, 0xb0)}[mnemonic]
        return op in want

    def _always_taken(self, prev, pc, mnemonic):
        """Is the branch at pc certain to be taken, judging by the
        instruction straight before it? Covers the usual 6502 stand-ins
        for a missing BRA: `lda #1 / bne`, `ldx #0 / beq`, `sec / bcs`,
        `clc / bcc`, `clv / bvc`. `prev` is that instruction's pc, or
        None if we did not just fall out of one."""
        if prev is None:
            return False
        op = self.prg[prev - 0x8000]
        if op in (0xa9, 0xa2, 0xa0):               # lda/ldx/ldy #imm
            imm = self.prg[prev - 0x8000 + 1]
            return ((mnemonic == 'bne' and imm != 0)
                    or (mnemonic == 'beq' and imm == 0)
                    or (mnemonic == 'bpl' and imm < 0x80)
                    or (mnemonic == 'bmi' and imm >= 0x80))
        return (op, mnemonic) in ((0x38, 'bcs'), (0x18, 'bcc'), (0xb8, 'bvc'))

    def _revive_mid(self, t):
        """A jump lands between the flag setter and a branch we took as
        always taken: the flags there are unknown, so its fall-through is
        live. Returns where to resume."""
        b = self._nofall_mid.pop(t, None)
        if b is None or b not in self.nofall:
            return []
        self.nofall.discard(b)
        return [b + 2]

    def _log_never_falls(self, pc):
        """The execution log ran this conditional branch, never ran the
        byte after it, and saw that byte read as data: the branch is
        always taken in practice and what follows is a table."""
        c = self.cdl
        if c is None:
            return False
        off = pc - 0x8000
        if off + 2 >= 0x8000 or not c.code[off] or c.code[off + 2]:
            return False
        if not c.data[off + 2] or (pc + 2) in self.jump_targets:
            return False
        clean = getattr(self, '_table_reads', None)
        if clean is None:
            # Bytes read by an instruction that never read executed code:
            # a table lookup, not a checksum or copy loop over the ROM.
            clean = self._table_reads = set()
            for addrs in getattr(c, 'readers', {}).values():
                if not any(0x8000 <= a < 0x10000 and c.code[a - 0x8000] for a in addrs):
                    clean.update(addrs)
        return (pc + 2) in clean

    def _descend(self, roots, origin=ORIGIN_PROVEN):
        """Follow control flow from `roots`, committing as we go. Used only
        for roots we trust; anomalies stop the path and are recorded."""
        stack = list(reversed(roots))
        while stack:
            pc = stack.pop()
            prev = None            # insn we just fell out of, if any
            fsrc = None            # last insn on this straight path that set flags
            between = []           # flag-neutral insns since then
            csrc, cbetween = None, []   # the same for the carry flag alone
            while True:
                if not self.in_prg(pc):
                    break
                off = pc - 0x8000
                if pc in self.skip_bytes:
                    pc += 1 + self.skip_bytes[pc]
                    prev = fsrc = csrc = None
                    continue
                if self.is_code[off]:
                    # A branch we took for unconditional, now reached by
                    # another route: its fall-through is live after all.
                    if prev is None and pc in self.nofall \
                            and pc in self.jump_targets \
                            and not self._log_never_falls(pc):
                        self.nofall.discard(pc)
                        pc += 2
                        continue
                    break
                if self.is_op_byte[off]:
                    if self._split_skip(pc):
                        continue               # hidden insn is now free
                    self.warnings.append(
                        f'${pc:04x}: control flow enters the middle of an '
                        f'already-decoded instruction')
                    break
                hidden = self._skip_len(pc)
                if hidden and self.is_code[off + 1] and \
                        self.insn(pc + 1)[2] == hidden:
                    self.skip_bytes[pc] = hidden
                    continue
                info = self.insn(pc)
                if info is None:
                    callee = self._call_before(pc)
                    if callee is not None:
                        self._nr_found.add(callee)
                    else:
                        self.warnings.append(
                            f'${pc:04x}: undefined opcode '
                            f'${self.prg[off]:02x} on a trusted path')
                    break
                mnemonic, mode, length = info
                if self._foreign_tail(pc, length):
                    break
                if pc + length > 0x10000 or any(
                        self.is_op_byte[off + i] for i in range(1, length)):
                    self.warnings.append(
                        f'${pc:04x}: instruction overlaps already-decoded code')
                    break
                self._commit(pc, mnemonic, mode, length, origin)
                targets, falls, is_call = self._flow(pc, mnemonic, mode, length)
                for t in targets:
                    if self.in_prg(t):
                        if self.xbank and self._untrusted(pc, t):
                            self.cross.setdefault(t, []).append((pc, is_call))
                            continue
                        self.jump_targets.add(t)
                        self.code_xref[t].add(pc)
                        if is_call:
                            self.call_targets.add(t)
                        stack.append(t)
                        stack.extend(self._revive_mid(t))
                carry_known = mode == 'rel' and self._carry_taken(csrc, mnemonic)
                if mode == 'rel' and (carry_known
                                      or self._always_taken(fsrc, pc, mnemonic)
                                      or self._log_never_falls(pc)):
                    self.nofall.add(pc)
                    for m in (cbetween if carry_known else between):
                        self._nofall_mid[m] = pc
                    break
                if not falls:
                    skip = self._brk_args(pc) if mnemonic == 'brk' else None
                    if skip is None:
                        break
                    # BRK used as a call: its arguments, then code again.
                    for i in range(skip):
                        if self.in_prg(pc + 1 + i):
                            self.known_data[off + 1 + i] = 1
                    fsrc, between = None, []
                    csrc, cbetween = None, []
                    pc += 1 + skip
                    continue
                prev = pc
                if mnemonic in CARRY_NEUTRAL and csrc is not None and not is_call:
                    cbetween.append(pc)
                else:
                    csrc, cbetween = (None if is_call else pc), []
                if mnemonic in FLAG_NEUTRAL and fsrc is not None:
                    between.append(pc)
                else:
                    fsrc, between = pc, []
                if is_call:
                    fsrc, between = None, []
                if is_call:
                    skip = self._args_at(pc, targets[0])
                    if skip is None:
                        break          # arguments of unknown length follow
                    pc += skip
                pc += length

    def _speculate_cross(self):
        """Entries into our banks that only code in a borrowed bank points
        at: accept each as a guess if it decodes as a clean routine."""
        changed = False
        for target in sorted(self.cross):
            if target in self._cross_done:
                continue
            self._cross_done.add(target)
            if self._try(target, MIN_SCAN_INSNS, need_end=True) or \
                    self.is_code[target - 0x8000]:
                self.jump_targets.add(target)
                for src, is_call in self.cross[target]:
                    self.code_xref[target].add(src)
                    if is_call:
                        self.call_targets.add(target)
                changed = True
        return changed

    def _inline_dispatcher(self, target):
        """Is `target` a jump engine — a routine that pulls its own return
        address off the stack and uses it to index a pointer table that
        sits right after the JSR? Returns the table's shape or False:

            asl / tay / pla / sta lo / pla / sta hi / ... / jmp (ptr)
                -> ('words', 'code')
            ... / pla / pla / lda (ptr),y / pha / iny / lda (ptr),y / pha / rts
                -> ('be', 'rts'): entries are address - 1, high byte first
            the same with dey between the loads -> ('words', 'rts')
        """
        hit = self._dispatchers.get(target)
        if hit is not None:
            return hit
        hit = False
        if self.in_prg(target):
            pc, pulls, pushes, step = target, 0, 0, None
            for _ in range(24):
                info = self.insn(pc) if self.in_prg(pc) else None
                if info is None:
                    break
                mnemonic, mode, length = info
                if mnemonic == 'pla':
                    if pushes:                 # gets back a byte it saved
                        pushes -= 1
                    else:
                        pulls += 1
                elif mnemonic == 'jmp' and mode == 'ind':
                    hit = ('words', 'code') if pulls >= 2 and not pushes else False
                    break
                elif mnemonic == 'pha' and pulls >= 2:
                    pushes += 1
                elif mnemonic in ('iny', 'dey') and pushes == 1:
                    step = mnemonic
                elif mnemonic == 'rts':
                    if pulls >= 2 and pushes == 2 and step:
                        hit = ('be', 'rts') if step == 'iny' else ('words', 'rts')
                    break
                elif mnemonic in ('pha', 'php', 'plp', 'jsr', 'jmp',
                                  'rti', 'brk') or mode == 'rel':
                    break
                pc += length
        self._dispatchers[target] = hit
        return hit

    def _args_at(self, pc, target):
        """Bytes of inline arguments after the jsr at pc, or None when the
        routine takes a varying number and this call's is not known. From
        the routine's code when it adjusts its return address by a fixed
        amount; otherwise from the execution log, which shows where each
        call it saw came back to."""
        n = self._inline_args(target)
        if n or self.cdl is None:
            return n
        sites, per = self._logged_args()
        if pc in sites:
            return sites[pc]
        return per.get(target, 0)

    def _brk_args(self, pc):
        """Bytes after the opcode of a BRK the game uses as a call, or None
        when the walk should stop there. From the log: the BRK at pc ran
        and execution came back (by RTI or RTS) a few bytes on; a BRK the
        log did not reach takes the length all logged ones agree on, if
        at least three did."""
        if self.cdl is None:
            return None
        sites, _per = self._logged_args()
        brks = self._logbrk
        if pc in brks:
            return brks[pc]
        ks = set(brks.values())
        return ks.pop() if len(brks) >= 3 and len(ks) == 1 else None

    def _logged_args(self):
        """From the log: {jsr pc: argument bytes} for calls whose routine
        returned (by RTS) past data it read, and {routine: bytes, or None when its
        calls differ}. A routine any of whose calls came straight back is
        an ordinary one."""
        got = getattr(self, '_logargs', None)
        if got is not None:
            return got
        c, prg = self.cdl, self.prg
        landed = c.indirect
        sites, by = {}, {}
        self._logbrk = {}
        for off in range(0x8000 - 1):
            if not c.code[off] or prg[off] != 0x00:
                continue
            k = 0
            while k < 16 and off + 1 + k < 0x8000 and not c.code[off + 1 + k]:
                k += 1
            if 0 < k < 16 and off + 1 + k < 0x8000 and any(
                    kind in ('rti', 'rts') for kind, _s in landed.get(0x8000 + off + 1 + k, ())):
                self._logbrk[0x8000 + off] = k
        for off in range(0x8000 - 3):
            if not c.code[off] or prg[off] != 0x20:
                continue
            tgt = prg[off + 1] | (prg[off + 2] << 8)
            ft = off + 3
            if c.code[ft]:
                k = 0
            elif c.data[ft]:
                # The call came back further on: an RTS the log saw land
                # there, past bytes that never ran. Arguments are read
                # through a pointer made from the return address; bytes
                # read only by plain absolute loads are a table, and the
                # RTS that landed past it resumed something else (a task
                # switcher starting the next task, for instance).
                k = 1
                while k < 64 and ft + k < 0x8000 and not c.code[ft + k]:
                    k += 1
                if k >= 64 or ft + k >= 0x8000 or not any(
                        kind == 'rts' for kind, _s in landed.get(0x8000 + ft + k, ())) \
                        or 0x8000 + ft not in self._pointer_reads():
                    # Never came back to the bytes after it, which were
                    # read as data: a table or arguments the routine uses
                    # without returning here (a jump engine).
                    k = None
            else:
                continue               # never came back that we saw
            sites[0x8000 + off] = k
            by.setdefault(tgt, set()).add(k)
        per = {}
        def drop(tgt, keep):
            for p in [p for p, k in sites.items() if not keep(k) and
                      (prg[p - 0x8000 + 1] | (prg[p - 0x8000 + 2] << 8)) == tgt]:
                del sites[p]
        for tgt, ks in by.items():
            known = {k for k in ks if k is not None}
            if 0 in known:
                drop(tgt, lambda k: k == 0)    # returns normally: not an argument taker
                continue
            if known:
                # Calls that came back past their arguments outvote calls
                # the log never saw come back (the trace ended inside, or
                # the routine left another way).
                drop(tgt, lambda k: k is not None)
                per[tgt] = known.pop() if len(known) == 1 else None
            else:
                per[tgt] = None
        self._logargs = (sites, per)
        return self._logargs

    def _pointer_reads(self):
        """ROM addresses the log saw read through a pointer ((zp),Y or
        (zp,X)), or by code running outside the ROM."""
        got = getattr(self, '_ptr_reads', None)
        if got is None:
            got = self._ptr_reads = set()
            for pc, addrs in getattr(self.cdl, 'readers', {}).items():
                if 0x8000 <= pc < 0x10000 and \
                        self.prg[pc - 0x8000] & 0x1f not in (0x01, 0x11):
                    continue
                got.update(addrs)
        return got

    def _inline_args(self, target):
        """How many argument bytes a call to `target` carries inline, right
        after the JSR: the routine pulls its return address, adds N to it
        and pushes it back, so it returns past N bytes of data (a far-call
        trampoline that reads bank and address that way, for instance).

            pla / sta p / pla / sta p+1 / ... / adc #N / ... / pha / ... / pha
        """
        hit = self._argfns.get(target)
        if hit is not None:
            return hit
        hit = 0
        if self.in_prg(target):
            pc, pulls, n, pushes = target, 0, 0, 0
            for _ in range(28):
                info = self.insn(pc) if self.in_prg(pc) else None
                if info is None or not self.in_prg(pc + info[2] - 1):
                    break
                mnemonic, mode, length = info
                if mnemonic == 'pla':
                    if n:
                        break
                    pulls += 1
                elif mnemonic == 'adc' and mode == 'imm' and pulls >= 2:
                    n = self.prg[pc + 1 - 0x8000]
                elif mnemonic == 'pha' and n:
                    pushes += 1
                    if pushes == 2:
                        hit = n if 1 <= n <= 8 else 0
                        break
                elif mnemonic in ('pha', 'php', 'plp', 'jsr', 'jmp', 'rts',
                                  'rti', 'brk') or (mode == 'rel' and
                                                    self.operand(pc, mode) <= pc):
                    break
                pc += length
        if not hit:
            hit = self._stack_bump(target, 0)
        self._argfns[target] = hit
        return hit

    def _stack_bump(self, routine, depth):
        """Argument bytes a routine skips by rewriting a return address in
        place: tsx, then the low byte at $0101+2*depth,X (one further per
        byte pushed before the tsx) stored back with N added (depth 0 is
        the routine's own caller; depth 1 the caller of a routine that
        calls this one first thing). A routine that starts by calling such
        a helper skips the helper's N for its own caller. N is an
        immediate added in, or else the highest constant Y the routine
        reads its arguments with through a pointer made from that address.

            tsx / lda $0103,X / ... / lda #N / adc p / sta $0103,X / ... / rts
            pha / tsx / lda $0102,X / sta p / ldy #1 / lda (p),Y / ... / sta $0102,X
        """
        if depth > 1 or not self.in_prg(routine):
            return 0
        pc, tsx, prev = routine, False, []
        pushed, ptr, y, top = 0, None, None, 0
        for _ in range(40):
            info = self.insn(pc) if self.in_prg(pc) else None
            if info is None or not self.in_prg(pc + info[2] - 1):
                return 0                    # (an instruction cut off by the window's end)
            mnemonic, mode, length = info
            slot = 0x0101 + 2 * depth + pushed
            if mnemonic in ('pha', 'php') and not tsx:
                pushed += 1
            elif mnemonic in ('pla', 'plp') and not tsx:
                return 0
            elif mnemonic == 'tsx':
                tsx = True
            elif (mnemonic == 'sta' and mode == 'abx' and tsx and
                  self.operand(pc, mode) == slot):
                n = 0
                for (m2, md2, p2), (m1, md1, p1) in zip(prev[-2:-1], prev[-1:]):
                    if m1 == 'adc' and md1 == 'imm':
                        n = self.prg[p1 + 1 - 0x8000]
                    elif m2 == 'lda' and md2 == 'imm' and m1 == 'adc':
                        n = self.prg[p2 + 1 - 0x8000]
                last = [m for m, _md, _p in prev if m not in ('tsx', 'clc')]
                if not n and last and last[-1] == 'adc':
                    n = top
                return n if 1 <= n <= 8 else 0
            elif mnemonic == 'jsr' and not tsx:
                n = self._stack_bump(self.operand(pc, mode), depth + 1)
                if n:
                    return n
            elif mnemonic in ('jmp', 'rts', 'rti', 'brk', 'txs') or (
                    mode == 'rel' and self.operand(pc, mode) <= pc):
                return 0
            # The pointer made from the return address, and the constant
            # Y the arguments are read with through it.
            if (mnemonic == 'sta' and mode == 'zp' and prev and tsx and
                    prev[-1][0] == 'lda' and prev[-1][1] == 'abx' and
                    self.operand(prev[-1][2], 'abx') == slot):
                ptr = self.operand(pc, mode)
            if mnemonic == 'ldy':
                y = self.operand(pc, mode) if mode == 'imm' else None
            elif mnemonic in ('iny', 'dey') and y is not None:
                y = (y + (1 if mnemonic == 'iny' else -1)) & 0xff
            elif mnemonic == 'tay':
                y = None
            if (mode == 'iny' and ptr is not None and y is not None and
                    self.operand(pc, mode) == ptr):
                top = max(top, y)
            prev.append((mnemonic, mode, pc))
            pc += length
        return 0

    def _skip_len(self, pc):
        """Length of the instruction a BIT opcode at pc would hide, or 0."""
        op = self.prg[pc - 0x8000]
        return 2 if op == 0x2c else 1 if op == 0x24 else 0

    def _split_skip(self, pc):
        """pc is inside a decoded instruction. If that instruction is a BIT
        starting at pc-1 and pc starts an instruction that exactly fills
        its operand, demote the BIT to a skip byte. Returns True if so."""
        s = pc - 1
        off = s - 0x8000
        hidden = self._skip_len(s) if self.in_prg(s) and self.is_code[off] else 0
        info = self.insn(pc)
        if not hidden or info is None or info[2] != hidden or info[0] == 'brk':
            return False
        self.is_code[off] = 0
        for i in range(1 + hidden):
            self.is_op_byte[off + i] = 0
            self.origin[off + i] = ORIGIN_NONE
        for refs in self.data_xref.values():
            refs.discard(s)
        self.skip_bytes[s] = hidden
        return True

    def _call_before(self, pc):
        """If the instruction just before pc is a JSR, return its target."""
        off = pc - 0x8000 - 3
        if off >= 0 and self.prg[off] == 0x20 and self.is_code[off]:
            return self.prg[off + 1] | (self.prg[off + 2] << 8)
        return None

    # -- speculative (all-or-nothing) tracing --------------------------
    def _try(self, entry, min_insns=1, commit=True, origin=ORIGIN_GUESS,
             need_end=False):
        """Trace from `entry` as a hypothesis. The whole reachable region
        must decode cleanly — no undefined opcode or BRK, no jump or call
        outside PRG, no collision with decoded instructions or known data,
        every path ending in a terminator or joining existing code at an
        instruction boundary — or nothing is committed. Returns the number
        of new instructions (0 = rejected)."""
        if not self.in_prg(entry):
            return 0
        if self.is_code[entry - 0x8000]:
            return 1 if min_insns <= 1 else 0
        local = {}                 # pc -> (mnemonic, mode, length)
        local_bytes = set()
        edges = []                 # (target, src, is_call)
        nr = set()                 # callees this trace implies never return
        skips = {}                 # BIT-skip bytes this trace implies
        splits = []                # committed BITs to demote on commit
        freed = set()              # their operand bytes, usable by us
        stack = [entry]
        nofall = set()
        revive = set()             # committed nofall branches we re-open
        while stack:
            pc = stack.pop()
            prev_call = None       # target of the JSR we just fell out of
            prev = None
            while True:
                if not self.in_prg(pc) or pc >= 0xfffa:
                    return 0
                off = pc - 0x8000
                if pc in self.skip_bytes or pc in skips:
                    pc += 1 + (self.skip_bytes.get(pc) or skips[pc])
                    prev = None
                    continue
                if (self.is_code[off] and pc not in freed) or pc in local:
                    if prev is None and not self._log_never_falls(pc) and (
                            pc in nofall or (pc in self.nofall and pc not in revive)):
                        nofall.discard(pc)
                        if pc in self.nofall:
                            revive.add(pc)
                        pc += 2
                        continue
                    break
                hidden = self._skip_len(pc - 1) if pc > self.base else 0
                here = self.insn(pc)
                fits = bool(hidden and here and here[2] == hidden
                            and here[0] != 'brk')
                if self.is_op_byte[off] and pc not in freed:
                    # Mid-instruction: fine only as the target of a BIT skip.
                    if not (fits and self.is_code[off - 1]):
                        return 0
                    splits.append(pc)
                    freed.update(range(pc - 1, pc + hidden))
                elif pc in local_bytes:
                    if not (fits and (pc - 1) in local):
                        return 0
                    del local[pc - 1]
                    local_bytes.difference_update(range(pc, pc + hidden))
                    skips[pc - 1] = hidden
                hidden = self._skip_len(pc)
                if hidden and pc + 1 not in freed and (
                        self.is_code[off + 1] or (pc + 1) in local):
                    nxt = self.insn(pc + 1)
                    if nxt and nxt[2] == hidden:
                        skips[pc] = hidden     # we are the BIT in front
                        continue
                info = self.insn(pc)
                if (info is None or info[0] == 'brk' or self.known_data[off]):
                    # Garbage straight after a JSR means the callee does
                    # not return here; anywhere else it sinks the trace.
                    if prev_call is None:
                        return 0
                    nr.add(prev_call)
                    break
                mnemonic, mode, length = info
                if pc + length > 0xfffa:
                    return 0
                for i in range(1, length):
                    if ((self.is_op_byte[off + i] and (pc + i) not in freed)
                            or self.known_data[off + i] or (pc + i) in local):
                        return 0
                local[pc] = info
                local_bytes.update(range(pc + 1, pc + length))
                targets, falls, is_call = self._flow(pc, mnemonic, mode, length)
                for t in targets:
                    if not self.in_prg(t):
                        if self.partial and t >= 0x8000:
                            continue   # into a bank this pass cannot see
                        return 0       # game code does not jump into RAM/IO
                    edges.append((t, pc, is_call))
                    stack.append(t)
                if mode == 'rel' and self._always_taken(prev, pc, mnemonic):
                    nofall.add(pc)
                    break
                if not falls:
                    break
                prev_call = targets[0] if is_call else None
                prev = pc
                if is_call:
                    skip = self._args_at(pc, targets[0])
                    if skip is None:
                        break          # arguments of unknown length follow
                    pc += skip
                pc += length
        if len(local) < min_insns:
            return 0
        if need_end and not any(self.prg[pc - 0x8000] in TERMINATORS
                                for pc in local):
            return 0               # just slid into existing code: likely data
        if commit:
            self._nr_found |= nr
            for pc in splits:
                self._split_skip(pc)
            self.skip_bytes.update(skips)
            self.nofall -= revive
            self.nofall |= nofall
            for pc, (mnemonic, mode, length) in local.items():
                self._commit(pc, mnemonic, mode, length, origin)
            for t, src, is_call in edges:
                self.jump_targets.add(t)
                self.code_xref[t].add(src)
                if is_call:
                    self.call_targets.add(t)
            revived = [r for t, _s, _c in edges for r in self._revive_mid(t)]
            if revived:
                self._descend(revived)
            self.jump_targets.add(entry)
        return len(local)

    # -- pointer tables ------------------------------------------------
    def _linear(self):
        """All decoded instructions in address order: [(pc, mnem, mode, len)]."""
        out = []
        off = 0
        while off < 0x8000:
            if self.is_code[off]:
                mnem, mode = OPCODES[self.prg[off]]
                out.append((0x8000 + off, mnem, mode, MODE_LEN[mode]))
                off += MODE_LEN[mode]
            else:
                off += 1
        return out

    def _table_idioms(self):
        """Yield (lo, hi, layout, kind, src) for every place decoded code
        assembles a 16-bit pointer out of two indexed loads from PRG:

            lda T+1,x / pha / lda T,x / pha / rts        -> 'rts'  table
            lda T,y / sta p / iny / lda T,y / sta p+1 / jmp (p)   -> 'code'
            ... same but p is later used as (p),y        -> 'data'
            lda TLo,x / sta p / lda THi,x / sta p+1      -> split layout

        kind is None when the idiom alone cannot tell (e.g. the pointer is
        stored into a task/coroutine record for a later RTS)."""
        insns = self._linear()
        n = len(insns)
        for i, (pc, mnem, mode, _len) in enumerate(insns):
            if mnem != 'lda' or mode not in ('abx', 'aby'):
                continue
            t1 = self.read_word(pc + 1)
            if not self.in_prg(t1) or i + 1 >= n:
                continue
            s1 = insns[i + 1]
            if s1[1] not in ('pha', 'sta'):
                continue
            # second load: within the next few instructions, same index mode
            bump = {'x': 0, 'y': 0}            # index-register drift so far
            for j in range(i + 2, min(i + 7, n)):
                pc2, mnem2, mode2, _ = insns[j]
                if insns[j - 1][0] + insns[j - 1][3] != pc2:
                    break                      # not straight-line
                if mnem2 in ('inx', 'iny', 'dex', 'dey'):
                    bump[mnem2[2]] += 1 if mnem2[0] == 'i' else -1
                    continue
                if mnem2 in ('clc', 'sec'):
                    continue
                if mnem2 == 'lda' and mode2 == mode and j + 1 < n:
                    t2 = self.read_word(pc2 + 1)
                    s2 = insns[j + 1]
                    found = self._classify_pair(insns, i, j, t1, t2,
                                                bump, mode[2], s1, s2)
                    if found:
                        yield found + (pc,)
                break

    def _classify_pair(self, insns, i, j, t1, t2, bump, load_reg, s1, s2):
        if not self.in_prg(t2) or s1[1] != s2[1]:
            return None
        e1 = t1                    # effective first-byte address of load 1
        e2 = t2 + bump[load_reg]
        # Which load supplies the high byte?
        if s1[1] == 'pha':
            hi_first = True        # RTS pops low first, so high is pushed first
            sink_kind = 'rts'
            # must actually reach an RTS shortly after
            ok = any(insns[k][1] == 'rts'
                     for k in range(j + 2, min(j + 5, len(insns))))
            if not ok:
                sink_kind = None
        else:
            if s1[2] != s2[2] or s1[2] not in ('zp', 'abs', 'abx', 'aby',
                                               'zpx', 'zpy', 'iny'):
                return None
            d1 = self.operand(s1[0], s1[2])
            d2 = self.operand(s2[0], s2[2])
            sink_reg = s1[2][-1]
            if sink_reg in 'xy' and sink_reg != load_reg:
                d2 += bump[sink_reg]       # e.g. sta (p),y / iny / sta (p),y
            if abs(d1 - d2) != 1:
                return None
            hi_first = d1 > d2
            sink_kind = None
            if s1[2] == 'zp':
                ptr = min(d1, d2)
                for k in range(j + 2, min(j + 14, len(insns))):
                    pck, mk, modek, _ = insns[k]
                    if mk == 'jmp' and modek == 'ind' and \
                            self.read_word(pck + 1) == ptr:
                        sink_kind = 'code'
                        break
                    if modek in ('iny', 'inx') and self.read(pck + 1) == ptr:
                        sink_kind = 'data'
                        break
                    if mk in ('rts', 'rti', 'jmp'):
                        break
        lo, hi = (e2, e1) if hi_first else (e1, e2)
        if hi == lo + 1:
            return (lo, hi, 'words', sink_kind)
        if lo != hi and abs(hi - lo) >= 2:
            return (lo, hi, 'split', sink_kind)
        return None

    def _routine_start(self, target):
        """Does `target` sit where routines usually start — right after a
        routine terminator, or at a known call target?"""
        if target in self.call_targets:
            return True
        off = target - 0x8000
        p = self.prg
        if off >= 1 and p[off - 1] in (0x60, 0x40):            # rts / rti
            return not self.is_op_byte[off - 1] or self.is_code[off - 1]
        if off >= 3 and p[off - 3] in (0x4c, 0x6c):            # jmp
            return not self.is_op_byte[off - 3] or self.is_code[off - 3]
        return False

    def _plausible_code_table(self, targets):
        """Guard for tables whose code-ness is inferred rather than shown
        by a dispatch idiom: enough entries, nearly all at routine starts,
        and not a column of look-alike constants."""
        live = [t for t in targets if t is not None]
        if len(live) < MIN_SCAN_RUN or len(set(live)) < 2:
            return False
        if len({t & 0xff for t in live}) < 2:
            return False
        good = sum(1 for t in live if self._routine_start(t))
        return good * 4 >= len(live) * 3

    def _entry_ok(self, target, kind):
        """Is `target` a plausible entry for a table of this kind?"""
        if not self.in_prg(target) or target >= 0xfffa:
            return False
        off = target - 0x8000
        if kind == 'data':
            return not self.is_op_byte[off]
        if self.is_code[off]:
            return True
        return self._try(target, 1, commit=False) > 0

    def _resolve_table(self, lo, hi, layout, kind, inline=False, stride=1):
        """Walk entries from index 0 until one stops making sense. Returns
        the list of targets (None for a null entry)."""
        delta = 1 if kind == 'rts' else 0
        targets = []
        cdl = self.cdl
        limit = 0xfffa             # a data table ends where its data begins
        for i in range(256):
            a_lo, a_hi = ((lo + 2 * i, lo + 2 * i + 1) if layout == 'words'
                          else (lo + stride * i, hi + stride * i))
            if max(a_lo, a_hi) >= limit:
                break
            if self.is_op_byte[a_lo - 0x8000] or self.is_op_byte[a_hi - 0x8000]:
                break
            if layout == 'split' and stride == 1 and i > 0 and (a_lo == hi or a_hi == lo):
                break                      # ran into the sibling table
            if i > 0:
                # Another table or an independently referenced datum
                # starts here: this table has ended.
                # (a merely guessed table does not get to cut short one
                # that code visibly indexes; it is replaced on install)
                other = self.table_at.get(a_lo)
                if other and other[0].lo != lo and \
                        other[0].origin != ORIGIN_GUESS:
                    break
                if layout == 'words' and self._foreign_ref(a_lo, lo, hi):
                    break
            word = self.read(a_lo) | (self.read(a_hi) << 8)
            if word not in (0, 0xffff):
                word = self.canon(word)
            # A null entry in a data table only counts if the CPU was
            # actually seen loading it; otherwise it is the end.
            seen = bool(cdl and cdl.data[a_lo - 0x8000] and cdl.data[a_hi - 0x8000])
            if word == 0 or (kind != 'data' and word == 0xffff):
                if kind == 'data' and not seen:
                    break
                targets.append(None)
                continue
            target = self.canon((word + delta) & 0xffff)
            if not self._entry_ok(target, kind):
                break
            # Data tables end where their data starts; a table inlined in
            # code ends where the routines it points at start.
            if (kind == 'data' or inline) and lo < target < limit:
                limit = target
            targets.append(target)
        while targets and targets[-1] is None:
            targets.pop()
        return targets

    def _foreign_ref(self, addr, lo, hi):
        """True if `addr` is referenced by code other than as part of the
        table at lo/hi (i.e. some other table or variable starts there)."""
        refs = self.data_xref.get(addr)
        if not refs:
            return False
        own = self.data_xref.get(lo, set()) | self.data_xref.get(hi, set())
        return not (refs <= own)

    def _install_table(self, lo, hi, layout, kind, src, origin, targets,
                       stride=1):
        t = Table(lo, hi, layout, kind, src, origin, stride)
        t.targets = targets
        for i in range(len(targets)):          # evict overlapped guesses
            for a in t.entry_addrs(i):
                old = self.table_at.get(a)
                if old is not None:
                    self._remove_table(old[0])
        self.tables[lo] = t
        for i in range(len(targets)):
            a_lo, a_hi = t.entry_addrs(i)
            self.table_at[a_lo] = (t, i, 'lo')
            self.table_at[a_hi] = (t, i, 'hi')
            self.known_data[a_lo - 0x8000] = 1
            self.known_data[a_hi - 0x8000] = 1
        for i, target in enumerate(targets):
            if target is None:
                continue
            self.table_xref[target].append((t, i))
            if kind != 'data':
                if self.xbank and self._untrusted(lo, target):
                    # A table in a borrowed bank: its entries may be meant
                    # for some other bank that shares our addresses.
                    ok = self._try(target, MIN_SCAN_INSNS, need_end=True) \
                        if self.heuristics else 0
                else:
                    ok = self._try(target, 1, origin=origin)
                if ok:
                    self.jump_targets.add(target)
                    self.call_targets.add(target)
        return t

    def _remove_table(self, t):
        cdl = self.cdl
        self.tables.pop(t.lo, None)
        for i, target in enumerate(t.targets):
            for a in t.entry_addrs(i):
                if self.table_at.get(a, (None,))[0] is t:
                    del self.table_at[a]
                    off = a - 0x8000
                    self.known_data[off] = 1 if (
                        cdl and cdl.data[off] and not cdl.code[off]) else 0
            if target is not None:
                self.table_xref[target] = [
                    x for x in self.table_xref[target] if x[0] is not t]

    def _find_tables(self):
        changed = False
        for pc, (shape, kind) in sorted(self.inline_sites.items()):
            first = pc + 3
            if shape == 'be':       # high byte first: lo bytes at +1, stride 2
                lo, hi, layout, stride = first + 1, first, 'split', 2
            else:
                lo, hi, layout, stride = first, first + 1, 'words', 1
            if lo in self.tables and self.tables[lo].origin != ORIGIN_GUESS:
                continue
            targets = self._resolve_table(lo, hi, layout, kind, inline=True,
                                          stride=stride)
            if targets:
                self._install_table(lo, hi, layout, kind, pc,
                                    ORIGIN_TABLE, targets, stride=stride)
                changed = True
        for lo, hi, layout, kind, src in list(self._table_idioms()):
            if lo in self.tables and self.tables[lo].origin != ORIGIN_GUESS:
                continue
            if kind is None:
                # Let the entries vote: which reading yields the longest
                # run of valid entries?
                best = None
                for k in ('code', 'rts', 'data'):
                    ts = self._resolve_table(lo, hi, layout, k)
                    live = [t for t in ts if t is not None]
                    if k == 'data':
                        if len(live) < 4:
                            continue
                        score = len(live)
                    else:
                        if not self._plausible_code_table(ts):
                            continue
                        score = 2 * len(live)
                    if best is None or (score, len(live)) > best[0]:
                        best = ((score, len(live)), k, ts)
                if best is None:
                    continue
                _, kind, targets = best
            else:
                targets = self._resolve_table(lo, hi, layout, kind)
            if not any(t is not None for t in targets):
                continue
            self._install_table(lo, hi, layout, kind, src, ORIGIN_TABLE, targets)
            changed = True
        return changed

    # -- heuristics ----------------------------------------------------
    def _speculate_followers(self):
        """The byte after a routine terminator often starts the next
        routine. Accept it only as a clean, self-consistent trace."""
        changed = False
        for off in range(0x8000 - 3):
            if not self.is_code[off] or (self.prg[off] not in TERMINATORS
                                         and 0x8000 + off not in self.nofall):
                continue
            nxt = off + MODE_LEN[OPCODES[self.prg[off]][1]]
            if nxt >= 0x8000 or self.is_op_byte[nxt] or self.known_data[nxt]:
                continue
            if not self.home[nxt >> 13]:
                continue
            if self._try(0x8000 + nxt, MIN_FOLLOWER_INSNS, need_end=True):
                changed = True
        return changed

    def _speculate_pointer_runs(self):
        """Look for jump tables nobody indexes in a way we recognise: runs
        of consecutive words in undecoded bytes that all point at clean
        code. Both plain and RTS-trick (address - 1) encodings are tried."""
        changed = False
        off = self.base - 0x8000
        tried = {}          # target -> result of the dry run; nothing is
        #                     committed between table installs, so a result
        #                     stays valid until then
        while off < 0x8000 - 6:
            if self.is_op_byte[off] or (0x8000 + off) in self.table_at \
                    or not self.home[off >> 13]:
                off += 1
                continue
            best = None
            for kind, delta in (('code', 0), ('rts', 1)):
                targets = []
                o = off
                while o + 1 < 0x7ffa and not self.is_op_byte[o] \
                        and not self.is_op_byte[o + 1] \
                        and (0x8000 + o) not in self.table_at:
                    word = self.prg[o] | (self.prg[o + 1] << 8)
                    target = self.canon((word + delta) & 0xffff)
                    if word < 0x8000 or not self.base <= target < 0xfffa:
                        break
                    toff = target - 0x8000
                    if self.is_code[toff]:
                        if target not in self.call_targets:
                            break
                    else:
                        ok = tried.get(target)
                        if ok is None:
                            ok = tried[target] = bool(
                                self._try(target, MIN_SCAN_INSNS, commit=False))
                        if not ok:
                            break
                    targets.append(target)
                    o += 2
                # A real jump table points at routine starts. Trim the run
                # back to its last such entry and insist nearly all are.
                while targets and not self._routine_start(targets[-1]):
                    targets.pop()
                if self._plausible_code_table(targets) and \
                        (best is None or len(targets) > len(best[1])):
                    best = (kind, targets)
            if best is None:
                off += 1
                continue
            kind, targets = best
            lo = 0x8000 + off
            self._install_table(lo, lo + 1, 'words', kind, None, ORIGIN_GUESS,
                                targets)
            tried.clear()
            changed = True
            off += 2 * len(targets)
        return changed

    # -- reporting -----------------------------------------------------
    def stats(self):
        by_origin = defaultdict(int)
        for off in range(0x8000):
            if self.is_op_byte[off]:
                by_origin[ORIGIN_NAMES[self.origin[off]]] += 1
        executed = 0
        if self.cdl is not None:
            for off in range(0x8000):
                if self.cdl.code[off]:
                    executed += _executed_len(self.prg[off])
        return {
            'code_bytes': sum(self.is_op_byte),
            'by_origin': dict(by_origin),
            'executed_bytes': executed,
            'data_read_bytes': sum(self.cdl.data) if self.cdl else 0,
            'tables': len(self.tables),
            'table_entries': sum(t.count for t in self.tables.values()),
            'instructions': sum(self.is_code),
        }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def fmt_byte(b): return f'${b:02x}'
def fmt_word(w): return f'${w:04x}'


# Column layout:
#   address "XXXX: " · bytes (13) · label (16) · mnemonic (8) · operand (24)
#   · ;comment
ADDR_W = 6
BYTES_W = 13
LABEL_W = 16
MNEMONIC_W = 8
OPERAND_W = 24
DATA_PER_ROW = 8
COMMENT_WRAP = 96
MAX_XREFS = 8


def pad_html(visible, html_str, width):
    """Pad html_str with spaces so its *visible* text is `width` wide
    (always at least one space, so columns never run together)."""
    return html_str + ' ' * max(1 if visible else 0, width - len(visible))


def label_for(addr, dis, ram_labels):
    """Back-compat helper: (label, css_class, anchor) for an address."""
    if addr in HW_REGS:
        return (HW_REGS[addr], 'reg', None)
    if addr in ram_labels:
        name = ram_labels[addr][0]
        return (name, 'code' if addr >= 0x8000 else 'ram', name)
    if 0x8000 <= addr <= 0xffff and addr in dis.jump_targets:
        return (f'L_{addr:04x}', 'code', f'L_{addr:04x}')
    return (None, None, None)


def _printable(b):
    return 0x20 <= b < 0x7f


_PAIRS = set("""th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se
ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns ge ly
ei os no pe do su pa ec ac ot di ol tr sh ga am ad ai ia us ut ho wa we wi lo et il ct pr mo ir
ss ie ee ui un ab ag ap av ay bl br bu ck cl cr da em ep ev ex fa fe fi fo fr gh gr ht id ig im
ip iv ke ki ld lu mb mi mp na ni nc nn nu ob oc od ok op ow pl po pp qu rd rm rn rs rt ry sa sc
sp sy tt tu ty ub ue ug ul um up uc ud va vi wh wo xt yo rr dr go ny gi ff oo tc ys rl lt ks
ts ms ds ws ps nk gu ua oa ey oy ew aw ku ka sk by my fu cu mu hu pu ru""".split())
_TEXT_PIECE = re.compile(r"[A-Za-z0-9 .,!?'\-:;\"$/&()*=]{8,}")


def _wordlike(t):
    """Does a run of printable characters read like English a person wrote,
    rather than graphics or table bytes that fall in the ASCII range?"""
    if re.search(r'(.)\1\1\1', t) or re.search(r'(..+?)\1\1', t):
        return False                       # runs and repeating patterns
    words = re.findall(r'[A-Za-z]+', t)
    long = [w for w in words if len(w) >= 3]
    if not (len(long) >= 2 or any(len(w) >= 6 for w in long)):
        return False
    letters = ''.join(words)
    vowels = sum(ch in 'aeiouyAEIOUY' for ch in letters) / len(letters)
    if not 0.22 <= vowels <= 0.6:
        return False
    for w in long:
        if not (w.isupper() or w.islower() or (w[0].isupper() and w[1:].islower())):
            return False
        if not re.search(r'[aeiouyAEIOUY]', w):
            return False

    def english(w):
        w = w.lower()
        return sum(w[k:k + 2] in _PAIRS for k in range(len(w) - 1)) / (len(w) - 1)
    score = sum(english(w) * len(w) for w in long) / sum(len(w) for w in long)
    if score < (0.7 if len(long) >= 2 else 0.8):
        return False
    low = letters.lower()                  # alphabet runs are character-set tables
    return not any(low[k:k + 4] in 'abcdefghijklmnopqrstuvwxyz' for k in range(len(low) - 3))


class Listing:
    extra_data = frozenset()      # data addresses other banks refer to
    data_per_row = DATA_PER_ROW

    def __init__(self, rom, dis, labels, meta=None, title=None, taken=None):
        self.rom = rom
        self.dis = dis
        self.labels = dict(labels)
        self.meta = meta or {}
        self.title = title or self.meta.get('title') or 'NES ROM'
        self.lines = []
        self.limit = 0xfffa       # end of the range being emitted
        self.taken = taken if taken is not None else set()
        self.taken.update(name for name, _ in self.labels.values())
        taken = self.taken
        for vec, name in ((0xfffc, 'Reset'), (0xfffa, 'NMI'), (0xfffe, 'IRQ')):
            target = dis.read_word(vec)
            if dis.in_prg(target) and target not in self.labels \
                    and self.owns(target) \
                    and dis.is_code[target - 0x8000] and name not in taken:
                self.labels[target] = (name, '')
                taken.add(name)
        self._classify_labels()
        self._index_readers()
        self._index_routines()

    # -- hooks for bank-switched ROMs (banked.py overrides these) -------
    def owns(self, addr):
        """Is this listing the one that defines names at addr?"""
        return True

    def auto(self, prefix, addr):
        """Name for an unlabelled code (L) or data (D) address."""
        return f'{prefix}_{addr:04x}'

    def vec_label(self, name):
        return name

    def store_name(self, addr):
        """Name of the mapper register a store to ROM (or, on boards with
        no work RAM, $6000-$7fff) address addr hits."""
        return {87: 'M87_ChrBank', 184: 'Sunsoft1_ChrBanks'}.get(self.rom['mapper']) \
            if addr < 0x8000 else None

    def load_name(self, addr):
        """The same for a read, on boards whose registers answer to reads."""
        return None

    def foreign_callers(self, pc):
        """Linked descriptions of call sites in banks not listed here."""
        return []

    # -- label bookkeeping ---------------------------------------------
    def _classify_labels(self):
        dis = self.dis
        self.operand_labels = defaultdict(list)   # insn pc -> [label addr]
        for addr in sorted(self.labels):
            if addr < 0x8000:
                continue
            off = addr - 0x8000
            if dis.is_code[off]:
                dis.jump_targets.add(addr)
            elif dis.is_op_byte[off]:
                pc = addr
                while not dis.is_code[pc - 0x8000]:
                    pc -= 1
                self.operand_labels[pc].append(addr)

        # Data addresses that deserve an auto D_xxxx label.
        self.ptr_ranges = {}                       # start -> (end, reader pc)
        cdl = dis.cdl
        if cdl is not None:
            for pc, addrs in cdl.readers.items():
                info = dis.insn(pc)
                if info is None or info[1] not in ('iny', 'inx'):
                    continue
                run = sorted(addrs)
                start = prev = run[0]
                for a in run[1:] + [None]:
                    if a is not None and a == prev + 1:
                        prev = a
                        continue
                    if prev - start >= 3 and start not in self.ptr_ranges:
                        self.ptr_ranges[start] = (prev, pc)
                    if a is not None:
                        start = prev = a
        cands = set(dis.data_xref) | set(dis.jump_targets) | set(self.ptr_ranges)
        cands |= self.extra_data
        for t in dis.tables.values():
            cands.add(t.lo)
            if t.layout == 'split':
                cands.add(t.hi)
            if t.kind == 'data':
                cands.update(x for x in t.targets if x is not None)
        self.data_labels = set()
        for addr in cands:
            if not dis.in_prg(addr) or dis.is_op_byte[addr - 0x8000]:
                continue
            if addr >= 0xfffa or addr in self.labels:
                continue
            if self._table_offset(addr) is not None:
                continue
            self.data_labels.add(addr)

    def _table_offset(self, addr):
        """(table, byte offset) if addr is inside a table but is not one of
        its own label addresses; else None."""
        ta = self.dis.table_at.get(addr)
        if ta is None:
            return None
        t = ta[0]
        if addr == t.lo or (t.layout == 'split' and addr == t.hi):
            return None
        if t.layout == 'words':
            return (t.lo, addr - t.lo)
        base = t.lo if ta[2] == 'lo' else t.hi
        return (base, addr - base)

    def _index_readers(self):
        """data addr -> set of instruction PCs that read it (static + log)."""
        self.readers = defaultdict(set)
        for addr, srcs in self.dis.data_xref.items():
            self.readers[addr].update(srcs)
        if self.dis.cdl is not None:
            wanted = self.data_labels | {a for a in self.labels if a >= 0x8000}
            for pc, addrs in self.dis.cdl.readers.items():
                for a in addrs & wanted:
                    self.readers[a].add(pc)

    def _index_routines(self):
        dis = self.dis
        starts = set(dis.call_targets)
        starts.update(a for a in self.labels
                      if a >= 0x8000 and dis.is_code[a - 0x8000])
        self.routine_starts = sorted(a for a in starts
                                     if dis.is_code[a - 0x8000])
        # Hardware registers each routine touches (shown in its header).
        self.hardware = defaultdict(set)
        for pc in dis.code_starts():
            mnemonic, mode, _ = dis.insn(pc)
            if mode not in ('abs', 'abx', 'aby'):
                continue
            reg = dis.read(pc + 1) | (dis.read(pc + 2) << 8)
            if 0x2000 <= reg < 0x4000:
                reg = 0x2000 | (reg & 7)
            if reg in HW_REGS:
                i = bisect.bisect_right(self.routine_starts, pc) - 1
                if i >= 0:
                    self.hardware[self.routine_starts[i]].add(reg)
        # The routine whose own code reads a controller port is the pad
        # reader. (The register map above credits an access to the nearest
        # routine start before it, which can be a neighbour that falls
        # into, or merely precedes, the real reader.)
        taken = self.taken
        n = 0
        for start in self.routine_starts:
            if (0x4016 in self.hardware[start] or 0x4017 in self.hardware[start]) \
                    and start not in self.labels and self.owns(start) \
                    and self._reads_pad(start):
                name = 'ReadJoypads'
                while name in taken:
                    n += 1
                    name = f'ReadJoypads_{n + 1}'
                taken.add(name)
                self.labels[start] = (name, 'reads the controller port '
                                            '(named automatically)')

    def _reads_pad(self, start, limit=0x180, depth=1):
        """Does code reachable from `start` (branches and nearby jumps)
        load from $4016/$4017 before returning? A routine that strobes the
        port and calls a routine that reads it counts too."""
        dis = self.dis
        todo, seen, strobe, calls = [start], set(), False, []
        while todo:
            pc = todo.pop()
            while dis.in_prg(pc) and pc not in seen and start <= pc < start + limit:
                seen.add(pc)
                if not dis.is_code[pc - 0x8000]:
                    break
                info = dis.insn(pc)
                if info is None:
                    break
                mnemonic, mode, length = info
                if mode in ('abs', 'abx', 'aby') and mnemonic[:2] in (
                        'ld', 'an', 'or', 'eo', 'cm', 'cp', 'bi', 'ad', 'sb', 'ls', 'ro'):
                    port = dis.read(pc + 1) | (dis.read(pc + 2) << 8)
                    if port in (0x4016, 0x4017) and not self._zapper_test(pc, port):
                        return True
                if mode == 'abs' and mnemonic[:2] == 'st' and \
                        dis.read(pc + 1) | (dis.read(pc + 2) << 8) == 0x4016:
                    strobe = True
                if mnemonic == 'jsr':
                    calls.append(dis.read_word(pc + 1))
                if mode == 'rel':
                    todo.append(dis.operand(pc, mode))
                if mnemonic == 'jmp':
                    if mode == 'abs':
                        todo.append(dis.read_word(pc + 1))
                    break
                if mnemonic in ('rts', 'rti', 'brk'):
                    break
                pc += length
        return strobe and depth > 0 and any(
            dis.in_prg(c) and self._reads_pad(c, limit, 0) for c in calls)

    def _zapper_test(self, pc, port):
        """Is the port read at pc a light-gun test rather than a pad read:
        `lda $4017` followed by `and #` keeping only bit 3 (light) and/or
        bit 4 (trigger)? A pad read keeps bit 0 (or bits 0-1)."""
        dis = self.dis
        if port != 0x4017 or dis.insn(pc)[0] != 'lda':
            return False
        nxt = dis.insn(pc + 3)
        return bool(nxt and nxt[0] == 'and' and nxt[1] == 'imm'
                    and dis.read(pc + 4) in (0x08, 0x10, 0x18))

    # -- naming --------------------------------------------------------
    def name_of(self, addr):
        """(text, anchor) for an address, or (None, None)."""
        dis = self.dis
        if addr in HW_REGS:
            return HW_REGS[addr], None
        if addr in self.labels:
            name = self.labels[addr][0]
            return name, name
        if 0x8000 <= addr <= 0xffff:
            off = addr - 0x8000
            if dis.is_code[off]:
                if addr in dis.jump_targets:
                    name = self.auto('L', addr)
                    return name, name
                return None, None
            if dis.is_op_byte[off]:
                return None, None
            to = self._table_offset(addr)
            if to is not None:
                base, anchor = self.name_of(to[0])
                if base:
                    return f'{base}+{to[1]}', anchor
            if addr in self.data_labels:
                name = self.auto('D', addr)
                return name, name
            return None, None
        if addr - 1 in self.labels and addr - 1 in dis.zp_pointers:
            name = self.labels[addr - 1][0]
            return f'{name}+1', name
        return None, None

    def ref(self, addr, suffix='', fallback=None):
        """(visible, html) for an operand that refers to `addr`."""
        text, anchor = self.name_of(addr)
        if text is None:
            text = fallback if fallback is not None else (
                fmt_byte(addr) if addr < 0x100 else fmt_word(addr))
            return text + suffix, html.escape(text + suffix)
        if anchor:
            return (text + suffix,
                    f'<a href="#{anchor}">{html.escape(text)}</a>'
                    + html.escape(suffix))
        return text + suffix, html.escape(text + suffix)

    def where(self, pc):
        """Describe a code address as Routine+$off, linked."""
        text, anchor = self.name_of(pc)
        if text:
            return f'<a href="#{anchor}">{html.escape(text)}</a>'
        i = bisect.bisect_right(self.routine_starts, pc) - 1
        if i >= 0 and pc - self.routine_starts[i] < 0x400:
            base = self.routine_starts[i]
            text, anchor = self.name_of(base)
            if text:
                return (f'<a href="#{anchor}">{html.escape(text)}</a>'
                        f'+${pc - base:x}')
        return fmt_word(pc)

    # -- comment blocks ------------------------------------------------
    def _comment(self, text_html):
        self.lines.append(f'<span class="c">; {text_html}</span>')

    def _wrapped(self, text, first_prefix=''):
        rows = textwrap.wrap(text, COMMENT_WRAP - len(first_prefix)) or ['']
        for n, row in enumerate(rows):
            self._comment((first_prefix if n == 0 else '  ') + html.escape(row))

    def _xref_list(self, title, pcs):
        pcs = sorted(pcs)
        shown = ', '.join(self.where(pc) for pc in pcs[:MAX_XREFS])
        if len(pcs) > MAX_XREFS:
            shown += f', … +{len(pcs) - MAX_XREFS} more'
        self._comment(f'  {title}: {shown}')

    def _code_header(self, pc):
        """Comment block above a routine-level code label."""
        dis = self.dis
        user = self.labels.get(pc)
        calls, jumps, dispatch = set(), set(), set()
        for src in dis.code_xref.get(pc, ()):
            info = dis.insn(src)
            if info is None:
                continue
            if info[0] == 'jsr':
                calls.add(src)
            elif info[0] == 'jmp' and info[1] == 'abs':
                jumps.add(src)
            elif info[0] in ('rts', 'jmp'):
                dispatch.add(src)
        tables = dis.table_xref.get(pc, [])
        user = self.labels.get(pc)
        foreign = self.foreign_callers(pc)
        is_routine = (pc in dis.call_targets or user or tables or dispatch
                      or foreign)
        if not is_routine:
            return
        self.lines.append('')
        if user and user[1]:
            self._wrapped(user[1])
        if calls:
            self._xref_list('called from', calls)
        if jumps:
            self._xref_list('jumped to from', jumps)
        if foreign:
            shown = ', '.join(foreign[:MAX_XREFS])
            if len(foreign) > MAX_XREFS:
                shown += f', … +{len(foreign) - MAX_XREFS} more'
            self._comment(f'  reached from other banks: {shown}')
        if tables:
            parts = []
            for t, i in tables[:MAX_XREFS]:
                name, anchor = self.name_of(t.lo)
                if name is None:           # table lives in another bank's view
                    parts.append(f'table at ${t.lo:04x}[{i}]')
                    continue
                parts.append(f'<a href="#{anchor}">{html.escape(name)}</a>[{i}]')
            if len(tables) > MAX_XREFS:
                parts.append(f'… +{len(tables) - MAX_XREFS} more')
            self._comment('  table entry: ' + ', '.join(parts))
        if dispatch:
            self._xref_list('dispatched to (seen at run time) by', dispatch)
        vec = [n for a, (n, _) in VECTOR_LABELS.items()
               if dis.read_word(a) == pc]
        if vec:
            self._comment('  entry point: ' + ', '.join(vec))
        if self.hardware.get(pc):
            self._comment('  hardware: ' + ', '.join(
                HW_REGS[r] for r in sorted(self.hardware[pc])))
        if dis.origin[pc - 0x8000] == ORIGIN_GUESS:
            self._comment('  (heuristic: nothing proves this is code)')

    def _data_header(self, addr):
        dis = self.dis
        user = self.labels.get(addr)
        t = dis.tables.get(addr)
        readers = self.readers.get(addr, ())
        ptr = self.ptr_ranges.get(addr)
        if not (user or t or ptr):
            return                 # plain D_ label: readers go on the row
        self.lines.append('')
        if user and user[1]:
            self._wrapped(user[1])
        if t:
            kinds = {'code': 'code pointers', 'data': 'data pointers',
                     'rts': 'code pointers, stored as address-1 for an '
                            'RTS dispatch'}
            shape = ('lo/hi words' if t.layout == 'words' else
                     'hi/lo pairs (high byte first)' if t.stride == 2 else
                     f'split: low bytes here, high bytes at '
                     f'{self.name_of(t.hi)[0]}')
            note = '' if t.origin != ORIGIN_GUESS else ' (heuristic)'
            self._comment(f'  table: {t.count} {kinds[t.kind]}, '
                          f'{html.escape(shape)}{note}')
        if readers:
            self._xref_list('read by', readers)
        if ptr and not user:
            self._comment(f'  ${addr:04x}-${ptr[0]:04x} read through a '
                          f'pointer by {self.where(ptr[1])}')

    # -- line emitters -------------------------------------------------
    def _label_col(self, name):
        """Returns the label column; long names go on their own line."""
        if not name:
            return ' ' * LABEL_W
        span = f'<span id="{name}" class="l">{name}</span>'
        if len(name) >= LABEL_W:
            self.lines.append(' ' * (ADDR_W + BYTES_W) + span + ':')
            return ' ' * LABEL_W
        return pad_html(name, span, LABEL_W)

    def _operand(self, pc, mnemonic, mode):
        dis = self.dis
        if mode == 'imp':
            return '', ''
        if mode == 'acc':
            return 'A', 'A'
        val = dis.operand(pc, mode)
        if mode == 'imm':
            t = f'#{fmt_byte(val)}'
            return t, html.escape(t)
        if val >= 0x6000 and mode in ('abs', 'abx', 'aby') and mnemonic not in ('jsr', 'jmp'):
            reg = self.store_name(val) if mnemonic in ('sta', 'stx', 'sty') \
                else self.load_name(val)
            if reg:
                reg += {'abs': '', 'abx': ',X', 'aby': ',Y'}[mode]
                return reg, f'<span class="r">{html.escape(reg)}</span>'
        if mode in ('zp', 'abs', 'rel'):
            return self.ref(val)
        if mode in ('zpx', 'abx'):
            return self.ref(val, ',X')
        if mode in ('zpy', 'aby'):
            return self.ref(val, ',Y')
        vis, disp = self.ref(val)
        if mode == 'ind':
            return f'({vis})', f'({disp})'
        if mode == 'inx':
            return f'({vis},X)', f'({disp},X)'
        return f'({vis}),Y', f'({disp}),Y'       # iny

    def emit_instruction(self, pc):
        dis = self.dis
        mnemonic, mode, length = dis.insn(pc)
        is_label = pc in dis.jump_targets
        if is_label:
            self._code_header(pc)
        for addr in self.operand_labels.get(pc, ()):
            name, comment = self.labels[addr]
            self._comment(f'<span id="{name}" class="l">{name}</span> — '
                          f'operand byte at ${addr:04x}')
            if comment:
                self._wrapped(comment, '  ')
        name = self.name_of(pc)[0] if is_label else ''
        label_col = self._label_col(name)
        bytes_hex = ' '.join(f'{dis.read(pc + i):02x}' for i in range(length))
        op_text, op_html = self._operand(pc, mnemonic, mode)
        line = (f'{pc:04x}: ' + pad_html(bytes_hex, bytes_hex, BYTES_W)
                + label_col + pad_html(mnemonic, mnemonic, MNEMONIC_W)
                + pad_html(op_text, op_html, OPERAND_W))
        if dis.origin[pc - 0x8000] == ORIGIN_GUESS:
            line = f'<span class="g" title="heuristic: not proven to be code">{line.rstrip()}</span>'
        self.lines.append(line.rstrip())

    def _data_label(self, addr):
        name, _ = self.name_of(addr)
        if name and '+' not in name and (addr in self.labels
                                         or addr in self.data_labels):
            return name
        return ''

    def _has_data_label(self, addr):
        return addr in self.labels or addr in self.data_labels

    def emit_table_entry(self, addr):
        dis = self.dis
        t, i, part = dis.table_at[addr]
        if self._has_data_label(addr):
            self._data_header(addr)
        label_col = self._label_col(self._data_label(addr))
        target = t.targets[i]
        if t.layout == 'words':
            lo, hi = dis.read(addr), dis.read(addr + 1)
            raw = f'{lo:02x} {hi:02x}'
            if addr + 1 in self.labels:        # a name on the high byte
                name, comment = self.labels[addr + 1]
                self._comment(f'<span id="{name}" class="l">{name}</span> — '
                              f'high byte of this entry (${addr + 1:04x})')
                if comment:
                    self._wrapped(comment, '  ')
            if target is None:
                vis = disp = fmt_word(lo | (hi << 8))
            else:
                vis, disp = self.ref(target, '-1' if t.kind == 'rts' else '')
            line = (f'{addr:04x}: ' + pad_html(raw, raw, BYTES_W) + label_col
                    + pad_html('.word', '.word', MNEMONIC_W)
                    + pad_html(vis, disp, OPERAND_W) + f'; [{i}]')
            self.lines.append(line)
            return 2
        b = dis.read(addr)
        raw = f'{b:02x}'
        if target is None:
            vis = disp = fmt_byte(b)
        else:
            vis, disp = self.ref(target, '-1' if t.kind == 'rts' else '')
            op = '<' if part == 'lo' else '>'
            vis, disp = op + vis, html.escape(op) + disp
        line = (f'{addr:04x}: ' + pad_html(raw, raw, BYTES_W) + label_col
                + pad_html('.byte', '.byte', MNEMONIC_W)
                + pad_html(vis, disp, OPERAND_W) + f'; [{i}] = {fmt_byte(b)}')
        self.lines.append(line)
        return 1

    def _text_at(self, pc, n):
        """The ASCII text among the n data bytes at pc, or None. Text is a
        run of at least 8 printable bytes that reads like words."""
        dis = self.dis
        cache = getattr(self, '_text_cache', None)
        if cache is None:
            cache = self._text_cache = {}
        out, hit = [], False
        for a in range(pc, pc + n):
            if a not in cache:
                lo = a
                while lo > 0x8000 and _printable(dis.read(lo - 1)) \
                        and not dis.is_op_byte[lo - 1 - 0x8000]:
                    lo -= 1
                hi = a
                while hi < 0xffff and _printable(dis.read(hi)) \
                        and not dis.is_op_byte[hi - 0x8000]:
                    hi += 1
                for x in range(lo, max(hi, a + 1)):
                    cache[x] = False
                run = ''.join(chr(dis.read(x)) for x in range(lo, hi))
                for m in _TEXT_PIECE.finditer(run):
                    if _wordlike(m.group(0).strip()):
                        for x in range(lo + m.start(), lo + m.end()):
                            cache[x] = True
            if cache[a] and _printable(dis.read(a)):
                out.append(chr(dis.read(a)))
                hit = True
            else:
                out.append('.')
        return ''.join(out).strip('.') if hit else None

    def emit_data_row(self, pc):
        """Emit up to DATA_PER_ROW plain data bytes starting at pc; rows
        break at labels, tables and code. Returns the byte count."""
        dis = self.dis
        if self._has_data_label(pc):
            self._data_header(pc)
        run = []
        cur = pc
        while (cur < self.limit and not dis.is_op_byte[cur - 0x8000]
               and cur not in dis.table_at and cur not in dis.skip_bytes
               and len(run) < self.data_per_row):
            if run and self._has_data_label(cur):
                break
            run.append(dis.read(cur))
            cur += 1
        if not run:                        # never stall on an odd byte
            run.append(dis.read(pc))
        hex_run = ' '.join(f'{b:02x}' for b in run[:4])
        if len(run) > 4:
            hex_run += ' ..'
        label_col = self._label_col(self._data_label(pc))
        line = (f'{pc:04x}: ' + pad_html(hex_run, hex_run, BYTES_W) + label_col
                + pad_html('.byte', '.byte', MNEMONIC_W)
                + ', '.join(fmt_byte(b) for b in run))
        if (pc in self.data_labels and pc not in dis.tables
                and pc not in self.ptr_ranges and self.readers.get(pc)):
            pcs = sorted(self.readers[pc])
            note = ', '.join(self.where(x) for x in pcs[:3])
            if len(pcs) > 3:
                note += f', … +{len(pcs) - 3} more'
            vis_len = ADDR_W + BYTES_W + LABEL_W + MNEMONIC_W + 5 * len(run) - 2
            pad = ' ' * max(2, ADDR_W + BYTES_W + LABEL_W + MNEMONIC_W
                            + OPERAND_W - vis_len)
            line += f'{pad}<span class="c">; read by {note}</span>'
        text = self._text_at(pc, len(run))
        if text:
            line += f'  <span class="c">; "{html.escape(text)}"</span>'
        self.lines.append(line)
        return len(run)

    def emit_vectors(self):
        dis = self.dis
        self.lines.append('')
        for v_addr, (name, desc) in VECTOR_LABELS.items():
            lo = dis.read(v_addr); hi = dis.read(v_addr + 1)
            raw = f'{lo:02x} {hi:02x}'
            vis, disp = self.ref(dis.canon(lo | (hi << 8)))
            name = self.vec_label(name)
            self.lines.append(
                f'{v_addr:04x}: ' + pad_html(raw, raw, BYTES_W)
                + pad_html(name, f'<span id="{name}" class="l">{name}</span>', LABEL_W)
                + pad_html('.word', '.word', MNEMONIC_W)
                + pad_html(vis, disp, OPERAND_W) + '; ' + desc)

    # -- front matter --------------------------------------------------
    def emit_front_matter(self):
        self.emit_banner()
        self.emit_ram_map()
        self.emit_rom_index(self.dis.base, 0x10000)
        self.lines.append('')

    def emit_banner(self):
        rom, dis, L = self.rom, self.dis, self.lines
        h = rom['header']
        banner = self.meta.get('banner') or self.title
        nmi, rst, irq = (dis.read_word(v) for v in (0xfffa, 0xfffc, 0xfffe))
        L.append('*' * 80)
        for text in (
                banner,
                f'iNES: PRG={rom["prg_banks"]}x16K  CHR={rom["chr_banks"]}x8K  '
                f'mapper={rom["mapper"]}  flags6=${h[6]:02x}  flags7=${h[7]:02x}',
                f'Vectors: NMI=${nmi:04x}  RESET=${rst:04x}  IRQ=${irq:04x}'):
            L.append(html.escape(f'* {text}'.ljust(79) + '*'))
        L.append('*' * 80)

    def emit_ram_map(self):
        L = self.lines
        L.append('')
        L.append('; ----- NES hardware registers -----')
        for addr in sorted(HW_REGS):
            L.append(f'{HW_REGS[addr]:<12s} = ${addr:04x}')
        ram = sorted(a for a in self.labels if a < 0x8000)
        if ram:
            L.append('')
            L.append(f'; ----- RAM map ({len(ram)} named addresses) -----')
            width = max(len(self.labels[a][0]) for a in ram)
            for addr in ram:
                name, desc = self.labels[addr]
                line = (pad_html(name, f'<span id="{name}" class="l">{name}</span>', width)
                        + f' = ${addr:04x}')
                rows = textwrap.wrap(desc, COMMENT_WRAP) if desc else []
                if rows:
                    line += f'  <span class="c">; {html.escape(rows[0])}</span>'
                L.append(line)
                for row in rows[1:]:
                    L.append(' ' * (width + 10)
                             + f'<span class="c">;   {html.escape(row)}</span>')

    def emit_rom_index(self, lo, hi):
        dis, L = self.dis, self.lines
        named = sorted(a for a in self.labels if lo <= a < hi)
        if named:
            L.append('')
            L.append(f'; ----- Named ROM locations ({len(named)}) -----')
            for addr in named:
                name = self.labels[addr][0]
                off = addr - 0x8000
                kind = ('code' if dis.is_code[off] else
                        'operand' if dis.is_op_byte[off] else 'data')
                L.append(f'; ${addr:04x}  {kind:<8s}<a href="#{name}">{name}</a>')
        tables = [a for a in sorted(dis.tables) if lo <= a < hi]
        if tables:
            L.append('')
            L.append(f'; ----- Pointer tables ({len(tables)}) -----')
            for a in tables:
                t = dis.tables[a]
                name, anchor = self.name_of(a)
                note = ' (heuristic)' if t.origin == ORIGIN_GUESS else ''
                L.append(f'; ${a:04x}  {t.count:3d} x {t.kind:<5s}'
                         f'<a href="#{anchor}">{name}</a>{note}')

    def preamble(self):
        dis = self.dis
        extra = []
        if dis.cdl is not None and getattr(dis.cdl, 'ram_code', None):
            rows = ', '.join(f'<code>${a:04x}</code> runs at <code>${ram:04x}-${ram + n - 1:04x}</code>'
                             for a, (ram, n) in sorted(dis.cdl.ram_code.items()))
            extra.append('Some code is copied into RAM and runs there, so its jumps and calls '
                         f'name RAM addresses and not the ROM addresses shown: {rows}.')
        note = chr_note(dis.cdl) if self.rom.get('chr') else None
        if note:
            extra.append(note)
        return preamble_html(self.title, dis.stats(), dis.size,
                             dis.cdl.runs if dis.cdl is not None else None,
                             meta_notes(self.meta), extra)

    # -- driver --------------------------------------------------------
    def build(self):
        self.emit_front_matter()
        self.build_range(self.dis.base, 0xfffa)
        self.emit_vectors()
        return self.lines

    def build_range(self, lo, hi):
        """Emit the rows for addresses lo..hi-1."""
        dis = self.dis
        self.limit = hi
        pc = lo
        while pc < hi:
            off = pc - 0x8000
            if dis.is_code[off] and pc + dis.insn(pc)[2] <= hi:
                self.emit_instruction(pc)
                pc += dis.insn(pc)[2]
            elif pc in dis.skip_bytes:
                b = dis.read(pc)
                self.lines.append(
                    f'{pc:04x}: ' + pad_html(f'{b:02x}', f'{b:02x}', BYTES_W)
                    + ' ' * LABEL_W + pad_html('.byte', '.byte', MNEMONIC_W)
                    + pad_html(fmt_byte(b), fmt_byte(b), OPERAND_W)
                    + '<span class="c">; BIT opcode: falling into it skips '
                      'the next instruction</span>')
                pc += 1
            elif pc in dis.table_at and (dis.table_at[pc][0].layout == 'split' or (
                    dis.table_at[pc][2] == 'lo' and pc + 2 <= hi)):
                pc += self.emit_table_entry(pc)
            else:
                pc += self.emit_data_row(pc)

    def to_json(self):
        """The same listing as plain data: one entry per instruction,
        table entry or data run, plus labels, tables and statistics."""
        dis = self.dis
        strip = lambda t: html.unescape(re.sub(r'<[^>]*>', '', t))

        def kind_of(addr):
            if addr < 0x8000:
                return 'ram'
            off = addr - 0x8000
            return ('code' if dis.is_code[off] else
                    'operand' if dis.is_op_byte[off] else 'data')
        labels = {f'{a:04x}': {'name': n, 'kind': kind_of(a), 'comment': c}
                  for a, (n, c) in sorted(self.labels.items())}
        items = self.json_items(dis.base, 0xfffa)
        tables = [{'addr': f'{t.lo:04x}', 'kind': t.kind, 'layout': t.layout,
                   'entries': t.count, 'origin': ORIGIN_NAMES[t.origin],
                   'name': self.name_of(t.lo)[0]}
                  for _, t in sorted(dis.tables.items())]
        vectors = {n: f'{dis.read_word(a):04x}' for a, (n, _) in VECTOR_LABELS.items()}
        doc = {
            'format': 'rob-listing-1',
            'title': self.title,
            'notice': NOTICE,
            'rom': {'mapper': self.rom['mapper'], 'prg_bytes': dis.size,
                    'prg_md5': hashlib.md5(self.rom['prg']).hexdigest(),
                    'base': f'{dis.base:04x}'},
            'stats': dis.stats(),
            'notes': [strip(n) for n in meta_notes(self.meta)],
            'vectors': vectors,
            'labels': labels,
            'tables': tables,
            'listing': items,
        }
        if dis.cdl is not None:
            doc['trace'] = {'runs': dis.cdl.runs, 'ram': dis.cdl.ram}
        return doc

    def json_items(self, lo, hi):
        """Listing rows for lo..hi-1 as plain data."""
        dis = self.dis
        items = []
        pc = lo
        while pc < hi:
            off = pc - 0x8000
            name = self.name_of(pc)[0]
            item = {'addr': f'{pc:04x}'}
            if name and '+' not in name:
                item['label'] = name
            if dis.is_code[off] and pc + dis.insn(pc)[2] <= hi:
                mnemonic, mode, length = dis.insn(pc)
                item.update(kind='code', op=mnemonic,
                            bytes=dis.prg[off:off + length].hex())
                arg = self._operand(pc, mnemonic, mode)[0]
                if arg:
                    item['arg'] = arg
                if mode not in ('imp', 'acc', 'imm'):
                    item['ref'] = f'{dis.operand(pc, mode):04x}'
                item['origin'] = ORIGIN_NAMES[dis.origin[off]]
                inside = self.operand_labels.get(pc)
                if inside:                 # names on this instruction's operand bytes
                    item['operand_labels'] = [
                        {'addr': f'{a:04x}', 'name': self.labels[a][0]} for a in inside]
                srcs = dis.code_xref.get(pc)
                if srcs and (pc in dis.call_targets or pc in self.labels):
                    item['xrefs'] = [f'{x:04x}' for x in sorted(srcs)]
                pc += length
            elif pc in dis.table_at and (dis.table_at[pc][0].layout == 'split' or (
                    dis.table_at[pc][2] == 'lo' and pc + 2 <= hi)):
                t, i, part = dis.table_at[pc]
                n = 2 if t.layout == 'words' else 1
                item.update(kind='pointer', bytes=dis.prg[off:off + n].hex(),
                            table=f'{t.lo:04x}', index=i)
                if n == 1:
                    item['part'] = part             # one byte of a split entry
                if t.targets[i] is not None:
                    item['target'] = f'{t.targets[i]:04x}'
                    item['arg'] = self.name_of(t.targets[i])[0]
                    if t.kind == 'rts' and item['arg']:
                        item['arg'] += '-1'
                pc += n
            else:
                end = pc + 1
                while (end < hi and not dis.is_op_byte[end - 0x8000]
                       and end not in dis.table_at and end not in dis.skip_bytes
                       and not self._has_data_label(end)
                       and pc not in dis.skip_bytes):
                    end += 1
                item.update(kind='data', bytes=dis.prg[off:end - 0x8000].hex())
                readers = self.readers.get(pc)
                if readers and self._has_data_label(pc):
                    item['read_by'] = [f'{x:04x}' for x in sorted(readers)]
                pc = end
            items.append(item)
        return items

    def write_json(self, out_path):
        doc = self.to_json()
        with open(out_path, 'w') as f:
            f.write('{\n')
            keys = list(doc)
            for k in keys[:-1]:
                f.write(f' {json.dumps(k)}: {json.dumps(doc[k], ensure_ascii=False)},\n')
            f.write(' "listing": [\n')
            f.write(',\n'.join('  ' + json.dumps(it, ensure_ascii=False)
                                for it in doc['listing']))
            f.write('\n ]\n}\n')

    def write(self, out_path):
        lines = self.build()
        title = html.escape(self.title)
        with open(out_path, 'w') as f:
            f.write(HTML_HEADER.replace('@@TITLE@@', title))
            f.write(self.preamble())
            f.write('\n'.join(lines + chr_lines(self.dis.cdl, self.rom.get('chr'))))
            f.write('\n' + HTML_FOOTER)


def meta_notes(meta):
    """Paragraphs for the page header: the pipeline's notes, then whatever
    propagate.py and an annotator recorded under "_meta"."matched" and
    "_meta"."annotation" in the label file."""
    return (list(meta.get('notes', [])) + list(meta.get('matched', []))
            + list(meta.get('annotation', [])))


def preamble_html(title, s, total, runs, notes, extra=()):
    """The explanatory box at the top of a listing page. `s` is a stats
    dict (Disassembler.stats()), `runs` the execution log's run list or
    None, `extra` further paragraphs to put before the notes."""
    bo = s['by_origin']
    title = html.escape(title)
    parts = [f'<h1>{title} — disassembly</h1>', '<div class="preamble">']
    p = ('<p><b>Machine-generated disassembly</b> with labels layered '
         'on top. '
         f'{s["code_bytes"]:,} of {total:,} PRG bytes '
         f'({100 * s["code_bytes"] / total:.1f}%) are decoded as 6502 '
         f'code; the rest is shown as data.')
    if runs is not None:
        frames = sum(r.get('frames', 0) for r in runs)
        p += (f' An execution log ({len(runs)} emulated runs, '
              f'{frames:,} frames) ran {s["executed_bytes"]:,} of those '
              f'code bytes directly and saw {s["data_read_bytes"]:,} '
              f'bytes read as data.')
    p += '</p>'
    parts.append(p)
    detail = [f'{bo.get("proven", 0):,} bytes are <b>proven</b> code '
              '(reachable from the vectors'
              + (' or from executed code)' if runs is not None else ')')]
    if bo.get('table'):
        detail.append(f'{bo["table"]:,} are reached through '
                      f'<b>pointer tables</b> that code visibly indexes')
    if bo.get('guess'):
        detail.append(f'{bo["guess"]:,} are <span class="g">heuristic '
                      f'guesses</span>, shown dimmed like this')
    parts.append('<p>' + '; '.join(detail) + '. '
                 f'{s["tables"]} pointer tables '
                 f'({s["table_entries"]} entries) are rendered as '
                 '<code>.word</code> rows.</p>')
    parts.append(
        '<p>Auto-generated names are <code>L_xxxx</code> (code) and '
        '<code>D_xxxx</code> (data). Named labels carry a comment block '
        'with their description and cross-references. Every name is a '
        'link to its definition.</p>')
    for para in extra:
        parts.append(f'<p>{para}</p>')
    for note in notes:
        parts.append(f'<p>{note}</p>')
    parts.append(f'<p><b>Research project.</b> {html.escape(NOTICE)}</p>')
    parts.append('</div>')
    return '\n'.join(parts) + '\n<pre>\n'


# Shown on every generated page and in every JSON listing.
NOTICE = ('This is a research project about annotated assembly: how to '
          'recover and explain the structure of old software. No ROM images '
          'are distributed, and no graphics, audio or other game assets have '
          'been extracted or reconstructed as part of it.')

HTML_HEADER = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8"/>
    <title>@@TITLE@@ — disassembly</title>
    <meta name="viewport" content="width=device-width, initial-scale=1"/>
    <meta name="description" content="Machine-generated 6502 disassembly of @@TITLE@@"/>
    <style>
      body { font-family: ui-monospace, Menlo, Consolas, monospace;
             background: #fafafa; color: #222; margin: 1.5em; }
      h1 { font-family: system-ui, sans-serif; }
      pre { font-size: 13px; line-height: 1.35; white-space: pre; }
      a { color: #1a4fb0; text-decoration: none; }
      a:hover { text-decoration: underline; }
      .preamble { font-family: system-ui, sans-serif; max-width: 60em;
                  background: #fff; border: 1px solid #ddd; padding: 1em 1.5em;
                  border-radius: 6px; }
      .preamble code { background: #f0f0f0; padding: 0 .25em; border-radius: 3px; }
      .l { color: #0a6e0a; font-weight: 600; }
      .l[id^="D_"] { color: #8a4500; }
      .c { color: #6a737d; }
      .c a { color: #4a6fa5; }
      .g { color: #999; }
      .r { color: #7a3e9d; }
      :target { background: #fff3a8; }
    </style>
</head>
<body>
"""


# ---------------------------------------------------------------------------
# CHR ROM the program reads as data
# ---------------------------------------------------------------------------
_OPERAND = {
    'imp': '', 'acc': 'a', 'imm': '#${:02x}', 'zp': '${:02x}', 'zpx': '${:02x},x',
    'zpy': '${:02x},y', 'abs': '${:04x}', 'abx': '${:04x},x', 'aby': '${:04x},y',
    'ind': '(${:04x})', 'inx': '(${:02x},x)', 'iny': '(${:02x}),y', 'rel': '${:04x}'}
CHR_ROWS_MAX = 2048                     # 32 KB of rows at most


def chr_note(log):
    """Preamble sentence for the CHR section, or None."""
    data = getattr(log, 'chr_data', None) if log is not None else None
    code = getattr(log, 'chr_code', None) if log is not None else None
    if not data and not code:
        return None
    parts = []
    if data:
        parts.append(f'reads {len(data):,} bytes of CHR (graphics) ROM as data '
                     'through PPUDATA ($2007)')
    if code:
        parts.append(f'runs {len(code)} block{"s" if len(code) > 1 else ""} of code '
                     'that it copied out of CHR ROM into RAM')
    return ('The program ' + ' and '.join(parts) + '. Those bytes are not part of '
            'the PRG listing; they are shown after it, under <a href="#chr">CHR ROM '
            'used as data</a>.')


def chr_lines(log, chr_rom):
    """Listing lines for CHR ROM the trace saw read as data or run as code."""
    data = getattr(log, 'chr_data', None) if log is not None else None
    code = getattr(log, 'chr_code', None) if log is not None else None
    if not chr_rom or (not data and not code):
        return []
    L = ['', '<span id="chr"></span>; ' + '=' * 70,
         '; CHR ROM used as data. Offsets count from the start of CHR ROM;',
         '; dimmed bytes sit in the same rows but were not seen read.',
         '; ' + '=' * 70]
    blocks = []
    for off, (ram, n) in sorted((code or {}).items()):
        if blocks:
            o0, r0, n0 = blocks[-1]
            if off - o0 == ram - r0 and off <= o0 + n0 + 64:
                blocks[-1] = (o0, r0, max(n0, off + n - o0))   # one copy, run in parts
                continue
        blocks.append((off, ram, n))
    for off, ram, n in blocks:
        L.append('')
        L.append(f'; ---- CHR ${off:05x}-${off + n - 1:05x} (8 KB bank {off >> 13}), '
                 f'copied to RAM ${ram:04x}-${ram + n - 1:04x} and run there ----')
        i = 0
        while i < n:
            op = chr_rom[off + i]
            ent = OPCODES.get(op)
            ln = MODE_LEN[ent[1]] if ent else 1
            if ent is None or i + ln > n:
                L.append(f'{ram + i:04x}: {op:02x}'.ljust(35) + f'.byte   ${op:02x}')
                i += 1
                continue
            b = chr_rom[off + i:off + i + ln]
            mnem, mode = ent
            if mode == 'rel':
                arg = ram + i + 2 + (b[1] - 256 if b[1] & 0x80 else b[1])
            elif ln == 3:
                arg = b[1] | (b[2] << 8)
            elif ln == 2:
                arg = b[1]
            else:
                arg = 0
            text = f'{mnem:<8}{_OPERAND[mode].format(arg)}'.rstrip()
            L.append(f'{ram + i:04x}: {" ".join(f"{x:02x}" for x in b)}'.ljust(35) + text)
            i += ln
    if data:
        rows = sorted({o >> 4 for o in data})
        shown = rows[:CHR_ROWS_MAX]
        prev = None
        for r in shown:
            if prev is None or r != prev + 1:
                lo = r << 4
                L.append('')
                L.append(f'; ---- CHR ${lo:05x} (8 KB bank {lo >> 13}) ----')
            prev = r
            cells = []
            for o in range(r << 4, (r << 4) + 16):
                if o >= len(chr_rom):
                    break
                t = f'${chr_rom[o]:02x}'
                cells.append(t if o in data else f'<span class="g">{t}</span>')
            L.append(f'chr {r << 4:05x}:  .byte   ' + ', '.join(cells))
        if len(rows) > len(shown):
            L.append(f'; ... {len(rows) - len(shown)} more rows not shown')
    return L

HTML_FOOTER = """</pre>
</body>
</html>
"""


def render(rom, dis, out_path, user_labels=None, meta=None, title=None,
           json_path=None):
    labels = dict(RAM_LABELS)
    if user_labels:
        labels.update(user_labels)
    listing = Listing(rom, dis, labels, meta=meta, title=title)
    listing.write(out_path)
    if json_path:
        listing.write_json(json_path)


# Boards this module handles when the PRG is at most 32 KB (nothing to
# switch): NROM, CNROM, CPROM, and the bank-switching boards banked.py
# knows, which with so little PRG behave as fixed.
FIXED_BOARDS = (0, 3, 13, 87, 184, 1, 2, 4, 7, 11, 34, 241, 66, 71, 79, 113, 118, 119, 148, 206, 232)


def supported(rom):
    """Boards whose PRG is fixed in the address space."""
    return rom['mapper'] in FIXED_BOARDS and len(rom['prg']) in (0x4000, 0x8000)


def default_cdl_path(rom_path):
    return os.path.splitext(rom_path)[0] + '.cdl.json'


def load_cdl(path, prg):
    import cdl as cdl_mod            # lazy: cdl.py imports this module
    return cdl_mod.CDL.load(path, prg)


def open_rom(rom_path, cdl_path=None, heuristics=True):
    """Load a ROM and disassemble it, using <rom>.cdl.json when present
    (pass cdl_path=False to ignore it). Returns (rom, Disassembler)."""
    rom = load_ines(rom_path)
    if not supported(rom):
        sys.exit(f'unsupported board: mapper {rom["mapper"]} with '
                 f'{len(rom["prg"]) // 1024} KB PRG (need fixed PRG: '
                 f'mapper 0 or 3, 16 or 32 KB)')
    log = None
    if cdl_path is not False:
        path = cdl_path or default_cdl_path(rom_path)
        if os.path.exists(path):
            log = load_cdl(path, rom['prg'] * (0x8000 // len(rom['prg'])))
            md5 = hashlib.md5(rom['prg']).hexdigest()
            if log.rom_md5 and log.rom_md5 != md5:
                sys.exit(f'{path} was recorded from a different ROM')
        elif cdl_path:
            sys.exit(f'no such execution log: {path}')
    dis = Disassembler(rom['prg'], cdl=log, heuristics=heuristics)
    dis.disassemble()
    return rom, dis


def main():
    ap = argparse.ArgumentParser(
        description='Annotated 6502 disassembler for NROM NES ROMs.')
    ap.add_argument('rom')
    ap.add_argument('-o', '--output', help='default: <rom>.html')
    ap.add_argument('--labels', default='labels.json',
                    help='label overlay (default: labels.json)')
    ap.add_argument('--cdl', help='execution log from cdl.py '
                                  '(default: <rom>.cdl.json if present)')
    ap.add_argument('--no-cdl', action='store_true',
                    help='ignore any execution log; static analysis only')
    ap.add_argument('--no-heuristics', action='store_true',
                    help='only decode code that is proven or table-reached')
    ap.add_argument('--title', help='page title (default: labels _meta.title)')
    ap.add_argument('--json', help='also write the listing as JSON here')
    args = ap.parse_args()

    rom, dis = open_rom(args.rom, False if args.no_cdl else args.cdl,
                        heuristics=not args.no_heuristics)
    s = dis.stats()
    total = len(rom['prg'])
    err = lambda *a: print(*a, file=sys.stderr)
    err(f'loaded: mapper={rom["mapper"]} prg={total} chr={len(rom["chr"])}'
        + (f'  execution log: {len(dis.cdl.runs)} runs' if dis.cdl else
           '  (no execution log)'))
    err(f'code coverage: {s["code_bytes"]}/{total} bytes '
        f'({100 * s["code_bytes"] / total:.1f}%)  '
        + '  '.join(f'{k}={v}' for k, v in sorted(s['by_origin'].items())))
    err(f'pointer tables: {s["tables"]} ({s["table_entries"]} entries)   '
        f'jump targets: {len(dis.jump_targets)}')
    for w in dis.warnings[:10]:
        err('warning:', w)
    user_labels = load_user_labels(args.labels)
    meta = load_meta(args.labels)
    if user_labels:
        err(f'user labels:   {len(user_labels)} from {args.labels}')
    out = args.output or os.path.splitext(args.rom)[0] + '.html'
    title = args.title or meta.get('title') or \
        os.path.splitext(os.path.basename(args.rom))[0]
    render(rom, dis, out, user_labels=user_labels, meta=meta, title=title,
           json_path=args.json)
    err(f'wrote {out}')


if __name__ == '__main__':
    main()
