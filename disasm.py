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

The HTML listing is styled like the doppelheathen SuperMarioBros
disassembly (address, bytes, label, mnemonic, operand, comment) with
hyperlinked names, comment blocks carrying label descriptions and
cross-references, and pointer tables rendered as `.word` rows.
"""

import argparse
import bisect
import hashlib
import html
import json
import os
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
def load_ines(path):
    with open(path, 'rb') as f:
        data = f.read()
    if data[:4] != b'NES\x1a':
        sys.exit('not an iNES file: bad magic')
    prg_banks = data[4]
    chr_banks = data[5]
    flags6 = data[6]
    flags7 = data[7]
    mapper = (flags6 >> 4) | (flags7 & 0xf0)
    has_trainer = bool(flags6 & 0x04)
    prg_size = prg_banks * 16384
    chr_size = chr_banks * 8192
    off = 16 + (512 if has_trainer else 0)
    prg = data[off:off + prg_size]
    chr_rom = data[off + prg_size:off + prg_size + chr_size]
    return {
        'mapper': mapper, 'prg_banks': prg_banks, 'chr_banks': chr_banks,
        'flags6': flags6, 'flags7': flags7, 'header': data[:16],
        'prg': prg, 'chr': chr_rom,
    }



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
            byte tables at `lo` and `hi`).
    """

    def __init__(self, lo, hi, layout, kind, src, origin):
        self.lo = lo
        self.hi = hi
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
        return (self.lo + i, self.hi + i)


class Disassembler:
    def __init__(self, prg, cdl=None, heuristics=True):
        if len(prg) != 0x8000:
            sys.exit(f'expected 32 KB PRG (NROM-256), got {len(prg)}')
        self.prg = prg                          # 32 KB, mapped at $8000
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

    def read_word(self, addr):
        return self.read(addr) | (self.read(addr + 1) << 8)

    def in_prg(self, addr):
        return 0x8000 <= addr <= 0xffff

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
        for vec in (0xfffa, 0xfffc, 0xfffe):
            target = self.read_word(vec)
            if self.in_prg(target):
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
        self._descend(roots)

        # Stage 2: iterate table detection and (optionally) speculation to
        # a fixed point. Tables first — they are backed by code that
        # visibly indexes them — and guesses only when tables run dry.
        for _ in range(64):
            if self._find_tables():
                continue
            if self.heuristics and (self._speculate_pointer_runs()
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
            if self.in_prg(target) and mnemonic not in ('jmp', 'jsr'):
                self.data_xref[target].add(pc)
        elif mode in ('inx', 'iny', 'ind'):
            self.zp_pointers.add(self.operand(pc, mode))

    def _flow(self, pc, mnemonic, mode, length):
        """Return (successor_targets, falls_through, is_call) for an insn."""
        if mode == 'rel':
            return [self.operand(pc, mode)], True, False
        if mnemonic == 'jmp':
            return ([self.read_word(pc + 1)] if mode == 'abs' else []), False, False
        if mnemonic == 'jsr':
            target = self.read_word(pc + 1)
            return [target], target not in self.noreturn, True
        if mnemonic in ('rts', 'rti', 'brk'):
            return [], False, False
        return [], True, False

    def _descend(self, roots, origin=ORIGIN_PROVEN):
        """Follow control flow from `roots`, committing as we go. Used only
        for roots we trust; anomalies stop the path and are recorded."""
        stack = list(reversed(roots))
        while stack:
            pc = stack.pop()
            while True:
                if not self.in_prg(pc):
                    break
                off = pc - 0x8000
                if self.is_code[off]:
                    break
                if self.is_op_byte[off]:
                    self.warnings.append(
                        f'${pc:04x}: control flow enters the middle of an '
                        f'already-decoded instruction')
                    break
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
                if pc + length > 0x10000 or any(
                        self.is_op_byte[off + i] for i in range(1, length)):
                    self.warnings.append(
                        f'${pc:04x}: instruction overlaps already-decoded code')
                    break
                self._commit(pc, mnemonic, mode, length, origin)
                targets, falls, is_call = self._flow(pc, mnemonic, mode, length)
                for t in targets:
                    if self.in_prg(t):
                        self.jump_targets.add(t)
                        self.code_xref[t].add(pc)
                        if is_call:
                            self.call_targets.add(t)
                        stack.append(t)
                if not falls:
                    break
                pc += length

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
        stack = [entry]
        while stack:
            pc = stack.pop()
            prev_call = None       # target of the JSR we just fell out of
            while True:
                if not self.in_prg(pc) or pc >= 0xfffa:
                    return 0
                off = pc - 0x8000
                if self.is_code[off] or pc in local:
                    break
                if self.is_op_byte[off] or pc in local_bytes:
                    return 0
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
                    if (self.is_op_byte[off + i] or self.known_data[off + i]
                            or (pc + i) in local):
                        return 0
                local[pc] = info
                local_bytes.update(range(pc + 1, pc + length))
                targets, falls, is_call = self._flow(pc, mnemonic, mode, length)
                for t in targets:
                    if not self.in_prg(t):
                        return 0       # game code does not jump into RAM/IO
                    edges.append((t, pc, is_call))
                    stack.append(t)
                if not falls:
                    break
                prev_call = targets[0] if is_call else None
                pc += length
        if len(local) < min_insns:
            return 0
        if need_end and not any(self.prg[pc - 0x8000] in TERMINATORS
                                for pc in local):
            return 0               # just slid into existing code: likely data
        if commit:
            self._nr_found |= nr
            for pc, (mnemonic, mode, length) in local.items():
                self._commit(pc, mnemonic, mode, length, origin)
            for t, src, is_call in edges:
                self.jump_targets.add(t)
                self.code_xref[t].add(src)
                if is_call:
                    self.call_targets.add(t)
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

    def _resolve_table(self, lo, hi, layout, kind, limit_hint=None):
        """Walk entries from index 0 until one stops making sense. Returns
        the list of targets (None for a null entry)."""
        delta = 1 if kind == 'rts' else 0
        targets = []
        cdl = self.cdl
        limit = 0xfffa             # a data table ends where its data begins
        for i in range(256):
            a_lo, a_hi = ((lo + 2 * i, lo + 2 * i + 1) if layout == 'words'
                          else (lo + i, hi + i))
            if max(a_lo, a_hi) >= limit:
                break
            if self.is_op_byte[a_lo - 0x8000] or self.is_op_byte[a_hi - 0x8000]:
                break
            if layout == 'split' and i > 0 and (a_lo == hi or a_hi == lo):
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
            # A null entry in a data table only counts if the CPU was
            # actually seen loading it; otherwise it is the end.
            seen = bool(cdl and cdl.data[a_lo - 0x8000] and cdl.data[a_hi - 0x8000])
            if word == 0 or (kind != 'data' and word == 0xffff):
                if kind == 'data' and not seen:
                    break
                targets.append(None)
                continue
            target = (word + delta) & 0xffff
            if not self._entry_ok(target, kind):
                break
            if kind == 'data' and lo < target < limit:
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

    def _install_table(self, lo, hi, layout, kind, src, origin, targets):
        t = Table(lo, hi, layout, kind, src, origin)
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
                if self._try(target, 1, origin=origin):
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
            if not self.is_code[off] or self.prg[off] not in TERMINATORS:
                continue
            nxt = off + MODE_LEN[OPCODES[self.prg[off]][1]]
            if nxt >= 0x8000 or self.is_op_byte[nxt] or self.known_data[nxt]:
                continue
            if self._try(0x8000 + nxt, MIN_FOLLOWER_INSNS, need_end=True):
                changed = True
        return changed

    def _speculate_pointer_runs(self):
        """Look for jump tables nobody indexes in a way we recognise: runs
        of consecutive words in undecoded bytes that all point at clean
        code. Both plain and RTS-trick (address - 1) encodings are tried."""
        changed = False
        off = 0
        while off < 0x8000 - 6:
            if self.is_op_byte[off] or (0x8000 + off) in self.table_at:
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
                    target = (word + delta) & 0xffff
                    if word < 0x8000 or target >= 0xfffa:
                        break
                    toff = target - 0x8000
                    if self.is_code[toff]:
                        if target not in self.call_targets:
                            break
                    elif not self._try(target, MIN_SCAN_INSNS, commit=False):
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
                    executed += MODE_LEN[OPCODES[self.prg[off]][1]]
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


# Column layout (matches the SMB disassembly this was modelled on):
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


class Listing:
    def __init__(self, rom, dis, labels, meta=None, title=None):
        self.rom = rom
        self.dis = dis
        self.labels = dict(labels)
        self.meta = meta or {}
        self.title = title or self.meta.get('title') or 'NES ROM'
        self.lines = []
        self._classify_labels()
        self._index_readers()
        self._index_routines()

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
                    return f'L_{addr:04x}', f'L_{addr:04x}'
                return None, None
            if dis.is_op_byte[off]:
                return None, None
            to = self._table_offset(addr)
            if to is not None:
                base, anchor = self.name_of(to[0])
                if base:
                    return f'{base}+{to[1]}', anchor
            if addr in self.data_labels:
                return f'D_{addr:04x}', f'D_{addr:04x}'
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
        is_routine = (pc in dis.call_targets or user or tables or dispatch)
        if not is_routine:
            return
        self.lines.append('')
        if user and user[1]:
            self._wrapped(user[1])
        if calls:
            self._xref_list('called from', calls)
        if jumps:
            self._xref_list('jumped to from', jumps)
        if tables:
            parts = []
            for t, i in tables[:MAX_XREFS]:
                name, anchor = self.name_of(t.lo)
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

    def emit_data_row(self, pc):
        """Emit up to DATA_PER_ROW plain data bytes starting at pc; rows
        break at labels, tables and code. Returns the byte count."""
        dis = self.dis
        if self._has_data_label(pc):
            self._data_header(pc)
        run = []
        cur = pc
        while (cur < 0xfffa and not dis.is_op_byte[cur - 0x8000]
               and cur not in dis.table_at and len(run) < DATA_PER_ROW):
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
        self.lines.append(line)
        return len(run)

    def emit_vectors(self):
        dis = self.dis
        self.lines.append('')
        for v_addr, (name, desc) in VECTOR_LABELS.items():
            lo = dis.read(v_addr); hi = dis.read(v_addr + 1)
            raw = f'{lo:02x} {hi:02x}'
            vis, disp = self.ref(lo | (hi << 8))
            self.lines.append(
                f'{v_addr:04x}: ' + pad_html(raw, raw, BYTES_W)
                + pad_html(name, f'<span id="{name}" class="l">{name}</span>', LABEL_W)
                + pad_html('.word', '.word', MNEMONIC_W)
                + pad_html(vis, disp, OPERAND_W) + '; ' + desc)

    # -- front matter --------------------------------------------------
    def emit_front_matter(self):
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
        named = sorted(a for a in self.labels if a >= 0x8000)
        if named:
            L.append('')
            L.append(f'; ----- Named ROM locations ({len(named)}) -----')
            for addr in named:
                name = self.labels[addr][0]
                off = addr - 0x8000
                kind = ('code' if dis.is_code[off] else
                        'operand' if dis.is_op_byte[off] else 'data')
                L.append(f'; ${addr:04x}  {kind:<8s}<a href="#{name}">{name}</a>')
        if dis.tables:
            L.append('')
            L.append(f'; ----- Pointer tables ({len(dis.tables)}) -----')
            for lo in sorted(dis.tables):
                t = dis.tables[lo]
                name, anchor = self.name_of(lo)
                note = ' (heuristic)' if t.origin == ORIGIN_GUESS else ''
                L.append(f'; ${lo:04x}  {t.count:3d} x {t.kind:<5s}'
                         f'<a href="#{anchor}">{name}</a>{note}')
        L.append('')

    def preamble(self):
        dis = self.dis
        s = dis.stats()
        bo = s['by_origin']
        total = len(dis.prg)
        title = html.escape(self.title)
        parts = [f'<h1>{title} — disassembly</h1>', '<div class="preamble">']
        p = ('<p><b>Machine-generated disassembly</b> with hand-written '
             'labels layered on top. '
             f'{s["code_bytes"]:,} of {total:,} PRG bytes '
             f'({100 * s["code_bytes"] / total:.1f}%) are decoded as 6502 '
             f'code; the rest is shown as data.')
        if dis.cdl is not None:
            frames = sum(r.get('frames', 0) for r in dis.cdl.runs)
            p += (f' An execution log ({len(dis.cdl.runs)} emulated runs, '
                  f'{frames:,} frames) ran {s["executed_bytes"]:,} of those '
                  f'code bytes directly and saw {s["data_read_bytes"]:,} '
                  f'bytes read as data.')
        p += '</p>'
        parts.append(p)
        detail = [f'{bo.get("proven", 0):,} bytes are <b>proven</b> code '
                  '(reachable from the vectors'
                  + (' or from executed code)' if dis.cdl is not None else ')')]
        if bo.get('table'):
            detail.append(f'{bo["table"]:,} are reached through '
                          f'<b>pointer tables</b> that code visibly indexes')
        if bo.get('guess'):
            detail.append(f'{bo["guess"]:,} are <span class="g">heuristic '
                          f'guesses</span>, shown dimmed like this')
        parts.append('<p>' + '; '.join(detail) + '. '
                     f'{len(dis.tables)} pointer tables '
                     f'({s["table_entries"]} entries) are rendered as '
                     '<code>.word</code> rows.</p>')
        parts.append(
            '<p>Auto-generated names are <code>L_xxxx</code> (code) and '
            '<code>D_xxxx</code> (data). Named labels carry a comment block '
            'with their description and cross-references. Every name is a '
            'link to its definition.</p>')
        for note in self.meta.get('notes', []):
            parts.append(f'<p>{note}</p>')
        parts.append('</div>')
        return '\n'.join(parts) + '\n<pre>\n'

    # -- driver --------------------------------------------------------
    def build(self):
        dis = self.dis
        self.emit_front_matter()
        pc = 0x8000
        while pc < 0xfffa:
            off = pc - 0x8000
            if dis.is_code[off]:
                self.emit_instruction(pc)
                pc += dis.insn(pc)[2]
            elif pc in dis.table_at and (dis.table_at[pc][0].layout == 'split'
                                         or dis.table_at[pc][2] == 'lo'):
                pc += self.emit_table_entry(pc)
            else:
                pc += self.emit_data_row(pc)
        self.emit_vectors()
        return self.lines

    def write(self, out_path):
        lines = self.build()
        title = html.escape(self.title)
        with open(out_path, 'w') as f:
            f.write(HTML_HEADER.replace('@@TITLE@@', title))
            f.write(self.preamble())
            f.write('\n'.join(lines))
            f.write('\n' + HTML_FOOTER)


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
      :target { background: #fff3a8; }
    </style>
</head>
<body>
"""

HTML_FOOTER = """</pre>
</body>
</html>
"""


def render(rom, dis, out_path, user_labels=None, meta=None, title=None):
    labels = dict(RAM_LABELS)
    if user_labels:
        labels.update(user_labels)
    Listing(rom, dis, labels, meta=meta, title=title).write(out_path)


def default_cdl_path(rom_path):
    return os.path.splitext(rom_path)[0] + '.cdl.json'


def load_cdl(path, prg):
    import cdl as cdl_mod            # lazy: cdl.py imports this module
    return cdl_mod.CDL.load(path, prg)


def open_rom(rom_path, cdl_path=None, heuristics=True):
    """Load a ROM and disassemble it, using <rom>.cdl.json when present
    (pass cdl_path=False to ignore it). Returns (rom, Disassembler)."""
    rom = load_ines(rom_path)
    if rom['mapper'] != 0:
        sys.exit(f'this disassembler only supports mapper 0 (got {rom["mapper"]})')
    log = None
    if cdl_path is not False:
        path = cdl_path or default_cdl_path(rom_path)
        if os.path.exists(path):
            log = load_cdl(path, rom['prg'])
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
    render(rom, dis, out, user_labels=user_labels, meta=meta, title=title)
    err(f'wrote {out}')


if __name__ == '__main__':
    main()
