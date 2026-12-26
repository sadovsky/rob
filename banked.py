#!/usr/bin/env python3
"""Disassembly of bank-switched NES ROMs.

disasm.Disassembler works on one 32 KB picture of the CPU's $8000-$ffff.
A bank-switched cartridge has many such pictures, so this module:

  1. cuts the PRG into 8 KB *units* and works out where each one lives
     (its "home" slot) and which other units are always mapped beside it.
     Boards that swap 16 or 32 KB at a time are fixed by design; for MMC1
     and MMC3 the execution log's record of every bank arrangement the
     game used decides, with static rules as the fallback;
  2. disassembles one *view* per distinct arrangement: the units that
     belong together, at their addresses, with every other slot absent.
     Each unit is the responsibility ("home") of exactly one view;
  3. passes entry points that one view finds in a bank it merely borrows
     (typically the fixed bank) to the view responsible for that bank, and
     repeats until nothing new turns up;
  4. renders one listing: a section per bank, names qualified by bank
     (L03_8123) except in the fixed bank (L_c123), links across banks.

Usage:
    python3 banked.py game.nes [-o game.html] [--json game.json]
                      [--cdl game.cdl.json] [--labels labels.json] [--score]
"""

import argparse
import collections
import hashlib
import html
import json
import os
import re
import sys

import cdl as cdl_mod
import disasm
from cdl import BANK32, MMC3_LIKE, BANKED_MAPPERS

PAIRED = (2, cdl_mod.UNROM_LOW, 71, 232, cdl_mod.MMC4, cdl_mod.HC161, cdl_mod.SUNSOFT4, cdl_mod.N715021, cdl_mod.NTD03,
          cdl_mod.RACERMATE) + cdl_mod.MMC1_LIKE + cdl_mod.B74 \
    + cdl_mod.FCG                       # boards that move 16 KB at a time
# Boards listed 32 KB at a time. Action 52's can also show one 16 KB bank
# twice, but neither of the two games on it does.
WHOLE = BANK32 + (cdl_mod.ACTION52, cdl_mod.TXC189)


def supported(rom):
    return rom['mapper'] in BANKED_MAPPERS and len(rom['prg']) > 0x8000 \
        and len(rom['prg']) % 0x4000 == 0


def native_units(mapper):
    """8 KB units per bank as the board numbers them."""
    return 4 if mapper in WHOLE else 2 if mapper in PAIRED else 1


def register_name(mapper, addr, submapper=0):
    """What a write to ROM address addr does on this board (the Taito
    X1-005's registers sit just below the ROM)."""
    if mapper in cdl_mod.X1:
        if addr & 0xff70 != 0x7e70:
            return None
        return (('X1005_Chr0', 'X1005_Chr1', 'X1005_Chr2', 'X1005_Chr3', 'X1005_Chr4', 'X1005_Chr5')
                + ('X1005_Mirroring' if mapper == cdl_mod.X1_005 else None, None) + ('X1005_RamEnable',) * 2 + ('X1005_PrgBank0',) * 2
                + ('X1005_PrgBank1',) * 2 + ('X1005_PrgBank2',) * 2)[addr & 15]
    if mapper == cdl_mod.CALTRON:
        return 'Caltron_ChrBank' if addr >= 0x8000 else \
            'Caltron_GameBank' if 0x6000 <= addr < 0x6800 else None
    if mapper == cdl_mod.MMC3_X2 and 0x6000 <= addr < 0x8000:
        return 'Multicart_Game'
    if mapper == cdl_mod.RUMBLE and addr >= 0x6000:
        return 'ColorDreams_Bank' if addr >= 0x8000 else 'Rumble_Game'
    if mapper == cdl_mod.PCI556:
        return 'BitCorp_Banks' if 0x7000 <= addr < 0x8000 else None
    if mapper == cdl_mod.JF11:
        return 'JF11_Banks' if 0x6000 <= addr < 0x8000 else None
    if mapper == cdl_mod.TC112:
        return ('TC112_Chr0', 'TC112_Chr1000', 'TC112_Chr1800', 'TC112_PrgBank')[addr & 7] \
            if 0x6000 <= addr < 0x8000 and addr & 7 < 4 else None
    if mapper == cdl_mod.TXC189 and 0x4100 <= addr < 0x8000:
        return 'TXC_PrgBank'
    if mapper in cdl_mod.TXC and 0x4100 <= addr:
        if addr >= 0x8000:
            return 'TXC_Output'
        if addr & 0xe200 == 0x4200 and mapper == cdl_mod.TXC36:
            return 'TXC_ChrBank'
        return ('TXC_Load', 'TXC_Invert', 'TXC_Value', 'TXC_Count')[addr & 3] if addr & 0xe100 == 0x4100 else None
    if addr < 0x8000:
        return None
    if mapper == cdl_mod.MAXI15:            # reads count too: see load_name
        return 'Maxi15_Game' if 0xff80 <= addr < 0xffa0 else \
            'Maxi15_Lockout' if 0xffc0 <= addr < 0xffe0 else \
            'Maxi15_Banks' if 0xffe8 <= addr < 0xfff8 else None
    if mapper == cdl_mod.ACTION52:
        return 'Action52_Banks'
    if mapper == cdl_mod.N715021:
        return 'SuperGun_Banks'
    if mapper == cdl_mod.RACERMATE:
        return 'Racer_Irq' if addr >= 0xc000 else 'Racer_Banks'
    if mapper == cdl_mod.NTD03:
        return 'Asder_Banks'
    if mapper == cdl_mod.NWC:
        return ('MMC1_Control', 'NWC_TimerAndBank', 'MMC1_ChrBank1',
                'MMC1_PrgBank')[(addr >> 13) & 3]
    if mapper == cdl_mod.SUNSOFT4:
        return ('Sunsoft4_Chr0', 'Sunsoft4_Chr1', 'Sunsoft4_Chr2', 'Sunsoft4_Chr3',
                'Sunsoft4_Nametable0', 'Sunsoft4_Nametable1', 'Sunsoft4_Mirroring',
                'Sunsoft4_PrgBank')[(addr >> 12) - 8]
    if mapper in (76, cdl_mod.N108_NT):
        return ('N108_BankSelect', 'N108_BankData')[addr & 1] if addr < 0xa000 else None
    if mapper == cdl_mod.VRC1:
        return ('VRC1_PrgBank0', 'VRC1_Control', 'VRC1_PrgBank1', None, 'VRC1_PrgBank2', None,
                'VRC1_Chr0', 'VRC1_Chr1')[(addr >> 12) - 8]
    if mapper == cdl_mod.HC161:
        return 'HC161_Bank'
    if mapper in cdl_mod.B74:
        return 'Bandai74_Bank'
    if mapper in cdl_mod.RAMBO1:
        return ('RAMBO1_BankSelect', 'RAMBO1_BankData', 'RAMBO1_Mirroring', None,
                'RAMBO1_IrqLatch', 'RAMBO1_IrqMode', 'RAMBO1_IrqDisable',
                'RAMBO1_IrqEnable')[((addr >> 12) & 6) | (addr & 1)]
    if mapper in MMC3_LIKE:
        return ('MMC3_BankSelect', 'MMC3_BankData', 'MMC3_Mirroring',
                'MMC3_RamProtect', 'MMC3_IrqLatch', 'MMC3_IrqReload',
                'MMC3_IrqDisable', 'MMC3_IrqEnable')[((addr >> 12) & 6) | (addr & 1)]
    if mapper == 1:
        return ('MMC1_Control', 'MMC1_ChrBank0', 'MMC1_ChrBank1',
                'MMC1_PrgBank')[(addr >> 13) & 3]
    if mapper == 71:
        return 'Camerica_PrgBank' if addr >= 0xc000 else 'Camerica_Mirroring'
    if mapper == 232:
        return 'Quattro_PrgBank' if addr >= 0xc000 else 'Quattro_Block'
    if mapper in cdl_mod.CHR_LATCH:
        # (MMC5's registers sit at $5000-$5fff, not under the ROM.)
        return ('MMC2_' if mapper == cdl_mod.MMC2 else 'MMC4_') + (
            'PrgBank', 'Chr0FD', 'Chr0FE', 'Chr1FD', 'Chr1FE', 'Mirroring')[(addr >> 12) - 0xa] \
            if addr >= 0xa000 else None
    if mapper == cdl_mod.FME7:
        return ('FME7_Command', 'FME7_Data', 'S5B_Address', 'S5B_Data')[(addr >> 13) & 3]
    if mapper in cdl_mod.NAMCO:
        i = (addr - 0x8000) >> 11
        n163 = mapper == cdl_mod.N163
        if i < 8:
            return f'Namco_Chr{i}'
        if i < 12:
            return f'N163_Nametable{i - 8}' if n163 else 'N175_RamEnable' if i == 8 else None
        return ('Namco_PrgBank0', 'Namco_PrgBank1', 'Namco_PrgBank2',
                'N163_RamAddress' if n163 else None)[i - 12]
    if mapper in cdl_mod.FCG:
        i = addr & 15
        if i < 8:
            return ('FCG_OuterPrgBank' if mapper == cdl_mod.LZ_RAM else f'FCG_Chr{i}')
        return ('FCG_PrgBank', 'FCG_Mirroring', 'FCG_IrqControl', 'FCG_IrqLo', 'FCG_IrqHi',
                'FCG_RamEnable' if mapper == cdl_mod.LZ_RAM else 'FCG_Eeprom', None, None)[i - 8]
    if mapper == cdl_mod.H3001:
        i, block = addr & 7, addr >> 12
        if block == 0xb:
            return f'H3001_Chr{i}'
        if block == 9:
            return {0: 'H3001_PrgMode', 1: 'H3001_Mirroring', 3: 'H3001_IrqEnable', 4: 'H3001_IrqReload',
                    5: 'H3001_IrqLatchHi', 6: 'H3001_IrqLatchLo'}.get(i)
        return {8: 'H3001_PrgBank0', 0xa: 'H3001_PrgBank1'}.get(block)
    if mapper == cdl_mod.TC0190:
        # (bit 6 of the first is the mirroring)
        return ('TC0190_PrgBank0', 'TC0190_PrgBank1', 'TC0190_Chr0', 'TC0190_Chr1', 'TC0190_Chr2',
                'TC0190_Chr3', 'TC0190_Chr4', 'TC0190_Chr5')[addr & 3 | addr >> 11 & 4] \
            if addr < 0xc000 else None
    if mapper == cdl_mod.VRC7:
        a = cdl_mod.vrc7_register(submapper, addr)
        reg, low = (a >> 12) - 8, a & 3
        if 2 <= reg <= 5:
            return f'VRC7_Chr{2 * (reg - 2) + low}'
        return 'VRC7_' + {0: ('PrgBank0', 'PrgBank1'), 1: ('PrgBank2', 'SoundAddress', None, 'SoundData'),
                          6: ('Control', 'IrqLatch'), 7: ('IrqControl', 'IrqAck')}[reg][low]
    if mapper in cdl_mod.VRC:
        a = cdl_mod.vrc_register(mapper, submapper, addr)
        reg, low = (a >> 12) - 8, a & 3
        if mapper in cdl_mod.VRC6:
            name = (('PrgBank16',) * 4, ('Pulse1Ctrl', 'Pulse1FreqLo', 'Pulse1FreqHi', 'SoundHalt'),
                    ('Pulse2Ctrl', 'Pulse2FreqLo', 'Pulse2FreqHi', None),
                    ('SawRate', 'SawFreqLo', 'SawFreqHi', 'Mirroring'), ('PrgBank8',) * 4,
                    ('Chr0', 'Chr1', 'Chr2', 'Chr3'), ('Chr4', 'Chr5', 'Chr6', 'Chr7'),
                    ('IrqLatch', 'IrqControl', 'IrqAck', None))[reg][low]
            return name and 'VRC6_' + name
        # VRC2 and VRC4 share mapper numbers; only VRC4 has the PRG mode and IRQ.
        if 3 <= reg <= 6:
            return f'VRC_Chr{2 * (reg - 3) + (low >> 1)}{"Hi" if low & 1 else "Lo"}'
        if reg in (0, 2):
            return 'VRC_PrgBank1' if reg else 'VRC_PrgBank0'
        vrc2 = mapper == 22 or submapper == 3
        if reg == 1:
            return 'VRC_Mirroring' if low < 2 or vrc2 else 'VRC4_PrgMode'
        return None if vrc2 else ('VRC4_IrqLatchLo', 'VRC4_IrqLatchHi',
                                  'VRC4_IrqControl', 'VRC4_IrqAck')[low]
    return {2: 'UxROM_PrgBank', cdl_mod.UNROM_LOW: 'UxROM_PrgBank', 7: 'AxROM_Bank', 11: 'ColorDreams_Bank', 144: 'ColorDreams_Bank',
            148: 'SA008A_Bank',
            66: 'GxROM_Bank', 34: 'BNROM_PrgBank', 241: 'BNROM_PrgBank'}.get(mapper)


class View:
    def __init__(self, units, prg):
        self.units = tuple(units)
        self.home = [False] * 4
        self.present = [u is not None for u in units]
        self.image = b''.join(
            prg[u << 13:(u + 1) << 13] if u is not None else bytes(0x2000)
            for u in units)
        self.dis = None
        self.listing = None
        self.dirty = True

    def off(self, addr):
        """ROM offset of a CPU address in this view, or None."""
        u = self.units[(addr >> 13) & 3] if addr >= 0x8000 else None
        return None if u is None else (u << 13) | (addr & 0x1fff)


# ---------------------------------------------------------------------
# Planning: which units go together
# ---------------------------------------------------------------------
def _self_reference_slot(prg, u, strong=False, nslots=2):
    """Guess an MMC3 unit's address from the absolute JSR/JMP operands
    inside it: code mostly calls routines in its own bank. `nslots` is
    how many slots from $8000 up the unit could sit in (MMC5: 3 or 4)."""
    chunk = prg[u << 13:(u + 1) << 13]
    votes = [0] * nslots
    top = 0x80 + nslots * 0x20
    for i in range(len(chunk) - 2):
        if chunk[i] in (0x20, 0x4c):
            hi = chunk[i + 2]
            if 0x80 <= hi < top:
                votes[(hi - 0x80) >> 5] += 1
    best = max(votes)
    if strong:              # only a clear majority counts, else None
        rest = sorted(votes)[-2]
        return votes.index(best) if best >= 20 and best >= 2 * rest else None
    if votes.count(best) > 1:
        return u % nslots
    return votes.index(best)


def _self_reference_votes(prg, u):
    """How far the $8000 and $a000 self-reference votes of unit u
    differ (0 or 1 on sample or graphics data: no say)."""
    chunk = prg[u << 13:(u + 1) << 13]
    votes = [0, 0]
    for i in range(len(chunk) - 2):
        if chunk[i] in (0x20, 0x4c) and 0x80 <= chunk[i + 2] < 0xc0:
            votes[(chunk[i + 2] - 0x80) >> 5] += 1
    return abs(votes[0] - votes[1])


def mmc5_fixed_last(log, n8):
    """Does this MMC5 game leave its last 8 KB bank at $e000 and put
    nothing else there? The board does not force it; the log tells."""
    maps = log.maps if log is not None else {}
    return all(m[3] == n8 - 1 for m in maps)


# Instructions after which a whole-bank board may be running another bank:
# stores (the bank register is a ROM address) and calls.
_SWITCHERS = frozenset((0x8d, 0x8e, 0x8c, 0x9d, 0x99, 0x81, 0x91, 0x20))


def bank_slots(labels_path):
    """A labels file's `_meta.bank_slots`, {"0a": "a000", ...} (8 KB unit
    in hex: address of its slot), as {unit: slot}."""
    if not labels_path or not os.path.exists(labels_path):
        return None
    with open(labels_path) as f:
        bs = json.load(f).get('_meta', {}).get('bank_slots')
    if not bs:
        return None
    out = {}
    for u, a in bs.items():
        a = int(a, 16)
        if a not in (0x8000, 0xa000, 0xc000, 0xe000):
            sys.exit(f'_meta.bank_slots: {a:#x} is not a slot address')
        out[int(u, 16)] = (a - 0x8000) >> 13
    return out


def plan(rom, log=None, slots=None):
    """Return the list of Views for a ROM. `slots` maps an 8 KB unit to
    the slot (0-3: $8000-$e000) it is known to run in, for a bank whose
    home the log and its own code cannot show (a labels file's
    `_meta.bank_slots`)."""
    mapper, prg = rom['mapper'], rom['prg']
    n8 = len(prg) >> 13
    wanted = collections.OrderedDict()        # units tuple -> home slots

    def add(units, slots):
        wanted.setdefault(tuple(units), set()).update(slots)

    if mapper in WHOLE:
        for b in range(0, n8, 4):
            add((b, b + 1, b + 2, b + 3), (0, 1, 2, 3))
    elif mapper == cdl_mod.NTD03:
        # A game of 16 KB or less sees its bank twice; its vectors point
        # into the upper copy unless the log says it ran in the lower one.
        maps = log.maps if log is not None else {}
        for b in range(0, n8, 4):
            single = any(u[0] is not None and u[0] >> 2 == b >> 2 and u[0] == u[2]
                         and em | rm for u, (em, rm) in maps.items())
            if not single:
                add((b, b + 1, b + 2, b + 3), (0, 1, 2, 3))
                continue
            for h in (b, b + 2):
                low = high = 0
                for u, (em, _rm) in maps.items():
                    if u[0] == h == u[2]:
                        low |= em & 3
                        high |= em & 12
                add((h, h + 1, h, h + 1), (0, 1) if low and not high else (2, 3))
    elif mapper in (2, 71, cdl_mod.MMC4, cdl_mod.HC161, cdl_mod.SUNSOFT4, 16, 157, 159, cdl_mod.N715021, cdl_mod.RACERMATE) + cdl_mod.B74:
        for b in range(0, n8 - 2, 2):
            add((b, b + 1, n8 - 2, n8 - 1), (0, 1))
        add((None, None, n8 - 2, n8 - 1), (2, 3))
    elif mapper == cdl_mod.UNROM_LOW:       # the first bank fixed below the others
        for b in range(2, n8, 2):
            add((0, 1, b, b + 1), (2, 3))
        add((0, 1, None, None), (0, 1))
    elif mapper == cdl_mod.NWC:
        # Chip 1 in 32 KB banks; chip 2 as an MMC1 has it, last 16 KB fixed.
        for b in range(0, 16, 4):
            add((b, b + 1, b + 2, b + 3), (0, 1, 2, 3))
        for b in range(16, n8 - 2, 2):
            add((b, b + 1, n8 - 2, n8 - 1), (0, 1))
        add((None, None, n8 - 2, n8 - 1), (2, 3))
    elif mapper == 232:
        for blk in range(0, n8, 8):
            last = blk + 6
            for b in range(blk, last, 2):
                add((b, b + 1, last, last + 1), (0, 1))
            add((None, None, last, last + 1), (2, 3))
    elif mapper in (cdl_mod.MMC2, cdl_mod.TC112):
        for b in range(n8 - 3):
            add((b, n8 - 3, n8 - 2, n8 - 1), (0,))
        add((None, n8 - 3, n8 - 2, n8 - 1), (1, 2, 3))
    else:
        maps = log.maps if log is not None else {}
        mmc1 = mapper in (1, cdl_mod.LZ_RAM)    # 16 KB banks, 512 KB in two halves
        big = mmc1 and len(prg) > 0x40000
        # MMC5 can put any bank anywhere: only a last bank the game never
        # moves counts as fixed, and the others may live in any slot below.
        m5 = mapper == cdl_mod.MMC5
        m5_fixed = m5 and mmc5_fixed_last(log, n8)
        f7 = mapper == cdl_mod.FME7             # $8000, $a000 and $c000 switch
        v6 = mapper in cdl_mod.VRC6             # as FME-7, $8000-$bfff in one piece
        f7 = f7 or v6 or mapper in cdl_mod.NAMCO + cdl_mod.PRG8X3 + (cdl_mod.VRC7,)
        m5_slots = (3 if m5_fixed else 4) if m5 else 3 if f7 else 2

        # The MMC3 multicart has two games of 16 units, each with its own
        # fixed banks: game_end(u) is the last unit of the game u belongs to.
        def game_end(u):
            return u | 15 if mapper == cdl_mod.MMC3_X2 else n8 - 1

        # MMC3 (and VRC4, H3001) has two PRG modes: the second-last bank fixed at $c000 (mode
        # 0, usual) or at $8000 (mode 1). A game that runs it at $8000 is
        # in mode 1, and then $c000 is a switchable slot.
        mode1 = False
        if not m5 and not f7 and not mmc1:
            at = [0, 0]
            for units, (em, rm) in maps.items():
                for i, s in enumerate((0, 2)):
                    if units[s] == game_end(units[s]) - 1 and ((em | rm) >> s) & 1:
                        at[i] += 1
            mode1 = at[0] > at[1]

        def fixed_slot(u):
            """Slot a unit sits in by the board's design, or None."""
            if mapper in cdl_mod.RAMBO1 or f7:  # only $e000 is fixed
                return 3 if u == n8 - 1 else None
            if mode1:
                return {game_end(u) - 1: 0, game_end(u): 3}.get(u)
            if mmc1:
                if u >= n8 - 2 or (big and u in (30, 31)):
                    return 2 + (u & 1)
                return None
            if m5:
                return 3 if m5_fixed and u == n8 - 1 else None
            return 2 + (u - (game_end(u) - 1)) if u >= game_end(u) - 1 else None

        def static_home(u):
            f = fixed_slot(u)
            if f is not None:
                return f
            if mode1:
                # $a000 and $c000 switch: vote between them, $a000 on a tie
                chunk = prg[u << 13:(u + 1) << 13]
                v = [0, 0]
                for i in range(len(chunk) - 2):
                    if chunk[i] in (0x20, 0x4c) and 0xa0 <= chunk[i + 2] < 0xe0:
                        v[(chunk[i + 2] - 0xa0) >> 5] += 1
                return 2 if v[1] > v[0] else 1
            s = u & 1 if mmc1 else _self_reference_slot(prg, u, nslots=m5_slots)
            return u & 1 if v6 and s < 2 else s

        def static_mate(u, s, t):
            """Unit expected in slot t while u sits in slot s."""
            if mmc1:
                if (s ^ t) == 1:
                    return u ^ 1                 # other half of the 16 KB bank
                if s < 2:
                    last = 30 if (big and u < 32) else n8 - 2
                    return last + (t & 1)
                return None
            if m5:
                return n8 - 1 if m5_fixed and t == 3 and s != t else None
            if v6 and s < 2 and t < 2:
                return u ^ 1                     # other half of the 16 KB bank
            if f7:
                return n8 - 1 if t == 3 and s != t else None
            if mode1:
                return {0: game_end(u) - 1, 3: game_end(u)}.get(t) if s != t else None
            if t >= 2 and s != t:
                return game_end(u) - 1 + (t - 2)
            return None

        score = collections.defaultdict(lambda: [0, 0, 0, 0])
        for units, (em, rm) in maps.items():
            for s in range(4):
                if (em >> s) & 1:
                    score[units[s]][s] += 4
                if (rm >> s) & 1:
                    score[units[s]][s] += 1
        # A bank run in more than one slot: home is where most of its code
        # ran (the rest is listed at its own address; see Analysis._split).
        ran_in = {}
        if log is not None and getattr(log, 'code_slot', None):
            split = log.split_units()
            for o, m in log.code_slot.items():
                if (o >> 13) in split and log.code[o] and not m & (m - 1):
                    c = ran_in.setdefault(o >> 13, [0, 0, 0, 0])
                    c[m.bit_length() - 1] += 1
        # A bank the log never saw mapped, with no clear self-reference
        # (sample or graphics data votes at random), goes where most of
        # the game's switchable banks the log did see live.
        usual = None
        if maps and (mapper in cdl_mod.MMC3_LIKE + cdl_mod.VRC24 + (cdl_mod.H3001, cdl_mod.TC0190) or f7):
            homes = collections.Counter()
            paired = 0
            for u, sc in score.items():
                if u is not None and fixed_slot(u) is None and max(sc):
                    h = sc.index(max(sc))
                    homes[h] += 1
                    paired += h == (u & 1)
            if homes:
                n = sum(homes.values())
                # banks switched as 16 KB pairs: even at $8000, odd at $a000
                usual = 'pair' if paired >= 0.8 * n and homes[0] and homes[1] \
                    else homes.most_common(1)[0][0]
        for u in range(n8):
            sc = score.get(u)
            s = sc.index(max(sc)) if sc and max(sc) else static_home(u)
            if (not sc or not max(sc)) and usual is not None and fixed_slot(u) is None \
                    and _self_reference_votes(prg, u) <= 2:
                s = u & 1 if usual == 'pair' else usual
            if u in ran_in and fixed_slot(u) is None:
                # Where most of its code is linked: its own absolute calls
                # and jumps into itself, among the slots it ran in (the
                # log's slot record covers only some of the runs).
                cand = [k for k in range(4) if ran_in[u][k]]
                votes = dict.fromkeys(cand, 0)
                for o in range(u << 13, (u + 1) * 0x2000 - 2):
                    if log.code[o] and prg[o] in (0x20, 0x4c):
                        k = (prg[o + 2] - 0x80) >> 5
                        if k in votes:
                            votes[k] += 1
                top = max(votes.values())
                if top and list(votes.values()).count(top) == 1:
                    s = max(cand, key=votes.get)
                elif s not in cand:
                    s = max(cand, key=lambda k: ran_in[u][k])
            if sc and 0 < max(sc) < 4 and not mmc1 and fixed_slot(u) is None \
                    and not (usual == 'pair' and s == (u & 1)) and not mode1:
                # (in MMC3 mode 1 the vote's $8000/$a000 are not the
                # switchable pair, $a000/$c000: it has no say)
                # (with 16 KB pairs its calls into the partner half look
                # like self-references: the log's slot stands)
                # Only ever read there, never run: a bank whose code is
                # plainly linked for the other slot (a stage's data bank
                # that also holds code) keeps its code address.
                g = _self_reference_slot(prg, u, strong=True, nslots=m5_slots)
                if g is not None:
                    s = g
            if slots and u in slots:
                s = slots[u]
            units = [None] * 4
            units[s] = u
            for t in range(4):
                if t == s:
                    continue
                seen = {m[t] for m, (em, rm) in maps.items()
                        if m[s] == u and ((em | rm) >> s) & 1}
                mate = static_mate(u, s, t)
                if len(seen) == 1:
                    units[t] = seen.pop()
                elif not seen:
                    units[t] = mate
                elif mate in seen and fixed_slot(mate) == t:
                    # The bank the board fixes there, plus stray ones such
                    # as the power-on arrangement before the game first
                    # sets the mapper: the fixed bank is the one meant.
                    units[t] = mate
                if units[t] == u:
                    units[t] = None
            add(units, (s,))
    views = []
    for units, slots in wanted.items():
        v = View(units, prg)
        for s in slots:
            v.home[s] = True
        if mapper == cdl_mod.UNROM_LOW and units[3] is None:
            # The fixed bank holds the code the vectors point to, but each
            # switched bank has its own copy of them: named from the last.
            v.image = v.image[:-6] + prg[-6:]
        views.append(v)
    return views


# ---------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------
class Analysis:
    """All views of one ROM, disassembled to a fixed point."""

    def __init__(self, rom, log=None, heuristics=True, progress=None, slots=None):
        self.rom = rom
        self.log = log
        self.prg = rom['prg']
        self.mapper = rom['mapper']
        self.n8 = len(self.prg) >> 13
        self.native = native_units(self.mapper)
        self.views = plan(rom, log, slots)
        self.owner = {}                     # unit -> (view, slot)
        for v in self.views:
            for s in range(4):
                if v.home[s]:
                    self.owner[v.units[s]] = (v, s)
        # Units part of whose code ran at another address: that part is
        # listed at the address it ran at, from a view with the unit there.
        self.zones = {}                     # unit -> [(lo, hi, view, slot)], offsets in unit
        if log is not None and getattr(log, 'code_slot', None):
            for u in sorted(log.split_units()):
                if u in self.owner:
                    self._split(u)
        pool = collections.defaultdict(dict)   # unit -> {offset in unit: (origin, is_call)}
        soft = self.mapper in WHOLE
        for rnd in range(4):
            todo = [v for v in self.views if v.dirty]
            if not todo:
                break
            for n, v in enumerate(todo):
                seeds = {}
                for s, u in enumerate(v.units):
                    if u is not None:
                        base = 0x8000 + (s << 13)
                        for o, val in pool[u].items():
                            if u in self.zones and self.owner_of((u << 13) | o)[1] != s:
                                continue    # that part of the bank runs elsewhere
                            seeds[base + o] = val
                view_log = log.view(v.units, v.image) if log is not None else None
                if view_log is not None:
                    for s, u in enumerate(v.units):
                        for lo, hi, _zv, zs in self.zones.get(u, ()):
                            if zs != s:     # that stretch runs at another address
                                w = s << 13
                                view_log.code[w + lo:w + hi] = bytes(hi - lo)
                    if self.zones:
                        def away(a):
                            o = v.off(a)
                            return (o is not None and (o >> 13) in self.zones
                                    and self.owner_of(o)[1] != (a >> 13) & 3)
                        for tab in (view_log.indirect, view_log.readers):
                            for a in [a for a in tab if away(a)]:
                                del tab[a]
                if view_log is not None and soft:
                    view_log.switch_out, view_log.away = self._switches(v)
                if view_log is not None and view_log.ram_run:
                    # code run from RAM still reaches the fixed banks
                    view_log.ram_fixed = {s for s, u in enumerate(v.units)
                                          if u is not None and self.plain(u)}
                v.dis = disasm.Disassembler(
                    v.image, cdl=view_log, heuristics=heuristics,
                    present=v.present, home=v.home, seeds=seeds,
                    soft_vectors=soft,
                    joined=[None not in (a, b) and b == a + 1
                            for a, b in zip(v.units, v.units[1:] + (None,))])
                v.dis.disassemble()
                v.dirty = False
                if progress:
                    progress(rnd, n + 1, len(todo))
            for v in todo:
                d = v.dis
                for t in d.jump_targets:
                    if not d.in_prg(t) or not d.is_code[t - 0x8000]:
                        continue
                    if self._elsewhere(v, t) or self._inside_run(v, t):
                        continue
                    s = (t >> 13) & 3
                    u = v.units[s]
                    if u in self.zones and self.owner_of((u << 13) | (t & 0x1fff))[1] != s:
                        continue            # found at an address that part does not run at
                    if getattr(v, 'part_of', None) not in (None, u):
                        continue            # a split bank's extra view speaks only for it
                    if not v.home[s] and not (log is not None and log.code[(u << 13) | (t & 0x1fff)]):
                        srcs = d.code_xref.get(t, ())
                        if srcs and all(not v.home[(x >> 13) & 3] and (x >> 13) != (t >> 13)
                                        for x in srcs):
                            # borrowed to borrowed, never run: the bank's own
                            # view would only speculate on it (disasm's
                            # untrusted edge); so do not hand it over as proven
                            continue
                    val = (d.origin[t - 0x8000], t in d.call_targets)
                    old = pool[u].get(t & 0x1fff)
                    if old is None or val[0] < old[0] or (val[1] and not old[1]):
                        if old is not None:
                            val = (min(val[0], old[0]), val[1] or old[1])
                        pool[u][t & 0x1fff] = val
                        ov = self.owner_of((u << 13) | (t & 0x1fff))[0] if u in self.owner else v
                        if ov is not v:
                            ov.dirty = True
        # Cross-bank references, for the listing.
        self.xcallers = collections.defaultdict(set)   # ROM offset -> {ROM offsets}
        self.xdata = set()                             # ROM offsets
        calls = getattr(log, 'calls', None) or {}
        for v in self.views:
            d = v.dis
            for t, srcs in d.code_xref.items():
                to = v.off(t)
                if to is None or not d.is_code[t - 0x8000]:
                    continue
                # A call into a switchable slot is seen once per bank that
                # can sit there; where the log saw the call made, keep it
                # only in the banks it actually reached.
                drop = {src for src in srcs if (src >> 13) != (t >> 13)
                        and calls.get(v.off(src)) and to not in calls[v.off(src)]}
                if drop:
                    srcs -= drop
                for src in srcs:
                    so = v.off(src)
                    if so is not None and (so >> 13) != (to >> 13):
                        self.xcallers[to].add(so)
            for t, srcs in d.data_xref.items():
                to = v.off(t)
                if to is not None and any(
                        (v.off(src) or 0) >> 13 != to >> 13 for src in srcs):
                    self.xdata.add(to)

    def _elsewhere(self, v, t):
        """True when every call or jump this view saw into t comes from
        another slot and the execution log saw each of those calls land in
        a different bank: t is this bank's address only by coincidence."""
        calls = getattr(self.log, 'calls', None)
        srcs = v.dis.code_xref.get(t)
        if not calls or not srcs:
            return False
        to = v.off(t)
        for src in srcs:
            so = v.off(src)
            if (src >> 13) == (t >> 13) or so is None or not calls.get(so) \
                    or to in calls[so]:
                return False
        return True

    def _inside_run(self, v, t):
        """True when t is reached only from other slots and falls inside
        an instruction the execution log saw run in the bank this view has
        at t: the jump was meant for another bank (one switched in just
        before it, on a path the log never took)."""
        code = getattr(self.log, 'code', None)
        srcs = v.dis.code_xref.get(t)
        to = v.off(t)
        if code is None or not srcs or to is None or code[to]:
            return False
        if any((src >> 13) == (t >> 13) for src in srcs):
            return False
        lo = to & ~0x1fff
        for k in range(1, 3):
            o = to - k
            if o >= lo and code[o] and cdl_mod._op_len(self.prg[o]) > k:
                return True
        return False

    def _split(self, u):
        """Give the stretches of unit u whose code ran only in another
        slot to a view that has u in that slot."""
        hv, hs = self.owner[u]
        cs, code, prg = self.log.code_slot, self.log.code, self.prg
        ops = [(o & 0x1fff, cs.get(o, 0)) for o in range(u << 13, (u + 1) << 13)
               if code[o]]
        runs = []                           # [lo, hi, slot]
        for i, m in ops:
            if not m:                       # run before slots were logged: no say
                continue
            t = m.bit_length() - 1 if not m & (m - 1) else None
            end = i + cdl_mod._op_len(prg[(u << 13) + i])
            if t is None or t == hs:
                runs.append([i, end, None])     # (ends any run elsewhere)
                continue
            if runs and runs[-1][2] == t:   # no code seen run elsewhere between
                runs[-1][1] = end
            else:
                runs.append([i, end, t])
        away = [r for r in runs if r[2] is not None]
        if not away:
            return
        maps = self.log.maps
        views = {}
        for t in sorted({r[2] for r in away}):
            units = [None] * 4
            units[t] = u
            for r in range(4):
                if r == t:
                    continue
                seen = {m[r] for m, (em, rm) in maps.items()
                        if m[t] == u and (em >> t) & 1}
                if len(seen) == 1:
                    units[r] = seen.pop()
                elif r >= 2 and self.n8 - 4 + r in seen:
                    units[r] = self.n8 - 4 + r
                if units[r] == u:
                    units[r] = None
            v = View(units, prg)
            v.home[t] = True
            v.part_of = u
            self.views.append(v)
            views[t] = v
        zones, at = [], 0
        for lo, hi, t in away:
            lo, hi = max(lo, at), min(hi, 0x2000)
            if lo > at:
                zones.append((at, lo, hv, hs))
            zones.append((lo, hi, views[t], t))
            at = hi
        if at < 0x2000:
            zones.append((at, 0x2000, hv, hs))
        self.zones[u] = zones

    def zones_of(self, u):
        """[(lo, hi, view, slot)] covering unit u, offsets in the unit."""
        z = self.zones.get(u)
        if z:
            return z
        v, s = self.owner[u]
        return [(0, 0x2000, v, s)]

    def _switches(self, v):
        """A whole-bank switch takes effect at once. Where a store or a
        call ran in one of v's banks but the instruction after it ran only
        at the same address in another bank, the CPU went on in that bank
        (a bank write, or a routine that makes one). If the bytes there
        differ, flow stops (-> switch_out); if they are the same code,
        decoding goes on, but a call or jump in that stretch that ran in
        the other bank and whose target differs between the two is not
        followed here (-> away: pc -> whether it falls through)."""
        out, away = set(), {}
        log, prg, code = self.log, self.prg, self.log.code
        n32 = len(prg) >> 15
        for s, u in enumerate(v.units):
            if u is None:
                continue
            for o in range(u << 13, (u + 1) << 13):
                if not code[o] or prg[o] not in _SWITCHERS:
                    continue
                nx = o + disasm.MODE_LEN[disasm.OPCODES[prg[o]][1]]
                if nx >> 13 != u or code[nx]:
                    continue
                here = o >> 15
                went = [k for k in range(n32) if k != here and code[(k << 15) | (nx & 0x7fff)]]
                if not went:
                    continue
                k = went[0] << 15
                if prg[nx:nx + 3] != prg[k | (nx & 0x7fff):(k | (nx & 0x7fff)) + 3]:
                    out.add(0x8000 + (s << 13) + (o & 0x1fff))
                    continue
                # Follow what ran in the other bank on through code that is
                # the same here (straight on and along branches); a call or
                # jump there whose target differs between the two, and that
                # never ran from this bank, is not followed here.
                todo, seen = [nx & 0x7fff], set()
                while todo and len(seen) < 4096:
                    q = todo.pop()
                    if q in seen:
                        continue
                    seen.add(q)
                    a, kq = (here << 15) | q, k | q
                    ent = disasm.OPCODES.get(prg[kq])
                    if not code[kq] or ent is None:
                        continue
                    ln = disasm.MODE_LEN[ent[1]]
                    if q + ln > 0x8000 or prg[a:a + ln] != prg[kq:kq + ln]:
                        continue
                    op = prg[kq]
                    if op in (0x20, 0x4c):
                        t = (prg[kq + 1] | (prg[kq + 2] << 8)) & 0x7fff
                        if prg[(here << 15) | t:((here << 15) | t) + 3] == prg[k | t:(k | t) + 3]:
                            pass            # the same routine in both (not walked into)
                        elif not code[a]:
                            # (falls through only if the other bank's run did)
                            away[0x8000 | q] = op == 0x20 and q + 3 < 0x8000 and bool(code[kq + 3])
                    if op not in (0x4c, 0x60, 0x40, 0x6c):
                        todo.append(q + ln)
                    if ent[1] == 'rel':
                        r = prg[kq + 1]
                        todo.append(q + 2 + (r - 256 if r > 127 else r))
        return out, away

    def owner_of(self, off):
        """(view, slot) responsible for a ROM offset."""
        z = self.zones.get(off >> 13)
        if z:
            i = off & 0x1fff
            for lo, hi, v, s in z:
                if lo <= i < hi:
                    return v, s
        return self.owner[off >> 13]

    def owns(self, v, addr):
        """Is view v the one responsible for CPU address addr?"""
        o = v.off(addr)
        return o is not None and (o >> 13) in self.owner and \
            self.owner_of(o) == (v, (addr >> 13) & 3)

    def owned(self, v):
        """The address ranges view v is responsible for: [(lo, hi)]."""
        out = []
        for s, u in enumerate(v.units):
            if u is None or u not in self.owner:
                continue
            for lo, hi, zv, zs in self.zones_of(u):
                if zv is v and zs == s:
                    out.append((0x8000 + (s << 13) + lo, 0x8000 + (s << 13) + hi))
        return out

    # -- addressing ------------------------------------------------------
    def home_addr(self, off):
        """CPU address of a ROM offset in the view responsible for it."""
        v, s = self.owner_of(off)
        return v, 0x8000 + (s << 13) + (off & 0x1fff)

    def bank_of(self, unit):
        return unit // self.native

    def plain(self, unit):
        """Units whose names need no bank tag: the fixed bank(s)."""
        if self.mapper in cdl_mod.RAMBO1 + (cdl_mod.FME7,) + cdl_mod.VRC6 + cdl_mod.NAMCO \
                + cdl_mod.PRG8X3 + (cdl_mod.VRC7,):     # $c000 switches
            return unit == self.n8 - 1
        if self.mapper in (cdl_mod.MMC3_X2, cdl_mod.TXC189):  # each game has its own fixed banks; none are
            return False
        if self.mapper in MMC3_LIKE + cdl_mod.VRC24 + (cdl_mod.H3001, cdl_mod.TC0190) or \
                self.mapper in (1, 2, 71, cdl_mod.MMC4, cdl_mod.HC161, cdl_mod.SUNSOFT4, cdl_mod.N715021, cdl_mod.RACERMATE) + cdl_mod.FCG + cdl_mod.B74:
            return unit >= self.n8 - 2
        if self.mapper == cdl_mod.UNROM_LOW:
            return unit < 2
        if self.mapper in (cdl_mod.MMC2, cdl_mod.TC112):
            return unit >= self.n8 - 3
        if self.mapper == cdl_mod.MMC5:
            return unit == self.n8 - 1 and mmc5_fixed_last(self.log, self.n8)
        return False

    def tag(self, unit):
        return '' if self.plain(unit) else f'{self.bank_of(unit):02x}'

    def label_key(self, off):
        """'bb:aaaa' for a ROM offset (bank as the board numbers it)."""
        _v, addr = self.home_addr(off)
        return f'{self.bank_of(off >> 13):02x}:{addr:04x}'

    def parse_key(self, key):
        """ROM offset for 'bb:aaaa', or None if it names nothing."""
        bank, _, addr = key.partition(':')
        bank, addr = int(bank, 16), int(addr.lstrip('$'), 16)
        for u in range(bank * self.native, (bank + 1) * self.native):
            if u not in self.owner:
                continue
            for lo, hi, _v, s in self.zones_of(u):
                if s == (addr >> 13) & 3 and lo <= (addr & 0x1fff) < hi:
                    return (u << 13) | (addr & 0x1fff)
        # Not where the bank is listed (its home was guessed differently
        # when the key was written): the bank and the offset still name
        # one byte, shown at the bank's own address.
        u = bank * self.native + ((addr >> 13) & (self.native - 1))
        if addr >= 0x8000 and u in self.owner:
            return (u << 13) | (addr & 0x1fff)
        return None

    def candidates(self, addr):
        """ROM offsets that can appear at CPU address addr."""
        s = (addr >> 13) & 3
        i = addr & 0x1fff
        return [(u << 13) | i for u in sorted(self.owner)
                if any(zs == s and lo <= i < hi for lo, hi, _v, zs in self.zones_of(u))]

    def warnings(self):
        """The disassembler's warnings as 'bank:addr: text', once each,
        for addresses in a bank its view was responsible for. A view also
        walks the code of banks it only borrows, with whatever happens to
        sit in the other slots; what it finds there is not about the
        listing."""
        out = []
        for v in self.views:
            for w in v.dis.warnings:
                m = re.match(r'\$([0-9a-f]{4})(.*)', w)
                if m:
                    pc = int(m.group(1), 16)
                    if pc >= 0x8000:
                        s = (pc >> 13) & 3
                        if not self.owns(v, pc):
                            continue
                        w = f'{self.bank_of(v.units[s]):02x}:' + m.group(1) + m.group(2)
                if w not in out:
                    out.append(w)
        return out

    # -- numbers ---------------------------------------------------------
    def stats(self):
        by_origin = collections.defaultdict(int)
        code = insns = tables = entries = 0
        warnings = len(self.warnings())
        for v in self.views:
            d = v.dis
            for a, b in self.owned(v):
                lo, hi = a - 0x8000, b - 0x8000
                code += d.is_op_byte.count(1, lo, hi)
                insns += d.is_code.count(1, lo, hi)
                for o in range(lo, hi):
                    if d.is_op_byte[o]:
                        by_origin[disasm.ORIGIN_NAMES[d.origin[o]]] += 1
            for t in d.tables.values():
                if self.owns(v, t.lo):
                    tables += 1
                    entries += t.count
        executed = 0
        if self.log is not None:
            prg = self.prg
            for off in range(len(prg)):
                if self.log.code[off]:
                    executed += cdl_mod._op_len(prg[off])
        return {
            'code_bytes': code, 'by_origin': dict(by_origin),
            'executed_bytes': executed,
            'data_read_bytes': self.log.data.count(1) if self.log else 0,
            'tables': tables, 'table_entries': entries,
            'instructions': insns, 'views': len(self.views),
            'warnings': warnings,
        }

    def code_flags(self):
        """is_code for the whole PRG, by ROM offset."""
        out = bytearray(len(self.prg))
        for v in self.views:
            for a, b in self.owned(v):
                o = v.off(a)
                out[o:o + b - a] = v.dis.is_code[a - 0x8000:b - 0x8000]
        return out


# ---------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------
class BankListing(disasm.Listing):
    """The listing of one view; emits only the banks that view owns and
    asks the owning listing for names in banks it borrows."""
    data_per_row = 16

    def __init__(self, book, view, labels):
        self.book = book
        self.view = view
        an = book.an
        self.extra_data = set()
        for off in an.xdata:
            v, addr = an.home_addr(off)
            if v is view:
                self.extra_data.add(addr)
        super().__init__(book.rom, view.dis, labels, meta=book.meta,
                         title=book.title, taken=book.taken)

    def owns(self, addr):
        return addr >= 0x8000 and self.book.an.owns(self.view, addr)

    def auto(self, prefix, addr):
        tag = self.book.an.tag(self.view.units[(addr >> 13) & 3])
        return f'{prefix}{tag}_{addr:04x}'

    def vec_label(self, name):
        tag = self.book.an.tag(self.view.units[3])
        return f'{name}_{tag}' if tag else name

    def store_name(self, addr):
        an = self.book.an
        return register_name(an.mapper, addr, cdl_mod.vrc_submapper(an.rom))

    def load_name(self, addr):
        return self.store_name(addr) if self.book.an.mapper == cdl_mod.MAXI15 else None

    def name_of(self, addr):
        if 0x8000 <= addr <= 0xffff:
            s = (addr >> 13) & 3
            u = self.view.units[s]
            if u is None:
                return None, None
            an = self.book.an
            if u in an.owner and not an.owns(self.view, addr):
                v, hs = an.owner_of((u << 13) | (addr & 0x1fff))
                if v.listing is None or v.listing is self:
                    return None, None
                return v.listing.name_of(0x8000 + (hs << 13) + (addr & 0x1fff))
            if u not in an.owner and not self.view.home[s]:
                return None, None
        return super().name_of(addr)

    def _operand(self, pc, mnemonic, mode):
        # A call or jump into a slot this view leaves open: where the log
        # saw it land in one bank only, name it there.
        if mnemonic in ('jsr', 'jmp') and mode == 'abs':
            val = self.dis.operand(pc, mode)
            if val >= 0x8000 and self.view.units[(val >> 13) & 3] is None:
                an = self.book.an
                calls = getattr(an.log, 'calls', None) or {}
                got = calls.get(self.view.off(pc))
                if got and len(got) == 1:
                    to = next(iter(got))
                    if (to & 0x1fff) == (val & 0x1fff) and (to >> 13) in an.owner:
                        v, a = an.home_addr(to)
                        if v.listing is not None and v.listing is not self:
                            text, anchor = v.listing.name_of(a)
                            if text:
                                return text, (f'<a href="#{anchor}">{html.escape(text)}</a>'
                                              if anchor else html.escape(text))
        return super()._operand(pc, mnemonic, mode)

    def foreign_callers(self, pc):
        an = self.book.an
        off = self.view.off(pc)
        out = []
        for src in sorted(an.xcallers.get(off, ())):
            if (src >> 13) in self.view.units:
                continue                    # listed among the local callers
            v, addr = an.home_addr(src)
            if v.listing is not None:
                out.append(f'bank {an.bank_of(src >> 13):02x} '
                           + v.listing.where(addr))
        return out


class Book:
    """Everything needed to write the listing of a bank-switched ROM."""

    def __init__(self, rom, an, labels=None, meta=None, title=None):
        """`labels` maps RAM addresses (ints below $8000) and ROM offsets
        (as 0x10000 + offset) to (name, comment)."""
        self.rom = rom
        self.an = an
        self.meta = meta or {}
        self.title = title or self.meta.get('title') or 'NES ROM'
        self.labels = dict(labels or {})
        self.taken = set()
        ram = {a: v for a, v in self.labels.items() if a < 0x8000}
        per_view = collections.defaultdict(dict)
        for key, val in self.labels.items():
            if key >= 0x10000 and ((key - 0x10000) >> 13) in an.owner:
                v, addr = an.home_addr(key - 0x10000)
                per_view[id(v)][addr] = val
        # The view holding the reset vector first, so it gets the plain
        # names (Reset, NMI, IRQ, ReadJoypads).
        order = sorted(an.views, key=lambda v: (not v.home[3],
                                                -(v.units[3] or 0)))
        for v in order:
            lab = dict(ram)
            lab.update(per_view.get(id(v), {}))
            v.listing = BankListing(self, v, lab)
        self.first = order[0].listing

    # -- sections --------------------------------------------------------
    def sections(self):
        """[(bank, [(listing, lo, hi, rom offset)])] in ROM order, with
        adjacent units of one view merged into one address range."""
        an = self.an
        out = []
        for bank in range(an.n8 // an.native):
            runs = []
            for u in range(bank * an.native, (bank + 1) * an.native):
                for zlo, zhi, v, s in an.zones_of(u):
                    lo = 0x8000 + (s << 13) + zlo
                    hi = 0x8000 + (s << 13) + zhi
                    if runs and runs[-1][0] is v.listing and runs[-1][2] == lo:
                        runs[-1][2] = hi
                    else:
                        runs.append([v.listing, lo, hi, (u << 13) + zlo])
            out.append((bank, runs))
        return out

    def _bank_lines(self, bank, runs):
        an = self.an
        L = ['', '']
        size = an.native * 8
        L.append(f'<span id="bank{bank:02x}" class="l">'
                 f'; {"=" * 76}</span>')
        L.append(f'; Bank {bank:02x}  ({size} KB of PRG ROM)')
        for lst, lo, hi, rom_off in runs:
            v = lst.view
            mates = []
            for s, u in enumerate(v.units):
                if u is not None and not v.home[s]:
                    name = f'{an.bank_of(u):02x}'
                    if name not in mates:
                        mates.append(name)
            L.append(f'; ---- ROM ${rom_off:05x}-${rom_off + hi - lo - 1:05x} '
                     f'at ${lo:04x}-${hi - 1:04x} ----')
            if mates:
                L.append('; always mapped alongside: bank '
                         + ', '.join(f'<a href="#bank{m}">{m}</a>' for m in mates))
        L.append(f'; {"=" * 76}')
        for n, (lst, lo, hi, rom_off) in enumerate(runs):
            lst.lines = []
            if n or len(runs) > 1:      # mark where each part's rows start
                lst.lines.append(
                    f'; ---- ROM ${rom_off:05x}-${rom_off + hi - lo - 1:05x} '
                    f'at ${lo:04x}-${hi - 1:04x} ----')
            lst.emit_rom_index(lo, hi)
            lst.lines.append('')
            if hi == 0x10000:
                lst.build_range(lo, 0xfffa)
                lst.emit_vectors()
            else:
                lst.build_range(lo, hi)
            L += lst.lines
            lst.lines = []
        return L

    def lines(self):
        an = self.an
        first = self.first
        first.lines = []
        first.emit_banner()
        first.emit_ram_map()
        L = first.lines
        first.lines = []
        secs = self.sections()
        L.append('')
        L.append(f'; ----- PRG banks ({len(secs)} x {an.native * 8}K) -----')
        for bank, runs in secs:
            where = ', '.join(f'${lo:04x}-${hi - 1:04x}' for _l, lo, hi, _o in runs)
            code = sum(l.dis.is_op_byte.count(1, lo - 0x8000, hi - 0x8000)
                       for l, lo, hi, _o in runs)
            L.append(f'; <a href="#bank{bank:02x}">bank {bank:02x}</a>  '
                     f'{where:<24s}{code:6d} code bytes')
        for bank, runs in secs:
            L += self._bank_lines(bank, runs)
        return L

    def preamble(self):
        an = self.an
        n = an.n8 // an.native
        extra = [
            f'This cartridge switches PRG banks (mapper {an.mapper}): '
            f'{n} banks of {an.native * 8} KB, listed one after another. '
            'Each bank was disassembled at the address it is mapped to, '
            'together with whatever is always mapped beside it. Names in a '
            'switchable bank carry its number (<code>L03_8123</code>); a '
            'jump into an address range that several banks share is only '
            'resolved when the execution log shows which bank was there.']
        if an.log is not None and getattr(an.log, 'ram_code', None):
            rows = ', '.join(
                f'ROM ${off:05x} (bank {off // (an.native * 0x2000):02x}) runs at '
                f'<code>${ram:04x}-${ram + n - 1:04x}</code>'
                for off, (ram, n) in sorted(an.log.ram_code.items()))
            extra.append(
                'Some code is copied into RAM and runs there, so its jumps and '
                'calls name RAM addresses and not the ROM addresses shown in '
                f'the listing: {rows}.')
        note = disasm.chr_note(an.log) if self.rom.get('chr') else None
        if note:
            extra.append(note)
        return disasm.preamble_html(
            self.title, an.stats(), len(an.prg),
            an.log.runs if an.log is not None else None,
            disasm.meta_notes(self.meta), extra)

    def write(self, out_path):
        with open(out_path, 'w') as f:
            f.write(disasm.HTML_HEADER.replace('@@TITLE@@', html.escape(self.title)))
            f.write(self.preamble())
            f.write('\n'.join(self.lines() + disasm.chr_lines(self.an.log, self.rom.get('chr'))))
            f.write('\n' + disasm.HTML_FOOTER)

    def write_json(self, out_path):
        an = self.an
        strip = lambda t: html.unescape(re.sub(r'<[^>]*>', '', t))
        labels = {}
        for key, (name, comment) in sorted(self.labels.items()):
            if key < 0x8000:
                labels[f'{key:04x}'] = {'name': name, 'kind': 'ram',
                                        'comment': comment}
            elif key >= 0x10000 and ((key - 0x10000) >> 13) in an.owner:
                labels[an.label_key(key - 0x10000)] = {
                    'name': name, 'kind': 'rom', 'comment': comment}
        head = {
            'format': 'rob-listing-2',
            'title': self.title,
            'notice': disasm.NOTICE,
            'rom': {'mapper': an.mapper, 'prg_bytes': len(an.prg),
                    'prg_md5': hashlib.md5(an.prg).hexdigest(),
                    'bank_bytes': an.native * 0x2000},
            'stats': an.stats(),
            'notes': [strip(n) for n in disasm.meta_notes(self.meta)],
            'labels': labels,
        }
        if an.log is not None:
            head['trace'] = {'runs': an.log.runs, 'ram': an.log.ram}
        with open(out_path, 'w') as f:
            f.write('{\n')
            for k, v in head.items():
                f.write(f' {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)},\n')
            f.write(' "banks": [\n')
            secs = self.sections()
            for n, (bank, runs) in enumerate(secs):
                for m, (lst, lo, hi, rom_off) in enumerate(runs):
                    d = lst.dis
                    info = {'bank': bank, 'rom_offset': rom_off,
                            'addr': f'{lo:04x}', 'bytes': hi - lo,
                            'tables': [
                                {'addr': f'{t.lo:04x}', 'kind': t.kind,
                                 'layout': t.layout, 'entries': t.count,
                                 'origin': disasm.ORIGIN_NAMES[t.origin],
                                 'name': lst.name_of(t.lo)[0]}
                                for a, t in sorted(d.tables.items()) if lo <= a < hi]}
                    f.write('  {' + json.dumps(info, ensure_ascii=False)[1:-1]
                            + ', "listing": [\n')
                    items = lst.json_items(lo, hi)
                    f.write(',\n'.join('   ' + json.dumps(it, ensure_ascii=False)
                                        for it in items))
                    last = n == len(secs) - 1 and m == len(runs) - 1
                    f.write('\n  ]}' + ('' if last else ',') + '\n')
            f.write(' ]\n}\n')


# ---------------------------------------------------------------------
# Labels file ("bb:aaaa" keys for ROM, "$aaaa" for RAM)
# ---------------------------------------------------------------------
def load_labels(path, an):
    labels = {}
    if not path or not os.path.exists(path):
        return labels
    with open(path) as f:
        doc = json.load(f)
    for k, v in doc.items():
        if k.startswith('_') or not isinstance(v, list) or not v:
            continue
        val = (v[0], v[1] if len(v) > 1 else '')
        if ':' in k:
            off = an.parse_key(k)
            if off is not None:
                labels[0x10000 + off] = val
        else:
            addr = int(k.lstrip('$'), 16)
            if addr < 0x8000:
                labels[addr] = val
    _copy_to_identical_units(labels, an)
    return labels


def _copy_to_identical_units(labels, an):
    """Boards that switch 32 KB at a time keep their common code (reset,
    NMI, bank switching) in every bank. A ROM label in an 8 KB unit whose
    bytes are repeated exactly at the same place of another bank is given
    to each copy too, named with that bank's number."""
    prg = an.prg
    native = an.native
    units = {}
    for u in range(an.n8):
        units.setdefault((u % native, prg[u << 13:(u + 1) << 13]), []).append(u)
    names = {v[0] for v in labels.values()}
    for key, (name, comment) in sorted(labels.items()):
        if key < 0x10000:
            continue
        off = key - 0x10000
        u = off >> 13
        for u2 in units.get((u % native, prg[u << 13:(u + 1) << 13]), ()):
            k2 = 0x10000 + (u2 << 13) + (off & 0x1fff)
            if u2 == u or k2 in labels:
                continue
            n2 = f'{name}_{u2 // native:02x}'
            if n2 in names:
                continue
            names.add(n2)
            labels[k2] = (n2, f'The same code as {name} (bank {u // native:02x}).')


def format_key(an, key):
    return f'${key:04x}' if key < 0x10000 else an.label_key(key - 0x10000)


# ---------------------------------------------------------------------
# Grading and CLI
# ---------------------------------------------------------------------
def score(rom, log):
    """How much of what the log saw executed does static analysis find,
    and does it decode anything the log contradicts?"""
    prg = rom['prg']
    truth = [o for o in range(len(prg)) if log.code[o]]
    inside = bytearray(len(prg))
    for o in truth:
        n = cdl_mod._op_len(prg[o])
        inside[o + 1:o + n] = b'\x01' * (n - 1)
    print(f'executed opcodes in log: {len(truth)}')
    for name, kw in (('static, with heuristics', {}),
                     ('static, proven + tables only', {'heuristics': False})):
        # Same bank layout as the real run; no execution evidence.
        bare = cdl_mod.CDL(prg, banked=True)
        bare.maps = log.maps
        an = Analysis(rom, bare, **kw)
        flags = an.code_flags()
        found = sum(1 for o in truth if flags[o])
        mis = sum(1 for o in range(len(prg))
                  if flags[o] and inside[o] and not log.code[o])
        s = an.stats()
        ops = bytearray(len(prg))
        for v in an.views:
            for sl in range(4):
                if v.home[sl]:
                    o = v.units[sl] << 13
                    ops[o:o + 0x2000] = v.dis.is_op_byte[sl << 13:(sl + 1) << 13]
        on_data = sum(1 for o in range(len(prg))
                      if ops[o] and log.data[o] and not log.code[o] and not inside[o])
        read = sum(1 for o in range(len(prg))
                   if log.data[o] and not log.code[o] and not inside[o])
        print(f'{name}: {s["code_bytes"]} code bytes; finds {found}/{len(truth)} '
              f'executed opcodes ({100 * found / max(1, len(truth)):.1f}%); '
              f'{mis} misaligned instructions; {on_data} of {read} bytes the '
              f'CPU read as data are decoded as code')


def open_rom(rom_path, cdl_path=None, heuristics=True):
    rom = disasm.load_ines(rom_path)
    if not supported(rom):
        sys.exit(f'not a supported bank-switched board: mapper {rom["mapper"]}, '
                 f'{len(rom["prg"]) // 1024} KB PRG')
    log = None
    if cdl_path is not False:
        path = cdl_path or disasm.default_cdl_path(rom_path)
        if os.path.exists(path):
            log = cdl_mod.CDL.load(path, rom['prg'])
        elif cdl_path:
            sys.exit(f'no such execution log: {path}')
    return rom, log


def main():
    ap = argparse.ArgumentParser(description='Disassemble a bank-switched NES ROM.')
    ap.add_argument('rom')
    ap.add_argument('-o', '--output', help='default: <rom>.html')
    ap.add_argument('--json', help='also write the listing as JSON here')
    ap.add_argument('--cdl', help='execution log from cdl.py '
                                  '(default: <rom>.cdl.json if present)')
    ap.add_argument('--no-cdl', action='store_true',
                    help='ignore any execution log; static analysis only')
    ap.add_argument('--labels', help='label overlay')
    ap.add_argument('--no-heuristics', action='store_true',
                    help='only decode code that is proven or table-reached')
    ap.add_argument('--score', action='store_true',
                    help='grade static-only analysis against the execution log')
    args = ap.parse_args()
    rom, log = open_rom(args.rom, False if args.no_cdl else args.cdl)
    if args.score:
        if log is None:
            sys.exit('--score needs an execution log')
        return score(rom, log)
    an = Analysis(rom, log, heuristics=not args.no_heuristics,
                  slots=bank_slots(args.labels))
    s = an.stats()
    print(f'mapper {rom["mapper"]}, {len(rom["prg"]) // 1024} KB PRG, '
          f'{len(an.views)} views; code {s["code_bytes"]} bytes '
          + ' '.join(f'{k}={v}' for k, v in sorted(s['by_origin'].items()))
          + f'; {s["tables"]} tables', file=sys.stderr)
    ws = an.warnings()
    for w in ws[:10]:
        print('warning:', w, file=sys.stderr)
    if len(ws) > 10:
        print(f'... {len(ws) - 10} more warnings', file=sys.stderr)
    labels = load_labels(args.labels, an)
    meta = {}
    if args.labels and os.path.exists(args.labels):
        with open(args.labels) as f:
            meta = json.load(f).get('_meta', {})
    title = meta.get('title') or os.path.splitext(os.path.basename(args.rom))[0]
    book = Book(rom, an, labels, meta, title)
    out = args.output or os.path.splitext(args.rom)[0] + '.html'
    book.write(out)
    if args.json:
        book.write_json(args.json)
    print(f'wrote {out}', file=sys.stderr)


if __name__ == '__main__':
    main()
