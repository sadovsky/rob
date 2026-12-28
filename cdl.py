#!/usr/bin/env python3
"""Execution tracer: run the ROM on a small built-in 6502 and log which PRG
bytes are executed and which are read as data (a "code/data log", CDL).

Static disassembly has to guess at anything reached through a jump table,
an RTS-trick dispatch or a coroutine switch. Running the game removes the
guesswork for every byte the run touches:

  * executed opcodes are code, with exact instruction alignment;
  * bytes fetched by a load/compare are data, and we know which
    instruction read them (so tables get an owner);
  * `jmp (ptr)` targets and RTS returns that do not follow a JSR are
    dispatch entry points, with the dispatching instruction recorded.

The CPU core is cycle-approximate and the PPU is faked just enough for
game logic to advance: VBlank flag + NMI, a sprite-0 hit derived from
OAM[0].y, PPUADDR/PPUDATA backed by a flat VRAM array, OAM DMA, and both
joypads. No rendering, no APU. That is sufficient for NROM games whose
logic is NMI-driven, and it keeps this file dependency-free.

Usage:
    python3 cdl.py game.nes                      # 24,000 frames of random play
    python3 cdl.py game.nes --explore 24000      # coverage-guided play
    python3 cdl.py game.nes --random 20000 --genie CODE
    python3 cdl.py game.nes --merge --random 20000 --seed 7   # add to the log
    python3 cdl.py game.nes --score              # grade static analysis vs the log

Writes <rom>.cdl.json, which disasm.py picks up automatically.
"""

import argparse
import hashlib
import json
import os
import random
import sys
import time

import disasm
import fds as fds_mod
import genie as genie_mod

# Addressing-mode ids (ordered roughly by dynamic frequency).
(M_IMP, M_IMM, M_ZP, M_ABS, M_ABX, M_ABY, M_REL, M_ZPX, M_INY, M_INX,
 M_ZPY, M_IND, M_ACC) = range(13)
_MODE_ID = {'imp': M_IMP, 'imm': M_IMM, 'zp': M_ZP, 'abs': M_ABS,
            'abx': M_ABX, 'aby': M_ABY, 'rel': M_REL, 'zpx': M_ZPX,
            'iny': M_INY, 'inx': M_INX, 'zpy': M_ZPY, 'ind': M_IND,
            'acc': M_ACC}

_READ_OPS = {'lda', 'ldx', 'ldy', 'cmp', 'cpx', 'cpy', 'and', 'ora', 'eor',
             'adc', 'sbc', 'bit'}
_STORE_OPS = {'sta', 'stx', 'sty'}
_RMW_OPS = {'asl', 'lsr', 'rol', 'ror', 'inc', 'dec'}

_KINDS = ['lda', 'sta', 'bne', 'beq', 'jsr', 'rts', 'cmp', 'ldx', 'ldy',
          'jmp', 'inx', 'dex', 'iny', 'dey', 'clc', 'adc', 'and', 'bpl',
          'bmi', 'bcc', 'bcs', 'stx', 'sty', 'inc', 'dec', 'tax', 'tay',
          'txa', 'tya', 'pha', 'pla', 'sec', 'sbc', 'ora', 'eor', 'asl',
          'lsr', 'rol', 'ror', 'cpx', 'cpy', 'bit', 'bvc', 'bvs', 'php',
          'plp', 'rti', 'txs', 'tsx', 'sei', 'cli', 'cld', 'sed', 'clv',
          'nop', 'brk']
_KIND_ID = {k: i for i, k in enumerate(_KINDS)}
globals().update({'K_' + k.upper(): i for i, k in enumerate(_KINDS)})


def _cycles(mnem, mode):
    if mnem in _RMW_OPS:
        return {'acc': 2, 'zp': 5, 'zpx': 6, 'abs': 6, 'abx': 7}[mode]
    if mnem in _STORE_OPS:
        return {'zp': 3, 'zpx': 4, 'zpy': 4, 'abs': 4, 'abx': 5, 'aby': 5,
                'inx': 6, 'iny': 6}[mode]
    if mnem in _READ_OPS:
        return {'imm': 2, 'zp': 3, 'zpx': 4, 'zpy': 4, 'abs': 4, 'abx': 4,
                'aby': 4, 'inx': 6, 'iny': 5}[mode]
    special = {'jsr': 6, 'rts': 6, 'rti': 6, 'brk': 7, 'pha': 3, 'php': 3,
               'pla': 4, 'plp': 4}
    if mnem == 'jmp':
        return 3 if mode == 'abs' else 5
    return special.get(mnem, 2)


# OPS[opcode] = (kind, mode, cycles, needs_value, page_penalty): a read
# through abs,X / abs,Y / (zp),Y costs one more cycle when the index
# carries into the next page.
OPS = [None] * 256
for _op, (_mn, _md) in disasm.OPCODES.items():
    OPS[_op] = (_KIND_ID[_mn], _MODE_ID[_md], _cycles(_mn, _md),
                _mn in _READ_OPS or (_mn in _RMW_OPS and _md != 'acc'),
                _mn in _READ_OPS and _md in ('abx', 'aby', 'iny'))

# NTSC frame, in CPU cycles, measured from the start of VBlank.
FRAME_CYCLES = 29781
VBLANK_END = 2273          # 20 scanlines of VBlank
PRE_RENDER = 93           # CPU cycles of the pre-render line before dot 280
# The CPU takes the NMI only at an instruction boundary a few cycles after
# the PPU raises the VBlank flag; a $2002 read in between sees the flag.
# That window (4 cycles, as in FCEUmm) is how a loop polling $2002 with
# NMI on ever sees VBlank when the NMI handler outlasts VBlank or reads
# $2002 itself: it wins in some frames and not others.
NMI_DELAY = 4
NO_HIT = 1 << 62
SCANLINE = 113.667
# The MMC3 counter is clocked at dot 260 of a line, when the PPU fetches
# sprite patterns from $1000: this many CPU cycles into the line.
MMC3_CLOCK = 87
# A store that starts this many CPU cycles into a line writes (on its last
# cycle, 3 later) after dot 256, where the PPU steps to the next row.
DOT256 = 83
# CPU cycles between two sample-byte fetches of the DMC channel, by the
# rate in $4010 (NTSC); each fetch halts the CPU for DMC_STEAL cycles.
DMC_PERIOD = [8 * n for n in (428, 380, 340, 320, 286, 254, 226, 214,
                              190, 160, 142, 128, 106, 84, 72, 54)]
DMC_STEAL = 4


_PURE = {'lda', 'ldx', 'ldy', 'cmp', 'cpx', 'cpy', 'bit', 'and', 'ora'}


def _pure_loop_cycles(mem, top, branch_pc):
    """If [top, branch_pc] is a loop body made only of RAM loads/compares
    ending in the branch, return its cycle cost per (taken) iteration;
    otherwise 0. Such a loop cannot change its own exit condition."""
    if branch_pc - top > 24:
        return 0
    pc = top
    total = 0
    while pc < branch_pc:
        info = disasm.OPCODES.get(mem[pc])
        if info is None or info[0] not in _PURE:
            return 0
        mnem, mode = info
        if mode == 'abs':
            if (mem[pc + 1] | (mem[pc + 2] << 8)) >= 0x2000:
                return 0
        elif mode not in ('imm', 'zp'):
            return 0
        total += _cycles(mnem, mode)
        pc += disasm.MODE_LEN[mode]
    return total + 3 if pc == branch_pc else 0


class EmuError(Exception):
    pass


MOVIE_RESET = 0x10000      # in a movie step's action: the reset button
# Other devices on controller port 2, in a frame's action bits:
ZAP_TRIGGER = 0x20000      # the Zapper's trigger held
PP_SHIFT = 20              # Power Pad buttons 1-12: bits 20-31
# The Power Pad's two serial lines ($4017 bits 3 and 4) give its buttons
# in this order; after them each line reads 1.
PP_D3 = (2, 1, 5, 9, 6, 10, 11, 7)
PP_D4 = (4, 3, 12, 8)
ZAP_LINES = 26             # lines the Zapper's sensor stays lit after the beam


# Undocumented opcodes that behave the same on every 2A03 and that a few
# games (and many glitched code paths) execute: opcode -> (name, mode, cycles).
UNDOC = {}
for _n, _cy, _tab in (
        ('nop', {'imp': 2, 'imm': 2, 'zp': 3, 'zpx': 4, 'abs': 4, 'abx': 4},
         {'imp': (0x1a, 0x3a, 0x5a, 0x7a, 0xda, 0xfa), 'imm': (0x80, 0x82, 0x89, 0xc2, 0xe2),
          'zp': (0x04, 0x44, 0x64), 'zpx': (0x14, 0x34, 0x54, 0x74, 0xd4, 0xf4),
          'abs': (0x0c,), 'abx': (0x1c, 0x3c, 0x5c, 0x7c, 0xdc, 0xfc)}),
        ('lax', {'zp': 3, 'zpy': 4, 'abs': 4, 'aby': 4, 'inx': 6, 'iny': 5},
         {'zp': (0xa7,), 'zpy': (0xb7,), 'abs': (0xaf,), 'aby': (0xbf,), 'inx': (0xa3,), 'iny': (0xb3,)}),
        ('sax', {'zp': 3, 'zpy': 4, 'abs': 4, 'inx': 6},
         {'zp': (0x87,), 'zpy': (0x97,), 'abs': (0x8f,), 'inx': (0x83,)}),
        ('sbc', {'imm': 2}, {'imm': (0xeb,)}),
        ('anc', {'imm': 2}, {'imm': (0x0b, 0x2b)}),
        ('alr', {'imm': 2}, {'imm': (0x4b,)}),
        ('arr', {'imm': 2}, {'imm': (0x6b,)}),
        ('sbx', {'imm': 2}, {'imm': (0xcb,)}),
        # The unstable ones, as FCEUX/FCEUmm do them.
        ('ane', {'imm': 2}, {'imm': (0x8b,)}),
        ('lxa', {'imm': 2}, {'imm': (0xab,)}),
        ('shx', {'aby': 5}, {'aby': (0x9e,)}),
        ('shy', {'abx': 5}, {'abx': (0x9c,)}),
        ('sha', {'aby': 5, 'iny': 6}, {'aby': (0x9f,), 'iny': (0x93,)}),
        ('tas', {'aby': 5}, {'aby': (0x9b,)}),
        ('las', {'aby': 4}, {'aby': (0xbb,)})):
    for _m, _codes in _tab.items():
        for _c in _codes:
            UNDOC[_c] = (_n, _m, _cy[_m])
_RMW_CY = {'zp': 5, 'zpx': 6, 'abs': 6, 'abx': 7, 'aby': 7, 'inx': 8, 'iny': 8}
for _n, _base in (('slo', 0x00), ('rla', 0x20), ('sre', 0x40), ('rra', 0x60), ('dcp', 0xc0), ('isb', 0xe0)):
    for _m, _off in (('zp', 0x07), ('zpx', 0x17), ('abs', 0x0f), ('abx', 0x1f), ('aby', 0x1b),
                     ('inx', 0x03), ('iny', 0x13)):
        UNDOC[_base + _off] = (_n, _m, _RMW_CY[_m])
UNDOC_LEN = {'imp': 1, 'imm': 2, 'zp': 2, 'zpx': 2, 'zpy': 2, 'inx': 2, 'iny': 2,
             'abs': 3, 'abx': 3, 'aby': 3}


# Boards whose PRG is bank-switched, as emulated here.
MMC3_LIKE = (4, 118, 119, 206, 76, 95, 64, 158, 47, 189)
MMC3_X2 = 47                                # MMC3 with two games of 128 + 128 KB, picked at $6000
N108_NT = 95                                # Namco 108 board whose CHR registers' bit 5 picks each nametable
N108 = (206, 76, N108_NT)                   # Namco 108: no modes, mirroring register or IRQ
RAMBO1 = (64, 158)                          # Tengen RAMBO-1: MMC3 plus R8/R9/RF
TXS_NT = (118, 158)                         # CHR registers' bit 7 picks each nametable
TXC189 = 189                                # TXC: MMC3 with 32 KB PRG banks, set by a register at $4120
TC112 = 193                                 # NTDEC TC-112: 8 KB at $8000, 4 + 2 + 2 KB CHR, registers at $6000
PCI556 = 38                                 # Bit Corp.: GNROM with its register at $7000
TXC132 = 132                                # TXC ASIC 05-00002-010: 32 KB PRG and 8 KB CHR banks behind a
TXC36 = 36                                  # small copy-protection chip (36: PRG only, CHR from a latch)
TXC = (TXC132, TXC36)
RACERMATE = 168                             # RacerMate Challenge II: UxROM, 64 KB CHR RAM, IRQ every 1024 cycles
# Boards with no mirroring control: a solder pad fixes it, so the header says.
FIXED_MIRROR = (0, 2, 3, 11, 13, 34, 241, 46, 66, 71, 79, 81, 87, 144, 148, RACERMATE, 184, 185, 206, 76, 232, PCI556, TC112, 140, 180) + TXC
JF11 = 140                                  # Jaleco JF-11 and JF-14: GNROM with its register at $6000
UNROM_LOW = 180                             # UxROM with the first bank fixed at $8000, the other at $c000
CALTRON = 41                                # Caltron 6-in-1: registers at $6000 (in the address) and $8000
RUMBLE = 46                                 # Rumble Station: Color Dreams boards behind a register at $6000
N715021 = 81                                # NTDEC Super Gun: UxROM and CNROM in one, the bank in the address
NTD03 = 290                                 # Asder 20 in 1: 32 or 16 KB PRG, 8 KB CHR, all in the address
MAXI15 = 234                                # AVE's Maxi 15: registers in the last bytes of ROM, set by reads
BANK32 = (7, 11, 34, 241, 66, 79, 113, 144, 148, CALTRON, MAXI15, RUMBLE, PCI556, JF11) + TXC     # one 32 KB bank at a time
ACTION52 = 228                              # Active Enterprises: 32 or 16 KB PRG, 8 KB CHR, all in one write
NWC = 105                                   # NES-EVENT: MMC1 with two PRG chips and a 30-bit cycle timer
MMC1_LIKE = (1, NWC)
SUNSOFT4 = 68                               # Sunsoft-4: CHR ROM as nametables, 16 KB PRG banks
MMC2 = 9                                    # PxROM: 8 KB at $8000, CHR latches
MMC4 = 10                                   # FxROM: MMC2 with 16 KB at $8000 and work RAM
CHR_LATCH = (MMC2, MMC4)
VRC1 = 75                                   # Konami VRC1: 8 KB PRG and 4 KB CHR banks, no IRQ
X1_005 = 80                                 # Taito X1-005, mirroring set by a register
X1_NT = 207                                 # the same chip, CHR bank bit 7 picking the nametable
X1 = (X1_005, X1_NT)
PRG8X3 = (VRC1,) + X1                       # $8000, $a000 and $c000 switch, no IRQ
J87 = 87                                    # Jaleco and Konami: CNROM with its register at $6000
SUNSOFT1 = 184                              # Sunsoft-1: two 4 KB CHR banks, register at $6000
HC161 = 78                                  # Irem and Jaleco discrete board (see vrc_submapper)
B74 = (70, 152)                             # Bandai discrete boards; 152 also picks a single screen
MMC5 = 5                                    # ExROM: four PRG modes, scanline IRQ
FME7 = 69                                   # Sunsoft FME-7: ROM or RAM at $6000, cycle IRQ
VRC24 = (21, 22, 23, 25)                    # Konami VRC2 and VRC4 (22: VRC2 only)
VRC6 = (24, 26)                             # Konami VRC6 (its sound is ignored)
VRC7 = 85                                   # Konami VRC7 (its sound is ignored)
VRC = VRC24 + VRC6 + (VRC7,)
H3001 = 65                                  # Irem H3001: two 8 KB banks and a PRG mode, cycle IRQ
TC0190 = 33                                 # Taito TC0190: two 8 KB banks, 2 + 2 + 1 + 1 + 1 + 1 KB CHR, no IRQ
FDS = 20                                    # Famicom Disk System (RAM adapter, BIOS)
N163 = 19                                   # Namco 129/163: CHR ROM or RAM as nametables, cycle IRQ
NAMCO = (N163, 210)                         # 210: Namco 175 and 340, the 163 without IRQ or sound
LZ_RAM = 153                                # Bandai LZ93D50 with work RAM and 512 KB PRG
FCG = (16, LZ_RAM, 157, 159)                # Bandai FCG-1/2 and LZ93D50: 16 KB banks, cycle IRQ
CYCLE_IRQ = (FME7, H3001) + VRC + NAMCO + FCG     # an IRQ counted in CPU cycles
NT_REG = TXS_NT + X1 + (N108_NT, CALTRON, ACTION52, SUNSOFT4, MAXI15, NTD03, TC0190)    # nametables set by a register from power-on
BANKED_MAPPERS = (1, 2, UNROM_LOW, 71, 232, HC161) + B74 + MMC3_LIKE + BANK32 + CHR_LATCH + (MMC5,) + PRG8X3 \
    + CYCLE_IRQ + (TC0190, ACTION52, NWC, SUNSOFT4, N715021, NTD03, RACERMATE, TC112)
# Boards with nothing mapped at $6000-$7FFF: reads there return open bus
# (the list is what FCEUmm does, probed with a test ROM per mapper; MMC2's
# PNROM board has no RAM chip, added without probing). Mapper 21 has RAM
# on its VRC4c board (see vrc_submapper); mapper 22 has a one-bit latch;
# mappers 80 and 207 have 128 bytes inside the chip (see _X_RAM). Mappers
# 33, 65, 95, 140 and 180: from FCEUmm's source.
NO_WRAM = (2, 7, 9, 11, 21, 22, 24, JF11, UNROM_LOW, TC0190, H3001, CALTRON, MMC3_X2, 66, 71, 75, 76, 78, 79, 87, 113, 119, 144, 148, 184, 206, X1_005, X1_NT, N108_NT, ACTION52, 232, MAXI15,
           RUMBLE, N715021, NTD03, RACERMATE, TC112, PCI556, TXC189) + TXC + B74

# MMC5 register file, as kept in Tracer.mreg (indexes).
_M5_PMODE = 0           # $5100 PRG mode
_M5_CMODE = 1           # $5101 CHR mode
_M5_PROT = 2            # $5102, $5103 work RAM write protect
_M5_EXMODE = 4          # $5104 ExRAM mode
_M5_NTMAP = 5           # $5105 nametable mapping
_M5_FILL = 6            # $5106 fill tile, $5107 fill attribute
_M5_WRAM = 8            # $5113 work RAM bank at $6000
_M5_PRG = 9             # $5114-$5117 PRG banks
_M5_CHR = 13            # $5120-$512b CHR banks (upper bits folded in)
_M5_CHRHI = 25          # $5130 CHR bank upper bits
_M5_CHRSET = 26         # 0: $5120-$5127 written last, 1: $5128-$512b
_M5_MUL = 27            # $5205, $5206 multiplier operands
_M5_IRQCMP = 29         # $5203 scanline to interrupt at
_M5_IRQEN = 30          # $5204 bit 7 written
_M5_IRQPEND = 31        # IRQ pending ($5204 bit 7 read)
_M5_INFRAME = 32        # PPU is drawing ($5204 bit 6 read)
_M5_LINE = 33           # scanline counter
_M5_SIZE = 34

_T_PRG = 10             # mapper 189: the 32 KB bank (0-9 are the MMC3's)

# The TXC chip's registers as kept in Tracer.mreg (0 and 9: the PRG and
# CHR banks on its output).
_A_CNT = 1              # the register it counts in, and reads back
_A_IN = 2               # the value put in at $4102
_A_S = 3                # bit 3 of that value (mapper 132)
_A_INV = 4              # invert
_A_INC = 5              # count instead of copying

# Konami VRC1 registers as kept in Tracer.mreg.
# (https://www.nesdev.org/wiki/VRC1)
_K_PRG = 0              # $8000, $a000, $c000: 8 KB banks
_K_MODE = 3             # $9000: bit 0 horizontal, bits 1 and 2 the CHR banks' bit 4
_K_CHR = 4              # $e000, $f000: 4 KB CHR banks (bits 0-3)

# Taito X1-005 registers as kept in Tracer.mreg. The chip ignores A7, so
# $7ef0-$7eff answer at $7e70-$7e7f too.
# (https://www.nesdev.org/wiki/INES_Mapper_207 and .../wiki/Taito_X1-005)
_X_CHR = 0              # two 2 KB banks (207, bit 7: nametable), four 1 KB ones
_X_RAM = 6              # $7ef8: $a3 opens the 128 bytes at $7f00, twice over
_X_PRG = 7              # $7efa, $7efc, $7efe: 8 KB banks
_X_MIRROR = 10          # 80: $7ef6 bit 0: 1 vertical

# FME-7 registers as kept in Tracer.mreg: 0-12 are the chip's commands 0-12.
_F7_WRAM = 8            # $6000: bit 6 clear = ROM bank, else bit 7 = RAM enabled
_F7_PRG = 9             # $8000, $a000, $c000
_F7_MIRROR = 12         # 0 vertical, 1 horizontal, 2 and 3 single-screen
_F7_CMD = 13            # command the next $a000 write goes to

# Konami VRC registers as kept in Tracer.mreg.
_V_PRG = 0              # two 8 KB banks (VRC6: a 16 KB one, then an 8 KB one)
_V_CHR = 2              # eight 1 KB CHR banks
_V_MIRROR = 10          # 0 vertical, 1 horizontal, 2 and 3 single-screen
_V_SWAP = 11            # VRC4: bit 1 set puts the first PRG bank at $c000
_V_LATCH = 12           # mapper 22: the bit kept at $6000-$6fff
_V7_PRG2 = 11           # VRC7: $9000, the third 8 KB bank
_V7_CTRL = 12           # VRC7: $e000: bits 0-1 mirroring, bit 7 work RAM enabled
_V_SIZE = 13

# Irem H3001 registers as kept in Tracer.mreg.
# (https://www.nesdev.org/wiki/INES_Mapper_065; its counter is f7_cnt, cc_latch)
_H_CHR = 0              # eight 1 KB CHR banks ($b000-$b007)
_H_PRG = 8              # $8000 (or $c000, see _H_MODE), $a000
_H_MODE = 10            # $9000 bit 7: 1 puts the first PRG bank at $c000
_H_MIRROR = 11          # $9001 bits 6-7: 0 vertical, 2 horizontal, 1 and 3 page 0

# Taito TC0190 registers as kept in Tracer.mreg.
# (https://www.nesdev.org/wiki/INES_Mapper_033)
_T3_PRG = 0             # $8000, $a000
_T3_CHR = 2             # two 2 KB banks (numbered in 2 KB), four 1 KB ones
_T3_MIRROR = 8          # $8000 bit 6: 1 horizontal

# Which CPU address lines reach the VRC2/VRC4 chip's two register-select
# inputs differs from board to board, and one iNES mapper number covers
# several boards. NES 2.0 submappers tell them apart; {submapper: shifts}
# gives how far down the address the pair of lines sits. With no submapper
# (0: any iNES 1.0 header) all the wirings are decoded at once, as FCEUmm
# does: a game uses only its own board's lines and leaves the others clear.
# (FCEUmm knows no submappers, reads mapper 21 as VRC4a only, and also
# takes A4-A7 on mapper 23, for pirate boards.)
_VRC_LINES = {
    21: {1: (1,), 2: (6,), 0: (1, 6)},                      # VRC4a, VRC4c
    22: {0: (0, 2)},                                        # VRC2a
    23: {1: (0,), 2: (2,), 3: (0,), 0: (0, 2, 4, 6)},       # VRC4f, VRC4e, VRC2b
    25: {1: (0,), 2: (2,), 3: (0,), 0: (0, 2)},             # VRC4b, VRC4d, VRC2c
    24: {0: (0,)}, 26: {0: (0,)},                           # VRC6a, VRC6b
}


# Sunsoft-4 registers as kept in Tracer.mreg, in address order from $8000.
# (https://www.nesdev.org/wiki/INES_Mapper_068)
_S4_CHR = 0             # four 2 KB CHR banks
_S4_NT = 4              # two 1 KB nametables in the last 128 KB of CHR ROM
_S4_MIRROR = 6          # bits 0-1 as FME-7's; bit 4: nametables from CHR ROM
_S4_PRG = 7             # 16 KB bank at $8000 (bits 0-3); bit 4: work RAM enabled

# MMC3 multicart (47) registers past the MMC3's own ten.
_X2_BLOCK = 10          # $6000 bit 0: the 128 KB half of PRG and CHR
_X2_RAM = 11            # $a001: the block register answers as work RAM would

# NES-EVENT (105) registers past the MMC1's own six.
# (https://www.nesdev.org/wiki/NES-EVENT)
_NW_INIT = 6            # $a000 bit 4 seen 0 (1), then 1 (2): PRG banking works
NWC_DIP = 4             # switches as set for the contest: 6 minutes 15 seconds


# Namco 129/163, 175 and 340 registers as kept in Tracer.mreg.
_N_CHR = 0              # eight 1 KB CHR banks ($8000-$bfff)
_N_NT = 8               # 163: the four nametables ($c000-$dfff): $e0 up = CIRAM
_N_PRG = 12             # $8000, $a000, $c000 (bits 0-5)
_N_CHRRAM = 15          # 163: $e800 bits 6 and 7 set keep CIRAM out of $0000, $1000
_N_MIRROR = 16          # 340: $e000 bits 6-7: page 0, vertical, page 1, horizontal
_N_ADDR = 17            # 163: $f800: chip RAM address, and the work RAM protection
_N_WRAM = 18            # 175: $c000 bit 0: work RAM enabled
_N_SIZE = 19

# Bandai FCG registers as kept in Tracer.mreg.
_B_CHR = 0              # eight 1 KB CHR banks (153: bit 0 is the outer PRG bank;
                        # 157: bit 3 is the clock of the cartridge's EEPROM)
_B_PRG = 8              # 16 KB bank at $8000
_B_MIRROR = 9           # 0 vertical, 1 horizontal, 2 and 3 single-screen
_B_CTRL = 10            # $xxxd: EEPROM lines (153: bit 5 = work RAM enabled)
_B_SIZE = 11


def vrc_submapper(rom):
    """The NES 2.0 submapper of a ROM whose board number covers several
    boards (VRC2/VRC4, VRC7, Namco 175/340, Bandai FCG, mapper 78), 0 when not
    known. The one battery-backed game among those on mapper 21 is on the
    VRC4c board; on mapper 210 the games with a battery are those on the 175.
    On mapper 78, 1 switches between two single screens and 3 between
    horizontal and vertical; an old header sets the four-screen flag for 3
    (https://www.nesdev.org/wiki/INES_Mapper_078)."""
    sub = rom.get('submapper', 0)
    if not sub and rom['mapper'] == HC161:
        return 3 if rom.get('flags6', 0) & 8 else 1
    if not sub and rom['mapper'] == 210:
        return 1 if rom.get('flags6', 0) & 2 else 2
    if not sub and rom['mapper'] == 21 and rom.get('flags6', 0) & 2:
        return 2
    return sub


def vrc_register(mapper, submapper, addr):
    """The chip's own register address ($x000-$x003) for a write to addr."""
    wiring = _VRC_LINES[mapper]
    low = 0
    for shift in wiring.get(submapper) or wiring[0]:
        low |= (addr >> shift) & 3
    if mapper in (22, 25, 26):              # the two lines are crossed
        low = (low >> 1) | ((low << 1) & 2)
    return (addr & 0xf000) | low


def vrc7_register(submapper, addr):
    """The VRC7's register address: $x000 or $x001 by the one line that
    picks it, A3 (submapper 1) or A4 (2), either when not known; $9003 is
    the sound chip's data port, which A5 tells from its address port."""
    low = 1 if addr & {1: 0x08, 2: 0x10}.get(submapper, 0x18) else 0
    if low and addr & 0xf020 == 0x9020:
        low = 3
    return (addr & 0xf000) | low


class Eeprom:
    """A serial EEPROM on two lines, clock and data (I2C): the 256-byte
    24C02, or the 128-byte X24C01, which has no device address (its first
    byte is the word address and the read bit). A write is done at once:
    the chip's few milliseconds of write time are not modelled."""
    def __init__(self, size):
        self.mem = bytearray(b'\xff' * size)
        self.scl = self.sda = self.out = 1
        self.state, self.next = 'idle', 'idle'
        self.n = self.shift = self.addr = self.byte = 0
        self.nack = False

    _KEEP = ('scl', 'sda', 'out', 'state', 'next', 'n', 'shift', 'addr', 'byte', 'nack')

    def snapshot(self):
        return bytes(self.mem), tuple(getattr(self, k) for k in self._KEEP)

    def restore(self, snap):
        self.mem[:] = snap[0]
        for k, v in zip(self._KEEP, snap[1]):
            setattr(self, k, v)

    def lines(self, scl, sda):
        """The CPU sets both lines."""
        if scl and self.scl:
            if self.sda and not sda:                    # start
                self.state, self.n, self.shift = 'device', 0, 0
                self.out, self.nack = 1, False
            elif sda and not self.sda:                  # stop
                self.state, self.out = 'idle', 1
        elif scl:
            if self.state != 'idle':
                if self.n < 8:
                    self.shift = (self.shift << 1 | sda) & 0xff
                elif self.state == 'read' and sda:
                    self.nack = True                    # the reader wants no more
                self.n += 1
        elif self.scl and self.state != 'idle':
            if self.n == 8:
                if self.state == 'read':
                    self.out = 1
                else:
                    self._take(self.shift)
            elif self.n == 9:
                self.n = self.shift = 0
                self.out = 1
                self.state = 'idle' if self.nack else self.next
                if self.state == 'read':
                    self.byte = self.mem[self.addr]
                    self.addr = (self.addr + 1) % len(self.mem)
            if self.state == 'read' and self.n < 8:
                self.out = self.byte >> (7 - self.n) & 1
        self.scl, self.sda = scl, sda

    def _take(self, b):
        """A byte has come in: act on it and acknowledge."""
        small = len(self.mem) == 128
        if self.state == 'device':
            if not small and b & 0xf0 != 0xa0:
                self.state = 'idle'                     # another device's address
                return
            if small:
                self.addr = b >> 1
            self.next = 'read' if b & 1 else 'write' if small else 'word'
        elif self.state == 'word':
            self.addr = b
            self.next = 'write'
        else:
            self.mem[self.addr] = b
            page = 4 if small else 8                    # the address wraps in a page
            self.addr = self.addr & -page | (self.addr + 1) % page
        self.out = 0


def header_mirror(rom):
    """Nametable mirroring from the iNES header: '4' four-screen, 'v' or 'h'."""
    f6 = rom.get('flags6', 0)
    return '4' if f6 & 8 else 'v' if f6 & 1 else 'h'


def _pal(va):
    """Where a palette address is kept: $3F20-$3FFF repeat $3F00-$3F1F,
    and $3F10/$14/$18/$1C (the sprite palettes' colour 0) are the same
    bytes as $3F00/$04/$08/$0C."""
    va = 0x3f00 | (va & 0x1f)
    return va & ~0x10 if va & 0x13 == 0x10 else va


FC_FIRST = 29829          # cycles from a $4017 write to the first frame IRQ
FC_PERIOD = 29830         # and between them (NTSC, 4-step mode)
# The frame loop starts at the top of vblank, but on the console the first
# vblank comes about this many cycles after power-on, while the frame
# counter starts counting at power-on: its first IRQ falls this much
# earlier in our frames (a game's wait for the second vblank then ends
# after it, as on the console, not before).
FC_POWERON_VBL = 27384

# The same values per TV system: Tracer(region=...) reads its copy of
# them. Region 'pal' is the 2A07/2C07 console: a 1.662607 MHz CPU, 3.2
# PPU dots per CPU cycle, 312 lines (240 shown, line 240 idle, 70 lines
# of vblank 241-310, pre-render line 311), 341 / 3.2 = 106.5625 CPU
# cycles a line and 33247.5 a frame (no skipped dot). Points in the PAL
# frame are placed from their dot each frame (Tracer._pal_dots); the
# figures below that it replaces are the rounded ones, kept for reference.
# Sources (nesdev.org/wiki): Cycle_reference_chart and
# PPU_rendering (70 vblank lines, ~7459 cycles), APU_DMC (rate table),
# APU_Frame_Counter (the 4-step IRQ flag at APU cycles 16626-16627, CPU
# 33252-33254, every 33254 CPU cycles; FCEUmm uses 33252),
# PPU_power_up_state (first vblank about 241 * 341 / 3.2 cycles after
# power-on, as nocash confirmed). NMI_DELAY: FCEUmm waits 12 dots after
# setting the flag on both systems, 3.75 cycles on PAL.
#
# Checked against FCEUmm PAL by logging every PPU/APU register access
# with its cycle on both sides: with the differences below applied to
# rob for the test, whole runs match cycle for cycle. They are where
# FCEUmm is the approximate one, and are not copied:
# - it drops a dot on alternate frames on PAL as on NTSC (ppu.c, kook);
# - sprite DMA takes 512 cycles there, 513 here (hardware: 513 or 514);
# - it starts with the frame IRQ off (sound.c: "for greater
#   compatibility"); the console starts with it on, as here;
# - its sprite-0 flag is up from dot x + 1, and only once the tile under
#   the sprite is drawn (up to 8 dots late); here from dot x + 2;
# - it has two idle frames before the first vblank; here the CPU starts
#   at the first vblank (on both systems), so a game is 2 frames ahead of
#   FCEUmm and 3 ahead of FCEUX: drop that many input frames from a movie.
# Still approximate here on PAL: no forced OAM refresh (OAM writes are
# not blocked after line 264), DMA is always 513 cycles, the DMC's cycle
# stealing is NTSC's, $2002 is tested when an instruction starts (not
# on the cycle that reads it: no NMI race), and what NTSC lacks too
# ($4015 length-counter bits, open-bus bits of $2002).
PAL_LINES = 312
PAL_VBLANK = 70 * 341       # dots from the start of vblank to its end
TIMING = {
    'ntsc': dict(
        FRAME_CYCLES=FRAME_CYCLES, VBLANK_END=VBLANK_END, PRE_RENDER=PRE_RENDER,
        NMI_DELAY=NMI_DELAY, SCANLINE=SCANLINE, MMC3_CLOCK=MMC3_CLOCK,
        DOT256=DOT256, DMC_PERIOD=DMC_PERIOD, FC_FIRST=FC_FIRST,
        FC_PERIOD=FC_PERIOD, FC_POWERON_VBL=FC_POWERON_VBL,
        DOTS=3,             # PPU dots per CPU cycle
        MID_LINE=43,        # dot 128: a bank switch after it shows a line later
        F7_SPLIT=86),       # dot 258: FME-7 lines are run in two parts there
    'pal': dict(
        # (frame() sets the next four and MMC3_CLOCK from the dot count
        # each frame: see _pal_dots)
        FRAME_CYCLES=33248,                 # 33247.5: 33248 and 33247 in turn
        VBLANK_END=7459,                    # 70 lines (7459.375)
        PRE_RENDER=87,                      # dot 280 / 3.2 = 87.5
        NMI_DELAY=4,                        # 12 dots = 3.75: 4 and 3 in turn
        SCANLINE=106.5625,
        MMC3_CLOCK=81,                      # dot 260 / 3.2 = 81.25
        DOT256=77,                          # dot 256 / 3.2 = 80, less the 3
        DMC_PERIOD=[8 * n for n in (398, 354, 316, 298, 276, 236, 210, 198,
                                    176, 148, 132, 118, 98, 78, 66, 50)],
        FC_FIRST=33253, FC_PERIOD=33254,
        FC_POWERON_VBL=25682,               # 241 * 341 / 3.2 = 25681.6
        DOTS=3.2, MID_LINE=40, F7_SPLIT=81),
}
REGIONS = tuple(TIMING)
# A region named by the caller (lab.py/cdl.py --region) wins over
# $ROB_REGION, which wins over the ROM header's TV-system bits.
REGION = None


def region_for(rom=None, movie=None):
    """The TV system to run a game under: --region (REGION), else
    $ROB_REGION, else a movie's PAL flag, else the iNES/NES 2.0 header,
    else NTSC."""
    r = REGION or os.environ.get('ROB_REGION')
    if r:
        r = r.lower()
        if r not in TIMING:
            sys.exit(f'unknown region {r!r} (use one of {", ".join(REGIONS)})')
        return r
    if movie and movie_region(movie):
        return movie_region(movie)
    return (rom or {}).get('region') or 'ntsc'


class Tracer:
    def __init__(self, prg, chr_rom=b'', mapper=None, genie=(), mirror=None, prg_ram=8,
                 region='ntsc', submapper=0, disk=None):
        self.region = None
        self.set_region(region)
        self.mem = bytearray(0x10000)
        self.mapper = mapper
        self.mirror = mirror                # header: 'v', 'h', '4' (four-screen) or None
        # Nametables are kept as four logical tables and mirrored when drawn
        # until the game switches mirroring (vertical <-> horizontal); from
        # then on writes go where the mirroring sends them, so a table left
        # over from the other mode cannot be drawn by mistake.
        # Boards whose mirroring is wired, or follows the CHR registers,
        # need no such guess: writes are mirrored from the start.
        self.nt_wired = (mapper in FIXED_MIRROR or mapper == 210 and submapper == 1) \
            and mirror in ('v', 'h')
        # Famicom Disk System: prg is the BIOS ($e000-$ffff), disk the
        # sides of the disk (fds.sides_raw); $6000-$dfff is RAM.
        self.fds = fds_mod.Drive(disk) if mapper == FDS else None
        self._fds_dots = 0                  # FDS: frame rounding (see frame)
        # Sprite DMA: 513 cycles (the console: 513 or 514). FDS runs take
        # FCEUmm's 512, as its long loads show the difference.
        self.dma_cycles = 512 if self.fds else 513
        self.nt_active = (mapper in NT_REG or mapper in CYCLE_IRQ or self.nt_wired
                          or self.fds is not None)
        self._nt_mode = None                # last vertical/horizontal mode seen
        # Game Genie codes whose address can hold more than one ROM byte:
        # applied to whichever bank is mapped there, as the device does.
        self.genie_live = [genie_mod.decode(c) for c in genie]
        self.banked = mapper in BANKED_MAPPERS
        self.submapper = submapper          # boards that share a mapper number
        # Namco, Bandai and Irem boards: an IRQ counter of their own kind.
        self.cc = mapper in NAMCO + FCG + (H3001,) and self.banked
        self.fcg = mapper in FCG and self.banked
        self.n163 = mapper == N163 and self.banked
        self.s4 = mapper == SUNSOFT4 and self.banked
        self.rom_nt = self.n163 or self.s4  # CHR ROM can be shown as a nametable
        # NES-EVENT: the four DIP switches that set the timer, A in bit 0
        # to D in bit 3; $ROB_NWC_DIP (0-15) sets them otherwise.
        self.nwc = mapper == NWC and self.banked
        self.maxi = mapper == MAXI15 and self.banked
        self.dip = int(os.environ.get('ROB_NWC_DIP') or NWC_DIP) & 15
        self.chip_ram = bytearray(128)      # Namco 163: its sound RAM, or a save
        self.eeproms = [Eeprom(n) for n in {16: (256,), 157: (256, 128), 159: (128,)}.get(mapper, ())
                        if submapper != 4]
        self.vrc = mapper in VRC and self.banked
        self.cycle_irq = mapper in CYCLE_IRQ and self.banked or mapper in (FDS, RACERMATE)
        # RacerMate: the cycle its counter runs from (None: held at 0).
        self.racer = mapper == RACERMATE
        self.racer_from = None
        self.wram = mapper not in NO_WRAM or (mapper == 21 and submapper == 2)
        if self.fcg and mapper != LZ_RAM:
            self.wram = False
        self.bus = 0
        self.rom = bytes(prg)
        if self.banked:
            # Trace logs are kept per ROM offset. `code`/`data` below are
            # 32 KB windows onto them that are swapped along with the PRG
            # banks, so the CPU loop indexes them by address as usual.
            self.nunits = len(prg) // 0x2000
            self.rom_code = bytearray(len(prg))
            self.rom_data = bytearray(len(prg))
            # Per slot, the opcodes run while mapped there (a bank some code
            # of which runs at one address and some at another).
            self.rom_slot = [bytearray(len(prg)) for _ in range(4)]
            self.slots = [-1, -1, -1, -1]   # ROM offset mapped at each 8 KB slot
            self.ctxs = {}                  # slots -> [readers, indirect, idle, exec mask, calls]
            self.fold = 0
            if mapper == MMC5:
                # Up to 64 KB of work RAM, 8 KB of it at $6000 at a time
                # ($5113). Boards had 8-64 KB, some as two chips with the
                # bank's bit 2 picking the chip; we give every bank number
                # its own RAM, which is right for any game that reads back
                # through the bank number it wrote with.
                self.wram_banks = bytearray(0x10000)
                self.wram_bank = 0
                self.prg_ram_maps = 0       # times RAM was put at $8000-$dfff
            if mapper == FME7:
                self.f7_ram = bytearray(0x2000)
                self.f7_at6000 = 'ram'      # 'ram', a ROM offset, or None (open bus)
            # MMC1 boards with 16 or 32 KB of work RAM bank it with spare
            # bits of the CHR register. Most have 8 KB and games write
            # anything to those bits, so this needs the size given.
            self.mmc1_ram = None
            if mapper == 1 and prg_ram > 8:
                self.mmc1_ram = bytearray(prg_ram << 10)
                self.mmc1_ram_bank = 0
        elif self.fds:
            if len(prg) != 0x2000:
                raise ValueError('FDS: prg must be the 8 KB BIOS')
            self.mem[0xe000:] = bytes(prg)
            self.fold = 0
        else:
            self.mem[0x8000:] = bytes(prg) * (0x8000 // len(prg))
            self.fold = 0x8000 - len(prg)   # 16 KB PRG: low mirror -> high
        self.switched = False
        self.vram = bytearray(0x4000)
        # While the four logical nametables are kept apart, when each byte
        # was last written: under fixed mirroring two of them are one
        # physical table, and the latest write is what it holds.
        self.nt_seq = [0] * 0x1000
        self.nt_clock = 0
        self.chr = bytes(chr_rom)
        # TQROM (mapper 119) has 8 KB of CHR RAM besides its CHR ROM: a
        # bank number with bit 6 set picks RAM. Kept after the ROM in chr.
        self.tq = mapper == 119 and self.banked and len(chr_rom) > 0
        if self.tq:
            self.chr = bytearray(chr_rom) + bytearray(0x2000)
        if self.racer:                      # 16 banks of 4 KB, the upper 8 on a battery
            self.chr = bytearray(0x10000)
        self.bank_ram = self.racer          # CHR RAM behind the CHR banks, kept in chr
        if mapper == VRC7 and self.banked and not chr_rom:
            self.chr = bytearray(0x2000)
            self.bank_ram = True
        n = min(len(chr_rom), 0x2000)       # CNROM powers up on bank 0
        self.vram[:n] = chr_rom[:n]
        if mapper == SUNSOFT1 and chr_rom:
            self.vram[0x1000:0x2000] = self._sunsoft1_half(4)
        self.cnrom_bank = 0                 # CHR offset of the CNROM-style bank in vram
        self.chr_ctx = None                 # MMC5: 'bg'/'spr' while lab.py draws
        self.chr_data = bytearray(len(chr_rom))   # 1 = CHR ROM byte the CPU read via $2007
        self.vbuf_off = -1                  # CHR offset of the byte in the read buffer
        self.cur_line = -1                  # scanline being run (MMC3 boards), else -1
        self.bank_log = []                  # [(scanline, mapper registers)] this frame
        self.oam = bytearray(256)
        # Trace logs (indexed by PRG offset, i.e. addr - $8000).
        self.code = bytearray(0x8000)       # 1 = opcode byte executed here
        self.data = bytearray(0x8000)       # 1 = byte read as data
        self.readers = set()                # (pc << 16) | addr read from PRG
        self.indirect = {}                  # target -> {(kind, src_pc)}
        self.calls = set()                  # (pc << 16) | target of JSRs across slots
        self.jsr_returns = set()
        self.undoc = set()                  # (pc, opcode) of undocumented opcodes run
        self.ram_exec = {}                  # pc below $8000 -> opcode executed there
        self.idle = {}                      # branch pc -> pure-loop cycles (0 = not idle)
        self.reset()

    def reset(self):
        m = self.mem
        if POWER_ON_RAM == 'fceux':        # 00 00 00 00 ff ff ff ff ...
            m[0:0x800] = bytes([0, 0, 0, 0, 255, 255, 255, 255]) * 0x100
        else:
            m[0:0x800] = bytes(0x800)
        self.a = self.x = self.y = 0
        self.sp = 0xfd
        self.c = self.v = self.d = 0
        self.i = 1
        self.rz = 1                         # Z set iff rz == 0
        self.rn = 0                         # N set iff rn & $80
        self.pc = m[0xfffc] | (m[0xfffd] << 8)
        self.ctrl = self.mask = 0
        self.vbl = self.s0 = 0
        # Sprite-0 hit ($2002 bit 6): the cycle it comes at in this frame
        # (NO_HIT: not yet found). s0 holds it from the end of the picture
        # until the pre-render line clears it.
        self._s0_cyc = NO_HIT
        # Sprite overflow ($2002 bit 5): the cycle it is raised at in this
        # frame (None: not this frame), whether the last frame raised it
        # (it stays up until the pre-render line), the cycle the pre-render
        # line clears it at, and the cycle in the slice of the register
        # access being run (the end of its instruction).
        self._ovf_cyc = None
        self._ovf_last = False
        self._ovf_clear = 0
        self._rcyc = 0
        self._nmi_on = -1                   # when PPUCTRL last switched the NMI on
        self._over = 0          # PAL: cycles run past the last frame's end (<= 0)
        self.nmi = False
        self.latch = 0
        self.vaddr = 0
        self._t_pending = False             # first PPUADDR write done, second not yet
        self._blank_addr = False            # PPUADDR set mid-picture with rendering off
        self.vbuf = 0
        self.oamaddr = 0
        self.scx = self.scy = self.sc_nt = 0    # last scroll written (for lab.py view)
        # PPUCTRL's pattern tables and sprite size from a line on: they count
        # from the next tile fetched, while a scroll change waits for dot 256.
        self.ctrl_log = []                  # [(first scanline, ctrl)] this frame
        self.scroll_log = []                # [(scanline, x, y or None, table, ctrl)] this frame
        self.mask_log = []                  # [(first scanline drawn with it, PPUMASK)] this frame
        self._mask_next = 1
        self.pad = [0, 0]
        self.pad_shift = [0, 0]
        self.strobe = 0
        # What is plugged into port 2: 'pad' (a controller), 'powerpad'
        # or 'zapper'. The Zapper's aim is (x, y) on the picture or None
        # (pointed away); light_probe(x, y) -> bool says whether the
        # picture is bright there (set by lab.py, which can draw it).
        self.port2 = 'pad'
        self.aim = None
        self.light_probe = None
        self.pp = 0              # Power Pad buttons held (bit n-1: button n)
        self.pp_n = 0            # Power Pad bits read since the strobe
        self.trigger = False
        self.frames = 0
        self.irq_line = False
        self.irq_latch = self.irq_cnt = 0
        self.irq_reload = self.irq_en = False
        # RAMBO-1: a reload takes effect at once while rmode is set; mode
        # 1 counts CPU cycles (one tick per four) instead of scanlines.
        self.rambo = [0, 0, 0]              # rmode, IRQ mode, cycle remainder
        # FME-7: a 16-bit counter of CPU cycles; the IRQ comes when it
        # passes below zero. Value, the cycle it had it at, counting?
        self.f7_cnt, self.f7_at, self.f7_run = 0, 0, False
        self.f7_pending = None      # a counter command written, not yet applied
        # Namco 163: 15 bits counting up, IRQ and stop at $7fff. Bandai: 16
        # bits counting down, IRQ at zero (f7_cnt, f7_at, f7_run as FME-7's);
        # the LZ93D50 takes the count from a latch at each control write. Irem
        # H3001: 16 bits counting down, IRQ and stop at zero.
        self.cc_latch = 0
        # VRC4, VRC6 and VRC7: an 8-bit counter counting up (irq_cnt), clocked by
        # a prescaler every 341 / 3 CPU cycles, or every cycle in cycle
        # mode; the IRQ comes when it passes 255, and it restarts from
        # irq_latch. irq_en: counting. Prescaler, the cycle both were
        # brought up to, enable-after-acknowledge, cycle mode.
        self.vrc_acc, self.vrc_at, self.vrc_ea, self.vrc_cyc = 0, 0, False, False
        self._bank_next = 0         # a bank switch now shows from the next line
        self.line_part = 0            # part of the scanline being run (_f7_line)
        # The scanline loop's line l draws screen line l - 1. The cycle of
        # that line's dot 256 (None: not in that loop) tells whether a
        # scroll or PPUCTRL write comes before or after the row step.
        self._row_end = None
        self.dmc_left = self.dmc_next = 0     # bytes to fetch, cycles to the next
        self.dmc_len = 1
        self.dmc_addr = 0xc000                # sample start ($4012)
        self.dmc_period = self.DMC_PERIOD[0]
        self.dmc_loop = False
        # DMC IRQ: raised when a sample that does not loop finishes with the
        # IRQ enabled ($4010 bit 7); cleared by a $4015 write or by $4010
        # with bit 7 clear. Some games run their frame work off it.
        self.dmc_irq = False
        self.dmc_irq_en = False
        self.dmc_start = False      # a $4015 write just started a sample
        # CPU cycles run before the current slice. The DMC output unit's
        # timer runs all the time, so a new sample's second byte is
        # fetched at its next tick (a multiple of the period from power-on
        # here), not a full period after the first.
        self.cyc_total = 0
        # APU frame counter: in 4-step mode with the IRQ not inhibited
        # ($4017 bits 7 and 6 clear, as at power-on) it sets the frame IRQ
        # flag every FC_PERIOD cycles, counted from the last $4017 write;
        # reading $4015 clears it. Some games run code off it.
        self.fc_mode5 = False
        self.fc_inhibit = False
        self.fc_irq = False
        self.fc_next = self.FC_FIRST - self.FC_POWERON_VBL
        self._irq_delay = False     # a CLI/PLP's one-instruction delay pending
        # A board with no IRQ and sprite 0 off-screen runs its picture in
        # one slice. If the game writes PPU registers or switches banks in
        # there (a split timed by a delay loop), later pictures are run a
        # line at a time so the writes are logged at their scanline.
        self.by_lines = False
        self._pic = False
        self.oam_page = 2
        self.mreg = [0] * 10
        self.one_screen = (self.mapper in MMC1_LIKE + (7, SUNSOFT4) + CYCLE_IRQ
                           or self.mapper == HC161 and self.submapper != 3
                           or self.mapper == 152) and self.banked
        if self.mapper == SUNSOFT1:
            self.mreg[9] = 4
        self.wram_wr = self.wram            # can the CPU write $6000-$7fff?
        if self.fds:
            # The RAM adapter powers up with its 32 KB of RAM clear (as in
            # FCEUmm) and side 0 in the drive.
            self.mem[0x6000:0xe000] = bytes(0x8000)
            self.fds.power()
        self.racer_from = None
        self.nwc_from = 0                   # NES-EVENT: cycle the timer runs from (None: held)
        if self.banked:
            if self.mapper in MMC1_LIKE:
                self.mreg[2] = 0x0c         # MMC1 powers up with the last bank fixed
            elif self.mapper in MMC3_LIKE:
                if self.mapper in RAMBO1:   # R8, R9 (1 KB CHR) and RF (PRG)
                    self.mreg = [0] * 13
                    self.mreg[12] = len(self.rom) // 0x2000 - 2
                if self.mapper == MMC3_X2:
                    self.mreg = [0] * 12
                if self.mapper == TXC189:
                    self.mreg = [0] * 11
                self.mreg[8] = 1
            elif self.s4:
                self._cart_ram()
            elif self.mapper in CHR_LATCH:
                # Which of each window's two CHR banks the latches start on
                # is not defined; the first $FD/$FE tile drawn settles it.
                self.mreg[6] = self.mreg[7] = 1
            elif self.mapper == MMC5:
                r = self.mreg = [0] * _M5_SIZE
                # Powers up in the four-8 KB mode with every PRG register
                # at $FF, so the last bank (and its vectors) is at $e000.
                r[_M5_PMODE] = 3
                r[_M5_PRG:_M5_PRG + 4] = [0xff] * 4
                r[_M5_MUL] = r[_M5_MUL + 1] = 0xff
                r[_M5_CMODE] = 3
                self.wram_wr = False        # until $5102/$5103 unlock it
                self._mmc5_wram(0)
            elif self.mapper == FME7:
                self.mreg = [0] * 14
            elif self.vrc:
                self.mreg = [0] * _V_SIZE
                self._cart_ram()
            elif self.mapper == X1_005:
                self.mreg = [0] * 11
            elif self.mapper == H3001:
                self.mreg = [0] * 12
                self.mreg[_H_PRG + 1] = 1   # (games rely on it)
            elif self.mapper in NAMCO:
                self.mreg = [0] * _N_SIZE
                self.mreg[_N_NT:_N_NT + 4] = [0xe0, 0xe1, 0xe0, 0xe1] if self.mirror == 'v' \
                    else [0xe0, 0xe0, 0xe1, 0xe1]
                self._cart_ram()
            elif self.fcg:
                self.mreg = [0] * _B_SIZE
                if self.mapper == LZ_RAM:       # its one game hangs on RAM full of zeros
                    self.mem[0x6000:0x8000] = b'\xff' * 0x2000
                self._cart_ram()
            self._remap()
            self.pc = m[0xfffc] | (m[0xfffd] << 8)

    def soft_reset(self):
        """The console's reset button: the CPU restarts at the reset vector
        with RAM, the stack contents and the cartridge's mapper untouched."""
        self.sp = (self.sp - 3) & 0xff
        self.i = 1
        self.pc = self.mem[0xfffc] | (self.mem[0xfffd] << 8)
        self.ctrl = self.mask = 0
        self.nmi = False
        self.irq_line = False
        self.latch = 0
        if self.mapper in (CALTRON, ACTION52, MAXI15, RUMBLE, NTD03) and self.banked:
            # These boards see the reset too, and go back to their menu.
            self.mreg[:] = [0] * len(self.mreg)
            self._remap()
            self.pc = self.mem[0xfffc] | (self.mem[0xfffd] << 8)

    # ---- bank switching ------------------------------------------------
    def _remap(self):
        """Recompute which ROM offset sits in each 8 KB slot from the
        mapper registers and apply any change."""
        if self.cur_line >= 0:              # banks changed mid-frame (raster split)
            self.bank_log.append((self.cur_line + self._bank_next, tuple(self.mreg)))
        elif self._pic:
            self.by_lines = True
        r = self.mreg
        m = self.mapper
        n8 = self.nunits
        if m in (2, 71, MMC4, HC161, SUNSOFT4, N715021, RACERMATE) + B74:
            b = (r[_S4_PRG] & 0x0f if m == SUNSOFT4 else r[0]) * 2
            want = (b, b + 1, n8 - 2, n8 - 1)
        elif m == UNROM_LOW:
            want = (0, 1, r[0] * 2, r[0] * 2 + 1)
        elif m in BANK32:
            b = r[0] * 4
            want = (b, b + 1, b + 2, b + 3)
        elif m == 232:
            blk = r[1] * 4
            b = (blk + r[0]) * 2
            last = (blk + 3) * 2
            want = (b, b + 1, last, last + 1)
        elif m == ACTION52:
            # r[0]: the bank (bits 5-6 the chip, of which number 2 is
            # missing: files hold chips 0, 1 and 3), r[2]: 16 KB mode
            b = r[0]
            if n8 > 0x80:
                if b >> 5 == 2:
                    raise EmuError(f'PRG chip 2 selected, which the board lacks (pc ${self.pc:04x})')
                if b >> 5 == 3:
                    b -= 0x20
            lo, hi = (b, b) if r[2] else (b & ~1, b | 1)
            want = (lo * 2, lo * 2 + 1, hi * 2, hi * 2 + 1)
        elif m == NTD03:                    # r[0]: a 16 KB bank, r[2]: shown twice
            lo, hi = (r[0], r[0]) if r[2] else (r[0] & ~1, r[0] | 1)
            want = (lo * 2, lo * 2 + 1, hi * 2, hi * 2 + 1)
        elif m == NWC:
            if r[_NW_INIT] < 2:             # locked: the first 32 KB
                lo, hi = 0, 1
            elif not r[3] & 8:              # chip 1, by $a000
                lo = r[3] & 6
                hi = lo + 1
            else:                           # chip 2, as MMC1 has it
                mode, p = r[2] >> 2 & 3, r[5] & 7
                lo, hi = (p & 6, p | 1) if mode < 2 else (0, p) if mode == 2 else (p, 7)
                lo, hi = lo | 8, hi | 8
            want = (lo * 2, lo * 2 + 1, hi * 2, hi * 2 + 1)
        elif m == MMC3_X2:
            k = r[_X2_BLOCK] * 16
            a, b = k | r[7] & 15, k | r[8] & 15
            want = (k | 14, b, a, k | 15) if r[0] & 0x40 else (a, b, k | 14, k | 15)
        elif m == 1:
            if self.mmc1_ram is not None:
                self._mmc1_ram_map()
            mode = (r[2] >> 2) & 3
            p = r[5] & 0x0f
            big = len(self.rom) > 0x40000   # 512 KB boards: CHR bit 4 picks the half
            outer = (r[3] & 0x10) if big else 0
            last = (outer | 0x0f) if big else n8 // 2 - 1
            if mode < 2:
                lo = outer | (p & 0x0e)
                hi = lo + 1
            elif mode == 2:
                lo, hi = outer, outer | p
            else:
                lo, hi = outer | p, last
            want = (lo * 2, lo * 2 + 1, hi * 2, hi * 2 + 1)
        elif m == TC112:                    # as MMC2 has it
            want = (r[3], n8 - 3, n8 - 2, n8 - 1)
        elif m == TXC189:
            b = r[_T_PRG] * 4
            want = (b, b + 1, b + 2, b + 3)
        elif m == MMC2:
            # One 8 KB bank at $8000; the last three are fixed behind it.
            want = (r[0], n8 - 3, n8 - 2, n8 - 1)
        elif m == MMC5:
            want = self._mmc5_units()
        elif m == VRC1:
            want = tuple(r[_K_PRG:_K_PRG + 3]) + (n8 - 1,)
        elif m in X1:
            want = tuple(r[_X_PRG:_X_PRG + 3]) + (n8 - 1,)
        elif m == FME7:
            self._f7_map6000()
            want = tuple(b & 0x3f for b in r[_F7_PRG:_F7_PRG + 3]) + (n8 - 1,)
        elif m in NAMCO:
            want = tuple(b & 0x3f for b in r[_N_PRG:_N_PRG + 3]) + (n8 - 1,)
        elif m in FCG:
            last = n8 // 2 - 1
            b = r[_B_PRG] & 0x0f
            if m == LZ_RAM and n8 > 32:     # the outer bank moves both windows
                b |= (r[_B_CHR] & 1) << 4
                last = (r[_B_CHR] & 1) << 4 | 0x0f
            want = (b * 2, b * 2 + 1, last * 2, last * 2 + 1)
        elif m in VRC6:
            want = (r[0] * 2, r[0] * 2 + 1, r[1], n8 - 1)
        elif m == VRC7:
            want = (r[0], r[1], r[_V7_PRG2], n8 - 1)
        elif m == H3001:
            b, c = r[_H_PRG:_H_PRG + 2]
            want = (n8 - 2, c, b, n8 - 1) if r[_H_MODE] else (b, c, n8 - 2, n8 - 1)
        elif m == TC0190:
            want = (r[_T3_PRG], r[_T3_PRG + 1], n8 - 2, n8 - 1)
        elif m in VRC24:
            want = (n8 - 2, r[1], r[0], n8 - 1) if r[_V_SWAP] & 2 else \
                (r[0], r[1], n8 - 2, n8 - 1)
        elif m in RAMBO1:                   # RF takes $c000 (or $8000)
            if r[0] & 0x40:
                want = (r[12], r[7], r[8], n8 - 1)
            else:
                want = (r[7], r[8], r[12], n8 - 1)
        else:                               # MMC3 family
            if r[0] & 0x40:
                want = (n8 - 2, r[8], r[7], n8 - 1)
            else:
                want = (r[7], r[8], n8 - 2, n8 - 1)
        want = [(w % n8) * 0x2000 for w in want]
        if want == self.slots:
            return
        self._close_ctx()
        mem, rom = self.mem, self.rom
        for slot in range(4):
            off = want[slot]
            old = self.slots[slot]
            if old == off:
                continue
            w = slot << 13
            if old >= 0:
                self._store(slot)
            mem[0x8000 + w:0xa000 + w] = rom[off:off + 0x2000]
            for addr, value, compare in self.genie_live:
                if 0x8000 + w <= addr < 0xa000 + w and (
                        compare is None or mem[addr] == compare):
                    mem[addr] = value
            self.code[w:w + 0x2000] = bytes(0x2000)
            self.data[w:w + 0x2000] = self.rom_data[off:off + 0x2000]
            self.slots[slot] = off
        self._open_ctx()
        self.switched = True

    def _f7_map6000(self):
        """FME-7: put ROM, RAM or nothing at $6000-$7fff."""
        b = self.mreg[_F7_WRAM]
        want = (b & 0x3f) % self.nunits * 0x2000 if not b & 0x40 else \
            'ram' if b & 0x80 else None
        if want == self.f7_at6000:
            return
        mem = self.mem
        if self.f7_at6000 == 'ram':
            self.f7_ram[:] = mem[0x6000:0x8000]
        self.f7_at6000 = want
        self.wram = want is not None
        self.wram_wr = want == 'ram'
        if want == 'ram':
            mem[0x6000:0x8000] = self.f7_ram
        elif want is not None:
            mem[0x6000:0x8000] = self.rom[want:want + 0x2000]

    def _f7_line(self, line, n, over):
        """Run one scanline (-1: the pre-render line) of an FME-7 or VRC board.
        Its IRQ can come anywhere in a line, so the line is run in two
        parts: up to dot 256, where the PPU steps to the next row and takes
        the horizontal scroll, and after it. Writes in the second part are
        logged a line later. Returns the overshoot."""
        if line < 0:
            over = self._exec(n + over)
            self.bank_log = [(0, tuple(self.mreg))]
            self.scroll_log = [(0, self.scx, self.scy, self.sc_nt, self.ctrl)]
            self.ctrl_log = [(0, self.ctrl)]
            self.mask_log = [(0, self.mask)]
            self.pal_log = [(0, bytes(self.vram[0x3f00:0x3f20]))]
            self.oam_log = [(0, bytes(self.oam))]
            return over
        self.cur_line = line
        self.line_part = 1
        if self.vrc or self.mapper == H3001:
            # A bank switch past the middle of a line shows from the next.
            over = self._exec(self.MID_LINE + over)
            self._bank_next = 1
            over = self._exec(self.F7_SPLIT - self.MID_LINE + over)
            self._bank_next = 0
        else:
            over = self._exec(self.F7_SPLIT + over)
        self.cur_line = line + 1
        self.line_part = 2
        over = self._exec(n - self.F7_SPLIT + over)
        self.line_part = 0
        return over

    def _f7_sync(self, now):
        """Bring FME-7's cycle counter up to `now`."""
        if self.f7_run:
            gone = now - self.f7_at
            if gone > self.f7_cnt and self.irq_en:
                self.irq_line = True
            self.f7_cnt = (self.f7_cnt - gone) & 0xffff
        self.f7_at = now

    def _irq_command(self, now):
        """Apply a write to a cycle-counting IRQ's registers."""
        if self.fds:
            self.f7_pending = None          # (applied already: only the slice ends)
        elif self.vrc:
            self._vrc_command(now)
        elif self.cc:
            self._cc_command(now)
        elif self.racer:
            # $c000-$ffff, bit 2: 1 clears the counter (and so its IRQ)
            # and holds it, 0 lets it run. (On the board this also opens the
            # battery RAM, shut at power-on; the game does so at once.)
            val = self.f7_pending[1]
            self.f7_pending = None
            if val & 4:
                self.racer_from = None
                self.irq_line = False
            elif self.racer_from is None:
                self.racer_from = now
        else:
            self._f7_command(now)

    # ---- Namco 163/175/340, Bandai FCG and Irem H3001 ------------------
    def _cart_ram(self):
        """Whether work RAM answers, from the register that enables it."""
        if self.mapper == LZ_RAM:
            self.wram = self.wram_wr = bool(self.mreg[_B_CTRL] & 0x20)
        elif self.s4:
            self.wram = self.wram_wr = bool(self.mreg[_S4_PRG] & 0x10)
        elif self.mapper == VRC7:           # (FCEUmm leaves it on)
            self.wram = self.wram_wr = bool(self.mreg[_V7_CTRL] & 0x80)
        elif self.mapper == 210:
            self.wram = self.wram_wr = self.submapper == 1 and bool(self.mreg[_N_WRAM] & 1)
        elif self.n163:
            self.wram_wr = False            # (each write is checked: see _io_write)

    def _namco_write(self, addr, val):
        """A write to a Namco register from $8000 up."""
        r = self.mreg
        i = (addr - 0x8000) >> 11           # one register every $800 bytes
        if i < 8:
            r[_N_CHR + i] = val
        elif i < 12:
            if self.n163:
                r[_N_NT + i - 8] = val
            else:
                if i == 8:
                    r[_N_WRAM] = val
                    self._cart_ram()
                return
        elif i < 15:
            r[_N_PRG + i - 12] = val & 0x3f
            if i == 12:
                r[_N_MIRROR] = val >> 6
            elif i == 13:
                r[_N_CHRRAM] = val >> 6
        else:
            r[_N_ADDR] = val
            return
        self._remap()

    def _chip_step(self):
        """The Namco 163's RAM address after an access: up to $7f if bit 7 says so."""
        a = self.mreg[_N_ADDR]
        if a & 0x80 and a & 0x7f != 0x7f:
            self.mreg[_N_ADDR] = a + 1

    def _fcg_write(self, addr, val):
        """A write to a Bandai register. The FCG-1/2 has them at $6000 and
        writes its counter directly; the LZ93D50 at $8000, with a latch."""
        i = addr & 15
        r = self.mreg
        direct = addr < 0x8000
        if i < 10:
            r[i] = val if i < 8 else val & (0x0f if i == 8 else 3)
            if self.mapper == 157 and i < 4:
                self._eeprom_lines()
        elif i < 13:
            self.f7_pending = (('control', 'lo', 'hi')[i - 10] + ('_now' if direct else ''), val)
            return
        else:
            if i == 13 and not direct:
                r[_B_CTRL] = val
                if self.mapper == LZ_RAM:
                    self._cart_ram()
                else:
                    self._eeprom_lines()
            return
        self._remap()

    def _h3_write(self, addr, val):
        """A write to an Irem H3001 register. ($c000 is not one: the bank
        there is fixed, or $8000's. FCEUmm takes it for a third.)"""
        r = self.mreg
        a = addr & 0xf007
        if a & 0xf000 in (0x8000, 0xa000):
            r[_H_PRG + (addr >> 13 & 1)] = val
        elif a & 0xf000 == 0xb000:
            r[_H_CHR + (a & 7)] = val
        elif a == 0x9000:
            r[_H_MODE] = val >> 7
        elif a == 0x9001:
            r[_H_MIRROR] = val >> 6
        else:
            if a in (0x9003, 0x9004):
                self.f7_pending = (('enable', 'reload')[a - 0x9003], val)
            elif a == 0x9005:               # the latch: the counter is untouched
                self.cc_latch = self.cc_latch & 0xff | val << 8
            elif a == 0x9006:
                self.cc_latch = self.cc_latch & 0xff00 | val
            return
        self._remap()

    def _eeprom_lines(self):
        c = self.mreg[_B_CTRL]
        sda = 1 if c & 0x80 else c >> 6 & 1     # bit 7: the chip lets go of the line
        # The line is low while anyone holds it low, an EEPROM included: a
        # game that lets go during the acknowledge bit makes no stop.
        sda &= min(e.out for e in self.eeproms) if self.eeproms else 1
        for k, e in enumerate(self.eeproms):    # 157's second has its own clock
            e.lines(c >> 5 & 1 if not k else self.mreg[_B_CHR] >> 3 & 1, sda)

    def _cc_sync(self, now):
        """Bring the Namco, Bandai or Irem cycle counter up to `now`."""
        if self.f7_run:
            gone = now - self.f7_at
            if self.n163:
                self.f7_cnt += gone
                if self.f7_cnt >= 0x7fff:
                    self.f7_cnt = 0x7fff
                    self.f7_run = False
                    self.irq_line = True
            elif self.mapper == H3001:
                if 0 < self.f7_cnt <= gone:
                    self.irq_line = True
                self.f7_cnt = max(0, self.f7_cnt - gone)
            else:
                if gone >= self.f7_cnt:
                    self.irq_line = True
                self.f7_cnt = (self.f7_cnt - gone) & 0xffff
        self.f7_at = now

    def _cc_command(self, now):
        """Apply a counter write made at cycle `now`."""
        self._cc_sync(now)
        cmd, val = self.f7_pending
        self.f7_pending = None
        if self.n163:                       # both writes acknowledge
            self.irq_line = False
            if cmd == 'lo':
                self.f7_cnt = self.f7_cnt & 0x7f00 | val
            else:
                self.f7_cnt = self.f7_cnt & 0xff | (val & 0x7f) << 8
                self.f7_run = bool(val & 0x80)
        elif cmd == 'enable':               # both acknowledge
            self.irq_line = False
            self.f7_run = bool(val & 0x80)
        elif cmd == 'reload':
            self.irq_line = False
            self.f7_cnt = self.cc_latch
        elif cmd[:7] == 'control':
            self.irq_line = False
            self.f7_run = bool(val & 1)
            if cmd == 'control':
                self.f7_cnt = self.cc_latch
        elif cmd == 'lo':
            self.cc_latch = self.cc_latch & 0xff00 | val
        elif cmd == 'hi':
            self.cc_latch = self.cc_latch & 0xff | val << 8
        elif cmd == 'lo_now':
            self.f7_cnt = self.f7_cnt & 0xff00 | val
        else:
            self.f7_cnt = self.f7_cnt & 0xff | val << 8

    def _ciram_chr(self, a):
        """Namco 163: where in vram pattern address a is, when its bank
        number ($e0 up) picks the console's own nametable RAM; else None."""
        v = self.mreg[_N_CHR + (a >> 10)]
        if v < 0xe0 or self.mreg[_N_CHRRAM] >> (a >> 12) & 1:
            return None
        return 0x2000 + 0x400 * (v & 1) + (a & 0x3ff)

    def _f7_command(self, now):
        """Apply a write to commands 13-15 made at cycle `now`."""
        self._f7_sync(now)
        cmd, val = self.f7_pending
        self.f7_pending = None
        if cmd == 13:                       # control; any write acknowledges
            self.irq_line = False
            self.irq_en = bool(val & 1)
            self.f7_run = bool(val & 0x80)
        elif cmd == 14:
            self.f7_cnt = (self.f7_cnt & 0xff00) | val
        else:
            self.f7_cnt = (self.f7_cnt & 0xff) | (val << 8)

    def _vrc_write(self, addr, val):
        """A write to a VRC2, VRC4, VRC6 or VRC7 register, as FCEUmm has them.
        Mapper 22 is VRC2 and has no IRQ. The others can carry either
        chip and are taken as VRC4 (a VRC2 game does not write what only
        VRC4 has) unless submapper 3 says VRC2. IRQ writes are left for
        the CPU loop, which knows the cycle."""
        r = self.mreg
        if self.mapper == VRC7:
            a = vrc7_register(self.submapper, addr)
        else:
            a = vrc_register(self.mapper, self.submapper, addr)
        reg, low = a >> 12, a & 3
        if self.mapper == VRC7:
            if reg == 8:
                r[_V_PRG + low] = val & 0x3f
            elif reg == 9:
                if low:                     # sound: ignored
                    return
                r[_V7_PRG2] = val & 0x3f
            elif reg < 0xe:
                r[_V_CHR + 2 * (reg - 0xa) + low] = val
            elif a == 0xe000:
                r[_V_MIRROR] = val & 3
                r[_V7_CTRL] = val
                self._cart_ram()
            else:
                self.f7_pending = ({0xe001: 'latch', 0xf000: 'control', 0xf001: 'ack'}[a], val)
                return
        elif self.mapper in VRC6:
            if reg == 8:
                r[_V_PRG] = val
            elif a == 0xb003:
                # (The CHR and nametable modes in the other bits are not
                # emulated, here or in FCEUmm.)
                r[_V_MIRROR] = (val >> 2) & 3
            elif reg == 0xc:
                r[_V_PRG + 1] = val
            elif reg in (0xd, 0xe):
                r[_V_CHR + 4 * (reg - 0xd) + low] = val
            else:
                if reg == 0xf and low < 3:
                    self.f7_pending = (('latch', 'control', 'ack')[low], val)
                return                      # (or sound: ignored)
        elif reg == 8:
            r[_V_PRG] = val & 0x1f
        elif reg == 0xa:
            r[_V_PRG + 1] = val & 0x1f
        elif reg == 9:
            if self.submapper == 3:
                r[_V_MIRROR] = val & 1
            elif low >= 2:
                r[_V_SWAP] = val
            elif val != 0xff:               # one VRC2 game writes $ff first:
                r[_V_MIRROR] = val & 3      # FCEUmm's exception
        elif reg < 0xf:
            # Each CHR bank number comes in two halves; VRC4's upper half
            # has five bits.
            i = _V_CHR + 2 * (reg - 0xb) + (low >> 1)
            if low & 1:
                r[i] = (r[i] & 0x0f) | (val & 0x1f) << 4
            else:
                r[i] = (r[i] & 0x1f0) | (val & 0x0f)
        else:
            if self.mapper != 22 and self.submapper != 3:
                self.f7_pending = (('latch_lo', 'latch_hi', 'control', 'ack')[low], val)
            return
        self._remap()

    def _vrc_sync(self, now):
        """Bring the VRC counter up to cycle `now`."""
        if self.irq_en:
            ticks = now - self.vrc_at
            if not self.vrc_cyc:
                ticks, self.vrc_acc = divmod(self.vrc_acc + 3 * ticks, 341)
            n = self.irq_cnt + ticks
            if n > 255:
                self.irq_line = True
                n = self.irq_latch + (n - 256) % (256 - self.irq_latch)
            self.irq_cnt = n
        self.vrc_at = now

    def _vrc_due(self):
        """Cycles from the last sync to the IRQ (the counter running)."""
        ticks = 256 - self.irq_cnt
        return ticks if self.vrc_cyc else -((self.vrc_acc - 341 * ticks) // 3)

    def _vrc_command(self, now):
        """Apply an IRQ register write made at cycle `now`. Any of them
        takes the IRQ line down (FCEUmm; on the chip only control and
        acknowledge do)."""
        self._vrc_sync(now)
        cmd, val = self.f7_pending
        self.f7_pending = None
        self.irq_line = False
        if cmd == 'latch':
            self.irq_latch = val
        elif cmd == 'latch_lo':
            self.irq_latch = (self.irq_latch & 0xf0) | (val & 0x0f)
        elif cmd == 'latch_hi':
            self.irq_latch = (self.irq_latch & 0x0f) | (val & 0x0f) << 4
        elif cmd == 'control':
            self.irq_en = bool(val & 2)
            self.vrc_ea = bool(val & 1)
            # (FCEUmm has no cycle mode and always counts lines.)
            self.vrc_cyc = bool(val & 4)
            self.vrc_acc = 0
            if self.irq_en or self.mapper in VRC24:
                self.irq_cnt = self.irq_latch
        else:
            self.irq_en = self.vrc_ea

    def _mmc5_units(self):
        """8 KB ROM unit in each slot from MMC5's PRG mode and registers.
        The bank numbers are in 8 KB units whatever the mode; a 16 KB or
        32 KB window ignores the low bit(s). Bit 7 clear in $5114-$5116
        maps work RAM there instead of ROM: games run from ROM, so that is
        counted (prg_ram_maps) but the ROM bank is kept in the slot."""
        r = self.mreg
        mode = r[_M5_PMODE]
        p0, p1, p2, p3 = r[_M5_PRG:_M5_PRG + 4]
        if mode == 0:
            b = p3 & 0x7c
            return (b, b + 1, b + 2, b + 3)
        if mode == 1:
            ram = not p1 & 0x80
            lo, hi = p1 & 0x7e, p3 & 0x7e
            want = (lo, lo + 1, hi, hi + 1)
        elif mode == 2:
            ram = not (p1 & p2) & 0x80
            lo = p1 & 0x7e
            want = (lo, lo + 1, p2 & 0x7f, p3 & 0x7f)
        else:
            ram = not (p0 & p1 & p2) & 0x80
            want = (p0 & 0x7f, p1 & 0x7f, p2 & 0x7f, p3 & 0x7f)
        if ram:
            self.prg_ram_maps += 1
        return want

    def _mmc5_wram(self, bank):
        """Put work RAM bank `bank` at $6000 (the old one is saved)."""
        old = self.wram_bank * 0x2000
        self.wram_banks[old:old + 0x2000] = self.mem[0x6000:0x8000]
        self.wram_bank = bank & 7
        new = self.wram_bank * 0x2000
        self.mem[0x6000:0x8000] = self.wram_banks[new:new + 0x2000]
        self.mreg[_M5_WRAM] = bank

    def _mmc1_ram_select(self):
        """The work RAM bank the MMC1 registers pick: CHR bits 2-3 with
        32 KB, bit 3 with 16 KB, or bit 4 with 16 KB and CHR ROM (whose
        banks use the lower bits)."""
        r = self.mreg[3]
        if len(self.mmc1_ram) > 0x4000:
            return (r >> 2) & 3
        return (r >> (4 if self.chr else 3)) & 1

    def _mmc1_ram_map(self):
        b = self._mmc1_ram_select()
        if b != self.mmc1_ram_bank:
            old, new = self.mmc1_ram_bank << 13, b << 13
            self.mmc1_ram[old:old + 0x2000] = self.mem[0x6000:0x8000]
            self.mem[0x6000:0x8000] = self.mmc1_ram[new:new + 0x2000]
            self.mmc1_ram_bank = b

    def _mmc5_read(self, addr):
        r = self.mreg
        if addr >= 0x5c00:
            # ExRAM, read as plain RAM. (In ExRAM modes 0 and 1 the chip
            # holds nametable or attribute data and CPU reads return open
            # bus; no game is known to depend on that.)
            return self.mem[addr]
        if addr == 0x5204:
            val = (r[_M5_IRQPEND] << 7) | (r[_M5_INFRAME] << 6)
            r[_M5_IRQPEND] = 0              # reading acknowledges the IRQ
            self.irq_line = False
            return val
        if addr == 0x5205:
            return (r[_M5_MUL] * r[_M5_MUL + 1]) & 0xff
        if addr == 0x5206:
            return (r[_M5_MUL] * r[_M5_MUL + 1]) >> 8
        return self.bus                     # sound status etc.: not emulated

    def _mmc5_write(self, addr, val):
        r = self.mreg
        if addr >= 0x5c00:
            self.mem[addr] = val            # ExRAM (see _mmc5_read)
            return
        if addr == 0x5100:
            r[_M5_PMODE] = val & 3
        elif addr == 0x5101:
            r[_M5_CMODE] = val & 3
        elif addr in (0x5102, 0x5103):
            # Work RAM takes writes only while $5102 = 2 and $5103 = 1.
            r[_M5_PROT + addr - 0x5102] = val & 3
            self.wram_wr = r[_M5_PROT] == 2 and r[_M5_PROT + 1] == 1
            return
        elif addr == 0x5104:
            r[_M5_EXMODE] = val & 3
            return
        elif addr == 0x5105:
            r[_M5_NTMAP] = val
        elif addr in (0x5106, 0x5107):
            r[_M5_FILL + addr - 0x5106] = val if addr == 0x5106 else val & 3
        elif addr == 0x5113:
            self._mmc5_wram(val)
            return
        elif 0x5114 <= addr <= 0x5117:
            r[_M5_PRG + addr - 0x5114] = val
        elif 0x5120 <= addr <= 0x512b:
            # The upper bits ($5130) are taken when the bank is written.
            i = addr - 0x5120
            r[_M5_CHR + i] = val | (r[_M5_CHRHI] << 8)
            r[_M5_CHRSET] = 0 if i < 8 else 1
        elif addr == 0x5130:
            r[_M5_CHRHI] = val & 3
            return
        elif addr == 0x5203:
            r[_M5_IRQCMP] = val
            return
        elif addr == 0x5204:
            r[_M5_IRQEN] = val >> 7
            self.irq_line = bool(r[_M5_IRQPEND] and r[_M5_IRQEN])
            return
        elif addr in (0x5205, 0x5206):
            r[_M5_MUL + addr - 0x5205] = val
            return
        else:
            # Sound ($5000-$5015), the vertical split ($5200-$5202) and
            # the rest are not emulated: writes are ignored.
            return
        self._remap()                       # also notes mid-frame changes

    def _mmc5_line(self, line):
        """End of visible scanline `line`: MMC5 sees the PPU start fetching
        the next line, counts it, and raises its IRQ when the count reaches
        $5203. So a compare value of N interrupts just before line N is
        drawn (0 never does). line -1 is the pre-render line."""
        r = self.mreg
        if not self.mask & 0x18:
            r[_M5_INFRAME] = 0
        elif line < 0 or not r[_M5_INFRAME]:
            r[_M5_INFRAME] = 1              # first line of a frame
            r[_M5_LINE] = 0
            r[_M5_IRQPEND] = 0
        else:
            r[_M5_LINE] += 1
            if r[_M5_LINE] == r[_M5_IRQCMP]:
                r[_M5_IRQPEND] = 1
        self.irq_line = bool(r[_M5_IRQPEND] and r[_M5_IRQEN])

    def _store(self, slot):
        """Copy one slot's log window back to the per-ROM-offset logs."""
        off = self.slots[slot]
        w = slot << 13
        # The code window starts empty at each mapping (see _remap): what
        # it holds ran in this slot, and joins the per-ROM log.
        win = self.code[w:w + 0x2000]
        if win.count(1):
            ran = int.from_bytes(win, 'big')
            for store in (self.rom_code, self.rom_slot[slot]):
                store[off:off + 0x2000] = (
                    int.from_bytes(store[off:off + 0x2000], 'big') | ran).to_bytes(0x2000, 'big')
        for win, store in ((self.data, self.rom_data),):
            if self.slots.count(off) > 1:   # same bank visible twice: merge
                store[off:off + 0x2000] = bytes(
                    p | q for p, q in zip(store[off:off + 0x2000],
                                          win[w:w + 0x2000]))
            else:
                store[off:off + 0x2000] = win[w:w + 0x2000]

    def _close_ctx(self):
        """Note which slots ran code under the mapping that is ending."""
        if self.slots[0] < 0:
            return
        code = self.code
        mask = 0
        for slot in range(4):
            w = slot << 13
            if code.count(1, w, w + 0x2000) > self._cnt[slot]:
                mask |= 1 << slot
        self._ctx[3] |= mask

    def _open_ctx(self):
        ctx = self.ctxs.get(tuple(self.slots))
        if ctx is None:
            ctx = self.ctxs[tuple(self.slots)] = [set(), {}, {}, 0, set()]
        self._ctx = ctx
        self.readers, self.indirect, self.idle = ctx[0], ctx[1], ctx[2]
        self.calls = ctx[4]
        code = self.code
        self._cnt = [code.count(1, s << 13, (s << 13) + 0x2000) for s in range(4)]

    def flush(self):
        """Bring the per-ROM-offset logs up to date (banked boards)."""
        if self.banked:
            self._close_ctx()
            for slot in range(4):
                self._store(slot)
            self._open_ctx()

    def one_screen_page(self, regs=None):
        """The nametable a single-screen board shows (0 or 1), or None
        when the board is not in a single-screen mode."""
        r = self.mreg if regs is None else regs
        if self.mapper == 7:
            return r[9]
        if self.mapper in MMC1_LIKE and self.banked and (r[2] & 3) < 2:
            return r[2] & 1
        if self.mapper == HC161 and self.submapper != 3 or self.mapper == 152:
            return r[1]
        if self.mapper == FME7 and self.banked and r[_F7_MIRROR] & 2:
            return r[_F7_MIRROR] & 1
        if self.vrc and r[_V_MIRROR] & 2:
            return r[_V_MIRROR] & 1
        if self.fcg and r[_B_MIRROR] & 2:
            return r[_B_MIRROR] & 1
        if self.mapper == H3001 and self.banked and r[_H_MIRROR] & 1:
            return 0
        if self.s4 and r[_S4_MIRROR] & 2:
            return r[_S4_MIRROR] & 1
        if self.mapper == 210 and self.submapper != 1 and not r[_N_MIRROR] & 1:
            return r[_N_MIRROR] >> 1
        return None

    def _reg_vertical(self, regs=None):
        """Vertical (True) or horizontal (False) mirroring as the board's
        register or its wiring sets it; None for a single-screen mode or no register."""
        if self.nt_wired:
            return self.mirror == 'v'
        r = self.mreg if regs is None else regs
        if self.mapper == HC161 and self.submapper == 3:
            return bool(r[1])           # (whatever the header's flags say)
        if self.mirror == '4' or self.one_screen_page(regs) is not None:
            return None
        if self.mapper in MMC1_LIKE and self.banked:
            return (r[2] & 3) == 2
        if self.mapper in (CALTRON, ACTION52, MAXI15, NTD03) and self.banked:
            return not r[1]
        if self.s4:
            return not r[_S4_MIRROR] & 1
        if self.mapper in (4, 119, 64, MMC3_X2, TXC189) and r[9] & 2:
            return not r[9] & 1
        if self.mapper in CHR_LATCH and self.banked:
            return not r[5] & 1
        if self.mapper == VRC1:
            return not r[_K_MODE] & 1
        if self.mapper == FME7 and self.banked:
            return not r[_F7_MIRROR] & 1
        if self.vrc:
            return not r[_V_MIRROR] & 1
        if self.fcg:
            return not r[_B_MIRROR] & 1
        if self.mapper == H3001 and self.banked:
            return not r[_H_MIRROR]
        if self.mapper == X1_005 and self.banked:
            return bool(r[_X_MIRROR])
        if self.mapper == TC0190 and self.banked:
            return not r[_T3_MIRROR]
        if self.mapper == 210 and self.banked:
            return r[_N_MIRROR] == 1
        if self.fds:
            return not r[0] & 8                 # $4025 bit 3: horizontal
        return None

    def nt_page(self, k, regs=None):
        """The physical nametable (0 or 1) logical table k (0-3) is under
        the mirroring in effect, or None when that is not known. Namco 163:
        8 and up is a CHR ROM bank shown as a nametable (bank + 8, so that
        page * $400 + $2000 lies past the 16 KB of video memory). Sunsoft-4
        can show two such banks in place of the two tables."""
        if self.s4 and self.chr:
            r = self.mreg if regs is None else regs
            m = r[_S4_MIRROR]
            if m & 0x10:
                k = (k & 1, k >> 1, 0, 1)[m & 3]
                return 8 + (0x80 | r[_S4_NT + k]) % (len(self.chr) >> 10)
        if self.n163:
            v = (self.mreg if regs is None else regs)[_N_NT + k]
            return v & 1 if v >= 0xe0 or not self.chr else 8 + v % (len(self.chr) >> 10)
        if self.mapper == X1_NT:
            return (self.mreg if regs is None else regs)[_X_CHR + (k >> 1)] >> 7
        if self.mapper == N108_NT:
            return (self.mreg if regs is None else regs)[1 + (k >> 1)] >> 5 & 1
        if self.mapper in TXS_NT and self.banked:
            # The board decodes a nametable fetch like a pattern fetch at
            # the same address less $2000: bit 7 of the CHR register that
            # serves it picks the table.
            r = self.mreg if regs is None else regs
            if r[0] & 0x80:
                reg = r[3 + k]
            elif self.mapper in RAMBO1 and r[0] & 0x20:
                reg = (r[1], r[10], r[2], r[11])[k]
            else:
                reg = r[1 + (k >> 1)]
            return (reg >> 7) & 1
        p = self.one_screen_page(regs)
        if p is not None:
            return p
        vert = self._reg_vertical(regs)
        if vert is None:
            return None
        return k & 1 if vert else k >> 1

    def _nt_fold(self, va):
        """Nametable address -> where it is kept. Single-screen modes
        always reach their one physical table; otherwise the four logical
        tables are kept apart (and mirrored when drawn) until the game has
        switched mirroring, after which the mirroring decides."""
        p = self.nt_page((va >> 10) & 3) if self.nt_active else self.one_screen_page()
        return va if p is None else 0x2000 + (p << 10) + (va & 0x3ff)

    def _nt_write_fold(self, va):
        vert = self._reg_vertical()
        if vert is not None and not self.nt_active:
            # The game has set the mirroring: the hardware folds the four
            # logical tables onto two, so fold them now (with the mode
            # earlier writes were made under, if any).
            self._nt_activate(vert if self._nt_mode is None else self._nt_mode)
            self._nt_mode = vert
        return self._nt_fold(va)

    def _nt_activate(self, was_vertical):
        """Fold the four logical tables into the two physical ones the
        previous mirroring made them: each physical table takes the copy
        kept in its own place, or else the other one mapped to it."""
        v = self.vram
        tab = [bytes(v[0x2000 + 0x400 * k:0x2400 + 0x400 * k]) for k in range(4)]
        pairs = ((0, 2), (1, 3)) if was_vertical else ((0, 1), (2, 3))
        for page, (a, b) in enumerate(pairs):
            keep = tab[a] if any(tab[a]) or not any(tab[b]) else tab[b]
            v[0x2000 + 0x400 * page:0x2400 + 0x400 * page] = keep
        v[0x2800:0x3000] = bytes(0x800)
        self.nt_active = True

    def coverage(self):
        """A number that grows whenever something new is executed or read."""
        if self.banked:
            self.flush()
            return self.rom_code.count(1) * 4 + self.rom_data.count(1)
        return self.code.count(1) * 4 + self.data.count(1)

    def _rambo_clock(self, line, cycles):
        """RAMBO-1's counter after a scanline (line -1: the pre-render
        line; None: a stretch of vblank): in scanline mode one tick per
        line while rendering is on, in cycle mode one per four CPU
        cycles. The IRQ comes when it passes below zero, as FCEUmm has
        it (its splits land on the same lines as ours that way)."""
        rb = self.rambo
        if rb[1]:
            rb[2] += cycles
            ticks, rb[2] = divmod(rb[2], 4)
        elif line is not None and line != 240 and self.mask & 0x18:
            rb[0] = 0
            ticks = 1
        else:
            return
        for _ in range(ticks):
            self.irq_cnt = (self.irq_cnt - 1) & 0xff
            if self.irq_cnt == 0xff and self.irq_en:
                rb[0] = 1
                self.irq_line = True

    def _mapper_write(self, addr, val):
        r = self.mreg
        m = self.mapper
        if m in MMC1_LIKE:
            if val & 0x80:
                r[0] = r[1] = 0
                r[2] |= 0x0c
            else:
                r[0] |= (val & 1) << r[1]
                r[1] += 1
                if r[1] == 5:
                    r[2 + ((addr >> 13) & 3)] = r[0]
                    r[0] = r[1] = 0
                    if m == NWC and 0xa000 <= addr < 0xc000:
                        self._nwc_control()
        elif m in RAMBO1:
            a = addr & 0xe001
            rb = self.rambo
            if a == 0x8000:
                r[0] = val
            elif a == 0x8001:
                i = r[0] & 15
                if i < 8:
                    r[1 + i] = val
                elif i in (8, 9):
                    r[2 + i] = val
                elif i == 15:
                    r[12] = val
            elif a == 0xa000:
                if m == 64:
                    r[9] = 2 | (val & 1)
                    if self.cur_line >= 0:
                        self.bank_log.append((self.cur_line, tuple(r)))
                return
            elif a == 0xc000:
                self.irq_latch = val
                if rb[0]:
                    self.irq_cnt = val
                return
            elif a == 0xc001:
                rb[0] = 1
                rb[1] = val & 1
                self.irq_cnt = self.irq_latch
                return
            elif a in (0xe000, 0xe001):
                self.irq_en = a == 0xe001
                if not self.irq_en:
                    self.irq_line = False
                if rb[0]:
                    self.irq_cnt = self.irq_latch
                return
            else:
                return
        elif m in MMC3_LIKE:
            if m in N108:
                if addr >= 0xa000:
                    return
                if not addr & 1:
                    val &= 7
            if addr < 0xa000:
                if addr & 1:
                    r[1 + (r[0] & 7)] = val
                else:
                    r[0] = val
            elif addr < 0xc000:
                if addr & 1 and m == MMC3_X2:
                    r[_X2_RAM] = val & 0xc0
                if not addr & 1 and m in (4, 119, MMC3_X2, TXC189):
                    r[9] = 2 | (val & 1)    # mirroring
                    if self.cur_line >= 0:  # switched mid-picture
                        self.bank_log.append((self.cur_line, tuple(r)))
                return
            elif addr < 0xe000:
                if addr & 1:
                    self.irq_cnt = 0
                    self.irq_reload = True
                else:
                    self.irq_latch = val
                return
            else:
                if addr & 1:
                    self.irq_en = True
                else:
                    self.irq_en = False
                    self.irq_line = False
                return
        elif m in (2, UNROM_LOW):           # (bus conflicts are not emulated)
            r[0] = val & 7 if m == UNROM_LOW else val
        elif m == HC161:                    # CCCC MPPP
            r[0] = val & 7
            r[1] = val >> 3 & 1
            r[9] = val >> 4                 # CHR bank
        elif m == 70:                       # PPPP CCCC
            r[0] = val >> 4
            r[9] = val & 15
        elif m == 152:                      # MPPP CCCC
            r[0] = val >> 4 & 7
            r[1] = val >> 7
            r[9] = val & 15
        elif m == VRC1:
            i = (addr >> 12) - 8
            if i in (3, 5):
                return
            r[(0, 3, 1, 0, 2, 0, 4, 5)[i]] = val & 0x0f
        elif m == 71:
            if addr < 0xc000:
                return
            r[0] = val
        elif m == 232:
            if addr < 0xc000:
                r[1] = (val >> 3) & 3
                if self.submapper == 1:     # Aladdin Deck Enhancer: the two lines are crossed
                    r[1] = r[1] >> 1 | (r[1] & 1) << 1
            else:
                r[0] = val & 3
        elif m == 7:
            r[0] = val & 0x0f
            r[9] = (val >> 4) & 1           # which nametable fills the screen
        elif m in (11, 144):
            if m == 144:
                # Death Race: a resistor on D0 lets the ROM win the bus conflict
                # on that bit; the others are wired-and.
                val = self.mem[addr] & (val | 1)
            r[0] = val & 3
            r[9] = val >> 4                 # CHR bank, for lab.py's renderer
        elif m == 148:                      # Sachen SA-008-A: mapper 79's bits, at $8000
            val &= self.mem[addr]           # (bus conflict)
            r[0] = val >> 3 & 1
            r[9] = val & 7
        elif m == 66:
            r[0] = (val >> 4) & 3
            r[9] = val & 3
        elif m == ACTION52:                 # the address: 1.MC CPPP PPS. HHHH, data ......LL
            r[0] = addr >> 6 & 0x7f
            r[1] = addr >> 13 & 1           # 1: horizontal mirroring
            r[2] = addr >> 5 & 1            # 1: one 16 KB bank, twice
            r[9] = (addr & 15) << 2 | val & 3
        elif m in TXC:                      # any write to ROM: the chip's counter
            v = r[_A_CNT]                   # goes out to the bank lines
            if m == TXC132:
                r[0], r[9] = v >> 2, v & 3
            else:
                r[0] = v
        elif m in (PCI556, TC112, TXC189, JF11):
            return
        elif m == RACERMATE:
            if addr >= 0xc000:              # applied by the CPU loop, which
                self.f7_pending = ('racer', val)        # knows the cycle
                return
            r[0] = val >> 6                 # PP.. CCCC
            r[9] = val & 15
        elif m == N715021:                  # the address: .... .... .... PPCC
            r[0] = addr >> 2 & 3
            r[9] = addr & 3
        elif m == NTD03:                    # the address: 1PPP PMCC Sp.. .CCC
            r[0] = addr >> 10 & 0x1e | addr >> 6 & 1
            r[1] = addr >> 10 & 1           # 1: horizontal mirroring
            r[2] = addr >> 7 & 1            # 1: one 16 KB bank, twice
            r[9] = addr >> 5 & 0x18 | addr & 7
        elif m == RUMBLE:                   # .CCC ...P, within what $6000 picked
            r[0] = r[0] & 0x1e | val & 1
            r[9] = r[9] & 0x78 | val >> 4 & 7
        elif m == CALTRON:                  # CHR bank within the 32 KB $6000 picked
            if not r[0] & 4:
                return
            r[9] = r[9] & 0x0c | val & self.mem[addr] & 3       # (bus conflict)
        elif m == MAXI15:                   # (a write meets the ROM's byte on the bus)
            if addr >= 0xff80:
                self._maxi15(addr, val & self.mem[addr])
            return
        elif m == SUNSOFT4:
            r[(addr >> 12) - 8] = val
            self._cart_ram()
        elif m in (34, 241):             # BNROM; 241 is the same with work RAM
            r[0] = val
        elif m in CHR_LATCH:
            # $a000 PRG bank (MMC2: 8 KB, MMC4: 16 KB), $b000/$c000 CHR
            # $0000 for latch FD/FE, $d000/$e000 CHR $1000 for latch FD/FE,
            # $f000 mirroring.
            if addr < 0xa000:
                return
            i = (addr >> 12) - 0xa
            r[i] = val & (0x0f if i == 0 else 0x1f if i < 5 else 1)
        elif m == FME7:
            if addr < 0xa000:
                r[_F7_CMD] = val & 0x0f
                return
            if addr >= 0xc000:              # the sound chip some boards have
                return
            if r[_F7_CMD] > 12:             # applied by the CPU loop, which
                self.f7_pending = (r[_F7_CMD], val)     # knows the cycle
                return
            r[r[_F7_CMD]] = val
        elif self.vrc:
            self._vrc_write(addr, val)
            return
        elif m in NAMCO:
            self._namco_write(addr, val)
            return
        elif m == H3001:
            self._h3_write(addr, val)
            return
        elif m == TC0190:
            i = addr & 3 | addr >> 11 & 4
            if addr >= 0xc000:
                return
            r[i] = val if i > 1 else val & 0x3f
            if not i:
                r[_T3_MIRROR] = val >> 6 & 1
        elif self.fcg:
            if self.submapper != 4:
                self._fcg_write(addr, val)
            return
        else:
            return                          # MMC5: ROM writes do nothing
        self._remap()

    def _nwc_control(self):
        """NES-EVENT: $a000 has been written. Bit 4 holds the timer at
        zero and takes its IRQ down; clearing it lets it run."""
        r = self.mreg
        if r[3] & 0x10:
            self.nwc_from = None
            self.irq_line = False
            if r[_NW_INIT] == 1:
                r[_NW_INIT] = 2
        else:
            if self.nwc_from is None:
                self.nwc_from = self.cyc_total + self._rcyc
            r[_NW_INIT] = r[_NW_INIT] or 1

    def _maxi15(self, addr, val):
        """Maxi 15: an access to $ff80-$ffff with val on the bus. Reads
        count as writes do: a game reads the ROM byte that holds the value.
        (https://www.nesdev.org/wiki/INES_Mapper_234) Instruction fetches
        would count too, but are not looked at here: the games with code at
        those addresses have the game register locked by then. Bits 4 and 5
        of that register pick a second pair of ROMs, which no US cartridge
        has, and are only kept for the lock."""
        r = self.mreg
        if addr < 0xffa0:                   # MOQq BBBb: the game, once
            if r[2] & 0x3f:
                return
            r[2] = val
        elif 0xffe8 <= addr < 0xfff8:       # .cCC ...P: banks within it
            r[3] = val
        else:
            return
        game, page = r[2], r[3]
        r[1] = game >> 7                    # 1: horizontal mirroring
        if game & 0x40:                     # 64 KB PRG, 64 KB CHR (NINA-03)
            r[0] = game & 14 | page & 1
            r[9] = (game & 14) << 2 | page >> 4 & 7
        else:                               # 32 KB PRG, 32 KB CHR (CNROM)
            r[0] = game & 15
            r[9] = (game & 15) << 2 | page >> 4 & 3
        self._remap()

    def _x1_write(self, addr, val):
        """A write to $6000-$7fff on the Taito X1-005."""
        r = self.mreg
        if addr >= 0x7f00:
            if r[_X_RAM] == 0xa3:           # 128 bytes, seen twice
                self.mem[addr & ~0x80] = self.mem[addr | 0x80] = val
        elif addr & 0xff70 == 0x7e70:
            i = addr & 15
            if i < 6:
                r[_X_CHR + i] = val
            elif i in (8, 9):
                r[_X_RAM] = val
                return
            elif i >= 10:
                r[_X_PRG + (i - 10 >> 1)] = val & 0x3f
            elif i == 6 and self.mapper == X1_005:
                r[_X_MIRROR] = val & 1
            else:
                return
            self._remap()

    def _dmc_mark(self):
        """Log the sample the DMC channel is about to play as data read
        from ROM (it wraps from $ffff to $8000), with no reading
        instruction: the slots it sits in count as read."""
        a, n = self.dmc_addr - 0x8000, self.dmc_len
        data = self.data
        while n > 0:
            k = min(n, 0x8000 - a)
            data[a:a + k] = b'\x01' * k
            for b in range(a >> 13, ((a + k - 1) >> 13) + 1):
                self.readers.add(0x8000 + (b << 13) if b << 13 >= a else 0x8000 + a)
            n -= k
            a = 0

    # ---- save states --------------------------------------------------
    _STATE = ('a', 'x', 'y', 'sp', 'pc', 'c', 'v', 'd', 'i', 'rz', 'rn',
              'ctrl', 'mask', 'vbl', 's0', 'nmi', 'latch', 'vaddr', 'vbuf',
              'oamaddr', 'strobe', 'frames', 'irq_line', 'irq_latch',
              'irq_cnt', 'irq_reload', 'irq_en', 'scx', 'scy', 'sc_nt',
              'dmc_left', 'dmc_next', 'dmc_len', 'dmc_period', 'dmc_loop')
    # (dmc_addr rides in the snapshot's extra dict: older states lack it)

    def snapshot(self):
        """Machine state (not the trace logs) as an opaque value."""
        snap = (tuple(getattr(self, k) for k in self._STATE),
                bytes(self.mem[:0x800]), bytes(self.mem[0x6000:0x8000]),
                bytes(self.vram), bytes(self.oam), tuple(self.pad_shift),
                tuple(self.mreg))
        if self.mapper == MMC5 and self.banked:     # all work RAM, and ExRAM
            self._mmc5_wram(self.wram_bank)
            snap += ((bytes(self.wram_banks), bytes(self.mem[0x5c00:0x6000])),)
        extra = {}
        if self.nt_active or self._nt_mode is not None:
            extra.update(nt_active=self.nt_active, nt_mode=self._nt_mode)
        if self.dmc_irq or self.dmc_irq_en:
            extra.update(dmc_irq=self.dmc_irq, dmc_irq_en=self.dmc_irq_en)
        extra['cyc_total'] = self.cyc_total
        if self.nt_clock and not self.nt_active:
            import array
            extra['nt_seq'] = array.array('I', self.nt_seq).tobytes()
        if self.dmc_addr != 0xc000:
            extra['dmc_addr'] = self.dmc_addr
        extra['fc'] = (self.fc_mode5, self.fc_inhibit, self.fc_irq, self.fc_next)
        if self.region != 'ntsc':
            extra['region'] = self.region     # (read by lab.py; restore leaves it)
        if self._irq_delay:
            extra['irq_delay'] = True
        if self._over:
            extra['over'] = self._over
        if self.by_lines:
            extra['by_lines'] = True
        if self.port2 != 'pad':
            extra['port2'] = (self.port2, self.aim)
        if self.mapper in RAMBO1:
            extra['rambo'] = tuple(self.rambo)
        if self.mapper == FME7 and self.banked:
            ram = self.mem[0x6000:0x8000] if self.f7_at6000 == 'ram' else self.f7_ram
            extra['f7'] = (self.f7_cnt, self.f7_at, self.f7_run, bytes(ram))
        if self.vrc:
            extra['vrc'] = (self.vrc_acc, self.vrc_at, self.vrc_ea, self.vrc_cyc)
        if self.cc:
            extra['cc'] = (self.f7_cnt, self.f7_at, self.f7_run, self.cc_latch,
                           bytes(self.chip_ram), [e.snapshot() for e in self.eeproms])
        if self.nwc:
            extra['nwc'] = (self.nwc_from, self.dip)
        if self.racer:
            extra['racer'] = (self.racer_from, bytes(self.chr))
        elif self.bank_ram:
            extra['chr_ram'] = bytes(self.chr)
        if self.tq:
            extra['tq_ram'] = bytes(self.chr[-0x2000:])
        if self.fds:
            extra['fds'] = (self.fds.snapshot(), bytes(self.mem[0x8000:0xe000]), self._fds_dots)
        if self.banked and self.mmc1_ram is not None:
            extra['mmc1_ram'] = bytes(self.mmc1_ram)  # (the mapped bank is in mem)
        if extra:
            snap += (extra,)
        return snap

    def restore(self, snap):
        regs, ram, wram, vram, oam, shift, mreg = snap[:7]
        if len(regs) == len(self._STATE) + 1:     # saved before 'poll' went
            regs = regs[:22] + regs[23:]
        self.mreg = list(mreg)
        if self.banked:
            if self.mmc1_ram is not None:
                x = snap[-1] if isinstance(snap[-1], dict) else {}
                self.mmc1_ram[:] = x.get('mmc1_ram', bytes(len(self.mmc1_ram)))
                self.mmc1_ram_bank = self._mmc1_ram_select()
            if self.mapper == FME7:
                self.f7_cnt, self.f7_at, self.f7_run, self.f7_ram[:] = snap[-1]['f7']
                self.f7_pending = None
                if self.f7_at6000 == 'ram':
                    self.f7_at6000 = None   # what is there now is not to be kept
            self._remap()
        for k, val in zip(self._STATE, regs):
            setattr(self, k, val)
        self.mem[:0x800] = ram
        extra = snap[-1] if len(snap) > 7 and isinstance(snap[-1], dict) else {}
        self.nt_active = extra.get('nt_active', self.mapper in NT_REG or self.mapper in CYCLE_IRQ)
        self.rambo = list(extra.get('rambo', (0, 0, 0)))
        self._nt_mode = extra.get('nt_mode')
        self.dmc_irq = extra.get('dmc_irq', False)
        self.dmc_irq_en = extra.get('dmc_irq_en', False)
        self.cyc_total = extra.get('cyc_total', 0)
        if self.vrc:
            self.vrc_acc, self.vrc_at, self.vrc_ea, self.vrc_cyc = extra.get(
                'vrc', (0, self.cyc_total, False, False))
            self.f7_pending = None
            self._cart_ram()
        if self.cc:
            self.f7_cnt, self.f7_at, self.f7_run, self.cc_latch, self.chip_ram[:], ee = extra['cc']
            for e, x in zip(self.eeproms, ee):
                e.restore(x)
            self.f7_pending = None
            self._cart_ram()
        if 'nt_seq' in extra and not self.nt_active:
            import array
            self.nt_seq = list(array.array('I', extra['nt_seq']))
        else:
            self.nt_seq = [0] * 0x1000
        self.nt_clock = max(self.nt_seq)
        if self.nwc:
            self.nwc_from, self.dip = extra['nwc']
        if self.racer:
            self.racer_from, self.chr[:] = extra['racer']
            self.f7_pending = None
        elif self.bank_ram:
            self.chr[:] = extra['chr_ram']
        if self.s4:
            self._cart_ram()
        self.dmc_addr = extra.get('dmc_addr', 0xc000)
        # A state saved before the frame counter was kept says nothing about
        # $4017. Take its IRQ as inhibited: the tracer that made the
        # state never raised one, and a game that turned it off at boot
        # would otherwise get interrupts it does not expect.
        self.fc_mode5, self.fc_inhibit, self.fc_irq, self.fc_next = extra.get(
            'fc', (False, True, False, self.cyc_total + self.FC_FIRST))
        self._irq_delay = extra.get('irq_delay', False)
        self._over = extra.get('over', 0)
        self.by_lines = extra.get('by_lines', False)
        self.port2, self.aim = extra.get('port2', ('pad', None))
        if self.tq:
            self.chr[-0x2000:] = extra.get('tq_ram', bytes(0x2000))
        if self.fds:
            st, ram, self._fds_dots = extra['fds']
            self.fds.restore(st)
            self.mem[0x8000:0xe000] = ram
            self.f7_pending = None
        if len(snap) > 7 and not isinstance(snap[7], dict):
            banks, exram = snap[7]
            self.wram_banks[:] = banks
            self.wram_bank = mreg[_M5_WRAM] & 7
            self.mem[0x5c00:0x6000] = exram
            p = mreg[_M5_PROT:_M5_PROT + 2]
            self.wram_wr = p[0] == 2 and p[1] == 1
        self.mem[0x6000:0x8000] = wram
        self.vram[:] = vram
        if self.nt_wired and not self.nt_active:    # saved with four tables
            self._nt_activate(self.mirror == 'v')
        self.vbuf_off = -1
        if len(self.chr) > 0x2000:
            for b in range(0, len(self.chr), 0x2000):
                if self.chr[b:b + 0x2000] == bytes(vram[:0x2000]):
                    self.cnrom_bank = b
                    break
            if not self.banked and self.mapper != SUNSOFT1:
                self.mreg[8] = self.cnrom_bank >> 13
        self.oam[:] = oam
        self.pad_shift = list(shift)
        self._s0_cyc = NO_HIT

    # ---- one frame --------------------------------------------------
    def set_region(self, region):
        """Use the timing of TV system `region` ('ntsc' or 'pal'). At
        power-on this is as if the console were that one; later (a state
        made under the other system) the frame counter and DMC rate carry
        over as they are."""
        if region not in TIMING:
            raise ValueError(f'unknown region {region!r}')
        old = self.region
        self.region = region
        for k, v in TIMING[region].items():
            setattr(self, k, v)
        if old is not None and old != region:
            prev = TIMING[old]['DMC_PERIOD']
            if self.dmc_period in prev:
                self.dmc_period = self.DMC_PERIOD[prev.index(self.dmc_period)]
            if self.cyc_total == 0:
                self.fc_next = self.FC_FIRST - self.FC_POWERON_VBL

    def disk(self, command):
        """Famicom Disk System: 'eject', or 'side:N' to put side N
        (0-based, the image's order) in the drive. A swap is an eject,
        some frames with the drive empty (the game waits to see it), then
        an insert: the script gives the frames."""
        if not self.fds:
            raise EmuError('not a disk game')
        if command == 'eject':
            self.fds.eject()
        elif command.startswith('side:'):
            self.fds.insert(int(command[5:]))
        else:
            raise ValueError(f'disk command {command!r}: eject or side:N')

    def plug(self, device):
        """Plug a device into port 2: 'pad', 'powerpad' or 'zapper'. The
        Zapper senses light as the beam passes, so the picture is then run a
        line at a time (the game sees the same cycle totals)."""
        self.port2 = device
        if device == 'zapper':
            self.by_lines = True

    def frame(self, action=0, action2=0):
        """Advance one video frame with the given joypad bitmasks
        (A=1 B=2 SELECT=4 START=8 U=16 D=32 L=64 R=128)."""
        self.pad[0] = action & 0xff
        self.pad[1] = action2 | (action >> 8) & 0xff   # movies carry pad 2 in the high byte
        self.pp = (action >> PP_SHIFT) & 0xfff
        self.trigger = bool(action & ZAP_TRIGGER)
        if action & MOVIE_RESET:
            self.soft_reset()
        self.vbl = 1
        self._ovf_last = self._ovf_cyc is not None
        self._ovf_cyc = None
        dot_at = None
        if self.region == 'pal':
            # A dot is 5/16 of a cycle, so nothing but the frame's start
            # falls on a whole cycle: 33247.5 cycles a frame, vblank ends
            # 7459.375 cycles in, a line is 106.5625. Each point in the
            # frame is placed from its dot (dot_at), not from rounded
            # per-line figures.
            dot_at = self._pal_dots()
            self.FRAME_CYCLES = dot_at(PAL_LINES * 341)
            self.VBLANK_END = dot_at(PAL_VBLANK)
            self.PRE_RENDER = dot_at(PAL_VBLANK + 280) - self.VBLANK_END
        FRAME_CYCLES, VBLANK_END, PRE_RENDER, SCANLINE = (
            self.FRAME_CYCLES, self.VBLANK_END, self.PRE_RENDER, self.SCANLINE)
        if self.fds and not dot_at:
            # FDS games load for seconds with the CPU running free of the
            # NMI, so the frame's length shows: 262 * 341 dots less one
            # on every other frame, as FCEUmm has it (whether rendering
            # is on or not), 29780.5 cycles a frame on average. Carts
            # keep 29781.
            # (Frames start on the cycle FCEUmm's CPU reaches the frame's
            # first dot by, its dot count / 3 rounded up: _fds_dots is
            # that rounding's slack, in dots.)
            dots = 262 * 341 - (self.frames & 1)
            slack = (self._fds_dots - dots) % 3
            FRAME_CYCLES = (dots + slack - self._fds_dots) // 3
            self._fds_dots = slack
        MMC3_CLOCK, DOT256, MID_LINE, DOTS = (
            self.MMC3_CLOCK, self.DOT256, self.MID_LINE, self.DOTS)
        self._ovf_clear = self.cyc_total + self._over + VBLANK_END
        # (PAL: the last frame's final instruction ran past the frame's
        # end by -_over cycles, which this frame has already had; see
        # _frame_done)
        nmi_at = dot_at(12) if dot_at else self.NMI_DELAY
        over = self._exec(nmi_at + self._over)
        if self.ctrl & 0x80:
            # Switched on by the very last instruction: one more runs first
            # (as in _io_write; Space Harrier's bank switch relies on it).
            self.nmi = 2 if self._nmi_on == self.cyc_total else True
        over = self._exec(VBLANK_END - nmi_at + over)
        self._ovf_cyc = self._overflow_cycle()
        if self.mapper in RAMBO1 and self.banked:
            self._rambo_clock(None, VBLANK_END)   # cycle mode counts in vblank too
            self._rambo_clock(-1, 0)              # the pre-render line
        self.vbl = 0
        self.s0 = 0
        self._s0_cyc = NO_HIT
        if self._nt_mode is not None and not self.nt_active and self.mask & 0x18:
            # Drawn under another mirroring than the tables were written in.
            if self._reg_vertical() not in (None, self._nt_mode):
                self._nt_activate(self._nt_mode)
        y0 = self.oam[0]
        # Mapper registers at the top of the picture, then each change
        # and the scanline it happened on (for lab.py's renderer).
        self.bank_log = [(0, tuple(self.mreg))]
        self.scroll_log = []
        self.ctrl_log = [(0, self.ctrl)]
        self.mask_log = [(0, self.mask)]
        self._blank_addr = False
        # The palette at the top of the picture, then after each change
        # made while it is drawn (for lab.py's renderer).
        self.pal_log = [(0, bytes(self.vram[0x3f00:0x3f20]))]
        self.oam_log = [(0, bytes(self.oam))]
        mmc5 = self.mapper == MMC5 and self.banked
        # A PPUMASK write is drawn from its own line when the line loop
        # below runs it (an MMC3 IRQ handler starts a line, in the
        # horizontal blank before it), from the next one otherwise (after
        # a sprite-0 hit, late in its line).
        f7 = self.cycle_irq
        self._mask_next = 0 if (self.mapper in MMC3_LIKE or mmc5 or f7
                                or self.mapper in CHR_LATCH) else 1
        if self.mapper in MMC3_LIKE or mmc5 or f7 or self.mapper in CHR_LATCH:
            self.scroll_log = [(0, self.scx, self.scy,
                                self.sc_nt, self.ctrl)]
            # Scanline by scanline, so the MMC3 counter can raise its IRQ
            # at the right point in the frame. (MMC2 and MMC4 have no
            # IRQ; their games split the screen on sprite 0 and switch CHR
            # banks there, so the lines are kept to log where.)
            # The sprite-0 hit is looked for at the start of each line
            # sprite 0 is on (line l draws screen line l - 1), with the PPU
            # as it is then, and comes at its pixel part of the way along.
            s0_last = min(y0 + (16 if self.ctrl & 0x20 else 8), 239) + 1 if y0 < 239 else -1
            acc = 0.0
            lines_total = 0
            late_irq = False
            if mmc5:
                self._mmc5_line(-1)
            for line in range(241):
                if dot_at:
                    d = PAL_VBLANK + 341 * line     # the line's first dot
                    line_at = dot_at(d)
                    n = dot_at(d + 341) - line_at
                    MMC3_CLOCK = dot_at(d + 260) - line_at
                else:
                    acc += SCANLINE
                    n = int(acc)
                    acc -= n
                lines_total += n
                if y0 + 1 < line <= s0_last and self._s0_cyc == NO_HIT:
                    x = self._s0_hit_x(line - 1)
                    if x is not None:
                        # (PAL: a read sees the flag if it ends after
                        # dot x + 2, so the cycle is rounded down here)
                        self._s0_cyc = self.cyc_total + over + (
                            dot_at(d + x + 2, 0) - line_at if dot_at
                            else int((x + 2) / DOTS))
                if f7:
                    over = self._f7_line(line - 1, n, over)
                    continue
                if line == 0 and not mmc5:
                    # The pre-render line: what is written before dot 280
                    # still sets up this frame (the PPU copies the vertical
                    # scroll then), so the frame's starting values are
                    # taken from there.
                    over = self._exec(PRE_RENDER + over)
                    n -= PRE_RENDER
                    self._frame_top()
                self.cur_line = line
                mmc3 = not mmc5 and not (self.mapper in RAMBO1 and self.banked) \
                    and self.mapper not in CHR_LATCH
                if self.irq_en and self.mapper in RAMBO1:
                    late_irq = True
                    # (and so a PPUMASK write shows a line later, as the
                    # scroll does: FCEUmm draws Rolling Thunder's last
                    # text line whole)
                    self._mask_next = 1
                if line and not mmc5:
                    # (the MMC3's IRQ reaches the CPU a few cycles later
                    # than it is taken here; RAMBO-1's is taken here a good
                    # part of a line late, so with it in use a write's place
                    # in the line says nothing)
                    self._row_end = None if late_irq else \
                        self.cyc_total + over + DOT256 + (0 if mmc3 else 3)
                if mmc3:
                    # The counter is clocked partway through the line (at
                    # once in what is left of the pre-render line, which
                    # ran up to dot 280 above), so an IRQ handler starts
                    # in the line's horizontal blank, not the next line.
                    k = 0 if line == 0 else MMC3_CLOCK
                    over = self._exec(k + over)
                    self._mmc3_clock()
                    over = self._exec(n - k + over)
                else:
                    over = self._exec(n + over)
                if mmc5:
                    if line < 240:
                        self._mmc5_line(line)
                    else:
                        self.mreg[_M5_INFRAME] = 0      # vblank: PPU idle
                elif self.mapper in RAMBO1 and self.banked:
                    self._rambo_clock(line, n)
            self.cur_line = -1
            self._row_end = None
            n = int(FRAME_CYCLES - VBLANK_END - 241 * SCANLINE)
            if self.fds and not dot_at:
                # (the lines above came to 241 * SCANLINE less a fraction:
                # the frame is made up to its length here)
                n = FRAME_CYCLES - VBLANK_END - lines_total
            if dot_at:
                n = FRAME_CYCLES - dot_at(PAL_VBLANK + 241 * 341)
            over = self._exec(n + over)
            if self.mapper in RAMBO1 and self.banked:
                self._rambo_clock(None, n)
            self._frame_done(over)
            return
        # Bank and scroll writes made while the picture is drawn are logged
        # at their scanline for lab.py's renderer, so the picture is run a
        # line at a time: up to the sprite-0 hit and after it, and on CNROM
        # boards (which may switch CHR after a timed loop, with no sprite
        # 0) the whole picture. The totals are the same, so the game sees
        # no difference.
        cnrom = not self.banked and len(self.chr) > 0x2000
        # The pre-render line: what is written before dot 280 still sets
        # up this frame (the PPU copies the vertical scroll then), so the
        # frame's starting values are taken from there, as on the MMC3
        # path above.
        over = self._exec(PRE_RENDER + over)
        self._frame_top()
        rest = SCANLINE - PRE_RENDER
        hit = None
        if y0 < 239:
            # Up to the sprite-0 hit a line at a time (banks or scroll set
            # early in the picture are logged at their line; line l draws
            # screen line l - 1). At the start of each line sprite 0 is on
            # the hit is looked for with the PPU as it is then (some games
            # switch rendering on after their NMI work): it comes at the
            # first pixel where sprite 0 and the background are both
            # opaque, part of the way along the line.
            s0_last = min(y0 + (16 if self.ctrl & 0x20 else 8), 239)
            n = int(SCANLINE)
            k = int(rest)
            line = used = 0
            while True:
                sl = line - 1
                if hit is None and sl > y0:
                    if sl > s0_last:
                        break
                    x = self._s0_hit_x(sl)
                    if x is not None:
                        at = int((x + 2) / DOTS)
                        hit = int(VBLANK_END + SCANLINE * (sl + 1)) + at
                        if dot_at:
                            d = PAL_VBLANK + 341 * (sl + 1)
                            hit = dot_at(d + x + 2)
                            at = hit - dot_at(d)
                        hit_line = sl
                        self._s0_cyc = (self.cyc_total + over
                                        + hit - VBLANK_END - PRE_RENDER - used)
                        if dot_at:      # (rounded down: see the MMC3 path)
                            self._s0_cyc += dot_at(d + x + 2, 0) - hit
                if hit is not None and hit - VBLANK_END - PRE_RENDER - used <= k:
                    break
                self.cur_line = line
                over = self._exec(k + over)
                used += k
                line += 1
                k = n
            self.cur_line = -1
        if hit is not None:
            over = self._exec(hit - VBLANK_END - PRE_RENDER - used + over)
            # A sprite-0 split: run the rest of the picture a line at a
            # time so scroll and pattern-table changes after the hit are
            # logged at their scanline (for lab.py's renderer).
            left = FRAME_CYCLES - hit         # the same total as one slice
            # Each line is run in parts, as a bank switch past the
            # middle of a line shows from the next one, and so does a
            # scroll change after dot 256. (Part 3: the row has stepped, so
            # a PPUADDR write sets the next line's row as it is, but the
            # PPU has yet to take a new X scroll for that line.)
            for ln in range(hit_line, 242):
                if left <= n:
                    break
                for end, cur, bank, part in (
                        (MID_LINE, ln, 0, 1), (DOT256, ln, 1, 1), (MMC3_CLOCK, ln, 1, 3),
                        (n, ln + 1, 0, 2)):
                    if at >= end:
                        continue
                    self.cur_line = min(239, cur)
                    self._bank_next = bank
                    self._mask_next = 1 if cur == ln else 0
                    self.line_part = part
                    over = self._exec(end - at + over)
                    left -= end - at
                    at = end
                at = 0
            self._bank_next = 0
            self._mask_next = 1
            self.cur_line = -1
            self.line_part = 0
            # (a log with only the top entry is kept: the picture was drawn
            # with that scroll, whatever $2005/$2006 writes made with
            # rendering off after the hit left in the registers)
            self._drop_unshown_scroll()
            over = self._exec(left + over)
        elif y0 < 239:
            # Sprite 0 is on the picture but never hits: the rest as with
            # no sprite 0 (the lines it covers were run one at a time).
            budget = FRAME_CYCLES - VBLANK_END - PRE_RENDER - used
            if cnrom or self.by_lines:
                over = self._by_lines(line, budget, over, k)
                self._drop_unshown_scroll()
            else:
                self.scroll_log = []
                self._pic = True
                over = self._exec(budget + over)
                self._pic = False
        elif cnrom or self.by_lines:
            over = self._by_lines(0, FRAME_CYCLES - VBLANK_END - PRE_RENDER, over, rest)
            self._drop_unshown_scroll()
        else:
            self.scroll_log = []
            self._pic = True
            over = self._exec(FRAME_CYCLES - VBLANK_END - PRE_RENDER + over)
            self._pic = False
        self._frame_done(over)

    def _pal_dots(self):
        """For the PAL frame about to run: a function giving the cycle,
        counted from the frame's first slice, by which the PPU has reached
        a dot counted from the start of vblank. A slice that ends there
        runs every instruction that starts before the dot, as FCEUmm's
        X6502_Run does (dots * 15 / 48 cycles, remainder kept).

        A frame is 312 * 341 dots = 33247.5 cycles (no dot is skipped on
        PAL: nesdev.org/wiki/Cycle_reference_chart), so vblank starts
        alternately 1/16 and 9/16 of a cycle after a whole cycle; in
        sixteenths of a cycle a dot is 5. (Which sixteenth is the
        console's CPU/PPU alignment at power-on, and any is as good; this
        is FCEUmm's, where the first vblank comes 341 dots after two
        idle frames, so that a run can be compared with it cycle for
        cycle.) FCEUmm and FCEUX drop a dot every other frame on PAL as
        on NTSC (ppu.c, `kook`): that is not copied."""
        ph = 1 if self.frames & 1 else 9
        # (up=0: the whole cycles gone by at the dot, for a flag that a
        # register read tests against the time the read ends)
        return lambda dots, up=15: (ph + 5 * dots + up) // 16 - 1

    def _frame_done(self, over):
        """End of a frame. `over` is the (negative or zero) number of
        cycles its last instruction ran past the frame's end. On PAL it
        is carried into the next frame, so that vblank starts every
        33247.5 cycles whatever instruction is running then, as on the
        console (and in FCEUmm, whose X6502_Run keeps the remainder).
        NTSC frames each start at the instruction boundary, as they
        always have here: on average a cycle or two late a frame."""
        if self._s0_cyc != NO_HIT:
            self.s0 = 1
        self.frames += 1
        self._over = over if self.region == "pal" or self.fds else 0

    def _overflow_cycle(self):
        """The cycle at which this frame's sprite evaluation finds a ninth
        sprite on one line (with the sprites now in OAM and rendering on),
        or None. Evaluation for a line runs in the middle of the line
        before it. (The hardware's faulty search after the eighth sprite,
        which can miss or invent an overflow, is not modelled.)"""
        if not self.mask & 0x18:
            return None
        h = 16 if self.ctrl & 0x20 else 8
        count = [0] * 240
        oam = self.oam
        for i in range(0, 256, 4):
            y = oam[i]
            for ln in range(y, min(y + h, 240)):
                count[ln] += 1
        for ln in range(240):
            if count[ln] > 8:
                return self.cyc_total + int(self.SCANLINE * (ln + 1.5))
        return None

    def _frame_top(self):
        """Take the scroll, banks, PPUMASK and palette as the picture's
        starting values."""
        self.bank_log = [(0, tuple(self.mreg))]
        self.scroll_log = [(0, self.scx, self.scy, self.sc_nt, self.ctrl)]
        self.ctrl_log = [(0, self.ctrl)]
        self.mask_log = [(0, self.mask)]
        self.pal_log = [(0, bytes(self.vram[0x3f00:0x3f20]))]
        self.oam_log = [(0, bytes(self.oam))]

    def _drop_unshown_scroll(self):
        """A picture drawn with rendering off throughout shows nothing;
        lab.py still draws its tables, with the scroll the game set last
        (an empty log), as it always has."""
        if len(self.scroll_log) == 1 and not any(m & 0x18 for _, m in self.mask_log):
            self.scroll_log = []

    def _by_lines(self, first, budget, over, first_len=None):
        """Run `budget` cycles from scanline `first` a line at a time with
        cur_line set (so register writes are logged at their line), the
        rest in one slice; the first line is `first_len` cycles long when
        part of it has run already. Returns the overshoot, as _exec does."""
        n = int(self.SCANLINE)
        k = n if first_len is None else int(first_len)
        line = first
        while budget > k and line < 240:
            self.cur_line = line
            over = self._exec(k + over)
            budget -= k
            line += 1
            k = n
        self.cur_line = -1
        return self._exec(budget + over)

    # ---- I/O ---------------------------------------------------------
    def _io_read(self, addr):
        if addr < 0x4000:
            r = addr & 7
            if r == 2:
                now = self.cyc_total + self._rcyc
                # (now is the end of the reading instruction, whose last
                # cycle does the read)
                val = (self.vbl << 7) | (0x40 if self.s0 or now > self._s0_cyc else 0)
                if (self._ovf_last if now < self._ovf_clear else
                        self._ovf_cyc is not None and now >= self._ovf_cyc):
                    val |= 0x20
                self.vbl = 0
                self.latch = 0
                self._t_pending = False     # the address latch is reset too
                return val
            if r == 4:
                return self.oam[self.oamaddr]
            if r == 7:
                va = self.vaddr & 0x3fff
                if 0x2000 <= va < 0x3f00:
                    va = self._nt_fold(va)
                if 0x3f00 <= va < 0x4000:
                    val = self.vram[_pal(va)]
                else:
                    val = self.vbuf
                    if 0 <= self.vbuf_off < len(self.chr_data):
                        self.chr_data[self.vbuf_off] = 1
                    at = self._ciram_chr(va) if va < 0x2000 and self.n163 and self.chr else None
                    if va >= 0x4000 or at is not None:      # Namco 163, Sunsoft-4
                        self.vbuf_off = va - 0x4000
                        self.vbuf = self._nt_byte(va if at is None else at)
                    elif va < 0x2000 and self.chr:
                        self.vbuf_off = self.chr_offset(va)
                        self.vbuf = self.chr[self.vbuf_off]
                    else:
                        self.vbuf_off = -1
                        self.vbuf = self.vram[va]
                # Step from the address the game set, not where a mirrored
                # nametable byte is kept.
                self._vaddr_step()
                return val
            return 0
        if addr == 0x4015:
            val = ((0x80 if self.dmc_irq else 0) | (0x40 if self.fc_irq else 0)
                   | (0x10 if self.dmc_left else 0))
            self.fc_irq = False
            return val
        if addr == 0x4017 and self.port2 == 'powerpad':
            k = 0 if self.strobe else self.pp_n
            if not self.strobe:
                self.pp_n += 1
            d3 = (self.pp >> (PP_D3[k] - 1)) & 1 if k < 8 else 1
            d4 = (self.pp >> (PP_D4[k] - 1)) & 1 if k < 4 else 1
            return 0x40 | d3 << 3 | d4 << 4
        if addr == 0x4017 and self.port2 == 'zapper':
            lit = False
            if self.aim is not None and self.light_probe and self.cur_line >= 0:
                x, y = self.aim
                if y <= self.cur_line < y + ZAP_LINES:
                    lit = self.light_probe(x, y)
            return 0x40 | (0x10 if self.trigger else 0) | (0 if lit else 0x08)
        if addr == 0x4016 or addr == 0x4017:
            n = addr - 0x4016
            if self.strobe:
                return 0x40 | (self.pad[n] & 1)
            bit = self.pad_shift[n] & 1
            self.pad_shift[n] = (self.pad_shift[n] >> 1) | 0x80
            return 0x40 | bit
        if 0x6000 <= addr < 0x8000:
            if self.wram:
                if self.mapper == FME7 and self.banked and self.f7_at6000 != 'ram':
                    off = self.f7_at6000 + addr - 0x6000
                    self.rom_data[off] = 1      # ROM read as data; also in the
                    for s in range(4):          # window, if it is mapped above too
                        if self.slots[s] == self.f7_at6000:
                            self.data[(s << 13) + addr - 0x6000] = 1
                return self.mem[addr]
            if self.eeproms:
                # Bit 4: the EEPROMs' data line. (157's bit 3 is the bar code
                # reader, with no card in it.)
                bit = 0x10 if all(e.out for e in self.eeproms) else 0
                return self.bus & (0xe7 if self.mapper == 157 else 0xef) | bit
            if self.mapper == 22 and addr < 0x7000:
                # VRC2's one-bit latch; the other lines are not driven.
                # (Some games test it. FCEUmm has only open bus here.)
                return (self.bus & 0xfe) | self.mreg[_V_LATCH]
            if self.mapper in X1 and addr >= 0x7f00 and self.mreg[_X_RAM] == 0xa3:
                return self.mem[addr]
        elif addr & 0xe100 == 0x4100 and self.mapper in TXC and self.banked:
            r = self.mreg                   # the other lines are not driven
            if self.mapper == TXC132:
                return self.bus & 0xf0 | (r[_A_S] ^ r[_A_INV]) << 3 | r[_A_CNT]
            return self.bus & 0xcf | r[_A_CNT] << 4
        elif addr >= 0x5000 and self.mapper == MMC5 and self.banked:
            return self._mmc5_read(addr)
        elif addr >= 0x4800 and self.n163:
            if addr < 0x5000:
                val = self.chip_ram[self.mreg[_N_ADDR] & 0x7f]
                self._chip_step()
                return val
            n = self.f7_cnt
            if self.f7_run:
                n = min(0x7fff, n + self.cyc_total + self._rcyc - self.f7_at)
            return n & 0xff if addr < 0x5800 else n >> 8
        elif self.fds and addr < 0x4100:
            if addr == 0x4031:
                self.f7_pending = True      # the transfer IRQ's time moved
            val = self.fds.read(addr, self.cyc_total + self._rcyc, self.bus)
            self.irq_line = self.fds.irq
            return val
        # Nothing drives the bus here: it keeps the last byte the CPU put
        # on it, the high byte of the operand address. One game reads
        # level data through a $7Fxx pointer and gets $7F.
        return self.bus if addr >= 0x4018 else 0

    def _s0_hit_x(self, sl):
        """Screen X of the first pixel on screen line `sl` where an opaque
        pixel of sprite 0 meets an opaque background pixel, with the PPU as
        it is now (registers, OAM, banks, the scroll logged so far), or
        None: no hit on that line. Both layers must be on; the hardware
        never hits at X 255, nor in the left 8 pixels when either layer is
        clipped there."""
        m = self.mask
        if m & 0x18 != 0x18:
            return None
        oam, ctrl = self.oam, self.ctrl
        r = sl - oam[0] - 1
        rows = 16 if ctrl & 0x20 else 8
        if not 0 <= r < rows or oam[0] >= 239:
            return None
        n, attr, sx = oam[1], oam[2], oam[3]
        if attr & 0x80:
            r = rows - 1 - r
        if ctrl & 0x20:
            a = (0x1000 if n & 1 else 0) + (n & 0xfe) * 16 + (16 if r >= 8 else 0) + (r & 7)
        else:
            a = (0x1000 if ctrl & 8 else 0) + n * 16 + r
        ctx = self.chr_ctx
        try:
            self.chr_ctx = 'spr'
            bits = self.chr_read(a) | self.chr_read(a + 8)
            if not bits:
                return None
            lo = 0 if m & 6 == 6 else 8
            xs = [sx + i for i in range(8)
                  if bits & (1 << i if attr & 0x40 else 0x80 >> i) and lo <= sx + i < 255]
            if not xs:
                return None
            # The background at those pixels, scrolled as lab.py draws it.
            slog = self.scroll_log or [(0, self.scx, self.scy, self.sc_nt, ctrl)]
            _, ox, wy0, k0, _ = slog[0]
            if wy0 >= 240:
                wy0 -= 256
            for ln, x, yy, k, _ in slog[1:]:
                if ln >= sl:
                    break
                ox = x
                if yy is None:
                    k0 = (k0 & 2) | (k & 1)
                else:
                    wy0, k0 = (yy if yy < 240 else yy - 256) - (ln + 1), k
            wy = wy0 + sl
            if wy < 0:
                ky, ty, fy = 0, (wy + 256) // 8, wy & 7
            else:
                ky = (wy // 240) & 1
                ty, fy = (wy % 240) // 8, (wy % 240) & 7
            bg = 0x1000 if ctrl & 0x10 else 0
            page = self.one_screen_page()
            self.chr_ctx = 'bg'
            for x in xs:
                wx = ox + x
                k = k0 ^ ((wx >> 8) & 1) ^ (ky << 1) if page is None else page
                va = 0x2000 + 0x400 * k + ty * 32 + ((wx & 255) >> 3)
                t = bg + self._nt_byte(self._nt_shown(va)) * 16 + fy
                if (self.chr_read(t) | self.chr_read(t + 8)) & (0x80 >> (wx & 7)):
                    return x
            return None
        finally:
            self.chr_ctx = ctx

    def _nt_byte(self, at):
        """The nametable byte kept at `at` (see _nt_fold): past the video
        memory it is CHR ROM shown as a nametable (Namco 163, Sunsoft-4)."""
        return self.vram[at] if at < 0x4000 else self.chr[at - 0x4000]

    def _nt_shown(self, va):
        """Where the nametable byte the PPU fetches at va is kept. While
        the tracer keeps the four logical tables apart, a byte and its
        mirror twin (by the header) are one: the later write is shown.
        Not on single-screen boards (AxROM, MMC1, FME-7): there every
        write is folded onto the page set at the time, so the two tables
        kept are the board's two physical ones and the header's mirroring
        says nothing about them."""
        f = self._nt_fold(va)
        if f != va or self.nt_active or self.one_screen or self.mirror not in ('v', 'h'):
            return f
        twin = va ^ (0x800 if self.mirror == 'v' else 0x400)
        return twin if self.nt_seq[twin - 0x2000] > self.nt_seq[va - 0x2000] else va

    def chr_read(self, a):
        """Pattern-table byte at PPU address a ($0000-$1fff) through the
        board's current CHR banking. Some games keep data in CHR ROM and
        read it back through PPUDATA (packed screens, in one game)."""
        if not self.chr:
            return self.vram[a]
        if self.n163:
            at = self._ciram_chr(a)
            if at is not None:
                return self.vram[at]
        return self.chr[self.chr_offset(a)]

    def chr_offset(self, a):
        """CHR ROM offset that PPU address a ($0000-$1fff) maps to."""
        ch, r, m = self.chr, self.mreg, self.mapper
        n = len(ch)
        if m == MMC3_X2:                        # MMC3 within one 128 KB half
            if r[0] & 0x80:
                a ^= 0x1000
            b = r[1 + (a >> 11)] & 0x7e | a >> 10 & 1 if a < 0x1000 else r[3 + ((a - 0x1000) >> 10)] & 0x7f
            return ((r[_X2_BLOCK] << 7 | b) * 0x400 + (a & 0x3ff)) % n
        if self.s4:
            return (r[_S4_CHR + (a >> 11)] * 0x800 + (a & 0x7ff)) % n
        if m == 76:                             # Namco 108 wired for four 2 KB banks
            return ((r[3 + (a >> 11)] & 0x3f) * 0x800 + (a & 0x7ff)) % n
        if m == TC112:                          # one 4 KB bank and two of 2 KB
            if a < 0x1000:
                return ((r[0] >> 2) * 0x1000 + a) % n
            return ((r[1 + (a >> 11 & 1)] >> 1) * 0x800 + (a & 0x7ff)) % n
        if m in MMC3_LIKE:
            if r[0] & 0x80:
                a ^= 0x1000
            if self.tq:
                n -= 0x2000
                if a < 0x1000:
                    reg, a, size = r[1 + (a >> 11)] & 0xfe, a & 0x7ff, 0x400
                else:
                    reg, a, size = r[3 + ((a - 0x1000) >> 10)], a & 0x3ff, 0x400
                if reg & 0x40:
                    return n + ((reg & 7) * size + a) % 0x2000
                return (reg * size + a) % n
            if a < 0x1000 and m in RAMBO1 and r[0] & 0x20:     # 1 KB banks
                return ((r[1], r[10], r[2], r[11])[a >> 10] * 0x400 + (a & 0x3ff)) % n
            if a < 0x1000:
                return ((r[1 + (a >> 11)] & 0xfe) * 0x400 + (a & 0x7ff)) % n
            return (r[3 + ((a - 0x1000) >> 10)] * 0x400 + (a & 0x3ff)) % n
        if m == 1:
            if r[2] & 0x10:
                return (r[3 + (a >> 12)] * 0x1000 + (a & 0xfff)) % n
            return ((r[3] & 0x1e) * 0x1000 + a) % n
        if m == RACERMATE:
            return a if a < 0x1000 else r[9] * 0x1000 + (a & 0xfff)
        if m in (11, 66, 79, 113, 144, 148, HC161, CALTRON, ACTION52, MAXI15, RUMBLE, N715021, NTD03, PCI556, JF11) + TXC + B74:
            return (r[9] * 0x2000 + a) % n
        if m == 34 and self.banked:             # NINA-001: two 4 KB banks
            return (r[1 + (a >> 12)] * 0x1000 + (a & 0xfff)) % n
        if m == SUNSOFT1:
            return (r[8 + (a >> 12)] * 0x1000 + (a & 0xfff)) % n
        if m == VRC1:
            h = a >> 12
            bank = r[_K_CHR + h] | (r[_K_MODE] << (3 - h) & 0x10)
            return (bank * 0x1000 + (a & 0xfff)) % n
        if m in X1:
            if a < 0x1000:
                return ((r[_X_CHR + (a >> 11)] & (0x7e if m == X1_NT else 0xfe)) * 0x400 + (a & 0x7ff)) % n
            return (r[_X_CHR + 2 + ((a - 0x1000) >> 10)] * 0x400 + (a & 0x3ff)) % n
        if m in CHR_LATCH and self.banked:
            # Each 4 KB half has two banks; its latch (r[6], r[7]: 0 = FD,
            # 1 = FE) picks one. The PPU flips the latches as it draws
            # (see lab.py's renderer); the tracer itself does not fetch
            # patterns, so here they stay as last set.
            h = a >> 12
            return (r[1 + 2 * h + r[6 + h]] * 0x1000 + (a & 0xfff)) % n
        if m == MMC5 and self.banked:
            return self._mmc5_chr(a) % n
        if m == FME7 and self.banked:
            return (r[a >> 10] * 0x400 + (a & 0x3ff)) % n
        if self.mapper in NAMCO and self.banked:
            return (r[_N_CHR + (a >> 10)] * 0x400 + (a & 0x3ff)) % n
        if m == H3001 and self.banked:
            return (r[_H_CHR + (a >> 10)] * 0x400 + (a & 0x3ff)) % n
        if m == TC0190 and self.banked:
            if a < 0x1000:
                return (r[_T3_CHR + (a >> 11)] * 0x800 + (a & 0x7ff)) % n
            return (r[_T3_CHR + 2 + (a - 0x1000 >> 10)] * 0x400 + (a & 0x3ff)) % n
        if self.fcg:
            return (r[_B_CHR + (a >> 10)] * 0x400 + (a & 0x3ff)) % n
        if self.vrc:                            # (22: the lowest bit is not wired)
            return ((r[_V_CHR + (a >> 10)] >> (m == 22)) * 0x400 + (a & 0x3ff)) % n
        if not self.banked:                     # CNROM: the bank is copied into vram
            return (self.mreg[8] * 0x2000 + a) % n
        return (self.cnrom_bank + a) % n

    def _mmc5_chr(self, a):
        """MMC5 CHR offset. There are two register sets: A ($5120-$5127)
        and B ($5128-$512b, 4 KB worth repeated over both halves). With
        8x16 sprites, sprites use A and the background B. With 8x8 sprites
        everything uses the set written last (what FCEUX and Mesen do;
        accounts of the hardware differ). `chr_ctx` ('bg', 'spr' or None)
        is set by lab.py's renderer; CPU reads through $2007 use the set
        written last."""
        r = self.mreg
        mode = r[_M5_CMODE]
        ctx = self.chr_ctx
        if ctx is not None and self.ctrl & 0x20:
            b = ctx == 'bg'
        else:
            b = r[_M5_CHRSET]
        size = 0x2000 >> mode               # 8, 4, 2 or 1 KB banks
        # A window takes the last A register of its stretch ($5127 for
        # 8 KB, $5123/$5127 for 4 KB, ...); B has only four, so the same
        # register's low two bits pick among $5128-$512b.
        reg = (a // size + 1) * (8 >> mode) - 1
        if b:
            reg = 8 + (reg & 3)
        return r[_M5_CHR + reg] * size + (a & (size - 1))

    def _beam(self):
        """(line, part) a scroll or PPUCTRL write being run is logged at:
        part 1 before the row step at dot 256, 2 after it (the line is then
        the next one), as the line loops set them."""
        if self._row_end is None:
            return self.cur_line, self.line_part
        if self.cyc_total + self._rcyc <= self._row_end:
            return self.cur_line - 1, 1
        return self.cur_line, 2

    def _mid_scroll(self, v, late=0):
        """Note a scroll change made while the picture is being drawn (a
        raster split), for lab.py's renderer. A horizontal change (PPUCTRL,
        the first PPUSCROLL write) moves X from the next line on; a PPUADDR
        write points the PPU at a new row and column at once, as does
        rendering coming back on after one made while it was off (`late`:
        lines to add then if the place in the line isn't known)."""
        cur, part = self._beam()
        if cur < 0 or not self.mask & 0x18:
            return
        if v is None:
            self.scroll_log.append((cur, self.scx, None, self.sc_nt, self.ctrl))
        else:
            x = (v & 31) * 8 + (self.scx & 7)
            y = ((v >> 5) & 31) * 8 + ((v >> 12) & 7)
            line = cur
            if part == 0:
                line += late
            elif part == 1:                   # the PPU still steps down a row
                y += 1                      # before the next line
            elif part == 2:                   # drawn from this row
                line -= 1
                # (it replaces X changes made in the same blank, or a write
                # just before dot 256)
                while len(self.scroll_log) > 1 and self.scroll_log[-1][0] > line:
                    self.scroll_log.pop()
                line = max(line, self.scroll_log[-1][0])
                y += line - cur + 1
            self.scroll_log.append((line, x, y, (v >> 10) & 3, self.ctrl))

    def _mmc3_clock(self):
        """One scanline for the MMC3 counter (only while the PPU renders)."""
        if self.mask & 0x18:
            if self.irq_cnt == 0 or self.irq_reload:
                self.irq_cnt = self.irq_latch
                self.irq_reload = False
            else:
                self.irq_cnt -= 1
            if self.irq_cnt == 0 and self.irq_en:
                self.irq_line = True

    def _vaddr_step(self):
        """PPUDATA moves the PPU's address on by 1 or 32; while the
        picture is drawn it steps the column and the pixel row instead, as
        the PPU's own fetches do (the next line's row moves with it)."""
        if 0 <= self.cur_line < 240 and self.mask & 0x18:
            v = self.vaddr
            h = v & 0x041f                              # kept for the next line
            if (v & 0x1f) == 31:
                v = (v & ~0x1f) ^ 0x400
            else:
                v += 1
            if (v & 0x7000) != 0x7000:
                v += 0x1000
            else:
                v &= ~0x7000
                cy = (v >> 5) & 31
                if cy == 29:
                    v = (v & ~0x3e0) ^ 0x800
                elif cy == 31:
                    v &= ~0x3e0
                else:
                    v += 0x20
            self.vaddr = v & 0x7fff
            self._mid_scroll((self.vaddr & ~0x041f) | h)
        else:
            self.vaddr = (self.vaddr + (32 if self.ctrl & 4 else 1)) & 0x7fff

    def _io_write(self, addr, val):
        if addr < 0x4000:
            r = addr & 7
            if self._pic and r in (0, 1, 5, 6):
                self.by_lines = True
            if r == 0:
                # Hardware raises an NMI at once if this enables it while
                # the vblank flag is still set. On NTSC we do not: our timing is
                # only approximate, and a startup sequence that enables
                # NMI before its handler's state is ready (seen in one game) breaks
                # if the write happens to land inside our vblank window.
                # On PAL we do (vblank is 7459 cycles long there and
                # games do enable NMI inside it; FCEUmm ppu.c B2000 does
                # the same): the NMI is taken after the instruction that
                # follows the write (nesdev.org/wiki/NMI: the edge comes
                # too late for the writing instruction's own poll).
                # FDS games end their loads so too: done there as well.
                if (val & 0x80 and not self.ctrl & 0x80 and self.vbl
                        and (self.region == 'pal' or self.fds) and not self.nmi):
                    self.nmi = 2
                if val & 0x80 and not self.ctrl & 0x80:
                    self._nmi_on = self.cyc_total + self._rcyc
                self.ctrl = val
                self.sc_nt = val & 3
                if self._t_pending:          # between the two PPUADDR writes
                    self.vaddr = (self.vaddr & ~0x0c00) | ((val & 3) << 10)
                self._mid_scroll(None)
                if self.cur_line >= 0:
                    cur, part = self._beam()
                    self.ctrl_log.append((cur + (part != 2), val))
            elif r == 1:
                was = self.mask
                self.mask = val
                if self.cur_line >= 0:      # rendering switched mid-picture
                    self.mask_log.append((self.cur_line + self._mask_next, val))
                    if self._blank_addr and val & 0x18 and not was & 0x18:
                        # Rendering back on after a PPUADDR write made
                        # while it was off (a status bar set up in a
                        # blanked gap): the picture goes on from there.
                        self._blank_addr = False
                        self._mid_scroll(self.vaddr, self._mask_next)
            elif r == 3:
                self.oamaddr = val
            elif r == 4:
                self.oam[self.oamaddr] = val
                self.oamaddr = (self.oamaddr + 1) & 0xff
            elif r == 5:
                # PPUSCROLL and PPUADDR share the PPU's address latch: between
                # the two PPUADDR writes (a mid-frame scroll change), these
                # writes set bits of the address the second one completes.
                if self.latch == 0:
                    self.scx = val
                    # (PPUSCROLL leaves the nametable bits of the PPU's t
                    # register alone: they come from PPUCTRL or PPUADDR.)
                    if self._t_pending:
                        self.vaddr = (self.vaddr & ~0x001f) | (val >> 3)
                    self._mid_scroll(None)
                else:
                    self.scy = val
                    if self._t_pending:
                        self.vaddr = ((self.vaddr & ~0x73e0) | ((val & 7) << 12)
                                      | ((val & 0xf8) << 2))
                self.latch ^= 1
            elif r == 6:
                if self.latch == 0:
                    self.vaddr = (self.vaddr & 0x00ff) | ((val & 0x3f) << 8)
                    self._t_pending = True
                else:
                    self.vaddr = (self.vaddr & 0x7f00) | val
                    self._t_pending = False
                    if self.cur_line >= 0 and not self.mask & 0x18:
                        self._blank_addr = True
                    if self.cur_line < 0 or not self.mask & 0x18:
                        # Outside the picture the address is also the
                        # scroll the next frame starts from (the PPU's t
                        # register): a game that ends its vblank work on a
                        # PPUADDR write, with no PPUSCROLL after it, is
                        # drawn from there ($2000 gives Y = 2: bit 13 is
                        # the fine Y).
                        v = self.vaddr
                        self.scx = (v & 31) * 8 + (self.scx & 7)
                        self.scy = ((v >> 5) & 31) * 8 + ((v >> 12) & 7)
                        self.sc_nt = (v >> 10) & 3
                    self._mid_scroll(self.vaddr)
                    if self.vrc:
                        # In the picture too the address sets the PPU's t
                        # register: a PPUSCROLL write that follows keeps
                        # this nametable. (True on every board; done only
                        # here so that no other board's pictures change.)
                        self.scx = (self.vaddr & 31) * 8 + (self.scx & 7)
                        self.sc_nt = (self.vaddr >> 10) & 3
                self.latch ^= 1
            elif r == 7:
                va = self.vaddr & 0x3fff
                if 0x2000 <= va < 0x3f00:
                    va = self._nt_write_fold(va)
                    if va < 0x3000 and not self.nt_active:
                        self.nt_clock += 1
                        self.nt_seq[va - 0x2000] = self.nt_clock
                if 0x3f00 <= va < 0x4000:
                    va = _pal(va)
                if va < 0x2000 and self.n163 and self.chr:
                    at = self._ciram_chr(va)            # nametable RAM as patterns
                    if at is not None:
                        self.vram[at] = val
                elif va >= 0x4000:                      # CHR ROM as a nametable
                    pass
                elif va < 0x2000 and self.bank_ram:
                    self.chr[self.chr_offset(va)] = val
                elif va < 0x2000 and self.tq:
                    off = self.chr_offset(va)
                    if off >= len(self.chr) - 0x2000:
                        self.chr[off] = val         # TQROM's CHR RAM
                elif va >= 0x2000 or not self.chr:    # CHR ROM ignores writes
                    self.vram[va] = val
                    if va >= 0x3f00 and self.cur_line >= 0 and hasattr(self, 'pal_log'):
                        ln = self.cur_line + self._mask_next
                        pal = bytes(self.vram[0x3f00:0x3f20])
                        if self.pal_log[-1][0] == ln:
                            self.pal_log[-1] = (ln, pal)
                        else:
                            self.pal_log.append((ln, pal))
                self._vaddr_step()
        elif addr == 0x4014:
            self.oam_page = val
            base = (val << 8) & 0x7ff if val < 0x20 else None
            if base is not None:
                page = self.mem[base:base + 256]
                self.oam[:len(page)] = page
                # A copy made while the picture is drawn (a split screen
                # with its own sprites) is used from the next line on.
                if 0 <= self.cur_line < 239 and hasattr(self, 'oam_log'):
                    self.oam_log.append((self.cur_line + 1, bytes(self.oam)))
        elif addr == 0x4010:
            self.dmc_period = self.DMC_PERIOD[val & 15]
            self.dmc_loop = bool(val & 0x40)
            self.dmc_irq_en = bool(val & 0x80)
            if not val & 0x80:
                self.dmc_irq = False
        elif addr == 0x4012:
            self.dmc_addr = 0xc000 + val * 64
        elif addr == 0x4013:
            self.dmc_len = val * 16 + 1
        elif addr == 0x4015:
            self.dmc_irq = False
            if not val & 0x10:
                self.dmc_left = 0
            elif not self.dmc_left:
                self.dmc_left = self.dmc_len
                self.dmc_next = 0
                self.dmc_start = True
                self._dmc_mark()
        elif addr == 0x4017:
            self.fc_mode5 = bool(val & 0x80)
            self.fc_inhibit = bool(val & 0x40)
            if self.fc_inhibit:
                self.fc_irq = False
        elif addr == 0x4016:
            if self.strobe & 1 and not val & 1:
                self.pad_shift[0] = self.pad[0]
                self.pad_shift[1] = self.pad[1]
            if val & 1:
                self.pp_n = 0
            self.strobe = val & 1
        elif self.fds and 0x4020 <= addr < 0xe000:
            if addr >= 0x6000:
                self.mem[addr] = val
            elif addr < 0x4100:
                if self.fds.write(addr, val, self.cyc_total + self._rcyc):
                    self.f7_pending = True
                self.irq_line = self.fds.irq
                if addr == 0x4025 and (val ^ self.mreg[0]) & 8:
                    self.mreg[0] = val & 8          # mirroring
                    if self.cur_line >= 0:
                        self.bank_log.append((self.cur_line + self._bank_next, tuple(self.mreg)))
        elif 0x6000 <= addr < 0x8000:
            if self.wram_wr:
                self.mem[addr] = val
            elif self.n163:
                # $f800 must hold $4x, with the 2 KB window's bit clear.
                wp = self.mreg[_N_ADDR]
                if wp & 0xf0 == 0x40 and not wp >> ((addr >> 11) & 3) & 1:
                    self.mem[addr] = val
            elif self.fcg and self.submapper in (0, 4) and self.mapper == 16:
                self._fcg_write(addr, val)
            elif self.mapper == 22 and addr < 0x7000:
                self.mreg[_V_LATCH] = val & 1
            elif self.mapper in X1:
                self._x1_write(addr, val)
            elif self.mapper == CALTRON and addr < 0x6800 and self.banked:
                r = self.mreg               # the address: .... .... ..MC CPPP
                r[0] = addr & 7
                r[1] = addr >> 5 & 1        # 1: horizontal mirroring
                r[9] = addr >> 1 & 0x0c | r[9] & 3
                self._remap()
            elif self.mapper == RUMBLE and self.banked:     # CCCC PPPP: the 64 KB halves
                r = self.mreg
                r[0] = (val & 15) << 1 | r[0] & 1
                r[9] = val >> 4 << 3 | r[9] & 7
                self._remap()
            elif self.mapper == PCI556 and addr >= 0x7000 and self.banked:     # .... CCPP
                self.mreg[0] = val & 3
                self.mreg[9] = val >> 2 & 3
                self._remap()
            elif self.mapper == JF11 and self.banked:       # ..PP CCCC
                self.mreg[0] = val >> 4 & 3
                self.mreg[9] = val & 15
                self._remap()
            elif self.mapper == TC112 and self.banked:
                # $6000-$6002 CHR, $6003 PRG. ($6004 is mirroring on some
                # boards; the one game listed never writes it.)
                if addr & 7 < 4:
                    self.mreg[addr & 7] = val & 0x0f if addr & 7 == 3 else val
                    self._remap()
            elif self.mapper == TXC189 and self.banked:
                self._txc189_write(val)
            elif self.mapper == MMC3_X2 and self.banked:
                if self.mreg[_X2_RAM] == 0x80:      # enabled, not write-protected
                    self.mreg[_X2_BLOCK] = val & 1
                    self._remap()
            elif self.mapper == J87 and self.chr:
                self._cnrom_write(val >> 1 & 1 | val << 1 & 2)      # the two bits are crossed
            elif self.mapper == SUNSOFT1 and self.chr:
                self._sunsoft1_write(val)
            if 0x7ffd <= addr <= 0x7fff and self.mapper == 34 and self.chr:
                # NINA-001: $7ffd the 32 KB PRG bank, $7ffe and $7fff the
                # 4 KB CHR banks at PPU $0000 and $1000.
                if addr == 0x7ffd:
                    self.mreg[0] = val & 1
                    self._remap()
                else:
                    self.mreg[addr - 0x7ffd] = val & 0x0f
        elif addr >= 0x8000 and self.banked:
            self._mapper_write(addr, val)
        elif 0x4100 <= addr < 0x6000 and self.mapper in TXC and self.banked:
            self._txc_write(addr, val)
        elif 0x4100 <= addr < 0x6000 and self.mapper == TXC189 and self.banked:
            self._txc189_write(val)
        elif 0x4100 <= addr < 0x6000 and self.mapper in (79, 113):
            if addr & 0x100:
                self.mreg[0] = (val >> 3) & (1 if self.mapper == 79 else 7)
                self.mreg[9] = val & 7
                self._remap()
        elif 0x4800 <= addr < 0x6000 and self.n163:
            if addr < 0x5000:
                self.chip_ram[self.mreg[_N_ADDR] & 0x7f] = val
                self._chip_step()
            else:
                self.f7_pending = ('lo' if addr < 0x5800 else 'hi', val)
        elif 0x5000 <= addr < 0x6000 and self.mapper == MMC5 and self.banked:
            self._mmc5_write(addr, val)
        elif addr >= 0x8000 and len(self.chr) > 0x2000 and self.mapper not in (J87, SUNSOFT1):
            # CNROM: any write to ROM selects the 8 KB CHR bank.
            self._cnrom_write(val)

    def _txc189_write(self, val):
        """Mapper 189's PRG register: the bank is in the upper nibble on
        TXC's board and in the lower on others, so both are taken, as
        https://www.nesdev.org/wiki/INES_Mapper_189 advises."""
        self.mreg[_T_PRG] = (val >> 4 | val) & 0x0f
        self._remap()

    def _txc_write(self, addr, val):
        """The TXC 05-00002-010 chip: a value is put in, moved or counted
        into a second register by any write to $4100, and reaches the bank
        lines at the next write to ROM (see _mapper_write). Games read it
        back to test for a copied cartridge.
        (https://www.nesdev.org/wiki/INES_Mapper_132 and .../INES_Mapper_036)"""
        r = self.mreg
        wide = self.mapper == TXC132        # 3 bits at D0-D2; mapper 36: 2 at D4-D5
        if addr & 0xe200 == 0x4200 and not wide:
            r[9] = val & 0x0f               # the CHR latch, outside the chip
            self._remap()
        if addr & 0xe100 != 0x4100:
            return
        top = 7 if wide else 3
        low = val if wide else val >> 4
        reg = addr & 3
        if reg == 0:
            if r[_A_INC]:
                r[_A_CNT] = r[_A_CNT] + 1 & top
            else:
                r[_A_CNT] = r[_A_IN] ^ (top if r[_A_INV] else 0)
        elif reg == 1:
            r[_A_INV] = low & 1
        elif reg == 2:
            r[_A_IN] = low & top
            r[_A_S] = val >> 3 & 1
        else:
            r[_A_INC] = low & 1

    def _cnrom_write(self, val):
        """Select the 8 KB CHR bank on a CNROM-style board. (Mapper 87:
        https://www.nesdev.org/wiki/INES_Mapper_087)"""
        bank = (val % (len(self.chr) // 0x2000)) * 0x2000
        self.vram[:0x2000] = self.chr[bank:bank + 0x2000]
        self.cnrom_bank = bank
        self.mreg[9] = 0
        self.mreg[8] = bank >> 13           # for the renderer's bank log
        self._chr_log()

    def _chr_log(self):
        if self.cur_line >= 0:              # switched mid-picture
            self.bank_log.append((self.cur_line + self._bank_next, tuple(self.mreg)))

    def _sunsoft1_half(self, bank):
        at = bank * 0x1000 % len(self.chr)
        return self.chr[at:at + 0x1000]

    def _sunsoft1_write(self, val):
        """Sunsoft-1 (mapper 184): bits 0-2 the 4 KB bank at $0000, bits
        4-5 the one at $1000, among banks 4-7 only
        (https://www.nesdev.org/wiki/INES_Mapper_184)."""
        self.mreg[8] = val & 7
        self.mreg[9] = 4 | val >> 4 & 3
        self.vram[:0x1000] = self._sunsoft1_half(self.mreg[8])
        self.vram[0x1000:0x2000] = self._sunsoft1_half(self.mreg[9])
        self._chr_log()

    # ---- CPU ---------------------------------------------------------
    def _dmc_first(self, cyc, budget):
        """A sample started `cyc` cycles into a slice of `budget`: its
        first byte is fetched now, the next at the output timer's next
        tick, then one a period. Returns the cycles the fetch takes."""
        self.dmc_start = False
        self.dmc_left -= 1
        if not self.dmc_left:
            if self.dmc_loop:
                self.dmc_left = self.dmc_len
                self._dmc_mark()
            elif self.dmc_irq_en:
                self.dmc_irq = True
        now = self.cyc_total + cyc
        p = self.dmc_period
        tick = now + (-now % p or p)
        self.dmc_next = tick - self.cyc_total - budget
        return DMC_STEAL

    def _exec(self, budget):
        """_exec_slice, split where an IRQ source fires part-way through
        (a DMC sample that ends with its IRQ enabled, the APU frame
        counter) so the IRQ is taken at that cycle, not at the start or
        end of the slice."""
        left = budget
        f7 = self.mapper == FME7 and self.banked
        vrc = self.vrc
        cc = self.cc
        fds = self.fds
        while True:
            self._fc_tick()
            cut = left
            if self.nwc and self.nwc_from is not None and not self.irq_line:
                k = self.nwc_from + (0x20000000 | self.dip << 25) - self.cyc_total
                if k <= 0:
                    self.irq_line = True
                else:
                    cut = min(cut, k)
            if self.racer:
                if self.racer_from is not None:
                    # A binary counter of CPU cycles: /IRQ is its 1024s bit.
                    n = self.cyc_total - self.racer_from
                    self.irq_line = bool(n & 0x400)
                    cut = min(cut, 0x400 - (n & 0x3ff))
            elif fds:
                self.f7_pending = None
                fds.sync(self.cyc_total, self._hook_ts())
                self.irq_line = fds.irq
                k = fds.due(self.cyc_total)
                if k is not None:
                    cut = min(cut, k)
            elif f7:
                self._f7_sync(self.cyc_total)
                if self.f7_run and self.irq_en:
                    cut = min(cut, self.f7_cnt + 1)
            elif vrc:
                if self.f7_pending:         # written by an undocumented opcode
                    self._vrc_command(self.cyc_total)
                self._vrc_sync(self.cyc_total)
                if self.irq_en:
                    cut = min(cut, self._vrc_due())
            elif cc:
                if self.f7_pending:
                    self._cc_command(self.cyc_total)
                self._cc_sync(self.cyc_total)
                if self.f7_run and not self.irq_line and (self.f7_cnt or self.mapper != H3001):
                    cut = min(cut, 0x7fff - self.f7_cnt if self.n163 else self.f7_cnt)
            if self.dmc_left and self.dmc_irq_en and not self.dmc_loop:
                cut = min(cut, max(1, self.dmc_next
                                   + (self.dmc_left - 1) * self.dmc_period + 1))
            if not (self.fc_mode5 or self.fc_inhibit or self.fc_irq):
                cut = min(cut, max(1, self.fc_next - self.cyc_total))
            if cut >= left:
                over = self._exec_slice(left)
                self._fc_tick()
                if f7:
                    self._f7_sync(self.cyc_total)
                    if over > 0:            # it stopped early
                        left = over
                        continue
                elif self.racer:
                    if over > 0:
                        left = over
                        continue
                elif vrc or cc:
                    (self._vrc_sync if vrc else self._cc_sync)(self.cyc_total)
                    if over > 0:
                        left = over
                        continue
                elif fds:
                    fds.sync(self.cyc_total, self._hook_ts())
                    self.irq_line = fds.irq
                    if over > 0:
                        left = over
                        continue
                return over
            over = self._exec_slice(cut)
            left = left - cut + over

    def _hook_ts(self):
        """FDS: the cycle FCEUmm's per-instruction IRQ hook ran at for the
        instruction that ended the last slice: its start plus its base
        cycles (the end, less a taken branch's cycles, an indexed page
        crossing's and sprite DMA's, which that hook counts with the
        next instruction)."""
        ipc = getattr(self, '_last_ipc', -1)
        now = self.cyc_total
        if ipc < 0:
            return now
        mem = self.mem
        op = mem[ipc]
        ent = OPS[op]
        if ent is None:
            return now
        kind, mode, cy, need, pen = ent
        extra = 0
        if mode == M_REL:
            nxt = (ipc + 2) & 0xffff
            if self.pc != nxt:
                extra = 1 + ((self.pc ^ nxt) >> 8 != 0)
        elif pen and mode in (M_ABX, M_ABY, M_INY):
            if mode == M_INY:
                zp = mem[ipc + 1]
                base = mem[zp] | mem[(zp + 1) & 0xff] << 8
            else:
                base = mem[ipc + 1] | mem[ipc + 2] << 8
            idx = self.x if mode == M_ABX else self.y
            extra = (base & 0xff) + idx > 0xff
        elif kind in (K_STA, K_STX, K_STY) and mode == M_ABS and \
                mem[ipc + 1] | mem[ipc + 2] << 8 == 0x4014:
            extra = self.dma_cycles
        return now - extra

    def _fc_tick(self):
        """Raise the frame IRQ flag if its time has come; keep the next
        time ahead of the clock."""
        if self.cyc_total >= self.fc_next:
            if not (self.fc_mode5 or self.fc_inhibit):
                self.fc_irq = True
            n = (self.cyc_total - self.fc_next) // self.FC_PERIOD + 1
            self.fc_next += n * self.FC_PERIOD

    def _exec_slice(self, budget):
        """Run until `budget` cycles are consumed. Returns the (negative
        or zero) overshoot so the caller can carry it into the next slice."""
        mem = self.mem
        code = self.code
        data = self.data
        readers_add = self.readers.add
        indirect = self.indirect
        calls_add = self.calls.add
        jsr_returns = self.jsr_returns
        ram_exec = self.ram_exec
        io_read = self._io_read
        maxi = self.maxi
        io_write = self._io_write
        ops = OPS
        a = self.a; x = self.x; y = self.y; sp = self.sp; pc = self.pc
        c = self.c; v = self.v; rz = self.rz; rn = self.rn
        idle = self.idle
        cyc = 0
        if self.dmc_left:
            # A playing DMC sample steals CPU time for every byte it
            # fetches. Charged once per slice: games that run their
            # logic to within a few dozen cycles of the next NMI (seen in
            # one game) drop a frame or not depending on it.
            t = self.dmc_next
            while t < budget and self.dmc_left:
                cyc += DMC_STEAL
                t += self.dmc_period
                self.dmc_left -= 1
                if not self.dmc_left:
                    if self.dmc_loop:
                        self.dmc_left = self.dmc_len
                        self._dmc_mark()
                    elif self.dmc_irq_en:
                        self.dmc_irq = True
            self.dmc_next = t - budget
        ea = 0
        val = 0
        early = 0                           # cycles given back unrun (FME-7)
        last_back = -1
        last_cyc = 0
        burned = False
        ipc = -1
        # (a CLI or PLP that ended the last slice still delays the IRQ)
        irq_now = 2 if self._irq_delay else (self.irq_line or self.dmc_irq or self.fc_irq)
        self._irq_delay = False

        while cyc < budget:
            if irq_now == 2:
                # CLI and PLP clear the I flag too late for the next
                # instruction: it runs before a pending IRQ is taken (a
                # handler that ends CLI, RTI never takes one between).
                irq_now = 1
            elif irq_now:
                irq_now = False
                if (self.irq_line or self.dmc_irq or self.fc_irq) and not self.i:
                    last_back = -1
                    mem[0x100 + sp] = pc >> 8
                    mem[0x100 + ((sp - 1) & 0xff)] = pc & 0xff
                    mem[0x100 + ((sp - 2) & 0xff)] = (
                        0x20 | c | (0 if rz else 2) | (self.d << 3)
                        | (v << 6) | (rn & 0x80))
                    sp = (sp - 3) & 0xff
                    self.i = 1
                    jsr_returns.add(pc)     # an RTS back here is no dispatch
                    pc = mem[0xfffe] | (mem[0xffff] << 8)
                    cyc += 7
            if self.nmi:
                if self.nmi == 2:       # raised by a PPUCTRL write:
                    self.nmi = True     # after one more instruction
                else:
                    self.nmi = False
                    last_back = -1
                    mem[0x100 + sp] = pc >> 8
                    mem[0x100 + ((sp - 1) & 0xff)] = pc & 0xff
                    p = (0x20 | c | (0 if rz else 2) | (self.i << 2)
                         | (self.d << 3) | (v << 6) | (rn & 0x80))
                    mem[0x100 + ((sp - 2) & 0xff)] = p
                    sp = (sp - 3) & 0xff
                    self.i = 1
                    # Some handlers return to the interrupted code by pushing
                    # its address and using RTS: that is not a dispatch.
                    jsr_returns.add(pc)
                    pc = mem[0xfffa] | (mem[0xfffb] << 8)
                    cyc += 7

            ipc = pc
            op = mem[pc]
            ent = ops[op]
            if ent is None:
                und = UNDOC.get(op)
                if und is None:
                    self._save(a, x, y, sp, pc, c, v, rz, rn)
                    raise EmuError(f'undocumented opcode ${op:02x} at ${pc:04x} '
                                   f'(frame {self.frames})')
                # Rare, so written for clarity rather than speed.
                name, um, ucy = und
                if pc >= 0x8000:
                    code[pc - 0x8000] = 1
                self.undoc.add((ipc, op))
                cyc += ucy
                b1 = mem[pc + 1]
                b2 = mem[(pc + 2) & 0xffff]
                pc += UNDOC_LEN[um]
                if um == 'imm':
                    val = b1
                elif um != 'imp':
                    if um == 'zp':
                        ea = b1
                    elif um == 'zpx':
                        ea = (b1 + x) & 0xff
                    elif um == 'zpy':
                        ea = (b1 + y) & 0xff
                    elif um == 'abs':
                        ea = b1 | (b2 << 8)
                    elif um == 'abx':
                        ea = ((b1 | (b2 << 8)) + x) & 0xffff
                    elif um == 'aby':
                        ea = ((b1 | (b2 << 8)) + y) & 0xffff
                    elif um == 'inx':
                        zp = (b1 + x) & 0xff
                        ea = mem[zp] | (mem[(zp + 1) & 0xff] << 8)
                    else:
                        ea = ((mem[b1] | (mem[(b1 + 1) & 0xff] << 8)) + y) & 0xffff
                    if name not in ('sax', 'shx', 'shy', 'sha', 'tas'):
                        if ea >= 0x8000:
                            val = mem[ea]
                            data[ea - 0x8000] = 1
                            readers_add((ipc << 16) | ea)
                            if maxi and ea >= 0xff80:
                                self._maxi15(ea, val)
                                if self.switched:
                                    self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                        elif ea < 0x2000:
                            ea &= 0x7ff
                            val = mem[ea]
                        else:
                            if ea >= 0x4018:
                                self.bus = ea >> 8   # open bus (ignores a page carry)
                            self._rcyc = cyc
                            val = io_read(ea)
                out = None
                if name == 'lax':
                    a = x = rz = rn = val
                elif name == 'sax':
                    out = a & x
                elif name in ('shx', 'shy', 'sha', 'tas'):
                    # Stores AND the high byte of the base address + 1.
                    hb = ((mem[(b1 + 1) & 0xff] if um == 'iny' else b2) + 1) & 0xff
                    if name == 'tas':
                        sp = a & x
                        out = sp & hb
                    else:
                        out = (x if name == 'shx' else y if name == 'shy'
                               else a & x) & hb
                elif name == 'ane':
                    a = rz = rn = (a | 0xee) & x & val
                elif name == 'lxa':
                    a = x = rz = rn = (a | 0xee) & val
                elif name == 'las':
                    a = x = sp = rz = rn = val & sp
                elif name == 'sbc':
                    t = a - val - (1 - c)
                    v = 1 if ((a ^ val) & (a ^ t) & 0x80) else 0
                    c = 1 if t >= 0 else 0
                    a = rz = rn = t & 0xff
                elif name == 'anc':
                    a = rz = rn = a & val
                    c = a >> 7
                elif name == 'alr':
                    t = a & val
                    c = t & 1
                    a = rz = rn = t >> 1
                elif name == 'arr':
                    t = ((a & val) >> 1) | (c << 7)
                    a = rz = rn = t
                    c = (t >> 6) & 1
                    v = ((t >> 6) ^ (t >> 5)) & 1
                elif name == 'sbx':
                    t = (a & x) - val
                    c = 1 if t >= 0 else 0
                    x = rz = rn = t & 0xff
                elif name == 'slo':
                    c = val >> 7
                    out = (val << 1) & 0xff
                    a = rz = rn = a | out
                elif name == 'rla':
                    t = (val << 1) | c
                    c = t >> 8
                    out = t & 0xff
                    a = rz = rn = a & out
                elif name == 'sre':
                    c = val & 1
                    out = val >> 1
                    a = rz = rn = a ^ out
                elif name == 'rra':
                    t = val | (c << 8)
                    c = t & 1
                    out = t >> 1
                    t = a + out + c
                    v = 1 if (~(a ^ out) & (a ^ t) & 0x80) else 0
                    c = 1 if t > 0xff else 0
                    a = rz = rn = t & 0xff
                elif name == 'dcp':
                    out = (val - 1) & 0xff
                    t = a - out
                    c = 1 if t >= 0 else 0
                    rz = rn = t & 0xff
                elif name == 'isb':
                    out = (val + 1) & 0xff
                    t = a - out - (1 - c)
                    v = 1 if ((a ^ out) & (a ^ t) & 0x80) else 0
                    c = 1 if t >= 0 else 0
                    a = rz = rn = t & 0xff
                if out is not None:
                    if ea < 0x2000:
                        mem[ea & 0x7ff] = out
                    else:
                        self._rcyc = cyc
                        io_write(ea, out)
                        if self.switched:
                            self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                continue
            if pc >= 0x8000:
                code[pc - 0x8000] = 1
            else:
                ram_exec[pc] = op            # code the game copied into RAM
            kind, mode, cy, need, pen = ent
            cyc += cy

            # -- addressing --
            if mode == M_IMP or mode == M_ACC:
                pc += 1
            elif mode == M_IMM:
                val = mem[pc + 1]
                pc += 2
            elif mode == M_ZP:
                ea = mem[pc + 1]
                pc += 2
                if need:
                    val = mem[ea]
            elif mode == M_REL:
                pc += 2
                if kind == K_BNE:
                    t = rz
                elif kind == K_BEQ:
                    t = not rz
                elif kind == K_BPL:
                    t = not rn & 0x80
                elif kind == K_BMI:
                    t = rn & 0x80
                elif kind == K_BCC:
                    t = not c
                elif kind == K_BCS:
                    t = c
                elif kind == K_BVC:
                    t = not v
                else:
                    t = v
                if t:
                    off = mem[pc - 1]
                    cyc += 1
                    if off & 0x80:
                        if (pc & 0xff) < 256 - off:
                            cyc += 1             # branch into another page
                        pc += off - 256
                        # Idle-loop skip: a side-effect-free wait loop that
                        # has just run one full uninterrupted iteration can
                        # only be broken by an interrupt, so burn the rest
                        # of the slice.
                        body = idle.get(ipc)
                        if body is None:
                            body = idle[ipc] = _pure_loop_cycles(mem, pc, ipc)
                        if body and ipc == last_back and cyc - last_cyc == body \
                                and not burned:
                            # Stop a varying few cycles short, so the next
                            # interrupt does not always land on the same
                            # instruction of the loop (some loops wait for
                            # a value to change *between* two of them).
                            burned = True
                            if self.region == 'pal' or self.fds:
                                # PAL: whole turns of the loop only, so the
                                # interrupt lands on the instruction, and
                                # at the cycle, it would have without the
                                # skip (the NTSC rule moves it by up to a
                                # turn of the loop, differently each frame).
                                rest = cyc + (budget - cyc) // body * body
                            else:
                                rest = budget - (self.frames * 5) % (body + 4)
                            if cyc < rest:
                                cyc = rest
                        last_back = ipc
                        last_cyc = cyc
                    else:
                        if (pc & 0xff) + off > 0xff:
                            cyc += 1
                        pc += off
                continue
            else:
                if mode == M_ABS:
                    ea = mem[pc + 1] | (mem[pc + 2] << 8)
                    pc += 3
                elif mode == M_ABX:
                    ea = ((mem[pc + 1] | (mem[pc + 2] << 8)) + x) & 0xffff
                    pc += 3
                    if pen and (ea & 0xff) < x:
                        cyc += 1
                elif mode == M_ABY:
                    ea = ((mem[pc + 1] | (mem[pc + 2] << 8)) + y) & 0xffff
                    pc += 3
                    if pen and (ea & 0xff) < y:
                        cyc += 1
                elif mode == M_ZPX:
                    ea = (mem[pc + 1] + x) & 0xff
                    pc += 2
                elif mode == M_INY:
                    zp = mem[pc + 1]
                    ea = ((mem[zp] | (mem[(zp + 1) & 0xff] << 8)) + y) & 0xffff
                    pc += 2
                    if pen and (ea & 0xff) < y:
                        cyc += 1
                elif mode == M_INX:
                    zp = (mem[pc + 1] + x) & 0xff
                    ea = mem[zp] | (mem[(zp + 1) & 0xff] << 8)
                    pc += 2
                elif mode == M_ZPY:
                    ea = (mem[pc + 1] + y) & 0xff
                    pc += 2
                else:  # M_IND (jmp only)
                    ea = mem[pc + 1] | (mem[pc + 2] << 8)
                    pc += 3
                if need:
                    if ea >= 0x8000:
                        val = mem[ea]
                        data[ea - 0x8000] = 1
                        readers_add((ipc << 16) | ea)
                        if maxi and ea >= 0xff80:       # a read sets the banks
                            self._maxi15(ea, val)
                            if self.switched:
                                self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                    elif ea < 0x2000:
                        ea &= 0x7ff
                        val = mem[ea]
                    else:
                        if ea >= 0x4018:         # for open bus: operand high byte
                            self.bus = ((ea - x if mode == M_ABX else ea - y
                                         if mode == M_ABY or mode == M_INY else ea) >> 8) & 0xff
                        self._rcyc = cyc
                        val = io_read(ea)
                        if self.f7_pending is True:     # FDS: a disk read moved an IRQ
                            self.f7_pending = None
                            if budget > cyc:
                                early += budget - cyc
                                budget = cyc

            # -- operation --
            if kind == K_LDA:
                a = rz = rn = val
            elif kind == K_STA:
                if ea < 0x2000:
                    mem[ea & 0x7ff] = a
                else:
                    self._rcyc = cyc
                    io_write(ea, a)
                    if self.switched:
                        self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                    if ea == 0x4014:
                        cyc += self.dma_cycles   # sprite DMA halts the CPU
                    elif ea == 0x4015 and self.dmc_start:
                        cyc += self._dmc_first(cyc, budget)
                    elif ea == 0x4017:
                        self.fc_next = self.cyc_total + cyc + self.FC_FIRST
                    elif self.f7_pending:
                        # End the slice here: the IRQ's time has changed.
                        self._irq_command(self.cyc_total + cyc)
                        if budget > cyc:
                            early += budget - cyc
                            budget = cyc
            elif kind == K_JSR:
                ret = pc - 1
                mem[0x100 + sp] = ret >> 8
                mem[0x100 + ((sp - 1) & 0xff)] = ret & 0xff
                sp = (sp - 2) & 0xff
                jsr_returns.add(pc)
                if ea >= 0x8000 and (ea ^ ipc) & 0xe000:
                    calls_add((ipc << 16) | ea)   # which bank it really reached
                pc = ea
            elif kind == K_RTS:
                lo = mem[0x100 + ((sp + 1) & 0xff)]
                hi = mem[0x100 + ((sp + 2) & 0xff)]
                sp = (sp + 2) & 0xff
                pc = ((lo | (hi << 8)) + 1) & 0xffff
                if pc not in jsr_returns:
                    indirect.setdefault(pc, set()).add(('rts', ipc))
            elif kind == K_CMP:
                t = a - val
                c = 1 if t >= 0 else 0
                rz = rn = t & 0xff
            elif kind == K_LDX:
                x = rz = rn = val
            elif kind == K_LDY:
                y = rz = rn = val
            elif kind == K_JMP:
                if mode == M_IND:
                    lo = mem[ea & 0x7ff] if ea < 0x2000 else mem[ea]
                    e2 = (ea & 0xff00) | ((ea + 1) & 0xff)   # 6502 page bug
                    hi = mem[e2 & 0x7ff] if e2 < 0x2000 else mem[e2]
                    pc = lo | (hi << 8)
                    indirect.setdefault(pc, set()).add(('jmp', ipc))
                else:
                    pc = ea
            elif kind == K_INX:
                x = rz = rn = (x + 1) & 0xff
            elif kind == K_DEX:
                x = rz = rn = (x - 1) & 0xff
            elif kind == K_INY:
                y = rz = rn = (y + 1) & 0xff
            elif kind == K_DEY:
                y = rz = rn = (y - 1) & 0xff
            elif kind == K_CLC:
                c = 0
            elif kind == K_ADC:
                t = a + val + c
                v = 1 if (~(a ^ val) & (a ^ t) & 0x80) else 0
                c = 1 if t > 0xff else 0
                a = rz = rn = t & 0xff
            elif kind == K_AND:
                a = rz = rn = a & val
            elif kind == K_STX:
                if ea < 0x2000:
                    mem[ea & 0x7ff] = x
                else:
                    self._rcyc = cyc
                    io_write(ea, x)
                    if self.switched:
                        self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                    if ea == 0x4014:
                        cyc += self.dma_cycles   # sprite DMA halts the CPU
                    elif ea == 0x4015 and self.dmc_start:
                        cyc += self._dmc_first(cyc, budget)
                    elif ea == 0x4017:
                        self.fc_next = self.cyc_total + cyc + self.FC_FIRST
                    elif self.f7_pending:
                        # End the slice here: the IRQ's time has changed.
                        self._irq_command(self.cyc_total + cyc)
                        if budget > cyc:
                            early += budget - cyc
                            budget = cyc
            elif kind == K_STY:
                if ea < 0x2000:
                    mem[ea & 0x7ff] = y
                else:
                    self._rcyc = cyc
                    io_write(ea, y)
                    if self.switched:
                        self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                    if ea == 0x4014:
                        cyc += self.dma_cycles   # sprite DMA halts the CPU
                    elif ea == 0x4015 and self.dmc_start:
                        cyc += self._dmc_first(cyc, budget)
                    elif ea == 0x4017:
                        self.fc_next = self.cyc_total + cyc + self.FC_FIRST
                    elif self.f7_pending:
                        # End the slice here: the IRQ's time has changed.
                        self._irq_command(self.cyc_total + cyc)
                        if budget > cyc:
                            early += budget - cyc
                            budget = cyc
            elif kind == K_TAX:
                x = rz = rn = a
            elif kind == K_TAY:
                y = rz = rn = a
            elif kind == K_TXA:
                a = rz = rn = x
            elif kind == K_TYA:
                a = rz = rn = y
            elif kind == K_PHA:
                mem[0x100 + sp] = a
                sp = (sp - 1) & 0xff
            elif kind == K_PLA:
                sp = (sp + 1) & 0xff
                a = rz = rn = mem[0x100 + sp]
            elif kind == K_SEC:
                c = 1
            elif kind == K_SBC:
                t = a - val - (1 - c)
                v = 1 if ((a ^ val) & (a ^ t) & 0x80) else 0
                c = 1 if t >= 0 else 0
                a = rz = rn = t & 0xff
            elif kind == K_ORA:
                a = rz = rn = a | val
            elif kind == K_EOR:
                a = rz = rn = a ^ val
            elif kind >= K_ASL and kind <= K_ROR or kind == K_INC or kind == K_DEC:
                t = a if mode == M_ACC else val
                if kind == K_INC:
                    t = (t + 1) & 0xff
                elif kind == K_DEC:
                    t = (t - 1) & 0xff
                elif kind == K_ASL:
                    c = t >> 7
                    t = (t << 1) & 0xff
                elif kind == K_LSR:
                    c = t & 1
                    t >>= 1
                elif kind == K_ROL:
                    t = (t << 1) | c
                    c = t >> 8
                    t &= 0xff
                else:  # ROR
                    t |= c << 8
                    c = t & 1
                    t >>= 1
                rz = rn = t
                if mode == M_ACC:
                    a = t
                elif ea < 0x2000:
                    mem[ea & 0x7ff] = t
                else:
                    # A read-modify-write on ROM puts the old value on the
                    # bus first; that is the write mappers react to.
                    self._rcyc = cyc
                    io_write(ea, t if ea < 0x8000 or self.fds else val)
                    if self.switched:
                        self.switched = False; readers_add = self.readers.add; indirect = self.indirect; idle = self.idle; calls_add = self.calls.add
                    if (self.vrc or self.cc or self.racer) and self.f7_pending:
                        self._irq_command(self.cyc_total + cyc)
                        if budget > cyc:
                            early += budget - cyc
                            budget = cyc
            elif kind == K_CPX:
                t = x - val
                c = 1 if t >= 0 else 0
                rz = rn = t & 0xff
            elif kind == K_CPY:
                t = y - val
                c = 1 if t >= 0 else 0
                rz = rn = t & 0xff
            elif kind == K_BIT:
                rz = a & val
                rn = val
                v = (val >> 6) & 1
            elif kind == K_PHP:
                mem[0x100 + sp] = (0x30 | c | (0 if rz else 2) | (self.i << 2)
                                   | (self.d << 3) | (v << 6) | (rn & 0x80))
                sp = (sp - 1) & 0xff
            elif kind == K_PLP:
                sp = (sp + 1) & 0xff
                p = mem[0x100 + sp]
                c = p & 1; rz = 0 if p & 2 else 1
                self.i = (p >> 2) & 1; self.d = (p >> 3) & 1
                v = (p >> 6) & 1; rn = p & 0x80
                irq_now = 2 if (self.irq_line or self.dmc_irq or self.fc_irq) else False
            elif kind == K_RTI:
                p = mem[0x100 + ((sp + 1) & 0xff)]
                lo = mem[0x100 + ((sp + 2) & 0xff)]
                hi = mem[0x100 + ((sp + 3) & 0xff)]
                sp = (sp + 3) & 0xff
                c = p & 1; rz = 0 if p & 2 else 1
                self.i = (p >> 2) & 1; self.d = (p >> 3) & 1
                v = (p >> 6) & 1; rn = p & 0x80
                pc = lo | (hi << 8)
                if pc not in jsr_returns:     # not back to an interrupted spot
                    indirect.setdefault(pc, set()).add(('rti', ipc))
                irq_now = self.irq_line or self.dmc_irq or self.fc_irq
            elif kind == K_TXS:
                sp = x
            elif kind == K_TSX:
                x = rz = rn = sp
            elif kind == K_SEI:
                self.i = 1
            elif kind == K_CLI:
                self.i = 0
                irq_now = 2 if (self.irq_line or self.dmc_irq or self.fc_irq) else False
            elif kind == K_CLD:
                self.d = 0
            elif kind == K_SED:
                self.d = 1
            elif kind == K_CLV:
                v = 0
            elif kind == K_NOP:
                pass
            else:  # BRK
                ret = pc + 1
                mem[0x100 + sp] = ret >> 8
                mem[0x100 + ((sp - 1) & 0xff)] = ret & 0xff
                mem[0x100 + ((sp - 2) & 0xff)] = (
                    0x30 | c | (0 if rz else 2) | (self.i << 2)
                    | (self.d << 3) | (v << 6) | (rn & 0x80))
                sp = (sp - 3) & 0xff
                self.i = 1
                pc = mem[0xfffe] | (mem[0xffff] << 8)

        self._save(a, x, y, sp, pc, c, v, rz, rn)
        self.cyc_total += cyc
        self._last_ipc = ipc
        self._irq_delay = irq_now == 2
        if early:
            self.dmc_next += early
        return budget - cyc + early

    def _save(self, a, x, y, sp, pc, c, v, rz, rn):
        self.a = a; self.x = x; self.y = y; self.sp = sp; self.pc = pc
        self.c = c; self.v = v; self.rz = rz; self.rn = rn

    def run_steps(self, steps):
        for action, frames in steps:
            for _ in range(frames):
                self.frame(action)


# ---------------------------------------------------------------------
# Input scripts
# ---------------------------------------------------------------------
def random_steps(frames, seed, start_every=600):
    """Start the game, then mash pseudo-random directions + buttons. START
    is re-pressed periodically so game-over / continue screens get skipped
    (it also toggles pause; the next press un-pauses)."""
    rng = random.Random(seed)
    A, B, START = 0x01, 0x02, 0x08
    dirs = [0, 0x10, 0x20, 0x40, 0x80, 0x50, 0x90, 0x60, 0xa0]
    steps = [(0, 240), (START, 6), (0, 12), (START, 6), (0, 200)]
    done = sum(n for _, n in steps)
    since_start = 0
    while done < frames:
        n = rng.randint(4, 40)
        act = rng.choice(dirs)
        r = rng.random()
        if r < 0.55:
            act |= B
        elif r < 0.60:
            act |= A
        steps.append((act, n))
        done += n
        since_start += n
        if since_start >= start_every:
            steps += [(START, 6), (0, 20), (START, 6), (0, 20)]
            done += 52
            since_start = 0
    return steps


# What RAM holds at power-on. Real hardware is unpredictable and most games
# clear it, but some read it before writing (Final Fantasy's encounter
# counters), so replaying a movie needs the recording emulator's pattern.
POWER_ON_RAM = None


def movie_steps(path):
    """Read an FCEUX .fm2 movie (the format TASVideos publishes) as
    [(action, 1), ...]; controller 2 rides in bits 8-15 of action and a
    press of the reset button is the MOVIE_RESET bit (power cycles are ignored). Our timing is approximate, so a tool-assisted run
    will drift out of sync sooner or later; it still takes the tracer far
    deeper into a game than random play does while it holds."""
    order = (0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01)   # R L D U T S B A
    steps = []
    if path.lower().endswith('.bk2'):
        return _bk2_steps(path)
    guns = set()
    with open(path, errors='replace') as f:
        for line in f:
            if not line.startswith('|'):
                if line.split() in (['port0', '2'], ['port1', '2']):
                    guns.add(int(line[4]))       # a Zapper: position and trigger, no buttons
                continue
            cols = line.rstrip('\n').split('|')
            mask = 0
            if cols[1].strip().isdigit() and int(cols[1]) & 1:
                mask = MOVIE_RESET               # the reset button was pressed
            for shift, pad in ((0, cols[2:3]), (8, cols[3:4])):
                if shift // 8 in guns:
                    continue
                for bit, ch in zip(order, pad[0] if pad else ''):
                    if ch not in '. ':
                        mask |= bit << shift     # controller 2 in bits 8-15
            steps.append((mask, 1))
    return steps


def align_movie(rom, steps, probe=4000, progress=None):
    """Our power-on timing is not the recording emulator's, so a movie can
    be a frame or two early. Try dropping 0-4 leading frames and keep the
    alignment that reaches the most code (a run in sync gets furthest)."""
    best = (-1, 0)
    for skip in range(5):
        t = Tracer(rom['prg'], rom['chr'], rom['mapper'], mirror=header_mirror(rom),
               prg_ram=rom.get('prg_ram', 8), region=region_for(rom),
               submapper=vrc_submapper(rom))
        try:
            for action, _n in steps[skip:skip + probe]:
                t.frame(action)
        except (EmuError, IndexError):
            pass
        best = max(best, (t.coverage(), -skip))
        if progress:
            progress(skip, t.coverage())
    return steps[-best[1]:]


def movie_region(path):
    """'pal' if a movie says it was recorded on a PAL console (.fm2
    `palFlag 1`, .bk2 Header.txt `PAL True`), else None."""
    try:
        if path.lower().endswith('.bk2'):
            import zipfile
            with zipfile.ZipFile(path) as z:
                text = z.read('Header.txt').decode('utf-8', 'replace')
            pal = any(line.split()[:2] == ['PAL', 'True'] for line in text.splitlines())
        else:
            with open(path, errors='replace') as f:
                pal = False
                for line in f:
                    if line.startswith('|'):
                        break
                    if line.split()[:2] == ['palFlag', '1']:
                        pal = True
    except (OSError, KeyError):
        return None
    return 'pal' if pal else None


def _bk2_steps(path):
    """BizHawk .bk2: a zip whose "Input Log.txt" names its columns in a
    LogKey line, e.g. #Reset|Power|#P1 Up|P1 Down|...|P1 A|#P2 Up|...
    Same result as for an .fm2: controller 2 in bits 8-15, a press of the
    reset button as MOVIE_RESET, power cycles ignored."""
    import zipfile
    bits = {'Up': 0x10, 'Down': 0x20, 'Left': 0x40, 'Right': 0x80,
            'Start': 0x08, 'Select': 0x04, 'B': 0x02, 'A': 0x01}
    with zipfile.ZipFile(path) as z:
        text = z.read('Input Log.txt').decode('utf-8', 'replace')
    groups, steps = None, []

    def bit(name):
        pad, _, button = name.partition(' ')
        if name == 'Reset':
            return MOVIE_RESET
        return bits.get(button, 0) << {'P1': 0, 'P2': 8}.get(pad, 32) & 0xffff

    for line in text.splitlines():
        if line.startswith('LogKey:'):
            groups = [[bit(n) for n in g.split('|') if n]
                      for g in line[7:].split('#') if g]
        elif line.startswith('|') and groups:
            mask = 0
            for keys, pad in zip(groups, line.split('|')[1:-1]):
                for b, ch in zip(keys, pad):
                    if ch not in '. ':
                        mask |= b
            steps.append((mask, 1))
    return steps


# ---------------------------------------------------------------------
# Coverage-guided play
# ---------------------------------------------------------------------
_BITREV = bytes(int(f'{i:08b}'[::-1], 2) for i in range(256))


class RamObserver:
    """Watches RAM while the game runs and picks out variables whose
    behaviour identifies them: bytes that mirror the controller, and bytes
    that tick once per frame."""

    def __init__(self):
        self.pad = {}          # (addr, order) -> [hits, misses]
        self.tick = {}         # addr -> [hits, misses]
        self.prev = None
        self.samples = 0
        self.held = (0, 0)     # (action, frames held)

    def cut(self):
        """Call when the machine state jumps (a save state was loaded)."""
        self.prev = None
        self.held = (0, 0)

    def frame(self, ram, action):
        act, n = self.held
        self.held = (action, n + 1 if action == act else 1)
        # Controller mirrors: sample once an input has been held long
        # enough for even a 20 Hz game loop to have polled it.
        if action and self.held[1] == 6:
            self.samples += 1
            for order, want in (('lsb', action), ('msb', _BITREV[action])):
                if self.samples <= 24:                 # still seeding
                    start = 0
                    while True:
                        a = ram.find(want, start, 0x800)
                        if a < 0:
                            break
                        self.pad.setdefault((a, order), [0, self.samples - 1])
                        start = a + 1
                for key, score in self.pad.items():
                    if key[1] == order:
                        score[0 if ram[key[0]] == want else 1] += 1
        # Per-frame counters.
        prev = self.prev
        if prev is not None:
            if len(self.tick) == 0 and self.samples >= 0 and not self._seeded:
                for a in range(0x800):
                    if ram[a] == (prev[a] + 1) & 0xff:
                        self.tick[a] = [0, 0]
                self._seeded = True
            for a, score in self.tick.items():
                score[0 if ram[a] == (prev[a] + 1) & 0xff else 1] += 1
        self.prev = bytes(ram[:0x800])

    _seeded = False

    def facts(self):
        out = {}
        pads = [(hits, a, order) for (a, order), (hits, miss) in self.pad.items()
                if hits >= 20 and miss * 8 <= hits]
        for hits, a, order in sorted(pads, reverse=True)[:4]:
            out[f'{a:04x}'] = {'kind': 'joypad', 'order': order, 'hits': hits}
        ticks = [(hits, a) for a, (hits, miss) in self.tick.items()
                 if hits >= 500 and miss * 20 <= hits]
        for hits, a in sorted(ticks, reverse=True)[:2]:
            out.setdefault(f'{a:04x}', {'kind': 'frame_counter', 'hits': hits})
        return out


def genie_offsets(addr, size, mapper=None):
    """PRG offsets that can appear at CPU address addr ($8000-$ffff)."""
    if size <= 0x8000:
        return [(addr - 0x8000) % size]
    if mapper in (2, 30, 71, MMC4, HC161, 16, 157, 159, SUNSOFT4, N715021, RACERMATE, TC0190) + B74 and addr >= 0xc000:      # UxROM: last 16 KB fixed
        return [size - 0x4000 + (addr & 0x3fff)]
    if mapper == UNROM_LOW and addr < 0xc000:          # first 16 KB fixed
        return [addr - 0x8000]
    if mapper == MMC3_X2 and addr >= 0xe000:          # the last 8 KB of either half
        return list(range(0x1e000 + (addr & 0x1fff), size, 0x20000))
    if mapper in MMC3_LIKE and mapper != TXC189 and addr >= 0xe000:        # MMC3: last 8 KB fixed
        return [size - 0x2000 + (addr & 0x1fff)]
    if mapper in CYCLE_IRQ and mapper not in FCG and addr >= 0xe000:        # FME-7, VRC: last 8 KB fixed
        return [size - 0x2000 + (addr & 0x1fff)]
    if mapper in PRG8X3 and addr >= 0xe000:            # last 8 KB fixed
        return [size - 0x2000 + (addr & 0x1fff)]
    if mapper in (MMC2, TC112) and addr >= 0xa000:             # MMC2: last 24 KB fixed
        return [size - 0x6000 + (addr - 0xa000)]
    # Otherwise any bank of the window size; MMC5 can put any 8 KB bank
    # in any slot (even $e000, though games mostly leave the last there).
    if mapper in (7, 11, 66, 34, 148, 241, CALTRON, MAXI15, RUMBLE, PCI556, TXC189, JF11) + TXC:       # 32 KB windows
        return list(range(addr - 0x8000, size, 0x8000))
    if mapper in (1, 2, 30, 71, UNROM_LOW, MMC4, HC161, ACTION52, NWC, SUNSOFT4, N715021, NTD03, RACERMATE) + FCG + B74:                      # 16 KB windows
        return list(range(addr & 0x3fff, size, 0x4000))
    return list(range(addr & 0x1fff, size, 0x2000))


def genie_split(prg, codes, mapper=None, report=None):
    """(PRG with the codes that can only mean one ROM byte patched in,
    codes to apply live). On a bank-switched board an address in a
    switchable window holds whichever bank is mapped at the moment, so
    those codes go to the Tracer, which patches each bank as it is mapped."""
    static, live = [], []
    for code in codes:
        addr, _v, _c = genie_mod.decode(code)
        many = mapper in BANKED_MAPPERS and len(genie_offsets(addr, len(prg), mapper)) > 1
        (live if many else static).append(code)
    for code in live:
        if report:
            addr, value, _c = genie_mod.decode(code)
            report(code, addr, value, 'live')
    return genie_patch(prg, static, report, mapper), tuple(live)


def genie_patch(prg, codes, report=None, mapper=None):
    """PRG with Game Genie codes applied. The device only sees the CPU
    address, so on a bank-switched cart a code hits that address in every
    bank that can be mapped there and whose byte passes the compare. With
    the mapper known that is the fixed bank for an address in a fixed
    window, and otherwise each bank of the board's window size; without it,
    every 8 KB unit."""
    prg = bytearray(prg)
    for code in codes:
        addr, value, compare = genie_mod.decode(code)
        hits = 0
        for off in genie_offsets(addr, len(prg), mapper):
            if compare is None or prg[off] == compare:
                prg[off] = value
                hits += 1
        if report:
            report(code, addr, value, hits)
    return prg


def explore(rom, frames, seed=1, genie_codes=(), progress=None, start=None,
            movie=None):
    """Play the ROM looking for code it has not run yet. Keeps a pool of
    save states; each step either carries on from where it is or rewinds
    to a pooled state, plays a short burst of random input, and pools the
    result if it executed or read anything new. Returns (Tracer, RamObserver)."""
    rng = random.Random(seed)
    prg, live = genie_split(rom['prg'], genie_codes, rom.get('mapper'))
    t = Tracer(bytes(prg), rom['chr'], rom['mapper'], genie=live, mirror=header_mirror(rom),
               prg_ram=rom.get('prg_ram', 8), region=region_for(rom),
               submapper=vrc_submapper(rom))
    t.error = None
    obs = RamObserver()
    A, B, SELECT, START = 0x01, 0x02, 0x04, 0x08
    dirs = [0, 0, 0x10, 0x20, 0x40, 0x80, 0x50, 0x90, 0x60, 0xa0]
    done = 0

    def play(action, n):
        nonlocal done
        for _ in range(n):
            t.frame(action)
            obs.frame(t.mem, action)
        done += n

    seen = t.coverage

    try:
        if movie:
            # Replay an input movie first and keep a save state from every
            # ten seconds of it, so play branches out from all along the run.
            pool = []
            for i, (action, _n) in enumerate(movie):
                t.frame(action)
                if i % 600 == 599:
                    pool.append(t.snapshot())
            pool = pool[-64:] or [t.snapshot()]
            t.restore(pool[rng.randrange(len(pool))])
        elif start is not None:
            t.restore(start)                   # e.g. a state saved by lab.py
            pool = [t.snapshot()]
        else:
            play(0, 300)                       # boot + first look at attract
            pool = [t.snapshot()]
        score = seen()
        dry = 0
        while done < frames:
            if dry >= 3 and rng.random() < 0.6:
                # Stuck here: rewind, favouring states found recently.
                pick = pool[-1 - min(int(rng.expovariate(0.25)), len(pool) - 1)]
                t.restore(pick)
                obs.cut()
                dry = 0
            # One burst: a few held inputs, with the occasional menu button.
            r = rng.random()
            if r < 0.12:
                play(START, 4)
                play(0, rng.randint(10, 90))
            elif r < 0.16:
                play(SELECT, 4)
                play(0, 12)
            elif r < 0.22:
                play(0, rng.randint(60, 400))  # let demos / cutscenes run
            for _ in range(rng.randint(2, 8)):
                action = rng.choice(dirs)
                b = rng.random()
                if b < 0.35:
                    action |= A
                elif b < 0.70:
                    action |= B
                elif b < 0.78:
                    action |= A | B
                play(action, rng.randint(3, 45))
            now = seen()
            if now > score:
                score = now
                pool.append(t.snapshot())
                del pool[:-64]
                dry = 0
            else:
                dry += 1
            if progress:
                progress(done, frames)
    except (EmuError, IndexError) as e:
        t.error = str(e) or type(e).__name__
    t.frames = done
    return t, obs


# ---------------------------------------------------------------------
# Log (de)serialisation
# ---------------------------------------------------------------------
def _ranges(flags, base=0x8000):
    out = []
    i = 0
    n = len(flags)
    while i < n:
        if flags[i]:
            j = i
            while j < n and flags[j]:
                j += 1
            out.append([base + i, base + j - 1])
            i = j
        else:
            i += 1
    return out


def _op_len(op):
    """Length of the instruction that starts with byte `op`: 1 for a byte
    that is no opcode (a Game Genie run can execute one)."""
    ent = disasm.OPCODES.get(op)
    if ent:
        return disasm.MODE_LEN[ent[1]]
    return UNDOC_LEN[UNDOC[op][1]] if op in UNDOC else 1


def _find_modified(prg, blob, lo, opcodes):
    """Where in prg a copy of code that has since rewritten some of its
    own operands came from: the one place where every executed opcode
    matches and at least three quarters of all bytes agree, or -1."""
    if len(opcodes) < 6:
        return -1
    first = min(opcodes)
    k0, op0 = first - lo, opcodes[first]
    found = -1
    i = prg.find(bytes([op0]), k0)
    while i >= 0:
        at = i - k0
        if at + len(blob) <= len(prg) and all(prg[at + pc - lo] == op for pc, op in opcodes.items()):
            same = sum(1 for j in range(len(blob)) if prg[at + j] == blob[j])
            if same * 4 >= len(blob) * 3:
                if found >= 0:
                    return -1                 # two candidates: ambiguous
                found = at
        i = prg.find(bytes([op0]), i + 1)
    return found


class CDL:
    """In-memory view of a <rom>.cdl.json file.

    For a fixed-PRG board everything is keyed by CPU address (`base` is
    $8000 and `prg` the 32 KB image). For a bank-switched board
    (`banked=True`) everything is keyed by PRG ROM offset instead, `prg`
    is the whole PRG, and `maps` records every bank arrangement the game
    used; `view()` projects that onto one arrangement as a fixed-style log."""

    def __init__(self, prg, banked=False):
        self.prg = prg
        self.banked = banked
        self.base = 0 if banked else 0x8000
        self.maps = {}                    # (unit, unit, unit, unit) -> [exec mask, read mask]
        self.code = bytearray(len(prg))   # executed opcode starts
        self.data = bytearray(len(prg))   # bytes read as data
        self.indirect = {}                # target -> {(kind, src)}
        self.readers = {}                 # reader pc -> set of PRG addrs
        self.calls = {}                   # caller offset -> offsets it reached (banked)
        self.code_slot = {}               # opcode offset -> slots it ran in (banked)
        self.runs = []
        self.rom_md5 = ''
        self.ram = {}                     # 'addr' -> fact dict (RamObserver)
        self.ram_code = {}                # PRG offset/addr -> (RAM address, length)
        self.chr_data = set()             # CHR ROM offsets read through $2007
        self.chr_code = {}                # CHR offset -> (RAM address, length) run from RAM
        self.ram_run = set()              # (views) CPU addresses of code run from a RAM copy
        self.ram_fixed = set()            # (views) slots holding a fixed bank

    def _absorb_ram(self, t):
        """Code the game copied into RAM and ran there (The Legend of
        Zelda keeps its common routines at $6c90 on) never shows up as
        executed ROM. Find each executed stretch of RAM in the PRG image
        and, when it occurs exactly once, log those ROM bytes as executed
        and remember where the copy lives."""
        if t.chr_data.count(1):
            self.chr_data.update(i for i, v in enumerate(t.chr_data) if v)
        if not t.ram_exec:
            return
        pcs = sorted(t.ram_exec)
        runs, lo, end = [], pcs[0], pcs[0]
        for pc in pcs:
            if pc - end > 32:
                runs.append((lo, end))
                lo = pc
            ent = disasm.OPCODES.get(t.ram_exec[pc])
            ln = disasm.MODE_LEN[ent[1]] if ent else UNDOC_LEN[UNDOC[t.ram_exec[pc]][1]]
            end = max(end, pc + ln)
        runs.append((lo, end))
        prg = bytes(self.prg)
        for lo, end in runs:
            blob = bytes(t.mem[lo:end])
            at = prg.find(blob) if len(blob) >= 6 else -1
            if at < 0 and len(blob) >= 16 and t.chr:   # short runs match by chance
                # Some games keep code in CHR ROM and copy it out
                # through $2007: remember where, though no PRG byte is it.
                c = t.chr.find(blob)
                if c >= 0 and t.chr.find(blob, c + 1) < 0:
                    old = self.chr_code.get(c)
                    if old is None or old[1] < end - lo:
                        self.chr_code[c] = (lo, end - lo)
                continue
            if at < 0 and len(blob) >= 16:
                at = _find_modified(prg, blob, lo,
                                    {pc: t.ram_exec[pc] for pc in pcs if lo <= pc < end})
            elif at >= 0 and prg.find(blob, at + 1) >= 0:
                at = -1
            if at < 0:
                continue                      # not in ROM, or ambiguous
            for pc in pcs:
                if lo <= pc < end and prg[at + pc - lo] == t.ram_exec[pc]:
                    self.code[at + pc - lo] = 1
            key = at + self.base
            old = self.ram_code.get(key)
            if old is None or old[1] < end - lo:
                self.ram_code[key] = (lo, end - lo)

    def _absorb_banked(self, t):
        t.flush()
        n = len(self.prg)
        for k, plane in enumerate(t.rom_slot):
            i = plane.find(1)
            while i >= 0:
                self.code_slot[i] = self.code_slot.get(i, 0) | (1 << k)
                i = plane.find(1, i + 1)
        for i in range(0, n, 0x2000):
            for dst, src in ((self.code, t.rom_code), (self.data, t.rom_data)):
                if src.count(1, i, i + 0x2000):
                    dst[i:i + 0x2000] = bytes(
                        p | q for p, q in zip(dst[i:i + 0x2000], src[i:i + 0x2000]))
        for slots, (readers, indirect, _idle, mask, calls) in t.ctxs.items():
            def off(addr):
                return slots[(addr >> 13) & 3] + (addr & 0x1fff)
            rmask = 0
            for key in readers:
                pc, ea = key >> 16, key & 0xffff
                rmask |= 1 << ((ea >> 13) & 3)
                if pc >= 0x8000:
                    self.readers.setdefault(off(pc), set()).add(off(ea))
            for tgt, srcs in indirect.items():
                if tgt >= 0x8000:
                    self.indirect.setdefault(off(tgt), set()).update(
                        (k, off(s) if s >= 0x8000 else -1) for k, s in srcs)
            for key in calls:
                pc, ea = key >> 16, key & 0xffff
                if pc >= 0x8000:
                    self.calls.setdefault(off(pc), set()).add(off(ea))
            if mask or rmask:
                m = self.maps.setdefault(tuple(o >> 13 for o in slots), [0, 0])
                m[0] |= mask
                m[1] |= rmask

    def split_units(self):
        """Units whose code ran at more than one address (slot)."""
        seen = {}
        for o, m in self.code_slot.items():
            if self.code[o]:
                seen[o >> 13] = seen.get(o >> 13, 0) | m
        return {u for u, m in seen.items() if m & (m - 1)}

    def view(self, units, image):
        """Project a banked log onto one bank arrangement. `units` gives
        the 8 KB ROM unit in each of the four slots (None = nothing we
        know of), `image` the matching 32 KB PRG image. Returns a
        fixed-style CDL keyed by CPU address."""
        v = CDL(image)
        v.runs, v.ram, v.rom_md5 = self.runs, self.ram, self.rom_md5
        where = {}                        # unit -> slot (highest wins)
        split = self.split_units()
        for slot, u in enumerate(units):
            if u is None:
                continue
            where[u] = slot
            o, w = u << 13, slot << 13
            v.code[w:w + 0x2000] = self.code[o:o + 0x2000]
            v.data[w:w + 0x2000] = self.data[o:o + 0x2000]
            if u in split:
                # Code the log saw run only at another address is not
                # code at this one.
                cs = self.code_slot
                for i in range(0x2000):
                    m = cs.get(o + i)
                    if m and not (m >> slot) & 1:
                        v.code[w + i] = 0

        def addr(off):
            slot = where.get(off >> 13)
            return None if slot is None else 0x8000 + (slot << 13) + (off & 0x1fff)
        for tgt, srcs in self.indirect.items():
            a = addr(tgt)
            if a is None:
                continue
            dst = v.indirect.setdefault(a, set())
            for k, s in srcs:
                sa = addr(s) if s >= 0 else None
                if sa is not None:
                    dst.add((k, sa))
        for pc, offs in self.readers.items():
            a = addr(pc)
            if a is None:
                continue
            hits = {x for x in map(addr, offs) if x is not None}
            if hits:
                v.readers[a] = hits
        # Code copied to RAM runs there with whatever banks are mapped
        # then, not beside the bank it was copied from: its absolute jumps
        # and calls are not to be followed in this view.
        for off, (_ram, n) in self.ram_code.items():
            for i in range(n):
                x = addr(off + i)
                if x is not None:
                    v.ram_run.add(x)
        return v

    def absorb(self, tracer):
        before = bytes(self.code)
        self._absorb(tracer)
        self._drop_patched_starts(tracer, before)

    def _drop_patched_starts(self, tracer, before):
        """Forget instruction starts that only Game Genie codes made: after
        a patched opcode shorter than the original, up to where the patched
        and the original code line up again. `before` is the opcode map
        from before the run, whose starts stay."""
        rom = tracer.rom
        base = len(self.prg) - len(rom)         # 16 KB PRG sits in the upper half
        true = bytes(self.prg[base:])
        run = {i: rom[i] for i in range(len(rom)) if rom[i] != true[i]} \
            if rom != true else {}
        for addr, value, compare in tracer.genie_live:
            for off in genie_offsets(addr, len(rom), tracer.mapper):
                if compare is None or rom[off] == compare:
                    run[off] = value
        for off in sorted(run):                 # a patched opcode before its operands
            if not self.code[base + off]:
                continue                        # an operand, or it never ran
            k, o = off + _op_len(run[off]), off + _op_len(true[off])
            while k != o and max(k, o) < min(off + 16, len(rom)):
                if k < o:
                    if not before[base + k]:
                        self.code[base + k] = 0
                        self.code_slot.pop(base + k, None)
                    k += _op_len(run.get(k, rom[k]))
                else:
                    o += _op_len(true[o])

    def _absorb(self, tracer):
        self._absorb_ram(tracer)
        if self.banked:
            return self._absorb_banked(tracer)
        if tracer.banked:
            # A bank-switching board with at most 32 KB of PRG: collect
            # by ROM offset, then lay it out at its only possible address.
            tmp = CDL(tracer.rom, banked=True)
            tmp._absorb_banked(tracer)
            n8 = len(tracer.rom) >> 13
            flat = tmp.view([(s - (4 - n8)) % n8 for s in range(4)], self.prg)
            for i in range(0x8000 - len(tracer.rom), 0x8000):
                self.code[i] |= flat.code[i]
                self.data[i] |= flat.data[i]
            for tgt, srcs in flat.indirect.items():
                self.indirect.setdefault(tgt, set()).update(srcs)
            for pc, addrs in flat.readers.items():
                self.readers.setdefault(pc, set()).update(addrs)
            return
        fold = tracer.fold

        def up(addr):                  # canonical copy of a mirrored address
            return addr + fold if 0x8000 <= addr < 0x8000 + fold else addr
        for i in range(0x8000):
            j = i + fold if i < fold else i
            if tracer.code[i]:
                self.code[j] = 1
            if tracer.data[i]:
                self.data[j] = 1
        for tgt, srcs in tracer.indirect.items():
            if tgt >= 0x8000:
                self.indirect.setdefault(up(tgt), set()).update(
                    (k, up(s)) for k, s in srcs if s >= 0x8000)
        for key in tracer.readers:
            if key >> 16 >= 0x8000:
                self.readers.setdefault(up(key >> 16), set()).add(up(key & 0xffff))

    def table_owners(self):
        """data addr -> sorted reader PCs."""
        owners = {}
        for pc, addrs in self.readers.items():
            for a in addrs:
                owners.setdefault(a, []).append(pc)
        return {a: sorted(v) for a, v in owners.items()}

    def save(self, path):
        base, n = self.base, len(self.prg)

        def hx(v):
            return f'{v:04x}'
        readers = {}
        for pc in sorted(self.readers):
            run = sorted(self.readers[pc])
            spans = []
            lo = prev = run[0]
            for a in run[1:] + [None]:
                if a is not None and a == prev + 1:
                    prev = a
                    continue
                spans.append(f'{hx(lo)}-{hx(prev)}' if lo != prev else hx(lo))
                if a is not None:
                    lo = prev = a
            readers[hx(pc)] = spans
        # `code` ranges cover whole executed instructions (opcode +
        # operand bytes); load() re-derives the opcode starts by decoding
        # each range linearly from its first byte.
        # A range never runs across an 8 KB boundary, so that load() can
        # decode it without knowing what was mapped next door.
        covered = bytearray(n)
        for off in range(n):
            if self.code[off]:
                # A Game Genie run can execute a byte that is no opcode
                # in the unpatched ROM: log it as one byte.
                ln = _op_len(self.prg[off])
                ln = min(ln, 0x2000 - (off & 0x1fff)) if self.banked else ln
                covered[off:off + ln] = b'\x01' * ln

        def spans(flags):
            out = []
            for lo, hi in _ranges(flags, base):
                while self.banked and (lo >> 13) != (hi >> 13):
                    cut = (lo | 0x1fff)
                    out.append(f'{hx(lo)}-{hx(cut)}')
                    lo = cut + 1
                out.append(f'{hx(lo)}-{hx(hi)}')
            return out
        # Opcode starts that decoding each range from its first byte does
        # not reach (an instruction hidden in another's operand, as in the
        # BIT/CMP skip trick, when both were run): listed one by one.
        code_spans = spans(covered)
        seen = bytearray(n)
        for sp in code_spans:
            lo, _, hi = sp.partition('-')
            a, hi = int(lo, 16) - base, int(hi or lo, 16) - base
            while a <= hi:
                seen[a] = 1
                a += _op_len(self.prg[a])
        extra = [hx(o + base) for o in range(n) if self.code[o] and not seen[o]]
        doc = {
            'format': 'rob-cdl-2' if self.banked else 'rob-cdl-1',
            'rom_md5': self.rom_md5,
            'runs': self.runs,
            'ram': self.ram,
            'code': code_spans,
            'data': spans(self.data),
            'indirect': {
                hx(t): sorted(f'{k}:{hx(s) if s >= 0 else "ram"}' for k, s in srcs)
                for t, srcs in sorted(self.indirect.items())},
            'readers': readers,
        }
        if extra:
            doc['starts'] = extra
        # Banks run in more than one slot: which slots ran each stretch.
        slot_spans = []
        for u in range(0, n, 0x2000):
            ops = [(o, self.code_slot.get(o, 0)) for o in range(u, u + 0x2000)
                   if self.code[o] and self.code_slot.get(o)]
            if len({m for _, m in ops}) < 2 and not any(m & (m - 1) for _, m in ops):
                continue
            lo, last, mask = ops[0][0], ops[0][0], ops[0][1]
            for o, m in ops[1:] + [(None, None)]:
                if m == mask and o - last < 16:
                    last = o
                    continue
                slot_spans.append(f'{hx(lo + base)}-{hx(last + base)}:{mask}')
                if o is not None:
                    lo, last, mask = o, o, m
        if slot_spans:
            doc['slots'] = slot_spans
        if self.calls:
            doc['calls'] = {hx(s): sorted(hx(t) for t in ts)
                            for s, ts in sorted(self.calls.items())}
        if self.ram_code:
            doc['ram_code'] = [[hx(k), hx(a), n] for k, (a, n) in sorted(self.ram_code.items())]
        if self.chr_data:
            flags = bytearray(max(self.chr_data) + 1)
            for o in self.chr_data:
                flags[o] = 1
            doc['chr_data'] = [f'{lo:05x}-{hi:05x}' if lo != hi else f'{lo:05x}'
                               for lo, hi in _ranges(flags, 0)]
        if self.chr_code:
            doc['chr_code'] = [[f'{k:05x}', hx(a), n] for k, (a, n) in sorted(self.chr_code.items())]
        if self.banked:
            doc['maps'] = [list(k) + v for k, v in sorted(self.maps.items())]
        with open(path, 'w') as f:
            f.write('{\n')
            wrap = lambda items: ',\n  '.join(
                ', '.join(json.dumps(x) for x in items[i:i + 10])
                for i in range(0, len(items), 10))
            keys = list(doc)
            for n, k in enumerate(keys):
                v = doc[k]
                comma = ',' if n < len(keys) - 1 else ''
                if isinstance(v, dict):
                    f.write(f' {json.dumps(k)}: {{\n')
                    items = list(v.items())
                    for m, (kk, vv) in enumerate(items):
                        c2 = ',' if m < len(items) - 1 else ''
                        f.write(f'  {json.dumps(kk)}: {json.dumps(vv)}{c2}\n')
                    f.write(f' }}{comma}\n')
                elif k == 'runs':
                    f.write(f' "runs": [\n')
                    for m, r in enumerate(v):
                        c2 = ',' if m < len(v) - 1 else ''
                        f.write(f'  {json.dumps(r)}{c2}\n')
                    f.write(f' ]{comma}\n')
                elif isinstance(v, list):
                    f.write(f' {json.dumps(k)}: [\n  {wrap(v)}\n ]{comma}\n')
                else:
                    f.write(f' {json.dumps(k)}: {json.dumps(v)}{comma}\n')
            f.write('}\n')

    @classmethod
    def load(cls, path, prg):
        with open(path) as f:
            doc = json.load(f)
        self = cls(prg, banked=doc.get('format') == 'rob-cdl-2')
        base, n = self.base, len(prg)
        for row in doc.get('maps', []):
            self.maps[tuple(row[:4])] = row[4:6]
        self.rom_md5 = doc.get('rom_md5', '')
        self.runs = doc.get('runs', [])
        self.ram = doc.get('ram', {})
        self.ram_code = {int(k, 16): (int(a, 16), n) for k, a, n in doc.get('ram_code', [])}
        self.chr_code = {int(k, 16): (int(a, 16), n) for k, a, n in doc.get('chr_code', [])}
        for sp in doc.get('chr_data', []):
            lo, _, hi = sp.partition('-')
            self.chr_data.update(range(int(lo, 16), int(hi or lo, 16) + 1))

        def span(s):
            lo, _, hi = s.partition('-')
            return int(lo, 16), int(hi or lo, 16)
        for s in doc.get('code', []):
            lo, hi = span(s)
            a = lo
            while a <= hi:
                self.code[a - base] = 1
                a += _op_len(prg[a - base])
        for s in doc.get('starts', []):
            self.code[int(s, 16) - base] = 1
        for s in doc.get('slots', []):
            sp, _, m = s.partition(':')
            lo, hi = span(sp)
            for a in range(lo, hi + 1):
                if self.code[a - base]:
                    self.code_slot[a - base] = self.code_slot.get(a - base, 0) | int(m)
        for s in doc.get('data', []):
            lo, hi = span(s)
            for a in range(lo, hi + 1):
                self.data[a - base] = 1
        for t, srcs in doc.get('indirect', {}).items():
            for s in srcs:
                kind, _, src = s.partition(':')
                self.indirect.setdefault(int(t, 16), set()).add(
                    (kind, -1 if src == 'ram' else int(src, 16)))
        for s, ts in doc.get('calls', {}).items():
            self.calls.setdefault(int(s, 16), set()).update(int(t, 16) for t in ts)
        for pc, spans in doc.get('readers', {}).items():
            dst = self.readers.setdefault(int(pc, 16), set())
            for s in spans:
                lo, hi = span(s)
                dst.update(range(lo, hi + 1))
        return self


def cdl_path_for(rom_path):
    return os.path.splitext(rom_path)[0] + '.cdl.json'


def trace_run(rom, steps, genie_codes=(), progress=None):
    prg, live = genie_split(rom['prg'], genie_codes, rom.get('mapper'))
    t = Tracer(bytes(prg), rom['chr'], rom['mapper'], genie=live, mirror=header_mirror(rom),
               prg_ram=rom.get('prg_ram', 8), region=region_for(rom),
               submapper=vrc_submapper(rom))
    t.error = None
    total = sum(n for _, n in steps)
    try:
        for action, frames in steps:
            for _ in range(frames):
                t.frame(action)
                if progress and t.frames % 2000 == 0:
                    progress(t.frames, total)
    except (EmuError, IndexError) as e:   # keep what ran before the fault
        t.error = str(e) or type(e).__name__
    return t


def score(rom, log):
    """Grade static-only disassembly against the log: how much executed
    code it finds, and how much of what it calls code is provably wrong."""
    prg = rom['prg32']
    inside = bytearray(0x8000)          # operand bytes of executed insns
    truth = [off for off in range(0x8000) if log.code[off]]
    for off in truth:
        n = _op_len(prg[off])
        inside[off + 1:off + n] = b'\x01' * (n - 1)
    print(f'executed opcodes in log: {len(truth)}')
    for name, heur in (('static, with heuristics', True),
                       ('static, proven + tables only', False)):
        dis = disasm.Disassembler(rom['prg'], heuristics=heur)
        dis.disassemble()
        found = sum(1 for off in truth if dis.is_code[off])
        misaligned = [off for off in range(0x8000)
                      if dis.is_code[off] and inside[off] and not log.code[off]]
        on_data = [off for off in range(0x8000)
                   if dis.is_op_byte[off] and log.data[off]
                   and not log.code[off] and not inside[off]]
        print(f'{name}: {sum(dis.is_op_byte)} code bytes; finds '
              f'{found}/{len(truth)} executed opcodes '
              f'({100 * found / max(1, len(truth)):.1f}%); '
              f'{len(misaligned)} misaligned instructions; '
              f'{len(on_data)} code bytes the CPU read as data')
        for label, offs in (('misaligned', misaligned), ('read as data', on_data)):
            if offs:
                print(f'    {label}: '
                      + ' '.join(f'${0x8000 + o:04x}' for o in offs[:12]))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('rom')
    ap.add_argument('-o', '--output', help='default: <rom>.cdl.json')
    ap.add_argument('--random', type=int, metavar='FRAMES',
                    help='run FRAMES of pseudo-random play')
    ap.add_argument('--explore', type=int, metavar='FRAMES',
                    help='run FRAMES of coverage-guided play (works on any '
                         'game: rewinds to save states to chase unseen code)')
    ap.add_argument('--movie', action='append', default=[], metavar='FM2',
                    help='replay an FCEUX .fm2 input movie, e.g. a '
                         'tool-assisted run (repeatable)')
    ap.add_argument('--movie-skip', type=int, default=0, metavar='N',
                    help='drop the first N frames of the movie (our power-on '
                         'timing differs from the recording emulator; find '
                         'the offset that stays in sync with lab.py view)')
    ap.add_argument('--movie-frames', type=int, default=0, metavar='N',
                    help='replay only the first N frames (after the skip): '
                         'stop a long movie where it loses sync')
    ap.add_argument('--movie-probe', action='store_true',
                    help='print how much code each offset 0-4 reaches')
    ap.add_argument('--from', dest='state', metavar='STATE',
                    help='with --explore: start from a save state written by '
                         'lab.py instead of from power-on')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--genie', action='append', default=[],
                    help='Game Genie code applied to the traced ROM')
    ap.add_argument('--region', choices=REGIONS, type=str.lower,
                    help='TV system timing (default: $ROB_REGION, else a '
                         "movie's PAL flag, else the ROM header, else ntsc)")
    ap.add_argument('--merge', action='store_true',
                    help='add to the existing log instead of replacing it')
    ap.add_argument('--score', action='store_true',
                    help='do not trace; grade static-only disassembly '
                         'against the existing log')
    args = ap.parse_args()

    global REGION
    REGION = args.region
    rom = disasm.load_ines(args.rom)
    rom['region'] = region_for(rom, args.movie[0] if args.movie else None)
    if rom['region'] != 'ntsc':
        print(f'timing: {rom["region"].upper()}', file=sys.stderr)
    if not disasm.supported(rom) and not (
            rom['mapper'] in BANKED_MAPPERS and len(rom['prg']) > 0x8000):
        sys.exit(f'unsupported board: mapper {rom["mapper"]}')
    big = len(rom['prg']) > 0x8000          # bank-switched: log by ROM offset
    rom['prg32'] = rom['prg'] if big else rom['prg'] * (0x8000 // len(rom['prg']))
    out = args.output or cdl_path_for(args.rom)
    if args.score:
        if big:
            import banked
            banked.score(rom, CDL.load(out, rom['prg32']))
        else:
            score(rom, CDL.load(out, rom['prg32']))
        return

    if args.movie and args.movie[0].lower().endswith(('.fm2', '.fm3')):
        global POWER_ON_RAM
        POWER_ON_RAM = 'fceux'

    def aligned(path):
        # Which alignment is in sync cannot be told from coverage alone (a
        # desynced run that falls into attract demos can score higher), so
        # the offset is the caller's to choose; --movie-probe prints what
        # each one reaches as a starting point for checking by eye.
        steps = movie_steps(path)
        if args.movie_probe:
            align_movie(rom, steps, progress=lambda k, c: print(
                f'  {os.path.basename(path)}: dropping {k} frames reaches {c} code bytes',
                file=sys.stderr))
        steps = steps[args.movie_skip:]
        return steps[:args.movie_frames] if args.movie_frames else steps

    if args.explore:
        log = (CDL.load(out, rom['prg32']) if args.merge and os.path.exists(out)
               else CDL(rom['prg32'], banked=big))
        log.rom_md5 = hashlib.md5(rom['prg']).hexdigest()
        before = sum(log.code)
        start = None
        if args.state:
            import pickle
            with open(args.state, 'rb') as f:
                start = pickle.load(f)
            start = start['snap'] if isinstance(start, dict) else start
        t, obs = explore(rom, args.explore, args.seed, tuple(args.genie),
                         lambda d, n: print(f'\r  explore: frame {d}/{n}',
                                            end='', file=sys.stderr),
                         start=start,
                         movie=aligned(args.movie[0]) if args.movie else None)
        log.absorb(t)
        log.ram.update(obs.facts())
        tag = ('-from-' + os.path.basename(args.state) if args.state else
               '-along-' + os.path.basename(args.movie[0]) if args.movie else '')
        log.runs.append({'name': f'explore-{args.seed}{tag}', 'frames': t.frames,
                         'genie': list(args.genie)})
        log.save(out)
        print(f'\nwrote {out}: +{sum(log.code) - before} opcodes '
              f'({sum(log.code)} total); RAM facts: {log.ram}'
              + (f'; stopped early: {t.error}' if t.error else ''),
              file=sys.stderr)
        return

    runs = []
    if args.movie:
        for path in args.movie:
            runs.append((os.path.basename(path), aligned(path),
                         tuple(args.genie)))
    else:
        frames = args.random or 24000       # with no option: random play
        runs.append((f'random-{args.seed}', random_steps(frames, args.seed),
                     tuple(args.genie)))

    log = (CDL.load(out, rom['prg32']) if args.merge and os.path.exists(out)
           else CDL(rom['prg32'], banked=big))
    log.rom_md5 = hashlib.md5(rom['prg']).hexdigest()
    for name, steps, codes in runs:
        t0 = time.time()
        before = sum(log.code)

        def progress(done, total):
            print(f'\r  {name}: frame {done}/{total}', end='',
                  file=sys.stderr, flush=True)
        t = trace_run(rom, steps, codes, progress)
        if t.error:
            print(f'\n  {name}: stopped early — {t.error}', file=sys.stderr)
        log.absorb(t)
        log.runs.append({'name': name, 'frames': t.frames,
                         'genie': list(codes)})
        print(f'\r  {name}: {t.frames} frames in {time.time() - t0:.0f}s, '
              f'+{sum(log.code) - before} new opcodes '
              f'({sum(log.code)} total)', file=sys.stderr)
    log.save(out)
    print(f'wrote {out}: {sum(log.code)} executed opcodes, '
          f'{sum(log.data)} data bytes, {len(log.indirect)} dispatch '
          f'targets', file=sys.stderr)


if __name__ == '__main__':
    main()
