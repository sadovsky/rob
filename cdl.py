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
    python3 cdl.py 1942.nes                      # default run set
    python3 cdl.py 1942.nes --scenario autofire  # one scripted scenario
    python3 cdl.py 1942.nes --random 20000 --genie SZXLKEVK
    python3 cdl.py 1942.nes --merge --random 20000 --seed 7   # add to the log
    python3 cdl.py 1942.nes --score              # grade static analysis vs the log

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


# OPS[opcode] = (kind, mode, cycles, needs_value, is_rmw_or_store)
OPS = [None] * 256
for _op, (_mn, _md) in disasm.OPCODES.items():
    OPS[_op] = (_KIND_ID[_mn], _MODE_ID[_md], _cycles(_mn, _md),
                _mn in _READ_OPS or (_mn in _RMW_OPS and _md != 'acc'))

# NTSC frame, in CPU cycles, measured from the start of VBlank.
FRAME_CYCLES = 29781
VBLANK_END = 2273          # 20 scanlines of VBlank
SCANLINE = 113.667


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


class Tracer:
    def __init__(self, prg, chr_rom=b''):
        self.mem = bytearray(0x10000)
        self.mem[0x8000:] = prg
        self.vram = bytearray(0x4000)
        self.vram[:len(chr_rom)] = chr_rom[:0x2000]
        self.oam = bytearray(256)
        # Trace logs (indexed by PRG offset, i.e. addr - $8000).
        self.code = bytearray(0x8000)       # 1 = opcode byte executed here
        self.data = bytearray(0x8000)       # 1 = byte read as data
        self.readers = set()                # (pc << 16) | addr read from PRG
        self.indirect = {}                  # target -> {(kind, src_pc)}
        self.jsr_returns = set()
        self.idle = {}                      # branch pc -> pure-loop cycles (0 = not idle)
        self.reset()

    def reset(self):
        m = self.mem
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
        self.nmi = False
        self.latch = 0
        self.vaddr = 0
        self.vbuf = 0
        self.oamaddr = 0
        self.pad = [0, 0]
        self.pad_shift = [0, 0]
        self.strobe = 0
        self.frames = 0

    # ---- one frame --------------------------------------------------
    def frame(self, action=0, action2=0):
        """Advance one video frame with the given joypad bitmasks
        (scenarios.py layout: A=1 B=2 SELECT=4 START=8 U=16 D=32 L=64 R=128)."""
        self.pad[0] = action
        self.pad[1] = action2
        self.vbl = 1
        if self.ctrl & 0x80:
            self.nmi = True
        over = self._exec(VBLANK_END)
        self.vbl = 0
        self.s0 = 0
        y0 = self.oam[0]
        if (self.mask & 0x18) and y0 < 239:
            hit = int(VBLANK_END + SCANLINE * (y0 + 3))
            over = self._exec(hit - VBLANK_END + over)
            self.s0 = 1
            over = self._exec(FRAME_CYCLES - hit + over)
        else:
            over = self._exec(FRAME_CYCLES - VBLANK_END + over)
        self.frames += 1

    # ---- I/O ---------------------------------------------------------
    def _io_read(self, addr):
        if addr < 0x4000:
            r = addr & 7
            if r == 2:
                val = (self.vbl << 7) | (self.s0 << 6)
                self.vbl = 0
                self.latch = 0
                return val
            if r == 4:
                return self.oam[self.oamaddr]
            if r == 7:
                va = self.vaddr & 0x3fff
                if va >= 0x3f00:
                    val = self.vram[va]
                else:
                    val = self.vbuf
                    self.vbuf = self.vram[va]
                self.vaddr = (va + (32 if self.ctrl & 4 else 1)) & 0x7fff
                return val
            return 0
        if addr == 0x4016 or addr == 0x4017:
            n = addr - 0x4016
            if self.strobe:
                return 0x40 | (self.pad[n] & 1)
            bit = self.pad_shift[n] & 1
            self.pad_shift[n] = (self.pad_shift[n] >> 1) | 0x80
            return 0x40 | bit
        if 0x6000 <= addr < 0x8000:
            return self.mem[addr]
        return 0

    def _io_write(self, addr, val):
        if addr < 0x4000:
            r = addr & 7
            if r == 0:
                if (val & 0x80) and not (self.ctrl & 0x80) and self.vbl:
                    self.nmi = True
                self.ctrl = val
            elif r == 1:
                self.mask = val
            elif r == 3:
                self.oamaddr = val
            elif r == 4:
                self.oam[self.oamaddr] = val
                self.oamaddr = (self.oamaddr + 1) & 0xff
            elif r == 5:
                self.latch ^= 1
            elif r == 6:
                if self.latch == 0:
                    self.vaddr = (self.vaddr & 0x00ff) | ((val & 0x3f) << 8)
                else:
                    self.vaddr = (self.vaddr & 0x7f00) | val
                self.latch ^= 1
            elif r == 7:
                self.vram[self.vaddr & 0x3fff] = val
                self.vaddr = (self.vaddr + (32 if self.ctrl & 4 else 1)) & 0x7fff
        elif addr == 0x4014:
            base = (val << 8) & 0x7ff if val < 0x20 else None
            if base is not None:
                page = self.mem[base:base + 256]
                self.oam[:len(page)] = page
        elif addr == 0x4016:
            if self.strobe & 1 and not val & 1:
                self.pad_shift[0] = self.pad[0]
                self.pad_shift[1] = self.pad[1]
            self.strobe = val & 1
        elif 0x6000 <= addr < 0x8000:
            self.mem[addr] = val

    # ---- CPU ---------------------------------------------------------
    def _exec(self, budget):
        """Run until `budget` cycles are consumed. Returns the (negative
        or zero) overshoot so the caller can carry it into the next slice."""
        mem = self.mem
        code = self.code
        data = self.data
        readers_add = self.readers.add
        indirect = self.indirect
        jsr_returns = self.jsr_returns
        io_read = self._io_read
        io_write = self._io_write
        ops = OPS
        a = self.a; x = self.x; y = self.y; sp = self.sp; pc = self.pc
        c = self.c; v = self.v; rz = self.rz; rn = self.rn
        idle = self.idle
        cyc = 0
        ea = 0
        val = 0
        last_back = -1
        last_cyc = 0

        while cyc < budget:
            if self.nmi:
                self.nmi = False
                last_back = -1
                mem[0x100 + sp] = pc >> 8
                mem[0x100 + ((sp - 1) & 0xff)] = pc & 0xff
                p = (0x20 | c | (0 if rz else 2) | (self.i << 2)
                     | (self.d << 3) | (v << 6) | (rn & 0x80))
                mem[0x100 + ((sp - 2) & 0xff)] = p
                sp = (sp - 3) & 0xff
                self.i = 1
                pc = mem[0xfffa] | (mem[0xfffb] << 8)
                cyc += 7

            ipc = pc
            op = mem[pc]
            ent = ops[op]
            if ent is None:
                self._save(a, x, y, sp, pc, c, v, rz, rn)
                raise EmuError(f'undocumented opcode ${op:02x} at ${pc:04x} '
                               f'(frame {self.frames})')
            if pc >= 0x8000:
                code[pc - 0x8000] = 1
            kind, mode, cy, need = ent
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
                        pc += off - 256
                        # Idle-loop skip: a side-effect-free wait loop that
                        # has just run one full uninterrupted iteration can
                        # only be broken by an interrupt, so burn the rest
                        # of the slice.
                        body = idle.get(ipc)
                        if body is None:
                            body = idle[ipc] = _pure_loop_cycles(mem, pc, ipc)
                        if body and ipc == last_back and cyc - last_cyc == body:
                            if cyc < budget:
                                cyc = budget
                        last_back = ipc
                        last_cyc = cyc
                    else:
                        pc += off
                continue
            else:
                if mode == M_ABS:
                    ea = mem[pc + 1] | (mem[pc + 2] << 8)
                    pc += 3
                elif mode == M_ABX:
                    ea = ((mem[pc + 1] | (mem[pc + 2] << 8)) + x) & 0xffff
                    pc += 3
                elif mode == M_ABY:
                    ea = ((mem[pc + 1] | (mem[pc + 2] << 8)) + y) & 0xffff
                    pc += 3
                elif mode == M_ZPX:
                    ea = (mem[pc + 1] + x) & 0xff
                    pc += 2
                elif mode == M_INY:
                    zp = mem[pc + 1]
                    ea = ((mem[zp] | (mem[(zp + 1) & 0xff] << 8)) + y) & 0xffff
                    pc += 2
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
                    elif ea < 0x2000:
                        ea &= 0x7ff
                        val = mem[ea]
                    else:
                        val = io_read(ea)

            # -- operation --
            if kind == K_LDA:
                a = rz = rn = val
            elif kind == K_STA:
                if ea < 0x2000:
                    mem[ea & 0x7ff] = a
                elif ea < 0x8000:
                    io_write(ea, a)
            elif kind == K_JSR:
                ret = pc - 1
                mem[0x100 + sp] = ret >> 8
                mem[0x100 + ((sp - 1) & 0xff)] = ret & 0xff
                sp = (sp - 2) & 0xff
                jsr_returns.add(pc)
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
                elif ea < 0x8000:
                    io_write(ea, x)
            elif kind == K_STY:
                if ea < 0x2000:
                    mem[ea & 0x7ff] = y
                elif ea < 0x8000:
                    io_write(ea, y)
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
                elif ea < 0x8000:
                    io_write(ea, t)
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
            elif kind == K_RTI:
                p = mem[0x100 + ((sp + 1) & 0xff)]
                lo = mem[0x100 + ((sp + 2) & 0xff)]
                hi = mem[0x100 + ((sp + 3) & 0xff)]
                sp = (sp + 3) & 0xff
                c = p & 1; rz = 0 if p & 2 else 1
                self.i = (p >> 2) & 1; self.d = (p >> 3) & 1
                v = (p >> 6) & 1; rn = p & 0x80
                pc = lo | (hi << 8)
            elif kind == K_TXS:
                sp = x
            elif kind == K_TSX:
                x = rz = rn = sp
            elif kind == K_SEI:
                self.i = 1
            elif kind == K_CLI:
                self.i = 0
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
        return budget - cyc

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


def default_runs():
    """(name, steps, genie_codes) for the standard 1942 trace set."""
    import scenarios
    S = scenarios.SCENARIOS
    runs = [
        ('attract', [(0, 6000)], ()),
        ('select_titlescreen', S['select_titlescreen'].steps, ()),
        ('autofire', S['autofire'].steps, ()),
        ('die_once', S['die_once'].steps + [(0, 3000)], ()),
        ('press_a', S['press_a'].steps, ()),
        ('random-1', random_steps(12000, 1), ()),
        ('random-2', random_steps(12000, 2), ()),
        ('random-inf-1', random_steps(40000, 3, start_every=4000), ('SZXLKEVK',)),
        ('random-inf-2', random_steps(40000, 4, start_every=4000), ('SZXLKEVK',)),
    ]
    return runs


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


class CDL:
    """In-memory view of a <rom>.cdl.json file."""

    def __init__(self, prg):
        self.prg = prg
        self.code = bytearray(0x8000)     # executed opcode starts
        self.data = bytearray(0x8000)     # bytes read as data
        self.indirect = {}                # target -> {(kind, src)}
        self.readers = {}                 # reader pc -> set of PRG addrs
        self.runs = []
        self.rom_md5 = ''

    def absorb(self, tracer):
        for i in range(0x8000):
            if tracer.code[i]:
                self.code[i] = 1
            if tracer.data[i]:
                self.data[i] = 1
        for tgt, srcs in tracer.indirect.items():
            self.indirect.setdefault(tgt, set()).update(srcs)
        for key in tracer.readers:
            self.readers.setdefault(key >> 16, set()).add(key & 0xffff)

    def table_owners(self):
        """data addr -> sorted reader PCs."""
        owners = {}
        for pc, addrs in self.readers.items():
            for a in addrs:
                owners.setdefault(a, []).append(pc)
        return {a: sorted(v) for a, v in owners.items()}

    def save(self, path):
        def hx(n):
            return f'{n:04x}'
        readers = {}
        for pc in sorted(self.readers):
            flags = bytearray(0x8000)
            for a in self.readers[pc]:
                flags[a - 0x8000] = 1
            readers[hx(pc)] = [f'{hx(lo)}-{hx(hi)}' if lo != hi else hx(lo)
                               for lo, hi in _ranges(flags)]
        # `code` ranges cover whole executed instructions (opcode +
        # operand bytes); load() re-derives the opcode starts by decoding
        # each range linearly from its first byte.
        covered = bytearray(0x8000)
        for off in range(0x8000):
            if self.code[off]:
                n = disasm.MODE_LEN[disasm.OPCODES[self.prg[off]][1]]
                covered[off:off + n] = b'\x01' * n
        doc = {
            'format': 'rob-cdl-1',
            'rom_md5': self.rom_md5,
            'runs': self.runs,
            'code': [f'{hx(lo)}-{hx(hi)}' for lo, hi in _ranges(covered)],
            'data': [f'{hx(lo)}-{hx(hi)}' for lo, hi in _ranges(self.data)],
            'indirect': {
                hx(t): sorted(f'{k}:{hx(s)}' for k, s in srcs)
                for t, srcs in sorted(self.indirect.items())},
            'readers': readers,
        }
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
        self = cls(prg)
        self.rom_md5 = doc.get('rom_md5', '')
        self.runs = doc.get('runs', [])

        def span(s):
            lo, _, hi = s.partition('-')
            return int(lo, 16), int(hi or lo, 16)
        for s in doc.get('code', []):
            lo, hi = span(s)
            a = lo
            while a <= hi:
                self.code[a - 0x8000] = 1
                a += disasm.MODE_LEN[disasm.OPCODES[prg[a - 0x8000]][1]]
        for s in doc.get('data', []):
            lo, hi = span(s)
            for a in range(lo, hi + 1):
                self.data[a - 0x8000] = 1
        for t, srcs in doc.get('indirect', {}).items():
            for s in srcs:
                kind, _, src = s.partition(':')
                self.indirect.setdefault(int(t, 16), set()).add(
                    (kind, int(src, 16)))
        for pc, spans in doc.get('readers', {}).items():
            dst = self.readers.setdefault(int(pc, 16), set())
            for s in spans:
                lo, hi = span(s)
                dst.update(range(lo, hi + 1))
        return self


def cdl_path_for(rom_path):
    return os.path.splitext(rom_path)[0] + '.cdl.json'


def trace_run(rom, steps, genie_codes=(), progress=None):
    prg = bytearray(rom['prg'])
    for code in genie_codes:
        addr, value, compare = genie_mod.decode(code)
        if compare is None or prg[addr - 0x8000] == compare:
            prg[addr - 0x8000] = value
    t = Tracer(bytes(prg), rom['chr'])
    total = sum(n for _, n in steps)
    for action, frames in steps:
        for _ in range(frames):
            t.frame(action)
            if progress and t.frames % 2000 == 0:
                progress(t.frames, total)
    return t


def score(rom, log):
    """Grade static-only disassembly against the log: how much executed
    code it finds, and how much of what it calls code is provably wrong."""
    prg = rom['prg']
    inside = bytearray(0x8000)          # operand bytes of executed insns
    truth = [off for off in range(0x8000) if log.code[off]]
    for off in truth:
        n = disasm.MODE_LEN[disasm.OPCODES[prg[off]][1]]
        inside[off + 1:off + n] = b'\x01' * (n - 1)
    print(f'executed opcodes in log: {len(truth)}')
    for name, heur in (('static, with heuristics', True),
                       ('static, proven + tables only', False)):
        dis = disasm.Disassembler(prg, heuristics=heur)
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
    ap.add_argument('--scenario', action='append', default=[],
                    help='run a scenarios.py scenario (repeatable)')
    ap.add_argument('--random', type=int, metavar='FRAMES',
                    help='run FRAMES of pseudo-random play')
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--genie', action='append', default=[],
                    help='Game Genie code applied to the traced ROM')
    ap.add_argument('--merge', action='store_true',
                    help='add to the existing log instead of replacing it')
    ap.add_argument('--score', action='store_true',
                    help='do not trace; grade static-only disassembly '
                         'against the existing log')
    args = ap.parse_args()

    rom = disasm.load_ines(args.rom)
    if rom['mapper'] != 0 or len(rom['prg']) != 0x8000:
        sys.exit('cdl.py only supports mapper 0 with 32 KB PRG')
    out = args.output or cdl_path_for(args.rom)
    if args.score:
        score(rom, CDL.load(out, rom['prg']))
        return

    runs = []
    if args.scenario or args.random:
        import scenarios
        for name in args.scenario:
            runs.append((name, scenarios.SCENARIOS[name].steps,
                         tuple(args.genie)))
        if args.random:
            runs.append((f'random-{args.seed}',
                         random_steps(args.random, args.seed),
                         tuple(args.genie)))
    else:
        runs = default_runs()

    log = (CDL.load(out, rom['prg']) if args.merge and os.path.exists(out)
           else CDL(rom['prg']))
    log.rom_md5 = hashlib.md5(rom['prg']).hexdigest()
    for name, steps, codes in runs:
        t0 = time.time()
        before = sum(log.code)

        def progress(done, total):
            print(f'\r  {name}: frame {done}/{total}', end='',
                  file=sys.stderr, flush=True)
        try:
            t = trace_run(rom, steps, codes, progress)
        except EmuError as e:
            print(f'\n  {name}: stopped — {e}', file=sys.stderr)
            continue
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
