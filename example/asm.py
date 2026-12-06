#!/usr/bin/env python3
"""asm.py SOURCE.s -> bytes: a small two-pass 6502 assembler, enough for the
example game. Not a general tool.

    NAME = expr            constant
    label:                 address of the next byte
    .org expr              set the address (only forwards; the gap is $ff)
    .byte e, e, "text"     bytes; a string gives one byte per character
    .word e, e             little-endian words
    lda #expr / lda expr / lda expr,x / lda (expr),y / jmp (expr) / asl a

Expressions: decimal, $hex, %binary, names, + - * / & | ( ), and a leading
< or > for the low or high byte. An operand whose value is known in the
first pass and fits a byte uses the zero-page form.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from disasm import OPCODES

ENC = {(m, mode): op for op, (m, mode) in OPCODES.items()}
MNEMONICS = {m for m, _ in ENC}
BRANCHES = {m for (m, mode) in ENC if mode == 'rel'}


def value(expr, syms):
    """Evaluate an expression; None if it uses a name not yet defined."""
    expr = expr.strip()
    part = None
    if expr[0] in '<>':
        part, expr = expr[0], expr[1:]
    py = re.sub(r'\$([0-9a-fA-F]+)', r'0x\1', expr)
    py = re.sub(r'%([01]+)', r'0b\1', py)
    try:
        v = eval(py, {'__builtins__': {}}, syms)
    except NameError:
        return None
    if part == '<':
        return v & 0xff
    if part == '>':
        return (v >> 8) & 0xff
    return v


def split_args(text):
    """Split on commas that are not inside a string."""
    out, cur, quoted = [], '', False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        if ch == ',' and not quoted:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def operand(text):
    """-> (candidate modes without size, expression)"""
    t = text.strip()
    low = t.lower()
    if not t:
        return 'imp', None
    if low == 'a':
        return 'acc', None
    if t[0] == '#':
        return 'imm', t[1:]
    m = re.fullmatch(r'\((.+)\)\s*,\s*[yY]', t)
    if m:
        return 'iny', m.group(1)
    m = re.fullmatch(r'\((.+),\s*[xX]\s*\)', t)
    if m:
        return 'inx', m.group(1)
    m = re.fullmatch(r'\((.+)\)', t)
    if m:
        return 'ind', m.group(1)
    m = re.fullmatch(r'(.+),\s*([xXyY])', t)
    if m:
        return 'ab' + m.group(2).lower(), m.group(1)
    return 'abs', t


ZP = {'abs': 'zp', 'abx': 'zpx', 'aby': 'zpy'}


def assemble(source, origin=0xc000, size=0x4000):
    syms = {}
    out = bytearray([0xff] * size)
    sized = {}                      # line number -> mode chosen in pass 1
    for final in (False, True):
        pc = origin
        for n, raw in enumerate(source.splitlines(), 1):
            line = raw.split(';')[0].rstrip() if '"' not in raw else \
                re.sub(r';[^"]*$', '', raw).rstrip()
            if not line.strip():
                continue
            try:
                m = re.match(r'^(\w+)\s*=\s*(.+)$', line.strip())
                if m:
                    v = value(m.group(2), syms)
                    if v is None and final:
                        raise ValueError('undefined name')
                    if v is not None:
                        syms[m.group(1)] = v
                    continue
                m = re.match(r'^(\w+):\s*(.*)$', line.strip())
                if m:
                    syms[m.group(1)] = pc
                    line = m.group(2)
                    if not line:
                        continue
                word, _, rest = line.strip().partition(' ')
                word = word.lower()
                emit = []
                if word == '.org':
                    pc = value(rest, syms)
                    continue
                if word in ('.byte', '.word'):
                    for a in split_args(rest):
                        if a.startswith('"'):
                            emit += [ord(c) for c in a[1:-1]]
                            continue
                        v = value(a, syms)
                        if v is None:
                            if final:
                                raise ValueError(f'undefined name in {a}')
                            v = 0
                        emit += [v & 0xff] if word == '.byte' else [v & 0xff, (v >> 8) & 0xff]
                elif word in MNEMONICS:
                    mode, expr = operand(rest)
                    v = value(expr, syms) if expr else None
                    if expr and v is None and final:
                        raise ValueError(f'undefined name in {expr}')
                    if word in BRANCHES:
                        mode = 'rel'
                        d = (v - (pc + 2)) if v is not None else 0
                        if final and not -128 <= d <= 127:
                            raise ValueError(f'branch out of range ({d})')
                        emit = [ENC[word, 'rel'], d & 0xff]
                    else:
                        if not final:
                            if mode in ZP and v is not None and v < 0x100 \
                                    and (word, ZP[mode]) in ENC:
                                mode = ZP[mode]
                            sized[n] = mode
                        mode = sized[n]
                        if (word, mode) not in ENC:
                            raise ValueError(f'no {word} with mode {mode}')
                        v = v or 0
                        emit = [ENC[word, mode]]
                        if mode in ('abs', 'abx', 'aby', 'ind'):
                            emit += [v & 0xff, (v >> 8) & 0xff]
                        elif mode not in ('imp', 'acc'):
                            if final and not -128 <= v <= 255:
                                raise ValueError(f'value {v} does not fit a byte')
                            emit.append(v & 0xff)
                else:
                    raise ValueError(f'unknown instruction {word}')
                if final:
                    out[pc - origin:pc - origin + len(emit)] = bytes(emit)
                pc += len(emit)
            except Exception as e:
                sys.exit(f'line {n}: {raw.strip()}\n  {e}')
    return bytes(out), syms


if __name__ == '__main__':
    code, syms = assemble(open(sys.argv[1]).read())
    sys.stdout.buffer.write(code)
