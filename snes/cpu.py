"""65C816 opcode table, decoder, and an assembler for the text the listings use.

    cpu.py --test     every opcode under all four register widths to text and back

Addressing modes (operand bytes in brackets):
  imp  [0]  implied              acc  [0]  accumulator
  imm8 [1]  #const (REP, SEP, COP, BRK, WDM)
  immm [1/2] #const, width follows the M flag (accumulator)
  immx [1/2] #const, width follows the X flag (index registers)
  dp   [1]  d        dpx  d,X     dpy  d,Y
  idp  [1]  (d)      idx  (d,X)   idy  (d),Y
  idl  [1]  [d]      idly [d],Y
  sr   [1]  d,S      sry  (d,S),Y
  abs  [2]  a        abx  a,X     aby  a,Y
  abl  [3]  al       alx  al,X
  ind  [2]  (a)      iax  (a,X)   ial  [a]
  rel  [1]  branch   rell [2] long branch / PER
  bm   [2]  block move (MVN, MVP): bytes are dst bank, src bank
  imm16 [2] PEA
"""

_T = """
BRK imm8|ORA idx|COP imm8|ORA sr|TSB dp|ORA dp|ASL dp|ORA idl|PHP imp|ORA immm|ASL acc|PHD imp|TSB abs|ORA abs|ASL abs|ORA abl
BPL rel|ORA idy|ORA idp|ORA sry|TRB dp|ORA dpx|ASL dpx|ORA idly|CLC imp|ORA aby|INC acc|TCS imp|TRB abs|ORA abx|ASL abx|ORA alx
JSR abs|AND idx|JSL abl|AND sr|BIT dp|AND dp|ROL dp|AND idl|PLP imp|AND immm|ROL acc|PLD imp|BIT abs|AND abs|ROL abs|AND abl
BMI rel|AND idy|AND idp|AND sry|BIT dpx|AND dpx|ROL dpx|AND idly|SEC imp|AND aby|DEC acc|TSC imp|BIT abx|AND abx|ROL abx|AND alx
RTI imp|EOR idx|WDM imm8|EOR sr|MVP bm|EOR dp|LSR dp|EOR idl|PHA imp|EOR immm|LSR acc|PHK imp|JMP abs|EOR abs|LSR abs|EOR abl
BVC rel|EOR idy|EOR idp|EOR sry|MVN bm|EOR dpx|LSR dpx|EOR idly|CLI imp|EOR aby|PHY imp|TCD imp|JML abl|EOR abx|LSR abx|EOR alx
RTS imp|ADC idx|PER rell|ADC sr|STZ dp|ADC dp|ROR dp|ADC idl|PLA imp|ADC immm|ROR acc|RTL imp|JMP ind|ADC abs|ROR abs|ADC abl
BVS rel|ADC idy|ADC idp|ADC sry|STZ dpx|ADC dpx|ROR dpx|ADC idly|SEI imp|ADC aby|PLY imp|TDC imp|JMP iax|ADC abx|ROR abx|ADC alx
BRA rel|STA idx|BRL rell|STA sr|STY dp|STA dp|STX dp|STA idl|DEY imp|BIT immm|TXA imp|PHB imp|STY abs|STA abs|STX abs|STA abl
BCC rel|STA idy|STA idp|STA sry|STY dpx|STA dpx|STX dpy|STA idly|TYA imp|STA aby|TXS imp|TXY imp|STZ abs|STA abx|STZ abx|STA alx
LDY immx|LDA idx|LDX immx|LDA sr|LDY dp|LDA dp|LDX dp|LDA idl|TAY imp|LDA immm|TAX imp|PLB imp|LDY abs|LDA abs|LDX abs|LDA abl
BCS rel|LDA idy|LDA idp|LDA sry|LDY dpx|LDA dpx|LDX dpy|LDA idly|CLV imp|LDA aby|TSX imp|TYX imp|LDY abx|LDA abx|LDX aby|LDA alx
CPY immx|CMP idx|REP imm8|CMP sr|CPY dp|CMP dp|DEC dp|CMP idl|INY imp|CMP immm|DEX imp|WAI imp|CPY abs|CMP abs|DEC abs|CMP abl
BNE rel|CMP idy|CMP idp|CMP sry|PEI idp|CMP dpx|DEC dpx|CMP idly|CLD imp|CMP aby|PHX imp|STP imp|JML ial|CMP abx|DEC abx|CMP alx
CPX immx|SBC idx|SEP imm8|SBC sr|CPX dp|SBC dp|INC dp|SBC idl|INX imp|SBC immm|NOP imp|XBA imp|CPX abs|SBC abs|INC abs|SBC abl
BEQ rel|SBC idy|SBC idp|SBC sry|PEA imm16|SBC dpx|INC dpx|SBC idly|SED imp|SBC aby|PLX imp|XCE imp|JSR iax|SBC abx|INC abx|SBC alx
"""

OPCODES = []
for _row in _T.strip().splitlines():
    for _cell in _row.split('|'):
        _m, _mode = _cell.split()
        OPCODES.append((_m, _mode))
assert len(OPCODES) == 256

OPERAND_BYTES = {
    'imp': 0, 'acc': 0, 'imm8': 1, 'dp': 1, 'dpx': 1, 'dpy': 1, 'idp': 1,
    'idx': 1, 'idy': 1, 'idl': 1, 'idly': 1, 'sr': 1, 'sry': 1, 'abs': 2,
    'abx': 2, 'aby': 2, 'abl': 3, 'alx': 3, 'ind': 2, 'iax': 2, 'ial': 2,
    'rel': 1, 'rell': 2, 'bm': 2, 'imm16': 2,
}

ENCODE = {}
for _op, (_m, _mode) in enumerate(OPCODES):
    ENCODE[(_m, _mode)] = _op

MNEMONICS = sorted({m for m, _ in OPCODES})

BRANCHES = {'BPL', 'BMI', 'BVC', 'BVS', 'BCC', 'BCS', 'BNE', 'BEQ', 'BRA', 'BRL'}
CONDITIONAL = BRANCHES - {'BRA', 'BRL'}
CALLS = {'JSR', 'JSL'}
RETURNS = {'RTS', 'RTL', 'RTI'}
# instructions after which execution does not fall through
STOPS = {'RTS', 'RTL', 'RTI', 'JMP', 'JML', 'BRA', 'BRL', 'STP'}


def length(op, m8, x8):
    """Instruction length for opcode `op` given 8-bit accumulator / index flags."""
    mode = OPCODES[op][1]
    if mode == 'immm':
        return 2 if m8 else 3
    if mode == 'immx':
        return 2 if x8 else 3
    return 1 + OPERAND_BYTES[mode]


def decode(data, off, m8, x8):
    """Decode one instruction at data[off]. Returns (mnemonic, mode, length, value)
    or None when the bytes run out. `value` is the raw little-endian operand
    (for `bm` it is (src bank, dst bank))."""
    if off >= len(data):
        return None
    op = data[off]
    mne, mode = OPCODES[op]
    n = length(op, m8, x8)
    if off + n > len(data):
        return None
    v = int.from_bytes(data[off + 1:off + n], 'little') if n > 1 else None
    if mode == 'bm':
        v = (data[off + 2], data[off + 1])
    return mne, mode, n, v


def target(pc, mode, n, v):
    """Address an instruction at 24-bit `pc` transfers to or names, when the
    operand alone decides it (same-bank absolute jumps, long, relative)."""
    bank = pc & 0xff0000
    if mode == 'rel':
        return bank | ((pc + n + (v - 256 if v > 127 else v)) & 0xffff)
    if mode == 'rell':
        return bank | ((pc + n + (v - 65536 if v > 32767 else v)) & 0xffff)
    if mode in ('abl', 'alx'):
        return v
    return None


def fmt_operand(mode, n, v, sym=None):
    """Operand text in the conventional syntax; `sym` replaces the number."""
    w = n - 1
    if mode in ('imp',):
        return ''
    if mode == 'acc':
        return 'A'
    if mode == 'bm':
        return f'${v[0]:02X},${v[1]:02X}'
    s = sym if sym is not None else f'${v:0{2 * w}X}'
    return {
        'imm8': f'#{s}', 'immm': f'#{s}', 'immx': f'#{s}', 'imm16': s,
        'dp': s, 'dpx': f'{s},X', 'dpy': f'{s},Y', 'idp': f'({s})',
        'idx': f'({s},X)', 'idy': f'({s}),Y', 'idl': f'[{s}]',
        'idly': f'[{s}],Y', 'sr': f'{s},S', 'sry': f'({s},S),Y',
        'abs': s, 'abx': f'{s},X', 'aby': f'{s},Y', 'abl': s, 'alx': f'{s},X',
        'ind': f'({s})', 'iax': f'({s},X)', 'ial': f'[{s}]',
        'rel': s, 'rell': s,
    }[mode]


def suffix(mode, n):
    """Width suffix as written by size-explicit assemblers (.B/.W/.L)."""
    if mode in ('imp', 'acc', 'rel', 'rell', 'bm', 'imm8'):
        return ''
    return {2: '.B', 3: '.W', 4: '.L'}[n]


_SHAPES = (
    (r'#(.+)', 'imm'), (r'\((.+),S\),Y', 'sry'), (r'\((.+),X\)', 'px'), (r'\((.+)\),Y', 'py'), (r'\((.+)\)', 'p'),
    (r'\[(.+)\],Y', 'by'), (r'\[(.+)\]', 'b'), (r'(.+),S', 'sr'), (r'(.+),X', 'x'), (r'(.+),Y', 'y'), (r'(.+)', 'v'),
)
# (operand shape, operand bytes) -> addressing modes to try
_MODES = {
    ('imm', 0): ('imm8',), ('imm', 1): ('immm', 'immx'), ('imm', 2): ('immm', 'immx'),
    ('v', 1): ('dp',), ('v', 2): ('abs', 'imm16'), ('v', 3): ('abl',), ('v', 0): ('rel', 'rell'),
    ('x', 1): ('dpx',), ('x', 2): ('abx',), ('x', 3): ('alx',), ('y', 1): ('dpy',), ('y', 2): ('aby',),
    ('p', 1): ('idp',), ('p', 2): ('ind',), ('px', 1): ('idx',), ('px', 2): ('iax',), ('py', 1): ('idy',),
    ('b', 1): ('idl',), ('b', 2): ('ial',), ('by', 1): ('idly',), ('sr', 1): ('sr',), ('sry', 1): ('sry',),
}
_WIDTH = {'.B': 1, '.W': 2, '.L': 3}


def _adjust(s):
    """'+12', '-1', '-$800000' or None -> the number"""
    if not s:
        return 0
    v = int(s[2:], 16) if s[1] == '$' else int(s[1:])
    return -v if s[0] == '-' else v


def assemble(text, pc, resolve=None):
    """Bytes of one instruction written the way fmt_operand and suffix write it: `LDA.W $1234,X`,
    `JSL.L name`, `BNE $8012`, `MVN $7E,$7F`. A branch names where it goes. `resolve(name)` gives the
    address of a name (a trailing -N or +N is applied here); the operand takes as many low bytes as fit."""
    import re
    head, _, rest = text.strip().partition(' ')
    mne, width = head[:3].upper(), _WIDTH.get(head[3:].upper(), 0)
    rest = rest.strip()

    def value(tok):
        tok = tok.strip()
        m = re.fullmatch(r'(.+?)([+-](?:\$[0-9A-Fa-f]+|\d+))?', tok)
        base, adj = m.group(1), _adjust(m.group(2))
        if base.startswith('$'):
            return int(base[1:], 16) + adj
        if resolve is None:
            raise ValueError('no value for %r' % base)
        v = resolve(base)
        if v is None:
            raise ValueError('unknown name %r' % base)
        return v + adj
    if not rest or rest == 'A':
        mode = 'acc' if rest == 'A' else 'imp'
        if (mne, mode) not in ENCODE and (mne, 'imp') in ENCODE:
            mode = 'imp'
        return bytes([ENCODE[(mne, mode)]])
    if (mne, 'bm') in ENCODE:
        a, b = rest.split(',')
        return bytes([ENCODE[(mne, 'bm')], value(b) & 0xff, value(a) & 0xff])
    for pat, shape in _SHAPES:
        m = re.fullmatch(pat, rest)
        if not m:
            continue
        for mode in _MODES.get((shape, width), ()):
            if (mne, mode) not in ENCODE:
                continue
            v = value(m.group(1))
            if mode in ('rel', 'rell'):
                n = 2 if mode == 'rel' else 3
                d = (v - (pc + n)) & 0xffff
                if mode == 'rel':
                    if not (d < 0x80 or d >= 0xff80):
                        raise ValueError('branch out of range in %r' % text)
                    return bytes([ENCODE[(mne, mode)], d & 0xff])
                return bytes([ENCODE[(mne, mode)], d & 0xff, d >> 8])
            n = width if mode != 'imm8' else 1
            return bytes([ENCODE[(mne, mode)]]) + (v & (1 << 8 * n) - 1).to_bytes(n, 'little')
    raise ValueError('cannot assemble %r' % text)


def selftest():
    """Every opcode, with 8- and 16-bit accumulator and index registers and random operands: decode, write
    as text, assemble, compare."""
    import random
    rng = random.Random(1)
    bad = n = 0
    for op in range(256):
        for m in (False, True):
            for x in (False, True):
                for _ in range(16):
                    raw = bytes([op]) + bytes(rng.randrange(256) for _ in range(3))
                    pc = 0x808000 + rng.randrange(0x7000)
                    mne, mode, ln, v = decode(raw, 0, m, x)
                    sym = '$%04X' % (target(pc, mode, ln, v) & 0xffff) if mode in ('rel', 'rell') else None
                    o = fmt_operand(mode, ln, v, sym)
                    text = mne + suffix(mode, ln) + (' ' + o if o else '')
                    try:
                        got = assemble(text, pc)
                    except ValueError as e:
                        got = e
                    n += 1
                    if got != raw[:ln]:
                        bad += 1
                        if bad < 10:
                            print('%s: %s, not %s' % (text, got.hex() if isinstance(got, bytes) else got, raw[:ln].hex()))
    print('%d instructions to text and back, %d wrong' % (n, bad))
    return bad


if __name__ == '__main__':
    import sys
    sys.exit(1 if '--test' not in sys.argv or selftest() else 0)
