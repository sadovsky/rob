"""Import a disassembly written for the asar assembler.

Many published SNES disassemblies are asar projects: a `main.asm` that
includes one file per bank, with labels, macros for structured data, and
comments. This module assembles such a project itself (the subset of asar
those projects use) so that every source line is tied to the address and
bytes it produces, and then checks the result against the ROM image byte
for byte. What matches is a verified annotation of that ROM: names,
comments, operand symbols, data layouts.

Supported: org / skip / incsrc / incbin, db dw dl dd (with strings),
65816 instructions with .b/.w/.l width suffixes, labels with one and two
levels of sub-labels, + / - anonymous labels, !defines (= ?= #=),
if / elseif / else / endif, while, macros (nested calls as arguments,
variadic), functions, struct / endstruct with indexed access.

Nothing is executed and no assembler binary is needed. `incbin` data is
taken from the ROM being checked, since those files are cut from it.
"""
import os
import re
import sys

try:
    from . import cpu
except ImportError:                       # run as a script
    import cpu


class AsmError(Exception):
    pass


# --------------------------------------------------------------------------
# expressions

_TOK = re.compile(r'''
    (?P<hex>\$[0-9A-Fa-f]+)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<id>(?:\.{1,3}[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*)(?:\[-?\d+\])?(?:\.[A-Za-z_][A-Za-z0-9_]*)*)
  | (?P<op><<|>>|==|!=|<=|>=|&&|\|\||\*\*|[-+*/%&|^~()<>,!])
  | (?P<chr>'.')
  | (?P<ws>\s+)
''', re.X)

_BIN = re.compile(r'%([01]+)')

_LEVELS = [
    ('||', '&&'),
    ('==', '!=', '<', '>', '<=', '>='),
    ('|', '&', '^'),
    ('<<', '>>'),
    ('+', '-'),
    ('*', '/', '%'),
    ('**',),
]


def _apply(op, a, b):
    if op == '+': return a + b
    if op == '-': return a - b
    if op == '*': return a * b
    if op == '/':
        if isinstance(a, int) and isinstance(b, int) and b and a % b == 0:
            return a // b
        return a / b
    if op == '%': return a % b
    if op == '**': return a ** b
    if op == '==': return int(a == b)
    if op == '!=': return int(a != b)
    if op == '<': return int(a < b)
    if op == '>': return int(a > b)
    if op == '<=': return int(a <= b)
    if op == '>=': return int(a >= b)
    if op == '&&': return int(bool(a) and bool(b))
    if op == '||': return int(bool(a) or bool(b))
    a, b = int(a), int(b)
    if op == '|': return a | b
    if op == '&': return a & b
    if op == '^': return a ^ b
    if op == '<<': return a << b
    if op == '>>': return a >> b
    raise AsmError(f'operator {op}')


class Expr:
    """Precedence-climbing evaluator using asar's `math pri on` levels."""

    def __init__(self, text, resolve, functions, env=None):
        self.text = text
        self.resolve = resolve          # identifier -> value (raises AsmError)
        self.functions = functions
        self.env = env or {}
        self.toks = []
        pos, expect_operand = 0, True
        while pos < len(text):
            if expect_operand:
                m = _BIN.match(text, pos)
                if m and not (m.end() < len(text) and text[m.end()].isalnum()):
                    self.toks.append(('n', int(m.group(1), 2)))
                    pos = m.end()
                    expect_operand = False
                    continue
            m = _TOK.match(text, pos)
            if not m:
                raise AsmError(f'cannot read expression {text!r} at {text[pos:]!r}')
            pos = m.end()
            kind = m.lastgroup
            if kind == 'ws':
                continue
            if kind == 'hex':
                self.toks.append(('n', int(m.group()[1:], 16)))
            elif kind == 'num':
                s = m.group()
                self.toks.append(('n', float(s) if '.' in s else int(s)))
            elif kind == 'chr':
                self.toks.append(('n', ord(m.group()[1])))
            elif kind == 'id':
                self.toks.append(('i', m.group()))
            else:
                self.toks.append(('o', m.group()))
            last = self.toks[-1]
            expect_operand = last[0] == 'o' and last[1] != ')'
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def value(self):
        v = self.level(0)
        if self.i != len(self.toks):
            raise AsmError(f'trailing text in expression {self.text!r}')
        return v

    def level(self, n):
        if n == len(_LEVELS):
            return self.unary()
        v = self.level(n + 1)
        while True:
            k, t = self.peek()
            if k == 'o' and t in _LEVELS[n]:
                self.i += 1
                v = _apply(t, v, self.level(n + 1))
            else:
                return v

    def unary(self):
        k, t = self.peek()
        if k == 'o' and t == '-':
            self.i += 1
            return -self.unary()
        if k == 'o' and t == '+':
            self.i += 1
            return self.unary()
        if k == 'o' and t == '~':
            self.i += 1
            return ~int(self.unary())
        if k == 'o' and t == '!':
            self.i += 1
            return int(not self.unary())
        return self.primary()

    def primary(self):
        k, t = self.peek()
        self.i += 1
        if k == 'n':
            return t
        if k == 'o' and t == '(':
            v = self.level(0)
            if self.peek() != ('o', ')'):
                raise AsmError(f'missing ) in {self.text!r}')
            self.i += 1
            return v
        if k == 'i':
            if self.peek() == ('o', '('):
                self.i += 1
                args = []
                if self.peek() == ('o', ')'):
                    self.i += 1
                else:
                    while True:
                        args.append(self.level(0))
                        k2, t2 = self.peek()
                        self.i += 1
                        if (k2, t2) == ('o', ')'):
                            break
                        if (k2, t2) != ('o', ','):
                            raise AsmError(f'bad call in {self.text!r}')
                return self.call(t, args)
            if t in self.env:
                return self.env[t]
            return self.resolve(t)
        raise AsmError(f'unexpected {t!r} in {self.text!r}')

    def call(self, name, args):
        if name == 'select':
            return args[1] if args[0] else args[2]
        if name in ('min', 'max'):
            return (min if name == 'min' else max)(args)
        if name == 'bank':
            return int(args[0]) >> 16 & 0xff
        if name in _COMPARE and name not in self.functions:
            return int(_COMPARE[name](*args))
        if name not in self.functions:
            raise AsmError(f'unknown function {name}')
        params, body = self.functions[name]
        if len(params) != len(args):
            raise AsmError(f'{name}: wrong argument count')
        return Expr(body, self.resolve, self.functions, dict(zip(params, args))).value()


# asar's built-in comparison and logic functions
_COMPARE = {
    'equal': lambda a, b: a == b, 'notequal': lambda a, b: a != b,
    'less': lambda a, b: a < b, 'lessequal': lambda a, b: a <= b,
    'greater': lambda a, b: a > b, 'greaterequal': lambda a, b: a >= b,
    'not': lambda a: not a, 'and': lambda a, b: bool(a) and bool(b), 'or': lambda a, b: bool(a) or bool(b),
    'nand': lambda a, b: not (a and b), 'nor': lambda a, b: not (a or b), 'xor': lambda a, b: bool(a) != bool(b),
}


# --------------------------------------------------------------------------
# source text helpers

def split_comment(line):
    """(code, comment or None). A ';' inside a string is not a comment."""
    q = None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in '"\'':
            # 'x' character literal or "string"
            if ch == "'" and not (i + 2 < len(line) and line[i + 2] == "'"):
                continue
            q = ch
        elif ch == ';':
            return line[:i], line[i + 1:]
    return line, None


def split_args(s):
    """Split on top-level commas (outside parentheses and strings)."""
    out, depth, q, cur = [], 0, None, []
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch == '"':
            q = ch
        elif ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        elif ch == ',' and depth == 0:
            out.append(''.join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = ''.join(cur).strip()
    if tail or out:
        out.append(tail)
    return out


def split_statements(code):
    """asar allows several statements on a line, separated by ' : '."""
    if ' : ' not in code or '"' in code:
        return [code]
    return [p.strip() for p in code.split(' : ')]


_ADDRCOL = re.compile(r'^([0-9A-Fa-f]{6});\s?(.*)$')
_HEADER = re.compile(r'^;; \$(?:([0-9A-Fa-f]{2}):)?([0-9A-Fa-f]{4})\b')
_DEFINE = re.compile(r'^!([A-Za-z_][A-Za-z0-9_]*)\s*(\?=|#=|:=|\+=|=)\s*(.*)$')
_DEFREF = re.compile(r'!\{?([A-Za-z_][A-Za-z0-9_]*)\}?')
_LABEL = re.compile(r'^(\.{1,3}[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*):(?!=)\s*')
_SUBLABEL = re.compile(r'^(\.{1,3}[A-Za-z0-9_]+)(?=$|\s+skip\b)\s*')
_ANON = re.compile(r'^(\++|-+):?(?=\s|$)\s*')
_INS = re.compile(r'^([A-Za-z]{3})(?:\.([bwlBWL]))?(?:\s+(.*))?$')
_MACROCALL = re.compile(r'^%([A-Za-z_][A-Za-z0-9_]*)\s*\(')
_IDENT = re.compile(r'\.{0,2}[A-Za-z_][A-Za-z0-9_]*(?:\[-?\d+\])?(?:\.[A-Za-z_][A-Za-z0-9_]*)*')

_FORMS = [
    (re.compile(r'^\((.+),\s*[sS]\),\s*[yY]$'), {1: 'sry'}),
    (re.compile(r'^\((.+),\s*[xX]\)$'), {1: 'idx', 2: 'iax'}),
    (re.compile(r'^\(([^()]+|.*\(.*\).*)\),\s*[yY]$'), {1: 'idy'}),
    (re.compile(r'^\[(.+)\],\s*[yY]$'), {1: 'idly'}),
    (re.compile(r'^\[(.+)\]$'), {1: 'idl', 2: 'ial'}),
    (re.compile(r'^(.+),\s*[sS]$'), {1: 'sr'}),
    (re.compile(r'^(.+),\s*[xX]$'), {1: 'dpx', 2: 'abx', 3: 'alx'}),
    (re.compile(r'^(.+),\s*[yY]$'), {1: 'dpy', 2: 'aby'}),
]
_PAREN = re.compile(r'^\(([^()]*(?:\([^()]*\)[^()]*)*)\)$')
_ACC = {'ASL', 'LSR', 'ROL', 'ROR', 'INC', 'DEC'}
_SIZE = {'b': 1, 'w': 2, 'l': 3}
_UNIT = {'db': 1, 'dw': 2, 'dl': 3, 'dd': 4}


def parse_operand(mne, sfx, operand):
    """-> (mode, operand size in bytes, expression text or tuple)."""
    size = _SIZE.get(sfx.lower()) if sfx else None
    op = (operand or '').strip()
    if not op or op in ('A', 'a'):
        if mne in _ACC:
            return 'acc', 0, None
        if (mne, 'imp') in cpu.ENCODE:
            return 'imp', 0, None
        if mne in ('BRK', 'COP', 'WDM') and not op:
            return 'imm8', 1, '0'
        raise AsmError(f'{mne} needs an operand')
    if op.startswith('#'):
        for mode in ('imm8', 'immm', 'immx'):
            if (mne, mode) in cpu.ENCODE:
                return mode, (1 if mode == 'imm8' else size or 1), op[1:]
        raise AsmError(f'{mne} has no immediate form')
    if mne in ('MVN', 'MVP'):
        a, b = split_args(op)
        return 'bm', 2, (a, b)
    if mne in cpu.BRANCHES:
        return ('rell' if mne == 'BRL' else 'rel'), (2 if mne == 'BRL' else 1), op
    if mne == 'PER':
        return 'rell', 2, op
    if mne == 'PEA':
        return 'imm16', 2, op
    table, expr = None, op
    for rx, tb in _FORMS:
        m = rx.match(op)
        if m:
            table, expr = tb, m.group(1)
            break
    else:
        m = _PAREN.match(op)
        if m:
            table, expr = {1: 'idp', 2: 'ind'}, m.group(1)
        else:
            table = {1: 'dp', 2: 'abs', 3: 'abl'}
    if size is not None:
        mode = table.get(size)
        if mode and (mne, mode) in cpu.ENCODE:
            return mode, size, expr
        raise AsmError(f'{mne}.{sfx} {op}: no such addressing mode')
    have = [(n, mode) for n, mode in sorted(table.items()) if (mne, mode) in cpu.ENCODE]
    if len(have) == 1 or (have and mne in ('JMP', 'JSR')):
        return have[0][1], have[0][0], expr
    if have and mne in ('JML', 'JSL'):
        return have[-1][1], have[-1][0], expr
    raise AsmError(f'{mne} {op}: width not given')


# --------------------------------------------------------------------------

class Assembler:
    def __init__(self, rom=None, defines=None, verbose=False, bin_sizes=None):
        self.bin_sizes = dict(bin_sizes or {})
        self.rom = rom                    # snes.rom.Rom, for incbin and checking
        self.defines = dict(defines or {})
        self.macros = {}
        self.functions = {}
        self.labels = {}                  # full name -> address
        self.label_info = {}              # full name -> (file, line, trailing comment, size)
        self.structs = {}                 # name -> (base, size)
        self.anon = {'+': {}, '-': {}}    # depth -> [(seq, addr)]
        self.items = []                   # emitting statements, in source order
        self.pending = []                 # pre-lines waiting for the next item
        self.pc = 0
        self.parent = None
        self.subs = ()
        self.seq = 0
        self.struct = None
        self.cond = []
        self.files = []
        self.macro_docs = []
        self.errors = []
        self.addr_mismatch = 0
        self.unknown_bin = None
        self.call_stack = []              # macro call texts being expanded
        self.call_id = 0
        self.verbose = verbose
        self.lorom = True
        self.bin_fixes = []
        self.memory = []
        self.file_notes = []
        self.file_banks = {}
        self.cur_file = None
        self.where = ('?', 0)

    # -- diagnostics -----------------------------------------------------
    def err(self, msg):
        self.errors.append(f'{self.where[0]}:{self.where[1]}: {msg}')
        if self.verbose:
            print('error:', self.errors[-1], file=sys.stderr)

    # -- reading ---------------------------------------------------------
    def load_lines(self, path):
        out = []
        with open(path, encoding='utf-8', errors='replace') as f:
            raw = f.read().splitlines()
        name = os.path.basename(path)
        i = 0
        while i < len(raw):
            line, no = raw[i], i + 1
            while i + 1 < len(raw):
                code = split_comment(line)[0].rstrip()
                if code.endswith('\\'):
                    line = code[:-1] + ' ' + raw[i + 1].strip()
                elif code.endswith(',') and code.lstrip().startswith('%'):
                    line = code + ' ' + raw[i + 1].strip()
                else:
                    break
                i += 1
            out.append((line, name, no))
            i += 1
        return out

    def include(self, path):
        self.files.append(path)
        outer, self.cur_file = self.cur_file, os.path.basename(path)
        self.run(self.load_lines(path), os.path.dirname(path))
        self.cur_file = outer

    # -- preprocessing ---------------------------------------------------
    def subst(self, text):
        for _ in range(8):
            if '!' not in text:
                break
            new = _DEFREF.sub(lambda m: self.defines.get(m.group(1), m.group(0)), text)
            if new == text:
                break
            text = new
        return text

    def number(self, text):
        return Expr(text, self.resolve_now, self.functions).value()

    def resolve_now(self, name):
        v = self.lookup(name, (self.parent, self.subs))
        if v is None:
            raise AsmError(f'{name} not defined yet')
        return v

    def lookup(self, name, scope):
        """Value of a label reference, or None."""
        r = self.lookup_full(name, scope)
        return None if r is None else r[0]

    def lookup_full(self, name, scope):
        """(value, full label name) of a label reference, or None."""
        parent, subs = scope
        if name.startswith('.'):
            k = len(name) - len(name.lstrip('.'))
            name = '_'.join((parent,) + subs[:k - 1] + (name[k:],))
        if name in self.labels:
            return self.labels[name], name
        m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)(?:\[(-?\d+)\])?\.(.+)$', name)
        if m and m.group(1) in self.structs:
            base, size = self.structs[m.group(1)]
            full = f'{m.group(1)}.{m.group(3)}'
            field = self.labels.get(full)
            if field is None:
                return None
            return field + int(m.group(2) or 0) * size, full
        if '.' in name:                   # Parent.sub written with a dot
            alt = name.replace('.', '_')
            if alt in self.labels:
                return self.labels[alt], alt
        return None

    # -- main loop -------------------------------------------------------
    def active(self):
        return all(c['on'] for c in self.cond)

    def run(self, lines, base_dir):
        i = 0
        while i < len(lines):
            line, fname, no = lines[i]
            self.where = (fname, no)
            code, comment = split_comment(line)
            stripped = code.strip()
            word = stripped.split(None, 1)[0].lower() if stripped else ''

            # macro definitions are captured raw
            if word == 'macro' and self.active():
                m = re.match(r'macro\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*$', stripped)
                body, doc = [], [line]
                i += 1
                while i < len(lines) and split_comment(lines[i][0])[0].strip().lower() != 'endmacro':
                    body.append(lines[i])
                    doc.append(lines[i][0])
                    i += 1
                doc.append('endmacro')
                self.pending = [n for n in self.pending if n[0] != 'c']
                if m:
                    params = [p.strip() for p in m.group(2).split(',') if p.strip()]
                    self.macros[m.group(1)] = (params, body)
                    self.macro_docs.append((m.group(1), doc))
                else:
                    self.err('bad macro header')
                i += 1
                continue

            # conditionals
            if word in ('if', 'while'):
                if self.active():
                    try:
                        on = bool(self.number(self.subst(stripped[len(word):].strip())))
                    except AsmError as e:
                        self.err(f'condition: {e}')
                        on = False
                else:
                    on = False
                self.cond.append({'on': on, 'taken': on, 'loop': i if word == 'while' else None,
                                  'outer': self.active()})
                i += 1
                continue
            if word == 'elseif':
                c = self.cond[-1]
                if c['taken'] or not c['outer']:
                    c['on'] = False
                else:
                    c['on'] = bool(self.number(self.subst(stripped[6:].strip())))
                    c['taken'] = c['on']
                i += 1
                continue
            if word == 'else':
                c = self.cond[-1]
                c['on'] = c['outer'] and not c['taken']
                c['taken'] = True
                i += 1
                continue
            if word in ('endif', 'endwhile'):
                c = self.cond.pop()
                if c['loop'] is not None and c['on']:
                    i = c['loop']             # evaluate the while again
                    continue
                i += 1
                continue
            if not self.active():
                i += 1
                continue

            parts = split_statements(stripped)
            for k, part in enumerate(parts):
                self.statement(part, comment if k == len(parts) - 1 else None, base_dir, line)
            i += 1

    def note(self, kind, *rest):
        self.pending.append((kind,) + rest)

    def statement(self, code, comment, base_dir, raw=''):
        # address column and trailing comment
        addr_col = None
        if comment is not None:
            m = _ADDRCOL.match(comment.strip())
            if m:
                addr_col = int(m.group(1), 16)
                comment = m.group(2)
            if not code:
                if self.unknown_bin is not None:
                    m = _HEADER.match(comment)
                    if m:
                        bank = int(m.group(1), 16) if m.group(1) else self.pc >> 16
                        self.resolve_bin(bank << 16 | int(m.group(2), 16))
                if not self.call_stack and addr_col is None:
                    self.note('c', comment.rstrip())
                return
            comment = comment.strip()
        if not code or code in '{}':
            return

        # defines
        m = _DEFINE.match(code)
        if m:
            name, op, val = m.group(1), m.group(2), self.subst(m.group(3).strip())
            if op == '?=':
                self.defines.setdefault(name, val)
            elif op == '#=':
                try:
                    v = self.number(val)
                    self.defines[name] = str(int(v)) if float(v).is_integer() else repr(v)
                except AsmError as e:
                    self.err(f'!{name} #= {val}: {e}')
            elif op == '+=':
                self.defines[name] = self.defines.get(name, '') + val
            else:
                self.defines[name] = val
            return
        code = self.subst(code)

        # labels in front of the statement
        while True:
            m = _ANON.match(code)
            if m:
                sign, depth = m.group(1)[0], len(m.group(1))
                self.seq += 1
                self.anon[sign].setdefault(depth, []).append((self.seq, self.pc))
                self.note('l', m.group(1), None)
                code = code[m.end():]
                continue
            m = _LABEL.match(code) or _SUBLABEL.match(code)
            if m and m.group(1).upper() not in cpu.MNEMONICS:
                rest = code[m.end():].strip()
                self.define_label(m.group(1), comment, rest)
                code = rest
                continue
            break
        if not code:
            if addr_col is not None:
                self.check_addr(addr_col)
            return

        if addr_col is not None:
            self.check_addr(addr_col)

        word, _, rest = code.partition(' ')
        lw = word.lower()
        rest = rest.strip()

        if _MACROCALL.match(code):
            self.expand(code, comment)
        elif lw in _UNIT:
            self.data(lw, rest, code, comment)
        elif lw == 'org':
            self.org(rest)
        elif lw == 'skip':
            self.resolve_bin(None)
            self.advance(int(self.number(rest)))
        elif lw == 'incsrc':
            if comment:
                self.file_notes.append((os.path.basename(rest.strip('"')), comment))
            self.pending = [n for n in self.pending if n[0] != 'c']
            self.include(os.path.join(base_dir, rest.strip('"')))
        elif lw == 'incbin':
            self.incbin(rest, comment)
        elif lw == 'function':
            m = re.match(r'([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\)\s*=\s*(.*)$', rest)
            if m:
                self.functions[m.group(1)] = (
                    [p.strip() for p in m.group(2).split(',') if p.strip()], m.group(3))
        elif lw == 'struct':
            name, base = rest.split()
            self.struct = (name, int(self.number(base)), self.pc, self.parent)
            self.pc = self.struct[1]
            self.parent = name
            self.labels[name] = self.pc
            self.label_info[name] = (self.where[0], self.where[1], comment, 0)
            notes = [n[1] for n in self.pending if n[0] == 'c']
            self.pending = []
            self.memory.append({'a': self.pc, 'n': 0, 'name': name, 'c': comment or '',
                                'pre': notes, 'file': self.where[0], 'struct': True})
        elif lw == 'endstruct':
            name, base, old_pc, old_parent = self.struct
            self.structs[name] = (base, self.pc - base)
            self.pc, self.parent, self.struct = old_pc, old_parent, None
        elif lw in ('lorom', 'hirom', 'exhirom'):
            self.lorom = lw == 'lorom'
        elif lw in ('undef', 'math', 'print', 'reset', 'warnpc', 'assert',
                    'check', 'padbyte', 'fillbyte', 'namespace', 'optimize', 'warnings',
                    'norom', 'exlorom', 'exhirom', 'arch', 'error', 'cleartable'):
            pass
        else:
            m = _INS.match(code)
            if m and m.group(1).upper() in cpu.MNEMONICS:
                self.instruction(m.group(1).upper(), m.group(2), m.group(3), code, comment)
            else:
                self.err(f'cannot read: {code[:60]}')

    # -- definitions -----------------------------------------------------
    def define_label(self, name, comment, rest):
        if self.struct:
            full = f'{self.struct[0]}.{name.lstrip(".")}'
        elif name.startswith('.'):
            k = len(name) - len(name.lstrip('.'))
            self.subs = self.subs[:k - 1] + (name[k:],)
            full = '_'.join((self.parent,) + self.subs)
        else:
            full = name
            self.parent, self.subs = name, ()
        size = 0
        m = re.match(r'skip\s+(.+)$', rest)
        if m:
            try:
                size = int(self.number(self.subst(m.group(1))))
            except AsmError:
                size = 0
        if full in self.labels and self.labels[full] != self.pc:
            self.err(f'label {full} defined twice')
        self.labels[full] = self.pc
        self.label_info[full] = (self.where[0], self.where[1], comment, size)
        if self.in_rom(self.pc):
            self.note('l', name, full)
        else:
            notes = [n[1] for n in self.pending if n[0] == 'c']
            self.pending = []
            self.memory.append({'a': self.pc, 'n': size, 'name': full, 'c': comment or '',
                                'pre': notes, 'file': self.where[0]})

    def in_rom(self, addr):
        if self.rom is not None:
            return self.rom.offset(addr) is not None
        return (addr & 0xffff) >= 0x8000 and (addr >> 16) not in (0x7e, 0x7f)

    def check_addr(self, addr):
        if self.unknown_bin is not None:
            self.resolve_bin(addr)
        if addr != self.pc:
            self.addr_mismatch += 1
            if self.verbose:
                print(f'{self.where[0]}:{self.where[1]}: address column says {addr:06X}, '
                      f'assembled position is {self.pc:06X}', file=sys.stderr)

    def org(self, rest):
        addr = int(self.number(rest))
        if self.unknown_bin is not None:
            self.resolve_bin(addr if (addr >> 16) == (self.pc >> 16) and addr >= self.pc else None)
        self.pc = addr

    def advance(self, n):
        """Move the position. In LoROM a bank holds $8000 bytes at $8000-$FFFF,
        so running off the end of one continues at $8000 of the next."""
        new = self.pc + n
        if self.lorom and (new >> 16) != (self.pc >> 16) and n > 0:
            new += 0x8000
        self.pc = new

    # -- emitting --------------------------------------------------------
    def emit(self, kind, size, text, comment, payload):
        if self.unknown_bin is not None and kind != 'bin':
            self.resolve_bin(None)
        ctx = None
        if self.call_stack:
            call = self.call_stack[-1]
            if not call['structural']:
                ctx = call
        if ctx and ctx.get('item') is not None and not self.pending:
            # further bytes of the same leaf macro call join its record
            it = self.items[ctx['item']]
            it['n'] += size
            it['parts'].append(payload)
            self.advance(size)
            return
        it = {'a': self.pc, 'n': size, 'k': kind, 't': ctx['text'] if ctx else text,
              'c': comment or '', 'pre': self.pending, 'parts': [payload],
              'scope': (self.parent, self.subs), 'seq': self.seq, 'where': self.where}
        if ctx:
            it['c'] = ctx.pop('comment', '') or ''
            ctx['item'] = len(self.items)
        self.pending = []
        self.items.append(it)
        self.file_banks.setdefault(self.cur_file, set()).add(self.pc >> 16)
        self.advance(size)

    def data(self, directive, rest, code, comment):
        unit = _UNIT[directive]
        vals = []
        size = 0
        for a in split_args(rest):
            if a.startswith('"') and a.endswith('"'):
                b = a[1:-1].encode('latin-1', 'replace')
                vals.append(b)
                size += len(b) * unit
            else:
                vals.append(a)
                size += unit
        self.emit('data', size, f'{directive} {rest}', comment, ('data', self.pc, unit, vals))

    def instruction(self, mne, sfx, operand, code, comment):
        try:
            mode, osize, expr = parse_operand(mne, sfx, operand)
        except AsmError as e:
            self.err(str(e))
            return
        text = mne + (f'.{sfx.upper()}' if sfx else '') + (f' {operand.strip()}' if operand else '')
        self.emit('code', 1 + osize, text, comment, ('ins', self.pc, mne, mode, osize, expr))

    def incbin(self, rest, comment):
        m = re.match(r'"([^"]+)"', rest)
        name = os.path.basename(m.group(1)) if m else rest
        size = self.bin_sizes.get(name)
        if size is None and comment:
            m = re.search(r'\$([0-9A-Fa-f]+)\s+bytes', comment)
            if m:
                size = int(m.group(1), 16)
        elif comment:
            m = re.search(r'\$([0-9A-Fa-f]+)\s+bytes', comment)
            if m and int(m.group(1), 16) != size:
                self.bin_fixes.append((name, self.pc, int(m.group(1), 16), size))
        self.resolve_bin(None)
        self.emit('bin', size or 0, f'incbin {name}', comment, ('bin', self.pc, size))
        if size is None:
            self.unknown_bin = len(self.items) - 1

    def resolve_bin(self, end):
        """An incbin without a stated size ends where the next address is known."""
        if self.unknown_bin is None:
            return
        it = self.items[self.unknown_bin]
        self.unknown_bin = None
        stated = it['parts'][0][2]
        if end is None or end < it['a'] or len(self.items) - 1 != self.items.index(it, -1):
            if stated is None:
                self.err(f'size of {it["t"]} at {it["a"]:06X} unknown')
            return
        n = self.span(it['a'], end)
        if n is None or n == stated:
            return
        it['n'] = n
        it['parts'] = [('bin', it['a'], n)]
        self.pc = end

    def span(self, a, b):
        """Bytes of ROM between two addresses."""
        if self.rom is not None:
            oa, ob = self.rom.offset(a), self.rom.offset(b)
            return None if oa is None or ob is None or ob < oa else ob - oa
        return b - a

    def expand(self, code, comment):
        m = _MACROCALL.match(code)
        name = m.group(1)
        depth, end = 0, None
        for j in range(m.end() - 1, len(code)):
            if code[j] == '(':
                depth += 1
            elif code[j] == ')':
                depth -= 1
                if depth == 0:
                    end = j
                    break
        if end is None or name not in self.macros:
            self.err(f'macro call: {code[:60]}')
            return
        args = split_args(code[m.end():end])
        params, body = self.macros[name]
        variadic = params and params[-1] == '...'
        fixed = params[:-1] if variadic else params
        if len(args) < len(fixed) or (not variadic and len(args) != len(fixed)):
            self.err(f'%{name}: expected {len(fixed)} arguments, got {len(args)}')
            return
        env = dict(zip(fixed, args))
        extra = args[len(fixed):]

        def sub(mm):
            k = mm.group(1)
            if k in env:
                return env[k]
            if k.isdigit() and int(k) < len(extra):
                return extra[int(k)]
            return mm.group(0)

        lines = [(re.sub(r'<([A-Za-z_0-9]+)>', sub, text), f, n) for text, f, n in body]
        text = re.sub(r'\s+', ' ', code[:end + 1])
        self.call_id += 1
        self.call_stack.append({'text': text, 'structural': '%' in code[m.end():end],
                                'comment': comment, 'item': None})
        saved_where, saved_cond = self.where, self.cond
        self.cond = []
        self.run(lines, '')
        self.cond = saved_cond
        self.where = saved_where
        self.call_stack.pop()

    # -- second pass -----------------------------------------------------
    def anon_target(self, token, seq):
        sign, depth = token[0], len(token)
        lst = self.anon[sign].get(depth, [])
        if sign == '+':
            for s, a in lst:
                if s > seq:
                    return a
        else:
            for s, a in reversed(lst):
                if s <= seq:
                    return a
        raise AsmError(f'no target for {token}')

    def finish(self):
        """Evaluate every operand now that all labels are known. Fills in each
        item's bytes and the labels its text refers to."""
        if self.unknown_bin is not None:
            self.resolve_bin(None)
        for it in self.items:
            self.where = it['where']
            refs = {}
            scope = it['scope']

            def resolve(name, scope=scope, refs=refs):
                r = self.lookup_full(name, scope)
                if r is None:
                    raise AsmError(f'unknown label {name}')
                refs[name] = r
                return r[0]

            out = bytearray()
            try:
                for part in it['parts']:
                    out += self.encode(part, resolve, it, refs)
            except AsmError as e:
                self.err(f'{it["t"][:50]}: {e}')
                out = None
            it['b'] = bytes(out) if out is not None else None
            it['refs'] = refs
            del it['parts']

    def encode(self, part, resolve, it, refs):
        kind = part[0]
        if kind == 'bin':
            _, addr, size = part
            off = self.rom.offset(addr) if self.rom else None
            if off is None or size is None:
                raise AsmError('incbin: no ROM image or size unknown')
            return self.rom.data[off:off + size]
        if kind == 'data':
            _, addr, unit, vals = part
            out = bytearray()
            for v in vals:
                if isinstance(v, bytes):
                    for ch in v:
                        out += ch.to_bytes(unit, 'little')
                else:
                    n = int(Expr(v, resolve, self.functions).value())
                    out += (n & ((1 << 8 * unit) - 1)).to_bytes(unit, 'little')
            return out
        _, pc, mne, mode, osize, expr = part
        op = cpu.ENCODE[(mne, mode)]
        if mode in ('imp', 'acc'):
            return bytes([op])
        if mode == 'bm':
            a = int(Expr(expr[0], resolve, self.functions).value()) & 0xff
            b = int(Expr(expr[1], resolve, self.functions).value()) & 0xff
            return bytes([op, a, b])          # asar keeps the written order
        e = expr.strip()
        if re.fullmatch(r'\++|-+', e):
            v = self.anon_target(e, it['seq'])
            refs[e] = (v, None)
        else:
            v = int(Expr(e, resolve, self.functions).value())
        if mode in ('rel', 'rell'):
            d = (v & 0xffff) - ((pc + 1 + osize) & 0xffff)
            lim = 0x80 if mode == 'rel' else 0x8000
            if mne != 'PER' and not -lim <= d < lim:
                raise AsmError(f'branch out of range ({d})')
            return bytes([op]) + (d & (lim * 2 - 1)).to_bytes(osize, 'little')
        return bytes([op]) + (v & ((1 << 8 * osize) - 1)).to_bytes(osize, 'little')


def assemble(main_path, rom=None, defines=None, verbose=False, bin_sizes=None):
    a = Assembler(rom, defines, verbose, bin_sizes)
    a.include(main_path)
    a.finish()
    return a


def compare(asm, rom):
    """Check assembled bytes against the ROM. Returns a report dict; marks each
    item with 'ok' (True / False)."""
    covered = bytearray(rom.size)
    rep = {'items': len(asm.items), 'bytes_ok': 0, 'bytes_bad': 0, 'bin_bytes': 0,
           'bad_items': [], 'overlap': 0, 'outside': 0}
    for it in asm.items:
        off = rom.offset(it['a'])
        if off is None or it['b'] is None:
            it['ok'] = False
            rep['outside'] += 1
            rep['bad_items'].append(it)
            continue
        want = rom.data[off:off + it['n']]
        it['ok'] = it['b'] == want
        if any(covered[off:off + it['n']]):
            rep['overlap'] += 1
        covered[off:off + it['n']] = b'\x01' * it['n']
        if it['k'] == 'bin':
            rep['bin_bytes'] += it['n']
        elif it['ok']:
            rep['bytes_ok'] += it['n']
        else:
            rep['bytes_bad'] += it['n']
            rep['bad_items'].append(it)
    rep['uncovered'] = rom.size - sum(covered)
    rep['covered_map'] = covered
    return rep


def export(asm, rom, report, meta=None):
    """The verified annotation as plain data (see snes/disasm.py for the format)."""
    banks = {}
    for fname, note in asm.file_notes:
        for b in sorted(asm.file_banks.get(fname, ())):
            banks.setdefault(f'{b:02X}', note.strip())    # the file that starts a bank names it
    items = []
    for it in asm.items:
        if not it.get('ok'):
            continue
        kind = {'code': 'c', 'data': 'd', 'bin': 'b'}[it['k']]
        refs = {k: [v[0], v[1]] for k, v in it['refs'].items()}
        items.append([it['a'], it['n'], kind, it['t'], it['c'], it['pre'], refs])
    memory = [[m['a'], m['n'], m['name'], m['c'], m['pre'], m['file'], bool(m.get('struct'))]
              for m in asm.memory]
    m = dict(meta or {})
    m.setdefault('banks', banks)
    m['verified'] = {
        'statements': len(items), 'bytes_assembled': report['bytes_ok'],
        'bytes_differing': report['bytes_bad'], 'bytes_binary': report['bin_bytes'],
        'bytes_uncovered': report['uncovered'],
    }
    return {'_meta': m, 'memory': memory, 'items': items,
            'structs': {k: list(v) for k, v in asm.structs.items()},
            'macros': [[name, doc] for name, doc in asm.macro_docs]}


def main():
    import argparse
    try:
        from . import rom as rommod
    except ImportError:
        import rom as rommod
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('main_asm')
    ap.add_argument('rom')
    ap.add_argument('-D', action='append', default=[], metavar='NAME=VALUE')
    ap.add_argument('-v', action='store_true')
    ap.add_argument('--bin-sizes', metavar='JSON',
                    help='{"file.bin": bytes} for incbin files, when the project '
                         'cuts them from the ROM and they are not on disk')
    ap.add_argument('--export', metavar='FILE', help='write the verified annotation (.json or .json.gz)')
    ap.add_argument('--meta', metavar='JSON', help='file with a _meta object (title, notes) to embed')
    args = ap.parse_args()
    r = rommod.load(args.rom)
    defines = dict(d.split('=', 1) for d in args.D)
    sizes = None
    if args.bin_sizes:
        import json
        with open(args.bin_sizes) as f:
            sizes = json.load(f)
    a = assemble(args.main_asm, r, defines, args.v, sizes)
    rep = compare(a, r)
    print(f'{len(a.items)} statements, {len(a.labels)} labels, {len(a.macros)} macros')
    print(f'bytes matching ROM: {rep["bytes_ok"]}, differing: {rep["bytes_bad"]}, '
          f'binary includes: {rep["bin_bytes"]}, not covered: {rep["uncovered"]}')
    print(f'address-column mismatches: {a.addr_mismatch}, errors: {len(a.errors)}, '
          f'overlaps: {rep["overlap"]}')
    for t, at, stated, n in a.bin_fixes:
        print(f'   {t} at {at:06X}: comment says ${stated:X} bytes, size table says ${n:X}')
    for e in a.errors[:40]:
        print('  ', e)
    for it in rep['bad_items'][:25]:
        off = r.offset(it['a'])
        got = it['b'].hex() if it['b'] is not None else '-'
        want = r.data[off:off + it['n']].hex() if off is not None else '-'
        print(f'   {it["a"]:06X} {it["t"][:50]!r}: assembled {got[:40]} rom {want[:40]}')
    if args.export:
        import gzip
        import json
        meta = None
        if args.meta:
            with open(args.meta) as f:
                meta = json.load(f)
        doc = export(a, r, rep, meta)
        opener = gzip.open if args.export.endswith('.gz') else open
        with opener(args.export, 'wt', encoding='utf-8') as f:
            json.dump(doc, f, separators=(',', ':'))
        print(f'wrote {args.export}: {len(doc["items"])} items, {len(doc["memory"])} memory names')


if __name__ == '__main__':
    main()

