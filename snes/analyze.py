#!/usr/bin/env python3
"""Find the code in a SNES ROM with no outside help.

    python3 snes/analyze.py game.sfc                      # summary
    python3 snes/analyze.py game.sfc --score A.json.gz    # grade against an annotation

Recursive descent from the interrupt vectors. The 65816 cannot be decoded
without knowing the width of the accumulator and index registers (the M and
X flags decide whether `LDA #` is two bytes or three), so the walk carries
both flags along every path:

  * REP / SEP change them, PHP / PLP save and restore them;
  * a call continues with the flags the callee was seen to return with
    (learned over repeated passes; unknown means "as on entry");
  * `JSR (table,X)` and `JMP (table,X)` have their table read as far as it
    plausibly goes, and the entries are walked with the flags at the
    dispatch ("table" tier, not proof).

Addresses reached with two different flag settings are counted and the
first one wins. The result is the same record list snes/disasm.py renders,
with generated names (L_ for code, T_ for tables).

`--score` compares it with an annotation known to be right: how many real
instructions were found, how many were decoded at the wrong place or width.
"""
import argparse
import os
import sys

try:
    from . import cpu, rom as rommod
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import cpu
    import rom as rommod

VECTOR_LABELS = {
    'RESET': 'Reset', 'NMI': 'NMI', 'IRQ': 'IRQ', 'COP': 'COP_Handler', 'BRK': 'BRK_Handler',
    'ABORT': 'Abort_Handler', 'NMI (emulation)': 'NMI_Emu', 'IRQ/BRK (emulation)': 'IRQ_Emu',
    'COP (emulation)': 'COP_Emu', 'ABORT (emulation)': 'Abort_Emu',
}
SUSPECT = {'BRK', 'COP', 'STP', 'WDM'}


class Walk:
    def __init__(self, rom, exits, known=None):
        self.rom = rom
        self.known = known             # offsets known to be code (from a log), or None
        self.exits = exits             # callee offset -> (m, x) on return, learned so far
        self.ins = {}                  # offset -> (len, m, x, mnemonic, mode, value, tier)
        self.owner = bytearray(rom.size)
        self.targets = {}              # offset -> 'call' | 'jump'
        self.tables = {}               # table offset -> [target offsets]
        self.entry_state = {}
        self.exit_seen = {}            # root offset -> set of (m, x)
        self.conflicts = 0
        self.suspect = 0

    def run(self, entries):
        work = [(off, m, x, off, (), 'proven') for off, m, x in entries]
        for off, m, x in entries:
            self.targets.setdefault(off, 'call')
        rom, data = self.rom, self.rom.data
        while work:
            off, m, x, root, stack, tier = work.pop()
            while True:
                if off is None or off >= rom.size:
                    break
                seen = self.ins.get(off)
                if seen is not None:
                    if (seen[1], seen[2]) != (m, x):
                        self.conflicts += 1
                    break
                if self.owner[off]:
                    self.conflicts += 1          # lands inside another instruction
                    break
                d = cpu.decode(data, off, m, x)
                if d is None:
                    break
                mne, mode, n, v = d
                if rom.data[off:off + 4] == b'\xff\xff\xff\xff':
                    self.suspect += 1          # erased ROM decodes as SBC $FFFFFF,X for ever
                    break
                if any(self.owner[off + 1:off + n]):
                    self.conflicts += 1
                    break
                self.ins[off] = (n, m, x, mne, mode, v, tier)
                self.owner[off] = 1
                for i in range(off + 1, off + n):
                    self.owner[i] = 2
                pc = rom.addr(off)
                if mne in SUSPECT:
                    self.suspect += 1
                    break
                if mne == 'REP':
                    m, x = m and not v & 0x20, x and not v & 0x10
                elif mne == 'SEP':
                    m, x = m or bool(v & 0x20), x or bool(v & 0x10)
                elif mne == 'PHP':
                    stack = (stack + ((m, x),))[-8:]
                elif mne == 'PLP':
                    if stack:
                        (m, x), stack = stack[-1], stack[:-1]
                elif mne in cpu.RETURNS:
                    if not stack:
                        self.exit_seen.setdefault(root, set()).add((m, x))
                    break
                dest = None
                if mode in ('rel', 'rell') and mne != 'PER':
                    dest = rom.offset(cpu.target(pc, mode, n, v))
                elif mne in ('JMP', 'JSR') and mode == 'abs':
                    dest = rom.offset(pc & 0xff0000 | v)
                elif mne in ('JML', 'JSL') and mode == 'abl':
                    dest = rom.offset(v)
                elif mode == 'iax':
                    for t in self.table(pc & 0xff0000 | v):
                        self.targets.setdefault(t, 'call')
                        work.append((t, m, x, t, (), 'table'))
                if mne in cpu.CALLS:
                    if dest is not None:
                        self.targets[dest] = 'call'
                        self.entry_state.setdefault(dest, (m, x))
                        work.append((dest, m, x, dest, (), tier))
                        if dest in self.exits:
                            m, x = self.exits[dest]
                elif dest is not None:
                    self.targets.setdefault(dest, 'jump')
                    if mne in cpu.CONDITIONAL:
                        work.append((dest, m, x, root, stack, tier))
                    else:
                        off = dest
                        continue
                if mne in cpu.STOPS:
                    break
                off += n

    def table(self, addr):
        """Entries of a table of 16-bit code pointers at `addr`."""
        rom = self.rom
        base = rom.offset(addr)
        if base is None:
            return []
        if base in self.tables:
            return self.tables[base]
        bank = addr & 0xff0000
        out, limit = [], rom.size
        o = base
        while o + 1 < limit and len(out) < 256:
            if self.owner[o] or self.owner[o + 1]:
                break
            w = rom.data[o] | rom.data[o + 1] << 8
            t = rom.offset(bank | w)
            if w < 0x8000 or t is None:
                break
            if t > base:
                limit = min(limit, t)        # a table cannot run into its own targets
            out.append(t)
            o += 2
        if self.known is not None:
            # with a log of what ran, a table ends at its last entry that is
            # known to be code: words after that are more likely other data
            keep = 0
            for i, t in enumerate(out):
                if t in self.known:
                    keep = i + 1
            out = out[:keep]
        self.tables[base] = out
        return out


def discover(rom, passes=4, seeds=()):
    """`seeds` are extra (offset, m8, x8) entry points known to be code, for
    example the instructions an emulator's code/data log saw run."""
    entries = [(rom.offset(a), True, True) for a in rom.vectors().values()] + list(seeds)
    entries = [e for e in dict.fromkeys(entries) if e[0] is not None]
    exits = {}
    walk = None
    known = {e[0] for e in seeds} if seeds else None
    for _ in range(passes):
        walk = Walk(rom, exits, known)
        walk.run(entries)
        new = {}
        for root, seen in walk.exit_seen.items():
            if len(seen) == 1 and root in walk.entry_state:
                state = next(iter(seen))
                if state != walk.entry_state[root]:
                    new[root] = state
        if new == exits:
            break
        exits = new
    return walk


def analyze(rom, seeds=()):
    """Annotation records (the format snes/disasm.py reads) from static analysis."""
    walk = discover(rom, seeds=seeds)
    names = {}
    for name, addr in rom.vectors().items():
        off = rom.offset(addr)
        if off is not None:
            names.setdefault(off, VECTOR_LABELS.get(name, name))
    for off in walk.targets:
        if off in walk.ins:
            names.setdefault(off, f'L_{rom.addr(off):06X}')
    for base in walk.tables:
        if walk.tables[base]:
            names.setdefault(base, f'T_{rom.addr(base):06X}')

    def ref(off):
        return [rom.addr(off), names.get(off)]

    items = []
    for off in sorted(walk.ins):
        n, m, x, mne, mode, v, tier = walk.ins[off]
        pc = rom.addr(off)
        refs, sym = {}, None
        dest = None
        if mode in ('rel', 'rell'):
            dest = rom.offset(cpu.target(pc, mode, n, v))
        elif mode in ('abs', 'iax') and mne in ('JMP', 'JSR'):
            dest = rom.offset(pc & 0xff0000 | v)
        elif mode in ('abl', 'alx'):
            dest = rom.offset(v)
        if dest is not None and dest in names:
            sym = names[dest]
            refs[sym] = ref(dest)
        text = mne + cpu.suffix(mode, n)
        operand = cpu.fmt_operand(mode, n, v, sym)
        if operand:
            text += ' ' + operand
        pre = [['l', names[off], names[off]]] if off in names else []
        comment = 'reached through a pointer table' if tier == 'table' and off in names else ''
        items.append([pc, n, 'c', text, comment, pre, refs])
    for base, targets in walk.tables.items():
        for i, t in enumerate(targets):
            o = base + 2 * i
            if walk.owner[o] or walk.owner[o + 1]:
                break
            name = names.get(t)
            w = rom.data[o] | rom.data[o + 1] << 8
            pre = [['l', names[base], names[base]]] if i == 0 else []
            items.append([rom.addr(o), 2, 'd', f'dw {name or f"${w:04X}"}', '',
                          pre, {name: ref(t)} if name else {}])
    meta = {
        'title': rom.title,
        'notes': [
            f'<b>Machine-generated.</b> Code was found by following execution from the '
            f'interrupt vectors while tracking the accumulator and index width flags: '
            f'{len(walk.ins):,} instructions. {walk.conflicts} paths reached an address with '
            f'different flags or inside another instruction (first reading kept). '
            f'Everything not reached is shown as data. Names are generated: <code>L_</code> '
            f'code, <code>T_</code> pointer tables. No human has reviewed this listing.'],
    }
    return {'_meta': meta, 'memory': [], 'items': items, 'macros': []}


def score(rom, walk, annot):
    truth = {}
    for a, n, kind, *_ in annot.get('items', []):
        if kind == 'c':
            off = rom.offset(a)
            if off is not None:
                truth[off] = n
    truth_bytes = bytearray(rom.size)
    for off, n in truth.items():
        truth_bytes[off:off + n] = b'\x01' * n
    right = wrong_width = not_code = misaligned = 0
    for off, rec in walk.ins.items():
        n = rec[0]
        if off in truth:
            if truth[off] == n:
                right += 1
            else:
                wrong_width += 1
        elif truth_bytes[off]:
            misaligned += 1
        else:
            not_code += 1
    return {'instructions': len(truth), 'found': right, 'wrong_width': wrong_width,
            'misaligned': misaligned, 'not_code': not_code, 'conflicts': walk.conflicts}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('rom')
    ap.add_argument('--score', metavar='ANNOT', help='grade against a known-good annotation')
    ap.add_argument('--cdl', action='append', default=[], metavar='FILE',
                    help="an emulator's code/data log (see cdl.py); what it saw run is added "
                         "to the starting points")
    args = ap.parse_args()
    rom = rommod.load(args.rom)
    seeds = ()
    if args.cdl:
        try:
            from . import cdl
        except ImportError:
            import cdl
        seeds = cdl.seeds(rom, cdl.load(args.cdl, len(rom.data)))
        print(f'{len(seeds):,} instructions from the code/data log')
    walk = discover(rom, seeds=seeds)
    code = sum(r[0] for r in walk.ins.values())
    tiers = {}
    for r in walk.ins.values():
        tiers[r[6]] = tiers.get(r[6], 0) + 1
    print(f'{rom.title}: {len(walk.ins):,} instructions ({code:,} bytes) found; '
          f'{tiers}; {len(walk.tables)} pointer tables; {walk.conflicts} conflicts; '
          f'{walk.suspect} paths ended on BRK/COP/STP/WDM')
    if args.score:
        try:
            from . import disasm
        except ImportError:
            import disasm
        s = score(rom, walk, disasm.load_annot(args.score))
        pct = 100 * s['found'] / max(1, s['instructions'])
        print(f'against the annotation: {s["found"]:,} of {s["instructions"]:,} instructions '
              f'found ({pct:.1f}%); {s["wrong_width"]} at the right address with the wrong '
              f'width; {s["misaligned"]} inside a real instruction; {s["not_code"]} in data')


if __name__ == '__main__':
    main()
