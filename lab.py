#!/usr/bin/env python3
"""Experiment bench for working out what a game's RAM and routines mean.

Every command runs the ROM on the tracing 6502 (cdl.Tracer, any supported
mapper), driven by an input script, and prints evidence rather than
conclusions. It is meant to be driven by a person or an LLM annotating a
listing.

Input scripts are space-separated steps:
    idle*120 start*6 right+a*30          buttons*frames (a b select start
                                         up down left right, joined by +)
    poke:3f=04                           write a RAM byte once (hex)
    hold:3f=04 ... release               keep RAM bytes pinned meanwhile
    (right*4 idle*2)*10                  a group repeated N times (groups nest)
    2start*3 2a+2right*10                controller 2: prefix its buttons with 2
    pp1+pp5*30                           Power Pad buttons 1-12 (port 2)
    aim:120,96 trigger*3  aim:off        Zapper (port 2): aim at a picture
                                         pixel, pull the trigger; or point away
    eject idle*30 side:1                 Famicom Disk System: take the disk
                                         out, put side 1 (0-based) in
    movie:run.fm2  movie:run.fm2:0-5000  replay an FCEUX input movie (TAS)

Save states make experiments start from a known point, and remember the
script that produced them:
    lab.py game.nes run "idle*300 start*6 idle*240" --save play.state
    lab.py game.nes changes "right*60 idle*30 left*60" --from play.state

Commands (all take --from STATE; ADDR is hex):
  run SCRIPT [--save F]       play; report where the machine ended up
  view OUT.png [SCRIPT]       draw the screen (background + sprites);
                              --every N makes a contact sheet of the script
  changes SCRIPT              per step, the RAM bytes that changed, as
                              addr:from>to(distinct values); --noise S
                              leaves out bytes that also change under S;
                              --verbose describes how each one moved
  watch SCRIPT ADDR...        value of each address over time (--every N)
  who ADDR... SCRIPT          which instructions read and wrote these
                              addresses while SCRIPT ran (slow: about 10
                              frames a second, so keep SCRIPT short)
  calls SCRIPT                the subroutine call tree of the last frame
  diff SCRIPT_A SCRIPT_B      same start, two inputs: RAM that ends up
                              different, and routines only one of them ran
  freeze ADDR=VAL... SCRIPT   hold RAM bytes for the whole script and
                              compare the run with an unfrozen one
  genie CODE... SCRIPT        apply Game Genie codes, compare likewise
  sprites SCRIPT              OAM at the end, and RAM bytes that followed
                              some sprite's coordinates throughout
  dump [SCRIPT] [--range LO-HI]  RAM as a hex dump (default 0000-07ff)
  find VALUE... SCRIPT        RAM bytes equal to a VALUE after SCRIPT;
                              --keep F narrows a candidate file each time
  cover SCRIPT [--cdl F]      add the code SCRIPT executes to the execution
                              log (menus, shops, battles: play that random
                              exploration never produces)
  seek ADDR[:ADDR_HI] SCRIPT  play towards a goal: after SCRIPT, try bursts
                              of input and keep whichever raises the value
                              most (--frames N, --keep ADDR bytes that
                              must not drop, e.g. health; --save F)
With --listing game.json (from disasm.py/banked.py/batch.py --json):
  xref ADDR                   instructions in the listing that refer to ADDR
  show [BANK:]ADDR [-n N]     listing rows around an address
  args NAME                   the immediate values loaded before each call
                              of a routine (e.g. sound numbers)
and other commands print names instead of raw addresses.
"""

import argparse
import bisect
import json
import os
import pickle
import random
import re
import sys

import banked
import cdl
import disasm
import genie as genie_mod

BUTTONS = {'a': 1, 'b': 2, 'select': 4, 'start': 8, 'up': 16, 'down': 32,
           'left': 64, 'right': 128, 'idle': 0, 'none': 0}
# Controller 2: the same names with a 2 in front (2a, 2start, 2left ...).
BUTTONS.update({'2' + k: v << 8 for k, v in list(BUTTONS.items()) if v})
# Port 2 devices: Power Pad buttons pp1-pp12 and the Zapper's trigger
# (aim it with aim:X,Y; aim:off points it away from the screen).
BUTTONS.update({f'pp{n}': 1 << (cdl.PP_SHIFT + n - 1) for n in range(1, 13)})
BUTTONS['trigger'] = cdl.ZAP_TRIGGER
AUTO_NAME = re.compile(r'^[LD][0-9a-f]{0,2}_[0-9a-f]{4}$')


def parse_script(text):
    """-> [(token, kind, a, b)]: ('play', mask, frames), ('poke', addr,
    val), ('hold', addr, val) or ('release', 0, 0). A group in parentheses
    followed by *N repeats N times: `(a*2 idle*2)*50` (groups nest; no
    count means once)."""
    while True:
        m = re.search(r'\(([^()]*)\)(?:\*(\d+))?', text)
        if not m:
            break
        text = (text[:m.start()] + ' ' + ' '.join([m.group(1)] * int(m.group(2) or 1))
                + ' ' + text[m.end():])
    steps = []
    for tok in text.split():
        low = tok.lower()
        if low.startswith('movie:'):
            _, path, *rng = tok.split(':')
            frames = cdl.movie_steps(path)
            if rng:
                lo, _, hi = rng[0].partition('-')
                frames = frames[int(lo or 0):int(hi) if hi else None]
            name = os.path.basename(path)
            if cdl.movie_region(path):
                # recorded on a PAL console: run it so unless told otherwise
                steps.append((name, 'region', cdl.movie_region(path), 0))
            steps += [(name, 'play', mask, 1) for mask, _ in frames]
        elif low.startswith(('poke:', 'hold:')):
            a, _, v = low[5:].partition('=')
            steps.append((tok, low[:4], int(a, 16), int(v, 16)))
        elif low == 'release':
            steps.append((tok, 'release', 0, 0))
        elif low == 'eject' or low.startswith('side:'):
            steps.append((tok, 'disk', low, 0))
        elif low.startswith('aim:'):
            if low == 'aim:off':
                steps.append((tok, 'aim', None, None))
            else:
                x, _, y = low[4:].partition(',')
                steps.append((tok, 'aim', int(x), int(y)))
        else:
            name, _, n = low.partition('*')
            mask = 0
            for b in name.split('+'):
                if b not in BUTTONS:
                    sys.exit(f'unknown button {b!r} in {tok!r}')
                mask |= BUTTONS[b]
            steps.append((tok, 'play', mask, int(n or 1)))
    return steps


class Bench:
    fceux_ram = False     # power-on RAM as FCEUX has it (set by --fceux-ram)

    always_genie = ()     # codes applied to every bench (set by --gg)

    port2 = 'pad'         # device in port 2 from power-on (set by --port2)

    def __init__(self, rom_path, state=None, genie=()):
        genie = tuple(Bench.always_genie) + tuple(genie)
        fceux_ram = Bench.fceux_ram
        self.rom = disasm.load_ines(rom_path)
        prg, live = cdl.genie_split(self.rom['prg'], genie, self.rom['mapper'],
            lambda code, addr, value, hits: print(
                f'; genie {code}: ${addr:04x} <- ${value:02x} ' + (
                    '(applied to whichever bank is mapped there)' if hits == 'live'
                    else f'({hits} ROM byte{"s" if hits != 1 else ""} patched)')))
        cdl.POWER_ON_RAM = 'fceux' if fceux_ram else None
        # --region or $ROB_REGION, else (below) a state's region, else the header
        self.region_fixed = bool(cdl.REGION or os.environ.get('ROB_REGION'))
        self.t = cdl.Tracer(bytes(prg), self.rom['chr'], self.rom['mapper'], genie=live,
                            mirror=cdl.header_mirror(self.rom),
                            prg_ram=self.rom.get('prg_ram', 8),
                            submapper=cdl.vrc_submapper(self.rom),
                            region=cdl.region_for(self.rom), disk=self.rom.get('fds'))
        self.t.mirror_v = bool(self.rom['flags6'] & 1)
        cdl.POWER_ON_RAM = None
        # A banked board with a single fixed 32 KB PRG (some MMC1 games) is
        # listed by CPU address like any unbanked game.
        self.big = self.t.banked and len(prg) > 0x8000
        self.history = ''            # how the current state was reached
        self.genie = genie
        # Game Genie codes active at any point since power-on (those the
        # state was made under, and this bench's)
        self.genie_used = tuple(genie)
        if state:
            with open(state, 'rb') as f:
                snap = pickle.load(f)
            if isinstance(snap, dict):
                self.history = snap.get('script', '')
                before = tuple(snap.get('genie', ()))
                if set(before) != set(genie):
                    print(f'; note: {state} was made with Game Genie '
                          f'{" ".join(before) or "(none)"}; this run has '
                          f'{" ".join(genie) or "(none)"}', file=sys.stderr)
                self.genie_used = tuple(dict.fromkeys(before + tuple(genie)))
                snap = snap['snap']
            self.t.restore(snap)
            extra = snap[-1] if isinstance(snap[-1], dict) else {}
            made = extra.get('region', 'ntsc')
            if made != self.t.region:
                if self.region_fixed:
                    print(f'; note: {state} was made with {made.upper()} timing; '
                          f'this run uses {self.t.region.upper()}', file=sys.stderr)
                else:
                    self.t.set_region(made)
        if state is None and Bench.port2 != 'pad':
            self.plug(Bench.port2)
        elif self.t.port2 != 'pad':
            self.plug(self.t.port2)

    def ram(self):
        return bytes(self.t.mem[:0x800])

    def ram_and_wram(self):
        """RAM, and the cartridge's work RAM ($6000-$7FFF) where the board
        has it, as one byte string indexed so that [a] is address a for
        a < $800 and [a - $5800] for a >= $6000 (see span())."""
        m = self.t.mem
        return bytes(m[:0x800]) + (bytes(m[0x6000:0x8000]) if self.t.wram else b'')

    def span(self):
        """(address, index into ram_and_wram()) for every byte it holds."""
        out = [(a, a) for a in range(0x800)]
        if self.t.wram:
            out += [(a, a - 0x5800) for a in range(0x6000, 0x8000)]
        return out

    def play(self, steps, each=None, freeze=()):
        """Run a parsed script. `each(frame_no, token)` is called after
        every frame."""
        t = self.t
        held = dict(freeze)
        n = 0
        for tok, kind, a, b in steps:
            if kind == 'poke':
                t.mem[a] = b
            elif kind == 'hold':
                held[a] = b
            elif kind == 'release':
                held = dict(freeze)
            elif kind == 'disk':
                t.disk(a)
            elif kind == 'aim':
                self.plug('zapper')
                t.aim = None if a is None else (a, b)
            elif kind == 'region':
                if not self.region_fixed and t.region != a:
                    print(f'; {tok}: a {a.upper()} movie, run with {a.upper()} timing',
                          file=sys.stderr)
                    t.set_region(a)
            else:
                if a >> cdl.PP_SHIFT and t.port2 != 'powerpad':
                    self.plug('powerpad')
                elif a & cdl.ZAP_TRIGGER and t.port2 != 'zapper':
                    self.plug('zapper')
                for _ in range(b):
                    for addr, v in held.items():
                        t.mem[addr] = v
                    t.frame(a)
                    n += 1
                    if each:
                        each(n, tok)
        return n

    def plug(self, device):
        """Port 2 device ('pad', 'powerpad', 'zapper'); the Zapper is
        given a way to see the picture."""
        t = self.t
        t.plug(device)
        if device == 'zapper' and t.light_probe is None:
            seen = {}

            def probe(x, y):
                if not t.mask & 0x18:
                    # Rendering off: the screen shows the backdrop colour
                    return (t.vram[0x3f00] & 0x3f) in ZAPPER_LIGHT
                # The picture as drawn so far this frame, once per frame
                if seen.get('frame') != t.frames:
                    seen['frame'] = t.frames
                    seen['img'] = render(t, emphasis=False).convert('RGB')
                img = seen['img']
                w, h = img.size
                return any(img.getpixel((min(w - 1, max(0, x + dx)), min(h - 1, max(0, y + dy)))) in _ZAPPER_RGB
                           for dx in (-2, 0, 2) for dy in (-2, 0, 2))
            t.light_probe = probe

    def save(self, path, script):
        with open(path, 'wb') as f:
            pickle.dump({'snap': self.t.snapshot(),
                         'script': (self.history + ' ' + script).strip(),
                         'genie': list(self.genie_used)}, f)

    def key(self, pc):
        """ROM offset (banked) or CPU address for a code address."""
        t = self.t
        if self.big and pc >= 0x8000:
            return t.slots[(pc >> 13) & 3] + (pc & 0x1fff)
        return pc

    def executed(self):
        t = self.t
        if t.banked:
            t.flush()
            flags = t.rom_code
            base = 0 if self.big else 0x10000 - len(flags)
            return {base + i for i in range(len(flags)) if flags[i]}
        return {0x8000 + i for i in range(0x8000) if t.code[i]}

    def quiet(self):
        """RAM not worth reporting: the stack and the sprite buffer."""
        page = self.t.oam_page & 7
        return lambda a: 0x1a0 <= a < 0x200 or (a >> 8) == page

    def stepping(self, hook):
        """Make the tracer call hook(pc) before every instruction."""
        t = self.t
        orig = t._exec

        def stepped(budget):
            left = budget
            while left > 0:
                pc = t.pc
                if t.nmi:
                    pc = t.mem[0xfffa] | (t.mem[0xfffb] << 8)
                hook(pc)
                left -= 1 - orig(1)
            return left
        t._exec = stepped


# ---------------------------------------------------------------------
# Listing lookups
# ---------------------------------------------------------------------
class ListingIndex:
    def __init__(self, path):
        with open(path) as f:
            self.doc = json.load(f)
        self.banked = self.doc['format'] == 'rob-listing-2'
        self.sections = []           # (bank, rom_off, cpu_base, size, items)
        if self.banked:
            for b in self.doc['banks']:
                self.sections.append((b['bank'], b['rom_offset'],
                                      int(b['addr'], 16), b['bytes'], b['listing']))
        else:
            base = int(self.doc['rom']['base'], 16)
            self.sections.append((None, 0, base, 0x10000 - base,
                                  self.doc['listing']))
        self.ram_names = {int(k, 16): v['name']
                          for k, v in self.doc['labels'].items()
                          if ':' not in k and int(k, 16) < 0x8000}
        # Code labels in key order, to name the routine holding an address.
        # `named` holds only curated names; `keys` every label.
        # A routine is where a JSR lands, or a name an annotator gave;
        # a Game Genie label marks a patched byte, not a routine.
        self.keys, self.names = [], []
        self.ckeys, self.cnames = [], []
        called = set()                # CPU addresses some JSR targets
        for bank, rom_off, cpu, size, items in self.sections:
            for it in items:
                if it['kind'] == 'code' and it.get('op') == 'jsr' and it.get('ref'):
                    called.add(int(it['ref'], 16))
        for bank, rom_off, cpu, size, items in self.sections:
            for it in items:
                if it.get('label') and it['kind'] == 'code':
                    a = int(it['addr'], 16)
                    k = rom_off + a - cpu if self.banked else a
                    self.keys.append(k)
                    self.names.append(it['label'])
                    gg = it['label'].startswith('GG_')
                    if (a in called and not gg) or not (gg or AUTO_NAME.match(it['label'])):
                        self.ckeys.append(k)
                        self.cnames.append(it['label'])

    def routine(self, key, exact=True):
        """Name for a code location: the curated routine it is in if one
        starts within $400 before it, else the nearest label."""
        for keys, names, reach in ((self.ckeys, self.cnames, 0x400),
                                   (self.keys, self.names, 0x300)):
            i = bisect.bisect_right(keys, key) - 1
            if i >= 0 and key - keys[i] <= reach and \
                    (not self.banked or keys[i] >> 13 == key >> 13):
                d = key - keys[i]
                return names[i] + (f'+${d:x}' if d and exact else '')
        return f'+${key:05x}' if self.banked else f'${key:04x}'

    def fmt(self, it, bank):
        tag = f'{bank:02x}:' if bank is not None else ''
        lab = it.get('label', '')
        if it['kind'] == 'code':
            return (f'{tag}{it["addr"]}  {lab:<17s} {it["op"]} {it.get("arg") or ""}'
                    f'{"   ; guess" if it.get("origin") == "guess" else ""}'
                    + ''.join(f'   ; operand byte ${o["addr"]} = {o["name"]}'
                              for o in it.get('operand_labels', ())))
        if it['kind'] == 'pointer':
            arg = it.get('arg') or it.get('target') or f'${it["bytes"]} (null entry)'
            if len(it['bytes']) == 2:               # one byte of a split table
                part = it.get('part')
                if not part and it.get('target'):       # listings made before 'part'
                    b, tg = int(it['bytes'], 16), int(it['target'], 16)
                    part = ('lo' if b in (tg & 0xff, (tg - 1) & 0xff) else
                            'hi' if b in (tg >> 8, ((tg - 1) >> 8) & 0xff) else '?')
                return (f'{tag}{it["addr"]}  {lab:<17s} .byte '
                        f'{"<" if part == "lo" else ">" if part == "hi" else ""}{arg}'
                        f'   ; ${it["bytes"]}, entry {it.get("index")}')
            return f'{tag}{it["addr"]}  {lab:<17s} .word {arg}'
        raw = it['bytes']
        return (f'{tag}{it["addr"]}  {lab:<17s} .byte '
                + ' '.join(raw[i:i + 2] for i in range(0, min(len(raw), 48), 2))
                + (f' … ({len(raw) // 2} bytes)' if len(raw) > 48 else ''))

    def label_at(self, bank, addr):
        for b, rom_off, cpu, size, items in self.sections:
            if b == bank and cpu <= addr < cpu + size:
                for it in items:
                    if int(it['addr'], 16) == addr:
                        return it.get('label')
        return None

    def xref(self, addr, bank=None):
        """References to addr. With a bank, only those whose operand names
        the label at bank:addr (other banks share the CPU address)."""
        want = f'{addr:04x}'
        name = self.label_at(bank, addr) if bank is not None else None
        out = []
        for bank, rom_off, cpu, size, items in self.sections:
            cur, at = '', 0
            near, near_at = '', 0         # the last label of any kind
            for it in items:
                if self.routine_name(it):
                    cur, at = it['label'], int(it['addr'], 16)
                if it.get('label'):
                    near, near_at = it['label'], int(it['addr'], 16)
                arg = it.get('arg') or ''
                bare = re.search(r'\$[0-9a-fA-F]{4}\b', arg) is not None
                if it.get('ref') == want and (
                        name is None or name in arg or bare):
                    line = self.fmt(it, bank)
                    if name is not None and name not in arg:
                        # A banked address the listing could not pin to
                        # one bank (a call from the fixed bank): it may
                        # mean this bank or another mapped at the address.
                        line += '   ; bank not resolved'
                    # A routine name far back is likely not this code's
                    # routine: name it by the nearest label instead.
                    far = not cur or int(it['addr'], 16) - at > 0x200
                    out.append((self.within(near, near_at, it) if far and near
                                else self.within(cur, at, it), line))
        return out

    @staticmethod
    def routine_name(it):
        """A label that names a routine: not an automatic L_ name and not
        a Game Genie patch site (those sit inside routines)."""
        lb = it.get('label')
        return bool(lb) and it['kind'] == 'code' and \
            not AUTO_NAME.match(lb) and not lb.startswith('GG_')

    @staticmethod
    def within(cur, at, it):
        """'Routine+$off': how far into the routine the line is, so a
        far-off nearest name is visible as such."""
        off = int(it['addr'], 16) - at
        return f'{cur}+${off:x}' if cur and off else cur

    def check_bank(self, bank, addr, cmd):
        """Exit with a message when `bank` does not hold `addr`, naming
        the banks that do, instead of printing nothing."""
        if bank is None:
            return
        have = [b for b, _, cpu, size, _ in self.sections
                if b is not None and cpu <= addr < cpu + size]
        if bank not in have:
            where = ', '.join(f'{b:02x}' for b in have) or 'none'
            sys.exit(f'{cmd}: bank {bank:02x} does not hold ${addr:04x} '
                     f'(banks that do: {where})')

    def show(self, bank, addr, n, end=None):
        """Listing lines from addr: n of them, or all up to address `end`."""
        for b, rom_off, cpu, size, items in self.sections:
            if (bank is not None and b != bank) or not cpu <= addr < cpu + size:
                continue
            addrs = [int(it['addr'], 16) for it in items]
            i = max(0, bisect.bisect_right(addrs, addr) - 1)
            j = bisect.bisect_right(addrs, end) if end is not None else i + n
            return [self.fmt(it, b) for it in items[i:j]]
        return []

    def call_args(self, name):
        out = []
        for bank, rom_off, cpu, size, items in self.sections:
            cur, at = '', 0
            for i, it in enumerate(items):
                if self.routine_name(it):
                    cur, at = it['label'], int(it['addr'], 16)
                if it['kind'] == 'code' and it['op'] in ('jsr', 'jmp') \
                        and it.get('arg') == name:
                    loads = {}
                    for prev in reversed(items[max(0, i - 4):i]):
                        if prev['kind'] != 'code':
                            break
                        if prev['op'] in ('lda', 'ldx', 'ldy') and \
                                prev.get('arg', '').startswith('#'):
                            loads.setdefault(prev['op'][2].upper(), prev['arg'])
                    tag = f'{bank:02x}:' if bank is not None else ''
                    out.append((f'{tag}{it["addr"]}', cur,
                                ' '.join(f'{r}={v}' for r, v in sorted(loads.items()))))
        return out


def nm(ix, addr):
    name = ix.ram_names.get(addr) if ix else None
    return f'${addr:04x}' + (f' {name}' if name else '')


# ---------------------------------------------------------------------
# Drawing the screen
# ---------------------------------------------------------------------
NES_PALETTE = [
    (84, 84, 84), (0, 30, 116), (8, 16, 144), (48, 0, 136), (68, 0, 100), (92, 0, 48), (84, 4, 0), (60, 24, 0),
    (32, 42, 0), (8, 58, 0), (0, 64, 0), (0, 60, 0), (0, 50, 60), (0, 0, 0), (0, 0, 0), (0, 0, 0),
    (152, 150, 152), (8, 76, 196), (48, 50, 236), (92, 30, 228), (136, 20, 176), (160, 20, 100), (152, 34, 32), (120, 60, 0),
    (84, 90, 0), (40, 114, 0), (8, 124, 0), (0, 118, 40), (0, 102, 120), (0, 0, 0), (0, 0, 0), (0, 0, 0),
    (236, 238, 236), (76, 154, 236), (120, 124, 236), (176, 98, 236), (228, 84, 236), (236, 88, 180), (236, 106, 100), (212, 136, 32),
    (160, 170, 0), (116, 196, 0), (76, 208, 32), (56, 204, 108), (56, 180, 204), (60, 60, 60), (0, 0, 0), (0, 0, 0),
    (236, 238, 236), (168, 204, 236), (188, 188, 236), (212, 178, 236), (236, 174, 236), (236, 174, 212), (236, 180, 176), (228, 196, 144),
    (204, 210, 120), (180, 222, 120), (168, 226, 144), (152, 226, 180), (160, 214, 228), (160, 162, 160), (0, 0, 0), (0, 0, 0)]


# Colours the Zapper sees as light: those whose red+green+blue reaches
# 300 in FCEUmm's palette, the rule that emulator uses.
ZAPPER_LIGHT = frozenset([0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15]
                         + list(range(0x20, 0x2e)) + list(range(0x30, 0x3e)))
_ZAPPER_RGB = frozenset(NES_PALETTE[i] for i in ZAPPER_LIGHT)


def _chr_reader(t):
    """Function addr -> pattern-table byte, honouring CHR banking."""
    return t.chr_read


def render(t, scroll=True, emphasis=True):
    """The current frame as a PIL image, sprites on top. With `scroll`
    the background is drawn at the last scroll position the game wrote
    this frame; that is right for a full-screen playfield, and shows
    whichever part was set last when the game splits the screen (status
    bars). Without it the nametable PPUCTRL selects is drawn unscrolled.
    `emphasis=False` leaves out PPUMASK's colour emphasis, so every pixel
    is exactly one NES_PALETTE colour (the Zapper probe needs that)."""
    from PIL import Image
    rd = _chr_reader(t)
    v = t.vram
    if getattr(t, 'rom_nt', False):          # its CHR ROM can be a nametable: see nt_page
        v = bytes(v) + bytes(t.chr)
    cache = {}
    # Banks change mid-frame on boards with raster splits: draw each tile
    # row and each sprite with the banks in effect at its scanline.
    log = getattr(t, 'bank_log', None) or [(0, tuple(t.mreg))]
    end_regs = list(t.mreg)

    def regs_at(line):
        regs = log[0][1]
        for ln, r in log:
            if ln > line:
                break
            regs = r
        return regs

    def tile(base, n, line=0, regs=None, ctx=None):
        regs = regs or regs_at(line)
        k = (base, n, regs, ctx)
        if k not in cache:
            t.mreg[:] = regs
            t.chr_ctx = ctx
            rows = []
            for y in range(8):
                lo, hi = rd(base + n * 16 + y), rd(base + n * 16 + y + 8)
                rows.append([((lo >> (7 - x)) & 1) | (((hi >> (7 - x)) & 1) << 1)
                             for x in range(8)])
            t.mreg[:] = end_regs
            t.chr_ctx = None
            cache[k] = rows
        return cache[k]

    # MMC2 switches CHR banks by itself while the picture is drawn: each
    # 4 KB half has a latch that the PPU flips by fetching the pattern of
    # tile $FD or $FE (for the $0000 half only row 0's fetch, $0FD8/$0FE8,
    # does it; for $1000 any row). The tile that flips it is still drawn
    # with the old bank. We replay the fetches in drawing order, each
    # scanline's background tiles left to right and then the sprites for
    # the next line, and run the frame twice: the latches at the top of a
    # frame are wherever the previous frame left them.
    # MMC4's $0000 latch takes any row, as the $1000 one does
    # (https://www.nesdev.org/wiki/MMC4).
    mmc2 = t.mapper in cdl.CHR_LATCH and t.banked
    any_row = t.mapper == cdl.MMC4
    latch = list(regs_at(0)[6:8]) if mmc2 else None

    def latched(line):
        r = regs_at(line)
        return r[:6] + tuple(latch) + r[8:]

    def fetched(addr, n, row):
        if n in (0xfd, 0xfe) and (addr or row == 0 or any_row):
            latch[addr >> 12] = n - 0xfd
    tall = bool(t.ctrl & 0x20)
    sp = 0x1000 if t.ctrl & 8 else 0
    spr_regs = {}                            # (sprite, line) -> MMC2 registers

    def sprite_fetches(y):
        """MMC2: the PPU fetches the sprites of line y + 1 at the end of
        line y (the first eight in OAM order that are on it)."""
        rows = 16 if tall else 8
        found = 0
        for s in range(64):
            sy, n, attr = t.oam[s * 4:s * 4 + 3]
            r = y - sy
            if sy >= 0xef or not 0 <= r < rows:
                continue
            spr_regs[(s, y + 1)] = latched(y + 1)
            if attr & 0x80:
                r = rows - 1 - r
            if tall:
                fetched(0x1000 if n & 1 else 0, (n & 0xfe) + (r >> 3), r & 7)
            else:
                fetched(sp, n, r)
            found += 1
            if found == 8:
                break
    img = Image.new('RGB', (256, 240))
    p = img.load()
    solid = bytearray(256 * 240)             # background colour index, 0 clear
    vert = getattr(t, 'mirror_v', None)      # header: vertical mirroring?
    # The board's mirroring register, where it has one, overrides the
    # header (games set it, and some headers say otherwise).
    reg_vert = t._reg_vertical() if hasattr(t, '_reg_vertical') else None
    if reg_vert is not None:
        vert = reg_vert
    mirror_known = reg_vert is not None or getattr(t, 'mirror', None) in ('v', 'h')
    ext = False
    if mmc2:
        vert = not t.mreg[5] & 1             # $f000
    elif t.mapper == cdl.MMC5 and t.banked:
        vert = (t.mreg[cdl._M5_NTMAP] & 0x0c) == 0x04   # $2400 on the 2nd table
        # (ExRAM or fill-mode nametables and the vertical split are not drawn.)
        ext = t.mreg[cdl._M5_EXMODE] == 1 and bool(t.chr)
        ext_hi = t.mreg[cdl._M5_CHRHI] << 6

    def ext_tile(off):
        if off not in cache:
            ch = t.chr
            cache[off] = [[((ch[(off + y) % len(ch)] >> (7 - x)) & 1)
                           | (((ch[(off + y + 8) % len(ch)] >> (7 - x)) & 1) << 1)
                           for x in range(8)] for y in range(8)]
        return cache[off]

    # Both tables of a mirrored pair written while the tracer kept them
    # apart: they are one physical table, holding each byte's latest write.
    # Not on single-screen boards: their writes were folded onto the page
    # set at the time, so the tables kept are already the physical ones.
    seq = getattr(t, 'nt_seq', None)
    merged = None
    if seq is not None and any(seq) and not getattr(t, 'nt_active', False) \
            and not getattr(t, 'one_screen', False):
        v = bytearray(v)                     # a copy: the merge is drawn only
        done = {}
        def merged(a, b):
            if (a, b) not in done:
                ba, bb = 0x2000 + 0x400 * a, 0x2000 + 0x400 * b
                for i in range(0x400):
                    if seq[bb - 0x2000 + i] > seq[ba - 0x2000 + i]:
                        v[ba + i] = v[bb + i]
                done[(a, b)] = ba
            return done[(a, b)]

    def table(k):
        """Where logical nametable k lives: itself if the game wrote it,
        else its mirror (the tracer keeps the four tables unfolded). With
        the mirroring known, only the mirrored twin can stand in: a table
        neither of the pair holds anything in is blank."""
        if vert is not None and mirror_known:
            twin = k ^ 2 if vert else k ^ 1
            held = [j for j in (k, twin) if any(v[0x2000 + 0x400 * j:0x23c0 + 0x400 * j])]
            if len(held) == 2 and merged is not None:
                return merged(min(k, twin), max(k, twin))
            for j in held:
                return 0x2000 + 0x400 * j
            return 0x2000 + 0x400 * k
        order = [k, k ^ 2, k ^ 1] if vert else [k, k ^ 1, k ^ 2]
        for j in order + [0]:
            base = 0x2000 + 0x400 * j
            if any(v[base:base + 0x3c0]):
                return base
        return 0x2000
    bases = {k: table(k) for k in range(4)}
    if mmc2:
        # The board's register says how the tables mirror, so a mirrored
        # pair is one table: prefer the one the game is using (the lower
        # of the pair) over leftovers in its twin from an earlier screen.
        # It matters for the latches: the 33rd tile a line fetches comes
        # from the next table along.
        for k in range(4):
            canon = 0x2000 + 0x400 * (k & (1 if vert else 2))
            if any(v[canon:canon + 0x3c0]):
                bases[k] = canon
    # Once the game has switched mirroring the tracer keeps each physical
    # table in place ($2000/$2400): map the logical tables onto them.
    # The mirroring can change mid-frame (a cockpit or status bar), so
    # this is worked out per line from the registers in effect.
    def bases_at(y):
        if not getattr(t, 'nt_active', False):
            return bases
        r = regs_at(y)
        out = list(bases)
        for k in range(4):
            pg = t.nt_page(k, r)
            if pg is not None:
                out[k] = 0x2000 + 0x400 * pg
        return out
    line_bases = {}
    # The scroll at each scanline: from the top of the frame, then each
    # change the game made while the picture was drawn (raster splits).
    if scroll:
        slog = getattr(t, 'scroll_log', None) or \
            [(0, t.scx, t.scy, t.sc_nt, t.ctrl)]
    else:
        slog = [(0, 0, 0, t.ctrl & 3, t.ctrl)]
    # Single-screen boards (AxROM, MMC1's one-screen modes) show one
    # physical table, and may switch it mid-frame (status bars).
    one = getattr(t, 'one_screen', False)
    page = [t.one_screen_page(regs_at(y)) if one else None for y in range(240)]

    # A game may turn the background or sprites off for some lines (to
    # hide a mirroring or bank switch); those lines show the backdrop.
    # A frame drawn with rendering off throughout is still shown (both
    # layers); one that turns off only the sprites or only the background
    # shows the other. Bits 1 and 2 clear blank the leftmost 8 pixels of
    # the background and of the sprites.
    mlog = getattr(t, 'mask_log', None) or []
    if len(mlog) > 1:
        shown = []
        m = mlog[0][1]
        k = 1
        for y in range(240):
            while k < len(mlog) and mlog[k][0] <= y:
                m = mlog[k][1]
                k += 1
            shown.append(m)
    else:
        m = mlog[0][1] if mlog else t.mask
        shown = [m if m & 0x18 else 0x1e] * 240

    # PPUCTRL at each line (sprite size and pattern table): a split may
    # switch them, so sprites above it use the value in force there.
    ctrl_y = []
    clog = [(e[0] + 1, e[4]) for e in slog]
    if len(slog) > 1 and getattr(t, 'ctrl_log', None):
        clog = t.ctrl_log
    cur, k = clog[0][1], 1
    for y in range(240):
        while k < len(clog) and clog[k][0] <= y:
            cur = clog[k][1]
            k += 1
        ctrl_y.append(cur)

    # The palette for each line: the one in VRAM, or, when the game changed
    # it while the picture was drawn, the one in force at that line.
    plog = getattr(t, 'pal_log', None) or []
    if len(plog) > 1:
        pal_y = []
        cur = plog[0][1]
        k = 1
        for y in range(240):
            while k < len(plog) and plog[k][0] <= y:
                cur = plog[k][1]
                k += 1
            pal_y.append(cur)
    else:
        whole = bytes(v[0x3f00:0x3f20])
        pal_y = [whole] * 240

    # PPUMASK's greyscale bit and colour emphasis, line by line: greyscale
    # keeps only the grey column of each colour; emphasis darkens the
    # other two channels (to about 3/4 each, as on an NTSC set).
    m_y = [mlog[0][1] if mlog else t.mask] * 240
    if len(mlog) > 1:
        m_y = shown
    for y in range(240):
        if m_y[y] & 1:
            pal_y[y] = bytes(c & 0x30 for c in pal_y[y])

    def background(draw):
        # A vertical scroll of 240-255 starts in rows 30 and 31, where the
        # PPU draws the attribute bytes as tiles, and then wraps to the top
        # of the same table: kept as a negative line number until it does.
        _, ox, wy0, k0, _ = slog[0]
        if wy0 >= 240:
            wy0 -= 256
        nxt = 1
        for y in range(240):
            while nxt < len(slog) and slog[nxt][0] < y:
                ln, x, yy, k, _ = slog[nxt]
                ox = x
                if yy is None:                 # X only: keep the vertical table bit
                    k0 = (k0 & 2) | (k & 1)
                else:
                    wy0, k0 = (yy if yy < 240 else yy - 256) - (ln + 1), k
                nxt += 1
            bg = 0x1000 if ctrl_y[y] & 0x10 else 0
            if y not in line_bases:
                line_bases[y] = bases_at(y)
            lb = line_bases[y]
            wy = wy0 + y
            if wy < 0:
                ky, ty, fy = 0, (wy + 256) // 8, wy & 7
            else:
                ky = (wy // 240) & 1
                ty, fy = (wy % 240) // 8, (wy % 240) & 7
            # The PPU fetches 33 tiles a line whatever the fine X scroll;
            # the 33rd matters only for MMC2's latches.
            for sx in range(-(ox & 7), 256 if not mmc2 else 264 - (ox & 7), 8):
                wx = ox + sx
                tx = (wx % 256) // 8
                nt = lb[k0 ^ ((wx // 256) & 1) ^ (ky << 1)] if page[y] is None \
                    else 0x2000 + 0x400 * page[y]
                n = v[nt + ty * 32 + tx]
                if mmc2:
                    regs = latched(y)
                    fetched(bg, n, fy)
                    if not draw or sx >= 256:
                        continue
                else:
                    regs = None
                if ext:
                    # MMC5 extended attributes: the ExRAM byte at the
                    # tile's nametable position gives its palette (bits
                    # 6-7) and its 4 KB CHR bank (bits 0-5, over $5130).
                    e = t.mem[0x5c00 + ty * 32 + tx]
                    pal = e >> 6
                    row = ext_tile(((ext_hi | (e & 0x3f)) << 12) + n * 16)[fy]
                else:
                    at = v[nt + 0x3c0 + (ty // 4) * 8 + tx // 4]
                    pal = (at >> (((ty & 2) << 1) | (tx & 2))) & 3
                    row = tile(bg, n, y, regs, 'bg')[fy]
                bg_from = 256 if not shown[y] & 0x08 else 0 if shown[y] & 0x02 else 8
                for x in range(8):
                    if 0 <= sx + x < 256:
                        c = row[x] if sx + x >= bg_from else 0
                        solid[y * 256 + sx + x] = c
                        p[sx + x, y] = NES_PALETTE[
                            pal_y[y][pal * 4 + c if c else 0] & 63]
            if mmc2:
                sprite_fetches(y)
    if mmc2:
        background(False)                    # settle the latches
    background(True)
    # The first sprite in OAM order with an opaque pixel gets the spot, even
    # when its attribute puts it behind the background and the background
    # then covers it (games mask other sprites that way).
    taken = bytearray(256 * 240)
    # Sprite memory copied again while the picture was drawn: each copy
    # supplies the sprites of the lines from where it was made to the next.
    olog = [e for e in getattr(t, 'oam_log', None) or [] if e[0] < 240]
    if len(olog) > 1:
        bands = [(ln, olog[k + 1][0] if k + 1 < len(olog) else 240, o)
                 for k, (ln, o) in enumerate(olog)]
    else:
        bands = [(0, 240, t.oam)]
    for s, (lo, hi, oam) in ((s, b) for b in bands for s in range(64)):
        y, n, attr, x = oam[s * 4:s * 4 + 4]
        if y >= 0xef:
            continue
        c0 = ctrl_y[min(y + 1, 239)]
        tall = bool(c0 & 0x20)
        sp = 0x1000 if c0 & 8 else 0
        rows = 16 if tall else 8
        for yy in range(rows):
            sy = rows - 1 - yy if attr & 0x80 else yy
            regs = spr_regs.get((s, y + 1 + yy))
            if y + 1 + yy < 240 and not tall:
                sp = 0x1000 if ctrl_y[y + 1 + yy] & 8 else 0
            if tall:
                px = tile(0x1000 if n & 1 else 0, (n & 0xfe) + (sy >> 3), y + 1 + yy,
                          regs, 'spr')
            else:
                px = tile(sp, n, y + 1 + yy, regs, 'spr')
            for xx in range(8):
                c = px[sy & 7][7 - xx if attr & 0x40 else xx]
                if c and x + xx < 256 and lo <= y + 1 + yy < hi and shown[y + 1 + yy] & 0x10 \
                        and (x + xx >= 8 or shown[y + 1 + yy] & 0x04):
                    at = (y + 1 + yy) * 256 + x + xx
                    if taken[at]:
                        continue
                    taken[at] = 1
                    if attr & 0x20 and solid[at]:
                        continue
                    p[x + xx, y + 1 + yy] = NES_PALETTE[
                        pal_y[y + 1 + yy][0x10 + (attr & 3) * 4 + c] & 63]
    for y in range(240):
        e = m_y[y] >> 5 if emphasis else 0
        if e and getattr(t, 'region', 'ntsc') == 'pal':
            e = (e & 4) | (e & 1) << 1 | (e & 2) >> 1   # bits 5/6 are green/red on PAL
        if e:
            keep = (e & 1, e & 2, e & 4)       # red, green, blue emphasised
            dim = [1.0 if k or e == 7 else 0.75 for k in keep]
            if e == 7:
                dim = [0.75, 0.75, 0.75]
            for x in range(256):
                r, g, b = p[x, y]
                p[x, y] = (int(r * dim[0]), int(g * dim[1]), int(b * dim[2]))
    return img


def cmd_view(args, ix):
    from PIL import Image
    b = Bench(args.rom, args.state)
    shots = []
    if args.every:
        b.play(parse_script(args.script or ''),
               each=lambda n, tok: shots.append((n, render(b.t, not args.no_scroll)))
               if n % args.every == 0 else None)
    else:
        b.play(parse_script(args.script or ''))
    if not shots:
        shots = [(b.t.frames, render(b.t, not args.no_scroll))]
    note = ''
    if len(shots) > 48:                  # one sheet: thin evenly, keep the last
        n = len(shots)
        note = (f' ({n} captured at --every {args.every}; the sheet holds 48, '
                f'so 48 evenly spaced ones are shown: raise --every or split '
                f'the script to see them all)')
        shots = [shots[round(i * (n - 1) / 47)] for i in range(48)]
    cols = min(len(shots), 6)
    rows = (len(shots) + cols - 1) // cols
    scale = 2 if len(shots) == 1 else 1
    # Cells are separated by a GAP-pixel band (so a picture that continues
    # across a cell edge is not read as one shifted image).
    gap = 4 if len(shots) > 1 else 0
    sheet = Image.new('RGB', (cols * (256 + gap) - gap, rows * (240 + gap) - gap),
                      (255, 0, 255))
    for i, (_n, img) in enumerate(shots):
        sheet.paste(img, ((i % cols) * (256 + gap), (i // cols) * (240 + gap)))
    # Cells past the last frame: a grey cross on dark grey, so they are not
    # read as black (blanked) frames.
    if len(shots) % cols:
        from PIL import ImageDraw
        d = ImageDraw.Draw(sheet)
        for i in range(len(shots), rows * cols):
            x, y = (i % cols) * (256 + gap), (i // cols) * (240 + gap)
            d.rectangle([x, y, x + 255, y + 239], fill=(48, 48, 48))
            d.line([x, y, x + 255, y + 239], fill=(96, 96, 96), width=3)
            d.line([x, y + 239, x + 255, y], fill=(96, 96, 96), width=3)
    if scale > 1:
        sheet = sheet.resize((sheet.width * scale, sheet.height * scale), Image.NEAREST)
    sheet.save(args.out)
    print(f'wrote {args.out}: {len(shots)} frame(s)'
          + (f' at script frames {[n for n, _ in shots]}' if len(shots) > 1 else '')
          + f'; ppuctrl=${b.t.ctrl:02x} ppumask=${b.t.mask:02x}'
          + ('' if args.no_scroll else f' scroll={b.t.scx},{b.t.scy} table {b.t.sc_nt}')
          + note)


# ---------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------
def shape(vals):
    """Describe how a byte moved over a run of frames."""
    d = [(b - a) & 0xff for a, b in zip(vals, vals[1:])]
    moves = [x for x in d if x]
    if not moves:
        return 'steady'
    ups = sum(1 for x in moves if x < 0x80)
    kinds = 'up' if ups == len(moves) else 'down' if ups == 0 else 'both ways'
    steps = sorted({x if x < 0x80 else x - 256 for x in moves})
    every = len(d) / len(moves)
    return (f'{kinds}, {len(moves)} changes (about every {every:.1f} frames), '
            f'steps {steps[:4]}{"…" if len(steps) > 4 else ""}, '
            f'{len(set(vals))} distinct values')


def cmd_run(args, ix):
    b = Bench(args.rom, args.state)
    n = b.play(parse_script(args.script))
    t = b.t
    print(f'ran {n} frames; pc=${t.pc:04x} ppuctrl=${t.ctrl:02x} ppumask=${t.mask:02x}'
          + (f' banks={[(s >> 13) // banked.native_units(t.mapper) for s in t.slots]}'
             if t.banked else ''))
    print(f'opcodes executed: {len(b.executed())}; '
          f'non-zero RAM bytes: {sum(1 for x in b.ram() if x)}')
    if args.save:
        b.save(args.save, args.script)
        print(f'saved state to {args.save}')


def cmd_changes(args, ix):
    b = Bench(args.rom, args.state)
    skip = b.quiet()
    noise = set()
    if args.noise:
        nb = Bench(args.rom, args.state)
        h = [nb.ram_and_wram()]
        nb.play(parse_script(args.noise), each=lambda n, tok: h.append(nb.ram_and_wram()))
        noise = {a for a, i in nb.span() if len({r[i] for r in h}) > 1}
    if args.ignore:
        with open(args.ignore) as f:
            noise |= {int(x, 16) for x in f.read().split()}
    hist = [b.ram_and_wram()]
    marks = []
    b.play(parse_script(args.script),
           each=lambda n, tok: (hist.append(b.ram_and_wram()), marks.append(tok)))
    span = b.span()
    skip = b.quiet()
    i = 0
    while i < len(marks):
        j = i
        while j < len(marks) and marks[j] == marks[i]:
            j += 1
        rows = []
        for a, k in span:
            if a in noise or skip(a):
                continue
            vals = [h[k] for h in hist[i:j + 1]]
            if len(set(vals)) > 1:
                rows.append((a, vals))
        print(f'== {marks[i]} (frames {i + 1}-{j}): {len(rows)} bytes changed')
        if args.verbose:
            for a, vals in rows[:args.limit]:
                print(f'  {nm(ix, a):<28s} ${vals[0]:02x} -> ${vals[-1]:02x}  {shape(vals)}')
            if len(rows) > args.limit:
                print(f'  … {len(rows) - args.limit} more (raise --limit)')
        else:
            print(' '.join(
                f'{(ix.ram_names.get(a) + "@") if ix and a in ix.ram_names else ""}'
                f'{a:03x}:{v[0]:02x}>{v[-1]:02x}({len(set(v))})' for a, v in rows))
        i = j
    print('(stack page and sprite buffer page left out; cartridge RAM at $6000-$7FFF included where the board has it'
          + (f'; {len(noise)} noisy bytes left out' if noise else '') + ')')


def parse_addrs(specs, ix=None):
    """Hex addresses, each a single one or a range A-B (inclusive), or a
    RAM label name from the listing."""
    out = []
    by_name = {n: a for a, n in ix.ram_names.items()} if ix else {}
    for spec in specs:
        if spec in by_name:
            out.append(by_name[spec])
            continue
        if not re.fullmatch(r'\$?[0-9a-fA-F]+(-\$?[0-9a-fA-F]+)?', spec):
            sys.exit(f'{spec!r} is not a hex address, a range or a RAM label'
                     + ('' if ix else ' (give --listing to use label names)'))
        lo, _, hi = spec.partition('-')
        lo = int(lo.lstrip('$'), 16)
        hi = int(hi.lstrip('$'), 16) if hi else lo
        out.extend(range(lo, hi + 1))
    return out


def cmd_watch(args, ix):
    addrs = parse_addrs(args.addrs, ix)
    b = Bench(args.rom, args.state)
    print('frame  step            ' + ' '.join(f'{a:04x}' for a in addrs))
    last = [None]
    # --every N samples every N frames (default 10); with --on-change only
    # the samples where a watched byte differs from the previous sample print.
    every = args.every if args.every is not None else (1 if args.on_change else 10)
    printed = [None]

    def each(n, tok):
        last.append((n, tok))
        if n % every:
            return
        vals = [b.t.mem[a] for a in addrs]
        if not args.on_change or vals != last[0]:
            print(f'{n:5d}  {tok:<15s} ' + ' '.join(f'  {v:02x}' for v in vals))
            printed[0] = n
        last[0] = vals
    b.play(parse_script(args.script), each=each)
    if len(last) > 1 and printed[0] != last[-1][0]:
        last[0] = [b.t.mem[a] for a in addrs]
        n, tok = last[-1]
        print(f'{n:5d}  {tok:<15s} ' + ' '.join(f'  {v:02x}' for v in last[0]) + '  (end)')


_READS = {'lda', 'ldx', 'ldy', 'cmp', 'cpx', 'cpy', 'and', 'ora', 'eor',
          'adc', 'sbc', 'bit'}
_WRITES = {'sta', 'stx', 'sty'}
_RMW = {'inc', 'dec', 'asl', 'lsr', 'rol', 'ror'}


def cmd_who(args, ix):
    watch = set(parse_addrs(args.addrs, ix))
    b = Bench(args.rom, args.state)
    t = b.t
    mem = t.mem
    hits = {}                       # (addr, 'r'|'w', key) -> [count, pc, last value]

    def hook(pc):
        info = disasm.OPCODES.get(mem[pc])
        if info is None:
            return
        mnem, mode = info
        if mode in ('imp', 'acc', 'imm', 'rel'):
            return
        lo = mem[(pc + 1) & 0xffff]
        if mode == 'zp':
            ea = lo
        elif mode == 'zpx':
            ea = (lo + t.x) & 0xff
        elif mode == 'zpy':
            ea = (lo + t.y) & 0xff
        elif mode in ('abs', 'abx', 'aby'):
            ea = lo | (mem[(pc + 2) & 0xffff] << 8)
            ea = (ea + (t.x if mode == 'abx' else t.y if mode == 'aby' else 0)) & 0xffff
        elif mode in ('iny', 'inx'):
            z = lo if mode == 'iny' else (lo + t.x) & 0xff
            for p in (z, (z + 1) & 0xff):          # the pointer itself is read
                if p in watch:
                    h = hits.setdefault((p, 'r', b.key(pc)), [0, pc, 0])
                    h[0] += 1
            ea = mem[z] | (mem[(z + 1) & 0xff] << 8)
            if mode == 'iny':
                ea = (ea + t.y) & 0xffff
        else:
            return
        if ea < 0x2000:
            ea &= 0x7ff
        if ea not in watch:
            return
        kinds = ('r' if mnem in _READS else 'w' if mnem in _WRITES
                 else 'rw' if mnem in _RMW else '')
        val = t.a if mnem == 'sta' else t.x if mnem == 'stx' else \
            t.y if mnem == 'sty' else (mem[ea] + 1) & 0xff if mnem == 'inc' \
            else (mem[ea] - 1) & 0xff if mnem == 'dec' else mem[ea]
        for k in kinds:
            h = hits.setdefault((ea, k, b.key(pc)), [0, pc, 0])
            h[0] += 1
            h[2] = val
    b.stepping(hook)
    n = b.play(parse_script(args.script))
    print(f'{n} frames')
    for addr in sorted(watch):
        for k, word in (('w', 'written by'), ('r', 'read by')):
            rows = sorted(((c, key, pc, v) for (a, kk, key), (c, pc, v) in hits.items()
                           if a == addr and kk == k), reverse=True)
            print(f'{nm(ix, addr)} {word}: ' + ('nothing' if not rows else ''))
            for c, key, pc, v in rows[:args.limit]:
                where = ix.routine(key) if ix else ''
                bank = (f'{(key >> 13) // banked.native_units(t.mapper):02x}:'
                        if b.big and pc >= 0x8000 else '')
                mnem = disasm.OPCODES[mem[pc]][0] if b.key(pc) == key else '?'
                print(f'  {bank}{pc:04x} {where:<28s} {c:6d} times'
                      + (f', last value ${v:02x}' if k == 'w' else ''))


def cmd_calls(args, ix):
    b = Bench(args.rom, args.state)
    steps = parse_script(args.script)
    t = b.t
    mem = t.mem
    b.play(steps[:-1] if len(steps) > 1 else [])
    last = steps[-1]
    if last[1] == 'play' and last[3] > 1:
        b.play([(last[0], 'play', last[2], last[3] - 1)])
        last = (last[0], 'play', last[2], 1)
    events = []                      # (depth, key)
    depth = [0]

    def hook(pc):
        op = mem[pc]
        if op == 0x20:
            tgt = mem[(pc + 1) & 0xffff] | (mem[(pc + 2) & 0xffff] << 8)
            depth[0] += 1
            events.append((depth[0], tgt, b.key(tgt)))   # bank as mapped now
        elif op in (0x60, 0x40):
            depth[0] = max(0, depth[0] - 1)
    b.stepping(hook)
    # Resolve names while the banks are still as they were at call time.
    named = []
    orig_hook_events = events

    def name_now():
        while len(named) < len(events):
            d, tgt, key = events[len(named)]
            nm_ = ix.routine(key, exact=False) if ix else f'${tgt:04x}'
            if nm_.startswith('+$'):          # no label near: bank:address
                nm_ = f'{(key >> 13) // banked.native_units(t.mapper):02x}:{tgt:04x}'
            named.append((d, nm_))
    b.play([last], each=lambda n, tok: name_now())
    name_now()
    # A call through a RAM or fixed-bank trampoline that switches banks
    # after the jsr is still named by the bank mapped at the jsr.
    print(f'calls in the last frame ({len(named)} jsr; each named by the '
          f'bank mapped when it was made):')
    out = []
    for d, name in named:
        line = '  ' * min(d, 12) + name
        if out and out[-1][0] == line:
            out[-1][1] += 1
        else:
            out.append([line, 1])
    for line, c in out[:args.limit * 4]:
        print(line + (f'  x{c}' if c > 1 else ''))
    if len(out) > args.limit * 4:
        print(f'… {len(out) - args.limit * 4} more lines (raise --limit)')


def report_pair(ix, a, b, name_a, name_b, limit):
    skip = a.quiet()
    ma, mb = a.t.mem, b.t.mem
    span = list(range(0x800)) + list(range(0x6000, 0x8000))    # RAM and cartridge RAM
    rows = [x for x in span if ma[x] != mb[x] and not skip(x)]
    # Named bytes first and never cut off: they are the ones being asked about.
    named = [x for x in rows if ix and ix.ram_names.get(x)]
    # A byte a little past a named one is probably in that label's block
    # (a table or grid named at its start): list those next, as Name+$n.
    keys = sorted(ix.ram_names) if ix else []

    def owner(x):
        i = bisect.bisect_right(keys, x) - 1
        if i >= 0 and x != keys[i] and (x >> 8) == (keys[i] >> 8):
            return f'{ix.ram_names[keys[i]]}+${x - keys[i]:x}'
        return None
    taken = set(named)
    inside = [x for x in rows if x not in taken and owner(x)]
    plain = [x for x in rows if x not in taken and x not in set(inside)]
    print(f'RAM that differs at the end: {len(rows)} bytes, {len(named)} of them named, '
          f'{len(inside)} just past a name (stack and sprite buffer not shown)')
    for x in named:
        print(f'  {nm(ix, x):<28s} {name_a}=${ma[x]:02x}  {name_b}=${mb[x]:02x}')
    rest = inside + plain
    for x in rest[:limit]:
        label = f'${x:04x} ({owner(x)})' if x in inside else f'${x:04x}'
        print(f'  {label:<28s} {name_a}=${ma[x]:02x}  {name_b}=${mb[x]:02x}')
    plain = rest
    if len(plain) > limit:
        print(f'  … {len(plain) - limit} more unnamed (raise --limit to see them)')
    ea, eb = a.executed(), b.executed()
    for label, only in ((name_a, ea - eb), (name_b, eb - ea)):
        if ix:
            groups = {}
            for k in sorted(only):
                r = ix.routine(k, exact=False)
                groups[r] = groups.get(r, 0) + 1
            top = sorted(groups.items(), key=lambda kv: -kv[1])[:limit]
            print(f'code only {label} ran: {len(only)} opcodes in '
                  f'{len(groups)} routines')
            for r, n in top:
                print(f'  {r:<28s} {n} opcodes')
        else:
            print(f'code only {label} ran: {len(only)} opcodes '
                  f'(pass --listing to name the routines)')


def cmd_diff(args, ix):
    """Compare RAM after two scripts from the same start, or between two
    save states: either argument may be a .state file, which is loaded
    and compared as it is."""
    def side(arg):
        if arg.endswith('.state') and os.path.exists(arg):
            return Bench(args.rom, arg)
        bench = Bench(args.rom, args.state)
        bench.play(parse_script(arg))
        return bench
    report_pair(ix, side(args.script), side(args.script_b), 'A', 'B', args.limit)


def cmd_freeze(args, ix):
    freeze = []
    for spec in args.pairs:
        a, _, v = spec.partition('=')
        freeze.append((int(a, 16), int(v, 16)))
    a = Bench(args.rom, args.state)
    b = Bench(args.rom, args.state)
    a.play(parse_script(args.script))
    b.play(parse_script(args.script), freeze=freeze)
    report_pair(ix, a, b, 'normal', 'frozen', args.limit)


def cmd_genie(args, ix):
    a = Bench(args.rom, args.state)
    b = Bench(args.rom, args.state, genie=args.codes)
    a.play(parse_script(args.script))
    try:
        b.play(parse_script(args.script))
    except cdl.EmuError as e:
        # A code that leaves an undocumented opcode: report what there is.
        print(f'; the patched run stopped: {e}')
    report_pair(ix, a, b, 'normal', 'patched', args.limit)


def cmd_sprites(args, ix):
    b = Bench(args.rom, args.state)
    oam_hist, ram_hist = [], []
    b.play(parse_script(args.script),
           each=lambda n, tok: (oam_hist.append(bytes(b.t.oam)),
                                ram_hist.append(b.ram())))
    oam = b.t.oam
    print('OAM at the end (sprites on screen):')
    shown = 0
    for i in range(64):
        y, tile, attr, x = oam[i * 4:i * 4 + 4]
        if y < 0xef and shown < 24:
            print(f'  #{i:02d} x={x:3d} y={y:3d} tile=${tile:02x} attr=${attr:02x}')
            shown += 1
    # Engines shuffle OAM order to flicker, so match against the set of
    # sprite coordinates each frame rather than against one OAM slot.
    skip = b.quiet()
    print('RAM bytes that stayed a fixed distance from some sprite '
          'coordinate on every frame:')
    found = 0
    for comp, name in ((3, 'x'), (0, 'y')):
        sets = [{o[i * 4 + comp] for i in range(64) if o[i * 4] < 0xef}
                for o in oam_hist]
        for a in range(0x800):
            if skip(a):
                continue
            rs = [r[a] for r in ram_hist]
            if len(set(rs)) < 6:
                continue
            for lag in (0, 1):
                pairs = list(zip(sets[lag:], rs[:len(rs) - lag]))
                best = None
                for d in range(-16, 17):
                    if all((r + d) & 0xff in s for s, r in pairs if s):
                        best = d if best is None or abs(d) < abs(best) else best
                if best is not None:
                    print(f'  a sprite {name} = {nm(ix, a)} {best:+d}'
                          f'{" (one frame later)" if lag else ""}; '
                          f'{len(set(rs))} distinct values')
                    found += 1
                    break
    if not found:
        print('  none (use a script in which something moves steadily)')


def cmd_find(args, ix):
    vals = {int(x, 16) for x in args.values}
    b = Bench(args.rom, args.state)
    b.play(parse_script(args.script))
    ram = b.ram()
    skip = b.quiet()
    hits = {a for a in range(0x800) if ram[a] in vals and not skip(a)}
    if args.keep and os.path.exists(args.keep):
        with open(args.keep) as f:
            hits &= {int(x, 16) for x in f.read().split()}
    if args.keep:
        with open(args.keep, 'w') as f:
            f.write(' '.join(f'{a:04x}' for a in sorted(hits)))
    print(f'{len(hits)} candidate bytes'
          + (f' (kept in {args.keep})' if args.keep else ''))
    for a in sorted(hits)[:args.limit]:
        print(f'  {nm(ix, a)} = ${ram[a]:02x}')


def cmd_dump(args, ix):
    b = Bench(args.rom, args.state)
    b.play(parse_script(args.script or ''))
    lo, _, hi = args.range.partition('-')
    lo, hi = int(lo, 16) & ~15, int(hi, 16)
    for a in range(lo, hi + 1, 16):
        print(f'{a:04x}  ' + ' '.join(f'{b.t.mem[a + i]:02x}' for i in range(16)))


def cmd_cover(args, ix):
    """Add what a scripted run executes to the execution log."""
    import hashlib
    b = Bench(args.rom, args.state)
    rom = b.rom
    big = len(rom['prg']) > 0x8000
    prg = rom['prg'] if big else rom['prg'] * (0x8000 // len(rom['prg']))
    path = args.cdl or cdl.cdl_path_for(args.rom)
    log = cdl.CDL.load(path, prg) if os.path.exists(path) else cdl.CDL(prg, banked=big)
    log.rom_md5 = hashlib.md5(rom['prg']).hexdigest()
    before = (sum(log.code), sum(log.data), len(log.indirect))
    n = b.play(parse_script(args.script))
    b.t.frames = n            # only this run's frames count towards the log
    log.absorb(b.t)
    log.runs.append({'name': 'script: ' + (b.history + ' ' + args.script).strip()[:300],
                     'frames': n, 'genie': list(b.genie_used)})
    log.save(path)
    after = (sum(log.code), sum(log.data), len(log.indirect))
    # New dispatch targets and data reads can prove far more code than the
    # new opcode count suggests once the listing is regenerated.
    print(f'{path}: +{after[0] - before[0]} opcodes ({after[0]} total), '
          f'+{after[1] - before[1]} data bytes, +{after[2] - before[2]} '
          f'dispatch targets, from {n} scripted frames'
          + (f' with {" ".join(b.genie_used)}' if b.genie_used else ''))
    if args.save:
        b.save(args.save, args.script)
        print(f'saved {args.save}')


def cmd_seek(args, ix):
    lo, _, hi = args.goal.partition(':')
    lo = int(lo, 16)
    hi = int(hi, 16) if hi else None
    keep = [int(a, 16) for a in args.keep or []]
    b = Bench(args.rom, args.state)
    t = b.t
    b.play(parse_script(args.script))
    rng = random.Random(args.seed)

    def value():
        return t.mem[lo] | ((t.mem[hi] << 8) if hi is not None else 0)
    dirs = [0x80, 0x80, 0x80, 0x40, 0x10, 0x20, 0x90, 0xa0, 0]
    best = value()
    floor = [t.mem[a] for a in keep]
    trail = [(t.snapshot(), best, 0)]      # state, value, route length there
    route = []
    done = stuck = 0
    import time
    stop = time.time() + args.seconds if args.seconds else None
    top = (best, trail[0][0], [])          # the best state reached, and its route
    while done < args.frames and not (stop and time.time() > stop):
        base = trail[-1][0]
        choice = None
        for _ in range(args.tries):
            t.restore(base)
            burst = []
            for _ in range(rng.randint(1, 3)):
                act = rng.choice(dirs) | rng.choice((0, 0, 1, 2, 3))
                n = rng.randint(4, 40)
                burst.append((act, n))
                for _ in range(n):
                    t.frame(act)
            ok = all(t.mem[a] >= f for a, f in zip(keep, floor))
            v = value()
            if ok and (choice is None or v > choice[0]):
                choice = (v, t.snapshot(), burst)
        if choice and choice[0] > best:
            best = choice[0]
            route += choice[2]
            trail.append((choice[1], best, len(route)))
            if best > top[0]:
                top = (best, choice[1], list(route))
            done += sum(n for _, n in choice[2])
            stuck = 0
        else:
            stuck += 1
            done += 30
            if stuck >= 4 and len(trail) > 1:
                trail.pop()                    # back up and try another way
                del route[trail[-1][2]:]       # (the saved script must not replay it)
                best = trail[-1][1]
                stuck = 0
    best, snap, route = top
    t.restore(snap)
    names = {v: k for k, v in BUTTONS.items() if k not in ('none',)}

    def spell(mask):
        return '+'.join(n for bit, n in sorted(names.items()) if bit and mask & bit) or 'idle'
    print(f'{nm(ix, lo)} went from {trail[0][1]} to {best} over {len(route)} '
          f'bursts')
    print('route: ' + ' '.join(f'{spell(m)}*{n}' for m, n in route[-40:]))
    if args.save:
        b.save(args.save, args.script + ' ' + ' '.join(
            f'{spell(m)}*{n}' for m, n in route))
        print(f'saved state to {args.save}')


def cmd_xref(args, ix):
    if not ix:
        sys.exit('xref needs --listing')
    bank, _, addr = args.addr.rpartition(':')
    if not re.fullmatch(r'\$?[0-9a-fA-F]{1,4}', addr):     # a label name
        hit = [(bk, it['addr']) for bk, _, _, _, items in ix.sections
               for it in items if it.get('label') == args.addr]
        hit += [(None, f'{a:04x}') for a, n in ix.ram_names.items() if n == args.addr]
        if not hit:
            sys.exit(f'xref: no label named {args.addr} (give a name or [bank:]hexaddr)')
        bank, addr = ('' if hit[0][0] is None else f'{hit[0][0]:x}'), hit[0][1]
    addr = int(addr.lstrip('$'), 16)
    bank = int(bank, 16) if bank else None
    ix.check_bank(bank, addr, 'xref')
    rows = ix.xref(addr, bank)
    where = f'{bank:02x}:{addr:04x}' if bank is not None else f'${addr:04x}'
    print(f'{len(rows)} references to {where}')
    for routine, line in rows[:args.limit]:
        print(f'  in {routine:<20s} {line}')
    if len(rows) > args.limit:
        print(f'  ... {len(rows) - args.limit} more (--limit {len(rows)} shows all)')


def cmd_show(args, ix):
    if not ix:
        sys.exit('show needs --listing')
    spec, _, end = args.addr.partition('-')        # ADDR-END prints a range
    end = int(end.rpartition(':')[2].lstrip('$'), 16) if end else None   # 00:9289 or 9289
    bank, _, addr = spec.rpartition(':')
    if not re.fullmatch(r'\$?[0-9a-fA-F]{1,4}', addr):     # a label name
        hit = [(bk, it['addr']) for bk, _, _, _, items in ix.sections
               for it in items if it.get('label') == spec]
        if not hit:
            sys.exit(f'show: no label named {spec} (give a name or [bank:]hexaddr)')
        bank, addr = ('' if hit[0][0] is None else f'{hit[0][0]:x}'), hit[0][1]
    addr = addr.lstrip('$')
    ix.check_bank(int(bank, 16) if bank else None, int(addr, 16), 'show')
    for line in ix.show(int(bank, 16) if bank else None, int(addr, 16), args.n, end):
        print(line)


def cmd_args(args, ix):
    if not ix:
        sys.exit('args needs --listing')
    name = args.addr
    bank, _, addr = name.rpartition(':')
    if re.fullmatch(r'\$?[0-9a-fA-F]{1,4}', addr):      # [bank:]hexaddr
        a = int(addr.lstrip('$'), 16)
        bk = int(bank, 16) if bank else None
        ix.check_bank(bk, a, 'args')
        hit = [it.get('label') for b, _, cpu, size, items in ix.sections
               if (bk is None or b == bk) and cpu <= a < cpu + size
               for it in items if int(it['addr'], 16) == a]
        name = next((h for h in hit if h), f'${a:04x}')
    rows = ix.call_args(name)
    print(f'{len(rows)} calls of {name}')
    for where, routine, loads in rows[:args.limit * 5]:
        print(f'  {where}  in {routine:<24s} {loads}')


def main():
    import signal
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)   # `| head` ends us quietly
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split('\n\n', 1)[1])
    ap.add_argument('rom')
    ap.add_argument('--listing', help='JSON listing, for names and xrefs')
    ap.add_argument('--gg', action='append', default=[], metavar='CODE',
                    help='Game Genie code active for every run of this '
                         'command (repeatable); a state saved under it '
                         'must be loaded with the same --gg')
    ap.add_argument('--port2', choices=('pad', 'powerpad', 'zapper'), default='pad',
                    help='what is plugged into port 2 from power-on (a script '
                         'that presses pp1-pp12, trigger or aim:X,Y plugs the '
                         'Power Pad or Zapper in by itself)')
    ap.add_argument('--fceux-ram', action='store_true',
                    help="start with FCEUX's power-on RAM pattern instead of "
                         'zeros; needed to replay some .fm2 movies in sync')
    ap.add_argument('--region', choices=cdl.REGIONS, type=str.lower,
                    help='TV system timing: ntsc or pal (default: $ROB_REGION, '
                         "else a state's or movie's region, else the ROM "
                         'header, else ntsc)')
    sub = ap.add_subparsers(dest='cmd', required=True)

    def add(name, fn, *first, script=True):
        p = sub.add_parser(name)
        for a in first:
            p.add_argument(a, nargs='+' if a in ('addrs', 'pairs', 'codes', 'values') else None)
        if script == 'opt':
            p.add_argument('script', nargs='?', default='')
        elif script:
            p.add_argument('script')
        p.add_argument('--from', dest='state', help='start from a saved state')
        p.add_argument('--limit', type=int, default=40,
                       help='how many rows to list (default 40)')
        p.set_defaults(fn=fn)
        return p
    add('run', cmd_run).add_argument('--save')
    p = add('view', cmd_view, 'out', script='opt')
    p.add_argument('--every', type=int, default=0)
    p.add_argument('--no-scroll', action='store_true',
                   help='draw the nametable PPUCTRL selects, ignoring scroll')
    p = add('changes', cmd_changes)
    p.add_argument('--noise', help='script whose changing bytes are left out')
    p.add_argument('--ignore', help='file of hex addresses to leave out')
    p.add_argument('--verbose', action='store_true')
    p = sub.add_parser('watch')
    p.add_argument('script')
    p.add_argument('addrs', nargs='+')
    p.add_argument('--from', dest='state')
    p.add_argument('--every', type=int, default=None,
                   help='sample every N frames (default 10; 1 with --on-change)')
    p.add_argument('--on-change', action='store_true',
                   help='print only the samples where a watched byte changed')
    p.set_defaults(fn=cmd_watch)
    add('who', cmd_who, 'addrs')
    add('calls', cmd_calls)
    add('diff', cmd_diff).add_argument('script_b')
    add('freeze', cmd_freeze, 'pairs')
    add('genie', cmd_genie, 'codes')
    add('sprites', cmd_sprites)
    p = add('find', cmd_find, 'values')
    p.description = ('RAM bytes holding any of VALUES (hex) after SCRIPT. To '
                     'track one quantity through several moments, run it once '
                     'per moment with the value seen then and the same --keep '
                     'FILE: each run keeps only the candidates of the last.')
    p.add_argument('--keep', help='file of candidates to narrow and update')
    add('dump', cmd_dump, script='opt').add_argument('--range', default='0000-07ff')
    p = add('cover', cmd_cover)
    p.add_argument('--cdl', help='default: <rom>.cdl.json')
    p.add_argument('--save', help='also save the state the run ends in')
    p = add('seek', cmd_seek, 'goal')
    p.add_argument('--frames', type=int, default=1200)
    p.add_argument('--tries', type=int, default=10)
    p.add_argument('--keep', action='append',
                   help='RAM byte that must not drop (repeatable)')
    p.add_argument('--seed', type=int, default=1)
    p.add_argument('--seconds', type=float,
                   help='stop after this much wall-clock time and report or '
                        'save the best route so far')
    p.add_argument('--save')
    add('xref', cmd_xref, 'addr', script=False)
    add('show', cmd_show, 'addr', script=False).add_argument(
        '-n', type=int, default=30, help='lines to print (default 30); or give ADDR-END')
    add('args', cmd_args, 'addr', script=False)
    args = ap.parse_args()
    if args.cmd in ('watch', 'who'):
        # watch takes the script first and who last; accept either order
        # for both. A script has a space, '*' or ':', or is a bare button.
        toks = [args.script] + args.addrs if args.cmd == 'watch' \
            else args.addrs + [args.script]
        # ('2a' is both an address and player 2's A: a step with ' ', '*'
        # or ':' wins over a bare button word.)
        hits = [t for t in toks if any(c in t for c in ' *:')] or \
            [t for t in toks if t.lower() in BUTTONS or t.lower() == 'idle']
        if len(hits) == 1:
            args.script = hits[0]
            args.addrs = [t for t in toks if t is not hits[0]]
    Bench.fceux_ram = args.fceux_ram
    cdl.REGION = args.region
    Bench.port2 = args.port2
    Bench.always_genie = tuple(args.gg)
    ix = ListingIndex(args.listing) if args.listing else None
    args.fn(args, ix)


if __name__ == '__main__':
    main()
