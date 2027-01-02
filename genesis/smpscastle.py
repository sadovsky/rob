"""SMPS on the Z80 as in Castle of Illusion: a branch of its own, close to smpsz80.py in the parts that both use.

Written from the program the Z80 runs in the cartridge. What differs from Phantasy Star III's version:

- No drum channel. The first channel of a song only holds lengths and commands, such as the tempo.
- A tone channel takes its envelope from an FM instrument: attack, decay, sustain level and release of the first
  operator are turned into steps, and the program works the level out itself (`envelope`).
- The songs' instruments lie in a second bank.
- Numbers: 81-9F songs, A0-C6 effects, C8 a special effect, D0-D3 fade, stop, tones off, special effects off.
- Commands E5, EA-EE, F1, F4, F5 and FA-FF mean something else, see NAMES.
- The music moves at every N-th run of timer A (command EE), the effects with timer B.
"""
import re

import smpsz80 as base
from smpsz80 import DRUM, DRUMS, EFFECT, FM, LETTER, MUSIC, PSG, SIZE, SPECIAL, START, TIMER_A, TIMER_B, TONE, Over

NAMES = ("pan", "detune", "flag", "stop hard", "pan moves", "detune and tie", "volume add", "tie", "gate", "lfo", "timer", "play number",
         "volume add psg", "tie all", "divider", "voice", "vibrato", "volume", "end", "noise", "play song", "timer add", "jump", "repeat",
         "call", "return", "transpose to", "transpose", "pause", "jump unless told", "channel 3 pitches", "volume base")
SIZES = (1, 1, 1, 0, 5, 1, 1, 0, 1, 2, 2, 1, 1, 1, 1, 1, 4, 1, 0, 1, 1, 1, 2, 4, 2, 0, 1, 1, 1, 3, 4, 1)
TOLD, NOW, ASKED, SONG = 0x1C08, 0x1C09, 0x1C0A, 0x1C0C
FADE, FADE_LEFT, FADE_TIME, PAUSE, OVER, CH3MODE, LEFT, DIVIDER = 0x1C0F, 0x1C10, 0x1C11, 0x1C12, 0x1C13, 0x1C15, 0x1C16, 0x1C17
PRIORITY, PART, VOICES = 0x1C1C, 0x1C1D, 0x1C3A
# tables in the program
PLACES = {"song fm": 0x5D3, "song psg": 0x5E1, "slots": (0x6DC, 0x6CC, 0x6EC), "regs": 0x499, "pans": 0x327, "ch3": 0xB2F, "psg": 0x8C1,
          "fm": 0x95D, "bend fixed": False, "two heads": False, "numbers": (0xA0, 0xC8)}
RATES = {"attack": 0xBC0, "decay": 0xBE0, "fall": 0xC10, "sustain": 0xC00, "release": 0xC30}
LOAD = re.compile(rb"\x41\xf9\x00\xa0(..)\x3c\x3c(..)\x43\xf9(....)", re.S)     # the game copies a part into the Z80's RAM


class Song(base.Song):
    def __init__(self, drv, n):
        self.drv, self.n, self.effect, self.tempo = drv, n, n >= 0xA0, 0
        rom = drv.rom
        table, n = (drv.songs_at, n - 0x81) if n < 0xA0 else (drv.effects_at, n - 0xA0) if n < 0xC8 else (drv.special_at, n - 0xC8)
        self.at = at = drv.place(drv.word(table + 2 * n))
        self.voices_at, self.tracks, self.kinds, self.flags = drv.place(drv.word(at)), {}, {}, {}
        if self.effect:
            self.mult = rom[at + 2]
            rows = [(rom[a + 1], a + 2, None, rom[a]) for a in range(at + 4, at + 4 + 6 * rom[at + 3], 6)]
        else:
            self.voices_at += drv.bank2 - drv.bank
            fm, psg, self.mult = rom[at + 2:at + 5]
            f, p = drv.at + PLACES["song fm"], drv.at + PLACES["song psg"]
            rows = [(rom[f + 2 * i + 1], at + 6 + 4 * i, DRUMS if i == 0 else None, rom[f + 2 * i]) for i in range(fm)]
            rows += [(rom[p + 2 * i + 1], at + 6 + 4 * fm + 6 * i, None, rom[p + 2 * i]) for i in range(psg)]
        for ch, a, kind, flags in rows:
            letter = "K" if kind else LETTER.get(ch, "?")
            kind, start = kind or (PSG if ch & 0x80 else FM), drv.place(drv.word(a))
            self.kinds[letter], self.flags[letter] = kind, flags
            back = [r[2][0] for r in parse(drv, start, kind, slide=flags & 0x20) if r[1] == "jump" and r[2][0] <= r[0]]
            self.tracks[letter] = (start, back[-1] if back else 0)

    def parse(self, letter):
        return parse(self.drv, self.tracks[letter][0], self.kinds[letter], slide=self.flags[letter] & 0x20)


def parse(drv, a, kind=None, limit=20000, depth=0, slide=0):
    """[(address, what, values)], see smpsz80.parse."""
    rom, out = drv.rom, []
    while len(out) < limit and a < len(rom) - 8:
        b, at = rom[a], a
        a += 1
        if b < 0x80 or b < 0xE0 and kind == DRUMS:
            out.append((at, "length", (b,)))
        elif b < 0xE0:
            n = b - 0x81
            out.append((at, "note", (rom[a] if slide else 0, n // 12 + (2 if kind == PSG else 0) << 4 | n % 12)) if n >= 0 else (at, "rest", (0,)))
            if slide:
                out.append((a + 1, "length", (rom[a + 1],)))
                a += 2
        else:
            n = SIZES[b - 0xE0] + (b == 0xE5 and kind == PSG)
            v = tuple(rom[a:a + n])
            a += n
            if b in (0xF6, 0xF8, 0xFD):
                v = (drv.place(v[0] | v[1] << 8),)
            elif b == 0xF7:
                v = v[:2] + (drv.place(v[2] | v[3] << 8),)
            out.append((at, NAMES[b - 0xE0], v))
            if b == 0xF8 and depth < 4:
                out += parse(drv, v[0], kind, limit, depth + 1, slide)
            elif b == 0xF6 and v[0] > at and depth < 50:
                a = v[0]
            elif b in (0xF2, 0xE3, 0xF6, 0xF9):
                break
    return out


class Driver(base.Driver):
    name = "SMPS Z80, Castle of Illusion"
    watch = TOLD                                        # and NOW, the number the driver works on
    timers = {0x25: "music", 0x26: "effects"}            # each pass begins with setting its timer

    @classmethod
    def find(cls, rom):
        m = START.search(rom)
        # the start of a tone's envelope, and the step to the second bank, at their places
        if not m or rom[m.start() + 0x377:m.start() + 0x37E] != b"\x3e\xff\xdd\x77\x17\xe6\x10" \
                or rom[m.start() + 0x454:m.start() + 0x458] != b"\xd9\x21\x0e\x1c":
            return None
        return cls(rom, m.start())

    def __init__(self, rom, at):
        self.rom, self.at, self.places, self.blocks, self.tables = rom, at, PLACES, [], 0x8000
        first = [m for m in LOAD.finditer(rom) if int.from_bytes(m.group(3), "big") == at]
        if not first:
            raise ValueError("SMPS of Castle of Illusion, but not its loader")
        near = [m for m in LOAD.finditer(rom, first[0].start(), first[0].start() + 0x60)]
        self.parts = [tuple(int.from_bytes(m.group(i), "big") for i in (1, 3)) for m in near]
        self.sizes = [int.from_bytes(m.group(2), "big") + 1 for m in near]
        m = re.compile(rb"\x41\xf9(....)\x3c\x3c..\x43\xf9\x00\xa0\x1c\x00", re.S).search(rom, first[0].start())
        self.first = rom[int.from_bytes(m.group(1), "big"):][:16]       # the first values of the work RAM
        self.bank, self.bank2 = ((self.first[i] << 1 | self.first[i + 1] >> 7) << 15 for i in (0, 0xD))
        self.head = [self.word(self.bank + 2 * i) for i in range(4)]
        self.special_at, self.songs_at, self.effects_at = (self.place(h) for h in self.head[1:])

    def image(self):
        z = bytearray(0x2000)
        for (to, source), n in zip(self.parts, self.sizes):
            z[to:to + n] = self.rom[source:source + n]
        z[0x1C00:0x1C10] = self.first
        return z

    def numbers(self):
        return [0x81 + i for i in range(0x1F) if self.word(self.songs_at + 2 * i)] + list(range(0xA0, 0xC7)) + [0xC8]

    def inner(self):
        return [(to, to + n, source) for (to, source), n in zip(self.parts, self.sizes) if to]

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind=None):
        return parse(self, at, kind)

    def sequencer(self):
        return Sequencer(self)

    def turn(self, reg, value, pc, before):
        return None if not reg else "taken" if value >= 0xA0 else "done" if value == 0x80 else None


class Sequencer(base.Sequencer):
    def __init__(self, drv):
        super().__init__(drv)
        self.z = drv.image()
        self.z[CH3MODE], self.z[LEFT], self.z[DIVIDER], self.z[NOW] = 0xF, 1, 1, 0x80
        self.second, self.ix, self.waiting, self.index, self.begin = False, EFFECT, None, 0, None

    @property
    def tracks(self):
        return [self.all[DRUM + SIZE * i] for i in range(10) if self.w(DRUM + SIZE * i + 3)]

    def event(self, what, *more):
        self.events.append((self.t, self.all[self.ix], what) + more)

    def rd(self, a):
        a &= 0xFFFF
        return self.rom[(self.drv.bank2 if self.second else self.drv.bank) + a - 0x8000] if a & 0x8000 else self.z[a & 0x1FFF]

    # ---- from outside --------------------------------------------------------------
    def start(self, n):
        self.waiting = n
        if self.turns is None:
            self.hand_over()
            self.take()
            self.command()
        for t in self.all.values():
            t.start_of_note = 0
        return []

    start_effect = start

    def playing(self):
        return self.waiting is not None or any(self.z[a] for a in (ASKED, SONG)) or super().playing()

    def hand_over(self):
        if self.waiting is not None:
            self.z[SONG if self.waiting < 0xA0 else ASKED] = self.waiting
            self.waiting = None

    def take(self):
        z = self.z
        for a in (ASKED, ASKED + 1):
            n = z[a]
            if n & 0x80:
                p = self.rd(self.table(0) + (n - 0x81 & 0xFF))
                if z[PRIORITY] <= p:
                    z[NOW], z[0x1C1B], z[PRIORITY] = n, n, p & 0x7F
                z[a] = 0

    # ---- a frame ------------------------------------------------------------------
    def frame(self):
        """turns = [(writes before it, time, "music", "effects", "taken" or "done")], from the game's log. The number is
        handed over where the game took it: an effect before the next pass, a song in the pass that first says "done"."""
        self.t += 1
        self.out = []
        if self.turns is None:
            for i, length, what in ((0, (1024 - (self.w(TIMER_A) & 0x3FF)) * 1008, "music"), (1, (256 - self.z[TIMER_B]) * 16128, "effects")):
                self.clocks[i] += 262 * 3420
                while self.clocks[i] >= length:
                    self.clocks[i] -= length
                    self.turn(what)
        else:
            if self.begin is None:
                at = next((i for i, x in enumerate(self.turns) if x[2] in ("taken", "done")), len(self.turns))
                self.begin = at
                if at < len(self.turns) and self.turns[at][2] == "done":
                    self.begin = max([i for i in range(at) if self.turns[i][2] in ("music", "effects")] or [0])
            while self.index < len(self.turns) and self.turns[self.index][1] < self.t + 1:
                if self.index >= self.begin:
                    self.hand_over()
                if self.turns[self.index][2] in ("music", "effects"):
                    self.turn(self.turns[self.index][2])
                self.index += 1
        out, self.out = self.out, []
        return out

    def turn(self, what):
        z = self.z
        self.take()
        if what == "effects":
            self.fm(0x26, z[TIMER_B])
            self.fm(0x27, 0x2F | z[CH3MODE])
            if not self.paused():
                self.command()
                self.effects_pass()
            return
        t = self.w(TIMER_A)
        self.fm(0x25, t & 3)
        self.fm(0x24, t >> 2)
        self.fm(0x27, 0x1F | z[CH3MODE])
        z[LEFT] = z[LEFT] - 1 & 0xFF
        if z[LEFT]:
            return
        if not self.paused():
            self.fade_step()
            self.command()
            z[PART] = 0
            self.run(DRUM, 10)
        z[LEFT] = z[DIVIDER]

    def effects_pass(self):
        self.psg(0xDF)
        for self.ix in (TONE, TONE + SIZE):             # the envelopes of two tone channels move with the effects too
            self.envelope()
        self.z[PART] = 1
        self.run(EFFECT, 6)
        self.z[PART] = 0x80
        self.run(SPECIAL, 2)

    def run(self, at, n):
        z = self.z
        for self.ix in range(at, at + SIZE * n, SIZE):
            if z[self.ix] & 0x80:
                try:
                    if self.ix == DRUM:
                        self.control()
                    elif z[self.ix + 1] & 0x80:
                        self.step_psg()
                    else:
                        self.step_fm()
                except Over:
                    pass
            if self.ix != DRUM and z[self.ix + 1] & 0x80:
                self.envelope()
        self.ix = at + SIZE * n

    def paused(self):
        z = self.z
        if not z[PAUSE]:
            return False
        if not z[PAUSE] & 0x80:
            if z[PAUSE] == 1:
                z[PAUSE] = 2
                self.silence_all()
            else:
                z[PAUSE] -= 1
                if z[PAUSE] == 1:
                    z[PAUSE] = 2
                    self.silence_all()
            return True
        z[PAUSE] = 0
        if z[FADE]:
            self.stop()
            return False
        for self.ix in range(MUSIC, MUSIC + 6 * SIZE, SIZE):
            if z[self.ix] & 0x80:
                if z[self.ix] & 8:
                    self.fm(0x28, z[self.ix + 1] | 0xF0)
                self.reg(0xB4, z[self.ix + 10])
        for self.ix in range(SPECIAL, SPECIAL + 8 * SIZE, SIZE):
            if z[self.ix] & 0x80 and not z[self.ix + 1] & 0x80:
                self.reg(0xB4, z[self.ix + 10])
        return False

    def fade_step(self):
        z = self.z
        if not z[FADE]:
            return
        if z[FADE] & 0x80:
            self.fade_start()
        z[FADE] &= 0x7F
        z[FADE_TIME] = z[FADE_TIME] - 1 & 0xFF
        if z[FADE_TIME]:
            return
        z[FADE_TIME] = z[FADE_LEFT]
        z[FADE] -= 1
        if not z[FADE]:
            self.stop()
            return
        for self.ix in range(DRUM, DRUM + 6 * SIZE, SIZE):
            z[self.ix + 0x19] = z[self.ix + 0x19] + 1 & 0xFF
            z[self.ix + 6] = z[self.ix + 6] + 1 & 0xFF
            if z[self.ix + 6] & 0x80:
                z[self.ix + 0x19] = z[self.ix + 0x19] - 1 & 0xFF
                z[self.ix + 6] -= 1
            elif z[self.ix] & 0x80 and not z[self.ix] & 4:
                self.levels()

    def fade_start(self):
        self.z[TONE] = self.z[TONE + SIZE] = 0
        self.quiet_psg()

    def quiet_psg(self):
        for v in (0x9F, 0xBF, 0xDF, 0xFF):
            self.psg(v)
        self.z[NOW] = 0x80

    def silence_all(self):
        self.quiet_psg()
        for r in (0xB4, 0xB5, 0xB6, 0x1B4, 0x1B5, 0x1B6):
            self.fm(r, 0)
        for ch in range(7):
            self.fm(0x28, ch)
        self.quiet_psg()

    def stop(self):
        z = self.z
        z[FADE:0x1C1B] = bytes(0x1C1B - FADE)
        z[0x1C1C:0x1C0E + 0x396] = bytes(0x1C0E + 0x396 - 0x1C1C)
        z[LEFT] = z[DIVIDER] = 1
        for i in range(6):                              # the table of channels stands in for a channel
            self.ix = PLACES["song fm"] + 2 * i
            self.silence_voice()
            self.egs_off()
        self.ix += 2
        z[FADE] = 0
        self.quiet_psg()
        self.ch3_normal()

    def ch3_mode(self, v):
        self.z[CH3MODE] = v
        self.fm(0x27, v)

    def ch3_normal(self):
        self.ch3_mode(0xF)
        self.z[NOW] = 0x80

    # ---- numbers ---------------------------------------------------------------
    def command(self):
        z = self.z
        if z[SONG]:
            self.start_song(z[SONG])
        n = z[NOW]
        if not n & 0x80 or n >= 0xD9:
            self.stop()
        elif n < 0xA0:
            self.start_song(n)
        elif n < 0xC7:
            self.start_sound(6, n - 0xA0, 0)
        elif n < 0xD0:
            self.start_sound(2, n - 0xC8 & 0xFF, 0x80)
        else:
            z[PRIORITY] = 0
            if n == 0xD0:
                z[FADE], z[FADE_TIME], z[FADE_LEFT] = 0x28, 3, 3
                self.fade_start()
            elif n == 0xD2:
                self.quiet_psg()
            elif n == 0xD3:
                z[PART] = 0x80
                for self.ix in (SPECIAL, SPECIAL + SIZE):
                    if z[self.ix] & 0x80:
                        try:
                            self.end(0)
                        except Over:
                            pass
            else:
                self.stop()

    def start_song(self, n):
        if n < 0x81:
            return
        self.stop()
        z = self.z
        z[SONG] = 0
        h = self.table(4, n - 0x81)
        self.setw(VOICES, self.rdw(h))
        fm, psg, mult = self.rd(h + 2), self.rd(h + 3), self.rd(h + 4)
        h += 6
        for base_, home, count, size in (("song fm", DRUM, fm, 4), ("song psg", TONE, psg, 6)):
            for i in range(count):
                at = home + SIZE * i
                z[at], z[at + 1], z[at + 2] = z[PLACES[base_] + 2 * i], z[PLACES[base_] + 2 * i + 1], mult
                for k in range(size):
                    z[at + 3 + k] = self.rd(h + k)
                self.blank(at, 3 + size)
                if size == 6:
                    z[at + 0x17] = 0xFF
                h += size
        z[NOW] = 0x80

    def start_sound(self, table, n, part):
        z = self.z
        z[PART], z[0x1C18] = part, 0
        h = self.table(table, n)
        voices, mult, a = self.rdw(h), self.rd(h + 2), h + 4
        for _ in range(self.rd(h + 3)):
            self.ix, self.iy, song = self.slots(self.rd(a + 1))
            z[song] |= 4
            at = self.iy if part else self.ix
            z[at] = self.rd(a)
            if z[at + 1] == 2:
                self.ch3_normal()
            z[at + 1], z[at + 2] = self.rd(a + 1), mult
            for k in range(4):
                z[at + 3 + k] = self.rd(a + 2 + k)
            self.blank(at, 7)
            a += 6
            if z[self.ix] & 0x80 and z[self.ix + 1] == z[self.iy + 1]:
                z[self.iy] |= 4
            self.ix = at
            self.setw(at + 0x2A, voices)
            self.key_off()
            self.egs_off()
        z[NOW] = 0x80

    # ---- a channel -------------------------------------------------------------
    def control(self):
        """The first channel of a song: lengths and commands only."""
        if not self.count():
            return
        de = self.w(self.ix + 3)
        b = self.rd(de)
        while b >= 0xE0:
            de = self.more(b, de + 1) + 1
            b = self.rd(de)
        self.length(b)
        self.note_ready(de + 1)

    def step_fm(self):
        z, ix = self.z, self.ix
        if self.count():
            self.read()
            if z[ix] & 0x10:
                return
            self.vibrato_start()
            self.frequency(self.bend(self.pitch()))
            if self.w(ix + 0xD) and not z[ix] & 6:
                self.fm(0x28, z[ix + 1] | 0xF0)
            return
        self.pan_step()
        if z[ix] & 0x10:
            return
        if z[ix + 0x1E]:
            z[ix + 0x1E] -= 1
            if not z[ix + 0x1E]:
                self.key_off()
                return
        f = self.pitch()
        if not z[ix] & 0x40:
            self.frequency(self.bend(f))

    def pan_step(self):
        if not self.z[self.ix + 1] & 0x80:
            super().pan_step()

    def pan_note(self):
        if not self.z[self.ix + 1] & 0x80:
            super().pan_note()

    def step_psg(self):
        z, ix = self.z, self.ix
        if self.count():
            self.read()
            if z[ix] & 0x10:
                return
            self.vibrato_start()
            if z[ix + 8] & 0x80 and not z[ix] & 2 and not z[ix + 0x11] & 0x80:
                z[ix + 0x17], z[ix + 0x11] = 0xFF, 0x10 | z[ix + 0x18]
        elif z[ix + 0x1E]:
            z[ix + 0x1E] -= 1
            if not z[ix + 0x1E]:
                self.rest()
                return
        f = self.bend(self.pitch())
        if z[ix] & 4:
            return
        self.psg(f & 0xF | z[ix + 1])
        a = f & 0xF0 | f >> 8
        self.psg(a >> 4 | a << 4)

    def envelope(self):
        """The level of a tone channel, 00 loud to FF silent: down to 0, up to the sustain level, on upward, release."""
        z, ix = self.z, self.ix
        if not z[ix] & 0x80:
            return
        v, state = z[ix + 0x17], z[ix + 0x11]
        if not z[ix + 8]:
            v = 0
        elif state & 0x10:
            v = max(0, v - z[ix + 0x12])
            if not v:
                z[ix + 0x11] ^= 0x30
        elif state & 0x20:
            v = min(v + z[ix + 0x13], z[ix + 0x14])
            if v == z[ix + 0x14]:
                z[ix + 0x11] ^= 0x30 if state & 8 else 0x60
        elif state & 0x40:
            v = min(v + z[ix + 0x15], 0xFF)
            if v == 0xFF:
                z[ix + 0x11] &= 0x8F
        else:
            v += z[ix + 0x16]
            if v > 0xFF:
                z[ix + 0x11] &= 0xF
                z[ix + 0x17] = 0xFF
                self.rest()
                return
        if z[ix + 8]:
            z[ix + 0x17] = v
        if z[ix] & 0x10:
            return
        v = (v >> 4) + z[ix + 6] & 0xFF
        v = (0xF if v & 0x10 else v) | z[ix + 1]
        self.psg(v + (0x30 if z[ix] & 1 else 0x10))

    def frequency(self, f):
        if self.z[self.ix] & 5 == 1 and self.z[self.ix + 1] == 2:
            self.setw(self.ix + 0xD, f)                 # the detune of channel 3 adds up
        super().frequency(f)

    def own_pitches(self):
        return {0: 0x1C2E, 0x80: 0x1C26}.get(self.z[PART], 0x1C1E)

    # ---- the row of bytes -------------------------------------------------------------
    def read(self):
        z, ix = self.z, self.ix
        de = self.w(ix + 3)
        z[ix] = z[ix] & ~0x12 | (2 if z[ix] & 8 else 0)
        tied = False
        while True:
            self.all[ix].start_of_note = self.drv.place(de)
            b = self.rd(de)
            de += 1
            if b < 0xE0:
                break
            tied = tied or b in (0xE7, 0xED) or b == 0xE5 and not z[ix + 1] & 0x80
            de = self.more(b, de) + 1
        self.key_off()
        self.pan_note()
        if b < 0x80:
            self.length(b)
        else:
            if b == 0x80:
                if not z[ix] & 2:
                    if z[ix + 8] & 0x80:
                        z[ix + 0x11] = z[ix + 0x11] & 0xF | 0x80        # the envelope's release
                    else:
                        self.rest()
            else:
                z[ix + 0x11] &= 0x7F
                self.setw(ix + 0xD, self.note_pitch(b - 0x81))
                n = b - 0x81 + z[ix + 5] & 0xFF
                self.all[ix].heard = (n // 12 + 2 if z[ix + 1] & 0x80 else n // 12 & 7) << 4 | n % 12
            if z[ix] & 0x20:
                z[ix + 0x10] = self.rd(de)
                self.length(self.rd(de + 1))
                de += 2
            elif self.rd(de) < 0x80:
                self.length(self.rd(de))
                de += 1
        self.note_ready(de)
        if z[ix] & 0x10 or b == 0x80:
            self.event("rest")
        else:
            self.event("tie" if tied else "note", z[ix + 0xC], self.all[ix].heard)

    def note_ready(self, de):
        z, ix = self.z, self.ix
        keep = z[ix + 0x17]
        super().note_ready(de)
        if z[ix + 8] & 0x80:
            z[ix + 0x17] = keep

    # ---- instruments -------------------------------------------------------------------
    def voice_at(self, n):
        """Of a song: in the second bank, which stays switched on until the levels are written."""
        if not self.z[PART]:
            self.second = True
            return self.w(VOICES) + 25 * n
        return self.w(self.ix + 0x2A) + 25 * n

    def levels(self):
        self.second = True
        super().levels()
        self.second = False

    def tone_voice(self, at):
        """An FM instrument for a tone channel: the envelope of its first operator."""
        z, ix, t = self.z, self.ix, self.rd
        z[ix + 0x12] = z[RATES["attack"] + (t(at + 5) & 31)]
        z[ix + 0x13] = z[RATES["decay"] + (t(at + 9) & 31)]
        z[ix + 0x15] = z[RATES["fall"] + (t(at + 13) & 31)]
        z[ix + 0x14] = z[RATES["sustain"] + (t(at + 17) >> 4)]
        z[ix + 0x16] = z[RATES["release"] + (t(at + 17) & 15)]
        z[ix + 0x17] = 0xFF
        self.second = False

    # ---- commands ----------------------------------------------------------------------
    def more(self, b, de):
        z, ix, a = self.z, self.ix, self.rd(de)
        tone = z[ix + 1] & 0x80
        if b in (0xE0, 0xE1, 0xE3, 0xE4, 0xE7, 0xE8, 0xE9, 0xEC, 0xF0, 0xF2, 0xF3, 0xF6, 0xF7, 0xF8, 0xF9, 0xFB):
            return super().more(b, de)
        if b == 0xE2:
            z[0x1C19] = a
        elif b == 0xE5:
            if tone:
                return de + 1
            z[ix] |= 2
            z[ix + 0x10] = a
        elif b == 0xE6:
            if not tone:
                z[ix + 6] = a + z[ix + 6] + z[ix + 0x19] & 0xFF
                self.levels()
        elif b == 0xEA:
            z[TIMER_A + 1], z[TIMER_A] = a, self.rd(de + 1)
            return de + 1
        elif b == 0xEB:
            z[NOW] = a
        elif b == 0xED:
            z[ix] = z[ix] | 0xA if a == 1 else z[ix] & ~0xA
        elif b == 0xEE:
            z[DIVIDER] = z[LEFT] = a
        elif b == 0xEF:
            if tone:
                z[ix + 8] = 0x80
                self.tone_voice(self.voice_at(a))
            else:
                for i in range(4):
                    self.reg(0x80 + 4 * i, 0xFF)
                z[ix + 8] = a
                self.load_voice(self.voice_at(a))
                self.pan(0xFF, 0xC0)
        elif b == 0xF1:
            z[ix + 6] = a
            if not tone:
                z[ix + 6] = (a >> 2) + z[ix + 0x19] & 0xFF
                self.levels()
        elif b == 0xF4:
            z[SONG] = a
        elif b == 0xF5:
            self.setw(TIMER_A, self.w(TIMER_A) + a & 0xFFFF)
        elif b == 0xFA:
            z[ix + 5] = a
        elif b == 0xFC:
            self.pause_music(a, de)
        elif b == 0xFD:
            if not z[TOLD]:
                return self.jump(de)
            z[TOLD] = 0
            return de + 2
        elif b == 0xFE:
            if z[ix + 1] == 2:
                z[ix] |= 1
                at = self.own_pitches()
                for i in range(4):
                    self.setw(at + 2 * i, self.w(PLACES["ch3"] + 2 * self.rd(de + i)))
                self.ch3_mode(0x4F)
            return de + 3
        elif b == 0xFF:
            z[ix + 0x19] = a
        return de

    def pause_music(self, a, de):
        """Read in the program; the game's effects that use it are compared, the music under them is not."""
        z, ix = self.z, self.ix
        if z[OVER] and a not in (4, 5):
            z[PAUSE] = 1
            self.end(de)
        music = range(DRUM, DRUM + 9 * SIZE, SIZE)
        if z[OVER] and a == 4:
            z[0x1C14] = a
            for self.ix in music:
                if z[self.ix] & 0x80:
                    z[self.ix] |= 4
                    self.key_off_now()
                z[self.ix] &= 0x7F
            self.ix = ix
            self.silence_all()
            return
        z[PAUSE] = 0x80
        for at in music:
            if z[at] & 4:
                z[at] = z[at] & ~4 | 0x80
        z[DRUM + 6 * SIZE] &= 0x7F

    def end(self, de):
        """An effect gives its voice back. The program reads the music's instrument without switching to the second bank:
        all but the levels come from the wrong place."""
        z, me = self.z, self.ix
        z[me] &= 0x7F
        self.event("end")
        z[0x1C18] = 0x1F
        self.key_off()
        self.ix, self.iy, song = self.slots(z[me + 1])
        if z[PART]:
            z[PRIORITY] = 0
            voices = self.w(VOICES)
            if z[self.iy] & 0x80 and z[self.ix + 1] == z[self.iy + 1]:
                song, voices = self.iy, self.w(self.iy + 0x2A)
            self.ix = ix = song
            z[ix] &= ~4
            if z[ix + 1] & 0x80:
                if z[ix] & 1 and z[ix + 0x1A] & 0x80:
                    self.psg(z[ix + 0x1A])
            elif z[ix] & 0x80:
                if z[ix + 1] == 2:
                    self.ch3_mode(0x4F if z[ix] & 1 else 0xF)
                self.load_voice(voices + 25 * z[ix + 8])
        self.ix = me
        raise Over
