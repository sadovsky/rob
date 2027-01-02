"""SMPS on the Z80 as in Golden Axe: an early and much smaller program than the others.

Written from the program the Z80 runs in the cartridge. What differs from Phantasy Star III's version (smpsz80.py):

- One clock for all, the vertical blank. Music and effects move in the same pass.
- Only the FM chip plays. The program has tables for the tone channels, but no song and no effect uses them, and what
  it would write for them goes to the FM chip.
- A voice is 26 bytes: pan, then the level of each operator apart from the rest. Which operators a volume acts on
  follows from the voice's algorithm.
- Half of the commands E0-FF do nothing and only skip one byte.
- When the drums end, all other channels lose one frame, by a flaw in the program.
- Numbers: 81-8F songs, 90-B9 effects, E0-E3 fade, stop, tones off, speech. The speech player (four bits a step)
  is read, not modeled.
"""
import re

import smpsz80
from smpsz80 import DRUMS, FM, LETTER, PSG, SIZE, Over, s8

START = re.compile(rb"\xf3\xf3\xed\x56\x31\xfd\x1f\x3e\x03\x32\xff\x1f\xfb\x3a\xff\x1f\xb7", re.S)
BANK, TABLES, NOW, ASKED, FADE, FADE_LEFT, FADE_TIME, HALT = 0x1C00, 0x1C02, 0x1C04, 0x1C05, 0x1C08, 0x1C09, 0x1C0A, 0x1C0B
TEMPO_LEFT, TEMPO, PRIORITY, PART, SLOT, VOICES, EFFECT_VOICES = 0x1C0C, 0x1C0D, 0x1C0F, 0x1C11, 0x1C21, 0x1C26, 0x1C28
DRUM, MUSIC, FM3, TONE, NOISE, EFFECT = 0x1C30, 0x1C60, 0x1D50, 0x1D80, 0x1DE0, 0x1E70
FIRST_EFFECT, LAST = 0x90, 0xBA
# tables in the program
SONG_FM, SONG_PSG, SPECIALS, EFFECTS, SONGS, SILENCE, TONES_OFF = 0x0501, 0x050F, 0x05B1, 0x05C1, 0x05D1, 0x0307, 0x0650
PITCHES, TONE_PITCHES, REGS, CH3, DRUM_FM, DRUM_PSG, DRUM_TONES, DRUM_HEADS, DRUM_VOICES = (
    0x07D7, 0x074B, 0x03E5, 0x0BDD, 0x0941, 0x0944, 0x0951, 0x096B, 0x0987)
NAMES = {0xE5: "volume add", 0xE6: "volume add", 0xE7: "tie", 0xEF: "voice", 0xF0: "volume", 0xF2: "end", 0xF6: "jump", 0xF7: "repeat",
         0xF8: "call", 0xF9: "return", 0xFB: "transpose", 0xFC: "slide", 0xFD: "raw pitch", 0xFE: "ch3"}
SIZES = {0xE7: 0, 0xF2: 0, 0xF6: 2, 0xF7: 4, 0xF8: 2, 0xF9: 0, 0xFE: 4}


class Driver(smpsz80.Driver):
    name = "SMPS Z80, Golden Axe"
    opening = ()
    watch = PART - 1

    @classmethod
    def find(cls, rom):
        m = START.search(rom)
        return cls(rom, m.start()) if m else None

    def __init__(self, rom, at):
        self.rom, self.at, self.parts, self.blocks = rom, at, [(0, at)], []
        m = re.search(rb"\x13\xfc\x00(.)\x00\xa0\x1c\x00\x13\xfc\x00(.)\x00\xa0\x1c\x01", rom, re.S)
        if not m:
            raise ValueError("SMPS on the Z80, but its bank was not found")
        self.bank = (m.group(1)[0] << 1 | m.group(2)[0] >> 7) << 15
        self.head = [self.word(self.bank + 2 * i) for i in range(6)]
        self.songs_at, self.effects_at = self.place(self.head[2]), self.place(self.head[3])

    def image(self):
        return bytearray(self.rom[self.at:self.at + 0x0DF8].ljust(0x2000, b"\0"))

    def numbers(self):
        n = self.count(self.songs_at)
        return [0x81 + i for i in range(min(n, FIRST_EFFECT - 0x81))] + [
            FIRST_EFFECT + i for i in range(min(self.count(self.effects_at), LAST - FIRST_EFFECT))]

    def inner(self):
        return []

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind=None):
        return parse(self, at, kind)

    def sequencer(self):
        return Sequencer(self)

    def turn(self, reg, value, pc, before):
        return {0xA4: "pass", 0x534: "start", 0x320: "start"}.get(pc) if reg else None


class Song(smpsz80.Song):
    def __init__(self, drv, n):
        self.drv, self.n, self.effect = drv, n, n >= FIRST_EFFECT
        rom = drv.rom
        self.at = at = drv.place(drv.word((drv.effects_at if self.effect else drv.songs_at) + 2 * (n - (FIRST_EFFECT if self.effect else 0x81))))
        self.voices_at, self.tracks, self.kinds, self.flags, self.tempo = drv.place(drv.word(at)), {}, {}, {}, 0
        if self.effect:
            self.mult = rom[at + 2]
            rows = [(rom[a + 1], a + 2, None, rom[a]) for a in range(at + 4, at + 4 + 6 * rom[at + 3], 6)]
        else:
            fm, psg, self.mult, self.tempo = rom[at + 2:at + 6]
            f, p = drv.at + SONG_FM, drv.at + SONG_PSG
            rows = [(rom[f + 2 * i + 1], at + 6 + 4 * i, None if i else DRUMS, rom[f + 2 * i]) for i in range(fm)]
            rows += [(rom[p + 2 * i + 1], at + 6 + 4 * fm + 6 * i, None, rom[p + 2 * i]) for i in range(psg)]
        for ch, a, kind, flags in rows:
            letter, start = "K" if kind else LETTER.get(ch, "?"), drv.place(drv.word(a))
            kind = kind or (PSG if ch & 0x80 else FM)
            back = [r[2][0] for r in parse(drv, start, kind) if r[1] == "jump" and r[2][0] <= r[0]]
            self.tracks[letter] = (start, back[-1] if back else 0)
            self.kinds[letter], self.flags[letter] = kind, flags

    def voice(self, v):
        return self.drv.rom[self.voices_at + 26 * v:self.voices_at + 26 * v + 26]

    def parse(self, letter):
        return parse(self.drv, self.tracks[letter][0], self.kinds[letter])


def parse(drv, a, kind=None, limit=20000, depth=0, mode=None):
    """[(address, what, values)] in the order of the bytes, as smpsz80.parse."""
    rom, out, mode = drv.rom, [], {} if mode is None else mode
    while len(out) < limit and a < len(rom) - 8:
        b, at = rom[a], a
        a += 1
        if b >= 0xE0:
            what, n = NAMES.get(b, "nothing"), SIZES.get(b, 1)
            v = tuple(rom[a:a + n])
            a += n
            if what in ("jump", "call", "repeat"):
                v = v[:-2] + (drv.place(v[-2] | v[-1] << 8),)
            out.append((at, what, v))
            if what in ("slide", "raw pitch"):
                mode[what] = v[0] == 1
            if what == "call" and depth < 4:
                out += parse(drv, v[0], kind, limit, depth + 1, mode)
            elif what == "jump" and v[0] > at and depth < 50:
                a = v[0]
            elif what in ("end", "jump", "return"):
                break
        elif kind != DRUMS and mode.get("raw pitch"):
            n = 2 + bool(mode.get("slide"))
            out.append((at, "pitch", tuple(rom[at:a + n])))
            a += n
        elif b < 0x80:
            out.append((at, "length", (b,)))
        elif kind == DRUMS:
            out.append((at, "note", (0, b)) if b > 0x80 else (at, "rest", (0,)))
        else:
            out.append((at, "note", (0, (b - 0x81) // 12 << 4 | (b - 0x81) % 12)) if b > 0x80 else (at, "rest", (0,)))
            if mode.get("slide"):
                out.append((a + 2, "length", (rom[a + 2],)))
                a += 3
    return out


class Track(smpsz80.Track):
    @property
    def letter(self):
        return "K" if self.at_ram == DRUM else LETTER.get(self.get(1), "?")

    @property
    def kind(self):
        return DRUMS if self.at_ram == DRUM else PSG if self.get(1) & 0x80 else FM


class Sequencer(smpsz80.Sequencer):
    """The driver's RAM and what the driver does with it. A channel: 0 flags, 1 chip channel, 2 multiplier, 3-4 place,
    5 transposition, 6 volume, 7 pitch shape, 8 voice, 9 stack, A time left, B length, C-D pitch, F slide, 10-11 shape."""

    def __init__(self, drv):
        self.drv, self.rom, self.z = drv, drv.rom, drv.image()
        self.setw(TABLES, 0x8000)
        self.z[BANK], self.z[BANK + 1], self.z[NOW] = drv.bank >> 16, drv.bank >> 8 & 0x80, 0x80
        self.out, self.events, self.t, self.odd, self.asked = [], [], -1, [], []
        places = [DRUM + SIZE * i for i in range(10)] + [EFFECT + SIZE * i for i in range(6)]
        self.all = {a: Track(self, a) for a in places}
        self.first_buffer, self.played, self.played_loop = bytes(256), [], []
        self.sample_ends = self.turns = None
        self.done, self.ready, self.ix = 0, False, DRUM

    def adopt(self, memory):
        self.z = bytearray(memory)
        if (memory[BANK] << 1 | memory[BANK + 1] >> 7) << 15 != self.drv.bank:
            self.odd.append(0)

    @property
    def tracks(self):
        return [t for a, t in self.all.items() if a < EFFECT and self.music(a)]

    @property
    def effects(self):
        return [t for a, t in self.all.items() if a >= EFFECT and (not t.stopped or self.z[a + 4])]

    def music(self, a):
        return bool(self.w(a + 3) & 0x8000)

    def table(self, offset, n=None):
        t = self.rdw(self.w(TABLES) + offset)
        return t if n is None else self.rdw(t + 2 * n)

    def event(self, what, *more):
        if self.music(self.ix):
            self.events.append((self.t, self.all[self.ix], what) + more)

    def start(self, n):
        self.asked.append(n)
        if self.turns is None:
            self.take()
            self.command()
        for t in self.all.values():
            t.start_of_note = 0
        return []

    start_effect = start

    def take(self):
        z = self.z
        if self.asked:
            z[ASKED] = self.asked.pop(0)
        for a in range(ASKED, ASKED + 3):
            n = z[a]
            if n & 0x80:
                p = self.rd(self.table(0) + (n - 0x81 & 0xFF))
                if p & 0x80:                            # taken at once, and the others are forgotten
                    z[NOW] = n
                    z[ASKED:ASKED + 3] = bytes(3)
                    return
                if z[PRIORITY] <= p:
                    z[NOW], z[PRIORITY] = n, p
                z[a] = 0

    def frame(self):
        """turns as in smpsz80.py: "start" when a number was taken, "pass" when the channels' turn comes."""
        self.t += 1
        self.out = []
        if self.turns is None:
            self.turn("pass")
        else:
            while self.done < len(self.turns) and self.turns[self.done][1] < self.t + 1:
                self.done += 1
                self.turn(self.turns[self.done - 1][2])
        out, self.out = self.out, []
        return out

    def turn(self, what, part=None):
        z = self.z
        if not self.ready:
            self.halted()
            self.tempo_step()
            if what == "start" or self.asked and self.asked[0] >= LAST:      # those leave no trace in the log
                self.take()
            self.fade_step()
            self.command()
        self.ready = what == "start"
        if self.ready:
            return
        z[PART] = 0
        self.ix = DRUM
        if z[DRUM] & 0x80:
            try:
                self.drums()
            except Over:                                # the end of the drums takes one return address too many off the
                return                                  # stack: nobody else gets a turn, and the others are a frame late
        self.run(DRUM + SIZE, 9)
        z[PART] = 1
        self.run(EFFECT, 6)

    def run(self, at, n):
        for self.ix in range(at, at + SIZE * n, SIZE):
            if self.z[self.ix] & 0x80:
                try:
                    self.step()
                except Over:
                    pass

    def halted(self):
        z = self.z
        if not z[HALT]:
            return
        if not z[HALT] & 0x80:
            self.odd.append(self.t)                     # the game stops all sound: read, not modeled
            return
        z[HALT] = 0
        if z[FADE]:
            self.stop()
            return
        for self.ix in range(DRUM, DRUM + 6 * SIZE, SIZE):
            if z[self.ix] & 0x84 == 0x80:
                self.reg(0xB4, z[self.ix + 0x15])

    def tempo_step(self):
        z = self.z
        if z[TEMPO_LEFT]:
            z[TEMPO_LEFT] -= 1
            if not z[TEMPO_LEFT]:
                z[TEMPO_LEFT] = z[TEMPO]
                for a in range(DRUM + 10, DRUM + 10 + 9 * SIZE, SIZE):
                    z[a] = z[a] + 1 & 0xFF

    def fade_start(self):
        for a in (DRUM, FM3, NOISE, TONE, TONE + SIZE):
            self.z[a] = 0
        self.quiet_psg()

    def fade_step(self):
        z = self.z
        if not z[FADE]:
            return
        if z[FADE] & 0x80:
            self.fade_start()
        z[FADE] &= 0x7F
        if z[FADE_TIME] != 1:
            z[FADE_TIME] = z[FADE_TIME] - 1 & 0xFF
            return
        z[FADE_TIME] = z[FADE_LEFT]
        z[FADE] -= 1
        if not z[FADE]:
            self.stop()
            return
        for self.ix in range(DRUM, DRUM + 6 * SIZE, SIZE):
            z[self.ix + 6] = z[self.ix + 6] + 1 & 0xFF
            if z[self.ix + 6] & 0x80:
                z[self.ix + 6] -= 1
            elif z[self.ix] & 0x84 == 0x80:
                self.levels()

    def quiet_psg(self):
        for v in self.z[TONES_OFF:TONES_OFF + 10]:
            self.psg(v)
        self.z[NOW] = 0x80

    def stop(self):
        z, ix = self.z, self.ix
        z[ASKED:ASKED + 0x38C] = bytes(0x38C)
        for self.ix in range(SILENCE, SILENCE + 12, 2):
            for first, v in ((0x80, 0xFF), (0x40, 0x7F)):
                for i in range(4):
                    self.reg(first + 4 * i, v)
            self.key_off_now()
        self.ix = ix
        self.quiet_psg()

    # ---- numbers ---------------------------------------------------------------
    def command(self):
        z, n = self.z, self.z[NOW]
        if not n & 0x80:
            return
        if n < FIRST_EFFECT:
            if n > 0x80:
                self.start_song(n - 0x81)
        elif n < LAST:
            self.start_sound(n - FIRST_EFFECT)
        elif n == 0xE0:
            z[FADE], z[FADE_TIME], z[FADE_LEFT] = 0x28, 6, 6
            self.fade_start()
        elif n == 0xE1:
            self.stop()
        elif n == 0xE2:
            self.quiet_psg()
        elif n == 0xE3:
            self.odd.append(self.t)

    def blank(self, at):
        """Bytes 9-C of a channel. What an effect had in 7 and 8 stays for the next one."""
        self.z[at + 9:at + 13] = bytes((0x30, 1, 0, 0))

    def start_song(self, n):
        self.stop()
        z, h = self.z, self.table(4, n)
        self.setw(VOICES, self.rdw(h))
        fm, psg, mult = self.rd(h + 2), self.rd(h + 3), self.rd(h + 4)
        z[TEMPO_LEFT] = z[TEMPO] = self.rd(h + 5)
        h += 6
        for base, home, count, size in ((SONG_FM, DRUM, fm, 4), (SONG_PSG, TONE, psg, 6)):
            for i in range(count):
                at = home + SIZE * i
                z[at], z[at + 1], z[at + 2] = z[base + 2 * i], z[base + 2 * i + 1], mult
                for k in range(size):
                    z[at + 3 + k] = self.rd(h + k)
                self.blank(at)
                h += size
        z[NOW] = 0x80

    def music_channel(self, ch):
        """The music's channel that an effect on this channel of the chip takes. Its note ends on the way. For FM 3 the
        table names the drums' row of bytes, not the channel they sound on, so drums go on through such an effect."""
        if not ch & 0x80:
            self.fm(0x28, ch)
        self.z[SLOT] = ch - 2 & 0xFF
        return self.w(SONGS + 2 * self.z[SLOT])

    def start_sound(self, n):
        z, h = self.z, self.table(6, n)
        self.setw(EFFECT_VOICES, self.rdw(h))
        z[PART] = z[0x1C0E] = 0
        mult, a = self.rd(h + 2), h + 4
        for _ in range(self.rd(h + 3)):
            z[self.music_channel(self.rd(a + 1))] |= 4
            at = self.w(EFFECTS + 2 * z[SLOT])
            z[at], z[at + 1], z[at + 2] = self.rd(a), self.rd(a + 1), mult
            for k in range(4):
                z[at + 3 + k] = self.rd(a + 2 + k)
            self.blank(at)
            z[self.w(SPECIALS + 2 * z[SLOT])] |= 4
            a += 6
        z[NOW] = 0x80

    # ---- a channel -------------------------------------------------------------
    def count(self):
        a = self.ix + 10
        self.z[a] = self.z[a] - 1 & 0xFF
        return not self.z[a]

    def step(self):
        z, ix = self.z, self.ix
        if self.count():
            self.read()
            self.frequency(self.shaped())
            if self.w(ix + 0xC) and not z[ix] & 6:
                self.fm(0x28, z[ix + 1] | 0xF0)
            return
        z[ix + 0x21] = z[ix + 0x21] - 1 & 0xFF
        if not z[ix + 0x21]:
            self.key_off_now()
            return
        if z[ix] & 0x20:
            self.slide()
        self.frequency(self.shaped())

    def key_off(self):
        if not self.z[self.ix] & 6:
            self.key_off_now()

    def slide(self):
        ix = self.ix
        f = self.w(ix + 0xC) + s8(self.z[ix + 0xF]) & 0xFFFF
        low = f & 0x7FF
        if low <= 0x27E:
            f += 0xFA80
        elif low > 0x4FE:
            f += 0x580
        self.setw(ix + 0xC, f & 0xFFFF)

    def shaped(self):
        z, ix = self.z, self.ix
        f = self.w(ix + 0xC)
        if not 1 <= z[ix + 7] <= 0x80:
            return f
        at = self.table(8, z[ix + 7] - 1)
        while True:
            v = self.rd(at + z[ix + 0x10])
            if v < 0x80 or v > 0x84:
                z[ix + 0x10] = z[ix + 0x10] + 1 & 0xFF
                return f + s8(v) * ((z[ix + 0x11] + 1 & 0xFF) or 256) & 0xFFFF
            if v == 0x80:
                z[ix + 0x10] = 0
            elif v == 0x82:
                z[ix + 0x10] = self.rd(at + z[ix + 0x10] + 1)
            elif v == 0x84:
                z[ix + 0x11] = z[ix + 0x11] + self.rd(at + z[ix + 0x10] + 1) & 0xFF
                z[ix + 0x10] = z[ix + 0x10] + 2 & 0xFF
            else:                                       # nothing more is written, not even the start of the note
                z[ix + 0x14] = 0x1F
                raise Over

    def frequency(self, f):
        z, ix = self.z, self.ix
        if z[ix] & 1 and z[ix + 1] == 2:                # an effect does not stop this one
            at = 0x1C12 if z[PART] else 0x1C1A
            for i, r in enumerate((0xAD, 0xAE, 0xAC, 0xA6)):
                v = self.w(ix + 0xC) + self.w(at + 2 * i) & 0xFFFF
                self.fm(r, v >> 8)
                self.fm(r - 4, v)
            return
        if z[ix + 1] & 0x80:
            self.odd.append(self.t)                     # would land in other registers of the FM chip
            return
        self.reg(0xA4, f >> 8)
        self.reg(0xA0, f)

    # ---- the row of bytes -------------------------------------------------------------
    def commands(self):
        """Do the commands in front of a note: (the note's byte, the address after it)."""
        de, self.tied = self.w(self.ix + 3), False
        while True:
            self.all[self.ix].start_of_note = self.drv.place(de)
            b = self.rd(de)
            de += 1
            if b < 0xE0:
                return b, de
            de = self.more(b, de) + 1

    def read(self):
        z, ix = self.z, self.ix
        z[ix] &= ~2
        b, de = self.commands()
        tied = z[ix] & 2
        self.key_off()
        sliding = z[ix] & 0x20
        if z[ix] & 8:
            f = b << 8 | self.rd(de)
            de += 1
            if f:
                f = f + s8(z[ix + 5]) & 0xFFFF
            self.setw(ix + 0xC, f)
            if sliding:
                z[ix + 0xF] = self.rd(de)
                de += 1
            self.length(self.rd(de))
            de += 1
        elif b < 0x80:
            self.length(b)
        else:
            n = b - 0x80
            if n:
                n = n + z[ix + 5] & 0xFF
                self.all[ix].heard = ((n - 1) // 12 & 7) << 4 | (n - 1) % 12
            self.setw(ix + 0xC, self.w((TONE_PITCHES if z[ix + 1] & 0x80 else PITCHES) + 2 * n))
            if sliding:
                z[ix + 0xF] = self.rd(de)               # and the byte after it is not used
                self.length(self.rd(de + 2))
                de += 3
            elif self.rd(de) < 0x80:
                self.length(self.rd(de))
                de += 1
        self.note_ready(de)
        if self.w(ix + 0xC):
            self.event("tie" if tied else "note", z[ix + 0xB], self.all[ix].heard)
        else:
            self.event("rest")

    def length(self, b):
        self.z[self.ix + 0xB] = b * (self.z[self.ix + 2] or 256) & 0xFF

    def note_ready(self, de):
        z, ix = self.z, self.ix
        self.setw(ix + 3, de)
        z[ix + 0xA] = z[ix + 0xB]
        if not z[ix] & 2:
            for i in (0x10, 0x11, 0x12, 0x13, 0x14):
                z[ix + i] = 0
            z[ix + 0x21] = z[ix + 0x22]

    # ---- voices ----------------------------------------------------------------------
    def load_voice(self, at):
        """The pan and the levels first, kept for later; if an effect has the channel, the program keeps the numbers of the
        registers instead, and reads the voice again when it gets the channel back."""
        z, ix = self.z, self.ix
        for i, keep in enumerate((0x1C, 0x15, 0x1D, 0x1E, 0x1F, 0x20)):
            z[ix + keep] = self.reg(z[REGS + i], self.rd(at + i))
        for i in range(6, 26):
            self.reg(z[REGS + i], self.rd(at + i))
        self.levels()

    def levels(self):
        z, ix = self.z, self.ix
        kind = z[ix + 0x1C] & 7
        for reg, keep, first in ((0x40, 0x1D, 7), (0x44, 0x1F, 5), (0x48, 0x1E, 4), (0x4C, 0x20, 0)):
            if kind >= first:
                self.reg(reg, z[ix + 6] + z[ix + keep] & 0xFF)

    # ---- commands ----------------------------------------------------------------------
    def more(self, b, de):
        """Do command b; de is at its first value. Returns the address of its last one."""
        z, ix, a, what = self.z, self.ix, self.rd(de), NAMES.get(b)
        tone = z[ix + 1] & 0x80
        if what in ("volume add", "volume"):
            z[ix + 6] = a + (z[ix + 6] if what == "volume add" else 0) & 0xFF
            if not tone:
                self.levels()
        elif what == "tie":
            if not tone:
                z[ix] |= 2
            de -= 1
        elif what == "voice":
            if not tone:
                z[ix + 8] = a
                self.load_voice(self.w(EFFECT_VOICES if z[PART] else VOICES) + 26 * a)
                if z[ix + 6]:
                    self.levels()                       # once more
        elif what == "end":
            self.end()
        elif what == "jump":
            return self.jump(de)
        elif what == "repeat":
            c = ix + 0x23 + a
            if not z[c]:
                z[c] = self.rd(de + 1)
            z[c] = z[c] - 1 & 0xFF
            return self.jump(de + 2, False) if z[c] else de + 3
        elif what == "call":
            z[ix + 9] = z[ix + 9] - 2 & 0xFF
            self.setw(ix + z[ix + 9], de + 1)
            return self.jump(de, False)
        elif what == "return":
            de = self.w(ix + z[ix + 9])
            z[ix + 9] = z[ix + 9] + 2 & 0xFF
        elif what == "transpose":
            z[ix + 5] = z[ix + 5] + a & 0xFF
        elif what == "slide":
            z[ix] = z[ix] | 0x20 if a == 1 else z[ix] & ~0x22
        elif what == "raw pitch":
            z[ix] = z[ix] | 8 if a == 1 else z[ix] & ~8
        elif what == "ch3":
            z[ix] |= 1
            at = 0x1C12 if z[PART] else 0x1C1A
            for i in range(4):
                self.setw(at + 2 * i, self.w(CH3 + 2 * self.rd(de + i)))
            de += 3
        return de

    def end(self):
        z, ix = self.z, self.ix
        self.event("end")
        z[ix], z[0x1C0E] = 0, 0x1F
        if z[ix + 1] & 0x80:
            self.odd.append(self.t)
            raise Over
        self.key_off_now()
        if z[PART]:
            z[PRIORITY] = 0
            song = self.music_channel(z[ix + 1])
            z[song] &= ~4
            if z[song] & 0x80:
                self.ix = song
                self.load_voice(self.w(VOICES) + 26 * z[song + 8])
                self.ix = ix
        raise Over

    # ---- drums ------------------------------------------------------------------------
    def drums(self):
        """As in smpsz80.py: the low half of a byte is a drum on FM channel 3, the high half one on a tone channel."""
        z, ix = self.z, self.ix
        if not self.count():
            return
        b, de = self.commands()
        if b < 0x80:
            de -= 1
            b = z[ix + 0xC]
        z[ix + 0xC] = b
        if b != 0x80:
            if not z[FM3] & 4 and b & 15:
                self.key_off()
                z[FM3:FM3 + 3] = z[DRUM_FM:DRUM_FM + 3]
                at = self.w(DRUM_HEADS + 2 * ((b & 15) - 1))
                z[FM3 + 3:FM3 + 9] = z[at:at + 6]
                self.blank(FM3)
                self.load_voice(self.w(DRUM_VOICES + 2 * z[FM3 + 8]))
                keep = z[ix + 6]
                z[ix + 6] = z[FM3 + 6] + keep & 0xFF
                if z[ix + 6]:
                    self.levels()
                z[ix + 6] = keep
            if not z[NOISE] & 4 and b & 0x70:
                z[NOISE:NOISE + 3] = z[DRUM_PSG:DRUM_PSG + 3]
                at = self.w(DRUM_TONES + 2 * ((b >> 4 & 7) - 1))
                z[NOISE + 3:NOISE + 9] = z[at:at + 6]
                self.blank(NOISE)
            self.event("note", z[ix + 0xB], b)
        else:
            self.event("rest")
        a = self.rd(de)
        if a < 0x80:
            self.length(a)
            de += 1
        self.note_ready(de)
