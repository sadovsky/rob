"""SMPS on the Z80 as in QuackShot: a branch of its own, close to smpsz80.py in the parts that both use.

Written from the program the Z80 runs in the cartridge. What differs from Phantasy Star III's version:

- 00-60 lengths, 61 a rest, 62-CF notes, D0-DF volumes in one byte, E0-FE commands, see NAMES.
- No drums: the first channel of a song plays nothing and only holds commands.
- A note can begin above or below its pitch, in sixteenths of a half tone (E2, E3, ED, EE).
- The songs' voices lie in a second bank of the ROM, and behind them one transposition for each voice. When an effect
  gives a channel back to the music, the program reads the voice from the songs' bank instead.
- Numbers: 81-9F songs, A0-EF effects, F0-F7 special effects, F8-FB fade, stop, tones off, special effects off.
"""
import re

import smpsz80
from smpsz80 import (ASKED, BANK, CH3MODE, DRUM, DRUMS, EFFECT, FADE, FADE_LEFT, FADE_TIME, FM, LETTER, MODE, NOW, PART, PAUSE, PRIORITY, PSG,
                     SIZE, SPECIAL, TEMPO, TEMPO_LEFT, TIMER_A, TIMER_B, VOICES, Over)

PLACES = {
    "numbers": (0xA0, 0xF0, 0xF0, 0xF8), "notes": (0x61, 0xD0), "far bank": 0x1BFE,
    "psg": 0x0819, "fm": 0x08A3, "parts": 0x08BB, "song fm": 0x0536, "song psg": 0x0544, "slots": (0x063F, 0x062F, 0x064F),
    "regs": 0x0414, "ch3": 0x0B1F, "volumes": 0x0A29, "start": 0x0559, "clear": 0x073A, "fade": 4,
    "commands": 0x09AD, "size": 0x0DC6, "two heads": False, "bend fixed": False, "held": False}
NAMES = ("volume",) * 16 + ("pan", "detune", "from above", "from below", "tie", "vibrato", "volume add", "tie", "gate", "lfo",
         "timer", "nothing", "volume add psg", "from above tied", "from below tied", "voice", "vibrato", "volume base", "end", "noise",
         "vibrato on", "envelope", "jump", "repeat", "call", "return", "transpose to", "transpose", "leave", "tempo", "ch3", "?")
SIZES = (0,) * 16 + (1, 1, 1, 1, 0, 4, 1, 0, 1, 2, 2, 1, 1, 1, 1, 1, 4, 1, 0, 1, 1, 1, 2, 4, 2, 0, 1, 1, 3, 1, 4, 0)


class Driver(smpsz80.Driver):
    name = "SMPS Z80, QuackShot"
    early = .05
    timers = {0x25: "music", 0x26: "effects"}            # the two clocks show by the writes that set them again

    @classmethod
    def find(cls, rom):
        """By the table of commands: the places of its handlers."""
        handlers = b"\x0b\x0a" * 16 + bytes.fromhex("610b 940a 3d0a 540a e40a c50a a60b e40a da0a 720b 8a0a")
        for m in smpsz80.START.finditer(rom):
            a = m.start() + PLACES["commands"]
            if rom[a:a + len(handlers)] == handlers:
                return cls(rom, m.start())
        return None

    def __init__(self, rom, at):
        self.rom, self.at, self.places, self.tables, self.blocks = rom, at, PLACES, 0x8000, []
        self.parts = loads(rom, at)
        self.bank, self.far = banks(rom)
        t = self.place(self.tables)
        self.head = [self.word(t + 2 * i) for i in range(6)]
        self.songs_at, self.effects_at = self.place(self.head[2]), self.place(self.head[3])

    def place(self, a):
        if a & 0x8000:
            return self.bank + a - 0x8000
        to, _, source = max(p for p in self.parts if p[0] <= a)
        return source + a - to

    def image(self):
        z = bytearray(0x2000)
        for to, end, source in self.parts:
            z[to:end] = self.rom[source:source + end - to]
        return z

    def inner(self):
        return self.parts[1:]

    def numbers(self):
        first, last, special, end = self.places["numbers"]
        songs = [n for n in range(0x81, min(self.count(self.songs_at) + 0x81, first)) if self.rom[self.head_of(n) + 2] <= 7 and self.rom[self.head_of(n) + 3] <= 3]
        effects = [first + i for i in range(min(self.count(self.effects_at), last - first)) if self.sound(self.word(self.effects_at + 2 * i))]
        t = self.place(self.head[1])
        return songs + effects + [special + i for i in range(min(self.count(t), end - special)) if self.sound(self.word(t + 2 * i))]

    def sound(self, a):
        """Is this the head of an effect?"""
        a = self.place(a)
        channels = self.rom[a + 5:a + 5 + 6 * self.rom[a + 3]:6]
        return channels and len(channels) <= 6 and not set(channels) - {2, 4, 5, 6, 0x80, 0xA0, 0xC0, 0xE0}

    def count(self, table):
        """How many entries a table of addresses has: up to the first place that one of them names."""
        n, end = 0, min([p for p in map(self.place, self.head) if p > table] or [len(self.rom)])
        while table + 2 * n < end and (self.word(table + 2 * n) & 0x8000 or PLACES["size"] <= self.word(table + 2 * n) < 0x1C00):
            end = min(end, self.place(self.word(table + 2 * n)))
            n += 1
        return n

    def head_of(self, n):
        first, _, special, _ = self.places["numbers"]
        t, i = (self.songs_at, 0x81) if n < first else (self.effects_at, first) if n < special else (self.place(self.head[1]), special)
        return self.place(self.word(t + 2 * (n - i)))

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind=None):
        return parse(self, at, kind)

    def sequencer(self):
        return Sequencer(self)

    def turn(self, reg, value, pc, before):
        return "start" if reg and pc in (self.places["start"], self.places["clear"]) else None

    def spoiled(self, n):
        song, out, (rest, end) = self.song(n), [], self.places["notes"]
        for what in ("note", "length", "voice"):
            for letter in song.tracks:
                if what == "voice" and song.kinds[letter] != FM:
                    continue                            # tone channels have no voices
                rows = [r for r in song.parse(letter) if r[1] == what]
                if rows:
                    a = rows[len(rows) // 2][0] + (what == "voice")
                    rom = bytearray(self.rom)
                    rom[a] += 1 if rom[a] not in (end - 1, rest - 1) else -1
                    out.append(("%s of channel %s at %06X" % (what, letter, a), bytes(rom)))
                    break
        return out


def loads(rom, at):
    """[(from, to, place in the ROM)]: what the game copies into the Z80's RAM, read from the 68000's routine: two
    addresses and a count for each piece. The first routine that loads this program counts."""
    lea, out = rb"[\x41\x43\x45\x47\x49]\xf9", []
    count = rb"[\x32\x34\x36\x38\x3a\x3c]\x3c(..)"
    ram, source = rb"\x00\xa0(..)", rb"(\x00[^\xa0]..)"
    for m in re.finditer(lea + ram + b"(?:" + count + lea + source + b"|" + lea + source + count + b")", rom, re.S):
        to = int.from_bytes(m.group(1), "big")
        n, a = (int.from_bytes(x, "big") for x in ((m.group(2), m.group(3)) if m.group(2) else (m.group(5), m.group(4))))
        if out and not to:
            break
        if a == at or out:
            out.append((to, to + n + 1, a))
    if not out:
        raise ValueError("SMPS on the Z80, but no routine that loads it")
    return out


def banks(rom):
    """(the songs' bank, the voices' bank), from the first variables, which the 68000 writes."""
    def bank(a, b):
        return (a << 1 | b >> 7) << 15
    m = re.search(rb"\x43\xf9\x00\xa0\x1b\xfe\x12\xfc\x00(.)\x12\xfc\x00(.)\x12\xfc\x00(.)\x12\xfc\x00(.)", rom, re.S)
    if not m:
        raise ValueError("SMPS on the Z80, but its banks were not found")
    b = [x[0] for x in m.groups()]
    return bank(*b[2:]), bank(*b[:2])


class Song(smpsz80.Song):
    def __init__(self, drv, n):
        self.drv, self.n = drv, n
        rom, p = drv.rom, drv.places
        self.effect = n >= p["numbers"][0]
        self.at = at = drv.head_of(n)
        v = drv.word(at)
        self.voices_at = drv.place(v) if self.effect or not v & 0x8000 else drv.far + v - 0x8000
        self.tracks, self.kinds, self.flags, self.tempo = {}, {}, {}, 0
        if self.effect:
            self.mult = rom[at + 2]
            rows = [(rom[a + 1], a + 2, None, rom[a]) for a in range(at + 4, at + 4 + 6 * rom[at + 3], 6)]
        else:
            fm, psg, self.mult, self.tempo = rom[at + 2:at + 6]
            f, g = drv.at + p["song fm"], drv.at + p["song psg"]
            rows = [(rom[f + 2 * i + 1], at + 6 + 4 * i, None if i else DRUMS, rom[f + 2 * i]) for i in range(fm)]
            rows += [(rom[g + 2 * i + 1], at + 6 + 4 * fm + 6 * i, None, rom[g + 2 * i]) for i in range(psg)]
        for ch, a, kind, flags in rows:
            letter = "K" if kind else LETTER.get(ch, "?")
            start, kind = drv.place(drv.word(a)), kind or (PSG if ch & 0x80 else FM)
            back = [r[2][0] for r in parse(drv, start, kind) if r[1] == "jump" and r[2][0] <= r[0]]
            self.tracks[letter] = (start, back[-1] if back else 0)
            self.kinds[letter], self.flags[letter] = kind, flags

    def parse(self, letter):
        return parse(self.drv, self.tracks[letter][0], self.kinds[letter])


def parse(drv, a, kind=None, limit=20000, depth=0):
    """[(address, what, values)] in the order of the bytes, as smpsz80.parse."""
    rom, p, out = drv.rom, drv.places, []
    rest, end = p["notes"]
    while len(out) < limit and a < len(rom) - 8:
        b, at = rom[a], a
        a += 1
        if b < rest or kind == DRUMS and b < 0xE0:      # the silent channel takes every byte below E0 for a length
            out.append((at, "length", (b,)))
            continue
        if b < end:
            n = b - rest - 1
            out.append((at, "note", (0, n // 12 + (2 if kind == PSG else 0) << 4 | n % 12)) if n >= 0 else (at, "rest", (0,)))
            continue
        what, n = NAMES[b - 0xD0], SIZES[b - 0xD0]
        v = tuple(rom[a:a + n])
        a += n
        if what in ("jump", "call", "jump unless", "repeat", "leave"):
            v = v[:-2] + (drv.place(v[-2] | v[-1] << 8),)
        out.append((at, what, v))
        if what == "call" and depth < 4:
            out += parse(drv, v[0], kind, limit, depth + 1)
        elif what == "jump" and v[0] > at and depth < 50:
            a = v[0]
        elif what in ("end", "stop hard", "jump", "return", "jump unless"):
            break
    return out


class Sequencer(smpsz80.Sequencer):
    """What differs from Phantasy Star III's."""

    def __init__(self, drv):
        super().__init__(drv)
        self.near, self.asked = True, []
        for a, bank in (BANK, drv.bank), (self.p["far bank"], drv.far):
            self.z[a], self.z[a + 1] = bank >> 16, bank >> 8 & 0x80

    def adopt(self, memory):
        self.z = bytearray(memory)
        for a, b, source in self.drv.inner():
            self.z[a:b] = self.rom[source:source + b - a]
        for a, bank in (BANK, self.drv.bank), (self.p["far bank"], self.drv.far):
            if (memory[a] << 1 | memory[a + 1] >> 7) << 15 != bank:
                self.odd.append(0)

    def music(self, a):
        return bool(self.w(a + 3))

    def rd(self, a):
        a &= 0xFFFF
        return self.rom[(self.drv.bank if self.near else self.drv.far) + a - 0x8000] if a & 0x8000 else self.z[a & 0x1FFF]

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
        """The number from outside reaches the program."""
        z = self.z
        if self.asked:
            z[ASKED] = self.asked.pop(0)
        for a in range(ASKED, ASKED + 3):
            n = z[a]
            if n & 0x80:
                p = self.rd(self.table(0) + (n - 0x81 & 0xFF))
                if z[PRIORITY] <= p:
                    z[NOW], z[PRIORITY] = n, p & 0x7F
                z[a] = 0

    def frame(self):
        self.t += 1
        self.out = []
        if self.turns is None:
            for i, (length, what) in enumerate((((1024 - (self.w(TIMER_A) & 0x3FF)) * 1008, "music"), ((256 - self.z[TIMER_B]) * 16128, "effects"))):
                self.clocks[i] += 262 * 3420
                while self.clocks[i] >= length:
                    self.clocks[i] -= length
                    self.turn(what, False)
        else:
            while self.done < len(self.turns) and self.turns[self.done][1] < self.t + 1:
                what = self.turns[self.done][2]
                self.done += 1
                if what != "start":                     # a start lies inside the pass that the clock before it began
                    self.turn(what, self.turns[self.done:self.done + 1] and self.turns[self.done][2] == "start")
        out, self.out = self.out, []
        return out

    def turn(self, what, started):
        z = self.z
        if what == "music":
            t = self.w(TIMER_A)
            self.fm(0x25, t & 3)
            self.fm(0x24, t >> 2)
            self.fm(0x27, 0x1F | z[CH3MODE])
        else:
            self.fm(0x26, z[TIMER_B])
            self.fm(0x27, 0x2F | z[CH3MODE])
        if not z[MODE] & 0x80 or z[PAUSE]:                  # read, not modeled
            self.odd.append(self.t)
        if what == "music":
            self.tempo_step()
            self.fade_step()
        if started:
            self.take()
        self.command()
        if what == "music":
            z[PART] = 0
            self.run(DRUM, 10)
        else:
            z[PART] = 1
            self.run(EFFECT, 6)
            z[PART] = 0x80
            self.run(SPECIAL, 2)

    def run(self, at, n):
        for self.ix in range(at, at + SIZE * n, SIZE):
            if self.z[self.ix] & 0x80:
                try:
                    if self.ix == DRUM:
                        self.silent_channel()
                    elif self.z[self.ix + 1] & 0x80:
                        self.step_psg()
                    else:
                        self.step_fm()
                except Over:
                    pass

    def silent_channel(self):
        """The first channel of a song: lengths and commands, no notes."""
        if not self.count():
            return
        de = self.w(self.ix + 3)
        while True:
            self.all[self.ix].start_of_note = self.drv.place(de)
            b = self.rd(de)
            de += 1
            if b < 0xE0:
                break
            de = self.more(b, de) + 1
        self.length(b)
        self.note_ready(de)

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

    def bend(self, f):
        """Only one kind of vibrato is left, whatever the byte that switches it on holds."""
        z, a = self.z, self.ix + 7
        keep = z[a]
        if keep:
            z[a] = 0x80
            f = super().bend(f)
            z[a] = keep
        return f

    def frequency(self, f):
        z, ix = self.z, self.ix
        if z[ix] & 4:
            return
        if z[ix] & 1 and z[ix + 1] == 2:
            at = self.own_pitches()
            for i, r in enumerate((0xAD, 0xAE, 0xAC, 0xA6)):
                v = f + self.w(at + 2 * i) & 0xFFFF
                self.fm(r, v >> 8)
                self.fm(r - 4, v)
            return
        self.reg(0xA4, f >> 8)
        self.reg(0xA0, f)

    def levels(self):
        near, self.near = self.near, self.near and bool(self.z[PART])
        super().levels()
        self.near = near

    def music_voice(self, n):
        """Voice n, read from the voices' bank if this is the music."""
        for i in range(4):
            self.reg(0x80 + 4 * i, 0xFF)
        self.z[self.ix + 8] = n
        self.near = bool(self.z[PART])
        self.load_voice(self.voice_at(n))
        self.near = True

    def end(self, de):
        z, me = self.z, self.ix
        z[me] &= 0x7F
        self.event("end")
        z[0x1C15] = 0x1F
        self.key_off()
        self.ix, self.iy, song = self.slots(z[me + 1])
        if z[PART]:
            z[PRIORITY] = 0
            voices = self.w(VOICES)
            if z[self.iy] & 0x80 and z[me + 1] == z[self.iy + 1]:
                song, voices = self.iy, self.w(self.iy + 0x2A)
            self.ix = ix = song
            z[ix] &= ~4
            if z[ix + 1] & 0x80:
                if z[ix] & 1 and z[ix + 0x1A] & 0x80:
                    self.psg(z[ix + 0x1A])
            elif z[ix] & 0x80:
                if z[ix + 1] == 2:
                    self.ch3_mode(0x4F if z[ix] & 1 else 0xF)
                self.load_voice(voices + 25 * z[ix + 8])    # a flaw: from the songs' bank, whoever gets the channel back
        self.ix = me
        raise Over

    def common(self, what, a, de):
        """The commands that smpsz80.py has too. The address of the last value, or None."""
        z, ix = self.z, self.ix
        tone = z[ix + 1] & 0x80
        if what == "pan":
            self.pan(0x3F, a)
        elif what == "stop hard":
            self.silence_voice()
            self.end(de)
        elif what == "tie":
            z[ix] |= 2
            de -= 1
        elif what == "gate":
            z[ix + 0x1E] = z[ix + 0x1F] = a * z[ix + 2] & 0xFF
        elif what == "lfo":
            self.fm(0x22, a)
            de += 1
            self.pan(0xC0, self.rd(de))
        elif what == "volume add psg":
            if tone:
                z[ix] &= ~0x10
                z[ix + 0x17] = z[ix + 0x17] - 1 & 0xFF
                z[ix + 6] = z[ix + 6] + a & 0xFF
        elif what == "end":
            self.end(de)
        elif what == "noise":
            if not z[ix + 1] & 4:
                self.psg(0xDF)
                z[ix + 0x1A] = a
                z[ix] = z[ix] | 1 if a else z[ix] & ~1
                self.psg(a or 0xFF)
        elif what == "jump":
            return self.jump(de)
        elif what == "repeat":
            c = ix + 0x28 + a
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
        elif what == "transpose to":
            z[ix + 5] = a
        elif what == "ch3":
            if z[ix + 1] == 2:
                z[ix] |= 1
                at = self.own_pitches()
                for i in range(4):
                    self.setw(at + 2 * i, self.w(self.p["ch3"] + 2 * self.rd(de + i)))
                self.ch3_mode(0x4F)
            de += 3
        else:
            return None
        return de

    def command(self):
        z, n, (first, last, special, end) = self.z, self.z[NOW], self.p["numbers"]
        if not n & 0x80 or n == 0xFF:
            self.stop()
        elif n < first:
            if n > 0x80:
                self.start_song(n - 0x81)
        elif n < last:
            self.start_sound(6, n - first, 0)
        elif n < end:
            self.start_sound(2, n - special, 0x80)
        else:
            z[PRIORITY] = 0
            z[NOW] = 0x80
            if n == 0xF8:
                z[FADE], z[FADE_TIME], z[FADE_LEFT] = 0x50, 4, 4
                self.fade_start()
            elif n == 0xF9:
                self.stop()
            elif n == 0xFA:
                self.quiet_psg()
            elif n == 0xFB:
                z[PART] = 0x80
                for self.ix in (SPECIAL, SPECIAL + SIZE):
                    if z[self.ix] & 0x80:
                        try:
                            self.end(self.w(self.ix + 3))
                        except Over:
                            pass
            else:
                self.odd.append(self.t)

    def read(self):
        z, ix = self.z, self.ix
        de = self.w(ix + 3)
        z[ix] &= ~0x12
        while True:
            self.all[ix].start_of_note = self.drv.place(de)
            b = self.rd(de)
            de += 1
            if b < 0xD0:
                break
            de = self.more(b, de) + 1
        self.key_off()
        tied = z[ix] & 2
        if b >= 0x61 or z[ix] & 0x20:
            if b < 0x61:                                # a new length, and the last note slides on
                b = z[ix + 0x11]
                de -= 1
            z[ix + 0x11] = b
            if b - 0x62 & 0x80:                         # or no note at all yet
                self.rest()
            else:
                self.setw(ix + 0xD, self.note_pitch(b - 0x62 & 0xFF))
                n = b - 0x62 + z[ix + 5] & 0xFF
                self.all[ix].heard = (n // 12 + 2 if z[ix + 1] & 0x80 else n // 12 & 7) << 4 | n % 12
            b = self.rd(de)
            de += b < 0x61
        if b < 0x61:
            self.length(b)
        self.note_ready(de)
        if z[ix] & 0x10:
            self.event("rest")
        else:
            self.event("tie" if tied else "note", z[ix + 0xC], self.all[ix].heard)

    def note_ready(self, de):
        super().note_ready(de)
        if not self.z[self.ix] & 2:
            self.z[self.ix + 0x23] = 0

    def note_pitch(self, n):
        z, ix, p = self.z, self.ix, self.p
        n = n + z[ix + 5] & 0xFF
        if z[ix + 1] & 0x80:
            return self.w(p["psg"] + 2 * n)
        high, n = n // 12 * 8, n % 12
        z[ix + 0x14] = n
        k = n + z[ix + 0x13] & 0xFF
        if k & 0x80:
            k, high = k + 12 & 0xFF, high - 8
        elif k >= 12:
            k, high = k - 12, high + 8
        f = self.w(p["fm"] + 2 * k) | (high & 0xFF) << 8
        if z[ix] & 0x20:
            z[ix] &= ~0x20
            a = (n << 4) + z[ix + 0x12] & 0xFF
            a = a if a < 0xBF else a - 0xC0 & 0xFF
            f = f + z[p["parts"] + a] & 0xFFFF
        return f

    def volume(self, v):
        """Sets the volume; during a fade the song has no say."""
        z, ix = self.z, self.ix
        if z[FADE]:
            return
        z[ix + 6] = v & 0xFF
        if not z[ix + 1] & 0x80:
            self.levels()

    def more(self, b, de):
        if b < 0xE0:
            z, ix = self.z, self.ix
            if z[ix + 1] & 0x80:
                z[ix + 6] = (b & 15) + z[ix + 0xF] & 0xFF
            else:
                self.volume(z[self.p["volumes"] + (b & 15)] + z[ix + 0xF])
            return de - 1
        a, what = self.rd(de), NAMES[b - 0xD0]
        to = self.common(what, a, de)
        return self.own(what, a, de) if to is None else to

    def own(self, what, a, de):
        z, ix = self.z, self.ix
        tone = z[ix + 1] & 0x80
        if what == "detune":
            if not tone:
                z[ix + 0x10] = a
        elif what.startswith("from "):
            z[ix] |= 0x22 if what.endswith("tied") else 0x20
            if what.startswith("from above"):
                z[ix + 0x12], z[ix + 0x13] = a, a >> 4
            else:
                z[ix + 0x12], z[ix + 0x13] = 0xC0 - a & 0xFF, (-a & 0xFF) >> 4 | 0xF0
        elif what == "volume add":
            if not tone:
                z[ix + 6] = z[ix + 6] + a & 0xFF
                self.levels()
        elif what == "volume base":
            z[ix + 0xF] = a
        elif what == "timer":
            z[TIMER_A], z[TIMER_A + 1] = a, self.rd(de + 1)
            de += 1
        elif what == "tempo":
            z[TEMPO_LEFT] = z[TEMPO] = a
        elif what == "nothing":
            pass
        elif what == "envelope":
            if tone:
                z[ix + 8] = a
        elif what == "vibrato on":
            z[ix + 7] = a
        elif what == "vibrato":
            self.setw(ix + 0x20, de)
            z[ix + 7] = 0x80
            z[ix + 0x24], z[ix + 0x25], z[ix + 0x26], z[ix + 0x27] = self.rd(de), self.rd(de + 1), self.rd(de + 2), self.rd(de + 3) >> 1
            de += 3
        elif what == "leave":                           # the last time round, a loop ends here
            c = ix + 0x28 + a
            if z[c] - 1 & 0xFF:
                return de + 2
            z[c] = 0
            return self.jump(de + 1, False)
        elif what == "voice":
            if tone:
                return de
            if not self.rd(de + 1) & 0x80:
                z[ix] |= 0x10                           # the next note only lasts, if no command follows
            self.music_voice(a)
            if not z[PART]:
                z[ix + 5] = self.rom[self.drv.far + 0x4B0 + a]
        else:
            self.odd.append(self.t)
        return de
