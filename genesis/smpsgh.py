"""SMPS on the 68000 in the form of Gunstar Heroes: songs, effects, a model of its sequencer.

Written from the driver's own code in the game. The bytes of a song and most of its commands are those of smps.py, but
the code is another: two effects can't take each other's channels back, notes can follow a curve (commands F1 and F4),
the drums and voices are numbers for a player on the Z80, which refuses drums while a long sample plays. Dynamite Headdy has the same sequencer with other numbers and
another sample player, which ranks its samples (Headdy, HeaddySequencer).

The model keeps the driver's work RAM byte for byte (place 0 is FFF800), flaws included.
"""
import re

import chiplog
from smps import CARRIERS, FM, LETTER, LEVEL_REGS, PSG, SMP, VOICE_REGS, Over, FrameOver, s8, s16

NAMES = ("pan", "detune", "flag", "stop hard", "pan moves", "volume add", "volume add", "tie", "gate", "lfo", "tempo",
         "start number", "volume add quietly", "register", "register for all", "voice", "vibrato", "curve", "end", "noise",
         "curve", "envelope", "jump", "repeat", "call", "return", "multiplier", "transpose", "vibrato on", "vibrato off",
         "channel 3 pitches", "more")
SIZES = (1, 1, 1, 0, None, 2, 1, 0, 1, 2, 1, 1, 1, 2, 2, 1, 4, 2, 0, 1, 1, 1, 2, 4, 2, 0, 1, 1, 0, 0, 4, None)
MORE = (4, 1, 1, 2, 0)
# places in the work RAM
PRIORITY, TEMPO_LEFT, TEMPO, FLAG, FADE, FADE_TIME, IN_DRUMS, NOW, ASKED, PART, CH3 = 0, 1, 2, 3, 4, 6, 8, 9, 10, 14, 15
SONG_VOICES, SPECIAL_VOICES, DUCK, DRUM, MUSIC, TONE, EFFECT, SPECIAL, SIZE = 0x20, 0x24, 0x28, 0x40, 0x70, 0x190, 0x220, 0x340, 0x30
OF_MUSIC = {2: 0xD0, 4: 0x100, 5: 0x130, 0x80: 0x190, 0xA0: 0x1C0, 0xC0: 0x1F0, 0xE0: 0x1F0}
OF_EFFECTS = {2: 0x220, 4: 0x250, 5: 0x280, 0x80: 0x2B0, 0xA0: 0x2E0, 0xC0: 0x310, 0xE0: 0x310}
FRAME = re.compile(rb"\x42(?:\x39\x00\xff|\x38)\xf8\x0e\x4a(?:\x39\x00\xff|\x38)\xf8\x07\x66", re.S)
TABLES = {"fnum": rb"\x04\x05\x00\x80\x67.\xda\x2d\x00\x08\x02\x85\x00\x00\x00\x7f\x8a\xfc\x00\x0c\x48\x45\xe3\x4d\x41\xfa",
          "period": rb"\x04\x05\x00\x81\x65.\xda\x2d\x00\x08\x02\x45\x00\x7f\xe3\x4d\x41\xfa",
          "curves": rb"\x10\x2d\x00\x0a\x02\x40\x00\x7f\x67.\x41\xfa", "envelopes": rb"\x10\x2d\x00\x0b\x67.\x41\xfa",
          "priorities": rb"\x41\xfa(?=..\x43(?:\xf9\x00\xff\xf8\x0a|\xf8\xf8\x0e))", "songs": rb"\x49\xfa(?=..\x04\x07\x00\x81\xe5\x4f)",
          "effects": rb"\x4e\x75\x41\xfa(?=..\x04\x07\x00.\xe5\x4f)|\x41\xfa(?=..\x04\x07\x00\xa0\xe5\x4f)"}


class Driver:
    name = "SMPS 68000 (Gunstar Heroes)"
    own = {}
    names, sizes, more = NAMES, SIZES, MORE             # the commands of a track, and the bytes after them
    watch = 0x1FF6                                      # the Z80's sign that a long sample plays

    @classmethod
    def find(cls, rom):
        m, at = FRAME.search(rom), {}
        for name, pattern in TABLES.items() if m else ():
            t = re.search(pattern, rom[m.start():m.start() + 0x4000], re.S)
            if not t:
                return None
            a = m.start() + t.end()
            at[name] = a + s16(rom[a] << 8 | rom[a + 1])
        return (Headdy if rom[m.start() + 1] == 0x38 else cls)(rom, m.start(), at) if m else None

    def __init__(self, rom, frame, at):
        self.rom, self.frame, self.places, self.work = rom, frame, at, 0xFFF800
        code = rom[frame:frame + 0x1000]
        i = code.index(b"\x10\x2d\x00\x20\x53\x40\xe5\x48\x20\x7b\x00") + 10
        self.pans = frame + i + s8(code[i + 1])
        self.find_samples(code)

    def find_samples(self, code):
        rom, frame = self.rom, self.frame
        self.last_song = rom[code.index(b"\x0c\x07\x00\x80\x67") + frame + 13]
        i = code.index(b"\x04\x00\x00\x89\x10\x3b\x00") + 6
        self.drum_speeds = frame + i + s8(code[i + 1])
        i = re.search(rb"\x1f\xf8\x10\xfc\x00(.)\x10\xfc\x00(.)\x10\xfc\x00(.)\x10\xbc\x00(.)", rom[frame:frame + 0x1000], re.S).groups()
        lo, hi, bank, low = (x[0] for x in i)
        self.samples = (bank << 1 | low >> 7) << 15 | (hi << 8 | lo) & 0x7FFF

    def u16(self, a):
        return self.rom[a] << 8 | self.rom[a + 1]

    def u32(self, a):
        return int.from_bytes(self.rom[a:a + 4], "big")

    def numbers(self):
        """The numbers with data behind them: a table ends where the first thing it points at begins."""
        out = []
        for first, last, table in self.ranges():
            end = len(self.rom)
            for n in range(first, last + 1):
                at = table + 4 * (n - first)
                v = self.u32(at)
                if at >= end or not 0 < v < len(self.rom) - 16:
                    break
                end = min(end, v if v > at else end)
                out.append(n)
        return out

    def ranges(self):
        return (0x81, self.last_song, self.places["songs"]), (0xA0, 0xDF, self.places["effects"])

    def header(self, n):
        """(what, where): a song, an effect, or a special effect, which has channels of its own."""
        for (first, last, table), what in zip(self.ranges(), ("song", "effect", "special", "effect")):
            if first <= n <= last:
                return what, self.u32(table + 4 * (n - first))
        return None, 0

    def song(self, n):
        return Song(self, n)

    def sample_frames(self, n):
        """How long number n (E0 and up) plays, at 60 Hz. Twelve bytes a sample: place, length in bytes of two, ..., speed.
        The player takes 207 Z80 clocks and 13 more per step of speed for each of the two; measured, and exact."""
        r = self.rom[self.samples + 12 * (n - 0xE0):][:12]
        return 2 * (r[3] << 8 | r[2]) * (207 + 13 * (r[11] or 256)) / (228 * 262)

    def busy_frames(self, rows, line, frame, first, frames):
        """For songcheck.py: does a long sample play when the driver begins frame 0, 1, 2...? As the game's log has it: the
        68000 reserves the player with a number from 88 on, the Z80 writes its own sign (the watched byte)."""
        at, now, out = [], False, []
        for clock, chip, reg, value, who, _ in chiplog.registers(rows):
            if chip == "watch" and reg == 0:
                at.append((clock, bool(value)))
            elif chip == "mail" and value >= 0x88:
                at.append((clock, True))
        for k in range(frames):
            while at and at[0][0] < line + (first + k) * frame:
                now = at.pop(0)[1]
            out.append(now)
        return out

    def parse(self, at, kind):
        return parse(self, at, kind)

    def channel(self, n, ch):
        """The channel that number n plays on where its data says ch."""
        return ch

    def sequencer(self):
        return Sequencer(self)

    def spoiled(self, n):
        """[(what, ROM)]: the ROM with one byte of sound n changed."""
        song, out = self.song(n), []
        for what, test, add in (("note", lambda r: r[1] == "note", 0), ("length", lambda r: r[1] == "length", 0),
                                ("volume", lambda r: r[1] == "volume add", 1), ("voice", lambda r: r[1] == "voice", 1)):
            for letter in song.tracks:
                rows = [r for r in song.parse(letter) if test(r)]
                if rows:
                    a = rows[len(rows) // 2][0] + add
                    rom = bytearray(self.rom)
                    rom[a] += 1 if rom[a] not in (0xDF, 0x7F, 0xFF) else -1
                    out.append(("%s of channel %s at %06X" % (what, letter, a), bytes(rom)))
                    break
        return out


def driver_file(rom):
    """How to start a sound, for songplay.py and soundmap.py."""
    d = Driver.find(rom)
    return d and {"family": d.name, "boot": 300, "stub": "FFE000", "stack": "FFFE00", "frame": ["%06X" % d.frame], "request": "FFF80A",
                  "request_bytes": 4, "stop": 0xF9, "mailbox": "1FFF", "calls": [],
                  "ranges": [["song", "81", "%X" % d.last_song], ["effect", "A0", "DF"], ["sample", "E0", "F5"], ["command", "F6", "F9"]],
                  **d.own}


class Headdy(Driver):
    """Dynamite Headdy and Alien Soldier."""
    name = "SMPS 68000 (Dynamite Headdy)"
    watch = 0x1FFC                                      # the rank of the sample that plays, and after it whose it is
    def find_samples(self, code):
        i = code.index(b"\xe7\x40\x47\xfb\x00") + 4     # eight bytes each: place, speed, rank, pan
        self.drum_table = self.frame + i + s8(code[i + 1])
        i = code.index(b"\xe7\x47\x41\xf9") + 4
        self.samples = self.u32(self.frame + i)
        near = re.compile(rb"\x0c\x07\x00\x81\x65\x00..\x0c\x07\x00(.)\x65\x00..\x0c\x07\x00(.)\x65\x00..\x0c\x07\x00(.)", re.S)
        song_end, self.special, self.special_end = (x[0] for x in near.search(code).groups())
        self.last_song = song_end - 1
        self.sample_end = re.search(rb"\x0c\x07\x00(.)\x65\x00..\x4e\x75\x04\x07\x00\x10", code, re.S).group(1)[0]
        m = re.search(rb"\x0c\x07\x00(.)\x65\x00..\x4e\x75\x41\xfa..\x06\x47\x00(.)", code, re.S)
        self.low_end, self.low = m.group(1)[0], m.group(2)[0]
        self.own = {"stub": "FF7000", "stop": 4, "mailbox": "1FFE", "ranges": [
            [what, "%02X" % a, "%02X" % (b - 1)] for what, a, b in (
                ("command", 1, 5), ("sample", 0x10, self.sample_end), ("effect", 0x40, self.low_end), ("song", 0x81, song_end),
                ("effect", song_end, self.special), ("special", self.special, self.special_end))]}

    def ranges(self):
        a, n = self.places["effects"], self.last_song + 1           # one table, in three parts
        return ((0x81, self.last_song, self.places["songs"]), (n, self.special - 1, a),
                (self.special, self.special_end - 1, a + 4 * (self.special - n)), (0x40, self.low_end - 1, a + 4 * (0x40 + self.low)))

    def sequencer(self):
        return HeaddySequencer(self)

    def sample_frames(self, at):
        """How long a sample plays, at 60 Hz, from its row in a table. Measured with all 24; right to a tenth of a frame."""
        r = self.rom[at:at + 5]
        a = (r[0] << 8 | r[1]) << 8 | (r[3] << 8 | r[2]) & 0x7FFF
        return (5000 + 2 * (self.rom[a + 3] << 8 | self.rom[a + 2]) * (176.7 + 13 * r[4])) / (228 * 262)

    def busy_frames(self, rows, line, frame, first, frames):
        """For songcheck.py: what the Z80 wrote into its two signs before the driver's first write in frame 0, 1, 2..., with
        None where the 68000 started a sample: [[(byte, value) or None]]."""
        at, now, out, begun = [], [], [], {}
        for clock, chip, reg, value, who, _ in chiplog.registers(rows):
            if not who:
                begun.setdefault((clock - line) // frame, clock)
            if chip in ("watch", "mail"):
                at.append((clock, (reg, value) if chip == "watch" else None))
        for k in range(frames):
            while at and at[0][0] < begun.get(first + k, line + (first + k) * frame):
                now.append(at.pop(0)[1])
            out.append(now)
            now = []
        return out


class Song:
    def __init__(self, drv, n):
        self.drv, self.n = drv, n
        rom, (self.what, self.at) = drv.rom, drv.header(n)
        self.effect, at = self.what != "song", self.at
        self.voices_at, self.entries, self.tracks = at + drv.u16(at), [], {}
        if self.effect:
            self.mult, self.tempo = rom[at + 2], 0
            for a in range(at + 4, at + 4 + 6 * rom[at + 3], 6):
                ch = drv.channel(n, rom[a + 1])
                self.entries.append((LETTER.get(ch, "?"), PSG if ch & 0x80 else FM, at + drv.u16(a + 2), OF_EFFECTS.get(ch) if self.what == "effect" else
                                     SPECIAL + SIZE if ch & 0x80 else SPECIAL))
        else:
            fm, psg, self.mult, self.tempo = rom[at + 2:at + 6]
            a = at + 6
            for i in range(fm):
                self.entries.append(("KABCHIJ"[i], FM if i else SMP, at + drv.u16(a), DRUM + SIZE * i))
                a += 4
            for i in range(psg):
                self.entries.append(("DEF"[i], PSG, at + drv.u16(a), TONE + SIZE * i))
                a += 6
        for letter, kind, a, _ in self.entries:
            jumps = [r[2][0] for r in drv.parse(a, kind) if r[1] == "jump" and r[2][0] <= r[0]]
            self.tracks[letter] = (a, jumps[-1] if jumps else 0)

    def voice(self, v):
        return self.drv.rom[self.voices_at + 25 * v:self.voices_at + 25 * v + 25]

    def is_effect(self):
        return self.effect

    def effect_kind(self):
        return self.entries[0][1]

    def parse(self, letter):
        return self.drv.parse(self.tracks[letter][0], next(e[1] for e in self.entries if e[0] == letter))


def parse(drv, a, kind, limit=20000, depth=0):
    """[(address, what, values)] in the order of the bytes, called parts where they are called. Jump, call: the target."""
    out, rom, more = [], drv.rom, drv.more
    while len(out) < limit and a < len(rom) - 8:
        b, at = rom[a], a
        a += 1
        if b < 0x80:
            out.append((at, "length", (b,)))
        elif b == 0x80:
            out.append((at, "rest", (0,)))
        elif b < 0xE0:
            n = b - 0x81
            out.append((at, "note", (0, n // 12 + (2 if kind == PSG else 0) << 4 | n % 12)))
        else:
            n = drv.sizes[b - 0xE0]
            if b == 0xE4:
                n = 5 if rom[a] else 1
            elif b == 0xFF:
                n = 1 + (more[rom[a]] if rom[a] < len(more) else 0)
            v = tuple(rom[a:a + n])
            a += n
            if b in (0xF6, 0xF8):
                v = (a - 1 + s16(v[0] << 8 | v[1]),)
            elif b == 0xF7:
                v = v[:2] + (a - 1 + s16(v[2] << 8 | v[3]),)
            out.append((at, drv.names[b - 0xE0], v))
            if b == 0xF8 and depth < 4:
                out += parse(drv, v[0], kind, limit, depth + 1)
            elif b == 0xF6 and v[0] > at and depth < 50:
                a = v[0]
            elif b in (0xF2, 0xE3, 0xF6, 0xF9):
                break
    return out


class Track:
    """A place for a channel in the work RAM, for the events."""

    def __init__(self, seq, at, letter="?"):
        self.seq, self.at_ram, self.letter, self.start_of_note = seq, at, letter, 0

    def get(self, i):
        return self.seq.z[self.at_ram + i]

    @property
    def kind(self):
        return SMP if self.at_ram == DRUM else PSG if self.get(1) & 0x80 else FM

    @property
    def voice_no(self):
        return self.get(0xB)

    @property
    def level(self):
        v = self.get(9)
        return max(0, 15 - v) if self.kind == PSG else max(0, 19 - (v & 0x7F) // 4) if self.kind == FM else 15

    @property
    def stopped(self):
        return not self.get(0) & 0x80


class Sequencer:
    def __init__(self, drv):
        self.drv, self.rom, self.z = drv, drv.rom, bytearray(0x600)
        self.z[NOW] = 0x80
        self.out, self.events, self.shown, self.t, self.fresh = [], [], [], -1, False
        self.sample_left, self.busy, self.busy_log = 0, False, None     # the log's busy_frames(), or else an estimate
        self.all = {DRUM + SIZE * i: Track(self, DRUM + SIZE * i) for i in range(24)}

    # ---- memory and chips ---------------------------------------------------------
    def w(self, a):
        return self.z[a] << 8 | self.z[a + 1]

    def setw(self, a, v):
        self.z[a], self.z[a + 1] = v >> 8 & 0xFF, v & 0xFF

    def l(self, a):
        return int.from_bytes(self.z[a:a + 4], "big") & 0xFFFFFF

    def setl(self, a, v):
        self.z[a:a + 4] = v.to_bytes(4, "big")

    def fm(self, reg, v):
        self.out.append(("fm", reg, v & 0xFF))

    def psg(self, v):
        self.out.append(("psg", None, v & 0xFF))

    def reg(self, reg, v):
        """A register of this channel. Tone channels have none, but the driver adds their number all the same."""
        ch = self.z[self.ix + 1]
        self.fm(reg + (ch & ~4) & 0xFF | (0x100 if ch & 4 else 0), v)

    def pan(self, v):
        self.write(0xB4, v)

    def write(self, reg, v):
        if not self.z[self.ix] & 4:
            self.reg(reg, v)

    # ---- what the tools ask for ------------------------------------------------------
    @property
    def tracks(self):
        return [t for t in self.shown if t.at_ram < EFFECT]

    @property
    def effects(self):
        return [t for t in self.shown if t.at_ram >= EFFECT]

    def playing(self):
        return self.fresh or any(not t.stopped for t in self.shown)

    def event(self, what, *more):
        if self.all[self.ix] in self.shown:             # not an effect that the song starts
            self.events.append((self.t, self.all[self.ix], what) + more)

    def call(self, number, d1=0):
        self.z[ASKED] = number & 0xFF
        return []

    def start(self, n):
        self.shown = []
        for letter, _, _, at in self.drv.song(n).entries:
            self.all[at].letter = letter
            self.shown.append(self.all[at])
        self.fresh = True
        return self.call(n)

    start_effect = start

    # ---- a frame ---------------------------------------------------------------------
    def frame(self):
        self.t += 1
        self.out, self.fresh, z = [], False, self.z
        z[PART] = 0
        self.sample_left -= 1
        self.player_state()
        self.duck()
        self.tempo_step()
        self.fade_step()
        if any(z[ASKED:ASKED + 4]):
            self.take()
        try:
            self.command()
            self.ix = DRUM
            if z[DRUM] & 0x80:
                self.drums()
            z[IN_DRUMS] = 0
            self.run(MUSIC, 9)
            z[PART] = 0x80
            self.run(EFFECT, 6)
            z[PART] = 0x40
            self.run(SPECIAL, self.specials)
        except FrameOver:
            pass
        out, self.out = self.out, []
        return out

    def player_state(self):
        self.busy = self.busy_log[self.t] if self.busy_log else self.sample_left > 0

    def run(self, at, n):
        for i in range(n):
            self.ix = at + SIZE * i
            if self.z[self.ix] & 0x80:
                try:
                    (self.step_psg if self.z[self.ix + 1] & 0x80 else self.step_fm)()
                except Over:
                    pass

    def music(self):
        """(place, tone channel?) of the channels of the song, without the drums."""
        return [(MUSIC + SIZE * i, i > 5) for i in range(9) if self.z[MUSIC + SIZE * i] & 0x80]

    def duck(self):
        """An effect may make the song softer, and later louder again."""
        z = self.z
        k = z[DUCK]
        if k in (0, 2):
            return
        for self.ix, tone in self.music():
            by, a = z[DUCK + 1 + tone], self.ix + 9
            z[a] = z[a] + (-by if k & 0x80 else by) & 0xFF
            if tone and (k & 0x80 or z[a] < 0x10):
                self.psg_level(z[a])
            elif not tone and (k & 0x80 or not z[a] & 0x80):
                self.levels()
        z[DUCK] = 0 if k & 0x80 else 2

    def tempo_step(self):
        z = self.z
        if z[TEMPO]:
            z[TEMPO_LEFT] = z[TEMPO_LEFT] - 1 & 0xFF
            if not z[TEMPO_LEFT]:
                z[TEMPO_LEFT] = z[TEMPO]
                for a in range(DRUM, DRUM + 10 * SIZE, SIZE):
                    if z[a] & 0x80:
                        z[a + 0xE] = z[a + 0xE] + 1 & 0xFF

    def fade_step(self):
        z = self.z
        if not z[FADE]:
            return
        if z[FADE_TIME]:
            z[FADE_TIME] -= 1
            return
        z[FADE] -= 1
        if not z[FADE]:
            self.stop_all()
            return
        z[FADE_TIME] = 3
        for self.ix, tone in self.music():
            z[self.ix + 9] = z[self.ix + 9] + 1 & 0xFF
            if z[self.ix + 9] >= (0x10 if tone else 0x80):
                z[self.ix] &= 0x7F
            elif tone:
                self.psg_level(z[self.ix + 9])
            else:
                self.levels()

    # ---- numbers ---------------------------------------------------------------------
    def take(self):
        z, best = self.z, self.z[PRIORITY]
        for a in range(ASKED, ASKED + 4):
            n, z[a] = z[a], 0
            if n >= 0x81:
                p = self.rom[self.drv.places["priorities"] + n - 0x81]
                if p >= best:
                    best, z[NOW] = p, n
        if not best & 0x80:
            z[PRIORITY] = best

    def command(self):
        z = self.z
        n, z[NOW] = z[NOW], 0x80
        if n < 0x80:
            self.stop_all()
        elif self.start_number(n):
            pass
        elif 0xE0 <= n < 0xF6:
            self.out.append(("sample", 0, n + 0xA8 & 0x7F))
            self.busy, self.sample_left = True, self.drv.sample_frames(n)
        elif n == 0xF6:
            self.stop_specials()
            z[FADE_TIME], z[FADE], z[DRUM] = 3, 0x28, 0
        elif n == 0xF7:
            self.stop_effects()
        elif n == 0xF8:
            self.stop_specials()
        elif n == 0xF9:
            self.stop_all()

    def start_number(self, n):
        what, at = self.drv.header(n)
        if what == "song":
            self.start_song(at)
            raise FrameOver                             # nothing else is done in this frame
        if what:
            (self.start_sound if what == "effect" else self.start_special)(at)
        return what

    def stop_all(self):
        self.fm(0x2B, 0x80)
        self.fm(0x27, 0)
        self.z[:0x390] = bytes(0x390)
        self.z[NOW] = 0x80
        for i in (2, 1, 0):
            self.fm(0x28, i)
            self.fm(0x28, i + 4)
        for i in range(3):
            for o in range(4):
                for part in (0, 0x100):
                    self.fm(part | 0x40 + i + 4 * o, 0x7F)
        for v in (0x9F, 0xBF, 0xDF, 0xFF):
            self.psg(v)

    def start_song(self, h):
        z, rom = self.z, self.rom
        self.stop_effects()
        self.stop_specials()
        self.fm(0x27, 0)
        z[1:0x220] = bytes(0x21F)
        z[NOW] = 0x80
        self.setl(SONG_VOICES, h + self.drv.u16(h))
        fm, psg, mult, tempo = rom[h + 2:h + 6]
        z[TEMPO] = z[TEMPO_LEFT] = tempo
        a = h + 6
        for count, at, channels in ((fm, DRUM, (6, 0, 1, 2, 4, 5, 6)), (psg, TONE, (0x80, 0xA0, 0xC0))):
            for i in range(count):
                ix = at + SIZE * i
                z[ix], z[ix + 1], z[ix + 2], z[ix + 0xD], z[ix + 0xE] = 0x80, channels[i], mult, SIZE, 1
                self.setl(ix + 4, h + self.drv.u16(a))
                z[ix + 8], z[ix + 9] = rom[a + 2], rom[a + 3]
                if at == DRUM:
                    z[ix + 0x27] = 0xC0
                    a += 4
                else:
                    z[ix + 0xA], z[ix + 0xB] = rom[a + 4], rom[a + 5]
                    a += 6
            if at == DRUM and fm:
                self.sixth_voice(fm)
        for ix in range(EFFECT, EFFECT + 6 * SIZE, SIZE):
            if z[ix] & 0x80:
                z[OF_MUSIC[z[ix + 1]]] |= 4
        for a, b in ((SPECIAL, 0x100), (SPECIAL + SIZE, 0x1F0)):
            if z[a] & 0x80:
                z[b] |= 4
        for self.ix in range(MUSIC, MUSIC + 6 * SIZE, SIZE):
            self.key_off()
        for self.ix in range(TONE, TONE + 3 * SIZE, SIZE):
            self.silence()
        if not z[0x1F0] & 4:
            self.psg(0xFF)

    def sixth_voice(self, fm):
        if fm == 7:                                     # it plays notes: no samples
            self.fm(0x2B, 0)
        else:
            self.fm(0x28, 6)
            self.fm(0x1B6, 0xC0)

    def start_special(self, h):
        """An effect for the two channels below the other effects: one voice, one tone channel. Gunstar Heroes has the code,
        but no number leads to it."""
        z, rom, ch = self.z, self.rom, 0
        self.setl(SPECIAL_VOICES, h + self.drv.u16(h))
        for a in range(h + 4, h + 4 + 6 * rom[h + 3], 6):
            ch = rom[a + 1]
            ix, under = (SPECIAL + SIZE, 0x1F0) if ch & 0x80 else (SPECIAL, 0x100)
            z[under] |= 4
            z[ix:ix + SIZE] = bytes(SIZE)
            z[ix], z[ix + 1], z[ix + 2], z[ix + 0xD], z[ix + 0xE] = rom[a], ch, rom[h + 2], SIZE, 1
            self.setl(ix + 4, h + self.drv.u16(a + 2))
            z[ix + 8], z[ix + 9] = rom[a + 4], rom[a + 5]
            if not ch & 0x80:
                z[ix + 0x27] = 0xC0
        if z[0x250] & 0x80:
            z[SPECIAL] |= 4
        if z[0x310] & 0x80:
            z[SPECIAL + SIZE] |= 4
            self.psg(ch | 0x1F)
            self.psg((ch | 0x1F) ^ 0x20)

    def start_sound(self, h):
        z, rom = self.z, self.rom
        for a in range(h + 4, h + 4 + 6 * rom[h + 3], 6):
            ch = self.drv.channel(self.asked, rom[a + 1])
            z[OF_MUSIC[ch]] |= 4
            if ch == 0xC0:
                self.psg(0xDF)
                self.psg(0xFF)
            ix = OF_EFFECTS[ch]
            z[ix:ix + SIZE] = bytes(SIZE)
            self.setl(ix + 0x20, h + self.drv.u16(h))
            z[ix], z[ix + 1], z[ix + 2], z[ix + 0xD], z[ix + 0xE] = rom[a], ch, rom[h + 2], SIZE, 1
            self.setl(ix + 4, h + self.drv.u16(a + 2))
            z[ix + 8], z[ix + 9] = rom[a + 4], rom[a + 5]
            if not ch & 0x80:
                z[ix + 0x27] = 0xC0
        for a, b in ((0x250, SPECIAL), (0x310, SPECIAL + SIZE)):
            if z[a] & 0x80:
                z[b] |= 4

    def give_back(self, ch, only_playing):
        """The channel an effect had goes back to the special effect on it, or to the music."""
        z, old = self.z, self.ix
        if ch & 0x80:
            a = SPECIAL + SIZE
            if not (ch in (0xC0, 0xE0) and (z[a] & 0x80 or not only_playing)):
                a = OF_MUSIC[ch]
            z[a] = z[a] & ~4 | 2
            if z[a + 1] == 0xE0:
                self.psg(z[a + 0x25])
            return
        if ch == 4 and z[SPECIAL] & 0x80:
            self.ix, table = SPECIAL, self.l(SPECIAL_VOICES)
        else:
            self.ix, table = OF_MUSIC[ch], self.l(SONG_VOICES)
            if only_playing and not z[self.ix] & 0x80:
                self.ix = old
                return
        z[self.ix] = z[self.ix] & ~4 | 2
        self.load_voice(table)
        self.ix = old

    def stop_effects(self):
        z = self.z
        z[PRIORITY] = 0
        self.fm(0x27, 0)
        for self.ix in range(EFFECT, EFFECT + 6 * SIZE, SIZE):
            if z[self.ix] & 0x80:
                z[self.ix] &= 0x7F
                ch = z[self.ix + 1]
                (self.silence if ch & 0x80 else self.key_off)()
                self.give_back(ch, False)

    def stop_specials(self):
        z = self.z
        for a, b in ((SPECIAL, 0x100), (SPECIAL + SIZE, 0x1F0)):
            if not z[a] & 0x80:
                continue
            z[a] &= 0x7F
            if z[a] & 4:
                continue
            self.ix = a
            if a == SPECIAL:
                self.fm(0x28, z[a + 1])
            else:
                self.psg(z[a + 1] | 0x1F)
            z[b] = z[b] & ~4 | 2
            self.ix = b
            if z[b] & 0x80 and a == SPECIAL:
                self.load_voice(self.l(SONG_VOICES))
            elif z[b] & 0x80 and z[b + 1] == 0xE0:
                self.psg(z[b + 0x25])

    # ---- a channel -------------------------------------------------------------------
    def count(self):
        a = self.ix + 0xE
        self.z[a] = self.z[a] - 1 & 0xFF
        return not self.z[a]

    def byte(self):
        self.at += 1
        return self.rom[self.at - 1]

    def drums(self):
        z, ix = self.z, self.ix
        if not self.count():
            return
        z[IN_DRUMS] = 0x80
        b = self.commands()
        if b & 0x80:
            z[ix + 0x10] = b
            b = self.byte()
        if b & 0x80:
            self.at -= 1
            z[ix + 0xE] = z[ix + 0xF]
        else:
            self.set_length(b)
        self.setl(ix + 4, self.at)
        n = z[ix + 0x10]
        heard = n != 0x80 and self.drum(n)
        self.event("note" if heard else "rest", z[ix + 0xF], *((n & 0x7F,) if heard else ()))

    def drum(self, n):
        if not self.busy:                               # a drum is lost under a long sample
            self.out.append(("sample", 0, n & 0x7F if n < 0x89 else 5))
        return not self.busy

    def commands(self):
        """Commands up to the next note, rest or length."""
        self.at = self.l(self.ix + 4)
        while True:
            self.all[self.ix].start_of_note = self.at
            b = self.byte()
            if b < 0xE0:
                return b
            self.order(b)

    def set_length(self, b):
        self.z[self.ix + 0xF] = self.z[self.ix + 0xE] = b * (self.z[self.ix + 2] or 256) & 0xFF

    def read(self, tone):
        z, ix = self.z, self.ix
        if not tone:
            z[ix] &= ~2
        b = self.commands()
        if not tone:
            self.key_off()
        if b & 0x80:
            n = b - (0x81 if tone else 0x80)
            if b == 0x80:
                z[ix] |= 2
                self.setw(ix + 0x10, 0xFFFF if tone else 0)
                if tone:
                    self.silence()
            else:
                n = n + z[ix + 8] & 0x7F
                self.setw(ix + 0x10, self.drv.u16(self.drv.places["period"] + 2 * n) if tone else
                          n // 12 % 8 << 11 | self.drv.u16(self.drv.places["fnum"] + 2 * (n % 12)))
                self.heard = (n // 12 + 2 << 4 | n % 12) if tone else ((n - 1) // 12 << 4 | (n - 1) % 12) if n else 0
            b = self.byte()
        if b & 0x80:
            self.at -= 1
        else:
            self.set_length(b)
        self.setl(ix + 4, self.at)
        z[ix + 0xE] = z[ix + 0xF]
        silent = z[ix] & 2 or self.w(ix + 0x10) in (0, 0xFFFF)
        self.event("rest" if silent else "tie" if z[ix] & 0x10 else "note", z[ix + 0xF], *(() if silent else (self.heard,)))
        if not z[ix] & 0x10:
            z[ix + 0x12], z[ix + 0xC], z[ix + 0x26], z[ix + 3] = z[ix + 0x13], 0, 0, 0
            if z[ix + 0xA] & 0x80:
                self.load_vibrato()

    heard = 0
    asked = 0xFF                                        # the last number as the game gave it
    specials = 8                                        # two are meant, but the game goes on behind them

    def load_vibrato(self):
        z, ix, a = self.z, self.ix, self.l(self.ix + 0x14)
        z[ix + 0x18:ix + 0x1B] = self.rom[a:a + 3]
        z[ix + 0x1B], z[ix + 0x1C], z[ix + 0x1D] = self.rom[a + 3] >> 1, 0, 0

    def gate(self):
        z, ix = self.z, self.ix
        if z[ix + 0x12]:
            z[ix + 0x12] -= 1
            if not z[ix + 0x12]:
                z[ix] |= 2
                (self.silence if z[ix + 1] & 0x80 else self.key_off)()
                raise Over

    def vibrato(self):
        z, ix = self.z, self.ix
        if not z[ix + 0xA] & 0x80:
            return
        if z[ix + 0x18]:
            z[ix + 0x18] -= 1
            return
        z[ix + 0x19] = z[ix + 0x19] - 1 & 0xFF
        if z[ix + 0x19]:
            return
        a = self.l(ix + 0x14)
        z[ix + 0x19] = self.rom[a + 1]
        if not z[ix + 0x1B]:
            z[ix + 0x1B], z[ix + 0x1A] = self.rom[a + 3], -z[ix + 0x1A] & 0xFF
            return
        z[ix + 0x1B] -= 1
        self.setw(ix + 0x1C, self.w(ix + 0x1C) + s8(z[ix + 0x1A]))

    def pitch(self):
        """The note with its curve, detune and vibrato."""
        z, ix, d = self.z, self.ix, 0
        if z[ix + 0xA] & 0x7F:
            t = self.drv.u32(self.drv.places["curves"] + 4 * (z[ix + 0xA] & 0x7F) - 4)
            while True:
                p = z[ix + 0x26]
                z[ix + 0x26] = p + 1 & 0xFF
                v = self.rom[t + p]
                if v == 0x80:
                    z[ix + 0x26] = 0
                elif v == 0x81:
                    z[ix + 0x26] = p - 1 & 0xFF
                elif v == 0x83:                         # silent, and the code itself is left as the pitch
                    z[ix] |= 2
                    (self.silence if z[ix + 1] & 0x80 else self.key_off)()
                    return 0x83
                elif v == 0x82:
                    z[ix + 0x26] = self.rom[t + p + 1]
                elif v == 0x84:
                    z[ix + 3] = z[ix + 3] + self.rom[t + p + 1] & 0xFF
                    z[ix + 0x26] = p + 2 & 0xFF
                else:
                    d = s8(v) * s8(z[ix + 3])
                    break
        d += s8(z[ix + 0x1E]) + self.w(ix + 0x10)
        if z[ix + 0xA] & 0x80:
            d += self.w(ix + 0x1C)
        return d & 0xFFFF

    def key_on(self):
        if not self.z[self.ix] & 6:
            self.fm(0x28, self.z[self.ix + 1] | 0xF0)

    def key_off(self):
        if not self.z[self.ix] & 0x14:
            self.fm(0x28, self.z[self.ix + 1])

    def silence(self):
        if not self.z[self.ix] & 4:
            self.psg(self.z[self.ix + 1] | 0x1F)

    def step_fm(self):
        z, ix = self.z, self.ix
        if self.count():
            z[ix] &= ~0x10
            self.read(False)
            if self.w(ix + 0x10):
                self.frequency()
            else:
                z[ix] |= 2
            if not z[ix] & 2 and z[ix + 0x1F]:
                self.pan_step(z[ix + 0x1F] > 1)
            self.key_on()
            return
        self.gate()
        if not z[ix] & 2 and z[ix + 0x1F] > 1:
            self.pan_step(z[ix + 0x1F] == 4)            # the fourth kind begins anew in every frame
        self.vibrato()
        if z[ix + 0xA]:
            self.frequency()

    def frequency(self):
        z, ix = self.z, self.ix
        if z[ix] & 6:
            return
        f = self.pitch()
        if z[CH3] and z[ix + 1] == 2:
            a = 0x18 if z[PART] else 0x10
            for i, (hi, lo) in enumerate(((0xAD, 0xA9), (0xAC, 0xA8), (0xAE, 0xAA), (0xA6, 0xA2))):
                v = f + self.w(a + 2 * i) & 0xFFFF
                self.fm(hi, v >> 8)
                self.fm(lo, v)
            return
        self.reg(0xA4, f >> 8)
        self.reg(0xA0, f)

    def pan_step(self, anew):
        z, ix = self.z, self.ix
        if anew:
            z[ix + 0x24], z[ix + 0x21] = z[ix + 0x23], 0
        if z[ix + 0x24] == z[ix + 0x23]:
            if s8(z[ix + 0x22] - z[ix + 0x21] & 0xFF) < 0:
                if z[ix + 0x1F] == 2:
                    return
                z[ix + 0x21] = 0
            z[ix + 0x24] = 0
            z[ix + 0x21] = z[ix + 0x21] + 1 & 0xFF
        v = self.rom[self.drv.u32(self.drv.pans + 4 * (z[ix + 0x20] - 1)) + z[ix + 0x21] - 1]
        self.pan(v | z[ix + 0x27] & 0x37)
        z[ix + 0x24] = z[ix + 0x24] + 1 & 0xFF

    def step_psg(self):
        z, ix = self.z, self.ix
        if self.count():
            z[ix] &= ~0x12
            self.read(True)
            if z[ix + 0x10] & 0x80:
                z[ix] |= 2
            else:
                self.tone()
            self.volume()
            return
        self.gate()
        if z[ix + 0xB]:
            self.volume()
        self.vibrato()
        if z[ix + 0xA]:
            self.tone()

    def tone(self):
        z, ix = self.z, self.ix
        if z[ix] & 6:
            return
        f = self.pitch()
        self.psg((0xC0 if z[ix + 1] == 0xE0 else z[ix + 1]) | f & 15)
        self.psg(f >> 4 & 0x3F)

    def volume(self):
        z, ix = self.z, self.ix
        level = z[ix + 9]
        if z[ix + 0xB]:
            t = self.drv.u32(self.drv.places["envelopes"] + 4 * z[ix + 0xB] - 4)
            while True:
                p = z[ix + 0xC]
                z[ix + 0xC] = p + 1 & 0xFF
                v = self.rom[t + p]
                if v == 0x80:
                    z[ix + 0xC] = 0
                elif v == 0x82:
                    z[ix + 0xC] = self.rom[t + p + 1]
                elif v in (0x81, 0x83):
                    z[ix + 0xC] = p - 1 & 0xFF
                    if v == 0x83:
                        z[ix] |= 2
                        self.silence()
                    return
                else:
                    level = level + v & 0xFF
                    level = level if level < 0x10 else 15
                    break
        self.psg_level(level)

    def psg_level(self, v):
        z, ix = self.z, self.ix
        if not z[ix] & 6 and not (z[ix] & 0x10 and z[ix + 0x13] and not z[ix + 0x12]):
            self.psg((v | z[ix + 1]) + 0x10)

    # ---- voices ----------------------------------------------------------------------
    def voices(self):
        """Where the voices of this channel are: the song's, the effect's or the special effect's."""
        part = self.z[PART]
        return self.l(SONG_VOICES) if not part else self.l(self.ix + 0x20) if part & 0x80 else self.l(SPECIAL_VOICES)

    def load_voice(self, table):
        z, ix = self.z, self.ix
        v = self.rom[table + 25 * z[ix + 0xB]:][:25]
        z[ix + 0x25] = v[0]
        self.reg(0xB0, v[0])
        for r, x in zip(VOICE_REGS, v[1:21]):
            self.reg(r, x)
        for i in range(4):
            self.reg(LEVEL_REGS[i], v[21 + i] + (self.fm_volume() if CARRIERS[v[0] & 7] >> i & 1 else 0))
        self.voice_pan()

    def voice_pan(self):
        self.reg(0xB4, self.z[self.ix + 0x27])

    def fm_volume(self):
        return self.z[self.ix + 9]

    def levels(self):
        z, ix, volume = self.z, self.ix, self.fm_volume()
        if z[ix] & 4 or volume & 0x80:
            return
        a = self.voices() + 25 * z[ix + 0xB] + 21
        for i in range(4):
            v = self.rom[a + i] + volume
            if CARRIERS[z[ix + 0x25] & 7] >> i & 1 and v < 0x100:
                self.reg(LEVEL_REGS[i], v)

    # ---- commands --------------------------------------------------------------------
    def order(self, b):
        z, ix, byte = self.z, self.ix, self.byte
        tone = z[ix + 1] & 0x80
        if b == 0xE0:
            v = byte()
            if not tone:
                z[ix + 0x27] = v | z[ix + 0x27] & 0x37
                self.pan(z[ix + 0x27])
        elif b == 0xE1:
            z[ix + 0x1E] = byte()
        elif b == 0xE2:
            z[FLAG] = byte()
        elif b == 0xE3:
            for i in range(4):
                self.reg(0x40 + 4 * i, 0x7F)
            for i in range(4):
                self.reg(0x80 + 4 * i, 0xF)
            self.end()
        elif b == 0xE4:
            z[ix + 0x1F] = byte()
            if z[ix + 0x1F]:
                for i in range(4):
                    z[ix + 0x20 + i] = byte()
                z[ix + 0x24] = z[ix + 0x23]
            else:
                self.pan(z[ix + 0x27])
        elif b in (0xE5, 0xE6):
            v = byte()
            if b == 0xE5 and not tone:
                v = byte()                              # the first is for tone channels
            elif b == 0xE5:
                byte()
            z[ix + 9] = z[ix + 9] + v & 0xFF
            if b == 0xE6 or not tone:
                self.levels()
        elif b == 0xE7:
            z[ix] |= 0x10
        elif b == 0xE8:
            z[ix + 0x12] = z[ix + 0x13] = byte()
        elif b == 0xE9:
            a, v = self.l(SONG_VOICES) or self.l(ix + 0x20), byte()
            for i, r in enumerate((0x60, 0x68, 0x64, 0x6C)):
                if v << i & 0x80:
                    self.write(r, self.rom[a + i] | 0x80)
            self.fm(0x22, v)
            z[ix + 0x27] = z[ix + 0x27] & 0xC0 | byte()
            self.pan(z[ix + 0x27])
        elif b == 0xEA:
            z[TEMPO] = z[TEMPO_LEFT] = byte()
        elif b == 0xEB:
            z[ASKED] = byte()
        elif b == 0xEC:
            z[ix + 9] = z[ix + 9] + byte() & 0xFF
        elif b == 0xED:
            r = byte()
            self.write(r, byte())
        elif b == 0xEE:
            r = byte()
            self.fm(r, byte())
        elif b == 0xEF:
            z[ix + 0xB] = byte()
            if not z[ix] & 4:
                self.load_voice(self.voices())
        elif b == 0xF0:
            z[ix + 0xA] |= 0x80
            self.setl(ix + 0x14, self.at)
            self.at += 4
            self.load_vibrato()
        elif b == 0xF1:
            v = byte(), byte()
            z[ix + 0xA] = v[0] if tone else v[1]
        elif b == 0xF2:
            self.end()
        elif b == 0xF3:
            z[ix + 1], z[ix + 0x25] = 0xE0, byte()
            if not z[ix] & 4:
                self.psg(z[ix + 0x25])
        elif b == 0xF4:
            z[ix + 0xA] = byte()
        elif b == 0xF5:
            z[ix + 0xB] = byte()
        elif b == 0xF6:
            self.jump()
        elif b == 0xF7:
            i, n = byte(), byte()
            a = ix + 0x28 + i
            z[a] = (z[a] or n) - 1 & 0xFF
            if z[a]:
                self.jump(False)
            else:
                self.at += 2
        elif b == 0xF8:
            z[ix + 0xD] -= 4
            self.setl(ix + z[ix + 0xD], self.at)
            self.jump(False)
        elif b == 0xF9:
            self.at = self.l(ix + z[ix + 0xD]) + 2
            z[ix + 0xD] += 4
        elif b == 0xFA:
            z[ix + 2] = byte()
        elif b == 0xFB:
            z[ix + 8] = z[ix + 8] + byte() & 0xFF
        elif b in (0xFC, 0xFD):
            z[ix + 0xA] = z[ix + 0xA] & 0x7F | (0x80 if b == 0xFC else 0)
        elif b == 0xFE:
            a = 0x18 if z[PART] else 0x10
            if not z[PART]:
                z[CH3] = 0x80
            for i in range(4):
                self.setw(a + 2 * i, CH3_STEPS[byte()])
            self.fm(0x27, 0x40)
        else:
            self.more(byte())

    def more(self, k):
        z, byte = self.z, self.byte
        if k == 0:                                      # the loop envelopes of the four operators
            for i, r in enumerate((0x90, 0x98, 0x94, 0x9C)):
                self.write(r, byte())
                self.write(r - 0x40, 0x1F)
        elif k == 1:
            self.hold(byte())
        elif k == 2:
            v = byte()
            for a in range(DRUM, DRUM + 10 * SIZE, SIZE):
                z[a + 2] = v
        elif k == 3:
            if z[DUCK] != 2:
                z[DUCK], z[DUCK + 1], z[DUCK + 2] = 1, byte(), byte()
        elif k == 4:
            z[DUCK] = 0x80

    def hold(self, hold):
        """Silence the song and let it go on later."""
        z, old = self.z, self.ix
        for self.ix in range(DRUM, DRUM + 10 * SIZE, SIZE):
            f = z[self.ix]
            if hold and f & 0x80:
                z[self.ix] = f & 0x7F | 1
                if self.ix >= TONE:
                    self.silence()
                elif self.ix > DRUM:
                    self.write(0xB4, 0)
                    self.key_off()
            elif not hold and f & 1:
                z[self.ix] = f & 0xFE | 0x80
                if self.ix < TONE:
                    self.resume()
        self.ix = old

    def resume(self):
        self.write(0xB4, self.z[self.ix + 0x27])

    def jump(self, loop=True):
        to = self.at + 1 + s16(self.rom[self.at] << 8 | self.rom[self.at + 1])
        if loop and to <= self.at:
            self.event("loop")
        self.at = to

    def free(self, ch):
        self.z[PRIORITY] = 0

    def end(self):
        """The end of a channel. An effect gives its channel back. At the end of the drums one return address too many is
        taken off the stack, so the rest of the frame is left out."""
        z, ix = self.z, self.ix
        z[ix] &= ~0x90
        self.event("end")
        ch = z[ix + 1]
        if ch & 0x80:
            self.silence()
        elif z[IN_DRUMS] & 0x80:
            raise FrameOver
        else:
            self.key_off()
        if z[PART] & 0x80:
            self.free(ch)
            self.give_back(ch, True)
            if ch == 2 and not z[CH3]:
                self.fm(0x27, 0)
        raise Over


CH3_STEPS = (0, 0x132, 0x1F4, 0x260)


class HeaddySequencer(Sequencer):
    """Dynamite Headdy: samples have ranks, and while one plays, the pan of the sixth voice belongs to the sample player."""
    mailbox = 0x1FFE                                    # which byte of a sample's row the log has: its speed, or 1FE6 the place

    def __init__(self, drv):
        super().__init__(drv)
        self.rank = self.whose = 0                      # the Z80's 1FFC, and 1FFD: 1 a drum of the song, 80 a sample
        self.specials = 2
        self.pans, self.wanted = {1: 0, 0x80: 0}, []
        self.z[NOW] = 0xFF

    def player_state(self):
        if self.busy_log is None:
            if self.sample_left <= 0:
                self.rank = self.whose = 0
            return
        for e in self.busy_log[self.t]:
            if e is None:                               # the 68000 started a sample: what this model did, at its place
                if self.wanted:
                    self.rank, self.whose = self.wanted.pop(0)
            elif e[0]:
                self.whose = e[1]
            else:
                self.rank = e[1]

    def sample(self, at, whose):
        r = self.rom[at:at + 8]
        if r[5] & 0xC0 < self.rank & 0xC0 or whose == 1 and self.whose & 0x80:
            return False
        if r[5] & 1 and whose == 0x80:
            # Two of these can play at once (Alien Soldier). The player is told only about the first; whether a third may
            # take a place of the two is not modeled, and nothing of it reaches the chip from this side.
            if self.rank & 1:
                return True
            r = r[:4] + b"\x80" + r[5:]
        elif self.mailbox == 0x1FE6:
            r = r[:4] + r[2:3] + r[5:]
        if self.mailbox == 0x1FFE or not r[5] & 1:
            self.out.append(("sample", 0, r[4] & 0x7F))
            self.wanted.append((self.rank if self.busy_log else r[5], whose))
        self.whose, self.sample_left = whose, self.drv.sample_frames(at)
        self.pans[whose] = r[6] if whose == 0x80 else self.z[DRUM + 0x27]
        if not self.busy_log:
            self.rank = r[5]
        return True

    def drum(self, n):
        return self.sample(self.drv.drum_table + 8 * (n - 0x81), 1)

    def pan(self, v):
        if not self.z[self.ix] & 4:
            if self.z[self.ix + 1] != 6 or not self.whose:
                self.reg(0xB4, v)

    def voice_pan(self):
        if self.z[self.ix + 1] != 6 or not self.whose:
            self.reg(0xB4, self.z[self.ix + 0x27])

    def resume(self):
        if self.ix == DRUM:
            if self.whose:
                self.fm(0x1B6, self.pans[0x80 if self.whose & 0x80 else 1])
        else:
            self.pan(self.z[self.ix + 0x27])

    def sixth_voice(self, fm):
        pass

    def duck(self):
        """As before, and a sample with bit 5 in its rank makes the song softer for as long as it plays."""
        z = self.z
        if z[0x2B] != 2 and z[DUCK] in (1, 0x80):
            down = z[DUCK] == 1
            z[DUCK] = 2 if down else 0
            self.softer(down)
        elif z[DUCK] != 2 and z[0x2B]:
            if z[0x2B] == 1:
                if self.rank & 0x20:
                    z[0x2B] = 2
                    if not z[DUCK + 1] | z[DUCK + 2]:
                        z[DUCK + 1], z[DUCK + 2] = 10, 2
                    self.softer(True)
            elif not self.rank & 0x20:
                z[0x2B] = 0
                self.softer(False)

    def softer(self, down):
        z = self.z
        for self.ix, tone in self.music():
            a = self.ix + 9
            z[a] = z[a] + z[DUCK + 1 + tone] * (1 if down else -1) & 0xFF
            if tone and (not down or z[a] < 0x10):
                self.psg_level(z[a])
            elif not tone and (not down or not z[a] & 0x80):
                self.levels()
        if not down:
            z[DUCK + 1] = z[DUCK + 2] = 0

    def take(self):
        """From the last place to the first. A number of rank FF is taken at once, and the others of that rank wait."""
        z, best, at_once = self.z, self.z[PRIORITY], False
        for a in range(ASKED + 3, ASKED - 1, -1):
            n = z[a]
            p = self.rom[self.drv.places["priorities"] + n - 1] if n else 0
            if at_once and n and p == 0xFF:
                continue
            z[a] = 0
            if at_once or not n:
                continue
            if p == 0xFF:
                z[NOW], at_once = n, True
            elif p & 0x7F >= best & 0x7F:
                best, z[NOW] = p, n
        if not at_once and not best & 0x80:
            z[PRIORITY] = best

    def command(self):
        z = self.z
        n, z[NOW] = z[NOW], 0xFF
        if self.start_number(n):
            return
        if n in (0, 4):
            self.stop_all()
        elif n == 1:
            z[FADE_TIME], z[FADE], z[DRUM] = 3, 0x28, 0
        elif n == 2:
            self.stop_effects()
        elif n == 3:
            self.stop_specials()
        elif 0x10 <= n < self.drv.sample_end:
            at = self.drv.samples + 8 * (n - 0x10)
            before = self.rank & 0x20
            if self.sample(at, 0x80) and self.rom[at + 5] & 0x20 and not before and z[0x2B] != 2:
                z[0x2B] = 1

    def stop_all(self):
        out = self.out
        self.out = []
        super().stop_all()
        self.out, self.z[NOW] = out + self.out[1:], 0xFF      # without the first write, which turns the samples off

    def start_song(self, h):
        super().start_song(h)
        self.z[NOW] = 0xFF
