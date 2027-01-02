"""SMPS, the sound driver of Sega of Japan, in the form that runs on the 68000: songs, effects, a model of its sequencer.

Written from the driver's own code in Golden Axe II. The name and the meaning of the commands are long known
from the documents of the Sonic community; nothing was copied from them.

Once a frame the driver takes the strongest of up to three waiting numbers, then goes through 18 channels of 48
bytes: the drums (played by the Z80), six FM and three PSG channels of the music, six channels of effects, two
of a second kind of effect. A song is a list of channels; a channel is a row of bytes:

    00-7F  length, in units of the channel's own multiplier; the last note or rest plays again
    80     rest;  81-DF note (a length may follow; without one the last length counts)
    E0-FF  commands, see NAMES

Tempo: every N-th frame all channels of the music wait one frame more.
"""
FM, PSG, SMP = "fm", "psg", "sample"
# the channels in the order of the work RAM: (letter, kind, chip channel, offset)
MUSIC = [("K", SMP, 6, 0x40)] + [("ABCHIJ"[i], FM, c, 0x70 + 0x30 * i) for i, c in enumerate((0, 1, 2, 4, 5, 6))] + \
        [("DEF"[i], PSG, 0x80 + 0x20 * i, 0x190 + 0x30 * i) for i in range(3)]
EFFECTS = {2: 0x220, 4: 0x250, 5: 0x280, 0x80: 0x2B0, 0xA0: 0x2E0, 0xC0: 0x310, 0xE0: 0x310}
UNDER = {2: 0xD0, 4: 0x100, 5: 0x130, 0x80: 0x190, 0xA0: 0x1C0, 0xC0: 0x1F0, 0xE0: 0x1F0}
LETTER = {2: "C", 4: "H", 5: "I", 0x80: "D", 0xA0: "E", 0xC0: "F", 0xE0: "F"}
CARRIERS = (8, 8, 8, 8, 0xA, 0xE, 0xE, 0xF)
VOICE_REGS = [b + o for b in (0x30, 0x50, 0x60, 0x70, 0x80) for o in (0, 8, 4, 12)]
LEVEL_REGS = (0x40, 0x48, 0x44, 0x4C)
NAMES = ("pan", "detune", "flag", "stop hard", "pan moves", "volume add", "volume add", "tie", "gate", "lfo", "tempo",
         "start number", "volume add quietly", "register", "register for all", "voice", "vibrato", "vibrato on", "end", "noise",
         "vibrato off", "envelope", "jump", "repeat", "call", "return", "multiplier", "transpose", "multiplier for all",
         "vibrato from table", "special", "more")
SIZES = (1, 1, 1, 0, None, 2, 1, 0, 1, 3, 1, 1, 1, 2, 2, 1, 4, 0, 0, 1, 0, 1, 2, 4, 2, 0, 1, 1, 1, 1, 8, None)
STEP = b"\x42\x2e\x00\x0e\x4a\x2e\x00\x07"              # clr.b $E(a6) / tst.b 7(a6): the frame routine, after lea work,a6
TAKE = b"\x43\xee\x00\x0a\x16\x2e\x00\x00\x78\x02"      # lea $A(a6),a1 / move.b 0(a6),d3 / moveq #2,d4, after movea.l (table).l,a0


def s8(v):
    return (v & 0xFF ^ 0x80) - 0x80


def s16(v):
    return (v & 0xFFFF ^ 0x8000) - 0x8000


class Driver:
    name = "SMPS 68000"

    @classmethod
    def find(cls, rom):
        step, take = rom.find(STEP), rom.find(TAKE)
        if step < 6 or take < 6 or rom[take - 6:take - 4] != b"\x20\x79" or abs(step - take) > 0x1000:
            return None
        return cls(rom, step - 6, take - 6)

    def __init__(self, rom, step, take):
        self.rom, self.frame = rom, step
        self.work = self.u32(step + 2)
        t = self.u32(take + 2)
        self.priorities, self.specials_at, self.songs_at, self.effects_at, self.vibratos, envelopes = (
            self.u32(t + 4 * i) for i in range(6))
        # the borders of the kinds of numbers: cmpi.b #n,d7 eight times
        b, a = [], take
        while len(b) < 8:
            a = rom.index(b"\x0c\x07\x00", a)
            b.append(rom[a + 3])
            a += 4
        _, self.last_song, self.first_effect, self.last_effect, self.first_special, self.first_voice, self.first_order, _ = b
        self.envelopes = [self.u32(envelopes + 4 * i) for i in range(16)]
        code = rom[step:step + 0x1800]
        a = code.index(b"\x02\x5e\x02\x84\x02\xab")
        self.fnum = [self.u16(step + a + 2 * i) for i in range(12)]
        a = step + code.index(b"\x03\x56\x03\x26\x02\xf9")
        self.period = [self.u16(a + 2 * i) for i in range(128)]

    def u16(self, a):
        return self.rom[a] << 8 | self.rom[a + 1]

    def u32(self, a):
        return int.from_bytes(self.rom[a:a + 4], "big")

    def kind_of(self, n):
        return "song" if 0x81 <= n <= self.last_song else "effect" if self.first_effect <= n <= self.last_effect else \
            "special" if self.first_special <= n < self.first_voice else "voice" if self.first_voice <= n < self.first_order else None

    def numbers(self):
        """The numbers with data behind them: a table ends where the first thing it points at begins."""
        out = []
        for kind, first, last, table in (("song", 0x81, self.last_song, self.songs_at),
                                         ("effect", self.first_effect, self.last_effect, self.effects_at),
                                         ("special", self.first_special, self.first_voice - 1, self.specials_at)):
            end = len(self.rom)
            for n in range(first, last + 1):
                at = table + 4 * (n - first)
                v = self.u32(at)
                if at >= end or not 0 < v < len(self.rom) - 16:
                    break
                end = min(end, v if v > at else end)
                out.append(n)
        return out

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind):
        return parse(self.rom, at, kind)

    def sequencer(self):
        return Sequencer(self)

    def spoiled(self, n):
        """[(what, ROM)]: the ROM with one byte of sound n changed."""
        song, out = self.song(n), []
        for what, test in (("note", lambda r: r[1] == "note"), ("length", lambda r: r[1] == "length"),
                           ("volume", lambda r: r[1] == "volume add")):
            for letter in song.tracks:
                rows = [r for r in song.parse(letter) if test(r)]
                if rows:
                    a = rows[len(rows) // 2][0] + (what == "volume")
                    rom = bytearray(self.rom)
                    rom[a] += 1 if rom[a] not in (0xDF, 0x7F) else -1
                    out.append(("%s of channel %s at %06X" % (what, letter, a), bytes(rom)))
                    break
        return out


def driver_file(rom):
    """How to start a sound, for songplay.py and soundmap.py, read from the code of any version of the driver we know
    of (Golden Axe II, Shinobi III, Phantasy Star IV). Driver above is stricter: it stands for one proven format."""
    step = rom.find(STEP)
    take = rom.find(TAKE[:9])
    if step < 6 or take < 0 or rom[step - 6:step - 4] != b"\x4d\xf9":
        return None
    work = int.from_bytes(rom[step - 4:step], "big")
    # the kinds: cmpi.b #n,d7 in order, songs up to the first after $80, then "from" and "to" of each other kind
    a = rom.index(b"\x0c\x07\x00\x80", take)
    end = rom.index(b"\x4e\x75", a)
    b = [rom[x + 3] for x in range(a, end, 2) if rom[x:x + 3] == b"\x0c\x07\x00"]
    if len(b) == 7:                         # Phantasy Star IV has no numbers for samples
        b.insert(5, b[5])
    if len(b) != 8:
        return None
    _, last_song, first_effect, last_effect, first_special, first_sample, first_order, last_order = b[:8]
    used = range(work & 0xFFFF, (work & 0xFFFF) + 0x3A0)
    stub = next(x for x in (0xE000, 0xD000, 0xC000) if x not in used and x + 0x200 not in used)
    ranges = [("song", 0x81, last_song), ("effect", first_effect, last_effect), ("special", first_special, first_sample - 1),
              ("sample", first_sample, first_order - 1), ("command", first_order, last_order)]
    return {"family": "SMPS 68000", "boot": 300, "stub": "FF%04X" % stub, "stack": "FFFE00", "frame": ["%06X" % (step - 6)],
            "request": "%06X" % (work + 10 & 0xFFFFFF), "request_bytes": rom[take + 9] + 1, "stop": last_order, "mailbox": "1FFF",
            "calls": [], "ranges": [[k, "%X" % lo, "%X" % hi] for k, lo, hi in ranges if hi >= lo]}


class Song:
    """A song or an effect: where its channels and its voices are."""

    def __init__(self, drv, n):
        self.drv, self.n, self.kind = drv, n, drv.kind_of(n)
        table, first = {"song": (drv.songs_at, 0x81), "effect": (drv.effects_at, drv.first_effect),
                        "special": (drv.specials_at, drv.first_special)}[self.kind]
        self.at = at = drv.u32(table + 4 * (n - first))
        self.voices_at = at + drv.u16(at)
        self.priority = drv.rom[drv.priorities + n - 0x81]
        rom, self.entries, self.tracks = drv.rom, [], {}
        if self.kind == "song":
            fm, psg, self.mult, self.tempo = rom[at + 2:at + 6]
            a = at + 6
            for letter, kind, ch, slot in MUSIC[:fm] + MUSIC[7:7 + psg]:
                self.entries.append((letter, kind, 0x80, ch, slot, at + drv.u16(a), rom[a + 2], rom[a + 3], rom[a + 5] if kind == PSG else 0))
                a += 6 if kind == PSG else 4
        else:
            self.mult, self.tempo = rom[at + 2], 0
            for a in range(at + 4, at + 4 + 6 * rom[at + 3], 6):
                ch = rom[a + 1]
                slot = EFFECTS.get(ch) if self.kind == "effect" else 0x370 if ch & 0x80 else 0x340
                self.entries.append((LETTER.get(ch, "?"), PSG if ch & 0x80 else FM, rom[a], ch, slot, at + drv.u16(a + 2), rom[a + 4], rom[a + 5], 0))
        for e in self.entries:
            rows = parse(rom, e[5], e[1])
            jumps = [r[2][0] for r in rows if r[1] == "jump" and r[2][0] <= r[0]]
            self.tracks[e[0]] = (e[5], jumps[-1] if jumps else 0)

    def voice(self, v):
        return self.drv.rom[self.voices_at + 25 * v:self.voices_at + 25 * v + 25]

    def is_effect(self):
        return self.kind != "song"

    def effect_kind(self):
        return self.entries[0][1]

    def parse(self, letter):
        return parse(self.drv.rom, self.tracks[letter][0], next(e[1] for e in self.entries if e[0] == letter))


def parse(rom, a, kind, limit=20000, depth=0):
    """[(address, what, values)] in the order of the bytes, called parts where they are called. Jump, call: the target."""
    out = []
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
            n = SIZES[b - 0xE0]
            if b == 0xE4:
                n = 5 if rom[a] else 1
            elif b == 0xFF:
                n = 2 if not rom[a] else 5
            v = tuple(rom[a:a + n])
            a += n
            if b in (0xF6, 0xF8):
                v = (a - 1 + s16(v[0] << 8 | v[1]),)
            elif b == 0xF7:
                v = v[:2] + (a - 1 + s16(v[2] << 8 | v[3]),)
            out.append((at, NAMES[b - 0xE0], v))
            if b == 0xF8 and depth < 4:
                out += parse(rom, v[0], kind, limit, depth + 1)
            elif b == 0xF6 and v[0] > at and depth < 50:
                a = v[0]
            elif b in (0xF2, 0xE3, 0xF6, 0xF9):
                break
    return out


class Over(Exception):
    """This channel has nothing more to do in this frame."""


class FrameOver(Exception):
    """The driver is done for this frame, all channels: a flaw. The end of the drum channel takes one return address
    too many off the stack, so everything that comes after the drums waits for the next frame."""


class Track:
    """A place for a channel in the work RAM. It stays when the sound in it changes, and so do some of its values."""

    def __init__(self, seq, kind, ch, slot):
        self.seq, self.kind, self.home, self.slot, self.letter = seq, kind, ch, slot, "?"
        self.clear()

    def clear(self):
        self.playing = self.rest = self.under = self.vib_on = self.tie = self.aside = False
        self.ch = self.mult = self.at = self.transpose = self.vol = self.pan = self.voice_no = self.env_at = 0
        self.left = self.length = self.freq = self.gate_left = self.gate = self.vib_at = 0
        self.vib = [0, 0, 0, 0]                     # wait, speed, step, steps
        self.bend = self.detune = self.fbalg = self.noise = 0
        self.pans = [0, 0, 0, 0, 0, 0]              # kind, table, place, last place, speed, count
        self.stack, self.loops, self.voices_at = [], {}, 0
        self.start_of_note, self.sample = 0, 0x80

    @property
    def stopped(self):
        return not self.playing

    @property
    def level(self):
        """For scores: how loud, as the other families count it."""
        return max(0, 15 - self.vol) if self.kind == PSG else max(0, 19 - (self.vol & 0x7F) // 4) if self.kind == FM else 15

    def byte(self):
        self.at += 1
        return self.seq.rom[self.at - 1]

    # ---- the chips -------------------------------------------------------
    def reg(self, reg, v):
        """A register of this channel, whatever else plays. A PSG channel has no FM registers, but the driver adds its
        number all the same: E6 on PSG channels (songs 85 and 86 of Golden Axe II) goes to registers without effect."""
        self.seq.fm((reg + (self.ch & ~4) & 0xFF) | (0x100 if self.ch & 4 else 0), v)

    def write(self, reg, v):
        if not self.under:
            self.reg(reg, v)

    def key_off(self):
        if not self.tie and not self.under:
            self.seq.fm(0x28, self.ch)

    def silence(self):
        if not self.under:
            self.seq.psg(self.ch | 0x1F)

    def load_voice(self, table):
        v = self.seq.rom[table + 25 * self.voice_no:table + 25 * self.voice_no + 25]
        self.fbalg = v[0]
        self.reg(0xB0, v[0])
        for r, x in zip(VOICE_REGS, v[1:21]):
            self.reg(r, x)
        for i in range(4):
            self.reg(LEVEL_REGS[i], v[21 + i] + (self.vol if CARRIERS[v[0] & 7] >> i & 1 else 0))
        self.reg(0xB4, self.pan)

    def fm_volume(self):
        if self.under or self.vol & 0x80:
            return
        at = self.seq.voices() + 25 * self.voice_no + 21
        for i in range(4):
            v = self.seq.rom[at + i] + self.vol
            if CARRIERS[self.fbalg & 7] >> i & 1 and v < 0x100:
                self.reg(LEVEL_REGS[i], v)

    # ---- the row of bytes ------------------------------------------------
    def frame(self):
        {FM: self.frame_fm, PSG: self.frame_psg, SMP: self.frame_drums}[self.kind]()

    def set_length(self, b):
        self.length = self.left = b * (self.mult or 256) & 0xFF

    def note_done(self):
        self.left = self.length
        if self.tie:
            return
        self.gate_left, self.env_at = self.gate, 0
        if self.vib_on:
            self.load_vibrato()

    def load_vibrato(self):
        r = self.seq.rom[self.vib_at:self.vib_at + 4]
        self.vib = [r[0], r[1], r[2], r[3] >> 1]
        self.bend = 0

    def read(self, note):
        """Commands up to the next note, rest or length."""
        self.rest = False
        tied, self.start_of_note = self.tie, self.at
        while True:
            self.start_of_note = self.at
            b = self.byte()
            if b < 0xE0:
                break
            self.command(b)
        if self.kind == FM:
            self.key_off()
        if b & 0x80:
            note(b)
            b = self.byte()
            if b & 0x80:
                self.at -= 1
                b = None
        if b is not None:
            self.set_length(b)
        self.note_done()
        what = "rest" if self.rest or self.freq in (0, 0xFFFF) else "tie" if self.tie else "note"
        self.seq.event(self, what, *([self.length] if what == "rest" else [self.length, self.heard]))

    def gate_end(self):
        if self.gate_left:
            self.gate_left -= 1
            if not self.gate_left:
                self.rest = True
                self.seq.event(self, "off")
                self.key_off() if self.kind == FM else self.silence()
                raise Over

    def vibrato(self):
        """The frequency of this frame; ends the frame for the channel when there is nothing to write."""
        if not self.vib_on:
            raise Over
        v = self.vib
        if v[0]:
            v[0] -= 1
            raise Over
        v[1] = v[1] - 1 & 0xFF
        if v[1]:
            raise Over
        v[1] = self.seq.rom[self.vib_at + 1]
        if not v[3]:
            v[3] = self.seq.rom[self.vib_at + 3]
            v[2] = -v[2] & 0xFF
            raise Over
        v[3] -= 1
        self.bend = self.bend + s8(v[2]) & 0xFFFF
        return self.bend + self.freq & 0xFFFF

    # ---- FM ----------------------------------------------------------------
    def frame_fm(self):
        self.left = self.left - 1 & 0xFF
        if not self.left:
            self.tie = False
            self.read(self.note_fm)
            if not self.rest:
                if self.freq:
                    self.frequency(self.freq)
                else:
                    self.rest = True
            if not self.rest and self.pans[0]:
                self.pan_step(self.pans[0] > 1)
            if not self.rest and not self.under:
                self.seq.fm(0x28, 0xF0 | self.ch)
            return
        self.gate_end()
        if not self.rest and self.pans[0] > 1:
            self.pan_step(False)
        self.frequency(self.vibrato())

    def note_fm(self, b):
        if b == 0x80:
            self.rest, self.freq = True, 0
            self.note_done()
            return
        n = b - 0x80 + self.transpose & 0x7F
        self.freq = self.seq.drv.fnum[n % 12] | (n // 12 & 7) << 11
        self.heard = (n - 1) // 12 << 4 | (n - 1) % 12     # their first note is a B

    def frequency(self, f):
        f = f + s8(self.detune) & 0xFFFF
        if self.under:
            return
        if self.seq.special and self.ch == 2:
            for d, hi, lo in zip(self.seq.special_by, (0xAD, 0xAC, 0xAE, 0xA6), (0xA9, 0xA8, 0xAA, 0xA2)):
                self.seq.fm(hi, (f + d & 0xFFFF) >> 8)
                self.seq.fm(lo, f + d)
            return
        self.reg(0xA4, f >> 8)
        self.reg(0xA0, f)

    def pan_step(self, again):
        p = self.pans
        if again:
            p[5], p[2] = p[4], 0
        if p[5] == p[4]:
            if s8(p[3] - p[2]) < 0:
                if p[0] == 2:
                    return
                p[2] = 0
            p[5] = 0
            p[2] += 1
        t = self.seq.rom[self.seq.drv.u32(self.seq.pan_tables + 4 * (p[1] - 1)) + p[2] - 1]
        self.write(0xB4, self.pan & 0x37 | t)
        p[5] = p[5] + 1 & 0xFF

    # ---- PSG -----------------------------------------------------------------
    def frame_psg(self):
        self.left = self.left - 1 & 0xFF
        if not self.left:
            self.tie = False
            self.read(self.note_psg)
            if self.freq & 0x8000:
                self.rest = True
            else:
                self.tone(self.freq)
            self.envelope()
            return
        self.gate_end()
        if self.voice_no:
            self.envelope()
        self.tone(self.vibrato())

    def note_psg(self, b):
        if b == 0x80:
            self.rest, self.freq = True, 0xFFFF
            self.note_done()
            self.silence()
            return
        n = b - 0x81 + self.transpose & 0x7F
        self.freq = self.seq.drv.period[n]
        self.heard = (2 + n // 12) << 4 | n % 12
        self.note_done()

    def tone(self, f):
        f = f + s8(self.detune) & 0xFFFF
        if self.under or self.rest:
            return
        self.seq.psg((0xC0 if self.ch == 0xE0 else self.ch) | f & 15)
        self.seq.psg(f >> 4 & 0x3F)

    def envelope(self):
        v = self.vol
        if self.voice_no:
            at = self.seq.drv.envelopes[self.voice_no - 1]
            while True:
                e = self.seq.rom[at + self.env_at]
                self.env_at = self.env_at + 1 & 0xFF
                if e == 0x83:
                    self.env_at -= 1
                    return
                if e == 0x85:
                    self.env_at = self.seq.rom[at + 0x86]
                elif e == 0x80:
                    self.env_at = 0
                else:
                    break
            v = v + e & 0xFF
            v = v if v < 0x10 else 0xF
        self.psg_volume(v)

    def psg_volume(self, v):
        if self.rest or self.under or self.tie and self.gate and not self.gate_left:
            return
        self.seq.psg((v | self.ch) + 0x10)

    # ---- drums -----------------------------------------------------------------
    def frame_drums(self):
        self.left = self.left - 1 & 0xFF
        if self.left:
            return
        self.seq.in_drums = True
        while True:
            self.start_of_note = self.at
            b = self.byte()
            if b < 0xE0:
                break
            self.command(b)
        if b & 0x80:
            self.sample = b
            b = self.byte()
            if b & 0x80:
                self.at -= 1
                b = None
        if b is not None:
            self.set_length(b)
        self.left = self.length
        self.voice_no = self.sample - 0x80
        if self.sample == 0x80:
            self.seq.event(self, "rest", self.length)
            return
        self.seq.event(self, "note", self.length, self.sample)
        if not self.seq.sample_busy:
            self.seq.put("sample", 0, 5 if self.sample & 8 else self.sample & 0x7F)

    # ---- commands ----------------------------------------------------------------
    def command(self, b):
        seq = self.seq
        if b == 0xE0:
            v = self.byte()
            if self.kind != PSG:
                self.pan = self.pan & 0x37 | v
                self.write(0xB4, self.pan)
        elif b == 0xE1:
            self.detune = self.byte()
        elif b == 0xE2:
            self.byte()
        elif b == 0xE3:
            for r in (0x40, 0x44, 0x48, 0x4C):
                self.reg(r, 0x7F)
            for r in (0x80, 0x84, 0x88, 0x8C):
                self.reg(r, 0x0F)
            self.end()
        elif b == 0xE4:
            self.pans[0] = self.byte()
            if self.pans[0]:
                self.pans[1:] = [self.byte() for _ in range(4)] + [0]
                self.pans[5] = self.pans[4]
            else:
                self.write(0xB4, self.pan)
        elif b == 0xE5:
            v, w = self.byte(), self.byte()
            self.vol = self.vol + (v if self.kind == PSG else w) & 0xFF
            if self.kind != PSG:
                self.fm_volume()
        elif b == 0xE6:
            self.vol = self.vol + self.byte() & 0xFF
            self.fm_volume()
        elif b == 0xE7:
            self.tie = True
        elif b == 0xE8:
            self.gate = self.gate_left = self.byte()
        elif b == 0xEA:
            seq.tempo = seq.tempo_left = self.byte()
        elif b == 0xEB:
            seq.waiting[0] = self.byte()
        elif b == 0xEC:
            self.vol = self.vol + self.byte() & 0xFF
        elif b == 0xED:
            r = self.byte()
            self.write(r, self.byte())
        elif b == 0xEE:
            r = self.byte()
            seq.fm(r, self.byte())
        elif b == 0xEF:
            self.voice_no = self.byte()
            if not self.under:
                self.load_voice(seq.voices())
        elif b in (0xF0, 0xFD):
            if b == 0xF0:
                self.vib_at, self.at = self.at, self.at + 4
            else:
                self.vib_at = seq.drv.vibratos + 4 * (self.byte() - 1)
            self.vib_on = True
            self.load_vibrato()
        elif b == 0xF1:
            self.vib_on = True
        elif b == 0xF2:
            self.end()
        elif b == 0xF3:
            self.ch, self.noise = 0xE0, self.byte()
            if not self.under:
                seq.psg(self.noise)
        elif b == 0xF4:
            self.vib_on = False
        elif b == 0xF5:
            self.voice_no = self.byte()
        elif b == 0xF6:
            self.jump()
        elif b == 0xF7:
            i, n = self.byte(), self.byte()
            self.loops[i] = (self.loops.get(i) or n) - 1 & 0xFF
            if self.loops[i]:
                self.jump(False)
            else:
                self.at += 2
        elif b == 0xF8:
            self.stack.append(self.at + 2)
            self.jump(False)
        elif b == 0xF9:
            self.at = self.stack.pop()
        elif b == 0xFA:
            self.mult = self.byte()
        elif b == 0xFB:
            self.transpose = self.transpose + self.byte() & 0xFF
        elif b == 0xFC:
            v = self.byte()
            for t in seq.slots[:10]:
                t.mult = v
        elif b == 0xFE:
            seq.special_by = [self.byte() << 8 | self.byte() for _ in range(4)]
            seq.special = True
            seq.fm(0x27, 0x40)
        else:
            raise ValueError("%06X: command %02X is not in the model" % (self.at - 1, b))

    def jump(self, loop=True):
        back = self.at - 1
        self.at += 1 + s16(self.seq.drv.u16(self.at))
        if loop and self.at <= back:
            self.seq.event(self, "loop")

    def end(self):
        seq = self.seq
        self.playing = self.tie = False
        seq.event(self, "end")
        if self.kind == PSG:
            self.silence()
        elif seq.in_drums:
            raise FrameOver
        else:
            self.key_off()
        if seq.mode != 0x80:                # only effects give a channel back here
            raise Over
        seq.priority = 0
        special = seq.at(0x370 if self.kind == PSG else 0x340)
        if self.kind == PSG:
            t = special if special.playing and self.ch in (0xC0, 0xE0) else seq.at(UNDER[self.ch])
            t.under, t.rest = False, True
            if t.ch == 0xE0:
                seq.psg(t.noise)
            raise Over
        t, table = (special, seq.special_voices) if self.ch == 4 and special.playing else (seq.at(UNDER[self.ch]), seq.song_voices)
        if t.playing:
            t.under, t.rest = False, True
            t.load_voice(table)
        if self.ch == 2:
            seq.special = False
            seq.fm(0x27, 0)
        raise Over


class Sequencer:
    """The driver as a model: start() gives a number to it, frame() what it writes in one frame."""

    def __init__(self, drv):
        self.drv, self.rom = drv, drv.rom
        self.slots = [Track(self, k, c, s) for _, k, c, s in MUSIC]
        self.slots += [Track(self, FM if c < 8 else PSG, c, s) for c, s in EFFECTS.items() if c != 0xE0]
        self.slots += [Track(self, FM, 4, 0x340), Track(self, PSG, 0xC0, 0x370)]
        self.by_slot = {t.slot: t for t in self.slots}
        self.out, self.events, self.t = [], [], -1
        self.priority, self.waiting, self.taken = 0, [0, 0, 0], 0x80
        self.song_voices = self.effect_voices = self.special_voices = 0
        self.tempo = self.tempo_left = self.fade = self.fade_left = self.mode = 0
        self.special, self.special_by, self.in_drums = False, [0] * 4, False
        self.sample_busy = False
        self.shown = []
        a = drv.rom.find(b"\x40\x80\xc0\x80\xc0\x40", drv.frame, drv.frame + 0x800)     # right, left, both: the moving pans
        self.pan_tables = a - 12

    def at(self, slot):
        return self.by_slot[slot]

    def put(self, chip, reg, value):
        self.out.append((chip, reg, value))

    def fm(self, reg, v):
        self.out.append(("fm", reg, v & 0xFF))

    def psg(self, v):
        self.out.append(("psg", None, v & 0xFF))

    def event(self, track, what, *more):
        self.events.append((self.t, track, what) + more)

    def voices(self):
        return {0: self.song_voices, 0x80: self.effect_voices, 0x40: self.special_voices}[self.mode]

    # ---- what the tools ask for ----------------------------------------------
    @property
    def tracks(self):
        return [t for t in self.shown if t in self.slots[:10]]

    @property
    def effects(self):
        return [t for t in self.shown if t not in self.slots[:10]]

    def call(self, number, d1=0):
        """The game puts a number into the first free place; the driver looks at it in its next frame."""
        self.waiting[0] = number & 0xFF
        return []

    def start(self, n):
        song = self.drv.song(n)
        self.shown = []
        for e in song.entries:
            t = self.at(e[4])
            t.letter = e[0]
            self.shown.append(t)
        self.call(n)
        self.fresh = True
        return []

    start_effect = start

    def playing(self):
        return self.fresh or any(t.playing for t in self.shown)

    # ---- a frame --------------------------------------------------------------
    def frame(self):
        self.t += 1
        self.out, self.mode, self.fresh = [], 0, False
        self.tempo_step()
        self.fade_step()
        if self.take():                     # a new song: this frame is over
            return self.out
        try:
            self.run(self.slots[:1])
        except FrameOver:
            self.in_drums = False
            return self.out
        self.in_drums = False
        self.run(self.slots[1:10])
        self.mode = 0x80
        self.run(self.slots[10:16])
        self.mode = 0x40
        self.run(self.slots[16:])
        if self.sample_busy:
            self.sample_busy = max(self.sample_busy - 1, 0)
        return self.out

    def run(self, tracks):
        for t in tracks:
            if t.playing:
                try:
                    t.frame()
                except Over:
                    pass

    def tempo_step(self):
        if self.tempo:
            self.tempo_left = self.tempo_left - 1 & 0xFF
            if not self.tempo_left:
                self.tempo_left = self.tempo
                for t in self.slots[:10]:
                    if t.playing:
                        t.left = t.left + 1 & 0xFF

    def fade_step(self):
        if not self.fade:
            return
        if self.fade_left:
            self.fade_left -= 1
            return
        self.fade -= 1
        if not self.fade:
            self.stop()
            return
        self.fade_left = 3
        for t in self.slots[1:10]:
            if t.playing:
                t.vol = t.vol + 1 & 0xFF
                if t.vol >= (0x10 if t.kind == PSG else 0x80):
                    t.playing = False
                elif t.kind == PSG:
                    t.psg_volume(t.vol)
                else:
                    t.fm_volume()

    def take(self):
        best = self.priority
        for i, n in enumerate(self.waiting):
            self.waiting[i] = 0
            if n >= 0x81:
                p = self.rom[self.drv.priorities + (n - 0x81 & 0x7F)]
                if p >= best:
                    best, self.taken = p, n
        if best < 0x80:
            self.priority = best
        n, self.taken = self.taken, 0x80
        d = self.drv
        if n < 0x80:
            self.stop()
        elif n == 0x80:
            pass
        elif n <= d.last_song:
            self.start_song(d.song(n))
            return True
        elif d.first_effect <= n <= d.last_effect:
            self.start_sound(d.song(n))
        elif d.first_special <= n < d.first_voice:
            self.start_sound(d.song(n))
        elif d.first_voice <= n < d.first_order:
            self.put("sample", 0, n + 0xB0 & 0x7F)
        elif n == d.first_order:
            self.stop_effects()
            self.stop_specials()
            self.fade, self.fade_left = 0x28, 3
            self.slots[0].playing = False
        elif n == d.first_order + 1:
            self.stop_effects()
        elif n == d.first_order + 2:
            self.stop_specials()
        elif n == d.first_order + 3:
            self.stop()
        return False

    def quiet(self):
        """Keys off, all volumes to nothing."""
        for ch in (2, 1, 0):
            self.fm(0x28, ch)
            self.fm(0x28, ch + 4)
        for ch in range(3):
            for r in (0x40, 0x44, 0x48, 0x4C):
                self.fm(r + ch, 0x7F)
                self.fm(r + ch | 0x100, 0x7F)
        for v in (0x9F, 0xBF, 0xDF, 0xFF):
            self.psg(v)

    def stop(self):
        self.fm(0x2B, 0x80)
        self.fm(0x27, 0)
        for t in self.slots:
            t.clear()
        self.priority, self.waiting, self.taken = 0, [0, 0, 0], 0x80
        self.tempo = self.tempo_left = self.fade = self.fade_left = self.mode = 0
        self.special, self.special_by = False, [0] * 4
        self.song_voices = self.effect_voices = self.special_voices = 0
        self.quiet()

    def begin(self, entry, mult):
        letter, _, flags, ch, slot, at, transpose, vol, voice = entry
        t = self.at(slot)
        t.playing, t.ch, t.mult, t.at, t.transpose, t.vol, t.left, t.stack = flags & 0x80 > 0, ch, mult, at, transpose, vol, 1, []
        t.vib_on, t.tie, t.under, t.rest = (flags >> 3 & 1) > 0, (flags >> 4 & 1) > 0, (flags >> 2 & 1) > 0, (flags >> 1 & 1) > 0
        t.letter = letter
        return t

    def start_song(self, song):
        for t in self.slots[:10]:
            t.clear()
        self.waiting, self.taken, self.fade, self.fade_left = [0, 0, 0], 0x80, 0, 0
        self.special, self.special_by = False, [0] * 4
        self.effect_voices = self.special_voices = 0
        self.quiet()
        self.song_voices, self.tempo, self.tempo_left = song.voices_at, song.tempo, song.tempo
        fm = sum(1 for e in song.entries if e[1] != PSG)
        for e in song.entries:
            t = self.begin(e, song.mult)
            if e[1] != PSG:
                t.pan = 0xC0
            t.voice_no = e[8]
        if fm == 7:
            self.fm(0x2B, 0)
        elif fm:
            self.fm(0x28, 6)
            self.fm(0x1B6, 0xC0)
        for t in self.slots[10:16]:
            if t.playing:
                self.at(UNDER[t.ch]).under = True
        for slot, under in ((0x340, 0x100), (0x370, 0x1F0)):
            if self.at(slot).playing:
                self.at(under).under = True
        for t in self.slots[1:7]:
            t.key_off()
        for t in self.slots[7:10]:
            t.silence()

    def start_sound(self, song):
        """An effect, or one of the second kind."""
        effect = song.kind == "effect"
        if effect:
            self.effect_voices = song.voices_at
        else:
            self.special_voices = song.voices_at
        for e in song.entries:
            ch = e[3]
            self.at(UNDER[ch] if effect else 0x1F0 if ch & 0x80 else 0x100).under = True
            if effect and ch == 0xC0:
                self.psg(0xDF)
                self.psg(0xFF)
            self.at(e[4]).clear()
            t = self.begin(e, song.mult)
            if not ch & 0x80:
                t.pan = 0xC0
        if self.at(0x250).playing:
            self.at(0x340).under = True
        if self.at(0x310).playing:
            self.at(0x370).under = True
            if not effect:
                self.psg(song.entries[-1][3] | 0x1F)
                self.psg((song.entries[-1][3] | 0x1F) ^ 0x20)

    def stop_effects(self):
        self.priority = 0
        self.fm(0x27, 0)
        for t in self.slots[10:16]:
            if not t.playing:
                continue
            t.playing = False
            special = self.at(0x370 if t.kind == PSG else 0x340)
            if t.kind == FM:
                t.key_off()
                o, table = (special, self.special_voices) if t.ch == 4 and special.playing else (self.at(UNDER[t.ch]), self.song_voices)
                o.under, o.rest = False, True
                o.load_voice(table)
            else:
                t.silence()
                o = special if t.ch in (0xE0, 0xC0) else self.at(UNDER[t.ch])
                o.under, o.rest = False, True
                if o.ch == 0xE0:
                    self.psg(o.noise)

    def stop_specials(self):
        t = self.at(0x340)
        if t.playing:
            t.playing = False
            if not t.under:
                self.fm(0x28, t.ch)
                o = self.at(0x100)
                o.under, o.rest = False, True
                if o.playing:
                    o.load_voice(self.song_voices)
        t = self.at(0x370)
        if t.playing:
            t.playing = False
            if not t.under:
                self.psg(t.ch | 0x1F)
                o = self.at(0x1F0)
                o.under, o.rest = False, True
                if o.playing and o.ch == 0xE0:
                    self.psg(o.noise)
