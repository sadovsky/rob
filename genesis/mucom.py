#!/usr/bin/env python3
"""The song format and the sequencer of "Mucom-MD", a sound driver that runs on
the 68000 of the Genesis and names itself in the ROM (" MUSIC DRIVER  Mucom-MD
Ver0.85Programmed by         T.Maruyama(M.N.M Software)" in Streets of Rage 2). A
driver family module for songs.py; it was written from the driver's code.

A song has eleven channels, lettered as the driver stores them: A B C (FM 1-3),
D E F (PSG 1-3), G (not used on the Genesis), H I (FM 4 and 5), J (not used),
K (samples, on FM 6). Each has a start and a loop address. The bytes of a track:

    00              end: go to the loop address, or stop
    01-7F nn        note, length in frames; nn = octave and semitone (the sample
                    channel has a number there that is not used)
    81-FF -> 80+n   rest of n frames (n up to 6F: from F0 on it is a command)
    F0 v            voice (FM: number in the song's voice table; PSG: one of the
                    driver's own envelopes; K: sample number)
    F1 v            volume
    F2 lo hi k      detune, in chip units; k not 0: added to the one before
    F3 n            the note is released n frames before its end
    F4 k ...        vibrato: 0 delay speed step(2) depth: all, on; 1 off; 2 on; 3 delay; 4 speed; 5 step; 6 depth
    F5 .. ..        start of a repeat (two bytes the player skips)
    F6 k n .. ..    end of a repeat, n times (k is the counter in the original format, unused)
    F7 ...          FM: four detunes for the operators of channel 3; PSG: noise on (8: off)
    F8 n            FM: pan, 1 right 2 left 3 both; PSG: kind of noise
    F9 n            nothing
    FA ...          FM: register, value: written to the chip as it is; PSG: an envelope of six bytes
    FB n            volume up or down
    FC a b c        FM: the chip's own vibrato (LFO speed, pitch depth, volume depth); PSG: nothing, and no bytes
    FD              tie to the next note
    FE .. ..        leave the repeat here in its last round
    FF F3 n         "reverb" on, strength n: a released note goes on at half volume; FF F5 n: on or off;
                    FF F4 n: its other kind; FF F0 n, FF F1 n, FF F2 a b: nothing

There is no tempo: every length counts frames, 60 a second; on a PAL console
the game has to call the driver more often.

The samples are played by a small Z80 program (Samples). Each has 16 difference
values and then steps of four bits, the high half first: 1-15 adds that
difference to the last value, 0 adds the last difference again, as often as the
first of the 16 values says. Commands 81-85 play the samples inside the
program's own 8 KB; from 8A on they lie in banks of 32 KB of the ROM.
"""

SIGN = b"Mucom-MD"
LETTERS = "ABCDEFGHIJK"
FM, PSG, SMP = "fm", "psg", "sample"
CHANNELS = [("A", FM, 0), ("B", FM, 1), ("C", FM, 2), ("H", FM, 4), ("I", FM, 5), ("K", SMP, 6),
            ("D", PSG, 0x80), ("E", PSG, 0xA0), ("F", PSG, 0xC0)]       # in the order the driver runs them
CARRIERS = (1, 1, 1, 1, 3, 7, 7, 15)
SEMI = ("c", "c+", "d", "d+", "e", "f", "f+", "g", "g+", "a", "a+", "b")


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


class Driver:
    """The driver as it lies in one ROM: its tables, songs and samples."""
    name = "Mucom-MD"

    @classmethod
    def find(cls, rom):
        """The driver in this ROM, or None."""
        at = rom.find(SIGN)
        for base in range(at & ~1, max(at - 64, 0), -2) if at > 0 else ():
            if all(rom[base + 4 * i:base + 4 * i + 2] == b"\x60\x00" for i in range(4)):
                return cls(rom, base)
        return None

    def __init__(self, rom, base):
        """base: address of the four `bra.w` the game calls (frame, effects' frame, play, set up)."""
        self.rom, self.base = rom, base
        self.frame, self.frame_effects, self.play, self.setup = (base + 4 * i for i in range(4))
        # lea table(pc),a0 / andi.w #$FF,d0 / lsl.w #2,d0 / move.l (a0,d0.w),d1: the song table
        self.songs_at = self._lea(b"\x41\xfa", b"\x02\x40\x00\xff\xe5\x48\x22\x30\x00\x00")
        # lea volume(pc),a1 / move.b (a1,d0.w),d0 / move.b d0,$15(a6)
        self.volume_at = self._lea(b"\x43\xfa", b"\x10\x31\x00\x00\x1d\x40\x00\x15")
        # lea fm(pc),a2 / move.w (a2,d0.w),d1;  lea psg(pc),a2 / andi.b #$F,d3;  lea envelopes(pc),a1 / lea $8A(a6),a2
        self.fnum_at = self._lea(b"\x45\xfa", b"\x32\x32\x00\x00")
        self.period_at = self._lea(b"\x45\xfa", b"\x02\x03\x00\x0f")
        self.envelopes_at = self._lea(b"\x43\xfa", b"\x45\xee\x00\x8a")
        self.volume = list(rom[self.volume_at:self.volume_at + 0x20])
        self.fnum = [self.u16be(self.fnum_at + 2 * i) for i in range(16)]
        self.period = [self.u16be(self.period_at + 2 * i) for i in range(16)]

    def _lea(self, op, after):
        at = self.base
        while True:
            at = self.rom.find(after, at)
            if at < 0 or at > self.base + 0x4000:
                raise ValueError("this build of the driver is laid out differently: %s not found" % after.hex())
            if self.rom[at - 4:at - 2] == op:
                return at - 2 + s16(self.u16be(at - 2))
            at += 1

    def u16be(self, a):
        return self.rom[a] << 8 | self.rom[a + 1]

    def u16(self, a):
        return self.rom[a] | self.rom[a + 1] << 8

    def numbers(self):
        """All numbers with an entry in the song table."""
        out = []
        for n in range(128):
            v = int.from_bytes(self.rom[self.songs_at + 4 * n:self.songs_at + 4 * n + 4], "big")
            if v:
                if self.songs_at + v + 0x40 > len(self.rom):
                    break
                out.append(n)
        return out

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind):
        return parse(self.rom, at, kind)

    def samples(self):
        return Samples(self.rom)

    def sequencer(self):
        return Sequencer(self)


class Samples:
    """The samples of the Z80 program that goes with the driver."""
    PLAYER = b"\xf3\x31\xf4\x1f\xaf\x32\xfd\x1f\x2a\xfa\x1f"     # di / ld sp,1FF4 / xor a / ld (1FFD),a / ld hl,(1FFA)
    OWN, TABLE, BANKS, FIRST = 5, 0x1BF, 0x10, 9

    def __init__(self, rom):
        self.rom, self.at = rom, rom.find(self.PLAYER)
        if self.at < 0:
            raise ValueError("the driver's sample player is not in this ROM as we know it")
        z = self.z80 = rom[self.at:self.at + 0x2000]
        first = z[0x1FFA] << 16 | (z[0x1FFB] >> 7) << 15        # the bank, as the program shifts it into the register
        self.places = {i: (self.at, self.TABLE + 5 * i) for i in range(self.OWN)}
        n = self.FIRST
        for bank in range(4):
            for i in range(z[self.BANKS + bank]):
                self.places[n] = (first + 0x8000 * bank, 5 * i)
                n += 1

    def numbers(self):
        """The numbers that hold a sample; command = $81 + number. A table ends where its first sample lies; the
        player's own count for the last bank is a limit, not the number of entries."""
        out = []
        for base in sorted({b for b, _ in self.places.values()}):
            end = 1 << 24
            for n, (b, at) in self.places.items():
                if b == base and at + 5 <= end:
                    start, size, _ = self.entry(n)
                    if size > 16:
                        out.append(n)
                        end = min(end, start - base)
        return sorted(out)

    def entry(self, n):
        """(address in the ROM, length in bytes, delay)"""
        base, at = self.places[n]
        e = self.rom[base + at:base + at + 5]
        if len(e) < 5:
            return 0, 0, 0
        return base + (e[0] | e[1] << 8), e[2] | e[3] << 8, e[4]

    def rate(self, n):
        """Values a second, about: measured in Streets of Rage 2 (delay 1: 14610, 7: 11117, $10: 8286, $19: 6450)."""
        return round(3579545 / (230 + 13 * self.entry(n)[2]))

    def decode(self, n):
        """The values the DAC gets, one byte each. It starts from 80."""
        at, size, _ = self.entry(n)
        table, out, value, step = self.rom[at:at + 16], bytearray(), 0x80, 0
        for b in self.rom[at + 16:at + size]:
            for x in (b >> 4, b & 15):
                if x:
                    step = table[x]
                for _ in range(1 if x else table[0] or 256):
                    value = value + step & 0xFF
                    out.append(value)
        return bytes(out)


class Song:
    def __init__(self, drv, n):
        self.drv, self.n = drv, n
        self.at = at = drv.songs_at + int.from_bytes(drv.rom[drv.songs_at + 4 * n:drv.songs_at + 4 * n + 4], "big")
        self.voices_at = at + 5 + drv.u16(at + 5)
        self.base = at + 9
        self.priority = drv.rom[at + 9]
        self.tracks = {}
        for i, letter in enumerate(LETTERS):
            start, loop = drv.u16(at + 10 + 4 * i), drv.u16(at + 12 + 4 * i)
            self.tracks[letter] = (self.base + start, self.base + loop if loop else 0)

    def voice(self, v):
        return self.drv.rom[self.voices_at + 25 * v:self.voices_at + 25 * v + 25]

    def is_effect(self):
        """Effects are stored like songs, with one sounding channel and nothing on the others."""
        return sum(1 for k, (a, _) in self.tracks.items() if self.drv.rom[a]) <= 1

    def effect_kind(self):
        """"fm" or "psg": which kind of call plays it as an effect."""
        return FM if self.drv.rom[self.tracks["C"][0]] else PSG

    def parse(self, letter):
        """[(address, kind, values)] of a channel, from its start to the 00."""
        kind = dict((c[0], c[1]) for c in CHANNELS).get(letter, SMP)
        return parse(self.drv.rom, self.tracks[letter][0], kind)


ARGS = {FM: (1, 1, 3, 1, None, 2, 4, 4, 1, 1, 2, 1, 3, 0, 2, None),
        PSG: (1, 1, 3, 1, None, 2, 4, 1, 1, 1, 6, 1, 0, 0, 2, None),
        SMP: (1, 1, 3, 1, None, 2, 4, 4, 1, 1, 2, 1, 0, 0, 2, None)}
NAMES = {FM: ("voice", "volume", "detune", "gate", "vibrato", "repeat", "end repeat", "operator detune", "pan", "skip", "register",
              "volume add", "lfo", "tie", "break", "more"),
         PSG: ("envelope no", "volume", "detune", "gate", "vibrato", "repeat", "end repeat", "noise", "noise kind", "skip", "envelope",
               "volume add", "nothing", "tie", "break", "more"),
         SMP: ("sample", "volume", "skip", "gate", "vibrato", "repeat", "end repeat", "skip", "pan", "skip", "two bytes",
               "volume add", "nothing", "tie", "break", "more")}
VIBRATO = (5, 0, 0, 1, 1, 2, 1)


def parse(rom, a, kind, limit=20000):
    out = []
    while len(out) < limit:
        b, at = rom[a], a
        a += 1
        if b == 0:
            out.append((at, "end", ()))
            break
        if b >= 0xF0:
            n = ARGS[kind][b - 0xF0]
            if n is None:
                n = 1 + (VIBRATO[rom[a]] if rom[a] < 7 else 0) if b == 0xF4 else 1 + (2 if rom[a] == 0xF2 else 1)
            out.append((at, NAMES[kind][b - 0xF0], tuple(rom[a:a + n])))
            a += n
        elif b & 0x80:
            out.append((at, "rest", (b & 0x7F,)))
        else:
            out.append((at, "note", (b, rom[a])))
            a += 1
    return out


class Track:
    """One channel while it plays: the driver's variables under names of their own."""

    def __init__(self, seq, song, letter, kind, ch, start, loop, effect=None):
        self.seq, self.song, self.letter, self.kind, self.ch = seq, song, letter, kind, ch
        self.rom, self.drv = song.drv.rom, song.drv
        self.at, self.loop, self.effect = start, loop, effect
        self.start_of_note = start
        self.stopped = self.tie = self.tied = self.sounding = self.muted = False
        self.length = self.gate_left = 1
        self.gate = 0
        self.new_note = False
        self.load_voice, self.set_volume, self.set_pan = kind == FM, False, kind == FM
        self.voice_no, self.voice, self.fbalg = 0, b"\0" * 25, 0
        self.level = 8                                      # the volume of the song
        self.att = 7 if kind == PSG else 0                  # what goes to the chip
        self.pan, self.lfo = 3, 0
        self.base = 0                                       # frequency of the note
        self.last = 0                                       # frequency last written, -1: write again
        self.detune = 0
        self.note = self.prev_note = 0xFF
        self.reverb = self.reverb2 = False
        self.reverb_n = 0
        self.vib_on, self.vib = False, 0
        self.v_delay = self.v_speed = self.v_step = self.v_depth = 0
        self.vn_delay = self.vn_speed = self.vn_step = self.vn_depth = 0
        self.special, self.special_on = (0, 0, 0, 0), 0
        self.regs = []
        self.repeats, self.ends = [], {}                    # [count, start, end]
        self.octave = 4
        self.env_on, self.env, self.env_level, self.stage = False, (0,) * 6, 0xFF, 0
        self.noise, self.noise_kind = 0, 0
        self.fading, self.fade, self.fade_wait, self.fade_by = False, 0, 0, 0
        self.under, self.slot, self.forget = None, 0, False     # an effect: the channel of the song it silences

    # ---- shared parts --------------------------------------------------
    def byte(self):
        self.at += 1
        return self.rom[self.at - 1]

    def word(self):
        return self.byte() | self.byte() << 8

    def scale(self, v):
        return s16(s16(v) * 0x10A >> 8) if self.kind == PSG else s16(v)

    def vibrato_start(self):
        self.vn_delay, self.vn_speed, self.vn_step, self.vn_depth = self.v_delay, self.v_speed, self.v_step, self.v_depth >> 1
        self.vib = 0

    def vibrato_step(self):
        if not self.vib_on:
            return
        if self.vn_delay:
            self.vn_delay -= 1
            return
        self.vn_speed = self.vn_speed - 1 & 0xFF
        if self.vn_speed:
            return
        self.vn_speed = self.v_speed
        if not self.vn_depth:
            self.vn_step = -self.vn_step
            self.vn_depth = self.v_depth
        self.vn_depth = self.vn_depth - 1 & 0xFFFF
        self.vib = s16(self.vib + self.vn_step)

    def cmd_vibrato(self):
        k = self.byte()
        if k in (0, 3):
            self.v_delay = self.vn_delay = self.byte()
        if k in (0, 4):
            self.v_speed = self.vn_speed = self.byte()
        if k in (0, 5):
            self.v_step = self.vn_step = self.scale(self.word())
            if k == 5:
                self.vn_speed = self.v_speed
        if k in (0, 6):
            self.v_depth = self.byte()
            self.vn_depth = self.v_depth >> 1
        if k in (0, 2):
            self.vib_on = True
        if k == 1:
            self.vib_on = False

    def cmd_repeat(self):
        self.at += 2
        self.repeats.append([0, self.at, 0])

    def cmd_end_repeat(self):
        r = self.repeats[-1]
        if not r[0]:
            r[0] = self.rom[self.at + 1]
            r[2] = self.at + 4
        r[0] = r[0] - 1 & 0xFF
        if r[0]:
            self.at = r[1]
        else:
            self.at += 4
            self.repeats.pop()

    def cmd_break(self):
        self.at += 2
        r = self.repeats[-1]
        if r[0] == 1:
            self.at = r[2]
            self.repeats.pop()

    def cmd_more(self):
        k = self.byte() - 0xF0
        if k == 2:
            self.at += 2
        elif k in (0, 1):
            self.at += 1
        elif self.kind == SMP:
            self.at += 1
        elif k == 3:
            self.reverb_n, self.reverb = self.byte(), True
        elif k == 4:
            self.reverb2 = self.byte() != 0
        elif k == 5:
            self.reverb = self.byte() != 0
            if not self.reverb:
                self.set_volume = True
        else:
            raise ValueError("%06X: command FF %02X" % (self.at - 2, k + 0xF0))

    def fade_step(self):
        """One frame of a fade (commands 1, 3 and 4). True when the volume has to be written again."""
        s = self.seq
        if self.effect is not None:
            return False
        if s.fade_back:
            self.fade_wait = self.fade_wait - 1 & 0xFF
            if self.fade_wait:
                return False
            self.fade = self.fade - self.fade_by & 0xFF
            if self.fade == s.fade_end:     # a flaw: the first channel to arrive ends it for all, one step too early
                s.fade_back = s.fade_part = False
            self.fade_wait = s.fade_every
            return True
        if not s.fade_on:
            return False
        if not self.fading:
            self.fading, self.fade, self.fade_wait, self.fade_by = True, 0, s.fade_every, s.fade_step
        self.fade_wait = self.fade_wait - 1 & 0xFF
        if self.fade_wait:
            return False
        self.fade = self.fade + self.fade_by & 0xFF
        if self.fade >= s.fade_end and s.fade_part:
            self.fade = s.fade_end
        elif self.fade >= s.fade_end:
            self.fade = s.fade_end
            self.loop = 0
            self.stopped = True
            s.paused = True
            return False
        self.fade_wait = s.fade_every
        return True

    def fm_reg(self, reg, value):
        """A register of this channel (reg as for channel 1)."""
        self.raw(reg + (self.ch & 3), value)

    def raw(self, reg, value):
        if self.muted:                      # an effect plays on this channel: the music goes on without writing
            return
        self.seq.put("fm", (0x100 if self.ch & 4 else 0) | reg & 0xFF, value & 0xFF)

    def frame(self):
        if self.stopped:
            return
        {FM: self.frame_fm, PSG: self.frame_psg, SMP: self.frame_sample}[self.kind]()

    # ---- FM ----------------------------------------------------------------
    def key(self, on):
        if self.muted:
            return
        self.seq.put("fm", 0x28, (0xF0 if on else 0) | self.ch)

    def key_off_hard(self):
        for r in (0x80, 0x84, 0x88, 0x8C):
            self.fm_reg(r, 0xFF)

    def write_volume(self, att):
        carriers = CARRIERS[self.fbalg & 7]
        for i in range(4):
            v = self.voice[4 + i]
            if carriers >> (3 - i) & 1:
                v = min(att, 0x7F)
                if self.fading:
                    v = min(v + self.fade, 0x7F)
            self.fm_reg(0x40 + 4 * i, v)

    def frame_fm(self):
        self.gate_left = self.gate_left - 1 & 0xFF
        if not self.gate_left and not self.tie:
            self.sounding = False
            if self.reverb:
                self.write_volume(self.drv.volume[((self.level + self.reverb_n) & 0xFF) >> 1])
            else:
                self.key(False)
                self.seq.event(self, "off")
        self.length = self.length - 1 & 0xFF
        if not self.length:
            self.tied = self.sounding = False
            while True:
                b = self.byte()
                if b >= 0xF0:
                    self.command_fm(b)
                    continue
                if not b:
                    if self.loop and not self.seq.no_loop:
                        self.at = self.loop
                        self.seq.event(self, "loop")
                        continue
                    self.end_fm()
                    return
                break
            self.start_of_note = self.at - 1
            n = b & 0x7F
            if b & 0x80:
                if not self.tie:
                    if self.reverb2 or not self.reverb:
                        self.key(False)
                        self.last = 0xFFFF
                    self.sounding = False
                    self.seq.event(self, "rest", n)
                self.length = self.gate_left = n
            else:
                self.sounding = True
                note = self.byte()
                self.prev_note, self.note = self.note, note
                if note != self.prev_note or not self.tie:
                    self.vibrato_start()
                self.base = self.drv.fnum[note & 15] | (note & 0xF0) << 7
                self.length = n
                self.gate_left = n - self.gate if n > self.gate else 1
                self.new_note = True
                if self.reverb:
                    self.set_volume = True
                self.seq.event(self, "tie" if self.tie else "note", n, note)
            self.tied, self.tie = self.tie, False
            if self.rom[self.at] == 0xFD:
                self.tie = True
                self.at += 1
        self.vibrato_step()
        if self.fade_step():
            self.set_volume = True
        if self.load_voice and self.muted:      # forgotten here; the end of the effect asks for it again
            self.load_voice = self.forget = False
        if self.load_voice:
            self.load_voice = False
            if self.reverb and not self.reverb2:
                self.key(False)
            self.key_off_hard()
            v = self.voice = self.song.voice(self.voice_no)
            for i in range(4):
                self.fm_reg(0x30 + 4 * i, v[i])
            for i in range(16):
                self.fm_reg(0x50 + 4 * i, v[8 + i])
            self.fbalg = v[24]
            self.fm_reg(0xB0, v[24])
            self.set_volume = self.set_pan = True
            if self.forget:
                self.forget, self.last = False, 0xFFFF
        if self.set_pan:
            self.set_pan = False
            self.fm_reg(0xB4, (self.pan >> 2 | self.pan << 6) & 0xFF | self.lfo)
        if self.set_volume:
            self.set_volume = False
            self.write_volume(self.att)
        if not self.muted:
            for reg, value in self.regs:
                self.raw(reg, value)
            self.regs = []
        f = (self.base + self.detune + self.vib) & 0xFFFF
        if f != self.last:
            self.last = f
            if self.special_on and self.ch & 3 == 2:
                for d, hi, lo in zip(self.special, (0xA6, 0xAC, 0xAE, 0xAD), (0xA2, 0xA8, 0xAA, 0xA9)):
                    self.raw(hi, (f + d & 0xFFFF) >> 8)
                    self.raw(lo, f + d)
            else:
                self.fm_reg(0xA4, f >> 8)
                self.fm_reg(0xA0, f)
        self.seq.put("fm", 0x27, self.special_on)
        if self.new_note:
            self.new_note = False
            if self.reverb:
                if self.tied:
                    return
                self.key(False)
            self.key(True)

    def end_fm(self):
        self.key(False)
        self.stopped = True
        self.seq.event(self, "end")
        self.special_on = 0
        if self.effect is not None:
            self.key_off_hard()
            if self.ch & 3 == 2:
                self.seq.put("fm", 0x27, 0x0F)
            self.seq.priority[self.slot] = 0
            if self.under:                      # the song gets its channel back and loads its voice again
                self.under.muted, self.under.load_voice, self.under.forget = False, True, True

    def command_fm(self, b):
        if b == 0xF0:
            self.voice_no, self.load_voice = self.byte(), True
        elif b == 0xF1:
            v = self.byte()
            v = (v + self.effect if self.effect is not None else v - 2) & 0xFF
            self.volume_fm(min(v, 0x13))        # below zero wraps round to the loudest
        elif b == 0xF2:
            self.note = 0
            v = s16(self.word())
            self.detune = v if not self.byte() else s16(self.detune + v)
        elif b == 0xF7:
            self.special = tuple(self.byte() for _ in range(4))
            if self.ch & 3 == 2:
                self.special_on = 0x40 if any(self.special) else 0
        elif b == 0xF8:
            self.pan, self.set_pan = self.byte(), True
        elif b == 0xFA:
            if len(self.regs) < 8:
                self.regs.append((self.byte(), self.byte()))
        elif b == 0xFB:
            v = self.level + self.byte() & 0xFF
            self.volume_fm(0 if v & 0x80 else min(v, 0x13))
        elif b == 0xFC:
            speed, a, c = self.byte(), self.byte(), self.byte()
            if not self.muted:
                self.seq.put("fm", 0x22, speed | 8)
            self.lfo = (c << 4 | a) & 0xFF
            self.fm_reg(0xB4, (self.pan >> 2 | self.pan << 6) & 0xC0 | self.lfo)
        else:
            self.command(b)

    def volume_fm(self, v):
        self.level, self.att, self.set_volume = v, self.drv.volume[v], True

    def command(self, b):
        if b == 0xF3:
            self.gate = self.byte()
        elif b == 0xF4:
            self.cmd_vibrato()
        elif b == 0xF5:
            self.cmd_repeat()
        elif b == 0xF6:
            self.cmd_end_repeat()
        elif b == 0xF9:
            self.byte()
        elif b == 0xFD:
            self.tie = True
        elif b == 0xFE:
            self.cmd_break()
        elif b == 0xFF:
            self.cmd_more()
        else:
            raise ValueError("%06X: command %02X" % (self.at - 1, b))

    # ---- PSG -----------------------------------------------------------------
    def psg(self, v):
        if self.muted:
            return
        self.seq.put("psg", None, v & 0xFF)

    def tone(self):
        """The channel bits: the noise channel stands in while noise is on."""
        return self.noise or self.ch

    def silence(self):
        self.psg(0x1F | self.tone())

    def volume_psg(self):
        v = self.att + (self.fade >> 3 if self.fading else 0)
        if v & 0x10:
            v = 0xF
        self.psg(v | 0x10 | self.tone() & 0xF0)

    def envelope_volume(self):
        v = self.env_level * (self.level + 1) >> 8
        if not self.sounding and self.reverb:
            v = (v + self.reverb_n & 0xFF) >> 1
        self.att = v ^ 0xF
        self.volume_psg()

    def envelope_step(self):
        _, attack, decay, sustain, fall, _ = self.env
        if self.stage & 1:
            self.env_level = min(self.env_level + attack, 0xFF)
            if self.env_level == 0xFF:
                self.stage ^= 3
        elif self.stage & 2:
            v = self.env_level - decay
            self.env_level = sustain if v < sustain else v
            if self.env_level == sustain:
                self.stage ^= 6
        elif self.stage & 4:
            self.env_level = max(self.env_level - fall, 0)
            if not self.env_level:
                self.stage = 0
        else:
            self.env_level = max(self.env_level - self.env[5], 0)
        self.envelope_volume()

    def frame_psg(self):
        self.gate_left = self.gate_left - 1 & 0xFF
        if not self.gate_left and not self.tie:
            self.sounding = False
            self.seq.event(self, "off")
            if self.env_on:
                self.stage = 0
                self.env_level = max(self.env_level - self.env[5], 0)
                self.envelope_volume()
            elif self.reverb:
                self.att = ((self.level - self.reverb_n & 0xFF) >> 1) ^ 0xF
                self.volume_psg()
            else:
                self.env_level = 0
                self.silence()
        self.length = self.length - 1 & 0xFF
        if not self.length:
            self.sounding = False
            while True:
                b = self.byte()
                if b >= 0xF0:
                    self.command_psg(b)
                    continue
                if not b:
                    if self.loop and self.effect is None and not self.seq.no_loop:
                        self.at = self.loop
                        self.seq.event(self, "loop")
                        continue
                    self.end_psg()
                    return
                break
            self.start_of_note = self.at - 1
            n = b & 0x7F
            if b & 0x80:
                if not self.tie:
                    if self.reverb2 or not self.reverb:
                        self.silence()
                        self.last = 0xFFFF
                    self.seq.event(self, "rest", n)
                self.length = self.gate_left = n
            else:
                self.sounding = True
                note = self.byte()
                self.prev_note, self.note = self.note, note
                if note != self.prev_note or not self.tie:
                    self.vibrato_start()
                    if self.env_on:
                        self.stage, self.reverb, self.reverb2 = 1, False, False
                        self.env_level = self.env[0]
                        self.envelope_volume()
                self.octave = note >> 4
                self.base = self.drv.period[note & 15] >> self.octave
                self.length = n
                self.gate_left = n - self.gate if n > self.gate else n
                self.seq.event(self, "tie" if self.tie else "note", n, note)
            self.tie = False
            if self.rom[self.at] == 0xFD:
                self.tie = True
                self.at += 1
        if self.env_on:
            self.envelope_step()
        elif self.sounding:
            self.att = self.level ^ 0xF
            self.volume_psg()
        self.vibrato_step()
        if self.fade_step() and not self.sounding:
            self.volume_psg()
        f = max(1, min(0x3FF, s16((s16(self.detune + self.vib) >> self.octave) + self.base)))
        if f != self.last:
            self.last = f
            if not self.noise:
                self.psg(f & 15 | self.ch)
                self.psg(f >> 4 & 0x3F)

    def end_psg(self):
        self.stopped = True
        self.seq.event(self, "end")
        if self.effect is None:
            return
        if self.noise:
            # a flaw: when the song has no noise channel, the priority of this effect is never given back
            self.noise, owner = 0, self.seq.noise_track()
            if owner:
                owner.muted = False
                if owner.noise:
                    self.psg(owner.noise | owner.noise_kind | 4)
                self.seq.priority[3] = 0
        else:
            self.seq.priority[self.slot] = 0
            if self.under:
                self.under.muted, self.under.last = False, 0

    def command_psg(self, b):
        if b == 0xF0:
            n = self.byte()
            self.env = tuple(self.rom[self.drv.envelopes_at + 6 * n:self.drv.envelopes_at + 6 * n + 6])
            self.env_on, self.voice_no = True, n
        elif b == 0xF1:
            v = self.byte()
            if self.effect is not None:
                v = v + self.effect & 0xFF
            self.level = 0 if v & 0x80 else v
            self.att = self.level ^ 0xF
        elif b == 0xF2:
            self.last = 0
            v = s16(self.word())
            self.detune = v if not self.byte() else s16(self.detune + v)
        elif b == 0xF7:
            k = self.byte()
            if k == 8:
                self.noise = 0
                self.psg(self.ch)
                if self.effect is None:
                    self.seq.noise_owner = 0
            else:
                self.psg(self.tone())
                if self.effect is None:
                    self.seq.noise_owner = (self.tone() >> 5) - 3
                elif self.seq.noise_track():
                    self.seq.noise_track().muted = True
                self.noise = 0xE0
                self.psg(0xE4)
        elif b == 0xF8:
            k = self.byte()
            self.psg(self.tone())
            self.noise_kind = 0 if k <= 0xB else 1 if k <= 0x16 else 2
            self.psg(self.noise | self.noise_kind | 4)
        elif b == 0xFA:
            self.env, self.env_on = tuple(self.byte() for _ in range(6)), True
        elif b == 0xFB:
            v = self.level + self.byte() & 0xFF
            self.level = 0 if v & 0x80 else min(v, 0xF)
            self.att = self.level ^ 0xF
        elif b == 0xFC:
            pass
        else:
            self.command(b)

    # ---- samples ----------------------------------------------------------------
    def frame_sample(self):
        self.length = self.length - 1 & 0xFF
        if not self.length:
            self.tie = False                    # here a tie holds for one note only
            while True:
                b = self.byte()
                if b >= 0xF0:
                    self.command_sample(b)
                    continue
                if not b:
                    if self.loop and not self.seq.no_loop:
                        self.at = self.loop
                        self.seq.event(self, "loop")
                        continue
                    self.stopped = True
                    self.seq.event(self, "end")
                    return
                break
            self.start_of_note = self.at - 1
            self.length = b & 0x7F
            if not b & 0x80:
                self.byte()
                self.new_note = True
                self.seq.event(self, "note", self.length, self.voice_no)
            else:
                self.seq.event(self, "rest", self.length)
        self.fade_step()
        if self.set_pan:
            self.set_pan = False
            self.fm_reg(0xB4, (self.pan >> 2 | self.pan << 6) & 0xFF)
        if self.new_note:
            self.new_note = False
            if not self.tie and not self.seq.sample_busy and not (self.fading and self.fade >= 0x20):
                self.seq.put("sample", 0, self.voice_no)

    def command_sample(self, b):
        if b == 0xF0:
            self.voice_no = self.byte()
        elif b in (0xF1, 0xFB):
            self.byte()
        elif b == 0xF2:
            self.at += 3
        elif b == 0xF7:
            self.at += 4
        elif b == 0xF8:
            self.pan, self.set_pan = self.byte(), True
        elif b == 0xFA:
            reg = self.byte()
            self.seq.put("fm", reg, self.byte())
        elif b == 0xFC:
            pass
        else:
            self.command(b)


class Sequencer:
    """The driver as a model: start() a song or an effect, then frame() gives what it writes in one frame,
    [(chip, register, value)] with chips "fm" (register + $100 for channels 4-6), "psg" and "sample"."""

    def __init__(self, drv):
        self.drv = drv
        self.tracks, self.effects = [], []
        self.out, self.events = [], []
        self.t = -1
        self.no_loop = self.paused = self.fade_on = self.fade_back = self.fade_part = self.sample_busy = False
        self.priority, self.noise_owner = [0, 0, 0, 0], 0       # of effects on FM 2, FM 3, PSG 2 and the noise
        self.stale, self.sample_left = {}, 0
        self.fade_every, self.fade_step, self.fade_end = 3, 2, 0x7E

    def put(self, chip, reg, value):
        self.out.append((chip, reg, value))

    def event(self, track, what, *more):
        self.events.append((self.t, track, what) + more)

    def all_off(self):
        out = [("fm", 0x28, ch) for ch in range(7, -1, -1)]
        for i in range(14, -1, -1):
            out += [("fm", r, 0xFF) for r in (0x40 + i, 0x80 + i, 0x140 + i, 0x180 + i)]
        return out + [("psg", None, v) for v in (0x9F, 0xBF, 0xDF, 0xFF)]

    def start(self, n):
        """A song: the writes of the "play" call."""
        song = self.drv.song(n)
        self.song = song
        self.tracks = [Track(self, song, letter, kind, ch, *song.tracks[letter]) for letter, kind, ch in CHANNELS]
        self.effects, self.paused, self.fade_on, self.fade_back, self.fade_part = [], False, False, False, False
        self.no_loop = self.sample_busy = False
        self.sample_left = 0
        self.priority, self.noise_owner = [0, 0, 0, 0], 0
        return self.all_off() + [("fm", 0x22, 0)]

    def start_effect(self, n, slot=0, volume=0):
        """An effect as the game's $4xx (FM, slot 0: channel 3, 1: channel 2) or $7xx (noise on PSG 3) calls start it."""
        song = self.drv.song(n)
        self.song = song
        if self.drv.rom[song.tracks["C"][0]]:
            self.effects = [Track(self, song, "C", FM, 1 if slot else 2, *song.tracks["C"], effect=volume)]
        else:
            self.effects = [Track(self, song, "D", PSG, 0xC0, *song.tracks["D"], effect=volume)]
        return []

    def noise_track(self):
        """The channel of the song that plays noise, if one does."""
        order = [t for t in self.tracks if t.kind == PSG] + [t for t in self.tracks if t.kind == FM][3:]
        return order[self.noise_owner - 1] if self.noise_owner and order else None

    def call(self, number, d1=0):
        """What the game's own calls do while a song plays: the writes of the call. `number` as the game gives it
        in D0 (upper word: volume for an effect), `d1` = which FM channel an effect takes."""
        kind, n, volume = number >> 8 & 0xFF, number & 0xFF, number >> 16 & 0xFF
        if kind == 0 and n == 0:
            self.paused = True
            return self.all_off()
        if kind == 0 and n in (1, 3):
            self.fade_step, self.fade_end = 2, 0x7E if n == 1 else 0xA
            self.fade_on, self.fade_back, self.fade_part = True, False, n == 3
        elif kind == 0 and n == 2:
            for t in self.tracks:
                if t.kind != SMP:
                    t.fading = False
                if t.kind == FM:
                    t.load_voice = t.set_volume = True
                elif t.kind == SMP:
                    t.set_pan = True
            self.paused = False
        elif kind == 0 and n == 4:
            self.fade_end, self.fade_on, self.fade_back, self.fade_part = 0, False, True, False
        elif kind == 0 and n == 5:
            self.no_loop = True
        elif kind == 1:
            return self.start(n)
        elif kind == 2:                     # a voice or a hit: the drums of the song keep quiet until it is over
            i = n + 9
            smp = self.drv.samples()
            self.sample_left = len(smp.decode(i)) / smp.rate(i) * 59.9227 + .9     # looked at a tenth of a frame after the call
            self.sample_busy = True
            return [("sample", 0, i + 1)]
        elif kind == 4 or kind == 7:
            song = self.drv.song(n)
            slot = 3 if kind == 7 else d1 & 0xFF ^ 1
            level = song.priority
            if level < self.priority[slot]:
                return []
            self.priority[slot] = level
            self.stale.update((t.slot, t.base) for t in self.effects)
            self.effects = [t for t in self.effects if t.slot != slot]
            if kind == 7:
                t = Track(self, song, "D", PSG, 0xC0, *song.tracks["D"], effect=volume)
            else:
                t = Track(self, song, "C", FM, slot + 1, *song.tracks["C"], effect=volume)
                if self.tracks:
                    t.under = self.tracks[slot + 1]
                    t.under.muted = True
            t.slot, t.base = slot, self.stale.get(slot, 0)     # a start leaves the old frequency where it was
            self.effects = sorted(self.effects + [t], key=lambda t: t.slot)
        else:
            raise ValueError("call %X" % number)
        return []

    def fade_out(self):
        self.call(1)

    def frame(self):
        self.t += 1
        self.out = []
        self.sample_left = max(self.sample_left - 1, 0)     # the Z80 plays on through a pause
        if not self.paused:
            for t in self.tracks:
                t.frame()
            if not self.sample_left:        # the driver looks at the end of every frame whether the Z80 is done
                self.sample_busy = False
        for t in self.effects:
            t.frame()
        return self.out

    def playing(self):
        return not self.paused and any(not t.stopped for t in self.tracks) or any(not t.stopped for t in self.effects)
