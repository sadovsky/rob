"""GEMS, the sound driver made for Sega of America: sequences and a model of the program the Z80 runs.

Written from the program the Z80 runs in Earthworm Jim (the cartridge of Flashback calls it "GEMS sound tool"). The names
patches, envelopes, sequences and samples are those of realmonster's and ValleyBell's work on the format; nothing was
copied from there.

Everything runs on the Z80. The 68000 writes commands into a ring of 64 bytes (FF, number, values). The vertical blank
interrupt counts frames: the clock of the effects is the frame, the clock of the music adds a fraction to a counter
every frame and ticks when it runs over. 16 logical channels read rows of bytes and ask for a voice when they have a
note; the voices of the chips are given out by who is free, longest silent, or less important.

A row of bytes: 00-5F note; 80-BF how long it sounds, C0-FF how long to the next byte (digits of 6 bits, highest
first; they stay until the next ones); 60-72 commands, see NAMES. After a note or a command the channel waits its
length, so a length of 0 stands before commands.

The model works on a copy of the Z80's memory with the addresses of the driver, so it can start from the state of a
running game (adopt). Left out: the samples themselves and the timer that paces them.
"""
import re

NAMES = ("end", "patch", "envelope", "wait", "repeat", "end repeat", "retrigger", "sustain", "tempo", "mute", "priority",
         "start", "bend", "own clock", "rate", "jump", "store", "if", "more")
SIZES = (0, 1, 1, 0, 1, 0, 1, 1, 1, 1, 1, 1, 2, 0, 1, 2, 2, 4, 2)
KINDS = ("fm", "sample", "psg", "noise")
START = bytes.fromhex("f3ed5631201bc3")                 # di / im 1 / ld sp,1B20 / jp
OLD_START = bytes.fromhex("f3ed5631201ac3")             # ld sp,1A20
TABLES = re.compile(rb"(?:(?:\x48\x79|\x2f\x3c|\x2e\xbc)....){4}", re.S)      # four addresses pushed for the start-up call
ONE_BY_ONE = re.compile(rb"(?:(?:\x48\x79|\x2f\x3c)....(?:\x4e\xba..|\x4e\xb9....|\x61..?)){4}", re.S)     # or each with a call of its own, in order
JUMPS = re.compile(rb"(?=((?:\x4e\xf9\x00...\x60\xfe){4}))", re.S)          # or four jumps to them: a list of the package's places
CARRIERS = (8, 8, 8, 8, 0xA, 0xE, 0xE, 0xF)
# register and place in the patch, in the order written; + 0x80: a level, louder or softer with the channel if it is a carrier
PATCH = [(0xB0, 3), (0xB4, 4)] + [(b + o, p) for o, q in ((0, 5), (8, 17), (4, 11), (12, 23)) for b, p in
                                  ((0x30, q), (0x40, q + 1 | 0x80), (0x50, q + 2), (0x60, q + 3), (0x70, q + 4), (0x80, q + 5), (0x90, 0))]
OLD_PATCH = PATCH[:9] + PATCH[16:23] + PATCH[9:16] + PATCH[23:]         # the registers from low to high
PACED = 52500                                           # values a second at timer digit 1: 53267 less some waiting


class Driver:
    name = "GEMS"
    on_z80 = True
    voice_layout = ("Patches (39 bytes: kind, LFO, channel 3, feedback/algorithm, stereo; operators 1, 3, 2, 4: detune/multiple, "
                    "level, attack, decay, sustain rate, sustain/release; four pitches of channel 3; operators keyed on)")

    @classmethod
    def find(cls, rom):
        for start, version in ((START, Sequencer), (START, LaterSequencer), (START, WideSequencer), (OLD_START, OldSequencer)):
            at = rom.find(start)
            if at >= 0 and rom[at + version.FNUM:at + version.FNUM + 4] == b"\x84\x02\xaa\x02":
                break
        else:
            return None                                 # another version: its addresses are not known yet
        places = [[int.from_bytes(m.group()[i + 2:i + 6], "big") for i in (18, 12, 6, 0)] for m in TABLES.finditer(rom)]
        places += [[int.from_bytes(x, "big") for x in re.findall(rb"(?:\x48\x79|\x2f\x3c)(\x00...)", m.group(), re.S)]
                   for m in ONE_BY_ONE.finditer(rom)]
        jumps = [[int.from_bytes(m.group(1)[i:i + 4], "big") for i in (2, 10, 18, 26)] for m in JUMPS.finditer(rom)]
        places += [t for t in jumps if 0 < t[0] - at < 0x3000]      # the tables lie behind the program
        for t in places:                                # the last one is pushed first
            if len(t) != 4:
                continue
            if all(0 < x < len(rom) - 64 for x in t) and t[0] < t[1] <= t[2] < t[3]:
                return cls(rom, at, t, version)
        return None

    def __init__(self, rom, at, tables, version):
        self.rom, self.at, self.version, self.silenced = rom, at, version, version.silenced
        self.watch = version.CLOCK                      # what the log should note besides the chips
        self.patches, self.envelopes, self.sequences, self.samples_at = tables

    def word(self, a):
        return self.rom[a] | self.rom[a + 1] << 8

    def count(self, table):
        return self.word(table) // 2

    def entry(self, table, n):
        return table + self.word(table + 2 * n)

    def numbers(self):
        return [n for n in range(self.count(self.sequences)) if self.rom[self.entry(self.sequences, n)]]

    def channel(self, at, k):
        """Where channel k of the sequence whose header is at `at` starts."""
        a, size = at + 1 + self.version.POINTER * k, self.version.POINTER
        return self.sequences + int.from_bytes(self.rom[a:a + size], "little")

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind=None):
        return parse(self.rom, at)

    asks, early, opening = False, .1, ()                # the log notes the clock some lines late
    pace = 0x27                                         # written for every value of a sample

    def turn(self, reg, value, pc, before):
        """What a write to the watched word, the clock, says (songcheck.py). Both bytes are written for a frame, the
        high one alone for a tick."""
        return ("frame", value) if not reg else None if before else ("tick",)

    def sequencer(self):
        return self.version(self)

    def samples(self):
        return Samples(self)

    def spoiled(self, n):
        song, out = self.song(n), []
        for what, test in (("note", lambda r: r[1] == "note"), ("length", lambda r: r[1] == "length" and r[2][0] > 1),
                           ("patch", lambda r: r[1] == "patch")):
            for letter in song.tracks:
                rows = [r for r in song.parse(letter) if test(r)]
                if rows:
                    row = rows[len(rows) // 2 if what != "patch" else 0]
                    a = row[0] + (what == "patch") + (row[2][1] - 1 if what == "length" else 0)
                    rom = bytearray(self.rom)
                    rom[a] += 1 if rom[a] & 0x3F != 0x3F else -1
                    out.append(("%s of channel %s at %06X" % (what, letter, a), bytes(rom)))
                    break
        return out


CALL = rb"(?:\x4e\xba..|\x4e\xb9....|\x61\x00..|\x61[^\x00])"


def routine(rom, command):
    """The 68000 routines that put this command into the ring: prologue, moveq #command, call."""
    n = bytes((command,))
    pattern = CALL + rb"(?:\x70%b|\x10\x3c\x00%b|\x48\x78\x00%b|\x3f\x3c\x00%b)" % (n, n, n, n) + CALL
    return [m.start() for m in re.finditer(pattern, rom, re.S)]


def driver_file(rom):
    """How to start a sound, for songplay.py and soundmap.py. The routines are part of the package and lie close together."""
    drv = Driver.find(rom)
    start, silence = (routine(rom, 0x10), routine(rom, 0x16)) if drv else ([], [])
    near = [(b - a, a, b) for a in start for b in silence if 0 < b - a < 0x200]
    if not near:
        return None
    _, play, stop = min(near)
    numbers = drv.numbers()
    return {"family": "GEMS", "boot": 300, "stub": "FFE000", "stack": "FFFE00", "setup": ["%06X" % stop], "play": "%06X" % play,
            "frame": [], "stack_argument": True, "ring": ["1B40", "0036"], "calls": [{"at": "%06X" % play, "stack": True}],
            "ranges": [["number", "%X" % numbers[0], "%X" % numbers[-1]]]}


class Song:
    def __init__(self, drv, n):
        self.drv, self.n = drv, n
        self.at = at = drv.entry(drv.sequences, n)
        self.tracks, self.kinds, own = {}, {}, False
        for i in range(drv.rom[at]):
            a, letter = drv.channel(at, i), "ABCDEFGHIJKLMNOP"[i]
            rows = parse(drv.rom, a)
            back = [r for r in rows if r[1] == "repeat" and r[2][0] == 0x7F]
            self.tracks[letter] = (a, back[0][0] + 2 if back else 0)
            patch = next((r[2][0] for r in rows if r[1] == "patch"), 0)
            self.kinds[letter] = KINDS[drv.rom[drv.entry(drv.patches, patch)] & 3]
            own |= any(r[1] == "own clock" for r in rows)
        self.effect = own                               # runs on the clock of the effects

    def voice(self, n):
        a = self.drv.entry(self.drv.patches, n)
        return self.drv.rom[a:a + 39]

    def is_effect(self):
        return self.effect

    def effect_kind(self):
        return "any"

    def parse(self, letter):
        return parse(self.drv.rom, self.tracks[letter][0])


class Samples:
    """The 96 places for samples; note number 30 plays the first."""

    def __init__(self, drv):
        self.drv = drv

    def entry(self, n):
        """(address, bytes, digit of the timer)."""
        h = self.drv.rom[self.drv.samples_at + 12 * n:][:12]
        return (self.drv.samples_at + int.from_bytes(h[1:4], "little") + int.from_bytes(h[4:6], "little"),
                h[6] | h[7] << 8, h[0] & 15)

    def numbers(self):
        end = min(self.entry(n)[0] for n in range(96) if self.entry(n)[1])       # the table ends where the first one lies
        return [n for n in range(min(96, (end - self.drv.samples_at) // 12)) if self.entry(n)[1]]

    def decode(self, n):
        at, size, _ = self.entry(n)
        return self.drv.rom[at:at + size]

    def rate(self, n):
        return round(PACED / (self.entry(n)[2] or 16))


def parse(rom, a, limit=20000):
    """[(address, what, values)] in the order of the bytes, up to the end or the loop without end."""
    out, length = [], 0
    while len(out) < limit:
        b, at = rom[a], a
        a += 1
        if b >= 0x80:
            v, n = b & 0x3F, 1
            while rom[a] >= 0x80 and (rom[a] ^ b) < 0x40:
                v, a, n = v << 6 | rom[a] & 0x3F, a + 1, n + 1
            out.append((at, "length" if b >= 0xC0 else "sounds", (v, n)))
            if b >= 0xC0:
                length = v
        elif b < 0x60:
            out.append((at, "note", (length, heard(b, "fm"))))
        elif b > 0x72:
            out.append((at, "nothing", ()))
        else:
            v = tuple(rom[a:a + SIZES[b - 0x60]])
            a += len(v)
            out.append((at, "rest", (length,)) if b == 0x63 and length else (at, NAMES[b - 0x60], v))
            if b == 0x60:
                break
            if b == 0x65:
                depth = 0
                for r in reversed(out):
                    depth += (r[1] == "end repeat") - (r[1] == "repeat")
                    if not depth:
                        break
                if r[1] == "repeat" and r[2][0] == 0x7F:
                    break
            if b == 0x6F and v[1] & 0x80:
                break
    return out


def heard(n, kind):
    return (n // 12 << 4 | n % 12) if kind != "psg" else (max(n // 12 - 1, 0) << 4 | n % 12)


class Track:
    """One of the 16 logical channels, for the events."""

    def __init__(self, seq, i, letter, kind, at):
        self.seq, self.i, self.letter, self.kind, self.voice_no, self.start_of_note = seq, i, letter, kind, 0, at

    @property
    def level(self):
        return max(0, 19 - (self.seq.z[self.seq.CHANNELS + 32 * self.i + 0x1E] & 0x7F) // 6)

    @property
    def stopped(self):
        return not self.seq.z[self.seq.CHANNELS + 32 * self.i + 6] & 1


class Sequencer:
    # places in the Z80's memory (Earthworm Jim)
    PSG, FRAMES, TEMPO, CLOCK, SLOTS, BUFFERS = 0x0009, 0x0040, 0x08BE, 0x08C0, 0x0EAB, 0x1E80
    CHANGED, BEND, LOUD, HEAD = 0x0F75, 0x0F76, 0x15CF, 0x1421
    V_FM, V_DAC, V_CH3, V_PSG, V_PSG3, V_NOISE = 0x1791, 0x17AD, 0x17B4, 0x17BC, 0x17CA, 0x17D2
    PATCHES, VARS, CHANNELS = 0x1886, 0x1B22, 0x1B80
    FNUM, PERIOD = 0x1168, 0x1182
    silenced = 0x0D93                                   # here a stop switches the DAC off, not the end of a sample
    old = False
    POINTER = 2                                         # bytes of a channel's address in a sequence
    NOISE_ALONE = True                                  # only a noise at the pitch of the third tone channel takes that away

    def __init__(self, drv):
        self.drv, self.rom = drv, drv.rom
        self.z = bytearray(drv.rom[drv.at:drv.at + 0x2000].ljust(0x2000, b"\0"))
        for i in range(self.PATCHES, 0x2000):
            self.z[i] = 0
        self.out, self.events, self.t, self.queue = [], [], -1, []
        self.tracks, self.effects, self.by_channel = [], [], {}
        self.left = 0                                   # of a sample, in frames
        self.played, self.played_loop = [], []          # the bytes of each sample started, how many at its end repeat
        self.sample_ends = None                         # [(writes before it, events before it, 1 = a tick earlier, 2 = after the tick's work)]
        self.turns, self.done = None, 0                 # [(writes before it, time, (what, low byte of the clock))], if known
        self.ticked = None
        self.sent, self.ticks = 0, 0                    # writes and ticks so far
        self.odd, self.tempos = [], [0]                 # frames in which the game's clock does not fit; the last tempos

    def adopt(self, memory):
        """Go on from a running game: the 8 KB of the Z80."""
        self.z = bytearray(memory)
        self.first_buffer = bytes(memory[0x1F00:0x2000])
        self.tempos = [self.w(self.TEMPO)]
        if not self.z[self.V_DAC] & 0x80:
            self.left = 1

    # ---- memory and chips -----------------------------------------------------
    def w(self, a):
        return self.z[a] | self.z[a + 1] << 8

    def setw(self, a, v):
        self.z[a], self.z[a + 1] = v & 0xFF, v >> 8 & 0xFF

    def fm(self, reg, v):
        self.sent += 1
        self.out.append(("fm", reg, v & 0xFF))

    def reg(self, reg, ch, v):
        self.fm(reg + ch if ch < 3 else reg + ch - 4 | 0x100, v)

    def psg(self, v):
        self.sent += 1
        self.out.append(("psg", None, v & 0xFF))

    def event(self, i, what, *more):
        if i in self.by_channel:
            self.events.append((self.t, self.by_channel[i], what) + more)

    # ---- what the tools ask for -------------------------------------------------
    def start(self, n):
        song = self.drv.song(n)
        before = {i for i in range(16) if self.z[self.CHANNELS + 32 * i + 6] & 0x21}
        self.begin(n)
        new = [i for i in range(16) if i not in before][:len(song.tracks)]
        self.tracks = [Track(self, i, letter, song.kinds[letter], song.tracks[letter][0]) for i, letter in zip(new, song.tracks)]
        self.by_channel = {t.i: t for t in self.tracks}
        return []

    start_effect = start

    def call(self, number, d1=0):
        self.start(number)
        return []

    def playing(self):
        return any(not t.stopped for t in self.tracks)

    # ---- a frame ------------------------------------------------------------------
    def frame(self):
        self.t += 1
        self.out = []
        if self.sample_ends is None and self.left:
            self.left = max(self.left - 1, 0)
            if not self.left:
                self.sample_over()
        if self.turns is None:
            self.blank()
            while self.z[self.FRAMES] or self.z[self.CLOCK + 1]:
                self.round(bool(self.z[self.CLOCK + 1]))
        else:
            self.follow()
        out, self.out = self.out, []
        return out

    def follow(self):
        """The main loop in the order in which the game went through it. turns has the frames (each moves the clock) and the
        ticks: how many frames have come when a tick is due depends on how long the work before took."""
        z, turns = self.z, self.turns
        while True:
            self.ended(True)
            due = turns[self.done] if self.done < len(turns) else None
            if z[self.CLOCK + 1]:
                if due and due[2][0] == "frame":        # they came during the work before this tick
                    self.blank()
                    continue
                if not due or due[1] >= self.t + 1:
                    return
                self.done += 1
                self.round(True)
            elif z[self.FRAMES]:
                if due and due[2][0] == "frame" and (due[0] < self.sent or due[0] == self.sent and self.envelopes_write()):
                    self.blank()                        # the next frame came first: the work before took long
                else:
                    self.round(False)
            elif not due or due[1] >= self.t + 1:
                return
            elif due[2][0] == "tick":                   # the game's clock had a tick left, this one has not
                self.odd.append(self.t)
                self.done += 1
            else:
                self.blank()

    def caught(self):
        """Did a frame come between the envelopes and the look at the clock? Then a tick follows with nothing written."""
        next_two = [x[2][0] for x in self.turns[self.done:self.done + 2]]
        return next_two == ["frame", "tick"] and self.turns[self.done + 1][0] == self.sent and \
            self.w(self.CLOCK) + self.w(self.TEMPO) > 0xFF and self.envelopes_write()

    def envelopes_write(self):
        """Would this frame's step of the tone channels' envelopes write anything?"""
        z, out, sent = bytes(self.z), self.out, self.sent
        self.out = []
        self.psg_envelopes()
        wrote = bool(self.out)
        self.z[:], self.out, self.sent = z, out, sent
        return wrote

    def blank(self):
        """A frame has come: the clock of the music moves by the tempo."""
        tempo = self.w(self.TEMPO)
        if tempo != self.tempos[-1]:
            self.tempos.append(tempo)
        if self.turns is not None:
            low = self.turns[self.done][2][1]           # a tempo may have been set after this frame had been counted
            fits = [x for x in self.tempos[:-4:-1] if self.z[self.CLOCK] + x & 0xFF == low]
            if fits:
                tempo = fits[0]
            else:
                self.odd.append(self.t)
            self.done += 1
        self.setw(self.CLOCK, self.w(self.CLOCK) + tempo)
        self.z[self.FRAMES] = self.z[self.FRAMES] + 1 & 0xFF

    def round(self, tick):
        """Once through the main loop: bit 0 of ticks a frame (the clock of the effects), bit 1 a tick of the music."""
        ticks = 0
        if self.z[self.FRAMES]:
            self.z[self.FRAMES] -= 1
            self.psg_envelopes()
            ticks = 1
            if not tick and self.turns is not None and self.caught():
                self.blank()
                self.done += 1
                tick = True
        if tick:
            self.z[self.CLOCK + 1] -= 1
            self.ticks += 1
            ticks |= 2
        self.bends(ticks)
        for table, psg in ((self.V_FM, 0), (self.V_PSG, 1), (self.V_NOISE, 1)):
            self.ends(table, psg, ticks)
        for i in range(16):
            f = self.z[self.CHANNELS + 32 * i + 6]
            if f & 0x10 and ticks & (1 if f & 8 else 2):
                self.ended()
                self.channel(i)
        self.frequencies()

    def psg_envelopes(self):
        z = self.z
        for i in range(4):
            a, d = self.PSG + i, 0x80 + 0x20 * i
            c, z[a] = z[a], 0
            if c & 4:
                z[a + 4], z[a + 0x28], z[a + 0x18] = 0xFF, 1, 0
                if i == 3:
                    z[self.V_PSG3] &= ~0x20
            if c & 2 and z[a + 0x18]:
                z[a + 0x28], z[a + 0x18] = 1, 4
            if c & 1:
                z[a + 4] = 0xFF
                self.psg(z[a + 0x1C] | d)
                if i < 3:
                    self.psg(z[a + 0x20])
                z[a + 0x28], z[a + 0x18] = 1, 1
            phase, v = z[a + 0x18], z[a + 4]
            if phase in (1, 2, 4):
                z[a + 0x28] = 1
            if phase == 1:
                v, goal = v - z[a + 8], z[a + 0x24]
                z[a + 4] = v if v > 0 and v > goal else goal
                if z[a + 4] == goal and not (v > 0 and v > goal):
                    z[a + 0x18] = 2
            elif phase == 2:
                goal, step = z[a + 0x10], z[a + 0xC]
                if v < goal:
                    v += step
                    done = v >= goal
                elif v == goal:
                    done = True
                else:
                    v -= step
                    done = v < goal
                z[a + 4] = goal if done else v
                if done:
                    z[a + 0x18] = 3
            elif phase == 4:
                v += z[a + 0x14]
                if v > 0xFF:
                    z[a + 4], z[a + 0x18] = 0xFF, 0
                    if i == 3:
                        z[self.V_PSG3] &= ~0x20
                else:
                    z[a + 4] = v
        for i in range(4):
            if z[self.PSG + i + 0x28] & 1:
                z[self.PSG + i + 0x28] = 0
                self.psg(z[self.PSG + i + 4] >> 4 | 0x90 + 0x20 * i)

    def bends(self, ticks):
        z = self.z
        for s in range(self.SLOTS, self.SLOTS + 4):
            c = z[s]
            if c & 0xC0 or not ticks & (1 if c & 0x20 else 2):
                continue
            ch = self.BEND + (c & ~0x20)
            n = z[s + 0xD] - 1
            if n < 0:
                p = z[s + 5] | z[s + 9] << 8
                n = z[p] - 1
                if n < 0:
                    z[ch + 0x20] = z[ch + 0x30] = 0
                    z[s] = 0x40
                    self.touch(ch)
                    continue
                z[s + 0x11], z[s + 0x15] = z[p + 1], z[p + 2]
                p += 3
                z[s + 5], z[s + 9] = p & 0xFF, p >> 8
            z[s + 0xD] = n
            v = z[ch + 0x20] + z[s + 0x11]
            z[ch + 0x20] = v & 0xFF
            z[ch + 0x30] = z[ch + 0x30] + z[s + 0x15] + (v >> 8) & 0xFF
            self.touch(ch)

    def touch(self, at):
        self.z[self.CHANGED] = 1
        if not self.old:
            self.z[at + 0x40] = 1

    def envelope(self, i, n):
        """Envelope n of the pitch for channel i, if one of the four slots is free."""
        z, e = self.z, i
        s = next((s for s in range(self.SLOTS, self.SLOTS + 4) if z[s] == e), None)
        if s is None:
            s = next((s for s in range(self.SLOTS, self.SLOTS + 4) if z[s] & 0x40), None)
        if s is None:
            return
        z[s], z[s + 0xD] = e | (0x20 if z[self.CHANNELS + 32 * i + 6] & 8 and not self.old else 0), 0
        buf = z[s + 0x19]
        a = self.drv.entry(self.drv.envelopes, n & 0x7F)
        z[self.BUFFERS & 0xFF00 | buf:(self.BUFFERS & 0xFF00 | buf) + 32] = self.rom[a:a + 32]
        z[self.BEND + 0x20 + i], z[self.BEND + 0x30 + i] = self.rom[a], self.rom[a + 1]
        z[s + 5], z[s + 9] = buf + 2, self.BUFFERS >> 8

    def ends(self, v, psg, ticks):
        z = self.z
        while z[v] != 0xFF:
            a = z[v]
            if ticks & (1 if a & 8 else 2):
                if a & 0x40:
                    z[v + 6] = z[v + 6] - 1 & 0xFF
                    if not z[v + 6]:
                        z[v] = a & ~0x40
                elif a & 0x10:
                    self.setw(v + 4, self.w(v + 4) + 1)
                    if not self.w(v + 4):
                        z[v] &= ~0x18
                        if z[v] & 0x2F == 0x26:
                            self.end_loop()
                        else:
                            z[v] |= 0xC0
                            if psg:
                                z[self.PSG + (a & 7)] |= 2
                            else:
                                self.fm(0x28, a & 7)
            v += 7

    # ---- the rows of bytes ----------------------------------------------------------
    def channel(self, i):
        z, c = self.z, self.CHANNELS + 32 * i
        self.setw(c + 7, self.w(c + 7) + 1)
        if self.w(c + 7):
            return
        p = [z[c + 3] | z[c + 4] << 8 | z[c + 5] << 16]

        def byte():
            p[0] += 1
            return self.rom[p[0] - 1]

        def keep():
            z[c + 3], z[c + 4], z[c + 5] = p[0] & 0xFF, p[0] >> 8 & 0xFF, p[0] >> 16

        buf = self.PATCHES + 39 * i
        b = byte()
        while True:
            if b & 0x80:
                top, v = b & 0xC0, b & 0x3F
                b = byte()
                while b & 0xC0 == top:
                    v = v << 6 | b & 0x3F
                    b = byte()
                self.setw(c + (9 if top == 0xC0 else 0xB), -v & 0xFFFF)
                continue
            wait = True
            if i in self.by_channel and (b < 0x60 or b == 0x63 and self.w(c + 9)):
                self.by_channel[i].start_of_note = p[0] - 1
            if b < 0x60:
                t = self.by_channel.get(i)
                if not z[c + 6] & 2:
                    self.note(i, b)
                if t:
                    gate, length = -self.w(c + 0xB) & 0xFFFF, -self.w(c + 9) & 0xFFFF
                    t.voice_no = (b - 0x30) % 0x60 if z[buf] == 1 else z[c + 0xD]
                    self.event(i, "note", gate or length, heard(b, KINDS[z[buf] & 3]))
            elif b == 0x60:
                z[c + 6] = z[c + 0xB] = z[c + 0xC] = 0
                self.event(i, "end")
                return keep()
            elif b == 0x61:
                z[c + 0xD] = byte()
                a = self.drv.entry(self.drv.patches, z[c + 0xD])
                z[buf:buf + 39] = self.rom[a:a + 39]
            elif b == 0x62:
                z[c + 0x1D] = byte()
                if not z[c + 6] & 0x40:
                    self.envelope(i, z[c + 0x1D])
            elif b == 0x63:
                if self.w(c + 9):
                    self.event(i, "rest", -self.w(c + 9) & 0xFFFF)
            elif b == 0x64:
                s = next(s for s in range(c + 0x10, c + 0x20, 3) if not z[s])
                z[s] = byte()
                z[s + 1], z[s + 2] = p[0] & 0xFF, p[0] >> 8 & 0xFF
                wait = False
            elif b == 0x65:
                s = next(s for s in range(c + 0x19, c, -3) if z[s])
                wait, back = False, True
                if z[s] != 0x7F:
                    z[s] -= 1
                    back = z[s] > 0
                else:
                    self.event(i, "loop")
                if back:
                    here, to = p[0] & 0xFFFF, self.w(s + 1)
                    p[0] = (p[0] & ~0xFFFF | to) - (0x10000 if to >= here else 0)
            elif b == 0x66:
                z[c + 6] = z[c + 6] & ~0x40 | (0x40 if byte() else 0)
            elif b == 0x67:
                z[c + 6] = z[c + 6] & ~0x80 | (0x80 if byte() else 0)
            elif b == 0x68:
                self.setw(self.TEMPO, 0xDA * (byte() + 0x28 & 0xFF) * 2 >> 8)
            elif b == 0x69:
                v = byte()
                for o in range(self.CHANNELS, self.CHANNELS + 512, 32):
                    if z[o + 6] & 1 and z[o + 0xE] == z[c + 0xE] and z[o + 0xF] == v & 15:
                        z[o + 6] = z[o + 6] & ~2 | (0 if v & 0x10 else 2)
                        break
            elif b == 0x6A:
                z[c + 0x1C] = byte()
            elif b == 0x6B:
                n = byte()
                keep()
                self.begin(n)                           # may take this very channel, if the sequence has stopped itself
                p[0] = z[c + 3] | z[c + 4] << 8 | z[c + 5] << 16
            elif b == 0x6C:
                z[self.BEND + i], z[self.BEND + 0x10 + i] = byte(), byte()
                self.touch(self.BEND + i)
            elif b == 0x6D:
                z[c + 6] |= 8
            elif b == 0x6E:
                v = byte()
                if z[buf] == 1:
                    z[buf + 1] = v
                elif self.old:
                    return keep()                       # and its counter stands at 0: it waits 65,536 ticks
            elif b > 0x6E and self.old:
                wait = False
            elif b == 0x6F:
                v = byte() | byte() << 8
                p[0] += (v ^ 0x8000) - 0x8000
                wait = False
            elif b == 0x70:
                n = byte()
                z[self.VARS + n] = byte()
            elif b == 0x71:
                n, op, v = byte(), byte(), byte()
                x, step = z[self.VARS + n], byte()
                if {1: v == x, 2: v >= x, 3: v > x, 4: v <= x, 5: v < x}.get(op, v != x):
                    p[0] += step
                wait = False
            elif b == 0x72:
                op, v = byte(), byte()
                if op == 0:
                    self.stop(v)
                elif op in (1, 3):
                    self.hold(z[self.VARS] if op == 3 else v)
                elif op == 2:
                    for o in range(self.CHANNELS, self.CHANNELS + 512, 32):
                        if z[o + 6] & 0x21 == 1:
                            z[o + 6] |= 0x10
                elif op == 4:
                    z[self.LOUD] = v
                elif op == 5:
                    z[c + 0x1E] = v
            else:
                wait = False
            if wait and self.w(c + 9):
                z[c + 7], z[c + 8] = z[c + 9], z[c + 0xA]
                return keep()
            b = byte()

    def begin(self, n):
        z, d = self.z, self.drv
        at = d.entry(d.sequences, n)
        k, count = 0, self.rom[at]
        for i in range(16):
            c = self.CHANNELS + 32 * i
            if k == count:
                return
            if z[c + 6] & 0x21:
                continue
            a = d.channel(at, k)
            z[c + 6], z[c + 3], z[c + 4], z[c + 5] = 0x11, a & 0xFF, a >> 8 & 0xFF, a >> 16
            z[c + 0xE], z[c + 0xF] = n, k
            z[c + 7] = z[c + 8] = 0xFF
            for o in (0x10, 0x13, 0x16, 0x19, 0x1C, 0x1D, 0x1E):
                z[c + o] = 0
            for o in (0, 0x10, 0x20, 0x30) if not self.old else ():
                z[self.BEND + o + i] = 0
            k += 1

    def stop(self, n):
        for c in range(self.CHANNELS, self.CHANNELS + 512, 32):
            if self.z[c + 6] & 0x21 == 1 and n in (0xFF, self.z[c + 0xE]):
                self.z[c + 6] = self.z[c + 0xB] = self.z[c + 0xC] = 0
                self.event((c - self.CHANNELS) // 32, "end")
        self.tidy()

    def hold(self, n):
        for c in range(self.CHANNELS, self.CHANNELS + 512, 32):
            if self.z[c + 6] & 0x21 == 1 and n == self.z[c + 0xE]:
                self.z[c + 6] &= ~0x10
        self.tidy()

    def tidy(self):
        """Quiet every voice whose channel does not run."""
        z = self.z
        for v, psg in ((self.V_FM, 0), (self.V_PSG, 1), (self.V_NOISE, 1)):
            while z[v] != 0xFF:
                d = z[v]
                if not z[self.CHANNELS + 32 * z[v + 3] + 6] & 0x10:
                    z[v], z[v + 4], z[v + 5], z[v + 6] = d & 7 | 0x80, 0, 0, 0
                    if psg:
                        z[self.PSG + (d & 7)] = 4
                    elif d & 0x20:
                        self.left = 0
                        self.fm(0x2B, 0)
                    else:
                        for r in (0x40, 0x44, 0x48, 0x4C):
                            self.reg(r, d & 7, 0x7F)
                        self.fm(0x28, d & 7)
                v += 7
        for s in range(self.SLOTS, self.SLOTS + 4):
            if not z[s] & 0xC0 and not z[self.CHANNELS + 32 * (z[s] & 15) + 6] & 0x10:
                z[s] |= 0x40

    # ---- notes -------------------------------------------------------------------------
    def pitch(self, i, note, psg):
        z = self.z
        v = (z[self.BEND + i] | z[self.BEND + 0x10 + i] << 8) + (z[self.BEND + 0x20 + i] | z[self.BEND + 0x30 + i] << 8) & 0xFFFF
        frac, n = v & 0xFF, note + (v >> 8) & 0xFF
        if n >= 0x60:
            frac, n = (0, 0) if v & 0x8000 else (0xFF, 0x5F)
        octave, table = 0, self.PERIOD
        if psg:
            n -= 0x21
            if n < 0:
                n = frac = 0
        else:
            octave, n, table = n // 12, n % 12, self.FNUM
        a = self.w(table + 2 * n)
        step = (self.w(table + 2 * n + 2) - a & 0xFFFF) * frac & 0xFFFF
        step = (step >> 8) - (0x100 if step & 0x8000 else 0)
        return a + step & 0xFFFF | octave << 11

    def voice(self, v, i):
        """Where the note goes: the channel's last voice, the one silent for longest, or one that matters less."""
        z, c = self.z, self.CHANNELS + 32 * i
        low, short, busy, free = 0xFF, 0xFF, None, None
        while z[v] != 0xFF:
            a = z[v]
            if a & 0x20:
                pass
            elif not a & 0x80:
                if z[v + 1] < low:
                    low, busy = z[v + 1], v
            elif z[v + 3] == i and not z[c + 6] & 0x80:
                return v
            elif z[v + 6] < short:
                short, free = z[v + 6], v
            v += 7
        return free if free is not None else busy if busy is not None and low <= z[c + 0x1C] else None

    def only(self, v, i):
        return v if self.z[v] & 0x80 or self.z[v + 1] <= self.z[self.CHANNELS + 32 * i + 0x1C] else None

    def take(self, v, i, note):
        z, c = self.z, self.CHANNELS + 32 * i
        gate = self.w(c + 0xB)
        z[v] = z[v] & 7 | (0x10 if gate else 0) | (0 if self.old else z[c + 6] & 8)
        z[v + 1], z[v + 2], z[v + 3], z[v + 6] = z[c + 0x1C], note, i, 0xFE
        self.setw(v + 4, gate)
        if z[c + 6] & 0x40:
            self.envelope(i, z[c + 0x1D])
        return z[v] & 7

    def note(self, i, note):
        z, buf, c = self.z, self.PATCHES + 39 * i, self.CHANNELS + 32 * i
        loud = 0 if self.old else z[self.LOUD] + z[c + 0x1E] & 0xFF
        loud = 0x7F if loud & 0x80 else loud
        self.ended()
        kind = z[buf]
        if kind == 0:
            self.note_fm(i, note, z[buf:buf + 39], loud)
        elif kind == 1:
            self.note_sample(i, note, buf)
        elif kind in (2, 3):
            v = self.voice(self.V_PSG, i) if kind == 2 else self.only(self.V_NOISE, i)
            if v is None:
                return
            ch = self.take(v, i, note)
            f = self.pitch(i, note, 1)
            a = self.PSG + ch
            z[a + 0x1C], z[a + 0x20] = f & 15, f >> 4 & 0xFF
            if ch == 3:
                z[self.V_PSG3] &= ~0x20
                if z[buf + 1] & 3 == 3 or not self.NOISE_ALONE:     # noise at the pitch of the third channel, which it takes
                    self.psg(z[a + 0x1C] | 0xC0)
                    self.psg(z[a + 0x20])
                    z[self.V_PSG3], z[self.V_PSG3 + 2], z[self.V_PSG3 + 3] = 0xA2, note, i
                    z[self.PSG + 2] = 4
                z[a + 0x1C] = z[buf + 1]
            z[a + 8], z[a + 0x10], z[a + 0x24] = z[buf + 2], z[buf + 3] << 4 & 0xFF, z[buf + 4] << 4 & 0xFF
            z[a + 0xC], z[a + 0x14] = z[buf + 5], z[buf + 6]
            z[a] |= 1

    def note_fm(self, i, note, p, loud):
        z = self.z
        v = self.only(self.V_CH3, i) if p[2] & 0x40 else self.voice(self.V_FM, i)
        if v is None:
            return
        if not z[v] & 0x80:
            self.fm(0x28, z[v] & 7)
        ch = self.take(v, i, note)
        f = self.pitch(i, note, 0)
        if p[1] & 8 or self.old:
            self.fm(0x22, p[1])
        carriers, k = CARRIERS[p[3] & 7], 0
        for r, at in OLD_PATCH if self.old else PATCH:
            x = p[at & 0x7F] if at else 0
            if at & 0x80:
                if carriers >> k & 1 and not self.old:
                    x = 0x7F - x & 0xFF
                    x = 0x7F - (x - ((x << 1 & 0xFF) * loud >> 8)) & 0xFF
                k += 1
            self.reg(r, ch, x)
        if p[2] & 0x40:
            for r, at in zip((0xA6, 0xA2, 0xAC, 0xA8, 0xAD, 0xA9, 0xAE, 0xAA), range(0x1D, 0x25)):
                self.fm(r, p[at])
        else:
            self.reg(0xA4, ch, f >> 8)
            self.reg(0xA0, ch, f)
        self.fm(0x28, p[0x25] << 4 & 0xFF | ch)

    def note_sample(self, i, note, buf):
        z = self.z
        v = self.only(self.V_DAC, i)
        if v is None:
            return
        if not z[v] & 0xA0:
            self.fm(0x28, z[v] & 7)
        self.take(v, i, note)
        z[v] |= 0x20
        a = self.drv.samples_at + 12 * ((note - 0x30) % 0x60)
        h = bytearray(self.rom[a:a + 12])
        size = h[6] | h[7] << 8
        if not size:
            z[v] = 0xC6
            return
        if z[buf + 1] != 4:
            h[0] = h[0] & 0xF0 | z[buf + 1]
        z[self.HEAD] = h[0]
        n = -(h[0] & 15) & 0xFF
        for r, x in ((0x24, n >> 2 | 0xC0), (0x25, n & 3), (0x2B, 0x80), (0x1B6, 0xC0))[:3 if self.old else 4]:
            self.fm(r, x)
        at = self.drv.samples_at + int.from_bytes(h[1:4], "little") + int.from_bytes(h[4:6], "little")
        self.played.append(self.rom[at:at + size])
        self.played_loop.append((h[8] | h[9] << 8 or size) if h[0] & 0x10 else 0)
        # Timer A paces the samples: 53267 a second by the low digit, a little less when the Z80 is busy. They are
        # fetched in blocks of 128 as the block before is done, and the last fetch ends the sample at once: what is
        # left of the last whole block and the rest behind it are never heard. With bit 4 it repeats.
        heard = max((size - 1) // 128 - 1, 0) * 128 + 20
        self.size = (size if h[0] & 0x10 else heard) * (h[0] & 15 or 16) / PACED * 59.9227
        self.left = self.size + .6
        self.looping = bool(h[0] & 0x10)

    def ended(self, between=False):
        """The main loop, every channel and every note look whether a block of the sample is done; the last one ends it. Whether
        that is before or after the tick's countdown of silent voices decides who gets channel 6 later. between = no tick is being
        worked off; a 2 in sample_ends waits for that."""
        if self.sample_ends and self.ticked is None:
            self.ticked = [0]                           # ticks before each of the turns
            for x in self.turns:
                self.ticked.append(self.ticked[-1] + (x[2][0] == "tick"))
        while self.sample_ends and self.sent >= self.sample_ends[0][0] and \
                self.ticks >= self.ticked[self.sample_ends[0][1]] - (self.sample_ends[0][2] == 1) and \
                (between or self.sample_ends[0][2] != 2):
            self.sample_ends.pop(0)
            self.looping = False
            self.sample_over()

    def sample_over(self):
        if getattr(self, "looping", False):
            self.left = self.size
            return
        self.fm(0x2B, 0)
        self.z[self.V_DAC], self.z[self.V_DAC + 4], self.z[self.V_DAC + 5] = 0xC6, 0, 0

    def end_loop(self):
        if self.old:
            return
        if self.z[self.HEAD] & 0x30:                         # it stops when the block is done
            self.left = .01
        self.looping = False

    def frequencies(self):
        z = self.z
        if not z[self.CHANGED]:
            return
        z[self.CHANGED] = 0
        for v, psg in ((self.V_FM, 0), (self.V_PSG, 1)):
            while z[v] != 0xFF:
                i = z[v + 3]
                if z[self.BEND + 0x40 + i] & 1 or self.old:
                    f, ch = self.pitch(i, z[v + 2], psg), z[v] & 7
                    if psg:
                        self.psg(f & 15 | 0x80 | ch << 5)
                        self.psg(f >> 4)
                    else:
                        self.reg(0xA4, ch, f >> 8)
                        self.reg(0xA0, ch, f)
                v += 7
        if not self.old:
            z[self.BEND + 0x40:self.BEND + 0x50] = bytes(16)


class LaterSequencer(Sequencer):
    """A later version, in Aero the Acro-Bat 2, Ballz 3D and Dune: more than 128 sequences and patches. A flaw came with it:
    the test whether a noise needs the third tone channel reads the patch's kind, which is always 3 here, so every
    noise takes that channel away."""
    SLOTS, CHANGED, BEND, LOUD, HEAD = 0x0EAD, 0x0F77, 0x0F78, 0x15D1, 0x1423
    V_FM, V_DAC, V_CH3, V_PSG, V_PSG3, V_NOISE = 0x1795, 0x17B1, 0x17B8, 0x17C0, 0x17CE, 0x17D6
    PATCHES, FNUM, PERIOD = 0x188A, 0x116A, 0x1184
    silenced = 0x0D95
    NOISE_ALONE = False


class WideSequencer(LaterSequencer):
    """Later still, in Vectorman, Vectorman 2, Toy Story, Taz in Escape from Mars and Donald in Maui Mallard: the addresses
    of a sequence's channels have three bytes, so the sequences may take more than 64 KB."""
    TEMPO, CLOCK, SLOTS, CHANGED, BEND, LOUD, HEAD = 0x0885, 0x0887, 0x0E84, 0x0F4E, 0x0F4F, 0x15A8, 0x13FA
    V_FM, V_DAC, V_CH3, V_PSG, V_PSG3, V_NOISE = 0x176C, 0x1788, 0x178F, 0x1797, 0x17A5, 0x17AD
    PATCHES, FNUM, PERIOD = 0x1861, 0x1141, 0x115B
    silenced = 0x0D6C
    POINTER = 3


class OldSequencer(Sequencer):
    """An older version, in Kid Chameleon: one clock, no loudness, the pitch of every voice written again when one
    changes, a repeated sample that no note's end stops, no commands from 6F on."""
    TEMPO, CLOCK, SLOTS = 0x076A, 0x076C, 0x0B27
    CHANGED, BEND, HEAD = 0x0BD7, 0x0BD8, 0x101B
    V_FM, V_DAC, V_CH3, V_PSG, V_PSG3, V_NOISE = 0x158C, 0x15A8, 0x15AF, 0x15B7, 0x15C5, 0x15CD
    PATCHES, CHANNELS = 0x1681, 0x1A80
    FNUM, PERIOD = 0x0DBC, 0x0DD6
    silenced = None
    old = True

    def frame(self):
        """The main loop: work off the frames that came (each moves the clock), then a tick if the clock says so, else
        write changed pitches. How many frames one turn finds depends on the work before; turns = [(writes before it,
        time, "frame" or "tick")] is the order in which the game did it."""
        self.t += 1
        self.out = []
        if self.sample_ends is None and self.left:
            self.left = max(self.left - 1, 0)
            if not self.left:
                self.sample_over()
        z, turns = self.z, self.turns
        if turns is None:
            self.work("frame")
            while z[self.CLOCK + 1]:
                self.work("tick")
            self.frequencies()
        else:
            while True:
                self.ended()
                if not z[self.CLOCK + 1] and turns[self.done:self.done + 1] and turns[self.done][0] > self.sent or \
                        self.done >= len(turns):
                    self.frequencies()
                    self.ended()
                if self.done >= len(turns) or turns[self.done][1] >= self.t + 1:
                    break
                self.done += 1
                self.work(turns[self.done - 1][2][0])
        out, self.out = self.out, []
        return out

    def work(self, what):
        z = self.z
        if what == "frame":
            self.setw(self.CLOCK, self.w(self.CLOCK) + self.w(self.TEMPO))
            self.psg_envelopes()
            return
        if not z[self.CLOCK + 1]:
            self.odd.append(self.t)                     # the game's clock had a tick left, this one has not
            return
        z[self.CLOCK + 1] -= 1
        self.bends(2)
        for table, psg in ((self.V_FM, 0), (self.V_PSG, 1), (self.V_NOISE, 1)):
            self.ends(table, psg, 2)
        for i in range(16):
            if z[self.CHANNELS + 32 * i + 6] & 0x10:
                self.ended()
                self.channel(i)

    def ended(self):
        """Ends of samples: (writes before it, events before it, 1 = before that tick's countdown of silent voices)."""
        while self.sample_ends and self.sent >= self.sample_ends[0][0] and \
                self.done >= self.sample_ends[0][1] - (self.sample_ends[0][2] == 1):
            self.sample_ends.pop(0)
            self.looping = False
            self.sample_over()
