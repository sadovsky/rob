"""SMPS, the sound driver of Sega of Japan, in the form that runs on the Z80: songs, effects, a model of its sequencer.

Written from the program the Z80 runs in Phantasy Star III. The name and the meaning of the commands are long known
from the documents of the Sonic community; nothing was copied from them. smps.py is the form that runs on the 68000.

The driver keeps 18 channels of 48 bytes in the Z80's RAM: drums, six FM and three PSG channels of the music, six
channels of effects, two of a second kind of effect. The songs lie in one bank of the ROM, which the Z80 reads
through its window at 8000; the effects may lie in the driver itself. A table at the start of the bank gives the
places of: priorities, special effects, songs, effects, pitch shapes, volume shapes. A song is a list of channels; a
channel is a row of bytes:

    00-7F  length, in units of the channel's own multiplier; the last note plays again
    80     rest;  81-DF note (a length may follow; without one the last length counts)
    E0-FF  commands, see NAMES

Flicky's version has its own head table in the Z80's RAM, with the first songs, effects and shapes, and takes the
rest from the bank's (there is none in Flicky).

Two clocks: the YM2612's timer A moves the music and timer B the effects, or the vertical blank moves both.
Tempo: every N-th step all channels of the music wait one step more.
"""
import re

FM, PSG, DRUMS = "fm", "psg", "sample"                 # the drums have no pitch in a score, like samples elsewhere
LETTER = {0: "A", 1: "B", 2: "C", 4: "H", 5: "I", 6: "J", 0x80: "D", 0xA0: "E", 0xC0: "F", 0xE0: "F"}
NAMES = ("pan", "detune", "flag", "stop hard", "pan moves", "volume add both", "volume add", "tie", "gate", "lfo", "timers",
         "timers add", "volume add psg", "register", "register for all", "voice", "vibrato", "pitch shape by kind", "end", "noise",
         "pitch shape", "envelope", "jump", "repeat", "call", "return", "multiplier", "transpose", "slide", "raw pitch",
         "channel 3 pitches", "more")
SIZES = (1, 1, 1, 0, 5, 2, 1, 0, 1, 2, 3, 3, 1, 2, 2, None, 4, 2, 0, 1, 1, 1, 2, 4, 2, 0, 1, 1, 1, 1, 4, None)
START = re.compile(rb"\xf3\xf3\xed\x56\x18.\x00\x00\x3a\x00\x40\xcb\x7f\x20\xf9\xc9", re.S)
# places in the Z80's RAM
BANK, TABLES, TIMER_A, TIMER_B, MODE, OWN, NOW, ASKED = 0x1C00, 0x1C02, 0x1C04, 0x1C06, 0x1C07, 0x1C08, 0x1C09, 0x1C0A
FADE, FADE_LEFT, FADE_TIME, PAUSE, MUTED, CH3MODE, TEMPO_LEFT, TEMPO = 0x1C0D, 0x1C0E, 0x1C0F, 0x1C10, 0x1C11, 0x1C12, 0x1C13, 0x1C14
FLAG, PRIORITY, PART, VOICES = 0x1C16, 0x1C18, 0x1C19, 0x1C37
DRUM, MUSIC, TONE, SPECIAL, EFFECT, SIZE = 0x1C40, 0x1C70, 0x1D90, 0x1E20, 0x1E80, 0x30


def s8(v):
    return (v & 0xFF ^ 0x80) - 0x80


class Over(Exception):
    """This channel has nothing more to do in this step."""


class Driver:
    name = "SMPS Z80"
    on_z80 = True
    silenced, asks = None, True
    early = .05                                         # a pass is noted in the log just after it has set its timer
    opening = (0x25, 0x26)
    pace = None
    watch = PRIORITY                                    # and PART after it, which the driver writes before each pass

    @classmethod
    def find(cls, rom):
        m = START.search(rom)
        if not m:
            return None
        at = m.start()
        places = read_places(rom[at:at + 0x2000])
        return cls(rom, at, places) if places else None

    def __init__(self, rom, at, places):
        self.rom, self.at, self.places, self.parts = rom, at, places, parts(rom, at)
        self.tables, self.blocks = 0x8000, []
        if places["two heads"]:
            self.bank, self.tables, self.blocks = blocks(rom)
            self.parts = [(0, at)] + [(to, source) for to, _, source in self.blocks]
        else:
            self.bank = find_bank(self)
        t = self.place(self.tables)
        self.head = [self.word(t + 2 * i) for i in range(6)]
        self.songs_at, self.effects_at = self.place(self.head[2]), self.place(self.head[3])

    def word(self, a):
        return self.rom[a] | self.rom[a + 1] << 8

    def place(self, a):
        """The place in the ROM of a Z80 address."""
        if a & 0x8000:
            return self.bank + a - 0x8000
        to, source = max(p for p in self.parts if p[0] <= a)
        return source + a - to

    def image(self):
        """The driver as the game puts it into the Z80's RAM."""
        z = bytearray(0x2000)
        for to, source in self.parts:
            z[to:0x1C00] = self.rom[source:source + 0x1C00 - to].ljust(0x1C00 - to, b"\0")
        return z

    def count(self, table):
        """How many entries a table of addresses has: up to the first place that one of them names."""
        n, end = 0, min([p for p in map(self.place, self.head) if p > table] or [len(self.rom)])
        while table + 2 * n < end:
            a = self.word(table + 2 * n)
            if not a and self.blocks:                   # a number that is not used
                n += 1
                continue
            if not (a & 0x8000 or 0x0F00 < a < 0x1C00):
                break
            p = self.place(a)
            if p > table:
                end = min(end, p)
            n += 1
        return n

    def numbers(self):
        first, last = self.places["numbers"]
        out = [0x81 + i for i in range(min(self.count(self.songs_at), first - 0x81)) if self.word(self.songs_at + 2 * i)]
        for i in range(min(self.count(self.effects_at), last - first)):
            a = self.place(self.word(self.effects_at + 2 * i))
            channels = self.rom[a + 5:a + 5 + 6 * self.rom[a + 3]:6]
            if not channels or len(channels) > 6 or set(channels) - {2, 4, 5, 6, 0x80, 0xA0, 0xC0, 0xE0}:
                break                                   # not an effect any more
            out.append(first + i)
        return out

    def song(self, n):
        return Song(self, n)

    def inner(self):
        """[(from, to, place in the ROM)]: the part of the Z80's RAM that holds the effects."""
        if self.blocks:
            return self.blocks
        if self.head[3] & 0x8000:
            return []
        end = self.effects_at
        for n in self.numbers():
            if n >= self.places["numbers"][0]:
                s = self.song(n)
                end = max([end, s.at + 4] + [r[0] + 6 for c in s.tracks for r in s.parse(c)])
        to, source = max(p for p in self.parts if p[0] <= self.head[3])
        return [(self.head[3], min(to + end - source, 0x1C00), self.effects_at)]

    def parse(self, at, kind=None):
        return parse(self, at, kind)

    def sequencer(self):
        return Sequencer(self)

    def turn(self, reg, value, pc, before):
        """What a write to the watched word says about the driver's work, for songcheck.py."""
        if not reg:
            return None
        p = self.places
        return {p["effects"] + 2: "effects", p["music"]: "music", p["clear"]: "start", p["start"]: "start"}.get(pc)

    def spoiled(self, n):
        song, out = self.song(n), []
        for what, test in (("note", lambda r: r[1] == "note"), ("length", lambda r: r[1] == "length"),
                           ("voice", lambda r: r[1] == "voice" and r[2][0] < 0x80)):
            for letter in song.tracks:
                rows = [r for r in song.parse(letter) if test(r)]
                if rows:
                    a = rows[len(rows) // 2][0] + (what == "voice")
                    rom = bytearray(self.rom)
                    rom[a] += 1 if rom[a] not in (0xDF, 0x7F) else -1
                    out.append(("%s of channel %s at %06X" % (what, letter, a), bytes(rom)))
                    break
        return out


def parts(rom, at):
    """[(Z80 address, place in the ROM)]: the game may copy the driver and its effects in two pieces. Read from the
    pairs of addresses that the 68000 loads before the copy."""
    out = [(0, at)]
    lea = rb"[\x41\x43\x45\x47\x49\x4b\x4d\x4f]\xf9"
    for m in re.finditer(lea + rb"\x00\xa0([\x00-\x1b].)" + lea + rb"(\x00...)|" + lea + rb"(\x00[^\xa0]..)" + lea + rb"\x00\xa0([\x00-\x1b].)", rom, re.S):
        to, source = int.from_bytes(m.group(1) or m.group(4), "big"), int.from_bytes(m.group(2) or m.group(3), "big")
        if to and at < source < len(rom):
            out.append((to, source))
    return sorted(out)


def blocks(rom):
    """(bank, place of the head table, [(from, to, place in the ROM)]): a game that loads its songs and effects into
    the Z80's RAM. It has a list of (bytes, to, from) and then sets the driver's first variables."""
    m = re.search(rb"\x43\xf9(....)((?:\x61.){1,9})\x70\x08\x32\x3c\x1c\x00\x74\x01\x41\xfa(..)", rom, re.S)
    if not m:
        raise ValueError("SMPS on the Z80, but no list of its songs")
    a, v, out = int.from_bytes(m.group(1), "big"), m.start(3) + int.from_bytes(m.group(3), "big"), []
    for i in range(a, a + 3 * len(m.group(2)), 6):
        n, to, source = (int.from_bytes(rom[i + k:i + k + 2], "big") for k in (0, 2, 4))
        out.append((to, to + n + 1, (a & ~0xFFFF) + source))
    return (rom[v] << 1 | rom[v + 1] >> 7) << 15, rom[v + 2] | rom[v + 3] << 8, out


def read_places(z):
    """The places of the driver's own tables, from the instructions that use them. They move from game to game."""
    out = {}

    def find(name, pattern, group=1):
        m = re.search(pattern, z, re.S)
        if not m:
            raise ValueError(name)
        out[name] = int.from_bytes(m.group(group), "little") if group else m.start()
        return m
    try:
        find("psg", rb"\xdd\x86\x05\x21(..)\xf5\xef\xf1")
        find("fm", rb"\x83\x21(..)\xef\x08\xb4\x67")
        find("pans", rb"\xdd\x7e\x12\x21(..)\xef")
        find("song fm", rb"\x22\x33\x1c\x21(..)\x22\x35\x1c\x11\x40\x1c")
        find("song psg", rb"\x47\x21(..)\x22\x35\x1c\x11\x90\x1d")
        m = find("slots", rb"\x32\x32\x1c\xf5\x21(..)\xef\xe5\xdd\xe1\xf1\xf5\x21(..)\xef\xe5\xfd\xe1\xf1\x21(..)\xef\xc9")
        out["slots"] = tuple(int.from_bytes(m.group(i), "little") for i in (1, 2, 3))
        find("regs", rb"\x11(..)\xdd\x4e\x0a\x3e\xb4\xd7")
        m = find("drum heads", rb"\x3d\x21(..)\xef\x01\x06\x00\xed\xb0\xcd..\x21\x65\x1d")
        m = find("drum voices", rb"\x3a\x68\x1d\x21(..)\xef")
        find("drum fm", rb"\x11(..)\xeb\xed\xa0\xed\xa0\xed\xa0\x3d")
        find("drum psg", rb"\x11(..)\xeb\xed\xa0\xed\xa0\xed\xa0\xcb\x3f")
        find("drum tones", rb"\xcb\x3f\x3d\x21(..)\xef\x01\x06\x00")
        find("ch3", rb"\xd9\x21(..)\x87\x4f\x06\x00")
        find("effects", rb"\x3e\x01\x32\x19\x1c\xdd\x21\x80\x1e", 0)
        find("music", rb"\x32\x19\x1c\xdd\x21\x40\x1c\xdd\xcb\x00\x7e", 0)
        out["clear"] = find("clear", rb"\x01\x96\x03\x36\x00\xed\xb0", 0).start() + 5
        out["two heads"] = b"\xb8\x38\x09\x90\x21\x00\x80\xcd" in z       # the first numbers are in the RAM, the rest in the bank
        if out["two heads"]:
            out["start"] = find("start", rb"\xaf\x32\x19\x1c\xf1\xe5\xf7", 0).start() + 1
        else:
            out["start"] = find("start", rb"\x0e\x06\x32\x19\x1c\x08", 0).start() + 2
        m = find("numbers", rb"\xfe([\x82-\xdf])\xda..\xfe([\x83-\xdf])\xda..\xfe\xe0\xda")
        out["numbers"] = m.group(1)[0], m.group(2)[0]   # the first effect and the first special effect
        out["fade"] = find("fade", rb"\x3e\x28\x32\x0d\x1c\x3e(.)").group(1)[0]
        # where the versions differ, each seen in the code:
        out["clears"] = bool(re.search(rb"\xd6\xe0(?:\x21..\xef|\xf5)\xaf\x32\x18\x1c", z, re.S))      # a command ends the priority
        out["special clears"] = bool(re.search(rb"\x08\xaf\x32\x18\x1c\x3e\x80\x0e\x02", z))         # a special effect too
        out["urgent"] = b"\x1a\x32\x09\x1c\xaf\x21\x0a\x1c\x77\x23\x77\x23\x77\xc9" in z      # numbers that drop the others
        out["eighty"] = b"\xcb\x7f\xc8\xfe\x80\xc8" not in z                                      # 80 is looked up as well
        out["held"] = b"\xdd\xcb\x00\xf6\xe1\xc9" in z                                          # a pitch shape can hold
        out["no sign"] = b"\xdd\x7e\x18\xb7\xc8\x3d" in z                                       # volume shape 80 is not refused
        out["zero only"] = b"\xdd\x7e\x18\xb7\x28" in z                                         # after an effect: any shape
        out["timer steps"] = b"\x1a\xcb\x77\xc2" in z                                               # FF 08 exists
        out["bend fixed"] = bool(re.search(rb"\xd5\xfd\xe1\x20.\xfd\x7e\x01\xdd\x77\x25", z, re.S))
    except ValueError:
        return None
    return out


def find_bank(drv):
    """The bank of the songs: one whose first words lead to tables of addresses that lie in the bank themselves."""
    rom, best = drv.rom, (0, 0)
    for bank in range(0, len(rom) - 0x7FFF, 0x8000):
        h = [drv.word(bank + 2 * i) for i in range(6)]
        if not all(h[i] & 0x8000 for i in (0, 2, 4, 5)):
            continue
        t, n = bank + h[2] - 0x8000, 0
        while n < 0x2F and t + 2 * n + 1 < len(rom) and drv.word(t + 2 * n) & 0x8000:
            s = bank + drv.word(t + 2 * n) - 0x8000
            if s + 6 > len(rom) or rom[s + 2] > 7 or rom[s + 3] > 3 or not 0 < rom[s + 2] + rom[s + 3]:
                break
            n += 1
        best = max(best, (n, bank))
    if not best[0]:
        raise ValueError("SMPS on the Z80, but no bank with songs")
    return best[1]


ASK = re.compile(rb"(?:\x40\xe7\x00\x7c\x07\x00)?\x33\xfc\x01\x00\x00\xa1\x11\x00\x08\x39\x00\x00\x00\xa1\x11\x00\x66."
                 rb"(?:\x13\xfc..\x00\xa0\x1c.)?\x13([\xc0-\xc7])\x00\xa0\x1c\x0a\x33\xfc\x00\x00\x00\xa1\x11\x00", re.S)


# the same, into the first free one of the three places
ASK_FREE = re.compile(rb"\x61\x00..\x4a\x39\x00\xa0\x1c\x0a\x66\x08\x13([\xc0-\xc7])\x00\xa0\x1c\x0a", re.S)


def driver_file(rom):
    """How to start a sound, for songplay.py and soundmap.py: the 68000's routine that stops the Z80, puts the number
    into its RAM and lets it run again."""
    drv, m = Driver.find(rom), ASK.search(rom) or ASK_FREE.search(rom)
    if not drv or not m or m.group(1) != b"\xc0":
        return None                                     # the number has to be in D0
    n, first = drv.numbers(), drv.places["numbers"][0]
    ranges = [[k, "%X" % min(x), "%X" % max(x)] for k, x in (("song", [i for i in n if i < first]), ("effect", [i for i in n if i >= first])) if x]
    play = "%06X" % m.start()
    out = {"family": "SMPS Z80", "boot": 300, "stub": "FFE000", "stack": "FFFE00", "setup": [], "play": play, "stop": 0xE1,
           "frame": [], "calls": [play], "ranges": ranges}
    wait = re.search(rb"\x31\xf8([\x80-\xff].)([\x80-\xff].)\x4a\x78\2\x66\xfa\x4e\x75", rom, re.S)
    if drv.blocks and wait:                             # its routine ends by waiting this many frames
        out["poke"] = {"FF" + wait.group(1).hex().upper(): "0000"}
    return out


class Song:
    def __init__(self, drv, n):
        self.drv, self.n = drv, n
        first = drv.places["numbers"][0]
        rom, self.effect = drv.rom, n >= first
        self.at = at = drv.place(drv.word((drv.effects_at if self.effect else drv.songs_at) + 2 * (n - (first if self.effect else 0x81))))
        self.voices_at, self.tracks, self.kinds, self.flags = drv.place(drv.word(at)), {}, {}, {}
        rows = []
        if self.effect:
            self.mult, self.tempo = rom[at + 2], 0
            rows = [(rom[a + 1], a + 2, None, rom[a]) for a in range(at + 4, at + 4 + 6 * rom[at + 3], 6)]
        else:
            fm, psg, self.mult, self.tempo = rom[at + 2:at + 6]
            f, p = drv.at + drv.places["song fm"], drv.at + drv.places["song psg"]
            rows = [(rom[f + 2 * i + 1], at + 6 + 4 * i, DRUMS if i == 0 else None, rom[f + 2 * i]) for i in range(fm)]
            rows += [(rom[p + 2 * i + 1], at + 6 + 4 * fm + 6 * i, None, rom[p + 2 * i]) for i in range(psg)]
        for ch, a, kind, flags in rows:
            letter = "K" if kind else LETTER.get(ch, "?")
            start = drv.place(drv.word(a))
            back = [r[2][0] for r in parse(drv, start, mode=self.mode(flags)) if r[1] == "jump" and r[2][0] <= r[0]]
            self.tracks[letter] = (start, back[-1] if back else 0)
            self.kinds[letter], self.flags[letter] = kind or (PSG if ch & 0x80 else FM), flags

    @staticmethod
    def mode(flags):
        return {"slide": flags & 0x20, "raw": flags & 8}

    def voice(self, v):
        return self.drv.rom[self.voices_at + 25 * v:self.voices_at + 25 * v + 25]

    def is_effect(self):
        return self.effect

    def effect_kind(self):
        return next(iter(self.kinds.values()))

    def parse(self, letter):
        return parse(self.drv, self.tracks[letter][0], self.kinds[letter], mode=self.mode(self.flags[letter]))


def parse(drv, a, kind=None, limit=20000, depth=0, mode=None):
    """[(address, what, values)] in the order of the bytes, called parts where they are called. Jump, call: the target."""
    rom, out = drv.rom, []
    mode = {} if mode is None else mode                 # bent notes and plain pitches have more bytes
    while len(out) < limit and a < len(rom) - 8:
        b, at = rom[a], a
        a += 1
        if b < 0xE0 and mode.get("raw"):
            n = 3 if mode.get("slide") else 2
            out.append((at, "pitch", tuple(rom[at:at + n + 1])))
            a = at + n + 1
        elif b < 0x80:
            out.append((at, "length", (b,)))
        elif mode.get("slide") and b < 0xE0:
            n = b - 0x81
            out.append((at, "note", (rom[a], n // 12 + (2 if kind == PSG else 0) << 4 | n % 12)) if n >= 0 else (at, "rest", (0,)))
            out.append((a + 1, "length", (rom[a + 1],)))
            a += 2
        elif b == 0x80:
            out.append((at, "rest", (0,)))
        elif b < 0xE0:
            n = b - 0x81
            out.append((at, "note", (0, n // 12 + (2 if kind == PSG else 0) << 4 | n % 12)))
        else:
            n = getattr(drv, "sizes", {}).get(b, SIZES[b - 0xE0])      # another version may have shorter ones
            if b == 0xEF:
                n = 2 if rom[a] & 0x80 else 1
            elif b == 0xFF:
                n = {4: 4 + rom[a + 3], 6: 5, 7: 3}.get(rom[a], 2)
            v = tuple(rom[a:a + n])
            a += n
            if b in (0xF6, 0xF8):
                v = (drv.place(v[0] | v[1] << 8),)
            elif b == 0xF7:
                v = v[:2] + (drv.place(v[2] | v[3] << 8),)
            out.append((at, NAMES[b - 0xE0], v))
            if b in (0xFC, 0xFD):
                mode["slide" if b == 0xFC else "raw"] = v[0] == 1
            if b == 0xF8 and depth < 4:
                out += parse(drv, v[0], kind, limit, depth + 1, mode)
            elif b == 0xF6 and v[0] > at and depth < 50:
                a = v[0]
            elif b in (0xF2, 0xE3, 0xF6, 0xF9):
                break
    return out


class Track:
    """One of the 18 places for a channel, for the events."""

    def __init__(self, seq, at):
        self.seq, self.at_ram, self.start_of_note, self.heard = seq, at, 0, 0

    def get(self, i):
        return self.seq.z[self.at_ram + i]

    @property
    def letter(self):
        return "K" if self.at_ram == DRUM else LETTER.get(self.get(1), "?")

    @property
    def kind(self):
        return DRUMS if self.at_ram == DRUM else PSG if self.get(1) & 0x80 else FM

    @property
    def voice_no(self):
        return self.get(8)

    @property
    def level(self):
        """For scores: how loud, as the other families count it."""
        v = self.get(6)
        return max(0, 15 - v) if self.kind == PSG else max(0, 19 - (v & 0x7F) // 4)

    @property
    def stopped(self):
        return not self.get(0) & 0x80


class Sequencer:
    """The driver's RAM and what the driver does with it. ix, iy, hl are the addresses the Z80 has in those registers;
    iy matters, because one routine uses it without setting it."""

    def __init__(self, drv):
        self.drv, self.rom, self.p = drv, drv.rom, drv.places
        self.z = drv.image()
        self.setw(TABLES, drv.tables)
        self.z[OWN] = 0x20
        self.z[MODE] = 0x80
        self.setw(TIMER_A, 0xB4)
        self.z[TIMER_B] = 0xCB
        self.out, self.events, self.t, self.odd = [], [], -1, []
        self.all = {DRUM + SIZE * i: Track(self, DRUM + SIZE * i) for i in range(18)}
        self.first_buffer, self.played, self.played_loop = bytes(256), [], []
        self.sample_ends = self.turns = None
        self.done, self.ready, self.iy, self.clocks = 0, False, 0, [0., 0.]

    def adopt(self, memory):
        """Go on from a running game: the 8 KB of the Z80."""
        self.z = bytearray(memory)
        for a, b, source in self.drv.inner():           # effects in the driver itself: as the ROM has them
            self.z[a:b] = self.rom[source:source + b - a]
        bank = (memory[BANK] << 1 | memory[BANK + 1] >> 7) << 15
        if bank != self.drv.bank:
            self.odd.append(0)


    @property
    def tracks(self):
        return [self.all[DRUM + SIZE * i] for i in range(10) if self.music(DRUM + SIZE * i)]

    @property
    def effects(self):
        return [t for a, t in self.all.items() if a >= SPECIAL and (not t.stopped or self.z[a + 3])]

    def music(self, a):
        """Does this channel read a song, not one of the small sounds of the drums? They lie in the driver itself."""
        at = self.w(a + 3)
        return at & 0x8000 or any(lo <= at < hi for lo, hi, _ in self.drv.blocks)

    def playing(self):
        return any(not t.stopped for t in self.all.values())

    # ---- memory and chips -----------------------------------------------------
    def rd(self, a):
        a &= 0xFFFF
        return self.rom[self.drv.bank + a - 0x8000] if a & 0x8000 else self.z[a & 0x1FFF]

    def rdw(self, a):
        return self.rd(a) | self.rd(a + 1) << 8

    def w(self, a):
        return self.z[a] | self.z[a + 1] << 8

    def setw(self, a, v):
        self.z[a], self.z[a + 1] = v & 0xFF, v >> 8 & 0xFF

    def fm(self, reg, v):
        self.out.append(("fm", reg, v & 0xFF))

    def psg(self, v):
        self.out.append(("psg", None, v & 0xFF))

    def reg(self, reg, v):
        """A register of this channel, unless an effect has it. What the routine leaves in the accumulator."""
        ix, z = self.ix, self.z
        if z[ix + 1] & 0x80 or z[ix] & 4:
            return reg
        ch = z[ix + 1]
        self.fm(reg + ch - 4 & 0xFF | 0x100 if ch & 4 else reg + ch & 0xFF, v)
        return v & 0xFF

    def event(self, what, *more):
        """For scores. The small sounds the drums are made of are left out."""
        if not self.z[PART] and not self.music(self.ix):
            return
        self.events.append((self.t, self.all[self.ix], what) + more)

    def table(self, offset, n=None):
        """Entry n of the table whose address lies at this offset of the head."""
        t = self.rdw(self.w(TABLES) + offset)
        if n is not None and self.p["two heads"]:
            own = {4: 8, 6: self.z[OWN], 8: 0x80, 0xA: 0x80}.get(offset, 0x100)
            if n >= own:
                t, n = self.rdw(0x8000 + offset), n - own
        return t if n is None else self.rdw(t + 2 * n)

    # ---- from outside --------------------------------------------------------------
    def start(self, n):
        self.z[ASKED] = n
        if self.turns is None:
            self.take()
            self.command()
        for a, t in self.all.items():
            t.start_of_note = 0
        return []

    start_effect = start

    def call(self, number, d1=0):
        return self.start(number)

    def take(self):
        z = self.z
        for a in (ASKED, ASKED + 1, ASKED + 2):
            n = z[a]
            if n & 0x80 and (n != 0x80 or self.p["eighty"]):
                p = self.rd(self.table(0) + (n - 0x81 & 0xFF))
                if p & 0x80 and self.p["urgent"]:       # taken at once, and the others are forgotten
                    z[NOW] = n
                    z[ASKED:ASKED + 3] = bytes(3)
                    return
                if z[PRIORITY] <= p:
                    z[NOW], z[PRIORITY] = n, p
                z[a] = 0

    # ---- a frame ------------------------------------------------------------------
    def frame(self):
        """turns = [(writes before it, time, "start", "effects" or "music")]: the order in which the game worked. Without
        it, both clocks are counted."""
        self.t += 1
        self.out = []
        if self.turns is None:
            for i, (length, what) in enumerate((((1024 - (self.w(TIMER_A) & 0x3FF)) * 1008, "music"), ((256 - self.z[TIMER_B]) * 16128, "effects"))):
                if self.z[MODE] & 0x80:
                    self.clocks[i] += 262 * 3420
                    while self.clocks[i] >= length:
                        self.clocks[i] -= length
                        self.turn(what, what)
                else:
                    self.turn("effects" if not i else "music", "effects")
        else:
            while self.done < len(self.turns) and self.turns[self.done][1] < self.t + 1:
                what = self.turns[self.done][2]
                self.done += 1
                self.turn(what, next((x[2] for x in self.turns[self.done - 1:] if x[2] != "start"), "music"))
        out, self.out = self.out, []
        return out

    def turn(self, what, part):
        """part: which of the two passes this belongs to, or comes next."""
        z = self.z
        mode = z[MODE]
        if not self.ready and (mode & 0x80 or part == "effects"):
            if mode & 0x80 and part == "music":
                t = self.w(TIMER_A)
                self.fm(0x25, t & 3)
                self.fm(0x24, t >> 2)
                self.fm(0x27, 0x1F | z[CH3MODE])
            elif mode:
                self.fm(0x26, z[TIMER_B])
                self.fm(0x27, 0x2F | z[CH3MODE])
            if part == "music" or not mode & 0x80:
                self.tempo_step()
                self.fade_step()
        if what == "start":
            self.ready = True
            self.take()
            self.command()
            return
        self.ready = False
        if what == "effects":
            z[PART] = 1
            self.run(EFFECT, 6)
            z[PART] = 0x80
            self.run(SPECIAL, 2)
        else:
            z[PART] = 0
            self.run(DRUM, 10)

    def run(self, at, n):
        for self.ix in range(at, at + SIZE * n, SIZE):
            if self.z[self.ix] & 0x80:
                try:
                    if self.ix == DRUM:
                        self.drums()
                    elif self.z[self.ix + 1] & 0x80:
                        self.step_psg()
                    else:
                        self.step_fm()
                except Over:
                    pass

    def tempo_step(self):
        z = self.z
        if z[TEMPO_LEFT]:
            z[TEMPO_LEFT] -= 1
            if not z[TEMPO_LEFT]:
                z[TEMPO_LEFT] = z[TEMPO]
                for i in range(10):
                    a = DRUM + 0xB + SIZE * i
                    z[a] = z[a] + 1 & 0xFF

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
            z[self.ix + 6] = z[self.ix + 6] + 1 & 0xFF
            if z[self.ix + 6] & 0x80:
                z[self.ix + 6] -= 1
            elif z[self.ix] & 0x80 and not z[self.ix] & 4:
                self.levels()

    def fade_start(self):
        for a in (DRUM, MUSIC + 5 * SIZE, TONE + 2 * SIZE, TONE, TONE + SIZE):
            self.z[a] = 0
        self.quiet_psg()

    def quiet_psg(self):
        for v in (0x9F, 0xBF, 0xDF, 0xFF):
            self.psg(v)
        self.z[NOW] = 0x80

    def stop(self):
        z = self.z
        z[NOW:NOW + 0x397] = bytes(0x397)
        ix = self.ix if hasattr(self, "ix") else DRUM
        for i in range(6):                              # the table of channels stands in for a channel
            self.ix = self.p["song fm"] + 2 * i
            self.silence_voice()
            self.egs_off()
        self.ix = ix
        z[FADE] = 0
        self.quiet_psg()
        self.ch3_normal()

    def ch3_normal(self):
        self.ch3_mode(0xF)
        self.z[NOW] = 0x80

    def ch3_mode(self, v):
        self.z[CH3MODE] = v
        self.fm(0x27, v)

    def silence_voice(self):
        for i in range(4):
            self.reg(0x80 + 4 * i, 0xFF)
        for i in range(4):
            self.reg(0x40 + 4 * i, 0x7F)
        self.fm(0x28, self.z[self.ix + 1])

    def egs_off(self):
        for i in range(4):
            self.reg(0x90 + 4 * i, 0)

    # ---- numbers ---------------------------------------------------------------
    def command(self):
        z, n = self.z, self.z[NOW]
        first, last = self.p["numbers"]
        if not n & 0x80 or n >= 0xF9:
            self.stop()
        elif n < first:
            if n > 0x80:
                self.start_song(n - 0x81)
        elif n < last:
            z[PRIORITY + 1] = 0
            self.start_sound(6, n - first, 0)
        elif n < 0xE0:
            if self.p["special clears"]:
                z[PRIORITY] = 0
            self.start_sound(2, n - last, 0x80)
        else:
            if self.p["clears"]:
                z[PRIORITY] = 0
            if n == 0xE0:
                z[FADE], z[FADE_TIME], z[FADE_LEFT] = 0x28, self.p["fade"], self.p["fade"]
                self.fade_start()
            elif n == 0xE2:
                self.quiet_psg()
            elif n == 0xE3:
                z[PART] = 0x80
                for self.ix in (SPECIAL, SPECIAL + SIZE):
                    if z[self.ix] & 0x80:
                        try:
                            self.end(self.w(self.ix + 3))
                        except Over:
                            pass
            else:
                self.stop()

    def blank(self, at, first):
        """The rest of a channel's 48 bytes at its start, from byte `first` on."""
        z = self.z
        z[at + first:at + SIZE] = bytes(SIZE - first)
        z[at + 9], z[at + 10], z[at + 11] = 0x30, 0xC0, 1

    def start_song(self, n):
        self.stop()
        z, h = self.z, self.table(4, n)
        self.setw(VOICES, self.rdw(h))
        self.iy = h
        fm, psg, mult = self.rd(h + 2), self.rd(h + 3), self.rd(h + 4)
        z[TEMPO_LEFT] = z[TEMPO] = self.rd(h + 5)
        h += 6
        for base, home, count, size in (("song fm", DRUM, fm, 4), ("song psg", TONE, psg, 6)):
            for i in range(count):
                at = home + SIZE * i
                z[at], z[at + 1], z[at + 2] = z[self.p[base] + 2 * i], z[self.p[base] + 2 * i + 1], mult
                for k in range(size):
                    z[at + 3 + k] = self.rd(h + k)
                self.blank(at, 3 + size)
                h += size
        z[NOW] = 0x80

    def slots(self, ch):
        """(channel of effects, of special effects, of the music) for a channel of the chips. A tone channel is
        silenced on the way."""
        if ch & 0x80:
            self.psg_off()
            self.psg(0xFF)
            i = (ch >> 5) + 1
        else:
            i = ch - 2
        i &= 0xFF
        return tuple(self.w(t + 2 * i) for t in self.p["slots"])

    def start_sound(self, table, n, part):
        z = self.z
        z[PART] = part
        h = self.table(table, n)
        voices, mult = self.rdw(h), self.rd(h + 2)
        self.iy = h
        a = h + 4
        for _ in range(self.rd(h + 3)):
            # the routine that silences a tone channel looks at the channel the program had last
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
            if part:
                self.ix = self.iy
            self.setw(self.ix + 0x2A, voices)
            self.key_off()
            self.egs_off()
        z[NOW] = 0x80

    # ---- a channel -------------------------------------------------------------
    def count(self):
        a = self.ix + 0xB
        self.z[a] = self.z[a] - 1 & 0xFF
        return not self.z[a]

    def step_fm(self):
        z, ix = self.z, self.ix
        if self.count():
            self.read()
            if z[ix] & 0x10:
                return
            self.vibrato_start()
            f = self.pitch()
            f = self.bend(f)
            self.frequency(f)
            if self.w(ix + 0xD) and not z[ix] & 6:
                self.fm(0x28, z[ix + 1] | 0xF0)
            return
        self.pan_step()
        if z[ix] & 0x10:
            return
        self.fm_envelope()
        if z[ix + 0x1E]:
            z[ix + 0x1E] -= 1
            if not z[ix + 0x1E]:
                self.gate_over()
                return
        f = self.pitch()
        if z[ix] & 0x40:
            return
        self.frequency(self.bend(f))

    def step_psg(self):
        z, ix = self.z, self.ix
        if self.count():
            self.read()
            if z[ix] & 0x10:
                return
            self.vibrato_start()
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
        c = 0
        if z[ix + 8]:
            c = self.shape(self.table(0xA, z[ix + 8] - 1))
            if c is None:
                return
        if z[ix] & 0x10:
            return
        v = z[ix + 6] + c & 0xFF
        v = (0xF if v & 0x10 else v) | z[ix + 1]
        self.psg(v + (0x30 if z[ix] & 1 else 0x10))

    def shape(self, at):
        """The next value of a volume shape, or None: the note is over."""
        z, ix = self.z, self.ix
        while True:
            v = self.rd(at + z[ix + 0x17])
            if not v & 0x80:
                z[ix + 0x17] = z[ix + 0x17] + 1 & 0xFF
                return v
            if v == 0x83:
                self.rest()
                return None
            if v == 0x81:
                z[ix] |= 0x10
                return None
            z[ix + 0x17] = 0 if v == 0x80 else self.rd(at + z[ix + 0x17] + 1)

    def fm_envelope(self):
        z, ix = self.z, self.ix
        if not z[ix + 0x18] or z[ix + 0x18] & 0x80 and not self.p["no sign"]:
            return
        v = self.shape(self.table(0xA, z[ix + 0x18] - 1))
        if v is None:
            return
        levels = self.w(ix + 0x1C)
        for i in range(4):
            if z[ix + 0x19] >> i & 1:
                self.reg(self.level_reg(i), v + self.rd(levels + i) & 0x7F)

    def level_reg(self, i):
        return self.z[self.p["regs"] + 21 + i]

    def rest(self):
        self.z[self.ix] |= 0x10
        if not self.z[self.ix] & 4:
            self.psg_off()

    def psg_off(self):
        """For a tone channel; the routine looks at the channel in ix, whatever that is."""
        ix = getattr(self, "ix", 0)
        v = 0x1F + self.z[ix + 1] & 0xFF
        if v & 0x80:
            self.psg(v)
            if self.z[ix] & 1:
                self.psg(0xFF)

    def key_off(self):
        if not self.z[self.ix] & 6:
            self.key_off_now()

    def key_off_now(self):
        if not self.z[self.ix + 1] & 0x80:
            self.fm(0x28, self.z[self.ix + 1])

    def gate_over(self):
        self.key_off_now()

    # ---- pitch --------------------------------------------------------------------
    def pitch(self):
        """The note's pitch with the channel's detune. A slide keeps it; near the end of an octave the FM pitch goes on
        in the next one."""
        z, ix = self.z, self.ix
        f = self.w(ix + 0xD) + s8(z[ix + 0x10]) & 0xFFFF
        if not z[ix + 1] & 0x80:
            low = f & 0x7FF
            if low <= 0x283:
                f = f + 0xFA85 & 0xFFFF
            elif low > 0x508:
                f = f + 0x57C & 0xFFFF
        if z[ix] & 0x20:
            self.setw(ix + 0xD, f)
        return f

    def vibrato_start(self):
        z, ix = self.z, self.ix
        if z[ix + 7] & 0x80 and not z[ix] & 2:
            at = self.w(ix + 0x20)
            z[ix + 0x24], z[ix + 0x25], z[ix + 0x26], z[ix + 0x27] = (self.rd(at), self.rd(at + 1), self.rd(at + 2), self.rd(at + 3) >> 1)
            self.setw(ix + 0x22, 0)

    def bend(self, f):
        z, ix = self.z, self.ix
        kind = z[ix + 7]
        if not kind:
            return f
        if kind == 0x80:
            z[ix + 0x24] = z[ix + 0x24] - 1 & 0xFF
            if z[ix + 0x24]:
                return f
            z[ix + 0x24] = 1
            bent = self.w(ix + 0x22)
            z[ix + 0x25] = z[ix + 0x25] - 1 & 0xFF
            if not z[ix + 0x25] or self.p["bend fixed"]:
                self.iy = self.w(ix + 0x20)
            if not z[ix + 0x25]:
                z[ix + 0x25] = self.rd(self.iy + 1)
                bent = bent + s8(z[ix + 0x26]) & 0xFFFF
                self.setw(ix + 0x22, bent)
            z[ix + 0x27] = z[ix + 0x27] - 1 & 0xFF
            if not z[ix + 0x27]:
                z[ix + 0x27] = self.rd(self.iy + 3)     # a flaw in the older code: iy is only set if the count above ran out
                z[ix + 0x26] = -z[ix + 0x26] & 0xFF
            return f + bent & 0xFFFF
        at = self.table(8, kind - 1)
        while True:
            v = self.rd(at + z[ix + 0x25])
            if v < 0x80 or v > 0x84:
                z[ix + 0x25] = z[ix + 0x25] + 1 & 0xFF
                return f + s8(v) * ((z[ix + 0x22] + 1 & 0xFF) or 256) & 0xFFFF
            if v == 0x80:
                z[ix + 0x25] = 0
            elif v == 0x82:
                z[ix + 0x25] = self.rd(at + z[ix + 0x25] + 1)
            elif v == 0x84:
                z[ix + 0x22] = z[ix + 0x22] + self.rd(at + z[ix + 0x25] + 1) & 0xFF
                z[ix + 0x25] = z[ix + 0x25] + 2 & 0xFF
            else:                                       # held: nothing more is written
                if self.p["held"]:
                    z[ix] |= 0x40
                raise Over

    def own_pitches(self):
        return {0: 0x1C2A, 0x80: 0x1C22}.get(self.z[PART], 0x1C1A)

    def frequency(self, f):
        z, ix = self.z, self.ix
        if z[ix] & 4:
            return
        if z[ix] & 1 and z[ix + 1] == 2:                # four pitches for the operators of channel 3
            at = self.own_pitches()
            for i, r in enumerate((0xAD, 0xAE, 0xAC, 0xA6)):
                v = self.w(ix + 0xD) + self.w(at + 2 * i) & 0xFFFF
                self.fm(r, v >> 8)
                self.fm(r - 4, v)
            return
        self.reg(0xA4, f >> 8)
        self.reg(0xA0, f)

    # ---- the row of bytes -------------------------------------------------------------
    def read(self):
        z, ix = self.z, self.ix
        de = self.w(ix + 3)
        z[ix] &= ~0x12
        tied = False
        while True:
            self.all[ix].start_of_note = self.drv.place(de)
            b = self.rd(de)
            de += 1
            if b < 0xE0:
                break
            de = self.more(b, de) + 1
            tied = b == 0xE7 or tied and b != 0xE7
        self.key_off()
        self.pan_note()
        if z[ix] & 8:                                   # the pitch itself, two bytes
            f = b << 8 | self.rd(de)
            de += 1
            if f:
                f = f + s8(z[ix + 5]) & 0xFFFF
            self.setw(ix + 0xD, f)
            if z[ix] & 0x20:
                z[ix + 0x10] = self.rd(de)
                de += 1
            b = self.rd(de)
            self.length(b)
            de += 1
        elif b < 0x80:
            self.length(b)
        else:
            if b == 0x80:
                self.rest()
            else:
                self.setw(ix + 0xD, self.note_pitch(b - 0x81))
                n = b - 0x81 + z[ix + 5] & 0xFF         # the chip has eight octaves, higher ones begin again
                self.all[ix].heard = (n // 12 + 2 if z[ix + 1] & 0x80 else n // 12 & 7) << 4 | n % 12
            if z[ix] & 0x20:
                z[ix + 0x10] = self.rd(de)
                self.length(self.rd(de + 1))
                de += 2
            elif self.rd(de) < 0x80:
                self.length(self.rd(de))
                de += 1
        self.note_ready(de)
        if z[ix] & 0x10:
            self.event("rest")
        else:
            self.event("tie" if tied else "note", z[ix + 0xC], self.all[ix].heard)

    def note_pitch(self, n):
        n = n + self.z[self.ix + 5] & 0xFF
        if self.z[self.ix + 1] & 0x80:
            return self.w(self.p["psg"] + 2 * n)
        return self.w(self.p["fm"] + 2 * (n % 12)) | (n // 12 * 8 & 0xFF) << 8

    def length(self, b):
        self.z[self.ix + 0xC] = b * self.z[self.ix + 2] & 0xFF

    def note_ready(self, de):
        z, ix = self.z, self.ix
        self.setw(ix + 3, de)
        z[ix + 0xB] = z[ix + 0xC]
        if not z[ix] & 2:
            z[ix + 0x25] = z[ix + 0x22] = z[ix + 0x17] = 0
            z[ix + 0x1E] = z[ix + 0x1F]

    # ---- moving pan -----------------------------------------------------------------
    def pan_note(self):
        z, ix = self.z, self.ix
        if not z[ix + 0x11] or z[ix + 0x11] > 0x80:
            return
        if z[ix + 0x11] == 1:
            if not z[ix] & 2:
                self.pan_move()
            return
        z[ix + 0x13] = 0
        self.pan_step()

    def pan_step(self):
        if not self.z[self.ix + 0x11] - 2 & 0x80:
            self.pan_move()

    def pan_move(self):
        z, ix = self.z, self.ix
        z[ix + 0x16] = z[ix + 0x16] - 1 & 0xFF
        if z[ix + 0x16]:
            return
        z[ix + 0x16] = z[ix + 0x15]
        at, e = self.w(self.p["pans"] + 2 * z[ix + 0x12]), z[ix + 0x13]
        z[ix + 0x13] = e + 1 & 0xFF
        if z[ix + 0x14] - 1 & 0xFF == e:
            z[ix + 0x13] = e if z[ix + 0x11] == 2 else 0
        self.pan(0x3F, self.z[at + e])

    def pan(self, keep, v):
        ix = self.ix
        self.z[ix + 10] = self.z[ix + 10] & keep | v
        self.reg(0xB4, self.z[ix + 10])

    # ---- voices ----------------------------------------------------------------------
    def voice_at(self, n):
        return (self.w(self.ix + 0x2A) if self.z[PART] else self.w(VOICES)) + 25 * n

    def far_voice(self):
        """A voice of another song: byte F says which."""
        z, ix = self.z, self.ix
        return self.voice_base(self.rdw(self.rdw(self.rdw(0x8004) + 2 * (z[ix + 0xF] - 0x81 & 0xFF)))) + 25 * (z[ix + 8] & 0x7F)

    @staticmethod
    def voice_base(a):
        return a

    def load_voice(self, at):
        z, ix, regs = self.z, self.ix, self.p["regs"]
        self.reg(0xB4, z[ix + 10])
        z[ix + 0x1B] = self.reg(z[regs], self.rd(at))
        for i in range(1, 21):
            self.reg(z[regs + i], self.rd(at + i))
        self.setw(ix + 0x1C, at + 21)
        self.levels()

    def levels(self):
        at = self.w(self.ix + 0x1C)
        for i in range(4):
            v = self.rd(at + i)
            if v & 0x80:
                v += self.z[self.ix + 6]
            self.reg(self.level_reg(i), v & 0x7F)

    def egs(self, de):
        for i in range(4):
            self.reg(self.z[self.p["regs"] + 25 + i], self.rd(de + i))

    # ---- commands ----------------------------------------------------------------------
    def more(self, b, de):
        """Do command b; de is at its first value. Returns the address of its last one."""
        z, ix, a = self.z, self.ix, self.rd(de)
        tone = z[ix + 1] & 0x80
        if b == 0xE0:
            self.pan(0x3F, a)
        elif b == 0xE1:
            z[ix + 0x10] = a
        elif b == 0xE2:
            z[FLAG] = a
        elif b == 0xE3:
            self.silence_voice()
            self.end(de)
        elif b == 0xE4:
            for i in range(5):
                z[ix + 0x11 + i] = self.rd(de + i)
            z[ix + 0x16] = 1
            de += 4
        elif b in (0xE5, 0xE6):
            if b == 0xE5:
                de += 1
                z[ix + 6] = z[ix + 6] + a & 0xFF
                a = self.rd(de)
            if not tone:
                z[ix + 6] = z[ix + 6] + a & 0xFF
                self.levels()
        elif b == 0xE7:
            z[ix] |= 2
            de -= 1
        elif b == 0xE8:
            z[ix + 0x1E] = z[ix + 0x1F] = a * z[ix + 2] & 0xFF
        elif b == 0xE9:
            self.fm(0x22, a)
            de += 1
            self.pan(0xC0, self.rd(de))
        elif b == 0xEA:
            for i in range(3):
                z[TIMER_A + i] = self.rd(de + i)
            de += 2
        elif b == 0xEB:
            self.setw(TIMER_A, self.w(TIMER_A) + self.rdw(de))
            de += 2
            z[TIMER_B] = z[TIMER_B] + self.rd(de) & 0xFF
        elif b == 0xEC:
            if tone:
                z[ix] &= ~0x10
                z[ix + 0x17] = z[ix + 0x17] - 1 & 0xFF
                z[ix + 6] = z[ix + 6] + a & 0xFF
        elif b in (0xED, 0xEE):
            de += 1
            (self.reg if b == 0xED else self.fm)(a, self.rd(de))
        elif b == 0xEF:
            if tone:
                return de + 1 if a & 0x80 else de
            for i in range(4):
                self.reg(0x80 + 4 * i, 0xFF)
            z[ix + 8], z[ix + 0xF] = a, self.rd(de + 1)
            if a & 0x80:
                de += 1
                self.load_voice(self.far_voice())
            else:
                self.load_voice(self.voice_at(a))
        elif b == 0xF0:
            self.setw(ix + 0x20, de)
            z[ix + 7] = 0x80
            de += 3
        elif b in (0xF1, 0xF4):
            if b == 0xF1:
                de += 1
                a = a if tone else self.rd(de)
            z[ix + 7] = a
        elif b == 0xF2:
            self.end(de)
        elif b == 0xF3:
            if not z[ix + 1] & 4:
                self.psg(0xDF)
                z[ix + 0x1A] = a
                z[ix] = z[ix] | 1 if a else z[ix] & ~1
                self.psg(a or 0xFF)
        elif b == 0xF5:
            if tone:
                z[ix + 8] = a
        elif b == 0xF6:
            return self.jump(de)
        elif b == 0xF7:
            c = ix + 0x28 + a
            if not z[c]:
                z[c] = self.rd(de + 1)
            z[c] = z[c] - 1 & 0xFF
            return self.jump(de + 2, False) if z[c] else de + 3
        elif b == 0xF8:
            z[ix + 9] = z[ix + 9] - 2 & 0xFF
            self.setw(ix + z[ix + 9], de + 1)
            return self.jump(de, False)
        elif b == 0xF9:
            de = self.w(ix + z[ix + 9])
            z[ix + 9] = z[ix + 9] + 2 & 0xFF
        elif b == 0xFA:
            z[ix + 2] = a
        elif b == 0xFB:
            z[ix + 5] = z[ix + 5] + a & 0xFF
        elif b == 0xFC:
            if a == 1:
                z[ix] |= 0x20
            else:
                z[ix] &= ~0x22
                z[ix + 0x10] = 0
        elif b == 0xFD:
            z[ix] = z[ix] | 8 if a == 1 else z[ix] & ~8
        elif b == 0xFE:
            if z[ix + 1] == 2:
                z[ix] |= 1
                at = self.own_pitches()
                for i in range(4):
                    self.setw(at + 2 * i, self.w(self.p["ch3"] + 2 * self.rd(de + i)))
                self.ch3_mode(0x4F)
            de += 3
        else:
            return self.special(a, de + 1)
        return de

    def special(self, kind, de):
        z, ix, a = self.z, self.ix, self.rd(de)
        if kind == 0:
            z[MODE] = a
        elif kind == 1:
            z[TEMPO_LEFT] = z[TEMPO] = z[TEMPO] + a & 0xFF
        elif kind == 2:
            z[NOW] = a
            self.command()
            self.ix = ix
        elif kind == 3:
            z[MUTED] = a
            for at in range(DRUM, DRUM + 10 * SIZE, SIZE):
                if a:
                    z[at] &= 0x7F
                    self.key_off_now()                  # the channel that gave the command, ten times? read, not heard
                else:
                    z[at] |= 0x80
            if a:
                self.quiet_psg()
        elif kind == 4:
            to, n = self.rdw(de), self.rd(de + 2)
            for i in range(n or 65536):
                z[to + i & 0x1FFF] = self.rd(de + 3 + i)
            de += 2 + n
        elif kind == 5:
            for i in range(10):
                z[DRUM + SIZE * i + 2] = a
        elif kind == 6:
            z[ix + 0x18] = 0x80
            self.setw(ix + 0x19, de)
            self.egs(de)
            de += 3
        elif kind == 7:
            z[ix + 0x18], z[ix + 0x19] = a, self.rd(de + 1)
            de += 1
        elif kind == 8 and self.p["timer steps"]:       # timer B: set, higher or lower
            if a >= 0xC0:
                z[TIMER_B] = a
            elif a & 0x80:
                z[TIMER_B] = z[TIMER_B] + (a & 0x7F) & 0xFF
            elif a & 0x40:
                z[TIMER_B] = z[TIMER_B] - (a & 0x3F) & 0xFF
        else:
            self.odd.append(self.t)
        return de

    def jump(self, de, loop=True):
        to = self.rdw(de)
        if loop and self.drv.place(to) <= self.drv.place(de):
            self.event("loop")
        return to - 1

    def end(self, de):
        """The end of a channel. An effect gives its voice back: to a special effect on the same channel, or the music."""
        z, me = self.z, self.ix
        z[me] &= 0x7F
        self.event("end")
        z[0x1C15] = 0x1F
        self.key_off()
        ch = z[me + 1]
        self.ix, self.iy, song = self.slots(ch)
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
                if z[ix + 8] & 0x80:
                    self.load_voice(self.far_voice())
                    self.egs(de)                        # a flaw: reads on behind the effect's end
                else:
                    self.load_voice(voices + 25 * z[ix + 8])
                    if z[ix + 0x18] & 0x80 or z[ix + 0x18] and self.p["zero only"]:
                        self.egs(self.w(ix + 0x19))
        self.ix = me
        raise Over

    # ---- drums ------------------------------------------------------------------------
    def drums(self):
        """Each note is a drum on FM channel 3 (low half of the byte) and one on the noise (high half). Both are small
        sounds in the driver itself, started in the places of the music's channels."""
        z, ix, p = self.z, self.ix, self.p
        if not self.count():
            return
        de = self.w(ix + 3)
        while True:
            self.all[ix].start_of_note = self.drv.place(de)
            b = self.rd(de)
            de += 1
            if b < 0xE0:
                break
            de = self.more(b, de) + 1
        if b < 0x80:
            de -= 1
            b = z[ix + 0xD]
        z[ix + 0xD] = b
        if b != 0x80:
            at = MUSIC + 5 * SIZE
            if not z[at] & 4 and b & 15:
                self.key_off()
                self.drum(at, p["drum fm"], self.w(p["drum heads"] + 2 * ((b & 15) - 1)))
                z[at + 5] = z[at + 5] + z[ix + 5] & 0xFF
                voice, keep = self.w(p["drum voices"] + 2 * z[at + 8]), z[ix + 6]
                z[ix + 6] = z[at + 6] + keep & 0xFF
                self.load_voice(voice)
                z[ix + 6] = keep
                self.ch3_normal()
            at = TONE + 2 * SIZE
            if not z[at] & 4 and b & 0x70:
                self.drum(at, p["drum psg"], self.w(p["drum tones"] + 2 * ((b >> 4 & 7) - 1)))
            self.event("note", z[ix + 0xC], b)
        else:
            self.event("rest")
        a = self.rd(de)
        if a < 0x80:
            self.length(a)
            de += 1
        self.note_ready(de)

    def drum(self, at, head, sound):
        z = self.z
        z[at:at + 3] = z[head:head + 3]
        z[at + 3:at + 9] = z[sound:sound + 6]
        self.blank(at, 9)
