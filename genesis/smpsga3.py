"""SMPS on the 68000 in the form of Golden Axe III: a later version of the one in Golden Axe II (smps.py).

Written from the driver's own code in the game. Its work RAM and most of its commands are those of smpsgh.py, whose model
this one changes: a tempo with fractions, a volume over the whole song for fading out and in, two samples at once for the
drums, and effects with a number below 80 that move from voice 3 to voice 6 and have a priority of their own.

One thing can't be worked out: command F4 moves the channel by a byte out of the Z80's memory, a kind of chance.
songcheck.py takes it from the game's log; a score has 0 for it.
"""
import re

import smpsgh
from smpsgh import ASKED, DRUM, EFFECT, FM, IN_DRUMS, MUSIC, NOW, PART, PRIORITY, PSG, SMP, SPECIAL, TEMPO, TEMPO_LEFT, TONE, FrameOver  # noqa: F401

CHANGED = {0xE5: ("one drum for both", 0), 0xE9: ("drums for both", 0), 0xED: ("drums apart", 0), 0xEE: ("jump if the game says", 3),
           0xF1: ("transpose back", 0), 0xF4: ("transpose by chance", 0)}
WORK = re.compile(rb"\x4d\xf9\x00(\xff..)\x42\x2e\x00\x2c\x4a\x2e\x00\x08\x66", re.S)
POINTERS = {"priorities": rb"\x20\x79(....)\x43\xee\x00\x0a", "songs": rb"\x28\x79(....)\x04\x07\x00\x81", "effects": rb"\x20\x79(....)\x04\x07\x00\xa0",
            "specials": rb"\x20\x79(....)\x04\x07\x00\xe3", "curves": rb"\x20\x79(....)\x53\x40\xe5\x48\x20\x70\x00\x00\x70\x00\x10\x2d\x00\x26",
            "envelopes": rb"\x20\x79(....)\x53\x40\xe5\x48\x20\x70\x00\x00\x70\x00\x10\x2d\x00\x0c"}
LOUDEST, SOFTEST = 0, 0x30


class Driver(smpsgh.Driver):
    name = "SMPS 68000 (Golden Axe III)"
    watch = 0x1F70                                      # the byte for command F4
    names = tuple(CHANGED.get(0xE0 + i, (n,))[0] for i, n in enumerate(smpsgh.NAMES))
    sizes = tuple(CHANGED.get(0xE0 + i, (0, n))[1] for i, n in enumerate(smpsgh.SIZES))
    more = (4, 1, 1)

    @classmethod
    def find(cls, rom):
        m, at = WORK.search(rom), {}
        if not m:
            return None
        code = rom[m.start():m.start() + 0x2000]
        for name, pattern in POINTERS.items():
            t = re.search(pattern, code, re.S)
            if not t:
                return None
            at[name] = int.from_bytes(rom[int.from_bytes(t.group(1), "big"):][:4], "big")
        for name in ("fnum", "period"):
            pattern = {"fnum": rb"\x8a\xfc\x00\x0c\x48\x45\xe3\x4d\x41\xfa", "period": rb"\x02\x45\x00\x7f\xe3\x4d\x41\xfa"}[name]
            t = re.search(pattern, code, re.S)
            if not t:
                return None
            a = m.start() + t.end()
            at[name] = a + smpsgh.s16(rom[a] << 8 | rom[a + 1])
        return cls(rom, m.start(), at)

    def __init__(self, rom, frame, at):
        self.rom, self.frame, self.places, self.last_song = rom, frame, at, 0x9F
        self.work = int.from_bytes(WORK.match(rom, frame).group(1), "big")
        code = rom[frame:frame + 0x1000]
        i = code.index(b"\x10\x2d\x00\x20\x53\x40\xe5\x48\x20\x7b\x00") + 10
        self.pans = frame + i + smpsgh.s8(code[i + 1])

    def busy_frames(self, rows, line, frame, first, frames):
        """For songcheck.py: the watched byte in frame 0, 1, 2...: [(how many writes the driver had done in it, value)]. It
        changes with the picture, which may come while the driver is at work."""
        out, now, done = [[(0, 0)] for _ in range(frames)], 0, {}
        for clock, chip, reg, value, who, _ in smpsgh.chiplog.registers(rows):
            k = (clock - line) // frame - first
            while done.setdefault("frame", -1) < min(k, frames - 1):
                done["frame"] += 1
                done["writes"] = 0
                out[done["frame"]] = [(0, now)]
            if not who:
                done["writes"] = done.get("writes", 0) + 1
            elif chip == "watch" and reg == 0:
                now = value
                if 0 <= k < frames:
                    out[k].append((done["writes"], value))
        return out

    def ranges(self):
        p = self.places
        return (0x81, 0x9F, p["songs"]), (0xA0, 0xDF, p["effects"]), (0xE3, 0xE8, p["specials"])

    def header(self, n):
        return super().header(n if n & 0x80 else n + 0x80 if 0x20 <= n < 0x60 else 0)

    def channel(self, n, ch):
        return 5 if ch == 2 and not n & 0x80 else ch

    def sequencer(self):
        return Sequencer(self)


def driver_file(rom):
    """How to start a sound, for songplay.py and soundmap.py."""
    d = Driver.find(rom)
    return d and {"family": d.name, "boot": 300, "stub": "FFE000", "stack": "FFFE00", "frame": ["%06X" % d.frame],
                  "request": "%06X" % (d.work + 10), "request_bytes": 4, "stop": 0xF3, "mailbox": "1FFF", "calls": [],
                  "ranges": [["song", "81", "9F"], ["effect", "A0", "DF"], ["special", "E3", "E8"], ["sample", "E9", "EF"],
                             ["command", "F0", "F7"]]}


class Sequencer(smpsgh.Sequencer):
    specials = 2
    mailbox = 0x1FFF                                    # which of the two samples of a drum the log has: 1FFC, 1FFD the first

    def __init__(self, drv):
        super().__init__(drv)
        self.new_start()

    def new_start(self):
        self.mode = self.down = self.speed = self.parts = self.second = self.saved = 0
        # mode of a fade: bit 0 softer, bit 1 and then stop, bit 7 louder. down: how much softer the song is

    def player_state(self):
        pass

    def duck(self):
        pass

    def tempo_step(self):
        z = self.z
        if not z[TEMPO] & 0x80:
            return super().tempo_step()
        left = z[TEMPO_LEFT] + (z[TEMPO] & 0x7F)
        z[TEMPO_LEFT] = left & 0xFF
        if left > 0xFF:
            for a in range(DRUM, DRUM + 10 * smpsgh.SIZE, smpsgh.SIZE):
                if z[a] & 0x80:
                    z[a + 0xE] = z[a + 0xE] + 1 & 0xFF

    # ---- the volume of the song ------------------------------------------------------
    def fade(self, mode, speed):
        self.mode, self.speed, self.down = mode, speed, SOFTEST if mode & 0x80 else LOUDEST

    def fade_step(self):
        if not self.mode:
            return
        self.parts += self.speed
        if self.parts < 0x100:
            return
        self.parts &= 0xFF
        was = self.down
        if self.mode & 1:
            if was == SOFTEST:
                stop, self.mode = self.mode & 2, 0
                return self.stop_all() if stop else self.hold(1)
            self.down += 1
        elif was == LOUDEST:
            self.mode = 0
            return
        else:
            self.down -= 1
        group = was & 3                                 # two voices a step, or the tone channels
        for i in range(3 if group == 3 else 2):
            self.ix = TONE + smpsgh.SIZE * i if group == 3 else MUSIC + smpsgh.SIZE * (2 * group + i)
            if self.z[self.ix] & 0x80:
                self.psg_level(self.z[self.ix + 9]) if group == 3 else self.levels()

    def fm_volume(self):
        return self.z[self.ix + 9] + (0 if self.z[PART] else self.down) & 0xFF

    def psg_level(self, v):
        if self.mode and not self.z[PART]:
            v = v + (self.down >> 3) + 2 & 0xFF
            if v >= 0x10:
                return
        super().psg_level(v)

    # ---- numbers ---------------------------------------------------------------------
    def take(self):
        z = self.z
        for a in range(ASKED, ASKED + 4):
            n, z[a] = z[a], 0
            if not n:
                continue
            self.asked, high = n, n & 0x80
            n |= 0x80
            p = self.rom[self.drv.places["priorities"] + n - 0x81] if n > 0x80 else -1
            if p >= (z[PRIORITY] if high else self.second):
                z[NOW] = n
                if p & 0x80:
                    return
                if high:
                    z[PRIORITY] = p
                else:
                    self.second = p

    def command(self):
        z = self.z
        n, z[NOW] = z[NOW], 0x80
        if self.start_number(n):
            return
        if n < 0x80 or n == 0xF3:
            self.stop_all()
        elif n == 0xF0:
            self.stop_effects()
            self.stop_specials()
            self.fade(0x43, 0x30)
            z[DRUM] = 0
        elif n == 0xF1:
            self.stop_effects()
        elif n == 0xF2:
            self.stop_specials()
        elif n == 0xF5:
            self.fade(0x41, 0x30)
        elif n == 0xF6:
            self.fade(0xC0, 0x30)
            z[NOW] = 0x82
        elif n == 0xF7:
            self.fade(0xC0, 0x30)
            self.hold(0)

    def stop_all(self):
        super().stop_all()
        self.new_start()

    def start_song(self, h):
        if self.mode & 0x81 != 0x80:                    # a song that fades in keeps the fade
            self.new_start()
        self.saved = 0
        super().start_song(h)

    def sixth_voice(self, fm):
        self.fm(0x2B, 0 if fm == 7 else 0x80)
        if fm != 7:
            self.fm(0x28, 6)
            self.fm(0x1B6, 0xC0)

    def free(self, ch):
        if ch == 5:
            self.second = 0
        else:
            self.z[PRIORITY] = 0

    # ---- drums -----------------------------------------------------------------------
    def drums(self):
        """Two samples at once. A byte with bit 5 is for both, one with bit 4 for the second; bit 5 of the channel's state:
        two bytes come, bit 6: and so it stays."""
        z, ix = self.z, self.ix
        if not self.count():
            return
        z[IN_DRUMS] = 0x80
        b = self.commands()
        if b & 0x80:
            two = [0, 0]
            if b & 0x20:
                two, b = [b, b], self.byte()
            else:
                two[b >> 4 & 1], b = b, self.byte()
            if z[ix] & 0x20:
                two[b >> 4 & 1], b = b, self.byte()
            z[ix + 0x10:ix + 0x12] = bytes(two)
        if b & 0x80:
            self.at -= 1
            z[ix + 0xE] = z[ix + 0xF]
        else:
            self.set_length(b)
        self.setl(ix + 4, self.at)
        two = [z[ix + 0x10] & 0x7F, z[ix + 0x11] & 0x7F]
        if not self.mode:
            self.out.append(("sample", 0, two[self.mailbox > 0x1FFD]))
        heard = not self.mode and any(two)
        self.event("note" if heard else "rest", z[ix + 0xF], *((two[0] or two[1],) if heard else ()))
        if not z[ix] & 0x40:
            z[ix] &= ~0x20

    # ---- commands --------------------------------------------------------------------
    def order(self, b):
        z, ix = self.z, self.ix
        if b == 0xE5:
            z[ix] |= 0x20
        elif b == 0xE9:
            z[ix] |= 0x60
        elif b == 0xED:
            z[ix] &= ~0x60
        elif b == 0xEE:                                 # the game's byte for it is 0 here
            if self.byte():
                self.at += 2
            else:
                self.jump()
        elif b == 0xF1:
            z[ix + 8] = self.saved
        elif b == 0xF4:
            self.saved, v = z[ix + 8], 0
            for at, value in self.busy_log[self.t] if self.busy_log else ():
                if at <= len(self.out):
                    v = value
            z[ix + 8] = z[ix + 8] + (v & 15 if v else 0xF0) & 0xFF
        elif b == 0xE6:
            z[ix + 9] = z[ix + 9] + self.byte() & 0xFF
            self.levels()
        else:
            super().order(b)

    def more(self, k):
        if k != 1:
            return super().more(k)
        v = self.byte()
        if v == 0x80:
            self.fade(0x41, self.byte())
        elif v & 0x80:
            self.fade(0xC0, self.byte())
            self.hold(0)
        else:
            self.hold(v)
