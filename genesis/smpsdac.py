"""SMPS on the Z80 with sampled drums: the version in OutRun, Dahna and Mazin Saga, close to smpsz80.py.

Written from the programs in the three cartridges; the other parts are the same as in Phantasy Star III, instruction by
instruction. What differs:

- One clock: timer A. Songs, effects and commands are worked off in the same pass.
- The drums are samples. A byte of the drum channel names one, and the Z80 plays it between the passes: two values a byte,
  each the number of a step up or down, or plain values. FM channel 6 is silent as long as a sample sounds.
- Some numbers are spoken samples. In OutRun and Dahna everything else stands still until one is over.
- E5 sets the volume, in OutRun and Dahna. EA and EB have no byte for timer B.

Mazin Saga's player puts three values in between, on a straight line, and ends an effect's rank only with its last channel.
When a sample ends is taken from the game's log, because it depends on how busy the Z80 is.
"""
import re

import smpsz80
from smpsz80 import (ASKED, BANK, CH3MODE, DRUM, FADE, FADE_LEFT, FADE_TIME, MUSIC, NOW, PART, PAUSE, PRIORITY, SIZE, SPECIAL, START,
                     TIMER_A, s8)

ASK, TALKS, SAMPLE, WAITS, FM6 = DRUM + 0xF, DRUM + 0x10, DRUM + 0x11, DRUM + 0x1B, MUSIC + 5 * SIZE
LATER_BANK, LEFT = 0x1C06, 0x0E5D                       # the samples' bank; Mazin Saga: channels left of the last effect


class Driver(smpsz80.Driver):
    name = "SMPS Z80, sampled drums"
    timers = {0x2B: "sample"}
    opening = "event"
    early = .25                                         # fades and commands come before the mark of their pass

    @classmethod
    def find(cls, rom):
        m = START.search(rom)
        places = m and read_places(rom[m.start():m.start() + 0x1000])
        return cls(rom, m.start(), places) if places else None

    def __init__(self, rom, at, places):
        self.rom, self.at, self.places = rom, at, places
        self.tables, self.blocks, self.parts = 0x8000, [], [(0, at)]
        self.idle = places["lines"]
        self.ram = first_ram(rom)
        self.sizes = {0xEA: 2, 0xEB: 2} if self.idle else {0xE5: 1, 0xEA: 2, 0xEB: 2}
        m = re.search(rb"\x20\x7c\x00\xa0\x10\x00\x22\x7c(.{4})", rom, re.S)
        if m:                                           # the effects, loaded behind the program
            self.parts.append((0x1000, int.from_bytes(m.group(1), "big")))
        self.pokes = {int.from_bytes(m.group(1), "big") for m in re.finditer(
            rb"\x13(?:\xfc\x00.|[\xc0-\xc7])\x00\xa0([\x10-\x1b].)", rom, re.S)}
        self.bank = self.ram[0] << 16 | (self.ram[1] & 0x80) << 8
        self.later = self.ram[6] << 16 | (self.ram[7] & 0x80) << 8
        self.head = [self.word(self.bank + 2 * i) for i in range(9 if self.idle else 6)]
        self.songs_at, self.effects_at = self.place(self.head[2]), self.place(self.head[3])

    def image(self):
        z = super().image()
        z[BANK:BANK + 8] = self.ram
        return z

    def numbers(self):
        p = self.places
        n = p["first effect"]
        return [0x81 + i for i in range(min(self.count(self.songs_at), p["voices"][0] - 0x81, n - 0x81))] + [
            n + i for i in range(min(self.count(self.effects_at), p["last"] - n))]

    def count(self, table):
        """How many entries a table of addresses has: up to the first place that one of them names."""
        n, end = 0, min([p for p in map(self.place, self.head) if p > table] or [len(self.rom)])
        while table + 2 * n < end:
            a = self.word(table + 2 * n)
            if not (a & 0x8000 or 0x0F00 < a < 0x1C00) or not (self.rom[self.place(a) + 1] & 0x80 or 0x10 <= self.rom[self.place(a) + 1] < 0x1C):
                break                                   # no address, or none of voices at the start of what it names
            end, n = min([end] + [p for p in (self.place(a),) if p > table]), n + 1
        return n

    def inner(self):
        return []

    def song(self, n):
        return Song(self, n)

    def parse(self, at, kind=None):
        return smpsz80.parse(self, at, kind)

    def sequencer(self):
        return Sequencer(self)

    def turn(self, reg, value, pc, before):
        return "pass" if reg and pc == self.places["music"] else "take" if not reg and pc == self.places["taken"] else None

    def sample(self, record):
        """The values of a sample: record = its six bytes in the Z80's RAM."""
        at, size, mode = record[0] | record[1] << 8, record[2] | record[3] << 8, record[5]
        bank = self.bank if self.idle else self.later
        row = self.rom[bank + at - 0x8000:bank + at - 0x8000 + (size or 65536)]
        if mode & 1 and not self.idle:
            return row
        out, level, steps = bytearray(), 0x80, self.rom[self.at + self.places["steps"]:][:16]
        for b in row:
            for step in (steps[b >> 4], steps[b & 15]):
                if self.idle:
                    part = s8(step) >> 2
                    out += bytes(level + part * i & 0xFF for i in (1, 2, 3))
                level = level + step & 0xFF
                out.append(level)
        return bytes(out)


def first_ram(rom):
    """The 8 bytes that the 68000 puts at 1C00: the songs' bank, the tables, timer A, the samples' bank."""
    m = re.search(rb"\x13\xfc\x00(.)\x00\xa0\x1c\x00" + b"".join(rb"\x13\xfc\x00(.)\x00\xa0\x1c" + bytes([i]) for i in range(1, 8)), rom, re.S)
    if m:
        return b"".join(m.groups())
    m = re.search(rb"\x41\xf9\x00\xa0\x1c\x00" + rb"\x10\xfc\x00(.)" * 8, rom, re.S)
    if m:
        return b"".join(m.groups())
    m = re.search(rb"\x20\x7c\x00\xa0\x1c\x00\x43\xfa(..)", rom, re.S)
    if m:
        at = m.start(1) + int.from_bytes(m.group(1), "big")
        return rom[at:at + 8]
    raise ValueError("SMPS on the Z80, but its first settings were not found")


def read_places(z):
    """Where this build of the program has its tables, and where it differs. None for another program."""
    out = {"two heads": False, "timer steps": False, "no sign": False, "bend fixed": False, "held": True, "zero only": False}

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
        find("ch3", rb"\xd9\x21(..)\x87\x4f\x06\x00")
        find("music", rb"\x32\x19\x1c\xdd\x21\x40\x1c\xdd\xcb\x00\x7e", 0)
        out["fade"] = find("fade", rb"\x3e\x28\x32\x0d\x1c\x3e(.)").group(1)[0]
        m = find("taken", rb"\x7e\xe6\x7f\x32\x18\x1c", 0)
        out["taken"] += 3
        out["strict"] = b"\xbe\xd2" in z[m.start() - 12:m.start()]      # an equal rank does not win
        m = find("steps", rb"\xe6\xf0\x0f\x0f\x0f\x0f\xc6(.)\xd9\x5f\x1a")
        out["lines"] = b"\xcb\x2f\xcb\x2f" in z                # three values in between
        m = find("voices", rb"\x1c\xcb\x7f\xca..\xfe(.)\xda..\xfe(.)\xda..\xfe(.)\xda..\xfe(.)")
        a, b, c, d = (x[0] for x in m.groups())
        out["voices"], out["last"] = ((c, d), b) if out["lines"] else ((a, b), c)
        out["first effect"] = find("first effect", rb"\xd6(.)\x08\xaf\x0e\x06\x32\x19\x1c").group(1)[0]
        out["numbers"] = out["first effect"], out["last"]
        out["orders"] = find("orders", rb"\xd6(.)\x21..\xef\xaf\x32\x18\x1c\xe9").group(1)[0]
        m = find("quiet", rb"\x32\x0f\x1c\x32\x0e\x1c\xaf((?:\x32..)+)")
        out["quiet"] = [m.group(1)[i + 1] | m.group(1)[i + 2] << 8 for i in range(0, len(m.group(1)), 3)]
    except ValueError:
        return None
    return out


class Song(smpsz80.Song):
    def effect_kind(self):
        return 0


class Sequencer(smpsz80.Sequencer):
    def __init__(self, drv):
        super().__init__(drv)
        self.z[BANK:BANK + 8] = drv.ram
        self.asked, self.playing_sample, self.until, self.ready, self.late = [], False, 0., False, False

    def adopt(self, memory):
        super().adopt(memory)
        if not self.drv.idle:                           # the effects behind the program: from the ROM, not from the log,
            self.z[0x1000:0x1C00] = self.drv.image()[0x1000:0x1C00]
            for a in self.drv.pokes:                    # but for the bytes that the 68000 changes
                self.z[a] = memory[a]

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
        for a in (ASKED, ASKED + 1, ASKED + 2):
            n = z[a]
            if n & 0x80:
                p = self.rd(self.table(0) + (n - 0x81 & 0xFF))
                if z[PRIORITY] < p or z[PRIORITY] == p and not self.p["strict"]:
                    z[NOW], z[PRIORITY] = n, p & 0x7F
                z[a] = 0

    # ---- a frame ------------------------------------------------------------------
    def frame(self):
        self.t += 1
        self.out = []
        if self.turns is None:
            self.clocks[0] += 262 * 3420
            while self.clocks[0] >= (1024 - (self.w(TIMER_A) & 0x3FF)) * 1008:
                self.clocks[0] -= (1024 - (self.w(TIMER_A) & 0x3FF)) * 1008
                if self.playing_sample and self.t >= self.until:
                    self.sample_over()
                if not self.z[WAITS] or self.drv.idle:
                    self.turn_all(True)
        else:
            while True:
                if self.sample_ends and self.sample_ends[0][1] <= self.done and self.sample_ends[0][3] < self.t + 1:
                    self.sample_ends.pop(0)
                    if self.playing_sample:
                        self.sample_over()
                elif self.done < len(self.turns) and self.turns[self.done][1] < self.t + 1:
                    self.done += 1
                    if self.turns[self.done - 1][2] != "sample":
                        self.turn_all(self.turns[self.done - 1][2] == "take")
                else:
                    break
        out, self.out = self.out, []
        return out

    def turn_all(self, take):
        """One pass of the program, and what the sample player does right after it. The log shows a pass in which a number
        is taken in two parts: up to there, and the channels."""
        if not self.ready:
            self.first_part(take)
        self.ready = take and self.turns is not None
        if not self.ready:
            self.channels()

    def first_part(self, take):
        z = self.z
        if z[PAUSE]:
            self.odd.append(self.t)                     # read, not modeled
            z[PAUSE] = 0
        self.tempo_step()
        self.fade_step()
        if take:
            self.take()
        self.command()

    def channels(self):
        z = self.z
        z[PART] = 0
        self.run(DRUM, 10)
        z[PART] = 1
        self.run(SPECIAL, 6)
        z[PART] = 0x80
        self.run(SPECIAL + 6 * SIZE, 2)
        t = self.w(TIMER_A)
        self.fm(0x25, t & 3)
        self.fm(0x24, t >> 2)
        self.fm(0x27, 0x1F | z[CH3MODE])
        n = z[DRUM + 0xD] - 0x81
        if not self.drv.idle and 0 <= n:                # again in every pass
            at = self.drv.later + 6 * n
            z[SAMPLE:SAMPLE + 6] = self.rom[at:at + 6]
        if z[ASK]:
            # after a long pass the next one is due at once, and the player gets to the sample only behind that one
            if self.turns and not self.late and self.done < len(self.turns) and self.turns[self.done][2] != "sample":
                self.late = True
            else:
                self.late = False
                self.sample_start()

    def sample_start(self):
        z = self.z
        if self.drv.idle and self.playing_sample:
            self.fm(0x2B, 0)                            # the old one is cut by way of the idle loop
            if self.sample_ends:
                self.sample_ends.pop(0)
        z[ASK] = 0
        self.fm(0x2B, 0x80)
        if z[WAITS] and not self.drv.idle:
            for half in (0, 0x100):
                for r in (0xB4, 0xB5, 0xB6):
                    self.fm(half | r, 0)
            for v in (0x9F, 0xBF, 0xDF, 0xFF):
                self.psg(v)
        self.fm(0x1B6, z[SAMPLE + 5] & (0xFF if self.drv.idle else 0xF0))
        z[FM6] |= 4
        data = self.drv.sample(z[SAMPLE:SAMPLE + 6])
        self.played.append(data)
        self.played_loop.append(0)
        self.playing_sample = True
        # without a log: 150 clocks of the Z80 and 13 for each step of the speed, a rough count of the player's loop
        self.until = self.t + len(data) * (150 + 13 * z[SAMPLE + 4]) * 15 / (262 * 3420) / (4 if self.drv.idle else 1)

    def sample_over(self):
        z = self.z
        self.playing_sample = False
        if not self.drv.idle:
            self.fm(0x2B, 0)
        z[FM6] &= ~4
        if z[TALKS]:
            z[PRIORITY] = z[TALKS] = 0
            if self.drv.idle:
                self.fm(0x1B6, z[FM6 + 0xA])
            elif z[WAITS]:
                for i, r in enumerate((0xB4, 0xB5, 0xB6, 0x1B4, 0x1B5)):
                    self.fm(r, z[MUSIC + 0xA + SIZE * i])
                z[WAITS] = 0
        if self.drv.idle:
            self.fm(0x2B, 0)                            # by the loop in which the program waits

    def step_fm(self):
        if not self.drv.idle and self.z[self.ix + 0xB] != 1:     # no gate time and no volume shape on FM here
            z, ix = self.z, self.ix
            self.count()
            self.pan_step()
            if not z[ix] & 0x10:
                f = self.pitch()
                if not z[ix] & 0x40:
                    self.frequency(self.bend(f))
            return
        super().step_fm()

    def gate_over(self):
        self.key_off()                                  # not for a tied note

    def slots(self, ch):
        if not ch & 0x80:
            return super().slots(ch)
        self.psg_off()
        self.psg(0xFF)
        return tuple(self.w(t + 2 * (ch >> 5)) for t in self.p["slots"])

    def fade_start(self):
        for a in self.p["quiet"]:
            self.z[a] = 0
        self.quiet_psg()

    # ---- numbers ---------------------------------------------------------------
    def command(self):
        z, n, p = self.z, self.z[NOW], self.p
        first, last = p["voices"]
        if n & 0x80 and n < min(first, p["first effect"]):
            if n > 0x80:
                self.start_song(n - 0x81)
        elif first <= n < last:
            self.voice_number(n)
        elif p["first effect"] <= n < p["last"]:
            self.start_sound(6, n - p["first effect"], 0)
            if self.drv.idle:
                z[LEFT] = self.rd(self.table(6, n - p["first effect"]) + 3)
        elif p["orders"] <= n < p["orders"] + 4:
            z[PRIORITY] = 0
            k = n - p["orders"]
            if k == 0:
                z[FADE], z[FADE_TIME], z[FADE_LEFT] = 0x28, p["fade"], p["fade"]
                self.fade_start()
            elif k == 1:
                self.stop()
            elif k == 2:
                self.quiet_psg()
                if not self.drv.idle:
                    z[NOW] = n                          # a flaw: the number stays, so this happens in every pass
            else:
                self.odd.append(self.t)
        else:
            self.stop()

    def voice_number(self, n):
        z = self.z
        z[ASK] = z[TALKS] = 1
        z[DRUM + 0xD] = n
        if self.drv.idle:
            self.record(0x10, n - self.p["voices"][0])
        else:
            z[WAITS] = 1
        z[NOW] = 0x80

    def record(self, offset, n):
        at = self.rdw(0x8000 + offset) + 6 * n
        for i in range(6):
            self.z[SAMPLE + i] = self.rd(at + i)

    def end(self, de):
        z = self.z
        if not self.drv.idle or not z[PART]:
            return super().end(de)
        keep = z[PRIORITY]
        z[LEFT] = z[LEFT] - 1 & 0xFF
        last = not z[LEFT]
        try:
            super().end(de)
        finally:
            z[PRIORITY] = 0 if last else keep

    def more(self, b, de):
        z, ix = self.z, self.ix
        if not self.drv.idle:
            if b == 0xE5:
                z[ix + 6] = self.rd(de)
                if not z[ix + 1] & 0x80:
                    self.levels()
                return de
        if b in (0xEA, 0xEB):
            t = self.rdw(de)
            self.setw(TIMER_A, t if b == 0xEA else self.w(TIMER_A) + t)
            return de + 1
        return super().more(b, de)

    # ---- drums ------------------------------------------------------------------------
    def drums(self):
        z, ix = self.z, self.ix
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
        if self.drv.idle:
            z[ix + 0xD] = b
            if not z[TALKS]:
                z[ASK] = b > 0x80
                if b > 0x80:
                    self.record(0xE, b - 0x81)
        elif b != 0x80 and not z[TALKS]:
            z[ASK], z[ix + 0xD] = 1, b
        if b > 0x80:
            self.event("note", z[ix + 0xC], b)
        else:
            self.event("rest")
        a = self.rd(de)
        if a < 0x80:
            self.length(a)
            de += 1
        self.note_ready(de)

