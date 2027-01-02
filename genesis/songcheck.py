#!/usr/bin/env python3
"""Does our model of a sound driver write what the game writes? Song by song, write by write.

    songcheck.py game.md driver.json [--songs 0,1,2] [--effects] [--frames 7200] [--logs DIR] [--break]

Each song is played by the game's own driver in the emulator (songplay.py) and
its writes to the chips are logged; the model of the driver family (mucom.py)
plays the same song from the bytes in the ROM. The two rows of writes are laid
side by side, one frame of the driver at a time: chip, register, value and
order must be the same, and the number of every sample the 68000 asks the Z80
for. The samples themselves are streamed by the Z80 on its own time.

--break changes one note, one length and one volume in the ROM the model reads
(never in the one the game runs) and reports whether the check notices.
--mix SEED plays effects, pauses and fades over each song at random moments, as
a game would, and compares the whole.
"""
import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chiplog  # noqa: E402
import songplay  # noqa: E402
import songs  # noqa: E402

FRAME = chiplog.LINE * 262


def frames_of(rows):
    """The writes of the 68000 in the log, per call of the frame routine: [[(chip, register, value)]].
    A call starts on the line songplay.py waits for, and its writes follow at once. """
    out = {}
    for clock, chip, reg, value, who, pc in chiplog.registers(rows):
        f = (clock - (songplay.LINE_OF_CALL - 1) * chiplog.LINE) // FRAME
        if who:
            continue                    # the sample player's own
        if chip == "psg":
            reg = None
        elif chip == "mail":
            chip, value = "sample", value & 0x7F
        out.setdefault(f, []).append((chip, reg, value))
    return out


def mixed(drv, effects, frames, seed, samples=0, voices=40):
    """A made-up game around a song: effects in both FM channels and on the noise at odd moments, now and then
    a pause and a part fade, at the end the fade-out. [(frame, number, D1)], frames counted from the boot."""
    r = random.Random(seed)
    fm = [n for n in drv.numbers() if drv.song(n).is_effect() and drv.song(n).effect_kind() == "fm"]
    psg = [n for n in drv.numbers() if drv.song(n).is_effect() and drv.song(n).effect_kind() == "psg"]
    out, f, paused, down = [], 60, False, False
    while f < frames - 500:
        k = r.random()
        if paused:
            out.append((f, 2, 0))
            paused = False
        elif k < .04:
            out.append((f, 0, 0))
            paused = True
        elif k < .08:
            out.append((f, 4 if down else 3, 0))
            down = not down
        elif k < .2 and samples:
            out.append((f, samples + r.randrange(voices), 0))
        elif k < .35:
            out.append((f, effects["psg"] + r.choice(psg), 0))
        else:
            out.append((f, effects["fm"] + r.choice(fm) | r.choice((0, 0, 1, 4)) << 16, r.randrange(2)))
        f += r.choice((1, 2, 7, 13, 30, 55))
    if paused:
        out.append((f, 2, 0))
    return out + [(frames - 400, 1, 0)]


def compare(model, rows, frames, later=()):
    """(frames compared, writes compared, [differences]). The model has been started; `rows` is the log."""
    later = {f: (number, d1) for f, number, d1 in later}
    start, seq = model
    log = frames_of(rows)
    if not start:                           # the number waits in a byte: the model's first frame has the start in it
        return against(seq, log, songplay.FIRST, frames, later)
    # the last writes of the start, wherever they lie; the frame routine's follow, in this frame or the next
    tail = start[-20:]
    flat = [(f, w) for f in sorted(log) for w in log[f]]
    at = next((i for i in range(len(flat) - len(tail) + 1) if [w for _, w in flat[i:i + len(tail)]] == tail), None)
    if at is None:
        return 0, 0, ["the start of the song was not found in the log"]
    first = flat[at + len(tail) - 1][0]
    log[first] = [w for f, w in flat[at + len(tail):] if f == first]
    return against(seq, log, first + (0 if log[first] else 1), frames, later)


def against(seq, log, offset, frames, later):
    bad, n, k = [], 0, 0
    for k in range(frames):
        want = seq.call(*later[offset + k]) if offset + k in later else []
        want = want + seq.frame()
        got = log.get(offset + k, [])
        n += len(want)
        if want != got:
            i = next((i for i, (a, b) in enumerate(zip(want, got)) if a != b), min(len(want), len(got)))
            bad.append("frame %d, write %d: model %s, game %s (%d and %d writes)" % (
                k, i, _word(want, i), _word(got, i), len(want), len(got)))
    return frames, n, bad


def _word(row, i):
    if i >= len(row):
        return "nothing"
    chip, reg, value = row[i]
    if chip == "sample":
        return "sample %d" % value
    if chip == "psg":
        return "PSG %02X" % value
    return chiplog.reg_name(chip, reg, value)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom")
    ap.add_argument("driver")
    ap.add_argument("--songs")
    ap.add_argument("--frames", type=int, default=0, help="default: until every channel has looped, and 10 seconds more")
    ap.add_argument("--logs")
    ap.add_argument("--break", dest="spoil", action="store_true")
    ap.add_argument("--effects", action="store_true")
    ap.add_argument("--mix", type=int, metavar="SEED", help="effects, pauses and fades over each song, at random moments")
    a = ap.parse_args()
    cfg = json.load(open(a.driver))
    rom = open(a.rom, "rb").read()
    drv = songs.find(rom)
    numbers = [int(x, 0) for x in a.songs.split(",")] if a.songs else \
        [n for n in drv.numbers() if drv.song(n).is_effect() == a.effects]
    if getattr(drv, "on_z80", False):
        return check_z80(a, cfg, drv, rom, numbers)
    player, watch = None, getattr(drv, "watch", None)
    failed = silent = 0
    for n in numbers:
        frames = a.frames or songs.play(drv, n)["frames"] + 600
        later = mixed(drv, cfg["effects"], frames, a.mix + n, cfg.get("samples", 0)) if a.mix is not None else []
        path = os.path.join(a.logs or ".", "%s%02X.chip" % ("fx" if a.effects else "song", n))
        if not (a.logs and os.path.exists(path)):
            player = player or songplay.Player(a.rom, cfg)
            effect = a.effects and cfg.get("effects", {}).get(drv.song(n).effect_kind(), 0)
            if a.effects:
                player.play(effect + n, 0, frames + 4 + songplay.FIRST, path, dac=False, watch=watch)
            else:
                player.play(cfg.get("song", 0) + n, 0, frames + 4 + songplay.FIRST, path, dac=False, later=later, watch=watch)
        rows = chiplog.read(path)
        heard = sounds(rows, songplay.first(cfg), z80=False)
        for what, data in songs.spoiled(drv, n) if a.spoil else [("", rom)]:
            seq = songs.find(data).sequencer()
            if hasattr(seq, "mailbox"):
                seq.mailbox = int(cfg["mailbox"], 16)
            if hasattr(drv, "busy_frames"):             # when a sample ends, only the game can tell
                seq.busy_log = drv.busy_frames(rows, (songplay.LINE_OF_CALL - 1) * chiplog.LINE, FRAME, songplay.FIRST, frames)
            start = seq.start_effect(n) if a.effects else seq.start(n)
            if a.effects and "request" not in cfg:
                start = player_silence(drv)
            k, w, bad = compare((start, seq), rows, frames, later)
            failed += bool(bad)
            silent += not heard and not bad
            print("%02X %-30s %5d frames %6d writes: %s" % (n, what, k, w, ("all the same" if heard else "silent in both") if not bad else
                                                             "%d frames differ; %s" % (len(bad), bad[0])), flush=True)
        if not a.logs:
            os.remove(path)
    print("%d of %d without a difference%s" % (
        len(numbers) - failed, len(numbers), ", but %d of them silent in both" % silent if silent else "") if not a.spoil else "%d changes noticed" % failed)
    return 0 if a.spoil else bool(failed)


LATE = 10                                   # frames


def compare_z80(model, rows, first, frames, turn, silenced=None, pace=None, early=0, opening=(), lines=262, timers=None, idle=False):
    """A driver that runs on the Z80 by itself: every write in its order, and none `early` or LATE frames off its place
    in the model, which needs no time for anything. (writes, samples, [differences], [offsets in frames]).

    Two things depend on how busy the Z80 is, and no model of frames can tell them: when a sample ends, and how many
    vertical blanks pass during a tick. Both are taken from the game.
    turn: what the driver's writes to the watched word of its RAM mean; they tell the order of its work.
    pace: a register that only times the samples and is left out. opening: the registers a pass begins with.
    lines: of a frame, 313 at 50 Hz. timers: registers whose writes tell the order of its work as well.
    idle: the program switches the samples off again and again while it waits; only the first time counts.
    A planted error shows that this does not cover up wrong notes (--break)."""
    got, hits, ends, start, events, low, on = [], [], [], first, [], False, False
    marked = opening == "event"                         # a pass begins where the driver writes the watched word
    opening = set(opening) if marked or any(x[1] == "fm" and x[2] in opening for x in chiplog.registers(rows)) else ()
    for clock, chip, reg, value, who, pc in chiplog.registers(rows):
        t = clock / (chiplog.LINE * lines) - start
        if opening and t >= 0:                          # the first frame may begin in the middle of a pass
            if not (chip == "watch" and turn(reg, value, pc, low)) if marked else chip != "fm" or reg not in opening:
                continue
            opening = ()
        if chip == "watch" and 0 <= t < frames:         # the clock: both bytes written for a frame, the high one for a tick
            what = turn(reg, value, pc, low)
            if what:
                events.append((len(got), t, what))
            low = reg == 0
            continue
        if not who or chip not in ("fm", "psg") or t < 0 or t >= frames or chip == "fm" and reg == pace:
            continue
        if chip == "fm" and timers and reg in timers and (reg != 0x2B or value):
            events.append((len(got), t, timers[reg]))
        if chip == "fm" and reg == 0x2A:
            if hits:
                hits[-1].append(value)
            continue
        if chip == "fm" and reg == 0x2B:
            if idle and not value and not on:
                continue
            on = value
            if value:
                hits.append([])
            elif pc != silenced:
                ends.append([len(got), len(events), .1, t])
        got.append((t, chip, reg if chip == "fm" else None, value))
    best, tries, changed = None, 0, None
    while True:
        seq = model(events)
        seq.sample_ends = [tuple(e) for e in ends]
        want = [(seq.t,) + w for w in seq.before]
        while seq.t < frames - 1:
            writes = seq.frame()
            want += [(seq.t,) + w for w in writes]
        k = next((i for i, (x, y) in enumerate(zip(want, got)) if x[1:] != y[1:]), min(len(want), len(got)))
        if best and k <= best[0]:
            if changed[2] == 1:                         # the change did not help
                changed[2] = 2
                continue
            k, want, seq = best
            break
        best, tries = (k, want, seq), tries + 1
        near = [e for e in ends if e[0] <= k]
        if not near or k >= min(len(want), len(got)):
            break
        changed = near[-1]
        changed[2] = .1 if changed[2] != .1 else 1      # before this tick's countdown, not after it, or the reverse; or (2) after all its work
    offsets, bad = [y[0] - x[0] for x, y in zip(want[:k], got[:k])], []
    # at the end of the log the last writes may fall on either side
    if k < min(len(want), len(got)) or any(x[0] < frames - LATE for x in want[k:] + got[k:]):
        bad.append("write %d: model %s, game %s" % ((k,) + tuple(
            _word([x[k][1:]], 0) + " in frame %d" % x[k][0] if k < len(x) else "nothing" for x in (want, got))))
    off = [want[i][0] for i, x in enumerate(offsets) if not -early < x < LATE]
    if off:
        bad.append("%d writes out of time, the first in frame %d" % (len(off), off[0]))
    if seq.odd:
        bad.append("the clock moved by no known tempo in %d frames, the first %d" % (len(seq.odd), seq.odd[0]))
    buffer = [[bytes(x)] for x in (seq.first_buffer[:128], seq.first_buffer[128:])]
    for i, (data, h) in enumerate(zip(hits, seq.played)):
        said = streamed(bytes(data), h, seq.played_loop[i], buffer)
        if said:
            bad.append("sample %d: %s" % (i, said))
    return k, hits, bad, offsets, len(ends), tries - 1


def streamed(data, rom, loop, buffer):
    """Are the values sent to the DAC those of the ROM, through the player's two blocks of 128? A block that was not
    loaded in time is played with what it held. Returns the first difference, or None. buffer = what each half may hold;
    it is brought up to date."""
    at, size = 0, len(rom)                              # 0: a planted error can ask for bytes behind the ROM
    loop = min(loop, size)

    def block(k):
        if loop and size:                               # the last `loop` bytes come again and again
            return bytes(rom[p if p < size else size - loop + (p - size) % loop] for p in range(128 * k, 128 * k + 128))
        return rom[128 * k:128 * k + 128]
    for b in range(0, len(data), 128):
        got, half = data[b:b + 128], (b >> 7) & 1
        new, fits = block(at), False
        for old in buffer[half]:                        # old up to some place, new from there on
            m = next((i for i in range(len(got)) if got[i:] == new[i:len(got)]), len(got))
            if got[:m] == old[:m]:
                fits = True
                break
        if not fits:
            i = next((i for i, x in enumerate(got) if i >= len(new) or x != new[i]), 0)
            return "value %d is %02X, in the ROM %02X" % (b + i, got[i], new[i] if i < len(new) else 0)
        if m < len(got):
            held = new + old[len(new):]
            buffer[half], at = [held], at + 1
        else:                                           # not loaded, or too late to be seen
            held = new + old[len(new):]
            buffer[half] = [old] + [held] * (held != old)
    if data:                                            # the next block may have been loaded already
        half = len(data) + 127 >> 7 & 1
        buffer[half] = buffer[half] + [block(at) + x[len(block(at)):] for x in buffer[half]]
    else:
        for half in (0, 1):
            buffer[half] = buffer[half] + [block(half) + x[len(block(half)):] for x in buffer[half]]
    return None


def sounds(rows, first, lines=262, z80=True):
    """Does the log have a note, a level of a tone channel above silence, or a sample from frame `first` on? Without one,
    equal logs prove nothing. z80: count only what the Z80 writes."""
    return any(chip == "fm" and (reg == 0x28 and value & 0xF0 or reg == 0x2A) or chip == "mail" and value & 0x7F
               or chip == "psg" and value & 0x90 == 0x90 and value & 15 < 15
               for clock, chip, reg, value, who, _ in chiplog.registers(rows)
               if (who or not z80) and clock >= first * lines * chiplog.LINE)


def check_z80(a, cfg, drv, rom, numbers):
    player, failed, tried, silent = None, 0, 0, 0
    for n in numbers:
        frames = a.frames or min(songs.play(drv, n)["frames"] + 600, 60 * 60 * 10)
        path = os.path.join(a.logs or ".", "%s%02X.chip" % ("fx" if a.effects else "song", n))
        if not (a.logs and os.path.exists(path) and os.path.exists(path + ".z80")):
            player = player or songplay.Player(a.rom, cfg)
            seen, ticks, lines = [], [], [262]

            def watch(md):
                if len(ticks) < 9:
                    ticks.append(md.chip_clock()[1])
                    if len(ticks) == 9:
                        lines[0] = round((ticks[8] - ticks[0]) / 8 / chiplog.LINE)
                if len(seen) < songplay.FIRST:
                    seen.append(md.area("zram", 0x2000))
            player.play(n, 0, frames + 4 + songplay.FIRST, path, until=watch, watch=drv.watch)
            with open(path + ".z80", "wb") as f:        # the memory of the Z80 just before the call, and the lines of a frame
                f.write(seen[-1] + lines[0].to_bytes(2, "big"))
        rows, memory = chiplog.read(path), open(path + ".z80", "rb").read()
        for what, data in songs.spoiled(drv, n) if a.spoil else [("", rom)]:
            def model(events):
                seq = songs.find(data).sequencer()
                seq.adopt(memory[:0x2000])
                seq.turns = events
                # a frame of the emulator begins with the vertical blank, the call comes at its end
                if drv.asks:        # the number waits until the driver's work, whose order is known, comes to it
                    seq.start(n)
                seq.before = seq.frame()
                if not drv.asks:
                    seq.start(n)
                return seq
            count, hits, bad, offsets, ends, placed = compare_z80(model, rows, songplay.FIRST, frames, drv.turn, drv.silenced, drv.pace, drv.early, drv.opening, int.from_bytes(memory[0x2000:0x2002], "big") or 262, getattr(drv, "timers", None),
                getattr(drv, "idle", False))
            heard = sounds(rows, songplay.FIRST, int.from_bytes(memory[0x2000:0x2002], "big") or 262)
            failed += bool(bad)
            silent += not heard and not bad
            tried += 1
            offsets.sort()
            print("%02X %-32s %5d frames %6d writes %4d samples (%d ends, %d placed by trying): %s; %s" % (
                n, what, frames, count, len(hits), ends, placed, "offsets %.2f to %.2f, middle %.2f" % (
                    offsets[0], offsets[-1], offsets[len(offsets) // 2]) if offsets else "no offsets",
                ("all the same" if heard else "silent in both") if not bad else "%d differences; %s" % (len(bad), "; ".join(bad[:3]))), flush=True)
        if not a.logs:
            os.remove(path)
            os.remove(path + ".z80")
    print("%d of %d changes noticed" % (failed, tried) if a.spoil else "%d of %d without a difference%s" % (
        tried - failed, tried, ", but %d of them silent in both" % silent if silent else ""))
    return 0 if a.spoil else bool(failed)


def player_silence(drv):
    """An effect's start writes nothing, so its frames are counted from the end of the silence of the set-up call.
    Only its last writes: the set-up of Streets of Rage 2 lets the vertical blank interrupt in, the game's handler
    gives the Z80 its bus back, and a write under way at that moment never reaches the chip."""
    return drv.sequencer().all_off()[-8:]


if __name__ == "__main__":
    sys.exit(main())
