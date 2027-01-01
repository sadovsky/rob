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


def frames_of(rows, calls=()):
    """The writes of the 68000 in the log, per call of the frame routine: [[(chip, register, value)]].
    A call starts on the line songplay.py waits for, and its writes follow at once. A command to the Z80 has the
    time of the write before it (trace.c); one from an address in `calls`, which is where the "play" call gives
    them, belongs to the writes that follow."""
    out, early = {}, []
    for clock, chip, reg, value, who, pc in chiplog.registers(rows):
        f = (clock - (songplay.LINE_OF_CALL - 1) * chiplog.LINE) // FRAME
        if who:
            continue                    # the sample player's own
        if chip == "psg":
            reg = None
        elif chip == "mail":
            chip, value = "sample", value & 0x7F
            if pc in calls:
                early.append((chip, reg, value))
                continue
        if early:
            out.setdefault(f, []).extend(early)
            early = []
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


def compare(model, rows, frames, later=(), calls=()):
    """(frames compared, writes compared, [differences]). The model has been started; `rows` is the log."""
    later = {f: (number, d1) for f, number, d1 in later}
    start, seq = model
    log = frames_of(rows, calls)
    # the last writes of the start, wherever they lie; the frame routine's follow, in this frame or the next
    tail = start[-20:]
    flat = [(f, w) for f in sorted(log) for w in log[f]]
    at = next((i for i in range(len(flat) - len(tail) + 1) if [w for _, w in flat[i:i + len(tail)]] == tail), None)
    if at is None:
        return 0, 0, ["the start of the song was not found in the log"]
    first = flat[at + len(tail) - 1][0]
    log[first] = [w for f, w in flat[at + len(tail):] if f == first]
    offset = first + (0 if log[first] else 1)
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
    player = None
    failed = 0
    for n in numbers:
        frames = a.frames or songs.play(drv, n)["frames"] + 600
        later = mixed(drv, cfg["effects"], frames, a.mix + n, cfg.get("samples", 0)) if a.mix is not None else []
        path = os.path.join(a.logs or ".", "%s%02X.chip" % ("fx" if a.effects else "song", n))
        if not (a.logs and os.path.exists(path)):
            player = player or songplay.Player(a.rom, cfg)
            effect = a.effects and cfg["effects"][drv.song(n).effect_kind()]
            if a.effects:
                player.play(effect + n, 0, frames + 4, path, dac=False)
            else:
                player.play(cfg.get("song", 0) + n, 0, frames + 4, path, dac=False, later=later)
        rows = chiplog.read(path)
        for what, data in songs.spoiled(drv, n) if a.spoil else [("", rom)]:
            seq = songs.find(data).sequencer()
            start = seq.start_effect(n) if a.effects else seq.start(n)
            if a.effects:
                start = player_silence(drv)
            k, w, bad = compare((start, seq), rows, frames, later, [int(cfg.get("sample_call", "0"), 16)])
            failed += bool(bad)
            print("%02X %-30s %5d frames %6d writes: %s" % (n, what, k, w, "all the same" if not bad else
                                                             "%d frames differ; %s" % (len(bad), bad[0])), flush=True)
        if not a.logs:
            os.remove(path)
    print("%d of %d without a difference" % (len(numbers) - failed, len(numbers)) if not a.spoil else "%d changes noticed" % failed)
    return 0 if a.spoil else bool(failed)


def player_silence(drv):
    """An effect's start writes nothing, so its frames are counted from the end of the silence of the set-up call.
    Only its last writes: the set-up of Streets of Rage 2 lets the vertical blank interrupt in, the game's handler
    gives the Z80 its bus back, and a write under way at that moment never reaches the chip."""
    return drv.sequencer().all_off()[-8:]


if __name__ == "__main__":
    sys.exit(main())
