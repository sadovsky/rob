#!/usr/bin/env python3
"""Songs of a Genesis game, read out of its ROM: list, score, notes as JSON, MIDI.

    songs.py game.md list                       # songs and effects, channels, lengths
    songs.py game.md text OUTDIR [--only 0,1]   # a readable score per song
    songs.py game.md json OUTDIR                # notes per channel with frames, for drawing
    songs.py game.md midi OUTDIR
    songs.py game.md samples OUTDIR             # 8-bit WAV files

What a song holds is worked out by playing it in a model of the game's driver
(songcheck.py tests that model against the game, write by write). The driver
families are modules of their own; a new one needs find(rom), numbers(),
song(n) with parse(letter) and tracks, and sequencer() with start(n),
start_effect(n), frame(), playing() and events. See mucom.py.

Decoded songs are the game's music: keep them to yourself.
"""
import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gems  # noqa: E402
import mucom  # noqa: E402
import smps  # noqa: E402
import smpscastle  # noqa: E402
import smpsdac  # noqa: E402
import smpsga1  # noqa: E402
import smpsga3  # noqa: E402
import smpsgh  # noqa: E402
import smpsquack  # noqa: E402
import smpsz80  # noqa: E402

FAMILIES = [mucom, smps, smpsgh, smpsga3, gems, smpsz80, smpscastle, smpsquack, smpsga1, smpsdac]
SEMI = ("C-", "C#", "D-", "D#", "E-", "F-", "F#", "G-", "G#", "A-", "A#", "B-")


def find(rom):
    """The sound driver of this ROM, from the first family that knows it."""
    for m in FAMILIES:
        d = m.Driver.find(rom)
        if d:
            return d
    raise ValueError("no known sound driver in this ROM")


def spoiled(drv, n):
    """[(what, ROM)]: the ROM with one byte of song n changed, for testing the checker."""
    if hasattr(drv, "spoiled"):
        return drv.spoiled(n)
    song, out = drv.song(n), []
    for kind, field, by in (("note", 1, 1), ("note", 0, 1), ("volume", 0, 1)):
        for letter in ("A", "B", "C", "D", "H"):
            rows = [r for r in song.parse(letter) if r[1] == kind]
            if rows:
                at, _, _ = rows[len(rows) // 2 if kind == "note" else 0]
                a = at + (field if kind == "note" else 1)
                rom = bytearray(drv.rom)
                if kind == "volume":
                    rom[a] = 5 if rom[a] != 5 else 8    # one step may change nothing: from $13 on all are the loudest
                else:
                    rom[a] += by if rom[a] & 15 != 11 else -by
                out.append(("%s %s of channel %s at %06X" % (kind, ("length", "pitch")[field] if kind == "note" else "value", letter, a), bytes(rom)))
                break
    return out


def midi_note(kind, note):
    """MIDI number of a note byte (octave, semitone), or None."""
    if kind == "fm":
        return 12 * ((note >> 4) + 1) + (note & 15)
    if kind == "psg":
        return 12 * ((note >> 4) + 2) + (note & 15)
    return None


def note_name(kind, note):
    m = midi_note(kind, note)
    return "%s%d" % (SEMI[m % 12], m // 12 - 1) if m is not None else "%02X" % note


def play(drv, n, frames=60 * 60 * 15):
    """Play a song once, up to where every channel has reached its loop point or its end (and one more frame).
    {"channels": {letter: {"kind", "notes": [...], "loop": [from, to], "end": frame}}, "frames": length}

    A note is [frame, frames sounding, note byte, voice, volume, tied to the one before]."""
    song = drv.song(n)
    seq = drv.sequencer()
    if song.is_effect():
        seq.start_effect(n)
    else:
        seq.start(n)
    chans = {}
    for t in seq.tracks + seq.effects:
        chans[t.letter] = {"kind": t.kind, "notes": [], "loop": None, "end": None}
    done, seen, open_, places = set(), 0, {}, {}

    def close(letter, at):
        note = open_.pop(letter, None)
        if note:
            note[1] = at - note[0]

    # events carry no address: the place of a note is its track's, and a track has one note a frame at most
    while seq.t < frames and seq.playing() and len(done) < len(chans):
        seq.frame()
        for t, track, what, *more in seq.events[seen:]:
            c = chans[track.letter]
            if what in ("note", "tie", "rest"):
                places.setdefault((track.letter, track.start_of_note), t)
            if track.letter in done:
                continue
            if what in ("note", "tie"):
                last = open_.get(track.letter)
                close(track.letter, t)
                note = [t, more[0], more[1], track.voice_no, track.level, int(what == "tie")]
                if last and what == "tie" and last[2] == note[2]:
                    last[1] = 0
                    open_[track.letter] = last      # held on: one longer note
                else:
                    c["notes"].append(note)
                    open_[track.letter] = note
            elif what == "loop":
                close(track.letter, t)
                c["end"] = t
                done.add(track.letter)
            elif what == "end":
                close(track.letter, t)
                c["end"] = t
                done.add(track.letter)
            else:
                close(track.letter, t)
        seen = len(seq.events)
    for letter in list(open_):
        close(letter, seq.t)
    for t in seq.tracks + seq.effects:
        if t.letter not in chans:
            continue
        c = chans[t.letter]
        if c["end"] is None:
            c["end"] = seq.t
        loop = song.tracks[t.letter][1]
        if loop:
            c["loop"] = places.get((t.letter, first_note(drv, loop, t.kind)))
    for c in chans.values():
        if c["end"] is None:                            # a drum has taken the channel for good
            c["end"] = seq.t
    return {"number": n, "channels": chans, "frames": max(c["end"] for c in chans.values())}


def first_note(drv, at, kind):
    """Address of the first note or rest from `at` on."""
    for a, what, _ in drv.parse(at, kind):
        if what in ("note", "rest", "end"):
            return a
    return None


# ---- exports ---------------------------------------------------------------
def score(drv, n):
    """The song as text: per channel its notes and commands as they are stored, with the frame each first plays."""
    song, p = drv.song(n), play(drv, n)
    out = ["%s %02X at %06X, %s, %d frames (%.1f s)" % ("Effect" if song.is_effect() else "Song", n, song.at, drv.name,
                                                        p["frames"], p["frames"] / 59.92)]
    for letter, c in p["channels"].items():
        rows = song.parse(letter)
        out += ["", "Channel %s (%s), %06X-%06X, %d notes%s" % (
            letter, c["kind"], song.tracks[letter][0], rows[-1][0], len(c["notes"]),
            ", back to frame %s at frame %d" % (c["loop"], c["end"]) if song.tracks[letter][1] else ", ends at frame %d" % c["end"])]
        line, depth = "", 0
        for at, what, v in rows:
            if at == song.tracks[letter][1] and at != song.tracks[letter][0]:
                out, line = out + ([line] if line else []) + ["  loop point:"], ""
            if what == "note":
                word = "%s:%d" % (note_name(c["kind"], v[1]) if c["kind"] != "sample" else "hit", v[0])
            elif what == "rest":
                word = "r:%d" % v[0]
            elif what == "repeat":
                word, depth = "[%d" % v[0] if v else "[", depth + 1     # some drivers store the count here, some at the end
            elif what == "end repeat":
                word, depth = "]%d" % v[1] if v else "]", depth - 1
            elif what == "break":
                word = "/"
            elif what == "tie":
                word = "&"
            else:
                word = "{%s%s}" % (what, "".join(" %02X" % x for x in v))
            if len(line) + len(word) > 110:
                out.append(line)
                line = ""
            line = line + " " + word if line else "  " + word
        out.append(line)
    if any(c["kind"] == "fm" and c["notes"] for c in p["channels"].values()):
        used = sorted({x[3] for c in p["channels"].values() if c["kind"] == "fm" for x in c["notes"]})
        out += ["", getattr(drv, "voice_layout", "Voices (25 bytes: detune/multiple, level, attack, decay, sustain rate, sustain/release, "
                            "SSG-EG; feedback/algorithm)")]
        out += ["  %2d  %s" % (v, song.voice(v).hex(" ")) for v in used]
    return "\n".join(out) + "\n"


def notes(drv, n):
    """The song for drawing: play() with the voices and the names of the columns."""
    song, p = drv.song(n), play(drv, n)
    p["columns"] = ["frame", "length", "note", "voice", "volume", "tied", "midi"]
    for c in p["channels"].values():
        c["notes"] = [x + [midi_note(c["kind"], x[2])] for x in c["notes"]]
    p["voices"] = {v: list(song.voice(v)) for v in sorted(
        {x[3] for c in p["channels"].values() if c["kind"] == "fm" for x in c["notes"]})}
    p["driver"], p["effect"], p["frames_per_second"] = drv.name, song.is_effect(), 59.92
    return p


def _varlen(v):
    out = [v & 0x7F]
    while v >> 7:
        v >>= 7
        out.insert(0, v & 0x7F | 0x80)
    return bytes(out)


def midi(drv, n):
    """A MIDI file, one tick a frame, one track a channel. Pitches are those of the chip's frequencies; a voice
    whose operators run at a multiple can sound octaves away. Samples are on channel 10, number 35 + sample."""
    p = play(drv, n)
    tracks = [b"\0\xff\x51\x03" + int(60e6 / 59.92).to_bytes(3, "big") + b"\0\xff\x2f\0"]     # 60 ticks = 60 frames
    for i, (letter, c) in enumerate(p["channels"].items()):
        ch = 9 if c["kind"] == "sample" else i if i < 9 else i + 1
        rows = []
        for frame, length, note, voice, volume, tied in c["notes"]:
            key = midi_note(c["kind"], note)
            key = min(35 + voice, 127) if key is None else min(key, 127)
            if length > 0:
                loud = 100 if c["kind"] == "sample" else max(1, min(127, volume * (6 if c["kind"] == "fm" else 8) + 12))
                rows += [(frame, 1, bytes((0x90 | ch, key, loud)), voice), (frame + length, 0, bytes((0x80 | ch, key, 0)), None)]
        name = ("Channel %s (%s)" % (letter, c["kind"])).encode()
        data, t, program = b"\0\xff\x03" + bytes((len(name),)) + name, 0, None
        for frame, _, event, voice in sorted(rows, key=lambda r: r[:2]):
            data += _varlen(frame - t)
            if voice is not None and ch != 9 and voice != program:
                data += bytes((0xC0 | ch, voice & 0x7F)) + b"\0"
                program = voice
            data, t = data + event, frame
        tracks.append(data + b"\0\xff\x2f\0")
    return b"MThd" + struct.pack(">IHHH", 6, 1, len(tracks), 60) + b"".join(b"MTrk" + struct.pack(">I", len(t)) + t for t in tracks)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom")
    ap.add_argument("what", choices=("list", "text", "json", "midi", "samples"))
    ap.add_argument("out", nargs="?")
    ap.add_argument("--only")
    a = ap.parse_args()
    drv = find(open(a.rom, "rb").read())
    if a.what != "list" and not a.out:
        ap.error("%s needs a folder" % a.what)
    if a.what == "samples":
        os.makedirs(a.out, exist_ok=True)
        smp = drv.samples()
        for n in smp.numbers():
            data, rate = smp.decode(n), smp.rate(n)
            with open(os.path.join(a.out, "sample%02X.wav" % n), "wb") as f:
                f.write(b"RIFF" + struct.pack("<I", 36 + len(data)) + b"WAVEfmt " + struct.pack(
                    "<IHHIIHH", 16, 1, 1, rate, rate, 1, 8) + b"data" + struct.pack("<I", len(data)) + data)
            at, size, delay = smp.entry(n)
            print("%02X %06X %5d bytes %6d values, about %5d a second, %.2f s" % (n, at, size, len(data), rate, len(data) / rate))
        return 0
    for n in [int(x, 0) for x in a.only.split(",")] if a.only else drv.numbers():
        song = drv.song(n)
        if a.what == "list":
            p = play(drv, n)
            print("%02X %s %06X %6d frames %5.1f s  %s" % (
                n, "effect" if song.is_effect() else "song  ", song.at, p["frames"], p["frames"] / 59.92,
                " ".join("%s:%d" % (k, len(c["notes"])) for k, c in p["channels"].items())))
            continue
        os.makedirs(a.out, exist_ok=True)
        path = os.path.join(a.out, "%s%02X.%s" % ("effect" if song.is_effect() else "song", n,
                                                 {"text": "txt", "json": "json", "midi": "mid"}[a.what]))
        data = score(drv, n).encode() if a.what == "text" else midi(drv, n) if a.what == "midi" else json.dumps(notes(drv, n)).encode()
        with open(path, "wb") as f:
            f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
