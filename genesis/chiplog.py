#!/usr/bin/env python3
"""Every write to the sound chips of a Genesis: log it, read it, turn it into a VGM file. Nothing is played.

    chiplog.py record game.md --script "movie:run.bk2" --out run.chip [--from play.state]
    chiplog.py show run.chip [--from-frame N] [--frames N] [--dac]     # as text, frame by frame
    chiplog.py sum run.chip                         # what was written by whom
    chiplog.py vgm run.chip out.vgm [--pal] [--trim]    # the usual file form for such logs
    chiplog.py unvgm in.vgm out.chip                # and back, with the coarser clock of the VGM form
    chiplog.py --test

A log is a row of 16-byte records: clock (u64, master clocks of the console
since the log began), program counter (u32), port (0-3: $A04000-$A04003 of the
YM2612, 4: the PSG at $C00011, 5: the YM2612 was reset, 6: the
68000 wrote a command for the sample player into Z80 RAM, 7 and 8: the Z80
wrote the first or second byte of a watched word of its RAM), value, who (0 the
68000, 1 the Z80), and the number of the Z80 program (z80trace.py). A frame is
262 lines (313 on a PAL console) of 3420 clocks.

The VGM form (VGM specification, version 1.50) counts time in 1/44100 s, about
1217 clocks, and stores a register and its value in one command. The order of
the writes stays; two writes closer than that share a moment. A reset of the
YM2612 has no command there: it is written as key-off on all channels, sample
output off and all volumes at their lowest. The log keeps what the VGM drops.
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
RECORD = struct.Struct("<QIBBBB")
CLOCK = {False: 53693175, True: 53203424}
LINE = 3420
LINES = {False: 262, True: 313}
RATE = 44100
NOTES = ("C-", "C#", "D-", "D#", "E-", "F-", "F#", "G-", "G#", "A-", "A#", "B-")
FM_CHANNEL = {0: 0, 1: 1, 2: 2, 4: 3, 5: 4, 6: 5}


def read(path):
    """[(clock, pc, port, value, who, image)]"""
    data = open(path, "rb").read()
    return list(RECORD.iter_unpack(data[:len(data) // 16 * 16]))


def write(path, rows):
    with open(path, "wb") as f:
        for r in rows:
            f.write(RECORD.pack(*r))


def registers(rows):
    """The log as register writes: (clock, chip, register, value, who, pc). chip "fm": register 0x00-0xB6 for
    channels 1-3 and 0x100 more for 4-6; "psg": register 0-7 (tone and volume of channels 0-3) with the byte
    written as value and None as register for a byte that only continues the last one; "reset"."""
    latch, psg = [0, 0], 0
    for clock, pc, port, value, who, _ in rows:
        if port in (0, 2):
            latch = [port >> 1, value]          # the chip has one address latch for both halves
        elif port in (1, 3):
            yield clock, "fm", latch[1] | (port >> 1) << 8, value, who, pc
        elif port == 4:
            if value & 0x80:
                psg = value >> 4 & 7
            yield clock, "psg", psg if value & 0x80 else psg | 8, value, who, pc
        elif port == 6:
            yield clock, "mail", 0, value, who, pc
        elif port in (7, 8):
            yield clock, "watch", port - 7, value, who, pc
        else:
            yield clock, "reset", 0, 0, who, pc


def reg_name(chip, reg, value):
    """A register write in words."""
    if chip == "reset":
        return "YM2612 reset"
    if chip == "watch":
        return "the Z80 wrote %02X to the watched %s byte" % (value, ("first", "second")[reg])
    if chip == "mail":
        return "command %02X for the Z80" % value
    if chip == "psg":
        ch = reg >> 1 & 3
        if reg & 8:
            return "PSG %d %s high bits %02X" % (ch + 1, "volume" if reg & 1 else "tone", value & 0x3F)
        if reg & 1:
            return "PSG %d volume -%d" % (ch + 1, value & 15)
        return "PSG noise mode %d" % (value & 7) if ch == 3 else "PSG %d tone low bits %X" % (ch + 1, value & 15)
    half, r = reg >> 8, reg & 0xFF
    if r == 0x28:
        ch = FM_CHANNEL.get(value & 7)
        return "FM %s key %s" % (ch + 1 if ch is not None else "?", "".join("1234"[k] if value >> 4 + k & 1 else "-" for k in range(4)))
    if r < 0x30:
        return {0x22: "LFO", 0x24: "timer A high", 0x25: "timer A low", 0x26: "timer B", 0x27: "mode and timers",
                0x2A: "DAC", 0x2B: "DAC on/off"}.get(r, "register %02X" % r) + " %02X" % value
    if r & 3 == 3:
        return "FM register %03X %02X" % (reg, value)
    ch = (r & 3) + 3 * half + 1
    if r < 0xA0:
        what = {3: "detune/multiple", 4: "level", 5: "attack", 6: "decay", 7: "sustain rate", 8: "sustain/release", 9: "SSG"}[r >> 4]
        return "FM %d op %d %s %02X" % (ch, (0, 2, 1, 3)[r >> 2 & 3] + 1, what, value)
    what = {0xA0: "frequency low", 0xA4: "frequency high", 0xA8: "channel 3 frequency low", 0xAC: "channel 3 frequency high",
            0xB0: "feedback/algorithm", 0xB4: "pan/LFO"}.get(r & 0xFC, "register")
    return "FM %d %s %02X" % (ch, what, value)


def to_vgm(rows, pal=False, trim=False, end=None):
    """The log as the bytes of a VGM 1.50 file."""
    out = bytearray()
    start = rows[0][0] if trim and rows else 0
    done = 0

    def wait(clock):
        nonlocal done
        due = (clock - start) * RATE // CLOCK[pal]
        n = due - done
        done = max(done, due)
        while n > 0:
            k = min(n, 65535)
            if k <= 16:
                out.append(0x70 + k - 1)
            else:
                out.extend(b"\x61" + struct.pack("<H", k))
            n -= k

    for clock, chip, reg, value, _, _ in registers(rows):
        wait(clock)
        if chip == "fm":
            out.extend((0x53 if reg & 0x100 else 0x52, reg & 0xFF, value))
        elif chip == "psg":
            out.extend((0x50, value))
        elif chip == "reset":
            for ch in FM_CHANNEL:
                out.extend((0x52, 0x28, ch))
            out.extend((0x52, 0x2B, 0))
            for half in (0x52, 0x53):
                for r in range(0x40, 0x50):
                    if r & 3 != 3:
                        out.extend((half, r, 0x7F))
    wait(end if end is not None else rows[-1][0] if rows else 0)
    out.append(0x66)
    head = bytearray(0x40)
    head[0:4] = b"Vgm "
    struct.pack_into("<I", head, 0x04, len(head) + len(out) - 4)
    struct.pack_into("<I", head, 0x08, 0x150)
    struct.pack_into("<I", head, 0x0C, CLOCK[pal] // 15)        # PSG
    struct.pack_into("<I", head, 0x18, done)
    struct.pack_into("<I", head, 0x24, 50 if pal else 60)
    struct.pack_into("<HBB", head, 0x28, 0x0009, 16, 0)         # the noise of Sega's PSG
    struct.pack_into("<I", head, 0x2C, CLOCK[pal] // 7)         # YM2612
    struct.pack_into("<I", head, 0x34, 0x40 - 0x34)
    return bytes(head + out)


def from_vgm(data):
    """Log records of a VGM file (YM2612 and PSG commands only)."""
    if data[:2] == b"\x1f\x8b":
        import gzip
        data = gzip.decompress(data)
    if data[:4] != b"Vgm ":
        raise ValueError("not a VGM file")
    version = struct.unpack_from("<I", data, 8)[0]
    pal = struct.unpack_from("<I", data, 0x24)[0] == 50
    a = 0x34 + (struct.unpack_from("<I", data, 0x34)[0] or 0xC) if version >= 0x150 else 0x40
    t, out, bank, at = 0, [], b"", 0

    def add(port, value):
        out.append((-(-t * CLOCK[pal] // RATE), 0, port, value, 0, 255))
    while a < len(data):
        c = data[a]
        if c == 0x66:
            break
        if c in (0x52, 0x53):
            add((c & 1) * 2, data[a + 1])
            add((c & 1) * 2 + 1, data[a + 2])
            a += 3
        elif c == 0x50:
            add(4, data[a + 1])
            a += 2
        elif c == 0x61:
            t += data[a + 1] | data[a + 2] << 8
            a += 3
        elif c in (0x62, 0x63):
            t += 735 if c == 0x62 else 882
            a += 1
        elif c >> 4 == 7:
            t += (c & 15) + 1
            a += 1
        elif c >> 4 == 8:
            add(0, 0x2A)
            add(1, bank[at] if at < len(bank) else 0x80)
            at += 1
            t += c & 15
            a += 1
        elif c == 0x67:
            n = struct.unpack_from("<I", data, a + 3)[0]
            if data[a + 2] == 0:
                bank += data[a + 7:a + 7 + n]
            a += 7 + n
        elif c == 0xE0:
            at = struct.unpack_from("<I", data, a + 1)[0]
            a += 5
        else:
            a += {3: 2, 4: 2, 5: 3, 0xA: 3, 0xB: 3, 0xC: 4, 0xD: 4, 0xE: 5, 0xF: 5}.get(c >> 4, 1)
    return out


def record(rom, script, out, start=None, core=None):
    import lab
    from retro import Core
    md = Core(rom, trace=True, z80=True, core=core)
    if start:
        md.load_file(start)
    md.chip_log(out)
    lab.play(md, script)
    n, clock = md.chip_clock()
    md.chip_log(None)
    return n, clock, md


def show(rows, first=0, count=None, dac=False, pal=False):
    size = LINE * LINES[pal]
    now, dacs = None, 0
    for clock, chip, reg, value, who, pc in registers(rows):
        f = clock // size
        if f < first or count is not None and f >= first + count:
            continue
        if f != now:
            if dacs:
                yield "        %d writes to the DAC" % dacs
            now, dacs = f, 0
            yield "frame %d" % f
        if chip == "fm" and reg & 0xFF == 0x2A and not dac:
            dacs += 1
            continue
        yield "  %7d  %s %06X  %s" % (clock % size, "Z80 " if who else "68k ", pc, reg_name(chip, reg, value))
    if dacs:
        yield "        %d writes to the DAC" % dacs


def summary(rows):
    by = {}
    for clock, chip, reg, value, who, pc in registers(rows):
        kind = "DAC samples" if chip == "fm" and reg & 0xFF == 0x2A else {"fm": "YM2612", "psg": "PSG", "reset": "YM2612 reset", "mail": "command to the Z80"}[chip]
        k = ("Z80" if who else "68000", kind)
        by[k] = by.get(k, 0) + 1
    last = rows[-1][0] if rows else 0
    return ["%d records, %.1f s" % (len(rows), last / CLOCK[False])] + ["%-6s %-13s %d" % (w, k, n) for (w, k), n in sorted(by.items())]


def test():
    rows = [(0, 1, 0, 0x28, 0, 0), (100, 1, 1, 0xF0, 0, 0), (5000, 2, 2, 0xA4, 1, 1), (5100, 2, 3, 0x22, 1, 1), (900000, 3, 4, 0x9F, 0, 1),
            (900000, 3, 0, 0x2A, 1, 1), (90000000, 3, 1, 0x80, 1, 1)]
    bad = []
    regs = [r[1:4] for r in registers(rows)]
    if regs != [("fm", 0x28, 0xF0), ("fm", 0x1A4, 0x22), ("psg", 1, 0x9F), ("fm", 0x2A, 0x80)]:
        bad.append("registers %r" % regs)
    back = from_vgm(to_vgm(rows))
    if [r[1:4] for r in registers(back)] != regs:
        bad.append("VGM and back")
    for a, b in zip(registers(rows), registers(back)):
        if not 0 <= a[0] - b[0] < CLOCK[False] / RATE + 1:
            bad.append("time %d became %d" % (a[0], b[0]))
    if reg_name("fm", 0x28, 0xF5) != "FM 5 key 1234":
        bad.append(reg_name("fm", 0x28, 0xF5))
    print("chiplog: " + ("FAILED: " + "; ".join(bad) if bad else "OK"))
    return 1 if bad else 0


def main():
    if sys.argv[1:] == ["--test"]:
        return test()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["record", "show", "sum", "vgm", "unvgm"])
    ap.add_argument("file")
    ap.add_argument("out", nargs="?")
    ap.add_argument("--script")
    ap.add_argument("--out", dest="log")
    ap.add_argument("--from", dest="start")
    ap.add_argument("--from-frame", type=int, default=0)
    ap.add_argument("--frames", type=int)
    ap.add_argument("--dac", action="store_true")
    ap.add_argument("--pal", action="store_true")
    ap.add_argument("--trim", action="store_true", help="vgm: start at the first write")
    a = ap.parse_args()
    if a.cmd == "record":
        n, clock, _ = record(a.file, a.script, a.log or a.out, a.start)
        print("%d writes in %.1f s" % (n, clock / CLOCK[a.pal]))
    elif a.cmd == "show":
        for ln in show(read(a.file), a.from_frame, a.frames, a.dac, a.pal):
            print(ln)
    elif a.cmd == "sum":
        print("\n".join(summary(read(a.file))))
    elif a.cmd == "vgm":
        with open(a.out, "wb") as f:
            f.write(to_vgm(read(a.file), a.pal, a.trim))
    else:
        write(a.out, from_vgm(open(a.file, "rb").read()))


if __name__ == "__main__":
    sys.exit(main())
