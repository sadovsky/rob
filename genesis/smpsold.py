#!/usr/bin/env python3
"""The older relative of SMPS on the 68000 (The Revenge of Shinobi, Streets of Rage): how to start a sound.

    soundmap.py driver game.md --out driver.json

Written from the code in the two games. Only the way in is read here; the song format has no model yet.
The borders of the kinds are those the code tests: a table may end before its last number.
"""
import re

L = b"(....)"
TAKE = re.compile(b"\x41\xf9" + L + b"\x43\xf9" + L + b"\x45\xf9" + L + b"\x3c\x3c\x00(.)\x10\x10", re.S)    # lea requests,a0; lea work,a1; lea priorities,a2; move.w #n,d6; move.b (a0),d0
STEPS = (re.compile(b"\x47\xf9" + L + b"\x4a\x39" + L + b"\x66\x00", re.S),                                   # lea tracks,a3; tst.b pause; bne.w
         re.compile(b"\x61\x00..\x4a\x39" + L + b"\x66\x00..\x47\xf9" + L + b"\x61\x00", re.S))               # bsr.w; tst.b pause; bne.w; lea tracks,a3; bsr.w
RESET = re.compile(b"\x10\x3c\x00\\\x2b\x12\x3c\x00\x80(?:\x4e\xba|\x61\x00)", re.S)                            # move.b #$2B,d0; move.b #$80,d1; call: samples on
KIND = re.compile(b"\x0c\x00\x00(.)\x65\x00(..)", re.S)                                                      # cmpi.b #n,d0; bcs.w


def driver_file(rom):
    """The same as smps.driver_file, for this driver."""
    take = TAKE.search(rom)
    if not take:
        return None
    request, work = (int.from_bytes(take[i], "big") & 0xFFFFFF for i in (1, 2))
    work &= 0xFFFF00                    # one of the two games keeps the priority one byte further on
    near = max(0, take.start() - 0x800)
    step = next((m for s in STEPS for m in s.finditer(rom, near, take.start())
                 if work + 0x40 in [int.from_bytes(x, "big") & 0xFFFFFF for x in m.groups()]), None)
    reset = RESET.search(rom, take.start(), take.start() + 0x800)
    found = list(KIND.finditer(rom, take.end(), take.end() + 0x80))
    borders = [m[1][0] for m in found]
    if not step or not reset or len(borders) not in (4, 5) or borders != sorted(borders) or borders[0] <= 0x81:
        return None
    # each kind has its routine; a kind that goes where the numbers after the last go (bra.w) is ignored by the driver
    goes = [m.start() + 6 + int.from_bytes(m[2], "big", signed=True) for m in found]
    end = found[-1].end()
    nothing = end + 2 + int.from_bytes(rom[end + 2:end + 4], "big", signed=True) if rom[end:end + 2] == b"\x60\0" else None
    names = {goes[0]: "song", goes[1]: "effect", goes[-1]: "command"}
    ranges = [(names.get(to, "sample"), lo, hi - 1) for to, lo, hi in zip(goes, [0x81] + borders, borders) if to != nothing]
    used = range(work & 0xFFFF, (work & 0xFFFF) + 0x400)
    stub = next(x for x in (0xE000, 0xD000, 0xC000) if x not in used and x + 0x200 not in used)
    return {"family": "SMPS 68000, older relative", "boot": 300, "stub": "FF%04X" % stub, "stack": "FF%04X" % (stub + 0xF00),
            "setup": ["%06X" % reset.start()], "frame": ["%06X" % step.start()], "request": "%06X" % request,
            "request_bytes": take[4][0] + 1, "stop": borders[-2] + 1, "mailbox": "1FFF", "calls": [],
            "ranges": [[k, "%X" % lo, "%X" % hi] for k, lo, hi in ranges]}


def _test():
    def made(kinds, step, priority=0):
        code = bytearray(0x3000)
        code[0x1000:0x1000 + len(step)] = step
        take = b"\x41\xf9\0\xff\xf0\x0a\x43\xf9\0\xff\xf0" + bytes([priority]) + b"\x45\xf9\0\0\x20\0\x3c\x3c\0\2\x10\x10"
        for border, to in kinds:
            take += b"\x0c\0\0" + bytes([border]) + b"\x65\0" + (to - 0x1400 - len(take) - 6).to_bytes(2, "big", signed=True)
        take += b"\x60\0" + (0x1900 - 0x1400 - len(take) - 2).to_bytes(2, "big")
        code[0x1400:0x1400 + len(take)] = take
        code[0x1600:0x160A] = b"\x10\x3c\0\x2b\x12\x3c\0\x80\x4e\xba"
        return bytes(code)
    a = b"\x47\xf9\x00\xff\xf0\x40\x4a\x39\x00\xff\xf0\x07\x66\x00"
    b = b"\x61\0\0\x24\x4a\x39\0\xff\xf0\x04\x66\0\0\x18\x47\xf9\0\xff\xf0\x40\x61\0"
    four = [(0xA0, 0x1500), (0xD0, 0x1540), (0xE0, 0x1580), (0xE4, 0x15C0)]
    for step, priority in ((a, 0), (b, 1)):
        got = driver_file(made(four, step, priority))
        assert got and (got["frame"], got["setup"], got["request"], got["request_bytes"], got["stop"]) == (["001000"], ["001600"], "FFF00A", 3, 0xE1), got
        assert got["ranges"] == [["song", "81", "9F"], ["effect", "A0", "CF"], ["sample", "D0", "DF"], ["command", "E0", "E3"]], got
    five = [(0xA0, 0x1500), (0xD0, 0x1540), (0xD8, 0x1900), (0xE0, 0x1500), (0xE4, 0x15C0)]        # one kind ignored, one more of songs
    assert [r[0] for r in driver_file(made(five, b))["ranges"]] == ["song", "effect", "song", "command"]
    assert driver_file(made(four[:2], a)) is None and driver_file(bytes(0x3000)) is None
    print("smpsold: OK")


if __name__ == "__main__":
    _test()
