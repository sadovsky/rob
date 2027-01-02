#!/usr/bin/env python3
"""Make a game's own sound driver play a song or an effect, alone, and log the chips. Nothing is heard.

    songplay.py game.md driver.json 0x101 --out song.chip [--frames 3600]

The game starts as usual. Then a few instructions in work RAM take over from
the game's main program, with interrupts off: they call the driver's start-up
routine and its "play" routine, and from then on its frame routine once a frame
(on line 192), as the game's own interrupt would. So the driver
runs as it is in the cartridge, and nothing else disturbs it.

driver.json says how the driver is called (68000 side):

    {"boot": 300, "stub": "FFE000", "stack": "FFFE00",
     "setup": ["04000C"], "play": "040008", "frame": ["040000", "040004"],
     "song": 256, "mailbox": "1FFF"}

A driver that has no such routine but a byte in work RAM for the next number has
"request": "FF000A" and "stop": 227 (the number that silences all) in place of "play".

With "play" as well, that routine is called once for each number, after the byte is set; for a game that hands a number
over only when it has one (its "frame" list is empty then).

"register": "d7" puts the number into that register as well, for a routine that takes it there; "lifts_mask": true is for
a routine that lets the interrupts in when it ends.

"bus": true stops the Z80 around the frame routines, for those whose caller does that in the game.

"stack_argument": true puts the number on the stack for the call as well (GEMS). A driver that
runs on the Z80 alone has an empty "frame" list, or only the routine that hands the numbers over; its "stop" is played
first.

"poke": {"FFFF98": "0000"} sets work RAM at the take-over, for a routine that waits for something which only the
game's interrupt would bring.

"play" is called with the number in D0 and --d1 in D1. "boot": frames the game
runs before the take-over. "song": what is added to a song number for songcheck.py. "mailbox": the Z80
address that takes the number of a sample. "stub" / "stack": RAM the driver does not use.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chiplog  # noqa: E402
import m68k  # noqa: E402
from retro import Core  # noqa: E402


# The line on which the frame routines are called. The line counter passes it once a frame on both kinds of
# console; the vertical blank bit would not do, it is always set while the game has the picture off.
LINE_OF_CALL = 0xC0
FIRST = 6                                   # a driver with a "request" byte gets its number in this frame


def stub(cfg, calls, at):
    """The bytes of the small program: calls = [(routine, D0, D1)], then the frame routines for ever."""
    out = bytearray()

    def put(text):
        out.extend(m68k.assemble(text, at + len(out), None))

    def jsr(routine):
        if "register" in cfg:
            put("move.l  d0,%s" % cfg["register"])
        if cfg.get("stack_argument"):       # C code: the number is the long above the return address
            put("move.l  d0,-(sp)")
        put("jsr     ($%08X).l" % routine)
        put("addq.l  #4,sp" if cfg.get("stack_argument") else "nop")
    put("move    #$2700,sr")
    put("move.w  #$8004,($C00004).l")        # a game may have frozen the line counter
    if cfg.get("lifts_mask"):
        put("move.w  #$8144,($C00004).l")    # no vertical blank interrupt
    for routine, d0, d1 in calls:
        put("move.l  #$%08X,d0" % d0)
        put("move.l  #$%08X,d1" % d1)
        jsr(routine)
        put("move    #$2700,sr")        # a start-up routine may switch the interrupts on
    loop = at + len(out)
    call = at - 12                      # a word that is not 0, then D0 and D1: a call from outside, just before the frame
    put("cmpi.b  #$%02X,($C00008).l" % LINE_OF_CALL)
    put("bne.s   $%06X" % loop)
    put("tst.w   ($%08X).l" % call)
    put("beq.s   $%06X" % (at + len(out) + 2 + (30 if cfg.get("stack_argument") else 28) +
                              2 * ("register" in cfg) + 2 * bool(cfg.get("lifts_mask"))))
    put("clr.w   ($%08X).l" % call)
    put("move.l  ($%08X).l,d0" % (call + 2))
    put("move.l  ($%08X).l,d1" % (call + 6))
    jsr(int(cfg.get("play", "0"), 16))
    put("move    #$2700,sr" if cfg.get("lifts_mask") else "nop")
    if cfg.get("bus"):
        put("move.w  #$100,($A11100).l")
        put("btst    #0,($A11100).l")
        put("bne.s   $%06X" % (at + len(out) - 8))
    for r in cfg["frame"]:
        put("jsr     ($%08X).l" % int(r, 16))
    if cfg.get("bus"):
        put("move.w  #0,($A11100).l")
    wait = at + len(out)
    put("cmpi.b  #$%02X,($C00008).l" % LINE_OF_CALL)
    put("beq.s   $%06X" % wait)
    put("bra.s   $%06X" % loop)
    return bytes(out)


def first(cfg):
    """The frame in which play() starts the number: at once, or later where the set-up has to take effect before."""
    return FIRST if "request" in cfg or "stop" in cfg or not cfg["frame"] else 0


class Player:
    """The game booted once; play() starts from there each time."""

    def __init__(self, rom, cfg, region=None, core=None, variables=None):
        self.cfg = cfg
        self.md = Core(rom, trace=True, z80=True, region=region, core=core, variables=variables)
        self.md.run(0, cfg.get("boot", 300))
        self.state = self.md.save()

    def play(self, number, d1=0, frames=3600, log=None, before=(), until=None, setup=True, dac=True, later=(), watch=None):
        """Play `number`; `before` = [(number, d1)] started first. until(md) ends it early. Returns the frames run.
        later = [(frame, number, d1)]: calls made while it plays."""
        md, cfg = self.md, self.cfg
        md.load(self.state)
        calls = [(int(r, 16), 0, 0) for r in cfg.get("setup", [])] if setup else []
        request = int(cfg["request"], 16) if "request" in cfg else None
        if request is None and ("stop" in cfg or not cfg["frame"]):     # all on the Z80: started while it runs, as the game does
            later = ([(0, cfg["stop"], 0)] if "stop" in cfg else []) + [(FIRST, number, d1)] + list(later)
        elif request is None:
            calls += [(int(cfg["play"], 16), n, d) for n, d in list(before) + [(number, d1)]]
        else:                               # silence first, then the number, each through the byte the game uses
            later = [(0, cfg["stop"], 0), (FIRST, number, d1)] + list(later)
        at = int(cfg["stub"], 16)
        md.write(at - 12, bytes(12) + stub(cfg, calls, 0xFF0000 | at & 0xFFFF))
        later = {f: (number, d) for f, number, d in later}
        for a, v in cfg.get("poke", {}).items():
            md.write(int(a, 16), bytes.fromhex(v))
        md.set_reg("a7", 0xFF0000 | int(cfg["stack"], 16) & 0xFFFF)
        md.set_reg("sr", 0x2700)
        md.set_reg("pc", 0xFF0000 | at & 0xFFFF)
        if log:
            md.chip_log(log, dac=dac, mailbox=int(cfg["mailbox"], 16) if "mailbox" in cfg else None, watch=watch)
        n = 0
        while n < frames:
            if n in later:
                number, d = later[n]
                if request is not None:
                    md.write(request, number & 0xFF)
                if request is None or "play" in cfg:
                    md.write(at - 12, b"\0\1" + number.to_bytes(4, "big") + d.to_bytes(4, "big"))
            md.run(0)
            n += 1
            if until and until(md):
                break
        if log:
            md.chip_clock()
            md.chip_log(None)
        return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom")
    ap.add_argument("driver")
    ap.add_argument("number", type=lambda x: int(x, 0))
    ap.add_argument("--d1", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--frames", type=int, default=3600)
    ap.add_argument("--region")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    p = Player(a.rom, json.load(open(a.driver)), a.region)
    p.play(a.number, a.d1, a.frames, a.out)
    print("\n".join(chiplog.summary(chiplog.read(a.out))))


if __name__ == "__main__":
    sys.exit(main())
