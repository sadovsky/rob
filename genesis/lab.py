#!/usr/bin/env python3
"""Experiments on a Genesis game: the bench for working out what code and RAM
mean, on the Genesis Plus GX core (retro.py) with the tracer (trace.c).

    lab.py game.md run "idle*600 S*5 idle*120" --save title.state --png shot.png
    lab.py game.md strip out.png "A*2 idle*200" --every 20      # tiled pictures of the script's progress
    lab.py game.md changes "A*2 idle*30" --from play.state      # RAM that changed
    lab.py game.md settle "v*8 idle*20" --from play.state       # RAM before/after, ignoring flicker
    lab.py game.md who FFC100:2 "idle*60" --from play.state     # who reads/writes RAM (or ROM)
    lab.py game.md bp 00A2F4 "idle*60" --from play.state        # registers each time PC gets there
    lab.py game.md calls "A*2 idle*10" --from play.state        # routines entered, with counts
    lab.py game.md cover "movie:run.bk2" --trace game.trace.json  # merge what ran into the trace
    lab.py game.md dump FFC100 64 --from play.state
    lab.py game.md search 2A,00C8 --from play.state             # bytes / big-endian words in RAM

A script is a list of steps separated by spaces:

    idle*300        nothing held for 300 frames
    A>*24           A and Right held for 24 frames (U D L R or ^ v < >, A B C S)
    poke:FFC100=0064    write bytes to RAM (hex, any length)
    hold:FFC100=FF  keep rewriting those bytes every frame until `release`
    movie:run.bk2   play a movie (.bk2/.gmv); movie:run.bk2:100-2000 plays those frames
    reset           the console's reset button

--listing game.json names addresses in the output. States are files written by
--save (the core's own state plus a frame number).
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import movie as movielib  # noqa: E402
import retro  # noqa: E402
from retro import Core, pad  # noqa: E402

BOOT_FRAMES = 100       # by then a boot-time ROM checksum is over (see forget_data)


def steps(script):
    """Yield ("pad", value, frames) / ("poke", addr, bytes) / ("hold", addr, bytes) /
    ("release",) / ("reset",) for a script string."""
    for tok in script.split():
        if tok.startswith("poke:") or tok.startswith("hold:"):
            addr, _, val = tok[5:].partition("=")
            yield (tok[:4], int(addr, 16), bytes.fromhex(val))
        elif tok == "release":
            yield ("release",)
        elif tok == "reset":
            yield ("reset",)
        elif tok.startswith("movie:"):
            parts = tok[6:].split(":")
            frames, _ = movielib.load(parts[0])
            lo, hi = 0, len(frames)
            if len(parts) > 1:
                a, _, b = parts[1].partition("-")
                lo, hi = int(a or 0), int(b) if b else len(frames)
            for f in frames[lo:hi]:
                if f in ("reset", "power"):
                    yield ("reset",)
                else:
                    yield ("pad", f[0], 1, f[1])
        else:
            name, _, n = tok.partition("*")
            yield ("pad", 0 if name == "idle" else pad(name), int(n or 1), 0)


def play(md, script, each_frame=None):
    held = {}
    for st in steps(script):
        if st[0] == "poke":
            md.write(st[1], st[2])
        elif st[0] == "hold":
            held[st[1]] = st[2]
            md.write(st[1], st[2])
        elif st[0] == "release":
            held.clear()
        elif st[0] == "reset":
            md.reset()
        else:
            for _ in range(st[2]):
                for a, v in held.items():
                    md.write(a, v)
                md.run(st[1], 1, st[3])
                if each_frame:
                    each_frame(md)


class Names:
    def __init__(self, path):
        self.names, self.starts = {}, []
        if path and os.path.exists(path):
            j = json.load(open(path))
            self.names = {int(k, 16): v for k, v in j["names"].items()}
            for k, v in j.get("ram", {}).items():
                if v.get("name"):
                    self.names[int(k, 16)] = v["name"]
            self.starts = sorted(a for a, n in self.names.items() if a < 0x400000 and not n.startswith("loc_")
                                 and not n.startswith("dat_"))

    def addr(self, a):
        n = self.names.get(a)
        return "%06X %s" % (a, n) if n else "%06X" % a

    def code(self, pc):
        """PC with the routine it is in."""
        import bisect
        i = bisect.bisect_right(self.starts, pc) - 1
        if i >= 0 and pc - self.starts[i] < 0x1000:
            s = self.starts[i]
            return "%06X %s%s" % (pc, self.names[s], "+%X" % (pc - s) if pc != s else "")
        return "%06X" % pc


def open_core(a, trace=False, video=False):
    md = Core(a.rom, trace=trace, video=video)
    if a.start:
        md.load_file(a.start)
    return md


def cmd_run(a):
    md = open_core(a, video=bool(a.png))
    play(md, a.args[0] if a.args else "")
    print("frame %d" % md.frame)
    if a.save:
        md.save_file(a.save)
    if a.png:
        md.png(a.png, a.scale)


def cmd_strip(a):
    """One picture of the script's progress: a frame every --every frames, tiled --cols across."""
    md = open_core(a, video=True)
    shots = []

    def frame(md):
        if (md.frame - start) % a.every == 0:
            shots.append((md.frame,) + md.rgb())

    start = md.frame
    play(md, a.args[1], frame)
    if not shots or shots[-1][0] != md.frame:
        shots.append((md.frame,) + md.rgb())
    w0, h0 = max(s[1] for s in shots), max(s[2] for s in shots)
    cols = min(a.cols, len(shots))
    rows = (len(shots) + cols - 1) // cols
    buf = bytearray()
    for r in range(rows):
        for y in range(h0):
            for c in range(cols):
                k = r * cols + c
                if k < len(shots) and y < shots[k][2]:
                    _, w, h, rgb = shots[k]
                    buf += rgb[y * w * 3:(y + 1) * w * 3].ljust(w0 * 3, b"\0")
                else:
                    buf += b"\0" * (w0 * 3)
    retro.write_png(a.args[0], w0 * cols, h0 * rows, bytes(buf))
    print("frame %d; %d pictures at frames %s" % (md.frame, len(shots), " ".join(str(s[0]) for s in shots)))
    if a.save:
        md.save_file(a.save)


def cmd_changes(a):
    """Every RAM byte that changed during the script: first and last value and how often."""
    md = open_core(a)
    before = md.ram_bytes()
    last = [before]
    counts = {}

    def frame(md):
        now = md.ram_bytes()
        prev = last[0]
        if now != prev:
            for i in range(0x10000):
                if now[i] != prev[i]:
                    counts[i] = counts.get(i, 0) + 1
        last[0] = now

    play(md, a.args[0], frame)
    names = Names(a.listing)
    after = last[0]
    print("frame %d: %d bytes changed" % (md.frame, len(counts)))
    for i in sorted(counts):
        if a.max and counts[i] > a.max:
            continue
        print("%s  %02X -> %02X  changed %d time%s" % (names.addr(0xFF0000 + i), before[i], after[i], counts[i],
                                                       "" if counts[i] == 1 else "s"))


def cmd_settle(a):
    """RAM bytes that differ between the start and the end of the script, shown as runs."""
    md = open_core(a)
    before = md.ram_bytes()
    play(md, a.args[0])
    after = md.ram_bytes()
    names = Names(a.listing)
    i = 0
    n = 0
    while i < 0x10000:
        if before[i] != after[i]:
            j = i
            while j < 0x10000 and j - i < 16 and (before[j] != after[j] or (j + 1 < 0x10000 and before[j + 1] != after[j + 1])):
                j += 1
            print("%s  %s -> %s" % (names.addr(0xFF0000 + i), before[i:j].hex(), after[i:j].hex()))
            n += j - i
            i = j
        else:
            i += 1
    print("frame %d: %d bytes differ" % (md.frame, n))


def cmd_who(a):
    md = open_core(a, trace=True)
    spec, script = a.args
    addr, _, ln = spec.partition(":")
    lo = int(addr, 16)
    hi = lo + int(ln or 1) - 1
    md.watch(lo, hi, a.kinds)
    play(md, script)
    names = Names(a.listing)
    by = {}
    evs = md.events()
    for e in evs:
        k = (e.pc, e.type, e.addr, e.width)
        got = by.setdefault(k, [0, e.frame, e.value, e.value])
        got[0] += 1
        got[3] = e.value
    print("%d accesses%s" % (len(evs), ", %d lost (buffer full)" % md.lost if md.lost else ""))
    for (pc, typ, ad, width), (n, first, v0, v1) in sorted(by.items(), key=lambda kv: (kv[0][2], kv[0][0])):
        print("%s %s.%d  x%-5d first frame %d  value %0*X%s   at %s" % (
            {"r": "read ", "w": "write"}[typ], names.addr(ad), width, n, first, width * 2, v0,
            " .. %0*X" % (width * 2, v1) if v1 != v0 else "", names.code(pc)))
    if a.log:
        for e in evs:
            print(e)


def cmd_bp(a):
    md = open_core(a, trace=True)
    md.watch(int(a.args[0], 16), None, "x")
    play(md, a.args[1])
    evs = md.events()
    print("%d hits" % len(evs))
    for e in evs[:a.limit]:
        print(e)


def cmd_calls(a):
    md = open_core(a, trace=True)
    md.counting(True)
    play(md, a.args[0])
    names = Names(a.listing)
    counts = md.counts()
    if names.starts:
        entries = [(s, counts[s]) for s in names.starts if s in counts]
    else:
        entries = sorted(counts.items())
    for s, n in entries:
        print("%-40s x%d" % (names.addr(s), n))


def cmd_cover(a):
    import disasm
    md = Core(a.rom, trace=True)
    booting = not a.start
    if a.start:
        md.load_file(a.start)

    def frame(md):
        # the boot-time checksum reads the whole ROM: drop those data flags once it is over
        if booting and md.frame == BOOT_FRAMES:
            md.forget_data()

    play(md, a.args[0] if a.args else "", frame)
    out = disasm.save_trace(a.trace, md.cdl(), md.readers(), md.edges())
    print("frame %d; trace now has %d instructions, %d data runs, %d indirect edges" % (
        md.frame, len(out["code"]), len(out["data"]), len(out["edges"])))
    if a.save:
        md.save_file(a.save)


def cmd_dump(a):
    md = open_core(a)
    if len(a.args) > 2:
        play(md, a.args[2])
    lo, n = int(a.args[0], 16), int(a.args[1], 0)
    data = md.read(lo, n)
    for i in range(0, n, 16):
        row = data[i:i + 16]
        print("%06X  %-48s %s" % ((lo + i) & 0xFFFFFF, " ".join("%02X" % b for b in row),
                                  "".join(chr(b) if 32 <= b < 127 else "." for b in row)))


def cmd_search(a):
    md = open_core(a)
    if len(a.args) > 1:
        play(md, a.args[1])
    needle = bytes.fromhex(a.args[0].replace(",", ""))
    ram = md.ram_bytes()
    i = ram.find(needle)
    while i >= 0:
        print("%06X" % (0xFF0000 + i))
        i = ram.find(needle, i + 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom")
    ap.add_argument("cmd", choices=["run", "strip", "changes", "settle", "who", "bp", "calls", "cover", "dump", "search"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--from", dest="start", help="state file to start from")
    ap.add_argument("--save", help="state file to write at the end")
    ap.add_argument("--png")
    ap.add_argument("--scale", type=int, default=1)
    ap.add_argument("--listing")
    ap.add_argument("--trace")
    ap.add_argument("--kinds", default="rw")
    ap.add_argument("--log", action="store_true", help="who: print every access")
    ap.add_argument("--max", type=int, default=0, help="changes: skip bytes that changed more often")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--every", type=int, default=30, help="strip: frames between pictures")
    ap.add_argument("--cols", type=int, default=4, help="strip: pictures across")
    a = ap.parse_args()
    globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
