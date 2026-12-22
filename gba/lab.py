#!/usr/bin/env python3
"""Experiments on a Game Boy Advance game: the bench for working out what code and RAM mean, on mGBA
(mgba.py) with the tracer.

    lab.py game.gba run "idle*300 S*5 idle*120" --save title.state --png shot.png
    lab.py game.gba strip out.png "A*2 idle*200" --every 20     # tiled pictures of the script's progress
    lab.py game.gba changes "A*2 idle*30" --from play.state     # RAM that changed
    lab.py game.gba settle ">*8 idle*20" --from play.state      # RAM before/after, ignoring flicker
    lab.py game.gba who 03001234:4 "idle*60" --from play.state  # who reads/writes RAM, hardware or ROM
    lab.py game.gba bp 08001234 "idle*60" --from play.state     # registers each time PC gets there
    lab.py game.gba calls "A*2 idle*10" --from play.state       # routines entered, with counts
    lab.py game.gba cover "idle*600 A*5" --trace game.trace.json    # merge what ran into the trace
    lab.py game.gba explore 200000 --trace game.trace.json      # coverage-guided play, any game (--seconds N caps it)
    lab.py game.gba dump 03001234 64 --from play.state
    lab.py game.gba search 2A,C8 --from play.state              # bytes in RAM

A script is a list of steps separated by spaces:

    idle*300            nothing held for 300 frames
    A>*24               A and Right held for 24 frames (^ v < > or U D, A B, L R shoulders, s = Select, S = Start)
    poke:03001234=0064  write bytes (hex, any length)
    hold:03001234=FF    keep rewriting those bytes every frame until `release`
    power               power off and on

--listing game.json names addresses in the output. States are files written by --save.
"""
import argparse
import bisect
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm  # noqa: E402
import mgba  # noqa: E402
from mgba import Core, pad  # noqa: E402


def steps(script):
    """Yield ("pad", value, frames) / ("poke", addr, bytes) / ("hold", addr, bytes) /
    ("release",) / ("power",) for a script string."""
    for tok in script.split():
        if tok.startswith("poke:") or tok.startswith("hold:"):
            addr, _, val = tok[5:].partition("=")
            yield (tok[:4], int(addr, 16), bytes.fromhex(val))
        elif tok == "release":
            yield ("release",)
        elif tok in ("power", "reset"):
            yield ("power",)
        else:
            name, _, n = tok.partition("*")
            yield ("pad", 0 if name == "idle" else pad(name), int(n or 1))


def play(gb, script, each_frame=None):
    held = {}
    for st in steps(script):
        if st[0] == "poke":
            gb.write(st[1], st[2])
        elif st[0] == "hold":
            held[st[1]] = st[2]
            gb.write(st[1], st[2])
        elif st[0] == "release":
            held.clear()
        elif st[0] == "power":
            gb.reset()
        else:
            for _ in range(st[2]):
                for a, v in held.items():
                    gb.write(a, v)
                gb.run(st[1])
                if each_frame:
                    each_frame(gb)


class Names:
    def __init__(self, path):
        self.rom, self.ram, self.starts = {}, {}, []
        if path and os.path.exists(path):
            j = disasm.load_listing(path)
            self.rom = {int(k, 16): v for k, v in j["names"].items()}
            self.ram = {int(k, 16): v["name"] for k, v in j.get("ram", {}).items() if v.get("name")}
            code = set(it[0] + disasm.BASE for it in j["items"] if it[2][0] == "c")
            self.starts = sorted(a for a, n in self.rom.items() if a in code and not n.startswith("loc_"))

    def addr(self, a):
        """A bus address, with its name if it has one."""
        n = self.ram.get(a) or disasm.HW.get(a)
        return "%08X %s" % (a, n) if n else "%08X" % a

    def code(self, a):
        """An instruction's address with the routine it is in."""
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and a - self.starts[i] < 0x2000:
            s = self.starts[i]
            return "%08X %s%s" % (a, self.rom[s], "+%X" % (a - s) if a != s else "")
        return "%08X" % a


def ram_addr(i):
    """Offset in ram_bytes() -> bus address"""
    return 0x02000000 + i if i < 0x40000 else 0x03000000 + i - 0x40000


def open_core(a, trace=False, video=False):
    gb = Core(a.rom, trace=trace, video=video)
    if a.start:
        gb.load_file(a.start)
    return gb


def cmd_run(a):
    gb = open_core(a, video=True)
    play(gb, a.args[0] if a.args else "")
    print("frame %d" % gb.frame)
    if a.save:
        gb.save_file(a.save)
    if a.png:
        gb.png(a.png, a.scale)


def cmd_strip(a):
    """One picture of the script's progress: a frame every --every frames, tiled --cols across."""
    gb = open_core(a, video=True)
    shots = []
    start = gb.frame

    def frame(gb):
        if (gb.frame - start) % a.every == 0:
            shots.append((gb.frame,) + gb.rgb())

    play(gb, a.args[1], frame)
    if not shots or shots[-1][0] != gb.frame:
        shots.append((gb.frame,) + gb.rgb())
    w, h = shots[-1][1], max(sh[2] for sh in shots)
    shots = [(f, d.ljust(w * h * 3, b"\0") if sw == w else b"\0" * (w * h * 3)) for f, sw, sh, d in shots]
    cols = min(a.cols, len(shots))
    rows = (len(shots) + cols - 1) // cols
    buf = bytearray()
    for r in range(rows):
        for y in range(h):
            for c in range(cols):
                k = r * cols + c
                buf += shots[k][1][y * w * 3:(y + 1) * w * 3] if k < len(shots) else b"\0" * (w * 3)
    mgba.write_png(a.args[0], w * cols, h * rows, bytes(buf), a.scale)
    print("frame %d; %d pictures at frames %s" % (gb.frame, len(shots), " ".join(str(s[0]) for s in shots)))
    if a.save:
        gb.save_file(a.save)


def cmd_changes(a):
    """Every RAM byte that changed during the script: first and last value and how often."""
    gb = open_core(a)
    before = gb.ram_bytes()
    last = [before]
    counts = {}

    def frame(gb):
        now = gb.ram_bytes()
        prev = last[0]
        if now != prev:
            for p in range(0, len(now), 256):
                if now[p:p + 256] != prev[p:p + 256]:
                    for i in range(p, p + 256):
                        if now[i] != prev[i]:
                            counts[i] = counts.get(i, 0) + 1
        last[0] = now

    play(gb, a.args[0], frame)
    names = Names(a.listing)
    after = last[0]
    print("frame %d: %d bytes changed" % (gb.frame, len(counts)))
    for i in sorted(counts):
        if a.max and counts[i] > a.max:
            continue
        print("%s  %02X -> %02X  changed %d time%s" % (names.addr(ram_addr(i)), before[i], after[i], counts[i],
                                                       "" if counts[i] == 1 else "s"))


def cmd_settle(a):
    """RAM bytes that differ between the start and the end of the script, shown as runs."""
    gb = open_core(a)
    before = gb.ram_bytes()
    play(gb, a.args[0])
    after = gb.ram_bytes()
    names = Names(a.listing)
    size = len(after)
    i = n = 0
    while i < size:
        if before[i] != after[i]:
            j = i
            while j < size and j - i < 16 and (before[j] != after[j] or (j + 1 < size and before[j + 1] != after[j + 1])):
                j += 1
            print("%s  %s -> %s" % (names.addr(ram_addr(i)), before[i:j].hex(), after[i:j].hex()))
            n += j - i
            i = j
        else:
            i += 1
    print("frame %d: %d bytes differ" % (gb.frame, n))


def _range(spec):
    """'03001234:4' -> address range"""
    addr, _, ln = spec.partition(":")
    lo = int(addr, 16)
    return lo, lo + int(ln or 1) - 1


def cmd_who(a):
    gb = open_core(a, trace=True)
    lo, hi = _range(a.args[0])
    gb.watch(lo, hi, a.kinds)
    play(gb, a.args[1])
    names = Names(a.listing)
    by = {}
    evs = gb.events()
    for e in evs:
        got = by.setdefault((e.addr, e.pc, e.type, e.size), [0, e.frame, e.value, e.value])
        got[0] += 1
        got[3] = e.value
    print("%d accesses%s" % (len(evs), ", %d more not kept" % gb.lost if gb.lost else ""))
    for (ad, pc, typ, size), (n, first, v0, v1) in sorted(by.items()):
        val = "" if typ == mgba.T_READ else "  value %X%s" % (v0, " .. %X" % v1 if v1 != v0 else "")
        print("%s %2d-bit %-22s x%-5d first frame %d%s   at %s" % (
            {mgba.T_READ: "read ", mgba.T_WRITE: "write", mgba.T_EXEC: "exec "}[typ], size * 8, names.addr(ad), n, first, val, names.code(pc)))
    if a.log:
        for e in evs[:a.limit]:
            print(e)


def cmd_bp(a):
    gb = open_core(a, trace=True)
    gb.watch(int(a.args[0], 16), None, "x")
    play(gb, a.args[1])
    evs = gb.events()
    print("%d hits" % len(evs))
    for e in evs[:a.limit]:
        print(e)


def cmd_calls(a):
    gb = open_core(a, trace=True)
    gb.counting(True)
    play(gb, a.args[0])
    names = Names(a.listing)
    counts = {k + disasm.BASE: v for k, v in gb.counts().items()}
    for s, n in ([(s, counts[s]) for s in names.starts if s in counts] if names.starts else sorted(counts.items())):
        print("%-46s x%d" % (names.code(s), n))


def _save_trace(a, gb):
    out = disasm.save_trace(a.trace, gb.cdl(), gb.readers(), gb.edges(), gb.ram_code())
    print("frame %d; trace now has %d Thumb and %d ARM instructions, %d runs of reads, %d edges, %d pieces of code in RAM" % (
        gb.frame, sum((hi - lo) // 2 + 1 for lo, hi in out["thumb"]), sum((hi - lo) // 4 + 1 for lo, hi in out["arm"]), len(out["reads"]),
        len(out["edges"]), len(out["ram"])))


def cmd_cover(a):
    gb = open_core(a, trace=True)
    play(gb, a.args[0] if a.args else "")
    _save_trace(a, gb)
    if a.save:
        gb.save_file(a.save)


def cmd_explore(a):
    """Coverage-guided play with no per-game script: keep a pool of save states,
    go back to one, press buttons at random for a while, and keep the result
    when it ran code that had not run before. Favours states that found
    something recently. Writes the trace (and --save the deepest state)."""
    budget = int(a.args[0]) if a.args else 200000
    rng = random.Random(a.seed)
    gb = open_core(a, trace=True)
    if len(a.args) > 1:
        play(gb, a.args[1])
    covered = gb.covered            # instructions seen so far
    pool = [[gb.save(), 1.0, gb.frame]]
    best = covered()
    used = 0
    buttons = ["A", "B", "S", ">", "<", "^", "v", "A>", "B>", "B<", "AB", ">v", "<v", ">^", "L", "R", "s", "AR", ""]
    weights = [7, 5, 1.5, 5, 2, 2, 2, 4, 4, 2, 1, 1, 1, 1, .7, .7, .4, .7, 3]
    report = budget // 10 or 1
    next_report = report
    deadline = time.time() + a.seconds if a.seconds else None
    while used < budget and not (deadline and time.time() > deadline):
        tot = sum(p[1] for p in pool)
        r = rng.random() * tot
        for entry in pool:
            r -= entry[1]
            if r <= 0:
                break
        gb.load(entry[0])
        burst = rng.choice((120, 300, 600, 1200))
        done = 0
        mash = rng.random() < 0.3       # alternate press and release: menus and text boxes want fresh presses
        while done < burst:
            b = rng.choices(buttons, weights)[0]
            k = rng.choice((1, 2, 4, 8, 16, 30, 60))
            if mash:
                for i in range(0, k, 2):
                    gb.run(b, 1)
                    gb.run(0, 1)
                done += k + (k & 1)
            else:
                gb.run(b, k)
                done += k
        used += done
        now = covered()
        if now > best:
            gain = now - best
            best = now
            pool.append([gb.save(), 1.0 + min(gain, 400) / 20.0, gb.frame])
            entry[1] = min(entry[1] * 1.3, 12.0)
            if len(pool) > a.pool:
                # forget the least promising state, never the first
                worst = min(range(1, len(pool) - 1), key=lambda i: pool[i][1])
                pool.pop(worst)
        else:
            entry[1] = max(entry[1] * 0.93, 0.05)
        if used >= next_report:
            print("%8d frames: %d instructions, %d states, deepest frame %d" % (
                used, best, len(pool), max(p[2] for p in pool)), flush=True)
            next_report += report
    deepest = max(pool, key=lambda p: p[2])
    gb.load(deepest[0])
    _save_trace(a, gb)
    if a.save:
        gb.save_file(a.save)


def cmd_dump(a):
    gb = open_core(a)
    if len(a.args) > 2:
        play(gb, a.args[2])
    lo, n = int(a.args[0], 16), int(a.args[1], 0)
    data = gb.read(lo, n)
    for i in range(0, n, 16):
        row = data[i:i + 16]
        print("%08X  %-48s %s" % (lo + i, " ".join("%02X" % b for b in row),
                                  "".join(chr(b) if 32 <= b < 127 else "." for b in row)))


def cmd_search(a):
    gb = open_core(a)
    if len(a.args) > 1:
        play(gb, a.args[1])
    needle = bytes.fromhex(a.args[0].replace(",", ""))
    ram = gb.ram_bytes()
    i = ram.find(needle)
    while i >= 0:
        print("%08X" % ram_addr(i))
        i = ram.find(needle, i + 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom")
    ap.add_argument("cmd", choices=["run", "strip", "changes", "settle", "who", "bp", "calls", "cover", "explore",
                                    "dump", "search"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--from", dest="start", help="state file to start from")
    ap.add_argument("--save", help="state file to write at the end")
    ap.add_argument("--png")
    ap.add_argument("--scale", type=int, default=2)
    ap.add_argument("--listing")
    ap.add_argument("--trace")
    ap.add_argument("--kinds", default="rw")
    ap.add_argument("--log", action="store_true", help="who: print every access")
    ap.add_argument("--max", type=int, default=0, help="changes: skip bytes that changed more often")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--every", type=int, default=30, help="strip: frames between pictures")
    ap.add_argument("--cols", type=int, default=6, help="strip: pictures across")
    ap.add_argument("--seed", type=int, default=1, help="explore: random seed")
    ap.add_argument("--pool", type=int, default=200, help="explore: states kept")
    ap.add_argument("--seconds", type=float, default=0, help="explore: stop after this long even if frames remain")
    a = ap.parse_args()
    globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
