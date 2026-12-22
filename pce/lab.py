#!/usr/bin/env python3
"""Experiments on a TurboGrafx-16 / PC Engine game: the bench for working out
what code and RAM mean, on Mednafen's PC Engine core (pce.py) with the tracer.

    lab.py game.pce run "idle*300 1*5 idle*120" --save title.state --png shot.png
    lab.py game.pce strip out.png "1*2 idle*200" --every 20     # tiled pictures of the script's progress
    lab.py game.pce changes "1*2 idle*30" --from play.state     # RAM that changed
    lab.py game.pce settle ">*8 idle*20" --from play.state      # RAM before/after, ignoring flicker
    lab.py game.pce who 20A0:2 "idle*60" --from play.state      # who reads/writes RAM or ROM
    lab.py game.pce who 0000:4 "idle*2" --from play.state       # who touches the video chip
    lab.py game.pce bp 03:4A2F "idle*60" --from play.state      # registers each time PC gets there
    lab.py game.pce calls "1*2 idle*10" --from play.state       # routines entered, with counts
    lab.py game.pce cover "idle*600 1*5" --trace game.trace.json    # merge what ran into the trace
    lab.py game.pce explore 200000 --trace game.trace.json      # coverage-guided play, any game (--seconds N caps it)
    lab.py game.pce dump 20A0 64 --from play.state
    lab.py game.pce search 2A,C8 --from play.state              # bytes in RAM

A script is a list of steps separated by spaces:

    idle*300        nothing held for 300 frames
    1>*24           button 1 and Right held for 24 frames (U D L R or ^ v < >, 1 2 = I II, s = Select, S = Run)
    poke:20A0=0064  write bytes to RAM (hex, any length)
    hold:20A0=FF    keep rewriting those bytes every frame until `release`
    power           power off and on

Addresses are bus addresses (20A0; RAM is $2000-$3FFF, the zero page
$2000-$20FF, hardware $0000-$1FFF); ROM is bank:address (03:4A2F).
--listing game.json names addresses in the output. States are files written by
--save.
"""
import argparse
import bisect
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm  # noqa: E402
import pce  # noqa: E402
from pce import Core, pad  # noqa: E402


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


def play(tg, script, each_frame=None):
    held = {}
    for st in steps(script):
        if st[0] == "poke":
            tg.write(st[1], st[2])
        elif st[0] == "hold":
            held[st[1]] = st[2]
            tg.write(st[1], st[2])
        elif st[0] == "release":
            held.clear()
        elif st[0] == "power":
            tg.reset()
        else:
            for _ in range(st[2]):
                for a, v in held.items():
                    tg.write(a, v)
                tg.run(st[1])
                if each_frame:
                    each_frame(tg)


class Names:
    def __init__(self, path):
        self.rom, self.ram, self.starts = {}, {}, []
        self.bk = disasm.Banks()
        if path and os.path.exists(path):
            j = disasm.load_listing(path)
            self.bk = disasm.Banks(j["_meta"].get("slots"))
            self.rom = {disasm.parse(k): v for k, v in j["names"].items()}
            for k, v in j.get("ram", {}).items():
                if v.get("name"):
                    self.ram[k.upper()] = v["name"]
            code = set(it[0] for it in j["items"] if it[2][0] == "c")
            self.starts = sorted(a for a, n in self.rom.items() if a in code and not n.startswith("loc_"))

    def addr(self, a):
        """A bus address, with its name if it has one."""
        n = self.ram.get("%04X" % a) or disasm.HW.get(a)
        return "%04X %s" % (a, n) if n else "%04X" % a

    def code(self, off, pc=None):
        """An instruction's ROM offset with the routine it is in."""
        if off is None:
            return "ram:%04X" % (pc or 0)
        i = bisect.bisect_right(self.starts, off) - 1
        if i >= 0 and off - self.starts[i] < 0x800 and (off >> 13) == (self.starts[i] >> 13):
            s = self.starts[i]
            return "%s %s%s" % (self.bk.fmt(off), self.rom[s], "+%X" % (off - s) if off != s else "")
        return self.bk.fmt(off)


def open_core(a, trace=False, video=False):
    tg = Core(a.rom, trace=trace, video=video)
    if a.start:
        tg.load_file(a.start)
    return tg


def cmd_run(a):
    tg = open_core(a, video=True)
    play(tg, a.args[0] if a.args else "")
    print("frame %d" % tg.frame)
    if a.save:
        tg.save_file(a.save)
    if a.png:
        tg.png(a.png, a.scale)


def cmd_strip(a):
    """One picture of the script's progress: a frame every --every frames, tiled --cols across."""
    tg = open_core(a, video=True)
    shots = []
    start = tg.frame

    def frame(tg):
        if (tg.frame - start) % a.every == 0:
            shots.append((tg.frame,) + tg.rgb())

    play(tg, a.args[1], frame)
    if not shots or shots[-1][0] != tg.frame:
        shots.append((tg.frame,) + tg.rgb())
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
    pce.write_png(a.args[0], w * cols, h * rows, bytes(buf), a.scale)
    print("frame %d; %d pictures at frames %s" % (tg.frame, len(shots), " ".join(str(s[0]) for s in shots)))
    if a.save:
        tg.save_file(a.save)


def cmd_changes(a):
    """Every RAM byte that changed during the script: first and last value and how often."""
    tg = open_core(a)
    before = tg.ram_bytes()
    last = [before]
    counts = {}

    def frame(tg):
        now = tg.ram_bytes()
        prev = last[0]
        if now != prev:
            for i in range(len(now)):
                if now[i] != prev[i]:
                    counts[i] = counts.get(i, 0) + 1
        last[0] = now

    play(tg, a.args[0], frame)
    names = Names(a.listing)
    after = last[0]
    print("frame %d: %d bytes changed" % (tg.frame, len(counts)))
    for i in sorted(counts):
        if a.max and counts[i] > a.max:
            continue
        print("%s  %02X -> %02X  changed %d time%s" % (names.addr(0x2000 + i), before[i], after[i], counts[i],
                                                       "" if counts[i] == 1 else "s"))


def cmd_settle(a):
    """RAM bytes that differ between the start and the end of the script, shown as runs."""
    tg = open_core(a)
    before = tg.ram_bytes()
    play(tg, a.args[0])
    after = tg.ram_bytes()
    names = Names(a.listing)
    size = len(after)
    i = n = 0
    while i < size:
        if before[i] != after[i]:
            j = i
            while j < size and j - i < 16 and (before[j] != after[j] or (j + 1 < size and before[j + 1] != after[j + 1])):
                j += 1
            print("%s  %s -> %s" % (names.addr(0x2000 + i), before[i:j].hex(), after[i:j].hex()))
            n += j - i
            i = j
        else:
            i += 1
    print("frame %d: %d bytes differ" % (tg.frame, n))


def _range(spec):
    """'20A0:2' -> bus range; 'bb:aaaa' -> that ROM byte's bus address."""
    addr, _, ln = spec.partition(":")
    if len(addr) == 2 and len(ln) == 4:
        return int(ln, 16), int(ln, 16)
    lo = int(addr, 16)
    return lo, lo + int(ln or 1) - 1


def cmd_who(a):
    tg = open_core(a, trace=True)
    lo, hi = _range(a.args[0])
    tg.watch(lo, hi, a.kinds)
    play(tg, a.args[1])
    names = Names(a.listing)
    by = {}
    evs = tg.events()
    for e in evs:
        k = (e.pcoff, e.pc if e.pcoff is None else 0, e.type, e.addr)
        got = by.setdefault(k, [0, e.frame, e.value, e.value])
        got[0] += 1
        got[3] = e.value
    print("%d accesses" % len(evs))
    for (off, pc, typ, ad), (n, first, v0, v1) in sorted(by.items(), key=lambda kv: (kv[0][3], kv[0][0] or 0)):
        print("%s %-18s x%-5d first frame %d  value %02X%s   at %s" % (
            {pce.T_READ: "read ", pce.T_WRITE: "write", pce.T_EXEC: "exec "}[typ], names.addr(ad), n,
            first, v0, " .. %02X" % v1 if v1 != v0 else "", names.code(off, pc)))
    if a.log:
        for e in evs[:a.limit]:
            print(e)


def cmd_bp(a):
    tg = open_core(a, trace=True)
    off = disasm.parse(a.args[0])
    tg.watch(int(a.args[0].split(":")[-1], 16), None, "x")
    play(tg, a.args[1])
    evs = [e for e in tg.events() if e.pcoff == off or ":" not in a.args[0]]
    print("%d hits" % len(evs))
    for e in evs[:a.limit]:
        print(e)


def cmd_calls(a):
    tg = open_core(a, trace=True)
    tg.counting(True)
    play(tg, a.args[0])
    names = Names(a.listing)
    counts = tg.counts()
    if names.starts:
        entries = [(s, counts[s]) for s in names.starts if s in counts]
    else:
        entries = sorted(counts.items())
    for s, n in entries:
        print("%-40s x%d" % (names.code(s), n))


def _save_trace(a, tg):
    out = disasm.save_trace(a.trace, tg.cdl(), tg.readers(), tg.edges(), tg.slots())
    print("frame %d; trace now has %d instructions, %d data runs (%d bytes), %d edges" % (
        tg.frame, len(out["code"]), len(out["data"]), sum(hi - lo + 1 for lo, hi, _ in out["data"]),
        len(out["edges"])))


def cmd_cover(a):
    tg = open_core(a, trace=True)
    play(tg, a.args[0] if a.args else "")
    _save_trace(a, tg)
    if a.save:
        tg.save_file(a.save)


def cmd_explore(a):
    """Coverage-guided play with no per-game script: keep a pool of save states,
    go back to one, press buttons at random for a while, and keep the result
    when it ran code that had not run before. Favours states that found
    something recently. Writes the trace (and --save the deepest state)."""
    budget = int(a.args[0]) if a.args else 200000
    rng = random.Random(a.seed)
    tg = open_core(a, trace=True)
    if len(a.args) > 1:
        play(tg, a.args[1])
    covered = tg.covered            # instructions seen so far
    pool = [[tg.save(), 1.0, tg.frame]]
    best = covered()
    used = 0
    buttons = ["1", "2", "S", ">", "<", "^", "v", "1>", "2>", "2<", "12", ">v", "<v", ">^", ""]
    weights = [6, 5, 1.5, 5, 2, 2, 2, 4, 4, 2, 1, 1, 1, 1, 3]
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
        tg.load(entry[0])
        burst = rng.choice((120, 300, 600, 1200))
        done = 0
        mash = rng.random() < 0.3       # alternate press and release: menus and text boxes want fresh presses
        while done < burst:
            b = rng.choices(buttons, weights)[0]
            k = rng.choice((1, 2, 4, 8, 16, 30, 60))
            if mash:
                for i in range(0, k, 2):
                    tg.run(b, 1)
                    tg.run(0, 1)
                done += k + (k & 1)
            else:
                tg.run(b, k)
                done += k
        used += done
        now = covered()
        if now > best:
            gain = now - best
            best = now
            pool.append([tg.save(), 1.0 + min(gain, 400) / 20.0, tg.frame])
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
    tg.load(deepest[0])
    _save_trace(a, tg)
    if a.save:
        tg.save_file(a.save)


def cmd_dump(a):
    tg = open_core(a)
    if len(a.args) > 2:
        play(tg, a.args[2])
    lo, n = int(a.args[0], 16), int(a.args[1], 0)
    data = tg.read(lo, n)
    for i in range(0, n, 16):
        row = data[i:i + 16]
        print("%04X  %-48s %s" % ((lo + i) & 0xFFFF, " ".join("%02X" % b for b in row),
                                  "".join(chr(b) if 32 <= b < 127 else "." for b in row)))


def cmd_search(a):
    tg = open_core(a)
    if len(a.args) > 1:
        play(tg, a.args[1])
    needle = bytes.fromhex(a.args[0].replace(",", ""))
    ram = tg.ram_bytes()
    i = ram.find(needle)
    while i >= 0:
        print("%04X" % (0x2000 + i))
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
