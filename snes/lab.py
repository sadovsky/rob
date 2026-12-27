#!/usr/bin/env python3
"""Experiments on a SNES game: the bench for working out what code and RAM mean, on the traced
Snes9x core (snes9x.py).

    lab.py game.sfc run "idle*300 S*5 idle*120" --save title.state --png shot.png
    lab.py game.sfc strip out.png "B*2 idle*200" --every 20     # tiled pictures of the script's progress
    lab.py game.sfc changes "B*2 idle*30" --from play.state     # RAM that changed
    lab.py game.sfc settle ">*8 idle*20" --from play.state      # RAM before/after, ignoring flicker
    lab.py game.sfc who 7E09C2:2 "idle*60" --from play.state    # who reads/writes RAM, a register or ROM
    lab.py game.sfc bp 80A07B "idle*60" --from play.state       # registers each time PC gets there
    lab.py game.sfc calls "B*2 idle*10" --from play.state       # instructions entered by a call, with counts
    lab.py game.sfc cover "idle*600 S*5" --trace game.trace.json    # merge what ran into the trace
    lab.py game.sfc explore 200000 --trace game.trace.json      # coverage-guided play, any game (--seconds N caps it)
    lab.py game.sfc dump 7E09C2 64 --from play.state
    lab.py game.sfc search 2A,C8 --from play.state              # bytes in work RAM

A script is a list of steps separated by spaces:

    idle*300            nothing held for 300 frames
    B>*24               B and Right held for 24 frames (^ v < > or U D, B Y A X, L R shoulders, s = Select, S = Start)
    poke:7E09C2=0064    write bytes to work RAM (hex, any length)
    hold:7E09C2=FF      keep rewriting those bytes every frame until `release`
    reset               the Reset button

Addresses are bus addresses; the mirrors of work RAM ($0000-$1FFF in the low banks) count as $7E0000.
--listing game.json.gz names addresses in the output. States are files written by --save.
"""
import argparse
import bisect
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom as rommod  # noqa: E402
import snes9x  # noqa: E402
import trace as tracefile  # noqa: E402
from snes9x import Core, pad  # noqa: E402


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
    """Names from a listing (the annotation JSON that listing.py and asar.py write)."""

    def __init__(self, path, core=None):
        self.code, self.mem, self.starts, self.core = {}, {}, [], core
        if path and os.path.exists(path):
            import gzip
            import json
            with (gzip.open if path.endswith(".gz") else open)(path, "rt", encoding="utf-8") as f:
                j = json.load(f)
            for it in j.get("items", ()):
                for p in it[5] or ():
                    if p[0] == "l" and p[2]:
                        self.code.setdefault(it[0] | 0x800000 if it[0] < 0x7E0000 else it[0], p[2])
                        if it[2] == "c" and not p[1].startswith("."):
                            self.starts.append(it[0])
            self.starts.sort()
            for m in j.get("memory", ()):
                self.mem[m[0]] = m[2]

    def addr(self, a):
        """A bus address, with its name if it has one."""
        import hw
        n = self.mem.get(a) or self.code.get(a | 0x800000 if a < 0x7E0000 else a)
        if not n and a & 0xFFFF < 0x8000 and (a >> 16 & 0x7F) < 0x40 and (a & 0xFFFF) in hw.REGISTERS:
            n = hw.REGISTERS[a & 0xFFFF][0]
        return "%06X %s" % (a, n) if n else "%06X" % a

    def codeat(self, a):
        """An instruction's address with the routine it is in."""
        if a >= 0xFFFFFFFD:
            return {0xFFFFFFFF: "(outside a frame)", 0xFFFFFFFE: "(interrupt entry)", 0xFFFFFFFD: "(HDMA)"}[a]
        i = bisect.bisect_right(self.starts, a) - 1
        if i >= 0 and a - self.starts[i] < 0x2000:
            s = self.starts[i]
            return "%06X %s%s" % (a, self.code.get(s | 0x800000 if s < 0x7E0000 else s, "?"), "+%X" % (a - s) if a != s else "")
        return "%06X" % a


def ram_addr(i):
    """Offset in ram_bytes() -> bus address"""
    return 0x7E0000 + i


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
    snes9x.write_png(a.args[0], w * cols, h * rows, bytes(buf), a.scale)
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
    """'7E09C2:2' -> address range"""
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
        val = "" if typ == snes9x.T_READ else "  value %X%s" % (v0, " .. %X" % v1 if v1 != v0 else "")
        print("%s %2d-bit %-26s x%-5d first frame %d%s   at %s" % (
            {snes9x.T_READ: "read ", snes9x.T_WRITE: "write", snes9x.T_EXEC: "exec "}[typ], size * 8, names.addr(ad), n, first, val, names.codeat(pc)))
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
    ar = gb.arrays()
    cdl = ar["cdl"]
    rom = rommod.load(a.rom)
    for o, n in sorted(gb.counts().items()):
        if cdl[o] & snes9x.SUB:
            print("%-46s x%d" % (names.codeat(rom.addr(o)), n))


def _save_trace(session, gb, frames):
    t = session.save(gb, frames)
    print("frame %d; the trace now has %s" % (gb.frame, t.summary()))


def cmd_cover(a):
    gb = open_core(a, trace=True)
    session = tracefile.Session(a.trace)
    start = gb.frame
    play(gb, a.args[0] if a.args else "")
    _save_trace(session, gb, gb.frame - start)
    if a.save:
        gb.save_file(a.save)


def cmd_explore(a):
    """Coverage-guided play with no per-game script: keep a pool of save states,
    go back to one, press buttons at random for a while, and keep the result
    when it ran code that had not run before, or read a fair amount of the ROM
    that had not been read before (a new room, map or scene, where new code
    tends to follow). Favours states that found something recently. One line of
    play is carried on whatever it finds, so that a long scene which runs the
    same code throughout (an opening, a conversation) still gets played to its
    end. It begins by watching: with no button pressed many games play their
    own demos.
    Merges into the trace as it goes (and --save writes the deepest state), so
    a run that is stopped loses little."""
    budget = int(a.args[0]) if a.args else 200000
    rng = random.Random(a.seed)
    gb = open_core(a, trace=True)
    if len(a.args) > 1:
        play(gb, a.args[1])
    session = tracefile.Session(a.trace) if a.trace else None
    covered = gb.covered            # instructions seen so far
    pool = [[gb.save(), 1.0, gb.frame]]
    if a.resume and os.path.exists(a.resume):
        # where an earlier exploration got to: play goes on from there as well
        gb.load_file(a.resume)
        pool.append([gb.save(), 4.0, gb.frame])
    if a.states and os.path.isdir(a.states):
        # states somebody made by hand or from a recorded run: places random play would not reach
        for fn in sorted(os.listdir(a.states)):
            if fn.endswith(".state"):
                gb.load_file(os.path.join(a.states, fn))
                pool.append([gb.save(), 4.0, gb.frame])
    first = len(pool)               # power-on, where an earlier run got to, and the states given
    best = covered()
    best_data = gb.covered_data()
    used = 0
    # the game's own demos: watch from power-on, keeping a state whenever something new ran
    gb.load(pool[0][0])
    for _ in range(min(budget // 8, a.watch) // 300):
        gb.run(0, 300)
        used += 300
        if covered() > best:
            best = covered()
            best_data = gb.covered_data()
            pool.append([gb.save(), 2.0, gb.frame])
    # B and Y are jump / fire or confirm / cancel in most games, A confirms in the rest; Start leaves title screens
    buttons = ["B", "Y", "A", "X", "S", ">", "<", "^", "v", "B>", "Y>", "BY>", "B<", "Y<", "BY", "A>", ">v", "<v", ">^", "<^",
               "Yv", "Y^", "L", "R", "s", ""]
    weights = [6, 5, 5, 2, 1.5, 5, 2, 2, 2, 4, 4, 2, 2, 2, 1.5, 1.5, 1, 1, 1, 1, 1, 1, .7, .7, .4, 3]
    line = [max(((p[0], p[2]) for p in pool[:first]), key=lambda p: p[1])]     # the line of play that is always carried on, newest last
    report = a.report or budget // 20 or 1
    next_report = report
    start = time.time()
    deadline = start + a.seconds if a.seconds else None
    while used < budget and not (deadline and time.time() > deadline):
        tot = sum(p[1] for p in pool)
        r = rng.random() * tot
        for entry in pool:
            r -= entry[1]
            if r <= 0:
                break
        on_line = rng.random() < a.line
        if on_line:
            # mostly from where the line stands; now and then from a few steps back, in case it ran into a dead end
            entry = [None, 1.0]
            gb.load((line[-1] if rng.random() < 0.85 else rng.choice(line))[0])
        else:
            gb.load(entry[0])
        burst = rng.choice((120, 300, 600, 1200))
        done = 0
        mash = rng.random() < 0.3       # alternate press and release: menus and text boxes want fresh presses
        one = rng.choice(("A", "B", "A", "Y", "S", "X")) if rng.random() < 0.2 else None     # one button all the way: a long text
        while done < burst:
            b = one if one and rng.random() < 0.9 else rng.choices(buttons, weights)[0]
            k = rng.choice((1, 2, 4, 8, 16, 30, 60))
            if mash or one:
                for i in range(0, k, 2):
                    gb.run(b, 1)
                    gb.run(0, 1)
                done += k + (k & 1)
            else:
                gb.run(b, k)
                done += k
        used += done
        if on_line:
            line.append((gb.save(), gb.frame))
            del line[:-12]
        now = covered()
        if now > best:
            gain = now - best
            best = now
            best_data = gb.covered_data()
            pool.append([gb.save(), 1.0 + min(gain, 400) / 20.0, gb.frame])
            entry[1] = min(entry[1] * 1.3, 12.0)
            if len(pool) > a.pool:
                # forget the least promising state, never the first
                worst = min(range(1, len(pool) - 1), key=lambda i: pool[i][1])
                pool.pop(worst)
        elif gb.covered_data() >= best_data + a.newdata:
            # no new code, but new data: somewhere new in the game
            best_data = gb.covered_data()
            pool.append([gb.save(), 1.5, gb.frame])
            if len(pool) > a.pool:
                pool.pop(min(range(1, len(pool) - 1), key=lambda i: pool[i][1]))
        else:
            entry[1] = max(entry[1] * 0.93, 0.05)
        if used >= next_report:
            print("%8d frames, %5.0f s: %d instructions, %d data bytes, %d states, deepest frame %d, line at %d" % (
                used, time.time() - start, best, gb.covered_data(), len(pool), max(p[2] for p in pool), line[-1][1]), flush=True)
            next_report += report
            if session:
                session.save(gb, used)
            if a.resume:
                _keep_deepest(a, gb, pool, line)
    deepest = max([(p[0], p[2]) for p in pool] + [line[-1]], key=lambda p: p[1])
    gb.load(deepest[0])
    if session:
        _save_trace(session, gb, used)
    if a.resume:
        _keep_deepest(a, gb, pool, line)
    if a.save:
        gb.save_file(a.save)


def _keep_deepest(a, gb, pool, line):
    """Write the state that is furthest into the game to the --resume file."""
    now = gb.save()
    gb.load(max([(p[0], p[2]) for p in pool] + [line[-1]], key=lambda p: p[1])[0])
    gb.save_file(a.resume + ".tmp")
    os.replace(a.resume + ".tmp", a.resume)
    gb.load(now)


def cmd_dump(a):
    gb = open_core(a)
    if len(a.args) > 2:
        play(gb, a.args[2])
    lo, n = int(a.args[0], 16), int(a.args[1], 0)
    data = gb.read(lo, n)
    for i in range(0, n, 16):
        row = data[i:i + 16]
        print("%06X  %-48s %s" % (lo + i, " ".join("%02X" % b for b in row),
                                  "".join(chr(b) if 32 <= b < 127 else "." for b in row)))


def cmd_search(a):
    gb = open_core(a)
    if len(a.args) > 1:
        play(gb, a.args[1])
    needle = bytes.fromhex(a.args[0].replace(",", ""))
    ram = gb.ram_bytes()
    i = ram.find(needle)
    while i >= 0:
        print("%06X" % ram_addr(i))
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
    ap.add_argument("--watch", type=int, default=18000, help="explore: frames to watch with no input first (an eighth of the budget at most)")
    ap.add_argument("--line", type=float, default=0.3, help="explore: share of the play spent carrying one line on")
    ap.add_argument("--newdata", type=int, default=256, help="explore: keep a state that read this many new ROM bytes even with no new code")
    ap.add_argument("--states", metavar="DIR", help="explore: also start from every *.state file in this directory")
    ap.add_argument("--resume", metavar="STATE", help="explore: also start from this state if it exists, and keep the deepest state there")
    ap.add_argument("--report", type=int, default=0, help="explore: frames between progress lines and trace saves (default: a twentieth)")
    a = ap.parse_args()
    globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
