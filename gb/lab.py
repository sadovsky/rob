#!/usr/bin/env python3
"""Experiments on a Game Boy / Game Boy Color game: the bench for working out
what code and RAM mean, on the Gambatte core (gambatte.py) with the tracer.

    lab.py game.gb run "idle*300 S*5 idle*120" --save title.state --png shot.png
    lab.py game.gb strip out.png "A*2 idle*200" --every 20     # tiled pictures of the script's progress
    lab.py game.gb changes "A*2 idle*30" --from play.state     # RAM that changed
    lab.py game.gb settle ">*8 idle*20" --from play.state      # RAM before/after, ignoring flicker
    lab.py game.gb who C0A0:2 "idle*60" --from play.state      # who reads/writes RAM, I/O or ROM
    lab.py game.gb bp 03:4A2F "idle*60" --from play.state      # registers each time PC gets there
    lab.py game.gb calls "A*2 idle*10" --from play.state       # routines entered, with counts
    lab.py game.gb cover "movie:run.bk2" --trace game.trace.json   # merge what ran into the trace
    lab.py game.gb explore 200000 --trace game.trace.json      # coverage-guided play, any game (--seconds N caps it)
    lab.py game.gb dump C0A0 64 --from play.state
    lab.py game.gb search 2A,C8 --from play.state              # bytes in RAM

A script is a list of steps separated by spaces:

    idle*300        nothing held for 300 frames
    A>*24           A and Right held for 24 frames (U D L R or ^ v < >, A B, s Select, S Start)
    poke:C0A0=0064  write bytes to RAM (hex, any length)
    hold:C0A0=FF    keep rewriting those bytes every frame until `release`
    movie:run.bk2   play a movie; movie:run.bk2:100-2000 plays those frames
    power           the Power button (a Game Boy has no reset button)
    (A*2 idle*2)*50 a group repeated N times (groups nest; no count means once)

Addresses are bus addresses (C0A0, FF8A); ROM is bank:address (03:4A2F).
--listing game.json names addresses in the output. States are files written by
--save. --mode gb|gbc|gba overrides the model the ROM header asks for.
"""
import argparse
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gambatte  # noqa: E402
import movie as movielib  # noqa: E402
from gambatte import Core, pad, rom_addr  # noqa: E402


def steps(script):
    """Yield ("pad", value, frames, length) / ("poke", addr, bytes) / ("hold", addr, bytes) /
    ("release",) / ("power",) for a script string. `(...)*N` repeats a group N times."""
    while True:
        # an innermost group that starts a token, so a movie path with brackets in it is left alone
        m = re.search(r'(?<![^\s(])\(([^()]*)\)(?:\*(\d+))?(?=[\s)]|$)', script)
        if not m:
            break
        script = script[:m.start()] + " ".join([m[1]] * int(m[2] or 1)) + script[m.end():]
    for tok in script.split():
        if tok.startswith("poke:") or tok.startswith("hold:"):
            addr, _, val = tok[5:].partition("=")
            yield (tok[:4], int(addr, 16), bytes.fromhex(val))
        elif tok == "release":
            yield ("release",)
        elif tok in ("power", "reset"):
            yield ("power",)
        elif tok.startswith("movie:"):
            parts = tok[6:].split(":")
            frames, _ = movielib.load(parts[0])
            lo, hi = 0, len(frames)
            if len(parts) > 1:
                a, _, b = parts[1].partition("-")
                lo, hi = int(a or 0), int(b) if b else len(frames)
            for f in frames[lo:hi]:
                if f == "power":
                    yield ("power",)
                    yield ("pad", 0, 1, None)
                else:
                    yield ("pad", f[0], 1, f[1])
        else:
            name, _, n = tok.partition("*")
            yield ("pad", 0 if name == "idle" else pad(name), int(n or 1), None)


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
                gb.run(st[1], 1, st[3])
                if each_frame:
                    each_frame(gb)


class Names:
    def __init__(self, path):
        import bisect
        self._bisect = bisect
        self.rom, self.ram, self.starts = {}, {}, []
        if path and os.path.exists(path):
            import disasm
            j = disasm.load_listing(path)
            self.rom = {gambatte.rom_offset(k): v for k, v in j["names"].items()}
            for k, v in j.get("ram", {}).items():
                if v.get("name"):
                    self.ram[k.upper()] = v["name"]
            code = set(it[0] for it in j["items"] if it[2][0] == "c")
            self.starts = sorted(a for a, n in self.rom.items() if a in code and not n.startswith("loc_"))

    def addr(self, a):
        """A bus address or a ram_name() string."""
        key = a if isinstance(a, str) else "%04X" % a
        n = self.ram.get(key)
        if n is None and not isinstance(a, str):
            import disasm
            n = disasm.HW.get(a)
        return "%s %s" % (key, n) if n else key

    def code(self, off, pc=None):
        """An instruction's ROM offset with the routine it is in."""
        if off is None:
            return "ram:%04X" % (pc or 0)
        i = self._bisect.bisect_right(self.starts, off) - 1
        if i >= 0 and off - self.starts[i] < 0x800 and (off >> 14) == (self.starts[i] >> 14):
            s = self.starts[i]
            return "%s %s%s" % (rom_addr(off), self.rom[s], "+%X" % (off - s) if off != s else "")
        return rom_addr(off)


def open_core(a, trace=False, video=False):
    gb = Core(a.rom, trace=trace, video=video, mode=a.mode)
    if a.start:
        gb.load_file(a.start)
    return gb


def cmd_run(a):
    gb = open_core(a, video=True)
    play(gb, a.args[0] if a.args else "")
    print("frame %d%s" % (gb.frame, "" if gb.bios else " (no boot ROM)"))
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
            shots.append((gb.frame, gb.rgb()))

    play(gb, a.args[1], frame)
    if not shots or shots[-1][0] != gb.frame:
        shots.append((gb.frame, gb.rgb()))
    w, h = gambatte.W, gambatte.H
    cols = min(a.cols, len(shots))
    rows = (len(shots) + cols - 1) // cols
    buf = bytearray()
    for r in range(rows):
        for y in range(h):
            for c in range(cols):
                k = r * cols + c
                buf += shots[k][1][y * w * 3:(y + 1) * w * 3] if k < len(shots) else b"\0" * (w * 3)
    gambatte.write_png(a.args[0], w * cols, h * rows, bytes(buf), a.scale)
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
            for i in range(len(now)):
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
        print("%s  %02X -> %02X  changed %d time%s" % (names.addr(gb.ram_name(i)), before[i], after[i], counts[i],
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
            print("%s  %s -> %s" % (names.addr(gb.ram_name(i)), before[i:j].hex(), after[i:j].hex()))
            n += j - i
            i = j
        else:
            i += 1
    print("frame %d: %d bytes differ" % (gb.frame, n))


def _range(spec):
    addr, _, ln = spec.partition(":")
    if len(addr) == 2 and ln and len(ln) == 4:      # bank:address of ROM
        off = gambatte.rom_offset(spec)
        b = off if off < 0x4000 else 0x4000 | (off & 0x3FFF)
        return b, b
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
        k = (e.pcoff, e.pc if e.pcoff is None else 0, e.type, e.addr)
        got = by.setdefault(k, [0, e.frame, e.value, e.value])
        got[0] += 1
        got[3] = e.value
    print("%d accesses" % len(evs))
    for (off, pc, typ, ad), (n, first, v0, v1) in sorted(by.items(), key=lambda kv: (kv[0][3], kv[0][0] or 0)):
        print("%s %-18s x%-5d first frame %d  value %02X%s   at %s" % (
            {gambatte.T_READ: "read ", gambatte.T_WRITE: "write", gambatte.T_EXEC: "exec "}[typ], names.addr(ad), n,
            first, v0, " .. %02X" % v1 if v1 != v0 else "", names.code(off, pc)))
    if a.log:
        for e in evs[:a.limit]:
            print(e)


def cmd_bp(a):
    gb = open_core(a, trace=True)
    off = gambatte.rom_offset(a.args[0])
    b = off if off < 0x4000 else 0x4000 | (off & 0x3FFF)
    gb.watch(b, None, "x")
    play(gb, a.args[1])
    evs = [e for e in gb.events() if e.pcoff == off or ":" not in a.args[0]]
    print("%d hits" % len(evs))
    for e in evs[:a.limit]:
        print(e)


def cmd_calls(a):
    gb = open_core(a, trace=True)
    gb.counting(True)
    play(gb, a.args[0])
    names = Names(a.listing)
    counts = gb.counts()
    if names.starts:
        entries = [(s, counts[s]) for s in names.starts if s in counts]
    else:
        entries = sorted(counts.items())
    for s, n in entries:
        print("%-40s x%d" % (names.code(s), n))


def _save_trace(a, gb):
    import disasm
    out = disasm.save_trace(a.trace, gb.cdl(), gb.readers(), gb.edges())
    print("frame %d; trace now has %d instructions, %d data runs (%d bytes), %d edges" % (
        gb.frame, len(out["code"]), len(out["data"]), sum(hi - lo + 1 for lo, hi, _ in out["data"]),
        len(out["edges"])))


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
    C = gambatte.C
    lib = gb.lib
    cdl_p = lib.rob_trace_cdl()
    n = len(gb.rom)

    def covered():
        raw = C.string_at(cdl_p, n)
        return n - raw.count(0) - raw.count(2)      # bytes with CODE or OPERAND (anything but none / data only)

    pool = [[gb.save(), 1.0, gb.frame]]
    best = covered()
    used = 0
    buttons = ["A", "B", "S", "s", ">", "<", "^", "v", "A>", "B>", "A<", "AB", ">v", "<v", ""]
    weights = [6, 4, 3, 1, 5, 2, 2, 2, 4, 3, 2, 1, 1, 1, 3]
    report = budget // 10 or 1
    next_report = report
    import time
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
            pool.append([gb.save(), 1.0 + min(gain, 400) / 40.0, gb.frame])
            entry[1] = min(entry[1] * 1.3, 12.0)
            if len(pool) > a.pool:
                # forget the least promising state, never the first
                worst = min(range(1, len(pool) - 1), key=lambda i: pool[i][1])
                pool.pop(worst)
        else:
            entry[1] = max(entry[1] * 0.93, 0.05)
        if used >= next_report:
            print("%8d frames: %d code bytes, %d states, deepest frame %d" % (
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
        print("%04X  %-48s %s" % ((lo + i) & 0xFFFF, " ".join("%02X" % b for b in row),
                                  "".join(chr(b) if 32 <= b < 127 else "." for b in row)))


def cmd_search(a):
    gb = open_core(a)
    if len(a.args) > 1:
        play(gb, a.args[1])
    needle = bytes.fromhex(a.args[0].replace(",", ""))
    ram = gb.ram_bytes()
    i = ram.find(needle)
    while i >= 0:
        print(gb.ram_name(i))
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
    ap.add_argument("--mode", choices=["gb", "gbc", "gba"])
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
