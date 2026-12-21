#!/usr/bin/env python3
"""Experiments on an Atari 2600 game: the bench for working out what code and
RAM mean, on the Stella core (stella.py) with the tracer.

    lab.py game.a26 run "reset*5 idle*60 F>*30" --save play.state --png shot.png
    lab.py game.a26 strip out.png "F*2 idle*200" --every 20    # tiled pictures of the script's progress
    lab.py game.a26 changes "F*2 idle*30" --from play.state    # RAM that changed
    lab.py game.a26 settle ">*8 idle*20" --from play.state     # RAM before/after, ignoring flicker
    lab.py game.a26 who 80:2 "idle*60" --from play.state       # who reads/writes RAM (from $80, 2 bytes)
    lab.py game.a26 who GRP0 "idle*2" --from play.state        # ... or a register, by name, with beam positions
    lab.py game.a26 who 0:F700:16 "idle*2" --from play.state   # ... or ROM
    lab.py game.a26 bp 0:F123 "idle*60" --from play.state      # registers and beam each time PC gets there
    lab.py game.a26 calls "F*2 idle*10" --from play.state      # routines entered, with counts
    lab.py game.a26 lines "idle*1" --from play.state           # what ran on each scanline of the last frame
    lab.py game.a26 cover "reset*5 F>*600" --trace game.trace.json   # merge what ran into the trace
    lab.py game.a26 explore 20000 --trace game.trace.json      # coverage-guided play, any game (--seconds N caps it)
    lab.py game.a26 dump 80 128 --from play.state
    lab.py game.a26 search 2A,C8 --from play.state             # bytes in RAM

A script is a list of steps separated by spaces:

    idle*300        nothing held for 300 frames
    F>*24           fire and right held for 24 frames (U D L R or ^ v < >, F fire)
    2F*4  >+2<*9    controller 2; both controllers at once
    reset*5         the console's GAME RESET button; select*5 likewise
    color bw        the TV TYPE lever; stays as set
    diff0a diff0b diff1a diff1b    difficulty levers, left (0) and right (1); stay as set
    pad0:128        turn paddle 0 to 128 of 255 (0-3; stays there, takes no frame)
    pad0:20-200*60  turn it evenly from 20 to 200 over 60 frames
    P0*3  P0P1*3    paddle buttons held; `+` joins them to anything else held
    (F*2 idle*8)*20 a group, repeated
    poke:80=0064    write bytes to RAM (hex, any length)
    hold:80=FF      keep rewriting those bytes before every frame until `release`
    power           switch off and on (the start of every script without --from)

Runs are exact: the same script from the same state always gives the same
frames, from power-on too (see stella.py for the fixed seed).

RAM is 80-FF, or S00-S7F for cartridge RAM. `who` also takes w:1B / r:0C for a
write or read register by number, or its name. ROM is bank:address.
--listing game.json names addresses in the output. States are files written by
--save. --controllers paddles|joystick and --scheme F8 override what Stella
picks for the cartridge.
"""
import argparse
import bisect
import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm  # noqa: E402
import stella  # noqa: E402
from stella import Core, joy  # noqa: E402


def _expand(script):
    """Unroll `( ... )*N` groups."""
    rx = re.compile(r"\(([^()]*)\)(?:\*(\d+))?")
    while True:
        m = rx.search(script)
        if not m:
            break
        script = script[:m.start()] + " " + (m.group(1) + " ") * int(m.group(2) or 1) + script[m.end():]
    if "(" in script or ")" in script:
        raise ValueError("unbalanced brackets in the script")
    return script.split()


def steps(script):
    """Yield ("pad", joysticks, reset, select, paddle buttons, frames) / ("paddle", n, from, to, frames) /
    ("lever", name, value) / ("poke" or "hold", addr, bytes) / ("release",) / ("power",) for a script string."""
    for tok in _expand(script):
        if tok.startswith("poke:") or tok.startswith("hold:"):
            addr, _, val = tok[5:].partition("=")
            yield (tok[:4], ram_addr(addr), bytes.fromhex(val))
        elif tok in ("release", "power"):
            yield (tok,)
        elif tok in ("color", "colour", "bw"):
            yield ("lever", "color", int(tok != "bw"))
        elif re.fullmatch(r"diff[01][ab]", tok):
            yield ("lever", int(tok[4]), int(tok[5] == "a"))
        elif re.match(r"pad\d:", tok):
            m = re.fullmatch(r"pad([0-3]):(\d+)(?:-(\d+)\*(\d+))?", tok)
            if not m:
                raise ValueError("bad paddle step %r" % tok)
            lo = int(m.group(2))
            yield ("paddle", int(m.group(1)), lo, int(m.group(3) or lo), int(m.group(4) or 0))
        else:
            name, _, n = tok.partition("*")
            p = rs = sl = pf = 0
            for part in name.split("+"):
                if part == "reset":
                    rs = 1
                elif part == "select":
                    sl = 1
                elif re.fullmatch(r"(P[0-3])+", part):
                    for d in part[1::2]:
                        pf |= 1 << int(d)
                elif part != "idle":
                    p |= joy(part)
            yield ("pad", p, rs, sl, pf, int(n or 1))


def ram_addr(text):
    """'80' or 'S10' -> an address Core.write takes."""
    return 0x1000 | int(text[1:], 16) if text[:1] in "Ss" else int(text, 16)


def play(vcs, script, each_frame=None):
    held = {}
    last = [0, 0, 0]

    def frame(p, rs, sl, pf):
        for a, v in held.items():
            vcs.write(a, v)
        vcs.padfire = pf
        vcs.run(p, 1, rs, sl)
        if each_frame:
            each_frame(vcs)
    for st in steps(script):
        if st[0] == "poke":
            vcs.write(st[1], st[2])
        elif st[0] == "hold":
            held[st[1]] = st[2]
            vcs.write(st[1], st[2])
        elif st[0] == "release":
            held.clear()
        elif st[0] == "power":
            vcs.power()
        elif st[0] == "lever":
            if st[1] == "color":
                vcs.color = st[2]
            else:
                vcs.diff[st[1]] = st[2]
        elif st[0] == "paddle":
            _, k, lo, hi, n = st
            if not vcs.paddles:
                raise ValueError("no paddles plugged in: --controllers paddles")
            vcs.paddle[k] = hi if not n else lo
            for i in range(n):
                vcs.paddle[k] = lo + (hi - lo) * (i + 1) // n
                frame(*last, 0)
        else:
            _, p, rs, sl, pf, n = st
            for _ in range(n):
                frame(p, rs, sl, pf)


class Names:
    def __init__(self, path, vcs):
        self.rom, self.ram, self.starts = {}, {}, []
        self.sp = disasm.Space(len(vcs.rom), vcs.scheme, rom=vcs.rom)
        if path and os.path.exists(path):
            j = disasm.load_listing(path)
            self.sp = disasm.space_of(j)
            self.rom = {self.sp.parse(k): v for k, v in j["names"].items()}
            for k, v in j.get("ram", {}).items():
                if v.get("name"):
                    self.ram[k.upper()] = v["name"]
            code = set(it[0] for it in j["items"] if it[2][0] == "c")
            self.starts = sorted(a for a, n in self.rom.items() if a in code and not n.startswith("loc_"))
        self.by_name = {v: self.sp.fmt(k) for k, v in self.rom.items()}
        self.by_name.update({v: k for k, v in self.ram.items()})

    def cell(self, name):
        n = self.ram.get(name)
        return "%s %s" % (name, n) if n else name

    def access(self, e):
        """The address of an event."""
        if e.off is not None:
            n = self.rom.get(e.off)
            return self.sp.fmt(e.off) + (" " + n if n else "")
        if e.addr & 0x1000:
            return self.cell("S%02X" % (e.addr & 0x7F))
        if 0x80 <= e.addr < 0x100:
            return self.cell("%02X" % e.addr)
        t = disasm.WRITE_REGS if e.type == stella.T_WRITE else disasm.READ_REGS
        return t.get(e.addr, "$%02X" % e.addr)

    def code(self, off, pc=None):
        """An instruction's ROM offset with the routine it is in."""
        if off is None:
            return "ram:%04X" % (pc or 0)
        i = bisect.bisect_right(self.starts, off) - 1
        if i >= 0 and self.sp.bank(off) == self.sp.bank(self.starts[i]):
            s = self.starts[i]
            return "%s %s%s" % (self.sp.fmt(off), self.rom[s], "+%X" % (off - s) if off != s else "")
        return self.sp.fmt(off)


def open_core(a, trace=False):
    vcs = Core(a.rom, trace=trace, controllers=a.controllers, scheme=a.scheme)
    if a.start:
        vcs.load_file(a.start)
    return vcs


def cmd_run(a):
    vcs = open_core(a)
    play(vcs, a.args[0] if a.args else "")
    print("frame %d, %d lines" % (vcs.frame, vcs.scanlines()))
    if a.save:
        vcs.save_file(a.save)
    if a.png:
        vcs.png(a.png, a.scale)


def cmd_strip(a):
    """One picture of the script's progress: a frame every --every frames, tiled --cols across."""
    vcs = open_core(a)
    shots = []
    start = vcs.frame

    def frame(vcs):
        if (vcs.frame - start) % a.every == 0:
            shots.append((vcs.frame, vcs.rgb()))

    play(vcs, a.args[1], frame)
    if not shots or shots[-1][0] != vcs.frame:
        shots.append((vcs.frame, vcs.rgb()))
    w, h = shots[0][1][:2]
    cols = min(a.cols, len(shots))
    rows = (len(shots) + cols - 1) // cols
    buf = bytearray()
    for r in range(rows):
        for y in range(h):
            for c in range(cols):
                k = r * cols + c
                buf += shots[k][1][2][y * w * 3:(y + 1) * w * 3] if k < len(shots) else b"\0" * (w * 3)
    stella.write_png(a.args[0], w * cols, h * rows, bytes(buf), a.scale)
    print("frame %d; %d pictures at frames %s" % (vcs.frame, len(shots), " ".join(str(s[0]) for s in shots)))
    if a.save:
        vcs.save_file(a.save)


def cmd_changes(a):
    """Every RAM byte that changed during the script: first and last value and how often."""
    vcs = open_core(a)
    before = vcs.ram_bytes()
    last = [before]
    counts = {}

    def frame(vcs):
        now, prev = vcs.ram_bytes(), last[0]
        if now != prev:
            for i in range(len(now)):
                if now[i] != prev[i]:
                    counts[i] = counts.get(i, 0) + 1
        last[0] = now

    play(vcs, a.args[0], frame)
    names, after = Names(a.listing, vcs), last[0]
    print("frame %d: %d bytes changed" % (vcs.frame, len(counts)))
    for i in sorted(counts):
        if a.max and counts[i] > a.max:
            continue
        print("%s  %02X -> %02X  changed %d time%s" % (names.cell(vcs.ram_name(i)), before[i], after[i], counts[i],
                                                       "" if counts[i] == 1 else "s"))


def cmd_settle(a):
    """RAM bytes that differ between the start and the end of the script."""
    vcs = open_core(a)
    before = vcs.ram_bytes()
    play(vcs, a.args[0])
    after = vcs.ram_bytes()
    names = Names(a.listing, vcs)
    diff = [i for i in range(len(after)) if before[i] != after[i]]
    for i in diff:
        print("%s  %02X -> %02X" % (names.cell(vcs.ram_name(i)), before[i], after[i]))
    print("frame %d: %d bytes differ" % (vcs.frame, len(diff)))


def _watch(vcs, names, spec, kinds):
    """Set the watch for `80:2`, `S10`, `GRP0`, `w:1B`, `0:F700:16` or a name from the listing."""
    head, _, n = spec.partition(":")
    head = names.by_name.get(head, head)
    if head != spec.partition(":")[0]:
        spec = head + (":" + n if n else "")
    m = re.fullmatch(r"([0-9A-Fa-f]+):([0-9A-Fa-f]{4})(?::(\d+))?", spec)
    if m:
        lo = names.sp.parse(m.group(1) + ":" + m.group(2))
        return vcs.watch(lo, lo + int(m.group(3) or 1) - 1, kinds, rom=True)
    m = re.fullmatch(r"([wr]):([0-9A-Fa-f]+)", spec)
    if m:
        return vcs.watch(int(m.group(2), 16), None, m.group(1))
    addr, _, n = spec.partition(":")
    found = False
    for table, k in ((disasm.WRITE_REGS, "w"), (disasm.READ_REGS, "r")):
        for r, nm in table.items():
            if nm == addr.upper():
                vcs.watch(r, None, k)
                found = True
    if found:
        return
    if addr[:1] in "Ss":
        lo = int(addr[1:], 16)
        vcs.watch(0x1000 + lo, 0x1000 + lo + int(n or 1) - 1, "w")
        vcs.watch(0x1080 + lo, 0x1080 + lo + int(n or 1) - 1, "r")
        return
    lo = int(addr, 16)
    if lo < 0x80:
        raise SystemExit("$%02X is a register: say w:%02X or r:%02X" % (lo, lo, lo))
    vcs.watch(lo, lo + int(n or 1) - 1, kinds)


def _span(vals):
    lo, hi = min(vals), max(vals)
    return "%d" % lo if lo == hi else "%d-%d" % (lo, hi)


def cmd_who(a):
    vcs = open_core(a, trace=True)
    names = Names(a.listing, vcs)
    _watch(vcs, names, a.args[0], a.kinds)
    play(vcs, a.args[1])
    by = {}
    evs = vcs.events()
    for e in evs:
        k = (e.pcoff, e.pc if e.pcoff is None else 0, e.type, e.addr, e.off)
        by.setdefault(k, []).append(e)
    print("%d accesses" % len(evs))
    for (off, pc, typ, _, _), es in sorted(by.items(), key=lambda kv: (kv[1][0].addr, kv[0][0] or 0)):
        v0, v1 = es[0].value, es[-1].value
        print("%s %-18s x%-5d first frame %d  value %02X%s  lines %s clocks %s   at %s" % (
            {stella.T_READ: "read ", stella.T_WRITE: "write", stella.T_EXEC: "exec "}[typ], names.access(es[0]),
            len(es), es[0].frame, v0, " .. %02X" % v1 if v1 != v0 else "", _span([e.line for e in es]),
            _span([e.clock for e in es]), names.code(off, pc)))
    if a.log:
        for e in evs[:a.limit]:
            print(e)


def cmd_bp(a):
    vcs = open_core(a, trace=True)
    names = Names(a.listing, vcs)
    off = names.sp.parse(names.by_name.get(a.args[0], a.args[0]))
    vcs.watch(off, None, "x", rom=True)
    play(vcs, a.args[1])
    evs = vcs.events()
    print("%d hits" % len(evs))
    for e in evs[:a.limit]:
        print(e)


def cmd_calls(a):
    vcs = open_core(a, trace=True)
    vcs.counting(True)
    play(vcs, a.args[0])
    names, counts = Names(a.listing, vcs), vcs.counts()
    for s in (s for s in names.starts or sorted(counts) if s in counts):
        print("%-40s x%d" % (names.code(s), counts[s]))


def cmd_lines(a):
    """The last frame of the script, line by line: which instructions ran where."""
    vcs = open_core(a, trace=True)
    names = Names(a.listing, vcs)
    vcs.watch(0, len(vcs.rom) - 1, "x", rom=True)
    keep = []

    def frame(vcs):
        keep[:] = vcs.events()
    play(vcs, a.args[0], frame)
    rows = []
    for e in keep:
        if rows and rows[-1][0] == e.line:
            rows[-1][2] = e.pcoff
            rows[-1][3] += 1
        else:
            rows.append([e.line, e.pcoff, e.pcoff, 1])
    out = []
    for ln, lo, hi, n in rows:          # lines that run the same stretch are one row
        if out and out[-1][2:4] == [lo, hi] and out[-1][1] == ln - 1:
            out[-1][1] = ln
        else:
            out.append([ln, ln, lo, hi, n])
    for l0, l1, lo, hi, n in out:
        print("%-9s %3d instructions  %s .. %s" % ("%d" % l0 if l0 == l1 else "%d-%d" % (l0, l1), n, names.code(lo),
                                                   names.sp.fmt(hi)))


def _save_trace(a, vcs):
    out = disasm.save_trace(a.trace, vcs)
    print("frame %d; trace now has %d instructions, %d data runs (%d bytes), %d edges" % (
        vcs.frame, len(out["code"]), len(out["data"]), sum(hi - lo + 1 for lo, hi, _ in out["data"]),
        len(out["edges"])))


def cmd_cover(a):
    vcs = open_core(a, trace=True)
    play(vcs, a.args[0] if a.args else "")
    _save_trace(a, vcs)
    if a.save:
        vcs.save_file(a.save)


def cmd_explore(a):
    """Coverage-guided play with no per-game script: keep a pool of save states,
    go back to one, press buttons at random for a while, and keep the result
    when it ran code that had not run before. Uses both joysticks or the
    paddles, reset, select and the levers. Writes the trace (and --save the
    deepest state)."""
    budget = int(a.args[0]) if a.args else 20000
    rng = random.Random(a.seed)
    vcs = open_core(a, trace=True)
    if len(a.args) > 1:
        play(vcs, a.args[1])

    def covered():
        raw = vcs.cdl()
        return len(raw) - raw.count(0) - 0.7 * raw.count(2)     # new data counts a little
    vcs.run(0, 60)
    pool = [[vcs.save(), 1.0, vcs.frame]]
    vcs.run(0, 1, reset=True)
    vcs.run(0, 4, reset=True)
    vcs.run(0, 30)
    pool.append([vcs.save(), 2.0, vcs.frame])
    best, used = covered(), 0
    dirs = [0, 1, 2, 4, 8, 8, 4, 1, 5, 9, 6, 10]
    report = budget // 10 or 1
    next_report = report
    deadline = time.time() + a.seconds if a.seconds else None
    while used < budget and not (deadline and time.time() > deadline):
        entry = rng.choices(pool, [p[1] for p in pool])[0]
        vcs.load(entry[0])
        r = rng.random()
        if r < 0.10:
            for _ in range(rng.choice((1, 1, 2, 5, 12))):
                vcs.run(0, 4, select=True)
                vcs.run(0, 12)
                used += 16
            vcs.run(0, 4, reset=True)
        elif r < 0.18:
            vcs.run(0, 4, reset=True)
        elif r < 0.23:
            vcs.diff[rng.randrange(2)] ^= 1
        elif r < 0.25:
            vcs.color ^= 1
        burst = rng.choice((120, 300, 600, 1200))
        done = 0
        two = rng.random() < 0.3
        mash = rng.random() < 0.4       # alternate press and release of fire
        while done < burst:
            p = rng.choice(dirs) | (stella.FIRE if rng.random() < 0.45 else 0)
            if two:
                p |= (rng.choice(dirs) | (stella.FIRE if rng.random() < 0.4 else 0)) << 8
            k = rng.choice((1, 2, 4, 8, 16, 30, 60))
            goal = [rng.randrange(256) for _ in range(4)]
            for i in range(k):
                if vcs.paddles:
                    at = [128 if c is None else c for c in vcs.paddle]
                    vcs.paddle = [c + max(-9, min(9, g - c)) for c, g in zip(at, goal)]
                    vcs.padfire = (15 if two else 1) * bool(p & stella.FIRE and not (mash and i & 1))
                vcs.run(p & ~0x1010 if mash and i & 1 else p, 1)
            done += k
        used += done
        now = covered()
        if now > best:
            gain, best = now - best, now
            pool.append([vcs.save(), 1.0 + min(gain, 100) / 10.0, vcs.frame])
            entry[1] = min(entry[1] * 1.3, 12.0)
            if len(pool) > a.pool:
                pool.pop(min(range(2, len(pool) - 1), key=lambda i: pool[i][1]))
        else:
            entry[1] = max(entry[1] * 0.93, 0.05)
        if used >= next_report:
            print("%8d frames: %d bytes covered, %d states, deepest frame %d" % (
                used, best, len(pool), max(p[2] for p in pool)), flush=True)
            next_report += report
    vcs.load(max(pool, key=lambda p: p[2])[0])
    _save_trace(a, vcs)
    if a.save:
        vcs.save_file(a.save)


def cmd_dump(a):
    vcs = open_core(a)
    if len(a.args) > 2:
        play(vcs, a.args[2])
    lo, n = ram_addr(a.args[0]), int(a.args[1], 0)
    data = vcs.read(lo, n)
    for i in range(0, n, 16):
        print("%s  %s" % ("S%02X" % ((lo + i) & 0x7F) if lo & 0x1000 else "%02X" % (lo + i),
                          " ".join("%02X" % b for b in data[i:i + 16])))


def cmd_search(a):
    vcs = open_core(a)
    if len(a.args) > 1:
        play(vcs, a.args[1])
    needle = bytes.fromhex(a.args[0].replace(",", ""))
    ram = vcs.ram_bytes()
    i = ram.find(needle)
    while i >= 0:
        print(vcs.ram_name(i))
        i = ram.find(needle, i + 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rom")
    ap.add_argument("cmd", choices=["run", "strip", "changes", "settle", "who", "bp", "calls", "lines", "cover",
                                    "explore", "dump", "search"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--from", dest="start", help="state file to start from")
    ap.add_argument("--save", help="state file to write at the end")
    ap.add_argument("--png")
    ap.add_argument("--scale", type=int, default=2)
    ap.add_argument("--controllers", choices=["joystick", "paddles", "driving"])
    ap.add_argument("--scheme")
    ap.add_argument("--listing")
    ap.add_argument("--trace")
    ap.add_argument("--kinds", default="rw")
    ap.add_argument("--log", action="store_true", help="who: print every access")
    ap.add_argument("--max", type=int, default=0, help="changes: skip bytes that changed more often")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--every", type=int, default=30, help="strip: frames between pictures")
    ap.add_argument("--cols", type=int, default=6, help="strip: pictures across")
    ap.add_argument("--seed", type=int, default=1, help="explore: random seed")
    ap.add_argument("--pool", type=int, default=100, help="explore: states kept")
    ap.add_argument("--seconds", type=float, default=0, help="explore: stop after this long even if frames remain")
    a = ap.parse_args()
    if a.cmd in ("cover", "explore") and not a.trace:
        ap.error("%s needs --trace FILE" % a.cmd)
    globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
