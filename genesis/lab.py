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
    lab.py game.md explore 600000 --trace game.trace.json       # unattended play that looks for new code
    lab.py game.md dump FFC100 64 --from play.state
    lab.py game.md search 2A,00C8 --from play.state             # bytes / big-endian words in RAM

A script is a list of steps separated by spaces:

    idle*300        nothing held for 300 frames
    A>*24           A and Right held for 24 frames (U D L R or ^ v < >, A B C S)
    poke:FFC100=0064    write bytes to RAM (hex, any length)
    hold:FFC100=FF  keep rewriting those bytes every frame until `release`
    movie:run.bk2   play a movie (.bk2/.gmv); movie:run.bk2:100-2000 plays those frames
    reset           the console's reset button

`explore N` plays N frames with no script for the game: it keeps a pool of
states, goes back to one, plays for a while (buttons at random, one button
again and again, long walks, or menu taps; sometimes after the reset button,
sometimes on both pads), and keeps the result when code ran that had not run
before, or when the game read data it had not read before (a new place). Then it starts the game once more in each
of the three regions, for the code behind a region check. --seed makes a run
repeatable; the result is merged into the trace file, so runs with different
seeds add up. The pad is the 3-button one unless the header lists the
6-button pad (--pad 3 or 6 to choose). What the 68000 loaded into Z80 RAM,
the sound driver, is written next to the trace as NAME.z80.bin, with the
place in the ROM it was copied from when it lies there unpacked.

cover and explore with --z80 game.z80.json also trace the Z80: what it runs, reads
and writes, per program (z80trace.py), for z80list.py.

A game that copies itself to work RAM and runs there leaves a nearly empty trace; the
tools then print a WARNING with the --ram-code option to add. bp, who and calls take it too.

--listing game.json names addresses in the output. States are files written by
--save (the core's own state plus a frame number).
"""
import argparse
import os
import random
import sys
import time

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
            import disasm
            j = disasm.load_listing(path)       # .json or .json.gz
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
    md = Core(a.rom, trace=trace, video=video, ram_code=a.ram_code if trace else None)
    if a.start:
        md.load_file(a.start)
    return md


STALE = ("the hooked core does not report PC-relative reads: it was built from an older gpgx-hook.patch. "
         "Tables next to the code would go unseen. Run genesis/build_core.sh again.")


def check_core(md, fatal=False):
    """Say so when the hooked core is an old one, instead of recording less."""
    if md.pcrel_reported() is False:
        if fatal:
            sys.exit("lab.py: " + STALE)
        print("WARNING: " + STALE, file=sys.stderr)


def warn_ram(md):
    """Code that ran in work RAM is not in the trace: say so instead of leaving a nearly empty listing."""
    text = md.ram_report()
    if text:
        print("WARNING: " + text, file=sys.stderr)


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
    check_core(md)
    warn_ram(md)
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
    warn_ram(md)
    if names.starts:
        entries = [(s, counts[s]) for s in names.starts if s in counts]
    else:
        entries = sorted(counts.items())
    for s, n in entries:
        print("%-40s x%d" % (names.addr(s), n))


def save_z80(a, md):
    """--z80 FILE: add what the Z80 did to that file."""
    if a.z80:
        import z80trace
        t = z80trace.save(a.z80, md)
        print("\n".join(z80trace.describe(t)))


def cmd_cover(a):
    import disasm
    md = Core(a.rom, trace=True, z80=bool(a.z80), ram_code=a.ram_code)
    booting = not a.start
    if a.start:
        md.load_file(a.start)

    def frame(md):
        # the boot-time checksum reads the whole ROM: drop those data flags once it is over
        if booting and md.frame == BOOT_FRAMES:
            md.forget_data()

    play(md, a.args[0] if a.args else "", frame)
    check_core(md, fatal=True)
    out = disasm.save_trace(a.trace, md.cdl(), md.readers(), md.edges())
    print("frame %d; trace now has %d instructions, %d data runs, %d indirect edges" % (
        md.frame, len(out["code"]), len(out["data"]), len(out["edges"])))
    warn_ram(md)
    save_z80(a, md)
    if a.save:
        md.save_file(a.save)


REGIONS = ("ntsc-u", "ntsc-j", "pal")


def header_pad6(rom):
    """True if the header's list of devices names the 6-button pad."""
    return b"6" in rom[0x190:0x1A0]


def z80_image(md, rom):
    """What lies in Z80 RAM, and where the 68000 took it from: (info, bytes) or (None, None)."""
    w = md.z80_writes()
    if not w:
        return None, None
    image = md.area("zram", 0x2000)
    used = len(image[:w["hi"] - 0xA00000 + 1].rstrip(b"\0"))        # clearing the RAM first is no program
    if not used:
        return None, None
    info = {"writes": w["count"], "lo": w["lo"], "hi": w["hi"], "loaders": w["pcs"], "rom": None, "same": 0}
    for k in range(0, min(used, 0x800), 16):            # a stretch of it that the ROM holds as it is
        chunk = image[k:k + 32]
        if len(set(chunk)) < 8:
            continue
        at = rom.find(chunk)
        if at >= k:
            info["rom"] = at - k
            info["same"] = sum(1 for i in range(used) if at - k + i < len(rom) and rom[at - k + i] == image[i])
            break
    return info, image[:used]


def script_burst(rng, buttons, weights):
    """(pad value, frames) for one stretch of play. Four ways of playing take turns: buttons at random,
    one button pressed again and again (text boxes), walking (a direction held for a long time, a
    button now and then) and menus (a few taps of a direction, then a button)."""
    style = rng.choices(("random", "mash", "walk", "menu"), (4, 1.5, 2.5, 2))[0]
    acts = [pad(x) for x in "ACBS"]
    dirs = [pad(x) for x in ("^", "v", "<", ">", "^>", "v>", "^<", "v<")]
    left = rng.choice((120, 300, 600, 1200)) * (2 if style == "walk" else 1)
    if style == "random":
        mash = rng.random() < 0.3       # alternate press and release: menus and text boxes want fresh presses
        while left > 0:
            b = rng.choices(buttons, weights)[0]
            k = rng.choice((1, 2, 4, 8, 16, 30, 60))
            if mash:
                for _ in range(0, k, 2):
                    yield b, 1
                    yield 0, 1
            else:
                yield b, k
            left -= k
    elif style == "mash":
        b = rng.choices(acts, (4, 4, 1, 2))[0]
        while left > 0:
            gap = rng.choice((2, 4, 8))
            yield b, 2
            yield 0, gap
            left -= 2 + gap
            if rng.random() < 0.05:
                yield rng.choice(dirs[:4]), 2
                yield 0, 4
                left -= 6
    elif style == "walk":
        while left > 0:
            k = rng.choice((20, 40, 80, 160))
            yield rng.choices(dirs, (3, 3, 3, 3, 1, 1, 1, 1))[0], k
            left -= k
            if rng.random() < 0.15:
                yield rng.choices(acts, (4, 4, 2, 1))[0], 2
                yield 0, 10
                left -= 12
    else:
        while left > 0:
            for _ in range(rng.choice((0, 1, 1, 2, 3))):
                yield rng.choice(dirs[:4]), 2
                yield 0, 6
                left -= 8
            yield rng.choices(acts, (5, 5, 2, 1))[0], 2
            yield 0, 12
            left -= 14


def cmd_explore(a):
    """Coverage-guided play with no per-game script: keep a pool of save states,
    go back to one, press buttons at random for a while, and keep the result
    when it ran code that had not run before. Favors states that found
    something recently. Writes the trace (and --save the deepest state)."""
    import disasm
    budget = int(a.args[0]) if a.args else 200000
    rng = random.Random(a.seed)
    rom = open(a.rom, "rb").read()
    pad6 = header_pad6(rom) if not a.pad else a.pad == 6
    md = Core(a.rom, trace=True, pad6=pad6, z80=bool(a.z80), ram_code=a.ram_code)
    if a.start:
        md.load_file(a.start)
    if len(a.args) > 1:
        play(md, a.args[1])
    covered = md.covered
    pool = [[md.save(), 1.0, md.frame]]
    best, seen = covered(), md.data_seen()
    used = 0
    buttons = ["A", "B", "C", "S", ">", "<", "^", "v", "A>", "B>", "C>", "B<", "C<", "AB", "BC", ">v", "<v", ">^", "Bv", "ABC", ""]
    weights = [6, 5, 5, 1.5, 5, 2, 2, 2, 3, 3, 3, 1.5, 1.5, 1, 1, 1, 1, 1, 1, .3, 3]
    if pad6:
        buttons += ["X", "Y", "Z", "M"]
        weights += [1.5, 1.5, 1.5, .3]
    buttons = [pad(b) for b in buttons]
    report = max(budget // 20, 1)
    next_report = report
    curve = []
    t0 = time.time()
    deadline = t0 + a.seconds if a.seconds else None
    while used < budget and not (deadline and time.time() > deadline):
        # states that found something lately, and among them the ones further into the game
        deep = max(p[2] for p in pool) or 1
        tot = sum(p[1] * (1 + p[2] / deep) for p in pool)
        r = rng.random() * tot
        for entry in pool:
            r -= entry[1] * (1 + entry[2] / deep)
            if r <= 0:
                break
        md.load(entry[0])
        if rng.random() < 0.03:
            md.reset()                  # the reset button: RAM and the battery memory stay as they are
        both = rng.random() < 0.1       # the second pad as well
        done = 0
        for b, k in script_burst(rng, buttons, weights):
            md.run(b, k, b if both else 0)
            done += k
        used += done
        check_core(md, fatal=True)      # an old core: stop before anything is written
        now, data = covered(), md.data_seen()
        if now > best or data >= seen + 64:
            # new code counts most; data read for the first time (a map, a text, a picture) means a new
            # place in the game, and is worth going back to as well
            gain = (now - best) + (data - seen) / 100.0
            if now > best:
                entry[1] = min(entry[1] * 1.3, 12.0)
            best, seen = now, data
            pool.append([md.save(), 1.0 + min(gain, 400) / 20.0, md.frame])
            if len(pool) > a.pool:
                # forget the least promising state, never the first
                worst = min(range(1, len(pool) - 1), key=lambda i: pool[i][1])
                pool.pop(worst)
        else:
            entry[1] = max(entry[1] * 0.93, 0.05)
        if used >= next_report:
            curve.append([used, best])
            print("%8d frames: %d instructions, %d states, deepest frame %d" % (
                used, best, len(pool), max(p[2] for p in pool)), flush=True)
            next_report += report
    deepest = max(pool, key=lambda p: p[2])
    md.load(deepest[0])
    z80, image = z80_image(md, rom)
    run = {"frames": used, "seed": a.seed, "pad": 6 if pad6 else 3, "seconds": round(time.time() - t0, 1),
           "curve": curve, "sram_bytes": len(md.sram())}
    out = disasm.save_trace(a.trace, md.cdl(), md.readers(), md.edges(), readers2=md.readers2(), z80=z80, run=run)
    if image and a.trace:
        with open(a.trace.replace(".trace.json", "") + ".z80.bin", "wb") as f:
            f.write(image)
    if a.save:
        md.save_file(a.save)
    save_z80(a, md)
    # the same cartridge in each kind of console: region checks and their messages
    per = 0 if a.no_regions else min(max(budget // 20, 600), 3000)
    for region in REGIONS if per else ():
        other = Core(a.rom, trace=True, pad6=pad6, region=region, ram_code=a.ram_code)
        n = 0
        while n < per:
            b = rng.choices(buttons, weights)[0] if n > 300 else 0
            other.run(b, 8)
            other.run(0, 8)
            n += 16
        got = other.covered()
        out = disasm.save_trace(a.trace, other.cdl(), other.readers(), other.edges(), readers2=other.readers2())
        print("%-7s %d frames: %d instructions" % (region, per, got), flush=True)
    print("frame %d; trace now has %d instructions, %d data runs, %d indirect edges%s" % (
        md.frame, len(out["code"]), len(out["data"]), len(out["edges"]),
        "; Z80 program of %d bytes%s" % (len(image), " from ROM %06X" % z80["rom"] if z80["rom"] is not None else
                                         ", not in the ROM as it is (packed)") if z80 else ""))
    warn_ram(md)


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
    ap.add_argument("cmd", choices=["run", "strip", "changes", "settle", "who", "bp", "calls", "cover", "explore", "dump",
                                       "search"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--from", dest="start", help="state file to start from")
    ap.add_argument("--save", help="state file to write at the end")
    ap.add_argument("--png")
    ap.add_argument("--scale", type=int, default=1)
    ap.add_argument("--listing")
    ap.add_argument("--trace")
    ap.add_argument("--ram-code", metavar="FF0000-FFBFFF=010000", help="this work RAM holds a copy of the ROM from there on: "
                    "log what runs and is read in it at its place in the ROM (several with commas)")
    ap.add_argument("--kinds", default="rw")
    ap.add_argument("--log", action="store_true", help="who: print every access")
    ap.add_argument("--max", type=int, default=0, help="changes: skip bytes that changed more often")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--every", type=int, default=30, help="strip: frames between pictures")
    ap.add_argument("--cols", type=int, default=4, help="strip: pictures across")
    ap.add_argument("--seed", type=int, default=1, help="explore: random seed")
    ap.add_argument("--pool", type=int, default=96, help="explore: save states kept")
    ap.add_argument("--seconds", type=float, default=0, help="explore: stop after this much wall-clock time")
    ap.add_argument("--pad", type=int, choices=(3, 6), help="explore: 3- or 6-button pad (default: what the header lists)")
    ap.add_argument("--no-regions", action="store_true", help="explore: skip the starts in the three regions")
    ap.add_argument("--z80", metavar="FILE", help="cover, explore: trace the Z80 as well and add it to this file (z80trace.py)")
    a = ap.parse_args()
    globals()["cmd_" + a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
