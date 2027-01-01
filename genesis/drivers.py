#!/usr/bin/env python3
"""Which Genesis games share a sound driver? Told from the code, not from names.

    drivers.py scan ROM_OR_FOLDER ... --out drivers.json [--frames 3600]     # .md .bin .gen, or .zip
    drivers.py group drivers.json [--least 0.5] [--text groups.txt]
    drivers.py pair drivers.json GAME GAME                                   # how alike are these two
    drivers.py --test

`scan` runs each game for a minute of game time with the start button pressed now
and then, and takes two things: the programs the Z80 ran, and the 68000 code that
writes to the sound chips or to Z80 RAM, with the code around it that ran too. A
game is scanned once; a stopped scan goes on.

Each instruction is turned into a word without addresses (branch targets, places
in ROM and RAM), and the code into the set of all rows of six words in it. Two
sets are compared by the share of the smaller one that is in the other. Rows
found in more than a quarter of all games (waiting for the bus, for the chip) say
nothing about the family, and `group` leaves them out.

`group` joins games whose Z80 programs, or 68000 sides, are at least --least
alike, and prints both numbers. A game that plays its first sound late shows
little code; "small" marks those, and a small set is never joined.
"""
import argparse
import hashlib
import json
import os
import subprocess
import re
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sms"))
import m68k  # noqa: E402
import z80  # noqa: E402

ROW = 6
ROMS = (".md", ".bin", ".gen", ".smd")
NEAR = 0x800
SMALL = 40              # rows


def word68(ins):
    """An instruction without its addresses."""
    t = ins.text()
    m, _, ops = t.partition(" ")
    if ins.target is not None:
        ops = re.sub(r"\$[0-9A-Fa-f]+", "@", ops)
    ops = re.sub(r"\(\$[0-9A-Fa-f]+\)\.[lw]", lambda x: x.group(0) if x.group(0)[2:4].upper() in ("A0", "A1", "C0") else "@", ops)
    ops = re.sub(r"\$[0-9A-Fa-f]+\((pc[^)]*)\)", r"@(\1)", ops)
    return m + " " + re.sub(r"#\$[0-9A-Fa-f]{5,}", "#@", ops.strip())


def wordz(ins):
    t = ins.text()
    return re.sub(r"\$[0-9A-Fa-f]{4}\b", lambda x: x.group(0) if x.group(0)[1:4] in ("400", "600", "7F1") else "@",
                  re.sub(r"^(jr|djnz)( .*?)\$[0-9A-Fa-f]+$", r"\1\2@", t))


def rows(runs):
    """Hashes of all rows of ROW words in lists of consecutive instructions."""
    out = set()
    for words in runs:
        for i in range(len(words) - ROW + 1):
            out.add(hashlib.sha1("|".join(words[i:i + ROW]).encode()).hexdigest()[:12])
    return out


def runs_of(code, size):
    """{address: word}, {address: length}: the lists of consecutive words."""
    out, last = [], None
    for a in sorted(code):
        if a != last:
            out.append([])
        out[-1].append(code[a])
        last = a + size[a]
    return out


def z80_side(images):
    """The rows of the Z80 programs, the start-up program of the console aside (it is in every game)."""
    out, bytes_ = set(), 0
    for g in images:
        if g["instructions"] < 40:
            continue
        code, size = {}, {}
        for a in range(0x2000):
            if g["flags"][a] & 1:
                ins = z80.decode(bytes(g["mem"]) + bytes(8), a)
                if ins:
                    code[a], size[a] = wordz(ins), ins.size
        out |= rows(runs_of(code, size))
        bytes_ += sum(size.values())
    return out, bytes_


def main_side(rom, ran, seeds):
    code, size = {}, {}
    for a in ran:
        if any(abs(a - s) < NEAR for s in seeds):
            ins = m68k.decode(rom, a)
            if ins:
                code[a], size[a] = word68(ins), ins.size
    return rows(runs_of(code, size)), sum(size.values())


def scan(path, frames):
    import chiplog
    from retro import Core
    with tempfile.TemporaryDirectory() as tmp:
        if path.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                n = next(n for n in z.namelist() if n.lower().endswith(ROMS))
                data = z.read(n)
            path = os.path.join(tmp, "game.md")
            with open(path, "wb") as f:
                f.write(data)
        md = Core(path, trace=True, z80=True)
        log = os.path.join(tmp, "log")
        md.chip_log(log, dac=False)
        for i in range(frames):
            md.run(0x80 if i % 240 in (200, 201, 202) else 0)        # start
        md.chip_log(None)
        rom = bytes(md.rom)
        writes = chiplog.read(log)
    images = md.z80_images()
    seeds = {pc for _, pc, _, _, who, _ in writes if not who and pc < len(rom)}
    for g in images:
        for pcs in g["side_w"].values():
            seeds |= {p for p in pcs if p < len(rom)}
    seeds = sorted({s // 256 * 256 for s in seeds})
    ran = [a for a, f in enumerate(md.cdl()) if f & 1 and not a & 1]
    z, zb = z80_side(images)
    m, mb = main_side(rom, ran, seeds)
    by = {}
    for _, _, port, _, who, _ in writes:
        k = ("Z80 " if who else "68000 ") + ("PSG" if port == 4 else "YM2612")
        by[k] = by.get(k, 0) + 1
    return {"sha1": hashlib.sha1(rom).hexdigest(), "z80": sorted(z), "z80_bytes": zb, "main": sorted(m), "main_bytes": mb,
            "writes": by, "programs": len([g for g in images if g["instructions"] >= 40])}


def alike(a, b):
    small = min(len(a), len(b))
    return len(a & b) / small if small >= SMALL else 0.0


def common(sets):
    """Rows found in more than a quarter of the sets."""
    n = {}
    for s in sets:
        for r in s:
            n[r] = n.get(r, 0) + 1
    return {r for r, c in n.items() if c > max(4, len(sets) / 4)}


def group(data, least):
    """[[names]], {(a, b): (z80, main)}: families, each joined to the member it is most like."""
    names = sorted(data)
    sets = {}
    for side in ("z80", "main"):
        drop = common([set(data[n][side]) for n in names])
        for n in names:
            sets[side, n] = set(data[n][side]) - drop
    parent = {n: n for n in names}

    def top(n):
        while parent[n] != n:
            n = parent[n]
        return n
    pairs = {}
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            v = tuple(alike(sets[s, a], sets[s, b]) for s in ("z80", "main"))
            pairs[a, b] = v
            if max(v) >= least:
                parent[top(a)] = top(b)
    fam = {}
    for n in names:
        fam.setdefault(top(n), []).append(n)
    return sorted(fam.values(), key=lambda f: (-len(f), f)), pairs, sets


def test():
    """Two made-up programs, one moved to other addresses, one with other code."""
    def prog(base, other=False):
        text = ["ld hl,$%04X" % (base + 0x300), "ld a,(hl)", "or a", "jp z,$%04X" % base, "ld ($%04X),a" % (base + 0x200),
                "inc hl", "push hl", "ld b,$07", "call $%04X" % (base + 0x20), "pop hl", "dec a", "ret"]
        if other:
            text = text[::-1]
        out = b""
        for t in text:
            out += z80.assemble(t, base + len(out))
        code, size, a = {}, {}, 0
        while a < len(out):
            ins = z80.decode(out + bytes(8), a)
            code[a], size[a] = wordz(ins), ins.size
            a += ins.size
        return rows(runs_of(code, size))
    a, b, c = prog(0x100), prog(0x900), prog(0x100, True)
    ok = a == b and not a & c and len(a) == 12 - ROW + 1
    print("drivers: OK" if ok else "drivers: FAILED")
    return not ok


def main():
    if "--test" in sys.argv:
        return test()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("scan", "one", "group", "pair"))
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", default="drivers.json")
    ap.add_argument("--frames", type=int, default=3600)
    ap.add_argument("--least", type=float, default=0.5)
    ap.add_argument("--text")
    a = ap.parse_args()
    if a.what == "one":                                 # scan's own helper
        json.dump(scan(a.files[0], a.frames), sys.stdout)
        return 0
    if a.what == "scan":
        data = json.load(open(a.out)) if os.path.exists(a.out) else {}
        files = []
        for f in a.files:
            files += [os.path.join(f, x) for x in sorted(os.listdir(f))] if os.path.isdir(f) else [f]
        for f in files:
            name = os.path.splitext(os.path.basename(f))[0]
            if not f.lower().endswith(ROMS + (".zip",)) or name in data and "error" not in data[name]:
                continue
            try:
                # a process for each game: the core keeps its memory, and a crash stays its own
                r = subprocess.run([sys.executable, os.path.abspath(__file__), "one", f, "--frames", str(a.frames)],
                                   capture_output=True, timeout=600)
                if r.returncode:
                    raise RuntimeError("code %d %s" % (r.returncode, r.stderr.decode(errors="replace").strip()[-120:]))
                data[name] = json.loads(r.stdout)
                d = data[name]
                print("%-60s Z80 %5d bytes, 68000 %5d bytes, %s" % (name[:60], d["z80_bytes"], d["main_bytes"], d["writes"]), flush=True)
            except Exception as e:                      # one bad dump must not end the scan
                data[name] = {"error": repr(e)}
                print("%-60s %r" % (name[:60], e), flush=True)
            with open(a.out + ".tmp", "w") as g:
                json.dump(data, g)
            os.replace(a.out + ".tmp", a.out)
        return 0
    data = {k: v for k, v in json.load(open(a.files[0])).items() if "error" not in v}
    fam, pairs, sets = group(data, a.least)
    if a.what == "pair":
        x, y = sorted(next(n for n in data if q.lower() in n.lower()) for q in a.files[1:3])
        print("%s / %s: Z80 %.2f, 68000 %.2f" % ((x, y) + pairs[x, y]))
        return 0
    out = []
    for i, f in enumerate(fam):
        if len(f) > 1:
            out.append("family %d, %d games" % (i + 1, len(f)))
        for n in f:
            best = max(((pairs[min(n, o), max(n, o)], o) for o in data if o != n), key=lambda p: max(p[0]))
            out.append("%s%-58s Z80 %4d rows, 68000 %4d rows%s; most like %s (Z80 %.2f, 68000 %.2f)" % (
                "  " if len(f) > 1 else "alone: ", n[:58], len(sets["z80", n]), len(sets["main", n]),
                " small" if max(len(sets["z80", n]), len(sets["main", n])) < SMALL else "", best[1][:34], *best[0]))
    print("\n".join(out))
    if a.text:
        with open(a.text, "w") as g:
            g.write("\n".join(out) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
