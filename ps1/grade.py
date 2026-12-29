#!/usr/bin/env python3
"""Grade disasm.py against the sources of a finished decompilation of the same disc.

    grade.py GAME.cue SOURCE_DIR [--trace T.json.gz] [--no-trace] [--files A,B] [--missing] [--floor N]

SOURCE_DIR/<file name on the disc>/ holds the sources of each program file. Read are only the names that carry
an address: func_8001ABCD is code, D_8001ABCD is data (and jtbl_). Three numbers for each file:

  found     routines of the reference where the listing begins a routine (or at least has an instruction)
  as data   routines of the reference that the listing shows as data
  as code   data of the reference that the listing shows as code

With --no-trace the same without any run of the game, load addresses included. --floor N: exit code 1 when
fewer than N percent of all routines are found, or any data is shown as code.
"""
import argparse, glob, gzip, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm, disc, roundtrip  # noqa: E402


def names(root, m):
    f, d, c = set(), set(), set()
    for p in glob.glob(root + "/**/*", recursive=True):
        if os.path.isfile(p) and p.rsplit(".", 1)[-1] in ("c", "h", "s"):
            for a in re.findall(r"\b[ad]?label\s+D_([0-9A-F]{8})\b", open(p, encoding="utf-8", errors="replace").read() if p.endswith(".s") else ""): c.add(int(a, 16))
            for k, a in re.findall(r"\b(func|D|jtbl)_([0-9A-F]{8})\b", open(p, encoding="utf-8", errors="replace").read()):
                a = int(a, 16)
                if m.lo <= a < m.hi: (f if k == "func" else d).add(a)
    return f, d - f - c                                                  # a label inside hand-written assembly is code


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cue"); ap.add_argument("sources"); ap.add_argument("--trace"); ap.add_argument("--no-trace", action="store_true")
    ap.add_argument("--files"); ap.add_argument("--missing", action="store_true"); ap.add_argument("--floor", type=float)
    a = ap.parse_args()
    g = disc.Disc(a.cue); t = json.load(gzip.open(a.trace)) if a.trace else None
    todo = a.files.split(",") if a.files else [n for l, s, n in g.files() if os.path.isdir(os.path.join(a.sources, n))]
    if not todo: sys.exit("no folder in %s has the name of a program file of this disc: nothing to grade" % a.sources)
    T = [0] * 7; size = {n: (l, s) for l, s, n in g.files()}
    print("%-24s %8s %6s %14s %8s %8s %8s %s" % ("file", "base", "ran", "routines found", "as code", "as data", "D as code", "round trip"))
    for n in todo:
        try: m = disasm.load(g, n, None if a.no_trace else t)
        except Exception as e: print(n, "failed:", repr(e)); T[6] += 1; continue
        if not m: print("%-24s no load address" % n); T[6] += 1; continue
        f, d = names(os.path.join(a.sources, n), m)
        ok = roundtrip.build(m.listing()) == g.read(*size[n])
        hit = {x for x in f if x in m.funcs}; code = {x for x in f if m.idx(x) in m.code}
        wrong = {x for x in d if x & 3 == 0 and m.idx(x) in m.code}
        print("%-24s %08X %6d %6d of %4d %8d %8d %3d of %4d %s" % (n, m.base, len(m.ran), len(hit), len(f), len(code - hit), len(f - code), len(wrong), len(d), "OK" if ok else "BAD"))
        for i, x in enumerate((len(hit), len(f), len(code - hit), len(f - code), len(wrong), len(d), not ok)): T[i] += x
        if a.missing:
            for x in sorted(f - code): print("   missing func_%08X" % x)
            for x in sorted(wrong): print("   data as code D_%08X %s" % (x, disasm.MARK[m.code[m.idx(x)]]))
    print("all: %d of %d routines begin where the reference says (%.2f %%), %d more are code without a name, %d are shown as data; "
          "%d of %d data names are shown as code; %d files failed" % (T[0], T[1], 100 * T[0] / max(1, T[1]), T[2], T[3], T[4], T[5], T[6]))
    if a.floor is not None: sys.exit(bool(not T[1] or 100 * T[0] < a.floor * T[1] or T[4] or T[6]))


if __name__ == "__main__": main()
