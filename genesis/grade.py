#!/usr/bin/env python3
"""Grade the disassembler and the core on a fixed set of games: run it after every change of a tool.

    grade.py tests.json                  # the table; exit code 1 when anything is worse than the baseline
    grade.py tests.json --keep           # and store the numbers as the new baseline
    grade.py tests.json --quick          # without playing the movies
    grade.py tests.json --missing NAME   # the code labels of one game that the listing shows as data

tests.json (yours: it names ROMs, movies and disassemblies, none of which are part of this repository):

    {"baseline": "baseline.json", "work": "out",
     "games": [{"name": "Game", "rom": "game.md", "trace": "game.trace.json", "labels": null,
                "reference": ["disasm/*.asm"],                       published sources of the same ROM
                "movie": "game.bk2", "core": "path of a core folder", "marks": "game.marks.txt"}]}

Paths are relative to tests.json. A reference is read for the labels that carry their address in their name
(loc_1A2B:, sub_1A2B:, byte_1A2B: ...). What follows the label says whether the place is code or data. Three
numbers come of it: code labels where the listing begins an instruction, data labels it shows as code, and
labels that fall inside one of its instructions.

The marks file holds what BizHawk itself had in work RAM while it played the movie: lines "h FRAME SHA256" as
the --hash option of a movie player script writes them. The movie is played on the core and must give the same
hash at every mark. The trace is fixed, so a change in the first numbers comes from the disassembler alone.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import disasm  # noqa: E402
import roundtrip  # noqa: E402

LABEL = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*_([0-9A-F]{1,6})):{1,2}\s*(.*)$")
OTHER = re.compile(r"^[A-Za-z_.@][A-Za-z0-9_.@]*:{1,2}\s*(.*)$")
DATA = re.compile(r"^(dc|dcb|ds)\.[bwl]\b|^(b?incbin|binclude)\b", re.I)
CODE = re.compile(r"^(abcd|addi?|adda|addq|addx|andi?|as[lr]|b(cc|cs|eq|ge|gt|hi|hs|le|lo|ls|lt|mi|ne|pl|vc|vs|ra|sr)|"
                  r"bchg|bclr|bset|btst|chk|clr|cmp[aim]?|db(f|ra|t|cc|cs|eq|ge|gt|hi|hs|le|lo|ls|lt|mi|ne|pl|vc|vs)|"
                  r"div[su]|eori?|exg|ext|illegal|jmp|jsr|lea|link|ls[lr]|movea?|movem|movep|moveq|mul[su]|nbcd|negx?|nop|"
                  r"not|ori?|pea|reset|ro[lr]|rox[lr]|rt[ers]|s(t|f|cc|cs|eq|ge|gt|hi|hs|le|lo|ls|lt|mi|ne|pl|vc|vs)|"
                  r"stop|sub[aiqx]?|swap|tas|trap|trapv|tst|unlk)(\.[bwls])?(\s|$)", re.I)


def reference(globs):
    """({address: label} on code, the same on data). A place with a macro behind it is left out."""
    code, data = {}, {}
    for pattern in globs:
        for path in sorted(glob.glob(pattern, recursive=True)):
            wait = []
            for line in open(path, encoding="latin-1"):
                line = line.split(";")[0].rstrip()
                if not line.strip():
                    continue
                m = LABEL.match(line)
                if m:
                    wait.append((int(m[2], 16), m[1]))
                    line = m[3]
                else:
                    o = OTHER.match(line)
                    if o:
                        line = o[1]
                line = line.strip()
                if not line:
                    continue
                into = data if DATA.match(line) else code if CODE.match(line) else None
                if into is not None:
                    into.update(wait)
                wait = []
    return code, data


def grade_listing(items, code, data):
    start, kind = {}, {}
    for it in items:
        start[it[0]] = it[2]
        if it[2] != "d":
            for b in range(it[0], it[0] + it[1]):
                kind[b] = it[2]
    end = items[-1][0] + items[-1][1]
    code = {a: n for a, n in code.items() if a < end}
    data = {a: n for a, n in data.items() if a < end}
    found = {a for a in code if start.get(a, "d") != "d"}
    inside = {a for a in code if a in kind and start.get(a, "d") == "d"}
    return {"code": len(code), "found": len(found), "inside": len(inside), "data": len(data),
            "data_as_code": sum(1 for a in data if a in kind)}, sorted((a, code[a]) for a in set(code) - found)


def load_movie(path):
    """frames, info; the site packs a movie into one more zip."""
    import movie
    if zipfile.is_zipfile(path):
        z = zipfile.ZipFile(path)
        if len(z.namelist()) == 1:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".mov") as f:
                f.write(z.read(z.namelist()[0]))
                f.flush()
                return movie.load(f.name)
    return movie.load(path)


def play(rom, path, core, marks):
    """(marks equal, marks compared, frame of the first difference or None)"""
    import retro
    want = [l.split() for l in open(marks) if l.startswith("h ")]
    want = [(int(w[1]), w[2].upper()) for w in want]
    frames, info = load_movie(path)
    six = '"UseSixButton":true' in info.get("syncsettings", "").replace(" ", "") or info.get("pad1") == "6"
    lib = os.path.join(core, retro.PLAIN) if core else None
    md = retro.Core(rom, core=lib, pad6=six)
    same, at = 0, 0
    for frame, value in want:
        while at < frame:
            f = frames[at] if at < len(frames) else (0, 0)
            if f == "reset":
                md.reset()
            elif f == "power":
                md.lib.rob_power()
            md.run(f[0], 1, f[1]) if isinstance(f, tuple) else md.run(0)
            at += 1
        if hashlib.sha256(md.ram_bytes()).hexdigest().upper() != value:
            return same, len(want), frame
        same += 1
    return same, len(want), None


def pct(n, of):
    return "%d of %d (%.1f%%)" % (n, of, 100.0 * n / of) if of else "-"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("tests")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--missing")
    a = ap.parse_args()
    base = os.path.dirname(os.path.abspath(a.tests))

    def at(p):
        return p and os.path.join(base, os.path.expanduser(p))

    cfg = json.load(open(a.tests))
    work = at(cfg.get("work", "out"))
    os.makedirs(work, exist_ok=True)
    keep = at(cfg.get("baseline", "baseline.json"))
    old = json.load(open(keep)) if os.path.exists(keep) else {}
    rows, results, worse_any = [], {}, False
    for g in cfg["games"]:
        name = g["name"]
        if (a.only or a.missing or name) != name:
            continue
        rom_path = at(g["rom"])
        rom = open(rom_path, "rb").read()
        labels = json.load(open(at(g["labels"]))) if g.get("labels") else {}
        lst = disasm.Listing(rom, disasm.load_trace(at(g["trace"])), labels)
        j = lst.to_json()
        with open(os.path.join(work, name.replace(" ", "-") + ".json"), "w") as f:
            json.dump(j, f)
        built, problems = roundtrip.build(j)
        r = {"round_trip": built == rom and not problems}
        lost = []
        if g.get("reference"):
            got, lost = grade_listing(j["items"], *reference([at(p) for p in g["reference"]]))
            r.update(got)
        if a.missing:
            for addr, label in lost:
                print("%06X %s" % (addr, label))
            return 0
        if g.get("marks") and not a.quick:
            r["marks_same"], r["marks"], r["first_difference"] = play(rom_path, at(g["movie"]), at(g.get("core")), at(g["marks"]))
        was, bad = old.get(name, {}), []
        for key, sign in (("found", -1), ("inside", 1), ("data_as_code", 1), ("marks_same", -1), ("round_trip", -1)):
            if key in r and key in was and (r[key] - was[key]) * sign > 0:
                bad.append("%s %s -> %s" % (key, was[key], r[key]))
        if not r["round_trip"]:
            bad = bad or ["round trip"]
        if r.get("first_difference"):
            bad = bad or ["out of step"]
        worse_any |= bool(bad)
        results[name] = dict(was, **r)
        rows.append([name, pct(r.get("found", 0), r.get("code")), pct(r.get("data_as_code", 0), r.get("data")),
                     str(r["inside"]) if "inside" in r else "-", "same" if r["round_trip"] else "NOT the same",
                     "-" if "marks" not in r else "same, %d marks" % r["marks"] if r["first_difference"] is None
                     else "differs by frame %d" % r["first_difference"], "; ".join(bad) or ("ok" if was else "new")])
    head = ["game", "code labels found", "data shown as code", "labels inside", "round trip", "RAM as in BizHawk", "verdict"]
    width = [max(len(r[i]) for r in rows + [head]) for i in range(len(head))]
    for r in [head, ["-" * w for w in width]] + rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, width)).rstrip())
    with open(os.path.join(work, "grade.json"), "w") as f:
        json.dump({"when": time.strftime("%Y-%m-%d %H:%M"), "games": results}, f, indent=1)
    if a.keep:
        with open(keep, "w") as f:
            json.dump(dict(old, **results), f, indent=1)
    return 1 if worse_any else 0


if __name__ == "__main__":
    sys.exit(main())
