#!/usr/bin/env python3
"""Build a listing for every Genesis / Mega Drive game in a directory.

    batch.py /path/to/roms --out OUT [--explore 600000] [--only SLUG ...] [--jobs 3]

Per game (.md, .bin or .gen; named from the file name without its region tags:
"Phantasy Star II (USA, Europe) (Rev A).md" -> phantasy-star-ii) it writes
under OUT/Genesis:

    traces/SLUG.trace.json     execution log; made with `lab.py explore` when
                               missing or when --explore is given (merged in)
    traces/SLUG.z80.bin        what the game loaded into Z80 RAM, if anything
    labels/SLUG.labels.json    names and comments; created empty, never overwritten
    json/SLUG.json.gz          the listing as data (gzip; the tools read it as it is)
    text/SLUG.txt              the listing as text
    z80/SLUG.z80.txt           the Z80 sound program, listed statically
    results.json               per-game statistics, round-trip result included

A run that was stopped is picked up again: a game that has its trace is not
explored a second time, and results.json is written game by game. No ROM
bytes are copied except as they appear in a listing.
"""
import argparse
import concurrent.futures
import fcntl
import gzip
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import disasm  # noqa: E402
import roundtrip  # noqa: E402
import z80list  # noqa: E402

SYSTEM = "Genesis"
EXTENSIONS = (".md", ".bin", ".gen")


def slug(name):
    base = os.path.splitext(os.path.basename(name))[0]
    base = re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", "", base)
    base = base.replace("&", "and").replace("'", "")
    return re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")


def title(name):
    base = os.path.splitext(os.path.basename(name))[0]
    return re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", "", base).strip()


def table(results):
    """The README table for a results.json."""
    rows = ["| Game | Size | Code bytes (ran / reached / flow / guess) | Routines | Explored | Round trip |",
            "|---|---|---|---|---|---|"]
    for s, v in sorted(results.items(), key=lambda kv: kv[1]["title"].lower()):
        c = v["code_bytes"]
        rows.append("| [%s](%s/text/%s.txt) | %d KB | %s / %s / %s / %s | %s%s | %s frames | %s |" % (
            v["title"], SYSTEM, s, v["size"] >> 10, format(c["ran"], ","), format(c["reached"], ","), format(c["flow"], ","),
            format(c["guess"], ","), format(v["routines"], ","),
            " (%d by hand)" % v["hand_labels"] if v["hand_labels"] else "", format(v["explored"]["frames"], ","), v["roundtrip"]))
    return "\n".join(rows)


def settled(runs):
    """From the explorations' progress: the frames played, and after how many the count of instructions
    had reached 90 % and 99 % of the first run's final count."""
    out = {"frames": sum(r["frames"] for r in runs), "to_90": None, "to_99": None}
    curve = runs[0].get("curve") if runs else None
    if curve:
        final = curve[-1][1]
        for key, share in (("to_90", 0.90), ("to_99", 0.99)):
            out[key] = next(f for f, n in curve if n >= final * share)
    return out


def build(job):
    """Write one game's listing from its trace and labels; returns (slug, results entry)."""
    roms, out, fn, s = job
    out = os.path.join(out, SYSTEM)
    labels = os.path.join(out, "labels", s + ".labels.json")
    if not os.path.exists(labels):
        with open(labels, "w") as f:
            json.dump({"_meta": {"title": title(fn), "notes": []}, "rom": {}, "ram": {}}, f, indent=1)
            f.write("\n")
    with open(os.path.join(roms, fn), "rb") as f:
        rom = f.read()
    with open(labels) as f:
        lab = json.load(f)
    trace = disasm.load_trace(os.path.join(out, "traces", s + ".trace.json"))
    j = disasm.Listing(rom, trace, lab).to_json()
    write_listing(os.path.join(out, "json", s + ".json.gz"), json.dumps(j, separators=(",", ":")).encode())
    with open(os.path.join(out, "text", s + ".txt"), "w") as f:
        f.write("\n".join(disasm.render(j, rom=rom)) + "\n")
    bad, _ = roundtrip.check(rom, j)
    m = j["_meta"]
    z = m.get("z80")
    zinfo = None
    image = os.path.join(out, "traces", s + ".z80.bin")
    if z and os.path.exists(image):
        with open(image, "rb") as f:
            lines, zcode, zguess = z80list.listing(f.read())
        with open(os.path.join(out, "z80", s + ".z80.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
        zinfo = {"bytes": os.path.getsize(image), "code": zcode, "guessed": zguess,
                 "rom": "%06X" % z["rom"] if z.get("rom") is not None else None, "same": z.get("same", 0),
                 "loaders": ["%06X" % a for a in z["loaders"]]}
    hand = sum(1 for v in j.get("ram", {}).values() if v.get("name")) + \
        sum(1 for v in lab.get("rom", {}).values() if v.get("name"))
    h = m.get("header") or {}
    return s, {"title": lab.get("_meta", {}).get("title") or title(fn), "size": m["size"], "serial": h.get("serial"),
               "regions": h.get("regions"), "devices": h.get("devices"), "sram": h.get("sram"),
               "checksum_right": h.get("checksum_right"), "code_bytes": m["code_bytes"],
               "guessed_share_of_code": m["guessed_share_of_code"], "split": m["split"],
               "traced_instructions": m["traced_instructions"], "traced_undecoded": m["traced_undecoded"],
               "jump_tables": m["jump_tables"], "routines": m["routines"], "names": len(j["names"]),
               "hand_labels": hand, "explored": settled(m.get("runs", [])), "z80": zinfo,
               "roundtrip": "ok" if not bad else "%d mismatches" % bad}


def write_listing(path, data):
    """Write a gzip file and read it back before it takes the old one's place."""
    tmp = path + ".tmp"
    with open(tmp, "wb") as raw, gzip.GzipFile(path, "wb", mtime=0, fileobj=raw) as f:     # the header keeps the real name
        f.write(data)
    with gzip.open(tmp, "rb") as f:
        if f.read() != data:
            raise OSError("%s did not reach the disk whole" % path)
    os.replace(tmp, path)


def save_result(path, slug_, entry):
    """Add one entry to a results.json, under a lock: another batch may be writing to it."""
    with open(path, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        text = f.read()
        results = json.loads(text) if text.strip() else {}
        results[slug_] = entry
        f.seek(0)
        f.truncate()
        json.dump(results, f, indent=1, sort_keys=True)
        f.write("\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("roms")
    ap.add_argument("--table", action="store_true", help="print the README table from OUT/Genesis/results.json and stop")
    ap.add_argument("--out", required=True, help="the directory that holds Genesis/")
    ap.add_argument("--explore", type=int, default=0, help="frames of coverage-guided play to add to each trace")
    ap.add_argument("--first", type=int, default=600000, help="frames to explore when a game has no trace yet")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--seed", type=int, default=1, help="seed of the explorations (another seed adds to a trace)")
    ap.add_argument("--seconds", type=float, default=0, help="wall-clock cap on each exploration")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="explorations and listings made side by side")
    a = ap.parse_args()
    if os.path.basename(os.path.abspath(a.out)) == SYSTEM:
        ap.error("--out is the directory above %s/" % SYSTEM)
    if a.table:
        print(table(json.load(open(os.path.join(a.out, SYSTEM, "results.json")))))
        return
    games = []
    for d in ("traces", "labels", "json", "text", "z80"):
        os.makedirs(os.path.join(a.out, SYSTEM, d), exist_ok=True)
    seen = {}
    for fn in sorted(f for f in os.listdir(a.roms) if f.lower().endswith(EXTENSIONS)):
        s = slug(fn)
        if a.only and s not in a.only:
            continue
        if s in seen:
            ap.error("%s and %s would both be %s" % (seen[s], fn, s))
        seen[s] = fn
        games.append((fn, s))
    # traces first, several at a time
    running = []
    for fn, s in games:
        trace = os.path.join(a.out, SYSTEM, "traces", s + ".trace.json")
        frames = a.explore or (0 if os.path.exists(trace) else a.first)
        if not frames:
            continue
        while len(running) >= a.jobs:
            running = [p for p in running if p.poll() is None]
            if len(running) >= a.jobs:
                running[0].wait()
        print("exploring %s for %d frames" % (s, frames), flush=True)
        running.append(subprocess.Popen([sys.executable, os.path.join(HERE, "lab.py"), os.path.join(a.roms, fn),
                                         "explore", str(frames), "--trace", trace, "--seed", str(a.seed)] +
                                        (["--seconds", str(a.seconds)] if a.seconds else []),
                                        stdout=subprocess.DEVNULL))
    for p in running:
        p.wait()
    # a cartridge the core cannot run leaves no trace: its listing is from static analysis alone
    untraced = [s for _, s in games if not os.path.exists(os.path.join(a.out, SYSTEM, "traces", s + ".trace.json"))]
    with concurrent.futures.ProcessPoolExecutor(a.jobs) as pool:
        for s, v in pool.map(build, [(a.roms, a.out) + g for g in games]):
            c = v["code_bytes"]
            print("%-40s %4d KB  code %6d ran %6d reached %6d flow %5d guess  %5d routines  round trip %s" % (
                s, v["size"] >> 10, c["ran"], c["reached"], c["flow"], c["guess"], v["routines"], v["roundtrip"]),
                flush=True)
            save_result(os.path.join(a.out, SYSTEM, "results.json"), s, v)
    if untraced:
        print("no trace, listed without running: " + ", ".join(untraced))


if __name__ == "__main__":
    main()
