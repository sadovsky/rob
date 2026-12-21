#!/usr/bin/env python3
"""Build a listing for every Atari 2600 ROM in a directory.

    batch.py /path/to/roms --out DIR [--explore 20000] [--only SLUG ...]

ROMs are .a26 or .bin files. Per game (named from the file name without its
region tags: "Pitfall! (USA).a26" -> pitfall) it writes under OUT:

    traces/SLUG.trace.json     execution log; made with `lab.py explore` when
                               missing or when --explore is given (merged in)
    labels/SLUG.labels.json    names and comments; created empty, never overwritten
    json/SLUG.json.gz          the listing as data (gzip; the tools read it as it is)
    text/SLUG.txt              the listing as text
    results.json               per-game statistics, round-trip result included

No ROM bytes are copied except as they appear in a listing.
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


def title(name):
    base = os.path.splitext(os.path.basename(name))[0]
    return re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", "", base).strip()


def slug(name):
    base = title(name).replace("&", "and").replace("'", "")
    return re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")


def table(results):
    """A README table for a results.json."""
    rows = ["| Game | Scheme | Size | Code bytes (ran / flow / guess) | Data read | Unknown | Names | Round trip |",
            "|---|---|---|---|---|---|---|---|"]
    for s, v in sorted(results.items(), key=lambda kv: kv[1]["title"].lower()):
        c = v["code_bytes"]
        rows.append("| [%s](text/%s.txt) | %s | %d KB | %s / %s / %s | %s | %s | %s%s | %s |" % (
            v["title"], s, v["scheme"], v["size"] >> 10, format(c["ran"], ","), format(c["flow"], ","),
            format(c["guess"], ","), format(v["data_bytes"], ","), format(v["unknown_bytes"], ","),
            format(v["names"], ","), " (%d by hand)" % v["hand_labels"] if v["hand_labels"] else "", v["roundtrip"]))
    return "\n".join(rows)


def build(job):
    """Write one game's listing from its trace and labels; returns (slug, results entry)."""
    roms, out, fn, s = job
    labels = os.path.join(out, "labels", s + ".labels.json")
    if not os.path.exists(labels):
        with open(labels, "w") as f:
            json.dump({"_meta": {"title": title(fn), "notes": []}, "rom": {}, "ram": {}}, f, indent=1)
            f.write("\n")
    with open(os.path.join(roms, fn), "rb") as f:
        rom = f.read()
    with open(labels) as f:
        lab = json.load(f)
    j = disasm.Listing(rom, disasm.load_trace(os.path.join(out, "traces", s + ".trace.json")), lab).to_json()
    with gzip.GzipFile(os.path.join(out, "json", s + ".json.gz"), "wb", mtime=0) as f:
        f.write(json.dumps(j, separators=(",", ":")).encode())
    with open(os.path.join(out, "text", s + ".txt"), "w") as f:
        f.write("\n".join(disasm.render(j, rom=rom)) + "\n")
    bad, _ = roundtrip.check(rom, j)
    m = j["_meta"]
    hand = sum(1 for part in ("rom", "ram") for v in lab.get(part, {}).values() if v.get("name"))
    keep = ("scheme", "size", "banks", "org", "code_bytes", "data_bytes", "unknown_bytes", "traced_instructions",
            "undocumented", "skips", "jump_table_entries", "used_as")
    return s, dict({k: m[k] for k in keep}, title=m.get("title", title(fn)), kernels=len(m["kernels"]),
                   names=len(j["names"]), hand_labels=hand, roundtrip="ok" if not bad else "%d mismatches" % bad)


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
    ap.add_argument("--out", required=True)
    ap.add_argument("--table", action="store_true", help="print a README table from OUT/results.json and stop")
    ap.add_argument("--explore", type=int, default=0, help="frames of coverage-guided play to add to each trace")
    ap.add_argument("--first", type=int, default=20000, help="frames to explore when a game has no trace yet")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--seconds", type=float, default=0, help="wall-clock cap on each exploration")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="explorations run side by side")
    a = ap.parse_args()
    if a.table:
        with open(os.path.join(a.out, "results.json")) as f:
            print(table(json.load(f)))
        return
    for d in ("traces", "labels", "json", "text"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    games, seen = [], {}
    for fn in sorted(f for f in os.listdir(a.roms) if f.lower().endswith((".a26", ".bin"))):
        s = slug(fn)
        if a.only and s not in a.only:
            continue
        if s in seen:
            ap.error("%s and %s would both be %s" % (seen[s], fn, s))
        seen[s] = fn
        games.append((fn, s))
    running = []
    for fn, s in games:
        trace = os.path.join(a.out, "traces", s + ".trace.json")
        frames = a.explore or (0 if os.path.exists(trace) else a.first)
        if not frames:
            continue
        while len(running) >= a.jobs:
            running = [p for p in running if p.poll() is None]
            if len(running) >= a.jobs:
                running[0].wait()
        running.append(subprocess.Popen([sys.executable, os.path.join(HERE, "lab.py"), os.path.join(a.roms, fn),
                                         "explore", str(frames), "--trace", trace] +
                                        (["--seconds", str(a.seconds)] if a.seconds else []),
                                        stdout=subprocess.DEVNULL))
    for p in running:
        p.wait()
    untraced = [s for _, s in games if not os.path.exists(os.path.join(a.out, "traces", s + ".trace.json"))]
    with concurrent.futures.ProcessPoolExecutor(a.jobs) as pool:
        for s, v in pool.map(build, [(a.roms, a.out) + g for g in games]):
            c = v["code_bytes"]
            print("%-34s %-4s %5d  code %5d ran %5d flow %4d guess  data %5d  unknown %5d  %2d kernels  "
                  "round trip %s" % (
                s, v["scheme"], v["size"], c["ran"], c["flow"], c["guess"], v["data_bytes"], v["unknown_bytes"],
                v["kernels"], v["roundtrip"]), flush=True)
            save_result(os.path.join(a.out, "results.json"), s, v)
    if untraced:
        print("no trace, listed without running: " + ", ".join(untraced))


if __name__ == "__main__":
    main()
