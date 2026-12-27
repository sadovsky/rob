#!/usr/bin/env python3
"""Build a listing for every SNES game in a directory by running it.

    batch.py /path/to/roms --out ../../listings [--first 600000] [--explore N] [--only SLUG ...] [--jobs 3]

Per game (named from the file name without its region tags: "Super Metroid
(Japan, USA) (En,Ja).sfc" -> super-metroid) it writes under OUT/SNES:

    traces/SLUG.trace.json     execution trace; made with `lab.py explore` until it holds
                               --first frames of play, and --explore adds more (merged in)
    traces/SLUG.state          the deepest state the exploration reached; the next one starts
                               from there as well as from power-on
    states/SLUG/*.state        optional, yours: states made with `lab.py run ... --save` deep in
                               the game; every exploration starts from them too
    logs/SLUG.explore.log      its progress lines: frames played, instructions seen
    labels/SLUG.labels.json    names and comments; created empty, never overwritten
    json/SLUG.json.gz          the listing as data: the annotation disasm.py --annot renders
    text/SLUG.txt              the listing as text; binary blocks are one line each
    results.json               per-game statistics, round-trip result included

A batch that is stopped can be run again: traces are saved as they grow and a game
whose trace has the frames asked for is not played again. No ROM bytes are copied
except as they appear in a listing.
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
import listing  # noqa: E402
import rom as rommod  # noqa: E402
import roundtrip  # noqa: E402
import trace as tracefile  # noqa: E402

EXTENSIONS = (".sfc", ".smc")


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
    rows = ["| Game | Size | Code bytes (ran / flow / guess) | Share of the ROM | Routines | Frames played | Round trip |",
            "|---|---|---|---|---|---|---|"]
    for s, v in sorted(results.items(), key=lambda kv: kv[1]["title"].lower()):
        c = v["code_bytes"]
        rows.append("| %s | %d KB %s | %s / %s / %s | %.1f%% | %s%s | %s | %s |" % (
            v["title"], v["size"] >> 10, v["mapping"], format(c["ran"], ","), format(c["flow"], ","), format(c["guess"], ","),
            100.0 * sum(c.values()) / v["size"], format(v["routines"], ","),
            " (%d by hand)" % v["hand_labels"] if v["hand_labels"] else "", format(v["frames"], ","), v["roundtrip"]))
    return "\n".join(rows)


def frames_in(path):
    """Frames of play a trace file holds; 0 when there is none."""
    if not os.path.exists(path):
        return 0
    with open(path) as f:
        head = f.read(200)
    m = re.search(r'"frames":(\d+)', head)
    return int(m.group(1)) if m else 0


def build(job):
    """Write one game's listing from its trace and labels; returns (slug, results entry)."""
    roms, out, fn, s = job
    out = os.path.join(out, "SNES")
    labels = os.path.join(out, "labels", s + ".labels.json")
    if not os.path.exists(labels):
        with open(labels, "w") as f:
            json.dump({"_meta": {"title": title(fn), "notes": []}, "rom": {}, "ram": {}}, f, indent=1)
            f.write("\n")
    rom = rommod.load(os.path.join(roms, fn))
    with open(labels) as f:
        lab = json.load(f)
    tpath = os.path.join(out, "traces", s + ".trace.json")
    trace = tracefile.Trace.load(tpath) if os.path.exists(tpath) else None
    annot = listing.Builder(rom, trace, lab).annotation()
    write_listing(os.path.join(out, "json", s + ".json.gz"), json.dumps(annot, separators=(",", ":")).encode())
    with open(os.path.join(out, "text", s + ".txt"), "w") as f:
        f.write("\n".join(listing.render(annot, rom)) + "\n")
    rows, bad, _ = roundtrip.check_listing(rom, annot)
    m = annot["_meta"]
    hand = sum(1 for v in lab.get("ram", {}).values() if v.get("name")) + sum(1 for v in lab.get("rom", {}).values() if v.get("name"))
    return s, {"title": m.get("title") or title(fn), "header_title": rom.title, "size": m["size"],
               "mapping": "HiROM" if rom.hirom else "LoROM", "cart_type": rom.cart_type, "sram_kb": rom.sram_size() >> 10,
               "code_bytes": m["code_bytes"], "instructions": m["instructions"], "traced_instructions": m["traced_instructions"],
               "jump_tables": m["jump_tables"], "routines": m["routines"], "data_bytes": m["data_bytes"],
               "ram_code_bytes": m["ram_code_bytes"], "frames": m["frames"], "rows": rows, "hand_labels": hand,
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
    ap.add_argument("--table", action="store_true", help="print the README table from OUT/SNES/results.json and stop")
    ap.add_argument("--out", required=True, help="the directory that holds SNES/")
    ap.add_argument("--explore", type=int, default=0, help="frames of coverage-guided play to add to each trace")
    ap.add_argument("--first", type=int, default=600000, help="frames of play every trace should hold at least")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--seconds", type=float, default=0, help="wall-clock cap on each exploration")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="explorations run side by side")
    ap.add_argument("--no-explore", action="store_true", help="build the listings from the traces as they are")
    a = ap.parse_args()
    if os.path.basename(os.path.abspath(a.out)) in ("SNES",):
        ap.error("--out is the directory above SNES/")
    if a.table:
        print(table(json.load(open(os.path.join(a.out, "SNES", "results.json")))))
        return
    games = []
    for d in ("traces", "labels", "json", "text", "logs"):
        os.makedirs(os.path.join(a.out, "SNES", d), exist_ok=True)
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
        trace = os.path.join(a.out, "SNES", "traces", s + ".trace.json")
        have = frames_in(trace)
        frames = 0 if a.no_explore else a.explore or max(0, a.first - have)
        if not frames:
            continue
        while len(running) >= a.jobs:
            running = [p for p in running if p.poll() is None]
            if len(running) >= a.jobs:
                running[0].wait()
        print("exploring %s for %d frames" % (s, frames), flush=True)
        state = os.path.join(a.out, "SNES", "traces", s + ".state")
        log = open(os.path.join(a.out, "SNES", "logs", s + ".explore.log"), "a")
        running.append(subprocess.Popen([sys.executable, os.path.join(HERE, "lab.py"), os.path.join(a.roms, fn),
                                         "explore", str(frames), "--trace", trace, "--resume", state,
                                         "--states", os.path.join(a.out, "SNES", "states", s),
                                         "--seed", str(1 + have // 1000), "--report", str(max(5000, frames // 40))] +
                                        (["--seconds", str(a.seconds)] if a.seconds else []),
                                        stdout=log, stderr=subprocess.STDOUT))
    for p in running:
        p.wait()
    # a cartridge the core cannot run leaves no trace: its listing is from static analysis alone
    untraced = [s for _, s in games if not os.path.exists(os.path.join(a.out, "SNES", "traces", s + ".trace.json"))]
    with concurrent.futures.ProcessPoolExecutor(a.jobs) as pool:
        for s, v in pool.map(build, [(a.roms, a.out) + g for g in games]):
            c = v["code_bytes"]
            print("%-32s %4d KB  code %7d ran %6d flow %6d guess  %5d routines  %7d frames  round trip %s" % (
                s, v["size"] >> 10, c["ran"], c["flow"], c["guess"], v["routines"], v["frames"], v["roundtrip"]),
                flush=True)
            save_result(os.path.join(a.out, "SNES", "results.json"), s, v)
    if untraced:
        print("no trace, listed without running: " + ", ".join(untraced))


if __name__ == "__main__":
    main()
