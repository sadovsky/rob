#!/usr/bin/env python3
"""Build a listing for every Game Boy / Game Boy Color ROM in a directory.

    batch.py /path/to/roms --out ../../dissassembly [--explore 2000000] [--only SLUG ...]

Per game (named from the file name without its region tags: "Wario Land 3
(USA).gbc" -> wario-land-3) it writes under OUT/GB or OUT/GBC. The folder
follows the ROM header, not the file name: any game that runs in colour
(header byte $143 bit 7, which includes games that also work on the old
model) goes in GBC, the rest in GB.

    traces/SLUG.trace.json     execution log; made with `lab.py explore` when
                               missing or when --explore is given (merged in)
    labels/SLUG.labels.json    names and comments; created empty, never overwritten
    json/SLUG.json.gz          the listing as data (gzip; the tools read it as it is)
    text/SLUG.txt              the listing as text, long runs of raw data folded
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


def slug(name):
    base = os.path.splitext(os.path.basename(name))[0]
    base = re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", "", base)
    base = base.replace("&", "and").replace("'", "")
    return re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")


def system(path):
    """"GBC" when the header says the game uses the Game Boy Color, else "GB"."""
    with open(path, "rb") as f:
        f.seek(0x143)
        return "GBC" if f.read(1)[0] & 0x80 else "GB"


def title(name):
    base = os.path.splitext(os.path.basename(name))[0]
    return re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", "", base).strip()


def table(results):
    """The README table for a results.json."""
    rows = ["| Game | Mapper | Size | Code bytes (ran / flow / guess) | Names | Round trip |",
            "|---|---|---|---|---|---|"]
    for s, v in sorted(results.items(), key=lambda kv: kv[1]["title"].lower()):
        c = v["code_bytes"]
        rows.append("| [%s](%s/text/%s.txt) | %s | %d KB | %s / %s / %s | %s%s | %s |" % (
            v["title"], v["system"], s, v["mapper"], v["size"] >> 10, format(c["ran"], ","), format(c["flow"], ","),
            format(c["guess"], ","), format(v["names"], ","),
            " (%d by hand)" % v["hand_labels"] if v["hand_labels"] else "", v["roundtrip"]))
    return "\n".join(rows)


def build(job):
    """Write one game's listing from its trace and labels; returns (slug, system, results entry)."""
    roms, out, fold, fn, s, sy = job
    out = os.path.join(out, sy)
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
    write_listing(os.path.join(out, "json", s + ".json.gz"), json.dumps(j, separators=(",", ":")).encode())
    with open(os.path.join(out, "text", s + ".txt"), "w") as f:
        f.write("\n".join(disasm.render(j, rom=rom, fold=fold)) + "\n")
    bad, _ = roundtrip.check(rom, j)
    m = j["_meta"]
    hand = sum(1 for v in j.get("ram", {}).values() if v.get("name")) + \
        sum(1 for v in lab.get("rom", {}).values() if v.get("name"))
    return s, sy, {"title": m.get("title", title(fn)), "system": sy, "mapper": m["mapper"],
                   "size": m["size"], "banks": m["banks"], "code_bytes": m["code_bytes"],
                   "traced_instructions": m["traced_instructions"], "jump_tables": m["jump_tables"],
                   "unknown_bank_transfers": m["unknown_bank_transfers"], "names": len(j["names"]),
                   "hand_labels": hand, "roundtrip": "ok" if not bad else "%d mismatches" % bad}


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
    ap.add_argument("--table", action="store_true", help="print the README tables from OUT/GB and OUT/GBC results.json and stop")
    ap.add_argument("--out", required=True, help="the directory that holds GB/ and GBC/")
    ap.add_argument("--explore", type=int, default=0, help="frames of coverage-guided play to add to each trace")
    ap.add_argument("--first", type=int, default=2000000, help="frames to explore when a game has no trace yet")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--fold", type=int, default=6, help="fold runs of more than this many plain data rows in the text "
                    "(0: none; the JSON always has every byte)")
    ap.add_argument("--seconds", type=float, default=0, help="wall-clock cap on each exploration")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="explorations run side by side")
    a = ap.parse_args()
    if os.path.basename(os.path.abspath(a.out)) in ("GB", "GBC"):
        ap.error("--out is the directory above GB/ and GBC/")
    if a.table:
        for sy in ("GB", "GBC"):
            print("### %s\n\n%s\n" % (sy, table(json.load(open(os.path.join(a.out, sy, "results.json"))))))
        return
    games = []
    for sy in ("GB", "GBC"):
        for d in ("traces", "labels", "json", "text"):
            os.makedirs(os.path.join(a.out, sy, d), exist_ok=True)
    seen = {}
    for fn in sorted(f for f in os.listdir(a.roms) if f.lower().endswith((".gb", ".gbc"))):
        s, sy = slug(fn), system(os.path.join(a.roms, fn))
        if a.only and s not in a.only:
            continue
        if (sy, s) in seen:
            ap.error("%s and %s would both be %s/%s" % (seen[sy, s], fn, sy, s))
        seen[sy, s] = fn
        games.append((fn, s, sy))
    # traces first, several at a time
    running = []
    for fn, s, sy in games:
        trace = os.path.join(a.out, sy, "traces", s + ".trace.json")
        frames = a.explore or (0 if os.path.exists(trace) else a.first)
        if not frames:
            continue
        while len(running) >= a.jobs:
            running = [p for p in running if p.poll() is None]
            if len(running) >= a.jobs:
                running[0].wait()
        print("exploring %s for %d frames" % (s, frames), flush=True)
        running.append(subprocess.Popen([sys.executable, os.path.join(HERE, "lab.py"), os.path.join(a.roms, fn),
                                         "explore", str(frames), "--trace", trace] +
                                        (["--seconds", str(a.seconds)] if a.seconds else []),
                                        stdout=subprocess.DEVNULL))
    for p in running:
        p.wait()
    # a cartridge the core cannot run leaves no trace (Gambatte has no MBC7, for one): its listing is from static analysis alone
    untraced = [s for _, s, sy in games if not os.path.exists(os.path.join(a.out, sy, "traces", s + ".trace.json"))]
    with concurrent.futures.ProcessPoolExecutor(a.jobs) as pool:
        for s, sy, v in pool.map(build, [(a.roms, a.out, a.fold) + g for g in games]):
            c = v["code_bytes"]
            print("%-32s %-3s %-5s %4d KB  code %6d ran %6d flow %5d guess  %5d names  round trip %s" % (
                s, sy, v["mapper"], v["size"] >> 10, c["ran"], c["flow"], c["guess"], v["names"], v["roundtrip"]),
                flush=True)
            save_result(os.path.join(a.out, sy, "results.json"), s, v)
    if untraced:
        print("no trace, listed without running: " + ", ".join(untraced))


if __name__ == "__main__":
    main()
