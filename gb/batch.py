#!/usr/bin/env python3
"""Build a listing for every Game Boy / Game Boy Color ROM in a directory.

    batch.py /path/to/roms --out ../../dissassembly/GB [--explore 2000000] [--only SLUG ...]

Per game (named from the file name without its region tags: "Wario Land 3
(USA).gbc" -> wario-land-3) it writes under OUT:

    traces/SLUG.trace.json     execution log; made with `lab.py explore` when
                               missing or when --explore is given (merged in)
    labels/SLUG.labels.json    names and comments; created empty, never overwritten
    json/SLUG.json             the listing as data
    text/SLUG.txt              the listing as text
    results.json               per-game statistics, round-trip result included

No ROM bytes are copied except as they appear in a listing.
"""
import argparse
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
    base = base.replace("&", "and")
    return re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")


def title(name):
    base = os.path.splitext(os.path.basename(name))[0]
    return re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", "", base).strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("roms")
    ap.add_argument("--out", required=True)
    ap.add_argument("--explore", type=int, default=0, help="frames of coverage-guided play to add to each trace")
    ap.add_argument("--first", type=int, default=2000000, help="frames to explore when a game has no trace yet")
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    for d in ("traces", "labels", "json", "text"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    res_path = os.path.join(a.out, "results.json")
    results = json.load(open(res_path)) if os.path.exists(res_path) else {}
    for fn in sorted(os.listdir(a.roms)):
        if not fn.lower().endswith((".gb", ".gbc")):
            continue
        s = slug(fn)
        if a.only and s not in a.only:
            continue
        path = os.path.join(a.roms, fn)
        trace = os.path.join(a.out, "traces", s + ".trace.json")
        labels = os.path.join(a.out, "labels", s + ".labels.json")
        frames = a.explore or (0 if os.path.exists(trace) else a.first)
        if frames:
            subprocess.check_call([sys.executable, os.path.join(HERE, "lab.py"), path, "explore", str(frames),
                                   "--trace", trace], stdout=subprocess.DEVNULL)
        if not os.path.exists(labels):
            with open(labels, "w") as f:
                json.dump({"_meta": {"title": title(fn), "notes": []}, "rom": {}, "ram": {}}, f, indent=1)
                f.write("\n")
        rom = open(path, "rb").read()
        lst = disasm.Listing(rom, disasm.load_trace(trace), json.load(open(labels)))
        j = lst.to_json()
        with open(os.path.join(a.out, "json", s + ".json"), "w") as f:
            json.dump(j, f, separators=(",", ":"))
        with open(os.path.join(a.out, "text", s + ".txt"), "w") as f:
            f.write("\n".join(disasm.render(j, rom=rom)) + "\n")
        bad, _ = roundtrip.check(rom, j)
        m = j["_meta"]
        hand = sum(1 for v in j.get("ram", {}).values() if v.get("name")) + \
            sum(1 for v in json.load(open(labels)).get("rom", {}).values() if v.get("name"))
        results[s] = {"title": m.get("title", title(fn)), "system": "GBC" if m["cgb"] else "GB", "mapper": m["mapper"],
                      "size": m["size"], "banks": m["banks"], "code_bytes": m["code_bytes"],
                      "traced_instructions": m["traced_instructions"], "jump_tables": m["jump_tables"],
                      "unknown_bank_transfers": m["unknown_bank_transfers"], "names": len(j["names"]),
                      "hand_labels": hand, "roundtrip": "ok" if not bad else "%d mismatches" % bad}
        c = m["code_bytes"]
        print("%-32s %-3s %-5s %4d KB  code %6d ran %6d flow %5d guess  %5d names  round trip %s" % (
            s, results[s]["system"], m["mapper"], m["size"] >> 10, c["ran"], c["flow"], c["guess"], len(j["names"]),
            results[s]["roundtrip"]))
        with open(res_path, "w") as f:
            json.dump(results, f, indent=1, sort_keys=True)
            f.write("\n")


if __name__ == "__main__":
    main()
