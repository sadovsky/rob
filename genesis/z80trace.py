#!/usr/bin/env python3
"""What the Z80 of a Genesis game runs, reads and writes: collected from a core
opened with z80=True, kept in a file next to the 68000 trace, added up over runs.

    z80trace.py game.z80.json                     # what is in it
    z80trace.py game.md --script SCRIPT --out game.z80.json      # play a lab.py script and add to it

lab.py explore and cover do the same with --z80.

The file: {"images": [...], "rom": [[first, last, image, reader], ...], "work": [[first, last, "r"/"w"/"rw"], ...]}

An image is one program that ran in Z80 RAM. A game may load several (nearly
every cartridge starts with Sega's little start-up program). Two loads are the
same image when the bytes that ran are the same; variables, mailboxes and song
data may differ. Fields: "mem" (8 KB, hex; the RAM when the program first ran,
each byte as it was when it was first run or read), "ran" [address of each
instruction seen running], "ints" (interrupt entries), "changed" (addresses
where other code ran later: overwritten code), "read" / "written"
[[first, last, first Z80 instruction]], "side_r" / "side_w" [[first, last,
[68000 instructions]]], "edges" [[from, to]] of jumps through a register or the
stack, "count" {address: executions}, "io" (which hardware it touches), "rom"
[[Z80 address, ROM address, length]] where the program lies in the ROM as it is.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sms"))
import z80  # noqa: E402

ZR = 0x2000
IO = {1: "YM2612", 2: "PSG", 4: "bank register", 8: "reads 68000 RAM", 16: "writes 68000 RAM"}


def runs(values):
    """{address: value} as [[first, last, value]], neighbors with the same value joined."""
    out = []
    for a in sorted(values):
        if out and out[-1][1] == a - 1 and out[-1][2] == values[a]:
            out[-1][1] = a
        else:
            out.append([a, a, values[a]])
    return out


def spread(rows):
    return {a: v for lo, hi, v in rows for a in range(lo, hi + 1)}


def code_bytes(mem, ran):
    """The set of addresses covered by the instructions that ran."""
    out = set()
    for a in ran:
        i = z80.decode(mem, a, a)
        out.update(range(a, a + (i.size if i else 1)))
    return out


def rom_places(rom, mem, covered):
    """[[Z80 address, ROM address, length]]: where the ROM holds the program as it is. Starts from
    stretches of code, takes the place that explains most of it, and goes on with what is left."""
    left = set(a for a in covered if a < ZR)
    out = []
    while left:
        best = None
        starts = [a for a in sorted(left) if a - 1 not in left]
        tried = set()
        for a in starts:
            chunk = mem[a:a + 12]
            if len(set(chunk)) < 5:
                continue
            at = rom.find(chunk)
            for _ in range(8):
                if at < 0:
                    break
                base = at - a
                if base not in tried:
                    tried.add(base)
                    same = sum(1 for x in left if 0 <= base + x < len(rom) and rom[base + x] == mem[x])
                    if best is None or same > best[0]:
                        best = (same, base)
                at = rom.find(chunk, at + 1)
            if best and best[0] > len(left) * 0.95:
                break
        if best is None or best[0] < 12:
            break
        base = best[1]
        good = sorted(x for x in left if 0 <= base + x < len(rom) and rom[base + x] == mem[x])
        # from the first to the last byte of code that fits, and on while RAM and ROM agree
        lo, hi = good[0], good[-1]
        if best[0] < len(left) * 0.9:                   # a part of it: stop where the match breaks off
            k = lo
            while k + 1 < ZR and (k + 1 not in left or rom[base + k + 1:base + k + 2] == mem[k + 1:k + 2]):
                k += 1
            hi = max(x for x in good if x <= k)
        while hi + 1 < ZR and base + hi + 1 < len(rom) and rom[base + hi + 1] == mem[hi + 1]:
            hi += 1
        while lo > 0 and base + lo > 0 and rom[base + lo - 1] == mem[lo - 1]:
            lo -= 1
        out.append([lo, base + lo, hi - lo + 1])
        left -= set(range(lo, hi + 1))
    return sorted(out)


def collect(md):
    """The trace of a Core(trace=True, z80=True) as the file's dict."""
    images = []
    for g in md.z80_images():
        flags, mem = g["flags"], g["mem"]
        ran = [a for a in range(ZR) if flags[a] & 1]
        images.append({
            "mem": mem.hex(), "ran": ran, "ints": [a for a in range(ZR) if flags[a] & 8],
            "changed": [a for a in range(ZR) if flags[a] & 16],
            "read": runs({a: g["rd"][a] for a in range(ZR) if flags[a] & 2}),
            "written": runs({a: g["wr"][a] for a in range(ZR) if flags[a] & 4}),
            "side_r": runs(g["side_r"]), "side_w": runs(g["side_w"]),
            "edges": [list(e) for e in g["edges"]], "count": {"%04X" % a: g["count"][a] for a in ran},
            "io": g["io"], "interrupts": g["ints"], "loads": g["loads"], "first_frame": g["first_frame"],
            "rom": rom_places(md.rom, mem, code_bytes(mem, ran))})
    cdl, rd = md.cdl(), md.z80_rom_readers()
    rom = [[lo, hi, v >> 16, v & 0xFFFF] for lo, hi, v in runs({a: rd[a] for a, b in enumerate(cdl) if b & 8})]
    work = md.z80_work()
    return {"images": images, "rom": rom, "rom_code": [[lo, hi] for lo, hi, _ in runs({a: 1 for a, b in enumerate(cdl) if b & 16})],
            "work": [[lo, hi, {1: "r", 2: "w", 3: "rw"}[v]] for lo, hi, v in runs({a: b for a, b in enumerate(work) if b})]}


def same_program(a, b):
    """Do the bytes that ran in both agree, or is one's code found in the other's memory?"""
    ma, mb = bytes.fromhex(a["mem"]), bytes.fromhex(b["mem"])
    both = code_bytes(ma, a["ran"]) | code_bytes(mb, b["ran"])
    bad = sum(1 for x in both if x < ZR and ma[x] != mb[x])
    return bad * 50 <= len(both)


def merge(old, new):
    """Add the trace `new` to `old` and return it; images that are the same program become one."""
    if not old:
        return new
    place = {}
    for i, g in enumerate(new["images"]):
        for k, h in enumerate(old["images"]):
            if same_program(h, g):
                break
        else:
            old["images"].append(g)
            place[i] = len(old["images"]) - 1
            continue
        place[i] = k
        mh, mg = bytearray.fromhex(h["mem"]), bytes.fromhex(g["mem"])
        fresh = code_bytes(mg, g["ran"]) - code_bytes(bytes(mh), h["ran"])
        for a in fresh:
            if a < ZR:
                mh[a] = mg[a]
        h["mem"] = mh.hex()
        h["ran"] = sorted(set(h["ran"]) | set(g["ran"]))
        h["ints"] = sorted(set(h["ints"]) | set(g["ints"]))
        h["changed"] = sorted(set(h["changed"]) | set(g["changed"]))
        h["edges"] = [list(e) for e in sorted(set(map(tuple, h["edges"])) | set(map(tuple, g["edges"])))]
        for key in ("read", "written"):
            h[key] = runs(dict(spread(g[key]), **{a: v for a, v in spread(h[key]).items()}))
        for key in ("side_r", "side_w"):
            got = spread(h[key])
            for a, who in spread(g[key]).items():
                got[a] = sorted(set(got.get(a, [])) | set(who))[:8]
            h[key] = runs(got)
        for a, n in g["count"].items():
            h["count"][a] = h["count"].get(a, 0) + n
        h["io"] |= g["io"]
        h["interrupts"] += g["interrupts"]
        h["loads"] += g["loads"]
        if len(g["rom"]) and not h["rom"]:
            h["rom"] = g["rom"]
    rom = {a: (i, pc) for lo, hi, i, pc in old["rom"] for a in range(lo, hi + 1)}
    for lo, hi, i, pc in new["rom"]:
        for a in range(lo, hi + 1):
            rom.setdefault(a, (place[i], pc))
    old["rom"] = [[lo, hi, v[0], v[1]] for lo, hi, v in runs(rom)]
    old["rom_code"] = [[lo, hi] for lo, hi, _ in runs({a: 1 for r in old["rom_code"] + new["rom_code"] for a in range(r[0], r[1] + 1)})]
    work = {}
    for lo, hi, v in old["work"] + new["work"]:
        for a in range(lo, hi + 1):
            work[a] = "".join(sorted(set(work.get(a, "")) | set(v)))
    old["work"] = runs(work)
    return old


def load(path):
    if not path or not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


def save(path, md):
    """Add what this core's Z80 did to the file; returns the whole of it."""
    out = merge(load(path), collect(md))
    with open(path + ".tmp", "w") as f:
        json.dump(out, f, separators=(",", ":"))
    os.replace(path + ".tmp", path)
    return out


def describe(t):
    lines = []
    for i, g in enumerate(t["images"]):
        mem = bytes.fromhex(g["mem"])
        lines.append("image %d: %d instructions ran (%d bytes), %d interrupts, %d loads, first at frame %d; %s" % (
            i, len(g["ran"]), len(code_bytes(mem, g["ran"])), g["interrupts"], g["loads"], g["first_frame"],
            ", ".join(n for b, n in IO.items() if g["io"] & b) or "touches no hardware"))
        lines.append("  in the ROM: " + (", ".join("%06X (%d bytes, for Z80 %04X)" % (r, n, z) for z, r, n in g["rom"]) or
                                         "not as it is (packed)"))
        if g["changed"]:
            lines.append("  %d addresses ran other code later: overwritten or self-changing" % len(g["changed"]))
    lines.append("ROM read by the Z80: %d bytes in %d runs" % (sum(r[1] - r[0] + 1 for r in t["rom"]), len(t["rom"])))
    if t["work"]:
        lines.append("68000 RAM touched by the Z80: %d bytes" % sum(r[1] - r[0] + 1 for r in t["work"]))
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--script")
    ap.add_argument("--from", dest="start")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.script:
        import lab
        from retro import Core
        md = Core(a.file, trace=True, z80=True)
        if a.start:
            md.load_file(a.start)
        lab.play(md, a.script)
        t = save(a.out, md) if a.out else collect(md)
    else:
        t = load(a.file)
    print("\n".join(describe(t)))


if __name__ == "__main__":
    main()
