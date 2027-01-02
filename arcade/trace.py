#!/usr/bin/env python3
"""Play a board in MAME, silent and without a window, and note what its processors ran, read and wrote.

    trace.py dkong --mame DIR --play play.lua --trace dkong.trace.json [--seconds N] [--set-option ...]
    trace.py dkong --mame DIR --play play.lua              # no --trace: only play (fast)
    trace.py dkong --mame DIR --dump opcodes:main.bin      # a processor's address space as it sees it

DIR holds mame.exe or mame and a folder `roms`. play.lua is a function body for the helpers of trace.lua:
wait(frames), press("Coin 1", 4), input("P1 Right"), rd(addr), wr(addr, value), snap(name). The run ends when
it returns. A trace file is merged into, never replaced.

How a read is told from a fetch: MAME's CURPC is the address of the instruction being carried out. A byte
fetched at CURPC is an instruction that ran; any other read is an operand byte (dropped by disasm.py, which
knows the instruction's length) or data. That held for the Z80 and the MCS-48 on Donkey Kong, where the
listing of a trace agrees with itself; a processor with a fetch queue (68000) needs the check done again.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import machine  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def merge(path, raw, m):
    t = json.load(open(path)) if os.path.exists(path) else {"set": m["set"], "frames": 0, "cpus": {}}
    sets = {}
    for ln in open(raw):
        p = ln.split()
        if p[0] == "frames":
            t["frames"] += int(p[1])
            continue
        k = int(p[2], 16)
        sets.setdefault(p[0], {}).setdefault(p[1], set()).add(k)
    for tag, kinds in sets.items():
        old = t["cpus"].setdefault(tag, {})
        for kind, s in kinds.items():
            if kind == "ran":
                old[kind] = sorted(set(old.get(kind, [])) | s)
                continue
            d = {}
            for k in s:
                d.setdefault(k >> 24, set()).add(k & 0xFFFFFF)
            for k, v in old.get(kind, {}).items():
                d.setdefault(int(k, 16), set()).update(v)
            old[kind] = {"%04X" % k: sorted(d[k]) for k in sorted(d)}
    json.dump(t, open(path, "w"), separators=(",", ":"))
    return {c: len(k.get("ran", [])) for c, k in t["cpus"].items()}


def sizes(c):
    """For a processor whose CURPC can't tell a fetch from a data read: the length of every opcode, as digits."""
    name = {"mcs51": "mcs51", "6800": "m6800", "6801": "m6801", "6301": "m6301"}.get(c["cpu"])
    if not name:
        return ""
    core = __import__(name)
    return ', sizes = "%s"%s' % ("".join(str(core.decode(bytes([b, 0, 0]), 0).size) for b in range(256)), "" if name == "mcs51" else ", at = true")


def overlay(c):
    """RAM under a ROM: a write to lo-hi with this bit set lays the ROM over it. The trace puts a 1 in front of addresses in that RAM."""
    o = c.get("overlay")
    return ", over = {lo = 0x%s, hi = 0x%s, bit = %d, size = 0x%s}" % (o["lo"], o["hi"], o["bit"], o["size"]) if o else ""


def banks(c):
    """A window for banks of the ROM: the trace puts the number of the bank in front of an address in it."""
    b = c.get("banks")
    return ", banks = {lo = 0x%s, hi = 0x%s, reg = 0x%s, mask = 0x%s, shift = %d}" % (b["lo"], b["hi"], b["reg"], b["mask"], b.get("shift", 0)) if b else ""


def run(name, mame, body, out=None, seconds=3600, more=(), limit=1800):
    """Play the Lua text `body`. Returns what the emulator printed."""
    m = machine.load(name)
    exe = next(p for p in (os.path.join(mame, n) for n in ("mame.exe", "mame", "app/mame.exe")) if os.path.exists(p))
    work = os.path.join(mame, "work") if os.path.isdir(os.path.join(mame, "work")) else mame
    cfg = "CFG = {out = %s, trace = %s, cpus = {%s}}\n" % (
        json.dumps(name + ".raw"), "true" if out else "false",
        ", ".join('{tag = "%s", mame = "%s", wide = %s%s%s%s}' % (c["tag"], c["mame"], "true" if c["cpu"] == "68000" else "false", sizes(c), overlay(c), banks(c)) for c in m["cpus"]))
    lua = cfg + open(os.path.join(HERE, "trace.lua")).read() + "\nstart(function()\n" + body + "\nend)\n"
    script = "%s.%d.lua" % (name, os.getpid())
    open(os.path.join(work, script), "w").write(lua)
    out_path = os.path.join(work, script + ".out")
    try:
        r = subprocess.run([os.path.abspath(exe), m["set"], "-rompath", "roms", "-sound", "none", "-video", "none", "-nothrottle",
                            "-skip_gameinfo", "-noreadconfig", "-nonvram_save", "-seconds_to_run", str(seconds),
                            "-autoboot_delay", "0", "-autoboot_script", script, "-snapshot_directory", "snap", "-cfg_directory", script + ".cfg"] + list(more),
                           cwd=work, stdout=open(out_path, "w"), stderr=subprocess.STDOUT, timeout=limit)
    finally:
        os.unlink(os.path.join(work, script))
        text = open(out_path).read()
        os.unlink(out_path)
        shutil.rmtree(os.path.join(work, script + ".cfg"), ignore_errors=True)   # MAME keeps switches there: every run starts from the defaults
    raw = os.path.join(work, name + ".raw")
    if out and os.path.exists(raw):
        text += "instructions seen so far: %s\n" % merge(out, raw, m)
        os.unlink(raw)
    return text


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("machine")
    ap.add_argument("--mame", required=True)
    ap.add_argument("--play")
    ap.add_argument("--trace")
    ap.add_argument("--dump", help="SPACE:FILE, for example opcodes:main.bin (first processor; `program` or `opcodes`)")
    ap.add_argument("--seconds", type=int, default=3600, help="of game time, at most")
    ap.add_argument("--limit", type=int, default=1800, help="of real time; then the emulator is closed")
    a, more = ap.parse_known_args()
    body = open(a.play).read() if a.play else "wait(60)"
    if a.dump:
        sp, _, f = a.dump.partition(":")
        m = machine.load(a.machine)
        body = ('wait(2)\nlocal s = manager.machine.devices["%s"].spaces["%s"]\nlocal f = io.open("%s", "wb")\n'
                "for i = 0, s.address_mask do f:write(string.char(s:read_u8(i))) end\nf:close()"
                % (m["cpus"][0]["mame"], sp, f))
    print(run(a.machine, a.mame, body, a.trace, a.seconds, more, a.limit))


if __name__ == "__main__":
    sys.exit(main())
