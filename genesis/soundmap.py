#!/usr/bin/env python3
"""The sounds of a Genesis game: which numbers there are, who starts them, which ones a run played.

    soundmap.py driver game.md --out driver.json                     # SMPS, GEMS: read all of it from the code
    soundmap.py try    game.md driver.json --out tried.json --z80 game.z80.json
                                                # play every number alone: does the chip get notes? And trace the Z80 meanwhile
    soundmap.py callers game.json driver.json --rom game.md --out callers.json     # constant numbers in the listing's code
    soundmap.py played game.md driver.json --script "movie:run.bk2" --out played.json     # adds to the file
    soundmap.py section driver.json [--tried F] [--callers F] [--played F] [--labels game.labels.json]   # a table, as Markdown
    soundmap.py --test

driver.json is that of songplay.py (how to start a number), and for this tool:

    "ranges": [["song", "81", "90"], ["effect", "A0", "BD"]]     first and last number of each kind
    "calls": ["00A49A"]         the game's routines that take a number in D0
    "calls": [{"at": "004A36", "table": "005986", "step": 16}]   an index in D0; the number is the byte there
    "request": "FF000A", "request_bytes": 3                      or the bytes the game writes it to

Nothing here says that a number is unused. `callers` sees constants only; it
prints the places where the number comes from a table or a variable, and those
are to be read by hand. `played` knows only the run it was given.
"""
import argparse
import bisect
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chiplog  # noqa: E402
import lab  # noqa: E402
import gems  # noqa: E402
import smps  # noqa: E402
import smpsz80  # noqa: E402
import songplay  # noqa: E402
import z80trace  # noqa: E402
from retro import Core  # noqa: E402

BACK = 6                # rows looked at before a call for the number


def load(path):
    return json.load(open(path)) if path else {}


def save(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
        f.write("\n")


def numbers(cfg):
    return [(kind, n) for kind, lo, hi in cfg["ranges"] for n in range(int(lo, 16), int(hi, 16) + 1)]


# ---- who starts it ------------------------------------------------------------
def targets(names):
    return {v.split("+")[0]: int(k, 16) for k, v in names.items()}


def entries(cfg):
    """{routine: (table, step) or None}"""
    out = {}
    for c in cfg.get("calls", []):
        if isinstance(c, str):
            out[int(c, 16)] = None
        else:
            out[int(c["at"], 16)] = (int(c["table"], 16), c.get("step", 1)) if "table" in c else None
    return out


def stacked(cfg):
    """The routines of a C program: their number is the last long put on the stack."""
    return {int(c["at"], 16) for c in cfg.get("calls", []) if not isinstance(c, str) and c.get("stack")}


def pushed(rows, i, size):
    """The constant a call in row i gets on the stack, or None."""
    wanted = None                               # the register whose value is looked for
    for b in range(i - 1, max(-1, i - 1 - BACK), -1):
        o, _, r = rows[b][3].partition(" ")
        o, r = o.split(".")[0], r.strip()
        if rows[b][2][0] != "c" or o in ("rts", "jmp", "bra", "rte", "jsr", "bsr"):
            return None
        if wanted is None and o == "pea":
            m = re.match(r"\(?\$([0-9A-Fa-f]+)\)?(\.[wl])?$", r)
            return int(m[1], 16) & size if m else None
        if wanted is None and o == "move" and r.endswith(("-(sp)", "-(a7)", ",(sp)", ",(a7)")):
            r = r.rpartition(",")[0]
            if not re.match(r"d\d$", r):
                return constant(r, size)
            wanted = r
        elif wanted and r.endswith("," + wanted) or wanted and r == wanted:
            return constant(r.rpartition(",")[0], size) if o in ("move", "moveq") else None
    return None


def through(rom, entry, value):
    return rom[entry[0] + (value & 0xFF) * entry[1]] if entry else value


def address(text, by_name):
    m = re.search(r"\(?\$([0-9A-Fa-f]{5,8})\)?|\b([A-Za-z_]\w*)", text)
    if not m:
        return None
    return int(m[1], 16) & 0xFFFFFF if m[1] else by_name.get(m[2])


def constant(text, size=0xFF):
    m = re.match(r"#(-?)\$?([0-9A-Fa-f]+)$", text.strip())
    if not m:
        return None
    v = int(m[2], 16)
    return (-v if m[1] else v) & size


def callers(listing, cfg, rom=b""):
    """{number: [address]}, [(address, text) where the number is no constant]"""
    by_name = targets(listing["names"])
    calls = entries(cfg)
    request = int(cfg["request"], 16) if "request" in cfg else None
    spots = range(request, request + cfg.get("request_bytes", 1)) if request is not None else ()
    size = 0xFFFF if any(int(hi, 16) > 0xFF for _, _, hi in cfg["ranges"]) else 0xFF
    rows, out, other = listing["items"], {}, []
    for i, (at, _, tier, text, *_rest) in enumerate(rows):
        if tier[0] != "c":
            continue
        op, _, rest = text.partition(" ")
        rest = rest.strip()
        if op.split(".")[0] in ("jsr", "bsr", "jmp", "bra") and calls and address(rest, by_name) in calls:
            value, stack = None, address(rest, by_name) in stacked(cfg)
            if stack:
                value = pushed(rows, i, size)
            for b in range(i - 1, max(-1, i - 1 - BACK), -1) if not stack else ():
                o, _, r = rows[b][3].partition(" ")
                r = r.strip()
                if rows[b][2][0] != "c" or o.split(".")[0] in ("rts", "jmp", "bra", "rte"):
                    break
                if r.endswith(",d0") or (r == "d0" and o.split(".")[0] in ("clr", "not", "neg", "swap", "ext")):
                    value = constant(r[:-3], size) if o.split(".")[0] in ("move", "moveq") else None
                    break
                if o.split(".")[0] in ("jsr", "bsr"):
                    break
            if value is not None:
                value = through(rom, calls[address(rest, by_name)], value)
        elif op.startswith("move") and "," in rest and address(rest.rpartition(",")[2], by_name) in spots \
                and "(" in rest.rpartition(",")[2] + "(" and not re.search(r",[ad]\d$", rest):
            value = constant(rest.rpartition(",")[0], size)
        else:
            continue
        if value is None:
            other.append(("%06X" % at, text))
        else:
            out.setdefault("%X" % value, []).append("%06X" % at)
    return out, other


# ---- what a run played -----------------------------------------------------------
def played(rom, cfg, script, old=None):
    md = Core(rom, trace=True)
    calls, data = entries(cfg), open(rom, "rb").read()
    ring = [int(x, 16) for x in cfg["ring"]] if "ring" in cfg else None      # of commands in the Z80's memory, and its index
    for a in () if "request" in cfg or ring else calls:         # the byte sees every start once, a routine may pass it on to another
        md.watch(a, None, "x")
    if "request" in cfg:
        r = int(cfg["request"], 16)
        md.watch(r, r + cfg.get("request_bytes", 1) - 1, "w")
    out, wide = dict(old or {}), any(int(hi, 16) > 0xFF for _, _, hi in cfg["ranges"])
    frame, place = [0], [None]

    def each(md):
        frame[0] += 1
        if ring:                                # GEMS: FF, 10, number
            z = md.area("zram", 0x2000)
            new = z[ring[1]] & 63
            got = bytes(z[ring[0] + (place[0] + i) % 64] for i in range((new - place[0]) % 64)) if place[0] is not None else b""
            at = got.find(b"\xff\x10")
            while 0 <= at < len(got) - 2:
                row = out.setdefault("%X" % got[at + 2], {"times": 0, "first": frame[0], "from": []})
                row["times"] += 1
                at = got.find(b"\xff\x10", at + 3)
            # a command cut off by the end of the frame is read again with the next
            cut = got.rfind(b"\xff", -2) if len(got) > 1 else 0 if got == b"\xff" else -1
            place[0] = (new - (len(got) - cut if cut >= 0 else 0)) % 64
        for e in md.events():
            if e.type == "x":
                v = [through(data, calls[e.pc], e.regs[0] & (0xFFFF if wide else 0xFF))]
            else:
                v = [e.value >> 8 * i & 0xFF for i in range(e.width)]
            for n in v:
                if n:
                    row = out.setdefault("%X" % n, {"times": 0, "first": frame[0], "from": []})
                    row["times"] += 1
                    pc = "%06X" % e.pc
                    if e.type == "w" and pc not in row["from"] and len(row["from"]) < 8:
                        row["from"].append(pc)
    lab.play(md, script, each)
    return out, frame[0]


# ---- does it sound -----------------------------------------------------------------
def attempt(rom, cfg, frames, z80=None):
    """{number: {"keys", "psg", "samples"}}: what the chips get when the number is played alone."""
    p, out = songplay.Player(rom, cfg), {}
    start = max(songplay.first(cfg) - 1, 0) * chiplog.LINE * 262      # what came before is the game's own sound
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "log.chip")
        for kind, n in numbers(cfg):
            p.play(n, 0, frames, log, dac=False)
            rows = [r for r in chiplog.registers(chiplog.read(log)) if r[0] >= start]
            out["%X" % n] = {
                "keys": sum(1 for r in rows if r[1] == "fm" and r[2] == 0x28 and r[3] & 0xF0),
                "psg": sum(1 for r in rows if r[1] == "psg" and r[3] & 0x90 == 0x90 and r[3] & 15 < 15),
                # without a mailbox: how often the sample channel was switched on
                "samples": sum(1 for r in rows if (r[1] == "mail" if "mailbox" in cfg else r[1] == "fm" and r[2] == 0x2B and r[3] & 0x80))}
    if z80:
        z80trace.save(z80, p.md)
    return out


# ---- the table ------------------------------------------------------------------------
def section(cfg, tried, calls, plays, labels):
    starts = sorted((int(a, 16), v["name"]) for a, v in labels.get("rom", {}).items() if v.get("name"))
    at = [a for a, _ in starts]

    def who(a):
        i = bisect.bisect_right(at, int(a, 16)) - 1
        return "%s (`%s`)" % (starts[i][1], a) if i >= 0 and int(a, 16) - at[i] < 0x400 else "`%s`" % a
    found, other = calls.get("numbers", {}), calls.get("other", [])
    out = ["| Number | Kind | FM notes, PSG, samples | Started by | Starts in our runs |", "|---|---|---|---|---|"]
    quiet, silent = [], []
    for kind, n in numbers(cfg):
        k = "%X" % n
        t, c, p = tried.get(k), found.get(k, []), plays.get(k)
        if t and not any(t.values()) and kind != "command":
            silent.append(k)
        if not c and not p and kind != "command":
            quiet.append(k)
        out.append("| %s | %s | %s | %s | %s |" % (
            k, kind, "%d, %d, %d" % (t["keys"], t["psg"], t["samples"]) if t else "not tried",
            ", ".join(who(a) for a in c[:3]) + (" and %d more" % (len(c) - 3) if len(c) > 3 else "") or "no constant found",
            str(p["times"]) if p else "not played" if plays else "no run"))
    out.append("")
    if tried:
        out.append("Numbers that gave no note when we played them alone: %s." % (", ".join(silent) or "none"))
    out.append("No constant found and not played in our runs: %s. %d places take the number from a table or a variable%s" % (
        ", ".join(quiet) or "none", len(other), ", so this list does not prove that a sound is unused." if other else "."))
    return "\n".join(out)


def _test():
    listing = {"names": {"000200": "PlaySound", "FF000A": "SoundRequest"}, "items": [
        [0x100, 2, "c ", "moveq   #-$1D,d0", ""], [0x102, 4, "c ", "bra.w   PlaySound", ""],
        [0x106, 4, "c ", "move.b  (a0),d0", ""], [0x10A, 6, "c ", "jsr     ($00000200).l", ""],
        [0x110, 8, "c ", "move.b  #$85,($00FF000A).l", ""], [0x118, 8, "c ", "move.b  d1,(SoundRequest).l", ""],
        [0x120, 2, "c ", "moveq   #$11,d0", ""], [0x122, 2, "c ", "rts", ""], [0x124, 4, "c ", "jsr     PlaySound(pc)", ""],
        [0x128, 8, "d", "dc.b    \"PlaySound\"", ""]]}
    assert callers({"names": {}, "items": [[0, 2, "c ", "moveq   #2,d0", ""], [2, 4, "c ", "bsr.w   $000200", ""]]},
                   {"calls": [{"at": "000200", "table": "000001", "step": 2}], "ranges": [["song", "81", "90"]]}, bytes(range(128, 140)))[0] == {"85": ["000002"]}
    cfg = {"calls": ["000200"], "request": "FF000A", "request_bytes": 3, "ranges": [["song", "81", "90"], ["effect", "E3", "E3"]]}
    got, other = callers(listing, cfg)
    assert got == {"E3": ["000102"], "85": ["000110"]}, got
    assert [a for a, _ in other] == ["00010A", "000118", "000124"], other
    text = section(cfg, {"85": {"keys": 0, "psg": 0, "samples": 0}}, {"numbers": got, "other": other}, {"86": {"times": 2}}, {})
    assert "| 85 | song | 0, 0, 0 | `000110` | not played |" in text and "played alone: 85" in text.replace("we played them alone", "played alone"), text
    assert "86" not in text.splitlines()[-1] and "87" in text.splitlines()[-1]
    print("soundmap: OK")


def main():
    if "--test" in sys.argv:
        return _test()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["driver", "try", "callers", "played", "section"])
    ap.add_argument("file")
    ap.add_argument("driver", nargs="?")
    for o in ("rom", "out", "script", "tried", "callers", "played", "labels", "z80"):
        ap.add_argument("--" + o)
    ap.add_argument("--frames", type=int, default=240)
    a = ap.parse_args()
    if a.what == "driver":
        data = open(a.file, "rb").read()
        cfg = smps.driver_file(data) or gems.driver_file(data) or smpsz80.driver_file(data)
        if not cfg:
            sys.exit("Neither SMPS nor GEMS as we know them. drivers.py may name the family.")
        print(json.dumps(cfg, indent=1))
        return save(a.out, cfg) if a.out else None
    if a.what == "section":
        return print(section(load(a.file), load(a.tried), load(a.callers), load(a.played), load(a.labels)))
    cfg = load(a.driver)
    if a.what == "callers":
        got, other = callers(load(a.file), cfg, open(a.rom, "rb").read() if a.rom else b"")
        save(a.out, {"numbers": got, "other": other})
        print("%d numbers with constant callers, %d places without a constant" % (len(got), len(other)))
        for at, text in other[:40]:
            print("  ", at, text)
    elif a.what == "played":
        old = load(a.out) if os.path.exists(a.out) else {}
        got, n = played(a.file, cfg, a.script, old)
        save(a.out, got)
        print("%d frames, %d numbers: %s" % (n, len(got), " ".join(sorted(got, key=lambda x: int(x, 16)))))
    else:
        got = attempt(a.file, cfg, a.frames, a.z80)
        save(a.out, got)
        print("%d of %d numbers reach the chips" % (sum(1 for v in got.values() if any(v.values())), len(got)))


if __name__ == "__main__":
    sys.exit(main())
