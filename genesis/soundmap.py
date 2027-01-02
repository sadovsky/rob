#!/usr/bin/env python3
"""The sounds of a Genesis game: which numbers there are, who starts them, which ones a run played.

    soundmap.py driver game.md --out driver.json                     # SMPS, GEMS: read all of it from the code
    soundmap.py try    game.md driver.json --out tried.json --z80 game.z80.json
                                                # play every number alone: does the chip get notes? And trace the Z80 meanwhile
    soundmap.py callers game.json driver.json --rom game.md --out callers.json     # constant numbers in the listing's code
    soundmap.py played game.md driver.json --script "movie:run.bk2" --out played.json     # adds to the file
                                                # --core FOLDER: of the two cores; else the one that fits the movie's BizHawk version
    soundmap.py section driver.json [--tried F] [--callers F] [--played F] [--labels game.labels.json]   # a table, as Markdown
    soundmap.py --test

driver.json is that of songplay.py (how to start a number), and for this tool:

    "ranges": [["song", "81", "90"], ["effect", "A0", "BD"]]     first and last number of each kind
    "calls": ["00A49A"]         the game's routines that take a number in D0
    "calls": [{"at": "004A36", "table": "005986", "step": 16}]   an index in D0; the number is the byte there
    "register": "d7"            takes the number there and not in D0
    "request": "FF000A", "request_bytes": 3                      or the bytes the game writes it to
    "empty": "1F"               a number that plays nothing: `try` takes away what the chips get from it, the start of the driver itself

Nothing here says that a number is unused. `callers` sees constants only; it
prints the places where the number comes from a table or a variable, and those
are to be read by hand. `played` knows only the run it was given. It warns when the core
is not the one the movie was made with, and when the last third of a movie starts
no sound that was not heard before: then it may have lost step. Look at its ending.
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
import movie  # noqa: E402
import retro  # noqa: E402
import gems  # noqa: E402
import smps  # noqa: E402
import smpsga3  # noqa: E402
import smpsgh  # noqa: E402
import smpsold  # noqa: E402
import smpsz80  # noqa: E402
import songplay  # noqa: E402
import z80trace  # noqa: E402
from retro import Core  # noqa: E402

BACK = 6                # rows looked at before a call for the number
DEPTH = 3               # branches followed back from there
WRAP = 24               # rows looked at for the start of a routine that hands a number on
HELD = 900              # rows looked at for the routine an address register holds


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


LEAVES = ("rts", "jmp", "bra", "rte")


def branches(rows, by_name):
    """{address: [rows with a branch to it]}"""
    out = {}
    for i, row in enumerate(rows):
        m = re.match(r"b(?!sr|tst|set|clr|chg)[a-z]{2}(?:\.[a-z])? +(\S+)$", row[3]) if row[2][0] == "c" else None
        if m:
            out.setdefault(address(m[1], by_name), []).append(i)
    return out


def pushed(rows, i, size, by_name, refs, wanted=None, depth=0):
    """(the constants a call in row i gets on the stack, does every way there give one). A compiler lets several branches share
    one call, so each way to it is followed back. wanted: the register whose value is looked for."""
    found, sure = [], True
    for b in range(i - 1, max(-1, i - 1 - BACK), -1):
        for j in refs.get(rows[b + 1][0], ()):          # ways that join here
            if depth == DEPTH or j == b:
                sure = sure and j == b
                continue
            more, all_ = pushed(rows, j, size, by_name, refs, wanted, depth + 1)
            found, sure = found + [x for x in more if x not in found], sure and all_
        o, _, r = rows[b][3].partition(" ")
        o, r, value = o.split(".")[0], r.strip(), None
        if rows[b][2][0] != "c" or o in LEAVES:         # nothing comes from above
            return found, sure and bool(found)
        if o in ("jsr", "bsr"):
            break
        if wanted is None and o == "pea":
            m = re.match(r"\((?:\$([0-9A-Fa-f]+)|([A-Za-z_]\w*))\)\.w$", r)
            value = m and (int(m[1], 16) if m[1] else by_name.get(m[2]))
        elif wanted is None and o in ("move", "clr") and r.endswith(("-(sp)", "-(a7)", ",(sp)", ",(a7)")) or wanted is None and r == "(sp)":
            r = r.rpartition(",")[0]
            if o == "move" and re.match(r"d\d$", r):
                wanted = r
                continue
            value = 0 if o == "clr" else constant(r, size)
        elif wanted and (r.endswith("," + wanted) or r == wanted):
            value = 0 if o == "clr" else constant(r.rpartition(",")[0], size) if o in ("move", "moveq") else None
        else:
            continue
        if value is None:
            break
        return found + [value & size] * (value & size not in found), sure
    return found, False


def held(rows, i, register, by_name):
    """The routine whose address this register has in row i, if it was put there in the same routine."""
    for b in range(i - 1, max(-1, i - 1 - HELD), -1):
        o, _, r = rows[b][3].partition(" ")
        o, r = o.split(".")[0], r.strip()
        if rows[b][2][0] != "c" and "jtbl_" in rows[b][3]:      # a switch in the middle of the routine
            continue
        if rows[b][2][0] != "c" or o == "link" or o == "movem" and r.endswith("-(sp)"):
            return None
        if r.endswith("," + register) and o in ("lea", "movea", "move"):
            return address(r.rpartition(",")[0], by_name) if o == "lea" or r.startswith("#") else None
    return None


def wrapper(rows, i):
    """The start of the routine around the call in row i, if that hands on the number it got on the stack itself."""
    wanted = argument = None
    for b in range(i - 1, max(-1, i - 1 - WRAP), -1):
        o, _, r = rows[b][3].partition(" ")
        o, r = o.split(".")[0], r.strip()
        if argument is None:
            if rows[b][2][0] != "c" or o in LEAVES or o in ("jsr", "bsr") and wanted in (None, "d0", "d1"):
                return None
            source, _, to = r.rpartition(",")
            if o == "move" and to == (wanted or "-(sp)"):
                if re.match(r"d\d$", source):
                    wanted = source
                    continue
                m = re.match(r"\$([0-9A-F]+)\((sp|a6)\)$", source)
                if not m:
                    return None
                argument, saved = (int(m[1], 16), m[2]), 4      # the return address; then what is saved at the start
            elif to == wanted:
                return None
        elif o == "link" and argument == (8, "a6"):
            return rows[b][0]
        elif o == "move" and r.endswith(",-(sp)") and rows[b][3].startswith("move.l"):
            saved += 4
        elif o == "movem" and r.endswith(",-(sp)"):
            for part in r.rpartition(",")[0].split("/"):
                lo, _, hi = part.partition("-")
                saved += 4 * (int(hi[1:] or lo[1:]) - int(lo[1:]) + 1)
        elif rows[b][2][0] != "c" or o in LEAVES:
            return rows[b + 1][0] if argument == (saved, "sp") else None
        else:
            return None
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
    """{number: [address]}, [(address, text) where the number is no constant]. A routine that only hands on the number it was
    given is followed to its own callers; cfg["calls"] grows by it."""
    while True:
        out, other, more = calls_of(listing, cfg, rom)
        if not more:
            return out, other
        cfg = dict(cfg, calls=cfg["calls"] + more)
        print("  follows", ", ".join(c["at"] for c in more), "too: they hand on the number they get on the stack")


def calls_of(listing, cfg, rom):
    by_name = targets(listing["names"])
    calls = entries(cfg)
    request = int(cfg["request"], 16) if "request" in cfg else None
    spots = range(request, request + cfg.get("request_bytes", 1)) if request is not None else ()
    register = cfg.get("register", "d0")
    size = 0xFFFF if any(int(hi, 16) > 0xFF for _, _, hi in cfg["ranges"]) else 0xFF
    rows, out, other, stacks, more = listing["items"], {}, [], stacked(cfg), {}
    refs = branches(rows, by_name) if stacks else {}
    for i, (at, _, tier, text, *_rest) in enumerate(rows):
        if tier[0] != "c":
            continue
        op, _, rest = text.partition(" ")
        rest = rest.strip()
        routine = None
        if op.split(".")[0] in ("jsr", "bsr", "jmp", "bra") and calls:
            m = re.match(r"\((a\d)\)$", rest)
            routine = held(rows, i, m[1], by_name) if m and stacks else address(rest, by_name)
        if routine is not None and routine in calls:
            value = None
            if routine in stacks:
                values, sure = pushed(rows, i, size, by_name, refs)
                for v in values:
                    out.setdefault("%X" % through(rom, calls[routine], v), []).append("%06X" % at)
                if not sure:
                    outer = wrapper(rows, i) if not values else None
                    if outer is not None:
                        if outer not in calls:
                            table = calls[routine] and {"table": "%06X" % calls[routine][0], "step": calls[routine][1]}
                            more[outer] = dict({"at": "%06X" % outer, "stack": True}, **(table or {}))
                        continue
                    other.append(("%06X" % at, text))
                continue
            for b in range(i - 1, max(-1, i - 1 - BACK), -1):
                o, _, r = rows[b][3].partition(" ")
                r = r.strip()
                if rows[b][2][0] != "c" or o.split(".")[0] in ("rts", "jmp", "bra", "rte"):
                    break
                if r.endswith("," + register) or (r == register and o.split(".")[0] in ("clr", "not", "neg", "swap", "ext")):
                    value = constant(r[:-3], size) if o.split(".")[0] in ("move", "moveq") else None
                    break
                if o.split(".")[0] in ("jsr", "bsr"):
                    break
            if value is not None:
                value = through(rom, calls[routine], value)
        elif op.startswith("move") and "," in rest and address(rest.rpartition(",")[2], by_name) in spots \
                and "(" in rest.rpartition(",")[2] + "(" and not re.search(r",[ad]\d$", rest):
            value = constant(rest.rpartition(",")[0], size)
        else:
            continue
        if value is None:
            other.append(("%06X" % at, text))
        else:
            out.setdefault("%X" % value, []).append("%06X" % at)
    return out, other, list(more.values())


# ---- what a run played -----------------------------------------------------------
def fitting(script, core=None):
    """(folder of the cores or None for the usual one, pad with six buttons?, [warnings]) for the movie in a script."""
    m = re.search(r"movie:([^\s:]+)", script or "")
    if not m:
        return core, False, []
    info, used = movie.load(m.group(1))[1], core or retro.CORE_DIR
    six, made = movie.six_buttons(info), movie.made_in(info)
    if not made:                                        # Gens: no core of ours is the one it was made with
        return core, six, []
    want = movie.era(made)
    if not core and "GENESIS_CORE_DIR" not in os.environ and want is not None:
        beside = os.path.dirname(os.path.abspath(used))
        for name in sorted(os.listdir(beside)) if os.path.isdir(beside) else ():
            if name.startswith("genesis-bizhawk") and movie.era(name) == want and os.path.exists(os.path.join(beside, name, retro.HOOKED)):
                return os.path.join(beside, name), six, []
    have = movie.era(os.path.basename(os.path.abspath(used)))
    if have is None or have != want:
        return core, six, ["the movie was made in BizHawk's %s, and by its name the core in %s is another one. It may lose step. See "
                           "\"Movies made in an older BizHawk\" in README.md, and --core." % (made.lower(), used)]
    return core, six, []


def stale(new, frames):
    """A warning if the last third of a run started no number that was not heard before. new: frames of each number's first start."""
    last = max(new, default=0)
    if last * 3 >= frames * 2:
        return []
    return ["the last new sound began in frame %d of %d. Did the movie lose step? Look at its ending." % (last, frames)]


def played(rom, cfg, script, old=None, core=None, pad6=False, begun=None):
    """begun: a dictionary that gets the frame in which each number was first started in this run."""
    md = Core(rom, trace=True, core=core and os.path.join(core, retro.HOOKED), pad6=pad6)
    begun, number = {} if begun is None else begun, int(cfg.get("register", "d0")[1:])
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
                begun.setdefault(got[at + 2], frame[0])
                at = got.find(b"\xff\x10", at + 3)
            # a command cut off by the end of the frame is read again with the next
            cut = got.rfind(b"\xff", -2) if len(got) > 1 else 0 if got == b"\xff" else -1
            place[0] = (new - (len(got) - cut if cut >= 0 else 0)) % 64
        for e in md.events():
            if e.type == "x":
                v = [through(data, calls[e.pc], e.regs[number] & (0xFFFF if wide else 0xFF))]
            else:
                v = [e.value >> 8 * i & 0xFF for i in range(e.width)]
            for n in v:
                if n:
                    row = out.setdefault("%X" % n, {"times": 0, "first": frame[0], "from": []})
                    row["times"] += 1
                    begun.setdefault(n, frame[0])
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
    empty = int(cfg["empty"], 16) if "empty" in cfg else None
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "log.chip")
        for kind, n in ([("empty", empty)] if empty is not None else []) + [x for x in numbers(cfg) if x[1] != empty]:
            p.play(n, 0, frames, log, dac=False)
            rows = [r for r in chiplog.registers(chiplog.read(log)) if r[0] >= start]
            out["%X" % n] = {
                "keys": sum(1 for r in rows if r[1] == "fm" and r[2] == 0x28 and r[3] & 0xF0),
                "psg": sum(1 for r in rows if r[1] == "psg" and r[3] & 0x90 == 0x90 and r[3] & 15 < 15),
                # without a mailbox: how often the sample channel was switched on
                "samples": sum(1 for r in rows if (r[1] == "mail" if "mailbox" in cfg else r[1] == "fm" and r[2] == 0x2B and r[3] & 0x80))}
    if empty is not None:
        none = out["%X" % empty]
        out = {n: {k: max(v[k] - none[k], 0) for k in v} for n, v in out.items()}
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
    # compiled C: two branches share a call, and a routine in a register
    listing = {"names": {"000200": "PlaySound", "000112": "loc_000112", "000012": "dat_000012"}, "items": [
        [0x100, 4, "c ", "link    a6,#$0", ""], [0x104, 6, "c ", "movea.l #PlaySound,a2", ""], [0x108, 2, "d", "dc.w    loc_000112-jtbl_000108", ""], [0x10A, 4, "c ", "beq.s   loc_000112", ""],
        [0x10C, 4, "c ", "pea     (dat_000012).w", ""], [0x110, 2, "c ", "bra.s   $000118", ""], [0x112, 2, "c ", "moveq   #$13,d0", ""],
        [0x114, 2, "c ", "move.l  d0,-(sp)", ""], [0x118, 2, "c ", "jsr     (a2)", ""], [0x11A, 2, "c ", "move.l  d3,-(sp)", ""],
        [0x11C, 2, "c ", "jsr     (a2)", ""], [0x11E, 2, "c ", "clr.l   -(sp)", ""], [0x120, 2, "c ", "jsr     (a3)", ""]]}
    listing["names"]["000118"] = "loc_000118"
    listing["items"][5][3] = "bra.s   loc_000118"
    got, other = callers(listing, {"calls": [{"at": "000200", "stack": True}], "ranges": [["number", "0", "7D"]]})
    assert got == {"12": ["000118"], "13": ["000118"]} and other == [("00011C", "jsr     (a2)")], (got, other)
    listing = {"names": {"000200": "Start", "000300": "Play"}, "items": [
        [0x2FE, 2, "c ", "rts", ""], [0x300, 2, "c ", "move.l  d2,-(sp)", ""], [0x302, 4, "c ", "move.l  $8(sp),d2", ""],
        [0x306, 2, "c ", "move.w  d2,d0", ""], [0x308, 2, "c ", "move.l  d0,-(sp)", ""], [0x30A, 6, "c ", "jsr     (Start).l", ""],
        [0x310, 2, "c ", "rts", ""], [0x312, 4, "c ", "pea     ($21).w", ""], [0x316, 6, "c ", "jsr     (Play).l", ""]]}
    want = {"calls": [{"at": "000200", "stack": True}], "ranges": [["number", "0", "7D"]]}
    assert callers(listing, want) == ({"21": ["000316"]}, [])
    listing["items"][2][3] = "move.l  $C(sp),d2"            # the second argument: not the number
    assert callers(listing, want) == ({}, [("00030A", "jsr     (Start).l")])
    # the player, with a stand-in for the core: a driver on the Z80 may have no number that stops it
    for stop, want in ((None, [(songplay.FIRST, 7)]), (0xE1, [(0, 0xE1), (songplay.FIRST, 7)])):
        player, asked, frame = object.__new__(songplay.Player), [], [0]

        class Stand:
            def load(self, state):
                pass
            set_reg = lambda *a: None

            def write(self, at, data):
                if at == 0xFFE000 - 12 and data[:2] == b"\0\1":
                    asked.append((frame[0], int.from_bytes(data[2:6], "big")))

            def run(self, pad):
                frame[0] += 1
        player.md, player.state = Stand(), None
        player.cfg = {"stub": "FFE000", "stack": "FFFE00", "setup": [], "play": "001000", "frame": []}
        if stop:
            player.cfg["stop"] = stop
        player.play(7, 0, 10)
        assert asked == want, asked
    cfg = {"calls": ["000200"], "request": "FF000A", "request_bytes": 3, "ranges": [["song", "81", "90"], ["effect", "E3", "E3"]]}
    got = {"E3": ["000102"], "85": ["000110"]}
    text = section(cfg, {"85": {"keys": 0, "psg": 0, "samples": 0}}, {"numbers": got, "other": []}, {"86": {"times": 2}}, {})
    assert "| 85 | song | 0, 0, 0 | `000110` | not played |" in text and "played alone: 85" in text.replace("we played them alone", "played alone"), text
    assert "86" not in text.splitlines()[-1] and "87" in text.splitlines()[-1]
    assert [movie.era(x) for x in ("Version 2.3.1", "genesis-bizhawk-2.3", "core241", "Version 2.11.1", "genesis-bizhawk", "genesis", "Version 1.13.0")] \
        == [0, 0, 1, 5, 5, None, None]
    assert not stale([10, 700], 1000) and stale([10, 600], 1000) and stale([], 1000)
    print("soundmap: OK")


def main():
    if "--test" in sys.argv:
        return _test()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["driver", "try", "callers", "played", "section"])
    ap.add_argument("file")
    ap.add_argument("driver", nargs="?")
    for o in ("rom", "out", "script", "tried", "callers", "played", "labels", "z80", "core"):
        ap.add_argument("--" + o)
    ap.add_argument("--frames", type=int, default=240)
    a = ap.parse_args()
    if a.what == "driver":
        data = open(a.file, "rb").read()
        cfg = smps.driver_file(data) or smpsgh.driver_file(data) or smpsga3.driver_file(data) or gems.driver_file(data) or smpsz80.driver_file(data) or smpsold.driver_file(data)
        if not cfg:
            sys.exit("Neither SMPS nor GEMS as we know them. drivers.py may name the family.")
        print(json.dumps(cfg, indent=1))
        return save(a.out, cfg) if a.out else None
    if a.what == "section":
        text = section(load(a.file), load(a.tried), load(a.callers), load(a.played), load(a.labels))
        if not a.out:
            return print(text)
        with open(a.out, "w") as f:
            f.write(text + "\n")
        return None
    cfg = load(a.driver)
    if a.what == "callers":
        got, other = callers(load(a.file), cfg, open(a.rom, "rb").read() if a.rom else b"")
        save(a.out, {"numbers": got, "other": other})
        print("%d numbers with constant callers, %d places without a constant" % (len(got), len(other)))
        for at, text in other[:40]:
            print("  ", at, text)
    elif a.what == "played":
        old = load(a.out) if os.path.exists(a.out) else {}
        begun, (core, six, said) = {}, fitting(a.script, a.core)
        got, n = played(a.file, cfg, a.script, old, core, six, begun)
        save(a.out, got)
        print("Core: %s, pad with %d buttons" % (core or retro.CORE_DIR, 6 if six else 3))
        for text in said + (stale(begun.values(), n) if "movie:" in a.script else []):
            print("WARNING: " + text, file=sys.stderr)
        print("%d frames, %d numbers: %s" % (n, len(got), " ".join(sorted(got, key=lambda x: int(x, 16)))))
    else:
        got = attempt(a.file, cfg, a.frames, a.z80)
        save(a.out, got)
        print("%d of %d numbers reach the chips" % (sum(1 for v in got.values() if any(v.values())), len(got)))
        silent = [n for n, v in got.items() if not any(v.values())]
        if silent:
            print("Nothing from: %s\nNot yet proof that they are empty: a driver may refuse a number because the one before it, or the one the game "
                  "started, is more important. Try another \"stop\" in driver.json, or look at the driver's priority byte." % " ".join(silent))


if __name__ == "__main__":
    sys.exit(main())
