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

Nothing here says that a number is unused. `callers` sees constants only. It walks back from each
call through every way that leads there (from above, by a branch, by a call of the routine around it), and a
call is printed as open when one of them brings no constant, also when others do. Those are to be read by hand. `played` knows only the run it was given. It warns when the core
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

WRAP = 24               # rows looked at for the start of a routine that hands a number on
ROWS = 3000             # rows looked at on all ways back from one call with the number in a register
CALLS = 3               # calls followed back from there, when the routine around it got the number from its own callers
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


JUMP = re.compile(r"(?:b(?!sr|tst|set|clr|chg)[a-z]{2}|jmp|db[a-z]{1,2} *d\d,|db[a-z]{1,2}\.w +d\d,)(?:\.[a-z])? *(\S+)$")
CALL = re.compile(r"[jb]sr(?:\.[a-z])? +(\S+)$")


def branches(rows, by_name, form=JUMP):
    """{address: [rows with a branch (or with form=CALL a call) to it]}"""
    out = {}
    for i, row in enumerate(rows):
        m = form.match(row[3]) if row[2][0] == "c" else None
        if m and not re.search(r"\(a\d|,[ad]\d", m[1]):           # not jmp (a0), not jmp table(pc,d0.w)
            out.setdefault(address(m[1], by_name), []).append(i)
    return out


def mentions(rows, by_name):
    """{address: [rows that name it without going there]}: tables of routines, lea, pea."""
    out = {}
    for i, row in enumerate(rows):
        text = re.sub(r'"[^"]*"', "", row[3])
        if row[2][0] == "c" and (JUMP.match(text) or CALL.match(text)) and not re.search(r"\(pc,", text):
            continue
        values = row[2][0] == "c" and not re.match(r"lea|pea|movea", text)      # there a number is a value more often than a place
        for h, name in re.findall(r"\$([0-9A-Fa-f]{5,8})\b|\b([A-Za-z_]\w{2,})", text.partition(" ")[2]):
            at = None if h and values else int(h, 16) & 0xFFFFFF if h else by_name.get(name)
            if at is not None:
                out.setdefault(at, []).append(i)
    return out


def changes(o, r, wanted, size):
    """What an instruction does to a data register: None (nothing), a number, another register, or "?" (not known)."""
    o = o.split(".")[0]
    if o in ("jsr", "bsr", "trap"):
        return "?"
    if o.startswith("db") and r.startswith(wanted + ","):
        return "?"
    if o == "movem":
        for part in r.rpartition(",")[2].split("/"):
            m = re.match(r"d(\d)(?:-d(\d))?$", part)
            if m and int(m[1]) <= int(wanted[1]) <= int(m[2] or m[1]):
                return "?"
        return None
    if o == "exg":
        return "?" if wanted in r.split(",") else None
    if o.startswith(("cmp", "tst", "btst", "chk")) or r != wanted and not r.endswith("," + wanted):
        return None
    source = r.rpartition(",")[0]
    if o == "clr":
        return 0
    if size == 0xFF and (o == "ext" or o in ("and", "andi") and re.match(r"#\$(00)*FF$", source)):
        return None
    if o in ("move", "moveq"):
        v = constant(source, size)
        return v if v is not None else source if re.match(r"d\d$", source) else "?"
    return "?"


def ways(rows, i, wanted, size, refs, subs, named, calls, register):
    """Every way back from row i to what was put into the register wanted: ([(number, address of the call it belongs to)],
    [addresses where a way ends without a constant; "named X" when only a table or a lea names X]). Ways are the row above, branches to a label, and calls of the
    routine around it; a label that a table or a lea names can be reached by a way not seen, so it counts as open.
    Where a way comes to the start of one of the known routines it ends: that one's callers are looked at on their own."""
    found, ends, seen, todo = [], [], set(), [(i, wanted, "%06X" % rows[i][0], 0)]
    while todo:
        i, wanted, site, depth = todo.pop()
        if (i, wanted) in seen:
            continue
        seen.add((i, wanted))
        here, before = rows[i][0], []
        if len(seen) > ROWS:
            ends.append("%06X" % here)
            break
        if here in calls and wanted == register:        # its own callers are read anyway
            continue
        if i and rows[i - 1][2][0] == "c" and rows[i - 1][3].partition(" ")[0].split(".")[0] not in LEAVES:
            before.append((i - 1, site, depth))
        before += [(j, site, depth) for j in refs.get(here, ())]
        before += [(j, "%06X" % rows[j][0], depth + 1) for j in subs.get(here, ())]
        if not before:
            ends.append("%06X" % here)
        elif here in named:
            ends.append("named %06X" % here)
        for j, place, deep in before:
            if deep > CALLS:
                ends.append("%06X" % rows[j][0])
                continue
            o, _, r = rows[j][3].partition(" ")
            # a call that the way comes through has not run yet; one in the row above has
            what = None if deep > depth else changes(o, r.strip(), wanted, size)
            if what == "?":
                ends.append("%06X" % rows[j][0])
            elif isinstance(what, int):
                found.append((what, place))
            else:
                todo.append((j, what or wanted, place, deep))
    return sorted(set(found)), sorted(set(ends))


def pushed(rows, i, size, by_name, refs, subs, named, calls, register):
    """Like ways, for the last long put on the stack before the call in row i. In C the caller takes its numbers off the stack
    again, so a number also outlives a call: pea 5, jsr Stop, jsr Play. A number pushed from a register is followed on with ways."""
    found, ends, seen, todo, site = [], [], set(), [i], "%06X" % rows[i][0]
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        here, before = rows[i][0], list(refs.get(rows[i][0], ()))
        if i and rows[i - 1][2][0] == "c" and rows[i - 1][3].partition(" ")[0].split(".")[0] not in LEAVES:
            before.append(i - 1)
        if not before or here in subs or len(seen) > ROWS:
            ends.append("%06X" % here)
        elif here in named:
            ends.append("named %06X" % here)
        if len(seen) > ROWS:
            break
        for j in before:
            o, _, r = rows[j][3].partition(" ")
            o, r, value = o.split(".")[0], r.strip(), None
            if o == "pea":
                m = re.match(r"\((?:\$([0-9A-Fa-f]+)|([A-Za-z_]\w*))\)\.w$", r)
                value = m and (int(m[1], 16) if m[1] else by_name.get(m[2]))
            elif o in ("move", "clr") and re.search(r"(^|,)-?\((sp|a7)\)$", r):
                source = r.rpartition(",")[0]
                if o == "move" and re.match(r"d\d$", source):
                    more, open_ = ways(rows, j, source, size, refs, subs, named, calls, register)
                    # the number belongs to this call, unless it came from a caller of the routine around it
                    found, ends = found + [(v, site if at == "%06X" % rows[j][0] else at) for v, at in more], ends + open_
                    continue
                value = 0 if o == "clr" else constant(source, size)
            elif o not in ("link", "unlk", "trap") and not re.search(r"(^|[, ])(sp|a7)$|\((sp|a7)\)\+|-\((sp|a7)\)", r):
                todo.append(j)
                continue
            if value is None:
                ends.append("%06X" % rows[j][0])
            else:
                found.append((value & size, site))
    return sorted(set(found)), sorted(set(ends))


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
            if rows[b][2][0] != "c" or o in LEAVES or o in ("jsr", "bsr") and wanted in ("d0", "d1"):
                return None
            source, _, to = r.rpartition(",")
            if wanted is None and (r in ("sp", "a7") or to in ("sp", "a7") or "(sp)+" in r):
                return None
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


def callers(listing, cfg, rom=b"", ends=None):
    """{number: [address]}, [(address, text) where at least one way to the call brings no constant]. A call can stand in both. A routine that only hands on the number it was
    given is followed to its own callers; cfg["calls"] grows by it. ends, a dictionary: gets {address: [where its open ways end]}."""
    while True:
        if ends is not None:
            ends.clear()
        out, other, more = calls_of(listing, cfg, rom, ends)
        if not more:
            return out, other
        cfg = dict(cfg, calls=cfg["calls"] + more)
        print("  follows", ", ".join(c["at"] for c in more), "too: they hand on the number they get on the stack")


def calls_of(listing, cfg, rom, ends=None):
    by_name = targets(listing["names"])
    calls = entries(cfg)
    request = int(cfg["request"], 16) if "request" in cfg else None
    spots = range(request, request + cfg.get("request_bytes", 1)) if request is not None else ()
    register = cfg.get("register", "d0")
    size = 0xFFFF if any(int(hi, 16) > 0xFF for _, _, hi in cfg["ranges"]) else 0xFF
    rows, out, other, stacks, more = listing["items"], {}, [], stacked(cfg), {}
    refs, subs, named = branches(rows, by_name), branches(rows, by_name, CALL), mentions(rows, by_name)
    start = {row[0]: i for i, row in enumerate(rows)}
    by_register = set()                                 # routines that a call through an address register reaches

    def note(i, place, table=None, wanted=register):
        values, open_ = ways(rows, i, wanted, size, refs, subs, named, {c for c in calls if c not in stacks}, register)
        for v, where in values:
            k = out.setdefault("%X" % through(rom, table, v), [])
            if where not in k:
                k.append(where)
        if open_:
            other.append((place, rows[i][3]))
            if ends is not None:
                ends[place] = open_

    for i, (at, _, tier, text, *_rest) in enumerate(rows):
        if tier[0] != "c":
            continue
        op, _, rest = text.partition(" ")
        rest = rest.strip()
        routine = None
        m = (JUMP.match(text) or CALL.match(text)) if calls else None
        if m:
            m = re.match(r"\((a\d)\)$", rest)
            routine = held(rows, i, m[1], by_name) if m else address(JUMP.match(text)[1] if JUMP.match(text) else rest, by_name)
            if m:
                by_register.add(routine)
        if routine is not None and routine in calls:
            if routine in stacks:
                values, open_ = pushed(rows, i, size, by_name, refs, subs, named, {c for c in calls if c not in stacks}, register)
                for v, where in values:
                    k = out.setdefault("%X" % through(rom, calls[routine], v), [])
                    if where not in k:
                        k.append(where)
                if open_:
                    outer = wrapper(rows, i) if not values else None
                    if outer is not None:
                        if outer not in calls:
                            table = calls[routine] and {"table": "%06X" % calls[routine][0], "step": calls[routine][1]}
                            more[outer] = dict({"at": "%06X" % outer, "stack": True}, **(table or {}))
                        continue
                    other.append(("%06X" % at, text))
                    if ends is not None:
                        ends["%06X" % at] = open_
                continue
            note(i, "%06X" % at, calls[routine])
        elif op.startswith("move") and "," in rest and address(rest.rpartition(",")[2], by_name) in spots \
                and "(" in rest.rpartition(",")[2] + "(" and not re.search(r",[ad]\d$", rest):
            source = rest.rpartition(",")[0]
            value = constant(source, size)
            if value is not None:
                out.setdefault("%X" % value, []).append("%06X" % at)
            elif re.match(r"d\d$", source):
                note(i, "%06X" % at, None, source)
            else:
                other.append(("%06X" % at, text))
    for routine in calls:
        i = start.get(routine)
        if routine in stacks or i is None:
            continue
        o = rows[i - 1][3].partition(" ")[0].split(".")[0] if i else "rts"
        if i and rows[i - 1][2][0] == "c" and o not in LEAVES and not CALL.match(rows[i - 1][3]):    # the row above runs into the routine
            what = changes(o, rows[i - 1][3].partition(" ")[2].strip(), register, size)
            if isinstance(what, int):
                out.setdefault("%X" % through(rom, calls[routine], what), []).append("%06X" % rows[i - 1][0])
            elif what is None:
                note(i - 1, "%06X" % rows[i - 1][0], calls[routine])
            else:
                other.append(("%06X" % rows[i - 1][0], rows[i - 1][3]))
    for spot in [c for c in calls if c not in stacks and c not in by_register] + list(spots):     # its address is taken: what happens there is not seen
        for i in named.get(spot, ()):
            if rows[i][2][0] != "c" or re.match(r"lea|pea|movea", rows[i][3]) or "#" in rows[i][3] and spot in spots and not rows[i][3].startswith("move"):
                other.append(("%06X" % rows[i][0], rows[i][3]))
    return out, sorted(set(other)), list(more.values())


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
    out.append("No constant found and not played in our runs: %s. %d places can take the number from a table or a variable%s" % (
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
    # the number is loaded before a branch to a shared call, on two paths that meet, before a call of the routine around it
    def rowed(*texts, **names):
        """Rows of two bytes from 000100 on. names: label = index of its row."""
        at = {"%06X" % (0x100 + 2 * n): k for k, n in names.items()}
        return {"names": dict(at, **{"000200": "Play", "FF000A": "Request"}), "items": [[0x100 + 2 * n, 2, "d" if t.startswith("dc") else "c ", t, ""] for n, t in enumerate(texts)]}
    only = {"calls": ["000200"], "ranges": [["song", "1", "7F"]]}
    for texts, names, want in (
            (("moveq   #$26,d0", "bra.s   Common", "moveq   #$27,d0", "Common", "rts"), {"Common": 3}, ({"26": ["000106"], "27": ["000106"]}, [])),
            (("rts", "moveq   #$26,d0", "bra.s   Common", "rts", "Common", "rts"), {"Common": 4}, ({"26": ["000108"]}, [])),
            (("moveq   #$11,d0", "tst.b   (a0)", "beq.s   Common", "moveq   #$12,d0", "Common"), {"Common": 4}, ({"11": ["000108"], "12": ["000108"]}, [])),
            (("moveq   #$11,d0", "tst.b   (a0)", "beq.s   Common", "move.b  (a1),d0", "Common"), {"Common": 4}, ({"11": ["000108"]}, ["000108"])),
            (("moveq   #$11,d0", "bra.s   Common", "dc.w    Common-$0100", "rts", "Common"), {"Common": 4}, ({"11": ["000108"]}, ["000108"])),
            (("moveq   #$11,d0", "bsr.s   Helper", "rts", "Helper"), {"Helper": 3}, ({"11": ["000102"]}, [])),
            (("moveq   #$11,d1", "move.b  d1,d0", "nop", "nop", "nop", "nop", "nop", "nop", "Common"), {}, ({"11": ["000110"]}, [])),
            (("moveq   #$11,d0", "movem.l (sp)+,d0-d3/a0", "Common"), {}, ({}, ["000104"])),
            (("moveq   #$11,d0", "bsr.s   Helper", "Common", "rts", "Helper", "rts"), {"Helper": 4}, ({"11": ["000102"]}, ["000104"])),     # after the call d0 is not known
            (("moveq   #$11,d0", "Again", "dbf     d0,Again", "Common"), {"Again": 1}, ({"11": ["000102"]}, ["000102", "000106"])),
            (("moveq   #$11,d0", "tst.b   (a0)", "beq.w   Play"), {}, ({"11": ["000104"]}, []))):
        listing = rowed(*["jsr     (Play).l" if t in names or t == "Common" else t for t in texts], **names)
        got, other = callers(listing, only)
        assert (got, [a for a, _ in other]) == want, (texts, got, other)
    # the request written from a register, and the routine itself, whose callers count once
    listing = rowed("moveq   #$11,d2", "move.b  d2,(Request).l", "rts", "moveq   #$12,d0", "Helper", "move.b  d0,(Request).l", "rts", "lea     (Request).l,a0", Helper=4)
    listing["items"][4][3] = "nop"
    got, other = callers(listing, {"calls": ["000108"], "request": "FF000A", "ranges": [["song", "1", "7F"]]})
    assert got == {"11": ["000102"], "12": ["000106"]} and [a for a, _ in other] == ["00010E"], (got, other)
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
    # a number outlives a call in between, unless the stack was cleared; one pushed from a register that a caller filled
    for texts, want in (
            (("pea     ($21).w", "jsr     (Stop).l", "jsr     (Play).l"), ({"21": ["000104"]}, [])),
            (("pea     ($21).w", "jsr     (Stop).l", "addq.l  #4,sp", "jsr     (Play).l"), ({}, ["000106"])),
            (("moveq   #$22,d0", "bsr.s   Helper", "rts", "move.l  d0,-(sp)", "jsr     (Stop).l", "jsr     (Play).l"), ({"22": ["000102"]}, [])),
            (("moveq   #$22,d0", "bra.s   Helper", "rts", "move.l  d0,-(sp)", "jsr     (Play).l"), ({"22": ["000108"]}, []))):
        listing = rowed(*texts, Helper=3) if len(texts) > 4 else rowed(*texts)
        got, other = callers(listing, {"calls": [{"at": "000200", "stack": True}], "ranges": [["number", "0", "7D"]]})
        assert (got, [a for a, _ in other]) == want, (texts, got, other)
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
        ends = {}
        got, other = callers(load(a.file), cfg, open(a.rom, "rb").read() if a.rom else b"", ends)
        save(a.out, {"numbers": got, "other": other, "ends": ends})
        some = {x for v in got.values() for x in v}
        print("%d numbers with constant callers. %d OPEN places, where at least one way brings no constant (%d of them have constants on other ways)"
              % (len(got), len(other), sum(1 for at, _ in other if at in some)))
        weak = sum(1 for at, text in other if text.startswith("dc.") or ends.get(at) and all(e.startswith("named") for e in ends[at]))
        if weak:
            print("%d of the open places are open only because data or a lea names an address there, which may be chance" % weak)
        if not got and not other:
            print("NOTHING FOUND AT ALL: the listing has no call of these routines and no write to the request. The game starts its sounds"
                  " in another way (a trap, a routine not named in the driver file), so this says nothing about any number.")
        for at, text in other[:40]:
            print("  ", at, text, "   open at " + " ".join(ends[at][:6]) + (" ..." if len(ends[at]) > 6 else "") if at in ends else "")
        if len(other) > 40:
            print("   and %d more: see \"other\" in the file" % (len(other) - 40))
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
