#!/usr/bin/env python3
"""Breadth-first search over controller input, one frame at a time, for the
fewest frames to a goal. Meant for menus, text and cutscenes, where most
inputs lead to the same machine state: states are merged when a key computed
from RAM is equal, so the frontier stays small.

    from search import fastest
    pads, state = fastest(md, start_state, choices=[0, pad("C"), pad("S")],
                          goal=lambda md: md.u8(0xFF3A18) == 5,
                          key=None, limit=600)

`key(md)` returns the bytes that tell two states apart; the default is all of
work RAM except the ranges in `ignore` (give the random seed there, and
anything else that every poll stirs, or nothing will ever merge). `goal(md)`
is called after each frame. With a hooked core a goal can be "the CPU reached
this address": use `reached(md, addr)` after `md.watch(addr, None, "x")`.

`width` caps the frontier (0 = no cap); when it is hit the search is no
longer exhaustive and says so. Returns (list of pad values, state at the
goal), or (None, None) if `limit` frames pass without reaching it.
"""
import hashlib


def reached(md, addr=None):
    """True if the tracer logged an execution event since the last call."""
    evs = md.events()
    return any(e.type == "x" and (addr is None or e.pc == addr) for e in evs)


def ram_key(ignore=()):
    def key(md):
        raw = bytearray(md.ram_bytes())
        for lo, hi in ignore:
            for a in range(lo & 0xFFFF, (hi & 0xFFFF) + 1):
                raw[a] = 0
        return hashlib.blake2b(bytes(raw), digest_size=12).digest()
    return key


def fastest(md, start, choices, goal, key=None, limit=2000, width=0, ignore=(), verbose=False,
            prefer=None):
    """See the module text. `prefer(md)` orders states when `width` cuts the
    frontier (higher is kept)."""
    key = key or ram_key(ignore)
    frontier = [(start, None)]          # (state, history) with history = (pad, parent history)
    capped = False
    for depth in range(limit):
        seen = {}
        for state, hist in frontier:
            for p in choices:
                md.load(state)
                if md.tracing:
                    md.events()
                md.run(p)
                h = (p, hist)
                if goal(md):
                    if verbose:
                        print("goal after %d frames (frontier %d%s)" % (depth + 1, len(frontier),
                                                                        ", capped" if capped else ""))
                    return _unwind(h), md.save()
                k = key(md)
                if k not in seen:
                    seen[k] = (md.save(), h, prefer(md) if prefer else 0)
        nxt = list(seen.values())
        if width and len(nxt) > width:
            nxt.sort(key=lambda s: -s[2])
            nxt = nxt[:width]
            capped = True
        frontier = [(s, h) for s, h, _ in nxt]
        if verbose and depth % 50 == 49:
            print("frame +%d: %d states" % (depth + 1, len(frontier)))
    return None, None


def _unwind(hist):
    out = []
    while hist is not None:
        out.append(hist[0])
        hist = hist[1]
    return out[::-1]


# ---- chains of events: dialogue, cutscenes ------------------------------------------
#
# A stretch of text is a chain of events (each "print message N" call, say).
# chain() takes a slow but safe way through it and shortens it link by link:
# from the state at one event, find the input that reaches the next event of
# the same identity soonest. Each link is tried with every periodic pattern of
# the given buttons, then with every single-frame change, in parallel.

_worker = {}


def _link_job(args):
    """Frames from `state` to the next event at `addr` whose value is `want`,
    for each candidate input list; None when a different event comes first
    or `limit` passes."""
    make_core, state_bytes, frame, addr, reg, want, candidates, limit, extra = args
    md = _worker.get("md")
    if md is None:
        md = _worker["md"] = make_core()
        md.watch(addr, None, "x")
    import ctypes
    buf = ctypes.create_string_buffer(state_bytes, len(state_bytes))
    out = []
    for cand in candidates:
        md.load((buf, frame))
        md.events()
        got = None
        for i in range(limit):
            md.run(cand[i] if i < len(cand) else cand[-1] if cand else 0)
            evs = md.events()
            if evs:
                e = evs[0]
                if e.regs[reg] & 0xFFFF == want and (extra is None or extra(md)):
                    got = i + 1
                break
        out.append(got)
    return out


def events_of(md, pads, addr, reg):
    """[(frame index into pads, register value)] of executions of addr while playing pads."""
    out = []
    md.events()
    for i, p in enumerate(pads):
        md.run(p)
        for e in md.events():
            if e.type == "x" and e.pc == addr:
                out.append((i + 1, e.regs[reg] & 0xFFFF))
    return out


def chain(make_core, start_state, baseline, addr, reg=0, buttons=(), pool=None, verbose=True, max_link=600,
          extra=None):
    """Shorten `baseline` (pad values from start_state) event by event.

    make_core()  builds a hooked Core (called once per worker process)
    start_state  (buffer, frame) from Core.save()
    addr, reg    an event is an execution of addr; its identity is the low
                 word of data register `reg` (0-7) then
    buttons      pad values to try besides "nothing"
    Returns the new pad list, ending at the last event of the baseline.
    """
    import itertools
    md = make_core()
    md.watch(addr, None, "x")
    md.load(start_state)
    evs = events_of(md, baseline, addr, reg)
    if not evs:
        return list(baseline)
    choices = [0] + list(buttons)
    patterns = [p for n in (1, 2, 3) for p in itertools.product(choices, repeat=n)]
    out = []
    state = start_state
    prev = 0
    for k, (at, ident) in enumerate(evs):
        base = list(baseline[prev:at])
        best = len(base)
        cands = [[pat[i % len(pat)] for i in range(best)] for pat in patterns]
        raw = bytes(state[0].raw)

        def score(cs, limit):
            jobs = [(make_core, raw, state[1], addr, reg, ident, cs[i::16], limit, extra) for i in range(16)]
            res = pool.map(_link_job, jobs) if pool else [_link_job(j) for j in jobs]
            flat = [None] * len(cs)
            for i, r in enumerate(res):
                flat[i::16] = r
            return flat

        if best <= max_link:
            got = score(cands, best)
            for c, g in zip(cands, got):
                if g is not None and g < best:
                    best, base = g, c[:g]
            while True:
                flips = []
                for i in range(best):
                    for c in choices:
                        if c != base[i]:
                            flips.append(base[:i] + [c] + base[i + 1:])
                got = score(flips, best)
                better = [(g, n) for n, g in enumerate(got) if g is not None and g < best]
                if not better:
                    break
                g, n = min(better)
                best, base = g, flips[n][:g]
        out += base
        md.load(state)
        for p in base:
            md.run(p)
        state = md.save()
        if verbose:
            print("event %d/%d id %04X: %d -> %d frames (total %d)" % (k + 1, len(evs), ident, at - prev, best, len(out)))
        prev = at
    return out


# Outcome search: play many candidate inputs from one state and report what
# each leads to. For anything decided by the random seed (fights, drops,
# level-up rolls), where the question is "which wait gives the result I
# want" rather than "which input is fastest".

def _outcome_job(args):
    make_core, state_bytes, frame, cands, watch, stop, outcome, limit, during = args
    key = (make_core, tuple(watch))
    md = _worker.get(key)
    if md is None:
        md = _worker[key] = make_core()
        for a in watch:
            md.watch(a, None, "x")
    import ctypes
    buf = ctypes.create_string_buffer(state_bytes, len(state_bytes))
    out = []
    for cand in cands:
        md.load((buf, frame))
        md.events()
        got = None
        for i in range(len(cand) + limit):
            md.run(cand[i] if i < len(cand) else 0)
            pcs = {e.pc for e in md.events()} if watch else ()
            if (during or i >= len(cand)) and stop(md, pcs):
                got = (i + 1, outcome(md, pcs))
                break
        out.append(got)
    return out


def outcomes(make_core, start_state, candidates, stop, outcome, watch=(), pool=None, limit=2000, during=False):
    """Play each candidate (a pad list) from start_state, then nothing, until
    stop(md, pcs) is true; pcs is the set of watched addresses executed on
    that frame. Returns, per candidate, (frames played, outcome(md, pcs)), or
    None if `limit` frames pass after the candidate without a stop. stop is
    first asked on the frame after the candidate (from its first frame with
    `during`).
    make_core, stop and outcome must be module-level (they go to worker
    processes)."""
    raw = bytes(start_state[0].raw)
    n = 16 if pool else 1
    jobs = [(make_core, raw, start_state[1], candidates[i::n], tuple(watch), stop, outcome, limit, during)
            for i in range(n)]
    res = pool.map(_outcome_job, jobs) if pool else [_outcome_job(j) for j in jobs]
    flat = [None] * len(candidates)
    for i, r in enumerate(res):
        flat[i::n] = r
    return flat


def sums(values, frames):
    """Pad lists of up to `frames` frames built from `values` (pad bytes that
    do nothing where they are held), one per distinct total, shortest first.
    For a game that adds the pad byte to its random seed on every poll: when
    nothing else stirs the seed while waiting, only the total matters."""
    values = sorted(set(values) - {0})
    seen = {0: []}
    order = [[]]
    for f in range(1, frames + 1):
        new = {}
        for total, pads in seen.items():
            for v in values:
                if total + v not in seen and total + v not in new:
                    new[total + v] = pads + [0] * (f - 1 - len(pads)) + [v]
        for t in sorted(new):
            seen[t] = new[t]
            order.append(new[t])
    return order


def trim(make_core, start_state, pads, goal, watch=(), pool=None, limit=600, verbose=True):
    """Shorten a working input by cutting frames out of its runs of equal
    pad values, one run at a time, as long as goal(md, pcs) still comes true
    and comes sooner. For menus and text where a first version with generous
    waits works and the waits need tightening. Returns the pad list up to
    the frame the goal is reached."""
    def split(p):
        runs = []
        for v in p:
            if runs and runs[-1][0] == v:
                runs[-1][1] += 1
            else:
                runs.append([v, 1])
        return runs

    def join(runs):
        return [v for v, n in runs for _ in range(n)]

    got = outcomes(make_core, start_state, [list(pads)], goal, _frame_of, watch=watch, pool=None, limit=limit,
                   during=True)[0]
    if got is None:
        raise RuntimeError("the input does not reach the goal")
    best = got[0]
    runs = split(list(pads)[:best])
    md = make_core()
    changed = True
    while changed:
        changed = False
        k = 0
        while k < len(runs):
            v, n = runs[k]
            head, rest = join(runs[:k]), join(runs[k + 1:])
            md.load(start_state)
            for p in head:
                md.run(p)
            cands = [[v] * m + rest for m in range(n)]
            res = outcomes(make_core, md.save(), cands, goal, _frame_of, watch=watch, pool=pool,
                           limit=max(0, best - len(head) - len(rest)), during=True)
            ok = [(len(head) + r[0], m) for m, r in enumerate(res) if r is not None and len(head) + r[0] < best]
            if not ok:
                k += 1
                continue
            best, m = min(ok)
            if verbose:
                print("run %d (%s): %d -> %d frames, total %d" % (k, retro_name(v), n, m, best))
            runs = split((head + cands[m])[:best])
            changed = True
            # a run cut to nothing lets its neighbours merge: look at the one before again
            k = k + 1 if m else max(k - 1, 0)
    return join(runs)[:best]


def _frame_of(md, pcs):
    return md.frame


def retro_name(v):
    from retro import pad_name
    return pad_name(v)
