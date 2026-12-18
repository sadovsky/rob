#!/usr/bin/env python3
"""Drive a game in Mesen 2 from Python: feed controller values, save and
restore the machine, read memory. The base of a tool-assisted run.

    from tas import Emu, pad
    emu = Emu("game.sfc", site=0x809468, mesen="/path/to/mesen-folder",
              watch=["7E0998:2", "7E05E5:2"])
    emu.run([0] * 600)                 # 600 controller reads with nothing held
    here = emu.save()
    a = emu.run([pad("A")] * 10)       # try something
    emu.load(here)                     # take it back
    b = emu.run([pad("B>")] * 10)      # try something else

Time is counted in controller reads (see mesen_tas.lua): `site` is the address
of the instruction right after the game loads the controller register into A.
A run's result is a Status: frame, reads, and the watched values.

`mesen` is a folder holding the Mesen binary. Mesen keeps its settings and the
game's battery save beside the binary, so every Emu works in its own copy of
that folder (hard links where possible) and several can run side by side.

Command line: replay a recording of controller reads made on another emulator
(lsnes_reads.lua) and print where it ends.

    tas.py game.sfc --site 809468 --mesen DIR --values reads.txt [--column 3]
           [--watch 7E0998:2,7E05E5:2 --align 4,5 --patch 2] [--count N]
           [--states DIR --state-on 1] [--cdl run.cdl] [--shot picture.png]

Two emulators do not always agree on how many reads a wait takes (a game that
waits for its sound chip, say), so the n-th read here is not always the n-th
read there. --align names the columns of the recording that hold the watched
values, in --watch order; when they stop matching, the replay looks a few
rows back and forth for the row that does match and carries on from it. The
same wait can leave a counter or a random number one step apart for good;
--patch 5 lets the replay overwrite watched value number 5 with the recorded
one when it is the only thing that differs.
--states stores the machine state each time watched value number --state-on
changes (a room number, say), as DIR/<read>-<value>.state.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from collections import namedtuple

HERE = os.path.dirname(os.path.abspath(__file__))
BUTTONS = {"B": 15, "Y": 14, "s": 13, "S": 12, "^": 11, "v": 10, "<": 9, ">": 8,
           "A": 7, "X": 6, "L": 5, "R": 4}
SETTINGS = ('{"Snes":{"RamPowerOnState":"AllZeros","Port1":{"Type":"SnesController"},'
            '"Port2":{"Type":"SnesController"}}}')

Status = namedtuple("Status", "kind frame reads values")


def pad(buttons):
    """Controller word for a string of buttons: B Y s(elect) S(tart) ^ v < > A X L R."""
    v = 0
    for c in buttons:
        v |= 1 << BUTTONS[c]
    return v


def unpad(value):
    return "".join(c for c, b in BUTTONS.items() if value >> b & 1)


class Stalled(Exception):
    """The game went too long without reading the controller."""


class Emu:
    def __init__(self, rom, site, mesen, watch=(), stall=1200, sram=None):
        self.home = tempfile.mkdtemp(prefix="rob-mesen-")
        for name in os.listdir(mesen):
            src = os.path.join(mesen, name)
            if os.path.isfile(src) and name not in ("settings.json", "mesen.lock"):
                try:
                    os.link(src, os.path.join(self.home, name))
                except OSError:
                    shutil.copy2(src, os.path.join(self.home, name))
        with open(os.path.join(self.home, "settings.json"), "w") as f:
            f.write(SETTINGS)
        if sram:
            os.makedirs(os.path.join(self.home, "Saves"))
            stem = os.path.splitext(os.path.basename(rom))[0]
            shutil.copy(sram, os.path.join(self.home, "Saves", stem + ".srm"))
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        env = dict(os.environ, TAS_PORT=str(srv.getsockname()[1]), TAS_SITE="%06X" % site)
        # Mesen prints script errors on its output; TAS_LOG=file keeps them
        log = open(os.environ["TAS_LOG"], "w") if os.environ.get("TAS_LOG") else subprocess.DEVNULL
        self.proc = subprocess.Popen(
            [os.path.join(self.home, "Mesen"), "--testrunner", "--timeout=1000000",
             "--debug.scriptWindow.allowIoOsAccess=true",
             "--debug.scriptWindow.allowNetworkAccess=true",
             "--debug.scriptWindow.scriptTimeout=1000000",
             os.path.join(HERE, "mesen_tas.lua"), os.path.abspath(rom)],
            env=env, stdout=log, stderr=subprocess.STDOUT)
        srv.settimeout(300)
        try:
            self.sock, _ = srv.accept()
        except socket.timeout:
            self.proc.kill()
            shutil.rmtree(self.home, ignore_errors=True)
            raise RuntimeError("Mesen did not start its script within 5 minutes")
        finally:
            srv.close()
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.file = self.sock.makefile("rw", newline="\n")
        self.status = self._status(self._line())      # the game's first read
        if watch:
            self.watch(watch)
        self._ask("stall %d" % stall)

    # -- protocol ---------------------------------------------------------
    def _line(self):
        line = self.file.readline()
        if not line:
            raise EOFError("Mesen went away")
        return line.rstrip("\n")

    def _status(self, line):
        p = line.split()
        return Status(p[0], int(p[1]), int(p[2]), tuple(int(x, 16) for x in p[3:]))

    def _ask(self, cmd):
        self.file.write(cmd + "\n")
        self.file.flush()
        line = self._line()
        if line.startswith("err"):
            raise RuntimeError("%s: %s" % (cmd.split()[0], line[4:]))
        return line[3:]

    # -- commands ---------------------------------------------------------
    def watch(self, specs):
        """Values every Status reports: ["7E0998:2", ...] (hex address:size)."""
        self._ask("watch " + ",".join(specs))
        self.refresh()

    def refresh(self):
        """Read the Status of where the emulator is stopped."""
        self.status = self._status("ok " + self._ask("status"))
        return self.status

    def run(self, values, trace=False):
        """Hand the game these controller words, one per read. Returns the
        Status at the read after the last one; with trace, a list with the
        Status after every value."""
        values = list(values)
        if not values:
            return [] if trace else self.status
        self.file.write(("trace " if trace else "run ") + " ".join("%X" % v for v in values) + "\n")
        self.file.flush()
        out = []
        while True:
            st = self._status(self._line())
            if st.kind == "t":
                out.append(st)
                continue
            self.status = st
            if st.kind == "stall":
                raise Stalled(st)
            out.append(st)
            return out if trace else st

    def save(self):
        return int(self._ask("save"))

    def load(self, state):
        self._ask("load %d" % state)
        return self.refresh()

    def drop(self, state):
        self._ask("drop %d" % state)

    def store(self, state, path):
        self._ask("store %d %s" % (state, os.path.abspath(path)))

    def fetch(self, path):
        return int(self._ask("fetch " + os.path.abspath(path)))

    def read(self, addr, n=1):
        return bytes.fromhex(self._ask("r %X %d" % (addr, n)))

    def word(self, addr):
        return int.from_bytes(self.read(addr, 2), "little")

    def write(self, addr, data):
        self._ask("w %X %s" % (addr, bytes(data).hex()))

    def shot(self, path):
        self._ask("shot " + os.path.abspath(path))

    def film(self, path=None):
        """Append the picture of every frame from here on to path (a stream of
        PNGs); film() stops."""
        self._ask("film " + (os.path.abspath(path) if path else ""))

    def cdl(self, path):
        self._ask("cdl " + os.path.abspath(path))

    def close(self):
        try:
            self._ask("quit")
        except (EOFError, OSError, RuntimeError):
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.home, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def replay(emu, rows, column, align=(), patch=(), chunk=600, window=8,
           on_read=None, at_stop=None, log=print):
    """Feed recorded controller words to the game: rows[i][column] is the i-th
    one (hex). `align` lists the columns that hold the watched values as the
    recording saw them at each read. Where they stop matching, the replay
    first looks for a nearby row that matches and moves there; failing that,
    if only the values listed in `patch` differ, it writes the recorded ones
    into memory. `patch` maps a position in `align` to (address, size).
    on_read(status, row) is called for every read played, at_stop(row) each
    time the emulator is stopped. Returns a dict of counts: reads, shifts,
    patches, blips (single reads that differed), lost (reads from which
    nothing nearby matched)."""
    value = lambda i: int(rows[i][column], 16)
    key = lambda i: tuple(int(rows[i][c], 16) for c in align)
    loose = lambda t: tuple(v for n, v in enumerate(t) if n not in patch)
    count = dict(reads=0, shifts=0, patches=0, lost=0, blips=0)
    i, blind = 0, False
    while i < len(rows):
        n = min(30 if blind else chunk, len(rows) - i)
        base = emu.save()
        trace = emu.run([value(i + k) for k in range(n)], trace=True)
        # trace[k] is the machine at the read after value k, which is row i+k+1
        good = n
        if align and not blind:
            for k in range(n - 1):
                if trace[k].values != key(i + k + 1):
                    # one read that differs and is right again at the next
                    # (the interrupt caught a value half updated) is let pass
                    if k + 2 < n and trace[k + 1].values == key(i + k + 2):
                        count["blips"] += 1
                        continue
                    good = k + 1
                    break
        if good < n:
            # take back everything after the last matching read
            emu.load(base)
            trace = emu.run([value(i + k) for k in range(good)], trace=True)
        emu.drop(base)
        if on_read:
            for k in range(good):
                on_read(trace[k], i + k + 1)
        i += good
        count["reads"] += good
        if align and i < len(rows) and emu.status.values != key(i):
            now = emu.status.values
            near = sorted(range(max(0, i - window), min(len(rows), i + window + 1)),
                          key=lambda j: abs(j - i))
            hit = next((j for j in near if key(j) == now), None)
            fix = None
            if hit is None and patch:
                hit = next((j for j in near if loose(key(j)) == loose(now)), None)
                fix = hit
            if hit is None:
                if not blind:
                    count["lost"] += 1
                    if count["lost"] <= 20:
                        log("read %d: nothing near row %d matches %s" % (count["reads"] + 1, i + 1,
                            " ".join("%04X" % v for v in now)))
                blind = True
            else:
                blind = False
                if hit != i:
                    count["shifts"] += 1
                    i = hit
                if fix is not None:
                    count["patches"] += 1
                    want = key(i)
                    for n_, (addr, size) in patch.items():
                        emu.write(addr, want[n_].to_bytes(size, "little"))
        else:
            blind = False
        if at_stop:
            at_stop(i)
    return count


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--site", required=True, help="hex address after the controller load")
    ap.add_argument("--mesen", required=True, help="folder with the Mesen binary")
    ap.add_argument("--values", required=True, help="recording: one read per line, hex columns")
    ap.add_argument("--column", type=int, default=1, help="column holding the controller word")
    ap.add_argument("--count", type=int, default=0, help="rows to play (default: all)")
    ap.add_argument("--watch", default="", help="7E0998:2,7E05E5:2")
    ap.add_argument("--align", default="", help="columns holding the watched values, e.g. 4,5")
    ap.add_argument("--patch", default="", help="watched values (by number) that may be overwritten")
    ap.add_argument("--states", help="folder for machine states along the way")
    ap.add_argument("--state-on", type=int, default=1, help="watched value whose change stores a state")
    ap.add_argument("--cdl", help="write the code/data log here at the end")
    ap.add_argument("--store", help="write the final machine state to this file")
    ap.add_argument("--shot", help="write the final picture to this PNG")
    a = ap.parse_args()
    rows = [l.split() for l in open(a.values) if l.strip()]
    if a.count:
        rows = rows[:a.count]
    align = [int(c) - 1 for c in a.align.split(",") if c]
    with Emu(a.rom, int(a.site, 16), a.mesen, [w for w in a.watch.split(",") if w]) as emu:
        w = a.state_on - 1
        seen = {"last": None, "changed": None, "reads": 0}

        def on_read(st, row):
            seen["reads"] += 1
            if seen["last"] is not None and st.values[w] != seen["last"]:
                seen["changed"] = st.values[w]
            seen["last"] = st.values[w]

        def at_stop(row):
            # states can only be taken where the emulator is stopped
            if seen["changed"] is not None:
                state = emu.save()
                emu.store(state, os.path.join(a.states, "%06d-row%06d-%04X.state"
                                              % (seen["reads"], row, seen["changed"])))
                emu.drop(state)
                seen["changed"] = None

        if a.states:
            os.makedirs(a.states, exist_ok=True)
        specs = [x for x in a.watch.split(",") if x]
        patch = {}
        for n in a.patch.split(","):
            if n:
                addr, size = specs[int(n) - 1].split(":")
                patch[int(n) - 1] = (int(addr, 16), int(size))
        count = replay(emu, rows, a.column - 1, align, patch,
                       chunk=60 if a.states else 600,
                       on_read=on_read if a.states else None,
                       at_stop=at_stop if a.states else None,
                       log=lambda m: print(m, flush=True))
        st = emu.status
        print("frame %d, %d reads, %d row shifts, %d patches, %d one-read differences, %d times lost:"
              % (st.frame, count["reads"], count["shifts"], count["patches"], count["blips"], count["lost"]),
              " ".join("%04X" % v for v in st.values))
        if a.cdl:
            emu.cdl(a.cdl)
        if a.store:
            emu.store(emu.save(), a.store)
        if a.shot:
            emu.shot(a.shot)


if __name__ == "__main__":
    sys.exit(main())
