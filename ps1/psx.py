#!/usr/bin/env python3
"""The PlayStation core (BizHawk's Nymashock, built by build_core.sh) from Python.

    psx.py GAME.cue play MOVIE.bk2 [--frames N] [--hash N] [--png F,F] [--save FILE] [--cycles]
    psx.py --test GAME.cue              # states: same process, other process, picture speed

One Core a process: the emulator lives at a fixed address. State files are exact and good in other
processes; a script that uses them calls fixed_address() first. BIOS files: $PSX_BIOS_DIR (scph5500.bin, scph5501.bin, scph5502.bin). $NYMASHOCK_CORE: the library.
"""
import argparse, bisect, ctypes as C, gzip, hashlib, json, os, re, struct, subprocess, sys, time, zipfile, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from disc import Disc

CORE = os.path.expanduser(os.environ.get("NYMASHOCK_CORE", "~/code/rob-data/tools/nymashock/nymashock-2.9.1.so"))
BIOS = os.path.expanduser(os.environ.get("PSX_BIOS_DIR", "~/code/rob-data/firmware/psx"))
# the names of BizHawk's input log, and the core's own
PAD = {"D-Pad Up": "up", "D-Pad Down": "down", "D-Pad Left": "left", "D-Pad Right": "right", "Select": "select",
       "Start": "start", "△": "triangle", "X": "cross", "□": "square", "○": "circle", "L1": "l1", "L2": "l2",
       "R1": "r1", "R2": "r2", "Left Stick, Button": "l3", "Right Stick, Button": "r3", "Analog": "analog",
       "Left Stick Up / Down": "ly", "Left Stick Left / Right": "lx", "Right Stick Up / Down": "ry",
       "Right Stick Left / Right": "rx"}
RESET, POWER, OPEN, CLOSE = 1, 2, 8, 16


class Core:
    def __init__(self, cue, pads=("dualshock",), settings=None, core=CORE):
        self.disc = Disc(cue)
        L = self.lib = C.CDLL(core)
        L.psx_video.restype = L.psx_sound.restype = L.psx_memory.restype = C.c_void_p
        L.psx_state_size.restype = C.c_int64; L.psx_base.restype = C.c_uint64
        L.psx_load.argtypes = [C.c_char_p, C.c_int64]
        # BizHawk's defaults, where they differ from Mednafen's
        s = {"psx.bios_jp": BIOS + "/scph5500.bin", "psx.bios_na": BIOS + "/scph5501.bin", "psx.bios_eu": BIOS + "/scph5502.bin"}
        s.update({"psx.input.port%d.memcard" % i: "0" for i in range(2, 9)})
        s.update(settings or {})
        flat = [x.encode() for kv in s.items() for x in kv]
        runs, fds = [], {}
        for r in self.disc.runs:
            fd = -1
            if r[2]: fd = fds[r[2]] if r[2] in fds else fds.setdefault(r[2], os.open(r[2], os.O_RDONLY))
            runs += [r[0], r[1], fd, int(r[3]), r[4], r[5], r[6], r[7], r[8]]
        T = self.disc.tracks
        toc = [0] * 404
        for t in T: toc[t["n"] * 4:t["n"] * 4 + 4] = [1, 0 if t["type"] == "AUDIO" else 4, t["lba"], 1]
        toc[400:404] = [1, 0, self.disc.leadout, 1]
        kind = 0x20 if any(t["type"].startswith("MODE2") for t in T) else 0
        self.pads = list(pads) + ["none"] * (8 - len(pads))
        if not L.psx_init((C.c_char_p * (len(flat) + 1))(*flat, None), (C.c_int64 * len(runs))(*runs), len(self.disc.runs),
                          (C.c_int32 * 404)(*toc), T[0]["n"], T[-1]["n"], kind, self.disc.leadout,
                          0 if T[-1]["type"] == "AUDIO" else 4, (C.c_char_p * 9)(*[p.encode() for p in self.pads], None)):
            raise RuntimeError("the core refused the disc or the BIOS")
        self.out = (C.c_int32 * 6)()
        self.frame = self.cycles = 0
        self.trace = None
        self.lagged = False
        self.bits, base = [], 0
        for i, p in enumerate(self.pads):
            buf = C.create_string_buffer(65536)
            n = L.psx_inputs(i, p.encode(), buf, 65536)
            m = {}
            for l in buf.value.decode("utf-8", "replace").splitlines():
                key, name, kind, off, size, lo, hi = l.split("\t")
                if lo: key = key[0] + ("y" if "up" in lo or "down" in lo else "x")
                m[key] = (base * 8 + int(off), bool(lo))
            self.bits.append(m); base += n
        self.ram = self.memory("MainRAM")

    def memory(self, name):
        n = C.c_int64()
        p = self.lib.psx_memory(name.encode(), C.byref(n))
        return (C.c_uint8 * n.value).from_address(p) if p else None

    def pack(self, *pads):
        """A frame's input from one dict or set a pad: button names, and lx ly rx ry from 0 to 255"""
        b = bytearray(256)
        for m, p in zip(self.bits, pads or ({},)):
            p = p if isinstance(p, dict) else dict.fromkeys(p, 1)
            for k, (at, axis) in m.items():
                if axis: b[at // 8 + 1] = p.get(k, 128)
                elif p.get(k): b[at // 8] |= 1 << (at % 8)
        return bytes(b)

    def step(self, data=None, render=True, command=0, flags=0, disk=0):
        if self.trace: self.trace._frame.value = self.frame + 1
        self.lib.psx_frame(data or self.pack(), int(render), command, flags, disk, self.out)
        self.lagged = bool(self.out[3])
        self.cycles += struct.unpack("<q", struct.pack("<2i", self.out[4], self.out[5]))[0]
        self.frame += 1

    def save(self):
        b = C.create_string_buffer(self.lib.psx_state_size())
        self.lib.psx_save(b)
        return struct.pack("<8sQQ", b"PSXSTATE", self.frame, self.cycles) + b.raw

    def load(self, s):
        if s[:8] != b"PSXSTATE" or not self.lib.psx_load(s[24:], len(s) - 24): raise ValueError("not a state of this build of the core")
        if self.trace: self.trace.t.trace_forget()
        self.frame, self.cycles = struct.unpack_from("<QQ", s, 8)

    def regs(self):
        r = (C.c_uint32 * 41)(); self.lib.psx_regs(r)
        return list(r)

    def u32(self, a): return struct.unpack_from("<I", self.ram, a & 0x1FFFFC)[0]
    def read(self, a, n): return bytes(self.ram[a & 0x1FFFFF:(a & 0x1FFFFF) + n])

    def picture(self):
        """(width, height, RGB bytes)"""
        w, h = self.out[0], self.out[1]
        p = C.string_at(self.lib.psx_video(), w * h * 4)
        rgb = bytearray(w * h * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = p[2::4], p[1::4], p[0::4]
        return w, h, bytes(rgb)

    def png(self, path):
        w, h, d = self.picture()
        chunk = lambda t, b: struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))
        rows = b"".join(b"\0" + d[y * w * 3:(y + 1) * w * 3] for y in range(h))
        open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", w, h, 8, 2, 0, 0, 0))
                               + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))


class Event(C.Structure): _fields_ = [(n, C.c_uint32) for n in "frame pc addr value type width ra sp".split()]
class Edge(C.Structure): _fields_ = [(n, C.c_uint32) for n in "src dst count frame srcdisc dstdisc".split()]
class Made(C.Structure): _fields_ = [(n, C.c_uint32) for n in "frame pc instr writer prev".split()]
EXEC, READ, WRITE, TARGET = 1, 2, 4, 8


class Trace:
    """The hooks of trace.c on a Core: .ram .disc .edges() .made() .events()"""
    def __init__(self, core, events=1 << 20):
        here = os.path.dirname(os.path.abspath(__file__)); so = here + "/trace.so"
        if not os.path.exists(so) or os.path.getmtime(so) < os.path.getmtime(here + "/trace.c"):
            subprocess.check_call(["cc", "-O2", "-shared", "-fPIC", "-o", so + ".%d" % os.getpid(), here + "/trace.c"])
            os.replace(so + ".%d" % os.getpid(), so)
        self.core, T = core, C.CDLL(so)
        self.t = T
        if not T.trace_init(core.disc.leadout, events): raise MemoryError("trace buffers")
        self.ram = (C.c_uint8 * 0x80000).in_dll(T, "ram"); self.bios = (C.c_uint8 * 0x20000).in_dll(T, "bios")
        self.wpc = (C.c_uint32 * 0x80000).in_dll(T, "wpc"); self.src = (C.c_uint32 * 0x80000).in_dll(T, "src")
        self.disc = C.POINTER(C.c_uint8).in_dll(T, "disc"); self.discva = C.POINTER(C.c_uint32).in_dll(T, "discva")
        self.count = C.POINTER(C.c_uint32).in_dll(T, "count")
        self._frame = C.c_uint32.in_dll(T, "frame")
        core.trace = self
        self.on()

    def on(self): self.core.lib.psx_hooks(C.cast(self.t.trace_exec, C.c_void_p), C.cast(self.t.trace_dma, C.c_void_p))
    def off(self): self.core.lib.psx_hooks(None, None)
    def num(self, name): return C.c_uint32.in_dll(self.t, name).value
    def counting(self, on): C.c_int.in_dll(self.t, "counting").value = int(on)
    def watch(self, lo, hi, mask=READ | WRITE): self.t.trace_watch(lo, hi, mask)
    def unwatch(self): self.t.trace_unwatch()
    def _rows(self, name, cls, n): return list(C.cast(C.c_void_p.in_dll(self.t, name), C.POINTER(cls))[:n])
    def made(self): return self._rows("made", Made, self.num("nmade"))
    def edges(self): return [e for e in self._rows("edges", Edge, 1 << 18) if e.count]

    def events(self):
        """The events of the watched ranges since the last call"""
        n = C.c_uint32.in_dll(self.t, "nevents")
        r = self._rows("events", Event, n.value); n.value = 0
        return r

    def dump(self, path, **meta):
        """What ran, was read and was jumped to, file by file of the disc, for disasm.py. A run is [byte offset, words]."""
        def runs(b, bit):
            r = re.escape(bytes(x for x in range(256) if x & bit))
            return [[m.start() * 4, m.end() - m.start()] for m in re.finditer(b"[" + r + b"]+", b)]
        files = {}
        where = []
        for lba, size, name in self.core.disc.files():
            w = (size + 3) // 4; where.append((lba * 512, lba * 512 + w, name))
            b = C.string_at(C.addressof(self.disc.contents) + lba * 512, w)
            if not any(x & EXEC for x in set(b)): continue
            va = {}                                         # load address - offset in the file: how many words
            for i in range(w):
                if b[i] & EXEC: k = self.discva[lba * 512 + i] - i * 4; va[k] = va.get(k, 0) + 1
            files[name] = dict(size=size, bases={"%08X" % k: n for k, n in va.items()}, ran=runs(b, EXEC), read=runs(b, READ))
        where.sort()
        def place(a, d):
            i = bisect.bisect_right(where, (d - 1, 1 << 40, "")) - 1 if d else -1
            return [where[i][2], (d - 1 - where[i][0]) * 4] if i >= 0 and d - 1 < where[i][1] else ["", a]
        j = [place(e.src, e.srcdisc) + place(e.dst, e.dstdisc) + [e.count] for e in self.edges()]
        with gzip.open(path + ".part", "wt") as f: json.dump(dict(meta, files=files, jumps=j), f)
        os.replace(path + ".part", path)


class Movie:
    """A BizHawk .bk2 of a Nymashock run: .frames is a list of (pads, command, flags, disk)"""
    def __init__(self, path):
        z = zipfile.ZipFile(path)
        self.header = dict(l.split(" ", 1) for l in z.read("Header.txt").decode("utf-8-sig").splitlines() if " " in l)
        self.sync = z.read("SyncSettings.json").decode("utf-8-sig") if "SyncSettings.json" in z.namelist() else ""
        self.frames, key = [], None
        for l in z.read("Input Log.txt").decode("utf-8-sig").splitlines():
            if l.startswith("LogKey:"): key = [[c for c in g.split("|") if c] for g in l[7:].split("#") if g]
            if not l.startswith("|"): continue
            pads, cmd, flags, disk = [{} for _ in range(8)], 0, 0, 0
            for names, g in zip(key, l[1:-1].split("|")):
                # numbers are followed by a comma, buttons are one character each
                parts = g.split(",")
                vals = [int(x) for x in parts[:-1]] + [c != "." for c in parts[-1]]
                for n, v in zip(names, vals):
                    if n == "Disk Index": disk = v
                    elif n == "Power" and v: cmd = POWER
                    elif n == "Reset" and v: cmd = cmd or RESET
                    elif n == "Open Tray" and v: flags |= OPEN
                    elif n == "Close Tray" and v: flags |= CLOSE
                    elif n[0] == "P" and n[1].isdigit() and (v is not False): pads[int(n[1]) - 1][PAD[n[3:]]] = v
            self.frames.append((pads, cmd, flags, disk))

    def play(self, core, start=0, stop=None, render=True):
        """A generator: steps the core through the movie, yields after every frame"""
        for pads, cmd, flags, disk in self.frames[start:stop]:
            core.step(core.pack(*pads), render, cmd, flags, disk)
            yield core.frame


def fixed_address():
    """Start this program again so that the core loads at its own address: state files need that."""
    if os.environ.get("LD_USE_LOAD_BIAS") != "1":
        os.environ["LD_USE_LOAD_BIAS"] = "1"
        os.execv(sys.executable, [sys.executable] + sys.orig_argv[1:])


def test(cue):
    c = Core(cue)
    for _ in range(400): c.step()
    s = c.save(); t = time.time()
    for _ in range(200): c.step(render=False)
    speed = 200 / (time.time() - t)
    a = c.save()
    c.load(s); assert c.save() == s, "a state changes when it is loaded"
    for _ in range(200): c.step(render=False)
    assert c.save() == a, "a replay from a state differs"
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        open(d + "/s", "wb").write(s)
        h = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", cue, d + "/s"], capture_output=True, text=True)
    assert h.stdout.strip() == hashlib.sha256(a).hexdigest(), "another process goes on differently: " + h.stderr[-300:]
    c.load(s); Trace(c)
    for _ in range(200): c.step(render=False)
    assert c.save() == a, "the tracer changes the run"
    print("states exact in this process and in another one; %d bytes; %.0f frames a second" % (len(s), speed))


def main():
    fixed_address()
    if sys.argv[1:2] == ["--test"]: return test(sys.argv[2])
    if sys.argv[1:2] == ["--child"]:
        c = Core(sys.argv[2]); c.load(open(sys.argv[3], "rb").read())
        for _ in range(200): c.step(render=False)
        return print(hashlib.sha256(c.save()).hexdigest())
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cue"); ap.add_argument("cmd", choices=["play"]); ap.add_argument("movie")
    ap.add_argument("--frames", type=int); ap.add_argument("--hash", type=int, default=0); ap.add_argument("--png", default="")
    ap.add_argument("--png-dir", default="."); ap.add_argument("--save"); ap.add_argument("--cycles", action="store_true")
    ap.add_argument("--trace", help="write what ran, for disasm.py (.json.gz)")
    a = ap.parse_args()
    m = Movie(a.movie); c = Core(a.cue); t = Trace(c) if a.trace else None
    want = {int(x) for x in a.png.split(",") if x}
    n = a.frames or len(m.frames)
    m.frames += [([{}] * 8, 0, 0, 0)] * (n - len(m.frames))
    for f in m.play(c, stop=n):
        if a.cycles: print("c", f, c.cycles, str(c.lagged).lower())
        if a.hash and f % a.hash == 0: print("h", f, hashlib.sha256(c.ram).hexdigest().upper())
        if t and f % 20000 == 0: t.dump(a.trace, movie=os.path.basename(a.movie), frames=f)
        if f in want: c.png("%s/%d.png" % (a.png_dir, f))
    if t: t.dump(a.trace, movie=os.path.basename(a.movie), frames=c.frame)
    if a.save: open(a.save, "wb").write(c.save())
    print("frame", c.frame, "cycles", c.cycles, "ram", hashlib.sha256(c.ram).hexdigest())


if __name__ == "__main__": main()
