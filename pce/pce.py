#!/usr/bin/env python3
"""Drive a TurboGrafx-16 / PC Engine HuCard game in Mednafen's PC Engine core
from Python: frames, pads, memory, states, pictures and execution tracing.

    from pce import Core, pad
    tg = Core("game.pce")
    tg.run(pad("1"), 2)                  # two video frames with button I held
    tg.u8(0x20A0)                        # RAM by bus address ($2000-$3FFF)
    s = tg.save(); tg.load(s)
    tg = Core("game.pce", trace=True, video=True)
    tg.watch(0x2100, 0x2101, "w")        # log writes to RAM; I/O is $0000-$1FFF
    tg.run(0, 60)
    for e in tg.events(): print(e)
    tg.cdl()                             # per ROM byte: 1 code, 2 data, 4 indirect target
    tg.png("shot.png")

Pad values are bit sets: U=01 D=02 L=04 R=08, button I=10, button II=20,
s(elect)=40, S=80 (Run). `pad("2>")` builds one from letters (^ v < > or
U D L R for directions).

ROM addresses are bank:address (`03:4A2F`), 8 KB banks: the offset in the file
divided by $2000, whatever bank register value reached it.

The core is built by build_core.sh. A .sgx file runs as a SuperGrafx game.

    pce.py game.pce [--frames 3000] [--trace] [--check] [--compare] [--png shot.png]
"""
import argparse
import atexit
import ctypes as C
import hashlib
import os
import shutil
import struct
import sys
import tempfile
import time
import zlib

LIB = os.environ.get("PCE_CORE", os.path.expanduser("~/code/rob-data/tools/mednafen-pce/pce_rob.so"))
U, D, L, R, B1, B2, SEL, RUN = (1 << i for i in range(8))
_LETTERS = {"U": U, "^": U, "D": D, "v": D, "L": L, "<": L, "R": R, ">": R, "1": B1, "2": B2, "s": SEL, "S": RUN}
T_EXEC, T_READ, T_WRITE = 1, 2, 4
KINDS = {"x": T_EXEC, "r": T_READ, "w": T_WRITE}
CODE, DATA, TARGET = 1, 2, 4
NOREADER = 0xFFFFFFFF


def pad(buttons):
    """Pad value for a string of button letters, e.g. pad("2>")."""
    v = 0
    for ch in buttons:
        if ch not in " .":
            v |= _LETTERS[ch]
    return v


def pad_name(v):
    return "".join(n for n, bit in zip("UDLR12sS", (U, D, L, R, B1, B2, SEL, RUN)) if v & bit) or "."


class _Event(C.Structure):
    _fields_ = [(n, C.c_uint32) for n in ("frame", "pc", "pcoff", "addr", "value")] + \
        [(n, C.c_uint8) for n in ("type", "a", "x", "y", "s", "p")] + [("mpr", C.c_uint8 * 8), ("pad", C.c_uint8 * 2)]


class Event:
    __slots__ = "frame pc pcoff addr value type a x y s p mpr".split()

    def __init__(self, e):
        for n in self.__slots__:
            setattr(self, n, getattr(e, n))
        self.mpr = bytes(e.mpr)
        if self.pcoff == NOREADER:
            self.pcoff = None

    @property
    def kind(self):
        return {v: k for k, v in KINDS.items()}[self.type]

    def __repr__(self):
        at = "ram:%04X" % self.pc if self.pcoff is None else "%02X:%04X" % (self.pcoff >> 13, self.pc)
        regs = "A %02X X %02X Y %02X S %02X P %02X MPR %s" % (self.a, self.x, self.y, self.s, self.p, self.mpr.hex(" "))
        if self.type == T_EXEC:
            return "f%d x %s  %s" % (self.frame, at, regs)
        return "f%d %s %04X = %02X  at %s  %s" % (self.frame, self.kind, self.addr, self.value, at, regs)


def has_bram(rom):
    """Does BizHawk give this card backup memory? Only those its database marks (bram.txt); some games run differently."""
    md5 = hashlib.md5(rom).hexdigest()
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "bram.txt")) as f:
        return any(line.startswith(md5) for line in f)


class Core:
    def __init__(self, rom_path, trace=False, video=False, settings=None, event_cap=1 << 18):
        if not os.path.exists(LIB):
            raise RuntimeError("no core at %s; run pce/build_core.sh" % LIB)
        # a private copy (the core and the tracer keep their state in globals), so several can live in one process
        self._tmp = tempfile.mkdtemp(prefix="rob-pce-")
        atexit.register(shutil.rmtree, self._tmp, True)
        mine = os.path.join(self._tmp, "core.so")
        shutil.copy(LIB, mine)
        self.lib = lib = C.CDLL(mine)
        shutil.rmtree(self._tmp, True)          # mapped already; nothing is left behind if the process is killed
        self.rom = open(rom_path, "rb").read()
        if len(self.rom) & 0x1FFF == 512:       # copier header
            self.rom = self.rom[512:]
        self.frame = 0
        lib.rob_setting.argtypes = [C.c_char_p, C.c_char_p]
        settings = dict({"pce.disable_bram_hucard": "0" if has_bram(self.rom) else "1"}, **(settings or {}))
        for k, v in settings.items():
            lib.rob_setting(k.encode(), v.encode())
        lib.rob_open.argtypes = [C.c_char_p, C.c_uint32, C.c_int]
        self.system = "SuperGrafx" if rom_path.lower().endswith(".sgx") else "PC Engine"
        if not lib.rob_open(self.rom, len(self.rom), self.system == "SuperGrafx"):
            raise RuntimeError("the core would not load %s" % rom_path)
        lib.rob_run.argtypes = [C.c_uint32] * 3
        lib.rob_picture.restype = C.c_void_p
        lib.rob_ram.restype = lib.rob_vram.restype = lib.rob_card_ram.restype = C.c_void_p
        for n in ("rob_trace_cdl", "rob_trace_reader", "rob_trace_slots", "rob_trace_count"):
            getattr(lib, n).restype = C.c_void_p
        lib.rob_trace_covered.restype = lib.rob_trace_edges.restype = lib.rob_trace_events.restype = C.c_uint32
        lib.rob_state_load.argtypes = [C.c_char_p, C.c_uint32]
        lib.rob_state_save.argtypes = [C.POINTER(C.c_void_p)]
        lib.rob_state_save.restype = C.c_uint32
        lib.rob_video(int(video))
        self.ram_size = lib.rob_ram_size()
        self.ram = (C.c_uint8 * self.ram_size).from_address(lib.rob_ram())
        self.tracing = bool(trace)
        if trace:
            lib.rob_trace_init(len(self.rom), event_cap)

    # ---- running -------------------------------------------------------
    def run(self, pad_value=0, frames=1, pad2=0):
        """Hold these buttons and run this many video frames."""
        if isinstance(pad_value, str):
            pad_value = pad(pad_value)
        self.lib.rob_run(pad_value, pad2, frames)
        self.frame += frames

    def play(self, pads):
        """One frame per pad value."""
        for p in pads:
            self.run(p)

    def reset(self):
        """Power off and on."""
        self.lib.rob_power()

    def save(self):
        """A state: everything the game can see, and the frame number."""
        p = C.c_void_p()
        n = self.lib.rob_state_save(C.byref(p))
        return (C.string_at(p, n), self.frame)

    def load(self, state):
        if not self.lib.rob_state_load(state[0], len(state[0])):
            raise RuntimeError("the core could not load a state")
        self.frame = state[1]
        self.lib.rob_set_frame(self.frame)

    def save_file(self, path):
        data, frame = self.save()
        with open(path, "wb") as f:
            f.write(struct.pack("<4sII", b"RBPE", frame, len(data)) + data)

    def load_file(self, path):
        data = open(path, "rb").read()
        magic, frame, size = struct.unpack_from("<4sII", data)
        if magic != b"RBPE" or size != len(data) - 12:
            raise RuntimeError("%s is not a state of this core" % path)
        self.load((data[12:], frame))

    # ---- memory --------------------------------------------------------
    def u8(self, addr):
        return self.ram[addr & 0x1FFF]

    def u16(self, addr):
        return self.ram[addr & 0x1FFF] | self.ram[addr + 1 & 0x1FFF] << 8

    def read(self, addr, n):
        """Work RAM ($2000-$3FFF)."""
        return bytes(self.ram[addr + i & 0x1FFF] for i in range(n))

    def write(self, addr, data):
        if isinstance(data, int):
            data = bytes([data])
        for i, b in enumerate(data):
            self.ram[addr + i & 0x1FFF] = b

    def ram_bytes(self):
        return C.string_at(self.ram, self.ram_size)

    def vram(self):
        """64 KB of video RAM, words little-endian."""
        return C.string_at(self.lib.rob_vram(), 0x10000)

    def card_ram(self):
        """RAM on the card (Populous), or b""."""
        n = C.c_uint32()
        p = self.lib.rob_card_ram(C.byref(n))
        return C.string_at(p, n.value) if p else b""

    def mpr(self):
        """The eight bank registers."""
        buf = C.create_string_buffer(8)
        self.lib.rob_mpr(buf)
        return buf.raw

    # ---- pictures ------------------------------------------------------
    def rgb(self):
        """(width, height, RGB bytes) of the last frame; needs video=True."""
        w, h = C.c_uint32(), C.c_uint32()
        p = self.lib.rob_picture(C.byref(w), C.byref(h))
        if not w.value or not h.value:
            raise RuntimeError("no picture: create the Core with video=True and run a frame")
        return w.value, h.value, C.string_at(p, w.value * h.value * 3)

    def png(self, path, scale=1):
        w, h, rgb = self.rgb()
        write_png(path, w, h, rgb, scale)

    # ---- tracing ---------------------------------------------------------
    def watch(self, lo, hi=None, kinds="rw"):
        """Log accesses to [lo, hi]: kinds from r, w, x (execution)."""
        if self.lib.rob_trace_watch(lo, lo if hi is None else hi, sum(KINDS[k] for k in kinds)) < 0:
            raise RuntimeError("no room for another watch (32 at most); unwatch() first")

    def unwatch(self):
        self.lib.rob_trace_unwatch()

    def events(self, clear=True):
        p, lost = C.POINTER(_Event)(), C.c_uint32()
        n = self.lib.rob_trace_events(C.byref(p), C.byref(lost))
        out = [Event(p[i]) for i in range(n)]
        self.lost = lost.value
        if clear:
            self.lib.rob_trace_clear_events()
        return out

    def covered(self):
        return self.lib.rob_trace_covered()

    def cdl(self):
        return C.string_at(self.lib.rob_trace_cdl(), len(self.rom))

    def forget_data(self):
        """Drop the DATA flags gathered so far (after a checksum has read every byte)."""
        self.lib.rob_trace_clear_data()

    def readers(self):
        """{offset of a byte read as data: offset of the first instruction that read it, or None from RAM}"""
        raw = struct.unpack("<%dI" % len(self.rom), C.string_at(self.lib.rob_trace_reader(), len(self.rom) * 4))
        return {a: (None if raw[a] == NOREADER else raw[a]) for a, b in enumerate(self.cdl()) if b & DATA}

    def edges(self):
        """(from, to, kind): kind 1 indirect jump, 2 direct jump or call into another slot,
        3 an instruction and the start of a bank it read data from."""
        p = C.POINTER(C.c_uint32)()
        n = self.lib.rob_trace_edges(C.byref(p))
        return [(p[3 * i], p[3 * i + 1], p[3 * i + 2]) for i in range(n)]

    def slots(self):
        """{bank: [code runs at each of the eight slots] + [data reads at each]}"""
        n = len(self.rom) + 0x1FFF >> 13
        raw = struct.unpack("<%dI" % (n * 16), C.string_at(self.lib.rob_trace_slots(), n * 64))
        return {b: raw[b * 16:b * 16 + 16] for b in range(n)}

    def counting(self, on=True, clear=True):
        self.lib.rob_trace_counting(int(on), int(clear))

    def counts(self):
        """{offset: times executed} since counting was switched on."""
        raw = struct.unpack("<%dI" % len(self.rom), C.string_at(self.lib.rob_trace_count(), len(self.rom) * 4))
        return {i: c for i, c in enumerate(raw) if c}


def write_png(path, w, h, rgb, scale=1):
    rows = []
    for y in range(h):
        row = rgb[y * w * 3:(y + 1) * w * 3]
        if scale > 1:
            row = b"".join(row[i:i + 3] * scale for i in range(0, len(row), 3))
        rows.extend([b"\0" + row] * scale)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w * scale, h * scale, 8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(b"".join(rows), 6)) + chunk(b"IEND", b""))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--check", action="store_true", help="do saved states replay exactly?")
    ap.add_argument("--compare", action="store_true", help="do tracing and drawing change anything?")
    ap.add_argument("--png")
    a = ap.parse_args()
    core = Core(a.rom, trace=a.trace, video=bool(a.png))
    print("%s, %d KB" % (core.system, len(core.rom) >> 10))
    if a.check:
        import random
        rng = random.Random(1)
        bad = 0
        for _ in range(a.frames // 300 or 1):
            s = core.save()
            pads = [rng.randrange(64) if rng.random() < .9 else RUN for _ in range(150)]
            seen = []
            for again in range(2):
                core.load(s)
                rams = []
                for p in pads:
                    core.run(p)
                    rams.append(zlib.crc32(core.ram_bytes() + core.vram() + core.card_ram()))
                seen.append(rams)
            bad += seen[0] != seen[1]
        print("%d replays from a state, %d differ" % (a.frames // 300 or 1, bad))
        return 1 if bad else 0
    if a.compare:
        import random
        rng = random.Random(1)
        others = [Core(a.rom, video=True), Core(a.rom, trace=True)]
        n = 0
        while n < a.frames:
            p = rng.choice((0, 0, RUN, B1, B2, rng.randrange(64), rng.randrange(256)))
            for _ in range(rng.choice((1, 2, 5, 20))):
                core.run(p)
                want = core.ram_bytes() + core.vram()
                for c, what in zip(others, ("drawing", "tracing")):
                    c.run(p)
                    if c.ram_bytes() + c.vram() != want:
                        print("%s changes the game at frame %d" % (what, n))
                        return 1
                n += 1
        print("%d frames equal plain, drawn and traced" % n)
        return 0
    t = time.time()
    core.run(0, a.frames)
    dt = time.time() - t
    print("%d frames in %.2f s: %.0f frames a second; state %d bytes" % (a.frames, dt, a.frames / dt, len(core.save()[0])))
    if a.trace:
        cdl = core.cdl()
        print("instructions %d, data bytes %d, edges %d" % (
            sum(1 for b in cdl if b & CODE), sum(1 for b in cdl if b & DATA), len(core.edges())))
    if a.png:
        core.png(a.png)


if __name__ == "__main__":
    sys.exit(main())
