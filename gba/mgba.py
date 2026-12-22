#!/usr/bin/env python3
"""Game Boy Advance core for rob: mGBA as BizHawk 2.11.1 runs it, plus a tracer.

    core = Core("game.gba"); core.run("A>", 10); core.u16(0x03001234); s = core.save(); core.load(s)

Buttons: A B, S = Start, s = Select, ^ v < > (or U D and "Left"/"Right" as < >), L R.
Without a BIOS file (gba_bios.bin in FIRMWARE_DIR) mGBA's built-in replacement is used: fine for
exploring, but BizHawk insists on the real one for a movie, and timings differ. The settings are
BizHawk's defaults for a recording: clock 2010-01-01, save type and cartridge hardware detected.

    mgba.py game.gba --check | --compare | --frames N [--trace] [--png out.png]
"""
import argparse
import atexit
import ctypes as C
import os
import shutil
import struct
import sys
import tempfile
import time
import zlib

LIB = os.environ.get("ROB_GBA_CORE", os.path.expanduser("~/code/rob-data/tools/mgba/mgba_rob.so"))
FIRMWARE_DIR = os.environ.get("ROB_GBA_FIRMWARE", os.path.expanduser("~/code/rob-data/firmware/gba"))
W, H = 240, 160
A, B, SELECT, START, RIGHT, LEFT, UP, DOWN, R, L = (1 << i for i in range(10))
KEYS = {"A": A, "B": B, "s": SELECT, "S": START, ">": RIGHT, "<": LEFT, "^": UP, "v": DOWN, "U": UP, "D": DOWN, "R": R, "L": L}
ARM, THUMB, R8, R16, R32, DMA, BIOS, TARGET = (1 << i for i in range(8))
CODE, DATA = ARM | THUMB, R8 | R16 | R32
T_EXEC, T_READ, T_WRITE = 1, 2, 4
KINDS = {"x": T_EXEC, "r": T_READ, "w": T_WRITE}
NOREADER = 0xFFFFFFFF
RTC_BASE = 1262304000               # 2010-01-01, BizHawk's RTCInitialTime
AREAS = ("bios", "wram", "iwram", "mmio", "palram", "vram", "oam", "rom", "sram")
SIZES = {"bios": 0x4000, "wram": 0x40000, "iwram": 0x8000, "mmio": 0x400, "palram": 0x400, "vram": 0x18000, "oam": 0x400, "sram": 0x20000}


def pad(s):
    if isinstance(s, int):
        return s
    v = 0
    for ch in s:
        if ch not in KEYS:
            raise ValueError("unknown button %r in %r" % (ch, s))
        v |= KEYS[ch]
    return v


class _Override(C.Structure):
    _fields_ = [("savetype", C.c_int), ("hardware", C.c_int), ("idle", C.c_uint32), ("vbabug", C.c_bool), ("pokemon", C.c_bool)]


class _Event(C.Structure):
    _fields_ = [("frame", C.c_uint32), ("pc", C.c_uint32), ("addr", C.c_uint32), ("value", C.c_uint32), ("type", C.c_uint8),
                ("size", C.c_uint8), ("thumb", C.c_uint8), ("pad", C.c_uint8), ("r", C.c_uint32 * 16)]


class Event:
    """One logged access. A read's value is not known when it is logged (0); the next instruction's registers show it."""

    def __init__(self, e):
        self.frame, self.pc, self.addr, self.value, self.type, self.size, self.thumb = e.frame, e.pc, e.addr, e.value, e.type, e.size, e.thumb
        self.r = tuple(e.r)

    def __repr__(self):
        return "f%d %08X %s%d %08X%s  %s" % (self.frame, self.pc, {1: "x", 2: "r", 4: "w"}[self.type], self.size * 8, self.addr,
                                              " = %0*X" % (self.size * 2, self.value & (1 << self.size * 8) - 1) if self.type != T_READ else "",
                                              " ".join("r%d=%X" % (i, v) for i, v in enumerate(self.r[:15])))


_CB = C.CFUNCTYPE(None)
_CBI = C.CFUNCTYPE(None, C.c_int)
_none, _nonei = _CB(lambda: None), _CBI(lambda v: None)


class Core:
    def __init__(self, rom_path, trace=False, video=False, bios=None, skip_bios=None, event_cap=1 << 18, lib=None):
        path = lib or LIB
        if not os.path.exists(path):
            raise RuntimeError("no core at %s; run gba/build_core.sh" % path)
        # a private copy: the tracer keeps its state in globals
        tmp = tempfile.mkdtemp(prefix="rob-gba-")
        atexit.register(shutil.rmtree, tmp, True)
        shutil.copy(path, os.path.join(tmp, "core.so"))
        self.lib = lb = C.CDLL(os.path.join(tmp, "core.so"))
        shutil.rmtree(tmp, True)
        P, U = C.c_void_p, C.c_uint32
        for n, r, a in (("BizCreate", P, [C.c_char_p, C.c_char_p, U, P, C.c_bool]), ("BizDestroy", None, [P]), ("BizReset", None, [P]),
                        ("BizAdvance", C.c_bool, [P, C.c_uint16, P, P, P, C.c_int64, C.c_int16, C.c_int16, C.c_int16, C.c_uint8, P]),
                        ("BizSetInputCallback", None, [P, P]), ("BizSetRumbleCallback", None, [P, P]), ("BizSetPalette", None, [P, P]),
                        ("BizGetMemoryAreas", None, [P, P]), ("BizStartGetState", C.c_bool, [P, P, P]), ("BizFinishGetState", None, [P, P, U]),
                        ("BizPutState", C.c_bool, [P, C.c_char_p, U]), ("BizGetSaveRam", U, [P, P, U]), ("BizPutSaveRam", None, [P, C.c_char_p, U]),
                        ("BizReadBus", C.c_uint8, [P, U]), ("BizWriteBus", None, [P, U, C.c_uint8]), ("BizGetRegisters", None, [P, P])):
            f = getattr(lb, n)
            f.restype, f.argtypes = r, a
        self.rom = open(rom_path, "rb").read()
        self.title = self.rom[0xA0:0xAC].split(b"\0")[0].decode("ascii", "replace")
        self.code = self.rom[0xAC:0xB0].decode("ascii", "replace")
        if bios is None:
            p = os.path.join(FIRMWARE_DIR, "gba_bios.bin")
            bios = open(p, "rb").read() if os.path.exists(p) else False
        self.bios = bool(bios)
        if skip_bios is None:
            skip_bios = not self.bios   # BizHawk plays the start-up screen in a movie
        ov = _Override(-1, 128 | 256 | 512 | 1024 | 2048, 0xFFFFFFFF, False, True)
        self.g = lb.BizCreate(bios or None, self.rom, len(self.rom), C.byref(ov), bool(skip_bios))
        if not self.g:
            raise RuntimeError("the core would not load %s" % rom_path)
        lb.BizSetInputCallback(self.g, C.cast(_none, P))
        lb.BizSetRumbleCallback(self.g, C.cast(_nonei, P))
        self._rgb = (C.c_uint32 * (W * H))()
        self._snd = (C.c_int16 * 8192)()
        self._n, self._cyc = C.c_uint32(), C.c_uint32()
        pal = (C.c_uint32 * 65536)()
        for i in range(32768):          # 5 bits a colour, red lowest
            r, g, b = i & 31, i >> 5 & 31, i >> 10 & 31
            pal[i] = pal[i | 32768] = (r << 3 | r >> 2) << 16 | (g << 3 | g >> 2) << 8 | (b << 3 | b >> 2)
        lb.BizSetPalette(self.g, pal)
        self.frame = self.cycles = 0
        self.lag = False
        self._areas()
        self.trace = trace
        self.lost = 0
        if trace:
            for n in ("rob_trace_cdl", "rob_trace_reader", "rob_trace_count"):
                getattr(lb, n).restype = P
            lb.rob_trace_edges.restype = lb.rob_trace_events.restype = lb.rob_trace_covered.restype = U
            lb.rob_trace_init(U(len(self.rom)), U(event_cap))

    def _areas(self):
        a = (C.c_void_p * 9)()
        self.lib.BizGetMemoryAreas(self.g, a)
        self.mem = dict(zip(AREAS, a))
        self.wram = (C.c_uint8 * 0x40000).from_address(self.mem["wram"])
        self.iwram = (C.c_uint8 * 0x8000).from_address(self.mem["iwram"])

    # ---- running -------------------------------------------------------
    def run(self, pad_value=0, frames=1):
        """Hold these buttons and run this many video frames."""
        v, lib = pad(pad_value), self.lib
        for _ in range(frames):
            if self.trace:
                lib.rob_trace_frame(self.frame)
                lib.rob_trace_on(1)
            self.lag = lib.BizAdvance(self.g, v, self._rgb, C.byref(self._n), self._snd, RTC_BASE + (self.cycles >> 24), 0, 0, 0, 255, C.byref(self._cyc))
            if self.trace:
                lib.rob_trace_on(0)
            self.cycles += self._cyc.value
            self.frame += 1

    def play(self, pads):
        for p in pads:
            self.run(p)

    def reset(self):
        """The Power button."""
        self.lib.BizReset(self.g)
        self._areas()

    def save(self):
        """A state: (bytes, frame, cycles)."""
        f, n = C.c_void_p(), C.c_uint32()
        if not self.lib.BizStartGetState(self.g, C.byref(f), C.byref(n)):
            raise RuntimeError("the core could not save a state")
        buf = C.create_string_buffer(n.value)
        self.lib.BizFinishGetState(f, buf, n)
        return (buf.raw, self.frame, self.cycles)

    def load(self, state):
        if not self.lib.BizPutState(self.g, state[0], len(state[0])):
            raise RuntimeError("the core could not load a state")
        self.frame, self.cycles = state[1:]
        self._areas()

    def save_file(self, path):
        data, frame, cyc = self.save()
        with open(path, "wb") as f:
            f.write(struct.pack("<4sIQ", b"RBGA", frame, cyc) + zlib.compress(data, 1))

    def load_file(self, path):
        data = open(path, "rb").read()
        magic, frame, cyc = struct.unpack_from("<4sIQ", data)
        if magic != b"RBGA":
            raise RuntimeError("%s is not a state of this core" % path)
        self.load((zlib.decompress(data[16:]), frame, cyc))

    # ---- memory --------------------------------------------------------
    def u8(self, addr):
        return self.wram[addr & 0x3FFFF] if addr >> 24 == 2 else self.iwram[addr & 0x7FFF] if addr >> 24 == 3 else self.lib.BizReadBus(self.g, addr)

    def u16(self, addr):
        return self.u8(addr) | self.u8(addr + 1) << 8

    def u32(self, addr):
        return self.u16(addr) | self.u16(addr + 2) << 16

    def read(self, addr, n):
        return bytes(self.u8(addr + i) for i in range(n))

    def write(self, addr, data):
        for i, b in enumerate(bytes([data]) if isinstance(data, int) else data):
            a = addr + i
            if a >> 24 == 2:
                self.wram[a & 0x3FFFF] = b
            elif a >> 24 == 3:
                self.iwram[a & 0x7FFF] = b
            else:
                self.lib.BizWriteBus(self.g, a, b)

    def area(self, name):
        return C.string_at(self.mem[name], SIZES[name])

    def ram_bytes(self):
        """EWRAM ($02000000, 256 KB), then IWRAM ($03000000, 32 KB)."""
        return self.area("wram") + self.area("iwram")

    def regs(self):
        r = (C.c_uint32 * 18)()
        self.lib.BizGetRegisters(self.g, r)
        return list(r)

    # ---- pictures ------------------------------------------------------
    def rgb(self):
        raw = bytes(self._rgb)
        out = bytearray(W * H * 3)
        out[0::3], out[1::3], out[2::3] = raw[2::4], raw[1::4], raw[0::4]
        return W, H, bytes(out)

    def png(self, path, scale=1):
        write_png(path, *self.rgb(), scale)

    # ---- tracing ---------------------------------------------------------
    def watch(self, lo, hi=None, kinds="rw"):
        if not self.lib.rob_trace_watch(C.c_uint32(lo), C.c_uint32(lo if hi is None else hi), sum(KINDS[k] for k in kinds)):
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

    def readers(self):
        """{offset where a read starts: bus address of the first instruction that read it}"""
        raw = C.cast(self.lib.rob_trace_reader(), C.POINTER(C.c_uint32))
        return {a: raw[a] for a, b in enumerate(self.cdl()) if b & DATA}

    def edges(self):
        """(from, to | 1 for Thumb, lr) for computed jumps and calls, bus addresses."""
        p = C.POINTER(C.c_uint32)()
        n = self.lib.rob_trace_edges(C.byref(p))
        return [(p[3 * i], p[3 * i + 1], p[3 * i + 2]) for i in range(n)]

    def ram_code(self):
        """{bus address: (opcode, thumb, changed later)} for code that ran from work RAM."""
        op, fl = C.POINTER(C.c_uint32)(), C.POINTER(C.c_uint8)()
        self.lib.rob_trace_ram(C.byref(op), C.byref(fl))
        flags = C.string_at(fl, 0x24000)
        return {(0x03000000 + i * 2 if i < 0x4000 else 0x02000000 + (i - 0x4000) * 2): (op[i], bool(f & 2), bool(f & 4)) for i, f in enumerate(flags) if f}

    def counting(self, on=True, clear=True):
        self.lib.rob_trace_counting(int(on), int(clear))

    def counts(self):
        n = len(self.rom) // 2
        raw = struct.unpack("<%dI" % n, C.string_at(self.lib.rob_trace_count(), n * 4))
        return {i * 2: c for i, c in enumerate(raw) if c}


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


def _pads(rng, n):
    out = []
    while len(out) < n:
        out += [rng.choice((0, 0, START, A, B, rng.randrange(1024)))] * rng.choice((1, 2, 5, 20))
    return out[:n]


def main():
    import random
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--check", action="store_true", help="do saved states replay exactly?")
    ap.add_argument("--compare", metavar="PLAIN_SO", nargs="?", const="", help="does tracing change anything? With a path: compare with that build too")
    ap.add_argument("--png")
    a = ap.parse_args()
    rng = random.Random(1)
    core = Core(a.rom, trace=a.trace)
    print("%s %s, %d KB, %s" % (core.title, core.code, len(core.rom) >> 10, "BIOS file" if core.bios else "built-in BIOS"))
    see = lambda c: zlib.crc32(c.ram_bytes() + c.area("vram") + c.area("palram") + c.area("oam") + bytes(c._rgb))
    if a.check:
        core.run(0)         # a state holds no picture buffer: before the first frame there is nothing to compare
        bad = n = 0
        for _ in range(a.frames // 300 or 1):
            s, pads, seen = core.save(), _pads(rng, 150), []
            for again in range(2):
                core.load(s)
                seen.append([(core.run(p), see(core))[1] for p in pads])
            n += 1
            bad += seen[0] != seen[1]
        print("%d replays from a state, %d differ" % (n, bad))
        return bad > 0
    if a.compare is not None:
        others = [("tracing", Core(a.rom, trace=True))] + ([("the hooks", Core(a.rom, lib=a.compare))] if a.compare else [])
        for n, p in enumerate(_pads(rng, a.frames)):
            core.run(p)
            for what, c in others:
                c.run(p)
                if see(c) != see(core):
                    print("%s change the game at frame %d" % (what, n))
                    return 1
        print("%d frames equal: %s change nothing" % (a.frames, " and ".join(o[0] for o in others)))
        return 0
    t = time.time()
    for p in _pads(rng, a.frames):
        core.run(p)
    dt = time.time() - t
    print("%d frames in %.2f s: %.0f frames a second; state %d bytes" % (a.frames, dt, a.frames / dt, len(core.save()[0])))
    if a.trace:
        cdl = core.cdl()
        print("instructions: ARM %d, Thumb %d; reads %d, DMA %d, BIOS %d; edges %d; RAM code %d halfwords (%d changed)" % tuple(
            [sum(1 for b in cdl if b & f) for f in (ARM, THUMB, DATA, DMA, BIOS)] + [len(core.edges()), len(core.ram_code()), sum(v[2] for v in core.ram_code().values())]))
    if a.png:
        core.png(a.png)


if __name__ == "__main__":
    sys.exit(main())
