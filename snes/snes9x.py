#!/usr/bin/env python3
"""SNES core for rob: the Snes9x libretro core with a tracer (trace.cpp, built by build_core.sh).

    core = Core("game.sfc", trace=True); core.run("B>", 10); core.word(0x7E0AF6); s = core.save(); core.load(s)

Buttons: B Y A X, L R shoulders, s = Select, S = Start, ^ v < > (or U D).

    snes9x.py game.sfc --frames N [--trace] [--png out.png]   # speed, and what a trace holds
    snes9x.py game.sfc --check                                # do saved states replay exactly?
    snes9x.py game.sfc --compare [PLAIN_SO]                   # does tracing (and do the hooks) leave the game alone?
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import retro  # noqa: E402

LIB = os.environ.get("ROB_SNES_CORE", os.path.expanduser("~/code/rob-data/tools/libretro/snes/snes9x_rob_libretro.so"))
KEYS = {"B": 0x8000, "Y": 0x4000, "s": 0x2000, "S": 0x1000, "^": 0x0800, "v": 0x0400, "<": 0x0200, ">": 0x0100,
        "A": 0x0080, "X": 0x0040, "L": 0x0020, "R": 0x0010, "U": 0x0800, "D": 0x0400}
CODE, DATA, JUMP, SUB, X8, M8 = 1, 2, 4, 8, 16, 32                       # cdl[], as in Mesen's code/data log
OPCODE, EMU, DMA, HDMA, SPC, PTR, TARGET, WORD = (1 << i for i in range(8))   # ext[]
MXVAR, DBVAR, DVAR = 1, 2, 4                                             # var[]
RAMOP, RAMARG, RAMX8, RAMM8, RAMVAR = 1, 2, 16, 32, 128
K_JMP, K_CALL, K_RTS, K_RTL, K_INT = 1, 2, 3, 4, 5
T_EXEC, T_READ, T_WRITE = 1, 2, 4
KINDS = {"x": T_EXEC, "r": T_READ, "w": T_WRITE}
NONE, R_INT, R_HDMA = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
MEMORY_VRAM = 3


def pad(s):
    if isinstance(s, int):
        return s
    v = 0
    for ch in s:
        if ch not in KEYS:
            raise ValueError("unknown button %r in %r" % (ch, s))
        v |= KEYS[ch]
    return v


class _Event(C.Structure):
    _fields_ = [("frame", C.c_uint32), ("pc", C.c_uint32), ("addr", C.c_uint32), ("value", C.c_uint32), ("type", C.c_uint8),
                ("size", C.c_uint8), ("p", C.c_uint8), ("db", C.c_uint8), ("a", C.c_uint16), ("x", C.c_uint16), ("y", C.c_uint16),
                ("s", C.c_uint16), ("d", C.c_uint16), ("e", C.c_uint16)]


class Event:
    """One logged access, with the registers before the instruction's effect. A read's value is not known when
    it is logged (0); the next instruction's registers show it."""

    def __init__(self, e):
        for n, _ in _Event._fields_:
            setattr(self, n, getattr(e, n))

    def __repr__(self):
        val = " = %0*X" % (self.size * 2, self.value & (1 << self.size * 8) - 1) if self.type != T_READ else ""
        return "f%d %06X %s%d %06X%s  A=%04X X=%04X Y=%04X S=%04X D=%04X DB=%02X P=%02X%s" % (
            self.frame, self.pc, {1: "x", 2: "r", 4: "w"}[self.type], self.size * 8, self.addr, val,
            self.a, self.x, self.y, self.s, self.d, self.db, self.p, " E" if self.e else "")


class Core(retro.Core):
    def __init__(self, rom_path, trace=False, video=False, event_cap=1 << 18, lib=None):
        path = lib or LIB
        if not os.path.exists(path):
            raise RuntimeError("no core at %s; run snes/build_core.sh" % path)
        # a private copy: the core and the tracer keep their state in globals
        tmp = tempfile.mkdtemp(prefix="rob-snes-")
        atexit.register(shutil.rmtree, tmp, True)
        shutil.copy(path, os.path.join(tmp, "core.so"))
        sys.stdout.flush()
        keep = os.dup(1)                   # the core prints the name of its memory map while it loads
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        try:
            retro.Core.__init__(self, os.path.join(tmp, "core.so"), rom_path)
        finally:
            C.CDLL(None).fflush(None)
            os.dup2(keep, 1)
            os.close(keep)
            os.close(null)
        shutil.rmtree(tmp, True)
        self.frame = 0
        self.trace = trace
        self.lost = 0
        self.shot = None
        if video:
            self.video = self._keep
        else:
            self.av_enable = 2             # no picture wanted: the core skips drawing, the game runs the same
        lb = self.lib
        if trace:
            if not hasattr(lb, "rob_trace_init"):
                raise RuntimeError("%s has no tracer; run snes/build_core.sh" % path)
            for n in ("rob_trace_cdl", "rob_trace_ext", "rob_trace_var", "rob_trace_db", "rob_trace_dp", "rob_trace_reader",
                      "rob_trace_count", "rob_trace_rom"):
                getattr(lb, n).restype = C.c_void_p
            for n in ("rob_trace_edges", "rob_trace_dmas", "rob_trace_events", "rob_trace_covered", "rob_trace_covered_data", "rob_trace_init"):
                getattr(lb, n).restype = C.c_uint32
            lb.rob_trace_offset.restype = C.c_int32
            self.romsize = lb.rob_trace_init(C.c_uint32(event_cap))
            self.rom = C.string_at(lb.rob_trace_rom(), self.romsize)        # the image as the core holds it
        else:
            data = self._rom[512:] if len(self._rom) % 0x8000 == 512 else self._rom
            self.rom, self.romsize = data, len(data)

    def _keep(self, data, width, height, pitch):
        self.shot = (data, width, height, pitch)

    # ---- running -------------------------------------------------------
    def run(self, pad_value=0, frames=1):
        """Hold these buttons and run this many video frames."""
        self.pad = pad(pad_value)
        lb = self.lib
        for _ in range(frames):
            if self.trace:
                lb.rob_trace_frame(C.c_uint32(self.frame))
                lb.rob_trace_on(1)
            lb.retro_run()
            if self.trace:
                lb.rob_trace_on(0)
            self.frame += 1
        self.frames = self.frame

    def reset(self):
        """The Reset button."""
        self.lib.retro_reset()
        if self.trace:
            self.lib.rob_trace_break()

    def save(self):
        """A state: (bytes, frame)."""
        return (retro.Core.save(self)[0].raw, self.frame)

    def load(self, state):
        if not self.lib.retro_unserialize(state[0], len(state[0])):
            raise RuntimeError("the core could not load a state")
        self.frame = self.frames = state[1]
        if self.trace:
            self.lib.rob_trace_break()

    def save_file(self, path):
        data, frame = self.save()
        with open(path, "wb") as f:
            f.write(struct.pack("<4sI", b"RBSN", frame) + zlib.compress(data, 1))

    def load_file(self, path):
        data = open(path, "rb").read()
        magic, frame = struct.unpack_from("<4sI", data)
        if magic != b"RBSN":
            raise RuntimeError("%s is not a state of this core" % path)
        self.load((zlib.decompress(data[8:]), frame))

    # ---- memory: work RAM by bus address (mirrors folded), ROM by bus address when tracing ----------
    @staticmethod
    def ram_index(addr):
        """Offset into work RAM of a bus address, or None."""
        bank, a = addr >> 16 & 0xFF, addr & 0xFFFF
        if bank in (0x7E, 0x7F):
            return (bank & 1) << 16 | a
        if a < 0x2000 and (bank & 0x7F) < 0x40:
            return a
        return None

    def u8(self, addr):
        i = self.ram_index(addr)
        if i is not None:
            return self.ram[i]
        if self.trace:
            o = self.lib.rob_trace_offset(C.c_uint32(addr))
            if o >= 0:
                return self.rom[o]
        raise ValueError("%06X is neither work RAM nor ROM" % addr)

    def read(self, addr, n=1):
        return bytes(self.u8(addr + i) for i in range(n))

    def byte(self, addr):
        return self.u8(addr)

    def word(self, addr):
        return self.u8(addr) | self.u8(addr + 1) << 8

    def write(self, addr, data):
        for i, b in enumerate(bytes([data]) if isinstance(data, int) else data):
            k = self.ram_index(addr + i)
            if k is None:
                raise ValueError("%06X is not work RAM" % (addr + i))
            self.ram[k] = b

    def ram_bytes(self):
        """Work RAM, $7E0000-$7FFFFF."""
        return bytes(self.ram)

    def area(self, ident):
        """A libretro memory area: retro.MEMORY_SAVE_RAM, MEMORY_VRAM."""
        n = self.lib.retro_get_memory_size(ident)
        p = self.lib.retro_get_memory_data(ident)
        return C.string_at(p, n) if p and n else b""

    def regs(self):
        """PC (24 bits), A, X, Y, S, D, DB, P, E."""
        r = (C.c_uint32 * 9)()
        self.lib.rob_trace_regs(r)
        return dict(zip(("pc", "a", "x", "y", "s", "d", "db", "p", "e"), r))

    # ---- pictures ------------------------------------------------------
    def rgb(self):
        """(width, height, RGB bytes) of the last frame; needs video=True."""
        if not self.shot:
            return 256, 224, bytes(256 * 224 * 3)
        data, w, h, pitch = self.shot
        out = bytearray(w * h * 3)
        if self.pixel_format == 1:          # XRGB8888
            for y in range(h):
                row = data[y * pitch:y * pitch + w * 4]
                out[y * w * 3:(y + 1) * w * 3:3], out[y * w * 3 + 1:(y + 1) * w * 3:3], out[y * w * 3 + 2:(y + 1) * w * 3:3] = row[2::4], row[1::4], row[0::4]
        else:                               # RGB565, or 0RGB1555
            five = self.pixel_format == 0
            for y in range(h):
                px = struct.unpack_from("<%dH" % w, data, y * pitch)
                o = y * w * 3
                for x, v in enumerate(px):
                    if five:
                        r, g, b = v >> 10 & 31, (v >> 5 & 31) << 1, v & 31
                    else:
                        r, g, b = v >> 11, v >> 5 & 63, v & 31
                    out[o + x * 3] = r << 3 | r >> 2
                    out[o + x * 3 + 1] = g << 2 | g >> 4
                    out[o + x * 3 + 2] = b << 3 | b >> 2
        return w, h, bytes(out)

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
        """Instructions in the ROM that have run so far."""
        return self.lib.rob_trace_covered()

    def covered_data(self):
        """ROM bytes that have been read as data so far."""
        return self.lib.rob_trace_covered_data()

    def counting(self, on, clear=True):
        self.lib.rob_trace_counting(int(on), int(clear))

    def counts(self):
        """{ROM offset: times the instruction there ran} since counting(True)."""
        raw = C.cast(self.lib.rob_trace_count(), C.POINTER(C.c_uint32))
        return {o: raw[o] for o, b in enumerate(self.arrays()["ext"]) if b & OPCODE and raw[o]}

    def arrays(self):
        """The per-byte arrays of the tracer as bytes: cdl, ext, var, db (1 byte each), dp (2), reader (4)."""
        n, lb = self.romsize, self.lib
        return {"cdl": C.string_at(lb.rob_trace_cdl(), n), "ext": C.string_at(lb.rob_trace_ext(), n),
                "var": C.string_at(lb.rob_trace_var(), n), "db": C.string_at(lb.rob_trace_db(), n),
                "dp": C.string_at(lb.rob_trace_dp(), n * 2), "reader": C.string_at(lb.rob_trace_reader(), n * 4)}

    def edges(self):
        """[(from, to, kind)]: computed jumps and calls, returns to no call, interrupt entries (from = NONE)."""
        p = C.POINTER(C.c_uint32)()
        n = self.lib.rob_trace_edges(C.byref(p))
        return [(p[i * 3], p[i * 3 + 1], p[i * 3 + 2]) for i in range(n)]

    def dmas(self):
        """[(source bus address, bytes, B-bus register, step, instruction)] for transfers out of the ROM."""
        p = C.POINTER(C.c_uint32)()
        n = self.lib.rob_trace_dmas(C.byref(p))
        return [(p[i * 4], p[i * 4 + 1], p[i * 4 + 2] & 0xFF, (p[i * 4 + 2] >> 8 & 0xFF ^ 0x80) - 0x80, p[i * 4 + 3]) for i in range(n)]

    def ram_code(self):
        """{work RAM bus address: (byte, flags)} for code that ran from RAM."""
        op, fl = C.c_void_p(), C.c_void_p()
        self.lib.rob_trace_ram(C.byref(op), C.byref(fl))
        ops, fls = C.string_at(op, 0x20000), C.string_at(fl, 0x20000)
        return {0x7E0000 + i: (ops[i], f) for i, f in enumerate(fls) if f}

    def totals(self):
        """(instructions executed, of them in banks below $80, of them outside ROM and work RAM)"""
        t = (C.c_uint32 * 3)()
        self.lib.rob_trace_totals(t)
        return tuple(t)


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
        out += [rng.choice((0, 0, KEYS["S"], KEYS["A"], KEYS["B"], rng.randrange(0x10000) & 0xFFF0))] * rng.choice((1, 2, 5, 20))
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
    core = Core(a.rom, trace=a.trace, video=True)

    def see(c):
        return zlib.crc32(c.ram_bytes() + c.area(MEMORY_VRAM) + c.area(retro.MEMORY_SAVE_RAM)), zlib.crc32(c.shot[0]) if c.shot else None
    if a.check:
        core.run(0)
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
        others = [("tracing", Core(a.rom, trace=True, video=True)), ("drawing no picture", Core(a.rom, trace=True))] + \
            ([("the hooks", Core(a.rom, video=True, lib=a.compare))] if a.compare else [])
        for n, p in enumerate(_pads(rng, a.frames)):
            core.run(p)
            for what, c in others:
                c.run(p)
                if see(c)[0] != see(core)[0] or (c.shot and see(c)[1] != see(core)[1]):
                    print("%s change the game at frame %d" % (what, n))
                    return 1
        print("%d frames equal (work RAM, video RAM, save RAM, picture): %s change nothing" % (a.frames, ", ".join(o[0] for o in others)))
        return 0
    t = time.time()
    for p in _pads(rng, a.frames):
        core.run(p)
    dt = time.time() - t
    print("%d frames in %.2f s: %.0f frames a second; state %d bytes" % (a.frames, dt, a.frames / dt, core.state_size))
    if a.trace:
        ar = core.arrays()
        ram = core.ram_code()
        tot = core.totals()
        print("instructions %d (%d in emulation mode, %d with changing widths); bytes read %d, DMA %d, HDMA %d, to the sound CPU %d; "
              "code pointers %d; edges %d; DMA transfers %d; code in RAM %d bytes; %d executed, %d%% in banks below $80" % (
                  sum(1 for b in ar["ext"] if b & OPCODE), sum(1 for b in ar["ext"] if b & OPCODE and b & EMU),
                  sum(1 for b in ar["var"] if b & MXVAR), sum(1 for b in ar["cdl"] if b & DATA),
                  sum(1 for b in ar["ext"] if b & DMA), sum(1 for b in ar["ext"] if b & HDMA), sum(1 for b in ar["ext"] if b & SPC),
                  sum(1 for b in ar["ext"] if b & PTR), len(core.edges()), len(core.dmas()), len(ram), tot[0], 100 * tot[1] // max(1, tot[0])))
    if a.png:
        core.png(a.png)


if __name__ == "__main__":
    sys.exit(main())
