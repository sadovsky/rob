#!/usr/bin/env python3
"""Drive a Master System or Game Gear game in Genesis Plus GX from Python:
frames, pads, memory, states, pictures and execution tracing.

    from gpgx import Core, pad
    sms = Core("game.sms")
    sms.run(pad("1"), 2)                 # two video frames with button 1 held
    sms.u8(0xC0A0)                       # RAM by bus address
    s = sms.save(); sms.load(s)
    sms = Core("game.gg", trace=True, video=True)
    sms.watch(0xC100, 0xC101, "w")       # log writes to RAM; "i"/"o" watch ports
    sms.run(0, 60)
    for e in sms.events(): print(e)
    sms.cdl()                            # per ROM byte: 1 code, 2 data, 4 indirect target
    sms.png("shot.png")

Pad values are bit sets: U=01 D=02 L=04 R=08, button 1=10, button 2=20,
S=40 (Pause on a Master System, Start on a Game Gear). `pad("2>")` builds one
from letters (^ v < > or U D L R for directions). There is no BIOS: a game
starts at $0000 as the hardware leaves it after the BIOS.

ROM addresses are bank:address (`03:8A2F`), 16 KB banks. A bank is written
with the slot it usually sits in: bank 0 at $0000, bank 1 at $4000, the rest
at $8000. Ranges and the choice of system come from the file name (.sms, .gg).

The core is built by build_core.sh.

    gpgx.py game.sms [--frames 3000] [--trace] [--check] [--png shot.png]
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

LIB = os.environ.get("SMS_CORE", os.path.expanduser("~/code/rob-data/tools/libretro/sms/sms_rob.so"))
U, D, L, R, B1, B2, S = (1 << i for i in range(7))
_LETTERS = {"U": U, "^": U, "D": D, "v": D, "L": L, "<": L, "R": R, ">": R, "1": B1, "2": B2, "S": S, "P": S}
VARS = {"genesis_plus_gx_region_detect": "auto", "genesis_plus_gx_overscan": "disabled",
        "genesis_plus_gx_gg_extra": "disabled", "genesis_plus_gx_frameskip": "disabled",
        "genesis_plus_gx_overclock": "100%", "genesis_plus_gx_no_sprite_limit": "disabled",
        "genesis_plus_gx_system_hw": "auto", "genesis_plus_gx_bios": "disabled",
        "genesis_plus_gx_ym2413": "auto", "genesis_plus_gx_left_border": "disabled"}
SYSTEMS = {0x01: "SG-1000", 0x02: "SG-1000 II", 0x10: "Mark III", 0x20: "Master System", 0x21: "Master System II",
           0x40: "Game Gear", 0x41: "Game Gear (Master System mode)"}
T_EXEC, T_READ, T_WRITE, T_IN, T_OUT = 1, 2, 4, 8, 16
KINDS = {"x": T_EXEC, "r": T_READ, "w": T_WRITE, "i": T_IN, "o": T_OUT}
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
    return "".join(n for n, bit in zip("UDLR12S", (U, D, L, R, B1, B2, S)) if v & bit) or "."


class _Event(C.Structure):
    _fields_ = [(n, C.c_uint32) for n in ("frame", "pc", "pcoff", "addr", "value")] + \
        [("type", C.c_uint8), ("pad", C.c_uint8 * 3)] + \
        [(n, C.c_uint16) for n in ("af", "bc", "de", "hl", "ix", "iy", "sp", "pad2")]


class Event:
    __slots__ = "frame pc pcoff addr value type af bc de hl ix iy sp".split()

    def __init__(self, e):
        for n in self.__slots__:
            setattr(self, n, getattr(e, n))
        if self.pcoff == NOREADER:
            self.pcoff = None

    @property
    def kind(self):
        return {v: k for k, v in KINDS.items()}[self.type]

    def __repr__(self):
        at = "ram:%04X" % self.pc if self.pcoff is None else "%02X:%04X" % (self.pcoff >> 14, self.pc)
        regs = "AF %04X BC %04X DE %04X HL %04X IX %04X IY %04X SP %04X" % (
            self.af, self.bc, self.de, self.hl, self.ix, self.iy, self.sp)
        if self.type == T_EXEC:
            return "f%d x %s  %s" % (self.frame, at, regs)
        return "f%d %s %04X = %02X  at %s  %s" % (self.frame, self.kind, self.addr, self.value, at, regs)


class Core:
    def __init__(self, rom_path, trace=False, video=False, variables=None, event_cap=1 << 18):
        if not os.path.exists(LIB):
            raise RuntimeError("no core at %s; run sms/build_core.sh" % LIB)
        # a private copy (the core and the tracer keep their state in globals), so several can live in one process
        self._tmp = tempfile.mkdtemp(prefix="rob-sms-")
        atexit.register(shutil.rmtree, self._tmp, True)
        mine = os.path.join(self._tmp, "core.so")
        shutil.copy(LIB, mine)
        self.lib = lib = C.CDLL(mine)
        shutil.rmtree(self._tmp, True)          # mapped already; nothing is left behind if the process is killed
        self.rom = open(rom_path, "rb").read()
        if len(self.rom) & 0x3FFF == 512:       # copier header
            self.rom = self.rom[512:]
        self.frame = 0
        lib.rob_var.argtypes = [C.c_char_p, C.c_char_p]
        for k, v in dict(VARS, **(variables or {})).items():
            lib.rob_var(k.encode(), v.encode())
        self._rombuf = C.create_string_buffer(self.rom, len(self.rom))
        lib.rob_open.argtypes = [C.c_char_p, C.c_void_p, C.c_uint32, C.c_char_p]
        ext = ".gg" if rom_path.lower().endswith(".gg") else ".sms"
        hw = lib.rob_open(("game" + ext).encode(), self._rombuf, len(self.rom), b"/nonexistent")
        if not hw:
            raise RuntimeError("the core would not load %s" % rom_path)
        self.system = SYSTEMS.get(hw, "$%02X" % hw)
        lib.rob_run.argtypes = [C.c_uint32] * 3
        lib.rob_picture.restype = C.c_void_p
        lib.rob_area.restype = C.c_void_p
        for n in ("rob_trace_cdl", "rob_trace_reader", "rob_trace_slots", "rob_trace_count"):
            getattr(lib, n).restype = C.c_void_p
        lib.rob_trace_covered.restype = lib.rob_trace_edges.restype = lib.rob_trace_events.restype = C.c_uint32
        lib.rob_state_load.argtypes = [C.c_char_p, C.c_uint32]
        lib.rob_state_max.restype = lib.rob_state_save.restype = C.c_uint32
        self._buf = C.create_string_buffer(lib.rob_state_max())
        lib.rob_video(int(video))
        self.ram = (C.c_uint8 * 0x2000).from_address(lib.rob_area(0))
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
        self.lib.retro_reset()
        self._broke()

    def _broke(self):
        if self.tracing:
            self.lib.rob_trace_break()

    def save(self):
        """A state: everything the game can see, save RAM included, and the frame number."""
        n = self.lib.rob_state_save(self._buf)
        return (C.string_at(self._buf, n), self.frame)

    def load(self, state):
        if not self.lib.rob_state_load(state[0], len(state[0])):
            raise RuntimeError("the core could not load a state")
        self.frame = state[1]
        self.lib.rob_set_frame(self.frame)

    def save_file(self, path):
        data, frame = self.save()
        with open(path, "wb") as f:
            f.write(struct.pack("<4sII", b"RBMS", frame, len(data)) + data)

    def load_file(self, path):
        data = open(path, "rb").read()
        magic, frame, size = struct.unpack_from("<4sII", data)
        if magic != b"RBMS" or size != len(data) - 12:
            raise RuntimeError("%s is not a state of this core" % path)
        self.load((data[12:], frame))

    # ---- memory --------------------------------------------------------
    def u8(self, addr):
        return self.ram[addr & 0x1FFF]

    def u16(self, addr):
        return self.ram[addr & 0x1FFF] | self.ram[addr + 1 & 0x1FFF] << 8

    def read(self, addr, n):
        """RAM ($C000-$FFFF), or the start of the ROM as the file has it below that."""
        if addr < 0xC000:
            return self.rom[addr:addr + n]
        return bytes(self.ram[addr + i & 0x1FFF] for i in range(n))

    def write(self, addr, data):
        if isinstance(data, int):
            data = bytes([data])
        for i, b in enumerate(data):
            self.ram[addr + i & 0x1FFF] = b

    def ram_bytes(self):
        return C.string_at(self.ram, 0x2000)

    def area(self, name):
        """vram (16 KB), cram, vdpreg, sram (32 KB) as the core keeps them."""
        which, size = {"ram": (0, 0x2000), "vram": (1, 0x4000), "cram": (2, 0x80), "vdpreg": (3, 0x20),
                       "sram": (4, 0x8000)}[name]
        return C.string_at(self.lib.rob_area(which), size)

    # ---- pictures ------------------------------------------------------
    def rgb(self):
        """(width, height, RGB bytes) of the last frame; needs video=True."""
        w, h, bpp = C.c_uint(), C.c_uint(), C.c_uint()
        p = self.lib.rob_picture(C.byref(w), C.byref(h), C.byref(bpp))
        w, h, bpp = w.value, h.value, bpp.value
        if not w:
            raise RuntimeError("no picture: create the Core with video=True and run a frame")
        data = C.string_at(p, w * h * bpp)
        out = bytearray(w * h * 3)
        if bpp == 2:
            for i, v in enumerate(struct.unpack("<%dH" % (w * h), data)):
                out[i * 3] = (v >> 11) * 255 // 31
                out[i * 3 + 1] = (v >> 5 & 63) * 255 // 63
                out[i * 3 + 2] = (v & 31) * 255 // 31
        else:
            out[0::3], out[1::3], out[2::3] = data[2::4], data[1::4], data[0::4]
        return w, h, bytes(out)

    def png(self, path, scale=1):
        w, h, rgb = self.rgb()
        write_png(path, w, h, rgb, scale)

    # ---- tracing ---------------------------------------------------------
    def watch(self, lo, hi=None, kinds="rw"):
        """Log accesses to [lo, hi]: kinds from r, w, x (execution), i, o (ports)."""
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
        """(from, to, kind): kind 1 indirect jump, 2 direct jump or call into another slot."""
        p = C.POINTER(C.c_uint32)()
        n = self.lib.rob_trace_edges(C.byref(p))
        return [(p[3 * i], p[3 * i + 1], p[3 * i + 2]) for i in range(n)]

    def slots(self):
        """{bank: (uses at $0000, at $4000, at $8000)}"""
        n = len(self.rom) + 0x3FFF >> 14
        raw = struct.unpack("<%dI" % (n * 4), C.string_at(self.lib.rob_trace_slots(), n * 16))
        return {b: raw[b * 4:b * 4 + 3] for b in range(n)}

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
            pads = [rng.randrange(64) if rng.random() < .9 else S for _ in range(150)]
            seen = []
            for again in range(2):
                core.load(s)
                rams = []
                for p in pads:
                    core.run(p)
                    rams.append(zlib.crc32(core.ram_bytes() + core.area("vram") + core.area("sram")))
                seen.append(rams)
            bad += seen[0] != seen[1]
        print("%d replays from a state, %d differ" % (a.frames // 300 or 1, bad))
        return 1 if bad else 0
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
