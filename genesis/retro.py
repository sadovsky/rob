#!/usr/bin/env python3
"""Drive a Genesis / Mega Drive game in the Genesis Plus GX libretro core from
Python: frames, pad, memory, states, pictures, and (with the hooked build)
execution tracing.

    from retro import Core, pad
    md = Core("game.md")                 # plain core: fast, for searches
    md.run(pad("S"), 2)                  # two video frames with Start held
    md.u16(0xFFF600)                     # work RAM, big-endian, by bus address
    s = md.save(); md.load(s)
    md.png("shot.png")

    md = Core("game.md", trace=True)     # hooked core: slower, sees everything
    md.watch(0xFFC100, 0xFFC101, "w")    # log writes to a RAM word
    md.run(0, 60)
    for e in md.events(): print(e)       # frame, pc, type, addr, width, value
    md.cdl()                             # per ROM byte: 1 code, 2 data, 4 indirect target,
                                         #   8 read by the Z80, 16 run by the Z80 (z80=True)

    md = Core("game.md", trace=True, z80=True)      # and what the Z80 runs, reads and writes
    md.z80_images()                      # one entry per program that ran in Z80 RAM
    md.chip_log("song.chip")             # every write to the YM2612 and the PSG from here on (chiplog.py)

Pad values are bit sets: U=01 D=02 L=04 R=08 B=10 C=20 A=40 S(tart)=80, then
X=100 Y=200 Z=400 M(ode)=800. `pad("A>")` builds one from letters (^ v < > or
U D L R for directions).

A game that copies itself to work RAM and runs there: Core("game.md", trace=True,
ram_code="FF0000-FFBFFF=010000") logs what happens in that RAM at its place in the
ROM. Without it such code is only counted: see ram_report().

The cores are built by build_core.sh. Both are the same emulator; the hooked
one calls trace.c for every instruction and memory access.

    retro.py game.md [--frames 3000] [--trace]      # speed check
    retro.py --test                                 # the tracer on made-up accesses, no core needed
"""
import argparse
import ctypes as C
import atexit
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.environ.get("GENESIS_CORE_DIR", os.path.expanduser("~/code/rob-data/tools/libretro/genesis"))
PLAIN, HOOKED = "genesis_plus_gx_libretro.so", "genesis_plus_gx_hook_libretro.so"

U, D, L, R, B, CC, A, S, X, Y, Z, M = (1 << i for i in range(12))
_LETTERS = {"U": U, "^": U, "D": D, "v": D, "L": L, "<": L, "R": R, ">": R,
            "A": A, "B": B, "C": CC, "S": S, "X": X, "Y": Y, "Z": Z, "M": M}
# libretro joypad id -> our bit (Genesis Plus GX: Y=A, B=B, A=C, L/X/R = X/Y/Z, Select=Mode)
_RETRO = {0: B, 1: A, 2: M, 3: S, 4: U, 5: D, 6: L, 7: R, 8: CC, 9: Y, 10: X, 11: Z}
VARS = {b"genesis_plus_gx_region_detect": b"auto", b"genesis_plus_gx_addr_error": b"enabled",
        b"genesis_plus_gx_force_dtack": b"enabled", b"genesis_plus_gx_overscan": b"disabled",
        b"genesis_plus_gx_render": b"single field", b"genesis_plus_gx_frameskip": b"disabled",
        b"genesis_plus_gx_overclock": b"100%", b"genesis_plus_gx_no_sprite_limit": b"disabled"}
# for the cores of build_bizhawk_core.sh: BizHawk's default sound chip. The game's waits on the chip are part
# of the CPU timing, and left unset the libretro front end leaves the chip in a mode of its own.
VARS_BIZHAWK = {b"genesis_plus_gx_ym2612": b"mame (ym2612)"}
# Without these settings the core puts out nothing but zeros, and that is how these tools run. Core(variables=LOUD)
# gives real samples to the caller's callback, for comparing; nothing here ever plays them.
LOUD = {b"genesis_plus_gx_%s_channel_%d_volume" % (k, i): b"100" for k, n in ((b"md", 6), (b"psg", 4)) for i in range(n)}
LOUD.update({b"genesis_plus_gx_fm_preamp": b"100", b"genesis_plus_gx_psg_preamp": b"150", b"genesis_plus_gx_audio_filter": b"disabled"})
T_EXEC, T_READ, T_WRITE = 1, 2, 4
CODE, DATA, TARGET, ZREAD, ZEXEC = 1, 2, 4, 8, 16
Z_EXEC, Z_READ, Z_WRITE, Z_INT, Z_CHANGED = 1, 2, 4, 8, 16         # flags of Z80 RAM, see z80_images()


def pad(buttons):
    """Pad value for a string of button letters, e.g. pad("A>")."""
    v = 0
    for ch in buttons:
        if ch not in " .":
            v |= _LETTERS[ch]
    return v


def pad_name(v):
    return "".join(n for n, bit in zip("UDLRBCASXYZM", (U, D, L, R, B, CC, A, S, X, Y, Z, M)) if v & bit) or "."


class _GameInfo(C.Structure):
    _fields_ = [("path", C.c_char_p), ("data", C.c_void_p), ("size", C.c_size_t), ("meta", C.c_char_p)]


class _Variable(C.Structure):
    _fields_ = [("key", C.c_char_p), ("value", C.c_char_p)]


class _Event(C.Structure):
    _fields_ = [("frame", C.c_uint32), ("pc", C.c_uint32), ("addr", C.c_uint32), ("value", C.c_uint32),
                ("type", C.c_uint8), ("width", C.c_uint8), ("pad", C.c_uint8 * 2), ("regs", C.c_uint32 * 16)]


class Event:
    __slots__ = "frame pc addr value type width regs".split()

    def __init__(self, e):
        self.frame, self.pc, self.addr, self.value = e.frame, e.pc, e.addr, e.value
        self.type, self.width = {1: "x", 2: "r", 4: "w"}[e.type], e.width
        self.regs = tuple(e.regs) if e.type == T_EXEC else None

    def __repr__(self):
        if self.type == "x":
            return "f%d x %06X  D %s  A %s" % (self.frame, self.pc, " ".join("%08X" % r for r in self.regs[:8]),
                                               " ".join("%08X" % r for r in self.regs[8:]))
        return "f%d %s %06X.%d = %0*X  pc %06X" % (self.frame, self.type, self.addr, self.width,
                                                   self.width * 2, self.value, self.pc)


def _tracer():
    """Compile trace.c once per version of the source and return the library."""
    src = os.path.join(HERE, "trace.c")
    tag = hashlib.sha1(open(src, "rb").read()).hexdigest()[:12]
    cache = os.path.join(os.path.expanduser("~/.cache/rob"), "genesis-trace-%s.so" % tag)
    if not os.path.exists(cache):
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        subprocess.check_call(["cc", "-O2", "-shared", "-fPIC", "-o", cache + ".tmp", src])
        os.replace(cache + ".tmp", cache)
    return cache


RAM_LOUD = 64           # so many different instructions in RAM are more than a small loop or an interrupt jump


def ram_windows(text):
    """"FF0000-FFBFFF=010000,..." as [(first, last, place in the ROM)]."""
    out = []
    for part in text.split(",") if text else ():
        try:
            span, at = part.split("=")
            lo, hi = (int(x, 16) for x in span.split("-"))
            out.append((lo, hi, int(at, 16)))
        except ValueError:
            raise ValueError("a RAM window is written FF0000-FFBFFF=010000, not %r" % part)
    return out


def find_copy(rom, ram, ran):
    """Where in the ROM the code at the RAM offsets `ran` was copied from, as an option text, or None. The
    offset between the two that most of 200 places agree on; then as far as the blocks are mostly equal."""
    votes = {}
    for a in ran[::max(len(ran) // 200, 1)]:
        piece = bytes(ram[a:a + 16])
        at = rom.find(piece) if len(set(piece)) > 4 else -1
        if at >= 0 and rom.find(piece, at + 1) < 0:
            votes[at - a] = votes.get(at - a, 0) + 1
    if not votes:
        return None
    shift = max(votes, key=votes.get)
    if votes[shift] < 4:
        return None

    def equal(block):
        a = block * 256
        return 0 <= a < 0x10000 and 0 <= a + shift and a + shift + 256 <= len(rom) and \
            len(set(rom[a + shift:a + shift + 256])) > 4 and sum(ram[a + i] == rom[a + shift + i] for i in range(256)) >= 128
    good = [a // 256 for a in ran if equal(a // 256)]
    if not good:
        return None
    lo, hi = min(good), max(good)
    while equal(lo - 1):
        lo -= 1
    while equal(hi + 1):
        hi += 1
    return "FF%04X-FF%04X=%06X" % (lo * 256, hi * 256 + 255, lo * 256 + shift)


class Core:
    def __init__(self, rom_path, trace=False, video=False, core=None, variables=None, event_cap=1 << 20, pad6=False,
                 region=None, z80=False, ram_code=None):
        """z80: trace the Z80 as well (needs a hooked core with the Z80 hooks).
        ram_code: "FF0000-FFBFFF=010000": that RAM holds a copy of the ROM from there on, log it as ROM.
        region: None (from the header), "ntsc-u", "ntsc-j" or "pal" (the console the game is put in)."""
        path = core or os.path.join(CORE_DIR, HOOKED if trace else PLAIN)
        if not os.path.exists(path):
            raise RuntimeError("no core at %s; run genesis/build_core.sh" % path)
        # a private copy, so several Cores can live in one process
        self._tmp = tempfile.mkdtemp(prefix="rob-md-")
        atexit.register(shutil.rmtree, self._tmp, True)
        mine = os.path.join(self._tmp, os.path.basename(path))
        # a real copy: the loader treats a hard link (same inode) as the library it already has
        shutil.copy(path, mine)
        self.lib = lib = C.CDLL(mine)
        self.hooked = trace                                 # only the hooked core has registers, a trace and a chip log
        self.pad_value = 0
        self.pad2_value = 0
        self.frame = 0
        self.want_video = video
        self.picture = None
        self.fmt = 0
        self._keep = []
        self._dir = C.c_char_p(self._tmp.encode())
        vars_ = dict(VARS)
        if os.path.basename(os.path.dirname(os.path.abspath(path))) in ("genesis-bizhawk", "genesis-bizhawk-sound"):
            vars_.update(VARS_BIZHAWK)
        if region:
            vars_[b"genesis_plus_gx_region_detect"] = region.encode()
        vars_.update(variables or {})

        ENV = C.CFUNCTYPE(C.c_bool, C.c_uint, C.c_void_p)
        VID = C.CFUNCTYPE(None, C.c_void_p, C.c_uint, C.c_uint, C.c_size_t)
        AUD = C.CFUNCTYPE(None, C.c_int16, C.c_int16)
        AUDB = C.CFUNCTYPE(C.c_size_t, C.c_void_p, C.c_size_t)
        POLL = C.CFUNCTYPE(None)
        STATE = C.CFUNCTYPE(C.c_int16, C.c_uint, C.c_uint, C.c_uint, C.c_uint)

        def env(cmd, data):
            cmd &= 0xFFFF
            if cmd == 10:                                   # SET_PIXEL_FORMAT
                self.fmt = C.cast(data, C.POINTER(C.c_int))[0]
                return True
            if cmd in (9, 31):                              # system / save directory
                C.cast(data, C.POINTER(C.c_char_p))[0] = self._dir
                return True
            if cmd == 15:                                   # GET_VARIABLE
                v = C.cast(data, C.POINTER(_Variable))
                val = vars_.get(v[0].key)
                if val is None:
                    return False
                buf = C.create_string_buffer(val)
                self._keep.append(buf)
                v[0].value = C.cast(buf, C.c_char_p)
                return True
            if cmd == 17:                                   # GET_VARIABLE_UPDATE
                C.cast(data, C.POINTER(C.c_bool))[0] = False
                return True
            if cmd == 51:                                   # GET_INPUT_BITMASKS
                return True
            if cmd == 27:                                   # GET_LOG_INTERFACE: swallow the core's chatter
                C.cast(data, C.POINTER(C.c_void_p))[0] = C.cast(self._log, C.c_void_p)
                return True
            return False

        def vid(data, w, h, pitch):
            if self.want_video and data:
                self.picture = (C.string_at(data, pitch * h), w, h, pitch)

        def state(port, dev, idx, ident):
            if dev & 0xFF != 1 or port > 1:
                return 0
            v = self.pad2_value if port else self.pad_value
            if ident == 256:
                return sum(1 << k for k, bit in _RETRO.items() if v & bit)
            return 1 if v & _RETRO.get(ident, 0) else 0

        self._log = C.CFUNCTYPE(None, C.c_int, C.c_char_p)(lambda level, fmt: None)
        self._cbs = (ENV(env), VID(vid), AUD(lambda *a: None), AUDB(lambda data, frames: frames),
                     POLL(lambda: None), STATE(state))
        lib.retro_set_environment(self._cbs[0])
        lib.retro_set_video_refresh(self._cbs[1])
        lib.retro_set_audio_sample(self._cbs[2])
        lib.retro_set_audio_sample_batch(self._cbs[3])
        lib.retro_set_input_poll(self._cbs[4])
        lib.retro_set_input_state(self._cbs[5])
        lib.retro_init()
        self.rom = open(rom_path, "rb").read()
        self._rombuf = C.create_string_buffer(self.rom, len(self.rom))
        info = _GameInfo(rom_path.encode(), C.cast(self._rombuf, C.c_void_p), len(self.rom), None)
        lib.retro_load_game.argtypes = [C.POINTER(_GameInfo)]
        lib.retro_load_game.restype = C.c_bool
        if not lib.retro_load_game(C.byref(info)):
            raise RuntimeError("the core would not load %s" % rom_path)
        # a 3-button pad unless asked: the default device answers as a 6-button one
        dev = 513 if pad6 else 257                          # RETRO_DEVICE_MDPAD_6B / _3B
        lib.retro_set_controller_port_device(0, dev)
        lib.retro_set_controller_port_device(1, dev)
        lib.retro_serialize_size.restype = C.c_size_t
        lib.retro_serialize.argtypes = [C.c_void_p, C.c_size_t]
        lib.retro_serialize.restype = C.c_bool
        lib.retro_unserialize.argtypes = [C.c_void_p, C.c_size_t]
        lib.retro_unserialize.restype = C.c_bool
        lib.retro_get_memory_data.restype = C.c_void_p
        lib.retro_get_memory_size.restype = C.c_size_t
        self.state_size = lib.retro_serialize_size()
        # work RAM as the core keeps it: 16-bit words in host order, so the
        # byte at bus address a is ram[a ^ 1]
        self.ram = (C.c_uint8 * 0x10000).from_address(lib.retro_get_memory_data(2))
        self.tracing = bool(trace)
        self.z80 = bool(trace and z80)
        if trace:
            # the tracer keeps its state in globals: a private copy per Core, like the core itself
            tmine = os.path.join(self._tmp, "trace.so")
            shutil.copy(_tracer(), tmine)
            self.tr = tr = C.CDLL(tmine)
            lib.rob_ptr.restype = C.c_void_p
            lib.rob_ptr.argtypes = [C.c_int]
            lib.rob_m68k_regs.argtypes = [C.POINTER(C.c_uint32)]
            tr.rob_trace_init.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32]
            tr.rob_trace_init(C.cast(self._rombuf, C.c_void_p), len(self.rom),
                              C.cast(lib.rob_m68k_regs, C.c_void_p), event_cap)
            tr.rob_trace_ram.argtypes = [C.c_void_p]
            tr.rob_trace_ram(C.addressof(self.ram))
            tr.rob_trace_map.argtypes = [C.c_uint32] * 3
            tr.rob_trace_ramrun.restype = C.c_void_p
            for lo, hi, at in ram_windows(ram_code):
                if tr.rob_trace_map(lo, hi, at) < 0:
                    raise ValueError("RAM window %06X-%06X=%06X: not work RAM, longer than the ROM, or more than 8" % (lo, hi, at))
            tr.rob_trace_cdl.restype = C.c_void_p
            tr.rob_trace_reader.restype = C.c_void_p
            tr.rob_trace_reader2.restype = C.c_void_p
            tr.rob_trace_z80.restype = C.c_void_p
            tr.rob_trace_covered.restype = C.c_uint32
            tr.rob_trace_pcrel.restype = C.c_uint32
            self.covered = tr.rob_trace_covered         # instructions that have run so far
            tr.rob_trace_data_seen.restype = C.c_uint32
            self.data_seen = tr.rob_trace_data_seen     # ROM bytes that have been read as data so far
            tr.rob_trace_count.restype = C.c_void_p
            tr.rob_trace_events.argtypes = [C.POINTER(C.POINTER(_Event)), C.POINTER(C.c_uint32)]
            tr.rob_trace_events.restype = C.c_uint32
            tr.rob_trace_edges.argtypes = [C.POINTER(C.POINTER(C.c_uint32))]
            tr.rob_trace_edges.restype = C.c_uint32
            lib.set_cpu_hook.argtypes = [C.c_void_p]
            lib.set_cpu_hook(C.cast(tr.rob_hook, C.c_void_p))
            if z80:
                if not hasattr(lib, "rob_set_z80_hooks"):
                    raise RuntimeError("this hooked core has no Z80 hooks (%s): run genesis/build_core.sh again" % path)
                tr.rob_z80_init.argtypes = [C.c_void_p, C.c_void_p]
                tr.rob_z80_init(lib.rob_ptr(5), lib.rob_ptr(8))
                tr.rob_chip_cycles.argtypes = [C.c_void_p]
                tr.rob_chip_cycles(lib.rob_ptr(9))
                tr.rob_z80_image.restype = C.c_void_p
                tr.rob_z80_edges.argtypes = [C.POINTER(C.POINTER(C.c_uint32))]
                tr.rob_z80_edges.restype = C.c_uint32
                tr.rob_z80_readers.restype = C.c_void_p
                tr.rob_z80_work.restype = C.c_void_p
                lib.rob_set_z80_hooks.argtypes = [C.c_void_p] * 3
                lib.rob_set_z80_hooks(*(C.cast(f, C.c_void_p) for f in (
                    tr.rob_z80_exec_hook, tr.rob_z80_mem_hook, tr.rob_z80_int_hook)))

    # ---- running -------------------------------------------------------
    def run(self, pad_value=0, frames=1, pad2=0):
        """Hold these buttons and run this many video frames."""
        self.pad_value, self.pad2_value = pad_value, pad2
        run = self.lib.retro_run
        if self.tracing:
            setf = self.tr.rob_trace_frame
            for _ in range(frames):
                setf(self.frame)
                run()
                self.frame += 1
        else:
            for _ in range(frames):
                run()
            self.frame += frames

    def play(self, pads):
        """One frame per pad value."""
        for p in pads:
            self.run(p)

    def reset(self):
        self.lib.retro_reset()

    def save(self):
        buf = C.create_string_buffer(self.state_size)
        if not self.lib.retro_serialize(buf, self.state_size):
            raise RuntimeError("the core could not save a state")
        return (buf, self.frame)

    def load(self, state):
        if not self.lib.retro_unserialize(state[0], self.state_size):
            raise RuntimeError("the core could not load a state")
        self.frame = state[1]
        if self.z80:
            self.tr.rob_z80_check()

    def save_file(self, path):
        buf, frame = self.save()
        with open(path, "wb") as f:
            f.write(struct.pack("<4sII", b"RBMD", frame, self.state_size) + buf.raw)

    def load_file(self, path):
        data = open(path, "rb").read()
        magic, frame, size = struct.unpack_from("<4sII", data)
        if magic != b"RBMD" or size != self.state_size:
            raise RuntimeError("%s is not a state of this core and game" % path)
        self.load((C.create_string_buffer(data[12:], size), frame))

    # ---- memory --------------------------------------------------------
    def u8(self, addr):
        return self.ram[(addr & 0xFFFF) ^ 1]

    def u16(self, addr):
        a = addr & 0xFFFF
        return self.ram[a ^ 1] << 8 | self.ram[(a + 1 & 0xFFFF) ^ 1]

    def u32(self, addr):
        return self.u16(addr) << 16 | self.u16(addr + 2)

    def s8(self, addr):
        v = self.u8(addr)
        return v - 256 if v & 0x80 else v

    def s16(self, addr):
        v = self.u16(addr)
        return v - 65536 if v & 0x8000 else v

    def read(self, addr, n):
        return bytes(self.ram[(addr + i & 0xFFFF) ^ 1] for i in range(n))

    def ram_bytes(self):
        """All 64 KB of work RAM in bus order."""
        raw = bytes(self.ram)
        out = bytearray(0x10000)
        out[0::2] = raw[1::2]
        out[1::2] = raw[0::2]
        return bytes(out)

    def write(self, addr, data):
        if isinstance(data, int):
            data = bytes([data])
        for i, b in enumerate(data):
            self.ram[(addr + i & 0xFFFF) ^ 1] = b

    def w16(self, addr, v):
        self.write(addr, bytes([v >> 8 & 255, v & 255]))

    def sram(self):
        size = self.lib.retro_get_memory_size(0)
        p = self.lib.retro_get_memory_data(0)
        return C.string_at(p, size) if p and size else b""

    # ---- pictures ------------------------------------------------------
    def rgb(self):
        """(width, height, RGB bytes) of the last frame; needs video=True."""
        if not self.picture:
            raise RuntimeError("no picture: create the Core with video=True and run a frame")
        data, w, h, pitch = self.picture
        out = bytearray(w * h * 3)
        if self.fmt == 2:                                   # RGB565
            for y in range(h):
                row = struct.unpack_from("<%dH" % w, data, y * pitch)
                o = y * w * 3
                for x, p in enumerate(row):
                    out[o + x * 3] = (p >> 11) * 255 // 31
                    out[o + x * 3 + 1] = (p >> 5 & 63) * 255 // 63
                    out[o + x * 3 + 2] = (p & 31) * 255 // 31
        else:                                               # XRGB8888
            for y in range(h):
                row = data[y * pitch:y * pitch + w * 4]
                o = y * w * 3
                out[o:o + w * 3:3] = row[2::4]
                out[o + 1:o + w * 3:3] = row[1::4]
                out[o + 2:o + w * 3:3] = row[0::4]
        return w, h, bytes(out)

    def png(self, path, scale=1):
        w, h, rgb = self.rgb()
        write_png(path, w, h, rgb, scale)

    # ---- tracing (hooked core only) -------------------------------------
    def regs(self):
        """D0-D7, A0-A7, PC, SR."""
        buf = (C.c_uint32 * 18)()
        self.lib.rob_m68k_regs(buf)
        return tuple(buf)

    def set_reg(self, name, value):
        """Set a register of the 68000 between frames: "d0"-"d7", "a0"-"a7", "pc", "sr"."""
        i = {"pc": 16, "sr": 17}.get(name)
        if i is None:
            i = int(name[1]) + (8 if name[0] == "a" else 0)
        if not hasattr(self.lib, "rob_m68k_set_reg"):
            raise RuntimeError("set_reg() needs the hooked core: Core(..., trace=True)")
        value &= {16: 0xFFFFFF, 17: 0xFFFF}.get(i, 0xFFFFFFFF)
        self.lib.rob_m68k_set_reg(C.c_int(i), C.c_uint32(value))
        if i == 16 and self.regs()[16] & 0xFFFFFF != value:
            raise RuntimeError("this core cannot set the program counter: it was built with an older "
                               "build_old_bizhawk_core.sh, build it again")

    def area(self, name, size):
        """A core memory area: vram (64K), cram, vsram, vdpreg, zram (8K)."""
        which = {"ram": 0, "vram": 1, "cram": 2, "vsram": 3, "vdpreg": 4, "zram": 5, "sram": 6}[name]
        return C.string_at(self.lib.rob_ptr(which), size)

    def watch(self, lo, hi=None, kinds="rw"):
        """Log accesses to [lo, hi]: kinds from r, w, x (execution)."""
        mask = sum({"x": T_EXEC, "r": T_READ, "w": T_WRITE}[k] for k in kinds)
        if self.tr.rob_trace_watch(C.c_uint32(lo & 0xFFFFFF), C.c_uint32((lo if hi is None else hi) & 0xFFFFFF), mask) < 0:
            raise RuntimeError("no room for another watch (32 at most); unwatch() first")

    def unwatch(self):
        self.tr.rob_trace_unwatch()

    def events(self, clear=True):
        p = C.POINTER(_Event)()
        lost = C.c_uint32()
        n = self.tr.rob_trace_events(C.byref(p), C.byref(lost))
        out = [Event(p[i]) for i in range(n)]
        self.lost = lost.value
        if clear:
            self.tr.rob_trace_clear_events()
        return out

    def cdl(self):
        return C.string_at(self.tr.rob_trace_cdl(), len(self.rom))

    def ram_run(self):
        """{address in work RAM: executions} of the code that ran there and was not logged as ROM code."""
        raw = struct.unpack("<32768I", C.string_at(self.tr.rob_trace_ramrun(), 0x20000))
        return {0xFF0000 + 2 * i: n for i, n in enumerate(raw) if n}

    def ram_report(self):
        """None, or a warning: much code ran in RAM, and the trace has nothing of it."""
        ran = self.ram_run()
        if len(ran) < RAM_LOUD:
            return None
        rom_ran = self.covered()
        text = "%d different instructions ran in work RAM (%06X-%06X) and are NOT in the trace; %d ran in the ROM." % (
            len(ran), min(ran), max(ran), rom_ran)
        copy = find_copy(self.rom, self.ram_bytes(), [a & 0xFFFF for a in sorted(ran)])
        if copy:
            return text + " They look like a copy of the ROM: run again with --ram-code %s (Core(ram_code=...))." % copy
        return text + " They are not in the ROM as they are (packed, or changed since)."

    def forget_data(self):
        """Drop the DATA flags gathered so far (after a boot-time ROM checksum has read every byte)."""
        self.tr.rob_trace_clear_data()

    def readers(self):
        """For each ROM byte, the PC of the first instruction that read it."""
        raw = C.string_at(self.tr.rob_trace_reader(), len(self.rom) * 4)
        return struct.unpack("<%dI" % len(self.rom), raw)

    def pcrel_reported(self):
        """Does this core tell the tracer about PC-relative reads? True, False, or None while no
        instruction with such an operand has run. False means a hooked core built from an older
        gpgx-hook.patch: tables next to the code go unseen. Run build_core.sh again."""
        seen, missed = self.tr.rob_trace_pcrel(0), self.tr.rob_trace_pcrel(1)
        if seen:
            return True
        return False if missed >= 8 else None

    def readers2(self):
        """For each ROM byte, the first other instruction that read it (0: none)."""
        raw = C.string_at(self.tr.rob_trace_reader2(), len(self.rom) * 4)
        return struct.unpack("<%dI" % len(self.rom), raw)

    def z80_writes(self):
        """What the 68000 wrote into Z80 RAM: {"count", "lo", "hi", "pcs"}, or None."""
        raw = struct.unpack("<36I", C.string_at(self.tr.rob_trace_z80(), 36 * 4))
        if not raw[0]:
            return None
        return {"count": raw[0], "lo": raw[1], "hi": raw[2], "pcs": sorted(raw[4:4 + raw[3]])}

    def z80_images(self):
        """One dict per program that ran in Z80 RAM, in the order they came: "flags" (8192 bytes: 1 an
        instruction started here, 2 read, 4 written by the Z80, 8 interrupt entry, 16 other code ran here
        later), "mem" (8192 bytes: the RAM when it first ran), "rd" / "wr" (the first Z80 instruction that
        read / wrote each byte), "count" (executions per address), "edges" [(from, to)] of jumps through a
        register or the stack, "side_r" / "side_w" {address: [68000 instructions]}, and numbers."""
        lost = C.c_int()
        n = self.tr.rob_z80_images(C.byref(lost))
        self.z80_lost = lost.value
        p = C.POINTER(C.c_uint32)()
        m = self.tr.rob_z80_edges(C.byref(p))
        edges = [(p[3 * i], p[3 * i + 1], p[3 * i + 2]) for i in range(m)]
        out = []
        for i in range(n):
            def part(k, size):
                return C.string_at(self.tr.rob_z80_image(i, k), size)

            def side(k):
                raw = struct.unpack("<%dI" % (0x2000 * 8), part(k, 0x2000 * 32))
                return {a: [v for v in raw[a * 8:a * 8 + 8] if v] for a in range(0x2000) if raw[a * 8]}
            num = struct.unpack("<6I", part(5, 24))
            out.append({"flags": part(0, 0x2000), "mem": part(1, 0x2000), "rd": struct.unpack("<8192H", part(2, 0x4000)),
                        "wr": struct.unpack("<8192H", part(3, 0x4000)), "count": struct.unpack("<8192I", part(4, 0x8000)),
                        "edges": sorted((a, b) for k, a, b in edges if k == i), "side_r": side(6), "side_w": side(7),
                        "instructions": num[0], "changed": num[1], "ints": num[2], "loads": num[3],
                        "first_frame": num[4], "io": num[5]})
        return out

    def z80_rom_readers(self):
        """For each ROM byte the Z80 read: image << 16 | the Z80 instruction that read it first."""
        raw = C.string_at(self.tr.rob_z80_readers(), len(self.rom) * 4)
        return struct.unpack("<%dI" % len(self.rom), raw)

    def z80_work(self):
        """Per byte of the 68000's RAM: 1 read, 2 written by the Z80."""
        return C.string_at(self.tr.rob_z80_work(), 0x10000)

    def chip_log(self, path, dac=True, mailbox=None, watch=None):
        """Write every write to the YM2612 and the PSG into this file from now on; None ends it.
        Records of 16 bytes: clock (u64, master clocks from here), pc (u32), port (0-3 YM2612, 4 PSG,
        5 YM2612 reset, 6 the 68000 wrote to the Z80 address `mailbox`), value, who (0 68000, 1 Z80), Z80 image. watch = a word in
        the Z80's RAM: its writes by the Z80 are ports 7 and 8 (needs z80=True). dac=False leaves the samples out
        that the Z80 streams. chiplog.py reads it."""
        if not self.hooked:
            raise RuntimeError("chip_log() needs the hooked core: Core(..., trace=True)")
        if not hasattr(self.lib, "rob_set_chip_hooks"):
            raise RuntimeError("this hooked core has no chip hooks: run genesis/build_core.sh again")
        self.lib.rob_set_chip_hooks.argtypes = [C.c_void_p, C.c_void_p]
        self.tr.rob_chip_open.argtypes = [C.c_char_p]
        self.tr.rob_chip_options(int(dac), -1 if mailbox is None else mailbox)
        self.tr.rob_chip_watch(-1 if watch is None else watch)
        if not self.tr.rob_chip_open(path.encode() if path else None) and path:
            raise RuntimeError("cannot write %s" % path)
        self.lib.rob_set_chip_hooks(*((C.cast(f, C.c_void_p) for f in (self.tr.rob_chip_hook, self.tr.rob_chip_frame))
                                      if path else (None, None)))

    def chip_clock(self):
        """(writes logged, master clocks passed) since chip_log(); flushes the file."""
        c = C.c_uint64()
        n = self.tr.rob_chip_written(C.byref(c))
        return n, c.value

    def edges(self):
        """(from, to) of every indirect jmp/jsr seen."""
        p = C.POINTER(C.c_uint32)()
        n = self.tr.rob_trace_edges(C.byref(p))
        return [(p[2 * i], p[2 * i + 1]) for i in range(n)]

    def counting(self, on=True, clear=True):
        self.tr.rob_trace_counting(int(on), int(clear))

    def counts(self):
        """{address: times executed} since counting was switched on."""
        n = len(self.rom) // 2
        raw = struct.unpack("<%dI" % n, C.string_at(self.tr.rob_trace_count(), n * 4))
        return {i * 2: c for i, c in enumerate(raw) if c}


def write_png(path, w, h, rgb, scale=1):
    if scale > 1:
        rows = []
        for y in range(h):
            row = rgb[y * w * 3:(y + 1) * w * 3]
            wide = b"".join(row[i:i + 3] * scale for i in range(0, len(row), 3))
            rows.extend([wide] * scale)
        w, h = w * scale, h * scale
    else:
        rows = [rgb[y * w * 3:(y + 1) * w * 3] for y in range(h)]
    raw = b"".join(b"\0" + r for r in rows)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def test():
    """The tracer on a made-up cartridge that copies itself to RAM: accesses are handed to the hook directly."""
    rom = bytearray(0x1000)
    for i in range(0x400, 0xC00, 2):                    # different words; none is a jump or a PC-relative read
        rom[i:i + 2] = (0x5000 | (i * 37 & 0x0E3F) & ~0x38 | i >> 1 & 7).to_bytes(2, "big")
    rom[0x500:0x502] = b"\x4e\xd0"                      # jmp (a0)
    rom[0x520:0x522] = b"\x30\x3a"                      # move.w d16(pc),d0
    ram = bytearray(0x10000)
    for i in range(0x800):
        ram[0x2000 + i ^ 1] = rom[0x400 + i]
    bad = []

    def want(what, ok):
        if not ok:
            bad.append(what)

    def tracer(window):
        folder = tempfile.mkdtemp(prefix="rob-test-")
        atexit.register(shutil.rmtree, folder, True)
        tr = C.CDLL(shutil.copy(_tracer(), os.path.join(folder, "trace.so")))
        keep = (C.c_uint8 * len(rom)).from_buffer(rom), (C.c_uint8 * len(ram)).from_buffer(ram)
        tr.keep = keep
        tr.rob_trace_init.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32]
        tr.rob_trace_init(C.addressof(keep[0]), len(rom), None, 100)
        tr.rob_trace_ram.argtypes = [C.c_void_p]
        tr.rob_trace_ram(C.addressof(keep[1]))
        for name in ("rob_trace_cdl", "rob_trace_reader", "rob_trace_ramrun"):
            getattr(tr, name).restype = C.c_void_p
        for w in ram_windows(window):
            want("window taken", tr.rob_trace_map(*w) == 0)
        hook = tr.rob_hook
        tr.rob_trace_watch(0x540, 0x540, T_READ)
        for a in range(0xFF2000, 0xFF2200, 2):          # 256 instructions in RAM; a read and a jump among them
            hook(T_EXEC, 0, a, 0)
            if a == 0xFF2120:
                hook(T_READ, 2, 0xFF2140, 0)
        hook(T_EXEC, 0, 0xFF2100, 0)
        hook(T_EXEC, 0, 0xE02200, 0)                    # through a mirror of the RAM
        hook(T_READ, 4, 0xFF2300, 0)
        ram[0x2300 ^ 1] ^= 1                            # changed since the copy: no longer the ROM's
        hook(T_READ, 1, 0xFF2300, 0)
        ram[0x2400 ^ 1] ^= 1
        hook(T_EXEC, 0, 0xFF2400, 0)
        hook(T_EXEC, 0, 0xFF9000, 0)                    # outside the window
        ram[0x2300 ^ 1] ^= 1
        ram[0x2400 ^ 1] ^= 1
        cdl = C.string_at(tr.rob_trace_cdl(), len(rom))
        who = struct.unpack("<%dI" % len(rom), C.string_at(tr.rob_trace_reader(), len(rom) * 4))
        left = [i * 2 for i, n in enumerate(struct.unpack("<32768I", C.string_at(tr.rob_trace_ramrun(), 0x20000))) if n]
        edges, p, lost = C.POINTER(C.c_uint32)(), C.POINTER(_Event)(), C.c_uint32()
        n = tr.rob_trace_edges(C.byref(edges))
        return cdl, who, left, [(edges[2 * i], edges[2 * i + 1]) for i in range(n)], tr.rob_trace_events(C.byref(p), C.byref(lost))

    cdl, who, left, edges, events = tracer("")
    want("no window: nothing in the ROM", not any(cdl) and not edges and not events)
    want("no window: all of it counted", len(left) == 259 and left[0] == 0x2000 and left[-1] == 0x9000)
    found = find_copy(bytes(rom), bytes(ram[i ^ 1] for i in range(len(ram))), left)
    want("the copy is found, got %s" % found, found == "FF2000-FF27FF=000400")
    cdl, who, left, edges, events = tracer("FF2000-FF27FF=000400")
    want("window: code at its place in the ROM", [a for a in range(len(cdl)) if cdl[a] & CODE] == list(range(0x400, 0x602, 2)))
    want("window: data and who read it", [a for a in range(len(cdl)) if cdl[a] & DATA] == [0x540, 0x541, 0x700, 0x701, 0x702, 0x703] and
         who[0x540] == 0x520)
    want("window: indirect jumps, got %s" % edges, edges == [(0x500, 0x502), (0x500, 0x600)])
    want("window: a watch on the ROM address", events == 1)
    want("window: changed code and code outside stay out, got %s" % left, left == [0x2400, 0x9000])
    for w in ("FF0000-FFFFFF=000000", "FE0000-FE00FF=000000", "FF0100-FF00FF=000000"):
        tr = C.CDLL(_tracer())
        tr.rob_trace_init.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32]
        keep = (C.c_uint8 * len(rom)).from_buffer(rom)
        tr.rob_trace_init(C.addressof(keep), len(rom), None, 100)
        want("window %s is refused" % w, tr.rob_trace_map(*ram_windows(w)[0]) == -1)
    for b in bad:
        print("FAILED: " + b)
    print("tracer, code in RAM: %s" % ("all as expected" if not bad else "%d failures" % len(bad)))
    return len(bad)


def main():
    if sys.argv[1:] == ["--test"]:
        return 1 if test() else 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--png")
    ap.add_argument("--ram-code", help="with --trace: RAM that holds a copy of the ROM, as FF0000-FFBFFF=010000")
    a = ap.parse_args()
    core = Core(a.rom, trace=a.trace, video=bool(a.png), ram_code=a.ram_code)
    t = time.time()
    core.run(0, a.frames)
    dt = time.time() - t
    print("%d frames in %.2f s: %.0f frames a second" % (a.frames, dt, a.frames / dt))
    s = core.save()
    t = time.time()
    for _ in range(200):
        core.load(s)
    print("state %d bytes, load %.3f ms" % (core.state_size, (time.time() - t) * 5))
    if a.trace:
        cdl = core.cdl()
        print("code bytes %d, data bytes %d, indirect edges %d" % (
            sum(1 for b in cdl if b & CODE), sum(1 for b in cdl if b & DATA), len(core.edges())))
        if core.ram_report():
            print("WARNING: " + core.ram_report(), file=sys.stderr)
    if a.png:
        core.png(a.png)


if __name__ == "__main__":
    sys.exit(main())
