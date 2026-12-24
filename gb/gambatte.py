#!/usr/bin/env python3
"""Drive a Game Boy / Game Boy Color game in the Gambatte core from Python:
frames, buttons, memory, states, pictures, and execution tracing.

    from gambatte import Core, pad
    gb = Core("game.gbc")                # fast: no tracer
    gb.run(pad("S"), 2)                  # two frames with Start held
    gb.u8(0xC0A0)                        # by bus address, through the banks mapped now
    gb.wram(3, 0xD123)                   # WRAM bank 3 (Game Boy Color), whatever is mapped
    s = gb.save(); gb.load(s)
    gb.png("shot.png")

    gb = Core("game.gbc", trace=True)    # sees every instruction and memory access
    gb.watch(0xC0A0, 0xC0A1, "w")        # log writes to two bytes
    gb.run(0, 60)
    for e in gb.events(): print(e)       # frame, pc, type, addr, value, registers
    gb.cdl()                             # per ROM byte: 1 code, 2 data, 4 indirect target, 8 operand

Buttons are bit sets in the core's order: A=01 B=02 s(elect)=04 S(tart)=08
R=10 L=20 U=40 D=80. `pad("A>")` builds one from letters (^ v < > or U D L R
for directions; `s` is Select, `S` is Start).

The core is BizHawk's Gambatte (build_core.sh), run the way BizHawk runs it: a
frame is one gambatte_runfor of 35,112 samples (BizHawk's default "VBlank
driven" frames, so a frame ends early at vblank), real-time clock counted in
emulated cycles from zero. BizHawk recording a movie boots through the real
boot ROM, which we do not ship: put `dmg_boot.bin` (256 bytes) and
`cgb_boot.bin` (2,304 bytes; `agb_boot.bin` for mode "gba") in ~/code/rob-data/firmware/gb/ (or GB_FIRMWARE_DIR)
and they are used. Without them the core starts at $0100 with the registers
the boot ROM leaves (`Core.bios` is False), which is fine for annotation but
does not sync with a BizHawk movie: timing differs from the first frame.

    gambatte.py game.gb [--frames 3000] [--trace]      # speed check
    gambatte.py game.gb --avcheck --frames 20000       # is video=False safe for this game?
"""
import argparse
import ctypes as C
import os
import struct
import sys
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
CORE_DIR = os.environ.get("GB_CORE_DIR", os.path.expanduser("~/code/rob-data/tools/gambatte"))
FIRMWARE_DIR = os.environ.get("GB_FIRMWARE_DIR", os.path.expanduser("~/code/rob-data/firmware/gb"))
LIB = "libgambatte_rob.so"

A, B, SELECT, START, RIGHT, LEFT, UP, DOWN = (1 << i for i in range(8))
_LETTERS = {"A": A, "B": B, "s": SELECT, "S": START, "R": RIGHT, ">": RIGHT, "L": LEFT, "<": LEFT,
            "U": UP, "^": UP, "D": DOWN, "v": DOWN}
_ORDER = "ABsS><^v"
T_EXEC, T_READ, T_WRITE = 1, 2, 4
CODE, DATA, TARGET, OPERAND = 1, 2, 4, 8
INDIRECT, FAR = 1, 2
NOREADER = 0xFFFFFFFF
CGB_MODE, GBA_FLAG, SGB_MODE, READONLY_SAV, NO_BIOS = 1, 2, 8, 16, 32
NO_SOUND, NO_PPU_CALL, NO_VIDEO = 1, 2, 4
SAMPLES_PER_FRAME = 35112
W, H = 160, 144
AREAS = {"vram": 0, "rom": 1, "wram": 2, "cartram": 3, "oam": 4, "hram": 5, "bgpal": 6, "sppal": 7}
DMG_SHADES = (0xFFFFFF, 0xAAAAAA, 0x555555, 0x000000)


def pad(buttons):
    """'A>' -> A | RIGHT. Also accepts an int."""
    if isinstance(buttons, int):
        return buttons
    v = 0
    for ch in buttons:
        if ch in _LETTERS:
            v |= _LETTERS[ch]
        elif ch not in " .+":
            raise ValueError("unknown button %r" % ch)
    return v


def pad_name(v):
    return "".join(ch for ch in _ORDER if v & _LETTERS[ch]) or "."


class _Event(C.Structure):
    _fields_ = [("frame", C.c_uint32), ("pc", C.c_uint32), ("pcoff", C.c_uint32), ("addr", C.c_uint32),
                ("value", C.c_uint32), ("type", C.c_uint8), ("pad", C.c_uint8 * 3),
                ("af", C.c_uint16), ("bc", C.c_uint16), ("de", C.c_uint16), ("hl", C.c_uint16),
                ("sp", C.c_uint16), ("pad2", C.c_uint16)]


class _Input(C.Structure):
    _fields_ = [("buttons", C.c_uint32), ("polls", C.c_uint32)]


class Event:
    """One watched access. `pc` is the bus address of the instruction, `pcoff`
    its ROM file offset (None when it ran from RAM). For a write, `value` is
    the byte after the write; for a read or an execution, the byte there."""
    __slots__ = ("frame", "pc", "pcoff", "type", "addr", "value", "af", "bc", "de", "hl", "sp")

    def __init__(self, e):
        self.frame, self.pc, self.type, self.addr, self.value = e.frame, e.pc, e.type, e.addr, e.value
        self.pcoff = None if e.pcoff == 0xFFFFFFFF else e.pcoff
        self.af, self.bc, self.de, self.hl, self.sp = e.af, e.bc, e.de, e.hl, e.sp

    def __repr__(self):
        t = {T_EXEC: "x", T_READ: "r", T_WRITE: "w"}[self.type]
        return "<f%d %s %s %04X=%02X af=%04X bc=%04X de=%04X hl=%04X>" % (
            self.frame, rom_addr(self.pcoff) if self.pcoff is not None else "ram:%04X" % self.pc, t, self.addr,
            self.value, self.af, self.bc, self.de, self.hl)


def rom_addr(off):
    """File offset -> 'bb:aaaa' (bank and bus address)."""
    if off < 0x4000:
        return "00:%04X" % off
    return "%02X:%04X" % (off >> 14, 0x4000 | (off & 0x3FFF))


def rom_offset(text):
    """'bb:aaaa' (or a bare hex file offset) -> file offset."""
    if ":" in text:
        b, a = text.split(":")
        b, a = int(b, 16), int(a, 16)
        return a if a < 0x4000 else (b << 14) | (a & 0x3FFF)
    return int(text, 16)


_lib = None


def _load_lib():
    global _lib
    if _lib is not None:
        return _lib
    path = os.path.join(CORE_DIR, LIB)
    if not os.path.exists(path):
        sys.exit("%s not found: run gb/build_core.sh" % path)
    lib = C.CDLL(path)
    P, U = C.c_void_p, C.c_uint
    sigs = {
        "gambatte_create": (P, []), "gambatte_destroy": (None, [P]),
        "gambatte_loadbuf": (C.c_int, [P, C.c_char_p, U, U]),
        "gambatte_loadbiosbuf": (C.c_int, [P, C.c_char_p, U]),
        "gambatte_runfor": (C.c_int, [P, P, C.c_int, P, C.POINTER(U)]),
        "gambatte_reset": (None, [P, U]),
        "gambatte_setdmgpalettecolor": (None, [P, U, U, U]),
        "gambatte_setinputgetter": (None, [P, P, P]),
        "gambatte_settimemode": (None, [P, C.c_bool]),
        "gambatte_settime": (None, [P, C.c_ulonglong]),
        "gambatte_setrtcdivisoroffset": (None, [P, C.c_int]),
        "gambatte_setcartbuspulluptime": (None, [P, U]),
        "gambatte_iscgb": (C.c_int, [P]), "gambatte_iscgbdmg": (C.c_int, [P]),
        "gambatte_newstatelen": (C.c_int, [P]),
        "gambatte_newstatesave": (C.c_int, [P, P, C.c_int]),
        "gambatte_newstateload": (C.c_int, [P, C.c_char_p, C.c_int]),
        "gambatte_savesavedata": (None, [P, P]), "gambatte_loadsavedata": (None, [P, C.c_char_p]),
        "gambatte_getsavedatalength": (C.c_int, [P]),
        "gambatte_romtitle": (None, [P, P]),
        "gambatte_pakinfo": (None, [P, P, C.POINTER(U), C.POINTER(U), C.POINTER(U), C.POINTER(U)]),
        "gambatte_getmemoryarea": (C.c_int, [P, C.c_int, C.POINTER(C.POINTER(C.c_ubyte)), C.POINTER(C.c_int)]),
        "gambatte_cpuread": (C.c_ubyte, [P, C.c_ushort]),
        "gambatte_cpuwrite": (None, [P, C.c_ushort, C.c_ubyte]),
        "gambatte_getbank": (U, [P, U]), "gambatte_getaddrbank": (U, [P, C.c_ushort]),
        "gambatte_getregs": (None, [P, C.POINTER(C.c_int)]),
        "gambatte_setregs": (None, [P, C.POINTER(C.c_int)]),
        "gambatte_setspeedupflags": (None, [P, U]),
        "gambatte_getdivstate": (C.c_int, [P]),
        "rob_trace_init": (None, [P, C.c_uint32]), "rob_trace_break": (None, []),
        "rob_trace_romsize": (C.c_uint32, []),
        "rob_trace_cdl": (C.POINTER(C.c_ubyte), []), "rob_trace_clear_data": (None, []),
        "rob_trace_reader": (C.POINTER(C.c_uint32), []), "rob_trace_count": (C.POINTER(C.c_uint32), []),
        "rob_trace_counting": (None, [C.c_int, C.c_int]),
        "rob_trace_edges": (C.c_uint32, [C.POINTER(C.POINTER(C.c_uint32))]),
        "rob_trace_frame": (None, [C.c_uint32]), "rob_trace_pc": (C.c_uint32, []),
        "rob_trace_watch": (C.c_int, [C.c_uint32, C.c_uint32, C.c_int]), "rob_trace_unwatch": (None, []),
        "rob_trace_events": (C.c_uint32, [C.POINTER(C.POINTER(_Event)), C.POINTER(C.c_uint32)]),
        "rob_trace_clear_events": (None, []),
    }
    for name, (res, args) in sigs.items():
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    _lib = lib
    return lib


def find_bios(mode):
    """The boot ROM file for the model ("gb", "gbc", "gba"), or None. Checked by size only."""
    names = {"gb": ["dmg_boot.bin", "dmg_bios.bin", "gb_bios.bin", "dmg.bin"],
             "gbc": ["cgb_boot.bin", "cgb_bios.bin", "gbc_bios.bin", "cgb.bin"],
             "gba": ["agb_boot.bin", "agb_bios.bin", "cgb_agb_boot.bin", "agb.bin"]}[mode]
    for n in names:
        p = os.path.join(FIRMWARE_DIR, n)
        if os.path.exists(p) and os.path.getsize(p) == (0x100 if mode == "gb" else 0x900):
            return p
    return None


_traced = None


class Core:
    def __init__(self, rom_path, trace=False, video=True, mode=None, bios=None, event_cap=1 << 20,
                 frame_mode="vblank"):
        """mode: "gb", "gbc" or "gba" (a Game Boy Color game on a Game Boy
        Advance, BizHawk's Console Mode "GBA") forces the model; by default a ROM whose header
        says Game Boy Color (bit 7 of $0143) runs as one, anything else as the
        original Game Boy, as in BizHawk with Console Mode "Auto".
        bios: a boot ROM path, False for none, None to look in FIRMWARE_DIR.
        video=False skips drawing and sound (several times faster; check with
        a RAM comparison per game before trusting a search to it).
        frame_mode: "vblank" (BizHawk's default: a frame ends at vblank) or
        "equal" (every frame is exactly 35,112 samples)."""
        global _traced
        lib = self.lib = _load_lib()
        self.rom_path = rom_path
        self.rom = open(rom_path, "rb").read()
        if mode is None:
            mode = "gbc" if self.rom[0x143] & 0x80 else "gb"
        self.mode = mode
        self.cgb = mode in ("gbc", "gba")
        self.g = lib.gambatte_create()
        flags = (CGB_MODE if self.cgb else 0) | (GBA_FLAG if mode == "gba" else 0)
        if bios is None:
            bios = find_bios(mode)
        if bios:
            data = open(bios, "rb").read()
            if lib.gambatte_loadbiosbuf(self.g, data, len(data)):
                raise RuntimeError("the core refused the boot ROM %s" % bios)
        else:
            flags |= NO_BIOS
        self.bios = bool(bios)
        if lib.gambatte_loadbuf(self.g, self.rom, len(self.rom), flags):
            raise RuntimeError("the core refused %s" % rom_path)
        lib.gambatte_settimemode(self.g, True)
        lib.gambatte_settime(self.g, 0)
        lib.gambatte_setrtcdivisoroffset(self.g, 0)
        lib.gambatte_setcartbuspulluptime(self.g, 8)
        for pal in range(3):
            for i, rgb in enumerate(DMG_SHADES):
                lib.gambatte_setdmgpalettecolor(self.g, pal, i, rgb)
        self._in = _Input(0, 0)
        lib.gambatte_setinputgetter(self.g, C.cast(lib.rob_input, C.c_void_p), C.addressof(self._in))
        self._video = (C.c_uint32 * (W * H))()
        self._audio = (C.c_uint32 * (SAMPLES_PER_FRAME + 2064))()
        self._samples = C.c_uint(0)
        self.video = video
        if not video:
            lib.gambatte_setspeedupflags(self.g, NO_SOUND | NO_VIDEO)
        self.frame = 0
        self.frame_mode = frame_mode
        self._overflow = 0
        self.lag = False                # the last frame run did not read the buttons
        self.cycles = 0
        self._statelen = lib.gambatte_newstatelen(self.g)
        self._statebuf = C.create_string_buffer(self._statelen)
        self._areas = {}
        self.trace = trace
        if trace:
            if _traced is not None:
                raise RuntimeError("one traced core per process")
            _traced = self
            lib.rob_trace_init(self.g, event_cap)
        title = C.create_string_buffer(17)
        lib.gambatte_romtitle(self.g, title)
        self.title = title.value.decode("ascii", "replace")
        mbc = C.create_string_buffer(33)
        rb, ob, crc, ok = C.c_uint(), C.c_uint(), C.c_uint(), C.c_uint()
        lib.gambatte_pakinfo(self.g, mbc, C.byref(rb), C.byref(ob), C.byref(crc), C.byref(ok))
        self.board, self.ram_banks, self.rom_banks = mbc.value.decode(), rb.value, ob.value
        self.header_ok = bool(ok.value)

    def close(self):
        global _traced
        if self.g:
            self.lib.gambatte_destroy(self.g)
            self.g = None
            if _traced is self:
                _traced = None

    def __del__(self):
        # A core nobody refers to any more is freed (about 1.1 MB each; before this a program that made
        # thousands crashed). Pointers from area() don't keep their core alive: hold on to the core too.
        try:
            self.close()
        except (AttributeError, TypeError):         # the constructor failed, or Python is shutting down
            pass

    # ---- running -----------------------------------------------------------
    def run(self, pad_value=0, frames=1, length=None):
        """Run frames with the buttons held. `length` is BizHawk's "Input Length"
        for movies recorded with user-defined frame lengths (sub-frame input):
        the frame then lasts that many samples instead of ending at vblank."""
        lib, g, inp = self.lib, self.g, self._in
        inp.buttons = pad(pad_value)
        video, audio, samples = self._video, self._audio, self._samples
        for _ in range(frames):
            if self.trace:
                lib.rob_trace_frame(self.frame)
            inp.polls = 0
            if self.frame_mode == "vblank" and not length:
                samples.value = SAMPLES_PER_FRAME
                lib.gambatte_runfor(g, video, W, audio, C.byref(samples))
                self.cycles += samples.value
            else:
                want = length or SAMPLES_PER_FRAME
                while True:
                    samples.value = want - self._overflow
                    lib.gambatte_runfor(g, video, W, audio, C.byref(samples))
                    self.cycles += samples.value
                    self._overflow += samples.value
                    if self._overflow >= want:
                        self._overflow = 0 if length else self._overflow - want
                        break
            self.frame += 1
        self.lag = inp.polls == 0

    def play(self, pads):
        for p in pads:
            self.run(p, 1)

    def reset(self):
        """The Power button of BizHawk's Game Boy controller."""
        # with its boot ROM, a Game Boy Advance holds the CPU for 485,808 samples while it switches mode
        self.lib.gambatte_reset(self.g, 485808 if self.mode == "gba" and self.bios else 0)
        if self.trace:
            self.lib.rob_trace_break()

    # ---- states ------------------------------------------------------------
    def save(self):
        if not self.lib.gambatte_newstatesave(self.g, self._statebuf, self._statelen):
            raise RuntimeError("state save failed")
        return struct.pack("<IQI", self.frame, self.cycles, self._overflow) + self._statebuf.raw

    def load(self, state):
        if state[:6] == b"ROBGB1":      # the bytes of a file from save_file
            state = zlib.decompress(state[6:])
        if len(state) != self._statelen + 16:
            raise ValueError("not a state of this core: %d bytes, expected %d" % (len(state), self._statelen + 16))
        self.frame, self.cycles, self._overflow = struct.unpack_from("<IQI", state)
        if not self.lib.gambatte_newstateload(self.g, state[16:], len(state) - 16):
            raise RuntimeError("state load failed")
        if self.trace:
            self.lib.rob_trace_break()

    def save_file(self, path):
        with open(path, "wb") as f:
            f.write(b"ROBGB1" + zlib.compress(self.save(), 1))

    def load_file(self, path):
        data = open(path, "rb").read()
        if data[:6] != b"ROBGB1":
            raise ValueError("%s is not a state written by gambatte.py" % path)
        self.load(data)

    # ---- memory ------------------------------------------------------------
    def area(self, name):
        """(pointer, length) of a memory area of the core: vram rom wram cartram oam hram bgpal sppal.
        The pointer is good only while this Core object exists."""
        if name not in self._areas:
            p, n = C.POINTER(C.c_ubyte)(), C.c_int()
            if not self.lib.gambatte_getmemoryarea(self.g, AREAS[name], C.byref(p), C.byref(n)):
                n.value = 0
            self._areas[name] = (p, n.value)
        return self._areas[name]

    def area_bytes(self, name):
        p, n = self.area(name)
        return C.string_at(p, n) if n else b""

    def u8(self, addr):
        if 0xC000 <= addr < 0xD000:                 # not over the bus: during sprite DMA that gives the byte being copied
            return self.area("wram")[0][addr - 0xC000]
        return self.lib.gambatte_cpuread(self.g, addr & 0xFFFF)

    def u16(self, addr):
        return self.u8(addr) | self.u8(addr + 1) << 8

    def s8(self, addr):
        v = self.u8(addr)
        return v - 256 if v & 0x80 else v

    def read(self, addr, n):
        r = self.lib.gambatte_cpuread
        return bytes(r(self.g, (addr + i) & 0xFFFF) for i in range(n))

    def write(self, addr, data):
        """Poke bus addresses. Meant for RAM: a write below $8000 goes to the mapper."""
        if isinstance(data, int):
            data = bytes([data])
        for i, b in enumerate(data):
            self.lib.gambatte_cpuwrite(self.g, (addr + i) & 0xFFFF, b)

    def wram(self, bank, addr):
        """A WRAM byte by bank: bank 0 is $C000-$CFFF, banks 1-7 are $D000-$DFFF."""
        p, n = self.area("wram")
        return p[(bank << 12) | (addr & 0xFFF)]

    def ram_bytes(self):
        """All work RAM (every bank), then HRAM, then cartridge RAM: for hashing and diffs."""
        return self.area_bytes("wram") + self.area_bytes("hram") + self.area_bytes("cartram")

    def ram_layout(self):
        """[(name, offset in ram_bytes, length)]."""
        out, o = [], 0
        for n in ("wram", "hram", "cartram"):
            ln = self.area(n)[1]
            out.append((n, o, ln))
            o += ln
        return out

    def ram_name(self, i):
        """Name of byte i of ram_bytes(): 'C123', '3:D123' (WRAM bank 3), 'FF8A', 'S1:A123' (cart RAM bank 1)."""
        wl, hl = self.area("wram")[1], self.area("hram")[1]
        if i < wl:
            if i < 0x1000:
                return "%04X" % (0xC000 + i)
            bank = i >> 12
            a = 0xD000 + (i & 0xFFF)
            return "%04X" % a if bank == 1 and not self.cgb else "%d:%04X" % (bank, a)
        i -= wl
        if i < hl:
            return "%04X" % (0xFF80 + i)
        i -= hl
        return "S%d:%04X" % (i >> 13, 0xA000 + (i & 0x1FFF))

    def bank(self, addr=0x4000):
        """The bank mapped at a bus address (ROM, VRAM, cartridge RAM or WRAM)."""
        return self.lib.gambatte_getaddrbank(self.g, addr)

    def regs(self):
        r = (C.c_int * 10)()
        self.lib.gambatte_getregs(self.g, r)
        return {"pc": r[0], "sp": r[1], "af": r[2] << 8 | r[7], "bc": r[3] << 8 | r[4],
                "de": r[5] << 8 | r[6], "hl": r[8] << 8 | r[9]}

    def sram(self):
        n = self.lib.gambatte_getsavedatalength(self.g)
        if n <= 0:
            return b""
        buf = C.create_string_buffer(n)
        self.lib.gambatte_savesavedata(self.g, buf)
        return buf.raw

    # ---- picture -----------------------------------------------------------
    def rgb(self):
        """The last frame drawn as 160x144 RGB bytes."""
        raw = bytes(self._video)
        out = bytearray(W * H * 3)
        out[0::3] = raw[2::4]
        out[1::3] = raw[1::4]
        out[2::3] = raw[0::4]
        return bytes(out)

    def png(self, path, scale=2):
        write_png(path, W, H, self.rgb(), scale)

    # ---- tracing -----------------------------------------------------------
    def watch(self, lo, hi=None, kinds="rw"):
        mask = sum({"x": T_EXEC, "r": T_READ, "w": T_WRITE}[k] for k in kinds)
        if self.lib.rob_trace_watch(lo, lo if hi is None else hi, mask) < 0:
            raise RuntimeError("too many watches")

    def unwatch(self):
        self.lib.rob_trace_unwatch()

    def events(self, clear=True):
        p, lost = C.POINTER(_Event)(), C.c_uint32()
        n = self.lib.rob_trace_events(C.byref(p), C.byref(lost))
        out = [Event(p[i]) for i in range(n)]
        if lost.value:
            print("warning: %d events dropped" % lost.value, file=sys.stderr)
        if clear:
            self.lib.rob_trace_clear_events()
        return out

    def cdl(self):
        return C.string_at(self.lib.rob_trace_cdl(), len(self.rom))

    def forget_data(self):
        """Drop the DATA flags gathered so far (after a boot-time ROM checksum, say)."""
        self.lib.rob_trace_clear_data()

    def readers(self):
        """{data offset: offset of the first instruction that read it, or None if that ran from RAM}."""
        cdl, rd = self.cdl(), self.lib.rob_trace_reader()
        return {i: (None if rd[i] == NOREADER else rd[i]) for i in range(len(cdl)) if cdl[i] & DATA}

    def edges(self):
        """[(from offset, to offset, INDIRECT or FAR)]."""
        p = C.POINTER(C.c_uint32)()
        n = self.lib.rob_trace_edges(C.byref(p))
        return [(p[i * 3], p[i * 3 + 1], p[i * 3 + 2]) for i in range(n)]

    def counting(self, on=True, clear=True):
        self.lib.rob_trace_counting(int(on), int(clear))

    def counts(self):
        """{opcode offset: times executed} while counting was on."""
        n = len(self.rom)
        raw = C.string_at(C.cast(self.lib.rob_trace_count(), C.c_void_p), n * 4)
        vals = struct.unpack("<%dI" % n, raw)
        return {i: v for i, v in enumerate(vals) if v}


def write_png(path, w, h, rgb, scale=1):
    if scale > 1:
        rows = []
        for y in range(h):
            row = rgb[y * w * 3:(y + 1) * w * 3]
            wide = b"".join(row[i:i + 3] * scale for i in range(0, len(row), 3))
            rows.extend([wide] * scale)
        rgb, w, h = b"".join(rows), w * scale, h * scale
    raw = b"".join(b"\0" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def avcheck(rom_path, frames=20000, seed=1, mode=None):
    """Is video=False safe for this game? Play the same random input with and
    without drawing and compare all RAM and the CPU registers every frame, and
    check that a state saved by one loads in the other. Returns the first
    frame that differs, or None."""
    import random
    rng = random.Random(seed)
    a, b = Core(rom_path, video=True, mode=mode), Core(rom_path, video=False, mode=mode)
    p, left = 0, 0
    for f in range(frames):
        if not left:
            p, left = rng.choice((0, 0, A, B, START, RIGHT, LEFT, UP, DOWN, A | RIGHT, SELECT)), rng.choice((1, 3, 10, 40))
        left -= 1
        a.run(p)
        b.run(p)
        if a.ram_bytes() != b.ram_bytes() or a.regs() != b.regs() or a.lag != b.lag:
            return f
        if f % 5000 == 4999:        # swap states across the two cores
            sa, sb = a.save(), b.save()
            a.load(sb)
            b.load(sa)
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--avcheck", action="store_true", help="compare a run with and without video")
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--no-video", action="store_true")
    ap.add_argument("--png")
    a = ap.parse_args()
    if a.avcheck:
        bad = avcheck(a.rom, a.frames)
        print("video off matches video on over %d frames" % a.frames if bad is None else
              "video off DIFFERS from frame %d: do not search this game with video=False" % bad)
        return
    gb = Core(a.rom, trace=a.trace, video=not a.no_video)
    print("%s: %r, %s, %d ROM banks, %d RAM banks, %s, boot ROM %s" % (
        os.path.basename(a.rom), gb.title, gb.board, gb.rom_banks, gb.ram_banks,
        "Game Boy Color" if gb.cgb else "Game Boy", "used" if gb.bios else "not found (starting at $0100)"))
    t = time.time()
    gb.run(0, a.frames)
    dt = time.time() - t
    print("%d frames in %.2fs: %.0f frames a second" % (a.frames, dt, a.frames / dt))
    if a.trace:
        cdl = gb.cdl()
        print("code bytes %d, data bytes %d, edges %d" % (
            sum(1 for b in cdl if b & (CODE | OPERAND)), sum(1 for b in cdl if b & DATA), len(gb.edges())))
    if a.png:
        gb.png(a.png)


if __name__ == "__main__":
    main()
