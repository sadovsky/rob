#!/usr/bin/env python3
"""Drive an Atari 2600 game in the Stella core from Python: frames,
controllers, memory, states, pictures, and execution tracing.

    from stella import Core, joy
    vcs = Core("game.a26")               # fast: no tracer
    vcs.run(joy("F>"), 2)                # two frames with fire and right held
    vcs.u8(0x80)                         # RIOT RAM $80-$FF (or cartridge RAM, $1080 up)
    s = vcs.save(); vcs.load(s)
    vcs.png("shot.png")

    vcs = Core("game.a26", trace=True)   # sees every instruction and bus access
    vcs.watch(0x1B, 0x1C, "w")           # log writes to GRP0 and GRP1
    vcs.run(0, 60)
    for e in vcs.events(): print(e)      # frame, scanline, colour clock, pc, addr, value, registers
    vcs.cdl()                            # per ROM byte: 1 code, 2 data, 4 indirect target, 8 operand

A joystick is a bit set: U=1 D=2 L=4 R=8 F(ire)=16, for controller 1; add
`<< 8` (or `joy("2F")`) for controller 2. `run` also takes the console's reset
and select buttons; the levers and the paddles are attributes that stay as set:

    vcs.color, vcs.diff[0], vcs.diff[1]  # 1 = colour / A (pro), 0 = b/w / B (amateur)
    vcs.paddle[0] = 128                  # 0-255 (0 is most resistance, usually the left end); None: not driven
    vcs.padfire = 1                      # bit per paddle, 0-3

The core is Stella 3.9.3 (build_core.sh). It fills RAM, the CPU registers and
the RIOT timer with random numbers at power-on, from a generator whose seed is
the constant 543 in this build, so every run from power-on is the same and
replays are exact. (Real consoles, and newer Stella versions, differ from
power-on to power-on: a game that depends on uninitialised RAM will show it.)

Frames: one `run` step ends where the game ends its VSYNC, as in Stella, or
after 290 lines without one. Scanline 0 is therefore the first line after
VSYNC; picture row 0 of the PNG is scanline `ystart`. Colour clocks run 0-227
in a line: 0-67 are horizontal blank, and picture column x is clock 68+x.

One Core per process: the core keeps its console in a static.

    stella.py game.a26 [--frames 3000] [--trace]       # what the cartridge is, and a speed check
    stella.py game.a26 --check                         # is play after loading a state the same as uninterrupted play?
"""
import argparse
import ctypes as C
import hashlib
import os
import random
import struct
import sys
import time
import zlib

CORE_DIR = os.environ.get("STELLA_CORE_DIR", os.path.expanduser("~/code/rob-data/tools/stella"))
LIB = "libstella_rob.so"

UP, DOWN, LEFT, RIGHT, FIRE = 1, 2, 4, 8, 16
_LETTERS = {"U": UP, "^": UP, "D": DOWN, "v": DOWN, "L": LEFT, "<": LEFT, "R": RIGHT, ">": RIGHT, "F": FIRE}
T_EXEC, T_READ, T_WRITE = 1, 2, 4
CODE, DATA, TARGET, OPERAND = 1, 2, 4, 8
INDIRECT, FAR = 1, 2
NOREADER = 0xFFFFFFFF
LINES = 384
VSYNC, VBLANK, PICTURE, OVERSCAN = 1, 2, 4, 8
USES = ["GRP0", "GRP1", "PF", "COLUP", "COLUPF", "COLUBK", "audio", "motion", "control", "pointer", "jump", "timer"]


def joy(buttons):
    """'F>' -> FIRE | RIGHT; a leading 2 means controller 2. Also accepts an int."""
    if isinstance(buttons, int):
        return buttons
    v = 0
    for part in buttons.split("+"):
        shift = 0
        if part[:1] == "2":
            shift, part = 8, part[1:]
        for ch in part:
            if ch in _LETTERS:
                v |= _LETTERS[ch] << shift
            elif ch not in " .":
                raise ValueError("unknown joystick direction %r" % ch)
    return v


class _Input(C.Structure):
    _fields_ = [("joy", C.c_uint8 * 2), ("reset", C.c_uint8), ("select", C.c_uint8), ("color", C.c_uint8),
                ("diff", C.c_uint8 * 2), ("padfire", C.c_uint8), ("paddle", C.c_int16 * 4)]


class _Event(C.Structure):
    _fields_ = [("frame", C.c_uint32), ("pc", C.c_uint32), ("pcoff", C.c_uint32), ("addr", C.c_uint32),
                ("value", C.c_uint32), ("off", C.c_int32), ("line", C.c_uint16), ("clock", C.c_uint16),
                ("type", C.c_uint8), ("a", C.c_uint8), ("x", C.c_uint8), ("y", C.c_uint8), ("sp", C.c_uint8),
                ("p", C.c_uint8), ("pad", C.c_uint8 * 2)]


class _Beam(C.Structure):
    _fields_ = [("lines", C.c_uint32 * (LINES // 32)), ("clo", C.c_uint8), ("chi", C.c_uint8), ("phase", C.c_uint8),
                ("seen", C.c_uint8)]


class Event:
    """One watched access. `pc` is the bus address of the instruction, `pcoff`
    its ROM file offset (None when it ran from RAM); `addr` the address with
    its mirrors folded away, `off` the ROM offset behind it or None; `line`
    and `clock` where the beam was at the access itself. The registers are
    those before the instruction."""
    __slots__ = ("frame", "pc", "pcoff", "type", "addr", "off", "value", "line", "clock", "a", "x", "y", "sp", "p")

    def __init__(self, e):
        self.frame, self.pc, self.type, self.addr, self.value = e.frame, e.pc, e.type, e.addr, e.value
        self.pcoff = None if e.pcoff == 0xFFFFFFFF else e.pcoff
        self.off = None if e.off < 0 else e.off
        self.line, self.clock = e.line, e.clock
        self.a, self.x, self.y, self.sp, self.p = e.a, e.x, e.y, e.sp, e.p

    def __repr__(self):
        t = {T_EXEC: "x", T_READ: "r", T_WRITE: "w"}[self.type]
        return "<f%d line %d clock %d pc=%04X %s %04X=%02X a=%02X x=%02X y=%02X sp=%02X p=%02X>" % (
            self.frame, self.line, self.clock, self.pc, t, self.addr, self.value, self.a, self.x, self.y, self.sp, self.p)


_lib = None


def _load_lib():
    global _lib
    if _lib is not None:
        return _lib
    path = os.path.join(CORE_DIR, LIB)
    if not os.path.exists(path):
        sys.exit("%s not found: run atari2600/build_core.sh" % path)
    lib = C.CDLL(path)
    U, P = C.c_uint32, C.POINTER
    sigs = {
        "rob_load": (C.c_int, [C.c_char_p, U, C.c_char_p, C.c_char_p, C.c_char_p]), "rob_info": (C.c_char_p, []),
        "rob_run": (None, [P(_Input)]), "rob_ram": (P(C.c_uint8), []), "rob_cart_ram": (P(C.c_uint8), [P(U)]),
        "rob_size": (None, [P(U), P(U)]), "rob_picture": (None, [P(U)]), "rob_scanlines": (U, []),
        "rob_regs": (None, [P(U)]), "rob_save": (U, [C.c_void_p, U]), "rob_restore": (C.c_int, [C.c_char_p, U]),
        "rob_trace_init": (None, [U]), "rob_trace_break": (None, []), "rob_trace_cdl": (P(C.c_uint8), []),
        "rob_trace_branches": (P(C.c_uint8), []), "rob_trace_reader": (P(U), []), "rob_trace_count": (P(U), []),
        "rob_trace_uses": (P(U), []), "rob_trace_slots": (P(U), []), "rob_trace_addrs": (P(C.c_uint16), []),
        "rob_trace_beams": (P(_Beam), [C.c_int]), "rob_trace_clear_data": (None, []),
        "rob_trace_counting": (None, [C.c_int, C.c_int]), "rob_trace_edges": (U, [P(P(U))]),
        "rob_trace_jumps": (U, [P(P(U))]), "rob_trace_frame": (None, [U]),
        "rob_trace_watch": (C.c_int, [U, U, C.c_int, C.c_int]), "rob_trace_unwatch": (None, []),
        "rob_trace_events": (U, [P(P(_Event)), P(U)]), "rob_trace_clear_events": (None, []),
    }
    for name, (res, args) in sigs.items():
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    _lib = lib
    return lib


_made = False


class _NoTrace:
    """The library of a Core made without trace=True: its rob_trace_* calls raise."""

    def __init__(self, lib):
        self._lib = lib

    def __getattr__(self, name):
        if name.startswith("rob_trace_"):
            raise RuntimeError(f"{name}: this Core has no tracer; make it with Core(rom, trace=True)")
        fn = getattr(self._lib, name)
        setattr(self, name, fn)
        return fn


class Core:
    def __init__(self, rom_path, trace=False, controllers=None, scheme=None, event_cap=1 << 20):
        """controllers: "joystick", "paddles" or "driving" (left and right turn it), for both ports, or a
        pair; by default what Stella's table of known cartridges says.
        scheme: a bank-switching scheme ("F8", "E0"...) instead of the one
        Stella detects."""
        global _made
        if _made:
            raise RuntimeError("one Core per process: the core keeps its console in a static")
        _made = True
        lib = self.lib = _load_lib()
        self.rom_path = rom_path
        self.rom = open(rom_path, "rb").read()
        if isinstance(controllers, str):
            controllers = (controllers, controllers)
        left, right = controllers or ("", "")
        if not lib.rob_load(self.rom, len(self.rom), left.upper().encode(), right.upper().encode(),
                            (scheme or "").upper().encode()):
            raise RuntimeError("the core refused %s" % rom_path)
        self.info = dict(ln.split("=", 1) for ln in lib.rob_info().decode("latin-1").splitlines())
        self.scheme = self.info["scheme"]
        self.paddles = "Paddles" in (self.info["left"], self.info["right"])
        self.ystart = int(self.info["ystart"])
        sw = int(self.info["switches"])
        self.color, self.diff = sw >> 3 & 1, [sw >> 6 & 1, sw >> 7 & 1]
        self.paddle = [None] * 4
        self.padfire = 0
        self._in = _Input()
        self.frame = 0
        self._ram = lib.rob_ram()
        n = C.c_uint32()
        self._cart = lib.rob_cart_ram(C.byref(n))
        self.cart_ram_size = n.value
        self._statelen = lib.rob_save(None, 0) + 64
        self._statebuf = C.create_string_buffer(self._statelen)
        self._power_on = self.save()
        self.trace = trace
        if trace:
            lib.rob_trace_init(event_cap)
        else:                       # the tracer's arrays do not exist: say so instead of crashing
            self.lib = _NoTrace(lib)

    # ---- running -----------------------------------------------------------
    def run(self, pad=0, frames=1, reset=False, select=False):
        v = joy(pad)
        i = self._in
        i.joy[0], i.joy[1] = v & 0xFF, v >> 8 & 0xFF
        i.reset, i.select, i.color = int(reset), int(select), int(self.color)
        i.diff[0], i.diff[1] = self.diff
        i.padfire = self.padfire
        for k in range(4):
            i.paddle[k] = -1 if self.paddle[k] is None else self.paddle[k]
        ref = C.byref(i)
        for _ in range(frames):
            if self.trace:
                self.lib.rob_trace_frame(self.frame)
            self.lib.rob_run(ref)
            self.frame += 1

    def power(self):
        """Switch the console off and on: back to the state right after loading, levers and paddles left alone."""
        keep = self.color, list(self.diff), list(self.paddle)
        self.load(self._power_on)
        self.color, self.diff, self.paddle = keep

    # ---- states ------------------------------------------------------------
    def save(self):
        n = self.lib.rob_save(self._statebuf, self._statelen)
        if not n or n > self._statelen:
            raise RuntimeError("state save failed")
        pads = [-1 if p is None else p for p in self.paddle]
        return struct.pack("<I4B4h", self.frame, self.color, self.diff[0], self.diff[1], self.padfire, *pads) + \
            C.string_at(self._statebuf, n)

    def load(self, state):
        h = struct.unpack_from("<I4B4h", state)
        body = state[16:]
        if not self.lib.rob_restore(body, len(body)):
            raise RuntimeError("state load failed")
        self.frame, self.color, self.diff, self.padfire = h[0], h[1], [h[2], h[3]], h[4]
        self.paddle = [None if p < 0 else p for p in h[5:9]]

    def save_file(self, path):
        with open(path, "wb") as f:
            f.write(b"ROB261" + zlib.compress(self.save(), 1))

    def load_file(self, path):
        with open(path, "rb") as f:
            data = f.read()
        if data[:6] != b"ROB261":
            raise ValueError("%s is not a state written by stella.py" % path)
        self.load(zlib.decompress(data[6:]))

    # ---- memory ------------------------------------------------------------
    def _cell(self, addr):
        a = addr & 0x1FFF
        if not a & 0x1000 and a & 0x80 and not a & 0x200:
            return self._ram, a & 0x7F
        if a & 0x1000 and (a & 0xFFF) < 2 * self.cart_ram_size:
            return self._cart, a & 0x7F
        raise ValueError("$%04X is not RAM" % addr)

    def u8(self, addr):
        """A RAM byte: $80-$FF or a mirror, or cartridge RAM. Registers are not read: that would change them."""
        p, i = self._cell(addr)
        return p[i]

    def read(self, addr, n):
        return bytes(self.u8(addr + i) for i in range(n))

    def write(self, addr, data):
        """Poke RAM."""
        if isinstance(data, int):
            data = bytes([data])
        for i, b in enumerate(data):
            p, k = self._cell(addr + i)
            p[k] = b

    def ram_bytes(self):
        """RIOT RAM, then cartridge RAM: for hashing and diffs."""
        return C.string_at(self._ram, 128) + (C.string_at(self._cart, self.cart_ram_size) if self.cart_ram_size else b"")

    def ram_name(self, i):
        """Name of byte i of ram_bytes(): '80'-'FF', 'S00'-'S7F' for cartridge RAM."""
        return "%02X" % (0x80 + i) if i < 128 else "S%02X" % (i - 128)

    def regs(self):
        r = (C.c_uint32 * 6)()
        self.lib.rob_regs(r)
        return dict(zip(("pc", "a", "x", "y", "sp", "p"), r))

    def scanlines(self):
        """Lines in the last frame (262 for a well-behaved NTSC game)."""
        return self.lib.rob_scanlines()

    # ---- picture -----------------------------------------------------------
    def size(self):
        w, h = C.c_uint32(), C.c_uint32()
        self.lib.rob_size(C.byref(w), C.byref(h))
        return w.value, h.value

    def xrgb(self):
        """The last frame as the core gives it to a front end: 160 x height 32-bit pixels."""
        w, h = self.size()
        buf = (C.c_uint32 * (w * h))()
        self.lib.rob_picture(buf)
        return bytes(buf)

    def rgb(self, wide=True):
        """(width, height, RGB bytes); each TIA pixel drawn two wide unless wide=False."""
        w, h = self.size()
        raw = self.xrgb()
        k = 2 if wide else 1
        out = bytearray(w * h * 3 * k)
        for c, src in ((0, 2), (1, 1), (2, 0)):
            for j in range(k):
                out[c + 3 * j::3 * k] = raw[src::4]
        return w * k, h, bytes(out)

    def png(self, path, scale=2):
        w, h, rgb = self.rgb()
        write_png(path, w, h, rgb, scale)

    # ---- tracing -----------------------------------------------------------
    def watch(self, lo, hi=None, kinds="rw", rom=False):
        """Log accesses to addresses with their mirrors folded away: TIA write
        registers $00-$3F, TIA read registers $00-$0F, RAM $80-$FF, RIOT
        $280-$297, cartridge $1000-$1FFF. With rom=True lo and hi are file offsets."""
        mask = sum({"x": T_EXEC, "r": T_READ, "w": T_WRITE}[k] for k in kinds)
        if self.lib.rob_trace_watch(lo, lo if hi is None else hi, mask, int(rom)) < 0:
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

    def _arr(self, fn, fmt, size):
        n = len(self.rom)
        return struct.unpack("<%d%s" % (n, fmt), C.string_at(C.cast(fn(), C.c_void_p), n * size))

    def cdl(self):
        return C.string_at(self.lib.rob_trace_cdl(), len(self.rom))

    def branches(self):
        """Per ROM byte: 1 a branch there was taken, 2 it was not; 4 a page-zero
        indexed access reached a register, 8 RAM."""
        return C.string_at(self.lib.rob_trace_branches(), len(self.rom))

    def forget_data(self):
        self.lib.rob_trace_clear_data()

    def readers(self):
        """{data offset: offset of the first instruction that read it, or None if that ran from RAM}."""
        cdl, rd = self.cdl(), self._arr(self.lib.rob_trace_reader, "I", 4)
        return {i: (None if rd[i] == NOREADER else rd[i]) for i in range(len(cdl)) if cdl[i] & DATA}

    def uses(self):
        """{data offset: bit set}: bit i is USES[i], bit 16+i the same after and/ora/eor/shifts."""
        return {i: v for i, v in enumerate(self._arr(self.lib.rob_trace_uses, "I", 4)) if v}

    def addrs(self):
        return self._arr(self.lib.rob_trace_addrs, "H", 2)

    def slots(self):
        """E0 only: {opcode offset: (slice in window 0, 1, 2)}, None where it varied."""
        out = {}
        for i, v in enumerate(self._arr(self.lib.rob_trace_slots, "I", 4)):
            if v:
                out[i] = tuple(None if v >> 4 * k & 15 == 15 else v >> 4 * k & 15 for k in range(3))
        return out

    def beams(self):
        """{opcode offset: (phase bits, first clock, last clock, line bit set as an int)}.
        From regular frames; an instruction that ran in none (power-on code) has phase bit 16 set."""
        p, odd = self.lib.rob_trace_beams(0), self.lib.rob_trace_beams(1)
        out = {}
        for i, b in enumerate(self.cdl()):
            if b & CODE:
                e = p[i] if p[i].seen else odd[i]
                out[i] = (e.phase | (0 if p[i].seen else 16), e.clo, e.chi, int.from_bytes(bytes(e.lines), "little"))
        return out

    def _list(self, fn, k):
        p = C.POINTER(C.c_uint32)()
        n = fn(C.byref(p))
        return [tuple(p[i * k + j] for j in range(k)) for i in range(n)]

    def edges(self):
        """[(from offset, to offset, INDIRECT or FAR)]."""
        return self._list(self.lib.rob_trace_edges, 3)

    def jumps(self):
        """[(from, offset of the target's low byte, of its high byte, target, 1 for rts / 0 for jmp (ind))]."""
        return self._list(self.lib.rob_trace_jumps, 5)

    def counting(self, on=True, clear=True):
        self.lib.rob_trace_counting(int(on), int(clear))

    def counts(self):
        """{opcode offset: times executed} while counting was on."""
        return {i: v for i, v in enumerate(self._arr(self.lib.rob_trace_count, "I", 4)) if v}


def write_png(path, w, h, rgb, scale=1):
    if scale > 1:
        rows = []
        for y in range(h):
            row = rgb[y * w * 3:(y + 1) * w * 3]
            rows.extend([b"".join(row[i:i + 3] * scale for i in range(0, len(row), 3))] * scale)
        rgb, w, h = b"".join(rows), w * scale, h * scale
    raw = b"".join(b"\0" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def random_input(rng, frames, paddles=False):
    """[(joystick bits, reset, select, padfire, paddle position)] for a repeatable random session."""
    out = []
    pos, goal = 128, 128
    while len(out) < frames:
        r = rng.random()
        n = rng.choice((1, 3, 8, 20, 50))
        p, rs, sl = 0, 0, 0
        if r < 0.03:
            rs, n = 1, 4
        elif r < 0.05:
            sl, n = 1, 4
        elif r < 0.9:
            p = rng.choice((UP, DOWN, LEFT, RIGHT, RIGHT, LEFT, UP | RIGHT, DOWN | LEFT, 0)) | rng.choice((0, 0, FIRE))
            p |= rng.choice((0, 0, UP, DOWN, LEFT, RIGHT, FIRE)) << 8
        goal = rng.randrange(256)
        for _ in range(n):
            pos += max(-12, min(12, goal - pos))
            out.append((p, rs, sl, int(bool(p & FIRE)), pos))
    return out[:frames]


def check(rom_path, frames=3000, every=150):
    """Play random input straight through, then again from states saved on the
    way (each replays `every` frames), comparing RAM, registers, line count
    and picture on every frame. Returns the first (state frame, frame) that differs."""
    vcs = Core(rom_path)
    session = random_input(random.Random(1), frames)

    def step(i):
        p, rs, sl, pf, pos = session[i]
        if vcs.paddles:
            vcs.paddle, vcs.padfire = [pos] * 4, pf
        vcs.run(p, 1, rs, sl)
        return hashlib.md5(vcs.ram_bytes() + repr(vcs.regs()).encode() + bytes([vcs.scanlines() & 255]) + vcs.xrgb()).digest()
    states, want = [], []
    for i in range(frames):
        if i % every == 0:
            states.append(vcs.save())
        want.append(step(i))
    for k in reversed(range(len(states))):
        vcs.load(states[k])
        for i in range(k * every, min(frames, (k + 1) * every)):
            if step(i) != want[i]:
                return k * every, i
    vcs.power()
    for i in range(min(frames, 600)):
        if step(i) != want[i]:
            return "power", i
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--check", action="store_true", help="compare play from saved states with uninterrupted play")
    ap.add_argument("--trace", action="store_true")
    ap.add_argument("--controllers")
    ap.add_argument("--scheme")
    ap.add_argument("--png")
    a = ap.parse_args()
    if a.check:
        bad = check(a.rom, a.frames)
        print("states replay exactly over %d frames" % a.frames if bad is None else
              "play from the state at frame %s DIFFERS at frame %s" % bad)
        return 0 if bad is None else 1
    vcs = Core(a.rom, trace=a.trace, controllers=a.controllers, scheme=a.scheme)
    print("%s: %s, %d bytes, %s and %s, %s" % (os.path.basename(a.rom), vcs.info["about"].strip(), len(vcs.rom),
                                               vcs.info["left"], vcs.info["right"], vcs.info["format"]))
    t = time.time()
    vcs.run(0, a.frames)
    dt = time.time() - t
    print("%d frames in %.2fs: %.0f frames a second; %d lines in the last frame" % (a.frames, dt, a.frames / dt,
                                                                                    vcs.scanlines()))
    if a.trace:
        cdl = vcs.cdl()
        print("code bytes %d, data bytes %d, edges %d" % (
            sum(1 for b in cdl if b & (CODE | OPERAND)), sum(1 for b in cdl if b & DATA), len(vcs.edges())))
    if a.png:
        vcs.png(a.png)


if __name__ == "__main__":
    sys.exit(main())
