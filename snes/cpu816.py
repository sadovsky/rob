#!/usr/bin/env python3
"""Run a LoROM game's own 65C816 code on a copy of its memory (cpu816.c).

Not the console: only the processor, work RAM, the ROM and a handful of
hardware registers. It is for running game logic thousands of times faster
than an emulator, exactly, starting from memory and registers captured in a
real emulator; what it finds should be confirmed there.

    m = Machine("game.sfc")
    m.ram[0:0x20000] = captured_work_ram
    m.set(pc=0x9468, pbr=0x80, a=pad, s=..., p=..., ...)
    why = m.run(stop=0x809468)      # "pc", "spin" (a wait loop), "limit", ...
    m.nmi()                         # deliver the interrupt the loop waits for
    snap = m.save(); m.load(snap)

The C file is compiled with the system C compiler on first use and kept in
~/.cache/rob.
"""
import ctypes
import hashlib
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
WHY = ("limit", "pc", "spin", "wai", "stp", "bad")
REGS = (("a", ctypes.c_uint16), ("x", ctypes.c_uint16), ("y", ctypes.c_uint16), ("s", ctypes.c_uint16),
        ("d", ctypes.c_uint16), ("pc", ctypes.c_uint16), ("pbr", ctypes.c_uint8), ("dbr", ctypes.c_uint8),
        ("p", ctypes.c_uint8), ("e", ctypes.c_uint8))


class Regs(ctypes.Structure):
    _fields_ = list(REGS)


def library():
    src = os.path.join(HERE, "cpu816.c")
    digest = hashlib.sha1(open(src, "rb").read()).hexdigest()[:12]
    cache = os.path.join(os.path.expanduser("~"), ".cache", "rob")
    out = os.path.join(cache, "cpu816-%s.so" % digest)
    if not os.path.exists(out):
        os.makedirs(cache, exist_ok=True)
        tmp = out + ".%d" % os.getpid()
        # with OpenMP the batch calls use every core; without it they still work
        if subprocess.run(["cc", "-O2", "-fopenmp", "-shared", "-fPIC", "-o", tmp, src]).returncode:
            subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-o", tmp, src], check=True)
        os.replace(tmp, out)
    return ctypes.CDLL(out)


class Machine:
    def __init__(self, rom_path):
        self.lib = lib = library()
        data = open(rom_path, "rb").read()
        if len(data) % 0x8000 == 512:           # copier header
            data = data[512:]
        self.rom = data
        self._rom = ctypes.create_string_buffer(data, len(data))
        lib.set_rom(self._rom, len(data))
        self.size = lib.machine_size()
        self.buf = ctypes.create_string_buffer(self.size)
        self.regs = Regs.from_buffer(self.buf)
        self.ram = (ctypes.c_uint8 * 0x20000).from_buffer(self.buf, lib.ram_offset())
        self.sram = (ctypes.c_uint8 * 0x8000).from_buffer(self.buf, lib.sram_offset())
        lib.run.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32, ctypes.POINTER(ctypes.c_uint32)]
        lib.run.restype = ctypes.c_int
        lib.nmi.argtypes = [ctypes.c_void_p]
        lib.irq.argtypes = [ctypes.c_void_p]
        lib.set_joy.argtypes = [ctypes.c_void_p, ctypes.c_uint16]
        lib.set_apu_wait.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        lib.set_timed.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.done = ctypes.c_uint32(0)
        self.instructions = 0

    def set(self, **regs):
        for name, value in regs.items():
            setattr(self.regs, name, value)

    def run(self, limit=5000000, stop=-1):
        """Run until the program counter is `stop` (24-bit), the code waits in a loop
        that changes nothing, or `limit` instructions. Returns why it stopped."""
        why = self.lib.run(self.buf, limit, stop, ctypes.byref(self.done))
        self.instructions += self.done.value
        return WHY[why]

    def joy(self, value):
        """What controller 1's register ($4218) returns."""
        self.lib.set_joy(self.buf, value)

    def timed(self, on=True):
        """Have run() deliver NMI itself, once a frame by its clock."""
        self.lib.set_timed(self.buf, 1 if on else 0)

    def apu_wait(self, cycles):
        """Clock cycles the sound chip takes to echo each byte of an upload."""
        self.lib.set_apu_wait(self.buf, cycles)

    def nmi(self):
        self.lib.nmi(self.buf)

    def irq(self):
        self.lib.irq(self.buf)

    @property
    def pc24(self):
        return self.regs.pbr << 16 | self.regs.pc

    def save(self):
        return self.buf.raw

    def load(self, snap):
        ctypes.memmove(self.buf, snap, self.size)

    def word(self, addr):
        a = addr & 0x1FFFF
        return self.ram[a] | self.ram[a + 1] << 8

    def byte(self, addr):
        return self.ram[addr & 0x1FFFF]


class Batch:
    """Step many machines at once, for searches (needs numpy). Machines are rows of
    a uint8 array, each `size` bytes: Machine.save() gives one row.

        b = Batch(machine, stop=0x809468, fields=[0x7E0AF6, ...], set_a=True)
        seen, why = b.look(parents, values)       # seen[parent, value, field]
        children = b.make(parents, parent_of, value_of)

    look() keeps nothing, so a search can see every child, choose, and have only
    the chosen ones made."""

    def __init__(self, machine, stop, fields, set_a=False, limit=80000000):
        import numpy
        self.np, self.lib, self.size = numpy, machine.lib, machine.size
        self.stop, self.set_a, self.limit = stop, int(set_a), limit
        self.fields = numpy.array(fields, dtype=numpy.uint32)
        P = ctypes.c_void_p
        self.lib.batch_look.argtypes = [P, ctypes.c_uint32, ctypes.c_uint32, P, ctypes.c_uint32, ctypes.c_int32,
                                        ctypes.c_uint32, ctypes.c_int, P, ctypes.c_uint32, P, P]
        self.lib.batch_make.argtypes = [P, ctypes.c_uint32, P, P, ctypes.c_uint32, ctypes.c_int32,
                                        ctypes.c_uint32, ctypes.c_int, P, ctypes.c_uint32]
        self.lib.batch_look.restype = self.lib.batch_make.restype = None

    def rows(self, snaps):
        """An array of machines from a list of Machine.save() results."""
        np = self.np
        return np.frombuffer(b"".join(snaps), dtype=np.uint8).reshape(len(snaps), self.size).copy()

    def look(self, parents, values):
        np = self.np
        values = np.ascontiguousarray(values, dtype=np.uint16)
        parents = np.ascontiguousarray(parents)
        n, nv, nf = len(parents), len(values), len(self.fields)
        out = np.zeros((n, nv, nf), dtype=np.uint16)
        why = np.zeros((n, nv), dtype=np.uint8)
        self.lib.batch_look(parents.ctypes.data, n, self.size, values.ctypes.data, nv, self.stop, self.limit,
                            self.set_a, self.fields.ctypes.data, nf, out.ctypes.data, why.ctypes.data)
        return out, why

    def make(self, parents, parent_of, value_of):
        np = self.np
        parents = np.ascontiguousarray(parents)
        parent_of = np.ascontiguousarray(parent_of, dtype=np.uint32)
        value_of = np.ascontiguousarray(value_of, dtype=np.uint16)
        out = np.empty((len(parent_of), self.size), dtype=np.uint8)
        self.lib.batch_make(parents.ctypes.data, self.size, parent_of.ctypes.data, value_of.ctypes.data,
                            len(parent_of), self.stop, self.limit, self.set_a, out.ctypes.data, self.size)
        return out
