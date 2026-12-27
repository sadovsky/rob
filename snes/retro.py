#!/usr/bin/env python3
"""Drive a libretro SNES core from Python: frames, pad, memory, states.

A plain core with no debugger attached runs several times faster than Mesen
with a script loaded, and its states are saved and loaded in memory. Useful
for searches that play many short variations; confirm what they find in the
reference emulator, since cores differ in timing.

    core = Core("snes9x_libretro.so", "game.sfc")
    core.run(pad("B>"))            # one video frame with these buttons held
    core.word(0x7E0AF6)            # work RAM by bus address
    state = core.save(); core.load(state)

Buttons are given as the 16-bit word the game reads from $4218 (see tas.pad).
There is no hook on the game's own controller read here; a caller that counts
reads rather than frames has to watch a counter the game keeps in RAM.

    retro.py core.so game.sfc [--frames 3000]     # speed check
"""
import argparse
import ctypes
import struct
import sys
import time

# libretro joypad ids 0..11 as bits of the $4218 word
ID_BITS = (0x8000, 0x4000, 0x2000, 0x1000, 0x0800, 0x0400, 0x0200, 0x0100, 0x0080, 0x0040, 0x0020, 0x0010)
ENV_SET_PIXEL_FORMAT, ENV_GET_SYSTEM_DIRECTORY, ENV_GET_VARIABLE, ENV_GET_VARIABLE_UPDATE = 10, 9, 15, 17
ENV_GET_SAVE_DIRECTORY, ENV_GET_CAN_DUPE = 31, 3
ENV_GET_AUDIO_VIDEO_ENABLE = 47 | 0x10000
MEMORY_SYSTEM_RAM, MEMORY_SAVE_RAM = 2, 0


class GameInfo(ctypes.Structure):
    _fields_ = [("path", ctypes.c_char_p), ("data", ctypes.c_void_p),
                ("size", ctypes.c_size_t), ("meta", ctypes.c_char_p)]


ENV_CB = ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_uint, ctypes.c_void_p)
VIDEO_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint, ctypes.c_size_t)
AUDIO_CB = ctypes.CFUNCTYPE(None, ctypes.c_int16, ctypes.c_int16)
AUDIO_BATCH_CB = ctypes.CFUNCTYPE(ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)
POLL_CB = ctypes.CFUNCTYPE(None)
STATE_CB = ctypes.CFUNCTYPE(ctypes.c_int16, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint)


class Core:
    def __init__(self, core_path, rom_path):
        self.lib = lib = ctypes.CDLL(core_path)
        self.pad = 0
        self.frames = 0
        self._dir = ctypes.c_char_p(b".")

        self.video = None        # set to f(bytes, width, height, pitch) to receive each frame
        self.audio = None        # set to f(bytes) to receive sound: 16-bit stereo samples
        self.pixel_format = 0    # 0 = 0RGB1555, 1 = XRGB8888, 2 = RGB565 (as libretro numbers them)
        self._last = None
        self.av_enable = None    # set to 2 and a core that asks draws no picture (bit 0 video, bit 1 sound)

        def env(cmd, data):
            if cmd == ENV_GET_AUDIO_VIDEO_ENABLE and self.av_enable is not None:
                ctypes.cast(data, ctypes.POINTER(ctypes.c_int))[0] = self.av_enable
                return True
            if cmd == ENV_SET_PIXEL_FORMAT:
                self.pixel_format = ctypes.cast(data, ctypes.POINTER(ctypes.c_int))[0]
                return True
            if cmd == ENV_GET_CAN_DUPE:
                ctypes.cast(data, ctypes.POINTER(ctypes.c_bool))[0] = True
                return True
            if cmd in (ENV_GET_SYSTEM_DIRECTORY, ENV_GET_SAVE_DIRECTORY):
                ctypes.cast(data, ctypes.POINTER(ctypes.c_char_p))[0] = self._dir
                return True
            if cmd == ENV_GET_VARIABLE_UPDATE:
                ctypes.cast(data, ctypes.POINTER(ctypes.c_bool))[0] = False
                return True
            return False

        def state(port, device, index, ident):
            if port == 0 and device == 1 and ident < 12:
                return 1 if self.pad & ID_BITS[ident] else 0
            return 0

        # keep the callback objects alive for as long as the core is
        def video(data, width, height, pitch):
            if self.video:
                if data:                       # no data: the frame is the same as the last
                    self._last = (ctypes.string_at(data, pitch * height), width, height, pitch)
                if self._last:
                    self.video(*self._last)

        def audio_batch(data, frames):
            if self.audio:
                self.audio(ctypes.string_at(data, frames * 4))
            return frames

        self._cbs = (ENV_CB(env), VIDEO_CB(video), AUDIO_CB(lambda *a: None),
                     AUDIO_BATCH_CB(audio_batch), POLL_CB(lambda: None), STATE_CB(state))
        lib.retro_set_environment(self._cbs[0])
        lib.retro_set_video_refresh(self._cbs[1])
        lib.retro_set_audio_sample(self._cbs[2])
        lib.retro_set_audio_sample_batch(self._cbs[3])
        lib.retro_set_input_poll(self._cbs[4])
        lib.retro_set_input_state(self._cbs[5])
        lib.retro_init()
        self._rom = open(rom_path, "rb").read()
        info = GameInfo(rom_path.encode(), ctypes.cast(ctypes.c_char_p(self._rom), ctypes.c_void_p),
                        len(self._rom), None)
        lib.retro_load_game.argtypes = [ctypes.POINTER(GameInfo)]
        lib.retro_load_game.restype = ctypes.c_bool
        if not lib.retro_load_game(ctypes.byref(info)):
            raise RuntimeError("the core would not load %s" % rom_path)
        lib.retro_set_controller_port_device(0, 1)
        lib.retro_serialize_size.restype = ctypes.c_size_t
        lib.retro_serialize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.retro_serialize.restype = ctypes.c_bool
        lib.retro_unserialize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.retro_unserialize.restype = ctypes.c_bool
        lib.retro_get_memory_data.restype = ctypes.c_void_p
        lib.retro_get_memory_size.restype = ctypes.c_size_t
        self.state_size = lib.retro_serialize_size()
        size = lib.retro_get_memory_size(MEMORY_SYSTEM_RAM)
        self.ram = (ctypes.c_uint8 * size).from_address(lib.retro_get_memory_data(MEMORY_SYSTEM_RAM))

    def av_info(self):
        """(frames a second, sound samples a second) as the core reports them."""
        buf = (ctypes.c_uint8 * 64)()
        self.lib.retro_get_system_av_info(buf)
        fps, rate = struct.unpack_from("<dd", bytes(buf), 24)     # after 5 ints + padding
        return fps, rate

    def run(self, pad=0, frames=1):
        """Hold `pad` and run this many video frames."""
        self.pad = pad
        for _ in range(frames):
            self.lib.retro_run()
        self.frames += frames

    def save(self):
        buf = ctypes.create_string_buffer(self.state_size)
        if not self.lib.retro_serialize(buf, self.state_size):
            raise RuntimeError("the core could not save a state")
        return (buf, self.frames)

    def load(self, state):
        if not self.lib.retro_unserialize(state[0], self.state_size):
            raise RuntimeError("the core could not load a state")
        self.frames = state[1]

    # work RAM by bus address ($7E0000-$7FFFFF) or plain offset
    def read(self, addr, n=1):
        a = addr & 0x1FFFF
        return bytes(self.ram[a:a + n])

    def byte(self, addr):
        return self.ram[addr & 0x1FFFF]

    def word(self, addr):
        a = addr & 0x1FFFF
        return self.ram[a] | self.ram[a + 1] << 8

    def write(self, addr, data):
        a = addr & 0x1FFFF
        for i, b in enumerate(data):
            self.ram[a + i] = b


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("core")
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    a = ap.parse_args()
    core = Core(a.core, a.rom)
    t = time.time()
    core.run(0, a.frames)
    dt = time.time() - t
    print("%d frames in %.2f s: %.0f frames a second" % (a.frames, dt, a.frames / dt))
    s = core.save()
    t = time.time()
    for _ in range(200):
        core.load(s)
    print("state %d bytes, load %.3f ms" % (core.state_size, (time.time() - t) * 5))
    t = time.time()
    for _ in range(200):
        core.save()
    print("save %.3f ms" % ((time.time() - t) * 5))


if __name__ == "__main__":
    sys.exit(main())
