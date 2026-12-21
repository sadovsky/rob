#!/usr/bin/env python3
"""Check the hooked Stella core against an unhooked one: the same input into
both, RAM and picture compared after every frame.

    compare.py game.a26 [--frames 3000] [--seed 1] [--script "reset*5 >F*60"] [--ref stella_libretro.so]

The reference is stable-retro's prebuilt core, driven through its libretro
interface with nothing of rob's in between; it runs in a process of its own.
The hooked core runs twice, plain and with the tracer attached. The input is
random_input() of stella.py (joysticks, reset and select) unless --script gives
one. The reference has no way to set a paddle position, so a paddle game is
compared with the joystick turning the paddle, as both cores then do it.
"""
import argparse
import ctypes as C
import glob
import hashlib
import multiprocessing
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stella  # noqa: E402


def find_reference():
    for pat in ("~/.local/lib/python3*/site-packages/stable_retro/cores/stella_libretro.so",
                "/usr/lib/python3*/site-packages/stable_retro/cores/stella_libretro.so"):
        got = glob.glob(os.path.expanduser(pat))
        if got:
            return got[0]
    return None


class _Game(C.Structure):
    _fields_ = [("path", C.c_char_p), ("data", C.c_char_p), ("size", C.c_size_t), ("meta", C.c_char_p)]


def run_reference(args):
    """[(RAM, picture digest)] per frame from a libretro Stella."""
    lib_path, rom_path, session = args
    lib = C.CDLL(lib_path)
    now = [0, 0, 0]
    shot = [b""]
    # RETRO_DEVICE_ID_JOYPAD_*: B 0, SELECT 2, START 3, UP 4, DOWN 5, LEFT 6, RIGHT 7
    bit = {0: 16, 4: 1, 5: 2, 6: 4, 7: 8}
    env_t = C.CFUNCTYPE(C.c_bool, C.c_uint, C.c_void_p)
    video_t = C.CFUNCTYPE(None, C.c_void_p, C.c_uint, C.c_uint, C.c_size_t)
    audio_t = C.CFUNCTYPE(None, C.c_int16, C.c_int16)
    batch_t = C.CFUNCTYPE(C.c_size_t, C.c_void_p, C.c_size_t)
    poll_t = C.CFUNCTYPE(None)
    state_t = C.CFUNCTYPE(C.c_int16, C.c_uint, C.c_uint, C.c_uint, C.c_uint)

    def state(port, device, index, ident):
        if ident == 3 and not port:
            return now[1]
        if ident == 2 and not port:
            return now[2]
        return int(bool(now[0] >> 8 * port & bit.get(ident, 0)))

    def video(data, w, h, pitch):
        shot[0] = b"".join(C.string_at(data + y * pitch, w * 4) for y in range(h))
    keep = [env_t(lambda cmd, data: cmd == 10), video_t(video), audio_t(lambda a, b: None),     # 10: SET_PIXEL_FORMAT
            batch_t(lambda d, n: n), poll_t(lambda: None), state_t(state)]
    for name, cb in zip(("environment", "video_refresh", "audio_sample", "audio_sample_batch", "input_poll",
                         "input_state"), keep):
        getattr(lib, "retro_set_" + name)(cb)
    lib.retro_init()
    with open(rom_path, "rb") as f:
        rom = f.read()
    game = _Game(rom_path.encode(), rom, len(rom), None)
    lib.retro_load_game.restype = C.c_bool
    if not lib.retro_load_game(C.byref(game)):
        raise RuntimeError("the reference core refused the ROM")
    lib.retro_get_memory_data.restype = C.c_void_p
    ram = lib.retro_get_memory_data(2)
    out = []
    for p, rs, sl, _, _ in session:
        now[:] = p, rs, sl
        lib.retro_run()
        out.append((C.string_at(ram, 128), hashlib.md5(shot[0]).digest()))
    return out


def run_hooked(args):
    rom_path, session, trace = args
    vcs = stella.Core(rom_path, trace=trace)
    out = []
    for p, rs, sl, _, _ in session:
        vcs.run(p, 1, rs, sl)
        out.append((vcs.ram_bytes()[:128], hashlib.md5(vcs.xrgb()).digest()))
    return out


def scripted(script):
    import lab
    out = []
    for st in lab.steps(script):
        if st[0] != "pad":
            raise SystemExit("compare.py takes button steps only")
        _, p, rs, sl, _, n = st
        out.extend([(p, rs, sl, 0, 0)] * n)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rom")
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--script")
    ap.add_argument("--ref", default=find_reference())
    a = ap.parse_args()
    if not a.ref:
        sys.exit("no reference core found: give --ref")
    session = scripted(a.script) if a.script else stella.random_input(random.Random(a.seed), a.frames)
    with multiprocessing.get_context("spawn").Pool(3, maxtasksperchild=1) as pool:
        ref = pool.apply_async(run_reference, ((a.ref, a.rom, session),))
        plain = pool.apply_async(run_hooked, ((a.rom, session, False),))
        traced = pool.apply_async(run_hooked, ((a.rom, session, True),))
        ref, plain, traced = ref.get(), plain.get(), traced.get()
    name, bad = os.path.basename(a.rom), 0
    for what, got in (("plain", plain), ("traced", traced)):
        for k, part in ((0, "RAM"), (1, "picture")):
            diff = next((i for i in range(len(ref)) if ref[i][k] != got[i][k]), None)
            if diff is not None:
                bad += 1
                print("%s: %s %s DIFFERS from frame %d" % (name, what, part, diff))
    if not bad:
        print("%s: RAM and picture identical over %d frames, plain and traced (%d different pictures)" % (
            name, len(ref), len(set(p for _, p in ref))))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
