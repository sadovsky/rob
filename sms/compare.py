#!/usr/bin/env python3
"""Check that the hooks and rob's front end change nothing: play random input
in this folder's core, once with the tracer off and once with it on, and in an
unhooked build of the same revision (genesis/build_bizhawk_core.sh) driven
through the Genesis tools' front end, and compare RAM after every frame and
the picture now and then.

    compare.py game.sms [game.gg ...] [--frames 1500]
"""
import argparse
import importlib.util
import os
import random
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gpgx  # noqa: E402

REF = os.path.expanduser("~/code/rob-data/tools/libretro/genesis-bizhawk/genesis_plus_gx_libretro.so")


def reference(path):
    spec = importlib.util.spec_from_file_location("md_retro", os.path.join(HERE, "..", "genesis", "retro.py"))
    md = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(md)
    with tempfile.TemporaryDirectory() as d:        # a plain name: the core goes by the extension alone
        p = os.path.join(d, "game" + os.path.splitext(path)[1].lower())
        shutil.copy(path, p)
        core = md.Core(p, core=REF, video=True, variables={k.encode(): v.encode() for k, v in gpgx.VARS.items()})
    for port in (0, 1):
        core.lib.retro_set_controller_port_device(port, 2 + 1 << 8 | 1)     # 2-button pad
    bits = {gpgx.U: md.U, gpgx.D: md.D, gpgx.L: md.L, gpgx.R: md.R, gpgx.B1: md.B, gpgx.B2: md.CC, gpgx.S: md.S}
    return core, lambda v: sum(b for a, b in bits.items() if v & a)


def compare(path, frames, seed=1):
    ref, conv = reference(path)
    mine = [gpgx.Core(path, video=True), gpgx.Core(path, video=True, trace=True)]
    rng = random.Random(seed)
    n = 0
    while n < frames:
        p = rng.choice((0, 0, gpgx.S, gpgx.B1, gpgx.B2, rng.randrange(64), rng.randrange(128)))
        for _ in range(rng.choice((1, 2, 5, 20))):
            ref.run(conv(p))
            want = bytes(ref.ram)[:0x2000]
            for i, c in enumerate(mine):
                c.run(p)
                if c.ram_bytes() != want:
                    return "RAM differs at frame %d (%s)" % (n, "tracer on" if i else "tracer off")
            if n % 100 == 0 and any(c.rgb() != ref.rgb() for c in mine):
                return "picture differs at frame %d" % n
            n += 1
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("roms", nargs="+")
    ap.add_argument("--frames", type=int, default=1500)
    a = ap.parse_args()
    bad = 0
    for r in a.roms:
        got = compare(r, a.frames)
        bad += bool(got)
        print("%-60s %s" % (os.path.basename(r)[:60], got or "%d frames equal" % a.frames), flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
