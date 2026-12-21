#!/usr/bin/env python3
"""fdsdiff.py DISK.fds SCRIPT [--frames N] [--shots F,F,...] [--out DIR]:
run a Famicom Disk System game in FCEUmm (the libretro core, through
ctypes) and in rob's tracer in lockstep and report, frame by frame,
whether the 2 KB of console RAM and the RAM adapter's 32 KB agree.

SCRIPT is lab.py's input language, with `eject` and `side:N` for the
disk. FCEUmm is driven the way its libretro port takes disk commands:
R ejects or inserts, L picks the next side while the drive is empty.

The BIOS comes from $ROB_FDS_BIOS; FCEUmm is given a system directory
holding a copy named disksys.rom. The core: $NES_CORE, else
~/code/rob-data/tools/libretro/nes/fceumm_libretro.so.

FCEUmm runs two frames before its first vblank and rob none, so rob's
frame k is compared with FCEUmm's frame k + SHIFT (found from the first
frames unless --shift is given). The stack page is left out.
"""
import argparse
import ctypes as C
import os
import shutil
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import cdl      # noqa: E402
import disasm   # noqa: E402
import lab      # noqa: E402

CORE = os.environ.get('NES_CORE', os.path.expanduser(
    '~/code/rob-data/tools/libretro/nes/fceumm_libretro.so'))
VARS = {b'fceumm_ramstate': b'fill $00', b'fceumm_region': b'NTSC',
        b'fceumm_nospritelimit': b'disabled', b'fceumm_overclocking': b'disabled',
        b'fceumm_show_crosshair': b'disabled',
        # envelopes stepped per CPU cycle, as rob does (fds.py)
        b'fceumm_sndquality': b'High'}
# libretro joypad ids for rob's pad bits (A=1 B=2 SELECT=4 START=8 U D L R)
_ID = {8: 1, 0: 2, 2: 4, 3: 8, 4: 16, 5: 32, 6: 64, 7: 128}
ID_L, ID_R = 10, 11


class _GameInfo(C.Structure):
    _fields_ = [('path', C.c_char_p), ('data', C.c_void_p), ('size', C.c_size_t),
                ('meta', C.c_char_p)]


class _Variable(C.Structure):
    _fields_ = [('key', C.c_char_p), ('value', C.c_char_p)]


class Fceumm:
    def __init__(self, path, bios, video=False):
        self.sysdir = tempfile.mkdtemp(prefix='fdsdiff-')
        shutil.copy(bios, os.path.join(self.sysdir, 'disksys.rom'))
        self.lib = lib = C.CDLL(CORE)
        self.pad = 0
        self.lr = 0
        self.video = video
        self.frame_buf = None
        self.fmt = 0
        self._keep = []
        ENV = C.CFUNCTYPE(C.c_bool, C.c_uint, C.c_void_p)
        VID = C.CFUNCTYPE(None, C.c_void_p, C.c_uint, C.c_uint, C.c_size_t)
        AUD = C.CFUNCTYPE(None, C.c_int16, C.c_int16)
        AUDB = C.CFUNCTYPE(C.c_size_t, C.c_void_p, C.c_size_t)
        POLL = C.CFUNCTYPE(None)
        STATE = C.CFUNCTYPE(C.c_int16, C.c_uint, C.c_uint, C.c_uint, C.c_uint)
        sysdir = C.create_string_buffer(self.sysdir.encode())
        self._keep.append(sysdir)

        def env(cmd, data):
            cmd &= 0xffff
            if cmd == 10:                           # SET_PIXEL_FORMAT
                self.fmt = C.cast(data, C.POINTER(C.c_int))[0]
                return True
            if cmd in (9, 31):                      # GET_SYSTEM_DIRECTORY, SAVE_DIRECTORY
                C.cast(data, C.POINTER(C.c_char_p))[0] = C.cast(sysdir, C.c_char_p)
                return True
            if cmd == 15:                           # GET_VARIABLE
                v = C.cast(data, C.POINTER(_Variable))
                val = VARS.get(v[0].key)
                if val is None:
                    return False
                buf = C.create_string_buffer(val)
                self._keep.append(buf)
                v[0].value = C.cast(buf, C.c_char_p)
                return True
            if cmd == 17:                           # GET_VARIABLE_UPDATE
                C.cast(data, C.POINTER(C.c_bool))[0] = False
                return True
            return False

        def vid(data, w, h, pitch):
            if self.video and data:
                self.frame_buf = (C.string_at(data, pitch * h), w, h, pitch)

        def state(port, dev, idx, i):
            if port != 0 or dev != 1:
                return 0
            if i == 256:
                return sum(1 << k for k, bit in _ID.items() if self.pad & bit) | self.lr
            if i in (ID_L, ID_R):
                return 1 if self.lr & (1 << i) else 0
            return 1 if self.pad & _ID.get(i, 0) else 0

        self._cbs = (ENV(env), VID(vid), AUD(lambda l, r: None), AUDB(lambda d, n: n),
                     POLL(lambda: None), STATE(state))
        lib.retro_set_environment(self._cbs[0])
        lib.retro_init()
        lib.retro_set_video_refresh(self._cbs[1])
        lib.retro_set_audio_sample(self._cbs[2])
        lib.retro_set_audio_sample_batch(self._cbs[3])
        lib.retro_set_input_poll(self._cbs[4])
        lib.retro_set_input_state(self._cbs[5])
        self._rom = open(path, 'rb').read()
        info = _GameInfo(os.path.abspath(path).encode(), C.cast(C.c_char_p(self._rom), C.c_void_p),
                         len(self._rom), None)
        lib.retro_load_game.restype = C.c_bool
        if not lib.retro_load_game(C.byref(info)):
            raise RuntimeError('FCEUmm refused the disk (is the BIOS there?)')
        lib.retro_set_controller_port_device(0, 1)
        lib.retro_serialize_size.restype = C.c_size_t
        lib.retro_serialize.restype = C.c_bool
        lib.retro_get_memory_data.restype = C.c_void_p
        lib.retro_get_memory_size.restype = C.c_size_t
        n = lib.retro_get_memory_size(2)
        self.ram = (C.c_uint8 * n).from_address(lib.retro_get_memory_data(2))
        C.memset(C.addressof(self.ram), 0, n)       # rob's power-on RAM

    def step(self, pad=0, lr=0):
        self.pad = pad
        self.lr = lr
        self.lib.retro_run()

    def state(self):
        n = self.lib.retro_serialize_size()
        buf = C.create_string_buffer(n)
        if not self.lib.retro_serialize(buf, n):
            raise RuntimeError('serialize failed')
        return buf.raw

    def chunk(self, name, st=None):
        """A named section of FCEUmm's save state (e.g. FDSR: the 32 KB)."""
        st = st or self.state()
        at = st.find(name)
        if at < 0:
            return None
        size = struct.unpack('<I', st[at + 4:at + 8])[0]
        return st[at + 8:at + 8 + size]

    def picture(self):
        from PIL import Image
        data, w, h, pitch = self.frame_buf
        if self.fmt == 1:
            return Image.frombuffer('RGBA', (pitch // 4, h), data, 'raw', 'BGRA', 0, 1) \
                .crop((0, 0, w, h)).convert('RGB')
        return Image.frombuffer('RGB', (pitch // 2, h), data, 'raw', 'BGR;16', 0, 1).crop((0, 0, w, h))

    def close(self):
        self.lib.retro_unload_game()
        self.lib.retro_deinit()
        shutil.rmtree(self.sysdir, ignore_errors=True)


def frames_of(script):
    """lab.py script -> per frame (pad, disk commands before it)."""
    out = []
    pending = []
    for tok, kind, a, b in lab.parse_script(script):
        if kind == 'disk':
            pending.append(a)
        elif kind == 'play':
            for _ in range(b):
                out.append((a, pending))
                pending = []
    return out


def fce_inputs(frames, nsides, shift):
    """FCEUmm's per-frame (pad, L/R bits), its frame k + shift taking
    rob's frame k. A disk command becomes button presses over the frames
    before (R to eject, L to pick each next side, R to insert); each
    press needs a frame with the button up before it."""
    n = len(frames) + shift + 2
    pads = [0] * n
    lr = [0] * n
    inserted, selected = 0, 0
    for k, (pad, cmds) in enumerate(frames):
        if 0 <= k + shift < n:
            pads[k + shift] = pad
        for c in cmds:
            at = k + shift
            presses = []
            if c == 'eject':
                if inserted is not None:
                    presses = [ID_R]
                    inserted = None
            else:
                side = int(c[5:])
                if inserted is not None:
                    presses.append(ID_R)        # (a swap with no eject first)
                presses += [ID_L] * ((side - selected) % nsides)
                presses.append(ID_R)
                inserted = selected = side
            # the last press on frame `at`, the others every other frame before it
            for j, b in enumerate(reversed(presses)):
                f = at - 2 * j
                if f < 0:
                    raise SystemExit(f'disk command at rob frame {k}: too early for FCEUmm')
                lr[f] |= 1 << b
    return pads, lr


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('disk')
    ap.add_argument('script')
    ap.add_argument('--frames', type=int)
    ap.add_argument('--shift', type=int)
    ap.add_argument('--shots', default='', help='rob frames to save pictures of (both emulators)')
    ap.add_argument('--out', default='.')
    ap.add_argument('--stop', type=int, default=5, help='stop after this many differing frames')
    ap.add_argument('--wram', action='store_true', help='compare the 32 KB too (slower)')
    args = ap.parse_args()
    bios = os.environ.get('ROB_FDS_BIOS')
    rom = disasm.load_ines(args.disk)
    nsides = len(rom['fds'])
    frames = frames_of(args.script)
    if args.frames:
        frames = (frames + [(0, [])] * args.frames)[:args.frames]
    shots = {int(x) for x in args.shots.split(',') if x}
    if shots:
        os.makedirs(args.out, exist_ok=True)

    def new_rob():
        """A tracer that keeps the RAM as it is where FCEUmm's frame ends:
        at the start of line 240, a line before rob's (which runs from
        vblank to vblank), on the cycle FCEUmm's CPU reaches that dot by
        (the dot count / 3, rounded up, as it runs)."""
        t = cdl.Tracer(rom['prg'], b'', 20, disk=rom['fds'])
        run = t._exec
        st = {'line': False, 'dots': 0}

        def snap():
            t.at240 = (bytes(t.mem[:0x800]), bytes(t.mem[0x6000:0xe000]) if args.wram else b'')

        def ex(budget):
            if t.cur_line >= 0:
                st['line'] = True
                return run(budget)
            if not st['line']:
                return run(budget)
            # the frame's last chunk: stop where FCEUmm's frame ends
            st['line'] = False
            st['dots'] += 262 * 341 - (t.frames & 1)
            end = -(-(st['dots'] - 341) // 3)
            k = end - t.cyc_total
            if k <= 0 or k >= budget:
                snap()
                return run(budget)
            over = run(k)
            snap()
            return run(budget - k + over)
        t._exec = ex
        t.at240 = (b'', b'')
        return t

    shift = args.shift
    if shift is None:
        # Before any input: which FCEUmm frame rob's frame matches.
        probe = 200
        f = Fceumm(args.disk, bios)
        fr = []
        for i in range(probe + 12):
            f.step()
            fr.append(bytes(f.ram))
        f.close()
        t = new_rob()
        rr = []
        for i in range(probe):
            t.frame(0)
            rr.append(bytes(t.mem[:0x800]))

        def cost(s):
            return sum(sum(1 for a in range(0x800) if not 0x100 <= a < 0x200 and rr[i][a] != fr[i + s][a])
                       for i in range(20, probe, 10))
        shift = min(range(0, 12), key=cost)
        print(f'shift: rob frame k = FCEUmm frame k{shift:+d} (cost {cost(shift)})')
    pads, lr = fce_inputs(frames, nsides, shift)
    f = Fceumm(args.disk, bios, video=bool(shots))
    for i in range(shift):
        f.step(pads[i], lr[i])
    t = new_rob()
    bad = 0
    first_bad = None
    same_run = 0
    for k, (pad, cmds) in enumerate(frames):
        for c in cmds:
            t.disk(c)
        t.frame(pad)
        f.step(pads[k + shift], lr[k + shift])
        a = t.at240[0]
        b = bytes(f.ram)
        diff = [x for x in range(0x800) if not 0x100 <= x < 0x200 and a[x] != b[x]]
        if args.wram and not diff:
            w = f.chunk(b'FDSR')
            wa = t.at240[1]
            diff = [0x6000 + x for x in range(0x8000) if wa[x] != w[x]]
        if k in shots:
            from PIL import Image
            img = lab.render(t)
            fi = f.picture()
            both = Image.new('RGB', (512 + 4, 240), (255, 0, 255))
            both.paste(img.convert('RGB').resize((256, 240)), (0, 0))
            both.paste(fi.resize((256, 240)), (260, 0))
            p = os.path.join(args.out, f'shot{k:05d}.png')
            both.save(p)
            print(f'frame {k}: picture {p} (rob left, FCEUmm right)')
        if diff:
            bad += 1
            if first_bad is None:
                first_bad = k
            print(f'frame {k}: {len(diff)} bytes differ: ' + ' '.join(
                f'{x:04x}:{t.at240[1][x - 0x6000] if x >= 0x6000 else a[x]:02x}/'
                f'{(f.chunk(b"FDSR")[x - 0x6000] if x >= 0x6000 else b[x]):02x}' for x in diff[:12]))
            if bad >= args.stop:
                break
        else:
            same_run += 1
    print(f'{k + 1} frames run; {same_run} the same' +
          (f'; first difference at frame {first_bad}' if first_bad is not None else ''))
    f.close()


if __name__ == '__main__':
    main()
