#!/usr/bin/env python3
"""tasvideo.py MOVIE ROM OUT.mp4 [options]: render an NES input movie to a
video for upload (YouTube and the like).

MOVIE is a BizHawk .bk2 or a text file with one pad byte (hex) per frame
(A=80 B=40 Select=20 Start=10 Up=08 Down=04 Left=02 Right=01). The movie is
played from power-on on a libretro NES core (QuickNES by default, the core
BizHawk's QuickNes is built from), with its own picture and sound.

The frame is 16:9: the game picture on the left (8:7 pixel aspect by
default, nearest-neighbour scaling), and a side panel with the title, a
frame counter and timer, an input display, optional RAM watches and
optional captions. A title card can be shown before power-on. The video is
encoded with x264 at 60.0988 fps (the NES rate) and AAC sound; by default it
is 3840x2160, since video sites give 4K uploads a much higher bitrate.

Options:
  --title TEXT        game name for the panel and title card
  --sub TEXT          second line (category, time) for the panel and card
  --card LINE         extra title-card line (repeatable)
  --card-seconds S    title card length (default 4; 0 = none)
  --watch L=ADDR[:f]  show RAM byte ADDR (hex) labelled L; f = d (decimal,
                      default), x (hex), b (BCD), +1 (decimal plus one).
                      Repeatable.
  --notes FILE        captions: lines "FRAME text", each shown from FRAME
                      until the next one ("FRAME -" clears)
  --extra N           frames to run after the last input (default 600)
  --size 1080|2160    output height (default 2160)
  --par 8:7|1:1       pixel aspect of the game picture (default 8:7)
  --core PATH         libretro core (default QuickNES in rob-data)
  --crf N             x264 quality (default 16; lower is better)
  --threads N         x264 threads (default 4: the machine is shared)
  --start N --frames N  render only part (for previews)
  --overlay FILE      a Python file that draws extra things over each frame.
                      It defines Overlay(opts) with update(frame, ram, pad,
                      done) (called for every frame from power-on) and
                      draw(img, panel_x, panel_w) (called for rendered
                      frames; img is the 1920x1080 RGB frame before
                      scaling). Repeatable.
  --overlay-opt K=V   a setting passed to the overlays in opts (repeatable)
"""
import argparse, ctypes as C, os, struct, subprocess, sys, tempfile, wave, zipfile
import numpy as np
from PIL import Image, ImageDraw, ImageFont

A, B, SELECT, START, UP, DOWN, LEFT, RIGHT = 0x80, 0x40, 0x20, 0x10, 8, 4, 2, 1
_ID = {0: B, 2: SELECT, 3: START, 4: UP, 5: DOWN, 6: LEFT, 7: RIGHT, 8: A}
DEFAULT_CORE = os.path.expanduser("~/code/rob-data/tools/libretro/nes/quicknes_libretro.so")
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"


# ---------------------------------------------------------------- movie

def read_movie(path):
    if path.endswith(".bk2"):
        log = zipfile.ZipFile(path).read("Input Log.txt").decode().splitlines()
        key = next(l for l in log if l.startswith("LogKey:"))[7:].strip("#|").replace("|#", "|").split("|")
        bits = {"P1 Up": UP, "P1 Down": DOWN, "P1 Left": LEFT, "P1 Right": RIGHT,
                "P1 Start": START, "P1 Select": SELECT, "P1 B": B, "P1 A": A}
        pads = []
        for l in log:
            if l.startswith("|"):
                cells = "".join(l.split("|")[1:-1])
                pads.append(sum(bits.get(key[i], 0) for i, c in enumerate(cells) if c != "."))
        return pads
    return [int(x, 16) for x in open(path).read().split()]


# ---------------------------------------------------------------- core

class _Variable(C.Structure):
    _fields_ = [("key", C.c_char_p), ("value", C.c_char_p)]


# Display-only core options: show the whole 256x240 picture.
CORE_VARS = {b"quicknes_use_overscan_h": b"enabled", b"quicknes_use_overscan_v": b"enabled",
             b"fceumm_overscan_h": b"disabled", b"fceumm_overscan_v": b"disabled"}
NES_FPS = 39375000 / 655171          # 60.0988 frames per second (NTSC NES)


class _GameInfo(C.Structure):
    _fields_ = [("path", C.c_char_p), ("data", C.c_void_p), ("size", C.c_size_t), ("meta", C.c_char_p)]


class _Geometry(C.Structure):
    _fields_ = [("base_width", C.c_uint), ("base_height", C.c_uint), ("max_width", C.c_uint),
                ("max_height", C.c_uint), ("aspect_ratio", C.c_float)]


class _Timing(C.Structure):
    _fields_ = [("fps", C.c_double), ("sample_rate", C.c_double)]


class _AvInfo(C.Structure):
    _fields_ = [("geometry", _Geometry), ("timing", _Timing)]


class Core:
    """A libretro core with picture and sound kept for each frame."""

    def __init__(self, core, rom):
        self.lib = lib = C.CDLL(core)
        self.pad, self.fmt, self.frame = 0, 0, None
        self.audio = bytearray()
        self._keep = []
        ENV = C.CFUNCTYPE(C.c_bool, C.c_uint, C.c_void_p)
        VID = C.CFUNCTYPE(None, C.c_void_p, C.c_uint, C.c_uint, C.c_size_t)
        AUD = C.CFUNCTYPE(None, C.c_int16, C.c_int16)
        AUDB = C.CFUNCTYPE(C.c_size_t, C.c_void_p, C.c_size_t)
        POLL = C.CFUNCTYPE(None)
        STATE = C.CFUNCTYPE(C.c_int16, C.c_uint, C.c_uint, C.c_uint, C.c_uint)

        def env(cmd, data):
            cmd &= 0xFFFF
            if cmd == 10:                                # SET_PIXEL_FORMAT
                self.fmt = C.cast(data, C.POINTER(C.c_int))[0]
                return True
            if cmd == 15:                                # GET_VARIABLE
                v = C.cast(data, C.POINTER(_Variable))
                val = CORE_VARS.get(v[0].key)
                if val is None:
                    return False
                buf = C.create_string_buffer(val)
                self._keep.append(buf)
                v[0].value = C.cast(buf, C.c_char_p)
                return True
            if cmd == 17:                                # GET_VARIABLE_UPDATE
                C.cast(data, C.POINTER(C.c_bool))[0] = False
                return True
            return False

        def vid(data, w, h, pitch):
            if data:                                     # NULL = repeat the last frame
                raw = C.string_at(data, pitch * h)
                if self.fmt == 1:                        # XRGB8888
                    a = np.frombuffer(raw, np.uint8).reshape(h, pitch // 4, 4)[:, :w]
                    self.frame = a[:, :, 2::-1].copy()
                else:                                    # RGB565 (2) or 0RGB1555 (0)
                    a = np.frombuffer(raw, np.uint16).reshape(h, pitch // 2)[:, :w].astype(np.uint32)
                    if self.fmt == 2:
                        r, g, b = (a >> 11) & 31, (a >> 5) & 63, a & 31
                        g = g * 255 // 63
                    else:
                        r, g, b = (a >> 10) & 31, (a >> 5) & 31, a & 31
                        g = g * 255 // 31
                    self.frame = np.dstack([r * 255 // 31, g, b * 255 // 31]).astype(np.uint8)

        def aud(l, r):
            self.audio += struct.pack("<hh", l, r)

        def audb(data, n):
            self.audio += C.string_at(data, n * 4)
            return n

        def state(port, dev, idx, i):
            if port or dev != 1:
                return 0
            if i == 256:
                return sum(1 << k for k, bit in _ID.items() if self.pad & bit)
            return 1 if self.pad & _ID.get(i, 0) else 0

        self._cbs = (ENV(env), VID(vid), AUD(aud), AUDB(audb), POLL(lambda: None), STATE(state))
        lib.retro_set_environment(self._cbs[0])
        lib.retro_init()
        lib.retro_set_video_refresh(self._cbs[1])
        lib.retro_set_audio_sample(self._cbs[2])
        lib.retro_set_audio_sample_batch(self._cbs[3])
        lib.retro_set_input_poll(self._cbs[4])
        lib.retro_set_input_state(self._cbs[5])
        self._rom = open(rom, "rb").read()
        info = _GameInfo(os.path.abspath(rom).encode(), C.cast(C.c_char_p(self._rom), C.c_void_p),
                         len(self._rom), None)
        lib.retro_load_game.restype = C.c_bool
        if not lib.retro_load_game(C.byref(info)):
            raise RuntimeError("core refused the ROM")
        lib.retro_set_controller_port_device(0, 1)
        av = _AvInfo()
        lib.retro_get_system_av_info(C.byref(av))
        self.fps, self.rate = av.timing.fps, av.timing.sample_rate
        self.size = (av.geometry.base_width, av.geometry.base_height)
        lib.retro_get_memory_data.restype = C.c_void_p
        lib.retro_get_memory_size.restype = C.c_size_t
        n = lib.retro_get_memory_size(2)
        self.ram = (C.c_uint8 * n).from_address(lib.retro_get_memory_data(2))

    def step(self, pad):
        self.pad = pad
        self.lib.retro_run()


# ---------------------------------------------------------------- drawing

W, H = 1920, 1080                       # composed at 1080p; ffmpeg doubles to 4K


def fmt_time(frames, fps):
    s = frames / fps
    return "%d:%05.2f" % (s // 60, s % 60)


class Panel:
    def __init__(self, x, w, title, sub, watches):
        self.x, self.w = x, w
        self.f_title = ImageFont.truetype(FONT_B, 40)
        self.f_sub = ImageFont.truetype(FONT, 26)
        self.f_lab = ImageFont.truetype(FONT, 24)
        self.f_big = ImageFont.truetype(MONO, 56)
        self.f_val = ImageFont.truetype(MONO, 30)
        self.f_note = ImageFont.truetype(FONT, 28)
        self.title, self.sub, self.watches = title, sub, watches

    def wrap(self, d, text, font, width):
        lines, cur = [], ""
        for word in text.split():
            t = (cur + " " + word).strip()
            if d.textlength(t, font=font) <= width:
                cur = t
            else:
                lines.append(cur); cur = word
        if cur:
            lines.append(cur)
        return lines

    def draw(self, img, frame_no, total, fps, pad, ram, note):
        d = ImageDraw.Draw(img)
        x, y, w = self.x, 70, self.w
        for line in self.wrap(d, self.title, self.f_title, w):
            d.text((x, y), line, font=self.f_title, fill=(240, 240, 240)); y += 50
        for line in self.wrap(d, self.sub, self.f_sub, w):
            d.text((x, y), line, font=self.f_sub, fill=(170, 180, 200)); y += 34
        y += 30
        done = frame_no >= total
        d.text((x, y), "TIME" if not done else "FINAL TIME", font=self.f_lab, fill=(150, 150, 160)); y += 30
        d.text((x, y), fmt_time(min(frame_no, total), fps), font=self.f_big, fill=(255, 255, 255)); y += 70
        d.text((x, y), "FRAME", font=self.f_lab, fill=(150, 150, 160)); y += 30
        d.text((x, y), "%d / %d" % (min(frame_no, total), total), font=self.f_val, fill=(220, 220, 220)); y += 60
        self.pad(d, x, y, pad); y += 190
        for label, addr, f in self.watches:
            v = ram[addr]
            s = {"x": "$%02X" % v, "b": "%X" % v, "+1": str(v + 1)}.get(f, str(v))
            d.text((x, y), label, font=self.f_lab, fill=(150, 150, 160))
            d.text((x + w - d.textlength(s, font=self.f_val), y - 4), s, font=self.f_val, fill=(230, 230, 230))
            y += 42
        if note:
            y += 20
            for line in self.wrap(d, note, self.f_note, w):
                d.text((x, y), line, font=self.f_note, fill=(255, 220, 140)); y += 36

    def pad(self, d, x, y, p):
        on, off, edge = (255, 90, 80), (60, 62, 72), (110, 112, 125)
        d.rounded_rectangle((x, y, x + 520, y + 170), 28, fill=(32, 33, 40), outline=edge, width=3)
        cx, cy, s = x + 95, y + 85, 30                     # d-pad
        for bit, (dx, dy) in ((UP, (0, -1)), (DOWN, (0, 1)), (LEFT, (-1, 0)), (RIGHT, (1, 0))):
            bx, by = cx + dx * s - s // 2, cy + dy * s - s // 2
            d.rectangle((bx, by, bx + s, by + s), fill=on if p & bit else off)
        d.rectangle((cx - s // 2, cy - s // 2, cx + s // 2, cy + s // 2), fill=off)
        for i, (bit, name) in enumerate(((SELECT, "SELECT"), (START, "START"))):
            bx = x + 185 + i * 95
            d.rounded_rectangle((bx, cy - 12, bx + 70, cy + 12), 12, fill=on if p & bit else off)
            d.text((bx + 35, cy + 32), name, font=self.f_lab, fill=(150, 150, 160), anchor="mm")
        for i, (bit, name) in enumerate(((B, "B"), (A, "A"))):
            bx = x + 400 + i * 75
            d.ellipse((bx - 28, cy - 28, bx + 28, cy + 28), fill=on if p & bit else off)
            d.text((bx, cy + 50), name, font=self.f_lab, fill=(150, 150, 160), anchor="mm")


def title_card(lines):
    img = Image.new("RGB", (W, H), (12, 12, 16))
    d = ImageDraw.Draw(img)
    fonts = [ImageFont.truetype(FONT_B, 72)] + [ImageFont.truetype(FONT, 40)] * (len(lines) - 1)
    hts = [96] + [58] * (len(lines) - 1)
    y = H // 2 - sum(hts) // 2
    for line, f, h in zip(lines, fonts, hts):
        d.text((W // 2, y + h // 2), line, font=f, fill=(240, 240, 240) if f is fonts[0] else (190, 195, 210),
               anchor="mm")
        y += h
    return np.asarray(img)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("movie"); ap.add_argument("rom"); ap.add_argument("out")
    ap.add_argument("--title", default=""); ap.add_argument("--sub", default="")
    ap.add_argument("--card", action="append", default=[])
    ap.add_argument("--card-seconds", type=float, default=4)
    ap.add_argument("--watch", action="append", default=[])
    ap.add_argument("--notes")
    ap.add_argument("--extra", type=int, default=600)
    ap.add_argument("--size", type=int, default=2160, choices=(1080, 2160))
    ap.add_argument("--par", default="8:7", choices=("8:7", "1:1"))
    ap.add_argument("--core", default=DEFAULT_CORE)
    ap.add_argument("--crf", type=int, default=16)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--frames", type=int)
    ap.add_argument("--overlay", action="append", default=[])
    ap.add_argument("--overlay-opt", action="append", default=[])
    a = ap.parse_args()
    opts = dict(o.partition("=")[::2] for o in a.overlay_opt)
    overlays = []
    for path in a.overlay:
        import importlib.util
        spec = importlib.util.spec_from_file_location("overlay%d" % len(overlays), path)
        mod = importlib.util.module_from_spec(spec)
        sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
        spec.loader.exec_module(mod)
        overlays.append(mod.Overlay(opts))

    pads = read_movie(a.movie)
    while pads and not pads[-1]:
        pads.pop()
    total = len(pads)                                   # the time shown stops at the last input
    watches = []
    for wspec in a.watch:
        label, _, rest = wspec.partition("=")
        addr, _, f = rest.partition(":")
        watches.append((label, int(addr, 16), f or "d"))
    notes = []
    if a.notes:
        for l in open(a.notes):
            if l.strip() and not l.startswith("#"):
                f, _, t = l.strip().partition(" ")
                notes.append((int(f), "" if t.strip() == "-" else t.strip()))
        notes.sort()

    core = Core(a.core, a.rom)
    fps, rate = NES_FPS, core.rate * NES_FPS / core.fps  # cores that report 60 fps: keep sound in step
    end = total + a.extra
    first, last = a.start, end if a.frames is None else min(end, a.start + a.frames)

    fw, fh = core.size
    k = 4                                               # 4x height: 960 px for 240 lines, 896 for 224
    gh = fh * k
    gw = int(round(fw * k * (8 / 7 if a.par == "8:7" else 1)))
    gx, gy = 60, (H - gh) // 2
    cols = (np.arange(gw) * fw // gw).astype(np.intp)
    rows = (np.arange(gh) // k).astype(np.intp)
    panel = Panel(gx + gw + 70, W - (gx + gw + 70) - 60, a.title, a.sub, watches)
    bg = Image.new("RGB", (W, H), (18, 19, 24))
    ImageDraw.Draw(bg).rectangle((gx - 4, gy - 4, gx + gw + 3, gy + gh + 3), fill=(70, 72, 84))

    tmp = tempfile.mkdtemp(prefix="tasvideo-", dir=os.path.dirname(os.path.abspath(a.out)))
    vid = os.path.join(tmp, "video.mp4")
    scale = [] if a.size == 1080 else ["-vf", "scale=3840:2160:flags=neighbor"]
    enc = subprocess.Popen(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                            "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", "%dx%d" % (W, H),
                            "-r", "%.6f" % fps, "-i", "-"] + scale +
                           ["-c:v", "libx264", "-preset", "slow", "-crf", str(a.crf), "-threads", str(a.threads),
                            "-pix_fmt", "yuv420p", "-movflags", "+faststart", vid], stdin=subprocess.PIPE)
    card_frames = int(round(a.card_seconds * fps)) if first == 0 else 0
    if card_frames:
        card = title_card([a.title] + ([a.sub] if a.sub else []) + a.card).tobytes()
        for _ in range(card_frames):
            enc.stdin.write(card)
    audio_start = None
    ni, note = 0, ""
    for i in range(last):
        core.step(pads[i] if i < total else 0)
        for o in overlays:                              # overlays see every frame from power-on
            o.update(i, core.ram, pads[i] if i < total else 0, i + 1 >= total)
        if i < first:
            continue
        if audio_start is None:
            audio_start = len(core.audio) - len(core.audio) % 4
            core.audio = core.audio[audio_start:]
        while ni < len(notes) and notes[ni][0] <= i:
            note = notes[ni][1]; ni += 1
        img = bg.copy()
        panel.draw(img, i + 1, total, fps, pads[i] if i < total else 0, core.ram, note)
        for o in overlays:
            o.draw(img, panel.x, panel.w)
        arr = np.array(img)
        if core.frame is not None:
            arr[gy:gy + gh, gx:gx + gw] = core.frame[rows][:, cols]
        enc.stdin.write(arr.tobytes())
        if (i + 1) % 1000 == 0:
            print("frame %d / %d" % (i + 1, last), file=sys.stderr, flush=True)
    enc.stdin.close()
    if enc.wait():
        sys.exit("ffmpeg failed")

    wav = os.path.join(tmp, "audio.wav")
    with wave.open(wav, "wb") as w:
        w.setnchannels(2); w.setsampwidth(2); w.setframerate(int(round(rate)))  # resampled to 48 kHz below
        w.writeframes(bytes(int(card_frames * rate / fps) * 4) + bytes(core.audio))
    subprocess.check_call(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-i", vid, "-i", wav,
                           "-c:v", "copy", "-c:a", "aac", "-ar", "48000", "-b:a", "320k", "-shortest",
                           "-movflags", "+faststart", a.out])
    os.remove(vid); os.remove(wav); os.rmdir(tmp)
    print("wrote %s: %d frames of play, %d after the last input, %s at %.4f fps" %
          (a.out, total, a.extra, fmt_time(total, fps), fps))


if __name__ == "__main__":
    main()
