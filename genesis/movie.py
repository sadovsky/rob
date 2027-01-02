#!/usr/bin/env python3
"""Read and write Genesis input movies.

    frames, info = load("run.gmv")       # Gens: 64-byte header, 3 bytes a frame
    frames, info = load("run.bk2")       # BizHawk: zip with "Input Log.txt"
    save_bk2("out.bk2", frames, rom_sha1="...", rom_name="...")
    save_gmv("out.gmv", frames)

`frames` is a list of (pad1, pad2) in retro.py's bit layout; a frame may be
the string "reset" or "power" where the movie pressed the console's button.
`info` holds what the header says (emulator, core, rerecords, ROM hash).

    movie.py run.bk2         # print the header and a count of frames
"""
import io
import re
import struct
import sys
import zipfile

U, D, L, R, B, C, A, S, X, Y, Z, M = (1 << i for i in range(12))
_BK2 = {"Up": U, "Down": D, "Left": L, "Right": R, "A": A, "B": B, "C": C, "Start": S,
        "X": X, "Y": Y, "Z": Z, "Mode": M}


def load(path):
    data = open(path, "rb").read()
    if data[:2] == b"PK":
        return load_bk2(path)
    if data[:15] == b"Gens Movie TEST":
        return load_gmv(data)
    raise ValueError("%s: not a .gmv or .bk2 movie" % path)


def load_gmv(data):
    ver = data[15:16]
    info = {"format": "gmv", "version": ver.decode("latin1"),
            "rerecords": struct.unpack_from("<I", data, 16)[0],
            "pad1": chr(data[20]), "pad2": chr(data[21]),
            "note": data[24:64].split(b"\0")[0].decode("latin1")}
    flags = data[22] if ver >= b"A" else 0
    info["hz"] = 50 if flags & 0x80 else 60
    info["from_savestate"] = bool(flags & 0x40)
    info["three_players"] = bool(flags & 0x20)
    frames = []
    six1, six2 = info["pad1"] == "6", info["pad2"] == "6"
    for i in range(64, len(data) - 2, 3):
        b1, b2, b3 = data[i] ^ 0xFF, data[i + 1] ^ 0xFF, data[i + 2] ^ 0xFF
        # with 3-button pads Gens ignores the X Y Z Mode nibbles, whatever they hold
        frames.append((_gmv_pad(b1, b3 & 15 if six1 else 0), _gmv_pad(b2, b3 >> 4 if six2 else 0)))
    return frames, info


def _gmv_pad(b, hi):
    # low byte: Up Down Left Right A B C Start; high nibble: X Y Z Mode
    v = b & 15
    if b & 0x10:
        v |= A
    if b & 0x20:
        v |= B
    if b & 0x40:
        v |= C
    if b & 0x80:
        v |= S
    return v | hi << 8


def load_bk2(path):
    z = zipfile.ZipFile(path)
    info = {"format": "bk2"}
    for name in z.namelist():
        if name.lower().startswith("header"):
            for line in z.read(name).decode("utf-8", "replace").splitlines():
                k, _, v = line.partition(" ")
                info[k] = v
        elif name.lower().startswith("syncsettings"):
            info["syncsettings"] = z.read(name).decode("utf-8", "replace")
    log = next(n for n in z.namelist() if n.lower().startswith("input log"))
    frames, cols = [], None
    for line in io.TextIOWrapper(z.open(log), "utf-8"):
        line = line.rstrip("\r\n")
        if line.startswith("LogKey:"):
            cols = [c.lstrip("#") for c in line[7:].split("|")]
            # the row has one character per key, groups separated by |
            cols = [c for c in line[7:].replace("#", "|").split("|") if c != ""]
            continue
        if not line.startswith("|"):
            continue
        chars = line.replace("|", "")
        if cols is None or len(chars) != len(cols):
            raise ValueError("%s: input row does not match the LogKey" % path)
        p1 = p2 = 0
        special = None
        for ch, key in zip(chars, cols):
            if ch == ".":
                continue
            if key == "Reset":
                special = "reset"
            elif key == "Power":
                special = "power"
            elif key.startswith("P1 "):
                p1 |= _BK2.get(key[3:], 0)
            elif key.startswith("P2 "):
                p2 |= _BK2.get(key[3:], 0)
        frames.append(special or (p1, p2))
    return frames, info


# BizHawk versions with the same Genesis core, first and last (build_old_bizhawk_core.sh); from 2.10 on build_bizhawk_core.sh
ERAS = ((2, 2, 1), (2, 3, 1)), ((2, 4, 0), (2, 4, 2)), ((2, 5, 0), (2, 6, 3)), ((2, 8, 0), (2, 8, 99)), ((2, 9, 0), (2, 9, 99)), ((2, 10, 0), (9, 0, 0))


def era(text):
    """Which of ERAS a version belongs to ("Version 2.3.1", or a folder of cores: "genesis-bizhawk-2.3", "core241"). None: no
    version in it, or one whose core we do not know."""
    m = re.search(r"(\d)\.(\d+)(?:\.(\d+))?", text or "") or re.search(r"(\d)(\d)(\d)$", text or "")
    v = tuple(int(x or 0) for x in m.groups()) if m else (2, 10, 0) if "bizhawk" in (text or "") else None
    return next((i for i, (lo, hi) in enumerate(ERAS) if v and lo <= v <= hi), None)


def made_in(info):
    """The BizHawk version a movie was made in, as its header says it, or None."""
    return info.get("OriginalEmuVersion") or info.get("emuVersion")


def six_buttons(info):
    return '"UseSixButton":true' in info.get("syncsettings", "").replace(" ", "") or info.get("pad1") == "6"


def save_gmv(path, frames, note="", rerecords=0):
    head = b"Gens Movie TESTA" + struct.pack("<I", rerecords) + b"33" + bytes([0, 0]) + \
        note.encode("latin1")[:40].ljust(40, b"\0")
    body = bytearray()
    for f in frames:
        p1, p2 = f if isinstance(f, tuple) else (0, 0)
        body += bytes([_gmv_byte(p1), _gmv_byte(p2), ((p1 >> 8 & 15) | (p2 >> 8 & 15) << 4) ^ 0xFF])
    open(path, "wb").write(head + bytes(body))


def _gmv_byte(p):
    v = p & 15
    if p & A:
        v |= 0x10
    if p & B:
        v |= 0x20
    if p & C:
        v |= 0x40
    if p & S:
        v |= 0x80
    return v ^ 0xFF


# BizHawk 2.11.1's default sync settings for Genplus-gx: 3-button pads, MAME YM2612 (what build_bizhawk_core.sh matches)
GPGX_SYNC = ('{"o":{"$type":"BizHawk.Emulation.Cores.Consoles.Sega.gpgx.GPGX+GPGXSyncSettings, BizHawk.Emulation.Cores",'
             '"UseSixButton":false,"ControlTypeLeft":1,"ControlTypeRight":1,"Region":0,"ForceVDP":0,"LoadBIOS":false,'
             '"Overscan":0,"GGExtra":false,"SMSFMSoundChip":1,"GenesisFMSoundChip":0,"Filter":1,"LowPassRange":26214,'
             '"LowFreq":880,"HighFreq":5000,"LowGain":1.0,"MidGain":1.0,"HighGain":1.0,"BackdropColor":4294902015,'
             '"SpritesAlwaysOnTop":false}}')


def save_bk2(path, frames, rom_sha1, rom_name, core="Genplus-gx", author="", comments="", syncsettings=None,
             emu_version="Version 2.11.1", rerecords=0):
    """A 3-button, one-pad BizHawk movie from power-on."""
    key = "LogKey:#Reset|Power|#P1 Up|P1 Down|P1 Left|P1 Right|P1 A|P1 B|P1 C|P1 Start|"
    rows = ["[Input]", key]
    order = [(U, "U"), (D, "D"), (L, "L"), (R, "R"), (A, "A"), (B, "B"), (C, "C"), (S, "S")]
    for f in frames:
        if f == "reset":
            rows.append("|r.|........|")
            continue
        if f == "power":
            rows.append("|.P|........|")
            continue
        p1 = f[0] if isinstance(f, tuple) else f
        rows.append("|..|" + "".join(ch if p1 & bit else "." for bit, ch in order) + "|")
    rows.append("[/Input]")
    header = ["MovieVersion BizHawk v2.0.0", "Author " + author, "emuVersion " + emu_version,
              "OriginalEmuVersion " + emu_version, "Platform GEN", "GameName " + rom_name,
              "SHA1 " + rom_sha1.upper(), "Core " + core, "rerecordCount %d" % rerecords]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Header.txt", "\r\n".join(header) + "\r\n")
        z.writestr("Comments.txt", comments)
        z.writestr("Subtitles.txt", "")
        z.writestr("SyncSettings.json", syncsettings or GPGX_SYNC)
        z.writestr("Input Log.txt", "\r\n".join(rows) + "\r\n")


if __name__ == "__main__":
    frames, info = load(sys.argv[1])
    for k, v in info.items():
        print("%s: %s" % (k, v if len(str(v)) < 300 else str(v)[:300] + "..."))
    print("frames: %d (%.2f s at 59.92 Hz), with input: %d" % (
        len(frames), len(frames) / 59.9227, sum(1 for f in frames if f != (0, 0))))
