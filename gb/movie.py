#!/usr/bin/env python3
"""Read and write BizHawk .bk2 movies of Game Boy / Game Boy Color games
(Gambatte core).

    frames, info = load("run.bk2")

`frames` has one entry per frame: (buttons, length), or "power" for the Power
button. `buttons` uses gambatte.py's bits. `length` is None for ordinary
movies and the "Input Length" in samples for movies recorded with
user-defined frame lengths (sub-frame input); pass it to Core.run.
`info` holds the header fields, and "syncsettings" (parsed JSON's "o").

    save_bk2("out.bk2", frames, rom_sha1, "Game (USA)", cgb=True)

writes a movie from power-on with BizHawk 2.11.1's Gambatte settings and the
boot ROM enabled (BizHawk insists on the boot ROM when it records a movie).

    movie.py run.bk2        # print what a movie says about itself
"""
import io
import json
import sys
import zipfile

A, B, SELECT, START, RIGHT, LEFT, UP, DOWN = (1 << i for i in range(8))
_BK2 = {"Up": UP, "Down": DOWN, "Left": LEFT, "Right": RIGHT, "Start": START, "Select": SELECT, "B": B, "A": A}
_BK2.update({"P1 " + k: v for k, v in list(_BK2.items())})      # GBHawk's names
_ORDER = [(UP, "U"), (DOWN, "D"), (LEFT, "L"), (RIGHT, "R"), (START, "S"), (SELECT, "s"), (B, "B"), (A, "A")]
FRAME_MODES = {0: "vblank", 1: "equal", 2: "user"}
CONSOLE_MODES = {0: "auto", 1: "gb", 2: "gbc", 3: "gba", 4: "sgb2"}


def load(path):
    z = zipfile.ZipFile(path)
    info = {"format": "bk2"}
    for name in z.namelist():
        low = name.lower()
        if low.startswith("header"):
            for line in z.read(name).decode("utf-8", "replace").splitlines():
                k, _, v = line.partition(" ")
                if k:
                    info[k] = v.strip()
        elif low.startswith("syncsettings"):
            try:
                info["syncsettings"] = json.loads(z.read(name).decode("utf-8-sig", "replace")).get("o", {})
            except ValueError:
                info["syncsettings"] = {}
        elif low.startswith("corestate") or low.startswith("core."):
            info["from_state"] = True
    log = next(n for n in z.namelist() if n.lower().startswith("input log"))
    frames, cols = [], None
    for line in io.TextIOWrapper(z.open(log), "utf-8"):
        line = line.rstrip("\r\n")
        if line.startswith("LogKey:"):
            cols = [c for c in line[7:].replace("#", "|").split("|") if c != ""]
            continue
        if not line.startswith("|"):
            continue
        body = line.strip("|")
        length = None
        if cols and cols[0] == "Input Length":
            num, _, body = body.partition(",")
            length = int(num.strip() or 0) or None
            keys = cols[1:]
        else:
            keys = cols
        chars = body.replace("|", "")
        if keys is None or len(chars) != len(keys):
            raise ValueError("%s: input row %r does not match the LogKey" % (path, line))
        v, power = 0, False
        for ch, key in zip(chars, keys):
            if ch == ".":
                continue
            if key in ("Power", "P1 Power"):
                power = True
            elif key in _BK2:
                v |= _BK2[key]
            else:
                raise ValueError("%s: a key this loader does not know is pressed: %r" % (path, key))
        frames.append("power" if power else (v, length))
    return frames, info


def describe(info):
    """What the movie needs to sync: model, boot ROM, frame mode."""
    ss = info.get("syncsettings", {})
    # before BizHawk 2.6 there was no EnableBIOS setting (the firmware named in the header was used),
    # GBA mode was "GBACGB" and the frame mode a flag
    firmware = any("Firmware" in k for k in info)
    console = CONSOLE_MODES.get(ss.get("ConsoleMode", 0), "?")
    if ss.get("GBACGB"):
        console = "gba"
    mode = "equal" if ss.get("EqualLengthFrames") else FRAME_MODES.get(ss.get("FrameLength", 0), "?")
    return {"core": info.get("Core"), "bios": bool(ss.get("EnableBIOS", firmware)),
            "console": console, "frame_mode": mode,
            "from_state": bool(info.get("from_state") or info.get("StartsFromSavestate")),
            "from_saveram": bool(info.get("StartsFromSaveRam")),
            "sha1": info.get("SHA1", "").replace("SHA1:", "").lower()}


GAMBATTE_SYNC = ('{"o":{"$type":"BizHawk.Emulation.Cores.Nintendo.Gameboy.Gameboy+GambatteSyncSettings, '
                 'BizHawk.Emulation.Cores","EnableBIOS":true,"ConsoleMode":0,"CartBusPullUpTime":8,"RealTimeRTC":false,'
                 '"RTCDivisorOffset":0,"InitialTime":0,"EnableRemote":false,"FrameLength":0,"DisplayBG":true,'
                 '"DisplayOBJ":true,"DisplayWindow":true}}')


def save_bk2(path, frames, rom_sha1, rom_name, cgb=False, author="", comments="", syncsettings=None,
             emu_version="Version 2.11.1", rerecords=0, board=""):
    key = "LogKey:#Up|Down|Left|Right|Start|Select|B|A|Power|"
    rows = ["[Input]", key]
    for f in frames:
        if f == "power":
            rows.append("|........P|")
            continue
        v = f[0] if isinstance(f, tuple) else f
        rows.append("|" + "".join(ch if v & bit else "." for bit, ch in _ORDER) + ".|")
    rows.append("[/Input]")
    header = ["MovieVersion BizHawk v2.0.0", "Author " + author, "emuVersion " + emu_version,
              "OriginalEmuVersion " + emu_version, "Platform GB", "GameName " + rom_name,
              "SHA1 " + rom_sha1.upper(), "Core Gambatte", "rerecordCount %d" % rerecords]
    if board:
        header.append("BoardName " + board)
    if cgb:
        header.append("IsCGBMode 1")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Header.txt", "\r\n".join(header) + "\r\n")
        z.writestr("Comments.txt", comments)
        z.writestr("Subtitles.txt", "")
        z.writestr("SyncSettings.json", syncsettings or GAMBATTE_SYNC)
        z.writestr("Input Log.txt", "\r\n".join(rows) + "\r\n")


if __name__ == "__main__":
    frames, info = load(sys.argv[1])
    for k, v in info.items():
        print("%s: %s" % (k, v if len(str(v)) < 300 else str(v)[:300] + "..."))
    print(describe(info))
    print("frames: %d (%.2f s at 59.73 Hz), with input: %d, power presses: %d" % (
        len(frames), len(frames) / 59.7275, sum(1 for f in frames if f != "power" and f[0]),
        sum(1 for f in frames if f == "power")))
