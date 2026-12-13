#!/usr/bin/env python3
"""bizcheck.py MOVIE.bk2 ROM [--extra N] [--out DIR]: play a BizHawk movie's
P1 inputs in BizHawk itself (from WSL, through the Windows build) and report
where it ends: a screenshot of the last frame, the 2 KB of work RAM, and the
lag count.

BizHawk's movie player stops Lua scripts when it loads a movie, so this does
not use it: a Lua script reboots the core (which a script survives) and feeds
the movie's input log to P1 frame by frame from power-on instead. That checks sync on
the movie's core but not the movie file's header or sync settings. The core
is whatever BizHawk picks for the ROM (set it in BizHawk's config); the
report prints the board BizHawk saw.

Environment: BIZHAWK = folder holding EmuHawk.exe (default
~/big/tools/BizHawk-2.11.1). The work folder must be on a drive Windows can
see (default ~/big/tools/bizcheck/<movie name>).
"""
import os, subprocess, sys, time, zipfile, argparse, shutil

LUA = r'''-- written by bizcheck.py
client.SetSoundOn(false)  -- silent: these runs happen in the background
local here = "%(here)s"
local EXTRA = %(extra)d
local out = io.open(here .. "report.txt", "w")
local function log(...) out:write(...); out:write("\n"); out:flush() end
local names = {"Up", "Down", "Left", "Right", "Start", "Select", "B", "A"}
local inputs = {}
for line in io.lines(here .. "inputs.txt") do inputs[#inputs + 1] = line end
client.reboot_core()  -- the script starts after frame 1; this puts it at frame 0
local start = emu.framecount()
log("frames ", #inputs)
log("start ", start)
log("romhash ", gameinfo.getromhash())
log("board ", tostring(gameinfo.getboardtype()))
for k = 1, start do
  if inputs[k] and inputs[k] ~= "........" then log("missed ", k) end
end
client.speedmode(6400)
for i = start + 1, #inputs + EXTRA do
  local l = inputs[i] or "........"
  local pad = {}
  for k = 1, 8 do pad["P1 " .. names[k]] = l:sub(k, k) ~= "." end
  joypad.set(pad)
  emu.frameadvance()
end
client.screenshot(here .. "end.png")
local ram = {}
for a = 0, 0x7ff do ram[#ram + 1] = string.format("%%02x", memory.read_u8(a, "RAM")) end
log("ram ", table.concat(ram))
log("lag ", emu.lagcount())
log("frame ", emu.framecount())
log("done")
out:close()
client.exit()
'''

KEYS = ("U", "D", "L", "R", "S", "s", "B", "A")


def winpath(p):
    return subprocess.check_output(["wslpath", "-w", p], text=True).strip()


def emuhawk_pids():
    out = subprocess.run(["/mnt/c/Windows/System32/tasklist.exe", "/FI", "IMAGENAME eq EmuHawk.exe",
                          "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
    return {int(l.split('","')[1]) for l in out.splitlines() if l.startswith('"EmuHawk')}


def p1_inputs(bk2):
    """The P1 d-pad and buttons of each frame as 8 chars UDLRSsBA."""
    log = zipfile.ZipFile(bk2).read("Input Log.txt").decode().splitlines()
    key = next(l for l in log if l.startswith("LogKey:"))[7:].strip("#|").replace("|#", "|").split("|")
    want = ["P1 " + n for n in ("Up", "Down", "Left", "Right", "Start", "Select", "B", "A")]
    rows = []
    for l in log:
        if not l.startswith("|"):
            continue
        cells = "".join(l.split("|")[1:-1])
        if len(cells) != len(key):
            sys.exit("input row width %d does not match LogKey (%d buttons)" % (len(cells), len(key)))
        on = {key[i] for i, c in enumerate(cells) if c != "."}
        if "Reset" in on or "Power" in on:
            sys.exit("movie presses Reset/Power; not supported")
        rows.append("".join(k if w in on else "." for k, w in zip(KEYS, want)))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("movie"); ap.add_argument("rom")
    ap.add_argument("--extra", type=int, default=1200, help="frames to run after the last input")
    ap.add_argument("--out", help="work folder (must be visible to Windows)")
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    biz = os.environ.get("BIZHAWK", os.path.expanduser("~/big/tools/BizHawk-2.11.1"))
    name = os.path.splitext(os.path.basename(a.movie))[0]
    work = os.path.abspath(a.out or os.path.expanduser("~/big/tools/bizcheck/" + name))
    os.makedirs(work, exist_ok=True)
    for f in ("report.txt", "end.png"):
        if os.path.exists(os.path.join(work, f)):
            os.remove(os.path.join(work, f))
    rom = os.path.join(work, os.path.basename(a.rom))
    shutil.copyfile(a.rom, rom)
    rows = p1_inputs(a.movie)
    open(os.path.join(work, "inputs.txt"), "w").write("\n".join(rows) + "\n")
    here = winpath(work).rstrip("\\") + "\\"
    open(os.path.join(work, "feed.lua"), "w").write(LUA % {"here": here.replace("\\", "\\\\"), "extra": a.extra})

    before = emuhawk_pids()
    proc = subprocess.Popen([os.path.join(biz, "EmuHawk.exe"), "--lua=" + winpath(os.path.join(work, "feed.lua")),
                             winpath(rom)], stdout=open(os.path.join(work, "emuhawk.log"), "w"),
                            stderr=subprocess.STDOUT)
    time.sleep(5)
    mine = emuhawk_pids() - before          # the EmuHawk this run started
    report = os.path.join(work, "report.txt")
    t0 = time.time()
    while time.time() - t0 < a.timeout:
        if os.path.exists(report) and "done" in open(report).read():
            break
        if proc.poll() is not None and not (os.path.exists(report) and "done" in open(report).read()):
            time.sleep(2)
            if proc.poll() is not None:
                break
        time.sleep(3)
    else:
        for pid in mine:                    # stop only our own EmuHawk, by PID
            subprocess.run(["/mnt/c/Windows/System32/taskkill.exe", "/PID", str(pid), "/F"], capture_output=True)
        sys.exit("timed out; see %s/emuhawk.log" % work)
    proc.wait(timeout=60)
    info = {}
    if os.path.exists(report):
        for l in open(report):
            k, _, v = l.rstrip("\n").partition(" ")
            info.setdefault(k, v)
    if "done" not in info:
        sys.exit("BizHawk stopped early; see %s/emuhawk.log and report.txt" % work)
    print("movie %s: %s frames; BizHawk board %s, ROM SHA-1 %s" % (name, info["frames"], info["board"], info["romhash"]))
    if "missed" in info:
        print("WARNING: inputs before the script started were missed (first at frame %s)" % info["missed"])
    print("ran to frame %s (%d after the last input); lag frames %s" % (info["frame"], a.extra, info["lag"]))
    print("last frame: %s/end.png; RAM in report.txt" % work)


if __name__ == "__main__":
    main()
