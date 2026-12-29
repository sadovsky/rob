# PlayStation tools

Run a real emulator (Mednafen PSX, as BizHawk's core Nymashock) from Python,
play BizHawk movies in it exactly, and trace what the program does. No discs,
BIOS files, states or movies are part of this repository: bring your own.

## Building the core

```
ps1/build_core.sh                    # BizHawk 2.9.1's core; needs git, g++, make, zlib
export PSX_BIOS_DIR=...              # scph5500.bin (Japan), scph5501.bin (US), scph5502.bin (Europe)
python3 ps1/psx.py --test GAME.cue   # exact states, here and in another process, with and without the tracer
```

`nymashock-hook.patch` is the whole change to the emulator: two hooks (before
each instruction, and for each word a DMA channel writes to RAM), a note of the
place on the disc that CD data came from, and one line that pins the order of
two random numbers. The C++ standard leaves that order open; clang, which
BizHawk uses, and gcc choose differently, and without the line every movie
drifts after the first long seek. `shim.cpp` stands in for BizHawk's sandbox and
its front end: settings, disc sectors, controllers, states.

Movies made in another BizHawk version need that version's core:
`build_core.sh VERSION`, and `NYMASHOCK_CORE` names the library to use.

## Use

```
disc.py GAME.cue                             # boot program, region, files
psx.py GAME.cue play MOVIE.bk2 --hash 100 --png 1000,2000 --save end.state
```

From Python: `Core(cue)` with `step`, `pack`, `save`, `load`, `ram`, `regs`,
`png`; `Movie(path).play(core)`; `Trace(core)`. The comment at the top of
`trace.c` says what a trace holds. `Trace.made()` is the list to look at for
arbitrary code execution: every instruction that ran from a word the program
itself had stored, and the instruction that stored it.
