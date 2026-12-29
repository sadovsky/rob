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

## Licenses

Mednafen is under the GNU General Public License, version 2 or (at your option)
any later version; none of its source files is in this repository, only
`build_core.sh` downloads them. `nymashock-hook.patch` quotes and changes
Mednafen source and falls under the same license, and so do `shim.cpp`, which
includes Mednafen's headers and is linked with it, and `trace.c` as far as it is
used together with the core. The Python files are rob's own, under rob's
license (MIT). A library built this way contains Mednafen: it may only be passed
on under the GPL, with its source.

## Use

```
disc.py GAME.cue                             # boot program, region, files
psx.py GAME.cue play MOVIE.bk2 --hash 100 --png 1000,2000 --save end.state
psx.py GAME.cue play MOVIE.bk2 --trace game.json.gz       # what ran, by file of the disc
disasm.py GAME.cue                                       # which files hold code
disasm.py GAME.cue FILE --trace game.json.gz --out FILE.txt
roundtrip.py GAME.cue FILE.txt                           # the file, rebuilt from the listing alone
grade.py GAME.cue rood-reverse/src --no-trace --floor 97          # against a decompilation of the same disc
```

A listing covers one program file: the boot program or an overlay. The tracer
knows for every word in RAM which sector of the disc it came from, so overlays
that share an address stay apart. Without a trace `disasm.py` works out where an
overlay is loaded from its calls, or from the other overlays in its folder.

Graded on the US version of Vagrant Story (SLUS_010.40) against
[rood-reverse](https://github.com/ser-pounce/rood-reverse) (CC0), without running
the game: all 1,173 routines whose names carry an address are shown as code, 1,154 of
them as the beginning of a routine (the rest are second entries and hand-written
assembly); none of the 579 data names is shown as code; every program file is rebuilt
byte for byte. With the trace of a whole playthrough
([movie 6315M](https://tasvideos.org/6315M) by Darko, 295,111 frames, which reaches the
staff credits here) 1,157 are shown as beginnings and the other numbers stay the same.

From Python: `Core(cue)` with `step`, `pack`, `save`, `load`, `ram`, `regs`,
`png`; `Movie(path).play(core)`; `Trace(core)`. The comment at the top of
`trace.c` says what a trace holds. `Trace.made()` is the list to look at for
arbitrary code execution: every instruction that ran from a word the program
itself had stored, and the instruction that stored it.
