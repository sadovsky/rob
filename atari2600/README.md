# Atari 2600 tools

Trace a real emulator (Stella), turn the trace into a labelled listing, and
rebuild the ROM from the listing byte for byte. Same commands and file formats
as `gb/`; the annotation method is in `ANNOTATING.md`. No ROMs, listings or
other game data are part of this repository: bring your own dumps (`.a26`).

## Building the core

```
atari2600/build_core.sh                 # needs git, g++, make and patch
python3 atari2600/stella.py game.a26 --trace          # speed check
python3 atari2600/compare.py game.a26                 # against an unhooked Stella
python3 atari2600/stella.py game.a26 --check          # do saved states replay exactly?
```

The script fetches stable-retro v0.9.9 (commit `98b2bed9`, only its
`cores/atari2600` folder: Stella 3.9.3 for libretro) into
`~/code/rob-data/sources/stable-retro-stella`, applies `stella-hook.patch` to a
copy, compiles it with `rob_core.cxx` and writes
`~/code/rob-data/tools/stella/libstella_rob.so`. The patch touches one file,
`M6502.cxx`: three function pointers called at each instruction, bus read and
bus write, null until a tracer is attached. Nothing in the emulation changes.

That revision is the source of the prebuilt `stella_libretro.so` in the
`stable-retro` Python package, so the package is the reference `compare.py`
runs against: same input into both, RAM and picture compared after every
frame, once with the tracer off and once with it on.

## A session

```
lab.py game.a26 explore 20000 --trace game.trace.json     # coverage-guided play, no script needed
disasm.py game.a26 --trace game.trace.json --labels game.labels.json --json game.json --text game.txt
roundtrip.py game.a26 game.json
disasm.py --listing game.json show 0:F123 -n 40
disasm.py --listing game.json refs GRP0
lab.py game.a26 run "reset*5 idle*60" --save play.state --png play.png
lab.py game.a26 --listing game.json who 80:2 "F>*30" --from play.state
lab.py game.a26 --listing game.json lines "idle*1" --from play.state      # the frame, line by line
batch.py ROMDIR --out OUT                                 # all of it for a folder
```

`lab.py -h` has the script language: joysticks, paddle positions and sweeps,
reset, select, the difficulty and TV TYPE levers, pokes, held values, power.

## What a listing line says

```
0:F0F6   851b     sta  GRP0                    | P 52-254 c0
```

Bank and address; the tier (blank: it ran, `.`: reachable, `?`: a guess); the
bytes; the instruction; and where the beam was when it ran. `S` vertical sync,
`V` vertical blank, `P` picture (VBLANK off), `O` overscan (VBLANK on again
after the picture); then scanlines and colour clocks.

- **Scanlines** count from the end of the game's VSYNC, so vertical blank is
  usually 0 to about 36 and the picture about 37 to 229. The top row of a
  screenshot is line 34.
- **Colour clocks** run 0-227 within a line. 0-67 are horizontal blank; pixel x
  is clock 68 + x. The clock is where the instruction starts; its write comes in
  its last CPU cycle (3 clocks each), so 6 clocks later for `sta zp`.
- `~` after a range: several separate bands, all in the JSON.
- `x`: ran only in irregular frames. Power-on code often clears memory before
  the first VSYNC, and lines counted in such a frame are not screen positions,
  so they are left out of the ranges of everything that also ran normally.
- A label is headed `kernel` when an instruction under it wrote graphics,
  colour, playfield or WSYNC in the picture on four or more lines. A loop
  whose blocks have labels of their own can have parts not marked that way;
  "runs in the picture" says where they are.
- Data notes name what the bytes became: the tracer follows a value from the
  ROM byte through A, X, Y and RAM to the register it is stored in. `(altered)`
  means it was masked, shifted or combined on the way. An addition or
  subtraction ends the trail, so a table with only "read by" may still be
  graphics. Of the instructions that read a byte only the first is kept.
- a RAM name can belong to one bank (`"1:A6"` in the labels): four events of
  one cartridge can give the same cell four names.
- `lda $02,x` with a RAM pointer in x is common. When the trace saw it reach
  RAM the number stays a number, "RAM, x is the pointer".
- `INPT4@3C`: the register or label, and the mirror address the ROM names it
  by. Reads and writes at one address are different registers and are named
  separately.

## Banks

Addresses are file offsets shown as `bank:address`, in the mirror the game runs
the bank at (seen in the trace); any mirror is accepted on input. Supported by
the listing: 2K, 4K, F8, F6, F4, each with or without the 128 bytes of
cartridge RAM (`SC`; cells `S00`-`S7F`), E0, FE, and DPC. FE and F4 are
written but have not been run on a real cartridge. An instruction that touches
a hotspot carries "bank switch: continues at". In E0 cartridges the slice an
operand means depends on the window setting; what the trace saw for that
instruction decides, and an operand in a window that held several slices is
left as a number.

DPC (Pitfall II) is emulated by Stella and its 8 KB program is listed; the
2 KB of graphics the DPC chip fetches itself, and its registers at
`$1000-$107F`, are shown as plain bytes and numbers.

## Determinism

Stella fills RAM, the CPU registers and the RIOT timer with random values at
power-on. In this build the generator's seed is the constant 543, so every
power-on is the same one, and the same script from power-on or from a state
always gives the same frames. A game that depends on power-on garbage has
been seen in that one case only.

## Limits

- 6507 and TIA behaviour are Stella 3.9.3's: old, and not exact for some TIA
  tricks, but the same as the reference core.
- NTSC cartridges; PAL ones run as Stella detects them, untested here.
- Joysticks, paddles and driving controllers. With `--controllers driving`, `<`
  and `>` turn the wheel, one of its four positions every four frames, and `F`
  is the button. Checked with a test program only, not with a driving game. The
  keypad and booster controllers, light gun and SaveKey are not scripted.
- `explore` finds what random play finds. Branches it never saw are `.` or `?`,
  and code behind a branch that always goes one way may be data.
- One `Core` per process.
