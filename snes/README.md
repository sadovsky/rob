# SNES tools

Two ways to a listing of a SNES game. One takes a published disassembly and
renders it (`asar.py`, described in the main readme). The other, described
here, needs no outside source: run the game in a traced emulator, turn the
trace into a labeled 65816 listing, and assemble the listing back to check
it. Same commands and file layout as `gba/`, `gb/`, `sms/` and `pce/`. No
ROMs, listings or other game data are part of this repository: bring your own
dumps (`.sfc`, `.smc`).

## Building the core

```
snes/build_core.sh                                # needs git, g++ and make
python3 snes/snes9x.py game.sfc --trace           # speed, and what a trace holds
python3 snes/snes9x.py game.sfc --check           # do saved states replay exactly?
python3 snes/snes9x.py game.sfc --compare [PLAIN] # does tracing leave the game alone? PLAIN: an unpatched build
```

The core is Snes9x in its libretro form, at a fixed revision.
`snes9x-hook.patch` adds calls in five places: the instruction loop of the
main CPU, the two interrupt entries, byte and word reads and writes, and the
start of a DMA transfer. They do nothing until a tracer is attached, and the
tracer (`trace.cpp`, compiled into the same library) only looks.

Licenses: Snes9x has its own license, which allows non-commercial use only.
None of its source is in this repository; only `build_core.sh` downloads it.
`snes9x-hook.patch` quotes and changes Snes9x source, so the patch is a
change to Snes9x and falls under the Snes9x license. `trace.cpp` and the
Python files are rob's own, under rob's license; `trace.cpp` uses Snes9x's
header names and nothing else of it. A core built this way is Snes9x and may
only be used as its license allows.

For every ROM byte the tracer keeps:

- whether it ran as an opcode or an operand, and with which M, X and E flags
  (the widths of the accumulator and the index registers, emulation mode),
  the data bank and the direct page; and whether the same instruction later
  ran with other widths, another bank or another page;
- whether it was read as data, by which instruction first, and whether the
  read was 16 bits wide;
- whether a DMA fetched it (and to which register), whether it is part of an
  HDMA table, and whether it was sent to the sound CPU: that is where the
  SPC700 program and the music lie;
- whether an indirect jump read it as a code pointer, and where every
  computed jump, computed call and return to no call site went;
- code that ran from work RAM, with its bytes.

The first of its arrays has the layout of Mesen's code/data log, so
`cdl.py` and `analyze.py --cdl` read it (`trace.py T --rom game.sfc --cdl
out.cdl`). On one game, 3,000 frames with no input gave the same code bytes
and subroutine entries as Mesen 2, apart from a few instructions at the last
frame's edge.

## A session

```
lab.py game.sfc explore 600000 --trace game.trace.json      # coverage-guided play, no script needed
listing.py game.sfc --trace game.trace.json --labels game.labels.json --json game.json.gz --text game.txt
roundtrip.py game.sfc game.json.gz                          # the text assembles back to the ROM
disasm.py game.sfc --annot game.json.gz --out pages/        # the same listing as linked pages
listing.py --listing game.json.gz show 80A07B -n 40         # an address or a name
listing.py --listing game.json.gz refs 7E09C2
lab.py game.sfc run "idle*300 S*5 idle*60" --save play.state --png play.png
lab.py game.sfc --listing game.json.gz who 7E09C2:2 ">*30" --from play.state
batch.py ROMDIR --out OUT --jobs 3                          # all of it for a folder
```

`lab.py -h` has the script language: `B Y A X`, `L R`, `s` is Select, `S` is
Start. `explore` first watches the game with no button pressed (most games
play demos), then keeps a pool of save states and plays at random from them,
keeping what ran new code or read a fair amount of new data. It merges into
the trace file as it goes, takes `--seed`, and starts as well from states
you made yourself (`--states DIR`), which is how to get it past something
random play does not solve.

## What a listing says

```
sub_82E97C:
82:E97C   08           PHP
82:E97D   C2 30        REP #$30
82:E97F . AD 98 09     LDA.W $0998
82:E982 ? 22 4B 83 80  JSL.L sub_80834B
```

Bank and address, tier, bytes, instruction. The tier is blank for code that
ran, `.` for code reached by following code that ran (the side of a branch
never taken, what follows a call), with the flags carried along from there,
and `?` for the targets of jump table entries the trace never saw taken.
The mnemonic's suffix is the operand size: `.B`, `.W`, `.L`. A routine's
first line says what it ran with: `A 8-bit, X/Y 16-bit; data bank $7E;
direct page $0000`.

The weaker tiers never decode a byte the trace saw read as data, and a path
that runs into data, into the middle of an instruction or onto BRK / COP /
STP / WDM is taken back to the last call. Graded against a published
disassembly of one large game after 600,000 frames of unattended play, every
instruction that ran and every one of the `.` tier agreed with it; of the
`?` tier about four in a thousand did not (most a few bytes off a real
instruction start, one with a wrong width). The three tiers together held
about two fifths of that game's instructions. In unattended play most of the
code that will be found is found in the first 100,000 to 200,000 frames;
after that a further 100,000 frames adds a percent or two. `listing.py --score known.json.gz` repeats that, and
`--score-trace longer.trace.json` grades a listing against a second, longer
trace when there is nothing published.

Data the CPU read is rows of `db` and `dw` with the first instruction that
read it; a word that holds the address of something a computed jump reached
is `dw name`, and so is a run of rising words that each point at data the
game read (a table of pointers to data). Operands are named when the trace knows the data bank or
direct page they go through. DMA sources (`gfx_`, `pal_`, `oam_`), sound
uploads (`spc_`), long streams read by the CPU and stretches nothing touched
are one row each, with a size: a cartridge is mostly graphics, sound and
level data, and the round trip checks only the size of those rows.

A SlowROM game that runs in the banks below $80 is listed with those
addresses. An operand that reaches the ROM through another mirror than the
one its name stands for says so: `JSL.L sub_808000-$800000`.

## What is covered

LoROM and HiROM, with or without a copier header; save RAM is recognized in
operands. ExHiROM images load in the core but `rom.py` does not map them.

Special chips: the core emulates them, so such games run and their main CPU
is traced. The CX4 (Mega Man X2 and X3) has no program in the cartridge: it
is a fixed set of functions the game calls through registers at $7F40
onwards, which the listing shows as plain reads and writes; what the chip
fetches from the ROM by itself is not seen. DSP-1 to DSP-4 likewise. The
SA-1 has a second 65C816 and the Super FX its own processor, both running
code from the cartridge: that code is not traced and shows up as data the
trace never saw run, and `rom.py` knows nothing of the SA-1's bank
switching. One game of each kind was traced, listed and round-tripped as a
check; neither listing was graded. S-DD1 and SPC7110 games decompress in
the chip; what their DMA fetches is the compressed data.

Not handled: tables of 24-bit code pointers read as a word and a byte,
instructions that ran with both operand widths (the first one seen is
listed, with a note), and work RAM names: an address gets a name only from
the labels file. Unattended play gets through openings and menus but not
far into a long game; states made by hand take it further.

## Checks

```
python3 snes/cpu.py --test          # every opcode under all four widths to text and back
python3 snes/listing.py --test      # a made-up cartridge and trace through the whole pipeline
python3 snes/snes9x.py game.sfc --check
python3 snes/snes9x.py game.sfc --compare PLAIN_SO
python3 snes/roundtrip.py game.sfc game.json.gz
```
