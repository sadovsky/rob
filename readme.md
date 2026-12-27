# R.O.B. — Reverse-engineering Opcode Buddy

<img src="https://upload.wikimedia.org/wikipedia/commons/6/6c/NES-ROB.jpg" alt="NES R.O.B." width="320"/>

An annotated 6502 disassembler for NES games. Point it at an iNES ROM and it
produces a single self-contained HTML page with hyperlinked cross-references,
auto-generated labels, and named NES hardware registers. Sibling tools for
SNES, Genesis, Game Boy, Master System, Game Gear, TurboGrafx-16 and Atari 2600 games are
described further down.

**This is a research project about annotated assembly**: how to recover and
explain the structure of old software. No ROM images are distributed, and no
graphics, audio or other game assets are extracted or reconstructed by it.

## What it does

- Parses iNES headers and reads the PRG ROM: fixed 16/32 KB carts directly,
  bank-switched carts (MMC1, MMC3, MMC5, UxROM and others) through `banked.py`.
- Finds code in three tiers, strongest evidence first:
  1. **proven** — recursive descent from the NMI / RESET / IRQ vectors,
     plus (when an execution log exists, see below) every opcode the CPU
     actually ran and every dispatch target it actually reached;
  2. **table** — entries of pointer tables that decoded code visibly
     indexes: `lda T+1,x / pha / lda T,x / pha / rts`, `jmp (ptr)`
     dispatch, pointers copied into a task record, split lo/hi tables.
     The address-1 encoding used by the RTS trick is handled, so those
     routines decode at the right alignment;
  3. **guess** — the byte after a routine terminator, and runs of words
     that all point at routine starts. Every guess is traced as an
     all-or-nothing hypothesis: one undefined opcode, `BRK`, jump out of
     PRG, or collision with decoded code or known data discards the lot.
- Detects calls that never return (code followed by garbage after a
  `JSR`), so a coroutine "kill self" does not drag data into the listing.
- Understands the idioms that defeat plain recursive descent:
  jump engines (`jsr JumpEngine` followed by an inline pointer table),
  calls with inline arguments (a routine that pulls its return address,
  adds N and pushes it back, such as a far-call trampoline followed by
  bank and address bytes; when the length varies from call to call, as
  with a string or a list after the `jsr`, the execution log's record of
  where each `RTS` landed gives it),
  the BIT-skip trick (a `$2c` byte hiding an instruction that other code
  jumps into), and always-taken branches (`lda #1 / bne`) followed by
  data.
- Renders pointer tables as `.word Label` rows, with their kind and size.
- Auto-labels jump/branch targets (`L_xxxx`) and referenced data
  (`D_xxxx`); every name is a link to its definition.
- Resolves NES hardware registers by name (`PPUCTRL`, `OAMDMA`, …) and
  RAM/ROM names from `labels.json` in every addressing mode.
- Puts a comment block above each named or called routine: its
  description, who calls / jumps to it, which table slot points at it,
  and which instruction dispatched to it at run time. Data gets
  "read by" notes, including tables only ever reached through a pointer.
- Dims guessed code so it is never mistaken for proven code.
- Shows CHR (graphics) ROM that the program reads as data through
  `PPUDATA`, after the PRG listing, and disassembles at its RAM address
  any code that was copied out of CHR ROM and run there. Both come from
  the execution log.
- Prints ASCII text found in data beside the bytes that hold it, when a
  run of printable bytes reads like English rather than graphics or a
  character table.

## Execution log (`cdl.py`)

`cdl.py` runs the ROM on a small built-in 6502 (no dependencies; the PPU
is faked just enough for NMI-driven game logic to advance) and records
which bytes were executed, which were read as data and by whom, and
where every indirect jump or RTS dispatch landed. `disasm.py` picks up
`<rom>.cdl.json` automatically.

```
python3 cdl.py game.nes --explore 24000 # coverage-guided play, any game
python3 cdl.py game.nes --merge --random 20000 --seed 7 --genie SZXLKEVK
python3 cdl.py game.nes --score         # grade static-only analysis
```

`--explore` needs no per-game script: it keeps a pool of save states and
rewinds to them to chase code it has not run yet. While it plays it also
watches RAM and reports bytes it can identify by behavior (the
controller mirror, per-frame counters).

`--score` is the regression test for the static tiers: it disassembles
without the log and checks the result against it: how many executed
opcodes static analysis found, how many instructions it decoded at the
wrong alignment, and how many bytes the CPU read as data were decoded as
code. Run it after any change to code discovery.

## Batch (`batch.py`)

Builds a listing for every supported ROM in a directory, one dump per
title (`[a1]` alternates, bad dumps and hacks are skipped):

```
python3 batch.py /path/to/roms --cheats /path/to/libretro-database --out ../dissassembly
```

Per game it records an execution log with `--explore`, then seeds labels:
`GG_*` names on the bytes each Game Genie code patches, RAM names from raw
cheats, RAM names inferred by following an "infinite X" patch to the
variable it protects, and RAM identified by observation. Output goes to
`<out>/NES/{html,json,labels,traces}/` with an index. Label files are
only ever added to, so hand edits survive re-runs. The results are
published at [sadovsky/dissassembly](https://github.com/sadovsky/dissassembly).

## Bank-switched cartridges (`banked.py`)

Most NES games have more PRG than fits in the CPU's 32 KB window and swap
banks in and out. `banked.py` handles those:

```
python3 cdl.py game.nes --explore 24000      # log is kept per ROM offset
python3 banked.py game.nes --json game.json  # one page, a section per bank
python3 banked.py game.nes --score           # grade static-only analysis
```

- The tracer emulates the mapper (MMC1, MMC3 with its scanline IRQ and its
  TLSROM and Namco 108 variants (206, 76 with its 2 KB CHR banks and 95 with its nametable selection), Tengen RAMBO-1 (mappers 64 and 158), UxROM
  (and 180, with the first bank fixed instead of the last),
  AxROM, Color Dreams, GxROM, Jaleco's JF-11 and JF-14 (140), BNROM (and mapper 241, BNROM with work RAM), NINA-03/06, Sachen SA-008-A (148), Camerica, MMC2 and
  MMC4 (9 and 10), Konami VRC1 (75), Taito X1-005 (80, and 207 with a nametable per CHR
  bank), the Irem and Jaleco discrete board (78), Bandai's (70, 152), Sunsoft
  FME-7 with its cycle-counting IRQ (its sound channels are ignored), Konami
  VRC2 and VRC4 (mappers 21, 22, 23 and 25) and VRC6 (24 and 26, without its
  sound or its CHR and nametable modes) with their scanline IRQ, Konami VRC7
  (85) with the same IRQ, its work RAM switch and banked CHR RAM but not its
  sound, Irem H3001 (65) with its cycle IRQ, Taito TC0190 (33), Namco 129/163
  (19) with CHR ROM as nametables, its RAM and its cycle IRQ but not its
  sound, Namco 175 and 340 (210), Bandai FCG-1/2 and LZ93D50 (16, 153, 157
  and 159) with their cycle IRQ and serial EEPROMs, Sunsoft-4 (68) with its
  nametables from CHR ROM, the Action 52 board (228), Caltron 6-in-1 (41), the
  two-game MMC3 cartridge (47), the Nintendo World Championships cartridge (105)
  with its timer IRQ, Maxi 15 (234), whose registers answer to reads, NTDEC's
  Super Gun (81), Rumble Station (46), Asder 20 in 1 (290),
  RacerMate Challenge II (168) with its 64 KB of CHR RAM and cycle IRQ, five
  boards from Taiwan (TXC's 36, 132 and 189, Bit Corp.'s 38, NTDEC's 193), and MMC5
  with its PRG modes, multiplier, ExRAM, banked work RAM and scanline IRQ)
  and records every arrangement of banks the game used, and which slots
  ran code under each. MMC5's vertical split, extended attributes and
  sound are not emulated; `lab.py` draws MMC2's and MMC4's self-switching CHR latches
  by replaying the PPU's pattern fetches.
- From that, each 8 KB unit of PRG gets a home address and the set of
  units that are always mapped beside it. One disassembly pass runs per
  distinct arrangement, with every other slot treated as absent.
- A jump from the fixed bank into switchable address space could be meant
  for any bank, so it is only trusted where the log saw it happen;
  otherwise the target has to pass the same all-or-nothing test as any
  other guess. Entry points one pass finds in a bank it merely borrows
  are handed to the pass that owns that bank.
- Names in a switchable bank carry its number (`L03_8123`); the fixed bank
  keeps plain names. Writes to mapper registers are named
  (`sta MMC3_BankSelect`). Label files use `bb:aaaa` keys for ROM.

On the bank-switched titles checked so far static analysis alone finds 23-98% of
the code the tracer executed, with 0-1 misaligned instructions and almost
nothing decoded as code that the CPU read as data. With the log, executed
code is proven and the rest is layered on top.

## Famicom Disk System (`fds.py`, `fdslist.py`)

Disk images (`.fds`, with or without the 16-byte fwNES header) load
like cartridges in `cdl.py`, `lab.py` and `disasm.load_ines`. The RAM
adapter (32 KB of RAM at $6000-$dfff, 8 KB CHR RAM, the timer and disk
IRQs, byte-at-a-time disk reads and writes) and the drive are modeled
on FCEUmm, which they match frame for frame in RAM on the games tried.
The BIOS is not part of rob: name your copy of `DISKSYS.ROM` in
`$ROB_FDS_BIOS`. Disk writes stay in memory; the image file is never
written. Scripts swap disks with `eject` and `side:N` (0-based):

```
python3 lab.py game.fds view out.png "idle*600 start*2 idle*300 eject idle*30 side:1 idle*600"
python3 fds.py game.fds                      # files on each side; image round trip
python3 fdslist.py game.fds --script "..." --cdl game.cdl.json -o game.html --json game.json
python3 fdslist.py game.fds --roundtrip game.html   # the image again, byte for byte
```

A disk game's unit is the disk file, not the bank: `fdslist.py` lists
every side in disk order, each file at the address it loads to, with
the code that ran there attributed to the file loaded at the time (files
loaded over the same addresses keep separate labels). Calls into the
BIOS are named; the BIOS itself is not listed. FDS sound registers are
accepted and the envelopes run (games read them back), but nothing is
played.

## Annotating by experiment (`lab.py`)

Names and comments beyond the automatic ones are worked out by running
experiments on the tracer, usually by an LLM following
[ANNOTATING.md](ANNOTATING.md). `lab.py` is the bench:

```
python3 lab.py game.nes --listing game.json run "idle*300 start*6 idle*120" --save title.state
python3 lab.py game.nes --listing game.json changes "right*60" --from play.state
python3 lab.py game.nes --listing game.json who 0597 "right*45" --from play.state
python3 lab.py game.nes --listing game.json view shot.png "idle*10" --from play.state
```

- Scripts mix button steps (`right+a*24`), `poke:ADDR=VAL`,
  `hold:ADDR=VAL ... release` and `movie:run.fm2:LO-HI`. Port 2 can hold a
  Power Pad (`pp1`-`pp12`) or a Zapper (`aim:X,Y`, `trigger`), which senses
  the picture's light as the beam passes.
- Commands cover RAM changes and diffs, freezing a byte, Game Genie
  patches, who reads or writes an address, calls made in a frame, sprite
  and screen rendering, and merging a scripted run into the execution log
  (`cover`).
- Published tool-assisted runs (FCEUX `.fm2`, BizHawk `.bk2`) can be
  replayed with `cdl.py --movie` or the `movie:` step to reach deep into a
  game. Timing is approximate, so a run holds sync for a while and then
  drifts; it must have been recorded on the same ROM revision.
- Every name records its evidence in its comment; the notes an annotator
  leaves in `_meta.annotation` are printed at the top of the listing.

## Carrying names between games (`propagate.py`)

Sequels, prototypes and games on one publisher's engine share routines
byte for byte apart from the addresses they use. `propagate.py` finds a
named routine of an annotated game in other listings (identical opcodes,
immediates and branch offsets, addresses mapping one-to-one over at least
12 instructions) and carries the name across; where matched code agrees
on where a variable lives, the RAM name follows too. A short match must
be backed by others from the same source game. Each carried name says
what it matched and is listed under `_matched` in the label file.

```
python3 propagate.py ../dissassembly/NES --sources SLUG [SLUG ...] --verbose
python3 propagate.py ../dissassembly/NES --sources ... --write
```

## Genesis / Mega Drive (`genesis/`)

68000 tools on the Genesis Plus GX libretro core: a tracer, unattended play
that looks for new code (`lab.py explore`), a listing in four tiers with the
header, the vectors, hardware registers and jump and pointer tables named, a
round trip that builds the ROM from the listing alone, a static listing of the
Z80 sound program, and a batch script. Same commands and file layout as
`gba/`, `sms/` and `pce/`; see [`genesis/README.md`](genesis/README.md).

```
genesis/build_core.sh                        # clone and build the plain and the hooked core
python3 genesis/lab.py game.md explore 600000 --trace game.trace.json
python3 genesis/disasm.py game.md --trace game.trace.json --labels game.labels.json \
        --json game.json --text game.txt
python3 genesis/roundtrip.py game.md game.json
python3 genesis/batch.py ROMDIR --out OUT    # all of it for a folder
python3 genesis/disasm.py --listing game.json show 0010B4 -n 40
python3 genesis/lab.py game.md --listing game.json who FF2008:2 "A*2 idle*30" --from x.state
```

- `retro.py` drives the core from Python: frames, 3- or 6-button pads, the
  region of the console, work RAM by bus address, states in memory or on
  disk, pictures as PNG. With `trace=True` it loads the hooked core and
  `trace.c`, which records which ROM bytes ran, which were read as data and
  by which instructions, where indirect jumps landed, what was written into
  Z80 RAM, per-address execution counts, and reads, writes and executions
  inside watched ranges (with D0-D7/A0-A7 for executions).
- `m68k.py` decodes and assembles the plain 68000 (`--test`: every opcode to
  text and back). `disasm.py` builds the listing; `roundtrip.py` checks it
  and rebuilds the ROM; `z80list.py` lists the Z80 program.
- `lab.py` is the bench: `run`, `strip` (tiled pictures of a script),
  `changes`, `settle`, `who`, `bp`, `calls`, `cover`, `explore`, `dump`,
  `search`, with scripts of button steps, pokes, held values and movies.
- `movie.py` reads Gens `.gmv` and BizHawk `.bk2` and writes both.
- `search.py`: breadth-first search over input with states merged by RAM
  (small menus only), and `chain`, which shortens a stretch of dialog or
  cutscene event by event on all cores.

First used on Shining in the Darkness. There is no HTML output for Genesis
listings yet.

## Game Boy / Game Boy Color (`gb/`)

A third set of tools, for the SM83 (LR35902) games of the Game Boy and Game
Boy Color, built around BizHawk's Gambatte core:

```
gb/build_core.sh                                  # clone and build the core with the tracer linked in
python3 gb/gambatte.py game.gbc --trace           # speed check; the Core class is the API
python3 gb/gambatte.py game.gbc --avcheck         # is running without video safe for searches?
python3 gb/lab.py game.gbc explore 2000000 --trace game.trace.json   # coverage-guided play
python3 gb/lab.py game.gbc cover "movie:run.bk2" --trace game.trace.json
python3 gb/disasm.py game.gbc --trace game.trace.json --labels game.labels.json \
        --json game.json --text game.txt
python3 gb/disasm.py game.gbc --trace game.trace.json --score
python3 gb/roundtrip.py game.gbc game.json        # assemble the listing back and compare
python3 gb/disasm.py --listing game.json show 03:4A2F -n 40
python3 gb/lab.py game.gbc --listing game.json who C0A0:2 "A*2 idle*30" --from x.state
```

- `build_core.sh` builds `pokemon-speedrunning/gambatte-core` at the revision
  BizHawk 2.11.1 uses, unpatched, as one shared library with `trace.c`. The
  core already calls back for every opcode fetch, read and write and reports
  ROM accesses by file offset, so the bank of every executed byte is known.
- `gambatte.py` drives it from Python the way BizHawk does (a frame is one
  `runfor` of 35,112 samples that ends at vblank; the other two frame modes
  of BizHawk are there for movies that use them): buttons, memory by bus
  address or by WRAM bank, states, pictures as PNG. With `trace=True` the
  tracer records which ROM bytes ran, which were read as data and by which
  instruction, where `jp hl` and `ret`-as-jump landed, which bank each call
  from bank 00 into `$4000-$7FFF` reached, execution counts, and reads,
  writes and executions in watched ranges with the registers. Untraced it
  runs at 6,000-25,000 frames a second; `video=False` skips drawing and
  sound and `--avcheck` proves per game that RAM stays identical.
- **Boot ROM.** BizHawk boots through the real boot ROM whenever it records
  a movie, and timing differs from the first frame without it. We do not
  ship one: put `dmg_boot.bin`, `cgb_boot.bin` (and `agb_boot.bin`, the
  `cgb_agb_boot.bin` dump, for movies made in GBA mode) in
  `~/code/rob-data/firmware/gb/`. Without them the core starts at `$0100`,
  which is fine for annotation but will not sync with a BizHawk movie.
  With them, published TASVideos movies replay from power-on to their
  endings: Wario Land 3 (82,674 frames), Metroid II (68,672 frames, GBA
  mode, sub-frame input lengths, Power presses) and Pokémon Blue (36,057
  frames, GBA mode) all reach their credits.
- `sm83.py` decodes and assembles the CPU (rgbds syntax). `disasm.py` builds
  the listing bank by bank, addresses written `bank:address`: code that ran,
  code reachable from it and from the entry point and interrupt vectors,
  jump tables after a call to a table-jump routine (`pop hl` ... `jp hl`;
  found from the trace or from its shape), and guesses after routine ends,
  which must decode cleanly *and* call or jump to something known code
  already uses (the SM83 has only 11 undefined opcodes, so decoding cleanly
  proves nothing). The bank meant by a call from bank 00 comes from the
  trace, then from `ld a, N` followed by a write to the mapper (directly or
  through a routine that only does that). Hardware registers and mapper
  writes are named. `--score` grades static analysis against the trace.
- `roundtrip.py` assembles every row of a listing back and compares it with
  the ROM.
- `lab.py` is the bench: `run`, `strip`, `changes`, `settle`, `who`, `bp`,
  `calls`, `cover`, `explore`, `dump`, `search`, with scripts of button
  steps, pokes, held values, movies and the Power button.
- `movie.py` reads and writes BizHawk `.bk2` movies for Gambatte, including
  those with sub-frame "Input Length".

Run on 23 games so far (MBC1, MBC3 and MBC5 boards, 64 KB to 2 MB): every
listing round-trips, and nothing the tracer ran is decoded misaligned. How much of the traced code static
analysis finds without the trace depends on how the game dispatches: 87% on
Metroid II and 74% on 1942, but 2-15% on Adventure Island, Wario Land 3 and
Warriors of Might and Magic, which reach most of their code through
far-call routines and pointer tables the disassembler does not understand
yet.

Not done yet: HTML output, memory read by OAM DMA and HDMA is not marked as
data (the CPU does not fetch it), code copied to RAM is not listed, MBC1
multicarts and MMM01 (bank 00 window not at offset 0) are not handled, and
Super Game Boy mode is not offered.

## Master System / Game Gear (`sms/`)

Z80 tools for Sega's 8-bit consoles, on the Genesis Plus GX revision BizHawk
2.11.1 ships: a tracer, coverage-guided play, a bank-by-bank listing that
assembles back to the ROM, and a batch script. Same commands as `gb/`; see
[`sms/README.md`](sms/README.md).

## TurboGrafx-16 / PC Engine (`pce/`)

HuC6280 tools for HuCard games, on the Mednafen revision BizHawk 2.11.1 ships
as TurboNyma: a tracer, coverage-guided play, a bank-by-bank listing that
assembles back to the ROM, and a batch script. Same commands as `sms/`; see
[`pce/README.md`](pce/README.md).

## Game Boy Advance (`gba/`)

ARM and Thumb tools on the mGBA revision BizHawk 2.11.1 ships: a tracer,
coverage-guided play, a listing with literal pools, jump tables and code that
runs from RAM traced back to the ROM, a round-trip check, and a batch script.
Same commands as `gb/` and `pce/`; see [`gba/README.md`](gba/README.md).

## Atari 2600 (`atari2600/`)

The same kind of tools for the 6507 games of the Atari 2600, on the Stella
core that stable-retro ships:

```
atari2600/build_core.sh                           # fetch, patch and build the core with the tracer linked in
python3 atari2600/compare.py game.a26             # same RAM and picture as the unpatched core?
python3 atari2600/lab.py game.a26 explore 20000 --trace game.trace.json
python3 atari2600/disasm.py game.a26 --trace game.trace.json --labels game.labels.json \
        --json game.json --text game.txt
python3 atari2600/roundtrip.py game.a26 game.json
python3 atari2600/lab.py game.a26 --listing game.json who GRP0 "idle*2" --from x.state
```

Every instruction that ran is shown with the part of the frame, scanlines and
color clocks it ran at, so display kernels, vertical blank and overscan code
can be told apart at a glance, and data tables say which register their bytes
ended up in. Bank switching (F8, F6, E0, Superchip RAM, DPC), the undocumented
opcodes and the mirrored addresses all round-trip. See `atari2600/README.md`
for building the core, reading a listing, and the limits.

## Tested on

The pipeline has produced a listing for 755 commercial NES titles (the
USA library on the supported boards: NROM, CNROM, MMC1, MMC3, UxROM,
AxROM and others), with no failures on that set. None of that output is
distributed here; the list is only to say what the tools have been run on.

Eight hundred and ninety-nine of those were then annotated in depth by experiment with
`lab.py` (save states, RAM pokes, patches, input movies), and each of
their listings was checked with `roundtrip.py` to reconstruct the ROM
exactly:

10-Yard Fight, 1942, 1943, 720 Degrees, 8 Eyes, The 3-D Battles of
WorldRunner, Abadox, Action 52, AD&D DragonStrike, AD&D Heroes of the
Lance, AD&D Hillsfar, AD&D Pool of Radiance, The Addams Family, The Addams
Family: Pugsley's Scavenger Hunt, Adventure Island, Adventure Island 3,
Adventure Island II, Adventures in the Magic Kingdom, The Adventures of
Bayou Billy, The Adventures of Captain Comic, Adventures of Dino Riki, The
Adventures of Gilligan's Island, Adventures of Lolo, Adventures of Lolo 2,
Adventures of Lolo 3, The Adventures of Rad Gravity, The Adventures of
Rocky and Bullwinkle and Friends, Adventures of Tom Sawyer, After Burner,
Air Fortress, Airwolf, Akumajou Special: Boku Dracula-kun, Al Unser Jr.
Turbo Racing, Aladdin, Alfred Chicken, Alien 3, Alien Syndrome, All-Pro
Basketball, Alpha Mission, Amagon, American Gladiators, Anticipation,
Arabian Dream Scheherazade, Arch Rivals, Archon, Arctic Adventure,
Arkanoid, Arkista's Ring, Armadillo, Asder 20 in 1, Asterix, Astyanax,
Athena, Athletic World, Atlantis no Nazo, Attack of the Killer Tomatoes,
Aussie Rules Footy, Baby Boomer, Back to the Future, Back to the Future
Part II & III, Bad Dudes, Bad News Baseball, Bad Street Brawler, Balloon
Fight, Banana Prince, Bandai Golf: Challenge Pebble Beach, Bandit Kings of
Ancient China, Barbie, The Bard's Tale, Barker Bill's Trick Shooting, Base
Wars, Baseball, Baseball Simulator 1.000, Baseball Stars, Baseball Stars
II, Bases Loaded, Bases Loaded 3, Bases Loaded 4, Bases Loaded II, Batman,
Batman Returns, Batman: Return of the Joker, Battle Chess, The Battle of
Olympus, Battle Tank, Battleship, Battletoads, Battletoads & Double
Dragon, Beauty and the Beast, Bee 52, Beetlejuice, Best of the Best:
Championship Karate, Bible Adventures, Bible Buffet, Big Bird's Hide and
Speak, Big Nose Freaks Out, Big Nose Freaks Out (Aladdin), Big Nose the
Caveman, Bigfoot, Bikkuri Nekketsu Shin Kiroku, Bill & Ted's Excellent
Video Game Adventure, Bill Elliott's NASCAR Challenge, Binary Land, Bionic
Commando, The Black Bass, Blackjack, Blades of Steel, Blaster Master, The
Blue Marlin, The Blues Brothers, Bo Jackson Baseball, Bokosuka Wars,
Bomberman, Bomberman II, Bonk's Adventure, Boulder Dash, A Boy and His
Blob, Bram Stoker's Dracula, Break Time, BreakThru, Bubble Bath Babes,
Bubble Bobble, Bubble Bobble Part 2, Bucky O'Hare, The Bugs Bunny Birthday
Blowout, The Bugs Bunny Crazy Castle, Bump 'n' Jump, Burai Fighter,
BurgerTime, Cabal, Caesar's Palace, California Games, Caltron 6-in-1,
Capcom's Gold Medal Challenge '92, Captain America and the Avengers,
Captain Planet and the Planeteers, Captain SkyHawk, Captain Tsubasa,
Casino Kid, Casino Kid 2, Castelian, Castle of Deceit, Castle of Dragon,
Castlequest, Castlevania, Castlevania II: Simon's Quest, Castlevania III:
Dracula's Curse, Caveman Games, Chack'n Pop, Challenge of the Dragon,
Challenger, Championship Bowling, Championship Pool, Championship Rally,
Cheetahmen II, The Chessmaster, Chiller, Chip 'n Dale Rescue Rangers, Chip
'n Dale Rescue Rangers 2, Chubby Cherub, Circus, Circus Caper, Circus
Charlie, City Connection, Clash at Demonhead, Classic Concentration,
Cliffhanger, Clu Clu Land, Cobra Command, Cobra Triangle, Cocoron, Code
Name: Viper, Color a Dinosaur, Commando, Conan: The Mysteries of Time,
Conflict, Conquest of the Crystal Palace, Contra, Contra Force, Cool
World, Cowboy Kid, Crackout, Crash 'n' the Boys: Street Challenge,
Creatom, Crime Busters, Crisis Force, Crystal Mines, Crystalis, Cyberball,
Cybernoid: The Fighting Machine, Dance Aerobics, Danny Sullivan's Indy
Heat, Darkman, Darkwing Duck, Dash Galaxy in the Alien Asylum, Day
Dreamin' Davey, Days of Thunder, Deadly Towers, Death Race, Deathbots,
Defender II, Defender of the Crown, Defenders of Dynatron City, Demon
Sword, Desert Commander, Destination Earthstar, Destiny of an Emperor,
Devil World, Dick Tracy, Die Hard, Dig Dug, Dig Dug II, Digger: The Legend
of the Lost City, Digital Devil Story: Megami Tensei II, Dirty Harry,
Dizzy the Adventurer, Donkey Kong, Donkey Kong 3, Donkey Kong Classics,
Donkey Kong Jr., Donkey Kong Jr. Math, Door Door, Double Dare, Double
Dragon, Double Dragon II: The Revenge, Double Dragon III: The Sacred
Stones, Double Dribble, Double Strike, Dr. Chaos, Dr. Jekyll and Mr. Hyde,
Dr. Mario, Dragon Ball: Daimaou Fukkatsu, Dragon Buster II, Dragon
Fighter, Dragon Power, Dragon Quest, Dragon Quest II, Dragon Quest III,
Dragon Spirit: The New Legend, Dragon Warrior, Dragon Warrior II, Dragon
Warrior III, Dragon Warrior IV, Dragon's Lair, Drop Zone, Duck Hunt, Duck
Maze, DuckTales, DuckTales 2, Dudes With Attitude, Dungeon Magic: Sword of
the Elements, Dusty Diamond's All-Star Softball, Dynowarz: Destruction of
Spondylus, Déjà Vu, El Bloque Magico, El Destructor, Elevator Action,
Eliminator Boat Duel, Elite, Esper Dream 2: Aratanaru Tatakai, Evert &
Lendl Top Player's Tennis, Excitebike, Exodus, F-1 Sensation, F-117A
Stealth Fighter, F-15 City War, F-15 Strike Eagle, Famicom Wars, Family
Feud, The Fantastic Adventures of Dizzy, The Fantastic Adventures of Dizzy
(1993 Version), Fantasy Zone, Faria, Faxanadu, Felix the Cat, Ferrari
Grand Prix Challenge, Fester's Quest, Final Fantasy, Final Fantasy II,
Final Fantasy III, Fire 'n Ice, Fire Emblem: Ankoku Ryuu to Hikari no
Tsurugi, Fire Hawk, Firehouse Rescue, Fist of the North Star, Flight of
the Intruder, The Flintstones: The Rescue of Dino & Hoppy, The
Flintstones: The Surprise at Dinosaur Peak!, Flying Dragon: The Secret
Scroll, Flying Warriors, Formula One: Built to Win, Four Players' Tennis,
Frankenstein: The Monster Returns, Freedom Force, Friday the 13th, Fudou
Myouou Den, Fun House, G.I. Joe, G.I. Joe: The Atlantis Factor, Galactic
Crusader, Galaga, Galaxy 5000, Ganbare Goemon 2, Ganbare Goemon Gaiden:
Kieta Ougon Kiseru, Ganbare Goemon! Karakuri Douchuu, Ganso Saiyuuki:
Super Monkey Daibouken, Gargoyle's Quest II, Gauntlet, Gauntlet II,
Gemfire, Genghis Khan, George Foreman's KO Boxing, Getsu Fuuma Den,
Ghostbusters, Ghostbusters II, Ghosts 'n Goblins, Ghoul School, Gluk the
Thunder Warrior, Goal!, Goal! Two, Godzilla 2: War of the Monsters,
Godzilla: Monster of Monsters, Golf, Golf Grand Slam, Golgo 13: Top Secret
Episode, Goonies, The Goonies II, Gotcha! The Sport!, Gradius, Gradius II,
The Great Waldo Search, Greg Norman's Golf Power, Gremlins 2: The New
Batch, The Guardian Legend, Guerrilla War, Gumshoe, Gun-Nac, Gun.Smoke,
Gyromite, Gyruss, Hammerin' Harry, Harlem Globetrotters, Hatris, Heavy
Barrel, Heavy Shreddin', Higemaru Makaijima, High Speed, Hogan's Alley,
Hokuto no Ken, Hollywood Squares, Holy Diver, Home Alone, Home Alone 2:
Lost in New York, Hook, Hoops, Hoshi o Miru Hito, Hot Slots, Hudson Hawk,
The Hunt for Red October, Hydlide, Hydlide Special, I Can Remember, Ice
Climber, Ice Hockey, Ikari III: The Rescue, Ikari Warriors, Ikari Warriors
II: Victory Road, Ike Ike! Nekketsu Hockey-bu, Image Fight, The Immortal,
Impossible Mission II, The Incredible Crash Dummies, Indiana Jones and the
Last Crusade (Taito), Indiana Jones and the Last Crusade (Ubi Soft),
Indiana Jones and the Temple of Doom, Indiana Jones and the Temple of Doom
(Tengen), Infiltrator, International Cricket, Iron Tank, Ironsword:
Wizards & Warriors II, Isolated Warrior, Ivan 'Ironman' Stewart's Super
Off Road, Jack Nicklaus' Greatest 18 Holes of Major Championship Golf,
Jackal, Jackie Chan's Action Kung Fu, Jackpot, James Bond Jr, Jaws,
Jeopardy!, Jeopardy! 25th Anniversary Edition, Jeopardy! Junior Edition,
The Jetsons: Cogswell's Caper!, Jimmy Connors Tennis, JJ: Tobidase
Daisakusen Part II, Joe & Mac, John Elway's Quarterback, Jordan vs. Bird:
One on One, Joshua & the Battle of Jericho (Ver 5.0), Joshua & the Battle
of Jericho (Ver 6.0), Journey to Silius, Joust, Joy Mech Fight, The Jungle
Book, Jurassic Park, Kabuki: Quantum Fighter, Kamen no Ninja: Hanamaru,
Karate Champ, The Karate Kid, Karnov, Kick Master, Kick Off, Kickle
Cubicle, Kid Icarus, Kid Klown in Night Mayor World, Kid Kool, Kid Niki:
Radical Ninja, King Neptune's Adventure, King of Kings: The Early Years,
King of Kings: The Early Years (Ver 5.0), King's Knight, King's Quest V,
Kings of the Beach, Kirby's Adventure, Kiwi Kraze, Klash Ball, Klax,
Knight Rider, Konami Hyper Soccer, Konami Wai Wai World, Krazy Kreatures,
The Krion Conquest, Krusty's Fun House, Kung Fu, Kung-Fu Heroes,
L'Empereur, Laser Invasion, Last Action Hero, The Last Ninja, The Last
Starfighter, Lee Trevino's Fighting Golf, Legacy of the Wizard, The Legend
of Kage, The Legend of Prince Valiant, Legend of the Ghost Lion, The
Legend of Zelda, Legendary Wings, Legends of the Diamond, Lemmings, Les
Chevaliers du Zodiaque, Lethal Weapon, Life Force, Linus Spacehead's
Cosmic Crusade, The Lion King, Little League Baseball: Championship
Series, The Little Mermaid, Little Nemo: The Dream Master, Little Ninja
Brothers, Little Red Hood, Little Samson, Lode Runner, The Lone Ranger,
Loopz, Low G Man: The Low Gravity Man, Lunar Pool, M.C. Kids, M.U.L.E.,
M.U.S.C.L.E.: Tag Team Match, Mach Rider, Mad City, Mad Max, The Mafat
Conspiracy, Magic Carpet 1001, Magic Darts, Magic Johnson's Fast Break,
The Magic of Scheherazade, Magician, MagMax, Major League Baseball, Maniac
Mansion, Mappy, Mappy-Land, Marble Madness, Mario Bros., Mario Is
Missing!, Mario's Time Machine, Marvel's X-Men, Master Chu & The Drunkard
Hu, Maxi 15, Mechanized Attack, Mega Man, Mega Man 2, Mega Man 3, Mega Man
4, Mega Man 5, Mega Man 6, Megami Tensei, Menace Beach, Mendel Palace,
Mermaids of Atlantis, Metal Fighter, Metal Gear, Metal Mech, Metal Slader
Glory, Metal Storm, Metroid, Michael Andretti's World Grand Prix, Mickey
Mousecapade, Mickey's Adventures in Numberland, Mickey's Safari in
Letterland, Micro Machines, MiG-29 Soviet Fighter, Might and Magic, Mighty
Bomb Jack, Mighty Final Fight, Mike Tyson's Punch-Out!!, Millipede,
Milon's Secret Castle, The Miracle Piano Teaching System, Mission Cobra,
Mission: Impossible, Moeru! Oniisan, Momotarou Densetsu, Monopoly, Monster
in My Pocket, Monster Party, Monster Truck Rally, Moon Crystal, Moon
Ranger, Mother, Motor City Patrol, Mr. Gimmick, Ms. Pac-Man, Ms. Pac-Man
(Namco), Muppet Adventure: Chaos at the Carnival, The Mutant Virus,
Mystery Quest, NARC, Nekketsu Koukou Dodgeball-bu: Soccer Hen, NES Open
Tournament Golf, NES Play Action Football, New Ghostbusters II, The New
Zealand Story, NFL Football, Nigel Mansell's World Championship Challenge,
A Nightmare on Elm Street, Nightshade, Ninja Crusaders, Ninja Gaiden,
Ninja Gaiden II, Ninja Gaiden III, Ninja Kid, Nintendo World Championships
1990, Nintendo World Cup, Noah's Ark, Nobunaga's Ambition, Nobunaga's
Ambition II, North & South, Nuts & Milk, Operation Secret Storm, Operation
Wolf, Orb-3D, Othello, Othello (HES), Over Horizon, Overlord, P'radikus
Conflict, P.O.W.: Prisoners of War, Pac-Man, Pac-Man (Namco), Pac-Man
(Tengen), Pac-Mania, Palamedes, Panic Restaurant, Paperboy, Paperboy 2,
Parasol Stars: The Story of Bubble Bobble III, Parodius, Peek-A-Boo Poker,
Perfect Fit, Pesterminator: The Western Exterminator, Peter Pan & The
Pirates, Phantom Fighter, Pictionary, Pinball, Pinball Quest, Pinbot, Pipe
Dream, Pipemania, Pirates!, Platoon, Policeman, Popeye, Portopia Renzoku
Satsujin Jiken, Power Blade, Power Blade 2, Power Punch II, Predator,
Prince of Persia, Princess Tomato in the Salad Kingdom, Pro Sport Hockey,
Pro Wrestling, Punch-Out!!, The Punisher, Puss 'n Boots: Pero's Great
Adventure, Puzzle, Puzznic, Pyramid, Pyramid (Hacker edition), Q*bert,
Qix, Quattro Adventure, Quattro Adventure (Aladdin), Quattro Arcade,
Quattro Sports, Quattro Sports (Aladdin), Quattro Sports (V3 Plug-Thru
Cart), R.B.I. Baseball, R.B.I. Baseball 2, R.B.I. Baseball 3, R.C. Pro-Am,
R.C. Pro-Am II, Race America, Racermate Challenge II, Racket Attack,
Rackets & Rivals, Rad Racer, Rad Racer II, Rad Racket: Deluxe Tennis II,
Radia Senki: Reimei Hen, Raid 2020, Raid on Bungeling Bay, Rainbow Islands
(Ocean), Rainbow Islands: The Story of Bubble Bobble 2, Rally Bike, Rambo,
Rampage, Rampart, Remote Control, The Ren & Stimpy Show: Buckaroo$!,
Renegade, Rescue: The Embassy Mission, Ring King, River City Ransom, Road
Fighter, Road Runner, RoadBlasters, Robin Hood: Prince of Thieves, Robo
Warrior, RoboCop, RoboCop 2, RoboCop 3, Robodemons, Rock 'n Ball, Rocket
Ranger, The Rocketeer, Rockin' Kats, Rod Land, Roger Clemens' MVP
Baseball, Rollerball, Rollerblade Racer, RollerGames, Rolling Thunder,
Rolling Thunder (Japan), Romance of the Three Kingdoms, Romance of the
Three Kingdoms II, Roundball: 2-on-2 Challenge, Rumble Station 15 in 1,
Rush'n Attack, Rygar, S.C.A.T.: Special Cybernetic Attack Team, Sanma no
Meitantei, Sea of Dreamland, Secret Scout in the Temple of Demise, Section
Z, Seicross, Sesame Street 1-2-3, Sesame Street A-B-C, Sesame Street ABC &
123, Sesame Street Countdown, Shadow of the Ninja, Shadowgate,
Shatterhand, Shingen the Ruler, Shinobi, Shockwave, Shooting Range, Short
Order / Eggsplode!, Side Pocket, Silent Assault, Silent Service, Silkworm,
Silver Surfer, The Simpsons: Bart vs. the Space Mutants, The Simpsons:
Bart vs. the World, The Simpsons: Bartman Meets Radioactive Man, Skate or
Die 2: The Search for Double Trouble, Skate or Die!, Ski or Die, Skull &
Crossbones, Sky Kid, Sky Shark, Slalom, Smash T.V., The Smurfs, Snake
Rattle 'n' Roll, Snake's Revenge, Snoopy's Silly Sports Spectacular, Snow
Bros., Soccer, Solar Jetman: Hunt for the Golden Warpship, Solitaire,
Solomon's Key, Solstice, Space Shuttle Project, Spelunker, Spelunker II:
Yuusha e no Chousen, Spider-Man: Return of the Sinister Six, Spiritual
Warfare (Ver 6.0), Spiritual Warfare (Ver 6.1), Splatterhouse: Wanpaku
Graffiti, Spot: The Video Game, Spy Hunter, Spy vs. Spy, Sqoon, Stack-Up,
Stadium Events, Stanley: The Search for Dr. Livingston, Star Force, Star
Soldier, Star Trek: 25th Anniversary, Star Trek: The Next Generation, Star
Voyager, Star Wars, Star Wars: The Empire Strikes Back, Starship Hector,
StarTropics, Stealth ATF, Stinger, Street Cop, Street Fighter 2010,
Strider, Stunt Kids, Summer Carnival '92 - Recca, Sunday Funday: The Ride,
Super C, Super Cars, Super Dodge Ball, Super Glove Ball, Super Gun, Super
Jeopardy!, Super Mario Bros., Super Mario Bros. / Duck Hunt, Super Mario
Bros. / Duck Hunt / World Class Track Meet, Super Mario Bros. 2, Super
Mario Bros. 3, Super Pitfall, Super Spike V'Ball, Super Spike V'Ball /
Nintendo World Cup, Super Sprint, Super Spy Hunter, Super Team Games,
Super Turrican, Superman, Swamp Thing, Sweet Home, Sword Master, Swords
and Serpents, T&C 2: Thrilla's Surfari, T&C Surf Designs, Taboo: The Sixth
Sense, Tag Team Wrestling, Tagin' Dragon, Takahashi Meijin no Bugutte
Honey, Takeshi no Chousenjou, TaleSpin, Target: Renegade, Tecmo Baseball,
Tecmo Bowl, Tecmo Cup Soccer Game, Tecmo NBA Basketball, Tecmo Super Bowl,
Tecmo World Cup Soccer, Tecmo World Wrestling, Teenage Mutant Ninja
Turtles, Teenage Mutant Ninja Turtles II: The Arcade Game, Teenage Mutant
Ninja Turtles: Tournament Fighters, Tennis, The Terminator, Terminator 2:
Judgment Day, Terra Cresta, Tetris, Tetris (Tengen), Tetris 2, Tetris 2 +
Bombliss, The Three Stooges, Thunder & Lightning, Thunderbirds,
Thundercade, Tiger-Heli, Tiles of Fate, Time Lord, Times of Lore, Tiny
Toon Adventures, Tiny Toon Adventures 2: Trouble in Wackyland, Tiny Toon
Adventures Cartoon Workshop, TMNT III: The Manhattan Project, To the
Earth, Toki, Tom & Jerry (and Tuffy), Tombs & Treasure, Toobin', Top Gun,
Top Gun: The Second Mission, Total Recall, Totally Rad, Touch Down Fever,
The Tower of Druaga, Toxic Crusaders, Track & Field, Track & Field II,
Transformers: Convoy no Nazo, Treasure Master, Trog!, Trojan, Trolls in
Crazyland, Trolls on Treasure Island, Twin Cobra, Twin Eagle, Ufouria: The
Saga, Ultima: Exodus, Ultima: Quest of the Avatar, Ultima: Warriors of
Destiny, Ultimate Air Combat, Ultimate Basketball, Ultimate League Soccer,
The Ultimate Stuntman, Uncharted Waters, Uninvited, The Untouchables,
Urban Champion, Ushio to Tora, Valkyrie no Bouken, Vegas Dream, Venice
Beach Volleyball, Vice: Project Doom, Videomation, Vindicators,
Volleyball, Wacky Races, The Wall Street Kid, Wally Bear and the NO! Gang,
War in the Gulf, Wario's Woods, Wayne Gretzky Hockey, Wayne's World, WCW
World Championship Wrestling, Werewolf: The Last Warrior, Wheel of
Fortune, Wheel of Fortune Family Edition, Wheel of Fortune Junior Edition,
Wheel of Fortune Starring Vanna White, Where in Time Is Carmen Sandiego?,
Where's Waldo?, Who Framed Roger Rabbit, Whomp 'Em, Widget, Wild Gunman,
Willow, Win, Lose or Draw, Winter Games, Wizardry: Proving Grounds of the
Mad Overlord, Wizardry: The Knight of Diamonds, Wizards & Warriors,
Wizards & Warriors III, Wolverine, World Champ, World Class Track Meet,
World Games, Wrath of the Black Manta, Wrecking Crew, Wurm: Journey to the
Center of the Earth, WWF King of the Ring, WWF Steel Cage Challenge, WWF
WrestleMania, WWF WrestleMania Challenge, Xenophobe, Xevious, Xexyz, Yo!
Noid, Yoshi, Yoshi's Cookie, Youkai Douchuuki, The Young Indiana Jones
Chronicles, Yume Penguin Monogatari, Zanac, Zelda II: The Adventure of
Link, Zen: Intergalactic Ninja, Zoda's Revenge: StarTropics II, Zombie
Nation.

Reaching a listing does not mean the tracer played the whole game: on most
titles random and coverage-guided play gets through the menus and the
first stages, and the rest of the code is found statically.

On SNES (see below) the tools have been run on one title so far: Super
Metroid.

## Scope and limits

- **Supported boards**: NROM, CNROM, CPROM, mapper 87 and Sunsoft-1
  (184) (fixed PRG), plus the
  bank-switched boards listed above. Not supported: a few one-off boards.
- **VRC2 and VRC4 wiring**: one mapper number covers boards that wire the
  chip to different address lines. A NES 2.0 submapper (or `"submapper": N`
  in the corrections file, see below) says which; with none, all the
  wirings are decoded at once, as FCEUmm does. The VRC7's two boards (85:
  submapper 1 or 2) are told apart in the same way.
- **Namco 175 or 340, FCG-1/2 or LZ93D50**: mappers 210 and 16 cover two
  chips each, told apart by the NES 2.0 submapper. With none, a 210 game
  is taken as a 175 if it has a battery and a 340 if not, and a mapper 16
  game's registers answer at both chips' addresses.
- **Mapper 78** covers two boards that mirror the nametables differently,
  told apart by the NES 2.0 submapper (1: one of two single screens, 3:
  horizontal or vertical). With none, the header's four-screen flag means 3.
  Its bus conflicts are not emulated.
- **EEPROMs** start erased (all `$ff`) and keep their contents in save
  states only. The Datach bar code reader (157) never sees a card.
- **Nintendo World Championships 1990** (105): the cartridge's four switches
  set the length of play. They are taken as set for the contest (6 minutes 15
  seconds); `ROB_NWC_DIP=N` sets them otherwise, 0 (5 minutes) to 15 (9:41).
- **Action 52** (228): its PRG numbering has room for four chips and the third
  is not there. A game that selected it would stop the tracer with an error;
  none of the 52 does when started. The board's 16 KB PRG mode is emulated,
  but the listing shows 32 KB banks, the only size its games use.
- **Sunsoft-4** (68): the second ROM of one Japanese baseball game is not
  emulated.
- **Wrong headers**: some dumps name the wrong board in their iNES
  header. Every tool reads the board from the header unless
  `ROB_HEADER_FIXES` names a JSON file of corrections, keyed by the CRC32
  of PRG+CHR: `{"0123abcd": {"mapper": 64, "mirror": "v"}}` (each
  key optional). `"prg_ram": 16` (KB) gives an MMC1 board its banked work
  RAM, which the old header cannot describe.
  `"patch": {"1a2b": "18 69"}` replaces bytes at a hex offset into PRG+CHR,
  for a dump damaged in known places; the file itself is not changed, and
  the listing and its round-trip check use the repaired bytes. Listings still reproduce the file's own header.
- **TV system**: NTSC timing unless `--region pal` (lab.py, cdl.py,
  batch.py), `ROB_REGION=pal`, the header's TV-system bits or a PAL movie
  say otherwise (or `"region": "pal"` in the corrections file).
- **Dispatch idioms not listed above** are found only if the execution
  log reaches them or the guess tier happens to.
- **The tracer is not a full emulator.** No rendering, no APU, approximate
  timing. `games/diffemu.py` compares its RAM frame by frame with a
  reference emulator; games that depend on precise raster effects may
  still stall.
- **No CHR decoding.** Pattern tables are ignored.
- **Undocumented 6502 opcodes** are treated as data.

## SNES (`snes/`)

A second, separate set of tools for 65816 code in SNES ROMs. A listing
comes from one of three places: from running the game in a traced emulator
(a Snes9x core with rob's hooks), which needs no outside source and is
described in [`snes/README.md`](snes/README.md). Snes9x is not part of this
repository and has its own, non-commercial license; the small hook patch
here is a change to Snes9x and falls under that license, the tracer and the
Python tools are rob's; from a published
disassembly, imported and checked against the ROM; or from static analysis
alone.

```
snes/build_core.sh                                          # the traced Snes9x core
python3 snes/lab.py game.sfc explore 600000 --trace game.trace.json     # unattended play that covers code
python3 snes/listing.py game.sfc --trace game.trace.json --json game.json.gz --text game.txt
python3 snes/roundtrip.py game.sfc game.json.gz             # the listing assembles back to the ROM
python3 snes/batch.py ROMDIR --out OUT --jobs 3             # trace, listing and round trip for a folder
python3 snes/disasm.py game.sfc --out listing/              # static analysis only
python3 snes/analyze.py game.sfc                            # what static analysis finds
python3 snes/asar.py main.asm game.sfc --export a.json.gz   # import a published disassembly
python3 snes/disasm.py game.sfc --annot a.json.gz --out listing/ --json listing-json/
python3 snes/roundtrip.py game.sfc listing/                 # the pages rebuild the ROM
python3 snes/analyze.py game.sfc --score a.json.gz          # grade static analysis
python3 snes/cheats.py game.sfc codes.cht --annot a.json.gz # where Game Genie / Action Replay codes land
python3 snes/cdl.py game.sfc run.cdl --annot a.json.gz      # what an emulator run reached, and where it disagrees
python3 snes/analyze.py game.sfc --cdl run.cdl              # static analysis started from what ran
python3 snes/tas.py game.sfc --site 809468 --mesen DIR --values reads.txt --column 3   # replay recorded controller reads
```

- `snes/rom.py` reads a `.sfc` / `.smc` image (copier header, LoROM or HiROM
  by scoring the internal header) and maps addresses.
- `snes/cpu.py` is the 65C816 opcode table, the decoder, and an assembler
  for the text the listings use (`cpu.py --test`).
- `snes/snes9x.py` drives the traced core (`snes9x-hook.patch`, `trace.cpp`,
  `build_core.sh`): for every ROM byte whether it ran and with which M, X
  and E flags, data bank and direct page, who read it, whether a DMA or the
  sound CPU got it, and where computed jumps went. `snes/trace.py` is the
  file that record is kept in, merged run after run.
- `snes/lab.py` is the bench, as for the other systems: scripted pads,
  states, pictures, pokes, who reads or writes an address, and `explore`,
  unattended play that looks for new code.
- `snes/listing.py` builds the annotation from a trace: code that ran,
  code reached by following it and through jump tables (both marked), data
  rows with their readers, DMA sources and sound uploads as blocks.
  `--score` grades it against an annotation known to be right.
- `snes/batch.py` does all of it for a folder of games and keeps
  `results.json`.
- `snes/analyze.py` follows execution from the interrupt vectors while
  tracking the M and X flags that decide operand widths (REP / SEP, PHP /
  PLP, and the flags each routine was seen to return with), and reads
  `JSR (table,X)` / `JMP (table,X)` pointer tables. `--score` grades it
  against an annotation known to be right. Games that dispatch through
  pointers held in data or RAM leave most code unreached this way; on the
  one title tried it finds a fifth of the instructions, with 61 of 25,701
  wrong.
- `snes/asar.py` imports a disassembly written for the asar assembler,
  which is how most published SNES disassemblies are distributed. It
  assembles the project itself (macros, conditionals, structs, functions,
  sub-labels; no assembler binary is run), ties every statement to the
  address and bytes it produces, and compares the result with the ROM byte
  for byte. What matches is exported as an annotation: names, comments,
  operand symbols and data layouts keyed by address. Address columns and
  size comments in the source are not trusted; positions come from
  assembling.
- `snes/disasm.py` renders an annotation (or the static analysis) over the
  ROM: one page per bank, an index with the header and vectors, a memory
  map listing the routines that touch each name, a symbol list, and the
  data record formats. Names link to their definitions; routines and
  tables list who calls, jumps to, points at or uses them; hardware
  registers are named; addresses written in comments become links. Bytes
  are always read from the ROM, and an instruction whose opcode disagrees
  with its annotation is flagged. Binary blocks (graphics, sound,
  compressed data) are named and measured but not listed.
- `snes/roundtrip.py` reads the pages back and confirms they reproduce the
  whole image, with no gap and no overlap. Given a listing file instead, it
  assembles every instruction and data row and compares with the ROM.
- `snes/hw.py` names the PPU, CPU and DMA registers.
- `snes/cheats.py` decodes Game Genie and Pro Action Replay codes and
  finds the instruction or RAM name each one changes; `--merge` writes the
  cheat descriptions into the annotation.
- `snes/mesen_trace.lua` plays a per-frame input file (or nothing, so the
  game runs its own demos) in a headless Mesen 2 and saves its code/data
  log. It predates rob's own tracer and is still the second opinion: the
  two logs can be compared.
- `snes/lsnes_reads.lua` makes a TAS movie usable there. A movie only
  stays in sync on the emulator it was recorded on, so this plays it in
  lsnes and writes down what every controller read returned;
  `mesen_trace.lua` then hands the game the same value at the same read
  (`TRACE_INJECT`), whatever frame it falls on.
- `snes/tas.py` with `snes/mesen_tas.lua` is the base for making a
  tool-assisted run: a Python class that runs the game in Mesen and can
  hand it controller values, save the machine, rewind, and read or write
  memory (`emu.run([...])`, `emu.save()`, `emu.load(state)`). Time is
  counted in the game's controller reads, so lag and loading frames need
  no handling. Its command line replays an `lsnes_reads.lua` recording
  and keeps to it by watched values, because two emulators can differ by
  a read in a wait (`--align`, `--patch`), and can store a machine state
  whenever a watched value such as the room changes (`--states`).
- `snes/lsnes_export.lua` goes the other way: it turns a list of
  controller reads into an lsnes movie by recording in lsnes while
  holding the pad in the state the next read should return. It reports
  the reads that came out wrong; a few per ten thousand still do where
  the game's read timing changes.
- `snes/retro.py` drives a libretro SNES core from Python: frames, pad,
  work RAM and states in memory. A plain core with no debugger attached
  runs several times faster than Mesen with a script loaded, which suits
  searches that play many short variations; confirm what they find in
  Mesen, since cores differ in timing and may filter left+right.
- `snes/cpu816.py` with `snes/cpu816.c` runs a LoROM game's own code
  without emulating the console: an exact 65C816, work RAM, the ROM and
  the few hardware registers game logic depends on (multiply and divide,
  the work RAM port, the controller, an echoing sound port), with NMI
  and the H/V timer interrupt delivered by a rough clock. It is for
  playing game logic thousands of times a second; calibrate it against a
  real emulator's recording and confirm there whatever it finds.
- `snes/cdl.py` reads such logs and compares them with an annotation:
  coverage by routine and bank, and every executed byte the annotation
  reads differently. `analyze.py --cdl` and `disasm.py --cdl` start static
  analysis from the instructions a log saw run, with the register widths
  it recorded.

`--docs` publishes plain-text notes and reference lists beside the listing,
unchanged except that the ROM addresses in them become links into it.

An annotation may mix sources: a line comment, a comment block or a memory
note can carry a source key, and is then drawn in a second color so a
reader can tell whose words they are.

## Usage

Requires Python 3. `disasm.py` and `cdl.py` have no dependencies;
`lab.py view` needs Pillow.

```
python3 disasm.py game.nes              # writes game.html
python3 disasm.py game.nes --no-cdl     # static analysis only
python3 disasm.py game.nes --no-heuristics   # proven + table tiers only
python3 disasm.py game.nes --json game.json  # also write the listing as JSON
```

Open the resulting HTML file in any browser. Click any name to jump to
its definition.

## Verification

- `roundtrip.py [rom [html]]` reparses the generated HTML and confirms
  that every byte in the listing reconstructs the original PRG exactly
  (no skipped, double-emitted, or misaddressed bytes).
- `cdl.py <rom> --score` grades code discovery against the execution log.

## Label discovery

`lab.py` is the bench for discovering *semantic* labels (real routine
names, real RAM names): it drives the ROM with scripted button input,
save states, RAM pokes and patches, and reports which RAM bytes change
and which instructions touch them. `ANNOTATING.md` is the guide.

Newly discovered labels go in a label file (`--labels`, default
`labels.json`), a hex-keyed map:

```json
{
  "_meta": {"title": "Skyfall (example)", "notes": ["html shown in the page header"]},
  "$000e": ["FallSpeed", "pixels per frame, 1 to 4"],
  "$c100": ["Spawn_Tick", "a routine"],
  "$c13c": ["Spawn_Delay", "a data table"]
}
```

One namespace covers RAM, routines, data tables and bytes inside an
instruction (for example a Game Genie patch site); the renderer works out which each one
is. Nothing game-specific lives in `disasm.py`.

Re-run `disasm.py` after any edit to the label file.

## Files

- `disasm.py` — the disassembler and HTML renderer.
- `cdl.py` — tracing 6502 + execution log.
- `banked.py` — bank-switched ROMs: planning, analysis, listing.
- `fds.py`, `fdslist.py` — Famicom Disk System images, drive, listings.
- `batch.py` — whole-collection pipeline.
- `propagate.py` — carries names to other games containing the same code.
- `lab.py` — experiment bench for annotation; `ANNOTATING.md` — the guide.
- `games/*.py` — helpers to fetch an input movie and set up or install
  one game's annotation pass.
- `genie.py` — Game Genie code decoder.
- `roundtrip.py` — reassembly round-trip check.
- `example/` — Skyfall, a small original game written for this repository,
  with everything needed to try the tools (see below).

Nothing here is specific to a commercial game: no ROM, listing, label
file or analysis of one is distributed. Bring your own dumps.

## The example game (`example/`)

Skyfall is about 1 KB of 6502: catch falling stars, avoid rocks. It is
ours, so the ROM and its listing can be shared.

```
python3 example/build.py     # skyfall.s -> skyfall.nes + skyfall.labels.json
cd example
python3 ../cdl.py skyfall.nes --explore 12000 -o skyfall.cdl.json
python3 ../disasm.py skyfall.nes --labels skyfall.labels.json -o skyfall.html --json skyfall.json
python3 ../roundtrip.py skyfall.nes skyfall.html
python3 ../lab.py skyfall.nes --listing skyfall.json view shot.png "idle*60 start*4 idle*400"
```

- `skyfall.s` is the source, `asm.py` a small assembler for it, `build.py`
  draws the graphics and writes the ROM.
- `skyfall.labels.json` is generated from the source's own names and
  comments, so the rendered listing (`skyfall.html`) can be compared with
  what the author wrote. Delete it and run the tools without `--labels`
  to see what they recover unaided.
- `skyfall.cdl.json` is a recorded execution log (addresses only).

## Pages built on top of the listings (`pages/`)

- `pages/phone/mk.py LISTING.html OUT.html` re-lays a listing for a narrow screen.
- `pages/overview/BRIEF.md` is the brief for a per-game "How it runs" page
  (what players are told, set beside what the annotation shows).
