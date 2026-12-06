# R.O.B. — Reverse-engineering Opcode Buddy

<img src="https://upload.wikimedia.org/wikipedia/commons/6/6c/NES-ROB.jpg" alt="NES R.O.B." width="320"/>

An annotated 6502 disassembler for NES games. Point it at an iNES ROM and it
produces a single self-contained HTML page with hyperlinked cross-references,
auto-generated labels, and named NES hardware registers.

**This is a research project about annotated assembly**: how to recover and
explain the structure of old software. No ROM images are distributed, and no
graphics, audio or other game assets are extracted or reconstructed by it.

## What it does

- Parses iNES headers and reads the PRG ROM: fixed 16/32 KB carts directly,
  bank-switched carts (MMC1, MMC3, UxROM and others) through `banked.py`.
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
watches RAM and reports bytes it can identify by behaviour (the
controller mirror, per-frame counters).

`--score` is the regression test for the static tiers: it disassembles
without the log and checks the result against it. On 1942, static
analysis alone finds 5277/5277 executed opcodes with 0 misaligned
instructions (the previous single-pass heuristics: 87.5%, 15 misaligned,
157 data bytes decoded as code).

## Golden set (`golden.py`)

doppelganger's hand-made Super Mario Bros. disassembly is the answer key.
`golden.py` parses it and grades rob's output for the same ROM: which
instructions were found, whether anything the human called data was
decoded as code, and how many pointer words and named routines were
located.

```
python3 golden.py smb1.nes SuperMarioBros.html
```

Static analysis alone currently scores 10690/10701 instructions (99.9%),
0 bytes of false code, 0 misaligned instructions, 247/250 pointer words.
Run it (and `cdl.py 1942.nes --score`) after any change to code discovery.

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

- The tracer emulates the mapper (MMC1, MMC3 with its scanline IRQ, UxROM,
  AxROM, Color Dreams, GxROM, BNROM, NINA-03/06, Camerica) and records every
  arrangement of banks the game used, and which slots ran code under each.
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

On the titles checked so far (Little Samson, Mega Man 2, Contra, Metroid,
Battletoads, Super Mario Bros. 3) static analysis alone finds 23-98% of
the code the tracer executed, with 0-1 misaligned instructions and almost
nothing decoded as code that the CPU read as data. With the log, executed
code is proven and the rest is layered on top.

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
  `hold:ADDR=VAL ... release` and `movie:run.fm2:LO-HI`.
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
python3 propagate.py ../dissassembly/NES --sources mega-man-3 duck-tales contra --verbose
python3 propagate.py ../dissassembly/NES --sources ... --write
```

## Scope and limits

- **Supported boards**: NROM, CNROM and CPROM (fixed PRG), plus the
  bank-switched boards listed above. Not supported: MMC5, MMC2, RAMBO-1,
  Sunsoft FME-7 and a few one-off boards.
- **Dispatch idioms not listed above** are found only if the execution
  log reaches them or the guess tier happens to.
- **The tracer is not a full emulator.** No rendering, no APU, approximate
  timing. It tracks nes-py closely on 1942 (5 RAM bytes differ after 550
  frames, all timing phase), but games that depend on precise raster
  effects may stall.
- **No CHR decoding.** Pattern tables are ignored.
- **Undocumented 6502 opcodes** are treated as data.

## Usage

Requires Python 3. `disasm.py` and `cdl.py` have no dependencies. The
RAM-diffing probe (`scenarios.py`, `drift.py`) additionally needs
[`nes-py`](https://github.com/Kautenja/nes-py).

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
- `scenarios.py press_start` boots the ROM through `nes-py`, presses
  Start, and checks that the RAM addresses we labeled (`Score_*`,
  `Lives_*`, `Rolls`, `Level`) actually hold the values Data Crystal
  documents once the game is running.

## Label discovery

`scenarios.py` is a harness for discovering *semantic* labels (real
routine names, real RAM names) by driving the ROM through scripted
button inputs and watching which RAM bytes change. Each scenario is a
list of `(action_bitmask, frame_count)` steps plus a set of checkpoint
indices. After running, the harness diffs RAM between checkpoints and
cross-references every changed address against the `STA/STX/STY`
instructions in the disassembly — so each experiment yields a tight
list of "address → routine(s) that write it," which you can inspect and
name.

```
python3 scenarios.py --list
python3 scenarios.py press_start
```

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
- `batch.py` — whole-collection pipeline.
- `propagate.py` — carries names to other games containing the same code.
- `lab.py` — experiment bench for annotation; `ANNOTATING.md` — the guide.
- `games/*.py` — helpers to fetch an input movie and set up or install
  one game's annotation pass.
- `golden.py` — grader against the human SMB1 disassembly.
- `scenarios.py`, `drift.py` — scripted RAM-diff harness (nes-py).
- `fiber_trace.py`, `genie.py`, `genie_candidates.py` — 1942 analysis helpers.
- `roundtrip.py` — reassembly round-trip check.
- `example/` — Skyfall, a small original game written for this repository,
  with everything needed to try the tools (see below).

No commercial ROM, and no listing or label file of one, is distributed
here. The 1942-specific helpers above expect your own dump as `1942.nes`.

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
- `pages/shared/share.py` and `build.py` match every routine in every listing
  against every other and group games into families that share code.
- `pages/meta/meta.py` and `build.py` collect library-wide statistics and write
  the analysis page.
- `pages/overview/BRIEF.md` is the brief for a per-game "How it runs" page
  (what players are told, set beside what the annotation shows);
  `little-samson.html` is the model.
- `pages/tas/` writes the notes on what each annotated game's code offers a
  tool-assisted run.
