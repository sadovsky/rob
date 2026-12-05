# R.O.B. — Reverse-engineering Opcode Buddy

<img src="https://upload.wikimedia.org/wikipedia/commons/6/6c/NES-ROB.jpg" alt="NES R.O.B." width="320"/>

An annotated 6502 disassembler for NES games. Point it at an iNES ROM and it
produces a single self-contained HTML page with hyperlinked cross-references,
auto-generated labels, and named NES hardware registers.

## What it does

- Parses iNES headers and extracts the 32 KB PRG ROM.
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
python3 cdl.py 1942.nes                 # default 1942 run set (~8 min)
python3 cdl.py 1942.nes --merge --random 20000 --seed 7 --genie SZXLKEVK
python3 cdl.py 1942.nes --score         # grade static-only analysis
```

`--score` is the regression test for the static tiers: it disassembles
without the log and checks the result against it. On 1942, static
analysis alone finds 5277/5277 executed opcodes with 0 misaligned
instructions (the previous single-pass heuristics: 87.5%, 15 misaligned,
157 data bytes decoded as code).

## Scope and limits

- **Mapper 0 (NROM-256) only.** 32 KB PRG mapped at `$8000-$ffff`, no
  bank switching.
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
python3 disasm.py 1942.nes              # writes 1942.html
python3 disasm.py 1942.nes --no-cdl     # static analysis only
python3 disasm.py 1942.nes --no-heuristics   # proven + table tiers only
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

Newly discovered labels go in `labels.json`, a hex-keyed map:

```json
{
  "_meta": {"title": "1942 (NES)", "notes": ["html shown in the page header"]},
  "$0711": ["Fire_Cooldown", "decrements each frame while firing"],
  "$c1f5": ["Coroutine_Spawn", "a routine"],
  "$c3aa": ["Fiber_EntryPointTable", "a data table"],
  "$d3ba": ["BulletTargetSlot_Imm", "a byte inside an instruction"]
}
```

One namespace covers RAM, routines, data tables and operand bytes (for
example a Game Genie patch site); the renderer works out which each one
is. Nothing game-specific lives in `disasm.py`.

Re-run `python3 disasm.py 1942.nes` after any `labels.json` edit.

## Files

- `disasm.py` — the disassembler and HTML renderer.
- `cdl.py` — tracing 6502 + execution log.
- `1942.cdl.json` — the recorded log for 1942 (addresses only, no ROM data).
- `scenarios.py`, `drift.py` — scripted RAM-diff harness (nes-py).
- `fiber_trace.py`, `genie.py`, `genie_candidates.py` — 1942 analysis helpers.
- `roundtrip.py` — reassembly round-trip check.
- `labels.json` — per-game names, comments and page metadata.
- `1942.html` — pre-rendered example output.

The 1942 ROM itself is not redistributed here — supply your own dump as
`1942.nes`.
