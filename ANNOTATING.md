# Annotating a listing by experiment

How to turn a machine-generated listing into an annotated one: run
experiments in the emulator, and record with every name what was observed. Written for an
LLM (or a person) driving the tools; nothing here is game-specific.

## Files in a working folder

    game.nes         the ROM
    game.cdl.json    execution log (which bytes ran as code / were read)
    game.json        the listing as data (lab.py --listing reads this)
    game.html        the listing as a page (large: grep it, don't read it)
    labels.json      what you are writing

## Tools (run from the working folder; each has --help)

- `lab.py game.nes --listing game.json CMD ...` is the experiment bench.
  Scripts are steps like `idle*300 start*6 right+a*30`, plus
  `poke:ADDR=VAL`, `hold:ADDR=VAL ... release`, `movie:run.fm2`;
  `(a*2 idle*2)*50` repeats a group (button mashing).
  To read code: `show NAME_OR_ADDR -n 80` prints that many listing lines,
  `show c100-c1ff` (or `03:8000-80ff`) a whole range, across labels.
  Controller 2 buttons take a 2 in front: `2a*4`, `a+2start*2`. Give each
  `hold:` its own step. A Power Pad (`pp1`-`pp12`, side B numbering) or a
  Zapper (`aim:X,Y` on the 256x240 picture, `aim:off`, `trigger`) in port 2
  is plugged in by the first step that uses it (or `--port2` from power-on).
  The Zapper sees light where the colour under the aim point is one
  FCEUmm counts as light (red+green+blue of at least 300 in its palette:
  $00, $10-$15, $20-$2d, $30-$3d), ignoring colour emphasis.
  Save states: `run SCRIPT --save x.state`, then `--from x.state`.
  - `view out.png [SCRIPT] [--every N]`: draw the screen. Look at it.
    This is how you tell title, menu, gameplay and game over apart.
    The picture is drawn line by line with the scroll, pattern table and
    banks in effect at each scanline, so IRQ splits and sprite-0 splits
    (status bars, parallax bands) come out right. Only one sprite-0 split
    per frame is placed exactly; a game that times further splits with
    delay loops gets them drawn a little off. `--no-scroll` draws the
    selected nametable as is.
  - `changes SCRIPT --noise "idle*60"`: what RAM each input moves.
  - `who ADDR... SCRIPT`: which instructions read/wrote an address while
    the script ran (slow; keep the script to a few dozen frames).
  - `diff A B` (two scripts from the same start, or two `.state` files),
    `freeze ADDR=VAL... SCRIPT`, `genie CODE... SCRIPT`:
    discriminating experiments. Did the thing you expect stop happening?
  - `sprites SCRIPT`: RAM that follows sprite coordinates.
  - `watch` (one row every 10 frames by default: `--every 1` for every frame, `--on-change` for changes only) and `who` (both take addresses or ranges such as `587-5be`), `find`, `calls`, `seek` (play towards raising a RAM value,
    e.g. a scroll position, without losing health), `xref ADDR|BANK:ADDR|NAME`
    (with a bank, only references that resolve to that bank's label), `show`,
    `args ROUTINE` (immediate values at each call site).
- `cdl.py game.nes --merge --explore N --seed K [--from x.state]` adds
  coverage-guided play to the execution log. From power-on it rarely
  gets past the menus: start it from states inside levels, and add
  `--genie` invincibility codes so random play survives long enough.
  `--movie run.fm2 --movie-skip N` replays an input movie instead. A movie
  only helps if it was recorded on this ROM and stays in sync: find the
  offset N (0, 1 or 2) with `lab.py view x.png "movie:run.fm2:N-5000"` and
  check further in before trusting it. Games that draw random numbers from
  leftover CPU time desync within a stage or two whatever the offset.
  If an .fm2 desyncs at the first random event, try `lab.py game.nes
  --fceux-ram run "movie:..."` (FCEUX's power-on RAM; cdl.py --movie uses
  it automatically): some games read RAM they never initialised.
  An .fm2's second controller is replayed too; scripted button steps drive
  controller 1 only. `--genie` takes one code per flag (repeat the flag).
  Timing is close to the hardware's but not exact. A game whose NMI waits
  for the sprite-0 hit can lock up for good (black screen, the NMI
  interrupting its own wait each frame) after a frame whose NMI overran
  vblank. Once you have found its sprite-0 Y byte in RAM, hold it at $f0
  (off screen) through the scene change and then restore it.
  Code a game copies into RAM and runs below $8000 (some games do) is logged
  against the ROM bytes it was copied from, and the listing header says
  where each copy runs. who/calls still report the RAM addresses.
  The reset button in an .fm2 is replayed. The stable undocumented opcodes
  (NOP variants, LAX, SAX, DCP, ISB, SLO, RLA, SRE, RRA...) run; the
  listing shows them as bytes.
  PAL (Europe-only) games: `lab.py game.nes --region pal ...` (or
  `ROB_REGION=pal`; cdl.py and batch.py take `--region` too) runs 312-line
  PAL timing. A header with the PAL bit, a PAL .fm2/.bk2, or a state saved
  under PAL selects it by itself.
  A command's own options go after the script (`view out.png SCRIPT --from s`);
  the bench-wide ones (`--listing`, `--gg CODE`, `--fceux-ram`) go before the
  command name (`lab.py game.nes --gg CODE view out.png SCRIPT`).
- `lab.py game.nes cover SCRIPT --from x.state --cdl game.cdl.json` adds a
  scripted run to the execution log. In menu-driven games (RPGs, strategy)
  this is where nearly all new coverage comes from; random exploration
  adds almost nothing there.
- Regenerate after editing labels (names then appear in lab.py output):
  fixed 16/32 KB PRG: `disasm.py game.nes --labels labels.json --cdl game.cdl.json -o game.html --json game.json`
  bank-switched:      `banked.py  game.nes --labels labels.json --cdl game.cdl.json -o game.html --json game.json`
- `roundtrip.py game.nes game.html` must print ROUND-TRIP PASSED.

## labels.json

    "$0091": ["Lives", "comment"]         RAM, or any address below $8000
    "$c123": ["ReadJoypads", "comment"]   ROM, fixed-PRG game
    "1f:e7cb": ["ReadJoypads", "..."]     ROM, banked game: bank : CPU address, with
                                          banks numbered as the listing shows them
                                          (8 KB on MMC3, 16 KB on MMC1/UxROM, 32 KB on AxROM...)

- Keys listed in `"_auto"` came from the pipeline (Game Genie codes, raw
  RAM cheats); their names are guesses from cheat descriptions. Check
  them. When you rename or confirm one, remove its key from `_auto`.
  To reject one, delete it and add its key to a `"_drop"` list.
- Leave `"_meta"."notes"` alone. Put your own notes (HTML allowed) in
  `"_meta"."annotation"`, a list of strings: first one summarising how
  the pass was done, then the save-state scripts, then anything a reader
  needs to reproduce your evidence.
- If `banked.py` lists a bank at the wrong address (its slot cannot be
  told from the log or its own JSR/JMPs, e.g. a bank of interpreted
  bytecode), set `"_meta"."bank_slots"`: `{"0a": "a000"}` maps an 8 KB
  bank (hex) to the slot address it runs at. Say in the annotation how
  you know.
- Names: CamelCase, underscores for grouping (Player_X, Obj_Type), unique.
  A label on an operand byte (Game Genie codes usually patch one) is shown
  as a comment on its instruction ("operand byte $xxxx = Name" in `show`),
  not as a row of its own. Name the routine or instruction itself too.

## Evidence

A comment says what was observed, concretely: "loaded with $50 by the
hurt routine and counts down 1 per frame; freezing it keeps the player
blinking and enemies pass through". If a reading is only plausible,
write "probably" or leave the name out. A hundred supported names beat
three hundred guesses. Published RAM maps or disassemblies may be used
as leads when found by ordinary search (never work around a site's bot
protection); cite them and confirm by experiment where you can.

## Order of work

1. Look at the screen. Get into gameplay; save states at the title, in
   play, just before taking damage, just before dying, and in later
   levels (a level variable found early can be poked or held to load
   others). Record the scripts.
2. Core RAM: controller bytes (held / newly pressed), frame counters,
   game mode, player position, velocity, state, health, lives, score,
   timers, scroll, object tables (find the layout: stride, slot count,
   which field is type / x / y / hit points), PPU register mirrors,
   bank-select mirrors, sound queue.
3. Core routines: reset, NMI and its stages, IRQ, controller read, bank
   switching, main loop, the game-mode dispatch, jump-table helpers,
   object update loop, collision, damage, death, scoring, sound entry.
4. Check every pipeline-made label against what you see.
5. Extend the execution log from in-level states, regenerate, round-trip.

Do not modify the tools; if one is wrong or missing something, work
around it and report exactly what happened and what you needed.
