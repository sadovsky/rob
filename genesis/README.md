# Genesis / Mega Drive tools

Trace a real emulator (Genesis Plus GX), turn the trace into a labeled 68000
listing, and rebuild the ROM from the listing byte for byte. Same commands and
file layout as `gba/`, `sms/` and `pce/`. No ROMs, listings or other game data
are part of this repository: bring your own dumps (`.md`, `.bin`, `.gen`).

## Building the core

```
genesis/build_core.sh                        # needs git, cc and make
python3 genesis/retro.py game.md --trace     # speed check
python3 genesis/retro.py --test              # the tracer on code that runs in RAM
python3 genesis/m68k.py --test               # every opcode to text and back
python3 genesis/disasm.py --test             # a made-up cartridge through listing and round trip
```

`gpgx-hook.patch` is the whole change to the core: PC-relative reads are
reported to the hook, and a few exports give registers and memory areas.
`trace.c` is the tracer. An older hooked core, built when the patch did not
yet report PC-relative reads, runs the games alike but says nothing about
tables that lie next to the code. The tracer notices (an instruction with a
PC-relative source ran and no read followed): `explore` and `cover` stop with
a message before they write anything, `who` warns. Build the core again.
`GENESIS_CORE_DIR` names another folder
with the two cores.

### Movies made in an older BizHawk

BizHawk's Genesis core changed several times, and a movie made in one version
loses step in another, often in the first level. `build_old_bizhawk_core.sh
VERSION` builds the core of that version as it was, with the tracing hook, for
the same `retro.py` (`GENESIS_CORE_DIR` or `Core(core=...)`). The version is in
the movie's header (`movie.py run.bk2`, the line `OriginalEmuVersion` or, in
older files, `emuVersion`). There are five different ones: 2.2.1 to 2.3.1, 2.4
to 2.4.2, 2.5 to 2.6.3, 2.8, and 2.9.1; from 2.10 on use
`build_bizhawk_core.sh`. A state of these cores holds addresses, so it is good
only in the process that made it: `save()` and `load()` work, state files don't.
Whether a movie stayed in step shows only in its ending, so look at it.

## A session

```
lab.py game.md explore 600000 --trace game.trace.json       # unattended play, no script needed
disasm.py game.md --trace game.trace.json --labels game.labels.json --json game.json --text game.txt
                                                               # --part-mb 45: long text in game.txt, game.2.txt, ...
roundtrip.py game.md game.json                              # every row assembled and compared
roundtrip.py --build out.md game.json                       # the ROM from the listing alone
disasm.py --listing game.json show 0010B4 -n 40
disasm.py --listing game.json refs FF2008
z80list.py game.z80.bin --text game.z80.txt                 # the sound program in Z80 RAM
lab.py game.md run "idle*300 S*5 idle*60" --save play.state --png play.png
lab.py game.md --listing game.json who FF2008:2 "A*2 idle*30" --from play.state
batch.py ROMDIR --out OUT                                   # all of it for a folder
```

`lab.py -h` has the script language and the other commands (`strip`,
`changes`, `settle`, `bp`, `calls`, `cover`, `dump`, `search`). `movie.py`
reads and writes Gens `.gmv` and BizHawk `.bk2`; `search.py` searches over
input.

## Grading (`grade.py`)

`grade.py tests.json` runs the disassembler on a fixed set of games and prints
one row a game: how many code labels of a published disassembly of the same ROM
the listing finds, how many of its data labels the listing shows as code, the
round trip, and whether the core gives the same work RAM as BizHawk did while
it played the same movie. It exits with 1 when a number is worse than the
stored baseline. Run it after every change of a tool. The set is yours: ROMs,
movies and other people's sources are not part of this repository; the form of
`tests.json` is at the top of `grade.py`.

## Unattended play (`lab.py explore`)

`explore N` plays N frames and keeps a pool of save states. Each turn it goes
back to one of them, plays a stretch, and keeps the new state when code ran
that had not run before, or when the game read at least 64 bytes of the ROM it
had not read before (a new map, text or picture: a new place). States that
found something lately are chosen more often, and among them the ones further
into the game. A stretch is played in one of four ways: buttons at random; one
button pressed again and again (text boxes); a walk (a direction held for a
long time, a button now and then); menu taps (a few taps of a direction, then
a button). Three stretches in a hundred start with the reset button, which
keeps RAM and the battery memory, so the code behind a saved game gets its
turn; one in ten presses the second pad as well.

What is specific to the console:

- **Pads.** The 3-button pad, unless the header's list of devices has a `6`;
  `--pad 3` or `--pad 6` chooses. With the 6-button pad X, Y, Z and Mode are
  pressed too.
- **Regions.** After the main run the game is started once more as a US, a
  Japanese and a European console (`ntsc-u`, `ntsc-j`, `pal`), for the code
  behind a region check and its message. `--no-regions` leaves that out.
- **TMSS.** The core has no boot ROM. A game's own write of `SEGA` to $A14000
  runs as on a later console, and the register is named in the listing.
- **Battery memory.** It starts empty in every run (the core's save folder is
  a temporary one). It is not part of a save state, so what the game saved
  stays when explore goes back to an older state: later stretches meet a
  cartridge that already holds a game.
- **The start-up checksum.** A game that adds up its whole ROM reads every
  byte. An instruction that was the first reader of more than 60 % of the ROM
  is taken for that loop (`checksum` in the trace); a byte it read counts as
  data only if another instruction read it too, and that one is named as its
  reader.
- **The Z80 program.** The tracer notes every write of the 68000 into Z80 RAM
  ($A00000-$A01FFF): how many, and the instructions that made them (the
  loader). At the end the contents of Z80 RAM are written next to the trace as
  `NAME.z80.bin`. If the ROM holds a stretch of it as it is, the place is in
  the trace (`z80.rom`) and the listing names it `Z80_Program`; if not, the
  driver is packed in the ROM. `z80list.py` lists the image with the decoder
  of `sms/`. The core does not report what the Z80 runs, so that listing is
  static: code followed from 0000, 0038 and 0066, the rest as data.

`--seed` makes a run repeatable. A trace file is merged into, never replaced:
runs with other seeds, `cover` with a movie, and hand-made scripts add up.

## What a listing says

```
000216   227b0020             movea.l ptbl_000238(pc,d0.w),a1
00021A   4e91                 jsr     (a1)
```

Address, tier, bytes, instruction. The tier column is

- blank for an instruction the tracer saw run,
- `+` for code that was not seen running but that a branch, jump or call of
  code that ran leads to (or that follows such code),
- `.` for code reached from the exception vectors or through a table,
- `?` for a guess: the bytes after a routine's end, or the place a long
  immediate or a `pea` points at, kept only when they decode cleanly up to a
  `rts`, `rte`, `jmp` or `bra` without touching known code or data.

Bytes the tracer saw read as data are never listed as code. Guessed code is
marked three times: the `?` on every line, `GUESS: not seen running, nothing
known leads here` at the start of every stretch, and the counts at the top of
the text and in `results.json` (`code_bytes.guess`, `guessed_share_of_code`).

Tables come from three places. `jmp T(pc,dn)` after `move.w T(pc,dn),dn` is a
table of word offsets, and a row of `bra.w` after such a jump is a table of
branches; both are found without a trace. For `jmp (an,dn.w)` the trace knows
where the jump landed and which words were read just before it: the base that
turns those words into those landing places gives the table (`jtbl_`). For
`jsr (an)` the trace knows the routine: a long with its address, read by an
instruction within 64 bytes before the jump, is an entry of a table of routine
addresses, and its neighbors that point at clean code are too (`ptbl_`).
Zeros between them are entries without a routine. An instruction that can read
nothing but its table (`move.w T(pc,dn)`, `movea.l T(pc,dn)`) settles how long
it is at least: up to the last entry the trace saw it read. A table is always
shown whole, one entry to the row, whoever read the entries.

A row of longs in data where two neighbors hold addresses of known
instructions is a table of routines as well (objects or scenes by number), even
if nobody was seen to read it. What only such a row leads to is in the guess
tier.

`trap #n` with a word behind it: the table of routine addresses is read off the
trap's handler and believed if the traps that ran lead by it to code that ran.
That a word follows is known from the trace, or from a handler that moves its
return address on by 2; the labels file can say it too (`trap_words`).

Names: `Reset`, `VBlank`, `HBlank`, `ExtInt` for the entry points, `Vec_...`
for the other vectors (`Vec_Unused` for the one handler most games give to
all the rest), `sub_` for call targets, `loc_` for branch targets, `dat_` for
data named by an instruction. Hardware is named: the VDP ports, the pad and
serial ports, the Z80 bus and reset lines, Z80 RAM, the YM2612 and PSG, the
TMSS register, the battery memory switch at $A130F1 and the bank registers
after it, and the cartridge's own battery memory or EEPROM at the address its
header gives. The 64 vectors and the header are listed field by field.

A labels file (`game.labels.json`) carries your own names and comments for
ROM and RAM addresses, the form of a stretch of data (`"data": "w"`, `"l"`,
`"b"`, `"text"`), forced code (`"code": true`), and the table behind a
`trap #n` with an inline argument. In a cartridge full of pictures or scripts, rows of longs can look like tables of
routines: `"no_tables": [["FIRST", "LAST"]]` under `_meta` leaves them as data there. See the top of `disasm.py`.

A long below $10000 that goes into a data register (`move.l #$428,d0`) may be an address or just a number: a song,
points, a mask, a speed. It is listed as a number when the code then uses it as one (a word or byte of it, a compare,
a sum in memory, a call with it in d0 or d1), and always for masks and compares; it keeps an address's name when the
register goes on into an address register, or when the trail ends with nothing decided.

## What the ROM is made of

`_meta.split` in a listing and `split` in `results.json` divide the ROM's
bytes, as far as trace and listing can tell: `code`, `code_guessed`, `header`,
`tables`, `graphics` (data read by a routine that also names a VDP port),
`sound` (the Z80 program where it lies unpacked, and data read by a routine
that names the YM2612, the PSG, Z80 RAM or the Z80 bus lines), `text` (rows
of plain ASCII), `read_other` (read by some other routine: packed pictures
that go through RAM first, maps, scripts, numbers), `filler`, and `unknown`
(never read, never run). Text in a game's own letter codes and pictures that
are unpacked into RAM before they reach the VDP are not recognized; they are
in `read_other` or `unknown`. After random play alone most of a large ROM is
`unknown`.

## The round trip

`m68k.py` is the decoder and the assembler. Where two encodings would read
the same, the text keeps them apart: `.s` and `.w` on branches, `(x).w` and
`(x).l` on absolute addresses, `addi`/`addq`/`adda`/`movea`/`moveq` by name, a
zero displacement as `$0(a0)`. A long address whose top byte is not the usual
one for it (00 below $E00000, FF from there) is written with all eight digits
and without a name. A byte immediate that the game's assembler sign-extended
into the upper byte reads `#-$1`.

Data rows are `dc.b`, `dc.w`, `dc.l`, `dcb.b COUNT,VALUE`, quoted text with
`\xNN` for other bytes, table entries as `dc.w Target-Base`, and for long
runs `hex` with 32 bytes to the line. Nothing is left out: `roundtrip.py
--build` reads only the listing and writes the cartridge.

## Batch

```
batch.py ROMDIR --out OUT [--only SLUG ...] [--jobs 3] [--first 600000] [--explore N] [--seed 2]
batch.py ROMDIR --out OUT --table
```

Writes `OUT/Genesis/traces`, `labels`, `json` (gzip), `text`, `z80` and
`results.json`. A game with a trace is not explored again unless `--explore`
adds frames; a stopped run goes on where it was. `results.json` has, per
game, the header's fields, the code bytes per tier, tables, routines, the
round trip, the Z80 program, and from the first exploration the number of
frames after which 90 % and 99 % of its instructions had been found.

## Sound

Everything here is silent: writes to the sound chips are logged and compared,
nothing is played.

These tools need the hooked core built with the current `gpgx-hook.patch`. The
patch goes onto a clean checkout only, so give `build_core.sh` a new source
folder if yours has an older version of it; `Core(z80=True)` says so when the
core is too old. `build_bizhawk_core.sh` has the same hooks, and the same rule
about the source folder; the cores of `build_old_bizhawk_core.sh` have none.

The core puts out silence unless told otherwise. `Core(variables=retro.LOUD)`
gives real samples to a callback of yours, to compare them as numbers.

```
lab.py game.md cover movie:run.bk2 --trace game.trace.json --z80 game.z80.json    # what the Z80 ran, read and wrote
z80list.py game.z80.json --image 1 --labels game.labels.json --main game.json --text game.z80.txt
chiplog.py record game.md --script "movie:run.bk2" --out run.chip    # every write to the YM2612 and the PSG, with its time
chiplog.py vgm run.chip run.vgm
songplay.py game.md driver.json 0x101 --out song.chip       # have the game's own driver play a number
songs.py game.md list                                       # the songs, read from the ROM
songcheck.py game.md driver.json                            # does our model write what the game writes?
```

**The Z80 while it runs (`z80trace.py`, `Core(z80=True)`).** Per program the
game loads: executed, read and written addresses of the Z80's RAM, the ROM
addresses it reads through the bank window, who first read or wrote a byte,
and which 68000 instructions touch it. A new program counts as one when the
68000 has written 32 bytes or more and the code that ran is different.

**Its listing (`z80list.py`).** The marks of the 68000 listing, names and
comments from the labels file (`"z80"`), mailboxes with the routines on both
sides, and its own round trip (`--check`). An image that lies unpacked in the
ROM is listed with its ROM address. A packed one (Streets of Rage) is listed by
`z80list.py game.z80.json` from the traced memory, with Z80 addresses only. `disasm.py game.md --z80 game.z80.json ...`
puts such a program into the 68000 listing, in Z80 code, at its place in the ROM,
and marks the ROM bytes the Z80 reads; `roundtrip.py` checks those rows too.

**Which games share a driver (`drivers.py`).** Runs each game for a minute,
takes the Z80 programs and the 68000 code near the writes to the sound chips
without their addresses, and groups games by how much of it is the same.

**The chip log (`chiplog.py`).** 16 bytes a write: master clock, 68000 or Z80
address, port, value, who. The [VGM 1.50](https://www.smspower.org/uploads/Music/vgmspec150.txt)
export has the format's 44,100 steps a second, so it is coarser than the log.
A write the 68000 makes while the Z80 has its bus is not in the log: it does
not reach the chip either.
The cores of `build_old_bizhawk_core.sh` log the chips too, so a movie made in an older
BizHawk can be logged; they give no addresses for the Z80's writes.

**Playing a number (`songplay.py`).** A few instructions in work RAM take over
from the game, call its set-up and play routines, then its frame routine once
a frame. The addresses come from a small JSON file; `songplay.py -h` has the
form.

**Songs (`songs.py`, `mucom.py`, `smps.py`, `smpsgh.py`, `smpsga3.py`, `gems.py`, `smpsz80.py`, `smpscastle.py`,
`smpsquack.py`, `smpsga1.py`, `smpsdac.py`, `songcheck.py`).** A driver family is a
module with the song format and a model of the sequencer. So far there are four. The first is
`mucom.py`, for the driver that calls itself "Mucom-MD". `songs.py` writes
scores, JSON, MIDI and the samples as WAV; `songcheck.py` lays the model's
writes beside the game's, frame by frame, and `--break` changes single notes,
lengths and volumes to see that the check notices. In Streets of Rage 2, 28 of
28 songs (to 10 seconds after the last channel's loop) and 55 of 55 effects,
each played alone, have the same writes in the same order (songs 0C and 10 hold only rests;
`songcheck.py` says so when neither side plays a note). Of the changes, the
unnoticed ones were volumes replaced before a note, and pitches of noise.
`--mix SEED` plays what a game would do over a song, at random moments: effects
on both FM channels and on the noise, voices, pauses, fades. Two rounds over
all songs, 4,348,003 writes in 201,600 frames: all the same but for 19 frames, in
each of which our model plays a drum and the game does not. In 18 of them a
voice had ended one frame before by our count; probably the Z80 was still at it (the
driver asks the Z80, our model only knows the length of the sample). Not proven.

`smps.py` is the second family: SMPS, Sega of Japan's driver, in the form that runs
on the 68000, written from the driver's code in Golden Axe II (16 songs and 30
effects, every write the same). Games of this family differ in details, so run
`songcheck.py` before you trust a score from another one. This driver has no
routine that takes a number; the game puts it into a byte of work RAM, which
driver.json names as `"request"`.

`smpsgh.py` and `smpsga3.py` are later versions of it, from the code of Gunstar Heroes and Golden Axe III. The
bytes of a song are nearly the same, the program is not. Gunstar Heroes: 27 songs, 64 effects.
Dynamite Headdy has its sequencer with another sample player, which ranks the samples: 42 and 129. Alien Soldier,
which was not read for this, has Headdy's with other limits; it showed a pan command and a way to
play two samples at once that the others do not use: 31 and 157. Golden Axe III: 27 and 69. Every write is the
same, but for what the log has to tell: when a sample ends (a drum is refused while a long one plays; Headdy's
pan waits for it), and the byte by which six effects of Golden Axe III are moved up at random. That byte is the Z80's
refresh counter, stored once a frame. Effects with a number below 80 (Golden Axe III) are the same
effects on another voice, and match too. Of 1,939 planted changes 1,922 are noticed (eight of the others
stand behind a loop that only the game ends, four in a part that is never reached); that takes two runs, because the log holds
one byte of a sample's number or row (`"mailbox"` in driver.json: 1FFF and 1FFD in Golden Axe III, 1FFE and 1FE6
in Headdy's version). Not covered: pauses, fades, two sounds at once, and which of two samples a third one replaces.

`gems.py` is the third: GEMS, the driver of many American games, written from
the program the Z80 runs in Earthworm Jim. It knows four versions, which are in 27 of the 36
GEMS games we have: that one; an older one (Kid Chameleon); a later one with more than 128
sequences and patches (Aero the Acro-Bat 2, Ballz 3D); and one whose sequences may take more
than 64 KB (Vectorman 1 and 2, Toy Story, Taz in Escape from Mars, Donald in Maui Mallard).
`find` refuses the others. Here the Z80 does everything, so `songcheck.py` compares every
write in its order, and the time only to within ten frames. Two things are taken from the
game's log, because they depend on how busy the Z80 is: when a sample ends, and in which
order frames and ticks of the music are worked off. For the second the log also notes when
the Z80 writes its clock (`chip_log(watch=...)`); logs made before that have to be made again.

Fifteen games are compared with logs made by this version: Toy Story, Vectorman 1 and 2, Taz in
Escape from Mars, Donald in Maui Mallard (a 50 Hz game), Aero the Acro-Bat 1 and 2, Ballz 3D,
Sonic Spinball, NBA Jam Tournament Edition, Earthworm Jim, Kid Chameleon, Shadowrun, ToeJam & Earl in Panic on
Funkotron and Aladdin. All their 1,884 songs and effects, each played alone, have no difference (seven of them
play no note, in the game or in the model). The
other games with a known program were not all tried: run `songcheck.py` on yours. The two later versions
have a flaw that the model copies: every noise takes the third tone channel away, also those that do
not use its pitch (`NOISE_ALONE`), which costs Toy Story notes of its chords.

Unnoticed changes are mostly lengths after a channel's last note, and pitches the chip never
gets (noise, samples, voices with four pitches of their own).
Not covered: the 68000's other commands (pause, fades, single notes), two things
playing at once, and games whose program differs. That this format's tables are
called patches, envelopes, sequences and samples is known from
[GEMS](https://github.com/realmonster/GEMS) by realmonster and
[GEMSPlay](https://github.com/ValleyBell/GEMSPlay) by ValleyBell; no code was taken.

`smpsz80.py` is the fourth: SMPS in the form that runs on the Z80 alone, written from the
program in Phantasy Star III. The family's name is from a published analysis of Flicky's
driver, which has most of its code in common with this one. The model keeps the driver's
RAM byte for byte, flaws included. The places of its tables and seven differences between
the versions (the numbers, the fade's speed, a repaired vibrato and so on) are read from the
code. In Phantasy Star III, Wonder Boy III, Bonanza Bros. and Air Buster all 271 numbers,
each played alone, have the same writes in the same order: 5,675,192 of them (ten numbers are
empty: every channel ends at once). Air Buster was
the test: it matched at once, with nothing changed for it. The order in which the two
clocks of the sound chip ask for work is taken from the game's log, because it depends on how busy
the Z80 is; nothing is found by trying. Of 682 planted changes 675 are noticed; the other
seven are six voices given to a tone channel, which has none, and a voice whose
neighbor in the song's table is the same. Not covered: two sounds
at once, fades, the two spoken samples of Bonanza Bros., and the commands for the chip's slow
vibrato, single registers, mute, operator envelopes and copying into the driver, which no
number of these games uses. Flicky has another version, which is known too: it keeps its songs and
effects in the Z80's RAM and would take numbers beyond those from the ROM. Its 15 numbers also have no difference, and all 45
planted changes are noticed.
`smpsz80.py` refuses the other versions we tried, in QuackShot, Castle of Illusion, Golden Axe, OutRun, Dahna and Mazin Saga (see below),
Columns III, World of Illusion and Mega Man: The Wily Wars.

`smpscastle.py` is a branch of it, from the program in Castle of Illusion, which has about two thirds
of its code in common with the others. It has no drum channel, other meanings for
a dozen commands, and a tone channel takes its envelope from an FM instrument: attack, decay,
sustain and release of the first operator become steps of a level that the program works out itself. All
27 songs and 40 effects, each played alone, have the same writes in the same order, 2,940,631 of them.
The order of the two clocks' work comes from the log. Of 196 planted changes 193 are noticed; two of the others stand
behind a loop that only the game ends. Not compared: two sounds at once, fades, and the pause with music under it. A
flaw was seen in the game's log: when an effect ends, the song's channel gets its instrument back from
the wrong bank, and keeps it until the song's next instrument command.

`smpsquack.py` is another branch, from the program in QuackShot. In it
a note can begin above or below its pitch and slide into it. All 23 songs and 72 effects,
each played alone, have the same writes in the same order, 2,063,433 of them. Of 262 planted changes 252 are noticed;
the other ten are the last length of a channel that only holds commands. The order of the two clocks' work
comes from the log here too. Castle of Illusion's flaw was seen in this game's log too:
after some effects over a song, the channel gets its instrument back from the wrong bank.
Not covered: the song of the ending, which another routine loads into the Z80's RAM, the pause, and fades.

`smpsga1.py` is a much smaller program, from Golden Axe: one clock, 3,576 bytes, and no working code for the
tone channels, which no song uses. All 15 songs and 42 effects have the same writes, 1,006,753 of them (two songs are empty), and
all 165 planted changes are noticed. Three effects, two fades, a stop and "tones off" over a song match as well. Only the moment at
which the program takes a number comes from the log. A flaw was seen in the game's log, and the model copies it: when the drum channel ends, every other
channel loses a frame. Not covered: the pause and the player for speech.

`smpsdac.py` is a third branch, for the version in OutRun, Dahna and Mazin Saga. It has one clock for everything, its drums are
samples that the Z80 plays from steps of 4 bits, and some numbers are spoken samples. All 42 songs, 87 effects and 34 spoken
samples, each played alone, have the same writes in the same order, 6,837,000 of them, and the samples the same values (song 8D of
Mazin Saga and effect 99 of OutRun are silent). Of 371 planted changes 364 are noticed; the other seven
swap a drum for one that begins with the same values, and the next drum cuts it off before they differ. The check does not see
the speed of a sample; measured in the logs, the time between two values grows by 195 clocks with each step of the speed byte, in all three games.
33 numbers started over a song match as well: effects, spoken samples, the fade, the stop and "tones off". The log supplies the
order of the passes, the ends of the samples, and the start of one that a long pass delays. In OutRun the 68000 changes the
data of effect 98 while it plays, by the code around it the engine; the model takes those bytes as they were at the start, so the
changing engine is not covered, nor is the pause. Dahna and OutRun hold code for a second kind of effect that nothing
starts. A flaw was seen in both games' logs, and the model copies it: after "tones off" the number stays, and the tone channels are
silenced in every pass until the next number.

`mucom.py` was written from the driver's own code in the game. The driver's name
and much of its command set point to
[MUCOM88](https://github.com/onitama/mucom88), Yuzo Koshiro's music tool for
the PC-8801; its published source has a non-commercial license, and nothing
was taken from it.

**The sounds of a game (`soundmap.py`).** For the chapter on sound: `driver`
reads from the code of SMPS on the 68000 (Golden Axe II, Shinobi III, Phantasy
Star IV), its older relative (`smpsold.py`: The Revenge of Shinobi, Streets of Rage), SMPS on the Z80 or GEMS how to start a number and which numbers there are
(the borders are those the code tests; a table may end earlier, and the numbers after its end play whatever bytes follow), `try` plays each number alone,
`callers` finds constant numbers in the listing (it walks back from a call through every way there: from above, by each branch to a label,
by each call of the routine around it; a call with one way that brings no constant is printed as open, also when other ways bring one), `played` says which ones a
movie started (it takes the core that fits the movie's BizHawk version, if there is one beside the usual folder, and warns when the
movie may have lost step), and `section` puts it all into a table. For other drivers
driver.json is written by hand. A number without a caller is not proven unused:
the open places, where a table or a variable can bring the number, are counted and printed too.

Decoded songs, logs and samples are the game's: keep them out of public places.

## Tested on

Ten games, 600,000 frames of `explore` each (seed 1, about 11 minutes a game
at 900 frames a second on a busy machine), then `batch.py`:

| Game | Size | Code bytes: ran / reached / tables and vectors / guess | Share of ROM | Tables | 90 % / 99 % of the run's code after | Z80 program | Round trip |
|---|---|---|---|---|---|---|---|
| Aladdin | 2048 KB | 27,248 / 12,054 / 11,846 / 11,176 | 3.0 % | 3 | 90,137 / 600,164 frames | at $1B8480, 5,643 bytes of code | ok |
| Contra - Hard Corps | 2048 KB | 40,458 / 6,932 / 203,768 / 47,346 | 14.2 % | 539 | 60,524 / 182,358 frames | at $0A8258, 4,651 bytes of code | ok |
| Gunstar Heroes | 1024 KB | 92,808 / 17,234 / 56,872 / 59,702 | 21.6 % | 106 | 121,866 / 510,113 frames | at $0666B4, 347 bytes of code | ok |
| Mega Man - The Wily Wars | 2048 KB | 63,538 / 11,892 / 36,688 / 299,498 | 19.6 % | 123 | 570,106 / 600,164 frames | at $1E505A, 2,353 bytes of code | ok |
| Mortal Kombat | 2048 KB | 47,284 / 13,770 / 2,382 / 13,676 | 3.7 % | 18 | 90,137 / 420,051 frames | packed, 1,898 bytes of code | ok |
| Phantasy Star II | 768 KB | 34,496 / 8,936 / 17,194 / 8,962 | 8.8 % | 90 | 481,150 / 570,106 frames | at $0BDC2A, 222 bytes of code | ok |
| Phantasy Star III - Generations of Doom | 768 KB | 21,106 / 7,874 / 46,322 / 11,922 | 11.1 % | 206 | 30,202 / 150,914 frames | at $0757B8, 2,500 bytes of code | ok |
| Phantasy Star IV | 3072 KB | 59,848 / 13,162 / 50,380 / 85,996 | 6.7 % | 88 | 270,315 / 540,174 frames | at $0D153E, 517 bytes of code | ok |
| Road Rash II | 1024 KB | 71,070 / 33,768 / 760 / 7,456 | 10.8 % | 19 | 150,914 / 390,777 frames | at $02F76E, 535 bytes of code | ok |
| Sonic The Hedgehog | 512 KB | 39,794 / 7,408 / 35,776 / 6,418 | 17.1 % | 173 | 150,914 / 270,315 frames | packed, 198 bytes of code | ok |

"Share of ROM" is all four tiers together. The frames columns say when the
run had found 90 % and 99 % of the instructions it found in the end. Action
games are close to their final count after 100,000 to 150,000 frames and gain
little after 300,000 to 400,000. Games that need a plan (the role-playing
games, and Wily Wars with its three games behind menus) were still finding
code when the run stopped, or stopped early at a place random play does not
get past: there the tiers below "ran" carry most of the listing, and a movie
through `cover` is worth more than more frames.

How far the tiers below "ran" can be trusted was checked by building a
listing from a short trace and holding it against a long one of the same
game. Phantasy Star II, 60,000 frames against 600,000: of 4,243 guessed
instructions 1,382 ran later and 2 lay in bytes later read as data; of 7,529
reached through tables 2,366 ran later and none was contradicted; no
instruction of the long trace was missing or cut differently in the short
listing. Sonic The Hedgehog, 30,000 against 600,000: 157 of 1,863 guesses ran
later, 6 were contradicted, and 2 instructions of the long trace were not in
the short listing as code.

## Limits

- Random play goes far in action games and not far in games that need a plan.
  A role-playing game gets its start, towns, menus and battles; for the rest,
  give `cover` a movie (`movie:run.bk2`) or a script, into the same trace.
- Code that a game copies to RAM and runs there is logged only with
  `--ram-code FF0000-FFBFFF=010000` (RAM = its place in the ROM). Without it
  `cover`, `explore`, `who` and `calls` print a WARNING when 64 or more
  different instructions ran in RAM, with the option to add if the code is an
  unchanged copy of the ROM. Code that was packed in the ROM stays out.
- `m68k.py` is the plain 68000. Line-A and line-F words, and index words with
  68020 bits set, are data.
- Cartridges with a mapper of their own (the bank registers at $A130F3 and
  up) are listed as one flat ROM.
- No HTML output yet.
