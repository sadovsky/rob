# Game Boy Advance tools

Trace a real emulator (mGBA, at the revision BizHawk 2.11.1 ships), turn the
trace into a labelled ARM/Thumb listing, and assemble the listing's code back
to check it. Same commands and file layout as `gb/`, `sms/` and `pce/`. No
ROMs, BIOS, listings or other game data are part of this repository: bring your
own dumps.

## Building the core

```
gba/build_core.sh                       # needs git, gcc and make
python3 gba/mgba.py game.gba --trace    # speed check
python3 gba/mgba.py game.gba --check    # do saved states replay exactly?
python3 gba/mgba.py game.gba --compare  # does tracing leave the game alone?
```

The core is built with BizHawk's own front end (`bizinterface.c`).
`mgba-hook.patch` adds hooks to the CPU and memory, null until a tracer is
attached; `trace.c` is the tracer. A real BIOS is used if there is one at
`~/code/rob-data/firmware/gba/gba_bios.bin`; without it mGBA's built-in
replacement runs, as in BizHawk. BizHawk wants the real one to record movies.

## A session

```
lab.py game.gba explore 2000000 --trace game.trace.json     # coverage-guided play, no script needed
disasm.py game.gba --trace game.trace.json --labels game.labels.json --json game.json --text game.txt
roundtrip.py game.gba game.json
disasm.py --listing game.json show 080051B4 -n 40           # an address or a name
disasm.py --listing game.json refs 03001244
lab.py game.gba run "idle*300 S*5 idle*60" --save play.state --png play.png
lab.py game.gba --listing game.json who 03001244:2 ">*30" --from play.state
batch.py ROMDIR --out OUT                                   # all of it for a folder
```

`lab.py -h` has the script language: `L` and `R` are the shoulder buttons, `s`
is Select, `S` is Start.

## What a listing says

```
080051C4   0149     ldr r1, [0x080051CC]                   ; = jtbl_080051D0
```

Bus address, tier, bytes, instruction. The tier is blank for code that ran or
is reached from code that did, `.` for code reached from the entry point or a
routine pointer in a literal pool, `?` for a guess: a pointer in data to
something that begins like a routine and decodes cleanly, or a gap between
routines that does. A load from a literal pool names the pool address and has
the value in the comment. Code that ran in RAM is found again in the ROM by its
bytes and listed there, with the RAM address in the comment.

Most of a cartridge is graphics, sound and level data. A long run of it is one
line, `.raw SIZE`, with the routines that read it; the bytes are not printed.
So the round trip covers every instruction, pool, table and short data row
byte for byte, and only the size of `.raw` rows. The listing alone does not
rebuild the ROM.

`arm7.py` is the decoder and the assembler: `arm7.py --test` takes every Thumb
opcode and a random sample of ARM ones to text and back.
