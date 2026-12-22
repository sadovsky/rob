# TurboGrafx-16 / PC Engine tools

Trace a real emulator (Mednafen's PC Engine module, BizHawk's TurboNyma), turn
the trace into a labelled listing, and rebuild the ROM from the listing byte
for byte. Same commands and file formats as `sms/` and `gb/`. HuCards only
(`.pce`, `.sgx`), no CD games. No ROMs, listings or other game data are part of
this repository: bring your own dumps.

## Building the core

```
pce/build_core.sh                       # needs git, g++ and zlib's headers
python3 pce/pce.py game.pce --trace     # speed check
python3 pce/pce.py game.pce --check     # do saved states replay exactly?
python3 pce/pce.py game.pce --compare   # do tracing and drawing leave the game alone?
```

The core is the Mednafen revision BizHawk 2.11.1 ships. `huc6280-hook.patch`
adds function pointers to the CPU (instruction, memory, interrupt), null until
a tracer is attached, and silences a debug message; `rob.cpp` is the front end and the tracer, in place of
BizHawk's wrapper. Sound is not resampled, since nobody listens. Backup memory
is on for the cards BizHawk's database marks (`bram.txt`) and off for the rest,
as in BizHawk.

## A session

```
lab.py game.pce explore 2000000 --trace game.trace.json     # coverage-guided play, no script needed
disasm.py game.pce --trace game.trace.json --labels game.labels.json --json game.json --text game.txt
roundtrip.py game.pce game.json
disasm.py --listing game.json show 03:4A2F -n 40
disasm.py --listing game.json refs 20A0                     # refs 0000 for the video chip
lab.py game.pce run "idle*300 S*5 idle*60" --save play.state --png play.png
lab.py game.pce --listing game.json who 20A0:2 ">*30" --from play.state
batch.py ROMDIR --out OUT                                   # all of it for a folder
```

`lab.py -h` has the script language: `1` and `2` are buttons I and II, `s` is
Select, `S` is Run.

## What a listing line says

```
00:E033   5308             tam  #$08                         ; bank at $6000
```

`bank:address`, tier, bytes, instruction. The tier is blank for code that ran
or is reached from code that did, `.` for code reached from the vectors or a
jump table, `?` for a guess after a routine's end. An 8 KB bank can be mapped
into any of eight slots; it is listed at the one the tracer mostly saw it in,
and an operand that means it at another slot stays a number with the name in
the comment (`dat_0B_4E4F, with bank 0B at $6000`).

Work RAM is taken to be at $2000 and the hardware at $0000, where games keep
them.

Syntax is 6502 with `<` for the zero page ($2000-$20FF) and Hudson's names for
the CPU's own instructions (`tii`, `tam`, `st0`, `bbr3`, `csh` ...). `huc6280.py`
is the one opcode table behind the decoder and the assembler.
