# Master System and Game Gear tools

Trace a real emulator (Genesis Plus GX), turn the trace into a labelled
listing, and rebuild the ROM from the listing byte for byte. Same commands and
file formats as `gb/`. No ROMs, listings or other game data are part of this
repository: bring your own dumps (`.sms`, `.gg`).

## Building the core

```
sms/build_core.sh                       # needs git, cc and make
python3 sms/gpgx.py game.sms --trace    # speed check
python3 sms/gpgx.py game.sms --check    # do saved states replay exactly?
python3 sms/compare.py game.sms         # against an unhooked build (genesis/build_bizhawk_core.sh)
```

The core is the revision BizHawk 2.11.1 ships. `z80-hook.patch` adds function
pointers to the Z80 (instruction, memory, port, interrupt), null until a tracer
is attached; `rob.c`, compiled into the same library, is the front end and the
tracer. Saved states hold what the core's own leave out: the cartridge's save
RAM and whether Pause was already held.

There is no BIOS: games start at $0000 as they do after it.

## A session

```
lab.py game.sms explore 2000000 --trace game.trace.json     # coverage-guided play, no script needed
disasm.py game.sms --trace game.trace.json --labels game.labels.json --json game.json --text game.txt
roundtrip.py game.sms game.json
disasm.py --listing game.json show 03:8A2F -n 40
disasm.py --listing game.json refs C0A0                     # refs io:BF for a port
lab.py game.sms run "idle*300 1*5 idle*60" --save play.state --png play.png
lab.py game.sms --listing game.json who C0A0:2 ">*30" --from play.state
batch.py ROMDIR --out OUT                                   # all of it for a folder
```

`lab.py -h` has the script language.

## What a listing line says

```
00:15A8   32ffff           ld   (rBank2), a
```

`bank:address`, tier, bytes, instruction. The tier is blank for code that ran
or is reached from code that did, `.` for code reached from the vectors or a
jump table, `?` for a guess after a routine's end. A 16 KB bank can be mapped
at $0000, $4000 or $8000; it is listed where the tracer mostly saw it.

Syntax is Zilog's. Undocumented instructions are decoded, and when an unusual
encoding means the same as a common one its opcode is in the mnemonic
(`ld.ed6b hl, ($C000)`), so that every listing assembles back exactly.

Mappers: none, Sega and Codemasters. The core runs others; `disasm.py` lists
their banks but does not follow their bank writes.
