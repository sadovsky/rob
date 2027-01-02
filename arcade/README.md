# Arcade board tools

One annotated listing for each processor of an arcade board, rebuilt into the ROM byte for byte, with a
trace from MAME. No ROMs, listings or other game data are part of this repository: bring your own sets.

```
machine.py dkong --roms ROMDIR                       # are all chips there (by CRC), how long is each program
trace.py dkong --mame MAMEDIR --play play.lua --trace dkong.trace.json
disasm.py dkong main --roms ROMDIR --trace dkong.trace.json --labels dkong.labels.json --json main.json --text main.txt
disasm.py dkong sound ...                            # the sound processor, from the same trace and labels
disasm.py --listing main.json show MoveBarrels -n 60
disasm.py --listing main.json refs 6229
mcs48.py --test
mcs51.py --test
m6809.py --test [UNIDASM]                           # 6809 and 6309; with MAME's unidasm, compared with it
m6800.py --test [UNIDASM]                           # 6800, 6801, 6301
```

`disasm.py` assembles every row of the listing and compares it with the ROM each time it writes one.

## The machine file (`machines/SET.json`)

Everything that is particular to a board: its processors, which ROM file goes where (found by CRC, so the
names in the zip don't matter and a clone finds its parent's chips), start and interrupt addresses, memory map,
names of the registers, addresses that are mirrored, calls with a table behind them, the game's own letters.
The top of `machine.py` lists the fields. The facts come from the schematics or from MAME's driver source; say
which.

## The trace (`trace.py`, `trace.lua`)

MAME runs without window and sound. Its Lua console puts a tap on every read and write of each processor. A
byte read at the address of the current instruction (`CURPC`) is an instruction that ran; what is read
elsewhere, and is not part of the instruction, is data. Ports are kept too, and where each indirect jump went.
Several processors are traced at once. With taps a 3 MHz Z80 board ran at about the speed of the real machine,
without them about six times as fast (one core, low priority).

A play script is the body of a Lua function: `wait`, `press`, `input`, `rd`, `wr`, `snap`. For a search over
inputs use `manager.machine:save` and `:load` with a `wait(1)` after them: these states replay exactly;
`buffer_save` and `buffer_load` did not.

A program that the board decrypts can be taken from the running machine: `trace.py --dump opcodes:FILE`.

A 68000 reads ahead, so an address alone doesn't tell an instruction from data. But during every access
`CURPC` names the instruction at work: each one seen there ran, and the lister drops what was only read ahead.
Longs that hold addresses are found in the trace (`dl` rows), and a table of routines is followed to both sides
while its entries still lead to code. A board with a 68000 at 10 MHz, a Z80 and a voice chip ran at about 40
percent of its real speed.

Some boards rearrange their address map while they run (Sega's System 16B does, through its 315-5195 chip).
MAME drops the taps with the old map, so the trace puts them back after each change. Known problem: with taps put
back this way, MAME 0.289 crashes now and then, mostly at the exit, when the trace is already saved (Altered Beast:
4 of 7 long traces, 1 of 6 short ones). Cause not found; putting them back at the next frame instead did not help.
While it traces, `trace.lua` therefore leaves Lua's garbage in memory and saves every 2,000 frames, so a crash costs
little. Golden Axe moves its map all the time: three long traces crashed before that change, and none of the ten after it.
Check that each run reports its instructions, and play it again if not. The MCS-51 reports `CURPC`
after the byte it has just read; there the trace counts the bytes of each instruction instead. A protection chip
that adds up a ROM at the start makes all of it look like data: drop those reads before listing.

## Processors

`z80` (from `../sms`), `mcs48`, `mcs51`, `6502`, `6809`, `6309`, `6800` (also 6802 and 6808), `6801`, `6301` and `68000` (from `../genesis`, by way of `m68000.py`). A new one needs a module with `decode(rom, offset, pc)`, `assemble(text, pc,
resolve)` and `ENDS`, as in `mcs48.py`, and a line in `CPUS` of `disasm.py`. A processor's program is one stretch,
from address 0 or from `base`, or a fixed part and banks of ROM in one window: "banks" in the machine file (example:
`machines/contra.json`; with the bank in the upper bits of the register, "shift": `machines/ddragon.json`). The number of the bank then stands in front of an address, in traces and in listings: 36123
is 6123 in bank 3. An instruction outside the window that names an address inside gets the bank that the trace saw, or
"far" from the labels; otherwise the address stays a number. Only 6809 and 6309 programs were tried with banks.

Every form of a 6809 and a 6309 instruction (130,880 and 216,220, undocumented ones left out) goes to text and back,
and its text was compared with MAME's `unidasm`: no difference. That is a check against MAME only: for the order of
bits in the 6309's bit instructions no second source was used. The 6301 was first used on
a whole game with Double Dragon (its second processor: 319 instructions that ran, all proper ones). Contra and Double Dragon
have a 6309 and list whole, but both programs use only instructions that the 6809 has too, so the 6309's own instructions are
still unchecked on a game.
A 6809 reads once more than it needs at the end of a stack instruction and in `clr`; those reads are not taken for
data. The 6800 reports `CURPC` at each byte it reads, so the trace counts the bytes of each instruction.

On the first Williams boards (`machines/stargate.json`) the program lies over the screen memory: reads come from the
ROM or from the RAM, as a switch says, and writes always go to the RAM. "overlay" in the machine file describes it; the
RAM under the ROM gets a 1 in front of its address.
