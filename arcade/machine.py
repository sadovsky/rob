#!/usr/bin/env python3
"""A machine file (machines/SET.json): which processors a board has, where its ROM chips go, what
lies at which address. ROMs come from the set's zip (and its parent's) and are checked by CRC.

    machine.py dkong --roms FOLDER            # put the ROMs together, say what was found
    machine.py dkong --roms FOLDER --out DIR  # and write one image for each processor

Per processor: "roms" [[file, place, crc]...], "entries" (start and interrupt addresses), "map", "hw"
(names of registers; {"r":..,"w":..} where reading and writing differ), "inline" (calls followed by data:
"jumptable" for a list of addresses after the call, a number for so many bytes that the routine skips), "mirror" (address bits that count), "extra" (ROMs
the program reads through a port), "charset" (the game's own letters), "ignore_reads" (areas a DMA
chip reads, which the trace would put down to the processor), "checksums" (instructions that add up a ROM: what they read is not taken for data), "opcodes" ({"bits": "32147650", "plain": ["0000"]}:
only the opcodes of a Z80 are scrambled, but not at the addresses under "plain"). "dp" ([[from, to, high byte]...]: the direct page of a 6809 in that part of the program), "holes" (places
between the ROMs), "overlay" ({"lo", "hi", "bit", "size"}: RAM under the ROM at 0-size; a write to lo-hi with that
bit set lays the ROM over it, and the addresses of that RAM get a 1 in front in traces and listings).
"banks" ({"lo", "hi": the window, "reg": the address that picks the bank, "mask": the bits that count, "shift": how far
to move them down (0 if not given), "count": how many
banks are listed, "fixed": [address, place in the ROMs]}): "roms" then gives places in the ROMs, bank n of the window
starts at n times its size, and traces and listings put the number of the bank in front of an address in the
window: 36123 is 6123 in bank 3. How an address in the window gets its bank: "Banks" in disasm.py.
A ROM entry may carry a fourth field,
{"bits": "76543210", "xor": "00", "step": 1}: data lines in another order, inverted bits, every n-th byte.
Programs that only the board itself can decrypt are taken from the emulator instead: trace.py --dump.
"""
import argparse
import json
import os
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    p = name if name.endswith(".json") else os.path.join(HERE, "machines", name + ".json")
    return json.load(open(p))


class Roms:
    def __init__(self, folder, sets):
        self.by_crc = {}
        for s in sets:
            p = os.path.join(folder, s + ".zip")
            if os.path.exists(p):
                z = zipfile.ZipFile(p)
                for i in z.infolist():
                    self.by_crc.setdefault(i.CRC, (z, i))

    def get(self, name, crc):
        hit = self.by_crc.get(int(crc, 16))
        if not hit:
            raise SystemExit("no file with CRC %s (%s) in the set's zips" % (crc, name))
        d = hit[0].read(hit[1])
        assert zlib.crc32(d) == int(crc, 16)
        return d


def bit_table(bits):
    """"32147650": bit 7 of the result is bit 3 of the source, and so on."""
    order = [int(c) for c in bits]
    return bytes(sum((v >> b & 1) << 7 - i for i, b in enumerate(order)) for v in range(256))


def image(cpu, roms):
    parts = []
    for r in cpu["roms"]:
        name, at, crc = r[:3]
        opt = r[3] if len(r) > 3 else {}
        d = roms.get(name, crc)
        if "bits" in opt:
            d = d.translate(bit_table(opt["bits"]))
        if "xor" in opt:
            x = int(opt["xor"], 16)
            d = bytes(b ^ x for b in d)
        parts.append((int(at, 16), opt.get("step", 1), d))
    out = bytearray(max(a + (len(d) - 1) * s + 1 for a, s, d in parts))
    for a, s, d in parts:
        out[a:a + len(d) * s:s] = d
    return banked(cpu["banks"], bytes(out)) if cpu.get("banks") else bytes(out)


def banked(spec, rom):
    """The ROM laid out by the addresses of the listing: bank n of the window at n * 10000 + window, the fixed part as it is."""
    lo, hi = int(spec["lo"], 16), int(spec["hi"], 16)
    size, count = hi + 1 - lo, spec["count"]
    at, place = (int(x, 16) for x in spec["fixed"])
    out = bytearray(max((count - 1) * 0x10000 + hi + 1, 0x10000))
    for n in range(count):
        out[n * 0x10000 + lo:n * 0x10000 + hi + 1] = rom[n * size:(n + 1) * size]
    out[at:0x10000] = rom[place:place + 0x10000 - at]
    return bytes(out)


def open_cpu(name, tag, folder):
    m = load(name)
    roms = Roms(folder, [m["set"]] + m.get("parents", []))
    cpu = next(c for c in m["cpus"] if c["tag"] == tag)
    return m, cpu, image(cpu, roms)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("machine")
    ap.add_argument("--roms", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    for c in load(a.machine)["cpus"]:
        d = open_cpu(a.machine, c["tag"], a.roms)[2]
        print("%-8s %-6s %6d bytes, crc %08x" % (c["tag"], c["cpu"], len(d), zlib.crc32(d)))
        if a.out:
            open(os.path.join(a.out, "%s.%s.bin" % (a.machine, c["tag"])), "wb").write(d)


if __name__ == "__main__":
    sys.exit(main())
