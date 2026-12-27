#!/usr/bin/env python3
"""List the Z80 program a Genesis game loads for its sound.

    z80list.py game.z80.bin [--text out.txt]

The image is what `lab.py explore` found in Z80 RAM (NAME.z80.bin next to the
trace). The core does not report what the Z80 runs, so this is static: code is
followed from the reset entry at 0000 and the interrupt entries at 0038 and
0066 through jumps and calls. A driver that jumps through tables (`jp (hl)`)
keeps the routines behind them out of sight, so the bytes after each routine's
end are tried as well and kept, marked `?`, when they run cleanly to a return
or a jump and every jump in them lands inside the program. What is left is
data. The decoder is sms/z80.py.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sms"))
import z80  # noqa: E402


def listing(image):
    """(lines, code bytes) for a Z80 RAM image that starts at address 0."""
    n = len(image)
    ins, owner = {}, bytearray(n)
    work = [0] + [a for a in (0x38, 0x66) if a < n and image[a] not in (0x00, 0xFF)]
    entries = set(work)
    labels = set()
    while work:
        a = work.pop()
        while 0 <= a < n and a not in ins and not owner[a]:
            i = z80.decode(image, a, a)
            if i is None or i.flow == "odd" or any(owner[a:a + i.size]):
                break
            ins[a] = i
            for k in range(i.size):
                owner[a + k] = 1
            if i.target is not None and i.target < n:
                labels.add(i.target)
                work.append(i.target)
            if i.flow in z80.ENDS:
                break
            a += i.size

    sure = set(ins)
    end = len(image.rstrip(b"\0"))

    def attempt(a):
        """The instructions from a to a return or jump, or None if they are not clean code."""
        got, at = [], a
        while len(got) < 64:
            if at >= end or owner[at]:
                return None
            i = z80.decode(image, at, at)
            if i is None or i.flow in ("odd", "rst") or any(owner[at:at + i.size]) or image[at:at + i.size] in (b"\0", b"\xff"):
                return None
            if i.target is not None and (i.target >= end or (owner[i.target] and i.target not in ins)):
                return None
            got.append((at, i))
            at += i.size
            if i.flow in z80.ENDS:
                return got
        return None

    grew = True
    while grew:
        grew = False
        for a in sorted(a + i.size for a, i in ins.items() if i.flow in z80.ENDS):
            got = attempt(a) if a not in ins else None
            if got and len(got) > 1:
                grew = True
                for at, i in got:
                    ins[at] = i
                    for k in range(i.size):
                        owner[at + k] = 1
                    if i.target is not None:
                        labels.add(i.target)

    def sym(v, kind):
        if kind in "tv" and v in labels and v in ins:
            return "L_%04X" % v
        return None

    lines, a = [], 0
    while a < n:
        if a in ins:
            i = ins[a]
            if a in labels or a in entries:
                lines.append("")
                lines.append("L_%04X:" % a if a not in (0, 0x38, 0x66) else {0: "Reset:", 0x38: "Interrupt:", 0x66: "NMI:"}[a])
            lines.append("%04X %s %-10s %s" % (a, " " if a in sure else "?", image[a:a + i.size].hex(), i.text(sym)))
            a += i.size
            continue
        stop = a
        while stop < n and stop not in ins and stop - a < 16:
            stop += 1
        lines.append("%04X   %-10s db   %s" % (a, "", ",".join("$%02X" % b for b in image[a:stop])))
        a = stop
    return lines, sum(i.size for a, i in ins.items() if a in sure), sum(i.size for a, i in ins.items() if a not in sure)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    image = open(sys.argv[1], "rb").read()
    lines, code, guessed = listing(image)
    if "--text" in sys.argv:
        with open(sys.argv[sys.argv.index("--text") + 1], "w") as f:
            f.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))
    print("%d bytes: %d of code reached from the entries, %d more guessed" % (len(image), code, guessed), file=sys.stderr)


if __name__ == "__main__":
    main()
