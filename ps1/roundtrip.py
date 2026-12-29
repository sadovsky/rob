#!/usr/bin/env python3
"""Build a program file from its listing alone, and compare it with the one on the disc.

    roundtrip.py GAME.cue LISTING.txt...

Every instruction's text is assembled and every data line parsed, names taken from the listing's own label
lines. A wrong decode, a name on the wrong address, a gap or an overlap shows as a difference.
"""
import os, re, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mips  # noqa: E402

LINE = re.compile(r"([0-9A-F]{8}) [ +.?]  ([^#\"]*(?:\"[^\"]*\")?)")


def build(lines):
    """The bytes a listing describes"""
    size, base, sym, at, rows = 0, 0, {}, None, []
    wait = []
    for l in lines:
        m = re.match(r"# (.*)  base ([0-9A-F]{8})  (\d+) bytes", l)
        if m: base, size = int(m[2], 16), int(m[3]); continue
        m = LINE.match(l)
        if m:
            a = int(m[1], 16)
            for n in wait: sym.setdefault(n, a)
            wait = []; rows.append((a, m[2].strip())); continue
        m = re.match(r"(\w+) = 0x([0-9A-F]+)", l)
        if m: sym[m[1]] = int(m[2], 16); continue
        m = re.match(r"([^\s#:]+):", l)
        if m:                                                   # generated names carry their address; it must be this one
            k = re.search(r"(?:^L|_)(8[0-9A-F]{7})$", m[1])
            if k: sym[m[1]] = int(k[1], 16)
            else: wait.append(m[1])
    def value(x):
        if x in sym: return sym[x]
        k = re.search(r"(?:^L|_)([0-9A-F]{8})$", x)
        return int(k[1], 16) if k else int(x, 0)
    out = bytearray(); at = base
    for a, t in rows:
        if a != at: raise ValueError("gap or overlap at %08X, expected %08X" % (a, at))
        op, _, rest = t.partition(" "); rest = rest.strip()
        if op == ".space": b = bytes(int(rest, 0))
        elif op == ".ascii": b = rest[1:-1].replace("\\n", "\n").replace("\\t", "\t").replace("\\0", "\0").encode("ascii")
        elif op == ".word": b = b"".join(struct.pack("<I", value(x)) for x in rest.split(","))
        else:
            args = [x.strip() for x in rest.split(",")]
            if op in ("j", "jal", "b") or op.startswith("b") and op != "break": args[-1] = "0x%x" % value(args[-1])
            b = struct.pack("<I", mips.word(op + " " + ",".join(args), a))
        out += b; at += len(b)
    return bytes(out[:size])


def main():
    import disc
    d = disc.Disc(sys.argv[1]); f = {n: (l, s) for l, s, n in d.files()}; bad = 0
    for p in sys.argv[2:]:
        L = open(p).read().split("\n"); name = re.match(r"# (.*?)  base", L[0])[1]
        want, got = d.read(*f[name]), build(L)
        k = next((i for i, (x, y) in enumerate(zip(want, got)) if x != y), None) if want != got else None
        print(name, "OK, %d bytes" % len(got) if want == got else "DIFFERENT at offset %s, %d of %d bytes" % (hex(k) if k is not None else "end", len(got), len(want)))
        bad += want != got
    sys.exit(bool(bad))


if __name__ == "__main__": main()
