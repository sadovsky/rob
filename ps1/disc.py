#!/usr/bin/env python3
"""PlayStation disc images (.cue with .bin): the layout for the core, and the files on the disc.

    disc.py GAME.cue                    # serial, boot program, file list (sector, size, name)
    disc.py GAME.cue extract NAME OUT   # one file, 2048 bytes a sector

A disc's sectors are 2352 bytes; `lba` 0 is the first sector after the two-second pregap.
"""
import os, re, struct, sys


class Disc:
    def __init__(self, cue):
        self.path = os.path.abspath(cue)
        self.tracks = []        # number, type, file, file sectors, {index: sector in file}, pregap
        name, base = None, os.path.dirname(self.path)
        for line in open(cue, encoding="utf-8-sig", errors="replace"):
            w = line.split()
            if not w: continue
            if w[0] == "FILE":
                m = re.match(r'\s*FILE\s+(?:"([^"]*)"|(\S+))\s+(\S+)', line)
                if m[3] != "BINARY": raise ValueError("only BINARY files are supported: " + line.strip())
                name = os.path.join(base, m[1] or m[2])
                size = os.path.getsize(name) // 2352
            elif w[0] == "TRACK":
                if w[2] not in ("AUDIO", "MODE1/2352", "MODE2/2352"): raise ValueError("track type " + w[2])
                self.tracks.append(dict(n=int(w[1]), type=w[2], file=name, sectors=size, index={}, pregap=0))
            elif w[0] in ("INDEX", "PREGAP"):
                m, s, f = map(int, w[-1].split(":"))
                n = (m * 60 + s) * 75 + f
                if w[0] == "PREGAP": self.tracks[-1]["pregap"] = n
                else: self.tracks[-1]["index"][int(w[1])] = n
        self.tracks[0]["pregap"] = 150
        self._f = {}
        self._layout()

    def _layout(self):
        """self.runs: (lba, count, file or None, data, byte offset, track, index, control, rel)"""
        self.runs, lba = [], -150
        for i, t in enumerate(self.tracks):
            data = t["type"] != "AUDIO"
            ctl = 4 if data else 0
            nxt = self.tracks[i + 1] if i + 1 < len(self.tracks) else None
            end = min(nxt["index"].values()) if nxt and nxt["file"] == t["file"] else t["sectors"]
            idx = dict(t["index"]); one = idx[1]; idx.setdefault(0, one)
            rel = -(t["pregap"] + one - idx[0])
            if t["pregap"]:
                self.runs.append((lba, t["pregap"], None, data, 0, t["n"], 0, ctl, rel)); lba += t["pregap"]; rel += t["pregap"]
            marks = sorted(idx.items())
            for k, (n, at) in enumerate(marks):
                stop = marks[k + 1][1] if k + 1 < len(marks) else end
                if n == 1: t["lba"] = lba
                if stop > at:
                    self.runs.append((lba, stop - at, t["file"], data, at * 2352, t["n"], n, ctl, rel))
                    lba += stop - at; rel += stop - at
        self.leadout = lba

    def raw(self, lba):
        for r in self.runs:
            if r[0] <= lba < r[0] + r[1] and r[2]:
                f = self._f.get(r[2]) or self._f.setdefault(r[2], open(r[2], "rb"))
                f.seek(r[4] + (lba - r[0]) * 2352)
                return f.read(2352)
        return bytes(2352)

    def sector(self, lba): return self.raw(lba)[24:2072]

    def read(self, lba, size):
        return b"".join(self.sector(lba + i) for i in range((size + 2047) // 2048))[:size]

    def files(self):
        """(lba, size, path) of every file, in the order of the disc"""
        root = self.sector(16)[156:190]
        out, todo = [], [("", *struct.unpack_from("<I4xI", root, 2))]
        while todo:
            path, lba, size = todo.pop()
            d = self.read(lba, size)
            for at in range(0, size, 2048):
                while at < size and d[at]:
                    n, l, s, flags, k = d[at], *struct.unpack_from("<I4xI", d, at + 2), d[at + 25], d[at + 32]
                    name = d[at + 33:at + 33 + k]
                    at += n
                    if name in (b"\0", b"\1"): continue
                    name = path + name.decode("latin-1").split(";")[0]
                    if flags & 2: todo.append((name + "/", l, s))
                    else: out.append((l, s, name))
        return sorted(out)

    def boot(self):
        """(name of the boot program, its bytes)"""
        files = {n.upper(): (l, s) for l, s, n in self.files()}
        cnf = self.read(*files["SYSTEM.CNF"]).decode("latin-1") if "SYSTEM.CNF" in files else "BOOT=PSX.EXE"
        m = re.search(r"BOOT\s*=\s*(?:cdrom:)?[\\/]*([^;\s]+)", cnf, re.I)
        name = m[1].replace("\\", "/").upper()
        return name, self.read(*files[name])

    def region(self):
        """J, U or E, from the license text the console itself checks"""
        t = b"".join(self.sector(i) for i in range(3, 6)).replace(b" ", b"")
        for key, r in ((b"Amer", "U"), (b"Euro", "E"), (b"Inc", "J")):
            if key in t: return r
        return "J"


class Exe:
    """A PS-X EXE: entry, gp, load address, text"""
    def __init__(self, b):
        if b[:8] != b"PS-X EXE": raise ValueError("not a PS-X EXE")
        self.entry, self.gp, self.at, self.size = struct.unpack_from("<4I", b, 0x10)
        self.bss, self.bss_size, self.sp = struct.unpack_from("<2I", b, 0x28) + struct.unpack_from("<I", b, 0x30)
        self.header, self.text = b[:2048], b[2048:2048 + self.size]


if __name__ == "__main__":
    d = Disc(sys.argv[1])
    if len(sys.argv) > 2 and sys.argv[2] == "extract":
        l, s = next((l, s) for l, s, n in d.files() if n.upper() == sys.argv[3].upper())
        open(sys.argv[4], "wb").write(d.read(l, s))
    else:
        n, b = d.boot(); e = Exe(b)
        print(f"{n}  region {d.region()}  entry {e.entry:08X}  text {e.at:08X}-{e.at + e.size:08X}  gp {e.gp:08X}  {len(d.tracks)} track(s), {d.leadout} sectors")
        for f in d.files(): print("%7d %10d  %s" % f)
