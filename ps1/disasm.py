#!/usr/bin/env python3
"""Listing of one program file of a PlayStation disc: the boot program or an overlay.

    disasm.py GAME.cue                              # which files hold code, by the trace or by their look
    disasm.py GAME.cue FILE [--trace T.json.gz] [--base 80068800] [--labels L.json] [--out FILE.txt]
    disasm.py GAME.cue all --trace T.json.gz --out-dir DIR
    disasm.py --test                                # a small made-up program through all of it

The trace comes from `psx.py GAME.cue play MOVIE.bk2 --trace T.json.gz`. It tells overlays that share an
address apart, because it knows for every word that ran where on the disc it came from. Without a trace the
load address of an overlay is worked out from its calls: the address that makes most of them hit a routine.

Code is found in four tiers, strongest first (the mark after the address):

  ran     (blank) the tracer saw it run
  reached  +  a branch, jump or call of code that ran leads there, or it follows such code
  flow     .  entries of jump tables, and routines named by a table of pointers
  guess    ?  what follows a routine's end or begins like a routine, if it reads cleanly to its return:
              only instructions, only jumps to possible places, no register used that a caller doesn't set

Everything else is data: pointers by name, text, zeros, words. roundtrip.py builds the file from the listing alone.

Labels (JSON, hand edited): {"8001ABCD": {"name": "Battle_Roll", "comment": "..."}} for the file at hand.
"""
import argparse, bisect, collections, gzip, json, os, re, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mips  # noqa: E402

RAN, REACH, FLOW, GUESS = 1, 2, 3, 4
MARK = {RAN: " ", REACH: "+", FLOW: ".", GUESS: "?"}
HI = 0xFFFFFFFF
CALLER = {0, 4, 5, 6, 7, *range(16, 24), 26, 27, 28, 29, 30, 31}      # registers with a meaning when a routine begins
SCRATCH = [1, 2, 3, *range(4, 16), 24, 25]                            # gone after a call
RARE = {"add", "addi", "sub", "syscall", "lwl", "swl", "rfe", "mtc0"}  # hardly ever the start of a compiled routine


def reads_writes(w):
    """(registers read, register written or None) of an instruction word"""
    op, rs, rt, rd, sh, fn = mips.split(w)
    if op == 0:
        if fn in (0, 2, 3): return ((rt,) if w else ()), rd
        if fn in (8, 17, 19): return (rs,), None
        if fn == 9: return (rs,), rd
        if fn in (12, 13): return (), None
        if fn in (16, 18): return (), rd
        if fn in (24, 25, 26, 27): return (rs, rt), None
        return (rs, rt), rd
    if op == 1 or op in (6, 7): return (rs,), None
    if op in (2, 3): return (), None
    if op in (4, 5): return (rs, rt), None
    if op == 15: return (), rt
    if op < 16: return (rs,), rt
    if op == 16 or op == 18:
        if rs in (4, 6): return (rt,), None
        return (), (rt if rs in (0, 2) else None)
    if op in (50, 58): return (rs,), None
    if op in (34, 38): return (rs,), rt                                    # lwl, lwr: the other bytes stay, but as a pair they fill it
    if op >= 40: return (rs, rt), None
    return (rs,), rt


def guess_base(b):
    """The load address that makes most calls of the file land on the beginning of a routine, or None"""
    w = struct.unpack("<%dI" % (len(b) // 4), b[:len(b) & ~3])
    begin = [i * 4 for i, x in enumerate(w) if x >> 16 == 0x27BD and x & 0x8000 and i and (w[i - 2] == 0x03E00008 or w[i - 1] == 0 or i > 1)]
    calls = collections.Counter(0x80000000 | (x & 0x3FFFFFF) << 2 for x in w if x >> 26 == 3)
    if len(begin) > 4000: begin = begin[::len(begin) // 4000]
    votes = collections.Counter()
    for t in list(calls)[:3000]:
        for f in begin: votes[t - f] += 1
    top = [(n, k) for k, n in votes.items() if k & 0x7FF == 0 and 0x80010000 <= k and k + len(b) <= 0x80200000]
    return max(top)[1] if top and max(top)[0] >= 2 else None


class Module:
    def __init__(self, name, data, base, trace=None, entry=None, labels=None, start=0):
        self.file, self.base, self.start = name, base, start
        self.size = len(data); self.b = data + bytes(-len(data) % 4)
        self.n = len(self.b) // 4
        self.w = struct.unpack("<%dI" % self.n, self.b)
        self.lo, self.hi = base + start, base + self.size
        self.code = {}                       # word index: tier
        self.funcs, self.locs = {}, {}       # address: tier
        self.tables = {}                     # address of a jump table: entries
        self.refs = {}                       # address: places that name it
        self.note = {}                       # word index: address an instruction pair makes
        self.labels = {int(k, 16): v for k, v in (labels or {}).items() if k[0] != "_"}
        t = (trace or {}).get("files", {}).get(name, {})
        words = lambda key: {at // 4 + i for at, n in t.get(key, []) for i in range(n) if at // 4 + i < self.n}
        self.ran, self.read = words("ran"), words("read") - words("ran")
        self.jumps = collections.defaultdict(set)
        for sf, sa, df, da, n in (trace or {}).get("jumps", []):
            if df != name: continue
            if sf == name: self.jumps[sa // 4].add(da // 4)
            i = sa // 4 if sf == name else -1
            if i < 0 or self.w[i] & 63 == 9: self.funcs.setdefault(base + da, RAN)
        self.analyze(entry)

    def idx(self, a): return (a - self.base) >> 2 if self.lo <= a < self.hi and not a & 3 else None
    def va(self, i): return self.base + i * 4

    # --- code
    def walk(self, todo, tier, into=None):
        """Follow the flow from word indexes. With `into` a trial: nothing is kept, and False means it is no code."""
        code = self.code if into is None else into
        trial = into is not None
        todo = list(todo); todo0 = todo[0] if todo else 0
        while todo:
            i = todo.pop()
            while True:
                if i in code or i < self.start // 4 or i >= self.n:
                    if trial and not (i in code): return False
                    break
                if trial and i in self.code: break
                w = self.w[i]
                if trial and i in self.read and not (i == todo0 and w >> 16 == 0x27BD): return False   # (a loader may look at the first word)
                n, _ = mips.decode(w, self.va(i))
                if n == ".word":
                    if trial: return False
                    break
                if trial and (n in RARE and len(code) < 4 or w >> 26 >= 32 and not w >> 21 & 31): return False   # 80012345 reads as a load from zero
                code[i] = tier
                kind, t = mips.flow(w, self.va(i))
                if not kind:
                    i += 1; continue
                if i + 1 < self.n and i + 1 not in code:                    # the slot goes with the jump
                    if mips.decode(self.w[i + 1])[0] == ".word" or trial and mips.flow(self.w[i + 1], 0)[0]:
                        if trial: return False
                    else: code[i + 1] = tier
                if t is not None:
                    j = self.idx(t)
                    if trial:
                        if not 0x80010000 <= t < 0x80200000 or j is None and kind != "call": return False
                        if j is not None and j in self.read and not (kind == "call" and self.w[todo0] >> 16 == 0x27BD): return False
                        if j is not None and kind == "call" and j not in self.code and self.w[todo0] >> 16 != 0x27BD and mips.decode(self.w[j])[0] == ".word": return False
                    elif j is not None: self.name_place(t, kind == "call", max(tier, REACH))
                    if j is not None and not (trial and kind == "call"): todo.append(j)
                if kind == "jr":
                    if not trial: todo += self.jump_table(i)
                    elif self.table_at(i): todo += [self.idx(x) for x in self.table_at(i)[1]]
                if kind in ("jump", "ret", "jr"): break
                i += 2
        return True

    def name_place(self, a, func, tier):
        d = self.funcs if func else self.locs
        d[a] = min(tier, d.get(a, 9))

    def table_at(self, i):
        """(address, [targets]) of the jump table behind the `jr` at word i, or None"""
        reg = self.w[i] >> 21 & 31
        val, sym, bound, table = {0: 0}, {}, None, None
        for k in range(max(self.start // 4, i - 40), i):
            w = self.w[k]; op, rs, rt, rd, sh, fn = mips.split(w); imm = mips.s16(w & 0xFFFF)
            rr, wr = reads_writes(w)
            v = None
            if op == 15: v = (imm << 16) & HI
            elif op == 9 and rs in val: v = val[rs] + imm & HI
            elif op == 13 and rs in val: v = val[rs] | w & 0xFFFF
            elif op == 0 and fn == 33:                                        # table + index
                c = [val[r] for r in (rs, rt) if r in val and val[r] >> 28 == 8]
                if c: sym[rd] = c[0]; val.pop(rd, None); continue
            elif op == 35 and rs in sym: 
                if rt == reg: table = sym[rs] + imm & HI
            if op == 11: bound = imm
            if wr: 
                val.pop(wr, None); sym.pop(wr, None)
                if v is not None: val[wr] = v
        if table is None: return None
        j, out = self.idx(table), []
        if j is None: return None
        while j < self.n and (bound is None or len(out) < bound) and len(out) < 1024:
            t = self.idx(self.w[j])
            if t is None or j in self.code or mips.decode(self.w[t])[0] == ".word": break
            out.append(self.w[j]); j += 1
        return (table, out) if len(out) > 1 or out and bound == len(out) else None

    def jump_table(self, i):
        seen = {j for j in self.jumps.get(i, ())}
        t = self.table_at(i)
        if t:
            self.tables[t[0]] = t[1]
            self.read |= {self.idx(t[0]) + k for k in range(len(t[1]))}
            for x in t[1]: self.name_place(x, False, FLOW)
            seen |= {self.idx(x) for x in t[1]}
        else:
            for j in seen: self.name_place(self.va(j), False, RAN)
        return seen

    def looks(self, i, entry=True):
        """The words from i on as a routine {index: tier}, or None; not `entry`: a place inside one, any register may be set"""
        if i is None or not self.start // 4 <= i < self.n or i in self.code or self.w[i] == 0: return None
        got = {}
        if not self.walk([i], GUESS, got) or i not in got: return None
        # the straight way from the start: no scratch register is read before it is written
        have, k = set(CALLER), i
        for _ in range(12 if entry else 0):
            if k not in got: break
            rr, wr = reads_writes(self.w[k])
            if any(r not in have for r in rr): return None
            if wr: have.add(wr)
            f = mips.flow(self.w[k], 0)[0]
            if f:
                if k + 1 in got:
                    rr, wr = reads_writes(self.w[k + 1])
                    if any(r not in have for r in rr): return None
                break
            k += 1
        return got

    def try_routine(self, i, tier):
        if not self.looks(i): return False
        self.funcs.setdefault(self.va(i), tier); self.walk([i], tier)
        return True

    def analyze(self, entry):
        for i in self.ran: self.code[i] = RAN
        if entry is not None and self.idx(entry) is not None: self.name_place(entry, True, REACH)
        ran = sorted(self.ran); self.code = {}
        for i in ran:                                                      # names first, then what follows from it
            k, t = mips.flow(self.w[i], self.va(i))
            if t is not None and self.idx(t) is not None: self.name_place(t, k == "call", RAN if self.idx(t) in self.ran else REACH)
        self.walk(ran + [self.idx(a) for a in list(self.funcs)], REACH)
        for i in ran: self.code[i] = RAN
        while True:
            before = len(self.code)
            self.pointers(); self.gaps(); self.constants()
            for a in list(self.made):                                      # an address in a register, right behind code: a jump goes there
                j = self.idx(a); k = j and j - 1
                while k and k not in self.code and self.w[k] == 0: k -= 1
                if j and (k in self.code or self.w[k - 1] == 0x03E00008) and self.looks(j, False): self.name_place(a, False, GUESS); self.walk([j], GUESS)
            if len(self.code) == before: break
        for i in self.code:                                                # begins like a routine right behind the end of another
            k = i - 1
            while k > 0 and self.w[k] == 0 and self.w[k - 1] != 0x03E00008: k -= 1
            if k > 0 and self.w[k - 1] == 0x03E00008 and (self.w[i] >> 16 == 0x27BD and self.w[i] & 0x8000 or self.va(i) in self.pointed): self.funcs.setdefault(self.va(i), self.code[i])

    def pointers(self):
        """Routines named by a table: two or more pointers in a row that lead to code"""
        run = []; self.pointed = set()
        for i in range(self.start // 4, self.n + 1):
            v = self.w[i] if i < self.n else 0
            j = self.idx(v) if i not in self.code else None
            if j is not None and (j in self.code or self.looks(j)): run.append(j); continue
            if len(run) > 1:
                for j in run:
                    self.pointed.add(self.va(j))
                    if j in self.code: continue
                    self.try_routine(j, FLOW)
            run = []

    def gaps(self):
        i = self.start // 4
        while i < self.n:
            if i in self.code: i += 1; continue
            after = i - 1 in self.code                                    # right behind code
            k = i
            while k < self.n and k not in self.code and self.w[k] == 0: k += 1
            end = k
            while end < self.n and end not in self.code: end += 1
            if k < end:
                if after and self.try_routine(k, GUESS): continue
                for q in range(k, end):
                    w = self.w[q]
                    if q in self.code: break
                    if w >> 16 == 0x27BD and w & 0x8000 and w & 7 == 0 or q > k + 1 and self.w[q - 2] == 0x03E00008:
                        if self.try_routine(q, GUESS): break
                    if q > k + 2 and w and self.w[q - 1] == 0:             # padding between routines
                        z = q - 1
                        while z > k and self.w[z] == 0: z -= 1
                        if self.w[z - 1] == 0x03E00008 and self.try_routine(q, GUESS): break
            i = max(end, i + 1)

    def constants(self):
        """Addresses made by lui and the low half that follows; places in the file that code names"""
        val = {}; self.note, self.refs, self.made = {}, {}, set()
        for i in sorted(self.code):
            if i - 1 not in self.code or self.va(i) in self.funcs: val = {}
            w = self.w[i]; op, rs, rt, rd, sh, fn = mips.split(w); imm = mips.s16(w & 0xFFFF)
            rr, wr = reads_writes(w); a = None
            v = None
            if op == 15: v = imm << 16 & HI
            elif op in (9, 13) and rs in val: a = v = (val[rs] + imm if op == 9 else val[rs] | w & 0xFFFF) & HI
            elif op >= 32 and rs in val: a = val[rs] + imm & HI
            elif op == 0 and fn == 33 and rt == 0 and rs in val: v = val[rs]
            elif op == 0 and fn == 33 and (rs in val) != (rt in val): v = val.get(rs, val.get(rt)); v = v if not v & 0xFFFF else None
            if wr: val.pop(wr, None)
            if wr and v is not None: val[wr] = v
            if a is not None and 0x80000000 <= a < 0x80200000 or a is not None and 0x1F800000 <= a < 0x1F803000:
                if op < 32: self.made.add(a)
                self.note[i] = a; self.refs.setdefault(a, []).append(self.va(i))
            if i and mips.flow(self.w[i - 1], 0)[0] in ("call", "jalr"):
                for r in SCRATCH: val.pop(r, None)

    # --- text
    def name(self, a):
        if a in self.labels and "name" in self.labels[a]: return self.labels[a]["name"]
        if a in self.funcs: return "func_%08X" % a
        if a in self.tables: return "jtbl_%08X" % a
        if a in self.locs: return "L%08X" % a
        i = self.idx(a & ~3)
        if i is not None and i in self.code: return "L%08X" % a
        return "D_%08X" % a

    def target(self, a): return self.name(a) if self.idx(a) is not None else "func_%08X" % a if a not in self.labels else self.name(a)

    def listing(self):
        """The lines of the listing"""
        n = collections.Counter(self.code.values()); w = self.n - self.start // 4
        yield "# %s  base %08X  %d bytes  first word %08X" % (self.file, self.base, self.size, self.lo)
        yield "# code %d words (%d ran, %d reached, %d flow, %d guess), data %d words; %d routines" % (
            len(self.code), n[RAN], n[REACH], n[FLOW], n[GUESS], w - len(self.code), len(self.funcs))
        for a, l in sorted(self.labels.items()):
            if "name" in l and not self.lo <= a < self.hi: yield "%s = 0x%08X" % (l["name"], a)
        named = {a for d in (self.funcs, self.locs, self.tables, self.refs, self.labels) for a in d if self.lo <= a < self.hi}
        for i in range(self.start // 4, self.n):                          # places that data names
            if i not in self.code and self.idx(self.w[i]) is not None: named.add(self.w[i])
        self.named = named
        i, cut = 0, sorted(named)
        while i < self.n:
            a = self.va(i)
            if a in named:
                if a in self.funcs: yield ""
                r = self.refs.get(a, [])
                l = self.labels.get(a, {})
                if l.get("comment"): yield from ("# " + x for x in l["comment"].split("\n"))
                yield self.name(a) + ":" + ("   # " + ", ".join("%08X" % x for x in r[:4]) + (" and %d more" % (len(r) - 4) if len(r) > 4 else "") if r and i not in self.code else "")
            if i in self.code:
                t = mips.text(self.w[i], a, self.target)
                c = mips.note(self.w[i]) or ("%08X" % self.note[i] + (" " + self.name(self.note[i]) if self.note[i] in named or self.note[i] in self.labels else "") if i in self.note else "")
                yield "%08X %s  %-34s%s" % (a, MARK[self.code[i]], t, "# " + c if c else "")
                i += 1; continue
            k = bisect.bisect_right(cut, a); stop = min(self.idx((cut[k] + 3) & ~3) or self.n if k < len(cut) else self.n, self.n)
            e = i
            while e < stop and e not in self.code: e += 1
            yield from self.data(i, max(e, i + 1)); i = max(e, i + 1)

    def data(self, i, e):
        while i < e:
            a, w = self.va(i), self.w[i]
            if w == 0:
                k = i
                while k < e and self.w[k] == 0: k += 1
                yield "%08X    .space  0x%X" % (a, (k - i) * 4); i = k; continue
            if i >= self.start // 4 and self.idx(w) is not None:
                yield "%08X    .word   %s" % (a, self.name(w)); i += 1; continue
            m = re.match(rb"[ !#-\[\]-~\n\t]{4,}(?=\0)", self.b[i * 4:e * 4])
            if m:
                n = m.end() // 4 + 1; s = self.b[i * 4:i * 4 + n * 4]
                if not any(s[m.end():]):
                    yield "%08X    .ascii  \"%s\"" % (a, s.decode("ascii").replace("\n", "\\n").replace("\t", "\\t").replace("\0", "\\0")); i += n; continue
            k = i
            while k < e and k < i + 4 and self.w[k] and (k == i or self.idx(self.w[k]) is None or i < self.start // 4): k += 1
            yield "%08X    .word   %s" % (a, ",".join("0x%08X" % x for x in self.w[i:k])); i = k


def folder_base(disc, name, trace):
    """The load address most program files of the same folder share"""
    if not hasattr(disc, "bases"):
        disc.bases = {}
        for l, s, n in disc.files():
            t = (trace or {}).get("files", {}).get(n)
            b = disc.read(l, s) if not t and 0x40 < s < 0x180000 else b""
            g = int(max(t["bases"], key=t["bases"].get), 16) if t else guess_base(b) if b.count(b"\x08\0\xe0\3") > 1 else None
            if g: disc.bases.setdefault(os.path.dirname(n), collections.Counter())[g] += 1
    c = disc.bases.get(os.path.dirname(name))
    return c.most_common(1)[0][0] if c else None


def load(disc, name, trace, base=None, labels=None):
    f = {n: (l, s) for l, s, n in disc.files()}
    boot, exe = disc.boot()
    if name not in f: raise SystemExit("no such file on the disc: " + name)
    data = disc.read(*f[name])
    if data[:8] == b"PS-X EXE":
        pc, gp, at, size = struct.unpack_from("<4I", data, 16)
        return Module(name, data, at - 0x800, trace, pc, labels, 0x800)
    t = (trace or {}).get("files", {}).get(name)
    if base is None and t: base = int(max(t["bases"].items(), key=lambda x: x[1])[0], 16)
    if base is None: base = guess_base(data) or folder_base(disc, name, trace)
    if base is None: return None
    return Module(name, data, base, trace, None, labels)


def test():
    src = """addiu sp,sp,-0x18|sw ra,0x10(sp)|sltiu v0,a0,0x3|beqz v0,0x80010838|lui v0,0x8001|sll v1,a0,2|addiu v0,v0,0x848|addu v1,v1,v0|lw v0,0x0(v1)|nop|jr v0|nop
|jal 0x80010854|nop|lw ra,0x10(sp)|addiu sp,sp,0x18|jr ra|nop|.word 0x80010830|.word 0x80010838|.word 0x80010838
|lui v0,0x8002|jr ra|lw v0,0x10(v0)|nop|addiu sp,sp,-0x8|jr ra|addiu sp,sp,0x8|.word 0x6c6c6548|.word 0x0000006f|.word 0x0|.word 0xffffffff"""
    src = src.replace("\n", "").split("|"); base = 0x80010800
    b = b"".join(struct.pack("<I", mips.word(x, base + 4 * i)) for i, x in enumerate(src))
    m = Module("T", b, base, None, base); L = list(m.listing())
    import roundtrip
    assert roundtrip.build(L) == b, "round trip"
    assert m.tables == {0x80010848: [0x80010830, 0x80010838, 0x80010838]}, m.tables
    assert m.code[21] == REACH and m.code[25] == GUESS and 28 not in m.code and 18 not in m.code, m.code
    assert any('"Hello\\0' in x for x in L)
    print("ok")


def main():
    if sys.argv[1:] == ["--test"]: return test()
    import disc
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cue"); ap.add_argument("file", nargs="?"); ap.add_argument("--trace"); ap.add_argument("--base", type=lambda x: int(x, 16))
    ap.add_argument("--labels"); ap.add_argument("--out"); ap.add_argument("--out-dir", default=".")
    a = ap.parse_args()
    d = disc.Disc(a.cue); t = json.load(gzip.open(a.trace)) if a.trace else None
    if not a.file:
        for l, s, n in d.files():
            if t and n in t["files"]: x = t["files"][n]; print("%-28s %8d  base %s  %d words ran" % (n, s, max(x["bases"], key=x["bases"].get), sum(r[1] for r in x["ran"])))
            elif 0x100 < s < 0x180000:
                b = d.read(l, s); q = b.count(b"\x08\x00\xe0\x03")
                if q > 1 and q * 4000 > s: g = guess_base(b); print("%-28s %8d  %s  %d returns, not seen running" % (n, s, "base %08X?" % g if g else "base unknown", q))
        return
    labels = json.load(open(a.labels)) if a.labels else None
    for n in (sorted(t["files"]) if a.file == "all" else [a.file]):
        m = load(d, n, t, a.base, labels)
        if not m: print(n, "no load address: give --base"); continue
        out = a.out or os.path.join(a.out_dir, n.replace("/", "_") + ".txt")
        L = list(m.listing()); open(out, "w").write("\n".join(L) + "\n"); print(n, "->", out + ":", L[1][2:])


if __name__ == "__main__": main()
