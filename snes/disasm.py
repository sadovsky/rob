#!/usr/bin/env python3
"""Annotated 65816 disassembly of a SNES ROM as a set of linked HTML pages.

    python3 snes/disasm.py game.sfc --out DIR                 # static analysis only
    python3 snes/disasm.py game.sfc --annot A.json.gz --out DIR --json JDIR
    python3 snes/disasm.py game.sfc --trace game.trace.json [--labels L.json] --out DIR   # from a run (listing.py)

One page per ROM bank, plus an index, a memory map, a symbol list and (when
the annotation defines data macros) a page of data formats. Every name is a
link to its definition; routines and tables list who refers to them.

Annotation file (written by snes/asar.py --export, or by hand):

    {"_meta":  {"title": "...", "notes": ["html", ...], "banks": {"80": "what is in it"}},
     "memory": [[addr, size, name, comment, [comment lines before], group, is_struct], ...],
     "items":  [[addr, length, kind, text, comment, pre, refs, extra?], ...],
     "macros": [[name, [definition lines]], ...]}

    kind  "c" instruction, "d" data, "b" binary block that is not listed
    pre   what stands before the item: ["c", comment text], ["l", label as
          written, full label name] or ["b"] for a blank line
    refs  {token in text: [address, full label name or null]}
    extra optional {"cs": key}: the line comment comes from the source named
          _meta.sources[key] rather than the main one. A "c" entry of `pre`
          may carry the same key as a third element, and a memory entry may
          end with {"post": [lines shown under the name], "cs": key}.
          Such text is shown in a second colour. {"tier": "flow"} or "guess" marks
          an instruction that never ran in the trace the listing was made from
          (see listing.py); it is shown paler.

The bytes always come from the ROM; the annotation only says how to read
them. An instruction whose opcode does not agree with its annotation is
reported and marked in the listing.
"""
import argparse
import bisect
import gzip
import hashlib
import html
import json
import os
import re
import sys

try:
    from . import cpu, hw, rom as rommod
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import cpu
    import hw
    import rom as rommod

esc = html.escape

CSS = """
body { font-family: ui-monospace, Menlo, Consolas, monospace; background: #fafafa;
       color: #222; margin: 1.5em; }
h1, h2, .preamble, nav { font-family: system-ui, sans-serif; }
pre { font-size: 13px; line-height: 1.35; white-space: pre; }
a { color: #1a4fb0; text-decoration: none; }
a:hover { text-decoration: underline; }
nav { margin: .5em 0 1em; }
nav a { margin-right: 1em; }
.preamble { max-width: 62em; background: #fff; border: 1px solid #ddd;
            padding: 1em 1.5em; border-radius: 6px; }
.preamble code { background: #f0f0f0; padding: 0 .25em; border-radius: 3px; }
table { border-collapse: collapse; font-family: system-ui, sans-serif; font-size: 14px; }
td, th { padding: .15em .8em; text-align: left; border-bottom: 1px solid #e4e4e4; }
td.n { text-align: right; font-variant-numeric: tabular-nums; }
.l { color: #0a6e0a; font-weight: 600; }
.s { color: #0a6e0a; }
.c { color: #6a737d; }
.c a { color: #4a6fa5; }
.o { color: #2f6f73; }
.h { color: #333; font-weight: 700; }
.x { color: #8a6d3b; }
.x a { color: #8a6d3b; text-decoration: underline dotted; }
.g { color: #999; }
.r { color: #7a3e9d; }
.b { color: #8a4500; }
.bad { background: #ffd6d6; }
.m { color: #555; }
:target { background: #fff3a8; }
.t1 { opacity: .68; }
.t2 { opacity: .68; font-style: italic; }
"""

_IDENT = re.compile(
    r'(?<![$\w.])(?:\.{1,3}[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*)'
    r'(?:\[-?\d+\])?(?:\.[A-Za-z_][A-Za-z0-9_]*)*')
_HWREG = re.compile(r'\$(?:00)?(21[0-8][0-9A-Fa-f]|4[0-3][0-9A-Fa-f]{2})\b')
_LONGADDR = re.compile(r'\$([0-9A-F]{2}):([0-9A-F]{4})\b')
_SHORTADDR = re.compile(r'(?<![:\w$>])\$([89A-F][0-9A-F]{3})\b(?!<)')
_PIXELROW = re.compile(r'^\s*;?\s*\|[-0-9A-F |]*\|\s*$')
_MACRO = re.compile(r'^%([A-Za-z_][A-Za-z0-9_]*)')


def fmt_addr(a):
    return f'${a:04X}' if a < 0x10000 else f'${a >> 16:02X}:{a & 0xffff:04X}'


def load_annot(path):
    opener = gzip.open if path.endswith('.gz') else open
    with opener(path, 'rt', encoding='utf-8') as f:
        return json.load(f)


class Listing:
    def __init__(self, rom, annot, title=None, docs=None):
        self.docs = docs or []         # [{'file', 'title', 'bank'?, 'note'?, 'page'}]
        for d in self.docs:
            d['page'] = 'doc-' + re.sub(r'[^a-z0-9]+', '-', d['title'].lower()).strip('-') + '.html'
        self.rom = rom
        self.annot = annot
        self.meta = annot.get('_meta', {})
        self.title = title or self.meta.get('title') or rom.title or 'SNES ROM'
        self.bank_size = rom.bank_size()
        self.rows = {}                 # bank number -> rows
        self.where = {}                # full label name -> (page, anchor)
        self.addr_name = {}            # ROM address -> first full label name there
        self.tops = []                 # (offset, top-level label name), sorted
        self.xrefs = {}                # full name or address -> [(offset, kind)]
        self.stats = {}
        self.bad = []
        self.macros = {m[0] for m in annot.get('macros', [])}
        self.build()

    # -- model -----------------------------------------------------------
    def page(self, bank):
        return f'bank_{bank:02X}.html'

    def build(self):
        rom = self.rom
        items = []
        for a, n, kind, text, comment, pre, refs, *rest in self.annot.get('items', []):
            off = rom.offset(a)
            if off is None or n <= 0:
                continue
            items.append({'o': off, 'a': a, 'n': n, 'k': kind, 't': text, 'c': comment,
                          'pre': pre, 'refs': refs,
                          'cs': (rest[0] or {}).get('cs') if rest else None,
                          'tier': (rest[0] or {}).get('tier') if rest else None})
        items.sort(key=lambda r: r['o'])

        # cut anything that crosses a bank and fill what the annotation leaves out
        rows, cursor = [], 0
        for it in items:
            if it['o'] < cursor:
                continue                              # overlap: first one wins
            if it['o'] > cursor:
                rows += self.gap(cursor, it['o'])
            end = it['o'] + it['n']
            o = it['o']
            first = True
            while o < end:
                stop = min(end, (o // self.bank_size + 1) * self.bank_size)
                piece = dict(it, o=o, a=rom.addr(o), n=stop - o)
                if not first:
                    piece.update(pre=[], cont=True)
                if stop < end or not first:
                    piece['part'] = True
                rows.append(piece)
                first = False
                o = stop
            cursor = end
        if cursor < rom.size:
            rows += self.gap(cursor, rom.size)

        self.row_addrs = {r['a'] for r in rows}
        for r in rows:
            bank = rom.addr(r['o']) >> 16
            self.rows.setdefault(bank, []).append(r)
            st = self.stats.setdefault(bank, {'c': 0, 'd': 0, 'b': 0, 'f': 0, 'u': 0, 'labels': 0})
            st[r['k']] += r['n']
            for p in r.get('pre', ()):
                if p[0] == 'l' and p[2]:
                    st['labels'] += 1
                    self.where[p[2]] = (self.page(bank), p[2])
                    self.addr_name.setdefault(r['a'], p[2])
                    if not p[1].startswith('.'):
                        self.tops.append((r['o'], p[2]))
        self.tops.sort()
        self.top_offs = [t[0] for t in self.tops]
        for m in self.annot.get('memory', []):
            self.where.setdefault(m[2], ('memory.html', m[2]))

        for r in rows:
            if r['k'] == 'c':
                self.check(r)
            refs = r.get('refs')
            if not refs or r.get('cont'):
                continue
            word = r['t'][:3].upper()
            if r['k'] == 'd':
                kind = 'ptr'
            elif word in cpu.CALLS:
                kind = 'call'
            elif word in cpu.BRANCHES or word in ('JMP', 'JML'):
                kind = 'jump'
            else:
                kind = 'use'
            for tok, (addr, full) in refs.items():
                key = full if full else addr
                self.xrefs.setdefault(key, []).append((r['o'], kind))

    def gap(self, start, end):
        """Rows for ROM the annotation says nothing about."""
        out, data = [], self.rom.data
        o = start
        while o < end:
            stop = min(end, (o // self.bank_size + 1) * self.bank_size)
            chunk = data[o:stop]
            i = 0
            while i < len(chunk):
                j = i
                while j < len(chunk) and chunk[j] == chunk[i]:
                    j += 1
                if j - i >= 8:
                    out.append({'o': o + i, 'a': self.rom.addr(o + i), 'n': j - i, 'k': 'f',
                                't': f'fill ${chunk[i]:02X} x {j - i}', 'c': '', 'pre': [], 'refs': {}})
                    i = j
                    continue
                j = min(len(chunk), i + 16)
                k = i + 1                              # stop before a long run starts
                while k < j:
                    m = k
                    while m < len(chunk) and chunk[m] == chunk[k] and m - k < 8:
                        m += 1
                    if m - k >= 8:
                        j = k
                        break
                    k += 1
                seg = chunk[i:j]
                out.append({'o': o + i, 'a': self.rom.addr(o + i), 'n': len(seg), 'k': 'u',
                            't': 'db ' + ','.join(f'${b:02X}' for b in seg), 'c': '',
                            'pre': [], 'refs': {}})
                i = j
            o = stop
        return out

    def check(self, r):
        op = self.rom.data[r['o']]
        mne, mode = cpu.OPCODES[op]
        ok = r['t'][:3].upper() == mne
        if mode in ('immm', 'immx'):
            ok = ok and r['n'] in (2, 3)
        else:
            ok = ok and r['n'] == 1 + cpu.OPERAND_BYTES[mode]
        if not ok:
            r['bad'] = True
            self.bad.append(r)

    def routine(self, off):
        i = bisect.bisect_right(self.top_offs, off) - 1
        return self.tops[i][1] if i >= 0 else None

    # -- html pieces -----------------------------------------------------
    def href(self, full, here):
        page, anchor = self.where[full]
        return f'{"" if page == here else page}#{anchor}'

    def addr_href(self, off, here):
        a = self.rom.addr(off)
        page = self.page(a >> 16)
        return f'{"" if page == here else page}#a{a:06X}'

    def linkify(self, r, here):
        """(html, visible length) of an item's text with its names linked."""
        text, refs = r['t'], r.get('refs') or {}
        out, pos = [], 0
        hwnames = []
        m = _MACRO.match(text)
        if m and m.group(1) in self.macros:
            out.append(f'%<a class="m" href="formats.html#{m.group(1)}">{m.group(1)}</a>')
            pos = m.end()
        anon = None
        if r['k'] == 'c':
            parts = text.split(None, 1)
            if len(parts) == 2 and re.fullmatch(r'\++|-+', parts[1]) and parts[1] in refs:
                anon = parts[1]
        if anon:
            addr = refs[anon][0]
            off = self.rom.offset(addr)
            link = self.addr_href(off, here) if off is not None else '#'
            return f'{esc(parts[0])} <a href="{link}">{anon}</a>', len(text), hwnames
        for m in _IDENT.finditer(text, pos):
            tok = m.group()
            if tok not in refs:
                continue
            addr, full = refs[tok]
            if not full or full not in self.where:
                continue
            out.append(esc(text[pos:m.start()]))
            out.append(f'<a href="{self.href(full, here)}">{esc(tok)}</a>')
            pos = m.end()
        tail = text[pos:]
        if r['k'] == 'c' and '#' not in text and '$' in tail:
            def reg(mm):
                info = hw.REGISTERS.get(int(mm.group(1), 16))
                if not info:
                    return mm.group(0)
                hwnames.append(info[0])
                return f'<span class="r" title="{esc(info[0])}: {esc(info[1])}">{mm.group(0)}</span>'
            out.append(_HWREG.sub(reg, esc(tail)))
        else:
            out.append(esc(tail))
        return ''.join(out), len(text), hwnames

    def comment_html(self, text, here, bank):
        """Escaped comment text with the ROM addresses it mentions linked."""
        out = esc(text)
        if '$' not in out:
            return out

        def long(m):
            a = int(m.group(1) + m.group(2), 16)
            if a in self.row_addrs:
                page = self.page(a >> 16)
                return f'<a href="{"" if page == here else page}#a{a:06X}">{m.group(0)}</a>'
            return m.group(0)

        def short(m):
            a = bank << 16 | int(m.group(1), 16)
            if a in self.addr_name:
                return f'<a href="#a{a:06X}">{m.group(0)}</a>'
            return m.group(0)
        out = _LONGADDR.sub(long, out)
        if bank is not None:
            out = _SHORTADDR.sub(short, out)
        return out

    def xref_lines(self, full, off, here, top):
        refs = self.xrefs.get(full)
        if not refs:
            return []
        me = self.routine(off)
        groups = {}
        for src, kind in refs:
            who = self.routine(src)
            if who == me and (not top or kind == 'jump'):
                continue                        # a routine's own branches and reads
            groups.setdefault(kind, []).append((src, who))
        lines = []
        words = {'call': 'called from', 'jump': 'jumped to from', 'ptr': 'pointed to by',
                 'use': 'used by'}
        for kind in ('call', 'jump', 'ptr', 'use'):
            lst = groups.get(kind)
            if not lst:
                continue
            seen, order = {}, []
            for src, who in sorted(lst):
                if who not in seen:
                    seen[who] = [src, 0]
                    order.append(who)
                seen[who][1] += 1
            shown = []
            for who in order[:8]:
                src, n = seen[who]
                name = who or fmt_addr(self.rom.addr(src))
                times = f' x{n}' if n > 1 else ''
                shown.append(f'<a href="{self.addr_href(src, here)}">{esc(name)}</a>{times}')
            more = f' (+{len(order) - 8} more)' if len(order) > 8 else ''
            lines.append(f'<span class="x">; {words[kind]}: {", ".join(shown)}{more}</span>')
        return lines

    def row_lines(self, r, here):
        out = []
        data = self.rom.data
        bank = r['a'] >> 16
        for p in r.get('pre', ()):
            if p[0] == 'b':
                out.append('')
            elif p[0] == 'c':
                text = p[1]
                other = ' o' if len(p) > 2 and p[2] else ''
                if text.startswith(';; ') and text.rstrip().endswith(';;;'):
                    out.append('')
                    out.append('')
                    out.append(f'<span class="h{other}">;{self.comment_html(text, here, bank)}</span>')
                else:
                    out.append(f'<span class="c{other}">;{self.comment_html(text, here, bank)}</span>')
            else:
                shown, full = p[1], p[2]
                if full is None:                       # anonymous + / -
                    out.append(f'<span class="s">{esc(shown)}</span>')
                    continue
                top = not shown.startswith('.')
                if top:
                    if not (out and out[-1].startswith('<span class="h')) and \
                            not any(q[0] == 'c' for q in r['pre'][:r['pre'].index(p)]):
                        out.append('')
                    out.append(f'<span id="{esc(full)}" class="l">{esc(shown)}</span>:')
                else:
                    out.append(f'  <span id="{esc(full)}" class="s">{esc(shown)}</span>:')
                out += [('' if top else '  ') + x for x in self.xref_lines(full, r['o'], here, top)]
        a, n, k = r['a'], r['n'], r['k']
        attrs = ''
        raw = data[r['o']:r['o'] + n]
        if k == 'b':
            attrs = f' data-n="{n}" data-h="{hashlib.sha1(raw).hexdigest()}"'
            field = '............'
        elif k == 'f':
            attrs = f' data-n="{n}" data-f="{raw[0]:02x}"'
            field = '............'
        else:
            field = ' '.join(f'{b:02X}' for b in raw[:4])
            if n > 4:
                attrs = f' data-b="{raw.hex()}"'
                field = field[:10] + '…'
        body, vis, hwnames = self.linkify(r, here)
        comment = r.get('c') or ''
        if k == 'b':
            what = f'{n:,} bytes of binary data, not listed'
            if r.get('part'):
                what += ' (continues from the previous bank)' if r.get('cont') else ' (continues in the next bank)'
            comment = f'{what}; {comment}' if comment else what
        if hwnames:
            comment = (f'{comment}  ' if comment else '') + ' '.join(f'{{{h}}}' for h in dict.fromkeys(hwnames))
        cls = {'b': ' class="b"', 'f': ' class="g"', 'u': ' class="g"'}.get(k, '')
        if r.get('bad'):
            cls = ' class="bad"'
        if cls:
            body = f'<span{cls}>{body}</span>'
        elif r.get('tier'):
            how = ('reached by following code that ran' if r['tier'] == 'flow'
                   else 'reached through a jump table entry that was never taken')
            body = f'<span class="t{1 if r["tier"] == "flow" else 2}" title="never ran in the trace: {how}">{body}</span>'
        line = f'<span id="a{a:06X}"{attrs}>{a:06X}</span>  {field:<12}  {body}'
        if comment:
            other = ' o' if r.get('cs') else ''
            line += ' ' * max(1, 44 - vis) + \
                f'<span class="c{other}">; {self.comment_html(comment, here, bank)}</span>'
        out.append(line)
        return out

    # -- pages -----------------------------------------------------------
    def head(self, title, nav):
        return (f'<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8"/>\n'
                f'<title>{esc(title)}</title>\n'
                f'<meta name="viewport" content="width=device-width, initial-scale=1"/>\n'
                f'<style>{CSS}</style>\n</head>\n<body>\n<nav>{nav}</nav>\n')

    def nav(self, bank=None):
        links = ['<a href="index.html">index</a>', '<a href="memory.html">memory map</a>',
                 '<a href="symbols.html">symbols</a>']
        if self.macros:
            links.append('<a href="formats.html">data formats</a>')
        if self.docs:
            links.append('<a href="index.html#notes">notes</a>')
        if bank is not None:
            banks = sorted(self.rows)
            i = banks.index(bank)
            if i > 0:
                links.append(f'<a href="{self.page(banks[i - 1])}">&larr; bank ${banks[i - 1]:02X}</a>')
            if i + 1 < len(banks):
                links.append(f'<a href="{self.page(banks[i + 1])}">bank ${banks[i + 1]:02X} &rarr;</a>')
        return ''.join(links)

    def bank_note(self, bank):
        return self.meta.get('banks', {}).get(f'{bank:02X}', '')

    def bank_page(self, bank):
        here = self.page(bank)
        st = self.stats[bank]
        note = self.bank_note(bank)
        parts = [self.head(f'{self.title} — bank ${bank:02X}', self.nav(bank)),
                 f'<h1>{esc(self.title)} — bank ${bank:02X}</h1>\n']
        desc = []
        if note:
            desc.append(esc(note) + '.')
        desc.append(f'{st["c"]:,} bytes of code, {st["d"]:,} of data'
                    + (f', {st["b"]:,} of binary blocks' if st['b'] else '')
                    + (f', {st["f"]:,} of fill' if st['f'] else '')
                    + (f', {st["u"]:,} not annotated' if st['u'] else '')
                    + f'; {st["labels"]:,} labels.')
        parts.append(f'<p class="preamble">{" ".join(desc)}</p>\n<pre>\n')
        lines = []
        for r in self.rows[bank]:
            lines += self.row_lines(r, here)
        while lines and lines[0] == '':
            lines.pop(0)
        kept, blanks = [], 0
        for line in lines:                      # never more than two blank lines
            blanks = blanks + 1 if line == '' else 0
            if blanks <= 2:
                kept.append(line)
        parts.append('\n'.join(kept))
        parts.append('\n</pre>\n</body>\n</html>\n')
        return ''.join(parts)

    def index_page(self):
        rom = self.rom
        d = rom.describe()
        v = self.meta.get('verified')
        tot = {k: sum(s[k] for s in self.stats.values()) for k in 'cdbfu'}
        labels = sum(s['labels'] for s in self.stats.values())
        p = [self.head(f'{self.title} — disassembly', self.nav()),
             f'<h1>{esc(self.title)} — disassembly</h1>\n<div class="preamble">\n']
        p.append(f'<p>{rom.size:,} bytes of ROM in {len(self.rows)} banks: '
                 f'{tot["c"]:,} bytes of 65816 code, {tot["d"]:,} of data tables, '
                 f'{tot["b"]:,} of binary blocks (graphics, sound, compressed data) that are '
                 f'named but not listed, {tot["f"]:,} of fill'
                 + (f', {tot["u"]:,} not annotated' if tot['u'] else '')
                 + f'. {labels:,} labels in ROM and {len(self.annot.get("memory", [])):,} '
                 f'named memory locations.</p>\n')
        if v:
            p.append(f'<p><b>Checked against the ROM.</b> The annotation was assembled and '
                     f'compared with the image byte for byte: {v["bytes_assembled"]:,} bytes of '
                     f'code and tables reproduce exactly, {v["bytes_differing"]:,} differ. '
                     f'Every listed byte below is read from the ROM itself.</p>\n')
        if self.bad:
            p.append(f'<p class="bad">{len(self.bad)} instructions disagree with the opcode in '
                     f'the ROM; they are marked in the listing.</p>\n')
        for note in self.meta.get('notes', []):
            p.append(f'<p>{note}</p>\n')
        p.append('<p>Generated by <a href="https://github.com/sadovsky/rob">rob</a>. '
                 '<b>Research project</b> about annotated assembly: how to recover and explain '
                 'the structure of old software. No ROM image is distributed, and no graphics, '
                 'audio or other game assets are extracted or reconstructed.</p>\n</div>\n')
        p.append('<pre>\n')
        p.append(f'Internal title  {esc(d["title"])}\n')
        p.append(f'Mapping         {d["mapping"]}, {d["speed"]}, {d["size"] // 1024} KB ROM, '
                 f'{d["sram_kb"]} KB save RAM\n')
        p.append(f'Checksum        ${d["checksum"]:04X} ({"matches" if d["checksum_ok"] else "does not match"} the image)\n')
        p.append(f'CRC32 / SHA-1   {d["crc32"]} / {d["sha1"]}\n\nVectors\n')
        for name, addr in rom.vectors().items():
            full = self.addr_name.get(addr)
            link = (f'<a href="{self.href(full, "index.html")}">{esc(full)}</a>' if full
                    else f'<a href="{self.page(addr >> 16)}#a{addr:06X}">{fmt_addr(addr)}</a>')
            p.append(f'  {name:<22}{fmt_addr(addr)}  {link}\n')
        p.append('</pre>\n<h2>Banks</h2>\n<table>\n<tr><th>bank</th><th>contents</th>'
                 '<th>code</th><th>data</th><th>binary</th><th>labels</th></tr>\n')
        for bank in sorted(self.rows):
            st = self.stats[bank]
            p.append(f'<tr><td><a href="{self.page(bank)}">${bank:02X}</a></td>'
                     f'<td>{esc(self.bank_note(bank))}</td><td class="n">{st["c"]:,}</td>'
                     f'<td class="n">{st["d"]:,}</td><td class="n">{st["b"]:,}</td>'
                     f'<td class="n">{st["labels"]:,}</td></tr>\n')
        p.append('</table>\n')
        if self.docs:
            p.append('<h2 id="notes">Notes and reference lists</h2>\n<table>\n')
            for d in self.docs:
                p.append(f'<tr><td><a href="{d["page"]}">{esc(d["title"])}</a></td>'
                         f'<td>{esc(d.get("note", ""))}</td></tr>\n')
            p.append('</table>\n')
        p.append('</body>\n</html>\n')
        return ''.join(p)

    def doc_page(self, d):
        """A text document shown as it is, with the ROM addresses in it linked."""
        with open(d['file'], encoding='utf-8', errors='replace') as f:
            text = f.read()
        bank = int(d['bank'], 16) if d.get('bank') else None
        here = d['page']
        p = [self.head(f'{self.title} — {d["title"]}', self.nav()),
             f'<h1>{esc(d["title"])}</h1>\n']
        if d.get('note') or d.get('credit'):
            p.append(f'<p class="preamble">{esc(d.get("note", ""))} {d.get("credit", "")}</p>\n')
        p.append('<pre class="o">\n')
        for line in text.split('\n'):
            if _PIXELROW.match(line):
                continue                        # drawings of graphics are left out
            html_line = self.comment_html(line.rstrip(), here, None)
            if bank is not None:
                def short(m, bank=bank):
                    a = bank << 16 | int(m.group(1), 16)
                    if a in self.addr_name:
                        return f'<a href="{self.page(bank)}#a{a:06X}">{m.group(0)}</a>'
                    return m.group(0)
                html_line = _SHORTADDR.sub(short, html_line)
            p.append(html_line + '\n')
        p.append('</pre>\n</body>\n</html>\n')
        return ''.join(p)

    def memory_page(self):
        here = 'memory.html'
        p = [self.head(f'{self.title} — memory map', self.nav()),
             f'<h1>{esc(self.title)} — memory map</h1>\n',
             '<p class="preamble">Named RAM, in the order the annotation defines it, with the '
             'routines that refer to each name. Names whose address has no bank are in the '
             'first 8 KB of work RAM, visible from every program bank. Blocks marked '
             '<b>struct</b> overlay the same addresses with a different meaning per object '
             'type.</p>\n<pre>\n']
        group = None
        for a, n, name, comment, pre, fgroup, is_struct, *rest in self.annot.get('memory', []):
            extra = rest[0] if rest and rest[0] else {}
            other = ' o' if extra.get('cs') else ''
            if fgroup != group:
                group = fgroup
                p.append(f'\n<span class="h">; ----- {esc(group)} -----</span>\n')
            for c in pre:
                p.append(f'<span class="c">;{esc(c)}</span>\n')
            refs = self.xrefs.get(name, [])
            who = []
            seen = set()
            for src, kind in sorted(refs):
                w = self.routine(src)
                if w in seen:
                    continue
                seen.add(w)
                if len(who) < 6:
                    who.append(f'<a href="{self.addr_href(src, here)}">{esc(w or "?")}</a>')
            more = f' +{len(seen) - 6}' if len(seen) > 6 else ''
            tail = ''
            if comment:
                tail += f'  <span class="c{other}">; {self.comment_html(comment, here, None)}</span>'
            if refs:
                tail += f'  <span class="x">[{len(refs)} refs: {", ".join(who)}{more}]</span>'
            for line in extra.get('post', ()):
                tail += f'\n                <span class="c{other}">; {self.comment_html(line, here, None)}</span>'
            if is_struct:
                p.append(f'\n<span id="{esc(name)}" class="l">struct {esc(name)}</span> at {fmt_addr(a)}{tail}\n')
            else:
                size = f'{n:>5}' if n else '     '
                p.append(f'{fmt_addr(a):<9}{size}  <span id="{esc(name)}" class="l">{esc(name)}</span>'
                         f'{" " * max(0, 44 - len(name))}{tail}\n')
        p.append('</pre>\n</body>\n</html>\n')
        return ''.join(p)

    def symbols_page(self):
        p = [self.head(f'{self.title} — symbols', self.nav()),
             f'<h1>{esc(self.title)} — symbols</h1>\n',
             f'<p class="preamble">{len(self.tops):,} top-level names in ROM, by name. '
             'Sub-labels are on the bank pages.</p>\n<pre>\n']
        for off, name in sorted(self.tops, key=lambda t: t[1].lower()):
            a = self.rom.addr(off)
            p.append(f'{fmt_addr(a)}  <a href="{self.href(name, "symbols.html")}">{esc(name)}</a>\n')
        p.append('</pre>\n</body>\n</html>\n')
        return ''.join(p)

    def formats_page(self):
        p = [self.head(f'{self.title} — data formats', self.nav()),
             f'<h1>{esc(self.title)} — data formats</h1>\n',
             '<p class="preamble">Structured data in the listing is written with these '
             'macros. Each definition shows the bytes a record is made of.</p>\n<pre>\n']
        for name, doc in self.annot.get('macros', []):
            p.append(f'\n<span id="{esc(name)}" class="l">{esc(name)}</span>\n')
            for line in doc:
                code, _, comment = line.partition(';')
                p.append(esc(code))
                if comment or ';' in line:
                    p.append(f'<span class="c">;{esc(comment)}</span>')
                p.append('\n')
        p.append('</pre>\n</body>\n</html>\n')
        return ''.join(p)

    def bank_json(self, bank):
        out = []
        data = self.rom.data
        for r in self.rows[bank]:
            row = {'a': f'{r["a"]:06X}', 'n': r['n'], 'k': r['k'], 't': r['t']}
            if r['k'] in ('c', 'd', 'u'):
                row['b'] = data[r['o']:r['o'] + r['n']].hex()
            if r.get('c'):
                row['c'] = r['c']
            if r.get('tier'):
                row['tier'] = r['tier']
            labels = [p[2] for p in r.get('pre', ()) if p[0] == 'l' and p[2]]
            if labels:
                row['l'] = labels
            notes = [p[1] for p in r.get('pre', ()) if p[0] == 'c']
            if notes:
                row['pre'] = notes
            if r.get('refs'):
                row['r'] = {k: f'{v[0]:06X}' for k, v in r['refs'].items()}
            out.append(row)
        return out

    def write(self, out_dir, json_dir=None):
        os.makedirs(out_dir, exist_ok=True)

        def put(name, text):
            with open(os.path.join(out_dir, name), 'w', encoding='utf-8') as f:
                f.write(text)
        put('index.html', self.index_page())
        put('memory.html', self.memory_page())
        put('symbols.html', self.symbols_page())
        if self.macros:
            put('formats.html', self.formats_page())
        for d in self.docs:
            put(d['page'], self.doc_page(d))
        for bank in sorted(self.rows):
            put(self.page(bank), self.bank_page(bank))
        if json_dir:
            os.makedirs(json_dir, exist_ok=True)
            for bank in sorted(self.rows):
                with open(os.path.join(json_dir, f'bank_{bank:02X}.json'), 'w', encoding='utf-8') as f:
                    json.dump(self.bank_json(bank), f, separators=(',', ':'))
            with open(os.path.join(json_dir, 'index.json'), 'w', encoding='utf-8') as f:
                json.dump({'title': self.title, 'rom': self.rom.describe(),
                           'banks': {f'{b:02X}': dict(self.stats[b], note=self.bank_note(b))
                                     for b in sorted(self.rows)},
                           'memory': [[f'{m[0]:06X}', m[1], m[2], m[3]]
                                      for m in self.annot.get('memory', [])]},
                          f, separators=(',', ':'))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('rom')
    ap.add_argument('--annot', help='annotation file (.json or .json.gz)')
    ap.add_argument('--cdl', action='append', default=[], metavar='FILE',
                    help="without --annot: an emulator's code/data log to start the analysis from")
    ap.add_argument('--trace', metavar='FILE',
                    help='without --annot: build the listing from an execution trace (lab.py explore, listing.py)')
    ap.add_argument('--labels', metavar='FILE', help='with --trace: names and comments (see listing.py)')
    ap.add_argument('--out', required=True, help='directory for the HTML pages')
    ap.add_argument('--json', help='directory for the listing as JSON, one file per bank')
    ap.add_argument('--title')
    ap.add_argument('--docs', metavar='JSON',
                    help='list of {"file", "title", "note", "bank", "credit"}: text documents '
                         'to publish beside the listing with their addresses linked; file '
                         'paths are relative to --docs-dir')
    ap.add_argument('--docs-dir', default='.')
    args = ap.parse_args()
    rom = rommod.load(args.rom)
    if args.annot:
        annot = load_annot(args.annot)
        rom.low = bool(annot.get('_meta', {}).get('low_mirror'))
    elif args.trace:
        try:
            from . import listing, trace
        except ImportError:
            import listing
            import trace
        labels = {}
        if args.labels and os.path.exists(args.labels):
            with open(args.labels, encoding='utf-8') as f:
                labels = json.load(f)
        annot = listing.Builder(rom, trace.Trace.load(args.trace), labels).annotation()
    else:
        try:
            from . import analyze
        except ImportError:
            import analyze
        seeds = ()
        if args.cdl:
            try:
                from . import cdl
            except ImportError:
                import cdl
            seeds = cdl.seeds(rom, cdl.load(args.cdl, len(rom.data)))
        annot = analyze.analyze(rom, seeds=seeds)
    docs = []
    if args.docs:
        with open(args.docs, encoding='utf-8') as f:
            docs = json.load(f)
        for d in docs:
            d['file'] = os.path.join(args.docs_dir, d['file'])
        docs = [d for d in docs if os.path.exists(d['file'])]
    lst = Listing(rom, annot, args.title, docs)
    lst.write(args.out, args.json)
    tot = {k: sum(s[k] for s in lst.stats.values()) for k in 'cdbfu'}
    print(f'{lst.title}: {len(lst.rows)} banks, code {tot["c"]:,}, data {tot["d"]:,}, '
          f'binary {tot["b"]:,}, fill {tot["f"]:,}, not annotated {tot["u"]:,}; '
          f'{len(lst.bad)} opcode disagreements')


if __name__ == '__main__':
    main()
