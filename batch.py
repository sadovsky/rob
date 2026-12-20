#!/usr/bin/env python3
"""Batch pipeline: build an annotated disassembly for every supported ROM in
a directory.

For each game (one dump per title — `[a1]`-style alternates, bad dumps and
hacks are skipped in favour of the `[!]` or plain dump) it:

  1. records an execution log by playing the ROM with scripted + random
     input on the built-in tracer (cdl.py);
  2. seeds labels from public data: Game Genie codes and raw RAM cheats
     from a libretro-database checkout (each code names the ROM byte or RAM
     variable it touches), plus anything in games/research.json (known RAM
     maps and links to existing disassemblies);
  3. disassembles with the log and writes games/<slug>/index.html.

Hand edits survive re-runs: labels.json entries are only ever added by the
pipeline (source "auto"); anything else in the file is left alone.

Usage:
    python3 batch.py "/path/to/roms" --cheats /path/to/libretro-database
    python3 batch.py "/path/to/roms" --only galaga --jobs 4
    python3 batch.py "/path/to/roms" --no-trace      # re-render only
"""

import argparse
import collections
import difflib
import hashlib
import html
import json
import multiprocessing
import os
import re
import sys
import time

import cdl
import banked
import disasm
import genie

OUT_DIR = 'games'            # overridden by --out
CHT_SUBDIR = os.path.join('cht', 'Nintendo - Nintendo Entertainment System')
GG_LETTERS = set(genie.ALPHABET)
EXPLORE_FRAMES = 24000


# ---------------------------------------------------------------------
# Collection: one dump per game
# ---------------------------------------------------------------------
def scan_collection(rom_dir):
    """Return [{file, path, mapper, prg, title, slug, dupes}], one per game."""
    groups = collections.defaultdict(list)
    for name in sorted(os.listdir(rom_dir)):
        if not name.lower().endswith('.nes'):
            continue
        path = os.path.join(rom_dir, name)
        with open(path, 'rb') as f:
            h = f.read(16)
        if h[:4] != b'NES\x1a':
            continue
        mapper = (h[6] >> 4) | (h[7] & 0xf0)
        if any(h[12:16]):
            mapper = h[6] >> 4
        if os.environ.get('ROB_HEADER_FIXES'):     # board corrections (see load_ines)
            with open(path, 'rb') as f:
                body = f.read()[16 + (512 if h[6] & 4 else 0):]
            fix = disasm.header_fix(body)
            if fix and 'mapper' in fix:
                mapper = fix['mapper']
        base = os.path.splitext(name)[0]
        tags = re.findall(r'\[([^\]]*)\]', base)
        title = re.sub(r'\s*\[[^\]]*\]', '', base).strip()
        key = re.sub(r'\s*\((U|PRG ?\d|REV ?\w|V\d[\d.]*)\)', '', title,
                     flags=re.I).strip()
        # [!] verified dump first, then untagged, then alternates/bad/hacks.
        rank = (0 if tags == ['!'] else 1 if not tags
                else 2 + sum(t[:1] in 'abhtopf' for t in tags))
        groups[key.lower()].append((rank, name, path, mapper, h[4], key))
    games = []
    for key in sorted(groups):
        entries = sorted(groups[key])
        _rank, name, path, mapper, prg16, title = entries[0]
        slug = re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-')
        games.append({'file': name, 'path': path, 'mapper': mapper,
                      'prg': prg16 * 16, 'title': title, 'slug': slug,
                      'dupes': [e[1] for e in entries[1:]]})
    return games


# ---------------------------------------------------------------------
# Cheat database -> labels
# ---------------------------------------------------------------------
def _norm_title(s):
    s = re.sub(r'\([^)]*\)|\[[^\]]*\]', ' ', s).lower()
    s = s.replace('&', ' and ')
    s = re.sub(r"[^a-z0-9 ]+", ' ', s.replace("'", ''))
    words = [_ROMAN.get(w, w) for w in s.split() if w not in ('the', 'a')]
    return ' '.join(words)


_ROMAN = {'ii': '2', 'iii': '3', 'iv': '4', 'vi': '6', 'vii': '7', 'viii': '8'}


def _numbers(key):
    return re.findall(r'\d+', key.replace(' ', ''))


def index_cheats(root):
    """normalised title -> [cht paths]."""
    index = collections.defaultdict(list)
    d = os.path.join(root, CHT_SUBDIR)
    if not os.path.isdir(d):
        return index
    for name in os.listdir(d):
        if name.endswith('.cht'):
            # "Galaga - Demons of Death (USA)" also answers to "galaga".
            stem = name[:-4]
            full = _norm_title(stem)
            index[full].append(os.path.join(d, name))
            short = _norm_title(stem.split(' - ')[0])
            if short != full:
                index[short].append(os.path.join(d, name))
    return index


def find_cheat_files(title, index):
    key = _norm_title(title)
    # ROM sets write "Addams Family, The"; the database "Addams Family, The" too,
    # but normalisation drops the article either way.
    if key in index:
        hits = index[key]
    else:
        close = difflib.get_close_matches(key, list(index), n=1, cutoff=0.9)
        # A near miss that differs in a number is another game of the
        # series ("... 2" against "..."), whose codes would land on
        # unrelated bytes here.
        if close and _numbers(close[0]) != _numbers(key):
            close = []
        hits = index[close[0]] if close else []
    # Prefer USA releases; other regions often have different code.
    usa = [p for p in hits if '(USA' in p or '(World' in p]
    return sorted(usa or hits)


def parse_cht(path):
    """[(description, code_string)]"""
    descs, codes = {}, {}
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.match(r'cheat(\d+)_(desc|code)\s*=\s*"(.*)"', line.strip())
            if m:
                # Some cheat files carry HTML entities ("1&amp;2", "&quot;").
                (descs if m.group(2) == 'desc' else codes)[int(m.group(1))] = \
                    html.unescape(m.group(3))
    return [(descs.get(i, ''), codes[i]) for i in sorted(codes)]


def _camel(text, limit=28):
    words = re.findall(r'[A-Za-z0-9]+', text)
    out = ''
    for w in words:
        if len(out) + len(w) > limit and out:
            break
        out += w[:1].upper() + w[1:]
    return out or 'Unnamed'


_QUANTITY = re.compile(
    r'^(?:p(?:layer)?\s*[12]\s*)?(?:infinite|unlimited|start (?:with|on)|'
    r'always have|never lose|max(?:imum)?|more|extra)\s+'
    r'(?:\d+\s+|lots of\s+|more\s+|extra\s+|less\s+|max\s+|a\s+)*'
    r'([a-z][a-z \-]{1,24}?)(?:\s+modifier)?(?:\s*[-(,].*)?$', re.I)
_MODIFIER = re.compile(r'^([a-z][a-z0-9 \-]{1,24}?)\s+modifier', re.I)


def variable_name(desc):
    """If a cheat description names a quantity ("Infinite lives", "Start
    with 6 lives", "Stage Modifier"), return a variable name for it."""
    m = _QUANTITY.match(desc.strip()) or _MODIFIER.match(desc.strip())
    if not m:
        return None
    words = [w for w in re.findall(r'[A-Za-z]+', m.group(1))
             if w.lower() not in ('of', 'the', 'for', 'both', 'players', 'player')]
    return ''.join(w[:1].upper() + w[1:].lower() for w in words[:3]) or None


def cheat_labels(game_title, prg, cheat_files, locate=None):
    """Turn cheat codes into {addr: (name, comment)} plus a summary.
    Game Genie codes name ROM bytes; raw `ADDR:VV` cheats name RAM.
    `locate(addr, compare)` -> [(label key, current byte)] says which ROM
    bytes a code can hit (bank-switched ROMs); the default is the single
    byte of a fixed PRG."""
    size = len(prg)
    base = 0x10000 - min(size, 0x8000)
    if locate is None:
        def locate(addr, compare):
            a = base + ((addr - 0x8000) % size)
            old = prg[a - base]
            return [(a, old)] if compare is None or compare == old else []
    rom_sites = collections.OrderedDict()     # addr -> [(code, desc, old, new)]
    ram_sites = collections.OrderedDict()     # addr -> [(desc, value)]
    used, mismatched = 0, 0
    for path in cheat_files:
        for desc, code_str in parse_cht(path):
            for part in code_str.split('+'):
                part = part.strip().upper()
                m = re.fullmatch(r'([0-9A-F]{4}):([0-9A-F]{2})', part)
                if m:
                    addr = int(m.group(1), 16)
                    if addr < 0x800:
                        entry = (desc, int(m.group(2), 16))
                        if entry not in ram_sites.setdefault(addr, []):
                            ram_sites[addr].append(entry)
                    continue
                if len(part) not in (6, 8) or not set(part) <= GG_LETTERS:
                    continue
                addr, value, compare = genie.decode(part)
                hits = locate(addr, compare)
                if not hits:
                    mismatched += 1        # another revision, or ambiguous
                    continue
                used += 1
                for key, old in hits:
                    entry = (part, desc, old, value)
                    if entry not in rom_sites.setdefault(key, []):
                        rom_sites[key].append(entry)
    labels = {}
    names = set()

    def unique(name):
        n, i = name, 2
        while n in names:
            n = f'{name}_{i}'
            i += 1
        names.add(n)
        return n
    for addr, entries in rom_sites.items():
        name = unique('GG_' + _camel(entries[0][1] or entries[0][0]))
        bits = [f'{code} "{desc}" (${old:02x} -> ${new:02x})'
                for code, desc, old, new in entries]
        labels[addr] = (name, 'Game Genie: ' + '; '.join(bits))
    for addr, entries in ram_sites.items():
        name = unique(variable_name(entries[0][0])
                      or 'Ram_' + _camel(entries[0][0]))
        bits = [f'"{desc}" holds it at ${val:02x}' for desc, val in entries]
        labels[addr] = (name, 'RAM cheat: ' + '; '.join(bits))
    return labels, rom_sites, names, {
        'gg_sites': len(rom_sites), 'gg_codes': used,
        'gg_mismatched': mismatched, 'ram_cheats': len(ram_sites)}


def infer_from_genie(dis, rom_sites, labels, names):
    """A Game Genie code that gives infinite or extra <something> patches
    the instruction that changes or initialises that variable. Follow the
    patched instruction to the RAM address and name it."""
    found = 0
    for addr, entries in rom_sites.items():
        want = next((variable_name(d) for _c, d, _o, _n in entries
                     if variable_name(d)), None)
        if not want:
            continue
        pc = addr
        while pc > addr - 3 and not dis.is_code[pc - 0x8000]:
            pc -= 1
        if not dis.is_code[pc - 0x8000]:
            continue
        mnemonic, mode, length = dis.insn(pc)
        if addr >= pc + length:
            continue
        var, how = None, ''
        if mode in ('zp', 'abs', 'zpx', 'abx', 'zpy', 'aby') and \
                mnemonic in ('dec', 'inc', 'sta', 'stx', 'sty', 'sbc', 'adc',
                             'lda', 'ldx', 'ldy', 'cmp'):
            var = dis.operand(pc, mode)
            how = f'patches the `{mnemonic}` at ${pc:04x} that touches it'
        elif mode == 'imm':
            nxt = pc + length
            for _ in range(3):
                info = dis.insn(nxt) if dis.is_code[nxt - 0x8000] else None
                if info is None:
                    break
                if info[0] in ('sta', 'stx', 'sty') and info[1] in ('zp', 'abs'):
                    var = dis.operand(nxt, info[1])
                    how = (f'patches the immediate at ${addr:04x} that is '
                           f'stored here at ${nxt:04x}')
                    break
                if info[0] not in ('lda', 'ldx', 'ldy', 'clc', 'sec', 'tax', 'tay'):
                    break
                nxt += info[2]
        if var is None or var >= 0x800 or var in labels:
            continue
        name, i = want, 2
        while name in names:
            name, i = f'{want}_{i}', i + 1
        names.add(name)
        code, desc = entries[0][0], entries[0][1]
        labels[var] = (name, f'inferred: Game Genie {code} "{desc}" {how}')
        found += 1
    return found


def observed_labels(log, labels, names):
    """Name RAM the tracer identified by behaviour (see cdl.RamObserver)."""
    found = 0
    for key, fact in sorted((log.ram if log else {}).items()):
        addr = int(key, 16)
        if addr in labels:
            continue
        if fact['kind'] == 'joypad':
            base = 'Joypad_Held'
            bits = ('A=$80 B=$40 Select=$20 Start=$10 Up=$08 Down=$04 '
                    'Left=$02 Right=$01' if fact['order'] == 'msb' else
                    'A=$01 B=$02 Select=$04 Start=$08 Up=$10 Down=$20 '
                    'Left=$40 Right=$80')
            comment = (f'observed: mirrors controller 1 ({bits}); matched the '
                       f'input on {fact["hits"]} sampled frames')
        else:
            base = 'FrameCounter'
            comment = (f'observed: incremented once per frame on '
                       f'{fact["hits"]} frames')
        name, i = base, 2
        while name in names:
            name, i = f'{base}_{i}', i + 1
        names.add(name)
        labels[addr] = (name, comment)
        found += 1
    return found


# ---------------------------------------------------------------------
# labels.json handling
# ---------------------------------------------------------------------
def _sig(val):
    return hashlib.md5(json.dumps(val, ensure_ascii=False).encode()).hexdigest()[:8]


def _unfmt(key, auto_labels, fmt):
    for addr in auto_labels:
        if fmt(addr) == key:
            return addr
    return None


def merge_labels(path, auto_labels, meta, fmt=None):
    """Write labels.json: pipeline-generated entries are refreshed, anything
    a person added or renamed is preserved. `fmt` turns a label key into
    its spelling in the file (default "$addr")."""
    fmt = fmt or (lambda addr: f'${addr:04x}')
    existing = {}
    if os.path.exists(path):
        with open(path) as f:
            existing = json.load(f)
    old_auto = set(existing.get('_auto', []))
    sigs = existing.get('_auto_sig', {})
    # An auto entry someone edited is curated now: keep it. Files written
    # before signatures were kept fall back to the value: anything that is
    # not what the pipeline would write now is kept.
    for key in list(old_auto):
        if key not in existing:
            continue
        if key in sigs:
            edited = sigs[key] != _sig(existing[key])
        else:
            new = auto_labels.get(_unfmt(key, auto_labels, fmt))
            name = (list(existing[key]) or [''])[0]
            edited = (not name.startswith('GG_')) if new is None \
                else list(new) != list(existing[key])
        if edited:
            old_auto.discard(key)
    dropped = set(existing.get('_drop', []))   # auto entries an annotator rejected
    doc = {'_meta': dict(existing.get('_meta', {}), **meta)}
    if dropped:
        doc['_drop'] = sorted(dropped)
    if existing.get('_matched'):           # names propagate.py carried over
        doc['_matched'] = existing['_matched']
    auto_keys = []
    for addr in sorted(auto_labels):
        key = fmt(addr)
        if key in dropped or (key in existing and key not in old_auto):
            continue                       # a curated entry (or removal) wins
        doc[key] = list(auto_labels[addr])
        auto_keys.append(key)
    for key, val in existing.items():
        if key.startswith('_') or key in doc or key in old_auto:
            continue
        doc[key] = val
    doc['_auto'] = auto_keys
    doc['_auto_sig'] = {k: _sig(doc[k]) for k in auto_keys}
    with open(path, 'w') as f:
        f.write('{\n')
        items = list(doc.items())
        for n, (k, v) in enumerate(items):
            comma = ',' if n < len(items) - 1 else ''
            f.write(f'  {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}{comma}\n')
        f.write('}\n')


# ---------------------------------------------------------------------
# One game
# ---------------------------------------------------------------------
def board_ok(mapper, prg_kb):
    """Can the pipeline handle this board? (mapper number, PRG size in KB)"""
    if prg_kb in (16, 32):
        return mapper in disasm.FIXED_BOARDS
    return mapper in cdl.BANKED_MAPPERS and prg_kb > 32 and prg_kb % 16 == 0


def paths(slug):
    return {k: os.path.join(OUT_DIR, 'NES', k, slug + ext)
            for k, ext in (('html', '.html'), ('json', '.json'),
                           ('labels', '.json'), ('traces', '.cdl.json'))}


def process(job):
    game, opts = job
    t0 = time.time()
    P = paths(game['slug'])
    result = {'slug': game['slug'], 'title': game['title'],
              'file': game['file'], 'mapper': game['mapper'],
              'prg_kb': game['prg']}
    try:
        rom = disasm.load_ines(game['path'])
        is_banked = banked.supported(rom)
        if not is_banked and not disasm.supported(rom):
            result['error'] = 'unsupported board'
            return result
        prg32 = rom['prg'] if is_banked else \
            rom['prg'] * (0x8000 // len(rom['prg']))

        # 1. execution log (a supplied one, e.g. hand-scripted runs, wins)
        md5 = hashlib.md5(rom['prg']).hexdigest()
        log = None
        for candidate in (game.get('cdl'), P['traces']):
            if candidate and os.path.exists(candidate):
                log = cdl.CDL.load(candidate, prg32)
                if log.rom_md5 == md5:
                    break
                log = None
        fresh = opts.get('retrace') and log is not None
        if (log is None or not log.ram or fresh) and not opts['no_trace']:
            if fresh:
                for r in log.runs:
                    if r.get('name', '').startswith('explore') and 'from' not in r.get('name', ''):
                        r.pop('faults', None)
            if log is None:
                log = cdl.CDL(prg32, banked=is_banked)
                log.rom_md5 = md5
            t, obs = cdl.explore(rom, opts['frames'])
            log.absorb(t)
            log.ram.update(obs.facts())
            run = {'name': 'explore-1', 'frames': t.frames, 'genie': []}
            if t.error:
                run['faults'] = [t.error]
            log.runs.append(run)
        if log is not None:
            log.save(P['traces'])
            result['trace_faults'] = [f for r in log.runs
                                      for f in r.get('faults', [])]

        # 2. disassemble
        an = dis = locate = None
        if is_banked:
            an = banked.Analysis(rom, log, slots=banked.bank_slots(
                game.get('labels') or P['labels']))
            prg = rom['prg']

            used = None

            def locate(addr, compare):
                nonlocal used
                offs = an.candidates(addr)
                if compare is not None:
                    offs = [o for o in offs if prg[o] == compare]
                if len(offs) > 1:
                    # Prefer the banks where the byte is code or was seen
                    # read: the same byte in another bank is usually data
                    # the code never patched by the cheat touches.
                    if used is None:
                        used = bytearray(len(prg))
                        for v in an.views:
                            for sl in range(4):
                                if v.home[sl]:
                                    o = v.units[sl] << 13
                                    used[o:o + 0x2000] = v.dis.is_op_byte[sl << 13:(sl + 1) << 13]
                        if log is not None:
                            for i, d in enumerate(log.data):
                                if d:
                                    used[i] = 1
                    live = [o for o in offs if used[o]]
                    if live:
                        offs = live
                # Without a compare byte (or with the same byte in several
                # banks) there is no telling which bank a code is meant for.
                return [(0x10000 + o, prg[o]) for o in offs] if len(offs) <= 2 \
                    and (compare is not None or len(offs) == 1) else []
        else:
            dis = disasm.Disassembler(rom['prg'], cdl=log)
            dis.disassemble()

        # 3. labels from public data and from observation
        cheat_files = find_cheat_files(game['title'], opts['cheat_index'])
        auto, rom_sites, names, cheat_stats = cheat_labels(
            game['title'], rom['prg'], cheat_files, locate)
        research = opts['research'].get(game['file'], {})
        mapped = 0
        for entry in research.get('ram', []):
            try:
                addr = int(str(entry['addr']), 16)
            except (KeyError, ValueError):
                continue
            if addr < 0x800 and entry.get('name'):
                name = re.sub(r'[^A-Za-z0-9_]', '', entry['name']) or f'Ram_{addr:04x}'
                while name in names:
                    name += '_'
                names.add(name)
                auto[addr] = (name, entry.get('desc', ''))   # a map beats a cheat
                mapped += 1
        if is_banked:
            inferred = 0
            for key, entries in rom_sites.items():
                v, addr = an.home_addr(key - 0x10000)
                inferred += infer_from_genie(v.dis, {addr: entries}, auto, names)
        else:
            inferred = infer_from_genie(dis, rom_sites, auto, names)
        observed = observed_labels(log, auto, names)
        notes = []
        if research.get('disassemblies'):
            links = '; '.join(
                f'<a href="{html.escape(d["url"])}">{html.escape(d.get("title") or d["url"])}</a>'
                + (f' — {html.escape(d["note"])}' if d.get('note') else '')
                for d in research['disassemblies'])
            notes.append('<b>Other disassemblies of this game:</b> ' + links)
        if research.get('maps'):
            links = '; '.join(
                f'<a href="{html.escape(m["url"])}">{html.escape(m.get("title") or m["url"])}</a>'
                for m in research['maps'])
            notes.append('<b>RAM / ROM maps:</b> ' + links
                         + (f' ({mapped} RAM names taken from these)' if mapped else ''))
        if cheat_stats['gg_sites'] or cheat_stats['ram_cheats']:
            notes.append(
                f'<code>GG_</code> labels ({cheat_stats["gg_sites"]} ROM bytes) '
                f'mark what each Game Genie code patches, and '
                f'{cheat_stats["ram_cheats"]} RAM addresses are named after '
                f'the raw cheats that pin them; both come from '
                f'<a href="https://github.com/libretro/libretro-database">'
                f'libretro-database</a>. Names are derived from cheat '
                f'descriptions and are a starting point, not verified meanings.')
        if inferred or observed:
            notes.append(
                f'{inferred} RAM names were inferred by following a Game Genie '
                f'patch to the variable it protects, and {observed} by watching '
                f'RAM during emulation (controller mirror, frame counter). '
                f'Each such label says how it was derived.')
        annotated = False
        if os.path.exists(P['labels']):
            with open(P['labels']) as f:
                annotated = bool(json.load(f).get('_meta', {}).get('annotation'))
        notes.append('Generated by <a href="https://github.com/sadovsky/rob">rob</a>. '
                     + ('The names were then worked out by an LLM running '
                        'experiments in the emulator (see below); no human '
                        'has reviewed this listing.' if annotated else
                        'No human has reviewed this listing.')
                     if not game.get('labels') else
                     'Generated by <a href="https://github.com/sadovsky/rob">rob</a> '
                     'from curated labels.')
        meta = {'title': game['title'], 'notes': notes}
        if game.get('labels'):                 # curated labels: copy, then add
            with open(game['labels']) as f:
                curated = json.load(f)
            if not os.path.exists(P['labels']):
                with open(P['labels'], 'w') as f:
                    json.dump(curated, f)
            meta = dict(curated.get('_meta', {}))
            meta.setdefault('title', game['title'])
            meta['notes'] = list(meta.get('notes', [])) + notes[-1:]
        merge_labels(P['labels'], auto, meta,
                     (lambda k: banked.format_key(an, k)) if is_banked else None)

        # 4. render
        if is_banked:
            user_labels = banked.load_labels(P['labels'], an)
            book = banked.Book(rom, an, user_labels,
                               meta=disasm.load_meta(P['labels']),
                               title=meta['title'])
            book.write(P['html'])
            book.write_json(P['json'])
            s = an.stats()
            n_warn = s['warnings']
            result['banks'] = an.n8 // an.native
        else:
            user_labels = disasm.load_user_labels(P['labels'])
            disasm.render(rom, dis, P['html'], user_labels=user_labels,
                          meta=disasm.load_meta(P['labels']), title=meta['title'],
                          json_path=P['json'])
            s = dis.stats()
            n_warn = len(dis.warnings)
        result.update(cheat_stats)
        result.update({
            'code_bytes': s['code_bytes'], 'by_origin': s['by_origin'],
            'executed_bytes': s['executed_bytes'], 'tables': s['tables'],
            'labels': len(user_labels), 'inferred': inferred,
            'observed': observed, 'mapped': mapped,
            'frames': sum(r['frames'] for r in log.runs) if log else 0,
            'warnings': n_warn,
            'research': {k: len(research.get(k, []))
                         for k in ('disassemblies', 'maps')},
            'cheat_files': [os.path.basename(p) for p in cheat_files],
        })
    except Exception as e:                     # one bad ROM must not stop the batch
        import traceback
        result['error'] = f'{type(e).__name__}: {e}'
        result['trace'] = traceback.format_exc()[-600:]
    result['seconds'] = round(time.time() - t0, 1)
    return result


# ---------------------------------------------------------------------
# Index page
# ---------------------------------------------------------------------
INDEX_CSS = """
body { font-family: system-ui, sans-serif; margin: 2em; color: #222; background: #fafafa; }
table { border-collapse: collapse; font-size: 14px; }
th, td { padding: .3em .7em; border-bottom: 1px solid #ddd; text-align: right; }
th { position: sticky; top: 0; background: #f0f0f0; }
td:first-child, th:first-child { text-align: left; }
a { color: #1a4fb0; text-decoration: none; } a:hover { text-decoration: underline; }
.bar { display: inline-block; height: .7em; background: #0a6e0a; vertical-align: middle; }
.dim { color: #999; } .err { color: #b00020; text-align: left; }
p { max-width: 60em; }
"""


def write_index(results, skipped, path):
    ok = [r for r in results if 'error' not in r]
    rows = []
    for r in sorted(results, key=lambda r: r['title'].lower()):
        if 'error' in r:
            rows.append(f'<tr><td>{html.escape(r["title"])}</td>'
                        f'<td colspan="9" class="err">{html.escape(r["error"])}</td></tr>')
            continue
        size = r['prg_kb'] * 1024
        pct = 100 * r['code_bytes'] / size
        ex = 100 * r['executed_bytes'] / max(1, r['code_bytes'])
        guess = r['by_origin'].get('guess', 0)
        res = r['research']
        ext = ' '.join(f'{res[k]} {k[:5]}' for k in ('disassemblies', 'maps')
                       if res[k]) or '<span class="dim">–</span>'
        fault = ' ⚠' if r.get('trace_faults') else ''
        over = (f' <a href="overview/{r["slug"]}.html">how it runs</a>'
                if os.path.exists(os.path.join(os.path.dirname(path), 'overview', r['slug'] + '.html')) else '')
        rows.append(
            f'<tr><td><a href="html/{r["slug"]}.html">{html.escape(r["title"])}</a> '
            f'<a class="dim" href="json/{r["slug"]}.json">json</a>{over}</td>'
            f'<td>{r["mapper"]}</td><td>{r["prg_kb"]}K</td>'
            f'<td>{r["code_bytes"]:,} <span class="dim">({pct:.0f}%)</span></td>'
            f'<td><span class="bar" style="width:{ex * 0.6:.0f}px"></span> {ex:.0f}%{fault}</td>'
            f'<td>{guess:,}</td><td>{r["tables"]}</td>'
            f'<td>{r["gg_sites"]}</td><td>{r["labels"]}</td><td>{ext}</td></tr>')
    # Other library-wide pages in overview/ (any page that is not a game's),
    # linked by their own <title>.
    fixed = {'meta', 'shared-routines', 'tas'}
    slugs = {r.get('slug') for r in results}
    odir = os.path.join(os.path.dirname(path), 'overview')
    studies = []
    for name in sorted(os.listdir(odir)) if os.path.isdir(odir) else []:
        stem = name[:-5]
        if not name.endswith('.html') or stem in slugs or stem in fixed:
            continue
        m = re.search(r'<title>([^<]*)', open(os.path.join(odir, name), errors='replace').read())
        studies.append(f'<a href="overview/{name}">{m.group(1) if m else stem}</a>')
    studies_txt = (f'<p>Studies across the library: {", ".join(studies)}.</p>'
                   if studies else '')
    by_mapper = collections.Counter(g['mapper'] for g in skipped)
    skipped_txt = ', '.join(f'mapper {m}: {n}' for m, n in by_mapper.most_common())
    with open(path, 'w') as f:
        f.write(f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/>'
                f'<title>rob — annotated NES disassemblies</title>'
                f'<style>{INDEX_CSS}</style></head><body>'
                f'<h1>Annotated NES disassemblies</h1>'
                f'<p><b>Research project.</b> {html.escape(disasm.NOTICE)}</p>'
                f'<p>{len(ok)} games disassembled. Each was played on the built-in '
                f'tracer (scripted and random input) to prove which bytes are code, '
                f'then labelled from public cheat data. '
                f'<b>Executed</b> is the share of decoded code the tracer actually '
                f'ran; a low figure usually means random input never got past the '
                f'title screen. ⚠ marks a run the tracer could not finish.</p>'
                f'<p>Across the library: <a href="overview/meta.html">what the disassemblies show</a>, '
                f'<a href="overview/shared-routines.html">which games share code</a>, '
                f'<a href="overview/tas.html">what the code offers a tool-assisted run</a>. '
                f'Games annotated in depth have a "how it runs" page.</p>'
                f'{studies_txt}'
                f'<p class="dim">Not yet supported (bank-switched boards): '
                f'{len(skipped)} games — {skipped_txt}.</p>'
                f'<table><tr><th>Game</th><th>Mapper</th><th>PRG</th><th>Code</th>'
                f'<th>Executed</th><th>Guessed bytes</th><th>Pointer tables</th>'
                f'<th>Game Genie sites</th><th>Labels</th><th>External</th></tr>'
                + '\n'.join(rows) + '</table></body></html>\n')


def main():
    global OUT_DIR
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('rom_dir')
    ap.add_argument('--cheats', help='path to a libretro-database checkout')
    ap.add_argument('--only', help='only games whose title contains this text; '
                    '@FILE: only the titles listed in FILE, one per line')
    ap.add_argument('--jobs', type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument('--no-trace', action='store_true',
                    help='do not record new execution logs (reuse existing)')
    ap.add_argument('--retrace', action='store_true',
                    help='run a new exploration even when a log exists and merge it '
                         'in (faults reported by earlier explorations are dropped)')
    ap.add_argument('--out', default=OUT_DIR,
                    help='output root; files go in <out>/NES/{html,json,labels,traces}')
    ap.add_argument('--frames', type=int, default=EXPLORE_FRAMES,
                    help='frames of coverage-guided play per game')
    ap.add_argument('--extra', action='append', default=[],
                    metavar='ROM[,LABELS[,CDL]]',
                    help='also process this ROM, optionally with curated '
                         'labels and an existing execution log')
    ap.add_argument('--region', choices=cdl.REGIONS, type=str.lower,
                    help='TV system timing for every game (default: $ROB_REGION, '
                         'else each ROM header, else ntsc)')
    args = ap.parse_args()
    OUT_DIR = args.out
    if args.region:
        os.environ['ROB_REGION'] = args.region      # seen by the worker processes too

    # Cheat devices are not games (and their menus never leave a wait loop).
    games = [g for g in scan_collection(args.rom_dir)
             if not g['title'].lower().startswith('pro action replay')]
    todo = [g for g in games if board_ok(g['mapper'], g['prg'])]
    skipped = [g for g in games if g not in todo]
    listed = None
    if args.only and args.only.startswith('@'):
        with open(args.only[1:]) as f:
            listed = {line.strip() for line in f if line.strip()}
        missing = listed - {g['title'] for g in todo}
        if missing:
            print(f'not found or unsupported: {sorted(missing)}', file=sys.stderr)
        todo = [g for g in todo if g['title'] in listed]
    elif args.only:
        todo = [g for g in todo if args.only.lower() in g['title'].lower()]
    for spec in args.extra:
        parts = spec.split(',')
        rom = disasm.load_ines(parts[0])
        meta = disasm.load_meta(parts[1]) if len(parts) > 1 else {}
        title = meta.get('title') or os.path.splitext(os.path.basename(parts[0]))[0]
        if args.only and (title not in listed if listed is not None
                          else args.only.lower() not in title.lower()):
            continue
        todo.append({'file': os.path.basename(parts[0]), 'path': parts[0],
                     'mapper': rom['mapper'], 'prg': len(rom['prg']) // 1024,
                     'title': title, 'dupes': [],
                     'slug': re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-'),
                     'labels': parts[1] if len(parts) > 1 else None,
                     'cdl': parts[2] if len(parts) > 2 else None})
    slugs = collections.Counter(g['slug'] for g in todo)
    for g in todo:                          # keep output dirs distinct
        if slugs[g['slug']] > 1:
            g['slug'] += '-' + hashlib.md5(g['file'].encode()).hexdigest()[:4]
    research = {}
    rpath = os.path.join('games', 'research.json')
    if os.path.exists(rpath):
        with open(rpath) as f:
            research = json.load(f)
    opts = {'no_trace': args.no_trace, 'retrace': args.retrace, 'research': research,
            'frames': args.frames,
            'cheat_index': index_cheats(args.cheats) if args.cheats else {}}
    for sub in ('html', 'json', 'labels', 'traces'):
        os.makedirs(os.path.join(OUT_DIR, 'NES', sub), exist_ok=True)
    print(f'{len(games)} unique games; {len(todo)} to process, '
          f'{len(skipped)} on unsupported boards', file=sys.stderr)

    results = []
    with multiprocessing.Pool(args.jobs) as pool:
        for r in pool.imap_unordered(process, [(g, opts) for g in todo]):
            results.append(r)
            status = r.get('error') or (
                f'{r["code_bytes"]} code bytes, {r["labels"]} labels '
                f'({r["gg_sites"]} GG, {r["inferred"]} inferred, '
                f'{r["observed"]} observed), {r["frames"]} frames')
            print(f'[{len(results)}/{len(todo)}] {r["title"]}: {status} '
                  f'({r["seconds"]}s)', file=sys.stderr, flush=True)
    for r in results:
        if 'error' in r:
            print(f'FAILED {r["title"]}: {r["error"]}\n{r.get("trace", "")}',
                  file=sys.stderr)
    nes = os.path.join(OUT_DIR, 'NES')
    rpath = os.path.join(nes, 'results.json')
    if args.only:
        # A partial run: replace just these games' rows in the full results.
        if not os.path.exists(rpath):
            return
        with open(rpath) as f:
            old = json.load(f)
        done = {r['slug']: r for r in results if 'error' not in r}
        results = [done.pop(r['slug'], r) for r in old] + list(done.values())
    with open(rpath, 'w') as f:
        json.dump(sorted(results, key=lambda r: r['slug']), f, indent=1)
    write_index(results, skipped, os.path.join(nes, 'index.html'))
    print(f'wrote {nes}/index.html', file=sys.stderr)


if __name__ == '__main__':
    main()
