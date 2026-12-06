#!/usr/bin/env python3
"""share.py NESDIR OUT.json: find routines that appear in more than one game.

A routine is the first K instructions from a labelled, proven code address.
Two copies match when opcodes, immediates, branch offsets and hardware
registers are identical and their other addresses line up one-to-one."""
import sys, os, glob, json, hashlib, collections, re
sys.path.insert(0, '/home/sadovsky/code/rob')
import disasm

K, MIN_BYTES, MIN_OPS = 16, 28, 7
AUTO = re.compile(r'^(L|D|T|sub|loc|GG|Ram|Tbl|Ptr|J)[0-9a-f]{0,2}_', re.I)
nes, out = sys.argv[1:3]


def runs_of(doc):
    banks = doc['banks'] if 'banks' in doc else [{'bank': None, 'listing': doc['listing']}]
    for b in banks:
        run, nxt = [], None
        for it in b['listing']:
            a = int(it['addr'], 16)
            ok = it['kind'] == 'code' and it.get('origin') != 'heuristic'
            if ok and (nxt is None or a == nxt):
                run.append(it)
            else:
                if run:
                    yield b['bank'], run
                run = [it] if ok else []
            nxt = a + len(it['bytes']) // 2 if ok else None
        if run:
            yield b['bank'], run


def window(run, i):
    seen, parts, ops, size = {}, [], set(), 0
    for it in run[i:i + K]:
        raw = bytes.fromhex(it['bytes'])
        ent = disasm.OPCODES.get(raw[0]) if hasattr(disasm.OPCODES, 'get') else disasm.OPCODES[raw[0]]
        mode = ent[1] if ent else 'imp'
        ops.add(raw[0])
        size += len(raw)
        if mode in ('imm', 'rel', 'imp', 'acc') or len(raw) == 1:
            parts.append(raw)
            continue
        addr = raw[1] | (raw[2] << 8 if len(raw) > 2 else 0)
        if 0x2000 <= addr < 0x4020:
            parts.append(raw)
        else:
            parts.append(raw[:1] + bytes([0xff, seen.setdefault(addr, len(seen))]))
    if size < MIN_BYTES or len(ops) < MIN_OPS:
        return None
    return hashlib.blake2b(b'|'.join(parts), digest_size=8).hexdigest()


where = collections.defaultdict(dict)      # hash -> slug -> [bank, addr, label]
games = {}
for n, path in enumerate(sorted(glob.glob(f'{nes}/json/*.json'))):
    slug = os.path.basename(path)[:-5]
    try:
        doc = json.load(open(path))
    except Exception:
        continue
    if 'listing' not in doc and 'banks' not in doc:
        continue
    cnt = 0
    for bank, run in runs_of(doc):
        for i, it in enumerate(run):
            if not it.get('label') or i + K > len(run):
                continue
            h = window(run, i)
            if h and slug not in where[h]:
                where[h][slug] = [bank, it['addr'], it['label']]
                cnt += 1
    games[slug] = {'title': doc.get('title', slug), 'routines': cnt,
                   'mapper': (doc.get('rom') or {}).get('mapper')}
    if n % 50 == 0:
        print(n, slug, cnt, file=sys.stderr, flush=True)

shared = {h: v for h, v in where.items() if len(v) > 1}
json.dump({'games': games, 'shared': shared, 'distinct': len(where)}, open(out, 'w'))
print(len(games), 'games;', len(where), 'distinct routines;', len(shared), 'in more than one game')
