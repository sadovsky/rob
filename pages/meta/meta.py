#!/usr/bin/env python3
"""meta.py NESDIR OUT.json: one pass over every listing and execution log,
collecting the per-game facts the library-wide analysis page is built from."""
import sys, os, glob, json, collections

nes, out = sys.argv[1:3]
HW = {0x2000: 'PPUCTRL', 0x2001: 'PPUMASK', 0x2002: 'PPUSTATUS', 0x2003: 'OAMADDR', 0x2004: 'OAMDATA',
      0x2005: 'PPUSCROLL', 0x2006: 'PPUADDR', 0x2007: 'PPUDATA', 0x4014: 'OAMDMA', 0x4015: 'SND_CHN',
      0x4016: 'JOY1', 0x4017: 'JOY2', 0x4010: 'DMC_FREQ', 0x4011: 'DMC_RAW', 0x4012: 'DMC_START',
      0x4013: 'DMC_LEN'}
games = {}
ops_all = collections.Counter()
for n, path in enumerate(sorted(glob.glob(f'{nes}/json/*.json'))):
    slug = os.path.basename(path)[:-5]
    try:
        doc = json.load(open(path))
    except Exception:
        continue
    if 'listing' not in doc and 'banks' not in doc:
        continue
    banks = doc['banks'] if 'banks' in doc else [{'listing': doc['listing']}]
    ops = collections.Counter()
    hw = collections.Counter()
    selfjmp = jsr = rts = plapla = wait2002 = jmpind = 0
    targets = set()
    lens = collections.Counter()
    prev = None
    for b in banks:
        for it in b['listing']:
            if it['kind'] != 'code' or it.get('origin') != 'proven':
                prev = None
                continue
            op = it['op']
            ops[op] += 1
            lens[len(it['bytes']) // 2] += 1
            ref = int(it['ref'], 16) if it.get('ref') else None
            if ref is not None and 0x2000 <= ref < 0x4018:
                hw[(HW.get(ref) or (f'APU' if ref >= 0x4000 else 'PPU?'), 'r' if op in
                    ('lda', 'ldx', 'ldy', 'bit', 'cmp', 'and', 'ora', 'eor', 'adc') else 'w')] += 1
            if op == 'jmp':
                if it['bytes'].startswith('6c'):
                    jmpind += 1
                elif ref is not None and f'{ref:04x}' == it['addr']:
                    selfjmp += 1
            elif op == 'jsr':
                jsr += 1
                targets.add(ref)
            elif op == 'rts':
                rts += 1
            elif op == 'pla' and prev == 'pla':
                plapla += 1
            elif op in ('bpl', 'bmi', 'bvc', 'bvs') and prev == 'bit2002':
                wait2002 += 1
            prev = 'bit2002' if (op in ('bit', 'lda') and ref == 0x2002) else op
    ops_all.update(ops)
    kinds = collections.Counter()
    sites = collections.defaultdict(set)
    tpath = f'{nes}/traces/{slug}.cdl.json'
    if os.path.exists(tpath):
        try:
            tr = json.load(open(tpath))
            for tgt, srcs in tr.get('indirect', {}).items():
                for s in srcs:
                    k, _, src = s.partition(':')
                    kinds[k] += 1
                    sites[k].add(src)
        except Exception:
            pass
    ram = (doc.get('trace') or {}).get('ram') or {}
    st = doc['stats']
    games[slug] = {
        'title': doc['title'], 'mapper': doc['rom'].get('mapper'), 'prg': doc['rom']['prg_bytes'],
        'code': st['code_bytes'], 'proven': st['by_origin'].get('proven', 0), 'guess': st['by_origin'].get('guess', 0),
        'executed': st.get('executed_bytes', 0), 'data_read': st.get('data_read_bytes', 0),
        'tables': st.get('tables', 0), 'instr': sum(ops.values()),
        'frames': sum(r.get('frames', 0) for r in (doc.get('trace') or {}).get('runs', [])),
        'ops': dict(ops), 'lens': dict(lens), 'hw': {f'{k[0]}:{k[1]}': v for k, v in hw.items()},
        'selfjmp': selfjmp, 'jsr': jsr, 'jsr_targets': len(targets), 'rts': rts, 'plapla': plapla,
        'wait2002': wait2002, 'jmpind': jmpind,
        'ind_targets': dict(kinds), 'ind_sites': {k: len(v) for k, v in sites.items()},
        'joypad': sorted(a for a, f in ram.items() if f.get('kind') == 'joypad'),
        'joy_order': sorted({f.get('order') for f in ram.values() if f.get('kind') == 'joypad'}),
        'framectr': sorted(a for a, f in ram.items() if f.get('kind') == 'frame_counter'),
        'labels': len(doc.get('labels', {})),
    }
    if n % 100 == 0:
        print(n, slug, file=sys.stderr, flush=True)
json.dump({'games': games, 'ops': dict(ops_all)}, open(out, 'w'))
print(len(games), 'games')
