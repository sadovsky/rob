#!/usr/bin/env python3
"""propagate.py: carry names from annotated games to other games that
contain the same code.

Sequels, prototypes and games built on one publisher's engine share
routines byte for byte apart from the addresses they refer to. Where a
named routine of an annotated game appears in another game's listing, the
name is very likely right there too, and the addresses the two copies use
line up one for one, which carries RAM names across as well.

    python3 propagate.py OUT/NES --sources SLUG [SLUG ...] [--write]

A match is a run of at least MIN_INS instructions from a named routine's
first instruction whose opcodes, immediates, branch offsets and hardware
registers are identical and whose other operand addresses map one-to-one.
It must be the only such place in the target, no other source name may
claim it, and it must either run to LONE_INS instructions or be one of
at least three matches from the same source game. A RAM name is carried when at least RAM_VOTES matched
operands agree on where it lives in the target and none disagree.

Without --write it only reports. With --write the names go into each
target's label file, listed under "_matched" (so a later run can replace
them) and never over a name that is already there.
"""
import argparse, collections, glob, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import disasm

MIN_INS, MIN_BYTES, MAX_INS = 12, 24, 96
RAM_VOTES = 3
LONE_INS = 20
KEY_INS = 8
AUTO_NAME = re.compile(r'^(L|D|T|sub|loc|GG|Ram|Tbl|Ptr|J)[0-9a-f]{0,2}_', re.I)
ENDS = {'rts', 'rti', 'jmp', 'brk'}


def runs_of(doc):
    """Yield (bank, [code item, ...]) for each unbroken stretch of code."""
    banks = doc['banks'] if 'banks' in doc else [{'bank': None, 'listing': doc['listing']}]
    for b in banks:
        run, nxt = [], None
        for it in b['listing']:
            a = int(it['addr'], 16)
            if it['kind'] == 'code' and (nxt is None or a == nxt):
                run.append(it)
            else:
                if run:
                    yield b['bank'], run
                run = [it] if it['kind'] == 'code' else []
            nxt = a + len(it['bytes']) // 2 if it['kind'] == 'code' else None
        if run:
            yield b['bank'], run


def shape(it):
    """What must be identical in two copies of an instruction, and the
    address operand that may differ (or None)."""
    raw = bytes.fromhex(it['bytes'])
    mode = disasm.OPCODES[raw[0]][1] if disasm.OPCODES[raw[0]] else 'imp'
    if mode in ('imm', 'rel', 'imp', 'acc') or len(raw) == 1:
        return raw, None
    addr = raw[1] | (raw[2] << 8 if len(raw) > 2 else 0)
    if 0x2000 <= addr < 0x4020:
        return raw, None                    # hardware register: fixed
    return raw[:1], addr


def key_at(run, i):
    if i + KEY_INS > len(run):
        return None
    return b'|'.join(shape(it)[0] for it in run[i:i + KEY_INS])


def compare(srun, si, trun, ti):
    """Length of the common instruction run and the address pairs in it."""
    fwd, back, pairs, n = {}, {}, [], 0
    while si + n < len(srun) and ti + n < len(trun) and n < MAX_INS:
        s, t = srun[si + n], trun[ti + n]
        if n and (s.get('label') and not AUTO_NAME.match(s['label'])):
            break                           # next named routine of the source
        (sf, sa), (tf, ta) = shape(s), shape(t)
        if sf != tf or (sa is None) != (ta is None):
            break
        if sa is not None:
            if fwd.setdefault(sa, ta) != ta or back.setdefault(ta, sa) != sa:
                break
            pairs.append((sa, ta))
        n += 1
    return n, pairs


def load(path):
    with open(path) as f:
        return json.load(f)


def key_of(doc, bank, addr):
    return f'{bank:02x}:{addr:04x}' if 'banks' in doc else f'${addr:04x}'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('nes', help='the NES output directory (json/, labels/)')
    ap.add_argument('--sources', nargs='+', required=True)
    ap.add_argument('--only', help='only this slug; if no game has it, every slug that contains it')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--verbose', action='store_true')
    args = ap.parse_args()

    index = collections.defaultdict(list)      # key -> [(src, bank, run, i)]
    src_docs = {}
    for slug in args.sources:
        doc = src_docs[slug] = load(f'{args.nes}/json/{slug}.json')
        n = 0
        for bank, run in runs_of(doc):
            for i, it in enumerate(run):
                name = it.get('label')
                if not name or AUTO_NAME.match(name):
                    continue
                k = key_at(run, i)
                if k:
                    index[k].append((slug, bank, run, i))
                    n += 1
        print(f'source {slug}: {n} named routines indexed', file=sys.stderr)

    total = collections.Counter()
    exact = args.only and os.path.exists(f'{args.nes}/json/{args.only}.json')
    for path in sorted(glob.glob(f'{args.nes}/json/*.json')):
        tslug = os.path.basename(path)[:-5]
        if tslug in ('results',) or (exact and tslug != args.only) or \
                (args.only and args.only not in tslug):
            continue
        try:
            doc = load(path)
        except Exception:
            continue
        if 'listing' not in doc and 'banks' not in doc:
            continue
        cands = collections.defaultdict(list)   # (src, name) -> [(n, tkey, pairs, ...)]
        for bank, run in runs_of(doc):
            for i in range(len(run)):
                k = key_at(run, i)
                if k not in index:
                    continue
                for slug, sbank, srun, si in index[k]:
                    if slug == tslug:
                        continue
                    n, pairs = compare(srun, si, run, i)
                    size = sum(len(x['bytes']) // 2 for x in run[i:i + n])
                    if n >= MIN_INS and size >= MIN_BYTES:
                        cands[(slug, srun[si]['label'])].append(
                            (n, bank, int(run[i]['addr'], 16), pairs,
                             sbank, int(srun[si]['addr'], 16), run[i].get('label')))
        # one place per source name, one source name per place
        by_place = collections.defaultdict(list)
        for (slug, name), hits in cands.items():
            if len(hits) == 1:
                by_place[hits[0][1:3]].append((slug, name) + hits[0])
        found, votes = [], collections.defaultdict(collections.Counter)
        for place, hs in by_place.items():
            if len({h[1] for h in hs}) != 1:
                continue
            h = max(hs, key=lambda h: h[2])
            found.append(h)
            for sa, ta in h[5]:
                votes[(h[0], sa)][ta] += 1
        # A lone short match across unrelated games can be a common idiom
        # under a game-specific name: want a long one, or company.
        per = collections.Counter(h[0] for h in found)
        found = [h for h in found if h[2] >= LONE_INS or per[h[0]] >= 3]
        keep = {(h[0], h[3], h[4]) for h in found}
        votes = collections.defaultdict(collections.Counter)
        for h in found:
            for sa, ta in h[5]:
                votes[(h[0], sa)][ta] += 1
        if not found:
            continue
        ram = []
        claimed = collections.Counter()
        for (slug, sa), c in votes.items():
            if sa >= 0x8000 or len(c) != 1:
                continue
            (ta, n), = c.items()
            lab = src_docs[slug]['labels'].get(f'{sa:04x}')
            if n >= RAM_VOTES and ta < 0x8000 and lab and not AUTO_NAME.match(lab['name']):
                ram.append((slug, sa, ta, n, lab))
                claimed[ta] += 1
        ram = [r for r in ram if claimed[r[2]] == 1]
        srcs = collections.Counter(h[0] for h in found)
        print(f'{tslug}: {len(found)} routines, {len(ram)} RAM names  '
              + ', '.join(f'{s} {n}' for s, n in srcs.most_common()))
        if args.verbose:
            for h in sorted(found, key=lambda h: h[3:5]):
                print(f'    {h[4]:04x} {h[1]:<28s} {h[2]:3d} ins  from {h[0]}')
            for slug, sa, ta, n, lab in sorted(ram, key=lambda r: r[2]):
                print(f'    ${ta:04x} {lab["name"]:<28s} {n:3d} uses from {slug} ${sa:04x}')
        total['routines'] += len(found)
        total['ram'] += len(ram)
        total['games'] += 1
        if not args.write:
            continue
        lpath = f'{args.nes}/labels/{tslug}.json'
        labels = load(lpath) if os.path.exists(lpath) else {'_meta': {}}
        auto = set(labels.get('_auto', []))
        for k in labels.get('_matched', []):
            labels.pop(k, None)
        matched = []

        def put(key, name, comment):
            if key in labels and key not in auto:
                return                          # someone's name is there
            if key in labels:                   # keep a pipeline note
                old = labels[key]
                comment += f' (Pipeline label was {old[0]}: {old[1]})' if old[1] else ''
                labels['_auto'] = [k for k in labels['_auto'] if k != key]
            labels[key] = [name, comment]
            matched.append(key)

        used = {v[0] for k, v in labels.items() if not k.startswith('_')}
        for slug, name, n, tbank, taddr, pairs, sbank, saddr, tlabel in sorted(found, key=lambda h: h[3:5]):
            sdoc = src_docs[slug]
            if name in used:
                continue
            used.add(name)
            skey = f'{sbank:02x}:{saddr:04x}' if 'banks' in sdoc else f'{saddr:04x}'
            scom = (sdoc['labels'].get(skey) or {}).get('comment', '')
            put(key_of(doc, tbank, taddr), name,
                f'Same code as {name} in {sdoc["title"]} ({skey}): {n} instructions '
                f'match apart from addresses.' + (f' There: {scom}' if scom else ''))
        for slug, sa, ta, n, lab in sorted(ram, key=lambda r: r[2]):
            if lab['name'] in used:
                continue
            used.add(lab['name'])
            put(f'${ta:04x}', lab['name'],
                f'Used like ${sa:04x} {lab["name"]} in {src_docs[slug]["title"]} by {n} operands of '
                f'matching code.' + (f' There: {lab["comment"]}' if lab.get('comment') else ''))
        labels['_matched'] = matched
        labels['_meta']['matched'] = [
            f'{len(matched)} names were carried over from annotated listings of other games '
            f'({", ".join(sorted({src_docs[s]["title"] for s in srcs}))}) where the same code '
            f'appears here; each says which routine it matched and on how many instructions. '
            f'They describe the other game and have not been tested in this one.']
        with open(lpath, 'w') as f:
            json.dump(labels, f, indent=1)
    print(f'{total["games"]} games, {total["routines"]} routine names, '
          f'{total["ram"]} RAM names', file=sys.stderr)


if __name__ == '__main__':
    main()
