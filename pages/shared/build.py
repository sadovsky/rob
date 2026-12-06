#!/usr/bin/env python3
"""build.py [OLD_DATA.json [ANNOTATED.txt]]: lay out the families and write
the page data (data.json), the page (shared-routines.html, from page.html
beside this script) and relatives.json. Run in a folder holding share.py's
shared.json. Families are numbered; given a previous data.json in which
someone has named them, each family takes the name of the old family it
overlaps most."""
import json, collections, itertools, math, os, re, sys
import networkx as nx

d = json.load(open('shared.json'))
G, S = d['games'], d['shared']
AUTO = re.compile(r'^(L|D|T|sub|loc|GG|Ram|Tbl|Ptr|J)[0-9a-f]{0,2}_', re.I)
# Slugs to mark as annotated in depth: one per line in the file named by
# the second argument (optional).
ANNOT = set(open(sys.argv[2]).read().split()) if len(sys.argv) > 2 else set()

pair = collections.Counter()
for h, v in S.items():
    for a, b in itertools.combinations(sorted(v), 2):
        pair[(a, b)] += 1
g = nx.Graph()
for (a, b), n in pair.items():
    if n >= 8:
        g.add_edge(a, b, weight=n, w=math.log2(n))
com = sorted(nx.community.louvain_communities(g, weight='w', seed=3, resolution=1.0), key=len, reverse=True)
big = [c for c in com if len(c) >= 7]
small = [c for c in com if len(c) < 7]
# The matching finds groups, not who made them. Names are attributions a
# person adds; they carry over from the previous data.json when a group
# overlaps one that was named there.
NAMES = [(f'Family {i + 1}', '', None) for i in range(len(big))]
if len(sys.argv) > 1 and os.path.exists(sys.argv[1]):
    old = json.load(open(sys.argv[1]))
    otitle = [x['t'] for x in old['games']]
    oldf = [({otitle[k] for k in f['m']}, (f['name'], f['note'], f.get('short'))) for f in old['fams']]
    taken = set()
    for i, c in enumerate(big):
        t = {G[s]['title'] for s in c}
        k, n = max(((k, len(t & m)) for k, (m, _) in enumerate(oldf)), key=lambda kn: kn[1])
        if n * 2 >= min(len(t), len(oldf[k][0])) and k not in taken:
            taken.add(k)
            NAMES[i] = oldf[k][1]
fam_of = {s: i for i, c in enumerate(big) for s in c}

# layout: spring inside each family, families packed top-down in a portrait box
W, C, PAD = 360, 7.6, 12
placed, nodes = [], {}
order = sorted(range(len(big)), key=lambda i: -len(big[i]))
for i in order:
    sub = g.subgraph(big[i])
    R = C * math.sqrt(len(big[i])) + 4
    pos = nx.spring_layout(sub, weight='w', seed=5, k=1.6 / math.sqrt(len(sub)), iterations=200)
    m = max(math.hypot(*p) for p in pos.values()) or 1
    best = None
    y = R + 20
    while best is None:
        for x in range(int(R + 4), int(W - R - 3), 3):
            if all(math.hypot(x - px, y - py) >= R + pr + PAD for px, py, pr, _ in placed):
                best = (x, y)
                break
        y += 3
    placed.append((best[0], best[1], R, i))
    cx = sum(p[0] for p in pos.values()) / len(pos)
    cy = sum(p[1] for p in pos.values()) / len(pos)
    ranked = sorted(pos, key=lambda s: math.hypot(pos[s][0] - cx, pos[s][1] - cy))
    for k, s in enumerate(ranked):          # spread evenly over the disc, keeping each game's direction
        ang = math.atan2(pos[s][1] - cy, pos[s][0] - cx)
        rad = (R - 5) * math.sqrt((k + 0.5) / len(ranked))
        nodes[s] = (round(best[0] + rad * math.cos(ang), 1), round(best[1] + rad * math.sin(ang), 1))
H = int(max(py + pr for px, py, pr, _ in placed) + 14)

adj = collections.defaultdict(list)
for (a, b), n in pair.items():
    if n >= 3:
        adj[a].append((n, b))
        adj[b].append((n, a))
slugs = sorted(G)
ix = {s: k for k, s in enumerate(slugs)}
games = []
for s in slugs:
    rel = sorted(adj.get(s, []), reverse=True)[:8]
    games.append({'t': G[s]['title'], 'n': G[s]['routines'], 'f': fam_of.get(s, -1),
                  'a': 1 if s in ANNOT else 0, 'p': nodes.get(s),
                  'r': [[ix[b], n] for n, b in rel]})
fams = []
for i, c in enumerate(big):
    half = sum(1 for v in S.values() if sum(1 for s in v if s in c) >= max(2, len(c) / 2))
    px, py, pr, _ = next(p for p in placed if p[3] == i)
    members = sorted(c, key=lambda s: -g.subgraph(c).degree(s, weight='weight'))
    fams.append({'name': NAMES[i][0], 'note': NAMES[i][1], 'short': NAMES[i][2], 'x': px, 'y': py, 'r': round(pr, 1),
                 'm': [ix[s] for s in members], 'half': half})
edges = [[ix[a], ix[b]] for a, b, dd in g.edges(data=True)
         if fam_of.get(a, -1) == fam_of.get(b, -2) and dd['weight'] >= 8]
smalls = [[ix[s] for s in sorted(c)] for c in small]

wide = []
for h, v in sorted(S.items(), key=lambda kv: -len(kv[1]))[:400]:
    named = collections.Counter(x[2] for x in v.values() if not AUTO.match(x[2]))
    fc = collections.Counter(fam_of.get(s, -1) for s in v)
    wide.append({'n': len(v), 'name': named.most_common(1)[0][0] if named else None,
                 'fams': [[f, k] for f, k in fc.most_common(3)], 'eg': [G[s]['title'] for s in list(v)[:3]]})
top, seen = [], set()
for w in wide:
    key = (w['name'], tuple(f for f, _ in w['fams'][:1]))
    if key in seen:
        continue
    seen.add(key)
    top.append(w)
    if len(top) == 10:
        break

stats = {'games': len(G), 'distinct': d.get('distinct', 781968), 'shared': len(S),
         'linked': g.number_of_nodes(), 'pairs': sum(1 for n in pair.values() if n >= 8),
         'infam': sum(len(c) for c in big), 'nsmall': len(small), 'insmall': sum(len(c) for c in small)}
json.dump({'W': W, 'H': H, 'games': games, 'fams': fams, 'edges': edges, 'smalls': smalls, 'top': top,
           'stats': stats}, open('data.json', 'w'), separators=(',', ':'))
here = os.path.dirname(os.path.abspath(__file__))
page = open(os.path.join(here, 'page.html')).read().replace('/*DATA*/', open('data.json').read())
open('shared-routines.html', 'w').write(page)
rel = {}
for s in slugs:
    f = fam_of.get(s, -1)
    rel[s] = {'title': G[s]['title'], 'family': NAMES[f][0] if f >= 0 else None,
              'family_note': NAMES[f][1] if f >= 0 else None,
              'family_size': len(big[f]) if f >= 0 else 0, 'routines_compared': G[s]['routines'],
              'relatives': [[G[b]['title'], n] for n, b in sorted(adj.get(s, []), reverse=True)[:8]]}
json.dump(rel, open('relatives.json', 'w'), indent=0)
print(stats, 'H', H, 'edges', len(edges))
