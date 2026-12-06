#!/usr/bin/env python3
"""fetch_tas.py INDEX.json "Title" OUTDIR: download the current TASVideos
movie(s) for a game whose format cdl.movie_steps reads (.fm2, .bk2).
INDEX.json is a saved listing of /api/v1/publications?systems=NES."""
import io, json, re, os, sys, urllib.request, zipfile
index, want, out = sys.argv[1:4]
rows = [r for r in json.load(open(index))
        if r['obsoletedById'] is None
        and r['title'].lower().startswith('nes ' + want.lower())
        and r['movieFileName'].rsplit('.', 1)[-1] in ('fm2', 'bk2')
        and 'hack' not in r['title'].lower()]
os.makedirs(out, exist_ok=True)
for r in rows[:3]:
    req = urllib.request.Request(f'https://tasvideos.org/{r["id"]}M?handler=Download',
                                 headers={'User-Agent': 'Mozilla/5.0 (compatible; research-script)'})
    data = urllib.request.urlopen(req, timeout=60).read()
    ext = r['movieFileName'].rsplit('.', 1)[-1]
    z = zipfile.ZipFile(io.BytesIO(data))
    name = next(n for n in z.namelist() if n.lower().endswith('.' + ext))
    path = os.path.join(out, f'{r["id"]}.{ext}')
    with open(path, 'wb') as f:
        f.write(z.read(name))
    head = z.read(name)[:2000].decode('latin1')
    m = re.search(r'romFilename (.*)', head)
    print(path, r['title'], r['frames'], 'frames; recorded on ROM:', m.group(1).strip() if m else '(not stated)')
if not rows:
    print('no fm2/bk2 movie for', want)
