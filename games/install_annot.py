#!/usr/bin/env python3
"""install_annot.py SLUG WORKDIR: copy a finished annotation (labels and
execution log) into the output repo, regenerate its listing there, check
the round trip, and keep a backup under games/annotated/."""
import os, shutil, subprocess, sys
slug, work = sys.argv[1:3]
here = os.path.dirname(os.path.abspath(__file__)); rob = os.path.dirname(here)
out = os.path.expanduser('~/code/dissassembly/NES')
rom = next(f'{work}/{n}' for n in sorted(os.listdir(work)) if n.endswith('.nes'))
cdl = next(f'{work}/{n}' for n in sorted(os.listdir(work)) if n.endswith('.cdl.json') and '.orig' not in n)
os.makedirs(f'{here}/annotated', exist_ok=True)
for src, dst in ((f'{work}/labels.json', f'labels/{slug}.json'), (cdl, f'traces/{slug}.cdl.json')):
    shutil.copy(src, f'{out}/{dst}')
    shutil.copy(src, f'{here}/annotated/{slug}.{"labels" if "labels" in dst else "cdl"}.json')
sys.path.insert(0, rob)
import banked, disasm
tool = 'banked.py' if banked.supported(disasm.load_ines(rom)) else 'disasm.py'
r = subprocess.run([sys.executable, f'{rob}/{tool}', rom, '--labels', f'{out}/labels/{slug}.json',
                    '--cdl', f'{out}/traces/{slug}.cdl.json', '-o', f'{out}/html/{slug}.html',
                    '--json', f'{out}/json/{slug}.json'], capture_output=True, text=True)
print(r.stderr.strip().splitlines()[-2:] if r.stderr else r.returncode)
print(subprocess.run([sys.executable, f'{rob}/roundtrip.py', rom, f'{out}/html/{slug}.html'],
                     capture_output=True, text=True).stdout.strip().splitlines()[-1])
