#!/usr/bin/env python3
"""setup_annot.py SLUG ROMFILE "TAS title" WORKDIR: make a working folder
for an annotation pass from the batch output (labels, trace) plus any
published input movie, and write the starting listing."""
import hashlib, json, os, shutil, subprocess, sys
slug, romfile, tas, work = sys.argv[1:5]
here = os.path.dirname(os.path.abspath(__file__))
rob = os.path.dirname(here)
out = os.path.expanduser('~/code/dissassembly/NES')
os.makedirs(work, exist_ok=True)
shutil.copy(romfile, f'{work}/game.nes')
shutil.copy(f'{out}/labels/{slug}.json', f'{work}/labels.json')
shutil.copy(f'{out}/traces/{slug}.cdl.json', f'{work}/game.cdl.json')
sys.path.insert(0, rob)
import banked, disasm
rom = disasm.load_ines(f'{work}/game.nes')
want = json.load(open(f'{work}/game.cdl.json')).get('rom_md5')
have = hashlib.md5(rom['prg']).hexdigest()
if want and want != have:
    sys.exit(f'{romfile} is not the dump the batch traced')
tool = 'banked.py' if banked.supported(rom) else 'disasm.py'
subprocess.run([sys.executable, f'{rob}/{tool}', 'game.nes', '--labels', 'labels.json',
                '--cdl', 'game.cdl.json', '-o', 'game.html', '--json', 'game.json'],
               cwd=work, check=True, stderr=subprocess.DEVNULL)
if tas:
    subprocess.run([sys.executable, '-I', f'{here}/fetch_tas.py', f'{here}/tas_index.json',
                    tas, f'{work}/tas'], check=False)
print(slug, 'mapper', rom['mapper'], len(rom['prg']) // 1024, 'KB', tool)
