#!/usr/bin/env python3
"""diffemu.py ROBDIR ROM MOVIE KR FRAMES [WATCH...]: run an input movie in
FCEUmm (through stable-retro) and in rob's tracer and report the first
frame where the 2 KB of RAM differ. KR is the movie frame rob starts at."""
import sys, numpy as np
robdir, rom_path, movie, kr, frames = sys.argv[1:6]
kr, frames = int(kr), int(frames)
watch = [int(a, 16) for a in sys.argv[6:]]
sys.path.insert(0, robdir)
import cdl, disasm
import stable_retro as retro

if movie == 'synthetic':
    import random
    rng = random.Random(7)
    steps = [0] * 260 + [8] * 4 + [0] * 80 + [8] * 4 + [0] * 200 + [8] * 4 + [0] * 300
    while len(steps) < frames + 40:
        steps += [rng.choice((0x80, 0x80, 0x81, 0x40, 0x82, 0x01, 0x83, 0x20, 0x10, 0))] * rng.randint(4, 40)
else:
    steps = [m for m, _ in cdl.movie_steps(movie)]
rom = disasm.load_ines(rom_path)
# power-on RAM for both: FCEUX's pattern for real movies, FCEUmm's $ff otherwise
PAT = bytes(0 if a & 4 == 0 else 0xff for a in range(0x800)) if movie != 'synthetic' else b'\xff' * 0x800


def rob_run(k, n):
    t = cdl.Tracer(rom['prg'], rom['chr'], rom['mapper'], mirror=cdl.header_mirror(rom),
                   prg_ram=rom.get('prg_ram', 8), submapper=cdl.vrc_submapper(rom))
    t.mem[:0x800] = PAT
    out = []
    for i in range(n):
        m = steps[k + i] if k + i < len(steps) else 0
        t.frame(m)
        out.append(bytes(t.mem[:0x800]))
    return out


ORDER = (2, None, 4, 8, 16, 32, 64, 128, 1)     # B - SELECT START U D L R A


def fce_run(k, n):
    em = retro.RetroEmulator(rom_path)
    data = retro.data.GameData()
    em.configure_data(data)
    out = []
    st = em.get_state()
    at = st.find(b'\xff' * 2048)
    em.set_state(st[:at] + PAT + st[at + 2048:])
    for i in range(n):
        m = steps[k + i] if 0 <= k + i < len(steps) else 0
        for p in (0, 1):
            pm = (m >> (8 * p)) & 0xff
            em.set_button_mask(np.array([1 if b and pm & b else 0 for b in ORDER], dtype=np.uint8), p)
        em.step()
        data.update_ram()
        b = data.memory.blocks
        out.append(bytes(b[0]) + bytes(b[1024]))
    del em
    return out


def same(a, b):
    return a[:0x100] == b[:0x100] and a[0x200:] == b[0x200:]     # skip the stack


def ndiff(a, b):
    return sum(1 for x in range(0x800) if not 0x100 <= x < 0x200 and a[x] != b[x])


f = fce_run(kr, 250)
r = rob_run(kr, 270)
s0 = min(range(-12, 13), key=lambda s: sum(
    ndiff(f[i], r[i + s]) for i in range(60, 250, 5) if 0 <= i + s < len(r)))
import os
s0 = int(os.environ.get('S0', s0))
print(f'before any input: rob frame = fce frame {s0:+d}; fce gets its input shifted to match')
f = fce_run(kr + s0, frames)
r = rob_run(kr, frames + 16)
probe = min(frames, 600)
best = min(range(-12, 13), key=lambda s: sum(
    ndiff(f[i], r[i + s]) for i in range(100, probe, 7) if 0 <= i + s < len(r)))
s = best
base = sorted(ndiff(f[i], r[i + s]) for i in range(100, probe, 7))
print(f'rob frame = fce frame {s:+d}; differing bytes per frame over 100-{probe}: '
      f'median {base[len(base) // 2]}, max {base[-1]}')
limit = max(8, base[-1] * 2)
run = 0
for i in range(100, frames - 3):
    d = [a for a in range(0x800) if not 0x100 <= a < 0x200
         and all(f[i + k][a] != r[i + k + s][a] for k in range(3))]
    if len(d) > limit or (i % 500 == 0):
        print(f'frame {i}: {len(d)} bytes differ 3 frames running: '
              + ' '.join(f'${a:04x} fce={f[i][a]:02x} rob={r[i + s][a]:02x}' for a in d[:16]))
        if len(d) > limit:
            run += 1
            if run >= 3:
                break
for a in watch:
    print(f'${a:04x} fce:', ' '.join(f'{f[i][a]:02x}' for i in range(0, frames, 400)))
    print(f'      rob:', ' '.join(f'{r[i + s][a]:02x}' for i in range(0, frames, 400)))
