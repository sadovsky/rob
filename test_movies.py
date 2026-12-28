#!/usr/bin/env python3
"""Check that cdl.movie_steps reads both controllers and the reset button
from .fm2 and .bk2 movies, on small movies made here.

Usage: python3 test_movies.py
"""

import os
import tempfile
import zipfile

import cdl

PAD = ('Up', 'Down', 'Left', 'Right', 'Start', 'Select', 'B', 'A')
KEY = 'LogKey:#Reset|Power|' + ''.join(
    '#' + ''.join(f'P{p} {b}|' for b in PAD) for p in (1, 2))
NONE = '........'
RESET = cdl.MOVIE_RESET


def steps(name, text):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, name)
        if name.endswith('.bk2'):
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr('Input Log.txt', text)
        else:
            with open(path, 'w') as f:
                f.write(text)
        return cdl.movie_steps(path)


def bk2(*rows, key=KEY):
    return steps('t.bk2', '\n'.join(['[Input]', key, *rows, '[/Input]', '']))


def fm2(*rows):
    return steps('t.fm2', '\n'.join(['version 3', *rows, '']))


def check(what, got, want):
    want = [(m, 1) for m in want]
    if got != want:
        raise SystemExit(f'FAIL {what}: {got}, expected {want}')
    print('ok  ', what)


check('.bk2, controller 1', bk2(f'|..|...R...A|{NONE}|', f'|..|{NONE}|{NONE}|'), [0x81, 0])
check('.bk2, controller 2', bk2(f'|..|{NONE}|U.....BA|', f'|..|.D......|....S...|'),
      [0x1300, 0x0820])
check('.bk2, each button of controller 2',
      bk2(*(f'|..|{NONE}|{NONE[:i]}x{NONE[i + 1:]}|' for i in range(8))),
      [0x1000, 0x2000, 0x4000, 0x8000, 0x0800, 0x0400, 0x0200, 0x0100])
check('.bk2, reset', bk2(f'|..|{NONE}|{NONE}|', f'|r.|{NONE}|.......A|', f'|..|{NONE}|{NONE}|'),
      [0, RESET | 0x0100, 0])
check('.bk2, power is ignored but keeps its frame',
      bk2(f'|.P|{NONE}|{NONE}|', f'|..|....S...|{NONE}|'), [0, 8])
check('.bk2, one controller only',
      bk2('|..|......B.|', key=KEY[:KEY.index('#P2')]), [2])
check('.fm2, both controllers and reset',
      fm2('|0|.......A|......B.||', '|1|........|........||', '|2|........|........||'),
      [0x0201, RESET, 0])
check('.fm2, a Zapper in port 2 is not controller 2',
      fm2('port0 1', 'port1 2', '|0|.......A|124 111 1 0 944590||'), [1])
