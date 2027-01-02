#!/usr/bin/env python3
"""The Hitachi 6309: a 6809 with more registers (e, f, w, v) and instructions. Everything is in m6809.py, its test too."""
import m6809

ENDS, BIG, DUMMY = m6809.ENDS, m6809.BIG, m6809.DUMMY
_CORE = m6809.Core(True)
decode, assemble = _CORE.decode, _CORE.assemble
