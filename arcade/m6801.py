#!/usr/bin/env python3
"""The 6801 and 6803: a 6800 with the 16-bit register d, mul and abx. Everything is in m6800.py, its test too."""
import m6800

ENDS, BIG = m6800.ENDS, m6800.BIG
_CORE = m6800.Core(1)
decode, assemble = _CORE.decode, _CORE.assemble
