#!/usr/bin/env python3
"""Hitachi's 6301 and 6303: a 6801 with bit instructions on memory, xgdx and slp. Everything is in m6800.py, its test too."""
import m6800

ENDS, BIG = m6800.ENDS, m6800.BIG
_CORE = m6800.Core(2)
decode, assemble = _CORE.decode, _CORE.assemble
