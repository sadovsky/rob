#!/usr/bin/env python3
"""Put trace.c's CPU hook into a copy of an older BizHawk Genesis core: patch.py CORE_DIR.
Reads and writes report address and value, PC-relative reads included; each instruction reports its address."""
import re
import sys

core = sys.argv[1]


def edit(name, subs):
    path = "%s/m68k/%s" % (core, name)
    s = open(path, encoding="latin-1", newline="").read()
    if "rob_cpu_hook" in s:
        return
    for pat, new, count in subs:
        s, n = re.subn(pat, new, s)
        if n != count:
            sys.exit("%s: expected %d of %r, found %d" % (path, count, pat, n))
    open(path, "w", encoding="latin-1", newline="").write(s)


DECL = "extern void (*rob_cpu_hook)(int type, int width, unsigned int addr, unsigned int value);\n"
WRAP = DECL
for w in (8, 16, 32):
    WRAP += ("INLINE uint m68ki_read_%d_fc(uint address, uint fc)\n{\n  uint v = rob_raw_read_%d(address, fc);\n"
             "  if (rob_cpu_hook) rob_cpu_hook(2, %d, address, v);\n  return v;\n}\n" % (w, w, w // 8))
    WRAP += ("INLINE void m68ki_write_%d_fc(uint address, uint fc, uint value)\n{\n"
             "  if (rob_cpu_hook) rob_cpu_hook(4, %d, address, value);\n  rob_raw_write_%d(address, fc, value);\n}\n" % (w, w // 8, w))
    WRAP += ("INLINE uint rob_pcrel_%d(uint address)\n{\n  uint v = m68k_read_pcrelative_%d(address);\n"
             "  if (rob_cpu_hook) rob_cpu_hook(2, %d, address, v);\n  return v;\n}\n" % (w, w, w // 8))
edit("m68kcpu.h", [
    (r"INLINE uint m68ki_read_(8|16|32)_fc\(uint address, uint fc\)(\s*\{)", r"INLINE uint rob_raw_read_\1(uint address, uint fc)\2", 3),
    (r"INLINE void m68ki_write_(8|16|32)_fc\(uint address, uint fc, uint value\)(\s*\{)",
     r"INLINE void rob_raw_write_\1(uint address, uint fc, uint value)\2", 3),
    (r"#define m68ki_read_pcrel_(8|16|32)\(A\) m68k_read_pcrelative_\1\(A\)", r"#define m68ki_read_pcrel_\1(A) rob_pcrel_\1(A)", 3),
    (r"(/\* -+ Effective Address Calculation -+ \*/)", lambda m: WRAP + "\n" + m[1], 1),
])
edit("m68kcpu.c", [(r"(\tif \(biz_execcb\)\r?\n\t\tbiz_execcb\(REG_PC\);)", r"  if (rob_cpu_hook) rob_cpu_hook(1, 0, REG_PC, 0);\n\1", 1)])
