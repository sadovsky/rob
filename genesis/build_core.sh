#!/bin/sh
# Build the two Genesis Plus GX libretro cores the Genesis tools use:
#
#   genesis_plus_gx_libretro.so        plain, for searches (fast)
#   genesis_plus_gx_hook_libretro.so   with CPU hooks, for tracing (trace.c)
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]
#
# SOURCE_DIR is a checkout of https://github.com/libretro/Genesis-Plus-GX
# (cloned if missing). gpgx-hook.patch adds what the tracer needs: PC-relative
# reads reported to the hook, and rob_m68k_regs / rob_ptr exports. The patch
# changes nothing when HOOK_CPU is off, so both cores emulate alike.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=${1:-$HOME/code/rob-data/sources/genesis-plus-gx}
OUT=${2:-$HOME/code/rob-data/tools/libretro/genesis}
J=$(nproc 2>/dev/null || echo 4)
[ -d "$SRC" ] || git clone --depth 1 https://github.com/libretro/Genesis-Plus-GX "$SRC"
mkdir -p "$OUT"
cd "$SRC"
git apply --check "$HERE/gpgx-hook.patch" 2>/dev/null && git apply "$HERE/gpgx-hook.patch"
make -f Makefile.libretro clean >/dev/null 2>&1
make -f Makefile.libretro -j"$J" >/dev/null
cp genesis_plus_gx_libretro.so "$OUT/genesis_plus_gx_libretro.so"
make -f Makefile.libretro clean HOOK_CPU=1 >/dev/null 2>&1
make -f Makefile.libretro -j"$J" HOOK_CPU=1 >/dev/null
cp genesis_plus_gx_libretro.so "$OUT/genesis_plus_gx_hook_libretro.so"
ls -l "$OUT"
