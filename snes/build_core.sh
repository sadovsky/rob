#!/bin/sh
# Build the emulator the SNES tools trace with: the Snes9x libretro core with hooks in the
# main CPU, its memory accesses and DMA (snes9x-hook.patch) and rob's tracer (trace.cpp).
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]          needs git, g++, make
#
# The hooks do nothing until a tracer is attached, and the tracer only looks:
# `snes9x.py game.sfc --compare PLAIN_SO` checks that against an unpatched build.
# Snes9x has its own license (free for non-commercial use, see LICENSE in its source);
# nothing of it is part of this repository, only the patch and the tracer.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=af870e0e46e02c64818d02db221040cc06d4aafc    # github.com/libretro/snes9x
SRC=${1:-$HOME/code/rob-data/sources/snes9x}
OUT=${2:-$HOME/code/rob-data/tools/libretro/snes}
mkdir -p "$SRC" "$OUT"
if [ ! -d "$SRC/.git" ] || ! git -C "$SRC" cat-file -e $REV 2>/dev/null; then
  git init -q "$SRC"
  git -C "$SRC" fetch -q --depth 1 https://github.com/libretro/snes9x.git $REV
  git -C "$SRC" checkout -q FETCH_HEAD
fi
if ! grep -q rob_exec "$SRC/cpuexec.cpp"; then git -C "$SRC" apply "$HERE/snes9x-hook.patch"; fi
cp "$HERE/trace.cpp" "$SRC/rob.cpp"
make -s -C "$SRC/libretro" -j"${JOBS:-4}" > "$OUT/build-rob.log" 2>&1 || { grep -m20 -A3 "error" "$OUT/build-rob.log"; exit 1; }
cp "$SRC/libretro/snes9x_libretro.so" "$OUT/snes9x_rob_libretro.so"
ls -l "$OUT/snes9x_rob_libretro.so"
