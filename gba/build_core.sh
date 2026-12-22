#!/bin/sh
# Build the emulator the Game Boy Advance tools use: mGBA at the revision BizHawk 2.11.1
# ships, with BizHawk's own front end (bizinterface.c), CPU and memory hooks
# (mgba-hook.patch) and rob's tracer (trace.c).
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]          needs git, gcc, make
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=94b1578f8545d8ad17bb4036dba908612d5731e2    # submodules/mgba at BizHawk 2.11.1
SRC=${1:-$HOME/code/rob-data/sources/mgba}
OUT=${2:-$HOME/code/rob-data/tools/mgba}
mkdir -p "$SRC" "$OUT"
if [ ! -d "$SRC/.git" ] || ! git -C "$SRC" cat-file -e $REV 2>/dev/null; then
  git init -q "$SRC"
  git -C "$SRC" fetch -q --depth 1 https://github.com/TASEmulators/mgba.git $REV
  git -C "$SRC" checkout -q FETCH_HEAD
fi
if ! grep -q rob_exec "$SRC/src/arm/arm.c"; then git -C "$SRC" apply "$HERE/mgba-hook.patch"; fi
cp "$HERE/trace.c" "$SRC/src/platform/bizhawk/rob.c"
make -s -C "$SRC/src/platform/bizhawk/linux" -j"${JOBS:-4}" CC="${CC:-gcc}" TARGET=mgba_rob.so \
  PLAT_SRCS='$(ROOT_DIR)/platform/posix/memory.c $(ROOT_DIR)/platform/bizhawk/rob.c' > "$OUT/build.log" 2>&1 || { grep -m20 -A3 "error" "$OUT/build.log"; exit 1; }
mv "$SRC/src/platform/bizhawk/linux/mgba_rob.so" "$OUT/mgba_rob.so"
ls -l "$OUT/mgba_rob.so"
