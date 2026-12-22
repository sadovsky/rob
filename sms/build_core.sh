#!/bin/sh
# Build the emulator the Master System and Game Gear tools use: Genesis Plus GX
# at the revision BizHawk 2.11.1 ships, with Z80 hooks (z80-hook.patch) and
# rob's own front end and tracer (rob.c) compiled in. The hooks change nothing
# in the emulation; compare.py checks that against an unhooked build.
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=051d430d3d1b54625f9900c8f152d7f232e06daf   # waterbox/gpgx/Genesis-Plus-GX at BizHawk 2.11.1
SRC=${1:-$HOME/code/rob-data/sources/bizhawk-gpgx-sms}
OUT=${2:-$HOME/code/rob-data/tools/libretro/sms}
if [ ! -d "$SRC" ]; then
  git init -q "$SRC"
  git -C "$SRC" fetch -q --depth 1 https://github.com/TASEmulators/Genesis-Plus-GX.git $REV
  git -C "$SRC" checkout -q FETCH_HEAD
fi
mkdir -p "$OUT"
cd "$SRC"
for p in "$HERE/../genesis/gpgx-bizhawk.patch" "$HERE/z80-hook.patch"; do
  git apply --check "$p" 2>/dev/null && git apply "$p"
done
cp "$HERE/rob.c" core/debug/rob.c
grep -q rob_ libretro/link.T
make -f Makefile.libretro -j"${JOBS:-6}" HOOK_CPU=1 GIT_VERSION= > build.log 2>&1 || { grep -i -A5 'error' build.log | head -40; exit 1; }
cp genesis_plus_gx_libretro.so "$OUT/sms_rob.so.tmp"
mv "$OUT/sms_rob.so.tmp" "$OUT/sms_rob.so"
ls -l "$OUT/sms_rob.so"
