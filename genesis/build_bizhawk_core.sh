#!/bin/sh
# Build BizHawk 2.11.1's Genesis core (the TASEmulators fork of Genesis Plus GX,
# branch tasvideos-3.1) as the two libretro cores retro.py uses, so that a movie
# searched here plays back in BizHawk. Upstream (build_core.sh) has different
# timing in places, enough to break sync.
#
#   build_bizhawk_core.sh [SOURCE_DIR] [OUT_DIR]
#
# Use the result with GENESIS_CORE_DIR=OUT_DIR. gpgx-bizhawk.patch adds what the
# libretro front end lacks (one config field, the switches of BizHawk's
# cinterface.c at their defaults) and rob's tracing exports.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=051d430d3d1b54625f9900c8f152d7f232e06daf   # waterbox/gpgx/Genesis-Plus-GX at BizHawk 2.11.1
SRC=${1:-$HOME/code/rob-data/sources/bizhawk-gpgx/core}
OUT=${2:-$HOME/code/rob-data/tools/libretro/genesis-bizhawk}
J=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
LIB=genesis_plus_gx_libretro.so
set --
if [ "$(uname -s)" = Darwin ]; then
  # Apple silicon: the makefile makes a .dylib, kept under the .so name retro.py
  # loads; no fused multiply-add, so that floating point rounds as on x86
  LIB=genesis_plus_gx_libretro.dylib
  set -- platform=osx arch=arm CC="cc -ffp-contract=off"
fi
if [ ! -d "$SRC" ]; then
  git init -q "$SRC"
  git -C "$SRC" fetch -q --depth 1 https://github.com/TASEmulators/Genesis-Plus-GX.git $REV
  git -C "$SRC" checkout -q FETCH_HEAD
fi
mkdir -p "$OUT"
cd "$SRC"
git apply --check "$HERE/gpgx-bizhawk.patch" 2>/dev/null && git apply "$HERE/gpgx-bizhawk.patch"
for hook in "" 1; do
  make -f Makefile.libretro "$@" clean >/dev/null 2>&1
  make -f Makefile.libretro "$@" -j"$J" ${hook:+HOOK_CPU=1} >/dev/null 2>&1
  cp $LIB "$OUT/genesis_plus_gx_${hook:+hook_}libretro.so.tmp"
  mv "$OUT/genesis_plus_gx_${hook:+hook_}libretro.so.tmp" "$OUT/genesis_plus_gx_${hook:+hook_}libretro.so"
done
ls -l "$OUT"
