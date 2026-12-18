#!/bin/sh
# Build the Game Boy / Game Boy Color core the gb tools use: Gambatte as BizHawk
# 2.11.1 ships it (pokemon-speedrunning/gambatte-core at the revision of BizHawk's
# submodule), unpatched, as one shared library with rob's tracer (trace.c) linked
# in. A movie searched here is meant to play back in BizHawk's Gambatte core.
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]
#
# The tracer only costs anything once gambatte.py attaches it, so there is one
# library, not a plain and a hooked one.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=d49b895375689f7cd05778f2c13ab4cbc5d8f7c3   # submodules/gambatte at BizHawk 2.11.1
SRC=${1:-$HOME/code/rob-data/sources/gambatte-core}
OUT=${2:-$HOME/code/rob-data/tools/gambatte}
J=$(nproc 2>/dev/null || echo 4)
if [ ! -d "$SRC" ]; then
  git init -q "$SRC"
  git -C "$SRC" fetch -q --depth 1 https://github.com/pokemon-speedrunning/gambatte-core.git $REV
  git -C "$SRC" checkout -q FETCH_HEAD
fi
[ "$(git -C "$SRC" rev-parse HEAD)" = "$REV" ] || echo "warning: $SRC is not at $REV" >&2
mkdir -p "$OUT"
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT
L="$SRC/libgambatte"
FLAGS="-O2 -fomit-frame-pointer -fPIC -DHAVE_STDINT_H -DSHLIB -DREVISION=-1 -I$L/src -I$L/include -I$SRC/common"
# everything under src except the zip reader (ROMs are given as buffers)
find "$L/src" -name '*.cpp' ! -name file_zip.cpp | while read -r f; do
  echo "$f"
done > "$BUILD/list"
n=0
while read -r f; do
  n=$((n + 1))
  echo "$BUILD/$n.o: $f
	g++ $FLAGS -fno-exceptions -fno-rtti -std=c++11 -w -c $f -o $BUILD/$n.o"
done < "$BUILD/list" > "$BUILD/rules"
{ printf 'all:'; i=0; while [ $i -lt "$n" ]; do i=$((i + 1)); printf ' %s/%s.o' "$BUILD" "$i"; done; echo; cat "$BUILD/rules"; } > "$BUILD/Makefile"
make -s -j"$J" -f "$BUILD/Makefile"
gcc -O2 -fPIC -c "$HERE/trace.c" -o "$BUILD/trace.o"
g++ -shared -o "$OUT/libgambatte_rob.so.tmp" "$BUILD"/*.o
mv "$OUT/libgambatte_rob.so.tmp" "$OUT/libgambatte_rob.so"
ls -l "$OUT"
