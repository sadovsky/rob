#!/bin/sh
# Build the Atari 2600 core the atari2600 tools use: Stella 3.9.3 as stable-retro
# 0.9.9 ships it (the source of its prebuilt stella_libretro.so), with a hook
# patch of a few lines (stella-hook.patch) and rob's tracer (rob_core.cxx) linked
# in, as one shared library.
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]
#
# The source checkout is never modified: the patch is applied to a copy. The
# hooks cost one test per bus access until stella.py attaches the tracer, so
# there is one library, not a plain and a hooked one. compare.py checks it against
# an unhooked core.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=98b2bed90dcd110a10c00caf4c48715cc1bfad79     # stable-retro v0.9.9; the core is in cores/atari2600
SRC=${1:-$HOME/code/rob-data/sources/stable-retro-stella}
OUT=${2:-$HOME/code/rob-data/tools/stella}
J=$(nproc 2>/dev/null || echo 4)
if [ ! -d "$SRC" ]; then
  git init -q "$SRC"
  git -C "$SRC" remote add origin https://github.com/Farama-Foundation/stable-retro.git
  git -C "$SRC" config core.sparseCheckout true
  echo "cores/atari2600/" > "$SRC/.git/info/sparse-checkout"
  git -C "$SRC" fetch -q --depth 1 --filter=blob:none origin $REV
  git -C "$SRC" checkout -q FETCH_HEAD
fi
[ "$(git -C "$SRC" rev-parse HEAD)" = "$REV" ] || echo "warning: $SRC is not at $REV" >&2
mkdir -p "$OUT"
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT
cp -r "$SRC/cores/atari2600" "$BUILD/core"
(cd "$BUILD/core" && patch -s -p1 < "$HERE/stella-hook.patch")
S="$BUILD/core/stella"
# the flags of the core's own Makefile (release, unix)
FLAGS="-O2 -DNDEBUG -ffast-math -fPIC -fno-strict-overflow -w -D__LIBRETRO__ -DTHUMB_SUPPORT -DSOUND_SUPPORT
  -I$BUILD/core -I$S -I$S/src -I$S/stubs -I$S/src/emucore -I$S/src/common -I$S/src/gui"
FLAGS=$(echo $FLAGS)
# the core's own source list, except libretro.cxx: rob_core.cxx includes it
sed -n 's/.*$(CORE_DIR)\(\/src\/[^ ]*\.cxx\).*/\1/p' "$BUILD/core/Makefile.common" > "$BUILD/list"
{
  printf 'all: rob_core.o'
  n=0; while read -r f; do n=$((n + 1)); printf ' %s.o' $n; done < "$BUILD/list"
  printf '\nrob_core.o: %s/rob_core.cxx\n\tg++ %s -I%s -c $< -o $@\n' "$HERE" "$FLAGS" "$HERE"
  n=0; while read -r f; do n=$((n + 1)); printf '%s.o: %s%s\n\tg++ %s -c $< -o $@\n' $n "$S" "$f" "$FLAGS"; done < "$BUILD/list"
} > "$BUILD/Makefile"
make -s -j"$J" -C "$BUILD" -f Makefile
g++ -shared -o "$OUT/libstella_rob.so.tmp" "$BUILD"/*.o
mv "$OUT/libstella_rob.so.tmp" "$OUT/libstella_rob.so"
ls -l "$OUT"
