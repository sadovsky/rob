#!/bin/sh
# Build the Genesis core of an older BizHawk as the libretro cores retro.py uses,
# so that a movie made in that version plays here, with a trace.
#
#   build_old_bizhawk_core.sh 2.8 [REPO_DIR] [OUT_DIR]
#
# The core did not change between 2.2.1 and 2.3.1, between 2.4 and 2.4.2 and
# between 2.5 and 2.6.3; 2.8 and 2.9.1 have their own. From 2.10 on use
# build_bizhawk_core.sh. Then: GENESIS_CORE_DIR=OUT_DIR.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
VER=$1
REPO=${2:-$HOME/code/rob-data/sources/bizhawk-gpgx/BizHawk-history}
OUT=${3:-$HOME/code/rob-data/tools/libretro/genesis-bizhawk-$VER}
[ -d "$REPO" ] || git clone -q --filter=blob:none --no-checkout https://github.com/TASEmulators/BizHawk.git "$REPO"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
git -C "$REPO" archive "$VER" waterbox/gpgx | tar x -C "$TMP" --strip-components=2
python3 "$HERE/bizshim/patch.py" "$TMP/core"
OLD=
grep -q "int sixbutton" "$TMP/cinterface/cinterface.c" && OLD=-DROB_OLD_INIT
C=$TMP/core
INC="-I$HERE/bizshim -I$TMP/cinterface -I$C -I$TMP/util -I$C/m68k -I$C/z80 -I$C/input_hw -I$C/cart_hw -I$C/cart_hw/svp -I$C/sound -I$C/ntsc -I$C/cd_hw"
mkdir -p "$OUT" "$TMP/o"
{ find "$C" "$TMP/util" "$TMP/cinterface" -name '*.c'; echo "$HERE/bizshim/shim.c"; } | while read -r f; do
  echo "$f" "$TMP/o/$(echo "$f" | tr / _).o"
done | xargs -P 4 -n 2 sh -c 'cc -c "$1" -o "$2" '"$INC $OLD"' -std=gnu99 -O2 -fPIC -fcommon -fvisibility=hidden -w \
  -DLSB_FIRST -DUSE_32BPP_RENDERING "-DINLINE=static __inline__"' sh
cc -shared -o "$OUT/core.tmp" "$TMP"/o/*.o -lm
cp "$OUT/core.tmp" "$OUT/genesis_plus_gx_hook_libretro.so"
mv "$OUT/core.tmp" "$OUT/genesis_plus_gx_libretro.so"
ls -l "$OUT"
