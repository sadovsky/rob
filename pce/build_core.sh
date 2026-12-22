#!/bin/sh
# Build the emulator the TurboGrafx-16 / PC Engine tools use: Mednafen's `pce`
# module at the revision BizHawk 2.11.1 ships as TurboNyma, with CPU hooks
# (huc6280-hook.patch) and rob's front end and tracer (rob.cpp).
#
#   build_core.sh [SOURCE_DIR] [OUT_DIR]          needs git, g++, zlib headers
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REV=382ff1b8d293c9a862497706808cbb79b2cecbfb    # waterbox/nyma/mednafen at BizHawk 2.11.1
SRC=${1:-$HOME/code/rob-data/sources/nyma}
OUT=${2:-$HOME/code/rob-data/tools/mednafen-pce}
mkdir -p "$SRC" "$OUT"
cd "$SRC"
if [ ! -d mednafen ]; then
  git init -q mednafen
  git -C mednafen fetch -q --depth 1 https://github.com/TASEmulators/mednafen.git $REV
  git -C mednafen checkout -q FETCH_HEAD
fi
if [ ! -d bizhawk ]; then                       # for its config.h and shared headers
  git clone -q --depth 1 --branch 2.11.1 --filter=blob:none --sparse https://github.com/TASEmulators/BizHawk bizhawk
  git -C bizhawk sparse-checkout set waterbox/nyma/common
fi
git -C mednafen apply --check "$HERE/huc6280-hook.patch" 2>/dev/null && git -C mednafen apply "$HERE/huc6280-hook.patch"
grep -q rob_exec mednafen/src/pce/huc6280.cpp
cp "$HERE/rob.cpp" rob.cpp
S=mednafen/src
FLAGS="-O3 -fPIC -fvisibility=hidden -Imednafen -Ibizhawk/waterbox/nyma/common -I$S/trio -DHAVE_CONFIG_H=1
 -DMDFN_DISABLE_NO_OPT_ERRWARN=1 -DMDFN_PSS_STYLE=1 -fwrapv -fno-strict-aliasing -fsigned-char -fno-fast-math
 -fno-unsafe-math-optimizations -fjump-tables -w -Dprivate=public"
mkdir -p obj
{ ls $S/pce/*.cpp $S/pce/input/*.cpp | grep -v debug.cpp
  ls $S/hw_sound/pce_psg/*.cpp $S/hw_misc/arcade_card/*.cpp $S/hw_video/huc6270/*.cpp | grep -v debug.cpp
  ls $S/string/*.cpp $S/hash/*.cpp $S/compress/*.cpp $S/video/*.cpp $S/trio/*.c $S/cputest/*.c $S/zstd/*/*.c 2>/dev/null
  ls $S/sound/*.cpp | grep -v generate
  for f in error VirtualFS FileStream MemoryStream Stream file NativeVFS IPSPatcher git endian; do echo $S/$f.cpp; done
  for f in scsicd CDUtility lec recover-raw l-ec crc32 galois; do echo $S/cdrom/$f.cpp; done
  echo rob.cpp; } > obj/list
export FLAGS
if ! xargs -P "${JOBS:-6}" -I{} sh -c 'o=obj/$(echo "$1" | tr / _).o; [ "$o" -nt "$1" ] && [ "$o" -nt mednafen/src/pce/huc6280.h ] && exit 0
  case $1 in *.c) cc -std=gnu99 $FLAGS -c "$1" -o $o;; *) g++ -std=gnu++11 $FLAGS -c "$1" -o $o;; esac' _ {} < obj/list > build.log 2>&1
then grep -m20 -A3 error build.log; exit 1; fi
g++ -shared -o "$OUT/pce_rob.so.tmp" $(tr / _ < obj/list | sed 's#.*#obj/&.o#') -lz -Wl,-Bsymbolic -Wl,--no-undefined
mv "$OUT/pce_rob.so.tmp" "$OUT/pce_rob.so"
ls -l "$OUT/pce_rob.so"
