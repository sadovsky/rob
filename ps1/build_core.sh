#!/bin/bash
# Build BizHawk's PlayStation core Nymashock (Mednafen PSX, the TASEmulators
# fork) as a plain Linux library with tracing hooks, for psx.py.
#
#   build_core.sh [BIZHAWK_VERSION] [SOURCE_DIR] [OUT_DIR]
#
# Needs git, g++, make and zlib's header. nymashock-hook.patch is the whole
# change to the emulator; shim.cpp stands in for BizHawk's sandbox and front end.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
VER=${1:-2.9.1}
SRC=${2:-$HOME/code/rob-data/sources/nymashock-$VER}
OUT=${3:-$HOME/code/rob-data/tools/nymashock}
J=${JOBS:-4}
if [ ! -d "$SRC/waterbox/nyma/mednafen/src" ]; then
  git init -q "$SRC"
  cd "$SRC"
  git remote add origin https://github.com/TASEmulators/BizHawk.git
  git sparse-checkout set --no-cone /waterbox/nyma/ /waterbox/emulibc/
  git fetch -q --depth 1 --filter=blob:none origin tag "$VER"
  git checkout -q "$VER"
  REV=$(git ls-tree "$VER" waterbox/nyma/mednafen | awk '{print $3}')
  git init -q waterbox/nyma/mednafen
  cd waterbox/nyma/mednafen
  git fetch -q --depth 1 https://github.com/TASEmulators/mednafen.git "$REV"
  git checkout -q FETCH_HEAD
fi
cd "$SRC/waterbox/nyma/mednafen"
if git apply --check "$HERE/nymashock-hook.patch" 2>/dev/null; then git apply "$HERE/nymashock-hook.patch"; fi
grep -q rob_exec_hook src/psx/cpu.cpp || { echo "the hook patch does not fit BizHawk $VER"; exit 1; }
cd ..
mkdir -p obj-rob "$OUT"
# BizHawk's file names a BIOS "FIRMWARE:..." for its own file system; here it is a path
# (memory cards are not written to files, and it need not talk on standard output)
sed -e 's/ret += "FIRMWARE:"/ret += ""/' -e 's,ret += "SAV:",ret += "/nonexistent/",' -e "s/putchar('\\\\t');/;/" -e 's/\bvprintf(format, argp);//' Interfaces.cpp > Interfaces-rob.cpp
HDR=$(find "$SRC/waterbox" -name waterboxcore.h | head -1)
export NYMA_FLAGS="-I. -Imednafen -Icommon -Imednafen/src/trio -I../emulibc -I$(dirname "$HDR") -DHAVE_CONFIG_H=1 \
  -DMDFN_DISABLE_NO_OPT_ERRWARN=1 -DMDFN_PSS_STYLE=1 -DNDEBUG -Dprivate=public -O2 -fPIC -fvisibility=hidden -fwrapv \
  -fno-strict-aliasing -fomit-frame-pointer -fsigned-char -fno-fast-math -fno-unsafe-math-optimizations -fjump-tables -w"
cat > obj-rob/Makefile <<'M'
S := mednafen/src
CPP := $(addprefix $(S)/,error.cpp VirtualFS.cpp FileStream.cpp MemoryStream.cpp Stream.cpp file.cpp NativeVFS.cpp IPSPatcher.cpp git.cpp endian.cpp PSFLoader.cpp cheat_formats/psx.cpp) \
  $(shell find $(S)/string $(S)/hash $(S)/compress $(S)/video -name '*.cpp') \
  $(filter-out %generate.cpp,$(shell find $(S)/sound -name '*.cpp')) \
  $(filter-out %debug.cpp,$(shell find $(S)/psx -name '*.cpp')) \
  $(addprefix $(S)/cdrom/,CDInterface.cpp scsicd.cpp CDUtility.cpp lec.cpp recover-raw.cpp l-ec.cpp crc32.cpp galois.cpp) \
  cdrom.cpp shock.cpp Interfaces-rob.cpp NymaCore.cpp
CC_ := $(shell find $(S)/trio $(S)/cputest $(S)/zstd -name '*.c') $(S)/resampler/resample.c
OBJ := $(patsubst %,obj-rob/%.o,$(CPP) $(CC_)) obj-rob/shim.o
W := malloc free calloc realloc posix_memalign
$(OUT): $(OBJ)
	g++ -shared -o $@.tmp $(OBJ) -static-libstdc++ -static-libgcc -lz -Wl,-Bsymbolic -Wl,-z,relro,-z,now \
	  -Wl,-z,nodelete -Wl,-Ttext-segment=0x120000000000 $(foreach w,$(W),-Wl,--wrap=$(w))
	mv $@.tmp $@
obj-rob/%.cpp.o: %.cpp ; @mkdir -p $(@D); g++ -std=gnu++11 $(NYMA_FLAGS) -c -o $@ $<
obj-rob/%.c.o: %.c ; @mkdir -p $(@D); gcc -std=gnu99 $(NYMA_FLAGS) -c -o $@ $<
obj-rob/shim.o: $(HERE)/shim.cpp ; g++ -std=gnu++11 $(NYMA_FLAGS) -c -o $@ $<
M
make -s -f obj-rob/Makefile -j"$J" HERE="$HERE" OUT="$OUT/nymashock-$VER.so"
ls -l "$OUT/nymashock-$VER.so"
