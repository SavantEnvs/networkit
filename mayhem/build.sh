#!/usr/bin/env bash
# mayhem/build.sh — build NetworKit's fuzz harnesses (sanitized static libnetworkit) and its own
# gtest suite (normal Release flags) for mayhem/test.sh. Re-runnable and offline: the only
# dependencies are the git submodules in extlibs/ (part of the checkout) and apt's libomp.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export CC CXX

cd "$SRC"

# 1) The project's test suite with its NORMAL flags (Release), for mayhem/test.sh.
cmake -S . -B build/tests -DCMAKE_BUILD_TYPE=Release -DNETWORKIT_STATIC=ON \
      -DNETWORKIT_BUILD_TESTS=ON -DNETWORKIT_QUIET_LOGGING=ON \
      -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build build/tests -j"$MAYHEM_JOBS" --target networkit_tests

# 2) The library itself, instrumented. Build type "Fuzz" has no per-config flags, so asserts stay on
#    (no NDEBUG; many of NetworKit's bounds checks are asserts) and -gdwarf-3 is not overridden.
#    -fsanitize=fuzzer-no-link (unconditional, also with empty SANITIZER_FLAGS) gives the library
#    SanCov edges; without it only the harness TU is instrumented and Mayhem records 0 edges.
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S . -B build/fuzz -DCMAKE_BUILD_TYPE=Fuzz -DNETWORKIT_STATIC=ON \
      -DNETWORKIT_BUILD_TESTS=OFF -DNETWORKIT_QUIET_LOGGING=ON \
      -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS"
cmake --build build/fuzz -j"$MAYHEM_JOBS" --target networkit tlx dhb

# tlx names its library after the build type (libtlx_fuzz.a here).
LIBS=("$SRC/build/fuzz/libnetworkit.a" "$SRC"/build/fuzz/extlibs/tlx/tlx/libtlx*.a "$SRC/build/fuzz/extlibs/dhb/libdhb.a")
INCS=(-I"$SRC/include" -I"$SRC/extlibs/tlx" -I"$SRC/build/fuzz/extlibs/tlx" -I"$SRC/extlibs/ttmath"
      -I"$SRC/extlibs/dhb/include" -I"$SRC/build/fuzz/extlibs/dhb/include")

mkdir -p build/harness
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/harness/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/harness/standalone_main.o

# 3) Each harness twice: libFuzzer binary and run-once -standalone reproducer.
for src in mayhem/harnesses/fuzz_*.cpp; do
  name=$(basename "$src" .cpp)
  $CXX -std=c++20 -fopenmp $FUZZ_FLAGS "${INCS[@]}" -c "$src" -o "build/harness/$name.o"
  $CXX -fopenmp $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/harness/$name.o" \
       build/harness/lsan_off.o "${LIBS[@]}" -o "/mayhem/$name"
  $CXX -fopenmp $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "build/harness/$name.o" build/harness/standalone_main.o \
       build/harness/lsan_off.o "${LIBS[@]}" -o "/mayhem/$name-standalone"
done
