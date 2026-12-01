#!/bin/sh
# Builds tools/bench/bench_ref.c against the reference (`ref`) and the NEON (`neon`) builds of the
# MAYO round-3 package, configured by the package's own CMake files with their defaults (with
# Apple clang: -mcpu=apple-m1 and AES with NEON, the build of the specification's Table 3.4), in
# a copy under <scratch dir>, and runs it for every parameter set.
#
#   sh tools/bench/bench_ref.sh <MAYO package dir> <scratch dir> [calls per operation, 200]
#
# The package's sources are the same in Reference_Implementation, Optimized_Implementation and
# Additional_Implementations/NEON (only the default build type differs), so one copy serves both
# builds. Needs cmake and a C compiler ($CC, else cc). On other systems pass another build type
# as BUILD=avx2 (or opt, gfni) in the environment.
set -eu
PKG=$1
SCRATCH=$2
RUNS=${3:-200}
BUILD=${BUILD:-neon}
HERE=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-cc}

mkdir -p "$SCRATCH"
cp -R "$PKG/Reference_Implementation" "$SCRATCH/src"
INC=$SCRATCH/src/include
$CC --version | head -1
for TYPE in ref "$BUILD"; do
    cmake -S "$SCRATCH/src" -B "$SCRATCH/build_$TYPE" -DMAYO_BUILD_TYPE="$TYPE" \
        -DENABLE_TESTS=OFF > "$SCRATCH/cmake_$TYPE.log"
    cmake --build "$SCRATCH/build_$TYPE" -j 4 > "$SCRATCH/build_$TYPE.log"
done
FLAG=$(echo "$BUILD" | tr '[:lower:]' '[:upper:]')
for X in 1 2 3 5; do
    $CC -O3 -DENABLE_PARAMS_DYNAMIC -DMAYO_BUILD_TYPE_REF -DPARAMS=MAYO_$X -I"$INC" \
        "$HERE/bench_ref.c" "$SCRATCH/build_ref/src/libmayo.a" \
        "$SCRATCH/build_ref/src/libmayo_common_sys.a" -o "$SCRATCH/bench_ref_$X"
    $CC -O3 -DMAYO_VARIANT=MAYO_$X -DMAYO_BUILD_TYPE_$FLAG -I"$INC" \
        "$HERE/bench_ref.c" "$SCRATCH/build_$BUILD/src/libmayo_$X.a" \
        "$SCRATCH/build_$BUILD/src/libmayo_common_sys.a" -o "$SCRATCH/bench_${BUILD}_$X"
    echo "== ref MAYO_$X"
    "$SCRATCH/bench_ref_$X" "$RUNS"
    echo "== $BUILD MAYO_$X"
    "$SCRATCH/bench_${BUILD}_$X" "$RUNS"
done
