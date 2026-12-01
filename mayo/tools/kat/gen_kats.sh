#!/bin/sh
# Generates the known-answer files of tests/kat/ from the MAYO round-3 package.
#
#   sh tools/kat/gen_kats.sh <MAYO package dir> <scratch dir>
#
# The package directory is only read: the build happens in a copy under <scratch dir>, which this
# script creates and the caller deletes afterwards. Needs clang (or $CC) and python3.
#
# For each parameter set it compiles the package's KAT generator (apps/PQCgenKAT_sign.c) with the
# reference implementation as the package's `ref` build does (run-time parameters, the portable
# AES and the NIST DRBG of src/common), runs it, and checks that the .rsp file it writes is byte
# for byte the one in the package's KAT folder. compact.py then writes tests/kat/MAYO_<x>.kat:
# the message and the public key replaced by their SHA-256, the secret key and the signature kept.
set -eu

PKG=$1
SCRATCH=$2
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$HERE/../.." && pwd)/tests/kat
CC=${CC:-clang}

mkdir -p "$SCRATCH" "$OUT"
cp -R "$PKG/Reference_Implementation" "$SCRATCH/ref"
REF=$SCRATCH/ref
SRC=$REF/src
$CC --version | head -1

for X in 1 2 3 5; do
    case $X in
        1) SK=24 SIG=464 ;;
        2) SK=24 SIG=239 ;;
        3) SK=32 SIG=681 ;;
        5) SK=40 SIG=964 ;;
    esac
    echo "== MAYO_$X"
    RUN=$SCRATCH/run_$X
    mkdir -p "$RUN"
    $CC -O3 -std=c99 -DENABLE_PARAMS_DYNAMIC -DMAYO_BUILD_TYPE_REF \
        -I"$REF/include" -I"$SRC" -I"$SRC/common" -I"$SRC/generic" -I"$SRC/mayo_$X" \
        "$SRC/mayo.c" "$SRC/params.c" "$SRC/arithmetic.c" \
        "$SRC/common/randombytes_ctrdrbg.c" "$SRC/common/aes_c.c" "$SRC/common/fips202.c" \
        "$SRC/common/mem.c" "$SRC/mayo_$X/api.c" "$REF/apps/PQCgenKAT_sign.c" \
        -o "$RUN/PQCgenKAT_sign"
    (cd "$RUN" && ./PQCgenKAT_sign > /dev/null)
    # the generator names its files after CRYPTO_ALGNAME ("MAYO-1"), the package "MAYO_1"
    GENERATED=$(ls "$RUN"/PQCsignKAT_*.rsp)
    PACKAGED=$PKG/KAT/PQCsignKAT_${SK}_MAYO_$X.rsp
    cmp "$GENERATED" "$PACKAGED"
    echo "$(basename "$GENERATED"): byte for byte $(basename "$PACKAGED")"
    python3 "$HERE/compact.py" "$PACKAGED" "$SIG" > "$OUT/MAYO_$X.kat"
done
