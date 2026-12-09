#!/bin/sh
# Builds tools/bench/bench_ref.c against the reference and the NEON implementation of the UOV
# round-3 package, in a copy under <scratch dir>, and runs it for uov-Ip in the classic, pkc and
# pkc-skc formats, or for the sets that SETS (in the environment) names, for example
#
#   sh tools/bench/bench_ref.sh <UOV-R3 package dir> <scratch dir>
#   SETS="Ip Is" sh tools/bench/bench_ref.sh <UOV-R3 package dir> <scratch dir>
set -eu
PKG=$1
SCRATCH=$2
HERE=$(cd "$(dirname "$0")" && pwd)
CC=${CC:-clang}
SSL=""
for p in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
    if [ -d "$p" ]; then SSL=$p; break; fi
done
mkdir -p "$SCRATCH"
cp -R "$PKG/Reference_Implementation" "$SCRATCH/ref"
cp -R "$PKG/Optimized_Implementation/neon" "$SCRATCH/neon"
$CC --version | head -1
for IMPL in ref neon; do
    for V in $(for S in ${SETS:-Ip}; do echo "$S ${S}_pkc ${S}_pkc_skc"; done); do
        EXTRA=""
        if [ "$IMPL" = neon ]; then EXTRA="-flax-vector-conversions -D_APPLE_SILICON_"; fi
        # shellcheck disable=SC2086
        $CC -O3 -std=c99 $EXTRA -I"$SCRATCH/$IMPL/$V" ${SSL:+-I$SSL/include} \
            "$SCRATCH/$IMPL/$V"/*.c "$HERE/bench_ref.c" ${SSL:+-L$SSL/lib} -lcrypto \
            -o "$SCRATCH/bench_${IMPL}_$V"
        echo "== $IMPL $V"
        "$SCRATCH/bench_${IMPL}_$V" 50 2000
    done
done
