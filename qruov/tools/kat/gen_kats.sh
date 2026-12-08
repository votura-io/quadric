#!/bin/sh
# Generates the known-answer files of tests/kat/ from the QR-UOV round-3 package.
#
#   sh tools/kat/gen_kats.sh <package dir> <scratch dir> [instance ...]
#
# The package directory (QR_UOV-Round3) is only read: the build happens in a copy under
# <scratch dir>, which this script creates and the caller deletes afterwards. Needs GNU make (the
# one of macOS will do), a C compiler, OpenSSL 3 (SHAKE and AES of src/prim.c and the NIST DRBG
# of rng.c; set OPENSSL_PREFIX if it is not found) and python3.
#
# For each instance (all 30 by default, or the names given, e.g. 1q127L3-aes) it builds the
# package's KAT generator (`make PARAM=1q127L3 PRG=aes`) in Reference_Implementation/ref, runs it,
# and checks that the .rsp file it writes is byte for byte the one in the package's KAT folder.
# compact.py then writes tests/kat/<instance>.kat: the digests of the message, the keys and the
# signature. The instances are independent, so several copies of this script may run at once.
set -eu

PKG=$1
SCRATCH=$2
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$HERE/../.." && pwd)/tests/kat
OPENSSL_PREFIX=${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || echo /usr)}
# util.h calls explicit_bzero on macOS too, which has none: bzero serves the generator
CFLAGS="-O3"
if [ "$(uname)" = Darwin ]; then
    CFLAGS="$CFLAGS -Dexplicit_bzero=bzero"
fi

mkdir -p "$SCRATCH" "$OUT"
INSTANCES=${*:-$(cd "$PKG/KAT" && ls kat_aes kat_shake | grep -e '-aes$' -e '-shake$')}
for I in $INSTANCES; do
    PARAM=${I%-*}
    PRG=${I##*-}
    echo "== $I"
    rm -rf "$SCRATCH/$I"
    cp -R "$PKG/Reference_Implementation/ref" "$SCRATCH/$I"
    chmod -R u+w "$SCRATCH/$I"
    (cd "$SCRATCH/$I" &&
        make -s PARAM="$PARAM" PRG="$PRG" OPENSSL_PREFIX="$OPENSSL_PREFIX" CFLAGS="$CFLAGS" \
            > /dev/null 2>&1 &&
        cd "build/$PARAM-$PRG" &&
        ./PQCgenKAT_sign > /dev/null)
    GENERATED=$(ls "$SCRATCH/$I/build/$PARAM-$PRG"/PQCsignKAT_*.rsp)
    PACKAGED=$(ls "$PKG/KAT/kat_$PRG/$I"/PQCsignKAT_*.rsp)
    cmp "$GENERATED" "$PACKAGED"
    echo "$I: $(basename "$GENERATED") byte for byte the package's"
    SIG=$(python3 -c "
import sys
v = {}
for line in open(sys.argv[1]):
    line = line.strip()
    if ' = ' in line:
        k, x = line.split(' = ', 1)
        v.setdefault(k, x)
print(int(v['smlen']) - int(v['mlen']))" "$PACKAGED")
    python3 "$HERE/compact.py" "$PACKAGED" "$SIG" > "$OUT/$I.kat"
done
