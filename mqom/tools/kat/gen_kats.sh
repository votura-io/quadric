#!/bin/sh
# Generates the known-answer files of tests/kat/ from the MQOM round-3 package.
#
#   sh tools/kat/gen_kats.sh <package dir> <scratch dir> [instance ...]
#
# The package directory (submission_package_v3) is only read: the build happens in a copy under
# <scratch dir>, which this script creates and the caller deletes afterwards. Needs make, a C
# compiler, OpenSSL (the NIST DRBG of generator/rng.c; set OPENSSL_PREFIX if it is not found) and
# python3.
#
# For each instance (all 18 by default, or the directory names given, e.g. mqom3_cat1_gf16_fast_ct)
# it builds the package's KAT generator (`make sign`) in Reference_Implementation, runs it, and
# checks that the .rsp file it writes is byte for byte the one in the package's KAT folder.
# compact.py then writes tests/kat/<instance without the mqom3_ prefix>.kat: the digests of the
# message, the keys and the signature.
set -eu

PKG=$1
SCRATCH=$2
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$HERE/../.." && pwd)/tests/kat
OPENSSL_PREFIX=${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || echo /usr)}

mkdir -p "$SCRATCH" "$OUT"
INSTANCES=${*:-$(cd "$PKG/KAT" && ls -d mqom3_*)}
for I in $INSTANCES; do
    echo "== $I"
    cp -R "$PKG/Reference_Implementation/$I" "$SCRATCH/$I"
    # OpenSSL through the compiler's search paths: the `sign` target links with $(CFLAGS) alone
    (cd "$SCRATCH/$I" &&
        CPATH="$OPENSSL_PREFIX/include" LIBRARY_PATH="$OPENSSL_PREFIX/lib" \
            make -s sign > /dev/null 2>&1 &&
        ./sign > /dev/null)
    GENERATED=$(ls "$SCRATCH/$I"/PQCsignKAT_*.rsp)
    PACKAGED=$(ls "$PKG/KAT/$I"/PQCsignKAT_*.rsp)
    cmp "$GENERATED" "$PACKAGED"
    echo "$(basename "$GENERATED"): byte for byte the package's"
    SIG=$(python3 -c "
import sys
v = {}
for line in open(sys.argv[1]):
    line = line.strip()
    if ' = ' in line:
        k, x = line.split(' = ', 1)
        v.setdefault(k, x)
print(int(v['smlen']) - int(v['mlen']))" "$PACKAGED")
    python3 "$HERE/compact.py" "$PACKAGED" "$SIG" > "$OUT/${I#mqom3_}.kat"
done
