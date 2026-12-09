#!/bin/sh
# Generates the known-answer files of tests/kat/ from the UOV round-3 reference code.
#
#   sh tools/kat/gen_kats.sh <Reference_Implementation dir> <scratch dir>
#
# The reference directory is only read: every build happens in a copy under <scratch dir>, which
# this script creates and the caller deletes afterwards. Needs clang and OpenSSL 3 (on macOS the
# Homebrew keg is found automatically).
#
# For each variant it compiles kat_digest.c with the variant's sources and the NIST DRBG
# (nistkat/rng.c) and writes tests/kat/<variant>.kat. For the three uov-Ip variants and uov-Is
# pkc-skc (the GF(16) code, whose other two variants' .rsp files would be 80 to 150 MB) it also runs
# the package's own generator PQCgenKAT_sign and checks that the digests and signed messages of
# kat_digest equal those of the full .rsp file, which validates the driver. Finally compact.py
# replaces each message by its SHA-256 and keeps only the signature of the signed message.
#
# VARIANTS (in the environment) limits the run to some variants, for example
#     VARIANTS="Is Is_pkc Is_pkc_skc" sh tools/kat/gen_kats.sh <ref> <scratch>
set -eu

REF=$1
SCRATCH=$2
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(cd "$HERE/../.." && pwd)/tests/kat
CC=${CC:-clang}

SSL=""
for p in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
    if [ -d "$p" ]; then SSL=$p; break; fi
done
SSL_INC=${SSL:+-I$SSL/include}
SSL_LIB=${SSL:+-L$SSL/lib}

mkdir -p "$SCRATCH" "$OUT"
cp -R "$REF" "$SCRATCH/ref"
cd "$SCRATCH/ref"

for V in ${VARIANTS:-Ip Ip_pkc Ip_pkc_skc Is Is_pkc Is_pkc_skc III III_pkc III_pkc_skc V V_pkc V_pkc_skc}; do
    echo "== $V"
    # shellcheck disable=SC2086
    $CC -O3 -std=c99 -D_NIST_KAT_ -I"$V" -Inistkat $SSL_INC "$V"/*.c nistkat/rng.c \
        "$HERE/kat_digest.c" $SSL_LIB -lcrypto -o "kat_digest_$V"
    "./kat_digest_$V" > "$OUT/$V.kat"
    if [ "${V#Ip}" != "$V" ] || [ "$V" = Is_pkc_skc ]; then
        make clean > /dev/null 2>&1 || true
        make PROJ="$V" KAT=1 > /dev/null 2>&1
        ./PQCgenKAT_sign > /dev/null
        RSP=$(ls PQCsignKAT_*.rsp)
        python3 "$HERE/check_rsp.py" "$RSP" "$OUT/$V.kat"
        make clean > /dev/null 2>&1 || true
    fi
    case $V in
        Ip*) SIG=135 ;;
        Is*) SIG=96 ;;
        III*) SIG=209 ;;
        V*) SIG=275 ;;
    esac
    python3 "$HERE/compact.py" "$OUT/$V.kat" "$SIG"
done
