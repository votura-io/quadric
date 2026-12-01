/*
 * kat_digest.c: the flow of the NIST generator PQCgenKAT_sign.c of the UOV round-3 package, with
 * the keys replaced by their SHA-256 digests.
 *
 * The classic and pkc secret keys of uov-III and uov-V are megabytes, so the original .rsp files
 * would exceed a gigabyte. This driver draws exactly the same randomness as PQCgenKAT_sign.c
 * (entropy 0..47, then per vector a 48-byte seed and a message of 33 * (count + 1) bytes from the
 * master DRBG, then the DRBG re-seeded with the vector's seed before crypto_sign_keypair and
 * crypto_sign), and prints for each vector
 *
 *     count, seed, mlen, msg, sha256(pk), sha256(sk), smlen, sm
 *
 * where sm is the message followed by the signature, as in the .rsp format. gen_kats.sh checks
 * that for uov-Ip the digests equal those of the original generator's full .rsp files.
 *
 * Build: in a copy of Reference_Implementation, next to nistkat/, with
 *     make PROJ=<variant> KAT=1      (builds the objects and rng.o)
 * then link this file against the same objects (gen_kats.sh does both).
 *
 * Public domain (CC0), like the code it drives.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "api.h"
#include "rng.h"

#ifndef KAT_COUNT
#define KAT_COUNT 100
#endif

static void print_hex(const char *label, const unsigned char *a, unsigned long long len) {
    printf("%s", label);
    for (unsigned long long i = 0; i < len; i++) {
        printf("%02x", a[i]);
    }
    printf("\n");
}

static void print_sha256(const char *label, const unsigned char *a, unsigned long long len) {
    unsigned char digest[32];
    unsigned int digest_len = 0;
    if (!EVP_Digest(a, (size_t)len, digest, &digest_len, EVP_sha256(), NULL) || digest_len != 32) {
        fprintf(stderr, "sha256 failed\n");
        exit(1);
    }
    print_hex(label, digest, 32);
}

int main(void) {
    static unsigned char seeds[KAT_COUNT][48];
    static unsigned char msgs[KAT_COUNT][33 * KAT_COUNT];
    unsigned char entropy_input[48];
    unsigned char *pk = malloc(CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = malloc(CRYPTO_SECRETKEYBYTES);
    if (!pk || !sk) {
        return 1;
    }

    for (int i = 0; i < 48; i++) {
        entropy_input[i] = (unsigned char)i;
    }
    randombytes_init(entropy_input, NULL, 256);
    for (int i = 0; i < KAT_COUNT; i++) {
        randombytes(seeds[i], 48);
        randombytes(msgs[i], 33 * (i + 1));
    }

    printf("# %s\n\n", CRYPTO_ALGNAME);
    for (int i = 0; i < KAT_COUNT; i++) {
        unsigned long long mlen = 33 * (i + 1);
        unsigned long long smlen = 0, mlen1 = 0;
        unsigned char *sm = calloc(mlen + CRYPTO_BYTES, 1);
        unsigned char *m1 = calloc(mlen + CRYPTO_BYTES, 1);
        if (!sm || !m1) {
            return 1;
        }
        printf("count = %d\n", i);
        print_hex("seed = ", seeds[i], 48);
        printf("mlen = %llu\n", mlen);
        print_hex("msg = ", msgs[i], mlen);
        randombytes_init(seeds[i], NULL, 256);
        if (crypto_sign_keypair(pk, sk) != 0) {
            fprintf(stderr, "crypto_sign_keypair failed at count %d\n", i);
            return 1;
        }
        print_sha256("pk_sha256 = ", pk, CRYPTO_PUBLICKEYBYTES);
        print_sha256("sk_sha256 = ", sk, CRYPTO_SECRETKEYBYTES);
        if (crypto_sign(sm, &smlen, msgs[i], mlen, sk) != 0) {
            fprintf(stderr, "crypto_sign failed at count %d\n", i);
            return 1;
        }
        printf("smlen = %llu\n", smlen);
        print_hex("sm = ", sm, smlen);
        printf("\n");
        if (crypto_sign_open(m1, &mlen1, sm, smlen, pk) != 0 || mlen1 != mlen ||
            memcmp(m1, msgs[i], mlen) != 0) {
            fprintf(stderr, "crypto_sign_open failed at count %d\n", i);
            return 1;
        }
        free(sm);
        free(m1);
    }
    free(pk);
    free(sk);
    return 0;
}
