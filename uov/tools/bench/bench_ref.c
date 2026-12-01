/*
 * bench_ref.c: wall-clock timings of the NIST API of the UOV round-3 package, for the comparison
 * with the Rust port (benches/uov.rs). Built by bench_ref.sh against the reference or the NEON
 * implementation. Randomness comes from OpenSSL's RAND_bytes (the package's default).
 *
 * For each operation it runs a warm-up, then N calls, and prints the median and the mean time
 * per call in microseconds. The thread asks for the user-interactive QoS class, which macOS
 * schedules on the performance cores (macOS cannot pin a thread to a core).
 *
 * Public domain (CC0), like the code it measures.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <pthread.h>
#include <sys/qos.h>
#endif

#include "api.h"

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void report(const char *what, double *t, int n) {
    double sum = 0;
    for (int i = 0; i < n; i++) sum += t[i];
    qsort(t, n, sizeof(double), cmp);
    printf("%-10s median %10.2f us  mean %10.2f us  (n = %d)\n", what, t[n / 2], sum / n, n);
}

int main(int argc, char **argv) {
    int n_keygen = argc > 1 ? atoi(argv[1]) : 50;
    int n_sign = argc > 2 ? atoi(argv[2]) : 1000;
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    unsigned char *pk = malloc(CRYPTO_PUBLICKEYBYTES);
    unsigned char *sk = malloc(CRYPTO_SECRETKEYBYTES);
    unsigned char msg[32] = {0x42};
    unsigned char sig[CRYPTO_BYTES];
    unsigned long long siglen;
    double *t = malloc(sizeof(double) * (n_sign > n_keygen ? n_sign : n_keygen));
    if (!pk || !sk || !t) return 1;
    printf("# %s\n", CRYPTO_ALGNAME);

    for (int i = 0; i < 3; i++) crypto_sign_keypair(pk, sk);
    for (int i = 0; i < n_keygen; i++) {
        double a = now_us();
        if (crypto_sign_keypair(pk, sk)) return 2;
        t[i] = now_us() - a;
    }
    report("keygen", t, n_keygen);

    for (int i = 0; i < 10; i++) crypto_sign_signature(sig, &siglen, msg, sizeof msg, sk);
    for (int i = 0; i < n_sign; i++) {
        msg[1] = (unsigned char)i;
        double a = now_us();
        if (crypto_sign_signature(sig, &siglen, msg, sizeof msg, sk)) return 3;
        t[i] = now_us() - a;
    }
    report("sign", t, n_sign);

    for (int i = 0; i < 10; i++) crypto_sign_verify(sig, siglen, msg, sizeof msg, pk);
    for (int i = 0; i < n_sign; i++) {
        double a = now_us();
        if (crypto_sign_verify(sig, siglen, msg, sizeof msg, pk)) return 4;
        t[i] = now_us() - a;
    }
    report("verify", t, n_sign);
    return 0;
}
