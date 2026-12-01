/*
 * bench_ref.c: wall-clock timings of the MAYO API of the round-3 package, for the comparison
 * with the Rust port (benches/mayo.rs, the same seven operations). Built by bench_ref.sh against
 * the package's `ref` build (run-time parameters: -DENABLE_PARAMS_DYNAMIC -DPARAMS=MAYO_<x>) or
 * one of its fixed-parameter builds (-DMAYO_VARIANT=MAYO_<x> and the build type). Randomness
 * comes from the package's system generator (randombytes_system.c).
 *
 * For each operation it runs a warm-up, then N calls, and prints the median and the mean time
 * per call in microseconds. The thread asks for the user-interactive QoS class, which macOS
 * schedules on the performance cores (macOS cannot pin a thread to a core).
 *
 * Public domain (CC0).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <pthread.h>
#include <sys/qos.h>
#endif

#include <mayo.h>

#ifdef ENABLE_PARAMS_DYNAMIC
#define PARAMS_PTR (&PARAMS)
#else
#define PARAMS_PTR 0
#endif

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
    printf("%-15s median %10.2f us  mean %10.2f us  (n = %d)\n", what, t[n / 2], sum / n, n);
}

#define TIME(name, n, warmup, call)                                  \
    do {                                                             \
        for (int w = 0; w < (warmup); w++) (void)(call);             \
        for (int i = 0; i < (n); i++) {                              \
            msg[1] = (unsigned char)i;                               \
            double a = now_us();                                     \
            if ((call) != MAYO_OK) {                                 \
                fprintf(stderr, "%s failed\n", name);                \
                return 2;                                            \
            }                                                        \
            t[i] = now_us() - a;                                     \
        }                                                            \
        report(name, t, (n));                                        \
    } while (0)

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 200;
#ifdef __APPLE__
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    const mayo_params_t *p = PARAMS_PTR;
    unsigned char *pk = malloc(PARAM_cpk_bytes(p));
    unsigned char *sk = malloc(PARAM_csk_bytes(p));
    unsigned char *sig = malloc(PARAM_sig_bytes(p));
    sk_t *esk = malloc(sizeof(sk_t));
    pk_t *epk = malloc(sizeof(pk_t));
    double *t = malloc(sizeof(double) * n);
    unsigned char msg[32] = {0x42};
    size_t siglen;
    (void)p;
    if (!pk || !sk || !sig || !esk || !epk || !t) return 1;
    printf("# %s\n", PARAM_name(p));

    TIME("keygen", n, 3, mayo_keypair(p, pk, sk));
    TIME("expand_sk", n, 3, mayo_expand_sk(p, sk, esk));
    TIME("expand_pk", n, 3, mayo_expand_pk(p, pk, epk->p));
    TIME("sign", n, 10, mayo_sign_signature(p, sig, &siglen, msg, sizeof msg, sk));
    TIME("sign_expanded", n, 10, mayo_sign_signature_esk(p, sig, &siglen, msg, sizeof msg, esk));
    /* a signature of the message as the timed verifications see it */
    msg[1] = 0;
    if (mayo_sign_signature(p, sig, &siglen, msg, sizeof msg, sk) != MAYO_OK) return 3;
    for (int i = 0; i < n; i++) {
        double a = now_us();
        if (mayo_verify_epk(p, msg, sizeof msg, sig, epk->p) != MAYO_OK) return 4;
        t[i] = now_us() - a;
    }
    report("verify", t, n);
    for (int i = 0; i < n; i++) {
        double a = now_us();
        if (mayo_verify(p, msg, sizeof msg, sig, pk) != MAYO_OK) return 5;
        t[i] = now_us() - a;
    }
    report("verify_compact", t, n);
    return 0;
}
