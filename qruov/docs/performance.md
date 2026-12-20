# quadric-qruov: Performance

Part of the documentation of quadric-qruov, whose
[README](https://github.com/votura-io/quadric/blob/main/qruov/README.md) gives the overview.

Against the package's optimized implementation (`Optimized_Implementation/opt`, portable C, built
with `-O3` as its makefile does, Apple clang 21, OpenSSL 3.5.10 for AES and SHAKE, and
`-mcpu=native` made no difference) on the Apple M4, in milliseconds. C: the median of 21 runs of key
generation, signing of 32 bytes and verification. This crate: criterion's estimates of its benchmark
(`cargo bench -p quadric-qruov --bench qruov -- --warm-up-time 1 --measurement-time 3`), rustc
1.100.1, default features. Two runs of each side, alternated per instance with 0.1.2 (C, 0.1.2, this
version, this version, 0.1.2, C, all from one directory), and their mean. Measured on 2026-12-10 in
two passes, the first disturbed by other load near its end, the second (load average 2.0 to 2.6) for
the 19 instances whose runs differed by more than 5 % in the first: for each cell the table takes
the pass whose runs agree better, 49 of the 90 from the second. The two runs of each side then agree
within 5 % in 87 of the 90 cells and within 8.4 % in all. A ratio above 1 means this crate is
faster.

| instance | keygen, C / this crate (ms) | sign | verify | C ÷ this crate: keygen, sign, verify | speed-up over 0.1.2: keygen, sign, verify |
|---|---|---|---|---|---|
| qruov1q127l3v156m54aes | 1.44 / 0.60 | 0.33 / 0.19 | 0.18 / 0.050 | 2.41, 1.74, 3.54 | 1.29, 1.41, 0.98 |
| qruov1q127l3v156m54shake | 1.76 / 0.73 | 0.62 / 0.33 | 0.47 / 0.18 | 2.39, 1.89, 2.57 | 1.40, 1.73, 1.89 |
| qruov1q127l10v540m60aes | 5.13 / 1.51 | 9.02 / 0.53 | 0.53 / 0.18 | 3.41, 16.86, 2.89 | 1.38, 1.00, 0.99 |
| qruov1q127l10v540m60shake | 5.97 / 1.88 | 10.1 / 0.90 | 1.34 / 0.55 | 3.18, 11.21, 2.44 | 1.56, 1.52, 1.80 |
| qruov1q31l3v165m60aes | 2.02 / 0.74 | 0.47 / 0.24 | 0.27 / 0.074 | 2.74, 1.94, 3.67 | 1.29, 1.40, 0.97 |
| qruov1q31l3v165m60shake | 2.43 / 0.92 | 0.86 / 0.41 | 0.64 / 0.24 | 2.65, 2.09, 2.65 | 1.42, 1.76, 1.84 |
| qruov1q31l10v600m70aes | 6.99 / 2.04 | 12.8 / 0.75 | 0.99 / 0.30 | 3.43, 17.14, 3.27 | 1.32, 1.02, 0.97 |
| qruov1q31l10v600m70shake | 8.25 / 2.57 | 14.9 / 1.32 | 2.16 / 0.84 | 3.20, 11.32, 2.57 | 1.53, 1.52, 1.79 |
| qruov1q7l10v740m100aes | 35.5 / 6.71 | 31.1 / 2.38 | 4.46 / 1.16 | 5.29, 13.03, 3.85 | 1.34, 1.00, 0.98 |
| qruov1q7l10v740m100shake | 38.9 / 8.13 | 36.2 / 3.80 | 7.50 / 2.54 | 4.79, 9.53, 2.95 | 1.49, 1.43, 1.64 |
| qruov3q127l3v228m78aes | 10.1 / 1.63 | 1.18 / 0.43 | 0.52 / 0.14 | 6.22, 2.73, 3.80 | 1.29, 1.56, 0.99 |
| qruov3q127l3v228m78shake | 11.1 / 2.02 | 2.06 / 0.82 | 1.36 / 0.52 | 5.49, 2.51, 2.62 | 1.46, 1.87, 1.90 |
| qruov3q127l10v820m90aes | 18.3 / 5.15 | 31.9 / 1.73 | 1.77 / 0.55 | 3.56, 18.40, 3.20 | 1.43, 1.01, 1.00 |
| qruov3q127l10v820m90shake | 20.9 / 6.33 | 34.5 / 2.99 | 4.39 / 1.79 | 3.30, 11.56, 2.46 | 1.58, 1.49, 1.84 |
| qruov3q31l3v246m87aes | 7.82 / 2.51 | 1.42 / 0.62 | 0.88 / 0.22 | 3.12, 2.30, 4.03 | 1.32, 1.58, 0.99 |
| qruov3q31l3v246m87shake | 8.98 / 3.05 | 2.59 / 1.17 | 2.05 / 0.76 | 2.95, 2.21, 2.68 | 1.49, 1.82, 1.83 |
| qruov3q31l10v890m100aes | 34.5 / 6.47 | 42.6 / 2.65 | 3.00 / 1.12 | 5.33, 16.08, 2.68 | 1.42, 0.99, 0.99 |
| qruov3q31l10v890m100shake | 38.0 / 8.08 | 45.7 / 4.30 | 6.60 / 2.79 | 4.70, 10.63, 2.37 | 1.55, 1.46, 1.72 |
| qruov3q7l10v1100m140aes | 125.3 / 20.4 | 103.2 / 7.02 | 14.2 / 3.54 | 6.13, 14.71, 4.01 | 1.36, 1.02, 0.99 |
| qruov3q7l10v1100m140shake | 134.2 / 24.5 | 104.5 / 11.2 | 22.7 / 7.61 | 5.47, 9.34, 2.98 | 1.49, 1.43, 1.64 |
| qruov5q127l3v306m105aes | 15.6 / 4.54 | 2.35 / 0.91 | 1.25 / 0.32 | 3.43, 2.59, 3.94 | 1.29, 1.59, 0.98 |
| qruov5q127l3v306m105shake | 17.4 / 5.47 | 4.34 / 1.87 | 3.24 / 1.25 | 3.18, 2.33, 2.58 | 1.44, 1.88, 1.88 |
| qruov5q127l10v1040m110aes | 55.9 / 9.51 | 60.6 / 3.21 | 3.39 / 1.21 | 5.88, 18.86, 2.81 | 1.42, 1.01, 0.98 |
| qruov5q127l10v1040m110shake | 60.9 / 12.0 | 66.8 / 5.61 | 8.51 / 3.60 | 5.09, 11.90, 2.37 | 1.58, 1.53, 1.80 |
| qruov5q31l3v324m114aes | 43.6 / 5.77 | 3.40 / 1.37 | 2.04 / 0.64 | 7.55, 2.49, 3.17 | 1.31, 1.54, 0.96 |
| qruov5q31l3v324m114shake | 46.5 / 7.00 | 5.95 / 2.61 | 4.61 / 1.84 | 6.65, 2.28, 2.51 | 1.49, 1.81, 1.78 |
| qruov5q31l10v1120m120aes | 50.3 / 11.5 | 76.3 / 4.72 | 5.69 / 2.11 | 4.36, 16.16, 2.70 | 1.39, 0.99, 1.01 |
| qruov5q31l10v1120m120shake | 56.9 / 14.6 | 83.4 / 7.77 | 12.4 / 5.32 | 3.90, 10.73, 2.33 | 1.57, 1.49, 1.70 |
| qruov5q7l10v1490m190aes | 249.9 / 54.1 | 250.3 / 16.9 | 34.8 / 8.66 | 4.62, 14.82, 4.01 | 1.37, 1.04, 1.00 |
| qruov5q7l10v1490m190shake | 271.0 / 64.1 | 262.8 / 26.9 | 55.8 / 18.6 | 4.23, 9.77, 3.00 | 1.49, 1.48, 1.65 |

This crate is faster everywhere. Against 0.1.2, key generation takes 1.29 to 1.58 times less time,
evaluating the upper triangle of P1 only and each plane of P3 as one product. Signing with ℓ = 3
takes 1.40 to 1.88 times less, one elimination of m + 1 columns when L has rank m and the rows laid
out by transposes. The SHAKE instances, whose streams are now expanded two at a time with `EOR3`,
`RAX1`, `XAR` and `BCAX`, also sign with ℓ = 10 in 1.43 to 1.53 times less time and verify in 1.64
to 1.90 times less. With AES, signing with ℓ = 10 and verification take 0.96 to 1.04 times the time
of 0.1.2. Signing with ℓ = 10 is 9.3 to 18.9 times faster than the package's: its signing
(`qruov_common_sign_scalar`, the same in its reference and portable optimized code) multiplies ring
elements in scalar loops over their coefficients (`fql_dot`), where this crate forms the products as
vectorized F_q dot products, which is probably the difference. With ℓ = 3 signing is 1.74 to 2.73
times faster. Key generation is 2.39 to 7.55 times faster, both sides multiplying in the evaluation
domain. Verification is 2.33 to 4.03 times faster, 2.68 to 4.03 with AES, the package computing
SHAKE128 one state at a time. These are 0.1.3's measurements. Against 0.1.3, this version takes 0.87
to 0.94 times the time for key generation, its transform taking 32 elements a pass, and 0.95 to 1.01
times for signing and verification (the ten instances of category 1, alternated in one program, the
medians, a load average of 3.2 to 3.9, 2026-12-11: signing of `qruov1q31l3v165m60aes` came out at
1.08 times the time by the median in that run, disturbed, and at 0.95 in two runs again), and 0.05
to 0.55 times the time of the package's build in every operation.

On x86-64 (AMD EPYC Milan, a shared machine at a load average of 145 to 147 from other users, rustc
1.100.0, gcc 13.3 for the package, measured on 2026-12-11), for the ten instances of category 1,
`qruov3q127l3v228m78aes` and `qruov5q127l3v306m105aes`, this version and 0.1.3 interleaved in one
program and the medians of their alternated runs, glibc's thresholds for `mmap` and for trimming the
heap raised as in quadric-mayo's measurements: key generation takes 1.24 to 1.71 times less time
than in 0.1.3, signing with AES 1.09 to 2.29 times less, and verification with AES 1.15 to 1.75
times less, but 1.03 times as long for `qruov1q127l3v156m54aes`. The SHAKE instances sign with ℓ = 3
in 1.23 to 1.46 times less time, with ℓ = 10 in 1.22 and 1.28 times less but in 1.08 times the time
for `qruov1q31l10v600m70shake`, and verify in 0.89 to 1.01 times the time of 0.1.3. Their times
depend on the placement of the code, by up to 30 % between builds of the same sources (0.1.3's own
times in the same program moving alike): built with every function and loop aligned to 64 bytes,
`qruov1q7l10v740m100shake` signed in 0.79 times the time of 0.1.3 instead of 1.10 times (an earlier
build of 0.1.4). Against the package's AVX2 build (`Optimized_Implementation/avx2`, the median of 11
runs of each operation, before and after those of the crate, the two within 5.5 % but for
`qruov1q127l3v156m54aes`, 6.4 % for key generation and 10 % for verification), the SHAKE instances
take 0.40 to 0.54 times its time for verification, 0.44 to 0.83 for signing and 0.60 to 0.91 for key
generation. With AES this crate takes 0.71 to 0.99 times its time for verification but 1.04 to 1.14
for `qruov1q127l3v156m54aes`, 0.79 to 0.98 for signing, and 0.89 to 0.95 for key generation but 0.96
to 1.02 for `qruov1q127l3v156m54aes`, within the spread of the package's two runs. (The package
samples the public matrices with shuffle masks looked up in tables of 2 MB, where this crate
computes its shuffles.)

On x86-64 with AVX-512 (an AMD EPYC 9B14, Zen 4, in a Google Cloud c3d-standard-8 instance with
nothing else running, rustc 1.100.1, gcc 15.2 for the package, the dependencies at the versions of
the repository's lock, 0.1.5 as published, measured on 2026-12-14), the AVX-512 code against
its own AVX2 code (`--cfg quadric_qruov_backend="avx2"` in a copy of the same sources, the two
interleaved in one program call by call, every function and loop aligned to 64 bytes, glibc's
thresholds raised, the medians, each instance under five layouts of the heap) took 0.67 to 0.86
times the time for key generation with AES, 0.74 to 0.88 for signing and 0.63 to 0.76 for
verification, and with SHAKE 0.63 to 0.75, 0.61 to 0.71 and 0.56 to 0.58. With `constant-time`,
which keeps VNNI off secrets, it took 0.93 to 0.98, 0.81 to 0.90 and 0.64 to 0.76 with AES, and 0.79
to 0.85, 0.62 to 0.71 and 0.55 to 0.58 with SHAKE. The AVX2 code moves with the layout of the heap,
the SHAKE instances by up to 2.4 times and the AES ones by up to 1.42 times, the AVX-512 code by
1.9 % in the median cell (1.2 % with `constant-time`) and by 32 % in one, the signing of
qruov3q127l10v820m90shake under one layout, which ran at its usual time under the same layout in the
program against 0.1.4 below: the ratios take each side at its best layout. Most of the gain of AES
comes from keeping its counters in a register (VAES on 256-bit registers then ran at 18.7 to 19.2
GB/s, on 512-bit ones 19.8 to 22.1, against 14.7 to 15.2 in 0.1.4).

Against 0.1.4 from crates.io on the same instance (2026-12-14, nothing else running, vCPU 2, the two
in one program, alternated call by call, every function and block not reached by fallthrough aligned
to 64 bytes on both sides, glibc's thresholds raised, the medians under five layouts of the heap,
all 30 instances), where 0.1.4, which has no AVX-512 code, runs its AVX2 code, 0.1.5's
default build takes 0.67 to 0.87 times its time for key generation with AES, 0.74 to 0.88 for
signing and 0.64 to 0.77 for verification, and with SHAKE 0.58 to 0.75, 0.48 to 0.70 and 0.42 to
0.57. With `constant-time` it takes 0.92 to 0.97 for key generation with AES, 0.80 to 0.90 for
signing and 0.64 to 0.79 for verification, and with SHAKE 0.69 to 0.85, 0.49 to 0.70 and 0.42 to
0.57.

Against the package's AVX2 build at its best, with its own flags or with `-march=native` (which
turns on its VNNI code: `VPDPBUSD` on its secret values too), the median of 11 runs before and
after, this version (on another instance of the same type, 2026-12-16, rustc 1.100.1, gcc 15.2, the
crate's time the median over five layouts of the heap of its medians) takes 0.23 to 0.45 times the
package's time for the SHAKE instances in its default build and 0.23 to 0.47 with `constant-time`.
With AES the default build takes 0.58 to 0.79 times its time for key generation, 0.67 to 0.89 for
signing and 0.44 to 0.85 for verification. With `constant-time`, which keeps VNNI off secrets
(`VPMADDUBSW` and `VPMADDWD` against the package's `VPDPBUSD`), key generation with AES takes 0.75
to 0.91 times the package's time with ℓ = 3 and 0.70 to 0.84 with ℓ = 10, where 0.1.6, measured in
the same runs, took 1.07 to 1.16 and 0.85 to 1.01: this version's key generation takes fewer
products (below). Signing with AES takes 0.71 to 0.89 and verification 0.44 to 0.84.

| instance | default build ÷ the package: keygen, sign, verify | with `constant-time` ÷ the package: keygen, sign, verify |
|---|---|---|
| qruov1q127l3v156m54aes | 0.78, 0.83, 0.85 | 0.91, 0.88, 0.84 |
| qruov1q127l3v156m54shake | 0.42, 0.31, 0.24 | 0.47, 0.32, 0.24 |
| qruov1q127l10v540m60aes | 0.78, 0.81, 0.68 | 0.82, 0.83, 0.68 |
| qruov1q127l10v540m60shake | 0.45, 0.36, 0.23 | 0.47, 0.37, 0.23 |
| qruov1q31l3v165m60aes | 0.79, 0.70, 0.68 | 0.85, 0.73, 0.71 |
| qruov1q31l3v165m60shake | 0.41, 0.29, 0.23 | 0.44, 0.29, 0.23 |
| qruov1q31l10v600m70aes | 0.78, 0.86, 0.68 | 0.81, 0.89, 0.68 |
| qruov1q31l10v600m70shake | 0.43, 0.36, 0.24 | 0.43, 0.37, 0.24 |
| qruov1q7l10v740m100aes | 0.79, 0.77, 0.54 | 0.84, 0.79, 0.54 |
| qruov1q7l10v740m100shake | 0.45, 0.33, 0.23 | 0.47, 0.33, 0.23 |
| qruov3q127l3v228m78aes | 0.59, 0.73, 0.66 | 0.76, 0.80, 0.66 |
| qruov3q127l3v228m78shake | 0.37, 0.29, 0.23 | 0.45, 0.30, 0.23 |
| qruov3q127l10v820m90aes | 0.67, 0.89, 0.51 | 0.76, 0.89, 0.51 |
| qruov3q127l10v820m90shake | 0.41, 0.35, 0.23 | 0.45, 0.36, 0.23 |
| qruov3q31l3v246m87aes | 0.65, 0.67, 0.61 | 0.76, 0.71, 0.61 |
| qruov3q31l3v246m87shake | 0.39, 0.28, 0.23 | 0.44, 0.29, 0.23 |
| qruov3q31l10v890m100aes | 0.67, 0.80, 0.65 | 0.72, 0.80, 0.65 |
| qruov3q31l10v890m100shake | 0.39, 0.34, 0.23 | 0.41, 0.34, 0.23 |
| qruov3q7l10v1100m140aes | 0.73, 0.77, 0.57 | 0.80, 0.77, 0.57 |
| qruov3q7l10v1100m140shake | 0.43, 0.33, 0.23 | 0.45, 0.33, 0.23 |
| qruov5q127l3v306m105aes | 0.58, 0.67, 0.54 | 0.77, 0.73, 0.53 |
| qruov5q127l3v306m105shake | 0.38, 0.28, 0.23 | 0.46, 0.29, 0.23 |
| qruov5q127l10v1040m110aes | 0.66, 0.77, 0.44 | 0.74, 0.79, 0.44 |
| qruov5q127l10v1040m110shake | 0.40, 0.34, 0.23 | 0.44, 0.34, 0.23 |
| qruov5q31l3v324m114aes | 0.65, 0.69, 0.65 | 0.75, 0.73, 0.65 |
| qruov5q31l3v324m114shake | 0.39, 0.27, 0.24 | 0.44, 0.28, 0.24 |
| qruov5q31l10v1120m120aes | 0.66, 0.75, 0.63 | 0.70, 0.78, 0.63 |
| qruov5q31l10v1120m120shake | 0.38, 0.32, 0.23 | 0.40, 0.33, 0.23 |
| qruov5q7l10v1490m190aes | 0.70, 0.79, 0.53 | 0.76, 0.80, 0.53 |
| qruov5q7l10v1490m190shake | 0.43, 0.33, 0.23 | 0.45, 0.33, 0.23 |

On the other paths, against 0.1.4 from crates.io with the same driver (the twelve instances of the
earlier tables, each side's medians, final ÷ 0.1.4): on the Apple M4 (rustc 1.100.1, two layouts of
the heap, load average 3.1 to 4.0, 2026-12-13, the AArch64 code unchanged since) 0.1.5 takes 0.99 to
1.01 times 0.1.4's time with the default features and 0.98 to 1.01 with `constant-time`. On x86-64
without AVX2, the SSE2 code (`--cfg quadric_qruov_backend="sse2"` on the EPYC, each side at the best
of four layouts of the heap, 2026-12-13) against 0.1.4's portable path there (its `portable` cfg),
key generation takes 0.63 to 0.76 times the time with AES and 0.74 to 0.80 with SHAKE, signing 0.68
to 0.85 and 0.80 to 0.94, verification 0.81 to 0.87 and 0.92 to 1.01, in both builds. The AES
instances' ratios hold both the products and the AES (0.1.4's `portable` cfg took the `aes` crate,
0.1.5's `sse2` cfg this crate's AES-NI code, as each runs on such a processor), and the 1.01,
verification of qruov1q7l10v740m100shake, is code that the constant-time build shares at 0.93. With
AVX2 (the EPYC, each side at the best of eight layouts of the heap for the AES instances and of
sixteen for the SHAKE instances, whose medians move with the layout of the heap and with the build
by up to two times, 2026-12-14) 0.1.5 takes 0.987 to 1.011 times 0.1.4's time, 1.0005 on average
(key generation 1.001, signing 1.002, verification 0.999), 43 of the 72 cells above 1.000 and 9
above 1.005, at most 1.011 (key generation of qruov1q127l3v156m54shake), where cells within 1 to 2 %
of 1.00 are not resolved on that shared machine (the same cell moved by up to 0.04 between two runs
of the day before). Cachegrind counts 1.0001 to 1.0032 times 0.1.4's instructions for these cells
(1.0009 on average): the public sampler no longer detects the backend for each stream (2,000 to
4,000 instructions fewer an operation than the day before), and what is left is this crate's sponge,
the dispatch and the forms of loops that LLVM chose, the most in verification and signing with ℓ = 3
(0.07 to 0.32 % and 0.09 to 0.22 %), and signing with ℓ = 10 executes 0.03 to 0.11 % more (0.02 to
0.07 % fewer the day before: `qr::sign_system` itself takes more, by one instruction an element of
the transpose of P2 inlined into it, a reload that the register allocator placed in that loop, which
0.1.6 takes out of it, below). On i686 (the EPYC, through a 32-bit glibc of its own, each
side at the best of four layouts) 0.1.5 takes 0.744 to 0.998 times 0.1.4's time, every cell below
1.000: key generation 0.74 to 0.83 with AES and 0.87 to 0.91 with SHAKE, signing 0.79 to 0.92 and
0.95 to 0.98, verification 0.94 to 0.97 and 1.00 (0.996 to 0.998), with the dot products on the even
and the odd bytes (with the bytes unpacked, key generation had taken up to 1.02). The pure portable
code, which `--cfg quadric_qruov_backend="portable"` forces on both sides for their tests, takes
0.80 to 1.02 times 0.1.4's (two layouts), with and without `constant-time`: that is not the code of
any processor in a build without that cfg.

Version 0.1.6 signs with ℓ = 10 in less time than 0.1.5: the loops that lay out P1 and P2 of each
equation for it are functions of their own, never inlined, whose copies of whole elements check no
bound in their loops. In 0.1.5 the transpose of P2, inlined into `qr::sign_system`, took one
instruction an element more than the code before its last change, a reload that the register
allocator had placed in that loop. Against 0.1.5 from crates.io, with the driver above (the two in
one program, alternated call by call, every function and block not reached by fallthrough aligned to
64 bytes on both sides, the twelve instances of the earlier tables, the default features and
`constant-time`, each side at the best of its medians over the layouts of the heap, rustc 1.100.1,
2026-12-14), 0.1.6 takes these times of 0.1.5's, the two builds alike:

| machine and path | signing, ℓ = 10, AES | signing, ℓ = 10, SHAKE | key generation, verification, signing with ℓ = 3 |
|---|---|---|---|
| Apple M4 (two layouts, load average 2.3 to 4.0) | 0.894 to 0.935 | 0.940 to 0.959 | 0.987 to 1.005 |
| AMD EPYC Milan with AVX2 (eight layouts with AES, sixteen with SHAKE) | 0.915 to 0.926 | 0.957 to 0.960 | 0.995 to 1.005 |
| AMD EPYC Milan, i686 with SSE2 (four layouts) | 0.948 to 0.953 | 0.990 to 0.992 | 0.993 to 1.003 |
| AMD EPYC 9B14 with AVX-512 (five layouts, nothing else running) | 0.888 to 0.896 | 0.932 to 0.935 | 0.994 to 1.005 |

On the EPYC Milan, a shared machine at a load average of 117 to 123 from other users, the runs had
32 cores to themselves. Cachegrind counts 0.859 to 0.871 times 0.1.5's instructions for signing with
ℓ = 10 and AES and 0.922 to 0.926 with SHAKE on the AVX2 path, and the same counts in the other
cells but one (verification of qruov3q127l3v228m78aes, 0.9999), whose differences of time are
therefore the placement of the code. On i686 it counts 0.988 to 0.990 for signing with ℓ = 10 and
SHAKE and 1.0000 to 1.0005 for the other cells of SHAKE. The cells of AES there move with the `aes`
crate's software AES, which expands the public matrices under Valgrind (its 32-bit x86 reports no
AES-NI, and run natively the `aes` crate takes AES-NI where the processor has it) and which each
side's codegen units compile apart: 0.953 to 0.981 of 0.1.5's instructions in every operation, at
the same times.

Version 0.1.7 generates keys with fewer products than 0.1.6
([Side channels](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md)): the
product by P1 takes its lower triangle only, and the planes of P3 come from `Zᵀ = Gᵀ·S'` and its
transpose, where 0.1.6 multiplied S'ᵀ by the whole P1 and took a dot product of two rows of 2V
elements for each entry of P3. The expansion of the secret key no longer evaluates P2, which it
never read. On x86-64 processors with AVX2 but without AVX-512 VBMI2 verification takes the
rejection sampling of P1 and P2 into its dot products: each block of 32 bytes of a stream goes into
`VPMADDUBSW` with its replacements in registers, never stored and read again, and for q = 127 a pair
of blocks with at most one byte to reject (91 % of the pairs) takes that byte's replacement by one
broadcast. AES-128-CTR keeps its counters in a register on AES-NI and on VAES with 256-bit registers
too, as on 512-bit ones. The keys and the signatures are the same bytes. Against 0.1.6 from
crates.io, with the driver above (the two in one program, alternated call by call, every function
and block not reached by fallthrough aligned to 64 bytes on both sides, the default features and
`constant-time`, each side at the best of its medians over the layouts of the heap, rustc 1.100.1,
2026-12-16), 0.1.7 takes these times of 0.1.6's, the two builds together:

| machine and path | key generation, AES | key generation, SHAKE | expansion of the secret key | signing | verification |
|---|---|---|---|---|---|
| Apple M4 (the twelve instances, two layouts, the geometric mean of two runs, load average 5.0 to 8.1) | 0.841 to 0.933 | 0.925 to 0.946 | 0.920 to 0.955 | 0.991 to 1.009 | 0.991 to 1.014 |
| AMD EPYC Milan with AVX2 (the twelve instances, four layouts with AES, sixteen with SHAKE) | 0.675 to 0.857 | 0.794 to 0.919 | 0.927 to 0.994 | 0.947 to 1.003 | 0.753 to 1.002 |
| AMD EPYC Milan, i686 with SSE2 (the twelve instances, four layouts) | 0.859 to 0.942 | 0.928 to 0.969 | 0.935 to 0.979 | 0.996 to 1.001 | 0.992 to 1.007 |
| AMD EPYC 9B14 with AVX-512 (all 30 instances, five layouts, nothing else running) | 0.663 to 0.922 | 0.722 to 0.943 | 0.928 to 0.974 | 0.985 to 1.014 | 0.988 to 1.013 |

On the AMD EPYC Milan with AVX2 verification takes 0.753 to 0.905 times 0.1.6's time with AES and
0.967 to 1.002 with SHAKE, whose time Keccak takes, and signing, which expands P1 and P2 too, 0.947
to 0.974 with AES. There verification of qruov1q127l3v156m54aes takes 61.7 to 62.4 µs, 0.88 times
the 70.3 to 70.4 µs of the package's AVX2 build with its own flags, where 0.1.6's code took 78.8 to
80.5 µs, 1.12 to 1.15 times (the medians of 2,001 calls, three runs alternated on one core at a load
average of 87 to 97 from other users). Cachegrind counts 909,239 instructions for one verification,
where the package takes 791,222 and 0.1.6 1,136,285 (on the AES-NI path, as Valgrind hides VAES).
The other paths verify with 0.1.6's code (VBMI2's sampler and VNNI's dot products on the AMD EPYC
9B14), and their cells above 1.000, as SHAKE's on the EPYC Milan, are the spread of runs of the same
code: verification of qruov1q127l10v540m60aes in the default build on the AMD EPYC 9B14 read 1.013
(1.014 in the run of 0.1.7's key generation alone), signing of qruov3q127l10v820m90aes there 1.014
in the default build and 0.985 with `constant-time`, verification of qruov1q31l10v600m70aes on the
Apple M4 1.014 in the default build and 0.991 with `constant-time`, the same code. One cell is not
spread: on the Apple M4 at rest (four layouts of the heap, a load average of 1.95 to 2.59,
2026-12-16) verification of qruov1q127l10v540m60aes takes 1.018 times 0.1.6's time in the default
build and 1.011 with `constant-time`, each side at the best of its medians, and 1.006 to 1.009 by
the fastest calls of each layout, where qruov1q31l10v600m70aes reads 0.998 to 1.018 and 0.984 to
1.000 over the layouts and qruov1q31l3v165m60aes 0.995 to 1.003. The M4's functions of verification
are 0.1.6's instructions (the dot products, the sampler and AES-128-CTR byte for byte), with a call
of a few instructions more for each equation, so the difference is most likely the placement of the
code, accepted. On the AMD EPYC 9B14 key generation takes 0.663 to 0.902 of 0.1.6's time with
`constant-time` and 0.716 to 0.943 in the default build, whose products take VNNI on secrets there.
On the EPYC Milan, a shared machine at a load average of 86 to 107 from other users, each run had a
core to itself, and the SHAKE instances move there with the layout of the heap (a process runs one
side or the other about 1.3 times slower, at random), hence sixteen layouts for them. Cachegrind
counts 0.742 to 0.937 times 0.1.6's instructions for key generation on the AVX2 path (0.742 to 0.909
with AES, 0.809 to 0.937 with SHAKE, all 30 instances, both builds, before the AES counters, which
take off another 1.5 % for qruov1q127l3v156m54aes) and 0.940 to 0.995 for the expansion.

Version 0.1.8 changes the code that x86 and x86-64 run in one place: the sums of the evaluation of
key generation on processors without AVX2 and on i686 are SSE2 code of this crate's
([Side channels](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md)).
Elsewhere the change of the crate's code moves generic code between codegen units (a few
instructions of the Keccak permutations, and the aes crate's VAES code, which never runs here, this
crate's own AES code taking every processor with AES-NI), the AArch64 builds compile as 0.1.7's, and
the other targets change only the forms of their reductions and masks. Against 0.1.7 from crates.io,
with the driver above (the two in one program, alternated call by call, every function and block not
reached by fallthrough aligned to 64 bytes on both sides, eight of the twelve instances of the
earlier tables, the default features and `constant-time`, each side at the best of its medians over
four layouts of the heap, rustc 1.100.1, 2026-12-17), and an A/A run of the same tree against a copy
of itself under another name, 0.1.8 takes these times of 0.1.7's on the AMD EPYC Milan, the two
builds together:

| path | key generation | expansion of the secret key | signing | verification | A/A, every cell |
|---|---|---|---|---|---|
| AVX2 | 0.988 to 1.013 | 0.993 to 1.002 | 0.996 to 1.004 | 0.997 to 1.003 | 0.998 to 1.023 |
| SSE2 (`--cfg quadric_qruov_backend="sse2"`) | 0.967 to 0.994 | 0.984 to 0.998 | 0.997 to 1.005 | 0.995 to 1.003 | 0.995 to 1.006 |
| i686 with SSE2 | 0.956 to 0.997 | 0.976 to 0.997 | 0.997 to 1.001 | 0.993 to 1.005 | 0.995 to 1.007 |

The machine was shared at a load average of 110 to 127 from other users, the runs on one core. The
1.013 and 1.010 of AVX2 are key generation of qruov1q127l3v156m54aes and its SHAKE twin without
`constant-time` (0.991 and 0.994 with it): Cachegrind counts the same instructions there, 31,775,051
for a run of three key generations of the AES instance after one key generation and one signature
against 0.1.7's 31,775,234 (the SHAKE instance and `constant-time` alike, and slightly fewer for
signing and verification), so the difference is the placement of the code.

The unit test `stack_wipe_covers_the_frames` (side-channel-toolkit's `stack_depth`, in a release
build without `zeroize`) measured this version's stack on 2026-12-16, the most over all instances,
the matrices being on the heap. On the Apple M4 key generation writes at most 4,080 bytes, signing
4,688, the expansion of the secret key 3,696 and signing with it 2,512. On the AMD EPYC Milan of the
tables above, with AVX2, key generation writes at most 13,504 bytes, the expansion 13,120, signing
4,936 and signing with an expanded key 4,808 (0.1.8: 13,408, 13,024, 4,936 and 4,808, 2026-12-17).
On the AMD EPYC 9B14, with AVX-512, they write 13,488, 13,104, 4,920 and 4,752. On both, key
generation holds on its stack the table of weights of the transform's AVX2 code, 8,832 bytes as
declared (23 rows of 12 pairs of 256-bit registers). The test fails if a figure comes within 8 KiB
of the 32 KiB wipe, which is 2.4 times the largest.
