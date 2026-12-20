# quadric-uov: Performance

Part of the documentation of quadric-uov, whose
[README](https://github.com/votura-io/quadric/blob/main/uov/README.md) gives the overview.

Apple M4 (macOS 27.2.1, rustc 1.100.1), measured on 2026-12-10. Rust: the median of criterion's
point estimates over three runs per build (`cargo bench -p quadric-uov --bench uov -- 'uov-I[ps]/'`,
criterion's `--warm-up-time 1 --measurement-time 3`, with `--features constant-time` for the second
column). C: each run the median of 50 key generations and 2000 signatures and verifications of the
package's reference and NEON implementations, Apple clang 21.0.0 `-O3`
(`sh tools/bench/bench_ref.sh <UOV-R3> <scratch>` builds them). Three runs of each, alternated (this
crate, with `constant-time`, C, C, with `constant-time`, this crate, this crate, with
`constant-time`, C, all from one directory), load average 2.3 to 4.0, in two passes: for each cell
the tables take the pass whose three runs agree better, within 5 % in 59 of the 64 cells and within
7.4 % in all.

| uov-Ip | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 337.7 µs | 330.3 µs | 13,635 µs | 442.0 µs |
| signing (expanded key) | 11.0 µs | 15.5 µs | 217.0 µs | 13.8 µs |
| signing from the seed (pkc-skc) | 40.5 µs | 45.1 µs | 2,282 µs | 57.8 µs |
| verification (expanded key) | 8.8 µs | 8.8 µs | 32.5 µs | 13.3 µs |
| verification (compressed key) | 21.6 µs | 21.6 µs | 1,797 µs | 28.2 µs |
| expansion of the public key | 13.8 µs | 13.9 µs |  |  |

The C reference is portable C with a software AES. The NEON build uses the AES instructions, like
this crate. Since 0.2.0 the products of key generation and of the expansion of a secret key take
each entry of `S`, and each row of `Oᵀ S`, as one sum in registers, two or four of them together
over the same entries of `P1` or `S`, so that each entry is loaded and split into nibbles once for
them. Key generation takes 1.31 times less time than in the NEON build, signing with the expanded
key 1.25 times less, signing from the seed 1.43 times less, and verification 1.52 (expanded key) and
1.31 (compressed key) times less. Signing with the expanded key takes 1.18 times less time than in
0.2.2, the elimination scaling the pivot row by an inverse looked up in registers. The feature
`constant-time` costs signing 41 % (11 % from the seed), and the other operations differ by up to
2.2 % either way between the two builds.

uov-Is, in the same runs:

| uov-Is | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 526.7 µs | 510.5 µs | 7,178 µs | 788.6 µs |
| signing (expanded key) | 13.7 µs | 15.3 µs | 76.7 µs | 21.3 µs |
| signing from the seed (pkc-skc) | 48.4 µs | 50.2 µs | 2,454 µs | 71.1 µs |
| verification (expanded key) | 9.8 µs | 9.8 µs | 20.9 µs | 11.6 µs |
| verification (compressed key) | 25.2 µs | 25.2 µs | 2,242 µs | 29.9 µs |
| expansion of the public key | 25.2 µs | 25.7 µs |  |  |

Key generation takes 1.50 times less time than in the NEON build, signing 1.56 times less (1.47 from
the seed) and verification 1.18 (expanded key) and 1.19 (compressed key) times less. Against 0.2.2,
which kept the elements of GF(16) one a byte inside, measured again after the alignment of the key
buffers (two runs of each alternated), signing takes 1.36 times less time (1.37 from the seed),
verification with the compressed key 1.24 times less and key generation 1.14 times less, and the
expansion of the public key 1.10 times as long. The table's expansion of the public key is this
version's, the median of five processes of the comparison with 0.2.4 below (2026-12-15), not
criterion's: 0.2.3 took 27.4 µs here (26.9 with `constant-time`), and since 0.2.4 the expansion
takes 0.89 to 0.90 times 0.2.3's time (the two versions in one process, alternated call by call).
The feature `constant-time` costs signing 12 % here (4 % from the seed), and the other operations
differ by up to 3.1 % either way.

On x86-64 the crate was measured on an AMD EPYC Milan (Zen 3) virtual machine shared with other
users, under a load average of 99 to 115, so the times are slower than on an idle machine and only
their ratios carry over (Ubuntu 24.04, rustc 1.100.0, 2026-12-10, glibc's thresholds for `mmap` and
for trimming the heap raised as in quadric-mayo's measurements). Three rounds alternated per set
(the package's AVX2 build, this crate, 0.2.2 and `oqs`, then in the reverse order, then again, all
from one directory), and the median of the three runs of each: criterion's
`--warm-up-time 1 --measurement-time 3` for Rust, the median of 50 key generations and 2000
signatures and verifications per run for C. The three runs agree within 5 % in 48 of the 55 cells.
Of the other seven, two are this crate's (5.2 and 5.7 %), and five, four of `oqs` and one of C, have
one run off, their median being one of the two others. The crate runs AVX2 there, and VAES for the
expansion of `P1 ‖ P2`. The C column is the package's AVX2 build (gcc 13.3 `-O3 -mavx2 -maes`, the
crate's `tools/bench/bench_ref.c`, OpenSSL 3.0 for randomness), and `oqs` the `oqs` crate 0.11.0
(liboqs 0.13.0, the UOV of round 2, whose smaller parameters take about 17 to 24 % less work in key
generation, an estimate from `v²·o·m`, without uov-Is in this comparison).

| x86-64 | this crate | C AVX2 | oqs (round 2) |
|---|---|---|---|
| uov-Ip key generation | 517.0 µs | 832.6 µs | 681.4 µs |
| uov-Ip signing (expanded key) | 21.7 µs | 28.0 µs | 26.1 µs |
| uov-Ip signing from the seed | 76.6 µs | 128.1 µs | 472.4 µs |
| uov-Ip verification (expanded key) | 16.4 µs | 18.8 µs | 22.7 µs |
| uov-Ip verification (compressed key) | 38.3 µs | 54.8 µs | 65.3 µs |
| uov-Is key generation | 691.0 µs | 1,092 µs |  |
| uov-Is signing (expanded key) | 23.0 µs | 26.9 µs |  |
| uov-Is signing from the seed | 80.9 µs | 120.3 µs |  |
| uov-Is verification (expanded key) | 17.4 µs | 13.9 µs |  |
| uov-Is verification (compressed key) | 42.1 µs | 58.8 µs |  |
| uov-III key generation | 3,018 µs | 4,479 µs | 3,838 µs |
| uov-III signing (expanded key) | 60.0 µs | 75.9 µs | 73.8 µs |
| uov-III signing from the seed | 243.4 µs | 393.9 µs | 2,516 µs |
| uov-III verification (expanded key) | 49.8 µs | 63.7 µs | 83.0 µs |
| uov-III verification (compressed key) | 125.7 µs | 215.2 µs | 270.1 µs |
| uov-V key generation | 7,467 µs | 12,643 µs | 9,713 µs |
| uov-V signing (expanded key) | 116.1 µs | 156.8 µs | 138.6 µs |
| uov-V signing from the seed | 488.6 µs | 778.7 µs | 5,707 µs |
| uov-V verification (expanded key) | 82.9 µs | 106.0 µs | 135.5 µs |
| uov-V verification (compressed key) | 258.8 µs | 482.0 µs | 585.6 µs |

This crate takes less time than the C AVX2 build in every cell but one, by 1.15 to 1.86 times, and
less than `oqs` in every cell, by 1.19 to 2.26 times and by 6.2 to 11.7 times when signing from the
seed. The exception is the verification of uov-Is with the expanded key, 1.25 times as long as in
the C build (17.4 against 13.9 µs): the package's public map adds each entry into one of sixteen
buckets chosen by the product of the point's two elements, an address that depends on the point, and
skips the rows of its zero elements, where this crate's map takes the same steps for every point, as
a signature that its holder keeps secret needs.

Against 0.2.2 in the same runs, this version signs in 1.15 (uov-Ip), 1.58 (uov-Is), 1.07 (uov-III)
and 1.05 (uov-V) times less time, signs from the seed in 1.04, 1.52, 1.04 and 1.05 times less,
generates keys in 0.99, 1.28, 1.13 and 1.07 times less, and verifies uov-Is with the compressed key
in 1.43 times less, the other operations within 0.99 to 1.10. Part of the difference for uov-III and
uov-V is where the key sits: this version starts its matrices at a multiple of 128 bytes, while
0.2.2 keeps them where the allocator puts them, which moved its signing of uov-III between 65 and
75 µs over eight placements of the key on the same machine, and glibc by default puts them at one of
the slowest.

On x86-64 with AVX-512 and GFNI the crate was measured on an AMD EPYC 9B14 (Zen 4), a Google Cloud
c3d-standard-8 instance that ran nothing else (Ubuntu 26.04, rustc 1.100.1, gcc 15.2, the
dependencies at the versions of the repository's lock), this version as published (2026-12-14), each
process pinned to one core whose other hardware thread stayed idle, glibc's thresholds raised as
above. The AVX-512 path ran in one process with the AVX2 path, a copy of the same sources with the
detection of AVX-512 turned off under another crate name, the two alternated call by call for one
second of calls a side per operation. The table gives the median, over five such processes with the
order of the sets rotated, of each side's median. Within one binary the two sit at different
addresses, which moved an A/B of identical code in an earlier round by up to 10 % for one operation.
The C columns are the package's AVX2 and GFNI builds (`Optimized_Implementation/avx2` and `gfni`,
gcc 15.2 `-O3` with the flags of their Makefiles and with `-march=native`, the faster of the two in
each cell), the median of three runs of `tools/bench/bench_ref.c`, each the median of 50 key
generations and 2000 signatures and verifications.

| AMD EPYC 9B14 | AVX2 path | AVX-512 path | AVX-512 / AVX2 | C AVX2 | C GFNI |
|---|---|---|---|---|---|
| uov-Ip key generation | 423.1 µs | 229.7 µs | 0.543 | 608.7 µs | 380.3 µs |
| uov-Ip expansion of the secret key | 282.3 µs | 152.1 µs | 0.539 |  |  |
| uov-Ip expansion of the public key | 18.8 µs | 17.9 µs | 0.953 |  |  |
| uov-Ip signing (expanded key) | 17.1 µs | 9.8 µs | 0.575 | 21.0 µs | 13.8 µs |
| uov-Ip signing from the seed | 60.8 µs | 38.2 µs | 0.628 | 101.4 µs | 91.0 µs |
| uov-Ip verification (expanded key) | 13.1 µs | 7.2 µs | 0.549 | 16.3 µs | 16.4 µs |
| uov-Ip verification (compressed key) | 30.5 µs | 23.5 µs | 0.769 | 46.4 µs | 46.4 µs |
| uov-Is key generation | 594.4 µs | 361.2 µs | 0.608 | 709.3 µs | 497.2 µs |
| uov-Is expansion of the secret key | 364.1 µs | 247.9 µs | 0.681 |  |  |
| uov-Is expansion of the public key | 35.9 µs | 34.1 µs | 0.951 |  |  |
| uov-Is signing (expanded key) | 16.2 µs | 11.1 µs | 0.680 | 18.7 µs | 16.2 µs |
| uov-Is signing from the seed | 59.5 µs | 42.9 µs | 0.721 | 100.3 µs | 90.4 µs |
| uov-Is verification (expanded key) | 13.5 µs | 12.6 µs | 0.933 | 12.2 µs | 12.3 µs |
| uov-Is verification (compressed key) | 32.6 µs | 24.9 µs | 0.764 | 49.6 µs | 49.7 µs |
| uov-III key generation | 2,530 µs | 1,298 µs | 0.513 | 3,359 µs | 2,123 µs |
| uov-III expansion of the secret key | 1,711 µs | 877.3 µs | 0.513 |  |  |
| uov-III expansion of the public key | 71.0 µs | 63.4 µs | 0.893 |  |  |
| uov-III signing (expanded key) | 55.5 µs | 29.5 µs | 0.532 | 61.6 µs | 44.7 µs |
| uov-III signing from the seed | 201.7 µs | 128.3 µs | 0.636 | 328.2 µs | 298.1 µs |
| uov-III verification (expanded key) | 40.7 µs | 22.8 µs | 0.561 | 49.4 µs | 49.8 µs |
| uov-III verification (compressed key) | 104.6 µs | 77.6 µs | 0.742 | 179.9 µs | 181.4 µs |
| uov-V key generation | 6,503 µs | 3,399 µs | 0.523 | 9,113 µs | 4,924 µs |
| uov-V expansion of the secret key | 4,027 µs | 2,169 µs | 0.539 |  |  |
| uov-V expansion of the public key | 162.8 µs | 143.8 µs | 0.883 |  |  |
| uov-V signing (expanded key) | 107.8 µs | 58.8 µs | 0.545 | 117.8 µs | 79.0 µs |
| uov-V signing from the seed | 423.2 µs | 281.6 µs | 0.665 | 654.6 µs | 537.7 µs |
| uov-V verification (expanded key) | 69.6 µs | 46.1 µs | 0.663 | 89.7 µs | 89.4 µs |
| uov-V verification (compressed key) | 217.6 µs | 166.2 µs | 0.764 | 397.2 µs | 399.4 µs |

The AVX-512 path takes 0.51 to 0.77 times the AVX2 path's time in every operation but two: the
expansion of the public key, AES-128-CTR on 512-bit VAES, 0.88 to 0.95, and the verification of
uov-Is with the expanded key, 0.93, whose rows of one element a byte take one `VPSHUFB` a register
on either path. In each cell the ratios of the five processes span at most 0.04, but for that
verification of uov-Is, 0.88 to 0.97. Against the faster of the package's builds on the same machine
this crate takes 0.42 to 0.74 times the time in every cell but that verification of uov-Is, 1.03
times the AVX2 build's (12.6 against 12.2 µs), for the bucketed public map described above. The
package's GFNI build, whose products and elimination over GF(256) use `GF2P8MULB` and over GF(16)
`GF2P8AFFINEQB`, is its faster build in key generation and signing, and within 2 % of its AVX2 build
in verification. Built with `--cfg quadric_uov_backend="avx2"`, the code of this version before the
hardening of the audited builds
([Side channels](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md)) took the
time of 0.2.4 within 2 % on that machine (2026-12-13), but for key generation of every set and the
expansion of a secret key of uov-Ip, uov-III and uov-V, where it took 0.88 to 0.98 times the time
(three processes, alternated as above). In a binary with both, their AVX2 elimination and products
by one scalar had the same mnemonics in the same counts, their sums of products the same but for the
branches, and their sums of several outputs at once, behind key generation and the expansion of a
secret key, other counts: the macro that makes them for every backend now also makes the AVX-512
ones.

Against 0.2.6, both with side-channel-toolkit 0.2.3, with a copy of this version under another crate
name in the same process as below (2026-12-17, rustc 1.100.1, the AMD EPYC Milan shared with other
users, five processes, 2 s a side, the median over the processes of each side's median, every
operation of every set): this version takes 0.993 to 1.004 times 0.2.6's time with AVX2 (0.990 to
1.011 with `constant-time`), 0.996 to 1.005 with SSSE3 (0.967 to 1.008) and 0.999 to 1.002 with SSE2
(0.990 to 1.017), against an A/A of 0.926 to 1.064, the cells outside it the key generation and the
expansion of a secret key of uov-Ip with SSSE3 and `constant-time`, 0.978 and 0.967. Cachegrind
counts the same instructions within 14 in every cell, of 0.17 to 208 million (AVX2 and SSSE3). Its
builds without `constant-time` compile as 0.2.6's, and those with it differ in the portable products
(CHANGELOG).

Against 0.2.4 and 0.2.5, the three and a copy of this version under another crate name (the A/A
control) in one process, their calls in turn and the order rotated every round (2026-12-15, rustc
1.100.1, the median over the processes of each side's median, the ratio of this version's to the
older one's in every operation of every set, without and with `constant-time`):

* AVX-512 and GFNI (AMD EPYC 9B14, the instance above, five processes, 1 s a side), where 0.2.4
  takes its AVX2 path: 0.486 to 0.948 without `constant-time` and 0.477 to 0.943 with it. Against
  0.2.5, whose products these are, 0.981 to 1.023, against an A/A of 0.977 to 1.036.
* AVX2 on the AMD EPYC 9B14 (`--cfg quadric_uov_backend="avx2"`, five processes, 1 s a side): 0.895
  to 1.020 without `constant-time` and 0.901 to 1.024 with it, against an A/A of 0.962 to 1.008, and
  with every function of both aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`) 0.886 to
  1.004 and 0.909 to 1.019. Key generation and the expansion of a secret key take 0.886 to 1.007 of
  0.2.4's time, with 0.908 to 0.943 of its instructions (Cachegrind, 0.2.5 0.990 to 1.034). Above
  1.01: signing uov-V, 1.02 (aligned 1.004 and 1.019), and the verification of uov-Is with the
  expanded key with `constant-time`, 1.024 (its processes 0.975 to 1.071, aligned 1.007), both the
  code of 0.2.5, whose own copy in the same processes these cells measure at up to 1.032.
* AVX2 on the AMD EPYC Milan (shared with other users, seven processes, 2 s a side): 0.941 to 1.042
  without `constant-time`, 0.923 to 1.052 with it and 0.925 to 1.027 aligned, against an A/A of
  0.949 to 1.059. Key generation and the expansion of a secret key take 0.925 to 1.033. The
  verification of uov-Is with the expanded key takes 1.03 to 1.05 there, aligned too, with 0.84
  times 0.2.4's instructions: the code of 0.2.5, which the 9B14 above runs at 0.2.4's time.
* SSSE3 (`"ssse3"`, both versions on it), on the AMD EPYC 9B14 (five processes, 1 s a side) and the
  Milan (seven processes, 2 s a side): key generation and the expansion of a secret key take 0.919
  to 0.970 of 0.2.4's time on the 9B14 and 0.929 to 0.982 on the Milan, with and without
  `constant-time` and aligned, and 0.884 to 0.983 of 0.2.5's, with 0.851 to 0.940 of 0.2.4's
  instructions (0.2.5: 1.023 to 1.041, and 1.05 to 1.07 of its time for uov-Is, uov-III and uov-V on
  the Milan). The other operations, the code of 0.2.5 but for the copies of the stream: 0.960 to
  1.062 on the 9B14 and 0.872 to 1.025 on the Milan, against A/A runs of 0.974 to 1.029. Above 1.02:
  signing uov-Ip on the 9B14, 1.045 to 1.062 (1.003 to 1.023 on the Milan) with 0.987 of 0.2.4's
  instructions and at most 1.010 of 0.2.5's time, signing uov-V with `constant-time` there, 1.022 to
  1.025, and three verification cells, each in one run (1.021 to 1.025). The verification of uov-Is
  with the expanded key, 1.05 in 0.2.5's measurement, takes 1.004 to 1.009 on the 9B14.
* The Apple M4 (NEON, five processes, 1 s a side): 0.962 to 1.014 without `constant-time` and 0.967
  to 1.011 with it, against an A/A of 0.995 to 1.012 and 0.995 to 1.026. Key generation and the
  expansion of the secret key take 0.986 to 0.995, the verifications 0.962 to 0.996 and signing
  0.979 to 1.010. Above 1.00: the expansion of the public key, 0.997 to 1.014, with 0.993 to 1.005
  times 0.2.4's instructions (`/usr/bin/time -l`), cells in which this version and its own copy
  measured 1.3 to 2.6 % apart with `constant-time`, and signing uov-Is without `constant-time`,
  1.010, with 0.972 of the instructions. Against 0.2.5 the expansion of the public key takes 0.970
  to 0.984 without `constant-time` (the copies of the stream, Changelog).
* x86-64 without SSSE3 and i686, where this version's code differs from 0.2.5's only in the copies
  of the stream: 0.2.5 against 0.2.4's portable products, 2026-12-13, rustc 1.100.0, seven processes
  as above:
  * x86-64 without SSSE3 (forced with `"sse2"`, against 0.2.4's portable products, which it takes
    there): 0.19 to 0.81 without `constant-time` and 0.14 to 0.94 with it, the expansion of the
    public key 0.59 to 1.00.
  * i686 (SSE2, against 0.2.4's portable products): 0.22 to 0.95 without `constant-time` and 0.24 to
    0.92 with it, the expansion of the public key, the AES of the public seed, 0.96 to 1.03.

On 32-bit x86 (i686, with SSE2) and on x86-64 processors without SSSE3 this version multiplies with
SSE2 where 0.2.4 took the portable products. The portable products, which `--cfg
quadric_uov_backend="portable"` forces, pass words through optimization barriers on x86
([Side channels](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md)): with
`constant-time` they take 1.03 to 1.9 times 0.2.4's time on x86-64 (one noisier cell 2.8) and 1.3 to
4.8 times on i686, and without it 0.55 to 1.18 times on x86-64 and 0.89 to 1.08 on i686.
