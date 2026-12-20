# quadric-mayo: Performance

Part of the documentation of quadric-mayo, whose
[README](https://github.com/votura-io/quadric/blob/main/mayo/README.md) gives the overview.

Apple M4 (macOS 27.2.1, rustc 1.100.1), measured on 2026-12-10. Rust: the median of criterion's
point estimates over three runs per build (`cargo bench -p quadric-mayo --bench mayo` with
criterion's `--warm-up-time 2 --measurement-time 4`, and `--features constant-time` for the second
column). C: the medians of 200 calls of each function of the package's `ref` and `neon` builds, as
its CMake files configure them with Apple clang 21.0.0 (`-O3 -mcpu=apple-m1`, AES with the ARMv8
instructions in both), and their median over three runs
(`sh tools/bench/bench_ref.sh <MAYO> <scratch>`). Three runs of each, alternated (this crate, with
`constant-time`, C, C, with `constant-time`, this crate, this crate, with `constant-time`, C, all
from one directory), load average 1.7 to 4.3, in two passes (a pass in between, under other load, is
left out): for each cell the tables take the pass whose three runs agree better, within 4.4 % in all
112 cells.

| MAYO_1 | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 24.2 µs | 24.7 µs | 237.7 µs | 30.1 µs |
| expansion of the secret key | 33.1 µs | 33.3 µs | 377.1 µs | 37.1 µs |
| expansion of the public key | 7.7 µs | 7.8 µs | 14.8 µs | 14.8 µs |
| signing (compact key) | 71.0 µs | 72.0 µs | 714.2 µs | 90.8 µs |
| signing (expanded key) | 46.9 µs | 48.1 µs | 418.4 µs | 57.2 µs |
| verification (expanded key) | 17.0 µs | 17.0 µs | 137.0 µs | 36.3 µs |
| verification (compact key) | 24.9 µs | 24.8 µs | 150.9 µs | 50.9 µs |

| the NIST API | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| MAYO_1 key generation | 24.2 µs | 24.7 µs | 237.7 µs | 30.1 µs |
| MAYO_1 signing | 71.0 µs | 72.0 µs | 714.2 µs | 90.8 µs |
| MAYO_1 verification | 24.9 µs | 24.8 µs | 150.9 µs | 50.9 µs |
| MAYO_2 key generation | 21.4 µs | 21.5 µs | 279.9 µs | 27.3 µs |
| MAYO_2 signing | 35.5 µs | 36.4 µs | 291.8 µs | 52.8 µs |
| MAYO_2 verification | 13.1 µs | 13.1 µs | 79.0 µs | 30.4 µs |
| MAYO_3 key generation | 60.8 µs | 59.8 µs | 788.2 µs | 81.0 µs |
| MAYO_3 signing | 151.0 µs | 153.9 µs | 1,929.8 µs | 213.5 µs |
| MAYO_3 verification | 68.0 µs | 68.2 µs | 373.8 µs | 122.4 µs |
| MAYO_5 key generation | 141.1 µs | 143.5 µs | 1,931.3 µs | 192.8 µs |
| MAYO_5 signing | 308.8 µs | 309.5 µs | 4,428.5 µs | 433.1 µs |
| MAYO_5 verification | 144.6 µs | 144.7 µs | 504.0 µs | 248.5 µs |

The feature `constant-time` costs signing up to 4.2 % (MAYO_2 with an expanded key), key generation
and the expansion of the secret key up to 2.0 %, while the operations that it leaves alone,
verification and the expansion of the public key, differ by up to 1.2 % between the two builds. Key
generation, the expansion of the secret key and signing take 7.2 to 16.3 times less time than in the
C reference, which uses the same algorithms with run-time parameters and multiplies bit planes by
integers, and 11 to 33 % less time than in the NEON build, whose products also look up tables in
vector registers. Verification takes 3.5 to 9.6 times less time than in the C reference and 1.72 to
2.73 times less than in the NEON build: since 0.1.5 the products add two table lookups with one
`EOR3`, and those of MAYO_1, MAYO_3 and MAYO_5 take the last limbs of two rows together. The
expansion of the public key, which multiplies nothing, takes 1.91 to 4.02 times less time than in
the C reference and 35 to 48 % less time than in the NEON build. Against 0.2.2, whose builds for
this target had `EOR3` too, the operations take 0.97 to 1.02 times the time (two runs of each
version, alternated, in the same two passes).

The version after 0.2.4 against 0.2.4 from crates.io on the same M4 (2026-12-13, rustc 1.100.1, one
timing program built against each, the medians of 200 calls of each operation, four rounds in the
orders (0.2.4, new), (new, 0.2.4), (new, 0.2.4) and (0.2.4, new), under `caffeinate`, load average
3.6 to 4.7, the same dependency versions): 0.986 to 1.024 times the time with the default features
(the median of the 28 cells 1.003) and 0.986 to 1.018 with `constant-time` (median 1.005). Signing
takes up to 2.4 % more (MAYO_2 with an expanded key, 1.7 % for MAYO_3), the cost of keeping secrets
out of `FMOV` between vector and general registers
([Side channels](https://github.com/votura-io/quadric/blob/main/mayo/docs/side-channels.md)). In the
same runs the C package's NEON build took 1.18 to 2.84 times this crate's time (default features),
and its reference build 1.88 to 16.7 times (1.88 for the expansion of a public key, which
multiplies nothing).

On x86-64 the crate was measured on an AMD EPYC (Zen 3, with VAES, without AVX-512) virtual machine
shared with other users, under a load average of 142 to 149, so the times are slower than on an idle
machine and only their ratios carry over (2026-12-11, quadric-mayo 0.2.4, rustc 1.100.0, gcc 13.3,
the mean of criterion's point estimates of two alternated runs, the second in the reverse order, of
the crate's own benchmark, `--warm-up-time 2 --measurement-time 4`). glibc's thresholds for `mmap`
and for trimming the heap were raised (`MALLOC_MMAP_THRESHOLD_=16777216`,
`MALLOC_TRIM_THRESHOLD_=67108864`): with glibc's defaults the large buffers of key generation and of
the expansions may go back to the system between calls, depending on the layout of the heap, and the
page faults that bring them back cost time. Up to 0.2.6, in the crate's benchmark with the defaults
(2026-12-10), key generation of MAYO_1, the first function that it runs, took 1.81 times as long as
with the thresholds raised, while the other cells measured so (key generation, both expansions, and
signing and verification with compact keys, of MAYO_1, MAYO_3 and MAYO_5) stayed within 2.4 %. Loops
of one operation, and of a service's round (a key pair, a signature with the compact key and its
verification with the compact key), took the same time under both settings. Since 0.2.7 key
generation of MAYO_1 and MAYO_2 reads `P1` and `P2` a piece at a time and an expanded secret key
held `P1 ‖ L` in one buffer where `P1` is in whole limbs (CHANGELOG): with the defaults every cell
of the benchmark takes 0.976 to 1.008 times its time with the thresholds raised (three runs of each
setting, alternated, 2026-12-16, where 0.2.6's key generation of MAYO_1 took 1.82 times), and from
the tenth call of a fresh process on, key generation of MAYO_1 and MAYO_2 takes 0.998 and 1.008
times its time with them, without a page fault (0.2.6: 1.87 and 1.52, 8 and 1 page faults a call).
The first calls of a fresh process pay for the heap that they find: with glibc's defaults a page of
the heap that no call has written yet faults in when it is first written, about 2 µs on the EPYC.
Since 0.3.1 an expanded key holds `P1` and `L`, or `P1` and `P2`, in two buffers, each of MAYO_1's
under glibc's threshold of `mmap`. After a key generation in the process (a flag that key generation
sets), and until a key of that size has been dropped, its expansion, or its decoding, takes them
from above a block as large as the heap that the signing or verification after it takes on this
processor (GFNI's own buffers with GFNI), which then finds the space that the key generation freed,
as with 0.2.7, whose expansion mapped its one buffer afresh. glibc's thresholds rise when such a key
is dropped, so that the next expansion finds its pages (CHANGELOG). 0.3.0 took that space for the
expanded key instead, after it raised glibc's thresholds by a block of the buffer's size taken and
given back, and the signing after it took fresh pages. In ratios to 0.2.7's time paired by round
(each version once a round in a fresh process, 40 rounds on core 66 of the EPYC and 80 on CPU 3 of
an AMD EPYC 9B14 with GFNI, 2026-12-19, where a second build of this version's code took 0.971 to
1.051 and 0.964 to 1.022 times its time), after a key generation MAYO_1's first signing with an
expanded key takes 1.02 on both (0.3.0: 1.23 and 1.27), its first verification with an expanded
public key 0.94 and 1.02 (1.43 and 1.59), a key generation, an expansion and a signing in one
process 1.00 and 1.01 (1.05 and 1.08), and every first call and such sequence of the four parameter
sets 0.93 to 1.04 on the EPYC and 0.95 to 1.05 with GFNI (0.71 to 1.43 and 0.73 to 1.59), the
highest there MAYO_1's decoding and signing and MAYO_2's first expansions, whose time on the 9B14
moves with where the buffers begin in their pages (CHANGELOG). Second calls take 0.14 to 1.09 and
0.15 to 1.02, among them the second expansions of a decoded secret and public key 0.44 and 0.14 on
the EPYC (0.43 and 0.13), MAYO_2's second decoding 0.41 (1.00) and the second verification with an
expanded public key 1.09 (1.00). Key generation allocates the public key's bytes before its
matrices, so that the space that they leave stays in one piece for the calls after it: allocated
after them, behind the products, which free `W` when they return, those bytes split it, and with the
thresholds raised the first expansion of MAYO_3 and MAYO_5 after a key generation grew the heap by
368 and 692 KiB, with 77 and 173 page faults (0.2.6: 16 and 29), in a log of the allocations on the
AVX2 path. The columns: this crate with AVX2 and VAES, the same with the detection of AVX2 switched
off (the portable products, with AES-NI), which processors without AVX2 run, the `oqs` crate 0.11.0
(liboqs 0.13.0, MAYO-C of round 2 with AVX2 and AES through OpenSSL, measured on 2026-12-09 with the
same method but under another load, so that the ratios to it are rougher than those within one run),
and the round-3 package's `avx2` build with its CMake defaults (`-march=native`, so VAES there too),
the medians of 200 calls of each function (`BUILD=avx2 sh tools/bench/bench_ref.sh <MAYO>
<scratch>`). Round 2 has other parameters for MAYO_1 and MAYO_2.

| x86-64, the NIST API | this crate | with AVX2 off | oqs (round 2) | MAYO-C AVX2 (round 3) |
|---|---|---|---|---|
| MAYO_1 key generation | 32.9 µs | 155.1 µs | 74.1 µs | 36.9 µs |
| MAYO_1 signing | 109.0 µs | 514.0 µs | 218.8 µs | 109.2 µs |
| MAYO_1 verification | 42.3 µs | 173.7 µs | 82.3 µs | 47.6 µs |
| MAYO_2 key generation | 28.3 µs | 152.4 µs | 39.0 µs | 28.6 µs |
| MAYO_2 signing | 52.1 µs | 210.8 µs | 106.9 µs | 56.5 µs |
| MAYO_2 verification | 17.4 µs | 73.7 µs | 21.9 µs | 18.1 µs |
| MAYO_3 key generation | 76.0 µs | 445.5 µs | 164.3 µs | 92.1 µs |
| MAYO_3 signing | 208.8 µs | 1,140.0 µs | 409.5 µs | 242.8 µs |
| MAYO_3 verification | 90.8 µs | 400.4 µs | 178.2 µs | 104.3 µs |
| MAYO_5 key generation | 194.6 µs | 1,040.3 µs | 367.0 µs | 242.6 µs |
| MAYO_5 signing | 478.3 µs | 2,442.6 µs | 1,013.0 µs | 577.7 µs |
| MAYO_5 verification | 211.8 µs | 804.7 µs | 397.9 µs | 244.2 µs |

With AVX2 these operations take 3.80 to 5.86 times less time than with AVX2 off. Against oqs, key
generation takes 1.38 to 2.25 times less time, signing 1.96 to 2.12 times less and verification 1.26
to 1.96 times less. Against the package's AVX2 build of round 3 this crate takes 0.80 to 0.99 times
its time for key generation, 0.83 to 1.00 for signing and 0.87 to 0.96 for verification, 0.86 to
1.02 for the expansion of a secret key, 0.96 to 1.00 for that of a public key, and with expanded
keys 0.89 to 1.04 to sign and 0.84 to 0.95 to verify. Against 0.2.3, measured in the same runs,
signing takes 0.83 to 0.92 times the time with a compact key and 0.79 to 0.90 with an expanded one,
key generation 0.89 to 0.97, verification 0.82 to 1.00 and the expansions 0.89 to 0.98.

The package's bench reports the median of single calls, criterion an estimate of the mean. The two
differ most for the signing of MAYO_1, whose linear systems are square (`k·o = m = 80`): about 6.6 %
of its attempts fail and start again (for uniformly random matrices over GF(16)), and the median
leaves those calls out while the mean counts them. Timed call by call as `bench_ref.c` times them,
the median of 200 calls after 200 ms of warm-up, in two rounds alternated with the package's bench
(2026-12-11, load average 143), this crate's MAYO_1 signing took 0.91 times the package's time with
a compact key and 0.96 with an expanded one, and it was ahead in all 28 cells.

MAYO_2's verification was also timed in one process that links the package's AVX2 library, on the
same key, message and signature, the two implementations alternated call by call (3,000 calls of
each after 200 ms of warm-up, three rounds, load average 143). The placement of the code and the
state of the heap are then the same for both, while across separate processes the package's median
for this cell moved between 8.4 and 12.0 µs on that day. This crate took 0.94 to 0.95 times the
package's median time with an expanded key and 0.95 to 0.96 with a compact one.

The table and the paragraphs above are 0.2.4's. This version against 0.2.4 from crates.io on the
same EPYC (2026-12-13, rustc 1.100.1, one timing program built against each, the medians of 200
calls of each operation, the same dependency versions, eight rounds alternated, each path on a core
of its own that `/proc/stat` showed among the least busy just before, the machine shared at a load
average of 135 to 186, so that the rounds of a cell spread by up to 1.21 times): with AVX2 0.95 to
1.08 times the time (the median of the 28 cells 1.00), with `constant-time` 0.93 to 1.03 (median
0.99). On x86 `constant-time` changes none of these operations, so that the two builds time the same
code: their ratios differ by up to 0.13 in a cell (MAYO_5's verification with an expanded key, 1.08
and 0.95), which is what this machine resolves. Counted by Cachegrind, the AVX2 code takes 0.997 to
1.016 times 0.2.4's instructions per call, signing 1.005 to 1.016 (in the code of signing that this
version keeps to Intel's list: the right-hand side, `O x` and the columns of `O`, the products and
the linear system, the echelon form and `y − A r`, by Callgrind) and the other operations 0.997 to
1.005. The code of processors without AVX2, run with `--cfg quadric_mayo_backend="sse2"`, against
0.2.4's portable code (`--cfg quadric_mayo_backend="portable"`, 0.2.4's only switch, which also
moves its AES-128-CTR to the `aes` crate): 0.21 to 1.03 (median 0.71), with `constant-time` 0.20 to
1.02 (median 0.68), key generation and the expansion of a secret key 0.62 to 0.72, signing 0.67 to
0.80 with a compact key and 0.80 to 0.96 with an expanded one, the expansion of a public key 0.20 to
0.26 (AES-128-CTR on AES-NI, where 0.2.4's portable code takes the `aes` crate), verification 0.51
to 0.68 with a compact key and 0.95 to 1.03 with an expanded one, whose instructions per call are
0.991 to 0.996 of 0.2.4's. On i686 0.59 to 1.03 (median 0.95), with `constant-time` 0.57 to 1.05
(median 0.97): key generation, the expansion of a secret key and signing 0.57 to 0.78 for MAYO_1,
MAYO_3 and MAYO_5 and 0.92 to 1.02 for MAYO_2, verification and the expansion of a public key 0.94
to 1.05 at 0.2.4's instructions per call. In the same runs the package's AVX2 build took 1.01 to
1.42 times this crate's time with AVX2.

0.3.0 against 0.2.7 and 0.2.6 on that machine (2026-12-18, rustc 1.100.1, the program that
alternates the versions call by call with the tree against itself as a fourth side, six rounds,
glibc's thresholds raised): with AVX2 0.978 to 1.007 times 0.2.7's time (0.989 to 1.004 with every
function aligned to 64 bytes), key generation 0.992 to 0.997 (the wipe of `O`, CHANGELOG), the tree
against itself 0.968 to 1.013. On i686 verification with an expanded key takes 0.875 to 0.953 times
0.2.7's time and 0.870 to 0.948 times 0.2.6's (with a compact key 0.929 to 0.970 and 0.935 to
0.968), where 0.2.7 took 1.059 times 0.2.6's for MAYO_3, and every other cell 0.985 to 1.012 times
0.2.7's. With SSE2 alone verification takes 0.902 to 0.991 times 0.2.7's time (the tree against
itself 0.974 to 1.004 there) and every other cell 0.985 to 1.011.

On x86-64 processors with GFNI and AVX-512 the crate was measured on a Google Cloud c3d-standard-8
instance (an AMD EPYC 9B14, Zen 4, four cores of two threads, nothing else running, every binary
pinned to one thread whose sibling stayed idle) on 2026-12-13 (quadric-mayo 0.2.5, rustc 1.100.1,
gcc 15.2), glibc's thresholds raised as above. The columns: this crate with the GFNI backend, the
default on such processors, and with the AVX2 code kept by `--cfg quadric_mayo_backend="avx2"` (the
mean of criterion's point estimates of two alternated runs, the second in the reverse order, of the
crate's benchmark, `--warm-up-time 2 --measurement-time 4`), and the round-3 package's `gfni` and
`avx2` builds with its CMake defaults for gcc (`-O3 -march=native -funroll-loops`, and
`-mgfni -mavx512f -mavx512bw -mavx512dq -mavx512vl` for `gfni`), the mean over the same two runs of
the medians of 200 calls of each function (`bench_ref.c`).

| x86-64 with GFNI, the NIST API | this crate, GFNI | this crate, AVX2 | MAYO-C GFNI | MAYO-C AVX2 |
|---|---|---|---|---|
| MAYO_1 key generation | 15.5 µs | 24.7 µs | 19.0 µs | 23.0 µs |
| MAYO_1 signing | 48.3 µs | 81.4 µs | 52.0 µs | 78.4 µs |
| MAYO_1 verification | 18.3 µs | 31.7 µs | 21.4 µs | 30.1 µs |
| MAYO_2 key generation | 13.9 µs | 21.7 µs | 14.7 µs | 19.3 µs |
| MAYO_2 signing | 28.3 µs | 38.8 µs | 29.4 µs | 36.2 µs |
| MAYO_2 verification | 10.5 µs | 13.2 µs | 11.3 µs | 12.6 µs |
| MAYO_3 key generation | 43.6 µs | 56.2 µs | 50.4 µs | 60.0 µs |
| MAYO_3 signing | 95.4 µs | 152.2 µs | 109.1 µs | 165.2 µs |
| MAYO_3 verification | 42.2 µs | 65.7 µs | 47.8 µs | 65.0 µs |
| MAYO_5 key generation | 84.5 µs | 146.9 µs | 119.8 µs | 157.3 µs |
| MAYO_5 signing | 192.1 µs | 347.0 µs | 261.9 µs | 437.2 µs |
| MAYO_5 verification | 87.7 µs | 156.5 µs | 109.2 µs | 159.7 µs |

With GFNI the operations that multiply take 0.43 to 0.79 times the time of the AVX2 code: key
generation 0.58 to 0.78, the expansion of a secret key 0.49 to 0.70, signing 0.55 to 0.73 with a
compact key and 0.54 to 0.70 with an expanded one, verification 0.56 to 0.79 with a compact key and
0.43 to 0.68 with an expanded one. The expansion of a public key, AES-128-CTR alone, takes 0.91 to
0.92 times its time: four blocks a 512-bit register, six registers in flight, the round keys in
registers and the counters kept and counted in registers as MAYO-C's GFNI build keeps them, where
the AVX2 code builds each counter block in general registers. Against the package's GFNI build this
crate takes 0.71 to 0.95 times its time for key generation, 0.74 to 0.96 for the expansion of a
secret key, 0.73 to 0.96 to sign with a compact key and 0.75 to 1.03 with an expanded one (1.03 for
MAYO_2, and 1.00 timed call by call), and 0.73 to 0.93 to verify. It expands a public key in 0.98
to 1.06 times the package's time, behind for MAYO_1 (1.04) and MAYO_2 (1.06). Timed call by call as
`bench_ref.c` times them (the median of 200 calls, the lower of two rounds alternated with the
package's builds), the ratios to the AVX2 code agree with these within 0.02, and those to the
package within 0.05, the most for the signing of MAYO_1 (0.89 against 0.93), whose retries
criterion's mean counts and the median leaves out.

These numbers were taken before the barriers that keep the code on secrets to Intel's list in the
builds that `tools/doit` audits (the
[side channels](https://github.com/votura-io/quadric/blob/main/mayo/docs/side-channels.md)). Against
them the default build then took 0.98 to 1.02 times the time on this instance (criterion, mean
1.004, and per call, mean 1.003, 2026-12-13), and 0.99 to 1.02 on an AMD EPYC Milan with AVX2 (per
call on a shared machine, mean 1.006), so the table stands within about 2 %. The barriers added
after that, in the sums that fold the rows of $`A`$ above $`m`$, in the AVX2 $`y - A r`$ and in the
portable linear system, changed the time of signing by at most 0.6 % (0.994 to 1.003 times with GFNI
and 0.994 to 1.005 with the AVX2 code, per call on this instance, 2026-12-13).

This version against 0.2.4 from crates.io, whose AVX2 code runs on such processors, on another
c3d-standard-8 of the same kind (2026-12-13, rustc 1.100.1, one timing program built against each,
the medians of 200 calls of each operation on one thread, six rounds alternated, the same
dependency versions): 0.43 to 0.92 times the time (the median of the 28 cells 0.63), 0.91 to 0.92
for the expansion of a public key, with the default features and with `constant-time` alike. In
the same runs this crate took 0.69 to 1.04 times the time of the package's GFNI build
(`bench_ref.c`, the median of two runs), above 1 for the expansion of a public key of MAYO_1 and
MAYO_2 (1.04, 1.03) and the signing of MAYO_2 with an expanded key (1.00).

0.2.6 against 0.2.5, 0.2.4 and the package's GFNI build on a c3d-standard-8 of the same kind
(2026-12-15, rustc 1.100.1, gcc 15.2) in one program that links all four: their calls take
turns on the same inputs (one key pair, sixteen messages and randomizers, MAYO-C's `randombytes`
returning them, so that its keys and signatures equal this crate's, which the program checks), and
the ratio of a cell is the median of its 300 paired calls' ratios, then the median over eight
rounds that move the heap. With GFNI it takes 0.969 to 1.017 times 0.2.5's time (the median of the
28 cells 0.993): 0.969 to 0.990 to sign with an expanded key, 0.978 to 0.994 to expand a public
key, and 1.000 to 1.017 to expand a secret one, which now keeps the matrices of `O` for signing.
Against the package's GFNI build it takes 0.70 to 0.98 of the time, but for the expansion of a
public key of MAYO_1 and MAYO_2 (1.011 and 1.016) and the signing of MAYO_2 with an expanded key
(1.006 with the default features, 1.001 with `constant-time`, 0.991 and 0.996 with every function
aligned to 64 bytes, and 0.985 in a process of its own). In those expansions the AES loops of both
take the same time by perf's samples, and the difference is the work around them, mostly the
allocation of the expanded key, which the package's API leaves to its caller. The AVX2 code there
(`--cfg quadric_mayo_backend="avx2"`) takes 0.983 to 1.009 times 0.2.4's time (median 0.999) and
0.977 to 1.001 times 0.2.5's, on a machine quiet enough to resolve the 1 to 3 % that the shared
AMD EPYC Milan could not. On that AMD EPYC Milan (AVX2 and 256-bit VAES, the same program, a load
average of about 120) this version takes 0.959 to 1.023 times 0.2.5's time (median 0.988), 0.959
to 0.968 for the expansion of a public key, whose counters stay in registers now, and on an Apple
M4 0.986 to 1.003 (median 0.996), signing with an expanded key 0.987 to 0.998 there.

0.3.0 against 0.2.7 and 0.2.6 on a c3d-standard-8 of the same kind (2026-12-18, rustc 1.100.1),
in the same program with the tree against itself as a fourth side, six rounds: with GFNI key
generation takes 0.983, 0.983, 0.967 and 0.993 times 0.2.7's time for MAYO_1, MAYO_2, MAYO_3 and
MAYO_5 and 1.000, 0.994, 0.981 and 0.983 times 0.2.6's, where 0.2.7 took 1.015 to 1.017 times
0.2.6's for MAYO_1 and MAYO_3 (its products inlined into the loops over the passes and pieces of
`W`, CHANGELOG), the same with every function aligned to 64 bytes and with `constant-time`, and
every cell 0.966 to 1.009 times 0.2.7's time, the tree against itself 0.986 to 1.008. The AVX2
code there takes 0.991 to 1.005 times 0.2.7's time.
