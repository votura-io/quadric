# quadric-mqom: Performance

Part of the documentation of quadric-mqom, whose
[README](https://github.com/votura-io/quadric/blob/main/mqom/README.md) gives the overview.

Version 0.2.1 makes the low-memory mode's signing and verification faster, the most for `ot` (the
window of the big tree, the keys of its leaves' ciphers, the path to a known leaf, the keys that
`encrypt_each` takes after its groups and the bytes that the sponges in lockstep take outside whole
blocks, see the changelog), and its key generation, which reads each equation's stream in chunks of
whole blocks of the cipher
(the [low-memory mode](https://github.com/votura-io/quadric/blob/main/mqom/docs/low-memory.md)),
and leaves the arithmetic of the default
build as 0.2.0 had it. Against 0.2.0 (from crates.io), alternating call by call in one program, both
given the same inputs, this version's medians over 0.2.0's (below 1 faster, rustc 1.100.1,
2026-12-19):

- the Apple M4 (macOS 27.2.1, load average 2.8 to 8.7, two passes of 240, 96 and 64 calls at levels
  1, 3 and 5, key generation three): in the low-memory mode signing 0.816 to 0.970 for `ot` and
  0.912 to 1.004 for `ct`, verification 0.843 to 0.996 and 0.875 to 1.001, key generation 0.912 to
  0.976, the default build 0.982 to 1.021, and 0.2.0 against itself in the mode 0.981 to 1.017
- an AMD EPYC of the Milan generation with AVX2 (one core of a machine shared with other users, load
  average 63 to 64, two passes of 120, 48 and 32 calls, key generation 960, 384 and 256): in the
  mode signing 0.878 to 0.947 for `ot` and 0.956 to 0.989 for `ct`, verification 0.871 to 0.946 and
  0.958 to 0.990, key generation 0.832 to 0.935, the default build 0.969 to 1.004, and 0.2.0 against
  itself 0.989 to 1.033 in the mode and 0.996 to 1.011 by default, where the mode's A/A of up to
  1.03 for signing at level 1, the same in both passes, is the placement of the code: with every
  function of both sides aligned to 64 bytes it is 0.997 to 1.006, and the mode's signing 0.879 to
  0.954 for `ot` and 0.953 to 0.988 for `ct`, its verification 0.874 to 0.950 and 0.949 to 0.989
- the same with the portable cfg (the bitsliced cipher and the words of 64 bits, 60, 24 and 16
  calls, key generation 240, 96 and 64): in the mode signing 0.978 to 1.006 for `ot` and 0.979 to
  1.010 for `ct`, verification 0.977 to 1.007 and 0.980 to 1.009, key generation 0.923 to 0.983, the
  default build 0.994 to 1.009, and 0.2.0 against itself in the mode 0.998 to 1.009
- the same running 32-bit code (`i686-unknown-linux-gnu`, where the cipher is the bitsliced one): in
  the mode signing 0.993 to 1.002 for `ot` and 0.999 to 1.002 for `ct`, verification 0.994 to 1.002
  and 0.998 to 1.002, key generation 0.932 to 0.977, the default build 0.994 to 1.006, and 0.2.0
  against itself in the mode 0.995 to 1.001
- an AMD EPYC 9B14 (Zen 4) with GFNI and 512-bit VAES (a c3d-standard-8 of Google Cloud, load
  average 1.0 to 3.9, two passes of 120, 48 and 32 calls, key generation 480, 192 and 128): in the
  mode signing 0.828 to 0.935 for `ot` and 0.920 to 0.984 for `ct`, verification 0.830 to 0.933 and
  0.926 to 0.982, key generation 0.801 to 0.943, the default build 0.986 to 1.009, and 0.2.0 against
  itself 0.991 to 1.016 in the mode and 0.997 to 1.027 by default, and with
  `--cfg quadric_mqom_backend="avx2"` (one pass) key generation 0.882 to 0.947, signing 0.889 to
  0.994, verification 0.885 to 0.993, the default build 0.987 to 1.009

The mode over the default build (the mean of the passes' ratios of the medians, both versions in the
same runs): signing of `ot` 1.07 to 1.18 on the M4 (0.2.0: 1.13 to 1.34), its verification 1.04 to
1.22 (1.12 to 1.28), signing of `ct` 1.07 to 1.18 (1.09 to 1.25), its verification 1.05 to 1.18
(1.08 to 1.25), on the EPYC Milan with AVX2 `ot` 1.27 to 1.56 (1.33 to 1.75) and `ct` 1.24 to 1.62
(1.26 to 1.67), with the portable cfg `ot` 1.12 to 1.27 (1.12 to 1.27) and `ct` 1.06 to 1.13 (1.06
to 1.15), on i686 `ot` 1.12 to 1.27 (1.12 to 1.27) and `ct` 1.06 to 1.12 (1.06 to 1.12), and on the
EPYC 9B14 `ot` 1.28 to 1.56 (1.37 to 1.87) and `ct` 1.27 to 1.64 (1.29 to 1.77), and key generation
as the [low-memory section](https://github.com/votura-io/quadric/blob/main/mqom/docs/low-memory.md)
says. In a control run the default build took 1.007 to 1.020 of
0.2.0's time on the M4 at levels 3 and 5, and 0.993 to 1.009 with every function of both sides
aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`, 0.2.0 against itself 0.990 to 1.006, two
passes of 96 and 64 calls), and on the EPYC Milan an earlier tree's default key generation 1.004 to
1.040, 0.996 to 1.005 aligned (0.2.0 against itself 0.980 to 1.004 and 0.995 to 1.005): the
placement of the code, which in the final run above took 0.996 to 1.004 (0.2.0 against itself 0.996
to 1.002).

With the portable cfg the bitsliced cipher's SSE2 code (`rijndael::sse2`) inlines its helpers always
(`#[inline(always)]`), so that LLVM compiles `encrypt_states` to 2,465 instructions, as 0.2.0's:
with the helpers marked `#[inline]` and compiled for SSE2 on their own (`#[target_feature]`), as
0.2.0 has them, a tree of this version had compiled it to 2,504 instructions (39 more `MOVAPS` of
spills), as the release profile's 16 codegen units split the crate otherwise, and Cachegrind had
counted 1.02 % more instructions for the signing of L3-gf2-shorter-ct and 0.49 % for key generation
at level 3. Cachegrind now counts 0.0002 % more instructions than for 0.2.0 for the signing of
L3-gf2-shorter-ct and 0.004 % for L1-gf16-fast-ct, and 1.2 to 2.5 % fewer for key generation
(2026-12-19).

Version 0.2.0 changes the low-memory mode's key generation over GF(16)
(the [low-memory mode](https://github.com/votura-io/quadric/blob/main/mqom/docs/low-memory.md))
and leaves the arithmetic of signing, pre-signatures and verification as 0.1.8 had it. Against 0.1.8
(from crates.io), alternating call by call in one program, both given the same inputs, three passes
of 60, 24 and 16 calls a side at levels 1, 3 and 5 (two passes with the portable cfg and on i686),
this version's medians over 0.1.8's in the mode's key generation (below 1 faster, rustc 1.100.1,
2026-12-18):

- the Apple M4 (macOS 27.2.1, load average 3.3 to 5.3, another session's check running beside):
  0.682 to 0.936 over GF(16), 0.909 to 0.970 over GF(2), the default build's key generation, which
  this version does not change, 0.983 to 1.026, and 0.1.8 against itself in the mode 0.994 to 1.041
- an AMD EPYC of the Milan generation with AVX2 (one core of a machine shared with other users, load
  average 89 to 95): 0.749 to 0.958 over GF(16), 0.989 to 0.998 over GF(2), the default build 0.990
  to 1.020, and 0.1.8 against itself in the mode 0.994 to 1.021
- the same with the portable cfg (the words of 64 bits and the bitsliced cipher): 0.874 to 0.986
  over GF(16), the default build 0.995 to 1.008 (GF(2) below)
- the same running 32-bit code (`i686-unknown-linux-gnu`): 0.837 to 0.976 over GF(16), the default
  build 0.998 to 1.001 (GF(2) below)
- an AMD EPYC 9B14 (Zen 4) with GFNI, whose default build's key generation multiplies by GFNI too (a
  c3d-standard-8 of Google Cloud): 0.610 to 0.901 over GF(16), 0.991 to 1.009 over GF(2), the
  default build 0.985 to 1.012, and 0.1.8 against itself in the mode 0.986 to 1.004

Over GF(2) the first runs gave 1.001 to 1.011 on i686 (in 11 of 12 cells, the default build 0.998 to
1.001 in the same run), where Cachegrind counted 0.21 to 0.33 % more instructions a call than 0.1.8
(0.13 to 0.19 % more with the portable cfg on x86-64), from the loop of the sum over the chunks of
the plane (`enumerate` and `take`). Over a slice of the chunks it counts 0.20 to 0.33 % fewer than
0.1.8 on i686 and 0.04 to 0.11 % fewer with the portable cfg, and in a later run (an AMD EPYC Milan,
load average 67, two passes of 240, 96 and 64 calls, 2026-12-18) key generation over GF(2) took
1.001 to 1.005 of 0.1.8's time on i686 (0.1.8 against itself 0.996 to 1.004), 0.994 to 0.999 with
every function of both sides aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`, 0.1.8
against itself 1.000 to 1.001), and with the portable cfg 0.989 to 0.996 (0.994 to 1.000), aligned
0.996 to 1.001 (0.999 to 1.000). A build of the same source in another directory took 1.036 to 1.038
at level 1 with the portable cfg (0.996 to 0.998 at levels 3 and 5), which points to the placement
of its code.

Version 0.1.8 changes the low-memory mode's passes and its window of the big tree
(the [low-memory mode](https://github.com/votura-io/quadric/blob/main/mqom/docs/low-memory.md))
and, for the targets that take them, the forms of 32-bit Arm and the barrier of AVX without AVX2
([side channels](https://github.com/votura-io/quadric/blob/main/mqom/docs/side-channels.md)).
On the Apple M4 (macOS 27.2.1, rustc 1.100.1, 2026-12-17), 0.1.7 (from
crates.io) and this version alternating call by call in one program, both given the same inputs, two
passes of 240, 96 and 64 calls a side at levels 1, 3 and 5, load average 2.7 to 5.2, this version's
medians over 0.1.7's (below 1 faster): in the low-memory mode signing 0.832 to 0.950 (geometric mean
0.907) and verification 0.827 to 0.940 (0.903), with `constant-time` 0.834 to 0.936 and 0.829 to
0.933, key generation 0.992 to 1.021, and by default key generation, signing and verification 0.986
to 1.016, pre-signatures 0.997 to 1.028 and their completion 0.987 to 1.020, with `constant-time`
0.992 to 1.016, the bitsliced cipher (`--cfg quadric_mqom_backend="portable"`) 0.967 to 1.016, no
cell above 1.02 in both passes (one cell disturbed in one pass aside: L1-gf16-fast-ct's key
generation, 0.1.7's median 28.0 µs there against 12.1 in the other pass). 0.1.7 against itself as a
second crate (an A/A run in the same program) gave 0.983 to 1.010 by default and 0.988 to 1.011 in
the low-memory mode. The default build for Apple's AArch64 differs from 0.1.7's in one function,
`blc::process_leaves` (the instructions of its folds, as many as before), which pre-signing runs and
the completion does not: with every function aligned to 64 bytes in both crates pre-signatures took
0.979 to 1.008 times 0.1.7's time (an A/A run 0.988 to 1.005) and their completion 0.958 to 1.033
(A/A 0.974 to 1.041, the length of the grinding varying), which puts the 1.028 and 1.020 above down
to code placement rather than the change. On an AMD EPYC of the Milan generation (Zen 3, AVX2 and
256-bit VAES, no GFNI, a shared virtual machine at load average 101 to 135, one core pinned, glibc's
thresholds raised, rustc 1.100.1, 2026-12-17), the same program with 120, 48 and 32 calls a side,
the median of three passes' ratios: in the low-memory mode signing 0.867 to 0.952 (geometric mean
0.913) and verification 0.867 to 0.955 (0.912), with `constant-time` 0.863 to 0.957 and 0.866 to
0.971, key generation 0.987 to 1.003, by default key generation, signing and verification 0.978 to
1.009, pre-signatures 0.982 to 0.998 and their completion 0.961 to 1.033, with `constant-time` 0.985
to 1.000, the bitsliced cipher 0.994 to 1.020, every function aligned to 64 bytes in both crates
(the control for code placement) 0.994 to 1.005, and no cell above 1.02 in all three passes, the A/A
run 0.982 to 1.008 by default and 0.986 to 1.011 in the low-memory mode. There the mode's heap is
the M4's in every call and the default build's 0.1.7's. On the M4 against 0.1.5 in the same way (two
passes, 2026-12-17), of the 216 cells of key generation, signing and verification by default, with
`constant-time`, in the low-memory mode and in both, which 0.1.6 had left above 0.1.5's time in both
passes in 66 cells (one above 1.02), this version is above it in both passes in 4, at most 1.008,
within the spread of the passes (by default 0.008 apart at the median), and nowhere above 1.02.

Version 0.1.7 schedules the keys of a correlated tree's levels four at a time and the five ciphers
of a repetition's leaves together, ends the folding over GF(16) with loops that the compiler
vectorizes, multiplies the sums of key generation by one product of a word, and grinds on the
bitsliced cipher with its two keys expanded once (the changelog lists the changes). On an AMD EPYC
9B14 (Zen 4, a Google Cloud c3d-standard-8 instance with nothing else running, Ubuntu 26.04, rustc
1.100.1, gcc 15.2.0), per instance and operation the package's build, then 0.1.6 (from crates.io)
and this version alternating call by call in one program, twice, then the package's build again, the
medians of 60, 48 and 48 calls of the package's build and of 120, 96 and 96 of each version at
levels 1, 3 and 5 (the program calls each side twice for each input it is given), both versions
given the same randomness call by call (the master seeds and salts, on which the length of the
grinding depends), pinned to one core whose sibling thread stayed idle, glibc's thresholds for
`mmap` and for trimming the heap raised for all (2026-12-14). In milliseconds, the means of this
version's two medians and of the package's two, and the speed-ups from those of 0.1.6. The package's
build is its fastest there: `-O3 -march=native -mtune=native` as the specification's Table 12, which
picks its AVX-512 fields, its VAES on 512-bit registers with GFNI in the key schedules, and its
AVX-512 Keccak.

| instance | keygen | sign | verify | speed-up over 0.1.6: keygen, sign, verify | the package's build: keygen, sign, verify | this crate's time over the package's |
|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.0297 | 2.04 | 1.72 | 0.99, 0.99, 0.99 | 0.0376, 2.84, 2.30 | 0.79, 0.72, 0.75 |
| L1-gf2-shorter-ot | 0.0298 | 3.90 | 3.93 | 0.99, 0.99, 0.99 | 0.0370, 4.54, 4.51 | 0.80, 0.86, 0.87 |
| L1-gf16-short-ct | 0.0092 | 0.738 | 0.731 | 1.00, 1.07, 1.04 | 0.0133, 0.797, 1.15 | 0.70, 0.93, 0.64 |
| L1-gf16-short-ot | 0.0093 | 0.925 | 0.988 | 0.99, 1.01, 1.02 | 0.0134, 1.06, 1.07 | 0.70, 0.87, 0.92 |
| L1-gf16-fast-ct | 0.0127 | 0.259 | 0.237 | 1.00, 1.07, 1.04 | 0.0264, 0.273, 0.335 | 0.48, 0.95, 0.71 |
| L1-gf16-fast-ot | 0.0125 | 0.292 | 0.281 | 1.00, 1.03, 1.03 | 0.0266, 0.344, 0.322 | 0.47, 0.85, 0.87 |
| L3-gf2-shorter-ct | 0.365 | 8.14 | 7.82 | 1.00, 0.99, 0.99 | 0.448, 10.4, 9.65 | 0.82, 0.79, 0.81 |
| L3-gf2-shorter-ot | 0.366 | 10.0 | 9.77 | 1.01, 0.99, 1.00 | 0.446, 12.3, 11.6 | 0.82, 0.81, 0.84 |
| L3-gf16-short-ct | 0.0973 | 3.78 | 3.77 | 1.00, 1.01, 1.01 | 0.120, 5.32, 5.51 | 0.81, 0.71, 0.68 |
| L3-gf16-short-ot | 0.0972 | 4.83 | 4.55 | 1.00, 1.01, 1.01 | 0.120, 6.73, 6.55 | 0.81, 0.72, 0.69 |
| L3-gf16-fast-ct | 0.103 | 1.03 | 0.978 | 1.00, 1.04, 1.03 | 0.136, 1.40, 1.44 | 0.76, 0.74, 0.68 |
| L3-gf16-fast-ot | 0.103 | 1.10 | 1.08 | 1.00, 1.02, 1.02 | 0.136, 1.52, 1.50 | 0.75, 0.72, 0.72 |
| L5-gf2-shorter-ct | 0.630 | 12.3 | 12.1 | 1.00, 1.00, 1.00 | 0.736, 13.5, 15.3 | 0.86, 0.91, 0.79 |
| L5-gf2-shorter-ot | 0.630 | 13.9 | 13.7 | 1.00, 1.00, 1.00 | 0.737, 16.0, 15.1 | 0.85, 0.87, 0.91 |
| L5-gf16-short-ct | 0.174 | 5.75 | 5.74 | 1.00, 1.01, 1.01 | 0.193, 6.41, 7.53 | 0.90, 0.90, 0.76 |
| L5-gf16-short-ot | 0.174 | 6.59 | 6.65 | 1.00, 1.01, 1.01 | 0.193, 7.96, 7.73 | 0.91, 0.83, 0.86 |
| L5-gf16-fast-ct | 0.173 | 1.81 | 1.71 | 1.00, 1.03, 1.02 | 0.215, 2.22, 2.31 | 0.80, 0.81, 0.74 |
| L5-gf16-fast-ot | 0.170 | 2.30 | 1.86 | 1.00, 1.02, 1.02 | 0.212, 2.75, 2.31 | 0.80, 0.84, 0.81 |

This crate takes 0.47 to 0.91 times the time of the package's build for key generation, 0.71 to 0.95
for signing and 0.64 to 0.92 for verification, less in every cell, the package's two runs of a cell
0.5 % apart at the median and 7.2 % at most. The table of 0.1.6 gave the signing of L1-gf16-fast-ct
at 1.06 times the package's time (0.287 against 0.271 ms). That was one run: earlier runs in the
work on 0.1.6 had given 0.97, 1.01 and 1.00, and on a fresh instance on 2026-12-14, before this
version's changes, 0.1.6 as published signed in 273.0 to 276.1 µs and the package in 269.7 to 276.0
(three rounds, 1.00 to 1.01). The package's 0.271 ms of that run lies within its range here and
0.1.6's 0.287 is 4 % above its own, so the runs show the cell level with the package, not 6 %
slower. This version signs that instance in 259 µs against the package's 273 (0.95): the profile of
0.1.6 had shown the end of the folding over GF(16) at about 5 % of signing and the key schedules one
after the other at 3.8 %, which this version vectorizes and interleaves. Against 0.1.6, as above,
key generation takes 0.99 to 1.01 times the time, signing 0.93 to 1.01 and verification 0.96 to
1.01, with `constant-time` 0.99 to 1.01, 0.94 to 1.01 and 0.95 to 1.01 (two passes of 120, 96 and 96
calls), in the low-memory mode 0.94 to 1.00, 0.89 to 1.01 and 0.88 to 1.01, a pre-signature 0.96 to
1.02 and its completion 0.75 to 1.03, the most where the trees' key schedules and the end of the
folding weigh most (L1-gf16-fast-ct: signing 0.94, verification 0.96). Above 1.01 are the GF(2)
instances of levels 1 and 3, up to 1.01 in key generation too, whose code this version leaves as it
was (a run of this version before its last fixes, on another instance, had them at 0.98 to 1.00 in
every operation), and the completion of `ot` pre-signatures, up to 1.03, where glibc's allocator
works on the heap that each version's own pre-signing left (with the same pre-signatures made for
both, the completion's instructions differ by 0.005 %, Cachegrind on the AMD EPYC of the Milan
generation). On an AMD EPYC of the Milan generation (Zen 3, AVX2 and 256-bit VAES, a shared machine
under heavy load, the load average 115 to 117, no other job of these measurements beside them, rustc
1.100.1, three passes of 120, 48 and 32 calls) key generation takes 0.95 to 1.04 times the time,
signing 0.97 to 1.01 and verification 0.97 to 1.02, with `constant-time` 0.95 to 1.03, 0.96 to 1.00
and 0.97 to 1.00, in the low-memory mode 0.95 to 1.00, 0.95 to 1.00 and 0.94 to 1.00, with both 0.97
to 1.00, 0.93 to 1.02 and 0.93 to 1.02, a pre-signature 0.98 to 1.01 and its completion 0.73 to
1.01, and with the bitsliced cipher signing 0.87 to 0.94 and the completion of a pre-signature 0.77
to 0.93. Above 1.02 are the key generation of L1-gf2-shorter (1.03 and 1.04, with `constant-time`
1.03), at 1.00 when every function of both builds is aligned to 64 bytes, so code placement, and one
pass of one verification (L5-gf2-shorter-ct, 1.06, the other two 1.00). A run of this version's code
before its last fixes, beside other jobs of these measurements, had the signing of four instances in
the low-memory mode with `constant-time` at 1.03 to 1.07 by the medians (1.00 to 1.03 by the
minima): that code rebuilt and run again in the same way, alone, beside a loop of builds, and on a
quiet AMD EPYC 9B14 with the AVX2 paths gave 1.00 or less, so the conditions of that run, not the
code, as far as these runs show (the processor's counters were not open to this account). On the
Apple M4 (macOS 27.2.1, rustc 1.100.1, two passes of 240, 96 and 64 calls, half as many with the
bitsliced cipher, the load average 3.6 to 6.2) key generation takes 0.99 to 1.02 times the time,
signing 0.97 to 1.01 and verification 0.98 to 1.01, with `constant-time` 0.99 to 1.01, 0.96 to 1.02
and 0.97 to 1.01, in the low-memory mode 0.99 to 1.01, 0.92 to 1.00 and 0.93 to 1.00, with both 0.98
to 1.01, 0.93 to 1.00 and 0.93 to 1.01, a pre-signature 0.97 to 1.01 and its completion 0.85 to
1.03, and with the bitsliced cipher (`--cfg quadric_mqom_backend="portable"`) signing 0.98 to 1.01
and the completion of a pre-signature 0.88 to 1.01. Of the cells above 1.01 (at most 1.03) only the
key generation of L1-gf16-fast-ot (1.015), whose code this version leaves as it was, holds in both
passes. In either mode no call of any instance takes more heap than with 0.1.6 (the same, or up to
1.5 KiB less, a counting allocator, on the M4, the AMD EPYC 9B14 and the AMD EPYC of the Milan
generation), and the stack of signing, pre-signatures and verification is deeper by 1.6 to 1.7 KiB
on the M4 and by 2.9 to 3.0 KiB on the AMD EPYC 9B14, not by the batches of the levels (two levels
at a time instead of four left the deepest point where it was). There signing uses at most 9,816
bytes (0.1.6: 6,880), a pre-signature 9,896 (6,976), its completion 6,792 (5,176), verification
9,640 (6,720) and key generation 4,752 (4,752), in the low-memory mode 11,672 (8,608), 11,752
(8,672), 6,792 (5,144), 11,800 (8,712) and 5,696 (5,792) (side-channel-toolkit's `stack_depth`,
without `zeroize`, the most of three fresh threads).

Version 0.1.6 added paths of AVX-512, GFNI and 512-bit VAES on x86-64, measured the same way against
0.1.5 on the AMD EPYC 9B14 on 2026-12-13 (the program's lock with side-channel-toolkit 0.1.11 and
keccak 0.2.3, which 0.1.5 takes for its SHAKE, each version given its own randomness). The counts of
calls given for 0.1.6 here are those passed to the timing program, which calls each side twice for
each of them (found on 2026-12-14).

Against 0.1.5, signing takes 0.56 to 0.70 times the time, verification 0.57 to 0.72 and key
generation 0.47 to 0.97, with `constant-time` 0.56 to 0.70, 0.55 to 0.73 and 0.47 to 0.98, and in
the low-memory mode (both built in it) 0.55 to 0.74, 0.56 to 0.74 and 0.91 to 1.01, with
`constant-time` 0.55 to 0.71, 0.53 to 0.72 and 0.91 to 1.03 (key generation in that mode is mostly
the AES of the equations' PRG, 0.1.5's code). 0.1.6 took 0.72 to 1.06 times the time of the
package's build for signing, 0.66 to 0.97 for verification and 0.48 to 0.90 for key generation, less
in every cell but the signing of L1-gf16-fast-ct (1.06, one run, above). The other paths, against
0.1.5 the same way (calls alternated in one program, the medians, every instance, the default
features and `constant-time`, both modes), on an AMD EPYC of the Milan generation (Zen 3, a shared
machine under heavy load, rustc 1.100.1, one pass) and on the Apple M4: with the EPYC's own paths
(AVX2 and 256-bit VAES) signing takes 0.76 to 0.97 times the time, verification 0.83 to 0.96 and key
generation 0.89 to 1.00, in the low-memory mode 0.90 to 1.00, 0.89 to 1.00 and 0.93 to 1.05, key
generation there above 1 in 12 of the 36 cells, up to 1.05 at level 1 and 1.01 at level 5. Measured
again on the final code, key generation only, at load 133 to 150 (three passes of 1,000, 160 and 96
calls), key generation in that mode takes 1.00 to 1.05 times 0.1.5's time at level 1, 0.93 to 0.97
at level 3 and 0.92 to 1.01 at level 5. At level 1 the build with `constant-time`, whose code of key
generation is the same, and builds with every function and loop aligned to 64 bytes take 1.00 to
1.03 (geometric means 1.012 to 1.020, against 1.033 without `constant-time`), so up to 3 % there is
code placement, and the key schedule of the public keys is not the cause (0.1.5's form of it moves
these cells by -1.8 to +1.1 %). The 1 to 2 % left at level 1 is consistent with what a profile of
round 4 on the AMD EPYC 9B14 (Zen 4, the AVX2 paths) showed, more time in the AES of the equations'
PRG, whose code 0.1.6 leaves as it was, but not shown to be that: its cause was not isolated.
Without AVX2 (both built with `--cfg quadric_mqom_backend="portable"`, which leaves 0.1.5 the code
of an x86-64 processor without AVX2, and with `--cfg keccak_backend="soft"`, the permutation that
keccak 0.2.3 picks without AVX2) signing takes 0.84 to 0.96 times the time, verification 0.84 to
0.95 and key generation 0.82 to 0.90. On 32-bit x86 (`i686-unknown-linux-gnu`, the same machine)
they take 0.46 to 0.78, 0.48 to 0.77 and 0.34 to 0.54. On the Apple M4 (macOS 27.2.1, two passes of
120, 48 and 32 calls and of 60, 24 and 16, the load average 2.2 to 3.8) they take 0.92 to 1.03, 0.91
to 1.04 and 0.96 to 1.02: the GF(16)-fast instances sign and verify in 0.91 to 0.97 times the time
at levels 3 and 5 and in 0.95 to 0.99 at level 1, the others in 0.96 to 1.04, the two passes of a
cell 0.005 apart at the median and at most 0.076. The code of AArch64 differs from 0.1.5's in SHAKE
of one call
([side channels](https://github.com/votura-io/quadric/blob/main/mqom/docs/side-channels.md))
and in code shared with x86 that 0.1.6 restructured there: the XORs of
byte strings and the sums of words in functions of their own (plain loops on AArch64), and the
expansion of the equations with its layout by rows for GFNI (unused on AArch64). Of the 408
functions of the release library for Linux (`constant-time`, the default mode) 325 have the
instructions of 0.1.5's, 52 the same ones in another order or with other operands, 25 others (8 of
them SHAKE's own functions), and 6 are new (SHAKE's two permutations among them). What each change
costs on the M4 was not measured. In either mode no call of any instance takes more heap than with
0.1.5 (0.44 to 1.00 times its peak by default, 0.73 to 1.00 in the low-memory mode, a counting
allocator, measured before the AVX2 folding of key generation and the XORs' last words, which
allocate nothing), and on the AMD EPYC 9B14 signing used at most 6,880 bytes of stack (0.1.5:
6,936), a pre-signature 6,944 (7,032), its completion 5,176 (4,752), verification 6,720 (6,776) and
key generation 4,752 (4,960), in the low-memory mode 8,672 (8,600), 8,736 (8,664), 4,936 (4,752),
8,800 (8,696) and 5,472 (6,304) (side-channel-toolkit's `stack_depth`, without `zeroize`, the most
of three fresh threads, measured before those changes too).

The instruction audit's changes
([side channels](https://github.com/votura-io/quadric/blob/main/mqom/docs/side-channels.md)),
against the code before them, alternating call by
call in one program as above (all 18 instances, 60, 24 and 16 calls at levels 1, 3 and 5, two
passes, the minima): on the AMD EPYC 9B14 (AVX-512, GFNI and VAES paths) key generation took 0.99 to
1.01 times the time (the geometric mean 1.001), signing 0.96 to 1.06 (0.998) and verification 0.97
to 1.07 (1.007), and in the low-memory mode 1.00 to 1.05 (1.016), 0.98 to 1.05 (1.005) and 0.98 to
1.05 (1.007), above 1.03 only at level 1: signing and verification over GF(2) (1.04 to 1.07, the
last bytes of the folding XORed a byte at a time, now a word) and in the low-memory mode key
generation over GF(16) (1.04 to 1.05). On the AMD EPYC of the Milan generation key generation took
0.99 to 1.02 times the time (1.002). The portable path, slower than 0.1.5's after those changes (at
level 1 1.01 to 1.15 times its time on x86-64, 1.63 to 1.89 on i686: the barriers kept the 64-bit
words of i686's bitsliced cipher in pairs of 32-bit registers, and the cipher is 80 to 90 % of the
instructions of that path), runs the cipher on SSE2 two states a register on i686 too and its
ShiftRows by `PMULLW` and `PMULHUW`, and is faster than 0.1.5's on both (above).

Version 0.1.5 leaves the time of the default build as it was: on the Apple M4 it signs in 0.99 to
1.01 times the time of 0.1.4 and verifies in 0.99 to 1.02 times (the means of eight runs' medians of
21 calls, the builds alternated, 1-minute load average 2.5 to 3.3, 2026-12-12) and generates keys in
0.99 to 1.02 times (seven instances, the means of six runs' medians of 401 calls, L1-gf16-fast-ct
13.6 µs against 13.3), on the AMD EPYC below in 0.98 to 1.03 times by the minima, and Cachegrind
counts −2.6 % to +2.4 % instructions a call, the most where glibc now keeps the heap between calls:
its `calloc` then zeroes reused memory with `memset`, which Cachegrind counts, where the kernel
zeroed fresh pages at their faults, which it does not. With the portable backend (`--cfg
quadric_mqom_backend="portable"`), the bitsliced cipher now running two states a NEON or SSE2
register, signing takes 0.74 to 0.79 times the time of 0.1.4 on the M4, verification 0.74 to 0.80
and key generation 0.74 to 0.76 (the means of six runs' medians, load average 2.8 to 3.9, one
disturbed run of L1-gf16-fast-ct's signing aside, 0.84 with it), and on the AMD EPYC signing 0.61 to
0.68, verification 0.61 to 0.68 and key generation 0.54 to 0.60 (the minima of two runs of 20, 8 and
6 calls a side at levels 1, 3 and 5, interleaved, load average 140.5 to 140.9). In the low-memory
mode with the portable backend, signing and verification take 0.79 to 0.86 times the time of 0.1.4's
mode on the M4 (L1-gf2-shorter-ot's verification 36.9 ms against 43.4) and 0.63 to 0.76 on the EPYC,
with the heap of 0.1.4's mode or less in every call and about as many allocations (2,896 a
verification of L1-gf2-shorter-ot against 2,882). The tables below are those of 0.1.4.

Version 0.1.4 hashes the leaf commitments of two repetitions at once on AArch64 with the SHA-3
instructions, commits, expands and folds the leaves of a repetition per group of 32, runs Enc and
the key schedules on the AES instructions, streams the equations in key generation, and takes
`Âx + b̂` from the products of the equations when signing. On the Apple M4 (macOS 27.2.1, rustc
1.100.1), in milliseconds: this crate, criterion's estimates of its benchmark
(`cargo bench -p quadric-mqom --bench mqom -- --warm-up-time 1 --measurement-time 3`), against 0.1.3
and against the package's optimized build (the AES and SHA-3 instructions and NEON,
`-O3 -march=armv8-a+crypto+sha3` as Table 13 of the specification, Apple clang 21.0.0), its
`crypto_sign_keypair`, `crypto_sign_signature` and `crypto_sign_verify` timed by a small harness,
the mean of their calls over 2 s (at most 5,000 calls). Two runs of each, alternated per instance
(C, 0.1.3, 0.1.4, 0.1.4, 0.1.3, C, all from one directory), measured on 2026-12-10.

| instance | keygen | sign | verify | speed-up over 0.1.3: keygen, sign, verify | the package's build: keygen, sign, verify | this crate's time over the package's |
|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.026 | 2.02 | 1.49 | 3.26, 1.66, 1.91 | 0.038, 2.61, 2.02 | 0.68, 0.77, 0.74 |
| L1-gf2-shorter-ot | 0.026 | 3.30 | 3.30 | 3.25, 2.12, 2.14 | 0.037, 4.90, 4.38 | 0.69, 0.67, 0.76 |
| L1-gf16-short-ct | 0.011 | 0.82 | 0.79 | 3.97, 1.94, 1.94 | 0.015, 0.84, 0.79 | 0.73, 0.97, 1.00 |
| L1-gf16-short-ot | 0.011 | 0.97 | 0.98 | 3.99, 2.19, 2.17 | 0.015, 1.20, 1.07 | 0.71, 0.81, 0.92 |
| L1-gf16-fast-ct | 0.013 | 0.27 | 0.25 | 4.39, 1.82, 1.78 | 0.026, 0.29, 0.27 | 0.50, 0.92, 0.93 |
| L1-gf16-fast-ot | 0.013 | 0.29 | 0.28 | 4.40, 1.97, 1.94 | 0.026, 0.36, 0.32 | 0.49, 0.81, 0.88 |
| L3-gf2-shorter-ct | 0.23 | 6.48 | 5.69 | 1.84, 1.40, 1.51 | 0.34, 8.73, 8.27 | 0.69, 0.74, 0.69 |
| L3-gf2-shorter-ot | 0.23 | 8.84 | 8.28 | 1.94, 1.63, 1.67 | 0.33, 12.2, 11.0 | 0.68, 0.72, 0.75 |
| L3-gf16-short-ct | 0.073 | 3.16 | 3.13 | 1.99, 1.44, 1.41 | 0.10, 4.74, 4.21 | 0.71, 0.67, 0.74 |
| L3-gf16-short-ot | 0.068 | 4.33 | 4.16 | 2.12, 1.67, 1.69 | 0.10, 6.35, 5.86 | 0.67, 0.68, 0.71 |
| L3-gf16-fast-ct | 0.071 | 0.96 | 0.90 | 2.56, 1.50, 1.47 | 0.12, 1.35, 1.22 | 0.60, 0.71, 0.74 |
| L3-gf16-fast-ot | 0.071 | 1.07 | 1.05 | 2.58, 1.70, 1.62 | 0.12, 1.61, 1.40 | 0.59, 0.67, 0.75 |
| L5-gf2-shorter-ct | 0.43 | 10.5 | 10.3 | 1.92, 1.49, 1.46 | 0.57, 15.8, 14.7 | 0.76, 0.66, 0.70 |
| L5-gf2-shorter-ot | 0.43 | 13.1 | 12.7 | 1.91, 1.66, 1.67 | 0.57, 19.1, 17.6 | 0.76, 0.68, 0.72 |
| L5-gf16-short-ct | 0.12 | 5.22 | 5.26 | 2.20, 1.52, 1.48 | 0.17, 6.94, 6.52 | 0.72, 0.75, 0.81 |
| L5-gf16-short-ot | 0.12 | 6.56 | 6.56 | 2.20, 1.71, 1.72 | 0.17, 8.58, 8.20 | 0.71, 0.76, 0.80 |
| L5-gf16-fast-ct | 0.13 | 1.90 | 1.82 | 2.74, 1.47, 1.42 | 0.19, 2.58, 2.41 | 0.66, 0.73, 0.76 |
| L5-gf16-fast-ot | 0.13 | 2.33 | 2.05 | 2.76, 1.53, 1.58 | 0.19, 3.08, 2.64 | 0.66, 0.76, 0.78 |

Eleven instances whose runs differed by more than 5 % in the first pass (load average 2.8 to 3.3)
were measured again (2.0 to 2.6), one of them a third time (1.7 to 2.9), and for each cell the table
takes the pass whose runs agree best. The two runs of each side then agree within 5 % in 51 of the
54 cells and within 9.9 % in all. Against 0.1.3, key generation takes 1.84 to 4.40 times less time,
signing 1.40 to 2.19 times less and verification 1.41 to 2.17 times less, the most at level 1. This
crate now takes 0.49 to 0.76 times the time of the package's build for key generation, 0.66 to 0.97
for signing and 0.69 to 1.00 for verification, less in every cell but the verification of
L1-gf16-short-ct, where the two are even (0.999).

On an AMD EPYC (Zen 3, a virtual machine shared with other users, so only the ratios carry over),
per instance and operation the package's AVX2 build, then 0.1.3 and this version alternating call by
call in one program, twice, then the package's build again, the minimum and the median of 30, 12 and
8 calls of each at levels 1, 3 and 5, glibc's thresholds for `mmap` and for trimming the heap raised
for all (`MALLOC_MMAP_THRESHOLD_=16777216`, `MALLOC_TRIM_THRESHOLD_=67108864`), rustc 1.100.0, load
average 120 to 121, measured on 2026-12-10: by the minima, key generation takes 2.43 to 8.44 times
less time than in 0.1.3, signing 1.11 to 1.82 times less and verification 1.17 to 1.82 times less,
and this crate takes 0.38 to 0.98 times the time of the package's build (gcc 13.3, `-O3 -maes -mvaes
-mavx2`, the flags of the specification's Table 10) for key generation, 0.72 to 0.98 for signing and
0.74 to 0.97 for verification. The minima of a side's two runs agree within 5 % in 160 of the 162
cells and within 20 % in all. Measured again in the same way on 2026-12-12 (load average 141), 0.1.4
against this version, this crate takes 0.38 to 0.97 times the time of the package's build for key
generation, 0.72 to 0.98 for signing and 0.74 to 0.98 for verification.

With glibc's defaults the large buffers of signing and verification may go back to the system
between calls, depending on the layout of the heap, and bringing their pages back costs 2 to 3.5 µs
a page on this machine. Run alone with the defaults, this crate signed in 0.99 to 1.15 times its
time above, verified in 0.99 to 1.07 times and generated keys in 0.96 to 1.02 times, the most for
signing with the correlated trees at level 1 and for L3-gf16-fast-ot and L5-gf16-fast-ot, while the
package's build signed in 0.99 to 1.24 times its time. Under the defaults 0.1.4 took 0.65 to 1.06
times the package's time for signing, more for L1-gf2-shorter-ct (1.06) and L1-gf16-fast-ct (1.03),
and 0.74 to 0.96 for verification. This version keeps the heap of signing, pre-signatures and
verification between calls under glibc: each call first takes and gives back at once one block of a
lower bound of its peak (the buffers of the commitment, or the expanded equations and the vectors of
their products), which glibc serves by `mmap(2)` the first time and then takes as its thresholds of
`mmap` and of trimming (the dynamic mmap threshold of `mallopt(3)`), so that the heap that a call
frees stays in the process. The largest buffers of a call were often a little above the 128 KiB of
the defaults and the rest of the heap a few times that: in a loop of signatures of
L1-gf2-shorter-ct, 183 minor faults a call with the defaults against 0.1 with the thresholds raised,
now 0.1 with both, and every instance's signing and verification now fault as rarely with the
defaults as with the thresholds raised. On 2026-12-12 (load average 140) this crate took 0.59 to
0.98 times the package's time for signing under the defaults and 0.74 to 0.96 for verification,
within 2.8 % of its own times with the thresholds raised, with 626 and 1,180 minor page faults in
runs of 30 and 12 signatures of L1-gf2-shorter-ct and L3-gf2-shorter-ct against the package's 1,714
and 4,111 (whole processes). The block is never written and the peak of the heap does not change. A
program that sets the thresholds itself (`mallopt` or the `MALLOC_*_` variables) turns glibc's
adjustment off and keeps its own. With 0.1.4, in a loop that keeps its signatures,
MQOM3-L5-gf16-fast-ot signed in 1.21 times the time with the defaults, 445 page faults a signature
against 3.5, and `MALLOC_TOP_PAD_=16777216` alone removed them. Where the large buffers start within
a cache line (0 to 112 bytes modulo 128, in five instances) changed signing and verification by at
most 1 %, the medians of three rounds.

Signing uses at most 8,920 bytes of stack on AArch64 (the M4) and 9,816 on x86-64 (an AMD EPYC of
the Milan generation with AVX2, the same on the AMD EPYC 9B14 with AVX-512 but for key generation,
4,752), a pre-signature 9,000 and 9,896, its completion 5,520 and 6,792, verification 8,792 and
9,640, and key generation 3,888 and 5,200, in every instance (side-channel-toolkit's `stack_depth`,
the most of three fresh threads, without `zeroize`, 2026-12-14, and 0.1.6 measured the same way:
7,168 and 6,864 for signing), since the large buffers are on the heap. The stack of signing,
pre-signatures and verification is 1.6 to 3.0 KiB deeper than 0.1.6's (3.8 with the bitsliced
cipher), and not by the batches of a tree's levels: two levels at a time instead of four left the
deepest point where it was. The 32 KiB wipe is about 3.3 times the largest, and 2.5 times the
deepest that the stack test met in any configuration, 13,040 bytes in the low-memory mode with the
bitsliced cipher on x86-64.
