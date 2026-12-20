# quadric-mqom: The low-memory mode

Part of the documentation of quadric-mqom, whose
[README](https://github.com/votura-io/quadric/blob/main/mqom/README.md) gives the overview.

`RUSTFLAGS='--cfg quadric_mqom_memory="low"'` builds key generation, signing, pre-signatures and
verification for devices with little memory, as section 4.2 of the specification describes. The
trees are walked depth first, a piece of 32 leaves derived whole at a time below the nodes of the
walk's path, and each leaf is committed, expanded and folded as it comes, the commitments of each
repetition going into a sponge of its own (for `ot` a window of at most 16 KiB regroups the big
tree's leaves by repetition). The sponges of two repetitions absorb in lockstep, as the default
build hashes whole inputs, with the SHA-3 instructions of AArch64 and on x86-64 with AVX2 (there a
sponge of two lanes on 128-bit registers): the walks of the correlated trees of two repetitions
advance a piece at a time together, and the window of the big tree hands on the groups of two
repetitions at once. The opening derives again from the master seed (Algorithms 40 and 42), and the
verifier expands the big tree along the opening (Algorithm 43). The PIOP reads each equation row by
row from its PRG and applies it to every repetition at once: row j meets the multiples of `x_j` by
the 16 values of each half of a byte (32 rows, with GFNI `x_j` itself and `VGF2P8MULB`), each public
entry adding two of them into the sum of its column, and the sums of the columns give the same field
elements as the sums of the rows, each a sum over the entries of the triangle taken in another
order. A pass takes the equations whose sums and streams fit in 16 KiB, and where it forms tables of
multiples (not with GFNI) as many more as the tables by halves of a byte leave room for in the
memory that 0.1.7's tables of 256 rows took, and derives their seeds as it begins, and the batching
matrices Γ come a row at a time, from sponges in lockstep as well, four at a time on AVX2. Key
generation reads each equation's stream a chunk at a time (1 KiB, 960 bytes at λ = 24, whole blocks
of the cipher wherever rows start and end), where the package's memory-efficient key generation
reads a group of rows at a time. Over GF(16) the masks of the bits of the products `x_j·x_k` of a
chunk serve a pass of up to 16 equations, whose PRGs advance side by side, and each equation's
stream meets them as in the default build, which keeps those masks for a whole triangle. Over GF(2)
each row meets the plane of the masks of the bits of x, which serves every row, then the mask of
`x_j`, a row that a chunk ends within taking the sum of its part on into the next. No tree, array of
leaves, input of a commitment, expanded equation or Γ is ever whole. The keys and the signatures are
the same bytes (the known answers pass in the mode), the walks, the products and the masked sums
keep the constant-time discipline of the default code (public order and keys, multiples selected by
public entries, public rows under masks of x), and the mode is a configuration of the final build
rather than a feature, as `quadric_mqom_backend` is.

The heap at its peak during each call, its output included, in KiB (a counting allocator, Apple M4,
2026-12-19), and the time of the mode over the default build's, from the medians of this version's
calls in the comparisons with 0.2.0 of the
[performance section](https://github.com/votura-io/quadric/blob/main/mqom/docs/performance.md)
(2026-12-19, load average 2.8 to
8.7): for key generation the median of three passes' ratios, for signing and verification the mean
of two passes' ratios, 240, 96 and 64 calls at levels 1, 3 and 5:

| instance | key generation, default | low-memory | signing, default | low-memory | verification, default | low-memory | time, low-memory over default: key generation, signing, verification |
|---|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 52.2 | 1.9 | 506 | 29.4 | 499 | 28.2 | 0.86, 1.07, 1.10 |
| L1-gf2-shorter-ot | 52.2 | 1.9 | 3,211 | 29.6 | 3,209 | 28.2 | 0.87, 1.09, 1.09 |
| L1-gf16-short-ct | 22.9 | 16.1 | 200 | 27.0 | 200 | 25.8 | 0.94, 1.08, 1.05 |
| L1-gf16-short-ot | 22.9 | 16.1 | 951 | 27.2 | 936 | 26.1 | 0.93, 1.07, 1.04 |
| L1-gf16-fast-ct | 14.2 | 15.8 | 201 | 24.5 | 199 | 22.6 | 0.98, 1.17, 1.18 |
| L1-gf16-fast-ot | 14.2 | 15.8 | 337 | 28.4 | 199 | 30.2 | 0.99, 1.18, 1.14 |
| L3-gf2-shorter-ct | 116 | 2.2 | 1,589 | 45.4 | 1,542 | 32.6 | 0.96, 1.08, 1.07 |
| L3-gf2-shorter-ot | 116 | 2.2 | 4,942 | 49.2 | 3,762 | 51.9 | 0.96, 1.10, 1.13 |
| L3-gf16-short-ct | 49.9 | 13.9 | 598 | 36.6 | 592 | 34.4 | 0.97, 1.10, 1.09 |
| L3-gf16-short-ot | 49.9 | 13.9 | 2,423 | 48.9 | 2,078 | 51.5 | 0.97, 1.08, 1.08 |
| L3-gf16-fast-ct | 29.9 | 15.9 | 612 | 31.3 | 609 | 30.1 | 0.98, 1.08, 1.11 |
| L3-gf16-fast-ot | 29.9 | 15.9 | 924 | 45.3 | 609 | 47.2 | 0.99, 1.11, 1.08 |
| L5-gf2-shorter-ct | 205 | 2.5 | 3,719 | 45.8 | 3,702 | 45.6 | 0.92, 1.07, 1.10 |
| L5-gf2-shorter-ot | 205 | 2.5 | 9,351 | 60.8 | 6,299 | 63.4 | 0.91, 1.08, 1.11 |
| L5-gf16-short-ct | 87.2 | 17.3 | 1,398 | 50.7 | 1,386 | 46.9 | 0.96, 1.09, 1.08 |
| L5-gf16-short-ot | 87.2 | 17.3 | 4,598 | 65.3 | 3,540 | 69.1 | 0.96, 1.09, 1.09 |
| L5-gf16-fast-ct | 51.4 | 16.7 | 1,375 | 42.4 | 1,370 | 38.6 | 0.96, 1.16, 1.17 |
| L5-gf16-fast-ot | 51.4 | 16.7 | 1,953 | 67.2 | 1,373 | 66.4 | 0.97, 1.18, 1.22 |

A pre-signature takes the heap of signing in both modes. The stack goes up to 11,128 bytes for
signing, 11,208 for pre-signatures and 11,000 for verification, the most for `ct` (by default 8,936,
9,016 and 8,808), and 5,136 for key generation (3,904), under the 32 KiB that signing and key
generation wipe (side-channel-toolkit's `stack_depth`, the most of three fresh threads, without
`zeroize`, 2026-12-19, where 0.2.0 took 11,112, 11,192, 11,016 and 5,136 in the same run, the same
as this version by default), the ciphers scheduled together sitting on the stack (four of a tree's
levels, the five of a repetition's leaves). The walk of the big tree for `ot` goes up to 8,456,
8,536 and 8,328 bytes (0.2.0: 8,648, 8,728 and 8,600). In 0.1.8's low-memory mode every call of
every instance took at most the heap of 0.1.7 (signing and pre-signatures up to 13.3 KiB less,
verification up to 10.7 KiB less, where the tables of multiples by halves of a byte replace the 256
rows of 0.1.7's, key generation and the completion of a pre-signature the same), and the default
mode the same heap. 0.2.0 kept those but for key generation over GF(16), below, and this version
takes 256 to 768 bytes less for signing, pre-signatures and verification of `ot` where the window of
the big tree holds the peak, without the buffer of a group that 0.2.0 copied each repetition's
leaves into (all but L1-gf2-shorter-ot and the signing of L1-gf16-short-ot), and 0.2.0's heap for
every other call. In 0.1.6 every call took at most the heap of 0.1.5
(signing and pre-signatures up to 1.5 KiB less, verification up to 1.4 KiB less), and so it did with
the bitsliced cipher (`--cfg quadric_mqom_backend="portable"`, in both modes), whose stack is 2.9 to
3.8 KiB deeper than 0.1.6's for signing, pre-signatures, their completion and verification, up to
12,496 bytes. On x86-64 with AVX2 the heap of the mode for signing, pre-signatures and
verification is that of the table, byte for byte (an AMD EPYC of the Milan generation,
2026-12-19): four walks in lockstep there, each walk of a correlated tree keeping a piece and the
ciphers of its levels, had taken 7.2 to 21.1 KiB more than 0.1.4 for the `ct` instances (the most
for the verification of L5-gf16-fast-ct, 60.9 KiB against 39.8) and up to 2.0 KiB more for some
`ot` ones, and two do not. The stack there goes up to 10,792 bytes for signing, 10,856 for
pre-signatures and verification and 6,512 for key generation, where 0.2.0 took 11,768, 11,832,
11,848 and 6,512 in the same run, and with the portable cfg to 12,760, 12,840, 12,840 and 4,016
(0.2.0: 12,792, 12,872, 12,856 and 4,016).

Key generation over GF(2) meets, in each row, the plane of the masks of the `x_k` and then the mask
of `x_j`, one equation at a time and the seeds four at a time, as in 0.1.8: its heap stays between
1.9 and 2.5 KiB, against 52.2 to 205 KiB by default. The mode reads each equation's stream from its
PRG a chunk at a time (1 KiB, 960 bytes at λ = 24), whole blocks of the cipher wherever rows start
and end, a row that a chunk ends within taking the sum of its part on into the next. Over GF(16) the
masks of the bits of the products `x_j·x_k` of a chunk serve a pass of up to 16 equations, whose
PRGs advance side by side, and each equation's stream meets them as in the default build, which
keeps those masks for a whole triangle beside the stream of a whole equation. 0.1.8 met each row of
each equation with the masks of the bits of x and then took sixteen masked sums a row, the most
where the rows are shortest (L1-gf16-fast). Time is traded for memory there: key generation over
GF(16) takes 13.9 to 17.3 KiB of heap in the mode with NEON and AVX2 (14.5 to 18.1 with the words of
64 bits, less with GFNI, whose masks are one plane), where 0.1.8 took 2.1 to 3.4 KiB, most of it the
PRGs of a pass, up to 16 (528 bytes each on x86-64 and AArch64), and the four planes of a chunk
(1,056 bytes each, 992 at λ = 24). That is below the mode's signing (24.5 to 67.2 KiB, the table),
so that a device that signs in the mode has that memory already, but above the default build's key
generation of L1-gf16-fast (14.2 KiB). In an earlier tree of 0.2.0 on the M4 (2026-12-18), passes of
eight equations took 11.0 to 12.5 KiB and 6.6 to 9.5 % more time at level 1 (0.7 to 3.9 % at levels
3 and 5), and passes of 24 up to 23.1 KiB for at most 2.3 % less time. The mode's key generation
takes, over the default build's time (the median of the passes' ratios in the
[performance section](https://github.com/votura-io/quadric/blob/main/mqom/docs/performance.md)'s
runs of 2026-12-19), 0.93 to 0.99 over GF(16) and 0.86 to 0.96 over GF(2) on the M4 (the table,
0.2.0 in the same runs 0.99 to 1.08 and 0.95 to 0.99, 0.1.8 on 2026-12-18: 1.12 to 1.60 over
GF(16)), on an AMD EPYC of the Milan generation 0.78 to 0.97 over GF(16) and 1.04 to 1.09 over GF(2)
with AVX2, detected at run time (0.2.0: 0.89 to 1.07 and 1.12 to 1.31, 0.1.8: 1.06 to 1.39 over
GF(16)), and on an AMD EPYC 9B14 (Zen 4) with GFNI, where both builds multiply by `VGF2P8MULB`, 1.03
to 1.10 over GF(16) and 0.99 to 1.06 over GF(2) (0.2.0: 1.11 to 1.28 and 1.11 to 1.33, 0.1.8: 1.26
to 2.05 over GF(16)). With the portable cfg it takes 1.03 to 1.06 over GF(16) and 1.02 to 1.04 over
GF(2) (0.2.0: 1.05 to 1.12 and 1.07 to 1.13, 0.1.8 on 2026-12-18: 1.09 to 1.25 over GF(16)), and on
i686 0.99 to 1.02 and 1.01 to 1.03 (0.2.0: 1.02 to 1.07 and 1.06 to 1.10, 0.1.8: 1.02 to 1.20 over
GF(16)). The completion of a pre-signature (6.1 to 39.5 KiB) is the same code in both modes. In
0.1.4 a third of the mode's time in a profile of L1-gf2-shorter-ot was SHAKE, one sponge at a time.
With the sponges in lockstep the mode signs in 0.80 to 0.97 times the time of 0.1.4's mode on the M4
(verification 0.81 to 0.95) and in 0.84 to 0.96 times on the EPYC (verification 0.84 to 0.96, the
minima of two runs of 30, 12 and 8 calls at levels 1, 3 and 5, load average 140), where Cachegrind
counts 0.03 to 8.4 % fewer instructions for signing and verification. Four walks in lockstep on AVX2
had signed in 0.66 to 0.89 times the time of 0.1.4's mode, for more heap than 0.1.4. The multiples
of the PIOP, formed once a row for every pass rather than once a column, add more where the
equations are large.
