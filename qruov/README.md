# quadric-qruov

The QR-UOV signature scheme in the version of round 3 of NIST's call for additional digital
signature schemes (the QR-UOV specification, version 3.0, August 31, 2026), in Rust, for its 30
instances: the six main parameter sets (q = 127, ℓ = 3 and ℓ = 10) and the nine additional ones
(q = 7 and q = 31) of the NIST categories I, III and V, each with the public seed expanded by
AES-128 or by SHAKE128. Keys, signatures and their encodings are byte for byte those of the
implementation of the round-3 package (`QR_UOV-Round3`).

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.1, not audited.

```toml
[dependencies]
quadric-qruov = "0.1"
```

## Usage

```rust
use quadric_qruov::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let params = Params::QRUOV1_Q127_L3_AES;
let pair = keygen(&params, &mut rng);                 // one request: seed_sk
let sig = pair.secret.sign(b"message", &mut rng)?;    // three: seed_y, seed_r, seed_sol
assert!(pair.public.verify(b"message", &sig));
# Ok::<(), quadric_qruov::Error>(())
```

`keygen_from_randomness` and `SecretKey::sign_with_randomness` take the random inputs directly,
for tests and known answers. Every randomized function takes the caller's generator, a
`CryptoRng` of `rand_core` 0.10 (re-exported as `quadric_qruov::rand_core`), which `rand::rng()` of
`rand` 0.10 is. The secret key is the 32-byte seed, from which signing derives S' and the public
seed again, and the public matrices P1 and P2 of every equation.

| instances | q | ℓ | (v, m) | public key | signature (bytes) |
|---|---|---|---|---|---|
| `QRUOV1_Q127_L3_AES`, `_SHAKE` | 127 | 3 | (156, 54) | 24,256 | 200 |
| `QRUOV1_Q127_L10_*` | 127 | 10 | (540, 60) | 11,041 | 541 |
| `QRUOV1_Q31_L3_*` | 31 | 3 | (165, 60) | 23,641 | 157 |
| `QRUOV1_Q31_L10_*` | 31 | 10 | (600, 70) | 12,266 | 435 |
| `QRUOV1_Q7_L10_*` | 7 | 10 | (740, 100) | 20,641 | 331 |
| `QRUOV3_Q127_L3_*` | 127 | 3 | (228, 78) | 71,884 | 292 |
| `QRUOV3_Q127_L10_*` | 127 | 10 | (820, 90) | 35,454 | 821 |
| `QRUOV3_Q31_L3_*` | 31 | 3 | (246, 87) | 70,976 | 233 |
| `QRUOV3_Q31_L10_*` | 31 | 10 | (890, 100) | 34,391 | 643 |
| `QRUOV3_Q7_L10_*` | 7 | 10 | (1100, 140) | 55,141 | 489 |
| `QRUOV5_Q127_L3_*` | 127 | 3 | (306, 105) | 173,660 | 392 |
| `QRUOV5_Q127_L10_*` | 127 | 10 | (1040, 110) | 63,541 | 1,039 |
| `QRUOV5_Q31_L3_*` | 31 | 3 | (324, 114) | 158,405 | 306 |
| `QRUOV5_Q31_L10_*` | 31 | 10 | (1120, 120) | 58,516 | 807 |
| `QRUOV5_Q7_L10_*` | 7 | 10 | (1490, 190) | 135,391 | 662 |

The secret key is 32 bytes in every instance. `Params::name` is the package's algorithm name,
for example `qruov1q127l3v156m54aes`.

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the 30
  instances, 3,000 in all. Every vector checks the SHA-256 of the public key, of the secret key
  and of the signature, the decoding of the signature and its verification. The tests replay the
  NIST AES-256 CTR DRBG (`tests/support/mod.rs`). The digests come from the package's KAT files
  (`tools/kat/gen_kats.sh`, below).
* **Refusals and round trips** (`tests/negative.rs`): every instance signs and verifies, every
  byte of a signature flipped three ways (for q = 127, 31 and 7), the negated signature −s (which
  satisfies the equations, so that only the check of the canonical form refuses it), a public key
  holding the value q or a set padding bit, another message, key or instance, encodings and random
  inputs of the wrong length, the round trips of the encodings, deterministic signing.
* **The arithmetic** (unit tests): the reductions modulo q against the remainder for every input
  below 2^16 and the inverses, products in F_q\[x\]/(f) against schoolbook multiplication and
  division by f, the matrix Φ and the trace-like coefficient, the dot products (NEON on AArch64)
  against a scalar loop for lengths around the vector widths, the packing
  (round trips and the refusal of q and of padding bits), and the key and signature sizes of
  every instance (Tables 4 and 17 of the specification).
* **The constant-time pieces** (unit tests): the sampler of secret bytes against the branching
  one on streams that draw the rejected value often, and the linear solver against a Gaussian
  elimination with branches, on random systems of every rank from m down to m − ∆ − 2, consistent
  and not: the rank, the refusal below m − ∆, the consistency and the solution.
* **The transform of key generation** (unit tests): its tables against the multiplication of the
  ring, for sums of products of random elements of each q and ℓ, and `reeval` against `eval`
  after `interp`. Its sums against the direct ones at the largest inputs, reduced below q or only
  below 256. The products of planes against dot products. P3 against that of the dot products of
  the coefficients (0.1.0) for random secret matrices of one instance of each q and ℓ.
* **Rejection sampling of public bytes** (unit test): against the rule of the specification,
  byte by byte, for the three q, on streams with few and with many values to reject, tails that
  run out, and heads and tails around the words of eight bytes and the blocks of 64.
* **AES-128 in counter mode** (unit tests): every backend of the processor against the `aes`
  crate for streams of 0 to 1,000 bytes and several stream numbers, and the FIPS 197 block. CI runs
  the tests and the known answers also with the `aes` crate forced
  (`--cfg quadric_qruov_backend="portable"`) on x86-64 and arm64 Linux.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing and the comparison of secret keys
  for the 30 instances under Valgrind's Memcheck with every secret marked undefined. CI runs it
  with the feature `constant-time` on x86-64 and arm64 Linux, and Memcheck must report nothing.
  CI also builds the crate without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`, and runs the tests on 32-bit x86.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/QR_UOV-Round3 <scratch dir>
```

The script copies the package's reference implementation into the scratch directory once per
instance, builds its KAT generator there (`make PARAM=… PRG=…`, with OpenSSL 3 for SHAKE, AES and
the NIST DRBG), runs it and checks that the `.rsp` file it writes is byte for byte the package's.
`tools/kat/compact.py` then keeps, for each vector, the seed, the length and SHA-256 of the
message, and the SHA-256 of the public key, the secret key and the signature (the package's files
take 384 MB). Generated on 2026-12-08 with Apple clang 21 and OpenSSL 3.5 from Homebrew: all 30
generators wrote the package's files.

## Side channels

The secrets are the seed, S', the vinegar variables, the linear system of signing (L and u), its
echelon form, its solution and the free variables of it. The specification treats the rank of L as
observable (Appendix A), and signing depends on it: it fails below m − ∆, and the number of salts
it tries until the system is consistent depends on the rank. With the feature `constant-time`,
nothing else that is secret decides a branch or a memory address:

* **The linear system** is brought to row echelon form with the identity alongside, by a pivot
  search that examines every candidate row and by masked row operations, so that the pivot columns
  stay secret (Appendix A.3). Inverses are powers (a^(q−2)). The rows of the identity part that
  match the zero rows span the left kernel of L, against which each hash t is checked. Whether a
  salt makes the system consistent is declassified: for t uniform, as a hash, the system is
  consistent with probability q^−(m − rank) whatever L and u are, so the number of tries tells only
  the rank. The back substitution places the free variables and the pivot values by masks.
* **Rejection sampling** of secret bytes (S', the vinegar variables, the free variables, and the
  hashes of the salts tried, which stay secret until one is chosen) runs as two order-preserving
  compactions and an expansion, each a logarithmic number of data-parallel rounds, with the output
  of the sampler of the specification (checked against it).
* **The arithmetic** reduces modulo q by multiplication (Barrett) or by folding the high bits
  (q = 2^k − 1), never by division. Products of the public matrices by secret vectors are F_q dot
  products of the public rows with matrices formed from the secrets, on NEON on AArch64 and in
  portable code, which the compiler vectorizes, elsewhere.
* **Key generation** computes P3 by the evaluation and interpolation transform of the package's
  optimized code (EMI): each ring element becomes LL values in F_q (5 for ℓ = 3, 19 or 23 for
  ℓ = 10), a product of matrices over the ring becomes LL products of matrices over F_q, and the
  interpolation folds the reduction modulo f in. The matrices of the transform are public, the
  values of S' and of the products secret: the transform is sums of products and masked folds in
  16-bit lanes (`UMLAL`, `USHL`, `UMIN`, `UZP1` on NEON), and the products are F_q dot products
  whose sums end with side-channel-toolkit's constant-time selection.
* **The signature** s is brought to its canonical sign (the smaller of s and −s) without a branch,
  then published.
* **The public matrices** P1 and P2 are public, and so are their streams, so the AES instances
  expand them on the AES instructions where the processor has them (`AESE` and `AESMC` on
  AArch64, AES-NI and VAES on x86-64, detected at run time with the feature `std`) and with the
  `aes` crate elsewhere, and their rejection sampling branches: it finds the rejected bytes of
  each block of 64 as the bits of a mask, eight bytes at a time, and replaces each by the next
  accepted byte of the tail, which it reads only as far as needed.

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. The rest
is constant time in every build.

Every instruction that the AArch64 release builds for macOS and Linux apply to secrets is a
data-independent-time instruction of the Arm Architecture Reference Manual (DDI 0487 M.d, section
B1.5.6 and the operational information of each instruction), the SHA-3 instructions of the
`keccak` crate's SHAKE (`EOR3`, `RAX1`, `XAR`, `BCAX`) included. That took four changes, seen in
the assembly (rustc 1.100.1, checked on 2026-12-08):

* The dot products over F_q are NEON code on AArch64 (`UMULL` and `UADALP`), whose sums leave
  the vector registers by `ADDV` and `UMOV` written as assembly, with their last few products
  kept scalar, and the multiplier and the masks of the row operations enter the vector registers
  from memory: LLVM used `FMOV` (general) in all three places, which is not on Arm's list.
* The transform of key generation runs on NEON intrinsics, eight lanes of 16 bits at a time:
  written as plain Rust, LLVM split its sums into pieces of every width and moved one of them out
  with `FMOV` (general).
* The masks of the echelon form and of the canonical sign pass through optimization barriers
  (`core::hint::black_box`). Without them LLVM turned the masked selections on the pivot count
  into branches, in the AArch64 assembly and under Valgrind on x86-64.
* Two scalar loops, the sums of P3 in key generation and the linear part of the system in
  signing, end their reduction modulo q with side-channel-toolkit's constant-time comparison and
  selection (`ct::Mask`, inline assembly: `CMP`, `CSETM`, `TST` and `CSEL`). In the Linux build
  LLVM turned the mask of the plain reduction into a branch on its sign bit (`TBNZ`), which
  Valgrind on arm64 Linux reported. The macOS build had no such branch.

The other `FMOV` instructions move public values (the key schedule of the public seed, the AES
counter blocks, the constant ⌊2^16/q⌋ of the reductions, verification), every `UDIV` divides
public values (lengths, q), and the branches left in the code on secrets test public lengths or
the declassified rank and consistency. A new compiler can change this, so CI runs the check under
Valgrind every week.

The secrets are wiped on drop, and key generation and signing overwrite 16 KiB of the stack below
their frames, with the feature `zeroize`, on by default. Wiping is best effort: the compiler may
copy a secret where no wiped object reaches.

Signing fails with `Error::SigningFailed` when the rank of L is below m − ∆, as the package's
`crypto_sign` does. For q = 127 the specification puts this at about 1.2·10⁻¹⁹ per signature, under
the heuristic that L behaves as a uniformly random matrix (section 6.2), and its security proof
assumes at most 2⁶¹ signatures per key. Signing again with fresh randomness succeeds.

## Features

`std` and `zeroize` are on by default, and `constant-time` is off since it costs time:

* `std`: the standard library, which detects the AES instructions (AArch64, AES-NI, VAES) and DIT
  at run time (side-channel-toolkit's `std`). Without it the crate is `no_std` and needs only
  `alloc`, and it uses what the target enables at compile time, for example with
  `-C target-feature=+aes`. CI builds it for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`.
* `constant-time`: Arm's DIT around key generation and signing, and the comparison of secret keys
  without an early exit (`subtle`).
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries, the overwriting of the stack after key generation and signing, and the SHAKE
  sponge (`shake/zeroize`). Explicit calls (`Zeroize::zeroize`) and the `Zeroizing` encodings that
  the API returns wipe either way.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.

The minimum Rust version is 1.95. A new minimum comes only in a minor release and only to a
compiler stable for at least six months.

## Performance

Against the package's optimized implementation (`Optimized_Implementation/opt`, portable C,
built with `-O3` as its makefile does, Apple clang 21, OpenSSL 3.5.10 for AES and SHAKE, and
`-mcpu=native` made no difference) on the Apple M4, in milliseconds: the median of 21 runs of key
generation, signing of 32 bytes and verification, the mean of four such runs of each side from
two passes that alternate the sides per instance (C, this crate, this crate, C), rustc 1.100.1,
default features, measured on 2026-12-08 with a load average of 2.5 to 3.8. A ratio above 1 means
this crate is faster. The runs of a side differ by up to 16 %.

| instance | keygen, C / this crate (ms) | sign | verify | C ÷ this crate: keygen, sign, verify |
|---|---|---|---|---|
| qruov1q127l3v156m54aes | 1.39 / 1.03 | 0.319 / 0.286 | 0.177 / 0.104 | 1.36, 1.11, 1.70 |
| qruov1q127l3v156m54shake | 1.7 / 1.31 | 0.613 / 0.571 | 0.469 / 0.383 | 1.30, 1.07, 1.22 |
| qruov1q127l10v540m60aes | 5.12 / 2.62 | 8.61 / 0.770 | 0.531 / 0.242 | 1.96, 11.18, 2.19 |
| qruov1q127l10v540m60shake | 5.98 / 3.41 | 9.48 / 1.56 | 1.34 / 1.03 | 1.75, 6.09, 1.31 |
| qruov1q31l3v165m60aes | 1.99 / 1.32 | 0.465 / 0.370 | 0.270 / 0.135 | 1.51, 1.26, 2.00 |
| qruov1q31l3v165m60shake | 2.39 / 1.69 | 0.854 / 0.746 | 0.647 / 0.503 | 1.41, 1.15, 1.29 |
| qruov1q31l10v600m70aes | 7.05 / 3.53 | 13 / 1.21 | 0.979 / 0.425 | 2.00, 10.73, 2.31 |
| qruov1q31l10v600m70shake | 8.28 / 4.7 | 14.2 / 2.39 | 2.16 / 1.58 | 1.76, 5.96, 1.37 |
| qruov1q7l10v740m100aes | 35.6 / 10.6 | 31.5 / 3.25 | 4.54 / 1.33 | 3.37, 9.69, 3.42 |
| qruov1q7l10v740m100shake | 38.7 / 13.4 | 34.3 / 6.21 | 7.45 / 4.25 | 2.90, 5.52, 1.75 |
| qruov3q127l3v228m78aes | 10.3 / 3.15 | 1.21 / 0.758 | 0.525 / 0.282 | 3.26, 1.59, 1.86 |
| qruov3q127l3v228m78shake | 11.2 / 4.14 | 2.08 / 1.63 | 1.39 / 1.14 | 2.71, 1.27, 1.22 |
| qruov3q127l10v820m90aes | 18.4 / 9.24 | 31.1 / 2.7 | 1.78 / 0.873 | 2.00, 11.52, 2.04 |
| qruov3q127l10v820m90shake | 21.1 / 12 | 34.1 / 5.46 | 4.45 / 3.59 | 1.76, 6.24, 1.24 |
| qruov3q31l3v246m87aes | 7.91 / 4.61 | 1.45 / 1.13 | 0.895 / 0.461 | 1.72, 1.28, 1.94 |
| qruov3q31l3v246m87shake | 9.06 / 5.76 | 2.63 / 2.28 | 2.08 / 1.61 | 1.57, 1.16, 1.29 |
| qruov3q31l10v890m100aes | 36.5 / 11.3 | 41.8 / 4.12 | 3.06 / 1.5 | 3.21, 10.15, 2.05 |
| qruov3q31l10v890m100shake | 40.2 / 15 | 45 / 7.61 | 6.74 / 5.12 | 2.68, 5.92, 1.31 |
| qruov3q7l10v1100m140aes | 127 / 32.2 | 99 / 9.46 | 14.3 / 3.99 | 3.95, 10.47, 3.58 |
| qruov3q7l10v1100m140shake | 136 / 41.1 | 109 / 18.3 | 23 / 12.9 | 3.31, 5.93, 1.78 |
| qruov5q127l3v306m105aes | 16.1 / 8.7 | 2.4 / 1.78 | 1.27 / 0.703 | 1.85, 1.35, 1.80 |
| qruov5q127l3v306m105shake | 18 / 10.8 | 4.44 / 3.85 | 3.31 / 2.8 | 1.67, 1.15, 1.18 |
| qruov5q127l10v1040m110aes | 56.5 / 17.9 | 61.4 / 5.04 | 3.44 / 1.73 | 3.16, 12.18, 1.98 |
| qruov5q127l10v1040m110shake | 61.8 / 23.1 | 67.6 / 10.3 | 8.7 / 7.02 | 2.68, 6.55, 1.24 |
| qruov5q31l3v324m114aes | 44.9 / 10.9 | 3.47 / 2.45 | 2.09 / 1.09 | 4.11, 1.42, 1.92 |
| qruov5q31l3v324m114shake | 47.2 / 13.5 | 6.03 / 5.1 | 4.68 / 3.72 | 3.50, 1.18, 1.26 |
| qruov5q31l10v1120m120aes | 50.9 / 20.2 | 81.2 / 6.95 | 5.86 / 2.68 | 2.52, 11.69, 2.18 |
| qruov5q31l10v1120m120shake | 58.1 / 27.4 | 87.4 / 13.9 | 12.5 / 9.66 | 2.12, 6.27, 1.30 |
| qruov5q7l10v1490m190aes | 251 / 92.6 | 247 / 23.3 | 35 / 9.81 | 2.71, 10.59, 3.57 |
| qruov5q7l10v1490m190shake | 274 / 115 | 269 / 45.9 | 56.7 / 32.2 | 2.37, 5.87, 1.76 |

This crate is faster everywhere. Signing with ℓ = 10 is 5.5 to 12.2 times faster: the package's
signing (`qruov_common_sign_scalar`, the same in its reference and portable optimized code)
multiplies ring elements in scalar loops over their coefficients (`fql_dot`), where this crate
forms the products as vectorized F_q dot products, which is probably the difference. With ℓ = 3
signing is 1.07 to 1.59 times faster. Key generation is 1.30 to 4.11 times faster, both sides
multiplying in the evaluation domain (the package's `emi_transform`, this crate's since 0.1.1).
Verification is 1.18 to 3.58 times faster, the most for q = 7 with AES (3.4 to 3.6). The SHAKE
instances spend much of their time in SHAKE128, which both sides compute one state at a time.

On x86-64 (AMD EPYC Milan, a shared machine at a load average of 112 to 145, medians of 11 runs,
the mean of two runs of each side, gcc 13.3, OpenSSL 3.0.13, measured on 2026-12-08), against the
same portable build, this crate signs 1.16 to 3.2 times faster, generates keys at 0.90 to 1.77
times its speed and verifies at 0.92 to 2.48. The package's AVX2 build
(`Optimized_Implementation/avx2`) is 3.3 to 8.3 times faster than this crate at key generation,
1.8 to 5.3 at signing and 1.3 to 3.7 at verification there: this version has no AVX2 code, which
is planned.

Key generation uses at most 3,304 bytes of stack on AArch64 and signing 3,832, in every instance
(side-channel-toolkit's `stack_depth`, the most of three fresh threads, without `zeroize`),
since the matrices are on the heap. The 16 KiB wipe is about 4.3 times the larger.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the QR-UOV team, see [`NOTICE`](NOTICE).
