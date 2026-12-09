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
seed again, and the public matrices P1 and P2 of every equation. With the feature `signature` the
keys and signatures implement the traits of the `signature` crate 3.0 (see Features).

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
  division by f, the matrix Φ and the trace-like coefficient, the products in the ring with loops
  of a known length against those, the dot products of every backend of the processor (NEON with
  and without `UDOT` on AArch64, AVX2 on x86-64, the portable code) against the integers for
  lengths around the vector widths, the packing
  (round trips and the refusal of q and of padding bits), and the key and signature sizes of
  every instance (Tables 4 and 17 of the specification).
* **The constant-time pieces** (unit tests): the sampler of secret bytes against the branching
  one on streams that draw the rejected value often, and the linear solver against a Gaussian
  elimination with branches, on random systems of every rank from m down to m − ∆ − 2, consistent
  and not: the rank, the refusal below m − ∆, the consistency and the solution.
* **The transform of key generation** (unit tests): its tables against the multiplication of the
  ring, for sums of products of random elements of each q and ℓ, and `reeval` against `eval`
  after `interp`. Its sums against the direct ones at the largest inputs, reduced below q or only
  below 256. The pairs of points ±x evaluated at once against their two rows, and the grouping of
  the rows (eight pairs for ℓ = 10 and one for ℓ = 3 when q is 31 or 127, none for q = 7). The
  products of planes by tiles against the sums, and on processors with AVX2 the products by rows.
  P3 against that of the dot products of the coefficients (0.1.0) for random secret matrices of one
  instance of each q and ℓ.
* **Rejection sampling of public bytes** (unit test): against the rule of the specification,
  byte by byte, for the three q, on streams with few and with many values to reject, tails that
  run out, and heads and tails around the words of eight bytes and the blocks of 64.
* **AES-128 in counter mode** (unit tests): every backend of the processor against the `aes`
  crate for streams of 0 to 1,000 bytes and several stream numbers, and the FIPS 197 block. CI runs
  the tests, the known answers and the constant-time check also with
  `--cfg quadric_qruov_backend="portable"`, which forces the `aes` crate and the portable products
  (on AArch64 the NEON products without `UDOT`), on x86-64 and arm64 Linux.
* **The `signature` traits** (`tests/signature.rs`, the feature `signature`): randomized signing
  through the trait gives the inherent `sign`'s signature for the same generator, with the secret
  key and with the key pair. Verification through the trait accepts the signatures of the key and
  refuses another message, a flipped byte, another key and the instances of other lengths. A
  signature decoded from bytes alone verifies under the SHAKE instance's key through the trait,
  and the inherent `verify` refuses it. The encoding round trips, lengths of no instance are
  refused, a failing generator gives an error, and generic code signs and verifies. A unit test
  checks that two instances have signatures of the same length exactly when they share the
  category, q and ℓ.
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
  products of the public rows with matrices formed from the secrets: `UDOT` on AArch64 processors
  with the dot-product instructions and `UMULL` with `UADALP` on the others, `VPMADDUBSW` with
  `VPMADDWD` on x86-64 processors with AVX2, and portable code, which the compiler vectorizes,
  elsewhere.
* **Key generation** computes P3 by the evaluation and interpolation transform of the package's
  optimized code (EMI): each ring element becomes LL values in F_q (5 for ℓ = 3, 19 or 23 for
  ℓ = 10), a product of matrices over the ring becomes LL products of matrices over F_q, and the
  interpolation folds the reduction modulo f in. The matrices of the transform are public, the
  values of S' and of the products secret: the transform is sums of products and masked folds in
  16-bit lanes (`UMLAL`, `USHL`, `UMIN`, `UZP1` on NEON, `VPMULLW` and the like on AVX2), and the
  products of the planes go by tiles of four rows by four, whose sums are reduced modulo q by
  folds in the vector registers (`UDOT`, `ADDP`, `AND`, `USHL`, `UMIN`, `UZP1` on AArch64) or end
  with side-channel-toolkit's constant-time selection. On AVX2 the products of the symmetric P1 go
  by rows: its plane, public, is laid out once by groups of four rows, and the secret rows are
  broadcast four bytes at a time against it.
* **The signature** s is brought to its canonical sign (the smaller of s and −s) without a branch,
  then published.
* **The public matrices** P1 and P2 are public, and so are their streams, so the AES instances
  expand them on the AES instructions where the processor has them (`AESE` and `AESMC` on
  AArch64, AES-NI and VAES on x86-64, detected at run time with the feature `std`) and with the
  `aes` crate elsewhere, and their rejection sampling branches: it finds the rejected bytes of
  each block of 64 as the bits of a mask, by vector compares (`CMEQ` on NEON, `VPCMPEQB` on AVX2)
  or eight bytes at a time in a word, and replaces each by the next accepted byte of the tail,
  which it reads only as far as needed.

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. The rest
is constant time in every build.

Every instruction that the AArch64 release builds for macOS and Linux apply to secrets is a
data-independent-time instruction of the Arm Architecture Reference Manual (DDI 0487 M.d, section
B1.5.6 and the operational information of each instruction), the SHA-3 instructions of the
`keccak` crate's SHAKE (`EOR3`, `RAX1`, `XAR`, `BCAX`) included, and `UDOT` (C7.2.415 and
C7.2.416), written as assembly since its intrinsics are not stable in Rust 1.95. That took these
changes, seen in the assembly (rustc 1.100.1, checked on 2026-12-08, and again on 2026-12-09 for
the vector code of 0.1.2):

* The dot products over F_q are NEON code on AArch64 (`UDOT`, or `UMULL` and `UADALP`), whose sums
  leave
  the vector registers by `ADDV` and `UMOV` written as assembly, with their last few products
  kept scalar, and the multiplier and the masks of the row operations enter the vector registers
  from memory: LLVM used `FMOV` (general) in all three places, which is not on Arm's list.
* The transform of key generation runs on NEON intrinsics, eight lanes of 16 bits at a time:
  written as plain Rust, LLVM split its sums into pieces of every width and moved one of them out
  with `FMOV` (general).
* The tiles of the products of planes reduce their sums in the vector registers and store their
  bytes through memory behind an optimization barrier: otherwise LLVM took a row of four bytes
  straight from the vector register with `FMOV` (general). And the portable products are not
  compiled for AArch64 with NEON, not even behind the detection of the processor, since their
  vectorized sums end in `FMOV` (general).
* The masks of the echelon form and of the canonical sign pass through optimization barriers
  (`core::hint::black_box`). Without them LLVM turned the masked selections on the pivot count
  into branches, in the AArch64 assembly and under Valgrind on x86-64.
* Two scalar loops, the sums of P3 in key generation and the linear part of the system in
  signing, end their reduction modulo q with side-channel-toolkit's constant-time comparison and
  selection (`ct::Mask`, inline assembly: `CMP`, `CSETM`, `TST` and `CSEL`). In the Linux build
  LLVM turned the mask of the plain reduction into a branch on its sign bit (`TBNZ`), which
  Valgrind on arm64 Linux reported. The macOS build had no such branch.

The other `FMOV` instructions move public values (the key schedule of the public seed, the AES
counter blocks, the constant ⌊2^16/q⌋ of the reductions, the masks of the sampling of the public
matrices, verification), every `UDIV` divides public values (lengths, q, the entries of the
transform's tables), and the branches left in the code on secrets test public lengths or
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

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and so is
`signature`:

* `std`: the standard library, which detects the AES instructions (AArch64, AES-NI, VAES), the
  dot-product instructions of AArch64 (`UDOT`), AVX2 and DIT at run time (side-channel-toolkit's
  `std`). Without it the crate is `no_std` and needs only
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
* `signature`: the traits of the `signature` crate 3.0, re-exported as `quadric_qruov::signature`.
  `RandomizedSigner` for `SecretKey` and `KeyPair`, which makes the inherent `sign`'s three
  requests to the generator, so the same generator gives the same signature. `Keypair` for
  `KeyPair`. `Verifier` for `PublicKey`. `SignatureEncoding` for `Signature`: the AES and SHAKE
  instances of a category, q and ℓ have the same signatures and every other pair of instances
  differs in length, so a signature decoded from bytes alone takes the AES instance of its length,
  and the trait's `verify` checks it under the instance of the public key when the length is that
  instance's (the inherent `verify` still refuses a signature of another instance). There is no
  deterministic `Signer`: the specification defines no deterministic signing and asks for random
  or pseudorandom values in signing (section 4.9).

The minimum Rust version is 1.95. A new minimum comes only in a minor release and only to a
compiler stable for at least six months.

## Performance

Against the package's optimized implementation (`Optimized_Implementation/opt`, portable C,
built with `-O3` as its makefile does, Apple clang 21, OpenSSL 3.5.10 for AES and SHAKE, and
`-mcpu=native` made no difference) on the Apple M4, in milliseconds. C: the median of 21 runs of
key generation, signing of 32 bytes and verification. This crate: criterion's estimates of its
benchmark (`cargo bench -p quadric-qruov --bench qruov -- --warm-up-time 1 --measurement-time 3`),
rustc 1.100.1, default features. Two runs of each side, alternated per instance with 0.1.1 (C,
0.1.1, this version, this version, 0.1.1, C, all from one directory), and their mean. Measured on
2026-12-09 in two passes, the first disturbed by other load near its end: for each cell the table
takes the pass whose runs agree better, 75 of the 90 from the second (load average 1.7 to 3.7).
The two runs of each side then agree within 5.1 %. A ratio above 1 means this crate is faster.

| instance | keygen, C / this crate (ms) | sign | verify | C ÷ this crate: keygen, sign, verify | speed-up over 0.1.1: keygen, sign, verify |
|---|---|---|---|---|---|
| qruov1q127l3v156m54aes | 1.43 / 0.72 | 0.32 / 0.26 | 0.18 / 0.049 | 2.00, 1.22, 3.66 | 1.43, 1.14, 2.10 |
| qruov1q127l3v156m54shake | 1.74 / 1.01 | 0.62 / 0.55 | 0.47 / 0.34 | 1.73, 1.12, 1.40 | 1.31, 1.07, 1.15 |
| qruov1q127l10v540m60aes | 5.12 / 2.08 | 9.01 / 0.54 | 0.54 / 0.18 | 2.47, 16.64, 2.93 | 1.27, 1.43, 1.33 |
| qruov1q127l10v540m60shake | 5.94 / 2.88 | 10.0 / 1.34 | 1.36 / 0.98 | 2.06, 7.51, 1.38 | 1.19, 1.18, 1.06 |
| qruov1q31l3v165m60aes | 2.02 / 0.92 | 0.47 / 0.34 | 0.27 / 0.071 | 2.19, 1.39, 3.81 | 1.43, 1.14, 1.89 |
| qruov1q31l3v165m60shake | 2.40 / 1.30 | 0.85 / 0.71 | 0.65 / 0.45 | 1.85, 1.19, 1.44 | 1.30, 1.07, 1.14 |
| qruov1q31l10v600m70aes | 7.15 / 2.75 | 13.9 / 0.77 | 0.99 / 0.30 | 2.60, 17.98, 3.32 | 1.31, 1.55, 1.42 |
| qruov1q31l10v600m70shake | 8.23 / 3.91 | 14.8 / 1.96 | 2.18 / 1.52 | 2.11, 7.59, 1.43 | 1.21, 1.21, 1.06 |
| qruov1q7l10v740m100aes | 35.5 / 9.01 | 32.6 / 2.37 | 4.53 / 1.14 | 3.94, 13.77, 3.98 | 1.16, 1.36, 1.15 |
| qruov1q7l10v740m100shake | 38.5 / 12.0 | 35.7 / 5.35 | 7.43 / 4.13 | 3.22, 6.67, 1.80 | 1.12, 1.16, 1.04 |
| qruov3q127l3v228m78aes | 10.2 / 2.10 | 1.21 / 0.67 | 0.52 / 0.13 | 4.86, 1.80, 3.85 | 1.50, 1.18, 2.06 |
| qruov3q127l3v228m78shake | 11.1 / 2.95 | 2.06 / 1.53 | 1.36 / 0.99 | 3.76, 1.35, 1.38 | 1.36, 1.08, 1.14 |
| qruov3q127l10v820m90aes | 18.3 / 7.29 | 31.4 / 1.71 | 1.79 / 0.55 | 2.50, 18.37, 3.26 | 1.25, 1.55, 1.46 |
| qruov3q127l10v820m90shake | 20.9 / 10.0 | 34.3 / 4.45 | 4.44 / 3.27 | 2.08, 7.71, 1.36 | 1.18, 1.20, 1.08 |
| qruov3q31l3v246m87aes | 7.80 / 3.26 | 1.43 / 0.95 | 0.88 / 0.22 | 2.39, 1.50, 4.09 | 1.39, 1.18, 1.91 |
| qruov3q31l3v246m87shake | 8.94 / 4.42 | 2.57 / 2.11 | 2.03 / 1.38 | 2.02, 1.22, 1.48 | 1.29, 1.09, 1.15 |
| qruov3q31l10v890m100aes | 34.4 / 8.90 | 41.8 / 2.63 | 3.01 / 1.09 | 3.86, 15.87, 2.75 | 1.25, 1.45, 1.27 |
| qruov3q31l10v890m100shake | 38.0 / 12.7 | 45.7 / 6.34 | 6.61 / 4.81 | 2.99, 7.21, 1.37 | 1.17, 1.18, 1.05 |
| qruov3q7l10v1100m140aes | 125.5 / 27.5 | 98.8 / 7.06 | 14.4 / 3.56 | 4.56, 13.99, 4.04 | 1.17, 1.35, 1.14 |
| qruov3q7l10v1100m140shake | 134.3 / 36.4 | 107.7 / 16.0 | 22.7 / 12.5 | 3.69, 6.74, 1.82 | 1.12, 1.15, 1.03 |
| qruov5q127l3v306m105aes | 15.6 / 5.93 | 2.37 / 1.44 | 1.24 / 0.31 | 2.62, 1.65, 3.98 | 1.45, 1.23, 2.06 |
| qruov5q127l3v306m105shake | 17.6 / 7.92 | 4.38 / 3.50 | 3.25 / 2.37 | 2.22, 1.25, 1.37 | 1.35, 1.10, 1.14 |
| qruov5q127l10v1040m110aes | 55.8 / 13.6 | 60.5 / 3.23 | 3.39 / 1.19 | 4.12, 18.74, 2.85 | 1.30, 1.54, 1.38 |
| qruov5q127l10v1040m110shake | 60.9 / 18.9 | 66.0 / 8.54 | 8.51 / 6.50 | 3.22, 7.73, 1.31 | 1.21, 1.20, 1.06 |
| qruov5q31l3v324m114aes | 43.9 / 7.56 | 3.42 / 2.09 | 2.04 / 0.63 | 5.80, 1.64, 3.23 | 1.42, 1.18, 1.65 |
| qruov5q31l3v324m114shake | 46.9 / 10.3 | 5.95 / 4.69 | 4.60 / 3.30 | 4.57, 1.27, 1.39 | 1.32, 1.09, 1.12 |
| qruov5q31l10v1120m120aes | 50.1 / 16.2 | 78.3 / 4.67 | 5.76 / 2.12 | 3.10, 16.77, 2.71 | 1.23, 1.47, 1.23 |
| qruov5q31l10v1120m120shake | 56.9 / 23.1 | 85.6 / 11.6 | 12.4 / 9.03 | 2.46, 7.39, 1.37 | 1.17, 1.19, 1.05 |
| qruov5q7l10v1490m190aes | 249.0 / 73.5 | 242.2 / 17.5 | 34.6 / 8.58 | 3.39, 13.87, 4.03 | 1.26, 1.33, 1.13 |
| qruov5q7l10v1490m190shake | 271.3 / 95.6 | 272.3 / 39.8 | 55.9 / 30.8 | 2.84, 6.83, 1.81 | 1.20, 1.14, 1.03 |

This crate is faster everywhere, and faster than 0.1.1 everywhere: key generation by 1.12 to 1.50
times, signing by 1.07 to 1.55 and verification by 1.03 to 2.10, with `UDOT` for the dot products
and the products of the planes, the pairs of opposite points ±x of the evaluation computed at
once, and the unpacking eight elements a word. Signing with ℓ = 10 is 6.7 to 18.7 times faster
than the package's: its signing (`qruov_common_sign_scalar`, the same in its reference and
portable optimized code) multiplies ring elements in scalar loops over their coefficients
(`fql_dot`), where this crate forms the products as vectorized F_q dot products, which is probably
the difference. With ℓ = 3 signing is 1.12 to 1.80 times faster. Key generation is 1.73 to 5.80
times faster, both sides multiplying in the evaluation domain. Verification is 1.31 to 4.09 times
faster, the most for q = 7 with AES (about 4). The SHAKE instances spend much of their time in
SHAKE128, which both sides compute one state at a time.

On x86-64 (AMD EPYC Milan, a shared machine at a load average of 139 to 145, gcc 13.3, measured
on 2026-12-09), for six instances (1q127L3 with AES and SHAKE, 1q127L10, 1q31L3, 1q7L10 and
3q31L10 with AES), this version and 0.1.1 interleaved in one program and the medians of their
alternated runs: key generation takes 2.10 to 3.05 times less time than in 0.1.1, signing 1.13 to
2.56 times less and verification 1.15 to 2.61 times less, with AVX2 for the dot products, the
products of the planes, the transform and the sampling. The package's AVX2 build
(`Optimized_Implementation/avx2`) is still faster there, by 1.8 to 3.3 times at key generation,
1.4 to 3.3 at signing and 1.1 to 2.5 at verification (3.3 to 8.3, 1.8 to 5.3 and 1.3 to 3.7
against 0.1.1).

Key generation uses at most 4,279 bytes of stack on AArch64 and signing 4,239, and 4,295 and
4,455 on x86-64 with AVX2, in every instance (side-channel-toolkit's `stack_depth`, the most of
three fresh threads, without `zeroize`), since the matrices are on the heap. The 16 KiB wipe is
about 3.7 times the largest.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the QR-UOV team, see [`NOTICE`](NOTICE).
