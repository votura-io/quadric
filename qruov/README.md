# quadric-qruov

[![crates.io](https://img.shields.io/crates/v/quadric-qruov.svg)](https://crates.io/crates/quadric-qruov)
[![docs.rs](https://docs.rs/quadric-qruov/badge.svg)](https://docs.rs/quadric-qruov)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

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
quadric-qruov = "0.2"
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

For a key that signs or verifies many times, `SecretKey::expand` and `PublicKey::expand` give the
expanded keys of Appendix C of the specification: S' and the matrices P1 and F2 = −P1·S' + P2 of
every equation for signing, P1, P2 and P3 for verification, a byte a coefficient. They sign and
verify without expanding the public matrices from the seed (and signing without the products by P1),
with the same signatures, at the cost of their size (`Params::expanded_sk_bytes` and
`Params::expanded_pk_bytes`: 377,724 and 402,586 bytes for `QRUOV1_Q127_L3_*`, the sizes of Table
19, up to 26,972,416 bytes for `QRUOV5_Q7_L10_*`). The specification defines no order of their
bytes: the encodings are this crate's, and decoding one checks its length and that every coefficient
is below q, not its matrices against its seeds.

```rust
use quadric_qruov::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);
let pair = keygen(&Params::QRUOV1_Q127_L3_AES, &mut rng);
let secret = pair.secret.expand();                    // S', P1 and F2
let public = pair.public.expand()?;                   // P1, P2 and P3
let sig = secret.sign(b"message", &mut rng)?;
assert!(public.verify(b"message", &sig) && pair.public.verify(b"message", &sig));
# Ok::<(), quadric_qruov::Error>(())
```

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the 30
  instances, 3,000 in all. Every vector checks the SHA-256 of the public key, of the secret key
  and of the signature, the decoding of the signature and its verification. The tests replay the
  NIST AES-256 CTR DRBG (`tests/support/mod.rs`). The digests come from the package's KAT files
  (`tools/kat/gen_kats.sh`, below). `QUADRIC_KAT_VECTORS=n` in the environment checks the first n
  vectors of each file only (the runs under QEMU, below).
* **Refusals and round trips** (`tests/negative.rs`): every instance signs and verifies, every
  byte of a signature flipped three ways (for q = 127, 31 and 7), the negated signature −s (which
  satisfies the equations, so that only the check of the canonical form refuses it), a public key
  holding the value q or a set padding bit, another message, key or instance, encodings and random
  inputs of the wrong length, the round trips of the encodings, deterministic signing.
* **The arithmetic** (unit tests): the reductions modulo q against the remainder for every input
  below 2^16 and the inverses, the folds that the reduction of 32 bits takes on the targets other
  than x86 and AArch64 (Side channels), on every target, for the 2^16 smallest and largest inputs,
  each power of two and its neighbours and a stream of others (and on every input of 32 bits in an
  ignored test, `cargo test --release --lib fold_and_reduce16_on_every_input -- --ignored`),
  products in F_q\[x\]/(f) against schoolbook multiplication and division by f, the matrix Φ and the
  trace-like coefficient, the products in the ring with loops of a known length against those, the
  dot products of every backend of the processor (NEON with and without `UDOT` on AArch64, AVX2 and
  AVX-512 on x86-64, with and without VNNI, and the VNNI dot product of verification, the portable
  code) against the integers for lengths around the vector widths, the tiles of four rows by four of
  the portable code against the definition and those of NEON with `UDOT` against them, the fused
  rejection sampling and dot products of verification on AVX2 against the sampler and the dot
  product over the integers (every q, from no byte to reject to every byte rejected, tails that run
  out) and the evaluation of verification from the streams against the same from sampled
  coefficients, the packing (round trips and the refusal of q and of padding bits), and the key and
  signature sizes of every instance (Tables 4 and 17 of the specification).
* **The constant-time pieces** (unit tests): the sampler of secret bytes against the branching
  one on streams that draw the rejected value often, and the linear solver against a Gaussian
  elimination with branches, on random systems of every rank from m down to m − ∆ − 2, consistent
  and not: the rank, the refusal below m − ∆, the consistency and the solution, and the direct
  solution of the systems of full rank.
* **The transform of key generation** (unit tests): its tables against the multiplication of the
  ring, for sums of products of random elements of each q and ℓ, and `reeval` against `eval`
  after `interp`. Its sums against the direct ones at the largest inputs, reduced below q or only
  below 256. The pairs of points ±x evaluated at once against their two rows, and the grouping of
  the rows (eight pairs for ℓ = 10 and one for ℓ = 3 when q is 31 or 127, none for q = 7). The
  products of planes by tiles against the sums, and on processors with AVX2 the products by the
  layout of four rows taken from a symmetric matrix's triangle, for the three q and widths that
  are and are not multiples of 4 and 16. The evaluation, the interpolation and the reevaluation of
  every q and ℓ (on AVX2 those of ℓ = 3 by byte operations) against their matrices applied
  directly, for the lengths of key generation and around a step of 32, with random and extreme
  values, and the rows of the tables of ℓ = 3 that the byte operations rely on. P3 against that of
  the dot products of the coefficients (0.1.0) for random secret matrices of one instance of each q
  and ℓ.
* **Signing's linear system on AVX2** (unit test): L and u of every instance with ℓ = 3 against
  those of the dot products, for random S' and vinegar variables, by the kernels of AVX2, of
  AVX-512 and of AVX-512 with VNNI where the processor has them (the products by the layout of four
  rows likewise).
* **SHAKE256** (unit tests): this crate's sponge against the `shake` crate, for inputs of 0 to 299
  bytes and around the blocks of 136, absorbed whole and in two parts at every lane offset, and
  outputs read in pieces that cross lanes and blocks, and on x86 and x86-64 its permutation compiled
  with BMI1 and BMI2 against the plain one, where the processor has them.
* **Rejection sampling of public bytes** (unit test): against the rule of the specification, byte by
  byte, for the three q, on streams with few and with many values to reject (a quarter of the
  bytes), tails that run out, and heads and tails around the words of eight bytes and the blocks of
  32 and 64, on the AVX2 code and on that of AVX-512 VBMI2 where the processor has them.
* **AES-128 in counter mode** (unit tests): every backend of the processor (on x86-64 AES-NI, and
  VAES on 256-bit and on 512-bit registers) against the `aes` crate for streams of 0 to 1,000
  bytes and several stream numbers, and the FIPS 197 block. CI runs
  the tests, the known answers and the constant-time check also with
  `--cfg quadric_qruov_backend="portable"`, which forces the `aes` crate and the portable products
  (on AArch64 the NEON products without `UDOT`), on x86-64 and arm64 Linux.
* **Expanded keys** (`tests/expanded.rs`): the sizes of Table 19, and for every instance of category
  1, the signatures of the expanded secret key equal to those of the compact one with the same
  randomness (with ranks of L below m among them for q = 7), verification by the expanded public key
  agreeing with the compact one on honest, tampered and misdirected signatures, the round trips of
  the encodings and back to the compact keys, and the refusal of coefficients of q and of wrong
  lengths.
* **SHAKE128 several streams at a time** (unit tests): the streams of the processor's width (four on
  AVX2, two with the SHA-3 instructions of AArch64) against the `shake` crate, for lengths around
  the rate of 168 bytes and those of the instances, and the permutation of AVX-512 VL against that
  of AVX2.
* **The layouts of the public matrices** (unit tests): the 16 × 16 transposes of bytes, the
  deinterleaving of ring elements into their coefficient planes, the symmetric matrix from its
  packed upper triangle, and the planes of a transpose, against their definitions, and on AVX2 the
  layout of the three coefficient planes of a triangle at once against that of each plane, for the
  V of the instances and V not a multiple of 4.
* **The stack** (unit test, in a release build without `zeroize`: `cargo test --release
  --no-default-features --features std -p quadric-qruov --lib stack`): the depth that key
  generation, signing, the expansion of the secret key and signing with it write, for every
  instance, measured by side-channel-toolkit's `stack_depth`, stays 8 KiB or more below the 32 KiB
  that the wipe overwrites.
* **The `signature` traits** (`tests/signature.rs`, the feature `signature`): randomized signing
  through the trait gives the inherent `sign`'s signature for the same generator, with the secret
  key and with the key pair. Verification through the trait accepts the signatures of the key and
  refuses another message, a flipped byte, another key and the instances of other lengths. A
  signature decoded from bytes alone verifies under the SHAKE instance's key through the trait, and
  the inherent `verify` refuses it. The encoding round trips, lengths of no instance are refused, a
  failing generator gives an error, and generic code signs and verifies. A unit test checks that two
  instances have signatures of the same length exactly when they share the category, q and ℓ. The
  expanded keys through the traits give the signatures and verdicts of the compact ones.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing and the comparison of secret keys
  for the 30 instances under Valgrind's Memcheck with every secret marked undefined, and the
  expansion of the secret key, signing with it and the comparison of expanded keys. CI runs it with
  the feature `constant-time` on x86-64, arm64 and 32-bit x86 Linux, and Memcheck must report
  nothing. Valgrind cannot decode `EOR3` of the SHA-3 instructions, on which the SHAKE instances
  expand the public seed two streams at a time on AArch64, so on arm64 the default path runs for the
  15 AES instances, and the portable path (above) for all 30. Valgrind cannot run AVX-512 code and
  hides AVX-512 from the program it runs, so on processors with AVX-512 the check covers the AVX2
  paths, and the instructions of all paths of the audited builds are checked by the audit below. CI
  also builds the crate without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`, and runs the tests on 32-bit x86, for its default processor, with the
  portable path and for Haswell. With `--cfg quadric_qruov_backend="avx2"` every test runs the AVX2
  code on a processor with AVX-512, and with `--cfg quadric_qruov_backend="sse2"` the code of x86-64
  without AVX2 (the SSE2 products, AES-NI without VAES, one Keccak stream at a time) on a processor
  with AVX2: CI runs the tests with each, with and without `constant-time`, and the check under
  Memcheck.
* **The instructions on secrets** (`tools/doit/audit.py`, Python's standard library, binutils'
  `objdump`): the release builds of x86-64 for ten target processors and of i686 for three, and of
  x86-64 with one codegen unit and fat LTO, each with the default features and with
  `constant-time`, of a driver that calls every operation on secrets, disassembled, and every
  instruction of every function that is not known to see public values only checked against
  Intel's list of data-operand-independent-timing instructions, with the exceptions counted against
  `tools/doit/exceptions.json` (see Side channels). It compiles only, on any x86-64 Linux host with
  the targets `x86_64-unknown-linux-gnu` and `i686-unknown-linux-gnu`, at the versions of
  `Cargo.lock`, and exits with 1 on a finding and with 2 when it cannot audit:
  `python3 qruov/tools/doit/audit.py` from the workspace root. With `--aarch64` it checks the
  release builds for `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, with Cargo's profile
  and with fat LTO, against the data-independent-time instructions of Arm's architecture manual
  (`tools/doit/arm-dit-list.txt`, the counts in `tools/doit/exceptions-aarch64.json`), with the
  toolchain's `llvm-objdump` (`rustup component add llvm-tools`) on any host with those two
  targets. The repository's CI tool, not in the package. CI runs both audits on every push with
  rustc 1.100.1, pinned, and every week, without blocking, with the latest stable rustc after
  `cargo update`.
* **The AVX-512 paths without AVX-512**: Intel's Software Development Emulator runs the tests and
  the known answers on processors without AVX-512 (`sde64 -spr -- <test binary>`, Sapphire
  Rapids: AVX-512 F, BW, VL, VBMI2, VNNI and VAES), with and without `constant-time`. CI runs part
  of them under the emulator on every push (the unit tests, the program of the constant-time check,
  without Memcheck there, and the known answers for qruov1q127l3v156m54aes and
  qruov1q127l3v156m54shake, the negative tests but the two that take every instance and the one of
  q = 7, and two tests of the expanded keys), and every week the unit tests, that program, the
  negative tests and the tests of the expanded keys in full, and the known answers but those of
  qruov5q7l10v1490m190shake, which take hours under the emulator.
* **Targets other than x86 and AArch64, under QEMU** (`tools/qemu`): the unit tests, the
  refusals, the expanded keys, the doctests and the first 20 vectors of each file of known answers
  on riscv64 and 32-bit Arm Linux (`riscv64gc-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`) in QEMU's user mode, and the first two vectors of each of the
  thirty files on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and `thumbv7m-none-eabi` on QEMU's
  MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one with a Cortex-M4), signing with
  the expanded keys of category 1 too, with and without `constant-time`, in CI: the folds, the
  masks and the barriers that these targets take (Side channels), which run nowhere else. The
  second vector of `qruov1q7l10v740m100shake` signs with L of rank below m (the kernel's path), and
  17 signatures of the first 20 vectors of the six files of q = 7 do.
* **The instructions of these targets on secrets** (the repository's `tools/sites`): the
  bare-metal program of `tools/qemu` for `thumbv6m-none-eabi`, `thumbv7m-none-eabi` and
  `thumbv7em-none-eabihf` and the test of known answers for `riscv64gc-unknown-linux-musl`, with
  and without `constant-time`, built again with line tables, whose conditional branches, `IT`
  blocks, divisions, long multiplications, loads and stores at an index in a register, jumps
  through a register and calls of the runtime's arithmetic must come from the 1,223 lines by class
  that `tools/sites/sites.json` records, each with its reason, and the probes of the kernels on
  secrets (`src/probes.rs`, compiled only with `--cfg quadric_qruov_probes`), 41 functions in which
  side-channel-toolkit's `ct-asmcheck` must find no branch, address or division on a secret while
  it finds the three leaks planted beside them (see Side channels). CI runs it on every push with
  rustc 1.100.1, pinned, and every week, without blocking, with the latest stable rustc after
  `cargo update`.
* **The backend** (unit test): `Backend::selected` against the dispatch of the products,
  recomputed from the processor's features and the build's cfg, with each
  `--cfg quadric_qruov_backend` in CI, and against the standard library's detection where the
  build leaves the choice to the processor.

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
observable (Appendix A), and signing depends on it: it fails below m − ∆, the number of salts it
tries until the system is consistent depends on the rank, and so does the way it solves. With the
feature `constant-time`, nothing else that is secret decides a branch or a memory address:

* **The linear system** is brought to row echelon form with the identity alongside, by a pivot
  search that examines every candidate row and by masked row operations, so that the pivot columns
  stay secret (Appendix A.3). Inverses are powers (a^(q−2)). The rows of the identity part that
  match the zero rows span the left kernel of L, against which each hash t is checked. Whether a
  salt makes the system consistent is declassified: for t uniform, as a hash, the system is
  consistent with probability q^−(m − rank) whatever L and u are, so the number of tries tells only
  the rank. The back substitution places the free variables and the pivot values by masks. When L
  has rank m, which the elimination tells first, the first salt is solved at once: the same
  elimination on `[L | t − u]`, then back substitution with the pivots on the diagonal.
* **Rejection sampling** of secret bytes (S', the vinegar variables, the free variables, and the
  hashes of the salts tried, which stay secret until one is chosen) runs as two order-preserving
  compactions and an expansion, each a logarithmic number of data-parallel rounds (eight elements
  at a time on AVX2: `VPAND`, `VPCMPEQD` and masked selections), with the output of the sampler of
  the specification (checked against it).
* **The arithmetic** reduces modulo q by multiplication (Barrett) or by folding the high bits (q =
  2^k − 1), never by division. On the targets other than x86, x86-64 and AArch64 a value of 32 bits
  is folded twice at c bits, c the largest multiple of k up to 15 (2^c ≡ 1 modulo q), before the
  Barrett reduction of 16 bits, so that no product of 64 bits remains: on 32-bit Arm it would be a
  long multiplication (below). Products of the public matrices by secret vectors are F_q dot
  products of the public rows with matrices formed from the secrets: `UDOT` on AArch64 processors
  with the dot-product instructions and `UMULL` with `UADALP` on the others, `VPMADDUBSW` with
  `VPMADDWD` on x86-64 processors with AVX2, the same on 512-bit registers with AVX-512 (or
  `VPDPBUSD` with AVX-512 VNNI, without the feature `constant-time`, below), `PMADDWD` on SSE2 on
  x86 and x86-64 without AVX2, and portable code, which the compiler vectorizes, elsewhere.
  Signing with ℓ = 3 on AVX2 takes the products of the vinegar variables by P1 and P2, and of
  `yᵀ·P1` by S', as the package's AVX2 code does (on 512-bit registers with AVX-512): the secret
  row's coefficient planes broadcast four bytes at a time against the matrix laid out four rows at
  a time (public for P1 and P2, secret for S', laid out by fixed shuffles), the nine products of
  the schoolbook in 32-bit lanes, folded and reduced modulo q in the vector registers. The entries
  of L come from those products by byte additions and subtractions, each sum followed by the
  subtraction of q where it does not wrap (`PMINUB`).
* **Key generation** computes P3 by the evaluation and interpolation transform of the package's
  optimized code (EMI): each ring element becomes LL values in F_q (5 for ℓ = 3, 19 or 23 for
  ℓ = 10), a product of matrices over the ring becomes LL products of matrices over F_q, and the
  interpolation folds the reduction modulo f in. The matrices of the transform are public, the
  values of S' and of the products secret: the transform is sums of products and masked folds in
  16-bit lanes (`UMLAL`, `USHL`, `UMIN`, `UZP1` on NEON, `VPMADDUBSW` on pairs of planes interleaved
  byte by byte on AVX2), for ℓ = 3 on AVX2 byte additions, halvings by `VPAVGB` and the subtraction
  of q where it does not wrap (`VPMINUB`), with the first row of the interpolation in 16-bit lanes,
  and the products of the planes go by tiles of four rows by four, whose sums are reduced modulo q
  by folds in the vector registers (`UDOT`, `ADDP`, `AND`, `USHL`, `UMIN`, `UZP1` on AArch64) or end
  with side-channel-toolkit's constant-time selection. P1 being symmetric, it is `L' + L'ᵀ` for L'
  its lower triangle with its diagonal halved (q is odd), so that `S'ᵀ·P1·S' = Y + Yᵀ` for
  `Y = S'ᵀ·L'ᵀ·S'`, and `P3 = Z + Zᵀ` for `Z = S'ᵀ·(P2 − W')` and `W' = L'ᵀ·S'`, entry by entry in
  the ring (commutative, its blocks symmetric). Each plane of `W'ᵀ = S'ᵀ·L'` takes column j from row
  j on, leaving out the products by the zeros above the diagonal but those of the tiles across it,
  and each plane of Zᵀ is the product of the rows of `Gᵀ = P2ᵀ − W'ᵀ` (a subtraction modulo q by
  `ADD`, `SUB` and `UMIN` on NEON, `PADDB`, `PSUBB` and `PMINUB` on x86-64) by S'. On AVX2 both
  products take their right side laid out by groups of four rows: L', public, zero above its
  diagonal and its diagonal halved by `PAVGB` in the layout (with ℓ = 3 the three coefficient planes
  at once from the expanded triangle, the layout then evaluated, with ℓ = 10 each evaluated plane
  from its triangle), a tile of the columns from j starting at row j, and S', secret, laid out once
  for all the equations. The rows of the left side, secret, are broadcast four bytes at a time
  against it, by tiles of four rows and 16 columns (32 with AVX-512). Elsewhere both are the tiles
  of dot products above, those of L'ᵀ from the diagonal on. Each plane of P3 is the upper triangle
  of Zᵀ plus its transpose (by 16 × 16 transposes of bytes, then `ADD` and `UMIN` on NEON, `PADDB`
  and `PMINUB` on x86-64). The planes of P1 and P2 are laid out by transposes of bytes, on public
  values only.
* **The signature** s is brought to its canonical sign (the smaller of s and −s) without a branch,
  then published.
* **The public matrices** P1 and P2 are public, and so are their streams, so the AES instances
  expand them on the AES instructions where the processor has them (`AESE` and `AESMC` on AArch64,
  AES-NI and VAES on x86-64, VAES on 512-bit registers with AVX-512, detected at run time with the
  feature `std`) and with the `aes` crate elsewhere, the SHAKE instances several streams at a time
  on vector registers (four on AVX2, with `VPROLQ` and `VPTERNLOGQ` where the processor has
  AVX-512 VL, two with the SHA-3 instructions of AArch64), and their rejection sampling branches:
  it finds the rejected bytes of each block of 64 as the bits of a mask, by vector compares (`CMEQ`
  on NEON) or eight bytes at a time in a word, and replaces each by the next accepted byte of the
  tail, which it reads only as far as needed. On AVX2 it packs the accepted bytes of the tail
  first, then gives each block of 32 bytes its replacements by one shuffle, the ranks of the
  rejected bytes from a prefix sum of their flags, and for q = 127 a 128-bit lane with at most one
  rejected byte takes the next replacement broadcast, without the prefix sums. With AVX-512 VBMI2
  it packs the tail by `VPCOMPRESSB` of each block of 64 bytes and gives each block of 64 bytes of
  the head its replacements by one `VPEXPANDB`. Verification's dot products, public too, take
  `VPDPBUSD` with AVX-512 VNNI.
* **SHAKE256**, through which the secret seed, the randomness of signing and the message go, is a
  sponge of this crate's own, with its own Keccak-f\[1600\] in general-purpose registers, which
  absorbs the input a lane at a time: no secret reaches the `shake` or the `keccak` crate. The
  permutation is a copy of the `keccak` crate's portable code (version 0.2.3, named in the NOTICE),
  and on x86 and x86-64 it is compiled once more with BMI1 and BMI2 (`ANDN`, `RORX`), chosen at run
  time, as that crate does from version 0.2.3 on: Callgrind counts the same instructions for it as
  for that version's.
* **Expanded keys** hold S' and F2, secret, and P1, public: signing with them takes the products of
  F2 by the secret vinegar variables as the other products, and the products of pairs of vinegar
  variables in the ring (for u) with the constant-time selection of side-channel-toolkit in their
  reductions, each product and sum of those in general-purpose registers behind optimization
  barriers (on AArch64 too, where fat LTO had vectorized them with `FMOV`, below).

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. On x86-64
the feature also keeps VNNI off the secrets (below). The rest is constant time in every build.

Every instruction that the AArch64 release builds for macOS and Linux apply to secrets is a
data-independent-time instruction of the Arm Architecture Reference Manual (DDI 0487 M.d, section
B1.5.6 and the operational information of each instruction), `UDOT` (C7.2.415 and C7.2.416)
included, written as assembly since its intrinsics are not stable in Rust 1.95. That took these
changes, seen in the assembly (rustc 1.100.1, checked on 2026-12-08, again on 2026-12-09 for the
vector code of 0.1.2, on 2026-12-11 for that of 0.1.4: the subtraction modulo q of key
generation's last product, `SUB`, `ADD` and `UMIN`, the masks of the sampler of secret bytes, `SMIN`
(C7.2.315) and `AND`, and the transform's passes of 32 elements, `UMLAL`, and on 2026-12-13 by the
audit below):

* The dot products over F_q are NEON code on AArch64 (`UDOT`, or `UMULL` and `UADALP`), whose sums
  leave the vector registers by `ADDV` and `UMOV` written as assembly, with their last few products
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
* The products of the ring on secrets (signing with an expanded key: the pairs of vinegar
  variables) keep each product and each sum in a general-purpose register behind an optimization
  barrier: with one codegen unit and fat LTO, LLVM vectorized them, moving secret products into
  vector registers by `FMOV` (general), in the Linux and the macOS builds.

The other `FMOV` instructions move public values (the key schedule of the public seed, the AES
counter blocks, the constant ⌊2^16/q⌋ of the reductions, the masks of the sampling of the public
matrices, verification, and the OR of the masks of decoding's check that each coefficient is below
q, which is zero for every valid key), every `UDIV` divides public values (V = v/ℓ, M = m/ℓ and the
sizes derived from them, the lengths of slices and chunks, the planes of the transform, 2^16/q and
2^32/q), and the branches left in the code on secrets test public lengths or the declassified rank
and consistency. A new compiler can change the branches, so CI runs the check under Valgrind every
week. `tools/doit/audit.py --aarch64` checks the instructions in eight release builds
(`aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, each with Cargo's release profile and with
one codegen unit and fat LTO, each with and without `constant-time`), with the policy of the x86
audit below: `tools/doit/arm-dit-list.txt` holds the 541 mnemonics whose every instruction is a
data-independent-time one, taken from the manual's sections C6.2 and C7.2 (an alias takes the status
of the instruction it names), `tools/doit/policy-aarch64.json` the functions on public values and
the allowed forms (branches, no-ops, the speculation barriers, instructions whose only operand is an
immediate, `MOV`, and `LDR` but for its literal form), and `FMOV` (to a vector register, to a
general register and between vector registers, three counts), `UDIV` (and a call or tail call of
compiler_builtins' divisions, none in these builds) and `MRS` and `MSR` of DIT's register, the
guard's, are counted per build and function against `tools/doit/exceptions-aarch64.json`, each
`FMOV` site in the functions on secrets read in the assembly (the notes of this work). `MRS` and
`MSR` of any other system register, and any operand of SVE or SME (the registers z, p, pn, za and
zt0, whatever the mnemonic), are findings. A new compiler can move those sites: the counts then
fail the audit until the sites are read again.

x86-64 has no counterpart of DIT, but Intel publishes a list of the instructions whose time does not
depend on their data operands ("Data Operand Independent Timing Instructions", ID 768547, updated
2026-02-23), which says nothing of power or frequency side channels and nothing of AMD's processors.
Intel's ISA guidance (ID 768873) describes that timing on the processors that enumerate DOIT mode
(Ice Lake and later Core processors, Gracemont and later Atom processors) only with that mode
enabled (the bit DOITM of IA32_UARCH_MISC_CTL, MSR 1B01H, which privileged software sets), and lets
software assume it on the earlier ones. So it depends on the path: the SSE2 and AVX2 code runs on
both kinds, the AVX-512 code (F, BW and VL) on Skylake-SP and Skylake-X, Cascade Lake and Cooper
Lake too, which predate Ice Lake, and so does the VNNI code (Cascade Lake has AVX-512 VNNI), while
the VBMI2 sampler and VAES, which serve public values only, run on Ice Lake and later only. This
crate neither sets nor checks that mode. The feature `constant-time` plays the part of DIT here:

* With it, every instruction that the code applies to secrets is on the list, or a move or zeroing
  idiom of the exceptions below, in the AVX2 and in the AVX-512 paths: the products (`VPMADDUBSW`,
  `VPMADDWD`, `VPADDD`, `VPADDW`), the reductions (`VPAND`, `VPSRLD`, `VPSUBD`, `VPMINUD`,
  `VPMOVDB`, `VPACKUSDW`, `VPACKUSWB`), the broadcasts and the masked loads of the lengths
  (`VPBROADCASTD`, `VMOVDQU8`, `KMOVQ`), and the scalar code.
* Without it the code on secrets still has no branch and no address that depends on them, but
  where the processor has AVX-512 VNNI it takes `VPDPBUSD` for the products of bytes on secrets
  (the products by S' in key generation, by the vinegar variables in signing, the dot products of
  the rows), detected at run time, and the compiler may fuse `VPMADDWD` and an addition into
  `VPDPWSSD` where VNNI is a target feature of the build. Neither is on the list, and Intel does
  not describe their timing.

The instructions not on the list in the rest of the code serve public values only: `VPDPBUSD` in
the dot products of verification, `VPCOMPRESSB` and `VPEXPANDB` (VBMI2) and `POPCNT` in the
rejection sampling of P1, P2 and verification's hash t, `VPERMB` and `PDEP` in the packing of the
public key and the signature, and `BEXTR`, `BSR` and `LZCNT` in the detection of the processor's
features and the constants of the field.

The audit `tools/doit/audit.py` checks this in twenty-eight release builds: x86-64 for ten target
processors (`-C target-cpu=x86-64`, the default, `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`,
`sapphirerapids`, `core2`, `amdfam10`, `bdver2` and `sandybridge`), i686 (`i686-unknown-linux-gnu`,
which CI tests) for three (the default, `znver3` and `haswell`), and x86-64 for the default
processor with one codegen unit and fat LTO, as many users build, each with the default features and
with `constant-time` (Python's standard library and binutils' `objdump`, compile only, so any x86-64
Linux host with those two targets installed serves). What it builds is a driver, a crate of its own
in `tools/doit/driver` that calls every operation of this crate on secrets with concrete types as a
user's crate does (key generation and signing with a generator and with given randomness, expansion,
encodings, clones, comparisons, wiping and drops of secret keys), so that the generic and
`#[inline]` code that compiles into the caller is audited too. It disassembles the object code that
cargo builds, never `--emit asm` (which compiles one codegen unit): every object of the rlibs of the
driver, of this crate and of the dependencies whose code it compiles in (`keccak`, `shake`,
`side-channel-toolkit`, `subtle`, `zeroize`), which must come from one compilation each, at the
versions of the repository's `Cargo.lock`. The driver is a member of the repository's workspace, not
a default one, so that it builds with that lock and Cargo hashes its path and this crate's relative
to the workspace's root: the same builds in every directory. With LTO the Rust code is one object of
a static library of the driver, and the audit reads every function that the driver's functions reach
through the symbols that relocations name, up to the panics, the formatting and the detection of the
processor of the standard library, as the builds without LTO stop at their calls into it. The
functions known to see public values only are named in `tools/doit/policy.json`, each group with its
reason, by their whole names, and a function that the compiler merged with others (one body, several
symbols) is public only if all its names are. Every instruction of every other function must be on
the list, a direct branch or call, a call or jump through the GOT's entry of a symbol or through a
register that holds the address of one (by the type of the relocation that put it there: a `mov`
from the GOT or a `lea` of the symbol, not a load of its contents, the registers followed along the
paths of the function, through moves and the slots of the stack, and in code that no known path
reaches, a landing pad, along the paths from its start), a no-op (the check under Valgrind covers
the conditions of the branches for the paths it can run, not those of AVX-512, whose loops are those
of the AVX2 kernels), or one of these exceptions, counted per build and function:

* `DIV` on public lengths (the chunks of slices, V = v/ℓ and M = m/ℓ, the sizes of the transform's
  tables), each division read at its source line, and a call or tail call of compiler_builtins'
  divisions (`__udivdi3` and its kin, which i686 calls for 64-bit divisions), none in these builds.
* `VMOVUPS` and `VMOVAPS`, the VEX and EVEX forms of `MOVUPS` and `MOVAPS`, which are on the list
  (it names the legacy forms of these two, and every form of the integer moves `MOVDQU` and
  `MOVDQA`): the compiler's spills, reloads and copies of 256-bit and 512-bit registers, thousands
  of them, and `VXORPS` with one register three times, which writes zeros (`XORPS` is on the list):
  a judgment of this crate beyond Intel's list, for the unmasked moves only. With a mask of AVX-512
  (`{k1}` to `{k7}`, merging or with `{z}`) a move blends its destination and its source: a finding,
  unless the policy admits it for a function by name with its reason (none is admitted, and none
  occurs). The moves of double precision (`MOVUPD`, `MOVAPD`, `VMOVUPD`, `VMOVAPD`), `VMOVSS` and
  `VXORPD`, not on the list either, never occurred on secrets in these builds and are findings.
* The memory forms of SSE2's `MOVSD` in the two builds of i686 for its default processor (below).
* One jump table, on public values (the number of planes of the transform's tables chooses its
  kernel). Any other indirect jump or call (one through memory with an index register, a table,
  too), any byte sequence that objdump cannot decode and any line of its listing that the tool
  cannot read (it reads the pseudo-prefixes `{vex}` and `{evex}` that objdump prints before
  AVX-VNNI's `VPDPWSSD` and others) is a finding.
* VNNI in the builds without `constant-time`.

Besides, in every function of those builds, public ones too (with LTO those the driver reaches), a
forward dataflow over the vector state finds where legacy SSE could run with the upper halves of
YMM0 to YMM15 or ZMM0 to ZMM15 dirty (after an instruction on one of them and before `VZEROUPPER`,
as LLVM counts them: legacy SSE cannot reach the registers 16 to 31), a transition that costs time
on Intel's processors and that the timing on AMD's does not show. An instruction of legacy SSE in
that state, a return in it that the function made itself and an indirect call are findings, a call
or jump to another function of the build checks that function again from a dirty entry (a
conditional jump too, which LLVM can make of a tail call), and a call or jump out of the build in
that state is a finding, but to the panics of the standard library, which never return, and to the C
library's `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp`, counted with the exceptions (glibc
chooses their code at run time). None is found or counted in the twenty-eight builds. The barriers'
`asm!` blocks are empty, so none of them puts legacy SSE into AVX code.

The list's names are XED's: its `MOVSD` is the string move, which objdump prints as `movs`, so the
`movsd` of a listing is SSE2's scalar move of double precision (XED's `MOVSD_XMM`, which the list
does not name), and `cmpsd` alike (`CMPSD_XMM`, a finding). In the same way an instruction with
LOCK is XED's locked one (`lock add` is `ADD_LOCK`, not on the list), a string instruction with REP
takes the size of its operand (`rep stos QWORD PTR` is `REP_STOSQ`, not on the list), and the bytes
of each instruction, which the audit reads, tell EVEX's `VPCMPB`, `VPCMPW`, `VPCMPD` and `VPCMPQ`
with an immediate (map 0F3A, opcodes 3F and 1F), which objdump prints by their predicate as
`vpcmpeqd` and its kin, from the listed `VPCMPEQB`, `VPCMPEQW`, `VPCMPEQD` (0F 74, 75, 76) and
`VPCMPEQQ` (0F38 29): `VPCMPD` is not on the list, and bytes of none of these are a finding. None of
these occurs in the twenty-eight builds, but `REP_MOVSQ` in those for `core2` (below). In the two
builds of i686 for its
default processor (SSE2 without AVX) LLVM copies and zeroes memory 8 bytes at a time through an XMM
register with `MOVSD`, in this crate's code and in the standard library's that compiles into it (the
iterators' constructors, `Default` of arrays, `from_iter`), 564 loads and stores in 50 of the
functions the audit reads in each build, key generation, signing, expansion and the decodings of
keys among them, which no barrier or listed instruction can replace. Its memory forms,
`movsd xmm, QWORD PTR [m]` and `movsd QWORD PTR [m], xmm`, are admitted under the judgment of the
plain moves above, as the legacy encoding of `VMOVSD`, which is on the list (as `MOVUPS` is the
legacy encoding of `VMOVUPS`), and counted per build and function. Its register-to-register form,
which merges the low 64 bits into the destination, a blend, is a finding (it occurs in functions on
public values only). The builds of i686 with AVX (`haswell`, `znver3`) and of x86-64 have no
`MOVSD` in the functions the audit reads.

The counts must match `tools/doit/exceptions.json` exactly (recorded with rustc 1.100.1 on
2026-12-14, the same with 1.100.0), so that any change, a new division or a count dropping to zero
included, fails until it is reviewed and recorded again (`--record`). The audit fails closed: its
builds run without the environment's `CARGO_*`, `__CARGO*`, `RUSTFLAGS`, `RUSTC`, `RUSTC_BOOTSTRAP`
and `RUSTUP_TOOLCHAIN` variables (the toolchain is rustup's default or the one of `--toolchain`,
whose version the audit prints), with `build.rustc`, the rustc wrappers, the release profile and its
overrides for every package pinned by `--config`, the flags by `CARGO_ENCODED_RUSTFLAGS` (which
outranks every configuration file) and v0 symbol names, each in an empty target directory (no
freshness by the times of files) and with `--locked`, every crate it compiles must come from
crates.io's registry but this crate and the driver, from the repository, the driver must be a member
of the repository's workspace, every crate it reads must report that profile, each build must
contain every function on secrets that the policy names for it (every name of each
entry and a match for each pattern, the generic instances that matter by their own names, the LTO
builds with entries of their own for the functions that stay functions there), and any failure of
the tool (a failed self-test, a malformed file of data, a failed write), or a host other than
x86-64 Linux, exits with 2 (a finding with 1).

The compiler, with the target features of those processors, chose instructions not on the list for
the code on secrets in several places (rustc 1.100.1, 2026-12-13): `VPDPWSSD` fused from `VPMADDWD`
and an addition (VNNI), `VPERMT2B` gathering the coefficient planes of secret vectors (VBMI),
`VPCMPNEQD` (a `VPCMPD`) for the masks of the sampler of secret bytes (AVX-512 VL), `VPMINSD` in
that sampler (AVX2 already), `BEXTR` taking bytes out of wider loads (BMI1, on Zen 3), `INSERTQ`
(SSE4a, on Zen) and `SHUFPS` in the portable transform of key generation, `VMOVW` (AVX512-FP16)
loading its bytes, and `VXORPS` absorbing the secret seed into SHAKE256 in the `shake` crate. So the
sums of `VPMADDWD` pass through optimization barriers with `constant-time` where VNNI is a target
feature (an empty `asm!` with the value in a register, `src/barrier.rs`, as no other function on
secrets of such a build has VNNI), as do the scalars of those loops in every build but the
sampler's, which pass them wherever the target's features go beyond the baseline of x86-64 and i686
(SSE3 and every extension after it that rustc reports: only the baseline builds leave the sampler's
loops to the vectorizer, whose instructions there are on the list), and its masks where AVX-512 VL
is one, the bytes of the ring products are loaded one by one, x86-64 without AVX2 has that transform
in SSE2 intrinsics, SHAKE256 is the sponge above, and the detection of the processor and the
constants of the field are functions of their own, never inlined. On i686 with `haswell` or `znver3`
the compiler vectorized the reductions of side-channel-toolkit's portable selection (`SHUFPS`) and
the trace map's permutation (`VBLENDVPS`, `VMOVMSKPS`): the reductions on secrets pass the barriers
too, which work on x86 as on x86-64, and the permutation is a table.

Two of the ten processors take instructions of their own that the list does not hold, which the
policy's `processors` pins in their builds alone: counted per function with the other exceptions and
not judged, so that the audit still checks the rest of those builds and fails when these change, and
the claims of this section leave `core2` and `bdver2` out. For `core2` (SSSE3 without SSE4.1) LLVM
copies values of 80 to 136 bytes (the instance, keys and signatures by value with the pointers,
lengths and capacities of their vectors, signing's result, the expander's state) by `REP MOVSQ` of a
constant count, 41 copies in 29 functions in each build: the list holds `REP MOVSB`, `REP MOVSD` and
`REP MOVSW`, and admitting it as a move would be a judgment of its own. For `bdver2` (AMD's
processors with XOP, `bdver1` to `bdver4`) LLVM takes XOP's `VPPERM`, `VPMADCSWD`, `VPMACSDD`,
`VPMACSWW`, `VPCOM`, `VPCMOV` and `VPSHL` for the compares, products and sums of the SSE2 and AVX2
code and of the vectorized scalar code, 123 in 17 functions in each build, instructions of AMD
alone. The builds for `amdfam10` (SSE4a without SSSE3) and `sandybridge` (AVX without AVX2) keep to
the list as the others do: there LLVM took SSE4a's `EXTRQ` for the count of a vectorized shift and
AVX's floating-point `VANDPS`, `VORPS`, `VSHUFPS` and a `VXORPS` that zeroes nothing for the
vectorized logic on secrets, which barriers now keep scalar in those builds alone
(`barrier::KEEP_SCALAR`, the identity elsewhere, where the builds compile as without it), with the
evaluation of key generation in SSE2 code of this crate's, and the comparison of two instances out
of line there (`Params::same`, a function on public values in the policy). The same barriers clear
`bdver2`'s floating-point logic.

So the twenty-eight audited builds of x86, but the pinned instructions of `core2` and `bdver2`, and
the eight of AArch64 are clean, which says nothing of the
builds the audit does not make: other feature sets (without `std` or `zeroize`, with `signature`),
the builds without `std` with target features, the backends that `--cfg quadric_qruov_backend`
forces (`portable`, whose products and transform on x86 are the compiler's choice), other profiles
(debug, thin LTO, fat LTO with other target processors or on i686, other optimization levels, and
the release profile with debug info or line tables: the audited builds have none, Cargo's release
default, and the builds with line tables that served to read the source lines of divisions and of
`FMOV` were not audited), other target processors and target features (on AArch64 any `-C
target-cpu`: the audit builds each target's default, the generic one of Linux and the M1 of macOS,
and on x86-64 those of the list above), the code
of the standard library that the crates call (the LTO builds read what the driver reaches, up to
panics, formatting and the detection of the processor), other versions of rustc, other versions of
the dependencies than `Cargo.lock`'s (a user's build resolves the newest compatible ones: `keccak`
0.2.3, for one, chooses its permutation at run time, which is why SHAKE256 of the secrets runs on
this crate's own permutation and no secret reaches that crate), any operation on secrets that the
driver does not call (the traits of `signature` among them), the generator that a caller passes, and
the code of the C library (`memcpy`, `memset`, `bcmp`), which the crate calls with secrets to move,
wipe or compare them.

The targets that run the tests under QEMU (`tools/qemu`) have no audit of their instructions, but
the instructions whose time may depend on their operands were read in the builds that CI runs, with
and without `constant-time`: the bare-metal programs for `thumbv6m-none-eabi`, `thumbv7m-none-eabi`
and `thumbv7em-none-eabihf` and the known answers for `riscv64gc-unknown-linux-musl` and
`armv7-unknown-linux-musleabihf` (rustc 1.100.1, built again with line tables, 2026-12-17), each
instruction by its source line. CI's job `sites` checks that reading on every push for the four
targets other than armv7 (What is tested, above): a site of these instructions on a line that was
not read and recorded with its reason fails it. Where the instruction set has no conditional select
(Thumb-1 for ARMv6-M, RISC-V without Zicond) LLVM makes a select a branch, on Thumb-2 an `IT`
block, whose instructions the technical reference manuals of the Cortex-M3 and M4 give no timing
for when their condition fails, and on armv7 an instruction with a condition of its own: it made
the masked subtractions of q in the reductions, the selections of the sampler of secret bytes and
the last reduction of the portable evaluation of key generation branches on `thumbv6m-none-eabi`,
and the latter on riscv64 too, and the `min` that brings the sums and differences of bytes of key
generation's portable code below q (`sub_mod16`, `add_mod16`) a branch on `thumbv6m-none-eabi` and
riscv64, an `IT` block on `thumbv7m-none-eabi` and `thumbv7em-none-eabihf` and conditional moves on
armv7, which the first reading missed and the job's found (0.1.8 has it). So the masks pass
optimization barriers on these targets (`barrier::opaque_u32_other`), and no branch, `IT` block or
conditional instruction of the library depends on a secret since: those left test lengths, indices,
the round of the sampler, the dimensions of the instance, public values, the declassified rank and
the result of a comparison of secret keys. No load takes its address from a secret. A
`UDIV` takes 2 to 12 cycles by its operands on Cortex-M3 and Cortex-M4, and a `UMULL` 3 to 5 on
Cortex-M3, which ends it early by the size of its operands, where `MUL` takes one cycle and `MLA`
and `MLS` two (every multiplication one on Cortex-M4: table 3-1 of their technical reference
manuals, ARM 100165_0201 and 100166_0001), a Cortex-M0 takes 1 or 32 cycles for every `MULS`, as the
chip implements it (DDI 0432C, 1.4.1), and ARMv6-M has no division instruction: a division calls
compiler-builtins' `__aeabi_uidiv` or `__aeabi_uidivmod`, which branch on their operands. RISC-V's
Zkt includes multiplication but not division or remainder (Scalar Cryptography 1.0.1, 31.1.5.5.2).
The library divides only the dimensions of the instance and lengths (V = v/ℓ and M = m/ℓ, the chunks
of slices, the planes of the transform), its long multiplications on ARMv7-M multiply lengths and
indices by the reciprocals of 3, 5, 7 and 10 (ℓ and the bits of a coefficient) and of 168 (the rate
of SHAKE128, for the public seed), or compute sizes and bounds, `__aeabi_lmul` on ARMv6-M serves the
sampler of public bytes and the bounds of lengths only, and riscv64's `divu` and `remu` divide the
same lengths.

The secrets are wiped on drop, the buffers of secret values being side-channel-toolkit's
`SecretVec`, which also wipes the allocation a vector moves out of when it grows, and key generation
and signing overwrite 32 KiB of the stack below their frames, with the feature `zeroize`, on by
default: 8 KiB or more beyond the deepest that a test measures (side-channel-toolkit's
`stack_depth`, 13,536 bytes on x86-64 and 4,672 on AArch64). Wiping is best effort: the
compiler may copy a secret where no wiped object reaches.

Signing fails with `Error::SigningFailed` when the rank of L is below m − ∆, as the package's
`crypto_sign` does. For q = 127 the specification puts this at about 1.2·10⁻¹⁹ per signature, under
the heuristic that L behaves as a uniformly random matrix (section 6.2), and its security proof
assumes at most 2⁶¹ signatures per key. Signing again with fresh randomness succeeds.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and so is
`signature`:

* `std`: the standard library, which detects the AES instructions (AArch64, AES-NI, VAES), the
  dot-product and SHA-3 instructions of AArch64 (`UDOT`, `EOR3`), AVX2, AVX-512 (F, BW, VL, VBMI2,
  VNNI), BMI1 and BMI2 and DIT at run time (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for example
  with `-C target-feature=+aes`, or the vector code with `-C target-cpu=x86-64-v3` (AVX2) and up.
  The instruction audit builds with `std`, so it has not seen what the compiler makes of such a
  build (see Side channels). CI builds it for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`.
* `constant-time`: Arm's DIT around key generation and signing, the comparison of secret keys
  without an early exit (`subtle`), and on x86-64 no VNNI on secrets (`VPMADDUBSW` and `VPMADDWD`
  in its place, the sums of `VPMADDWD` behind an optimization barrier where VNNI is a target
  feature).
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries, the overwriting of the stack after key generation and signing, and the SHAKE
  sponges (this crate's SHAKE256 and the `shake` crate's, `shake/zeroize`). Explicit calls
  (`Zeroize::zeroize`) and the encodings of secret keys that the API returns (`SecretBytes`) wipe
  either way.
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

`Backend::selected()` tells which code computes the products of F_q on the running processor:
`NeonDot` (NEON with `UDOT`), `Neon`, `Avx512`, `Avx2`, `Sse2` or `Portable`. To force the portable
products, the `aes` crate for the AES instances and one SHAKE128 stream at a time, build with
`RUSTFLAGS='--cfg quadric_qruov_backend="portable"'` (on AArch64 the NEON products without `UDOT`),
`"sse2"` keeps x86-64 from AVX2 and above (the SSE2 products, AES-NI without VAES, one stream at a
time), and `"avx2"` from AVX-512. It is a configuration of the final build, not a feature, so that
no dependency can slow down every user of the crate. The outputs are the same, and CI runs the
tests, the known answers and the constant-time check with each.

The minimum Rust version is 1.95. A new minimum comes only in a minor release and only to a
compiler stable for at least six months.

## Performance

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

Version 0.1.7 generates keys with fewer products than 0.1.6 (Side channels, above): the product by
P1 takes its lower triangle only, and the planes of P3 come from `Zᵀ = Gᵀ·S'` and its transpose,
where 0.1.6 multiplied S'ᵀ by the whole P1 and took a dot product of two rows of 2V elements for
each entry of P3. The expansion of the secret key no longer evaluates P2, which it never read. On
x86-64 processors with AVX2 but without AVX-512 VBMI2 verification takes the rejection sampling of
P1 and P2 into its dot products: each block of 32 bytes of a stream goes into `VPMADDUBSW` with its
replacements in registers, never stored and read again, and for q = 127 a pair of blocks with at
most one byte to reject (91 % of the pairs) takes that byte's replacement by one broadcast.
AES-128-CTR keeps its counters in a register on AES-NI and on VAES with 256-bit registers too, as
on 512-bit ones. The keys and the signatures are the same bytes. Against 0.1.6 from crates.io, with
the driver above (the two in one program, alternated call by call, every function and block not
reached by fallthrough aligned to 64 bytes on both sides, the default features and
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
key generation on processors without AVX2 and on i686 are SSE2 code of this crate's (Side channels).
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

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the QR-UOV team, see [`NOTICE`](NOTICE).
