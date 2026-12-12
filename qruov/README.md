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
  those of the dot products, for random S' and vinegar variables.
* **Rejection sampling of public bytes** (unit test): against the rule of the specification, byte by
  byte, for the three q, on streams with few and with many values to reject (a quarter of the
  bytes), tails that run out, and heads and tails around the words of eight bytes and the blocks of
  32 and 64, on the AVX2 code where the processor has it.
* **AES-128 in counter mode** (unit tests): every backend of the processor against the `aes`
  crate for streams of 0 to 1,000 bytes and several stream numbers, and the FIPS 197 block. CI runs
  the tests, the known answers and the constant-time check also with
  `--cfg quadric_qruov_backend="portable"`, which forces the `aes` crate and the portable products
  (on AArch64 the NEON products without `UDOT`), on x86-64 and arm64 Linux.
* **Expanded keys** (`tests/expanded.rs`): the sizes of Table 19, and for every instance of category
  1, the signatures of the expanded secret key equal to those of the compact one with the same
  randomness (with ranks of L below m among them for q = 7), verification by the expanded public key
  agreeing with the compact one on honest, tampered and misdirected signatures, the round trips of
  the encodings and back to the compact keys, and the refusal of coefficients of q and of wrong
  lengths.
* **SHAKE128 several streams at a time** (unit test): the streams of the processor's width (four on
  AVX2, two with the SHA-3 instructions of AArch64) against the `shake` crate, for lengths around
  the rate of 168 bytes and those of the instances.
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
  nothing. CI also builds the crate without `std` for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`, and runs the tests on 32-bit x86.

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
  2^k − 1), never by division. Products of the public matrices by secret vectors are F_q dot
  products of the public rows with matrices formed from the secrets: `UDOT` on AArch64 processors
  with the dot-product instructions and `UMULL` with `UADALP` on the others, `VPMADDUBSW` with
  `VPMADDWD` on x86-64 processors with AVX2, and portable code, which the compiler vectorizes,
  elsewhere. Signing with ℓ = 3 on AVX2 takes the products of the vinegar variables by P1 and P2,
  and of `yᵀ·P1` by S', as the package's AVX2 code does: the secret row's coefficient planes
  broadcast four bytes at a time against the matrix laid out four rows at a time (public for P1 and
  P2, secret for S', laid out by fixed shuffles), the nine products of the schoolbook in 32-bit
  lanes, folded and reduced modulo q in the vector registers. The entries of L come from those
  products by byte additions and subtractions, each sum followed by the subtraction of q where it
  does not wrap (`PMINUB`).
* **Key generation** computes P3 by the evaluation and interpolation transform of the package's
  optimized code (EMI): each ring element becomes LL values in F_q (5 for ℓ = 3, 19 or 23 for
  ℓ = 10), a product of matrices over the ring becomes LL products of matrices over F_q, and the
  interpolation folds the reduction modulo f in. The matrices of the transform are public, the
  values of S' and of the products secret: the transform is sums of products and masked folds in
  16-bit lanes (`UMLAL`, `USHL`, `UMIN`, `UZP1` on NEON, `VPMADDUBSW` on pairs of planes interleaved
  byte by byte on AVX2), for ℓ = 3 on AVX2 byte additions, halvings by `VPAVGB` and the subtraction
  of q where it does not wrap (`VPMINUB`), with the first row of the interpolation in 16-bit lanes,
  and the products of the planes go by tiles of four rows by four, whose sums
  are reduced modulo q by folds in the vector registers (`UDOT`, `ADDP`, `AND`, `USHL`, `UMIN`,
  `UZP1` on AArch64) or end with side-channel-toolkit's constant-time selection. On AVX2 the
  products of the symmetric P1 take each plane, public, laid out by groups of four rows (with ℓ = 3
  the three coefficient planes at once from the expanded triangle, the layout then evaluated, with
  ℓ = 10 each evaluated plane from its triangle), and the secret rows of S'ᵀ broadcast four bytes at
  a time against it, by tiles of four rows and 16 columns. The planes of P1 and P2
  are laid out by transposes of bytes, on public values only, and each plane of P3 is one product on
  its upper triangle, of rows that join S'ᵀ with `P2ᵀ − A` (a subtraction modulo q by `ADD`, `SUB`
  and `UMIN` on NEON, `PADDB`, `PSUBB` and `PMINUB` on x86-64).
* **The signature** s is brought to its canonical sign (the smaller of s and −s) without a branch,
  then published.
* **The public matrices** P1 and P2 are public, and so are their streams, so the AES instances
  expand them on the AES instructions where the processor has them (`AESE` and `AESMC` on AArch64,
  AES-NI and VAES on x86-64, detected at run time with the feature `std`) and with the `aes` crate
  elsewhere, the SHAKE instances several streams at a time on vector registers (four on AVX2, two
  with the SHA-3 instructions of AArch64), and their rejection sampling branches: it finds the
  rejected bytes of each block of 64 as the bits of a mask, by vector compares (`CMEQ` on NEON) or
  eight bytes at a time in a word, and replaces each by the next accepted byte of the tail, which it
  reads only as far as needed. On AVX2 it packs the accepted bytes of the tail first, then gives
  each block of 32 bytes its replacements by one shuffle, the ranks of the rejected bytes from a
  prefix sum of their flags, and for q = 127 a 128-bit lane with at most one rejected byte takes the
  next replacement broadcast, without the prefix sums.
* **Expanded keys** hold S' and F2, secret, and P1, public: signing with them takes the products of
  F2 by the secret vinegar variables as the other products, and the products of pairs of vinegar
  variables in the ring (for u) with the constant-time selection of side-channel-toolkit in their
  reductions.

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. The rest
is constant time in every build.

Every instruction that the AArch64 release builds for macOS and Linux apply to secrets is a
data-independent-time instruction of the Arm Architecture Reference Manual (DDI 0487 M.d, section
B1.5.6 and the operational information of each instruction), the SHA-3 instructions of the `keccak`
crate's SHAKE (`EOR3`, `RAX1`, `XAR`, `BCAX`) included, and `UDOT` (C7.2.415 and C7.2.416), written
as assembly since its intrinsics are not stable in Rust 1.95. That took these changes, seen in the
assembly (rustc 1.100.1, checked on 2026-12-08, again on 2026-12-09 for the vector code of 0.1.2,
and on 2026-12-11 for that of 0.1.4: the subtraction modulo q of key generation's last product,
`SUB`, `ADD` and `UMIN`, the masks of the sampler of secret bytes, `SMIN` (C7.2.315) and `AND`, and
the transform's passes of 32 elements, `UMLAL`):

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

The secrets are wiped on drop, the buffers of secret values being side-channel-toolkit's
`SecretVec`, which also wipes the allocation a vector moves out of when it grows, and key generation
and signing overwrite 32 KiB of the stack below their frames, with the feature `zeroize`, on by
default: 8 KiB or more beyond the deepest that a test measures (side-channel-toolkit's
`stack_depth`, 13,672 bytes on x86-64 with AVX2 and 5,056 on AArch64). Wiping is best effort: the
compiler may copy a secret where no wiped object reaches.

Signing fails with `Error::SigningFailed` when the rank of L is below m − ∆, as the package's
`crypto_sign` does. For q = 127 the specification puts this at about 1.2·10⁻¹⁹ per signature, under
the heuristic that L behaves as a uniformly random matrix (section 6.2), and its security proof
assumes at most 2⁶¹ signatures per key. Signing again with fresh randomness succeeds.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and so is
`signature`:

* `std`: the standard library, which detects the AES instructions (AArch64, AES-NI, VAES), the
  dot-product and SHA-3 instructions of AArch64 (`UDOT`, `EOR3`), AVX2, BMI2 and DIT at run time
  (side-channel-toolkit's `std`). Without it the crate is `no_std` and needs only `alloc`, and it
  uses what the target enables at compile time, for example with `-C target-feature=+aes`. CI builds
  it for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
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

Key generation writes at most 4,352 bytes of stack on AArch64, signing 5,056, the expansion of the
secret key 4,160 and signing with it 3,168. On x86-64 with AVX2 key generation reaches 13,672 bytes,
of which the weights of the transform of ℓ = 10 take up to 8,832, the expansion, which shares its
products, 13,480, signing 4,984 and signing with an expanded key 4,488. These are the most over all
instances, the matrices being on the heap, as the unit test `stack_wipe_covers_the_frames` measures
them (side-channel-toolkit's `stack_depth`, in a release build without `zeroize`, on 2026-12-11),
which fails if one comes within 8 KiB of the 32 KiB wipe. The wipe is 2.4 times the largest.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the QR-UOV team, see [`NOTICE`](NOTICE).
