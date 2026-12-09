# quadric-mqom

The MQOM signature scheme (MQ on my Mind) in the version of round 3 of NIST's call for additional
digital signature schemes (the MQOM specification, version 3.0, August 31, 2026), in Rust, for its
18 instances: the NIST categories I, III and V (L1, L3, L5), the trade-offs `shorter` (base field
GF(2)), `short` and `fast` (GF(16)), and the line commitment with correlated trees (`ct`) or one big
tree (`ot`). Keys, signatures and their encodings are byte for byte those of the implementation of
the round-3 package (`submission_package_v3`).

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.1, not audited.

```toml
[dependencies]
quadric-mqom = "0.1"
```

## Usage

```rust
use quadric_mqom::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let params = Params::L1_GF16_FAST_CT;
let pair = keygen(&params, &mut rng);                 // two requests: x, then mseed_eq
let sig = pair.secret.sign(b"message", &mut rng)?;    // two requests: mseed, then the salt
assert!(pair.public.verify(b"message", &sig));
# Ok::<(), quadric_mqom::Error>(())
```

`keygen_from_randomness` and `SecretKey::sign_with_randomness` take the random inputs directly,
for tests and known answers. Every randomized function takes the caller's generator, a
`CryptoRng` of `rand_core` 0.10 (re-exported as `quadric_mqom::rand_core`), which `rand::rng()` of
`rand` 0.10 is.

| instance | public key | secret key | signature (bytes) |
|---|---|---|---|
| L1-gf2-shorter-ct / ot | 52 | 72 | 2,492 / 2,492 |
| L1-gf16-short-ct / ot | 64 | 96 | 2,932 / 2,932 |
| L1-gf16-fast-ct / ot | 64 | 96 | 3,316 / 3,316 |
| L3-gf2-shorter-ct / ot | 78 | 108 | 5,932 / 5,890 |
| L3-gf16-short-ct / ot | 96 | 144 | 6,556 / 6,556 |
| L3-gf16-fast-ct / ot | 96 | 144 | 7,564 / 7,660 |
| L5-gf2-shorter-ct / ot | 104 | 144 | 10,836 / 10,804 |
| L5-gf16-short-ct / ot | 128 | 192 | 12,100 / 11,716 |
| L5-gf16-fast-ct / ot | 128 | 192 | 13,540 / 13,380 |

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the 18
  instances, 1,800 in all. Every vector checks the SHA-256 of the public key, of the secret key and
  of the signature, the decoding of the signature and its verification. The tests replay the NIST
  AES-256 CTR DRBG (`tests/support/mod.rs`). The digests come from the package's KAT files
  (`tools/kat/gen_kats.sh`, below).
* **Refusals and round trips** (`tests/negative.rs`): every instance signs and verifies, every
  byte of the header and of the 200 bytes after it, then every seventh byte, flipped three
  ways (with correlated trees and with one tree), another message, key or instance, encodings and
  random inputs of the wrong length, the round trips of the encodings, deterministic signing.
* **The block cipher** (unit tests): AES-128, Rijndael-256-256 and its truncation to 192 bits on
  every backend of the processor (the AES instructions and the bitsliced code) against a
  byte-wise implementation of the Rijndael reference for 1 to 19 blocks, the FIPS 197 block, and
  one key per block (the derivations of the big tree) against one cipher per key, with distinct
  keys in the lanes of the bitsliced state too. On a processor with VAES the same comparison
  checks the VAES path, which takes four blocks and more. The AES-NI path also runs as x86-64
  code under Rosetta 2. CI runs the tests, the known answers and the constant-time check also with
  the bitsliced code forced (`--cfg quadric_mqom_backend="portable"`) on x86-64 and arm64 Linux.
* **SHAKE four at a time** (unit test, where the processor has AVX2): the four-way sponge against
  the `shake` crate for SHAKE-128 and SHAKE-256, inputs around the block boundaries and outputs
  of 32 to 64 bytes.
* **Fields**: every product of GF(256) against schoolbook multiplication, the lift of GF(16) into
  GF(256) against the reference's table and as a morphism, and GF(2¹⁶) checked for the field
  axioms and inverses on samples. The products of the processor (the assembly product of AArch64
  for every pair of GF(256) and 100,000 pairs of GF(2¹⁶), the eight products of a word for every
  pair of bytes in every lane) against these, and the sums of lane products (NEON or portable,
  and AVX2 where the processor has it) against sums of single products, over both fields, for one
  to six words and up to 130 terms. The portable products also run as x86-64 code under Rosetta 2.
* **The traits of the `signature` crate** (`tests/signature.rs`, with the feature `signature`):
  the same signatures as the inherent API, verification through the trait, the encoding with and
  without an instance, a generator that fails, and the traits in generic code.
* **Sizes**: the key and signature sizes of every instance (Table 9 of the specification).
* **Constant time** (`tests/ctgrind.rs`): key generation, signing and the comparison of secret keys
  for the 18 instances under Valgrind's Memcheck with every secret marked undefined. CI runs it
  with the feature `constant-time` on x86-64 and arm64 Linux, and Memcheck must report nothing.
  CI also builds the crate without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`, and runs the tests on 32-bit x86.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/submission_package_v3 <scratch dir>
```

The script copies each instance's code of the package into the scratch directory, builds its KAT
generator there (`make sign`, with OpenSSL 3 for the NIST DRBG), runs it and checks that the
`.rsp` file it writes is byte for byte the package's. `tools/kat/compact.py` then keeps, for each
vector, the seed, the length and SHA-256 of the message, and the SHA-256 of the public key, the
secret key and the signature (the package's files take 43 MB). Generated on 2026-12-07 with Apple
clang and OpenSSL 3 from Homebrew.

## Side channels

The secrets are the solution x, the master seed of the trees, every tree node and leaf but the
opened ones, the shares that the leaves expand into, and the lines they define. With the feature
`constant-time`, no branch and no memory address depends on them:

* **The block cipher**, which encrypts secret seeds (the derivation, commitment and expansion of
  the tree nodes), runs on the AES instructions where the processor has them: `AESE` and `AESMC`
  on AArch64, which Arm lists as data-independent-time instructions (DDI 0487 M.d, C7.2.8 and
  C7.2.10), and AES-NI on x86-64, detected at run time with the feature `std`. Rijndael-256 runs
  on them as two 128-bit halves, a fixed byte permutation (`TBL` or `PSHUFB` on public indexes)
  before each round turning the AES row shifts of the halves into those of Rijndael-256, as the
  package's `rijndael_arm_aes.c` and `rijndael_aes_ni.c` do. On x86-64 with VAES and AVX2, for
  four blocks and more, AES-128 takes two blocks a 256-bit register and Rijndael-256 one block,
  its halves in the two lanes, the permutation by `VPERM2I128`, `VPBLENDVB` and `VPSHUFB` on
  public indexes (the package's `rijndael_vaes.c` does the same). Valgrind reports no VAES to the
  program, so the constant-time check covers AES-NI there. Elsewhere, and with
  `RUSTFLAGS='--cfg quadric_mqom_backend="portable"'`, it is bitsliced: the "ct64" representation
  of BearSSL (Thomas Pornin), as the package's `rijndael_ct64_enc.h` extends it to Rijndael-256,
  with the S-box computed by the circuit of Boyar and Peralta. Its keys are the salt with a
  tweak, the seeds of the equations and the grinding keys, all public (specification, section
  3.4.3), so the key schedule reads the S-box table.
* **The products of the public equations by secret vectors** (the coefficients of the lines over
  the τ repetitions) form, for each secret vector, its 256 multiples by shifts and XORs, and each
  public entry of a matrix selects one: the addresses depend on the public matrices only. For x,
  whose coordinates lie in the base field, each column of a matrix is added under the mask of a
  bit (GF(2)), or multiplied by the lift of a coordinate through the 256 multiples of that lift
  (GF(16)): the public entries select from two tables of sixteen of them (low and high nibbles),
  in registers by `TBL` on NEON and `VPSHUFB` on AVX2, the tables loaded from memory.
* **The products of the PIOP** (the lines' coefficients times their opening points, and the
  batching by Γ, over the τ repetitions) run lane by lane: on NEON by `PMULL` of eight lanes, the
  sums kept unreduced (16-bit polynomials, the reduction being linear) and reduced once a sum by
  `SHRN`, `XTN`, `PMULL` and `PMUL`, the lanes loaded from and stored to memory. With AVX2 on
  x86-64 (detected at run time) 32 lanes a register by shift and add, `VPBLENDVB` selecting the
  multiples by the bits of one factor. Elsewhere by shift and add on eight lanes in a word. A
  product of GF(2¹⁶) is three of GF(256) (Karatsuba). The same lane products give ŷ in key
  generation, eight terms a word, the lifts of x computed in scalar code behind barriers and the
  sums read back through memory, so that no `FMOV` (general) moves them.
* **SHAKE** over the leaf commitments, where the processor has AVX2, hashes four repetitions at
  once: Keccak-f\[1600\] on four states, one 64-bit lane each, as the package's
  `BLC_Hash_com1_batch` does. No branch and no address depends on the data.
* **Every other product of secrets** (the folding of the shares along the Gray code, the lift of
  GF(16) into GF(256)) is branch-free: on AArch64 a carry-less product in
  assembly whose instructions are all data-independent-time ones (`INS`, `PMULL`, `PMUL`, `UMOV`,
  among others), since the compiler moved the operands of the shift-and-add product into vector
  registers with `FMOV` (general), which DIT does not cover. Elsewhere it is shift and add.
* **The grinding** and the choice of the opened leaves work on public values. The number of
  grinding trials varies, but depends only on `sig_id`, which the signature shows (specification,
  section 4.5).

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. The rest
is constant time in every build.

The secrets are wiped on drop, eight bytes at a time for the buffers of the leaves (the byte by
byte wiping of a `Vec` took a quarter of signing), and key generation and signing overwrite
32 KiB of the stack below their frames, with the feature `zeroize`, on by default. Wiping is best
effort: the compiler may copy a secret where no wiped object reaches.

One gap is known: the bitsliced block cipher, which runs only on processors without the AES
instructions, moves secrets with `FMOV` (general) on AArch64. Processors that have Arm's DIT
(Armv8.4 and later) have the AES instructions in practice, so DIT and this path do not meet
there, but nothing in the architecture guarantees it.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time the AES instructions (AArch64, AES-NI),
  AVX2 and VAES on x86-64, and DIT (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for
  example with `-C target-feature=+aes,+avx2`. CI builds it for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: Arm's DIT around key generation and signing, and the comparison of secret keys
  without an early exit (`subtle`).
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries, the overwriting of the stack after key generation and signing, and the SHAKE
  sponge (`shake/zeroize`). Explicit calls (`Zeroize::zeroize`) and the `Zeroizing` encodings that
  the API returns wipe either way.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.
* `signature`: the traits of the `signature` crate 3.0, re-exported as `quadric_mqom::signature`.
  `Verifier` for `PublicKey`. `RandomizedSigner` for `SecretKey` and `KeyPair`, with the inherent
  `sign`'s two requests to the generator (the master seed, then the salt), so the same generator
  gives the same signature. No `Signer`: the specification draws the master seed and the salt at
  random (Algorithm 3) and defines no deterministic signing, and since the commitment does not
  depend on the message, two signatures from one master seed and salt would open between them
  every leaf of a repetition whose hidden leaves differ. `Keypair` for `KeyPair`.
  `SignatureEncoding` for `Signature`: decoding from bytes alone takes the instance whose
  signatures have that length. A `ct` and an `ot` instance share four lengths (2,492, 2,932, 3,316
  and 6,556 bytes), and those signatures decode only with their instance
  (`Signature::from_bytes`). The inherent `sign`, `verify` and `to_bytes` keep their names, so the
  trait methods of those names are called through the trait (`Verifier::verify(&pk, msg, &sig)`).

`RUSTFLAGS='--cfg quadric_mqom_backend="portable"'` forces the bitsliced block cipher, the
portable lane products and the one-at-a-time SHAKE on every target: a configuration of the final
build, not a feature, so that no dependency can slow down every user of the crate. The outputs
are the same, and CI runs the known answers and the constant-time check with it.

The minimum Rust version is 1.95. A new minimum comes only in a minor release and only to a
compiler stable for at least six months.

## Performance

Version 0.1.3 generates keys by the base field (sums under masks for GF(2), products through
tables in registers for GF(16)), batches by Γ over all repetitions at once, allocates the buffers
of the leaves once per signature, and on x86-64 adds AVX2 products, SHAKE four at a time and
VAES. On the Apple M4 (macOS, rustc 1.100.1), in milliseconds: this crate, criterion's estimates
of its benchmark (`cargo bench -p quadric-mqom --bench mqom -- --warm-up-time 1 --measurement-time
3`), against 0.1.2 and against the package's optimized build (the AES and SHA-3 instructions and
NEON, `-O3 -march=armv8-a+crypto+sha3` as Table 13 of the specification, Apple clang 21.0.0), its
`crypto_sign_keypair`, `crypto_sign_signature` and `crypto_sign_verify` timed by a small harness,
the mean of their calls over at least 2 s each. Two runs of each, alternated per instance (C,
0.1.2, 0.1.3, 0.1.3, 0.1.2, C, all from one directory), load average 2.7 to 4.2, measured on
2026-12-09.

| instance | keygen | sign | verify | speed-up over 0.1.2: keygen, sign, verify | the package's build: keygen, sign, verify | this crate's time over the package's |
|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.084 | 3.39 | 2.85 | 5.56, 1.28, 1.20 | 0.037, 2.64, 2.01 | 2.28, 1.29, 1.41 |
| L1-gf2-shorter-ot | 0.084 | 7.04 | 7.06 | 5.75, 1.15, 1.12 | 0.037, 4.83, 4.30 | 2.27, 1.46, 1.64 |
| L1-gf16-short-ct | 0.044 | 1.57 | 1.54 | 3.41, 1.24, 1.18 | 0.015, 0.85, 0.79 | 2.85, 1.86, 1.96 |
| L1-gf16-short-ot | 0.044 | 2.12 | 2.12 | 3.31, 1.15, 1.14 | 0.016, 1.22, 1.09 | 2.83, 1.74, 1.94 |
| L1-gf16-fast-ct | 0.057 | 0.49 | 0.44 | 1.74, 1.32, 1.25 | 0.025, 0.30, 0.27 | 2.24, 1.64, 1.65 |
| L1-gf16-fast-ot | 0.056 | 0.57 | 0.54 | 1.73, 1.26, 1.18 | 0.025, 0.35, 0.32 | 2.22, 1.62, 1.69 |
| L3-gf2-shorter-ct | 0.44 | 9.06 | 8.56 | 3.39, 1.22, 1.20 | 0.33, 8.79, 8.27 | 1.32, 1.03, 1.04 |
| L3-gf2-shorter-ot | 0.44 | 14.5 | 13.9 | 3.42, 1.13, 1.10 | 0.34, 12.3, 11.3 | 1.29, 1.18, 1.23 |
| L3-gf16-short-ct | 0.14 | 4.48 | 4.36 | 2.99, 1.20, 1.20 | 0.10, 4.73, 4.19 | 1.41, 0.95, 1.04 |
| L3-gf16-short-ot | 0.14 | 7.26 | 7.12 | 2.98, 1.11, 1.08 | 0.10, 6.42, 5.86 | 1.43, 1.13, 1.21 |
| L3-gf16-fast-ct | 0.18 | 1.44 | 1.34 | 1.71, 1.34, 1.24 | 0.12, 1.35, 1.28 | 1.55, 1.07, 1.05 |
| L3-gf16-fast-ot | 0.18 | 1.87 | 1.81 | 1.70, 1.20, 1.11 | 0.12, 1.55, 1.48 | 1.56, 1.21, 1.22 |
| L5-gf2-shorter-ct | 0.83 | 15.6 | 15.2 | 3.96, 1.23, 1.20 | 0.57, 15.9, 14.8 | 1.44, 0.98, 1.02 |
| L5-gf2-shorter-ot | 0.82 | 21.7 | 21.4 | 3.99, 1.16, 1.10 | 0.57, 19.3, 17.6 | 1.44, 1.13, 1.22 |
| L5-gf16-short-ct | 0.27 | 8.14 | 7.80 | 3.37, 1.19, 1.21 | 0.17, 6.94, 6.55 | 1.57, 1.17, 1.19 |
| L5-gf16-short-ot | 0.27 | 11.2 | 11.1 | 3.40, 1.12, 1.10 | 0.17, 8.55, 8.08 | 1.56, 1.31, 1.38 |
| L5-gf16-fast-ct | 0.35 | 2.80 | 2.62 | 1.88, 1.38, 1.25 | 0.19, 2.63, 2.43 | 1.83, 1.07, 1.08 |
| L5-gf16-fast-ot | 0.35 | 3.57 | 3.24 | 1.84, 1.31, 1.18 | 0.19, 3.11, 2.65 | 1.83, 1.15, 1.22 |

Eight instances whose runs differed by more than 5 % were measured again, and for each of their
cells the table takes the pass whose runs agree better. The two runs of each side then agree
within 5 % in 52 of the 54 cells, the others being the verification of L3-gf16-fast-ct (8.6 %)
and the signing of L3-gf16-fast-ot (7.6 %). Against 0.1.2, key generation takes 1.70 to 5.75
times less time (the most for the GF(2) instances), signing 1.11 to 1.38 times less and
verification 1.08 to 1.25 times less. The package's build still generates keys 1.29 to 2.85
times faster, and this crate signs in 0.95 to 1.86 times its time (less for L3-gf16-short-ct and
L5-gf2-shorter-ct) and verifies in 1.02 to 1.96 times its time, the gap largest at level 1.

On an AMD EPYC (Zen 3, a virtual machine shared with other users, load average 105 to 145, so only
the ratios carry over), per instance the package's AVX2 build, 0.1.2, 0.1.3, 0.1.3, 0.1.2 and the
package's build again: key generation takes 1.65 to 2.73 times less time than in 0.1.2, signing
1.33 to 1.84 times less and verification 1.37 to 1.83 times less. The package's build (gcc 13.3,
`-O3 -maes -mvaes -mavx2`, the flags of the specification's Table 10) generates keys 2.1 to 4.2
times faster, and this crate signs in 0.85 to 1.71 times its time (less for L1-gf2-shorter-ct
and L5-gf16-fast) and verifies in 0.91 to 1.76 times its time.

Signing uses at most 13,848 bytes of stack on AArch64 and 12,648 on x86-64, key generation 4,544
and 5,944, in every instance (side-channel-toolkit's `stack_depth`, the most of three fresh
threads, without `zeroize`), since the large buffers are on the heap. The 32 KiB wipe is about 2.4
times the largest.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the MQOM team (MIT, CryptoExperts), and the bitsliced Rijndael from BearSSL
through the package (MIT, Thomas Pornin), see [`NOTICE`](NOTICE).
