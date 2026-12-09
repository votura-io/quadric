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
  keys in the lanes of the bitsliced state too. The AES-NI path also runs as x86-64 code under
  Rosetta 2. CI runs the tests, the known answers and the constant-time check also with the
  bitsliced code forced (`--cfg quadric_mqom_backend="portable"`) on x86-64 and arm64 Linux.
* **Fields**: every product of GF(256) against schoolbook multiplication, the lift of GF(16) into
  GF(256) against the reference's table and as a morphism, and GF(2¹⁶) checked for the field
  axioms and inverses on samples. The products of the processor (the assembly product of AArch64
  for every pair of GF(256) and 100,000 pairs of GF(2¹⁶), the eight products of a word for every
  pair of bytes in every lane) against these, and the sums of lane products (NEON or portable)
  against sums of single products, over both fields, for one to six words and up to 130 terms.
  The portable products also run as x86-64 code under Rosetta 2.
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
  package's `rijndael_arm_aes.c` and `rijndael_aes_ni.c` do. Elsewhere, and with
  `RUSTFLAGS='--cfg quadric_mqom_backend="portable"'`, it is bitsliced: the "ct64" representation
  of BearSSL (Thomas Pornin), as the package's `rijndael_ct64_enc.h` extends it to Rijndael-256,
  with the S-box computed by the circuit of Boyar and Peralta. Its keys are the salt with a
  tweak, the seeds of the equations and the grinding keys, all public (specification, section
  3.4.3), so the key schedule reads the S-box table.
* **The products of the public equations by secret vectors** (the coefficients of the lines over
  the τ repetitions, and x) form, for each secret vector, its 256 multiples by shifts and XORs,
  and each public entry of a matrix selects one: the addresses depend on the public matrices only.
* **The products of the PIOP** (the lines' coefficients times their opening points, over the τ
  repetitions) run lane by lane, sixteen GF(256) products a step: on NEON by `PMULL` of eight
  lanes, the sums kept unreduced (16-bit polynomials, the reduction being linear) and reduced once
  a sum by `SHRN`, `XTN`, `PMULL` and `PMUL`, the lanes loaded from and stored to memory. Elsewhere
  they run by shift and add on eight lanes in a word. A product of GF(2¹⁶) is three of GF(256)
  (Karatsuba).
* **Every other product of secrets** (the batching by Γ, the folding of the shares along the Gray
  code, the lift of GF(16) into GF(256)) is branch-free: on AArch64 a carry-less product in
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

`std` and `zeroize` are on by default, and `constant-time` is off since it costs time:

* `std`: the standard library, which detects the AES instructions (AArch64, AES-NI) and DIT at
  run time (side-channel-toolkit's `std`). Without it the crate is `no_std` and needs only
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

Version 0.1.2 runs the products of the PIOP lane by lane, by `PMULL` on AArch64, and wipes the
buffers of the leaves eight bytes at a time. On the Apple M4 (macOS, rustc 1.100.1), in
milliseconds: this crate, criterion's estimates of its benchmark (`cargo bench -p quadric-mqom
--bench mqom -- --warm-up-time 1 --measurement-time 3`), and the package's optimized build (the
AES and SHA-3 instructions and NEON, `-O3 -march=armv8-a+crypto+sha3` as Table 13 of the
specification, Apple clang 21.0.0), its `crypto_sign_keypair`, `crypto_sign_signature` and
`crypto_sign_verify` timed by a small harness, the mean of their calls over at least 2 s each. Two
runs of each, alternated per instance (C, Rust, Rust, C, both from one directory), load average 2.3
to 4.4, measured on 2026-12-09. The speed-up over 0.1.1 comes from two runs of each version
alternated on 2026-12-08.

| instance | keygen | sign | verify | speed-up over 0.1.1: keygen, sign, verify | the package's build: keygen, sign, verify | this crate's time over the package's |
|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.47 | 4.17 | 3.29 | 1.90, 1.54, 1.40 | 0.037, 2.55, 1.99 | 12.54, 1.63, 1.65 |
| L1-gf2-shorter-ot | 0.47 | 7.98 | 7.77 | 1.58, 1.41, 1.32 | 0.038, 4.77, 4.26 | 12.45, 1.67, 1.82 |
| L1-gf16-short-ct | 0.15 | 1.98 | 1.81 | 1.81, 1.54, 1.44 | 0.015, 0.84, 0.79 | 9.67, 2.34, 2.28 |
| L1-gf16-short-ot | 0.15 | 2.44 | 2.38 | 1.82, 1.48, 1.38 | 0.015, 1.21, 1.09 | 9.58, 2.01, 2.18 |
| L1-gf16-fast-ct | 0.098 | 0.65 | 0.55 | 1.57, 1.68, 1.62 | 0.025, 0.30, 0.27 | 3.88, 2.20, 2.04 |
| L1-gf16-fast-ot | 0.098 | 0.72 | 0.64 | 1.57, 1.64, 1.54 | 0.027, 0.36, 0.32 | 3.62, 2.03, 1.99 |
| L3-gf2-shorter-ct | 1.49 | 11.0 | 10.3 | 1.49, 1.44, 1.34 | 0.33, 8.85, 8.31 | 4.48, 1.25, 1.23 |
| L3-gf2-shorter-ot | 1.49 | 16.1 | 15.0 | 1.49, 1.33, 1.26 | 0.33, 12.1, 11.0 | 4.49, 1.33, 1.36 |
| L3-gf16-short-ct | 0.43 | 5.33 | 5.20 | 1.76, 1.53, 1.39 | 0.10, 4.70, 4.19 | 4.20, 1.14, 1.24 |
| L3-gf16-short-ot | 0.43 | 7.96 | 7.62 | 1.75, 1.40, 1.32 | 0.10, 6.41, 5.83 | 4.25, 1.24, 1.31 |
| L3-gf16-fast-ct | 0.31 | 1.91 | 1.65 | 1.55, 1.68, 1.61 | 0.12, 1.34, 1.22 | 2.58, 1.43, 1.35 |
| L3-gf16-fast-ot | 0.31 | 2.24 | 1.99 | 1.55, 1.59, 1.51 | 0.12, 1.54, 1.42 | 2.60, 1.45, 1.40 |
| L5-gf2-shorter-ct | 3.27 | 19.3 | 18.3 | 1.48, 1.51, 1.39 | 0.57, 15.8, 14.8 | 5.79, 1.22, 1.23 |
| L5-gf2-shorter-ot | 3.26 | 25.5 | 24.0 | 1.48, 1.43, 1.33 | 0.57, 19.5, 18.1 | 5.69, 1.31, 1.33 |
| L5-gf16-short-ct | 0.91 | 9.59 | 9.38 | 1.48, 1.57, 1.45 | 0.17, 6.94, 6.53 | 5.34, 1.38, 1.44 |
| L5-gf16-short-ot | 0.91 | 12.8 | 12.8 | 1.48, 1.46, 1.37 | 0.17, 8.61, 8.38 | 5.35, 1.49, 1.53 |
| L5-gf16-fast-ct | 0.66 | 3.92 | 3.31 | 1.59, 1.74, 1.67 | 0.19, 2.61, 2.44 | 3.45, 1.50, 1.36 |
| L5-gf16-fast-ot | 0.65 | 4.64 | 3.81 | 1.59, 1.66, 1.61 | 0.19, 3.13, 2.65 | 3.39, 1.48, 1.44 |

The two runs of each pair agree within 5 % in 52 of the 54 cells, the others being the C key
generation of L1-gf16-fast-ot (15 %) and the verification of L5-gf16-short-ot (7 %). Four
instances whose runs differed more were measured again, and for each of their cells the table takes
the measurement whose two runs agree better. The package's build is faster everywhere. This crate
takes 2.6 to 12.5 times as long to generate keys (the most for L1-gf2-shorter and L1-gf16-short),
1.14 to 2.34 times as long to sign and 1.23 to 2.28 times as long to verify: 1.6 to 2.3 times at
level 1, 1.14 to 1.53 times at levels 3 and 5.

Signing uses at most 9,872 bytes of stack on AArch64 with correlated trees and 14,120 with one
tree (the key schedules of eight nodes side by side), key generation 4,096, in every instance
(side-channel-toolkit's `stack_depth`, the most of three fresh threads, without `zeroize`),
since the large buffers are on the heap. The 32 KiB wipe is about 2.3 times the largest.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the MQOM team (MIT, CryptoExperts), and the bitsliced Rijndael from BearSSL
through the package (MIT, Thomas Pornin), see [`NOTICE`](NOTICE).
