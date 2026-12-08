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

Version 0.1.1 runs the block cipher on the AES instructions, where 0.1.0 ran the bitsliced code
on every target. On the Apple M4 (macOS, rustc 1.100.1), in milliseconds, the mean of two runs of
each version alternated per instance (0.1.0, 0.1.1, 0.1.1, 0.1.0, criterion's estimates, load
average 3.2 to 13.2, measured on 2026-12-07):

| instance | keygen | sign | verify | speed-up over 0.1.0: keygen, sign, verify |
|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.74 | 6.57 | 4.65 | 1.92, 4.28, 4.66 |
| L1-gf2-shorter-ot | 0.74 | 11.2 | 10.2 | 1.94, 5.53, 5.85 |
| L1-gf16-short-ct | 0.23 | 3.08 | 2.77 | 1.80, 3.24, 4.67 |
| L1-gf16-short-ot | 0.23 | 3.57 | 3.28 | 1.80, 5.12, 5.53 |
| L1-gf16-fast-ct | 0.15 | 1.10 | 0.87 | 2.23, 2.34, 3.21 |
| L1-gf16-fast-ot | 0.15 | 1.19 | 0.98 | 2.22, 3.37, 3.78 |
| L3-gf2-shorter-ct | 2.23 | 16.0 | 14.0 | 2.82, 4.49, 5.01 |
| L3-gf2-shorter-ot | 2.23 | 21.8 | 18.9 | 2.82, 4.89, 5.43 |
| L3-gf16-short-ct | 0.64 | 8.09 | 7.29 | 2.65, 4.33, 5.23 |
| L3-gf16-short-ot | 0.66 | 11.4 | 10.3 | 2.60, 5.02, 5.46 |
| L3-gf16-fast-ct | 0.48 | 3.31 | 2.63 | 3.24, 2.79, 3.44 |
| L3-gf16-fast-ot | 0.48 | 3.57 | 3.02 | 3.21, 3.52, 3.88 |
| L5-gf2-shorter-ct | 4.87 | 30.3 | 25.5 | 2.49, 3.44, 4.22 |
| L5-gf2-shorter-ot | 4.82 | 36.1 | 31.0 | 2.50, 4.35, 4.62 |
| L5-gf16-short-ct | 1.36 | 15.1 | 13.7 | 2.38, 3.54, 4.16 |
| L5-gf16-short-ot | 1.35 | 18.6 | 16.8 | 2.40, 4.29, 4.70 |
| L5-gf16-fast-ct | 1.02 | 6.72 | 5.46 | 2.85, 2.29, 2.69 |
| L5-gf16-fast-ot | 1.02 | 7.65 | 6.11 | 2.87, 2.70, 3.07 |

The speed-ups of the two pairs agree within 2 % for 45 of the 54 ratios and within 6.7 % for all. The package's
optimized build (the AES and SHA-3 instructions and NEON, `-O3 -march=armv8-a+crypto+sha3` as
Table 13 of the specification, Apple clang 21) signed and verified in 0.38 and 0.27 ms for
L1-gf16-fast-ct, 2.50 and 2.04 for L1-gf2-shorter-ct, 4.94 and 4.38 for L3-gf16-short-ct and
20.2 and 18.0 for L5-gf2-shorter-ot on the same machine (an earlier run that day): 0.1.1 takes
1.6 to 3.2 times as long, 0.1.0 7 to 12 times. What remains is mostly the field arithmetic (the
products of the equations by the lines, scalar here, vector in the package) and SHAKE over the
leaf commitments, for the next versions. The package's default `make` (`-march=native
-mcpu=native -mtune=native`) built a variant of L1-gf16-fast-ct that signed in 2.07 ms, 7 times
its time with the flags of the specification.

Signing uses at most 9,872 bytes of stack on AArch64 with correlated trees and 14,120 with one
tree (the key schedules of eight nodes side by side), key generation 4,096, in every instance
(side-channel-toolkit's `stack_depth`, the most of three fresh threads, without `zeroize`),
since the large buffers are on the heap. The 32 KiB wipe is about 2.3 times the largest.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the MQOM team (MIT, CryptoExperts), and the bitsliced Rijndael from BearSSL
through the package (MIT, Thomas Pornin), see [`NOTICE`](NOTICE).
