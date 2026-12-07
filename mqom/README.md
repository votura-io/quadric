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
* **The block cipher** (unit tests): AES-128, Rijndael-256-256 and its truncation to 192 bits,
  bitsliced, against a byte-wise implementation of the Rijndael reference for 1 to 9 blocks, and
  the FIPS 197 block.
* **Fields**: every product of GF(256) against schoolbook multiplication, the lift of GF(16) into
  GF(256) against the reference's table and as a morphism, and GF(2¹⁶) checked for the field
  axioms and inverses on samples.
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
  the tree nodes), is bitsliced: the "ct64" representation of BearSSL (Thomas Pornin), as the
  package's `rijndael_ct64_enc.h` extends it to Rijndael-256, with the S-box computed by the
  circuit of Boyar and Peralta. Its keys are the salt with a tweak, the seeds of the equations
  and the grinding keys, all public (specification, section 3.4.3), so the key schedule reads the
  S-box table.
* **The products of the public equations by secret vectors** (the coefficients of the lines over
  the τ repetitions, and x) form, for each secret vector, its 256 multiples by shifts and XORs,
  and each public entry of a matrix selects one: the addresses depend on the public matrices only.
* **Every other product of secrets** (the dot products of the PIOP, the folding of the shares
  along the Gray code, the lift of GF(16) into GF(256)) is branch-free shift and add.
* **The grinding** and the choice of the opened leaves work on public values. The number of
  grinding trials varies, but depends only on `sig_id`, which the signature shows (specification,
  section 4.5).

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. The rest
is constant time in every build.

The secrets are wiped on drop, and key generation and signing overwrite 16 KiB of the stack below
their frames, with the feature `zeroize`, on by default. Wiping is best effort: the compiler may
copy a secret where no wiped object reaches.

## Features

`std` and `zeroize` are on by default, and `constant-time` is off since it costs time:

* `std`: the standard library, which detects DIT at run time (side-channel-toolkit's `std`).
  Without it the crate is `no_std` and needs only `alloc`. CI builds it for
  `aarch64-unknown-none`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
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

Version 0.1 is the portable code on every target: the bitsliced block cipher and the products by
shifts and XORs. The AES instructions of AArch64 and x86-64 and the NEON and AVX2 field arithmetic
are the next versions. On the Apple M4 (macOS, rustc 1.100.1, load average 2.7 to 10), against
the package's optimized build (the AES and SHA-3 instructions and NEON, `-O3
-march=armv8-a+crypto+sha3` as Table 13 of the specification, Apple clang 21), in milliseconds,
from the quieter of two alternated runs (criterion's estimate, the package's mean):

| instance | keygen | sign | verify | package: sign, verify |
|---|---|---|---|---|
| L1-gf16-fast-ct | 0.34 | 2.57 | 2.81 | 0.38, 0.27 |
| L1-gf2-shorter-ct | 1.43 | 30.2 | 21.7 | 2.50, 2.04 |
| L3-gf16-short-ct | 1.90 | 44.8 | 46.2 | 4.94, 4.38 |
| L5-gf2-shorter-ot | 15.6 | 192 | 186 | 20.2, 18.0 |

So 0.1 signs and verifies 7 to 12 times slower than the package's optimized build. The package's
default `make` (`-march=native -mcpu=native -mtune=native`) built a variant of L1-gf16-fast-ct
that signed in 2.07 ms on the same machine, 7 times its time with the flags of the specification.

Signing uses at most 10,127 bytes of stack on AArch64 and key generation 4,527, in every
instance (the probe's maximum over eight cold threads, without `zeroize`), since the large
buffers are on the heap. The 16 KiB wipe is about 1.6 times that.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the MQOM team (MIT, CryptoExperts), and the bitsliced Rijndael from BearSSL
through the package (MIT, Thomas Pornin), see [`NOTICE`](NOTICE).
