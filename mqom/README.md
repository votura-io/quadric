# quadric-mqom

[![crates.io](https://img.shields.io/crates/v/quadric-mqom.svg)](https://crates.io/crates/quadric-mqom)
[![docs.rs](https://docs.rs/quadric-mqom/badge.svg)](https://docs.rs/quadric-mqom)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

The MQOM signature scheme (MQ on my Mind) in the version of round 3 of NIST's call for additional
digital signature schemes (the MQOM specification, version 3.0, August 31, 2026), in Rust, for its
18 instances: the NIST categories I, III and V (L1, L3, L5), the trade-offs `shorter` (base field
GF(2)), `short` and `fast` (GF(16)), and the line commitment with correlated trees (`ct`) or one big
tree (`ot`). Keys, signatures and their encodings are byte for byte those of the implementation of
the round-3 package (`submission_package_v3`). The tests check all 1,800 of its known answers.

A pre-signature computes ahead of time the part of a signature that does not depend on the message.
Without the default feature `std` the crate is `no_std` and needs only `alloc`. The feature
`constant-time` (off by default) sets Arm's DIT around the computations on secrets and compares
secret keys without an early exit, and `zeroize` (on by default) wipes the secrets.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Not audited.

```toml
[dependencies]
quadric-mqom = "0.2"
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

Most of a signature does not depend on the message, and a pre-signature (section 4.3 of the
specification) computes that part ahead of time. Finalizing it once the message is known costs the
challenge and the opening only, and gives the signature that `sign` would with the same randomness:

```rust
use quadric_mqom::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);
let pair = keygen(&Params::L1_GF16_FAST_OT, &mut rng);
let presig = pair.secret.pre_sign(&mut rng);          // mseed, the salt, then rnd (256 bits)
let sig = pair.secret.finalize_sign(presig, b"message")?;
assert!(pair.public.verify(b"message", &sig));
# Ok::<(), quadric_mqom::Error>(())
```

A pre-signature must sign one message at most: two signatures from one pre-signature reveal the
secret key. `finalize_sign` takes it by value and wipes it, and `PreSignature` has no `Clone`. Its
bytes (`to_bytes`, `from_bytes`, `Params::presignature_bytes` long) are masked by `XOF(sk ‖ rnd)`
and may be stored where others read them, and whoever stores them must finalize each one once. The
layout and the mask are those of the package's `Sign_Prepare`, so its pre-signatures and this
crate's are the same bytes.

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

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time the AES instructions (AArch64, AES-NI),
  AVX2, VAES, AVX-512 F and VL, and GFNI on x86-64, and DIT (side-channel-toolkit's `std`). Without
  it the crate is `no_std` and needs only `alloc`, and it uses what the target enables at compile
  time, for example with `-C target-feature=+aes,+avx2`. CI builds it for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: Arm's DIT around key generation, signing, pre-signatures and their finalization,
  and the comparison of secret keys without an early exit (`subtle`). On x86-64 and x86 secret keys
  compare without an early exit without the feature too.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries, the overwriting of the stack after key generation and signing, and the SHAKE sponge
  (`shake/zeroize`, and on x86-64, x86 and little-endian AArch64 the crate's own). Explicit calls
  (`Zeroize::zeroize`) and the encodings of secret keys that the API returns (`SecretBytes`) wipe
  either way.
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

`RUSTFLAGS='--cfg quadric_mqom_backend="portable"'` forces the bitsliced block cipher, the portable
lane products and the one-at-a-time SHAKE (no SHA-3 instructions, no AVX2) on every target: a
configuration of the final build, not a feature, so that no dependency can slow down every user of
the crate. On x86-64 it leaves the code of a processor with SSE2 alone, the baseline (the bitsliced
cipher two states a register, the folding and the XORs on SSE2), without AES-NI. The outputs are the
same, and CI runs the known answers and the constant-time check with it.
`RUSTFLAGS='--cfg quadric_mqom_backend="avx2"'` keeps the AVX2 paths of x86-64 (with VAES on 256-bit
registers) on processors that also have AVX-512 or GFNI, for their tests and for comparisons there,
with the same outputs.

`Backend::selected()` tells which code multiplies on the running processor: `Neon` (AArch64, in
every build), `Gfni` (GFNI with AVX2), `Avx2` or `Portable`. `CipherBackend::selected()` tells which
code runs the block cipher on the secret seeds: `Armv8` (the AES instructions of AArch64), `AesNi`,
`Vaes` (AES-NI, and VAES with AVX2 for runs of blocks), `Vaes512` (with the runs of AES-128 blocks
on 512-bit registers) or `Bitsliced`. Both follow the configuration above, and the docs of each
variant say where SHAKE hashes several inputs at once.

## The low-memory mode

`RUSTFLAGS='--cfg quadric_mqom_memory="low"'` builds key generation, signing, pre-signatures and
verification for devices with little memory (section 4.2 of the specification), with the same keys
and signatures. On the Apple M4 (2026-12-19) signing takes 24.5 to 67.2 KiB of heap at its peak (200
to 9,351 by default) and 1.07 to 1.18 times the default build's time, verification 22.6 to 69.1 KiB
(199 to 6,299) and 1.04 to 1.22 times, key generation 1.9 to 2.5 KiB over GF(2) (52.2 to 205) and
13.9 to 17.3 over GF(16) (14.2 to 87.2) and 0.86 to 0.99 times.
[docs/low-memory.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/low-memory.md)
describes the mode in full.

## Side channels

With the feature `constant-time`, no branch and no memory address depends on the secrets (the
solution x, the master seed, the tree nodes and leaves but the opened ones, the shares and the
lines), key generation, signing, pre-signatures and their finalization run with Arm's DIT set where
the processor has it, and secret keys compare without an early exit. Without the feature, no guard
sets DIT, and keys compare with an early exit except on x86-64 and x86. The rest is constant time in
every build. The number of grinding trials depends only on `sig_id`, which the signature shows.

Valgrind's Memcheck runs key generation, signing, a pre-signature and the signature from it, and the
comparison of secret keys with every secret marked undefined (`tests/ctgrind.rs`, in CI on x86-64,
arm64 and 32-bit x86 Linux). The audits of `tools/doit` (compile only, rustc 1.100.1) find no
instruction outside Intel's list of data-operand-independent-timing instructions that takes a secret
in 52 builds for x86-64 and i686, and none outside Arm's data-independent-time instructions in 12
builds for AArch64 with `constant-time`. Bare-metal 32-bit Arm and riscv64 have no audit: CI's job
`sites` holds their branches, divisions, long multiplications, indexed loads and stores and calls of
the runtime's arithmetic to 2,755 lines, each read and given its reason, none of which takes a
secret.

The audits show these builds, not every build: other features, cfgs, profiles, target CPUs,
compilers or versions of the dependencies may choose other instructions, and the audited `core2` and
`bdver2` builds are left out of the claim. Valgrind runs no AVX-512, GFNI or VAES, whose paths were
checked by their sources and the audit instead. Intel describes the listed timing on Ice Lake and
later Core processors (and Gracemont and later Atom ones) for when DOIT mode is enabled by
privileged software, which this crate does not do, and says that software on earlier processors "may
assume" it. The list says nothing of AMD processors. Wiping is best effort.

The full account, with every build and processor that the checks cover, is in
[docs/side-channels.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/side-channels.md).

## Performance

Version 0.1.7 took 0.47 to 0.91 times the time of the package's fastest build for key generation,
0.71 to 0.95 for signing and 0.64 to 0.92 for verification over the 18 instances (an AMD EPYC 9B14
of Google Cloud, rustc 1.100.1, gcc 15.2.0 with `-O3 -march=native -mtune=native`, 2026-12-14). The
instances of level 1, in milliseconds (the means of two medians):

| instance | keygen | sign | verify | this crate's time over the package's |
|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.0297 | 2.04 | 1.72 | 0.79, 0.72, 0.75 |
| L1-gf2-shorter-ot | 0.0298 | 3.90 | 3.93 | 0.80, 0.86, 0.87 |
| L1-gf16-short-ct | 0.0092 | 0.738 | 0.731 | 0.70, 0.93, 0.64 |
| L1-gf16-short-ot | 0.0093 | 0.925 | 0.988 | 0.70, 0.87, 0.92 |
| L1-gf16-fast-ct | 0.0127 | 0.259 | 0.237 | 0.48, 0.95, 0.71 |
| L1-gf16-fast-ot | 0.0125 | 0.292 | 0.281 | 0.47, 0.85, 0.87 |

Every measurement, with its machine, method and date, is in
[docs/performance.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/performance.md).

## Testing

The tests replay all 1,800 vectors of the NIST generator (100 an instance) against digests of the
round-3 package's KAT files, which `tools/kat/gen_kats.sh` regenerates from its code. CI runs the
tests on x86-64, arm64 and 32-bit x86 Linux, under Intel SDE, and in part under QEMU on riscv64 and
32-bit Arm. [docs/testing.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/testing.md)
lists what is tested and where the known answers come from.

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the MQOM team (MIT, CryptoExperts), and the bitsliced Rijndael from BearSSL
through the package (MIT, Thomas Pornin), see [`NOTICE`](NOTICE).
