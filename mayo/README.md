# quadric-mayo

[![crates.io](https://img.shields.io/crates/v/quadric-mayo.svg)](https://crates.io/crates/quadric-mayo)
[![docs.rs](https://docs.rs/quadric-mayo/badge.svg)](https://docs.rs/quadric-mayo)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

The MAYO signature scheme in the version of round 3 of NIST's call for additional digital
signature schemes, in Rust, for the parameter sets over GF(16) MAYO_1
$`(n, m, o, k) = (88, 80, 8, 10)`$, MAYO_2 $`(86, 64, 13, 5)`$, MAYO_3 $`(118, 108, 10, 11)`$ and
MAYO_5 $`(154, 142, 12, 12)`$. Signatures, keys and their encodings are byte for byte those of the
reference implementation of the round-3 submission package (`MAYO/Reference_Implementation`,
MAYO-C), with the changes of round 3: the linear term $`\Lambda`$ of the verification equation, the
MDS whipping schedules and the new parameters of MAYO_1 and MAYO_2. The tests check all 100 vectors
of the package's KAT file for each of the four parameter sets, 400 in all.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Not audited.

Without the feature `std` the crate is `no_std` and needs only `alloc`. The feature `constant-time`,
off by default, sets Arm's DIT around the computations on secrets, and `zeroize`, on by default,
wipes the secrets on drop and the stack after key generation, expansion and signing.

| set | secret key | public key | signature | expanded secret key | expanded public key |
|---|---|---|---|---|---|
| MAYO_1 | 24 B | 1,456 B | 464 B | 155,544 B | 156,640 B |
| MAYO_2 | 24 B | 2,928 B | 239 B | 117,299 B | 119,712 B |
| MAYO_3 | 32 B | 2,986 B | 681 B | 376,736 B | 379,134 B |
| MAYO_5 | 40 B | 5,554 B | 964 B | 842,739 B | 847,385 B |

```toml
[dependencies]
quadric-mayo = "0.3"
```

## Usage

```rust
use quadric_mayo::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let pair = keygen(&Params::MAYO_1, &mut rng);         // one 24-byte request for the seed
let sig = pair.secret.sign(b"message", &mut rng)?;    // one 24-byte request for R
assert!(pair.public.verify(b"message", &sig));

// to sign many messages, expand the secret key once, and to verify many signatures, the public key
let esk = pair.secret.expand();
let epk = pair.public.expand();
let sig = esk.sign(b"another message", &mut rng)?;
assert!(epk.verify(b"another message", &sig));
# Ok::<(), quadric_mayo::Error>(())
```

The compact keys `SecretKey` and `PublicKey` are those of the NIST API. Beyond it:
`ExpandedSecretKey` and `ExpandedPublicKey` encode and decode the expanded keys of the
specification (`seed_sk ‖ O ‖ P1 ‖ L` and `P1 ‖ P2 ‖ P3`), `sign_with_randomness` signs with a
given randomizer `R`, deterministically with `R` all zeros as the specification allows, and every
randomized function takes the caller's generator, a `CryptoRng` of `rand_core` 0.10 (re-exported as
`quadric_mayo::rand_core`), which `rand::rng()` of `rand` 0.10 is.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time AVX2, AVX-512, GFNI, AES-NI, VAES, BMI1 and
  BMI2 on x86-64, the AES instructions on AArch64, and DIT (side-channel-toolkit's `std`). Without
  it the crate is `no_std` and needs only `alloc`, and it uses what the target enables at compile
  time, for example with `-C target-feature=+avx2,+aes`. CI builds it for `aarch64-unknown-none`
  (NEON), `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: the measures that cost time, Arm's DIT around the computations on secrets and
  the comparison of secret keys. Without it no guard sets DIT. The branch-free arithmetic, the
  masked echelon form and back substitution, the barriers and the comparison of secret keys
  without an early exit stay in every build. Enable it wherever an attacker can time the signer.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret keys and of the
  temporaries, the overwriting of the stack after key generation, expansion and signing, and the
  sponges (`shake/zeroize`, and on x86-64 the crate's own). Explicit calls (`Zeroize::zeroize`)
  and the encodings of secret keys that the API returns (`SecretBytes`) wipe either way, so that
  no type depends on the feature.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.
* `signature`: the traits of the `signature` crate 3.0, re-exported as `quadric_mayo::signature`.
  `Verifier` for both forms of the public key. `RandomizedSigner` for both forms of the secret key
  and for `KeyPair`, with the inherent `sign`'s one request to the generator, so the same
  generator gives the same signature. `Signer` for the same three: deterministic signing with the
  randomizer `R` all zeros, which the specification allows (Algorithm 7, line 9). Randomized
  signing protects better against fault attacks. `Keypair` for `KeyPair`. `SignatureEncoding` for
  `Signature`, whose decoding from bytes alone takes the parameter set of that signature length,
  each set having its own. The inherent `sign`, `verify` and `to_bytes` keep their names, so the
  trait methods of those names are called through the trait (`Signer::sign(&key, msg)`).

`Backend::selected()` tells which code multiplies on the running processor: `Neon`, `Avx2`, `Gfni`
or `Portable`. `RUSTFLAGS='--cfg quadric_mayo_backend="avx2"'` keeps the AVX2 code (the products,
and AES-128-CTR on 256-bit registers) on processors with GFNI and AVX-512, for comparisons and for
tests of that path. `RUSTFLAGS='--cfg quadric_mayo_backend="sse2"'` runs on any x86-64 processor
the code of those without AVX2: the portable products on SSE2 and AES-128-CTR on AES-NI
(`Backend::Portable`). To force the portable products, and the `aes` crate in place of the AES
instructions, build with `RUSTFLAGS='--cfg quadric_mayo_backend="portable"'`. It is a configuration
of the final build, as the `aes` crate's `--cfg aes_backend="soft"`, not a feature, so that no
dependency can slow down every user of the crate. The outputs are the same, and CI runs the known
answers and the constant-time check with it.

## Side channels

The arithmetic on secrets is branch-free in every build, and no memory address depends on a secret.
Secret keys compare without an early exit in every build (`subtle`). With the feature
`constant-time`, key generation, the expansion of a secret key, signing and the comparison of secret
keys run with Arm's DIT set where the processor has it.

`tests/ctgrind.rs` runs key generation, signing, the expansion of the secret key and the comparison
of secret keys under Valgrind's Memcheck with every secret marked undefined, in CI with
`constant-time` on x86-64, arm64 and 32-bit x86 Linux. `tools/doit` reads every function that may
hold secrets in 28 builds for x86 and eight for AArch64 and fails on any instruction that is not on
Intel's list of instructions whose time does not depend on their data operands, or that the Arm
Architecture Reference Manual does not call a data-independent-time instruction, but for the
exceptions that it names: all pass (rustc 1.100.1, 2026-12-16). For 32-bit Arm and riscv64, CI's job
`sites` fails on a new branch, division, long multiplication, indexed access or call of the
runtime's arithmetic until it is read, and side-channel-toolkit's `ct-asmcheck` must find no branch,
address or division on a secret in the probes of `src/probes.rs`.

Without DIT the architecture makes no statement about the timing of any instruction. Intel describes
the timing of its list for its processors from Ice Lake and Gracemont on with its DOIT mode enabled,
which privileged software sets and no feature of this crate asks for, and lets software assume it on
earlier processors without the mode. The list says nothing of AMD's processors. The claim does not
extend to `core2` and `bdver2`, whose builds take instructions that the list does not hold, nor to
builds that the audit does not read or to calls into the C library, and Valgrind cannot check the
GFNI backend. Signing tries another counter exactly when a linear system has rank below `m`, which
reveals the number of attempts, as in the reference. Verification indexes memory with the elements
of the signature, so it is not for signatures that their holder keeps secret.

The full account, with every build and processor that the checks cover, is in
[docs/side-channels.md](https://github.com/votura-io/quadric/blob/main/mayo/docs/side-channels.md).

## Performance

MAYO_1 on an Apple M4 (macOS 27.2.1, rustc 1.100.1), measured on 2026-12-10, against the round-3
package's `ref` and `neon` builds (Apple clang 21.0.0):

| MAYO_1 | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 24.2 µs | 24.7 µs | 237.7 µs | 30.1 µs |
| expansion of the secret key | 33.1 µs | 33.3 µs | 377.1 µs | 37.1 µs |
| expansion of the public key | 7.7 µs | 7.8 µs | 14.8 µs | 14.8 µs |
| signing (compact key) | 71.0 µs | 72.0 µs | 714.2 µs | 90.8 µs |
| signing (expanded key) | 46.9 µs | 48.1 µs | 418.4 µs | 57.2 µs |
| verification (expanded key) | 17.0 µs | 17.0 µs | 137.0 µs | 36.3 µs |
| verification (compact key) | 24.9 µs | 24.8 µs | 150.9 µs | 50.9 µs |

The crate was also measured on x86-64 with AVX2 (an AMD EPYC Milan) and with GFNI and AVX-512 (an
AMD EPYC 9B14). Every measurement, with its machine, method and date, is in
[docs/performance.md](https://github.com/votura-io/quadric/blob/main/mayo/docs/performance.md).

## Testing

The known answers are the round-3 package's 100 vectors for each parameter set, which
`tools/kat/gen_kats.sh` checks against the package's KAT generator. CI also runs tests with a
backend forced and under Intel's Software Development Emulator, QEMU and Valgrind's Memcheck.
[docs/testing.md](https://github.com/votura-io/quadric/blob/main/mayo/docs/testing.md) lists what
is tested and where the known answers come from.

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the MAYO team (Apache-2.0), see [`NOTICE`](NOTICE).
