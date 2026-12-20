# quadric-uov

[![crates.io](https://img.shields.io/crates/v/quadric-uov.svg)](https://crates.io/crates/quadric-uov)
[![docs.rs](https://docs.rs/quadric-uov/badge.svg)](https://docs.rs/quadric-uov)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

The UOV (unbalanced oil and vinegar) signature scheme in the version of round 3 of NIST's call
for additional digital signature schemes (the UOV specification, version 3.0), in Rust, for its
four parameter sets: uov-Ip $`(n, m) = (119, 45)`$, uov-III $`(193, 72)`$ and uov-V
$`(259, 96)`$ over GF(256), and uov-Is $`(160, 64)`$ over GF(16), in the classic, pkc and pkc-skc
key formats. Signatures, keys and their encodings are byte for byte those of the reference
implementation of the round-3 package (`UOV-R3/Reference_Implementation`).

The tests check the known answers of the reference code for all twelve variants. Without the default
feature `std` the crate is `no_std` and needs only `alloc`. The default feature `zeroize` wipes the
secrets on drop, and with the feature `constant-time`, off by default since it costs time, no branch
and no memory address depends on a secret: enable it wherever an attacker can time the signer.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Not audited.

```toml
[dependencies]
quadric-uov = "0.3"
```

## Usage

```rust
use quadric_uov::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let pair = keygen(&Params::IP, &mut rng);             // one 32-byte request for the seed
let sig = pair.secret.sign(b"message", &mut rng)?;    // one 16-byte request for the salt
let pk = pair.public.expand();                        // P1 ‖ P2 from the seed, then P3
assert!(pk.verify(b"message", &sig));
# Ok::<(), quadric_uov::Error>(())
```

Beyond the NIST API: `PublicKey::row` and `PublicKey::entry` give the coefficients of the public
map, `PublicKey::eval` evaluates it, `SecretKey::sign_with_salt` signs deterministically,
`CompressedSecretKey` signs from the 32-byte seed of the pkc-skc format with `S` left implicit, as
the package does, in far less time than expanding the key first, and every randomized function
takes the caller's generator, a `CryptoRng` of `rand_core` 0.10 (re-exported as
`quadric_uov::rand_core`), which `rand::rng()` of `rand` 0.10 is. The arithmetic of the two fields
is public too (`field` for GF(256), `field16` for GF(16)).

The API takes and gives one field element a byte for every set: over GF(16), for uov-Is, an element
is a byte below 16, in `PublicKey::row`, `entry` and `eval`, `target` and `Signature::s`, and
`Signature::new` refuses a byte above 15 (`Error::InvalidElement`). Only the encodings pack two
GF(16) elements a byte, the element of even index in the low nibble, as the reference.
`Params::q()` tells the field, and code that iterates over `Params::ALL` should look at it: since
0.2.2 the list holds uov-Is, second in the order of the specification.

With the feature `signature`, the keys implement the traits of the `signature` crate 3.0
(re-exported as `quadric_uov::signature`): `RandomizedSigner` for `SecretKey`, `CompressedSecretKey`
and `KeyPair`, with the inherent `sign`'s one request of 16 bytes, `Verifier` for `PublicKey` and
`CompressedPublicKey`, `Keypair` for `KeyPair` (its verifying key the compressed public key it
holds), and `SignatureEncoding` for `Signature`, which decodes from its length alone since every
set has a signature length of its own. There is no `Signer`: the specification draws the salt at
random and defines no deterministic signing.

## Features

`std` and `zeroize` are on by default, and `constant-time` is off since it costs time:

* `std`: the standard library, which detects at run time AVX-512 (F, BW and VL), GFNI, AVX2, SSSE3,
  AES-NI and VAES on x86-64, the AES instructions on AArch64, and DIT (side-channel-toolkit's
  `std`). Without it the crate is `no_std` and needs only `alloc`, and it uses what the target
  enables at compile time, for example with `-C target-feature=+avx2,+aes`. CI builds it for
  `aarch64-unknown-none` (NEON), `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: the measures that cost time. These are Arm's DIT around the computations on
  secrets, the masked pivot search of the Gaussian elimination, the comparison of secret keys
  without an early exit, and the products without tables of the portable path (every product on
  targets with neither NEON nor SSE2, whose elimination is the reference's, and `field::scale`).
  Without it no guard sets DIT, the elimination adds rows below a zero pivot only until it is not
  zero, keys compare with early exits, and the portable products read 32-byte tables at addresses
  given by the data. The vector paths, the scalar product and inverse, and the barriers on masks
  stay. Enable it wherever an attacker can time the signer.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries of signing, the overwriting of the stack after key generation, the expansion of a
  seed and signing, and the sponge (this crate's on x86-64 and 32-bit x86, `shake/zeroize`
  elsewhere). Explicit calls (`Zeroize::zeroize`) and the encodings of secret keys that the API
  returns (`SecretBytes`) wipe either way, so that no type depends on the feature.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.
* `signature` (off by default): the traits of the `signature` crate 3.0 (see Usage), with the
  crate re-exported as `quadric_uov::signature`. It needs `alloc` only, so it builds without `std`.

`Backend::selected()` tells which code multiplies on the running processor: `Neon`, `Avx512`,
`Avx2`, `Ssse3`, `Sse2` or `Portable`. To force the portable products, and the stream of the public
seed on the `aes` crate, build with `RUSTFLAGS='--cfg quadric_uov_backend="portable"'`, `"sse2"`
keeps x86-64 from SSSE3 and above (and gives the stream to the `aes` crate as well), `"ssse3"` from
AVX2 and VAES, and `"avx2"` from AVX-512 and GFNI. The `aes` crate detects AES-NI and VAES at run
time unless its own `--cfg aes_backend="soft"` is set too. It is a configuration of the final build,
as the `aes` crate's `--cfg aes_backend="soft"`, not a feature, so that no dependency can slow down
every user of the crate. The outputs are the same, and CI runs the known answers and the
constant-time check with `"ssse3"`, `"sse2"` and `"portable"` (`"sse2"` with `--cfg
aes_backend="soft"` runs the software AES too).

## Side channels

With the feature `constant-time`, no branch and no memory address depends on a secret: the key, the
vinegar vectors, the linear systems of signing, or a signature that its holder keeps secret and
evaluates with the public map. With it, secret keys compare without an early exit, and key
generation, the expansion of a secret seed, signing and the comparison of secret keys run with Arm's
DIT set where the processor has it (see `std` under Features). Three checks run in CI:

* `tests/ctgrind.rs` runs the operations on secrets under Valgrind's Memcheck with every secret
  marked undefined, on every path but AVX-512's, which Valgrind 3.26 does not run.
* `tools/doit/doit.py` checks the instructions applied to secrets against Intel's list of data
  operand independent timing instructions in thirty builds for x86-64 and 32-bit x86, and with
  `--aarch64` against Arm's data-independent-time instructions in six builds, compile only.
* The job `sites` fails on a conditional branch, a division, an indexed load or store and the like
  at a line not recorded as read, in the builds for bare-metal 32-bit Arm and riscv64 Linux, whose
  probes of the kernels that take secrets must pass side-channel-toolkit's `ct-asmcheck`.

A build that enables XOP (`-C target-cpu=bdver1` to `bdver4`, or `-C target-feature=+xop`) or
targets `core2` is outside the claim, and the x86 audit covers its thirty builds and no others.
Intel describes the timing of the listed instructions as independent of their data from Ice Lake on
only with DOIT mode enabled, which this crate cannot set, and the list says nothing of AMD's
processors. Without DIT, whether `TBL` takes the same time for all data is up to the processor.
Signing retries exactly when a linear system is singular, which reveals the number of attempts, as
in the reference, and the comparison of two secret keys reveals whether they are equal. Wiping is
best effort: the compiler may copy a secret where no wiped object reaches.

The full account, with every build and processor that the checks cover, is in
[docs/side-channels.md](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md).

## Performance

Apple M4 (macOS 27.2.1, rustc 1.100.1, 2026-12-10), the median of criterion's point estimates over
three runs, against the package's reference and NEON implementations (Apple clang 21.0.0 `-O3`):

| uov-Ip | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 337.7 µs | 330.3 µs | 13,635 µs | 442.0 µs |
| signing (expanded key) | 11.0 µs | 15.5 µs | 217.0 µs | 13.8 µs |
| signing from the seed (pkc-skc) | 40.5 µs | 45.1 µs | 2,282 µs | 57.8 µs |
| verification (expanded key) | 8.8 µs | 8.8 µs | 32.5 µs | 13.3 µs |
| verification (compressed key) | 21.6 µs | 21.6 µs | 1,797 µs | 28.2 µs |
| expansion of the public key | 13.8 µs | 13.9 µs |  |  |

On x86-64, on an AMD EPYC Milan (Zen 3) and an AMD EPYC 9B14 (Zen 4) with AVX-512 and GFNI, this
crate takes less time than each of the package's builds measured there in every cell but one, the
verification of uov-Is with the expanded key. Every measurement, with its machine, method and date,
is in [docs/performance.md](https://github.com/votura-io/quadric/blob/main/uov/docs/performance.md).

## Testing

The known answers, 100 vectors of the NIST generator for each of the twelve variants, come from the
reference code, and CI runs them and the other tests for every backend, AVX-512 under Intel's
Software Development Emulator, and in part on riscv64 and 32-bit Arm under QEMU.
[docs/testing.md](https://github.com/votura-io/quadric/blob/main/uov/docs/testing.md) lists what is
tested and where the known answers come from.

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the UOV team (CC0 or Apache-2.0), see [`NOTICE`](NOTICE).
