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
implementation of the round-3 package (`QR_UOV-Round3`). The tests check its 3,000 known answers.

The secret key is the 32-byte seed, and the expanded keys of Appendix C of the specification sign
and verify without expanding the public matrices from the seed. Without the default feature `std`
the crate is `no_std` with `alloc`. The feature `constant-time`, off by default, adds Arm's DIT and
the comparison of secret keys without an early exit, and `zeroize`, on by default, wipes the
secrets.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Not audited.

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

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and so is
`signature`:

* `std`: the standard library, which detects the AES instructions (AArch64, AES-NI, VAES), the
  dot-product and SHA-3 instructions of AArch64 (`UDOT`, `EOR3`), AVX2, AVX-512 (F, BW, VL, VBMI2,
  VNNI), BMI1 and BMI2 and DIT at run time (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for example
  with `-C target-feature=+aes`, or the vector code with `-C target-cpu=x86-64-v3` (AVX2) and up.
* `constant-time`: Arm's DIT around key generation and signing, the comparison of secret keys
  without an early exit (`subtle`), and on x86-64 no VNNI on secrets.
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
no dependency can slow down every user of the crate. The outputs are the same.

## Side channels

The specification treats the rank of L as observable (Appendix A), and signing depends on it: it
fails below m − ∆, the number of salts it tries until the system is consistent depends on the rank,
and so does the way it solves (when L has rank m, which the elimination tells first, the first salt
is solved at once). Whether a salt makes the system consistent is declassified: for t uniform, as a
hash, the number of tries tells only the rank. With the feature `constant-time`, nothing else that
is secret decides a branch or a memory address, key generation and signing run with Arm's DIT set
where the processor has it, and secret keys compare without an early exit. Without the feature, no
guard sets DIT and keys compare with an early exit. On x86-64 the feature also keeps VNNI off the
secrets. The rest is constant time in every build.

In CI, Valgrind's Memcheck runs key generation and signing of the 30 instances with every secret
marked undefined (`tests/ctgrind.rs`, with `constant-time`, on x86-64, arm64 and 32-bit x86 Linux).
On every push, `tools/doit/audit.py` checks every instruction on secrets in twenty-eight release
builds of x86 against Intel's list of data-operand-independent-timing instructions, admitting the
unmasked moves `VMOVUPS` and `VMOVAPS`, the zeroing `VXORPS` and on i686 without AVX `MOVSD` to and
from memory as listed ones (a judgment of this crate), and in eight of AArch64 against Arm's
data-independent-time instructions, and the job `sites` (`tools/sites`) checks that the instructions
of bare-metal 32-bit Arm and riscv64 whose time may depend on their operands come from 1,220 source
lines recorded with their reasons.

The claims leave out `core2` and `bdver2`, whose instructions off Intel's list are counted, not
judged, and say nothing of the builds that the audits do not make (other feature sets, profiles,
target processors, versions of rustc and of the dependencies) or of the C library's `memcpy`,
`memset` and `bcmp`. Intel's list says nothing of AMD's processors. On the processors that enumerate
DOIT mode (Ice Lake and later) Intel describes the timing of the listed instructions only with that
mode enabled, which this crate neither sets nor checks.

The full account, with every build and processor that the checks cover, is in
[docs/side-channels.md](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md).

## Performance

On an AMD EPYC 9B14 (Zen 4, a Google Cloud c3d-standard-8 instance, 2026-12-16) the default build
takes 0.23 to 0.45 times the time of the package's AVX2 build at its best for the SHAKE instances,
and with AES 0.58 to 0.79 for key generation, 0.67 to 0.89 for signing and 0.44 to 0.85 for
verification. On the Apple M4 this crate was faster than the package's portable optimized C
everywhere (2026-12-10). Every measurement, with its machine, method and date, is in
[docs/performance.md](https://github.com/votura-io/quadric/blob/main/qruov/docs/performance.md).

## Testing

The tests check all 100 vectors of the NIST generator for each of the 30 instances against digests
of the package's KAT files. CI runs them on x86-64, arm64 and 32-bit x86 Linux, with each backend,
the AVX-512 paths under Intel's Software Development Emulator, and riscv64 and 32-bit Arm under
QEMU. [docs/testing.md](https://github.com/votura-io/quadric/blob/main/qruov/docs/testing.md) lists
what is tested and where the known answers come from.

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the QR-UOV team, see [`NOTICE`](NOTICE).
