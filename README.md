# quadric

[![quadric-mayo](https://img.shields.io/crates/v/quadric-mayo.svg?label=quadric-mayo)](https://crates.io/crates/quadric-mayo)
[![docs.rs](https://docs.rs/quadric-mayo/badge.svg)](https://docs.rs/quadric-mayo)
[![quadric-mqom](https://img.shields.io/crates/v/quadric-mqom.svg?label=quadric-mqom)](https://crates.io/crates/quadric-mqom)
[![docs.rs](https://docs.rs/quadric-mqom/badge.svg)](https://docs.rs/quadric-mqom)
[![quadric-qruov](https://img.shields.io/crates/v/quadric-qruov.svg?label=quadric-qruov)](https://crates.io/crates/quadric-qruov)
[![docs.rs](https://docs.rs/quadric-qruov/badge.svg)](https://docs.rs/quadric-qruov)
[![quadric-uov](https://img.shields.io/crates/v/quadric-uov.svg?label=quadric-uov)](https://crates.io/crates/quadric-uov)
[![docs.rs](https://docs.rs/quadric-uov/badge.svg)](https://docs.rs/quadric-uov)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

Rust implementations of multivariate signature schemes, whose public keys are systems of
quadratic polynomials, quadrics, over a finite field. One crate per scheme:

| Crate | Scheme | Release | Status |
|---|---|---|---|
| [`quadric-mayo`](mayo) | MAYO of round 3 of NIST's call for additional signatures: MAYO_1, MAYO_2, MAYO_3 and MAYO_5, in the compact and expanded key formats | [![crates.io](https://img.shields.io/crates/v/quadric-mayo.svg)](https://crates.io/crates/quadric-mayo) [![docs.rs](https://docs.rs/quadric-mayo/badge.svg)](https://docs.rs/quadric-mayo) | byte compatible with the reference implementation |
| [`quadric-mqom`](mqom) | MQOM of round 3 of NIST's call for additional signatures (version 3.0): the 18 instances of categories I, III and V, `shorter`, `short` and `fast`, with correlated trees or one tree, pre-signatures and a low-memory mode | [![crates.io](https://img.shields.io/crates/v/quadric-mqom.svg)](https://crates.io/crates/quadric-mqom) [![docs.rs](https://docs.rs/quadric-mqom/badge.svg)](https://docs.rs/quadric-mqom) | byte compatible with the implementation of the round-3 package |
| [`quadric-qruov`](qruov) | QR-UOV of round 3 of NIST's call for additional signatures (version 3.0): the 30 instances of categories I, III and V, the main parameter sets (q = 127, ℓ = 3 and 10) and the additional ones (q = 7 and 31), with AES-128 or SHAKE128 for the public matrices, and expanded keys | [![crates.io](https://img.shields.io/crates/v/quadric-qruov.svg)](https://crates.io/crates/quadric-qruov) [![docs.rs](https://docs.rs/quadric-qruov/badge.svg)](https://docs.rs/quadric-qruov) | byte compatible with the implementation of the round-3 package |
| [`quadric-uov`](uov) | UOV of round 3 of NIST's call for additional signatures: uov-Ip, uov-Is, uov-III and uov-V in the classic, pkc and pkc-skc formats | [![crates.io](https://img.shields.io/crates/v/quadric-uov.svg)](https://crates.io/crates/quadric-uov) [![docs.rs](https://docs.rs/quadric-uov/badge.svg)](https://docs.rs/quadric-uov) | byte compatible with the reference implementation |

Every crate follows the same rules:

- Known answers from the scheme's reference implementation, with the scripts that generated them.
- A feature `constant-time` for the measures against timing side channels that cost time, and a
  check under Valgrind's Memcheck in CI, on x86-64, arm64 and 32-bit x86 Linux, that no branch and
  no memory address depends on a secret in that build.
- Checks in CI of the instructions that the compiler makes. On x86 and AArch64 the instructions
  applied to secrets must be on Intel's and Arm's lists of data-independent timing (each crate's
  `tools/doit`). On bare-metal 32-bit Arm and riscv64 the conditional branches, divisions, long
  multiplications, indexed loads and calls of the runtime's arithmetic must come from source lines
  that were read and recorded, and probes of the code on secrets must pass side-channel-toolkit's
  `ct-asmcheck` ([`tools/sites`](tools/sites)).
- A feature `zeroize`, on by default, that wipes secrets on drop and on the stack.
- [side-channel-toolkit](https://github.com/votura-io/side-channel-toolkit) for Arm's
  data-independent timing, the wiping of secrets and the hooks of the check.

Not audited. Vulnerabilities are reported as [`SECURITY.md`](SECURITY.md) describes.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version 2.0](LICENSE). Each crate
lists the works it is ported from in its `NOTICE`.
