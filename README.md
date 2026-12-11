# quadric

Rust implementations of multivariate signature schemes, whose public keys are systems of
quadratic polynomials, quadrics, over a finite field. One crate per scheme:

| Crate | Scheme | Status |
|---|---|---|
| [`quadric-mayo`](mayo) | MAYO of round 3 of NIST's call for additional signatures: MAYO_1, MAYO_2, MAYO_3 and MAYO_5, in the compact and expanded key formats | 0.2, byte compatible with the reference implementation |
| [`quadric-mqom`](mqom) | MQOM of round 3 of NIST's call for additional signatures (version 3.0): the 18 instances of categories I, III and V, `shorter`, `short` and `fast`, with correlated trees or one tree, pre-signatures and a low-memory mode | 0.1, byte compatible with the implementation of the round-3 package |
| [`quadric-qruov`](qruov) | QR-UOV of round 3 of NIST's call for additional signatures (version 3.0): the 30 instances of categories I, III and V, the main parameter sets (q = 127, ℓ = 3 and 10) and the additional ones (q = 7 and 31), with AES-128 or SHAKE128 for the public matrices, and expanded keys | 0.1, byte compatible with the implementation of the round-3 package |
| [`quadric-uov`](uov) | UOV of round 3 of NIST's call for additional signatures: uov-Ip, uov-Is, uov-III and uov-V in the classic, pkc and pkc-skc formats | 0.2, byte compatible with the reference implementation |

Every crate follows the same rules:

- Known answers from the scheme's reference implementation, with the scripts that generated them.
- A feature `constant-time` for the measures against timing side channels that cost time, and a
  check under Valgrind's Memcheck in CI, on x86-64, arm64 and 32-bit x86 Linux, that no branch and
  no memory address depends on a secret in that build.
- A feature `zeroize`, on by default, that wipes secrets on drop and on the stack.
- [side-channel-toolkit](https://github.com/votura-io/side-channel-toolkit) for Arm's
  data-independent timing, the wiping of secrets and the hooks of the check.

Not audited. Vulnerabilities are reported as [`SECURITY.md`](SECURITY.md) describes.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version 2.0](LICENSE). Each crate
lists the works it is ported from in its `NOTICE`.
