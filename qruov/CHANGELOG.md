# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.0] - 2026-12-08

### Added

- QR-UOV of round 3 of NIST's call for additional signatures (specification version 3.0, August
  31, 2026): the 30 instances, the six main parameter sets (q = 127, ℓ = 3 and ℓ = 10) and the
  nine additional ones (q = 7 and q = 31) of categories I, III and V, each with the public seed
  expanded by AES-128 or SHAKE128. Keys, signatures and their encodings are byte for byte those
  of the package's implementation: the 3,000 known answers of its KAT files, whose generator
  rebuilt from the package writes them byte for byte.
- Constant time but for the rank of the linear system of signing, as Appendix A of the
  specification allows: a row echelon form with a masked pivot search and masked row operations,
  inverses by exponentiation, rejection sampling of secret bytes by data-parallel compactions,
  reductions by multiplication, a branch-free canonical sign of s. The constant-time check under
  Valgrind (`tests/ctgrind.rs`) in CI on x86-64 and arm64.
- The F_q dot products, the bulk of key generation and signing, run on NEON on AArch64 (`UMULL`
  and `UADALP`, data-independent-time instructions under DIT), and as portable code that the
  compiler vectorizes elsewhere.
- The AES instances expand P1 and P2 with the AES instructions (`AESE` on AArch64, AES-NI and
  VAES on x86-64) where the processor has them, and the `aes` crate elsewhere or with
  `--cfg quadric_qruov_backend="portable"`.
- `no_std` with `alloc`, the default features `std` and `zeroize`, the features `constant-time`
  and `ctgrind`, as the other quadric crates.
