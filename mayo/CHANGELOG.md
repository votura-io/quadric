# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [Unreleased]

### Added

- A NEON backend on AArch64, after MAYO-C's NEON build: the products of m-vectors by scalars of
  key generation, the expansion of a secret key, signing and verification, `y − A r` and the
  echelon form use table lookups in vector registers, built without multiplications and without
  loads at addresses that depend on a secret. The outputs are unchanged (the 400 known answers),
  and the echelon form keeps the reference's arithmetic on every row, also for matrices of rank
  below `m`.

### Changed

- Faster on AArch64. On the Apple M4, measured as in the README (the median of three runs), key
  generation, the expansion of the secret key and signing take 2.2 to 2.8 times less time than in
  0.1.0, verification with the expanded key 2.4 to 2.9 times less and with the compact key 1.7 to
  2.2 times less. The expansion of the public key, which multiplies nothing, is unchanged.

## [0.1.0] - 2026-12-01

First release.

### Added

- MAYO of the round-3 submission for MAYO_1, MAYO_2, MAYO_3 and MAYO_5, with the linear term Λ
  and the MDS whipping schedules of round 3, byte compatible with the reference implementation:
  the 400 known answers of the package's KAT files (`tests/kat.rs`).
- The compact keys of the NIST API (`SecretKey`, `PublicKey`) and the expanded keys of the
  specification with their encodings (`ExpandedSecretKey`, `ExpandedPublicKey`), signing with
  the compact key as the reference's NIST API does and with the expanded one, which holds `L`,
  and `sign_with_randomness`, deterministic with a zero randomizer.
- Branch-free arithmetic on secrets in every build, compiled for each parameter set: a product of
  a vector by a secret scalar selects the vector's multiples by x, x² and x³ with masks of the
  scalar's bits instead of multiplying, and the echelon form selects its rows with masks.
- The features `constant-time` (off by default) and `zeroize` (on by default), with
  side-channel-toolkit 0.1.1 for Arm's DIT, the wiping of secrets and the hooks of the check under
  Valgrind (`tests/ctgrind.rs`, the feature `ctgrind`).
