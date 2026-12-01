# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [Unreleased]

The first version, to be released as 0.1.0.

### Added

- MAYO of the round-3 submission for MAYO_1, MAYO_2, MAYO_3 and MAYO_5, with the linear term Λ
  and the MDS whipping schedules of round 3, byte compatible with the reference implementation:
  the 400 known answers of the package's KAT files (`tests/kat.rs`).
- The compact keys of the NIST API (`SecretKey`, `PublicKey`) and the expanded keys of the
  specification with their encodings (`ExpandedSecretKey`, `ExpandedPublicKey`), signing with
  the compact key as the reference's NIST API does and with the expanded one, which holds `L`,
  and `sign_with_randomness`, deterministic with a zero randomizer.
- The features `constant-time` (off by default) and `zeroize` (on by default), with
  side-channel-toolkit 0.1.1 for Arm's DIT, the wiping of secrets and the hooks of the check under
  Valgrind (`tests/ctgrind.rs`, the feature `ctgrind`).
