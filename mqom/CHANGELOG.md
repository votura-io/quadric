# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.0] - 2026-12-07

First release.

### Added

- MQOM of the round-3 specification (version 3.0, August 31, 2026) for its 18 instances: the
  categories I, III and V, the trade-offs `shorter` (GF(2)), `short` and `fast` (GF(16)), and the
  correlated-tree (`ct`) and one-tree (`ot`) line commitments. Keys, signatures and their
  encodings are byte for byte those of the round-3 package: 1,800 known answers of the NIST
  generator (`tests/kat.rs`, digests of the package's KAT files, which `tools/kat/gen_kats.sh`
  checks against the package's code rebuilt from source).
- `keygen`, `keygen_from_randomness`, `SecretKey::sign`, `SecretKey::sign_with_randomness` and
  `PublicKey::verify`, the encodings of the keys and the signatures, and `Params` with the 18
  instances (`Params::ALL`, a slice to which a minor version may add). Key generation and signing
  take a `CryptoRng` of `rand_core` 0.10, re-exported as `quadric_mqom::rand_core`.
- A constant-time block cipher: AES-128 and Rijndael-256-256 bitsliced (the "ct64"
  representation of BearSSL, after the package's `rijndael_ct64_enc.h`), with the key schedule on
  public keys only. The products of the public equations by secret vectors select precomputed
  multiples by the public entries, and every other product of secrets is branch-free.
- The features `constant-time` (off by default: Arm's DIT and the comparison of secret keys
  without an early exit), `zeroize` (on by default) and `ctgrind` (the check of
  `tests/ctgrind.rs` under Valgrind), and `std` (on by default). Without `std` the crate is
  `no_std` with `alloc`.
- The minimum Rust version is 1.95.
