# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.0] - 2026-12-01

First release.

### Added

- UOV of the round-3 specification (version 3.0) for uov-Ip, uov-III and uov-V, in the classic,
  pkc and pkc-skc key formats, byte compatible with the reference implementation: 900 known
  answers of the NIST generator (`tests/kat.rs`).
- `PublicKey::row`, `PublicKey::entry` and `PublicKey::eval` for proof systems that constrain the
  public map, `SecretKey::sign_with_salt`, and the field arithmetic (`field`).
- The features `constant-time` (off by default) and `zeroize` (on by default), with
  side-channel-toolkit 0.1.1 for Arm's DIT, the wiping of secrets and the hooks of the check under
  Valgrind (`tests/ctgrind.rs`, the feature `ctgrind`).
