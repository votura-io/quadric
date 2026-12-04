# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.3] - 2026-12-05

### Added

- `CompressedSecretKey`, the secret key of the pkc-skc format (the 32-byte seed), which signs
  as the package's `ov_expand_and_sign`: it expands `O`, `P1` and `P2` and leaves `S` implicit, so
  that the matrix of each linear system is `vᵀP2 + (vᵀ(P1 + P1ᵀ))O` instead of `vᵀS`. Signatures
  are those of the expanded key (the 300 pkc-skc known answers, signed both ways). On the Apple
  M4 one signature from the seed takes 6.4 (uov-Ip, 62.4 µs, the README's table) to 14.7 (uov-V)
  times less time than `SecretKey::from_seed` followed by `SecretKey::sign`, and 1.08 times as
  long as the package's NEON build for uov-Ip. Its stack use, at most 3,616 bytes on x86-64,
  stays inside the 8 KiB wipe. `SecretKey::compressed` gives the compressed key of an expanded
  one.

### Changed

- `field::madd` builds the table of its scalar in registers on NEON and SSSE3, as the
  elimination of 0.1.2 does, instead of storing it and loading it back.
- The API of 0.1.2 is unchanged, and the outputs and the minimum Rust version (1.95) are those
  of 0.1.2.

## [0.1.2] - 2026-12-04

### Changed

- Signing solves its linear system with the Gaussian elimination of the package's NEON build
  instead of the reference's, on AArch64 and on x86-64 with SSSE3: rows padded to whole vectors
  of sixteen bytes, the pivot search under masks as before, and the multiples of the pivot row
  subtracted with the table of each multiplier built in registers (`PMUL` and `TBL` with NEON,
  masks and `PSHUFB` with SSSE3), then a back substitution sixteen rows at a time. Other targets
  keep the reference's elimination. A system has one solution when it is invertible, so the
  signatures are unchanged (the 900 known answers).
- The inverse in GF(256) takes the chain of the package's optimized builds, seven squarings and
  four products, with the squaring as a linear map of the bits, where it took eleven products.
- Signing with the expanded key of uov-Ip takes 1.6 times less time on the Apple M4 (1.9 times
  with `constant-time`), about as long as the package's NEON build (the README's table).
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.1.

## [0.1.1] - 2026-12-02

### Changed

- The documentation of Arm's DIT says what DIT covers. Arm requires data-independent timing of the
  data-independent-time instructions (DDI 0487 M.d, section B1.5.6), and every instruction that key
  generation, the expansion of a seed, signing and the comparison of secret keys apply to secrets
  is one, `TBL` included, as the assembly of the release build for aarch64-apple-darwin shows. The
  earlier wording, every instruction they use, was too broad: the build also uses `UDIV`, `FMOV`
  and branches, on public values only. The code, the API and the outputs are those of 0.1.0.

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
