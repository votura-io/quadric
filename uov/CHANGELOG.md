# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.4] - 2026-12-06

### Changed

- The expansion of `P1 ‖ P2` runs on the AES instructions directly where the processor has them
  (`AESE` and `AESMC` of AArch64, AES-NI), with the counter blocks formed in registers and eight
  blocks in flight, as in quadric-mayo, instead of through the `aes` crate, which stays for other
  processors. The stream is read in pieces of any length from any offset and written in place:
  into the rows of `PublicKey` (`CompressedPublicKey::expand`), and into `P1` and `P2` without the
  zeroed buffer and the split of 0.1.3. On the Apple M4 the expansion of the public key takes 1.73
  (uov-Ip, 15.0 µs, the README's table) to 1.92 (uov-V) times less time, and signing from the seed
  1.11 to 1.24 times less, as long as in the package's NEON build for uov-Ip.
- `CompressedPublicKey::verify` expands the rows of `P1 ‖ P2` one at a time into a buffer of one
  row and adds each to the public map, instead of expanding the whole key first: 1.54 (uov-Ip,
  22.8 µs, 1.23 times less than the NEON build) to 1.70 times less time on the M4. A verifier of
  many signatures still expands once and keeps the `PublicKey`.
- On x86-64 Linux (AMD EPYC Milan, a shared machine at a load average of 77 to 92) the expansion
  of the public key takes 1.56 (uov-Ip) and 1.74 (uov-III) times less time, and 14 times less for
  uov-V, whose expansion in 0.1.3 took about 1,700 page faults a call (fresh memory each time)
  against almost none now. Verification with the compressed key takes 1.39 to 10.6 times less,
  signing from the seed 1.09 to 1.18.
- Key generation, the expansion of a secret key, signing with the expanded key and verification
  with it are unchanged, within the spread of the runs. The stack peaks measured 2,528 bytes on
  AArch64 and 2,464 on x86-64 (0.1.3: 2,400 and 3,616), inside the 8 KiB wipe.
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.3.

### Fixed

- `docs/katex-header.html` named the alias that builds the docs locally `cargo docs`: it is
  `cargo docs-uov`.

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
