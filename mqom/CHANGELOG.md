# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.2] - 2026-12-09

### Changed

- The products of the PIOP run over the τ repetitions at once, lane by lane: on NEON by `PMULL`,
  sums kept unreduced and reduced once, elsewhere by shift and add on eight lanes in a word. A
  product of GF(2¹⁶) is three of GF(256).
- The products of the public equations by secret vectors run on arrays of a size known at compile
  time (the words of the τ lanes), and the grinding builds its blocks by copies of a known size.
- The buffers of the leaves (the seeds, their commitments and expansions, the shares) are wiped
  eight bytes at a time (`wipe::Scratch`) rather than byte by byte, a quarter of signing before.
- On the Apple M4, against 0.1.1 (two runs of each alternated per instance): key generation takes
  1.48 to 1.90 times less time, signing 1.33 to 1.74 times less, verification 1.26 to 1.67 times
  less. On an AMD EPYC (Zen 3): key generation 1.61 to 1.95 times less, signing 1.24 to 1.73,
  verification 1.15 to 1.56.
- side-channel-toolkit 0.1.8 at least, the latest release (was 0.1.1). Its stack wipe is always
  inlined into the function that calls it now, so the area it overwrites after key generation and
  signing starts right below that function's frame.

### Fixed

- On AArch64, the scalar products of the extension field (the batching by Γ, the folding of the
  shares, the public key) moved secret operands into vector registers with `FMOV` (general), which
  Arm's DIT does not cover: LLVM had vectorized the masks of the shift-and-add product. They are a
  carry-less product in assembly now, every instruction a data-independent-time one.

## [0.1.1] - 2026-12-08

### Changed

- The block cipher runs on the AES instructions where the processor has them: `AESE` and `AESMC`
  on AArch64 (data-independent-time instructions under DIT), AES-NI with SSSE3 on x86-64,
  detected at run time with the feature `std`. AES-128 keeps eight blocks in flight, Rijndael-256
  four, as two 128-bit halves with a fixed byte permutation before each round (the package's
  `rijndael_arm_aes.c`, `rijndael_aes_ni.c`). The bitsliced code serves elsewhere. The outputs
  are unchanged (the 1,800 known answers).
- The big tree of the one-tree variant derives a level at a time, each node under its own key
  with the key schedules of eight AES-128 or four Rijndael-256 keys run side by side, and on the
  bitsliced path up to four keys share a state, instead of one schedule and one state per node.
  The orthomorphism ψ works on halves of fixed size.
- On the Apple M4, against 0.1.0 (two runs of each alternated per instance): key generation takes
  1.8 to 3.2 times less time, signing 2.3 to 5.5 times less, verification 2.7 to 5.9 times less,
  the one-tree instances gaining most. The package's optimized build now takes 1.6 to 3.2 times
  less time than this version (7 to 12 times than 0.1.0).
- Key generation and signing overwrite 32 KiB of the stack below their frames (16 KiB before):
  signing with one tree reaches 14,527 bytes on AArch64, the key schedules of eight nodes being
  side by side.

### Added

- `--cfg quadric_mqom_backend="portable"` (in `RUSTFLAGS`) forces the bitsliced block cipher on
  every target: a configuration of the final build, not a feature that a dependency could turn
  on, for testing that path on processors that have the AES instructions. CI runs the tests, the
  known answers, clippy and the constant-time check under Valgrind with it on x86-64 and arm64
  Linux.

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
