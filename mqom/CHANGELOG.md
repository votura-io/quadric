# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.3] - 2026-12-10

### Added

- The feature `signature`: the traits of the `signature` crate 3.0, re-exported as
  `quadric_mqom::signature`. `Verifier` for `PublicKey`. `RandomizedSigner` for `SecretKey` and
  `KeyPair`, with the inherent `sign`'s two requests to the generator (the master seed, then the
  salt), so the same generator gives the same signature. `Keypair` for `KeyPair`.
  `SignatureEncoding` for `Signature`, whose representation is the signature's own encoding. There
  is no deterministic `Signer`: the specification draws the master seed and the salt at random
  (Algorithm 3) and defines no deterministic signing, and since the commitment does not depend on
  the message, two signatures from one master seed and salt would open between them every leaf of
  a repetition whose hidden leaves differ. A signature decodes from bytes alone (`TryFrom<&[u8]>`)
  when one instance has its length. A `ct` and an `ot` instance share four lengths (2,492, 2,932,
  3,316 and 6,556 bytes: L1-gf2-shorter, L1-gf16-short, L1-gf16-fast and L3-gf16-short), and
  `TryFrom` refuses those, naming both instances. They decode with their instance only
  (`Signature::from_bytes`).

### Changed

- On x86-64, detected at run time with the feature `std`, and turned off with
  `--cfg quadric_mqom_backend="portable"`:
  - SHAKE hashes the leaf commitments of four repetitions at once on AVX2 (Keccak-f\[1600\] on
    four states, one 64-bit lane each), as the package's `BLC_Hash_com1_batch`. Signing and
    verification write the whole input of each `com1[e]` and keep at most four of them.
  - The lane products of the PIOP run on AVX2, 32 lanes a register, by shift and add with
    `VPBLENDVB`.
  - With VAES and AVX2, for four blocks and more, AES-128 takes two blocks a 256-bit register and
    Rijndael-256 one, the permutation of its halves by `VPERM2I128`, `VPBLENDVB` and `VPSHUFB`, as
    the package's `rijndael_vaes.c`.
- The batching by Γ runs over the τ repetitions at once, lane by lane, on the same kernels (was a
  scalar product per entry).
- Key generation computes `Âx + b̂` by the base field: each column added under the mask of a bit
  of x (GF(2)), or multiplied by the lift of a coordinate through two tables of sixteen of its
  multiples looked up in registers (`TBL` on NEON, `VPSHUFB` on AVX2, GF(16)). ŷ comes from the
  lane products, eight terms a word. It expands the equations without `ξ⁵·e1`, which only signing
  and verification read.
- The expansion of the equations computes `ξ⁵·e1` in one pass over the plane, eight bytes at a
  time (was a product per entry), and the PRG runs into one buffer, its counter blocks written by
  stores of a size known at compile time.
- The grinding tries 32 AES or 16 Rijndael-256 nonces at a time on the AES instructions (one
  bitsliced state otherwise), and the last blocks of a call to the AES instructions go through
  together rather than one by one.
- The verifier derives each level of a correlated tree whole, the hidden leaf's ancestors left
  wrong and the sibling path put back (was node by node).
- The buffers of the leaves (the tree, the commitments, the expansion, the tapes) are allocated
  once per signature or verification (were per repetition), and the inputs of `com1` are reused.
- The constant-time check (`tests/ctgrind.rs`) names the x86-64 paths it ran: the AVX2 products
  and the four-way SHAKE run under Valgrind, VAES does not (Valgrind does not report it), so
  AES-NI is checked in its place.
- On the Apple M4 (load average 2.7 to 4.2), per instance the package's optimized build, 0.1.2,
  this version, this version, 0.1.2 and the package's build: key generation takes 1.70 to 5.75
  times less time than in 0.1.2 (the most for GF(2)), signing 1.11 to 1.38 times less,
  verification 1.08 to 1.25 times less. The package's build (`-O3 -march=armv8-a+crypto+sha3`,
  the flags of the specification's Table 13) takes 1.29 to 2.85 times less time for key
  generation, and signing takes 0.95 to 1.86 times its time (less for L3-gf16-short-ct and
  L5-gf2-shorter-ct), verification 1.02 to 1.96 times.
- On an AMD EPYC (Zen 3, a shared virtual machine, load average 105 to 145), per instance the
  package's AVX2 build, 0.1.2, this version, this version, 0.1.2 and the package's build: key
  generation takes 1.65 to 2.73 times less time than in 0.1.2, signing 1.33 to 1.84 times less,
  verification 1.37 to 1.83 times less. The package's build (gcc 13.3, `-O3 -maes -mvaes -mavx2`,
  the flags of the specification's Table 10) takes 2.1 to 4.2 times less time for key generation,
  and signing takes 0.85 to 1.71 times its time (less for L1-gf2-shorter-ct and L5-gf16-fast),
  verification 0.91 to 1.76 times. Against 0.1.2 the package's build had taken 3.6 to 9.1, 1.36
  to 3.06 and 1.51 to 2.68 times less time.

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
