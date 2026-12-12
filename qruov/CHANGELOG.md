# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.1.4] - 2026-12-12

### Changed

- Signing with ℓ = 3 on x86-64 with AVX2 forms its linear system as the package's AVX2 code does:
  the products `yᵀ·P1`, `(yᵀ·P1)·S'` and `yᵀ·P2` as products of a row of ring elements, held as its
  coefficient planes, by matrices laid out four rows at a time (the layout of `VPDPBUSD`, each
  column's four bytes together), eight columns a register and the nine products of the schoolbook by
  `VPMADDUBSW` and `VPMADDWD` with no horizontal sum. The three coefficient planes of P1 are laid
  out at once from its upper triangle as the expansion gives it, read in place, by blocks of 4 × 4
  ring elements (each row of a block regrouped by coefficient, then a transpose of 4 × 4 words, as
  the package's `deint3_transpose`), each block written to its own place and to its mirror's, and P2
  and S' the same way. The entries of L come from the products by byte operations on each plane. The
  vinegar variables and S' are secret, P1 and P2 public: addresses and branches depend on the
  dimensions only.
- Key generation with ℓ = 3 on AVX2 lays P1 out first, its three coefficient planes as above, and
  evaluates the layout, where it evaluated the triangle and laid out each of the five evaluations,
  then multiplies S'ᵀ by each evaluated plane by tiles of four rows and 16 columns (eight
  accumulators). With ℓ = 10 it lays out each plane's evaluated triangle as before.
- The transform of ℓ = 3 on AVX2 (q = 31 and 127, the points 0, ±1, 2 and ∞): the evaluation by byte
  additions, each sum reduced by `VPMINUB`, as the package's `evaluate_specialized_L3`, the two rows
  of the interpolation that are halves of sums ((y1 − y2)/2 + y4 and (y1 + y2)/2 − y0, the halving
  by `VPAVGB`) by byte operations and its first row in 16-bit lanes, and the reevaluation as the
  interpolation followed by that evaluation, the values held in registers. The tests check the rows
  of the tables this relies on.
- The last product of key generation, in each plane the upper triangle of
  `[S'ᵀ | P2ᵀ − A]·[P2ᵀ | S'ᵀ]ᵀ`, takes rows of 2V elements padded once to a multiple of 16 rather
  than each half padded, assembled 32 bytes at a time on AVX2, and the transposes of P2 into planes
  find their rows once a band of 16.
- The rejection sampling of P1 and P2 on AVX2 packs the accepted bytes of the tail first, then gives
  each block of 32 bytes of the head its replacements by one shuffle: the rank of each rejected byte
  by a prefix sum of the flags in its 128-bit lane, `PSHUFB` of the next packed bytes, `VPBLENDVB`,
  with no branch on the bytes but where the tail runs out. For q = 127, where a 128-bit lane holds
  two bytes to reject or more in 0.65 % of the lanes, a lane with one takes the next replacement
  broadcast, with no rank to compute, two blocks a step, and only a block with a lane of two or more
  takes the prefix sums: a branch on public bytes that goes the same way for some 99 % of the
  blocks. A branch on the blocks with no byte to reject, 78 % of them, cost more in mispredictions
  than it saved. It uses `POPCNT` (detected with AVX2), whose absence had made the counts of the
  masks a dozen instructions each in 0.1.3's sampler for q = 7.
- The constant-time rejection sampling (S', the vinegar and free variables, the hashes of the
  salts) takes the rounds of its compactions and its expansion eight elements at a time on AVX2.
- The buffers of secret values are side-channel-toolkit's `wipe::SecretVec` in place of
  `wipe::Secret<Vec<_>>`: wiped eight bytes per volatile write rather than one, the allocation a
  vector moves out of when it grows wiped too.
- A test holds the 32 KiB of stack that key generation and signing overwrite to a measured depth
  (side-channel-toolkit's `stack_depth` over key generation, signing, the expansion of the secret
  key and signing with it, for every instance, in a release build without `zeroize`): at most 13,672
  bytes on x86-64 with AVX2 (key generation of qruov1q127l10v540m60aes, whose transform holds a
  table of 8.8 KB) and 5,056 on AArch64.
- The public key and the signature are packed eight elements at a time into a word, on every
  target, and key generation copies the halves of S'ᵀ of its products once rather than for every
  equation.
- On AArch64 the transform of key generation takes 32 elements a pass with four accumulators, where
  it took 16 with two: the multiply-adds into one accumulator (`UMLAL`) wait on each other, so that
  with two the loop ran at their latency, and its speed depended on where the linker placed it
  (key generation with ℓ = 10 on the Apple M4 by some 4 %).
- Verification looks for the value q in the unpacked P3 and s by one pass that the compiler
  vectorizes (`PCMPEQB` and `POR` on x86-64, `CMEQ` and `ORR` on AArch64), where `contains` went
  through `memchr`, a word at a time.
- On an AMD EPYC Milan (shared, load average 145 to 147), against 0.1.3 interleaved in one
  program, for the ten instances of category 1 and 3q127L3 and 5q127L3 with AES: key generation
  takes 1.24 to 1.71 times less time, signing with AES 1.09 to 2.29 times less, verification with
  AES 1.15 to 1.75 times less but 1.03 times as long for 1q127L3, and the SHAKE instances, whose
  times move by up to 30 % with the placement of the code, sign 1.22 to 1.46 times faster but in
  1.08 times the time for 1q31L10, and verify in 0.89 to 1.01 times the time. Against the
  package's AVX2 build the SHAKE instances take 0.40 to 0.91 times its time, and with AES this
  crate takes 0.71 to 0.99 times its time but for key generation of 1q127L3 (0.96 to 1.02, within
  the spread of the package's two runs) and its verification (1.04 to 1.14). On the Apple M4 key
  generation takes 0.87 to 0.94 times the time of 0.1.3, signing and verification 0.95 to 1.01
  (signing of 1q31L3 with AES 1.08 by the median of a disturbed run, 0.95 in two runs again).

### Fixed

- Two buffers of secret bytes were not wiped. The constant-time sampler collected its replacements
  short and then grew the vector, which gave its first allocation back to the allocator as it was,
  replacements included (only the last was wiped). And on AVX2 the coefficient planes of the vinegar
  variables in signing with an expanded key were a plain vector. Both are `SecretVec`s now.

## [0.1.3] - 2026-12-11

### Added

- Expanded keys (Appendix C of the specification): `SecretKey::expand` gives an `ExpandedSecretKey`
  (`seed_sk`, `seed_pk`, S', and P1 and `F2 = −P1·S' + P2` of every equation), which signs as its
  `SecretKey` does with the same randomness, the same signatures, without expanding the matrices or
  multiplying by P1. `PublicKey::expand` gives an `ExpandedPublicKey` (`seed_pk`, and P3, P1 and P2
  of every equation), which verifies as its `PublicKey` does without expanding P1 and P2 or
  unpacking P3. A coefficient takes a byte: `Params::expanded_sk_bytes` and
  `Params::expanded_pk_bytes` give the sizes, those of Table 19 for q = 127 (377,724 and 402,586
  bytes for `QRUOV1_Q127_L3_*`), and every instance expands. The specification gives no order of the
  bytes: the encodings are the crate's, documented on the types, and decoding checks the lengths and
  that every coefficient is below q, not the matrices against the seeds. `to_bytes`, `from_bytes`,
  `ExpandedPublicKey::public_key`, `ExpandedSecretKey::secret_key`, and with the feature
  `signature`, `RandomizedSigner` and `Verifier`.
- `Error::InvalidEncoding`, for a coefficient of an expanded key of at least q and for
  `PublicKey::expand` of a key whose P3 holds the value q or a set padding bit (such a key verifies
  no signature). `Error` is `#[non_exhaustive]`.

### Changed

- The SHAKE instances expand the streams of P1 and P2 several at a time: four on x86-64 with AVX2,
  two on AArch64 with the SHA-3 instructions (`EOR3`, `RAX1`, `XAR`, `BCAX`), as Keccak-f[1600] on
  the lanes of vector registers. The streams are public.
- Key generation evaluates the upper triangle of P1 rather than the whole symmetric matrix (half the
  elements), lays out the planes by transposes of 16 × 16 bytes (SSE2, NEON), and computes each
  plane of P3 as one product on the upper triangle, row i of `[S'ᵀ | P2ᵀ − A]` by row j of
  `[P2ᵀ | S'ᵀ]`, in place of `S'ᵀ·P2`, `A·S'` and their sum (a third fewer products). On AVX2 the
  transform multiplies pairs of planes interleaved byte by byte (`VPMADDUBSW`), every row of a block
  of 32 elements at once, and the products of P1 by rows sum in 16-bit lanes for q = 31 and 7.
- Signing solves at once when L has rank m: the first salt is hashed first, `[L | t − u]` is brought
  to echelon form (m + 1 columns rather than 2m, each row operation from the column of the pivot on)
  and solved by back substitution. The rank is public (Appendix A). Below m signing takes the
  elimination of `[L | I]` and the salts as before. Both eliminations share one code, with AVX2 row
  operations. For ℓ = 3 the rows of P1 and P2ᵀ are laid out by transposes of bytes rather than
  element by element.
- Rejection sampling of public bytes for q = 7 on AVX2 packs the accepted bytes of the tail first
  and fills the rejected bytes of the head eight at a time by shuffles. The constant-time sampler of
  secret bytes alternates its rounds between two buffers rather than copying back after each.
- Verification on x86-64 unpacks the signature and P3 by `PDEP` (BMI2, detected at run time with the
  feature `std`), and computes the products of the pairs of elements of the signature 16 at a time
  on AVX2, as does signing with an expanded key for its vinegar variables.
- Key generation and signing overwrite 32 KiB of the stack below their frames rather than 16 KiB,
  with the feature `zeroize`: on x86-64 with AVX2 the transform holds a table of 8.8 KB, and key
  generation reaches 14,351 bytes of stack there (4,551 on AArch64).
- The constant-time check under Valgrind (`tests/ctgrind.rs`) also runs the expansion of the secret
  key, signing with it and the comparison of expanded keys.
- The same keys and signatures, byte for byte.
- Against 0.1.2 on the Apple M4, all 30 instances, two runs of each version alternated per instance
  with the package's optimized build: key generation takes 1.29 to 1.58 times less time, signing
  with ℓ = 3 1.40 to 1.88 times less, and the SHAKE instances sign with ℓ = 10 in 1.43 to 1.53 times
  less time and verify in 1.64 to 1.90 times less. With AES, signing with ℓ = 10 and verification
  take 0.96 to 1.04 times the time of 0.1.2. The package's build takes 2.39 to 7.55, 1.74 to 18.9
  and 2.33 to 4.03 times as long as this version. On an AMD EPYC (Zen 3, shared, load average 120 to
  122), all 30 instances, the two versions run alternately in one program: key generation takes 1.49
  to 2.87 times less time, signing 1.18 to 2.66 times less, verification 1.10 to 2.99 times less.
  Against the package's AVX2 build there (its medians of 11 runs against the medians of this crate),
  the SHAKE instances take 0.43 to 0.99 times its time, but 1.06 and 1.19 for key generation of
  5q127L3 and 1q31L3. With AES the package's build is still faster for key generation (1.06 to 1.69
  times), for signing with ℓ = 3 (1.74 to 2.02) and for verification with q = 31 and 7 (1.44 to
  1.66).

## [0.1.2] - 2026-12-10

### Added

- The feature `signature`: the traits of the `signature` crate 3.0, re-exported as
  `quadric_qruov::signature`. `RandomizedSigner` for `SecretKey` and `KeyPair`, with the three
  requests of 32 bytes of the inherent `sign`, so the same generator gives the same signature,
  `Keypair` for `KeyPair`, `Verifier` for `PublicKey` and `SignatureEncoding` for `Signature`. No
  deterministic `Signer`: the specification defines no deterministic signing and asks for random
  or pseudorandom values in signing (section 4.9). The AES and SHAKE instances of a category, q
  and ℓ have the same signatures and every other pair of instances differs in length, so a
  signature decoded from bytes alone takes the AES instance of its length, and the trait's
  `verify` checks a signature under the instance of the public key when the length is that
  instance's. The inherent `verify` still refuses a signature of another instance.
- AVX2 on x86-64, detected at run time with the feature `std`: the dot products (`VPMADDUBSW`,
  `VPMADDWD`), the products of the planes of key generation, the transform, and the sampling of
  public bytes.
- `UDOT` on AArch64 processors with the dot-product instructions (detected at run time on Linux,
  in the target on macOS): the dot products and the products of the planes. It is a
  data-independent-time instruction (DDI 0487 M.d, C7.2.415 and C7.2.416), written as assembly
  since its intrinsics are not stable in Rust 1.95.

### Changed

- Key generation multiplies the planes by tiles of four rows by four, their sums reduced modulo q
  in the vector registers, evaluates the pairs of opposite points ±x of q = 31 and 127 at once
  (the sums over the even and over the odd coefficients, then their sum and their difference,
  half the products), and on AVX2 multiplies the symmetric P1 by rows, its plane laid out once by
  groups of four rows and the sums landing in the lanes of their columns. The planes are reduced
  below q before every product. The same keys, byte for byte.
- Verification unpacks the signature and the public key eight elements a word, multiplies the
  elements of the signature in the ring with loops of a known length, and finds the rejected
  bytes of the public matrices by vector compares (NEON, AVX2).
- `--cfg quadric_qruov_backend="portable"` also forces the portable products: on AArch64 the NEON
  products without `UDOT`, on x86-64 no AVX2.
- On AArch64 with NEON the portable products are no longer compiled in, not even behind the
  detection of the processor, so that no function there holds their vectorized sums, which LLVM
  moves out of the vector registers with `FMOV` (general).
- Against 0.1.1 on the Apple M4, all 30 instances, two runs of each version alternated per
  instance with the package's optimized build (load average 1.7 to 3.7): key generation takes 1.12
  to 1.50 times less time, signing 1.07 to 1.55 times less, verification 1.03 to 2.10 times less,
  and the package's build takes 1.73 to 5.80, 1.12 to 18.7 and 1.31 to 4.09 times as long as this
  version. On an AMD EPYC (Zen 3, shared, load average 139 to 145), six instances, the two
  versions run alternately in one program: key generation takes 2.10 to 3.05 times less time,
  signing 1.13 to 2.56 times less, verification 1.15 to 2.61 times less. The package's AVX2 build
  is still faster there (its medians of 11 runs against the medians of this crate): 1.8 to 3.3
  times at key generation, 1.4 to 3.3 at signing and 1.1 to 2.5 at verification (3.3 to 8.3, 1.8
  to 5.3 and 1.3 to 3.7 against 0.1.1).

## [0.1.1] - 2026-12-09

### Changed

- Key generation computes P3 by the evaluation and interpolation transform (EMI) of the package's
  optimized code: the products of matrices over the ring become LL products of matrices over F_q
  (5 planes for ℓ = 3, 19 for q = 31 and 127 with ℓ = 10, 23 for q = 7), their rows padded to 16
  bytes, the reductions lazy where a product comes next. The transform runs on NEON on AArch64 and
  in portable code elsewhere. The same keys, byte for byte.
- Rejection sampling of the public matrices and of the hash of verification goes by blocks of 64
  bytes: the rejected bytes found eight at a time, as the bits of a mask, and each replaced by the
  next accepted byte of the tail, which is read only as far as needed. For P1 and P2 it takes 2.4
  to 6.5 times less time than in 0.1.0 on the Apple M4 and 2.5 to 3.0 times less on an AMD EPYC
  (Zen 3). In 0.1.0 it took about four fifths of the evaluation of verification for q = 7 with AES.
- The dot products of NEON keep the low and the high halves of each step in accumulators of their
  own, which halves the chain of dependent additions.
- The sums of the products of key generation and of the linear system of signing end with
  side-channel-toolkit's constant-time selection (`ct::Mask`), as the reductions of 0.1.0's last
  fix did.
- On the Apple M4, against 0.1.0 (two runs of each alternated per instance, both builds run from
  one directory): key generation takes 1.08 to 3.60 times less time (q = 7 the most), signing
  1.08 to 1.74 times less, verification 1.12 to 2.51 times less. On an AMD EPYC (Zen 3), where the
  transform runs as portable code: key generation takes 1.02 to 2.25 times less time, except for
  the smallest instance (1q127L3), 3 to 6 % more, signing 1.02 to 1.28 times less, verification
  1.05 to 2.21 times less (three pairs that the load disturbed measured again, six runs of each).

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
