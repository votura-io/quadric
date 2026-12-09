# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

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
