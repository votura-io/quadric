# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.2.3] - 2026-12-11

### Added

- `--cfg quadric_mayo_backend="neon"`: the NEON products with two `EOR` where the processor has
  `EOR3` too (below), for the tests of that path and for comparisons.

### Changed

- On AArch64 targets whose target features lack the SHA-3 instructions (Linux on arm64, for one),
  the NEON products detect FEAT_SHA3 at run time with the feature `std` and add their table lookups
  three at a time with `EOR3` where the processor has it, as builds for `aarch64-apple-darwin`
  always did. Each product has two entry points, with two `EOR` and with `EOR3`, both compiled for
  NEON alone (the `EOR3` in inline assembly where the target lacks the feature, since the intrinsic
  would not inline into code without it), and its wrapper picks one. `EOR3` is a
  data-independent-time instruction (DDI 0487 M.d, C7.2.42). `--cfg quadric_mayo_backend="neon"`
  keeps two `EOR`. On GitHub's Neoverse-N2 runners a build of 0.2.2 with `-C target-feature=+sha3`
  verified 1.05 to 1.34 times faster than its default build, signed 1.02 to 1.17 times and expanded
  secret keys up to 1.31 times: what the detection brings to such processors.
- On x86-64 with AVX2, the expanded keys of MAYO_3 and MAYO_5, whose m-vectors are not whole limbs,
  keep `P1` (and the public key `P2`) as AES-128-CTR gives them, and the products read the m-vectors
  in place (MAYO-C's `PINV`): the expansion of a public key is the stream alone, and key generation,
  the expansion of a secret key and signing with a compact key no longer unpack `P1`. The bytes read
  past an m-vector land in padding nibbles of the products, which the right-hand side and the linear
  system of signing clear and the encodings drop, and the expanded secret key zeroes the padding of
  `L`, so that it equals its decoding. Other targets and processors keep whole limbs, and every
  output is the same.
- On AVX2 each part of a row of a product is walked by a loop of its own, with no test of which part
  an entry is in (two entries a turn where a row keeps at most ten accumulators), and the code of
  each product is one function without a call in its loops, so that the accumulators stay in
  registers.
- On AVX2 the tables of the signature in verification, public, come from a table of the field's
  products (as MAYO-C's `mayo_S1_multabs`), and VAES keeps eight registers of two blocks in flight.
- `compute_rhs` reduces by `f(z)` with four masked words a step instead of four products.
- Decoding nibbles (the signature, `t`, `O`, the vinegar values) handles a byte at a time, which
  vectorizes.
- The deepest stack use is 5,240 bytes on x86-64 with AVX2 (4,776 for 0.2.2) and 4,336 on AArch64
  (4,272), for signing with a compact key, both under the 8 KiB that the stack wipe covers.
- On an AMD EPYC (Zen 3, with VAES), against 0.2.2 (the conditions of the README's x86-64 table):
  the expansion of a public key takes 1.05 to 1.70 times less time (MAYO_3 and MAYO_5 1.70 and
  1.54), key generation 1.03 to 1.40, the expansion of a secret key 1.04 to 1.38, signing with a
  compact key 1.08 to 1.16, verification with a compact key 1.09 to 1.25 and with an expanded key
  1.07 to 1.24, signing with an expanded key 1.00 to 1.06. Against the round-3 package's AVX2 build
  this crate now takes 0.80 to 1.10 times its time for key generation, 0.95 to 1.12 for signing and
  0.88 to 1.18 for verification through the NIST API, 0.87 to 1.21 for the expansion of a secret
  key, 1.00 to 1.09 for that of a public key (1.74 to 1.76 for MAYO_3 and MAYO_5 in 0.2.2), 0.93 to
  1.23 to sign and 0.81 to 1.08 to verify with expanded keys: ahead in 15 of the 28 cells, MAYO_2
  behind in all seven of its own.
- On the Apple M4, whose builds had `EOR3` already, every operation takes 0.97 to 1.02 times the
  time of 0.2.2 (the conditions of the README's tables, two runs of each version alternated).
  Against the round-3 package's NEON build, key generation, the expansion of a secret key and
  signing take 11 to 33 % less time, verification 1.72 to 2.73 times less and the expansion of a
  public key 35 to 48 % less, and against its reference build 7.2 to 16.3, 3.5 to 9.6 and 1.91 to
  4.02 times less.
- The README's x86-64 conditions say what glibc's defaults cost in the crate's benchmark: key
  generation of MAYO_1, the first function that it runs, 1.81 times, the other cells within 2.4 %.

## [0.2.2] - 2026-12-10

### Changed

- On x86-64 processors with VAES and AVX2, detected at run time with the feature `std`,
  AES-128-CTR encrypts two blocks a 256-bit register, eight blocks in flight (after MAYO-C's
  `aes_ctr_vaes_bulk`): the expansion of `P1` and `P2` from the public seed, which key generation,
  the expansion of either key, signing with a compact key and verification with a compact key all
  do, and the expansion of Λ. AES-NI stays for processors without VAES, and
  `--cfg quadric_mayo_backend="aesni"` keeps it where VAES is there too. Every input and output of
  AES-128-CTR is public (section 2.1.3 of the specification: the public seed, and a hash of the
  message's digest and the salt), so this needs no care for constant time. Valgrind's processor
  reports no VAES, so the constant-time check under Memcheck runs AES-NI.
- On AES-NI and VAES the last blocks of a piece of the stream are encrypted as one whole group in
  flight rather than one block after another.
- Unpacking m-vectors into limbs (`P1` and `P2` of MAYO_3 and MAYO_5, whose m-vectors are not
  whole limbs, and `P3` and Λ of every set) copies each once, in place, rather than through a
  buffer.
- On AVX2 the echelon form of signing keeps each row aligned to the end of its registers, as
  MAYO-C does, and works on the registers from the pivot column's on only: the registers before it
  are zero in every row that the elimination changes. Which registers take part depends on the
  column alone, which is public. The same matrices, byte for byte.
- The deepest stack use on x86-64 with AVX2 is 4,776 bytes, for signing with a compact key (5,256
  for 0.2.1 with the same probe, built without the feature `zeroize`, whose wipe the probe would
  see). On AArch64 it is 4,272 bytes, the NEON path unchanged.
- On an AMD EPYC (Zen 3, with VAES), against 0.2.1 (the conditions of the README's x86-64 table):
  the expansion of a public key takes 1.45 to 1.73 times less time, key generation 1.17 to 1.28,
  the expansion of a secret key 1.12 to 1.18, signing with a compact key 1.08 to 1.14, verification
  with a compact key 1.16 to 1.28 and signing with an expanded key 1.02 to 1.05. Verification with
  an expanded key is unchanged (0.99 to 1.01). On the Apple M4 the expansion of MAYO_3 and MAYO_5
  is within 1 % of 0.2.1.
- The README's x86-64 table has the round-3 package's AVX2 build too, the faster there in most
  operations (this crate takes 0.96 to 1.32 times its time through the NIST API), and its
  conditions now name glibc's thresholds for `mmap` and for trimming the heap, raised for the
  measurements. The table of 0.2.1 (2026-12-03) ran with glibc's defaults, under which the large
  buffers of key generation and of the expansions sometimes went back to the system between calls:
  its key generation of MAYO_1, 62.7 µs, was 40.2 µs for 0.2.1 with the thresholds raised.

## [0.2.1] - 2026-12-09

### Added

- The feature `signature`, off by default: the traits of the `signature` crate 3.0, re-exported
  as `quadric_mayo::signature`. `Verifier` for `PublicKey` and `ExpandedPublicKey`.
  `RandomizedSigner` for `SecretKey`, `ExpandedSecretKey` and `KeyPair`, with the inherent
  `sign`'s one request to the generator, made through `TryCryptoRng`, so that a failure of the
  generator is an error. The inherent `sign` is unchanged. `Signer` for the same three,
  deterministic with the randomizer all zeros, which the specification allows. `Keypair` for
  `KeyPair`. `SignatureEncoding` for `Signature`, with `TryFrom<&[u8]>`, which takes the
  parameter set of the signature's length, and `From<Signature> for Vec<u8>`.

### Changed

- side-channel-toolkit 0.1.8 at least, the latest release (was 0.1.1). Its stack wipe is always
  inlined into the function that calls it now, so the area it overwrites after key generation and
  signing starts right below that function's frame.

## [0.2.0] - 2026-12-07

### Changed (breaking)

- `Error` is `#[non_exhaustive]`, so that a later minor version can add an error. A `match` on it
  outside the crate needs a wildcard arm: `Err(_) => …` or `e => …` after the named variants.
- `Params::ALL` is a slice, `&'static [Params]`, instead of `[Params; 4]`, so that a minor
  version can add a parameter set. `for p in Params::ALL` now yields `&Params`.
  `SK_SEED_BYTES_MAX` may grow with a new set.
- The crate is `no_std` with `alloc`. The standard library comes with the new feature `std`, on by
  default, which detects AVX2 and AES-NI on x86-64, the AES instructions on AArch64 and DIT at run
  time, as before. A build with `default-features = false` now has no `std` and uses only what the
  target enables at compile time: add `features = ["std"]` (or `-C target-feature=+avx2,+aes`) to
  keep the detection. `Error` implements `core::error::Error`, the trait that `std::error::Error`
  names.
- Key generation and signing take a `CryptoRng` of `rand_core` 0.10, the version of `rand` 0.10
  and of the `signature` crate 3.0, instead of `RngCore + CryptoRng` of `rand_core` 0.6 (`rand`
  0.8). The crate re-exports it as `quadric_mayo::rand_core`. `rand::rng()` fits as it is. The
  operating system's generator is fallible in `rand_core` 0.10 (`rand::rngs::SysRng`,
  `getrandom::SysRng`) and goes in wrapped: `UnwrapErr(SysRng)` panics if it fails, as `OsRng` of
  `rand_core` 0.6 did. Each function still makes one request of the same length, so the same
  random bytes give the same keys and signatures.

### Added

- `Backend` and `Backend::selected`, which tell which code multiplies on the running processor
  (`Neon`, `Avx2`, `Portable`), with `Backend::name` and `Display`. `tests/ctgrind.rs` prints it.
- `--cfg quadric_mayo_backend="portable"` (in `RUSTFLAGS`) forces the portable products and the
  `aes` crate on every target. It is a configuration of the final build, as the `aes` crate's
  `--cfg aes_backend="soft"`, not a Cargo feature, so that no dependency can turn it on for every
  user. CI runs the tests, the known answers, clippy and the constant-time check under Valgrind
  with it on x86-64 and arm64 Linux.
- `KeyPair` implements `Clone` and `Debug` (the secret key's `Debug` shows only its parameter set).
- Builds for `no_std` targets, which CI checks for `aarch64-unknown-none` (with NEON),
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`. The x86-64 vector code now requires SSE2, which
  every x86-64 target but the soft-float ones has.
- The README states the policy on the minimum Rust version, still 1.95: a new minimum comes only
  in a minor release and only to a compiler stable for at least six months.

### Fixed

- The stack figures of 0.1.5 said that signing used at most 3,792 bytes on AArch64 macOS. Probed
  eight times, each in a new thread, the code of 0.1.5 and of this version reach 4,208 bytes
  (MAYO_1, signing with a compact key): on macOS the depth changes from run to run by up to 520
  bytes (less after a first call in the same thread), and the earlier figure missed the deeper
  runs. The 8 KiB wipe is about twice that. x86-64 is unchanged at 5,208 bytes.

## [0.1.5] - 2026-12-06

### Changed

- The NEON products of m-vectors by scalars take two entries at a time, and each sum adds both
  table lookups with one `EOR3` of the SHA-3 instructions, where the target has them, as
  `aarch64-apple-darwin` does (FEAT_SHA3, a data-independent-time instruction under DIT). Other
  AArch64 targets add them with two `EOR`. A row that keeps all its sums in registers takes its
  entries one at a time where two would not fit (MAYO_1's products with `O`), since the spill cost
  its key generation 9 %.
- Verification of MAYO_1, MAYO_3 and MAYO_5, whose m-vectors have an odd number of limbs, takes the
  last limb of two rows in one register, where the last load of an m-vector repeated eight bytes of
  the one before.
- On the Apple M4 against 0.1.4 (the README's method), verification with an expanded key takes 1.21
  (MAYO_2) to 1.35 (MAYO_1) times less time and with a compact key 1.11 to 1.24 times less,
  signing 1.06 to 1.15 times less, key generation and the expansion of a secret key 1.12 to 1.18
  times less for MAYO_2, MAYO_3 and MAYO_5 and as before for MAYO_1. The expansion of the public key
  is unchanged. Against the crates of round 2 on crates.io, MAYO-C's NEON build through
  `sriracha-mayo` 0.0.4 and `oqs` 0.11.0, verification with a compact key now takes 1.06 to 1.57
  times less time in every set, and with an expanded key 1.22 to 1.29 times less than
  `sriracha-mayo` for MAYO_1, MAYO_3 and MAYO_5. Its MAYO_2 still takes 0.72 times our time there:
  round 3's MAYO_2 (`k = 5`, `n = 86`) needs about 1.7 times the table lookups of round 2's.
- x86-64 is unchanged: AVX2 has no XOR of three registers.
- The deepest stack use on AArch64 is 3,792 bytes (MAYO_5, signing with a compact key), against
  4,160 for the code of 0.1.4 measured the same day (its documentation said 3,840), and unchanged on
  x86-64 (5,208 bytes).
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.4.

### Fixed

- The README said that key generation, the expansion of a secret key and signing overwrite 16 KiB
  of stack, using at most 3,984 bytes: the wipe is 8 KiB since 0.1.2 (`STACK_WIPE`), and the
  figures are those above.

## [0.1.4] - 2026-12-05

### Changed

- The back substitution of signing on NEON and AVX2, after MAYO-C's `EF_backsub`: the coefficient
  columns of the echelon form transposed once (16 × 16 bytes at a time, `ZIP1`/`ZIP2` or the
  unpacks of SSE2), so that each candidate column updates the rows above sixteen at a time with a
  table lookup, where the portable code gathers the column eight bytes at a time.
- `compute_a` spreads the nibbles of `A` into bytes eight at a time with shifts and masks.
- On x86-64 with AVX2, the sums of shifted m-vectors that make the linear system of signing take
  four columns at a time, after MAYO-C's AVX2 `m_compute_A_acc` (a 4 × 4 transpose of words in
  registers). Two columns at a time with NEON measured no faster on the Apple M4 and is not used.
- The deepest stack use is 3,840 bytes on AArch64 (4,048 in 0.1.3) and unchanged on x86-64 (5,208
  bytes), with the shifted sums of `compute_a` kept out of line: inlined, they grew the frame of
  `compute_a` by 560 bytes.
- Signing takes less time, key generation and verification as before. On the Apple M4 against
  0.1.3 (the README's method), signing with an expanded key takes 1.03 to 1.16 times less time and
  with a compact key 1.02 to 1.06 times less. On the x86-64 machine with AVX2, in alternated runs
  against 0.1.3, signing with an expanded key takes 1.14 to 1.24 times less time and with a compact
  key 1.06 to 1.14 times less without the AVX2 shifted sums, which take off a further 1 to 3 %.
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.3.

## [0.1.3] - 2026-12-04

### Added

- An AVX2 backend on x86-64, detected at run time, after MAYO-C's AVX2 build: the products of
  m-vectors by scalars of key generation, the expansion of a secret key, signing and verification,
  `y − A r` and the echelon form use `VPSHUFB` table lookups in vector registers, with the tables
  of the NEON backend, built with `PSHUFB` on constant tables without loads at addresses that
  depend on a secret. Processors without AVX2 keep the portable code. The outputs are unchanged
  (the 400 known answers), and each kernel is tested against the portable one. On an AMD EPYC (Zen
  3), with AES-NI, every operation takes 2.5 to 4.6 times less time than in the portable code, and
  key generation, signing and verification take less time than in liboqs's MAYO-C with AVX2 but for
  the verification of MAYO_2 (the README's x86-64 table).
- AES-128-CTR on AES-NI where the processor has it, as on the AES instructions of AArch64: the
  counter blocks formed in registers and eight blocks encrypted together. Elsewhere the `aes`
  crate serves.

### Changed

- The portable products of signing take `k` and `o` as constants and the masks of `V` in the
  order of `Vᵀ`, as those of verification and key generation did already. They serve processors
  without AVX2 and targets without a vector backend: on x86-64 with AVX2 switched off, signing
  took 1.00 to 1.11 times less time.
- The 8 KiB stack wipe covers about 1.6 times the deepest use, 5,208 bytes on x86-64 with AVX2
  (signing with a compact key of MAYO_2) and 5,192 without, up from 4,752 in 0.1.2.
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.2.

## [0.1.2] - 2026-12-03

### Changed

- MAYO_1 and MAYO_2, whose m-vectors are their limbs without padding, take `P1` and `P2` from the
  AES-128-CTR stream in place, without the copy of the unpacking. On the Apple M4 against 0.1.1
  (the README's method, the median of three runs), the expansion of the public key of MAYO_1 and
  MAYO_2 takes 1.13 to 1.17 times less time, their key generation 1.05 to 1.08 times less and
  their compact verification 1.05 times less. MAYO_3 and MAYO_5 change by 0 to 5 %.
- Key generation, the expansion of a secret key and signing overwrite 8 KiB of stack after they
  return instead of 16 KiB: about 1.7 times the most they use (4,752 bytes on x86-64, 4,112 on
  AArch64), as quadric-uov wipes about twice its use.
- The NEON kernels are functions of their own (`#[inline(never)]`), so that a change elsewhere
  cannot move them into their wrappers or out of them, which earlier moved key generation by
  several percent. Measured neutral.
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.1.

## [0.1.1] - 2026-12-02

### Added

- A NEON backend on AArch64, after MAYO-C's NEON build: the products of m-vectors by scalars of
  key generation, the expansion of a secret key, signing and verification, `y − A r` and the
  echelon form use table lookups in vector registers, built without multiplications and without
  loads at addresses that depend on a secret. The outputs are unchanged (the 400 known answers),
  and the echelon form keeps the reference's arithmetic on every row, also for matrices of rank
  below `m`. The vector instructions that it applies to secrets, `TBL` included, are
  data-independent-time instructions of the Arm architecture (DDI 0487 M.d), which DIT covers with
  the feature `constant-time`.
- AES-128-CTR on the AES instructions of AArch64 (`AESE`, `AESMC`) where the processor has them
  (detected at run time, on little-endian targets), for the expansion of `P1` and `P2` and of Λ:
  the counter blocks are formed in registers and eight blocks are encrypted together. Elsewhere
  the `aes` crate serves as before. Only public data passes through AES (the public seed, and the
  key of Λ from the message and the salt), and the stream is the same (the 400 known answers, and
  a test against the `aes` crate).

### Changed

- Faster on AArch64. On the Apple M4, measured as in the README (the median of three runs), key
  generation, the expansion of the secret key and signing take 2.2 to 3.0 times less time than in
  0.1.0, verification 2.0 to 2.7 times less, and the expansion of the public key, which only
  expands AES-128-CTR, 1.35 to 1.43 times less.
- The API, the outputs and the minimum Rust version (1.95) are those of 0.1.0. Other targets keep
  the portable code.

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
