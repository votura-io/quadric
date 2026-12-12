# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [0.2.4] - 2026-12-12

### Added

- A test that holds `STACK_WIPE` to the stack that key generation, the expansion of a seed and
  both signers use, measured for each parameter set with side-channel-toolkit's
  `wipe::stack_depth` in a release build without the feature `zeroize`, the most of three new
  threads (`stack_wipe_covers_the_operations`, ignored in other builds): it fails when an
  operation comes within 1,536 bytes of the 8 KiB that the wipe covers.

### Changed

- The expansion of a uov-Is public key takes the rows of `P1 ‖ P2` from the stream into a buffer
  of 64 KiB at a time and unpacks them from there, and unpacks `P3` from the compressed key in one
  pass. 0.2.3 wrote the whole key as its encoding first and then unpacked it into a second buffer,
  which made the expansion take 1.04 to 1.05 times the time of 0.2.2 on the Apple M4. It now takes
  0.89 to 0.90 times the time of 0.2.3 there (0.94 of 0.2.2), and 0.97 to 0.98 on an AMD EPYC
  (Zen 3), where unpacking a row at a time took 1.03 to 1.07 times as long as 0.2.3 (each pair of
  versions in one process, alternated call by call). Of the buffers from 4 to 384 KiB, timed in one
  build and one process, 64 KiB came within 0.2 % of the fastest on the M4 and 0.7 % on the EPYC,
  where 16 KiB took 1.01 to 1.02 times as long, and on the M4 every size from 192 KiB on 1.06 to
  1.08 times. The expanded key is the same, byte for byte.
- The vectors of secret bytes (the elements of `O` from its encoding, the vinegar vector as its
  encoding and one element a byte, the solution of each linear system) are side-channel-toolkit's
  `wipe::SecretVec` instead of `wipe::Secret<Vec<u8>>`: wiped eight bytes per volatile write rather
  than one, the allocation a vector moves out of when it grows wiped too. Signing from the seed
  takes 0.3 to 0.6 % fewer instructions on x86-64 (Cachegrind) and 1 to 3 % less time on the M4, key
  generation, the expansion of a seed and signing with the expanded key up to 0.1 % fewer
  instructions, and verification as many as before (within 24 a call). The vectors of multiplication
  tables stay in `wipe::Secret`, which wipes each table by its two halves of 16 bytes, half the
  writes of `SecretVec`.
- The stack figures of the documentation are the new test's: at most 3,176 bytes on x86-64 with AVX2
  (key generation of uov-Ip with `constant-time`) and 2,928 on AArch64 macOS (signing uov-Is from
  the seed). One probe of the same operations, run on 0.2.3 and on this version in one session,
  measures the same depths for both on x86-64, and on AArch64 too but for signing uov-V with the
  expanded key, 48 bytes deeper.

## [0.2.3] - 2026-12-11

### Changed

- uov-Is keeps GF(16) two elements a byte inside, as the encodings do: the secret key (`O`, `P1`,
  `S`) and the compressed public key (`P3`) hold their encodings, which `from_bytes` and `to_bytes`
  copy, and key generation, signing and the public map of the compressed key work on vectors packed
  the same way. `P1` and `P2` come from AES-128-CTR without unpacking, and the products look a byte
  up by its two nibbles as over GF(256), in tables that give the products of both its elements at
  once. Only the scalars (the vinegar values, the solution of the linear system, the point of the
  public map), the expanded public key (`PublicKey::row`) and the API take one element a byte. A
  uov-Is secret key takes about 350 KB of memory instead of 700 KB. The outputs are unchanged, byte
  for byte: all 1,200 known answers pass as before.
- The linear systems of uov-Is are solved on packed rows, as the package's AVX2 `gf16mat_GE_64x64`
  does: the 64 × 64 matrix transposed from its columns (`TRN1`/`TRN2` with NEON, `PUNPCK` on
  x86-64), rows of 64 elements in 32 bytes held in registers, the right-hand side apart in the first
  step and then in column 0, and a back substitution on the transposed triangle. The masks of the
  pivot search are computed at once for a whole column (a prefix AND by `EXT` with NEON, `PMOVMSKB`
  and the lowest clear bit on x86-64), from the second step on before the products of the step
  before, which add their rows to the search while they are in registers. The table of each
  multiplier is built in registers from a copy of it in memory (`PMUL` and `TBL` with NEON,
  logarithms and `PSHUFB` on x86-64). Without the feature `constant-time` the search runs only where
  the pivot is zero, as over GF(256).
- With the feature `constant-time`, the pivot search of the GF(256) elimination computes its masks
  for the whole column at once (the zero tests as the bits of a `u128`, the rows added up to the
  first nonzero element from the lowest clear bit), where each row of the search waited on the one
  before.
- On x86-64 the table of a GF(16) element is built from one broadcast by logarithms, `EXP[(LOG c +
  LOG i) mod 15]` in five instructions with zero handled by saturation, where 0.2.2 doubled the
  element three times in a general register and broadcast four values.
- The elimination over GF(256) scales the pivot row by the inverse of the pivot looked up in
  registers (`TBL` and `TBX` over the four quarters of a 256-byte table with NEON, sixteen `PSHUFB`
  selected by the high nibble on x86-64), where the scalar inverse, a chain of some 150 dependent
  operations, held up every step.
- The matrices of the keys (`O`, `P1`, `S`, `P3` and the rows of the expanded public key) start at a
  multiple of 128 bytes. Where they start relative to the cache lines decides how many vector loads
  of the products straddle two lines: on an AMD EPYC (Zen 3), over eight placements of the key,
  signing with an expanded key took 60 to 69 µs for uov-III and 114 to 134 µs for uov-V
  (2026-12-10), and glibc's allocator, which by default puts such blocks 16 bytes past a page, chose
  one of the slowest. With the alignment every placement signs in 59 to 61 µs and 111 to 119 µs, in
  the same runs. macOS's allocator already gave these blocks whole pages, so builds for Apple's
  processors sign as before.
- On an AMD EPYC (Zen 3), against the package's AVX2 build (the README's x86-64 table, now of all
  four sets): every operation takes 1.15 to 1.86 times less time but the verification of uov-Is with
  the expanded key, 1.25 times as long, as the package's public map uses addresses that depend on
  the point (README, "Performance"). uov-Is signs in 1.17 times less time than the package's build
  (0.2.2: 1.35 times as long), from the seed in 1.49 times less, and verifies with the compressed
  key in 1.40 times less. Against 0.2.2 in the same runs, signing takes 1.15, 1.58, 1.07 and 1.05
  times less time for uov-Ip, uov-Is, uov-III and uov-V, and key generation 1.28 times less for
  uov-Is and 1.13 for uov-III.
- On the Apple M4, against 0.2.2 (two runs of each alternated, both from one directory): uov-Is
  signs in 1.36 times less time (1.37 from the seed), verifies with the compressed key in 1.24 times
  less, expands a secret key and generates keys in 1.14 times less, verification with the expanded
  key unchanged (1.02) and the expansion of the public key 1.10 times as long. Signing takes 1.18
  times less time for uov-Ip, 1.09 for uov-III and 1.06 for uov-V, whose other operations take 0.96
  to 1.03 times the time of 0.2.2. Against the package's NEON build, uov-Is now signs in 1.56 times
  less time and verifies in 1.18 times less (1.19 with the compressed key).
- The `Field` trait of the kernels tells the layout of the vectors (`PACKED`, `ONE_LOOKUP`), and the
  tests check the packed layout against one element a byte on every backend: the products, `S`,
  `P3`, both linear parts and the vinegar part, the row operations, the transposes, the search masks
  and the elimination for 2 to 64 unknowns.

## [0.2.2] - 2026-12-10

### Added

- uov-Is, the parameter set of the specification over GF(16) = GF(2)[x]/(x⁴ + x + 1), with
  `(n, m) = (160, 64)`, in the classic, pkc and pkc-skc formats: `Params::IS`, second in
  `Params::ALL` as in the specification's Table 1. Its keys and signatures are byte for byte the
  reference's, checked against 300 new known answers generated from the package's `Is`, `Is_pkc`
  and `Is_pkc_skc` (`tools/kat/gen_kats.sh`, whose driver agrees with the package's own generator
  on uov-Is pkc-skc as on uov-Ip).
- The API takes and gives one field element a byte for uov-Is too, each below 16 (`PublicKey::row`,
  `entry` and `eval`, `target`, `Signature::new` and `s`), and only the encodings pack two
  elements a byte, the element of even index in the low nibble, as the reference. `Params::q`
  tells the size of the field. `Signature::new` refuses a byte above 15 with the new
  `Error::InvalidElement`, and `PublicKey::eval` panics on one. `Signature::params` gives the set
  of a signature.
- `field16`: the arithmetic of GF(16) (`mul`, `inv`, `xtime`), constant time, for proof systems
  that evaluate the public map of uov-Is.
- uov-Is runs on every backend: NEON, AVX2 and SSSE3 look each byte up once, an element being its
  own low nibble, where GF(256) takes two lookups by nibble, and the tables of GF(16) scalars are
  built in registers (`PMUL` and a `TBL` for the reduction modulo x⁴ + x + 1 on AArch64, masks of
  the bits of the index on x86-64). The portable path multiplies without tables with the feature
  `constant-time`, as for GF(256). `tests/ctgrind.rs` checks uov-Is too (`CTGRIND_PARAMS` takes
  `Is`, and the default is all four sets).
- The feature `signature`, off by default: the traits of the `signature` crate 3.0, re-exported as
  `quadric_uov::signature`. `RandomizedSigner` for `SecretKey`, `CompressedSecretKey` and
  `KeyPair`, with the inherent `sign`'s one request of 16 bytes, `Verifier` for `PublicKey` and
  `CompressedPublicKey`, `Keypair` for `KeyPair` (its verifying key the compressed public key it
  holds), and `SignatureEncoding` for `Signature`, which decodes from its length alone, every set
  having a length of its own. No `Signer`: the specification draws the salt at random and defines
  no deterministic signing.

### Changed

- `Params::ALL` holds uov-Is, so code that iterates over it meets a set over GF(16): its vectors
  are bytes below 16, to be multiplied with `field16`, not `field`. The outputs of uov-Ip, uov-III
  and uov-V are unchanged, byte for byte, and all 900 of their known answers pass as before.
- `Params::p1_bytes`, `p2_bytes`, `p3_bytes` and `o_bytes` count the bytes of the encodings, which
  for uov-Is hold two elements a byte (they equal the counts of elements over GF(256)).
- `Signature` keeps its parameter set, which its encoding needs, and `PublicKey::verify` and
  `CompressedPublicKey::verify` refuse a signature of another set before anything else.
- uov-Ip, uov-III and uov-V run as in 0.2.1 (0.97 to 1.07 times its time on the Apple M4, two runs
  of each version alternated). uov-Is on the Apple M4, against the package's NEON build: key
  generation takes 1.35 times less time, signing 1.15 times less (1.08 from the seed),
  verification 1.22 times less with the expanded key and about as long with the compressed key.
  On an AMD EPYC (Zen 3) the package's AVX2 build signs and verifies uov-Is with the expanded key
  about 1.33 times faster, and this crate generates its keys 1.28 times faster.
- `tools/bench/bench_ref.sh` takes the sets from `SETS` (for example `SETS="Ip Is"`), and
  `tools/kat/gen_kats.sh` limits a run to the variants in `VARIANTS`.

## [0.2.1] - 2026-12-09

### Added

- `Backend` and `Backend::selected`, which tell which code multiplies on the running processor
  (`Neon`, `Avx2`, `Ssse3`, `Portable`), with `Backend::name` and `Display`, as quadric-mayo's.
  `tests/ctgrind.rs` prints it.
- `KeyPair` is `Clone` and `Debug`. Its `Debug` shows the parameter set and the public seed, not
  the secret key.
- The README states the minimum Rust version policy: a new minimum comes only in a minor release,
  and only to a compiler stable for at least six months.

### Changed

- side-channel-toolkit 0.1.8 at least, the latest release (was 0.1.1). Its stack wipe is always
  inlined into the function that calls it now, so the area it overwrites after key generation and
  signing starts right below that function's frame.

## [0.2.0] - 2026-12-07

### Changed (breaking)

- Key generation and signing take a `CryptoRng` of `rand_core` 0.10, the version of `rand` 0.10
  and of the `signature` crate 3.0, instead of `RngCore + CryptoRng` of `rand_core` 0.6 (`rand`
  0.8). The crate re-exports it as `quadric_uov::rand_core`. `rand::rng()` fits as it is. The
  operating system's generator is fallible in `rand_core` 0.10 (`rand::rngs::SysRng`,
  `getrandom::SysRng`) and goes in wrapped: `UnwrapErr(SysRng)` panics if it fails, as `OsRng` of
  `rand_core` 0.6 did. Each function still makes one request of the same length, so the same
  random bytes give the same keys and signatures.
- `Params::ALL` is a slice, `&'static [Params]`, instead of `[Params; 3]`, and `Error` is
  `#[non_exhaustive]`, so that a minor version can add uov-Is (GF(16)) and new errors. `for p in
  Params::ALL` now yields `&Params`.
- The crate is `no_std` with `alloc`, as quadric-mayo. The standard library comes with the new
  feature `std`, on by default, which detects AVX2, SSSE3, AES-NI and VAES on x86-64, the AES
  instructions on AArch64 and DIT at run time, as before. A build with `default-features = false`
  now has no `std` and uses only what the target enables at compile time: add `features =
  ["std"]` (or `-C target-feature=+avx2,+aes`) to keep the detection. The x86-64 vector code needs
  SSE2 in the target, so that the crate builds for `x86_64-unknown-none` (the portable path).
  `Error` implements `core::error::Error`, the trait that `std::error::Error` names.

### Added

- An AVX2 backend on x86-64, detected at run time ahead of SSSE3: the products look up 32 bytes
  per `VPSHUFB`, with the tables in both 128-bit lanes, and the Gaussian elimination works on 32
  bytes per step. Processors with VAES (and AVX2) expand `P1 ‖ P2` two AES blocks per instruction,
  sixteen in flight. The outputs are unchanged (the 900 known answers).
- `--cfg quadric_uov_backend="portable"` (in `RUSTFLAGS`) forces the portable products and the
  `aes` crate on every target, and `"ssse3"` keeps x86-64 from AVX2 and VAES: a configuration of
  the final build, not a feature that a dependency could turn on, for testing these paths on
  processors that have more. CI runs the tests, the known answers, clippy and the constant-time
  check under Valgrind with each, on x86-64 and arm64 Linux.

### Changed

- The products run as whole sums in registers, the backend chosen once per operation, as the
  package's optimized builds (`gf256mat_prod_multab`), instead of one call per product of two
  entries. Key generation and the expansion of a secret key take each entry of `S`, and each row
  of `Oᵀ S`, as one sum, two or four of them together over the same entries of `P1` or `S`, which
  each load and split into nibbles once for them, and `S` is formed in the buffer of `P2`. The
  expansion of a secret key adds `P1 + P1ᵀ` in one pass (`batch_2trimat_madd_multab`), and the
  tables of the scalars are built in vector registers.
- On x86-64 (AMD EPYC Milan, a shared machine at a load average of 76 to 91), against 0.1.4: key
  generation takes 3.2 to 5.4 times less time, the expansion of a secret key 4.3 to 8.7 times less,
  the expansion of the public key 1.6 to 1.8, signing 1.26 to 1.44, signing from the seed 1.76 to
  1.90, and verification 1.38 to 1.88 with either key. Every operation now takes less time than in
  the package's AVX2 build, by 1.11 to 1.88 times (the README's table). Key generation and the
  expansion of a secret key took up to 935 page faults a call on Linux (uov-V, in a loop of calls)
  and now take none, but key generation of uov-Ip (45 instead of 79).
- On the Apple M4 (NEON), against 0.1.4: key generation takes 1.44 to 1.64 times less time, the
  expansion of a secret key 1.41 to 1.70, signing from the seed 1.08 to 1.25. Key generation now
  takes 1.34 times less time than the package's NEON build for uov-Ip (1.2 times more in 0.1.4).
  Signing, verification and the expansion of the public key are unchanged within the spread of the
  runs: 0.1.4's time over this version's is 0.92 to 1.04 for them, across the three runs and a
  rerun of verification.
- The stack peaks measured 2,592 bytes on AArch64 and 2,760 on x86-64 (0.1.4: 2,528 and 2,464),
  inside the 8 KiB wipe.
- The rest of the API and the minimum Rust version (1.95) are those of 0.1.4.

### Fixed

- With the feature `constant-time`, the pivot search of the reference's elimination, which the
  portable path runs (targets with neither NEON nor SSSE3), branched on the secret pivot on x86-64,
  as Memcheck reported and the assembly showed: LLVM knew the mask of the masked row additions to be
  0 or all ones and skipped them by a branch when it was 0 (rustc 1.100). Other targets were not
  checked. The mask now passes through an optimization barrier, as those of the portable products
  did. Found by the constant-time check on the portable path, which no CI job had run before. The
  NEON, AVX2 and SSSE3 paths were not affected.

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
