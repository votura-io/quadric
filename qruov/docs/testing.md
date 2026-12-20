# quadric-qruov: Testing

Part of the documentation of quadric-qruov, whose
[README](https://github.com/votura-io/quadric/blob/main/qruov/README.md) gives the overview.

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the 30
  instances, 3,000 in all. Every vector checks the SHA-256 of the public key, of the secret key
  and of the signature, the decoding of the signature and its verification. The tests replay the
  NIST AES-256 CTR DRBG (`tests/support/mod.rs`). The digests come from the package's KAT files
  (`tools/kat/gen_kats.sh`, below). `QUADRIC_KAT_VECTORS=n` in the environment checks the first n
  vectors of each file only (the runs under QEMU, below).
* **Refusals and round trips** (`tests/negative.rs`): every instance signs and verifies, every
  byte of a signature flipped three ways (for q = 127, 31 and 7), the negated signature −s (which
  satisfies the equations, so that only the check of the canonical form refuses it), a public key
  holding the value q or a set padding bit, another message, key or instance, encodings and random
  inputs of the wrong length, the round trips of the encodings, deterministic signing.
* **The arithmetic** (unit tests): the reductions modulo q against the remainder for every input
  below 2^16 and the inverses, the folds that the reduction of 32 bits takes on the targets other
  than x86 and AArch64
  ([Side channels](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md)), on
  every target, for the 2^16 smallest and largest inputs, each power of two and its neighbours and a
  stream of others (and on every input of 32 bits in an ignored test, `cargo test --release --lib
  fold_and_reduce16_on_every_input -- --ignored`), products in F_q\[x\]/(f) against schoolbook
  multiplication and division by f, the matrix Φ and the trace-like coefficient, the products in the
  ring with loops of a known length against those, the dot products of every backend of the
  processor (NEON with and without `UDOT` on AArch64, AVX2 and AVX-512 on x86-64, with and without
  VNNI, and the VNNI dot product of verification, the portable code) against the integers for
  lengths around the vector widths, the tiles of four rows by four of the portable code against the
  definition and those of NEON with `UDOT` against them, the fused rejection sampling and dot
  products of verification on AVX2 against the sampler and the dot product over the integers (every
  q, from no byte to reject to every byte rejected, tails that run out) and the evaluation of
  verification from the streams against the same from sampled coefficients, the packing (round trips
  and the refusal of q and of padding bits), and the key and signature sizes of every instance
  (Tables 4 and 17 of the specification).
* **The constant-time pieces** (unit tests): the sampler of secret bytes against the branching
  one on streams that draw the rejected value often, and the linear solver against a Gaussian
  elimination with branches, on random systems of every rank from m down to m − ∆ − 2, consistent
  and not: the rank, the refusal below m − ∆, the consistency and the solution, and the direct
  solution of the systems of full rank.
* **The transform of key generation** (unit tests): its tables against the multiplication of the
  ring, for sums of products of random elements of each q and ℓ, and `reeval` against `eval`
  after `interp`. Its sums against the direct ones at the largest inputs, reduced below q or only
  below 256. The pairs of points ±x evaluated at once against their two rows, and the grouping of
  the rows (eight pairs for ℓ = 10 and one for ℓ = 3 when q is 31 or 127, none for q = 7). The
  products of planes by tiles against the sums, and on processors with AVX2 the products by the
  layout of four rows taken from a symmetric matrix's triangle, for the three q and widths that
  are and are not multiples of 4 and 16. The evaluation, the interpolation and the reevaluation of
  every q and ℓ (on AVX2 those of ℓ = 3 by byte operations) against their matrices applied
  directly, for the lengths of key generation and around a step of 32, with random and extreme
  values, and the rows of the tables of ℓ = 3 that the byte operations rely on. P3 against that of
  the dot products of the coefficients (0.1.0) for random secret matrices of one instance of each q
  and ℓ.
* **Signing's linear system on AVX2** (unit test): L and u of every instance with ℓ = 3 against
  those of the dot products, for random S' and vinegar variables, by the kernels of AVX2, of
  AVX-512 and of AVX-512 with VNNI where the processor has them (the products by the layout of four
  rows likewise).
* **SHAKE256** (unit tests): this crate's sponge against the `shake` crate, for inputs of 0 to 299
  bytes and around the blocks of 136, absorbed whole and in two parts at every lane offset, and
  outputs read in pieces that cross lanes and blocks, and on x86 and x86-64 its permutation compiled
  with BMI1 and BMI2 against the plain one, where the processor has them.
* **Rejection sampling of public bytes** (unit test): against the rule of the specification, byte by
  byte, for the three q, on streams with few and with many values to reject (a quarter of the
  bytes), tails that run out, and heads and tails around the words of eight bytes and the blocks of
  32 and 64, on the AVX2 code and on that of AVX-512 VBMI2 where the processor has them.
* **AES-128 in counter mode** (unit tests): every backend of the processor (on x86-64 AES-NI, and
  VAES on 256-bit and on 512-bit registers) against the `aes` crate for streams of 0 to 1,000
  bytes and several stream numbers, and the FIPS 197 block. CI runs
  the tests, the known answers and the constant-time check also with
  `--cfg quadric_qruov_backend="portable"`, which forces the `aes` crate and the portable products
  (on AArch64 the NEON products without `UDOT`), on x86-64 and arm64 Linux.
* **Expanded keys** (`tests/expanded.rs`): the sizes of Table 19, and for every instance of category
  1, the signatures of the expanded secret key equal to those of the compact one with the same
  randomness (with ranks of L below m among them for q = 7), verification by the expanded public key
  agreeing with the compact one on honest, tampered and misdirected signatures, the round trips of
  the encodings and back to the compact keys, and the refusal of coefficients of q and of wrong
  lengths.
* **SHAKE128 several streams at a time** (unit tests): the streams of the processor's width (four on
  AVX2, two with the SHA-3 instructions of AArch64) against the `shake` crate, for lengths around
  the rate of 168 bytes and those of the instances, and the permutation of AVX-512 VL against that
  of AVX2.
* **The layouts of the public matrices** (unit tests): the 16 × 16 transposes of bytes, the
  deinterleaving of ring elements into their coefficient planes, the symmetric matrix from its
  packed upper triangle, and the planes of a transpose, against their definitions, and on AVX2 the
  layout of the three coefficient planes of a triangle at once against that of each plane, for the
  V of the instances and V not a multiple of 4.
* **The stack** (unit test, in a release build without `zeroize`: `cargo test --release
  --no-default-features --features std -p quadric-qruov --lib stack`): the depth that key
  generation, signing, the expansion of the secret key and signing with it write, for every
  instance, measured by side-channel-toolkit's `stack_depth`, stays 8 KiB or more below the 32 KiB
  that the wipe overwrites.
* **The `signature` traits** (`tests/signature.rs`, the feature `signature`): randomized signing
  through the trait gives the inherent `sign`'s signature for the same generator, with the secret
  key and with the key pair. Verification through the trait accepts the signatures of the key and
  refuses another message, a flipped byte, another key and the instances of other lengths. A
  signature decoded from bytes alone verifies under the SHAKE instance's key through the trait, and
  the inherent `verify` refuses it. The encoding round trips, lengths of no instance are refused, a
  failing generator gives an error, and generic code signs and verifies. A unit test checks that two
  instances have signatures of the same length exactly when they share the category, q and ℓ. The
  expanded keys through the traits give the signatures and verdicts of the compact ones.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing and the comparison of secret keys
  for the 30 instances under Valgrind's Memcheck with every secret marked undefined, and the
  expansion of the secret key, signing with it and the comparison of expanded keys. CI runs it with
  the feature `constant-time` on x86-64, arm64 and 32-bit x86 Linux, and Memcheck must report
  nothing. Valgrind cannot decode `EOR3` of the SHA-3 instructions, on which the SHAKE instances
  expand the public seed two streams at a time on AArch64, so on arm64 the default path runs for the
  15 AES instances, and the portable path (above) for all 30. Valgrind cannot run AVX-512 code and
  hides AVX-512 from the program it runs, so on processors with AVX-512 the check covers the AVX2
  paths, and the instructions of all paths of the audited builds are checked by the audit below. CI
  also builds the crate without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`, and runs the tests on 32-bit x86, for its default processor, with the
  portable path and for Haswell. With `--cfg quadric_qruov_backend="avx2"` every test runs the AVX2
  code on a processor with AVX-512, and with `--cfg quadric_qruov_backend="sse2"` the code of x86-64
  without AVX2 (the SSE2 products, AES-NI without VAES, one Keccak stream at a time) on a processor
  with AVX2: CI runs the tests with each, with and without `constant-time`, and the check under
  Memcheck.
* **The instructions on secrets** (`tools/doit/audit.py`, Python's standard library, binutils'
  `objdump`): the release builds of x86-64 for ten target processors and of i686 for three, and of
  x86-64 with one codegen unit and fat LTO, each with the default features and with
  `constant-time`, of a driver that calls every operation on secrets, disassembled, and every
  instruction of every function that is not known to see public values only checked against
  Intel's list of data-operand-independent-timing instructions, with the exceptions counted against
  `tools/doit/exceptions.json` (see
  [Side channels](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md)). It
  compiles only, on any x86-64 Linux host with the targets `x86_64-unknown-linux-gnu` and
  `i686-unknown-linux-gnu`, at the versions of `Cargo.lock`, and exits with 1 on a finding and with
  2 when it cannot audit: `python3 qruov/tools/doit/audit.py` from the workspace root. With
  `--aarch64` it checks the release builds for `aarch64-unknown-linux-gnu` and
  `aarch64-apple-darwin`, with Cargo's profile and with fat LTO, against the data-independent-time
  instructions of Arm's architecture manual (`tools/doit/arm-dit-list.txt`, the counts in
  `tools/doit/exceptions-aarch64.json`), with the toolchain's `llvm-objdump` (`rustup component add
  llvm-tools`) on any host with those two targets. The repository's CI tool, not in the package. CI
  runs both audits on every push with rustc 1.100.1, pinned, and every week, without blocking, with
  the latest stable rustc after `cargo update`.
* **The AVX-512 paths without AVX-512**: Intel's Software Development Emulator runs the tests and
  the known answers on processors without AVX-512 (`sde64 -spr -- <test binary>`, Sapphire
  Rapids: AVX-512 F, BW, VL, VBMI2, VNNI and VAES), with and without `constant-time`. CI runs part
  of them under the emulator on every push (the unit tests, the program of the constant-time check,
  without Memcheck there, and the known answers for qruov1q127l3v156m54aes and
  qruov1q127l3v156m54shake, the negative tests but the two that take every instance and the one of
  q = 7, and two tests of the expanded keys), and every week the unit tests, that program, the
  negative tests and the tests of the expanded keys in full, and the known answers but those of
  qruov5q7l10v1490m190shake, which take hours under the emulator.
* **Targets other than x86 and AArch64, under QEMU** (`tools/qemu`): the unit tests, the
  refusals, the expanded keys, the doctests and the first 20 vectors of each file of known answers
  on riscv64 and 32-bit Arm Linux (`riscv64gc-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`) in QEMU's user mode, and the first two vectors of each of the
  thirty files on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and `thumbv7m-none-eabi` on QEMU's
  MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one with a Cortex-M4), signing with
  the expanded keys of category 1 too, with and without `constant-time`, in CI: the folds, the
  masks and the barriers that these targets take
  ([Side channels](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md)),
  which run nowhere else. The second vector of `qruov1q7l10v740m100shake` signs with L of rank below
  m (the kernel's path), and 17 signatures of the first 20 vectors of the six files of q = 7 do.
* **The instructions of these targets on secrets** (the repository's `tools/sites`): the
  bare-metal program of `tools/qemu` for `thumbv6m-none-eabi`, `thumbv7m-none-eabi` and
  `thumbv7em-none-eabihf` and the test of known answers for `riscv64gc-unknown-linux-musl`, with
  and without `constant-time`, built again with line tables, whose conditional branches, `IT`
  blocks, divisions, long multiplications, loads and stores at an index in a register, jumps
  through a register and calls of the runtime's arithmetic must come from the 1,220 lines by class
  that `tools/sites/sites.json` records, each with its reason, and the probes of the kernels on
  secrets (`src/probes.rs`, compiled only with `--cfg quadric_qruov_probes`), 41 functions in which
  side-channel-toolkit's `ct-asmcheck` must find no branch, address or division on a secret while
  it finds the three leaks planted beside them (see
  [Side channels](https://github.com/votura-io/quadric/blob/main/qruov/docs/side-channels.md)). CI
  runs it on every push with rustc 1.100.1, pinned, and every week, without blocking, with the
  latest stable rustc after `cargo update`.
* **The backend** (unit test): `Backend::selected` against the dispatch of the products,
  recomputed from the processor's features and the build's cfg, with each
  `--cfg quadric_qruov_backend` in CI, and against the standard library's detection where the
  build leaves the choice to the processor.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/QR_UOV-Round3 <scratch dir>
```

The script copies the package's reference implementation into the scratch directory once per
instance, builds its KAT generator there (`make PARAM=… PRG=…`, with OpenSSL 3 for SHAKE, AES and
the NIST DRBG), runs it and checks that the `.rsp` file it writes is byte for byte the package's.
`tools/kat/compact.py` then keeps, for each vector, the seed, the length and SHA-256 of the
message, and the SHA-256 of the public key, the secret key and the signature (the package's files
take 384 MB). Generated on 2026-12-08 with Apple clang 21 and OpenSSL 3.5 from Homebrew: all 30
generators wrote the package's files.
