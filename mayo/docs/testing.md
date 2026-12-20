# quadric-mayo: Testing

Part of the documentation of quadric-mayo, whose
[README](https://github.com/votura-io/quadric/blob/main/mayo/README.md) gives the overview.

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the package's KAT file for each of the
  four parameter sets, 400 in all. Every vector checks the SHA-256 of the compact public key, the
  compact secret key, the full signature from the compact signer and from the expanded one, the
  round trips of both expanded encodings, and the verification under both forms of the public
  key. The tests replay the NIST AES-256 CTR DRBG (`tests/support/mod.rs`). The systems of MAYO_1
  are square, and 8 of its 100 vectors take a second attempt, so the known answers cover the
  retry (a unit test counts them).
* **Constants**: the whipping schedules against the matrices Z5, Z10, Z11 and Z12 of the
  specification, and the sizes against `mayo_constants.h` and Table 2.1.
* **Arithmetic**: every product and inverse of GF(16) against schoolbook multiplication, the
  products of m-vectors by a scalar (masked, and in the reference's multiplying form), by $`x`$ and
  by $`x^{-1}`$, the weighted sums of bins, the transposition of 16 × 16 nibbles, the encodings, and
  AES-128-CTR, read whole and in pieces, with an IV whose last word would carry under addition, and
  on AArch64 and on x86-64 (AES-NI, and VAES on 256-bit and on 512-bit registers where the processor
  has them) the stream of the AES instructions against the `aes` crate's, for lengths around the
  groups of eight blocks (fourteen with VAES, twenty-four on 512-bit registers) and streams read in
  pieces. The limbs that MAYO_1 and MAYO_2 take from the stream in place against its bytes, `P1` and
  `P2` written in place against the unpacked ones, and the rows that their key generation reads from
  the stream a piece at a time, from every row, against the whole matrices. On x86-64, SHAKE256 of
  the crate's own sponge against the `shake` crate's, for inputs and outputs around one and two
  blocks of its rate, absorbed and read in pieces of every alignment, and its two copies of
  Keccak-f\[1600\] (with and without BMI1 and BMI2) against each other.
* **Products**: each product of signing, key generation and verification (`P1 O`, `Oᵀ (P1 O + P2)`,
  `(P1 + P1ᵀ) O`, `P1 Vᵀ`, `P1ᵀ Vᵀ`, `V W`, `Wᵀ O`, `Λ O`, `O x` and `S P Sᵀ`) against the matrices
  written out, for the four parameter sets. On AArch64, each NEON kernel against the portable one
  (key generation, the expansion, both paths of signing, verification and `y − A r`), the
  verification of MAYO_1, MAYO_3 and MAYO_5 also with an odd number of rows of `P1 ‖ P2` and of
  `P3`, which leaves a row without a partner for its last limb, the products of key generation, the
  expansion, signing and verification with two `EOR` and, where the processor has the SHA-3
  instructions, with `EOR3` (CI's macOS and Linux arm64 runners had them when this was written),
  every table of two scalars against the scalar products, and the NEON echelon form against the
  portable one on random matrices, also of rank below `m`, with a zero column and sparse. On x86-64
  with AVX2 the same for each AVX2 kernel, each table and the AVX2 echelon form (skipped, with a
  note, where the processor lacks AVX2, as under Rosetta), the tables of the rows of `O` and of the
  columns of `V` built sixteen scalars at a time against those built a scalar at a time, for the
  four parameter sets, the kernels that read `P1` or `P1 ‖ P2` also in their packed layout with
  bytes other than zero after the last m-vector, their results then agreeing but for their padding.
  On both, the back substitution against the portable one on the echelon forms of random systems of
  full rank, and the 16 × 16 byte transposes that it takes. With AVX2 also the sums of shifted
  m-vectors of the linear system against the portable ones, for every number of columns up to 17 and
  every shift. On x86-64 with GFNI and AVX-512, each product of the GFNI backend (`P1 O` and
  `Oᵀ (P1 O + P2)` of key generation, `(P1 + P1ᵀ) O`, both paths of signing over attempts that reuse
  the state of a signature, and `S P Sᵀ`) against the portable one, for the four parameter sets,
  also from packed `P1` and `P1 ‖ P2`, with every output buffer filled with a pattern first (`P3`
  comes as a new vector). Its linear system with `y − A r` against the portable `compute_A` and the
  solver's `y − A r`, over three attempts on one state, and its vectors of a signature against the
  portable `O x`. Its matrices, blocks of scalars and transposes against scalar code. Each of these
  is skipped, with a note, where the processor lacks GFNI or AVX-512.
* **Linear systems**: the constant-time solver against a plain Gaussian elimination with row
  swaps, on random systems of the shapes of the four sets, of full rank and below it.
* **Refusals** (`tests/negative.rs`): every byte of a signature flipped, another message, salt or
  key, a signature of another parameter set, inputs of the wrong length, and decoded expanded
  secret keys whose seed, `O` or `L` was changed. Deterministic signing and the round trips of
  every encoding.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing with the compact and with the
  expanded key, the expansion of the secret key and the comparison of secret keys, for the four
  parameter sets, under Valgrind's Memcheck with every secret marked undefined. CI runs it with the
  feature `constant-time` on x86-64, arm64 and 32-bit x86 Linux, and Memcheck must report nothing.
  On processors with GFNI and AVX-512 Memcheck checks the AVX2 backend: Valgrind 3.26 runs neither
  GFNI nor AVX-512, and its processor reports neither, so the crate takes AVX2 under it.
* **Stack**: a unit test measures the stack that key generation, the expansion of a secret key
  and signing with each form of the key use, for each parameter set, with side-channel-toolkit's
  `wipe::stack_depth` in a release build without the feature `zeroize`, and fails when one comes
  within 1,536 bytes of the 8 KiB that the wipe covers (`cargo test --release -p quadric-mayo
  --no-default-features --features std --lib stack_wipe_covers_the_operations`).
* **Targets other than x86 and AArch64, under QEMU** (`tools/qemu`): the unit tests, the refusals,
  the doctests and the first 20 vectors of each file of known answers on riscv64 and 32-bit Arm
  Linux (`riscv64gc-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`) in QEMU's user mode, and
  the first five vectors of each file on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on QEMU's MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one
  with a Cortex-M4), with and without `constant-time`, in CI: the portable products and the forms of
  the barriers that these targets take
  ([Side channels](https://github.com/votura-io/quadric/blob/main/mayo/docs/side-channels.md)),
  which run nowhere else. The code of `thumbv6m` runs on the Cortex-M3 there, under ARMv7-M's rules
  for unaligned accesses, so an access that an ARMv6-M processor faults on would go unseen. All 100
  vectors of every file passed in user mode as well (2026-12-16).
* **The instructions of these targets** (the repository's `tools/sites`): CI's job `sites` builds
  the programs of the job `qemu` again with line tables (rustc 1.100.1) and holds the source lines
  of their conditional branches, `IT` blocks, divisions, long multiplications, loads and stores at
  an index in a register, jumps and calls through a register and calls of the runtime's arithmetic
  to those of `tools/sites/sites.json`, each read with its reason (998 lines by class in the eight
  builds, 2026-12-19), so that a compiler or a change of the code that brings a new one fails until
  it is read: undoing `gf16::opaque_other` in `y − A r` makes it fail (a call of `__aeabi_lmul` on
  the secret bits on `thumbv6m`). The job also builds the probes of `src/probes.rs`, which compile
  only with `--cfg quadric_mayo_probes`, and side-channel-toolkit's `ct-asmcheck` must find no
  branch, address or division on a secret in the ten probes (the products, inverse and masks of
  GF(16), the masks of `y − A r`, the leading-one test's `eq_mask`, `gt_mask`, `or_bytes` and the
  extraction of an element) and a leak in each of three planted on purpose, in every build.
* **Backends**: `Backend::selected` against the dispatch of the products. CI runs the tests, the
  known answers and the constant-time check also with a backend forced: the portable products
  (`--cfg quadric_mayo_backend="portable"`) on x86-64, arm64 and 32-bit x86 Linux, AVX2 (`"avx2"`,
  which runners with GFNI and AVX-512 do not take by themselves) and the code of processors without
  AVX2 (`"sse2"`, also built for x86-64-v3, where its assembly takes the VEX encodings) on x86-64
  Linux. It runs the tests of a build of 32-bit x86 for Haswell, and the tests and known answers of
  the GFNI and AVX-512 paths under Intel's Software Development Emulator as a Sapphire Rapids
  (`sde64 -spr`), with and without `constant-time`. It runs both audits of
  [Side channels](https://github.com/votura-io/quadric/blob/main/mayo/docs/side-channels.md) on
  every push with rustc 1.100.1, pinned, and every week, without blocking, with the latest stable
  rustc after `cargo update`. It builds the crate without `std` for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* **The `signature` traits** (`tests/signature.rs`, the feature `signature`): randomized signing
  through the trait gives the inherent `sign`'s signature for the same generator, deterministic
  signing the one of the randomizer all zeros, with both forms of the secret key and the key pair,
  in every parameter set. The verifier accepts these and refuses a flipped byte, another message
  and the signatures of other sets, with both forms of the public key. The encoding round trips
  without a parameter set and refuses lengths of none, and a failing generator gives an error.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/MAYO <scratch dir>
```

The script copies the reference code into the scratch directory and builds there with clang. For
each parameter set it compiles the package's KAT generator (`apps/PQCgenKAT_sign.c`) as the
package's `ref` build does (run-time parameters, the portable AES and the NIST DRBG), runs it, and
checks that the `.rsp` file it writes is byte for byte the one in the package's `KAT` folder.
`tools/kat/compact.py` then keeps the seed, the SHA-256 of the message and of the public key, the
secret key and the signature of each vector. Run on 2026-12-01 with Apple clang 21.0.0: the four
files agreed.
