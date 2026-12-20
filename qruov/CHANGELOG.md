# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [Unreleased]

### Changed

- The README is shorter, as crates' READMEs are: what is tested and where the known answers come
  from, the side channels in full and the performance moved, word for word but for their
  cross-references, now links, to `docs/testing.md`, `docs/side-channels.md` and
  `docs/performance.md`, which it links and which the package includes.
- The repository's `Cargo.lock` takes the newest versions of the dependencies, those that a project
  adding this crate resolves today: keccak 0.2.4 (0.2.2 before), whose permutation the `shake` crate
  runs for this crate's single stream of SHAKE128 of the public seed, block-buffer 0.12.3,
  hybrid-array 0.4.16, cpufeatures 0.3.2 and rand 0.10.5 among 13 packages. This crate's code is the
  same. Since 0.2.3 keccak permutes one state with AVX2 or AVX-512 code of its own on x86-64, chosen
  at run time: `tools/doit/policy.json` names its detection of the processor's features (`CPUID`,
  `XGETBV`) and that permutation of the public seed's stream with the functions of public data, and
  72 entries of `tools/doit/exceptions.json` moved between functions, all of kinds the audit admits
  (36 of `VMOVUPS` and 6 of `VMOVAPS`, 27 public divisions, 3 zeroing `VXORPS`), AArch64's records
  unchanged. On the boards and riscv64, where keccak 0.2.4 unrolls the rounds of its software
  permutation, 6 lines of `tools/sites/sites.json` came new or with other counts (1,220 lines by
  class), each read from its instructions and given its reason: the parameters' choice of PRG, the
  sponge's position, the lengths and `M = m / ℓ` of `sign_system`, and in `sign_with` on riscv64,
  without a line, the consistency of a salt, which the crate declassifies (Side channels in the
  README), next to tests of sizes. Records and audits are the same with Cargo homes of 19 and 108
  characters. On an Apple M4 key generation, signing and verification of qruov1q127l3aes,
  qruov1q127l3shake and qruov1q7l10shake take 0.996 to 1.004 times their time with keccak 0.2.2,
  against 0.996 to 1.002 for a build against itself (30 rounds alternated, 2026-12-19). On an AMD
  EPYC Milan the SHAKE sets' signing and verification differed by up to 14 % between builds of the
  same code that day, more than any effect of the update, and the other cells stayed within 3 %.
- The repository's `Cargo.lock` takes side-channel-toolkit 0.2.6, which quadric-mayo 0.3.1 and
  quadric-mqom 0.2.1 require (this crate requires 0.2.5 still). The modules of it that this crate
  uses, `ct`, `ctgrind`, `dit` and `wipe`, are those of 0.2.5 but for `ctgrind`'s marks for
  `ct-asmcheck`, which only a build with `--cfg side_channel_toolkit_asmcheck` compiles, so this
  crate's source is the same. With it the x86 builds with `constant-time` for bdver2 and Sandy
  Bridge compile two copies of the `aes` crate's broadcast of the round keys (`map` in
  `broadcast_keys`, for VAES on 256 and on 512 bits) without the 73 and 115 `VMOVAPS` that
  `tools/doit/exceptions.json` counted for them: those four entries are gone from the records,
  recorded again (the same with Cargo homes of 19 and 109 characters), and no other count changed.
  The records of `tools/sites` are the same, and CI's job `sites` takes `ct-asmcheck` from
  side-channel-toolkit 0.2.6, which finds the probes of this crate clean and the planted leaks on
  every target (2026-12-20).

### Fixed

- The README gave the version as 0.1. It gives none now.
- The audit's policy no longer calls the admission of the memory forms of SSE2's `movsd`
  provisional: it is settled since 2026-12-14.

## [0.2.0] - 2026-12-19

### Changed (breaking)

- `SecretKey::to_bytes` and `ExpandedSecretKey::to_bytes` return `SecretBytes`, a type of this
  crate, instead of zeroize's `Zeroizing<Vec<u8>>`, so this version is 0.2.0. `SecretBytes` holds
  the same bytes and wipes them over their whole allocation when it is dropped, whatever the
  features, by side-channel-toolkit's `wipe` (`memset` and an optimization barrier where the target
  has inline assembly, volatile writes of eight bytes elsewhere), where `Zeroizing` wrote them one
  byte at a time: dropping the 26,639,758 bytes of an expanded secret key of
  qruov5q7l10v1490m190shake takes 1.06 to 1.49 ms, where it took 9.45 to 9.53 ms (the wipe and the
  release of the allocation, medians of 41 rounds in each of three runs on an AMD EPYC Milan,
  side-channel-toolkit 0.2.3 against zeroize 1.9.2, 2026-12-17). It reads as a slice of bytes and
  changes in place (`Deref<Target = [u8]>`, `DerefMut`, `AsRef<[u8]>`, `AsMut<[u8]>`), clones,
  implements `Zeroize` and `ZeroizeOnDrop`, and shows its length alone in `Debug`. Code that passed
  the result where a `&[u8]` goes, indexed it or called `to_vec` compiles as before, code that
  compared two of them with `==` compares their slices (`*a == *b`, which stops at the first
  difference, as before), and code that took the `Vec` out of the `Zeroizing` copies the bytes with
  `to_vec`. The encodings are the same bytes.

### Added

- CI's job `sites` (the repository's `tools/sites`) checks on every push the reading of the code
  that bare-metal 32-bit Arm and riscv64 run (README, "Side channels"): the programs of the job
  `qemu` for `thumbv6m-none-eabi`, `thumbv7m-none-eabi`, `thumbv7em-none-eabihf` and
  `riscv64gc-unknown-linux-musl`, with and without `constant-time`, built again with line tables,
  whose conditional branches, `IT` blocks, divisions, long multiplications, loads and stores at an
  index in a register, jumps through a register and calls of the runtime's arithmetic must come from
  the 1,223 lines by class of `tools/sites/sites.json`, each read and given its reason (rustc
  1.100.1): loops, bounds, lengths, sizes, the instance's parameters, public values and constants,
  the declassified rank of L and the results of comparisons, and in the builds without
  `constant-time` alone the comparison of secret keys with an early exit (`memcmp`). Probes of the
  kernels on secrets (`src/probes.rs` and a module `probes` in `field.rs`, `sample.rs`, `emi.rs` and
  `solve.rs`, compiled only with `--cfg quadric_qruov_probes`, hidden from the API): the reductions
  and operations of `Field` for q = 7, 31 and 127, the masks of the sampler of secret bytes, the
  masks of the elimination and the sums and differences modulo q of key generation, 41 functions
  that pass side-channel-toolkit's `ct-asmcheck` in the 8 builds, which finds the three leaks
  planted among them on every target. With the barriers of `Field::below_q` and of the last
  reduction of the portable evaluation undone, the job fails with branches on the sign of the
  difference at their lines (`thumbv6m-none-eabi`, and riscv64 for the evaluation), and 21 of the
  probes fail on `thumbv6m-none-eabi` (2026-12-17). The probes change no build without the cfg.

### Changed

- The requirement of side-channel-toolkit is 0.2.5 (0.2.3 before). Of what this crate uses, only its
  `wipe` compiles to other code: `wipe` is inlined into its callers, so that a wipe of a length
  known at compile time becomes a few stores, and `wipe_stack` writes the stack with a block of
  assembly of its own and calls nothing (one `rep stosb` on x86 and x86-64, pairs of words on
  AArch64, words and single bytes on 32-bit Arm and RISC-V), where in 0.2.3 and 0.2.4 the fill that
  it called left a frame of saved registers below the area on AArch64. `ct`'s `Mask`, `ctgrind` and
  `dit` compile as before. The toolkit's countermeasures against faults (`fault`), which this crate
  never calls, are assembly from 0.2.5 on, in the toolkit's object file, which the audit reads whole
  in its builds without LTO, and `release` holds `LODS`, which Intel's list does not hold:
  `tools/doit/policy.json` lists that module with the functions that no secret of this crate
  reaches. The inlined wipes move the audit's counts of moves, zeroing instructions and public
  divisions between functions, and 20 lines of `tools/sites/sites.json` came new or with other
  counts, each read and given its reason (1,223 lines by class). CI's job `sites` takes
  `ct-asmcheck` from side-channel-toolkit 0.2.5, which finds the probes of this crate clean and the
  planted leaks on every target. The tests and the known answers (also on rustc 1.95 and on i686),
  the known answers under QEMU (the three boards, riscv64 and 32-bit Arm Linux), ctgrind under
  Memcheck on x86-64 and arm64, and the stack test on x86-64, AArch64 Linux and macOS pass with it
  (2026-12-18).

- The SIMD kernels of the transform's sums, `combine` and `combine_pair` of SSE2 (x86-64 without
  AVX2, and 32-bit x86), AVX2 and NEON in `emi.rs`, assert the bounds of their loads and stores
  themselves: a length that is a multiple of 16, two outputs of one length for a pair, and every
  plane that they read or write within its slice, the arithmetic checked for overflow. They are safe
  functions whose `unsafe` blocks rested on the assertions of their callers, `Emi::combine` and
  `Emi::combine_pair`, which hold at every call, so no build read or wrote out of bounds, but a new
  caller could have. AVX2's `transform`, `evaluate3` and `interpolate3` asserted their bounds
  themselves, but with products and sums that could wrap for a stride near `usize::MAX`, and now
  assert them through the same checked arithmetic. A unit test runs each kernel on planes that just
  fit and checks that an input one byte short, a length of 24, a second output of another length
  and, on NEON, an output one byte short of its last row panic. With them, what LLVM inlines into
  `PublicPrg::new`, which expands the AES key of the public seed, changed in the builds for
  processors with AVX and without AVX2 (`-C target-cpu=sandybridge`): it held moves alone and now
  holds `VANDPS` and `VXORPS`, which are not on Intel's list, so the audit
  (`tools/doit/policy.json`) lists it with the other functions of the public seed, as it lists
  `PublicPrg::fill`. Key generation, which runs these kernels, takes 0.985 to 1.006 times 0.1.8's
  time on an AMD EPYC Milan with AVX2, with SSE2 alone (`--cfg quadric_qruov_backend="sse2"`) and on
  i686, where this version against itself gives 0.985 to 1.013 (eight instances, both versions in
  one program with the calls alternated, every function aligned to 64 bytes, four layouts of the
  heap, rustc 1.100.1, 2026-12-18), and on an Apple M4 0.998 to 1.008 times the time of the same
  tree without the checks, in two runs.

### Fixed

- Key generation branched on secrets on the targets other than x86, x86-64 and AArch64 in 0.1.8,
  whose README said otherwise (0.1.3 to 0.1.7 have one or both of these reductions and made no claim
  for these targets): the portable code of `sub_mod16` and `add_mod16`, which brings the byte
  differences `Gᵀ = P2ᵀ − W'ᵀ` and sums `Zᵀ + Z` of each plane below q, ended with `min(d, d − q)`,
  which LLVM made a branch on `thumbv6m-none-eabi` and `riscv64gc-unknown-linux-musl`, an `IT` block
  on `thumbv7m-none-eabi` and `thumbv7em-none-eabihf` and conditional moves on
  `armv7-unknown-linux-musleabihf`, with and without `constant-time` (rustc 1.100.1). The reading of
  0.1.8 missed it, and that of the job `sites` (above) found it. On these targets the subtraction of
  q now takes a mask through `barrier::opaque_u32_other`, as `Field::below_q` does, and no branch,
  `IT` block or conditional instruction is left there. 32-bit x86 keeps the `min`, a `CMOV`, and the
  release builds of x86-64, i686 and AArch64 compile as before (compared function by function, with
  and without `constant-time`). A unit test checks the new reduction against the remainder on every
  input below 2q for q = 7, 31 and 127, and the first two vectors of each file of known answers pass
  under QEMU on the three bare-metal targets and riscv64.

## [0.1.8] - 2026-12-17

### Added

- The tests and the known answers on targets other than x86 and AArch64, under QEMU (CI's job
  `qemu`): `cargo test --release` on riscv64 and 32-bit Arm Linux (`riscv64gc-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`) in QEMU's user mode, the first 20 vectors of each file of
  known answers among them, and on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on QEMU's MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one
  with a Cortex-M4) the program of `tools/qemu` (not in the package), which checks the first 2
  vectors of each of the thirty files, the second of `qruov1q7l10v740m100shake` signing with L of
  rank below m, with the expanded keys of category 1. `QUADRIC_KAT_VECTORS` in the environment
  limits `tests/kat.rs` to the first vectors of each file, and sets the program's count when it is
  built.
- The audit builds x86-64 for `core2`, `amdfam10`, `bdver2` and `sandybridge` too: 28 builds of x86
  with and without `constant-time`. The builds for `amdfam10` and `sandybridge` keep to Intel's list
  as the others do. Those for `core2` copy values of 80 to 136 bytes (the instance, keys and
  signatures by value, signing's result) with `REP MOVSQ`, which the list does not hold, and those
  for `bdver2` take XOP's compares, multiply-adds, shifts, `VPCMOV` and `VPPERM`, instructions of
  AMD's Bulldozer family alone: the policy's new `processors` pins them in those builds alone,
  counted per function with the other exceptions and not judged, and the README leaves the two
  processors out of its claim.
- The audit's self-test classifies the pins in their builds and out of them, and follows an i686
  function that reads the program counter inline (`call` to the next instruction, `pop`, two
  instructions, then the `add` of the table's offset into `esi`): its calls through a `lea` off the
  table (R_386_GOTOFF) and through the table's entries (R_386_GOT32X) are allowed, and those through
  an immediate that may equal a function's start and through an absolute one (R_386_32) are
  findings. The audit reads relocatable objects, where an operand that names a symbol carries its
  relocation whatever register holds the table, so it takes no immediate for a code address and
  never meets R_386_RELATIVE, a relocation of linked files (quadric-uov's audit, which reads linked
  executables, had to learn both, 2d0f828).

### Changed

- The requirement of side-channel-toolkit is 0.2.3 (0.2.1 before), the version of the repository's
  lock, which quadric-uov 0.2.7 and quadric-mayo 0.2.7 require too. The modules of it that this
  crate uses, `ct`, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.3 as in 0.2.1 but for
  `wipe`, which now clears with `memset` and then an empty block of inline assembly that the
  compiler must take as reading the bytes, where it made volatile writes of eight bytes (the
  optimization barriers behind `ct` gained two items and changed no line). Cargo's hash of this
  crate covers its dependencies' versions, so the audit's records follow the lock with this
  release's code (below).
- On the targets other than x86, x86-64 and AArch64, `Field::reduce` and `Field::reduce_opaque`
  take no product of 64 bits: they fold a value of 32 bits twice at c bits, c the largest multiple
  of k up to 15 (2^c ≡ 1 modulo q = 2^k − 1), which leaves at most 32,771 (c = 15) or 16,399
  (c = 14), then reduce as `reduce16` does, with a product of 32 bits. On 32-bit Arm the product of
  64 bits was a long multiplication on secrets: `UMULL`, which ends early by the size of its
  operands on the Cortex-M3 (table 3-1 of its technical reference manual, ARM 100165_0201), and
  a call of `__aeabi_lmul` on ARMv6-M. x86, x86-64 and AArch64 compile as before. A unit test
  checks the folds against the remainder on every target, and an ignored one on every input of 32
  bits (`cargo test --release --lib fold_and_reduce16_on_every_input -- --ignored`).
- The sums of the evaluation of key generation (`Emi::combine`) on x86 and x86-64 without AVX2 (and
  on 32-bit x86, which has no AVX2 path) are SSE2 code of this crate's (`emi::sse2::combine`, as
  `combine_pair` was in 0.1.5), where the vectorizer chose the instructions of the portable code:
  `EXTRQ` (SSE4a) for the count of a shift with `-C target-cpu=amdfam10`, and AVX's floating-point
  `VANDPS` with `sandybridge` and `bdver2`. The portable module is no longer compiled for x86 with
  SSE2, but with `--cfg quadric_qruov_backend="portable"`. On an AMD EPYC Milan against 0.1.7
  (README, Performance) key generation takes 0.967 to 0.994 times its time on that path and 0.956 to
  0.997 on i686, the expansion of the secret key 0.976 to 0.998, and the AVX2 path, whose code is
  the same but for the placement of generic code, 0.988 to 1.013 in every operation, where
  Cachegrind counts the same instructions as 0.1.7 for the key generation of qruov1q127l3v156m54,
  the cells of 1.013 and 1.010.
- `criterion`, the benchmark's, is a dev-dependency on x86, x86-64 and AArch64 only: its `alloca`
  compiles C for the target, which the tests under QEMU (above) build without.
- The x86 records (`tools/doit/exceptions.json`) take the eight builds of the four processors
  (above), and in the twenty others lose `emi::portable::combine` and its divisions of lengths,
  which no longer compile there. With this release's code the compiler places some generic code of
  the standard library and of the `aes` and `hybrid-array` crates in other functions: the x86-64-v3
  build with `constant-time` counts the two copies of the aes crate's `map` (11 and 115 `vmovaps`)
  as 0.1.7's records did, and the version 0.1.8, which Cargo's hash of the crate covers, moves them
  from the default x86-64-v3 build to the default build for bdver2 (73 and 115), and core's
  constructors of `Zip` with their divisions of lengths move in the builds for znver3, znver4,
  sapphirerapids and i686. Every count is of a class the README admits (moves, zeroing idioms,
  divisions of public lengths). The records made in two directories, the second with a Cargo home of
  another length, are the same bytes, and the AArch64 records did not change.

### Fixed

- The audit (`tools/doit/audit.py`) follows the registers in code that no known path from a
  function's entry reaches, as a landing pad, from that code's start, where it took every register
  there as unknown. With side-channel-toolkit 0.2.3 the builds with fat LTO load `free` from the GOT
  into a register once in a landing pad of `emi::public_p3_with` and call it twice through that
  register, two findings (`indirect call`) that the audit now resolves. The code that the entry
  reaches is judged as before, and the self-test covers both cases.
- On targets without a conditional select, the masks on secrets became branches: on
  `thumbv6m-none-eabi` (Thumb-1) LLVM made the masked subtraction of q in `Field`'s reductions a
  `BMI` or `BPL` on the sign of `r − q` (87 sites with `constant-time`, signing's differences and
  canonical sign among them, and 12 in the echelon form), the selections of the sampler of secret
  bytes branches on its masks and its counts (45 sites), and the last reduction of the portable
  evaluation of key generation branches on the sign (64), and on `riscv64gc-unknown-linux-musl`
  (no Zicond) that reduction a `BLTZ` (46 sites), rustc 1.100.1. The masks now pass optimization
  barriers on the targets other than x86, x86-64 and AArch64 (`barrier::opaque_u32_other`, an empty
  `asm!` on 32-bit Arm and RISC-V, `core::hint::black_box` elsewhere), and no branch, `IT` block or
  conditional instruction on a secret is left in the builds of CI's job `qemu` (the README). x86,
  x86-64 and AArch64 compile as before.
- With `-C target-cpu` set to a processor with AVX but not AVX2 (`sandybridge`, `bdver2`) or with
  SSE4a but not SSSE3 (`amdfam10`), LLVM vectorized loops on secrets with AVX's floating-point
  logic (`VANDPS`, `VORPS`, `VSHUFPS`, a `VXORPS` that zeroes nothing) or with `EXTRQ`: the mask
  and merge of the sampler of secret bytes, the check of an expanded secret key's coefficients and
  the reduction of the echelon form. Barriers keep these loops scalar in those builds alone
  (`barrier::KEEP_SCALAR`), and the comparisons of instances in the keys' `eq` and in
  verification go through `Params::same`, out of line there and named in the audit's policy as a
  function on public values. Every other build compiles as before.

## [0.1.7] - 2026-12-16

### Changed

- Key generation computes P3 with fewer products. P1 being symmetric, it is `L' + L'ᵀ` for L' its
  lower triangle with its diagonal halved (q is odd), so that `P3 = Z + Zᵀ` for `Z = S'ᵀ·(P2 − W')`
  and `W' = L'ᵀ·S'`, entry by entry in the ring. The product `W'ᵀ = S'ᵀ·L'` takes each column from
  the diagonal on, where 0.1.6 multiplied S'ᵀ by the whole P1, and each plane of P3 is the upper
  triangle of `Zᵀ + Z` for `Zᵀ = Gᵀ·S'` and `Gᵀ = P2ᵀ − W'ᵀ`, where 0.1.6 took a dot product of two
  rows of 2V elements for each of its entries. On AVX2 and AVX-512 both products are the kernel of
  the product by P1 of the expansion (the rows of the left side broadcast four bytes at a time
  against the right side laid out by groups of four rows), the tile of the columns from j starting
  at row j of L', the diagonal of L' halved by its layout (`PAVGB`), and S' laid out once for all
  the equations, as the package lays out its products by S'. Elsewhere both are tiles of dot
  products, those of L'ᵀ from the diagonal on. With `constant-time` the instructions on secrets are
  those of 0.1.6 (`VPMADDUBSW` and `VPMADDWD` on x86-64, no VNNI). The keys are the same bytes (the
  known answers). Key generation takes 0.66 to 0.94 times 0.1.6's time on the AMD EPYC 9B14 with
  AVX-512, 0.68 to 0.92 on the AMD EPYC Milan with AVX2, 0.86 to 0.97 on i686 and 0.84 to 0.95 on
  the Apple M4, with and without `constant-time`. With `constant-time` key generation with AES takes
  0.70 to 0.91 times the time of the package's AVX2 build at its best on the AMD EPYC 9B14, where
  0.1.6 took 0.85 to 1.16 (README, Performance).
- The expansion of the secret key, which needs the whole product by P1 for F2, is a function of its
  own (`emi::expanded_matrices`) and no longer evaluates P2, which it never read: 0.92 to 0.99 times
  0.1.6's time.
- The audit's policies name the two functions that took the place of `emi::products_of_keygen`
  (`emi::public_p3_with` and `emi::expanded_matrices`, never inlined so that every build holds them)
  and, among the functions of their own in the LTO build, `vnni::gemm` and
  `vnni::avx512::gemm::without`, which take the products of key generation on AVX2 there, in the
  place of `emi::products_of::with_avx2` and `with_avx512` (and of `with_avx512_vnni` among the VNNI
  kernels of that build). The layouts of P1 for the products by its lower triangle
  (`layout::upper_rows`, whose masked merges compile to `ANDPS` and `ORPS`, and `vnni::lower_vnni`,
  gathered by `VPGATHERQD` with AVX-512 as target features) join the functions on public values. The
  records (`tools/doit/exceptions.json`, `tools/doit/exceptions-aarch64.json`) count the divisions
  of public lengths of the new functions, the plain moves and zeroing idioms of
  `layout::transpose_square`, which transposes the products Zᵀ (secret) by blocks of 16 × 16 bytes,
  the `VPDPBUSD` and `VPDPWSSD` of the products in the builds without `constant-time`, one more
  `FMOV` to a general register (the AES key schedule of the public seed) in the LTO builds for
  macOS, and the moves, zeroing idioms and divisions that the compiler placed in other functions,
  each reviewed.
- Verification on x86-64 processors with AVX2 but without AVX-512 VBMI2 takes the rejection
  sampling of P1 and P2 into its dot products (`sample::dot_public`): each block of 32 bytes of a
  stream takes its replacements in registers and goes into `VPMADDUBSW` with the products of the
  signature at its place, never stored and read again, and for q = 127 a pair of blocks with at
  most one byte to reject (91 % of the pairs) takes that byte's replacement by one broadcast. The
  in-place sampler of key generation and signing is 0.1.6's, and processors with VBMI2 keep their
  sampler and VNNI dot products. AES-128-CTR keeps its counters in a register on AES-NI and on VAES
  with 256-bit registers too (`PADDD`, `PSHUFB`, one `PXOR` with the first round key that holds the
  stream's index), as on 512-bit ones, where 0.1.6 built each counter block from its words: 16
  instructions a block on AES-NI where 0.1.6 took 21. On the AMD EPYC Milan verification of
  qruov1q127l3v156m54aes takes 0.88 times the time of the package's AVX2 build, where 0.1.6 took
  1.12 to 1.15 times, and verification takes 0.75 to 0.91 times 0.1.6's time with AES and 0.97 to
  1.00 with SHAKE, signing 0.95 to 1.00 (README, Performance). On the Apple M4, whose functions of
  verification compile to 0.1.6's instructions, verification of qruov1q127l10v540m60aes takes 1.011
  to 1.018 times 0.1.6's time, most likely the placement of the code. The outputs are the same
  bytes (the known answers, and the new unit tests against the sampler and the dot product over the
  integers).
- On x86-64 the products of key generation by tiles (`emi::products`) are the portable code's alone:
  where the processor has AVX2 their callers take `vnni::gemm`, so the entry points of the AVX2 and
  AVX-512 tiles and those tiles (`Dots::tile4` of the `Avx2`, `Avx512` and `Avx512Vnni` backends)
  are gone. Their unit tests cover the paths that remain.
- The audit's policies name the functions of the fused products of verification
  (`sample::packed::dot_avx2` with the samplers of public bytes, `sample::dot_public`,
  `sample::fuses`, the expansion's `dot`, `raw`, `dot_p1` and `dot_p2`) among the functions on
  public values, and `Expander::hold`, which computes the groups of SHAKE streams of the public
  seed, with PRG_pk.
- The driver of the instruction audit (`tools/doit/driver`) is a member of the repository's
  workspace, not a default one, and has no lock of its own. In a workspace of its own, Cargo hashed
  the absolute path of this crate into the metadata of both crates, and the compiler's placement of
  some functions followed the hash: on an AMD EPYC Milan (rustc 1.100.1) the x86 records of 0.1.6's
  tree came out different in two directories, in the two copies of the aes crate's `map` that
  0.1.6's records moved between builds, and one of the two directories gave CI's records entry for
  entry. As a member, the x86 and AArch64 records are the same bytes in two directories with two
  Cargo homes. The audit refuses a driver outside the workspace, CI's weekly job no longer updates a
  lock of the driver, and the records (`tools/doit/exceptions.json`,
  `tools/doit/exceptions-aarch64.json`) are made in this layout. Cargo's hash covers the crate's
  version too: with 0.1.7 the compiler places those two copies, with their 11 and 115 moves
  (`vmovaps`), in the x86-64-v3 build with `constant-time` as well as in the default one, where the
  same tree at 0.1.6 had them in the default build alone, and the x86 records count them in both.
- The README's figures against the package's AVX2 build on the AMD EPYC 9B14 and of the stack
  (Performance) are this version's, measured on 2026-12-16.

## [0.1.6] - 2026-12-15

### Added

- `Backend` and `Backend::selected`, which tell which code computes the products of F_q on the
  running processor (`NeonDot`, `Neon`, `Avx512`, `Avx2`, `Sse2`, `Portable`), with `Backend::name`
  and `Display`, as quadric-uov's and quadric-mayo's. The crate's documentation gains a section on
  the backends, which also says how the expansion of the public seed and SHAKE choose their code,
  and the constant-time check prints the backend it runs.

### Changed

- Signing with ℓ = 10 lays out P1 and P2 of each equation (the symmetric matrix from its upper
  triangle, the transpose of P2) in functions of their own, never inlined, whose copies of whole
  elements check no bound in their loops. Cachegrind counts 0.859 to 0.871 times 0.1.5's
  instructions for signing with ℓ = 10 and AES and 0.922 to 0.926 with SHAKE (x86-64 with AVX2), and
  the same count for the other operations (one cell 0.9999). Signing with ℓ = 10 takes 0.89 to 0.94
  times 0.1.5's time with AES and 0.94 to 0.96 with SHAKE on the Apple M4, 0.92 to 0.93 and 0.96 on
  the AMD EPYC Milan with AVX2, 0.89 to 0.90 and 0.93 on the AMD EPYC 9B14 with AVX-512, and 0.95
  and 0.99 on i686, with and without `constant-time`. In 0.1.5 the transpose, inlined into
  `qr::sign_system`, took one instruction an element more than in the code before its last change, a
  reload of a value of the caller that the register allocator had placed in its loop.
- The audit's records (`tools/doit/exceptions.json`, `tools/doit/exceptions-aarch64.json`) count the
  divisions of public lengths of the new functions and of the helpers they instantiate, and the
  plain moves, zeroing idioms and divisions that the compiler placed in other functions once the
  crate had more of them, each reviewed against 0.1.5's counts.
- The README's figures of the AVX-512 code (Performance) are those of 0.1.5 as published, measured
  again on the AMD EPYC 9B14 (2026-12-14), where the entry of 0.1.5 below gives its code before the
  last changes. Against 0.1.4 the default build takes 0.67 to 0.87 of the time of key generation
  with AES and 0.58 to 0.75 with SHAKE, of signing 0.74 to 0.88 and 0.48 to 0.70, of verification
  0.64 to 0.77 and 0.42 to 0.57, and with `constant-time` 0.92 to 0.97 and 0.69 to 0.85, 0.80 to
  0.90 and 0.49 to 0.70, 0.64 to 0.79 and 0.42 to 0.57. Against the package's AVX2 build at its best
  the default build takes 0.22 to 0.51 of its time with SHAKE, and with AES 0.76 to 0.94 for key
  generation, 0.67 to 0.96 for signing and 0.46 to 0.82 for verification. With `constant-time` key
  generation with AES takes 1.08 to 1.17 times its time with ℓ = 3 and 0.86 to 1.02 with ℓ = 10, the
  rest 0.22 to 0.99. Against its own AVX2 code the AVX-512 code takes 0.67 to 0.86, 0.74 to 0.88 and
  0.63 to 0.76 with AES and 0.56 to 0.75 with SHAKE (each side at its best heap layout).
- The requirement of side-channel-toolkit is 0.2.1 (0.2 before). The modules of it that this crate
  uses, `ct`, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.1 as in 0.2.0, the version of
  the repository's lock before, and the crate takes the same features of it.
- In CI's x86-64-v3 builds of the audit, the copies of the `map` of the `aes` crate's arrays of
  eleven round keys, with the 11 and 115 moves (`vmovaps`) of its `broadcast_keys`, are in the
  default build and no longer in the constant-time build, the other way round from 0.1.5's: the same
  code, which the compiler places in one build or the other as the inputs of the builds change
  (`tools/doit/exceptions.json`).

### Fixed

- The documentation of the private items (`cargo doc --document-private-items`) builds without
  warnings on every target and with each `--cfg quadric_qruov_backend`: 14 links to items of
  other targets, of another configuration or of the tests are code spans, and CI checks it.

## [0.1.5] - 2026-12-14

### Changed

- On x86-64 processors with AVX-512 F, BW and VL (detected at run time with the feature `std`), the
  hot loops of the products are compiled once more with those features, besides the AVX2 and the
  portable instances, and their dot products and tiles of four rows by four take 64 bytes a step on
  512-bit registers (`VPMADDUBSW` and `VPMADDWD` by ones, the last bytes by one masked load, the
  sixteen accumulators of a tile in registers): the products of signing with ℓ = 10, of the last
  product of key generation and of the echelon form. Key generation's product of S'ᵀ by P1 takes
  tiles of four rows and 32 columns, and signing's products with ℓ = 3 sixteen columns a register,
  the sums stored by `VPMOVDB`.
- Without the feature `constant-time`, those products take `VPDPBUSD` (AVX-512 VNNI) on secrets
  too where the processor has it, detected at run time with the rest: the dot products and tiles of
  the hot loops, key generation's product of S'ᵀ by P1 and signing's products with ℓ = 3, each
  step one instruction for `VPMADDUBSW`, `VPMADDWD` and `VPADDD`. `VPDPBUSD` is not on Intel's list
  of data-operand-independent-timing instructions (whose timing Intel describes on Ice Lake and
  later only with DOIT mode enabled, lets software assume on the processors before, Skylake-SP and
  Cascade Lake with AVX-512 among them, and which says nothing of AMD's), and Intel does not
  describe its timing. The feature `constant-time` now plays the part of Arm's DIT on x86-64: those
  kernels do not exist with it, and where VNNI is a target feature of the build the sums of
  `VPMADDWD` pass through an optimization barrier, so that LLVM cannot fuse them with an addition
  into `VPDPWSSD` (elsewhere no function on secrets of a build with `constant-time` has VNNI).
- The repository's `tools/doit/audit.py` (Python's standard library and `objdump`, compile only, not
  in the package) checks the instructions on secrets against Intel's list in twenty release builds:
  x86-64 for six target processors (`-C target-cpu=x86-64`, `x86-64-v3`, `x86-64-v4`, `znver3`,
  `znver4`, `sapphirerapids`), i686 for three (the default, `znver3`, `haswell`) and x86-64 for the
  default processor with one codegen unit and fat LTO, each with the default features and with
  `constant-time`, of a driver (`tools/doit/driver`) that calls every operation on secrets from a
  crate of its own, at the versions of the repository's `Cargo.lock`. It reads the objects that
  cargo builds (every codegen unit of each rlib, which must come from one compilation, or with LTO
  what the driver's functions reach in the one object of a static library), never `--emit asm`,
  which compiles one codegen unit. The functions on public values are named in
  `tools/doit/policy.json`, each group with its reason (a function that the compiler merged with
  others is public only if all its names are), and the exceptions (divisions of public lengths,
  calls and tail calls of compiler_builtins' divisions included, the unmasked `VMOVUPS` and
  `VMOVAPS`, the zeroing idiom of `VXORPS`, one jump table on public values, VNNI without
  `constant-time`, and the memory forms of SSE2's `MOVSD`, below) are counted per build and function
  against `tools/doit/exceptions.json`. A masked form of those moves is a finding unless the policy
  admits it for a function by name. Objdump's `movsd` is SSE2's scalar move of double precision
  (XED's MOVSD_XMM: the list's MOVSD is the string move), which LLVM uses for the 8-byte pieces of
  memory copies and zero fills in the two builds of i686 for its default processor (564 in 50
  functions of each, which no barrier or listed instruction can replace): its memory forms, the
  legacy encoding of `VMOVSD`, which is on the list, are admitted as plain moves and counted, and
  its register-to-register form (a merge) and `cmpsd` are findings. An instruction with LOCK is
  XED's locked one (`lock add` is ADD_LOCK, not on the list), a string instruction with REP takes
  the size of its operand, and the bytes of each instruction tell EVEX's VPCMP{B,W,D,Q} with an
  immediate, which objdump prints as `vpcmpeqd` and its kin, from the listed VPCMPEQ{B,W,D,Q}. A
  call or jump through a register counts as direct only where the relocation that put the address
  there gives an address (a `mov` from the GOT, a `lea` of the symbol, AArch64's `add`, `adr` or
  `ldr` from the GOT), one through memory only through the GOT's entry of a symbol, without an index
  register. A line of objdump's listing that it cannot read is a finding (it reads the
  pseudo-prefixes `{vex}` and `{evex}`), and so is, in every function of a build (with LTO every
  function reached), where the upper halves of YMM0 to YMM15 or ZMM0 to ZMM15 may be dirty (no
  `VZEROUPPER` after an instruction on them): legacy SSE, a return from a state that the function
  dirtied itself, an indirect call, and a call or jump out of the build but to the panics (let be)
  and to the C library's `memcpy` and its kin (counted), a call or jump to another function of the
  build checking that one from a dirty entry. That is a cost of time on Intel's processors that the
  timing on AMD's does not show, none in these builds. With `--aarch64` it checks eight release
  builds (`aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, with Cargo's profile and with fat
  LTO, with and without `constant-time`) against the data-independent-time instructions of Arm's
  architecture manual (`tools/doit/arm-dit-list.txt`, 541 mnemonics from DDI 0487 M.d, C6.2 and
  C7.2), with the toolchain's `llvm-objdump`, counting `FMOV` to and from general registers and
  between vector registers (apart), `UDIV` and `MRS` and `MSR` of DIT against
  `tools/doit/exceptions-aarch64.json` (another system register, or an operand of SVE or SME, is a
  finding). It fails closed (exit 2): a scrubbed environment (`RUSTC`, `RUSTC_BOOTSTRAP` and
  `RUSTUP_TOOLCHAIN` too, the toolchain being rustup's default or `--toolchain`), the compiler, the
  profile and the flags pinned, each build in an empty target directory with `--locked`, every crate
  from crates.io's registry but this crate and the driver, from the repository, the driver's lock
  holding `Cargo.lock`'s versions, sources and checksums, every name of the entries of the policy's
  `required` that concern a build and a match for each of their patterns (the LTO builds with
  entries of their own), and a failed self-test. Those builds are clean. Builds for `amdfam10`
  (SSE4a), `bdver2` (XOP, AVX without AVX2), `sandybridge` (AVX without AVX2) and `core2` (SSSE3
  without SSE4.1), tried once, are not: on secrets the compiler takes `EXTRQ` in three functions for
  `amdfam10`, XOP's multiply-adds, permutes, shifts and compares and AVX's `VANDPS`, `VORPS`,
  `VSHUFPS` and a `VXORPS` that zeroes nothing in 23 for `bdver2`, those of AVX in 8 for
  `sandybridge`, and `rep movsq` (XED's REP_MOVSQ, not on the list) in 29 for `core2`. Their
  hardening is open. Others are not audited: other feature sets, builds without `std` with target
  features, the backends of `--cfg quadric_qruov_backend`, other profiles (thin LTO, fat LTO with
  other processors, debug info or line tables), processors, compilers or versions of the
  dependencies, operations the driver does not call, the caller's generator, and the C library's
  `memcpy`, `memset` and `bcmp`. To pass, the code on secrets changed where LLVM chose instructions
  not on the list with those target features (rustc 1.100.1): optimization barriers (an empty `asm!`
  with the value in a register, `src/barrier.rs`, on x86 and x86-64, nothing elsewhere) on the
  scalars of the loops of the sampler of secret bytes wherever the target's features go beyond the
  baseline of x86-64 and i686 (where the compiler took `VPMINSD`, `VPCMPNEQD` or `BEXTR` for them
  with SSE4.1, AVX, BMI1 or AVX-512), of the coefficient planes of secret vectors (`VPERMT2B`), of
  the products in the ring on secrets (`VPDPWSSD`), whose bytes are now loaded one by one (`BEXTR`),
  and of the reductions with side-channel-toolkit's selection (`SHUFPS` on i686), the diagonal of
  the secret products of signing with an expanded key written without bounds checks, which LLVM had
  gathered (`VMOVMSKPS`, on public indices), the trace map's permutation as a table (`VBLENDVPS`,
  `VMOVMSKPS` on i686), the transform of key generation on x86 and x86-64 without AVX2 in SSE2
  intrinsics (`INSERTQ`, `SHUFPS`, `VMOVW`), the dot products of the portable path on x86 and x86-64
  as SSE2 intrinsics (`PMADDWD`, its sums behind a barrier with `constant-time` where VNNI is a
  target feature, where a barrier on each product had kept them scalar), and the detection of the
  processor's features and the constants of the field in functions of their own, never inlined
  (`BEXTR`, `BSR`, `LZCNT`, `DIV` on public values).
- What 0.1.4 had, by the same audit of its sources: its default builds (x86-64 and i686, with or
  without `constant-time`) applied no instruction off the list to a secret, the ones off it in its
  functions on secrets taking public values (`BSR` on q and on lengths, `VMOVMSKPS` on the bounds
  checks of public indices, on i686 `MOVLPS` of the constants of the transform's tables). Its
  builds for other target processors did, as its docs' advice of `-C target-cpu=native` for builds
  without `std` would give: with `x86-64-v3` `VPMINSD` in the sampler of secret bytes and `VXORPS`
  in the `shake` crate's absorption of the secret seed, with `znver4` or `sapphirerapids` also
  `VPCMPD` in that sampler, `VPERMT2B` on the coefficient planes of secret vectors, `VMOVW` in the
  portable transform, and `VPDPWSSD` fused in the products of key generation and signing. On
  AArch64, by the audit's `--aarch64` of its sources: its builds with Cargo's release profile moved
  only public values by `FMOV` (general) in the functions on secrets (the field's constant m16, the
  key schedule of the public seed, decoding's check), as this version does, but its builds with one
  codegen unit and fat LTO, Linux and macOS, applied `FMOV` to secrets in the products of the ring
  of signing with an expanded key (a secret coefficient and a running sum moved into vector
  registers), the sites this version keeps in general-purpose registers.
- SHAKE256 (the secret seed, the randomness of signing, the message, the salts) is a sponge of this
  crate's own with its own Keccak-f\[1600\] in general-purpose registers, so that no secret reaches
  the `shake` or the `keccak` crate: the `shake` crate's absorption became `VXORPS` on the secret
  seeds (`-C target-cpu=znver4` and others), and `keccak` 0.2.3, which a user's build resolves,
  chooses its permutation at run time, unaudited. It absorbs a lane at a time, and a part of a lane
  by a copy (a loop of shifts became vector code on AArch64 whose sum left by `FMOV` to a general
  register, not covered by DIT). Wiped on drop with the feature `zeroize`. The `shake` crate keeps
  SHAKE128 of the public seed.
- The crate's own Keccak-f\[1600\] for SHAKE256 is a copy of the `keccak` crate's portable code
  (version 0.2.3, named in the NOTICE, changed: specialized to 64-bit lanes and 24 rounds, the
  choice of the last round constants with `last_chunk` removed) and on x86 and x86-64 is compiled
  once more with BMI1 and BMI2 (`ANDN`, `RORX`, on Intel's list), chosen at run time with the
  feature `std` and by the target's features without it, as the `keccak` crate does from version
  0.2.3 on: Callgrind counts the same instructions for it as for that version's on Zen 3 (its first
  form, the loops without BMI, about 1.4 times as many). The barriers of the sampler of secret bytes
  stand wherever the target's features go beyond the baseline of x86-64 and i686 (SSE3 and every
  extension after it that rustc reports), and those of the sums of `VPMADDWD` and of the last
  products of the SSE2 and AVX2 dot products with `constant-time` where VNNI is a target feature,
  which the audit checks in both kinds of build (the baseline builds of x86-64 and i686 leave those
  loops to the vectorizer, whose instructions there are on the list). The SSE2 dot product takes the
  even and the odd bytes by `PAND` and `PSRLW` where it unpacked them (below). The backend detected
  is kept for the next calls, and the sampler of public bytes takes its code from its caller, chosen
  once per expansion of the public seed (it detected the backend for each stream, about 1,800
  instructions an operation).
- SHAKE128 of the public matrices runs Keccak-f[1600] with AVX-512 VL on the four states of the AVX2
  registers: `VPROLQ` for each rotation (three instructions with AVX2), `VPTERNLOGQ` for χ and for
  the sums of θ, about half the instructions of a round, 1.79 to 1.81 times faster at the lengths of
  the instances. Each path has a function of its own with its permutation inlined, so that the frame
  of either holds no spills of the other.
- AES-128-CTR of the public matrices with VAES on 512-bit registers, four blocks a register, the
  counters kept in a register and made big-endian by one `VPSHUFB`: 19.8 to 22.1 GB/s against 14.7
  to 15.2 for VAES on 256-bit registers (most of the gain is the counters: 18.7 to 19.2 GB/s with
  them on 256-bit registers, a test-only measurement).
- The rejection sampling of public bytes (P1, P2 and verification's hash t) with AVX-512 VBMI2: the
  tail packed by `VPCOMPRESSB` of each block of 64 bytes, and each block of 64 bytes of the head
  given its replacements by one `VPEXPANDB`, the counts by `POPCNT` of the masks.
- Verification's dot products, of public values, by `VPDPBUSD` with AVX-512 VNNI, four accumulators
  of 512 bits.
- `--cfg quadric_qruov_backend="avx2"` keeps the AVX2 code on processors with AVX-512.
- x86-64 without AVX2 and i686 (with SSE2) take SSE2 code for the products and for the transform of
  key generation: the dot products by `PMADDWD` on the even and the odd bytes (`PAND`, `PSRLW`, two
  shifts and two ANDs where unpacking them took four shuffles), the sums of each `PMADDWD` behind a
  barrier with `constant-time` where VNNI is a target feature, where 0.1.4 left them to the
  vectorizer. Against 0.1.4's portable path on those processors this version takes 0.63 to 1.01 of
  the time (x86-64, EPYC Milan with the path forced, the one cell above 1.00 code that the
  constant-time build shares at 0.93) and 0.73 to 1.00 (i686), where a barrier on each product of
  the portable code, which the audit needed, had taken 1.5 to 3 times as long. `--cfg
  quadric_qruov_backend="sse2"` keeps that code on processors with AVX2 (AES-NI without VAES, one
  Keccak stream at a time, as there), for its tests and comparisons, and `--cfg
  quadric_qruov_backend="portable"` forces the portable code on x86 too, which the audit does not
  cover.
- On AArch64 the products of the ring on secrets (signing with an expanded key: the pairs of
  vinegar variables) keep each product and each sum in a general-purpose register behind an
  optimization barrier: built with one codegen unit and fat LTO, LLVM vectorized them, moving
  secret products into vector registers by `FMOV` (general), which DIT does not cover (DDI 0487
  M.d, C7.2.157), in the Linux and the macOS builds. The builds with Cargo's release profile had
  none.
- The crate docs suggested `-C target-cpu=native` for builds without `std`. With VNNI or VBMI among
  the target features of the whole crate, as that gives on processors with AVX-512, LLVM chose
  instructions on secrets that are not on Intel's list (`VPDPWSSD`, `VPERMT2B`), in the AVX2 code of
  0.1.4 too. They now suggest `-C target-feature=+aes`, or `-C target-cpu=x86-64-v3` and up for the
  vector code, and say that the audit builds with `std`, so not those builds.
- Against 0.1.4 from crates.io (2026-12-13, the two in one program, alternated call by call, the
  medians, final ÷ 0.1.4): with AVX-512 (an AMD EPYC 9B14 in a Google Cloud c3d-standard-8, all 30
  instances, where 0.1.4 runs its AVX2 code, measured before the last changes to SHAKE256's
  permutation and to the barriers) the default build takes 0.67 to 0.87 of the time of key
  generation with AES and 0.58 to 0.75 with SHAKE, of signing 0.77 to 0.88 and 0.50 to 0.68, of
  verification 0.63 to 0.78 and 0.42 to 0.57, and with `constant-time` 0.94 to 0.96 and 0.61 to
  0.85, 0.82 to 0.92 and 0.50 to 0.70, 0.63 to 0.78 and 0.43 to 0.57. Without AVX2 (the `sse2` cfg
  against 0.1.4's portable path, EPYC Milan, each side at its best of four heap layouts) 0.63 to
  1.01, with and without `constant-time` (the 1.01 is code that the constant-time build shares at
  0.93). On the Apple M4 0.99 to 1.01, with `constant-time` 0.98 to 1.01. With AVX2 (EPYC Milan,
  2026-12-14, each side at its best of eight heap layouts, sixteen for the SHAKE instances) 0.987 to
  1.011, 1.0005 on average (verification 0.999), where Cachegrind counts 1.0001 to 1.0032 times
  0.1.4's instructions (the sponge, the dispatch and the loops that LLVM chose, verification and
  signing with ℓ = 3 0.07 to 0.32 % more, signing with ℓ = 10 0.03 to 0.11 %, the detection of the
  backend for each public stream gone), and on i686 (the best of four layouts) 0.744 to 0.998, every
  cell below 1.000. Against the package's AVX2 build at its best on the c3d (its `-march=native`
  build multiplies its secrets by `VPDPBUSD`), the default build takes 0.22 to 0.51 of its time with
  SHAKE, and with AES 0.76 to 0.96 for key generation, 0.69 to 0.97 for signing and 0.46 to 0.83 for
  verification, and with `constant-time` key generation with AES takes 1.09 to 1.19 times its time
  with ℓ = 3 and 0.87 to 1.04 with ℓ = 10, the rest 0.22 to 1.00.
- The deepest stack on x86-64: key generation 13,536 bytes with AVX-512 (under Intel's emulator) and
  with AVX2, signing 4,776 and 4,792, signing with an expanded key 4,840 on both (0.1.4 with AVX2:
  13,672, 4,984 and 4,488).
- The requirement of side-channel-toolkit is 0.2 (0.1.8 before). The modules of it that this crate
  uses, `ct`, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.0 as in 0.1.10, the version
  of the repository's lock before, and the crate takes the same features of it.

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
