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
  runs for this crate off x86, block-buffer 0.12.3, hybrid-array 0.4.16, cpufeatures 0.3.2 and rand
  0.10.5 among 13 packages. This crate's code is the same. keccak 0.2.4 unrolls the rounds of its
  software permutation, which moves what LLVM inlines on the boards and riscv64: 15 lines of
  `tools/sites/sites.json` came new or with other counts (586 lines by class), each read from its
  instructions and given its reason, none on a secret (the checks of the sizes of `sign_core`'s
  allocations and the releases of its buffers, the sponge's absorption of the message, the
  verification with a compressed public key, the `aes` crate's loop over counter blocks), the
  records the same with Cargo homes of 19 and 108 characters. The instruction audits of x86 and
  AArch64 pass with their records unchanged. On an Apple M4 key generation, signing and verification
  of uov-Ip and uov-Is take 0.993 to 1.001 times their time with keccak 0.2.2, against 0.990 to
  1.004 for a build against itself (30 rounds alternated, 2026-12-19). On x86 this crate runs its
  own sponge.
- The repository's `Cargo.lock` takes side-channel-toolkit 0.2.6, which quadric-mayo 0.3.1 and
  quadric-mqom 0.2.1 require (this crate requires 0.2.5 still). The modules of it that this crate
  uses, `ctgrind`, `dit` and `wipe`, are those of 0.2.5 but for `ctgrind`'s marks for
  `ct-asmcheck`, which only a build with `--cfg side_channel_toolkit_asmcheck` compiles, so this
  crate's code is the same. Six lines of `tools/sites/sites.json` name the toolkit's `wipe.rs` by
  its path in the registry, which is 0.2.6's now, the same file. The records of `tools/sites` and
  of the instruction audits are otherwise the same, with Cargo homes of 19 and 109 characters, and
  CI's job `sites` takes `ct-asmcheck` from side-channel-toolkit 0.2.6, which finds the probes of
  this crate clean and the planted leaks on every target (2026-12-20).

### Fixed

- The README gave the version as 0.2. It gives none now.

## [0.3.0] - 2026-12-19

### Changed (breaking)

- `SecretKey::to_bytes` and `CompressedSecretKey::to_bytes` return `SecretBytes`, a type of this
  crate, instead of zeroize's `Zeroizing<Vec<u8>>`, so this version is 0.3.0. `SecretBytes` holds
  the same bytes and wipes them over their whole allocation when it is dropped, whatever the
  features, by side-channel-toolkit's `wipe` (`memset` and an optimization barrier where the target
  has inline assembly, volatile writes of eight bytes elsewhere), where `Zeroizing` wrote them one
  byte at a time: dropping the 2,801,024 bytes of a secret key of uov-V takes 65 to 68 µs, where it
  took 887 to 890 µs (the wipe and the release of the allocation, medians of 41 rounds in each of
  three runs on an AMD EPYC Milan, side-channel-toolkit 0.2.3 against zeroize 1.9.2, 2026-12-17). It
  reads as a slice of bytes and changes in place (`Deref<Target = [u8]>`, `DerefMut`, `AsRef<[u8]>`,
  `AsMut<[u8]>`), clones, implements `Zeroize` and `ZeroizeOnDrop`, and shows its length alone in
  `Debug`. Code that passed the result where a `&[u8]` goes, indexed it or called `to_vec` compiles
  as before, code that compared two of them with `==` compares their slices (`*a == *b`, which stops
  at the first difference, as before), and code that took the `Vec` out of the `Zeroizing` copies
  the bytes with `to_vec`. The encodings are the same bytes.

### Added

- CI's job `sites` (the repository's `tools/sites`, README, "What is tested" and "Side channels"):
  the bare-metal programs of the job `qemu` for `thumbv6m-none-eabi`, `thumbv7m-none-eabi` and
  `thumbv7em-none-eabihf` and the known answers for `riscv64gc-unknown-linux-musl`, built again with
  line tables, with and without `constant-time`, may have their conditional branches, `IT` blocks,
  divisions, long multiplications, jumps through a register, indexed loads and stores and calls of
  the runtime's arithmetic and comparisons only at the lines of `tools/sites/sites.json`: 590 lines
  by class, each read with its reason (181 sizes of allocations, 129 loops, 111 lengths, 98 checks
  of bounds, 31 parameters of the sets, 16 public values, 11 constants, 3 values revealed on
  purpose, and 10 lines on secrets that the builds without `constant-time` have by design). Probes
  of the kernels on secrets (`src/probes.rs`, compiled only with `--cfg quadric_uov_probes`, which
  `tools/qemu` and a test of `tests/kat.rs` then link) pass side-channel-toolkit's `ct-asmcheck` on
  the four targets, 10 without `constant-time` and 16 with it, and three probes with a leak planted
  on purpose fail it. Without the optimization barrier of `opaque::mask` the check fails, with new
  branches at the masks of the products.

### Changed

- The requirement of side-channel-toolkit is 0.2.5 (0.2.3 before). Of what this crate uses, only its
  `wipe` compiles to other code: `wipe` is inlined into its callers, so that a wipe of a length
  known at compile time becomes a few stores, and `wipe_stack` writes the stack with a block of
  assembly of its own and calls nothing (one `rep stosb` on x86 and x86-64, pairs of words on
  AArch64, words and single bytes on 32-bit Arm and RISC-V), where in 0.2.3 and 0.2.4 the fill that
  it called left a frame of saved registers below the area on AArch64. `ctgrind` and `dit` compile
  as before. The inlined wipes move code between functions: the pins of the two i686 builds of the
  audit move four memory forms of `MOVSD` from each of `sign_inner`, `SecretKey::from_seed_inner`
  and `keygen_inner` into the wipe of `SecretKey` (`zeroize` and its drop), and 16 lines of
  `tools/sites/sites.json` came new or with other counts, each read and given its reason (590 lines
  by class). CI's job `sites` takes `ct-asmcheck` from side-channel-toolkit 0.2.5, which finds the
  probes of this crate clean and the planted leaks on every target. The tests and the known answers
  (also on rustc 1.95 and on i686), the known answers under QEMU (the three boards, riscv64 and
  32-bit Arm Linux), ctgrind under Memcheck on x86-64 and arm64, and the stack test on x86-64,
  AArch64 Linux and macOS pass with it (2026-12-18).

## [0.2.7] - 2026-12-17

### Added

- The tests and the known answers on targets other than x86 and AArch64, under QEMU (README, "What
  is tested", and `tools/qemu/README.md`), where the forms that 0.2.5 gave these targets (the
  products by constants written as shifts, the masks, the barriers of `opaque`) and the portable
  tables of the default build had compiled but never run. CI's job `qemu` runs the crate's unit
  tests, refusals, doctests and the first 20 vectors of every file of known answers on riscv64 and
  32-bit Arm Linux in QEMU's user mode (`riscv64gc-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`, static musl programs that rust-lld links), and the first five on
  bare-metal 32-bit Arm, where `tools/qemu`, a program of the workspace that the package leaves out,
  makes the checks of `tests/kat.rs` on QEMU's MPS2 boards (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on a Cortex-M3, `thumbv7em-none-eabihf` on a Cortex-M4), each with and
  without `constant-time`. All pass, and all 100 vectors of every file in user mode as well
  (2026-12-16, QEMU 8.2.2 on an AMD EPYC Milan: the known answers took 244 s on riscv64 by default
  and 717 s on 32-bit Arm with `constant-time`). `QUADRIC_KAT_VECTORS` limits `tests/kat.rs` to the
  first vectors of each file. Their divisions and long multiplications, whose time may depend on
  their operands on these cores, take only lengths and sizes (README, "Side channels").

### Changed

- The requirement of side-channel-toolkit is 0.2.3 (0.2.1 before). Its `wipe` now clears with
  `memset` and then hands the bytes to an empty block of inline assembly that the compiler must take
  as reading them, where it made volatile writes of eight bytes, and a wipe of 4 KB to 164 KB is two
  to five times faster (its issue #1). This crate's `Scratch` and `SecretVec` buffers, its secret
  keys (`wipe::wipe` and `wipe_vec`) and its wipe of the stack go through it, while the
  multiplication tables in a `Secret` keep their two volatile writes of sixteen bytes each, and the
  state of the sponge zeroize's volatile writes, a word at a time. The other modules that it uses,
  `ctgrind` and `dit`, have the same source in 0.2.3 as in 0.2.1. With LTO the new wipe is inlined:
  the four x86 builds of the audit with LTO have no `fill_raw`, and the drops of `Scratch`,
  `SecretVec<u8>` and `CompressedSecretKey` and `Evaluation::finish` are part of their callers, five
  functions fewer to check in each (their code checked there), and the two AArch64 builds with LTO
  six fewer, their pins unchanged. So the pins change in the two i686 builds with LTO only, in their
  `MOVSD` loads and stores (340 in 28 functions where 0.2.6 had 360 in 30): the drop of a secret key
  wipes its 32-byte seed by four `MOVSD` stores there. In the two x86-64 builds with LTO, LLVM holds
  the address of `memset` in a register in three functions, the drop of a secret key and the signing
  with an expanded key over either field (nine calls), as it holds `memcpy`'s and `free`'s in
  others: the audit follows each such register back along every path to its load from the slot of
  the global offset table that a dynamic relocation names, so these calls resolve to `memset` (rustc
  1.100.1).
- The audit of the instructions applied to secrets builds `core2`, `amdfam10`, `bdver2` and
  `sandybridge` too, thirty builds (README, "Side channels"), and an exception of
  `tools/doit/allow.txt` may name a build. `amdfam10` held nothing beyond the admissions. With
  `constant-time`, `sandybridge` and `bdver2`, processors with AVX and without AVX2, held `VANDPS`,
  `VXORPS`, `VSHUFPS` and `VMOVLPS` on integers in five functions: LLVM had gathered the eight or
  four terms of each product of the portable path into vector registers to add them up, and on
  `bdver2` made its masks with XOP's `VPSHAQ`. The sums and the masks of `swar::mul8`, `mul16` and
  `masks` of both fields now pass through optimization barriers on x86, the identity elsewhere. The
  builds without `constant-time` compile as before, and those with it differ in the functions that
  hold the portable products: `swar::madd` and `solve_in`, the dispatch of `Backend::madd_table` and
  the public map's `Evaluation::add_row`, whose portable arms changed and whose spills moved, and
  the solvers of uov-Is with SSSE3, AVX2 and AVX-512, which scale one element of the right-hand side
  by the portable product and now make its masks in general purpose registers (x86-64 and x86-64-v3,
  rustc 1.100.1). The pins and the functions checked of 0.2.6's twenty-two builds and of the AArch64
  builds were the same with side-channel-toolkit 0.2.2 (0.2.3 changes those of the builds with LTO,
  above). XOP's compares, shifts and select in `bdver2`'s builds (18 functions) and the copies of 72
  to 88 bytes by `rep movsq` in `core2`'s (13 functions) are left out of the README's claim, pinned
  per function and not judged, the rest of these builds audited. The barriers against TBM's `BLCIC`,
  which no build had audited, hold: `bdver2`'s builds have none. Against 0.2.6, both on
  side-channel-toolkit 0.2.3, this version takes 0.967 to 1.017 times its time with AVX2, SSSE3 and
  SSE2, with and without `constant-time`, against an A/A of 0.926 to 1.064 (README, "Performance").
- criterion, which the benchmark alone takes, is a dev-dependency of x86-64, 32-bit x86 and AArch64
  only: its `alloca` compiles C for the target, and the tests under QEMU build without a C compiler
  for riscv64 and 32-bit Arm. `tests/support/mod.rs` names what it takes of `alloc`, for
  `tools/qemu`, which includes it without the standard library.

### Fixed

- The audit on i686 follows the code addresses that a function loads relative to the global offset
  table in whichever register it holds the table's address, which the audit finds back along every
  path to the addition that LLVM's `call`, `pop` and `add` (or GCC's thunk) makes, itself found back
  along every path from the `add` to the read of the program counter, with any instructions between
  them (`got_additions`), and reads the addends of R_386_RELATIVE from the binary, which objdump
  does not show (`doit.py`'s `got_relative` and `file_words`). It did so only in the functions that
  called `__x86.get_pc_thunk.bx`, as 0.2.6 said: in the i686 build without `constant-time`, 5 of the
  622 calls that read the program counter. LLVM often schedules other instructions between the `pop`
  and the `add`: a form of the search that wanted the `add` right after the `pop` or the thunk's
  call saw 368 of that build's 620 additions. An operand whose register holds the table on some
  paths only, and whose address would name code, is a finding. The calls that read the program
  counter, which call nothing that unwinds, and those of the C library's functions that never unwind
  (`memset`, `free` and the like) are no predecessors of the landing pads in the search, a thunk's
  call writes its register, and `call 1f` moves the stack as a push. In that build 125 operands now
  resolve, and functions load 88 code addresses and 5 external functions, where 0.2.6's tool
  followed 1 external function: the functions checked load 2 of the addresses, both of functions
  that `tools/doit/functions.txt` leaves out, and the rest are the standard library's, so the
  functions checked and the pins of the eight i686 builds stayed 0.2.6's (with side-channel-toolkit
  0.2.2, before the change of the builds with LTO above), and no function on secrets had gone
  unchecked. No operand of a checked function is relative to the table on some paths only, in any of
  the eight builds (two of `std::rt::lang_start_internal` were, before the calls that read the
  program counter left the landing pads' predecessors, and 47 in signing over GF(256) from an
  expanded key in the builds with LTO, which keeps the table in `esi` across calls of `memset` and
  `free`, before those calls left them). An i686 build takes 33 to 37 s to audit where it took about
  16.
- The audit takes no immediate for a code address in a position-independent executable, and all
  its builds are. Before, an immediate that equalled the start of a function was a code address that
  a function loads, and in CI's layout of the i686 build with LTO and `constant-time` (another
  length of the path of the Cargo home moves the global offset table) the offset of the table that
  `<SecretKey>::from_seed_inner` adds to the program counter, 0x45f0d, which the search for these
  additions missed (above), was the start of `<rustc_demangle::v0::Printer>::print_pat`: the audit
  followed it into the standard library's demangler, 119 functions checked and 98 findings in 13 of
  them, where the build checks 75. `doit.py --self-test`, which every audit runs first, checks these
  readings on code written out in the script. The functions checked and the pins of the thirty
  builds are the same as before, in CI's environment and with a Cargo home of another length.

## [0.2.6] - 2026-12-15

### Changed

- The products of key generation and of the expansion of a secret key with SSSE3 and AVX2, which sum
  two or four outputs at once over the same entries, are `asm!` of the instructions they had
  (README, "Side channels"). SSSE3: two sums of three vectors and four sums of two one `asm!` an
  entry, each half of a table loaded once and copied for its lookups, the other blocks one `asm!` a
  vector, and where the target has AVX the Rust form as before. AVX2: the nibbles of an entry's
  vectors in one `asm!`, then one `asm!` a sum, which broadcasts the halves of its table once for
  every vector. Compiled from the same products in Rust, LLVM's allocation of the sixteen registers
  in these loops changed with the code around them: in 0.2.5 the SSSE3 kernel of four sums of two
  vectors stored a sum to the stack and loaded it back in every entry, and the AVX2 kernels loaded
  two table offsets from the stack and the mask from memory in every entry, where 0.2.4's compiled
  form of the same source did neither. Instructions an entry, 0.2.4, 0.2.5 and now: SSSE3 four sums
  of two vectors 74, 77 and 63, two sums of three 60, 62 and 56, AVX2 four sums of two 58, 58 and
  53, two sums of three 48, 50 and 45. In a key generation and an expansion of a secret key, 0.908
  to 0.943 times 0.2.4's instructions on AVX2 (0.2.5 0.990 to 1.034) and 0.851 to 0.940 on SSSE3
  (0.2.5 1.023 to 1.041, Cachegrind), and 0.919 to 0.982 times 0.2.4's time with SSSE3 on the AMD
  EPYC 9B14 and on an AMD EPYC Milan (0.2.5 up to 1.07 on the Milan), 0.886 to 1.007 with AVX2 on
  the 9B14 and 0.925 to 1.033 on the Milan, shared with other users (README). The products of one
  sum (signing, verification), AVX-512, NEON and the portable code are 0.2.5's.
- The pieces of the stream of the public seed shorter than a block are copied by
  `copy_nonoverlapping`, and a piece of no bytes not at all. As loops of bytes, LLVM had compiled
  them into `memcpy` calls in the default build of 0.2.5 on x86-64 and into loops in its build with
  `constant-time`, so that the two builds ran different code in the expansion of the public key and
  the verification with the compressed key, and on AArch64 into loops. Now both builds call
  `memcpy`, for pieces of 1 to 15 bytes: a call for nothing at every row of uov-Is, whose rows are
  whole blocks, took about 0.5 % of the expansion of its public key on an AMD EPYC Milan. The AES
  code was the same in both builds: the expansion of uov-Ip's public key with `constant-time` at
  1.03 of 0.2.4's time on the AMD EPYC Milan (README of 0.2.5) was 0.2.4's own constant-time build
  measuring fast in that run, whose two builds hold the same code. The expansion of a public key
  takes 0.933 to 1.000 times 0.2.4's instructions and 0.981 to 1.001 times 0.2.5's (Cachegrind,
  AVX2), and on the Apple M4, before the guard of empty pieces, 0.970 to 0.984 of 0.2.5's time
  without `constant-time`.
- The README's figures of the AVX-512 path (Performance) are those of 0.2.5 as published, measured
  again on the AMD EPYC 9B14 (2026-12-14), where the entry of 0.2.5 below gives its code before the
  last changes: 0.468 to 0.953 times the time of 0.2.4 with and without `constant-time`, 0.51 to
  0.95 times its own AVX2 path's, and 0.42 to 0.74 times the faster of the package's builds but in
  the verification of uov-Is with the expanded key, 1.03 (12.6 against 12.2 µs, 1.01 before).
- The requirement of side-channel-toolkit is 0.2.1 (0.2 before). The modules of it that this crate
  uses, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.1 as in 0.2.0, the version of the
  repository's lock before, and the crate takes the same features of it.

### Fixed

- `tools/doit/doit.py` no longer reads the immediate that a function adds to the program counter it
  has read, the offset of the global offset table on i686, as a code address. In this version's i686
  build with `constant-time` that offset in `matrix::solve` (0x4ffd0) equalled the start of a
  function of the standard library's backtrace code, which the audit then followed into atomic
  decrements of reference counts, three findings in CI. Its docs also say that it resolves `[ebx+…]`
  only where `ebx` comes from `__x86.get_pc_thunk.bx`, which LLVM's code on i686 mostly does not
  use.

## [0.2.5] - 2026-12-14

### Added

- A backend for x86-64 processors with AVX-512 (F, BW and VL) and GFNI, `Backend::Avx512`, detected
  at run time with the feature `std` (at compile time without it) and chosen before AVX2. Its
  products over GF(256) and over GF(16) packed need no tables (GF(16) one element a byte, the public
  map of an expanded uov-Is key, still looks its bytes up by `VPSHUFB`). Over GF(256), the field of
  AES and of UOV, `VGF2P8MULB` multiplies by the scalar in every byte. Over GF(16) packed,
  `VGF2P8AFFINEQB` multiplies both elements of a byte by the 8 × 8 bit matrix of the scalar, which
  the tables of key generation, signing and the public map keep in place of their high half, and
  which `VPERMT2Q` picks from the sixteen in two registers for a single scalar. Vectors below 128
  bytes take 256-bit registers and longer ones 512-bit registers, the last register of a block of a
  vector that does not fill it overlaps the register before, and blocks shorter than a register
  (short vectors, and the last block of some long ones) go under masks. The elimination over GF(256)
  inverts its pivot by `VGF2P8AFFINEINVQB` and multiplies its rows by `VGF2P8MULB`, 32 and 16 bytes
  at a time, and that of uov-Is multiplies its rows by `VGF2P8AFFINEQB`. AES-128-CTR runs on 512-bit
  VAES, four blocks a register, the counters kept in a register. On an AMD EPYC 9B14 (Zen 4) this
  backend takes 0.51 to 0.77 times the time of AVX2 in every operation of every set but the
  expansion of the public key (0.88 to 0.96) and the verification of uov-Is with the expanded key
  (0.90), and 0.40 to 0.75 times the time of the faster of the package's AVX2 and GFNI builds there,
  but for that verification of uov-Is, 1.01 times (README). A first version of the elimination, on
  512-bit registers with masked stores, left signing uov-Ip at 0.96 of AVX2's time where the AVX2
  elimination with the other AVX-512 products gave 0.73 (one process), likely because its steps read
  single bytes of the rows just stored under masks (inferred from the times, not counted).
- A backend of SSE2, `Backend::Sse2`, for 32-bit x86 targets that have it (`i686`) and for x86-64
  processors without SSSE3, which took the portable products before: each byte is multiplied bit by
  bit, the sign of the byte (`PCMPGTB` against zero) selecting (`PAND`) the multiple of the scalar
  by that bit's power of x, an exclusive or adding it and the byte added to itself (`PADDB`)
  bringing the next bit to the top, sixteen bytes at a time, the multiples doubled in registers,
  without lookups and without a test of a scalar bit, constant time with and without the feature
  `constant-time`, every instruction on Intel's list. On the AMD EPYC Milan against 0.2.4 (README):
  0.14 to 0.95 of its time in every operation but the expansion of the public key, 0.59 to 1.03.
  With `constant-time`, `field::scale` multiplies with it too. `--cfg quadric_uov_backend="sse2"`
  keeps x86-64 from SSSE3 and above, and gives the stream of the public seed to the `aes` crate, for
  the tests of this path (the `aes` crate still detects AES-NI at run time, unless its own `--cfg
  aes_backend="soft"` is set too). The elimination takes the rows one element a byte (`solve_sse2`),
  and uov-Is unpacks its system first, as the portable path does.
- `--cfg quadric_uov_backend="avx2"`, which keeps x86-64 from AVX-512 and GFNI.
- `tools/doit/`, the audit of the instructions that x86-64 and 32-bit x86 apply to secrets:
  `doit.py` (Python 3.8 or later, standard library only, with cargo, gcc and GNU objdump) builds the
  example `doit` (`driver.rs`, every operation on secrets in a function of its own) for x86-64 with
  `-C target-cpu` set to `x86-64`, `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4` and
  `sapphirerapids`, and for i686 with its own processor, `znver3` and `haswell`, and for both
  default processors with one codegen unit and fat LTO, each with the default features and with
  `constant-time` (twenty-two builds), follows from these operations every call and jump and every
  code address that a function loads (on i686 fewer: README), decodes the jump tables of LLVM's
  x86-64 form from the read-only data, resolves a call or a jump through a register or a stack slot
  by following the function's instructions back along every path (through moves, spills and stack
  adjustments, the cases of the decoded tables included) to the code addresses that it loads, and
  fails on any instruction that is neither on Intel's list of data operand independent timing
  instructions (`intel-doit.txt`, in XED's names, in which SSE2's scalar `movsd` and `cmpsd` are
  MOVSD_XMM and CMPSD_XMM and the forms with `lock` ADD_LOCK and so on, not listed, EVEX's VPCMPD
  with the predicate 0, which objdump writes as `vpcmpeqd`, told from the listed VPCMPEQD by its
  bytes) nor an exception of `allow.txt`, each with its reason (`VMOVUPS` and `VMOVAPS` without a
  mask register, and SSE2's `movsd` between a register and memory, the legacy encoding of the listed
  `VMOVSD`, as plain moves), on any call or jump that it cannot resolve and no exception admits, on
  any line that objdump cannot decode or the script cannot read, and on legacy SSE encodings in a
  function with 256- or 512-bit registers or called from one without `VZEROUPPER` (the transition
  penalty of Intel's processors). It fails closed: the builds run without the environment's cargo
  settings, compiler flags and toolchain (`--toolchain` names one), each after `cargo clean` of the
  crate, `--locked`, in cargo's release profile pinned by `--config`, with v0 symbol names, every
  build must check the functions and hold the instructions that `functions.txt` requires, and the
  exceptions on public operands (divisions, `bcmp`) and every instance of the required functions
  must be those of `pinned.txt`, function by function and in number, in each build. It runs on
  x86-64 Linux only (but with `--force`) and nothing of the build, so any such host serves. It is
  for the repository's CI: the package leaves it out. Its mode `--aarch64` checks AArch64, compile
  only, with `constant-time`: the library in the release profile (all sixteen codegen units, written
  by this compilation, with its own products and with the portable ones) and the driver with one
  codegen unit and fat LTO (its dependencies, sources and checksums those of Cargo.lock), for
  aarch64-apple-darwin and aarch64-unknown-linux-gnu, every label read, every instruction on the
  data-independent-time instructions of the Arm Architecture Reference Manual (`arm-dit.txt`, MRS
  and MSR of DIT alone, no operand of SVE or SME) or admitted and pinned (`UDIV` on lengths, and
  `FMOV (general)` of the key schedule of the public seed where it is inlined, the forms of `FMOV`
  told apart), in the functions that see secrets (the AES of the public seed, panics and the
  allocator left out, as on x86).

### Changed

- On AArch64, as on x86, the product of GF(16) is the integer product of the bits spread four apart
  and its reduction, and its tables come from Horner's rule on words on every target: on AArch64
  LLVM vectorized the loop of masks of the bits of the product and moved its secret operands between
  general and vector registers by `FMOV`, which Arm's DIT does not cover. In the release build with
  `constant-time` 0.2.4 has two such `FMOV` in each of `gf16::packed_table` (the tables of the
  vinegar values in signing) and `solve_in::<Gf16>` (the elimination over GF(16)), in every AArch64
  build, functions that only the portable products call: so on targets with NEON only with `--cfg
  quadric_uov_backend="portable"`. `doit.py --aarch64` now finds nothing on secrets outside Arm's
  list in its six builds (README, "Side channels"). Other targets keep the loop of masks of 0.2.4
  for the product, shifts, AND and XOR only, and broadcast a byte and double packed elements by
  shifts: their multiplies may take a time that depends on their operands (early termination on
  ARM7TDMI and ARM9TDMI, Cortex-M3's `UMULL`, some MIPS and PowerPC cores, RISC-V without Zkt).
- On those other targets the products by constants of both fields are shifts and XORs of a value
  that passes through an optimization barrier first (an empty `asm!` on 32-bit Arm and RISC-V,
  `core::hint::black_box` elsewhere and in `const fn`s), and so are the masks of the scalar loops:
  knowing the value one bit a byte or a nibble, or the mask all zeros or all ones, LLVM made them
  integer products or branches again. In the library with `constant-time`, sixteen codegen units,
  rustc 1.100.1, the doubling of GF(256) eight bytes at a time multiplied the top bits by `0x1b`
  (`mul` on thumbv7em-none-eabihf, thumbv7m-none-eabi and riscv64gc-unknown-linux-gnu,
  `__aeabi_lmul` on thumbv6m-none-eabi), the broadcast of a byte in the tables of GF(16) and the
  high byte of GF(256)'s square (thumbv6m-none-eabi) were products too, as was the doubling of
  packed GF(16) by 3 (`__aeabi_lmul` on thumbv6m-none-eabi), and `gf16::inv` branched on the top
  bit of its operand there. Now no function of the fields holds a multiply or a branch on data on
  these four targets. x86 and AArch64 compile as before. 0.2.4 has the same forms in its source:
  as rustc 1.100.1 compiles them, its builds with `constant-time` for these targets multiply
  secret data, which takes a time that depends on it on some of their processors, and its builds
  for thumbv6m-none-eabi branch on it.
- The sums of products (the kernels of every vector backend) index the table of each entry without
  a bounds check for one sum on every backend, and for several sums on AVX-512 and NEON. With the
  check, the verification of uov-Is with the expanded key took 213,439 instructions with
  `constant-time` on AVX2 (Cachegrind) against 202,097 for 0.2.4, without it 168,871. With sixteen
  vector registers (SSSE3 and AVX2) several sums keep the check: without it LLVM stored a register
  to the stack and loaded it back in every entry of the AVX2 kernels of uov-Ip, uov-III and uov-V,
  and their key generation and expansion of the secret key took up to 1.24 times as long.
- Valgrind 3.26 runs neither AVX-512 nor GFNI, and its processor reports neither, so the
  constant-time check under Memcheck runs the AVX2 path on processors that have them, and the
  instructions are checked by `tools/doit` instead, in twenty-two builds. Intel describes the timing
  of its list on its processors from Ice Lake on only with DOIT mode enabled
  (IA32_UARCH_MISC_CTL[DOITM], MSR 1B01H, set by privileged software), and says that software may
  assume it on earlier processors: the AVX-512 path needs GFNI, so it runs only where DOITM applies,
  while the other x86 paths also run on earlier processors, AVX-512 ones among them (Skylake-SP and
  Skylake-X, Cascade Lake, Cooper Lake). The list says nothing of AMD's processors (README, "Side
  channels").
- All twenty-two audited builds pass that audit, every call and jump through a register resolved,
  and in the four for i686 with its own processor SSE2's `movsd` loads and stores of memory
  (`MOVSD_XMM`, which Intel does not list) admitted as plain moves, the legacy encoding of the
  listed `VMOVSD`, and pinned (README, "Side channels"). No other build was checked (the README says
  which are not). The released 0.2.4 fails an earlier form of it (rustc 1.100.1) in all fourteen
  builds that it then had, by these instructions and calls in the functions that the operations on
  secrets reach (the numbers count instructions, and call sites of `bcmp` and of calls through a
  register):

  - `x86-64`: `VXORPS` 8, `bcmp` 6, and with `constant-time` `VXORPS` 6, `bcmp` 3
  - `x86-64-v3`: `VXORPS` 43, through a register 2, `bcmp` 6, and with `constant-time` `VXORPS` 38,
    `bcmp` 3
  - `x86-64-v4`: `VXORPS` 32, through a register 2, `bcmp` 6, and with `constant-time` `VXORPS` 27,
    `bcmp` 3
  - `znver3`: `BEXTR` 8, `INSERTQ` 4, `VXORPS` 53, through a register 2, `bcmp` 6, and with
    `constant-time` `BEXTR` 14, `INSERTQ` 4, `VXORPS` 32, `bcmp` 3
  - `znver4`: `BEXTR` 176, `VPERMI2B` 4, `VPERMT2B` 156, `VXORPS` 48, through a register 3,
    `bcmp` 6, and with `constant-time` `BEXTR` 14, `VPERMI2B` 4, `VPERMT2B` 156, `VXORPD` 2,
    `VXORPS` 27, `bcmp` 3
  - `sapphirerapids`: `VMOVSH` 2, `VPERMB` 3, `VPERMI2B` 36, `VPERMT2B` 68, `VXORPS` 49, through a
    register 2, `bcmp` 6, and with `constant-time` `VPERMB` 3, `VPERMI2B` 36, `VPERMT2B` 67,
    `VXORPS` 28, `bcmp` 3
  - i686: `bcmp` 6, and with `constant-time` `bcmp` 3

  `VXORPS` is LLVM's floating-point form of the exclusive or of vectors, in the products of the AVX2
  path in every x86-64 build, in its eliminations without `constant-time`, and in key generation,
  signing and the `shake` crate's sponge in the builds for processors with AVX2, `VXORPD` its
  double-precision form, in the portable products of `constant-time`. Three calls of the C library's
  `bcmp` in every build compare the public names of the parameter sets (`SecretKey::eq` and both
  `verify`), the three more without `constant-time` the components of secret keys. The calls through
  a register, in `vinegar_part` and in `znver4`'s `linear_part_implicit`, were not examined. The
  byte permutes of AVX-512 VBMI sit in the unpacking of GF(16) vectors, their tables and the solver
  of uov-Is, `BEXTR` in the eliminations, the products and the functions of `field`, `INSERTQ` in
  `field::inv`, `VMOVSH` in the solver of uov-Is. The i686 build with `constant-time` is the only
  one in which the audit found nothing on secrets.
- On x86-64 and 32-bit x86 the crate now unpacks and packs GF(16) vectors with SSE2, has a sponge
  and a Keccak-f\[1600\] of its own (`src/sponge.rs`, `src/f1600.rs`, quadric-mayo's permutation,
  with `ANDN` and `RORX` where the processor has BMI1 and BMI2): the `shake` crate is a dependency
  elsewhere only, and the `keccak` crate, which from 0.2.3 on dispatches at run time to code of
  AVX-512 and BMI that the audit of `Cargo.lock`'s 0.2.2 does not see, none there. It adds the sums
  of products back to memory by `VPXOR` written out, adds vectors eight bytes at a time
  (`field::add`, over the common length of the two as 0.2.4 does), multiplies in GF(256) and GF(16)
  by an integer product of the bits spread four apart and a reduction by two more, without a test of
  a single bit (`field::mul`, `field::inv`, `field16::mul`, `field16::inv`), builds the tables of
  GF(16) by Horner's rule on words, takes the steps of sixteen bytes after those of 32 by
  `first_chunk`, picks the nibbles of a column of the uov-Is elimination by a branch on the public
  parity of the step and moves the bytes of its columns eight at a time, compares secret keys
  without `constant-time` eight bytes at a time (with early exits, as before) and parameter sets in
  a function of their own, and passes masks, gathered bytes and the words of the portable products
  through optimization barriers (an empty `asm!`), as well as the sum `z + 1` of the zero tests of
  the eliminations' pivot searches, whose `!z & (z + 1)` is TBM's `BLCIC` for `bdver2` to `bdver4`
  (processors that no build audits). On targets other than x86-64 and 32-bit x86 the barriers are
  the identity. On AArch64 the audit's mode `--aarch64` finds outside Arm's list only `UDIV` on
  lengths and, where the stream of the public seed is inlined with its key schedule, that schedule's
  `FMOV`, both pinned (README, "Side channels"). On the AMD EPYC Milan (AVX2) every operation took
  0.95 to 1.02 times its time before the hardening, but the verification of uov-Is with the expanded
  key, 1.07 (the two versions alternated call by call in one process, where their placement in the
  binary can move a result by several percent). The kernels of one sum have since lost the bounds
  check of each entry's table, and this verification takes 0.84 times the instructions of 0.2.4
  (above in this list). The AVX-512 path was not timed in its final form (a first form took 0.97 to
  1.01 times on the AMD EPYC 9B14). On x86-64 `field::mul` and `field::inv` take 0.79 and 0.91 times
  their time before, `field::scale` without `constant-time` 0.97 where the target has no BMI1 (where
  it has, the barrier on its index costs about 40 %), and `field::add` 1.6 times (30 ns more a KiB).
- The products of every vector backend come from one macro, which now also makes the AVX-512 ones.
  Built with `"avx2"`, this version takes the time of 0.2.4 within 2 % on the EPYC 9B14 but in key
  generation and the expansion of a secret key, 0.88 to 0.98 times (three processes, the two
  versions alternated call by call): their sums of several outputs at once compile differently.
- Against 0.2.4 in one process, the calls alternated (README, Performance, 2026-12-13): AVX-512 with
  GFNI 0.49 to 0.97 of its time (it took AVX2 there, measured before the kernels lost the bounds
  checks), SSE2 0.14 to 0.95 on x86-64 without SSSE3 and on i686 but the expansion of the public
  key, 0.59 to 1.03, AVX2 0.93 to 1.07 without `constant-time` and 0.92 to 1.03 with it (A/A runs
  0.98 to 1.02 and 0.99 to 1.06), every operation at most 1.005 but the verification of uov-Is with
  the expanded key without `constant-time` (1.07 with 0.84 times the instructions, where 0.2.4's own
  two builds took 16.8 and 19.3 µs: the placement of the code), the expansion of the public key of
  uov-Ip with `constant-time` (1.03, the same AES code) and the expansion of the secret key of
  uov-Is (1.01), SSSE3 0.93 to 1.07, key generation and the expansion of the secret key of uov-Is,
  uov-III and uov-V 1.05 to 1.07 (a register spilled in every entry of a kernel where 0.2.4's
  compiled code spills none) and the verification of uov-Is 1.05 (not explained), and the Apple M4
  0.96 to 1.03 (an A/A run 0.98 to 1.01), key generation and the expansion of the secret key 0.99,
  the expansion of the public key 1.00 to 1.03 with 0.2.4's instructions (the placement of the same
  AES loop, an A/A run 0.98 to 0.99 there).
- The stack figures add 2,872 bytes with AVX-512 and GFNI (signing uov-Is from the seed with
  `constant-time`, under Intel's Software Development Emulator as a Sapphire Rapids) and 2,744 on
  32-bit x86 with SSE2, and the deepest operation of AVX2, signing uov-Is from the seed with
  `constant-time`, takes 3,744 bytes, where the previous version's deepest took 3,160 on the same
  machine (key generation of uov-Ip, 3,592 bytes in this version). The SSE2 backend added about 380
  of them (3,416 for that operation before it and 3,800 after, 3,744 since the kernels lost a bounds
  check and the zero tests gained a barrier, and 2,528 with AVX-512 before it): the only x86-64
  change of that step, so it is the dispatch to it in the functions of the products, whose frames
  now hold its locals too (inferred, not traced).
- The tests compare the sponge of x86-64 and 32-bit x86 with the `shake` crate's for inputs and
  outputs around one and two blocks, in pieces at several alignments, pack and unpack GF(16) vectors
  of every length up to 70 packed bytes, check the tables of GF(16) of every scalar, and compare the
  products of GF(256) and of GF(16) (with any high nibbles) of every pair of bytes and the inverse
  of every element with the schoolbook ones, also evaluated at compile time.
- The tests take each backend's tables for its products, check the matrix of every scalar of
  GF(16) against the definition of `GF2P8AFFINEQB` on every byte, and compare the stream of
  AES-128-CTR with a reference long enough for their longest pieces (2,050 bytes: with one more
  backend the random pieces ran past the 2,000 it had).
- The requirement of side-channel-toolkit is 0.2 (0.1.8 before). The modules of it that this crate
  uses, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.0 as in 0.1.10, the version of the
  repository's lock before, and the crate takes the same features of it.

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
