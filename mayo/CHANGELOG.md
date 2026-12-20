# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [Unreleased]

### Changed

- The README is shorter, as crates' READMEs are: what is tested and where the known answers come
  from, the side channels in full and the performance moved, word for word but for their
  cross-references, now links, to `docs/testing.md`, `docs/side-channels.md` and
  `docs/performance.md`, which it links and which the package includes.

### Fixed

- The README gave the version as 0.2, and its text on the tests 996 lines of
  `tools/sites/sites.json`, where the records of 0.3.1 hold 998. It gives no version now, and
  `docs/testing.md` the 998.

## [0.3.1] - 2026-12-20

### Changed

- The repository's `Cargo.lock` takes the newest versions of the dependencies, those that a project
  adding this crate resolves today: keccak 0.2.4 (0.2.2 before), whose permutation the `shake` crate
  runs for this crate off x86, block-buffer 0.12.3, hybrid-array 0.4.16, cpufeatures 0.3.2 and rand
  0.10.5 among 13 packages. This crate's code is the same. keccak 0.2.4 unrolls the rounds of its
  software permutation, which moves what LLVM inlines on the boards and riscv64: the sites of
  `tools/sites/sites.json` moved between builds (986 lines by class with 0.3.0's code, 988 before),
  and the two whose counts changed were read again from their instructions (the releases of `O` and
  its bytes at the end of key generation, now on the Thumb-2 boards too, and the bounds of
  `echelon_form` in each instance of `sample_solution` on riscv64), the records the same with Cargo
  homes of 19 and 108 characters. The instruction audits of x86 and AArch64 pass with their records
  unchanged. On an Apple M4 key generation, signing and verification of MAYO_1 and MAYO_2 take 0.998
  to 1.008 times their time with keccak 0.2.2, against 0.992 to 1.001 for a build against itself (30
  rounds alternated, 2026-12-19). On x86 this crate runs its own Keccak.
- The requirement of side-channel-toolkit is 0.2.6 (0.2.5 before). The modules of it that this
  crate uses, `ct`, `ctgrind`, `dit` and `wipe`, are those of 0.2.5 but for `ctgrind`'s marks for
  `ct-asmcheck`, which only a build with `--cfg side_channel_toolkit_asmcheck` compiles, so this
  crate's code is the same: 0.2.6 changes the checker and the countermeasures against faults, which
  this crate does not use. The records of `tools/sites` and `tools/doit` are the same, with Cargo
  homes of 19 and 109 characters, and CI's job `sites` takes `ct-asmcheck` from side-channel-toolkit
  0.2.6, which finds the probes of this crate clean and the planted leaks on every target
  (2026-12-20).

### Fixed

- The first signing with an expanded secret key of MAYO_1, after a key generation and the expansion
  in a fresh process on Linux with glibc's default settings, took 1.23 times 0.2.7's time in 0.3.0
  on an AMD EPYC Milan with AVX2, with 24 page faults against 12, and the first verification with an
  expanded public key 1.43 times, with 17 against 6, and 1.27 and 1.59 times with GFNI on an AMD
  EPYC 9B14. In one process a key generation, an expansion and a signing with the expanded key took
  1.05 times 0.2.7's time on the Milan, a public key decoded, expanded and a verification with it
  1.08 times, and an expanded secret key decoded and a signing with it 1.09 times. 0.3.0's expansion
  raised glibc's thresholds of `mmap` and of trimming the heap before it allocated its buffer of
  `P1 ‖ L` or `P1 ‖ P2` (155,200 bytes for MAYO_1), by a block of that size taken and given back, so
  that the buffer came from the heap, where it took the space that the key generation had freed: the
  signing or verification after it then took fresh pages for its own buffers. Such a sequence faults
  in about as many pages either way, and 0.3.0 had moved them from the expansion to the call after
  it and added the mapping and its release. Now an expanded key holds `P1` and `L`, or `P1` and
  `P2`, in two buffers, each of MAYO_1's under glibc's threshold of `mmap` (`P1` 129,600 bytes), so
  that no expansion maps a block. Key generation (`keygen_from_seed` and `SecretKey::public_key`)
  sets a flag of the process, on Linux with glibc only. After it, and until a key of that size has
  been dropped in the process, an expansion, or the decoding of an expanded key, takes a block of
  the heap as large as the next operation takes at most on this processor before its buffers and
  gives it back after them (for MAYO_1 78,001 bytes for signing with AVX2 and 116,337 with GFNI,
  52,640 and 81,424 for verification), so that the buffers come from above the space that the key
  generation freed, as 0.2.7's mapping did, and the signing or verification finds that space
  (`KeyHeap` in the source). With GFNI the block counts GFNI's own buffers, as the code allocates
  them (a log of the heap of each parameter set agrees), and 6.5 and 6 KiB more, which the small
  blocks that one signing or verification gives back into glibc's cache split off for the next one:
  a bound without GFNI's own terms left the first verification of MAYO_1 20 KiB short of its 72,832
  bytes there. Without a key generation in the process no freed space waits for the next operation,
  and the buffers take the heap as it comes. When such a key is dropped, glibc's thresholds rise
  above the size of that block, the buffers and the 128 KiB that glibc keeps at the top of the heap
  together, once for each size, so that the release does not trim the heap and the next expansion
  finds its pages. MAYO_2, whose buffers take less than 128 KiB together, and MAYO_3 and MAYO_5 with
  AVX2, whose `P1` stays packed and is mapped as 0.2.7 mapped it, take no block. The decoding of an
  expanded secret key writes `P1` without clearing it first, which a block of the heap needed and
  0.2.7's mapping did not, and allocates `L` before `P1` where the key takes the threshold of `mmap`
  or more and after it for smaller keys.
- 0.3.0 gave these first calls as sums of the medians of separate processes, one operation each (a
  key generation, an expansion and a signing with the expanded key 363 µs together for MAYO_1,
  against 381 for 0.2.7 and 382 for 0.2.6, and over the four parameter sets 0.95 to 1.00 times
  0.2.7's time in the README), but separate processes do not share their heap. The figures of this
  version are medians of ratios paired by round: in each round every version made the call in a
  fresh process on one core, the versions in an order rotated from round to round after a discarded
  run, and the ratios to 0.2.7's time of that round give the median, since the times of one version
  alone swung with the machine's load from round to round (MAYO_2's first expansion after a key
  generation 75 to 148 µs in one run). On the AMD EPYC Milan, shared with other users (core 66, one
  of eight cores that nothing else ran on, a load average of 97 to 98 over the machine, 40 rounds),
  and on the AMD EPYC 9B14 (Zen 4, a Google Cloud c3d-standard-8, CPU 3 with nothing else running,
  80 rounds, with GFNI and with the AVX2 products forced by `--cfg quadric_mayo_backend="avx2"`),
  2026-12-19, where a second build of this version's code from a path of the same length took 0.971
  to 1.051, 0.964 to 1.022 and 0.977 to 1.022 times its time over the 84 cells, MAYO_1 takes:

  | MAYO_1, times 0.2.7's time (0.3.0) | Milan, AVX2 | 9B14, GFNI | 9B14, AVX2 |
  |---|---|---|---|
  | first signing with the expanded key | 1.02 (1.23) | 1.02 (1.27) | 0.99 (1.24) |
  | first verification with the expanded public key | 0.94 (1.43) | 1.02 (1.59) | 0.93 (1.50) |
  | first expansion of the secret key | 0.95 (0.83) | 0.98 (0.80) | 0.98 (0.82) |
  | first expansion of the public key | 0.93 (0.71) | 0.97 (0.73) | 0.96 (0.74) |
  | key generation, expansion and signing | 1.00 (1.05) | 1.01 (1.08) | 1.00 (1.07) |
  | key generation, decoding and signing | 1.02 (1.07) | 1.02 (1.10) | 1.07 (1.10) |
  | decoding and signing | 1.01 (1.09) | 1.05 (1.11) | 1.05 (1.12) |
  | secret key decoded, expanded and signing | 0.99 (1.06) | 1.05 (1.09) | 0.99 (1.06) |
  | public key decoded, expanded and verification | 0.97 (1.08) | 0.99 (1.11) | 0.98 (1.10) |
  | second expansion of the secret key | 0.59 (0.45) | 0.68 (0.35) | 0.56 (0.48) |
  | second expansion of the public key | 0.16 (0.20) | 0.36 (0.19) | 0.17 (0.21) |
  | second expansion of a decoded secret key | 0.44 (0.43) | 0.27 (0.27) | 0.39 (0.39) |
  | second expansion of a decoded public key | 0.14 (0.13) | 0.15 (0.15) | 0.16 (0.17) |
  | second decoding | 0.82 (1.01) | 0.87 (0.99) | 0.89 (1.02) |
  | second verification with the expanded public key | 1.09 (1.00) | 1.00 (1.16) | 1.10 (1.00) |

  MAYO_2's first decoding takes 1.01, 1.01 and 1.01 times 0.2.7's time (1.03, 1.10 and 1.10 with `L`
  first), and its second one 0.41, 0.29 and 0.33 (0.3.0: 1.00). Over the four parameter sets every
  first call and sequence takes 0.93 to 1.04 times 0.2.7's time on the Milan (0.3.0: 0.71 to 1.43),
  0.95 to 1.05 with GFNI (0.73 to 1.59) and 0.93 to 1.07 with AVX2 on the 9B14 (0.74 to 1.50), and
  every second call 0.14 to 1.09, 0.15 to 1.02 and 0.16 to 1.53, the last MAYO_2's second
  verification with a compact key, 21 µs, the time of the calls after it, where the second call of
  0.2.7 and 0.3.0 took 14.

  Above 1.03 on the 9B14: MAYO_1's decoding and signing and its secret key decoded, expanded and a
  signing (1.05 and 1.05 with GFNI, 1.05 for the first with AVX2), its key generation, decoding and
  signing with AVX2 (1.07, 0.3.0's code 1.10), and MAYO_2's first expansions of a public and a
  secret key (1.05 and 1.05 with GFNI, 1.04 and 1.05 with AVX2, where 0.3.0's code takes 0.99 to
  1.01, two buffers in place of one), its first verification with a decoded public key with GFNI
  (1.03), and with AVX2 its first verification with an expanded key made from a decoded public key
  (1.04). On the Milan the highest is MAYO_1's first signing with a decoded expanded key (1.04,
  0.3.0's code 1.00), within the spread of that machine's two builds. On the 9B14 the time of these
  first calls moves with where the buffers begin in their pages, the faults the same: MAYO_1's
  decoding after a key generation took 63 to 74 µs as the hole grew by 512 bytes at a time, in a
  period of 4 KiB, and MAYO_2's first expansion of a public key 27 to 31 µs as a block before `P1`
  moved it. Taking the hole without a key generation too brings MAYO_1's first two of them to 1.03
  and 1.01 with GFNI there, but its second expansions of a decoded secret and public key to 0.65 and
  0.37 on the Milan (0.44 and 0.14 now). With GFNI the larger hole of verification leaves seven
  pages that the second expansion of a public key after a key generation faults in when no
  verification came between them, 0.36 against 0.3.0's 0.19.

  The records: `tools/sites/sites.json` holds 998 lines by class (986 with 0.3.0's code), and the 61
  that this version's code brought new or with other counts were each read from their instructions
  and given their reasons: the tests of the sizes of the allocations of `P1`, `L` and the public
  key's buffers, of the capacities before releases (`KeyHeap`'s block among them), of the size of
  the key that orders `L` and `P1` in the decoding, the divisions of public lengths by `MB` and `L`
  (the runtime's on thumbv6m), loop counts, and the comparisons of `P1` and `P2`, which are public,
  none on a secret. The flag and GFNI's sizes add no site: off glibc, as on the boards and riscv64
  with musl, the flag is not built, and GFNI's sizes are x86's. The instruction audits of x86 (28
  builds) and AArch64 (8 builds) find nothing, and against 0.3.0's 2,162 pinned counts 52 changed,
  22 are gone and 2 are new, all of admitted kinds (indirect calls and jumps, and SSE2's `MOVSD`
  with memory): the indirect calls that the drop glue of an expanded secret key and its `zeroize`
  held are counted in its `drop` now. The records are the same with Cargo homes of 19 and 105
  characters. The steady state is the same: in one program that alternates the calls of this
  version, of 0.3.0 and of a second copy of this version on the same inputs (two rounds of 300
  calls, every function of every side aligned to 64 bytes, 2026-12-19), this version takes 0.993 to
  1.016 times 0.3.0's time on the EPYC Milan with AVX2 (the copy against it 0.987 to 1.006) and
  0.988 to 1.009 with GFNI on the 9B14 (0.991 to 1.013). The flag and the sizes of the holes add the
  load of an atomic to each key generation and a few multiplications to an expansion, a decoding and
  the drop of its key, and change no signing or verification: this layout without them took 0.974 to
  1.023 times 0.3.0's time with the portable products and 0.954 to 1.012 on an Apple M4 with NEON
  with every function aligned (the copy 0.974 to 1.027).

## [0.3.0] - 2026-12-19

### Changed (breaking)

- `SecretKey::to_bytes` and `ExpandedSecretKey::to_bytes` return `SecretBytes`, a type of this
  crate, instead of zeroize's `Zeroizing<Vec<u8>>`, so this version is 0.3.0. `SecretBytes` holds
  the same bytes and wipes them over their whole allocation when it is dropped, whatever the
  features, by side-channel-toolkit's `wipe` (`memset` and an optimization barrier where the target
  has inline assembly, volatile writes of eight bytes elsewhere), where `Zeroizing` wrote them one
  byte at a time: dropping the 842,739 bytes of an expanded secret key of MAYO_5 takes 16.5 to 17.1
  µs, where it took 136.5 to 137.7 µs (the wipe and the release of the allocation, medians of 41
  rounds in each of three runs on an AMD EPYC Milan, side-channel-toolkit 0.2.3 against zeroize
  1.9.2, 2026-12-17). It reads as a slice of bytes and changes in place (`Deref<Target = [u8]>`,
  `DerefMut`, `AsRef<[u8]>`, `AsMut<[u8]>`), clones, implements `Zeroize` and `ZeroizeOnDrop`, and
  shows its length alone in `Debug`. Code that passed the result where a `&[u8]` goes, indexed it or
  called `to_vec` compiles as before, code that compared two of them with `==` compares their slices
  (`*a == *b`, which stops at the first difference, as before), and code that took the `Vec` out of
  the `Zeroizing` copies the bytes with `to_vec`. The encodings are the same bytes.

### Added

- CI's job `sites` (the repository's `tools/sites`) checks the code of bare-metal 32-bit Arm and
  riscv64 on every push: the programs of the job `qemu`, built again with line tables, must have
  their conditional branches, `IT` blocks, divisions, long multiplications, indexed loads and
  stores, jumps and calls through a register and calls of the runtime's arithmetic on the source
  lines of `tools/sites/sites.json`, which hold a reading of each by line and class (988, each with
  its reason: loops, bounds, lengths, sizes, parameters, public values, the declassified rank test
  and the results that comparisons return, rustc 1.100.1), and `src/probes.rs`, compiled only with
  `--cfg quadric_mayo_probes` (declared in `check-cfg`), gives side-channel-toolkit's `ct-asmcheck`
  ten kernels on secrets, which must show no branch, address or division on a secret, and three
  leaks planted on purpose, which must each show one, in every build. Undoing `gf16::opaque_other`
  in `y − A r` makes the check fail on `thumbv6m-none-eabi` (a call of `__aeabi_lmul` on the secret
  bits). No build without the cfg changes.

### Changed

- The requirement of side-channel-toolkit is 0.2.5 (0.2.3 before). Of what this crate uses, only its
  `wipe` compiles to other code: `wipe` is inlined into its callers, so that a wipe of a length
  known at compile time becomes a few stores, and `wipe_stack` writes the stack with a block of
  assembly of its own and calls nothing (one `rep stosb` on x86 and x86-64, pairs of words on
  AArch64, words and single bytes on 32-bit Arm and RISC-V), where in 0.2.3 and 0.2.4 the fill that
  it called left a frame of saved registers below the area on AArch64. `ctgrind` and `dit` compile
  as before. The inlined wipes move code between functions: the drop of `ExpandedSecretKey` calls
  `memset` from its drop glue now (four calls through a register that holds the GOT slot of
  `memset`, which `tools/doit` admits there as it admitted them in the drop itself), the counts of
  such calls moved in the functions that the audit already admits, and 8 lines of
  `tools/sites/sites.json` came new or with other counts, each read and given its reason (988 lines
  by class). CI's job `sites` takes `ct-asmcheck` from side-channel-toolkit 0.2.5, which finds the
  probes of this crate clean and the planted leaks on every target. The tests and the known answers
  (also on rustc 1.95 and on i686), the known answers under QEMU (the three boards, riscv64 and
  32-bit Arm Linux), ctgrind under Memcheck on x86-64 and arm64, and the stack test on x86-64,
  AArch64 Linux and macOS pass with it (2026-12-18).

- Key generation with GFNI and AVX-512 calls the products of each pass, `P1 O` and `Oᵀ W`, as
  functions of their own (`gfni::p1_times_o`, `gfni::ot_times_w`), as the AVX2 backend has since
  0.2.7. Inlined into 0.2.7's loops over passes and pieces, the inner loop of `P1 O` reloaded its
  bound and the mask of the last limb from the stack in every iteration: 83 instructions an
  iteration where 0.2.6's took 79, 8,716 more a key generation of MAYO_3 and 2,954 of MAYO_1
  (Intel's SDE 10.13.1 as a Sapphire Rapids, 2026-12-18), so that 0.2.7's key generation of MAYO_1
  and MAYO_3 took 1.015 to 1.017 times 0.2.6's time on an AMD EPYC 9B14. Now MAYO_3's products
  execute 0.2.6's instructions within 0.2 %, and MAYO_1's 1.8 % more, from its nine pieces. On a
  Google Cloud c3d-standard-8 (AMD EPYC 9B14, 2026-12-18, rustc 1.100.1, glibc's thresholds raised,
  one program that alternates the versions call by call, six rounds) key generation takes 0.983,
  0.983, 0.967 and 0.993 times 0.2.7's time for MAYO_1, MAYO_2, MAYO_3 and MAYO_5, and 1.000, 0.994,
  0.981 and 0.983 times 0.2.6's (with every function aligned to 64 bytes 1.000, 0.993, 0.983 and
  0.982, with `constant-time` 1.001, 0.996, 0.981 and 0.985), every cell with GFNI 0.966 to 1.009
  times 0.2.7's time, against 0.986 to 1.008 for the tree against itself.
- `O` and its bytes, which key generation, `SecretKey::public_key` and signing with a compact key
  derive from the secret seed, are wiped over their whole allocations by side-channel-toolkit's
  `wipe_vec` (`memset`), where a `wipe::Secret` wiped them with zeroize's writes of one byte at a
  time: their drop takes 129, 178, 195 and 294 ns for MAYO_1, MAYO_2, MAYO_3 and MAYO_5 (960 to
  2,556 bytes and their release, medians on an AMD EPYC Milan, 2026-12-18), where it took 328, 454,
  508 and 785 ns, and key generation takes 0.984 to 0.993 times 0.2.7's time on an Apple M4 with
  every function aligned to 64 bytes.
- Verification on processors without AVX2 and on i686, whose `S P Sᵀ` is the portable one, gathers
  each row of `P` into the bins in a function of its own (`matrix::gather_row`). 0.2.7 allocated the
  bins through `matrix::zeroed` instead of `vec!` (for the audit), and inlined into `sps` the gather
  then kept the pointer to the row's column on the stack on i686, a store and a load for each set:
  34,658 more instructions a verification of MAYO_3 (Callgrind) and 1.059 times 0.2.6's time, 1.072
  with every function aligned to 64 bytes, so not a matter of the code's placement. On an AMD EPYC
  Milan (2026-12-18, rustc 1.100.1, glibc's thresholds raised, one program that alternates the
  versions call by call, six rounds) verification with an expanded key on i686 takes 0.953, 0.894,
  0.890 and 0.875 times 0.2.7's time for MAYO_1, MAYO_2, MAYO_3 and MAYO_5 (with every function
  aligned 0.966, 0.879, 0.896 and 0.870) and 0.948, 0.870, 0.944 and 0.891 times 0.2.6's, with a
  compact key 0.929 to 0.970 times 0.2.7's, and on x86-64 with SSE2 alone
  (`--cfg quadric_mayo_backend="sse2"`) 0.902, 0.948, 0.973 and 0.981 times 0.2.7's, where the tree
  against itself gives 0.974 to 1.006 in these cells. Masking each nibble below 16, so that its
  bound needs no test, made MAYO_3 and MAYO_5 faster still but MAYO_1 6 to 14 % slower on i686, and
  was left out.
- On Linux with glibc an expansion of a key (`SecretKey::expand`, `PublicKey::expand`,
  `ExpandedSecretKey::from_bytes`) takes its buffer of `P1 ‖ L` or `P1 ‖ P2` from the heap from the
  first call on: before it allocates the buffer, it takes and gives back an untouched block of that
  size, once for each size, which raises glibc's thresholds of `mmap` and of trimming above it
  (`mallopt(3)`, the dynamic threshold), as quadric-mqom's signing does. 0.2.7 mapped the 155,200
  bytes of MAYO_1's buffer afresh in the first call, and the second call took them from a heap grown
  after the threshold rose, the pages faulted in twice. With glibc's defaults, after a key
  generation in a fresh process, the first expansion of a secret key of MAYO_1 takes 128 µs and the
  second 60 µs (0.2.7: 171 and 112, 0.2.6: 77 and 57, from the heap that its larger key generation
  left), the first expansion of its public key 82 µs and the second 11 µs (0.2.7: 113 and 66), and
  without a key generation before, the first expansion of a secret key decoded from its bytes 191 µs
  and the second 55 µs (0.2.7: 196 and 139) (medians of ten rounds of fresh processes on an AMD EPYC
  Milan under a load average of about 100, 2026-12-18, where an earlier run of ten rounds, with the
  block taken at every call, gave 114 and 44 µs against 0.2.7's 142 and 100). The page faults move
  to the first signing with the expanded key, which finds the heap that the key generation left
  taken (132 µs and 24 faults, 0.2.7: 113 and 13), and a key generation, an expansion and a signing
  with the expanded key take 363 µs together, against 381 for 0.2.7 and 382 for 0.2.6. The steady
  state, MAYO_2 (whose buffer is below 128 KiB), MAYO_3 and MAYO_5 with AVX2 (whose `P1` stays
  packed and `L` apart) and glibc's raised thresholds do not change, and MAYO_3 and MAYO_5 with the
  products of AArch64 and the portable ones take their buffers this way too (not measured). The
  program's other allocations between 128 KiB and that size then come from the heap as well, as
  after any free of such a mapped block.

## [0.2.7] - 2026-12-17

### Added

- The tests and the known answers on targets other than x86 and AArch64, under QEMU (README, "What
  is tested", and `tools/qemu/README.md`), where the portable products and the forms of the barriers
  that these targets take had compiled but never run. CI's job `qemu` runs the crate's unit tests,
  refusals, doctests and the first 20 vectors of every file of known answers on riscv64 and 32-bit
  Arm Linux in QEMU's user mode (`riscv64gc-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`,
  static musl programs that rust-lld links), and the first five on bare-metal 32-bit Arm, where
  `tools/qemu`, a program of the workspace that the package leaves out, makes the checks of
  `tests/kat.rs` on QEMU's MPS2 boards (`thumbv6m-none-eabi` and `thumbv7m-none-eabi` on a
  Cortex-M3, `thumbv7em-none-eabihf` on a Cortex-M4), each with and without `constant-time`, as
  quadric-uov's job does. All 100 vectors of every file pass in user mode as well, with and without
  `constant-time` (2026-12-16). `QUADRIC_KAT_VECTORS` limits `tests/kat.rs` to the first vectors
  of each file.

### Changed

- The requirement of side-channel-toolkit is 0.2.3 (0.2.1 before). Its `wipe` now clears with
  `memset` and then hands the bytes to an empty block of inline assembly that the compiler must take
  as reading them, where it made volatile writes of eight bytes, and a wipe of 4 KB to 164 KB is two
  to five times faster (its issue #1). This crate's `Scratch` and `SecretVec` buffers, its calls of
  `wipe::wipe` and `wipe_vec` and its wipe of the stack go through it, while the values in a
  `Secret` keep zeroize's wipe. The other modules that it uses, `ct`, `ctgrind` and `dit`, have the
  same source in 0.2.3 as in 0.2.1 (the optimization barriers behind `ct` gained two items and
  changed no line).
- Key generation of MAYO_1 and MAYO_2 reads `P1` and `P2` from the AES-128-CTR stream of the public
  seed a piece at a time (`StreamRows`, at most 16 KiB of `P1` a piece, the stream entered at the
  block of each piece's first byte), and computes `W = P1 O + P2` and `Oᵀ W` in passes of rows (one
  with AVX2, GFNI and NEON, of 16 KiB with the portable products), the rows of `P2` written straight
  into `W`, where it expanded the whole of `P1 ‖ P2` first. With glibc's default thresholds of
  `malloc` the buffers of the whole matrices (129,600 bytes of `P1` for MAYO_1, just under the 128
  KiB threshold of `mmap`) made the heap grow and shrink with `brk` in every call, 403 and 600 calls
  of `brk` in 200 key generations of MAYO_1 and MAYO_2, and 8 and 1 page faults a call: key
  generation of MAYO_1 then took 1.87 times as long as with the thresholds raised (calls 10 to 199
  of fresh processes on an AMD EPYC Milan, 2026-12-16), the README's 1.81. Now it takes 0.998 times
  (MAYO_2: 1.008, 0.2.6: 1.52) without a page fault, and every cell of the crate's benchmark 0.976
  to 1.008 times its time with the thresholds raised. The first calls of a fresh process pay for the
  heap that they find. With glibc's defaults the first key generation of MAYO_1 takes 117 to 137 µs
  (0.2.6: 182 to 227), but the first expansion of its secret key 185 to 213 µs, its `P1 ‖ L` mapped
  afresh (0.2.6: 85 to 99, from the heap that its larger key generation had left), and the first
  signing with the compact key 273 to 302 µs (0.2.6: 217 to 260), in two runs of ten rounds whose
  first calls differ by about 10 % (2026-12-16 and 17): a key generation then a signing take 0.90 to
  1.04 times 0.2.6's time over the four sets, 1.01 to 1.05 with an expansion and a signing with the
  expanded key in between, with page faults within 3 % of 0.2.6's. Key generation allocates the
  public key's bytes before its matrices. Allocated after them, behind the products, which free `W`
  when they return, they took the start of the space that `W` left, just above the freed `P1 ‖ P2`,
  and with glibc's thresholds raised the first expansion of a secret key of MAYO_3 and MAYO_5 after
  a key generation then grew the heap by 368 and 692 KiB, with 77 and 173 page faults (0.2.6: no
  growth, 16 and 29), the two sequences taking 1.13 to 1.15 times 0.2.6's time, as a log of the
  allocations on the AVX2 path showed. Now these sequences take 0.95 to 1.00 times 0.2.6's time with
  the thresholds raised, with 2 to 6 % fewer page faults for MAYO_3 and MAYO_5. MAYO_3 and MAYO_5
  keep their whole `P1 ‖ P2` (376 and 842 KB, over that threshold, which never made the heap cycle)
  through the same kernels (`matrix::WholeRows`, one pass, one piece): in pieces their key
  generation took 1.05 and 1.02 times 0.2.6's time on the Apple M4, although it executed 2 % fewer
  instructions (Callgrind on a Neoverse V2). Against 0.2.6, with glibc's thresholds raised and the
  calls of both alternated in one program, key generation takes 0.949 to 0.994 times its time on the
  Apple M4, 0.964 to 1.013 with AVX2 on an AMD EPYC Milan (1.013 for MAYO_5 in the build whose
  functions are not aligned, where the same code against itself gave 1.005), and with GFNI on an AMD
  EPYC 9B14 1.015 to 1.017 for MAYO_1 and MAYO_3, 0.992 to 0.994 for MAYO_2 and 0.990 to 0.993 for
  MAYO_5, MAYO_1 and MAYO_3 beyond that machine's spread of the same code against itself (0.997 to
  1.001), in the builds with every function aligned too (2026-12-17). The outputs are the same.
- An expanded secret key holds `P1 ‖ L` in one buffer where `P1` is in whole limbs (as an expanded
  public key holds `P1 ‖ P2` since 0.2.6), 155,200 bytes for MAYO_1, which glibc's default `malloc`
  serves by `mmap` the first time and then from the heap with its thresholds raised above it. With
  `P1` (129,600 bytes, just under the 128 KiB threshold of `mmap`) and `L` apart, the expansion of
  a secret key of MAYO_1 had the pattern of 0.2.6's key generation, and with the leaner key
  generation before it made the heap grow and shrink in every call too (1.77 times its time with
  the thresholds raised, 8 page faults a call, where it now takes 1.000 times without a fault). The
  encodings and the comparison of expanded keys are the same: `P1` is compared as before, `L`
  without an early exit.
- Secret keys compare without an early exit in every build (`subtle`, as with `constant-time`
  before), where the default build compared their bytes with `==`, which LLVM had made AVX's
  `VXORPS` and `VORPS` on 256 bits where the target has AVX but not AVX2.
- The instruction audit (`tools/doit`) builds `amdfam10`, `sandybridge`, `core2` and `bdver2` too,
  28 builds for x86 (README, "Side channels"). `amdfam10` held nothing beyond the exceptions. With
  AVX but without AVX2 (`sandybridge`, `bdver2`) LLVM made the portable code's 64-bit logic AVX's
  floating-point instructions on 256 bits (`VANDPS`, `VORPS`, `VXORPS`, `VSHUFPS`, `VBLENDPS`,
  `VSHUFPD`, `VMOVLPS`, `VMOVUPD`), which Intel's list does not hold: 193 in 19 functions of
  `sandybridge`'s default build, in the transposes of the linear system (`transpose_16x16_nibbles`),
  the masks of the products by a scalar (`gf16::bit`, `Masks::new`, `compute_rhs`), `column_madd` of
  the back substitution, `y − A r` and the rank test of the solver, and the zero test of `vec![[0;
  L]; n]`. `gf16::opaque_avx1`, a barrier where the target has AVX but not AVX2 and the identity
  elsewhere, holds these values in general registers, the rank test is `gf16::or_bytes`, the zeroed
  buffers of m-vectors come from `alloc_zeroed` in every backend (`matrix::zeroed`, NEON's `zeroed`
  before), and TBM's `BLSFILL` of the AVX2 pivot's mask in `bdver2`'s builds gives way to
  `gf16::opaque_tbm`. The builds without AVX compile these functions as before (the zeroed buffers
  and the comparisons of keys aside, x86-64 and i686 compared function by function). `sandybridge`
  now keeps to the list. XOP's compares and shifts by vectors (`VPCOMGTB`, `VPCOMNEQB`, `VPSHLB`,
  `VPSHLW`, `VPSHLQ`) and SSE4a's `INSERTQ` in `bdver2`'s builds, and the copies of 72 bytes or more
  by `REP MOVSQ` in `core2`'s, are left out of the README's claim, pinned per function and build and
  not judged (`PROCESSOR_ALLOWED`), the rest of these builds audited. TBM's `BEXTR` with an
  immediate, with which `bdver2`'s builds mask the public counts that the others mask with `BZHI`,
  is allowed in `BZHI`'s functions.
- The audit's driver is a member of the repository's workspace (`tools/doit/driver`, not a default
  member), as quadric-qruov's: built as a workspace of its own it hashed quadric-mayo's absolute
  path into the crate's metadata, through which the records of `allowed.json` could follow the
  checkout's directory. The records of two directories with two Cargo homes are the same byte for
  byte (`tools/doit/README.md` says how to check them at a release, whose version moves them).
- AES-128's key schedule on AArch64 (`prng::armv8::expand_key`) is not inlined: with fat LTO on
  `aarch64-apple-darwin` it was inlined into key generation through the new stream, where the audit
  found its `FMOV` of each word of the public seed's schedule from a vector register.
- On targets other than x86 and AArch64 the assembly of the library was read for multiplies,
  divisions, branches and lookups on secrets (README, "Side channels": `thumbv6m-none-eabi`,
  `thumbv7m-none-eabi`, `thumbv7em-none-eabihf`, `riscv64gc-unknown-linux-musl`), with the times
  of the multiplies and divisions from the Technical Reference Manuals of the Cortex-M0, M3 and M4
  and RISC-V's Zkt. ARMv6-M has no divide instruction: its divisions are calls of
  compiler-builtins' `__aeabi_uidiv` and `__aeabi_uidivmod`, whose time depends on their operands,
  244 in the build with `constant-time`, and the operands of each, traced in the optimized LLVM IR,
  are lengths, dimensions, loop counts and constants, none a secret. On ARMv6-M, which also has no
  64-bit multiply, LLVM had made the masks of `y − A r` (the bits of `r` shifted by eight,
  minus themselves) a multiplication by 255 and called `__aeabi_lmul` with the secret bits:
  compiler-builtins' straight-line products of 16-bit halves, without a branch.
  `gf16::opaque_other`, an empty `asm!` on 32-bit Arm and RISC-V (`core::hint::black_box` on other
  targets, the identity on x86 and AArch64), now hides the shifted value. A unit test checks every
  barrier and that form.
- The buffers of signing are side-channel-toolkit's `SecretVec`, which its `wipe` clears when they
  are dropped, where they were `wipe::Secret<Vec<_>>`, which zeroize cleared: the matrices of
  `SignBuffers` (`M_i`, `V P1 Vᵀ`, `P1 Vᵀ` and `Pᵀ`), the masks of `O` and of `Vᵀ` for the
  portable products, the columns of `O`, the matrix of the linear system, and the solver's packed
  rows, factors and `t`. With 0.2.3's wipe, signing takes 0.973 to 0.990 times the time of the same
  code with `Secret<Vec<_>>` on the Apple M4, 0.978 to 0.997 with AVX2 and 0.960 to 0.995 on i686 on
  an AMD EPYC Milan (the SSE2 code 0.978 to 1.015, within the spread of the same code against
  itself), and 0.985 to 1.004 with AVX2 and with GFNI on an AMD EPYC 9B14 (one program with both,
  their calls alternated, six rounds, glibc's thresholds raised, 2026-12-16).
- criterion, which the benchmark alone takes, is a dev-dependency of x86-64, 32-bit x86 and AArch64
  only: its `alloca` compiles C for the target, and the tests under QEMU build without a C compiler
  for riscv64 and 32-bit Arm. `tests/support/mod.rs` names what it takes of `alloc`, for
  `tools/qemu`, which includes it without the standard library.

## [0.2.6] - 2026-12-15

### Changed

- AES-128-CTR (`prng`): the 256-bit VAES path keeps the counters of its blocks in a register, as
  the 512-bit path does (`VPADDD`, put big-endian by `VPSHUFB`), where it built each counter block
  in general registers, and the 512-bit path encrypts the blocks past its last whole group in as
  many 512-bit registers as they need, where it passed them to the 256-bit path. An expanded public
  key holds `P1 ‖ P2` in whole limbs in one buffer, which one pass of the stream fills as MAYO-C's
  `expand_P1_P2` does, where it had two (and two passes for MAYO_1 and MAYO_2). The expansion of a
  public key takes 0.978 to 0.994 times 0.2.5's time with GFNI and AVX-512 and 0.985 to 0.995 with
  the AVX2 code (an AMD EPYC 9B14, the performance below).
- Signing: the secret buffers of the attempts (the bytes of `V` and `r`, `V` decoded, the linear
  system, `y`, `r`, the solution and the vectors of the signature) are one buffer, allocated and
  wiped once, where they were seven. The elements of `O x_i` (the vectors of a signature) and of
  the sum of `compute_rhs` are decoded a vector at a time (`gf16::decode_limbs`, the SSE2 blocks of
  `decode` on x86) and added through `opaque` eight bytes at a time (`gf16::xor_bytes`), where each
  element took a shift, a mask and a barrier of its own. With AVX2, signing executes 0.996 to
  1.003 times 0.2.4's instructions per call (Callgrind on an AMD EPYC Milan, 10 calls of each
  set, both forms of the key), where 0.2.5 executed 1.005 to 1.016 times them.
- An expanded secret key keeps the matrix of each element of `O` where the GFNI backend signs
  (`gfni::o_matrices`, `v·o` words: 5,120 to 13,632 bytes more, wiped with the rest of the key),
  so that signing with it reads them, where each signature made them and wiped them. Signing with
  an expanded key takes 0.980 (MAYO_2) to 0.993 times the time without them, and the expansion of
  a secret key 1.000 to 1.017 times 0.2.5's time (MAYO_2 the most), on the AMD EPYC 9B14.
- Performance on the AMD EPYC 9B14 (a Google Cloud c3d-standard-8, 2026-12-15, rustc 1.100.1, gcc
  15.2, one program that links this version, 0.2.5, 0.2.4 and the round-3 package's GFNI build,
  whose calls alternate on the same inputs and one key pair, the median over eight rounds of the
  median of the 300 ratios of a cell's calls): against 0.2.5 with GFNI 0.969 to 1.017 (the median
  of the 28 cells 0.993), signing with an expanded key 0.969 to 0.990 and with a compact one 0.989
  to 0.996. Against the package's GFNI build 0.70 to 0.98, but for the expansion of a public key of
  MAYO_1 and MAYO_2 (1.011 and 1.016, whose AES loops take the same time on both sides by perf's
  samples: the rest is mostly the allocation of the expanded key and of its `P3`, which the
  package's API leaves to its caller) and the signing of MAYO_2 with an expanded key (1.006 with
  the default features, 1.001 with `constant-time`, 0.991 and 0.996 with every function aligned
  to 64 bytes, and 0.985 timed in a process of its own). The AVX2 code there
  (`--cfg quadric_mayo_backend="avx2"`, a quiet machine) takes 0.983 to 1.009 times 0.2.4's time
  (median 0.999, the highest MAYO_3's key generation, which this version did not change) and 0.977
  to 1.001 times 0.2.5's, where the shared AMD EPYC Milan of 0.2.5's measurements could not
  resolve 1 to 3 %. On that AMD EPYC Milan (AVX2 and 256-bit VAES, the same program, six rounds, a
  load average of about 120) this version takes 0.959 to 1.023 times 0.2.5's time (median 0.988),
  0.959 to 0.968 to expand a public key, the SSE2 code of processors without AVX2 0.985 to 1.029
  (median 0.999) and i686 0.988 to 1.014 (median 1.000): the cells above 1.01 there run 0.2.5's
  instructions per call within 0.03 % (Callgrind), so the machine's spread. On an Apple M4 it takes
  0.986 to 1.003 times 0.2.5's time (median 0.996) with the default features and 0.984 to 1.012
  with `constant-time`, signing with an expanded key 0.987 to 0.998.
- The deepest stack of the operations (signing with a compact key): 5,688 bytes with AVX2 (5,592
  in 0.2.5), 5,480 with GFNI and AVX-512 (5,608), 5,320 with the SSE2 code of processors without
  AVX2 (5,256), 3,908 on i686 (3,892) and 4,352 on AArch64 macOS in one run (4,384 the most of
  eight in 0.2.5), within the 8 KiB that the operations wipe (2026-12-15).
- `tools/doit/allowed.json`: 40 pinned counts of admitted classes follow the code: one more
  indirect call in the expanded secret key's wipe (the kept matrices, through the GOT to the
  toolkit's wipe), two more memory `movsd` in signing on i686 (the bookkeeping of the one buffer),
  and fewer indirect calls in signing with fat LTO (fewer buffers to allocate and wipe). No finding
  in any build.
- The requirement of side-channel-toolkit is 0.2.1 (0.2 before). The modules of it that this crate
  uses, `ct`, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.1 as in 0.2.0, the version of
  the repository's lock before, and the crate takes the same features of it.

## [0.2.5] - 2026-12-14

### Added

- A GFNI backend on x86-64 processors with GFNI and AVX-512 (F, BW and VL), detected at run time
  with the feature `std` (`src/gfni.rs`, `Backend::Gfni`, named `"gfni"`), after MAYO-C's GFNI
  build: the products of m-vectors by scalars of key generation, the expansion of a secret key,
  signing and verification as affine maps of bytes (`GF2P8AFFINEQB`). The multiplication by a scalar
  is linear over GF(2), a matrix of 8 × 8 bits applied to each byte. Two m-vectors share the bytes
  of a register, a nibble each, so that one matrix of 2 × 2 blocks of scalars gives four products
  and two sums an element, two pairs of entries a turn adding into one three-input XOR
  (`VPTERNLOGQ`). Signing keeps `P1 Vᵀ`, and verification `P S`, in that form, and multiplies both
  halves of a pair by one scalar for `V (P1 Vᵀ)`, `(P1 Vᵀ)ᵀ O` and `S (P S)`, as MAYO-C does. The
  matrices of secret scalars come from a table of the sixteen in two registers by `VPERMT2Q`, the
  scalar its index in a register. The linear system of signing is built there too (MAYO-C's
  `compute_A`: each block of `A` sums its `k` shifted blocks of `M` in registers, moved by 8 × 8
  transposes of 64-bit lanes, the rows above `m` fold and `y − A r` comes with `GF2P8AFFINEQB`, and
  16 × 16 transposes of nibbles spread `A` into bytes), and so is `O x` of the vectors of a
  signature, one matrix of an element of `O` a 64-bit lane. The echelon form and the back
  substitution stay on AVX2. On an AMD EPYC 9B14 (Zen 4, a Google Cloud c3d-standard-8 instance) the
  operations that multiply take 0.43 to 0.79 times the time of the AVX2 code (key generation 0.58 to
  0.78, the expansion of a secret key 0.49 to 0.70, signing 0.54 to 0.73, verification 0.43 to
  0.79), and against the package's GFNI build 0.71 to 0.96 for key generation, the expansion of a
  secret key and signing with a compact key, 0.75 to 1.03 for signing with an expanded one (1.03 for
  MAYO_2 by criterion's mean, 1.00 call by call) and 0.73 to 0.93 for verification (the README's
  performance). The deepest stack of the operations is 5,608 bytes with the GFNI code (on the EPYC
  9B14), 5,592 with the AVX2 code, 5,256 with the SSE2 code of processors without AVX2 and 3,892
  on i686 (signing with a compact key, the final code of this version, 2026-12-13).
- AES-128-CTR on 512-bit VAES where AVX-512 is there too (`prng::vaes512`): four blocks a register,
  six registers in flight, the round keys in registers and the counters kept and counted in
  registers (`VPADDD`, put big-endian by `VPSHUFB`), after MAYO-C's GFNI build. The expansion of a
  public key takes 0.91 to 0.92 times the time of the 256-bit path, and 0.98 to 1.06 times that of
  the package's GFNI build.
- `--cfg quadric_mayo_backend="avx2"`, which keeps the AVX2 code (the products, and AES-128-CTR on
  256-bit registers) where GFNI and AVX-512 are there too, for comparisons and for tests of that
  path.
- A test of each GFNI product against the portable one, for the four parameter sets, from packed
  `P1` and `P1 ‖ P2` too, over attempts that reuse the state of a signature, with every output
  buffer filled with a pattern first (`P3` comes as a new vector), of the GFNI linear system and of
  the vectors of a signature against the portable code, and of the matrices, blocks of scalars and
  transposes against scalar code, each skipped with a note where the processor lacks GFNI or
  AVX-512. The test of AES-128-CTR takes lengths around the groups of the 512-bit path too.

- `tools/doit`: the instruction audit of x86-64 and i686. It builds a program that runs every
  operation on a secret key (key generation from a seed and from a generator, the encodings,
  comparisons, clones and wipes of both forms of the secret key, its expansion, signing with each
  form, verification) in release for six target CPUs of x86-64 (`x86-64` to `sapphirerapids`), for
  i686 (its own CPU, `znver3` and `haswell`), and for x86-64 at its default CPU with one codegen
  unit and fat LTO (`x86-64-lto`), with and without `constant-time`, each from an empty directory,
  with the dependencies of `Cargo.lock` (`--locked`, and every package checked by `cargo metadata`
  to come from the source that the lock names), the profile, the compiler and its flags pinned
  whatever the environment and the config files say (the toolchain that the caller chose resolved
  once to the paths of its `rustc` and `cargo`, which must be a stable release, and
  `RUSTC_BOOTSTRAP`, `RUSTUP_TOOLCHAIN` and the like dropped), and fails on any instruction that
  takes a secret and is not on Intel's list of instructions whose time does not depend on their data
  operands (an instruction with the prefix `LOCK` read as XED's locked form, which the list does not
  name, and objdump's `vpcmpeq*` into a mask register by its encoding, which tells `VPCMPEQD` from
  `VPCMPD` with the predicate 0), on jumps and calls through registers or tables, on bytes that
  objdump cannot decode and lines it cannot read as instructions (a pseudo-prefix such as `{vex}` is
  dropped only where it names an encoding), and on a legacy SSE instruction in a function with
  256-bit or 512-bit code (the SSE/AVX transition on Intel's processors), but for the documented
  exceptions (its README: unmasked `VMOVUPS` and `VMOVAPS`, and the memory forms of SSE2's `MOVSD`,
  XED's `MOVSD_XMM`, the legacy encoding of the listed `VMOVSD`, as a judgment beyond the list, but
  not the masked moves, `MOVSD` between registers, `CMPSD` or the double-precision moves), whose
  `DIV`, `BZHI` and memory `MOVSD` (and calls and tail calls of the division helpers) it pins by
  their count in each function of each build (`allowed.json`). `--moves` counts the moves beyond the
  list. It exits with 1 on a finding and with 2 when a build or a tool fails, a build lacks one of
  the functions that compute on secrets (each instance named, the product kernels among them),
  `allowed.json` cannot be read or written, or the host is not x86-64 Linux. Compile only, Python's
  standard library. With `--aarch64` it audits the same program for `aarch64-unknown-linux-gnu` and
  `aarch64-apple-darwin`, in the release profile and with one codegen unit and fat LTO, with and
  without `constant-time` (eight builds, compile only, on any Linux host), against the A64
  instructions that the Arm Architecture Reference Manual calls data-independent-time instructions
  (`arm-dit.txt`, from DDI 0487 M.d), from the assembly of every codegen unit (the files checked to
  come from one compilation with all units present) and of the one module after LTO, reading
  functions only (not the data of statics), with its own documented exceptions (`FMOV (general)`,
  kept apart from `FMOV (register)`, which none may have, `UDIV` and `BR`/`BLR` only where each was
  read in this crate's functions, pinned, and `MRS` and `MSR` of `PSTATE.DIT` only), and bytes in a
  function's code and operands of SVE and SME as findings. It reads a function whose label carries
  any suffix of LLVM's, and stops on a label of an audited crate that it cannot read.
- `--cfg quadric_mayo_backend="sse2"`, which runs on any x86-64 processor the code of those without
  AVX2 (the portable products on SSE2, and AES-128-CTR on AES-NI), for comparisons and for tests
  of that path.

### Changed

- Every instruction that takes a secret is on Intel's list (or a documented exception) in the twenty
  x86 builds that `tools/doit` audits (for i686's own CPU with the memory forms of `MOVSD`, the next
  point). It was not so in 0.2.4's builds, its default one among them (215 instructions off the list
  in 38 functions): there LLVM had turned `gf16::add` in the AVX2 products (`avx2::m_and_vpv_in`,
  `avx2::p3_upper_in`) into `VXORPS` on secret m-vectors, `gf16::element` in the right-hand side of
  signing into `ANDPD`, the multiples by `x` of the columns of `O` into `SHUFPS`, and the portable
  products and linear system into `ANDPD`, `XORPD`, `SHUFPD` and `MOVLHPS`. Built for newer
  processors it had turned loops of the portable code on secrets into gathers and scatters,
  `VPERMT2B`, floating-point logic and `BLSI` and `BZHI`, and for i686 into floating-point logic and
  shuffles (`ANDPS`, `UNPCKLPS`, `MOVLHPS`, `SHUFPS`). An empty `asm!` on x86 (`gf16::opaque`) now
  holds such values in general registers, on i686 the multiples by the powers of `x`, the masked
  sums of the products and the sums of m-vectors work on the 32-bit halves of each limb
  (`gf16::halves`), the AVX2 echelon form takes its lowest set bit without `BLSI`, and the AVX2
  `y − A r` folds its lanes in general registers, each word through the barrier. As a precaution the
  barrier also stands where a shift and a mask of a secret, or a chain of loads, logic and stores on
  secrets, has the shape that became an instruction off the list elsewhere (`BEXTR` where LLVM tunes
  for AMD's processors, floating-point logic): the bits of a scalar in `gf16::mul` and in its masks,
  the right-hand side of signing, the portable echelon form and back substitution. SHAKE256 runs on
  the crate's own Keccak-f\[1600\] on i686 too (on x86, then, no secret reaches the `shake` and
  `keccak` crates), where LLVM had built the `shake` crate's absorption for processors with AVX into
  `VXORPS` and `VMOVLPS` on the secret seed. The barrier is the identity on targets other than x86
  and AArch64 (on AArch64 it holds values in general registers since the change below that closes
  the DIT gap). Against the code before, the default build took 0.98 to 1.02 times the time on an
  AMD EPYC 9B14 with GFNI (criterion, mean 1.004, and per call, mean 1.003) and 0.99 to 1.02 on an
  AMD EPYC Milan with AVX2 (per call on a shared machine, mean 1.006). The barriers added after that
  (in the sums that fold `A`, in the AVX2 `y − A r` and in the portable linear system) changed the
  time of signing by at most 0.6 % (0.994 to 1.003 times with GFNI and 0.994 to 1.005 with the AVX2
  code, per call on the EPYC 9B14). The barriers kept the portable products scalar at first, where
  LLVM had used SSE2 with the instructions above. They run on SSE2 assembly of listed instructions
  now (below).
- In the two builds for i686's own CPU (`pentium4`, SSE2 without AVX), with and without
  `constant-time`, LLVM loads and stores 64-bit values with SSE2's `MOVSD` (XED's `MOVSD_XMM`: 1,119
  sites in 45 functions, the 8-byte pieces of the copies of secret data), which Intel's list does
  not name, its `MOVSD` being the string move, which the audit had taken it for until 2026-12-14. No
  change to the crate's code removes them: with AVX, as for `znver3` and `haswell`, LLVM takes
  `VMOVSD`, which the list names, and on x86-64 general registers. The audit admits these memory
  forms, a 64-bit load or store, as the legacy encoding of `VMOVSD`, under the judgment that admits
  `VMOVUPS`, each site pinned. `MOVSD` between registers, a merge, and `CMPSD` remain findings, and
  none of the twenty builds has one.

- `Backend` has the variant `Gfni` (the enum is `#[non_exhaustive]`), which `Backend::selected`
  returns on processors with GFNI and AVX-512.
- On x86 with SSE2 (x86-64 processors without AVX2, and i686), the portable products are assembly of
  instructions on Intel's list (`gf16::sse2`: `MOVDQU`, `MOVDQA`, `MOVQ`, `PSHUFD`, `PUNPCKLQDQ`,
  `PUNPCKLBW`, `PUNPCKHBW`, `PACKUSWB`, `PAND`, `POR`, `PXOR`, `PSLLQ`, `PSRLQ`, `PSLLW`, `PSRLW`).
  The products of one m-vector by the scalars of a row or a column of a matrix are one loop
  (`gf16::madd_columns`), the m-vector's multiples by `x`, `x²` and `x³` prepared in registers once
  (two lanes of two limbs and the odd limb on x86-64, one lane on i686), the masks of two bits
  loaded as they lie in memory and multiplying crossed pairs of limbs, so that a lane takes two
  shuffles and eight logic operations, and an entry of `P1` and its transpose share the prepared
  multiples. The back substitution of signing works on columns, sixteen rows to a register, and the
  decoding of secret nibbles sixteen bytes at a time. The echelon form packs and unpacks its rows
  sixteen elements a register (`PACKUSWB`, `PUNPCKLBW`), sums the candidate rows into the pivot row
  two limbs a register, and keeps its masks and comparisons in registers behind `gf16::opaque`,
  where `black_box` moved them through memory. On i686, which has too few general registers for the
  eight of x86-64's kernels, the kernels of an entry of `P1` and its transpose read the second
  target's accumulator and masks from memory between their two loops. Against 0.2.4's portable code
  on an AMD EPYC Milan (`--cfg quadric_mayo_backend="portable"`, which also moves 0.2.4's
  AES-128-CTR to the `aes` crate) the SSE2 path (`--cfg quadric_mayo_backend="sse2"`) takes 0.21 to
  1.03 times the time (median 0.71), with `constant-time` 0.20 to 1.02 (median 0.68): key generation
  and the expansion of a secret key 0.62 to 0.72, signing 0.67 to 0.80 with a compact key and 0.80
  to 0.96 with an expanded one, verification 0.51 to 0.68 with a compact key and 0.95 to 1.03 with
  an expanded one (0.991 to 0.996 of 0.2.4's instructions per call). On i686 0.59 to 1.03 (median
  0.95), with `constant-time` 0.57 to 1.05 (median 0.97): key generation, the expansion of a secret
  key and signing 0.57 to 0.78 for MAYO_1, MAYO_3 and MAYO_5 and 0.92 to 1.02 for MAYO_2,
  verification and the expansion of a public key 0.94 to 1.05 at 0.2.4's instructions per call (per
  call, eight rounds alternated, 2026-12-13, the README's performance).
- On AArch64 the portable kernels that the NEON backend calls (the right-hand side of signing, the
  columns of `O`, `O x`) are assembly of instructions that DIT covers (`gf16::a64`), and
  `gf16::opaque` holds values in general registers on AArch64 too: LLVM had vectorized that code
  with `FMOV` between vector and general registers on secrets, which DIT does not cover, in 0.2.4 as
  well. The AArch64 audit (`tools/doit --aarch64`) passes in its eight builds. Against 0.2.4 on an
  Apple M4 the operations take 0.986 to 1.024 times the time (median 1.003), with `constant-time`
  0.986 to 1.018 (median 1.005): signing up to 2.4 % more (MAYO_2 with an expanded key), the cost of
  those barriers and kernels (per call, four rounds alternated, 2026-12-13).
- The NEON backend allocates its buffers of zeros zeroed (`neon::zeroed`, `alloc_zeroed`, as
  `vec![[0; N]; n]` allocates a zero element) rather than by `vec!`, whose `alloc::vec::from_elem`
  tests the element for zero by moving it from a vector register to a general one with
  `FMOV (general)` on AArch64: a zero here, but in a function that every caller with that element
  type shares, where the AArch64 audit could not tell a secret element from it. The AVX2 transposes
  of the linear system read the m-vectors after the first through a pointer to the whole slice, and
  `gf16::Masks`, which the SSE2 kernels read at a stride of 32 bytes, is `repr(transparent)`.
- In builds with AVX enabled at compile time (`-C target-cpu=haswell` and later, `x86-64-v3`, also
  for i686) the SSE2 kernels are assembled in the VEX encoding of the same instructions (`sse!` in
  `gf16::sse2`): beside the compiler's 256-bit code their legacy encoding paid the SSE/AVX
  transition on Intel's processors, in 13 to 22 functions of each such build (the products, the
  decoding of `O`, the right-hand side of signing, the echelon form on i686), which the audit now
  finds. On i686 the spreading of nibbles into bytes of the linear system works on 32-bit words,
  where LLVM had copied a 64-bit value by `MOVAPD`, which is not on Intel's list.
- In the AVX2 functions the sums of m-vectors are assembly in the VEX encoding: the SSE2 assembly,
  legacy-encoded and inlined there after 256-bit code, made key generation take up to 1.39 times as
  long on Zen 3. For the upper triangle of `P3` they take 32 bytes at a time, as the products write
  its entries: with 16 bytes at a time key generation of MAYO_2 took 1.02 to 1.04 times 0.2.4's time
  on the EPYC with 0.3 % more instructions. The sums of shifted m-vectors of the linear system on
  AVX2 are assembly too, where a build with one codegen unit and fat LTO had made floating-point
  instructions (`VUNPCKLPD`, `VXORPS`) of their intrinsics, and their shift counts reach the
  registers by `VMOVD` in assembly, where LLVM had used `VMOVSS`. Against 0.2.4 on an AMD EPYC Milan
  with AVX2 the operations take 0.95 to 1.08 times the time (median 1.00), with `constant-time` 0.93
  to 1.03 (median 0.99), the two builds timing the same code on x86 and differing by up to 0.13 in a
  cell, which is what that shared machine resolves, at 0.997 to 1.016 times 0.2.4's instructions per
  call (signing 1.005 to 1.016). On an AMD EPYC 9B14 with GFNI and AVX-512 the operations take 0.43
  to 0.92 times 0.2.4's time (median 0.63), with `constant-time` alike (per call, eight and six
  rounds alternated, 2026-12-13).
- The requirement of side-channel-toolkit is 0.2 (0.1.10 before). The modules of it that this crate
  uses, `ct`, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.0 as in 0.1.10, the version
  of the repository's lock before, and the crate takes the same features of it.

## [0.2.4] - 2026-12-12

### Added

- A test that holds `STACK_WIPE` to the stack that key generation, the expansion of a secret key
  and signing with each form of the key use, measured for each parameter set with
  side-channel-toolkit's `wipe::stack_depth` in a release build without the feature `zeroize`
  (`stack_wipe_covers_the_operations`, ignored in other builds): it fails when an operation comes
  within 1,536 bytes of the 8 KiB that the wipe covers.

### Changed

- side-channel-toolkit 0.1.10 at least (was 0.1.8), for `wipe::SecretVec::spare_capacity_mut` and
  `wipe::SecretVec::set_len`.
- On x86-64, SHAKE256 runs on a Keccak-f\[1600\] of the crate (`src/keccak.rs`): each round written
  out lane by lane on a copy of the state that LLVM keeps in registers, two rounds a turn, compiled
  a second time for BMI1 and BMI2 (`ANDN`, `RORX`), which the feature `std` detects. 4,527
  instructions a permutation, against 6,364 for the software rounds of the `keccak` crate that
  `shake` uses and 4,691 for MAYO-C's `fips202.c` built with gcc 13.3 `-O3 -march=native`.
  Elsewhere the `shake` crate stays, with the SHA-3 instructions of AArch64 where the processor has
  them, and it is now a dependency only off x86-64.
- On x86-64 with AVX2, the echelon form of signing takes its masks as MAYO-C's does: whether each
  row of a column's window is the current row or below it from compares of the row numbers with the
  count of pivots in vector registers, the rows to sum into the pivot row from the lowest set bit of
  a word of the candidates whose element is not zero, the pivot from the summed row in a register,
  and its inverse from `PSHUFB` on a table of inverses. Its loops no longer pass masks through
  `core::hint::black_box`, whose memory clobber made each a store and a load, and it takes a third
  fewer instructions (MAYO_2: 199 K to 131 K, MAYO-C's 138 K). The rows past the window, all below
  the current one, take no mask. The back substitution moves 32 bytes at a time, reads a row's own
  value once, and tests each element with side-channel-toolkit's `ct::Mask`.
- On AVX2 the tables of `O` and `V` are built sixteen scalars at a time, both scalars of a table in
  the lanes of one register, and stored straight into place, with the rows of `O` loaded straight
  from it: half the instructions of a scalar at a time (MAYO_2's `O`: 20.6 K to 9.4 K). A first
  version that copied each row into a buffer and the tables through one made key generation of
  MAYO_1 and MAYO_3 2 to 3 % slower: a load of bytes just stored by narrower stores waits for them.
- On AVX2 the products with seven tables (MAYO_2's `O`), whose fourteen accumulators spilled two
  or three to the stack and moved others between registers at each entry, take them in two
  groups, four then three: in `P1 O` and `Oᵀ (P1 O + P2)` of key generation, `Wᵀ O` and `Λ O` of
  signing, and `(P1 + P1ᵀ) O` of the expansion of the secret key. There the groups take 2.6 % more
  instructions but 4.8 % less time on an AMD EPYC (Zen 3): the spilled accumulators made each entry
  wait for a store and a load. The runs along columns and strides go two entries a turn where at
  most ten accumulators allow it, in the passes of 32 bytes and now in the single pass too, whose
  flushes also check the outputs of a row once instead of one by one: 1 to 3 % fewer
  instructions in signing and verification.
- On AVX2 the verification of MAYO_2, whose m-vectors fill one register and whose rows keep the
  accumulators of all the tables of `k` in registers, takes its products with the dimensions fixed
  at compile time, as MAYO-C's loops come out of the compiler: no descriptions of runs to walk and
  no bounds to check, the tables of the signature built column by column on the stack, each row of
  `P S` written once by stores with `Λ s` added to its first product, so that `P S` needs no
  zeroing, and `S P Sᵀ`, `t` and Λ on the stack. A verification takes 115.2 K instructions instead
  of 137.8 K, against 129.3 K for MAYO-C's `mayo_verify_epk` (Callgrind on an AMD EPYC). The
  reduction modulo `f` of verification no longer passes its masks through `core::hint::black_box`,
  which signing keeps for its secret products.
- With VAES, AES-128-CTR encrypts seven registers of two blocks a turn and reads each round's key
  from memory where the round needs it. Before, eight registers and the eleven round keys did not
  fit in the sixteen vector registers, and LLVM ran the rounds of one register after the other:
  the stream of MAYO_2's `P1 ‖ P2` took 2.4 % more time than MAYO-C's loop on an AMD EPYC (Zen 3),
  and takes 5.3 % less now. The expansion of a public key takes 3 to 8 % less time, key generation
  about 3 % less.
- The buffers of secrets of the vector backends (the rows of the echelon forms, the buffers of the
  back substitutions, the full `Oᵀ (P1 O + P2)` of key generation before its upper part, and the
  tables of `O` and `V`) are side-channel-toolkit's `wipe::SecretVec` instead of a buffer of the
  crate's own, which is gone. The AVX2 builders write the tables into its spare capacity
  (`spare_capacity_mut`, `set_len`), and a second attempt of signing wipes the tables of `V` of
  the first before it builds its own. On x86-64 the instruction counts of key generation, the
  expansions and verification stayed the same within three a call, and signing takes 26 to 40 more
  a call, 308 to 314 more for MAYO_1, whose signing retries about 6.6 % of its attempts: at most
  0.03 % (Cachegrind, 21 signatures).
- Signing wipes its byte buffers eight bytes a write (`wipe::Scratch`) instead of one, and zeroes
  the buffers of its products again only before a second attempt, the allocation having zeroed
  them for the first. Λ comes from AES-128-CTR straight into its limbs (MAYO_1, MAYO_2) or through
  memory that is not zeroed (MAYO_3, MAYO_5). Verification keeps the signature's elements, `y` and
  its zero target on the stack, and builds the tables of the signature straight into place.
- The deepest stack use is 5,368 bytes on x86-64 with AVX2 (5,240 for 0.2.3: the counter mode with
  VAES now keeps its round keys in its frame, above) and 4,368 on AArch64 (4,352 for 0.2.3 in the
  same session), for signing with a compact key. Signing allocates its byte buffers itself: in
  side-channel-toolkit's `Scratch::zeroed`, not inlined before 0.1.10, the allocator ran 128 to 176
  bytes deeper on AArch64.
- Timings on an AMD EPYC (Zen 3, VAES) virtual machine shared with other users (load average 142 to
  149, 2026-12-11, the means of criterion's estimates of two alternated runs): against 0.2.3,
  signing takes 0.79 to 0.92 times the time, verification 0.82 to 1.00, key generation 0.89 to 0.97
  and the expansions 0.89 to 0.98. Against the medians of MAYO-C's AVX2 build of round 3, this crate
  is ahead in 25 of the 28 cells of its benchmark (15 for 0.2.3 in the same runs), the others at
  1.00 to 1.04 times the package's time (MAYO_1's signing with an expanded key and MAYO_2's
  expansions), and in all 28 timed call by call as the package's bench times them (MAYO_1's signing
  retries about 6.6 % of its attempts, which a median leaves out and a mean counts). MAYO_2's
  verification, timed in one process that links the package's library, the two alternated call by
  call, takes 0.94 to 0.95 times the package's time with an expanded key and 0.95 to 0.96 with a
  compact one. On the Apple M4 against 0.2.3, signing takes 0.95 to 0.99 times the time and
  verification 0.99 to 1.02, key generation and the expansions 1.01 to 1.06 from code placement
  alone: built with every function aligned to 64 bytes, both versions take the same time within
  0.4 % in those cells.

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
