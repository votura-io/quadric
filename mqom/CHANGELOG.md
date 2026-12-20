# Changelog

All notable changes to this crate are listed here. The crate follows [semantic
versioning](https://semver.org). Before 1.0, a minor version may break the API.

## [Unreleased]

### Changed

- The README is shorter, as crates' READMEs are: what is tested and where the known answers come
  from, the side channels in full, the low-memory mode and the performance moved, word for word but
  for their cross-references, now links, to `docs/testing.md`, `docs/side-channels.md`,
  `docs/low-memory.md` and `docs/performance.md`, which it links and which the package includes.

### Fixed

- The README gave the version as 0.1. It gives none now.
- The crate's documentation gave the x86 audit as 44 builds on six target CPUs: the claim covers 52
  on eight, as the README said (of the 60 builds of the audit, `core2` and `bdver2` are left out of
  it).
- The text of the low-memory mode gave the heap of its signing as up to 67.5 KiB, where its table
  gives 67.2.
- `docs/side-channels.md`, the audit's README and its policy no longer call the admission of the
  memory forms of SSE2's `movsd` provisional: it is settled since 2026-12-14.

## [0.2.1] - 2026-12-20

### Changed

- The low-memory mode signs and verifies faster, the most for `ot`, whose big tree it walks a piece
  of 32 leaves at a time through a window that regroups the leaves by repetition. A profile of
  0.2.0's signing of L1-gf2-shorter-ot on the Apple M4 (`sample`, 4,313 µs a signature in the mode
  against 3,265 by default, 2026-12-19) put the difference in copies of a length known only at run
  time (365 µs: the window, the keys of the leaves' ciphers, the pieces and the path of the walk),
  in the bytes that the sponges in lockstep absorbed outside whole blocks one at a time (187), in
  the keys that `encrypt_each` took one at a time where they did not fill a group (167) and in the
  window's loop (146). The window now writes each leaf where its repetition's group takes it and
  hands the group on where it lies, without the buffer of a group that 0.2.0 copied it into (per·λ
  bytes, 256 to 768), with copies of a size fixed at compile time and counters in place of
  divisions. The keys of a repetition's leaves go into the caller's array, the salt whole and then
  the tweak. The left child on the path to a known leaf is one key and one block through
  `encrypt_each`, where 0.2.0 built and moved a cipher of 512 bytes, and the path, the root and a
  piece's root move as blocks of a fixed size. `encrypt_each` with the instructions of ARMv8 and
  AES-NI takes the keys left over after its groups as one smaller group (up to seven), as VAES did
  already, and the sponges in lockstep (the SHA-3 instructions of AArch64, two and four lanes on
  AVX2) XOR and copy the bytes outside whole blocks a word of eight bytes at a time. Those two serve
  the default build too. Calls of both versions alternated in one program, the inputs paired, this
  version's medians over 0.2.0's (below 1 faster, rustc 1.100.1, 2026-12-19):
  - the Apple M4 (15:42 to 15:47Z, load average 3.3 to 8.7), two passes of 240, 96 and 64 calls at
    levels 1, 3 and 5: in the mode `ot` signing 0.816 to 0.970 and verification 0.843 to 0.996, `ct`
    0.912 to 1.004 and 0.875 to 1.001, the default build 0.982 to 1.021, and 0.2.0 against itself in
    the mode 0.981 to 1.017
  - an AMD EPYC Milan with AVX2 (one core of a machine shared with other users, 17:35 to 17:45Z,
    load average 63 to 64), two passes of 120, 48 and 32 calls: `ot` 0.878 to 0.947 and 0.871 to
    0.946, `ct` 0.956 to 0.989 and 0.958 to 0.990, the default build 0.969 to 0.998, and 0.2.0
    against itself 0.989 to 1.033 in the mode and 0.996 to 1.011 by default. The mode's A/A of up to
    1.03 for signing at level 1, the same in both passes, is the placement of the code: with every
    function of both sides aligned to 64 bytes it is 0.997 to 1.006, and this version's mode signs
    in 0.879 to 0.954 (`ot`) and 0.953 to 0.988 (`ct`) of 0.2.0's time and verifies in 0.874 to
    0.950 and 0.949 to 0.989 (a control run, 19:40 to 19:50Z)
  - the same with the portable cfg (the bitsliced cipher and the words of 64 bits), two passes of
    60, 24 and 16 calls: `ot` 0.978 to 1.006 and 0.977 to 1.007, `ct` 0.979 to 1.010 and 0.980 to
    1.009, the default build 0.994 to 1.007, and 0.2.0 against itself in the mode 0.998 to 1.009.
    The helpers of the bitsliced cipher's SSE2 code (`rijndael::sse2`: the loads, stores and
    permutations of bits that `encrypt_states` calls) are inlined always (`#[inline(always)]`, their
    intrinsics in `unsafe` blocks under the module's cfg), where 0.2.0 marks them
    `#[target_feature(enable = "sse2")]` and `#[inline]`: with that module as 0.2.0 has it, a tree
    of this version compiled `encrypt_states` to 2,504 instructions against 0.2.0's 2,465 (39 more
    `MOVAPS` of spills, its frame 16 bytes larger), as the release profile's 16 codegen units split
    the crate otherwise, and Cachegrind counted 1.02 % more instructions for the signing of
    L3-gf2-shorter-ct and 0.49 % for key generation at level 3. Now `encrypt_states` is 2,465
    instructions, as 0.2.0's, and Cachegrind counts 0.0002 % more instructions than for 0.2.0 for
    the signing of L3-gf2-shorter-ct and 0.004 % for L1-gf16-fast-ct, and 1.2 to 2.5 % fewer for key
    generation (2026-12-19)
  - the same running 32-bit code (`i686-unknown-linux-gnu`, where the cipher is the bitsliced one),
    two passes of 60, 24 and 16 calls: `ot` 0.993 to 1.002 and 0.994 to 1.002, `ct` 0.999 to 1.002
    and 0.998 to 1.002, the default build 0.994 to 1.005, and 0.2.0 against itself in the mode 0.995
    to 1.001
  - an AMD EPYC 9B14 (Zen 4) with GFNI and 512-bit VAES (a c3d-standard-8 of Google Cloud, 17:10 to
    17:20Z, load average 1.0 to 3.9), two passes of 120, 48 and 32 calls: `ot` 0.828 to 0.935 and
    0.830 to 0.933, `ct` 0.920 to 0.984 and 0.926 to 0.982, the default build 0.986 to 1.006, and
    0.2.0 against itself 0.991 to 1.016 in the mode and 0.997 to 1.027 by default

  Over the default build's time (the mean of the passes' ratios of the medians), the mode's `ot` now
  signs in 1.07 to 1.18 times it on the M4 (0.2.0 in the same run: 1.13 to 1.34) and verifies in
  1.04 to 1.22 (1.12 to 1.28), where `ct` signs in 1.07 to 1.18 (1.09 to 1.25) and verifies in 1.05
  to 1.18 (1.08 to 1.25), on the EPYC Milan with AVX2 `ot` 1.27 to 1.56 (1.33 to 1.75), `ct` 1.24 to
  1.62 (1.26 to 1.67), with the portable cfg `ot` 1.12 to 1.27 (1.12 to 1.27), `ct` 1.06 to 1.13
  (1.06 to 1.15), on i686 `ot` 1.12 to 1.27 (1.12 to 1.27), `ct` 1.06 to 1.12 (1.06 to 1.12), and on
  the EPYC 9B14 `ot` 1.28 to 1.56 (1.37 to 1.87), `ct` 1.27 to 1.64 (1.29 to 1.77). The heap of
  signing, pre-signatures and verification of `ot` falls by 256 to 768 bytes where the window holds
  the peak (all but L1-gf2-shorter-ot and the signing of L1-gf16-short-ot), the other calls take
  0.2.0's heap byte for byte, and the stack of `ot` is 192 bytes shallower for signing and
  pre-signatures and 272 for verification, that of `ct` 16 deeper and 16 shallower (the M4,
  side-channel-toolkit's `stack_depth`). The schedules of Rijndael-256 that L5-gf16-fast-ot makes
  for each window (93 to 118 µs of its signature on the M4) would take a larger window, and more
  heap: they stay. The default build took 1.007 to 1.020 of 0.2.0's time at levels 3 and 5 on the
  M4, and 0.993 to 1.009 with every function of both sides aligned to 64 bytes
  (`-C llvm-args=-align-all-functions=6`, 0.2.0 against itself 0.990 to 1.006): the placement of the
  code. The signatures are the same bytes: the known answers pass in both modes.
- Every check of a feature of the processor at run time now makes a proof, a zero-sized value whose
  field is private to the module of the check, so that only a positive check makes one, and every
  call of code compiled for such a feature (`#[target_feature]`) rests on one:
  `rijndael::proof::Armv8` and `AesNi` (the AES instructions), `keccak2::proof::Sha3` (the SHA-3
  instructions of AArch64), and on x86-64 `x86::proof::Avx2`, `Gfni`, `Avx512vl`, `Vaes` and
  `Vaes512`. The variants of `rijndael::Backend` and of the low-memory key generation's `Kernel`
  hold them, as do the round keys of ARMv8 and AES-NI (`Keys::from_key` takes the proof and is
  safe), the rows of key generation over GF(2), the sponges in lockstep (`Sponge2`, `Sponge4`) and
  the equations whose triangles GFNI multiplies row by row, and the code that picks VAES, the
  permutation of AVX-512 VL, the four-way sponge or the products of the PIOP and of key generation
  binds one where it picks. 0.2.0 checked by functions that any code of the crate could call
  (`x86::gfni`, `field::avx2::available` and others), whose answers its variants and flags held:
  those functions are gone, and only the test that compares the reports of the backends with the
  standard library's detection checks the features otherwise. The public API is the same. Compiled
  as the audit's program (fat LTO, both modes, AArch64 macOS and x86-64 Linux, 2026-12-19), the code
  compiled for the features is the same instructions as without the proofs, and so is every other
  function but these. A key schedule zeroed before it is filled (`Keys::zero`, which takes the
  proof, where 0.2.0 had a constant) no longer writes the 15 bytes of padding after `wide`, which
  changes those stores in `LeafCiphers::new`, in the low-memory mode `CtWalk::new`, and in the
  signing functions that inline them, and on x86-64 their stack frames and the allocation of their
  registers (two other forms of the zeroing, `mem::zeroed` whole or a struct update from it, gave
  the same code or more on x86-64). On x86-64 `Equations::rows` compares the byte of the proof that
  the equations hold with 1 where it compared a bool with 0, and the low-memory mode's
  `transposed_products` adjusts the stack once after its five calls of the products with GFNI rather
  than after each. On AArch64 the equations hold no byte for that choice, which takes one store out
  of `commit_and_prove` and moves the allocation of its registers.
- The low-memory mode's key generation reads each equation's stream from its PRG a chunk at a time,
  wherever rows start and end, where 0.2.0 read groups of whole rows of up to 1 KiB and then `b̂_i`
  apart: chunks of 1,024 bytes at λ = 16 and 32 and of 960 at λ = 24, whole blocks and whole steps
  of the cipher's widest code (64 blocks of AES-128, two steps of VAES on 512-bit registers and four
  on 256-bit ones, and five and four steps of eight blocks of Rijndael-256), so that only the last
  read of a stream ends within a block or a step. The PRG of an equation (`Prg`) no longer keeps the
  bytes of a block past a read for the next (two copies of a few bytes a read, calls of `memmove`),
  and a stream meets one short step of the cipher at most. Flat profiles (`perf`) of the mode's key
  generation of L1-gf16-fast-ct on an AMD EPYC 9B14 (Zen 4, 2026-12-19) had put the mode's distance
  to the default build in those tails, on pairs of 256-bit VAES blocks bound by their latency
  (`vaes::encrypt` 22.5 % of the time, `quads_all` on 512-bit registers 11.8 %), and in those
  copies: now 7.4 % and 25.7 %. Over GF(16) the planes of a chunk come from the parts of rows that
  it holds (the four kernels of `KeygenX` take a place in a row and a length), those of `b̂_i`
  copied in by blocks of 32 bytes, and `xk` and the planes of `b̂` have 32 bytes of zeros past their
  ends, which the last register of a part that starts within a row reads: those loads no longer need
  n·kb to be a multiple of 32 bytes, as 0.2.0's did (a panic at run time would have shown it). Over
  GF(2) a row that a chunk ends within takes the sum of its part on into the next chunk, `b̂_i` is a
  last row without a mask, the mask of `x_j` comes from the plane of the masks (its byte j·kb), so
  that the masks are not kept beside it, and the words of 64 bits fold the sum into the element
  themselves. With GFNI the mode no longer forms the values and the masks of the bits of x (`xs` and
  `xm`, 5·n bytes), which only the other kernels read. Key generation in the mode takes, over
  0.2.0's time (calls of both versions alternated in one program, the inputs paired, 2026-12-19):
  0.832 to 0.935 on an AMD EPYC Milan with AVX2 (two passes of 960, 384 and 256 calls, 0.2.0 against
  itself 0.996 to 1.005), 0.801 to 0.943 on the EPYC 9B14 with GFNI (two passes of 480, 192 and 128
  calls, 0.2.0 against itself 0.996 to 1.003), 0.882 to 0.947 there with
  `--cfg quadric_mqom_backend="avx2"` (one pass, 0.993 to 1.003), 0.912 to 0.976 on the Apple M4
  (three passes of 240, 96 and 64 calls, 0.2.0 against itself 0.991 to 1.010), 0.923 to 0.983 with
  the portable cfg and 0.932 to 0.977 on i686 (two passes of 240, 96 and 64 calls, 0.2.0 against
  itself 0.998 to 1.005 and 0.995 to 1.000). Over the default build's time (the median of the
  passes' ratios of the medians) it takes on the EPYC Milan with AVX2 0.78 to 0.97 over GF(16) and
  1.04 to 1.09 over GF(2) (0.2.0 in the same runs 0.89 to 1.07 and 1.12 to 1.31), with GFNI on the
  EPYC 9B14 1.03 to 1.10 and 0.99 to 1.06 (1.11 to 1.28 and 1.11 to 1.33), there with the avx2 cfg
  0.77 to 0.96 and 0.99 to 1.11 (0.84 to 1.04 and 1.11 to 1.23), on the M4 0.93 to 0.99 and 0.86 to
  0.96 (0.99 to 1.08 and 0.95 to 0.99), with the portable cfg 1.03 to 1.06 and 1.02 to 1.04 (1.05 to
  1.12 and 1.07 to 1.13), and on i686 0.99 to 1.02 and 1.01 to 1.03 (1.02 to 1.07 and 1.06 to 1.10).
  With 0.2.0's reads an earlier tree of this version had taken 1.07 to 1.32 times the default
  build's time with GFNI on the EPYC 9B14 and 1.08 to 1.28 over GF(2) with AVX2 on the EPYC Milan
  (2026-12-19). The default build's key generation took 0.996 to 1.004 of 0.2.0's time on the EPYC
  Milan (0.2.0 against itself 0.996 to 1.002), where a control run of an earlier tree had found
  1.004 to 1.040, and 0.996 to 1.005 with every function of both sides aligned to 64 bytes (0.2.0
  against itself 0.980 to 1.004 and 0.995 to 1.005): the placement of the code. Its heap falls by
  128 to 288 bytes over GF(2) (1.9 to 2.5 KiB) and by 448 to 768 over GF(16) (13.9 to 17.3 KiB with
  NEON and AVX2, 14.5 to 18.1 KiB with the words of 64 bits), on the M4 and on x86-64 alike, an
  equation's `Prg` taking 528 bytes (560 with its carry), and its deepest stack is 128 bytes deeper
  on x86-64 (6,640 bytes with AVX2, 4,144 with the portable cfg) and 48 shallower on the M4 (5,088),
  the same for every instance (side-channel-toolkit's `stack_depth`, 2026-12-19). The public keys
  are the same bytes: the known answers pass in both modes.
- The audit (`tools/doit`): the calls of `memcpy` from the window, the path to a known leaf and the
  keys' schedules are gone or fewer, as are the divisions of `rijndael::each_group`, of the window's
  push and of the counts of `encrypt_each` with AES-NI and ARMv8 (all public lengths). The bitsliced
  schedules of several ciphers moved out of line (`Cipher::schedule_bitsliced`): inlined into
  `LeafCiphers::new`, their calls of `memcpy` went through three registers on some paths, where the
  audit cannot follow the address loaded from the GOT, and counted as calls it could not resolve (11
  in the x86-64 fat-LTO build). The memory forms of SSE2's `MOVSD`, a move, which the audit pins per
  build, number 1,198 more over all builds (12,262). Eleven entries of `tools/doit/policy.json` that
  no build meets any more are gone (22 exceptions, 24 before), among them the unpacks of
  `blc::walk_leaves` and the `BZHI` and `BEXTR` that 0.2.0's key generation in the low-memory mode
  met (`mq.rs:accumulate`, `accumulate_avx2` and `barrier::opaque`). The key generation in chunks is
  written so that the audit finds nothing new: the four planes of `accumulate_avx2` are split off by
  `split_at` (LLVM had bounded them by a `DIV`), the words of 64 bits fold the element of GF(2)
  themselves (on i686 for Zen 3 LLVM had packed the two words into a vector register, `VSHUFPS` and
  `VEXTRACTPS`), and the planes of `b̂` are copied by blocks of 32 bytes (a call of `memcpy` in the
  fat-LTO build had gone through a register, which the audit cannot resolve). Every pinned count was
  set by `--bless` and is the same in two directories whose Cargo homes have 19 and 78 characters.
  The site records of `tools/sites` hold 157 lines of the boards and riscv64 new or with other
  counts against 0.2.0's (141 new lines, 16 lines without a line number whose counts moved), 150 of
  them from this version's code and the 7 of keccak 0.2.4 below, each read from its instructions and
  given its reason, none on a secret (the walk's and the window's structure, the cursor of key
  generation in its stream, λ, kb, counts, lengths and the ranges of buffers, and masks of x loaded
  and planes stored at public places).
- The repository's `Cargo.lock` takes the newest versions of the dependencies, those that a project
  adding this crate resolves today: keccak 0.2.4 (0.2.2 before), whose permutation the `shake` crate
  runs for this crate on the boards and riscv64 (x86-64 and AArch64 run the crate's own sponges),
  block-buffer 0.12.3, hybrid-array 0.4.16, cpufeatures 0.3.2 and rand 0.10.5 among 13 packages.
  With 0.2.0's code the instruction audits of x86 and AArch64 pass with their records unchanged.
  keccak 0.2.4 unrolls the rounds of its software permutation, which moves what LLVM inlines on the
  boards and riscv64: 7 lines of `tools/sites/sites.json` came new or with other counts, each read
  from its instructions and given its reason, none on a secret (the verifier's evaluations collected
  in place, whose counts are differences of pointers divided by the 48 bytes of an evaluation, and
  `Xof::finalize_into`, which reads its output a block of the rate at a time). The records of the
  final tree hold 2,755 lines by class, 1,318 of them lines of the crate's source, the same with
  Cargo homes of 19 and 80 characters.
- The requirement of side-channel-toolkit is 0.2.6 (0.2.5 before). The modules of it that this
  crate uses, `ctgrind`, `dit` and `wipe`, are those of 0.2.5 but for `ctgrind`'s marks for
  `ct-asmcheck`, which only a build with `--cfg side_channel_toolkit_asmcheck` compiles, so this
  crate's code is the same: 0.2.6 changes the checker and the countermeasures against faults, which
  this crate does not use. One line of `tools/sites/sites.json` names the toolkit's `wipe.rs` by
  its path in the registry, which is 0.2.6's now, the same file. The records of `tools/sites` and
  `tools/doit` are otherwise the same, with Cargo homes of 19 and 109 characters, and CI's job
  `sites` takes `ct-asmcheck` from side-channel-toolkit 0.2.6, which finds the probes of this crate
  clean and the planted leaks on every target (2026-12-20).

## [0.2.0] - 2026-12-19

### Changed (breaking)

- `SecretKey::to_bytes` returns `SecretBytes`, a type of this crate, instead of zeroize's
  `Zeroizing<Vec<u8>>`, so this version is 0.2.0. `SecretBytes` holds the same bytes and wipes them
  over their whole allocation when it is dropped, whatever the features, by side-channel-toolkit's
  `wipe` (`memset` and an optimization barrier where the target has inline assembly, volatile writes
  of eight bytes elsewhere), where `Zeroizing` wrote them one byte at a time: the largest encoding
  of a secret key has 192 bytes (MQOM3-L5-gf16-fast-ot), whose drop is too short to time on an AMD
  EPYC Milan either way (2026-12-17). It reads as a slice of bytes and changes in place
  (`Deref<Target = [u8]>`, `DerefMut`, `AsRef<[u8]>`, `AsMut<[u8]>`), clones, implements `Zeroize`
  and `ZeroizeOnDrop`, and shows its length alone in `Debug`. Code that passed the result where a
  `&[u8]` goes, indexed it or called `to_vec` compiles as before, code that compared two of them
  with `==` compares their slices (`*a == *b`, which stops at the first difference, as before), and
  code that took the `Vec` out of the `Zeroizing` copies the bytes with `to_vec`. The encodings are
  the same bytes.

### Added

- CI's job `sites` (the repository's `tools/sites`) checks on every push the reading of the code
  that 32-bit Arm and riscv64 run (README, "Side channels"): the programs of the job `qemu` for
  `thumbv6m-none-eabi`, `thumbv7m-none-eabi`, `thumbv7em-none-eabihf` and
  `riscv64gc-unknown-linux-musl`, with and without `constant-time`, in both memory modes, built
  again with line tables, whose conditional branches, `IT` blocks, divisions, long multiplications,
  loads and stores at an index in a register, jumps through a register and calls of the runtime's
  arithmetic must come from the 2,733 lines by class of `tools/sites/sites.json` (1,287 lines of the
  crate's source among them), each read and given its reason (rustc 1.100.1). The reading found no
  site that takes a secret: `mul8`'s branches and `IT` blocks serve verification alone,
  `xtime_word`'s calls of `__aeabi_lmul` multiply the public equations' coefficients, the S-box and
  the products of the key expansion take public keys, and the `min` and `max` take lengths. Probes
  of the kernels on secrets (`src/probes.rs`, compiled only with `--cfg quadric_mqom_probes`, a
  module hidden from the API) pass side-channel-toolkit's `ct-asmcheck` in the 16 builds, which
  finds the three leaks planted among them on every target. With 0.1.8's barrier of `xtime_word_rt`
  undone, the job fails with the calls of `__aeabi_lmul` that it had removed (`thumbv6m-none-eabi`,
  2026-12-17).

### Changed

- The requirement of side-channel-toolkit is 0.2.5 (0.2.3 before). Of what this crate uses, only its
  `wipe` compiles to other code: `wipe` is inlined into its callers, so that a wipe of a length
  known at compile time becomes a few stores, and `wipe_stack` writes the stack with a block of
  assembly of its own and calls nothing (one `rep stosb` on x86 and x86-64, pairs of words on
  AArch64, words and single bytes on 32-bit Arm and RISC-V), where in 0.2.3 and 0.2.4 the fill that
  it called left a frame of saved registers below the area on AArch64. `ctgrind` and `dit` compile
  as before. The inlined wipes move the calls of `memset`, `bzero`, `free` and `memcpy` that
  `tools/doit/doit.lock.json` pins between functions (`wipe_stack` calls no fill any more), the bit
  length of the big tree's height in the test of the public challenge (`BSR`) is now in
  `ggm::BigTree::is_valid_challenge`, without a line, admitted there as `tools/doit/policy.json`
  admits it elsewhere, and 36 lines of `tools/sites/sites.json` came new or with other counts, each
  read and given its reason (2,733 lines by class). Drop glue now calls `memset` itself, in several
  copies of one name in a build, which `tools/doit` told apart by their addresses, and those differ
  between machines (in CI's builds they sat 0x60 to 0xe0 bytes below ours): the audit now pins the
  copies of a name together, their sites summed. CI's job `sites` takes `ct-asmcheck` from
  side-channel-toolkit 0.2.5, which finds the probes of this crate clean and the planted leaks on
  every target. The tests and the known answers (also on rustc 1.95 and on i686), the known answers
  under QEMU (the three boards, riscv64 and 32-bit Arm Linux), ctgrind under Memcheck on x86-64 and
  arm64, and the stack test on x86-64, AArch64 Linux and macOS pass with it, in both memory modes
  (2026-12-18).

- The low-memory mode's key generation over GF(16) takes 0.61 to 0.99 times the time of 0.1.8's
  mode. The masks of the bits of the products `x_j·x_k` of a group of rows (up to 1 KiB of an
  equation's stream, as before) are formed once for a pass of up to 16 equations, whose PRGs advance
  side by side, and each equation's stream meets them as in the default build: ANDs and XORs 16 or
  32 bytes a step, or with GFNI one `VGF2P8MULB` and one `VPXOR` for 32 bytes. 0.1.8 met each row of
  each equation with the masks of the bits of x and then took sixteen masked sums a row. A row's
  masks come from its table `x_j·v` (v < 16), formed from the masks of the bits of `x_j` and
  constant tables, then by `CMTST` and `TBL` on NEON, `VPSHUFB` on AVX2 and `VGF2P8MULB` with GFNI,
  and by shifts and masks in words of 64 bits elsewhere (`(t << 8) − t` behind `barrier::opaque_arm`
  on 32-bit Arm, so that nothing is multiplied by 255 there). Over GF(2) a row meets a single plane
  and a single masked sum, and the mode keeps 0.1.8's way, its algorithm written for GF(2) alone:
  planes of products with four equations a pass had taken 1.01 to 1.07 times its time on an AMD EPYC
  of the Milan generation. Calls of both versions alternated in one program, the inputs paired, the
  medians of three passes of 60, 24 and 16 calls at levels 1, 3 and 5 (two passes with the portable
  cfg and on i686), 2026-12-18, this version over 0.1.8: - the Apple M4: over GF(16) 0.682 to 0.936,
  over GF(2) 0.909 to 0.970, the default build's key generation, which this version does not change,
  0.983 to 1.026, and 0.1.8 against itself in the mode 0.994 to 1.041 (load average 3.3 to 5.3,
  another session's check running beside) - an AMD EPYC Milan with AVX2: over GF(16) 0.749 to 0.958,
  over GF(2) 0.989 to 0.998, the default build 0.990 to 1.020, 0.1.8 against itself 0.994 to 1.021,
  over GF(16) with the portable cfg 0.874 to 0.986 and on i686 0.837 to 0.976 (load average 89 to
  95, GF(2) there below) - an AMD EPYC 9B14 (Zen 4) with GFNI: over GF(16) 0.610 to 0.901, over
  GF(2) 0.991 to 1.009, the default build 0.985 to 1.012, 0.1.8 against itself 0.986 to 1.004  Over
  GF(2) on i686 the first runs gave 1.001 to 1.011, where Cachegrind counted 0.21 to 0.33 % more
  instructions a call than 0.1.8 (0.13 to 0.19 % with the portable cfg on x86-64), from the loop
  over the chunks of the plane (`enumerate` and `take`). Over a slice of the chunks it counts 0.20
  to 0.33 % fewer than 0.1.8 on i686 and 0.04 to 0.11 % fewer with the portable cfg, and takes 1.001
  to 1.005 of 0.1.8's time on i686 (0.1.8 against itself 0.996 to 1.004), 0.994 to 0.999 with every
  function aligned to 64 bytes (1.000 to 1.001), and 0.989 to 0.996 with the portable cfg (0.994 to
  1.000), aligned 0.996 to 1.001 (0.999 to 1.000), two passes of 240, 96 and 64 calls (README). Over
  the default build's key generation (the median of the passes' ratios), the mode's takes over
  GF(16) 1.01 to 1.11 on the M4 (0.1.8: 1.12 to 1.60), on the EPYC Milan 0.86 to 1.07 with AVX2
  (1.06 to 1.39), 1.05 to 1.14 with the portable cfg (1.09 to 1.25) and 0.98 to 1.01 on i686 (1.02
  to 1.20), and 1.10 to 1.35 on the AMD EPYC 9B14, whose default build has GFNI too (1.26 to 2.05).
  The heap pays for it: key generation over GF(16) takes 14.5 to 17.8 KiB in the mode with NEON and
  AVX2 (15.1 to 18.5 with the words of 64 bits), where 0.1.8 took 2.1 to 3.4 KiB (over GF(2) the
  same 2.1 to 2.8 KiB), most of it the PRGs of a pass, up to 16 (560 bytes each on x86-64 and
  AArch64), and the four planes of a group (1,056 bytes each). That is below the mode's signing,
  24.5 to 67.5 KiB (README), so that a device that signs in the mode has that memory already, but
  above the default build's key generation of L1-gf16-fast (14.2 KiB). In an earlier tree of this
  version on the M4, passes of eight equations took 11.0 to 12.5 KiB and 6.6 to 9.5 % more time at
  level 1 (0.7 to 3.9 % at levels 3 and 5), and passes of 24 up to 23.1 KiB for at most 2.3 % less
  time. The stack is 80 to 96 bytes deeper (5,104 bytes on the M4, 6,512 on the EPYC Milan) and 16
  shallower with the portable cfg (4,016). The keys are the same bytes: the known answers pass in
  the mode (all 100 vectors a file on the EPYC, the boards of QEMU and riscv64 and 32-bit Arm by
  hand), and a new test checks the public values of every instance against their definition, over
  GF(16) by every kernel of the processor (under Intel SDE as an Alder Lake and a Sapphire Rapids
  for GFNI too).
- The audit (`tools/doit`): the division of the passes of key generation (`public_values_gf16`,
  public) and the masks of public lengths that LLVM takes `BZHI` for in `KeygenX::accumulate` and
  `double_masks` (builds with BMI2) are admitted at their sites, those in `accumulate` alone where
  the line tables give them to `barrier::opaque`, the site of 0.1.8's `row_planes` is gone, and the
  pinned calls of `bzero`, `calloc`, `free`, `memcpy` and `memset` follow the new buffers, the same
  counts in two directories whose Cargo homes have 19 and 77 characters. The new kernels compute on
  secrets by instructions on Intel's list or covered by DIT only: `VPSHUFB`, `VGF2P8MULB`, `VPAND`,
  `VPXOR`, `VPBROADCASTB`, with `VMOVDQU`, `VPSRLDQ` and `VMOVD` in assembly where LLVM had taken
  `VMOVUPD` and `VUNPCKHPD`, and on NEON `TBL`, `CMTST`, `LD1R`, `AND`, `EOR` and `ST1`. The site
  records of `tools/sites` hold the new lines of the boards and riscv64, 155 read, none on a secret,
  and a probe of the step of the words of 64 bits (`quadric_mqom_probe_product_masks`) passes
  `ct-asmcheck` on every target of the check in the mode.

## [0.1.8] - 2026-12-17

### Added

- The tests and the known answers on targets other than x86 and AArch64, under QEMU (README, "What
  is tested", and `tools/qemu/README.md`), where the bitsliced cipher, the products in general
  registers and the forms that 32-bit Arm takes had compiled but never run. CI's job `qemu` runs the
  crate's unit tests, refusals, doctests and the first 20 vectors of every file of known answers on
  riscv64 and 32-bit Arm Linux in QEMU's user mode (`riscv64gc-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`, static musl programs that rust-lld links), and the first five on
  bare-metal 32-bit Arm, where `tools/qemu`, a program of the workspace that the package leaves out,
  makes the checks of `tests/kat.rs` on QEMU's MPS2 boards (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on a Cortex-M3, `thumbv7em-none-eabihf` on a Cortex-M4), each with and
  without `constant-time`. All pass (2026-12-17, QEMU 8.2.2 on an AMD EPYC Milan: 267 to 279 s on
  the boards with a Cortex-M3 or M4 for thumbv7m and thumbv7em, 422 to 428 s for thumbv6m, 129 to
  267 s under user mode, builds included), the default mode's heap peaking at 9,544 KiB of the
  boards' 16 MiB, and the low-memory mode passed the same checks by hand. A known answer changed in
  a copy of its file makes both kinds of run fail. `QUADRIC_KAT_VECTORS` limits `tests/kat.rs` to
  the first vectors of each file, and criterion, whose `alloca` compiles C for the target, is a
  dev-dependency of x86 and AArch64 only.

### Changed

- The requirement of side-channel-toolkit is 0.2.3 (0.2.1 before), the version of the repository's
  lock, which quadric-uov 0.2.7 and quadric-mayo 0.2.7 require too. The modules of it that this
  crate uses, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.3 as in 0.2.1 but for `wipe`,
  which now clears with `memset` and then an empty block of inline assembly that the compiler must
  take as reading the bytes, where it made volatile writes of eight bytes. The audit's pinned counts
  (`tools/doit/doit.lock.json`) follow: the builds call `memset` in the toolkit's `fill_raw` and in
  the drop of its `Scratch` (`bzero` in the builds for Apple's AArch64), with fat LTO in the
  functions that inline them, and calls of `free` and `calloc` and one `BSR` of the big tree's
  height moved with the inlining. In `tools/doit/policy.json` the exception for the shuffles of the
  grinding on the bitsliced cipher keeps its function and drops the lines of `first_valid`, where no
  build has them any more, and the one for the bit lengths of public parameters admits them in
  `blc::is_valid_challenge` too, into which the builds with fat LTO now inline the height of the big
  tree through a frame without a line. The counts made in one directory pass the audit in another,
  deeper one with its own Cargo home, on x86 and on AArch64.
- The low-memory mode signs and verifies faster: the passes of the PIOP form, for each row, the
  multiples of the row's lanes by the 16 values of each half of a byte (32 rows) instead of the 256
  multiples, two of them added for each public entry, a pass takes as many more equations as the
  smaller tables leave room for in the memory that 0.1.7's pass and tables took (none with GFNI,
  which has no table), and for `ot` the five ciphers of a repetition's leaves are scheduled in place
  for each group that the window hands on, where they were made anew and copied (2.5 KiB). On the
  Apple M4 the mode signs in 0.832 to 0.950 times the time of 0.1.7's mode and verifies in 0.827 to
  0.940, with and without `constant-time` (calls alternated in one program, the medians, two passes,
  2026-12-17), on an AMD EPYC of the Milan generation in 0.863 to 0.957 and 0.866 to 0.971 (three
  passes), and on the M4 the mode's signing takes 1.08 to 1.33 times the default build's time (0.1.7
  in the same runs: 1.18 to 1.47) and verification 1.09 to 1.33 (1.19 to 1.50) (README, "The
  low-memory mode" and "Performance"). No call of any instance takes more heap than with 0.1.7 (in
  the mode signing and pre-signatures up to 13.3 KiB less, verification up to 10.7 KiB less), the
  stack is the same by default and 16 to 32 bytes shallower in the mode on the M4, 32 to 96 bytes
  deeper in the mode on the EPYC (at most 11,848 bytes, under the 32 KiB that signing wipes), and
  the outputs are the same bytes (the known answers pass in the mode).
- The instruction audit (`tools/doit`) builds for four more processors of x86-64: `amdfam10` (SSE4a)
  and `sandybridge` (AVX without AVX2), which pass with two exceptions on the equations' public
  coefficients (SSE4a's `INSERTQ`, AVX's `VXORPS` and `VBLENDPS`), and `core2` and `bdver2`, whose
  findings (`REP MOVSQ`, AMD's XOP and TBM, AVX's floating-point logic) are pinned per build and
  which the README leaves out of its claim, as no vendor document lists those instructions: 60
  builds (52 in the claim). Where the target has AVX but not AVX2, LLVM had put secrets into AVX's
  floating-point logic (`VXORPS`, `VANDPS`) in the folds of the commitments, the products of the
  PIOP, the masks of key generation and the XORs of words: `barrier::opaque_avx1` keeps them in
  general registers there and changes nothing elsewhere. An exception may name the processors it
  holds for (`cpus`). The audit's program is now a member of the workspace (`tools/doit/driver`, not
  a default one), so that Cargo hashes its path and the crate's relative to the workspace's root and
  the pinned counts no longer depend on the directory of the checkout, which the tool checks before
  it builds: the counts made in a directory with a Cargo home as long as CI's and CI's i686 sysroot
  are the same bytes as those made in a deeper one with a longer Cargo home, on x86 and on AArch64.
  Its README says how the i686 builds' calls are read (a call through the GOT by `ebx`, through a
  register or a relocated slot stays a finding, no immediate is a code address).
- On 32-bit Arm the products by constants of the fields' words of secrets (the doubling by `0x1b`,
  the masks by `0xff`, the broadcast of a byte) are shifts and XORs behind `barrier::opaque_arm`, an
  empty block of inline assembly: on ARMv6-M, which has no multiplication of 64 bits, they had been
  calls of compiler-builtins' `__aeabi_lmul` with secrets, a routine whose time no vendor document
  gives (README, "Side channels", which records the reading of the multiplications, divisions,
  branches and table lookups of these targets). A unit test holds the forms to the constant ones.

## [0.1.7] - 2026-12-15

### Added

- `Backend` and `Backend::selected`, which tell which code multiplies on the running processor
  (`Neon`, `Avx2`, `Gfni`, `Portable`), and `CipherBackend` and `CipherBackend::selected`, which
  tell which code runs the block cipher on the secret seeds (`Armv8`, `AesNi`, `Vaes`, `Vaes512`,
  `Bitsliced`), each with `name` and `Display`, as quadric-uov's and quadric-mayo's `Backend`. A
  unit test holds both to the dispatch with each `--cfg quadric_mqom_backend`, and the
  constant-time test prints them.

### Changed

- Signing, pre-signatures and verification schedule the keys of the levels of a correlated tree
  four at a time and the five ciphers of a repetition's leaves together, on the AES instructions
  their rounds interleaved, where each key had waited for one chain of dependent instructions (the
  schedules one after the other took 3.8 % of the signing of L1-gf16-fast-ct on an AMD EPYC 9B14,
  Zen 4).
- The end of the folding of a repetition over GF(16) takes the two nibbles of a byte at once and
  then one pass over the coordinates a bit, loops that the compiler vectorizes, where a nibble a
  step had stayed scalar (about 5 % of the same signing).
- Key generation multiplies the four sums of an equation by `lift(ρᵇ)` as one product of eight
  elements of GF(256) in a word, where it took eight products of one element in general registers
  (1.4 to 3.2 % of the instructions of the low-memory mode's key generation at level 1 against
  0.1.5, and of the default mode's without GFNI).
- With the bitsliced block cipher (no AES instructions, or `--cfg quadric_mqom_backend="portable"`)
  the grinding expands its two keys once and takes one state under each key a batch, one call of
  the two-state rounds, where each batch had expanded both keys again and encrypted two states of
  one key, up to four nonces past the one it found. The completion of a pre-signature then counts
  0.90 to 1.00 times the instructions of 0.1.6, and 0.47 to 0.96 times those of 0.1.4 in 17 of
  the 18 instances (L5-gf16-short-ct 1.08, 1.21 in 0.1.5).
- The grinding's test of each batch of nonces stops at the last nonce, `u32::MAX`, and ends with
  the error once a batch holds it, where each nonce was compared with it: one instruction a nonce
  fewer, the same nonces tested in the same order.
- The documentation of the private items builds without warnings on x86-64, i686 and AArch64 in
  the default configuration and with each `--cfg` value: the links to items that a configuration
  leaves out are code spans.
- Against 0.1.6 from crates.io, in one program, calls alternated, both given the same randomness,
  the medians (the README gives the method and the tables, 2026-12-14): on an AMD EPYC 9B14 (Zen 4,
  AVX-512, GFNI and VAES) key generation takes 0.99 to 1.01 times the time, signing 0.93 to 1.01 and
  verification 0.96 to 1.01, with `constant-time` 0.99 to 1.01, 0.94 to 1.01 and 0.95 to 1.01, in
  the low-memory mode 0.94 to 1.00, 0.89 to 1.01 and 0.88 to 1.01, and against the package's build
  (`-O3 -march=native -mtune=native`, its Table 12) this crate takes 0.47 to 0.91 times its time for
  key generation, 0.71 to 0.95 for signing and 0.64 to 0.92 for verification, less in every cell
  (L1-gf16-fast-ct signing 0.95, where 0.1.6's table had one run at 1.06). On an AMD EPYC of the
  Milan generation (Zen 3, AVX2 and 256-bit VAES) 0.95 to 1.04, 0.97 to 1.01 and 0.97 to 1.02 (the
  1.04 code placement: 1.00 with every function aligned to 64 bytes), with `constant-time` 0.95 to
  1.03, 0.96 to 1.00 and 0.97 to 1.00, in the low-memory mode 0.95 to 1.00, 0.95 to 1.00 and 0.94 to
  1.00, with both 0.97 to 1.00, 0.93 to 1.02 and 0.93 to 1.02, and on the Apple M4 0.99 to 1.02,
  0.97 to 1.01 and 0.98 to 1.01. With the bitsliced cipher signing takes 0.87 to 0.94 times the time
  on the EPYC of the Milan generation and 0.98 to 1.01 on the M4, the completion of a pre-signature
  0.77 to 0.93 and 0.88 to 1.01. No call takes more heap than with 0.1.6, in either mode, and
  signing, pre-signatures and verification take 1.6 to 3.8 KiB more stack. `AESKEYGENASSIST` in the
  AES-NI key schedules (1.56 to 5.3 times their time on Intel's Ice Lake and Sapphire Rapids) and
  two levels of a tree at a time instead of four (completing a pre-signature up to 9 % slower, the
  deepest stack the same) were measured and not taken.
- The requirement of side-channel-toolkit is 0.2.1 (0.2 before). The modules of it that this crate
  uses, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.1 as in 0.2.0, the version of the
  repository's lock before, and the crate takes the same features of it.

### Fixed

- The opening of a correlated tree when signing (`ct_open`) replaced its buffer of the hidden node
  by a new one at every level whose hidden child is the right one, and freed the old buffer
  without wiping it: δ (the first λ bytes of x) at the root, a hidden seed below. The children and
  the hidden node are now written in place in buffers wiped at the end, the outputs unchanged.
  Since 0.1.0.

## [0.1.6] - 2026-12-14

### Added

- `--cfg quadric_mqom_backend="avx2"`, which keeps the AVX2 paths of x86-64 (with VAES on 256-bit
  registers) on processors that also have AVX-512 or GFNI: for the tests and comparisons of those
  paths there. The outputs are the same.
- `tools/doit`, the instruction audit of x86 (Python, standard library only, compile only, for the
  repository's CI and not in the package): it builds a program that runs every operation on secrets
  for `x86_64-unknown-linux-gnu` with the target CPUs `x86-64`, `x86-64-v3`, `x86-64-v4`, `znver3`,
  `znver4` and `sapphirerapids` and for `i686-unknown-linux-gnu` with `pentium4`, `haswell` and
  `znver3`, with and without `constant-time`, in both memory modes, and each target's default CPU
  again with codegen-units 1 and fat LTO (44 builds), and checks every instruction of the functions
  with the crate's code and of those they call against Intel's list of
  data-operand-independent-timing instructions, with the allowed moves and the exceptions on public
  values of its `policy.json`, their counts pinned in `doit.lock.json`, and every call out of the
  program pinned by callee, caller and number of sites. It fails closed (a clean environment without
  the caller's toolchain, `RUSTC_BOOTSTRAP` or Cargo's overrides of the release channel, rustc and
  cargo the stable 1.100.1, the release profile pinned for every package against a configuration
  file, the versions of `Cargo.lock` checked and every package built from Cargo's cache of
  crates.io, the functions and generic instances that must be audited named for every build, jump
  tables followed only with a bound of their index or reported, a call or jump through a register or
  a stack slot resolved only where a conservative data flow over its function's blocks, landing pads
  included, finds the same function's address from the GOT or read-only memory in it on every way
  there, any other call or jump operand reported, undecodable bytes and lines it cannot read
  reported, exceptions that allow nothing reported, every inline chain asked of `addr2line` three
  times and the last two answers compared, x86-64 Linux hosts only) and exits with 1 on a finding,
  with 2 when it cannot audit. It reads names as Intel's XED gives them (a locked instruction is
  `ADD_LOCK` and so on, a string instruction takes its whole size word and its prefix, `REP_STOSQ`
  or `REPE_CMPSB`, and a compare into a mask register that objdump prints as `vpcmpeq` or `vpcmpgt`
  is named by its bytes, binutils printing `VPCMPD` of predicate 0 as `vpcmpeqd`). Masked moves are
  blends, findings, and the memory forms of SSE2's `movsd` (Intel's `MOVSD_XMM`, the legacy encoding
  of the listed `VMOVSD`, LLVM's eight-byte pieces of copies on i686) are admitted provisionally,
  counted per build. `--i686-link-arg` passes arguments to the link of i686 for a host whose 32-bit
  C library is elsewhere (the code is the same), `--toolchain` another toolchain than 1.100.1.
- `tools/doit --aarch64`, the audit of AArch64 against Arm's data-independent-time instructions
  (`arm-dit.txt`, from DDI 0487 M.d), compile only, with `constant-time`: `aarch64-apple-darwin` and
  `aarch64-unknown-linux-gnu`, both memory modes, the library's release build read in its 16 codegen
  units with the processor's paths and with the portable cfg, every function of the crate checked,
  and a static library of the operations on secrets with one codegen unit and fat LTO, every
  function it reaches checked (12 builds), the functions that each build must audit named (the
  operations, the sponge of SHAKE, its permutation, the ciphers), the lines of inline assembly read
  and any line it cannot read reported, as are bytes put into code by a directive (`.inst`, `.word`)
  within a function, instructions outside every function and registers of SVE or SME, `MRS` and
  `MSR` of DIT only, `BR` allowed only as the jump of a table (an entry loaded from its address and
  summed into the register it jumps by), the calls out of the fat-LTO program pinned, and exceptions
  (`UDIV` and `FMOV (general)` of public values, `FMOV (general)` and `FMOV (register)` told apart)
  pinned like the x86 ones.

### Changed

- The `shake` crate is a dependency only off x86-64, x86 and little-endian AArch64 (and a
  dev-dependency, for the tests): every x86 build, `i686` and `x86_64-unknown-none` among them, and
  every little-endian AArch64 build hash with the crate's own SHAKE, so that no secret reaches the
  `shake` and `keccak` crates there. On AArch64 with the SHA-3 instructions its permutation of one
  state is the two-way permutation of the commitments' sponge, each lane loaded into both halves of
  a register by `LD1R` and the low halves stored by `ST1`, both in assembly, and without them the
  permutation on 64-bit words.
- On x86 (32-bit) with SSE2, which `i686` targets have, the bitsliced cipher runs two states a
  128-bit register as on x86-64 (it ran 64-bit words in general registers there, kept by barriers),
  and on both its ShiftRows rotates the 16-bit rows of each word by products: `PMULLW` and `PMULHUW`
  of `x·2^k` give `x` shifted left by k and right by 16 − k, four instructions with their OR for the
  nineteen of masks and shifts, all on Intel's list.
- The XORs of byte strings take a last part word by the word that ends the string, under a mask, in
  a general register (they took it byte by byte), and on x86 (32-bit) with SSE2 sixteen bytes a step
  by `PXOR` as on x86-64.
- Key generation's folding of the equations against the planes of masks takes 32 bytes a step on
  x86-64 with AVX2, `VPAND` of the plane in memory and `VPXOR` in assembly, and the low-memory
  mode's sums of rows on AVX2 take the planes from memory into `VPAND` the same way.
- On x86-64 with AVX-512 F and VL, detected at run time with the feature `std`, the four-way
  Keccak-f\[1600\] that hashes the commitments of four repetitions and four calls of the XOF at
  once, and the two-way one of the low-memory mode, take each parity of θ by two `VPTERNLOGQ` of
  three inputs, χ by one `VPTERNLOGQ` a lane and every rotation by one `VPROLQ`, on the same 256-bit
  (128-bit) registers, about half the instructions of a round of AVX2, each of the 25 lanes a local
  so that the states stay in the 32 registers (a first version with loops over the lanes kept them
  in memory and was slower than AVX2).
- With GFNI (and AVX2) the products of GF(256) run on `VGF2P8MULB`, whose polynomial is the
  field's: the products of the equations by the lanes of the PIOP keep the triangles row by row as
  the PRG gives them (no transposition, no tables of 256 multiples), each row's sum in registers and
  three products a term over GF(2¹⁶) (Karatsuba, ξ⁵ once a row), the lane products of the PIOP,
  key generation over GF(16), whose products `lift(x_j)·lift(x_k)` laid out once in the order of
  the PRG's stream make each equation one `VGF2P8MULB` and one `VPXOR` per 32 bytes of its stream,
  and in the low-memory mode the products entry by entry into the sums of the columns.
- On VAES the derivations of the big tree, one key a block, take two keys and two blocks a 256-bit
  register, the round keys by `VAESENCLAST` just before each round, sixteen AES-128 or eight
  Rijndael-256 blocks in flight, and with AVX-512 the encryption of 32 AES-128 blocks and more under
  one key takes four blocks a 512-bit register (0.76 ns a block against 0.79 on 256-bit registers
  on an AMD EPYC 9B14).
- On x86-64 with SSE2 (every target but the soft-float ones, such as `x86_64-unknown-none`, which
  keep the portable code) the folding of the shares keeps its running sum in a register, and folds
  each aligned group of 32 leaves unrolled, the sums into its buckets 0 to 4 in SSE2 registers: the
  sum in the buffer had made a chain of stores and loads from leaf to leaf, and the bucket of every
  leaf its address and checks, most of the time of the folding. The grinding tests the value of each
  nonce in its loop and derives the challenge only for those that pass (the call for every nonce had
  taken a tenth of signing where w is 18). AArch64 keeps the code audited for DIT.
- Against 0.1.5 from crates.io, in one program, calls alternated, the medians (the README gives
  the method and the tables, 2026-12-13): on an AMD EPYC 9B14 (Zen 4, AVX-512, GFNI and VAES)
  signing takes 0.56 to 0.70 times the time, verification 0.57 to 0.72 and key generation 0.47 to
  0.97, with `constant-time` 0.56 to 0.70, 0.55 to 0.73 and 0.47 to 0.98, in the low-memory mode
  0.55 to 0.74, 0.53 to 0.74 and 0.91 to 1.03, and against the package's build with AVX-512, VAES
  and GFNI (`-O3 -march=native -mtune=native`, its Table 12) this crate takes 0.72 to 1.06 times its
  time for signing, 0.66 to 0.97 for verification and 0.48 to 0.90 for key generation. On an AMD
  EPYC of the Milan generation (Zen 3, AVX2 and 256-bit VAES) signing takes 0.76 to 0.97 times
  0.1.5's time, verification 0.83 to 0.96 and key generation 0.89 to 1.00, in the low-memory mode
  0.90 to 1.00, 0.89 to 1.00 and 0.93 to 1.05 (key generation above 1 in 12 of 36 cells, up to 1.05
  at level 1). Without AVX2 (`--cfg quadric_mqom_backend="portable"`, 0.1.5 with keccak's soft
  permutation as such a processor runs it) 0.84 to 0.96, 0.84 to 0.95 and 0.82 to 0.90, on i686
  0.46 to 0.78, 0.48 to 0.77 and 0.34 to 0.54, and on the Apple M4 0.92 to 1.03, 0.91 to 1.04 and
  0.96 to 1.02. No call takes more heap than with 0.1.5, in either mode.
- The requirement of side-channel-toolkit is 0.2 (0.1.8 before). The modules of it that this crate
  uses, `ctgrind`, `dit` and `wipe`, have the same source in 0.2.0 as in 0.1.10, the version of the
  repository's lock before, and the crate takes the same features of it.

### Fixed

- On x86-64 secrets went into instructions outside Intel's list of data-operand-independent-timing
  instructions in most builds, 0.1.5's code included: where the target has AVX the compiler took the
  floating-point twins of integer XORs, blends and unpacks (`VXORPS`, `VXORPD`, `VORPS`, `VSHUFPS`,
  `VUNPCKLPS`, `VMOVLHPS`, `VBLENDPS` and others) in the ciphers, the trees, the Keccak sponges, the
  `shake` crate's absorption and the XORs of byte strings, and in the default build `SHUFPS`,
  `UNPCKLPS`, `MOVLPS` and `XORPD` in the SSE2 cipher, ψ of the trees and key generation, and
  `VXORPS` in θ of the AVX2 Keccak. With AVX-512 VBMI blends and byte shuffles became `VPERMB` and
  `VPERMT2B`, with AVX-512 stores `VPSCATTERQQ`, for Zen 3 products of GF(256) `INSERTQ` and
  `VMOVMSKPS`, and for Sapphire Rapids moves `VMOVW`. The crate now gives those operations as single
  instructions in assembly (`PXOR`, `PAND`, `POR`, `PANDN`, the unpacks, `PSLLDQ`, `PSHUFD`,
  `VINSERTI128`, `MOVD`, in their VEX forms where the target has AVX), keeps values in general
  registers or out of the optimizer's sight where vectorization chose them (the ends of byte strings
  and on x86 their XORs by 64-bit words, the products of GF(256) at run time, the masks of key
  generation, the unpacking of x, a blend's mask), and on x86-64 and x86 runs SHAKE of one call on
  its own Keccak-f\[1600\] and absorption (the `keccak` crate from version 0.2.3 on picks AVX2,
  AVX-512 and BMI permutations at run time, outside the audit, and x86 builds no longer depend on
  it). On 32-bit x86 (i686), whose portable code LLVM vectorized with SSE2 for its 64-bit words
  (`ANDPS`, `ANDPD`, `ORPS`, `SHUFPS`, `UNPCKLPS`, `MOVLHPS`, `MOVLPS`, `CVTTPS2DQ` in the products
  of the PIOP, the trees, the folding, key generation and the bitsliced cipher, with AVX `VXORPS` in
  the bitsliced rounds and with BMI `BEXTR` of its words), those words go through general registers,
  the same on x86-64, and the folding takes x86-64's SSE2 code. The masks of the bits and nibbles of
  secrets are hidden from the optimizer, so that a shift and an `AND` cannot become `BEXTR`, and the
  folding's XORs and eight-byte moves, the sums of key generation's equations and of the products by
  tables of multiples, the XORs of byte strings and the AVX2 sums of the low-memory mode are single
  instructions in assembly (`PAND`, `PXOR`, `MOVQ`): once some XORs were in assembly, the chains of
  loads, XORs and stores beside them came out as `XORPS` and `MOVLPS`. Secret keys compare without
  an early exit on x86-64 and x86 in every build, not only with `constant-time`, on targets without
  SSE (`x86_64-unknown-none`) too. The audit above finds nothing in its 44 builds, which are the
  builds it shows (its README lists what it does not cover). 0.1.5's own default build had such
  instructions on secrets: `VPMASKMOVQ` in the AVX2 products of three words of lanes and in the VAES
  loads and stores of the λ = 192 blocks, `XORPD`, `MOVLPD`, `SHUFPS` and `MOVLHPS` in ψ and the
  children of the trees for λ = 192 (every x86-64 processor), `VMOVLPS` in the outputs of the
  four-way sponge, `SHUFPS` in key generation's fold, and `SHUFPS`, `UNPCKLPS`, `UNPCKHPS` and
  `MOVLPS` in the SSE2 cipher of processors without AES-NI (the audit run on 0.1.5's code finds 98
  instructions outside the list in that build, of which two `DIV` of lengths and a `MOVLHPS` of
  public round keys). The cost on the default build, against this version's code before these
  changes: on an AMD EPYC 9B14 (AVX-512, GFNI and VAES paths) key generation, signing and
  verification take 0.99 to 1.01, 0.96 to 1.06 and 0.97 to 1.07 times the time (geometric means
  1.001, 0.998 and 1.007, the most at level 1 over GF(2)), and on an AMD EPYC of the Milan
  generation (Zen 3, AVX2 and VAES paths) key generation 0.99 to 1.02 (signing and verification too
  noisy there to state, the README). Before the two-state cipher on i686, the products in ShiftRows
  and the AVX2 folding of key generation (Changed), the barriers had made the portable path
  (`--cfg quadric_mqom_backend="portable"`) take 1.01 to 1.15 times the time of 0.1.5's at level 1
  on the latter, i686 1.63 to 1.89, and key generation over GF(2) with AVX2 1.03 to 1.07: the final
  figures are in Changed and in the README.
- With `codegen-units = 1` and `lto = "fat"` on macOS, the `keccak` crate's SHA-3 permutation of
  one state, inlined into the crate's SHAKE, cleared the upper halves of the Keccak state's
  registers by 50 `FMOV` (register), which DIT does not cover: secrets in it, in 0.1.5 too. The
  crate's own SHAKE on AArch64 (Changed) has no `FMOV` on the state, and the AArch64 audit finds
  `UDIV` and `FMOV` (general) only, on public values at 0.1.5's places.
- On x86-64 the products of three words of lanes (AVX2) loaded them by `VPMASKMOVQ`, and the VAES
  encryption loaded and stored the 24-byte blocks of λ = 192 by it, both secret: `VPMASKMOVQ` is not
  on Intel's list of data-operand-independent-timing instructions. Loads and stores of sixteen and
  eight bytes, joined by `VINSERTI128` and split by `VEXTRACTI128`, replace it.

## [0.1.5] - 2026-12-12

### Changed

- The vectors of secrets that were side-channel-toolkit's `wipe::Secret<Vec<_>>` are its
  `wipe::SecretVec`, wiped eight bytes a write rather than one element at a time: the shares and the
  folded vectors of the leaves, the lanes of the products, the tables of 256 multiples, the master
  seed and δ of the opening key, and the seeds and x drawn by `sign`, `pre_sign` and `keygen`. The
  folded shares move into the commitment rather than being copied. The tables of multiples are
  indexed as arrays of 256, with no bounds check on a byte. A test holds the 32 KiB of stack that
  key generation, signing, a pre-signature and its completion wipe to the stack that they use, with
  8 KiB to spare, in both memory modes (`stack_wipe_covers_the_operations`, in an optimized build
  without `zeroize`). In the default mode the instructions a call change by −2.6 % to +2.4 %
  (Cachegrind, x86-64, the most where glibc now keeps the heap, below: its `calloc` then zeroes
  reused memory with `memset`, which counts, where the kernel zeroed fresh pages at their faults)
  and the time by 0.99 to 1.02 times on the Apple M4.
- Signing expands the equations once the commitment has freed its trees and the inputs of its
  hashes, so that the two do not take the heap together. The peak of signing falls from 778 to 506
  KiB for L1-gf2-shorter-ct, from 303 to 202 KiB for L1-gf16-short-ct and from 1,874 to 1,589 KiB
  for L3-gf2-shorter-ct (Apple M4), by less or not at all elsewhere.
- On Linux with glibc, signing, pre-signatures and verification keep their heap from one call to the
  next: each call first takes and gives back at once one block of a lower bound of its peak heap,
  which glibc's `malloc` serves by `mmap(2)` the first time and then takes as its thresholds of
  `mmap` and of trimming the heap (the dynamic mmap threshold of `mallopt(3)`), so that the heap
  that a call frees is no longer given back to the system. The largest buffers of a call were often
  a little above the 128 KiB of glibc's defaults and the rest of the heap a few times that, and
  every call faulted its pages in again: on an AMD EPYC L1-gf2-shorter-ct took 183 minor faults a
  signature and signed in 1.05 times the time of the package's AVX2 build. It now takes 0.1 faults
  a signature, as with the thresholds raised, and 0.95 times the time. With glibc's defaults this
  crate now signs in 0.59 to 0.98 times the time of the package's build and verifies in 0.74 to
  0.96 (0.1.4: 0.65 to 1.06 and 0.74 to 0.96), within 2.8 % of its times with the thresholds
  raised. The block is never written, so its pages are not touched, and the peak that a counting
  allocator sees does not change. Nothing is reserved elsewhere or in the low-memory mode.
- The block cipher keeps its bitsliced round keys compressed in place, two words a round for
  AES-128 and four for Rijndael-256, 480 bytes at most (the `comp_skey` of BearSSL: a key copied
  into every block of a state repeats each bit over the lanes of a nibble or of a pair of bits),
  and expands them into the 960 bytes of round keys on the stack once a call: a cipher takes 512
  bytes on every backend rather than 992, and its schedule allocates nothing. The keys of one
  block each, which the derivations of the big tree take, are scheduled in place for each state,
  without copies of their words or of the schedule. The bitsliced rounds on NEON encrypt two
  states at once, so the cipher takes eight AES or four Rijndael-256 blocks at a time there: the
  grinding, four blocks a call, had left the second state empty, and with the portable backend
  L1-gf2-shorter-ct (w = 18) signed in 1.10 times the time of 0.1.4. On x86-64 they run on SSE2
  the same way, two states a 128-bit register (the 64-bit words of one state at a time before).
  The rounds are compiled once for each width of the block, so that the row shifts take their
  masks and shifts as constants: the compiler had selected them at every call and shifted by
  vectors of counts, which SSE2 does in two shifts and a blend.
- The low-memory mode hashes the commitments of the repetitions in lockstep, as the default mode
  does with whole inputs, sponges whose calls absorb the same number of bytes at every step, the
  bytes of an unfinished block straight into the Keccak state. The trees of two repetitions are
  walked together, a piece of each at a time, with the SHA-3 instructions of AArch64 and on x86-64
  with AVX2, there by a sponge of two lanes on 128-bit registers (as fast as the four-way
  permutation with two lanes in use, 557 against 555 ns, and half its size): each walk of a
  correlated tree keeps the ciphers of its pieces' levels and schedules those of its path's levels
  when it derives a node there, and the windows of the big tree hand on the groups of two
  repetitions together. The matrices Γ are read a row at a time from sponges in lockstep as well,
  four at a time on AVX2. A piece of the big tree's walk is 32 leaves (64 before), and the buffers
  of the groups have the size of the largest group of the walk. Four walks at a time on AVX2 took
  7.2 to 21.1 KiB more heap than 0.1.4 for the `ct` instances and up to 2.0 KiB more for some `ot`
  ones: with two, every call of every instance takes at most the heap of 0.1.4, on the Apple M4 and
  on an AMD EPYC alike (signing 0.8 to 5.5 KiB less, verification 0.3 to 6.3 KiB less, key
  generation and the completion of a pre-signature the same), and so it does with the bitsliced
  cipher of the portable backend (on the M4 signing 0.8 to 6.4 KiB less and verification 0.4 to 6.5
  KiB less than 0.1.4's mode with that backend, the same on the EPYC), with about as many
  allocations (2,896 a verification of L1-gf2-shorter-ot against 2,882). Signing and verification in
  the mode take 0.80 to 0.97 times the time of 0.1.4's mode on the Apple M4 and 0.84 to 0.96 on the
  AMD EPYC, for 0.03 to 8.4 % fewer instructions (Cachegrind, x86-64), and with the portable backend
  0.79 to 0.86 on the M4 and 0.63 to 0.76 on the EPYC.

### Fixed

- The DIT gaps on AArch64. The bitsliced block cipher, which runs on processors without the AES
  instructions and with `--cfg quadric_mqom_backend="portable"`: the compiler had vectorized parts
  of its rounds and of the interleaving of the blocks, and moved the S-box's outputs and the words
  of the plaintexts between general and vector registers with `FMOV` (general), which Arm's DIT does
  not cover. Its rounds now run on NEON, two bitsliced states at once (word i of each in one
  register), the blocks loaded into the vector registers and stored from them, the round keys too,
  and every instruction on the blocks is one that DIT covers (DDI 0487 M.d, rustc 1.100 on Linux:
  `EOR`, `AND`, `ORR`, `BIC`, `MVN`, `BSL`, `BIT`, `BIF`, `SHL`, `USHR`, `USRA`, `REV64`, `USHLL`,
  `USHLL2`, `UZP1`, `ZIP1`, `ZIP2`, `LDR`, `LDP`, `STR`, `STP`, on macOS also `EOR3` and `XAR`). In
  the low-memory mode, the products of the PIOP by the factors that are the same in every lane
  (`lift(x_k)` and the coefficients of `t1`, secret when signing) moved them from general
  registers by `FMOV` (general) as well: they are broadcast from memory by `LD1R`. On Linux
  the compiler also copied 64-bit vector registers that held secrets with `FMOV` (register)
  (C7.2.156), which DIT does not cover either: the masks of the bits of x that key generation
  doubles for the two bytes of GF(2¹⁶), and in the low-memory mode two words of lanes in the
  products by those factors. Key generation now doubles the masks by `LD1` and `ST2` of a 128-bit
  register, and the products load and multiply the words of the lanes in assembly, only 128-bit
  registers passing in and out (the compiler copies a 128-bit register with `ORR` (vector), which
  DIT covers). In the assembly of the crate built with `constant-time` by rustc 1.100 for AArch64
  macOS and Linux, in both memory modes and with the portable backend, no instruction outside
  Arm's list of data-independent-time instructions touches a secret (the README gives the audit).
  With the portable backend, signing takes 0.74 to 0.79 times the time of 0.1.4 on the Apple M4
  (one disturbed run aside, in the README), verification 0.74 to 0.80 and key generation 0.74 to
  0.76, and in the low-memory mode signing and verification 0.79 to 0.86.

## [0.1.4] - 2026-12-11

### Added

- Pre-signatures (`PreSign` and `FinalizeSign`, Algorithms 44 and 45, section 4.3 of the
  specification). `SecretKey::pre_sign` computes the part of a signature that does not depend on the
  message, most of the work, and `SecretKey::finalize_sign` completes it into the signature of a
  message: the challenge and the opening. The signature is byte for byte the one of
  `sign_with_randomness` with the same master seed and salt. A `PreSignature` holds
  `rnd ‖ masked data`, the data `presig_id ‖ salt ‖ α1 ‖ mseed ‖ ∆x` masked by `XOF(sk ‖ rnd)`, the
  layout and the mask of the package's `Sign_Prepare`: for the same inputs the package's C code and
  this crate make the same pre-signatures and the same signatures (tested on four instances).
  `finalize_sign` takes the pre-signature by value and wipes it, and `PreSignature` has no `Clone`.
  Its bytes (`to_bytes`, `from_bytes`) can be stored where others read, the mask keeping the key
  from them, and whoever keeps them must finalize each one once: two signatures from one
  pre-signature reveal the secret key. `pre_sign_with_randomness` for tests, and
  `Params::presignature_bytes` (Table 19 of the specification, plus the 32 bytes of `rnd`).
- The low-memory mode, a configuration of the final build
  (`RUSTFLAGS='--cfg quadric_mqom_memory="low"'`, section 4.2 of the specification): signing,
  pre-signatures and verification without the trees, the arrays of leaves, the inputs of the
  commitments `com1`, the expanded equations or the batching matrices Γ. The trees are walked depth
  first, a piece of 32 or 64 leaves derived at a time, each leaf committed, expanded and folded as
  it comes and the commitments of each repetition absorbed into a sponge of its own, the opening
  derives again from the master seed (Algorithms 40 and 42), and the verifier expands the big tree
  along the opening (Algorithm 43). The PIOP reads each equation row by row from its PRG and applies
  it to every repetition at once, sums of columns standing in for the products of rows, each pass
  deriving the seeds of its own equations, and Γ a row at a time. Key generation reads each equation
  row by row as well, as the package's memory-efficient key generation does, against planes of masks
  of the bits of x that serve every row. The outputs are the same bytes (the known answers pass in
  the mode). On the Apple M4 the heap peaks at 29.5 to 71.6 KiB for signing (201 KiB to 9.1 MiB by
  default) and 27.4 to 75.7 KiB for verification (199 KiB to 6.2 MiB), the stack at 13,376 bytes,
  for 1.36 to 1.63 times the time, and at 2.1 to 3.4 KiB for key generation (14.2 to 205 KiB), for
  0.99 to 1.53 times the time. On x86-64 with AVX2 the sums of key generation take 32 bytes a
  register: on an AMD EPYC (Zen 3) key generation in the mode takes 0.97 to 1.23 times the default
  build's time, where the portable code takes 1.20 to 1.70. The completion of a pre-signature is the
  same code in both modes. The default build keeps its code and its speed (0.95 to 1.02 times the
  time before, in alternated runs): the processing of a group of leaves and the folding became
  functions that both modes share, and the keys made of tweaked salts no longer allocate.

### Changed

- SHAKE: on AArch64 with the SHA-3 instructions (detected at run time with the feature `std`, turned
  off with `--cfg quadric_mqom_backend="portable"`), the leaf commitments of two repetitions are
  hashed at once, Keccak-f\[1600\] on two states by `EOR3`, `RAX1`, `XAR` and `BCAX`. The calls of
  the XOF for the batching matrices Γ and for the seeds of the equations run two at a time there and
  four at a time on AVX2, outputs longer than a block included.
- The leaves of a repetition are committed, expanded and folded per group of 32, the blocks of the
  tapes folded as they come (no tape of all N leaves), with XORs of a size known at compile time.
  x̄_Fold comes from the bits of the buckets (GF(2)) or masked public constants (GF(16)), and ū_Fold
  by Horner's rule, products by ξ and ν only, no product of secrets.
- Enc encrypts from a source into a destination on the AES instructions, without a copy. A level of
  a correlated tree is one encryption and one pass per chunk of 128 parents (was a copy, the
  encryption, ψ and then the children), the pass by 64-bit words for λ = 32. The big tree derives
  contiguous ranges, the keys of a batch written by copies of a known size, and the leaves of a
  repetition are gathered the same way.
- The key schedules run on the AES instructions, `AESE` on AArch64 and `AESENCLAST` on x86-64 of a
  state whose four columns hold the last word, so that `ShiftRows` moves no byte: fused with the
  rounds for the keys of the nodes of the big tree, and for every key of Enc (was the schedule of
  FIPS 197 in software, its table read with public keys only).
- Key generation streams the equations: the PRG output of each equation is read once, in its own
  order, against planes of masks of x built once, `ŷ_i = Σ_b lift(ρᵇ)·Σ_p (z_b(p) ? s_p : 0)` with
  `z_p = x_j·x_k`. On AArch64 the masks and the sums run on NEON (`LD1R`, `CMTST`, `TBL`) and the
  result leaves the vector registers by `UMOV`, so no secret moves by `FMOV` (general), which DIT
  does not cover.
- Signing takes `Âx + b̂` from the products of the equations, with lift(x) as one more lane of the τ
  repetitions (one more 64-bit word only for τ = 16), so the separate products by x and their tables
  are gone. The triangles are transposed by blocks of 8 × 8 bytes, and the 256 multiples of a column
  follow the Gray code (a running sum, no row read back).
- The byte buffers of secrets are wiped by words (`side_channel_toolkit::wipe::Scratch`) rather than
  byte by byte, and the scratch of a tree level is one chunk (at most 128 nodes) rather than N
  nodes.
- The constant-time check (`tests/ctgrind.rs`) runs a pre-signature and the signature from it too.
- On the Apple M4, against 0.1.3 (two runs of each alternated per instance with the package's
  optimized build, `-O3 -march=armv8-a+crypto+sha3` as Table 13): key generation takes 1.84 to 4.40
  times less time, signing 1.40 to 2.19 times less and verification 1.41 to 2.17 times less, the
  most at level 1. This crate takes 0.49 to 0.76 times the time of the package's build for key
  generation, 0.66 to 0.97 for signing and 0.69 to 1.00 for verification (0.1.3: 1.29 to 2.85, 0.95
  to 1.86 and 1.02 to 1.96), on par only in the verification of L1-gf16-short-ct. On an AMD EPYC
  (Zen 3, shared, load average 120 to 121), by the minima of alternated calls with glibc's
  thresholds raised, key generation takes 2.43 to 8.44 times less time than in 0.1.3, signing 1.11
  to 1.82 and verification 1.17 to 1.82 times less, and this crate takes 0.38 to 0.98, 0.72 to 0.98
  and 0.74 to 0.97 times the time of the package's AVX2 build (`gcc -O3 -maes -mvaes -mavx2`, Table
  10). With glibc's defaults, which can give the large buffers back to the system between calls,
  signing takes up to 1.15 times as long, and 1.06 and 1.03 times the package's time for
  L1-gf2-shorter-ct and L1-gf16-fast-ct.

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
