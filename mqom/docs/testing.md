# quadric-mqom: Testing

Part of the documentation of quadric-mqom, whose
[README](https://github.com/votura-io/quadric/blob/main/mqom/README.md) gives the overview.

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the 18
  instances, 1,800 in all. Every vector checks the SHA-256 of the public key, of the secret key and
  of the signature, the decoding of the signature and its verification. The tests replay the NIST
  AES-256 CTR DRBG (`tests/support/mod.rs`). The digests come from the package's KAT files
  (`tools/kat/gen_kats.sh`, below).
* **Refusals and round trips** (`tests/negative.rs`): every instance signs and verifies, every
  byte of the header and of the 200 bytes after it, then every seventh byte, flipped three
  ways (with correlated trees and with one tree), another message, key or instance, encodings and
  random inputs of the wrong length, the round trips of the encodings, deterministic signing.
* **The block cipher** (unit tests): AES-128, Rijndael-256-256 and its truncation to 192 bits on
  every backend of the processor (the AES instructions and the bitsliced code) against a byte-wise
  implementation of the Rijndael reference for 1 to 19 blocks and for 31, 32, 33, 47, 63, 64, 65 and
  97 blocks, the FIPS 197 block, and one key per block (the derivations of the big tree) against one
  cipher per key and against the bitsliced code, for 1 to 17, 31, 33 and 45 blocks, with distinct
  keys in the lanes of the bitsliced state too, in the two states that the NEON code (AArch64) and
  the SSE2 code (x86-64, and x86 with SSE2) encrypt at once, and in the 64-bit words of the
  bitsliced code of the other targets, which these tests run on every target. The compressed round
  keys of the bitsliced code expand to its full schedule word for word (200 random keys of each
  length), and the grinding's pair of bitsliced ciphers, one state under each of two keys in one
  call, agrees with one cipher a key for every count of blocks a state holds. On a processor with
  VAES these comparisons check the VAES paths, which take four blocks and more: with AVX-512 the
  512-bit path of the groups of 32 AES-128 blocks and the 256-bit path of the rest, its pairs and an
  odd last block, and the encryption of one key a block on VAES (two keys a register), every group
  of its loop (one to eight pairs of AES-128 blocks, one to four pairs of Rijndael-256 blocks, an
  odd last block), and AES-NI's own loop of one key a block, which such a processor does not run
  otherwise. The AES-NI and SSE2 paths also run as x86-64 code under Rosetta 2. CI runs the tests,
  the known answers and the constant-time check also with the bitsliced code forced (`--cfg
  quadric_mqom_backend="portable"`) on x86-64 and arm64 Linux.
* **SHAKE two and four at a time** (unit tests, where the processor has the SHA-3 instructions of
  AArch64 or AVX2): the two-way and four-way sponges against the `shake` crate for SHAKE-128 and
  SHAKE-256, inputs around the block boundaries, and outputs of 2λ bytes and of 0 to 2,048 bytes
  around both rates. In the low-memory mode the sponges whose calls absorb and read in lockstep,
  those of the matrices Γ and those of the commitments of the walks, with one call and with the
  processor's two or four, against one `shake` call each, the inputs and outputs in pieces of
  lengths around the rates. Where the processor has AVX-512 F and VL, its permutations of four and
  two states against those of AVX2 and SSE2 on 50 random states (the sponges then run only the
  first). On x86-64, x86 and little-endian AArch64 the crate's own SHAKE of one call (its
  Keccak-f\[1600\], with the SHA-3 instructions that of the two-way sponge, and its absorption by
  64-bit words) against the `shake` crate for both rates, inputs in pieces around the rates and the
  words (empty ones too), outputs read in pieces across the blocks, and its permutation of one state
  by the SHA-3 instructions against the one on 64-bit words (64 states of a walk).
* **Pre-signatures** (`tests/presign.rs`): on every instance the signature finished from a
  pre-signature is byte for byte that of `sign_with_randomness` with the same master seed and salt,
  also after the pre-signature is encoded and decoded, random pre-signatures verify, other instances
  and lengths are refused. On four instances (L1-gf16-fast-ct, L1-gf2-shorter-ot, L3-gf16-short-ot,
  L5-gf16-fast-ct) the package's own C code, `KeyGen`, `Sign_Prepare` and `Sign_Finalize` on fixed
  inputs, gives the pre-signatures and signatures whose digests the test checks against this
  crate's. The pre-signature sizes are Table 19 of the specification.
* **Pieces of the speed** (unit tests): encryption into another buffer against encryption in place
  on every backend for 1 to 40 blocks, the transpose of a triangle by blocks of 8 × 8 bytes
  against the entry by entry one, and where the processor has GFNI the products of the equations
  kept row by row against those of the same equations kept column by column (one to 48 lanes, over
  GF(256) and GF(2¹⁶)) and the public values of key generation against those of the planes of
  masks (every GF(16) instance, random keys).
* **Fields**: every product of GF(256) against schoolbook multiplication, the lift of GF(16) into
  GF(256) against the reference's table and as a morphism, and GF(2¹⁶) checked for the field
  axioms and inverses on samples. The products of the processor (the assembly product of AArch64
  for every pair of GF(256) and 100,000 pairs of GF(2¹⁶), the eight products of a word for every
  pair of bytes in every lane) against these, and the sums of lane products (NEON or portable,
  and AVX2 and GFNI where the processor has them) against sums of single products, over both
  fields, for one to six words and up to 130 terms. The products at run time of x86-64 (in general
  registers) against the constant ones for every pair of GF(256) and 20,000 pairs of GF(2¹⁶). The
  portable products also run as x86-64 code under Rosetta 2.
* **The traits of the `signature` crate** (`tests/signature.rs`, with the feature `signature`):
  the same signatures as the inherent API, verification through the trait, the encoding with and
  without an instance, a generator that fails, and the traits in generic code.
* **The low-memory mode** (`--cfg quadric_mqom_memory="low"`,
  [docs/low-memory.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/low-memory.md)):
  the same tests pass in it, the
  known answers first, whose keys and signatures it must give byte for byte, also with the bitsliced
  code forced, and it builds without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`.
* **The products of the low-memory mode with GFNI** (unit test, in the mode, where the processor has
  AVX2 and GFNI): the streamed products of the equations by the lanes against those of the tables of
  multiples, from the same equations, over GF(256) and GF(2¹⁶), for one to 48 lanes.
* **The key generation of the low-memory mode** (unit test, in the mode): the public values of every
  instance, from random keys and seeds, against their definition computed entry by entry from each
  equation's stream, over GF(16) by every kernel that the processor has (NEON, or the words of 64
  bits, AVX2 and GFNI on x86-64).
* **The AVX2 paths on a processor with more** (`--cfg quadric_mqom_backend="avx2"`): the same tests
  and known answers pass with the paths of AVX-512, GFNI and 512-bit VAES off, in both memory modes
  (on the AMD EPYC 9B14 of the
  [performance section](https://github.com/votura-io/quadric/blob/main/mqom/docs/performance.md)).
* **The instructions in assembly of x86-64** (unit tests): the XORs, ANDs, ORs, unpacks, byte
  shifts, `PSHUFD`, `VINSERTI128` and `MOVD` of `src/x86.rs` against the intrinsics they replace
  on 200 random vectors, and the XORs of byte strings by 64-bit words and the comparison without an
  early exit (`src/xor.rs`) against byte loops, for every length up to 41 at every offset in a word.
* **The instruction audits** (`tools/doit`, compile only): no instruction outside Intel's list of
  data-operand-independent-timing instructions takes a secret in 52 builds of the crate for x86-64
  and i686, and none outside Arm's data-independent-time instructions in 12 builds for AArch64
  (`--aarch64`, with `constant-time`). Eight more x86-64 builds, for `core2` and `bdver2`, are
  audited with their instructions outside the list pinned, and left out of that claim
  ([side channels](https://github.com/votura-io/quadric/blob/main/mqom/docs/side-channels.md)).
* **Targets other than x86 and AArch64, under QEMU** (`tools/qemu`): the unit tests, the refusals,
  the doctests and the first 20 vectors of each file of known answers on riscv64 and 32-bit Arm
  Linux (`riscv64gc-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`) in QEMU's user mode, and
  the first five vectors of each file on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on QEMU's MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one
  with a Cortex-M4), with and without `constant-time`, in CI: the bitsliced cipher, the products in
  general registers and the forms of 32-bit Arm
  ([side channels](https://github.com/votura-io/quadric/blob/main/mqom/docs/side-channels.md)),
  which run nowhere else. The default
  mode's heap peaks at 9,544 KiB on these boards (L5-gf2-shorter-ot signing), under their 16 MiB.
  The low-memory mode passed the same checks by hand on every one of these targets (one vector a
  file on bare metal, two under user mode, 2026-12-17), and a known answer changed in a copy of a
  file made both kinds of run fail.
* **The sites of the targets without an instruction audit** (the repository's `tools/sites`, compile
  only): in the programs of the job `qemu`, built again with line tables for `thumbv6m-none-eabi`,
  `thumbv7m-none-eabi`, `thumbv7em-none-eabihf` and `riscv64gc-unknown-linux-musl`, with and without
  `constant-time`, in both memory modes (16 builds), the conditional branches, Thumb-2's `IT`
  blocks, the divisions, the long multiplications of the Cortex-M3, the loads and stores at an index
  in a register, the jumps through a register and the calls of the runtime's arithmetic must come
  from the 2,755 source lines and classes of `tools/sites/sites.json`, each read and given its
  reason, and the crate's probes (`src/probes.rs`, with `--cfg quadric_mqom_probes`) must pass
  side-channel-toolkit's `ct-asmcheck`, which finds the three leaks planted among them on every
  target. CI's job `sites`, with rustc 1.100.1.
* **Under Intel SDE** (the Software Development Emulator 10.13.1): the tests and known answers run
  on the paths of AVX-512, GFNI and 512-bit VAES (`sde64 -spr --`) and of GFNI and VAES on 256-bit
  registers (`sde64 -adl --`), in both memory modes, on a processor without them:
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sde64 -spr --" cargo test --release -p quadric-mqom
  --features constant-time`, and the same with `-adl` and with `RUSTFLAGS='--cfg
  quadric_mqom_memory="low"'` (by hand for 0.1.6, the whole run on the code before its last fixes,
  and on its final code the unit tests, the negative tests, the constant-time test's operations of
  two instances and the known answers of the L1 GF(16)-fast instances, and for 0.1.7 only by CI,
  which runs both commands in both memory modes). With the processor that `sde64 -wsm --` reports
  (AES-NI and SSSE3, no AVX) and `sde64 -mrm --` (SSSE3, no AES-NI) the default build of 0.1.6 ran
  its AES-NI path without AVX2 and its bitsliced cipher on SSE2, and passed the unit tests and those
  known answers.
* **Sizes**: the key and signature sizes of every instance (Table 9 of the specification).
* **Backends** (unit test): `Backend::selected` and `CipherBackend::selected` against the dispatch,
  recomputed from the processor's features, with each `--cfg quadric_mqom_backend` and in both
  memory modes, and their names. The constant-time test prints both.
* **The grinding's last nonce** (unit test): a batch of nonces that holds `u32::MAX` tests its
  nonces up to it and ends in the error, without the nonces past it, and a batch short of it goes
  on, for batches of 1, 2, 4, 8 and 16 nonces.
* **The stack wipe** (`stack_wipe_covers_the_operations`, in an optimized build without
  `zeroize`): the deepest byte that key generation, signing, a pre-signature and its completion
  write below their caller (side-channel-toolkit's `stack_depth`, each in a new thread), for every
  instance, at least 8 KiB below the 32 KiB that they wipe, in the memory mode of the build:
  `cargo test --release -p quadric-mqom --no-default-features --features std --lib
  stack_wipe_covers_the_operations -- --nocapture`, and the same with
  `RUSTFLAGS='--cfg quadric_mqom_memory="low"'`.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing, a pre-signature and the signature
  from it, and the comparison of secret keys for the 18 instances under Valgrind's Memcheck with
  every secret marked undefined. CI runs it with the feature `constant-time` on x86-64, arm64 and
  32-bit x86 Linux, also with the bitsliced code forced there, in the low-memory mode on x86-64 and
  arm64, and with AVX2 forced (`--cfg quadric_mqom_backend="avx2"`) in both modes on x86-64, and
  without the feature for one instance on x86-64 and 32-bit x86 Linux, where keys compare in
  `xor::equal`, and Memcheck must report nothing. CI also builds the crate without `std` for
  `aarch64-unknown-none`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`, and runs the tests on
  32-bit x86, also built for Haswell. It runs the tests under Intel SDE above, their subset on every
  push and all of them every week, and both audits on every push with rustc 1.100.1, pinned, and
  every week, without blocking, with the latest stable rustc after `cargo update`.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/submission_package_v3 <scratch dir>
```

The script copies each instance's code of the package into the scratch directory, builds its KAT
generator there (`make sign`, with OpenSSL 3 for the NIST DRBG), runs it and checks that the
`.rsp` file it writes is byte for byte the package's. `tools/kat/compact.py` then keeps, for each
vector, the seed, the length and SHA-256 of the message, and the SHA-256 of the public key, the
secret key and the signature (the package's files take 43 MB). Generated on 2026-12-07 with Apple
clang and OpenSSL 3 from Homebrew.
