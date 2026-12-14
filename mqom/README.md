# quadric-mqom

The MQOM signature scheme (MQ on my Mind) in the version of round 3 of NIST's call for additional
digital signature schemes (the MQOM specification, version 3.0, August 31, 2026), in Rust, for its
18 instances: the NIST categories I, III and V (L1, L3, L5), the trade-offs `shorter` (base field
GF(2)), `short` and `fast` (GF(16)), and the line commitment with correlated trees (`ct`) or one big
tree (`ot`). Keys, signatures and their encodings are byte for byte those of the implementation of
the round-3 package (`submission_package_v3`).

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.1, not audited.

```toml
[dependencies]
quadric-mqom = "0.1"
```

## Usage

```rust
use quadric_mqom::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let params = Params::L1_GF16_FAST_CT;
let pair = keygen(&params, &mut rng);                 // two requests: x, then mseed_eq
let sig = pair.secret.sign(b"message", &mut rng)?;    // two requests: mseed, then the salt
assert!(pair.public.verify(b"message", &sig));
# Ok::<(), quadric_mqom::Error>(())
```

`keygen_from_randomness` and `SecretKey::sign_with_randomness` take the random inputs directly,
for tests and known answers. Every randomized function takes the caller's generator, a
`CryptoRng` of `rand_core` 0.10 (re-exported as `quadric_mqom::rand_core`), which `rand::rng()` of
`rand` 0.10 is.

Most of a signature does not depend on the message, and a pre-signature (section 4.3 of the
specification) computes that part ahead of time. Finalizing it once the message is known costs the
challenge and the opening only, and gives the signature that `sign` would with the same randomness:

```rust
use quadric_mqom::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);
let pair = keygen(&Params::L1_GF16_FAST_OT, &mut rng);
let presig = pair.secret.pre_sign(&mut rng);          // mseed, the salt, then rnd (256 bits)
let sig = pair.secret.finalize_sign(presig, b"message")?;
assert!(pair.public.verify(b"message", &sig));
# Ok::<(), quadric_mqom::Error>(())
```

A pre-signature must sign one message at most: two signatures from one pre-signature reveal the
secret key. `finalize_sign` takes it by value and wipes it, and `PreSignature` has no `Clone`. Its
bytes (`to_bytes`, `from_bytes`, `Params::presignature_bytes` long) are masked by `XOF(sk ‖ rnd)`
and may be stored where others read them, and whoever stores them must finalize each one once. The
layout and the mask are those of the package's `Sign_Prepare`, so its pre-signatures and this
crate's are the same bytes.

| instance | public key | secret key | signature (bytes) |
|---|---|---|---|
| L1-gf2-shorter-ct / ot | 52 | 72 | 2,492 / 2,492 |
| L1-gf16-short-ct / ot | 64 | 96 | 2,932 / 2,932 |
| L1-gf16-fast-ct / ot | 64 | 96 | 3,316 / 3,316 |
| L3-gf2-shorter-ct / ot | 78 | 108 | 5,932 / 5,890 |
| L3-gf16-short-ct / ot | 96 | 144 | 6,556 / 6,556 |
| L3-gf16-fast-ct / ot | 96 | 144 | 7,564 / 7,660 |
| L5-gf2-shorter-ct / ot | 104 | 144 | 10,836 / 10,804 |
| L5-gf16-short-ct / ot | 128 | 192 | 12,100 / 11,716 |
| L5-gf16-fast-ct / ot | 128 | 192 | 13,540 / 13,380 |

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
  length). On a processor with VAES these comparisons check the VAES paths, which take four blocks
  and more: with AVX-512 the 512-bit path of the groups of 32 AES-128 blocks and the 256-bit path of
  the rest, its pairs and an odd last block, and the encryption of one key a block on VAES (two keys
  a register), every group of its loop (one to eight pairs of AES-128 blocks, one to four pairs of
  Rijndael-256 blocks, an odd last block), and AES-NI's own loop of one key a block, which such a
  processor does not run otherwise. The AES-NI and SSE2 paths also run as x86-64 code under
  Rosetta 2. CI runs the tests, the known answers and the constant-time check also with the
  bitsliced code forced (`--cfg quadric_mqom_backend="portable"`) on x86-64 and arm64 Linux.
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
* **The low-memory mode** (`--cfg quadric_mqom_memory="low"`, below): the same tests pass in it, the
  known answers first, whose keys and signatures it must give byte for byte, also with the bitsliced
  code forced, and it builds without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`.
* **The products of the low-memory mode with GFNI** (unit test, in the mode, where the processor has
  AVX2 and GFNI): the streamed products of the equations by the lanes against those of the tables of
  multiples, from the same equations, over GF(256) and GF(2¹⁶), for one to 48 lanes.
* **The AVX2 paths on a processor with more** (`--cfg quadric_mqom_backend="avx2"`): the same tests
  and known answers pass with the paths of AVX-512, GFNI and 512-bit VAES off, in both memory modes
  (on the AMD EPYC 9B14 of the performance section).
* **The instructions in assembly of x86-64** (unit tests): the XORs, ANDs, ORs, unpacks, byte
  shifts, `PSHUFD`, `VINSERTI128` and `MOVD` of `src/x86.rs` against the intrinsics they replace
  on 200 random vectors, and the XORs of byte strings by 64-bit words and the comparison without an
  early exit (`src/xor.rs`) against byte loops, for every length up to 41 at every offset in a word.
* **The instruction audits** (`tools/doit`, compile only): no instruction outside Intel's list of
  data-operand-independent-timing instructions takes a secret in 44 builds of the crate for x86-64
  and i686, and none outside Arm's data-independent-time instructions in 12 builds for AArch64
  (`--aarch64`, with `constant-time`) (side channels, below).
* **Under Intel SDE** (the Software Development Emulator 10.13.1): the tests and known answers run
  on the paths of AVX-512, GFNI and 512-bit VAES (`sde64 -spr --`) and of GFNI and VAES on 256-bit
  registers (`sde64 -adl --`), in both memory modes, on a processor without them:
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sde64 -spr --" cargo test --release -p
  quadric-mqom --features constant-time`, and the same with `-adl` and with
  `RUSTFLAGS='--cfg quadric_mqom_memory="low"'` (the whole run on the code before this version's
  last fixes, and on its final code the unit tests, the negative tests, the constant-time test's
  operations of two instances and the known answers of the L1 GF(16)-fast instances). With the
  processor that `sde64 -wsm --` reports (AES-NI and SSSE3, no AVX) and `sde64 -mrm --` (SSSE3, no
  AES-NI) the default build runs its AES-NI path without AVX2 and its bitsliced cipher on SSE2, and
  passes the unit tests and those known answers.
* **Sizes**: the key and signature sizes of every instance (Table 9 of the specification).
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

## Side channels

The secrets are the solution x, the master seed of the trees, every tree node and leaf but the
opened ones, the shares that the leaves expand into, and the lines they define. With the feature
`constant-time`, no branch and no memory address depends on them:

* **The block cipher**, which encrypts secret seeds (the derivation, commitment and expansion of the
  tree nodes), runs on the AES instructions where the processor has them: `AESE` and `AESMC` on
  AArch64, which Arm lists as data-independent-time instructions (DDI 0487 M.d, C7.2.8 and C7.2.10),
  and AES-NI on x86-64, detected at run time with the feature `std`. Rijndael-256 runs on them as
  two 128-bit halves, a fixed byte permutation (`TBL` or `PSHUFB` on public indexes) before each
  round turning the AES row shifts of the halves into those of Rijndael-256, as the package's
  `rijndael_arm_aes.c` and `rijndael_aes_ni.c` do. On x86-64 with VAES and AVX2, for four blocks and
  more, AES-128 takes two blocks a 256-bit register and Rijndael-256 one block, its halves in the
  two lanes, the permutation by `VPERM2I128`, `VPBLENDVB` and `VPSHUFB` on public indexes (the
  package's `rijndael_vaes.c` does the same). With AVX-512, 32 AES-128 blocks and more under one key
  take four blocks a 512-bit register, and the derivations of the big tree, a key a block, take two
  keys and two blocks a 256-bit register on VAES, each round key by `VAESENCLAST` just before its
  round. Valgrind reports no VAES to the program, so the constant-time check covers AES-NI there.
  Elsewhere, and with `RUSTFLAGS='--cfg quadric_mqom_backend="portable"'`, it is bitsliced: the
  "ct64" representation of BearSSL (Thomas Pornin), as the package's `rijndael_ct64_enc.h` extends
  it to Rijndael-256, with the S-box computed by the circuit of Boyar and Peralta. On AArch64 its
  rounds run on NEON, two bitsliced states at once (word i of each in one register), the blocks
  loaded into the vector registers and stored from them, so that no secret moves between general and
  vector registers: every instruction on the blocks is a data-independent-time one (rustc 1.100 on
  Linux: `EOR`, `AND`, `ORR`, `BIC`, `MVN`, `BSL`, `BIT`, `BIF`, `SHL`, `USHR`, `USRA`, `REV64`,
  `USHLL`, `USHLL2`, `UZP1`, `ZIP1`, `ZIP2`, `LDR`, `LDP`, `STR`, `STP`, and on macOS also `EOR3`
  and `XAR` of the SHA-3 extension, the masks set by `MOVI` and `DUP` of constants). On x86-64, and
  on x86 (32-bit) where the target enables SSE2 (`i686` does), they run on SSE2 the same way, two
  states a 128-bit register, the rotations of 64-bit words by 32 and 16 bits shuffles of their
  halves and quarters (`PSHUFD`, `PSHUFLW`, `PSHUFHW`), and ShiftRows rotates each 16-bit row of a
  word by products: `x·2^k` gives `x` shifted left by k in its low 16 bits (`PMULLW`) and shifted
  right by 16 − k in its high ones (`PMULHUW`), whose OR is the rotation, four instructions for the
  nineteen of masks and shifts, all of them on Intel's list. In 0.1.5 x86 (32-bit) ran the 64-bit
  words of the other targets. Its keys are the salt with a tweak, the seeds of the equations and the
  grinding keys, all public (specification, section 3.4.3), so the bitsliced key schedule reads the
  S-box table. A cipher keeps its bitsliced round keys compressed, as BearSSL's `comp_skey` does (a
  key copied into every block of a state repeats each bit over four or two lanes): two 64-bit words
  a round for AES-128 and four for Rijndael-256, expanded into the 960 bytes of round keys on the
  stack for each call, so that a cipher takes 512 bytes with either backend (992 in 0.1.4). On the
  AES instructions the key schedules run on them too: `AESE` (AArch64) or `AESENCLAST` (x86-64) of a
  state whose four columns hold the last word of the key, so that the row shifts move no byte, its
  `SubWord` in every word.
* **The products of the public equations by secret vectors** (the coefficients of the lines over the
  τ repetitions, and x lifted into K as one more lane) form, for each secret vector, its 256
  multiples by shifts and XORs, and each public entry of a matrix selects one: the addresses depend
  on the public matrices only. With GFNI on x86-64 (detected at run time with `std`) each public
  entry, broadcast to every lane, multiplies the secret lanes by `VGF2P8MULB` (the product of
  GF(256) with the field's polynomial `0x11b`, three of them for GF(2¹⁶)), the matrices kept row by
  row as the PRG gives them, each row's sum in registers, and the low-memory mode adds each entry's
  product into the sum of its column: no table, and no address depends on the lanes.
* **Key generation** reads the output of each equation's PRG once against planes of masks of x: the
  masks of the bits of `x_j·x_k` (GF(16), by masks of the bits of `x_j` and the multiples of `x_k`
  by the powers of ρ) or of `x_j·x_k` (GF(2)), then ANDs and XORs of the equations with them, the
  sums multiplied by the public `lift(ρᵇ)`. On NEON the masks broadcast by `LD1R` from memory, their
  bits by `CMTST`, the products by `TBL` on nibbles of public tables, the masks of GF(2¹⁶) doubled
  by `ST2` of a 128-bit register, and the sum leaves the vector registers by `UMOV` in assembly, so
  that no secret moves by `FMOV` (general) or is copied by `FMOV` (register). With GFNI over GF(16)
  (x86-64) the products `lift(x_j)·lift(x_k)` (`VGF2P8MULB` of the lifted x by each lifted `x_j`
  broadcast, lift being a field embedding) are laid out once in the order of the PRG's stream,
  each equation's stream multiplies them by `VGF2P8MULB`, and the sum's bytes fold by
  `VEXTRACTI128`, `VPSRLDQ` and `VPXOR` into a general register by `VMOVD`. Otherwise on x86-64 the
  ANDs and XORs take 32 bytes a step with AVX2 (`VPAND` of the plane in memory, `VPXOR`, in
  assembly) and 16 bytes with SSE2: the SSE2 loop alone had made key generation over GF(2) slower
  than 0.1.5's, whose loop the compiler had vectorized.
* **The products of the PIOP** (the lines' coefficients times their opening points, and the batching
  by Γ, over the τ repetitions) run lane by lane: on NEON by `PMULL` of eight lanes, the sums kept
  unreduced (16-bit polynomials, the reduction being linear) and reduced once a sum by `SHRN`,
  `XTN`, `PMULL` and `PMUL`, the lanes loaded from and stored to memory. With AVX2 on x86-64
  (detected at run time) 32 lanes a register by shift and add, `VPBLENDVB` selecting the multiples
  by the bits of one factor, and with GFNI by `VGF2P8MULB`. Elsewhere by shift and add on eight
  lanes in a word. A product of GF(2¹⁶) is three of GF(256) (Karatsuba). In the low-memory mode the
  factors that are the same in every lane (`lift(x_k)` and the coefficients of `t1`) are broadcast
  from memory by `LD1R` on NEON, and the words of the lanes are loaded and multiplied by them in
  assembly (`LD1`, `PMULL`, `EOR`), only 128-bit registers passing in and out.
* **SHAKE** over the leaf commitments hashes four repetitions at once where the processor has AVX2
  (Keccak-f\[1600\] on four states, one 64-bit lane each, as the package's `BLC_Hash_com1_batch`
  does), and two at once with the SHA-3 instructions of AArch64 (two states, `EOR3`, `RAX1`, `XAR`
  and `BCAX`, data-independent-time instructions, DDI 0487 M.d C7.2.42, C7.2.260, C7.2.460 and
  C7.2.12, the messages loaded by `LD1`). The low-memory mode hashes two repetitions at once on
  x86-64 with AVX2 by a sponge of two lanes on 128-bit registers, the same permutation. With AVX-512
  F and VL the permutation takes θ's parities and χ by `VPTERNLOGQ` and the rotations by `VPROLQ`,
  on the same registers. SHAKE of one call is the crate's own on x86-64, x86 and AArch64 (little
  endian): the input added to the state by 64-bit words and Keccak-f\[1600\] on 64-bit words, or
  with the SHA-3 instructions of AArch64 by the two-way permutation, each lane loaded into both
  halves of its register (`LD1R`) and the low halves stored back (`ST1`), so that no half is a known
  zero, which the compiler may clear by `FMOV` (register), outside DIT. On these targets the crate
  does not depend on the `shake` and `keccak` crates (elsewhere SHAKE of one call is theirs). No
  branch and no address depends on the data.
* **The folding of the shares** along the Gray code takes no product of secrets: x̄ from the bits of
  the buckets (GF(2)) or public constants under the masks of their bits (GF(16)), ū by Horner's
  rule, products by ξ (`xtime`) and by ν only. On x86-64 its running sums stay in SSE2 registers
  (`MOVDQU`, `PXOR`, `MOVQ`), and which bucket a leaf adds to depends on its index only.
* **Every other product of secrets** (the lift of GF(16) into GF(256), the products of key
  generation over GF(2¹⁶)) is branch-free: on AArch64 a carry-less product in assembly whose
  instructions are all data-independent-time ones (`INS`, `PMULL`, `PMUL`, `UMOV`, among others),
  since the compiler moved the operands of the shift-and-add product into vector registers with
  `FMOV` (general), which DIT does not cover. Elsewhere it is shift and add.
* **The grinding** and the choice of the opened leaves work on public values. The number of
  grinding trials varies, but depends only on `sig_id`, which the signature shows (specification,
  section 4.5).

On AArch64, no instruction outside Arm's list of data-independent-time instructions takes a secret
in the 12 builds of the crate's AArch64 audit (`tools/doit --aarch64`, compile only, its README
gives the method): `aarch64-apple-darwin` and `aarch64-unknown-linux-gnu` with `constant-time`, in
both memory modes, rustc 1.100.1, the library's release build read in its 16 codegen units
(`--emit=asm` with the number of units pinned: without it rustc compiles one unit, which is not the
release build's code, and the reading of this paragraph before version 0.1.6 had been of that one
unit) with the processor's paths and with the portable backend, every function of the crate checked,
and a static library that runs every operation on secrets built with `codegen-units = 1` and
`lto = "fat"`, every function that it reaches checked. Each instruction is checked against the
descriptions of DDI 0487 M.d, each of which says whether the instruction is a data-independent-time
one (B1.5.6), aliases taken for the instructions they stand for. Outside the list are the branches,
none of which depends on a secret (the constant-time check under Valgrind, below), the barriers and
`MRS`/`MSR` of the DIT guard (no other system register passes), `MOVI`, `MOVZ` and `MOVN` of
constants, `ADR` and `ADRP` of public addresses, and the exceptions of the audit's policy, each with
its reason and its count pinned: `UDIV` of public lengths, counts and indexes, and `FMOV` (general)
on public values only (the indexes of the hidden leaves, the loop bound of the bitsliced cipher on
NEON, the lengths of the slices of a concatenation, pointers and lengths of vectors, the round keys
of public keys), the places of 0.1.5. `FMOV` (general) and `FMOV` (register) are two keys of the
policy, so that an exception of the one does not admit the other, a jump through a register passes
only as the jump of a table (an entry loaded from the table's address and summed into the register
it jumps by, none of which these builds have), any line that the audit cannot read is a finding
(inline assembly's lines are read), and so are a directive that puts bytes into code within a
function (`.inst`, `.word`), an instruction outside every function and one on a register of SVE or
SME, the calls out of the fat-LTO program are pinned by callee, caller and number of sites, and each
build must audit its operations, the sponge, its permutation and the ciphers as functions of their
own (a build that lacks one, or that `policy.json` names none for, stops the audit). In 0.1.5, built
with fat LTO for macOS, the `keccak` crate's SHA-3 permutation, inlined into the crate's SHAKE,
cleared the upper halves of the Keccak state's registers by 50 `FMOV` (register) (C7.2.156, outside
the list): secrets in an instruction that DIT does not cover. SHAKE of one call is now the crate's
own on AArch64 (above), whose loads and stores of the state in assembly leave the compiler no lane
to move to a general register, and the `keccak` and `shake` crates are no longer dependencies there.
The compiler had also copied 64-bit vector registers that held secrets with `FMOV` (register), on
Linux only, once in key generation and twice in the low-memory products by broadcast factors, which
the doubling by `ST2` and the products in assembly above remove (a copy of a 128-bit register is
`ORR` (vector), which DIT covers). Another compiler may allocate registers otherwise, so the audit
holds for these builds.

On x86-64 and 32-bit x86, no instruction outside Intel's list of data-operand-independent-timing
instructions (ID 768547, updated 2026-02-23) takes a secret in the 44 builds that the crate's audit
covers (`tools/doit`, its README gives the method): `x86_64-unknown-linux-gnu` with the target CPUs
`x86-64` (the default), `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4` and `sapphirerapids`, and
`i686-unknown-linux-gnu` with its default (`pentium4`), `haswell` and `znver3`, each with the
default features and with `constant-time`, in both memory modes, the release profile, and the two
default CPUs again with `codegen-units = 1` and `lto = "fat"`, as many users build, rustc 1.100.1
and the versions of the dependencies in the workspace's `Cargo.lock` (a build that resolves another
version or source stops the audit). The audit compiles a program that runs every operation on
secrets (key generation, signing, pre-signing and its end, a secret key's encoding, decoding, clone,
`==`, `!=` and wiping, a key pair's clone) and checks every instruction of every function that holds
the crate's code or that those reach by calls, the C library's copies, fills and allocator aside,
each call out of the program pinned by callee, caller and number of sites (so that a comparison of
secrets by `bcmp` would show). Besides the list it allows the branches, whose conditions and targets
the constant-time check below verifies on the AVX2 paths (jump tables only where the index has a
bound and every entry up to it lands in the same function), no-ops, and plain moves and zeroing
idioms in encodings that the list does not name: `VMOVUPS`, `VMOVAPS` and `VMOVSS` unmasked, the VEX
and EVEX forms of listed moves (a move under a mask is a blend, a finding), move vectors, secret
ones among them, and `VXORPS`, `VXORPD` or `XORPD` of a register with itself zero one. Intel lists
`MOVUPS`, `MOVAPS`, `MOVSS` and `XORPS` and the VEX forms of other moves (`VMOVDQU`, `VMOVD`,
`VMOVSD`), and these copy the same bits without looking at them: a judgment of this crate, not
Intel's word (the PD moves, `MOVUPD`, `MOVAPD` and their VEX forms, are not allowed: no audited
build has them). By the same judgment, provisionally until the user confirms it before a release,
the memory forms of SSE2's `movsd` (`MOVSD_XMM` in Intel's naming, where `MOVSD` is the string
move), the legacy encoding of the listed `VMOVSD`, are admitted and counted per build: LLVM moves
eight-byte pieces of copies on i686 with SSE2 by them, which no barrier or listed instruction
replaces there, and loads a few on x86-64. Its register form, which merges into its destination (a
blend), and `CMPSD_XMM` stay findings, and no audited build has them. The audit reads the other
names as XED gives them too: a locked instruction is `ADD_LOCK` and so on, which the list does not
name (the programs' locked instructions are all outside the audited functions), and a compare into a
mask register printed as `vpcmpeq` or `vpcmpgt` is named by its bytes, since binutils 2.42 prints
EVEX's `VPCMPD` of predicate 0, which the list does not name, as `vpcmpeqd`. Every other instruction
outside the list is an exception of the audit's policy, each with its reason and its count in each
build pinned, all on public values: `DIV` of lengths, `TZCNT` and `BSF`, `LZCNT`, `BSR` and `BLSMSK`
of indexes and parameters, `BZHI` and `BEXTR` of lengths, bounds and the processor's features,
blends, gathers and shuffles that collect slices (their pointers and lengths), `VPEXPANDQ` of the
PRG's counters, a scatter of the constant `None`, `VMOVW` of the grinding's values, `VPERMT2B` and
`VTESTPS` of the equations' coefficients, logic, unpacks and `BEXTR` of the round keys of public
keys, and on x86 moves and blends of references, of the fields of a decoded key and of the indexes
of batches of repetitions.

The audit shows these builds, not every build. It does not cover other feature sets (`signature`,
`ctgrind`, without default features or without `std`), the builds without `std` with target features
(`x86-64-v4` without the feature `std`, for one), the backend cfgs (`portable`, `avx2`), other
profiles (debug, `opt-level` `s` or `z`, thin LTO, fat LTO or one codegen unit on other target CPUs
than the two defaults), other target CPUs (`-C target-cpu=native`, for one) and other x86 targets,
other versions of rustc and other compilers, other versions of the dependencies than Cargo.lock's (a
`cargo update` among them), the code of generic and of `#[inline]` functions as a caller's crate
instantiates and compiles them (the program uses a generator of its own), and any operation on
secrets that the program does not run: any of them may choose other instructions, which a run of
`tools/doit` on the build shows.

Left to itself, LLVM put secrets into instructions outside the list in most of these builds, 0.1.5
included (its default build too: the changelog lists them). Where the target has AVX, integer XORs,
ORs, blends and unpacks of vector registers came out as their floating-point twins (`VXORPS`,
`VXORPD`, `VORPS`, `VBLENDPS`, `VSHUFPS`, `VUNPCKLPS`, `VMOVLHPS` and others) wherever no integer
instruction stood next to them, and in the default build `SHUFPS`, `UNPCKLPS`, `MOVLPS` and `XORPD`
did so in the SSE2 cipher, the trees and key generation. With AVX-512 VBMI blends and byte shuffles
merged into `VPERMB` and `VPERMT2B` (Rijndael-256's permutation, the masks of key generation), with
AVX-512 stores became `VPSCATTERQQ` (the trees, the packing of x), for Zen 3 an `INSERTQ` (SSE4a)
and `VMOVMSKPS` appeared in products of GF(256), for Sapphire Rapids `VMOVW` of AVX-512 FP16, and on
32-bit x86, whose portable code LLVM vectorizes with SSE2 for its 64-bit words, `ANDPS`, `ANDPD`,
`ORPS`, `SHUFPS`, `UNPCKLPS`, `MOVLHPS`, `MOVLPS` and `CVTTPS2DQ` in the products of the PIOP, the
trees, the folding, key generation and the bitsliced cipher, with AVX `VXORPS` in the bitsliced
rounds, and with BMI `BEXTR` of a shift and a mask of the bitsliced words. Once some XORs were in
assembly, the chains of loads, XORs and stores next to them, which no longer had an integer
instruction beside them, came out as `XORPS` and `MOVLPS` (the folding). The crate keeps those
operations to listed instructions: single instructions in `asm!` where the compiler's choice of
encoding is the problem (`PXOR`, `PAND`, `POR`, `PANDN`, the unpacks, `PSLLDQ`, `PSHUFD`,
`VINSERTI128`, `MOVD`, `MOVQ`, in their VEX forms where the target has AVX: the folding's blocks,
the XORs of byte strings, key generation's fold and the running sums of the products on x86-64, the
low-memory mode's sums on AVX2), values held in general registers or hidden from the optimizer where
vectorization is (one register of 64 bits on x86-64, two of 32 on x86: the ends of byte strings and
on x86 their whole XORs by 64-bit words, products of GF(256) at run time, the masks of key
generation, a blend's mask, the words of the portable products, on x86 of their running sums, of the
bitsliced cipher and of the interleaving of blocks, the same in every x86 build), the masks of the
bits and nibbles of secrets hidden, so that a shift and an `AND` cannot become `BEXTR`, the
folding's SSE2 code of x86-64 on x86 too, and a SHAKE of one call of its own on x86-64 and x86 (its
Keccak-f\[1600\] on 64-bit words, the input added by 64-bit words), since the `shake` crate's
absorption became `VXORPS` and the `keccak` crate from version 0.2.3 on picks AVX2, AVX-512 and BMI
permutations of its own at run time, which the audit would not see: on x86 the crate does not depend
on those two crates. Secret keys compare without an early exit on x86-64 and x86 in every build. On
x86-64 these changes cost the default build 1.6 % of the time of an operation or less in the
geometric mean on the AMD EPYC 9B14 of the measurements and at most 7 % (signing and verification at
level 1 over GF(2)), some operations faster, key generation on an AMD EPYC of the Milan generation
at most 2 % (the performance section). Intel describes the listed timing on Ice Lake and later Core
processors (and Gracemont and later Atom ones) for when DOIT mode is enabled
(`IA32_UARCH_MISC_CTL[DOITM]`, MSR 1B01H, set by privileged software, which this crate does not do),
and says that software on earlier processors "may assume" it. The paths that need GFNI or VAES
besides AVX2 (the products by `VGF2P8MULB`, the encryption on VAES) run only on processors of the
first kind (Intel's processors with AVX2 and GFNI or VAES begin with Ice Lake and Gracemont), while
the Keccak of AVX-512 F and VL (the four-way permutation, and the two-way one of the low-memory
mode) also runs on Skylake-SP and -X, Cannon Lake (the Core i3-8121U of 2018: AVX-512 F, CD, DQ, BW,
VL, IFMA and VBMI, no GFNI or VAES), Cascade Lake and Cooper Lake, which have AVX-512 and predate
Ice Lake, and the AVX2 and SSE2 paths also run on processors before them. The list says nothing of
AMD processors.

On x86-64, Valgrind 3.26 stops at the first instruction of AVX-512, GFNI or VAES (`SIGILL`) and
reports none of them to the program, so the constant-time check runs the AVX2 paths there, and the
paths with them were checked another way: their sources for the branches and the addresses (all on
public lengths and indexes), and the audit above for their instructions. Intel SDE runs their tests
and known answers on processors without them (above).

Key generation, signing, pre-signatures and their finalization run with Arm's DIT set where the
processor has it ([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time
of every data-independent-time instruction not to depend on its data, and secret keys compare
without an early exit. Without the feature, no guard sets DIT, and keys compare with an early exit
except on x86-64 and x86, where they never do. The rest is constant time in every build.

The secrets are wiped on drop, eight bytes at a time (side-channel-toolkit's `wipe::SecretVec` for
the vectors of field elements and of multiples, `wipe::Scratch` for the bytes: the byte by byte
wiping of a `Vec` took a quarter of signing, and half of key generation), a pre-signature when it is
finalized, and key generation, signing and pre-signatures overwrite 32 KiB of the stack below their
frames, with the feature `zeroize`, on by default, which a test holds to the stack that they use
(above). Wiping is best effort: the compiler may copy a secret where no wiped object reaches.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time the AES instructions (AArch64, AES-NI),
  AVX2, VAES, AVX-512 F and VL, and GFNI on x86-64, and DIT (side-channel-toolkit's `std`). Without
  it the crate is `no_std` and needs only `alloc`, and it uses what the target enables at compile
  time, for example with `-C target-feature=+aes,+avx2`. CI builds it for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: Arm's DIT around key generation, signing, pre-signatures and their finalization,
  and the comparison of secret keys without an early exit (`subtle`). On x86-64 and x86 secret keys
  compare without an early exit without the feature too.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries, the overwriting of the stack after key generation and signing, and the SHAKE sponge
  (`shake/zeroize`, and on x86-64, x86 and little-endian AArch64 the crate's own). Explicit calls
  (`Zeroize::zeroize`) and the `Zeroizing` encodings that the API returns wipe either way.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.
* `signature`: the traits of the `signature` crate 3.0, re-exported as `quadric_mqom::signature`.
  `Verifier` for `PublicKey`. `RandomizedSigner` for `SecretKey` and `KeyPair`, with the inherent
  `sign`'s two requests to the generator (the master seed, then the salt), so the same generator
  gives the same signature. No `Signer`: the specification draws the master seed and the salt at
  random (Algorithm 3) and defines no deterministic signing, and since the commitment does not
  depend on the message, two signatures from one master seed and salt would open between them
  every leaf of a repetition whose hidden leaves differ. `Keypair` for `KeyPair`.
  `SignatureEncoding` for `Signature`: decoding from bytes alone takes the instance whose
  signatures have that length. A `ct` and an `ot` instance share four lengths (2,492, 2,932, 3,316
  and 6,556 bytes), and those signatures decode only with their instance
  (`Signature::from_bytes`). The inherent `sign`, `verify` and `to_bytes` keep their names, so the
  trait methods of those names are called through the trait (`Verifier::verify(&pk, msg, &sig)`).

`RUSTFLAGS='--cfg quadric_mqom_backend="portable"'` forces the bitsliced block cipher, the portable
lane products and the one-at-a-time SHAKE (no SHA-3 instructions, no AVX2) on every target: a
configuration of the final build, not a feature, so that no dependency can slow down every user of
the crate. On x86-64 it leaves the code of a processor with SSE2 alone, the baseline (the bitsliced
cipher two states a register, the folding and the XORs on SSE2), without AES-NI. The outputs are the
same, and CI runs the known answers and the constant-time check with it.
`RUSTFLAGS='--cfg quadric_mqom_backend="avx2"'` keeps the AVX2 paths of x86-64 (with VAES on 256-bit
registers) on processors that also have AVX-512 or GFNI, for their tests and for comparisons there,
with the same outputs.

The minimum Rust version is 1.95. A new minimum comes only in a minor release and only to a
compiler stable for at least six months.

## The low-memory mode

`RUSTFLAGS='--cfg quadric_mqom_memory="low"'` builds key generation, signing, pre-signatures and
verification for devices with little memory, as section 4.2 of the specification describes. The
trees are walked depth first, a piece of 32 leaves derived whole at a time below the nodes of the
walk's path, and each leaf is committed, expanded and folded as it comes, the commitments of each
repetition going into a sponge of its own (for `ot` a window of at most 16 KiB regroups the big
tree's leaves by repetition). The sponges of two repetitions absorb in lockstep, as the default
build hashes whole inputs, with the SHA-3 instructions of AArch64 and on x86-64 with AVX2 (there a
sponge of two lanes on 128-bit registers): the walks of the correlated trees of two repetitions
advance a piece at a time together, and the window of the big tree hands on the groups of two
repetitions at once. The opening derives again from the master seed (Algorithms 40 and 42), and the
verifier expands the big tree along the opening (Algorithm 43). The PIOP reads each equation row by
row from its PRG and applies it to every repetition at once: row j meets the 256 multiples of `x_j`
(with GFNI, `x_j` itself and `VGF2P8MULB`), each public entry adding one of them into the sum of its
column, and the sums of the columns give
the same field elements as the sums of the rows, each a sum over the entries of the triangle taken
in another order. A pass takes the equations whose sums fit in 16 KiB and derives their seeds as it
begins, and the batching matrices Γ come a row at a time, from sponges in lockstep as well, four at
a time on AVX2. Key generation reads each equation row by row as well, as the package's
memory-efficient key generation does: each row against planes of masks of the bits of x, which serve
every row, then the sums of the rows against the masks of the bits of `x_j` (the lift of GF(16) into
the extension being a field embedding, the products `x_j·x_k` need no masks of their own). No tree,
array of leaves, input of a commitment, expanded equation or Γ is ever whole. The keys and the
signatures are the same bytes (the known answers pass in the mode), the walks, the products and the
masked sums keep the constant-time discipline of the default code (public order and keys, multiples
selected by public entries, public rows under masks of x), and the mode is a configuration of the
final build rather than a feature, as `quadric_mqom_backend` is.

The heap at its peak during each call, its output included, in KiB (a counting allocator, Apple M4,
measured on 2026-12-12), and the time of the mode over the default build's (for signing and
verification the means of eight runs' medians of 21 calls, the builds alternated with those of
0.1.4, 1-minute load average 2.5 to 3.3, measured on 2026-12-12, and for key generation, which this
version does not change, the medians of 1,001 calls, four runs of each alternated, measured on
2026-12-11):

| instance | key generation, default | low-memory | signing, default | low-memory | verification, default | low-memory | time, low-memory over default: key generation, signing, verification |
|---|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 52.2 | 2.1 | 506 | 33.4 | 499 | 32.2 | 0.99, 1.17, 1.25 |
| L1-gf2-shorter-ot | 52.2 | 2.1 | 3,212 | 33.6 | 3,210 | 32.2 | 0.99, 1.50, 1.47 |
| L1-gf16-short-ct | 22.9 | 2.4 | 202 | 30.8 | 201 | 29.7 | 1.23, 1.21, 1.24 |
| L1-gf16-short-ot | 22.9 | 2.4 | 951 | 31.0 | 937 | 29.7 | 1.21, 1.46, 1.41 |
| L1-gf16-fast-ct | 14.2 | 2.1 | 201 | 26.9 | 199 | 25.1 | 1.53, 1.31, 1.35 |
| L1-gf16-fast-ot | 14.2 | 2.1 | 337 | 30.0 | 199 | 32.1 | 1.53, 1.47, 1.46 |
| L3-gf2-shorter-ct | 116 | 2.4 | 1,589 | 48.3 | 1,542 | 32.7 | 1.04, 1.25, 1.27 |
| L3-gf2-shorter-ot | 116 | 2.4 | 4,942 | 51.4 | 3,763 | 54.0 | 1.05, 1.30, 1.31 |
| L3-gf16-short-ct | 49.9 | 2.9 | 598 | 40.9 | 592 | 38.6 | 1.12, 1.23, 1.24 |
| L3-gf16-short-ot | 49.9 | 2.9 | 2,423 | 51.2 | 2,079 | 53.6 | 1.11, 1.32, 1.32 |
| L3-gf16-fast-ct | 29.9 | 2.5 | 612 | 34.1 | 609 | 30.5 | 1.21, 1.24, 1.26 |
| L3-gf16-fast-ot | 29.9 | 2.5 | 924 | 45.6 | 609 | 48.9 | 1.22, 1.37, 1.37 |
| L5-gf2-shorter-ct | 205 | 2.8 | 3,719 | 59.1 | 3,702 | 56.3 | 0.99, 1.23, 1.24 |
| L5-gf2-shorter-ot | 205 | 2.8 | 9,351 | 62.6 | 6,300 | 65.2 | 1.00, 1.33, 1.34 |
| L5-gf16-short-ct | 87.2 | 3.4 | 1,398 | 52.8 | 1,386 | 49.0 | 1.11, 1.34, 1.35 |
| L5-gf16-short-ot | 87.2 | 3.4 | 4,598 | 66.3 | 3,542 | 70.9 | 1.11, 1.45, 1.45 |
| L5-gf16-fast-ct | 51.4 | 2.9 | 1,375 | 44.7 | 1,370 | 38.8 | 1.21, 1.28, 1.30 |
| L5-gf16-fast-ot | 51.4 | 2.9 | 1,953 | 67.5 | 1,373 | 67.9 | 1.21, 1.46, 1.49 |

A pre-signature takes the heap of signing in both modes. The stack goes up to 9,520 bytes for
signing and pre-signatures (7,280 by default), 9,344 for verification (7,040), the most for `ot`,
and 5,088 for key generation (3,936), under the 32 KiB that signing and key generation wipe
(side-channel-toolkit's `stack_depth`, the most of three fresh threads, without `zeroize`, and 0.1.4
measured the same way on 2026-12-12: 12,288, 13,184 and 5,120). Every call of every instance takes
at most the heap of 0.1.4's mode (signing 0.8 to 5.5 KiB less, verification 0.3 to 6.3 KiB less, key
generation and the completion of a pre-signature the same), and so it does with the bitsliced cipher
of the portable backend, whose round keys stay in place, compressed (signing 0.8 to 6.4 KiB less
than 0.1.4's mode with that backend, verification 0.4 to 6.5 KiB less, the same on the AMD EPYC). On
x86-64 with AVX2 the heap is that of the table, byte for byte (the AMD EPYC of the performance
section, 2026-12-12): four walks in lockstep there, each walk of a correlated tree keeping a piece
and the ciphers of its levels, had taken 7.2 to 21.1 KiB more than 0.1.4 for the `ct` instances (the
most for the verification of L5-gf16-fast-ct, 60.9 KiB against 39.8) and up to 2.0 KiB more for some
`ot` ones, and two do not. The stack there goes up to 8,680 bytes for signing and pre-signatures
(14,696 in 0.1.4), 8,712 for verification (15,672) and 6,288 for key generation (6,320). Key
generation needs no planes of masks of the products `x_j·x_k`, which the default build keeps for a
whole triangle beside the stream of a whole equation, and takes the seeds of the equations four at a
time: its heap stays between 2.1 and 3.4 KiB, against 14.2 to 205 KiB by default. Its time over the
default build's is 0.99 to 1.05 for GF(2), whose rows each meet one plane, and 1.11 to 1.53 for
GF(16), whose rows meet four planes and then sixteen masked sums each, the most where the rows are
shortest (L1-gf16-fast). On x86-64 with AVX2 (detected at run time) the sums take 32 bytes a
register, each chunk of a row of GF(16) against two planes at once. On the AMD EPYC of the
performance section key generation in the mode then takes 0.97 to 1.05 times the default build's
time for GF(16)-short, 1.08 to 1.23 for GF(2) and 1.10 to 1.20 for GF(16)-fast, where the portable
code of 64-bit words takes 1.20 to 1.70, with the same heap and 6,224 bytes of stack (6,128 before),
the medians of 1,001 key generations, four runs of each build alternated, load average 55.7 to 56.9,
measured on 2026-12-11. The completion of a pre-signature (6.1 to 39.5 KiB) is the same code in both
modes. In 0.1.4 a third of the mode's time in a profile of L1-gf2-shorter-ot was SHAKE, one sponge
at a time. With the sponges in lockstep the mode signs in 0.80 to 0.97 times the time of 0.1.4's
mode on the M4 (verification 0.81 to 0.95) and in 0.84 to 0.96 times on the EPYC (verification 0.84
to 0.96, the minima of two runs of 30, 12 and 8 calls at levels 1, 3 and 5, load average 140), where
Cachegrind counts 0.03 to 8.4 % fewer instructions for signing and verification. Four walks in
lockstep on AVX2 had signed in 0.66 to 0.89 times the time of 0.1.4's mode, for more heap than
0.1.4. The multiples of the PIOP, formed once a row for every pass rather than once a column, add
more where the equations are large.

## Performance

Version 0.1.6 adds paths of AVX-512, GFNI and 512-bit VAES on x86-64 (the changelog lists them). On
an AMD EPYC 9B14 (Zen 4, a Google Cloud c3d-standard-8 instance with nothing else running, Ubuntu
26.04, rustc 1.100.1, gcc 15.2.0), per instance and operation the package's build, then 0.1.5 (from
crates.io) and this version alternating call by call in one program, twice, then the package's build
again, the medians of 60, 48 and 48 calls of each at levels 1, 3 and 5, pinned to one core whose
sibling thread stayed idle, glibc's thresholds for `mmap` and for trimming the heap raised for all
(2026-12-13, the program's lock with side-channel-toolkit 0.1.11 and keccak 0.2.3, which 0.1.5 takes
for its SHAKE). In milliseconds, the means of this version's two medians and of the package's two,
and the speed-ups from those of 0.1.5. The package's build is its fastest there:
`-O3 -march=native -mtune=native` as the specification's Table 12, which picks its AVX-512 fields,
its VAES on 512-bit registers with GFNI in the key schedules, and its AVX-512 Keccak. The code
measured is this version's final one.

| instance | keygen | sign | verify | speed-up over 0.1.5: keygen, sign, verify | the package's build: keygen, sign, verify | this crate's time over the package's |
|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.0300 | 2.16 | 1.72 | 1.09, 1.55, 1.54 | 0.0376, 2.87, 2.29 | 0.80, 0.75, 0.75 |
| L1-gf2-shorter-ot | 0.0299 | 3.89 | 3.95 | 1.09, 1.50, 1.48 | 0.0374, 4.56, 4.56 | 0.80, 0.85, 0.87 |
| L1-gf16-short-ct | 0.0095 | 0.759 | 0.763 | 2.10, 1.79, 1.71 | 0.0132, 0.819, 1.16 | 0.72, 0.93, 0.66 |
| L1-gf16-short-ot | 0.0095 | 0.956 | 1.02 | 2.11, 1.70, 1.63 | 0.0133, 1.05, 1.06 | 0.71, 0.91, 0.97 |
| L1-gf16-fast-ct | 0.0127 | 0.287 | 0.249 | 1.87, 1.70, 1.74 | 0.0264, 0.271, 0.324 | 0.48, 1.06, 0.77 |
| L1-gf16-fast-ot | 0.0127 | 0.303 | 0.289 | 1.89, 1.66, 1.72 | 0.0266, 0.352, 0.322 | 0.48, 0.86, 0.90 |
| L3-gf2-shorter-ct | 0.368 | 8.28 | 7.68 | 1.14, 1.44, 1.38 | 0.449, 10.6, 9.61 | 0.82, 0.78, 0.80 |
| L3-gf2-shorter-ot | 0.364 | 10.5 | 9.57 | 1.14, 1.45, 1.52 | 0.448, 12.0, 11.5 | 0.81, 0.88, 0.84 |
| L3-gf16-short-ct | 0.0977 | 3.82 | 3.77 | 1.39, 1.49, 1.51 | 0.120, 5.33, 5.49 | 0.82, 0.72, 0.69 |
| L3-gf16-short-ot | 0.0973 | 4.74 | 4.57 | 1.40, 1.54, 1.57 | 0.120, 6.61, 6.32 | 0.81, 0.72, 0.72 |
| L3-gf16-fast-ct | 0.103 | 1.07 | 1.00 | 1.43, 1.59, 1.63 | 0.136, 1.41, 1.44 | 0.76, 0.76, 0.70 |
| L3-gf16-fast-ot | 0.103 | 1.12 | 1.10 | 1.33, 1.65, 1.74 | 0.136, 1.52, 1.49 | 0.76, 0.74, 0.74 |
| L5-gf2-shorter-ct | 0.628 | 12.2 | 12.1 | 1.03, 1.50, 1.49 | 0.736, 13.8, 15.2 | 0.85, 0.89, 0.80 |
| L5-gf2-shorter-ot | 0.631 | 14.0 | 13.7 | 1.03, 1.56, 1.54 | 0.737, 16.2, 15.2 | 0.86, 0.86, 0.90 |
| L5-gf16-short-ct | 0.165 | 5.79 | 5.78 | 1.33, 1.53, 1.52 | 0.193, 6.42, 7.48 | 0.85, 0.90, 0.77 |
| L5-gf16-short-ot | 0.173 | 6.55 | 6.65 | 1.33, 1.59, 1.57 | 0.193, 7.92, 7.65 | 0.90, 0.83, 0.87 |
| L5-gf16-fast-ct | 0.171 | 1.85 | 1.75 | 1.38, 1.70, 1.72 | 0.213, 2.18, 2.31 | 0.80, 0.85, 0.76 |
| L5-gf16-fast-ot | 0.180 | 2.14 | 1.90 | 1.31, 1.68, 1.74 | 0.212, 2.74, 2.29 | 0.85, 0.78, 0.83 |

Against 0.1.5, signing takes 0.56 to 0.70 times the time, verification 0.57 to 0.72 and key
generation 0.47 to 0.97, with `constant-time` 0.56 to 0.70, 0.55 to 0.73 and 0.47 to 0.98, and in
the low-memory mode (both built in it) 0.55 to 0.74, 0.56 to 0.74 and 0.91 to 1.01, with
`constant-time` 0.55 to 0.71, 0.53 to 0.72 and 0.91 to 1.03 (key generation in that mode is mostly
the AES of the equations' PRG, 0.1.5's code). This crate takes 0.72 to 1.06 times the time of the
package's build for signing, 0.66 to 0.97 for verification and 0.48 to 0.90 for key generation, less
in every cell but the signing of L1-gf16-fast-ct (1.06). The other paths, against 0.1.5 the same way
(calls alternated in one program, the medians, every instance, the default features and
`constant-time`, both modes), on an AMD EPYC of the Milan generation (Zen 3, a shared machine under
heavy load, rustc 1.100.1, one pass) and on the Apple M4: with the EPYC's own paths (AVX2 and
256-bit VAES) signing takes 0.76 to 0.97 times the time, verification 0.83 to 0.96 and key
generation 0.89 to 1.00, in the low-memory mode 0.90 to 1.00, 0.89 to 1.00 and 0.93 to 1.05, key
generation there above 1 in 12 of the 36 cells, up to 1.05 at level 1 and 1.01 at level 5. Measured
again on the final code, key generation only, at load 133 to 150 (three passes of 1,000, 160 and 96
calls), key generation in that mode takes 1.00 to 1.05 times 0.1.5's time at level 1, 0.93 to 0.97
at level 3 and 0.92 to 1.01 at level 5. At level 1 the build with `constant-time`, whose code of key
generation is the same, and builds with every function and loop aligned to 64 bytes take 1.00 to
1.03 (geometric means 1.012 to 1.020, against 1.033 without `constant-time`), so up to 3 % there is
code placement, and the key schedule of the public keys is not the cause (0.1.5's form of it moves
these cells by -1.8 to +1.1 %). The 1 to 2 % left at level 1 is consistent with what a profile of
round 4 on the AMD EPYC 9B14 (Zen 4, the AVX2 paths) showed, more time in the AES of the equations'
PRG, whose code this version leaves as it was, but not shown to be that: its cause was not isolated.
Without AVX2 (both built with `--cfg quadric_mqom_backend="portable"`, which leaves 0.1.5 the code
of an x86-64 processor without AVX2, and with `--cfg keccak_backend="soft"`, the permutation that
keccak 0.2.3 picks without AVX2) signing takes 0.84 to 0.96 times the time, verification 0.84 to
0.95 and key generation 0.82 to 0.90. On 32-bit x86 (`i686-unknown-linux-gnu`, the same machine)
they take 0.46 to 0.78, 0.48 to 0.77 and 0.34 to 0.54. On the Apple M4 (macOS 27.2.1, two passes of
120, 48 and 32 calls and of 60, 24 and 16, the load average 2.2 to 3.8) they take 0.92 to 1.03, 0.91
to 1.04 and 0.96 to 1.02: the GF(16)-fast instances sign and verify in 0.91 to 0.97 times the time
at levels 3 and 5 and in 0.95 to 0.99 at level 1, the others in 0.96 to 1.04, the two passes of a
cell 0.005 apart at the median and at most 0.076. The code of AArch64 differs from 0.1.5's in SHAKE
of one call (side channels) and in code shared with x86 that this version restructured there: the
XORs of byte strings and the sums of words in functions of their own (plain loops on AArch64), and
the expansion of the equations with its layout by rows for GFNI (unused on AArch64). Of the 408
functions of the release library for Linux (`constant-time`, the default mode) 325 have the
instructions of 0.1.5's, 52 the same ones in another order or with other operands, 25 others (8 of
them SHAKE's own functions), and 6 are new (SHAKE's two permutations among them). What each change
costs on the M4 was not measured. In either mode no call of any instance takes more heap than with
0.1.5 (0.44 to 1.00 times its peak by default, 0.73 to 1.00 in the low-memory mode, a counting
allocator, measured before the AVX2 folding of key generation and the XORs' last words, which
allocate nothing), and on the AMD EPYC 9B14 signing used at most 6,880 bytes of stack (0.1.5:
6,936), a pre-signature 6,944 (7,032), its completion 5,176 (4,752), verification 6,720 (6,776) and
key generation 4,752 (4,960), in the low-memory mode 8,672 (8,600), 8,736 (8,664), 4,936 (4,752),
8,800 (8,696) and 5,472 (6,304) (side-channel-toolkit's `stack_depth`, without `zeroize`, the most
of three fresh threads, measured before those changes too).

The instruction audit's changes (side channels), against the code before them, alternating call by
call in one program as above (all 18 instances, 60, 24 and 16 calls at levels 1, 3 and 5, two
passes, the minima): on the AMD EPYC 9B14 (AVX-512, GFNI and VAES paths) key generation took 0.99 to
1.01 times the time (the geometric mean 1.001), signing 0.96 to 1.06 (0.998) and verification 0.97
to 1.07 (1.007), and in the low-memory mode 1.00 to 1.05 (1.016), 0.98 to 1.05 (1.005) and 0.98 to
1.05 (1.007), above 1.03 only at level 1: signing and verification over GF(2) (1.04 to 1.07, the
last bytes of the folding XORed a byte at a time, now a word) and in the low-memory mode key
generation over GF(16) (1.04 to 1.05). On the AMD EPYC of the Milan generation key generation took
0.99 to 1.02 times the time (1.002). The portable path, slower than 0.1.5's after those changes (at
level 1 1.01 to 1.15 times its time on x86-64, 1.63 to 1.89 on i686: the barriers kept the 64-bit
words of i686's bitsliced cipher in pairs of 32-bit registers, and the cipher is 80 to 90 % of the
instructions of that path), runs the cipher on SSE2 two states a register on i686 too and its
ShiftRows by `PMULLW` and `PMULHUW`, and is faster than 0.1.5's on both (above).

Version 0.1.5 leaves the time of the default build as it was: on the Apple M4 it signs in 0.99 to
1.01 times the time of 0.1.4 and verifies in 0.99 to 1.02 times (the means of eight runs' medians of
21 calls, the builds alternated, 1-minute load average 2.5 to 3.3, 2026-12-12) and generates keys in
0.99 to 1.02 times (seven instances, the means of six runs' medians of 401 calls, L1-gf16-fast-ct
13.6 µs against 13.3), on the AMD EPYC below in 0.98 to 1.03 times by the minima, and Cachegrind
counts −2.6 % to +2.4 % instructions a call, the most where glibc now keeps the heap between calls:
its `calloc` then zeroes reused memory with `memset`, which Cachegrind counts, where the kernel
zeroed fresh pages at their faults, which it does not. With the portable backend (`--cfg
quadric_mqom_backend="portable"`), the bitsliced cipher now running two states a NEON or SSE2
register, signing takes 0.74 to 0.79 times the time of 0.1.4 on the M4, verification 0.74 to 0.80
and key generation 0.74 to 0.76 (the means of six runs' medians, load average 2.8 to 3.9, one
disturbed run of L1-gf16-fast-ct's signing aside, 0.84 with it), and on the AMD EPYC signing 0.61 to
0.68, verification 0.61 to 0.68 and key generation 0.54 to 0.60 (the minima of two runs of 20, 8 and
6 calls a side at levels 1, 3 and 5, interleaved, load average 140.5 to 140.9). In the low-memory
mode with the portable backend, signing and verification take 0.79 to 0.86 times the time of 0.1.4's
mode on the M4 (L1-gf2-shorter-ot's verification 36.9 ms against 43.4) and 0.63 to 0.76 on the EPYC,
with the heap of 0.1.4's mode or less in every call and about as many allocations (2,896 a
verification of L1-gf2-shorter-ot against 2,882). The tables below are those of 0.1.4.

Version 0.1.4 hashes the leaf commitments of two repetitions at once on AArch64 with the SHA-3
instructions, commits, expands and folds the leaves of a repetition per group of 32, runs Enc and
the key schedules on the AES instructions, streams the equations in key generation, and takes
`Âx + b̂` from the products of the equations when signing. On the Apple M4 (macOS 27.2.1, rustc
1.100.1), in milliseconds: this crate, criterion's estimates of its benchmark
(`cargo bench -p quadric-mqom --bench mqom -- --warm-up-time 1 --measurement-time 3`), against 0.1.3
and against the package's optimized build (the AES and SHA-3 instructions and NEON,
`-O3 -march=armv8-a+crypto+sha3` as Table 13 of the specification, Apple clang 21.0.0), its
`crypto_sign_keypair`, `crypto_sign_signature` and `crypto_sign_verify` timed by a small harness,
the mean of their calls over 2 s (at most 5,000 calls). Two runs of each, alternated per instance
(C, 0.1.3, 0.1.4, 0.1.4, 0.1.3, C, all from one directory), measured on 2026-12-10.

| instance | keygen | sign | verify | speed-up over 0.1.3: keygen, sign, verify | the package's build: keygen, sign, verify | this crate's time over the package's |
|---|---|---|---|---|---|---|
| L1-gf2-shorter-ct | 0.026 | 2.02 | 1.49 | 3.26, 1.66, 1.91 | 0.038, 2.61, 2.02 | 0.68, 0.77, 0.74 |
| L1-gf2-shorter-ot | 0.026 | 3.30 | 3.30 | 3.25, 2.12, 2.14 | 0.037, 4.90, 4.38 | 0.69, 0.67, 0.76 |
| L1-gf16-short-ct | 0.011 | 0.82 | 0.79 | 3.97, 1.94, 1.94 | 0.015, 0.84, 0.79 | 0.73, 0.97, 1.00 |
| L1-gf16-short-ot | 0.011 | 0.97 | 0.98 | 3.99, 2.19, 2.17 | 0.015, 1.20, 1.07 | 0.71, 0.81, 0.92 |
| L1-gf16-fast-ct | 0.013 | 0.27 | 0.25 | 4.39, 1.82, 1.78 | 0.026, 0.29, 0.27 | 0.50, 0.92, 0.93 |
| L1-gf16-fast-ot | 0.013 | 0.29 | 0.28 | 4.40, 1.97, 1.94 | 0.026, 0.36, 0.32 | 0.49, 0.81, 0.88 |
| L3-gf2-shorter-ct | 0.23 | 6.48 | 5.69 | 1.84, 1.40, 1.51 | 0.34, 8.73, 8.27 | 0.69, 0.74, 0.69 |
| L3-gf2-shorter-ot | 0.23 | 8.84 | 8.28 | 1.94, 1.63, 1.67 | 0.33, 12.2, 11.0 | 0.68, 0.72, 0.75 |
| L3-gf16-short-ct | 0.073 | 3.16 | 3.13 | 1.99, 1.44, 1.41 | 0.10, 4.74, 4.21 | 0.71, 0.67, 0.74 |
| L3-gf16-short-ot | 0.068 | 4.33 | 4.16 | 2.12, 1.67, 1.69 | 0.10, 6.35, 5.86 | 0.67, 0.68, 0.71 |
| L3-gf16-fast-ct | 0.071 | 0.96 | 0.90 | 2.56, 1.50, 1.47 | 0.12, 1.35, 1.22 | 0.60, 0.71, 0.74 |
| L3-gf16-fast-ot | 0.071 | 1.07 | 1.05 | 2.58, 1.70, 1.62 | 0.12, 1.61, 1.40 | 0.59, 0.67, 0.75 |
| L5-gf2-shorter-ct | 0.43 | 10.5 | 10.3 | 1.92, 1.49, 1.46 | 0.57, 15.8, 14.7 | 0.76, 0.66, 0.70 |
| L5-gf2-shorter-ot | 0.43 | 13.1 | 12.7 | 1.91, 1.66, 1.67 | 0.57, 19.1, 17.6 | 0.76, 0.68, 0.72 |
| L5-gf16-short-ct | 0.12 | 5.22 | 5.26 | 2.20, 1.52, 1.48 | 0.17, 6.94, 6.52 | 0.72, 0.75, 0.81 |
| L5-gf16-short-ot | 0.12 | 6.56 | 6.56 | 2.20, 1.71, 1.72 | 0.17, 8.58, 8.20 | 0.71, 0.76, 0.80 |
| L5-gf16-fast-ct | 0.13 | 1.90 | 1.82 | 2.74, 1.47, 1.42 | 0.19, 2.58, 2.41 | 0.66, 0.73, 0.76 |
| L5-gf16-fast-ot | 0.13 | 2.33 | 2.05 | 2.76, 1.53, 1.58 | 0.19, 3.08, 2.64 | 0.66, 0.76, 0.78 |

Eleven instances whose runs differed by more than 5 % in the first pass (load average 2.8 to 3.3)
were measured again (2.0 to 2.6), one of them a third time (1.7 to 2.9), and for each cell the table
takes the pass whose runs agree best. The two runs of each side then agree within 5 % in 51 of the
54 cells and within 9.9 % in all. Against 0.1.3, key generation takes 1.84 to 4.40 times less time,
signing 1.40 to 2.19 times less and verification 1.41 to 2.17 times less, the most at level 1. This
crate now takes 0.49 to 0.76 times the time of the package's build for key generation, 0.66 to 0.97
for signing and 0.69 to 1.00 for verification, less in every cell but the verification of
L1-gf16-short-ct, where the two are even (0.999).

On an AMD EPYC (Zen 3, a virtual machine shared with other users, so only the ratios carry over),
per instance and operation the package's AVX2 build, then 0.1.3 and this version alternating call by
call in one program, twice, then the package's build again, the minimum and the median of 30, 12 and
8 calls of each at levels 1, 3 and 5, glibc's thresholds for `mmap` and for trimming the heap raised
for all (`MALLOC_MMAP_THRESHOLD_=16777216`, `MALLOC_TRIM_THRESHOLD_=67108864`), rustc 1.100.0, load
average 120 to 121, measured on 2026-12-10: by the minima, key generation takes 2.43 to 8.44 times
less time than in 0.1.3, signing 1.11 to 1.82 times less and verification 1.17 to 1.82 times less,
and this crate takes 0.38 to 0.98 times the time of the package's build (gcc 13.3, `-O3 -maes -mvaes
-mavx2`, the flags of the specification's Table 10) for key generation, 0.72 to 0.98 for signing and
0.74 to 0.97 for verification. The minima of a side's two runs agree within 5 % in 160 of the 162
cells and within 20 % in all. Measured again in the same way on 2026-12-12 (load average 141), 0.1.4
against this version, this crate takes 0.38 to 0.97 times the time of the package's build for key
generation, 0.72 to 0.98 for signing and 0.74 to 0.98 for verification.

With glibc's defaults the large buffers of signing and verification may go back to the system
between calls, depending on the layout of the heap, and bringing their pages back costs 2 to 3.5 µs
a page on this machine. Run alone with the defaults, this crate signed in 0.99 to 1.15 times its
time above, verified in 0.99 to 1.07 times and generated keys in 0.96 to 1.02 times, the most for
signing with the correlated trees at level 1 and for L3-gf16-fast-ot and L5-gf16-fast-ot, while the
package's build signed in 0.99 to 1.24 times its time. Under the defaults 0.1.4 took 0.65 to 1.06
times the package's time for signing, more for L1-gf2-shorter-ct (1.06) and L1-gf16-fast-ct (1.03),
and 0.74 to 0.96 for verification. This version keeps the heap of signing, pre-signatures and
verification between calls under glibc: each call first takes and gives back at once one block of a
lower bound of its peak (the buffers of the commitment, or the expanded equations and the vectors of
their products), which glibc serves by `mmap(2)` the first time and then takes as its thresholds of
`mmap` and of trimming (the dynamic mmap threshold of `mallopt(3)`), so that the heap that a call
frees stays in the process. The largest buffers of a call were often a little above the 128 KiB of
the defaults and the rest of the heap a few times that: in a loop of signatures of
L1-gf2-shorter-ct, 183 minor faults a call with the defaults against 0.1 with the thresholds raised,
now 0.1 with both, and every instance's signing and verification now fault as rarely with the
defaults as with the thresholds raised. On 2026-12-12 (load average 140) this crate took 0.59 to
0.98 times the package's time for signing under the defaults and 0.74 to 0.96 for verification,
within 2.8 % of its own times with the thresholds raised, with 626 and 1,180 minor page faults in
runs of 30 and 12 signatures of L1-gf2-shorter-ct and L3-gf2-shorter-ct against the package's 1,714
and 4,111 (whole processes). The block is never written and the peak of the heap does not change. A
program that sets the thresholds itself (`mallopt` or the `MALLOC_*_` variables) turns glibc's
adjustment off and keeps its own. With 0.1.4, in a loop that keeps its signatures,
MQOM3-L5-gf16-fast-ot signed in 1.21 times the time with the defaults, 445 page faults a signature
against 3.5, and `MALLOC_TOP_PAD_=16777216` alone removed them. Where the large buffers start within
a cache line (0 to 112 bytes modulo 128, in five instances) changed signing and verification by at
most 1 %, the medians of three rounds.

Signing uses at most 7,216 bytes of stack on AArch64 (the M4) and 9,752 on x86-64 (the EPYC), a
pre-signature 7,280 and 9,832, its completion 5,200 and 7,144, verification 7,040 and 9,592, and key
generation 3,936 and 5,544, in every instance (side-channel-toolkit's `stack_depth`, the most of
three fresh threads, without `zeroize`, 2026-12-12, and 0.1.4 measured the same way: 8,176 and
10,776 for signing), since the large buffers are on the heap. The 32 KiB wipe is about 3.3 times the
largest.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
round-3 package of the MQOM team (MIT, CryptoExperts), and the bitsliced Rijndael from BearSSL
through the package (MIT, Thomas Pornin), see [`NOTICE`](NOTICE).
