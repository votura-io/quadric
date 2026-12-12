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
  implementation of the Rijndael reference for 1 to 19 blocks, the FIPS 197 block, and one key per
  block (the derivations of the big tree) against one cipher per key, with distinct keys in the
  lanes of the bitsliced state too, in the two states that the NEON code (AArch64) and the SSE2
  code (x86-64) encrypt at once, and in the 64-bit words of the bitsliced code of the other
  targets, which these tests run on every target. The compressed round keys of the bitsliced code
  expand to its full schedule word for word (200 random keys of each length). On a processor with
  VAES the same comparison checks the VAES path, which takes four blocks and more. The AES-NI and
  SSE2 paths also run as x86-64 code under Rosetta 2. CI runs the tests, the known answers and the
  constant-time check also with the bitsliced code forced (`--cfg
  quadric_mqom_backend="portable"`) on x86-64 and arm64 Linux.
* **SHAKE two and four at a time** (unit tests, where the processor has the SHA-3 instructions of
  AArch64 or AVX2): the two-way and four-way sponges against the `shake` crate for SHAKE-128 and
  SHAKE-256, inputs around the block boundaries, and outputs of 2λ bytes and of 0 to 2,048 bytes
  around both rates. In the low-memory mode the sponges whose calls absorb and read in lockstep,
  those of the matrices Γ and those of the commitments of the walks, with one call and with the
  processor's two or four, against one `shake` call each, the inputs and outputs in pieces of
  lengths around the rates.
* **Pre-signatures** (`tests/presign.rs`): on every instance the signature finished from a
  pre-signature is byte for byte that of `sign_with_randomness` with the same master seed and salt,
  also after the pre-signature is encoded and decoded, random pre-signatures verify, other instances
  and lengths are refused. On four instances (L1-gf16-fast-ct, L1-gf2-shorter-ot, L3-gf16-short-ot,
  L5-gf16-fast-ct) the package's own C code, `KeyGen`, `Sign_Prepare` and `Sign_Finalize` on fixed
  inputs, gives the pre-signatures and signatures whose digests the test checks against this
  crate's. The pre-signature sizes are Table 19 of the specification.
* **Pieces of the speed** (unit tests): encryption into another buffer against encryption in place
  on every backend for 1 to 40 blocks, and the transpose of a triangle by blocks of 8 × 8 bytes
  against the entry by entry one.
* **Fields**: every product of GF(256) against schoolbook multiplication, the lift of GF(16) into
  GF(256) against the reference's table and as a morphism, and GF(2¹⁶) checked for the field
  axioms and inverses on samples. The products of the processor (the assembly product of AArch64
  for every pair of GF(256) and 100,000 pairs of GF(2¹⁶), the eight products of a word for every
  pair of bytes in every lane) against these, and the sums of lane products (NEON or portable,
  and AVX2 where the processor has it) against sums of single products, over both fields, for one
  to six words and up to 130 terms. The portable products also run as x86-64 code under Rosetta 2.
* **The traits of the `signature` crate** (`tests/signature.rs`, with the feature `signature`):
  the same signatures as the inherent API, verification through the trait, the encoding with and
  without an instance, a generator that fails, and the traits in generic code.
* **The low-memory mode** (`--cfg quadric_mqom_memory="low"`, below): the same tests pass in it, the
  known answers first, whose keys and signatures it must give byte for byte, also with the bitsliced
  code forced, and it builds without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`.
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
  32-bit x86 Linux, and Memcheck must report nothing. CI also builds the crate without `std` for
  `aarch64-unknown-none`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`, and runs the tests on
  32-bit x86.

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
  package's `rijndael_vaes.c` does the same). Valgrind reports no VAES to the program, so the
  constant-time check covers AES-NI there. Elsewhere, and with `RUSTFLAGS='--cfg
  quadric_mqom_backend="portable"'`, it is bitsliced: the "ct64" representation of BearSSL (Thomas
  Pornin), as the package's `rijndael_ct64_enc.h` extends it to Rijndael-256, with the S-box
  computed by the circuit of Boyar and Peralta. On AArch64 its rounds run on NEON, two bitsliced
  states at once (word i of each in one register), the blocks loaded into the vector registers and
  stored from them, so that no secret moves between general and vector registers: every instruction
  on the blocks is a data-independent-time one (rustc 1.100 on Linux: `EOR`, `AND`, `ORR`, `BIC`,
  `MVN`, `BSL`, `BIT`, `BIF`, `SHL`, `USHR`, `USRA`, `REV64`, `USHLL`, `USHLL2`, `UZP1`, `ZIP1`,
  `ZIP2`, `LDR`, `LDP`, `STR`, `STP`, and on macOS also `EOR3` and `XAR` of the SHA-3 extension,
  the masks set by `MOVI` and `DUP` of constants). On x86-64 they run
  on SSE2 the same way, two states a 128-bit register, the rotations of 64-bit words by 32 and 16
  bits shuffles of their halves and quarters (`PSHUFD`, `PSHUFLW`, `PSHUFHW`). Its keys are the
  salt with a tweak, the seeds of the equations and the grinding keys, all public (specification,
  section 3.4.3), so the bitsliced key schedule reads the S-box table. A cipher keeps its bitsliced
  round keys compressed, as BearSSL's `comp_skey` does (a key copied into every block of a state
  repeats each bit over four or two lanes): two 64-bit words a round for AES-128 and four for
  Rijndael-256, expanded into the 960 bytes of round keys on the stack for each call, so that a
  cipher takes 512 bytes with either backend (992 in 0.1.4). On the AES instructions the
  key schedules run on them too: `AESE` (AArch64) or `AESENCLAST` (x86-64) of a state whose four
  columns hold the last word of the key, so that the row shifts move no byte, its `SubWord` in every
  word.
* **The products of the public equations by secret vectors** (the coefficients of the lines over the
  τ repetitions, and x lifted into K as one more lane) form, for each secret vector, its 256
  multiples by shifts and XORs, and each public entry of a matrix selects one: the addresses depend
  on the public matrices only.
* **Key generation** reads the output of each equation's PRG once against planes of masks of x: the
  masks of the bits of `x_j·x_k` (GF(16), by masks of the bits of `x_j` and the multiples of `x_k`
  by the powers of ρ) or of `x_j·x_k` (GF(2)), then ANDs and XORs of the equations with them, the
  sums multiplied by the public `lift(ρᵇ)`. On NEON the masks broadcast by `LD1R` from memory, their
  bits by `CMTST`, the products by `TBL` on nibbles of public tables, the masks of GF(2¹⁶) doubled
  by `ST2` of a 128-bit register, and the sum leaves the vector registers by `UMOV` in assembly, so
  that no secret moves by `FMOV` (general) or is copied by `FMOV` (register).
* **The products of the PIOP** (the lines' coefficients times their opening points, and the
  batching by Γ, over the τ repetitions) run lane by lane: on NEON by `PMULL` of eight lanes, the
  sums kept unreduced (16-bit polynomials, the reduction being linear) and reduced once a sum by
  `SHRN`, `XTN`, `PMULL` and `PMUL`, the lanes loaded from and stored to memory. With AVX2 on
  x86-64 (detected at run time) 32 lanes a register by shift and add, `VPBLENDVB` selecting the
  multiples by the bits of one factor. Elsewhere by shift and add on eight lanes in a word. A
  product of GF(2¹⁶) is three of GF(256) (Karatsuba). In the low-memory mode the factors that are
  the same in every lane (`lift(x_k)` and the coefficients of `t1`) are broadcast from memory by
  `LD1R` on NEON, and the words of the lanes are loaded and multiplied by them in assembly (`LD1`,
  `PMULL`, `EOR`), only 128-bit registers passing in and out.
* **SHAKE** over the leaf commitments hashes four repetitions at once where the processor has AVX2
  (Keccak-f\[1600\] on four states, one 64-bit lane each, as the package's `BLC_Hash_com1_batch`
  does), and two at once with the SHA-3 instructions of AArch64 (two states, `EOR3`, `RAX1`, `XAR`
  and `BCAX`, data-independent-time instructions, DDI 0487 M.d C7.2.42, C7.2.260, C7.2.460 and
  C7.2.12, the messages loaded by `LD1`). The low-memory mode hashes two repetitions at once on
  x86-64 with AVX2 by a sponge of two lanes on 128-bit registers, the same permutation. No branch
  and no address depends on the data.
* **The folding of the shares** along the Gray code takes no product of secrets: x̄ from the bits of
  the buckets (GF(2)) or public constants under the masks of their bits (GF(16)), ū by Horner's
  rule, products by ξ (`xtime`) and by ν only.
* **Every other product of secrets** (the lift of GF(16) into GF(256), the products of key
  generation over GF(2¹⁶)) is branch-free: on AArch64 a carry-less product in assembly whose
  instructions are all data-independent-time ones (`INS`, `PMULL`, `PMUL`, `UMOV`, among others),
  since the compiler moved the operands of the shift-and-add product into vector registers with
  `FMOV` (general), which DIT does not cover. Elsewhere it is shift and add.
* **The grinding** and the choice of the opened leaves work on public values. The number of
  grinding trials varies, but depends only on `sig_id`, which the signature shows (specification,
  section 4.5).

On AArch64, the assembly of the crate built with `constant-time` by rustc 1.100 (`cargo rustc
--release --features constant-time --target <t> -- --emit asm`, for `aarch64-apple-darwin` and
`aarch64-unknown-linux-gnu`, the default build, the low-memory mode and the portable backend) has no
instruction outside Arm's list of data-independent-time instructions on a secret, by an audit of
every mnemonic of the crate's functions against the descriptions of DDI 0487 M.d, each of which says
whether the instruction is a data-independent-time one (B1.5.6). Outside the list are the branches,
none of which depends on a secret (the constant-time check under Valgrind, below), the barriers and
`MRS`/`MSR` of the DIT guard, `MOVI`, `MOVZ` and `MOVN` of constants, `ADRP` and `PRFM` on public
addresses, `UDIV` of public lengths, and `FMOV` (general) on public values only (the bitsliced key
schedule, on public keys, and in the low-memory mode the sizes of buffers and the indices of
repetitions). The compiler had also copied 64-bit vector registers that held secrets with `FMOV`
(register) (C7.2.156), outside the list too, on Linux only: once in key generation and twice in the
low-memory products by broadcast factors, which the doubling by `ST2` and the products in assembly
above remove (a copy of a 128-bit register is `ORR` (vector), which DIT covers). Another compiler
may allocate registers otherwise, so the audit holds for this build.

Key generation, signing, pre-signatures and their finalization run with Arm's DIT set where the
processor has it ([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time
of every data-independent-time instruction not to depend on its data, and secret keys compare
without an early exit. Without the feature, no guard sets DIT and keys compare with an early exit.
The rest is constant time in every build.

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
  AVX2 and VAES on x86-64, and DIT (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for
  example with `-C target-feature=+aes,+avx2`. CI builds it for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: Arm's DIT around key generation, signing, pre-signatures and their finalization,
  and the comparison of secret keys without an early exit (`subtle`).
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries, the overwriting of the stack after key generation and signing, and the SHAKE
  sponge (`shake/zeroize`). Explicit calls (`Zeroize::zeroize`) and the `Zeroizing` encodings that
  the API returns wipe either way.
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
the crate. The outputs are the same, and CI runs the known answers and the constant-time check with
it.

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
row from its PRG and applies it to every repetition at once: row j meets the 256 multiples of `x_j`,
each public entry adding one of them into the sum of its column, and the sums of the columns give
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
