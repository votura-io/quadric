# quadric-mayo

[![crates.io](https://img.shields.io/crates/v/quadric-mayo.svg)](https://crates.io/crates/quadric-mayo)
[![docs.rs](https://docs.rs/quadric-mayo/badge.svg)](https://docs.rs/quadric-mayo)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

The MAYO signature scheme in the version of round 3 of NIST's call for additional digital
signature schemes, in Rust, for the parameter sets over GF(16) MAYO_1
$`(n, m, o, k) = (88, 80, 8, 10)`$, MAYO_2 $`(86, 64, 13, 5)`$, MAYO_3 $`(118, 108, 10, 11)`$ and
MAYO_5 $`(154, 142, 12, 12)`$. Signatures, keys and their encodings are byte for byte those of the
reference implementation of the round-3 submission package (`MAYO/Reference_Implementation`,
MAYO-C), with the changes of round 3: the linear term $`\Lambda`$ of the verification equation, the
MDS whipping schedules and the new parameters of MAYO_1 and MAYO_2.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.2, not audited.

| set | secret key | public key | signature | expanded secret key | expanded public key |
|---|---|---|---|---|---|
| MAYO_1 | 24 B | 1,456 B | 464 B | 155,544 B | 156,640 B |
| MAYO_2 | 24 B | 2,928 B | 239 B | 117,299 B | 119,712 B |
| MAYO_3 | 32 B | 2,986 B | 681 B | 376,736 B | 379,134 B |
| MAYO_5 | 40 B | 5,554 B | 964 B | 842,739 B | 847,385 B |

```toml
[dependencies]
quadric-mayo = "0.3"
```

## Usage

```rust
use quadric_mayo::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let pair = keygen(&Params::MAYO_1, &mut rng);         // one 24-byte request for the seed
let sig = pair.secret.sign(b"message", &mut rng)?;    // one 24-byte request for R
assert!(pair.public.verify(b"message", &sig));

// to sign many messages, expand the secret key once, and to verify many signatures, the public key
let esk = pair.secret.expand();
let epk = pair.public.expand();
let sig = esk.sign(b"another message", &mut rng)?;
assert!(epk.verify(b"another message", &sig));
# Ok::<(), quadric_mayo::Error>(())
```

The compact keys `SecretKey` and `PublicKey` are those of the NIST API. Beyond it:
`ExpandedSecretKey` and `ExpandedPublicKey` encode and decode the expanded keys of the
specification (`seed_sk ‖ O ‖ P1 ‖ L` and `P1 ‖ P2 ‖ P3`), `sign_with_randomness` signs with a
given randomizer `R`, deterministically with `R` all zeros as the specification allows, and every
randomized function takes the caller's generator, a `CryptoRng` of `rand_core` 0.10 (re-exported as
`quadric_mayo::rand_core`), which `rand::rng()` of `rand` 0.10 is.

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
  the barriers that these targets take (Side channels), which run nowhere else. The code of
  `thumbv6m` runs on the Cortex-M3 there, under ARMv7-M's rules for unaligned accesses, so an
  access that an ARMv6-M processor faults on would go unseen. All 100 vectors of every file passed
  in user mode as well (2026-12-16).
* **The instructions of these targets** (the repository's `tools/sites`): CI's job `sites` builds
  the programs of the job `qemu` again with line tables (rustc 1.100.1) and holds the source lines
  of their conditional branches, `IT` blocks, divisions, long multiplications, loads and stores at
  an index in a register, jumps and calls through a register and calls of the runtime's arithmetic
  to those of `tools/sites/sites.json`, each read with its reason (996 lines by class in the eight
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
  (`sde64 -spr`), with and without `constant-time`. It runs both audits of Side channels on every
  push with rustc 1.100.1, pinned, and every week, without blocking, with the latest stable rustc
  after `cargo update`. It builds the crate without `std` for `aarch64-unknown-none`,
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

## Side channels

The arithmetic on secrets is branch-free in every build, and no memory address depends on a secret.
On AArch64 the products of m-vectors by scalars, `y − A r`, the echelon form and the back
substitution use NEON, after MAYO-C's NEON build: table lookups in vector registers (`TBL`), the
table of two scalars $`a, b`$ holding $`ai \mid (bi) \ll 4`$ in byte $`i`$. The products take two
entries at a time, each sum adding both lookups with one `EOR3` of the SHA-3 instructions where the
processor has them (two `EOR` elsewhere): always where the target enables them, as
`aarch64-apple-darwin` does, and on other targets where the feature `std` detects them at run time,
as on Linux servers whose cores have them. `EOR3` is a data-independent-time instruction (DDI 0487
M.d, C7.2.42), and `--cfg quadric_mayo_backend="neon"` keeps two `EOR`. In verification of MAYO_1,
MAYO_3 and MAYO_5 the last limbs of two rows share a register. The tables are built without loads at
addresses that depend on a scalar and without multiplications, as $`ai = x^{\log a + \log i}`$ with
`TBL` on constant tables in registers (MAYO-C's NEON build uses `PMUL` there). So `TBL` is the one
instruction whose time could depend on a secret, as in quadric-uov's NEON path. The Arm Architecture
Reference Manual (DDI 0487 M.d, section B1.5.6 and the operational information of each instruction)
lists `TBL` among the data-independent-time instructions, whose time must not depend on their
operands while DIT is set, and with the feature `constant-time` the operations on secrets run with
DIT set (below). So are all the vector instructions that the release build of the NEON code applies
to secrets, as its assembly shows: the sums of `y − A r` leave the vector registers through `UMOV`,
written as assembly, because the `FMOV` that LLVM chose there is not on the list. Without DIT the
architecture makes no statement about the timing of any instruction, so whether `TBL` takes the same
time for all data is up to the processor. On x86-64 processors with AVX2, detected at run time, the
same operations use AVX2, after MAYO-C's AVX2 build: the same tables, looked up with `VPSHUFB` (each
table in both 128-bit lanes), and built with `PSHUFB` on the constant tables, the exponent reduced
by 15 with a compare and a subtraction because `PSHUFB` takes sixteen entries. Verification, whose
data is all public, loads the tables of the signature from a table of the field's products at the
signature's elements, as MAYO-C does. There `VPSHUFB` is the instruction whose time could depend on
a secret, as `PSHUFB` in quadric-uov: no feature of this crate asks x86-64 processors for
data-independent timing, so whether it takes the same time for all data is up to the processor. On
x86-64 processors with GFNI and AVX-512 (F, BW and VL), detected at run time, the products of
m-vectors by scalars use `GF2P8AFFINEQB` instead, after MAYO-C's GFNI build: the multiplication by a
scalar is linear over GF(2), a matrix of 8 × 8 bits applied to each byte, and two m-vectors share
the bytes of a register, a nibble each, so that one matrix of 2 × 2 blocks of scalars gives four
products and two sums an element. So do the linear system of signing, whose blocks move by
transposes of 64-bit lanes and of nibbles, whose rows above $`m`$ fold by the matrices of the tail
of $`f`$ and whose $`A r`$ takes the matrix of an element of $`r`$ a 64-bit lane, and $`O x`$ of the
vectors of a signature, the matrix of an element of $`O`$ a lane. The matrices of secret scalars (of
$`O`$, of the vinegar vectors and of $`r`$) come from a table of the sixteen in two registers by
`VPERMT2Q`, the scalar its index in a register, so no address depends on a secret. Which
instructions take secrets is checked by `tools/doit`, a script of Python's standard library, in 28
builds for x86 and eight for AArch64: a program that runs every operation on a secret key for the
four parameter sets (key generation from a seed and from a generator, the encodings, comparisons,
clones and wipes of both forms of the secret key, its expansion, signing with each form,
verification), built in release for the x86-64 target with `-C target-cpu` set to `x86-64`,
`x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`, `sapphirerapids`, `amdfam10`, `sandybridge`, `core2`
and `bdver2` and for `i686-unknown-linux-gnu` for its own CPU and for `znver3` and `haswell`, in the
release profile (16 codegen units), and for the x86-64 target at its default CPU with one codegen
unit and fat LTO, which many users choose for speed, each with the default features and with
`constant-time`, with the dependencies of `Cargo.lock`, the profile, the compiler and its flags
pinned on the command line. From `objdump` it reads every function that may hold secrets: the
crate's (all but verification, public keys and signatures, the expansion of `P1` and `P2` from the
public seed, $`t`$ and $`\Lambda`$ from the hash of the message and the salt, the AES-128-CTR of
public seeds and CPUID, which it lists with their reasons), those of `subtle`,
`side-channel-toolkit` and `zeroize` (SHAKE256 runs on the crate's own Keccak on x86, so that no
secret reaches the `shake` and `keccak` crates there), and those of the program that the crate's
code inlines into. It stops with an error where a function that computes on secrets (the products,
the linear system, signing, key generation, the Keccak permutation, each instance named) is not
among them, and it fails on any instruction that is not on Intel's list of instructions whose time
does not depend on their data operands (updated 2026-02-23), on any jump or call through a register
or a table, on any byte that objdump cannot decode and on any line it cannot read as an instruction,
and on a legacy SSE instruction in a function with 256-bit or 512-bit code (the SSE/AVX transition
of Intel's processors: the same pattern made key generation take up to 1.39 times as long on AMD's
Zen 3, which the rule also finds), but for these. Control flow, whose conditions are public by the
crate's design (no branch on a secret), and `NOP` and `ENDBR64`. The moves `VMOVUPS` and `VMOVAPS`
in their VEX and EVEX encodings, unmasked, the encodings of `MOVUPS` and `MOVAPS`, which are on the
list, plain copies of bits in the encoding that LLVM picks by its execution domain: a judgment
beyond Intel's list, as LLVM uses them for the copies of secret arrays throughout (up to 2,211 and
220 of them in a build). Their masked forms, which copy the lanes that a mask selects, are findings
unless pinned for a function with a reason (none of the builds has one). The memory forms of SSE2's
scalar move `MOVSD` (XED's `MOVSD_XMM`: the list's `MOVSD` is the string move), a 64-bit load into
an `XMM` register or a store from one, the legacy encoding of `VMOVSD`, which is on the list: the
same judgment, as LLVM loads and stores the 8-byte pieces of memory copies with it on i686 with SSE2
and no barrier or listed instruction replaces it there (with AVX it takes `VMOVSD`), each site
pinned per build and function. Its register form, which merges the low half of one register into
another, and `CMPSD` are findings, as are the double-precision moves `MOVUPD`, `MOVAPD`, `VMOVUPD`
and `VMOVAPD` (none of them is left). The XOR of a register with itself, a zeroing idiom with no
data operand. `DIV` and `BZHI` on lengths and counts (and TBM's `BEXTR`, with which `bdver2`'s
builds mask the same counts), and jumps and calls through a register or a table (the matches on the
parameter set and on public dimensions, and key generation's calls of the source of the rows of `P1`
and `P2` through its table of methods, and `memset`, `memcpy`, `subtle`'s `black_box` and the
toolkit's wipe, whose address LLVM holds in a register), allowed only in the functions where each
was read in the disassembly (the script names them and why) and only as many as were read there in
each build, so that one more or one fewer fails. On x86-64 a call through the GOT has a fixed
target, which `objdump -R` names. On i686 the script resolves no call through memory (`call DWORD
PTR [ebx+…]` is a finding unless pinned), and the builds reach the C library through the PLT, direct
calls that it does not follow: it reads every function by its name and follows no address, so a
function that the code reaches through an address relative to the GOT is read if it belongs to an
audited crate. All 28 builds pass (rustc 1.100.1, 2026-12-16), the two i686 builds for the target's
own CPU (`pentium4`, SSE2 without AVX) with 944 memory forms of `MOVSD` each, in 43 functions, the
copies of eight bytes of secret data, and no other build with one. `amdfam10` (K10, SSE4a without
SSSE3) and `sandybridge` (AVX without AVX2) keep to the list and these exceptions. With AVX but not
AVX2, LLVM had made the portable code's 64-bit logic AVX's floating-point instructions on 256 bits
(`VANDPS`, `VORPS`, `VXORPS`, `VSHUFPS`, `VBLENDPS`, `VSHUFPD`, `VMOVLPS`, `VMOVUPD`), which the
list does not hold, in the transposes and the masks of the linear system, `y − A r`, the rank test
and the masks of a scalar, and `gf16::opaque_avx1`, a barrier where the target has AVX but not AVX2
and the identity elsewhere, now holds those values in general registers. `core2` and `bdver2` are
audited with instructions that the list does not hold, which the script allows in their builds
alone, pinned per function and count and not judged (`PROCESSOR_ALLOWED`), so that the rest of their
code is checked and a change fails: `core2` copies values of 72 bytes or more with `REP MOVSQ` (the
list holds `REP MOVSB`, `REP MOVSD` and `REP MOVSW`), and `bdver2` (AMD's processors with XOP,
`bdver1` to `bdver4`) takes XOP's compares and shifts by vectors (`VPCOMGTB`, `VPCOMNEQB`, `VPSHLB`,
`VPSHLW`, `VPSHLQ`) in the AVX2 elimination and the portable products, and SSE4a's `INSERTQ`,
instructions of AMD alone. What this section claims of the audited builds does not extend to these
two processors. TBM's `BLSFILL`, which `bdver2`'s builds made of the mask of the AVX2 pivot, gives
way to a barrier where the target has TBM (`gf16::opaque_tbm`). Those of 0.2.4 did not, its default
build among them, with 215 instructions off the list in 38 functions: LLVM had turned `gf16::add` in
the AVX2 products (`avx2::m_and_vpv_in`, `avx2::p3_upper_in`) into `VXORPS` on secret m-vectors,
`gf16::element` in the right-hand side of signing into `ANDPD`, the multiples by $`x`$ of the
columns of $`O`$ into `SHUFPS`, and the portable products and linear system into `ANDPD`, `XORPD`,
`SHUFPD` and `MOVLHPS`. Built for newer processors it had 198 to 851 a build, gathers and scatters
(`VPGATHERDQ`, `VPSCATTERDQ` and the like), `VPERMT2B`, floating-point logic and shuffles (`VXORPS`,
`VANDPS`, `VXORPD`, `VBLENDVPD`, `VMOVLHPS`, `VUNPCKHPD`), `BLSI` and `BZHI`, and for i686 1,846
(`ANDPD`, `XORPD`, `UNPCKLPD`, `SHUFPS` and others). An empty `asm!` on x86 (`gf16::opaque`) now
holds such values in general registers where that happened, and where a shift and a mask of a
secret, or a chain of loads, logic and stores on secrets, has the shape that became such an
instruction elsewhere, so that those loops stay scalar on listed instructions. On i686, where a
64-bit operation takes two instructions and LLVM had packed the words into SSE2 registers past those
barriers, the multiples by the powers of $`x`$, the masked sums of the products and the sums of
m-vectors work on the 32-bit halves of each limb, each half in a general register before and after
each operation, where SSE2 is off (`gf16::halves`). With SSE2, which every x86-64 processor has and
the target `i686-unknown-linux-gnu` enables, those operations are assembly of listed instructions
(`gf16::sse2`: `MOVDQU`, `MOVDQA`, `MOVQ`, `PSHUFD`, `PUNPCKLQDQ`, `PUNPCKLBW`, `PUNPCKHBW`,
`PACKUSWB`, `PAND`, `POR`, `PXOR`, `PSLLQ`, `PSRLQ`, `PSLLW`, `PSRLW`), so that the portable
products of processors without AVX2 and of i686 run two limbs to a register: the products of one
m-vector by the scalars of a row or a column of a matrix (`gf16::madd_columns`) are one loop, the
m-vector's multiples by $`x`$, $`x^2`$ and $`x^3`$ prepared in registers once, as `(p_0, p_1)` and
`(p_2, p_3)` pairs of limbs crossed so that the masks of two bits as they lie in memory, and the
same with their halves swapped, multiply them with one `PAND` each. An entry of `P1` and its
transpose share the prepared multiples (on i686, with too few general registers for both targets'
pointers, the second target's accumulator and masks are read from memory between the two loops). The
echelon form packs and unpacks its rows sixteen elements a register (`PACKUSWB`, `PUNPCKLBW`), sums
the candidate rows into the pivot row two limbs a register, and keeps its masks and comparisons in
registers behind `gf16::opaque`, and the back substitution works on columns, sixteen rows a
register. In the AVX2 functions the sums of m-vectors are assembly in the VEX encoding (32 bytes at
a time for the upper triangle of `P3`, as the products write its entries), and the sums of shifted
m-vectors of the linear system (`m_compute_A_acc`) are assembly too, where a build with fat LTO had
made `VUNPCKLPD` and `VXORPS` of their intrinsics. The GFNI backend writes two loops of moves and
XORs in assembly for the same reason, and the AVX2 sum of $`y - A r`$ folds its lanes in general
registers. On AArch64, where DIT covers neither `FMOV` between general and vector registers nor
`UDIV`, the multiples by the powers of $`x`$, the masked sums and the sums of m-vectors that the
NEON backend leaves to the portable code (the right-hand side of signing, the columns of $`O`$ and
$`O x`$) are assembly of instructions that DIT covers (`gf16::a64`: `LDR`, `LDUR`, `LD1R`, `STR`,
`STUR` of vector registers, `AND`, `EOR`, `SHL`, `USHR`), and `gf16::opaque` holds values in general
registers there too (the shifted sums of the linear system): LLVM had vectorized that code with
`FMOV` on secrets, in 0.2.4 too. The script's `--aarch64` mode reads the assembly of the same
program for `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, every codegen unit of the
release profile and the one module of a build with fat LTO, each with the default features and with
`constant-time`, and fails on any instruction of a function that may hold secrets that the Arm
Architecture Reference Manual does not call a data-independent-time instruction (DDI 0487 M.d), but
for control flow on public conditions, instructions without a data operand, `MRS` and `MSR` of
`PSTATE.DIT`, and `FMOV` of loop counts, of the public rank test and of the parameter set's `k`,
`UDIV` of lengths and, with LTO, the formatter's calls in `Debug` output, each kind in the functions
of this crate named for it and pinned by count, and on any operand of SVE or SME: all eight builds
pass (rustc 1.100.1, 2026-12-16). The crate allocates its zeroed buffers of m-vectors with
`alloc_zeroed` (`matrix::zeroed`) rather than `vec![e; n]`, whose `alloc::vec::from_elem` tests the
element for zero with `FMOV (general)` on AArch64 and with `VORPS` where the target has AVX but not
AVX2, in code that a pin could not tell from a secret's. AES's key schedule on AArch64
(`prng::armv8::expand_key`), whose `SubWord` moves each word of the public seed's schedule from a
vector register with `FMOV`, is not inlined: with fat LTO it had been inlined into key generation.
What the script shows is that these builds, made with this compiler and these versions of the
dependencies, keep to the lists and the exceptions: the barriers and the assembly stop what LLVM
did, and another version may choose otherwise, which a run of the script then shows. It does not
read other versions of rustc or of the dependencies (a crate that depends on this one resolves its
own), nor calls into the C library, whose `memcpy` and `memset` copy and clear secrets with the
instructions glibc picks for the processor (the secret $`x`$ of a signature, for one, which
`signature_vectors_in` copies with `copy_from_slice`), nor other builds: other sets of features
(`no_std` builds that compile in GFNI or AVX2 with `-C target-feature`, `signature`, `ctgrind`,
`zeroize` off), the configurations `quadric_mayo_backend`, other profiles (thin LTO, fat LTO on
other targets and CPUs, other numbers of codegen units, other optimization levels), other target
CPUs (`x86-64-v2` among them) or targets, the generic and `#[inline]` functions as another crate
compiles them with its own types (`keygen` and `sign` with its generator), settings and inlining,
and any operation on secrets that its program does not run. Another build needs its own entry in the
script, with the functions it must read and its sites of `DIV` and `BZHI` (the script's README). The
audit covers the versions of the dependencies in `Cargo.lock`. `MOVABS` is objdump's name for `MOV`
with a 64-bit immediate, `rep movs DWORD PTR` for `REP MOVSD`, and `CMOVA`, `CMOVAE`, `CMOVE`,
`CMOVNE` and the `SET` forms of the same conditions are listed as `CMOVNBE`, `CMOVNB`, `CMOVZ`,
`CMOVNZ` and their `SET` forms. Intel describes that timing for its processors from Ice Lake and
Gracemont on with its DOIT mode enabled (`IA32_UARCH_MISC_CTL[DOITM]`, MSR 1B01H), which privileged
software sets and which no feature of this crate asks for, and lets software assume it on earlier
processors without the mode (its guidance, ID 768873). By path: the GFNI backend needs AVX-512 and
GFNI, which Intel's processors have from Ice Lake on, so on Intel it runs only where the mode
applies. The AVX2 backend and the SSE2 code also run on earlier processors, Skylake-SP, Cascade Lake
and Cooper Lake among them, which have AVX-512 but not GFNI, and there Intel lets software assume
the timing. The list says nothing of AMD's processors, the EPYC 9B14 of the measurements below among
them. Valgrind cannot check this backend: it stops on GFNI and AVX-512 instructions and its
processor reports neither, so under it the crate runs, and `tests/ctgrind.rs` checks, the AVX2
backend. With AVX2 the sums of shifted m-vectors that make the linear system of signing (MAYO-C's
`m_compute_A_acc`) also move four words at a time, with shifts by public amounts, unpacks and XORs,
as the portable code does on single words. The AVX2 echelon form takes its masks as MAYO-C's does:
whether each row of a column's window is the current row or below it from compares of the public row
numbers with the secret count of pivots in vector registers, the rows to sum into the pivot row from
words of bits (the candidates, and those whose element is not zero) and the lowest set bit of their
intersection, the pivot from the summed row in a register, and its inverse from `PSHUFB` on a table
of the inverses. The AVX2 back substitution tests each element with side-channel-toolkit's
`ct::Mask`, whose comparison is inline assembly. So neither needs the barriers below. Elsewhere
(other targets, and x86-64 without AVX2), and for the products that the vector backends do not take,
the product of a vector (an m-vector, a row of the linear system of signing, a column of $`O`$) by a
scalar $`c`$ adds the vector's multiples by $`x`$, $`x^2`$ and $`x^3`$, computed once per vector by
shifts and XORs, selected by masks of the four bits of $`c`$. Scalar products select with masks, and
the echelon form and the back substitution of signing select their rows and columns with masks. The
masks pass through an optimization barrier (`core::hint::black_box`), so that the compiler, knowing
a mask to be 0 or all ones, cannot turn a select into a branch. The masks of the echelon form need
it twice: with the barrier only before the shift that spreads the sign bit, LLVM still made
conditional selects on the pivot count for AArch64 (rustc 1.100.1, seen in the assembly of the
portable echelon form). With both, the release builds for AArch64 and x86-64 have no conditional
select or move on a secret in key generation, expansion and signing, but for the result of the
comparison of secret keys (checked on 2026-12-01, again after the change to the masked products and
after the NEON backend: the conditional selects left on AArch64 test lengths, indices and the
overlap of buffers in vectorized loops, none a value from a vector register). The source multiplies
and divides no secret as an integer, and neither does the code that LLVM makes of it for 32-bit Arm
and RISC-V, as read in the assembly of the library for `thumbv7m-none-eabi`,
`thumbv7em-none-eabihf`, `thumbv6m-none-eabi` and `riscv64gc-unknown-linux-musl` (rustc 1.100.1, the
release profile, every codegen unit, with the default features and with `constant-time`,
2026-12-16), and for the divisions in its optimized LLVM IR too. These processors' manuals give the
times. On the Cortex-M3 `MUL` takes one cycle, `MLA` and `MLS` two, `UMULL` 3 to 5, ending early by
the size of its operands, and `UDIV` 2 to 12 (Cortex-M3 Technical Reference Manual, 100165_0201,
Table 3-1). On the Cortex-M4 every multiply takes one cycle and `UDIV` 2 to 12, by its operands
(100166_0001, Table 3-1). ARMv6-M has neither a 64-bit multiply nor a divide instruction, and the
Cortex-M0's `MULS` takes 1 or 32 cycles by the multiplier that the chip implements, whatever its
operands (DDI 0432C, 1.4.1 and Table 3-1). RISC-V's Zkt holds `mul`, `mulh`, `mulhsu`, `mulhu` and
`mulw` among the instructions whose latency must not depend on their data and leaves out division
and remainder (scalar cryptography v1.0.1, 31.1.5.5). On `thumbv7m` the 217 `UMULL` (218 without
`constant-time`) divide lengths, counts and differences of pointers by constants, as multiplications
by their reciprocals, or check the sizes of allocations, and the 30 `UDIV` divide lengths, chunk
sizes and row indices, as on `thumbv7em` (the same code). On `thumbv6m` LLVM had made the masks of
`y − A r` (the bits of $`r`$ shifted by eight, minus themselves) a multiplication by 255, a call of
`__aeabi_lmul` on the secret bits (compiler-builtins' straight-line products of 16-bit halves), and
`gf16::opaque_other`, an empty `asm!` on 32-bit Arm and RISC-V, now hides the shifted value from it:
the calls left multiply sizes. Its divisions are the 244 calls of `__aeabi_uidiv` and
`__aeabi_uidivmod` (245 without `constant-time`), compiler-builtins' binary long division, whose
time depends on the operands, and none takes a secret: every operand of the 305 divisions in the IR
(306) comes from a constant, the length of a slice, a field of the parameter set, a length or a
capacity, a difference of pointers, the count of a loop or the position of the sponge's cursor, none
from an element of a buffer. On `riscv64gc` each multiply in a function on secrets computes an index
or a size, the multiplies by constants of the shape $`2^k + 1`$ are those of the `aes` crate's
bitsliced AES of the public seeds, and the 34 `divu` and `remu` take operands of the same kinds as
32-bit Arm's (252 divisions in the IR). The conditional branches and conditional execution (`IT`
blocks) of the functions on secrets on these targets test loop counts, bounds, the dimensions, the
declassified rank test and, on 32-bit Arm, the public amounts of 64-bit shifts (read by source line,
and in full in the solver and the products of signing), and no table is indexed by a secret. A unit
test checks that every barrier gives back what it takes and that the masks' form is the product it
stands for, also under QEMU on these targets (What is tested). CI's job `sites` holds the programs
of the job `qemu` to this reading on every push (What is tested): a source line with a new branch,
division, long multiplication, indexed access or call of the runtime's arithmetic fails it until it
is read. The reference's products multiply the bit planes of each limb by the integers $`c`$,
$`cx`$, $`cx^2`$ and $`cx^3`$ and rely on multiplication taking a time independent of its operands.
SHAKE256, which takes the secret seed, runs on the `shake` crate (with the SHA-3 instructions of
AArch64 where the processor has them), and on x86 (x86-64 and i686) on a Keccak-f\[1600\] of this
crate (`src/keccak.rs`), its rounds on lanes in registers, with `ANDN` and `RORX` where the
processor has BMI1 and BMI2: no table and no branch on the data in either.

The pivot of a column is sought in the 32 rows past the highest row that a full-rank matrix allows
for it, and the leading one of row `r` in the columns $`r, \dots, r + \lfloor 32/(m - r) \rfloor`$.
Both bounds come from the reference and hold except with a probability of about $`16^{-32}`$ by its
account. They are kept, so that every output stays the reference's.

With the feature `constant-time`, key generation, the expansion of a secret key, signing and the
comparison of secret keys run with Arm's DIT set where the processor has it (side-channel-toolkit's
`dit`). Secret keys compare without an early exit in every build (`subtle`): up to 0.2.6 only with
`constant-time`, the default build comparing their bytes with `==`. Signing tries another counter
exactly when a linear system has rank below `m`, which reveals the number of attempts, as in the
reference. Verification takes only public inputs, the message, the signature and the public key, and
like the reference it indexes memory with the elements of the signature: it sums the entries of the
public key into sixteen bins that they choose. Unlike the public map of quadric-uov, it is therefore
not for signatures that their holder keeps secret. Memcheck checks the build that it runs, on the
inputs that it runs: it does not see instructions whose time depends on their operands, or the
microarchitecture.

The secrets are wiped on drop (side-channel-toolkit's `wipe`): the seed, `O` with the bytes it was
decoded from, and `L` of the keys, the matrices of the elements of `O` that an expanded key keeps
where the GFNI backend signs, and the temporaries of key generation, expansion and signing,
among them `P1 O + P2`, the vinegar vectors and their factors, the matrices `M_i`, the linear
systems and their solutions, and the sponges that hold the secret seed. `P1` and `P2` are not wiped:
the public key determines them. Key generation, the expansion of a secret key and signing then
overwrite 8 KiB of stack below their frames, which held copies of secrets that no type owns. In this
version they used at most 5,672 bytes of it with AVX2 (an AMD EPYC Milan), 5,496 with GFNI and
AVX-512 (an AMD EPYC 9B14), 5,320 with the SSE2 code of processors without AVX2, 5,120 on AArch64
Linux (a Neoverse V2) and 4,416 on AArch64 macOS (an Apple M4), each for signing with a compact key,
and 4,084 on i686, for key generation of MAYO_5 (rustc 1.100.1, 2026-12-16, measured in a new thread
by filling the stack below the caller with a pattern, on macOS in one run, where the depth changes
from run to run, by up to 520 bytes, less after a first call in the same thread: 0.2.5 reached
4,384 in eight runs). Wiping is best effort: the compiler may copy a secret where no wiped object
reaches.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time AVX2, AVX-512, GFNI, AES-NI, VAES, BMI1 and
  BMI2 on x86-64,
  the AES instructions on AArch64, and DIT (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for
  example with `-C target-feature=+avx2,+aes`. CI builds it for `aarch64-unknown-none` (NEON),
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: the measures that cost time, Arm's DIT around the computations on secrets and
  the comparison of secret keys. Without it no guard sets DIT. The branch-free arithmetic, the
  masked echelon form and back substitution, the barriers and the comparison of secret keys
  without an early exit stay in every build. Enable it wherever an attacker can time the signer.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret keys and of the
  temporaries, the overwriting of the stack after key generation, expansion and signing, and the
  sponges (`shake/zeroize`, and on x86-64 the crate's own). Explicit calls (`Zeroize::zeroize`)
  and the encodings of secret keys that the API returns (`SecretBytes`) wipe either way, so that
  no type depends on the feature.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.
* `signature`: the traits of the `signature` crate 3.0, re-exported as `quadric_mayo::signature`.
  `Verifier` for both forms of the public key. `RandomizedSigner` for both forms of the secret key
  and for `KeyPair`, with the inherent `sign`'s one request to the generator, so the same
  generator gives the same signature. `Signer` for the same three: deterministic signing with the
  randomizer `R` all zeros, which the specification allows (Algorithm 7, line 9). Randomized
  signing protects better against fault attacks. `Keypair` for `KeyPair`. `SignatureEncoding` for
  `Signature`, whose decoding from bytes alone takes the parameter set of that signature length,
  each set having its own. The inherent `sign`, `verify` and `to_bytes` keep their names, so the
  trait methods of those names are called through the trait (`Signer::sign(&key, msg)`).

`Backend::selected()` tells which code multiplies on the running processor: `Neon`, `Avx2`, `Gfni`
or `Portable`. `RUSTFLAGS='--cfg quadric_mayo_backend="avx2"'` keeps the AVX2 code (the products,
and AES-128-CTR on 256-bit registers) on processors with GFNI and AVX-512, for comparisons and for
tests of that path. `RUSTFLAGS='--cfg quadric_mayo_backend="sse2"'` runs on any x86-64 processor
the code of those without AVX2: the portable products on SSE2 and AES-128-CTR on AES-NI
(`Backend::Portable`). To force the portable products, and the `aes` crate in place of the AES
instructions, build with `RUSTFLAGS='--cfg quadric_mayo_backend="portable"'`. It is a configuration
of the final build, as the `aes` crate's `--cfg aes_backend="soft"`, not a feature, so that no
dependency can slow down every user of the crate. The outputs are the same, and CI runs the known
answers and the constant-time check with it.

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## Performance

Apple M4 (macOS 27.2.1, rustc 1.100.1), measured on 2026-12-10. Rust: the median of criterion's
point estimates over three runs per build (`cargo bench -p quadric-mayo --bench mayo` with
criterion's `--warm-up-time 2 --measurement-time 4`, and `--features constant-time` for the second
column). C: the medians of 200 calls of each function of the package's `ref` and `neon` builds, as
its CMake files configure them with Apple clang 21.0.0 (`-O3 -mcpu=apple-m1`, AES with the ARMv8
instructions in both), and their median over three runs
(`sh tools/bench/bench_ref.sh <MAYO> <scratch>`). Three runs of each, alternated (this crate, with
`constant-time`, C, C, with `constant-time`, this crate, this crate, with `constant-time`, C, all
from one directory), load average 1.7 to 4.3, in two passes (a pass in between, under other load, is
left out): for each cell the tables take the pass whose three runs agree better, within 4.4 % in all
112 cells.

| MAYO_1 | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 24.2 µs | 24.7 µs | 237.7 µs | 30.1 µs |
| expansion of the secret key | 33.1 µs | 33.3 µs | 377.1 µs | 37.1 µs |
| expansion of the public key | 7.7 µs | 7.8 µs | 14.8 µs | 14.8 µs |
| signing (compact key) | 71.0 µs | 72.0 µs | 714.2 µs | 90.8 µs |
| signing (expanded key) | 46.9 µs | 48.1 µs | 418.4 µs | 57.2 µs |
| verification (expanded key) | 17.0 µs | 17.0 µs | 137.0 µs | 36.3 µs |
| verification (compact key) | 24.9 µs | 24.8 µs | 150.9 µs | 50.9 µs |

| the NIST API | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| MAYO_1 key generation | 24.2 µs | 24.7 µs | 237.7 µs | 30.1 µs |
| MAYO_1 signing | 71.0 µs | 72.0 µs | 714.2 µs | 90.8 µs |
| MAYO_1 verification | 24.9 µs | 24.8 µs | 150.9 µs | 50.9 µs |
| MAYO_2 key generation | 21.4 µs | 21.5 µs | 279.9 µs | 27.3 µs |
| MAYO_2 signing | 35.5 µs | 36.4 µs | 291.8 µs | 52.8 µs |
| MAYO_2 verification | 13.1 µs | 13.1 µs | 79.0 µs | 30.4 µs |
| MAYO_3 key generation | 60.8 µs | 59.8 µs | 788.2 µs | 81.0 µs |
| MAYO_3 signing | 151.0 µs | 153.9 µs | 1,929.8 µs | 213.5 µs |
| MAYO_3 verification | 68.0 µs | 68.2 µs | 373.8 µs | 122.4 µs |
| MAYO_5 key generation | 141.1 µs | 143.5 µs | 1,931.3 µs | 192.8 µs |
| MAYO_5 signing | 308.8 µs | 309.5 µs | 4,428.5 µs | 433.1 µs |
| MAYO_5 verification | 144.6 µs | 144.7 µs | 504.0 µs | 248.5 µs |

The feature `constant-time` costs signing up to 4.2 % (MAYO_2 with an expanded key), key generation
and the expansion of the secret key up to 2.0 %, while the operations that it leaves alone,
verification and the expansion of the public key, differ by up to 1.2 % between the two builds. Key
generation, the expansion of the secret key and signing take 7.2 to 16.3 times less time than in the
C reference, which uses the same algorithms with run-time parameters and multiplies bit planes by
integers, and 11 to 33 % less time than in the NEON build, whose products also look up tables in
vector registers. Verification takes 3.5 to 9.6 times less time than in the C reference and 1.72 to
2.73 times less than in the NEON build: since 0.1.5 the products add two table lookups with one
`EOR3`, and those of MAYO_1, MAYO_3 and MAYO_5 take the last limbs of two rows together. The
expansion of the public key, which multiplies nothing, takes 1.91 to 4.02 times less time than in
the C reference and 35 to 48 % less time than in the NEON build. Against 0.2.2, whose builds for
this target had `EOR3` too, the operations take 0.97 to 1.02 times the time (two runs of each
version, alternated, in the same two passes).

The version after 0.2.4 against 0.2.4 from crates.io on the same M4 (2026-12-13, rustc 1.100.1, one
timing program built against each, the medians of 200 calls of each operation, four rounds in the
orders (0.2.4, new), (new, 0.2.4), (new, 0.2.4) and (0.2.4, new), under `caffeinate`, load average
3.6 to 4.7, the same dependency versions): 0.986 to 1.024 times the time with the default features
(the median of the 28 cells 1.003) and 0.986 to 1.018 with `constant-time` (median 1.005). Signing
takes up to 2.4 % more (MAYO_2 with an expanded key, 1.7 % for MAYO_3), the cost of keeping secrets
out of `FMOV` between vector and general registers (above). In the same runs the C package's NEON
build took 1.18 to 2.84 times this crate's time (default features), and its reference build 1.88 to
16.7 times (1.88 for the expansion of a public key, which multiplies nothing).

On x86-64 the crate was measured on an AMD EPYC (Zen 3, with VAES, without AVX-512) virtual machine
shared with other users, under a load average of 142 to 149, so the times are slower than on an idle
machine and only their ratios carry over (2026-12-11, quadric-mayo 0.2.4, rustc 1.100.0, gcc 13.3,
the mean of criterion's point estimates of two alternated runs, the second in the reverse order, of
the crate's own benchmark, `--warm-up-time 2 --measurement-time 4`). glibc's thresholds for `mmap`
and for trimming the heap were raised (`MALLOC_MMAP_THRESHOLD_=16777216`,
`MALLOC_TRIM_THRESHOLD_=67108864`): with glibc's defaults the large buffers of key generation and of
the expansions may go back to the system between calls, depending on the layout of the heap, and the
page faults that bring them back cost time. Up to 0.2.6, in the crate's benchmark with the defaults
(2026-12-10), key generation of MAYO_1, the first function that it runs, took 1.81 times as long as
with the thresholds raised, while the other cells measured so (key generation, both expansions, and
signing and verification with compact keys, of MAYO_1, MAYO_3 and MAYO_5) stayed within 2.4 %. Loops
of one operation, and of a service's round (a key pair, a signature with the compact key and its
verification with the compact key), took the same time under both settings. Since 0.2.7 key
generation of MAYO_1 and MAYO_2 reads `P1` and `P2` a piece at a time and an expanded secret key
held `P1 ‖ L` in one buffer where `P1` is in whole limbs (CHANGELOG): with the defaults every cell
of the benchmark takes 0.976 to 1.008 times its time with the thresholds raised (three runs of each
setting, alternated, 2026-12-16, where 0.2.6's key generation of MAYO_1 took 1.82 times), and from
the tenth call of a fresh process on, key generation of MAYO_1 and MAYO_2 takes 0.998 and 1.008
times its time with them, without a page fault (0.2.6: 1.87 and 1.52, 8 and 1 page faults a call).
The first calls of a fresh process pay for the heap that they find: with glibc's defaults a page of
the heap that no call has written yet faults in when it is first written, about 2 µs on the EPYC.
Since 0.3.1 an expanded key holds `P1` and `L`, or `P1` and `P2`, in two buffers, each of MAYO_1's
under glibc's threshold of `mmap`. After a key generation in the process (a flag that key generation
sets), and until a key of that size has been dropped, its expansion, or its decoding, takes them
from above a block as large as the heap that the signing or verification after it takes on this
processor (GFNI's own buffers with GFNI), which then finds the space that the key generation freed,
as with 0.2.7, whose expansion mapped its one buffer afresh. glibc's thresholds rise when such a key
is dropped, so that the next expansion finds its pages (CHANGELOG). 0.3.0 took that space for the
expanded key instead, after it raised glibc's thresholds by a block of the buffer's size taken and
given back, and the signing after it took fresh pages. In ratios to 0.2.7's time paired by round
(each version once a round in a fresh process, 40 rounds on core 66 of the EPYC and 80 on CPU 3 of
an AMD EPYC 9B14 with GFNI, 2026-12-19, where a second build of this version's code took 0.971 to
1.051 and 0.964 to 1.022 times its time), after a key generation MAYO_1's first signing with an
expanded key takes 1.02 on both (0.3.0: 1.23 and 1.27), its first verification with an expanded
public key 0.94 and 1.02 (1.43 and 1.59), a key generation, an expansion and a signing in one
process 1.00 and 1.01 (1.05 and 1.08), and every first call and such sequence of the four parameter
sets 0.93 to 1.04 on the EPYC and 0.95 to 1.05 with GFNI (0.71 to 1.43 and 0.73 to 1.59), the
highest there MAYO_1's decoding and signing and MAYO_2's first expansions, whose time on the 9B14
moves with where the buffers begin in their pages (CHANGELOG). Second calls take 0.14 to 1.09 and
0.15 to 1.02, among them the second expansions of a decoded secret and public key 0.44 and 0.14 on
the EPYC (0.43 and 0.13), MAYO_2's second decoding 0.41 (1.00) and the second verification with an
expanded public key 1.09 (1.00). Key generation allocates the public key's bytes before its
matrices, so that the space that they leave stays in one piece for the calls after it: allocated
after them, behind the products, which free `W` when they return, those bytes split it, and with the
thresholds raised the first expansion of MAYO_3 and MAYO_5 after a key generation grew the heap by
368 and 692 KiB, with 77 and 173 page faults (0.2.6: 16 and 29), in a log of the allocations on the
AVX2 path. The columns: this crate with AVX2 and VAES, the same with the detection of AVX2 switched
off (the portable products, with AES-NI), which processors without AVX2 run, the `oqs` crate 0.11.0
(liboqs 0.13.0, MAYO-C of round 2 with AVX2 and AES through OpenSSL, measured on 2026-12-09 with the
same method but under another load, so that the ratios to it are rougher than those within one run),
and the round-3 package's `avx2` build with its CMake defaults (`-march=native`, so VAES there too),
the medians of 200 calls of each function (`BUILD=avx2 sh tools/bench/bench_ref.sh <MAYO>
<scratch>`). Round 2 has other parameters for MAYO_1 and MAYO_2.

| x86-64, the NIST API | this crate | with AVX2 off | oqs (round 2) | MAYO-C AVX2 (round 3) |
|---|---|---|---|---|
| MAYO_1 key generation | 32.9 µs | 155.1 µs | 74.1 µs | 36.9 µs |
| MAYO_1 signing | 109.0 µs | 514.0 µs | 218.8 µs | 109.2 µs |
| MAYO_1 verification | 42.3 µs | 173.7 µs | 82.3 µs | 47.6 µs |
| MAYO_2 key generation | 28.3 µs | 152.4 µs | 39.0 µs | 28.6 µs |
| MAYO_2 signing | 52.1 µs | 210.8 µs | 106.9 µs | 56.5 µs |
| MAYO_2 verification | 17.4 µs | 73.7 µs | 21.9 µs | 18.1 µs |
| MAYO_3 key generation | 76.0 µs | 445.5 µs | 164.3 µs | 92.1 µs |
| MAYO_3 signing | 208.8 µs | 1,140.0 µs | 409.5 µs | 242.8 µs |
| MAYO_3 verification | 90.8 µs | 400.4 µs | 178.2 µs | 104.3 µs |
| MAYO_5 key generation | 194.6 µs | 1,040.3 µs | 367.0 µs | 242.6 µs |
| MAYO_5 signing | 478.3 µs | 2,442.6 µs | 1,013.0 µs | 577.7 µs |
| MAYO_5 verification | 211.8 µs | 804.7 µs | 397.9 µs | 244.2 µs |

With AVX2 these operations take 3.80 to 5.86 times less time than with AVX2 off. Against oqs, key
generation takes 1.38 to 2.25 times less time, signing 1.96 to 2.12 times less and verification 1.26
to 1.96 times less. Against the package's AVX2 build of round 3 this crate takes 0.80 to 0.99 times
its time for key generation, 0.83 to 1.00 for signing and 0.87 to 0.96 for verification, 0.86 to
1.02 for the expansion of a secret key, 0.96 to 1.00 for that of a public key, and with expanded
keys 0.89 to 1.04 to sign and 0.84 to 0.95 to verify. Against 0.2.3, measured in the same runs,
signing takes 0.83 to 0.92 times the time with a compact key and 0.79 to 0.90 with an expanded one,
key generation 0.89 to 0.97, verification 0.82 to 1.00 and the expansions 0.89 to 0.98.

The package's bench reports the median of single calls, criterion an estimate of the mean. The two
differ most for the signing of MAYO_1, whose linear systems are square (`k·o = m = 80`): about 6.6 %
of its attempts fail and start again (for uniformly random matrices over GF(16)), and the median
leaves those calls out while the mean counts them. Timed call by call as `bench_ref.c` times them,
the median of 200 calls after 200 ms of warm-up, in two rounds alternated with the package's bench
(2026-12-11, load average 143), this crate's MAYO_1 signing took 0.91 times the package's time with
a compact key and 0.96 with an expanded one, and it was ahead in all 28 cells.

MAYO_2's verification was also timed in one process that links the package's AVX2 library, on the
same key, message and signature, the two implementations alternated call by call (3,000 calls of
each after 200 ms of warm-up, three rounds, load average 143). The placement of the code and the
state of the heap are then the same for both, while across separate processes the package's median
for this cell moved between 8.4 and 12.0 µs on that day. This crate took 0.94 to 0.95 times the
package's median time with an expanded key and 0.95 to 0.96 with a compact one.

The table and the paragraphs above are 0.2.4's. This version against 0.2.4 from crates.io on the
same EPYC (2026-12-13, rustc 1.100.1, one timing program built against each, the medians of 200
calls of each operation, the same dependency versions, eight rounds alternated, each path on a core
of its own that `/proc/stat` showed among the least busy just before, the machine shared at a load
average of 135 to 186, so that the rounds of a cell spread by up to 1.21 times): with AVX2 0.95 to
1.08 times the time (the median of the 28 cells 1.00), with `constant-time` 0.93 to 1.03 (median
0.99). On x86 `constant-time` changes none of these operations, so that the two builds time the same
code: their ratios differ by up to 0.13 in a cell (MAYO_5's verification with an expanded key, 1.08
and 0.95), which is what this machine resolves. Counted by Cachegrind, the AVX2 code takes 0.997 to
1.016 times 0.2.4's instructions per call, signing 1.005 to 1.016 (in the code of signing that this
version keeps to Intel's list: the right-hand side, `O x` and the columns of `O`, the products and
the linear system, the echelon form and `y − A r`, by Callgrind) and the other operations 0.997 to
1.005. The code of processors without AVX2, run with `--cfg quadric_mayo_backend="sse2"`, against
0.2.4's portable code (`--cfg quadric_mayo_backend="portable"`, 0.2.4's only switch, which also
moves its AES-128-CTR to the `aes` crate): 0.21 to 1.03 (median 0.71), with `constant-time` 0.20 to
1.02 (median 0.68), key generation and the expansion of a secret key 0.62 to 0.72, signing 0.67 to
0.80 with a compact key and 0.80 to 0.96 with an expanded one, the expansion of a public key 0.20 to
0.26 (AES-128-CTR on AES-NI, where 0.2.4's portable code takes the `aes` crate), verification 0.51
to 0.68 with a compact key and 0.95 to 1.03 with an expanded one, whose instructions per call are
0.991 to 0.996 of 0.2.4's. On i686 0.59 to 1.03 (median 0.95), with `constant-time` 0.57 to 1.05
(median 0.97): key generation, the expansion of a secret key and signing 0.57 to 0.78 for MAYO_1,
MAYO_3 and MAYO_5 and 0.92 to 1.02 for MAYO_2, verification and the expansion of a public key 0.94
to 1.05 at 0.2.4's instructions per call. In the same runs the package's AVX2 build took 1.01 to
1.42 times this crate's time with AVX2.

0.3.0 against 0.2.7 and 0.2.6 on that machine (2026-12-18, rustc 1.100.1, the program that
alternates the versions call by call with the tree against itself as a fourth side, six rounds,
glibc's thresholds raised): with AVX2 0.978 to 1.007 times 0.2.7's time (0.989 to 1.004 with every
function aligned to 64 bytes), key generation 0.992 to 0.997 (the wipe of `O`, CHANGELOG), the tree
against itself 0.968 to 1.013. On i686 verification with an expanded key takes 0.875 to 0.953 times
0.2.7's time and 0.870 to 0.948 times 0.2.6's (with a compact key 0.929 to 0.970 and 0.935 to
0.968), where 0.2.7 took 1.059 times 0.2.6's for MAYO_3, and every other cell 0.985 to 1.012 times
0.2.7's. With SSE2 alone verification takes 0.902 to 0.991 times 0.2.7's time (the tree against
itself 0.974 to 1.004 there) and every other cell 0.985 to 1.011.

On x86-64 processors with GFNI and AVX-512 the crate was measured on a Google Cloud c3d-standard-8
instance (an AMD EPYC 9B14, Zen 4, four cores of two threads, nothing else running, every binary
pinned to one thread whose sibling stayed idle) on 2026-12-13 (quadric-mayo 0.2.5, rustc 1.100.1,
gcc 15.2), glibc's thresholds raised as above. The columns: this crate with the GFNI backend, the
default on such processors, and with the AVX2 code kept by `--cfg quadric_mayo_backend="avx2"` (the
mean of criterion's point estimates of two alternated runs, the second in the reverse order, of the
crate's benchmark, `--warm-up-time 2 --measurement-time 4`), and the round-3 package's `gfni` and
`avx2` builds with its CMake defaults for gcc (`-O3 -march=native -funroll-loops`, and
`-mgfni -mavx512f -mavx512bw -mavx512dq -mavx512vl` for `gfni`), the mean over the same two runs of
the medians of 200 calls of each function (`bench_ref.c`).

| x86-64 with GFNI, the NIST API | this crate, GFNI | this crate, AVX2 | MAYO-C GFNI | MAYO-C AVX2 |
|---|---|---|---|---|
| MAYO_1 key generation | 15.5 µs | 24.7 µs | 19.0 µs | 23.0 µs |
| MAYO_1 signing | 48.3 µs | 81.4 µs | 52.0 µs | 78.4 µs |
| MAYO_1 verification | 18.3 µs | 31.7 µs | 21.4 µs | 30.1 µs |
| MAYO_2 key generation | 13.9 µs | 21.7 µs | 14.7 µs | 19.3 µs |
| MAYO_2 signing | 28.3 µs | 38.8 µs | 29.4 µs | 36.2 µs |
| MAYO_2 verification | 10.5 µs | 13.2 µs | 11.3 µs | 12.6 µs |
| MAYO_3 key generation | 43.6 µs | 56.2 µs | 50.4 µs | 60.0 µs |
| MAYO_3 signing | 95.4 µs | 152.2 µs | 109.1 µs | 165.2 µs |
| MAYO_3 verification | 42.2 µs | 65.7 µs | 47.8 µs | 65.0 µs |
| MAYO_5 key generation | 84.5 µs | 146.9 µs | 119.8 µs | 157.3 µs |
| MAYO_5 signing | 192.1 µs | 347.0 µs | 261.9 µs | 437.2 µs |
| MAYO_5 verification | 87.7 µs | 156.5 µs | 109.2 µs | 159.7 µs |

With GFNI the operations that multiply take 0.43 to 0.79 times the time of the AVX2 code: key
generation 0.58 to 0.78, the expansion of a secret key 0.49 to 0.70, signing 0.55 to 0.73 with a
compact key and 0.54 to 0.70 with an expanded one, verification 0.56 to 0.79 with a compact key and
0.43 to 0.68 with an expanded one. The expansion of a public key, AES-128-CTR alone, takes 0.91 to
0.92 times its time: four blocks a 512-bit register, six registers in flight, the round keys in
registers and the counters kept and counted in registers as MAYO-C's GFNI build keeps them, where
the AVX2 code builds each counter block in general registers. Against the package's GFNI build this
crate takes 0.71 to 0.95 times its time for key generation, 0.74 to 0.96 for the expansion of a
secret key, 0.73 to 0.96 to sign with a compact key and 0.75 to 1.03 with an expanded one (1.03 for
MAYO_2, and 1.00 timed call by call), and 0.73 to 0.93 to verify. It expands a public key in 0.98
to 1.06 times the package's time, behind for MAYO_1 (1.04) and MAYO_2 (1.06). Timed call by call as
`bench_ref.c` times them (the median of 200 calls, the lower of two rounds alternated with the
package's builds), the ratios to the AVX2 code agree with these within 0.02, and those to the
package within 0.05, the most for the signing of MAYO_1 (0.89 against 0.93), whose retries
criterion's mean counts and the median leaves out.

These numbers were taken before the barriers that keep the code on secrets to Intel's list in the
builds that `tools/doit` audits (the side channels above). Against them the default build then took
0.98 to 1.02 times the time on this instance (criterion, mean 1.004, and per call, mean 1.003,
2026-12-13), and 0.99 to 1.02 on an AMD EPYC Milan with AVX2 (per call on a shared machine, mean
1.006), so the table stands within about 2 %. The barriers added after that, in the sums that fold
the rows of $`A`$ above $`m`$, in the AVX2 $`y - A r`$ and in the portable linear system, changed
the time of signing by at most 0.6 % (0.994 to 1.003 times with GFNI and 0.994 to 1.005 with the
AVX2 code, per call on this instance, 2026-12-13).

This version against 0.2.4 from crates.io, whose AVX2 code runs on such processors, on another
c3d-standard-8 of the same kind (2026-12-13, rustc 1.100.1, one timing program built against each,
the medians of 200 calls of each operation on one thread, six rounds alternated, the same
dependency versions): 0.43 to 0.92 times the time (the median of the 28 cells 0.63), 0.91 to 0.92
for the expansion of a public key, with the default features and with `constant-time` alike. In
the same runs this crate took 0.69 to 1.04 times the time of the package's GFNI build
(`bench_ref.c`, the median of two runs), above 1 for the expansion of a public key of MAYO_1 and
MAYO_2 (1.04, 1.03) and the signing of MAYO_2 with an expanded key (1.00).

0.2.6 against 0.2.5, 0.2.4 and the package's GFNI build on a c3d-standard-8 of the same kind
(2026-12-15, rustc 1.100.1, gcc 15.2) in one program that links all four: their calls take
turns on the same inputs (one key pair, sixteen messages and randomizers, MAYO-C's `randombytes`
returning them, so that its keys and signatures equal this crate's, which the program checks), and
the ratio of a cell is the median of its 300 paired calls' ratios, then the median over eight
rounds that move the heap. With GFNI it takes 0.969 to 1.017 times 0.2.5's time (the median of the
28 cells 0.993): 0.969 to 0.990 to sign with an expanded key, 0.978 to 0.994 to expand a public
key, and 1.000 to 1.017 to expand a secret one, which now keeps the matrices of `O` for signing.
Against the package's GFNI build it takes 0.70 to 0.98 of the time, but for the expansion of a
public key of MAYO_1 and MAYO_2 (1.011 and 1.016) and the signing of MAYO_2 with an expanded key
(1.006 with the default features, 1.001 with `constant-time`, 0.991 and 0.996 with every function
aligned to 64 bytes, and 0.985 in a process of its own). In those expansions the AES loops of both
take the same time by perf's samples, and the difference is the work around them, mostly the
allocation of the expanded key, which the package's API leaves to its caller. The AVX2 code there
(`--cfg quadric_mayo_backend="avx2"`) takes 0.983 to 1.009 times 0.2.4's time (median 0.999) and
0.977 to 1.001 times 0.2.5's, on a machine quiet enough to resolve the 1 to 3 % that the shared
AMD EPYC Milan could not. On that AMD EPYC Milan (AVX2 and 256-bit VAES, the same program, a load
average of about 120) this version takes 0.959 to 1.023 times 0.2.5's time (median 0.988), 0.959
to 0.968 for the expansion of a public key, whose counters stay in registers now, and on an Apple
M4 0.986 to 1.003 (median 0.996), signing with an expanded key 0.987 to 0.998 there.

0.3.0 against 0.2.7 and 0.2.6 on a c3d-standard-8 of the same kind (2026-12-18, rustc 1.100.1),
in the same program with the tree against itself as a fourth side, six rounds: with GFNI key
generation takes 0.983, 0.983, 0.967 and 0.993 times 0.2.7's time for MAYO_1, MAYO_2, MAYO_3 and
MAYO_5 and 1.000, 0.994, 0.981 and 0.983 times 0.2.6's, where 0.2.7 took 1.015 to 1.017 times
0.2.6's for MAYO_1 and MAYO_3 (its products inlined into the loops over the passes and pieces of
`W`, CHANGELOG), the same with every function aligned to 64 bytes and with `constant-time`, and
every cell 0.966 to 1.009 times 0.2.7's time, the tree against itself 0.986 to 1.008. The AVX2
code there takes 0.991 to 1.005 times 0.2.7's time.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the MAYO team (Apache-2.0), see [`NOTICE`](NOTICE).
