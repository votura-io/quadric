# quadric-uov

[![crates.io](https://img.shields.io/crates/v/quadric-uov.svg)](https://crates.io/crates/quadric-uov)
[![docs.rs](https://docs.rs/quadric-uov/badge.svg)](https://docs.rs/quadric-uov)
[![CI](https://github.com/votura-io/quadric/actions/workflows/ci.yml/badge.svg)](https://github.com/votura-io/quadric/actions/workflows/ci.yml)
![MSRV 1.95](https://img.shields.io/badge/rustc-1.95+-blue.svg)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)

The UOV (unbalanced oil and vinegar) signature scheme in the version of round 3 of NIST's call
for additional digital signature schemes (the UOV specification, version 3.0), in Rust, for its
four parameter sets: uov-Ip $`(n, m) = (119, 45)`$, uov-III $`(193, 72)`$ and uov-V
$`(259, 96)`$ over GF(256), and uov-Is $`(160, 64)`$ over GF(16), in the classic, pkc and pkc-skc
key formats. Signatures, keys and their encodings are byte for byte those of the reference
implementation of the round-3 package (`UOV-R3/Reference_Implementation`).

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.2, not audited.

```toml
[dependencies]
quadric-uov = "0.3"
```

## Usage

```rust
use quadric_uov::{Params, keygen, rand_core::UnwrapErr};
use rand::rngs::SysRng;

let mut rng = UnwrapErr(SysRng);                      // the OS generator, panics if it fails
let pair = keygen(&Params::IP, &mut rng);             // one 32-byte request for the seed
let sig = pair.secret.sign(b"message", &mut rng)?;    // one 16-byte request for the salt
let pk = pair.public.expand();                        // P1 ‖ P2 from the seed, then P3
assert!(pk.verify(b"message", &sig));
# Ok::<(), quadric_uov::Error>(())
```

Beyond the NIST API: `PublicKey::row` and `PublicKey::entry` give the coefficients of the public
map, `PublicKey::eval` evaluates it, `SecretKey::sign_with_salt` signs deterministically,
`CompressedSecretKey` signs from the 32-byte seed of the pkc-skc format with `S` left implicit, as
the package does, in far less time than expanding the key first, and every randomized function
takes the caller's generator, a `CryptoRng` of `rand_core` 0.10 (re-exported as
`quadric_uov::rand_core`), which `rand::rng()` of `rand` 0.10 is. The arithmetic of the two fields
is public too (`field` for GF(256), `field16` for GF(16)).

The API takes and gives one field element a byte for every set: over GF(16), for uov-Is, an element
is a byte below 16, in `PublicKey::row`, `entry` and `eval`, `target` and `Signature::s`, and
`Signature::new` refuses a byte above 15 (`Error::InvalidElement`). Only the encodings pack two
GF(16) elements a byte, the element of even index in the low nibble, as the reference.
`Params::q()` tells the field, and code that iterates over `Params::ALL` should look at it: since
0.2.2 the list holds uov-Is, second in the order of the specification.

With the feature `signature`, the keys implement the traits of the `signature` crate 3.0
(re-exported as `quadric_uov::signature`): `RandomizedSigner` for `SecretKey`, `CompressedSecretKey`
and `KeyPair`, with the inherent `sign`'s one request of 16 bytes, `Verifier` for `PublicKey` and
`CompressedPublicKey`, `Keypair` for `KeyPair` (its verifying key the compressed public key it
holds), and `SignatureEncoding` for `Signature`, which decodes from its length alone since every
set has a signature length of its own. There is no `Signer`: the specification draws the salt at
random and defines no deterministic signing.

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the twelve
  variants (four sets in three formats), 1,200 in all. Every vector checks the SHA-256 of the
  public key and of the secret key in the variant's format, the full signature, for pkc-skc also
  the signature from the seed (`CompressedSecretKey`), its decoding and its verification. The tests
  replay the NIST AES-256 CTR DRBG (`tests/support/mod.rs`). The vectors come from the reference
  code (`tools/kat/gen_kats.sh`, below).
* **The relations of key generation in dense form** (unit test): for a uov-Ip and a uov-Is key,
  $`P^{(3)}_e = \mathrm{Upper}(O^\top P^{(1)}_e O + O^\top P^{(2)}_e)`$ and
  $`S_e = (P^{(1)}_e + P^{(1)\top}_e)\, O + P^{(2)}_e`$ recomputed with dense matrices from the
  encodings, and $`P`$ vanishing on the oil space. The public map against its definition
  $`x^\top P_e x`$ entry by entry, in both fields.
* **Refusals** (`tests/negative.rs`, for uov-Ip and uov-Is): every byte of a signature flipped
  (under both forms of the public key), another message, salt or key, the zero vector, encodings of
  the wrong length, a byte above 15 in a vector over GF(16), a signature of another set, an
  inconsistent decoded secret key, and a secret key with $`S = 0`$, whose 256 systems are all
  singular (`Error::SigningFailed`).
* **The traits of the `signature` crate** (`tests/signature.rs`, with the feature `signature`): the
  signatures of the inherent API through `RandomizedSigner`, verification through `Verifier` with
  both forms of the public key, refusals, the encoding without a parameter set, a generator that
  fails, and generic code, for every set.
* **The expansion of `P1 ‖ P2`** (unit tests): the AES instructions (AArch64, AES-NI, VAES on
  256-bit and on 512-bit registers) against the `aes` crate and single encryptions of the counter
  blocks, for 24 keys, lengths around groups of eight blocks, pieces of any length and any starting
  offset, and the FIPS 197 block. The public
  map of the compressed key, whose rows verification expands one at a time, equals that of the
  expanded key at random points of every set.
* **Field arithmetic**: every product of GF(256) and of GF(16) against schoolbook multiplication,
  every inverse and square, the FIPS 197 products, the tables that the backends build in registers
  for every scalar of both fields, the matrices of `GF2P8AFFINEQB` for every scalar of GF(16)
  against the products of every byte by the instruction's definition, and the sums of products of
  every backend of the processor (NEON, AVX-512 with GFNI, AVX2, SSSE3, SSE2) equal to the
  schoolbook ones in both fields for every width up to 300 bytes, rows of entries and rows of longer
  rows, with tables and with scalars, several outputs over the same entries, and the row operations
  of the elimination for every scalar. The packing of GF(16) elements both ways, and every product
  above also on vectors of GF(16) packed two elements a byte. The packed row operations of the
  uov-Is elimination: the transposes of random 64 × 64 matrices against a scalar one, the products
  of rows by every element and by its inverse, the search masks for every position of the first
  nonzero element. The SSSE3 path also runs as x86-64 code under Rosetta 2 on Apple silicon, the
  AVX2 path on an AMD EPYC (Zen 3), and the AVX-512 path on an AMD EPYC 9B14 (Zen 4), also built
  without `std` for its features at compile time. Under AddressSanitizer
  (`RUSTFLAGS=-Zsanitizer=address cargo +nightly test -p quadric-uov --target aarch64-apple-darwin`)
  the vector paths stay inside their inputs.
* **The matrix operations** (unit test): `S` with and without `P3`, `P3`, both linear parts of
  signing and the vinegar part, the same bytes on every backend as on the portable one, for the four
  sets, and over GF(16) the packed results equal to the packed results one element a byte on every
  backend.
* **Linear systems** (unit test): the vector elimination against the reference's, for 1 to 96
  unknowns over GF(256), 1 to 64 over GF(16) one element a byte and 2 to 64 (even) on packed rows
  (the sets, one vector a row and more), on random systems, systems with zero pivots that rows below
  repair, sparse ones and singular ones: both refuse the same systems and agree on the solutions of
  the others.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing, signing from the seed, the public
  map at a secret point, the verification of a secret signature with both forms of the public key,
  the expansion of a secret seed and the comparison of secret keys, for the four parameter sets,
  under Valgrind's Memcheck with every secret marked undefined. CI runs it with the feature
  `constant-time` on x86-64 Linux (the AVX2 path, and with `--cfg quadric_uov_backend="ssse3"`,
  `"sse2"` and `"portable"` the other three), arm64 Linux (NEON, and the portable path) and 32-bit
  x86 Linux (the SSE2 path, and with `"portable"` the portable one), and Memcheck must report
  nothing. On processors with AVX-512 and GFNI the check runs the AVX2 path, since Valgrind 3.26
  runs neither (see Side channels). CI also runs the tests and the known answers on each of these
  paths, and builds the crate without `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and
  `x86_64-unknown-none`.
* **The instructions on secrets, x86** (`tools/doit/doit.py`): the audit of Side channels, of the
  builds for ten x86-64 target processors and three i686 ones, and of both default processors with
  one codegen unit and fat LTO, with and without `constant-time`, compiled and disassembled on any
  x86-64 Linux host. Its mode `--aarch64` checks AArch64 against Arm's data-independent-time
  instructions, compile only (Side channels). CI runs both on every push with rustc 1.100.1, pinned,
  and every week, without blocking, with the latest stable rustc and after `cargo update`. On every
  push it also runs the tests of the AVX-512 path and the known answers of uov-Ip and uov-Is on
  processors without AVX-512 under Intel's Software Development Emulator as a Sapphire Rapids
  (`sde64 -spr`), and every week all the known answers.
* **Targets other than x86 and AArch64, under QEMU** (`tools/qemu`): the unit tests, the refusals,
  the doctests and the first 20 vectors of each file of known answers on riscv64 and 32-bit Arm
  Linux (`riscv64gc-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`) in QEMU's user mode, and
  the first five vectors of each file on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on QEMU's MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one
  with a Cortex-M4), with and without `constant-time`, in CI: the forms of the products, the masks
  and the barriers that these targets take (Side channels), which run nowhere else. All 100 vectors
  of every file passed in user mode as well (2026-12-16).
* **The sites of these targets** (`tools/sites/sites.json`, the repository's `tools/sites`): CI's
  job `sites` builds the programs of the job `qemu` for `thumbv6m-none-eabi`, `thumbv7m-none-eabi`,
  `thumbv7em-none-eabihf` and `riscv64gc-unknown-linux-musl` again with line tables, with and
  without `constant-time`, on every push, and fails on a conditional branch, an `IT` block, a
  division, a long multiplication, a jump through a register, an indexed load or store or a call of
  the runtime's routines that divide, multiply, shift or compare at a line of the source that the
  records do not hold with the reason that it was read (590 lines by class, rustc 1.100.1). The
  probes of the kernels that take secrets (`src/probes.rs`, compiled only with
  `--cfg quadric_uov_probes`) must pass side-channel-toolkit's `ct-asmcheck` there, with and
  without `constant-time`, and three probes with a leak planted on purpose must fail it.
* **Backends** (unit test): `Backend::selected` against the dispatch of the products, with each
  `--cfg quadric_uov_backend`. A key pair clones and prints without its secrets.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/UOV-R3/Reference_Implementation <scratch dir>
```

The script copies the reference code into the scratch directory and builds there, with clang and
OpenSSL 3. For each variant it compiles `tools/kat/kat_digest.c`, which draws exactly the
randomness of the package's `PQCgenKAT_sign.c` but prints digests of the keys (the full `.rsp`
files of uov-III and uov-V would exceed a gigabyte). For the three uov-Ip variants and uov-Is in the
pkc-skc format it also runs `PQCgenKAT_sign` itself and checks that both agree on all 100 vectors
(`tools/kat/check_rsp.py`). `tools/kat/compact.py` then replaces each message by its SHA-256 and
keeps the signature of the signed message. `VARIANTS="Is Is_pkc Is_pkc_skc"` in the environment
limits the run to some variants. Generated with Apple clang 21.0.0 and OpenSSL 3 from Homebrew on
2026-11-24, the uov-Is variants on 2026-12-09.

## Side channels

With the feature `constant-time`, no branch and no memory address depends on a secret: the key, the
vinegar vectors, the linear systems of signing, or a signature that its holder keeps secret and
evaluates with the public map. The scalar field arithmetic is that of the reference, and the
Gaussian elimination that of the package's NEON build over GF(256): rows padded to whole vectors,
the pivot search under masks, and the multiples of the pivot row subtracted a vector at a time. Over
GF(16) it is that of the package's AVX2 build: the 64 × 64 matrix of uov-Is transposed from its
columns into rows of 64 elements packed in 32 bytes, held in registers, the masks of the pivot
search computed at once for a whole column and added by the products of the step before. Vector
products use table lookups in registers, not memory: NEON's `TBL` on AArch64, and on x86-64 AVX2's
`VPSHUFB` (32 bytes) or else SSSE3's `PSHUFB` (16 bytes), which the baseline target lacks and which
are therefore detected at run time (with the feature `std`, otherwise used where the target enables
them), or else, on x86-64 processors without SSSE3 and on 32-bit x86 targets with SSE2 (`i686`),
SSE2, which multiplies each byte bit by bit: the sign of the byte (`PCMPGTB` against zero) selects
(`PAND`) the multiple of the scalar by that bit's power of x, an exclusive or adds it, the next bit
comes to the top as the byte is added to itself (`PADDB`), and the multiples are doublings in
registers, sixteen bytes at a time, without lookups and without a test of a scalar bit, with or
without `constant-time`. Inputs that do not fill a vector are copied into a zeroed buffer first. The
elimination and the tables of the products build the table of each scalar in registers too, with
`PMUL` and `TBL` on AArch64 (as the package's NEON build) and with masks of the bits of each index
and `PSHUFB` on x86-64. With SSSE3 and AVX2 the products of key generation and of the expansion of a
secret key, which sum two or four outputs at once over the same entries, are `asm!` of the same
instructions (`PSHUFB`, `PAND`, `PSRLW`, `PXOR`, loads of the entry and of its tables from addresses
that depend on the entry's index alone, and their VEX forms), so that the compiler's allocation of
the sixteen vector registers no longer changes with the code around them (Performance). Over GF(16)
the keys of uov-Is keep their encodings, two elements a byte, and so do the vectors of key
generation, signing and the public map of the compressed key: a byte is looked up by its two nibbles
as over GF(256), in a table whose halves hold the products moved to either nibble, so that one byte
gives the products of both its elements. The table of a GF(16) scalar is the carry-less products
reduced modulo x⁴ + x + 1 by one more `TBL` on AArch64, and on x86-64 `EXP[(LOG c + LOG i) mod 15]`,
looked up by `PSHUFB`. The expanded public key keeps its rows one element a byte, as
`PublicKey::row` gives them, and its public map looks each byte up once. The portable path of other
targets (`i586`, 32-bit Arm, RISC-V, WebAssembly) multiplies without tables, eight bytes at a time
in a `u64`, and its elimination is the reference's. `RUSTFLAGS='--cfg
quadric_uov_backend="portable"'` forces that path, and the `aes` crate, on every target, `"sse2"`
keeps x86-64 from SSSE3 and above and gives the stream of the public seed to the `aes` crate as
well, `"ssse3"` keeps it from AVX2 and VAES, and `"avx2"` from AVX-512 and GFNI: a configuration of
the final build, for testing these paths on processors that have more. The `aes` crate still detects
AES-NI and VAES at run time, unless its own `--cfg aes_backend="soft"` is set too. The masks that
select the multiples of a vector pass through an optimization barrier (`core::hint::black_box`):
without it, LLVM turned the mask of the top bit of the scalar into a branch on x86-64, as its
assembly showed. Secret keys compare without an early exit (`subtle`).

On x86-64 processors with AVX-512 (F, BW and VL) and GFNI, detected at run time with the feature
`std`, the products over GF(256) and over GF(16) packed take the Galois-field instructions instead
of tables, and those over GF(16) one element a byte stay `VPSHUFB` lookups. Over GF(256), the field
of AES and of this crate, `VGF2P8MULB` multiplies by the scalar in every byte. Over GF(16) packed,
`VGF2P8AFFINEQB` applies the 8 × 8 bit matrix of the scalar, which multiplies both elements of a
byte at once, as the GFNI build of the MAYO package does. The matrix of a scalar is picked from the
sixteen in two registers by `VPERMT2Q`, whose index is the scalar, and the tables of key generation,
signing and the public map keep it, so that a product loads it from a fixed address. The elimination
inverts its pivot over GF(256) by `VGF2P8AFFINEINVQB`, and that of uov-Is multiplies its rows by
`VGF2P8AFFINEQB`. Vectors below 128 bytes take 256-bit registers and longer ones 512-bit registers.
The last register of a block of a vector that does not fill it is the one that ends the block,
overlapping the register before, and blocks shorter than a register (a short vector, or the last
block of a long one, such as the last 16 bytes of the rows of 1,936 bytes in key generation of
uov-Ip) are loaded and stored under masks of their lengths (`VMOVDQU8`), as are no rows of the
elimination, which steps through 32 and 16 bytes. Valgrind 3.26 stops at these instructions, and the
processor that it emulates reports neither AVX-512 nor GFNI, so on processors that have them the
constant-time check under Memcheck runs the AVX2 path.

The instructions that x86-64 and 32-bit x86 apply to secrets are checked instead, in thirty builds:
`tools/doit/doit.py` builds a program of every operation on secrets (`tools/doit/driver.rs`) for
x86-64 Linux with `-C target-cpu` set to `x86-64` (the default), `x86-64-v3`, `x86-64-v4`, `znver3`,
`znver4`, `sapphirerapids`, `core2`, `amdfam10`, `bdver2` and `sandybridge`, and for i686 Linux with
its own processor, `znver3` and `haswell`, and for both with their default processor, one codegen
unit and fat link-time optimization (`lto = "fat"`), as many applications build theirs, the crate
inlined into the program, each with the default features and with `constant-time`, with the
dependencies of `Cargo.lock`, in cargo's release profile pinned by `--config` whatever the
environment says (but a configuration file's `[profile.release.package.*]`, `build.rustc` and
`build.rustc-wrapper`, which it does not override), disassembles it, and follows from these
operations every call and jump and every code address that a function loads, which it may call (no
immediate, as the builds are position-independent, and on i686 also relative to the global offset
table, in whichever register a function holds its address, which the audit finds back along every
path to the addition of the table's offset to the program counter that the function read, as LLVM's
`call`, `pop` and `add` or GCC's thunk make it, with any instructions between them, and the
addresses in the slots of R_386_RELATIVE, which it reads from the binary, as objdump shows them no
addend, an address of code so named by a register that holds the table on some paths only being a
finding). It decodes the jump tables of LLVM's x86-64 form from the read-only data, whose cases are
then jumps within their function, and a call or a jump through a register or a stack slot goes where
the function's own instructions put an address into it, followed back along every path (the
fall-through, the direct jumps, the cases of the decoded tables, and from every call and every jump
that it does not decode to the landing pads and anything else that nothing reaches, but for the
calls of the C library's functions, which never unwind) through moves and spills. One that this does
not resolve is a finding, as is a line that objdump cannot decode or the script cannot read: in the
thirty builds every call and jump through a register resolves, and the i686 builds have none in the
functions checked. Every function so reached, less those that see no secret (panics and the
formatting of their messages, the allocator, the detection of the processor's features, the
expansion of the public seed), may hold only the instructions of Intel's list of data operand
independent timing instructions (ID 768547, updated 2026-02-23, in XED's names: SSE2's scalar
`movsd` and `cmpsd` are `MOVSD_XMM` and `CMPSD_XMM` there and not on it, its `MOVSD` and `CMPSD` the
string instructions, the forms with the prefix `lock` are `ADD_LOCK` and so on, none on it, and
EVEX's `VPCMPD` with the predicate 0, which GNU objdump writes as `vpcmpeqd`, as it writes the
listed `VPCMPEQD`, is told from it by its bytes), jumps, calls and returns, instructions that
compute nothing (`NOP`, `ENDBR64`, and `INT3` and `UD2`, which never run), and plain moves: Intel
lists `MOVUPS`, `MOVAPS` and the VEX and EVEX forms of the integer moves, but not every encoding of
the floating-point moves, which LLVM picks to copy vectors of any type, and this crate judges that
`VMOVUPS` and `VMOVAPS`, the VEX and EVEX encodings of the listed `MOVUPS` and `MOVAPS`, copy their
bits as these do in their forms without a mask register (under one, merging or zeroing, such a move
is a blend, which would need an entry of its own, per function and pinned with its reason: no build
has one), that SSE2's `movsd` between an XMM register and memory, a load or a store of eight bytes,
the legacy encoding of the listed `VMOVSD`, moves its bits as `VMOVSD` does (LLVM takes it for the
pieces of eight bytes of the copies of memory on i686 with SSE2, where the builds for `znver3` and
`haswell` take `VMOVSD`), its form between two registers, which merges into the low half, and
`cmpsd` staying findings, and that `VXORPS` of a register with itself zeroes it whatever it held.
The double-precision moves (`MOVUPD`, `MOVAPD` and their VEX forms), which Intel does not list
either, are not admitted: no build applies one to a secret. The divisions of public lengths are
admitted in the functions and the numbers that `tools/doit/pinned.txt` fixes for each build. A call
may leave the binary only for the C library's `memcpy`, `memmove`, `memset` and `bzero`, which copy
and fill buffers (their code is the host's and outside the audit), its allocator (`malloc`,
`calloc`, `posix_memalign` and `free`, into which LTO inlines Rust's) and `getauxval` (the detection
of the processor's features, which LTO inlines), `_Unwind_Resume`, which a panic reaches, and `bcmp`
(`memcmp` on AArch64 with LTO) on the names of the parameter sets, in one function. A function that
uses 256- or 512-bit registers may hold no legacy SSE encoding, nor call a function that holds one
where a 256- or 512-bit instruction reaches the call without `VZEROUPPER` or a call between (the
transition penalty of Intel's processors, which AMD's timings do not show). A build fails the audit
as well when it reaches less than the functions and the instructions that `tools/doit/functions.txt`
requires, or when an instance of those functions comes or goes. With the tables decoded, three calls
through a register in the signing over GF(256) from a compressed key in the two builds with LTO for
x86-64, which wipe and free the buffers of an attempt whose linear system has no solution, resolve
to the C library's `free`: before, the cases of the function's jump tables counted as reached from
every call and jump of the function, which took the search through the products before them, where
the register points into a vector. In all thirty builds, with rustc 1.100.1 (GNU objdump 2.42,
2026-12-17), the audit finds nothing beyond these admissions and the instructions of the two
processors below, among them, pinned per function, the `movsd` loads and stores of the four builds
for i686 with its own processor (with and without LTO and `constant-time`): 440 in 35 functions
without LTO and 340 in 28 with it, in each feature set, none between registers, in the copies of
keys, seeds and signatures among others. In 0.2.4 an earlier form of the audit, in the fourteen
builds that it then had (all but the tuned i686 ones and those with LTO, rustc 1.100.1), found on
secrets `VXORPS` in every x86-64 build (in the products of the AVX2 path in all twelve, in its
eliminations without `constant-time`, and in key generation, signing and the `shake` crate's sponge
in the builds for processors with AVX2), calls of the C library's `bcmp` on the components of secret
keys in every build without `constant-time`, calls through registers that it could not follow (not
examined) in the five x86-64 builds for processors with AVX2 without `constant-time`, BMI1's `BEXTR`
in those for `znver3` and `znver4`, SSE4a's `INSERTQ` in those for `znver3`, AVX-512 VBMI's byte
permutes `VPERMI2B` and `VPERMT2B` in those for `znver4` and `sapphirerapids` and `VPERMB` in those
for `sapphirerapids` (the unpacking of GF(16) vectors, their tables, the solver of uov-Is), AVX-512
FP16's `VMOVSH` in the one for `sapphirerapids` without `constant-time`, and `VXORPD` in the one for
`znver4` with `constant-time`: in the i686 build with `constant-time` it found only calls of `bcmp`
on the public names of the parameter sets, which every build makes (the CHANGELOG counts each
build's). The crate now unpacks and packs GF(16) vectors with SSE2, has a sponge and a
Keccak-f\[1600\] of its own on x86-64 and 32-bit x86 (the `keccak` crate dispatches from 0.2.3 on at
run time to code that the audit of `Cargo.lock`'s 0.2.2 does not see), adds sums back to memory by
`VPXOR` written out, multiplies in GF(256) and GF(16) by integer products of spread bits rather than
tests of single bits, compares secret keys without `constant-time` eight bytes at a time, and passes
values through optimization barriers where LLVM chose these instructions, and where it could choose
TBM's `BLCIC` for the processors `bdver2` to `bdver4`, none of which the builds for `bdver2` hold
(an empty `asm!` that takes the value in a register, and `core::hint::black_box` in a `const fn`):
on targets other than x86-64 and 32-bit x86 the barriers are the identity. The audit checks
instructions, not whether a branch or an address depends on a secret, the constant-time check's
question. It covers these thirty builds and no others: not other rustc versions or dependency
versions than `Cargo.lock`'s, not the other sets of features (without `std`, `signature`,
`ctgrind`), nor builds without `std` that enable target features, nor `--cfg quadric_uov_backend`,
nor other profiles (debug, `opt-level` `s` or `z`, thin LTO, fat LTO or one codegen unit for the
other processors, `panic = "abort"`) or target processors, nor the functions that a caller compiles
in its own crate: the generic ones (`keygen` and `sign` with the caller's generator, the traits of
the feature `signature`) and the `#[inline]` ones of `field` and `field16`, whose instructions that
crate's compiler chooses, nor the public functions that the driver does not call on secrets:
`field::portable::dot_entries`, and `field::MulTable::mul`, which is for public operands only (the
accessors and `Debug` compute nothing on them). Intel describes the timing of the listed
instructions as independent of their data on its processors from Ice Lake on (and Gracemont on) only
with DOIT mode enabled, the bit DOITM of IA32_UARCH_MISC_CTL (MSR 1B01H), which privileged software
sets, and says that software "may assume" it on earlier processors (Intel's guidance, ID 768873).
The AVX-512 path needs GFNI, which came with Ice Lake, so it runs only where DOITM applies. The
AVX2, SSSE3 and SSE2 paths also run on earlier processors, AVX-512 ones among them (Skylake-SP and
Skylake-X, Cannon Lake, Cascade Lake, Cooper Lake), where the listed timing may be assumed without
it. This crate cannot set the bit, and whether an operating system does was not checked. The list
says nothing of AMD's processors, on which the paths were measured, nor of power or frequency.

Two of the audit's processors are left out of this claim: their builds are audited for everything
else, and these instructions are pinned per function, not judged (`tools/doit/allow.txt`). In the
builds for `bdver2`, AMD's Piledriver, LLVM takes XOP's compares (`VPCOMEQB`, `VPCOMNEQB`,
`VPCOMLTB`, `VPCOMGTB`), its shift of bytes by bytes (`VPSHLB`) and its select (`VPCMOV`) for the
compares and selects of the vector code, in 18 functions, instructions of AMD's processors with XOP
(`bdver1` to `bdver4`) alone, which Intel's list does not hold. In the builds for `core2` LLVM
copies values of 72 to 88 bytes (a compressed secret key with its seed, a signature, a compressed
public key, the state of the public map) by `rep movsq`, in 13 functions, which Intel does not list:
a copy whose count and addresses are public here, but not one of the moves admitted above. So a
build that enables XOP (`-C target-cpu=bdver1` to `bdver4`, or `-C target-feature=+xop`) or targets
`core2` is outside what this section says. The builds for `amdfam10` and `sandybridge` hold nothing
beyond the admissions, since 0.2.7: on processors with AVX and without AVX2 (`sandybridge`,
`bdver2`) LLVM had added up the eight or four terms of each product of the portable path in vector
registers, with `VANDPS`, `VXORPS` and `VSHUFPS` on integers, and made its masks with XOP's `VPSHAQ`
(`bdver2`), which the sum and the masks now prevent by passing through optimization barriers on x86.

Key generation, the expansion of a secret seed, signing and the comparison of secret keys run with
Arm's DIT set where the processor has it (side-channel-toolkit's `dit`: FEAT_DIT known at compile
time on `aarch64-apple-darwin`, detected at run time elsewhere with the feature `std`), followed by
a speculation barrier, and restored on return. With DIT set, Arm requires the time of every
data-independent-time instruction not to depend on its data (Arm Architecture Reference Manual, DDI
0487 M.d, section B1.5.6 and the operational information of each instruction), and every instruction
that these operations apply to secrets is one, `TBL` included: the vector instructions, the moves,
loads, stores and arithmetic of general-purpose registers, and the SHA3 instructions of SHAKE256.
`tools/doit/doit.py --aarch64` checks this, compile only, in six builds with `constant-time` for
aarch64-apple-darwin and aarch64-unknown-linux-gnu: the library in the release profile (sixteen
codegen units), with its own products and with `--cfg quadric_uov_backend="portable"`, every
function of it, and the driver with one codegen unit and fat LTO, the functions that its operations
reach. Every instruction must be one whose description in the manual says that it is a
data-independent-time instruction (`tools/doit/arm-dit.txt`), a branch, a system instruction or one
without data (`MRS` and `MSR` of DIT alone), or an exception of `tools/doit/allow.txt`, pinned per
function (`UDIV` on lengths), in the functions that see secrets: as on x86 it leaves out panics, the
allocator and the AES-128-CTR of the public seed, whose key schedules and software AES move words by
`FMOV`. An instruction with an operand of SVE or SME (a z, p or za register), which the list read
here does not cover, is a finding, and every label of the assembly is read, a function's whatever
its suffix. Outside x86 that stream is inlined, and on macOS its key schedule with it, so the audit
pins the schedule's `FMOV` where the build with LTO for macOS has it: once in the expansion of `P1`
and `P2` and four times in the verification with the compressed key. In all six builds, with rustc
1.100.1 (2026-12-17), it finds nothing else. It finds in 0.2.4, in all four builds of the library,
two `FMOV` between general and vector registers in each of `gf16::packed_table` (the tables of the
vinegar values in signing) and `solve_in::<Gf16>` (the elimination over GF(16)), functions that only
the portable products call, so on targets with NEON only with `--cfg
quadric_uov_backend="portable"`: LLVM vectorized the loop of masks of GF(16)'s product there. The
products of GF(16) are now the integer product of spread bits on AArch64 too, as on x86 (other
targets keep the loop of masks, as their multiplies may take a time that depends on their operands),
and its tables Horner's rule on words. An earlier check of this kind read the assembly that rustc
writes as one codegen unit when no number of units is given, which is not the release build's: it
saw these two functions only with the portable products. On Apple's M3 DIT also turned off the data
memory-dependent prefetcher in the measurements of the GoFetch authors (USENIX Security 2024). A
guard costs about 31 ns on the M4, a nested one 1 ns. Without DIT, whether `TBL` takes the same time
for all data is up to the processor.

The targets that run the tests under QEMU (`tools/qemu`) have no audit of their instructions, but
their divisions and long multiplications, whose time may depend on their operands, were read in the
builds that CI runs: the bare-metal programs for `thumbv6m-none-eabi`, `thumbv7m-none-eabi` and
`thumbv7em-none-eabihf` and the known answers for `riscv64gc-unknown-linux-musl`, with and without
`constant-time` (rustc 1.100.1, built again with line tables, which left the number of these
instructions in each function as it was, 2026-12-17). ARMv6-M has no division instruction, and a
division calls compiler-builtins' `__aeabi_uidiv` or `__aeabi_uidivmod`, which branch on their
operands. A `UDIV` takes 2 to 12 cycles by its operands on Cortex-M3 and Cortex-M4, and a `UMULL` 3
to 5 on Cortex-M3, which ends it early by the size of its operands, where `MUL`, `MLA` and `MLS`
take one or two cycles (table 3-1 of their technical reference manuals, ARM 100165_0201 and
100166_0001), and a Cortex-M0 takes 1 or 32 cycles for every `MULS`, as the chip implements it (DDI
0432C, 1.4.1). RISC-V's Zkt includes multiplication but not division or remainder (Scalar
Cryptography 1.0.1, 31.1.5.5.2). The library divides only lengths: the number of outputs of
`Backend::dot_multi`, the `chunks_exact` of `linear_part_implicit` and `s_and_p3`, and the blocks of
136 bytes of SHAKE256, which the ARMv7-M builds divide by a `UMULL` by the reciprocal, their only
long multiplication in the library. No Arm build has an `SDIV`, a call of `__aeabi_uldivmod` (a
64-bit division) or one of `__aeabi_lmul` in the library, riscv64's `divu` and `remu` divide the
same lengths, and its multiplications there are of sizes and indices.

CI's job `sites` checks that reading on every push (the repository's `tools/sites`) and extends it
to the conditional branches, the `IT` blocks, the jumps through a register, the indexed loads and
stores and the calls of the runtime's routines that divide, multiply, shift or compare: a new one
at a line of the source that `tools/sites/sites.json` does not hold with the reason that it was
read fails the job. All 590 lines by class were read (2026-12-17 and 18). In the builds with
`constant-time` none takes a secret, apart from three that act on a value revealed on purpose:
whether a linear system is singular, twice, and whether two secret keys are equal, the result of
their comparison. Without the feature ten more take secrets, as Features says: the comparisons of
secret keys with early exits (`memcmp` on 32-bit Arm, `bcmp` on riscv64), the elimination's search
for a nonzero pivot, and the lookups of the portable products. Probes of the kernels that take
secrets (`src/probes.rs`, compiled only with `--cfg quadric_uov_probes`) must pass
side-channel-toolkit's `ct-asmcheck`, which follows secrets through the registers, the flags and
the stack of a function, on each of these targets, with and without `constant-time`: the products
and inverses of both fields, the tables of a scalar, the test of a pivot, the masked addition of
the elimination and `subtle`'s comparison, and with `constant-time` the products and scalings of
vectors. The checker must find the leaks of three probes that plant one.

Signing retries exactly when a linear system is singular, which reveals the number of attempts,
as in the reference. Memcheck checks the build that it runs, on the inputs that it runs: it does
not see instructions whose time depends on their operands, or the microarchitecture.

The secrets are wiped on drop (side-channel-toolkit's `wipe`): the buffers by `memset` and an empty
block of inline assembly that the compiler must take as reading them, so that it keeps the writes
(by volatile writes of eight bytes on WebAssembly, where the toolkit has no inline assembly), each
multiplication table by two volatile writes of sixteen bytes, and the state of the sponge by
`zeroize`, a volatile write a word. They are the secret key over its whole allocation, the
compressed secret key and the `O` it expands to sign, the vinegar vector and its tables, the linear
systems and their solution, the sponge that holds the secret seed, and the tables and partial sums
of the public map, evaluated at a point that may be secret. Key generation, the expansion of a seed
and signing then overwrite 8 KiB of stack below their frames, more than twice what they use (at most
3,760 bytes on x86-64 with AVX2 and 2,872 with AVX-512 and GFNI, for signing uov-Is from the seed
with `constant-time`, 2,744 on 32-bit x86 (SSE2), and 2,928 on AArch64 macOS, for signing uov-Is
from the seed, as the test `stack_wipe_covers_the_operations` measures them), which held copies of
secrets that no type owns. Wiping is best effort: the compiler may copy a secret where no wiped
object reaches.

## Features

`std` and `zeroize` are on by default, and `constant-time` is off since it costs time:

* `std`: the standard library, which detects at run time AVX-512 (F, BW and VL), GFNI, AVX2,
  SSSE3, AES-NI and VAES on x86-64, the AES instructions on AArch64, and DIT (side-channel-toolkit's
  `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for
  example with `-C target-feature=+avx2,+aes`. CI builds it for `aarch64-unknown-none` (NEON),
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: the measures that cost time. These are Arm's DIT around the computations on
  secrets, the masked pivot search of the Gaussian elimination, the comparison of secret keys
  without an early exit, and the products without tables of the portable path (every product on
  targets with neither NEON nor SSE2, whose elimination is the reference's, and `field::scale`).
  Without it no guard sets DIT, the elimination adds rows below a zero pivot only until it is not
  zero, keys compare with early exits, and the portable products read 32-byte tables at addresses
  given by the data. The vector paths, the scalar product and inverse, and the barriers on masks
  stay. Enable it wherever an attacker can time the signer.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries of signing, the overwriting of the stack after key generation, the expansion of a
  seed and signing, and the sponge (this crate's on x86-64 and 32-bit x86, `shake/zeroize`
  elsewhere). Explicit calls (`Zeroize::zeroize`) and the encodings of secret keys that the API
  returns (`SecretBytes`) wipe either way, so that no type depends on the feature.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.
* `signature` (off by default): the traits of the `signature` crate 3.0 (see Usage), with the
  crate re-exported as `quadric_uov::signature`. It needs `alloc` only, so it builds without `std`.

`Backend::selected()` tells which code multiplies on the running processor: `Neon`, `Avx512`,
`Avx2`, `Ssse3`, `Sse2` or `Portable`. To force the portable products, and the stream of the public
seed on the `aes` crate, build with `RUSTFLAGS='--cfg quadric_uov_backend="portable"'`, `"sse2"`
keeps x86-64 from SSSE3 and above (and gives the stream to the `aes` crate as well), `"ssse3"` from
AVX2 and VAES, and `"avx2"` from AVX-512 and GFNI. The `aes` crate detects AES-NI and VAES at run
time unless its own `--cfg aes_backend="soft"` is set too. It is a configuration of the final build,
as the `aes` crate's `--cfg aes_backend="soft"`, not a feature, so that no dependency can slow down
every user of the crate. The outputs are the same, and CI runs the known answers and the
constant-time check with `"ssse3"`, `"sse2"` and `"portable"` (`"sse2"` with `--cfg
aes_backend="soft"` runs the software AES too).

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## Performance

Apple M4 (macOS 27.2.1, rustc 1.100.1), measured on 2026-12-10. Rust: the median of criterion's
point estimates over three runs per build (`cargo bench -p quadric-uov --bench uov -- 'uov-I[ps]/'`,
criterion's `--warm-up-time 1 --measurement-time 3`, with `--features constant-time` for the second
column). C: each run the median of 50 key generations and 2000 signatures and verifications of the
package's reference and NEON implementations, Apple clang 21.0.0 `-O3`
(`sh tools/bench/bench_ref.sh <UOV-R3> <scratch>` builds them). Three runs of each, alternated (this
crate, with `constant-time`, C, C, with `constant-time`, this crate, this crate, with
`constant-time`, C, all from one directory), load average 2.3 to 4.0, in two passes: for each cell
the tables take the pass whose three runs agree better, within 5 % in 59 of the 64 cells and within
7.4 % in all.

| uov-Ip | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 337.7 µs | 330.3 µs | 13,635 µs | 442.0 µs |
| signing (expanded key) | 11.0 µs | 15.5 µs | 217.0 µs | 13.8 µs |
| signing from the seed (pkc-skc) | 40.5 µs | 45.1 µs | 2,282 µs | 57.8 µs |
| verification (expanded key) | 8.8 µs | 8.8 µs | 32.5 µs | 13.3 µs |
| verification (compressed key) | 21.6 µs | 21.6 µs | 1,797 µs | 28.2 µs |
| expansion of the public key | 13.8 µs | 13.9 µs |  |  |

The C reference is portable C with a software AES. The NEON build uses the AES instructions, like
this crate. Since 0.2.0 the products of key generation and of the expansion of a secret key take
each entry of `S`, and each row of `Oᵀ S`, as one sum in registers, two or four of them together
over the same entries of `P1` or `S`, so that each entry is loaded and split into nibbles once for
them. Key generation takes 1.31 times less time than in the NEON build, signing with the expanded
key 1.25 times less, signing from the seed 1.43 times less, and verification 1.52 (expanded key) and
1.31 (compressed key) times less. Signing with the expanded key takes 1.18 times less time than in
0.2.2, the elimination scaling the pivot row by an inverse looked up in registers. The feature
`constant-time` costs signing 41 % (11 % from the seed), and the other operations differ by up to
2.2 % either way between the two builds.

uov-Is, in the same runs:

| uov-Is | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 526.7 µs | 510.5 µs | 7,178 µs | 788.6 µs |
| signing (expanded key) | 13.7 µs | 15.3 µs | 76.7 µs | 21.3 µs |
| signing from the seed (pkc-skc) | 48.4 µs | 50.2 µs | 2,454 µs | 71.1 µs |
| verification (expanded key) | 9.8 µs | 9.8 µs | 20.9 µs | 11.6 µs |
| verification (compressed key) | 25.2 µs | 25.2 µs | 2,242 µs | 29.9 µs |
| expansion of the public key | 25.2 µs | 25.7 µs |  |  |

Key generation takes 1.50 times less time than in the NEON build, signing 1.56 times less (1.47 from
the seed) and verification 1.18 (expanded key) and 1.19 (compressed key) times less. Against 0.2.2,
which kept the elements of GF(16) one a byte inside, measured again after the alignment of the key
buffers (two runs of each alternated), signing takes 1.36 times less time (1.37 from the seed),
verification with the compressed key 1.24 times less and key generation 1.14 times less, and the
expansion of the public key 1.10 times as long. The table's expansion of the public key is this
version's, the median of five processes of the comparison with 0.2.4 below (2026-12-15), not
criterion's: 0.2.3 took 27.4 µs here (26.9 with `constant-time`), and since 0.2.4 the expansion
takes 0.89 to 0.90 times 0.2.3's time (the two versions in one process, alternated call by call).
The feature `constant-time` costs signing 12 % here (4 % from the seed), and the other operations
differ by up to 3.1 % either way.

On x86-64 the crate was measured on an AMD EPYC Milan (Zen 3) virtual machine shared with other
users, under a load average of 99 to 115, so the times are slower than on an idle machine and only
their ratios carry over (Ubuntu 24.04, rustc 1.100.0, 2026-12-10, glibc's thresholds for `mmap` and
for trimming the heap raised as in quadric-mayo's measurements). Three rounds alternated per set
(the package's AVX2 build, this crate, 0.2.2 and `oqs`, then in the reverse order, then again, all
from one directory), and the median of the three runs of each: criterion's
`--warm-up-time 1 --measurement-time 3` for Rust, the median of 50 key generations and 2000
signatures and verifications per run for C. The three runs agree within 5 % in 48 of the 55 cells.
Of the other seven, two are this crate's (5.2 and 5.7 %), and five, four of `oqs` and one of C, have
one run off, their median being one of the two others. The crate runs AVX2 there, and VAES for the
expansion of `P1 ‖ P2`. The C column is the package's AVX2 build (gcc 13.3 `-O3 -mavx2 -maes`, the
crate's `tools/bench/bench_ref.c`, OpenSSL 3.0 for randomness), and `oqs` the `oqs` crate 0.11.0
(liboqs 0.13.0, the UOV of round 2, whose smaller parameters take about 17 to 24 % less work in key
generation, an estimate from `v²·o·m`, without uov-Is in this comparison).

| x86-64 | this crate | C AVX2 | oqs (round 2) |
|---|---|---|---|
| uov-Ip key generation | 517.0 µs | 832.6 µs | 681.4 µs |
| uov-Ip signing (expanded key) | 21.7 µs | 28.0 µs | 26.1 µs |
| uov-Ip signing from the seed | 76.6 µs | 128.1 µs | 472.4 µs |
| uov-Ip verification (expanded key) | 16.4 µs | 18.8 µs | 22.7 µs |
| uov-Ip verification (compressed key) | 38.3 µs | 54.8 µs | 65.3 µs |
| uov-Is key generation | 691.0 µs | 1,092 µs |  |
| uov-Is signing (expanded key) | 23.0 µs | 26.9 µs |  |
| uov-Is signing from the seed | 80.9 µs | 120.3 µs |  |
| uov-Is verification (expanded key) | 17.4 µs | 13.9 µs |  |
| uov-Is verification (compressed key) | 42.1 µs | 58.8 µs |  |
| uov-III key generation | 3,018 µs | 4,479 µs | 3,838 µs |
| uov-III signing (expanded key) | 60.0 µs | 75.9 µs | 73.8 µs |
| uov-III signing from the seed | 243.4 µs | 393.9 µs | 2,516 µs |
| uov-III verification (expanded key) | 49.8 µs | 63.7 µs | 83.0 µs |
| uov-III verification (compressed key) | 125.7 µs | 215.2 µs | 270.1 µs |
| uov-V key generation | 7,467 µs | 12,643 µs | 9,713 µs |
| uov-V signing (expanded key) | 116.1 µs | 156.8 µs | 138.6 µs |
| uov-V signing from the seed | 488.6 µs | 778.7 µs | 5,707 µs |
| uov-V verification (expanded key) | 82.9 µs | 106.0 µs | 135.5 µs |
| uov-V verification (compressed key) | 258.8 µs | 482.0 µs | 585.6 µs |

This crate takes less time than the C AVX2 build in every cell but one, by 1.15 to 1.86 times, and
less than `oqs` in every cell, by 1.19 to 2.26 times and by 6.2 to 11.7 times when signing from the
seed. The exception is the verification of uov-Is with the expanded key, 1.25 times as long as in
the C build (17.4 against 13.9 µs): the package's public map adds each entry into one of sixteen
buckets chosen by the product of the point's two elements, an address that depends on the point, and
skips the rows of its zero elements, where this crate's map takes the same steps for every point, as
a signature that its holder keeps secret needs.

Against 0.2.2 in the same runs, this version signs in 1.15 (uov-Ip), 1.58 (uov-Is), 1.07 (uov-III)
and 1.05 (uov-V) times less time, signs from the seed in 1.04, 1.52, 1.04 and 1.05 times less,
generates keys in 0.99, 1.28, 1.13 and 1.07 times less, and verifies uov-Is with the compressed key
in 1.43 times less, the other operations within 0.99 to 1.10. Part of the difference for uov-III and
uov-V is where the key sits: this version starts its matrices at a multiple of 128 bytes, while
0.2.2 keeps them where the allocator puts them, which moved its signing of uov-III between 65 and
75 µs over eight placements of the key on the same machine, and glibc by default puts them at one of
the slowest.

On x86-64 with AVX-512 and GFNI the crate was measured on an AMD EPYC 9B14 (Zen 4), a Google Cloud
c3d-standard-8 instance that ran nothing else (Ubuntu 26.04, rustc 1.100.1, gcc 15.2, the
dependencies at the versions of the repository's lock), this version as published (2026-12-14), each
process pinned to one core whose other hardware thread stayed idle, glibc's thresholds raised as
above. The AVX-512 path ran in one process with the AVX2 path, a copy of the same sources with the
detection of AVX-512 turned off under another crate name, the two alternated call by call for one
second of calls a side per operation. The table gives the median, over five such processes with the
order of the sets rotated, of each side's median. Within one binary the two sit at different
addresses, which moved an A/B of identical code in an earlier round by up to 10 % for one operation.
The C columns are the package's AVX2 and GFNI builds (`Optimized_Implementation/avx2` and `gfni`,
gcc 15.2 `-O3` with the flags of their Makefiles and with `-march=native`, the faster of the two in
each cell), the median of three runs of `tools/bench/bench_ref.c`, each the median of 50 key
generations and 2000 signatures and verifications.

| AMD EPYC 9B14 | AVX2 path | AVX-512 path | AVX-512 / AVX2 | C AVX2 | C GFNI |
|---|---|---|---|---|---|
| uov-Ip key generation | 423.1 µs | 229.7 µs | 0.543 | 608.7 µs | 380.3 µs |
| uov-Ip expansion of the secret key | 282.3 µs | 152.1 µs | 0.539 |  |  |
| uov-Ip expansion of the public key | 18.8 µs | 17.9 µs | 0.953 |  |  |
| uov-Ip signing (expanded key) | 17.1 µs | 9.8 µs | 0.575 | 21.0 µs | 13.8 µs |
| uov-Ip signing from the seed | 60.8 µs | 38.2 µs | 0.628 | 101.4 µs | 91.0 µs |
| uov-Ip verification (expanded key) | 13.1 µs | 7.2 µs | 0.549 | 16.3 µs | 16.4 µs |
| uov-Ip verification (compressed key) | 30.5 µs | 23.5 µs | 0.769 | 46.4 µs | 46.4 µs |
| uov-Is key generation | 594.4 µs | 361.2 µs | 0.608 | 709.3 µs | 497.2 µs |
| uov-Is expansion of the secret key | 364.1 µs | 247.9 µs | 0.681 |  |  |
| uov-Is expansion of the public key | 35.9 µs | 34.1 µs | 0.951 |  |  |
| uov-Is signing (expanded key) | 16.2 µs | 11.1 µs | 0.680 | 18.7 µs | 16.2 µs |
| uov-Is signing from the seed | 59.5 µs | 42.9 µs | 0.721 | 100.3 µs | 90.4 µs |
| uov-Is verification (expanded key) | 13.5 µs | 12.6 µs | 0.933 | 12.2 µs | 12.3 µs |
| uov-Is verification (compressed key) | 32.6 µs | 24.9 µs | 0.764 | 49.6 µs | 49.7 µs |
| uov-III key generation | 2,530 µs | 1,298 µs | 0.513 | 3,359 µs | 2,123 µs |
| uov-III expansion of the secret key | 1,711 µs | 877.3 µs | 0.513 |  |  |
| uov-III expansion of the public key | 71.0 µs | 63.4 µs | 0.893 |  |  |
| uov-III signing (expanded key) | 55.5 µs | 29.5 µs | 0.532 | 61.6 µs | 44.7 µs |
| uov-III signing from the seed | 201.7 µs | 128.3 µs | 0.636 | 328.2 µs | 298.1 µs |
| uov-III verification (expanded key) | 40.7 µs | 22.8 µs | 0.561 | 49.4 µs | 49.8 µs |
| uov-III verification (compressed key) | 104.6 µs | 77.6 µs | 0.742 | 179.9 µs | 181.4 µs |
| uov-V key generation | 6,503 µs | 3,399 µs | 0.523 | 9,113 µs | 4,924 µs |
| uov-V expansion of the secret key | 4,027 µs | 2,169 µs | 0.539 |  |  |
| uov-V expansion of the public key | 162.8 µs | 143.8 µs | 0.883 |  |  |
| uov-V signing (expanded key) | 107.8 µs | 58.8 µs | 0.545 | 117.8 µs | 79.0 µs |
| uov-V signing from the seed | 423.2 µs | 281.6 µs | 0.665 | 654.6 µs | 537.7 µs |
| uov-V verification (expanded key) | 69.6 µs | 46.1 µs | 0.663 | 89.7 µs | 89.4 µs |
| uov-V verification (compressed key) | 217.6 µs | 166.2 µs | 0.764 | 397.2 µs | 399.4 µs |

The AVX-512 path takes 0.51 to 0.77 times the AVX2 path's time in every operation but two: the
expansion of the public key, AES-128-CTR on 512-bit VAES, 0.88 to 0.95, and the verification of
uov-Is with the expanded key, 0.93, whose rows of one element a byte take one `VPSHUFB` a register
on either path. In each cell the ratios of the five processes span at most 0.04, but for that
verification of uov-Is, 0.88 to 0.97. Against the faster of the package's builds on the same machine
this crate takes 0.42 to 0.74 times the time in every cell but that verification of uov-Is, 1.03
times the AVX2 build's (12.6 against 12.2 µs), for the bucketed public map described above. The
package's GFNI build, whose products and elimination over GF(256) use `GF2P8MULB` and over GF(16)
`GF2P8AFFINEQB`, is its faster build in key generation and signing, and within 2 % of its AVX2 build
in verification. Built with `--cfg quadric_uov_backend="avx2"`, the code of this version before the
hardening of the audited builds (Side channels) took the time of 0.2.4 within 2 % on that machine
(2026-12-13), but for key generation of every set and the expansion of a secret key of uov-Ip,
uov-III and uov-V, where it took 0.88 to 0.98 times the time (three processes, alternated as above).
In a binary with both, their AVX2 elimination and products by one scalar had the same mnemonics in
the same counts, their sums of products the same but for the branches, and their sums of several
outputs at once, behind key generation and the expansion of a secret key, other counts: the macro
that makes them for every backend now also makes the AVX-512 ones.

Against 0.2.6, both with side-channel-toolkit 0.2.3, with a copy of this version under another crate
name in the same process as below (2026-12-17, rustc 1.100.1, the AMD EPYC Milan shared with other
users, five processes, 2 s a side, the median over the processes of each side's median, every
operation of every set): this version takes 0.993 to 1.004 times 0.2.6's time with AVX2 (0.990 to
1.011 with `constant-time`), 0.996 to 1.005 with SSSE3 (0.967 to 1.008) and 0.999 to 1.002 with SSE2
(0.990 to 1.017), against an A/A of 0.926 to 1.064, the cells outside it the key generation and the
expansion of a secret key of uov-Ip with SSSE3 and `constant-time`, 0.978 and 0.967. Cachegrind
counts the same instructions within 14 in every cell, of 0.17 to 208 million (AVX2 and SSSE3). Its
builds without `constant-time` compile as 0.2.6's, and those with it differ in the portable products
(CHANGELOG).

Against 0.2.4 and 0.2.5, the three and a copy of this version under another crate name (the A/A
control) in one process, their calls in turn and the order rotated every round (2026-12-15, rustc
1.100.1, the median over the processes of each side's median, the ratio of this version's to the
older one's in every operation of every set, without and with `constant-time`):

* AVX-512 and GFNI (AMD EPYC 9B14, the instance above, five processes, 1 s a side), where 0.2.4
  takes its AVX2 path: 0.486 to 0.948 without `constant-time` and 0.477 to 0.943 with it. Against
  0.2.5, whose products these are, 0.981 to 1.023, against an A/A of 0.977 to 1.036.
* AVX2 on the AMD EPYC 9B14 (`--cfg quadric_uov_backend="avx2"`, five processes, 1 s a side): 0.895
  to 1.020 without `constant-time` and 0.901 to 1.024 with it, against an A/A of 0.962 to 1.008, and
  with every function of both aligned to 64 bytes (`-C llvm-args=-align-all-functions=6`) 0.886 to
  1.004 and 0.909 to 1.019. Key generation and the expansion of a secret key take 0.886 to 1.007 of
  0.2.4's time, with 0.908 to 0.943 of its instructions (Cachegrind, 0.2.5 0.990 to 1.034). Above
  1.01: signing uov-V, 1.02 (aligned 1.004 and 1.019), and the verification of uov-Is with the
  expanded key with `constant-time`, 1.024 (its processes 0.975 to 1.071, aligned 1.007), both the
  code of 0.2.5, whose own copy in the same processes these cells measure at up to 1.032.
* AVX2 on the AMD EPYC Milan (shared with other users, seven processes, 2 s a side): 0.941 to 1.042
  without `constant-time`, 0.923 to 1.052 with it and 0.925 to 1.027 aligned, against an A/A of
  0.949 to 1.059. Key generation and the expansion of a secret key take 0.925 to 1.033. The
  verification of uov-Is with the expanded key takes 1.03 to 1.05 there, aligned too, with 0.84
  times 0.2.4's instructions: the code of 0.2.5, which the 9B14 above runs at 0.2.4's time.
* SSSE3 (`"ssse3"`, both versions on it), on the AMD EPYC 9B14 (five processes, 1 s a side) and the
  Milan (seven processes, 2 s a side): key generation and the expansion of a secret key take 0.919
  to 0.970 of 0.2.4's time on the 9B14 and 0.929 to 0.982 on the Milan, with and without
  `constant-time` and aligned, and 0.884 to 0.983 of 0.2.5's, with 0.851 to 0.940 of 0.2.4's
  instructions (0.2.5: 1.023 to 1.041, and 1.05 to 1.07 of its time for uov-Is, uov-III and uov-V on
  the Milan). The other operations, the code of 0.2.5 but for the copies of the stream: 0.960 to
  1.062 on the 9B14 and 0.872 to 1.025 on the Milan, against A/A runs of 0.974 to 1.029. Above 1.02:
  signing uov-Ip on the 9B14, 1.045 to 1.062 (1.003 to 1.023 on the Milan) with 0.987 of 0.2.4's
  instructions and at most 1.010 of 0.2.5's time, signing uov-V with `constant-time` there, 1.022 to
  1.025, and three verification cells, each in one run (1.021 to 1.025). The verification of uov-Is
  with the expanded key, 1.05 in 0.2.5's measurement, takes 1.004 to 1.009 on the 9B14.
* The Apple M4 (NEON, five processes, 1 s a side): 0.962 to 1.014 without `constant-time` and 0.967
  to 1.011 with it, against an A/A of 0.995 to 1.012 and 0.995 to 1.026. Key generation and the
  expansion of the secret key take 0.986 to 0.995, the verifications 0.962 to 0.996 and signing
  0.979 to 1.010. Above 1.00: the expansion of the public key, 0.997 to 1.014, with 0.993 to 1.005
  times 0.2.4's instructions (`/usr/bin/time -l`), cells in which this version and its own copy
  measured 1.3 to 2.6 % apart with `constant-time`, and signing uov-Is without `constant-time`,
  1.010, with 0.972 of the instructions. Against 0.2.5 the expansion of the public key takes 0.970
  to 0.984 without `constant-time` (the copies of the stream, Changelog).
* x86-64 without SSSE3 and i686, where this version's code differs from 0.2.5's only in the copies
  of the stream: 0.2.5 against 0.2.4's portable products, 2026-12-13, rustc 1.100.0, seven processes
  as above:
  * x86-64 without SSSE3 (forced with `"sse2"`, against 0.2.4's portable products, which it takes
    there): 0.19 to 0.81 without `constant-time` and 0.14 to 0.94 with it, the expansion of the
    public key 0.59 to 1.00.
  * i686 (SSE2, against 0.2.4's portable products): 0.22 to 0.95 without `constant-time` and 0.24 to
    0.92 with it, the expansion of the public key, the AES of the public seed, 0.96 to 1.03.

On 32-bit x86 (i686, with SSE2) and on x86-64 processors without SSSE3 this version multiplies with
SSE2 where 0.2.4 took the portable products. The portable products, which `--cfg
quadric_uov_backend="portable"` forces, pass words through optimization barriers on x86 (Side
channels): with `constant-time` they take 1.03 to 1.9 times 0.2.4's time on x86-64 (one noisier cell
2.8) and 1.3 to 4.8 times on i686, and without it 0.55 to 1.18 times on x86-64 and 0.89 to 1.08 on
i686.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the UOV team (CC0 or Apache-2.0), see [`NOTICE`](NOTICE).
