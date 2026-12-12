# quadric-mayo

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
quadric-mayo = "0.2"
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
  on AArch64 and on x86-64 (AES-NI, and VAES where the processor has it) the stream of the AES
  instructions against the `aes` crate's, for lengths around the groups of eight blocks (fourteen
  with VAES) and streams read in pieces. The limbs that MAYO_1 and MAYO_2 take from the stream in
  place against its bytes, and `P1` and `P2` written in place against the unpacked ones. On x86-64,
  SHAKE256 of the crate's own sponge against the `shake` crate's, for inputs and outputs around one
  and two blocks of its rate, absorbed and read in pieces of every alignment, and its two copies of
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
  every shift.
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
* **Stack**: a unit test measures the stack that key generation, the expansion of a secret key
  and signing with each form of the key use, for each parameter set, with side-channel-toolkit's
  `wipe::stack_depth` in a release build without the feature `zeroize`, and fails when one comes
  within 1,536 bytes of the 8 KiB that the wipe covers (`cargo test --release -p quadric-mayo
  --no-default-features --features std --lib stack_wipe_covers_the_operations`).
* **Backends**: `Backend::selected` against the dispatch of the products. CI runs the tests, the
  known answers and the constant-time check also with the portable products forced
  (`--cfg quadric_mayo_backend="portable"`) on x86-64 and arm64 Linux, and builds the crate without
  `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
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
data-independent timing, so whether it takes the same time for all data is up to the processor. With
AVX2 the sums of shifted m-vectors that make the linear system of signing (MAYO-C's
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
no secret as an integer. The reference's products multiply the bit planes of each limb by the
integers $`c`$, $`cx`$, $`cx^2`$ and $`cx^3`$ and rely on multiplication taking a time independent
of its operands. SHAKE256, which takes the secret seed, runs on the `shake` crate (with the SHA-3
instructions of AArch64 where the processor has them), and on x86-64 on a Keccak-f\[1600\] of this
crate (`src/keccak.rs`), its rounds on lanes in registers, with `ANDN` and `RORX` where the
processor has BMI1 and BMI2: no table and no branch on the data in either.

The pivot of a column is sought in the 32 rows past the highest row that a full-rank matrix allows
for it, and the leading one of row `r` in the columns $`r, \dots, r + \lfloor 32/(m - r) \rfloor`$.
Both bounds come from the reference and hold except with a probability of about $`16^{-32}`$ by its
account. They are kept, so that every output stays the reference's.

With the feature `constant-time`, key generation, the expansion of a secret key, signing and the
comparison of secret keys run with Arm's DIT set where the processor has it (side-channel-toolkit's
`dit`), and secret keys compare without an early exit (`subtle`). Signing tries another counter
exactly when a linear system has rank below `m`, which reveals the number of attempts, as in the
reference. Verification takes only public inputs, the message, the signature and the public key,
and like the reference it indexes memory with the elements of the signature: it sums the entries
of the public key into sixteen bins that they choose. Unlike the public map of quadric-uov, it is
therefore not for signatures that their holder keeps secret. Memcheck checks the build that it
runs, on the inputs that it runs: it does not see instructions whose time depends on their
operands, or the microarchitecture.

The secrets are wiped on drop (side-channel-toolkit's `wipe`): the seed, `O` with the bytes it was
decoded from, and `L` of the keys, and the temporaries of key generation, expansion and signing,
among them `P1 O + P2`, the vinegar vectors and their factors, the matrices `M_i`, the linear
systems and their solutions, and the sponges that hold the secret seed. `P1` and `P2` are not
wiped: the public key determines them. Key generation, the expansion of a secret key and signing
then overwrite 8 KiB of stack below their frames, which held copies of secrets that no type owns.
They used at most 4,368 bytes of it on AArch64 macOS and 5,368 bytes on x86-64 Linux with AVX2
(signing with a compact key, rustc 1.100, measured in a new thread by filling the stack below the
caller with a pattern, the most of eight runs: on macOS the depth changes from run to run by up to
520 bytes, less after a first call in the same thread). Wiping is best effort: the compiler may copy
a secret where no wiped object reaches.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time AVX2, AES-NI, BMI1 and BMI2 on x86-64,
  the AES instructions on AArch64, and DIT (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for
  example with `-C target-feature=+avx2,+aes`. CI builds it for `aarch64-unknown-none` (NEON),
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: the measures that cost time. These are Arm's DIT around the computations on
  secrets and the comparison of secret keys without an early exit. Without it no guard sets DIT
  and keys compare with an early exit. The branch-free arithmetic, the masked echelon form and
  back substitution, and the barriers stay in every build. Enable it wherever an attacker can time
  the signer.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret keys and of the
  temporaries, the overwriting of the stack after key generation, expansion and signing, and the
  sponges (`shake/zeroize`, and on x86-64 the crate's own). Explicit calls (`Zeroize::zeroize`)
  and the `Zeroizing` encodings that the API returns wipe either way, so that no type depends on
  the feature.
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

`Backend::selected()` tells which code multiplies on the running processor: `Neon`, `Avx2` or
`Portable`. To force the portable products, and the `aes` crate in place of the AES instructions,
build with `RUSTFLAGS='--cfg quadric_mayo_backend="portable"'`. It is a configuration of the final
build, as the `aes` crate's `--cfg aes_backend="soft"`, not a feature, so that no dependency can
slow down every user of the crate. The outputs are the same, and CI runs the known answers and the
constant-time check with it.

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

On x86-64 the crate was measured on an AMD EPYC (Zen 3, with VAES, without AVX-512) virtual machine
shared with other users, under a load average of 142 to 149, so the times are slower than on an idle
machine and only their ratios carry over (2026-12-11, quadric-mayo 0.2.4, rustc 1.100.0, gcc 13.3,
the mean of criterion's point estimates of two alternated runs, the second in the reverse order, of
the crate's own benchmark, `--warm-up-time 2 --measurement-time 4`). glibc's thresholds for `mmap`
and for trimming the heap were raised (`MALLOC_MMAP_THRESHOLD_=16777216`,
`MALLOC_TRIM_THRESHOLD_=67108864`): with glibc's defaults the large buffers of key generation and of
the expansions may go back to the system between calls, depending on the layout of the heap, and the
page faults that bring them back cost time. In the crate's benchmark with the defaults (2026-12-10)
key generation of MAYO_1, the first function that it runs, took 1.81 times as long as with the
thresholds raised, while the other cells measured so (key generation, both expansions, and signing
and verification with compact keys, of MAYO_1, MAYO_3 and MAYO_5) stayed within 2.4 %. Loops of one
operation, and of a service's round (a key pair, a signature with the compact key and its
verification with the compact key), took the same time under both settings. The columns: this crate
with AVX2 and VAES, the same with the detection of AVX2 switched off (the portable products, with
AES-NI), which processors without AVX2 run, the `oqs` crate 0.11.0 (liboqs 0.13.0, MAYO-C of round 2
with AVX2 and AES through OpenSSL, measured on 2026-12-09 with the same method but under another
load, so that the ratios to it are rougher than those within one run), and the round-3 package's
`avx2` build with its CMake defaults (`-march=native`, so VAES there too), the medians of 200 calls
of each function (`BUILD=avx2 sh tools/bench/bench_ref.sh <MAYO> <scratch>`). Round 2 has other
parameters for MAYO_1 and MAYO_2.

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

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the MAYO team (Apache-2.0), see [`NOTICE`](NOTICE).
