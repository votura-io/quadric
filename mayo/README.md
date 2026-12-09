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
  by $`x^{-1}`$, the weighted sums of bins, the transposition of 16 × 16 nibbles, the encodings,
  and AES-128-CTR, read whole and in pieces, with an IV whose last word would carry under addition,
  and on AArch64 and on x86-64 (AES-NI) the stream of the AES instructions against the `aes`
  crate's, for lengths around the groups of eight blocks and streams read in pieces. The limbs that
  MAYO_1 and MAYO_2 take from the stream in place against its bytes, and `P1` and `P2` written in
  place against the unpacked ones.
* **Products**: each product of signing, key generation and verification (`P1 O`, `Oᵀ (P1 O + P2)`,
  `(P1 + P1ᵀ) O`, `P1 Vᵀ`, `P1ᵀ Vᵀ`, `V W`, `Wᵀ O`, `Λ O`, `O x` and `S P Sᵀ`) against the matrices
  written out, for the four parameter sets. On AArch64, each NEON kernel against the portable one
  (key generation, the expansion, both paths of signing, verification and `y − A r`), the
  verification of MAYO_1, MAYO_3 and MAYO_5 also with an odd number of rows of `P1 ‖ P2` and of
  `P3`, which leaves a row without a partner for its last limb (CI runs them with `EOR3` on macOS
  and without it on Linux arm64), every table of two scalars against the scalar products, and the
  NEON echelon form against the portable one on random matrices, also of rank below `m`, with a
  zero column and sparse. On x86-64 with AVX2 the
  same for each AVX2 kernel, table and the AVX2 echelon form (skipped, with a note, where the
  processor lacks AVX2, as under Rosetta). On both, the back substitution against the portable one
  on the echelon forms of random systems of full rank, and the 16 × 16 byte transposes that it
  takes. With AVX2 also the sums of shifted m-vectors of the linear system against the portable
  ones, for every number of columns up to 17 and every shift.
* **Linear systems**: the constant-time solver against a plain Gaussian elimination with row
  swaps, on random systems of the shapes of the four sets, of full rank and below it.
* **Refusals** (`tests/negative.rs`): every byte of a signature flipped, another message, salt or
  key, a signature of another parameter set, inputs of the wrong length, and decoded expanded
  secret keys whose seed, `O` or `L` was changed. Deterministic signing and the round trips of
  every encoding.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing with the compact and with the
  expanded key, the expansion of the secret key and the comparison of secret keys, for the four
  parameter sets, under Valgrind's Memcheck with every secret marked undefined. CI runs it with
  the feature `constant-time` on x86-64 and arm64 Linux, and Memcheck must report nothing.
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
table of two scalars $`a, b`$ holding $`ai \mid (bi) \ll 4`$ in byte $`i`$. The products take
two entries at a time, each sum adding both lookups with one `EOR3` of the SHA-3 instructions where
the target has them, as `aarch64-apple-darwin` does (two `EOR` elsewhere), and in verification of
MAYO_1, MAYO_3 and MAYO_5 the last limbs of two rows share a register. The tables are built
without loads at addresses that depend on a scalar and without multiplications, as
$`ai = x^{\log a + \log i}`$ with `TBL` on constant tables in registers (MAYO-C's NEON build uses
`PMUL` there). So `TBL` is the one instruction whose time could depend on a secret, as in
quadric-uov's NEON path. The Arm Architecture Reference Manual (DDI 0487 M.d, section B1.5.6 and
the operational information of each instruction) lists `TBL` among the data-independent-time
instructions, whose time must not depend on their operands while DIT is set, and with the feature
`constant-time` the operations on secrets run with DIT set (below). So are all the vector
instructions that the release build of the NEON code applies to secrets, as its assembly shows: the
sums of `y − A r` leave the vector registers through `UMOV`, written as assembly, because the
`FMOV` that LLVM chose there is not on the list. Without DIT the architecture makes no statement
about the timing of any instruction, so whether `TBL` takes the same time for all data is up to the
processor. On x86-64 processors with AVX2, detected at run time, the same operations use AVX2,
after MAYO-C's AVX2 build: the same tables, looked up with `VPSHUFB` (each table in both 128-bit
lanes), and built with `PSHUFB` on the constant tables, the exponent reduced by 15 with a compare
and a subtraction because `PSHUFB` takes sixteen entries. There `VPSHUFB` is the instruction whose
time could depend on a secret, as `PSHUFB` in quadric-uov: no feature of this crate asks x86-64
processors for data-independent timing, so whether it takes the same time for all data is up to the
processor. With AVX2 the sums of shifted m-vectors that make the linear system of signing (MAYO-C's
`m_compute_A_acc`) also move four words at a time, with shifts by public amounts, unpacks and XORs,
as the portable code does on single words. Elsewhere (other targets, and x86-64 without AVX2), and
for the products that the vector backends do not take, the product of a vector (an m-vector, a row
of the linear system of signing, a column of $`O`$) by a scalar $`c`$ adds the vector's multiples
by $`x`$, $`x^2`$ and $`x^3`$, computed once per vector by shifts and XORs, selected by masks of
the four bits of $`c`$. Scalar products select with masks, and the echelon form and the back
substitution of signing select their rows and columns with masks. The masks pass through an
optimization barrier (`core::hint::black_box`), so that the compiler, knowing a mask to be 0 or all
ones, cannot turn a select into a branch. The masks of the echelon form need it twice: with the
barrier only before the shift that spreads the sign bit, LLVM still made conditional selects on the
pivot count for AArch64 (rustc 1.100.1, seen in the assembly of the portable echelon form). With
both, the release builds for AArch64 and x86-64 have no conditional select or move on a secret in
key generation, expansion and signing, but for the result of the comparison of secret keys (checked
on 2026-12-01, again after the change to the masked products and after the NEON backend: the
conditional selects left on AArch64 test lengths, indices and the overlap of buffers in vectorized
loops, none a value from a vector register). The source multiplies no secret as an integer. The
reference's products multiply the bit planes of each limb by the integers $`c`$, $`cx`$, $`cx^2`$
and $`cx^3`$ and rely on multiplication taking a time independent of its operands.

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
They used at most 4,272 bytes of it on AArch64 macOS and 4,776 bytes on x86-64 Linux with AVX2
(signing with a compact key, rustc 1.100, measured in a new thread by filling the stack below the
caller with a pattern, the most of eight runs: on macOS the depth changes from run to run by up to
520 bytes, less after a first call in the same thread). Wiping is best effort: the compiler may copy
a secret where no wiped object reaches.

## Features

`std` and `zeroize` are on by default, `constant-time` is off since it costs time, and `signature`
is off since it adds a dependency:

* `std`: the standard library, which detects at run time AVX2 and AES-NI on x86-64, the AES
  instructions on AArch64, and DIT (side-channel-toolkit's `std`). Without it the crate is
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
  sponges (`shake/zeroize`). Explicit calls (`Zeroize::zeroize`) and the `Zeroizing` encodings that
  the API returns wipe either way, so that no type depends on the feature.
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

Apple M4, macOS 27.2.1, 2026-12-04. Rust: rustc 1.100.1, the median of criterion's point estimates
over three runs per build, the builds alternated with the C builds
(`cargo bench -p quadric-mayo --bench mayo -- --warm-up-time 2 --measurement-time 4`, with
`--features constant-time` for the second column). C: the medians of 200 calls of each function of
the package's `ref` and `neon` builds, as its CMake files configure them with Apple clang 21.0.0
(`-O3 -mcpu=apple-m1`, AES with the ARMv8 instructions in both), and their median over the same
three runs (`sh tools/bench/bench_ref.sh <MAYO> <scratch>`). The desktop was running (load average
3.1 to 8.4 when a build started). For every build and operation two of the three runs agree within
7.1 %, and all three within 150 % (one disturbed run).

| MAYO_1 | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 27.1 µs | 25.4 µs | 245.2 µs | 31.5 µs |
| expansion of the secret key | 34.6 µs | 34.6 µs | 385.9 µs | 40.0 µs |
| expansion of the public key | 8.2 µs | 8.0 µs | 14.8 µs | 15.6 µs |
| signing (compact key) | 72.9 µs | 74.2 µs | 732.0 µs | 98.0 µs |
| signing (expanded key) | 48.6 µs | 50.2 µs | 433.7 µs | 61.8 µs |
| verification (expanded key) | 17.9 µs | 18.1 µs | 141.2 µs | 39.1 µs |
| verification (compact key) | 26.1 µs | 26.0 µs | 154.2 µs | 54.8 µs |

| the NIST API | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| MAYO_1 key generation | 27.1 µs | 25.4 µs | 245.2 µs | 31.5 µs |
| MAYO_1 signing | 72.9 µs | 74.2 µs | 732.0 µs | 98.0 µs |
| MAYO_1 verification | 26.1 µs | 26.0 µs | 154.2 µs | 54.8 µs |
| MAYO_2 key generation | 22.7 µs | 22.6 µs | 304.5 µs | 28.0 µs |
| MAYO_2 signing | 38.0 µs | 38.1 µs | 298.2 µs | 54.3 µs |
| MAYO_2 verification | 13.8 µs | 13.7 µs | 82.7 µs | 31.1 µs |
| MAYO_3 key generation | 63.3 µs | 61.6 µs | 800.6 µs | 83.3 µs |
| MAYO_3 signing | 161.2 µs | 160.7 µs | 1,982.3 µs | 220.5 µs |
| MAYO_3 verification | 72.4 µs | 72.1 µs | 391.4 µs | 125.0 µs |
| MAYO_5 key generation | 147.8 µs | 144.0 µs | 2,007.2 µs | 196.7 µs |
| MAYO_5 signing | 327.1 µs | 324.6 µs | 4,433.4 µs | 440.6 µs |
| MAYO_5 verification | 154.5 µs | 151.4 µs | 515.7 µs | 256.6 µs |

The feature `constant-time` costs at most 3.9 % in the operations that it guards (signing MAYO_2
with an expanded key), about the spread of the runs: the operations that it leaves alone,
verification and the expansion of the public key, differ by up to 5.1 % between the two builds. Key
generation, the expansion of the secret key and signing take 7.0 to 16.4 times less time than in the
C reference, which uses the same algorithms with run-time parameters and multiplies bit planes by
integers, and 13 to 30 % less time than in the NEON build, whose products also look up tables in
vector registers. Verification takes 3.3 to 9.2 times less time than in the C reference and 1.66 to
2.66 times less than in the NEON build: since 0.1.5 the products add two table lookups with one
`EOR3`, and those of MAYO_1, MAYO_3 and MAYO_5 take the last limbs of two rows together. The
expansion of the public key, which multiplies nothing, takes 1.80 to 3.70 times less time than in
the C reference and 30 to 48 % less time than in the NEON build.

On x86-64 the crate was measured on an AMD EPYC (Zen 3, with VAES, without AVX-512) virtual
machine shared with other users, under a load average of 132 to 147, so the times are slower than
on an idle machine and only their ratios carry over (2026-12-09, rustc 1.100.0, gcc 13.3, the mean
of the medians of two alternated runs, the second in the reverse order, of the crate's own
benchmark, `--warm-up-time 2 --measurement-time 4`, and for the nine cells whose two runs differed
by more than 5 % the median of three more alternated runs). glibc's thresholds for `mmap` and for
trimming the heap were raised (`MALLOC_MMAP_THRESHOLD_=16777216`,
`MALLOC_TRIM_THRESHOLD_=67108864`): otherwise the large buffers of key generation and of the
expansions may go back to the system between calls, and the page faults that bring them back cost
there up to twice the time of an expansion of a public key, depending on the layout of the heap.
The columns: this crate with AVX2
and VAES, the same with the detection of AVX2 switched off (the portable products, with AES-NI),
which processors without AVX2 run, the `oqs` crate 0.11.0 (liboqs 0.13.0, MAYO-C of round 2 with
AVX2 and AES through OpenSSL), and the round-3 package's `avx2` build with its CMake defaults
(`-march=native`, so VAES there too), the medians of 200 calls of each function
(`BUILD=avx2 sh tools/bench/bench_ref.sh <MAYO> <scratch>`). Round 2 has other parameters for
MAYO_1 and MAYO_2.

| x86-64, the NIST API | this crate | with AVX2 off | oqs (round 2) | MAYO-C AVX2 (round 3) |
|---|---|---|---|---|
| MAYO_1 key generation | 31.5 µs | 136.4 µs | 74.1 µs | 32.7 µs |
| MAYO_1 signing | 121.8 µs | 458.1 µs | 218.8 µs | 97.4 µs |
| MAYO_1 verification | 43.9 µs | 160.7 µs | 82.3 µs | 42.2 µs |
| MAYO_2 key generation | 30.0 µs | 131.5 µs | 39.0 µs | 25.6 µs |
| MAYO_2 signing | 59.6 µs | 188.8 µs | 106.9 µs | 49.9 µs |
| MAYO_2 verification | 20.9 µs | 66.4 µs | 21.9 µs | 15.9 µs |
| MAYO_3 key generation | 87.0 µs | 387.0 µs | 164.3 µs | 81.1 µs |
| MAYO_3 signing | 246.3 µs | 1,007.8 µs | 409.5 µs | 212.8 µs |
| MAYO_3 verification | 106.8 µs | 360.0 µs | 178.2 µs | 91.6 µs |
| MAYO_5 key generation | 243.7 µs | 908.9 µs | 367.0 µs | 208.0 µs |
| MAYO_5 signing | 519.4 µs | 2,202.3 µs | 1,013.0 µs | 506.1 µs |
| MAYO_5 verification | 242.1 µs | 704.8 µs | 397.9 µs | 214.3 µs |

With AVX2 these operations take 2.91 to 4.45 times less time than with AVX2 off. Against oqs, key
generation takes 1.30 to 2.35 times less time, signing 1.66 to 1.95 times less and verification
1.05 to 1.87 times less. The package's AVX2 build of round 3 is the faster in most of the table:
this crate takes 0.96 to 1.17 times its time for key generation, 1.03 to 1.25 for signing and
1.04 to 1.32 for verification. With expanded keys it takes 0.99 to 1.28 times the package's time to
sign and 0.92 to 1.29 to verify, the package ahead but for MAYO_5's signing and MAYO_3's and
MAYO_5's verification. The largest gap is the expansion of a public key of MAYO_3 and MAYO_5, 1.74
to 1.76 times the package's time: the package reads `P1` and `P2` in their packed layout, where this
crate copies their m-vectors into whole limbs, as its kernels read them.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the MAYO team (Apache-2.0), see [`NOTICE`](NOTICE).
