# quadric-mayo

The MAYO signature scheme in the version of round 3 of NIST's call for additional digital
signature schemes, in Rust, for the parameter sets over GF(16) MAYO_1
$`(n, m, o, k) = (88, 80, 8, 10)`$, MAYO_2 $`(86, 64, 13, 5)`$, MAYO_3 $`(118, 108, 10, 11)`$ and
MAYO_5 $`(154, 142, 12, 12)`$. Signatures, keys and their encodings are byte for byte those of the
reference implementation of the round-3 submission package (`MAYO/Reference_Implementation`,
MAYO-C), with the changes of round 3: the linear term $`\Lambda`$ of the verification equation, the
MDS whipping schedules and the new parameters of MAYO_1 and MAYO_2.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.1, not audited.

| set | secret key | public key | signature | expanded secret key | expanded public key |
|---|---|---|---|---|---|
| MAYO_1 | 24 B | 1,456 B | 464 B | 155,544 B | 156,640 B |
| MAYO_2 | 24 B | 2,928 B | 239 B | 117,299 B | 119,712 B |
| MAYO_3 | 32 B | 2,986 B | 681 B | 376,736 B | 379,134 B |
| MAYO_5 | 40 B | 5,554 B | 964 B | 842,739 B | 847,385 B |

```toml
[dependencies]
quadric-mayo = "0.1"
```

## Usage

```rust
use quadric_mayo::{Params, keygen};
use rand::rngs::OsRng;

let pair = keygen(&Params::MAYO_1, &mut OsRng);       // one 24-byte request for the seed
let sig = pair.secret.sign(b"message", &mut OsRng)?;  // one 24-byte request for R
assert!(pair.public.verify(b"message", &sig));

// to sign many messages, expand the secret key once, and to verify many signatures, the public key
let esk = pair.secret.expand();
let epk = pair.public.expand();
let sig = esk.sign(b"another message", &mut OsRng)?;
assert!(epk.verify(b"another message", &sig));
# Ok::<(), quadric_mayo::Error>(())
```

The compact keys `SecretKey` and `PublicKey` are those of the NIST API. Beyond it:
`ExpandedSecretKey` and `ExpandedPublicKey` encode and decode the expanded keys of the
specification (`seed_sk ‖ O ‖ P1 ‖ L` and `P1 ‖ P2 ‖ P3`), `sign_with_randomness` signs with a
given randomizer `R`, deterministically with `R` all zeros as the specification allows, and every
randomized function takes the caller's generator (the `rand_core` 0.6 traits).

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
* **Products**: each product of signing, key generation and verification (`P1 O`,
  `Oᵀ (P1 O + P2)`, `(P1 + P1ᵀ) O`, `P1 Vᵀ`, `P1ᵀ Vᵀ`, `V W`, `Wᵀ O`, `Λ O`, `O x` and
  `S P Sᵀ`) against the matrices written out, for the four parameter sets. On AArch64, each NEON
  kernel against the portable one (key generation, the expansion, both paths of signing,
  verification and `y − A r`), every table of two scalars against the scalar products, and the NEON
  echelon form against the portable one on random matrices, also of rank below `m`, with a zero
  column and sparse. On x86-64 with AVX2 the same for each AVX2 kernel, table and the AVX2 echelon
  form (skipped, with a note, where the processor lacks AVX2, as under Rosetta).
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
On AArch64 the products of m-vectors by scalars, `y − A r` and the echelon form use NEON, after
MAYO-C's NEON build: table lookups in vector registers (`TBL`), the table of two scalars $`a, b`$
holding $`ai \mid (bi) \ll 4`$ in byte $`i`$. The tables are built without loads at addresses that
depend on a scalar and without multiplications, as $`ai = x^{\log a + \log i}`$ with `TBL` on
constant tables in registers (MAYO-C's NEON build uses `PMUL` there). So `TBL` is the one
instruction whose time could depend on a secret, as in quadric-uov's NEON path. The Arm
Architecture Reference Manual (DDI 0487 M.d, section B1.5.6 and the operational information of each
instruction) lists `TBL` among the data-independent-time instructions, whose time must not depend
on their operands while DIT is set, and with the feature `constant-time` the operations on secrets
run with DIT set (below). So are all the vector instructions that the release build of the NEON
code applies to secrets, as its assembly shows: the sums of `y − A r` leave the vector registers
through `UMOV`, written as assembly, because the `FMOV` that LLVM chose there is not on the list.
Without DIT the architecture makes no statement about the timing of any instruction, so whether
`TBL` takes the same time for all data is up to the processor. On x86-64 processors with AVX2,
detected at run time, the same operations use AVX2, after MAYO-C's AVX2 build: the same tables,
looked up with `VPSHUFB` (each table in both 128-bit lanes), and built with `PSHUFB` on the
constant tables, the exponent reduced by 15 with a compare and a subtraction because `PSHUFB` takes
sixteen entries. There `VPSHUFB` is the instruction whose time could depend on a secret, as
`PSHUFB` in quadric-uov: no feature of this crate asks x86-64 processors for data-independent
timing, so whether it takes the same time for all data is up to the processor. Elsewhere (other
targets, and x86-64 without AVX2), and for the products that the vector backends do not take, the
product of a vector (an m-vector, a row of the linear system of signing, a column of $`O`$) by a
scalar $`c`$ adds the vector's multiples by $`x`$, $`x^2`$ and $`x^3`$, computed once per vector by
shifts and XORs, selected by masks of the four bits of $`c`$. Scalar products select with masks,
and the echelon form and the back substitution of signing select their rows and columns with masks.
The masks pass through an optimization barrier (`core::hint::black_box`), so that the compiler,
knowing a mask to be 0 or all ones, cannot turn a select into a branch. The masks of the echelon
form need it twice: with the barrier only before the shift that spreads the sign bit, LLVM still
made conditional selects on the pivot count for AArch64 (rustc 1.100.1, seen in the assembly of the
portable echelon form). With both, the release builds for AArch64 and x86-64 have no conditional
select or move on a secret in key generation, expansion and signing, but for the result of the
comparison of secret keys (checked on 2026-12-01, again after the change to the masked products and
after the NEON backend: the conditional selects left on AArch64 test lengths, indices and the
overlap of buffers in vectorized loops, none a value from a vector register). The source multiplies
no secret as an integer. The reference's products multiply the bit planes of each limb by the
integers $`c`$, $`cx`$, $`cx^2`$ and $`cx^3`$ and rely on multiplication taking a time independent
of its operands.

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
then overwrite 16 KiB of stack below their frames, which held copies of secrets that no type owns.
They used at most 3,984 bytes of it on AArch64 macOS (signing with a compact key, rustc 1.100.1,
measured by filling the stack below the caller with a pattern). Wiping is best effort: the compiler
may copy a secret where no wiped object reaches.

## Features

`zeroize` is on by default, and `constant-time` is off since it costs time:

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

## Performance

Apple M4, macOS 27.2.1, 2026-12-01. Rust: rustc 1.100.1, the median of criterion's point estimates
over three runs per build, the builds alternated with the C builds
(`cargo bench -p quadric-mayo --bench mayo -- --warm-up-time 2 --measurement-time 4`, with
`--features constant-time` for the second column). C: the medians of 200 calls of each function of
the package's `ref` and `neon` builds, as its CMake files configure them with Apple clang 21.0.0
(`-O3 -mcpu=apple-m1`, AES with the ARMv8 instructions in both), and their median over the same
three runs (`sh tools/bench/bench_ref.sh <MAYO> <scratch>`). The desktop was running (load average
2.7 to 7.3 when a build started). For every build and operation two of the three runs agree within
3.4 %, and all three within 125.8 %.

| MAYO_1 | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 25.5 µs | 26.6 µs | 242.5 µs | 30.0 µs |
| expansion of the secret key | 34.6 µs | 35.2 µs | 387.1 µs | 38.2 µs |
| expansion of the public key | 8.0 µs | 8.2 µs | 14.9 µs | 15.0 µs |
| signing (compact key) | 88.3 µs | 89.6 µs | 731.0 µs | 93.4 µs |
| signing (expanded key) | 57.7 µs | 59.2 µs | 429.3 µs | 58.2 µs |
| verification (expanded key) | 24.4 µs | 24.5 µs | 141.8 µs | 36.9 µs |
| verification (compact key) | 32.4 µs | 32.8 µs | 157.9 µs | 51.7 µs |

| the NIST API | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| MAYO_1 key generation | 25.5 µs | 26.6 µs | 242.5 µs | 30.0 µs |
| MAYO_1 signing | 88.3 µs | 89.6 µs | 731.0 µs | 93.4 µs |
| MAYO_1 verification | 32.4 µs | 32.8 µs | 157.9 µs | 51.7 µs |
| MAYO_2 key generation | 25.1 µs | 25.5 µs | 295.6 µs | 27.6 µs |
| MAYO_2 signing | 43.2 µs | 44.0 µs | 300.5 µs | 54.1 µs |
| MAYO_2 verification | 15.3 µs | 15.4 µs | 82.8 µs | 30.9 µs |
| MAYO_3 key generation | 71.2 µs | 72.5 µs | 812.2 µs | 84.0 µs |
| MAYO_3 signing | 189.5 µs | 192.2 µs | 1,974.6 µs | 222.0 µs |
| MAYO_3 verification | 86.2 µs | 86.7 µs | 391.6 µs | 127.4 µs |
| MAYO_5 key generation | 169.1 µs | 172.1 µs | 2,022.4 µs | 199.8 µs |
| MAYO_5 signing | 383.7 µs | 387.3 µs | 4,431.1 µs | 446.8 µs |
| MAYO_5 verification | 178.2 µs | 180.5 µs | 519.7 µs | 258.5 µs |

The feature `constant-time` costs at most 4.4 % in the operations that it guards (the expansion of
the secret key of MAYO_5), about the spread of the runs: the operations that it leaves alone,
verification and the expansion of the public key, differ by up to 6.4 % between the two builds. Key
generation, the expansion of the secret key and signing take 5.9 to 14.2 times less time than in
the C reference, which uses the same algorithms with run-time parameters and multiplies bit planes
by integers, and 1 to 20 % less time than in the NEON build, whose products also look up tables in
vector registers. Verification takes 2.9 to 7.8 times less time than in the C reference and 1.37 to
2.16 times less than in the NEON build. The expansion of the public key, which multiplies nothing,
takes 1.86 to 4.08 times less time than in the C reference and 35 to 46 % less time than in the
NEON build.

On x86-64 the crate was measured on an AMD EPYC (Zen 3) virtual machine shared with other users,
under a load average of 120 to 252, so the times are slower than on an idle machine and only their
ratios carry over (2026-12-02, rustc 1.100.0, the median of three alternated runs of criterion,
`--warm-up-time 2 --measurement-time 4`, in a benchmark crate outside this repository that calls
the public API). The columns: this crate with AVX2 and AES-NI, the same with the detection of AVX2
switched off (the portable products, with AES-NI), which processors without AVX2 run, and the `oqs`
crate 0.11.0 (liboqs 0.13.0, MAYO-C of round 2 with AVX2 and AES through OpenSSL). Round 2 has
other parameters for MAYO_1 and MAYO_2.

| x86-64, the NIST API | this crate | with AVX2 off | oqs (round 2) |
|---|---|---|---|
| MAYO_1 key generation | 63.2 µs | 173.5 µs | 73.6 µs |
| MAYO_1 signing | 149.6 µs | 460.9 µs | 216.6 µs |
| MAYO_1 verification | 51.3 µs | 152.7 µs | 81.7 µs |
| MAYO_2 key generation | 35.6 µs | 138.8 µs | 38.8 µs |
| MAYO_2 signing | 76.5 µs | 189.9 µs | 105.2 µs |
| MAYO_2 verification | 26.2 µs | 65.6 µs | 21.4 µs |
| MAYO_3 key generation | 106.1 µs | 385.5 µs | 162.1 µs |
| MAYO_3 signing | 298.0 µs | 1,011.4 µs | 400.8 µs |
| MAYO_3 verification | 125.2 µs | 354.4 µs | 177.1 µs |
| MAYO_5 key generation | 284.6 µs | 913.5 µs | 367.6 µs |
| MAYO_5 signing | 612.0 µs | 2,201.3 µs | 999.8 µs |
| MAYO_5 verification | 279.2 µs | 697.0 µs | 400.1 µs |

With AVX2 every operation takes 2.5 to 4.6 times less time than with AVX2 off, the ones with the
expanded keys included. Against oqs, key generation takes 1.09 to 1.53 times less time, signing
1.34 to 1.63 times less and verification 1.41 to 1.59 times less, but for MAYO_2, whose
verification takes 1.22 times more: round 2's MAYO_2 has a smaller `v` and `k`.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the MAYO team (Apache-2.0), see [`NOTICE`](NOTICE).
