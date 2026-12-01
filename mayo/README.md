# quadric-mayo

The MAYO signature scheme in the version of round 3 of NIST's call for additional digital
signature schemes, in Rust, for the parameter sets over GF(16) MAYO_1
$`(n, m, o, k) = (88, 80, 8, 10)`$, MAYO_2 $`(86, 64, 13, 5)`$, MAYO_3 $`(118, 108, 10, 11)`$ and
MAYO_5 $`(154, 142, 12, 12)`$. Signatures, keys and their encodings are byte for byte those of the
reference implementation of the round-3 submission package (`MAYO/Reference_Implementation`,
MAYO-C), with the changes of round 3: the linear term $`\Lambda`$ of the verification equation, the
MDS whipping schedules and the new parameters of MAYO_1 and MAYO_2.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.1, not yet released, not audited.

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
  products of m-vectors by a scalar, by $`x`$ and by $`x^{-1}`$, the weighted sums of bins, the
  transposition of 16 × 16 nibbles, the encodings, and AES-128-CTR with an IV whose last word
  would carry under addition.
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

The arithmetic on secrets is the reference's branch-free code in every build. The products of
m-vectors by a scalar multiply the four bit planes of each 64-bit limb by the integers $`c`$,
$`cx`$, $`cx^2`$ and $`cx^3`$, scalar products select with masks, and the echelon form and the back
substitution of signing select their rows and columns with masks. No memory address depends on a
secret. The masks and the factors pass through an optimization barrier (`core::hint::black_box`),
so that the compiler, knowing a mask to be 0 or all ones, cannot turn a select into a branch. The
masks of the echelon form need it twice: with the barrier only before the shift that spreads the
sign bit, LLVM still made conditional selects on the pivot count for AArch64 (rustc 1.100.1, seen
in the assembly). With both, the release builds for AArch64 and x86-64 have no conditional select
or move on a secret in key generation, expansion and signing, but for the result of the
comparison of secret keys (checked on 2026-12-01). The
products rely on integer multiplication taking a time independent of its operands, as the
reference does, which Arm's DIT guarantees on the AArch64 processors that have it.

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

Apple M4 (performance cores), macOS 27.2.1, 2026-12-01. Rust: rustc 1.100.1, the mean of
criterion's point estimates over two runs per build, the builds alternated with the C builds
(`cargo bench -p quadric-mayo --bench mayo -- --warm-up-time 2 --measurement-time 4`, with
`--features constant-time` for the second column). C: the medians of 200 calls of each function of
the package's `ref` and `neon` builds, as its CMake files configure them with Apple clang 21.0.0
(`-O3 -mcpu=apple-m1`, AES with the ARMv8 instructions in both), over the same two runs
(`sh tools/bench/bench_ref.sh <MAYO> <scratch>`). The desktop was running (load average 2.5 to
5.1), and the two runs of each build agree within 4.3 %. They predate the second barrier on the
masks of the echelon form (above), with which signing measured within 1 % of these figures.

| MAYO_1 | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 142.5 µs | 143.2 µs | 238.0 µs | 29.9 µs |
| expansion of the secret key | 213.3 µs | 210.8 µs | 375.5 µs | 38.1 µs |
| expansion of the public key | 25.0 µs | 25.1 µs | 14.8 µs | 14.7 µs |
| signing (compact key) | 453.0 µs | 459.5 µs | 714.0 µs | 91.4 µs |
| signing (expanded key) | 280.4 µs | 284.9 µs | 421.3 µs | 57.3 µs |
| verification (expanded key) | 174.3 µs | 176.3 µs | 140.0 µs | 36.3 µs |
| verification (compact key) | 198.9 µs | 200.8 µs | 154.3 µs | 51.0 µs |

| the NIST API | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| MAYO_1 key generation | 142.5 µs | 143.2 µs | 238.0 µs | 29.9 µs |
| MAYO_1 signing | 453.0 µs | 459.5 µs | 714.0 µs | 91.4 µs |
| MAYO_1 verification | 198.9 µs | 200.8 µs | 154.3 µs | 51.0 µs |
| MAYO_2 key generation | 169.7 µs | 170.1 µs | 286.3 µs | 27.3 µs |
| MAYO_2 signing | 195.8 µs | 198.5 µs | 292.7 µs | 53.8 µs |
| MAYO_2 verification | 94.1 µs | 93.7 µs | 79.5 µs | 30.7 µs |
| MAYO_3 key generation | 409.8 µs | 413.5 µs | 786.4 µs | 82.4 µs |
| MAYO_3 signing | 1,086.5 µs | 1,096.6 µs | 1,921.1 µs | 215.4 µs |
| MAYO_3 verification | 429.4 µs | 431.1 µs | 376.9 µs | 123.3 µs |
| MAYO_5 key generation | 1,007.3 µs | 1,010.1 µs | 1,946.1 µs | 192.6 µs |
| MAYO_5 signing | 2,418.4 µs | 2,447.9 µs | 4,355.7 µs | 434.3 µs |
| MAYO_5 verification | 556.6 µs | 555.1 µs | 503.2 µs | 250.8 µs |

The feature `constant-time` costs at most 4.5 % (signing with the expanded key of MAYO_5), mostly
less than the spread of the runs. Key generation, the expansion of the secret key and signing take
1.4 to 2.0 times less time than in the C reference, which uses the same algorithms with run-time
parameters, and 3.5 to 6.8 times more than in the NEON build, which multiplies with tables in
vector registers. Verification takes 1.1 to 1.3 times as long as in the C reference, and the
expansion of the public keys of MAYO_1 and MAYO_2, whose `m` is a multiple of 16, 1.7 and 1.9 times
as long (the other two sets take less time than the C reference).

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the MAYO team (Apache-2.0), see [`NOTICE`](NOTICE).
