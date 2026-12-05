# quadric-uov

The UOV (unbalanced oil and vinegar) signature scheme in the version of round 3 of NIST's call
for additional digital signature schemes (the UOV specification, version 3.0), in Rust, for the
GF(256) parameter sets uov-Ip $`(n, m) = (119, 45)`$, uov-III $`(193, 72)`$ and uov-V
$`(259, 96)`$, in the classic, pkc and pkc-skc key formats. Signatures, keys and their encodings
are byte for byte those of the reference implementation of the round-3 package
(`UOV-R3/Reference_Implementation`). uov-Is (GF(16)) is not implemented.

Part of [quadric](https://github.com/votura-io/quadric), Rust implementations of multivariate
signature schemes. Version 0.1, not audited.

```toml
[dependencies]
quadric-uov = "0.1"
```

## Usage

```rust
use quadric_uov::{Params, keygen};
use rand::rngs::OsRng;

let pair = keygen(&Params::IP, &mut OsRng);           // one 32-byte request for the seed
let sig = pair.secret.sign(b"message", &mut OsRng)?;  // one 16-byte request for the salt
let pk = pair.public.expand();                        // P1 ‖ P2 from the seed, then P3
assert!(pk.verify(b"message", &sig));
# Ok::<(), quadric_uov::Error>(())
```

Beyond the NIST API: `PublicKey::row` and `PublicKey::entry` give the coefficients of the public
map, `PublicKey::eval` evaluates it, `SecretKey::sign_with_salt` signs deterministically,
`CompressedSecretKey` signs from the 32-byte seed of the pkc-skc format with `S` left implicit, as
the package does, in far less time than expanding the key first, and every randomized function
takes the caller's generator (the `rand_core` 0.6 traits).

## What is tested

* **Known answers** (`tests/kat.rs`): all 100 vectors of the NIST generator for each of the nine
  variants, 900 in all. Every vector checks the SHA-256 of the public key and of the secret key in
  the variant's format, the full signature, for pkc-skc also the signature from the seed
  (`CompressedSecretKey`), its decoding and its verification. The tests replay the NIST AES-256 CTR
  DRBG (`tests/support/mod.rs`). The vectors come from the reference code (`tools/kat/gen_kats.sh`,
  below).
* **The relations of key generation in dense form** (unit test): for a uov-Ip key,
  $`P^{(3)}_e = \mathrm{Upper}(O^\top P^{(1)}_e O + O^\top P^{(2)}_e)`$ and
  $`S_e = (P^{(1)}_e + P^{(1)\top}_e)\, O + P^{(2)}_e`$ recomputed with dense matrices from the
  encodings, and $`P`$ vanishing on the oil space.
* **Refusals** (`tests/negative.rs`): every byte of a signature flipped (under both forms of the
  public key), another message, salt or key, the zero vector, encodings of the wrong length, an
  inconsistent decoded secret key, and a secret key with $`S = 0`$, whose 256 systems are all
  singular (`Error::SigningFailed`).
* **The expansion of `P1 ‖ P2`** (unit tests): the AES instructions (AArch64, AES-NI) against the
  `aes` crate and single encryptions of the counter blocks, for 24 keys, lengths around groups of
  eight blocks, pieces of any length and any starting offset, and the FIPS 197 block. The public
  map of the compressed key, whose rows verification expands one at a time, equals that of the
  expanded key at random points of every set.
* **Field arithmetic**: every product of GF(256) against schoolbook multiplication, every inverse
  and square, the FIPS 197 products, the tables that the elimination builds in registers for every
  scalar, and the NEON and SSSE3 paths equal to the portable ones at every length (the SSSE3 path
  tested as x86-64 code under Rosetta 2 on Apple silicon). Under AddressSanitizer
  (`RUSTFLAGS=-Zsanitizer=address cargo +nightly test -p quadric-uov --target aarch64-apple-darwin`)
  the vector paths stay inside their inputs.
* **Linear systems** (unit test): the vector elimination against the reference's, for 1 to 96
  unknowns (the three sets, one vector a row and more), on random systems, systems with zero pivots
  that rows below repair, sparse ones and singular ones: both refuse the same systems and agree on
  the solutions of the others.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing, signing from the seed, the
  public map at a secret point, the verification of a secret signature with both forms of the
  public key, the expansion of a secret seed and the comparison of secret keys, for the three
  parameter sets, under Valgrind's Memcheck with every secret marked undefined. CI runs it with the
  feature `constant-time` on x86-64 Linux (the SSSE3 path) and arm64 Linux (NEON), and Memcheck
  must report nothing.

## Provenance of the known answers

```text
sh tools/kat/gen_kats.sh ~/Downloads/UOV-R3/Reference_Implementation <scratch dir>
```

The script copies the reference code into the scratch directory and builds there, with clang and
OpenSSL 3. For each variant it compiles `tools/kat/kat_digest.c`, which draws exactly the
randomness of the package's `PQCgenKAT_sign.c` but prints digests of the keys (the full `.rsp`
files of uov-III and uov-V would exceed a gigabyte). For the three uov-Ip variants it also runs
`PQCgenKAT_sign` itself and checks that both agree on all 100 vectors (`tools/kat/check_rsp.py`).
`tools/kat/compact.py` then replaces each message by its SHA-256 and keeps the signature of the
signed message. Generated on 2026-11-24 with Apple clang 21.0.0 and OpenSSL 3 from Homebrew.

## Side channels

With the feature `constant-time`, no branch and no memory address depends on a secret: the key, the
vinegar vectors, the linear systems of signing, or a signature that its holder keeps secret and
evaluates with the public map. The scalar field arithmetic is that of the reference, and the
Gaussian elimination that of the package's NEON build: rows padded to whole vectors, the pivot
search under masks, and the multiples of the pivot row subtracted sixteen bytes at a time. Vector
products use table lookups in registers, not memory: NEON's `TBL` on AArch64, and SSSE3's `PSHUFB`
on x86-64, which the baseline target lacks and which is therefore detected at run time. The
elimination builds the table of each multiplier in registers too, with `PMUL` and `TBL` on AArch64
(as the package's NEON build) and with masks of the bits of each index and `PSHUFB` on x86-64.
Everything else multiplies without tables, eight bytes at a time in a `u64`: inputs shorter than
sixteen bytes, and the whole portable path of other targets, whose elimination is the reference's.
The masks that select the multiples of a vector pass through an optimization barrier
(`core::hint::black_box`): without it, LLVM turned the mask of the top bit of the scalar into a
branch on x86-64, as its assembly showed. Secret keys compare without an early exit (`subtle`).

Key generation, the expansion of a secret seed, signing and the comparison of secret keys run with
Arm's DIT set where the processor has it (side-channel-toolkit's `dit`: FEAT_DIT known at compile
time on `aarch64-apple-darwin`, detected at run time elsewhere), followed by a speculation barrier,
and restored on return. With DIT set, Arm requires the time of every data-independent-time
instruction not to depend on its data (Arm Architecture Reference Manual, DDI 0487 M.d, section
B1.5.6 and the operational information of each instruction), and every instruction that these
operations apply to secrets is one, `TBL` included: the vector instructions, the moves, loads,
stores and arithmetic of general-purpose registers, and the SHA3 instructions of SHAKE256, as the
assembly of the release build for aarch64-apple-darwin showed (checked on 2026-12-01, and again on
2026-12-04 for the vector elimination, whose `PMUL`, `SHL` and `LD1R` are data-independent-time
instructions too). The build also uses instructions outside that list, `UDIV` on lengths, `FMOV` in
the key schedule of AES for the public seed and branches on counters, but only on public values. On
Apple's M3 DIT also turned off the data memory-dependent prefetcher in the measurements of the
GoFetch authors (USENIX Security 2024). A guard costs about 31 ns on the M4, a nested one 1 ns.
Without DIT, whether `TBL` takes the same time for all data is up to the processor.

Signing retries exactly when a linear system is singular, which reveals the number of attempts,
as in the reference. Memcheck checks the build that it runs, on the inputs that it runs: it does
not see instructions whose time depends on their operands, or the microarchitecture.

The secrets are wiped on drop, eight bytes at a time where `zeroize` writes one, and sixteen per
multiplication table (side-channel-toolkit's `wipe`): the secret key over its whole allocation, the
compressed secret key and the `O` it expands to sign, the vinegar vector and its tables, the linear
systems and their solution, the sponge that holds the secret seed, and the tables and partial sums
of the public map, evaluated at a point that may be secret. Key generation, the expansion of a seed
and signing then overwrite 8 KiB of stack below their frames, about three times what they use (at
most 2,528 bytes, signing from the seed on AArch64), which held copies of secrets that no type
owns.
Wiping is best effort: the compiler may copy a secret where no wiped object reaches.

## Features

`zeroize` is on by default, and `constant-time` is off since it costs time:

* `constant-time`: the measures that cost time. These are Arm's DIT around the computations on
  secrets, the masked pivot search of the Gaussian elimination, the comparison of secret keys
  without an early exit, and the products without tables of the portable path (inputs shorter than
  sixteen bytes, and every product on targets with neither NEON nor SSSE3, whose elimination is the
  reference's). Without it no guard sets DIT, the elimination adds rows below a zero pivot only
  until it is not zero, keys compare with early exits, and the portable products read 32-byte
  tables at addresses given by the data. The vector paths, the scalar product and inverse, and the
  barriers on masks stay. Enable it wherever an attacker can time the signer.
* `zeroize`: the wiping that happens by itself. It covers the drop of the secret key and of the
  temporaries of signing, the overwriting of the stack after key generation, the expansion of a
  seed and signing, and the sponge (`shake/zeroize`). Explicit calls (`Zeroize::zeroize`) and the
  `Zeroizing` encodings that the API returns wipe either way, so that no type depends on the
  feature.
* `ctgrind`: side-channel-toolkit's Valgrind client requests, for `tests/ctgrind.rs`. Without it
  the hooks compile to nothing.

## Performance

Apple M4 (performance cores). Rust: macOS 27.2.1, rustc 1.100.1, 2026-12-04, the median of
criterion's point estimates over three runs per build, the builds alternated with each other
(`cargo bench -p quadric-uov --bench uov -- uov-Ip`, with `--features constant-time` for the
second column), with the desktop running (load average 2.3 to 10.9). For every build and operation
two of the three runs agree within 1.4 %, and all three within 38 % (one disturbed run). C: three
runs right after, each the median of 50 key generations and 2000 signatures and verifications of
the package's reference and NEON implementations, Apple clang 21.0.0 `-O3`
(`sh tools/bench/bench_ref.sh <UOV-R3> <scratch>` builds them).

| uov-Ip | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 536.7 µs | 511.7 µs | 13,699 µs | 450.0 µs |
| signing (expanded key) | 13.5 µs | 15.6 µs | 217.9 µs | 13.8 µs |
| signing from the seed (pkc-skc) | 56.7 µs | 57.4 µs | 2,362 µs | 57.8 µs |
| verification (expanded key) | 9.0 µs | 8.7 µs | 32.4 µs | 13.3 µs |
| verification (compressed key) | 22.8 µs | 21.8 µs | 1,801 µs | 28.1 µs |
| expansion of the public key | 15.0 µs | 14.6 µs |  |  |

The C reference is portable C with a software AES. The NEON build uses the AES instructions, like
this crate. Signing with the expanded key takes about as long as in the NEON build, whose Gaussian
elimination this crate follows since 0.1.2, and so does signing from the seed
(`CompressedSecretKey`, since 0.1.3), which leaves `S` implicit as the NEON build does. Since 0.1.4
the expansion of `P1 ‖ P2` runs on the AES instructions with the counter blocks in registers and
goes straight into the rows of the key, and verification with the compressed key expands one row
at a time without storing the expanded key: it takes 1.23 times less time than in the NEON build.
The feature `constant-time` costs signing about 16 %, and the other operations differ by up to 5 %
either way between the two builds, about the spread of the runs. Key generation takes 1.2 times as
long as in the NEON build, and verification with the expanded key 1.47 times less.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the UOV team (CC0 or Apache-2.0), see [`NOTICE`](NOTICE).
