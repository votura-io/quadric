# quadric-uov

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
quadric-uov = "0.2"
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
* **The expansion of `P1 ‖ P2`** (unit tests): the AES instructions (AArch64, AES-NI, VAES)
  against the `aes` crate and single encryptions of the counter blocks, for 24 keys, lengths around
  groups of eight blocks, pieces of any length and any starting offset, and the FIPS 197 block. The public
  map of the compressed key, whose rows verification expands one at a time, equals that of the
  expanded key at random points of every set.
* **Field arithmetic**: every product of GF(256) and of GF(16) against schoolbook multiplication,
  every inverse and square, the FIPS 197 products, the tables that the backends build in registers
  for every scalar of both fields, and the sums of products of every backend of the processor
  (NEON, AVX2, SSSE3) equal to the schoolbook ones in both fields for every width up to 300 bytes,
  rows of entries and rows of longer rows, with tables and with scalars, several outputs over the
  same entries, and the row operations of the elimination for every scalar. The packing of GF(16)
  elements both ways. The SSSE3 path also runs as x86-64 code under Rosetta 2 on Apple silicon, the
  AVX2 path on an AMD EPYC. Under AddressSanitizer
  (`RUSTFLAGS=-Zsanitizer=address cargo +nightly test -p quadric-uov --target aarch64-apple-darwin`)
  the vector paths stay inside their inputs.
* **The matrix operations** (unit test): `S` with and without `P3`, `P3`, both linear parts of
  signing and the vinegar part, the same bytes on every backend as on the portable one, for the
  four sets.
* **Linear systems** (unit test): the vector elimination against the reference's, for 1 to 96
  unknowns over GF(256) and 1 to 64 over GF(16) (the sets, one vector a row and more), on random
  systems, systems with zero pivots that rows below repair, sparse ones and singular ones: both
  refuse the same systems and agree on the solutions of the others.
* **Constant time** (`tests/ctgrind.rs`): key generation, signing, signing from the seed, the
  public map at a secret point, the verification of a secret signature with both forms of the
  public key, the expansion of a secret seed and the comparison of secret keys, for the four
  parameter sets, under Valgrind's Memcheck with every secret marked undefined. CI runs it with the
  feature `constant-time` on x86-64 Linux (the AVX2 path, and with
  `--cfg quadric_uov_backend="ssse3"` and `"portable"` the other two) and arm64 Linux (NEON, and
  the portable path), and Memcheck must report nothing. CI also runs the tests and the known
  answers on each of these paths, and builds the crate without `std` for `aarch64-unknown-none`,
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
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
Gaussian elimination that of the package's NEON build: rows padded to whole vectors, the pivot
search under masks, and the multiples of the pivot row subtracted a vector at a time. Vector
products use table lookups in registers, not memory: NEON's `TBL` on AArch64, and on x86-64 AVX2's
`VPSHUFB` (32 bytes) or else SSSE3's `PSHUFB` (16 bytes), which the baseline target lacks and which
are therefore detected at run time (with the feature `std`, otherwise used where the target enables
them). Inputs that do not fill a vector are copied into a zeroed
buffer first. The elimination and the tables of the products build the table of each scalar in
registers too, with `PMUL` and `TBL` on AArch64 (as the package's NEON build) and with masks of
the bits of each index and `PSHUFB` on x86-64. Over GF(16) the crate keeps one element a byte, so
the products of uov-Is look each byte up once, by itself, where those of GF(256) look up its two
nibbles, and the table of a GF(16) scalar is built the same ways, its carry-less products reduced
modulo x⁴ + x + 1 by one more `TBL` on AArch64. The portable path of other targets multiplies
without tables, eight bytes at a time in a `u64`, and its elimination is the reference's.
`RUSTFLAGS='--cfg quadric_uov_backend="portable"'` forces that path, and the `aes` crate, on every
target, and `"ssse3"` keeps x86-64 from AVX2 and VAES: a configuration of the final build, for
testing these paths on processors that have more. The masks that select the multiples of a vector
pass through an optimization barrier
(`core::hint::black_box`): without it, LLVM turned the mask of the top bit of the scalar into a
branch on x86-64, as its assembly showed. Secret keys compare without an early exit (`subtle`).

Key generation, the expansion of a secret seed, signing and the comparison of secret keys run with
Arm's DIT set where the processor has it (side-channel-toolkit's `dit`: FEAT_DIT known at compile
time on `aarch64-apple-darwin`, detected at run time elsewhere with the feature `std`), followed
by a speculation barrier, and restored on return. With DIT set, Arm requires the time of every data-independent-time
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
and signing then overwrite 8 KiB of stack below their frames, two and a half to three times what
they use (at most 3,064 bytes, signing uov-Is from the seed on x86-64 with AVX2, and 2,896 on
AArch64), which held copies of secrets that no type owns.
Wiping is best effort: the compiler may copy a secret where no wiped object reaches.

## Features

`std` and `zeroize` are on by default, and `constant-time` is off since it costs time:

* `std`: the standard library, which detects at run time AVX2, SSSE3, AES-NI and VAES on x86-64,
  the AES instructions on AArch64, and DIT (side-channel-toolkit's `std`). Without it the crate is
  `no_std` and needs only `alloc`, and it uses what the target enables at compile time, for
  example with `-C target-feature=+avx2,+aes`. CI builds it for `aarch64-unknown-none` (NEON),
  `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* `constant-time`: the measures that cost time. These are Arm's DIT around the computations on
  secrets, the masked pivot search of the Gaussian elimination, the comparison of secret keys
  without an early exit, and the products without tables of the portable path (every product on
  targets with neither NEON nor SSSE3, whose elimination is the reference's, and `field::scale`). Without it no guard sets DIT, the elimination adds rows below a zero pivot only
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
* `signature` (off by default): the traits of the `signature` crate 3.0 (see Usage), with the
  crate re-exported as `quadric_uov::signature`. It needs `alloc` only, so it builds without `std`.

`Backend::selected()` tells which code multiplies on the running processor: `Neon`, `Avx2`, `Ssse3`
or `Portable`. To force the portable products, and the `aes` crate in place of the AES
instructions, build with `RUSTFLAGS='--cfg quadric_uov_backend="portable"'`, and `"ssse3"` keeps
x86-64 from AVX2 and VAES. It is a configuration of the final build, as the `aes` crate's
`--cfg aes_backend="soft"`, not a feature, so that no dependency can slow down every user of the
crate. The outputs are the same, and CI runs the known answers and the constant-time check with
each.

## Minimum Rust version

Rust 1.95 (`rust-version`), which CI tests next to the latest stable compiler. A new minimum is a
minor release (0.2 to 0.3 before 1.0), never a patch release, and only to a compiler that has been
stable for at least six months.

## Performance

Apple M4 (performance cores). Rust: macOS 27.2.1, rustc 1.100.1, 2026-12-05, the median of
criterion's point estimates over three runs per build, the builds alternated with each other
(`cargo bench -p quadric-uov --bench uov -- uov-Ip`, with `--features constant-time` for the
second column), with the desktop running (load average 3.1 to 5.8). For every build and operation
two of the three runs agree within 8.7 %, and all three within 39 % (one disturbed run). C: three
runs right after, each the median of 50 key generations and 2000 signatures and verifications of
the package's reference and NEON implementations, Apple clang 21.0.0 `-O3`
(`sh tools/bench/bench_ref.sh <UOV-R3> <scratch>` builds them).

| uov-Ip | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 340.3 µs | 330.5 µs | 13,806 µs | 455.7 µs |
| signing (expanded key) | 13.5 µs | 16.3 µs | 217.8 µs | 14.1 µs |
| signing from the seed (pkc-skc) | 44.4 µs | 45.7 µs | 2,385 µs | 57.9 µs |
| verification (expanded key) | 9.5 µs | 8.9 µs | 32.4 µs | 13.5 µs |
| verification (compressed key) | 24.0 µs | 22.1 µs | 1,829 µs | 28.5 µs |
| expansion of the public key | 15.3 µs | 14.2 µs |  |  |

The C reference is portable C with a software AES. The NEON build uses the AES instructions, like
this crate. Since 0.2.0 the products of key generation and of the expansion of a secret key take
each entry of `S`, and each row of `Oᵀ S`, as one sum in registers, two or four of them together
over the same entries of `P1` or `S`, so that each entry is loaded and split into nibbles once for
them.
Key generation takes 1.34 times less time than in the NEON build, signing from the seed 1.30
times less, and verification 1.43 (expanded key) and 1.19 (compressed key) times less. Signing with
the expanded key takes about as long, with the NEON build's Gaussian elimination. The feature
`constant-time` costs signing about 20 %, and the other operations differ by up to 8 % either way
between the two builds, about the spread of the runs.

uov-Is was measured the same way on 2026-12-09 (rustc 1.100.1, criterion `--warm-up-time 1
--measurement-time 3`, three runs of each build and of the C builds, alternated with each other,
load average 2.7 to 3.4). For every build and operation the three runs agree within 4.3 %, those
of the C builds within 9.8 %.

| uov-Is | this crate | with `constant-time` | C reference | C NEON |
|---|---|---|---|---|
| key generation | 586.6 µs | 590.4 µs | 7,289 µs | 794.0 µs |
| signing (expanded key) | 18.6 µs | 25.9 µs | 76.8 µs | 21.4 µs |
| signing from the seed (pkc-skc) | 65.7 µs | 73.5 µs | 2,472 µs | 71.2 µs |
| verification (expanded key) | 10.2 µs | 10.2 µs | 19.6 µs | 12.4 µs |
| verification (compressed key) | 31.6 µs | 31.9 µs | 2,256 µs | 30.5 µs |
| expansion of the public key | 25.3 µs | 25.9 µs |  |  |

Key generation takes 1.35 times less time than in the NEON build, signing 1.15 times less (1.08
from the seed) and verification with the expanded key 1.22 times less. Verification with the
compressed key takes 1.04 times as long, within the spread of the C runs. The feature
`constant-time` costs signing 39 % here (12 % from the seed).

On x86-64 the crate was measured on an AMD EPYC Milan (Zen 3) virtual machine shared with other
users, under a load average of 76 to 91, so the times are slower than on an idle machine and only
their ratios carry over (Ubuntu 24.04, rustc 1.100.0, 2026-12-05, the median of three
alternated runs per build, two of three within 2.2 % and all three within 9.8 %). The crate runs
AVX2 there, and VAES for the expansion of `P1 ‖ P2`. The C column is the package's AVX2 build
(gcc 13.3 `-O3 -mavx2 -maes`, the same `bench_ref.c`, OpenSSL 3.0 for randomness), and `oqs` the
`oqs` crate 0.11.0 (liboqs 0.13.0, the UOV of round 2, whose smaller parameters take about 17 to
24 % less work in key generation, an estimate from `v²·o·m`), both measured three times before
the runs of the crate.

| x86-64 | this crate | C AVX2 | oqs (round 2) |
|---|---|---|---|
| uov-Ip key generation | 700.9 µs | 828.5 µs | 921.0 µs |
| uov-Ip signing (expanded key) | 24.9 µs | 28.7 µs | 26.7 µs |
| uov-Ip signing from the seed | 79.9 µs | 129.3 µs | 470.9 µs |
| uov-Ip verification (expanded key) | 17.8 µs | 20.2 µs | 22.3 µs |
| uov-Ip verification (compressed key) | 40.1 µs | 53.4 µs | 65.0 µs |
| uov-III key generation | 3,942 µs | 4,519 µs | 3,906 µs |
| uov-III signing (expanded key) | 68.0 µs | 77.8 µs | 78.3 µs |
| uov-III signing from the seed | 252.1 µs | 395.7 µs | 2,506 µs |
| uov-III verification (expanded key) | 50.4 µs | 63.3 µs | 74.1 µs |
| uov-III verification (compressed key) | 126.0 µs | 215.6 µs | 269.7 µs |
| uov-V key generation | 9,909 µs | 12,595 µs | 10,201 µs |
| uov-V signing (expanded key) | 142.3 µs | 158.3 µs | 146.7 µs |
| uov-V signing from the seed | 499.2 µs | 822.1 µs | 5,670 µs |
| uov-V verification (expanded key) | 85.0 µs | 115.3 µs | 140.7 µs |
| uov-V verification (compressed key) | 257.6 µs | 485.4 µs | 582.0 µs |

For these three sets every operation takes less time than in the C AVX2 build, by 1.11 to 1.88
times, and than in `oqs` but the key generation of uov-III, within 1 % of it. 0.1.4, with
SSSE3 and AES-NI, took 3.2 to 5.4 times as long for key generation there, 1.26 to 1.44 times as
long for signing and 1.38 to 1.88 times as long for verification.

uov-Is on the same machine (2026-12-09, load average 141 to 157, two runs of each, alternated C,
this crate, this crate, C): key generation takes 1.28 times less time than in the C AVX2 build
(873 against 1,114 µs), but signing takes 1.34 times as long (36.7 against 27.4 µs, 1.06 times
from the seed), and verification 1.33 times as long with the expanded key (19.1 against 14.4 µs)
and 1.02 times with the compressed key. The package keeps the elements of GF(16) two a byte, so
its secret key takes half the memory of this crate's, which keeps them one a byte as its API
does.

## License

Copyright 2026 Votura. Licensed under the [Apache License, Version
2.0](https://github.com/votura-io/quadric/blob/main/LICENSE). The scheme is ported from the
reference implementation of the UOV team (CC0 or Apache-2.0), see [`NOTICE`](NOTICE).
