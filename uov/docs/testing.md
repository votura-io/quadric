# quadric-uov: Testing

Part of the documentation of quadric-uov, whose
[README](https://github.com/votura-io/quadric/blob/main/uov/README.md) gives the overview.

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
  runs neither (see
  [Side channels](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md)). CI
  also runs the tests and the known answers on each of these paths, and builds the crate without
  `std` for `aarch64-unknown-none`, `thumbv7em-none-eabihf` and `x86_64-unknown-none`.
* **The instructions on secrets, x86** (`tools/doit/doit.py`): the audit of
  [Side channels](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md), of the
  builds for ten x86-64 target processors and three i686 ones, and of both default processors with
  one codegen unit and fat LTO, with and without `constant-time`, compiled and disassembled on any
  x86-64 Linux host. Its mode `--aarch64` checks AArch64 against Arm's data-independent-time
  instructions, compile only
  ([Side channels](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md)). CI
  runs both on every push with rustc 1.100.1, pinned, and every week, without blocking, with the
  latest stable rustc and after `cargo update`. On every push it also runs the tests of the AVX-512
  path and the known answers of uov-Ip and uov-Is on processors without AVX-512 under Intel's
  Software Development Emulator as a Sapphire Rapids (`sde64 -spr`), and every week all the known
  answers.
* **Targets other than x86 and AArch64, under QEMU** (`tools/qemu`): the unit tests, the refusals,
  the doctests and the first 20 vectors of each file of known answers on riscv64 and 32-bit Arm
  Linux (`riscv64gc-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`) in QEMU's user mode, and
  the first five vectors of each file on bare-metal 32-bit Arm (`thumbv6m-none-eabi` and
  `thumbv7m-none-eabi` on QEMU's MPS2 board with a Cortex-M3, `thumbv7em-none-eabihf` on the one
  with a Cortex-M4), with and without `constant-time`, in CI: the forms of the products, the masks
  and the barriers that these targets take
  ([Side channels](https://github.com/votura-io/quadric/blob/main/uov/docs/side-channels.md)), which
  run nowhere else. All 100 vectors of every file passed in user mode as well (2026-12-16).
* **The sites of these targets** (`tools/sites/sites.json`, the repository's `tools/sites`): CI's
  job `sites` builds the programs of the job `qemu` for `thumbv6m-none-eabi`, `thumbv7m-none-eabi`,
  `thumbv7em-none-eabihf` and `riscv64gc-unknown-linux-musl` again with line tables, with and
  without `constant-time`, on every push, and fails on a conditional branch, an `IT` block, a
  division, a long multiplication, a jump through a register, an indexed load or store or a call of
  the runtime's routines that divide, multiply, shift or compare at a line of the source that the
  records do not hold with the reason that it was read (586 lines by class, rustc 1.100.1). The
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
