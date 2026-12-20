# The instruction audit (x86-64, i686 and AArch64)

`doit.py` checks that every instruction that may take a secret in quadric-mayo's release builds is
on Intel's list of instructions whose time does not depend on their data operands
([`intel-doit.txt`](intel-doit.txt), from Intel's page of 2026-02-23), or, with `--aarch64`, among
the A64 instructions that the Arm Architecture Reference Manual calls data-independent-time
instructions ([`arm-dit.txt`](arm-dit.txt)), with the exceptions below. It builds
[`driver/`](driver/), a program that runs every operation on a secret key for the four parameter
sets (key generation from a seed and from a generator, the encodings, comparisons, clones and
explicit wipes of both forms of the secret key, its expansion, signing with each form from the
signer's randomness and from a generator, verification), once for each build, all with the
dependencies of the workspace's `Cargo.lock`:

- x86 (28 builds): the target `x86_64-unknown-linux-gnu` with `-C target-cpu` set to `x86-64`,
  `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`, `sapphirerapids`, `amdfam10`, `sandybridge`, `core2`
  and `bdver2` (the last two with instructions of their own pinned and not judged, below), the
  target `i686-unknown-linux-gnu` for its own CPU and with `-C target-cpu` set to `znver3` and
  `haswell`, all in the release profile as cargo's default (16 codegen units, no LTO), and
  `x86-64-lto`: the x86-64 target at its default CPU with one codegen unit and fat LTO, the
  configuration that many users choose for speed, whose inlining across crates gives other code.
  Each with the default features and with `constant-time`. Each build starts from an empty
  directory, as on AArch64.
- AArch64 (`--aarch64`, eight builds): the targets `aarch64-unknown-linux-gnu` and
  `aarch64-apple-darwin` at their default CPUs, each in the release profile and with one codegen
  unit and fat LTO (`aarch64-linux-lto`, `aarch64-apple-lto`), each with the default features and
  with `constant-time`. The builds compile only: in the release profile every crate is compiled to
  assembly, one file for each of its codegen units, and the script reads every file of the crates it
  audits. Each build starts from an empty directory, and the files must come from one compilation of
  each crate with all of its units present, so that no file of an earlier build is read. With LTO
  the driver is compiled as a static library (`cargo rustc --crate-type staticlib`), whose one
  module after LTO holds the code of every crate, and the script reads that file only. A scan that
  compiles with one codegen unit (`-C codegen-units=1` without LTO) reads other code than the
  release build's and misses what the release build does.

For x86 it runs on x86-64 Linux, whose GNU objdump output it parses (elsewhere it stops, unless
`--force`). It needs Python 3.11 or later (the standard library), cargo with both targets (`rustup
target add i686-unknown-linux-gnu`), a C library for i686 to link against (`gcc-multilib` on Ubuntu,
or a linker named for that target in a config file), and `objdump` and `nm` of binutils 2.36 or
later, which read Rust's symbols. For AArch64 it runs on Linux on any processor (no linker for the
targets is needed), with cargo and both targets (`rustup target add aarch64-unknown-linux-gnu
aarch64-apple-darwin`) and binutils' `c++filt` for Rust's v0 names.

## Running it

From the repository's root:

    python3 mayo/tools/doit/doit.py                  # the 28 x86 builds, one at a time
    python3 mayo/tools/doit/doit.py --jobs 4         # four builds at a time
    python3 mayo/tools/doit/doit.py --builds znver4 znver4+constant-time --lines
    python3 mayo/tools/doit/doit.py --list           # and the functions it reads and leaves out
    python3 mayo/tools/doit/doit.py --moves          # and the moves beyond the list, counted
    python3 mayo/tools/doit/doit.py --aarch64 --jobs 4   # the eight AArch64 builds

The builds go to `target/doit` (`--target-dir`), each into its own directory, which the script
empties first. It exits with 0 without a finding, with 1 on a finding (a change of the pinned sites
included), and with 2 if a build or a tool fails, if the rustc is not a stable release, if a
dependency does not come from the source that `Cargo.lock` names, if a build lacks one of the
functions that it must read (`REQUIRED`, `A64_REQUIRED_ALL`, `A64_REQUIRED`), if it read none, if a
label of an audited crate cannot be read (below), or if `allowed.json` cannot be read or written.
From an empty target directory the 28 x86 builds took 196 s on 16 cores of a shared AMD EPYC Milan
(load about 110, `--jobs 4`, the crates already downloaded, 2026-12-16), and the eight AArch64
builds 75 s there (cross-compiled: CI's `ubuntu-latest` can run them as they are, as can
`ubuntu-24.04-arm`) and 59 s on a Google Cloud c4a (Neoverse V2, 8 vCPUs, `--jobs 4`, an earlier
version).

The script resolves the toolchain that the caller chose once (the caller's `RUSTC`, or rustup's
proxy on the `PATH` in the caller's environment, `RUSTUP_TOOLCHAIN` and directory overrides
included) to the paths of its `rustc` and of the `cargo` beside it, prints them, and stops unless
that `rustc` is a stable release. Each build runs that `cargo` with the caller's environment less
the variables that change a build (`CARGO_*` but for those of cargo's home, network, HTTP,
registries, sources and terminal, `RUSTFLAGS`, `RUSTDOCFLAGS`, `RUSTC_BOOTSTRAP`,
`RUSTUP_TOOLCHAIN`, `__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS`, `RUSTC`, `RUSTDOC` and the
wrappers), with `RUSTC` set to that `rustc` and no compiler wrapper, both over any config file's
`build.rustc` and `build.rustc-wrapper`, with its flags in `CARGO_ENCODED_RUSTFLAGS`
(`-C target-cpu`, `-C symbol-mangling-version=v0`, whose names the script matches, and for AArch64
`--emit=asm,link`), with `--locked`, and with the profile pinned on the command line (`--config`:
`opt-level` 3, `codegen-units` 16, or 1 for the LTO builds, no LTO, or fat LTO for those, `panic`
unwind, no debug information but with `--lines`, `strip` none, no debug assertions and overflow
checks, not incremental), for the profile and for each crate that the audit reads, so that no config
file and no override for a package changes it. The driver is a member of the repository's workspace
(not a default one) and is built where it is: `cargo metadata --locked` of its manifest must name
the repository's root as the workspace's and the driver among its members, every package with a
source must be the lock's (name, version, source and checksum) and every path package a member, so
that a `[patch]` or a version from a config file stops the audit. Cargo hashes a member's path
relative to the workspace's root, so the builds, and the records of `allowed.json`, are the same in
every directory: until 0.2.6 the script built a copy of the driver as a workspace of its own, whose
dependency on quadric-mayo by an absolute path went into the crate's metadata, the mechanism that
made quadric-qruov's records follow the checkout's directory (mayo's happened to agree in two
directories).

## What it reads

Every function whose symbol names quadric-mayo (with the generic functions of other crates
instantiated in it), those of the driver that the crate's code inlines into, and those of `subtle`,
`side-channel-toolkit` and `zeroize`, which handle secrets for it, and of `shake`, `keccak` and
`sponge-cursor`, which hash the secret seed on AArch64 (with the SHA-3 instructions where the target
or the processor has them). Functions that hold public data only are left out by name, each with its
reason (`PUBLIC` in the script): verification (its gathers and sums of bins included), public keys
and signatures (the encoding of the public key from `P3` included), the expansion of `P1` and `P2`
from the public seed (whole, and a piece at a time by key generation's reader of their rows of
MAYO_1 and MAYO_2, `StreamRows`, whose methods are not inlined into the products, and the rows of a
pass of `W`, `matrix::w_pass_rows`, these functions kept out of line so that no function on secrets
holds them), glibc's thresholds raised once for each size (`keep_heap`, out of line, its atomic
operation on a size), the sizes of an expanded key's buffers and of the heap of the operation after
it, from which the hole below the buffers and the thresholds come (`KeyHeap::before`,
`key_heap_release` and what they call, among them the products of the processor and GFNI's
buffers, `products`, `gfni::sign_heap` and `gfni::verify_heap`), the flag that key generation sets
for the hole (`key_generated`, `generated`), `t` and `Λ` from the hash of the message and the salt,
AES-128-CTR (whose keys and IVs are public, and the `aes` crate's key schedule, which it
instantiates in core's `try_map`), CPUID and the features of AArch64, and the driver's `main`, which
reads its arguments and prints what `run` returns (`run`, never inlined, holds the operations).
Every pattern matches a whole name, each alternative from its start to its end. Each build must read
the functions that compute on secrets, each instance by its name (`REQUIRED`, `A64_REQUIRED_ALL`,
`A64_REQUIRED`): signing for the four parameter sets, key generation, the expansion of a secret key,
the portable products, right-hand side and linear system, the Keccak permutation, on x86-64 the GFNI
and AVX2 products (those of key generation and of the expansion where a build for a CPU without GFNI
keeps them), the AVX2 sums of the linear system, echelon form and solution, and on AArch64 the NEON
products (with `EOR3`, and on Linux with two `EOR` too), echelon form and back substitution, as far
as each is a function of its own in the build. With LTO the portable products, the right-hand side,
the linear system's blocks and the columns of `O` are inlined into signing and key generation
(`LTO_INLINED`), which the audit reads with them. On x86 (x86-64 and i686) SHAKE256 runs on the
crate's own Keccak: the `shake` and `keccak` crates are not in those builds, so no secret reaches
them there.

## What it allows that the lists do not name

On x86:

- Control flow (`J*`, `JMP`, `CALL`, `RET`, `UD2`, `INT3`): its conditions are public by the crate's
  design, which branches on no secret. On x86-64 a call through the GOT has a fixed target, which
  `objdump -R` names (`got_slots` resolves the RIP-relative form). On i686 no call through memory
  is resolved (`call DWORD PTR [ebx+…]` is an indirect call, below), the C library is reached
  through the PLT, direct calls that are not followed, and since every function is read by its name
  and no address is followed, a function reached through an address relative to the GOT (or an
  R_386_RELATIVE slot) is read if it belongs to an audited crate. A jump or a call through a
  register or a table is allowed only in the functions of `INDIRECT_ALLOWED`, pinned as `DIV` is
  (below): the jump tables of the matches on the parameter set and on public dimensions, key
  generation's calls of the source of the rows of `P1` and `P2` through its table of methods
  (`matrix::KeygenRows`, of which each parameter set has one kind, `StreamRows` for MAYO_1 and
  MAYO_2 and `matrix::WholeRows` for MAYO_3 and MAYO_5), `memset`, `memcpy`, `subtle`'s
  `black_box::<u8>` in the comparisons of secret keys and the toolkit's wipe, whose address LLVM
  holds in a register, and with LTO the calls through the formatter's `dyn Write` in the `Debug`
  output, which names the parameter set and public data only. Anywhere else it is a
  finding, and so is a byte that objdump cannot decode (`(bad)`), and any line of an audited
  function that the script does not read as an instruction (`unparsed`): a line of prefixes only, a
  pseudo-prefix other than those that name an encoding (objdump writes `{vex} vpdpwssd` for AVX-VNNI
  on `sapphirerapids`, and the mnemonic after `{vex}` is read as any other), or text that is not an
  instruction.
- `NOP` and `ENDBR64`.
- The moves `VMOVUPS` and `VMOVAPS` in their VEX and EVEX encodings, unmasked, beyond Intel's list,
  a judgment: the encodings of `MOVUPS` and `MOVAPS`, which are on it, plain copies of bits in the
  encoding that LLVM picks by its execution domain (the list names `VMOVDQU` and `VMOVDQA`, their
  integer twins). A masked form (`{k1}` to `{k7}`, with or without `{z}`), which copies the lanes
  that a mask selects, is a finding unless its function is in `MASKED_ALLOWED` with a reason and its
  sites are pinned in `allowed.json` as `DIV` is (none of the 28 builds has one, and the list is
  empty). The double-precision moves `MOVUPD`, `MOVAPD`, `VMOVUPD` and `VMOVAPD` are not on the list
  and are findings.
- The memory forms of SSE2's scalar move `MOVSD` with an `XMM` operand (XED's `MOVSD_XMM`: the
  list's `MOVSD` is the string move, which objdump writes `movs`), `movsd xmm, QWORD PTR [m]` and
  `movsd QWORD PTR [m], xmm`, a 64-bit load or store, the legacy encoding of `VMOVSD`, which Intel
  lists: the same judgment as for `VMOVUPS`. LLVM loads and stores the 8-byte pieces of memory
  copies with them on i686 with SSE2 (and with `VMOVSD` where AVX is on), which no barrier or listed
  instruction can replace there. Each site is pinned per build and function in `allowed.json` as
  `DIV` is (`movsd memory`): 944 in 43 functions of each i686 build for the target's own CPU, none
  in the other builds. The register form `movsd xmm, xmm`, which merges the low half of one register
  into another, and SSE2's compare `CMPSD` (`CMPSD_XMM`) are findings. `--moves` counts all of these
  in each build.
- The XOR of a register with itself (`XORPS`, `VXORPS`, `XORPD`, `VXORPD`): a zeroing idiom, with no
  data operand.
- `DIV` (not `IDIV`), and the calls and tail calls (`JMP`) of compiler-builtins' divisions
  (`__udivdi3` and the like), and `BZHI`, in the functions of `DIV_ALLOWED` and `BZHI_ALLOWED` only:
  LLVM's arithmetic on lengths and iteration counts (chunks of rows, `32 / (m − row)`, the bounds of
  slice iterators, the offsets of the rows of a piece of `P1`), each site read in the disassembly
  with `--lines` (2026-12-13, the offsets 2026-12-16). TBM's `BEXTR` with an immediate, with which
  `bdver2`'s builds mask the same counts (BMI2 is off there), is allowed in `BZHI_ALLOWED`'s
  functions as `BZHI` is (2026-12-16).
  [`allowed.json`](allowed.json) pins how many of each the functions of each build hold, and any
  change, one site more or one fewer, a count that drops to zero included, fails until the sites are
  read again and the file is written anew (`--update-allowed`).
- A legacy SSE instruction (no VEX or EVEX encoding) in a function that also has 256-bit or 512-bit
  code is a finding (`legacy SSE beside 256-bit code`), whatever its list: on Intel's processors it
  runs after that code without a `VZEROUPPER` between them (LLVM puts one before calls and returns
  only) and pays the SSE/AVX transition, a change of state on Haswell and Broadwell and a merge with
  the upper halves from Skylake on. The same pattern cost time on AMD's Zen 3 too: the
  legacy-encoded SSE2 sums inlined into the AVX2 functions made key generation take up to 1.39 times
  as long on an EPYC Milan (the mechanism there not identified), and this rule finds it.
- In the builds for `core2` and `bdver2` alone (`PROCESSOR_ALLOWED`), in any audited function,
  pinned per function in `allowed.json` as `DIV` is and not judged: `REP MOVSQ` in `core2`'s, the
  copies of values of 72 bytes or more (keys' seeds and encodings, the m-vectors of MAYO_5), which
  Intel's list does not hold (it holds `REP MOVSB`, `REP MOVSD` and `REP MOVSW`), and in `bdver2`'s
  XOP's compares, shifts by vectors, select and permute (`VPCOM*`, `VPSHL*`, `VPSHA*`, `VPCMOV`,
  `VPPERM`) and SSE4a's `INSERTQ` and `EXTRQ`, instructions of AMD alone, in the AVX2 elimination
  and the portable products (`INSERTQ`, which has no VEX form, is not counted as legacy SSE beside
  256-bit code). The rest of these builds is audited as any other, so that a new kind of instruction
  still fails, and `docs/side-channels.md` leaves the two processors out of its claim. Admitting
  `REP MOVSQ` as a move, or these instructions as data-independent, would be a judgment of its own.
- The spellings of listed instructions under other names: `MOVABS` (`MOV` with a 64-bit immediate),
  `CMOVA`, `CMOVAE`, `CMOVE`, `CMOVNE` and the same `SET` forms (`CMOVNBE`, `CMOVNB`, `CMOVZ`,
  `CMOVNZ`), objdump's `VPCMPLTUB` and similar for `VPCMPUB` with an immediate, and its string
  instructions without a size (`rep movs DWORD PTR …`, Intel's `REP_MOVSD`).

Where objdump's text would pass for a listed instruction but stands for one that the list does not
name, the script reads it as XED names it. An instruction with the prefix `LOCK` is XED's locked
form (`lock add` is `ADD_LOCK`, `lock cmpxchg` is `CMPXCHG_LOCK`), which the list does not name: a
finding. objdump writes the EVEX compares `VPCMPB`, `VPCMPW`, `VPCMPD` and `VPCMPQ` with the
predicate 0 (`0F3A 3F` and `0F3A 1F`, `EVEX.W` choosing the wider) as `vpcmpeqb` to `vpcmpeqq`, the
names of `VPCMPEQB` to `VPCMPEQQ` (`0F 74` to `76` and `0F38 29`), and the list names `VPCMPEQD` but
not `VPCMPD`: for these four mnemonics with a mask register as destination the script reads the
opcode map, the opcode and `EVEX.W` in objdump's bytes and checks the instruction under the name of
its encoding, and one whose bytes are none of these encodings is a finding. None of the 28 builds
has a `LOCK` or such a compare in a function that the script reads (2026-12-16).

On AArch64 ([`arm-dit.txt`](arm-dit.txt) lists the instructions whose operational information in DDI
0487 M.d, chapters C6 and C7, calls them data-independent-time instructions (B1.5.6, About
PSTATE.DIT), and their aliases, made from the manual's text):

- Control flow (`B`, `BL`, `B.cond`, `CBZ`, `CBNZ`, `TBZ`, `TBNZ`, `RET`, `BRK`, `UDF`), on public
  conditions as on x86.
- Instructions without a data operand: `MOVZ`, `MOVN`, `MOVI`, `MVNI` and `FMOV` of an immediate,
  `ADR`, `ADRP`, `LDR` of a literal, `NOP`, `HINT`, `BTI`, the pointer authentication of the return
  address (`PACIASP`, `AUTIASP`, `PACIBSP`, `AUTIBSP`), `PRFM` and the barriers `DMB`, `DSB`, `ISB`,
  `SB` and `CSDB`, and `MRS` and `MSR` of `PSTATE.DIT` in side-channel-toolkit's guard: the register
  `DIT` (or its encoding `S3_3_C4_C2_5`) read into a general register, or written from one or from
  an immediate. `MRS` or `MSR` of any other system register is a finding.
- Operands of SVE and SME (`z`, `p` and `za` registers), whose instructions share base mnemonics
  with A64's, are findings: none of these builds is for SVE.
- `FMOV (general)` between general and SIMD&FP registers (`fmov-general` in the keys, apart from
  `FMOV (register)` between two SIMD&FP registers, `fmov-register`, which no function may have),
  `UDIV` and `SDIV`, and `BR` and `BLR`, each kind in the functions named for it only
  (`A64_ALLOWED`), each site read with `--lines` and pinned in `allowed.json` as on x86. Bytes in a
  function's code (`.inst`, `.word` and the like) are findings (`unparsed`). The allowed sites:
  `FMOV (general)` of a pass index or a loop count into a vector register in the NEON kernels, of
  the rank test's flags (public, a retry shows it) and of the parameter set's `k` for the schedule
  of the whip, `UDIV` of lengths, `BLR` of key generation's calls of the source of the rows of `P1`
  and `P2` through its table of methods, and with LTO `BR` and `BLR` in the `Debug` output as on
  x86. No generic function of another crate is named for `FMOV`, as a pin there could not tell a
  new caller with a secret: the crate allocates its zeroed buffers of m-vectors with
  `matrix::zeroed` (`alloc_zeroed`) rather than `vec![e; n]`, whose `alloc::vec::from_elem` tests
  the element for zero through `FMOV`, and AES's key schedule (`prng::armv8::expand_key`, public
  keys, whose `SubWord` takes `FMOV`) is not inlined, so that with LTO it stays among the public
  functions.
- The functions are read from their labels: a label may carry any suffix that LLVM appends
  (`.llvm.N`, `.cold.N`, `.specialized.N`), and a symbol's label before `.cfi_startproc` that the
  script cannot read as a v0 name stops the audit (exit 2) if it names an audited crate or stands in
  the file of one (without LTO), but for the driver's entry point for C callers
  (`quadric_mayo_doit_run`, which calls `run`).

## When it fails

Each finding names the function, the instruction and an example, and `--lines` builds with line
tables and adds the source line of each (and of each allowed site). Change the code so that the
secret takes listed instructions (`gf16::opaque` holds a value in a general register, where LLVM had
vectorized a loop or fused a shift and a mask, `gf16::opaque_avx1` does so where the target has AVX
but not AVX2 and `gf16::opaque_tbm` where it has TBM, the identity elsewhere, the SSE2 kernels of
`gf16::sse2` and the NEON kernels of `gf16::a64` are assembly, and on i686 without SSE2 the
functions of `gf16::halves` work on 32-bit halves), or, for an instruction on public data only, add
the function to `PUBLIC` or to the exceptions of its kind with the reason, after reading its
disassembly.

## What it does not show

That the builds above, with the compiler that ran it and the dependencies of `Cargo.lock`, keep the
instructions on secrets to the lists and the exceptions: the barriers and the assembly stop what
LLVM did, and another compiler may choose otherwise, which a run then shows. On AArch64 the
architecture promises data-independent timing of those instructions only while `PSTATE.DIT` is set,
which the feature `constant-time` does around the operations on secrets: the builds without it are
read for their instructions, which then run without that promise. The script checks mnemonics (on
x86 with the prefix `LOCK`, and the encoding of `vpcmpeq*` into a mask), and their operands only
where said above (masks, `XMM` operands, SVE and SME registers, the system register of `MRS` and
`MSR`, the targets of jumps and calls): it does not see which data an instruction takes, so a load
at an address that a secret indexes passes as a listed load (`MOVZX`, `LDR`), and that no address
and no branch depends on a secret rests on the crate's design and on the constant-time check under
Valgrind (`tests/ctgrind.rs`). It does not read:

- functions outside `AUDITED` and `PUBLIC`: a direct call or jump into another crate's code that is
  not instantiated in an audited one (the standard library's, the C library's `memcpy` and `memset`,
  compiler-builtins), whose instructions it does not check,
- where a jump or call through memory leads when a dynamic relocation names the slot: such a slot is
  accepted as a fixed target, the GOT's and any other that `objdump -R` lists,
- other versions of rustc, or of the dependencies (a crate that depends on quadric-mayo resolves its
  own: `keccak` 0.2.3, for one, has other code than the 0.2.2 of the lock),
- other features (`no_std` builds that compile in GFNI or AVX2 with `-C target-feature`,
  `signature`, `ctgrind`, `zeroize` off), the configurations `quadric_mayo_backend`, other profiles
  (thin LTO, LTO with other targets or CPUs, other numbers of codegen units, other optimization
  levels), other target CPUs (`x86-64-v2` among them) or targets,
- the generic functions and the `#[inline]` ones as another crate compiles them, with its own types
  (`keygen` and `sign` with its generator), settings and inlining: the driver's builds are one such
  crate,
- the builds of `--lines`, which add line tables (`debug = "line-tables-only"`) to name the source
  line of each site: cargo's release profile has none, the pins of `allowed.json` are written from
  builds without them (`--update-allowed`), and a run without `--lines` is the one that audits the
  release profile,
- or an operation on secrets that the driver does not run (it runs those listed above).

A build of one's own needs its entry in `BUILDS` or `A64_BUILDS`, its functions in `REQUIRED` or
`A64_REQUIRED`, and its sites in `allowed.json`.

## At a release

Cargo hashes the crate's version into its symbols' metadata, so a release's version moves the
records of `allowed.json` (the sites of LLVM's choices can move with the names of the codegen
units). On the release commit's own tree, before the tag: `--update-allowed` for x86 and for
`--aarch64` in two checkouts in different directories with two Cargo homes, the two files compared
byte for byte with each other and with the committed one, the sites of any change read with
`--lines`, the file committed if it changed, then the plain audits, which must pass.
