# quadric-qruov: Side channels

Part of the documentation of quadric-qruov, whose
[README](https://github.com/votura-io/quadric/blob/main/qruov/README.md) gives the overview.

The secrets are the seed, S', the vinegar variables, the linear system of signing (L and u), its
echelon form, its solution and the free variables of it. The specification treats the rank of L as
observable (Appendix A), and signing depends on it: it fails below m − ∆, the number of salts it
tries until the system is consistent depends on the rank, and so does the way it solves. With the
feature `constant-time`, nothing else that is secret decides a branch or a memory address:

* **The linear system** is brought to row echelon form with the identity alongside, by a pivot
  search that examines every candidate row and by masked row operations, so that the pivot columns
  stay secret (Appendix A.3). Inverses are powers (a^(q−2)). The rows of the identity part that
  match the zero rows span the left kernel of L, against which each hash t is checked. Whether a
  salt makes the system consistent is declassified: for t uniform, as a hash, the system is
  consistent with probability q^−(m − rank) whatever L and u are, so the number of tries tells only
  the rank. The back substitution places the free variables and the pivot values by masks. When L
  has rank m, which the elimination tells first, the first salt is solved at once: the same
  elimination on `[L | t − u]`, then back substitution with the pivots on the diagonal.
* **Rejection sampling** of secret bytes (S', the vinegar variables, the free variables, and the
  hashes of the salts tried, which stay secret until one is chosen) runs as two order-preserving
  compactions and an expansion, each a logarithmic number of data-parallel rounds (eight elements
  at a time on AVX2: `VPAND`, `VPCMPEQD` and masked selections), with the output of the sampler of
  the specification (checked against it).
* **The arithmetic** reduces modulo q by multiplication (Barrett) or by folding the high bits (q =
  2^k − 1), never by division. On the targets other than x86, x86-64 and AArch64 a value of 32 bits
  is folded twice at c bits, c the largest multiple of k up to 15 (2^c ≡ 1 modulo q), before the
  Barrett reduction of 16 bits, so that no product of 64 bits remains: on 32-bit Arm it would be a
  long multiplication (below). Products of the public matrices by secret vectors are F_q dot
  products of the public rows with matrices formed from the secrets: `UDOT` on AArch64 processors
  with the dot-product instructions and `UMULL` with `UADALP` on the others, `VPMADDUBSW` with
  `VPMADDWD` on x86-64 processors with AVX2, the same on 512-bit registers with AVX-512 (or
  `VPDPBUSD` with AVX-512 VNNI, without the feature `constant-time`, below), `PMADDWD` on SSE2 on
  x86 and x86-64 without AVX2, and portable code, which the compiler vectorizes, elsewhere.
  Signing with ℓ = 3 on AVX2 takes the products of the vinegar variables by P1 and P2, and of
  `yᵀ·P1` by S', as the package's AVX2 code does (on 512-bit registers with AVX-512): the secret
  row's coefficient planes broadcast four bytes at a time against the matrix laid out four rows at
  a time (public for P1 and P2, secret for S', laid out by fixed shuffles), the nine products of
  the schoolbook in 32-bit lanes, folded and reduced modulo q in the vector registers. The entries
  of L come from those products by byte additions and subtractions, each sum followed by the
  subtraction of q where it does not wrap (`PMINUB`).
* **Key generation** computes P3 by the evaluation and interpolation transform of the package's
  optimized code (EMI): each ring element becomes LL values in F_q (5 for ℓ = 3, 19 or 23 for
  ℓ = 10), a product of matrices over the ring becomes LL products of matrices over F_q, and the
  interpolation folds the reduction modulo f in. The matrices of the transform are public, the
  values of S' and of the products secret: the transform is sums of products and masked folds in
  16-bit lanes (`UMLAL`, `USHL`, `UMIN`, `UZP1` on NEON, `VPMADDUBSW` on pairs of planes interleaved
  byte by byte on AVX2), for ℓ = 3 on AVX2 byte additions, halvings by `VPAVGB` and the subtraction
  of q where it does not wrap (`VPMINUB`), with the first row of the interpolation in 16-bit lanes,
  and the products of the planes go by tiles of four rows by four, whose sums are reduced modulo q
  by folds in the vector registers (`UDOT`, `ADDP`, `AND`, `USHL`, `UMIN`, `UZP1` on AArch64) or end
  with side-channel-toolkit's constant-time selection. P1 being symmetric, it is `L' + L'ᵀ` for L'
  its lower triangle with its diagonal halved (q is odd), so that `S'ᵀ·P1·S' = Y + Yᵀ` for
  `Y = S'ᵀ·L'ᵀ·S'`, and `P3 = Z + Zᵀ` for `Z = S'ᵀ·(P2 − W')` and `W' = L'ᵀ·S'`, entry by entry in
  the ring (commutative, its blocks symmetric). Each plane of `W'ᵀ = S'ᵀ·L'` takes column j from row
  j on, leaving out the products by the zeros above the diagonal but those of the tiles across it,
  and each plane of Zᵀ is the product of the rows of `Gᵀ = P2ᵀ − W'ᵀ` (a subtraction modulo q by
  `ADD`, `SUB` and `UMIN` on NEON, `PADDB`, `PSUBB` and `PMINUB` on x86-64) by S'. On AVX2 both
  products take their right side laid out by groups of four rows: L', public, zero above its
  diagonal and its diagonal halved by `PAVGB` in the layout (with ℓ = 3 the three coefficient planes
  at once from the expanded triangle, the layout then evaluated, with ℓ = 10 each evaluated plane
  from its triangle), a tile of the columns from j starting at row j, and S', secret, laid out once
  for all the equations. The rows of the left side, secret, are broadcast four bytes at a time
  against it, by tiles of four rows and 16 columns (32 with AVX-512). Elsewhere both are the tiles
  of dot products above, those of L'ᵀ from the diagonal on. Each plane of P3 is the upper triangle
  of Zᵀ plus its transpose (by 16 × 16 transposes of bytes, then `ADD` and `UMIN` on NEON, `PADDB`
  and `PMINUB` on x86-64). The planes of P1 and P2 are laid out by transposes of bytes, on public
  values only.
* **The signature** s is brought to its canonical sign (the smaller of s and −s) without a branch,
  then published.
* **The public matrices** P1 and P2 are public, and so are their streams, so the AES instances
  expand them on the AES instructions where the processor has them (`AESE` and `AESMC` on AArch64,
  AES-NI and VAES on x86-64, VAES on 512-bit registers with AVX-512, detected at run time with the
  feature `std`) and with the `aes` crate elsewhere, the SHAKE instances several streams at a time
  on vector registers (four on AVX2, with `VPROLQ` and `VPTERNLOGQ` where the processor has
  AVX-512 VL, two with the SHA-3 instructions of AArch64), and their rejection sampling branches:
  it finds the rejected bytes of each block of 64 as the bits of a mask, by vector compares (`CMEQ`
  on NEON) or eight bytes at a time in a word, and replaces each by the next accepted byte of the
  tail, which it reads only as far as needed. On AVX2 it packs the accepted bytes of the tail
  first, then gives each block of 32 bytes its replacements by one shuffle, the ranks of the
  rejected bytes from a prefix sum of their flags, and for q = 127 a 128-bit lane with at most one
  rejected byte takes the next replacement broadcast, without the prefix sums. With AVX-512 VBMI2
  it packs the tail by `VPCOMPRESSB` of each block of 64 bytes and gives each block of 64 bytes of
  the head its replacements by one `VPEXPANDB`. Verification's dot products, public too, take
  `VPDPBUSD` with AVX-512 VNNI.
* **SHAKE256**, through which the secret seed, the randomness of signing and the message go, is a
  sponge of this crate's own, with its own Keccak-f\[1600\] in general-purpose registers, which
  absorbs the input a lane at a time: no secret reaches the `shake` or the `keccak` crate. The
  permutation is a copy of the `keccak` crate's portable code (version 0.2.3, named in the NOTICE),
  and on x86 and x86-64 it is compiled once more with BMI1 and BMI2 (`ANDN`, `RORX`), chosen at run
  time, as that crate does from version 0.2.3 on: Callgrind counts the same instructions for it as
  for that version's.
* **Expanded keys** hold S' and F2, secret, and P1, public: signing with them takes the products of
  F2 by the secret vinegar variables as the other products, and the products of pairs of vinegar
  variables in the ring (for u) with the constant-time selection of side-channel-toolkit in their
  reductions, each product and sum of those in general-purpose registers behind optimization
  barriers (on AArch64 too, where fat LTO had vectorized them with `FMOV`, below).

Key generation and signing run with Arm's DIT set where the processor has it
([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time of every
data-independent-time instruction not to depend on its data, and secret keys compare without an
early exit. Without the feature, no guard sets DIT and keys compare with an early exit. On x86-64
the feature also keeps VNNI off the secrets (below). The rest is constant time in every build.

Every instruction that the AArch64 release builds for macOS and Linux apply to secrets is a
data-independent-time instruction of the Arm Architecture Reference Manual (DDI 0487 M.d, section
B1.5.6 and the operational information of each instruction), `UDOT` (C7.2.415 and C7.2.416)
included, written as assembly since its intrinsics are not stable in Rust 1.95. That took these
changes, seen in the assembly (rustc 1.100.1, checked on 2026-12-08, again on 2026-12-09 for the
vector code of 0.1.2, on 2026-12-11 for that of 0.1.4: the subtraction modulo q of key
generation's last product, `SUB`, `ADD` and `UMIN`, the masks of the sampler of secret bytes, `SMIN`
(C7.2.315) and `AND`, and the transform's passes of 32 elements, `UMLAL`, and on 2026-12-13 by the
audit below):

* The dot products over F_q are NEON code on AArch64 (`UDOT`, or `UMULL` and `UADALP`), whose sums
  leave the vector registers by `ADDV` and `UMOV` written as assembly, with their last few products
  kept scalar, and the multiplier and the masks of the row operations enter the vector registers
  from memory: LLVM used `FMOV` (general) in all three places, which is not on Arm's list.
* The transform of key generation runs on NEON intrinsics, eight lanes of 16 bits at a time:
  written as plain Rust, LLVM split its sums into pieces of every width and moved one of them out
  with `FMOV` (general).
* The tiles of the products of planes reduce their sums in the vector registers and store their
  bytes through memory behind an optimization barrier: otherwise LLVM took a row of four bytes
  straight from the vector register with `FMOV` (general). And the portable products are not
  compiled for AArch64 with NEON, not even behind the detection of the processor, since their
  vectorized sums end in `FMOV` (general).
* The masks of the echelon form and of the canonical sign pass through optimization barriers
  (`core::hint::black_box`). Without them LLVM turned the masked selections on the pivot count
  into branches, in the AArch64 assembly and under Valgrind on x86-64.
* Two scalar loops, the sums of P3 in key generation and the linear part of the system in
  signing, end their reduction modulo q with side-channel-toolkit's constant-time comparison and
  selection (`ct::Mask`, inline assembly: `CMP`, `CSETM`, `TST` and `CSEL`). In the Linux build
  LLVM turned the mask of the plain reduction into a branch on its sign bit (`TBNZ`), which
  Valgrind on arm64 Linux reported. The macOS build had no such branch.
* The products of the ring on secrets (signing with an expanded key: the pairs of vinegar
  variables) keep each product and each sum in a general-purpose register behind an optimization
  barrier: with one codegen unit and fat LTO, LLVM vectorized them, moving secret products into
  vector registers by `FMOV` (general), in the Linux and the macOS builds.

The other `FMOV` instructions move public values (the key schedule of the public seed, the AES
counter blocks, the constant ⌊2^16/q⌋ of the reductions, the masks of the sampling of the public
matrices, verification, and the OR of the masks of decoding's check that each coefficient is below
q, which is zero for every valid key), every `UDIV` divides public values (V = v/ℓ, M = m/ℓ and the
sizes derived from them, the lengths of slices and chunks, the planes of the transform, 2^16/q and
2^32/q), and the branches left in the code on secrets test public lengths or the declassified rank
and consistency. A new compiler can change the branches, so CI runs the check under Valgrind every
week. `tools/doit/audit.py --aarch64` checks the instructions in eight release builds
(`aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, each with Cargo's release profile and with
one codegen unit and fat LTO, each with and without `constant-time`), with the policy of the x86
audit below: `tools/doit/arm-dit-list.txt` holds the 541 mnemonics whose every instruction is a
data-independent-time one, taken from the manual's sections C6.2 and C7.2 (an alias takes the status
of the instruction it names), `tools/doit/policy-aarch64.json` the functions on public values and
the allowed forms (branches, no-ops, the speculation barriers, instructions whose only operand is an
immediate, `MOV`, and `LDR` but for its literal form), and `FMOV` (to a vector register, to a
general register and between vector registers, three counts), `UDIV` (and a call or tail call of
compiler_builtins' divisions, none in these builds) and `MRS` and `MSR` of DIT's register, the
guard's, are counted per build and function against `tools/doit/exceptions-aarch64.json`, each
`FMOV` site in the functions on secrets read in the assembly (the notes of this work). `MRS` and
`MSR` of any other system register, and any operand of SVE or SME (the registers z, p, pn, za and
zt0, whatever the mnemonic), are findings. A new compiler can move those sites: the counts then
fail the audit until the sites are read again.

x86-64 has no counterpart of DIT, but Intel publishes a list of the instructions whose time does not
depend on their data operands ("Data Operand Independent Timing Instructions", ID 768547, updated
2026-02-23), which says nothing of power or frequency side channels and nothing of AMD's processors.
Intel's ISA guidance (ID 768873) describes that timing on the processors that enumerate DOIT mode
(Ice Lake and later Core processors, Gracemont and later Atom processors) only with that mode
enabled (the bit DOITM of IA32_UARCH_MISC_CTL, MSR 1B01H, which privileged software sets), and lets
software assume it on the earlier ones. So it depends on the path: the SSE2 and AVX2 code runs on
both kinds, the AVX-512 code (F, BW and VL) on Skylake-SP and Skylake-X, Cascade Lake and Cooper
Lake too, which predate Ice Lake, and so does the VNNI code (Cascade Lake has AVX-512 VNNI), while
the VBMI2 sampler and VAES, which serve public values only, run on Ice Lake and later only. This
crate neither sets nor checks that mode. The feature `constant-time` plays the part of DIT here:

* With it, every instruction that the code applies to secrets is on the list, or a move or zeroing
  idiom of the exceptions below, in the AVX2 and in the AVX-512 paths: the products (`VPMADDUBSW`,
  `VPMADDWD`, `VPADDD`, `VPADDW`), the reductions (`VPAND`, `VPSRLD`, `VPSUBD`, `VPMINUD`,
  `VPMOVDB`, `VPACKUSDW`, `VPACKUSWB`), the broadcasts and the masked loads of the lengths
  (`VPBROADCASTD`, `VMOVDQU8`, `KMOVQ`), and the scalar code.
* Without it the code on secrets still has no branch and no address that depends on them, but
  where the processor has AVX-512 VNNI it takes `VPDPBUSD` for the products of bytes on secrets
  (the products by S' in key generation, by the vinegar variables in signing, the dot products of
  the rows), detected at run time, and the compiler may fuse `VPMADDWD` and an addition into
  `VPDPWSSD` where VNNI is a target feature of the build. Neither is on the list, and Intel does
  not describe their timing.

The instructions not on the list in the rest of the code serve public values only: `VPDPBUSD` in
the dot products of verification, `VPCOMPRESSB` and `VPEXPANDB` (VBMI2) and `POPCNT` in the
rejection sampling of P1, P2 and verification's hash t, `VPERMB` and `PDEP` in the packing of the
public key and the signature, and `BEXTR`, `BSR` and `LZCNT` in the detection of the processor's
features and the constants of the field.

The audit `tools/doit/audit.py` checks this in twenty-eight release builds: x86-64 for ten target
processors (`-C target-cpu=x86-64`, the default, `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`,
`sapphirerapids`, `core2`, `amdfam10`, `bdver2` and `sandybridge`), i686 (`i686-unknown-linux-gnu`,
which CI tests) for three (the default, `znver3` and `haswell`), and x86-64 for the default
processor with one codegen unit and fat LTO, as many users build, each with the default features and
with `constant-time` (Python's standard library and binutils' `objdump`, compile only, so any x86-64
Linux host with those two targets installed serves). What it builds is a driver, a crate of its own
in `tools/doit/driver` that calls every operation of this crate on secrets with concrete types as a
user's crate does (key generation and signing with a generator and with given randomness, expansion,
encodings, clones, comparisons, wiping and drops of secret keys), so that the generic and
`#[inline]` code that compiles into the caller is audited too. It disassembles the object code that
cargo builds, never `--emit asm` (which compiles one codegen unit): every object of the rlibs of the
driver, of this crate and of the dependencies whose code it compiles in (`keccak`, `shake`,
`side-channel-toolkit`, `subtle`, `zeroize`), which must come from one compilation each, at the
versions of the repository's `Cargo.lock`. The driver is a member of the repository's workspace, not
a default one, so that it builds with that lock and Cargo hashes its path and this crate's relative
to the workspace's root: the same builds in every directory. With LTO the Rust code is one object of
a static library of the driver, and the audit reads every function that the driver's functions reach
through the symbols that relocations name, up to the panics, the formatting and the detection of the
processor of the standard library, as the builds without LTO stop at their calls into it. The
functions known to see public values only are named in `tools/doit/policy.json`, each group with its
reason, by their whole names, and a function that the compiler merged with others (one body, several
symbols) is public only if all its names are. Every instruction of every other function must be on
the list, a direct branch or call, a call or jump through the GOT's entry of a symbol or through a
register that holds the address of one (by the type of the relocation that put it there: a `mov`
from the GOT or a `lea` of the symbol, not a load of its contents, the registers followed along the
paths of the function, through moves and the slots of the stack, and in code that no known path
reaches, a landing pad, along the paths from its start), a no-op (the check under Valgrind covers
the conditions of the branches for the paths it can run, not those of AVX-512, whose loops are those
of the AVX2 kernels), or one of these exceptions, counted per build and function:

* `DIV` on public lengths (the chunks of slices, V = v/ℓ and M = m/ℓ, the sizes of the transform's
  tables), each division read at its source line, and a call or tail call of compiler_builtins'
  divisions (`__udivdi3` and its kin, which i686 calls for 64-bit divisions), none in these builds.
* `VMOVUPS` and `VMOVAPS`, the VEX and EVEX forms of `MOVUPS` and `MOVAPS`, which are on the list
  (it names the legacy forms of these two, and every form of the integer moves `MOVDQU` and
  `MOVDQA`): the compiler's spills, reloads and copies of 256-bit and 512-bit registers, thousands
  of them, and `VXORPS` with one register three times, which writes zeros (`XORPS` is on the list):
  a judgment of this crate beyond Intel's list, for the unmasked moves only. With a mask of AVX-512
  (`{k1}` to `{k7}`, merging or with `{z}`) a move blends its destination and its source: a finding,
  unless the policy admits it for a function by name with its reason (none is admitted, and none
  occurs). The moves of double precision (`MOVUPD`, `MOVAPD`, `VMOVUPD`, `VMOVAPD`), `VMOVSS` and
  `VXORPD`, not on the list either, never occurred on secrets in these builds and are findings.
* The memory forms of SSE2's `MOVSD` in the two builds of i686 for its default processor (below).
* One jump table, on public values (the number of planes of the transform's tables chooses its
  kernel). Any other indirect jump or call (one through memory with an index register, a table,
  too), any byte sequence that objdump cannot decode and any line of its listing that the tool
  cannot read (it reads the pseudo-prefixes `{vex}` and `{evex}` that objdump prints before
  AVX-VNNI's `VPDPWSSD` and others) is a finding.
* VNNI in the builds without `constant-time`.

Besides, in every function of those builds, public ones too (with LTO those the driver reaches), a
forward dataflow over the vector state finds where legacy SSE could run with the upper halves of
YMM0 to YMM15 or ZMM0 to ZMM15 dirty (after an instruction on one of them and before `VZEROUPPER`,
as LLVM counts them: legacy SSE cannot reach the registers 16 to 31), a transition that costs time
on Intel's processors and that the timing on AMD's does not show. An instruction of legacy SSE in
that state, a return in it that the function made itself and an indirect call are findings, a call
or jump to another function of the build checks that function again from a dirty entry (a
conditional jump too, which LLVM can make of a tail call), and a call or jump out of the build in
that state is a finding, but to the panics of the standard library, which never return, and to the C
library's `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp`, counted with the exceptions (glibc
chooses their code at run time). None is found or counted in the twenty-eight builds. The barriers'
`asm!` blocks are empty, so none of them puts legacy SSE into AVX code.

The list's names are XED's: its `MOVSD` is the string move, which objdump prints as `movs`, so the
`movsd` of a listing is SSE2's scalar move of double precision (XED's `MOVSD_XMM`, which the list
does not name), and `cmpsd` alike (`CMPSD_XMM`, a finding). In the same way an instruction with
LOCK is XED's locked one (`lock add` is `ADD_LOCK`, not on the list), a string instruction with REP
takes the size of its operand (`rep stos QWORD PTR` is `REP_STOSQ`, not on the list), and the bytes
of each instruction, which the audit reads, tell EVEX's `VPCMPB`, `VPCMPW`, `VPCMPD` and `VPCMPQ`
with an immediate (map 0F3A, opcodes 3F and 1F), which objdump prints by their predicate as
`vpcmpeqd` and its kin, from the listed `VPCMPEQB`, `VPCMPEQW`, `VPCMPEQD` (0F 74, 75, 76) and
`VPCMPEQQ` (0F38 29): `VPCMPD` is not on the list, and bytes of none of these are a finding. None of
these occurs in the twenty-eight builds, but `REP_MOVSQ` in those for `core2` (below). In the two
builds of i686 for its
default processor (SSE2 without AVX) LLVM copies and zeroes memory 8 bytes at a time through an XMM
register with `MOVSD`, in this crate's code and in the standard library's that compiles into it (the
iterators' constructors, `Default` of arrays, `from_iter`), 564 loads and stores in 50 of the
functions the audit reads in each build, key generation, signing, expansion and the decodings of
keys among them, which no barrier or listed instruction can replace. Its memory forms,
`movsd xmm, QWORD PTR [m]` and `movsd QWORD PTR [m], xmm`, are admitted under the judgment of the
plain moves above, as the legacy encoding of `VMOVSD`, which is on the list (as `MOVUPS` is the
legacy encoding of `VMOVUPS`), and counted per build and function. Its register-to-register form,
which merges the low 64 bits into the destination, a blend, is a finding (it occurs in functions on
public values only). The builds of i686 with AVX (`haswell`, `znver3`) and of x86-64 have no
`MOVSD` in the functions the audit reads.

The counts must match `tools/doit/exceptions.json` exactly (recorded with rustc 1.100.1 on
2026-12-14, the same with 1.100.0), so that any change, a new division or a count dropping to zero
included, fails until it is reviewed and recorded again (`--record`). The audit fails closed: its
builds run without the environment's `CARGO_*`, `__CARGO*`, `RUSTFLAGS`, `RUSTC`, `RUSTC_BOOTSTRAP`
and `RUSTUP_TOOLCHAIN` variables (the toolchain is rustup's default or the one of `--toolchain`,
whose version the audit prints), with `build.rustc`, the rustc wrappers, the release profile and its
overrides for every package pinned by `--config`, the flags by `CARGO_ENCODED_RUSTFLAGS` (which
outranks every configuration file) and v0 symbol names, each in an empty target directory (no
freshness by the times of files) and with `--locked`, every crate it compiles must come from
crates.io's registry but this crate and the driver, from the repository, the driver must be a member
of the repository's workspace, every crate it reads must report that profile, each build must
contain every function on secrets that the policy names for it (every name of each
entry and a match for each pattern, the generic instances that matter by their own names, the LTO
builds with entries of their own for the functions that stay functions there), and any failure of
the tool (a failed self-test, a malformed file of data, a failed write), or a host other than
x86-64 Linux, exits with 2 (a finding with 1).

The compiler, with the target features of those processors, chose instructions not on the list for
the code on secrets in several places (rustc 1.100.1, 2026-12-13): `VPDPWSSD` fused from `VPMADDWD`
and an addition (VNNI), `VPERMT2B` gathering the coefficient planes of secret vectors (VBMI),
`VPCMPNEQD` (a `VPCMPD`) for the masks of the sampler of secret bytes (AVX-512 VL), `VPMINSD` in
that sampler (AVX2 already), `BEXTR` taking bytes out of wider loads (BMI1, on Zen 3), `INSERTQ`
(SSE4a, on Zen) and `SHUFPS` in the portable transform of key generation, `VMOVW` (AVX512-FP16)
loading its bytes, and `VXORPS` absorbing the secret seed into SHAKE256 in the `shake` crate. So the
sums of `VPMADDWD` pass through optimization barriers with `constant-time` where VNNI is a target
feature (an empty `asm!` with the value in a register, `src/barrier.rs`, as no other function on
secrets of such a build has VNNI), as do the scalars of those loops in every build but the
sampler's, which pass them wherever the target's features go beyond the baseline of x86-64 and i686
(SSE3 and every extension after it that rustc reports: only the baseline builds leave the sampler's
loops to the vectorizer, whose instructions there are on the list), and its masks where AVX-512 VL
is one, the bytes of the ring products are loaded one by one, x86-64 without AVX2 has that transform
in SSE2 intrinsics, SHAKE256 is the sponge above, and the detection of the processor and the
constants of the field are functions of their own, never inlined. On i686 with `haswell` or `znver3`
the compiler vectorized the reductions of side-channel-toolkit's portable selection (`SHUFPS`) and
the trace map's permutation (`VBLENDVPS`, `VMOVMSKPS`): the reductions on secrets pass the barriers
too, which work on x86 as on x86-64, and the permutation is a table.

Two of the ten processors take instructions of their own that the list does not hold, which the
policy's `processors` pins in their builds alone: counted per function with the other exceptions and
not judged, so that the audit still checks the rest of those builds and fails when these change, and
the claims of this section leave `core2` and `bdver2` out. For `core2` (SSSE3 without SSE4.1) LLVM
copies values of 80 to 136 bytes (the instance, keys and signatures by value with the pointers,
lengths and capacities of their vectors, signing's result, the expander's state) by `REP MOVSQ` of a
constant count, 41 copies in 29 functions in each build: the list holds `REP MOVSB`, `REP MOVSD` and
`REP MOVSW`, and admitting it as a move would be a judgment of its own. For `bdver2` (AMD's
processors with XOP, `bdver1` to `bdver4`) LLVM takes XOP's `VPPERM`, `VPMADCSWD`, `VPMACSDD`,
`VPMACSWW`, `VPCOM`, `VPCMOV` and `VPSHL` for the compares, products and sums of the SSE2 and AVX2
code and of the vectorized scalar code, 123 in 17 functions in each build, instructions of AMD
alone. The builds for `amdfam10` (SSE4a without SSSE3) and `sandybridge` (AVX without AVX2) keep to
the list as the others do: there LLVM took SSE4a's `EXTRQ` for the count of a vectorized shift and
AVX's floating-point `VANDPS`, `VORPS`, `VSHUFPS` and a `VXORPS` that zeroes nothing for the
vectorized logic on secrets, which barriers now keep scalar in those builds alone
(`barrier::KEEP_SCALAR`, the identity elsewhere, where the builds compile as without it), with the
evaluation of key generation in SSE2 code of this crate's, and the comparison of two instances out
of line there (`Params::same`, a function on public values in the policy). The same barriers clear
`bdver2`'s floating-point logic.

So the twenty-eight audited builds of x86, but the pinned instructions of `core2` and `bdver2`, and
the eight of AArch64 are clean, which says nothing of the
builds the audit does not make: other feature sets (without `std` or `zeroize`, with `signature`),
the builds without `std` with target features, the backends that `--cfg quadric_qruov_backend`
forces (`portable`, whose products and transform on x86 are the compiler's choice), other profiles
(debug, thin LTO, fat LTO with other target processors or on i686, other optimization levels, and
the release profile with debug info or line tables: the audited builds have none, Cargo's release
default, and the builds with line tables that served to read the source lines of divisions and of
`FMOV` were not audited), other target processors and target features (on AArch64 any `-C
target-cpu`: the audit builds each target's default, the generic one of Linux and the M1 of macOS,
and on x86-64 those of the list above), the code
of the standard library that the crates call (the LTO builds read what the driver reaches, up to
panics, formatting and the detection of the processor), other versions of rustc, other versions of
the dependencies than `Cargo.lock`'s (a user's build resolves the newest compatible ones: `keccak`
0.2.3, for one, chooses its permutation at run time, which is why SHAKE256 of the secrets runs on
this crate's own permutation and no secret reaches that crate), any operation on secrets that the
driver does not call (the traits of `signature` among them), the generator that a caller passes, and
the code of the C library (`memcpy`, `memset`, `bcmp`), which the crate calls with secrets to move,
wipe or compare them.

The targets that run the tests under QEMU (`tools/qemu`) have no audit of their instructions, but
the instructions whose time may depend on their operands were read in the builds that CI runs, with
and without `constant-time`: the bare-metal programs for `thumbv6m-none-eabi`, `thumbv7m-none-eabi`
and `thumbv7em-none-eabihf` and the known answers for `riscv64gc-unknown-linux-musl` and
`armv7-unknown-linux-musleabihf` (rustc 1.100.1, built again with line tables, 2026-12-17), each
instruction by its source line. CI's job `sites` checks that reading on every push for the four
targets other than armv7
([What is tested](https://github.com/votura-io/quadric/blob/main/qruov/docs/testing.md)): a site of
these instructions on a line that was not read and recorded with its reason fails it. Where the
instruction set has no conditional select (Thumb-1 for ARMv6-M, RISC-V without Zicond) LLVM makes a
select a branch, on Thumb-2 an `IT` block, whose instructions the technical reference manuals of the
Cortex-M3 and M4 give no timing for when their condition fails, and on armv7 an instruction with a
condition of its own: it made the masked subtractions of q in the reductions, the selections of the
sampler of secret bytes and the last reduction of the portable evaluation of key generation branches
on `thumbv6m-none-eabi`, and the latter on riscv64 too, and the `min` that brings the sums and
differences of bytes of key generation's portable code below q (`sub_mod16`, `add_mod16`) a branch
on `thumbv6m-none-eabi` and riscv64, an `IT` block on `thumbv7m-none-eabi` and
`thumbv7em-none-eabihf` and conditional moves on armv7, which the first reading missed and the job's
found (0.1.8 has it). So the masks pass optimization barriers on these targets
(`barrier::opaque_u32_other`), and no branch, `IT` block or conditional instruction of the library
depends on a secret since: those left test lengths, indices, the round of the sampler, the
dimensions of the instance, public values, the declassified rank and the result of a comparison of
secret keys. No load takes its address from a secret. A `UDIV` takes 2 to 12 cycles by its operands
on Cortex-M3 and Cortex-M4, and a `UMULL` 3 to 5 on Cortex-M3, which ends it early by the size of
its operands, where `MUL` takes one cycle and `MLA` and `MLS` two (every multiplication one on
Cortex-M4: table 3-1 of their technical reference manuals, ARM 100165_0201 and 100166_0001), a
Cortex-M0 takes 1 or 32 cycles for every `MULS`, as the chip implements it (DDI 0432C, 1.4.1), and
ARMv6-M has no division instruction: a division calls compiler-builtins' `__aeabi_uidiv` or
`__aeabi_uidivmod`, which branch on their operands. RISC-V's Zkt includes multiplication but not
division or remainder (Scalar Cryptography 1.0.1, 31.1.5.5.2). The library divides only the
dimensions of the instance and lengths (V = v/ℓ and M = m/ℓ, the chunks of slices, the planes of the
transform), its long multiplications on ARMv7-M multiply lengths and indices by the reciprocals of
3, 5, 7 and 10 (ℓ and the bits of a coefficient) and of 168 (the rate of SHAKE128, for the public
seed), or compute sizes and bounds, `__aeabi_lmul` on ARMv6-M serves the sampler of public bytes and
the bounds of lengths only, and riscv64's `divu` and `remu` divide the same lengths.

The secrets are wiped on drop, the buffers of secret values being side-channel-toolkit's
`SecretVec`, which also wipes the allocation a vector moves out of when it grows, and key generation
and signing overwrite 32 KiB of the stack below their frames, with the feature `zeroize`, on by
default: 8 KiB or more beyond the deepest that a test measures (side-channel-toolkit's
`stack_depth`, 13,536 bytes on x86-64 and 4,672 on AArch64). Wiping is best effort: the
compiler may copy a secret where no wiped object reaches.

Signing fails with `Error::SigningFailed` when the rank of L is below m − ∆, as the package's
`crypto_sign` does. For q = 127 the specification puts this at about 1.2·10⁻¹⁹ per signature, under
the heuristic that L behaves as a uniformly random matrix (section 6.2), and its security proof
assumes at most 2⁶¹ signatures per key. Signing again with fresh randomness succeeds.
