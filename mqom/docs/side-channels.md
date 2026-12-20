# quadric-mqom: Side channels

Part of the documentation of quadric-mqom, whose
[README](https://github.com/votura-io/quadric/blob/main/mqom/README.md) gives the overview.

The secrets are the solution x, the master seed of the trees, every tree node and leaf but the
opened ones, the shares that the leaves expand into, and the lines they define. With the feature
`constant-time`, no branch and no memory address depends on them:

* **The block cipher**, which encrypts secret seeds (the derivation, commitment and expansion of the
  tree nodes), runs on the AES instructions where the processor has them: `AESE` and `AESMC` on
  AArch64, which Arm lists as data-independent-time instructions (DDI 0487 M.d, C7.2.8 and C7.2.10),
  and AES-NI on x86-64, detected at run time with the feature `std`. Rijndael-256 runs on them as
  two 128-bit halves, a fixed byte permutation (`TBL` or `PSHUFB` on public indexes) before each
  round turning the AES row shifts of the halves into those of Rijndael-256, as the package's
  `rijndael_arm_aes.c` and `rijndael_aes_ni.c` do. On x86-64 with VAES and AVX2, for four blocks and
  more, AES-128 takes two blocks a 256-bit register and Rijndael-256 one block, its halves in the
  two lanes, the permutation by `VPERM2I128`, `VPBLENDVB` and `VPSHUFB` on public indexes (the
  package's `rijndael_vaes.c` does the same). With AVX-512, 32 AES-128 blocks and more under one key
  take four blocks a 512-bit register, and the derivations of the big tree, a key a block, take two
  keys and two blocks a 256-bit register on VAES, each round key by `VAESENCLAST` just before its
  round. Valgrind reports no VAES to the program, so the constant-time check covers AES-NI there.
  Elsewhere, and with `RUSTFLAGS='--cfg quadric_mqom_backend="portable"'`, it is bitsliced: the
  "ct64" representation of BearSSL (Thomas Pornin), as the package's `rijndael_ct64_enc.h` extends
  it to Rijndael-256, with the S-box computed by the circuit of Boyar and Peralta. On AArch64 its
  rounds run on NEON, two bitsliced states at once (word i of each in one register), the blocks
  loaded into the vector registers and stored from them, so that no secret moves between general and
  vector registers: every instruction on the blocks is a data-independent-time one (rustc 1.100 on
  Linux: `EOR`, `AND`, `ORR`, `BIC`, `MVN`, `BSL`, `BIT`, `BIF`, `SHL`, `USHR`, `USRA`, `REV64`,
  `USHLL`, `USHLL2`, `UZP1`, `ZIP1`, `ZIP2`, `LDR`, `LDP`, `STR`, `STP`, and on macOS also `EOR3`
  and `XAR` of the SHA-3 extension, the masks set by `MOVI` and `DUP` of constants). On x86-64, and
  on x86 (32-bit) where the target enables SSE2 (`i686` does), they run on SSE2 the same way, two
  states a 128-bit register, the rotations of 64-bit words by 32 and 16 bits shuffles of their
  halves and quarters (`PSHUFD`, `PSHUFLW`, `PSHUFHW`), and ShiftRows rotates each 16-bit row of a
  word by products: `x·2^k` gives `x` shifted left by k in its low 16 bits (`PMULLW`) and shifted
  right by 16 − k in its high ones (`PMULHUW`), whose OR is the rotation, four instructions for the
  nineteen of masks and shifts, all of them on Intel's list. In 0.1.5 x86 (32-bit) ran the 64-bit
  words of the other targets. Its keys are the salt with a tweak, the seeds of the equations and the
  grinding keys, all public (specification, section 3.4.3), so the bitsliced key schedule reads the
  S-box table. A cipher keeps its bitsliced round keys compressed, as BearSSL's `comp_skey` does (a
  key copied into every block of a state repeats each bit over four or two lanes): two 64-bit words
  a round for AES-128 and four for Rijndael-256, expanded into the 960 bytes of round keys on the
  stack for each call, so that a cipher takes 512 bytes with either backend (992 in 0.1.4). The
  grinding, whose two keys encrypt batch after batch of nonces, expands them once and takes one
  state under each key a batch, both in one call of the two-state rounds. On the AES instructions
  the key schedules run on them too: `AESE` (AArch64) or `AESENCLAST` (x86-64) of a state whose four
  columns hold the last word of the key, so that the row shifts move no byte, its `SubWord` in every
  word. The keys of the levels of a correlated tree, four at a time, and the five of a repetition's
  leaves are scheduled together, their rounds interleaved and their round keys written into the
  ciphers' places. `AESKEYGENASSIST` in place of `AESENCLAST` there took 0.90 to 0.99 times the time
  of these schedules on AMD's Zen 3 and 0.70 to 0.98 on Zen 4, but 1.56 to 5.3 times on Intel's Ice
  Lake and Sapphire Rapids, where it does not pipeline (AES-128 and Rijndael-256, one schedule after
  another and four, five or eight interleaved, 2026-12-14), so the schedules keep `AESENCLAST`. Two
  levels at a time instead of four made completing a pre-signature of L3- and L5-gf16-fast-ct 0.7 to
  2.1 % slower on the AMD EPYC 9B14 and 7.0 to 9.3 % on the Apple M4, and left the deepest stack of
  signing, pre-signatures and verification where it was.
* **The products of the public equations by secret vectors** (the coefficients of the lines over the
  τ repetitions, and x lifted into K as one more lane) form, for each secret vector, its 256
  multiples by shifts and XORs, and each public entry of a matrix selects one: the addresses depend
  on the public matrices only. With GFNI on x86-64 (detected at run time with `std`) each public
  entry, broadcast to every lane, multiplies the secret lanes by `VGF2P8MULB` (the product of
  GF(256) with the field's polynomial `0x11b`, three of them for GF(2¹⁶)), the matrices kept row by
  row as the PRG gives them, each row's sum in registers, and the low-memory mode adds each entry's
  product into the sum of its column: no table, and no address depends on the lanes.
* **Key generation** reads the output of each equation's PRG once against planes of masks of x: the
  masks of the bits of `x_j·x_k` (GF(16), by masks of the bits of `x_j` and the multiples of `x_k`
  by the powers of ρ) or of `x_j·x_k` (GF(2)), then ANDs and XORs of the equations with them, the
  sums multiplied by the public `lift(ρᵇ)`. On NEON the masks broadcast by `LD1R` from memory, their
  bits by `CMTST`, the products by `TBL` on nibbles of public tables, the masks of GF(2¹⁶) doubled
  by `ST2` of a 128-bit register, and the sum leaves the vector registers by `UMOV` in assembly, so
  that no secret moves by `FMOV` (general) or is copied by `FMOV` (register). With GFNI over GF(16)
  (x86-64) the products `lift(x_j)·lift(x_k)` (`VGF2P8MULB` of the lifted x by each lifted `x_j`
  broadcast, lift being a field embedding) are laid out once in the order of the PRG's stream,
  each equation's stream multiplies them by `VGF2P8MULB`, and the sum's bytes fold by
  `VEXTRACTI128`, `VPSRLDQ` and `VPXOR` into a general register by `VMOVD`. Otherwise on x86-64 the
  ANDs and XORs take 32 bytes a step with AVX2 (`VPAND` of the plane in memory, `VPXOR`, in
  assembly) and 16 bytes with SSE2: the SSE2 loop alone had made key generation over GF(2) slower
  than 0.1.5's, whose loop the compiler had vectorized. The low-memory mode forms the masks of a
  chunk of the stream over GF(16) for a pass of equations: on NEON the table `x_j·v` (v < 16) of a
  row from the masks of the bits of `x_j` broadcast by `LD1R` and constant tables (`AND`, `EOR`),
  the masks of its bits by `CMTST`, and the masks of the bits of `x_j·x_k` by `TBL` of those tables
  at `x_k` (DDI 0487 M.d, C7.2.397), on AVX2 the same by `VPSHUFB` in assembly, with GFNI the
  products `lift(x_j)·lift(x_k)` by `VGF2P8MULB`, and elsewhere in words of 64 bits by masks, shifts
  and XORs, `(t << 8) − t` widening each bit to its byte (on 32-bit Arm behind
  `barrier::opaque_arm`, so that LLVM multiplies nothing by 255).
* **The products of the PIOP** (the lines' coefficients times their opening points, and the batching
  by Γ, over the τ repetitions) run lane by lane: on NEON by `PMULL` of eight lanes, the sums kept
  unreduced (16-bit polynomials, the reduction being linear) and reduced once a sum by `SHRN`,
  `XTN`, `PMULL` and `PMUL`, the lanes loaded from and stored to memory. With AVX2 on x86-64
  (detected at run time) 32 lanes a register by shift and add, `VPBLENDVB` selecting the multiples
  by the bits of one factor, and with GFNI by `VGF2P8MULB`. Elsewhere by shift and add on eight
  lanes in a word. A product of GF(2¹⁶) is three of GF(256) (Karatsuba). In the low-memory mode the
  factors that are the same in every lane (`lift(x_k)` and the coefficients of `t1`) are broadcast
  from memory by `LD1R` on NEON, and the words of the lanes are loaded and multiplied by them in
  assembly (`LD1`, `PMULL`, `EOR`), only 128-bit registers passing in and out.
* **SHAKE** over the leaf commitments hashes four repetitions at once where the processor has AVX2
  (Keccak-f\[1600\] on four states, one 64-bit lane each, as the package's `BLC_Hash_com1_batch`
  does), and two at once with the SHA-3 instructions of AArch64 (two states, `EOR3`, `RAX1`, `XAR`
  and `BCAX`, data-independent-time instructions, DDI 0487 M.d C7.2.42, C7.2.260, C7.2.460 and
  C7.2.12, the messages loaded by `LD1`). The low-memory mode hashes two repetitions at once on
  x86-64 with AVX2 by a sponge of two lanes on 128-bit registers, the same permutation. With AVX-512
  F and VL the permutation takes θ's parities and χ by `VPTERNLOGQ` and the rotations by `VPROLQ`,
  on the same registers. SHAKE of one call is the crate's own on x86-64, x86 and AArch64 (little
  endian): the input added to the state by 64-bit words and Keccak-f\[1600\] on 64-bit words, or
  with the SHA-3 instructions of AArch64 by the two-way permutation, each lane loaded into both
  halves of its register (`LD1R`) and the low halves stored back (`ST1`), so that no half is a known
  zero, which the compiler may clear by `FMOV` (register), outside DIT. On these targets the crate
  does not depend on the `shake` and `keccak` crates (elsewhere SHAKE of one call is theirs). No
  branch and no address depends on the data.
* **The folding of the shares** along the Gray code takes no product of secrets: x̄ from the bits of
  the buckets (GF(2)) or public constants under the masks of their bits (GF(16)), ū by Horner's
  rule, products by ξ (`xtime`) and by ν only. On x86-64 its running sums stay in SSE2 registers
  (`MOVDQU`, `PXOR`, `MOVQ`), and which bucket a leaf adds to depends on its index only.
* **Every other product of secrets** (the lift of GF(16) into GF(256), the products of key
  generation over GF(2¹⁶)) is branch-free: on AArch64 a carry-less product in assembly whose
  instructions are all data-independent-time ones (`INS`, `PMULL`, `PMUL`, `UMOV`, among others),
  since the compiler moved the operands of the shift-and-add product into vector registers with
  `FMOV` (general), which DIT does not cover. Elsewhere it is shift and add.
* **The grinding** and the choice of the opened leaves work on public values. The number of
  grinding trials varies, but depends only on `sig_id`, which the signature shows (specification,
  section 4.5).

On AArch64, no instruction outside Arm's list of data-independent-time instructions takes a secret
in the 12 builds of the crate's AArch64 audit (`tools/doit --aarch64`, compile only, its README
gives the method): `aarch64-apple-darwin` and `aarch64-unknown-linux-gnu` with `constant-time`, in
both memory modes, rustc 1.100.1, the library's release build read in its 16 codegen units
(`--emit=asm` with the number of units pinned: without it rustc compiles one unit, which is not the
release build's code, and the reading of this paragraph before version 0.1.6 had been of that one
unit) with the processor's paths and with the portable backend, every function of the crate checked,
and a static library that runs every operation on secrets built with `codegen-units = 1` and
`lto = "fat"`, every function that it reaches checked. Each instruction is checked against the
descriptions of DDI 0487 M.d, each of which says whether the instruction is a data-independent-time
one (B1.5.6), aliases taken for the instructions they stand for. Outside the list are the branches,
none of which depends on a secret (the constant-time check under Valgrind, below), the barriers and
`MRS`/`MSR` of the DIT guard (no other system register passes), `MOVI`, `MOVZ` and `MOVN` of
constants, `ADR` and `ADRP` of public addresses, and the exceptions of the audit's policy, each with
its reason and its count pinned: `UDIV` of public lengths, counts and indexes, and `FMOV` (general)
on public values only (the indexes of the hidden leaves, the loop bound of the bitsliced cipher on
NEON and the lengths and addresses that its kernel compares, the lengths of the slices of a
concatenation, pointers and lengths of vectors, the round keys of public keys, and the constant 1
that the grinding's loops store as a pair), the places of 0.1.5 and those that the changes of 0.1.7
moved. `FMOV` (general) and `FMOV` (register) are two keys of the
policy, so that an exception of the one does not admit the other, a jump through a register passes
only as the jump of a table (an entry loaded from the table's address and summed into the register
it jumps by, none of which these builds have), any line that the audit cannot read is a finding
(inline assembly's lines are read), and so are a directive that puts bytes into code within a
function (`.inst`, `.word`), an instruction outside every function and one on a register of SVE or
SME, the calls out of the fat-LTO program are pinned by callee, caller and number of sites, and each
build must audit its operations, the sponge, its permutation and the ciphers as functions of their
own (a build that lacks one, or that `policy.json` names none for, stops the audit). In 0.1.5, built
with fat LTO for macOS, the `keccak` crate's SHA-3 permutation, inlined into the crate's SHAKE,
cleared the upper halves of the Keccak state's registers by 50 `FMOV` (register) (C7.2.156, outside
the list): secrets in an instruction that DIT does not cover. SHAKE of one call is now the crate's
own on AArch64 (above), whose loads and stores of the state in assembly leave the compiler no lane
to move to a general register, and the `keccak` and `shake` crates are no longer dependencies there.
The compiler had also copied 64-bit vector registers that held secrets with `FMOV` (register), on
Linux only, once in key generation and twice in the low-memory products by broadcast factors, which
the doubling by `ST2` and the products in assembly above remove (a copy of a 128-bit register is
`ORR` (vector), which DIT covers). Another compiler may allocate registers otherwise, so the audit
holds for these builds.

On x86-64 and 32-bit x86, no instruction outside Intel's list of data-operand-independent-timing
instructions (ID 768547, updated 2026-02-23) takes a secret in the 52 builds that the crate's audit
covers (`tools/doit`, its README gives the method): `x86_64-unknown-linux-gnu` with the target CPUs
`x86-64` (the default), `x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`, `sapphirerapids`, `amdfam10`
and `sandybridge`, and `i686-unknown-linux-gnu` with its default (`pentium4`), `haswell` and
`znver3`, each with the default features and with `constant-time`, in both memory modes, the release
profile, and the two default CPUs again with `codegen-units = 1` and `lto = "fat"`, as many users
build, rustc 1.100.1 and the versions of the dependencies in the workspace's `Cargo.lock` (a build
that resolves another version or source stops the audit). The audit builds a program
(`tools/doit/driver`, a member of the workspace, so that its builds do not depend on the directory
of the checkout) that runs every operation on secrets (key generation, signing, pre-signing and its
end, a secret key's encoding, decoding, clone, `==`, `!=` and wiping, a key pair's clone) and checks
every instruction of every function that holds the crate's code or that those reach by calls, the C
library's copies, fills and allocator aside, each call out of the program pinned by callee, caller
and number of sites (so that a comparison of secrets by `bcmp` would show). Besides the list it
allows the branches, whose conditions and targets the constant-time check below verifies on the AVX2
paths (jump tables only where the index has a bound and every entry up to it lands in the same
function), no-ops, and plain moves and zeroing idioms in encodings that the list does not name:
`VMOVUPS`, `VMOVAPS` and `VMOVSS` unmasked, the VEX and EVEX forms of listed moves (a move under a
mask is a blend, a finding), move vectors, secret ones among them, and `VXORPS`, `VXORPD` or `XORPD`
of a register with itself zero one. Intel lists `MOVUPS`, `MOVAPS`, `MOVSS` and `XORPS` and the VEX
forms of other moves (`VMOVDQU`, `VMOVD`, `VMOVSD`), and these copy the same bits without looking at
them: a judgment of this crate, not Intel's word (the PD moves, `MOVUPD`, `MOVAPD` and their VEX
forms, are not allowed: no audited build has them). By the same judgment the memory forms of SSE2's
`movsd` (`MOVSD_XMM` in Intel's naming, where `MOVSD` is the string move), the legacy encoding of
the listed `VMOVSD`, are admitted and counted per build: LLVM moves eight-byte pieces of copies on
i686 with SSE2 by them, which no barrier or listed instruction replaces there, and loads a few on
x86-64. Its register form, which merges into its destination (a blend), and `CMPSD_XMM` stay
findings, and no audited build has them. The audit reads the other names as XED gives them too: a
locked instruction is `ADD_LOCK` and so on, which the list does not name (the programs' locked
instructions are all outside the audited functions), and a compare into a mask register printed as
`vpcmpeq` or `vpcmpgt` is named by its bytes, since binutils 2.42 prints EVEX's `VPCMPD` of
predicate 0, which the list does not name, as `vpcmpeqd`. Every other instruction outside the list
is an exception of the audit's policy, each with its reason and its count in each build pinned, all
on public values: `DIV` of lengths, `TZCNT` and `BSF`, `LZCNT`, `BSR` and `BLSMSK` of indexes and
parameters, `BZHI` and `BEXTR` of lengths, bounds and the processor's features, blends, gathers and
shuffles that collect slices (their pointers and lengths), `VPEXPANDQ` of the PRG's counters, a
scatter of the constant `None`, `VMOVW` of the grinding's values, `VPERMT2B` and `VTESTPS` of the
equations' coefficients, `BEXTR` of the round keys of public keys, the shuffles and bit lengths of
the grinding on the bitsliced cipher (whose values are all public), on x86 moves and blends of
references, of the fields of a decoded key and of the indexes of batches of repetitions, and for
`amdfam10` (and `bdver2`) SSE4a's `INSERTQ` and for `sandybridge` (and `bdver2`) AVX's `VXORPS` and
`VBLENDPS` of the equations' coefficients, which LLVM gathers with them on those processors. Where
the target has AVX but not AVX2 (`sandybridge`, `ivybridge`, `bdver1` to `bdver4`), LLVM vectorized
the logic of the products and folds on words of secrets into AVX's floating-point instructions,
which the list does not name: the code goes through a barrier there (`barrier::opaque_avx1`, nothing
on other targets, so that their builds do not change). The audit builds for `core2` and `bdver2`
too, with their findings pinned per build, but leaves them out of this claim: on `core2` LLVM copies
values of fixed size with `REP MOVSQ`, which the list does not name (it names the byte, word and
doubleword forms), and on `bdver2` it takes AMD's XOP and TBM (`VPROTQ` for the rotations of SHAKE's
permutation of two lanes, which runs there on secrets, `VPPERM`, `VPSHLQ`, the comparisons
`VPCOMGTUQ` and `VPCOMLTUQ`, `BEXTR` with an immediate) and AVX's floating-point logic, moves and
masks, which no vendor document lists.

The audit shows these builds, not every build. It does not cover other feature sets (`signature`,
`ctgrind`, without default features or without `std`), the builds without `std` with target features
(`x86-64-v4` without the feature `std`, for one), the backend cfgs (`portable`, `avx2`), other
profiles (debug, `opt-level` `s` or `z`, thin LTO, fat LTO or one codegen unit on other target CPUs
than the two defaults), other target CPUs (`-C target-cpu=native`, for one) and other x86 targets,
other versions of rustc and other compilers, other versions of the dependencies than Cargo.lock's (a
`cargo update` among them), the code of generic and of `#[inline]` functions as a caller's crate
instantiates and compiles them (the program uses a generator of its own), and any operation on
secrets that the program does not run: any of them may choose other instructions, which a run of
`tools/doit` on the build shows.

Left to itself, LLVM put secrets into instructions outside the list in most of these builds, 0.1.5
included (its default build too: the changelog lists them). Where the target has AVX, integer XORs,
ORs, blends and unpacks of vector registers came out as their floating-point twins (`VXORPS`,
`VXORPD`, `VORPS`, `VBLENDPS`, `VSHUFPS`, `VUNPCKLPS`, `VMOVLHPS` and others) wherever no integer
instruction stood next to them, and in the default build `SHUFPS`, `UNPCKLPS`, `MOVLPS` and `XORPD`
did so in the SSE2 cipher, the trees and key generation. With AVX-512 VBMI blends and byte shuffles
merged into `VPERMB` and `VPERMT2B` (Rijndael-256's permutation, the masks of key generation), with
AVX-512 stores became `VPSCATTERQQ` (the trees, the packing of x), for Zen 3 an `INSERTQ` (SSE4a)
and `VMOVMSKPS` appeared in products of GF(256), for Sapphire Rapids `VMOVW` of AVX-512 FP16, and on
32-bit x86, whose portable code LLVM vectorizes with SSE2 for its 64-bit words, `ANDPS`, `ANDPD`,
`ORPS`, `SHUFPS`, `UNPCKLPS`, `MOVLHPS`, `MOVLPS` and `CVTTPS2DQ` in the products of the PIOP, the
trees, the folding, key generation and the bitsliced cipher, with AVX `VXORPS` in the bitsliced
rounds, and with BMI `BEXTR` of a shift and a mask of the bitsliced words. Once some XORs were in
assembly, the chains of loads, XORs and stores next to them, which no longer had an integer
instruction beside them, came out as `XORPS` and `MOVLPS` (the folding). The crate keeps those
operations to listed instructions: single instructions in `asm!` where the compiler's choice of
encoding is the problem (`PXOR`, `PAND`, `POR`, `PANDN`, the unpacks, `PSLLDQ`, `PSHUFD`,
`VINSERTI128`, `MOVD`, `MOVQ`, in their VEX forms where the target has AVX: the folding's blocks,
the XORs of byte strings, key generation's fold and the running sums of the products on x86-64, the
low-memory mode's sums on AVX2), values held in general registers or hidden from the optimizer where
vectorization is (one register of 64 bits on x86-64, two of 32 on x86: the ends of byte strings and
on x86 their whole XORs by 64-bit words, products of GF(256) at run time, the masks of key
generation, a blend's mask, the words of the portable products, on x86 of their running sums, of the
bitsliced cipher and of the interleaving of blocks, the same in every x86 build), the masks of the
bits and nibbles of secrets hidden, so that a shift and an `AND` cannot become `BEXTR`, the
folding's SSE2 code of x86-64 on x86 too, and a SHAKE of one call of its own on x86-64 and x86 (its
Keccak-f\[1600\] on 64-bit words, the input added by 64-bit words), since the `shake` crate's
absorption became `VXORPS` and the `keccak` crate from version 0.2.3 on picks AVX2, AVX-512 and BMI
permutations of its own at run time, which the audit would not see: on x86 the crate does not depend
on those two crates. Secret keys compare without an early exit on x86-64 and x86 in every build. On
x86-64 these changes cost the default build 1.6 % of the time of an operation or less in the
geometric mean on the AMD EPYC 9B14 of the measurements and at most 7 % (signing and verification at
level 1 over GF(2)), some operations faster, key generation on an AMD EPYC of the Milan generation
at most 2 % (the
[performance section](https://github.com/votura-io/quadric/blob/main/mqom/docs/performance.md)).
Intel describes the listed timing on Ice Lake and later Core
processors (and Gracemont and later Atom ones) for when DOIT mode is enabled
(`IA32_UARCH_MISC_CTL[DOITM]`, MSR 1B01H, set by privileged software, which this crate does not do),
and says that software on earlier processors "may assume" it. The paths that need GFNI or VAES
besides AVX2 (the products by `VGF2P8MULB`, the encryption on VAES) run only on processors of the
first kind (Intel's processors with AVX2 and GFNI or VAES begin with Ice Lake and Gracemont), while
the Keccak of AVX-512 F and VL (the four-way permutation, and the two-way one of the low-memory
mode) also runs on Skylake-SP and -X, Cannon Lake (the Core i3-8121U of 2018: AVX-512 F, CD, DQ, BW,
VL, IFMA and VBMI, no GFNI or VAES), Cascade Lake and Cooper Lake, which have AVX-512 and predate
Ice Lake, and the AVX2 and SSE2 paths also run on processors before them. The list says nothing of
AMD processors.

On x86-64, Valgrind 3.26 stops at the first instruction of AVX-512, GFNI or VAES (`SIGILL`) and
reports none of them to the program, so the constant-time check runs the AVX2 paths there, and the
paths with them were checked another way: their sources for the branches and the addresses (all on
public lengths and indexes), and the audit above for their instructions. Intel SDE runs their tests
and known answers on processors without them
([docs/testing.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/testing.md)).

The targets that run the tests under QEMU (`tools/qemu`) have no audit of their instructions, but
their multiplications, divisions, branches and table lookups were read in the library's builds for
`thumbv6m-none-eabi`, `thumbv7m-none-eabi`, `thumbv7em-none-eabihf` and
`riscv64gc-unknown-linux-musl`, with and without `constant-time`, in both memory modes (rustc
1.100.1, 16 codegen units, line tables, and the divisions in the optimized LLVM IR, every operand
traced, 2026-12-17). A `UDIV` takes 2 to 12 cycles by its operands on Cortex-M3 and Cortex-M4, and a
`UMULL` 3 to 5 on Cortex-M3, which ends it early by the size of its operands, where `MUL`, `MLA` and
`MLS` take one or two cycles (table 3-1 of their technical reference manuals, ARM 100165_0201 and
100166_0001). ARMv6-M has no division and no multiplication of 64 bits: a division calls
compiler-builtins' `__aeabi_uidiv` or `__aeabi_uidivmod`, which branch on their operands, a product
of 64 bits `__aeabi_lmul`, and a Cortex-M0 takes 1 or 32 cycles for every `MULS`, as the chip
implements it (DDI 0432C, 1.4.1). RISC-V's Zkt includes multiplication but not division or
remainder (Scalar Cryptography 1.0.1, 31.1.5.5.2). The library divides only lengths, counts and
parameters (116 divisions in the default mode, 138 in the low-memory mode on 32-bit Arm, 115 and
132 on riscv64: slice lengths, fields of the parameters, the position in a sponge's block, the
repetitions of a batch), and its long multiplications on ARMv7-M are the reciprocals of divisions of
lengths by constants (by 3, 5, 17 and 168, with shifts for their multiples by powers of two, such
as λ = 24 and SHAKE's rate of 136) and sizes of allocations. The products by `0x1b` and `0xff` of
the fields' words, `MUL` on ARMv7-M and `mul` on riscv64 in a fixed time, had been calls of
`__aeabi_lmul` with secrets on ARMv6-M (about 3,100 to 3,700 call sites a build, in the products of
the PIOP, the doublings of the multiples and key generation): on 32-bit
Arm they are now shifts and XORs behind an empty block of inline assembly (`barrier::opaque_arm`,
since LLVM turns such shifts back into a product when it sees that their bits do not overlap), and
`__aeabi_lmul` takes only the expansion of the bitsliced cipher's public keys, the doublings of the
public coefficients and sizes of allocations, while a unit test holds the forms to the constant
ones. The conditional branches and Thumb-2's `IT` blocks of the fields' code and the bitsliced
cipher are on loop bounds, lengths, λ and the bounds of slices, but for the products of single
elements of GF(256) (`mul8`), whose masks LLVM turns into branches on ARMv6-M and riscv64 and into
`IT` blocks on ARMv7-M: only verification calls them (the opening's evaluations), on public values.
No table is indexed by a secret: the S-box's table serves the key schedule of public keys, and the
multiples of the PIOP are selected by the equations' public coefficients.

CI checks that reading on every push (the job `sites`, the repository's `tools/sites`): it builds
the programs of the job `qemu` again with line tables, in both memory modes, and every conditional
branch, `IT` block, division, long multiplication of the Cortex-M3, load or store at an index in a
register, jump through a register and call of the runtime's arithmetic (`__aeabi_uidiv`,
`__aeabi_lmul`, `memcmp` and their kin) must come from a line of the crate, or of generic code
instantiated with its types, that `tools/sites/sites.json` records with its reason: 2,755 lines by
class, 1,318 of them lines of the crate's source, read for that record (rustc 1.100.1, 2026-12-17,
the 155 lines of the low-memory mode's key generation in 0.2.0, the 36 that side-channel-toolkit
0.2.5 moved on 2026-12-18, and on 2026-12-19 the 56 that this version's code moved, in the window
and the walk of the big tree, the keys' schedules, the copies and the sponges, the 7 that keccak
0.2.4 moved, and the 98 that the low-memory mode's key generation in chunks moved: its cursor in
the stream, the parts of rows, the copy of `b̂`, the PRG's reads and the allocations). The reading
found no site that takes a secret. `mul8`'s branches and `IT` blocks are in the evaluations of
verification alone (every function that holds them, in the 16 builds), `xtime_word`'s calls of
`__aeabi_lmul` on ARMv6-M multiply ξ⁵ by the public equations' coefficients, the S-box's lookups and
the products of the bitsliced key's expansion take the bytes of public keys (every key that the
cipher is scheduled with is public: the tweaked salts, the grinding's keys and the equations'
seeds), and the crate's `min` and `max` take lengths and counts, never an element. A compiler or a
change of the code that brings another site fails the job until the site is read. The probes of
`src/probes.rs` (`--cfg quadric_mqom_probes`, not part of the API: the products of 0.1.8's forms,
the lane products of the PIOP on one word, the lift and the reading of the elements of x, and in the
low-memory mode the masks of the products of key generation in words of 64 bits) pass
side-channel-toolkit's `ct-asmcheck` in every build, and it finds the three leaks planted among them
(a branch, a lookup and a division on a secret) on every target. The bitsliced cipher has no probe:
its block function reads λ and its round keys through a pointer, which the checker takes as secret.
The records hold the code that the programs link: the comparison of secret keys, which they do not
call, is not among them (without `constant-time` it exits early on these targets, as said below).

Key generation, signing, pre-signatures and their finalization run with Arm's DIT set where the
processor has it ([`dit`](https://docs.rs/side-channel-toolkit)), under which Arm requires the time
of every data-independent-time instruction not to depend on its data, and secret keys compare
without an early exit. Without the feature, no guard sets DIT, and keys compare with an early exit
except on x86-64 and x86, where they never do. The rest is constant time in every build.

The secrets are wiped on drop, eight bytes at a time (side-channel-toolkit's `wipe::SecretVec` for
the vectors of field elements and of multiples, `wipe::Scratch` for the bytes: the byte by byte
wiping of a `Vec` took a quarter of signing, and half of key generation), a pre-signature when it is
finalized, and key generation, signing and pre-signatures overwrite 32 KiB of the stack below their
frames, with the feature `zeroize`, on by default, which a test holds to the stack that they use
([docs/testing.md](https://github.com/votura-io/quadric/blob/main/mqom/docs/testing.md)).
Wiping is best effort: the compiler may copy a secret where no wiped object reaches.
