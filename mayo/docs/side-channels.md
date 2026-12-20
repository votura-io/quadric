# quadric-mayo: Side channels

Part of the documentation of quadric-mayo, whose
[README](https://github.com/votura-io/quadric/blob/main/mayo/README.md) gives the overview.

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
data-independent timing, so whether it takes the same time for all data is up to the processor. On
x86-64 processors with GFNI and AVX-512 (F, BW and VL), detected at run time, the products of
m-vectors by scalars use `GF2P8AFFINEQB` instead, after MAYO-C's GFNI build: the multiplication by a
scalar is linear over GF(2), a matrix of 8 × 8 bits applied to each byte, and two m-vectors share
the bytes of a register, a nibble each, so that one matrix of 2 × 2 blocks of scalars gives four
products and two sums an element. So do the linear system of signing, whose blocks move by
transposes of 64-bit lanes and of nibbles, whose rows above $`m`$ fold by the matrices of the tail
of $`f`$ and whose $`A r`$ takes the matrix of an element of $`r`$ a 64-bit lane, and $`O x`$ of the
vectors of a signature, the matrix of an element of $`O`$ a lane. The matrices of secret scalars (of
$`O`$, of the vinegar vectors and of $`r`$) come from a table of the sixteen in two registers by
`VPERMT2Q`, the scalar its index in a register, so no address depends on a secret. Which
instructions take secrets is checked by `tools/doit`, a script of Python's standard library, in 28
builds for x86 and eight for AArch64: a program that runs every operation on a secret key for the
four parameter sets (key generation from a seed and from a generator, the encodings, comparisons,
clones and wipes of both forms of the secret key, its expansion, signing with each form,
verification), built in release for the x86-64 target with `-C target-cpu` set to `x86-64`,
`x86-64-v3`, `x86-64-v4`, `znver3`, `znver4`, `sapphirerapids`, `amdfam10`, `sandybridge`, `core2`
and `bdver2` and for `i686-unknown-linux-gnu` for its own CPU and for `znver3` and `haswell`, in the
release profile (16 codegen units), and for the x86-64 target at its default CPU with one codegen
unit and fat LTO, which many users choose for speed, each with the default features and with
`constant-time`, with the dependencies of `Cargo.lock`, the profile, the compiler and its flags
pinned on the command line. From `objdump` it reads every function that may hold secrets: the
crate's (all but verification, public keys and signatures, the expansion of `P1` and `P2` from the
public seed, $`t`$ and $`\Lambda`$ from the hash of the message and the salt, the AES-128-CTR of
public seeds and CPUID, which it lists with their reasons), those of `subtle`,
`side-channel-toolkit` and `zeroize` (SHAKE256 runs on the crate's own Keccak on x86, so that no
secret reaches the `shake` and `keccak` crates there), and those of the program that the crate's
code inlines into. It stops with an error where a function that computes on secrets (the products,
the linear system, signing, key generation, the Keccak permutation, each instance named) is not
among them, and it fails on any instruction that is not on Intel's list of instructions whose time
does not depend on their data operands (updated 2026-02-23), on any jump or call through a register
or a table, on any byte that objdump cannot decode and on any line it cannot read as an instruction,
and on a legacy SSE instruction in a function with 256-bit or 512-bit code (the SSE/AVX transition
of Intel's processors: the same pattern made key generation take up to 1.39 times as long on AMD's
Zen 3, which the rule also finds), but for these. Control flow, whose conditions are public by the
crate's design (no branch on a secret), and `NOP` and `ENDBR64`. The moves `VMOVUPS` and `VMOVAPS`
in their VEX and EVEX encodings, unmasked, the encodings of `MOVUPS` and `MOVAPS`, which are on the
list, plain copies of bits in the encoding that LLVM picks by its execution domain: a judgment
beyond Intel's list, as LLVM uses them for the copies of secret arrays throughout (up to 2,211 and
220 of them in a build). Their masked forms, which copy the lanes that a mask selects, are findings
unless pinned for a function with a reason (none of the builds has one). The memory forms of SSE2's
scalar move `MOVSD` (XED's `MOVSD_XMM`: the list's `MOVSD` is the string move), a 64-bit load into
an `XMM` register or a store from one, the legacy encoding of `VMOVSD`, which is on the list: the
same judgment, as LLVM loads and stores the 8-byte pieces of memory copies with it on i686 with SSE2
and no barrier or listed instruction replaces it there (with AVX it takes `VMOVSD`), each site
pinned per build and function. Its register form, which merges the low half of one register into
another, and `CMPSD` are findings, as are the double-precision moves `MOVUPD`, `MOVAPD`, `VMOVUPD`
and `VMOVAPD` (none of them is left). The XOR of a register with itself, a zeroing idiom with no
data operand. `DIV` and `BZHI` on lengths and counts (and TBM's `BEXTR`, with which `bdver2`'s
builds mask the same counts), and jumps and calls through a register or a table (the matches on the
parameter set and on public dimensions, and key generation's calls of the source of the rows of `P1`
and `P2` through its table of methods, and `memset`, `memcpy`, `subtle`'s `black_box` and the
toolkit's wipe, whose address LLVM holds in a register), allowed only in the functions where each
was read in the disassembly (the script names them and why) and only as many as were read there in
each build, so that one more or one fewer fails. On x86-64 a call through the GOT has a fixed
target, which `objdump -R` names. On i686 the script resolves no call through memory (`call DWORD
PTR [ebx+…]` is a finding unless pinned), and the builds reach the C library through the PLT, direct
calls that it does not follow: it reads every function by its name and follows no address, so a
function that the code reaches through an address relative to the GOT is read if it belongs to an
audited crate. All 28 builds pass (rustc 1.100.1, 2026-12-16), the two i686 builds for the target's
own CPU (`pentium4`, SSE2 without AVX) with 944 memory forms of `MOVSD` each, in 43 functions, the
copies of eight bytes of secret data, and no other build with one. `amdfam10` (K10, SSE4a without
SSSE3) and `sandybridge` (AVX without AVX2) keep to the list and these exceptions. With AVX but not
AVX2, LLVM had made the portable code's 64-bit logic AVX's floating-point instructions on 256 bits
(`VANDPS`, `VORPS`, `VXORPS`, `VSHUFPS`, `VBLENDPS`, `VSHUFPD`, `VMOVLPS`, `VMOVUPD`), which the
list does not hold, in the transposes and the masks of the linear system, `y − A r`, the rank test
and the masks of a scalar, and `gf16::opaque_avx1`, a barrier where the target has AVX but not AVX2
and the identity elsewhere, now holds those values in general registers. `core2` and `bdver2` are
audited with instructions that the list does not hold, which the script allows in their builds
alone, pinned per function and count and not judged (`PROCESSOR_ALLOWED`), so that the rest of their
code is checked and a change fails: `core2` copies values of 72 bytes or more with `REP MOVSQ` (the
list holds `REP MOVSB`, `REP MOVSD` and `REP MOVSW`), and `bdver2` (AMD's processors with XOP,
`bdver1` to `bdver4`) takes XOP's compares and shifts by vectors (`VPCOMGTB`, `VPCOMNEQB`, `VPSHLB`,
`VPSHLW`, `VPSHLQ`) in the AVX2 elimination and the portable products, and SSE4a's `INSERTQ`,
instructions of AMD alone. What this section claims of the audited builds does not extend to these
two processors. TBM's `BLSFILL`, which `bdver2`'s builds made of the mask of the AVX2 pivot, gives
way to a barrier where the target has TBM (`gf16::opaque_tbm`). Those of 0.2.4 did not, its default
build among them, with 215 instructions off the list in 38 functions: LLVM had turned `gf16::add` in
the AVX2 products (`avx2::m_and_vpv_in`, `avx2::p3_upper_in`) into `VXORPS` on secret m-vectors,
`gf16::element` in the right-hand side of signing into `ANDPD`, the multiples by $`x`$ of the
columns of $`O`$ into `SHUFPS`, and the portable products and linear system into `ANDPD`, `XORPD`,
`SHUFPD` and `MOVLHPS`. Built for newer processors it had 198 to 851 a build, gathers and scatters
(`VPGATHERDQ`, `VPSCATTERDQ` and the like), `VPERMT2B`, floating-point logic and shuffles (`VXORPS`,
`VANDPS`, `VXORPD`, `VBLENDVPD`, `VMOVLHPS`, `VUNPCKHPD`), `BLSI` and `BZHI`, and for i686 1,846
(`ANDPD`, `XORPD`, `UNPCKLPD`, `SHUFPS` and others). An empty `asm!` on x86 (`gf16::opaque`) now
holds such values in general registers where that happened, and where a shift and a mask of a
secret, or a chain of loads, logic and stores on secrets, has the shape that became such an
instruction elsewhere, so that those loops stay scalar on listed instructions. On i686, where a
64-bit operation takes two instructions and LLVM had packed the words into SSE2 registers past those
barriers, the multiples by the powers of $`x`$, the masked sums of the products and the sums of
m-vectors work on the 32-bit halves of each limb, each half in a general register before and after
each operation, where SSE2 is off (`gf16::halves`). With SSE2, which every x86-64 processor has and
the target `i686-unknown-linux-gnu` enables, those operations are assembly of listed instructions
(`gf16::sse2`: `MOVDQU`, `MOVDQA`, `MOVQ`, `PSHUFD`, `PUNPCKLQDQ`, `PUNPCKLBW`, `PUNPCKHBW`,
`PACKUSWB`, `PAND`, `POR`, `PXOR`, `PSLLQ`, `PSRLQ`, `PSLLW`, `PSRLW`), so that the portable
products of processors without AVX2 and of i686 run two limbs to a register: the products of one
m-vector by the scalars of a row or a column of a matrix (`gf16::madd_columns`) are one loop, the
m-vector's multiples by $`x`$, $`x^2`$ and $`x^3`$ prepared in registers once, as `(p_0, p_1)` and
`(p_2, p_3)` pairs of limbs crossed so that the masks of two bits as they lie in memory, and the
same with their halves swapped, multiply them with one `PAND` each. An entry of `P1` and its
transpose share the prepared multiples (on i686, with too few general registers for both targets'
pointers, the second target's accumulator and masks are read from memory between the two loops). The
echelon form packs and unpacks its rows sixteen elements a register (`PACKUSWB`, `PUNPCKLBW`), sums
the candidate rows into the pivot row two limbs a register, and keeps its masks and comparisons in
registers behind `gf16::opaque`, and the back substitution works on columns, sixteen rows a
register. In the AVX2 functions the sums of m-vectors are assembly in the VEX encoding (32 bytes at
a time for the upper triangle of `P3`, as the products write its entries), and the sums of shifted
m-vectors of the linear system (`m_compute_A_acc`) are assembly too, where a build with fat LTO had
made `VUNPCKLPD` and `VXORPS` of their intrinsics. The GFNI backend writes two loops of moves and
XORs in assembly for the same reason, and the AVX2 sum of $`y - A r`$ folds its lanes in general
registers. On AArch64, where DIT covers neither `FMOV` between general and vector registers nor
`UDIV`, the multiples by the powers of $`x`$, the masked sums and the sums of m-vectors that the
NEON backend leaves to the portable code (the right-hand side of signing, the columns of $`O`$ and
$`O x`$) are assembly of instructions that DIT covers (`gf16::a64`: `LDR`, `LDUR`, `LD1R`, `STR`,
`STUR` of vector registers, `AND`, `EOR`, `SHL`, `USHR`), and `gf16::opaque` holds values in general
registers there too (the shifted sums of the linear system): LLVM had vectorized that code with
`FMOV` on secrets, in 0.2.4 too. The script's `--aarch64` mode reads the assembly of the same
program for `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, every codegen unit of the
release profile and the one module of a build with fat LTO, each with the default features and with
`constant-time`, and fails on any instruction of a function that may hold secrets that the Arm
Architecture Reference Manual does not call a data-independent-time instruction (DDI 0487 M.d), but
for control flow on public conditions, instructions without a data operand, `MRS` and `MSR` of
`PSTATE.DIT`, and `FMOV` of loop counts, of the public rank test and of the parameter set's `k`,
`UDIV` of lengths and, with LTO, the formatter's calls in `Debug` output, each kind in the functions
of this crate named for it and pinned by count, and on any operand of SVE or SME: all eight builds
pass (rustc 1.100.1, 2026-12-16). The crate allocates its zeroed buffers of m-vectors with
`alloc_zeroed` (`matrix::zeroed`) rather than `vec![e; n]`, whose `alloc::vec::from_elem` tests the
element for zero with `FMOV (general)` on AArch64 and with `VORPS` where the target has AVX but not
AVX2, in code that a pin could not tell from a secret's. AES's key schedule on AArch64
(`prng::armv8::expand_key`), whose `SubWord` moves each word of the public seed's schedule from a
vector register with `FMOV`, is not inlined: with fat LTO it had been inlined into key generation.
What the script shows is that these builds, made with this compiler and these versions of the
dependencies, keep to the lists and the exceptions: the barriers and the assembly stop what LLVM
did, and another version may choose otherwise, which a run of the script then shows. It does not
read other versions of rustc or of the dependencies (a crate that depends on this one resolves its
own), nor calls into the C library, whose `memcpy` and `memset` copy and clear secrets with the
instructions glibc picks for the processor (the secret $`x`$ of a signature, for one, which
`signature_vectors_in` copies with `copy_from_slice`), nor other builds: other sets of features
(`no_std` builds that compile in GFNI or AVX2 with `-C target-feature`, `signature`, `ctgrind`,
`zeroize` off), the configurations `quadric_mayo_backend`, other profiles (thin LTO, fat LTO on
other targets and CPUs, other numbers of codegen units, other optimization levels), other target
CPUs (`x86-64-v2` among them) or targets, the generic and `#[inline]` functions as another crate
compiles them with its own types (`keygen` and `sign` with its generator), settings and inlining,
and any operation on secrets that its program does not run. Another build needs its own entry in the
script, with the functions it must read and its sites of `DIV` and `BZHI` (the script's README). The
audit covers the versions of the dependencies in `Cargo.lock`. `MOVABS` is objdump's name for `MOV`
with a 64-bit immediate, `rep movs DWORD PTR` for `REP MOVSD`, and `CMOVA`, `CMOVAE`, `CMOVE`,
`CMOVNE` and the `SET` forms of the same conditions are listed as `CMOVNBE`, `CMOVNB`, `CMOVZ`,
`CMOVNZ` and their `SET` forms. Intel describes that timing for its processors from Ice Lake and
Gracemont on with its DOIT mode enabled (`IA32_UARCH_MISC_CTL[DOITM]`, MSR 1B01H), which privileged
software sets and which no feature of this crate asks for, and lets software assume it on earlier
processors without the mode (its guidance, ID 768873). By path: the GFNI backend needs AVX-512 and
GFNI, which Intel's processors have from Ice Lake on, so on Intel it runs only where the mode
applies. The AVX2 backend and the SSE2 code also run on earlier processors, Skylake-SP, Cascade Lake
and Cooper Lake among them, which have AVX-512 but not GFNI, and there Intel lets software assume
the timing. The list says nothing of AMD's processors, the EPYC 9B14 of the
[measurements](https://github.com/votura-io/quadric/blob/main/mayo/docs/performance.md) among
them. Valgrind cannot check this backend: it stops on GFNI and AVX-512 instructions and its
processor reports neither, so under it the crate runs, and `tests/ctgrind.rs` checks, the AVX2
backend. With AVX2 the sums of shifted m-vectors that make the linear system of signing (MAYO-C's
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
and divides no secret as an integer, and neither does the code that LLVM makes of it for 32-bit Arm
and RISC-V, as read in the assembly of the library for `thumbv7m-none-eabi`,
`thumbv7em-none-eabihf`, `thumbv6m-none-eabi` and `riscv64gc-unknown-linux-musl` (rustc 1.100.1, the
release profile, every codegen unit, with the default features and with `constant-time`,
2026-12-16), and for the divisions in its optimized LLVM IR too. These processors' manuals give the
times. On the Cortex-M3 `MUL` takes one cycle, `MLA` and `MLS` two, `UMULL` 3 to 5, ending early by
the size of its operands, and `UDIV` 2 to 12 (Cortex-M3 Technical Reference Manual, 100165_0201,
Table 3-1). On the Cortex-M4 every multiply takes one cycle and `UDIV` 2 to 12, by its operands
(100166_0001, Table 3-1). ARMv6-M has neither a 64-bit multiply nor a divide instruction, and the
Cortex-M0's `MULS` takes 1 or 32 cycles by the multiplier that the chip implements, whatever its
operands (DDI 0432C, 1.4.1 and Table 3-1). RISC-V's Zkt holds `mul`, `mulh`, `mulhsu`, `mulhu` and
`mulw` among the instructions whose latency must not depend on their data and leaves out division
and remainder (scalar cryptography v1.0.1, 31.1.5.5). On `thumbv7m` the 217 `UMULL` (218 without
`constant-time`) divide lengths, counts and differences of pointers by constants, as multiplications
by their reciprocals, or check the sizes of allocations, and the 30 `UDIV` divide lengths, chunk
sizes and row indices, as on `thumbv7em` (the same code). On `thumbv6m` LLVM had made the masks of
`y − A r` (the bits of $`r`$ shifted by eight, minus themselves) a multiplication by 255, a call of
`__aeabi_lmul` on the secret bits (compiler-builtins' straight-line products of 16-bit halves), and
`gf16::opaque_other`, an empty `asm!` on 32-bit Arm and RISC-V, now hides the shifted value from it:
the calls left multiply sizes. Its divisions are the 244 calls of `__aeabi_uidiv` and
`__aeabi_uidivmod` (245 without `constant-time`), compiler-builtins' binary long division, whose
time depends on the operands, and none takes a secret: every operand of the 305 divisions in the IR
(306) comes from a constant, the length of a slice, a field of the parameter set, a length or a
capacity, a difference of pointers, the count of a loop or the position of the sponge's cursor, none
from an element of a buffer. On `riscv64gc` each multiply in a function on secrets computes an index
or a size, the multiplies by constants of the shape $`2^k + 1`$ are those of the `aes` crate's
bitsliced AES of the public seeds, and the 34 `divu` and `remu` take operands of the same kinds as
32-bit Arm's (252 divisions in the IR). The conditional branches and conditional execution (`IT`
blocks) of the functions on secrets on these targets test loop counts, bounds, the dimensions, the
declassified rank test and, on 32-bit Arm, the public amounts of 64-bit shifts (read by source line,
and in full in the solver and the products of signing), and no table is indexed by a secret. A unit
test checks that every barrier gives back what it takes and that the masks' form is the product it
stands for, also under QEMU on these targets
([What is tested](https://github.com/votura-io/quadric/blob/main/mayo/docs/testing.md)). CI's job
`sites` holds the programs of the job `qemu` to this reading on every push
([What is tested](https://github.com/votura-io/quadric/blob/main/mayo/docs/testing.md)): a source
line with a new branch,
division, long multiplication, indexed access or call of the runtime's arithmetic fails it until it
is read. The reference's products multiply the bit planes of each limb by the integers $`c`$,
$`cx`$, $`cx^2`$ and $`cx^3`$ and rely on multiplication taking a time independent of its operands.
SHAKE256, which takes the secret seed, runs on the `shake` crate (with the SHA-3 instructions of
AArch64 where the processor has them), and on x86 (x86-64 and i686) on a Keccak-f\[1600\] of this
crate (`src/keccak.rs`), its rounds on lanes in registers, with `ANDN` and `RORX` where the
processor has BMI1 and BMI2: no table and no branch on the data in either.

The pivot of a column is sought in the 32 rows past the highest row that a full-rank matrix allows
for it, and the leading one of row `r` in the columns $`r, \dots, r + \lfloor 32/(m - r) \rfloor`$.
Both bounds come from the reference and hold except with a probability of about $`16^{-32}`$ by its
account. They are kept, so that every output stays the reference's.

With the feature `constant-time`, key generation, the expansion of a secret key, signing and the
comparison of secret keys run with Arm's DIT set where the processor has it (side-channel-toolkit's
`dit`). Secret keys compare without an early exit in every build (`subtle`): up to 0.2.6 only with
`constant-time`, the default build comparing their bytes with `==`. Signing tries another counter
exactly when a linear system has rank below `m`, which reveals the number of attempts, as in the
reference. Verification takes only public inputs, the message, the signature and the public key, and
like the reference it indexes memory with the elements of the signature: it sums the entries of the
public key into sixteen bins that they choose. Unlike the public map of quadric-uov, it is therefore
not for signatures that their holder keeps secret. Memcheck checks the build that it runs, on the
inputs that it runs: it does not see instructions whose time depends on their operands, or the
microarchitecture.

The secrets are wiped on drop (side-channel-toolkit's `wipe`): the seed, `O` with the bytes it was
decoded from, and `L` of the keys, the matrices of the elements of `O` that an expanded key keeps
where the GFNI backend signs, and the temporaries of key generation, expansion and signing,
among them `P1 O + P2`, the vinegar vectors and their factors, the matrices `M_i`, the linear
systems and their solutions, and the sponges that hold the secret seed. `P1` and `P2` are not wiped:
the public key determines them. Key generation, the expansion of a secret key and signing then
overwrite 8 KiB of stack below their frames, which held copies of secrets that no type owns. In this
version they used at most 5,672 bytes of it with AVX2 (an AMD EPYC Milan), 5,496 with GFNI and
AVX-512 (an AMD EPYC 9B14), 5,320 with the SSE2 code of processors without AVX2, 5,120 on AArch64
Linux (a Neoverse V2) and 4,416 on AArch64 macOS (an Apple M4), each for signing with a compact key,
and 4,084 on i686, for key generation of MAYO_5 (rustc 1.100.1, 2026-12-16, measured in a new thread
by filling the stack below the caller with a pattern, on macOS in one run, where the depth changes
from run to run, by up to 520 bytes, less after a first call in the same thread: 0.2.5 reached
4,384 in eight runs). Wiping is best effort: the compiler may copy a secret where no wiped object
reaches.
