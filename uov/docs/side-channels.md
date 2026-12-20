# quadric-uov: Side channels

Part of the documentation of quadric-uov, whose
[README](https://github.com/votura-io/quadric/blob/main/uov/README.md) gives the overview.

With the feature `constant-time`, no branch and no memory address depends on a secret: the key, the
vinegar vectors, the linear systems of signing, or a signature that its holder keeps secret and
evaluates with the public map. The scalar field arithmetic is that of the reference, and the
Gaussian elimination that of the package's NEON build over GF(256): rows padded to whole vectors,
the pivot search under masks, and the multiples of the pivot row subtracted a vector at a time. Over
GF(16) it is that of the package's AVX2 build: the 64 × 64 matrix of uov-Is transposed from its
columns into rows of 64 elements packed in 32 bytes, held in registers, the masks of the pivot
search computed at once for a whole column and added by the products of the step before. Vector
products use table lookups in registers, not memory: NEON's `TBL` on AArch64, and on x86-64 AVX2's
`VPSHUFB` (32 bytes) or else SSSE3's `PSHUFB` (16 bytes), which the baseline target lacks and which
are therefore detected at run time (with the feature `std`, otherwise used where the target enables
them), or else, on x86-64 processors without SSSE3 and on 32-bit x86 targets with SSE2 (`i686`),
SSE2, which multiplies each byte bit by bit: the sign of the byte (`PCMPGTB` against zero) selects
(`PAND`) the multiple of the scalar by that bit's power of x, an exclusive or adds it, the next bit
comes to the top as the byte is added to itself (`PADDB`), and the multiples are doublings in
registers, sixteen bytes at a time, without lookups and without a test of a scalar bit, with or
without `constant-time`. Inputs that do not fill a vector are copied into a zeroed buffer first. The
elimination and the tables of the products build the table of each scalar in registers too, with
`PMUL` and `TBL` on AArch64 (as the package's NEON build) and with masks of the bits of each index
and `PSHUFB` on x86-64. With SSSE3 and AVX2 the products of key generation and of the expansion of a
secret key, which sum two or four outputs at once over the same entries, are `asm!` of the same
instructions (`PSHUFB`, `PAND`, `PSRLW`, `PXOR`, loads of the entry and of its tables from addresses
that depend on the entry's index alone, and their VEX forms), so that the compiler's allocation of
the sixteen vector registers no longer changes with the code around them
([Performance](https://github.com/votura-io/quadric/blob/main/uov/docs/performance.md)). Over GF(16)
the keys of uov-Is keep their encodings, two elements a byte, and so do the vectors of key
generation, signing and the public map of the compressed key: a byte is looked up by its two nibbles
as over GF(256), in a table whose halves hold the products moved to either nibble, so that one byte
gives the products of both its elements. The table of a GF(16) scalar is the carry-less products
reduced modulo x⁴ + x + 1 by one more `TBL` on AArch64, and on x86-64 `EXP[(LOG c + LOG i) mod 15]`,
looked up by `PSHUFB`. The expanded public key keeps its rows one element a byte, as
`PublicKey::row` gives them, and its public map looks each byte up once. The portable path of other
targets (`i586`, 32-bit Arm, RISC-V, WebAssembly) multiplies without tables, eight bytes at a time
in a `u64`, and its elimination is the reference's. `RUSTFLAGS='--cfg
quadric_uov_backend="portable"'` forces that path, and the `aes` crate, on every target, `"sse2"`
keeps x86-64 from SSSE3 and above and gives the stream of the public seed to the `aes` crate as
well, `"ssse3"` keeps it from AVX2 and VAES, and `"avx2"` from AVX-512 and GFNI: a configuration of
the final build, for testing these paths on processors that have more. The `aes` crate still detects
AES-NI and VAES at run time, unless its own `--cfg aes_backend="soft"` is set too. The masks that
select the multiples of a vector pass through an optimization barrier (`core::hint::black_box`):
without it, LLVM turned the mask of the top bit of the scalar into a branch on x86-64, as its
assembly showed. Secret keys compare without an early exit (`subtle`).

On x86-64 processors with AVX-512 (F, BW and VL) and GFNI, detected at run time with the feature
`std`, the products over GF(256) and over GF(16) packed take the Galois-field instructions instead
of tables, and those over GF(16) one element a byte stay `VPSHUFB` lookups. Over GF(256), the field
of AES and of this crate, `VGF2P8MULB` multiplies by the scalar in every byte. Over GF(16) packed,
`VGF2P8AFFINEQB` applies the 8 × 8 bit matrix of the scalar, which multiplies both elements of a
byte at once, as the GFNI build of the MAYO package does. The matrix of a scalar is picked from the
sixteen in two registers by `VPERMT2Q`, whose index is the scalar, and the tables of key generation,
signing and the public map keep it, so that a product loads it from a fixed address. The elimination
inverts its pivot over GF(256) by `VGF2P8AFFINEINVQB`, and that of uov-Is multiplies its rows by
`VGF2P8AFFINEQB`. Vectors below 128 bytes take 256-bit registers and longer ones 512-bit registers.
The last register of a block of a vector that does not fill it is the one that ends the block,
overlapping the register before, and blocks shorter than a register (a short vector, or the last
block of a long one, such as the last 16 bytes of the rows of 1,936 bytes in key generation of
uov-Ip) are loaded and stored under masks of their lengths (`VMOVDQU8`), as are no rows of the
elimination, which steps through 32 and 16 bytes. Valgrind 3.26 stops at these instructions, and the
processor that it emulates reports neither AVX-512 nor GFNI, so on processors that have them the
constant-time check under Memcheck runs the AVX2 path.

The instructions that x86-64 and 32-bit x86 apply to secrets are checked instead, in thirty builds:
`tools/doit/doit.py` builds a program of every operation on secrets (`tools/doit/driver.rs`) for
x86-64 Linux with `-C target-cpu` set to `x86-64` (the default), `x86-64-v3`, `x86-64-v4`, `znver3`,
`znver4`, `sapphirerapids`, `core2`, `amdfam10`, `bdver2` and `sandybridge`, and for i686 Linux with
its own processor, `znver3` and `haswell`, and for both with their default processor, one codegen
unit and fat link-time optimization (`lto = "fat"`), as many applications build theirs, the crate
inlined into the program, each with the default features and with `constant-time`, with the
dependencies of `Cargo.lock`, in cargo's release profile pinned by `--config` whatever the
environment says (but a configuration file's `[profile.release.package.*]`, `build.rustc` and
`build.rustc-wrapper`, which it does not override), disassembles it, and follows from these
operations every call and jump and every code address that a function loads, which it may call (no
immediate, as the builds are position-independent, and on i686 also relative to the global offset
table, in whichever register a function holds its address, which the audit finds back along every
path to the addition of the table's offset to the program counter that the function read, as LLVM's
`call`, `pop` and `add` or GCC's thunk make it, with any instructions between them, and the
addresses in the slots of R_386_RELATIVE, which it reads from the binary, as objdump shows them no
addend, an address of code so named by a register that holds the table on some paths only being a
finding). It decodes the jump tables of LLVM's x86-64 form from the read-only data, whose cases are
then jumps within their function, and a call or a jump through a register or a stack slot goes where
the function's own instructions put an address into it, followed back along every path (the
fall-through, the direct jumps, the cases of the decoded tables, and from every call and every jump
that it does not decode to the landing pads and anything else that nothing reaches, but for the
calls of the C library's functions, which never unwind) through moves and spills. One that this does
not resolve is a finding, as is a line that objdump cannot decode or the script cannot read: in the
thirty builds every call and jump through a register resolves, and the i686 builds have none in the
functions checked. Every function so reached, less those that see no secret (panics and the
formatting of their messages, the allocator, the detection of the processor's features, the
expansion of the public seed), may hold only the instructions of Intel's list of data operand
independent timing instructions (ID 768547, updated 2026-02-23, in XED's names: SSE2's scalar
`movsd` and `cmpsd` are `MOVSD_XMM` and `CMPSD_XMM` there and not on it, its `MOVSD` and `CMPSD` the
string instructions, the forms with the prefix `lock` are `ADD_LOCK` and so on, none on it, and
EVEX's `VPCMPD` with the predicate 0, which GNU objdump writes as `vpcmpeqd`, as it writes the
listed `VPCMPEQD`, is told from it by its bytes), jumps, calls and returns, instructions that
compute nothing (`NOP`, `ENDBR64`, and `INT3` and `UD2`, which never run), and plain moves: Intel
lists `MOVUPS`, `MOVAPS` and the VEX and EVEX forms of the integer moves, but not every encoding of
the floating-point moves, which LLVM picks to copy vectors of any type, and this crate judges that
`VMOVUPS` and `VMOVAPS`, the VEX and EVEX encodings of the listed `MOVUPS` and `MOVAPS`, copy their
bits as these do in their forms without a mask register (under one, merging or zeroing, such a move
is a blend, which would need an entry of its own, per function and pinned with its reason: no build
has one), that SSE2's `movsd` between an XMM register and memory, a load or a store of eight bytes,
the legacy encoding of the listed `VMOVSD`, moves its bits as `VMOVSD` does (LLVM takes it for the
pieces of eight bytes of the copies of memory on i686 with SSE2, where the builds for `znver3` and
`haswell` take `VMOVSD`), its form between two registers, which merges into the low half, and
`cmpsd` staying findings, and that `VXORPS` of a register with itself zeroes it whatever it held.
The double-precision moves (`MOVUPD`, `MOVAPD` and their VEX forms), which Intel does not list
either, are not admitted: no build applies one to a secret. The divisions of public lengths are
admitted in the functions and the numbers that `tools/doit/pinned.txt` fixes for each build. A call
may leave the binary only for the C library's `memcpy`, `memmove`, `memset` and `bzero`, which copy
and fill buffers (their code is the host's and outside the audit), its allocator (`malloc`,
`calloc`, `posix_memalign` and `free`, into which LTO inlines Rust's) and `getauxval` (the detection
of the processor's features, which LTO inlines), `_Unwind_Resume`, which a panic reaches, and `bcmp`
(`memcmp` on AArch64 with LTO) on the names of the parameter sets, in one function. A function that
uses 256- or 512-bit registers may hold no legacy SSE encoding, nor call a function that holds one
where a 256- or 512-bit instruction reaches the call without `VZEROUPPER` or a call between (the
transition penalty of Intel's processors, which AMD's timings do not show). A build fails the audit
as well when it reaches less than the functions and the instructions that `tools/doit/functions.txt`
requires, or when an instance of those functions comes or goes. With the tables decoded, three calls
through a register in the signing over GF(256) from a compressed key in the two builds with LTO for
x86-64, which wipe and free the buffers of an attempt whose linear system has no solution, resolve
to the C library's `free`: before, the cases of the function's jump tables counted as reached from
every call and jump of the function, which took the search through the products before them, where
the register points into a vector. In all thirty builds, with rustc 1.100.1 (GNU objdump 2.42,
2026-12-17), the audit finds nothing beyond these admissions and the instructions of the two
processors below, among them, pinned per function, the `movsd` loads and stores of the four builds
for i686 with its own processor (with and without LTO and `constant-time`): 440 in 35 functions
without LTO and 340 in 28 with it, in each feature set, none between registers, in the copies of
keys, seeds and signatures among others. In 0.2.4 an earlier form of the audit, in the fourteen
builds that it then had (all but the tuned i686 ones and those with LTO, rustc 1.100.1), found on
secrets `VXORPS` in every x86-64 build (in the products of the AVX2 path in all twelve, in its
eliminations without `constant-time`, and in key generation, signing and the `shake` crate's sponge
in the builds for processors with AVX2), calls of the C library's `bcmp` on the components of secret
keys in every build without `constant-time`, calls through registers that it could not follow (not
examined) in the five x86-64 builds for processors with AVX2 without `constant-time`, BMI1's `BEXTR`
in those for `znver3` and `znver4`, SSE4a's `INSERTQ` in those for `znver3`, AVX-512 VBMI's byte
permutes `VPERMI2B` and `VPERMT2B` in those for `znver4` and `sapphirerapids` and `VPERMB` in those
for `sapphirerapids` (the unpacking of GF(16) vectors, their tables, the solver of uov-Is), AVX-512
FP16's `VMOVSH` in the one for `sapphirerapids` without `constant-time`, and `VXORPD` in the one for
`znver4` with `constant-time`: in the i686 build with `constant-time` it found only calls of `bcmp`
on the public names of the parameter sets, which every build makes (the CHANGELOG counts each
build's). The crate now unpacks and packs GF(16) vectors with SSE2, has a sponge and a
Keccak-f\[1600\] of its own on x86-64 and 32-bit x86 (the `keccak` crate dispatches from 0.2.3 on at
run time to code that the audit of `Cargo.lock`'s 0.2.2 does not see), adds sums back to memory by
`VPXOR` written out, multiplies in GF(256) and GF(16) by integer products of spread bits rather than
tests of single bits, compares secret keys without `constant-time` eight bytes at a time, and passes
values through optimization barriers where LLVM chose these instructions, and where it could choose
TBM's `BLCIC` for the processors `bdver2` to `bdver4`, none of which the builds for `bdver2` hold
(an empty `asm!` that takes the value in a register, and `core::hint::black_box` in a `const fn`):
on targets other than x86-64 and 32-bit x86 the barriers are the identity. The audit checks
instructions, not whether a branch or an address depends on a secret, the constant-time check's
question. It covers these thirty builds and no others: not other rustc versions or dependency
versions than `Cargo.lock`'s, not the other sets of features (without `std`, `signature`,
`ctgrind`), nor builds without `std` that enable target features, nor `--cfg quadric_uov_backend`,
nor other profiles (debug, `opt-level` `s` or `z`, thin LTO, fat LTO or one codegen unit for the
other processors, `panic = "abort"`) or target processors, nor the functions that a caller compiles
in its own crate: the generic ones (`keygen` and `sign` with the caller's generator, the traits of
the feature `signature`) and the `#[inline]` ones of `field` and `field16`, whose instructions that
crate's compiler chooses, nor the public functions that the driver does not call on secrets:
`field::portable::dot_entries`, and `field::MulTable::mul`, which is for public operands only (the
accessors and `Debug` compute nothing on them). Intel describes the timing of the listed
instructions as independent of their data on its processors from Ice Lake on (and Gracemont on) only
with DOIT mode enabled, the bit DOITM of IA32_UARCH_MISC_CTL (MSR 1B01H), which privileged software
sets, and says that software "may assume" it on earlier processors (Intel's guidance, ID 768873).
The AVX-512 path needs GFNI, which came with Ice Lake, so it runs only where DOITM applies. The
AVX2, SSSE3 and SSE2 paths also run on earlier processors, AVX-512 ones among them (Skylake-SP and
Skylake-X, Cannon Lake, Cascade Lake, Cooper Lake), where the listed timing may be assumed without
it. This crate cannot set the bit, and whether an operating system does was not checked. The list
says nothing of AMD's processors, on which the paths were measured, nor of power or frequency.

Two of the audit's processors are left out of this claim: their builds are audited for everything
else, and these instructions are pinned per function, not judged (`tools/doit/allow.txt`). In the
builds for `bdver2`, AMD's Piledriver, LLVM takes XOP's compares (`VPCOMEQB`, `VPCOMNEQB`,
`VPCOMLTB`, `VPCOMGTB`), its shift of bytes by bytes (`VPSHLB`) and its select (`VPCMOV`) for the
compares and selects of the vector code, in 18 functions, instructions of AMD's processors with XOP
(`bdver1` to `bdver4`) alone, which Intel's list does not hold. In the builds for `core2` LLVM
copies values of 72 to 88 bytes (a compressed secret key with its seed, a signature, a compressed
public key, the state of the public map) by `rep movsq`, in 13 functions, which Intel does not list:
a copy whose count and addresses are public here, but not one of the moves admitted above. So a
build that enables XOP (`-C target-cpu=bdver1` to `bdver4`, or `-C target-feature=+xop`) or targets
`core2` is outside what this page says. The builds for `amdfam10` and `sandybridge` hold nothing
beyond the admissions, since 0.2.7: on processors with AVX and without AVX2 (`sandybridge`,
`bdver2`) LLVM had added up the eight or four terms of each product of the portable path in vector
registers, with `VANDPS`, `VXORPS` and `VSHUFPS` on integers, and made its masks with XOP's `VPSHAQ`
(`bdver2`), which the sum and the masks now prevent by passing through optimization barriers on x86.

Key generation, the expansion of a secret seed, signing and the comparison of secret keys run with
Arm's DIT set where the processor has it (side-channel-toolkit's `dit`: FEAT_DIT known at compile
time on `aarch64-apple-darwin`, detected at run time elsewhere with the feature `std`), followed by
a speculation barrier, and restored on return. With DIT set, Arm requires the time of every
data-independent-time instruction not to depend on its data (Arm Architecture Reference Manual, DDI
0487 M.d, section B1.5.6 and the operational information of each instruction), and every instruction
that these operations apply to secrets is one, `TBL` included: the vector instructions, the moves,
loads, stores and arithmetic of general-purpose registers, and the SHA3 instructions of SHAKE256.
`tools/doit/doit.py --aarch64` checks this, compile only, in six builds with `constant-time` for
aarch64-apple-darwin and aarch64-unknown-linux-gnu: the library in the release profile (sixteen
codegen units), with its own products and with `--cfg quadric_uov_backend="portable"`, every
function of it, and the driver with one codegen unit and fat LTO, the functions that its operations
reach. Every instruction must be one whose description in the manual says that it is a
data-independent-time instruction (`tools/doit/arm-dit.txt`), a branch, a system instruction or one
without data (`MRS` and `MSR` of DIT alone), or an exception of `tools/doit/allow.txt`, pinned per
function (`UDIV` on lengths), in the functions that see secrets: as on x86 it leaves out panics, the
allocator and the AES-128-CTR of the public seed, whose key schedules and software AES move words by
`FMOV`. An instruction with an operand of SVE or SME (a z, p or za register), which the list read
here does not cover, is a finding, and every label of the assembly is read, a function's whatever
its suffix. Outside x86 that stream is inlined, and on macOS its key schedule with it, so the audit
pins the schedule's `FMOV` where the build with LTO for macOS has it: once in the expansion of `P1`
and `P2` and four times in the verification with the compressed key. In all six builds, with rustc
1.100.1 (2026-12-17), it finds nothing else. It finds in 0.2.4, in all four builds of the library,
two `FMOV` between general and vector registers in each of `gf16::packed_table` (the tables of the
vinegar values in signing) and `solve_in::<Gf16>` (the elimination over GF(16)), functions that only
the portable products call, so on targets with NEON only with `--cfg
quadric_uov_backend="portable"`: LLVM vectorized the loop of masks of GF(16)'s product there. The
products of GF(16) are now the integer product of spread bits on AArch64 too, as on x86 (other
targets keep the loop of masks, as their multiplies may take a time that depends on their operands),
and its tables Horner's rule on words. An earlier check of this kind read the assembly that rustc
writes as one codegen unit when no number of units is given, which is not the release build's: it
saw these two functions only with the portable products. On Apple's M3 DIT also turned off the data
memory-dependent prefetcher in the measurements of the GoFetch authors (USENIX Security 2024). A
guard costs about 31 ns on the M4, a nested one 1 ns. Without DIT, whether `TBL` takes the same time
for all data is up to the processor.

The targets that run the tests under QEMU (`tools/qemu`) have no audit of their instructions, but
their divisions and long multiplications, whose time may depend on their operands, were read in the
builds that CI runs: the bare-metal programs for `thumbv6m-none-eabi`, `thumbv7m-none-eabi` and
`thumbv7em-none-eabihf` and the known answers for `riscv64gc-unknown-linux-musl`, with and without
`constant-time` (rustc 1.100.1, built again with line tables, which left the number of these
instructions in each function as it was, 2026-12-17). ARMv6-M has no division instruction, and a
division calls compiler-builtins' `__aeabi_uidiv` or `__aeabi_uidivmod`, which branch on their
operands. A `UDIV` takes 2 to 12 cycles by its operands on Cortex-M3 and Cortex-M4, and a `UMULL` 3
to 5 on Cortex-M3, which ends it early by the size of its operands, where `MUL`, `MLA` and `MLS`
take one or two cycles (table 3-1 of their technical reference manuals, ARM 100165_0201 and
100166_0001), and a Cortex-M0 takes 1 or 32 cycles for every `MULS`, as the chip implements it (DDI
0432C, 1.4.1). RISC-V's Zkt includes multiplication but not division or remainder (Scalar
Cryptography 1.0.1, 31.1.5.5.2). The library divides only lengths: the number of outputs of
`Backend::dot_multi`, the `chunks_exact` of `linear_part_implicit` and `s_and_p3`, and the blocks of
136 bytes of SHAKE256, which the ARMv7-M builds divide by a `UMULL` by the reciprocal, their only
long multiplication in the library. No Arm build has an `SDIV`, a call of `__aeabi_uldivmod` (a
64-bit division) or one of `__aeabi_lmul` in the library, riscv64's `divu` and `remu` divide the
same lengths, and its multiplications there are of sizes and indices.

CI's job `sites` checks that reading on every push (the repository's `tools/sites`) and extends it
to the conditional branches, the `IT` blocks, the jumps through a register, the indexed loads and
stores and the calls of the runtime's routines that divide, multiply, shift or compare: a new one
at a line of the source that `tools/sites/sites.json` does not hold with the reason that it was
read fails the job. All 586 lines by class were read (2026-12-17 to 19). In the builds with
`constant-time` none takes a secret, apart from three that act on a value revealed on purpose:
whether a linear system is singular, twice, and whether two secret keys are equal, the result of
their comparison. Without the feature ten more take secrets, as
[Features](https://github.com/votura-io/quadric/blob/main/uov/README.md#features) says: the
comparisons of secret keys with early exits (`memcmp` on 32-bit Arm, `bcmp` on riscv64), the
elimination's search for a nonzero pivot, and the lookups of the portable products. Probes of the
kernels that take secrets (`src/probes.rs`, compiled only with `--cfg quadric_uov_probes`) must pass
side-channel-toolkit's `ct-asmcheck`, which follows secrets through the registers, the flags and the
stack of a function, on each of these targets, with and without `constant-time`: the products and
inverses of both fields, the tables of a scalar, the test of a pivot, the masked addition of the
elimination and `subtle`'s comparison, and with `constant-time` the products and scalings of
vectors. The checker must find the leaks of three probes that plant one.

Signing retries exactly when a linear system is singular, which reveals the number of attempts,
as in the reference. Memcheck checks the build that it runs, on the inputs that it runs: it does
not see instructions whose time depends on their operands, or the microarchitecture.

The secrets are wiped on drop (side-channel-toolkit's `wipe`): the buffers by `memset` and an empty
block of inline assembly that the compiler must take as reading them, so that it keeps the writes
(by volatile writes of eight bytes on WebAssembly, where the toolkit has no inline assembly), each
multiplication table by two volatile writes of sixteen bytes, and the state of the sponge by
`zeroize`, a volatile write a word. They are the secret key over its whole allocation, the
compressed secret key and the `O` it expands to sign, the vinegar vector and its tables, the linear
systems and their solution, the sponge that holds the secret seed, and the tables and partial sums
of the public map, evaluated at a point that may be secret. Key generation, the expansion of a seed
and signing then overwrite 8 KiB of stack below their frames, more than twice what they use (at most
3,760 bytes on x86-64 with AVX2 and 2,872 with AVX-512 and GFNI, for signing uov-Is from the seed
with `constant-time`, 2,744 on 32-bit x86 (SSE2), and 2,928 on AArch64 macOS, for signing uov-Is
from the seed, as the test `stack_wipe_covers_the_operations` measures them), which held copies of
secrets that no type owns. Wiping is best effort: the compiler may copy a secret where no wiped
object reaches.
