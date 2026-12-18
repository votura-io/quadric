# The instruction audits of quadric-mqom on x86 and AArch64

`doit.py` checks that no build it audits puts a secret into an x86 instruction outside Intel's list
of data-operand-independent-timing instructions ("Data Operand Independent Timing Instructions",
ID 768547, updated 2026-02-23), whose mnemonics `intel-doit.txt` holds. It compiles only: the host
needs none of the instructions. It runs on x86-64 Linux (the binutils of the host read the
programs, and the tool stops on another host unless given `--force`) with rustup's toolchain
1.100.1 (the targets `x86_64-unknown-linux-gnu` and `i686-unknown-linux-gnu`: the tool takes that
toolchain itself, whatever `RUSTUP_TOOLCHAIN` says, `--toolchain` names another), a C toolchain that
links 32-bit programs (`gcc-multilib`, or `--i686-link-arg` for a 32-bit C library elsewhere, which
changes the link only), `objdump`, `addr2line` and `readelf` (binutils) and Python 3.11 or later
(standard library only). It is for the repository's CI and is not in the crate's package.

```sh
python3 mqom/tools/doit/doit.py --jobs 4                   # every build of policy.json
python3 mqom/tools/doit/doit.py --cpu znver4 --mode low    # one target CPU, one memory mode
python3 mqom/tools/doit/doit.py --summary                  # findings counted by place
python3 mqom/tools/doit/doit.py --json findings.json       # every finding, for a closer look
python3 mqom/tools/doit/doit.py --keep programs/           # keep the programs built
python3 mqom/tools/doit/doit.py --policy other.json        # explore builds policy.json lacks
python3 mqom/tools/doit/doit.py --jobs 4 --bless           # pin the exceptions' counts anew
python3 mqom/tools/doit/doit.py --jobs 4 --toolchain stable  # another rustc: counts may differ
python3 mqom/tools/doit/doit.py --i686-link-arg=--sysroot=/opt/m32   # a 32-bit C library there
```

Exit status: 0 when every build is clean, 1 on a finding, 2 when the audit itself fails (a build
or a tool fails, rustc or cargo is not the stable release of `--toolchain`, a dependency resolves
otherwise than `Cargo.lock` has it or is built from elsewhere, `policy.json` names no required
functions for a build, a function that must be audited is missing, a build has nothing to audit,
the host is not x86-64 Linux).

## What it checks

The builds of `policy.json`: `x86_64-unknown-linux-gnu` with the target CPUs `x86-64`, `x86-64-v3`,
`x86-64-v4`, `znver3`, `znver4`, `sapphirerapids`, `amdfam10` (SSE4a), `sandybridge` (AVX without
AVX2), `bdver2` (AVX, XOP and TBM without AVX2) and `core2` (SSSE3), and `i686-unknown-linux-gnu`
with its default `pentium4` and with `haswell` and `znver3` (AVX2 and BMI on x86's portable code),
each with the default features and with `constant-time`, in the default and the low-memory mode,
and the variant `fat-lto` of the release profile (`codegen-units = 1`, `lto = "fat"`, which many
users set) for `x86-64` and `pentium4`: 60 builds (`--variant release` or `--variant fat-lto`
picks). For each it builds the program of `driver/` (every operation of the crate on secrets: key
generation, signing, pre-signing and its end, a secret key's encoding, decoding, clone, `==`, `!=`
and wiping, a key pair's clone) in release with line tables, and disassembles it. The driver is a
member of the repository's workspace, not a default one, so that its builds take the workspace's
`Cargo.lock` and Cargo hashes its path and the crate's relative to the workspace's root: up to
quadric-mqom 0.1.7 the tool wrote it into a temporary directory with a workspace of its own and the
crate's absolute path, and the counts of `doit.lock.json` could depend on the directory of the
checkout. The tool checks the layout first (`cargo metadata`: the driver a member of the workspace
whose root is the repository's) and stops otherwise.

The builds fail closed. The environment loses every variable of Cargo's but `CARGO_HOME`, the
caller's `RUSTFLAGS`, `RUSTC`, `RUSTC_*` (`RUSTC_BOOTSTRAP` among them), `RUSTDOC*` and wrappers,
Cargo's `__CARGO_*` overrides of the release channel and the caller's `RUSTUP_TOOLCHAIN` (the tool
passes its own flags: the target CPU, the memory mode's cfg and v0 symbol names, and its own
toolchain), sets `RUSTC_WRAPPER` and `RUSTC_WORKSPACE_WRAPPER` empty, which overrides a wrapper of a
configuration file, and rustc and cargo must then say the stable release of `--toolchain`.
`--config` pins rustc (the one on the `PATH`) and the release profile, and the same settings for
every package of `Cargo.lock` by name and for `"*"`, against `[profile.release.package.*]` of a
configuration file (a package named both ways makes Cargo stop, which stops the audit). The program
takes the repository's `Cargo.lock`: a build that resolves a package at another version or from
another source (a `[patch]`) stops the audit, and so does a package that Cargo builds from anywhere
but its cache of crates.io (a source replacement or a path override of a configuration file, which
the lock does not show: `cargo metadata --frozen` of the workspace, which reads every package of the
lock from Cargo's cache, as CI's `cargo fetch --locked` leaves it, only the workspace's members as
path packages). Each target and memory mode names the functions that every build must audit
(`required`: the operations and the kernels that take secrets, each instance of a generic one), and
a build without such an entry stops the audit, so that a renamed variant or target cannot turn the
check off. Each build has a new target directory: nothing is reused.

The functions it checks are those that hold code of the crate's sources (by the line tables, so the
callers that the crate's code is inlined into count too) and every function they reach by calls and
jumps, direct, through a PLT stub, through the GOT, or through a register or a stack slot that holds
a function's address loaded from the GOT (a slot in `.got` or `.got.plt` or in the memory that is
read-only after relocation, `PT_GNU_RELRO`: a relocated word of writable data is no GOT slot) on
every way to the call within its function: a forward data flow over the function's blocks (direct
jumps, falls through, the entries of its jump tables, and from each call to its landing pad, read
from `.eh_frame` and `.gcc_except_table`, with the registers that the call may change forgotten),
from the function's entry, a block after a return, a trap or a call of a function that never returns
(`core::panicking`, `_Unwind_Resume` and the like, all `-> !` in the standard library of rustc
1.100.1) reached only by an edge. Of memory it follows only the eight-byte slots of the function's
frame by the stack pointer: a store that overlaps one forgets it, a move of the stack pointer
(`PUSH`, `POP`, `PUSHF`, `POPF`, `ENTER`, `LEAVE` among them) forgets them all, and so does a store
by the stack pointer with an index or with an address that the pattern cannot read (a mask,
`ZMMWORD PTR [rsp+0x40]{k1}`), and once the function lets an address of its frame out (`LEA` of a
slot, a copy of the stack pointer) every call and every store through another register forgets them
all too (a pointer into an array may be taken at its end and run down), every call forgets the slots
below the stack pointer, and the implicit writes of registers count (`LEAVE` writes `rbp`, `MULX`
its second destination, the divisions, `CPUID` and the string instructions theirs). A jump through a
table counts as a branch when the index has a bound (a comparison with `ja` or `jae` after it, with
only moves that leave the flags and the index between them, or a mask by `and`, narrowed by a shift
right, kept by copies of the index and lost at any other write of it, implicit writes and a call's
included, at most twelve instructions before the table's load) and every entry of the table up to
the bound, read from the program, lands inside the same function: a table without a bound is a
finding. Any other call or jump through a register or memory, or with an operand that the audit does
not read (`call DWORD PTR ds:0x804a010`), any byte that objdump cannot decode (`(bad)`), and any
line of an instruction that the audit cannot read (its pattern takes the prefixes and objdump's
pseudo-prefixes such as `{vex}`, and a mnemonic only whole, followed by a space or the end of the
line, so that `mov.s` is no `MOV`) is a finding. On i686 the data flow of GOT loads does not apply:
the tool follows x86-64's GOT through `rip`-relative slots, while i686 reaches its GOT through a
register (`call DWORD PTR [ebx+0x1c]` in a position-independent program), so such a call, a call
through a register and the slots of `R_386_RELATIVE` relocations stay unresolved, a finding in an
audited function, never a call taken as resolved. No immediate is taken for a code address, on
either target. The inline read of the program counter (`call` to the next instruction, then `pop`)
is a direct call into the same function and links to nothing, and a call of `__x86.get_pc_thunk.bx`
links to that function, which is then audited. The audited i686 builds have no unresolved call:
their calls are direct or through the PLT (`call <memcpy@plt>`, whose stub is not followed). The
walk stops at the public boundaries of `policy.json`: panics and their messages, allocation, the
detection of the processor's features, the sort of the hidden leaves' indexes. Each pattern there
matches a whole name (`re.fullmatch`), so every alternative is anchored at both ends. A call to the
C library must be one that `policy.json` allows (copies and fills, the allocator, unwinding, and
`bcmp` from the comparison of public keys only), and every call that leaves the program is pinned in
`doit.lock.json` by its callee, its caller and the number of its sites (`CALL bcmp <...>::eq`), so
that a new one, a comparison of secrets by `bcmp` among them, is a finding until a reviewer accepts
it with `--bless`. The copies of a function that share its name (one a codegen unit, the findings
give the later ones their address) are pinned under the name, their sites summed, since their
addresses move with the program's layout, which differs between machines.

Every instruction of those functions must be on Intel's list (under any of objdump's names for it,
string instructions by their size: the list names instructions as Intel's XED does, where `MOVSD`
and `CMPSD` are the string instructions and the SSE2 scalar double-precision move and compare are
`MOVSD_XMM` and `CMPSD_XMM`, which the list does not name, so objdump's `movsd` and `cmpsd` on
vector registers take those names, a locked instruction is `ADD_LOCK` and so on, none of which the
list names, a string instruction takes its size from the whole word (`rep stos QWORD PTR` is
`REP_STOSQ`, not listed) and its prefix (`REP_`, `REPE_`, `REPNE_`), and a compare into a mask
register that objdump prints as `vpcmpeq` or `vpcmpgt` is named by its bytes, since binutils 2.42
prints EVEX's `VPCMPD` of predicate 0, which the list does not name, as `vpcmpeqd`, the listed
`VPCMPEQD`'s name), or in a class that `policy.json` allows:

* control flow (branches, calls, returns): their conditions and targets are public, which the
  constant-time check under Valgrind verifies on the AVX2 paths (the crate's `tests/ctgrind.rs`).
* no-ops (`NOP`, `XCHG ax, ax`, `ENDBR64`), and `INT3` and `UD2` after panics.
* the VEX and EVEX forms of listed moves (`VMOVUPS`, `VMOVAPS`, `VMOVSS`), unmasked: Intel lists
  `MOVUPS`, `MOVAPS` and `MOVSS`, and other moves in both encodings (`MOVDQU` and `VMOVDQU`), and
  these copy the same bits without looking at them. A judgment, not Intel's word. A merge-masked or
  zero-masked form (`{k1}`, `{z}`) is a blend, not a plain move: a finding unless an exception
  admits it at its place, with its reason and its pinned count. The PD forms (`MOVUPD`, `MOVAPD` and
  their VEX forms), which the list does not name either, are findings: no audited build has them.
* zeroing idioms (`VXORPS`, `VXORPD` or `XORPD` of a register with itself, unmasked).

Anything else is a finding unless an exception of `policy.json` allows it. An exception names the
mnemonics, the places (`file:fn`: the function that the crate's source gives for the line of the
instruction's innermost frame in the crate, by `addr2line -i`, the crate's wrappers `x86.rs` and
`xor.rs` left out, optionally with a piece of that line's text), or for an instruction with no line
in the crate the exact name of the function that holds it, and the reason why the operands are
public there. The number of instructions that each exception allows in each build is pinned in
`doit.lock.json`: any change, a count that drops to zero included, is a finding until a reviewer
accepts it with `--bless`, and a run of every build fails on a place of an exception that allowed
nothing (remove it from the policy). An exception may also admit its mnemonics everywhere, in the
forms it names, counted per build under one key. An exception that names `cpus` holds only in the
builds for those target CPUs. The inline chains are `addr2line -i`'s, each address asked three times
in one run and the third answer kept: binutils 2.42 answers some addresses without their inline
frames the first time a run asks for them, so that a place depended on the other addresses asked,
and the audit stops (exit 2) if the second and third answers differ. The exceptions as of version
0.1.8:

* everywhere, the memory forms of SSE2's `movsd` (`MOVSD_XMM`: `movsd xmm, QWORD PTR [m]` and
  `movsd QWORD PTR [m], xmm`), LLVM's moves of eight-byte pieces of copies on i686 with SSE2, which
  no barrier or listed instruction replaces there, and of a few loads on x86-64: the legacy encoding
  of `VMOVSD`, which Intel lists, admitted under the judgment of the plain moves, provisionally
  until the user confirms it before a release. Its register form `movsd xmm, xmm`, which merges into
  its destination (a blend), and `CMPSD_XMM` stay findings: no audited build has them.
* `DIV` of lengths, counts and indexes by public sizes.
* `TZCNT` and `BSF` of public indexes (the Gray code of the leaves, of the 256 multiples and, in the
  low-memory mode, of the 16 multiples of each half of a byte).
* `LZCNT`, `BSR` and `BLSMSK` of public indexes and parameters (tree heights, walks, windows).
* `BZHI` and `BEXTR` of public lengths, bounds and indexes, and of the processor's features.
* `VBLENDPS`, `VPGATHERQQ`, `SHUFPS` and `VSHUFPS` that collect or concatenate slices (pointers,
  lengths), and on i686 with fat LTO `SHUFPS` of the challenge's vectors.
* `VPEXPANDQ` of the PRG's counter blocks, `VPSCATTERQQ` of the constant `None`.
* `VMOVW` of the grinding's values (encryptions of public nonces under a public key).
* `VPERMT2B` and `VTESTPS` of the equations' coefficients (public).
* `VANDPS`, `VORPS`, `VUNPCKLPD`, `VUNPCKHPD`, `VMOVLHPS` and `BEXTR` of the compressed round keys
  and the key schedule of public keys.
* on x86, `MOVLPS`, `VMOVLPS`, `VBLENDPS` and `VEXTRACTPS` of references, of the indexes of the
  batches of repetitions and of the fields of a decoded key (pointers, lengths and indexes).
* for `amdfam10` and `bdver2`, SSE4a's `INSERTQ` of the equations' coefficients (public: the PRG of
  the public seed), and for `sandybridge` and `bdver2` (AVX without AVX2) `VXORPS` and `VBLENDPS`
  of them where LLVM deinterleaves the pairs of GF(2¹⁶). The code on secrets that LLVM gave AVX's
  floating-point logic on these two processors goes through `barrier::opaque_avx1`, a barrier only
  where the target has AVX and not AVX2 (the other builds compile as before).
* everywhere for `core2`, `REP MOVSQ` (`REP_MOVSQ`, which the list does not name) of LLVM's copies
  of fixed size, and everywhere for `bdver2` the instructions of XOP and TBM that LLVM chooses there
  (`VPROTQ` for the rotations of SHAKE's two-lane permutation, which runs on that processor with
  secret inputs, `VPPERM`, `VPSHLQ`, `VPSHAQ`, `VPSHLD`, `VPCOMGTUQ`, `VPCOMLTUQ`, `BEXTR` with an
  immediate) and AVX's floating-point logic, moves and masks (`VANDPS`, `VXORPS`, `VORPS`,
  `VSHUFPS`, `VSHUFPD`, `VUNPCKHPD`, `VMOVUPD`, `VMOVLHPS`, `VBLENDVPD`, `VMOVMSKPD`, `VTESTPD`).
  No vendor document lists them as data-independent, so these two processors are left out of the
  crate's claim (its README): their counts are pinned per build, so that a change shows, but nothing
  says that they take public values only.

## AArch64 (`--aarch64`)

```sh
python3 mqom/tools/doit/doit.py --aarch64 --jobs 4         # the 12 AArch64 builds
python3 mqom/tools/doit/doit.py --aarch64 --jobs 4 --bless # pin their exceptions' counts anew
```

The same tool, the same host (x86-64 Linux, compile only, no linker, GNU `c++filt` for the names)
and the same fail-closed builds (environment, `--config` pins, `Cargo.lock`'s versions, required
functions, pinned counts, places that allow nothing), with the targets `aarch64-apple-darwin` and
`aarch64-unknown-linux-gnu` (their default CPUs) and the feature `constant-time`, which sets Arm's
DIT around the operations on secrets, in both memory modes: the library's release build with the
processor's paths and with `--cfg quadric_mqom_backend="portable"` (the bitsliced cipher, SHAKE on
64-bit words), its assembly (`--emit=asm`) a file for each of its 16 codegen units, all of one
compilation (without the number of units pinned, rustc writes the assembly of one unit, which is
another code), every function in them checked, and the driver as a static library with
`codegen-units = 1` and `lto = "fat"`, one file of assembly, every function that its exported entry
reaches by calls and tail calls checked, up to the public boundaries above (12 builds). Every
instruction must be in `arm-dit.txt`, the mnemonics of these builds whose description in the Arm
Architecture Reference Manual (DDI 0487 M.d) says that they are data-independent-time instructions
(an alias for the instruction it stands for), or a branch, a system instruction (the barriers, and
`MRS` and `MSR` of the DIT guard: of no other system register), or one without data (`ADR`, `ADRP`,
`MOVZ`, `MOVN`, `MOVI`, `MVNI`, immediates, loads of literals). An instruction with a register of
SVE or SME (`z0.d`, `p0`, `za`) is a finding whatever its base mnemonic. A call through a register
(`BLR`) is a finding, and so is a jump through one (`BR`) unless it is the jump of a table: the
table's address (`ADRP` and `ADD` of a `JTI` label), an entry loaded from it, the target summed from
the entry by `ADD` into the register that `BR` takes, at most eight instructions from the address,
the first `BR` ending the window (the builds have none, and each run counts them). A call out of the
program that the policy does not allow (`bzero`, the stack probe of Darwin, `memcmp` from the
comparison of public keys) is a finding, and the fat-LTO builds' calls out of the program are pinned
by callee, caller and number of sites (the release builds read the crate's codegen units only: their
calls into other crates are not followed). So is any line of an instruction that the audit cannot
read (the compiler's and inline assembly's are read), a directive that puts bytes into a section of
code within a function (`.inst`, `.word`, `.long`, `.byte`, `.quad` and the like: code the audit
could not read), and an instruction outside every function (a label that the parser does not take
for one). Every other instruction is a finding unless an exception of the policy's `aarch64` section
allows it, as on x86, its count pinned: `UDIV` (outside DIT) of public lengths, counts and indexes,
and `FMOV (general)` (outside DIT) of public values, the indexes of the hidden leaves, the loop
bound of the NEON cipher, lengths, pointers and the compressed round keys of public keys.
`FMOV (general)`, between a general and a vector register, and `FMOV (register)`, between vector
registers, are two instructions of the manual and two keys of the policy, so an exception for one
does not allow the other. The section's `required` names the functions that each build must audit:
the operations, the sponge of SHAKE of one call (where 0.1.5's fat-LTO build on macOS had its 50
`FMOV`), its permutation, the two-way Keccak and the ciphers, each where the build keeps it a
function of its own, and `min_functions` the least number of functions a kind of build audits: a
build that the section names no such entries for stops the audit. Each place of an instruction is
its `.loc`, the innermost line: a place in the crate's code is `file:fn`, one in inlined code of the
standard library the name of the function that holds it. The mode shows these 12 builds with rustc
1.100.1 and nothing else (as above: other compilers, profiles, target CPUs, dependency versions and
callers' instantiations are not covered).

## What it does not show

The audited builds are clean, not every build. Not covered: other feature sets (`signature`,
`ctgrind`, without default features or without `std`), builds without `std` with target features
(`x86-64-v4` without the feature `std`, for one), the backend cfgs (`portable`, `avx2`), other
profiles (debug, `opt-level` `s` or `z`, thin LTO, fat LTO or one codegen unit on other target CPUs
than the two defaults), other target CPUs and x86 targets, other versions of rustc and other
compilers, other versions of the dependencies than `Cargo.lock`'s (a `cargo update` among them),
builds without the line tables that the tool adds to the release profile
(`debug = "line-tables-only"`, which give the places of the exceptions: in the three builds
compared, `x86-64` with `constant-time` in both memory modes and the AArch64 library for Linux, they
change no instruction but those of the program's C `main`, which then loads a byte of
`.debug_gdb_scripts` and which the audit does not walk, but that is not checked build by build), the
code of generic and of `#[inline]` functions as a caller's crate instantiates and compiles them (the
program uses a generator of its own), any operation on secrets that the program does not run, and
settings of a configuration file that the tool does not pin (the linker, unstable options of a
nightly compiler). The counts of `doit.lock.json` belong to rustc 1.100.1: another compiler may
choose other instructions or place them on other lines, which a run shows, and a reviewer then reads
the places again before `--bless`.

## When it fails

A finding prints the mnemonic, its operands, the function that holds it and the instruction's
inline chain, innermost first. Either the instruction takes a secret, and the code must change (the
crate's `x86::v128` and `x86::v256` wrappers keep single instructions in `asm!`,
`barrier::opaque` keeps a value in general registers and `barrier::mask8` a mask, `xor::xor_in`
and `xor::xor_to` XOR byte strings by words there), or it does not, and an exception with its
reason goes into `policy.json` after a review of the operands, then `--bless`.

On a shared AMD EPYC of the Milan generation (32 vCPUs of a virtual machine at load about 100,
`--jobs 4`, the i686 builds linked by `--i686-link-arg` against a copy of CI's 32-bit sysroot) the
60 builds took 272 to 298 s with rustc 1.100.1 (2026-12-17), and the 12 builds of `--aarch64` 83 to
84 s.
