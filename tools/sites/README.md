# The sites of the targets without an instruction audit

The crates' instruction audits (`<crate>/tools/doit`) hold the instructions that x86 and AArch64
apply to secrets to Intel's and Arm's lists of data-independent timing. Bare-metal 32-bit Arm
(`thumbv6m-none-eabi`, `thumbv7m-none-eabi`, `thumbv7em-none-eabihf`) and
`riscv64gc-unknown-linux-musl` have no such list beyond what their manuals give, which the crates'
READMEs cite ("Side channels"): a `UDIV` takes 2 to 12 cycles by its operands on the Cortex-M3 and
M4, a `UMULL`, `SMULL`, `UMLAL` or `SMLAL` ends early by the size of its operands on the Cortex-M3
(technical reference manuals ARM 100165_0201 and 100166_0001, table 3-1), the instructions of an
`IT` block whose condition fails have no timing there, ARMv6-M has no division and no multiplication
of 64 bits, which call routines of compiler-builtins, and RISC-V's Zkt holds the multiplications but
not division or remainder (Scalar Cryptography 1.0.1, 31.1.5.5.2). Each crate's code for these
targets was read once for these instructions, for branches and for table lookups on secrets
(quadric-uov and quadric-mayo 0.2.7, quadric-qruov and quadric-mqom 0.1.8). `sites.py` makes that
reading a check of CI: a compiler or a change of the code that brings a new site fails it until the
site is read.

## What it records

For each build, a program that CI's job `qemu` runs is built again in release with line tables
(`CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`, which changes Cargo's hashes of the crates and so
the layout, but no instruction of a Rust function: compared function by function, apart from
addresses, for quadric-uov and quadric-qruov on thumbv6m and riscv64, rustc 1.100.1, 2026-12-17):
the crate's program of known answers for the boards (`<crate>/tools/qemu`) on 32-bit Arm and its
test `kat` on riscv64, with and without `constant-time`, and for quadric-mqom in both memory modes,
the low-memory one too, which the job `qemu` does not run. The job builds with the latest stable
rustc, the tool with the one of the records (`--toolchain`), and with none of the caller's
variables of build time (profiles, flags, linkers, the crates' `QUADRIC_*`). The boards' programs
link with lld's address for the debugging information of discarded functions set to 0xffffffff
(`tools/qemu/build.rs`, `-z dead-reloc-in-nonalloc`), where its default of 0 lies on the code at
the start of the flash and gave it the lines of compiler-builtins' and core's discarded functions.
`llvm-objdump` of the toolchain's `llvm-tools` disassembles it, and these instructions are sites,
in the functions that the symbol table gives a size (lld fills the gaps between Thumb functions with
0xd4d4, which disassembles as a `bmi` that never runs):

| Class | Instructions | Targets |
|---|---|---|
| `branch:eq`, `branch:unsigned`, `branch:signed` | conditional branches (`b<cond>`, `cbz`, `cbnz`, RISC-V's `b*`), by the family of their condition | all |
| `it:<family>` | Thumb-2's `IT` | thumbv7m, thumbv7em |
| `div` | `udiv`, `sdiv`, and RISC-V's `div`, `divu`, `rem`, `remu` and their 32-bit forms | thumbv7m, thumbv7em, riscv64 |
| `longmul` | `umull`, `smull`, `umlal`, `smlal` | thumbv7m (Cortex-M3) |
| `table` | `tbb`, `tbh`, a jump or call through a register (`bx` and `blx` other than returns, a write of `pc`, RISC-V's `jr` and `jalr` other than returns and calls of symbols) | all |
| `indexed` | a load or store at a register plus a register | 32-bit Arm |
| `call:<routine>` | a call of a routine of the runtime that divides, multiplies, shifts, counts or compares (`__aeabi_uidiv`, `__aeabi_lmul`, `__aeabi_llsl`, `memcmp`, `bcmp` and their kin) | all |

The families of conditions are `eq` (equal, not equal, zero), `unsigned` (lower, higher and the
like, as a check of bounds compares) and `signed` (sign, less, greater), so a mask that LLVM turns
into a branch on a sign is a new site on a line that only checked bounds before. An instruction of
an `IT` block, which llvm-objdump writes with its condition (`ldrne.w`, `udivne`, `blne`), is a site
of its own class too.

`addr2line` (the [`addr2line`](https://crates.io/crates/addr2line) crate's program, version 0.27.1,
which follows the inlined calls in the line tables of 32-bit Arm and RISC-V) gives each site its
frames, read from a copy of the program without the assembler's local labels, which rust-lld keeps
on riscv64 and by which addr2line would name the functions (`llvm-objcopy --strip-symbol`), and
the site is recorded by the innermost frame in the crate's `src/`: its file, its
function and the text of its line, not the line's number, which moves with every edit above it. A
site in a function of the standard library or of a dependency that is generic over the crate's types
and has no frame of the crate is recorded by that function, with its generic arguments, and its own
file and line. A site of the crate without a line (line 0, which LLVM gives to code that it merged
from several lines) is recorded by its file and function and counted, since its key says less. The
records do not depend on the checkout's directory or the Cargo home: those of two directories with
Cargo homes of two lengths are the same.

`<crate>/tools/sites/sites.json` holds each line by class once (`<class> | <key>`), one record a
line of the file: its reason (`read`) and, by target (`thumbv6m`, `thumbv7m`, `thumbv7em`,
`riscv64`), the builds that have it (`all` for every build of the crate), or the counts of the sites
without a line. The reason says what the instructions there test, divide or index, and why it is
public. A reason starts with one of `loop:`
(the control of a loop), `bounds:` (a check of an index or a range against a length), `length:`
(lengths, counts, sizes), `size:` (sizes of allocations), `parameter:` (the dimensions of an
instance and its constants), `public:` (values of public keys, signatures, messages or public
seeds), `declassified:` (a value revealed on purpose, as the rank of a system), `constant:` (a
division or multiplication by a constant of a public value) or `variable:` (a site on a secret that
the builds without `constant-time` have by design, as the crate's README says, such as a comparison
with an early exit: the tool accepts it only for a line that no build with `constant-time` has). A
site on a secret in a build with `constant-time` is fixed in the code, not recorded.

## Using it

```text
cargo install addr2line --version 0.27.1 --features bin --locked
cargo install side-channel-toolkit --version 0.2.5 --features asmcheck --bin ct-asmcheck --locked
rustup toolchain install 1.100.1 --component llvm-tools --target thumbv6m-none-eabi \
    --target thumbv7m-none-eabi --target thumbv7em-none-eabihf --target riscv64gc-unknown-linux-musl
python3 tools/sites/sites.py uov                  # the check, as CI runs it per target
python3 tools/sites/sites.py uov --probes         # with the probes
python3 tools/sites/sites.py uov --list           # every line with its reason and an example
python3 tools/sites/sites.py uov --record --list  # the records, and the lines left to read
```

A difference prints `NEW` (a line and class not recorded, with an example: the address, the symbol
and the frames), `GONE` (a recorded one that no build has any more) or `COUNT`. After reading the
new lines, `--record` writes the records again: it keeps the reasons of the lines already read,
gives the new ones an empty reason, and empties the reason of a count that changed, and the check
fails until each has its reason. A reader of a new line looks at what the line's instructions test
or take: the operands of a division, the condition of a branch, the index of a load, and whether a
secret reaches them. The records hold for the rustc that they name (`toolchain`, CI's pinned one).
CI's weekly run with the latest stable rustc shows what a new compiler changes, without failing.

## The probes

`ct-asmcheck` (side-channel-toolkit's `asmcheck`) follows secrets through a function's registers,
flags and stack and finds conditional branches, memory addresses and divisions that depend on them,
in Thumb and RISC-V code too. It takes every value that a function loads from memory, apart from its
own stack and the constants of the program, as secret, which the crates' operations, whose
parameters are in memory, do not fit. So each crate has probes: functions of `src/probes.rs`,
compiled only with `--cfg quadric_<crate>_probes`, that take the secrets of a kernel through a
pointer and its public values as constants, `#[unsafe(no_mangle)] extern "C"` and named
`quadric_<crate>_probe_<kernel>`, and three named `quadric_<crate>_leaky_<kind>` with a leak planted
on purpose (a branch on a secret around a call, a load at a secret index, a division by a secret),
which must be found on every target. `probes::keep()` gives their addresses, each cast through
`*const ()` (rustc denies a cast of a function to an integer, `function_casts_as_integer`), and the
programs take it when built with the cfg (`tools/qemu`, and a test of `tests/kat.rs` on riscv64),
so that the linker keeps them. `sites.py --probes` builds the same programs with the cfg, apart from
the sites, and runs `ct-asmcheck <program> --clean quadric_<crate>_probe_ --leaky
quadric_<crate>_leaky_`.

A probe fits the checker's model when it changes its secrets in place through its pointers: a copy
of them calls `memcpy`, whose stores at an index of the stack the checker cannot bound, so it takes
the whole stack as secret, and a kernel that is not inlined but takes an address on the stack makes
it take the pointers reloaded from there as pointing anywhere. A kernel that allocates, or one
whose bounds checks keep a path to the panic handler, is left to the records, which hold its code
in the operations.

## Limits

- The records keep the sites of the crate's code and of generic code instantiated with its types,
  not those of its dependencies' own functions (the SHAKE and AES of the RustCrypto crates,
  side-channel-toolkit), which the instruction audits of x86 and AArch64 check where secrets reach
  them.
- Generic code of the standard library that is instantiated with primitive types only and not
  inlined (a sort of a `Vec<usize>`, for instance) is no code of the crate's in the records, nor is
  the crate's call of it: a call of such a function on secrets would not show. Where LLVM merges
  identical functions, one name stands for all at their address, and a site of generic code is
  recorded only when that name has the crate's types.
- A line already recorded for a class hides a new site of the same class there. The families of
  conditions narrow this for branches. A line of a generic function is one record for all its
  instances, so a new site in one instance hides behind the same class's site of another (the masks
  of quadric-mayo's `compute_rhs_with` branch in verification's instance, not in signing's). A
  closure is named `{closure#n}` without its function, so the sites without a line of the closures
  of one number in one file are counted together.
- Only the code that the programs link is read: a function that neither the program of the boards
  nor the test `kat` calls (quadric-mqom's comparison of secret keys, for instance) has no records.
- `indexed` holds the loads and stores at a register plus a register. An index added to a base
  before a load or store with an immediate offset (`adds r4, r5, r1` then `ldrb r6, [r4, #0x1]`,
  and every index on RISC-V, which has no such addressing) is not told from other additions: the
  loads at secret addresses were read once in the code, and the probes check their kernels'.
- `ct-asmcheck` takes an instruction of an `IT` block that is not a branch, a load or a store as a
  selection, whose result is secret, and does not flag it, nor a multiplication. The records hold
  both.
- `armv7-unknown-linux-musleabihf`, which the job `qemu` runs, is not checked here: the crates claim
  nothing of the time of its instructions.
- A probe checks its kernel as compiled in the probe, where the records check the code that the
  operations inline it into.
