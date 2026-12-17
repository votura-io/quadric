#!/usr/bin/env python3
"""The audit of the instructions that quadric-uov applies to secrets on x86-64 and i686.

For each build (a target and a target CPU, and a set of features), the script builds the example
`doit` (`driver.rs`: every operation of the crate on secrets, each in a function `doit_*` that is
never inlined) in release, disassembles it with GNU objdump, and follows the calls from the `doit_*`
functions through the whole binary: direct calls and tail calls, calls through the global offset
table (resolved with the dynamic relocations), and every code address that a checked function loads,
which it may call: on x86-64 from a slot that a dynamic relocation fills (of the global offset table
or of other data), by `LEA`, or, in an executable at a fixed address only, as an immediate (the
builds are position-independent, where no immediate is an address), on i686 the same relative to the
global offset table, in whichever register a function holds its address (`got_relative`: found back
along every path to the addition of the table's offset to the program counter that the function has
read, LLVM's `call 1f`, `1: pop r`, `add r, imm` or GCC's thunk `__x86.get_pc_thunk.*`, itself found
back along every path from the `add` to the read, with any instructions between, `got_additions`),
the slots of R_386_RELATIVE read from the binary, as objdump shows no addend for them
(`file_words`), and an operand that would name code from a register that holds the table on some
paths only is a finding (`gotmixed`). The immediate of that addition is the offset of the table, not
an address, though it may equal the start of a function. `--self-test`, which every audit runs
first, checks these readings on code written out in the script. The jump tables of LLVM's x86-64
form (`movsxd r, DWORD PTR [b+i*4]`, `add r, b`, `jmp r`, `b` loaded by `lea b, [rip+T]`) are
decoded from the read-only data (`decode_tables`), and their cases are jumps within the function. A
call or a jump through a register or a stack slot goes where the function's own instructions put an
address into it: followed back along every path of the function (its fall-through, its direct jumps
and its decoded tables, and from every call and every jump that is not decoded to the landing pads
and the other instructions that nothing else reaches, but for the calls of the C library's functions
that never unwind, padding that nothing reaches never running), through moves, spills to the stack
(pushes and adjustments of the stack pointer between) and calls that keep callee-saved registers, to
the loads of code addresses, it resolves to the set of these, and a value from elsewhere (the
caller, other memory, a call that may change the register, a slot within reach of an address that
the function takes) leaves it unresolved, `?`. Every function so reached is checked, less those that
`functions.txt` skips, each for its reason (they see no secret: panics and the formatting of their
messages, the allocator, the expansion of the public seed). Every instruction of a checked function
must be on Intel's list of data operand independent timing instructions (`intel-doit.txt`, XED's
names, in which SSE2's scalar `movsd` and `cmpsd` are MOVSD_XMM and CMPSD_XMM, MOVSD and CMPSD the
string instructions, and an instruction with the prefix `lock` is `<NAME>_LOCK`, none listed, and in
which EVEX's VPCMP{B,W,D,Q} with the predicate 0, which objdump writes as `vpcmpeq*`, is told from
the listed VPCMPEQ* by its bytes), a jump, a call of the binary or a return, or an exception of
`allow.txt` with its reason (which may take apart the forms with and without a mask register of
AVX-512, and those with an operand in memory, and may hold for one build alone, as the instructions
of the two processors that the README leaves out of its claim do), every call out of the binary and
every unresolved call or jump must be admitted there, and a line that objdump cannot decode or this
script cannot read (an unknown pseudo-prefix in braces, say) is a finding. A function that uses 256-
or 512-bit registers must hold no legacy SSE encoding, and must not call a function that holds one
where a 256- or 512-bit instruction reaches the call along a path without `VZEROUPPER` or a call
between (the transition penalty of Intel's processors, which AMD's timings do not show). The
exceptions marked `pin` (divisions, `bcmp`) must appear in each build in exactly the functions and
the numbers of `pinned.txt`, as must every function that a `must` pattern matches (`checked`), so
that a change fails until someone looks at it (`--pin` prints the current ones). The script reads
instructions only: whether a branch or an address depends on a secret is the constant-time check's
question.

It fails closed. The builds run without the environment's CARGO_* settings (but CARGO_HOME and the
network's) and RUSTFLAGS-like variables, RUSTUP_TOOLCHAIN among them (`--toolchain` names one,
`cargo +NAME`, and the compiler's version goes to the error stream), with the profile pinned by
`--config` and the flags set here (`-C target-cpu`, v0 symbol names), `--locked`, each after `cargo
clean` of the crate, so that nothing of an earlier build counts as fresh, and a build must reach
every function that `functions.txt` requires (`must`) and every instruction that it expects
(`expect`). A configuration file's `[profile.release.package.*]`, `build.rustc` and
`build.rustc-wrapper` are not overridden. It runs on x86-64 Linux only, unless `--force`.

Nothing of the build runs, so any x86-64 Linux host serves, with or without AVX-512. Needs Python
3.8 or later (standard library only), cargo with the targets x86_64-unknown-linux-gnu and
i686-unknown-linux-gnu, gcc that links i686 (gcc-multilib, or `--i686-link-arg` for a 32-bit C
library elsewhere), and GNU objdump.

With `--aarch64` it checks AArch64 instead, compile only, with `constant-time` (the feature that
sets Arm's DIT around the operations on secrets), for aarch64-apple-darwin and
aarch64-unknown-linux-gnu: the library, with its own products and with the portable products forced
(`--cfg quadric_uov_backend="portable"`), compiled to assembly in the pinned release profile
(`--emit=asm`, a file for each of its sixteen codegen units, all sixteen written by this
compilation, which together must hold the functions that `functions.txt` requires for `aarch64`:
without the explicit number of units rustc compiles a crate whose assembly it writes as one unit,
another code), every function of the crate checked, and the driver with one codegen unit and fat
LTO, as a static library of its own (whose lock file must hold only Cargo.lock's packages, sources
and checksums), whose functions the roots reach checked. Every label is read: one that is not local
starts a function in a section of code, whatever its name (a suffix such as `.llvm.N` or `.cold.N`,
the symbols of `no_mangle`), and data elsewhere, and one before any section stops the audit. Every
instruction must be one whose description in the Arm Architecture Reference Manual says that it is a
data-independent-time instruction (`arm-dit.txt`), a branch, a system instruction or one that takes
no data (an immediate, an address, a literal), MRS and MSR of DIT alone (of another system register
a key of their own), or an exception of `allow.txt` (`UDIV` on lengths, the `FMOV (general)` of the
public seed's key schedule, the forms of FMOV told apart, `FMOV (general)` and `FMOV (register)`, as
Arm's DIT covers neither), pinned in `pinned.txt` like the others, in the functions that
`functions.txt` does not skip (as on x86: panics, the allocator, the AES of the public seed). An
instruction with an operand of SVE or SME (a z, p or za register) is a key of its own (`ADD (SVE or
SME)`), which the list read here does not cover. It needs the two targets' standard libraries and
GNU c++filt, no linker.

The x86 builds and the AArch64 ones each include one with one codegen unit and fat LTO (`-lto`), as
many applications build theirs: the crate's code inlined into the driver's functions, whose
requirements of `functions.txt` are their own (`lto`, `aarch64-lto`).

Exit status: 0 when nothing is found, 1 on a finding (each printed with its function and an example
line), 2 when a build, the disassembly or the script fails, or a build reaches less than it must.

    python3 uov/tools/doit/doit.py --clean            # the 30 builds
    python3 uov/tools/doit/doit.py --builds znver4 --features constant-time
    python3 uov/tools/doit/doit.py --pin              # the pins of the 30 builds
    python3 uov/tools/doit/doit.py --aarch64 --clean  # the six AArch64 builds
"""

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
X86_64 = "x86_64-unknown-linux-gnu"
I686 = "i686-unknown-linux-gnu"
# the builds: a label, a target, a target CPU (None: the target's own), and whether the profile
# is one codegen unit with fat link-time optimization, as many applications build theirs (the
# crate's code inlined across crates, into the driver's functions)
BUILDS = [
    ("x86-64", X86_64, "x86-64", False),
    ("x86-64-v3", X86_64, "x86-64-v3", False),
    ("x86-64-v4", X86_64, "x86-64-v4", False),
    ("znver3", X86_64, "znver3", False),
    ("znver4", X86_64, "znver4", False),
    ("sapphirerapids", X86_64, "sapphirerapids", False),
    ("core2", X86_64, "core2", False),
    ("amdfam10", X86_64, "amdfam10", False),
    ("bdver2", X86_64, "bdver2", False),
    ("sandybridge", X86_64, "sandybridge", False),
    ("i686", I686, None, False),
    ("i686-znver3", I686, "znver3", False),
    ("i686-haswell", I686, "haswell", False),
    ("x86-64-lto", X86_64, "x86-64", True),
    ("i686-lto", I686, None, True),
]
FEATURES = ["default", "constant-time"]
# the AArch64 builds (--aarch64): a label, a target, the backend that the cfg forces (None: none),
# and whether it is the driver with one codegen unit and fat LTO (else the library alone)
A64_BUILDS = [
    ("a64-darwin", "aarch64-apple-darwin", None, False),
    ("a64-darwin-portable", "aarch64-apple-darwin", "portable", False),
    ("a64-linux", "aarch64-unknown-linux-gnu", None, False),
    ("a64-linux-portable", "aarch64-unknown-linux-gnu", "portable", False),
    ("a64-darwin-lto", "aarch64-apple-darwin", None, True),
    ("a64-linux-lto", "aarch64-unknown-linux-gnu", None, True),
]
# the settings of the profile that the LTO builds change
LTO = {"profile.release.codegen-units": "1", "profile.release.lto": '"fat"'}
# the A64 instructions without data: branches, system instructions (the DIT guard's MSR and MRS,
# barriers), immediates and addresses
A64_NODATA = {"B", "BL", "BLR", "BR", "RET", "CBZ", "CBNZ", "TBZ", "TBNZ", "BRK", "UDF", "NOP",
              "HINT", "BTI", "PACIASP", "AUTIASP", "SB", "DSB", "ISB", "DMB", "ADR", "ADRP", "MOVI",
              "MOVZ", "MOVN"}
# the operands of SVE and SME (z, p and za registers), which Arm's list of data-independent-time
# instructions read here does not cover under the base mnemonics
A64_SVE = re.compile(r"(?<![\w.])(z(?:[0-9]|[12][0-9]|3[01])(?:\.[bhsdq])?|p(?:[0-9]|1[0-5])"
                     r"(?:/[mz]|\.[bhsdq])?|za\w*|zt0)(?![\w])")
# the labels of the assembly: local ones (ELF's `.L`, Darwin's `L` and `l`, mapping symbols), and
# the suffix of a Rust symbol (`.llvm.N`, `.cold.N`), left out of its demangled name
A64_LOCAL = re.compile(r"^(\.L|L|l|\$)")
A64_SUFFIX = re.compile(r"^(_?_R[0-9A-Za-z_]+)(\.[0-9A-Za-z_.$]+)$")
# the directives that change the section: code (ELF's `.text…`, Darwin's `__TEXT,__text`) or data
A64_SECTION = re.compile(r"^\.(text|data|bss|rodata)\b|^\.section\s+([^,\s]+(?:,[^,\s]+)?)")
A64_LABEL = re.compile(r"^([^\s:]+):")
A64_LINE = re.compile(r"^\s+([a-z][a-z0-9]*)(\.[a-z0-9]+)?(\s+(.*?))?\s*((//|;).*)?$")
# the release profile, as cargo has it by default, whatever a configuration file says
PROFILE = [
    "profile.release.opt-level=3",
    "profile.release.debug=false",
    "profile.release.debug-assertions=false",
    "profile.release.overflow-checks=false",
    "profile.release.lto=false",
    'profile.release.panic="unwind"',
    "profile.release.codegen-units=16",
    "profile.release.incremental=false",
    'profile.release.strip="none"',
    "profile.release.rpath=false",
]
KEEP = ("CARGO_HOME", "CARGO_NET_", "CARGO_HTTP_", "CARGO_TERM_")
SCRUB = ("RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
         "RUSTC_BOOTSTRAP", "RUSTC_LINKER", "RUSTUP_TOOLCHAIN",
         "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS")
# cargo, with the toolchain of `--toolchain` (rustup's `+toolchain`) where one is given
CARGO = ["cargo"]
# the packages of a Cargo.lock: name, version, source and checksum
LOCKED = re.compile(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"'
                    r'(?:\nsource = "([^"]+)")?(?:\nchecksum = "([^"]+)")?')

# objdump's spellings of mnemonics that the list names otherwise
ALIAS = {
    "MOVABS": "MOV", "SAL": "SHL",
    "CMOVE": "CMOVZ", "CMOVNE": "CMOVNZ", "CMOVA": "CMOVNBE", "CMOVAE": "CMOVNB",
    "CMOVG": "CMOVNLE", "CMOVGE": "CMOVNL", "CMOVNA": "CMOVBE", "CMOVNAE": "CMOVB",
    "CMOVC": "CMOVB", "CMOVNC": "CMOVNB", "CMOVNGE": "CMOVL", "CMOVNG": "CMOVLE",
    "SETE": "SETZ", "SETNE": "SETNZ", "SETA": "SETNBE", "SETAE": "SETNB", "SETG": "SETNLE",
    "SETGE": "SETNL", "SETC": "SETB", "SETNC": "SETNB", "SETNA": "SETBE", "SETNAE": "SETB",
    "SETNGE": "SETL", "SETNG": "SETLE",
}
PREFIXES = {"rep", "repz", "repe", "repnz", "repne", "lock", "notrack", "bnd", "data16", "addr32",
            "cs", "ds", "ss", "es", "fs", "gs"}
# the string instructions without a size, whose size objdump gives by the operands
STRINGS = ("movs", "stos", "lods", "cmps", "scas")
SIZES = {"BYTE": "B", "WORD": "W", "DWORD": "D", "QWORD": "Q"}
# objdump's names of the EVEX compares with a predicate (VPCMP[U]B/W/D/Q and an immediate):
# VPCMPNLTUQ is VPCMPUQ with the predicate "not less than", while VPCMPEQB and VPCMPGTB are
# instructions of their own
PREDICATE = re.compile(r"^VPCMP(EQ|LT|LE|NEQ|NLT|NLE|FALSE|TRUE)(U?)([BWDQ])$")
HEADER = re.compile(r"^([0-9a-f]+) <(.*)>:$")
LINE = re.compile(r"^\s+([0-9a-f]+):\s+(.*)$")
DIRECT = re.compile(r"^([0-9a-f]+) <(.*)>$")
THROUGH = re.compile(r"\[rip\+0x[0-9a-f]+\]\s+# ([0-9a-f]+) <(.*)>$")
REGISTER = re.compile(r"^(r[0-9]+[dwb]?|[re]?[abcd]x|[abcd][lh]|[re]?(si|di|bp|sp)l?)$")
# objdump's note of an operand at an address that it knows: `[rip+0x10]        # 4010 <name>`
ANNOTATED = re.compile(r"\[rip[+-]0x[0-9a-f]+\]\s+# ([0-9a-f]+)(?: <.*>)?$")
# a memory operand, its size and the expression in brackets
MEMORY = re.compile(r"(?:(\w+) PTR )?(?:[a-z]s:)?\[([^\]]+)\]")
WIDTH = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "MMWORD": 8, "TBYTE": 10, "XMMWORD": 16,
         "YMMWORD": 32, "ZMMWORD": 64}
# the pseudo-prefixes of objdump's encodings: another word in braces is a finding
PSEUDO = {"{vex}", "{vex2}", "{vex3}", "{evex}", "{load}", "{store}", "{disp8}", "{disp32}"}
MNEMONIC = re.compile(r"^[a-z][a-z0-9_.]*$")
# instructions that read their first operand, a register, without writing it
READS_FIRST = {"CMP", "TEST", "BT", "PUSH"}
# and those that write no memory operand
NO_WRITE = READS_FIRST | {"NOP", "PREFETCHT0", "PREFETCHT1", "PREFETCHT2", "PREFETCHNTA",
                          "PREFETCHW", "CLFLUSH", "CLFLUSHOPT"}
# the general registers that instructions write without naming them
IMPLICIT = {
    "MUL": ("rax", "rdx"), "DIV": ("rax", "rdx"), "IDIV": ("rax", "rdx"), "CQO": ("rdx",),
    "CDQ": ("rdx",), "CWD": ("rdx",), "CDQE": ("rax",), "CWDE": ("rax",), "CBW": ("rax",),
    "CPUID": ("rax", "rbx", "rcx", "rdx"), "RDTSC": ("rax", "rdx"), "RDTSCP": ("rax", "rcx", "rdx"),
    "XGETBV": ("rax", "rdx"), "SYSCALL": ("rax", "rcx", "r11"), "CMPXCHG": ("rax",),
    "CMPXCHG8B": ("rax", "rdx"), "CMPXCHG16B": ("rax", "rdx"), "LEAVE": ("rbp", "rsp"),
    "ENTER": ("rbp", "rsp"), "LAHF": ("rax",),
}
# the registers that a call may change (the System V ABIs of x86-64 and i686)
CLOBBERED = {64: ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
             32: ("rax", "rcx", "rdx")}
# the functions that do not return, after whose call no instruction runs, each declared `-> !` in
# the sources of the standard library of rustc 1.100.1: the panics and their kind (a function that
# this misses counts as one that returns, which only adds paths to the searches)
NORETURN = re.compile(
    r"^(core::panicking::(panic(_fmt|_nounwind(_fmt|_nobacktrace)?|_bounds_check"
    r"|_misaligned_pointer_dereference|_null_pointer_dereference|_null_reference_constructed"
    r"|_invalid_enum_construction|_cannot_unwind|_in_cleanup|_str_2015|_display(::<.*>)?)?"
    r"|unreachable_display(::<.*>)?|const_panic_fmt|assert_(matches_)?failed(::<.*>)?"
    r"|assert_failed_inner|panic_const::panic_const_\w+)"
    r"|std::panicking::(begin_panic(::<.*>)?|panic_handler|panic_with_hook|resume_unwind)"
    r"|rust_panic|__rust_drop_panic|__rust_foreign_exception"
    r"|std::sys::backtrace::__rust_end_short_backtrace::<.*, !>"
    r"|core::option::(unwrap|expect)_failed|core::result::unwrap_failed(::<.*>)?"
    r"|core::slice::index::slice_index_fail|alloc::alloc::handle_alloc_error"
    r"|alloc::raw_vec::(handle_error|capacity_overflow)|std::process::abort|std::alloc::rust_oom)$")
NORETURN_EXTERNAL = {"_Unwind_Resume", "abort", "exit", "_exit", "__stack_chk_fail"}
# the C library's functions that the builds call and that never unwind: their calls are no
# predecessors of a landing pad (`predecessors`)
NOUNWIND_EXTERNAL = {"memcpy", "memmove", "memset", "bzero", "bcmp", "memcmp", "malloc", "calloc",
                     "realloc", "posix_memalign", "free", "getauxval", "__errno_location",
                     "syscall"}
# an operand of AVX-512 under a mask register, merging (`{k1}`) or zeroing (`{k1}{z}`)
MASK = re.compile(r"\{k[1-7]\}")
# 256- and 512-bit registers, and 128-bit ones, for the transitions between SSE and AVX
WIDE = re.compile(r"\b[yz]mm[0-9]+\b")
XMM = re.compile(r"\bxmm[0-9]+\b")


class Failure(Exception):
    """A build, the disassembly or the data files failed: exit status 2."""


def register(name):
    """The widest register that a register's name belongs to."""
    if name.startswith("r") and name[1:2].isdigit():
        return name.rstrip("dwb")
    core = name[1:] if name[0] in "re" and len(name) == 3 else name
    return "r" + {"al": "ax", "ah": "ax", "bl": "bx", "bh": "bx", "cl": "cx", "ch": "cx",
                  "dl": "dx", "dh": "dx", "sil": "si", "dil": "di", "bpl": "bp",
                  "spl": "sp"}.get(core, core)


def fields(path, count):
    """The entries of a data file, comments and blank lines apart, a line that begins with a space
    continuing the entry before, each split at ` | ` (a bar between spaces, so that a regular
    expression may hold a bar without them) into `count` fields."""
    entries = []
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] in " \t" and entries:
            entries[-1][1] += " " + raw.strip()
        else:
            entries.append([number, raw.strip()])
    for number, line in entries:
        parts = [part.strip() for part in line.split(" | ")]
        if len(parts) != count:
            raise Failure(f"{path}:{number}: {count} fields expected")
        yield parts


def alternatives(text):
    """The alternatives of a regular expression at its top level (bars outside parentheses and
    brackets)."""
    parts, depth, bracket, start, i = [], 0, False, 0, 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if bracket:
            bracket = ch != "]"
        elif ch == "[":
            bracket = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    return parts + [text[start:]]


def pattern(text, path):
    """An anchored regular expression: `.` for every function, else `^` and `$` around each of its
    alternatives."""
    if text != "." and not all(a.startswith("^") and a.endswith("$") for a in alternatives(text)):
        raise Failure(f"{path}: the pattern {text!r} is not anchored (^ and $ on each alternative)")
    return re.compile(text)


def read_list(path):
    words = set()
    for line in path.read_text().splitlines():
        words.update(w.upper() for w in line.split("#", 1)[0].split())
    return words


def read_scope(path):
    """functions.txt: (kind, targets, pattern or mnemonics, reason) entries."""
    scope = {"root": [], "skip": [], "must": [], "expect": []}
    for kind, targets, text, reason in fields(path, 4):
        if kind not in scope:
            raise Failure(f"{path}: unknown kind {kind!r}")
        entry = (targets, text.upper().split(",") if kind == "expect" else pattern(text, path))
        scope[kind].append(entry)
    return scope


def read_allow(path):
    """allow.txt: (pinned, mnemonic or CALL, operands or None, function pattern, builds)."""
    allow = []
    for what, where, builds, _reason in fields(path, 4):
        words = what.split()
        pinned = words[0] == "pin"
        if pinned:
            words = words[1:]
        operands = " ".join(words[1:]) or None
        allow.append((pinned, words[0].upper(), operands, pattern(where, path), builds))
    return allow


def read_pinned(path):
    """pinned.txt: {(label, features): Counter((what, function))}."""
    pinned = defaultdict(Counter)
    if path.exists():
        for build, what, count, function in fields(path, 4):
            pinned[build][(what, function)] = int(count)
    return pinned


def wrap(line, width=100):
    """A line of a data file in lines of `width` columns at most, cut at spaces, the rest
    indented by two spaces (the continuation lines of `fields`)."""
    out = []
    while len(line) > width and " " in line[1:width]:
        cut = line.rindex(" ", 1, width)
        out.append(line[:cut])
        line = "  " + line[cut + 1:]
    return "\n".join(out + [line])


def arch(target):
    return "i686" if target == I686 else "aarch64" if target.startswith("aarch64") else "x86_64"


def applies(targets, target):
    """Whether an entry of functions.txt for `targets` (roots and skips) concerns the target."""
    return targets in ("*", arch(target))


def required(targets, target, lto):
    """Whether a `must` or `expect` entry for `targets` concerns a build: `*` and its architecture
    for the x86 builds of sixteen codegen units, `aarch64` for the AArch64 libraries, `lto` and
    `aarch64-lto` for the builds with fat LTO, whose functions inline elsewhere."""
    if lto:
        return targets == ("aarch64-lto" if target.startswith("aarch64") else "lto")
    if target.startswith("aarch64"):
        return targets == "aarch64"
    return targets in ("*", arch(target))


def profile(lto):
    """The --config settings of the release profile, with LTO's where `lto`."""
    out = []
    for setting in PROFILE:
        key, value = setting.split("=", 1)
        out.append(f"{key}={LTO[key]}" if lto and key in LTO else setting)
    return out


def run(command, **kwargs):
    try:
        return subprocess.run(command, capture_output=True, text=True, check=True, **kwargs).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise Failure(f"{' '.join(command[:3])}: {error}") from None


def file_words(binary):
    """A reader of the binary's loaded sections by address, from the section headers of its ELF
    file: `word(address, size)` is the little-endian word of `size` bytes there, None outside
    them."""
    data = Path(binary).read_bytes()
    if data[:4] != b"\x7fELF" or data[5] != 1:
        raise Failure(f"{binary}: not a little-endian ELF file")
    wide = data[4] == 2

    def field(offset, size):
        return int.from_bytes(data[offset:offset + size], "little")

    shoff, shentsize, shnum = (field(0x28, 8), field(0x3a, 2), field(0x3c, 2)) if wide else (
        field(0x20, 4), field(0x2e, 2), field(0x30, 2))
    sections = []
    for i in range(shnum):
        h = shoff + i * shentsize
        kind = field(h + 4, 4)
        if wide:
            address, offset, size = field(h + 16, 8), field(h + 24, 8), field(h + 32, 8)
        else:
            address, offset, size = field(h + 12, 4), field(h + 16, 4), field(h + 20, 4)
        # the sections with contents in the file that the program loads: SHT_PROGBITS and the
        # arrays of constructors and destructors
        if kind in (1, 14, 15, 16) and address:
            sections.append((address, offset, size))

    def word(address, size):
        for start, offset, length in sections:
            if start <= address and address + size <= start + length:
                return field(offset + address - start, size)
        return None

    return word


def relocations(binary):
    """The targets of the slots of the global offset table and of the other data that the dynamic
    relocations fill: {slot: address or external name}. A relocation of i686 (REL) keeps the
    addend of R_386_RELATIVE in the slot itself, where this reads it, as objdump shows none."""
    slots = {}
    word = None
    for line in run(["objdump", "-R", str(binary)]).splitlines():
        words = line.split()
        if len(words) != 3 or not re.fullmatch(r"[0-9a-f]+", words[0]):
            continue
        slot = int(words[0], 16)
        if words[1].endswith("_RELATIVE"):
            m = re.fullmatch(r"\*ABS\*\+0x([0-9a-f]+)", words[2])
            if m:
                slots[slot] = int(m.group(1), 16)
            elif words[1] == "R_386_RELATIVE" and words[2] == "*ABS*":
                word = word or file_words(binary)
                value = word(slot, 4)
                if value is not None:
                    slots[slot] = value
        else:
            slots[slot] = words[2].split("@", 1)[0]
    return slots


class Insn:
    """An instruction of the disassembly: its address (None for a line that objdump's syntax does
    not explain), mnemonic, operands, the line itself, the target of a call or a jump (an address,
    the name of an external function, `?`, a register or stack slot to resolve, or after that the
    set of what it may hold), whether it is a string instruction, for a jump through a decoded
    jump table the indices of its cases in the function (`decode_tables`, else None), and on i686
    the address that its memory operand names where its base register holds the address of the
    global offset table (`got_relative`, else None), whether that register holds it on some paths
    only (`gotmixed`, a finding), and for a call that reads the program counter `next` (LLVM's
    `call 1f`) or the register that a thunk `__x86.get_pc_thunk.*` writes (`reads_pc`), with the
    address that it reads, that of the instruction after it (`pc`)."""

    __slots__ = ("address", "mnemonic", "operands", "line", "target", "string", "cases",
                 "gotref", "gotmixed", "reads_pc", "pc")

    def __init__(self, address, mnemonic, operands, line, target=None, string=False):
        self.address, self.mnemonic, self.operands = address, mnemonic, operands
        self.line, self.target, self.string = line, target, string
        self.cases = None
        self.gotref = None
        self.gotmixed = False
        self.reads_pc = None
        self.pc = None


def section(binary, name):
    """(start, bytes) of a section of the binary (objdump's dump), None if it has none."""
    out = run(["objdump", "-s", "-j", name, str(binary)])
    start, data = None, bytearray()
    for line in out.splitlines():
        m = re.match(r"^ ([0-9a-f]+) ((?:[0-9a-f]{2,8} ){1,4})", line)
        if not m:
            continue
        address = int(m.group(1), 16)
        if start is None:
            start = address
        if address != start + len(data):
            raise Failure(f"{binary}: the dump of {name} is not contiguous at {address:x}")
        data += bytes.fromhex(m.group(2).replace(" ", ""))
    return None if start is None else (start, bytes(data))


def elf_type(binary):
    """The type of an ELF file of x86 (little-endian): 2 for an executable at a fixed address
    (ET_EXEC), 3 for a position-independent executable or a shared object (ET_DYN)."""
    with open(binary, "rb") as f:
        head = f.read(18)
    if head[:4] != b"\x7fELF" or len(head) < 18:
        raise Failure(f"{binary}: not an ELF file")
    return int.from_bytes(head[16:18], "little")


def symbols(binary):
    """The address of `_GLOBAL_OFFSET_TABLE_` (None if the binary has none) and the names of the
    functions of the dynamic symbol table (data there is not code)."""
    got = None
    for line in run(["objdump", "-t", str(binary)]).splitlines():
        words = line.split()
        if words and words[-1] == "_GLOBAL_OFFSET_TABLE_" and re.fullmatch(r"[0-9a-f]+",
                                                                            words[0]):
            got = int(words[0], 16)
    functions = set()
    for line in run(["objdump", "-T", str(binary)]).splitlines():
        words = line.split()
        if len(words) >= 4 and "DF" in words[1:4]:
            functions.add(words[-1].split("@", 1)[0])
    return got, functions


def memory(operand):
    """(base register, displacement, size, whether an index register takes part) of a memory
    operand in brackets, or None for an operand that is not memory."""
    m = MEMORY.search(operand)
    if not m:
        return None
    size = WIDTH.get(m.group(1) or "", 0)
    terms = re.findall(r"([+-]?)\s*([a-z0-9_*]+)", m.group(2))
    base, disp, index = None, 0, False
    for sign, term in terms:
        if term.startswith("0x") or term.isdigit():
            value = int(term, 16) if term.startswith("0x") else int(term)
            disp += -value if sign == "-" else value
        elif "*" in term or base is not None:
            index = True
        else:
            base = term
    if disp >= 1 << 63:
        disp -= 1 << 64
    return (register(base) if base and REGISTER.match(base) else base), disp, size, index


def disassemble(binary, bits):
    """{start: (name, [Insn])} of the functions of the binary, and {start: the code addresses and
    external functions that its instructions load}. The target of a call or a jump is an address,
    the name of an external function, `?`, or the set of the addresses and external functions that
    the register or stack slot it goes through may hold, from the instructions of its function
    (`resolve`)."""
    out = run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-C", str(binary)])
    # a position-independent executable (ET_DYN), as all the builds are: no immediate is a code
    # address there, since the code's address is known only when it is loaded (`loaded`)
    pie = elf_type(binary) == 3
    slots = relocations(binary)
    got, external = symbols(binary)
    functions = {}
    current = None
    for line in out.splitlines():
        m = HEADER.match(line)
        if m:
            current = []
            functions[int(m.group(1), 16)] = (m.group(2), current)
            continue
        if not line.strip() or line.startswith("Disassembly of section"):
            if line.startswith("Disassembly of section"):
                current = None
            continue
        if current is None:
            continue
        m = LINE.match(line)
        if not m:
            # a line of a function that is not an instruction: a finding, not a skip
            current.append(Insn(None, "UNPARSED", "", line.strip()))
            continue
        address = int(m.group(1), 16)
        words = m.group(2).split()
        # prefixes, and the pseudo-prefixes of encodings (`{vex}`, `{evex}`): another word in
        # braces is not understood, so a finding
        repeat, odd, locked = False, False, False
        while words and (words[0] in PREFIXES or words[0].startswith("{")):
            if words[0].startswith("{") and words[0] not in PSEUDO:
                odd = True
                break
            prefix = words.pop(0)
            repeat |= prefix in ("rep", "repz", "repe", "repnz", "repne")
            locked |= prefix == "lock"
        if odd or not words or not MNEMONIC.match(words[0]):
            current.append(Insn(address, "UNPARSED", "", line.strip()))
            continue
        name = words[0]
        string = name in STRINGS or (repeat and name.startswith(STRINGS))
        if name in STRINGS:
            size = next((SIZES[w] for w in words[1:] if w in SIZES), "")
            name += size.lower()
        if repeat and name.startswith(STRINGS):
            name = "rep_" + name
        mnemonic = ALIAS.get(name.upper(), name.upper())
        # objdump writes the string move and compare as `movs` and `cmps`, and `movsd` and `cmpsd`
        # only for SSE2's scalar double forms, which the list (XED's names) calls MOVSD_XMM and
        # CMPSD_XMM: its MOVSD and CMPSD are the string instructions
        if mnemonic in ("MOVSD", "CMPSD") and not string and XMM.search(" ".join(words[1:])):
            mnemonic += "_XMM"
        predicate = PREDICATE.match(mnemonic)
        if predicate and (predicate.group(1), predicate.group(2)) != ("EQ", ""):
            mnemonic = "VPCMP" + predicate.group(2) + predicate.group(3)
        # XED names the forms with the prefix `lock` ADD_LOCK and so on, none of them on the list
        if locked:
            mnemonic += "_LOCK"
        operands = " ".join(words[1:])
        target = None
        if mnemonic == "CALL" or mnemonic.startswith("J"):
            direct = DIRECT.match(operands)
            through = THROUGH.search(operands)
            place = None if direct or REGISTER.match(operands) else memory(operands)
            if direct:
                callee = direct.group(2)
                target = callee.split("@", 1)[0] if callee.endswith("@plt") else int(
                    direct.group(1), 16)
            elif through and operands.startswith("QWORD PTR [rip"):
                target = slots.get(int(through.group(1), 16), "?")
            elif REGISTER.match(operands):
                target = ("reg", register(operands))
            elif (bits == 32 and got is not None and operands.startswith("DWORD PTR [")
                  and place and place[0] not in (None, "rsp") and not place[3]
                  and REGISTER.match(place[0])):
                # a slot relative to a register that may hold the global offset table
                # (`got_relative`)
                target = ("got", place[0], place[1])
            else:
                stack = place and place[0] == "rsp" and not place[3] and place[2] == bits // 8
                target = ("slot", place[1]) if stack else "?"
        current.append(Insn(address, mnemonic, operands, line.strip(), target, string))

    starts = sorted(functions)
    ends = {s: max((i.address for i in functions[s][1] if i.address is not None), default=s)
            for s in starts}
    compares(binary, functions)

    def code(address):
        """The start of the function whose code holds `address`, or None."""
        if not isinstance(address, int) or not starts or address < starts[0]:
            return None
        start = containing(starts, address)
        return start if address <= ends[start] else None

    def loaded(insn):
        """The code address or external function that an instruction loads, or None: from a
        slot that a dynamic relocation fills (of the global offset table or other data), by `LEA`
        of the code, or, in an executable at a fixed address only, as an immediate that is the
        start of a function. On i686 the slot or the code is named relative to the global offset
        table, by a register that holds its address there (`got_relative`). In a
        position-independent executable an immediate is no address, though it may equal the
        start of a function: twice an i686 build's offset of the global offset table did
        (`got_additions`), and the audit followed it into the standard library."""
        a = ANNOTATED.search(insn.operands)
        where = int(a.group(1), 16) if a else insn.gotref
        if where is not None:
            if where in slots:
                value = slots[where]
                if isinstance(value, int) and code(value) is not None:
                    return value
                if isinstance(value, str) and value in external:
                    return value
                return None
            if insn.mnemonic == "LEA" and code(where) is not None:
                return where
            return None
        return immediate_code(insn, functions, pie, pc_got)

    noreturn = {a for a, (n, _) in functions.items() if NORETURN.match(n)} | NORETURN_EXTERNAL
    # the jump tables of x86-64 (`decode_tables`): the read-only data, and every address that an
    # instruction names, at which another table or object begins
    rodata = section(binary, ".rodata") if bits == 64 else None
    named = {int(a.group(1), 16) for _, body in functions.values() for i in body
             for a in [ANNOTATED.search(i.operands)] if a}
    loads = {}
    # i686: the additions of the offset of the global offset table to the program counter that a
    # function has read (`got_additions`), whose register then holds the table's address
    # (`got_relative`)
    pc_got = set()
    for start, (_, instructions) in functions.items():
        if bits == 32:
            mark_pc_reads(instructions, functions)
            if got is not None:
                pc_got |= got_additions(instructions, got, noreturn)
        # i686: a register holds the global offset table only where the function puts it there,
        # found back along every path (`got_relative`), and elsewhere `[r+…]` is anything
        if bits == 32 and got is not None:
            got_relative(instructions, got, pc_got, slots, code, external, noreturn)
        for insn in instructions:
            if isinstance(insn.target, tuple) and insn.target[0] == "got":
                insn.target = slots.get(insn.gotref, "?") if insn.gotref is not None else "?"

        refs = set()
        for insn in instructions:
            if insn.mnemonic == "CALL" or insn.mnemonic.startswith("J"):
                continue  # their targets are followed as such
            value = loaded(insn)
            if value is not None:
                refs.add(value)
        loads[start] = refs
        if rodata is not None:
            decode_tables(instructions, loaded, noreturn, rodata, named)
        resolve(instructions, bits, loaded, noreturn)
    return functions, loads, code


def immediate_code(insn, functions, pie, pc_got):
    """The start of a function that an instruction names as an immediate, in an executable at a
    fixed address only (`pie` false): in a position-independent one an immediate is no address,
    though it may equal the start of a function (`loaded`). None for a call or a jump, whose
    targets are followed as such, and for the additions of `got_additions`."""
    if pie or insn.mnemonic == "CALL" or insn.mnemonic.startswith("J") or insn.address in pc_got:
        return None
    bare = re.sub(r"\[[^\]]*\]", "", insn.operands.split("#", 1)[0])
    for value in re.findall(r"\b0x([0-9a-f]+)\b", bare):
        if int(value, 16) in functions:
            return int(value, 16)
    return None


def mark_pc_reads(instructions, functions):
    """Marks the calls of an i686 function that read the program counter: LLVM's `call 1f` (of
    the next instruction, `next`, which pushes its address) and GCC's call of a thunk
    `__x86.get_pc_thunk.*` (the register that the thunk writes with its return address), each
    with the address it reads, that of the instruction after it (`pc`). They call nothing that
    could unwind or jump elsewhere (`predecessors`), and a thunk writes its register (`effect`)."""
    for k, insn in enumerate(instructions):
        if insn.mnemonic != "CALL" or not isinstance(insn.target, int):
            continue
        if k + 1 >= len(instructions) or instructions[k + 1].address is None:
            continue
        if insn.target == instructions[k + 1].address:
            insn.reads_pc = "next"
        elif functions.get(insn.target, ("",))[0].startswith("__x86.get_pc_thunk."):
            insn.reads_pc = register("e" + functions[insn.target][0].rsplit(".", 1)[1])
        else:
            continue
        insn.pc = instructions[k + 1].address


def got_additions(instructions, got, noreturn):
    """The addresses of an i686 function's additions of the offset of the global offset table to
    the program counter that it has read: `add r, imm` where `r` holds on every path back
    (`search`, through moves, pushes and pops, spills) the address that a call reading the
    program counter put there (`mark_pc_reads`: the slot that `call 1f` pushes, which a `pop`
    takes, or the register of a thunk), and that address plus `imm` is the table's. LLVM may
    schedule other instructions between the `pop` and the `add`: in 0.2.7's i686 build with LTO
    and `constant-time`, `<SecretKey>::from_seed_inner` read `call 1f`, `pop ebx`, `mov esi,
    edx`, a store, `add ebx, 0x45f0d`, an addition that an earlier form of this, which wanted the
    `add` right after the `pop` or the thunk's call, did not see (`--self-test`)."""
    reads = {insn.pc for insn in instructions if insn.reads_pc is not None}
    if not reads:
        return set()
    found, preds, low = set(), None, None

    def step(insn, loc):
        if insn.reads_pc is not None:
            if insn.reads_pc == "next" and loc == ("rsp", 0):
                return ("value", insn.pc)  # the address that `call 1f` pushes
            if insn.reads_pc == loc:
                return ("value", insn.pc)  # a thunk's register, its return address
        if insn.mnemonic == "POP" and isinstance(loc, str):
            ops = [o.strip() for o in insn.operands.split("#", 1)[0].split(",") if o.strip()]
            if (len(ops) == 1 and REGISTER.match(ops[0]) and register(ops[0]) == loc
                    and ops[0] == "e" + loc[1:]):
                return ("copy", ("rsp", 0))  # the slot at the top of the stack before the `pop`
        return effect(insn, loc, 32, low, lambda _insn: None)

    for k, insn in enumerate(instructions):
        if insn.mnemonic != "ADD" or insn.address is None:
            continue
        ops = [o.strip() for o in insn.operands.split("#", 1)[0].split(",")]
        if len(ops) != 2 or not REGISTER.match(ops[0]) or ops[0] != "e" + register(ops[0])[1:]:
            continue
        value = immediate(ops[1])
        if value is None:
            continue
        read = (got - value) % (1 << 32)
        if read not in reads:
            continue
        if preds is None:
            preds = predecessors(instructions, noreturn)
            low = stack_escape(instructions)
        if search(instructions, preds, k, register(ops[0]), step) == {read}:
            found.add(insn.address)
    return found


def got_relative(instructions, got, pc_got, slots, code, external, noreturn):
    """Marks the instructions of an i686 function whose memory operand `[r ± d]` is relative to
    the global offset table: `r` holds the table's address on every path back to the instruction
    (`search`, through moves, pushes and the stack slots of the function, a call keeping the
    registers that the callee saves), and only the addition of the table's offset to the program
    counter that the function has read puts it there (`pc_got`: LLVM's `call 1f`, `1: pop r`,
    `add r, imm` in any register, or GCC's thunk), not the caller (the entry is `?`). The search
    runs for the operands whose address `loaded` would follow, a slot of the dynamic relocations
    that holds a code address or an external function, or with `LEA` the code, and for the calls
    through a slot, and a found one gets the address in `gotref`. One whose register holds the
    table on some paths and something else on others gets `gotmixed`, a finding in a checked
    function (`audit`): the code that its address names would go unchecked. The calls that read
    the program counter are no predecessors of the landing pads (`predecessors`), as nothing that
    they call unwinds: before them the register holds the caller's value, which put `?` in every
    search from a block that only the fallback reaches."""
    preds, low = None, None

    def step(insn, loc):
        if isinstance(loc, str) and insn.address in pc_got and register(
                insn.operands.split(",", 1)[0].strip()) == loc:
            return ("value", "GOT")
        return effect(insn, loc, 32, low, lambda _insn: None)

    for k, insn in enumerate(instructions):
        if isinstance(insn.target, tuple) and insn.target[0] == "got":
            base, disp = insn.target[1], insn.target[2]
        else:
            if insn.mnemonic == "CALL" or insn.mnemonic.startswith("J") or insn.address is None:
                continue
            place = memory(insn.operands.split("#", 1)[0])
            if (place is None or place[0] in (None, "rsp") or place[3]
                    or not REGISTER.match(place[0])):
                continue
            base, disp = place[0], place[1]
        where = (got + disp) % (1 << 32)
        if insn.mnemonic == "CALL" or insn.mnemonic.startswith("J"):
            if where not in slots:
                continue
        elif where in slots:
            value = slots[where]
            if not ((isinstance(value, int) and code(value) is not None)
                    or (isinstance(value, str) and value in external)):
                continue
        elif not (insn.mnemonic == "LEA" and code(where) is not None):
            continue
        if preds is None:
            preds = predecessors(instructions, noreturn)
            low = stack_escape(instructions)
        values = search(instructions, preds, k, base, step)
        if values == {"GOT"}:
            insn.gotref = where
        elif "GOT" in values:
            insn.gotmixed = True


def compares(binary, functions):
    """objdump writes VPCMP{B,W,D,Q} of EVEX with the predicate 0 (map 0F3A, opcode 3F or 1F) as
    `vpcmpeqb` to `vpcmpeqq`, as it writes the listed VPCMPEQ{B,W,D,Q} (opcodes 74 to 76 of map
    0F, 29 of 0F38), of which only the latter write a vector register: the forms with a mask
    register as destination are told apart by their bytes, read from `.text` (an instruction whose
    bytes do not begin with EVEX's 62 becomes `<MNEMONIC> (not decoded)`, a finding)."""
    found = []
    for _, body in functions.values():
        for k, insn in enumerate(body):
            if (insn.mnemonic in ("VPCMPEQB", "VPCMPEQW", "VPCMPEQD", "VPCMPEQQ")
                    and re.match(r"k[0-7]\b", insn.operands)):
                after = next((i.address for i in body[k + 1:] if i.address is not None), None)
                found.append((insn, after))
    if not found:
        return
    text = section(binary, ".text")
    if text is None:
        raise Failure(f"{binary}: no .text to read the bytes of the EVEX compares")
    first, data = text
    for insn, after in found:
        raw = data[insn.address - first:(after or insn.address + 15) - first]
        i = 0
        while i < len(raw) and raw[i] in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x67):
            i += 1
        if len(raw) < i + 5 or raw[i] != 0x62:
            insn.mnemonic += " (not decoded)"
            continue
        mapping, w, opcode = raw[i + 1] & 0x03, raw[i + 2] >> 7, raw[i + 4]
        if mapping == 3 and opcode in (0x1F, 0x3F):
            insn.mnemonic = {0x1F: ("VPCMPD", "VPCMPQ"), 0x3F: ("VPCMPB", "VPCMPW")}[opcode][w]


def padding(insn):
    """Whether an instruction is padding: `NOP`, the two-byte `XCHG ax,ax` or `INT3`."""
    return insn.mnemonic in ("NOP", "INT3") or (
        insn.mnemonic == "XCHG" and insn.operands.replace(" ", "") == "ax,ax")


def predecessors(instructions, noreturn, cases=None, fallback=True):
    """The predecessors of each instruction of a function, -1 for the entry. No instruction
    follows a call of a function that does not return (`noreturn`, the starts of such functions
    and the external ones by name). The cases of a decoded jump table have its jump as a
    predecessor (`cases`, {index of the jump: indices of its cases}, by default those of
    `decode_tables`). Padding that nothing reaches never runs (LLVM aligns the head of a loop or
    a case after an unconditional jump with it), and the instruction after it is not reached by
    falling through from it. An instruction that nothing reaches otherwise is the target of a jump
    through a register that is not decoded, or a landing pad: its predecessors are every such jump
    and every call of the function (none without `fallback`) but those that read the program
    counter on i686 (`reads_pc`) and those of the C library's functions that never unwind
    (`NOUNWIND_EXTERNAL`), which call nothing that unwinds."""
    if cases is None:
        cases = {k: i.cases for k, i in enumerate(instructions) if i.cases is not None}
    index = {insn.address: k for k, insn in enumerate(instructions) if insn.address is not None}
    preds = [[] for _ in instructions]
    if preds:
        preds[0].append(-1)
    undecoded, calls = [], []
    for k, insn in enumerate(instructions):
        m = insn.mnemonic
        ends = m in ("JMP", "RET", "UD2", "INT3", "HLT") or (
            m == "CALL" and not isinstance(insn.target, tuple) and insn.target in noreturn)
        if m == "CALL" and not insn.reads_pc and not (
                isinstance(insn.target, str) and insn.target in NOUNWIND_EXTERNAL):
            calls.append(k)
        if m == "JMP" and not isinstance(insn.target, int) and k not in cases:
            undecoded.append(k)
        if not ends and k + 1 < len(instructions):
            preds[k + 1].append(k)
        if m.startswith("J") and isinstance(insn.target, int) and insn.target in index:
            preds[index[insn.target]].append(k)
    for k, targets in cases.items():
        for t in targets:
            if k not in preds[t]:
                preds[t].append(k)
    dead = set()
    for k in range(1, len(instructions)):
        if padding(instructions[k]) and all(p in dead for p in preds[k]):
            dead.add(k)
    for k in range(1, len(instructions)):
        preds[k] = [] if k in dead else [p for p in preds[k] if p not in dead]
        if not preds[k] and k not in dead and fallback:
            preds[k] = undecoded + calls
    return preds


def search(instructions, preds, k, start, step):
    """The values that a location (a register or `("rsp", offset)`) may hold at instruction `k`,
    followed back along `preds` through `step` (`effect`), with `?` for a value from elsewhere: the
    entry, an instruction that writes it otherwise, a stack offset far outside any frame."""
    values, seen, work = set(), set(), [(k, start)]
    while work:
        at, loc = work.pop()
        for p in preds[at]:
            if p < 0:
                values.add("?")
                continue
            if (p, loc) in seen:
                continue
            seen.add((p, loc))
            if not isinstance(loc, str) and loc[1] > 1 << 20:
                values.add("?")
                continue
            result = step(instructions[p], loc)
            if result is None:
                work.append((p, loc))
            elif result[0] == "value":
                values.add(result[1])
            elif result[0] == "copy":
                work.append((p, result[1]))
            else:
                values.add("?")
    return values


def decode_tables(instructions, loaded, noreturn, rodata, named):
    """Decodes the jump tables of LLVM's x86-64 position-independent code in a function: a jump
    through a register `r` that `add r, b` sets, after `movsxd r, DWORD PTR [b+i*4]`, in its block,
    where `b` holds the address `T` of a table of the read-only data, whose entries are offsets of
    the cases from `T`. `T` comes from the search back of `b` to `lea b, [rip+T]`, first in the
    graph without the fallback of `predecessors` (where nothing reaches a case but its jump), then
    again in the graph with the edges of every decoded table, until each such search gives `T`
    alone, a table that does not being dropped (at most eight rounds, else none is kept). The
    entries are read until one is not the offset of an instruction of the function, or until
    another address that an instruction names begins (tables do not overlap). A decoded jump gets
    its `cases` and, as its target, the set of their addresses."""
    first, data = rodata
    index = {insn.address: k for k, insn in enumerate(instructions) if insn.address is not None}
    starts = {index[i.target] for i in instructions
              if i.mnemonic.startswith("J") and isinstance(i.target, int) and i.target in index}
    low = stack_escape(instructions)

    def plain(insn, loc):
        return effect(insn, loc, 64, low, loaded)

    def base(insn, loc):
        ops = [o.strip() for o in insn.operands.split("#", 1)[0].split(",")]
        if insn.mnemonic == "LEA" and isinstance(loc, str) and ops[0] == loc:
            a = ANNOTATED.search(insn.operands)
            return ("value", int(a.group(1), 16)) if a and "rip" in ops[-1] else ("unknown",)
        return plain(insn, loc)

    def entry(address):
        offset = address - first
        if 0 <= offset <= len(data) - 4:
            return int.from_bytes(data[offset:offset + 4], "little", signed=True)
        return None

    # the jumps of the form, with the MOVSXD and the base register `b`
    found = {}
    for k, insn in enumerate(instructions):
        if insn.mnemonic != "JMP" or not (isinstance(insn.target, tuple)
                                          and insn.target[0] == "reg"):
            continue
        r, add, b = insn.target[1], None, None
        for j in range(k - 1, max(-1, k - 33), -1):
            i = instructions[j]
            if i.mnemonic in ("RET", "CALL") or i.mnemonic.startswith("J") or i.address is None:
                break
            ops = [o.strip() for o in i.operands.split("#", 1)[0].split(",")]
            if add is None:
                if (i.mnemonic == "ADD" and len(ops) == 2 and ops[0] == r
                        and REGISTER.match(ops[1]) and register(ops[1]) == ops[1]):
                    add, b = j, ops[1]
                elif plain(i, r) is not None:
                    break
            elif i.mnemonic == "MOVSXD" and ops[0] == r:
                place = memory(ops[1]) if len(ops) == 2 else None
                if place and place[0] == b and place[1] == 0 and place[2] == 4 and place[3]:
                    found[k] = (j, b)
                break
            elif plain(i, r) is not None or plain(i, b) is not None:
                break
            if j in starts:
                break
    if not found:
        return

    def table(address):
        cases, e = [], 0
        while True:
            value = entry(address + 4 * e)
            if value is None or address + value not in index or (
                    e and address + 4 * e in named):
                return cases
            cases.append(index[address + value])
            e += 1

    guess = predecessors(instructions, noreturn, {}, fallback=False)
    kept = {}
    for k, (j, b) in found.items():
        values = search(instructions, guess, j, b, base)
        if len(values) == 1 and isinstance(next(iter(values)), int):
            address = next(iter(values))
            cases = table(address)
            if cases:
                kept[k] = (j, b, address, cases)
    for _ in range(8):
        preds = predecessors(instructions, noreturn, {k: v[3] for k, v in kept.items()})
        dropped = [k for k, (j, b, address, _) in kept.items()
                   if search(instructions, preds, j, b, base) != {address}]
        if not dropped:
            break
        for k in dropped:
            del kept[k]
    else:
        kept = {}
    for k, (_, _, _, cases) in kept.items():
        instructions[k].cases = cases
        instructions[k].target = frozenset(instructions[t].address for t in cases)


def immediate(text):
    """The value of an immediate operand (objdump writes a negative one as its 64-bit two's
    complement), None for another operand."""
    if not re.fullmatch(r"0x[0-9a-f]+|[0-9]+", text):
        return None
    value = int(text, 16) if text.startswith("0x") else int(text)
    return value - (1 << 64) if value >= 1 << 63 else value


def stack_escape(instructions):
    """The lowest stack offset whose address a function takes, less the deepest that the body's
    pushes (the arguments of calls on the stack) take the stack pointer, so that an offset of the
    search compares with it whatever the depths at the two places: None if it takes none. What
    lies above it may be written through that address."""
    depth, deepest, body = 0, 0, False
    for insn in instructions:
        ops = [o.strip() for o in insn.operands.split("#", 1)[0].split(",")]
        prologue = insn.mnemonic == "PUSH" or (insn.mnemonic == "SUB" and ops[0] == "rsp")
        body |= not prologue
        if not body:
            continue
        if insn.mnemonic == "PUSH":
            depth += 8
        elif insn.mnemonic == "POP":
            depth = max(0, depth - 8)
        elif insn.mnemonic in ("ADD", "SUB") and len(ops) == 2 and ops[0] in ("rsp", "esp"):
            amount = immediate(ops[1]) or 0
            depth = max(0, depth + (amount if insn.mnemonic == "SUB" else -amount))
        deepest = max(deepest, depth)
    escapes = []
    for insn in instructions:
        ops = [o.strip() for o in insn.operands.split("#", 1)[0].split(",")]
        if insn.mnemonic == "LEA" and len(ops) == 2:
            place = memory(ops[1])
            if place and place[0] == "rsp":
                escapes.append(place[1] if not place[3] else -(1 << 62))
        elif len(ops) == 2 and REGISTER.match(ops[1]) and register(ops[1]) == "rsp" and (
                not REGISTER.match(ops[0]) or register(ops[0]) != "rsp"):
            escapes.append(0)
    return min(escapes) - deepest if escapes else None


def effect(insn, loc, bits, low, loaded):
    """What an instruction does to `loc`, a register or ("rsp", offset), for the resolution of
    calls through registers (`resolve`): None if it leaves it, ("value", x), ("copy", another
    location) or ("unknown",). `low` is the lowest stack offset whose address the function takes
    (None if none), `loaded` what an instruction loads (`disassemble`)."""
    word = bits // 8
    clobbered = CLOBBERED[bits]
    m = insn.mnemonic
    ops = [o.strip() for o in insn.operands.split("#", 1)[0].split(",") if o.strip()]
    first = ops[0] if ops else ""
    if isinstance(loc, str):
        if m == "CALL":
            # a thunk that reads the program counter writes its register (`reads_pc`)
            if insn.reads_pc == loc:
                return ("unknown",)
            return ("unknown",) if loc in clobbered else None
        if insn.string and loc in ("rsi", "rdi", "rcx", "rax"):
            return ("unknown",)
        implicit = IMPLICIT.get(m, ())
        if m == "IMUL" and len(ops) == 1:
            implicit = ("rax", "rdx")
        if loc in implicit:
            return ("unknown",)
        if m in ("XCHG", "XADD") and any(REGISTER.match(o) and register(o) == loc
                                          for o in ops):
            return ("unknown",)
        if m == "MULX" and len(ops) >= 2 and REGISTER.match(ops[1]) and register(
                ops[1]) == loc:
            return ("unknown",)
        if m in READS_FIRST or m.startswith("J") or not REGISTER.match(first):
            return None
        if register(first) != loc:
            return None
        full = first == loc or (bits == 32 and first == "e" + loc[1:])
        value = loaded(insn)
        if m in ("MOV", "LEA") and value is not None and full:
            return ("value", value)
        if m == "MOV" and len(ops) == 2 and full:
            source = ops[1]
            if REGISTER.match(source):
                other = register(source)
                wide = source == other or (bits == 32 and source == "e" + other[1:])
                return ("copy", other) if wide else ("unknown",)
            place = memory(source)
            if place and place[0] == "rsp" and not place[3] and place[2] == word:
                return ("copy", ("rsp", place[1]))
        return ("unknown",)
    # a stack slot of `word` bytes at offset `off` from the stack pointer, which the pushes, pops
    # and adjustments of the stack pointer around calls with arguments on the stack move
    off = loc[1]
    if m == "CALL" and insn.reads_pc == "next":
        # `call 1f` pushes the address of `1f` and returns nowhere: a push of the program counter
        if off < 0 or 0 < off < word:
            return ("unknown",)
        return ("copy", ("rsp", off - word)) if off > 0 else ("unknown",)
    if m == "PUSH":
        if off < 0 or 0 < off < word:
            return ("unknown",)
        if off > 0:
            return ("copy", ("rsp", off - word))
        if REGISTER.match(first) and (first == register(first) or (
                bits == 32 and first == "e" + register(first)[1:])):
            return ("copy", register(first))
        place = memory(first)
        if place and place[0] == "rsp" and not place[3] and place[2] == word:
            return ("copy", ("rsp", place[1]))
        return ("unknown",)
    if m == "POP" and REGISTER.match(first):
        return ("copy", ("rsp", off + word))
    if m in ("ADD", "SUB") and REGISTER.match(first) and register(first) == "rsp" and len(
            ops) == 2 and immediate(ops[1]) is not None:
        before = off + immediate(ops[1]) if m == "ADD" else off - immediate(ops[1])
        return ("copy", ("rsp", before)) if before >= 0 else ("unknown",)
    if m in ("POP", "LEAVE", "ENTER", "PUSHF", "POPF", "PUSHFQ", "POPFQ") or (
            REGISTER.match(first) and register(first) == "rsp" and m not in READS_FIRST):
        return ("unknown",)  # the offsets move otherwise
    if m == "CALL" or insn.string:
        return ("unknown",) if low is not None and low < off + word else None
    place = memory(first) if first and m not in NO_WRITE and not m.startswith("J") else (
        None)
    if place is None:
        return None
    base, disp, size, index = place
    if base != "rsp":
        # a store through another register may reach the slot if its address escaped
        return ("unknown",) if low is not None and low < off + word else None
    if index or size == 0:
        return ("unknown",)
    if disp + size <= off or off + word <= disp:
        return None
    if disp == off and size == word and m == "MOV" and len(ops) == 2 and REGISTER.match(
            ops[1]):
        return ("copy", register(ops[1]))
    return ("unknown",)


def resolve(instructions, bits, loaded, noreturn):
    """Replaces the register or stack slot that a call or a jump goes through by the set of what it
    may hold there: the code addresses and external functions that the instructions of the
    function load into it, along every path back (`predecessors`), through moves and the stack
    slots of the function, or `?` when a value comes from elsewhere (the caller, memory, a call
    that may change the register, an instruction that writes it otherwise)."""
    pending = [k for k, i in enumerate(instructions) if isinstance(i.target, tuple)]
    if not pending:
        return
    preds = predecessors(instructions, noreturn)
    low = stack_escape(instructions)

    def step(insn, loc):
        return effect(insn, loc, bits, low, loaded)

    for k in pending:
        kind, what = instructions[k].target
        values = search(instructions, preds, k, what if kind == "reg" else ("rsp", what), step)
        instructions[k].target = "?" if "?" in values or not values else frozenset(values)


def containing(starts, address):
    """The start of the function that holds an address."""
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= address:
            lo = mid
        else:
            hi = mid - 1
    return starts[lo]


def audit(binary, target, features, intel, scope, allow, lto, label):
    """The checked functions, the findings, an example line of each, the counts of the pinned
    exceptions, and what the build lacks of `must` and `expect`. `label` names the build, which
    an exception of allow.txt may be for alone (`builds`)."""
    bits = 32 if target == I686 else 64
    functions, loads, code = disassemble(binary, bits)
    noreturn = {a for a, (n, _) in functions.items() if NORETURN.match(n)} | NORETURN_EXTERNAL
    roots = [p for t, p in scope["root"] if applies(t, target)]
    skips = [p for t, p in scope["skip"] if applies(t, target)]
    queue = [a for a, (name, _) in functions.items() if any(r.search(name) for r in roots)]
    seen, checked = set(queue), []
    findings = defaultdict(Counter)
    examples = {}
    pins = Counter()
    mnemonics = Counter()
    legacy = {}

    def admitted(mnemonic, operands, name):
        for pinned, a_what, a_operands, a_where, a_builds in allow:
            if a_what != mnemonic or not a_where.search(name):
                continue
            if a_builds not in ("*", features, label, f"{label} {features}"):
                continue
            ops = [o.strip() for o in operands.split("#", 1)[0].split(",") if o.strip()]
            masked = MASK.search(operands) is not None
            # `memory`: a form with an operand in memory (a load or a store), none under a mask
            stored = any("[" in o for o in ops) and not masked
            if (a_operands is None or (a_operands == "=" and len(ops) >= 2 and len(set(ops)) == 1)
                    or (a_operands == "unmasked" and not masked)
                    or (a_operands == "masked" and masked)
                    or (a_operands == "memory" and stored)
                    or a_operands.replace(" ", "") == operands.replace(" ", "")):
                if pinned:
                    what = f"{mnemonic.lower()} {operands}" if mnemonic in ("CALL", "JMP") else (
                        f"{mnemonic} {a_operands}" if a_operands in ("masked", "memory") else (
                            mnemonic))
                    pins[(what, name)] += 1
                return True
        return False

    def find(name, what, line):
        findings[name][what] += 1
        examples.setdefault((name, what), line)

    def follow(value, address, name, line):
        """A code address that a checked function calls, jumps to or loads: its function
        checked too. An external function: admitted as a call or a finding."""
        if isinstance(value, str):
            if not admitted("CALL", value, name):
                find(name, f"call {value}", line)
            return
        start = code(value)
        if start is None:
            find(name, "an address outside the code", line)
        elif start != address and start not in seen:
            seen.add(start)
            queue.append(start)

    def sse(start):
        """Whether a function has instructions of the legacy SSE encodings (an XMM register, no
        V of VEX or EVEX)."""
        if start not in legacy:
            legacy[start] = any(XMM.search(i.operands) and not i.mnemonic.startswith("V")
                                for i in functions[start][1])
        return legacy[start]

    while queue:
        address = queue.pop()
        name, instructions = functions[address]
        if any(p.search(name) for p in skips):
            continue
        checked.append(name)
        # every code address that the function loads may be called: checked, or admitted
        for value in sorted(loads[address], key=str):
            follow(value, address, name, f"loads the address of {value}")
        for insn in instructions:
            mnemonic, operands, line, target_ = insn.mnemonic, insn.operands, insn.line, insn.target
            mnemonics[mnemonic] += 1
            if insn.gotmixed and mnemonic != "CALL" and not mnemonic.startswith("J"):
                # i686: relative to the global offset table on some paths only (`got_relative`)
                find(name, "an operand relative to the global offset table on some paths", line)
            if isinstance(target_, frozenset):
                # through a register or a stack slot, which only these values reach
                for value in sorted(target_, key=str):
                    follow(value, address, name, line)
                continue
            if isinstance(target_, str):
                # a call or a jump out of the binary, or through a register or memory that the
                # script cannot follow (a jump that is not a decoded table): admitted by allow.txt
                # or a finding
                kind = "CALL" if mnemonic == "CALL" or target_ != "?" else "JMP"
                if not admitted(kind, target_, name):
                    find(name, f"{kind.lower()} {target_}", line)
                continue
            if isinstance(target_, int):
                follow(target_, address, name, line)
            if (mnemonic in intel or mnemonic.startswith("J") or mnemonic in ("CALL", "RET")
                    or admitted(mnemonic, operands, name)):
                continue
            find(name, mnemonic, line)
        # the transitions between SSE and AVX: legacy encodings beside 256- or 512-bit registers
        # in one function, or a call of a function with legacy encodings that a 256- or 512-bit
        # instruction reaches along a path without VZEROUPPER, or a call between (after which
        # LLVM's code returns with the upper halves clean, as it is at the entry)
        if any(WIDE.search(i.operands) for i in instructions):
            for insn in instructions:
                if XMM.search(insn.operands) and not insn.mnemonic.startswith("V"):
                    find(name, "legacy SSE beside 256- or 512-bit registers", insn.line)
            preds = None
            for k, insn in enumerate(instructions):
                if insn.mnemonic not in ("CALL", "JMP"):
                    continue
                callees = [insn.target] if isinstance(insn.target, int) else [
                    v for v in insn.target if isinstance(v, int)] if isinstance(
                    insn.target, frozenset) else []
                if not any(code(v) not in (None, address) and sse(code(v)) for v in callees):
                    continue
                preds = preds or predecessors(instructions, noreturn)
                dirty, visited, work = False, set(), [k]
                while work and not dirty:
                    for p in preds[work.pop()]:
                        if p < 0 or p in visited:
                            continue
                        visited.add(p)
                        before = instructions[p]
                        if before.mnemonic in ("VZEROUPPER", "CALL"):
                            continue
                        if WIDE.search(before.operands):
                            dirty = True
                            break
                        work.append(p)
                if dirty:
                    find(name, "a call of legacy SSE without VZEROUPPER", insn.line)
    musts = [p for t, p in scope["must"] if required(t, target, lto)]
    missing = [p.pattern for p in musts if not any(p.search(n) for n in checked)]
    # every instance that a `must` pattern matches, pinned as checked, so that one that goes away
    # (inlined elsewhere, renamed) fails until pinned.txt follows
    for name in checked:
        if any(p.search(name) for p in musts):
            pins[("checked", name)] = 1
    missing += ["/".join(m) for t, m in scope["expect"]
                if required(t, target, lto) and not any(mnemonics[x] for x in m)]
    return checked, findings, examples, pins, missing


def environment():
    """The environment without the settings that would change the build."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("CARGO_") or k.startswith(KEEP)}
    for key in SCRUB:
        env.pop(key, None)
    return env


def build(label, target, cpu, features, target_dir, verbose, link_args, lto):
    env = environment()
    flags = ["-C", "symbol-mangling-version=v0"]
    if cpu:
        flags += ["-C", f"target-cpu={cpu}"]
    if target == I686:
        for arg in link_args:
            flags += ["-C", f"link-arg={arg}"]
    env["RUSTFLAGS"] = " ".join(flags)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    command = CARGO + ["build", "--locked", "--release", "-p", "quadric-uov", "--example", "doit",
                       "--target", target]
    for setting in profile(lto):
        command += ["--config", setting]
    if features != "default":
        command += ["--features", features]
    # the crate and the driver compiled again, whatever the times of the files say
    clean = CARGO + ["clean", "--release", "-p", "quadric-uov", "--target", target]
    subprocess.run(clean, cwd=REPO, env=env, capture_output=True, text=True)
    binary = target_dir / target / "release" / "examples" / "doit"
    began = time.time()
    result = subprocess.run(command, cwd=REPO, env=env, capture_output=not verbose, text=True)
    if result.returncode != 0:
        if not verbose:
            sys.stderr.write(result.stderr)
        raise Failure(f"the build {label} {features} failed")
    if not binary.exists() or binary.stat().st_mtime < began - 2:
        raise Failure(f"the build {label} {features} wrote no new driver")
    return binary


def a64_build(label, target, backend, target_dir, verbose):
    """The assembly of the library with `constant-time` for an AArch64 target, compile only."""
    env = environment()
    flags = ["-C", "symbol-mangling-version=v0"]
    if backend:
        flags += ["--cfg", f'quadric_uov_backend="{backend}"']
    env["RUSTFLAGS"] = " ".join(flags)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    command = CARGO + ["rustc", "--locked", "--release", "-p", "quadric-uov", "--lib", "--target",
                       target, "--features", "constant-time"]
    for setting in profile(False):
        command += ["--config", setting]
    command += ["--", "--emit=asm"]
    # the crate's artifacts of an earlier compilation go first, so that this one compiles it again
    # and only its assembly is read (cargo would take the crate as fresh and write none)
    clean = CARGO + ["clean", "--release", "-p", "quadric-uov", "--target", target]
    subprocess.run(clean, cwd=REPO, env=env, capture_output=True, text=True)
    for stale in (target_dir / target / "release").rglob("quadric_uov-*.s"):
        stale.unlink()
    began = time.time()
    result = subprocess.run(command, cwd=REPO, env=env, capture_output=not verbose, text=True)
    if result.returncode != 0:
        if not verbose:
            sys.stderr.write(result.stderr)
        raise Failure(f"the build {label} failed")
    # one file for each of the sixteen codegen units of the pinned profile, all of this
    # compilation of the crate
    found = sorted((target_dir / target / "release").rglob("quadric_uov-*.s"))
    crates = {f.name.split(".", 1)[0] for f in found}
    if len(found) != 16 or len(crates) != 1 or any(f.stat().st_mtime < began - 2 for f in found):
        raise Failure(f"the build {label}: {len(found)} assembly files of {len(crates)} "
                      "compilations of quadric_uov, sixteen of this one wanted")
    return found


def a64_lto_build(label, target, target_dir, verbose):
    """The assembly of the driver with `constant-time`, one codegen unit and fat LTO, for an
    AArch64 target, compile only: a static library of its own (no dev-dependency to build for
    the target, no linker), whose exported entry calls the driver's `main`, with the versions of
    Cargo.lock."""
    crate = target_dir / "driver"
    (crate / "src").mkdir(parents=True, exist_ok=True)
    lock = (REPO / "Cargo.lock").read_text()
    zeroize = re.search(r'name = "zeroize"\nversion = "([^"]+)"', lock)
    if not zeroize:
        raise Failure("no zeroize in Cargo.lock")
    (crate / "Cargo.toml").write_text(
        '[package]\nname = "doit"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n'
        '[lib]\npath = "src/lib.rs"\ncrate-type = ["staticlib"]\n\n[dependencies]\n'
        f'quadric-uov = {{ path = "{REPO / "uov"}", features = ["constant-time"] }}\n'
        f'zeroize = "={zeroize.group(1)}"\n\n[workspace]\n')
    (crate / "Cargo.lock").write_text(lock)
    (crate / "src" / "lib.rs").write_text(
        (HERE / "driver.rs").read_text() + "\n/// The entry that the static library exports.\n"
        "#[unsafe(no_mangle)]\npub extern \"C\" fn quadric_uov_doit() {\n    main();\n}\n")
    env = environment()
    env["RUSTFLAGS"] = "-C symbol-mangling-version=v0"
    env["CARGO_TARGET_DIR"] = str(target_dir / "build")
    command = CARGO + ["rustc", "--offline", "--release", "--lib", "--target", target]
    for setting in profile(True):
        command += ["--config", setting]
    command += ["--", "--emit=asm"]
    # the crate and the driver compiled again, whatever the times of the files say, and only the
    # assembly of this compilation read
    for package in ("quadric-uov", "doit"):
        clean = CARGO + ["clean", "--offline", "--release", "-p", package, "--target", target]
        subprocess.run(clean, cwd=crate, env=env, capture_output=True, text=True)
    for stale in (target_dir / "build" / target / "release").rglob("doit-*.s"):
        stale.unlink()
    began = time.time()
    result = subprocess.run(command, cwd=crate, env=env, capture_output=not verbose, text=True)
    if result.returncode != 0:
        if not verbose:
            sys.stderr.write(result.stderr)
        raise Failure(f"the build {label} failed")
    found = sorted((target_dir / "build" / target / "release").rglob("doit-*.s"))
    if len(found) != 1 or found[0].stat().st_mtime < began - 2:
        raise Failure(f"the build {label}: {len(found)} assembly files of the driver, one of this "
                      "compilation wanted")
    # Cargo.lock's packages, with their sources and checksums: the copy, to which cargo added the
    # driver, must hold no other
    after = set(LOCKED.findall((crate / "Cargo.lock").read_text()))
    after = {p for p in after if p[:2] != ("doit", "0.0.0")}
    if not after <= set(LOCKED.findall(lock)):
        raise Failure(f"the build {label}: dependencies other than Cargo.lock's")
    return found


def a64_classify(mnemonic, operands, dit):
    """The key of an A64 instruction that needs an entry of allow.txt, None for one that passes:
    on Arm's list (`dit`), a branch, a system instruction or one without data (`A64_NODATA`, an
    FMOV of an immediate, a literal), MRS and MSR of DIT. MRS and MSR of another system register,
    and any instruction with an operand of SVE or SME, are keys of their own."""
    if A64_SVE.search(operands):
        return f"{mnemonic} (SVE or SME)"
    if mnemonic in ("MRS", "MSR"):
        registers = [o.strip().upper() for o in operands.split(",")]
        return None if "DIT" in registers else f"{mnemonic} {operands.strip()}"
    if mnemonic == "LDR" and "[" not in operands:
        return None
    if mnemonic in dit:
        return None
    key = a64_key(mnemonic, operands)
    return None if key is None or mnemonic in A64_NODATA else key


def a64_key(mnemonic, operands):
    """The name of an A64 instruction in the lists, None for one without data: `FMOV (general)`
    between a general register and an FP or vector one, `FMOV (register)` between two of the
    latter (Arm's DIT covers no form of FMOV), an FMOV of an immediate without data, and the
    mnemonic otherwise."""
    if mnemonic != "FMOV":
        return mnemonic
    if "#" in operands:
        return None
    registers = [o.strip() for o in operands.split(",")]
    if any(re.fullmatch(r"[wx]([0-9]+|zr)", r) for r in registers):
        return "FMOV (general)"
    return "FMOV (register)"


def a64_allowed(allow, key, name, features):
    """The entry of allow.txt that admits an A64 instruction by its key in a function, as
    (pinned,), or None."""
    for pinned_, a_what, a_operands, a_where, a_builds in allow:
        a_key = a_what if a_operands is None else f"{a_what} {a_operands}"
        if a_key == key and a_where.search(name) and a_builds in ("*", features):
            return (pinned_,)
    return None


def a64_local(symbol):
    """Whether a branch target is a label inside a function (`.LBB0_1`, `LBB0_1`, `Ltmp3`)."""
    return symbol.startswith(".") or re.match(r"^[Ll](BB|tmp|loh|CPI|_)", symbol) is not None


def a64_functions(paths):
    """[(demangled name without crate hashes, [(mnemonic, operands, line)], symbol)] of AArch64
    assembly files in either syntax (`eor.16b v0, v1, v2` or `eor v0.16b, v1.16b, v2.16b`): every
    label that is not local starts a function in a section of code and data elsewhere, whatever
    its name (Rust's symbols with any suffix, those of `no_mangle`), and a label before any
    section stops the audit. A function that several codegen units hold a copy of appears once
    for each."""
    functions = []
    for path in paths:
        current, code = None, None
        for line in path.read_text(errors="replace").splitlines():
            section = A64_SECTION.match(line.strip())
            if section:
                name = section.group(1) or section.group(2)
                code = name == "text" or name.startswith(".text") or name.startswith(
                    "__TEXT,__text")
                current = current if code else None
                continue
            label = A64_LABEL.match(line)
            if label:
                if A64_LOCAL.match(label.group(1)):
                    continue
                if code is None:
                    raise Failure(f"{path}: the label {label.group(1)} before any section")
                current = [] if code else None
                if code:
                    functions.append((label.group(1), current))
                continue
            m = A64_LINE.match(line)
            if m and current is not None and not line.lstrip().startswith("."):
                current.append((m.group(1).upper(), m.group(4) or "", line.strip()))
    # demangled without the suffix of a Rust symbol (`.llvm.N`, `.cold.N`: the name of the function
    # it belongs to, for functions.txt and pinned.txt) and the leading underscore of Darwin's
    names = []
    for symbol, _ in functions:
        m = A64_SUFFIX.match(symbol)
        base = m.group(1) if m else symbol
        names.append(base[1:] if base.startswith("__R") else base)
    demangled = run(["c++filt"], input="\n".join(names)).splitlines()
    if len(demangled) != len(functions):
        raise Failure("c++filt returned another number of names")
    return [(re.sub(r"\[[0-9a-f]+\]", "", d), body, symbol)
            for d, (symbol, body) in zip(demangled, functions)]


def a64_audit(paths, target, dit, scope, allow, features):
    """As `audit`, for every function of the AArch64 assembly of a build."""
    functions = a64_functions(paths)
    skips = [p for t, p in scope["skip"] if applies(t, target)]
    checked = []
    findings = defaultdict(Counter)
    examples = {}
    pins = Counter()
    mnemonics = Counter()
    for name, instructions, _ in functions:
        if any(p.search(name) for p in skips):
            continue
        checked.append(name)
        for mnemonic, operands, line in instructions:
            mnemonics[mnemonic] += 1
            key = a64_classify(mnemonic, operands, dit)
            if key is None:
                continue
            hit = a64_allowed(allow, key, name, features)
            if hit is None:
                findings[name][key] += 1
                examples.setdefault((name, key), line)
            elif hit[0]:
                pins[(key, name)] += 1
    musts = [p for t, p in scope["must"] if required(t, target, False)]
    missing = [p.pattern for p in musts if not any(p.search(n) for n in checked)]
    for name in checked:
        if any(p.search(name) for p in musts):
            pins[("checked", name)] = 1
    missing += ["/".join(m) for t, m in scope["expect"]
                if required(t, target, False) and not any(mnemonics[x] for x in m)]
    if len(checked) < 50:
        missing.append(f"at least 50 functions (the assembly holds {len(checked)})")
    return checked, findings, examples, pins, missing


def a64_lto_audit(paths, target, dit, scope, allow, features):
    """As `audit`, for the AArch64 driver with LTO: the functions that the roots reach by direct
    branches (`BL`, and `B` to another function), a branch through a register (`BLR`, `BR`) or out
    of the assembly a finding unless allow.txt admits it."""
    functions = a64_functions(paths)
    # the functions by their symbols, as the branches name them
    index = {}
    for name, body, symbol in functions:
        index.setdefault(symbol, []).append((name, body))
    roots = [p for t, p in scope["root"] if applies(t, target)]
    skips = [p for t, p in scope["skip"] if applies(t, target)]
    queue = [s for n, _, s in functions if any(r.search(n) for r in roots)]
    seen, checked = set(queue), []
    findings = defaultdict(Counter)
    examples = {}
    pins = Counter()
    mnemonics = Counter()

    def admitted(what, operands, name):
        for pinned_, a_what, a_operands, a_where, a_builds in allow:
            if (a_what == what and a_where.search(name) and a_builds in ("*", features)
                    and (a_operands is None or a_operands == operands)):
                if pinned_:
                    pins[(f"{what.lower()} {operands}" if what in ("CALL", "JMP") else what,
                          name)] += 1
                return True
        return False

    while queue:
        symbol = queue.pop()
        for name, body in index[symbol]:
            if any(p.search(name) for p in skips):
                continue
            checked.append(name)
            for mnemonic, operands, line in body:
                mnemonics[mnemonic] += 1
                if mnemonic in ("BL", "B") and operands and not a64_local(operands.split()[0]):
                    target_ = operands.split()[0]
                    if target_ in index:
                        if target_ not in seen:
                            seen.add(target_)
                            queue.append(target_)
                    else:
                        # out of the assembly: the C library (Darwin adds `_` to C names)
                        darwin = target.endswith("darwin")
                        external = target_[1:] if darwin and target_.startswith("_") else target_
                        if not admitted("CALL", external, name):
                            findings[name][f"call {external}"] += 1
                            examples.setdefault((name, f"call {external}"), line)
                    continue
                if mnemonic in ("BLR", "BR"):
                    kind = "CALL" if mnemonic == "BLR" else "JMP"
                    if not admitted(kind, "?", name):
                        findings[name][f"{kind.lower()} ?"] += 1
                        examples.setdefault((name, f"{kind.lower()} ?"), line)
                    continue
                key = a64_classify(mnemonic, operands, dit)
                if key is None:
                    continue
                hit = a64_allowed(allow, key, name, features)
                if hit is None:
                    findings[name][key] += 1
                    examples.setdefault((name, key), line)
                elif hit[0]:
                    pins[(key, name)] += 1
    musts = [p for t, p in scope["must"] if required(t, target, True)]
    missing = [p.pattern for p in musts if not any(p.search(n) for n in checked)]
    for name in checked:
        if any(p.search(name) for p in musts):
            pins[("checked", name)] = 1
    missing += ["/".join(m) for t, m in scope["expect"]
                if required(t, target, True) and not any(mnemonics[x] for x in m)]
    return checked, findings, examples, pins, missing


def self_test():
    """Checks the reading of the program counter and of immediates on i686 code written out here
    as LLVM and GCC emit it (`--self-test`, and before every audit): `got_additions` finds the
    addition of the offset of the global offset table with instructions between the `pop` and
    the `add` (0.2.7's `<SecretKey>::from_seed_inner` in the i686 build with LTO and
    `constant-time`), right after the `pop`, through a move to another register and after a
    thunk, and none where the register holds another value on some path, a call of `memset`
    precedes no landing pad (`predecessors`), and `immediate_code` takes no immediate for an
    address in a position-independent executable, where 0x45f0d, that offset there, was the start
    of `<rustc_demangle::v0::Printer>::print_pat`."""
    got = 0x7567C

    def additions(rows, functions):
        instructions = [Insn(a, m, o, f"{a:x}: {m.lower()} {o}", t) for a, m, o, t in rows]
        mark_pc_reads(instructions, functions)
        return got_additions(instructions, got, set())

    pc = 0x2F76F
    cases = [
        ("scheduled", [(0x2F76A, "CALL", "2f76f", pc), (pc, "POP", "ebx", None),
                       (0x2F770, "MOV", "esi,edx", None),
                       (0x2F772, "MOV", "DWORD PTR [esp+0x68],ecx", None),
                       (0x2F776, "ADD", f"ebx,{got - pc:#x}", None),
                       (0x2F77C, "RET", "", None)], {}, {0x2F776}),
        ("adjacent", [(0x100, "CALL", "105", 0x105), (0x105, "POP", "esi", None),
                      (0x106, "ADD", f"esi,{got - 0x105:#x}", None),
                      (0x10C, "RET", "", None)], {}, {0x106}),
        ("moved", [(0x100, "CALL", "105", 0x105), (0x105, "POP", "eax", None),
                   (0x106, "MOV", "ebx,eax", None),
                   (0x108, "ADD", f"ebx,{got - 0x105:#x}", None),
                   (0x10E, "RET", "", None)], {}, {0x108}),
        ("thunk", [(0x100, "CALL", "500", 0x500), (0x105, "MOV", "eax,ecx", None),
                   (0x107, "ADD", f"ebx,{got - 0x105:#x}", None),
                   (0x10D, "RET", "", None)], {0x500: ("__x86.get_pc_thunk.bx", [])}, {0x107}),
        ("another value", [(0x100, "CALL", "105", 0x105), (0x105, "POP", "edx", None),
                           (0x106, "PUSH", "ecx", None), (0x107, "POP", "ebx", None),
                           (0x108, "ADD", f"ebx,{got - 0x105:#x}", None),
                           (0x10E, "RET", "", None)], {}, set()),
        ("on some paths", [(0x100, "CALL", "105", 0x105), (0x105, "POP", "ebx", None),
                           (0x106, "TEST", "eax,eax", None), (0x108, "JE", "10c", 0x10C),
                           (0x10A, "MOV", "ebx,ecx", None),
                           (0x10C, "ADD", f"ebx,{got - 0x105:#x}", None),
                           (0x112, "RET", "", None)], {}, set()),
    ]
    for name, rows, functions, expected in cases:
        found = additions(rows, functions)
        if found != expected:
            raise Failure(f"self-test: got_additions, {name}: {sorted(map(hex, found))} where "
                          f"{sorted(map(hex, expected))}")
    # a landing pad, which nothing in the function jumps to: every call that may unwind precedes
    # it, not one of `memset` (in 0.2.7's i686 build with LTO, `<SecretKey>` signing over GF(256)
    # kept the global offset table in `esi` across `memset` and `free`, and a pad that a call of
    # `memset` would have reached held it for the pointer of its wipe)
    rows = [(0x100, "CALL", "memset@plt", "memset"), (0x105, "CALL", "200", 0x200),
            (0x10A, "RET", "", None), (0x10B, "MOV", "edi,esi", None), (0x10D, "RET", "", None)]
    pad = predecessors([Insn(a, m, o, f"{a:x}: {m.lower()} {o}", t) for a, m, o, t in rows],
                       set())[3]
    if pad != [1]:
        raise Failure(f"self-test: the predecessors of a landing pad: {pad} where [1]")
    insn = Insn(0x2F776, "ADD", "ebx,0x45f0d", "2f776: add ebx,0x45f0d")
    starts = {0x45F0D: ("<rustc_demangle::v0::Printer>::print_pat", [])}
    if immediate_code(insn, starts, True, set()) is not None:
        raise Failure("self-test: an immediate read as a code address in a position-independent "
                      "executable")
    if immediate_code(insn, starts, False, set()) != 0x45F0D:
        raise Failure("self-test: an immediate not read as a code address at a fixed address")
    if immediate_code(insn, starts, False, {0x2F776}) is not None:
        raise Failure("self-test: the offset of the global offset table read as a code address")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--builds", default=",".join(b[0] for b in BUILDS),
                        help="comma separated: " + ", ".join(b[0] for b in BUILDS))
    parser.add_argument("--features", default=",".join(FEATURES),
                        help="comma separated: default, constant-time")
    parser.add_argument("--target-dir", default=str(REPO / "target" / "doit"))
    parser.add_argument("--clean", action="store_true",
                        help="delete the build directory of each build after its audits")
    parser.add_argument("--list", action="store_true", help="print the functions checked")
    parser.add_argument("--pin", action="store_true",
                        help="print the pinned exceptions found, as pinned.txt has them")
    parser.add_argument("--verbose", action="store_true", help="show cargo's output")
    parser.add_argument("--force", action="store_true",
                        help="run on a host other than x86-64 Linux")
    parser.add_argument("--i686-link-arg", action="append", default=[], metavar="ARG",
                        help="an argument for the link of i686 (repeatable), for a host whose "
                        "32-bit C library is not where gcc looks: the code is the same")
    parser.add_argument("--aarch64", action="store_true",
                        help="the AArch64 builds instead, compile only: " +
                        ", ".join(b[0] for b in A64_BUILDS))
    parser.add_argument("--toolchain", metavar="NAME",
                        help="rustup's toolchain for cargo (`cargo +NAME`): RUSTUP_TOOLCHAIN in "
                        "the environment is not passed on")
    parser.add_argument("--self-test", action="store_true",
                        help="only the checks of the reading of i686 code, which every audit "
                        "runs first")
    args = parser.parse_args()
    self_test()
    if args.self_test:
        print("doit: self-test passed", file=sys.stderr)
        return 0
    if args.toolchain:
        CARGO[:] = ["cargo", f"+{args.toolchain}"]
    # the compiler of the builds, on the error stream (the output may be pinned.txt's lines)
    rustc = ["rustc", f"+{args.toolchain}"] if args.toolchain else ["rustc"]
    version = run(rustc + ["--version"], cwd=REPO, env=environment()).strip()
    print(f"doit: {version}", file=sys.stderr, flush=True)
    if not args.force and (platform.system() != "Linux"
                           or platform.machine().lower() not in ("x86_64", "amd64")):
        raise Failure("the audit runs on x86-64 Linux (--force to run here anyway)")
    intel = read_list(HERE / "intel-doit.txt")
    dit = read_list(HERE / "arm-dit.txt")
    scope = read_scope(HERE / "functions.txt")
    allow = read_allow(HERE / "allow.txt")
    pinned = read_pinned(HERE / "pinned.txt")
    known = {b[0]: b for b in (A64_BUILDS if args.aarch64 else BUILDS)}
    wanted = list(known) if args.aarch64 and args.builds == ",".join(b[0] for b in BUILDS) else (
        args.builds.split(","))
    if any(w not in known for w in wanted):
        raise Failure(f"unknown build in {args.builds!r}")
    # DIT is set around the operations on secrets with `constant-time` only
    features_list = ["constant-time"] if args.aarch64 else args.features.split(",")
    status = 0
    for label in wanted:
        _, target, cpu, lto = known[label]
        target_dir = Path(args.target_dir).resolve() / label
        for features in features_list:
            start = time.time()
            if args.aarch64 and lto:
                paths = a64_lto_build(label, target, target_dir, args.verbose)
                checked, findings, examples, pins, missing = a64_lto_audit(
                    paths, target, dit, scope, allow, features)
            elif args.aarch64:
                paths = a64_build(label, target, cpu, target_dir, args.verbose)
                checked, findings, examples, pins, missing = a64_audit(paths, target, dit, scope,
                                                                       allow, features)
            else:
                binary = build(label, target, cpu, features, target_dir, args.verbose,
                               args.i686_link_arg, lto)
                checked, findings, examples, pins, missing = audit(binary, target, features,
                                                                   intel, scope, allow, lto,
                                                                   label)
            key = f"{label} {features}"
            if args.pin:
                for (what, function), count in sorted(pins.items()):
                    print(wrap(f"{key} | {what} | {count} | {function}"))
                if missing or not checked:
                    print(f"# {key}: not reached: {' '.join(missing) or 'any function'}",
                          file=sys.stderr)
                    status = 2
                continue
            # the pinned exceptions and functions, as pinned.txt has them: any difference, one
            # more, one less or none where some were, is a finding
            for item in set(pins) | set(pinned[key]):
                if pins[item] != pinned[key][item]:
                    what, function = item
                    label_ = f"{what} ({pins[item]} where pinned.txt has {pinned[key][item]})"
                    findings[function][label_] += max(1, abs(pins[item] - pinned[key][item]))
                    examples.setdefault((function, label_), "see pinned.txt")
            count = sum(sum(c.values()) for c in findings.values())
            print(f"{key}: {len(checked)} functions checked, {count} findings in "
                  f"{len(findings)} functions, {time.time() - start:.0f} s", flush=True)
            if args.list:
                for name in sorted(checked):
                    print(f"  checked {name}")
            for name in sorted(findings):
                for what, n in sorted(findings[name].items()):
                    print(f"  {what} x{n} in {name}")
                    print(f"      {examples[(name, what)]}")
            if missing or not checked:
                print(f"  not reached: {' '.join(missing) or 'any function'}")
                status = 2
            elif count and status == 0:
                status = 1
        if args.clean:
            shutil.rmtree(target_dir, ignore_errors=True)
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as error:
        print(f"doit: {error}", file=sys.stderr)
        sys.exit(2)
    except Exception as error:  # a failure of the script itself
        print(f"doit: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(2)
