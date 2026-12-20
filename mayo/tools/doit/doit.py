#!/usr/bin/env python3
"""The instruction audit of quadric-mayo on x86-64 and i686.

Builds the driver (driver/, every operation that takes or makes secrets, for the four parameter
sets) in release for each build of BUILDS, disassembles it with objdump, and checks each function
that may hold secrets against Intel's list of instructions whose time does not depend on their
data operands (intel-doit.txt), with the exceptions below. Standard library only. Needs cargo with
the x86_64-unknown-linux-gnu and i686-unknown-linux-gnu targets (and a 32-bit C library for the
latter's link, gcc-multilib on Ubuntu), and objdump and nm of binutils 2.36 or later. It compiles
only: the machine needs neither AVX-512 nor GFNI.

Usage (from the repository's root, on x86-64 Linux, or on any Linux with --aarch64):
  python3 mayo/tools/doit/doit.py [--aarch64] [--builds NAME ...] [--target-dir DIR] [--jobs N]
                                  [--list] [--lines] [--moves] [--update-allowed] [--force]
NAME is one of BUILDS: CPU (x86-64, x86-64-v3, x86-64-v4, znver3, znver4, sapphirerapids,
amdfam10, sandybridge, core2, bdver2), i686, i686-znver3, i686-haswell and x86-64-lto (one codegen
unit, fat LTO), each also with +constant-time. With --aarch64 one of A64_BUILDS: aarch64-linux,
aarch64-apple and their -lto forms, each also with +constant-time. Default: BUILDS, or A64_BUILDS.
--moves counts the moves beyond the list per build and function. Each build starts from an empty
directory under --target-dir.
Exit 0 without a finding, 1 with one (a change of the pinned exceptions included), 2 if a build or
a tool fails, the rustc is not a stable release, a dependency's source differs from Cargo.lock, a
required function is missing, nothing was audited, a label of an audited crate cannot be read,
allowed.json cannot be read or written, or the host is not x86-64 Linux (whose GNU objdump the
script reads) and neither --aarch64 nor --force is given.
"""

import argparse
import collections
import concurrent.futures
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATE = HERE.parent.parent
WORKSPACE = CRATE.parent
X86_64 = "x86_64-unknown-linux-gnu"
I686_TARGET = "i686-unknown-linux-gnu"

# The builds: each target CPU of x86-64, and i686 at its default CPU (pentium4) and tuned for two
# newer ones (with their BMI and AVX2), each with the default features and with `constant-time`,
# in the release profile as cargo's default (16 codegen units, no LTO), and x86-64 at its default
# CPU in the configuration that many users choose for speed, one codegen unit and fat LTO
# (`x86-64-lto`), whose inlining across crates gives other code. `amdfam10` (K10, SSE4a without
# SSSE3) keeps to the list, and so does `sandybridge` (AVX without AVX2), whose float-domain logic
# on 256 bits (`VANDPS`, `VXORPS`, `VORPS`, `VSHUFPS`) the crate's barriers keep off its secrets
# (`gf16::opaque_avx1`). `core2` and `bdver2` take instructions that the list does not hold, which
# PROCESSOR_ALLOWED pins in their builds alone (below): `docs/side-channels.md` leaves the two out
# of its claim.
CPUS = ["x86-64", "x86-64-v3", "x86-64-v4", "znver3", "znver4", "sapphirerapids", "amdfam10",
        "sandybridge", "core2", "bdver2"]
I686 = ["i686", "i686-znver3", "i686-haswell"]
LTO = ["x86-64-lto"]
FEATURES = ["", "constant-time"]
BUILDS = [c + ("+" + f if f else "") for c in CPUS + I686 + LTO for f in FEATURES]

# The release profile as cargo's default, pinned on the command line so that no config file can
# change what is audited, for the profile and for each package that a file may name in an override
# (`[profile.release.package.NAME]`, which takes precedence over the profile's own settings).
PROFILE = {"opt-level": "3", "codegen-units": "16", "debug": "false", "strip": '"none"',
           "debug-assertions": "false", "overflow-checks": "false", "incremental": "false"}
PROFILE_ONLY = {"lto": "false", "panic": '"unwind"'}  # not allowed in an override


def profiles(lto, lines):
    """The settings of the profile and those of its overrides, for a build with or without LTO."""
    profile = dict(PROFILE, debug='"line-tables-only"' if lines else "false")
    only = dict(PROFILE_ONLY)
    if lto:
        profile["codegen-units"] = "1"
        only["lto"] = '"fat"'
    return profile, only


def profile_args(lto, lines):
    """The profile pinned on cargo's command line, for itself and for each package's override."""
    profile, only = profiles(lto, lines)
    args = []
    for k, v in list(profile.items()) + list(only.items()):
        args += ["--config", f"profile.release.{k}={v}"]
    for p in PACKAGES:
        for k, v in profile.items():
            args += ["--config", f"profile.release.package.{p}.{k}={v}"]
    return args
PACKAGES = ['"*"', "quadric-mayo", "quadric-mayo-doit-driver", "subtle", "side-channel-toolkit",
            "zeroize", "shake", "keccak", "sponge-cursor"]

# The functions that may hold secrets, by a part of their mangled name (v0): the crate's (with the
# generic functions of other crates instantiated in it), the driver's (into which the crate's code
# may inline), and those of the crates that handle secrets for it (shake, keccak and sponge-cursor
# hash on targets other than x86, where the crate's own Keccak does: kept, so that a build that
# brings them back is read).
AUDITED = ["12quadric_mayo", "24quadric_mayo_doit_driver", "6subtle", "20side_channel_toolkit",
           "7zeroize", "5shake", "6keccak", "13sponge_cursor"]

# Functions that hold only public data, by demangled name (a regular expression matched from its
# start), each with its reason. Everything else that AUDITED selects is audited.
PUBLIC = [
    (r"<&?quadric_mayo::(?:Expanded)?PublicKey(?: as [^>]*)?>::.*",
     "public keys: their encodings, expansion, verification"),
    (r"<quadric_mayo::Signature(?: as [^>]*)?>::.*", "signatures, public"),
    (r"quadric_mayo::(?:avx2|gfni|matrix|neon)::sps(?:_in|_fixed_in|_in_sha3)?(?:::<[^>]*>)?",
     "S P Sᵀ of verification, on a public key and signature"),
    (r"quadric_mayo::matrix::sum_bins::<[^>]*>|quadric_mayo::gf16::multiply_bins::<[^>]*>"
     r"|quadric_mayo::matrix::gather_row::<[^>]*>",
     "the bins of the portable S P Sᵀ of verification, gathered and summed, on public data"),
    (r"quadric_mayo::keep_heap",
     "glibc's thresholds raised once for each size (the parameter set's sizes)"),
    (r"<quadric_mayo::(?:KeyHeap|NextOp)>::(?:before|heap)"
     r"|quadric_mayo::(?:key_heap_release|key_heap_threshold|kept|sign_heap|verify_heap"
     r"|products|key_generated|generated|gfni::sign_heap|gfni::verify_heap)",
     "the sizes of an expanded key's buffers and of the heap of the operation after it, the hole "
     "below the buffers, whether a key generation ran (a flag) and glibc's thresholds raised from "
     "them (KeyHeap)"),
    (r"quadric_mayo::avx2::multabs_public(?:::<[^>]*>)?",
     "the tables of a public signature's elements"),
    (r"quadric_mayo::matrix::compute_rhs_public::<[^>]*>",
     "the right-hand side of verification"),
    (r"quadric_mayo::target_and_lambda(?:_into)?::<[^>]*>",
     "t and Λ, from the hash of the message and the salt"),
    (r"quadric_mayo::expand_p1_(?:p2(?:_packed|_vecs)?|packed_p2(?:_vecs)?)::<[^>]*>",
     "P1 and P2, from the public seed (not inlined into the functions on secrets)"),
    (r"quadric_mayo::public_key::<[^>]*>",
     "the encoding of the public key, from the public seed and P3 (not inlined into key "
     "generation)"),
    (r"<quadric_mayo::StreamRows<[^>]*>(?: as quadric_mayo::matrix::KeygenRows<[^>]*>)?>"
     r"::(?:p1_packed|p1_limbs|p2_rows)",
     "the rows of P1 and P2 from the public seed, a piece at a time, for key generation's "
     "products (not inlined into them)"),
    (r"quadric_mayo::matrix::w_pass_rows",
     "the rows of a pass of key generation's W: public sizes"),
    (r"<?quadric_mayo::prng::.*",
     "AES-128-CTR, whose keys and IVs are public (the public seed, Λ's seed)"),
    (r"<?aes::.*", "the aes crate: AES-128-CTR of public keys where AES-NI is off, and on i686"),
    (r"<\[u16; \d+\]>::try_map::<.*aes::backends::.*",
     "the aes crate's key schedule of the software backend (public keys), instantiated in core's "
     "`try_map`"),
    (r"quadric_mayo::(?:avx2|gfni|neon)::detect", "CPUID and the AArch64 features"),
    (r"quadric_mayo_doit_driver::main|core::ptr::drop_glue::<std::env::Args>",
     "the driver's program: it reads the tag from its arguments and prints the count that `run` "
     "returns (`run` is not inlined into it)"),
]

# Functions that a build must audit, each instance by its demangled name (a build without them did
# not build what the audit means to read): those of every build, of the x86-64 ones, of the
# x86-64 build for its baseline CPU (where the portable code and the dispatch stay in the binary),
# and of the i686 ones.
def instances(path, args):
    return [f"{path}::<{a}>" for a in args]


AVX2_SHAPES = ["4, 1, 7", "5, 2, 4", "7, 2, 5", "9, 3, 6"]
SETS = ["4, 32, 5, 5, 5, 13, 2, 1, 3, 7", "5, 40, 5, 6, 10, 8, 3, 2, 5, 4",
        "7, 54, 7, 7, 11, 10, 4, 2, 6, 5", "9, 71, 9, 10, 12, 12, 5, 3, 6, 6"]
LS = ["4", "5", "7", "9"]
PORTABLE = (instances("quadric_mayo::matrix::p1p1t_times_o", ["4, 13", "5, 8", "7, 10", "9, 12"])
            + instances("quadric_mayo::matrix::p3_upper", ["4, 13", "5, 8", "7, 10", "9, 12"])
            + instances("quadric_mayo::solve::sample_solution", ["5", "6", "7", "10"])
            + ["quadric_mayo::solve::back_substitution_columns",
               "quadric_mayo::solve::subtract_a_times_r"])
REQUIRED = {
    "all": (["quadric_mayo::keygen_inner", "<quadric_mayo::SecretKey>::expand_inner",
             "<quadric_mayo::SecretKey>::sign_inner",
             "<quadric_mayo::ExpandedSecretKey>::sign_inner"]
            + instances("quadric_mayo::sign_core", SETS)
            + instances("quadric_mayo::matrix::m_and_vpv",
                        ["4, 5, 13", "5, 10, 8", "7, 11, 10", "9, 12, 12"])
            + instances("quadric_mayo::matrix::compute_a", LS)
            + instances("quadric_mayo::matrix::compute_rhs", LS)
            + instances("quadric_mayo::matrix::o_columns", ["5", "7", "9"])),
    "x86_64": (instances("quadric_mayo::gfni::m_and_vpv_in",
                         ["4, 1, 5, 13, 3, 7", "5, 2, 10, 8, 5, 4", "7, 2, 11, 10, 6, 5",
                          "9, 3, 12, 12, 6, 6"])
               + instances("quadric_mayo::gfni::compute_a_in", LS)
               + instances("quadric_mayo::gfni::p1p1t_times_o_in",
                           ["4, 1, 7", "5, 2, 4", "7, 2, 5", "9, 3, 6"])
               + instances("quadric_mayo::gfni::p3_upper_in",
                           ["4, 1, 7", "5, 2, 4", "7, 2, 5", "9, 3, 6"])
               + instances("quadric_mayo::avx2::m_and_vpv_in",
                           ["4, 1, 3, 7", "5, 2, 5, 4", "7, 2, 6, 5", "9, 3, 6, 6"])
               + instances("quadric_mayo::avx2::add_shifted_in", LS)
               + ["quadric_mayo::gfni::signature_vectors_in", "quadric_mayo::avx2::echelon_form_in",
                  "quadric_mayo::avx2::back_substitution_in",
                  "quadric_mayo::avx2::subtract_a_times_r_in",
                  "quadric_mayo::keccak::x86::f1600_bmi"]),
    # the AVX2 products of key generation and expansion, which builds for CPUs with GFNI and
    # AVX-512 (znver4, sapphirerapids) leave out, the GFNI ones taking them there
    "avx2-products": (instances("quadric_mayo::avx2::p1p1t_times_o_in", AVX2_SHAPES)
                      + instances("quadric_mayo::avx2::p3_upper_in", AVX2_SHAPES)),
    "x86-64": PORTABLE + ["quadric_mayo::keccak::x86::f1600"],
    "i686": PORTABLE + ["quadric_mayo::keccak::x86::f1600_bmi"],
}

# DIV and BZHI, allowed only in these functions, on public operands, each site read in the
# disassembly (2026-12-13), and pinned per build by function and count in allowed.json: any change
# is a finding until the sites are read again and the file is written anew (--update-allowed).
# BEXTR as BZHI, in BZHI's functions: with TBM (`bdver2`) and without BMI2 LLVM masks the same
# public counts by TBM's BEXTR with an immediate, a start of 0 and a length (2026-12-16).
DIV_ALLOWED = [
    (r"quadric_mayo::sign_core::<[^>]*>", "the vinegar vectors as chunks of v elements (lengths)"),
    (r"quadric_mayo::matrix::o_columns::<[^>]*>",
     "the rows of O as chunks of o elements (lengths)"),
    (r"quadric_mayo::matrix::masks_transposed",
     "the length of V over k, and its masks as chunks of k (i686)"),
    (r"quadric_mayo::avx2::echelon_form_in|quadric_mayo::solve::echelon_form::<[^>]*>",
     "rows as chunks of a row's length"),
    (r"quadric_mayo::solve::sample_solution::<[^>]*>",
     "the same, of the echelon form inlined into it (i686): `ChunksExact::size_hint`"),
    (r"quadric_mayo::avx2::back_substitution_in"
     r"|quadric_mayo::solve::back_substitution(?:_columns|_rows)?",
     "chunks of rows, and 32 / (m - row), on row indices"),
    (r"quadric_mayo::avx2::subtract_a_times_r_in|quadric_mayo::solve::subtract_a_times_r",
     "the rows of A as chunks of k·o + 1 elements"),
]
BZHI_ALLOWED = [
    (r"quadric_mayo::sign_core::<[^>]*>", "the byte count of a buffer after its memset"),
    (r"quadric_mayo::avx2::p1_times_o::<[^>]*>",
     "the offsets of the rows of a piece of P1 in key generation (row indices)"),
    (r"quadric_mayo::avx2::p3_upper_in::<[^>]*>|quadric_mayo::avx2::echelon_form_in",
     "iteration counts of chunks and zips"),
    (r"<quadric_mayo::keccak::x86::Shake256Reader>::read", "the byte counts of a squeeze"),
    (r"<side_channel_toolkit::wipe::Secret<.*> as core::ops::drop::Drop>::drop"
     r"|core::ptr::drop_glue::<side_channel_toolkit::wipe::Secret<.*>>",
     "the element count of the vector being wiped"),
]

# Jumps and calls through a register or a jump table (and not through the GOT, which `objdump -R`
# resolves), allowed only in these functions, each site read with --lines (2026-12-13) and pinned
# in allowed.json as DIV is: their targets are fixed functions or depend on public values only.
INDIRECT_ALLOWED = [
    (r"quadric_mayo::keygen_inner"
     r"|<quadric_mayo::(?:Expanded)?SecretKey>::(?:expand_inner|sign_inner|from_bytes|to_bytes)",
     "the jump table of the match on the parameter set (`with_shape!`), and with LTO the memset of "
     "the toolkit's wipe (side-channel-toolkit 0.2.3) at the drops of buffers, its address held "
     "in a register"),
    (r"quadric_mayo::avx2::echelon_form_in",
     "the jump tables of the matches on the count of columns and on the pivot's register "
     "(avx2.rs: `ncols.div_ceil(32)`, `(pad + pivot_col) / 32`), memset and memcpy"),
    (r"quadric_mayo::gfni::compute_a_in::<[^>]*>", "the jump table of `match l / 16`, an index"),
    (r"quadric_mayo::(?:avx2::m_and_vpv_in|matrix::m_and_vpv|matrix::compute_a"
     r"|solve::echelon_form|sign_core)::<[^>]*>|quadric_mayo::gfni::signature_vectors_in"
     r"|quadric_mayo::(?:expand_p1_packed_p2|gf16::unpack_m_vecs_into)::<[^>]*>",
     "memset and memcpy (buffers filled and copied), their address held in a register (the last "
     "two for core2, whose copies of MAYO_5's m-vectors call memcpy)"),
    (r"<quadric_mayo::(?:Expanded)?SecretKey as core::cmp::PartialEq>::eq",
     "subtle's barrier `black_box::<u8>` (not inlined, reached through a GOT slot that "
     "R_X86_64_RELATIVE fills) of the comparison without an early exit, in every build from 0.2.7 "
     "on, its address held in a register"),
    (r"<quadric_mayo::ExpandedSecretKey as "
     r"(?:core::ops::drop::Drop>::drop|zeroize::Zeroize>::zeroize)"
     r"|core::ptr::drop_glue::<quadric_mayo::ExpandedSecretKey>",
     "the toolkit's wipe of the buffers (memset from side-channel-toolkit 0.2.3 on, its fill_raw "
     "before, and from 0.2.5 on inlined with the drop into the drop glue), its address held in a "
     "register"),
    (r"core::ptr::drop_glue::<quadric_mayo::SeedParts>"
     r"|<quadric_mayo::SeedParts as core::ops::drop::Drop>::drop",
     "with LTO, the toolkit's wipe of O and its bytes (memset, from 0.3.0 on), its address held "
     "in a register"),
    (r"quadric_mayo::p3_of_rows::<[^>]*>|quadric_mayo::avx2::back_substitution_in",
     "with LTO, the memset of the toolkit's wipe (side-channel-toolkit 0.2.3: memset, then an "
     "empty asm block that takes the bytes) at the drops of buffers, its address held in a "
     "register (2026-12-16)"),
    (r"<.* as core::fmt::Debug>::fmt",
     "with LTO, core::fmt inlined: the calls through the formatter's `dyn Write` and the jump on "
     "an error's variant, in Debug output that names the parameter set and public data only"),
    (r"quadric_mayo_doit_driver::run"
     r"|std::sys::backtrace::__rust_begin_short_backtrace::<.*>"
     r"|<\[u8; 16\] as core::fmt::Debug>::fmt"
     r"|<alloc::vec::into_iter::IntoIter<std::ffi::os_str::OsString>"
     r" as core::ops::drop::Drop>::drop",
     "the driver's comparisons and closure, formatting and the drop of the arguments"),
    (r"quadric_mayo::(?:avx2|gfni)::p3_upper_in::<[^>]*>"
     r"|quadric_mayo::matrix::(?:p3_upper|p2_pass)::<[^>]*>",
     "key generation's calls of the source of the rows of P1 and P2 (`matrix::KeygenRows`, of "
     "which each parameter set has one kind, `StreamRows` for MAYO_1 and MAYO_2 and "
     "`matrix::WholeRows` for MAYO_3 and MAYO_5) through its table of methods: fixed targets"),
]

# Two processors that `docs/side-channels.md` leaves out of its claim: the instructions below
# are not judged, only allowed in the builds for them, in any audited function, and pinned per
# build by function and count in allowed.json as DIV is, so that the audit still checks the rest
# of these builds and fails when these change (2026-12-16). For `bdver2` (AMD's processors with
# XOP, `bdver1` to `bdver4`) LLVM takes XOP's compares, shifts and select for the compares of the
# AVX2 eliminations and the products of the portable code, and SSE4a's INSERTQ to gather bytes:
# instructions of AMD alone, which Intel's list does not hold. For `core2` it copies values of 72
# bytes or more (keys' seeds and encodings, m-vectors of MAYO_5, rows) by `rep movsq`, which the
# list does not hold either (it holds REP MOVSB, REP MOVSD and REP MOVSW): a copy whose count and
# addresses are public here, but not one of the moves that `docs/side-channels.md` admits.
PROCESSOR_ALLOWED = [
    ("bdver2", {"vpcomeqb", "vpcomneqb", "vpcomltb", "vpcomgtb", "vpcomleb", "vpcomgeb",
                "vpcomequb", "vpcomnequb", "vpcomltub", "vpcomgtub", "vpshlb", "vpshlw", "vpshld",
                "vpshlq", "vpshab", "vpshaw", "vpshad", "vpshaq", "vpcmov", "vpperm"},
     "XOP's compares, shifts by vectors, select and permute"),
    ("bdver2", {"insertq", "extrq"}, "SSE4a's insert and extract of bits"),
    ("core2", {"rep_movsq"}, "the copy of a value of 72 bytes or more"),
]


def processor_allowed(build, mn):
    """Whether instruction `mn` (as canonical() names it) is pinned in this build alone."""
    cpu = build.partition("+")[0]
    return any(cpu == c and mn in mns for c, mns, _ in PROCESSOR_ALLOWED)


# The helpers of compiler-builtins for divisions wider than a register (64-bit ones on i686): they
# run DIV, and count as DIV in DIV_ALLOWED.
DIV_HELPERS = {"__udivdi3", "__umoddi3", "__divdi3", "__moddi3", "__udivmoddi4", "__divmoddi4",
               "__udivti3", "__umodti3", "__divti3", "__modti3", "__udivmodti4", "__divmodti4"}

# Not on Intel's list, allowed on secrets anyway, with the reasons.
CONTROL = {"jmp", "call", "ret", "ud2", "int3"}       # control flow, on public conditions
NOPS = {"nop", "nopw", "nopl", "endbr64", "endbr32"}    # no operation, no data
# Plain moves beyond Intel's list, a judgment: the VEX and EVEX forms of MOVUPS and MOVAPS, which
# are on it (as are VMOVDQU and VMOVDQA, the integer twins), unmasked only. They copy bits, as those
# do, in the encoding that LLVM's choice of domain picked. A masked form (`{k}`, `{z}`), which
# copies the lanes that a mask selects, is a finding unless its function is in MASKED_ALLOWED,
# pinned. The double-precision forms (MOVUPD, MOVAPD, VMOVUPD, VMOVAPD) are not allowed.
# SSE2's scalar move MOVSD (XED's MOVSD_XMM: the list's MOVSD is the string move, which objdump
# writes `movs`) is allowed in its memory forms only, a 64-bit load into an XMM register or a store
# from one, the legacy encoding of VMOVSD, which Intel lists, under the same judgment: LLVM's
# lowering of the 8-byte pieces of memory copies on i686 with SSE2, which no barrier or listed
# instruction can replace there (with AVX it takes VMOVSD). Those sites are pinned per build and
# function in allowed.json as DIV is. The register form `movsd xmm, xmm`, which merges the low half
# of one register into another, and CMPSD (XED's CMPSD_XMM) are findings. `--moves` counts them.
MOVES = {"vmovups", "vmovaps"}
MOVSD_MEMORY = re.compile(r"xmm\d+,\s*QWORD PTR \[[^\]]+\]|QWORD PTR \[[^\]]+\],\s*xmm\d+")
MOVSD_REASON = ("the memory forms of SSE2's MOVSD, a 64-bit load or store, the legacy encoding of "
                "VMOVSD, which Intel lists: LLVM's lowering of 8-byte pieces of memory copies on "
                "i686 with SSE2")
COUNTED_MOVES = ("vmovups", "vmovaps", "vmovups masked", "vmovaps masked", "vmovupd", "vmovapd",
                 "movupd", "movapd", "movsd_xmm memory", "movsd_xmm register", "cmpsd_xmm")
MASK = re.compile(r"\{k[1-7]\}")
# Masked VMOVUPS and VMOVAPS, allowed only in these functions, each site read with --lines and
# pinned in allowed.json as DIV is (empty: no build below has one in an audited function).
MASKED_ALLOWED = []
# The zeroing idioms: XOR of a register with itself, no data operand.
ZEROING = {"xorps", "vxorps", "xorpd", "vxorpd"}

# The prefixes dropped before the mnemonic is read (a REP noted for the string instructions, whose
# names in XED carry it). LOCK is not among them: XED names the locked forms apart (`ADD_LOCK`,
# `CMPXCHG_LOCK` and so on) and the list names none of them, so `lock add` is read as `add_lock`,
# a finding.
PREFIXES = {"data16", "cs", "ds", "es", "ss", "fs", "gs", "rep", "repz", "repnz", "repe",
            "repne", "notrack", "bnd", "addr32"}
# objdump's pseudo-prefixes, which name an encoding (`{vex} vpdpwssd` of AVX-VNNI) and are dropped
# before the mnemonic is read. Any other `{...}` token, a line of prefixes only, and a line of an
# audited function that is not an instruction are findings (`unparsed`), never skipped.
PSEUDO_PREFIXES = {"{vex}", "{vex2}", "{vex3}", "{evex}", "{rex}", "{rex2}", "{load}", "{store}",
                   "{disp8}", "{disp16}", "{disp32}", "{nooverride}"}
# A legacy SSE instruction (no VEX or EVEX encoding: a mnemonic without the `v` and an xmm
# operand) in a function that also has 256-bit or 512-bit code: on Intel processors it runs after
# that code without a VZEROUPPER between them, which LLVM puts only before calls and returns, and
# pays the SSE/AVX transition (a state change on Haswell and Broadwell, a merge with the upper
# halves from Skylake on). The same pattern cost time on AMD's Zen 3 too: the legacy-encoded SSE2
# sums inlined into the AVX2 functions made key generation take up to 1.39 times as long on an
# EPYC Milan (avx2.rs, `add_vex`), the mechanism there not identified. This rule finds it.
WIDE = re.compile(r"\b[yz]mm\d+\b")
XMM = re.compile(r"\bxmm\d+\b")
CONDITIONS = {"a": "nbe", "ae": "nb", "c": "b", "e": "z", "g": "nle", "ge": "nl", "na": "be",
              "nae": "b", "nc": "nb", "ne": "nz", "ng": "le", "nge": "l", "pe": "p", "po": "np"}
PSEUDO_CMP = re.compile(r"^vpcmp(eq|lt|le|false|neq|nlt|nle|true)(u?)([bwdq])$")
# objdump's string instructions without their size (`movs DWORD PTR es:[edi],…`), and the sizes
STRINGS = {"movs", "stos", "lods", "cmps", "scas", "ins", "outs"}
SIZES = {"BYTE": "b", "WORD": "w", "DWORD": "d", "QWORD": "q"}
# objdump writes EVEX VPCMPB, VPCMPW, VPCMPD and VPCMPQ with the predicate 0 (0F3A 3F and 1F) as
# `vpcmpeqb` to `vpcmpeqq`, the names of VPCMPEQB to VPCMPEQQ (0F 74, 75, 76 and 0F38 29), and the
# list names VPCMPEQD but not VPCMPD: for those mnemonics with a mask register as destination (the
# EVEX forms, with or without a write mask) the script reads the encoding in objdump's bytes and
# checks the instruction under the name of its encoding.
VPCMPEQ = {"vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq"}
LEGACY_PREFIX_BYTES = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}


def evex_compare(raw):
    """The name of an EVEX compare into a mask from its bytes: VPCMPEQ{B,W,D,Q} or, for objdump's
    `vpcmpeq*` of the predicate 0, VPCMP{B,W,D,Q}. None if the bytes are not one of these."""
    try:
        b = [int(x, 16) for x in raw.split()]
    except ValueError:
        return None
    i = 0
    while i < len(b) and b[i] in LEGACY_PREFIX_BYTES:
        i += 1
    if i + 4 >= len(b) or b[i] != 0x62:
        return None
    mmm, w, opcode = b[i + 1] & 0x7, b[i + 2] >> 7, b[i + 4]
    eq = {(1, 0x74): "vpcmpeqb", (1, 0x75): "vpcmpeqw", (1, 0x76): "vpcmpeqd",
          (2, 0x29): "vpcmpeqq"}
    if (mmm, opcode) in eq:
        return eq[(mmm, opcode)]
    if mmm == 3 and opcode in (0x1F, 0x3F):
        return {0x1F: ("vpcmpd", "vpcmpq"), 0x3F: ("vpcmpb", "vpcmpw")}[opcode][w]
    return None


class ToolError(Exception):
    pass


def run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True, **kw).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise ToolError(f"{' '.join(map(str, cmd))}: {e}") from e


def load_list():
    names = set()
    for line in (HERE / "intel-doit.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            names.add(line.upper())
    return names


def canonical(mn, doit, operands="", rep=False):
    """The name under which Intel lists mnemonic `mn` of objdump, or `mn` itself."""
    if mn in STRINGS:
        m = re.match(r"^(\w+) PTR", operands)
        name = mn + SIZES.get(m.group(1), "?") if m else mn
        return ("rep_" if rep else "") + name
    if mn in ("movsd", "cmpsd") and XMM.search(operands):
        # SSE2's scalar double move and compare, XED's MOVSD_XMM and CMPSD_XMM: the list's MOVSD
        # and CMPSD are the string instructions, which objdump writes `movs` and `cmps`
        return mn + "_xmm"
    if mn.upper() in doit:
        return mn
    m = re.match(r"^(cmov|set)(\w+)$", mn)
    if m and m.group(2) in CONDITIONS:
        return m.group(1) + CONDITIONS[m.group(2)]
    if mn == "movabs":
        return "mov"
    m = PSEUDO_CMP.match(mn)
    if m:
        return "vpcmp" + m.group(2) + m.group(3)
    return mn


# The variables of cargo kept from the caller's environment: where it keeps its files, the network,
# registries and sources (whose code Cargo.lock's checksums pin, checked below), and the terminal.
KEPT = ("CARGO_HOME", "CARGO_NET_", "CARGO_HTTP_", "CARGO_REGISTRIES_", "CARGO_REGISTRY_",
        "CARGO_SOURCE_", "CARGO_TERM_")
# Variables that would change the compiler, its channel or its flags behind the pinned command
# line: dropped from every build's environment. The toolchain that the caller chose (rustup's
# `RUSTUP_TOOLCHAIN`, a directory override, `RUSTC`) is resolved once and passed as the paths of
# its rustc and cargo instead.
DROPPED = ("RUSTC_BOOTSTRAP", "RUSTUP_TOOLCHAIN", "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS",
           "RUSTC", "RUSTDOC", "RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_WRAPPER",
           "RUSTC_WORKSPACE_WRAPPER")

Tools = collections.namedtuple("Tools", "rustc cargo version")
TOOLS = []


def toolchain():
    """The rustc and the cargo of the toolchain that the caller chose (the caller's `RUSTC`, or
    rustup's proxy on the PATH, which picks the toolchain in the caller's environment), as paths,
    and the rustc's version, which must be a stable release."""
    if TOOLS:
        return TOOLS[0]
    rustc = os.environ.get("RUSTC") or shutil.which("rustc")
    if not rustc:
        raise ToolError("no rustc on the PATH")
    env = {k: v for k, v in os.environ.items()
           if k not in ("RUSTC_BOOTSTRAP", "__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS")}
    sysroot = Path(run([rustc, "--print", "sysroot"], env=env).strip())
    real = sysroot / "bin" / "rustc"
    if not real.exists():
        real = Path(rustc)
    version = run([str(real), "-vV"], env=env)
    m = re.search(r"^release: (\S+)$", version, re.M)
    if not m or not re.fullmatch(r"\d+\.\d+\.\d+", m.group(1)):
        raise ToolError(f"{real} is not a stable release of rustc: {version.splitlines()[0]}")
    cargo = sysroot / "bin" / "cargo"
    if not cargo.exists():
        cargo = Path(shutil.which("cargo") or "cargo")
    TOOLS.append(Tools(str(real), str(cargo), version.splitlines()[0]))
    return TOOLS[0]


def environment(rustflags):
    """The caller's environment without the variables that change a build, and ours."""
    env = {k: v for k, v in os.environ.items()
           if not (k.startswith("CARGO_") and not k.startswith(KEPT)) and k not in DROPPED}
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    # the toolchain's own rustc, over any config file's `build.rustc`, and no wrapper, whatever a
    # config file says (`build.rustc-wrapper` included)
    env["RUSTC"] = toolchain().rustc
    env["RUSTC_WRAPPER"] = ""
    env["RUSTC_WORKSPACE_WRAPPER"] = ""
    return env


def target_and_cpu(name):
    """The target, the CPU (None for the target's own) and the feature of a build's name."""
    base, _, feature = name.partition("+")
    if base.startswith("i686"):
        return I686_TARGET, base.partition("-")[2] or None, feature
    if base.endswith("-lto"):
        return X86_64, None, feature
    return X86_64, base, feature


def build(name, target_dir, log, lines=False):
    target, cpu, feature = target_and_cpu(name)
    flags = ["-Csymbol-mangling-version=v0"] + ([f"-Ctarget-cpu={cpu}"] if cpu else [])
    src = HERE / "driver"
    out = target_dir / (name + ("-lines" if lines else ""))
    if out.exists():
        # from an empty directory, as the AArch64 builds: no artifact of an earlier run is reused
        shutil.rmtree(out)
    env = environment(flags)
    env["CARGO_TARGET_DIR"] = str(out)
    cmd = [toolchain().cargo, "build", "--release", "--quiet", "--locked", "--manifest-path",
           str(src / "Cargo.toml"), "--target", target]
    cmd += profile_args(name.partition("+")[0].endswith("-lto"), lines)
    if feature:
        cmd += ["--features", feature]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    log.write_text(" ".join(cmd) + "\n" + r.stdout + r.stderr)
    if r.returncode != 0:
        return None, target
    return out / target / "release" / "quadric-mayo-doit-driver", target


def lock_entries(path):
    """The packages of a Cargo.lock by name and version: their source and checksum."""
    lock = tomllib.loads(path.read_text())
    return {(p["name"], p["version"]): (p.get("source"), p.get("checksum"))
            for p in lock.get("package", [])}


def prepare(target_dir):
    """The driver must be a member of the workspace whose root is the repository's (`members` of
    its Cargo.toml, not a default member): in a workspace of its own, its builds would hash the
    absolute path of quadric-mayo into the crate's metadata, and the records of `allowed.json`
    would depend on the directory of the checkout, as quadric-qruov's did (its 39c1027). Every
    package of the workspace's graph must come from the source that `Cargo.lock` names, or be a
    member of the workspace, so that a `[patch]` or another version from a config file stops the
    audit (`cargo metadata --locked`), the builds then running with `--locked`."""
    env = environment([])
    env["CARGO_TARGET_DIR"] = str(target_dir / "metadata")
    meta = json.loads(run([toolchain().cargo, "metadata", "--format-version", "1", "--locked",
                           "--manifest-path", str(HERE / "driver" / "Cargo.toml")], env=env))
    driver = (HERE / "driver" / "Cargo.toml").resolve()
    ids = [p["id"] for p in meta["packages"] if Path(p["manifest_path"]).resolve() == driver]
    if (Path(meta["workspace_root"]).resolve() != WORKSPACE.resolve() or len(ids) != 1
            or ids[0] not in meta["workspace_members"]):
        raise ToolError(f"the driver is not a member of the workspace at {WORKSPACE} (its root: "
                        f"{meta['workspace_root']})")
    members = set(meta["workspace_members"])
    lock = lock_entries(WORKSPACE / "Cargo.lock")
    for p in meta["packages"]:
        key = (p["name"], p["version"])
        if p["source"] is None:
            if p["id"] not in members:
                raise ToolError(f"a path dependency outside the workspace: {p['manifest_path']}")
        elif key not in lock or lock[key][0] != p["source"]:
            raise ToolError(f"{key} from {p['source']}, not from the lock's source")


def demangled_names(binary):
    """Each defined symbol's demangled name, by mangled name (nm lists both in the symbol table's
    order)."""
    plain = run(["nm", "--no-sort", "--defined-only", str(binary)]).splitlines()
    nice = run(["nm", "--no-sort", "-C", "--defined-only", str(binary)]).splitlines()
    if len(plain) != len(nice):
        raise ToolError("nm listed the symbols differently with and without -C")
    names = {}
    for a, b in zip(plain, nice):
        pa, pb = a.split(" ", 2), b.split(" ", 2)
        if len(pa) == 3 and len(pb) == 3:
            names[pa[2]] = plain_consts(re.sub(r"\[[0-9a-f]+\]", "", pb[2]))
    return names


def matches(patterns, name):
    """Whether one of the patterns matches the whole name (each alternative from start to end)."""
    return any(re.fullmatch(p, name) for p, _ in patterns)


def got_slots(binary):
    """The symbol of each slot of the GOT, by address (`objdump -R`): a call through one has a
    fixed target, the external function that the dynamic linker writes there."""
    slots = {}
    for line in run(["objdump", "-R", str(binary)]).splitlines():
        m = re.match(r"^([0-9a-f]+)\s+R_\w+\s+(\S+)$", line.strip())
        if m:
            slots[int(m.group(1), 16)] = m.group(2)
    return slots


def audit(binary, doit, build, lines=False):
    names = demangled_names(binary)
    slots = got_slots(binary)
    # the bytes of each instruction on its line (`--insn-width`, x86 instructions take at most 15),
    # for the encodings that objdump's names do not tell apart (VPCMPEQ*, above)
    cmd = ["objdump", "-d", "--insn-width=16", "-M", "intel"] + (["-l"] if lines else [])
    out = run(cmd + [str(binary)])
    findings = collections.defaultdict(lambda: collections.defaultdict(list))
    audited, public = [], []
    allowed = collections.defaultdict(list)
    moves = collections.defaultdict(lambda: collections.defaultdict(int))
    wide, legacy = set(), collections.defaultdict(list)
    cur = None
    where = ""
    for line in out.splitlines():
        if lines and re.match(r"^\S+\.\w+:\d+(?: \(discriminator \d+\))?$", line):
            # objdump -l's source lines, absolute or relative to the compilation's directory
            where = re.sub(r"^.*/(src|mayo|toolkit|registry)/", "", line.split()[0])
            continue
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:
            mangled = m.group(1)
            name = names.get(mangled, mangled)
            cur = None
            if any(a in mangled for a in AUDITED):
                if matches(PUBLIC, name):
                    public.append(name)
                else:
                    cur = name
                    audited.append(name)
            continue
        if cur is None:
            continue
        if "\t" not in line:
            # blank lines, section headers, and with --lines the `name():` lines of objdump -l
            if (line.strip() and not line.startswith("Disassembly of section")
                    and not (lines and re.match(r"^\S.*\(\):$", line))):
                findings[cur]["unparsed"].append(line.strip())
            continue
        parts = line.split("\t")
        raw, text = (parts[1], "\t".join(parts[2:]).strip()) if len(parts) > 2 else ("", "")
        tokens = text.split()
        rep = locked = False
        while tokens and (tokens[0] in PREFIXES or tokens[0] in PSEUDO_PREFIXES
                          or tokens[0] == "lock"):
            rep = rep or tokens[0].startswith("rep")
            locked = locked or tokens[0] == "lock"
            tokens = tokens[1:]
        site = (text or line.strip()) + (f"  [{where}]" if lines else "")
        if not tokens or tokens[0].startswith("{"):
            findings[cur]["unparsed"].append(site)
            continue
        mn, operands = tokens[0], " ".join(tokens[1:])
        if locked:
            findings[cur][f"{mn}_lock"].append(site)  # XED's locked form, which the list lacks
            continue
        if mn in VPCMPEQ and re.match(r"k[0-7](?:\{k[1-7]\})?,", operands):
            # checked under the name of its encoding (VPCMPD is a finding), the site as printed
            mn = evex_compare(raw) or f"{mn} of an encoding not read"
        masked = mn in MOVES and bool(MASK.search(operands))
        counted = canonical(mn, doit, operands) if mn in ("movsd", "cmpsd") else mn
        counted += " masked" if masked else ""
        if counted == "movsd_xmm":
            counted += " memory" if MOVSD_MEMORY.fullmatch(operands) else " register"
        if counted in COUNTED_MOVES:
            moves[counted][cur] += 1
        if WIDE.search(operands):
            wide.add(cur)
        pinned_here = processor_allowed(build, canonical(mn, doit, operands, rep))
        if not mn.startswith("v") and XMM.search(operands) and not pinned_here:
            # (an instruction of PROCESSOR_ALLOWED without a VEX form, INSERTQ, pinned as itself)
            legacy[cur].append(site)
        if mn == "(bad)":
            findings[cur]["(bad)"].append(site)
            continue
        if mn in ("jmp", "call") and not re.fullmatch(r"[0-9a-f]+ <[^>]+>", operands):
            slot = re.search(r"\[rip\+0x[0-9a-f]+\]\s+# ([0-9a-f]+) <", operands)
            if not (slot and int(slot.group(1), 16) in slots):
                # through a register or a table: allowed only at the pinned sites
                if matches(INDIRECT_ALLOWED, cur):
                    allowed[f"{cur}|indirect {mn}"].append(site)
                else:
                    findings[cur][f"indirect {mn}"].append(site)
                continue
        # a call of a division helper, or a tail call (`jmp`) of one
        callee = re.search(r"<([^>+@]+)(@plt)?>$", operands) if mn in ("call", "jmp") else None
        if callee and callee.group(1) in DIV_HELPERS:
            if matches(DIV_ALLOWED, cur):
                allowed[f"{cur}|{callee.group(1)}"].append(site)
            else:
                findings[cur][callee.group(1)].append(site)
            continue
        if mn in MOVES:
            if masked:
                if matches(MASKED_ALLOWED, cur):
                    allowed[f"{cur}|{mn} masked"].append(site)
                else:
                    findings[cur][f"{mn} masked"].append(site)
            continue
        if counted == "movsd_xmm memory":
            allowed[f"{cur}|movsd memory"].append(site)  # MOVSD_REASON, pinned
            continue
        if counted == "movsd_xmm register":
            findings[cur]["movsd register"].append(site)
            continue
        if mn.startswith("j") or mn in CONTROL or mn in NOPS:
            continue
        if mn == "xchg" and operands == "ax,ax":
            continue
        if mn in ZEROING and len(set(operands.split(","))) == 1:
            continue
        if canonical(mn, doit, operands, rep).upper() in doit:
            continue
        if (mn, True) in (("div", matches(DIV_ALLOWED, cur)), ("bzhi", matches(BZHI_ALLOWED, cur)),
                          ("bextr", matches(BZHI_ALLOWED, cur))):
            allowed[f"{cur}|{mn}"].append(site)
            continue
        if pinned_here:
            allowed[f"{cur}|{canonical(mn, doit, operands, rep)}"].append(site)
            continue
        findings[cur][mn].append(site)
    for func in wide & set(legacy):
        findings[func]["legacy SSE beside 256-bit code"] += legacy[func]
    return findings, audited, public, allowed, moves


# With one codegen unit and fat LTO these are inlined into their callers (sign_core, keygen_inner
# and the expansion), whose code the audit reads with them.
LTO_INLINED = (instances("quadric_mayo::matrix::m_and_vpv",
                         ["4, 5, 13", "5, 10, 8", "7, 11, 10", "9, 12, 12"])
               + instances("quadric_mayo::matrix::compute_a", LS)
               + instances("quadric_mayo::matrix::compute_rhs", LS)
               + instances("quadric_mayo::matrix::o_columns", ["5", "7", "9"])
               + instances("quadric_mayo::matrix::p1p1t_times_o",
                           ["4, 13", "5, 8", "7, 10", "9, 12"])
               + instances("quadric_mayo::matrix::p3_upper", ["4, 13", "5, 8", "7, 10", "9, 12"])
               + instances("quadric_mayo::solve::sample_solution", ["5", "6", "7", "10"]))


def required(name):
    """The functions that build `name` must audit, by name."""
    target, cpu, _ = target_and_cpu(name)
    if target == I686_TARGET:
        return REQUIRED["all"] + REQUIRED["i686"]
    if name.partition("+")[0].endswith("-lto"):
        need = REQUIRED["all"] + REQUIRED["x86_64"] + REQUIRED["avx2-products"] + REQUIRED["x86-64"]
        return [f for f in need if f not in LTO_INLINED]
    if cpu == "bdver2":
        # its `f1600` (BMI1 without BMI2) inlined into the sponge, the rounds in `f1600_plain`
        portable = PORTABLE + ["quadric_mayo::keccak::x86::f1600_plain"]
    else:
        plain = ("x86-64", "amdfam10", "sandybridge", "core2")
        portable = REQUIRED["x86-64"] if cpu in plain else []
    return (REQUIRED["all"] + REQUIRED["x86_64"]
            + (REQUIRED["avx2-products"] if cpu not in ("znver4", "sapphirerapids") else [])
            + portable)


# --- AArch64 (`--aarch64`): the same program compiled to assembly for two AArch64 targets, compile
# only (the library of the driver, so no linker for the target is needed), and every instruction
# of the functions that may hold secrets checked against the A64 instructions that the Arm ARM
# calls data-independent-time instructions (arm-dit.txt), with the exceptions below.
A64_TARGETS = {"aarch64-linux": "aarch64-unknown-linux-gnu",
               "aarch64-apple": "aarch64-apple-darwin"}
A64_BUILDS = [t + lto + ("+" + f if f else "")
              for t in A64_TARGETS for lto in ("", "-lto") for f in FEATURES]
# Control flow on public conditions, as on x86 (a branch through a register is pinned below).
A64_CONTROL = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz", "ret", "brk", "udf"}
# No data operand: immediates into registers, addresses of the code and data, hints and barriers.
A64_NO_DATA = {"movz", "movn", "movi", "mvni", "adr", "adrp", "nop", "hint", "bti", "paciasp",
               "autiasp", "pacibsp", "autibsp", "prfm", "dmb", "dsb", "isb", "sb", "csdb"}
# MRS and MSR of PSTATE.DIT only (side-channel-toolkit's guard reads it, writes it back and sets
# it): any other system register is a finding.
A64_DIT = {"mrs": re.compile(r"(?:[xw]\d+|xzr),\s*(?:dit|s3_3_c4_c2_5)", re.I),
           "msr": re.compile(r"(?:dit|s3_3_c4_c2_5),\s*(?:[xw]\d+|xzr|#[01])", re.I)}
# Operands of SVE and SME (z, p and za registers), whose instructions share base mnemonics with
# A64's: findings, none of these builds being for SVE.
A64_SVE = re.compile(r"\b(?:z\d+|p\d+|za\w*|zt0)\b", re.I)
# Moves between general and SIMD&FP registers (FMOV (general), apart from FMOV (register), which
# no function may have), divisions and branches through a register, each kind allowed only in the
# functions named for it, each site read with --lines and pinned in allowed.json. With LTO some
# of these functions are inlined into others (sign_core), named here too. No generic function of
# another crate is named for FMOV: a pin there could not tell a new caller with a secret.
A64_ALLOWED = [
    ({"fmov-general"},
     r"quadric_mayo::neon::(?:chunk_pass|flush_chunk|p3_upper_in|p3_upper_in_sha3|m_and_vpv_in"
     r"|m_and_vpv_in_sha3|p1p1t_times_o_in|p1p1t_times_o_in_sha3|v_times_w)::<.*>"
     r"|quadric_mayo::neon::back_substitution_in",
     "FMOV of a pass index or a loop count (a general register) into a vector register, to "
     "compare with constants (neon.rs, the iterators' ranges)"),
    ({"udiv"},
     r"quadric_mayo::neon::(?:echelon_form_in|subtract_a_times_r_in)::<[^>]*>"
     r"|quadric_mayo::neon::back_substitution_in|quadric_mayo::matrix::o_columns::<[^>]*>"
     r"|quadric_mayo::matrix::masks_transposed|quadric_mayo::sign_core::<[^>]*>"
     r"|<core::iter::adapters::zip::Zip<.*>::[a-z_]+"
     r"|<core::slice::iter::ChunksExact(?:Mut)?<.*>"
     r" as core::iter::adapters::zip::TrustedRandomAccessNoCoerce>::size",
     "UDIV of lengths (chunks of rows, a slice over its chunks) and of 32 / (m - row)"),
    ({"fmov-general"},
     r"quadric_mayo::sign_core::<[^>]*>|quadric_mayo::solve::sample_solution::<[^>]*>",
     "FMOV of the rank test's OR of the pivots' flags, public (a retry shows it)"),
    ({"fmov-general"},
     r"quadric_mayo::matrix::compute_rhs::<[^>]*>|quadric_mayo::sign_core::<[^>]*>",
     "FMOV of the parameter set's k into a vector register, for the schedule of the whip"),
    ({"br", "blr"}, r"<.* as core::fmt::Debug>::fmt",
     "with LTO, core::fmt inlined: the calls through the formatter's `dyn Write` and the jump on "
     "an error's variant, in Debug output that names the parameter set and public data only"),
    ({"blr"},
     r"quadric_mayo::neon::p3_upper_in(?:_sha3)?::<[^>]*>"
     r"|quadric_mayo::matrix::(?:p3_upper|p2_pass)::<[^>]*>",
     "key generation's calls of the source of the rows of P1 and P2 (`matrix::KeygenRows`, of "
     "which each parameter set has one kind, `StreamRows` for MAYO_1 and MAYO_2 and "
     "`matrix::WholeRows` for MAYO_3 and MAYO_5) through its table of methods: fixed targets"),
]


def a64_allowed(kind, name):
    """Whether an instruction of this kind is allowed in this function (pinned then)."""
    return any(kind in kinds and re.fullmatch(p, name) for kinds, p, _ in A64_ALLOWED)


NEON_SHAPES = ["4, 2, 7", "5, 3, 4", "7, 4, 5", "9, 5, 6"]
NEON_SIGN = ["4, 2, 3, 7", "5, 3, 5, 4", "7, 4, 6, 5", "9, 5, 6, 6"]
A64_REQUIRED_ALL = (["quadric_mayo::keygen_inner", "<quadric_mayo::SecretKey>::expand_inner",
                 "<quadric_mayo::SecretKey>::sign_inner",
                 "<quadric_mayo::ExpandedSecretKey>::sign_inner"]
                + instances("quadric_mayo::sign_core", SETS)
                + instances("quadric_mayo::matrix::compute_a", LS)
                + instances("quadric_mayo::matrix::compute_rhs", LS)
                + instances("quadric_mayo::neon::echelon_form_in", ["5", "6", "7", "10"])
                + instances("quadric_mayo::neon::m_and_vpv_in_sha3", NEON_SIGN)
                + ["quadric_mayo::neon::back_substitution_in",
                   "keccak::backends::aarch64_sha3::p1600_armv8_sha3"])
# The products of key generation and expansion with EOR3 (MAYO_2's shape is not a function of its
# own on Linux, where the build also holds the products with two EOR, which the processor picks
# at run time: the targets of Apple have EOR3 always).
A64_REQUIRED = {
    "aarch64-linux": (instances("quadric_mayo::neon::m_and_vpv_in", NEON_SIGN)
                      + instances("quadric_mayo::neon::p1p1t_times_o_in", NEON_SHAPES)
                      + instances("quadric_mayo::neon::p3_upper_in", NEON_SHAPES)
                      + instances("quadric_mayo::neon::p1p1t_times_o_in_sha3",
                                  ["4, 2, 7", "7, 4, 5", "9, 5, 6"])
                      + instances("quadric_mayo::neon::p3_upper_in_sha3",
                                  ["4, 2, 7", "7, 4, 5", "9, 5, 6"])),
    "aarch64-apple": (instances("quadric_mayo::neon::p1p1t_times_o_in_sha3", NEON_SHAPES)
                      + instances("quadric_mayo::neon::p3_upper_in_sha3", NEON_SHAPES)),
}


def a64_required(name):
    """The functions that the AArch64 build `name` must audit, by name."""
    base = name.partition("+")[0]
    need = A64_REQUIRED_ALL + A64_REQUIRED[base.removesuffix("-lto")]
    if base.endswith("-lto"):
        return [f for f in need if f not in LTO_INLINED]
    return need


def a64_covered():
    names = set()
    for line in (HERE / "arm-dit.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            names.add(line.split("\t")[0].strip().lower())
    return names


def build_a64(name, target_dir, log, lines=False):
    """The assembly of a build, a list of files, or None if the build fails. Without LTO each crate
    of the driver is compiled to assembly, one file for each of its codegen units, and every file
    of the crates is read; with LTO the driver is compiled as a static library, whose one module
    after LTO holds the code of every crate, and only that file is read. The build starts from an
    empty directory, and the files must come from one compilation of each crate, all of its units
    present, so that no file of an earlier build is read."""
    base, _, feature = name.partition("+")
    lto = base.endswith("-lto")
    target = A64_TARGETS[base.removesuffix("-lto")]
    src = HERE / "driver"
    out = target_dir / (name + ("-lines" if lines else ""))
    if out.exists():
        shutil.rmtree(out)
    flags = ["-Csymbol-mangling-version=v0"] + ([] if lto else ["--emit=asm,link"])
    env = environment(flags)
    env["CARGO_TARGET_DIR"] = str(out)
    verb = ["rustc", "--crate-type", "staticlib"] if lto else ["build"]
    cmd = ([toolchain().cargo] + verb + ["--release", "--quiet", "--locked", "--lib",
                                         "--manifest-path", str(src / "Cargo.toml"),
                                         "--target", target]
           + profile_args(lto, lines) + (["--features", feature] if feature else [])
           + (["--", "--emit=asm,link"] if lto else []))
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    log.write_text(" ".join(cmd) + "\n" + r.stdout + r.stderr)
    if r.returncode != 0:
        return None
    files = sorted((out / target / "release").rglob("*.s"))
    units = collections.defaultdict(lambda: collections.defaultdict(list))
    for f in files:
        unit = r"(?:\.[a-z0-9_]+\.[0-9a-f]+-cgu\.(\d+)\.rcgu)?"
        m = re.fullmatch(r"([a-z0-9_]+)-([0-9a-f]+)" + unit + r"\.s", f.name)
        if not m:
            raise ToolError(f"an assembly file of another name: {f}")
        units[m.group(1)][m.group(2)].append(int(m.group(3) or 0))
    for crate, compilations in units.items():
        if len(compilations) != 1:
            raise ToolError(f"{name}: {crate} from {len(compilations)} compilations")
        (numbers,) = compilations.values()
        if sorted(numbers) != list(range(len(numbers))) or len(numbers) > (1 if lto else 16):
            raise ToolError(f"{name}: the codegen units of {crate}: {sorted(numbers)}")
    if lto:
        files = [f for f in files if f.name.startswith("quadric_mayo_doit_driver-")]
        if len(files) != 1:
            raise ToolError(f"{name}: {len(files)} files of the driver after LTO")
    return files


def demangle(names):
    """Each v0 name demangled by binutils' c++filt (Mach-O's names carry one more underscore)."""
    plain = [n[1:] if n.startswith("__R") else n for n in names]
    r = subprocess.run(["c++filt"], input="\n".join(plain) + "\n", capture_output=True, text=True)
    if r.returncode != 0:
        raise ToolError(f"c++filt: {r.stderr.strip()}")
    out = r.stdout.splitlines()
    if len(out) != len(names):
        raise ToolError("c++filt returned another count of names")
    return {n: plain_consts(re.sub(r"\[[0-9a-f]+\]", "", d)) for n, d in zip(names, out)}


def plain_consts(name):
    """`f::<4: usize>` as `f::<4>`: newer demanglers name the type of a const argument."""
    types = r"(?:usize|u8|u16|u32|u64|i8|i16|i32|i64|bool)"
    return re.sub(r"\b(\d+|true|false): " + types + r"\b", r"\1", name)


# A v0 symbol's label, with any suffix that LLVM appends (`.llvm.N`, `.cold.N`, `.specialized.N`),
# quoted or not, Mach-O's names with one more underscore. And any label at the start of a line.
A64_LABEL = re.compile(r'^"?(_?_R[\w$]+)((?:\.[\w$]+)*)"?:')
ANY_LABEL = re.compile(r'^"?([^\s":]+)"?:')
# The crates whose files a build without LTO compiles: those of AUDITED, by name.
AUDITED_CRATES = {re.sub(r"^\d+", "", a) for a in AUDITED}
# Functions with C names that an audited crate defines, with the reason they hold no secret.
A64_C_NAMES = {"quadric_mayo_doit_run": "the driver's entry point for C callers, which calls `run`"}


def audit_a64(files, covered, lines=False, lto=False):
    bodies, order = collections.defaultdict(list), []
    for path in files:
        apple = "apple" in str(path)
        crate = re.sub(r"-[0-9a-f]+(?:\..*)?\.s$", "", path.name)
        cur, label, unknown, fileno, where = None, None, None, {}, ""
        for raw in path.read_text(errors="replace").splitlines():
            m = A64_LABEL.match(raw)
            if m:
                # a function if `.cfi_startproc` follows (every function of these builds has its
                # unwind information), else a static's data
                label = m.group(1) if any(a in m.group(1) for a in AUDITED) else None
                cur, unknown = None, None
                continue
            m = ANY_LABEL.match(raw)
            # a local label: `.L` on ELF, and on Mach-O any name without the leading underscore
            local = m and (m.group(1).startswith(".L")
                           or (apple and not m.group(1).startswith("_")))
            if m and not local:
                # a symbol that is not a v0 name: a function of C's names, or a name that this
                # script cannot read, which must not hide a function of an audited crate
                label, cur, unknown = None, None, m.group(1).removeprefix("_" if apple else "")
                continue
            if raw.strip() == ".cfi_startproc":
                named = any(a in (unknown or "") for a in AUDITED)
                if unknown is not None and unknown not in A64_C_NAMES and (
                        named or (crate in AUDITED_CRATES and not lto)):
                    raise ToolError(f"{path.name}: a function whose label the script cannot read: "
                                    f"{unknown}")
                cur, label, unknown = label, None, None
                if cur and cur not in bodies:
                    order.append(cur)
                continue
            if raw.strip() == ".cfi_endproc":
                cur = None  # the end of a function: what follows until the next label is data
                continue
            m = re.match(r'^\s*\.file\s+(\d+)\s+"([^"]*)"(?:\s+"([^"]*)")?', raw)
            if m:
                fileno[m.group(1)] = (m.group(3) or m.group(2)).split("/")[-1]
                continue
            m = re.match(r"^\s*\.loc\s+(\d+)\s+(\d+)", raw)
            if m:
                where = f"{fileno.get(m.group(1), m.group(1))}:{m.group(2)}"
                continue
            t = raw.split("//")[0].split(";")[0].strip()
            raw_bytes = r"^\.(?:inst|byte|hword|short|word|long|xword|quad)\b"
            if cur is not None and re.match(raw_bytes, t):
                # bytes in a function's code, an instruction among them or not: never skipped
                bodies[cur].append(("(raw) " + t, where))
                continue
            if (cur is None or not t or t.startswith(".") or t.endswith(":")
                    or not raw[:1].isspace()):
                continue
            bodies[cur].append((t, where))
    names = demangle(order)
    findings = collections.defaultdict(lambda: collections.defaultdict(list))
    audited, public = [], []
    allowed = collections.defaultdict(list)
    for mangled in order:
        name = names[mangled]
        if matches(PUBLIC, name):
            public.append(name)
            continue
        audited.append(name)
        for t, where in bodies[mangled]:
            if t.startswith("(raw) "):
                findings[name]["unparsed"].append(t + (f"  [{where}]" if lines else ""))
                continue
            mn, _, operands = t.partition("\t") if "\t" in t else t.partition(" ")
            mn, operands = mn.strip().lower(), operands.strip()
            if not mn.startswith("b."):
                mn = re.sub(r"\.(?:\d+)?[bhsdq]$", "", mn)  # Apple's `eor.16b`: the arrangement
            site = t + (f"  [{where}]" if lines else "")
            if A64_SVE.search(operands):
                findings[name]["sve or sme operand"].append(site)
                continue
            if mn.startswith("b.") or mn in A64_CONTROL or mn in A64_NO_DATA:
                continue
            if mn in A64_DIT:
                if not A64_DIT[mn].fullmatch(operands):
                    findings[name][f"{mn} of another register"].append(site)
                continue
            if mn in ("ldr", "ldrsw") and "[" not in operands:
                continue  # a literal: a constant of the program
            if mn == "fmov":
                if "#" in operands:
                    continue  # an immediate: no data operand
                # FMOV (general) moves between a general and a SIMD&FP register, FMOV (register)
                # between two SIMD&FP registers: kept apart, each allowed only where named
                general = re.search(r"\b(?:[xw](?:\d+|zr))\b", operands)
                kind = "fmov-general" if general else "fmov-register"
            elif mn in ("udiv", "sdiv", "br", "blr") or mn not in covered:
                kind = mn
            else:
                continue
            if kind in ("fmov-general", "udiv", "sdiv", "br", "blr") and a64_allowed(kind, name):
                allowed[f"{name}|{kind}"].append(site)
            else:
                findings[name][kind].append(site)
    return findings, audited, public, allowed, {}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--builds", nargs="*", help="names of BUILDS (default: all)")
    ap.add_argument("--target-dir", default=str(WORKSPACE / "target" / "doit"))
    ap.add_argument("--jobs", type=int, default=1, help="builds at a time")
    ap.add_argument("--list", action="store_true", help="print the audited and public functions")
    ap.add_argument("--lines", action="store_true",
                    help="build with line tables and print the source line of every finding")
    ap.add_argument("--update-allowed", action="store_true",
                    help="write the DIV and BZHI sites seen into allowed.json (after reading them)")
    ap.add_argument("--moves", action="store_true",
                    help="count the moves beyond the list (allowed or not) per build and function")
    ap.add_argument("--aarch64", action="store_true",
                    help="audit the AArch64 builds (A64_BUILDS) against arm-dit.txt instead")
    ap.add_argument("--force", action="store_true",
                    help="run on a host other than x86-64 Linux (whose GNU objdump it reads)")
    args = ap.parse_args()
    x86_host = platform.machine() in ("x86_64", "AMD64")
    if not args.force and (platform.system() != "Linux" or not (x86_host or args.aarch64)):
        print(f"the audit runs on Linux (x86-64 for the x86 builds, whose GNU objdump output it "
              f"reads, any for --aarch64, which needs GNU c++filt), not on {platform.system()} "
              f"{platform.machine()} (--force to run anyway)")
        sys.exit(2)
    known = A64_BUILDS if args.aarch64 else BUILDS
    builds = args.builds or (A64_BUILDS if args.aarch64 else BUILDS)
    unknown = [b for b in builds if b not in known]
    if unknown:
        print(f"unknown builds: {unknown}, known: {known}")
        sys.exit(2)
    target_dir = Path(args.target_dir).resolve()
    allowed_path = HERE / "allowed.json"
    status = 0
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        expected = json.loads(allowed_path.read_text()) if allowed_path.exists() else {}
        tools = toolchain()
        print(f"{tools.version} ({tools.rustc}, {tools.cargo})")
        prepare(target_dir)
        doit = a64_covered() if args.aarch64 else load_list()
        make = build_a64 if args.aarch64 else build
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            bins = dict(zip(builds, pool.map(
                lambda b: make(b, target_dir, target_dir / f"{b}.build.log", args.lines),
                builds)))
        for name in builds:
            result = bins[name]
            binary = result if args.aarch64 else result[0]
            if not binary:
                print(f"{name}: the build failed ({target_dir / (name + '.build.log')})")
                status = 2
                continue
            if args.aarch64:
                lto = name.partition("+")[0].endswith("-lto")
                findings, audited, public, sites, moves = audit_a64(binary, doit, args.lines, lto)
            else:
                findings, audited, public, sites, moves = audit(binary, doit, name, args.lines)
            allowed = {k: len(v) for k, v in sites.items()}
            count = sum(len(v) for f in findings.values() for v in f.values())
            print(f"{name}: {len(audited)} functions audited, {len(public)} public, "
                  f"{count} findings in {len(findings)} functions "
                  f"(allowed: {sum(allowed.values())} at pinned sites: DIV, BZHI, memory MOVSD, "
                  f"masked moves, indirect jumps and calls, and the processor's own)")
            names = set(audited)
            need = a64_required(name) if args.aarch64 else required(name)
            missing = [f for f in need if f not in names]
            if not audited or missing:
                print(f"  not audited: {missing or 'any function'}")
                status = 2
            if args.moves:
                for mn in COUNTED_MOVES:
                    funcs = moves.get(mn, {})
                    print(f"  moves {mn}: {sum(funcs.values())} in {len(funcs)} functions")
                    for f, n in sorted(funcs.items(), key=lambda x: -x[1])[:5]:
                        print(f"    {n} {f}")
            if args.list:
                for f in sorted(audited):
                    print(f"  audited {f}")
                for f in sorted(public):
                    print(f"  public  {f}")
            if args.lines:
                for k in sorted(sites):
                    for t in sites[k]:
                        print(f"  allowed {k.replace('|', ': ')}  {t}")
            for func in sorted(findings):
                for mn, texts in sorted(findings[func].items()):
                    if args.lines:
                        for t in sorted(set(texts)):
                            print(f"  {func}: {mn}  {t}")
                    else:
                        print(f"  {func}: {mn} x{len(texts)}  e.g. {texts[0]}")
            if args.update_allowed:
                expected[name] = dict(sorted(allowed.items()))
            elif allowed != expected.get(name, {}):
                pinned = expected.get(name, {})
                for k in sorted(set(allowed) | set(pinned)):
                    if allowed.get(k, 0) != pinned.get(k, 0):
                        print(f"  changed: {k}: {pinned.get(k, 0)} pinned, {allowed.get(k, 0)} now")
                findings["(the pinned DIV and BZHI sites)"]["changed"].append("")
            if findings and status == 0:
                status = 1
        if args.update_allowed:
            allowed_path.write_text(json.dumps(expected, indent=1, sort_keys=True) + "\n")
            print(f"wrote {allowed_path}")
    except Exception as e:  # a tool's failure, or the script's own: never exit 1 for it
        print(f"tool failure: {e!r}")
        sys.exit(2)
    sys.exit(status)


if __name__ == "__main__":
    main()
