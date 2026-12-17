#!/usr/bin/env python3
"""The instruction audit of quadric-qruov, on x86 and on AArch64.

On x86 every instruction of every function that may handle a secret must be on Intel's list of
data-operand-independent-timing instructions (`intel-doit-list.txt`), on AArch64 (`--aarch64`) it
must be a data-independent-time instruction of Arm's architecture manual (`arm-dit-list.txt`), in
each build of the policy (`policy.json`, `policy-aarch64.json`): a target and a processor, with
the default features and with `constant-time`, with Cargo's release profile (16 codegen units, no
LTO) or, in the builds marked `lto`, with one codegen unit and fat LTO, as many users build. What
is built is the driver (`driver/`), a crate of its own that calls every operation of quadric-qruov
on secrets with concrete types, as a user's crate does, so that the generic and `#[inline]` code
compiled into the caller is audited too, with quadric-qruov and the dependencies of the policy, at
the versions of the repository's Cargo.lock. The driver is a member of the repository's workspace
(not a default one), so that Cargo hashes the paths of both crates relative to the workspace's
root and a build is the same in every directory: in a workspace of its own, Cargo hashed the
absolute path of quadric-qruov into the metadata of both crates, and the compiler placed some
functions by it, differently in CI and on another machine.

What is read is the object code that cargo builds, never `--emit asm` (which compiles one codegen
unit): every object of the rlibs that cargo reports for the build, which must come from one
compilation per crate, or in an LTO build the one object of the static library that holds all the
Rust code (beside compiler_builtins). Without LTO every function of the crates of the policy is
audited, with LTO every function that the driver's functions reach through the symbols that
relocations name (calls, jumps, addresses taken), stopping at the policy's `lto.boundary`, the
panics and allocation of the standard library, as the builds without LTO stop at their calls into
the standard library. The functions that only ever see public values are named in the policy, each
group with its reason, by exact names or by patterns that must match a whole name. A function that
the compiler merged with others (one body, several symbols) is public only if all its names are.

Direct branches and calls and no-ops are allowed (the check under Valgrind covers the conditions),
and so is a call or jump through the GOT's entry of a symbol or through a register that holds the
address of one, by the type of the relocation that put it there (on x86 a `mov` from the GOT or a
`lea` of the symbol, on AArch64 `add` after `adrp`, `adr`, or `ldr` from the GOT: a load of the
symbol's contents is not an address), the registers followed from the entry, and in code that no
known path from it reaches (a landing pad) from that code's start. A call or jump (a tail call) to
an integer division of
compiler_builtins (`__udivdi3` and its kin, which i686 calls for 64-bit divisions) is counted as a
division. Any other indirect jump or call, one through memory with an index register (a table) too
but the jump tables of the policy, bytes that the disassembler cannot decode, and any line of its
listing that this tool cannot read (it reads the pseudo-prefixes of the encoding, `{vex}` and
`{evex}`, which objdump prints before AVX-VNNI's `VPDPWSSD` among others, and the legacy prefixes)
are findings. The list's names are XED's: its MOVSD is the string move, which objdump prints as
`movs`, so the token `movsd` is SSE2's scalar move of double precision (XED's MOVSD_XMM, not on the
list), and `cmpsd` alike (CMPSD_XMM, a finding): the memory forms of MOVSD_XMM, the legacy encoding
of the listed VMOVSD, are counted as plain moves, and its register-to-register form, a merge, is a
finding. A string instruction with REP takes the size of its operand (`rep stos QWORD PTR` is
REP_STOSQ), an instruction with LOCK is XED's locked one (`lock add` is ADD_LOCK, not the listed
ADD), and the bytes of each instruction, which the x86 listing carries, tell EVEX's VPCMP{B,W,D,Q}
with an immediate (0F3A 3F and 1F, not all on the list), which objdump prints by its predicate
(`vpcmpeqd` for predicate 0), from the listed VPCMPEQ{B,W,D,Q}. On AArch64 an operand of SVE or SME
(the registers z, p, pn, za, zt0) is a finding, whatever the mnemonic. On x86 every function of a
build (public ones too, with LTO those reached) is also checked for the transitions of the vector
state, a cost of time on Intel's processors that the timing on AMD's does not show: where the upper
halves of YMM0 to YMM15 or ZMM0 to ZMM15 may be dirty (after an instruction on one of them, before
`VZEROUPPER`), an instruction of legacy SSE, a return that the function dirtied itself and an
indirect call are findings, a call or jump to another function of the build checks that function
from a dirty entry, and a call out of the build is a finding but to the panics, which never return,
and to the C library's functions of the policy, which are counted. `--self-test` checks the parser,
that dataflow, the registers along a function and the classification of known instructions. The
other exceptions (on x86 the unmasked forms of two plain moves, the memory forms of MOVSD_XMM,
zeroing idioms, divisions of public lengths, VNNI in the builds without `constant-time`, on AArch64
divisions, FMOV to and from general registers and between vector registers on public values, and
DIT's system register, any other being a finding) are counted per build and function and must
match the exceptions file (`exceptions.json`, `exceptions-aarch64.json`) exactly: a change of any
count, to zero included, is a finding, reviewed, then recorded again with `--record`. A masked form
of those moves (`{k1}`, `{z}`) is a blend, not a plain move: a finding, unless the policy admits it
for the function by name with its reason. The policy's `processors` pin, in the builds they name
alone, instructions of those processors that the list does not hold (on x86 `core2`'s `REP MOVSQ`
and `bdver2`'s XOP): counted as exceptions as the others, not judged, and the README leaves those
processors out of its claim.

Fails closed: the builds run in an environment without `CARGO_*` (but `CARGO_HOME`), `__CARGO*`,
`RUSTFLAGS`, `RUSTDOCFLAGS`, `RUSTC`, `RUSTDOC`, a rustc wrapper, `RUSTC_BOOTSTRAP` or
`RUSTUP_TOOLCHAIN` (the toolchain is rustup's default for the directory, or `--toolchain`, and the
audit prints its version), with `build.rustc`, the wrappers, the release profile and its overrides
for every package pinned by `--config`, and the flags by `CARGO_ENCODED_RUSTFLAGS`, which outranks
every configuration file. Each build starts in an empty target directory (no freshness by the times
of files) and runs with `--locked`, every crate it compiles must come from crates.io's registry
under `CARGO_HOME` but this crate and the driver from their paths in the repository, and every
audited crate must report that profile. A build that lacks any name of an entry of the policy's
`required` that concerns it, or any function that one of its patterns matches, or that audits no
function, objects of more than one compilation, a driver that is not a member of the
repository's workspace, a host that is not x86-64 Linux for the x86 audit
(unless `--force-host`), a failed self-test, or any failure of the tool itself (a malformed data
file, a failed write) exits with 2.

Run from the workspace root. It only compiles (`cargo build`, `cargo rustc --crate-type staticlib`
for LTO) and disassembles: binutils' `objdump` for x86 (an x86-64 Linux host with the targets
x86_64-unknown-linux-gnu and i686-unknown-linux-gnu installed, no AVX-512 needed), the toolchain's
`llvm-objdump` for AArch64 (`rustup component add llvm-tools`, the targets aarch64-unknown-linux-gnu
and aarch64-apple-darwin). Python 3.8 or later, standard library.

    python3 qruov/tools/doit/audit.py                       # every x86 build of the policy
    python3 qruov/tools/doit/audit.py --builds znver4,i686  # the builds of some processors
    python3 qruov/tools/doit/audit.py --aarch64             # every AArch64 build
    python3 qruov/tools/doit/audit.py --record new.json     # count the exceptions into a file
    python3 qruov/tools/doit/audit.py --toolchain 1.100.1   # a toolchain of rustup's
    python3 qruov/tools/doit/audit.py --list-audited a.json # the audited names, for the policy
    python3 qruov/tools/doit/audit.py --self-test           # the parser and classes on known lines

Exit status: 0 without a finding, 1 with one, 2 when the audit could not be made.
"""

import argparse
import collections
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
# the toolchain of `--toolchain`, else None: rustup's default for the directory
TOOLCHAIN = None
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


class Abort(Exception):
    """The audit could not be made (exit 2)."""


def load_list(path, minimum, expected):
    """The mnemonics of a list, lower case."""
    names = set()
    with open(path) as f:
        for line in f:
            if not line.startswith("#"):
                names.update(m.lower() for m in line.split())
    if len(names) < minimum:
        raise Abort("{}: {} mnemonics, expected {}".format(path, len(names), expected))
    return names


class Names:
    """Exact names and patterns that must match a whole name (`re.fullmatch`)."""

    def __init__(self, entry):
        self.exact = set(entry.get("names", []))
        self.patterns = [re.compile(p) for p in entry.get("patterns", [])]

    def match(self, name):
        return name in self.exact or any(p.fullmatch(name) for p in self.patterns)


def load_policy(path):
    with open(path) as f:
        policy = json.load(f)
    names = {b["name"] for b in policy["builds"]}
    for e in policy.get("processors", {}).get("entries", []):
        if not e["builds"] or not set(e["builds"]) <= names:
            raise Abort("{}: processors: {} are not builds of the policy".format(
                path, sorted(set(e["builds"]) - names) or "no builds"))
    for entry in (policy["public_functions"] + policy["required"] + policy["lto"]["boundary"] +
                  policy["counted"].get("moves", {}).get("masked", []) +
                  [e for k, e in policy.get("transitions", {}).items() if k != "about"]):
        entry["m"] = Names(entry)
    return policy


def pinned_for(policy, build):
    """The instructions that the policy's `processors` pin in `build` alone, as a `Names` of
    mnemonics (exact and patterns), or None."""
    entries = [e for e in policy.get("processors", {}).get("entries", []) if build in e["builds"]]
    if not entries:
        return None
    return Names({"names": [m for e in entries for m in e.get("mnemonics", [])],
                  "patterns": [r for e in entries for r in e.get("patterns", [])]})


def scrubbed_env():
    """The environment of the toolchain's commands: without the variables that would change a build
    unseen (another compiler, flags, wrappers, unstable features, another toolchain), with the
    toolchain of `--toolchain` if one was given."""
    drop = {"RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC", "RUSTDOC", "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP", "RUSTUP_TOOLCHAIN"}
    env = {k: v for k, v in os.environ.items()
           if k not in drop and not k.startswith("__CARGO")
           and not (k.startswith("CARGO_") and k != "CARGO_HOME")}
    if TOOLCHAIN:
        env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
    return env


def run(cmd, what, env=None):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True, env=env)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise Abort("{} failed: {}".format(what, " ".join(cmd)))
    return r.stdout


# ---- the listings of objdump and llvm-objdump

MEMBER = re.compile(r"^(.*?):\s+file format\s+(.+)$")
SECTION = re.compile(r"^Disassembly of section (.*):$")
HEAD = re.compile(r"^([0-9a-f]+) <(.*)>:$")
RELOC = re.compile(r"^\s+[0-9a-f]+:\s+(R_[0-9A-Z_]+|ARM64_RELOC_[0-9A-Z_]+)\s+(.*)$")
INSN = re.compile(r"^\s+([0-9a-f]+):\s+(.*)$")
ELISION = re.compile(r"^\s*\.\.\.\s*$")
PSEUDO = re.compile(r"^\{[a-z0-9]+\}")
# the raw bytes that objdump prints before an x86 instruction (`--insn-width=16`: all on one line),
# then a tab
RAW = re.compile(r"^((?:[0-9a-f]{2} )+)\s*\t(.*)$")
ADDEND = re.compile(r"[-+]0x[0-9a-f]+$")
SYM = re.compile(r"^([0-9a-f]+) (.{7}) (\S+)(?:\t([0-9a-f]+))?\s+(.*)$")
VISIBILITY = re.compile(r"^\.(?:hidden|protected|internal) ")
# the suffixes of symbols that LLVM made local, in each demangler's spelling: never in a name
LLVM_SUFFIX = re.compile(r"(?: \(\.llvm\.\d+\)| \[clone \.llvm\.\d+\]|\.llvm\.\d+)$")


def member_of(text):
    """The member of `archive(member)` (llvm-objdump) or the member's own line (objdump)."""
    m = re.match(r"^.*\(([^()]+)\)$", text)
    return m.group(1) if m else os.path.basename(text)


class Func:
    """A function of a listing: its place (file, member, section, address), the names of all
    the symbols there, and its instructions [mnemonic, operands, relocated symbol, address, type of
    the relocation]."""

    def __init__(self, path, member, section, addr, header):
        self.key = (path, member, section, addr)
        self.header = header
        self.names = []
        self.name = header
        self.insns = []


def parse(dump, path, arch):
    """The functions of a listing of `objdump -dr` (no demangling: the names come from the symbol
    table), and the members of the file."""
    funcs, members = [], []
    member = section = cur = None
    comment = re.compile(r"\s+#.*$") if arch == "x86" else re.compile(r"\s+(?://|;).*$")
    for line in dump.splitlines():
        m = MEMBER.match(line)
        if m:
            member, section, cur = member_of(m.group(1)), None, None
            members.append(member)
            continue
        m = SECTION.match(line)
        if m:
            section, cur = m.group(1), None
            continue
        m = HEAD.match(line)
        if m:
            cur = Func(path, member, section, int(m.group(1), 16), m.group(2))
            funcs.append(cur)
            continue
        if cur is None:
            continue
        m = RELOC.match(line)
        if m:
            if m.group(1) != "ARM64_RELOC_ADDEND" and cur.insns:
                cur.insns[-1][2] = ADDEND.sub("", m.group(2).strip())
                cur.insns[-1][4] = m.group(1)
            continue
        m = INSN.match(line)
        if not m:
            # objdump's elision of zeros, and the blank lines between functions: any other line
            # inside a function is one the tool cannot read, a finding
            if line.strip() and not ELISION.match(line):
                last = cur.insns[-1][3] if cur.insns else cur.key[3]
                cur.insns.append(["(unparsed)", line.strip(), None, last, None])
            continue
        addr = int(m.group(1), 16)
        body, raw = m.group(2), None
        if arch == "x86":
            rm = RAW.match(body)
            if rm:
                body, raw = rm.group(2), bytes.fromhex(rm.group(1).replace(" ", ""))
        text = comment.sub("", body).strip()
        if text.startswith("(bad)") or text.startswith("<unknown>"):
            cur.insns.append(["(bad)", "", None, addr, None])
            continue
        if ELISION.match(text):
            continue
        if not text or text.startswith("("):
            cur.insns.append(["(unparsed)", text, None, addr, None])
            continue
        parts = text.split(None, 1)
        mn, ops = parts[0], (parts[1] if len(parts) > 1 else "")
        if arch == "x86":
            # the pseudo-prefixes of the encoding ({vex}, {evex}, {vex3}, {disp32}, ..., which
            # objdump prints before AVX-VNNI's VPDPWSSD among others) and the legacy prefixes,
            # each a word of its own or glued to the mnemonic, LOCK kept (XED's ADD_LOCK and its
            # kin, not on the list, are other instructions than ADD)
            lock = False
            while True:
                pm = PSEUDO.match(mn)
                if pm and len(mn) > pm.end():
                    mn = mn[pm.end():]
                elif (pm or mn in PREFIXES or mn == "lock") and ops:
                    lock = lock or mn == "lock"
                    p = ops.split(None, 1)
                    mn, ops = p[0], (p[1] if len(p) > 1 else "")
                else:
                    break
            if mn.startswith("{") or not re.fullmatch(r"[a-z][a-z0-9_.]*", mn):
                cur.insns.append(["(unparsed)", text, None, addr, None])
                continue
            if mn in REP:
                p = ops.split(None, 1)
                size = REP_SIZE.search(ops)
                mn = "rep_" + (p[0] if p else "") + (REP_SIZES[size.group(1)] if size else "")
                ops = ""
            if raw is not None and VPCMP_EQ_GT.match(mn):
                mn = compare_of(mn, raw)
            if lock:
                mn += "_lock"
        else:
            mn = a64_mnemonic(mn)
        cur.insns.append([mn, ops.strip(), None, addr, None])
    return funcs, members


def parse_symtab(text):
    """[(member, value, flags, section, name)] of a listing of `objdump -t`."""
    out = []
    member = None
    for line in text.splitlines():
        m = MEMBER.match(line)
        if m:
            member = member_of(m.group(1))
            continue
        m = SYM.match(line)
        if m and member is not None:
            name = VISIBILITY.sub("", m.group(5).strip())
            out.append((member, int(m.group(1), 16), m.group(2), m.group(3), name))
    return out


class Symbols:
    """The symbol table of an object or archive, raw and demangled (two listings, line by line):
    the names of each place, and where each raw symbol or section is defined."""

    def __init__(self, tool, path):
        raw = parse_symtab(run([tool, "-t", path], "the symbol table"))
        dem = parse_symtab(run([tool, "-t", "-C", path], "the symbol table"))
        if len(raw) != len(dem) or not raw:
            raise Abort("the symbol tables of {} disagree ({} and {} symbols)".format(
                path, len(raw), len(dem)))
        self.names = collections.defaultdict(list)  # (member, section, value): [names]
        self.local = {}  # (member, raw name): (member, section, value)
        self.glob = {}  # raw name: (member, section, value)
        self.sections = set()  # (member, section)
        self.undefined = {}  # raw name: demangled name, of the symbols defined elsewhere
        for a, b in zip(raw, dem):
            if a[:4] != b[:4]:
                raise Abort("the symbol tables of {} disagree at {}".format(path, a))
            member, value, flags, section, name = a
            if section == "*UND*":
                self.undefined[name] = LLVM_SUFFIX.sub("", b[4])
            if section.startswith("*"):  # *UND*, *ABS*, *COM*
                continue
            self.sections.add((member, section))
            place = (member, section, value)
            self.local[(member, name)] = place
            if flags[0] in "gu" or flags[1] == "w":
                self.glob.setdefault(name, place)
            # every name of the place (a function, the aliases of merged functions), not the
            # symbols of sections and files, the assembler's labels or AArch64's mapping symbols
            if flags[5] != "d" and flags[6] not in "fO" and not re.match(
                    r"(?:ltmp\d+$|\.L|L[A-Z_]|l_|\$[a-z]+(?:\.|$))", name):
                demangled = LLVM_SUFFIX.sub("", b[4])
                if demangled not in self.names[place]:
                    self.names[place].append(demangled)

    def resolve(self, member, name):
        """Where a relocated symbol of `member` is defined in this file, or None."""
        place = self.local.get((member, name))
        if place is None and (member, name) in self.sections:
            place = (member, name, 0)
        if place is None:
            place = self.glob.get(name)
        return place


def functions(dump, path, arch, syms, lto, units):
    funcs, members = parse(dump, path, arch)
    check_compilation(members, path, lto, units)
    for f in funcs:
        _, member, section, addr = f.key
        names = syms.names.get((member, section, addr))
        if not names:
            raise Abort("{}: no function symbol at {} {:#x} ({})".format(
                path, section, addr, f.header))
        f.names = sorted(names)
        f.name = f.names[0]
    return funcs


def check_compilation(members, path, lto, units):
    """The objects of an rlib must come from one compilation, in at most `units` codegen units,
    and an LTO static library must hold the Rust code in one object, beside those of
    compiler_builtins (its codegen units and the C objects of compiler-rt)."""
    unit = re.compile(r"^([A-Za-z0-9_]+)-[0-9a-f]+\.[A-Za-z0-9_]+\.[0-9a-f]+-cgu\.\d+\.rcgu\.o$")
    objects = [m for m in members if m not in ("lib.rmeta", "lib.rmeta-link")]
    if lto:
        rust = [m for m in objects if unit.match(m)
                and unit.match(m).group(1) == "quadric_qruov_doit_driver"]
        other = [m for m in objects if m not in rust and not (
            (unit.match(m) and unit.match(m).group(1) == "compiler_builtins")
            or re.fullmatch(r"[0-9a-f]{16}-[A-Za-z0-9_]+\.o", m))]
        if len(rust) != 1 or other:
            raise Abort("{}: the Rust code is not one object ({} of the driver, others: {})"
                        .format(path, len(rust), other[:5]))
        return
    prefixes = set()
    for m in objects:
        if not unit.match(m):
            raise Abort("{}: {} is not an object of a codegen unit".format(path, m))
        prefixes.add(m.split("-cgu.")[0])
    if len(prefixes) > 1 or len(objects) > units:
        raise Abort("{}: objects of {} compilations, {} units (at most {})".format(
            path, len(prefixes), len(objects), units))


# ---- x86

# Spellings of objdump (Intel syntax) for listed instructions: the condition codes of CMOVcc and
# SETcc in their other names, SAL for SHL, MOVABS for MOV with a 64-bit immediate.
ALIASES = {
    "cmove": "cmovz", "cmovne": "cmovnz", "cmova": "cmovnbe", "cmovae": "cmovnb",
    "cmovnae": "cmovb", "cmovna": "cmovbe", "cmovg": "cmovnle", "cmovge": "cmovnl",
    "cmovnge": "cmovl", "cmovng": "cmovle", "cmovc": "cmovb", "cmovnc": "cmovnb",
    "cmovpe": "cmovp", "cmovpo": "cmovnp",
    "sete": "setz", "setne": "setnz", "seta": "setnbe", "setae": "setnb", "setnae": "setb",
    "setna": "setbe", "setg": "setnle", "setge": "setnl", "setnge": "setl", "setng": "setle",
    "setc": "setb", "setnc": "setnb", "setpe": "setp", "setpo": "setnp",
    "sal": "shl", "movabs": "mov",
}

# objdump's pseudo-ops of VPCMP with a predicate: their instruction is VPCMP{B,W,D,Q,UB,UW,UD,UQ}.
# VPCMPEQ* and VPCMPGT* are their own listed instructions.
VPCMP_PSEUDO = re.compile(r"^vpcmp(?:eq|lt|le|false|neq|nlt|nle|true|ge|gt)(b|w|d|q|ub|uw|ud|uq)$")

# The list's names are XED's, whose MOVSD and CMPSD are the string instructions, which objdump
# prints as `movs` and `cmps` with their operands (and `rep movs` as REP_MOVSD above): the tokens
# `movsd` and `cmpsd` are SSE2's scalar move and compare of double precision, XED's MOVSD_XMM and
# CMPSD_XMM, which are not on the list. The policy's `counted.movsd` counts the memory forms of
# MOVSD_XMM (a load or a store of 8 bytes). Its register-to-register form, a merge, is a finding.
XED_XMM = {"movsd": "movsd_xmm", "cmpsd": "cmpsd_xmm"}
XMM_REG = re.compile(r"xmm\d+")

# a mask of AVX-512 (`{k1}` to `{k7}`, merging, or with `{z}`, zeroing): the masked form of a move
# is a blend of the destination and the source, not a plain move
MASK = re.compile(r"\{k[1-7]\}")

# the integer divisions of compiler_builtins, which code calls where the target has no instruction
# for them (64-bit ones on i686, 128-bit ones everywhere), in every spelling of the symbol (Mach-O
# adds an underscore): a division by a divisor that is not a constant, counted as one
DIV_HELPER = re.compile(r"_?__(?:u?div|u?mod|u?divmod)[sdt]i[34]")

PREFIXES = {"data16", "cs", "ds", "ss", "es", "fs", "gs", "addr32", "notrack", "bnd"}
REP = {"rep", "repz", "repe", "repnz", "repne"}
REP_SIZES = {"BYTE": "b", "WORD": "w", "DWORD": "d", "QWORD": "q"}
# the size of a string instruction's operand, the whole word (DWORD is not WORD)
REP_SIZE = re.compile(r"\b(BYTE|WORD|DWORD|QWORD) PTR")

# objdump prints EVEX's VPCMP{B,W,D,Q} (map 0F3A, opcode 3F for B and W, 1F for D and Q, EVEX.W
# choosing between them, with an immediate) by its predicate, predicate 0 as `vpcmpeqd` (for D),
# as it prints the listed VPCMPEQD: the raw bytes tell them apart. The listed compares by (map,
# opcode), map 1 being 0F, 2 0F38 and 3 0F3A.
VPCMP_EQ_GT = re.compile(r"^vpcmp(?:eq|gt)[bwdq]$")
LISTED_COMPARES = {"vpcmpeqb": (1, 0x74), "vpcmpeqw": (1, 0x75), "vpcmpeqd": (1, 0x76),
                   "vpcmpeqq": (2, 0x29), "vpcmpgtb": (1, 0x64), "vpcmpgtw": (1, 0x65),
                   "vpcmpgtd": (1, 0x66), "vpcmpgtq": (2, 0x37)}
VPCMP_SIZES = {(0x3F, 0): "b", (0x3F, 1): "w", (0x1F, 0): "d", (0x1F, 1): "q"}
LEGACY_PREFIX_BYTES = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3}


def opcode_of(raw):
    """(map, opcode, W) of the bytes `raw` of an instruction of the maps 0F, 0F38 and 0F3A (1, 2 and
    3), EVEX, VEX or legacy, after the legacy prefixes (and REX), or None."""
    i = 0
    while i < len(raw) and raw[i] in LEGACY_PREFIX_BYTES:
        i += 1
    if i < len(raw) and 0x40 <= raw[i] <= 0x4F:  # REX
        i += 1
    rest = raw[i:]
    if len(rest) >= 5 and rest[0] == 0x62:  # EVEX: 62, P0 (map), P1 (W), P2, opcode
        return rest[1] & 0x7, rest[4], rest[2] >> 7
    if len(rest) >= 4 and rest[0] == 0xC4:  # VEX of three bytes: C4, map, W, opcode
        return rest[1] & 0x1F, rest[3], rest[2] >> 7
    if len(rest) >= 3 and rest[0] == 0xC5:  # VEX of two bytes: C5, one byte, opcode (map 0F)
        return 1, rest[2], 0
    if len(rest) >= 3 and rest[0] == 0x0F and rest[1] in (0x38, 0x3A):
        return 2 if rest[1] == 0x38 else 3, rest[2], 0
    if len(rest) >= 2 and rest[0] == 0x0F:
        return 1, rest[1], 0
    return None


def compare_of(mn, raw):
    """The instruction of objdump's `vpcmpeq*` or `vpcmpgt*` by its bytes: the listed compare where
    the map and opcode are its own, EVEX's VPCMP{B,W,D,Q} (with an immediate) where they are 0F3A
    3F or 1F, else a mnemonic of no list (a finding)."""
    enc = opcode_of(raw)
    if enc is not None and LISTED_COMPARES[mn] == enc[:2]:
        return mn
    if enc is not None and enc[0] == 3 and (enc[1], enc[2]) in VPCMP_SIZES:
        return "vpcmp" + VPCMP_SIZES[(enc[1], enc[2])]
    return mn + "_of_unknown_encoding"


DIRECT = re.compile(r"^[0-9a-f]+(?: <.*>)?$")

# the general registers by every name, to the name of the whole register
REGS = {}
for _r in "abcd":
    for _n in ("r{}x", "e{}x", "{}x", "{}l", "{}h"):
        REGS[_n.format(_r)] = "r{}x".format(_r)
for _r in ("si", "di", "bp", "sp"):
    for _n in ("r" + _r, "e" + _r, _r, _r + "l"):
        REGS[_n] = "r" + _r
for _i in range(8, 16):
    for _s in ("", "d", "w", "b"):
        REGS["r{}{}".format(_i, _s)] = "r{}".format(_i)
CLOBBERED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")


# instructions that read their first operand without writing it
X86_READS = {"call", "push", "cmp", "test", "bt"}
REGS64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"} | {
    "r{}".format(i) for i in range(8, 16)}
STACK_SLOT = re.compile(r"^QWORD PTR (\[rsp(?:\+0x[0-9a-f]+)?\])$")


# the relocations of x86 by what their instruction puts into its register: the address of the
# symbol by a `mov` from its entry of the GOT, or by a `lea` of the symbol (relative to the
# instruction, absolute, or off the GOT's base on i686), and the type of a call or jump through
# the GOT. Any other relocated load (R_X86_64_PC32 on a `mov`, a load of the symbol's contents) is
# not an address.
X86_GOT = {"R_X86_64_GOTPCREL", "R_X86_64_GOTPCRELX", "R_X86_64_REX_GOTPCRELX", "R_386_GOT32",
           "R_386_GOT32X"}
X86_ADDRESS = {"R_X86_64_PC32", "R_X86_64_32", "R_X86_64_32S", "R_X86_64_64", "R_386_32",
               "R_386_PC32", "R_386_GOTOFF"}
# an index register in a memory operand (objdump writes its scale, `*1` included)
INDEX = re.compile(r"\*[1248]\b")


def track_x86(mn, ops, sym, rtype, regsym):
    """What each register, and each 8-byte slot of the stack, holds after an instruction: the
    symbol whose address a `mov` from the GOT or a `lea` of the symbol (by its relocation's type)
    puts into it, copied by moves between registers and through the stack (a spilled address),
    else nothing known."""
    parts = [o.strip() for o in ops.split(",")] if ops else []
    first = parts[0] if parts else ""
    reg = REGS.get(first)
    if mn in ("push", "pop") or (mn in ("sub", "add", "and", "lea") and first == "rsp"):
        for k in [k for k in regsym if k.startswith("[")]:
            del regsym[k]
    if mn == "mov" and len(parts) == 2 and not sym:
        slot = STACK_SLOT.match(parts[0])
        if slot:  # a store to the stack
            held = regsym.get(parts[1]) if parts[1] in REGS64 else None
            if held:
                regsym[slot.group(1)] = held
            else:
                regsym.pop(slot.group(1), None)
            return
        slot = STACK_SLOT.match(parts[1])
        if first in REGS64 and (slot or parts[1] in REGS64):
            held = regsym.get(slot.group(1) if slot else parts[1])
            if held:
                regsym[first] = held
            else:
                regsym.pop(first, None)
            return
    slot = STACK_SLOT.match(first) if "PTR" in first else None
    if slot:
        regsym.pop(slot.group(1), None)
    if mn in ("call", "rep_movsb", "rep_stosb") or mn.startswith("rep_"):
        for r in CLOBBERED:
            regsym.pop(r, None)
    if mn in ("mul", "div", "idiv", "cdq", "cqo", "cpuid", "rdtsc") or (
            mn == "imul" and "," not in ops):
        regsym.pop("rax", None)
        regsym.pop("rdx", None)
    if mn == "xchg":
        for o in ops.split(","):
            regsym.pop(REGS.get(o.strip()), None)
    if reg and mn not in X86_READS and not re.fullmatch(r"j[a-z]+", mn):
        if sym and ((mn == "mov" and rtype in X86_GOT) or (mn == "lea" and rtype in X86_ADDRESS)):
            regsym[reg] = sym
        else:
            regsym.pop(reg, None)


def classify_x86(mn, ops, sym, rtype, regsym, listed, policy, ct, names, pinned=None):
    """(kind, label): kind None for an allowed instruction, "count" for an exception that is
    counted, "finding" for one that is not allowed. `pinned`: the instructions that the policy's
    `processors` pin in this build (`pinned_for`)."""
    if mn in ("(bad)", "(unparsed)"):
        return "finding", mn
    base = ALIASES.get(mn, mn)
    base = XED_XMM.get(base, base)
    table = base == "jmp" and any(n in policy["jump_tables"]["names"] for n in names)
    if base in ("call", "jmp") and not DIRECT.match(ops):
        if "[" in ops:  # through memory
            if INDEX.search(ops):  # an entry of a table, by an index
                if table:
                    return "count", "jump table"
                return "finding", "indirect {} through a table".format(base)
            if sym and rtype in X86_GOT:  # the GOT's entry of a symbol
                if DIV_HELPER.fullmatch(sym):
                    return "count", "division {} {}".format(base, sym)
                return None, None
            return "finding", "indirect " + base
        held = regsym.get(REGS.get(ops.strip()))
        if held:  # a register that holds the address of a symbol
            if DIV_HELPER.fullmatch(held):
                return "count", "division {} {}".format(base, held)
            return None, None
        if table:
            return "count", "jump table"
        return "finding", "indirect " + base
    if base.startswith("j") and base != "jmp" and not DIRECT.match(ops):
        return "finding", "indirect " + base
    if sym and (base == "call" or re.fullmatch(r"j[a-z]+", base)) and DIV_HELPER.fullmatch(sym):
        return "count", "division {} {}".format(base, sym)  # a call or a tail call
    if base in listed:
        return None, None
    if pinned is not None and pinned.match(base):
        return "count", "processor " + base  # pinned in this build alone
    m = VPCMP_PSEUDO.match(base)
    if m:
        if ("vpcmp" + m.group(1)) in listed:
            return None, None
        return "finding", "vpcmp" + m.group(1)
    allowed = policy["allowed"]
    if base in allowed["control_flow"]["mnemonics"] or re.fullmatch(r"j[a-z]+", base):
        return None, None
    if base in allowed["no_ops"]["mnemonics"]:
        return None, None
    if base == "xchg" and ops.replace(" ", "") == "ax,ax":
        return None, None
    counted = policy["counted"]
    if base == "movsd_xmm" and "movsd" in counted:
        parts = [p.strip() for p in ops.split(",")]
        if len(parts) == 2 and sorted(bool(XMM_REG.fullmatch(p)) for p in parts) == [False, True] \
                and any("PTR" in p for p in parts):
            return "count", "move movsd"  # `movsd xmm, QWORD PTR [m]`, `movsd QWORD PTR [m], xmm`
        if len(parts) == 2 and all(XMM_REG.fullmatch(p) for p in parts):
            return "finding", "movsd_xmm (register to register)"
        return "finding", base
    if base in counted["moves"]["mnemonics"]:
        if MASK.search(ops):
            if any(e["m"].match(n) for e in counted["moves"].get("masked", []) for n in names):
                return "count", "masked move " + base  # admitted for this function by name
            return "finding", base + " (masked)"
        return "count", "move " + base
    if base in counted["zeroing"]["mnemonics"]:
        regs = [r.strip() for r in ops.split(",")]
        if len(regs) == 3 and regs[0] == regs[1] == regs[2]:
            return "count", "zeroing " + base
        return "finding", base + " (not zeroing)"
    if base in counted["division"]["mnemonics"]:
        return "count", "division " + base
    if base in counted["vnni"]["mnemonics"]:
        if ct:
            return "finding", base + " (VNNI with constant-time)"
        return "count", "vnni " + base
    return "finding", base


# ---- AArch64

A64_ARRANGEMENT = re.compile(r"^([a-z0-9]+)\.(?:16b|8b|8h|4h|4s|2s|2d|1d|1q|b|h|s|d|q)$")
A64_GENERAL = re.compile(r"^(?:[wx](?:\d+|zr)|w?sp)$")
A64_REG = re.compile(r"\b[wx](\d+)\b")
A64_KEEP = ("cmp", "cmn", "tst", "ccmp", "ccmn", "cbz", "cbnz", "tbz", "tbnz", "b", "br", "ret",
            "prfm", "msr", "nop", "hint", "bti", "brk", "udf")
A64_CLOBBERED = ["x{}".format(i) for i in range(19)] + ["x30"]
# the registers of SVE and SME (vectors z0 to z31, predicates p0 to p15 and pn0 to pn15, the array
# za and its tiles, zt0), in any operand outside a symbol's name: those instructions take the base
# mnemonics too (`add`, `mov`, `ldr`)
A64_SVE = re.compile(r"(?<![\w.])(?:z\d{1,2}|pn?\d{1,2}|za\d*[hv]?|zt0)(?=[.,/\s\[\]{}]|$)")


def a64_mnemonic(mn):
    """The mnemonic without Apple's arrangement suffix (`add.4s`), but conditions (`b.ne`)."""
    mn = mn.lower()
    if mn.startswith("b.") or mn.startswith("bc."):
        return mn
    m = A64_ARRANGEMENT.match(mn)
    return m.group(1) if m else mn


# the relocations of AArch64 whose instruction completes the address of the symbol in its register:
# the low bits by `add` (after `adrp` of its page), the whole address by `adr`, the address from
# the GOT by `ldr`. A `ldr` with ARM64_RELOC_PAGEOFF12 or R_AARCH64_LDST64_ABS_LO12_NC loads the
# symbol's contents, not its address.
A64_ADD = {"R_AARCH64_ADD_ABS_LO12_NC", "ARM64_RELOC_PAGEOFF12"}
A64_ADR = {"R_AARCH64_ADR_PREL_LO21"}
A64_GOT = {"R_AARCH64_LD64_GOT_LO12_NC", "R_AARCH64_LD64_GOTPAGE_LO15",
           "ARM64_RELOC_GOT_LOAD_PAGEOFF12"}


def track_a64(mn, ops, sym, rtype, regsym):
    """What each register holds: the symbol whose address an `add`, `adr` or `ldr` with the
    relocations above puts into it, else nothing known. Any other instruction that names a register
    may write it: forgotten."""
    if mn in ("bl", "blr"):
        for r in A64_CLOBBERED:
            regsym.pop(r, None)
        return
    if mn in A64_KEEP or mn.startswith("b.") or (mn.startswith("st") and "!" not in ops
                                                  and "], " not in ops):
        return
    first = ops.split(",")[0].strip() if ops else ""
    m = re.fullmatch(r"[wx](\d+)", first)
    if sym and m and ((mn == "add" and rtype in A64_ADD) or (mn == "adr" and rtype in A64_ADR)
                      or (mn == "ldr" and rtype in A64_GOT)):
        regsym["x" + m.group(1)] = sym
        return
    for r in A64_REG.findall(ops):
        regsym.pop("x" + r, None)


def classify_a64(mn, ops, sym, rtype, regsym, listed, policy, ct, names, pinned=None):
    if mn in ("(bad)", "(unparsed)"):
        return "finding", mn
    if A64_SVE.search(re.sub(r"<[^<>]*>", "", ops)):
        return "finding", "SVE or SME " + mn
    allowed = policy["allowed"]
    if mn in ("br", "blr"):
        reg = ops.split(",")[0].strip()
        held = regsym.get(reg)
        if held and DIV_HELPER.fullmatch(held):
            return "count", "division {} {}".format(mn, held)
        if held:
            return None, None
        if any(n in policy["jump_tables"]["names"] for n in names):
            return "count", "jump table"
        return "finding", "indirect " + mn
    if sym and DIV_HELPER.fullmatch(sym) and (
            mn in ("b", "bl", "cbz", "cbnz", "tbz", "tbnz") or mn.startswith("b.")):
        return "count", "division {} {}".format(mn, sym)  # a call or a tail call
    if mn in ("mrs", "msr"):
        # DIT's register only (side-channel-toolkit's guard): `mrs xN, DIT`, `msr DIT, xN` and
        # `msr DIT, #imm`, any other system register a finding
        parts = [p.strip() for p in ops.split(",")]
        if len(parts) == 2 and parts[1 if mn == "mrs" else 0].lower() == "dit":
            return "count", "system " + mn
        return "finding", "{} {}".format(mn, ops)
    if mn in allowed["control_flow"]["mnemonics"] or mn.startswith("b.") or mn.startswith("bc."):
        return None, None
    if any(mn in entry["mnemonics"] for entry in allowed.values()):
        return None, None  # no-ops, barriers, constants, the mixed mnemonics
    if mn == "fmov":
        parts = [p.strip() for p in ops.split(",")]
        if len(parts) == 2:
            if parts[1].startswith("#"):
                return None, None  # an immediate: a constant
            to_general, from_general = (bool(A64_GENERAL.match(p)) for p in parts)
            if from_general and not to_general:
                return "count", "fmov to vector"
            if to_general and not from_general:
                return "count", "fmov to general"
            return "count", "fmov register"
        return "finding", "fmov " + ops
    if mn in listed:
        return None, None
    for cls, entry in policy["counted"].items():
        if mn in entry["mnemonics"]:
            return "count", cls + " " + mn
    return "finding", mn


# ---- the registers along the paths of a function

X86_TARGET = re.compile(r"^([0-9a-f]+)(?: <.*>)?$")
A64_TARGET = re.compile(r"(?:^|,\s*)(?:0x)?([0-9a-f]+)(?: <.*>)?$")


def branch(arch, mn, ops, sym):
    """(target address within the function or None, whether control never falls through)."""
    if arch == "x86":
        if mn in ("ret", "ud2", "int3"):
            return None, True
        if re.fullmatch(r"j[a-z]+", mn):
            m = X86_TARGET.match(ops)
            target = int(m.group(1), 16) if m and not sym else None
            return target, mn == "jmp"
        return None, False
    if mn in ("ret", "br", "brk", "udf"):
        return None, True
    if mn in ("b", "cbz", "cbnz", "tbz", "tbnz") or mn.startswith("b."):
        m = A64_TARGET.search(ops)
        target = int(m.group(1), 16) if m and not sym else None
        return target, mn == "b"
    return None, False


def direct_target(arch, mn, ops):
    """The address of a direct call or branch, or None (with a relocation the listing's address
    is not the target: the callers look at the symbol first)."""
    if arch == "x86":
        if mn == "call" or re.fullmatch(r"j[a-z]+", mn):
            m = X86_TARGET.match(ops)
            return int(m.group(1), 16) if m else None
        return None
    if mn in ("bl", "b", "cbz", "cbnz", "tbz", "tbnz") or mn.startswith("b."):
        m = A64_TARGET.search(ops)
        return int(m.group(1), 16) if m else None
    return None


def successors(f, arch):
    """The instructions that may follow each instruction of `f`: its direct jumps within the
    function and its fallthrough."""
    insns = f.insns
    index = {ins[3]: i for i, ins in enumerate(insns)}
    succ = []
    for i, (mn, ops, sym, *_) in enumerate(insns):
        target, final = branch(arch, mn, ops, sym)
        nxt = [index[target]] if target is not None and target in index else []
        if not final and i + 1 < len(insns):
            nxt.append(i + 1)
        succ.append(nxt)
    return succ


def register_states(f, arch, track):
    """The symbols that the registers hold before each instruction of `f`: a forward dataflow over
    its direct jumps and fallthroughs from its entry, a register keeping its symbol where every path
    into an instruction agrees on it. An instruction that no known path from the entry reaches (a
    landing pad, which only unwinding enters, or a case of a jump table) starts a pass of its own
    with nothing known, along the paths from it that stay out of the code the entry reaches, whose
    states it leaves as they are: a block that loads a symbol's address from the GOT and calls it
    through the register (a landing pad calling `free` twice) is followed as the entry's code is."""
    insns = f.insns
    succ = successors(f, arch)
    states = [None] * len(insns)
    from_entry = None

    def flow(start):
        states[start] = {}
        work = [start]
        while work:
            i = work.pop()
            out = dict(states[i])
            mn, ops, sym, _, rtype = insns[i]
            track(mn, ops, sym, rtype, out)
            for j in succ[i]:
                if from_entry is not None and from_entry[j]:
                    continue
                if states[j] is None:
                    states[j] = dict(out)
                    work.append(j)
                else:
                    merged = {k: v for k, v in states[j].items() if out.get(k) == v}
                    if merged != states[j]:
                        states[j] = merged
                        work.append(j)

    if insns:
        flow(0)
    from_entry = [st is not None for st in states]
    has_pred = [False] * len(insns)
    for nxt in succ:
        for j in nxt:
            has_pred[j] = True
    # the heads of the code that no known path reaches first, then what is left (a loop that only
    # an unknown path enters)
    for heads_only in (True, False):
        for i in range(len(insns)):
            if states[i] is None and (not has_pred[i] or not heads_only):
                flow(i)
    return [st if st is not None else {} for st in states]


# the registers whose upper halves count, YMM0 to YMM15 and ZMM0 to ZMM15, as in LLVM's VZEROUPPER
# pass: 16 to 31 are not visible to legacy SSE (glibc's EVEX string functions use them for that)
WIDE = re.compile(r"\b[yz]mm(?:1[0-5]|[0-9])\b")
XMM = re.compile(r"\bxmm\d+\b")


def transitions(f, jump_tables=(), entry=False):
    """The places of `f` (x86) where an instruction of legacy SSE could run with the upper halves of
    the vector registers dirty, which costs a transition of state (Haswell) or a merge into
    every such instruction (Skylake and later) on Intel's processors (Intel's optimization
    reference manual, on the transitions between AVX and SSE), a cost that the timing on AMD's
    does not show: a forward dataflow from the state at the entry (`entry`, dirty or not), which
    every instruction on a 256-bit or 512-bit register of the first 16 dirties (`WIDE`) and
    `VZEROUPPER` or `VZEROALL` cleans. The targets of a jump table and the landing pads start in
    the state of the indirect jumps and calls. Returns the findings (an instruction of legacy
    SSE, a mnemonic without the v on an XMM register, in a dirty state, a return in a dirty
    state that the function made itself, an indirect jump or call in a dirty state, but those of
    the policy's jump tables) and the calls and jumps out (conditional ones too, which LLVM can
    make of a tail call) made in a dirty state, [(index, instruction)], which `vector_state`
    follows into their callees."""
    insns = f.insns
    succ = successors(f, "x86")
    index = {ins[3]: i for i, ins in enumerate(insns)}
    dirty = [None] * len(insns)

    def propagate(work):
        while work:
            i = work.pop()
            mn, ops = insns[i][:2]
            out = dirty[i]
            if mn in ("vzeroupper", "vzeroall"):
                out = False
            elif WIDE.search(ops):
                out = True
            for j in succ[i]:
                if dirty[j] is None or (out and not dirty[j]):
                    dirty[j] = out
                    work.append(j)

    if insns:
        dirty[0] = entry
        propagate([0])
    indirect = [i for i, (mn, ops, sym, *_) in enumerate(insns)
                if mn in ("jmp", "call") and not sym and direct_target("x86", mn, ops) is None]
    seed = entry or any(dirty[i] for i in indirect) or any(
        dirty[i] for i, ins in enumerate(insns) if ins[0] == "call")
    starts = [i for i in range(1, len(insns)) if dirty[i] is None and branch(
        "x86", insns[i - 1][0], insns[i - 1][1], insns[i - 1][2])[1]]
    for i in starts:
        # past the padding of alignment, which no path runs: where it falls into code that a
        # path reaches, that code keeps the state of its paths
        while i < len(insns) and dirty[i] is None and insns[i][0] in ("nop", "int3"):
            i += 1
        if i < len(insns) and dirty[i] is None:
            dirty[i] = seed
            propagate([i])
    found = collections.Counter()
    out = []
    table = any(n in jump_tables for n in f.names)
    for i, (mn, ops, sym, *_) in enumerate(insns):
        if not dirty[i]:
            continue
        if mn == "ret":
            if not entry:
                found["ret with the upper halves dirty"] += 1
        elif mn == "call" or re.fullmatch(r"j[a-z]+", mn):
            target = direct_target("x86", mn, ops)
            if mn != "call" and not sym and target is not None and target in index:
                continue  # a jump within the function
            if not sym and target is None:
                if not (mn == "jmp" and table):
                    found["indirect " + mn + " with the upper halves dirty"] += 1
                continue
            out.append((i, insns[i]))
        elif not mn.startswith("v") and XMM.search(ops):
            found["legacy SSE " + mn + " with the upper halves dirty"] += 1
    return found, out


SECTION_PREFIX = re.compile(r"^\.text(?:\.[a-z]+)*\.")


def vector_state(funcs, start, syms_of, policy):
    """The transitions of the vector state in the functions `start` of an x86 build (`funcs` all
    of its functions), followed from function to function: a function that one of them calls or
    jumps to in a dirty state is checked again from a dirty entry. A callee is named by its
    symbol: a panic of the policy's `transitions.noreturn`, which never returns, is let be, a
    callee outside the build that is a function of the C library of `transitions.libc` is counted
    (its code is the C library's, chosen at run time), any other callee outside the build is a
    finding. A direct call within the function itself (i686's way to read its own address) is
    not a call. {function name: Counter of findings}, {function name: Counter of counted
    calls}."""
    by_key = {f.key: f for f in funcs}
    rules = policy["transitions"]
    jump_tables = policy["jump_tables"]["names"]
    bad = collections.defaultdict(collections.Counter)
    counts = collections.defaultdict(collections.Counter)
    entered = set()
    todo = [(f, False) for f in start]
    while todo:
        f, entry = todo.pop()
        found, calls = transitions(f, jump_tables, entry)
        for what, n in found.items():
            bad[f.name][what] += n
        path, member, section = f.key[0], f.key[1], f.key[2]
        own = set(ins[3] for ins in f.insns)
        syms = syms_of[path]
        for _, (mn, ops, sym, *_) in calls:
            g, names = None, []
            if sym:
                place = syms.resolve(member, sym)
                if place is not None:
                    g = by_key.get((path,) + place)
                    names = list(syms.names.get(place, []))
                if not names:
                    raw = SECTION_PREFIX.sub("", sym)
                    names = [syms.undefined.get(sym) or syms.undefined.get(raw) or raw]
            else:
                target = direct_target("x86", mn, ops)
                if target in own:
                    continue
                g = by_key.get((path, member, section, target))
                names = list(g.names) if g is not None else [ops]
            if any(rules["noreturn"]["m"].match(n) for n in names):
                continue
            if g is not None:
                if g.key not in entered:
                    entered.add(g.key)
                    todo.append((g, True))
            elif any(rules["libc"]["m"].match(n) for n in names):
                counts[f.name]["transition " + mn + " " + names[0]] += 1
            else:
                bad[f.name][mn + " " + names[0] + " with the upper halves dirty"] += 1
    return bad, counts


# ---- builds

def build_env(rustflags, target_dir):
    """The environment of a build: without the variables that would change it unseen."""
    env = scrubbed_env()
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    env["CARGO_TARGET_DIR"] = target_dir
    return env


def check_source(msg, root):
    """Every crate that a build compiles comes from crates.io's registry under CARGO_HOME, but
    quadric-qruov and the driver, from their paths in the repository (no path override, patch or
    replaced source passes unseen)."""
    manifest = os.path.realpath(msg.get("manifest_path", ""))
    pid = msg.get("package_id", "")
    own = {os.path.realpath(os.path.join(root, "qruov", "Cargo.toml")),
           os.path.realpath(os.path.join(HERE, "driver", "Cargo.toml"))}
    # the package ids of cargo 1.77 and later (`<source>#<name>@<version>`) and the older form
    # (`<name> <version> (<source>)`)
    if manifest in own:
        ok = pid.startswith("path+file://") or "(path+file://" in pid
    else:
        home = os.environ.get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo")
        registry = os.path.join(os.path.realpath(home), "registry", "src") + os.sep
        ok = (pid.startswith(CRATES_IO + "#") or pid.endswith("(" + CRATES_IO + ")")) and (
            manifest.startswith(registry))
    if not ok:
        raise Abort("{} comes from {} ({}), not from crates.io's registry or this repository"
                    .format(msg["target"]["name"], manifest, pid))


def build(b, features, target_dir, jobs, policy):
    """Builds the driver, and returns what cargo reports for this build: the rlibs of the policy's
    crates, or with LTO the driver's static library."""
    rustflags = ["-C", "symbol-mangling-version=v0"]
    if b.get("cpu"):
        rustflags += ["-C", "target-cpu=" + b["cpu"]]
    lto = bool(b.get("lto"))
    cmd = ["cargo", "rustc" if lto else "build", "--release", "--locked",
           "--manifest-path", os.path.join(HERE, "driver", "Cargo.toml"),
           "--target", b["target"], "--message-format=json-render-diagnostics"]
    if lto:
        cmd += ["--lib", "--crate-type", "staticlib"]
    profile = dict(policy["profile"], **b.get("profile", {}))
    package_profile = dict(policy["package_profile"], **b.get("package_profile", {}))
    for key, value in policy["config"].items():
        cmd += ["--config", "{}={}".format(key, json.dumps(value))]
    for key, value in profile.items():
        cmd += ["--config", "profile.release.{}={}".format(key, json.dumps(value))]
    for package in ["*"] + policy["packages"]:
        for key, value in package_profile.items():
            cmd += ["--config", 'profile.release.package."{}".{}={}'.format(
                package, key, json.dumps(value))]
    if features:
        cmd += ["--features", features]
    if jobs:
        cmd += ["-j", str(jobs)]
    r = subprocess.run(cmd, env=build_env(rustflags, target_dir), stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise Abort("cargo failed: " + " ".join(cmd))
    crates = set(policy["crates"])
    want = policy["profile_reported"]
    out = []
    for line in r.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        check_source(msg, os.getcwd())
        if msg["target"]["name"] not in crates:
            continue
        got = {k: msg["profile"].get(k) for k in want}
        if got != want:
            raise Abort("{} was built with {}, not {}".format(msg["target"]["name"], got, want))
        if lto:
            out += [f for f in msg["filenames"] if f.endswith(".a")]
        else:
            out += [f for f in msg["filenames"] if f.endswith(".rlib")]
    names = ["libquadric_qruov_doit_driver.a"] if lto else [
        r"libquadric_qruov(-[0-9a-f]+)?\.rlib", r"libquadric_qruov_doit_driver(-[0-9a-f]+)?\.rlib"]
    for n in names:
        if not any(re.fullmatch(n, os.path.basename(p)) for p in out):
            raise Abort("cargo reported no " + n)
    return sorted(set(out)), profile


def check_workspace(root):
    """The driver must be a member of the workspace whose root is `root`, the repository's: in a
    workspace of its own its builds would depend on the directory of the repository."""
    meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline",
                           "--manifest-path", os.path.join(HERE, "driver", "Cargo.toml")],
                          "cargo metadata", scrubbed_env()))
    driver = os.path.realpath(os.path.join(HERE, "driver", "Cargo.toml"))
    ids = [p["id"] for p in meta["packages"] if os.path.realpath(p["manifest_path"]) == driver]
    if (os.path.realpath(meta["workspace_root"]) != os.path.realpath(root) or len(ids) != 1
            or ids[0] not in meta["workspace_members"]):
        raise Abort("the driver is not a member of the workspace at {} (its root: {})".format(
            root, meta["workspace_root"]))


def llvm_objdump():
    """The toolchain's llvm-objdump (the component llvm-tools)."""
    sysroot = run(["rustc", "--print", "sysroot"], "rustc", scrubbed_env()).strip()
    host = re.search(r"^host: (\S+)$", run(["rustc", "-vV"], "rustc", scrubbed_env()), re.M)
    if not host:
        raise Abort("rustc -vV names no host")
    tool = os.path.join(sysroot, "lib", "rustlib", host.group(1), "bin", "llvm-objdump")
    if not os.access(tool, os.X_OK):
        raise Abort("no {} (rustup component add llvm-tools)".format(tool))
    return tool


def disassemble(arch, tool, path):
    """The listing of `path`: on x86 with the raw bytes of each instruction on its line (for
    `evex_vpcmp`), on AArch64 without."""
    if arch == "x86":
        cmd = [tool, "-dr", "-M", "intel", "--insn-width=16"]
    else:
        cmd = [tool, "-dr", "--no-show-raw-insn"]
    return run(cmd + [path], "the disassembly")


def is_public(f, policy, features):
    def public(name):
        return any(e["m"].match(name)
                   and ("only_with" not in e or e["only_with"] in features.split(","))
                   for e in policy["public_functions"])
    return all(public(n) for n in f.names)


def reachable(funcs, syms_of, policy, features, arch):
    """The functions that the LTO build's roots reach, through the symbols that relocations name
    and through direct calls and branches to the start of another function of the same section
    (Mach-O keeps all code in one section, where the assembler resolves some calls itself), not
    through public functions or the boundary, and the number of those not followed."""
    by_key = {f.key: f for f in funcs}
    roots = set(policy["lto"]["roots"])
    todo = [f for f in funcs if roots & set(f.names)]
    found = set(n for f in todo for n in f.names)
    if not roots <= found:
        raise Abort("LTO roots not among the functions: " + ", ".join(sorted(roots - found)))
    seen = set(f.key for f in todo)
    out, stopped = [], 0
    while todo:
        f = todo.pop()
        if is_public(f, policy, features) or all(
                any(e["m"].match(n) for e in policy["lto"]["boundary"]) for n in f.names):
            stopped += 1
            continue
        out.append(f)
        path, member, section = f.key[0], f.key[1], f.key[2]
        for mn, ops, sym, *_ in f.insns:
            if sym:
                place = syms_of[path].resolve(member, sym)
                g = by_key.get((path,) + place) if place is not None else None
            else:
                target = direct_target(arch, mn, ops)
                g = by_key.get((path, member, section, target)) if target is not None else None
            if g is not None and g.key not in seen:
                seen.add(g.key)
                todo.append(g)
    return out, stopped


def applies(entry, b, ct):
    """Whether a required entry concerns build `b` with or without constant-time."""
    if b["name"] not in entry["builds"]:
        return False
    return entry.get("features", "both") in ("both", "constant-time" if ct else "default")


def audit(args, arch, tool, listed, policy, exceptions):
    builds = policy["builds"]
    if args.builds:
        keep = set(args.builds.split(","))
        builds = [b for b in builds if b["name"] in keep]
        if len(builds) != len(keep):
            raise Abort("unknown build in --builds: {}".format(
                keep - {b["name"] for b in policy["builds"]}))
    feature_sets = policy["features"] if args.features is None else args.features.split(",")
    classify = classify_x86 if arch == "x86" else classify_a64
    track = track_x86 if arch == "x86" else track_a64
    findings = 0
    recorded = collections.OrderedDict()
    audited_names = collections.OrderedDict()
    start = time.time()
    print("toolchain: " + run(["rustc", "-V"], "rustc", scrubbed_env()).strip())
    for b in builds:
        for features in feature_sets:
            label = b["name"] + ("/" + features if features else "/default")
            ct = "constant-time" in features.split(",")
            pinned = pinned_for(policy, b["name"])
            lto = bool(b.get("lto"))
            tdir = os.path.join(args.target_dir, arch, label.replace("/", "-"))
            t0 = time.time()
            if os.path.lexists(tdir):
                shutil.rmtree(tdir)  # an empty directory: no freshness by the times of files
            libs, profile = build(b, features, tdir, args.jobs, policy)
            funcs, syms_of = [], {}
            for lib in libs:
                syms_of[lib] = Symbols(tool, lib)
                funcs += functions(disassemble(arch, tool, lib), lib, arch, syms_of[lib], lto,
                                   profile["codegen-units"])
            if lto:
                audited, skipped = reachable(funcs, syms_of, policy, features, arch)
            else:
                audited = [f for f in funcs if not is_public(f, policy, features)]
                skipped = len(funcs) - len(audited)
            if not audited:
                raise Abort(label + ": no function audited")
            bad = collections.defaultdict(collections.Counter)
            seen = collections.defaultdict(list)
            counts = collections.defaultdict(collections.Counter)
            if arch == "x86":
                tbad, tcounts = vector_state(funcs, audited if lto else funcs, syms_of, policy)
                for name, c in tbad.items():
                    bad[name].update(c)
                for name, c in tcounts.items():
                    counts[name].update(c)
            for f in audited:
                states = register_states(f, arch, track)
                for (mn, ops, sym, _, rtype), regsym in zip(f.insns, states):
                    kind, what = classify(mn, ops, sym, rtype, regsym, listed, policy, ct,
                                          f.names, pinned)
                    if kind == "finding":
                        bad[f.name][what] += 1
                        if len(seen[f.name]) < 3:
                            seen[f.name].append("{} {}".format(mn, ops).strip())
                    elif kind == "count":
                        counts[f.name][what] += 1
            names = set(n for f in audited for n in f.names)
            if args.list_audited is not None:
                audited_names[label] = sorted(names)
            # every name of an entry, and for each of its patterns at least one name
            missing = []
            for e in policy["required"]:
                if applies(e, b, ct):
                    missing += ["{} ({})".format(n, e["what"]) for n in sorted(e["m"].exact)
                                if n not in names]
                    missing += ["/{}/ ({})".format(r.pattern, e["what"]) for r in e["m"].patterns
                                if not any(r.fullmatch(n) for n in names)]
            if missing and args.list_audited is None:
                raise Abort(label + ": required functions not among the audited: " +
                            ", ".join(missing))
            for n in missing:  # with --list-audited: findings, so that the run still fails
                print("  MISSING " + n)
                findings += 1
            got = {f: dict(sorted(c.items())) for f, c in sorted(counts.items())}
            if args.record:
                recorded[label] = got
            else:
                want = exceptions.get(label)
                if want is None:
                    raise Abort(label + ": no counts in the exceptions (record them)")
                for f in sorted(set(want) | set(got)):
                    if want.get(f) != got.get(f):
                        bad[f]["exceptions {} (recorded {})".format(
                            got.get(f, {}), want.get(f, {}))] += 1
            print("{:34s} {:4d} functions audited, {:4d} {}, {:3d} with findings ({:.0f} s)"
                  .format(label, len(audited), skipped, "not followed" if lto else "public",
                          len(bad), time.time() - t0))
            for func, c in sorted(bad.items()):
                findings += 1
                print("  FINDING {}: {}".format(func, ", ".join(
                    "{} x{}".format(k, v) for k, v in sorted(c.items()))))
                if args.verbose:
                    for insn in seen[func]:
                        print("    " + insn)
    if args.record:
        with open(args.record, "w") as f:
            json.dump(recorded, f, indent=1, sort_keys=False)
            f.write("\n")
        print("counts of the exceptions written to " + args.record)
    if args.list_audited is not None:
        with open(args.list_audited, "w") as f:
            json.dump(audited_names, f, indent=1)
            f.write("\n")
        print("the names of the audited functions written to " + args.list_audited)
    print("{} finding(s), {:.0f} s".format(findings, time.time() - start))
    return 1 if findings else 0


SELF_TEST = """
0000000000000000 <f>:
   0:\t{vex} vpdpwssd ymm0,ymm1,ymm2
   5:\t{evex} vpdpbusd zmm0{k1},zmm1,zmm2
   b:\t{vex}vpaddd ymm0,ymm1,ymm2
   f:\tlock add DWORD PTR [rax],0x1
  13:\tnotrack jmp rax
  15:\t(garbage)
\t?? a line of no known form
  16:\t{vex}
  17:\tvzeroupper
  1a:\tret

0000000000000020 <g>:
  20:\tvmovdqu ymm0,YMMWORD PTR [rdi]
  24:\tcall   70 <m>
  29:\tvzeroupper
  2c:\tmovdqu xmm1,XMMWORD PTR [rsi]
  30:\tret

0000000000000040 <h>:
  40:\tvmovdqu ymm0,YMMWORD PTR [rdi]
  44:\tmovdqu xmm1,XMMWORD PTR [rsi]
  48:\tvzeroupper
  4b:\tret

0000000000000050 <k>:
  50:\tvmovdqu ymm0,YMMWORD PTR [rdi]
  54:\tcall   59 <k+0x9>
\t\t\t55: R_X86_64_PLT32\tmemcpy-0x4
  59:\tcall   5e <k+0xe>
\t\t\t5a: R_X86_64_PLT32\t_RNvNtCs1_4core9panicking5panic-0x4
  5e:\tcall   63 <k+0x13>
\t\t\t5f: R_X86_64_PLT32\tfoo-0x4
  63:\tcall   70 <m>
  68:\tvzeroupper
  6b:\tret

0000000000000070 <m>:
  70:\tmovdqu xmm1,XMMWORD PTR [rsi]
  74:\tret

00000000000000a0 <q>:
  a0:\ttest   rdi,rdi
  a3:\tje     b0 <q+0x10>
  a5:\tvmovdqu ymm0,YMMWORD PTR [rsi]
  a9:\tjmp    rax
  ab:\tnop
  ac:\tnop    DWORD PTR [rax+0x0]
  b0:\tcall   b5 <q+0x15>
\t\t\tb1: R_X86_64_PLT32\tmemcpy-0x4
  b5:\tret

0000000000000080 <p>:
  80:\tvmovdqu ymm0,YMMWORD PTR [edi]
  84:\tcall   89 <p+0x9>
  89:\tpop    ebx
  8a:\tvzeroupper
  8d:\tret

00000000000000c0 <r>:
  c0:\tvmovdqu ymm0,YMMWORD PTR [rdi]
  c4:\tjne    ca <r+0xa>
\t\t\tc6: R_X86_64_PLT32\tfoo-0x4
  ca:\tvzeroupper
  cd:\tret

00000000000000e0 <s>:
  e0:\t62 f3 7d 48 1f c9 00 \tvpcmpeqd k1,zmm0,zmm1
  e7:\t62 f1 7d 48 76 c9 \tvpcmpeqd k1,zmm0,zmm1
  ed:\tc5 f5 76 c2 \tvpcmpeqd ymm0,ymm1,ymm2
  ed:\t62 f2 fd 48 29 c9 \tvpcmpeqq k1,zmm0,zmm1
  ed:\t62 f3 fd 48 1f c9 00 \tvpcmpeqq k1,zmm0,zmm1
  ed:\t62 f3 7d 48 3f c9 00 \tvpcmpeqb k1,zmm0,zmm1
  ed:\t62 f1 7d 48 66 c9 \tvpcmpgtd k1,zmm0,zmm1
  ed:\t90 \tvpcmpeqd k1,zmm0,zmm1
  ed:\tf3 48 ab \trep stos QWORD PTR es:[rdi],rax
  f0:\tf3 48 a5 \trep movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]
  f3:\tf3 a4 \trep movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]
  f5:\tf0 48 01 07 \tlock add QWORD PTR [rdi],rax
  f9:\tc5 f8 77 \tvzeroupper
  fc:\tc3 \tret
"""

# the registers and the types of relocations (x86, then AArch64): `t` calls through the GOT's
# entry of a symbol (allowed), through the contents of one (a finding), through a `lea` of one
# (allowed), and jumps through a table (a finding), `u` calls in code that no known path reaches (a
# landing pad) twice through a register loaded from the GOT there (allowed) and once through one
# it never loads (a finding), `v` keeps what the entry's code knows where such code jumps into it
# (allowed), `a` calls through `adrp` and `add` of a symbol (allowed) and through a `ldr` of the
# contents of one (a finding)
SELF_TEST_TRACK = """
0000000000000100 <t>:
 100:\t48 8b 05 00 00 00 00 \tmov    rax,QWORD PTR [rip+0x0]
\t\t\t103: R_X86_64_REX_GOTPCRELX\tfoo-0x4
 107:\tff d0 \tcall   rax
 109:\t48 8b 05 00 00 00 00 \tmov    rax,QWORD PTR [rip+0x0]
\t\t\t10c: R_X86_64_PC32\tdata-0x4
 110:\tff d0 \tcall   rax
 112:\t48 8d 05 00 00 00 00 \tlea    rax,[rip+0x0]
\t\t\t115: R_X86_64_PC32\tbar-0x4
 119:\tff d0 \tcall   rax
 11b:\tff 24 c5 00 00 00 00 \tjmp    QWORD PTR [rax*8+0x0]
\t\t\t11e: R_X86_64_32S\t.rodata

0000000000000200 <u>:
 200:\tc3 \tret
 201:\t4c 8b 3d 00 00 00 00 \tmov    r15,QWORD PTR [rip+0x0]
\t\t\t204: R_X86_64_GOTPCREL\tfree-0x4
 208:\t41 ff d7 \tcall   r15
 20b:\t41 ff d7 \tcall   r15
 20e:\t41 ff d6 \tcall   r14
 211:\tc3 \tret

0000000000000300 <v>:
 300:\t48 8b 05 00 00 00 00 \tmov    rax,QWORD PTR [rip+0x0]
\t\t\t303: R_X86_64_REX_GOTPCRELX\tfoo-0x4
 307:\tff d0 \tcall   rax
 309:\tc3 \tret
 30a:\t31 c0 \txor    eax,eax
 30c:\teb f9 \tjmp    307 <v+0x7>
"""
# i686 (position-independent): `w` reads the program counter inline (`call` to the next
# instruction, `pop`) and adds the table's offset two instructions later, in `esi`, then calls
# through a `lea` of a symbol off the table (R_386_GOTOFF, allowed), through the table's entry of a
# symbol in memory and in a register (R_386_GOT32X, allowed), through an immediate that may equal a
# function's start (a finding: no relocation names a symbol) and through an absolute immediate of
# a symbol (R_386_32 on a `mov`, a finding: no position-independent build has one). The tool reads
# relocatable objects, where every operand that names a symbol carries its relocation whatever
# register holds the table: it needs no search for that register, never takes an immediate for an
# address, and never sees R_386_RELATIVE, a relocation of linked files.
SELF_TEST_TRACK_I686 = """
00000100 <w>:
 100:\te8 00 00 00 00 \tcall   105 <w+0x5>
 105:\t5e \tpop    esi
 106:\t89 c1 \tmov    ecx,eax
 108:\t31 d2 \txor    edx,edx
 10a:\t81 c6 03 00 00 00 \tadd    esi,0x3
\t\t\t10c: R_386_GOTPC\t_GLOBAL_OFFSET_TABLE_
 110:\t8d 86 00 00 00 00 \tlea    eax,[esi+0x0]
\t\t\t112: R_386_GOTOFF\tfoo
 116:\tff d0 \tcall   eax
 118:\tff 96 00 00 00 00 \tcall   DWORD PTR [esi+0x0]
\t\t\t11a: R_386_GOT32X\tbar
 11e:\t8b 86 00 00 00 00 \tmov    eax,DWORD PTR [esi+0x0]
\t\t\t120: R_386_GOT32X\tbaz
 124:\tff d0 \tcall   eax
 126:\tb8 0d 5f 04 00 \tmov    eax,0x45f0d
 12b:\tff d0 \tcall   eax
 12d:\tb8 00 00 00 00 \tmov    eax,0x0
\t\t\t12e: R_386_32\tqux
 132:\tff d0 \tcall   eax
 134:\tc3 \tret
"""
SELF_TEST_TRACK_A64 = """
0000000000000000 <a>:
       0: \tadrp\tx8, 0x0 <a>
\t\t0000000000000000:  R_AARCH64_ADR_PREL_PG_HI21\tfoo
       4: \tadd\tx8, x8, #0x0
\t\t0000000000000004:  R_AARCH64_ADD_ABS_LO12_NC\tfoo
       8: \tblr\tx8
       c: \tadrp\tx9, 0x0 <a>
\t\t000000000000000c:  R_AARCH64_ADR_PREL_PG_HI21\tdata
      10: \tldr\tx9, [x9, #0x0]
\t\t0000000000000010:  R_AARCH64_LDST64_ABS_LO12_NC\tdata
      14: \tblr\tx9
"""


# known instructions as the parser gives them (mnemonic, operands, relocated symbol) and their class
# under the lists and policies of this directory (kind, label), without constant-time
CLASSES_X86 = [
    ("movsd", "xmm0,QWORD PTR [eax+0x8]", None, None, ("count", "move movsd")),
    ("movsd", "QWORD PTR [esp+ecx*1],xmm7", None, None, ("count", "move movsd")),
    ("movsd", "xmm0,xmm1", None, None, ("finding", "movsd_xmm (register to register)")),
    ("cmpsd", "xmm0,xmm1,0x8", None, None, ("finding", "cmpsd_xmm")),
    ("cmpsd", "xmm0,QWORD PTR [eax],0x1", None, None, ("finding", "cmpsd_xmm")),
    ("rep_movsd", "", None, None, (None, None)),
    ("rep_movsq", "", None, None, ("finding", "rep_movsq")),
    ("rep_stosq", "", None, None, ("finding", "rep_stosq")),
    ("add_lock", "QWORD PTR [rdi],rax", None, None, ("finding", "add_lock")),
    ("vpcmpd", "k1,zmm0,zmm1", None, None, ("finding", "vpcmpd")),
    ("vpcmpeqd", "k1,zmm0,zmm1", None, None, (None, None)),
    ("movss", "xmm0,DWORD PTR [rax]", None, None, (None, None)),
    ("vmovsd", "xmm0,QWORD PTR [rax]", None, None, (None, None)),
    ("vmovups", "ymm0,YMMWORD PTR [rdi]", None, None, ("count", "move vmovups")),
    ("vmovaps", "zmm1,zmm2", None, None, ("count", "move vmovaps")),
    ("vmovups", "zmm0{k1}{z},ZMMWORD PTR [rdi]", None, None, ("finding", "vmovups (masked)")),
    ("vmovaps", "ZMMWORD PTR [rdi]{k2},zmm1", None, None, ("finding", "vmovaps (masked)")),
    ("vmovdqu8", "zmm0{k1}{z},ZMMWORD PTR [rdi]", None, None, (None, None)),
    ("vxorps", "xmm0,xmm0,xmm0", None, None, ("count", "zeroing vxorps")),
    ("vxorps", "zmm0{k1}{z},zmm0,zmm0", None, None, ("finding", "vxorps (not zeroing)")),
    ("div", "rcx", None, None, ("count", "division div")),
    ("call", "5 <t+0x5>", "__udivdi3", "R_386_PLT32", ("count", "division call __udivdi3")),
    ("jmp", "5 <t+0x5>", "__umoddi3", "R_386_PLT32", ("count", "division jmp __umoddi3")),
    ("jne", "5 <t+0x5>", "__udivti3", "R_X86_64_PLT32", ("count", "division jne __udivti3")),
    ("call", "QWORD PTR [rip+0x0]", "__divti3", "R_X86_64_GOTPCRELX",
     ("count", "division call __divti3")),
    ("call", "QWORD PTR [rip+0x0]", "foo", "R_X86_64_GOTPCRELX", (None, None)),
    ("call", "QWORD PTR [rip+0x0]", "fptr", "R_X86_64_PC32", ("finding", "indirect call")),
    ("jmp", "QWORD PTR [rax*8+0x0]", ".rodata", "R_X86_64_32S",
     ("finding", "indirect jmp through a table")),
    ("call", "5 <t+0x5>", "foo", "R_X86_64_PLT32", (None, None)),
    ("call", "rax", None, None, ("finding", "indirect call")),
]
CLASSES_A64 = [
    ("mrs", "x8, DIT", None, None, ("count", "system mrs")),
    ("msr", "DIT, #0x1", None, None, ("count", "system msr")),
    ("msr", "DIT, x19", None, None, ("count", "system msr")),
    ("mrs", "x8, TPIDR_EL0", None, None, ("finding", "mrs x8, TPIDR_EL0")),
    ("msr", "NZCV, x0", None, None, ("finding", "msr NZCV, x0")),
    ("add", "z0.s, z1.s, z2.s", None, None, ("finding", "SVE or SME add")),
    ("ld1w", "{ z0.s }, p0/z, [x0]", None, None, ("finding", "SVE or SME ld1w")),
    ("mov", "z0.d, p0/m, x1", None, None, ("finding", "SVE or SME mov")),
    ("ldr", "z1, [x0]", None, None, ("finding", "SVE or SME ldr")),
    ("ptrue", "p0.s", None, None, ("finding", "SVE or SME ptrue")),
    ("zero", "{za}", None, None, ("finding", "SVE or SME zero")),
    ("add", "x0, x1, x2", None, None, (None, None)),
    ("add", "v0.4s, v1.4s, v2.4s", None, None, (None, None)),
    ("mov", "x0, x1", None, None, (None, None)),
    ("prfm", "pldl1keep, [x0]", None, None, ("finding", "prfm")),
    ("csel", "x0, x1, x2, pl", None, None, (None, None)),
    ("udiv", "x0, x1, x2", None, None, ("count", "division udiv")),
    ("bl", "0x0 <ltmp0>", "__udivti3", "R_AARCH64_CALL26", ("count", "division bl __udivti3")),
    ("b", "0x0 <ltmp0>", "___udivti3", "ARM64_RELOC_BRANCH26", ("count", "division b ___udivti3")),
    ("bl", "0x0 <ltmp0>", "foo", "R_AARCH64_CALL26", (None, None)),
    ("fmov", "s1, w10", None, None, ("count", "fmov to vector")),
]
# the pins of the policy's processors: each instruction in the build named, its class there
CLASSES_X86_PINNED = [
    ("core2", "rep_movsq", "", ("count", "processor rep_movsq")),
    ("core2", "rep_stosq", "", ("finding", "rep_stosq")),
    ("core2", "vpcomltw", "xmm0,xmm1,xmm2", ("finding", "vpcomltw")),
    ("bdver2", "vpcomltw", "xmm0,xmm1,xmm2", ("count", "processor vpcomltw")),
    ("bdver2", "vpcomnequb", "xmm0,xmm1,xmm2", ("count", "processor vpcomnequb")),
    ("bdver2", "vpmacsdd", "xmm0,xmm1,xmm2,xmm0", ("count", "processor vpmacsdd")),
    ("bdver2", "vpmadcswd", "xmm0,xmm1,xmm2,xmm0", ("count", "processor vpmadcswd")),
    ("bdver2", "vpperm", "xmm0,xmm1,xmm2,xmm3", ("count", "processor vpperm")),
    ("bdver2", "vpcmov", "xmm0,xmm1,xmm2,xmm3", ("count", "processor vpcmov")),
    ("bdver2", "vpshlq", "xmm0,xmm1,xmm2", ("count", "processor vpshlq")),
    ("bdver2", "rep_movsq", "", ("finding", "rep_movsq")),
    ("bdver2", "extrq", "xmm0,0x10,0x0", ("finding", "extrq")),
    ("bdver2", "vandps", "ymm0,ymm1,ymm2", ("finding", "vandps")),
    ("bdver2", "vpaddw", "xmm0,xmm1,xmm2", (None, None)),
    ("amdfam10", "extrq", "xmm0,0x10,0x0", ("finding", "extrq")),
    ("sandybridge", "vorps", "ymm0,ymm1,ymm2", ("finding", "vorps")),
    ("x86-64", "rep_movsq", "", ("finding", "rep_movsq")),
    ("x86-64", "vpcomltw", "xmm0,xmm1,xmm2", ("finding", "vpcomltw")),
]


def classes_test():
    """The classes of the known instructions above: [(instruction, got, want)] that differ."""
    wrong = []
    for arch, cases in (("x86", CLASSES_X86), ("aarch64", CLASSES_A64)):
        if arch == "x86":
            listed = load_list(os.path.join(HERE, "intel-doit-list.txt"), 500, "Intel's 594")
            policy = load_policy(os.path.join(HERE, "policy.json"))
            classify = classify_x86
        else:
            listed = load_list(os.path.join(HERE, "arm-dit-list.txt"), 500, "Arm's 541")
            policy = load_policy(os.path.join(HERE, "policy-aarch64.json"))
            classify = classify_a64
        for mn, ops, sym, rtype, want in cases:
            got = classify(mn, ops, sym, rtype, {}, listed, policy, False, ["t"])
            if got != want:
                wrong.append(("{} {} {}".format(mn, ops, sym or "").strip(), got, want))
        if arch == "x86":
            for build, mn, ops, want in CLASSES_X86_PINNED:
                for ct in (False, True):
                    got = classify(mn, ops, None, None, {}, listed, policy, ct, ["t"],
                                   pinned_for(policy, build))
                    if got != want:
                        wrong.append(("{}: {} {}".format(build, mn, ops).strip(), got, want))
    # the registers along a function, with the types of the relocations
    for arch, listing, want in (
            ("x86", SELF_TEST_TRACK, ["indirect call", "indirect jmp through a table",
                                      "indirect call"]),
            ("x86", SELF_TEST_TRACK_I686, ["indirect call", "indirect call"]),
            ("aarch64", SELF_TEST_TRACK_A64, ["indirect blr"])):
        listed = load_list(os.path.join(HERE, "intel-doit-list.txt" if arch == "x86"
                                        else "arm-dit-list.txt"), 500, "the list")
        policy = load_policy(os.path.join(HERE, "policy.json" if arch == "x86"
                                          else "policy-aarch64.json"))
        classify, track = ((classify_x86, track_x86) if arch == "x86"
                           else (classify_a64, track_a64))
        found = []
        for f in parse(listing, "self-test", arch)[0]:
            for (mn, ops, sym, _, rtype), regsym in zip(f.insns, register_states(f, arch, track)):
                kind, what = classify(mn, ops, sym, rtype, regsym, listed, policy, False, ["t"])
                if kind == "finding":
                    found.append(what)
        if found != want:
            wrong.append((arch + " registers", found, want))
    return wrong


def self_test():
    """The parser and the dataflow of the transitions on a listing of known lines, and the classes
    of known instructions: exit 0 when they read them as they must."""
    funcs, _ = parse(SELF_TEST, "self-test", "x86")
    got = {f.header: [i[0] for i in f.insns] for f in funcs}
    want = {"f": ["vpdpwssd", "vpdpbusd", "vpaddd", "add_lock", "jmp", "(unparsed)", "(unparsed)",
                  "(unparsed)", "vzeroupper", "ret"],
            "g": ["vmovdqu", "call", "vzeroupper", "movdqu", "ret"],
            "h": ["vmovdqu", "movdqu", "vzeroupper", "ret"],
            "k": ["vmovdqu", "call", "call", "call", "call", "vzeroupper", "ret"],
            "m": ["movdqu", "ret"],
            "p": ["vmovdqu", "call", "pop", "vzeroupper", "ret"],
            "q": ["test", "je", "vmovdqu", "jmp", "nop", "nop", "call", "ret"],
            "r": ["vmovdqu", "jne", "vzeroupper", "ret"],
            "s": ["vpcmpd", "vpcmpeqd", "vpcmpeqd", "vpcmpeqq", "vpcmpq", "vpcmpb", "vpcmpgtd",
                  "vpcmpeqd_of_unknown_encoding", "rep_stosq", "rep_movsq", "rep_movsb", "add_lock",
                  "vzeroupper", "ret"]}
    ok = got == want
    trans = {f.header: dict(transitions(f)[0]) for f in funcs}
    want_t = {"f": {"indirect jmp with the upper halves dirty": 1},
              "g": {},
              "h": {"legacy SSE movdqu with the upper halves dirty": 1},
              "k": {}, "m": {}, "p": {}, "q": {"indirect jmp with the upper halves dirty": 1},
              "r": {}, "s": {}}
    ok = ok and trans == want_t

    # the calls followed: m entered dirty from k, memcpy counted, the panic let be, foo a finding
    # from k's call and from r's conditional jump
    class FakeSymbols:
        undefined = {"memcpy": "memcpy", "foo": "foo",
                     "_RNvNtCs1_4core9panicking5panic": "core::panicking::panic"}
        names = {}

        def resolve(self, member, name):
            return None

    for i, f in enumerate(funcs):
        f.key = ("self-test", None, ".text", f.key[3])
        f.names = [f.header]
        f.name = f.header
    policy = {"jump_tables": {"names": []}, "transitions": {
        "noreturn": {"m": Names({"patterns": ["core::panicking::.*"]})},
        "libc": {"m": Names({"names": ["memcpy"]})}}}
    bad, counts = vector_state(funcs, funcs, {"self-test": FakeSymbols()}, policy)
    want_bad = {"f": {"indirect jmp with the upper halves dirty": 1},
                "h": {"legacy SSE movdqu with the upper halves dirty": 1},
                "k": {"call foo with the upper halves dirty": 1},
                "m": {"legacy SSE movdqu with the upper halves dirty": 1},
                "q": {"indirect jmp with the upper halves dirty": 1},
                "r": {"jne foo with the upper halves dirty": 1}}
    got_bad = {k: dict(v) for k, v in bad.items() if v}
    got_counts = {k: dict(v) for k, v in counts.items() if v}
    ok = ok and got_bad == want_bad and got_counts == {"k": {"transition call memcpy": 1}}
    trans = (trans, got_bad, got_counts)
    wrong = classes_test()
    ok = ok and not wrong
    print("self-test: " + ("ok" if ok else "FAILED\n  parsed {}\n  transitions {}\n  classes {}"
                           .format(got, trans, wrong)))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--aarch64", action="store_true",
                    help="audit the AArch64 builds against Arm's list (default: x86, Intel's)")
    ap.add_argument("--builds", help="comma-separated names of builds of the policy (default: all)")
    ap.add_argument("--features",
                    help="comma-separated feature sets, '' the default (default: the policy's)")
    ap.add_argument("--target-dir", default="target/doit", help="where the builds go")
    ap.add_argument("--jobs", type=int, default=0)
    ap.add_argument("--record", metavar="FILE",
                    help="write the counts of the exceptions to FILE instead of comparing them")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show up to three instructions of each finding")
    ap.add_argument("--force-host", action="store_true",
                    help="run the x86 audit on a host other than x86-64 Linux (its objdump may "
                    "print otherwise)")
    ap.add_argument("--list-audited", metavar="FILE",
                    help="write the names of the audited functions of each build to FILE (for the "
                    "policy's required entries), a missing required one a finding, not an abort")
    ap.add_argument("--toolchain",
                    help="a toolchain of rustup's for every command (default: rustup's default for "
                    "the directory, RUSTUP_TOOLCHAIN being dropped)")
    ap.add_argument("--self-test", action="store_true",
                    help="check the parser, the dataflow of the transitions and the classes of "
                    "known instructions")
    args = ap.parse_args()
    global TOOLCHAIN
    TOOLCHAIN = args.toolchain
    if args.self_test:
        try:
            return 0 if self_test() == 0 else 2
        except Exception:  # a broken tool, as a failed test
            traceback.print_exc()
            return 2
    arch = "aarch64" if args.aarch64 else "x86"
    try:
        if arch == "x86" and not args.force_host and not (
                platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")):
            raise Abort("the host is {} {}, not x86-64 Linux (--force-host to run anyway)"
                        .format(platform.system(), platform.machine()))
        check_workspace(os.getcwd())
        if arch == "x86":
            tool = "objdump"
            listed = load_list(os.path.join(HERE, "intel-doit-list.txt"), 500, "Intel's 594")
            policy = load_policy(os.path.join(HERE, "policy.json"))
            exceptions_file = "exceptions.json"
        else:
            tool = llvm_objdump()
            listed = load_list(os.path.join(HERE, "arm-dit-list.txt"), 500, "Arm's 541")
            policy = load_policy(os.path.join(HERE, "policy-aarch64.json"))
            exceptions_file = "exceptions-aarch64.json"
        exceptions = {}
        if not args.record:
            with open(os.path.join(HERE, exceptions_file)) as f:
                exceptions = json.load(f)
        return audit(args, arch, tool, listed, policy, exceptions)
    except Abort as e:
        sys.stderr.write("audit: {}\n".format(e))
        return 2
    except Exception:  # a failure of the tool itself must not pass for a finding or for success
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())
