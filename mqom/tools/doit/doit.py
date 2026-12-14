#!/usr/bin/env python3
"""The instruction audit of quadric-mqom against Intel's list of data-operand-independent-timing
instructions (intel-doit.txt), for every build that policy.json names (target, target CPU,
features, memory mode).

For each build it compiles a small program (written to a temporary directory) that calls every
operation of the crate on secrets, in release with line tables, disassembles it (objdump), takes
every function that holds code of the crate's sources (by the line tables, so the callers that the
crate's code is inlined into count too) and every function those reach by calls, and checks each
of their instructions: on Intel's list, or an allowed class of policy.json (control flow, no-ops,
moves and zeroing idioms), or an exception of policy.json (the place of the instruction in the
crate's sources, `file:fn`, or for an instruction with no line in the crate the exact name of the
function that holds it, each exception with its reason). The number of instructions that each
exception allows in each build is pinned in doit.lock.json: a change is a finding too, until a
reviewer accepts it with `--bless`.

Exit status: 0 when every build is clean, 1 on a finding, 2 when the audit itself fails (a build,
a tool, a toolchain other than the stable release of --toolchain, a dependency resolved otherwise
than Cargo.lock has it or built from elsewhere than Cargo's cache of crates.io, a build that
policy.json names no required functions for, a function that must be audited and is not, a build
with nothing audited, a host other than x86-64 Linux).

Standard library only (Python 3.11 or later, for tomllib). Runs on x86-64 Linux (binutils of the
host disassemble the programs), and needs rustup's toolchain 1.100.1 (with the targets of
policy.json, and for i686-unknown-linux-gnu a C toolchain that links 32-bit programs: gcc-multilib,
or --i686-link-arg for a 32-bit C library elsewhere), objdump, addr2line and readelf on the PATH.
The builds take a clean environment: no variable of Cargo's but CARGO_HOME, no RUSTFLAGS, RUSTC_*,
wrapper or toolchain of the caller (the tool passes its own flags and RUSTUP_TOOLCHAIN), rustc from
the PATH and the release profile pinned by --config, for every package of the program too (against
`[profile.release.package.*]` of a configuration file), and the versions of Cargo.lock: a build
that resolves any other version or source, or builds a package from elsewhere, stops the audit.
Compiles only: the programs never run, so the host needs none of the instructions. From the
repository's root:

    python3 mqom/tools/doit/doit.py --jobs 4           # every build of policy.json
    python3 mqom/tools/doit/doit.py --cpu znver4 --features constant-time --mode low
    python3 mqom/tools/doit/doit.py --jobs 4 --bless   # pin the exceptions' counts anew

With --aarch64 it checks the AArch64 builds of policy.json instead (aarch64-apple-darwin and
aarch64-unknown-linux-gnu, constant-time, both memory modes), compile only: the library's release
build (its assembly, a file for each of its 16 codegen units, with the processor's paths and with
the portable cfg), every function of it, and the driver as a static library with one codegen unit
and fat LTO, the functions its exported entry reaches; each instruction against arm-dit.txt (Arm's
data-independent-time instructions), with the same kinds of classes, exceptions and pinned counts.
"""

import argparse
import bisect
import concurrent.futures
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import tomllib
except ImportError:  # Python before 3.11
    tomllib = None

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(os.path.dirname(HERE))  # mqom/
LOCK = os.path.join(HERE, "doit.lock.json")


class ToolError(Exception):
    """The audit could not be carried out (exit status 2)."""


DRIVER_MAIN = r'''//! The program that mqom/tools/doit compiles (never runs): every operation of
//! quadric-mqom on secrets, so that the audit sees their code as a program built with the
//! same flags would.
use quadric_mqom::rand_core::{Infallible, TryCryptoRng, TryRng};
use quadric_mqom::{KeyPair, Params, PreSignature, SecretKey, keygen, keygen_from_randomness};
use std::hint::black_box;
use zeroize::Zeroize;

/// A deterministic generator, enough for a program that only gets compiled.
struct Counter(u64);

impl TryRng for Counter {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for b in dest {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl TryCryptoRng for Counter {}

fn main() {
    let mut rng = Counter(black_box(1));
    let msg = black_box([0x42u8; 32]);
    for p in Params::ALL {
        let pair: KeyPair = keygen(p, &mut rng);
        let sig = pair.secret.sign(&msg, &mut rng).unwrap();
        black_box(sig.to_bytes());
        let pre = pair.secret.pre_sign(&mut rng);
        let bytes = pre.to_bytes();
        let pre = PreSignature::from_bytes(p, &bytes).unwrap();
        black_box(pair.secret.finalize_sign(pre, &msg).unwrap());
        let enc = pair.secret.to_bytes();
        let mut sk = SecretKey::from_bytes(p, &enc).unwrap();
        black_box(sk == pair.secret);
        black_box(sk != black_box(&pair).secret);
        let x = vec![black_box(7u8); p.sk_bytes() - p.pk_bytes()];
        let mseed = vec![black_box(9u8); 2 * p.security_bits() / 8];
        let pair2 = keygen_from_randomness(p, &x, &mseed).unwrap();
        let seed = vec![black_box(3u8); p.security_bits() / 8];
        black_box(pair2.secret.sign_with_randomness(&msg, &seed, &seed).unwrap());
        black_box(pair2.secret.pre_sign_with_randomness(&seed, &seed, &[5u8; 32]).unwrap());
        black_box(pair2.secret.clone());
        black_box(pair2.clone());
        sk.zeroize();
        black_box(&sk);
    }
}
'''

# The release profile as Cargo's defaults have it, but with line tables, and rustc from the PATH:
# pinned against a configuration file or variables that would change the audited build.
PROFILE = [
    "profile.release.opt-level=3",
    'profile.release.debug="line-tables-only"',
    'profile.release.split-debuginfo="off"',
    "profile.release.debug-assertions=false",
    "profile.release.overflow-checks=false",
    "profile.release.lto=false",
    'profile.release.panic="unwind"',
    "profile.release.incremental=false",
    "profile.release.codegen-units=16",
    'profile.release.strip="none"',
    'build.rustc="rustc"',
]
# The same settings for each package of the program by name (and `"*"`), which a configuration
# file's [profile.release.package.<name>] would otherwise override for that package.
PACKAGE_PROFILE = [
    "opt-level=3",
    'debug="line-tables-only"',
    'split-debuginfo="off"',
    "debug-assertions=false",
    "overflow-checks=false",
    "incremental=false",
    "codegen-units=16",
]


def load_policy(path=None):
    with open(path or os.path.join(HERE, "policy.json")) as f:
        policy = json.load(f)
    with open(os.path.join(HERE, "intel-doit.txt")) as f:
        listed = {line.strip() for line in f if line.strip() and not line.startswith("#")}
    return policy, listed


def run(cmd, **kw):
    """A tool's output. Its failure is the audit's (exit status 2)."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True, **kw).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        err = getattr(e, "stderr", "") or ""
        raise ToolError(f"{' '.join(cmd[:3])} failed: {e}\n{err[-2000:]}") from e


# the toolchain of the counts in doit.lock.json (--toolchain), which the builds take by rustup
TOOLCHAIN = ["1.100.1"]


def clean_env(extra):
    """The caller's environment without Cargo's variables (CARGO_HOME aside), the compiler's flags,
    wrappers and switches (`RUSTC_BOOTSTRAP`, Cargo's `__CARGO_*` overrides of the release channel),
    and the caller's choice of toolchain: the tool's (`RUSTUP_TOOLCHAIN`, --toolchain), plus
    `extra`."""
    drop = {"RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC", "RUSTDOC", "RUSTUP_TOOLCHAIN"}
    env = {k: v for k, v in os.environ.items()
           if k not in drop and not k.startswith(("RUSTC_", "RUSTDOC_", "__CARGO"))
           and not (k.startswith("CARGO_") and k != "CARGO_HOME")}
    # empty, these override a wrapper of a configuration file (build.rustc-wrapper)
    env.update({"RUSTC_WRAPPER": "", "RUSTC_WORKSPACE_WRAPPER": "",
                "RUSTUP_TOOLCHAIN": TOOLCHAIN[0]})
    env.update(extra)
    return env


def check_toolchain():
    """rustc and cargo of the tool's environment: the release of --toolchain, a stable one (a
    nightly or beta compiler, or one that takes unstable options, would build another code)."""
    for tool in ("rustc", "cargo"):
        out = run([tool, "-vV"], env=clean_env({}))
        release = re.search(r"^release: (\S+)$", out, re.M)
        if not release:
            raise ToolError(f"{tool} -vV gives no release")
        if re.search(r"nightly|beta|dev", release.group(1)) or (
                re.fullmatch(r"\d+\.\d+\.\d+", TOOLCHAIN[0])
                and release.group(1) != TOOLCHAIN[0]):
            raise ToolError(f"{tool} is release {release.group(1)}, not the stable "
                            f"{TOOLCHAIN[0]} of --toolchain (the counts of doit.lock.json belong "
                            "to it)")



def repo_lock():
    path = os.path.join(os.path.dirname(CRATE), "Cargo.lock")
    if not os.path.exists(path):
        raise ToolError(f"no Cargo.lock at {path}: the audit takes the repository's versions")
    return path


def lock_packages(path):
    """{(name, version, source, checksum)} of a Cargo.lock."""
    if tomllib is None:
        raise ToolError("Python 3.11 or later is needed (tomllib)")
    with open(path, "rb") as f:
        lock = tomllib.load(f)
    return {(p["name"], p["version"], p.get("source"), p.get("checksum"))
            for p in lock.get("package", [])}


def write_driver(workdir, features, staticlib=False):
    """The driver's package: a program, or for the AArch64 builds (compiled only, no linker) a
    static library whose exported `mqom_doit` runs the program's `main`."""
    os.makedirs(os.path.join(workdir, "src"), exist_ok=True)
    feats = ", ".join(f'"{f}"' for f in features)
    lib = '[lib]\npath = "src/lib.rs"\ncrate-type = ["staticlib"]\n\n' if staticlib else ""
    with open(os.path.join(workdir, "Cargo.toml"), "w") as f:
        f.write(
            '[package]\nname = "mqom-doit-driver"\nversion = "0.0.0"\nedition = "2024"\n'
            f'publish = false\n\n{lib}[workspace]\n\n[dependencies]\n'
            f'quadric-mqom = {{ path = "{CRATE}", features = [{feats}] }}\n'
            'zeroize = { version = "1", default-features = false }\n\n'
            '[lints.rust.unexpected_cfgs]\nlevel = "allow"\n'
        )
    with open(os.path.join(workdir, "src", "lib.rs" if staticlib else "main.rs"), "w") as f:
        f.write(DRIVER_MAIN)
        if staticlib:
            f.write('\n/// The entry that the static library exports.\n#[unsafe(no_mangle)]\n'
                    'pub extern "C" fn mqom_doit() {\n    main();\n}\n')
    shutil.copy(repo_lock(), os.path.join(workdir, "Cargo.lock"))


def profile_pins(variant=None):
    """--config arguments: the release profile (with a variant's settings, such as fat LTO), then
    its settings for every package of Cargo.lock by name (by name@version where the lock has two
    versions), the program and "*"."""
    settings = (variant or {}).get("settings", {})
    args = []
    for p in PROFILE:
        key = p.split("=")[0].removeprefix("profile.release.")
        if key in settings:
            p = f"profile.release.{key}={json.dumps(settings[key])}"
        args += ["--config", p]
    names = {}
    for name, version, _, _ in lock_packages(repo_lock()):
        names.setdefault(name, []).append(version)
    specs = ['"*"', '"mqom-doit-driver"']
    for name, versions in sorted(names.items()):
        specs += [f'"{name}"'] if len(versions) == 1 else [f'"{name}@{v}"' for v in versions]
    for spec in specs:
        for setting in PACKAGE_PROFILE:
            key = setting.split("=")[0]
            if key in settings:
                setting = f"{key}={json.dumps(settings[key])}"
            args += ["--config", f"profile.release.package.{spec}.{setting}"]
    return args


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def check_sources(workdir):
    """Every package of the program from where Cargo.lock says it is, as Cargo resolves it with the
    configuration files that apply: a package of crates.io from Cargo's cache of crates.io, and no
    path package but the driver and the crate. A source replacement or a path override of a
    configuration file, which Cargo.lock does not show, stops the audit."""
    meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--frozen"], cwd=workdir,
                          env=clean_env({})))
    home = os.path.realpath(os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo"))
    cache = re.compile(re.escape(os.path.join(home, "registry", "src")) +
                       r"/index\.crates\.io-[0-9a-f]+/[^/]+/Cargo\.toml")
    paths = {os.path.realpath(os.path.join(workdir, "Cargo.toml")),
             os.path.realpath(os.path.join(CRATE, "Cargo.toml"))}
    for pkg in meta["packages"]:
        where = os.path.realpath(pkg["manifest_path"])
        if pkg["source"] is None and where in paths:
            continue
        if pkg["source"] == CRATES_IO and cache.fullmatch(where):
            continue
        raise ToolError(f"{pkg['name']} {pkg['version']} is built from {where} (source "
                        f"{pkg['source']}), not where Cargo.lock has it")


def build(workdir, target, cpu, mode, target_dir, variant=None, link_args=()):
    # the names of policy.json are v0 symbols as objdump demangles them (`rows::<1>`)
    flags = f"-C target-cpu={cpu} -C symbol-mangling-version=v0"
    if mode == "low":
        flags += ' --cfg quadric_mqom_memory="low"'
    # arguments of the link only (where the 32-bit C library is): the code is the same
    if target.startswith("i686-"):
        flags += "".join(f" -C link-arg={a}" for a in link_args)
    # the repository's Cargo.lock, to which cargo adds the program's own entry (no --locked),
    # then checked: every package of the program as the repository's lock has it
    cmd = ["cargo", "build", "--release", "--quiet", "--target", target] + profile_pins(variant)
    env = clean_env({"RUSTFLAGS": flags, "CARGO_TARGET_DIR": target_dir})
    out = subprocess.run(cmd, cwd=workdir, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise ToolError(f"build failed ({target} {cpu} {mode}):\n{out.stderr[-3000:]}")
    ours = lock_packages(repo_lock())
    other = {p for p in lock_packages(os.path.join(workdir, "Cargo.lock"))
             if p[0] != "mqom-doit-driver"} - ours
    if other:
        raise ToolError(f"build {target} {cpu} {mode} resolved packages that Cargo.lock does not "
                        f"have: {sorted(other, key=str)}")
    check_sources(workdir)
    return os.path.join(target_dir, target, "release", "mqom-doit-driver")


# an instruction: its address, its prefixes (objdump's pseudo-prefixes such as `{vex}` among them),
# its mnemonic (whole: followed by a space or the end of the line, so that `mov.s` is no `MOV`) and
# operands
INSN = re.compile(
    r"^\s+([0-9a-f]+):\s+((?:(?:rep|repz|repnz|repe|repne|lock|notrack|bnd|data16|addr32"
    r"|cs|ds|ss|es|fs|gs|xacquire|xrelease|rex(?:\.[WRXB]+)?"
    r"|\{(?:vex|vex2|vex3|evex|disp8|disp32|load|store)\})\s+)*)([a-z][a-z0-9]*|\(bad\))(?=\s|$)"
    r"\s*(.*)$"
)
# Intel's list names instructions as XED does, where MOVSD and CMPSD are the string instructions
# (objdump prints them `movs` and `cmps` with the size in the operands) and the SSE2 scalar
# double-precision move and compare are MOVSD_XMM and CMPSD_XMM: objdump's `movsd` and `cmpsd` on
# vector registers take those names
XMM_NAMES = {"MOVSD": "MOVSD_XMM", "CMPSD": "CMPSD_XMM"}
VECTOR_REG = re.compile(r"\b[xyz]mm\d+\b")
# compares into a mask register that binutils may print under the names of other instructions,
# which the list names: EVEX's VPCMP{B,W,D,Q} of predicate 0 as `vpcmpeq{b,w,d,q}` (the
# greater-than forms are read the same way)
EVEX_ALIASED = {"VPCMPEQB", "VPCMPEQW", "VPCMPEQD", "VPCMPEQQ", "VPCMPGTB", "VPCMPGTW",
                "VPCMPGTD", "VPCMPGTQ"}
# (EVEX map, opcode): XED's name, or its names for EVEX.W 0 and 1 (Intel SDM: 66 0F 74, 75, 76,
# 64, 65, 66, 66 0F38 29, 37, 66 0F3A 3F, 3E, 1F, 1E)
EVEX_COMPARES = {(1, 0x74): "VPCMPEQB", (1, 0x75): "VPCMPEQW", (1, 0x76): "VPCMPEQD",
                 (2, 0x29): "VPCMPEQQ", (1, 0x64): "VPCMPGTB", (1, 0x65): "VPCMPGTW",
                 (1, 0x66): "VPCMPGTD", (2, 0x37): "VPCMPGTQ",
                 (3, 0x3F): ("VPCMPB", "VPCMPW"), (3, 0x3E): ("VPCMPUB", "VPCMPUW"),
                 (3, 0x1F): ("VPCMPD", "VPCMPQ"), (3, 0x1E): ("VPCMPUD", "VPCMPUQ")}


def evex_compare(raw):
    """XED's name of the EVEX compare whose bytes start `raw` (after segment and address-size
    prefixes), or None for any other instruction."""
    i = 0
    while i < len(raw) and raw[i] in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x67):
        i += 1
    if len(raw) < i + 5 or raw[i] != 0x62:
        return None
    name = EVEX_COMPARES.get((raw[i + 1] & 0x07, raw[i + 4]))
    return name[raw[i + 2] >> 7] if isinstance(name, tuple) else name
# any line of an instruction's address: one the pattern above does not read is a finding
ADDR_LINE = re.compile(r"^\s+([0-9a-f]+):\s+(.*)$")
FUNC = re.compile(r"^([0-9a-f]+) <(.*)>:$")
LINE = re.compile(r"^(/\S+):(\d+)(?: \(discriminator \d+\))?$")
DIRECT = re.compile(r"^([0-9a-f]+) <")
SLOT = re.compile(r"\[rip\+0x[0-9a-f]+\]\s+#\s+([0-9a-f]+)")
# a call through a register, or through a stack slot (a GOT address the compiler spilled)
INDIRECT = re.compile(r"^(?:[re]?[a-z0-9]+|[QD]WORD PTR \[[re][sb]p(?:[+-]0x[0-9a-f]+)?\])$")
GOT_LOAD = re.compile(r"^([a-z0-9]+),QWORD PTR \[rip\+0x[0-9a-f]+\]\s+#\s+([0-9a-f]+)")
RELOC = re.compile(
    r"^([0-9a-f]+)\s+[0-9a-f]+\s+(R_X86_64_\w+|R_386_\w+)"
    r"\s+(?:([0-9a-f]+)\s+(\S+)(?:\s+\+\s+\w+)?|([0-9a-f]+))?\s*$"
)


def got_slots(binary):
    """{slot address: callee} for the program's GOT (x86-64): the address of one of its own
    functions (`R_X86_64_RELATIVE`) or the name of a symbol of another library (`GLOB_DAT`,
    `JUMP_SLOT`), for slots in `.got` and `.got.plt` or in the memory that is read-only after the
    relocation (`PT_GNU_RELRO`) only: a relocated word of writable data may change at run time."""
    ranges = [(a, a + size) for n, a, _, size in sections(binary) if n in (".got", ".got.plt")]
    for line in run(["readelf", "-lW", binary]).splitlines():
        m = re.match(r"^\s*GNU_RELRO\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x[0-9a-f]+"
                     r"\s+0x([0-9a-f]+)", line)
        if m:
            ranges.append((int(m.group(1), 16), int(m.group(1), 16) + int(m.group(2), 16)))
    slots = {}
    for line in run(["readelf", "-rW", binary]).splitlines():
        m = RELOC.match(line.strip())
        if not m:
            continue
        slot, kind = int(m.group(1), 16), m.group(2)
        if not any(lo <= slot < hi for lo, hi in ranges):
            continue
        if kind == "R_X86_64_RELATIVE" and m.group(5):
            slots[slot] = int(m.group(5), 16)
        elif m.group(4):
            slots[slot] = m.group(4).split("@")[0]
    return slots


SECTION = re.compile(
    r"^\s*\[\s*\d+\]\s+(\S+)\s+([A-Z_]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s"
)
LEA_RIP = re.compile(r"^([a-z0-9]+),\[rip\+0x[0-9a-f]+\]\s*#\s*([0-9a-f]+)")
# a jump table's entry: x86-64 `movsxd r, DWORD PTR [base+idx*4]`, x86 `mov r, DWORD PTR
# [base+idx*4+disp]` (the base the GOT, the entries offsets from it)
JT_LOAD = re.compile(
    r"^([a-z0-9]+),DWORD PTR \[([a-z0-9]+)\+([a-z0-9]+)\*4(?:([+-])0x([0-9a-f]+))?\]$"
)
CMP_IMM = re.compile(r"^([a-z0-9]+),0x([0-9a-f]+)$")


def sections(binary):
    """[(name, address, file offset, size)] of the program's sections with contents."""
    out = []
    for line in run(["readelf", "-SW", binary]).splitlines():
        m = SECTION.match(line)
        if m and m.group(2) not in ("NULL", "NOBITS") and int(m.group(3), 16):
            out.append((m.group(1), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)))
    return out


def landing_pads(binary):
    """[(start, end, landing pad)] of the program's call sites that unwind into a landing pad,
    absolute addresses: each FDE of `.eh_frame` with an LSDA (the CIE's augmentation `L`), and the
    call-site table of that LSDA (`.gcc_except_table`), as the C++ ABI's exception handling lays
    them out (pointers in the DW_EH_PE encodings: absolute, PC-relative, ULEB128, signed and
    unsigned of 2, 4 and 8 bytes)."""
    secs = sections(binary)
    with open(binary, "rb") as f:
        data = f.read()
    word = 4 if data[4] == 1 else 8  # ELFCLASS32 or ELFCLASS64: the size of an absolute pointer

    def at(addr):
        for _, a, off, size in secs:
            if a <= addr < a + size:
                return off + addr - a
        raise ToolError(f"{binary}: no section holds {addr:#x} (unwinding tables)")

    def uleb(pos):
        v = shift = 0
        while True:
            b = data[pos]
            pos += 1
            v |= (b & 0x7F) << shift
            shift += 7
            if b < 0x80:
                return v, pos

    def sleb(pos):
        v, end = uleb(pos)
        bits = 7 * (end - pos)
        return (v - (1 << bits) if v >> (bits - 1) & 1 else v), end

    def pointer(enc, pos, vaddr):
        """The pointer of encoding `enc` at file offset `pos` (address `vaddr`) and its end."""
        fmt = enc & 0x0F
        if fmt == 0x01:
            v, end = uleb(pos)
        elif fmt == 0x09:
            v, end = sleb(pos)
        else:
            size = {0x00: word, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}.get(fmt)
            if size is None:
                raise ToolError(f"{binary}: pointer encoding {enc:#x} (unwinding tables)")
            v = int.from_bytes(data[pos:pos + size], "little", signed=fmt >= 0x08)
            end = pos + size
        if enc & 0x70 == 0x10:
            v += vaddr
        elif enc & 0x70:
            raise ToolError(f"{binary}: pointer encoding {enc:#x} (unwinding tables)")
        return v & (1 << 64) - 1, end

    def lsda_sites(lsda, func):
        q = at(lsda)
        lp_enc, q = data[q], q + 1
        lp_start = func
        if lp_enc != 0xFF:
            lp_start, q = pointer(lp_enc, q, lsda + (q - at(lsda)))
        tt_enc, q = data[q], q + 1
        if tt_enc != 0xFF:
            _, q = uleb(q)
        cs_enc, q = data[q], q + 1
        cs_len, q = uleb(q)
        end, sites = q + cs_len, []
        while q < end:
            st, q = pointer(cs_enc & 0x0F, q, 0)
            ln, q = pointer(cs_enc & 0x0F, q, 0)
            lp, q = pointer(cs_enc & 0x0F, q, 0)
            _, q = uleb(q)
            if lp:
                sites.append((lp_start + st, lp_start + st + ln, lp_start + lp))
        return sites

    eh = next(((a, off, size) for n, a, off, size in secs if n == ".eh_frame"), None)
    if eh is None:
        return []
    base, off0, size0 = eh
    cies, out, pos = {}, [], off0
    while pos < off0 + size0:
        length = int.from_bytes(data[pos:pos + 4], "little")
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            raise ToolError(f"{binary}: a 64-bit .eh_frame entry")
        start, nxt = pos + 4, pos + 4 + length
        cie_id = int.from_bytes(data[start:start + 4], "little")
        if cie_id == 0:
            p = start + 5
            aug = data[p:data.index(b"\0", p)].decode()
            p += len(aug) + 1
            _, p = uleb(p)
            _, p = sleb(p)
            _, p = (data[p], p + 1) if data[start + 4] == 1 else uleb(p)
            fde_enc, lsda_enc = 0x00, 0xFF
            if aug.startswith("z"):
                _, p = uleb(p)
                for ch in aug[1:]:
                    if ch == "P":
                        p = pointer(data[p], p + 1, base + p + 1 - off0)[1]
                    elif ch == "L":
                        lsda_enc, p = data[p], p + 1
                    elif ch == "R":
                        fde_enc, p = data[p], p + 1
            cies[pos] = (fde_enc, lsda_enc, aug.startswith("z"))
        else:
            fde_enc, lsda_enc, z = cies[start - cie_id]
            p = start + 4
            func, p = pointer(fde_enc, p, base + p - off0)
            _, p = pointer(fde_enc & 0x0F, p, 0)
            if z:
                aug_len, p = uleb(p)
                if aug_len and lsda_enc != 0xFF:
                    lsda, _ = pointer(lsda_enc, p, base + p - off0)
                    if lsda:
                        out += lsda_sites(lsda, func)
        pos = nxt
    return out


def resolve_tables(binary, funcs, starts, tables):
    """Each candidate jump table (function, jump's address, table's address, the base its entries
    are offsets from, the number of entries or None): resolved if it has a bound (`disassemble`:
    a comparison of the index with a conditional jump past the table, or a mask of the index) and
    every entry, read from the program, is an address inside the same function. Returns the
    candidates that are not resolved (a table without a bound among them), and {(function, jump's
    address): [entry addresses]} of those that are."""
    secs = sections(binary)
    with open(binary, "rb") as f:
        data = f.read()

    def word(addr):
        for _, a, off, size in secs:
            if a <= addr and addr + 4 <= a + size:
                return int.from_bytes(data[off + addr - a:off + addr - a + 4], "little",
                                      signed=True)
        return None

    keys = [a for a, _ in starts]
    bad, entries = [], {}
    for f, at, table, base, count in tables:
        i = bisect.bisect_right(keys, at) - 1
        lo, hi = starts[i][0], starts[i + 1][0] if i + 1 < len(starts) else at + 1
        ok, n, found = count is not None, 0, []
        while ok and n < count:
            e = word(table + 4 * n)
            t = None if e is None else base + e
            if t is None or not lo <= t < hi:
                ok = False
                break
            found.append(t)
            n += 1
        if ok:
            entries[(f, at)] = found
        else:
            bad.append((f, at))
    return bad, entries


GPR8 = {"al": "ax", "ah": "ax", "bl": "bx", "bh": "bx", "cl": "cx", "ch": "cx", "dl": "dx",
        "dh": "dx", "sil": "si", "dil": "di", "bpl": "bp", "spl": "sp"}
# the registers a call may change (x86-64 SysV and x86 cdecl alike: their names are the same here)
CLOBBERED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
# instructions that do not write their first operand
NO_WRITE = {"CMP", "TEST", "BT", "PUSH", "CALL", "RET", "NOP", "UCOMISS", "UCOMISD", "COMISS",
            "COMISD", "PTEST", "VPTEST"}


# instructions that write registers they do not name (the string instructions by their names
# after the size and REP, the 32-bit forms too)
IMPLICIT = {m: ("rax", "rdx") for m in ("MUL", "IMUL", "DIV", "IDIV", "RDTSC", "XGETBV")}
IMPLICIT.update({m: ("rdx",) for m in ("CQO", "CDQ", "CWD")})
IMPLICIT.update({m: ("rax",) for m in ("CBW", "CWDE", "CDQE", "LAHF", "CMPXCHG")})
IMPLICIT.update({"CPUID": ("rax", "rbx", "rcx", "rdx"), "RDTSCP": ("rax", "rcx", "rdx"),
                 "SYSCALL": ("rax", "rcx", "r11")})
for _op in ("MOVS", "STOS", "LODS", "CMPS", "SCAS"):
    for _sz in ("", "B", "W", "D", "Q"):
        for _rep in ("", "REP_"):
            IMPLICIT[_rep + _op + _sz] = ("rax", "rcx", "rsi", "rdi")


def canon(op):
    """The 64-bit name of a general register operand (`eax`, `al`, `r8d` give `rax`, `rax`, `r8`),
    or None for anything else."""
    op = op.strip()
    m = re.fullmatch(r"r(\d+)[dwb]?", op)
    if m:
        return "r" + m.group(1)
    if op in GPR8:
        return "r" + GPR8[op]
    m = re.fullmatch(r"[re]?(ax|bx|cx|dx|si|di|bp|sp)", op)
    return "r" + m.group(1) if m else None


MEM = re.compile(r"(?:(BYTE|WORD|DWORD|FWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD) PTR )?"
                 r"(?:[a-z]s:)?\[([^\]]+)\]")
SIZES = {"BYTE": 1, "WORD": 2, "DWORD": 4, "FWORD": 6, "QWORD": 8, "TBYTE": 10, "XMMWORD": 16,
         "YMMWORD": 32, "ZMMWORD": 64}


def stack_slot(op):
    """The offset of `QWORD PTR [rsp+0x18]` (a slot of eight bytes of the stack frame, by the
    stack pointer: without frame pointers `rbp` is a register like any other), or None."""
    m = re.fullmatch(r"(?:QWORD PTR )?\[[re]sp(?:([+-])0x([0-9a-f]+))?\]", op.strip())
    if not m:
        return None
    return int(m.group(2), 16) * (-1 if m.group(1) == "-" else 1) if m.group(2) else 0


def frame_write(op):
    """For a memory operand: (offset, size) of a write by the stack pointer without an index,
    "frame" for one by the stack pointer with an index or one whose address the pattern cannot read
    (a mask, `ZMMWORD PTR [rsp+0x40]{k1}`), "other" for one by another register, and None for no
    memory operand."""
    op = op.strip()
    m = MEM.fullmatch(op)
    if not m:
        return "frame" if "[" in op else None
    addr = m.group(2).replace(" ", "")
    if not re.match(r"[re]sp(?![a-z])", addr):
        return "other"
    d = re.fullmatch(r"[re]sp(?:([+-])0x([0-9a-f]+))?", addr)
    if not d:
        return "frame"
    off = int(d.group(2), 16) * (-1 if d.group(1) == "-" else 1) if d.group(2) else 0
    return off, SIZES.get(m.group(1), 8)


def escaped(ins):
    """The lowest offset of the stack frame whose address the function takes (`LEA` of a slot,
    a copy of the stack pointer), or None when it takes none: once one does, a callee or a store
    through another register may write any slot of the frame (`got_step`), since a pointer into an
    array may be taken at its end and run down."""
    low = None
    for _, mn, ops, _ in ins:
        second = ops[1] if len(ops) == 2 else ""
        if mn == "LEA" and re.match(r"(?:[A-Z]+ PTR )?\[[re]sp(?![a-z])", second):
            d = re.fullmatch(r"\[[re]sp(?:([+-])0x([0-9a-f]+))?\]", second)
            off = (int(d.group(2), 16) * (-1 if d.group(1) == "-" else 1) if d and d.group(2)
                   else 0)
            low = off if low is None else min(low, off)
        elif mn == "MOV" and canon(second) == "rsp" and canon(ops[0]) != "rsp":
            low = 0 if low is None else min(low, 0)
    return low


# functions that never return (`-> !` in Rust, `_Unwind_Resume` in the C ABI): a call to one ends
# its block with no way on but to the landing pad (the panics' formatting and aborts)
NORETURN = re.compile(
    r"core::panicking::\w+|_Unwind_Resume|core::option::(?:unwrap|expect)_failed"
    r"|core::result::unwrap_failed|alloc::raw_vec::handle_error|alloc::alloc::handle_alloc_error"
    r"|core::slice::index::slice_\w+_fail|core::str::slice_error_fail|std::process::abort"
)


def is64(op):
    """Whether an operand is a 64-bit general register (`rax`, `r14`)."""
    return re.fullmatch(r"r(?:\d+|[a-z]{2})", op.strip()) is not None


def got_step(state, insn, esc=None):
    """The effect of one instruction on {register name or stack slot offset: GOT target}: a load
    from the GOT sets the register, a move copies a known value between 64-bit registers and slots,
    and any other write forgets what it writes: a register (named, implicit, or by a call to the
    registers it may change), a slot of the frame that it overlaps, every slot when the stack
    pointer moves, when a store by the stack pointer has an index or an address the pattern cannot
    read, and when the function lets an address of its frame out (`esc`, `escaped`) at a call or a
    store through another register, and at a call the slots below the stack pointer (the red zone,
    which the return address and the callee overwrite)."""
    _, mn, ops, got = insn
    first = ops[0] if ops else ""
    second = ops[1] if len(ops) >= 2 else ""

    def forget_slots(span=None, below=None):
        for k in [k for k in state if isinstance(k, int)]:
            if (span is None and below is None) or (
                    span is not None and k < span[0] + span[1] and span[0] < k + 8) or (
                    below is not None and k < below):
                del state[k]

    w = frame_write(first) if mn not in NO_WRITE and not mn.startswith("J") else None
    if isinstance(w, tuple):
        forget_slots(span=w)
    elif w == "frame":
        forget_slots()
    elif w == "other" and esc is not None:
        forget_slots()
    if got is not None:
        state[canon(first)] = got
    elif mn == "MOV" and stack_slot(first) is not None and is64(second) and canon(second) in state:
        state[stack_slot(first)] = state[canon(second)]
    elif mn == "MOV" and is64(first) and is64(second) and canon(second) in state:
        state[canon(first)] = state[canon(second)]
    elif mn == "MOV" and is64(first) and stack_slot(second) in state:
        state[canon(first)] = state[stack_slot(second)]
    elif mn not in NO_WRITE and not mn.startswith("J") and canon(first):
        state.pop(canon(first), None)
    for r in IMPLICIT.get(mn, ()):
        state.pop(r, None)
    if mn in ("XCHG", "XADD", "CMPXCHG", "MULX") and canon(second):
        # the second operand written too (MULX: the high half of the product)
        state.pop(canon(second), None)
    if mn in ("XCHG", "XADD", "CMPXCHG") and frame_write(second) is not None:
        sw = frame_write(second)
        forget_slots(span=sw) if isinstance(sw, tuple) else forget_slots()
    if mn == "LEAVE":
        state.pop("rbp", None)
    if mn in ("PUSH", "POP", "PUSHF", "POPF", "PUSHFD", "POPFD", "PUSHFQ", "POPFQ", "ENTER",
              "LEAVE") or canon(first) == "rsp":
        # the slots are read by a pointer that has moved
        forget_slots()
    if mn == "CALL" or mn.startswith(("REP_", "MOVS", "STOS")):
        # a callee, or a string store through rdi, may write whatever the function let out
        if esc is not None:
            forget_slots()
    if mn == "CALL":
        forget_slots(below=0)
        for r in CLOBBERED:
            state.pop(r, None)


def got_values(ins, tables, pads, noreturn=frozenset()):
    """The GOT targets that a call or jump through a register or a stack slot surely goes to: a
    forward data flow over the function's blocks, `got_step` within a block, edges by direct jumps,
    falls through, the entries of the function's jump tables, and from each call that unwinds into a
    landing pad to it (with the values before the call but those of the registers that the call may
    change: the unwinder restores the others), from the function's entry, where nothing is known. A
    value is kept where blocks meet only if every way in brings it. `ins`: [(address, mnemonic,
    operands, the target of a load from the GOT or None)] in the order of the addresses, `tables`:
    {a jump's address: [its table's entries]}, `pads`: {a call's address: its landing pad},
    `noreturn`: the addresses of the calls of functions that never return, whose blocks have no way
    on. Returns {address: target or None} of every `CALL` and `JMP` whose operand is a register or a
    stack slot."""
    n = len(ins)
    index = {a: i for i, (a, _, _, _) in enumerate(ins)}
    esc = escaped(ins)
    leaders = {0}
    for i, (a, mn, ops, _) in enumerate(ins):
        if mn.startswith("J") or mn in ("RET", "UD2", "INT3") or a in noreturn:
            if i + 1 < n:
                leaders.add(i + 1)
            d = DIRECT.match(ops[0]) if ops else None
            if d and int(d.group(1), 16) in index:
                leaders.add(index[int(d.group(1), 16)])
            leaders.update(index[t] for t in tables.get(a, []) if t in index)
    pad_of = {index[a]: index[lp] for a, lp in pads.items() if a in index and lp in index}
    leaders.update(pad_of.values())
    order = sorted(leaders)
    ends = dict(zip(order, order[1:] + [n]))
    succ = {}
    for b, e in ends.items():
        a, mn, ops, _ = ins[e - 1]
        out = []
        if mn.startswith("J"):
            d = DIRECT.match(ops[0]) if ops else None
            if d and int(d.group(1), 16) in index:
                out.append(index[int(d.group(1), 16)])
            out += [index[t] for t in tables.get(a, []) if t in index]
            if mn != "JMP" and e < n:
                out.append(e)
        elif mn not in ("RET", "UD2", "INT3") and a not in noreturn and e < n:
            # a trap (`UD2`, `INT3`) does not go on either
            out.append(e)
        succ[b] = out
    # the function's entry is the only way in besides the edges: a block that none reaches (the
    # padding after a jump, the code after a call that never returns) runs never, and a call in it
    # stays unresolved
    inn = {b: ({} if b == 0 else None) for b in order}
    work = [0]

    def meet(t, state):
        if inn[t] is None:
            inn[t] = dict(state)
            work.append(t)
        else:
            kept = {k: v for k, v in inn[t].items() if state.get(k) == v}
            if kept != inn[t]:
                inn[t] = kept
                work.append(t)

    while work:
        b = work.pop()
        state = dict(inn[b])
        for i in range(b, ends[b]):
            if i in pad_of:
                # what the call may have changed before it unwound: its registers, the frame let out
                meet(pad_of[i], {k: v for k, v in state.items() if k not in CLOBBERED and not (
                    isinstance(k, int) and (esc is not None or k < 0))})
            got_step(state, ins[i], esc)
        for t in succ[b]:
            meet(t, state)
    out = {}
    for b in order:
        state = dict(inn[b] or {})
        for i in range(b, ends[b]):
            a, mn, ops, _ = ins[i]
            if mn in ("CALL", "JMP") and ops and canon(ops[0]):
                out[a] = state.get(canon(ops[0]))
            elif mn in ("CALL", "JMP") and ops and stack_slot(ops[0]) is not None:
                out[a] = state.get(stack_slot(ops[0]))
            got_step(state, ins[i], esc)
    return out


def disassemble(binary):
    """{function: ([(address, mnemonic, operands, file, line)], {callee, ...})} for every function
    of the program, with the functions it calls or jumps to: by address for its own, by symbol for
    the C library's (through a PLT stub `name@plt` or the GOT). A call or jump through a register
    or a stack slot goes to the function whose address the register or slot surely holds, loaded
    from the GOT on every way to it within the function (`got_values`: the compiler keeps the
    address of memcpy, say, in a register across a loop): any other is `<an unresolved call>` or
    `<an unresolved jump>`, a finding."""
    out = run(["objdump", "-d", "-l", "-C", "-M", "intel", "--no-show-raw-insn", binary])
    slots = got_slots(binary)
    funcs, starts, targets, cur, loc = {}, [], [], None, ("", 0)

    def link(f, callee):
        # a call or jump of `f` that leaves it: its callee, and the number of such sites
        funcs[f][1].add(callee)
        funcs[f][2][callee] = funcs[f][2].get(callee, 0) + 1

    image = []  # the program's bytes and sections, read once if an instruction needs its bytes

    def code_at(addr, n):
        if not image:
            with open(binary, "rb") as f:
                image.extend((f.read(), sections(binary)))
        data, secs = image
        for _, a, off, size in secs:
            if a <= addr < a + size:
                return data[off + addr - a:off + min(addr - a + n, size)]
        return None
    # each function's instructions for the data flow of GOT targets, and its calls and jumps
    # through a register or a stack slot
    flow, sites, callee_of = {}, {}, {}
    # jump tables: the last `lea r,[rip+…]` (x86-64), table load and bound of each register
    tables, lea, jt, bound, last_cmp = [], {}, {}, {}, None
    got = next((a for n, a, _, _ in sections(binary) if n == ".got.plt"), None)
    for line in out.splitlines():
        m = FUNC.match(line)
        if m:
            # two local functions may share a name (one a codegen unit): the second gets its address
            cur = m.group(2) if m.group(2) not in funcs else f"{m.group(2)} @{m.group(1)}"
            funcs[cur] = ([], set(), {})
            starts.append((int(m.group(1), 16), cur))
            loc = ("", 0)
            flow[cur], sites[cur] = [], []
            lea, jt, bound, last_cmp = {}, {}, {}, None
            continue
        if cur is None:
            continue
        m = LINE.match(line)
        if m:
            loc = (m.group(1), int(m.group(2)))
            continue
        m = INSN.match(line)
        if not m:
            a = ADDR_LINE.match(line)
            if a and a.group(2).strip():
                # an instruction the audit cannot read: never skipped
                funcs[cur][0].append((int(a.group(1), 16), "(UNPARSED)", a.group(2).strip(),
                                      loc[0], loc[1]))
            continue
        prefix, mn, text = m.group(2).strip(), m.group(3).upper(), m.group(4)
        if mn in XMM_NAMES and VECTOR_REG.search(text):
            mn = XMM_NAMES[mn]
        elif mn in XMM_NAMES:
            # `movsd` or `cmpsd` without a vector register, which objdump does not print: a finding
            mn, text = "(UNPARSED)", f"{m.group(3)} {text}"
        if mn in ("MOVS", "STOS", "LODS", "CMPS", "SCAS"):
            # objdump's Intel syntax gives the size in the operands, a whole word in either
            # (`movs DWORD PTR es:[edi],...`, `lods eax,DWORD PTR ds:[esi]`): no `WORD` of `QWORD`
            size = re.search(r"(?<![A-Z])(QWORD|DWORD|WORD|BYTE) PTR", text)
            sizes = {"QWORD": "Q", "DWORD": "D", "WORD": "W", "BYTE": "B"}
            mn += sizes[size.group(1)] if size else ""
        tokens = prefix.split()
        rep = next((t for t in tokens if t.startswith("rep")), None)
        if rep:
            # XED's names: REP_ (MOVS, STOS, LODS), REPE_ and REPNE_ (CMPS, SCAS)
            mn = {"rep": "REP_", "repz": "REPE_", "repe": "REPE_", "repnz": "REPNE_",
                  "repne": "REPNE_"}[rep] + mn
        if "lock" in tokens:
            # XED names a locked instruction X_LOCK (ADD_LOCK, CMPXCHG_LOCK), which Intel's list
            # does not name: a finding unless an exception admits it
            mn += "_LOCK"
        g = GOT_LOAD.match(text) if mn == "MOV" else None
        here = int(m.group(1), 16)
        plain = text.split("#")[0].strip()
        operands = [o.strip() for o in re.split(r",(?![^\[]*\])", plain)] if plain else []
        if mn in EVEX_ALIASED and operands and re.fullmatch(r"k[0-7](?:\{k[1-7]\})?", operands[0]):
            # binutils prints VPCMP{B,W,D,Q} of predicate 0 as `vpcmpeq{b,w,d,q}`, the names of
            # other instructions: the bytes tell which it is
            raw = code_at(here, 15)
            mn = (evex_compare(raw) if raw else None) or "(UNPARSED)"
        got_target = slots.get(int(g.group(2), 16)) if g else None
        flow[cur].append((here, mn, operands, got_target))
        if mn == "CALL":
            # what it calls, for the calls that never return: a name, or an address
            sl, d = SLOT.search(text), DIRECT.match(text)
            callee_of[here] = slots.get(int(sl.group(1), 16)) if sl else (
                int(d.group(1), 16) if d else None)
        if mn == "LEA" and LEA_RIP.match(text):
            r = LEA_RIP.match(text)
            lea[r.group(1)] = int(r.group(2), 16)
        elif mn in ("MOVSXD", "MOV") and JT_LOAD.match(plain):
            # the bound of the index as the load reads it (a few instructions back at most)
            r = JT_LOAD.match(plain)
            disp = int(r.group(5), 16) * (-1 if r.group(4) == "-" else 1) if r.group(5) else 0
            b = bound.get(canon(r.group(3)))
            n = b[0] if b and len(funcs[cur][0]) - b[1] <= 12 else None
            jt[r.group(1)] = (mn, r.group(2), r.group(3), disp, n)
        # the bounds of indexes: `cmp idx, n` with `ja` (n + 1 entries) or `jae` (n) past the table
        # after it (moves between them, which leave the flags), `and idx, n` (n + 1), `shr idx, k`
        # of a bounded index, kept by copies of the index, lost at any other write of it (implicit
        # ones and a call's included)
        idx = canon(operands[0]) if operands else None
        pos, imm = len(funcs[cur][0]), CMP_IMM.match(plain)
        if mn == "CMP" and imm:
            last_cmp = (canon(imm.group(1)), int(imm.group(2), 16))
        elif mn in ("JA", "JNBE", "JAE", "JNB") and last_cmp:
            bound[last_cmp[0]] = (last_cmp[1] + (1 if mn in ("JA", "JNBE") else 0), pos)
        elif mn == "AND" and idx and imm:
            bound[idx] = (int(imm.group(2), 16) + 1, pos)
        elif mn == "SHR" and idx in bound and imm:
            bound[idx] = (((bound[idx][0] - 1) >> int(imm.group(2), 16)) + 1, pos)
        elif mn == "MOV" and idx and len(operands) == 2 and canon(operands[1]) in bound:
            bound[idx] = bound[canon(operands[1])]
        elif idx and mn not in NO_WRITE and not mn.startswith("J"):
            bound.pop(idx, None)
        # the writes that the first operand does not show: the implicit ones, a second operand
        # written (XCHG, XADD, CMPXCHG, MULX), the registers that a call may change
        for r in (IMPLICIT.get(mn, ()) + (tuple(CLOBBERED) if mn == "CALL" else ())
                  + ((canon(operands[1]),) if mn in ("XCHG", "XADD", "CMPXCHG", "MULX")
                     and len(operands) >= 2 else ())):
            bound.pop(r, None)
        if mn != "CMP" and not (mn in ("MOV", "LEA", "MOVZX", "MOVSXD", "NOP") and last_cmp
                                and idx != last_cmp[0]):
            # a comparison bounds the index only up to the next instruction that may change the
            # flags or the index
            last_cmp = None
        if mn == "CALL" or mn.startswith("J"):
            slot = SLOT.search(text)
            d = DIRECT.match(text)
            ops = text.split("#")[0].strip()
            if slot:
                t = slots.get(int(slot.group(1), 16))
                if isinstance(t, int):
                    targets.append((cur, t))
                elif t:
                    link(cur, t)
                elif "@plt" not in cur:
                    link(cur, f"<an unresolved slot at {here:x}>")
            elif d:
                targets.append((cur, int(d.group(1), 16)))
            elif INDIRECT.match(ops) and (mn == "CALL" or ops not in jt):
                # a call, or a tail call, through a register or a stack slot: resolved below by
                # the GOT target that it surely holds (got_values)
                if "@plt" not in cur:
                    sites[cur].append((here, mn))
            elif mn == "JMP" and ops in jt and "@plt" not in cur:
                # a jump table: x86-64 entries from the table's own address, x86 from the GOT
                kind, base, _, disp, n = jt[ops]
                if kind == "MOVSXD" and base in lea:
                    tables.append((cur, here, lea[base] + disp, lea[base], n))
                elif kind == "MOV" and got is not None:
                    tables.append((cur, here, got + disp, got, n))
                else:
                    link(cur, f"<an unresolved jump at {here:x}>")
            elif "@plt" not in cur:
                # a vtable or a pointer in memory, or any operand that the cases above do not read
                # (a segment, `call DWORD PTR ds:0x804a010`): where it goes, the audit cannot tell
                what = "call" if mn == "CALL" else "jump"
                link(cur, f"<an unresolved {what} at {here:x}>")
        funcs[cur][0].append((int(m.group(1), 16), mn, text.split("#")[0].strip(), loc[0], loc[1]))
    starts.sort()
    bad, entries = resolve_tables(binary, funcs, starts, tables)
    for f, at in bad:
        link(f, f"<an unresolved jump table at {at:x}>")
    pads = sorted(landing_pads(binary)) if any(sites.values()) else []
    pad_starts = [p[0] for p in pads]
    name_at = dict(starts)
    for f in [f for f in sites if sites[f]]:
        of, noret = {}, set()
        for a, mn, _, _ in flow[f]:
            i = bisect.bisect_right(pad_starts, a) - 1
            if mn == "CALL" and i >= 0 and a < pads[i][1]:
                of[a] = pads[i][2]
            c = callee_of.get(a) if mn == "CALL" else None
            c = name_at.get(c, "") if isinstance(c, int) else c or ""
            if NORETURN.fullmatch(c.split("@plt")[0]):
                noret.add(a)
        values = got_values(flow[f], {at: e for (g, at), e in entries.items() if g == f}, of,
                            noret)
        for here, mn in sites[f]:
            t = values.get(here)
            if isinstance(t, int):
                targets.append((f, t))
            elif t:
                link(f, t)
            else:
                link(f, f"<an unresolved {'call' if mn == 'CALL' else 'jump'} at {here:x}>")
    keys = [a for a, _ in starts]
    for f, addr in targets:
        i = bisect.bisect_right(keys, addr) - 1
        if i >= 0 and starts[i][1] != f:
            callee = starts[i][1]
            # a PLT stub stands for the C library's function it jumps to
            link(f, callee.split("@plt")[0] if callee.endswith("@plt") else callee)
    return funcs


def audited_functions(policy, funcs):
    """The functions that hold code of the crate's sources and every function they reach by calls
    and jumps, except at the public boundaries of policy.json. Returns (audited, external): the
    names of the program's functions to check and the calls that leave the program, with their
    callers."""
    src = policy["select"]["source"]
    # each pattern matches a whole name (fullmatch): every alternative anchored at both ends
    public = [re.compile(p) for b in policy["callees"]["public"] for p in b["functions"]]
    seeds = [f for f, (ins, *_) in funcs.items() if any(src in i[3] for i in ins)]
    audited, external, todo = set(), {}, list(seeds)
    while todo:
        f = todo.pop()
        if f in audited:
            continue
        audited.add(f)
        for c in funcs[f][1]:
            if c in funcs and not c.endswith("@plt"):
                if c not in audited and not any(p.fullmatch(c) for p in public):
                    todo.append(c)
            elif not any(p.fullmatch(c) for p in public):
                external.setdefault(c, set()).add(f)
    return audited, external


def inline_chains(binary, addresses):
    """{address: [(function, file:line), ...]}, the innermost frame first (addr2line -i). binutils
    names the innermost frame by the symbol that holds it, so only the locations of the frames,
    and the names of the outer ones, are to be trusted. binutils 2.42 answers some addresses, the
    first time a run asks for them, without their inline frames (one frame: the symbol and the
    instruction's line, or the compilation unit's name and no line) and with them when asked
    again, so that an instruction's place depended on the other addresses of the run: each address
    is asked three times, the third answer kept, and the audit stops if the last two differ."""
    if not addresses:
        return {}
    wanted = set(addresses)
    addrs = sorted(wanted)
    out = run(["addr2line", "-i", "-f", "-C", "-a", "-e", binary],
              input="\n".join(hex(a) for a in addrs * 3)).splitlines()
    passes, asked, cur = ({}, {}, {}), {}, None
    i = 0
    while i < len(out):
        line = out[i]
        if line.startswith("0x"):
            cur = int(line, 16)
            asked[cur] = asked.get(cur, -1) + 1
            if cur not in wanted or asked[cur] > 2:
                raise ToolError(f"addr2line answered {cur:#x} unasked or too often ({binary})")
            passes[asked[cur]][cur] = []
            i += 1
            continue
        if cur is None:
            raise ToolError(f"addr2line answered without an address ({binary})")
        passes[asked[cur]][cur].append((line, out[i + 1] if i + 1 < len(out) else "?"))
        i += 2
    unstable = [a for a in addrs if a not in passes[2] or passes[1].get(a) != passes[2][a]]
    if unstable:
        raise ToolError(f"addr2line answered {len(unstable)} addresses of {binary} differently "
                        f"when asked again, the first {unstable[0]:#x}")
    return passes[2]


def classify(policy, listed, mn, ops):
    """None if the instruction is allowed by itself, else the reason it needs an exception."""
    if mn in listed:
        return None
    allowed = policy["allowed"]
    if allowed["spellings"].get(mn, mn) in listed:
        return None
    for cls in ("control_flow", "no_ops"):
        if mn in allowed[cls]["mnemonics"]:
            return None
    masked = re.search(r"\{k[1-7]\}|\{z\}", ops) is not None
    if mn in allowed["moves"]["mnemonics"]:
        # the judgment covers the unmasked forms: a merge- or zero-masked move is a blend
        return "a masked move (a blend)" if masked else None
    if mn in allowed["zeroing_idioms"]["mnemonics"]:
        regs = [o.strip() for o in ops.split(",")]
        if len(regs) >= 2 and len(set(regs[-2:])) == 1 and not masked:
            return None
        return "not a zeroing idiom"
    if mn == "XCHG" and ops.replace(" ", "") == "ax,ax":
        return None
    return "not on the list"


FN_DEF = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
SOURCES = {}


def source_site(path, line):
    """(file name, the `fn` whose code holds line `line` of the crate's file `path` by its source,
    the nearest `fn` above the line, the text of the line)."""
    name = os.path.basename(path)
    if path not in SOURCES:
        try:
            with open(os.path.join(CRATE, "src", name)) as f:
                SOURCES[path] = f.read().split("\n")
        except OSError:
            SOURCES[path] = []
    lines = SOURCES[path]
    if not 0 < line <= len(lines):
        return name, "?", ""
    for i in range(line - 1, -1, -1):
        m = FN_DEF.match(lines[i])
        if m:
            return name, m.group(1), lines[line - 1]
    return name, "?", lines[line - 1]


def excepted_by(policy, mn, f, frame, ops=""):
    """((the index of the exception of policy.json that allows instruction `mn` (operands `ops`)
    of function `f`, whose first frame in the crate's code is `frame`, and the place it matched),
    the key of its count in doit.lock.json), or (None, None). An exception `everywhere` allows its
    mnemonics at any place (in the forms it names: `memory`, an operand in memory), counted per
    build under one key."""
    site, text = None, ""
    if frame:
        m = re.match(r"^(.*):(\d+)", frame[1])
        if m:
            fname, fn, text = source_site(m.group(1), int(m.group(2)))
            site = f"{fname}:{fn}"
    for i, ex in enumerate(policy["exceptions"]):
        if mn not in ex["mnemonics"]:
            continue
        if ex.get("everywhere"):
            if ex.get("forms") == "memory" and "[" not in ops:
                continue
            return (i, "everywhere"), f"{mn} ({ex.get('forms', 'any')} forms, everywhere)"
        if site and site in ex.get("sites", []) and ex.get("text", "") in text:
            if not ex.get("symbols") or f in ex["symbols"]:
                return (i, site), f"{mn} {site}"
        if not site and f in ex.get("unattributed", []):
            return (i, f), f"{mn} {f}"
    return None, None


def audit_build(policy, listed, target, cpu, features, mode, keep=None, variant=None,
                link_args=()):
    t0 = time.time()
    name = f"{target} {cpu} {'+'.join(features) or 'default'} {mode}"
    if variant:
        name += f" {variant['name']}"
    tmp = tempfile.mkdtemp(prefix="mqom-doit-")
    try:
        work = os.path.join(tmp, "driver")
        write_driver(work, features)
        binary = build(work, target, cpu, mode, os.path.join(tmp, "target"), variant, link_args)
        if keep:
            os.makedirs(keep, exist_ok=True)
            shutil.copy(binary, os.path.join(keep, name.replace(" ", "-")))
        funcs = disassemble(binary)
        audited, external = audited_functions(policy, funcs)
        if not audited:
            raise ToolError(f"{name}: no function audited")
        key = mode if not variant else f"{mode} {variant['name']}"
        required = policy["required"].get(target, {}).get(key)
        if not required and not policy.get("_explore"):
            # a renamed variant or target must not turn the check off
            raise ToolError(f"{name}: policy.json names no required functions for {target}, {key}")
        missing = [r for r in required or [] if r not in audited]
        if missing:
            raise ToolError(f"{name}: functions that must be audited are missing: {missing}")
        cands = []
        for f in audited:
            for addr, mn, ops, file, line in funcs[f][0]:
                why = classify(policy, listed, mn, ops)
                if why:
                    cands.append((addr, mn, ops, f, file, line, why))
        chains = inline_chains(binary, [c[0] for c in cands])
        findings, counts, used = [], {}, set()
        src = policy["select"]["source"]
        transparent = policy["select"]["transparent"]
        for addr, mn, ops, f, file, line, why in cands:
            chain = chains.get(addr, [])
            # the frames of the crate's code with a line (LTO leaves some without one)
            crate_frames = [
                fr for fr in chain if src in fr[1] and not any(t in fr[1] for t in transparent)
                and re.search(r":\d+", fr[1])
            ]
            inner = crate_frames[0][0] if crate_frames else f
            where = crate_frames[0][1].split("/")[-1].split(" ")[0] if crate_frames else "?"
            ex, key = excepted_by(policy, mn, f, crate_frames[0] if crate_frames else None, ops)
            if ex:
                counts[key] = counts.get(key, 0) + 1
                used.add(ex)
            else:
                findings.append((mn, ops, f, inner, chain, why, where))

        def allowed_ext(c, callers):
            # an unresolved call or jump is named with its address, the policy names it without
            c = re.sub(r" at [0-9a-f]+>$", ">", c)
            for b in policy["callees"]["external"]:
                if c in b["functions"] and all(
                    any(re.fullmatch(p, f) for p in b.get("callers", [".*"])) for f in callers
                ):
                    return True
            return False

        for c, callers in sorted(external.items()):
            if not allowed_ext(c, callers):
                findings.append(("CALL", c, sorted(callers)[0], sorted(callers)[0], [],
                                 "a call out of the program, not in policy.json", "?"))
            # every call out of the program pinned by callee, caller and number of sites (an
            # unresolved site by its name without the address)
            for f in callers:
                key = f"CALL {re.sub(r' at [0-9a-f]+>$', '>', c)} {f}"
                counts[key] = counts.get(key, 0) + funcs[f][2].get(c, 0)
        outside = sorted(f for f in audited if not any(src in i[3] for i in funcs[f][0]))
        n_ins = sum(len(funcs[f][0]) for f in audited)
        return {
            "build": name, "functions": len(audited), "instructions": n_ins,
            "findings": findings, "counts": counts, "seconds": time.time() - t0,
            "outside": outside, "audited": sorted(audited), "used": used,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# AArch64 (--aarch64): compile only, the instructions against Arm's data-independent-time ones.

A64_TARGETS = ("aarch64-apple-darwin", "aarch64-unknown-linux-gnu")
# an instruction: its mnemonic, then a tab (the compiler's) or spaces (inline assembly's)
A64_INS = re.compile(r"^[ \t]+([a-z][a-z0-9.]*)(?:[ \t]+(.*))?$")
# lines that hold no instruction: directives, comments (`//`, Darwin's `;`), labels, assignments
# (Darwin's aliases of merged functions, `a = b`, and the `Lset` of its debug information)
A64_NOT_INS = re.compile(r"^\s*(?:$|\.|//|;|[A-Za-z_.$\"][^\s:]*:|[A-Za-z_.$][\w.$]*\s*=)")
A64_LABEL = re.compile(r"^([A-Za-z_.$][A-Za-z0-9_.$]*):")
A64_TYPE = re.compile(r"^\t\.type\t([^,]+),@function")
A64_FILE = re.compile(r'^\t\.file\t(\d+)\s+"([^"]*)"(?:\s+"([^"]*)")?')
A64_LOC = re.compile(r"^\t\.loc\t(\d+)\s+(\d+)")
# branches and calls, system instructions, and instructions whose operands hold no data (an
# immediate, an address of the code, a constant of the code)
A64_CONTROL = {"b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz"}
A64_SYSTEM = {"nop", "hint", "bti", "paciasp", "autiasp", "pacibsp", "autibsp", "dmb", "dsb",
              "isb", "brk", "udf", "xpaclri", "csdb", "sb"}
A64_NODATA = {"adr", "adrp", "movz", "movn", "movi", "mvni"}
# MRS and MSR pass only with DIT, the register of the guard (`S3_3_C4_C2_5` its encoded name)
A64_DIT_REG = {"DIT", "S3_3_C4_C2_5"}
# an operand that names a register of SVE or SME (`z0.d`, `p0/z`, `za0h.s[w12, 0]`, `zt0`): their
# instructions share base mnemonics with those of the list (`eor`, `add`), not their coverage
A64_SVE_REG = re.compile(r"^\{?\s*(?:z\d+|p\d+|za\w*|zt0)(?:[./\[\s},]|$)")
# the directives that put data or code bytes where they stand (`.inst` among them): in a function in
# a section of code they are instructions the audit cannot read
A64_DATA = {".inst", ".word", ".long", ".4byte", ".hword", ".2byte", ".short", ".byte", ".quad",
            ".8byte", ".xword", ".dword", ".zero", ".fill", ".space", ".skip", ".ascii", ".asciz",
            ".string", ".octa"}


def load_arm_dit():
    """The mnemonics of arm-dit.txt, upper case."""
    with open(os.path.join(HERE, "arm-dit.txt")) as f:
        return {w.upper() for line in f for w in line.split("#")[0].split()}


def a64_operands(ops):
    """The operands of an instruction, split at the commas outside brackets and braces."""
    return [o.strip() for o in re.split(r",(?![^\[\{]*[\]\}])", ops or "") if o.strip()]


def a64_classify(dit, mn, ops):
    """None if the instruction is admitted by itself, else the reason it needs an exception."""
    if mn == "(unparsed)":
        return "a line the audit cannot read"
    parts = mn.split(".")
    base = parts[0]
    o = a64_operands(ops)
    if any(A64_SVE_REG.match(x) for x in o):
        return "a register of SVE or SME"
    if base == "b" and len(parts) > 1:
        return None  # b.cond
    if base in ("mrs", "msr"):
        return None if any(x.upper() in A64_DIT_REG for x in o) else "a system register but DIT"
    if base in A64_CONTROL or base in A64_SYSTEM or base in A64_NODATA:
        return None
    imm = any(x.startswith("#") for x in o)
    if base in ("mov", "fmov") and imm:
        return None  # an immediate (MOVZ, MOVN, ORR of a bitmask, FMOV of a constant)
    if base.startswith("ld") and o and not any("[" in x for x in o[1:]):
        return None  # a literal: a constant of the code at an address of the code
    if base == "fmov":
        return "FMOV, outside DIT"
    if base.upper() in dit:
        return None
    return "not a data-independent-time instruction"


A64_OUTSIDE = "<code outside a function>"


def a64_section(st, state):
    """The section that a line leaves current (`state`: [current, previous, pushed...]): the
    directives `.text`, `.data`, `.bss`, `.section`, `.pushsection`, `.popsection` and `.previous`
    change it, by name (ELF) or segment and section (Mach-O, `__TEXT,__text`)."""
    head = st.split(None, 1)
    if not head or head[0] not in (".text", ".data", ".bss", ".section", ".pushsection",
                                   ".popsection", ".previous"):
        return state[0]
    if head[0] == ".previous":
        state[0], state[1] = state[1], state[0]
    elif head[0] == ".popsection":
        state[0] = state.pop() if len(state) > 2 else ".text"
    else:
        if head[0] in (".text", ".data", ".bss"):
            name = head[0]
        else:
            parts = [x.strip() for x in head[1].split(",")] if len(head) > 1 else [""]
            name = ",".join(parts[:2]) if parts[0].startswith("__") else parts[0]
        if head[0] == ".pushsection":
            state.append(state[0])
        state[1], state[0] = state[0], name
    return state[0]


def a64_is_code(section):
    return section in (".text", "__TEXT,__text") or section.startswith(".text.")


def a64_functions(paths, elf):
    """{symbol: (instructions [(mnemonic, operands, file, line)], callees {symbol}, flags, {callee:
    sites})} of AArch64 assembly files (ELF or Mach-O, either syntax of the vector instructions).
    Flags: "indirect call" (BLR), "indirect jump" (BR). A line in a function that is no directive,
    comment or label and no instruction that the pattern reads, and a directive that puts bytes into
    a section of code within a function (`.inst`, `.word`), is the instruction `(unparsed)`, and an
    instruction outside every function goes to `A64_OUTSIDE` as one too."""
    funcs = {}
    for path in paths:
        with open(path, errors="replace") as f:
            text = f.read().split("\n")
        typed = {m.group(1) for m in map(A64_TYPE.match, text) if m}
        files, cur, loc, sections_ = {}, None, ("?", 0), [".text", ".text"]
        for line in text:
            section = a64_section(line.strip(), sections_)
            m = A64_FILE.match(line)
            if m:
                files[m.group(1)] = (os.path.join(m.group(2), m.group(3)) if m.group(3)
                                     else m.group(2))
                continue
            m = A64_LOC.match(line)
            if m:
                loc = (files.get(m.group(1), "?"), int(m.group(2)))
                continue
            m = A64_LABEL.match(line)
            if m:
                name = m.group(1)
                starts = name in typed if elf else name.startswith("_")
                if starts:
                    cur = name
                    funcs.setdefault(cur, ([], set(), set(), {}))
                elif elf and re.match(r"^\.Lfunc_end\d+$", name):
                    cur = None
                continue
            if line.strip() == ".cfi_endproc":
                # the end of a function's body (Darwin has no label there: what follows, its debug
                # information among it, belongs to no function)
                cur = None
            m = A64_INS.match(line)
            if cur is None:
                if m and not m.group(1).startswith(".") and a64_is_code(section):
                    # an instruction that no function holds: never skipped
                    funcs.setdefault(A64_OUTSIDE, ([], set(), set(), {}))[0].append(
                        ("(unparsed)", line.strip(), loc[0], loc[1]))
                continue
            directive = line.strip().split()[0] if line.strip().startswith(".") else None
            if directive in A64_DATA and a64_is_code(section):
                funcs[cur][0].append(("(unparsed)", line.strip(), loc[0], loc[1]))
                continue
            if not m or m.group(1).startswith("."):
                if not A64_NOT_INS.match(line):
                    # a line that is no directive, comment or label and that the audit cannot
                    # read as an instruction: never skipped
                    funcs[cur][0].append(("(unparsed)", line.strip(), loc[0], loc[1]))
                continue
            mn, ops = m.group(1), (m.group(2) or "").split("//")[0].strip()
            ins, callees, flags, sites = funcs[cur]
            ins.append((mn, ops, loc[0], loc[1]))
            if mn in ("bl", "b") and ops and not A64_LOCAL.match(ops):
                callees.add(ops)
                sites[ops] = sites.get(ops, 0) + 1
            elif mn == "blr":
                flags.add("indirect call")
            elif mn == "br":
                flags.add("indirect jump")
    return funcs


A64_LOCAL = re.compile(r"^(?:\.L|L|l)[A-Za-z0-9_]")
# how far back a `BR` of a jump table finds the table's address (`ADRP`/`ADR` of a `JTI` label,
# then the load of the entry and the sum)
A64_TABLE_REACH = 8


def a64_key(mn, ops):
    """The mnemonic by which an exception names an instruction: its base in upper case, `FMOV`
    as `FMOV (general)` (a general register among its operands, C7.2.157) or `FMOV (register)`
    (C7.2.156), two instructions of the manual."""
    base = mn.split(".")[0].upper()
    if base == "FMOV":
        general = any(re.fullmatch(r"[xw](?:\d+|zr)", o) for o in a64_operands(ops))
        return "FMOV (general)" if general else "FMOV (register)"
    return base


def a64_demangle(symbols, elf):
    """{symbol: demangled name}: Mach-O symbols lose the leading underscore of the C ABI."""
    syms = sorted(symbols)
    plain = [s if elf else s[1:] if s.startswith("_") else s for s in syms]
    out = run(["c++filt"], input="\n".join(plain)).split("\n")
    if len(out) < len(syms):
        raise ToolError("c++filt returned fewer names than it was given")
    return {s: re.sub(r"\[[0-9a-f]+\]", "", re.sub(r"::h[0-9a-f]{16}$", "", d.strip()))
            for s, d in zip(syms, out)}


def a64_build(workdir, target, mode, backend, target_dir, variant=None):
    """The assembly of a build, compile only: the crate's files (the release build, one for each of
    its codegen units, from one compilation) or the program's one file (a variant, such as fat
    LTO, of the driver as a static library). Returns the paths."""
    flags = "--emit=asm -C symbol-mangling-version=v0"
    if mode == "low":
        flags += ' --cfg quadric_mqom_memory="low"'
    if backend:
        flags += f' --cfg quadric_mqom_backend="{backend}"'
    cmd = ["cargo", "build", "--release", "--quiet", "--target", target] + profile_pins(variant)
    env = clean_env({"RUSTFLAGS": flags, "CARGO_TARGET_DIR": target_dir})
    out = subprocess.run(cmd, cwd=workdir, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise ToolError(f"build failed ({target} {mode} {backend or ''}):\n{out.stderr[-3000:]}")
    ours = lock_packages(repo_lock())
    other = {p for p in lock_packages(os.path.join(workdir, "Cargo.lock"))
             if p[0] != "mqom-doit-driver"} - ours
    if other:
        raise ToolError(f"build {target} {mode} resolved packages that Cargo.lock does not "
                        f"have: {sorted(other, key=str)}")
    check_sources(workdir)
    root = os.path.join(target_dir, target, "release")
    name = "mqom_doit_driver-" if variant else "quadric_mqom-"
    found = sorted(os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs
                   if f.startswith(name) and f.endswith(".s"))
    hashes = {os.path.basename(f).split(".")[0] for f in found}
    units = (variant or {}).get("settings", {}).get("codegen-units", 16)
    if len(hashes) != 1 or len(found) != units:
        raise ToolError(f"build {target} {mode}: {len(found)} assembly files of {len(hashes)} "
                        f"compilations of {name[:-1]}, {units} of one wanted")
    return found


def a64_audit_build(policy, dit, target, mode, kind, keep=None):
    """As `audit_build` for an AArch64 build: `kind` the backend cfg of a release build (None or
    "portable") or a variant of policy.json (a dict)."""
    t0 = time.time()
    a64 = policy["aarch64"]
    variant = kind if isinstance(kind, dict) else None
    backend = kind if isinstance(kind, str) else None
    label = variant["name"] if variant else "release" + (f" {backend}" if backend else "")
    name = f"{target} constant-time {mode} {label}"
    elf = "linux" in target
    tmp = tempfile.mkdtemp(prefix="mqom-doit-a64-")
    try:
        work = os.path.join(tmp, "driver")
        write_driver(work, ["constant-time"], staticlib=True)
        paths = a64_build(work, target, mode, backend, os.path.join(tmp, "target"), variant)
        if keep:
            os.makedirs(keep, exist_ok=True)
            for p in paths:
                shutil.copy(p, os.path.join(keep, f"{name.replace(' ', '-')}-"
                                                  f"{os.path.basename(p)}"))
        funcs = a64_functions(paths, elf)
        names = a64_demangle(funcs, elf)
        public = [re.compile(p) for b in policy["callees"]["public"] for p in b["functions"]]
        is_public = lambda s: any(p.fullmatch(names.get(s, s)) for p in public)  # noqa: E731
        external = {}  # {C name: {caller: sites}}
        if variant:
            roots = [re.compile(r) for r in a64["roots"]]
            todo = [s for s in funcs if any(r.fullmatch(names[s]) for r in roots)]
            audited = set()
            while todo:
                s = todo.pop()
                if s in audited:
                    continue
                audited.add(s)
                for c in funcs[s][1]:
                    if c in funcs:
                        if c not in audited and not is_public(c):
                            todo.append(c)
                        continue
                    # a call out of the assembly, by its C name (Mach-O prefixes an underscore)
                    ext = c if elf or not c.startswith("_") else c[1:]
                    if not any(p.fullmatch(ext) for p in public):
                        e = external.setdefault(ext, {})
                        e[names[s]] = e.get(names[s], 0) + funcs[s][3].get(c, 0)
            if A64_OUTSIDE in funcs:
                audited.add(A64_OUTSIDE)
        else:
            # every function of the crate's assembly (data labels hold no instruction)
            audited = {s for s in funcs if funcs[s][0] and not is_public(s)}
        if not audited:
            raise ToolError(f"{name}: no function audited")
        least = a64.get("min_functions", {}).get(label.split()[0])
        required = a64["required"].get(target, {}).get(f"{mode} {label}")
        if (not least or not required) and not policy.get("_explore"):
            # a renamed variant, label or target must not turn these checks off
            raise ToolError(f"{name}: policy.json's aarch64 section names no least number of "
                            f"functions ({label.split()[0]}) or no required functions "
                            f"({target}, {mode} {label})")
        if len(audited) < (least or 1):
            raise ToolError(f"{name}: {len(audited)} functions audited, fewer than policy.json's "
                            "least (the assembly read is not the build's?)")
        audited_names = {names[s] for s in audited}
        missing = [r for r in required or [] if r not in audited_names]
        if missing:
            raise ToolError(f"{name}: functions that must be audited are missing: {missing}")
        src = policy["select"]["source"]
        view = {"exceptions": a64["exceptions"]}
        findings, counts, used = [], {}, set()
        n_ins = n_tables = 0
        for s in audited:
            ins = funcs[s][0]
            f = names[s]
            n_ins += len(ins)
            # a jump through a table: the table's address (an `ADRP`/`ADD` of its `JTI` label), an
            # entry loaded from it, the target summed from the entry by an `ADD`, then `BR` of that
            # register, within A64_TABLE_REACH instructions, the first `BR` ending the window
            table_at, table_base, entry_regs, table_regs = None, set(), set(), set()
            for k, (mn, ops, file, line) in enumerate(ins):
                o = a64_operands(ops)
                regno = [re.fullmatch(r"[wx](\d+)", x) for x in o]
                if "JTI" in ops:
                    table_at, entry_regs, table_regs = k, set(), set()
                    table_base = {regno[0].group(1)} if regno and regno[0] else set()
                elif table_at is not None and k - table_at <= A64_TABLE_REACH and regno:
                    base = re.match(r"\[\s*x(\d+)", o[1]) if len(o) > 1 else None
                    if mn.startswith("ld") and base and base.group(1) in table_base and regno[0]:
                        entry_regs.add(regno[0].group(1))
                    elif mn == "add" and regno[0] and any(
                            r and r.group(1) in entry_regs for r in regno[1:]):
                        table_regs.add(regno[0].group(1))
                why = a64_classify(dit, mn, ops)
                if mn == "blr":
                    why = "an unresolved call"
                elif mn == "br":
                    if (table_at is not None and k - table_at <= A64_TABLE_REACH and regno
                            and regno[0] and regno[0].group(1) in table_regs):
                        n_tables += 1
                    else:
                        why = "an unresolved jump"
                    table_at, table_base, entry_regs, table_regs = None, set(), set(), set()
                if not why:
                    continue
                frame = (f, f"{file}:{line}") if src in file and line else None
                ex, key = excepted_by(view, a64_key(mn, ops), f, frame)
                if ex:
                    counts[key] = counts.get(key, 0) + 1
                    used.add(ex)
                else:
                    where = f"{os.path.basename(file)}:{line}" if frame else "?"
                    findings.append((mn.upper(), ops, f, f, [(f, f"{file}:{line}")], why, where))

        def allowed_ext(c, callers):
            for b in policy["callees"]["external"] + a64.get("external", []):
                if c in b["functions"] and all(
                    any(re.fullmatch(p, f) for p in b.get("callers", [".*"])) for f in callers
                ):
                    return True
            return False

        for c, callers in sorted(external.items()):
            if not allowed_ext(c, callers):
                findings.append(("CALL", c, sorted(callers)[0], sorted(callers)[0], [],
                                 "a call out of the program, not in policy.json", "?"))
            # every call out of the program pinned by callee, caller and number of sites
            for f, n in callers.items():
                counts[f"CALL {c} {f}"] = n
        return {
            "build": name, "functions": len(audited), "instructions": n_ins,
            "findings": findings, "counts": counts, "seconds": time.time() - t0,
            "outside": [], "audited": sorted(audited_names), "used": used, "tables": n_tables,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def compare_lock(lock, r):
    """Findings for the exceptions whose counts in build `r` differ from doit.lock.json."""
    pinned = lock.get(r["build"])
    if pinned is None:
        return [("LOCK", "", "", "", [], "this build has no pinned counts (run --bless)", "?")]
    out = []
    for key in sorted(set(pinned) | set(r["counts"])):
        a, b = pinned.get(key, 0), r["counts"].get(key, 0)
        if a != b:
            out.append(("LOCK", key, "", key, [],
                        f"pinned {a}, found {b} (review, then --bless)", "?"))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--target", action="append")
    ap.add_argument("--cpu", action="append")
    ap.add_argument("--features", action="append",
                    help="'default' or a feature list, comma separated")
    ap.add_argument("--mode", action="append", choices=["default", "low"])
    ap.add_argument("--variant", action="append",
                    help="'release' (the builds of the targets' CPUs) or a variant of "
                    "policy.json (fat-lto)")
    ap.add_argument("--max-findings", type=int, default=40, help="findings printed per build")
    ap.add_argument("--list-outside", action="store_true",
                    help="list the audited functions that hold no code of the crate")
    ap.add_argument("--json", metavar="FILE", help="write every finding to FILE as JSON")
    ap.add_argument("--keep", metavar="DIR", help="keep the programs built, in DIR")
    ap.add_argument("--summary", action="store_true",
                    help="findings counted by mnemonic and innermost function of the crate")
    ap.add_argument("--functions", metavar="FILE",
                    help="write the names of the audited functions of each build to FILE as JSON")
    ap.add_argument("--bless", action="store_true",
                    help="write the exceptions' counts of these builds into doit.lock.json")
    ap.add_argument("--policy", metavar="FILE",
                    help="another policy (to explore builds that policy.json does not name; its "
                    "builds have no pinned counts)")
    ap.add_argument("--force", action="store_true",
                    help="run on a host other than x86-64 Linux (whose binutils may not read "
                    "the programs as the audit expects)")
    ap.add_argument("--i686-link-arg", action="append", default=[], metavar="ARG",
                    help="an argument of the link of i686 (repeatable), for a host whose 32-bit C "
                    "library is not where gcc looks: the code is the same")
    ap.add_argument("--toolchain", default=TOOLCHAIN[0],
                    help="the rustup toolchain of the builds, whatever RUSTUP_TOOLCHAIN says "
                    "(default: the one doit.lock.json's counts belong to)")
    ap.add_argument("--aarch64", action="store_true",
                    help="the AArch64 builds of policy.json instead (compile only, constant-time): "
                    "the instructions against Arm's data-independent-time ones (arm-dit.txt)")
    args = ap.parse_args()
    host = (platform.system(), platform.machine())
    if host != ("Linux", "x86_64") and not args.force:
        raise ToolError(f"the audit runs on x86-64 Linux, not on {' '.join(host)} (or --force)")
    if args.bless and args.policy:
        raise ToolError("--bless pins the counts of policy.json's builds only")
    if args.bless and args.toolchain != TOOLCHAIN[0]:
        raise ToolError(f"--bless pins the counts of toolchain {TOOLCHAIN[0]} only")
    TOOLCHAIN[0] = args.toolchain
    check_toolchain()
    policy, listed = load_policy(args.policy)
    policy["_explore"] = bool(args.policy)
    if args.aarch64:
        return main_aarch64(args, policy)
    feature_sets = (
        [[] if f == "default" else f.split(",") for f in args.features]
        if args.features else policy["builds"]["features"]
    )
    modes = args.mode or policy["builds"]["modes"]
    jobs = []
    for t in policy["builds"]["targets"]:
        if args.target and t["target"] not in args.target:
            continue
        for c in t["cpus"]:
            if args.cpu and c not in args.cpu:
                continue
            jobs += [(t["target"], c, f, m, None) for f in feature_sets for m in modes]
    # the variants of the profile (fat LTO): each on its own target CPUs
    for v in policy["builds"].get("variants", []):
        if args.variant and v["name"] not in args.variant:
            continue
        for t, cpus in v["cpus"].items():
            if args.target and t not in args.target:
                continue
            for c in cpus:
                if args.cpu and c not in args.cpu:
                    continue
                jobs += [(t, c, f, m, v) for f in feature_sets for m in modes]
    if args.variant and "release" not in args.variant:
        jobs = [j for j in jobs if j[4] is not None]
    if not jobs:
        raise ToolError("no build selected")
    return report(args, policy["exceptions"], len(jobs), lambda ex: [
        ex.submit(audit_build, policy, listed, *j[:4], args.keep, j[4], args.i686_link_arg)
        for j in jobs])


def main_aarch64(args, policy):
    """The AArch64 builds of policy.json (--aarch64), filtered by --target, --mode and
    --variant ("release", "release portable" or a variant's name)."""
    if args.cpu or args.features:
        raise ToolError("the AArch64 builds take no --cpu or --features (constant-time, each "
                        "target's default CPU)")
    a64 = policy["aarch64"]
    dit = load_arm_dit()
    kinds = [None] + [b for b in a64["backends"] if b] + a64.get("variants", [])
    jobs = []
    for t in a64["targets"]:
        if args.target and t not in args.target:
            continue
        for m in args.mode or a64["modes"]:
            for k in kinds:
                label = (k["name"] if isinstance(k, dict) else
                         "release" + (f" {k}" if k else ""))
                if args.variant and label not in args.variant:
                    continue
                jobs.append((t, m, k))
    if not jobs:
        raise ToolError("no build selected")
    return report(args, a64["exceptions"], len(jobs), lambda ex: [
        ex.submit(a64_audit_build, policy, dit, *j, args.keep) for j in jobs])


def report(args, exceptions, njobs, submit):
    """Runs the builds (`submit` hands them to the pool), prints their findings, checks the
    exceptions' use and the pinned counts, and pins them with --bless: the exit status."""
    lock = {}
    if os.path.exists(LOCK):
        with open(LOCK) as f:
            lock = json.load(f)
    t0 = time.time()
    total, dump, results = 0, [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = submit(ex)
        for fut in concurrent.futures.as_completed(futs):
            try:
                r = fut.result()
            except BaseException:
                # the audit failed: the builds not started yet are not run (exit status 2)
                ex.shutdown(wait=False, cancel_futures=True)
                raise
            results.append(r)
            if not args.bless:
                r["findings"] += compare_lock(lock, r)
            n = len(r["findings"])
            total += n
            for mn, ops, f, inner, chain, why, where in r["findings"]:
                dump.append({"build": r["build"], "mnemonic": mn, "operands": ops, "function": f,
                             "inner": inner, "where": where, "why": why, "chain": chain})
            exc = sum(r["counts"].values())
            tables = f", {r['tables']} jumps through tables" if "tables" in r else ""
            print(f"{'FINDINGS' if n else 'ok'} {r['build']}: {r['functions']} functions, "
                  f"{r['instructions']} instructions, {n} findings, {exc} excepted{tables}, "
                  f"{r['seconds']:.0f} s", flush=True)
            if args.list_outside:
                for f in r["outside"]:
                    print(f"    outside the crate: {f[:160]}")
            if args.summary:
                agg = {}
                for mn, ops, f, inner, chain, why, where in r["findings"]:
                    if mn in ("CALL", "LOCK"):
                        inner, where = ops, why[:60]
                    key = (mn, re.sub(r"\{closure#\d+\}", "{closure}", inner)[:110], where)
                    agg[key] = agg.get(key, 0) + 1
                for (mn, inner, w), c in sorted(agg.items(), key=lambda kv: -kv[1]):
                    print(f"    {c:5} {mn:12} {inner[:110]} ({w})")
                continue
            for mn, ops, f, inner, chain, why, where in r["findings"][: args.max_findings]:
                at = " <- ".join(f"{fn} ({w.split('/')[-1]})" for fn, w in chain[:4])
                print(f"    {mn} {ops} [{why}] in {f[:120]}\n      at {at[:400]}")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(dump, f, indent=0)
    if args.functions:
        with open(args.functions, "w") as f:
            json.dump({r["build"]: r["audited"] for r in results}, f, indent=0)
    if not (args.target or args.cpu or args.features or args.mode or args.policy
            or args.variant):
        # every build ran: each site and name of an exception must have allowed something
        used = set().union(*(r["used"] for r in results))
        for i, ex in enumerate(exceptions):
            for site in (ex.get("sites", []) + ex.get("unattributed", [])
                         + (["everywhere"] if ex.get("everywhere") else [])):
                if (i, site) not in used:
                    total += 1
                    print(f"FINDINGS stale exception: {'/'.join(ex['mnemonics'])} at {site} "
                          "allowed nothing in any build (remove it from policy.json)")
    if args.bless:
        for r in results:
            lock[r["build"]] = dict(sorted(r["counts"].items()))
        with open(LOCK, "w") as f:
            json.dump(dict(sorted(lock.items())), f, indent=1, ensure_ascii=False)
            f.write("\n")
        print(f"pinned the exceptions' counts of {len(results)} builds in {LOCK}")
    print(f"{njobs} builds, {total} findings, {time.time() - t0:.0f} s")
    return 1 if total else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ToolError as e:
        print(f"doit: {e}", file=sys.stderr)
        sys.exit(2)
    except Exception as e:  # noqa: BLE001 (any failure of the tool is exit status 2)
        print(f"doit: the audit failed: {e!r}", file=sys.stderr)
        sys.exit(2)
