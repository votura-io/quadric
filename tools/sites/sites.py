#!/usr/bin/env python3
"""The sites of the instructions whose path or time may depend on their operands, by source line,
in the builds of a quadric crate for the targets without an instruction audit: bare-metal 32-bit Arm
(thumbv6m-none-eabi, thumbv7m-none-eabi, thumbv7em-none-eabihf) and riscv64gc-unknown-linux-musl.

Each build is a program that CI's job `qemu` runs, built again in release with line tables: the
crate's program of known answers for the boards (`<crate>/tools/qemu`) on 32-bit Arm, and its test
`kat` on riscv64, with and without `constant-time` (and quadric-mqom's low-memory mode). The tool
disassembles it (`llvm-objdump` of the toolchain's `llvm-tools`), takes the instructions of each
class below, finds the source line that each comes from (`addr2line` of the `addr2line` crate, which
follows the inlined calls), and keeps the innermost line of the crate's `src/`, by its file, its
function and its text, not its number. An instruction in a function of the standard library or of a
dependency that is generic over the crate's types, with no line of the crate, is kept by its
function and its own line. The lines must be those of `<crate>/tools/sites/sites.json`, which were
read when recorded (README.md of this directory): a new one, or a recorded one gone, fails.

Classes, by target (the README says why):
- `branch`: a conditional branch (`b<cond>`, `cbz`, `cbnz`, RISC-V's `b*`).
- `it`: Thumb-2's `IT`, whose instructions the manuals of the Cortex-M3 and M4 time only when their
  condition holds.
- `div`: `udiv` and `sdiv`, RISC-V's `div`, `divu`, `rem`, `remu` and their 32-bit forms.
- `longmul`: on thumbv7m (Cortex-M3) `umull`, `smull`, `umlal` and `smlal`, which end early by the
  size of their operands.
- `table`: Thumb-2's `tbb` and `tbh`, and RISC-V's jumps through a register other than returns.
- `indexed`: on 32-bit Arm a load or store at a register plus a register.
- `call:<name>`: a call of a routine of the compiler's runtime that divides, multiplies, shifts,
  counts or compares (`__aeabi_uidiv`, `__aeabi_lmul`, `__aeabi_llsl`, `memcmp` and their kin).

With `--probes` the crate's probes (`src/probes.rs`, behind `--cfg quadric_<crate>_probes`) are
built into the same programs and checked by side-channel-toolkit's `ct-asmcheck`: every
`quadric_<crate>_probe_` function must have no finding, and every `quadric_<crate>_leaky_` one, a
leak planted on purpose, at least one.

    python3 tools/sites/sites.py uov [--record] [--probes] [--targets T,...] [--toolchain 1.100.1]
"""

import argparse
import bisect
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRATES = ('uov', 'mayo', 'qruov', 'mqom')
THUMB = ('thumbv6m-none-eabi', 'thumbv7m-none-eabi', 'thumbv7em-none-eabihf')
RISCV = 'riscv64gc-unknown-linux-musl'
TARGETS = THUMB + (RISCV,)
# The flags of CI's job `qemu` for riscv64: a static musl program that rust-lld links.
MUSL_FLAGS = ['-C', 'linker-flavor=ld.lld', '-C', 'link-self-contained=yes', '-C',
              'target-feature=+crt-static']
TOOLCHAIN = '1.100.1'
ADDR2LINE_VERSION = '0.27.1'

# Routines of compiler-builtins that divide, multiply, shift, count or compare: their time may
# depend on their operands (a division's), or no vendor document gives it.
HELPER = re.compile(
    r'(__aeabi_(?:uidiv|uidivmod|idiv|idivmod|uldivmod|ldivmod|lmul|llsl|llsr|lasr|lcmp|ulcmp)'
    r'|__u?(?:div|mod)[sdt]i3|__u?divmod[sdt]i4|__mul[sdt]i3|__mulo[sdt]i4'
    r'|__(?:ashl|ashr|lshr)[dt]i3'
    r'|__(?:clz|ctz|popcount|parity|ffs)[sdt]i2|__u?cmp[dt]i2|memcmp|bcmp)$')
SYMBOL = re.compile(r'<([^<>+]+)(?:\+0x[0-9a-f]+)?>')
COND = 'eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le'
THUMB_BRANCH = re.compile(rf'^(?:b(?:{COND})|cbz|cbnz)(?:\.[nw])?$')
THUMB_IT = re.compile(r'^it[te]{0,3}$')
# Inside an `IT` block llvm-objdump writes an instruction's condition after its mnemonic
# (`ldrne.w`, `udivne`, `blne`): the classes below take it too.
CONDITION = f'(?:{COND})?'
THUMB_LONGMUL = re.compile(rf'^(?:umull|smull|umlal|smlal){CONDITION}$')
THUMB_DIV = re.compile(rf'^(?:udiv|sdiv){CONDITION}(?:\.w)?$')
THUMB_TABLE = re.compile(rf'^tb[bh]{CONDITION}(?:\.w)?$')
THUMB_MEMORY = re.compile(rf'^(?:ldr|str)(?:b|h|sb|sh)?{CONDITION}(?:\.[nw])?$')
THUMB_INDEXED = re.compile(r'\[\s*(?:r\d+|sb|sl|fp|ip|sp|lr|pc)\s*,\s*(?:r\d+|sb|sl|fp|ip|lr)\b')
THUMB_CALL = re.compile(rf'^(?:bl|blx|b){CONDITION}(?:\.[nw])?$')
THUMB_BX = re.compile(rf'^(?:bx|blx){CONDITION}$')
RISCV_BRANCH = re.compile(
    r'^(?:c\.)?(?:beq|bne|blt|bge|bltu|bgeu|beqz|bnez|blez|bgez|bltz|bgtz|bgt|ble|bgtu|bleu)$')
RISCV_DIV = re.compile(r'^(?:div|divu|rem|remu)w?$')
RISCV_JUMP = re.compile(r'^(?:c\.)?(?:jr|jalr)$')
RISCV_CALL = re.compile(r'^(?:c\.)?(?:jal|j|call|tail|jalr|jr)$')
FUNCTION = re.compile(r'^([0-9a-f]+) <(.+)>:$')
INSTRUCTION = re.compile(r'^\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*?))?\s*$')
LOCATION = re.compile(r'^(.*):(\d+|\?)(?: \(discriminator \d+\))?$')
# The reason that a reader gives a line of the records (README.md): what the instructions there
# test, divide or index, and why it is public, or, with `variable`, a site on a secret that the
# builds without `constant-time` have by design, as the crate's README says, which no build with
# `constant-time` may have.
READ = re.compile(
    r'^(?:loop|bounds|length|size|parameter|public|declassified|constant|variable): \S')


# The families of conditions: a mask that LLVM turns into a branch tests a sign or an equality,
# where a check of bounds compares unsigned values, so a family new on a line is a new site.
FAMILY = {'eq': 'eq', 'ne': 'eq', 'cs': 'unsigned', 'hs': 'unsigned', 'cc': 'unsigned',
          'lo': 'unsigned', 'hi': 'unsigned', 'ls': 'unsigned', 'ge': 'signed', 'lt': 'signed',
          'gt': 'signed', 'le': 'signed', 'mi': 'signed', 'pl': 'signed', 'vs': 'overflow',
          'vc': 'overflow'}
RISCV_FAMILY = {'beq': 'eq', 'bne': 'eq', 'beqz': 'eq', 'bnez': 'eq', 'bltu': 'unsigned',
                'bgeu': 'unsigned', 'bgtu': 'unsigned', 'bleu': 'unsigned'}


def classify(target, mnemonic, operands):
    """The class of an instruction of `target` (module docs), or None."""
    m = mnemonic.lower()
    if target in THUMB:
        if THUMB_BRANCH.match(m):
            if m.startswith('cb'):
                return 'branch:eq'
            return 'branch:' + FAMILY[m[1:3]]
        if THUMB_IT.match(m):
            cond = operands.split()[0].lower() if operands.split() else ''
            return 'it:' + FAMILY.get(cond, cond or '?')
        if THUMB_DIV.match(m):
            return 'div'
        if target == 'thumbv7m-none-eabi' and THUMB_LONGMUL.match(m):
            return 'longmul'
        if THUMB_TABLE.match(m):
            return 'table'
        ops = operands.replace(' ', '').lower()
        if THUMB_BX.match(m) and re.match(r'^(?:r\d+|sb|sl|fp|ip)$', ops):
            # `bx` and `blx` through a register other than `lr`: a jump or call by a pointer
            return 'table'
        if re.match(r'^(?:mov|add)(?:\.[nw])?$', m) and ops.startswith('pc,') \
                or THUMB_MEMORY.match(m) and ops.startswith('pc,') and not ops.startswith('pc,[sp'):
            return 'table'
        if THUMB_CALL.match(m):
            s = SYMBOL.search(operands)
            if s and HELPER.match(s.group(1)):
                return 'call:' + s.group(1)
            return None
        if THUMB_MEMORY.match(m) and THUMB_INDEXED.search(operands):
            return 'indexed'
        return None
    if RISCV_BRANCH.match(m):
        return 'branch:' + RISCV_FAMILY.get(m.removeprefix('c.'), 'signed')
    if RISCV_DIV.match(m):
        return 'div'
    s = SYMBOL.search(operands)
    if RISCV_CALL.match(m) and s and HELPER.match(s.group(1)):
        return 'call:' + s.group(1)
    if RISCV_JUMP.match(m) and not s:
        # `jr` and `jalr` through a register: a jump table, or a call through a pointer
        return 'table'
    return None


def strip_generics(name):
    """`name` without its generic arguments and without the hash of a symbol."""
    name = re.sub(r'::h[0-9a-f]{16}$', '', name)
    out, depth = [], 0
    name = name.replace('->', '\x00')   # the arrow of a function type is no bracket
    for c in name:
        if c == '<':
            depth += 1
        elif c == '>' and depth:
            depth -= 1
        elif depth == 0:
            out.append(c)
    return ''.join(out).replace('\x00', '->')


def base_name(function):
    """The last segment of a function's path without generics: `s_and_p3`, `{closure#0}`."""
    parts = [p for p in strip_generics(function).split('::') if p]
    return parts[-1] if parts else function


def normal_path(path, root):
    """A file of the checkout relative to it, the standard library's from `library/`, a
    dependency's from `registry/`, so that the records do not depend on the machine."""
    if path.startswith(root + '/'):
        return path[len(root) + 1:]
    m = re.search(r'/registry/src/[^/]+/(.+)$', path)
    if m:
        return 'registry/' + m.group(1)
    m = re.search(r'/git/checkouts/[^/]+/[^/]+/(.+)$', path)
    if m:
        return 'git/' + m.group(1)
    m = re.search(r'/library/([^/]+/.+)$', path)
    if m:
        return 'library/' + m.group(1)
    return path


class Sources:
    """The lines of the checkout's files, each without its indentation and spacing."""

    def __init__(self):
        self.files = {}

    def text(self, path, line):
        if path not in self.files:
            try:
                with open(path, encoding='utf-8') as f:
                    self.files[path] = f.read().split('\n')
            except OSError:
                self.files[path] = []
        lines = self.files[path]
        if 0 < line <= len(lines):
            return ' '.join(lines[line - 1].split())
        return f'<line {line}>'


def has_functions(listing):
    """Whether an llvm-objdump listing shows a function, on any of its lines."""
    return re.search(FUNCTION.pattern, listing, re.M) is not None


def parse_disassembly(listing, target):
    """The classified instructions of an llvm-objdump listing: (address, symbol, class)."""
    out, symbol = [], None
    for line in listing.splitlines():
        m = FUNCTION.match(line)
        if m:
            symbol = m.group(2)
            continue
        m = INSTRUCTION.match(line)
        if not m or symbol is None:
            continue
        cls = classify(target, m.group(2), m.group(3) or '')
        if cls:
            out.append((int(m.group(1), 16), symbol, cls))
    return out


def parse_nm(output):
    """The ranges of the functions that `llvm-nm -S --defined-only` lists with a size, the bit of
    Thumb taken off their addresses, merged where they overlap or touch (aliases share a range):
    [(start, end)], sorted and disjoint."""
    ranges = []
    for line in output.splitlines():
        m = re.match(r'^([0-9a-f]+) ([0-9a-f]+) [tTwW] ', line)
        if m and int(m.group(2), 16):
            start = int(m.group(1), 16) & ~1
            ranges.append((start, start + int(m.group(2), 16)))
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def in_function(address, ranges, starts):
    """Whether `address` lies in one of the functions' ranges (`starts`: their starts)."""
    i = bisect.bisect_right(starts, address) - 1
    return i >= 0 and address < ranges[i][1]


def parse_addr2line(output):
    """addr2line's frames (`-a -f -i -C`), innermost first, by address: [(function, path, line)]."""
    frames, current, pending = {}, None, None
    for line in output.splitlines():
        if re.fullmatch(r'0x[0-9a-f]+', line):
            current = int(line, 16)
            frames[current] = []
            pending = None
            continue
        if current is None:
            continue
        if pending is None:
            pending = line
            continue
        m = LOCATION.match(line)
        if m:
            path, number = m.group(1), int(m.group(2)) if m.group(2) != '?' else 0
        else:
            path, number = line, 0
        frames[current].append((pending, path, number))
        pending = None
    return frames


def site_key(frames, crate, root, sources):
    """The record of an instruction from its frames, (key, whether its line is known), or None
    when it is not the crate's code. A site without a line is counted (module docs)."""
    src = os.path.join(root, crate, 'src') + '/'
    real = os.path.realpath(root)
    for function, path, line in frames:
        path = os.path.normpath(path) if path.startswith('/') else path
        if real != root and path.startswith(real + '/'):
            path = root + path[len(real):]
        if path.startswith(src):
            if not line:
                return f'{normal_path(path, root)} | {base_name(function)} | <no line>', False
            return f'{normal_path(path, root)} | {base_name(function)} | ' \
                   f'{sources.text(path, line)}', True
    if not frames:
        return None
    # generic code of the standard library or of a dependency, instantiated with the crate's types
    # and not inlined into the crate's functions: by its function, with its generic arguments
    outer = re.sub(r'::h[0-9a-f]{16}$', '', frames[-1][0])
    if f'quadric_{crate}::' not in outer:
        return None
    function, path, line = frames[0]
    where = normal_path(os.path.normpath(path), root) if path.startswith('/') else path
    if not line:
        return f'{where} <no line> | {outer}', False
    return f'{where}:{line} | {outer}', True


def run(command, env=None, capture=True, cwd=ROOT):
    result = subprocess.run(command, env=env, cwd=cwd, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None)
    return result


def builds(crate):
    """A crate's builds on each target: (name, features of `constant-time`, cfgs)."""
    out = [('default', False, []), ('constant-time', True, [])]
    if crate == 'mqom':
        low = ['quadric_mqom_memory="low"']
        out += [('low', False, low), ('low+constant-time', True, low)]
    return out


def build(crate, target, constant_time, cfgs, args, target_dir):
    """Builds one program with line tables and gives the path of its executable."""
    # Nothing of the caller's environment that changes a build: the profiles, the flags, the
    # targets' linkers, and the crates' variables of build time (quadric-qruov's program reads
    # QUADRIC_KAT_CATEGORIES), which CI's job `qemu` does not set.
    env = {k: v for k, v in os.environ.items()
           if not (k.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_', 'QUADRIC_'))
                   or k in ('RUSTFLAGS', 'CARGO_BUILD_RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS',
                            'CARGO_INCREMENTAL', 'CARGO_BUILD_TARGET'))}
    env['CARGO_PROFILE_RELEASE_DEBUG'] = 'line-tables-only'
    env['CARGO_PROFILE_BENCH_DEBUG'] = 'line-tables-only'
    flags = []
    for c in cfgs:
        flags += ['--cfg', c]
    toolchain = ['+' + args.toolchain] if args.toolchain else []
    if target in THUMB:
        # what CI's job `qemu` builds the boards' program with
        env['QUADRIC_KAT_VECTORS'] = '2' if crate == 'qruov' else '5'
        env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(flags)
        features = ['--features', 'constant-time,zeroize'] if constant_time else []
        command = ['cargo', *toolchain, 'build', '--locked', '--release', '-p',
                   f'quadric-{crate}-qemu', '--target', target, *features]
        want = lambda a: a.get('target', {}).get('name') == f'quadric-{crate}-qemu'
    else:
        env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(MUSL_FLAGS + flags)
        env['CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER'] = 'rust-lld'
        features = ['--features', 'constant-time'] if constant_time else []
        command = ['cargo', *toolchain, 'test', '--locked', '--release', '--no-run', '-p',
                   f'quadric-{crate}', '--target', target, '--test', 'kat', *features]
        want = lambda a: a.get('target', {}).get('name') == 'kat'
    command += ['--target-dir', target_dir, '--message-format=json-render-diagnostics']
    result = run(command, env=env)
    if result.returncode != 0:
        sys.stderr.write(result.stderr[-4000:])
        raise SystemExit(f'build failed: {" ".join(command)}')
    executable = None
    for line in result.stdout.splitlines():
        try:
            artifact = json.loads(line)
        except ValueError:
            continue
        if artifact.get('reason') == 'compiler-artifact' and want(artifact) \
                and artifact.get('executable'):
            executable = artifact['executable']
    if not executable:
        raise SystemExit(f'no executable from: {" ".join(command)}')
    return executable


def tool_paths(args):
    toolchain = ['+' + args.toolchain] if args.toolchain else []
    sysroot = run(['rustc', *toolchain, '--print', 'sysroot'])
    version = run(['rustc', *toolchain, '-vV'])
    host = re.search(r'^host: (\S+)$', version.stdout, re.M)
    if sysroot.returncode != 0 or version.returncode != 0 or not host:
        raise SystemExit(f'no rustc {args.toolchain or ""}: {sysroot.stderr[:500]}')
    sysroot, host = sysroot.stdout.strip(), host.group(1)
    objdump = os.path.join(sysroot, 'lib', 'rustlib', host, 'bin', 'llvm-objdump')
    if not os.path.exists(objdump) or not os.path.exists(objdump[:-len('objdump')] + 'objcopy'):
        raise SystemExit(f'no {objdump}: rustup component add llvm-tools --toolchain '
                         f'{args.toolchain}')
    addr2line = args.addr2line or shutil.which('addr2line-rs') or shutil.which('addr2line')
    if not addr2line:
        raise SystemExit('no addr2line: cargo install addr2line --version '
                         f'{ADDR2LINE_VERSION} --features bin --locked')
    version = run([addr2line, '--version']).stdout.strip()
    if 'GNU' in version:
        raise SystemExit(f'{addr2line} is GNU addr2line: the tool takes the addr2line crate\'s '
                         f'(cargo install addr2line --version {ADDR2LINE_VERSION} --features bin)')
    return objdump, addr2line


def sites_of(crate, target, executable, objdump, addr2line, sources):
    """The records of one executable: {class: {key: count}} and an example of each key."""
    # rust-lld keeps the assembler's local labels in riscv64's programs (`.L0 `, `.Lpcrel_hi<n>`),
    # and addr2line names a frame that is not inlined by the nearest symbol, so the copy that the
    # tool reads has none of them: its frames and llvm-objdump's functions get their real names.
    objcopy = objdump[:-len('objdump')] + 'objcopy'
    copy = executable + '.sites'
    stripped = run([objcopy, '--regex', '--strip-symbol=^\\.L.*', executable, copy])
    if stripped.returncode != 0:
        raise SystemExit(f'llvm-objcopy failed on {executable}: {stripped.stderr[:2000]}')
    executable = copy
    disassembly = run([objdump, '-d', '--no-show-raw-insn', executable])
    if disassembly.returncode != 0 or not has_functions(disassembly.stdout):
        raise SystemExit(f'llvm-objdump failed on {executable}: {disassembly.stderr[:2000]}')
    listing = disassembly.stdout
    # Only the instructions of functions: lld fills the gaps between Thumb functions with 0xd4d4,
    # which disassembles as `bmi` under the function before, and which never runs.
    nm = run([objdump[:-len('objdump')] + 'nm', '-S', '--defined-only', executable])
    ranges = parse_nm(nm.stdout)
    if nm.returncode != 0 or not ranges:
        raise SystemExit(f'llvm-nm failed on {executable}: {nm.stderr[:2000]}')
    starts = [r[0] for r in ranges]
    instructions = [i for i in parse_disassembly(listing, target)
                    if in_function(i[0], ranges, starts)]
    query = '\n'.join(f'0x{a:x}' for a, _, _ in instructions)
    result = subprocess.run([addr2line, '-e', executable, '-a', '-f', '-i', '-C'], input=query,
                            text=True, capture_output=True)
    if result.returncode != 0:
        raise SystemExit(f'addr2line failed on {executable}: {result.stderr[:2000]}')
    frames = parse_addr2line(result.stdout)
    found, exact, examples = defaultdict(lambda: defaultdict(int)), {}, {}
    for address, symbol, cls in instructions:
        site = site_key(frames.get(address, []), crate, ROOT, sources)
        if site is None:
            continue
        key, known = site
        found[cls][key] += 1
        exact[key] = known
        examples.setdefault((cls, key), (address, symbol, frames.get(address, [])))
    return found, exact, examples


def describe(example):
    address, symbol, frames = example
    chain = ' <- '.join(f'{base_name(f)} {normal_path(p, ROOT)}:{n}' for f, p, n in frames[:6])
    return f'0x{address:x} in {symbol[:100]}: {chain}'


def check_probes(crate, target, executable, asmcheck):
    result = run([asmcheck, executable, '--clean', f'quadric_{crate}_probe_', '--leaky',
                  f'quadric_{crate}_leaky_'])
    return result.returncode, result.stdout + result.stderr


def self_test():
    """The readings of the listings and of addr2line, on lines written out here."""
    t6, t7, rv = 'thumbv6m-none-eabi', 'thumbv7m-none-eabi', RISCV
    cases = [
        (t6, 'beq', '0x11da8 <f+0x250> @ imm = #0x6', 'branch:eq'),
        (t6, 'bmi', '0x1 <f>', 'branch:signed'),
        (t7, 'bhs.w', '0x1 <f>', 'branch:unsigned'),
        (t7, 'cbnz', 'r0, 0x1 <f>', 'branch:eq'),
        (t7, 'it', 'ne', 'it:eq'),
        (t7, 'ite', 'mi', 'it:signed'),
        (t7, 'itte', 'eq', 'it:eq'),
        (t7, 'umull', 'r0, r1, r2, r3', 'longmul'),
        ('thumbv7em-none-eabihf', 'umull', 'r0, r1, r2, r3', None),
        (t7, 'udiv', 'r0, r1, r2', 'div'),
        (t7, 'tbb', '[pc, r0]', 'table'),
        (t6, 'bl', '0x3d1c <__aeabi_uidivmod> @ imm = #-0xe08c', 'call:__aeabi_uidivmod'),
        (t6, 'bl', '0x3d1c <__aeabi_lmul>', 'call:__aeabi_lmul'),
        (t6, 'bl', '0x3d1c <__aeabi_memcpy>', None),
        (t7, 'b.w', '0x3d1c <__aeabi_uldivmod>', 'call:__aeabi_uldivmod'),
        (t6, 'ldrb', 'r0, [r1, r2]', 'indexed'),
        (t7, 'ldr.w', 'r0, [r1, r2, lsl #2]', 'indexed'),
        (t6, 'ldr', 'r0, [sp, #0x50]', None),
        (t6, 'ldr', 'r0, [pc, #0x3b8]', None),
        (t6, 'str', 'r0, [r4, r5]', 'indexed'),
        (t6, 'muls', 'r0, r1, r0', None),
        (t6, 'b', '0x12b5a <f+0x322>', None),
        (rv, 'bltz', 'a0, 0x1 <f>', 'branch:signed'),
        (rv, 'bgeu', 'a0, a1, 0x1 <f>', 'branch:unsigned'),
        (rv, 'c.bnez', 'a0, 0x1 <f>', 'branch:eq'),
        (rv, 'divu', 'a0, a1, a2', 'div'),
        (rv, 'remuw', 'a0, a1, a2', 'div'),
        (rv, 'mulhu', 'a0, a1, a2', None),
        (rv, 'jal', '0x1234 <__udivti3>', 'call:__udivti3'),
        (rv, 'jr', 'a5', 'table'),
        (rv, 'ret', '', None),
        (rv, 'jalr', '0x10(ra) <memcpy>', None),
        (rv, 'jr', '0x2a(t1) <__udivti3>', 'call:__udivti3'),
        (rv, 'jr', '0x2a(t1) <_RNvCs_11quadric_uov9sign_core>', None),
        (t7, 'ldrbne', 'r0, [r1, r2]', 'indexed'),
        (t7, 'ldrne.w', 'r0, [r1, r2, lsl #2]', 'indexed'),
        (t7, 'ldrne.w', 'r12, [r7, #0x1c]', None),
        (t7, 'strbeq', 'r0, [r1, r2]', 'indexed'),
        (t7, 'udivne', 'r0, r1, r2', 'div'),
        (t7, 'umullne', 'r0, r1, r2, r3', 'longmul'),
        (t7, 'blne', '0x3ed0 <memcmp>', 'call:memcmp'),
        (t7, 'blne', '0x3ed0 <_RNvCs_7___rustc14___rust_dealloc>', None),
        (t7, 'bls', '0x1 <f>', 'branch:unsigned'),
        (t7, 'blo', '0x1 <f>', 'branch:unsigned'),
        (t7, 'bx', 'lr', None),
        (t7, 'bx', 'r3', 'table'),
        (t6, 'blx', 'r3', 'table'),
        (t6, 'mov', 'pc, r0', 'table'),
        (t7, 'ldr', 'pc, [sp], #4', None),
        (t7, 'ldr.w', 'pc, [r0, r1, lsl #2]', 'table'),
        (t6, 'pop', '{r4, r5, r7, pc}', None),
        (t7, 'mls', 'r0, r1, r2, r3', None),
    ]
    failures = 0
    for target, m, ops, want in cases:
        got = classify(target, m, ops)
        if got != want:
            print(f'self-test: {target} {m} {ops}: {got}, want {want}')
            failures += 1
    listing = ('00012838 <_RINvNtCs_11quadric_uov6matrix8s_and_p3>:\n'
               '   1284c:      \tbne\t0x1287c <_RINv+0x44> @ imm = #0x2c\n'
               '   12850:      \tcmp\tr5, r0\n')
    header = ('\nquadric-uov-qemu.sites:\tfile format elf32-littlearm\n\n'
              'Disassembly of section .text:\n\n')
    if not has_functions(header + listing) or has_functions(header):
        print('self-test: a listing with functions')
        failures += 1
    if parse_disassembly(listing, t6) != [(0x1284c, '_RINvNtCs_11quadric_uov6matrix8s_and_p3',
                                            'branch:eq')]:
        print('self-test: the listing')
        failures += 1
    output = ('0x00000000000128f0\nspec_next<usize>\n/r/lib/rustlib/src/rust/library/core/src/iter/'
              'range.rs:1100\nnext<usize>\n/r/x/library/core/src/iter/range.rs:1185 (discriminator'
              ' 2)\nquadric_uov::matrix::s_and_p3::<quadric_uov::gf256::Gf256>\n/c/uov/src/'
              'matrix.rs:62\n0x0000000000000010\n??\n??:0\n0x0000000000000020\nmul8<u8>\n'
              '/c/uov/src/swar.rs:?\n')
    frames = parse_addr2line(output)
    want = {0x128f0: [('spec_next<usize>', '/r/lib/rustlib/src/rust/library/core/src/iter/range.rs',
                       1100), ('next<usize>', '/r/x/library/core/src/iter/range.rs', 1185),
                      ('quadric_uov::matrix::s_and_p3::<quadric_uov::gf256::Gf256>',
                       '/c/uov/src/matrix.rs', 62)],
            0x10: [('??', '??', 0)], 0x20: [('mul8<u8>', '/c/uov/src/swar.rs', 0)]}
    if frames != want:
        print(f'self-test: addr2line {frames}')
        failures += 1

    class Lines:
        def text(self, path, line):
            return f'text {line}'
    if site_key(want[0x128f0], 'uov', '/c', Lines()) != \
            ('uov/src/matrix.rs | s_and_p3 | text 62', True) \
            or site_key(want[0x20], 'uov', '/c', Lines()) != \
            ('uov/src/swar.rs | mul8 | <no line>', False):
        print('self-test: the innermost line of the crate')
        failures += 1
    core_only = [('fold<x>', '/h/.rustup/t/lib/rustlib/src/rust/library/core/src/iter/m.rs', 7),
                 ('<core::iter::Map<I, F> as core::iter::Iterator>::fold::<(), quadric_uov::'
                  'f::{closure#0}>', '/rustc/abc/library/core/src/iter/m.rs', 9)]
    if site_key(core_only, 'uov', '/c', Lines()) != \
            ('library/core/src/iter/m.rs:7 | <core::iter::Map<I, F> as core::iter::Iterator>'
             '::fold::<(), quadric_uov::f::{closure#0}>', True):
        print(f'self-test: generic code {site_key(core_only, "uov", "/c", Lines())}')
        failures += 1
    runner = [('main', '/c/uov/tools/qemu/src/main.rs', 3), ('quadric_uov_qemu::main', '/c/x', 1)]
    if site_key(runner, 'uov', '/c', Lines()) is not None:
        print('self-test: the runner is not the crate')
        failures += 1
    if base_name('quadric_uov::apply::<fn(u8) -> u8>') != 'apply' \
            or normal_path('/r/lib/rustlib/src/rust/library/stdarch/crates/x.rs', '/c') \
            != 'library/stdarch/crates/x.rs' \
            or normal_path('/h/.cargo/git/checkouts/dep-1a2b/3c4d/src/lib.rs', '/c') \
            != 'git/src/lib.rs' or normal_path('/c/uov/src/lib.rs', '/c') != 'uov/src/lib.rs':
        print('self-test: arrows and paths')
        failures += 1
    if base_name('<quadric_uov::PublicKey as core::clone::Clone>::clone') != 'clone' \
            or base_name('tables<quadric_uov::gf256::Gf256>') != 'tables' \
            or base_name('quadric_uov::f::{closure#0}') != '{closure#0}':
        print('self-test: base names')
        failures += 1
    nm = ('00010001 00000010 T f\n00010011 00000004 t g\n00010020 T unsized\n'
          '00010040 00000020 W h\n00020000 00000100 D data\n')
    ranges = parse_nm(nm)
    starts = [r[0] for r in ranges]
    inside = [a for a in (0x10000, 0x1000e, 0x10010, 0x10013, 0x10014, 0x10020, 0x10050,
                          0x10060, 0x20010) if in_function(a, ranges, starts)]
    if ranges != [(0x10000, 0x10014), (0x10040, 0x10060)] \
            or inside != [0x10000, 0x1000e, 0x10010, 0x10013, 0x10050]:
        print(f'self-test: the functions\' ranges {ranges} {inside}')
        failures += 1
    if builds_of([('t', ['default', 'low']), ('u', {'constant-time': 2})]) != \
            {'default', 'low', 'constant-time'}:
        print('self-test: the builds of a line')
        failures += 1
    if not READ.match('variable: early exit, README Features') or READ.match('variable:') \
            or READ.match('todo: x'):
        print('self-test: the reasons')
        failures += 1
    records = {'toolchain': '1.100.1',
               'read': {'div | a | f | x': 'length: n', 'branch:eq | b': ''},
               'sites': {'thumbv7m-none-eabi': {'div': {'a | f | x': ['constant-time', 'default']}},
                         'riscv64gc-unknown-linux-musl': {'branch:eq': {'b': {'default': 3}},
                                                          'div': {'a | f | x': ['default']}}}}
    path = os.path.join(os.environ.get('TMPDIR', '/tmp'), f'sites-self-test-{os.getpid()}.json')
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(dump_records(records, 'uov'))
        back = load_records(path, 'uov')
    finally:
        os.remove(path)
    if back['read'] != records['read'] or back['toolchain'] != '1.100.1' or \
            sorted(back['sites']['thumbv7m-none-eabi']['div']['a | f | x']) != \
            ['constant-time', 'default'] or back['sites']['riscv64gc-unknown-linux-musl'] != \
            records['sites']['riscv64gc-unknown-linux-musl']:
        print(f'self-test: the records on disk {back}')
        failures += 1
    print(f'self-test: {len(cases)} classifications, {failures} failures')
    return failures == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('crate', nargs='?', choices=CRATES)
    parser.add_argument('--targets', default=','.join(TARGETS))
    parser.add_argument('--toolchain', default=TOOLCHAIN,
                        help=f'the rustc of the records ({TOOLCHAIN}), empty for the default')
    parser.add_argument('--record', action='store_true', help='write the records')
    parser.add_argument('--probes', action='store_true', help='check the probes too')
    parser.add_argument('--probes-only', action='store_true')
    parser.add_argument('--target-dir', default=os.path.join(ROOT, 'target', 'sites'))
    parser.add_argument('--addr2line', help='the addr2line crate\'s binary')
    parser.add_argument('--asmcheck', help='side-channel-toolkit\'s ct-asmcheck')
    parser.add_argument('--list', action='store_true',
                        help='print every line with its reason and an example')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        sys.exit(0 if self_test() else 1)
    if not args.crate:
        parser.error('a crate')
    if not self_test():
        sys.exit(1)
    targets = [t for t in args.targets.split(',') if t]
    if not targets:
        parser.error('no target')
    for t in targets:
        if t not in TARGETS:
            parser.error(f'unknown target {t}')
    records_path = os.path.join(ROOT, args.crate, 'tools', 'sites', 'sites.json')
    objdump, addr2line = tool_paths(args)
    asmcheck = None
    if args.probes or args.probes_only:
        asmcheck = args.asmcheck or shutil.which('ct-asmcheck')
        if not asmcheck:
            raise SystemExit('no ct-asmcheck: cargo install side-channel-toolkit --version 0.2.5 '
                             '--features asmcheck --bin ct-asmcheck --locked')
    sources = Sources()
    # target -> class -> key -> build -> count of sites
    current = {t: defaultdict(lambda: defaultdict(dict)) for t in targets}
    examples, exact = {}, {}
    failures = 0
    for target in targets:
        for name, constant_time, cfgs in builds(args.crate):
            if not args.probes_only:
                t0 = time.time()
                executable = build(args.crate, target, constant_time, cfgs, args,
                                   os.path.join(args.target_dir, 'sites'))
                found, known, ex = sites_of(args.crate, target, executable, objdump, addr2line,
                                            sources)
                exact.update(known)
                for cls, keys in found.items():
                    for key, count in keys.items():
                        current[target][cls][key][name] = count
                        examples.setdefault((target, cls, key), ex[(cls, key)])
                counts = ', '.join(f'{c} {sum(k.values())}/{len(k)}'
                                   for c, k in sorted(found.items()))
                print(f'{target}/{name}: {counts} (sites/lines), {time.time() - t0:.0f} s',
                      flush=True)
            if asmcheck:
                probe_cfgs = cfgs + [f'quadric_{args.crate}_probes']
                executable = build(args.crate, target, constant_time, probe_cfgs, args,
                                   os.path.join(args.target_dir, 'probes'))
                code, report = check_probes(args.crate, target, executable, asmcheck)
                last = report.strip().splitlines()[-1] if report.strip() else ''
                print(f'{target}/{name} probes: exit {code}: {last}', flush=True)
                if code != 0:
                    print(report)
                    failures += 1
    if args.probes_only:
        sys.exit(1 if failures else 0)
    # A site whose line is known is recorded by the builds that have it, one without a line by its
    # count in each build, since its key is its function alone.
    built = {}
    for target in targets:
        built[target] = {
            cls: {k: sorted(v) if exact[k] else dict(sorted(v.items()))
                  for k, v in sorted(keys.items())}
            for cls, keys in sorted(current[target].items())}
    recorded = load_records(records_path, args.crate)
    if args.record:
        old = recorded or {'sites': {}, 'read': {}}
        sites = dict(old.get('sites', {}))
        sites.update(built)
        sites = {t: sites[t] for t in TARGETS if t in sites}
        before, now = presence(old.get('sites', {})), presence(sites)
        read = {}
        for line, places in now.items():
            reason = old.get('read', {}).get(line) or ''
            reason = reason if isinstance(reason, str) else ''
            # a count of sites without a line that changed is read again
            if any(isinstance(v, dict) for _, v in places) and \
                    sorted(map(repr, places)) != sorted(map(repr, before.get(line, []))):
                reason = ''
            read[line] = reason
        out = {'toolchain': args.toolchain, 'sites': sites, 'read': dict(sorted(read.items()))}
        os.makedirs(os.path.dirname(records_path), exist_ok=True)
        with open(records_path, 'w', encoding='utf-8') as f:
            f.write(dump_records(out, args.crate))
        unread = [line for line, reason in read.items() if not READ.match(reason)
                  or reason.startswith('variable:')
                  and any('constant-time' in b for b in builds_of(now[line]))]
        print(f'recorded {records_path}: {len(read)} lines by class, {len(unread)} to read')
        for line in unread if args.list else []:
            print(f'UNREAD {line}')
        sys.exit(1 if failures else 0)
    if recorded is None:
        raise SystemExit(f'no records: {records_path} (--record makes them)')
    if recorded.get('toolchain') != args.toolchain:
        print(f'note: the records are of rustc {recorded.get("toolchain")}, this run of '
              f'{args.toolchain or "the default toolchain"}')
    differences = 0
    for target in targets:
        want = recorded.get('sites', {}).get(target, {})
        got = built[target]
        for cls in sorted(set(want) | set(got)):
            w, g = want.get(cls, {}), got.get(cls, {})
            for key in sorted(set(w) | set(g)):
                a, b = w.get(key, []), g.get(key, [])
                if isinstance(a, dict) or isinstance(b, dict):
                    a = a if isinstance(a, dict) else {}
                    b = b if isinstance(b, dict) else {}
                    if a != b:
                        differences += 1
                        print(f'COUNT {target} {cls} {key}: recorded {a}, built {b}')
                        if (target, cls, key) in examples:
                            print(f'      {describe(examples[(target, cls, key)])}')
                    continue
                new, gone = sorted(set(b) - set(a)), sorted(set(a) - set(b))
                if new:
                    differences += 1
                    print(f'NEW   {target} {cls} [{", ".join(new)}] {key}')
                    print(f'      {describe(examples[(target, cls, key)])}')
                if gone:
                    differences += 1
                    print(f'GONE  {target} {cls} [{", ".join(gone)}] {key}')
    unread = 0
    reasons = recorded.get('read', {})
    for line, places in sorted(presence(built).items()):
        reason = reasons.get(line) or ''
        reason = reason if isinstance(reason, str) else ''
        if args.list:
            target, _ = places[0]
            cls, key = line.split(' | ', 1)
            ex = examples.get((target, cls, key))
            print(f'{reason or "UNREAD"}\n    {line}\n    {describe(ex) if ex else ""}')
        if not READ.match(reason):
            unread += 1
            if not args.list:
                print(f'UNREAD {line}' + (f' (reason "{reason}")' if reason else ''))
        elif reason.startswith('variable:') and \
                any('constant-time' in build for build in builds_of(places)):
            unread += 1
            print(f'VARIABLE IN A CONSTANT-TIME BUILD {line}: {sorted(builds_of(places))}')
    print(f'{args.crate}: {differences} differences from the records, {unread} lines unread'
          + (f', {failures} probe failures' if asmcheck else ''))
    sys.exit(1 if differences or unread or failures else 0)


def builds_of(places):
    """The names of the builds that a line's records name, in every target."""
    return {build for _, value in places for build in value}


# The records on disk: each line by class once, `<class> | <key>`, with its reason and, by target
# (short names), the builds that have it, `all` for every build of the crate, or its counts.
SHORT = {'thumbv6m-none-eabi': 'thumbv6m', 'thumbv7m-none-eabi': 'thumbv7m',
         'thumbv7em-none-eabihf': 'thumbv7em', 'riscv64gc-unknown-linux-musl': 'riscv64'}
LONG = {v: k for k, v in SHORT.items()}


def load_records(path, crate):
    """The records of `path` as {'toolchain', 'sites': {target: {class: {key: builds or counts}}},
    'read': {line: reason}}, from the format of lines (or the earlier one of targets), or None."""
    try:
        with open(path, encoding='utf-8') as f:
            data = json.load(f)
    except OSError:
        return None
    except ValueError as e:
        raise SystemExit(f'{path}: not JSON: {e}')
    if 'sites' in data:
        return data
    every = [name for name, _, _ in builds(crate)]
    sites, read = {}, {}
    for line, entry in data.get('lines', {}).items():
        cls, key = line.split(' | ', 1)
        read[line] = entry.get('read') or ''
        for short, value in entry.items():
            if short == 'read':
                continue
            target = LONG.get(short, short)
            sites.setdefault(target, {}).setdefault(cls, {})[key] = \
                list(every) if value == 'all' else value
    sites = {t: {c: dict(sorted(k.items())) for c, k in sorted(v.items())}
             for t, v in sites.items()}
    return {'toolchain': data.get('toolchain'), 'sites': sites, 'read': read}


def dump_records(records, crate):
    """The text of `records` (load_records' shape) in the format of lines, one line a record."""
    every = sorted(name for name, _, _ in builds(crate))
    lines = defaultdict(dict)
    for target in TARGETS:
        for cls, keys in records['sites'].get(target, {}).items():
            for key, value in keys.items():
                if isinstance(value, list) and sorted(value) == every:
                    value = 'all'
                lines[f'{cls} | {key}'][SHORT[target]] = value
    body = []
    for line in sorted(lines):
        entry = {'read': records['read'].get(line, ''), **lines[line]}
        body.append('  ' + json.dumps(line, ensure_ascii=False) + ': '
                    + json.dumps(entry, ensure_ascii=False))
    return ('{\n "toolchain": ' + json.dumps(records['toolchain']) + ',\n "lines": {\n'
            + ',\n'.join(body) + '\n }\n}\n')


def presence(sites):
    """The lines of records by class, `class | key`, with the targets and records that have them."""
    out = defaultdict(list)
    for target, classes in sites.items():
        for cls, keys in classes.items():
            for key, value in keys.items():
                out[f'{cls} | {key}'].append((target, value))
    return out

if __name__ == '__main__':
    main()
