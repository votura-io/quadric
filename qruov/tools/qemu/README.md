# quadric-qruov under QEMU

The tests and known answers of quadric-qruov on targets other than x86 and AArch64, where its code
takes other forms: the folds of the reduction of 32 bits (`src/field.rs`), the optimization
barriers of the masks (`src/barrier.rs`, `opaque_u32_other`), and the portable evaluation of key
generation and products (README, "Side channels"). CI's job `qemu` runs both kinds below with QEMU
8.2 from Ubuntu 24.04's packages (`qemu-user-static`, `qemu-system-arm`), with and without
`constant-time`. The package leaves `tools/qemu` out.

## Linux in user mode

riscv64 and 32-bit Arm Linux run the crate's own tests, its doctests and the known answers of
`tests/kat.rs`, as static musl programs that rust-lld links, under `qemu-riscv64-static` and
`qemu-arm-static`. No C compiler for the target is needed: criterion, whose `alloca` compiles C for
the target, is a dev-dependency of x86 and AArch64 only (`Cargo.toml`).

```text
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUNNER=qemu-riscv64-static
export RUSTDOCFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"
QUADRIC_KAT_VECTORS=20 cargo test --release -p quadric-qruov --target riscv64gc-unknown-linux-musl
```

The same with `ARMV7_UNKNOWN_LINUX_MUSLEABIHF`, `qemu-arm-static` and
`armv7-unknown-linux-musleabihf` for 32-bit Arm. `+crt-static` matters on riscv64, whose musl
target links dynamically by default, and `RUSTDOCFLAGS` for the doctests, which rustdoc compiles
with its own flags. `QUADRIC_KAT_VECTORS` limits each file of known answers to its first vectors:
with one vector a file the thirty files took 9 s under `qemu-riscv64-static` on an AMD EPYC Milan,
and the whole `cargo test --release` about 290 s, the negative tests and the expanded keys taking
the most of it (2026-12-17).

## Bare-metal 32-bit Arm

thumbv6m-none-eabi, thumbv7m-none-eabi and thumbv7em-none-eabihf have no standard library to run
the tests on. This directory's program, `quadric-qruov-qemu` (a member of the workspace, not a
default one), makes the checks of `tests/kat.rs` on the first vectors of each of the thirty files of
`tests/kat/` (the DRBG and the parser of `tests/support/mod.rs`), and in category 1 signs with the
expanded secret key too and verifies with the expanded public key, as `tests/expanded.rs` does. It
prints a line for each file through semihosting and leaves through semihosting, QEMU's exit status
0 when all pass and 1 on a panic, a fault or an allocation that fails.

```text
QUADRIC_KAT_VECTORS=2 cargo build --release -p quadric-qruov-qemu --target thumbv7m-none-eabi
qemu-system-arm -machine mps2-an385 -nographic -monitor none -serial none \
  -semihosting-config enable=on,target=native \
  -kernel target/thumbv7m-none-eabi/release/quadric-qruov-qemu
```

`mps2-an385` (a Cortex-M3) for thumbv6m and thumbv7m, as ARMv6-M code runs on ARMv7-M, and
`mps2-an386` (a Cortex-M4 with its FPU) for thumbv7em-none-eabihf. `--features
constant-time,zeroize` builds the other variant. `QUADRIC_KAT_VECTORS` (1 by default, 100 at most)
and `QUADRIC_KAT_CATEGORIES` (the digits of the categories whose files run, `135` by default) are
read when the program is built. With one vector a file the thirty files took 162 to 184 s on
thumbv7m and thumbv7em and 236 to 264 s on thumbv6m on an AMD EPYC Milan, with two 330 to 367 s and
461 to 481 s, the machine loaded by others (2026-12-17), so CI checks two: the second vector of
`qruov1q7l10v740m100shake` signs with L of rank below m, the kernel's path. `memory.x` holds the
RAMs of these boards as QEMU 8.2 emulates them (`hw/arm/mps2.c`): 4 MiB at 0 for the program, 4 MiB
at 0x20000000 for its data and stack, and 16 MiB of PSRAM at 0x21000000 for the heap, where
`qruov1q7l10v740m100`, whose expanded keys the program checks, peaks at 7,096 KiB.

A failed check leaves QEMU with status 1: with one hex digit of the first signature digest of
`tests/kat/1q127L3-aes.kat` changed in a scratch copy, the programs for thumbv7m-none-eabi and
thumbv6m-none-eabi stopped at "signature of 0" with status 1, and the known answers under
`qemu-riscv64-static` failed the same way (2026-12-17).

thumbv6m-none-eabi's code runs on the Cortex-M3 of `mps2-an385`, which allows unaligned loads and
stores of words and halfwords where an ARMv6-M core (Cortex-M0, Cortex-M0+) faults on them: these
runs do not exercise such faults, and QEMU's board with a Cortex-M0 (`microbit`, 16 KiB of RAM) is
too small for the keys.
