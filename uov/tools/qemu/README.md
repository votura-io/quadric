# quadric-uov under QEMU

The tests and known answers of quadric-uov on targets other than x86 and AArch64, where its
constant-time code takes other forms (the products by constants written as shifts, the masks and
the optimization barriers of `src/opaque.rs`) and its default code the portable tables (README,
"Side channels"). CI's job `qemu` runs both kinds below with QEMU 8.2 from Ubuntu 24.04's packages
(`qemu-user-static`, `qemu-system-arm`), with and without `constant-time`. The package leaves
`tools/qemu` out.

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
QUADRIC_KAT_VECTORS=20 cargo test --release -p quadric-uov --target riscv64gc-unknown-linux-musl
```

The same with `ARMV7_UNKNOWN_LINUX_MUSLEABIHF`, `qemu-arm-static` and
`armv7-unknown-linux-musleabihf` for 32-bit Arm. `+crt-static` matters on riscv64, whose musl
target links dynamically by default, and `RUSTDOCFLAGS` for the doctests, which rustdoc compiles
with its own flags. `QUADRIC_KAT_VECTORS` limits each file of known answers to its first vectors:
all 100 take minutes per file under the emulator (uov-V with `constant-time` on 32-bit Arm, 12
minutes on an AMD EPYC Milan).

## Bare-metal 32-bit Arm

thumbv6m-none-eabi, thumbv7m-none-eabi and thumbv7em-none-eabihf have no standard library to run
the tests on. This directory's program, `quadric-uov-qemu` (a member of the workspace, not a default
one), makes the checks of `tests/kat.rs` on the first vectors of each of the twelve files of
`tests/kat/` (the DRBG and the parser of `tests/support/mod.rs`), prints a line for each file
through semihosting and leaves through semihosting, QEMU's exit status 0 when all pass and 1 on a
panic, a fault or an allocation that fails.

```text
QUADRIC_KAT_VECTORS=5 cargo build --release -p quadric-uov-qemu --target thumbv7m-none-eabi
qemu-system-arm -machine mps2-an385 -nographic -monitor none -serial none \
  -semihosting-config enable=on,target=native \
  -kernel target/thumbv7m-none-eabi/release/quadric-uov-qemu
```

`mps2-an385` (a Cortex-M3) for thumbv6m and thumbv7m, as ARMv6-M code runs on ARMv7-M, and
`mps2-an386` (a Cortex-M4 with its FPU) for thumbv7em-none-eabihf. `--features
constant-time,zeroize` builds the other variant. `QUADRIC_KAT_VECTORS` is read when the program is
built (1 by default). `memory.x` holds the RAMs of these boards as QEMU 8.2 emulates them
(`hw/arm/mps2.c`): 4 MiB at 0 for the program, 4 MiB at 0x20000000 for its data and stack, and 16
MiB of PSRAM at 0x21000000 for the heap, where uov-V in the classic format peaks at 9,688 KiB.

A failed check leaves QEMU with status 1: with one hex digit of the first signature of
`tests/kat/Ip.kat` changed in a scratch copy, the program for thumbv7m-none-eabi stopped at
"signature of 0" with status 1, and the known answers under `qemu-riscv64-static` failed the same
way (2026-12-16). thumbv6m-none-eabi's code runs on the Cortex-M3 of `mps2-an385`, which allows
unaligned loads and stores of words and halfwords where an ARMv6-M core (Cortex-M0, Cortex-M0+)
faults on them: these runs do not exercise such faults, and QEMU's board with a Cortex-M0
(`microbit`, 16 KiB of RAM) is too small for the keys.
