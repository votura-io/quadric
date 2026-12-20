//! Optimization barriers against the instructions that Intel does not list
//! (`docs/side-channels.md`). On x86-64, LLVM may turn code on secrets into such instructions where
//! the target has them, whatever the source says: AVX-512 VBMI's byte permutes for loops that
//! gather or interleave bytes, BMI1's `BEXTR` for a shift and a mask, SSE4a's `INSERTQ`, `VXORPS`
//! for an exclusive or of vectors loaded from memory. An empty `asm!` that takes a value in a
//! register and gives it back hides the value from the pattern selection and the vectorizers, at
//! the cost of the register alone, and `tools/doit/doit.py` checks that no such instruction is
//! left. On targets other than x86-64 and 32-bit x86 [`byte`], [`word`] and `xmm` are the identity,
//! and the code around them compiles as before.
//!
//! On the targets other than x86-64, 32-bit x86 and AArch64 the fields multiply by shifts, AND and
//! XOR only, as an integer product may take a time that depends on its operands there (early
//! termination on ARM7TDMI and ARM9TDMI, Cortex-M3's `UMULL`, some MIPS and PowerPC cores, RISC-V
//! without Zkt). There `bits` (only there), [`bits_const`] and [`mask`] (plain on x86 and AArch64)
//! hide values from LLVM: knowing a value to have one bit a byte or a nibble, LLVM puts its shifts
//! back together into an integer product (`t ⊕ (t << 1)` is `t · 3` when no two bits meet), which
//! thumbv6m-none-eabi called as `__aeabi_lmul` and riscv64gc-unknown-linux-gnu made `mul`, and
//! knowing a mask all zeros or all ones, it makes `x & mask` a select, which thumbv6m-none-eabi
//! (Thumb-1, without conditional execution) compiled to a branch on the bit (rustc 1.100.1).

/// `x`, opaque to LLVM on x86-64 and 32-bit x86.
#[inline(always)]
pub(crate) fn byte(x: u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let mut x = x;
        // SAFETY: an empty instruction string, which reads and writes nothing but `x`.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg_byte) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    x
}

/// `x`, opaque to LLVM on x86-64 and 32-bit x86 (there as two halves of 32 bits).
#[inline(always)]
pub(crate) fn word(x: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut x = x;
        // SAFETY: an empty instruction string, which reads and writes nothing but `x`.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(target_arch = "x86")]
    {
        let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
        // SAFETY: an empty instruction string, which reads and writes nothing but `lo` and `hi`.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(reg) lo,
                inout(reg) hi,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    x
}

#[cfg(all(target_arch = "x86", target_feature = "sse2"))]
use core::arch::x86::__m128i;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64::__m128i;

/// `x`, opaque to LLVM.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
#[inline(always)]
pub(crate) fn xmm(x: __m128i) -> __m128i {
    let mut x = x;
    // SAFETY: an empty instruction string, which reads and writes nothing but `x` (in a register of
    // SSE2, which the target has).
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            inout(xmm_reg) x,
            options(pure, nomem, nostack, preserves_flags)
        );
    }
    x
}

/// `x`, opaque to LLVM, on the targets other than x86-64, 32-bit x86 and AArch64 (module docs):
/// an empty `asm!` on 32-bit Arm and RISC-V, as two halves of 32 bits on the 32-bit ones, and
/// `core::hint::black_box` elsewhere.
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
#[inline(always)]
pub(crate) fn bits(x: u64) -> u64 {
    #[cfg(any(target_arch = "arm", target_arch = "riscv32"))]
    {
        let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
        // SAFETY: an empty instruction string, which reads and writes nothing but `lo` and `hi`.
        unsafe {
            core::arch::asm!(
                "/* {0} {1} */",
                inout(reg) lo,
                inout(reg) hi,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut x = x;
        // SAFETY: an empty instruction string, which reads and writes nothing but `x`.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(not(any(target_arch = "arm", target_arch = "riscv32", target_arch = "riscv64")))]
    core::hint::black_box(x)
}

/// `x`, through `core::hint::black_box`, which a `const fn` may call, on the targets other than
/// x86-64, 32-bit x86 and AArch64 (module docs), and `x` as it is on these.
#[inline(always)]
pub(crate) const fn bits_const(x: u64) -> u64 {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    let x = core::hint::black_box(x);
    x
}

/// `0 − bit` for a bit 0 or 1, the mask of a select, through `core::hint::black_box` on the
/// targets other than x86-64, 32-bit x86 and AArch64 (module docs), and as it is on these.
#[inline(always)]
pub(crate) const fn mask(bit: u8) -> u8 {
    let m = 0u8.wrapping_sub(bit);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    let m = core::hint::black_box(m);
    m
}
