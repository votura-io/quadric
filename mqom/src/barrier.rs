//! A value in general registers, hidden from the compiler, on x86-64 and on 32-bit x86: code on
//! words of secrets stays in general registers (`XOR`, `AND`, `MOV`), where the compiler could
//! otherwise vectorize it with instructions outside Intel's list of data-operand-independent-timing
//! instructions (`VXORPS`, `SHUFPS`, `MOVLPS`, `VPSCATTERQQ` and others, the README's side
//! channels), and a mask the compiler cannot see stays an `AND`, where `(x >> k) & 1` could
//! become BMI's `BEXTR`. No instruction: an empty `asm!` with the value in its registers, one of
//! 64 bits on x86-64 and two of 32 bits on x86. On other targets the value itself, so that their
//! code does not change.

/// `x`, in general registers on x86-64 and x86, hidden from the optimizer (`x` elsewhere).
#[inline(always)]
pub(crate) fn opaque(x: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut x = x;
        // SAFETY: no instruction.
        unsafe {
            core::arch::asm!(
                "/* {x} */",
                x = inout(reg) x,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        x
    }
    #[cfg(target_arch = "x86")]
    {
        let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
        // SAFETY: no instruction.
        unsafe {
            core::arch::asm!(
                "/* {lo} {hi} */",
                lo = inout(reg) lo,
                hi = inout(reg) hi,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        u64::from(lo) | (u64::from(hi) << 32)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        x
    }
}

/// `x` in a general register on AArch64, hidden from the optimizer: an empty `asm!` with the value
/// in an X register, no instruction. The low-memory mode's tables of multiples by halves of a byte
/// (`mq::nibble_multiples`) compute on words of secrets, which LLVM vectorized on AArch64 by moving
/// them into vector registers with `FMOV` (general), which Arm's DIT does not cover: through this
/// barrier the words stay in general registers (`EOR`, `AND`, `LSL`, `LSR`, `STP`).
#[cfg(all(target_arch = "aarch64", quadric_mqom_memory = "low"))]
#[inline(always)]
pub(crate) fn opaque_a64(x: u64) -> u64 {
    let mut x = x;
    // SAFETY: no instruction.
    unsafe {
        core::arch::asm!(
            "/* {x} */",
            x = inout(reg) x,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    x
}

/// `x` hidden from the optimizer on 32-bit Arm, the only target whose code it changes: an empty
/// `asm!` with the two halves of `x` in general registers, no instruction. ARMv6-M (thumbv6m) has
/// no multiply of 64 bits, so LLVM compiles a product of a 64-bit word by a constant into a call
/// of the C runtime's `__aeabi_lmul`, a routine whose time no vendor document gives, and it turns
/// XORs of shifts of a value back into such a product when it sees that their bits do not overlap.
/// Behind this barrier a product by a constant stays shifts and XORs. Stable Rust has no cfg that
/// tells ARMv6-M from ARMv7-M, so the barrier serves every 32-bit Arm target (where Cortex-M3 and
/// M4 multiply 32 bits in a fixed time).
#[cfg(target_arch = "arm")]
#[inline(always)]
pub(crate) fn opaque_arm(x: u64) -> u64 {
    let (mut lo, mut hi) = (x as u32, (x >> 32) as u32);
    // SAFETY: no instruction.
    unsafe {
        core::arch::asm!(
            "/* {lo} {hi} */",
            lo = inout(reg) lo,
            hi = inout(reg) hi,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    u64::from(lo) | (u64::from(hi) << 32)
}

/// [`opaque`] where the target has AVX but not AVX2 (`sandybridge`, `ivybridge`, `bdver1` to
/// `bdver4`), the value itself elsewhere, so that every other build compiles as before. Without
/// AVX2's integer instructions of 256 bits, LLVM vectorizes loops of logic on words, halves and
/// bytes into AVX's floating-point logic (`VANDPS`, `VXORPS`, `VORPS`), which Intel does not list:
/// a value through this barrier stays in general registers there.
#[inline(always)]
pub(crate) fn opaque_avx1(x: u64) -> u64 {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "avx",
        not(target_feature = "avx2")
    ))]
    {
        opaque(x)
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "avx",
        not(target_feature = "avx2")
    )))]
    {
        x
    }
}

/// [`opaque_avx1`] of a half word.
#[inline(always)]
pub(crate) fn opaque_avx1_u16(x: u16) -> u16 {
    opaque_avx1(u64::from(x)) as u16
}

/// [`opaque_avx1`] of a byte.
#[inline(always)]
pub(crate) fn opaque_avx1_u8(x: u8) -> u8 {
    opaque_avx1(u64::from(x)) as u8
}

/// A byte mask (`0x01`, `0x0f`) that the optimizer cannot see on x86-64 and x86 ([`opaque`]): the
/// bit or nibble of a secret, `(v >> k) & mask(1)`, stays `SHR` and `AND`, where with the constant
/// LLVM may fuse them into `BEXTR` (BMI, outside Intel's list) for some target CPUs. The constant
/// itself elsewhere.
#[inline(always)]
pub(crate) fn mask8(m: u8) -> u8 {
    opaque(u64::from(m)) as u8
}
