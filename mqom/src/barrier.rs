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

/// A byte mask (`0x01`, `0x0f`) that the optimizer cannot see on x86-64 and x86 ([`opaque`]): the
/// bit or nibble of a secret, `(v >> k) & mask(1)`, stays `SHR` and `AND`, where with the constant
/// LLVM may fuse them into `BEXTR` (BMI, outside Intel's list) for some target CPUs. The constant
/// itself elsewhere.
#[inline(always)]
pub(crate) fn mask8(m: u8) -> u8 {
    opaque(u64::from(m)) as u8
}
