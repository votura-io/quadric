//! Optimization barriers that keep the compiler from choosing, on secrets, instructions that are
//! not on Intel's list of data-operand-independent-timing instructions: an empty `asm!` with the
//! value in a register, which emits no instruction and touches no memory, but hides where the value
//! came from. Most of them stand in every build. Two kinds stand only where the target's features
//! (`-C target-cpu` included) call for them: those of the sampler of secret bytes, where the
//! features go beyond the baseline of the target (`sample::TUNED`), and those of the sums of
//! `VPMADDWD` and of the products of the last bytes of the dot products, with the feature
//! `constant-time` where VNNI is a target feature ([`FUSES`]).
//!
//! * [`opaque_u64`], [`opaque_u32`] and [`opaque_u8`] on the scalars of loops on secrets, which
//!   LLVM would otherwise vectorize with instructions of its own choosing (`VPMINSD`, `VPERMT2B`,
//!   `VXORPS`, or with VNNI among the target features `VPDPWSSD` from a multiplication and an
//!   addition), and [`load_u8`] for loads that stay loads of one byte.
//! * `madd128` (x86 and x86-64), `madd256` and `madd512` (x86-64), `VPMADDWD` with its sums
//!   hidden, with the feature `constant-time` where VNNI is a target feature: LLVM fuses
//!   `VPMADDWD` and the addition that follows into `VPDPWSSD` there. Without the feature the build
//!   may use VNNI on secrets (see the crate's side channels).
//! * `opaque256` on the masks of compares, which LLVM with AVX-512 VL among the target features
//!   turns into compares into mask registers with other predicates (`VPCMPD`, not on the list).
//!
//! The scalar ones work on x86 and x86-64 (on 32-bit x86 a 64-bit value passes as its two halves),
//! and are the identity elsewhere, but [`opaque_u32_a64`], which works on AArch64 only. The vector
//! ones exist on x86-64, the only target whose vector code uses them.

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
pub(crate) use sse2::madd128;

/// Whether the sums of `VPMADDWD` need their barrier: with the feature `constant-time`, where VNNI
/// is a target feature of the build (`-C target-cpu=znver4`, `sapphirerapids`, ...), with which
/// LLVM fuses `VPMADDWD` and the addition after it into `VPDPWSSD`. No function on secrets of a
/// build with `constant-time` enables VNNI by itself (its VNNI kernels on secrets exist without the
/// feature only, and `simd::dot_vnni` of verification, which does enable it, takes public bytes and
/// calls no code on secrets), so elsewhere the fusion cannot happen and the barrier is left out.
/// The audit checks both kinds of build.
pub(crate) const FUSES: bool = cfg!(feature = "constant-time")
    && cfg!(any(
        target_feature = "avx512vnni",
        target_feature = "avxvnni"
    ));

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) use x86::{madd256, madd512, opaque256};

/// `x` as is, unknown to the compiler.
#[inline(always)]
pub(crate) fn opaque_u64(x: u64) -> u64 {
    #[cfg(target_arch = "x86")]
    {
        let lo = opaque_u32(x as u32);
        let hi = opaque_u32((x >> 32) as u32);
        (u64::from(hi) << 32) | u64::from(lo)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut x = x;
        // SAFETY: an empty assembly block, the value in a register, no memory, no flags
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        x
    }
}

/// `*x`, by a load of its own (volatile on x86), which the compiler cannot merge with the loads
/// of the bytes around it: merged, it took the bytes out of a wider register by instructions of
/// its own choosing (`BEXTR`, not on Intel's list).
#[inline(always)]
pub(crate) fn load_u8(x: &u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // SAFETY: a reference, valid and aligned for a read
        unsafe { core::ptr::read_volatile(x) }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        *x
    }
}

/// `x` as is, unknown to the compiler.
#[inline(always)]
pub(crate) fn opaque_u32(x: u32) -> u32 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let mut x = x;
        // SAFETY: an empty assembly block, the value in a register, no memory, no flags
        unsafe {
            core::arch::asm!(
                "/* {0:e} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        x
    }
}

/// `x` as is, unknown to the compiler on AArch64, in a general-purpose register (the identity
/// elsewhere): for the products and sums of the ring on secrets, which LLVM vectorized on AArch64
/// with fat LTO, moving secret products into vector registers by `FMOV` (general), which is not a
/// data-independent-time instruction (DDI 0487 M.d, C7.2.157).
#[inline(always)]
pub(crate) fn opaque_u32_a64(x: u32) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        let mut x = x;
        // SAFETY: an empty assembly block, the value in a register, no memory, no flags
        unsafe {
            core::arch::asm!(
                "/* {0:w} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        x
    }
}

/// `x` as is, unknown to the compiler.
#[inline(always)]
pub(crate) fn opaque_u8(x: u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let mut x = x;
        // SAFETY: as in `opaque_u32`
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
    {
        x
    }
}

/// The 128-bit one, on x86 as on x86-64 with SSE2.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
mod sse2 {
    use core::arch::asm;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{__m128i, _mm_madd_epi16};
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{__m128i, _mm_madd_epi16};

    /// `PMADDWD` (`_mm_madd_epi16`), its sums unknown to the compiler where they need it
    /// ([`FUSES`](super::FUSES)).
    #[inline(always)]
    pub(crate) fn madd128(a: __m128i, b: __m128i) -> __m128i {
        // SAFETY: SSE2, which the target has
        #[allow(unused_unsafe)]
        let v = unsafe { _mm_madd_epi16(a, b) };
        if super::FUSES {
            let mut v = v;
            // SAFETY: an empty assembly block, the value in a register, no memory, no flags
            unsafe {
                asm!(
                    "/* {0} */",
                    inout(xmm_reg) v,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            v
        } else {
            v
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86 {
    use core::arch::asm;
    use core::arch::x86_64::{__m256i, __m512i, _mm256_madd_epi16, _mm512_madd_epi16};

    /// `v` as is, unknown to the compiler.
    #[target_feature(enable = "avx")]
    #[inline]
    pub(crate) fn opaque256(v: __m256i) -> __m256i {
        let mut v = v;
        // SAFETY: an empty assembly block, the value in a register, no memory, no flags
        unsafe {
            asm!("/* {0} */", inout(ymm_reg) v, options(pure, nomem, nostack, preserves_flags));
        }
        v
    }

    /// `v` as is, unknown to the compiler.
    #[target_feature(enable = "avx512f")]
    #[inline]
    fn opaque512(v: __m512i) -> __m512i {
        let mut v = v;
        // SAFETY: as in `opaque256`
        unsafe {
            asm!("/* {0} */", inout(zmm_reg) v, options(pure, nomem, nostack, preserves_flags));
        }
        v
    }

    /// `VPMADDWD` (`_mm256_madd_epi16`), its sums unknown to the compiler where they need it
    /// ([`FUSES`](super::FUSES)).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn madd256(a: __m256i, b: __m256i) -> __m256i {
        let v = _mm256_madd_epi16(a, b);
        if super::FUSES { opaque256(v) } else { v }
    }

    /// `VPMADDWD` (`_mm512_madd_epi16`), its sums unknown to the compiler where they need it
    /// ([`FUSES`](super::FUSES)).
    #[target_feature(enable = "avx512bw")]
    #[inline]
    pub(crate) fn madd512(a: __m512i, b: __m512i) -> __m512i {
        let v = _mm512_madd_epi16(a, b);
        if super::FUSES { opaque512(v) } else { v }
    }
}
