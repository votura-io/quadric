//! The x86-64 instruction sets from AVX2 on that the crate uses where the processor has them: each
//! detected at run time with the feature `std` (the standard library caches the detection), and
//! without it only if the target enables it at compile time. None of them serves with
//! `--cfg quadric_mqom_backend="portable"`, which turns every path beyond SSE2 (the x86-64
//! baseline) off, AES-NI and AVX2 too. With `--cfg quadric_mqom_backend="avx2"`, which keeps the
//! AVX2 paths of processors that have more, only AVX2 and VAES on 256-bit registers serve.
//!
//! Valgrind runs none of those beyond AVX2 (version 3.26 stops at the first with `SIGILL`) and
//! hides them from the processor it reports, so that under Valgrind the crate runs its AVX2 paths.
//!
//! The module also holds single instructions of Intel's list of data-operand-independent-timing
//! instructions in `asm!` ([`v128`], `v256`), where the compiler would otherwise take their
//! floating-point twins or merge shuffles into instructions outside the list (the README's side
//! channels). Those on 128-bit registers ([`v128`]) serve x86 (32-bit) with SSE2 too, the rest
//! x86-64 only.

/// Whether the paths beyond AVX2 may serve at all (no `--cfg` holding them back).
#[cfg(target_arch = "x86_64")]
#[inline]
const fn allowed() -> bool {
    !cfg!(quadric_mqom_backend = "portable") && !cfg!(quadric_mqom_backend = "avx2")
}

/// Proofs that the processor has an instruction set beyond the target's, each made only by its
/// check here (the private field keeps every other module from building one): code that holds one
/// may call functions compiled for that set (`#[target_feature]`), which then rests on a value
/// that only the check makes, not on how it was chosen. On x86-64 these checks and that of AES-NI
/// ([`crate::rijndael::proof::AesNi`]) are the crate's only checks of the processor at run time,
/// the tests aside. Each detected at run time with the feature `std`, and without it only if the
/// target enables it. Zero-sized.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) mod proof {
    use super::allowed;

    /// AVX2, detected, not with `--cfg quadric_mqom_backend="portable"`: the products of the
    /// lanes, key generation's sums and the four-way sponge on 256-bit registers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Avx2(());

    impl Avx2 {
        /// The proof, where the processor has AVX2.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (!cfg!(quadric_mqom_backend = "portable") && has_x86_feature!("avx2"))
                .then_some(Self(()))
        }
    }

    /// AVX2 and GFNI, detected, where the paths beyond AVX2 may serve: the products of GF(256)
    /// by `VGF2P8MULB` on 256-bit registers. It holds the proof of AVX2.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Gfni(Avx2);

    impl Gfni {
        /// The proof, where the processor has AVX2 and GFNI and the paths beyond AVX2 may serve.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            // AVX2 checked as `Avx2::detect` does (detected, and `allowed` rules out the portable
            // cfg), and more: the proof of AVX2 is made with it
            (allowed() && has_x86_feature!("avx2") && has_x86_feature!("gfni"))
                .then_some(Self(Avx2(())))
        }

        /// The proof of AVX2 that this one holds.
        #[cfg_attr(not(quadric_mqom_memory = "low"), allow(dead_code))]
        #[inline]
        pub(crate) fn avx2(self) -> Avx2 {
            self.0
        }
    }

    /// AVX-512 F and VL with AVX2, detected, where the paths beyond AVX2 may serve: the Keccak of
    /// the sponges in lockstep by `VPTERNLOGQ` and `VPROLQ` on 256-bit (and 128-bit) registers,
    /// the state in the sixteen registers that AVX-512 adds. It holds the proof of AVX2.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Avx512vl(Avx2);

    impl Avx512vl {
        /// The proof, where the processor has AVX2, AVX-512 F and VL and the paths beyond AVX2 may
        /// serve.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (allowed()
                && has_x86_feature!("avx2")
                && has_x86_feature!("avx512f")
                && has_x86_feature!("avx512vl"))
            .then_some(Self(Avx2(())))
        }
    }

    /// VAES with AVX2, detected: runs of AES blocks on 256-bit registers. Kept with
    /// `--cfg quadric_mqom_backend="avx2"`, and checked only where the AES-NI backend serves,
    /// which the portable cfg rules out ([`crate::rijndael::proof::AesNi`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Vaes(());

    impl Vaes {
        /// The proof, where the processor has VAES and AVX2.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (has_x86_feature!("vaes") && has_x86_feature!("avx2")).then_some(Self(()))
        }
    }

    /// VAES on 512-bit registers (AVX-512 F) with AVX2, detected, where the paths beyond AVX2 may
    /// serve: AES-128 four blocks a register.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Vaes512(());

    impl Vaes512 {
        /// The proof, where the processor has AVX2, VAES and AVX-512 F and the paths beyond AVX2
        /// may serve.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (allowed()
                && has_x86_feature!("avx2")
                && has_x86_feature!("vaes")
                && has_x86_feature!("avx512f"))
            .then_some(Self(()))
        }
    }
}

/// Vector operations by instructions of Intel's list of data-operand-independent-timing
/// instructions, each in `asm!` so that the compiler keeps it. Left to LLVM, an integer XOR, AND,
/// OR or unpack of vector registers may come out as its floating-point twin (`VXORPS`, `VORPS`,
/// `UNPCKLPS`, `SHUFPS` and others, when nothing around it is an integer instruction), and with
/// AVX-512 VBMI a blend and a byte shuffle may merge into `VPERMB` or `VPERMT2B`: the list names
/// none of those. On 128-bit registers in code without AVX of its own: the VEX forms if the target
/// has AVX, else the legacy ones (SSE2), so that no function mixes the two encodings.
#[cfg_attr(target_arch = "x86", allow(dead_code))]
pub(crate) mod v128 {
    use core::arch::asm;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::__m128i;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::__m128i;

    macro_rules! binary {
        ($($(#[$m:meta])* $name:ident: $legacy:literal, $vex:literal;)*) => {$(
            $(#[$m])*
            #[inline(always)]
            pub(crate) fn $name(a: __m128i, b: __m128i) -> __m128i {
                let r: __m128i;
                // SAFETY: one instruction of SSE2 (in the x86-64 baseline) on registers, its VEX
                // form where the target has AVX.
                unsafe {
                    #[cfg(target_feature = "avx")]
                    asm!(
                        concat!($vex, " {r}, {a}, {b}"),
                        r = lateout(xmm_reg) r,
                        a = in(xmm_reg) a,
                        b = in(xmm_reg) b,
                        options(pure, nomem, nostack, preserves_flags),
                    );
                    #[cfg(not(target_feature = "avx"))]
                    {
                        let mut x = a;
                        asm!(
                            concat!($legacy, " {x}, {b}"),
                            x = inout(xmm_reg) x,
                            b = in(xmm_reg) b,
                            options(pure, nomem, nostack, preserves_flags),
                        );
                        r = x;
                    }
                }
                r
            }
        )*};
    }

    binary! {
        /// `a ⊕ b` (`PXOR`).
        xor: "pxor", "vpxor";
        /// `a ∧ b` (`PAND`).
        and: "pand", "vpand";
        /// `a ∨ b` (`POR`).
        or: "por", "vpor";
        /// `¬a ∧ b` (`PANDN`), as `_mm_andnot_si128`.
        andnot: "pandn", "vpandn";
        /// The low bytes of `a` and `b` interleaved (`PUNPCKLBW`).
        unpacklo_epi8: "punpcklbw", "vpunpcklbw";
        /// The high bytes of `a` and `b` interleaved (`PUNPCKHBW`).
        unpackhi_epi8: "punpckhbw", "vpunpckhbw";
        /// The low 32-bit words of `a` and `b` interleaved (`PUNPCKLDQ`).
        unpacklo_epi32: "punpckldq", "vpunpckldq";
        /// The high 32-bit words of `a` and `b` interleaved (`PUNPCKHDQ`).
        unpackhi_epi32: "punpckhdq", "vpunpckhdq";
        /// The low 64-bit words of `a` and `b` (`PUNPCKLQDQ`).
        unpacklo_epi64: "punpcklqdq", "vpunpcklqdq";
        /// The high 64-bit words of `a` and `b` (`PUNPCKHQDQ`).
        unpackhi_epi64: "punpckhqdq", "vpunpckhqdq";
        /// The low 16 bits of the products of the 16-bit lanes of `a` and `b` (`PMULLW`).
        mullo_epi16: "pmullw", "vpmullw";
        /// The high 16 bits of the unsigned products of the 16-bit lanes of `a` and `b`
        /// (`PMULHUW`).
        mulhi_epu16: "pmulhuw", "vpmulhuw";
    }

    /// The low eight bytes of `a` into `dst` (`MOVQ`), which LLVM may otherwise store by `MOVLPS`.
    #[inline(always)]
    pub(crate) fn storel_epi64(dst: &mut [u8; 8], a: __m128i) {
        // SAFETY: eight writable bytes (`dst`), one instruction of SSE2, its VEX form where the
        // target has AVX.
        unsafe {
            #[cfg(target_feature = "avx")]
            asm!(
                "vmovq qword ptr [{p}], {a}",
                p = in(reg) dst.as_mut_ptr(),
                a = in(xmm_reg) a,
                options(nostack, preserves_flags),
            );
            #[cfg(not(target_feature = "avx"))]
            asm!(
                "movq qword ptr [{p}], {a}",
                p = in(reg) dst.as_mut_ptr(),
                a = in(xmm_reg) a,
                options(nostack, preserves_flags),
            );
        }
    }

    /// `a` shifted left by `N` bytes (`PSLLDQ`), which LLVM may otherwise take as an unpack with
    /// zero (`MOVLHPS`, `UNPCKLPD`).
    #[inline(always)]
    pub(crate) fn slli_si128<const N: i32>(a: __m128i) -> __m128i {
        let r: __m128i;
        // SAFETY: one instruction of SSE2 on registers, its VEX form where the target has AVX.
        unsafe {
            #[cfg(target_feature = "avx")]
            asm!(
                "vpslldq {r}, {a}, {n}",
                r = lateout(xmm_reg) r,
                a = in(xmm_reg) a,
                n = const N,
                options(pure, nomem, nostack, preserves_flags),
            );
            #[cfg(not(target_feature = "avx"))]
            {
                let mut x = a;
                asm!(
                    "pslldq {x}, {n}",
                    x = inout(xmm_reg) x,
                    n = const N,
                    options(pure, nomem, nostack, preserves_flags),
                );
                r = x;
            }
        }
        r
    }

    /// The 32-bit words of `a` in the order `N` (`PSHUFD`), which LLVM may otherwise take as
    /// `SHUFPS`.
    #[inline(always)]
    pub(crate) fn shuffle_epi32<const N: i32>(a: __m128i) -> __m128i {
        let r: __m128i;
        // SAFETY: one instruction of SSE2 on registers, its VEX form where the target has AVX.
        unsafe {
            #[cfg(target_feature = "avx")]
            asm!(
                "vpshufd {r}, {a}, {n}",
                r = lateout(xmm_reg) r,
                a = in(xmm_reg) a,
                n = const N,
                options(pure, nomem, nostack, preserves_flags),
            );
            #[cfg(not(target_feature = "avx"))]
            asm!(
                "pshufd {r}, {a}, {n}",
                r = lateout(xmm_reg) r,
                a = in(xmm_reg) a,
                n = const N,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        r
    }

    /// The value in a vector register, hidden from the compiler: a constant it cannot see (the
    /// mask of a byte shuffle, which it could otherwise replace by `SHUFPS`), and no operation
    /// before it merges with one after it.
    #[inline(always)]
    pub(crate) fn opaque(mut v: __m128i) -> __m128i {
        // SAFETY: no instruction.
        unsafe {
            asm!("/* {v} */", v = inout(xmm_reg) v, options(pure, nomem, nostack, preserves_flags));
        }
        v
    }
}

/// [`v128`] for code with AVX2 of its own, on 256-bit registers (VEX encodings).
#[cfg(target_arch = "x86_64")]
pub(crate) mod v256 {
    use core::arch::asm;
    use core::arch::x86_64::{__m128i, __m256i};

    macro_rules! binary {
        ($($(#[$m:meta])* $name:ident: $ins:literal;)*) => {$(
            $(#[$m])*
            #[target_feature(enable = "avx2")]
            #[inline]
            pub(crate) fn $name(a: __m256i, b: __m256i) -> __m256i {
                let r: __m256i;
                // SAFETY: one instruction of AVX2 (this function's) on registers.
                unsafe {
                    asm!(
                        concat!($ins, " {r}, {a}, {b}"),
                        r = lateout(ymm_reg) r,
                        a = in(ymm_reg) a,
                        b = in(ymm_reg) b,
                        options(pure, nomem, nostack, preserves_flags),
                    );
                }
                r
            }
        )*};
    }

    binary! {
        /// `a ⊕ b` (`VPXOR`).
        xor: "vpxor";
        /// `a ∧ b` (`VPAND`).
        #[cfg(quadric_mqom_memory = "low")]
        and: "vpand";
        /// The bytes of `a` at the indices of the bytes of `b`, within each 128-bit lane
        /// (`VPSHUFB`), as `_mm256_shuffle_epi8(a, b)`.
        #[cfg(quadric_mqom_memory = "low")]
        shuffle_epi8: "vpshufb";
    }

    /// `a ∧ [p]`, the thirty-two bytes at `p` (`VPAND` with a memory operand): the AND of a
    /// register and bytes in memory in one instruction, without a load of their own into a register
    /// (an AND in assembly takes registers only, so that the compiler loads its operand first).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn and_load(a: __m256i, p: &[u8; 32]) -> __m256i {
        let r: __m256i;
        // SAFETY: thirty-two readable bytes at `p` (no alignment needed), one instruction of AVX2
        // (this function's).
        unsafe {
            asm!(
                "vpand {r}, {a}, ymmword ptr [{p}]",
                r = lateout(ymm_reg) r,
                a = in(ymm_reg) a,
                p = in(reg) p.as_ptr(),
                options(pure, readonly, nostack, preserves_flags),
            );
        }
        r
    }

    /// `a` shifted right by `N` bytes (`VPSRLDQ`), which LLVM may otherwise take as `VUNPCKHPD`
    /// (for eight bytes).
    #[cfg(quadric_mqom_memory = "low")]
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn srli_si128<const N: i32>(a: __m128i) -> __m128i {
        let r: __m128i;
        // SAFETY: one instruction of AVX (this function's) on registers.
        unsafe {
            asm!(
                "vpsrldq {r}, {a}, {n}",
                r = lateout(xmm_reg) r,
                a = in(xmm_reg) a,
                n = const N,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        r
    }

    /// The sixteen bytes at `p` (`VMOVDQU`), which LLVM may otherwise load by `VMOVUPD`.
    #[cfg(quadric_mqom_memory = "low")]
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn loadu128(p: &[u8; 16]) -> __m128i {
        let r: __m128i;
        // SAFETY: sixteen readable bytes at `p` (no alignment needed), one instruction of AVX (this
        // function's).
        unsafe {
            asm!(
                "vmovdqu {r}, xmmword ptr [{p}]",
                r = lateout(xmm_reg) r,
                p = in(reg) p.as_ptr(),
                options(pure, readonly, nostack, preserves_flags),
            );
        }
        r
    }

    /// `a ⊕ b` on 128-bit registers in code with AVX (`VPXOR`).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn xor128(a: __m128i, b: __m128i) -> __m128i {
        let r: __m128i;
        // SAFETY: one instruction of AVX (this function's) on registers.
        unsafe {
            asm!(
                "vpxor {r}, {a}, {b}",
                r = lateout(xmm_reg) r,
                a = in(xmm_reg) a,
                b = in(xmm_reg) b,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        r
    }

    /// Each 128-bit lane of `a` shifted left by `N` bytes (`VPSLLDQ`), which LLVM may otherwise
    /// take as an unpack with zero (`VUNPCKLPD`).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn slli_si256<const N: i32>(a: __m256i) -> __m256i {
        let r: __m256i;
        // SAFETY: one instruction of AVX2 (this function's) on registers.
        unsafe {
            asm!(
                "vpslldq {r}, {a}, {n}",
                r = lateout(ymm_reg) r,
                a = in(ymm_reg) a,
                n = const N,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        r
    }

    /// The low 32-bit word of `a` (`VMOVD`), which LLVM may otherwise take as `VEXTRACTPS` or,
    /// for 16 bits of it, `VMOVW`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn cvtsi128_si32(a: __m128i) -> u32 {
        let r: u32;
        // SAFETY: one instruction of AVX (this function's) on registers.
        unsafe {
            asm!(
                "vmovd {r:e}, {a}",
                r = lateout(reg) r,
                a = in(xmm_reg) a,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        r
    }

    /// `lo` in the low 128-bit lane, `hi` in the high one (`VINSERTI128`), as
    /// `_mm256_set_m128i(hi, lo)`, for which LLVM may take `VBLENDPD`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn set_m128i(hi: __m128i, lo: __m128i) -> __m256i {
        let r: __m256i;
        // SAFETY: one instruction of AVX2 (this function's) on registers.
        unsafe {
            asm!(
                "vinserti128 {r}, {lo:y}, {hi}, 1",
                r = lateout(ymm_reg) r,
                lo = in(xmm_reg) lo,
                hi = in(xmm_reg) hi,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        r
    }

    /// The value in a vector register, hidden from the compiler: no operation before it merges
    /// with one after it (`VPERMB` from a blend by a known mask and a byte shuffle, for one).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn opaque(mut v: __m256i) -> __m256i {
        // SAFETY: no instruction.
        unsafe {
            asm!("/* {v} */", v = inout(ymm_reg) v, options(pure, nomem, nostack, preserves_flags));
        }
        v
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_and_si128, _mm_andnot_si128, _mm_or_si128, _mm_set_epi64x,
        _mm_shuffle_epi32, _mm_slli_si128, _mm_unpackhi_epi32, _mm_unpackhi_epi64,
        _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128,
    };

    use super::{v128, v256};
    use crate::barrier::opaque;

    fn words(v: __m128i) -> [u64; 2] {
        // SAFETY: 16 bytes of plain data either way.
        unsafe { core::mem::transmute::<__m128i, [u64; 2]>(v) }
    }

    fn words256(v: __m256i) -> [u64; 4] {
        // SAFETY: 32 bytes of plain data either way.
        unsafe { core::mem::transmute::<__m256i, [u64; 4]>(v) }
    }

    /// The wrappers in assembly against the intrinsics, on vectors of a walk.
    #[test]
    fn wrappers_match_the_intrinsics() {
        let mut state = 0x7838_3621u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as i64
        };
        for _ in 0..200 {
            // SAFETY: SSE2 is in the target (the module's cfg).
            unsafe {
                let a = _mm_set_epi64x(next(), next());
                let b = _mm_set_epi64x(next(), next());
                assert_eq!(words(v128::xor(a, b)), words(_mm_xor_si128(a, b)));
                assert_eq!(words(v128::and(a, b)), words(_mm_and_si128(a, b)));
                assert_eq!(words(v128::or(a, b)), words(_mm_or_si128(a, b)));
                assert_eq!(words(v128::andnot(a, b)), words(_mm_andnot_si128(a, b)));
                let (ul32, uh32) = (_mm_unpacklo_epi32(a, b), _mm_unpackhi_epi32(a, b));
                assert_eq!(words(v128::unpacklo_epi32(a, b)), words(ul32));
                assert_eq!(words(v128::unpackhi_epi32(a, b)), words(uh32));
                let (ul64, uh64) = (_mm_unpacklo_epi64(a, b), _mm_unpackhi_epi64(a, b));
                assert_eq!(words(v128::unpacklo_epi64(a, b)), words(ul64));
                assert_eq!(words(v128::unpackhi_epi64(a, b)), words(uh64));
                {
                    use core::arch::x86_64::{_mm_unpackhi_epi8, _mm_unpacklo_epi8};
                    let (ul8, uh8) = (_mm_unpacklo_epi8(a, b), _mm_unpackhi_epi8(a, b));
                    assert_eq!(words(v128::unpacklo_epi8(a, b)), words(ul8));
                    assert_eq!(words(v128::unpackhi_epi8(a, b)), words(uh8));
                }
                assert_eq!(
                    words(v128::slli_si128::<4>(a)),
                    words(_mm_slli_si128::<4>(a))
                );
                assert_eq!(
                    words(v128::slli_si128::<8>(a)),
                    words(_mm_slli_si128::<8>(a))
                );
                let s = _mm_shuffle_epi32::<0b11_01_10_00>(a);
                assert_eq!(words(v128::shuffle_epi32::<0b11_01_10_00>(a)), words(s));
                assert_eq!(words(v128::opaque(a)), words(a));
                let x = next() as u64;
                assert_eq!(opaque(x), x);
            }
            if let Some(_proof) = super::proof::Avx2::detect() {
                // SAFETY: the processor has AVX2: `_proof` is the proof.
                unsafe { avx2(next(), next(), next(), next()) };
            }
        }

        #[target_feature(enable = "avx2")]
        fn avx2(p: i64, q: i64, r: i64, s: i64) {
            use core::arch::x86_64::{
                _mm256_set_epi64x, _mm256_set_m128i, _mm256_slli_si256, _mm256_xor_si256,
            };
            let a = _mm256_set_epi64x(p, q, r, s);
            let b = _mm256_set_epi64x(s, r ^ p, q, p ^ 7);
            assert_eq!(words256(v256::xor(a, b)), words256(_mm256_xor_si256(a, b)));
            let s4 = _mm256_slli_si256::<4>(a);
            assert_eq!(words256(v256::slli_si256::<4>(a)), words256(s4));
            assert_eq!(words256(v256::opaque(a)), words256(a));
            let (lo, hi) = (_mm_set_epi64x(p, q), _mm_set_epi64x(r, s));
            let joined = _mm256_set_m128i(hi, lo);
            assert_eq!(words256(v256::set_m128i(hi, lo)), words256(joined));
            {
                use core::arch::x86_64::_mm_cvtsi128_si32;
                assert_eq!(words(v256::xor128(lo, hi)), words(_mm_xor_si128(lo, hi)));
                assert_eq!(v256::cvtsi128_si32(lo), _mm_cvtsi128_si32(lo) as u32);
            }
            #[cfg(quadric_mqom_memory = "low")]
            {
                use core::arch::x86_64::{_mm_srli_si128, _mm256_shuffle_epi8};
                // indices with the top bit set give zero
                let idx = _mm256_set_epi64x(q ^ r, s, p, r ^ 0x0f0f);
                let shuffled = _mm256_shuffle_epi8(a, idx);
                assert_eq!(words256(v256::shuffle_epi8(a, idx)), words256(shuffled));
                let mut bytes = [0u8; 16];
                bytes[..8].copy_from_slice(&p.to_le_bytes());
                bytes[8..].copy_from_slice(&q.to_le_bytes());
                assert_eq!(words(v256::loadu128(&bytes)), words(_mm_set_epi64x(q, p)));
                assert_eq!(
                    words(v256::srli_si128::<8>(lo)),
                    words(_mm_srli_si128::<8>(lo))
                );
                assert_eq!(
                    words(v256::srli_si128::<1>(hi)),
                    words(_mm_srli_si128::<1>(hi))
                );
            }
        }
    }
}
