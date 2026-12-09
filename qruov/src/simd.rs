//! The vector code of the processor, chosen at run time: the dot products of bytes that every
//! product of matrices here comes down to ([`Dots`]), and the entry points that compile each hot
//! loop once per backend with that backend's target features ([`dispatched`]).
//!
//! * [`NeonDot`]: AArch64 with the dot-product instructions of Armv8.2 (`UDOT`, four products of
//!   bytes summed into each 32-bit lane), detected at run time with the feature `std`.
//! * [`Neon`]: AArch64 without them, `UMULL` and `UADALP`.
//! * [`Avx2`]: x86-64 with AVX2 (`VPMADDUBSW` and `VPMADDWD`), detected at run time with the
//!   feature `std`.
//! * [`Portable`]: the rest, left to the compiler's vectorizer.
//!
//! `--cfg quadric_qruov_backend="portable"` keeps [`Neon`] on AArch64 and [`Portable`] elsewhere,
//! for the tests of those paths on processors that have more. On AArch64 the portable code is never
//! used on secrets: LLVM ends its vectorized sums with `FMOV` (general), which Arm's DIT does not
//! cover (DDI 0487 M.d, C7.2.157).
//!
//! The inputs are bytes below 128 (elements of F_q, q ≤ 127), which every kernel relies on: the
//! sums of two products then fit the signed 16-bit lanes of `VPMADDUBSW`. No branch and no address
//! depends on the values, and on AArch64 each instruction applied to them is a data-independent-time
//! one (`UDOT` by element and vector C7.2.415 and C7.2.416, `UMULL` C7.2.432, `UADALP` C7.2.405,
//! `ADDV` C7.2.6, `UMOV` C7.2.430), the sums leaving the vector registers by `UMOV` in assembly.

use crate::field::Field;

/// The backend of an operation, from [`Simd::detect`]. The variants for features beyond the
/// baseline of the target hold a token that only the detection makes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Simd {
    /// AArch64 with `UDOT`.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    NeonDot(DotToken),
    /// AArch64 NEON without `UDOT`.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    Neon,
    /// x86-64 with AVX2.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2(Avx2Token),
    /// Portable code. Not on AArch64 with NEON, so that no function there holds the portable
    /// products, whose sums LLVM moves out with `FMOV` (general).
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    Portable,
}

impl Simd {
    /// The best backend of this build on this processor (see the module).
    pub(crate) fn detect() -> Self {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            #[cfg(target_endian = "little")]
            if !cfg!(quadric_qruov_backend = "portable") && has_aarch64_feature!("dotprod") {
                return Self::NeonDot(DotToken(()));
            }
            Self::Neon
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if !cfg!(quadric_qruov_backend = "portable") && has_x86_feature!("avx2") {
                return Self::Avx2(Avx2Token(()));
            }
            Self::Portable
        }
    }
}

/// Proof that the processor has `UDOT`, made only by [`Simd::detect`].
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct DotToken(());

/// Proof that the processor has AVX2, made only by [`Simd::detect`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Avx2Token(());

/// The dot products of a backend. The hot loops are generic over it and run through
/// [`dispatched`] entry points, which compile each instance with its target features.
pub(crate) trait Dots: Copy {
    /// `Σ_e a[e]·b_i[e]` over the integers for each of the N slices `b_i`, which have the length
    /// of `a`: bytes below 128, at most 2^18 terms.
    fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N];

    /// [`Dots::dot_n`] of one pair.
    #[inline(always)]
    fn dot(self, a: &[u8], b: &[u8]) -> u32 {
        self.dot_n::<1>(a, [b])[0]
    }

    /// The products of four rows `a_i` with four rows `b_j` of `len` bytes, a multiple of 16,
    /// elements of F_q, reduced modulo q: `out[i][j] = Σ_e a_i[e]·b_j[e] mod q`. `folds` is
    /// [`Folds::new`] of `len`: folding the high bits onto the low ones that many times leaves
    /// each sum below 2q. Rows given as pointers, so that the caller checks its bounds once for
    /// all its tiles rather than each tile its eight slices.
    ///
    /// # Safety
    /// Each of the eight pointers is valid for reads of `len` bytes.
    #[inline(always)]
    unsafe fn tile4(
        self,
        field: &Field,
        a: [*const u8; 4],
        b: [*const u8; 4],
        len: usize,
        folds: Folds,
    ) -> [[u8; 4]; 4] {
        let _ = folds;
        // SAFETY: the caller's.
        let rows = |p: [*const u8; 4]| p.map(|r| unsafe { core::slice::from_raw_parts(r, len) });
        let (a, b) = (rows(a), rows(b));
        core::array::from_fn(|i| self.dot_n::<4>(a[i], b).map(|s| field.reduce_opaque(s)))
    }
}

/// The reduction modulo the Mersenne number q = 2^k − 1 of sums of `len` products of elements of
/// F_q: `x ↦ (x & q) + (x >> k)`, `count` times, leaves every such sum below 2q, and a subtraction
/// of q where it does not wrap ends below q. Public: it depends on q and the length only.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Folds {
    pub(crate) q: u32,
    pub(crate) bits: u32,
    pub(crate) count: u32,
}

impl Folds {
    pub(crate) fn new(field: &Field, len: usize) -> Self {
        let (q, bits) = (field.q(), field.bits());
        // the largest sum, then the largest value after each fold
        let mut bound = len as u64 * u64::from(q - 1) * u64::from(q - 1);
        let mut count = 0;
        while bound >= 2 * u64::from(q) {
            bound = u64::from(q) + (bound >> bits);
            count += 1;
        }
        Self { q, bits, count }
    }
}

/// Defines `$name(simd: Simd, args…)`, which runs the generic `$generic(dots, args…)` with the
/// backend `simd`, each instance compiled with the target features of its backend (`dotprod`,
/// `avx2`). `$generic` must be `#[inline(always)]`, so that its loops, and the dot products in
/// them, are compiled inside the entry point with those features.
macro_rules! dispatched {
    ($(#[$meta:meta])* $vis:vis fn $name:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? => $generic:path) => {
        $(#[$meta])*
        $vis fn $name(simd: $crate::simd::Simd, $($arg: $ty),*) $(-> $ret)? {
            match simd {
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                $crate::simd::Simd::NeonDot(token) => {
                    #[target_feature(enable = "dotprod")]
                    #[allow(clippy::too_many_arguments)]
                    fn with_dotprod(token: $crate::simd::DotToken, $($arg: $ty),*) $(-> $ret)? {
                        $generic($crate::simd::NeonDot(token), $($arg),*)
                    }
                    // SAFETY: the token proves that the processor has the dot-product instructions
                    unsafe { with_dotprod(token, $($arg),*) }
                }
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                $crate::simd::Simd::Neon => $generic($crate::simd::Neon, $($arg),*),
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                $crate::simd::Simd::Avx2(token) => {
                    #[target_feature(enable = "avx2")]
                    #[allow(clippy::too_many_arguments)]
                    fn with_avx2(token: $crate::simd::Avx2Token, $($arg: $ty),*) $(-> $ret)? {
                        $generic($crate::simd::Avx2(token), $($arg),*)
                    }
                    // SAFETY: the token proves that the processor has AVX2
                    unsafe { with_avx2(token, $($arg),*) }
                }
                #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
                $crate::simd::Simd::Portable => $generic($crate::simd::Portable, $($arg),*),
            }
        }
    };
}
pub(crate) use dispatched;

/// The products in portable code, 16 at a time, then 8, then one by one, left to the compiler's
/// vectorizer (never on AArch64 with NEON but in the tests, see the module).
#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon", not(test)),
    allow(dead_code)
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Portable;

impl Dots for Portable {
    #[inline(always)]
    fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N] {
        core::array::from_fn(|i| portable_dot(a, b[i]))
    }
}

#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon", not(test)),
    allow(dead_code)
)]
#[inline(always)]
fn portable_dot(a: &[u8], b: &[u8]) -> u32 {
    assert_eq!(a.len(), b.len());
    let mut acc = [0u32; 8];
    let (ca, ra) = a.as_chunks::<16>();
    let (cb, rb) = b.as_chunks::<16>();
    for (x, y) in ca.iter().zip(cb) {
        for k in 0..16 {
            acc[k % 8] += u32::from(u16::from(x[k]) * u16::from(y[k]));
        }
    }
    let (ca, ra) = ra.as_chunks::<8>();
    let (cb, rb) = rb.as_chunks::<8>();
    for (x, y) in ca.iter().zip(cb) {
        for k in 0..8 {
            acc[k] += u32::from(u16::from(x[k]) * u16::from(y[k]));
        }
    }
    let mut sum: u32 = acc.iter().sum();
    for (&x, &y) in ra.iter().zip(rb) {
        sum += u32::from(x) * u32::from(y);
    }
    sum
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) use neon::{Neon, NeonDot};

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint8x16_t, uint32x4_t, vaddq_u32, vandq_u32, vcombine_u8, vdup_n_u8, vdupq_n_s32,
        vdupq_n_u32, vget_low_u8, vld1_u8, vld1q_u8, vminq_u32, vmull_high_u8, vmull_u8,
        vpadalq_u16, vpaddq_u32, vreinterpretq_u8_u16, vreinterpretq_u16_u32, vshlq_u32, vst1q_u8,
        vsubq_u32, vuzp1q_u8, vuzp1q_u16,
    };

    use super::{DotToken, Dots, Folds};
    use crate::field::Field;

    /// The sum of the four lanes of `v`, by `ADDV` and `UMOV` in assembly: LLVM moves such a sum
    /// out with `FMOV` (general), which DIT does not cover.
    #[inline(always)]
    fn sum_lanes(v: uint32x4_t) -> u32 {
        let sum: u32;
        // SAFETY: two register-only instructions, no memory, no flags.
        unsafe {
            core::arch::asm!(
                "addv {t:s}, {v:v}.4s",
                "umov {sum:w}, {t:v}.s[0]",
                v = in(vreg) v,
                t = out(vreg) _,
                sum = out(reg) sum,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        sum
    }

    /// The at most fifteen products past the last whole vector, kept scalar: vectorized, this
    /// loop would end in `FMOV`.
    #[inline(always)]
    fn tail(a: &[u8], b: &[u8], mut sum: u32) -> u32 {
        for (&x, &y) in a.iter().zip(b) {
            sum = core::hint::black_box(sum + u32::from(x) * u32::from(y));
        }
        sum
    }

    /// NEON without `UDOT`: `UMULL` (8 × 8 → 16 bits) and `UADALP` (pairs added into 32-bit
    /// lanes), 16 bytes at a time, then 8, then one by one.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Neon;

    impl Dots for Neon {
        #[inline(always)]
        fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N] {
            let len = a.len();
            for bi in &b {
                assert_eq!(bi.len(), len);
            }
            // SAFETY: NEON is in the target (the cfg), and every load reads 16 or 8 bytes below
            // `len` of slices of length `len`.
            unsafe {
                // the low and the high halves accumulate apart, two independent chains of
                // `UADALP` a sum rather than one, which its latency would bound
                let mut acc = [vdupq_n_u32(0); N];
                let mut acc_hi = [vdupq_n_u32(0); N];
                let mut at = 0;
                while at + 16 <= len {
                    let x = vld1q_u8(a.as_ptr().add(at));
                    for ((lo, hi), b_i) in acc.iter_mut().zip(acc_hi.iter_mut()).zip(&b) {
                        let y = vld1q_u8(b_i.as_ptr().add(at));
                        *lo = vpadalq_u16(*lo, vmull_u8(vget_low_u8(x), vget_low_u8(y)));
                        *hi = vpadalq_u16(*hi, vmull_high_u8(x, y));
                    }
                    at += 16;
                }
                if at + 8 <= len {
                    let x = vld1_u8(a.as_ptr().add(at));
                    for (acc_i, b_i) in acc.iter_mut().zip(&b) {
                        let y = vld1_u8(b_i.as_ptr().add(at));
                        *acc_i = vpadalq_u16(*acc_i, vmull_u8(x, y));
                    }
                    at += 8;
                }
                core::array::from_fn(|i| {
                    let sum = sum_lanes(vaddq_u32(acc[i], acc_hi[i]));
                    tail(&a[at..], &b[i][at..], sum)
                })
            }
        }
    }

    /// `acc` plus, in each 32-bit lane, the sum of the products of the four bytes of `a` and `b`
    /// in it: `UDOT` (vector), in assembly because its intrinsic is not stable in Rust 1.95.
    #[target_feature(enable = "dotprod")]
    #[inline]
    fn udot(acc: uint32x4_t, a: uint8x16_t, b: uint8x16_t) -> uint32x4_t {
        let mut acc = acc;
        // SAFETY: one register-only instruction, no memory, no flags, and the target feature
        // `dotprod` of this function is the instruction's.
        unsafe {
            core::arch::asm!(
                "udot {acc:v}.4s, {a:v}.16b, {b:v}.16b",
                acc = inout(vreg) acc,
                a = in(vreg) a,
                b = in(vreg) b,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        acc
    }

    /// NEON with `UDOT`, 16 bytes a product, then 8 (zero above), then one by one.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct NeonDot(pub(crate) DotToken);

    impl Dots for NeonDot {
        #[inline(always)]
        fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N] {
            let len = a.len();
            for bi in &b {
                assert_eq!(bi.len(), len);
            }
            // SAFETY: the token proves `UDOT` (see `Simd::detect`), NEON is in the target, and
            // every load reads 16 or 8 bytes below `len` of slices of length `len`.
            unsafe {
                // two chains a sum when N is small, so that the latency of `UDOT` does not bound
                // the loop
                let mut acc = [vdupq_n_u32(0); N];
                let mut acc2 = [vdupq_n_u32(0); N];
                let mut at = 0;
                while at + 32 <= len {
                    let x = vld1q_u8(a.as_ptr().add(at));
                    let x2 = vld1q_u8(a.as_ptr().add(at + 16));
                    for ((s, s2), b_i) in acc.iter_mut().zip(acc2.iter_mut()).zip(&b) {
                        *s = udot(*s, x, vld1q_u8(b_i.as_ptr().add(at)));
                        *s2 = udot(*s2, x2, vld1q_u8(b_i.as_ptr().add(at + 16)));
                    }
                    at += 32;
                }
                if at + 16 <= len {
                    let x = vld1q_u8(a.as_ptr().add(at));
                    for (s, b_i) in acc.iter_mut().zip(&b) {
                        *s = udot(*s, x, vld1q_u8(b_i.as_ptr().add(at)));
                    }
                    at += 16;
                }
                if at + 8 <= len {
                    let zero = vdup_n_u8(0);
                    let x = vcombine_u8(vld1_u8(a.as_ptr().add(at)), zero);
                    for (s, b_i) in acc.iter_mut().zip(&b) {
                        let y = vcombine_u8(vld1_u8(b_i.as_ptr().add(at)), zero);
                        *s = udot(*s, x, y);
                    }
                    at += 8;
                }
                core::array::from_fn(|i| {
                    let sum = sum_lanes(vaddq_u32(acc[i], acc2[i]));
                    tail(&a[at..], &b[i][at..], sum)
                })
            }
        }

        /// Sixteen accumulators, `UDOT` of each row of `a` with each of `b`, the sums of a row
        /// gathered into one vector by `ADDP`, folded and reduced there (`AND`, `USHL`, `ADD`,
        /// `SUB`, `UMIN`), narrowed by `UZP1` and stored: no sum leaves the vector registers but
        /// through memory.
        #[inline(always)]
        unsafe fn tile4(
            self,
            _field: &Field,
            a: [*const u8; 4],
            b: [*const u8; 4],
            len: usize,
            folds: Folds,
        ) -> [[u8; 4]; 4] {
            debug_assert_eq!(len % 16, 0);
            // SAFETY: the token proves `UDOT`, NEON is in the target, and every load reads 16
            // bytes below `len` (a multiple of 16) of rows valid for `len` bytes (the caller's).
            unsafe {
                let mut acc = [[vdupq_n_u32(0); 4]; 4];
                let mut at = 0;
                while at < len {
                    let av: [uint8x16_t; 4] = core::array::from_fn(|i| vld1q_u8(a[i].add(at)));
                    let bv: [uint8x16_t; 4] = core::array::from_fn(|j| vld1q_u8(b[j].add(at)));
                    for (acc_i, &x) in acc.iter_mut().zip(&av) {
                        for (s, &y) in acc_i.iter_mut().zip(&bv) {
                            *s = udot(*s, x, y);
                        }
                    }
                    at += 16;
                }
                let q = vdupq_n_u32(folds.q);
                let right = vdupq_n_s32(-(folds.bits as i32));
                let rows: [uint32x4_t; 4] = core::array::from_fn(|i| {
                    let r = &acc[i];
                    let mut s = vpaddq_u32(vpaddq_u32(r[0], r[1]), vpaddq_u32(r[2], r[3]));
                    for _ in 0..folds.count {
                        s = vaddq_u32(vandq_u32(s, q), vshlq_u32(s, right));
                    }
                    vminq_u32(s, vsubq_u32(s, q))
                });
                let lo = vuzp1q_u16(
                    vreinterpretq_u16_u32(rows[0]),
                    vreinterpretq_u16_u32(rows[1]),
                );
                let hi = vuzp1q_u16(
                    vreinterpretq_u16_u32(rows[2]),
                    vreinterpretq_u16_u32(rows[3]),
                );
                let mut bytes = [0u8; 16];
                vst1q_u8(
                    bytes.as_mut_ptr(),
                    vuzp1q_u8(vreinterpretq_u8_u16(lo), vreinterpretq_u8_u16(hi)),
                );
                // through memory: otherwise LLVM takes a row straight from the vector register
                // with `FMOV` (general)
                let bytes = core::hint::black_box(bytes);
                core::array::from_fn(|i| {
                    bytes[4 * i..4 * i + 4]
                        .try_into()
                        .expect("four bytes a row")
                })
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) use x86::Avx2;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_add_epi32, _mm_and_si128, _mm_cvtsi32_si128, _mm_cvtsi128_si32,
        _mm_loadl_epi64, _mm_loadu_si128, _mm_madd_epi16, _mm_maddubs_epi16, _mm_min_epu32,
        _mm_packus_epi16, _mm_packus_epi32, _mm_set1_epi16, _mm_set1_epi32, _mm_shuffle_epi32,
        _mm_srl_epi32, _mm_sub_epi32, _mm256_add_epi32, _mm256_castsi256_si128,
        _mm256_extracti128_si256, _mm256_hadd_epi32, _mm256_inserti128_si256, _mm256_loadu_si256,
        _mm256_madd_epi16, _mm256_maddubs_epi16, _mm256_set1_epi16, _mm256_setzero_si256,
    };

    use super::{Avx2Token, Dots, Folds};
    use crate::field::Field;

    /// 32 bytes of `row` from `at`, or the 16 there with zeros above when `half`.
    ///
    /// # Safety
    /// AVX2, and `row` valid for reads up to `at + 32` (or `at + 16` with `half`).
    #[inline(always)]
    unsafe fn load(row: *const u8, at: usize, half: bool) -> __m256i {
        // SAFETY: the caller's.
        unsafe {
            if half {
                _mm256_inserti128_si256::<0>(
                    _mm256_setzero_si256(),
                    _mm_loadu_si128(row.add(at).cast()),
                )
            } else {
                _mm256_loadu_si256(row.add(at).cast())
            }
        }
    }

    /// AVX2: `VPMADDUBSW` (two products of bytes summed into a 16-bit lane, below 2·127² < 2^15
    /// for bytes below 128, so never saturated) and `VPMADDWD` by ones (pairs of those into 32-bit
    /// lanes), 32 bytes at a time, then 16 and 8 with the SSSE3 forms, then one by one.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Avx2(pub(crate) Avx2Token);

    impl Dots for Avx2 {
        #[inline(always)]
        fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N] {
            let len = a.len();
            for bi in &b {
                assert_eq!(bi.len(), len);
            }
            // SAFETY: the token proves AVX2 (and so SSSE3), and every load reads 32, 16 or 8
            // bytes below `len` of slices of length `len`.
            unsafe {
                let ones = _mm256_set1_epi16(1);
                let mut acc = [_mm256_setzero_si256(); N];
                let mut at = 0;
                while at + 32 <= len {
                    let x = _mm256_loadu_si256(a.as_ptr().add(at).cast());
                    for (s, b_i) in acc.iter_mut().zip(&b) {
                        let y = _mm256_loadu_si256(b_i.as_ptr().add(at).cast());
                        let p = _mm256_maddubs_epi16(x, y);
                        *s = _mm256_add_epi32(*s, _mm256_madd_epi16(p, ones));
                    }
                    at += 32;
                }
                let mut half: [__m128i; N] = core::array::from_fn(|i| {
                    _mm_add_epi32(
                        _mm256_castsi256_si128(acc[i]),
                        _mm256_extracti128_si256::<1>(acc[i]),
                    )
                });
                let ones = _mm_set1_epi16(1);
                if at + 16 <= len {
                    let x = _mm_loadu_si128(a.as_ptr().add(at).cast());
                    for (s, b_i) in half.iter_mut().zip(&b) {
                        let y = _mm_loadu_si128(b_i.as_ptr().add(at).cast());
                        *s = _mm_add_epi32(*s, _mm_madd_epi16(_mm_maddubs_epi16(x, y), ones));
                    }
                    at += 16;
                }
                if at + 8 <= len {
                    let x = _mm_loadl_epi64(a.as_ptr().add(at).cast());
                    for (s, b_i) in half.iter_mut().zip(&b) {
                        let y = _mm_loadl_epi64(b_i.as_ptr().add(at).cast());
                        *s = _mm_add_epi32(*s, _mm_madd_epi16(_mm_maddubs_epi16(x, y), ones));
                    }
                    at += 8;
                }
                core::array::from_fn(|i| {
                    let v = half[i];
                    let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b01_00_11_10>(v));
                    let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b10_11_00_01>(v));
                    let mut sum = _mm_cvtsi128_si32(v) as u32;
                    for (&x, &y) in a[at..].iter().zip(&b[i][at..]) {
                        sum += u32::from(x) * u32::from(y);
                    }
                    sum
                })
            }
        }

        /// Two rows of `a` at a time against the four of `b`, eight accumulators, the sums of a
        /// row gathered by `VPHADDD`, folded and reduced in 32-bit lanes, packed to bytes.
        #[inline(always)]
        unsafe fn tile4(
            self,
            _field: &Field,
            a: [*const u8; 4],
            b: [*const u8; 4],
            len: usize,
            folds: Folds,
        ) -> [[u8; 4]; 4] {
            debug_assert_eq!(len % 16, 0);
            // SAFETY: the token proves AVX2 (and so SSE4.1), and every load reads 32 bytes, or 16
            // at the end, below `len` (a multiple of 16) of rows valid for `len` bytes (the
            // caller's).
            unsafe {
                let ones = _mm256_set1_epi16(1);
                let q = _mm_set1_epi32(folds.q as i32);
                let shift = _mm_cvtsi32_si128(folds.bits as i32);
                let mut out = [[0u8; 4]; 4];
                for (pair, out2) in a.as_chunks::<2>().0.iter().zip(out.as_chunks_mut::<2>().0) {
                    let mut acc = [[_mm256_setzero_si256(); 4]; 2];
                    let mut at = 0;
                    while at < len {
                        let half = at + 32 > len;
                        let x = [load(pair[0], at, half), load(pair[1], at, half)];
                        for (j, &bj) in b.iter().enumerate() {
                            let y = load(bj, at, half);
                            for (acc_r, &xr) in acc.iter_mut().zip(&x) {
                                let p = _mm256_madd_epi16(_mm256_maddubs_epi16(xr, y), ones);
                                acc_r[j] = _mm256_add_epi32(acc_r[j], p);
                            }
                        }
                        at += if half { 16 } else { 32 };
                    }
                    for (acc_r, o) in acc.iter().zip(out2.iter_mut()) {
                        let h01 = _mm256_hadd_epi32(acc_r[0], acc_r[1]);
                        let h23 = _mm256_hadd_epi32(acc_r[2], acc_r[3]);
                        let h = _mm256_hadd_epi32(h01, h23);
                        let mut s = _mm_add_epi32(
                            _mm256_castsi256_si128(h),
                            _mm256_extracti128_si256::<1>(h),
                        );
                        for _ in 0..folds.count {
                            s = _mm_add_epi32(_mm_and_si128(s, q), _mm_srl_epi32(s, shift));
                        }
                        s = _mm_min_epu32(s, _mm_sub_epi32(s, q));
                        let s = _mm_packus_epi16(_mm_packus_epi32(s, s), _mm_packus_epi32(s, s));
                        *o = (_mm_cvtsi128_si32(s) as u32).to_le_bytes();
                    }
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every backend of this processor against the integers, at every length class of the
    /// kernels, with the largest elements (126) and pseudorandom ones.
    #[test]
    fn dot_products_of_every_backend() {
        let a: Vec<u8> = (0..1600).map(|i| (i * 37 % 127) as u8).collect();
        let b: Vec<u8> = (0..1600).map(|i| (i * 91 % 127) as u8).collect();
        let big = vec![126u8; 1600];
        let simd = Simd::detect();
        for len in [
            0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 33, 40, 47, 48, 63, 64, 100, 156, 1040,
            1490, 1600,
        ] {
            let expected = |x: &[u8], y: &[u8]| -> u32 {
                x.iter()
                    .zip(y)
                    .map(|(&p, &r)| u32::from(p) * u32::from(r))
                    .sum()
            };
            let (x, y, z) = (&a[..len], &b[..len], &big[..len]);
            let want = [
                expected(x, y),
                expected(y, z),
                expected(z, z),
                expected(x, x),
            ];
            assert_eq!(
                Portable.dot_n::<4>(x, [y, z, z, x]).map(|s| s),
                [want[0], expected(x, z), expected(x, z), want[3]]
            );
            let check = |got: [u32; 3]| {
                assert_eq!(got, [want[0], expected(x, z), want[3]], "length {len}");
            };
            match simd {
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                Simd::NeonDot(t) => {
                    check(NeonDot(t).dot_n::<3>(x, [y, z, x]));
                    check(Neon.dot_n::<3>(x, [y, z, x]));
                    assert_eq!(NeonDot(t).dot(z, z), want[2]);
                }
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                Simd::Neon => check(Neon.dot_n::<3>(x, [y, z, x])),
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Simd::Avx2(t) => {
                    check(Avx2(t).dot_n::<3>(x, [y, z, x]));
                    assert_eq!(Avx2(t).dot(z, z), want[2]);
                }
                #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
                Simd::Portable => {}
            }
            check(Portable.dot_n::<3>(x, [y, z, x]));
            assert_eq!(Portable.dot(y, z), want[1]);
        }
    }
}
