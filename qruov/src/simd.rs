//! The vector code of the processor, chosen at run time: the dot products of bytes that every
//! product of matrices here comes down to ([`Dots`]), and the entry points that compile each hot
//! loop once per backend with that backend's target features ([`dispatched`]).
//!
//! * [`NeonDot`]: AArch64 with the dot-product instructions of Armv8.2 (`UDOT`, four products of
//!   bytes summed into each 32-bit lane), detected at run time with the feature `std`.
//! * [`Neon`]: AArch64 without them, `UMULL` and `UADALP`.
//! * [`Avx2`]: x86-64 with AVX2 (`VPMADDUBSW` and `VPMADDWD`), detected at run time with the
//!   feature `std`.
//! * [`Avx512`]: x86-64 with AVX-512 F, BW and VL besides AVX2 (the same instructions on 512-bit
//!   registers, the tails by masked loads), detected at run time with the feature `std`. Its
//!   entry points compile the hot loops once more with those features, besides the AVX2 and the
//!   portable instances, and it is the AVX2 variant's token that holds its proof
//!   (`Avx2Token::avx512`).
//! * `Avx512Vnni`: [`Avx512`] with `VPDPBUSD` (AVX-512 VNNI) for `VPMADDUBSW` and `VPMADDWD`, where
//!   the processor has VNNI, in the builds without the feature `constant-time` only. Its entry
//!   points compile the hot loops once more, with VNNI.
//! * [`Portable`]: the rest. On x86 and x86-64 its products are SSE2 code (`PMADDWD`, the baseline
//!   of both targets), elsewhere they are left to the compiler's vectorizer.
//!
//! `--cfg quadric_qruov_backend="portable"` keeps [`Neon`] on AArch64 and [`Portable`] elsewhere,
//! with the products of the vectorizer on x86 too, `--cfg quadric_qruov_backend="sse2"` keeps
//! [`Portable`] with the SSE2 products on x86-64 processors with AVX2, and
//! `--cfg quadric_qruov_backend="avx2"` keeps [`Avx2`] on x86-64 processors with AVX-512, for the
//! tests of those paths on processors that have more. On AArch64 the portable code is never
//! used on secrets: LLVM ends its vectorized sums with `FMOV` (general), which Arm's DIT does not
//! cover (DDI 0487 M.d, C7.2.157).
//!
//! On x86-64, with the feature `constant-time`, every instruction that the products apply to
//! secrets is on Intel's list of data-operand-independent-timing instructions (`VPMADDUBSW`,
//! `VPMADDWD`, `VPADDD`, `VPHADDD`, `VPMINUD`, `VPMOVDB`, `VMOVDQU8` with a mask of the length,
//! ...) or a move or zeroing idiom that the audit admits as the listed ones (`VMOVUPS`, `VMOVAPS`,
//! the zeroing `VXORPS`). Intel describes that timing on Ice Lake and later only with DOIT mode
//! enabled (on the processors before, Skylake-SP and Cascade Lake with AVX-512 among them, software
//! may assume it), and the list says nothing of AMD's. With the feature, where VNNI is a target
//! feature, the sums of `VPMADDWD` and the products of the last bytes pass through optimization
//! barriers ([`crate::barrier`]), so that LLVM cannot fuse them with an addition into `VPDPWSSD`.
//! Without the feature the products on secrets take `VPDPBUSD` (AVX-512 VNNI, not on the list)
//! where the processor has it, and that fusion is allowed. `dot_vnni` takes `VPDPBUSD` for the
//! public dot products of verification in every build.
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
    #[inline(never)]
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
            {
                use core::sync::atomic::{AtomicU8, Ordering};
                /// The detection's result, kept for the next calls (the hot loops of the
                /// samplers ask for it per call): 0 before the first, then bit 0 set, with bit 1
                /// for AVX2, bit 2 for AVX-512 and bit 3 for VNNI. A race only detects twice.
                static FOUND: AtomicU8 = AtomicU8::new(0);
                let mut found = FOUND.load(Ordering::Relaxed);
                if found == 0 {
                    found = 1;
                    if avx2_allowed() {
                        found |= 2;
                        if let Some(avx512) = Avx512Token::detect() {
                            found |= if avx512.vnni { 12 } else { 4 };
                        }
                    }
                    FOUND.store(found, Ordering::Relaxed);
                }
                if found & 2 != 0 {
                    let avx512 = if found & 4 != 0 {
                        Some(Avx512Token {
                            vnni: found & 8 != 0,
                        })
                    } else {
                        None
                    };
                    return Self::Avx2(Avx2Token { avx512 });
                }
            }
            Self::Portable
        }
    }
}

/// Whether the processor has AVX2 and the build allows its code: not with
/// `--cfg quadric_qruov_backend="portable"` or `"sse2"`, which keep the code of processors without
/// it.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(always)]
pub(crate) fn avx2_allowed() -> bool {
    !cfg!(quadric_qruov_backend = "portable")
        && !cfg!(quadric_qruov_backend = "sse2")
        && has_x86_feature!("avx2")
}

/// Proof that the processor has `UDOT`, made only by [`Simd::detect`].
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct DotToken(());

/// Proof that the processor has AVX2, made only by [`Simd::detect`], with the proof of AVX-512
/// where the processor has that too.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Avx2Token {
    avx512: Option<Avx512Token>,
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
impl Avx2Token {
    /// The proof of AVX-512 F, BW and VL, where the processor has them and the build allows them.
    #[inline(always)]
    pub(crate) fn avx512(self) -> Option<Avx512Token> {
        self.avx512
    }

    /// The same proof of AVX2 without that of AVX-512, for the tests of the AVX2 code on
    /// processors with AVX-512.
    #[cfg(test)]
    pub(crate) fn without_avx512(self) -> Self {
        Self { avx512: None }
    }

    /// The same proofs without that of VNNI ([`Avx512Token::without_vnni`]).
    #[cfg(test)]
    pub(crate) fn without_vnni(self) -> Self {
        Self {
            avx512: self.avx512.map(Avx512Token::without_vnni),
        }
    }
}

/// Proof that the processor has AVX-512 F, BW and VL besides AVX2, made only by
/// [`Avx512Token::detect`]. `--cfg quadric_qruov_backend="avx2"` never makes it, which keeps the
/// AVX2 code on such processors, for the tests and comparisons of that code (nor do `"sse2"` and
/// `"portable"`, which keep the code of processors without AVX2).
///
/// With the feature `constant-time` the paths it opens use only instructions of Intel's list of
/// data-operand-independent-timing instructions on secrets (`VPMADDUBSW`, `VPMADDWD`, `VPTERNLOG`,
/// `VPSHUFB`, the masks, ...). Without it they use `VPDPBUSD` (VNNI) on secrets too where the
/// processor has it ([`Avx512Token::vnni_on_secrets`]), which is not on that list. `VPCOMPRESSB`
/// and `VPEXPANDB` (VBMI2), not on it either, serve public values only, behind their own detection
/// ([`Avx512Token::vbmi2`]).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Avx512Token {
    /// Whether the processor has AVX-512 VNNI too, detected with the rest.
    vnni: bool,
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
impl Avx512Token {
    /// The token, where the processor has AVX-512 F, BW and VL and the build allows them.
    #[inline(never)]
    pub(crate) fn detect() -> Option<Self> {
        if !cfg!(quadric_qruov_backend = "avx2")
            && avx2_allowed()
            && has_x86_feature!("avx512f")
            && has_x86_feature!("avx512bw")
            && has_x86_feature!("avx512vl")
        {
            Some(Self {
                vnni: has_x86_feature!("avx512vnni"),
            })
        } else {
            None
        }
    }

    /// The proof of AVX2 that this one implies.
    #[inline(always)]
    pub(crate) fn avx2(self) -> Avx2Token {
        Avx2Token { avx512: Some(self) }
    }

    /// Whether the processor has AVX-512 VBMI2 too (`VPCOMPRESSB`, `VPEXPANDB`), and `POPCNT`.
    /// Never inlined, as the other checks: their code (`BEXTR` on the bits of the detected
    /// features) stays out of the functions on secrets, for the instruction audit (`tools/doit`).
    #[inline(never)]
    pub(crate) fn vbmi2(self) -> bool {
        has_x86_feature!("avx512vbmi2") && has_x86_feature!("popcnt")
    }

    /// Whether the processor has AVX-512 VNNI too (`VPDPBUSD`), as detected with the token.
    #[inline(always)]
    pub(crate) fn vnni(self) -> bool {
        self.vnni
    }

    /// Whether the code on secrets uses VNNI too (`VPDPBUSD`, which is not on Intel's list): where
    /// the processor has it, in the builds without the feature `constant-time` (see the crate's
    /// side channels). The kernels with it exist only in those builds.
    #[cfg_attr(feature = "constant-time", allow(dead_code))]
    #[inline(always)]
    pub(crate) fn vnni_on_secrets(self) -> bool {
        !cfg!(feature = "constant-time") && self.vnni
    }

    /// The same proof without VNNI, for the tests of the code without it on processors with it.
    #[cfg(test)]
    pub(crate) fn without_vnni(self) -> Self {
        Self { vnni: false }
    }

    /// Whether the processor has VAES and AES-NI too (`VAESENC` on 512-bit registers).
    #[inline(never)]
    pub(crate) fn vaes(self) -> bool {
        has_x86_feature!("vaes") && has_x86_feature!("aes")
    }
}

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
/// `avx2`, or `avx2` with AVX-512 F, BW and VL where the AVX2 token holds the proof of those, and
/// VNNI with them where the token says so in the builds without the feature `constant-time`).
/// `$generic` must be `#[inline(always)]`, so that its loops, and the dot products in them, are
/// compiled inside the entry point with those features. With `constant-time`, where VNNI is a
/// target feature of the whole crate, the sums of `VPMADDWD` pass through an optimization barrier
/// ([`crate::barrier`]), so that the compiler cannot fuse it with an addition into `VPDPWSSD` (not
/// on Intel's list). Elsewhere no function on secrets of such a build has VNNI (`dot_vnni`, which
/// enables it in every build, takes the public bytes of verification only).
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
                    if let Some(avx512) = token.avx512() {
                        #[cfg(not(feature = "constant-time"))]
                        if avx512.vnni_on_secrets() {
                            #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,avx512vnni")]
                            #[allow(clippy::too_many_arguments)]
                            fn with_avx512_vnni(
                                token: $crate::simd::Avx512Token,
                                $($arg: $ty),*
                            ) $(-> $ret)? {
                                $generic($crate::simd::Avx512Vnni(token), $($arg),*)
                            }
                            // SAFETY: the token proves that the processor has AVX2 and AVX-512
                            // F, BW, VL and VNNI
                            return unsafe { with_avx512_vnni(avx512, $($arg),*) };
                        }
                        #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl")]
                        #[allow(clippy::too_many_arguments)]
                        fn with_avx512(
                            token: $crate::simd::Avx512Token,
                            $($arg: $ty),*
                        ) $(-> $ret)? {
                            $generic($crate::simd::Avx512(token), $($arg),*)
                        }
                        // SAFETY: the token proves that the processor has AVX2 and AVX-512 F,
                        // BW and VL
                        return unsafe { with_avx512(avx512, $($arg),*) };
                    }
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

/// [`portable_dot`] on x86 and x86-64 with SSE2 (the baseline of x86-64 and of the i686 target),
/// but with `--cfg quadric_qruov_backend="portable"`:
/// the even and the odd bytes in 16-bit lanes (`PAND` with 0x00ff, `PSRLW` by 8), multiplied and
/// summed in pairs into 32-bit lanes (`PMADDWD`), whose sums pass an optimization barrier with the
/// feature `constant-time` where VNNI is a target feature ([`crate::barrier::madd128`]): the
/// compiler cannot fuse them with the addition into `VPDPWSSD` there, and the products stay in
/// vector registers (a barrier on each product kept them scalar, at 1.9 to 2.8 times the time of
/// 0.1.4's key generation on the portable path). Two shifts and two ANDs per 16 bytes where the
/// bytes unpacked with zeros (`PUNPCKLBW`, `PUNPCKHBW`) took four shuffles: on i686 (EPYC Milan)
/// key generation then took 0.81 of 0.1.4's time on average instead of 1.00. The last bytes one by
/// one.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_qruov_backend = "portable")
))]
#[inline(always)]
fn portable_dot(a: &[u8], b: &[u8]) -> u32 {
    use crate::barrier::madd128;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{
        _mm_add_epi32, _mm_and_si128, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_set1_epi16,
        _mm_setzero_si128, _mm_shuffle_epi32, _mm_srli_epi16,
    };
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        _mm_add_epi32, _mm_and_si128, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_set1_epi16,
        _mm_setzero_si128, _mm_shuffle_epi32, _mm_srli_epi16,
    };
    assert_eq!(a.len(), b.len());
    let (ca, ra) = a.as_chunks::<16>();
    let (cb, rb) = b.as_chunks::<16>();
    // SAFETY: SSE2, which the target has, and loads of whole chunks of 16 bytes.
    let mut sum = unsafe {
        let low = _mm_set1_epi16(0x00ff);
        let mut acc = _mm_setzero_si128();
        for (x, y) in ca.iter().zip(cb) {
            let x = _mm_loadu_si128(x.as_ptr().cast());
            let y = _mm_loadu_si128(y.as_ptr().cast());
            let even = madd128(_mm_and_si128(x, low), _mm_and_si128(y, low));
            let odd = madd128(_mm_srli_epi16::<8>(x), _mm_srli_epi16::<8>(y));
            acc = _mm_add_epi32(acc, _mm_add_epi32(even, odd));
        }
        let acc = _mm_add_epi32(acc, _mm_shuffle_epi32::<0b01_00_11_10>(acc));
        let acc = _mm_add_epi32(acc, _mm_shuffle_epi32::<0b10_11_00_01>(acc));
        _mm_cvtsi128_si32(acc) as u32
    };
    for (&x, &y) in ra.iter().zip(rb) {
        sum += nofuse(u32::from(x) * u32::from(y));
    }
    sum
}

/// The products in portable code, 16 at a time, then 8, then one by one, left to the compiler's
/// vectorizer: not on x86 and x86-64 with SSE2 (above) but with
/// `--cfg quadric_qruov_backend="portable"`, where a barrier on each product keeps them scalar with
/// the feature `constant-time` where VNNI is a target feature ([`nofuse`]).
#[cfg(not(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2",
    not(quadric_qruov_backend = "portable")
)))]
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
            acc[k % 8] += nofuse(u32::from(u16::from(x[k]) * u16::from(y[k])));
        }
    }
    let (ca, ra) = ra.as_chunks::<8>();
    let (cb, rb) = rb.as_chunks::<8>();
    for (x, y) in ca.iter().zip(cb) {
        for k in 0..8 {
            acc[k] += nofuse(u32::from(u16::from(x[k]) * u16::from(y[k])));
        }
    }
    let mut sum: u32 = acc.iter().sum();
    for (&x, &y) in ra.iter().zip(rb) {
        sum += nofuse(u32::from(x) * u32::from(y));
    }
    sum
}

/// A product of the last bytes of [`portable_dot`] and of the SSE2 and AVX2 dot products, unknown
/// to the compiler where LLVM could fuse the products and their sums into `VPDPWSSD` (not on
/// Intel's list): with the feature `constant-time` where VNNI is a target feature
/// ([`crate::barrier::FUSES`]), by [`crate::barrier::opaque_u32`], the identity off x86.
#[inline(always)]
fn nofuse(x: u32) -> u32 {
    if crate::barrier::FUSES {
        crate::barrier::opaque_u32(x)
    } else {
        x
    }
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

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse2",
    not(feature = "constant-time")
))]
pub(crate) use x86::Avx512Vnni;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) use x86::{Avx2, Avx512, dot_vnni};

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86 {
    use core::arch::x86_64::{
        __m128i, __m256i, __m512i, __mmask64, _mm_add_epi32, _mm_and_si128, _mm_cvtsi32_si128,
        _mm_cvtsi128_si32, _mm_loadl_epi64, _mm_loadu_si128, _mm_maddubs_epi16, _mm_min_epu32,
        _mm_packus_epi16, _mm_packus_epi32, _mm_set1_epi16, _mm_set1_epi32, _mm_shuffle_epi32,
        _mm_srl_epi32, _mm_sub_epi32, _mm256_add_epi32, _mm256_castsi256_si128,
        _mm256_extracti128_si256, _mm256_hadd_epi32, _mm256_inserti128_si256, _mm256_loadu_si256,
        _mm256_maddubs_epi16, _mm256_set1_epi16, _mm256_setzero_si256, _mm512_add_epi32,
        _mm512_castsi512_si256, _mm512_dpbusd_epi32, _mm512_extracti64x4_epi64, _mm512_loadu_si512,
        _mm512_maddubs_epi16, _mm512_maskz_loadu_epi8, _mm512_set1_epi16, _mm512_setzero_si512,
    };

    use super::{Avx2Token, Avx512Token, Dots, Folds, nofuse};
    use crate::barrier::{madd128, madd256, madd512};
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
    pub(crate) struct Avx2(
        /// The proof of AVX2 that makes this backend, held for its type only.
        #[allow(dead_code)]
        pub(crate) Avx2Token,
    );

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
                        *s = _mm256_add_epi32(*s, madd256(p, ones));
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
                        *s = _mm_add_epi32(*s, madd128(_mm_maddubs_epi16(x, y), ones));
                    }
                    at += 16;
                }
                if at + 8 <= len {
                    let x = _mm_loadl_epi64(a.as_ptr().add(at).cast());
                    for (s, b_i) in half.iter_mut().zip(&b) {
                        let y = _mm_loadl_epi64(b_i.as_ptr().add(at).cast());
                        *s = _mm_add_epi32(*s, madd128(_mm_maddubs_epi16(x, y), ones));
                    }
                    at += 8;
                }
                core::array::from_fn(|i| {
                    let v = half[i];
                    let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b01_00_11_10>(v));
                    let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b10_11_00_01>(v));
                    let mut sum = _mm_cvtsi128_si32(v) as u32;
                    // the last bytes, below 8, as the SSE2 kernel's
                    for (&x, &y) in a[at..].iter().zip(&b[i][at..]) {
                        sum += nofuse(u32::from(x) * u32::from(y));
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
                                let p = madd256(_mm256_maddubs_epi16(xr, y), ones);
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

    /// Four sums of eight 32-bit lanes each, `[Σ x0, Σ x1, Σ x2, Σ x3]` (`VPHADDD` twice, then
    /// the two halves added).
    ///
    /// # Safety
    /// AVX2.
    #[inline(always)]
    unsafe fn sums4(x: [__m256i; 4]) -> __m128i {
        // SAFETY: the caller's.
        unsafe {
            let h = _mm256_hadd_epi32(_mm256_hadd_epi32(x[0], x[1]), _mm256_hadd_epi32(x[2], x[3]));
            _mm_add_epi32(_mm256_castsi256_si128(h), _mm256_extracti128_si256::<1>(h))
        }
    }

    /// The sixteen 32-bit lanes of `x` added into eight.
    ///
    /// # Safety
    /// AVX-512 F.
    #[inline(always)]
    unsafe fn half(x: __m512i) -> __m256i {
        // SAFETY: the caller's.
        unsafe { _mm256_add_epi32(_mm512_castsi512_si256(x), _mm512_extracti64x4_epi64::<1>(x)) }
    }

    /// `Σ a_i·b_i` over the integers (modulo 2^32, as [`Dots::dot`]) with AVX-512 VNNI, for
    /// public bytes below 128: `VPDPBUSD` (four products of bytes summed into each 32-bit lane,
    /// unsigned by signed, which bytes below 128 are both) on four accumulators of 512 bits, 256
    /// bytes at a time, then 64, the last ones by a masked load. `VPDPBUSD` is not on Intel's list
    /// of data-independent-timing instructions: public values only, whatever the build.
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,avx512vnni")]
    pub(crate) fn dot_vnni(_token: Avx512Token, a: &[u8], b: &[u8]) -> u32 {
        assert_eq!(a.len(), b.len());
        let len = a.len();
        // SAFETY: AVX-512 F, BW and VNNI (this function's features), every load reads 64 bytes
        // below `len` of slices of length `len`, and the masked loads only the bytes left.
        unsafe {
            let mut acc = [_mm512_setzero_si512(); 4];
            let mut at = 0;
            while at + 256 <= len {
                for (k, s) in acc.iter_mut().enumerate() {
                    let x = _mm512_loadu_si512(a.as_ptr().add(at + 64 * k).cast());
                    let y = _mm512_loadu_si512(b.as_ptr().add(at + 64 * k).cast());
                    *s = _mm512_dpbusd_epi32(*s, x, y);
                }
                at += 256;
            }
            while at + 64 <= len {
                let x = _mm512_loadu_si512(a.as_ptr().add(at).cast());
                let y = _mm512_loadu_si512(b.as_ptr().add(at).cast());
                acc[0] = _mm512_dpbusd_epi32(acc[0], x, y);
                at += 64;
            }
            if at < len {
                let mask: __mmask64 = (1u64 << (len - at)) - 1;
                let x = _mm512_maskz_loadu_epi8(mask, a.as_ptr().add(at).cast());
                let y = _mm512_maskz_loadu_epi8(mask, b.as_ptr().add(at).cast());
                acc[1] = _mm512_dpbusd_epi32(acc[1], x, y);
            }
            let v = half(_mm512_add_epi32(
                _mm512_add_epi32(acc[0], acc[1]),
                _mm512_add_epi32(acc[2], acc[3]),
            ));
            let v = _mm_add_epi32(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v));
            let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b01_00_11_10>(v));
            let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b10_11_00_01>(v));
            _mm_cvtsi128_si32(v) as u32
        }
    }

    /// AVX-512 BW: `VPMADDUBSW` and `VPMADDWD` by ones on 512-bit registers, 64 bytes at a time,
    /// the last ones by a masked load (`VMOVDQU8` with zeros past the end, which add nothing), no
    /// tail one by one. Both instructions are on Intel's list of data-independent-timing
    /// instructions, and the masks depend on the lengths only. On processors that split a 512-bit
    /// operation in two (AMD Zen 4) this does the products at the speed of AVX2 with half the
    /// instructions, and `tile4` keeps its sixteen accumulators in registers (32 of them).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Avx512(
        /// The proof of AVX-512 F, BW and VL that makes this backend, held for its type only.
        #[allow(dead_code)]
        pub(crate) Avx512Token,
    );

    /// [`Avx512`] with `VPDPBUSD` (AVX-512 VNNI) for `VPMADDUBSW` and `VPMADDWD`, on secrets too:
    /// only in the builds without the feature `constant-time`, where the processor has VNNI
    /// ([`Avx512Token::vnni_on_secrets`]).
    #[cfg(not(feature = "constant-time"))]
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Avx512Vnni(
        /// The proof of AVX-512 F, BW, VL and VNNI that makes this backend, held for its type
        /// only.
        #[allow(dead_code)]
        pub(crate) Avx512Token,
    );

    impl Dots for Avx512 {
        #[inline(always)]
        fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N] {
            // SAFETY: the token proves AVX-512 F and BW
            unsafe { dot_n512::<N, false>(a, b) }
        }

        #[inline(always)]
        unsafe fn tile4(
            self,
            _field: &Field,
            a: [*const u8; 4],
            b: [*const u8; 4],
            len: usize,
            folds: Folds,
        ) -> [[u8; 4]; 4] {
            // SAFETY: the token proves AVX-512 F, BW and VL, the rows are the caller's
            unsafe { tile4_512::<false>(a, b, len, folds) }
        }
    }

    #[cfg(not(feature = "constant-time"))]
    impl Dots for Avx512Vnni {
        #[inline(always)]
        fn dot_n<const N: usize>(self, a: &[u8], b: [&[u8]; N]) -> [u32; N] {
            // SAFETY: the token proves AVX-512 F, BW and VNNI
            unsafe { dot_n512::<N, true>(a, b) }
        }

        #[inline(always)]
        unsafe fn tile4(
            self,
            _field: &Field,
            a: [*const u8; 4],
            b: [*const u8; 4],
            len: usize,
            folds: Folds,
        ) -> [[u8; 4]; 4] {
            // SAFETY: the token proves AVX-512 F, BW, VL and VNNI, the rows are the caller's
            unsafe { tile4_512::<true>(a, b, len, folds) }
        }
    }

    /// `acc` plus, in each 32-bit lane, the sum of the four products of the bytes of `x` and `y`
    /// there: `VPDPBUSD` with `VNNI`, else `VPMADDUBSW`, `VPMADDWD` by `ones` and `VPADDD`. The
    /// same sums for bytes below 128, the sums of two products below 2·127² < 2^15 never
    /// saturating.
    ///
    /// # Safety
    /// AVX-512 BW, and VNNI with `VNNI`.
    #[inline(always)]
    unsafe fn mac512<const VNNI: bool>(
        acc: __m512i,
        x: __m512i,
        y: __m512i,
        ones: __m512i,
    ) -> __m512i {
        // SAFETY: the caller's.
        unsafe {
            if VNNI {
                _mm512_dpbusd_epi32(acc, x, y)
            } else {
                _mm512_add_epi32(acc, madd512(_mm512_maddubs_epi16(x, y), ones))
            }
        }
    }

    /// [`Dots::dot_n`] of the AVX-512 backends: 64 bytes at a time, the rest by masked loads.
    ///
    /// # Safety
    /// AVX-512 F and BW, and VNNI with `VNNI`.
    #[inline(always)]
    unsafe fn dot_n512<const N: usize, const VNNI: bool>(a: &[u8], b: [&[u8]; N]) -> [u32; N] {
        let len = a.len();
        for bi in &b {
            assert_eq!(bi.len(), len);
        }
        // SAFETY: the caller's features, every load reads 64 bytes below `len` of slices of
        // length `len`, and the masked loads only the `len − at` bytes left.
        unsafe {
            let ones = _mm512_set1_epi16(1);
            let mut acc = [_mm512_setzero_si512(); N];
            let mut at = 0;
            while at + 64 <= len {
                let x = _mm512_loadu_si512(a.as_ptr().add(at).cast());
                for (s, b_i) in acc.iter_mut().zip(&b) {
                    let y = _mm512_loadu_si512(b_i.as_ptr().add(at).cast());
                    *s = mac512::<VNNI>(*s, x, y, ones);
                }
                at += 64;
            }
            if at < len {
                let mask: __mmask64 = (1u64 << (len - at)) - 1;
                let x = _mm512_maskz_loadu_epi8(mask, a.as_ptr().add(at).cast());
                for (s, b_i) in acc.iter_mut().zip(&b) {
                    let y = _mm512_maskz_loadu_epi8(mask, b_i.as_ptr().add(at).cast());
                    *s = mac512::<VNNI>(*s, x, y, ones);
                }
            }
            // no closure holds an AVX-512 intrinsic: a closure has no target features of its
            // own, so the intrinsic would not be inlined into it
            let mut sums = [0u32; N];
            for (sum, &x) in sums.iter_mut().zip(&acc) {
                let v = half(x);
                let v = _mm_add_epi32(_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v));
                let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b01_00_11_10>(v));
                let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b10_11_00_01>(v));
                *sum = _mm_cvtsi128_si32(v) as u32;
            }
            sums
        }
    }

    /// [`Dots::tile4`] of the AVX-512 backends: the four rows of `a` against the four of `b` at
    /// once, sixteen accumulators of 512 bits, 64 bytes at a time and the last 16, 32 or 48 by
    /// masked loads, the sums of a row gathered by `VPHADDD`, folded and reduced in 32-bit lanes,
    /// packed to bytes.
    ///
    /// # Safety
    /// AVX-512 F, BW and VL (and AVX2), VNNI with `VNNI`, and rows valid for `len` bytes, a
    /// multiple of 16.
    #[inline(always)]
    unsafe fn tile4_512<const VNNI: bool>(
        a: [*const u8; 4],
        b: [*const u8; 4],
        len: usize,
        folds: Folds,
    ) -> [[u8; 4]; 4] {
        debug_assert_eq!(len % 16, 0);
        // SAFETY: the caller's features, every load reads 64 bytes below `len`, or by a mask the
        // bytes left below it, of rows valid for `len` bytes (the caller's).
        unsafe {
            let ones = _mm512_set1_epi16(1);
            let mut acc = [[_mm512_setzero_si512(); 4]; 4];
            let mut at = 0;
            while at < len {
                let mask: __mmask64 = if len - at >= 64 {
                    u64::MAX
                } else {
                    (1u64 << (len - at)) - 1
                };
                let mut x = [_mm512_setzero_si512(); 4];
                let mut y = [_mm512_setzero_si512(); 4];
                for k in 0..4 {
                    x[k] = _mm512_maskz_loadu_epi8(mask, a[k].add(at).cast());
                    y[k] = _mm512_maskz_loadu_epi8(mask, b[k].add(at).cast());
                }
                for (acc_i, &xi) in acc.iter_mut().zip(&x) {
                    for (s, &yj) in acc_i.iter_mut().zip(&y) {
                        *s = mac512::<VNNI>(*s, xi, yj, ones);
                    }
                }
                at += 64;
            }
            let q = _mm_set1_epi32(folds.q as i32);
            let shift = _mm_cvtsi32_si128(folds.bits as i32);
            let mut out = [[0u8; 4]; 4];
            for (acc_i, o) in acc.iter().zip(out.iter_mut()) {
                let mut s = sums4([
                    half(acc_i[0]),
                    half(acc_i[1]),
                    half(acc_i[2]),
                    half(acc_i[3]),
                ]);
                for _ in 0..folds.count {
                    s = _mm_add_epi32(_mm_and_si128(s, q), _mm_srl_epi32(s, shift));
                }
                s = _mm_min_epu32(s, _mm_sub_epi32(s, q));
                let s = _mm_packus_epi16(_mm_packus_epi32(s, s), _mm_packus_epi32(s, s));
                *o = (_mm_cvtsi128_si32(s) as u32).to_le_bytes();
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Params;

    /// The tiles of four rows by four of every backend of this processor against the portable
    /// ones, and the portable ones against the definition (dot products reduced modulo q), for each
    /// q, at lengths around the blocks of 16, 32 and 64 bytes, on pseudorandom elements and on
    /// q − 1 everywhere.
    #[test]
    fn tiles_of_every_backend() {
        let mut state = 0x7469_6c65_7334_7834u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for params in [
            Params::QRUOV1_Q127_L3_AES,
            Params::QRUOV1_Q31_L3_AES,
            Params::QRUOV1_Q7_L10_AES,
        ] {
            let field = Field::new(&params);
            let q = u64::from(field.q());
            for (len, extreme) in [16usize, 32, 48, 64, 80, 112, 128, 176, 1040, 1504]
                .into_iter()
                .flat_map(|len| [(len, false), (len, true)])
            {
                // pseudorandom elements, or every one q − 1, the largest sums
                let rows: Vec<Vec<u8>> = (0..8)
                    .map(|_| {
                        (0..len)
                            .map(|_| {
                                if extreme {
                                    (q - 1) as u8
                                } else {
                                    (next() % q) as u8
                                }
                            })
                            .collect()
                    })
                    .collect();
                let a: [*const u8; 4] = core::array::from_fn(|i| rows[i].as_ptr());
                let b: [*const u8; 4] = core::array::from_fn(|j| rows[4 + j].as_ptr());
                let folds = Folds::new(&field, len);
                // SAFETY: every row is valid for reads of `len` bytes.
                let want = unsafe { Portable.tile4(&field, a, b, len, folds) };
                // the portable tile against the definition, on every target
                for (i, out) in want.iter().enumerate() {
                    for (j, &got) in out.iter().enumerate() {
                        let sum: u64 = rows[i]
                            .iter()
                            .zip(&rows[4 + j])
                            .map(|(&x, &y)| u64::from(x) * u64::from(y))
                            .sum();
                        assert_eq!(u64::from(got), sum % q, "portable, len {len}");
                    }
                }
                match Simd::detect() {
                    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                    // SAFETY: as above
                    Simd::NeonDot(t) => unsafe {
                        assert_eq!(NeonDot(t).tile4(&field, a, b, len, folds), want);
                    },
                    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                    // SAFETY: as above
                    Simd::Avx2(t) => unsafe {
                        assert_eq!(Avx2(t).tile4(&field, a, b, len, folds), want, "len {len}");
                        if let Some(t512) = t.avx512() {
                            assert_eq!(
                                Avx512(t512).tile4(&field, a, b, len, folds),
                                want,
                                "AVX-512, len {len}"
                            );
                            #[cfg(not(feature = "constant-time"))]
                            if t512.vnni() {
                                assert_eq!(
                                    Avx512Vnni(t512).tile4(&field, a, b, len, folds),
                                    want,
                                    "AVX-512 VNNI, len {len}"
                                );
                            }
                        }
                    },
                    _ => {}
                }
            }
        }
    }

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
                    if let Some(t512) = t.avx512() {
                        check(Avx512(t512).dot_n::<3>(x, [y, z, x]));
                        assert_eq!(Avx512(t512).dot(z, z), want[2]);
                        #[cfg(not(feature = "constant-time"))]
                        if t512.vnni() {
                            check(Avx512Vnni(t512).dot_n::<3>(x, [y, z, x]));
                            assert_eq!(Avx512Vnni(t512).dot(z, z), want[2]);
                        }
                        if t512.vnni() {
                            // SAFETY: the token proves AVX-512 F, BW and VL, VNNI detected
                            let dot = |p: &[u8], r: &[u8]| unsafe { dot_vnni(t512, p, r) };
                            assert_eq!(
                                [dot(x, y), dot(x, z), dot(x, x), dot(z, z)],
                                [want[0], expected(x, z), want[3], want[2]],
                                "VNNI, length {len}"
                            );
                        }
                    }
                }
                #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
                Simd::Portable => {}
            }
            check(Portable.dot_n::<3>(x, [y, z, x]));
            assert_eq!(Portable.dot(y, z), want[1]);
        }
    }
}
