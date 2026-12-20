//! The GFNI backend of x86-64: the products of m-vectors by scalars with `GF2P8AFFINEQB`, on
//! processors with GFNI and AVX-512 (F, BW and VL), after MAYO-C's `AVX2/gfni_arithmetic.h`, which
//! its GFNI build uses. They are detected at run time ([`detect`]): the kernels take a [`Gfni`]
//! token, which only [`detect`] makes. The linear system of signing is built here too
//! ([`compute_a_in`]: MAYO-C's `compute_A`, its blocks moved by transposes of 64-bit lanes, the
//! rows above `m` folded and `A r` summed with `GF2P8AFFINEQB`), and so are the vectors of a
//! signature ([`signature_vectors_in`]). Its echelon form and back substitution stay on the AVX2
//! backend, which every such processor has.
//!
//! The multiplication by a scalar `a` of GF(16) is linear over GF(2) on the four bits of an
//! element, so a matrix of 8 × 8 bits that applies it to both nibbles of a byte multiplies every
//! element of a packed m-vector by `a` in one `GF2P8AFFINEQB` ([`matrix`]). Two m-vectors `x` and
//! `y` spread into one byte an element pair ([`spread`]: element `i` of `x` in the low nibble, of
//! `y` in the high one), one matrix of 2 × 2 blocks of scalars ([`Table::blocks8`]) gives
//! `a·x + b·y` in the low nibbles and `c·x + d·y` in the high ones: four products and two sums an
//! element and instruction. Each row of a product adds such pairs of entries into pairs of outputs,
//! two pairs a turn with one three-input XOR (`VPTERNLOGQ`), and splits the outputs apart once
//! ([`despread`]). Where the scalar is the same for both halves of a pair, as for the columns of
//! `P1 Vᵀ` or of `P S` kept spread, one block-diagonal [`matrix`] multiplies both at once.
//!
//! The registers follow what an AMD EPYC 9B14 (Zen 4) measured, whose vector units are 256 bits
//! wide: a 512-bit `GF2P8AFFINEQB` takes the time of two of 256 bits, and one of 128 bits the time
//! of one of 256. A pair takes a 512-bit register for each 32 bytes of an m-vector, MAYO_5's first
//! 64 bytes two, and the last limb of MAYO_1 and MAYO_5 a 128-bit one ([`MVec`], [`narrow`]).
//!
//! The matrices of secret scalars (`O`, `V`) come from a table of the 16 matrices in two registers
//! by `VPERMT2Q`, the scalar its index in a register: no load at an address that depends on a
//! secret. No branch and no memory address depends on a secret: every loop and address follows the
//! dimensions of the parameter set. In the release builds that `tools/doit` audits (the x86-64
//! target for six target CPUs, with and without `constant-time`) every vector and mask instruction
//! of the functions that take secrets is on Intel's list of instructions whose time does not depend
//! on their data operands, or one of the audit's exceptions (moves in other encodings, zeroing
//! idioms), two loops of moves and XORs written as assembly for it
//! ([`xor_limbs_asm`]). This backend needs AVX-512 and GFNI, which Intel's processors have from Ice
//! Lake on, where Intel describes that timing with its DOIT mode enabled
//! (`IA32_UARCH_MISC_CTL[DOITM]`, MSR 1B01H, set by privileged software). The list says nothing of
//! AMD's processors. Valgrind cannot run these instructions (its CPUID hides
//! GFNI and AVX-512), so `tests/ctgrind.rs` checks the AVX2 backend there.

use core::arch::x86_64::{
    __m128i, __m256i, __m512i, _mm_cvtsi64_si128, _mm_cvtsi128_si64, _mm_gf2p8affine_epi64_epi8,
    _mm_loadl_epi64, _mm_loadu_si128, _mm_mask_storeu_epi8, _mm_maskz_loadu_epi8, _mm_set1_epi8,
    _mm_setr_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi16, _mm_srli_epi16,
    _mm_srli_si128, _mm_storel_epi64, _mm_storeu_si128, _mm_ternarylogic_epi64, _mm_unpackhi_epi64,
    _mm_unpacklo_epi64, _mm_xor_si128, _mm256_castsi128_si256, _mm256_castsi256_si128,
    _mm256_gf2p8affine_epi64_epi8, _mm256_loadu_si256, _mm256_mask_storeu_epi64,
    _mm256_maskz_loadu_epi64, _mm256_set1_epi8, _mm256_slli_epi16, _mm256_srli_epi16,
    _mm256_storeu_si256, _mm256_ternarylogic_epi64, _mm512_and_si512, _mm512_castsi128_si512,
    _mm512_castsi256_si512, _mm512_castsi512_si128, _mm512_castsi512_si256, _mm512_cvtepu8_epi16,
    _mm512_cvtepu8_epi64, _mm512_extracti32x4_epi32, _mm512_extracti64x4_epi64,
    _mm512_gf2p8affine_epi64_epi8, _mm512_inserti64x4, _mm512_loadu_si512,
    _mm512_mask_storeu_epi64, _mm512_maskz_loadu_epi64, _mm512_or_si512, _mm512_permutex_epi64,
    _mm512_permutex2var_epi64, _mm512_set_epi64, _mm512_set1_epi8, _mm512_set1_epi16,
    _mm512_set1_epi64, _mm512_setzero_si512, _mm512_shuffle_epi32, _mm512_shuffle_i64x2,
    _mm512_sll_epi64, _mm512_slli_epi16, _mm512_slli_epi64, _mm512_srl_epi64, _mm512_srli_epi16,
    _mm512_srli_epi64, _mm512_storeu_si512, _mm512_ternarylogic_epi64, _mm512_unpackhi_epi64,
    _mm512_unpacklo_epi64, _mm512_xor_si512,
};

use alloc::vec::Vec;
use core::mem::MaybeUninit;
use side_channel_toolkit::wipe::SecretVec;
use zeroize::Zeroize;

use crate::avx2::{P1, P12};
use crate::params::{F_TAIL_LEN, Params, TRI_K_MAX, triangle};

/// Proof that the processor has AVX-512 (F, BW and VL), GFNI and AVX2, made only by [`detect`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gfni(());

/// [`Gfni`] if the processor has AVX-512 F, BW and VL, GFNI and AVX2: detected at run time with the
/// feature `std` (cached by the standard library after the first call), and otherwise only if the
/// target enables them at compile time. Never with `--cfg quadric_mayo_backend="avx2"`, which keeps
/// the AVX2 products, or `"portable"`.
pub(crate) fn detect() -> Option<Gfni> {
    #[cfg(feature = "std")]
    let found = std::arch::is_x86_feature_detected!("avx512f")
        && std::arch::is_x86_feature_detected!("avx512bw")
        && std::arch::is_x86_feature_detected!("avx512vl")
        && std::arch::is_x86_feature_detected!("gfni");
    #[cfg(not(feature = "std"))]
    let found = cfg!(all(
        target_feature = "avx512f",
        target_feature = "avx512bw",
        target_feature = "avx512vl",
        target_feature = "gfni"
    ));
    if found && crate::avx2::detect().is_some() && !cfg!(quadric_mayo_backend = "avx2") {
        Some(Gfni(()))
    } else {
        None
    }
}

/// `a·b` in GF(16) = GF(2)\[x\]/(x⁴ + x + 1), as `gf16::mul`, for the constant tables.
const fn mul16(a: u8, b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 4 {
        if (a >> i) & 1 == 1 {
            p ^= b << i;
        }
        i += 1;
    }
    // x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2
    let top = p & 0xf0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f
}

/// The matrix of the multiplication by `a` on both nibbles of a byte, in the encoding of
/// `GF2P8AFFINEQB`: byte `7 − b` of the word is row `b`, the bits of the input whose sum gives bit
/// `b` of the output. Column `i` of the low block is `a·x^i`, and the high block is the same one
/// four bits up.
const fn matrix(a: u8) -> u64 {
    let mut q = 0u64;
    let mut i = 0;
    while i < 4 {
        let column = mul16(a, 1 << i);
        let mut b = 0;
        while b < 4 {
            if (column >> b) & 1 == 1 {
                q |= 1 << (8 * (7 - b) + i);
                q |= 1 << (8 * (3 - b) + i + 4);
            }
            b += 1;
        }
        i += 1;
    }
    q
}

/// [`matrix`] of each element, the table that `VPERMT2Q` reads in registers.
static MATRICES: [u64; 16] = {
    let mut t = [0u64; 16];
    let mut a = 0;
    while a < 16 {
        t[a] = matrix(a as u8);
        a += 1;
    }
    t
};

/// The rows of the low nibble of the output (bytes 4 to 7 of a matrix) on the low nibble of the
/// input.
const LOW_ON_LOW: u64 = 0x0f0f_0f0f_0000_0000;

/// The rows of the high nibble of the output (bytes 0 to 3) on the high nibble of the input.
const HIGH_ON_HIGH: u64 = 0x0000_0000_f0f0_f0f0;

/// The 2 × 2 block of scalars `[[a, b], [c, d]]` from their matrices: on a byte of a pair (`x` in
/// the low nibble, `y` in the high one) it gives `a·x + b·y` in the low nibble and `c·x + d·y` in
/// the high one. The scalar code of the tests of [`blocks_of_rows`] and [`blocks_of_columns`].
#[cfg(test)]
const fn block(ma: u64, mb: u64, mc: u64, md: u64) -> u64 {
    (ma & LOW_ON_LOW) | ((mb & LOW_ON_LOW) << 4) | ((mc & HIGH_ON_HIGH) >> 4) | (md & HIGH_ON_HIGH)
}

/// Even bytes to the first eight, odd ones to the last eight.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn even_odd(v: __m128i) -> __m128i {
    _mm_shuffle_epi8(
        v,
        _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15),
    )
}

/// The table of [`MATRICES`] in two registers.
#[derive(Clone, Copy)]
struct Table {
    lo: __m512i,
    hi: __m512i,
}

impl Table {
    #[inline]
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
    fn load() -> Self {
        // SAFETY: two loads of 64 bytes inside the 128 of the table.
        unsafe {
            Self {
                lo: _mm512_loadu_si512(MATRICES.as_ptr().cast()),
                hi: _mm512_loadu_si512(MATRICES.as_ptr().add(8).cast()),
            }
        }
    }

    /// The matrices of the elements in the first eight bytes of `elements` (each below 16), one a
    /// 64-bit lane: `VPERMT2Q` with the elements as indices in a register.
    #[inline]
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
    fn of8(self, elements: __m128i) -> __m512i {
        _mm512_permutex2var_epi64(self.lo, _mm512_cvtepu8_epi64(elements), self.hi)
    }

    /// The 2 × 2 blocks of eight lanes: `a`, `b`, `c` and `d` in the first eight bytes of each.
    #[inline]
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
    fn blocks8(self, a: __m128i, b: __m128i, c: __m128i, d: __m128i) -> __m512i {
        let low = _mm512_set1_epi64(LOW_ON_LOW as i64);
        let high = _mm512_set1_epi64(HIGH_ON_HIGH as i64);
        let ab = _mm512_or_si512(
            _mm512_and_si512(self.of8(a), low),
            _mm512_slli_epi64::<4>(_mm512_and_si512(self.of8(b), low)),
        );
        let cd = _mm512_or_si512(
            _mm512_srli_epi64::<4>(_mm512_and_si512(self.of8(c), high)),
            _mm512_and_si512(self.of8(d), high),
        );
        _mm512_or_si512(ab, cd)
    }
}

/// The mask of the first `n ≤ 16` bytes.
#[inline(always)]
const fn byte_mask(n: usize) -> u16 {
    if n >= 16 { u16::MAX } else { (1u16 << n) - 1 }
}

/// The blocks of a product whose scalars form the `rows × cols` matrix `t` (`T[c][j]`, row `c` of
/// the entries' index, column `j` of the outputs', one element a byte, `cols ≤ 16`): block `jp` of
/// pair `cp` takes `T[2cp][2jp]`, `T[2cp + 1][2jp]`, `T[2cp][2jp + 1]` and `T[2cp + 1][2jp + 1]`,
/// zero past the matrix. For `O`, whose rows are the entries' and columns the outputs'.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn blocks_of_rows<const NP: usize>(
    t: &[u8],
    rows: usize,
    cols: usize,
    out: &mut SecretVec<[u64; NP]>,
) {
    assert!(
        cols <= 16 && cols.div_ceil(2) == NP && t.len() >= rows * cols,
        "a matrix of at most 16 columns, NP pairs of them"
    );
    let table = Table::load();
    let pairs = rows.div_ceil(2);
    out.clear();
    out.reserve(pairs);
    let spare = &mut out.spare_capacity_mut()[..pairs];
    let keep = byte_mask(cols);
    for (cp, dst) in spare.iter_mut().enumerate() {
        // SAFETY: the masked loads read the `cols` bytes of rows 2cp and 2cp + 1 (where it exists)
        // of `t`, and suppress the rest. The store writes the NP words of `dst`.
        unsafe {
            let a = even_odd(_mm_maskz_loadu_epi8(
                keep,
                t.as_ptr().add(2 * cp * cols).cast(),
            ));
            let b = if 2 * cp + 1 < rows {
                even_odd(_mm_maskz_loadu_epi8(
                    keep,
                    t.as_ptr().add((2 * cp + 1) * cols).cast(),
                ))
            } else {
                _mm_setzero_si128()
            };
            // entry 2cp (x) and 2cp + 1 (y), outputs 2jp (low) and 2jp + 1 (high)
            let blocks = table.blocks8(a, b, _mm_srli_si128::<8>(a), _mm_srli_si128::<8>(b));
            _mm512_mask_storeu_epi64(dst.as_mut_ptr().cast(), limb_mask(NP), blocks);
        }
    }
    // SAFETY: the loop wrote the blocks of every pair.
    unsafe { out.set_len(pairs) };
}

/// The blocks of a product whose scalars are the transpose of the `rows × cols` matrix `x` (rows
/// `stride` bytes apart): `T[c][j] = X[j][c]`, for `V` (`k × v`) and `s` (`k × n`), whose columns
/// are the entries' index and rows the outputs'. Eight pairs of columns at a time.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn blocks_of_columns<const NP: usize>(
    x: &[u8],
    rows: usize,
    cols: usize,
    stride: usize,
    out: &mut SecretVec<[u64; NP]>,
) {
    assert!(
        rows.div_ceil(2) == NP && cols >= 1 && x.len() >= (rows - 1) * stride + cols,
        "NP pairs of rows of x"
    );
    let table = Table::load();
    let pairs = cols.div_ceil(2);
    out.clear();
    out.reserve(pairs);
    let spare = out.spare_capacity_mut()[..pairs]
        .as_mut_ptr()
        .cast::<[u64; NP]>();
    let mut words = [0u64; 8];
    for jp in 0..NP {
        let (j0, j1) = (2 * jp, 2 * jp + 1);
        for cp0 in (0..pairs).step_by(8) {
            let c0 = 2 * cp0;
            let keep = byte_mask(cols - c0);
            // SAFETY: the masked loads read the bytes of columns c0.. of rows j0 and j1 (where it
            // exists) inside `cols`, and suppress the rest.
            let (a, c) = unsafe {
                let a = _mm_maskz_loadu_epi8(keep, x.as_ptr().add(j0 * stride + c0).cast());
                let c = if j1 < rows {
                    _mm_maskz_loadu_epi8(keep, x.as_ptr().add(j1 * stride + c0).cast())
                } else {
                    _mm_setzero_si128()
                };
                (even_odd(a), even_odd(c))
            };
            // entry 2cp (x) and 2cp + 1 (y): T[2cp][2jp] = X[2jp][2cp], T[2cp + 1][2jp] =
            // X[2jp][2cp + 1], T[2cp][2jp + 1] = X[2jp + 1][2cp], T[2cp + 1][2jp + 1]
            let blocks = table.blocks8(a, _mm_srli_si128::<8>(a), c, _mm_srli_si128::<8>(c));
            // SAFETY: eight words.
            unsafe { _mm512_storeu_si512(words.as_mut_ptr().cast(), blocks) };
            for (i, &w) in words.iter().enumerate().take(pairs - cp0) {
                // SAFETY: pair cp0 + i < pairs of the spare capacity, word jp < NP of its block.
                unsafe { (*spare.add(cp0 + i))[jp] = w };
            }
        }
    }
    words.zeroize();
    // SAFETY: the loops wrote word jp of every pair for every jp < NP.
    unsafe { out.set_len(pairs) };
}

/// The [`matrix`] of each element of `x`, in its order.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn matrices_of(x: &[u8], out: &mut SecretVec<u64>) {
    out.clear();
    out.reserve(x.len());
    matrices_into(x, &mut out.spare_capacity_mut()[..x.len()]);
    // SAFETY: `matrices_into` wrote a word for each element.
    unsafe { out.set_len(x.len()) };
}

/// [`matrices_of`] into `out`, a word for each element of `x`, which it initializes.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn matrices_into(x: &[u8], out: &mut [MaybeUninit<u64>]) {
    assert!(out.len() >= x.len(), "a word for each element");
    let table = Table::load();
    let spare = out.as_mut_ptr().cast::<u64>();
    for i in (0..x.len()).step_by(8) {
        let n = (x.len() - i).min(8);
        // SAFETY: the masked load reads the `n` elements from `i`, the masked store writes `n`
        // words of `out` from `i`.
        unsafe {
            let e = _mm_maskz_loadu_epi8(byte_mask(n), x.as_ptr().add(i).cast());
            _mm512_mask_storeu_epi64(spare.add(i).cast(), byte_mask(n) as u8, table.of8(e));
        }
    }
}

/// The matrices of the elements of `O` (`v × o`, one element a byte) that an expanded secret key
/// keeps, so that signing with it reads them ([`SignState::with_matrices`]) rather than making
/// them for each signature. The caller wipes them.
pub(crate) fn o_matrices(_: Gfni, p: &Params, o: &[u8]) -> Vec<u64> {
    let x = &o[..p.v() * p.o()];
    let mut out = Vec::with_capacity(x.len());
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe { matrices_into(x, &mut out.spare_capacity_mut()[..x.len()]) };
    // SAFETY: `matrices_into` wrote a word for each element.
    unsafe { out.set_len(x.len()) };
    out
}

/// An m-vector of `L` limbs in two registers. Up to eight limbs, a chunk of 32 bytes (four limbs,
/// fewer in the last) a register, in its low half. Past eight (MAYO_5), the first 64 bytes in the
/// first register and the rest in the second, which spread at less cost so (an AMD EPYC 9B14 took
/// 2 to 6 % more time with 32-byte chunks there, and MAYO_1 21 to 24 % less with them for key
/// generation, the expansion of a secret key and verification, 7 % less for signing).
type MVec = [__m512i; 2];

/// The limbs of the second register of an m-vector of `l` limbs, 0 for one register.
#[inline(always)]
const fn tail_limbs(l: usize) -> usize {
    if l > 8 { l - 8 } else { l.saturating_sub(4) }
}

/// Whether register `q` of the pair of two m-vectors of `l` limbs is one limb of each (MAYO_1's and
/// MAYO_5's last): 16 bytes, whose products run on 128-bit registers, on Zen 4 half the time of
/// 512 bits.
#[inline(always)]
const fn narrow(l: usize, q: usize) -> bool {
    tail_limbs(l) == 1 && q + 1 == l.div_ceil(4)
}

/// The mask of the first `n ≤ 8` limbs of a register.
#[inline(always)]
const fn limb_mask(n: usize) -> u8 {
    if n >= 8 { u8::MAX } else { (1u8 << n) - 1 }
}

/// The `n ≤ 4` limbs at `at` in the low half of a register.
///
/// # Safety
/// The `8·n` bytes from `at` are readable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn load_chunk(at: *const u8, n: usize) -> __m512i {
    // SAFETY: the loads read the n limbs (the mask suppresses the rest).
    unsafe {
        _mm512_castsi256_si512(match n {
            4 => _mm256_loadu_si256(at.cast()),
            1 => _mm256_castsi128_si256(_mm_loadl_epi64(at.cast())),
            _ => _mm256_maskz_loadu_epi64(limb_mask(n), at.cast()),
        })
    }
}

/// Stores the `n ≤ 4` limbs of the low half of `v` at `at`.
///
/// # Safety
/// The `8·n` bytes from `at` are writable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn store_chunk(at: *mut u8, n: usize, v: __m512i) {
    let v = _mm512_castsi512_si256(v);
    // SAFETY: the stores write the n limbs (the mask suppresses the rest).
    unsafe {
        match n {
            4 => _mm256_storeu_si256(at.cast(), v),
            1 => _mm_storel_epi64(at.cast(), _mm256_castsi256_si128(v)),
            _ => _mm256_mask_storeu_epi64(at.cast(), limb_mask(n), v),
        }
    }
}

/// The m-vector whose `8·L` bytes start at `p` ([`MVec`]).
///
/// # Safety
/// The `8·L` bytes from `p` are readable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn load<const L: usize>(p: *const u8) -> MVec {
    // SAFETY: the loads read the 8·L bytes.
    unsafe {
        if L > 8 {
            [_mm512_loadu_si512(p.cast()), load_chunk(p.add(64), L - 8)]
        } else if L > 4 {
            [load_chunk(p, 4), load_chunk(p.add(32), L - 4)]
        } else {
            [load_chunk(p, L), _mm512_setzero_si512()]
        }
    }
}

/// Stores the `L` limbs of `v` at `p`.
///
/// # Safety
/// The `8·L` bytes from `p` are writable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn store<const L: usize>(p: *mut u8, v: MVec) {
    // SAFETY: the stores write the 8·L bytes.
    unsafe {
        if L > 8 {
            _mm512_storeu_si512(p.cast(), v[0]);
            store_chunk(p.add(64), L - 8, v[1]);
        } else if L > 4 {
            store_chunk(p, 4, v[0]);
            store_chunk(p.add(32), L - 4, v[1]);
        } else {
            store_chunk(p, L, v[0]);
        }
    }
}

/// Adds `v` to the m-vector at `p`.
///
/// # Safety
/// The `8·L` bytes from `p` are readable and writable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn add<const L: usize>(p: *mut u8, v: MVec) {
    // SAFETY: the caller's promise.
    unsafe {
        let old = load::<L>(p);
        store::<L>(
            p,
            [
                _mm512_xor_si512(old[0], v[0]),
                _mm512_xor_si512(old[1], v[1]),
            ],
        );
    }
}

/// The chunks of an m-vector of `L` limbs as [`MVec`] holds them: the limbs of each register and
/// their offset in bytes.
#[inline(always)]
const fn chunks<const L: usize>() -> [(usize, usize); 2] {
    if L > 8 {
        [(8, 0), (L - 8, 64)]
    } else if L > 4 {
        [(4, 0), (L - 4, 32)]
    } else {
        [(L, 0), (0, 0)]
    }
}

/// `dst[..n] = a[..n] ^ b[..n]` for `n ≤ 8` limbs, or `dst[..n] = a[..n]` without `b`, with
/// `VMOVDQU64` under a mask and `VPXORQ` written as assembly: LLVM compiled the same loads, XORs
/// and stores written as intrinsics to `VMOVUPS` and `VXORPS`, the floating-point forms, which are
/// not on Intel's list of instructions whose time does not depend on their data.
///
/// # Safety
/// The processor has AVX-512 F, and the `8·n` bytes at `a`, at `b` if not null, and at `dst` are
/// readable (and those at `dst` writable).
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn xor_limbs_asm(dst: *mut u8, a: *const u8, b: *const u8, n: usize) {
    let mask = u32::from(limb_mask(n));
    // SAFETY: the masked loads and the masked store touch the n limbs at each pointer only.
    unsafe {
        if b.is_null() {
            core::arch::asm!(
                "kmovw {k}, {mask:e}",
                "vmovdqu64 {t}{{{k}}}{{z}}, zmmword ptr [{a}]",
                "vmovdqu64 zmmword ptr [{dst}]{{{k}}}, {t}",
                dst = in(reg) dst,
                a = in(reg) a,
                mask = in(reg) mask,
                k = out(kreg) _,
                t = out(zmm_reg) _,
                options(nostack, preserves_flags),
            );
        } else {
            core::arch::asm!(
                "kmovw {k}, {mask:e}",
                "vmovdqu64 {t}{{{k}}}{{z}}, zmmword ptr [{a}]",
                "vmovdqu64 {u}{{{k}}}{{z}}, zmmword ptr [{b}]",
                "vpxorq {t}, {t}, {u}",
                "vmovdqu64 zmmword ptr [{dst}]{{{k}}}, {t}",
                dst = in(reg) dst,
                a = in(reg) a,
                b = in(reg) b,
                mask = in(reg) mask,
                k = out(kreg) _,
                t = out(zmm_reg) _,
                u = out(zmm_reg) _,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// [`xor_limbs_asm`] on whole m-vectors of `L` limbs.
///
/// # Safety
/// As [`xor_limbs_asm`], for `8·L` bytes.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn xor_mvec_asm<const L: usize>(dst: *mut u8, a: *const u8, b: *const u8) {
    for (n, at) in chunks::<L>() {
        if n > 0 {
            let b = if b.is_null() { b } else { b.wrapping_add(at) };
            // SAFETY: the caller's promise, chunk by chunk.
            unsafe { xor_limbs_asm(dst.add(at), a.add(at), b, n) };
        }
    }
}

/// No m-vector: the other half of a pair whose entry is alone.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn none() -> MVec {
    [_mm512_setzero_si512(); 2]
}

/// The pair of the `n ≤ 4` limbs in the low halves of `x` and `y`: element `i` of `x` in the low
/// nibble of a byte and of `y` in the high one, the even elements, then the odd ones (64 bytes, or
/// 16 for one limb).
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn spread_chunk(n: usize, x: __m512i, y: __m512i) -> __m512i {
    // the low nibbles of x below the low nibbles of y, then the high nibbles of both: the shifts
    // of 16-bit lanes move bits across bytes only where the selects drop them
    if n == 1 {
        let lo = _mm_set1_epi8(0x0f);
        let (x, y) = (_mm512_castsi512_si128(x), _mm512_castsi512_si128(y));
        let even = _mm_ternarylogic_epi64::<0xca>(lo, x, _mm_slli_epi16::<4>(y));
        let odd = _mm_ternarylogic_epi64::<0xca>(lo, _mm_srli_epi16::<4>(x), y);
        _mm512_castsi128_si512(_mm_unpacklo_epi64(even, odd))
    } else {
        let lo = _mm256_set1_epi8(0x0f);
        let (x, y) = (_mm512_castsi512_si256(x), _mm512_castsi512_si256(y));
        let even = _mm256_ternarylogic_epi64::<0xca>(lo, x, _mm256_slli_epi16::<4>(y));
        let odd = _mm256_ternarylogic_epi64::<0xca>(lo, _mm256_srli_epi16::<4>(x), y);
        _mm512_inserti64x4::<1>(_mm512_castsi256_si512(even), odd)
    }
}

/// [`spread_chunk`] undone: the two chunks, in the low halves.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn despread_chunk(n: usize, z: __m512i) -> (__m512i, __m512i) {
    if n == 1 {
        let lo = _mm_set1_epi8(0x0f);
        let even = _mm512_castsi512_si128(z);
        let odd = _mm_unpackhi_epi64(even, even);
        (
            _mm512_castsi128_si512(_mm_ternarylogic_epi64::<0xca>(
                lo,
                even,
                _mm_slli_epi16::<4>(odd),
            )),
            _mm512_castsi128_si512(_mm_ternarylogic_epi64::<0xca>(
                lo,
                _mm_srli_epi16::<4>(even),
                odd,
            )),
        )
    } else {
        let lo = _mm256_set1_epi8(0x0f);
        let (even, odd) = (_mm512_castsi512_si256(z), _mm512_extracti64x4_epi64::<1>(z));
        (
            _mm512_castsi256_si512(_mm256_ternarylogic_epi64::<0xca>(
                lo,
                even,
                _mm256_slli_epi16::<4>(odd),
            )),
            _mm512_castsi256_si512(_mm256_ternarylogic_epi64::<0xca>(
                lo,
                _mm256_srli_epi16::<4>(even),
                odd,
            )),
        )
    }
}

/// The pair of two m-vectors, one byte an element (`ZP` registers): a register for each chunk of
/// 32 bytes ([`spread_chunk`]), or past eight limbs the even elements of the first 64 bytes, their
/// odd ones, and the rest.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn spread<const L: usize, const ZP: usize>(x: MVec, y: MVec) -> [__m512i; ZP] {
    debug_assert_eq!(L.div_ceil(4), ZP);
    let mut z = [_mm512_setzero_si512(); ZP];
    if L > 8 {
        let lo = _mm512_set1_epi8(0x0f);
        z[0] = _mm512_ternarylogic_epi64::<0xca>(lo, x[0], _mm512_slli_epi16::<4>(y[0]));
        z[1] = _mm512_ternarylogic_epi64::<0xca>(lo, _mm512_srli_epi16::<4>(x[0]), y[0]);
        z[2] = spread_chunk(L - 8, x[1], y[1]);
    } else if L > 4 {
        z[0] = spread_chunk(4, x[0], y[0]);
        z[1] = spread_chunk(L - 4, x[1], y[1]);
    } else {
        z[0] = spread_chunk(L, x[0], y[0]);
    }
    z
}

/// The two m-vectors of a pair ([`spread`] undone).
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn despread<const L: usize, const ZP: usize>(z: &[__m512i; ZP]) -> (MVec, MVec) {
    let (mut x, mut y) = (none(), none());
    if L > 8 {
        let lo = _mm512_set1_epi8(0x0f);
        x[0] = _mm512_ternarylogic_epi64::<0xca>(lo, z[0], _mm512_slli_epi16::<4>(z[1]));
        y[0] = _mm512_ternarylogic_epi64::<0xca>(lo, _mm512_srli_epi16::<4>(z[0]), z[1]);
        (x[1], y[1]) = despread_chunk(L - 8, z[2]);
    } else if L > 4 {
        (x[0], y[0]) = despread_chunk(4, z[0]);
        (x[1], y[1]) = despread_chunk(L - 4, z[1]);
    } else {
        (x[0], y[0]) = despread_chunk(L, z[0]);
    }
    (x, y)
}

/// The matrix at `p` in each 64-bit lane. Where the pairs end in a [`narrow`] register (MAYO_1 and
/// MAYO_5), by one `VPBROADCASTQ` from memory in inline assembly: written with intrinsics
/// (`_mm512_set1_epi64` of the word, or `_mm512_broadcastq_epi64` of a load), LLVM loaded the word
/// into a general register there and broadcast it from there, a move between the integer and the
/// vector registers at each matrix, which made MAYO_1's verification 1.25 times and MAYO_5's 1.16
/// times as long on an AMD EPYC 9B14. Elsewhere by the intrinsic, which LLVM folds into the
/// broadcast operand of `GF2P8AFFINEQB` (MAYO_2's verification took 1.10 times as long with the
/// inline assembly).
///
/// # Safety
/// The eight bytes at `p` are readable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn broadcast<const L: usize>(p: *const u64) -> __m512i {
    if tail_limbs(L) != 1 {
        // SAFETY: the caller's promise.
        return _mm512_set1_epi64(unsafe { *p } as i64);
    }
    let z: __m512i;
    // SAFETY: the instruction reads the eight bytes at `p` (the caller's promise) and writes `z`.
    unsafe {
        core::arch::asm!(
            "vpbroadcastq {z}, qword ptr [{p}]",
            z = out(zmm_reg) z,
            p = in(reg) p,
            options(pure, readonly, nostack, preserves_flags),
        );
    }
    z
}

/// `GF2P8AFFINEQB` of register `q` of a pair by the matrix in each 64-bit lane of `m`: 128 bits
/// where the register is [`narrow`].
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn affine<const L: usize>(q: usize, z: __m512i, m: __m512i) -> __m512i {
    if narrow(L, q) {
        _mm512_castsi128_si512(_mm_gf2p8affine_epi64_epi8::<0>(
            _mm512_castsi512_si128(z),
            _mm512_castsi512_si128(m),
        ))
    } else {
        _mm512_gf2p8affine_epi64_epi8::<0>(z, m)
    }
}

/// `a + b` in register `q` of a pair.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn xor2<const L: usize>(q: usize, a: __m512i, b: __m512i) -> __m512i {
    if narrow(L, q) {
        _mm512_castsi128_si512(_mm_xor_si128(
            _mm512_castsi512_si128(a),
            _mm512_castsi512_si128(b),
        ))
    } else {
        _mm512_xor_si512(a, b)
    }
}

/// `a + b + c` in register `q` of a pair (`VPTERNLOGQ` 0x96).
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn xor3<const L: usize>(q: usize, a: __m512i, b: __m512i, c: __m512i) -> __m512i {
    if narrow(L, q) {
        _mm512_castsi128_si512(_mm_ternarylogic_epi64::<0x96>(
            _mm512_castsi512_si128(a),
            _mm512_castsi512_si128(b),
            _mm512_castsi512_si128(c),
        ))
    } else {
        _mm512_ternarylogic_epi64::<0x96>(a, b, c)
    }
}

/// Register `q` of a pair kept in memory at `p` (16 bytes where [`narrow`], else 64).
///
/// # Safety
/// The bytes are readable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn load_pair_reg<const L: usize>(q: usize, p: *const __m512i) -> __m512i {
    // SAFETY: the caller's promise.
    unsafe {
        if narrow(L, q) {
            _mm512_castsi128_si512(_mm_loadu_si128(p.cast()))
        } else {
            _mm512_loadu_si512(p)
        }
    }
}

/// Keeps register `q` of a pair at `p` ([`load_pair_reg`]).
///
/// # Safety
/// The bytes are writable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn store_pair_reg<const L: usize>(q: usize, p: *mut __m512i, z: __m512i) {
    // SAFETY: the caller's promise.
    unsafe {
        if narrow(L, q) {
            _mm_storeu_si128(p.cast(), _mm512_castsi512_si128(z));
        } else {
            _mm512_storeu_si512(p, z);
        }
    }
}

/// The accumulators of a row: `NP` pairs of outputs, `ZP` registers each.
type Acc<const ZP: usize, const NP: usize> = [[__m512i; ZP]; NP];

#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn zeros<const ZP: usize, const NP: usize>() -> Acc<ZP, NP> {
    [[_mm512_setzero_si512(); ZP]; NP]
}

/// `t[p] += blocks[p] · z` for the `NP` pairs of outputs.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn madd<const L: usize, const ZP: usize, const NP: usize>(
    t: &mut Acc<ZP, NP>,
    z: &[__m512i; ZP],
    blocks: &[u64; NP],
) {
    for (pair, b) in t.iter_mut().zip(blocks) {
        // SAFETY: a word of `blocks`.
        let m = unsafe { broadcast::<L>(b) };
        for (q, (acc, &zq)) in pair.iter_mut().zip(z).enumerate() {
            *acc = xor2::<L>(q, *acc, affine::<L>(q, zq, m));
        }
    }
}

/// `t[p] += blocks_a[p] · za + blocks_b[p] · zb`: both products added in one three-input XOR
/// (`VPTERNLOGQ`), half the additions of two [`madd`].
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn madd2<const L: usize, const ZP: usize, const NP: usize>(
    t: &mut Acc<ZP, NP>,
    za: &[__m512i; ZP],
    blocks_a: &[u64; NP],
    zb: &[__m512i; ZP],
    blocks_b: &[u64; NP],
) {
    for ((pair, a), b) in t.iter_mut().zip(blocks_a).zip(blocks_b) {
        // SAFETY: words of `blocks_a` and `blocks_b`.
        let (ma, mb) = unsafe { (broadcast::<L>(a), broadcast::<L>(b)) };
        for (q, ((acc, &qa), &qb)) in pair.iter_mut().zip(za).zip(zb).enumerate() {
            *acc = xor3::<L>(q, *acc, affine::<L>(q, qa, ma), affine::<L>(q, qb, mb));
        }
    }
}

/// [`madd2`] of two pairs of entries.
#[allow(clippy::too_many_arguments)]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn madd_pairs2<const L: usize, const ZP: usize, const NP: usize>(
    t: &mut Acc<ZP, NP>,
    (xa, ya): (MVec, MVec),
    blocks_a: &[u64; NP],
    (xb, yb): (MVec, MVec),
    blocks_b: &[u64; NP],
) {
    let (za, zb) = (spread::<L, ZP>(xa, ya), spread::<L, ZP>(xb, yb));
    madd2::<L, ZP, NP>(t, &za, blocks_a, &zb, blocks_b);
}

/// `t[p] += blocks[p] · (spread of x, y)`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn madd_pair<const L: usize, const ZP: usize, const NP: usize>(
    t: &mut Acc<ZP, NP>,
    x: MVec,
    y: MVec,
    blocks: &[u64; NP],
) {
    madd::<L, ZP, NP>(t, &spread::<L, ZP>(x, y), blocks);
}

/// `out[j·stride] (+)= product j` for the `n ≤ 2·NP` products of a row, added where `ADD`, else
/// stored. With `L = 4` and outputs side by side, a pair goes in one access of 64 bytes.
///
/// # Safety
/// The m-vectors at `out + j·stride` for `j < n` are readable and writable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn flush<const L: usize, const ZP: usize, const NP: usize, const ADD: bool>(
    t: &Acc<ZP, NP>,
    out: *mut [u64; L],
    stride: usize,
    n: usize,
) {
    for (pair, sums) in t.iter().enumerate() {
        let (x, y) = despread::<L, ZP>(sums);
        let (j0, j1) = (2 * pair, 2 * pair + 1);
        // SAFETY: products j0 and j1 < n are outputs (the caller's promise).
        unsafe {
            if L == 4 && stride == 1 && j1 < n {
                let both = _mm512_inserti64x4::<1>(x[0], _mm512_castsi512_si256(y[0]));
                let dst = out.add(j0).cast::<__m512i>();
                let sum = if ADD {
                    _mm512_xor_si512(_mm512_loadu_si512(dst), both)
                } else {
                    both
                };
                _mm512_storeu_si512(dst, sum);
                continue;
            }
            if j0 < n {
                if ADD {
                    add::<L>(out.add(j0 * stride).cast(), x);
                } else {
                    store::<L>(out.add(j0 * stride).cast(), x);
                }
            }
            if j1 < n {
                if ADD {
                    add::<L>(out.add(j1 * stride).cast(), y);
                } else {
                    store::<L>(out.add(j1 * stride).cast(), y);
                }
            }
        }
    }
}

/// The m-vectors that a product reads: a first address and the bytes from one to the next, `8·L`
/// in whole limbs and `MB` packed (the products then read `8·L` bytes from each, as MAYO-C's
/// `PINV`, the bytes of the next m-vector landing in the padding of the outputs).
#[derive(Clone, Copy)]
struct Entries {
    base: *const u8,
    stride: usize,
}

impl Entries {
    /// `count` m-vectors in whole limbs, at least.
    fn limbs<const L: usize>(v: &[[u64; L]], count: usize) -> Self {
        assert!(v.len() >= count, "the m-vectors of a product");
        Self {
            base: v.as_ptr().cast(),
            stride: 8 * L,
        }
    }

    /// `count` m-vectors packed `mb` bytes apart, each read `8·L` bytes.
    fn packed<const L: usize>(bytes: &[u8], mb: usize, count: usize) -> Self {
        assert!(
            count == 0 || (count - 1) * mb + 8 * L <= bytes.len(),
            "a packed product reads inside its bytes"
        );
        Self {
            base: bytes.as_ptr(),
            stride: mb,
        }
    }

    /// `P1`, the `triangle(v)` m-vectors of the upper triangle row by row.
    fn p1<const L: usize>(p: &Params, p1: P1<'_, L>) -> Self {
        match p1 {
            P1::Limbs(v) => Self::limbs(v, triangle(p.v())),
            P1::Packed(bytes) => Self::packed::<L>(bytes, p.m_bytes(), triangle(p.v())),
        }
    }

    /// Entry `i`.
    ///
    /// # Safety
    /// The processor has AVX-512 F, BW and VL and GFNI, and `i` is below the count that the
    /// constructor checked.
    #[inline(always)]
    unsafe fn load<const L: usize>(self, i: usize) -> MVec {
        // SAFETY: the 8·L bytes of entry i are inside (the constructor's check).
        unsafe { load::<L>(self.base.add(i * self.stride)) }
    }
}

/// `t` plus row `r` of `P1 T` for the blocks of the scalars `T` (`blocks[cp]`, the pair of rows 2cp
/// and 2cp + 1 of `T`): the entries `P1[r][c]` for `c ≥ r`, from entry `e` of `P1`, the first alone
/// in the second half of its pair where `r` is odd, the last alone in the first half where `v` is.
///
/// `Site`, a type of each caller's own, makes one copy of this function for each, called from one
/// place, which LLVM inlines whatever its size: a copy with three callers (MAYO_5) was not inlined,
/// and its accumulators, returned through memory that the loads of the entries might alias, went
/// to memory after every pair.
///
/// # Safety
/// Entries `e` to `e + v − r` of `p1` are inside it, and `blocks` has `⌈v/2⌉` pairs.
#[allow(clippy::extra_unused_type_parameters)]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn p1_row<const L: usize, const ZP: usize, const NP: usize, Site>(
    mut t: Acc<ZP, NP>,
    p1: Entries,
    mut e: usize,
    r: usize,
    v: usize,
    blocks: &[[u64; NP]],
) -> Acc<ZP, NP> {
    let mut c = r;
    // SAFETY: entries e.. of the row, the caller's promise.
    unsafe {
        if c % 2 == 1 {
            madd_pair::<L, ZP, NP>(&mut t, none(), p1.load::<L>(e), &blocks[c / 2]);
            e += 1;
            c += 1;
        }
        while c + 3 < v {
            let a = (p1.load::<L>(e), p1.load::<L>(e + 1));
            let b = (p1.load::<L>(e + 2), p1.load::<L>(e + 3));
            madd_pairs2::<L, ZP, NP>(&mut t, a, &blocks[c / 2], b, &blocks[c / 2 + 1]);
            e += 4;
            c += 4;
        }
        if c + 1 < v {
            let (x, y) = (p1.load::<L>(e), p1.load::<L>(e + 1));
            madd_pair::<L, ZP, NP>(&mut t, x, y, &blocks[c / 2]);
            e += 2;
            c += 2;
        }
        if c < v {
            madd_pair::<L, ZP, NP>(&mut t, p1.load::<L>(e), none(), &blocks[c / 2]);
        }
    }
    t
}

/// The callers of [`p1_row`], each its `Site`.
enum P1TimesO {}
enum P1TimesVt {}
enum PsP1 {}
enum PsP3 {}

/// `acc[(r − r0)·o + j] += Σ_{c ≥ r} P1[r][c] O[c][j]` (`P1_times_O`) for rows `r0..r1` of `P1`,
/// whose entries `p1` holds. Not inlined into [`p3_upper_in`], as the AVX2 backend's: inlined, its
/// inner loop reloaded its bound and the mask of the last limb from the stack, the registers taken
/// by the loops over the passes and pieces (MAYO_3: 83 instructions an iteration against 0.2.6's
/// 79, under Intel's SDE).
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn p1_times_o<const L: usize, const ZP: usize, const OP: usize>(
    p: &Params,
    p1: Entries,
    r0: usize,
    r1: usize,
    bo: &[[u64; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    assert!(
        acc.len() >= (r1 - r0) * o && bo.len() == v.div_ceil(2),
        "the shapes of P1 O"
    );
    let mut e = 0;
    for r in r0..r1 {
        // SAFETY: row r of P1 is the v − r entries from e of the piece (the rows of the triangle
        // follow one another), and its o outputs from (r − r0)·o are inside `acc` (checked above).
        unsafe {
            let t = p1_row::<L, ZP, OP, P1TimesO>(zeros::<ZP, OP>(), p1, e, r, v, bo);
            flush::<L, ZP, OP, true>(&t, acc.as_mut_ptr().add((r - r0) * o), 1, o);
        }
        e += v - r;
    }
}

/// `acc[j·o + c] (+)= Σ_r T[r][j] W[r][c]` for `W` of `v × o` m-vectors and the blocks of `T`
/// (`v × outs`, the scalars of the outputs): each column of `W` by pairs of rows. `Oᵀ W` of key
/// generation (`Ot_times_P1O_P2`) and `V W` of signing (`Vt_times_L`, `W` the key's `L` or `P2`).
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn t_times_w<const L: usize, const ZP: usize, const NP: usize, const ADD: bool>(
    p: &Params,
    w: &[[u64; L]],
    b0: usize,
    b1: usize,
    blocks: &[[u64; NP]],
    outs: usize,
    acc: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    let w = Entries::limbs(w, (b1 - b0) * o);
    assert!(
        acc.len() >= outs * o
            && blocks.len() == v.div_ceil(2)
            && outs.div_ceil(2) == NP
            && b0.is_multiple_of(2)
            && b0 <= b1
            && b1 <= v,
        "the shapes of Tᵀ W"
    );
    for c in 0..o {
        let mut t = zeros::<ZP, NP>();
        let mut r = b0;
        // SAFETY: the entries (r − b0)·o + c < (b1 − b0)·o of `w`, the blocks r/2 < v/2 of the
        // pairs of rows from the even b0, and the outputs j·o + c < outs·o of `acc`.
        unsafe {
            while r + 3 < b1 {
                let i = (r - b0) * o + c;
                let a = (w.load::<L>(i), w.load::<L>(i + o));
                let b = (w.load::<L>(i + 2 * o), w.load::<L>(i + 3 * o));
                madd_pairs2::<L, ZP, NP>(&mut t, a, &blocks[r / 2], b, &blocks[r / 2 + 1]);
                r += 4;
            }
            if r + 1 < b1 {
                let i = (r - b0) * o + c;
                let (x, y) = (w.load::<L>(i), w.load::<L>(i + o));
                madd_pair::<L, ZP, NP>(&mut t, x, y, &blocks[r / 2]);
                r += 2;
            }
            if r < b1 {
                let i = (r - b0) * o + c;
                madd_pair::<L, ZP, NP>(&mut t, w.load::<L>(i), none(), &blocks[r / 2]);
            }
            flush::<L, ZP, NP, ADD>(&t, acc.as_mut_ptr().add(c), o, outs);
        }
    }
}

/// `acc (+)= Oᵀ W` of key generation (`Ot_times_P1O_P2`, [`t_times_w`]) for rows `b0..b1` of `W`.
/// Not inlined into [`p3_upper_in`], as [`p1_times_o`], where signing keeps [`t_times_w`] inlined.
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn ot_times_w<const L: usize, const ZP: usize, const OP: usize, const ADD: bool>(
    p: &Params,
    w: &[[u64; L]],
    b0: usize,
    b1: usize,
    bo: &[[u64; OP]],
    od: usize,
    acc: &mut [[u64; L]],
) {
    t_times_w::<L, ZP, OP, ADD>(p, w, b0, b1, bo, od, acc);
}

/// `L = (P1 + P1ᵀ) O + P2` in place of `P2` (`P1P1t_times_O`): row `r` takes `P1[c][r]` down
/// column `r` for `c < r` and `P1[r][c]` along row `r` for `c > r`, column `r` dropping out
/// (`P1 + P1ᵀ` has a zero diagonal), so the pair that holds it has one entry or none.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn p1p1t_times_o_rows<const L: usize, const ZP: usize, const OP: usize>(
    p: &Params,
    p1: Entries,
    bo: &[[u64; OP]],
    l: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    assert!(
        l.len() >= v * o && bo.len() == v.div_ceil(2),
        "the shapes of (P1 + P1ᵀ) O"
    );
    // the index of P1[r][r]
    let mut diag = 0;
    for r in 0..v {
        let mut t = zeros::<ZP, OP>();
        let rp = r & !1;
        // the index of P1[c][r], from c = 0: from (c, r) to (c + 1, r) it grows by v − c − 1
        let mut pos = r;
        let mut c = 0;
        // SAFETY: every index below is that of an entry (c, r) with c ≤ r or (r, c) with c ≥ r of
        // the triangle, inside `p1`, and the outputs of row r inside `l` (checked above).
        unsafe {
            while c + 2 < rp {
                let xa = p1.load::<L>(pos);
                pos += v - c - 1;
                let ya = p1.load::<L>(pos);
                pos += v - c - 2;
                let xb = p1.load::<L>(pos);
                pos += v - c - 3;
                let yb = p1.load::<L>(pos);
                pos += v - c - 4;
                madd_pairs2::<L, ZP, OP>(&mut t, (xa, ya), &bo[c / 2], (xb, yb), &bo[c / 2 + 1]);
                c += 4;
            }
            if c < rp {
                let x = p1.load::<L>(pos);
                pos += v - c - 1;
                let y = p1.load::<L>(pos);
                pos += v - c - 2;
                madd_pair::<L, ZP, OP>(&mut t, x, y, &bo[c / 2]);
            }
            if r % 2 == 1 {
                // (r − 1, r): P1[r − 1][r] in the first half
                madd_pair::<L, ZP, OP>(&mut t, p1.load::<L>(pos), none(), &bo[rp / 2]);
            } else if r + 1 < v {
                // (r, r + 1): P1[r][r + 1] in the second half
                madd_pair::<L, ZP, OP>(&mut t, none(), p1.load::<L>(diag + 1), &bo[rp / 2]);
            }
            c = rp + 2;
            while c + 3 < v {
                let a = (p1.load::<L>(diag + c - r), p1.load::<L>(diag + c + 1 - r));
                let b = (
                    p1.load::<L>(diag + c + 2 - r),
                    p1.load::<L>(diag + c + 3 - r),
                );
                madd_pairs2::<L, ZP, OP>(&mut t, a, &bo[c / 2], b, &bo[c / 2 + 1]);
                c += 4;
            }
            if c + 1 < v {
                let (x, y) = (p1.load::<L>(diag + c - r), p1.load::<L>(diag + c + 1 - r));
                madd_pair::<L, ZP, OP>(&mut t, x, y, &bo[c / 2]);
                c += 2;
            }
            if c < v {
                madd_pair::<L, ZP, OP>(&mut t, p1.load::<L>(diag + c - r), none(), &bo[c / 2]);
            }
            flush::<L, ZP, OP, true>(&t, l.as_mut_ptr().add(r * o), 1, o);
        }
        diag += v - r;
    }
}

/// The most accumulators of the products by one matrix a pair ([`s_times_pairs`]): with the pairs
/// of two entries, their matrices and the constants they keep to the 32 registers.
const SINGLE_ACC_MAX: usize = 24;

/// The outputs of a chunk, for `outs` outputs of `regs` accumulators each: as few chunks as keep
/// within [`SINGLE_ACC_MAX`], of equal size. MAYO_5's twelve outputs of three registers go in two
/// chunks of six, where a chunk of eight would take 24 accumulators beside the registers of two
/// pairs and their matrices, all 32.
const fn chunk_size(outs: usize, regs: usize) -> usize {
    let chunks = (outs * regs).div_ceil(SINGLE_ACC_MAX);
    outs.div_ceil(chunks)
}

/// The outputs `j0..j1` of [`s_times_pairs`] for the pair of columns `cp`. `PART`, the chunk, makes
/// one copy for each call, which LLVM then inlines with `j0` and `j1` constants, so that the
/// accumulators stay in registers: one copy for both chunks of MAYO_5 was not inlined, and its
/// accumulators took 2,304 bytes of stack and a load and a store at each product.
///
/// # Safety
/// As [`s_times_pairs`], and `mats` holds `OUTS·rows` matrices.
#[allow(clippy::too_many_arguments)]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn s_times_pairs_chunk<
    const L: usize,
    const ZP: usize,
    const KP: usize,
    const OUTS: usize,
    const ADD: bool,
    const PART: usize,
>(
    pairs: *const __m512i,
    rows: usize,
    mats: *const u64,
    cols: usize,
    out: *mut [u64; L],
    stride: usize,
    cp: usize,
    (j0, j1): (usize, usize),
) {
    let mut t = [[_mm512_setzero_si512(); ZP]; OUTS];
    // SAFETY: pair cp of row r is inside the rows·KP·ZP registers, for r < rows.
    let pair = |r: usize| -> [__m512i; ZP] {
        core::array::from_fn(|q| unsafe {
            load_pair_reg::<L>(q, pairs.add((r * KP + cp) * ZP + q))
        })
    };
    let mut r = 0;
    while r + 1 < rows {
        let (za, zb) = (pair(r), pair(r + 1));
        for (j, acc) in t.iter_mut().enumerate().take(j1).skip(j0) {
            // SAFETY: matrices j·rows + r and j·rows + r + 1 < OUTS·rows.
            let (ma, mb) = unsafe {
                (
                    broadcast::<L>(mats.add(j * rows + r)),
                    broadcast::<L>(mats.add(j * rows + r + 1)),
                )
            };
            for (q, ((a, &qa), &qb)) in acc.iter_mut().zip(&za).zip(&zb).enumerate() {
                *a = xor3::<L>(q, *a, affine::<L>(q, qa, ma), affine::<L>(q, qb, mb));
            }
        }
        r += 2;
    }
    if r < rows {
        let z = pair(r);
        for (j, acc) in t.iter_mut().enumerate().take(j1).skip(j0) {
            // SAFETY: matrix j·rows + r < OUTS·rows.
            let m = unsafe { broadcast::<L>(mats.add(j * rows + r)) };
            for (q, (a, &zq)) in acc.iter_mut().zip(&z).enumerate() {
                *a = xor2::<L>(q, *a, affine::<L>(q, zq, m));
            }
        }
    }
    for (j, acc) in t.iter().enumerate().take(j1).skip(j0) {
        let (x, y) = despread::<L, ZP>(acc);
        // SAFETY: outputs (j, 2cp) and (j, 2cp + 1) where below `cols` (the caller's promise).
        unsafe {
            let dst = out.add(j * stride + 2 * cp).cast::<u8>();
            if ADD {
                add::<L>(dst, x);
            } else {
                store::<L>(dst, x);
            }
            if 2 * cp + 1 < cols {
                let dst = out.add(j * stride + 2 * cp + 1).cast::<u8>();
                if ADD {
                    add::<L>(dst, y);
                } else {
                    store::<L>(dst, y);
                }
            }
        }
    }
}

/// `out[j·stride + 2cp]` and `out[j·stride + 2cp + 1]` `(+)= Σ_r T[j][r] X[r][2cp, 2cp + 1]` for
/// `j < OUTS`: the columns of `X` kept in pairs (`pairs`, `rows × KP` pairs of `ZP` registers),
/// each times the [`matrix`] of one scalar (`mats[j·rows + r]`, of `T[j][r]`), which multiplies
/// both halves. `V (P1 Vᵀ)` of signing (`Vt_times_Pv`) and `S (P S)` of verification. The outputs
/// in at most two chunks whose accumulators fit the registers ([`SINGLE_ACC_MAX`]).
///
/// # Safety
/// `pairs` holds `rows·KP·ZP` registers, and the outputs `out + j·stride + c` for `j < OUTS` and
/// `c < cols` are writable.
#[allow(clippy::too_many_arguments)]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn s_times_pairs<
    const L: usize,
    const ZP: usize,
    const KP: usize,
    const OUTS: usize,
    const ADD: bool,
>(
    pairs: *const __m512i,
    rows: usize,
    mats: &[u64],
    cols: usize,
    out: *mut [u64; L],
    stride: usize,
) {
    let chunk = chunk_size(OUTS, ZP);
    assert!(
        mats.len() >= OUTS * rows && 2 * chunk >= OUTS && KP == cols.div_ceil(2),
        "the matrices of the scalars"
    );
    for cp in 0..KP {
        // SAFETY: the caller's promise, and the matrices checked above.
        unsafe {
            s_times_pairs_chunk::<L, ZP, KP, OUTS, ADD, 0>(
                pairs,
                rows,
                mats.as_ptr(),
                cols,
                out,
                stride,
                cp,
                (0, chunk),
            );
            if chunk < OUTS {
                s_times_pairs_chunk::<L, ZP, KP, OUTS, ADD, 1>(
                    pairs,
                    rows,
                    mats.as_ptr(),
                    cols,
                    out,
                    stride,
                    cp,
                    (chunk, OUTS),
                );
            }
        }
    }
}

/// The outputs `j0..j1` of [`pairs_times_o`] for the pair of columns `cp`, a copy for each chunk
/// (`PART`), inlined with `j0` and `j1` constants as [`s_times_pairs_chunk`].
///
/// # Safety
/// As [`pairs_times_o`], `os` holding the `v·O` matrices.
#[allow(clippy::too_many_arguments)]
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn pairs_times_o_chunk<
    const L: usize,
    const ZP: usize,
    const KP: usize,
    const O: usize,
    const PART: usize,
>(
    pairs: *const __m512i,
    v: usize,
    k: usize,
    os: *const u64,
    m: *mut [u64; L],
    cp: usize,
    (j0, j1): (usize, usize),
) {
    let mut t = [[_mm512_setzero_si512(); ZP]; O];
    // SAFETY: pair cp of row r is inside the v·KP·ZP registers, for r < v.
    let pair = |r: usize| -> [__m512i; ZP] {
        core::array::from_fn(|q| unsafe {
            load_pair_reg::<L>(q, pairs.add((r * KP + cp) * ZP + q))
        })
    };
    let mut r = 0;
    while r + 1 < v {
        let (za, zb) = (pair(r), pair(r + 1));
        for (j, acc) in t.iter_mut().enumerate().take(j1).skip(j0) {
            // SAFETY: matrices r·O + j and (r + 1)·O + j < v·O.
            let (ma, mb) = unsafe {
                (
                    broadcast::<L>(os.add(r * O + j)),
                    broadcast::<L>(os.add((r + 1) * O + j)),
                )
            };
            for (q, ((a, &qa), &qb)) in acc.iter_mut().zip(&za).zip(&zb).enumerate() {
                *a = xor3::<L>(q, *a, affine::<L>(q, qa, ma), affine::<L>(q, qb, mb));
            }
        }
        r += 2;
    }
    if r < v {
        let z = pair(r);
        for (j, acc) in t.iter_mut().enumerate().take(j1).skip(j0) {
            // SAFETY: matrix r·O + j < v·O.
            let mat = unsafe { broadcast::<L>(os.add(r * O + j)) };
            for (q, (a, &zq)) in acc.iter_mut().zip(&z).enumerate() {
                *a = xor2::<L>(q, *a, affine::<L>(q, zq, mat));
            }
        }
    }
    for (j, acc) in t.iter().enumerate().take(j1).skip(j0) {
        let (x, y) = despread::<L, ZP>(acc);
        // SAFETY: rows 2cp and 2cp + 1 (below k) of the k × O outputs (the caller's promise).
        unsafe {
            store::<L>(m.add(2 * cp * O + j).cast(), x);
            if 2 * cp + 1 < k {
                store::<L>(m.add((2 * cp + 1) * O + j).cast(), y);
            }
        }
    }
}

/// `m[2cp·o + j]` and `m[(2cp + 1)·o + j]` `= Σ_r W[r][2cp, 2cp + 1] O[r][j]` from the pairs of
/// columns of `W` (`v × KP` pairs, as in [`s_times_pairs`] with the outputs and scalars of `O`),
/// stored: `Wᵀ O` of signing with a compact key (`Ut_times_O`).
///
/// # Safety
/// `pairs` holds `v·KP·ZP` registers.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn pairs_times_o<const L: usize, const ZP: usize, const KP: usize, const O: usize>(
    p: &Params,
    pairs: *const __m512i,
    os: &[u64],
    m: &mut [[u64; L]],
) {
    let (v, o, k) = (p.v(), p.o(), p.k());
    let chunk = chunk_size(O, ZP);
    assert!(
        o == O && os.len() >= v * o && m.len() >= k * o && 2 * chunk >= O && k.div_ceil(2) == KP,
        "the shapes of Wᵀ O"
    );
    for cp in 0..KP {
        // SAFETY: the caller's promise, and the shapes checked above.
        unsafe {
            pairs_times_o_chunk::<L, ZP, KP, O, 0>(
                pairs,
                v,
                k,
                os.as_ptr(),
                m.as_mut_ptr(),
                cp,
                (0, chunk),
            );
            if chunk < O {
                pairs_times_o_chunk::<L, ZP, KP, O, 1>(
                    pairs,
                    v,
                    k,
                    os.as_ptr(),
                    m.as_mut_ptr(),
                    cp,
                    (chunk, O),
                );
            }
        }
    }
}

/// The outputs `j0..j1` of [`lambda_times_o`], a copy for each chunk (`PART`), inlined with `j0`
/// and `j1` constants as [`s_times_pairs_chunk`].
///
/// # Safety
/// `lambda` holds `v` m-vectors, `os` the `v·O` matrices of `O`, `m` the `O` outputs.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn lambda_times_o_chunk<const L: usize, const O: usize, const PART: usize>(
    v: usize,
    lambda: Entries,
    os: *const u64,
    m: *mut [u64; L],
    (j0, j1): (usize, usize),
) {
    let regs = if L > 4 { 2 } else { 1 };
    let mut t = [none(); O];
    for r in 0..v {
        // SAFETY: entry r < v of Λ.
        let x = unsafe { lambda.load::<L>(r) };
        for (j, acc) in t.iter_mut().enumerate().take(j1).skip(j0) {
            // SAFETY: matrix r·O + j < v·O.
            let mat = unsafe { broadcast::<L>(os.add(r * O + j)) };
            for (e, (a, &xe)) in acc.iter_mut().zip(&x).enumerate().take(regs) {
                // 512 bits for the first 64 bytes past eight limbs, else 256 for a chunk and 128
                // for one limb
                let product = if L > 8 && e == 0 {
                    _mm512_gf2p8affine_epi64_epi8::<0>(xe, mat)
                } else if narrow(L, if e == 0 { 0 } else { L.div_ceil(4) - 1 }) {
                    _mm512_castsi128_si512(_mm_gf2p8affine_epi64_epi8::<0>(
                        _mm512_castsi512_si128(xe),
                        _mm512_castsi512_si128(mat),
                    ))
                } else {
                    _mm512_castsi256_si512(_mm256_gf2p8affine_epi64_epi8::<0>(
                        _mm512_castsi512_si256(xe),
                        _mm512_castsi512_si256(mat),
                    ))
                };
                *a = _mm512_xor_si512(*a, product);
            }
        }
    }
    for (j, acc) in t.iter().enumerate().take(j1).skip(j0) {
        // SAFETY: output j < O of m.
        unsafe { add::<L>(m.add(j).cast(), *acc) };
    }
}

/// `m[j] += Σ_r λ_r O[r][j]` over the vinegar columns of Λ (`m_lambda_times_O`): `λ_r` unspread,
/// a chunk a register, times the [`matrix`] of each `O[r][j]`, the outputs in at most two chunks
/// whose accumulators fit the registers.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn lambda_times_o<const L: usize, const O: usize>(
    p: &Params,
    lambda: &[[u64; L]],
    os: &[u64],
    m: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    let chunk = chunk_size(O, if L > 4 { 2 } else { 1 });
    assert!(
        o == O && lambda.len() >= v && os.len() >= v * o && m.len() >= o && 2 * chunk >= O,
        "the shapes of Λ O"
    );
    let lambda = Entries::limbs(lambda, v);
    // SAFETY: the shapes checked above.
    unsafe {
        lambda_times_o_chunk::<L, O, 0>(v, lambda, os.as_ptr(), m.as_mut_ptr(), (0, chunk));
        if chunk < O {
            lambda_times_o_chunk::<L, O, 1>(v, lambda, os.as_ptr(), m.as_mut_ptr(), (chunk, O));
        }
    }
}

/// The `v × KP` pairs of `P1 Vᵀ` (`P1_times_Vt`), with `λ_r` added to column 0 of row `r`: each
/// row of `P1` by pairs of columns ([`p1_row`]), stored spread into `out`, as MAYO-C keeps them.
///
/// # Safety
/// `out` has room for `v·KP·ZP` registers.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn p1_times_vt<const L: usize, const ZP: usize, const KP: usize>(
    p: &Params,
    p1: Entries,
    bv: &[[u64; KP]],
    lambda: &[[u64; L]],
    out: *mut __m512i,
) {
    let v = p.v();
    assert!(
        bv.len() == v.div_ceil(2) && lambda.len() >= v,
        "the shapes of P1 Vᵀ"
    );
    let lambda = Entries::limbs(lambda, v);
    let mut e = 0;
    for r in 0..v {
        // SAFETY: row r of P1 is the v − r entries from e, Λ has entry r, and the pairs of row r
        // are inside `out` (the caller's promise).
        unsafe {
            let mut t = p1_row::<L, ZP, KP, P1TimesVt>(zeros::<ZP, KP>(), p1, e, r, v, bv);
            let lam = spread::<L, ZP>(lambda.load::<L>(r), none());
            for (q, (a, l)) in t[0].iter_mut().zip(lam).enumerate() {
                *a = xor2::<L>(q, *a, l);
            }
            for (pair, sums) in t.iter().enumerate() {
                for (q, &s) in sums.iter().enumerate() {
                    store_pair_reg::<L>(q, out.add((r * KP + pair) * ZP + q), s);
                }
            }
        }
        e += v - r;
    }
}

/// The pairs of `P1ᵀ Vᵀ` added to those of `out` (`P1t_times_Vt`): row `r` takes `P1[c][r]` down
/// column `r` for `c ≤ r`.
///
/// # Safety
/// `out` holds `v·KP·ZP` registers.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn p1t_times_vt<const L: usize, const ZP: usize, const KP: usize>(
    p: &Params,
    p1: Entries,
    bv: &[[u64; KP]],
    out: *mut __m512i,
) {
    let v = p.v();
    assert!(bv.len() == v.div_ceil(2), "the shapes of P1ᵀ Vᵀ");
    for r in 0..v {
        let mut t = zeros::<ZP, KP>();
        let mut pos = r;
        let mut c = 0;
        // SAFETY: the entries (c, r) with c ≤ r of the triangle, inside `p1`, and the pairs of row
        // r inside `out` (the caller's promise).
        unsafe {
            while c + 2 < r {
                let xa = p1.load::<L>(pos);
                pos += v - c - 1;
                let ya = p1.load::<L>(pos);
                pos += v - c - 2;
                let xb = p1.load::<L>(pos);
                pos += v - c - 3;
                let yb = p1.load::<L>(pos);
                pos += v - c - 4;
                madd_pairs2::<L, ZP, KP>(&mut t, (xa, ya), &bv[c / 2], (xb, yb), &bv[c / 2 + 1]);
                c += 4;
            }
            if c < r {
                let x = p1.load::<L>(pos);
                pos += v - c - 1;
                let y = p1.load::<L>(pos);
                pos += v - c - 2;
                madd_pair::<L, ZP, KP>(&mut t, x, y, &bv[c / 2]);
                c += 2;
            }
            if c == r {
                madd_pair::<L, ZP, KP>(&mut t, p1.load::<L>(pos), none(), &bv[c / 2]);
            }
            for (pair, sums) in t.iter().enumerate() {
                for (q, &s) in sums.iter().enumerate() {
                    let dst = out.add((r * KP + pair) * ZP + q);
                    store_pair_reg::<L>(q, dst, xor2::<L>(q, load_pair_reg::<L>(q, dst), s));
                }
            }
        }
    }
}

/// The words of a row of `SignState::mt`: the columns of a block of `M`, at most sixteen.
const MT_ROW: usize = 16;

/// The most words of 16 rows above `m` that hold rows of `A` to fold ([`compute_a_in`]).
const HIGH_MAX: usize = (TRI_K_MAX - 2) / 16 + 1;

/// The largest `k`.
const K_MAX: usize = 12;

/// Room for the words of 16 rows that the terms of a block of `A` reach:
/// `(k(k+1)/2 − 1)/16 + L + 1`, at most 14 (MAYO_5).
const SPAN_MAX: usize = 16;

/// Adds the term `z^l M_c` of a block of `A` to `sums`, eight of its columns: the words of the
/// transposed `M_c` at `from` (limb `d` at `from + d·MT_ROW`) shifted down by `16·W` rows in whole
/// words and by `l mod 16` rows across two words (`shifts`: left by `4(l mod 16)` bits and right by
/// the rest).
///
/// # Safety
/// The processor has AVX-512 F, BW and VL and GFNI, and the `L` rows of eight words at `from` are
/// readable.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn add_term<const L: usize, const W: usize>(
    sums: &mut [__m512i; SPAN_MAX],
    from: *const u64,
    shifts: (__m128i, __m128i),
) {
    let mut below = _mm512_setzero_si512();
    for d in 0..L {
        // SAFETY: the caller's promise.
        let cur = unsafe { _mm512_loadu_si512(from.add(d * MT_ROW).cast()) };
        sums[W + d] = _mm512_ternarylogic_epi64::<0x96>(
            sums[W + d],
            _mm512_sll_epi64(cur, shifts.0),
            _mm512_srl_epi64(below, shifts.1),
        );
        below = cur;
    }
    sums[W + L] = _mm512_xor_si512(sums[W + L], _mm512_srl_epi64(below, shifts.1));
}

/// The 8 × 8 transpose of 64-bit lanes (MAYO-C's `gfni_transpose_8x8_epi64`): lane `j` of row `i`
/// becomes lane `i` of row `j`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn transpose8(r: [__m512i; 8]) -> [__m512i; 8] {
    let t = [
        _mm512_unpacklo_epi64(r[0], r[1]),
        _mm512_unpackhi_epi64(r[0], r[1]),
        _mm512_unpacklo_epi64(r[2], r[3]),
        _mm512_unpackhi_epi64(r[2], r[3]),
        _mm512_unpacklo_epi64(r[4], r[5]),
        _mm512_unpackhi_epi64(r[4], r[5]),
        _mm512_unpacklo_epi64(r[6], r[7]),
        _mm512_unpackhi_epi64(r[6], r[7]),
    ];
    let u = [
        _mm512_shuffle_i64x2::<0x88>(t[0], t[2]),
        _mm512_shuffle_i64x2::<0x88>(t[4], t[6]),
        _mm512_shuffle_i64x2::<0x88>(t[1], t[3]),
        _mm512_shuffle_i64x2::<0x88>(t[5], t[7]),
        _mm512_shuffle_i64x2::<0xdd>(t[0], t[2]),
        _mm512_shuffle_i64x2::<0xdd>(t[4], t[6]),
        _mm512_shuffle_i64x2::<0xdd>(t[1], t[3]),
        _mm512_shuffle_i64x2::<0xdd>(t[5], t[7]),
    ];
    [
        _mm512_shuffle_i64x2::<0x88>(u[0], u[1]),
        _mm512_shuffle_i64x2::<0x88>(u[2], u[3]),
        _mm512_shuffle_i64x2::<0x88>(u[4], u[5]),
        _mm512_shuffle_i64x2::<0x88>(u[6], u[7]),
        _mm512_shuffle_i64x2::<0xdd>(u[0], u[1]),
        _mm512_shuffle_i64x2::<0xdd>(u[2], u[3]),
        _mm512_shuffle_i64x2::<0xdd>(u[4], u[5]),
        _mm512_shuffle_i64x2::<0xdd>(u[6], u[7]),
    ]
}

/// Transposes the 16 × 16 matrix of nibbles in the sixteen words of `z`, eight a register, nibble
/// `j` of word `i` being entry `(i, j)`: the four swaps of [`crate::matrix`]'s
/// `transpose_16x16_nibbles`, each word's partner brought into its lane by a shuffle, the masks
/// keeping the lanes of the first word of each pair.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn transpose16_nibbles(z: [__m512i; 2]) -> [__m512i; 2] {
    // (x >> s) ^ partner, masked: VPTERNLOGQ of (a ^ b) & c
    const XOR_AND: i32 = 0x28;
    const XOR3: i32 = 0x96;
    let n = 0x0f0f_0f0f_0f0f_0f0f_u64 as i64;
    let b = 0x00ff_00ff_00ff_00ff_u64 as i64;
    let w = 0x0000_ffff_0000_ffff_u64 as i64;
    let (m1, m2) = (
        _mm512_set_epi64(0, n, 0, n, 0, n, 0, n),
        _mm512_set_epi64(0, 0, b, b, 0, 0, b, b),
    );
    let m4 = _mm512_set_epi64(0, 0, 0, 0, w, w, w, w);
    let z = z.map(|x| {
        // words i and i + 1: the two words of a 128-bit lane swapped
        let t = _mm512_ternarylogic_epi64::<XOR_AND>(
            _mm512_srli_epi64::<4>(x),
            _mm512_shuffle_epi32::<0x4e>(x),
            m1,
        );
        let x = _mm512_ternarylogic_epi64::<XOR3>(
            x,
            _mm512_slli_epi64::<4>(t),
            _mm512_shuffle_epi32::<0x4e>(t),
        );
        // words i and i + 2: the pairs of words of a 256-bit half swapped
        let t = _mm512_ternarylogic_epi64::<XOR_AND>(
            _mm512_srli_epi64::<8>(x),
            _mm512_permutex_epi64::<0x4e>(x),
            m2,
        );
        let x = _mm512_ternarylogic_epi64::<XOR3>(
            x,
            _mm512_slli_epi64::<8>(t),
            _mm512_permutex_epi64::<0x4e>(t),
        );
        // words i and i + 4: the 256-bit halves swapped
        let t = _mm512_ternarylogic_epi64::<XOR_AND>(
            _mm512_srli_epi64::<16>(x),
            _mm512_shuffle_i64x2::<0x4e>(x, x),
            m4,
        );
        _mm512_ternarylogic_epi64::<XOR3>(
            x,
            _mm512_slli_epi64::<16>(t),
            _mm512_shuffle_i64x2::<0x4e>(t, t),
        )
    });
    // words i and i + 8: the two registers
    let t = _mm512_ternarylogic_epi64::<XOR_AND>(
        _mm512_srli_epi64::<32>(z[0]),
        z[1],
        _mm512_set1_epi64(0x0000_0000_ffff_ffff),
    );
    [
        _mm512_xor_si512(z[0], _mm512_slli_epi64::<32>(t)),
        _mm512_xor_si512(z[1], t),
    ]
}

/// The sixteen nibbles of each of the four words of `w` as sixteen bytes, nibble `j` in byte `j`:
/// word `i` in the 128-bit lane `i`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn spread_nibbles4(w: __m256i) -> __m512i {
    let x = _mm512_cvtepu8_epi16(w);
    // (x | x << 4) & 0x0f0f in each 16-bit lane: VPTERNLOGQ of (a | b) & c
    _mm512_ternarylogic_epi64::<0xa8>(x, _mm512_slli_epi16::<4>(x), _mm512_set1_epi16(0x0f0f))
}

/// Stores the first `n ≤ 16` bytes of the 128-bit lanes `0..rows` of `v` at `out + i·stride`.
///
/// # Safety
/// The `n` bytes at `out + i·stride` are writable for `i < rows ≤ 4`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn store_lanes(v: __m512i, rows: usize, out: *mut u8, stride: usize, n: usize) {
    let lanes = [
        _mm512_castsi512_si128(v),
        _mm512_extracti32x4_epi32::<1>(v),
        _mm512_extracti32x4_epi32::<2>(v),
        _mm512_extracti32x4_epi32::<3>(v),
    ];
    for (i, &lane) in lanes.iter().enumerate().take(rows) {
        // SAFETY: the caller's promise.
        unsafe {
            if n == 16 {
                _mm_storeu_si128(out.add(i * stride).cast(), lane);
            } else {
                _mm_mask_storeu_epi8(out.add(i * stride).cast(), byte_mask(n), lane);
            }
        }
    }
}

/// The XOR of the eight 64-bit lanes of `t`.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn xor_lanes(t: __m512i) -> u64 {
    // VPTERNLOGQ with the third input ignored, which LLVM cannot move to the floating-point domain
    const XOR: i32 = 0x3c;
    let t = _mm512_ternarylogic_epi64::<XOR>(t, _mm512_shuffle_i64x2::<0x4e>(t, t), t);
    let t = _mm512_ternarylogic_epi64::<XOR>(t, _mm512_shuffle_i64x2::<0xb1>(t, t), t);
    let t = _mm512_ternarylogic_epi64::<XOR>(t, _mm512_shuffle_epi32::<0x4e>(t), t);
    _mm_cvtsi128_si64(_mm512_castsi512_si128(t)) as u64
}

/// The vectors of a signature, `s_i = (v_i + O x_i) ‖ x_i` for `i < k`, into `s` (`k·n` bytes, one
/// element a byte), from the matrices of `O` that [`SignState::new`] made (`mayo_Ot_rows_times_x`):
/// for each row of `O`, lane `c` of a register multiplies the elements `x_i[c]` of eight vectors,
/// one a byte, by the matrix of `O[row][c]`, and the XOR of the lanes is row `row` of `O x_i` for
/// each of the eight. No branch and no address depends on a secret.
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn signature_vectors_in(p: &Params, os: &[u64], x: &[u8], vdec: &[u8], s: &mut [u8]) {
    let (n, v, o, k) = (p.n(), p.v(), p.o(), p.k());
    assert!(
        o <= 16
            && k <= 16
            && os.len() >= v * o
            && x.len() >= k * o
            && vdec.len() >= k * v
            && s.len() >= k * n,
        "the shapes of the signature"
    );
    // word c of group g: the elements x_i[c] of the vectors i = 8g..8g + 8, one a byte
    let mut xt = [[0u64; 16]; 2];
    for i in 0..k {
        for c in 0..o {
            xt[i / 8][c] |= u64::from(x[i * o + c]) << (8 * (i % 8));
        }
    }
    let (groups, halves) = (k.div_ceil(8), o.div_ceil(8));
    let masks = [limb_mask(o), limb_mask(o.saturating_sub(8))];
    for row in 0..v {
        for (g, xg) in xt.iter().enumerate().take(groups) {
            // SAFETY: the matrices of O[row][c] for c < o, inside the v·o of `os` (the masks stop
            // at o), and the 16 words of group g. The first product starts the sum, so that no
            // register is zeroed for it (LLVM zeroed it with `VXORPS`).
            let t = unsafe {
                let mats = _mm512_maskz_loadu_epi64(masks[0], os.as_ptr().add(row * o).cast());
                let x0 = _mm512_loadu_si512(xg.as_ptr().cast());
                let t = _mm512_gf2p8affine_epi64_epi8::<0>(x0, mats);
                if halves > 1 {
                    let mats =
                        _mm512_maskz_loadu_epi64(masks[1], os.as_ptr().add(row * o + 8).cast());
                    let x1 = _mm512_loadu_si512(xg.as_ptr().add(8).cast());
                    _mm512_xor_si512(t, _mm512_gf2p8affine_epi64_epi8::<0>(x1, mats))
                } else {
                    t
                }
            };
            let w = xor_lanes(t);
            for i in 8 * g..k.min(8 * g + 8) {
                s[i * n + row] = vdec[i * v + row] ^ (w >> (8 * (i - 8 * g))) as u8;
            }
        }
    }
    for i in 0..k {
        s[i * n + v..(i + 1) * n].copy_from_slice(&x[i * o..(i + 1) * o]);
    }
    xt.as_flattened_mut().zeroize();
}

/// The linear system of an attempt into `a` (`compute_A`), with `y − A r` in its last column, which
/// `sample_solution` would compute from `A` otherwise: `m` rows of `k·o + 1` elements, one a byte.
/// As in [`crate::matrix::compute_a`], `A` is built in words that each hold sixteen rows of one
/// column (`acc`), here eight columns a register. The m-vectors of each block of `M` are
/// transposed once into words of their columns (`mt`, [`transpose8`]), and each `z^l` of the
/// whipping schedule adds a block at a shift of `l` rows: whole words, and the bits shifted across
/// two neighbouring words. The rows from `m` on then fold into the rows below with the matrices
/// of `f`'s tail (`z^(m+i) = Σ_t f_t z^(i+t)`), `A r` sums the columns times the matrices of `r`,
/// one a lane ([`matrices_of`]), and each block of 16 × 16 elements is transposed
/// ([`transpose16_nibbles`]) and spread into bytes. No branch and no address depends on a secret:
/// the shifts and the loops follow the whipping schedule and the dimensions.
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn compute_a_in<const L: usize>(
    p: &Params,
    mm: &[[u64; L]],
    y: &[u8],
    r: &[u8],
    space: (
        &mut SecretVec<u64>,
        &mut SecretVec<u64>,
        &mut SecretVec<u64>,
    ),
    a: &mut [u8],
) {
    let (acc_vec, mt_vec, rm_vec) = space;
    let (m, o, k) = (p.m(), p.o(), p.k());
    let ko = k * o;
    let cols = ko + 1;
    let width = ko.div_ceil(16) * 16;
    let tri = triangle(k);
    let rows = (m + tri).div_ceil(16) + 1;
    let (q0, high) = (m / 16, (tri - 2) / 16 + 1);
    assert!(
        o <= MT_ROW
            && mm.len() >= ko
            && y.len() >= m
            && r.len() >= ko
            && a.len() >= m * cols
            && k <= K_MAX
            && tri <= 16 * 5
            && high <= HIGH_MAX
            && q0 + high < rows
            && (tri - 1) / 16 + L < rows
            && (tri - 1) / 16 + L < SPAN_MAX,
        "the shapes of the linear system"
    );

    // the m-vectors of each block of M transposed: row d + 1 of block s holds limb d of its o
    // columns (rows 0 and L + 1, zero, are not read)
    let block_words = (L + 2) * MT_ROW;
    if mt_vec.len() != k * block_words {
        mt_vec.clear();
        mt_vec.resize(k * block_words, 0);
    }
    let mt = mt_vec.as_mut_ptr();
    // the elements past m in the last limb of each m-vector are dropped here
    let tail = _mm512_set1_epi64(if m % 16 == 0 {
        -1
    } else {
        ((1u64 << (4 * (m % 16))) - 1) as i64
    });
    for s in 0..k {
        for c0 in (0..o).step_by(8) {
            for l0 in (0..L).step_by(8) {
                let n = (L - l0).min(8);
                let mut t = [_mm512_setzero_si512(); 8];
                for (j, x) in t.iter_mut().enumerate().take(o - c0) {
                    // SAFETY: limbs l0..l0 + n of m-vector s·o + c0 + j < k·o.
                    *x = unsafe {
                        _mm512_maskz_loadu_epi64(
                            limb_mask(n),
                            mm[s * o + c0 + j][l0..].as_ptr().cast(),
                        )
                    };
                }
                for (d, row) in transpose8(t).into_iter().enumerate().take(n) {
                    let row = if l0 + d + 1 == L {
                        _mm512_and_si512(row, tail)
                    } else {
                        row
                    };
                    // SAFETY: row l0 + d + 1 ≤ L of block s < k, words c0..c0 + 8 ≤ MT_ROW.
                    unsafe {
                        _mm512_storeu_si512(
                            mt.add(s * block_words + (l0 + d + 1) * MT_ROW + c0).cast(),
                            row,
                        );
                    }
                }
            }
        }
    }

    // A, block by block: the block of x_b gains z^l M_c for each z^l = Z[b][c] and z^l M_r for
    // each z^l = Z[r][b] off the diagonal, k terms, summed in registers and stored once (the
    // words of A that no block reaches stay as `resize` zeroed them)
    if acc_vec.len() != rows * width {
        acc_vec.clear();
        acc_vec.resize(rows * width, 0);
    }
    let acc = acc_vec.as_mut_ptr();
    let mut terms = [[(0u8, 0u8); K_MAX]; K_MAX];
    let mut counts = [0usize; K_MAX];
    for (l, (row, col)) in p.whip().enumerate() {
        terms[row][counts[row]] = (col as u8, l as u8);
        counts[row] += 1;
        if row != col {
            terms[col][counts[col]] = (row as u8, l as u8);
            counts[col] += 1;
        }
    }
    let span = (tri - 1) / 16 + L + 1;
    let masks = [limb_mask(o), limb_mask(o.saturating_sub(8))];
    for b in 0..k {
        // h also addresses the words of A: the form that was measured
        #[allow(clippy::needless_range_loop)]
        for h in 0..o.div_ceil(8) {
            let mut sums = [_mm512_setzero_si512(); SPAN_MAX];
            for &(c, l) in &terms[b][..counts[b]] {
                let (c, l) = (usize::from(c), usize::from(l));
                let bits = 4 * (l % 16) as i64;
                let shifts = (_mm_cvtsi64_si128(bits), _mm_cvtsi64_si128(64 - bits));
                // SAFETY: rows 1..=L of block c < k of the transposed M, eight words from 8h.
                unsafe {
                    let from = mt.add(c * block_words + MT_ROW + 8 * h);
                    match l / 16 {
                        0 => add_term::<L, 0>(&mut sums, from, shifts),
                        1 => add_term::<L, 1>(&mut sums, from, shifts),
                        2 => add_term::<L, 2>(&mut sums, from, shifts),
                        3 => add_term::<L, 3>(&mut sums, from, shifts),
                        _ => add_term::<L, 4>(&mut sums, from, shifts),
                    }
                }
            }
            for (d, &sum) in sums.iter().enumerate().take(span) {
                // SAFETY: word d < rows of A, its columns o·b + 8h.. under the mask inside the row.
                unsafe {
                    _mm512_mask_storeu_epi64(
                        acc.add(d * width + o * b + 8 * h).cast(),
                        masks[h],
                        sum,
                    )
                };
            }
        }
    }

    // the rows m + i fold into the rows i + t, which lie below m: z^(m+i) = Σ_t f_t z^(i+t)
    const { assert!(F_TAIL_LEN == 4) };
    let f: [__m512i; F_TAIL_LEN] =
        core::array::from_fn(|t| _mm512_set1_epi64(MATRICES[usize::from(p.f_tail()[t])] as i64));
    let (down, up) = (
        _mm_cvtsi64_si128(4 * (m % 16) as i64),
        _mm_cvtsi64_si128(64 - 4 * (m % 16) as i64),
    );
    for g in 0..width / 8 {
        // SAFETY: columns 8g..8g + 8 of the rows below, all inside A (asserted above).
        unsafe {
            let column = acc.add(8 * g);
            let word = |i: usize| _mm512_loadu_si512(column.add(i * width).cast());
            let mut above = [_mm512_setzero_si512(); HIGH_MAX];
            for (i, x) in above.iter_mut().enumerate().take(high) {
                *x = _mm512_or_si512(
                    _mm512_srl_epi64(word(q0 + i), down),
                    _mm512_sll_epi64(word(q0 + i + 1), up),
                );
            }
            let mut prev = [_mm512_setzero_si512(); F_TAIL_LEN];
            // d also addresses the words of A, and runs one past `above`
            #[allow(clippy::needless_range_loop)]
            for d in 0..=high {
                let cur: [__m512i; F_TAIL_LEN] = if d < high {
                    f.map(|ft| _mm512_gf2p8affine_epi64_epi8::<0>(above[d], ft))
                } else {
                    [_mm512_setzero_si512(); F_TAIL_LEN]
                };
                // the products shifted up by t rows, across two words
                let t1 = _mm512_or_si512(
                    _mm512_slli_epi64::<4>(cur[1]),
                    _mm512_srli_epi64::<60>(prev[1]),
                );
                let t2 = _mm512_or_si512(
                    _mm512_slli_epi64::<8>(cur[2]),
                    _mm512_srli_epi64::<56>(prev[2]),
                );
                let t3 = _mm512_or_si512(
                    _mm512_slli_epi64::<12>(cur[3]),
                    _mm512_srli_epi64::<52>(prev[3]),
                );
                let sum = _mm512_ternarylogic_epi64::<0x96>(word(d), cur[0], t1);
                _mm512_storeu_si512(
                    column.add(d * width).cast(),
                    _mm512_ternarylogic_epi64::<0x96>(sum, t2, t3),
                );
                prev = cur;
            }
        }
    }

    // A r, sixteen rows a word: the columns times the matrices of r, zero past k·o
    matrices_of(&r[..ko], rm_vec);
    rm_vec.resize(width, 0);
    let rm = rm_vec.as_ptr();
    let mut ar = [0u64; 16];
    for (i, w) in ar.iter_mut().enumerate().take(m.div_ceil(16)) {
        let mut t = _mm512_setzero_si512();
        for g in 0..width / 8 {
            // SAFETY: word i < rows of A and the eight columns from 8g < width, and the matrices
            // 8g..8g + 8 of the `width` in `rm`.
            unsafe {
                let x = _mm512_loadu_si512(acc.add(i * width + 8 * g).cast());
                let mat = _mm512_loadu_si512(rm.add(8 * g).cast());
                t = _mm512_xor_si512(t, _mm512_gf2p8affine_epi64_epi8::<0>(x, mat));
            }
        }
        *w = xor_lanes(t);
    }

    // the blocks of 16 × 16 elements transposed into rows, one element a byte, and y − A r
    let out = a.as_mut_ptr();
    for (i, &w) in ar.iter().enumerate().take(m.div_ceil(16)) {
        let nrows = (m - 16 * i).min(16);
        for cb in 0..ko.div_ceil(16) {
            let n = (ko - 16 * cb).min(16);
            // SAFETY: the sixteen columns from 16cb < width of word i < rows.
            let z = unsafe {
                let at = acc.add(i * width + 16 * cb);
                [
                    _mm512_loadu_si512(at.cast()),
                    _mm512_loadu_si512(at.add(8).cast()),
                ]
            };
            let t = transpose16_nibbles(z);
            for q in 0..nrows.div_ceil(4) {
                let w4 = if q % 2 == 0 {
                    _mm512_castsi512_si256(t[q / 2])
                } else {
                    _mm512_extracti64x4_epi64::<1>(t[q / 2])
                };
                // SAFETY: rows 16i + 4q.. < m of `a`, n bytes from column 16cb ≤ k·o.
                unsafe {
                    store_lanes(
                        spread_nibbles4(w4),
                        (nrows - 4 * q).min(4),
                        out.add((16 * i + 4 * q) * cols + 16 * cb),
                        cols,
                        n,
                    );
                }
            }
        }
        for (j, row) in (16 * i..16 * i + nrows).enumerate() {
            a[row * cols + ko] = y[row] ^ ((w >> (4 * j)) & 0xf) as u8;
        }
    }
    ar.zeroize();
}

/// The data of `O` for the attempts of a signature, the [`matrix`] of each element (made here, or
/// kept by an expanded secret key, which wipes them), and the room for the blocks and matrices of
/// `V` and for `P1 Vᵀ` spread, which each attempt fills. What it holds is wiped on drop. `OP` only
/// types the backend's state as the AVX2 one's. `P1 Vᵀ` is kept as
/// `MaybeUninit`: a [`narrow`] register of a pair writes 16 bytes of its 64, and only those are
/// read.
pub(crate) struct SignState<'a, const KP: usize, const OP: usize> {
    os: Os<'a>,
    bv: SecretVec<[u64; KP]>,
    vs: SecretVec<u64>,
    pv: SecretVec<MaybeUninit<__m512i>>,
    /// The columns of `A`, sixteen rows a word ([`compute_a_in`]).
    acc: SecretVec<u64>,
    /// The m-vectors of `M` transposed, block by block.
    mt: SecretVec<u64>,
    /// The [`matrix`] of each element of `r`.
    rm: SecretVec<u64>,
}

/// The matrices of the elements of `O`: made for one signature, or kept by an expanded secret key
/// ([`o_matrices`]).
enum Os<'a> {
    Made(SecretVec<u64>),
    Kept(&'a [u64]),
}

impl<'a, const KP: usize, const OP: usize> SignState<'a, KP, OP> {
    /// The data of `O` (`v × o`, one element a byte).
    pub(crate) fn new(_: Gfni, p: &Params, o: &[u8]) -> Self {
        let mut os = SecretVec::new();
        // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
        unsafe { matrices_of(&o[..p.v() * p.o()], &mut os) };
        Self::with(Os::Made(os))
    }

    /// The matrices of `O` that an expanded secret key keeps ([`o_matrices`]).
    pub(crate) fn with_matrices(_: Gfni, os: &'a [u64]) -> Self {
        Self::with(Os::Kept(os))
    }

    fn with(os: Os<'a>) -> Self {
        Self {
            os,
            bv: SecretVec::new(),
            vs: SecretVec::new(),
            pv: SecretVec::new(),
            acc: SecretVec::new(),
            mt: SecretVec::new(),
            rm: SecretVec::new(),
        }
    }

    /// The matrices of `O`.
    fn os(&self) -> &[u64] {
        match &self.os {
            Os::Made(os) => os,
            Os::Kept(os) => os,
        }
    }
}

/// The bytes of the heap that [`SignState`] takes for a signature with an expanded key, whose
/// matrices of `O` the key keeps: the blocks of `V` (`KP` words a pair of its columns,
/// [`blocks_of_columns`]), the matrix of each of its elements, `P1 Vᵀ` spread (`v·KP·ZP`
/// registers), the columns of `A`, the m-vectors of `M` transposed and the matrices of `r`
/// ([`compute_a_in`], whose `resize` of the last doubles its capacity where `k·o` is not a multiple
/// of 16). For [`crate::sign_heap`]: 75,200 bytes for MAYO_1, as a log of the heap showed.
pub(crate) fn sign_heap(p: &Params) -> usize {
    let (m, v, o, k, l) = (p.m(), p.v(), p.o(), p.k(), p.m_vec_limbs());
    let (kp, zp, ko) = (k.div_ceil(2), l.div_ceil(4), k * o);
    let width = ko.div_ceil(16) * 16;
    let rows = (m + triangle(k)).div_ceil(16) + 1;
    let rm = if width > ko { (2 * ko).max(width) } else { ko };
    8 * kp * v.div_ceil(2)
        + 8 * k * v
        + 64 * v * kp * zp
        + 8 * rows * width
        + 8 * k * (l + 2) * MT_ROW
        + 8 * rm
}

/// The bytes of the heap that the products of verification take here, past `t`, Λ and `S P Sᵀ`:
/// the blocks of the signature's columns of `V` and of `O`, the matrix of each element of `s`, and
/// `P S` spread (`n·KP·ZP` registers). For [`crate::verify_heap`]: 65,120 bytes for MAYO_1, as a
/// log of the heap showed.
pub(crate) fn verify_heap(p: &Params) -> usize {
    let (n, v, o, k, l) = (p.n(), p.v(), p.o(), p.k(), p.m_vec_limbs());
    let (kp, zp) = (k.div_ceil(2), l.div_ceil(4));
    8 * kp * (v.div_ceil(2) + o.div_ceil(2)) + 8 * k * n + 64 * n * kp * zp
}

/// One attempt of signing, as [`crate::avx2`]'s `m_and_vpv_in` (`compute_M_and_VPV`), into `buf`:
/// `P1 Vᵀ` spread, `λ` into its column 0, `V P1 Vᵀ` from it, then `M = V L` and `Λ_v O`, or from a
/// compact key `M = ((P1 + P1ᵀ) Vᵀ)ᵀ O + V P2`. Every m-vector of `M` and `V P1 Vᵀ` is stored
/// before any is added to, so the buffers need no zeroing.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn m_and_vpv_in<
    const L: usize,
    const ZP: usize,
    const K: usize,
    const O: usize,
    const KP: usize,
    const OP: usize,
>(
    p: &Params,
    p1: P1<'_, L>,
    p2_or_l: &[[u64; L]],
    use_l: bool,
    state: &mut SignState<'_, KP, OP>,
    vdec: &[u8],
    lambda: &[[u64; L]],
    m: &mut [[u64; L]],
    vpv: &mut [[u64; L]],
) {
    let (v, o, k) = (p.v(), p.o(), p.k());
    assert!(
        k == K
            && o == O
            && m.len() >= k * o
            && vpv.len() >= k * k
            && vdec.len() >= k * v
            && lambda.len() >= v + o,
        "the shapes of an attempt"
    );
    blocks_of_columns::<KP>(vdec, k, v, v, &mut state.bv);
    matrices_of(&vdec[..k * v], &mut state.vs);
    let p1 = Entries::p1(p, p1);
    let count = v * KP * ZP;
    if state.pv.is_empty() {
        state.pv.reserve(count);
        // SAFETY: room for v·KP·ZP registers, which `p1_times_vt` writes (`MaybeUninit` needs no
        // initialization for the length).
        unsafe {
            p1_times_vt::<L, ZP, KP>(
                p,
                p1,
                &state.bv,
                lambda,
                state.pv.spare_capacity_mut().as_mut_ptr().cast(),
            );
            state.pv.set_len(count);
        }
    } else {
        let out = state.pv.as_mut_ptr().cast();
        // SAFETY: the v·KP·ZP registers of an attempt before.
        unsafe { p1_times_vt::<L, ZP, KP>(p, p1, &state.bv, lambda, out) };
    }
    // SAFETY: the pairs of P1 Vᵀ, the k·v matrices of V, and the k × k outputs of `vpv`.
    unsafe {
        s_times_pairs::<L, ZP, KP, K, false>(
            state.pv.as_ptr().cast(),
            v,
            &state.vs,
            k,
            vpv.as_mut_ptr(),
            k,
        );
    }
    if use_l {
        t_times_w::<L, ZP, KP, false>(p, p2_or_l, 0, p.v(), &state.bv, k, m);
        lambda_times_o::<L, O>(p, lambda, state.os(), m);
    } else {
        // SAFETY: the v·KP·ZP registers of P1 Vᵀ, the matrices of O and the k × o outputs.
        unsafe {
            p1t_times_vt::<L, ZP, KP>(p, p1, &state.bv, state.pv.as_mut_ptr().cast());
            pairs_times_o::<L, ZP, KP, O>(p, state.pv.as_ptr().cast(), state.os(), m);
        }
        t_times_w::<L, ZP, KP, true>(p, p2_or_l, 0, p.v(), &state.bv, k, m);
    }
    // Λ_o into the first row of M, in assembly ([`xor_limbs_asm`]): as intrinsics or as the
    // portable `gf16::add`, these loads, XORs and stores of the secret M compiled to `VMOVUPS` and
    // `VXORPS`
    for col in 0..o {
        // SAFETY: entry col < o of Λ_o and m-vector col < k·o of `m` (checked above).
        unsafe {
            let at = m.as_mut_ptr().add(col).cast::<u8>();
            xor_mvec_asm::<L>(at, at, lambda.as_ptr().add(v + col).cast());
        }
    }
}

/// `P S` of verification spread (`n × KP` pairs), `Λ s` in column 0, then `S (P S)` into `sps`
/// (`m_calculate_PS_SPS`): rows `r < v` from row `r` of `P1` (`c ≥ r`) and of `P2` with the blocks
/// of `s`, rows `v + r` from row `r` of `P3`. The signature is public: nothing here needs to be
/// constant time. From packed `P1` and `P2` the padding of the results holds the products of the
/// bytes past each m-vector, which [`crate::matrix::compute_rhs_public`] clears.
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn sps_in<const L: usize, const ZP: usize, const K: usize, const KP: usize>(
    p: &Params,
    p12: P12<'_, L>,
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
    sps: &mut [[u64; L]],
) {
    let (n, v, o, k) = (p.n(), p.v(), p.o(), p.k());
    assert!(
        k == K && s.len() >= k * n && lambda.len() >= n && sps.len() >= k * k,
        "the shapes of S P Sᵀ"
    );
    let (mut b1, mut b2, mut ms) = (SecretVec::new(), SecretVec::new(), SecretVec::new());
    blocks_of_columns::<KP>(s, k, v, n, &mut b1);
    blocks_of_columns::<KP>(&s[v..], k, o, n, &mut b2);
    matrices_of(&s[..k * n], &mut ms);
    let (p1, p2) = match p12 {
        P12::Limbs(p1, p2) => (Entries::limbs(p1, triangle(v)), Entries::limbs(p2, v * o)),
        P12::Packed(bytes) => {
            let mb = p.m_bytes();
            let p2 = &bytes[triangle(v) * mb..];
            (
                Entries::packed::<L>(bytes, mb, triangle(v)),
                Entries::packed::<L>(p2, mb, v * o),
            )
        }
    };
    let p3 = Entries::limbs(p3, triangle(o));
    let lambda = Entries::limbs(lambda, n);
    let count = n * KP * ZP;
    // `MaybeUninit`: a narrow register of a pair writes 16 bytes of its 64, and only those are read
    let mut ps: Vec<MaybeUninit<__m512i>> = Vec::with_capacity(count);
    let out = ps.spare_capacity_mut().as_mut_ptr().cast::<__m512i>();
    let mut e1 = 0;
    for r in 0..v {
        // SAFETY: row r of P1 is the v − r entries from e1, row r of P2 the o entries from r·o,
        // Λ has entry r, and the pairs of row r are inside the capacity of `ps`.
        unsafe {
            let mut t = p1_row::<L, ZP, KP, PsP1>(zeros::<ZP, KP>(), p1, e1, r, v, &b1);
            let mut c = 0;
            while c + 3 < o {
                let a = (p2.load::<L>(r * o + c), p2.load::<L>(r * o + c + 1));
                let b = (p2.load::<L>(r * o + c + 2), p2.load::<L>(r * o + c + 3));
                madd_pairs2::<L, ZP, KP>(&mut t, a, &b2[c / 2], b, &b2[c / 2 + 1]);
                c += 4;
            }
            if c + 1 < o {
                let (x, y) = (p2.load::<L>(r * o + c), p2.load::<L>(r * o + c + 1));
                madd_pair::<L, ZP, KP>(&mut t, x, y, &b2[c / 2]);
                c += 2;
            }
            if c < o {
                madd_pair::<L, ZP, KP>(&mut t, p2.load::<L>(r * o + c), none(), &b2[c / 2]);
            }
            store_row::<L, ZP, KP>(&mut t, lambda.load::<L>(r), out.add(r * KP * ZP));
        }
        e1 += v - r;
    }
    let mut e3 = 0;
    for r in 0..o {
        // SAFETY: row r of P3 is the o − r entries from e3, Λ has entry v + r, and the pairs of
        // row v + r are inside the capacity of `ps`.
        unsafe {
            let mut t = p1_row::<L, ZP, KP, PsP3>(zeros::<ZP, KP>(), p3, e3, r, o, &b2);
            store_row::<L, ZP, KP>(&mut t, lambda.load::<L>(v + r), out.add((v + r) * KP * ZP));
        }
        e3 += o - r;
    }
    // SAFETY: within the capacity (`MaybeUninit` needs no initialization), and the rows above wrote
    // the KP pairs of each of the n rows.
    unsafe { ps.set_len(count) };
    let ps = ps.as_ptr().cast::<__m512i>();
    // SAFETY: the n·KP·ZP registers of P S, the k·n matrices of s, and the k × k outputs.
    unsafe { s_times_pairs::<L, ZP, KP, K, false>(ps, n, &ms, k, sps.as_mut_ptr(), k) };
}

/// Stores the pairs of a row of `P S` at `out`, with `λ` added to column 0.
///
/// # Safety
/// `out` has room for `KP·ZP` registers.
#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
unsafe fn store_row<const L: usize, const ZP: usize, const KP: usize>(
    t: &mut Acc<ZP, KP>,
    lam: MVec,
    out: *mut __m512i,
) {
    let lam = spread::<L, ZP>(lam, none());
    for (q, (a, l)) in t[0].iter_mut().zip(lam).enumerate() {
        *a = xor2::<L>(q, *a, l);
    }
    for (pair, sums) in t.iter().enumerate() {
        for (q, &sum) in sums.iter().enumerate() {
            // SAFETY: register pair·ZP + q < KP·ZP of the row.
            unsafe { store_pair_reg::<L>(q, out.add(pair * ZP + q), sum) };
        }
    }
}

/// `Upper(Oᵀ P1 O + Oᵀ P2)`, as [`crate::avx2`]'s `p3_upper_in`, from the rows of `P1` and `P2`
/// that `rows` gives, a pass of `W = P1 O + P2` at a time ([`crate::matrix::KeygenRows`]).
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn p3_upper_in<const L: usize, const ZP: usize, const OP: usize>(
    p: &Params,
    rows: &mut dyn crate::matrix::KeygenRows<L>,
    o: &[u8],
) -> Vec<[u64; L]> {
    let (v, od, mb) = (p.v(), p.o(), p.m_bytes());
    let mut bo = SecretVec::new();
    blocks_of_rows::<OP>(o, v, od, &mut bo);
    let pass = crate::matrix::pass_rows(rows, v, od, crate::matrix::W_PASS_VECTOR);
    let mut w = SecretVec::new();
    let mut full = SecretVec::from_vec(crate::matrix::zeroed::<[u64; L]>(od * od));
    let packed = mb < 8 * L;
    let mut b0 = 0;
    while b0 < v {
        let b1 = (b0 + pass).min(v);
        let w = crate::matrix::p2_pass(rows, &mut w, b0, b1, od);
        let mut r0 = b0;
        while r0 < b1 {
            let r1 = crate::matrix::piece_end(rows, v, mb, r0, b1);
            let count = crate::matrix::row_start(v, r1) - crate::matrix::row_start(v, r0);
            // the piece's entries are read before `rows` gives the next piece
            let entries = if packed {
                Entries::packed::<L>(rows.p1_packed(r0, r1), mb, count)
            } else {
                Entries::limbs(rows.p1_limbs(r0, r1), count)
            };
            p1_times_o::<L, ZP, OP>(p, entries, r0, r1, &bo, &mut w[(r0 - b0) * od..]);
            r0 = r1;
        }
        // the first pass stores the sums, the others add to them
        if b0 == 0 {
            ot_times_w::<L, ZP, OP, false>(p, w, b0, b1, &bo, od, &mut full);
        } else {
            ot_times_w::<L, ZP, OP, true>(p, w, b0, b1, &bo, od, &mut full);
        }
        b0 = b1;
    }
    // the upper triangle of full + fullᵀ, in assembly ([`xor_limbs_asm`]): as intrinsics or as
    // the portable copies and `gf16::add`, these moves and XORs compiled to `VMOVUPS` and `VXORPS`
    let mut out: Vec<[u64; L]> = Vec::with_capacity(triangle(od));
    let dst = out.spare_capacity_mut().as_mut_ptr().cast::<[u64; L]>();
    let f = full.as_ptr();
    let mut i = 0;
    for r in 0..od {
        // SAFETY: the entries (r, c) and (c, r) of the o × o matrix `full`, and the triangle(o)
        // m-vectors of the capacity of `out`, of which this writes the i-th.
        unsafe {
            xor_mvec_asm::<L>(
                dst.add(i).cast(),
                f.add(r * od + r).cast(),
                core::ptr::null(),
            );
            i += 1;
            for c in r + 1..od {
                let (a, b) = (f.add(r * od + c).cast(), f.add(c * od + r).cast());
                xor_mvec_asm::<L>(dst.add(i).cast(), a, b);
                i += 1;
            }
        }
    }
    // SAFETY: the loops wrote the triangle(o) m-vectors.
    unsafe { out.set_len(triangle(od)) };
    out
}

/// `L = (P1 + P1ᵀ) O + P2` in place of `P2`.
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
fn p1p1t_times_o_in<const L: usize, const ZP: usize, const OP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    o: &[u8],
    l: &mut [[u64; L]],
) {
    let mut bo = SecretVec::new();
    blocks_of_rows::<OP>(o, p.v(), p.o(), &mut bo);
    p1p1t_times_o_rows::<L, ZP, OP>(p, Entries::p1(p, p1), &bo, l);
}

// The entry points for the rest of the crate. Each takes the token that `detect` made, which is
// the safety argument of its one `unsafe` call.

/// `P3` of key generation, from the rows of `P1` and `P2` that `rows` gives.
pub(crate) fn p3_upper<const L: usize, const ZP: usize, const OP: usize>(
    _: Gfni,
    p: &Params,
    rows: &mut dyn crate::matrix::KeygenRows<L>,
    o: &[u8],
) -> Vec<[u64; L]> {
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe { p3_upper_in::<L, ZP, OP>(p, rows, o) }
}

/// `L = (P1 + P1ᵀ) O + P2` in place of `P2`.
pub(crate) fn p1p1t_times_o<const L: usize, const ZP: usize, const OP: usize>(
    _: Gfni,
    p: &Params,
    p1: P1<'_, L>,
    o: &[u8],
    l: &mut [[u64; L]],
) {
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe { p1p1t_times_o_in::<L, ZP, OP>(p, p1, o, l) }
}

/// One attempt of signing: `M` and `V P Vᵀ` into `m` and `vpv`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn m_and_vpv<
    const L: usize,
    const ZP: usize,
    const K: usize,
    const O: usize,
    const KP: usize,
    const OP: usize,
>(
    _: Gfni,
    p: &Params,
    p1: P1<'_, L>,
    p2_or_l: &[[u64; L]],
    use_l: bool,
    state: &mut SignState<'_, KP, OP>,
    vdec: &[u8],
    lambda: &[[u64; L]],
    m: &mut [[u64; L]],
    vpv: &mut [[u64; L]],
) {
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe {
        m_and_vpv_in::<L, ZP, K, O, KP, OP>(p, p1, p2_or_l, use_l, state, vdec, lambda, m, vpv)
    }
}

/// The linear system of an attempt into `a`, with `y − A r` in its last column ([`compute_a_in`]).
pub(crate) fn compute_a<const L: usize, const KP: usize, const OP: usize>(
    _: Gfni,
    p: &Params,
    mm: &[[u64; L]],
    y: &[u8],
    r: &[u8],
    state: &mut SignState<'_, KP, OP>,
    a: &mut [u8],
) {
    let space = (&mut state.acc, &mut state.mt, &mut state.rm);
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe { compute_a_in::<L>(p, mm, y, r, space, a) }
}

/// The vectors of a signature, `s_i = (v_i + O x_i) ‖ x_i`, into `s` ([`signature_vectors_in`]).
pub(crate) fn signature_vectors<const KP: usize, const OP: usize>(
    _: Gfni,
    p: &Params,
    state: &SignState<'_, KP, OP>,
    x: &[u8],
    vdec: &[u8],
    s: &mut [u8],
) {
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe { signature_vectors_in(p, state.os(), x, vdec, s) }
}

/// `S P Sᵀ` of verification, with `Λ s_i` in entry `(i, 0)`, into `sps` (`k × k` m-vectors).
pub(crate) fn sps<const L: usize, const ZP: usize, const K: usize, const KP: usize>(
    _: Gfni,
    p: &Params,
    p12: P12<'_, L>,
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
    sps: &mut [[u64; L]],
) {
    // SAFETY: a `Gfni` token exists only where the processor has AVX-512 and GFNI.
    unsafe { sps_in::<L, ZP, K, KP>(p, p12, p3, s, lambda, sps) }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::avx2::packed_slack;
    use crate::gf16;
    use crate::matrix::{self, SignBuffers};
    use crate::params::with_shape;

    fn random_mvecs<const L: usize>(rng: &mut StdRng, m: usize, len: usize) -> Vec<[u64; L]> {
        (0..len)
            .map(|_| {
                let mut v: [u64; L] = core::array::from_fn(|_| rng.random());
                if !m.is_multiple_of(16) {
                    v[L - 1] &= (1u64 << (4 * (m % 16))) - 1;
                }
                v
            })
            .collect()
    }

    fn random_elements(rng: &mut StdRng, len: usize) -> Vec<u8> {
        (0..len).map(|_| rng.random_range(0..16)).collect()
    }

    /// Each m-vector with its padding cleared: results from packed inputs agree but there.
    fn tails<const L: usize>(m: usize, vecs: &[[u64; L]]) -> Vec<[u64; L]> {
        vecs.iter()
            .map(|e| {
                let mut e = *e;
                if !m.is_multiple_of(16) {
                    e[L - 1] &= (1u64 << (4 * (m % 16))) - 1;
                }
                e
            })
            .collect()
    }

    fn products_match<
        const L: usize,
        const MB: usize,
        const R: usize,
        const K: usize,
        const KP: usize,
        const O: usize,
        const OP: usize,
    >(
        g: Gfni,
        p: &Params,
    ) {
        let mut rng = StdRng::seed_from_u64(0x6766_6e69);
        let (n, m, v, o, k) = (p.n(), p.m(), p.v(), p.o(), p.k());
        let name = p.name();
        for _ in 0..3 {
            let p1 = random_mvecs::<L>(&mut rng, m, triangle(v));
            let p2 = random_mvecs::<L>(&mut rng, m, v * o);
            let p3 = random_mvecs::<L>(&mut rng, m, triangle(o));
            let lambda = random_mvecs::<L>(&mut rng, m, n);
            let o_el = random_elements(&mut rng, v * o);
            let om = matrix::masks(&o_el);
            // P1 packed, the bytes after it not zero
            let mut packed = vec![0xa5u8; p1.len() * MB + packed_slack::<L>(MB)];
            gf16::pack_m_vecs::<L, MB>(&p1, &mut packed[..p1.len() * MB]);

            // the products read P1 packed where an m-vector has padding (MAYO_3, MAYO_5): P3 then
            // differs at most in its padding
            let rows = |packed, pieces| matrix::rows_for_test(p, &p1, &p2, packed, pieces);
            let a = matrix::p3_upper::<L, O>(p, &mut rows(None, false), &om);
            let c = p3_upper::<L, R, OP>(g, p, &mut rows(Some(&packed), false), &o_el);
            assert_eq!(tails(m, &a), tails(m, &c), "P3, {name}");
            let d = p3_upper::<L, R, OP>(g, p, &mut rows(Some(&packed), true), &o_el);
            assert_eq!(tails(m, &a), tails(m, &d), "P3 in pieces, {name}");

            let (mut la, mut lb, mut lc) = (p2.clone(), p2.clone(), p2.clone());
            matrix::p1p1t_times_o::<L, O>(p, &p1, &om, &mut la);
            p1p1t_times_o::<L, R, OP>(g, p, P1::Limbs(&p1), &o_el, &mut lb);
            assert_eq!(la, lb, "(P1 + P1ᵀ) O + P2, {name}");
            p1p1t_times_o::<L, R, OP>(g, p, P1::Packed(&packed), &o_el, &mut lc);
            assert_eq!(tails(m, &la), tails(m, &lc), "L from packed P1, {name}");

            let mut state = SignState::<KP, OP>::new(g, p, &o_el);
            for (use_l, w) in [(false, &p2), (true, &la), (false, &p2)] {
                // a new V for each attempt, on the same state: the second and third reuse it
                let v_el = random_elements(&mut rng, k * v);
                let mut vm = vec![gf16::Masks::default(); k * v];
                matrix::masks_transposed(&v_el, k, &mut vm);
                let mut ba = SignBuffers::new(p, false, true);
                matrix::m_and_vpv::<L, K, O>(p, &p1, w, use_l, &om, &vm, &lambda, &mut ba);
                for p1v in [P1::Limbs(&p1), P1::Packed(&packed)] {
                    // filled with a pattern first: every output must be stored
                    let mut mm = vec![[0xa5a5_a5a5_a5a5_a5a5u64; L]; k * o];
                    let mut vpv = vec![[0x5a5a_5a5a_5a5a_5a5au64; L]; k * k];
                    m_and_vpv::<L, R, K, O, KP, OP>(
                        g, p, p1v, w, use_l, &mut state, &v_el, &lambda, &mut mm, &mut vpv,
                    );
                    let (ma, va) = (matrix::mvecs::<L>(&ba.m), matrix::mvecs::<L>(&ba.vpv));
                    assert_eq!(tails(m, ma), tails(m, &mm), "M, use_l = {use_l}, {name}");
                    assert_eq!(
                        tails(m, va),
                        tails(m, &vpv),
                        "V P1 Vᵀ, use_l = {use_l}, {name}"
                    );
                    if matches!(p1v, P1::Limbs(_)) {
                        assert_eq!(ma, &mm[..], "M exact, use_l = {use_l}, {name}");
                        assert_eq!(va, &vpv[..], "V P1 Vᵀ exact, use_l = {use_l}, {name}");
                    }
                }
            }

            let s = random_elements(&mut rng, k * n);
            let portable = matrix::sps::<L, K>(p, &p1, &p2, &p3, &s, &lambda);
            let mut out = vec![[0xa5a5_a5a5_a5a5_a5a5u64; L]; k * k];
            sps::<L, R, K, KP>(g, p, P12::Limbs(&p1, &p2), &p3, &s, &lambda, &mut out);
            assert_eq!(portable, out, "S P Sᵀ, {name}");
            let mut packed12 = vec![0xa5u8; (p1.len() + p2.len()) * MB + packed_slack::<L>(MB)];
            let (b1, rest) = packed12.split_at_mut(p1.len() * MB);
            gf16::pack_m_vecs::<L, MB>(&p1, b1);
            gf16::pack_m_vecs::<L, MB>(&p2, &mut rest[..p2.len() * MB]);
            let mut from_packed = vec![[0xa5a5_a5a5_a5a5_a5a5u64; L]; k * k];
            sps::<L, R, K, KP>(
                g,
                p,
                P12::Packed(&packed12),
                &p3,
                &s,
                &lambda,
                &mut from_packed,
            );
            assert_eq!(
                tails(m, &portable),
                tails(m, &from_packed),
                "S P Sᵀ packed, {name}"
            );
        }
    }

    /// Each product of the backend against the portable one, for the four parameter sets, also
    /// from packed `P1` and `P1 ‖ P2` and over attempts that reuse the state of a signature.
    /// Skipped (with a note) where the processor lacks GFNI or AVX-512.
    #[test]
    fn products_agree_with_the_portable_ones() {
        let Some(g) = detect() else {
            eprintln!("no GFNI and AVX-512: the GFNI products were not run");
            return;
        };
        for &p in Params::ALL {
            with_shape!(p, [L = m_vec_limbs, MB = m_bytes, R = m_vec_regs32, K = k, KP = k_pairs, O = o, OP = o_pairs] => {
                products_match::<L, MB, R, K, KP, O, OP>(g, &p)
            });
        }
    }

    #[test]
    fn linear_system_agrees_with_the_portable_one() {
        let Some(g) = detect() else {
            eprintln!("no GFNI and AVX-512: the GFNI linear system was not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(11);
        for &p in Params::ALL {
            with_shape!(p, [L = m_vec_limbs, KP = k_pairs, OP = o_pairs] => {
                let (m, o, k) = (p.m(), p.o(), p.k());
                let (ko, cols) = (k * o, k * o + 1);
                let mut state = SignState::<KP, OP>::new(g, &p, &vec![0u8; p.v() * o]);
                // three attempts on one state, the workspace reused
                for attempt in 0..3 {
                    // whole limbs of noise: the bits past m are cleared by both
                    let mm: Vec<[u64; L]> =
                        (0..ko).map(|_| core::array::from_fn(|_| rng.random())).collect();
                    let y: Vec<u8> = (0..m).map(|_| rng.random_range(0..16)).collect();
                    let r: Vec<u8> = (0..ko).map(|_| rng.random_range(0..16)).collect();
                    let mut expected = vec![0u8; m * cols];
                    matrix::compute_a(&p, &mut mm.clone(), &mut expected);
                    crate::solve::subtract_a_times_r(&mut expected, &y, &r, ko);
                    let mut got = vec![0xa5u8; m * cols];
                    compute_a::<L, KP, OP>(g, &p, &mm, &y, &r, &mut state, &mut got);
                    assert!(got == expected, "{}, attempt {attempt}", p.name());
                }
            });
        }
    }

    #[test]
    fn signature_vectors_agree_with_the_portable_ones() {
        let Some(g) = detect() else {
            eprintln!("no GFNI and AVX-512: the GFNI signature vectors were not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(13);
        for &p in Params::ALL {
            with_shape!(p, [VL = v_limbs, KP = k_pairs, OP = o_pairs] => {
                let (n, v, o, k) = (p.n(), p.v(), p.o(), p.k());
                let od: Vec<u8> = (0..v * o).map(|_| rng.random_range(0..16)).collect();
                let x: Vec<u8> = (0..k * o).map(|_| rng.random_range(0..16)).collect();
                let vdec: Vec<u8> = (0..k * v).map(|_| rng.random_range(0..16)).collect();
                let ocols = matrix::o_columns::<VL>(&p, &od);
                let mut expected = vec![0u8; k * n];
                for i in 0..k {
                    let ox = matrix::o_times_x(&ocols, &x[i * o..(i + 1) * o]);
                    for row in 0..v {
                        expected[i * n + row] = vdec[i * v + row] ^ gf16::element(&ox, row);
                    }
                    expected[i * n + v..(i + 1) * n].copy_from_slice(&x[i * o..(i + 1) * o]);
                }
                let state = SignState::<KP, OP>::new(g, &p, &od);
                let mut got = vec![0xa5u8; k * n];
                signature_vectors::<KP, OP>(g, &p, &state, &x, &vdec, &mut got);
                assert!(got == expected, "{}", p.name());
            });
        }
    }

    #[test]
    fn transposes_transpose() {
        let Some(_) = detect() else {
            eprintln!("no GFNI and AVX-512: this test of the GFNI backend was not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(12);
        let words: [u64; 16] = core::array::from_fn(|_| rng.random());
        // SAFETY: AVX-512 and GFNI, as detected.
        unsafe {
            let z = [
                _mm512_loadu_si512(words.as_ptr().cast()),
                _mm512_loadu_si512(words.as_ptr().add(8).cast()),
            ];
            let t = transpose16_nibbles(z);
            let mut out = [0u64; 16];
            _mm512_storeu_si512(out.as_mut_ptr().cast(), t[0]);
            _mm512_storeu_si512(out.as_mut_ptr().add(8).cast(), t[1]);
            for (i, &row) in out.iter().enumerate() {
                for (j, &col) in words.iter().enumerate() {
                    assert_eq!((row >> (4 * j)) & 0xf, (col >> (4 * i)) & 0xf);
                }
            }
            let rows: [__m512i; 8] =
                core::array::from_fn(|i| _mm512_loadu_si512(words.as_ptr().add(i).cast()));
            let mut cols = [[0u64; 8]; 8];
            for (c, row) in cols.iter_mut().zip(transpose8(rows)) {
                _mm512_storeu_si512(c.as_mut_ptr().cast(), row);
            }
            for i in 0..8 {
                for j in 0..8 {
                    assert_eq!(cols[j][i], words[i + j]);
                }
            }
        }
    }

    /// Applies a matrix to a byte, as `GF2P8AFFINEQB` does.
    fn affine(q: u64, x: u8) -> u8 {
        let mut out = 0u8;
        for b in 0..8 {
            let row = (q >> (8 * (7 - b))) as u8;
            out |= (((row & x).count_ones() & 1) as u8) << b;
        }
        out
    }

    #[test]
    fn matrices_multiply_both_nibbles() {
        for a in 0..16u8 {
            for x in 0..=255u8 {
                let want = gf16::mul(a, x & 0xf) | (gf16::mul(a, x >> 4) << 4);
                assert_eq!(
                    affine(MATRICES[usize::from(a)], x),
                    want,
                    "a = {a}, x = {x}"
                );
            }
        }
    }

    #[test]
    fn blocks_take_two_by_two() {
        for (a, b, c, d) in [(1, 0, 0, 1), (3, 7, 11, 15), (0, 5, 9, 0), (14, 2, 6, 13)] {
            let q = block(matrix(a), matrix(b), matrix(c), matrix(d));
            for x in 0..16u8 {
                for y in 0..16u8 {
                    let lo = gf16::mul(a, x) ^ gf16::mul(b, y);
                    let hi = gf16::mul(c, x) ^ gf16::mul(d, y);
                    assert_eq!(affine(q, x | (y << 4)), lo | (hi << 4));
                }
            }
        }
    }

    #[test]
    fn vector_blocks_match_the_scalar_ones() {
        let Some(_) = detect() else {
            eprintln!("no GFNI and AVX-512: this test of the GFNI backend was not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(7);
        for (rows, cols) in [(80, 8), (73, 13), (108, 10), (142, 12), (5, 1), (6, 16)] {
            let t: Vec<u8> = (0..rows * cols).map(|_| rng.random_range(0..16)).collect();
            let at = |c: usize, j: usize| {
                if c < rows && j < cols {
                    t[c * cols + j]
                } else {
                    0
                }
            };
            macro_rules! check_rows {
                ($np:literal) => {{
                    let mut out = SecretVec::<[u64; $np]>::new();
                    // SAFETY: detected above.
                    unsafe { blocks_of_rows::<$np>(&t, rows, cols, &mut out) };
                    assert_eq!(out.len(), rows.div_ceil(2));
                    for (cp, blocks) in out.iter().enumerate() {
                        for (jp, &q) in blocks.iter().enumerate() {
                            let (c0, j0) = (2 * cp, 2 * jp);
                            let want = block(
                                matrix(at(c0, j0)),
                                matrix(at(c0 + 1, j0)),
                                matrix(at(c0, j0 + 1)),
                                matrix(at(c0 + 1, j0 + 1)),
                            );
                            assert_eq!(q, want, "rows {rows}, cols {cols}, pair {cp}, {jp}");
                        }
                    }
                }};
            }
            match cols.div_ceil(2) {
                1 => check_rows!(1),
                4 => check_rows!(4),
                5 => check_rows!(5),
                6 => check_rows!(6),
                7 => check_rows!(7),
                8 => check_rows!(8),
                _ => unreachable!(),
            }
            // the transpose: X = Tᵀ, cols × rows, stride rows + 3
            let stride = rows + 3;
            let mut x = vec![0u8; cols * stride];
            for c in 0..rows {
                for j in 0..cols {
                    x[j * stride + c] = t[c * cols + j];
                }
            }
            macro_rules! check_columns {
                ($np:literal) => {{
                    let mut out = SecretVec::<[u64; $np]>::new();
                    // SAFETY: detected above.
                    unsafe { blocks_of_columns::<$np>(&x, cols, rows, stride, &mut out) };
                    assert_eq!(out.len(), rows.div_ceil(2));
                    for (cp, blocks) in out.iter().enumerate() {
                        for (jp, &q) in blocks.iter().enumerate() {
                            let (c0, j0) = (2 * cp, 2 * jp);
                            let want = block(
                                matrix(at(c0, j0)),
                                matrix(at(c0 + 1, j0)),
                                matrix(at(c0, j0 + 1)),
                                matrix(at(c0 + 1, j0 + 1)),
                            );
                            assert_eq!(q, want, "transposed {rows} × {cols}, pair {cp}, {jp}");
                        }
                    }
                }};
            }
            match cols.div_ceil(2) {
                1 => check_columns!(1),
                4 => check_columns!(4),
                5 => check_columns!(5),
                6 => check_columns!(6),
                7 => check_columns!(7),
                8 => check_columns!(8),
                _ => unreachable!(),
            }
            let mut mats = SecretVec::new();
            // SAFETY: detected above.
            unsafe { matrices_of(&t, &mut mats) };
            assert!(mats.iter().zip(&t).all(|(&q, &e)| q == matrix(e)));
        }
    }
}
