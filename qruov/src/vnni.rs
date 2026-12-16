//! The linear system of signing on AVX2 ([`sign_system`]), after the package's avx2 code: the
//! products `yᵀ·P_i,1`, `(yᵀ·P_i,1)·S'` and `yᵀ·P_i,2` as products of a row of ring elements,
//! held as its ℓ coefficient planes, by a matrix whose coefficient planes are laid out four rows
//! at a time (the layout of `VPDPBUSD`, here "VNNI"): for each group of four rows, the four bytes
//! of each column one after the other. A product then takes eight columns at a time, one 32-bit
//! lane each, adding the products of four rows per instruction pair, with no horizontal sum.
//!
//! P1 is symmetric and expanded as its upper triangle: its layout comes from blocks of 4 × 4
//! elements of the triangle, each written to its own place (its transpose as bytes, by `PSHUFB`)
//! and to its mirror's below the diagonal (its four rows of four bytes, as they are), the blocks
//! on the diagonal by one shuffle of their ten distinct elements. P2 and S' take the transposes of
//! their blocks.
//!
//! The vinegar variables y and S' are secret, P1 and P2 public: every address and branch here
//! depends on the dimensions only, the products and reductions are vector instructions, and the
//! scalar steps on secrets end in side-channel-toolkit's masks ([`Field::reduce16_opaque`]).

use alloc::vec;
use core::arch::x86_64::{
    __m128i, __m256i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_avg_epu8, _mm_cmpeq_epi8,
    _mm_loadu_si128, _mm_min_epu8, _mm_or_si128, _mm_set1_epi8, _mm_setr_epi32, _mm_shuffle_epi8,
    _mm_storel_epi64, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8, _mm_unpackhi_epi16,
    _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi8, _mm_unpacklo_epi16,
    _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm256_add_epi16, _mm256_add_epi32, _mm256_and_si256,
    _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_maddubs_epi16,
    _mm256_min_epu32, _mm256_mullo_epi32, _mm256_packus_epi16, _mm256_packus_epi32,
    _mm256_permutevar8x32_epi32, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_setr_epi32,
    _mm256_setzero_si256, _mm256_srli_epi32, _mm256_sub_epi32, _mm256_unpackhi_epi8,
    _mm256_unpackhi_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi8,
    _mm256_unpacklo_epi16, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};

use side_channel_toolkit::wipe;

use crate::barrier::madd256;
use crate::field::Field;
use crate::layout;
use crate::params::{Params, SEED_PK_BYTES};
use crate::qr::Expander;
use crate::simd::Avx2Token;

/// The transpose of 16 bytes read as four rows of four, for `PSHUFB`.
const TRANSPOSE4: [u8; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];

/// The symmetric 4 × 4 block on the diagonal of a matrix from the rows of its upper triangle,
/// row r's four bytes from its diagonal at 4r: entry (a, b) is byte `4·min(a, b) + |a − b|`.
const SYMMETRIC4: [u8; 16] = [0, 1, 2, 3, 1, 4, 5, 6, 2, 5, 8, 9, 3, 6, 9, 12];

/// Four rows of four bytes, at `p` plus the four offsets, as one register.
///
/// # Safety
/// SSE4.1, and `p` plus each offset valid for reads of four bytes.
#[inline(always)]
unsafe fn rows4(p: *const u8, at: [usize; 4]) -> __m128i {
    // SAFETY: the caller's.
    unsafe {
        let w = |x: usize| p.add(x).cast::<i32>().read_unaligned();
        _mm_setr_epi32(w(at[0]), w(at[1]), w(at[2]), w(at[3]))
    }
}

/// Four rows of 16 bytes, at `p` plus the four offsets.
///
/// # Safety
/// SSE2, and `p` plus each offset valid for reads of 16 bytes.
#[inline(always)]
unsafe fn rows16(p: *const u8, at: [usize; 4]) -> [__m128i; 4] {
    // SAFETY: the caller's.
    unsafe {
        let r = |x: usize| _mm_loadu_si128(p.add(x).cast());
        [r(at[0]), r(at[1]), r(at[2]), r(at[3])]
    }
}

/// The VNNI blocks of four rows of 16 bytes: four blocks of four columns, each column's four
/// rows together (bytes, then pairs of bytes, interleaved).
///
/// # Safety
/// SSE2.
#[inline(always)]
unsafe fn interleave4x16(r: [__m128i; 4]) -> [__m128i; 4] {
    // SAFETY: the caller's.
    unsafe {
        let a = _mm_unpacklo_epi8(r[0], r[1]);
        let b = _mm_unpackhi_epi8(r[0], r[1]);
        let c = _mm_unpacklo_epi8(r[2], r[3]);
        let d = _mm_unpackhi_epi8(r[2], r[3]);
        [
            _mm_unpacklo_epi16(a, c),
            _mm_unpackhi_epi16(a, c),
            _mm_unpacklo_epi16(b, d),
            _mm_unpackhi_epi16(b, d),
        ]
    }
}

/// [`interleave4x16`] and [`transpose4x4`] of four rows of 32 bytes, on both 128-bit lanes at once.
///
/// # Safety
/// AVX2.
#[inline(always)]
unsafe fn interleave_and_transpose_4x32(r: [__m256i; 4]) -> ([__m256i; 4], [__m256i; 4]) {
    // SAFETY: the caller's.
    unsafe {
        let a = _mm256_unpacklo_epi8(r[0], r[1]);
        let b = _mm256_unpackhi_epi8(r[0], r[1]);
        let c = _mm256_unpacklo_epi8(r[2], r[3]);
        let d = _mm256_unpackhi_epi8(r[2], r[3]);
        let own = [
            _mm256_unpacklo_epi16(a, c),
            _mm256_unpackhi_epi16(a, c),
            _mm256_unpacklo_epi16(b, d),
            _mm256_unpackhi_epi16(b, d),
        ];
        let a = _mm256_unpacklo_epi32(r[0], r[1]);
        let b = _mm256_unpackhi_epi32(r[0], r[1]);
        let c = _mm256_unpacklo_epi32(r[2], r[3]);
        let d = _mm256_unpackhi_epi32(r[2], r[3]);
        let mirrors = [
            _mm256_unpacklo_epi64(a, c),
            _mm256_unpackhi_epi64(a, c),
            _mm256_unpacklo_epi64(b, d),
            _mm256_unpackhi_epi64(b, d),
        ];
        (own, mirrors)
    }
}

/// Four rows of four words of four bytes transposed by words: block w holds word w of each row,
/// in the order of the rows.
///
/// # Safety
/// SSE2.
#[inline(always)]
unsafe fn transpose4x4(r: [__m128i; 4]) -> [__m128i; 4] {
    // SAFETY: the caller's.
    unsafe {
        let a = _mm_unpacklo_epi32(r[0], r[1]);
        let b = _mm_unpackhi_epi32(r[0], r[1]);
        let c = _mm_unpacklo_epi32(r[2], r[3]);
        let d = _mm_unpackhi_epi32(r[2], r[3]);
        [
            _mm_unpacklo_epi64(a, c),
            _mm_unpackhi_epi64(a, c),
            _mm_unpacklo_epi64(b, d),
            _mm_unpackhi_epi64(b, d),
        ]
    }
}

/// The VNNI layout (see the module) of the symmetric V × V matrix whose upper triangle `tri`
/// holds (one coefficient plane, row by row from the diagonal, [`layout::row_start`]), rows and
/// columns up to `k` (V rounded up to 4), into `out`: `k/4` groups of `cols` columns (at least k)
/// of four bytes. Entries in rows or columns from V on are bytes of no meaning (those of `tri`,
/// below 128), and columns from k on are left as they are.
#[target_feature(enable = "avx2")]
pub(crate) fn symmetric_vnni(
    _token: Avx2Token,
    tri: &[u8],
    v: usize,
    k: usize,
    cols: usize,
    out: &mut [u8],
) {
    assert!(k.is_multiple_of(4) && k >= v && k < v + 4 && cols >= k);
    // the furthest read: four bytes from row start of rows up to k − 1, at most the size of the
    // triangle (row_start(v, r) is largest at r = v)
    assert!(tri.len() >= v * (v + 1) / 2 + 4);
    assert!(out.len() >= k * cols);
    let src = tri.as_ptr();
    let o = out.as_mut_ptr();
    // SAFETY: AVX2 (this function's feature, and so SSE4.1). A diagonal block reads four bytes
    // from the start of rows below k < v + 4, at most v(v + 1)/2 + 4 bytes in (asserted). The
    // other blocks exist only for rows below k − 4 < v, whose reads end at a column below k ≤
    // v + 3, so before `row_start(v, r + 1) + 3`, within the triangle. Every store is of 16 bytes
    // at a group below k/4 and a column below k ≤ cols, within `out` (asserted).
    unsafe {
        let t4 = _mm_loadu_si128(TRANSPOSE4.as_ptr().cast());
        let s4 = _mm_loadu_si128(SYMMETRIC4.as_ptr().cast());
        let group = cols * 4;
        for bi in 0..k / 4 {
            let i = 4 * bi;
            let starts = [
                layout::row_start(v, i),
                layout::row_start(v, i + 1),
                layout::row_start(v, i + 2),
                layout::row_start(v, i + 3),
            ];
            let diagonal = rows4(src, starts);
            _mm_storeu_si128(
                o.add(bi * group + i * 4).cast(),
                _mm_shuffle_epi8(diagonal, s4),
            );
            // rows i to i + 3 from column j, as they are: by words the blocks of the rows j to
            // j + 3 (and on) and the columns i to i + 3 (the mirrors), and transposed their own
            let at = |j: usize| {
                [
                    starts[0] + j - i,
                    starts[1] + j - (i + 1),
                    starts[2] + j - (i + 2),
                    starts[3] + j - (i + 3),
                ]
            };
            let mut j = i + 4;
            // 32 columns at a time: the same shuffles on both 128-bit lanes, the second lane the
            // columns j + 16 on
            while j + 32 <= k {
                let p = at(j);
                let r = [
                    _mm256_loadu_si256(src.add(p[0]).cast()),
                    _mm256_loadu_si256(src.add(p[1]).cast()),
                    _mm256_loadu_si256(src.add(p[2]).cast()),
                    _mm256_loadu_si256(src.add(p[3]).cast()),
                ];
                let (own, mirrors) = interleave_and_transpose_4x32(r);
                for w in 0..4 {
                    let lo = _mm256_castsi256_si128(own[w]);
                    let hi = _mm256_extracti128_si256::<1>(own[w]);
                    _mm_storeu_si128(o.add(bi * group + (j + 4 * w) * 4).cast(), lo);
                    _mm_storeu_si128(o.add(bi * group + (j + 16 + 4 * w) * 4).cast(), hi);
                    let lo = _mm256_castsi256_si128(mirrors[w]);
                    let hi = _mm256_extracti128_si256::<1>(mirrors[w]);
                    _mm_storeu_si128(o.add((j / 4 + w) * group + i * 4).cast(), lo);
                    _mm_storeu_si128(o.add((j / 4 + 4 + w) * group + i * 4).cast(), hi);
                }
                j += 32;
            }
            while j + 16 <= k {
                let rows = rows16(src, at(j));
                let own = interleave4x16(rows);
                let mirrors = transpose4x4(rows);
                for w in 0..4 {
                    _mm_storeu_si128(o.add(bi * group + (j + 4 * w) * 4).cast(), own[w]);
                    _mm_storeu_si128(o.add((j / 4 + w) * group + i * 4).cast(), mirrors[w]);
                }
                j += 16;
            }
            while j < k {
                let block = rows4(src, at(j));
                _mm_storeu_si128(o.add((j / 4) * group + i * 4).cast(), block);
                _mm_storeu_si128(
                    o.add(bi * group + j * 4).cast(),
                    _mm_shuffle_epi8(block, t4),
                );
                j += 4;
            }
        }
    }
}

/// The block on the diagonal of a lower triangular matrix from the rows of the upper triangle of
/// the symmetric one, as [`SYMMETRIC4`], with zeros above the diagonal (`0x80`): entry (a, b) at
/// byte 4b + a, kept where a ≥ b.
const LOWER4: [u8; 16] = [
    0, 1, 2, 3, 0x80, 4, 5, 6, 0x80, 0x80, 8, 9, 0x80, 0x80, 0x80, 12,
];

/// The diagonal of a block of [`LOWER4`]: bytes 0, 5, 10 and 15.
const DIAGONAL4: [u8; 16] = [0xff, 0, 0, 0, 0, 0xff, 0, 0, 0, 0, 0xff, 0, 0, 0, 0, 0xff];

/// [`transpose4x4`] of four rows of 32 bytes, on both 128-bit lanes at once: register w holds
/// word w of each row, columns 4w to 4w + 3 in its low lane and 16 + 4w to 16 + 4w + 3 in its
/// high lane (the mirrors of [`interleave_and_transpose_4x32`]).
///
/// # Safety
/// AVX2.
#[inline(always)]
unsafe fn transpose_4x32(r: [__m256i; 4]) -> [__m256i; 4] {
    // SAFETY: the caller's.
    unsafe {
        let a = _mm256_unpacklo_epi32(r[0], r[1]);
        let b = _mm256_unpackhi_epi32(r[0], r[1]);
        let c = _mm256_unpacklo_epi32(r[2], r[3]);
        let d = _mm256_unpackhi_epi32(r[2], r[3]);
        [
            _mm256_unpacklo_epi64(a, c),
            _mm256_unpackhi_epi64(a, c),
            _mm256_unpacklo_epi64(b, d),
            _mm256_unpackhi_epi64(b, d),
        ]
    }
}

/// The VNNI layout (see the module) of L', the lower triangle of the symmetric V × V matrix whose
/// upper triangle `tri` holds ([`symmetric_vnni`]) with its diagonal halved modulo q (`x/2` is
/// `(x + q)/2` for odd x, by `PAVGB`, as [`lower_vnni3`]), for the products by a lower triangular
/// matrix ([`gemm`] with `lower`): each block of 4 × 4 below the diagonal from its mirror above it
/// (its rows as they are, [`transpose4x4`]), the blocks on the diagonal by [`LOWER4`], zero above
/// their diagonal. The blocks above the diagonal are not written: the caller keeps them zero.
/// Entries in rows from V on are bytes of no meaning (those of `tri`), and columns from k on are
/// left as they are.
#[target_feature(enable = "avx2")]
pub(crate) fn lower_vnni(
    _token: Avx2Token,
    tri: &[u8],
    v: usize,
    k: usize,
    cols: usize,
    out: &mut [u8],
    q: u8,
) {
    assert!(k.is_multiple_of(4) && k >= v && k < v + 4 && cols >= k);
    assert!(q < 128 && q % 2 == 1);
    // the furthest read, as in `symmetric_vnni`
    assert!(tri.len() >= v * (v + 1) / 2 + 4);
    assert!(out.len() >= k * cols);
    let src = tri.as_ptr();
    let o = out.as_mut_ptr();
    // SAFETY: AVX2 (this function's feature, and so SSE4.1). The reads are those of
    // `symmetric_vnni` (four bytes from the start of rows below k for the diagonal blocks, the
    // others within the triangle), and every store is of 16 bytes at a group below k/4 and a
    // column below k ≤ cols, within `out` (asserted).
    unsafe {
        let l4 = _mm_loadu_si128(LOWER4.as_ptr().cast());
        let on_diagonal = _mm_loadu_si128(DIAGONAL4.as_ptr().cast());
        let qv = _mm_set1_epi8(q as i8);
        let one = _mm_set1_epi8(1);
        let group = cols * 4;
        for bi in 0..k / 4 {
            let i = 4 * bi;
            let starts = [
                layout::row_start(v, i),
                layout::row_start(v, i + 1),
                layout::row_start(v, i + 2),
                layout::row_start(v, i + 3),
            ];
            // the block on the diagonal, its diagonal halved
            let x = _mm_shuffle_epi8(rows4(src, starts), l4);
            let odd = _mm_cmpeq_epi8(_mm_and_si128(x, one), one);
            let half = _mm_avg_epu8(x, _mm_and_si128(odd, qv));
            let x = _mm_or_si128(
                _mm_and_si128(on_diagonal, half),
                _mm_andnot_si128(on_diagonal, x),
            );
            _mm_storeu_si128(o.add(bi * group + i * 4).cast(), x);
            let at = |j: usize| {
                [
                    starts[0] + j - i,
                    starts[1] + j - (i + 1),
                    starts[2] + j - (i + 2),
                    starts[3] + j - (i + 3),
                ]
            };
            // rows i to i + 3 from column j to the mirror blocks: group j/4 + w, columns i to i + 3
            let mut j = i + 4;
            while j + 32 <= k {
                let p = at(j);
                let mirrors = transpose_4x32([
                    _mm256_loadu_si256(src.add(p[0]).cast()),
                    _mm256_loadu_si256(src.add(p[1]).cast()),
                    _mm256_loadu_si256(src.add(p[2]).cast()),
                    _mm256_loadu_si256(src.add(p[3]).cast()),
                ]);
                for (w, &x) in mirrors.iter().enumerate() {
                    let lo = _mm256_castsi256_si128(x);
                    let hi = _mm256_extracti128_si256::<1>(x);
                    _mm_storeu_si128(o.add((j / 4 + w) * group + i * 4).cast(), lo);
                    _mm_storeu_si128(o.add((j / 4 + 4 + w) * group + i * 4).cast(), hi);
                }
                j += 32;
            }
            while j + 16 <= k {
                let mirrors = transpose4x4(rows16(src, at(j)));
                for (w, &x) in mirrors.iter().enumerate() {
                    _mm_storeu_si128(o.add((j / 4 + w) * group + i * 4).cast(), x);
                }
                j += 16;
            }
            while j < k {
                let block = rows4(src, at(j));
                _mm_storeu_si128(o.add((j / 4) * group + i * 4).cast(), block);
                j += 4;
            }
        }
    }
}

/// [`lower_vnni`] of the three coefficient planes at once (ℓ = 3), straight from the upper
/// triangle as the expansion gives it, as [`symmetric_vnni3`] reads it, each block below the
/// diagonal written to its place only, and the diagonal of each block on it halved modulo q
/// (`x/2` is `(x + q)/2` for odd x, by `PAVGB`): the layout of L', the lower triangle of P1 with
/// its diagonal halved, P1 = L' + L'ᵀ. The blocks above the diagonal are not written: the caller
/// keeps them zero. `aos` holds 16 bytes after the triangle, as there.
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn lower_vnni3(
    _token: Avx2Token,
    aos: &[u8],
    v: usize,
    k: usize,
    cols: usize,
    out: &mut [u8],
    plane: usize,
    q: u8,
) {
    assert!(k.is_multiple_of(4) && k >= v && k < v + 4 && cols >= k && plane >= k * cols);
    assert!(aos.len() >= 3 * (v * (v + 1) / 2) + 19);
    assert!(out.len() >= 2 * plane + k * cols && q < 128 && q % 2 == 1);
    let src = aos.as_ptr();
    let o = out.as_mut_ptr();
    // SAFETY: AVX2 (this function's feature, and so SSSE3). The reads are those of
    // `symmetric_vnni3` (asserted), and every store is of 16 bytes of a plane below 3, at a group
    // below k/4 and a column below k ≤ cols, within `out` (asserted).
    unsafe {
        let deint = _mm_loadu_si128(DEINTERLEAVE3.as_ptr().cast());
        let l4 = _mm_loadu_si128(LOWER4.as_ptr().cast());
        let diagonal = _mm_loadu_si128(DIAGONAL4.as_ptr().cast());
        let qv = _mm_set1_epi8(q as i8);
        let one = _mm_set1_epi8(1);
        let group = cols * 4;
        for bi in 0..k / 4 {
            let i = 4 * bi;
            let starts = [
                3 * layout::row_start(v, i),
                3 * layout::row_start(v, i + 1),
                3 * layout::row_start(v, i + 2),
                3 * layout::row_start(v, i + 3),
            ];
            let d = blocks3(src, starts, deint);
            for (t, &x) in d.iter().enumerate() {
                let x = _mm_shuffle_epi8(x, l4);
                let odd = _mm_cmpeq_epi8(_mm_and_si128(x, one), one);
                let half = _mm_avg_epu8(x, _mm_and_si128(odd, qv));
                let x = _mm_or_si128(_mm_and_si128(diagonal, half), _mm_andnot_si128(diagonal, x));
                _mm_storeu_si128(o.add(t * plane + bi * group + i * 4).cast(), x);
            }
            let mut j = i + 4;
            while j < k {
                let e = 3 * (j - i);
                let at = [
                    starts[0] + e,
                    starts[1] + e - 3,
                    starts[2] + e - 6,
                    starts[3] + e - 9,
                ];
                let b = blocks3(src, at, deint);
                for (t, &x) in b.iter().enumerate() {
                    _mm_storeu_si128(o.add(t * plane + (j / 4) * group + i * 4).cast(), x);
                }
                j += 4;
            }
        }
    }
}

/// The VNNI layout of a matrix given by its columns: `rows` rows of `stride` bytes at `src`, row
/// i the column i of the matrix, whose first k bytes (k a multiple of 4) are taken: group g,
/// column i holds bytes 4g to 4g + 3 of row i, `cols` ≥ `rows` columns a group. For S' (V × M),
/// whose columns are the rows of S'ᵀ, the right side of [`gemm`] in the products by S'. Copies of
/// four bytes, at addresses of the dimensions only. Columns from `rows` on are left as they are.
pub(crate) fn columns_vnni(
    src: &[u8],
    stride: usize,
    rows: usize,
    k: usize,
    cols: usize,
    out: &mut [u8],
) {
    assert!(k.is_multiple_of(4) && stride >= k && cols >= rows && rows >= 1);
    assert!(src.len() >= (rows - 1) * stride + k && out.len() >= k * cols);
    for g in 0..k / 4 {
        let (from, to) = (&src[4 * g..], &mut out[g * cols * 4..][..rows * 4]);
        for (i, word) in to.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            word.copy_from_slice(&from[i * stride..][..4]);
        }
    }
}

/// The bytes of four ring elements (ℓ = 3) regrouped by coefficient, for `PSHUFB`: coefficient t
/// of the four in bytes 4t to 4t + 3, the last four zero.
const DEINTERLEAVE3: [u8; 16] = [0, 3, 6, 9, 1, 4, 7, 10, 2, 5, 8, 11, 0x80, 0x80, 0x80, 0x80];

/// The three coefficient planes of a block of four rows of four ring elements (ℓ = 3) whose rows
/// start at `p` plus the four offsets: plane t as four rows of four bytes, as the package's
/// `deint3_transpose` takes them (each row regrouped by coefficient, then a transpose of 4 × 4
/// words).
///
/// # Safety
/// SSSE3, and `p` plus each offset valid for reads of 16 bytes.
#[inline(always)]
unsafe fn blocks3(p: *const u8, at: [usize; 4], deint: __m128i) -> [__m128i; 3] {
    // SAFETY: the caller's.
    unsafe {
        let g0 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(at[0]).cast()), deint);
        let g1 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(at[1]).cast()), deint);
        let g2 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(at[2]).cast()), deint);
        let g3 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(at[3]).cast()), deint);
        let a = _mm_unpacklo_epi32(g0, g1);
        let b = _mm_unpackhi_epi32(g0, g1);
        let c = _mm_unpacklo_epi32(g2, g3);
        let d = _mm_unpackhi_epi32(g2, g3);
        [
            _mm_unpacklo_epi64(a, c),
            _mm_unpackhi_epi64(a, c),
            _mm_unpacklo_epi64(b, d),
        ]
    }
}

/// [`symmetric_vnni`] of the three coefficient planes at once (ℓ = 3), straight from the upper
/// triangle as the expansion gives it (`aos`: ring elements of three bytes, row by row from the
/// diagonal), into the planes `plane` bytes apart of `out`, as the package's
/// `fql_compact_sym_aos_to_vnni_L3_impl` does: each block of 4 × 4 elements of the triangle read
/// once ([`blocks3`]) for the three planes, written to its mirror's place (its rows as they are)
/// and to its own (transposed by `PSHUFB`), the blocks on the diagonal by the shuffle of their ten
/// distinct elements. `aos` must hold 16 bytes after the triangle: the last block of a row reads
/// up to 13 bytes past it (bytes of no meaning, in rows or columns from V on).
#[target_feature(enable = "avx2")]
pub(crate) fn symmetric_vnni3(
    _token: Avx2Token,
    aos: &[u8],
    v: usize,
    k: usize,
    cols: usize,
    out: &mut [u8],
    plane: usize,
) {
    assert!(k.is_multiple_of(4) && k >= v && k < v + 4 && cols >= k && plane >= k * cols);
    // the furthest read: 16 bytes from element row_start(v, r) + (k − 4 − r) of rows r < k, at
    // most v(v + 1)/2 + 1 elements in, so 3·v(v + 1)/2 + 3 + 16 bytes
    assert!(aos.len() >= 3 * (v * (v + 1) / 2) + 19);
    assert!(out.len() >= 2 * plane + k * cols);
    let src = aos.as_ptr();
    let o = out.as_mut_ptr();
    // SAFETY: AVX2 (this function's feature, and so SSSE3). Every read is of 16 bytes at most
    // 3·(v(v + 1)/2 + 1) bytes in (asserted). Every store is of 16 bytes of a plane below 3, at a
    // group below k/4 and a column below k ≤ cols, within `out` (asserted).
    unsafe {
        let deint = _mm_loadu_si128(DEINTERLEAVE3.as_ptr().cast());
        let t4 = _mm_loadu_si128(TRANSPOSE4.as_ptr().cast());
        let s4 = _mm_loadu_si128(SYMMETRIC4.as_ptr().cast());
        let group = cols * 4;
        for bi in 0..k / 4 {
            let i = 4 * bi;
            // the byte at which each row of the band starts, at its diagonal
            let starts = [
                3 * layout::row_start(v, i),
                3 * layout::row_start(v, i + 1),
                3 * layout::row_start(v, i + 2),
                3 * layout::row_start(v, i + 3),
            ];
            let d = blocks3(src, starts, deint);
            for (t, &x) in d.iter().enumerate() {
                _mm_storeu_si128(
                    o.add(t * plane + bi * group + i * 4).cast(),
                    _mm_shuffle_epi8(x, s4),
                );
            }
            // rows i to i + 3 from column j: row i + r's element j at 3·(j − i − r) past its start
            let mut j = i + 4;
            while j < k {
                let e = 3 * (j - i);
                let at = [
                    starts[0] + e,
                    starts[1] + e - 3,
                    starts[2] + e - 6,
                    starts[3] + e - 9,
                ];
                let b = blocks3(src, at, deint);
                for (t, &x) in b.iter().enumerate() {
                    _mm_storeu_si128(o.add(t * plane + (j / 4) * group + i * 4).cast(), x);
                    _mm_storeu_si128(
                        o.add(t * plane + bi * group + j * 4).cast(),
                        _mm_shuffle_epi8(x, t4),
                    );
                }
                j += 4;
            }
        }
    }
}

/// The VNNI layout of the three coefficient planes (ℓ = 3) of a matrix of ring elements as the
/// expansion gives it (`aos`: rows of `m` elements of three bytes), into the planes `plane` bytes
/// apart of `out`: each block of 4 × 4 elements read once ([`blocks3`]) and written transposed
/// (each column's four rows together), as the package's `fql_aos_to_vnni_L3_impl` does. Rows up to
/// `k` (a multiple of 4) and columns up to `cols` (a multiple of 4, at least m), past the matrix
/// the bytes that follow in `aos`, which holds at least `3·((k − 1)·m + cols)` bytes and 16 more.
#[target_feature(enable = "avx2")]
fn rect_vnni3(
    _token: Avx2Token,
    aos: &[u8],
    m: usize,
    k: usize,
    cols: usize,
    out: &mut [u8],
    plane: usize,
) {
    assert!(k.is_multiple_of(4) && cols.is_multiple_of(4) && cols >= m && k >= 4);
    assert!(plane >= k * cols && out.len() >= 2 * plane + k * cols);
    assert!(aos.len() >= 3 * ((k - 1) * m + cols) + 16);
    let src = aos.as_ptr();
    let o = out.as_mut_ptr();
    // SAFETY: AVX2 (this function's feature, and so SSSE3). Row r < k from element j < cols reads
    // 16 bytes at 3·(r·m + j) ≤ 3·((k − 1)·m + cols − 4), within `aos` (asserted), and every store
    // is of 16 bytes of a plane below 3 within `out` (asserted).
    unsafe {
        let deint = _mm_loadu_si128(DEINTERLEAVE3.as_ptr().cast());
        let t4 = _mm_loadu_si128(TRANSPOSE4.as_ptr().cast());
        let group = cols * 4;
        for g in 0..k / 4 {
            let r0 = 12 * g * m;
            let mut j = 0;
            while j < cols {
                let at = [
                    r0 + 3 * j,
                    r0 + 3 * (m + j),
                    r0 + 3 * (2 * m + j),
                    r0 + 3 * (3 * m + j),
                ];
                let b = blocks3(src, at, deint);
                for (t, &x) in b.iter().enumerate() {
                    _mm_storeu_si128(
                        o.add(t * plane + g * group + j * 4).cast(),
                        _mm_shuffle_epi8(x, t4),
                    );
                }
                j += 4;
            }
        }
    }
}

/// The reduction of sums of products modulo the Mersenne number q = 2^k − 1 in 32-bit lanes:
/// `x ↦ (x & q) + (x >> k)` `count` times leaves every sum of the products below 2q, and the
/// smaller of x and x − q (unsigned) ends below q. Public: q and the bound of the sums.
#[derive(Clone, Copy)]
struct Reduce {
    q: u32,
    bits: i32,
    count: u32,
    fc: u32,
    fe: usize,
}

impl Reduce {
    /// For products of rows of `len` ring elements (ℓ = 3) of `field`.
    fn new(field: &Field, len: usize) -> Self {
        let (q, bits, fc) = (field.q(), field.bits(), field.fc());
        // each of the five sums of the schoolbook holds at most 3·len products below q², and the
        // folds of x³ add at most (1 + fc) times two of them to one coefficient
        let mut bound = 3 * len as u64 * u64::from(q - 1) * u64::from(q - 1);
        bound += 2 * u64::from(1 + fc) * bound;
        assert!(bound < 1 << 32);
        let mut count = 0;
        while bound >= 2 * u64::from(q) {
            bound = u64::from(q) + (bound >> bits);
            count += 1;
        }
        Self {
            q,
            bits: bits as i32,
            count,
            fc,
            fe: field.fe(),
        }
    }
}

/// `out[t·out_stride + j]` for j < `n` (a multiple of 8): coefficient t of `Σ_r a_r·B[r][j]` in
/// the ring (ℓ = 3), r below `4·groups`, reduced modulo q, for the coefficient planes of a at
/// `a + t·a_stride` and the VNNI planes of B at `b + t·b_plane` (`groups` groups of four rows, n
/// columns of four bytes each). Eight columns at a time: per group the three planes of B (32
/// bytes each) and the four coefficients t of a broadcast, the nine products of the schoolbook as
/// `VPMADDUBSW` (two products of bytes into a 16-bit lane, below 2·126² < 2^15) and `VPMADDWD` by
/// ones (the four products of a column into its 32-bit lane). With `SMALL` (q ≤ 31) the products
/// of one degree are summed in 16 bits first (below 3·2·30² < 2^15). Then `x³ = fc·x^fe + 1` and
/// [`Reduce`], packed to bytes.
///
/// # Safety
/// AVX2. `a + t·a_stride` is valid for reads of `4·groups` bytes and `b + t·b_plane` of
/// `4·groups·n` bytes for t < 3, `out + t·out_stride` for writes of n bytes.
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
unsafe fn ring_row_mat<const SMALL: bool>(
    red: Reduce,
    a: *const u8,
    a_stride: usize,
    b: *const u8,
    b_plane: usize,
    groups: usize,
    n: usize,
    out: *mut u8,
    out_stride: usize,
) {
    for jb in (0..n).step_by(8) {
        // SAFETY: AVX2 (this function's feature), and the extents the caller guarantees.
        unsafe {
            ring_cols8::<SMALL>(red, a, a_stride, b, b_plane, groups, n, jb, out, out_stride)
        };
    }
}

/// The eight columns from `jb` of [`ring_row_mat`].
///
/// # Safety
/// AVX2, and the extents of [`ring_row_mat`], `jb + 8 ≤ n`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn ring_cols8<const SMALL: bool>(
    red: Reduce,
    a: *const u8,
    a_stride: usize,
    b: *const u8,
    b_plane: usize,
    groups: usize,
    n: usize,
    jb: usize,
    out: *mut u8,
    out_stride: usize,
) {
    // SAFETY: the caller's: every load and store within the extents it guarantees.
    unsafe {
        let ones = _mm256_set1_epi16(1);
        let qv = _mm256_set1_epi32(red.q as i32);
        let fc = _mm256_set1_epi32(red.fc as i32);
        let mut c = [_mm256_setzero_si256(); 5];
        for g in 0..groups {
            let at = g * n * 4 + jb * 4;
            let b0 = _mm256_loadu_si256(b.add(at).cast());
            let b1 = _mm256_loadu_si256(b.add(b_plane + at).cast());
            let b2 = _mm256_loadu_si256(b.add(2 * b_plane + at).cast());
            let a0 = broadcast4(a.add(4 * g));
            let a1 = broadcast4(a.add(a_stride + 4 * g));
            let a2 = broadcast4(a.add(2 * a_stride + 4 * g));
            if SMALL {
                let s0 = _mm256_maddubs_epi16(a0, b0);
                let s1 =
                    _mm256_add_epi16(_mm256_maddubs_epi16(a0, b1), _mm256_maddubs_epi16(a1, b0));
                let s2 = _mm256_add_epi16(
                    _mm256_add_epi16(_mm256_maddubs_epi16(a0, b2), _mm256_maddubs_epi16(a1, b1)),
                    _mm256_maddubs_epi16(a2, b0),
                );
                let s3 =
                    _mm256_add_epi16(_mm256_maddubs_epi16(a1, b2), _mm256_maddubs_epi16(a2, b1));
                let s4 = _mm256_maddubs_epi16(a2, b2);
                c[0] = _mm256_add_epi32(c[0], madd256(s0, ones));
                c[1] = _mm256_add_epi32(c[1], madd256(s1, ones));
                c[2] = _mm256_add_epi32(c[2], madd256(s2, ones));
                c[3] = _mm256_add_epi32(c[3], madd256(s3, ones));
                c[4] = _mm256_add_epi32(c[4], madd256(s4, ones));
            } else {
                c[0] = dot_add(c[0], a0, b0, ones);
                c[1] = dot_add(c[1], a0, b1, ones);
                c[1] = dot_add(c[1], a1, b0, ones);
                c[2] = dot_add(c[2], a0, b2, ones);
                c[2] = dot_add(c[2], a1, b1, ones);
                c[2] = dot_add(c[2], a2, b0, ones);
                c[3] = dot_add(c[3], a1, b2, ones);
                c[3] = dot_add(c[3], a2, b1, ones);
                c[4] = dot_add(c[4], a2, b2, ones);
            }
        }
        // x³ = fc·x^fe + 1, from the top degree down (fc = 1 for both tables with ℓ = 3: an
        // addition, no `VPMULLD`)
        for d in (3..5).rev() {
            c[d - 3] = _mm256_add_epi32(c[d - 3], c[d]);
            let folded = if red.fc == 1 {
                c[d]
            } else {
                _mm256_mullo_epi32(c[d], fc)
            };
            c[d - 3 + red.fe] = _mm256_add_epi32(c[d - 3 + red.fe], folded);
        }
        for (t, &x) in c[..3].iter().enumerate() {
            let mut x = x;
            for _ in 0..red.count {
                x = _mm256_add_epi32(_mm256_and_si256(x, qv), shift_right(x, red.bits));
            }
            x = _mm256_min_epu32(x, _mm256_sub_epi32(x, qv));
            let p16 = _mm256_packus_epi32(x, x);
            let p8 = _mm256_packus_epi16(p16, p16);
            let w = _mm_unpacklo_epi32(
                _mm256_castsi256_si128(p8),
                _mm256_extracti128_si256::<1>(p8),
            );
            _mm_storel_epi64(out.add(t * out_stride + jb).cast(), w);
        }
    }
}

/// One plane of a product of matrices over F_q: `out[i·out_stride + j] = Σ_r a[i·a_stride + r]·
/// B[r][j] mod q` for i < `rows` (at least 4) and j < `n` (a multiple of 8), r below
/// `4·groups`, B in the VNNI layout at `b` (`groups` groups of `cols` ≥ n columns of four bytes).
/// Tiles of four rows and 16 columns (8 for the last ones when n is an odd multiple of 8): per
/// group one register of B per eight columns and the four bytes of each row broadcast, an
/// accumulator of eight 32-bit lanes per row and eight columns (`VPMADDUBSW`, then `VPMADDWD`
/// by ones), for q ≤ 31 the products of `burst` groups summed in 16-bit lanes first (a lane of
/// `VPMADDUBSW` is at most 2(q − 1)²: 16 groups stay below 2^15 for q = 31, 64 for q = 7). The
/// last tile of rows may overlap the one before, writing its rows again with the same values.
///
/// With `lower`, B is lower triangular (zero above its diagonal, as [`lower_vnni`] lays it out):
/// the tile of the columns from j starts at group j/4, the rows above it meeting zeros only, and
/// its first two groups (rows below j + 8) multiply its first eight columns only. Which groups a
/// tile takes depends on j alone.
///
/// # Safety
/// AVX2. Row i of a is valid for reads of `4·groups` bytes, b for `groups·cols·4` bytes, and
/// row i of out for writes of n bytes. With `lower`, B is zero above its diagonal.
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn gemm(
    folds: crate::simd::Folds,
    a: *const u8,
    a_stride: usize,
    rows: usize,
    b: *const u8,
    groups: usize,
    cols: usize,
    n: usize,
    out: *mut u8,
    out_stride: usize,
    lower: bool,
) {
    assert!(rows >= 4 && n.is_multiple_of(8) && cols >= n);
    let mut i0 = 0;
    loop {
        let i = i0.min(rows - 4);
        let tile = Tile {
            folds,
            a: [
                // SAFETY: rows below `rows`, the caller's
                unsafe { a.add(i * a_stride) },
                unsafe { a.add((i + 1) * a_stride) },
                unsafe { a.add((i + 2) * a_stride) },
                unsafe { a.add((i + 3) * a_stride) },
            ],
            b,
            groups,
            cols,
            lower,
        };
        let mut j = 0;
        while j < n {
            // SAFETY: AVX2, and the extents the caller guarantees: 16 columns from j, or the last
            // eight
            unsafe {
                let o = out.add(i * out_stride + j);
                match (n - j >= 16, folds.q) {
                    (true, 7) => gemm_tile::<2, 64>(&tile, j, o, out_stride),
                    (true, 31) => gemm_tile::<2, 16>(&tile, j, o, out_stride),
                    (true, _) => gemm_tile::<2, 1>(&tile, j, o, out_stride),
                    (false, 7) => gemm_tile::<1, 64>(&tile, j, o, out_stride),
                    (false, 31) => gemm_tile::<1, 16>(&tile, j, o, out_stride),
                    (false, _) => gemm_tile::<1, 1>(&tile, j, o, out_stride),
                }
            }
            j += if n - j >= 16 { 16 } else { 8 };
        }
        if i + 4 >= rows {
            break;
        }
        i0 += 4;
    }
}

/// The rows of a tile of [`gemm`] and what it multiplies them by.
struct Tile {
    folds: crate::simd::Folds,
    a: [*const u8; 4],
    b: *const u8,
    groups: usize,
    cols: usize,
    /// B lower triangular ([`gemm`]).
    lower: bool,
}

impl Tile {
    /// The groups of the tile of the `width` columns from j, and where the groups that meet all
    /// of them begin: all and from the first without `lower`, else from group j/4 (the rows from
    /// j), and the first `width/8` of those (rows below j + `width/2`) meet the low half only.
    #[inline(always)]
    fn spans(&self, j: usize, width: usize) -> (usize, usize) {
        if !self.lower {
            return (0, 0);
        }
        let first = (j / 4).min(self.groups);
        (first, (first + width / 8).min(self.groups))
    }
}

/// A tile of [`gemm`]: its four rows by the columns from j, `8·H` of them, into `out` (row r at
/// `out + r·out_stride`), the products of `BURST` groups summed in 16-bit lanes.
///
/// # Safety
/// AVX2, and the extents of [`gemm`].
#[inline(always)]
unsafe fn gemm_tile<const H: usize, const BURST: usize>(
    t: &Tile,
    j: usize,
    out: *mut u8,
    out_stride: usize,
) {
    // SAFETY: the caller's.
    unsafe {
        let mut c = [[_mm256_setzero_si256(); H]; 4];
        let (first, all) = t.spans(j, 8 * H);
        // with `lower` the first groups' rows lie above the high half's columns: its zeros
        if H == 2 {
            gemm_groups::<H, BURST, 1>(t, j, first, all, &mut c);
        }
        gemm_groups::<H, BURST, H>(t, j, if H == 2 { all } else { first }, t.groups, &mut c);
        let qv = _mm256_set1_epi32(t.folds.q as i32);
        let order = _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7);
        for (r, cr) in c.iter().enumerate() {
            let mut x = *cr;
            for v in x.iter_mut() {
                for _ in 0..t.folds.count {
                    *v = _mm256_add_epi32(
                        _mm256_and_si256(*v, qv),
                        shift_right(*v, t.folds.bits as i32),
                    );
                }
                *v = _mm256_min_epu32(*v, _mm256_sub_epi32(*v, qv));
            }
            let hi = if H == 2 { x[H - 1] } else { x[0] };
            let p16 = _mm256_packus_epi32(x[0], hi);
            let p8 = _mm256_permutevar8x32_epi32(_mm256_packus_epi16(p16, p16), order);
            if H == 2 {
                _mm_storeu_si128(out.add(r * out_stride).cast(), _mm256_castsi256_si128(p8));
            } else {
                _mm_storel_epi64(out.add(r * out_stride).cast(), _mm256_castsi256_si128(p8));
            }
        }
    }
}

/// The groups `from..to` of a tile of [`gemm_tile`] added into its sums `c`, for the first `HH`
/// of its `H` registers of columns: the products of `BURST` groups summed in 16-bit lanes, then
/// into the 32-bit lanes by `VPMADDWD`.
///
/// # Safety
/// AVX2, and the extents of [`gemm`].
#[inline(always)]
unsafe fn gemm_groups<const H: usize, const BURST: usize, const HH: usize>(
    t: &Tile,
    j: usize,
    from: usize,
    to: usize,
    c: &mut [[__m256i; H]; 4],
) {
    // SAFETY: the caller's.
    unsafe {
        let ones = _mm256_set1_epi16(1);
        let mut g0 = from;
        while g0 < to {
            let end = (g0 + BURST).min(to);
            let mut s = [[_mm256_setzero_si256(); HH]; 4];
            for g in g0..end {
                let at = t.b.add(g * t.cols * 4 + j * 4);
                let mut bv = [_mm256_setzero_si256(); HH];
                for (h, x) in bv.iter_mut().enumerate() {
                    *x = _mm256_loadu_si256(at.add(32 * h).cast());
                }
                for r in 0..4 {
                    let w = broadcast4(t.a[r].add(4 * g));
                    for h in 0..HH {
                        let p = _mm256_maddubs_epi16(w, bv[h]);
                        if BURST == 1 {
                            c[r][h] = _mm256_add_epi32(c[r][h], madd256(p, ones));
                        } else {
                            s[r][h] = _mm256_add_epi16(s[r][h], p);
                        }
                    }
                }
            }
            if BURST != 1 {
                for r in 0..4 {
                    for h in 0..HH {
                        c[r][h] = _mm256_add_epi32(c[r][h], madd256(s[r][h], ones));
                    }
                }
            }
            g0 = end;
        }
    }
}

/// The four bytes at `p` in every 32-bit lane.
///
/// # Safety
/// AVX2, and `p` valid for reads of four bytes.
#[inline(always)]
unsafe fn broadcast4(p: *const u8) -> __m256i {
    // SAFETY: the caller's.
    unsafe { _mm256_set1_epi32(p.cast::<i32>().read_unaligned()) }
}

/// `acc` plus, in each 32-bit lane, the sum of the four products of the bytes of `a` and `b`
/// there.
///
/// # Safety
/// AVX2.
#[inline(always)]
unsafe fn dot_add(acc: __m256i, a: __m256i, b: __m256i, ones: __m256i) -> __m256i {
    // SAFETY: the caller's.
    unsafe { _mm256_add_epi32(acc, madd256(_mm256_maddubs_epi16(a, b), ones)) }
}

/// `x >> bits` on 32-bit lanes, for the k of q = 2^k − 1 (3, 5 or 7).
///
/// # Safety
/// AVX2.
#[inline(always)]
unsafe fn shift_right(x: __m256i, bits: i32) -> __m256i {
    // SAFETY: the caller's.
    unsafe {
        match bits {
            3 => _mm256_srli_epi32::<3>(x),
            5 => _mm256_srli_epi32::<5>(x),
            _ => _mm256_srli_epi32::<7>(x),
        }
    }
}

/// The linear system of signing (ℓ = 3) for the vinegar variables y (V elements), as
/// [`crate::qr::sign_system`] computes it, from S' (`s`, V × M): L (m × m, row by row) and u.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_system(
    token: Avx2Token,
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    s: &[u8],
    y: &[u8],
    l_out: &mut [u8],
    u_out: &mut [u8],
) {
    // SAFETY: the token proves AVX2
    unsafe { sign_system_avx2(token, params, seed_pk, s, y, l_out, u_out) }
}

#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
fn sign_system_avx2(
    token: Avx2Token,
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    s: &[u8],
    y: &[u8],
    l_out: &mut [u8],
    u_out: &mut [u8],
) {
    let field = Field::new(params);
    let (ell, v, m) = (params.ell(), params.big_v(), params.big_m());
    assert_eq!(ell, 3);
    // the rows of the products (V rounded up to 4), the columns of P1 and of P2 and S' (rounded
    // up to 8)
    let k = v.next_multiple_of(4);
    let (nv, nm) = (v.next_multiple_of(8), m.next_multiple_of(8));
    let groups = k / 4;
    // the planes of y and of y with its coefficients permuted (`Field::perm`), zero from V on
    let mut yp = wipe::SecretVec::from_vec(vec![0u8; 3 * k]);
    let mut ypp = wipe::SecretVec::from_vec(vec![0u8; 3 * k]);
    for (i, e) in y.as_chunks::<3>().0.iter().enumerate() {
        for (t, &x) in e.iter().enumerate() {
            // unknown to the compiler, so that it does not gather the bytes by permutes of its
            // own choosing (`VPERMT2B`, not on Intel's list, where VBMI is a target feature)
            let x = crate::barrier::opaque_u8(x);
            yp[t * k + i] = x;
            ypp[field.perm(t) * k + i] = x;
        }
    }
    // S' (V × M) in the VNNI layout, from a copy padded with zeros, so that its rows from V on
    // are zero: each product's row past V holds bytes of no meaning
    let rect = 3 * ((k - 1) * m + nm) + 32;
    let mut sa = wipe::SecretVec::from_vec(vec![0u8; rect]);
    sa[..3 * v * m].copy_from_slice(s);
    let s_plane = k * nm;
    let mut sv = wipe::SecretVec::from_vec(vec![0u8; 3 * s_plane]);
    rect_vnni3(token, &sa, m, k, nm, &mut sv, s_plane);
    drop(sa);
    // P1's triangle and P2 as expanded, read in place where the bytes after them in the buffer
    // of the expansion cover what their layouts read past them (bytes of no meaning, in rows or
    // columns from V or M on), else from copies padded with zeros, and their VNNI layouts
    let tri = v * (v + 1) / 2;
    let (p1_reach, p2_reach) = (3 * tri + 19, rect - 16);
    let mut p1a = vec![0u8; 3 * tri + 32];
    let mut p2a = vec![0u8; rect];
    let (p1_plane, p2_plane) = (k * nv, k * nm);
    let mut p1v = vec![0u8; 3 * p1_plane];
    let mut p2v = vec![0u8; 3 * p2_plane];
    // yᵀ·P1 (columns to nv), (yᵀ·P1)·S' and yᵀ·P2 (to nm), as planes
    let mut a = wipe::SecretVec::from_vec(vec![0u8; 3 * nv]);
    let mut b = wipe::SecretVec::from_vec(vec![0u8; 3 * nm]);
    let mut c = wipe::SecretVec::from_vec(vec![0u8; 3 * nm]);
    let red = Reduce::new(&field, k);
    let small = field.q() <= 31;
    let avx512 = token.avx512();
    let product = |a_ptr: *const u8,
                   a_stride: usize,
                   b_ptr: *const u8,
                   b_plane: usize,
                   n: usize,
                   out: *mut u8,
                   out_stride: usize| {
        // SAFETY: AVX2 (the token), AVX-512 F, BW and VL where its token is given, and the
        // extents of the planes given: a's planes of at least k bytes, B's of k·n, the output's
        // of n
        unsafe {
            if let Some(t) = avx512 {
                if small {
                    avx512::ring_row_mat::<true>(
                        t, red, a_ptr, a_stride, b_ptr, b_plane, groups, n, out, out_stride,
                    );
                } else {
                    avx512::ring_row_mat::<false>(
                        t, red, a_ptr, a_stride, b_ptr, b_plane, groups, n, out, out_stride,
                    );
                }
            } else if small {
                ring_row_mat::<true>(
                    red, a_ptr, a_stride, b_ptr, b_plane, groups, n, out, out_stride,
                );
            } else {
                ring_row_mat::<false>(
                    red, a_ptr, a_stride, b_ptr, b_plane, groups, n, out, out_stride,
                );
            }
        }
    };
    let mut expander = Expander::new(params, seed_pk, field.simd());
    // the order of the coefficients in a row of L, and q for the byte reductions of its entries
    let perm = [field.perm(0), field.perm(1), field.perm(2)];
    let q8 = field.q() as u8;
    assert!(
        (16..=64).contains(&nm),
        "the entries of a row of L in chunks of 16 bytes"
    );
    for eq in 0..params.m() {
        let p1 = expander.p1_buffer(eq);
        if p1.len() >= p1_reach {
            symmetric_vnni3(token, p1, v, k, nv, &mut p1v, p1_plane);
        } else {
            p1a[..3 * tri].copy_from_slice(&p1[..3 * tri]);
            symmetric_vnni3(token, &p1a, v, k, nv, &mut p1v, p1_plane);
        }
        let p2 = expander.p2_buffer(eq);
        if p2.len() >= p2_reach {
            rect_vnni3(token, p2, m, k, nm, &mut p2v, p2_plane);
        } else {
            p2a[..3 * v * m].copy_from_slice(&p2[..3 * v * m]);
            rect_vnni3(token, &p2a, m, k, nm, &mut p2v, p2_plane);
        }
        product(
            yp.as_ptr(),
            k,
            p1v.as_ptr(),
            p1_plane,
            nv,
            a.as_mut_ptr(),
            nv,
        );
        product(a.as_ptr(), nv, sv.as_ptr(), s_plane, nm, b.as_mut_ptr(), nm);
        product(
            yp.as_ptr(),
            k,
            p2v.as_ptr(),
            p2_plane,
            nm,
            c.as_mut_ptr(),
            nm,
        );
        // u = (yᵀ·P1·y)_(fe − 1), from the columns below V (the planes of y are zero past it)
        let mut sum = 0u32;
        for t in 0..3 {
            sum += field.dot(&a[t * nv..t * nv + k], &ypp[t * k..(t + 1) * k]);
        }
        u_out[eq] = field.reduce_opaque(sum);
        // L_i = perm(2·(P2ᵀ·y − S'ᵀ·P1·y)) for the m entries of row eq: per plane 16 bytes at a
        // time (the last 16 ending at nm), c + q − b below 2q and then its double, each brought
        // below q by the smaller of x and x − q (`PMINUB`), no branch on the bytes, then laid out
        // in the order of the coefficients
        let mut d = [[0u8; 64]; 3];
        // SAFETY: SSE2 (in AVX2, this function's feature). The loads are of 16 bytes of plane t of
        // b and c (3·nm bytes each) at a byte below nm − 16, the stores of 16 bytes of `d[t]` below
        // nm ≤ 64 (asserted before the loop).
        unsafe {
            let bq = _mm_set1_epi8(q8 as i8);
            for (t, dt) in d.iter_mut().enumerate() {
                let mut k0 = 0;
                loop {
                    let at = k0.min(nm - 16);
                    let x = _mm_loadu_si128(c.as_ptr().add(t * nm + at).cast());
                    let y = _mm_loadu_si128(b.as_ptr().add(t * nm + at).cast());
                    let s = _mm_add_epi8(x, _mm_sub_epi8(bq, y));
                    let s = _mm_min_epu8(s, _mm_sub_epi8(s, bq));
                    let s = _mm_add_epi8(s, s);
                    let s = _mm_min_epu8(s, _mm_sub_epi8(s, bq));
                    _mm_storeu_si128(dt.as_mut_ptr().add(at).cast(), s);
                    if at + 16 >= nm {
                        break;
                    }
                    k0 += 16;
                }
            }
        }
        let row = &mut l_out[eq * params.m()..(eq + 1) * params.m()];
        for (j, o) in row.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            o[perm[0]] = d[0][j];
            o[perm[1]] = d[1][j];
            o[perm[2]] = d[2][j];
        }
    }
}

/// [`gemm`] and [`ring_row_mat`] on 512-bit registers (AVX-512 F and BW), sixteen columns to a
/// register: the same products (`VPMADDUBSW`, `VPMADDWD` by ones, the 16-bit bursts for q ≤ 31),
/// folds and reductions, the sums of a register stored as 16 bytes by `VPMOVDB`, and the last
/// eight columns by the AVX2 kernels. Every instruction on secrets is on Intel's list of
/// data-independent-timing instructions. On processors that split a 512-bit operation in two
/// (AMD Zen 4) the products run at the speed of AVX2 with half the instructions.
pub(crate) mod avx512 {
    use core::arch::x86_64::{
        __m512i, _mm_storeu_si128, _mm512_add_epi16, _mm512_add_epi32, _mm512_and_si512,
        _mm512_cvtepi32_epi8, _mm512_dpbusd_epi32, _mm512_loadu_si512, _mm512_maddubs_epi16,
        _mm512_min_epu32, _mm512_mullo_epi32, _mm512_set1_epi16, _mm512_set1_epi32,
        _mm512_setzero_si512, _mm512_srli_epi32, _mm512_sub_epi32,
    };

    use super::{Reduce, Tile, gemm_tile, ring_cols8};
    use crate::barrier::madd512;
    use crate::simd::{Avx512Token, Folds};

    /// `x >> bits` on 32-bit lanes, for the k of q = 2^k − 1 (3, 5 or 7).
    ///
    /// # Safety
    /// AVX-512 F.
    #[inline(always)]
    unsafe fn shift_right(x: __m512i, bits: i32) -> __m512i {
        // SAFETY: the caller's.
        unsafe {
            match bits {
                3 => _mm512_srli_epi32::<3>(x),
                5 => _mm512_srli_epi32::<5>(x),
                _ => _mm512_srli_epi32::<7>(x),
            }
        }
    }

    /// The four bytes at `p` in every 32-bit lane (`VPBROADCASTD`).
    ///
    /// # Safety
    /// AVX-512 F, and `p` valid for reads of four bytes.
    #[inline(always)]
    unsafe fn broadcast4(p: *const u8) -> __m512i {
        // SAFETY: the caller's.
        unsafe { _mm512_set1_epi32(p.cast::<i32>().read_unaligned()) }
    }

    /// `acc` plus, in each 32-bit lane, the sum of the four products of the bytes of `a` and `b`
    /// there: `VPDPBUSD` with `VNNI`, else `VPMADDUBSW`, `VPMADDWD` by `ones` and `VPADDD`.
    ///
    /// # Safety
    /// AVX-512 BW, and VNNI with `VNNI`.
    #[inline(always)]
    unsafe fn dot_add<const VNNI: bool>(
        acc: __m512i,
        a: __m512i,
        b: __m512i,
        ones: __m512i,
    ) -> __m512i {
        // SAFETY: the caller's.
        unsafe {
            if VNNI {
                _mm512_dpbusd_epi32(acc, a, b)
            } else {
                _mm512_add_epi32(acc, madd512(_mm512_maddubs_epi16(a, b), ones))
            }
        }
    }

    /// The sums `x` of a register brought below q and stored as 16 bytes at `out` (`VPMOVDB`).
    ///
    /// # Safety
    /// AVX-512 F, and `out` valid for writes of 16 bytes.
    #[inline(always)]
    unsafe fn store_reduced(x: __m512i, q: __m512i, bits: i32, count: u32, out: *mut u8) {
        // SAFETY: the caller's.
        unsafe {
            let mut v = x;
            for _ in 0..count {
                v = _mm512_add_epi32(_mm512_and_si512(v, q), shift_right(v, bits));
            }
            v = _mm512_min_epu32(v, _mm512_sub_epi32(v, q));
            _mm_storeu_si128(out.cast(), _mm512_cvtepi32_epi8(v));
        }
    }

    /// [`super::ring_row_mat`] sixteen columns at a time, the last eight by its AVX2 kernel: with
    /// `VPDPBUSD` where the token allows VNNI on secrets ([`Avx512Token::vnni_on_secrets`]).
    ///
    /// # Safety
    /// As [`super::ring_row_mat`], and the processor has AVX-512 F, BW and VL (the token).
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn ring_row_mat<const SMALL: bool>(
        token: Avx512Token,
        red: Reduce,
        a: *const u8,
        a_stride: usize,
        b: *const u8,
        b_plane: usize,
        groups: usize,
        n: usize,
        out: *mut u8,
        out_stride: usize,
    ) {
        #[cfg(not(feature = "constant-time"))]
        if token.vnni_on_secrets() {
            #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,avx512vnni")]
            #[allow(clippy::too_many_arguments)]
            unsafe fn with_vnni<const SMALL: bool>(
                red: Reduce,
                a: *const u8,
                a_stride: usize,
                b: *const u8,
                b_plane: usize,
                groups: usize,
                n: usize,
                out: *mut u8,
                out_stride: usize,
            ) {
                // SAFETY: the caller's, VNNI this function's feature
                unsafe {
                    ring_row_mat_with::<SMALL, true>(
                        red, a, a_stride, b, b_plane, groups, n, out, out_stride,
                    )
                }
            }
            // SAFETY: the caller's, and the token proves VNNI
            unsafe {
                with_vnni::<SMALL>(red, a, a_stride, b, b_plane, groups, n, out, out_stride);
            }
            return;
        }
        #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl")]
        #[allow(clippy::too_many_arguments)]
        unsafe fn without<const SMALL: bool>(
            red: Reduce,
            a: *const u8,
            a_stride: usize,
            b: *const u8,
            b_plane: usize,
            groups: usize,
            n: usize,
            out: *mut u8,
            out_stride: usize,
        ) {
            // SAFETY: the caller's
            unsafe {
                ring_row_mat_with::<SMALL, false>(
                    red, a, a_stride, b, b_plane, groups, n, out, out_stride,
                )
            }
        }
        let _ = token;
        // SAFETY: the caller's, and the token proves AVX-512 F, BW and VL
        unsafe { without::<SMALL>(red, a, a_stride, b, b_plane, groups, n, out, out_stride) }
    }

    /// [`ring_row_mat`] with `VPDPBUSD` (`VNNI`) or without: with VNNI the nine products of a
    /// group each by one instruction, the sums of `SMALL` in 16-bit lanes being of no use there.
    ///
    /// # Safety
    /// That of [`ring_row_mat`], AVX-512 F, BW and VL, and VNNI with `VNNI`.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn ring_row_mat_with<const SMALL: bool, const VNNI: bool>(
        red: Reduce,
        a: *const u8,
        a_stride: usize,
        b: *const u8,
        b_plane: usize,
        groups: usize,
        n: usize,
        out: *mut u8,
        out_stride: usize,
    ) {
        // SAFETY: AVX-512 F and BW (the caller's), and every load and store within the extents
        // the caller guarantees: 64 bytes of B from column jb, jb + 16 ≤ n, and 16 bytes of each
        // output plane.
        unsafe {
            let ones = _mm512_set1_epi16(1);
            let qv = _mm512_set1_epi32(red.q as i32);
            let fc = _mm512_set1_epi32(red.fc as i32);
            let mut jb = 0;
            while jb + 16 <= n {
                let mut c = [_mm512_setzero_si512(); 5];
                for g in 0..groups {
                    let at = g * n * 4 + jb * 4;
                    let b0 = _mm512_loadu_si512(b.add(at).cast());
                    let b1 = _mm512_loadu_si512(b.add(b_plane + at).cast());
                    let b2 = _mm512_loadu_si512(b.add(2 * b_plane + at).cast());
                    let a0 = broadcast4(a.add(4 * g));
                    let a1 = broadcast4(a.add(a_stride + 4 * g));
                    let a2 = broadcast4(a.add(2 * a_stride + 4 * g));
                    if SMALL && !VNNI {
                        let s0 = _mm512_maddubs_epi16(a0, b0);
                        let s1 = _mm512_add_epi16(
                            _mm512_maddubs_epi16(a0, b1),
                            _mm512_maddubs_epi16(a1, b0),
                        );
                        let s2 = _mm512_add_epi16(
                            _mm512_add_epi16(
                                _mm512_maddubs_epi16(a0, b2),
                                _mm512_maddubs_epi16(a1, b1),
                            ),
                            _mm512_maddubs_epi16(a2, b0),
                        );
                        let s3 = _mm512_add_epi16(
                            _mm512_maddubs_epi16(a1, b2),
                            _mm512_maddubs_epi16(a2, b1),
                        );
                        let s4 = _mm512_maddubs_epi16(a2, b2);
                        c[0] = _mm512_add_epi32(c[0], madd512(s0, ones));
                        c[1] = _mm512_add_epi32(c[1], madd512(s1, ones));
                        c[2] = _mm512_add_epi32(c[2], madd512(s2, ones));
                        c[3] = _mm512_add_epi32(c[3], madd512(s3, ones));
                        c[4] = _mm512_add_epi32(c[4], madd512(s4, ones));
                    } else {
                        c[0] = dot_add::<VNNI>(c[0], a0, b0, ones);
                        c[1] = dot_add::<VNNI>(c[1], a0, b1, ones);
                        c[1] = dot_add::<VNNI>(c[1], a1, b0, ones);
                        c[2] = dot_add::<VNNI>(c[2], a0, b2, ones);
                        c[2] = dot_add::<VNNI>(c[2], a1, b1, ones);
                        c[2] = dot_add::<VNNI>(c[2], a2, b0, ones);
                        c[3] = dot_add::<VNNI>(c[3], a1, b2, ones);
                        c[3] = dot_add::<VNNI>(c[3], a2, b1, ones);
                        c[4] = dot_add::<VNNI>(c[4], a2, b2, ones);
                    }
                }
                // x³ = fc·x^fe + 1, from the top degree down
                for d in (3..5).rev() {
                    c[d - 3] = _mm512_add_epi32(c[d - 3], c[d]);
                    let folded = if red.fc == 1 {
                        c[d]
                    } else {
                        _mm512_mullo_epi32(c[d], fc)
                    };
                    c[d - 3 + red.fe] = _mm512_add_epi32(c[d - 3 + red.fe], folded);
                }
                for (t, &x) in c[..3].iter().enumerate() {
                    store_reduced(x, qv, red.bits, red.count, out.add(t * out_stride + jb));
                }
                jb += 16;
            }
            if jb < n {
                ring_cols8::<SMALL>(red, a, a_stride, b, b_plane, groups, n, jb, out, out_stride);
            }
        }
    }

    /// [`super::gemm`] by tiles of four rows and 32 columns, then 16, the last eight by its AVX2
    /// tile: with `VPDPBUSD` where the token allows VNNI on secrets
    /// ([`Avx512Token::vnni_on_secrets`]). With `lower`, as there, a tile of 32 columns from j
    /// takes the groups from j/4, its first four (rows below j + 16) for its low half only.
    ///
    /// # Safety
    /// As [`super::gemm`], and the processor has AVX-512 F, BW and VL (the token).
    #[allow(clippy::too_many_arguments)]
    pub(crate) unsafe fn gemm(
        token: Avx512Token,
        folds: Folds,
        a: *const u8,
        a_stride: usize,
        rows: usize,
        b: *const u8,
        groups: usize,
        cols: usize,
        n: usize,
        out: *mut u8,
        out_stride: usize,
        lower: bool,
    ) {
        #[cfg(not(feature = "constant-time"))]
        if token.vnni_on_secrets() {
            #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,avx512vnni")]
            #[allow(clippy::too_many_arguments)]
            unsafe fn with_vnni(
                folds: Folds,
                a: *const u8,
                a_stride: usize,
                rows: usize,
                b: *const u8,
                groups: usize,
                cols: usize,
                n: usize,
                out: *mut u8,
                out_stride: usize,
                lower: bool,
            ) {
                // SAFETY: the caller's, VNNI this function's feature
                unsafe {
                    gemm_with::<true>(
                        folds, a, a_stride, rows, b, groups, cols, n, out, out_stride, lower,
                    )
                }
            }
            // SAFETY: the caller's, and the token proves VNNI
            unsafe {
                with_vnni(
                    folds, a, a_stride, rows, b, groups, cols, n, out, out_stride, lower,
                )
            };
            return;
        }
        #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl")]
        #[allow(clippy::too_many_arguments)]
        unsafe fn without(
            folds: Folds,
            a: *const u8,
            a_stride: usize,
            rows: usize,
            b: *const u8,
            groups: usize,
            cols: usize,
            n: usize,
            out: *mut u8,
            out_stride: usize,
            lower: bool,
        ) {
            // SAFETY: the caller's
            unsafe {
                gemm_with::<false>(
                    folds, a, a_stride, rows, b, groups, cols, n, out, out_stride, lower,
                )
            }
        }
        let _ = token;
        // SAFETY: the caller's, and the token proves AVX-512 F, BW and VL
        unsafe {
            without(
                folds, a, a_stride, rows, b, groups, cols, n, out, out_stride, lower,
            )
        }
    }

    /// [`gemm`] with `VPDPBUSD` (`VNNI`) or without.
    ///
    /// # Safety
    /// That of [`gemm`], AVX-512 F, BW and VL, and VNNI with `VNNI`.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn gemm_with<const VNNI: bool>(
        folds: Folds,
        a: *const u8,
        a_stride: usize,
        rows: usize,
        b: *const u8,
        groups: usize,
        cols: usize,
        n: usize,
        out: *mut u8,
        out_stride: usize,
        lower: bool,
    ) {
        assert!(rows >= 4 && n.is_multiple_of(8) && cols >= n);
        let mut i0 = 0;
        loop {
            let i = i0.min(rows - 4);
            let tile = Tile {
                folds,
                a: [
                    // SAFETY: rows below `rows`, the caller's
                    unsafe { a.add(i * a_stride) },
                    unsafe { a.add((i + 1) * a_stride) },
                    unsafe { a.add((i + 2) * a_stride) },
                    unsafe { a.add((i + 3) * a_stride) },
                ],
                b,
                groups,
                cols,
                lower,
            };
            let mut j = 0;
            while j < n {
                let left = n - j;
                // SAFETY: AVX-512 F and BW and AVX2, and the extents the caller guarantees: 32,
                // 16 or the last 8 columns from j
                unsafe {
                    let o = out.add(i * out_stride + j);
                    if VNNI && left >= 32 {
                        tile512::<2, 1, true>(&tile, j, o, out_stride);
                    } else if VNNI && left >= 16 {
                        tile512::<1, 1, true>(&tile, j, o, out_stride);
                    } else if left >= 32 {
                        match folds.q {
                            7 => tile512::<2, 64, false>(&tile, j, o, out_stride),
                            31 => tile512::<2, 16, false>(&tile, j, o, out_stride),
                            _ => tile512::<2, 1, false>(&tile, j, o, out_stride),
                        }
                    } else if left >= 16 {
                        match folds.q {
                            7 => tile512::<1, 64, false>(&tile, j, o, out_stride),
                            31 => tile512::<1, 16, false>(&tile, j, o, out_stride),
                            _ => tile512::<1, 1, false>(&tile, j, o, out_stride),
                        }
                    } else {
                        match folds.q {
                            7 => gemm_tile::<1, 64>(&tile, j, o, out_stride),
                            31 => gemm_tile::<1, 16>(&tile, j, o, out_stride),
                            _ => gemm_tile::<1, 1>(&tile, j, o, out_stride),
                        }
                    }
                }
                j += if left >= 32 {
                    32
                } else if left >= 16 {
                    16
                } else {
                    8
                };
            }
            if i + 4 >= rows {
                break;
            }
            i0 += 4;
        }
    }

    /// A tile of [`gemm`]: its four rows by the `16·H` columns from j, into `out` (row r at
    /// `out + r·out_stride`), the products of `BURST` groups summed in 16-bit lanes, or with
    /// `VNNI` (and `BURST` 1) each group by `VPDPBUSD`.
    ///
    /// # Safety
    /// AVX-512 F and BW, VNNI with `VNNI`, and the extents of [`gemm`].
    #[inline(always)]
    unsafe fn tile512<const H: usize, const BURST: usize, const VNNI: bool>(
        t: &Tile,
        j: usize,
        out: *mut u8,
        out_stride: usize,
    ) {
        // SAFETY: the caller's.
        unsafe {
            let mut c = [[_mm512_setzero_si512(); H]; 4];
            let (first, all) = t.spans(j, 16 * H);
            // with `lower` the first groups' rows lie above the high half's columns: its zeros
            if H == 2 {
                groups512::<H, BURST, VNNI, 1>(t, j, first, all, &mut c);
            }
            groups512::<H, BURST, VNNI, H>(
                t,
                j,
                if H == 2 { all } else { first },
                t.groups,
                &mut c,
            );
            let qv = _mm512_set1_epi32(t.folds.q as i32);
            for (r, cr) in c.iter().enumerate() {
                for (h, &x) in cr.iter().enumerate() {
                    store_reduced(
                        x,
                        qv,
                        t.folds.bits as i32,
                        t.folds.count,
                        out.add(r * out_stride + 16 * h),
                    );
                }
            }
        }
    }

    /// The groups `from..to` of a tile of [`tile512`] added into its sums `c`, for the first `HH`
    /// of its `H` registers of columns (see [`super::gemm_groups`]).
    ///
    /// # Safety
    /// AVX-512 F and BW, VNNI with `VNNI`, and the extents of [`gemm`].
    #[inline(always)]
    unsafe fn groups512<const H: usize, const BURST: usize, const VNNI: bool, const HH: usize>(
        t: &Tile,
        j: usize,
        from: usize,
        to: usize,
        c: &mut [[__m512i; H]; 4],
    ) {
        // SAFETY: the caller's.
        unsafe {
            let ones = _mm512_set1_epi16(1);
            let mut g0 = from;
            while g0 < to {
                let end = (g0 + BURST).min(to);
                let mut s = [[_mm512_setzero_si512(); HH]; 4];
                for g in g0..end {
                    let at = t.b.add(g * t.cols * 4 + j * 4);
                    let mut bv = [_mm512_setzero_si512(); HH];
                    for (h, x) in bv.iter_mut().enumerate() {
                        *x = _mm512_loadu_si512(at.add(64 * h).cast());
                    }
                    for r in 0..4 {
                        let w = broadcast4(t.a[r].add(4 * g));
                        for h in 0..HH {
                            if VNNI {
                                c[r][h] = _mm512_dpbusd_epi32(c[r][h], w, bv[h]);
                                continue;
                            }
                            let p = _mm512_maddubs_epi16(w, bv[h]);
                            if BURST == 1 {
                                c[r][h] = _mm512_add_epi32(c[r][h], madd512(p, ones));
                            } else {
                                s[r][h] = _mm512_add_epi16(s[r][h], p);
                            }
                        }
                    }
                }
                if BURST != 1 {
                    for r in 0..4 {
                        for h in 0..HH {
                            c[r][h] = _mm512_add_epi32(c[r][h], madd512(s[r][h], ones));
                        }
                    }
                }
                g0 = end;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Params;
    use crate::simd::Simd;

    /// [`gemm`] and [`avx512::gemm`] (where the processor has AVX-512) by the layout of
    /// [`symmetric_vnni`] against the sums of products, for the three q, the V of the instances
    /// and edges (V not a multiple of 4 or 16, four rows), random and largest elements (q − 1),
    /// rows of a past V zero, and n both V rounded up to 8, as key generation asks (the 8-column
    /// tiles), and to 16: the columns from n on are left as they were. Only where the processor
    /// has AVX2.
    #[test]
    fn products_by_the_symmetric_layout() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let mut state = 0x726f_7773u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u32, 31, 127] {
            let bits = 32 - q.leading_zeros();
            for (rows, v) in [
                (4usize, 5usize),
                (4, 37),
                (5, 120),
                (6, 54),
                (18, 52),
                (19, 149),
                (35, 102),
                (10, 74),
            ] {
                for (extreme, round, wide, vnni) in [false, true].into_iter().flat_map(|e| {
                    [
                        (e, 8, false, false),
                        (e, 16, false, false),
                        (e, 8, true, false),
                        (e, 16, true, false),
                        (e, 8, true, true),
                        (e, 16, true, true),
                    ]
                }) {
                    // the AVX-512 kernels with VNNI where the processor has it (and the build
                    // allows it), and without
                    if wide && token.avx512().is_none()
                        || vnni && !token.avx512().is_some_and(|t| t.vnni_on_secrets())
                    {
                        continue;
                    }
                    let n = v.next_multiple_of(round);
                    let mut elem = || {
                        if extreme {
                            (q - 1) as u8
                        } else {
                            (next() % u64::from(q)) as u8
                        }
                    };
                    let k = v.next_multiple_of(4);
                    let width = v.next_multiple_of(16);
                    let tri: Vec<u8> = (0..v * (v + 1) / 2 + 16).map(|_| elem()).collect();
                    let full = |i: usize, j: usize| {
                        let (r, c) = if i <= j { (i, j) } else { (j, i) };
                        u32::from(tri[layout::row_start(v, r) + c - r])
                    };
                    let a: Vec<u8> = (0..rows * width)
                        .map(|x| if x % width < v { elem() } else { 0 })
                        .collect();
                    let mut layout_buf = vec![0u8; k * width];
                    let mut out = vec![0xaau8; rows * width];
                    let mut count = 0;
                    let mut bound = k as u64 * u64::from(q - 1) * u64::from(q - 1);
                    while bound >= 2 * u64::from(q) {
                        bound = u64::from(q) + (bound >> bits);
                        count += 1;
                    }
                    let folds = crate::simd::Folds { q, bits, count };
                    // SAFETY: AVX2 (the token) and AVX-512 F, BW and VL where its token is given,
                    // the triangle padded, the rows `width` ≥ n ≥ k bytes
                    unsafe {
                        symmetric_vnni(token, &tri, v, k, width, &mut layout_buf);
                        match token.avx512() {
                            Some(t) if wide => avx512::gemm(
                                if vnni { t } else { t.without_vnni() },
                                folds,
                                a.as_ptr(),
                                width,
                                rows,
                                layout_buf.as_ptr(),
                                k / 4,
                                width,
                                n,
                                out.as_mut_ptr(),
                                width,
                                false,
                            ),
                            _ => gemm(
                                folds,
                                a.as_ptr(),
                                width,
                                rows,
                                layout_buf.as_ptr(),
                                k / 4,
                                width,
                                n,
                                out.as_mut_ptr(),
                                width,
                                false,
                            ),
                        }
                    }
                    for i in 0..rows {
                        for j in 0..v {
                            let sum: u32 = (0..v)
                                .map(|e| u32::from(a[i * width + e]) * full(e, j))
                                .sum();
                            assert_eq!(
                                u32::from(out[i * width + j]),
                                sum % q,
                                "q {q} v {v} rows {rows} n {n} AVX-512 {wide}"
                            );
                        }
                        assert!(
                            out[i * width + n..(i + 1) * width]
                                .iter()
                                .all(|&x| x == 0xaa),
                            "q {q} v {v} rows {rows} n {n}: columns from n written"
                        );
                    }
                }
            }
        }
    }

    /// [`gemm`] and [`avx512::gemm`] with `lower`, by the layout of [`lower_vnni`], against the
    /// sums of products by the lower triangle (column j from row j on), for the three q, the V and
    /// M of the instances and edges, random and largest elements, n both V rounded up to 8 and to
    /// 16, with and without VNNI where the processor has it, the layout's blocks above the diagonal
    /// zero as key generation keeps them, and the columns from n on untouched.
    #[test]
    fn products_by_the_lower_layout() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let mut state = 0x6c6f_7765u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u32, 31, 127] {
            let bits = 32 - q.leading_zeros();
            for (rows, v) in [
                (4usize, 5usize),
                (4, 37),
                (5, 120),
                (6, 54),
                (18, 52),
                (19, 149),
                (35, 102),
                (10, 74),
                (38, 108),
            ] {
                for (extreme, round, wide, vnni) in [false, true].into_iter().flat_map(|e| {
                    [
                        (e, 8, false, false),
                        (e, 16, false, false),
                        (e, 8, true, false),
                        (e, 16, true, false),
                        (e, 8, true, true),
                        (e, 16, true, true),
                    ]
                }) {
                    if wide && token.avx512().is_none()
                        || vnni && !token.avx512().is_some_and(|t| t.vnni_on_secrets())
                    {
                        continue;
                    }
                    let n = v.next_multiple_of(round);
                    let mut elem = || {
                        if extreme {
                            (q - 1) as u8
                        } else {
                            (next() % u64::from(q)) as u8
                        }
                    };
                    let k = v.next_multiple_of(4);
                    let width = v.next_multiple_of(16);
                    let tri: Vec<u8> = (0..v * (v + 1) / 2 + 16).map(|_| elem()).collect();
                    // L': entry (r, c) of the symmetric matrix where r ≥ c, its diagonal
                    // halved modulo q, zero above
                    let lower = |r: usize, c: usize| {
                        if r < c {
                            0
                        } else {
                            let x = u32::from(tri[layout::row_start(v, c) + r - c]);
                            if r == c { (x + (x & 1) * q) / 2 } else { x }
                        }
                    };
                    let a: Vec<u8> = (0..rows * width)
                        .map(|x| if x % width < v { elem() } else { 0 })
                        .collect();
                    let mut layout_buf = vec![0u8; k * width];
                    let mut out = vec![0xaau8; rows * width];
                    let mut count = 0;
                    let mut bound = k as u64 * u64::from(q - 1) * u64::from(q - 1);
                    while bound >= 2 * u64::from(q) {
                        bound = u64::from(q) + (bound >> bits);
                        count += 1;
                    }
                    let folds = crate::simd::Folds { q, bits, count };
                    // SAFETY: AVX2 (the token) and AVX-512 F, BW and VL where its token is given,
                    // the triangle padded, the rows `width` ≥ n ≥ k bytes, the layout zero above
                    // its diagonal
                    unsafe {
                        lower_vnni(token, &tri, v, k, width, &mut layout_buf, q as u8);
                        match token.avx512() {
                            Some(t) if wide => avx512::gemm(
                                if vnni { t } else { t.without_vnni() },
                                folds,
                                a.as_ptr(),
                                width,
                                rows,
                                layout_buf.as_ptr(),
                                k / 4,
                                width,
                                n,
                                out.as_mut_ptr(),
                                width,
                                true,
                            ),
                            _ => gemm(
                                folds,
                                a.as_ptr(),
                                width,
                                rows,
                                layout_buf.as_ptr(),
                                k / 4,
                                width,
                                n,
                                out.as_mut_ptr(),
                                width,
                                true,
                            ),
                        }
                    }
                    for i in 0..rows {
                        for j in 0..v {
                            let sum: u32 = (0..v)
                                .map(|e| u32::from(a[i * width + e]) * lower(e, j))
                                .sum();
                            assert_eq!(
                                u32::from(out[i * width + j]),
                                sum % q,
                                "q {q} v {v} rows {rows} n {n} AVX-512 {wide} VNNI {vnni}"
                            );
                        }
                        assert!(
                            out[i * width + n..(i + 1) * width]
                                .iter()
                                .all(|&x| x == 0xaa),
                            "q {q} v {v} rows {rows} n {n}: columns from n written"
                        );
                    }
                }
            }
        }
    }

    /// [`lower_vnni3`] of a triangle of ring elements against [`lower_vnni`] of each of its
    /// coefficient planes (both halving the diagonal modulo q), at every entry in rows and columns
    /// below V, zero above the diagonal (the blocks there never written), and the columns from k on
    /// untouched, for the V of the ℓ = 3 instances and edges, both q. Only where the processor has
    /// AVX2.
    #[test]
    fn lower_three_planes_at_once() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let mut state = 0x6c33_7061u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [31u8, 127] {
            for v in [5usize, 6, 7, 8, 52, 55, 66, 74, 76, 82, 102, 108] {
                let k = v.next_multiple_of(4);
                let cols = v.next_multiple_of(8);
                let tri = v * (v + 1) / 2;
                let mut aos: Vec<u8> = (0..3 * tri)
                    .map(|_| (next() % u64::from(q)) as u8)
                    .collect();
                aos.resize(3 * tri + 32, 0);
                let plane = k * cols;
                let mut three = vec![0u8; 3 * plane];
                // SAFETY: AVX2 (the token), the triangle padded by 32 bytes
                unsafe { lower_vnni3(token, &aos, v, k, cols, &mut three, plane, q) };
                for t in 0..3 {
                    let mut coeffs: Vec<u8> =
                        aos[..3 * tri].iter().skip(t).step_by(3).copied().collect();
                    coeffs.resize(tri + 16, 0);
                    let mut one = vec![0u8; plane];
                    // SAFETY: AVX2 (the token), the plane's triangle padded by 16 bytes
                    unsafe { lower_vnni(token, &coeffs, v, k, cols, &mut one, q) };
                    for r in 0..k {
                        for c in 0..cols {
                            let at = (r / 4) * cols * 4 + c * 4 + r % 4;
                            if r < v && c < v {
                                assert_eq!(
                                    three[t * plane + at],
                                    one[at],
                                    "v {v} q {q} plane {t} ({r}, {c})"
                                );
                            }
                            // above the diagonal, and the columns from k on: never written
                            if r < c {
                                assert_eq!(three[t * plane + at], 0, "v {v} q {q} ({r}, {c})");
                                assert_eq!(one[at], 0, "v {v} q {q} one ({r}, {c})");
                            }
                        }
                    }
                }
            }
        }
    }

    /// [`symmetric_vnni3`] of a triangle of ring elements against [`symmetric_vnni`] of each of its
    /// coefficient planes, at every entry in rows and columns below V (the others are bytes of no
    /// meaning in both), for the V of the ℓ = 3 instances and edges (V not a multiple of 4), and
    /// the columns from k on untouched. Only where the processor has AVX2.
    #[test]
    fn three_planes_at_once() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let mut state = 0x7468_7265u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for v in [5usize, 6, 7, 8, 52, 55, 66, 74, 102] {
            let k = v.next_multiple_of(4);
            let cols = v.next_multiple_of(8);
            let tri = v * (v + 1) / 2;
            let mut aos: Vec<u8> = (0..3 * tri).map(|_| (next() % 127) as u8).collect();
            aos.resize(3 * tri + 32, 0);
            let plane = k * cols;
            let mut three = vec![0xa5u8; 3 * plane];
            // SAFETY: AVX2 (the token), the triangle padded by 32 bytes
            unsafe { symmetric_vnni3(token, &aos, v, k, cols, &mut three, plane) };
            for t in 0..3 {
                let mut coeffs: Vec<u8> =
                    aos[..3 * tri].iter().skip(t).step_by(3).copied().collect();
                coeffs.resize(tri + 16, 0);
                let mut one = vec![0xa5u8; plane];
                // SAFETY: AVX2 (the token), the plane's triangle padded by 16 bytes
                unsafe { symmetric_vnni(token, &coeffs, v, k, cols, &mut one) };
                for r in 0..k {
                    for c in 0..cols {
                        let at = (r / 4) * cols * 4 + c * 4 + r % 4;
                        if (r < v && c < v) || c >= k {
                            assert_eq!(
                                three[t * plane + at],
                                one[at],
                                "v {v} plane {t} ({r}, {c})"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The system of every ℓ = 3 instance against [`crate::qr::sign_system`], on pseudorandom S'
    /// and y and on q − 1 everywhere, by the AVX2 kernels and by those of AVX-512 where the
    /// processor has it.
    #[test]
    fn systems_agree_with_the_dot_products() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for params in Params::ALL.iter().filter(|p| p.ell() == 3) {
            for extreme in [false, true] {
                let field = Field::new(params);
                let q = params.q() as u64;
                let mut elem = || {
                    if extreme {
                        (q - 1) as u8
                    } else {
                        (next() % q) as u8
                    }
                };
                let s: Vec<u8> = (0..params.n2()).map(|_| elem()).collect();
                let y: Vec<u8> = (0..params.v()).map(|_| elem()).collect();
                let seed_pk = [7u8; SEED_PK_BYTES];
                let m = params.m();
                let zs = crate::qr::column_phis(&field, params, &s);
                let (mut l0, mut u0) = (vec![0u8; m * m], vec![0u8; m]);
                crate::qr::sign_system(params, &seed_pk, &zs, &y, &mut l0, &mut u0);
                for t in [token, token.without_vnni(), token.without_avx512()] {
                    let (mut l1, mut u1) = (vec![0u8; m * m], vec![0u8; m]);
                    sign_system(t, params, &seed_pk, &s, &y, &mut l1, &mut u1);
                    let which = match t.avx512() {
                        Some(t512) if t512.vnni_on_secrets() => "AVX-512 VNNI",
                        Some(_) => "AVX-512",
                        None => "AVX2",
                    };
                    assert_eq!(
                        u0,
                        u1,
                        "u of {} ({which}, extreme {extreme})",
                        params.name()
                    );
                    assert_eq!(
                        l0,
                        l1,
                        "L of {} ({which}, extreme {extreme})",
                        params.name()
                    );
                }
            }
        }
    }
}
