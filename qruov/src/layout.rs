//! The byte layouts of key generation: the coefficients of the public matrices P1 and P2 as they
//! are expanded (ring elements of ℓ coefficients, one after the other) rearranged into planes, one
//! coefficient of every element a plane ([`deinterleave`], [`transposed_planes`]), and a packed
//! upper triangle of a symmetric matrix unfolded into its rows ([`symmetrize`], [`upper_rows`]).
//! They move public bytes (P1, P2 and their evaluations), and [`transpose_square`] a secret
//! product of key generation, by 16 × 16 transposes of bytes (SSE2 on x86-64, NEON on AArch64,
//! scalar code elsewhere): moves and unpacks, whatever the values.

use alloc::vec;

/// The transpose of the 16 × 16 block of bytes whose row r is the 16 bytes at `src(r)` (zeros
/// where it is `None`): row c of the transpose, the bytes of column c, stored at `dst(c)` for
/// every c below `cols`.
///
/// # Safety
/// Each pointer `src` gives is valid for reads of 16 bytes, each that `dst` gives for writes of 16.
#[inline(always)]
pub(crate) unsafe fn transpose_block(
    src: impl Fn(usize) -> Option<*const u8>,
    cols: usize,
    dst: impl Fn(usize) -> *mut u8,
) {
    // SAFETY: the caller's.
    unsafe {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        sse2::transpose(src, cols, dst);
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        neon::transpose(src, cols, dst);
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        {
            let mut rows = [[0u8; 16]; 16];
            for (r, row) in rows.iter_mut().enumerate() {
                if let Some(p) = src(r) {
                    row.copy_from_slice(core::slice::from_raw_parts(p, 16));
                }
            }
            for c in 0..cols {
                let d = core::slice::from_raw_parts_mut(dst(c), 16);
                for (x, row) in d.iter_mut().zip(&rows) {
                    *x = row[c];
                }
            }
        }
    }
}

/// Four rounds of interleaving the halves of pairs of registers, bytes then 2, 4 and 8 bytes:
/// register i of a round pairs registers 2i and 2i + 1 of the round before, for its low half and
/// its high half (`PUNPCKL*`/`PUNPCKH*`, `ZIP1`/`ZIP2`), which after the four rounds leaves
/// column c of the block in register c.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod sse2 {
    use core::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm_setzero_si128, _mm_storeu_si128, _mm_unpackhi_epi8,
        _mm_unpackhi_epi16, _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi8,
        _mm_unpacklo_epi16, _mm_unpacklo_epi32, _mm_unpacklo_epi64,
    };

    /// [`super::transpose_block`].
    ///
    /// # Safety
    /// That of [`super::transpose_block`].
    #[inline(always)]
    pub(super) unsafe fn transpose(
        src: impl Fn(usize) -> Option<*const u8>,
        cols: usize,
        dst: impl Fn(usize) -> *mut u8,
    ) {
        // SAFETY: SSE2 is in the target, and the pointers are the caller's.
        unsafe {
            let r: [__m128i; 16] = core::array::from_fn(|i| match src(i) {
                Some(p) => _mm_loadu_si128(p.cast()),
                None => _mm_setzero_si128(),
            });
            // p[k] columns 0 to 7 of rows 2k and 2k + 1, p[k + 8] columns 8 to 15
            let mut p = r;
            for k in 0..8 {
                p[k] = _mm_unpacklo_epi8(r[2 * k], r[2 * k + 1]);
                p[k + 8] = _mm_unpackhi_epi8(r[2 * k], r[2 * k + 1]);
            }
            // s[4g + m]: columns 4g to 4g + 3, rows 4m to 4m + 3
            let mut s = p;
            for h in 0..2 {
                for m in 0..4 {
                    let (a, b) = (p[8 * h + 2 * m], p[8 * h + 2 * m + 1]);
                    s[8 * h + m] = _mm_unpacklo_epi16(a, b);
                    s[8 * h + 4 + m] = _mm_unpackhi_epi16(a, b);
                }
            }
            // t[4g + 2·sub + n]: columns 4g + 2·sub and the next, rows 8n to 8n + 7
            let mut t = s;
            for g in 0..4 {
                for n in 0..2 {
                    let (a, b) = (s[4 * g + 2 * n], s[4 * g + 2 * n + 1]);
                    t[4 * g + n] = _mm_unpacklo_epi32(a, b);
                    t[4 * g + 2 + n] = _mm_unpackhi_epi32(a, b);
                }
            }
            for g in 0..4 {
                for sub in 0..2 {
                    let (a, b) = (t[4 * g + 2 * sub], t[4 * g + 2 * sub + 1]);
                    let c = 4 * g + 2 * sub;
                    if c < cols {
                        _mm_storeu_si128(dst(c).cast(), _mm_unpacklo_epi64(a, b));
                    }
                    if c + 1 < cols {
                        _mm_storeu_si128(dst(c + 1).cast(), _mm_unpackhi_epi64(a, b));
                    }
                }
            }
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint8x16_t, vdupq_n_u8, vld1q_u8, vreinterpretq_u8_u16, vreinterpretq_u8_u32,
        vreinterpretq_u8_u64, vreinterpretq_u16_u8, vreinterpretq_u32_u8, vreinterpretq_u64_u8,
        vst1q_u8, vzip1q_u8, vzip1q_u16, vzip1q_u32, vzip1q_u64, vzip2q_u8, vzip2q_u16, vzip2q_u32,
        vzip2q_u64,
    };

    /// [`super::transpose_block`]: the rounds of the SSE2 code, `ZIP1` and `ZIP2` for the low and
    /// the high halves.
    ///
    /// # Safety
    /// That of [`super::transpose_block`].
    #[inline(always)]
    pub(super) unsafe fn transpose(
        src: impl Fn(usize) -> Option<*const u8>,
        cols: usize,
        dst: impl Fn(usize) -> *mut u8,
    ) {
        // SAFETY: NEON is in the target, and the pointers are the caller's.
        unsafe {
            let r: [uint8x16_t; 16] = core::array::from_fn(|i| match src(i) {
                Some(p) => vld1q_u8(p),
                None => vdupq_n_u8(0),
            });
            let mut p = r;
            for k in 0..8 {
                p[k] = vzip1q_u8(r[2 * k], r[2 * k + 1]);
                p[k + 8] = vzip2q_u8(r[2 * k], r[2 * k + 1]);
            }
            let mut s = p;
            for h in 0..2 {
                for m in 0..4 {
                    let a = vreinterpretq_u16_u8(p[8 * h + 2 * m]);
                    let b = vreinterpretq_u16_u8(p[8 * h + 2 * m + 1]);
                    s[8 * h + m] = vreinterpretq_u8_u16(vzip1q_u16(a, b));
                    s[8 * h + 4 + m] = vreinterpretq_u8_u16(vzip2q_u16(a, b));
                }
            }
            let mut t = s;
            for g in 0..4 {
                for n in 0..2 {
                    let a = vreinterpretq_u32_u8(s[4 * g + 2 * n]);
                    let b = vreinterpretq_u32_u8(s[4 * g + 2 * n + 1]);
                    t[4 * g + n] = vreinterpretq_u8_u32(vzip1q_u32(a, b));
                    t[4 * g + 2 + n] = vreinterpretq_u8_u32(vzip2q_u32(a, b));
                }
            }
            for g in 0..4 {
                for sub in 0..2 {
                    let a = vreinterpretq_u64_u8(t[4 * g + 2 * sub]);
                    let b = vreinterpretq_u64_u8(t[4 * g + 2 * sub + 1]);
                    let c = 4 * g + 2 * sub;
                    if c < cols {
                        vst1q_u8(dst(c), vreinterpretq_u8_u64(vzip1q_u64(a, b)));
                    }
                    if c + 1 < cols {
                        vst1q_u8(dst(c + 1), vreinterpretq_u8_u64(vzip2q_u64(a, b)));
                    }
                }
            }
        }
    }
}

/// Copies `src` to `dst` (the same length, at least 16) by 16 bytes, the last 16 those ending at
/// the end, which may write again bytes before.
#[inline(always)]
fn copy16(src: &[u8], dst: &mut [u8]) {
    let n = src.len();
    assert!(n >= 16 && dst.len() == n);
    let mut k = 0;
    while k < n {
        let at = k.min(n - 16);
        dst[at..at + 16].copy_from_slice(&src[at..at + 16]);
        k += 16;
    }
}

/// The ℓ coefficient planes of `count` ring elements (ℓ coefficients each, one element after the
/// other in `elems`): plane t at `out[t·stride..]` holds coefficient t of every element. `stride`
/// is at least `count` rounded up to 16, and the planes are written up to that multiple of 16
/// (with bytes of no meaning past `count`). By 16 elements a block: their bytes from each element
/// on, 16 a row, transposed, rows t < ℓ of the transpose the 16 coefficients t.
pub(crate) fn deinterleave(ell: usize, elems: &[u8], count: usize, out: &mut [u8], stride: usize) {
    assert!(ell <= 16 && elems.len() >= count * ell);
    assert!(stride >= count.div_ceil(16) * 16);
    assert!(out.len() >= (ell - 1) * stride + count.div_ceil(16) * 16);
    let mut e = 0;
    if ell == 3 {
        e = deinterleave3(elems, count, out, stride);
    }
    // the last elements and the bytes past the slice, read from a copy
    let mut tail = [0u8; 16 * 16 + 16];
    let o = out.as_mut_ptr();
    while e < count {
        let whole = (e + 15) * ell + 16 <= elems.len();
        let base = if whole {
            elems[e * ell..].as_ptr()
        } else {
            let left = elems.len() - e * ell;
            tail[..left].copy_from_slice(&elems[e * ell..]);
            tail[left..].fill(0);
            tail.as_ptr()
        };
        // SAFETY: row r reads 16 bytes from element e + r: within `elems` when `whole` (its last
        // row ends at (e + 15)·ℓ + 16), within `tail` otherwise (at most 15·ℓ + 16 bytes). Column
        // c < ℓ is stored at c·stride + e, 16 bytes within the plane (stride at least count
        // rounded up to 16).
        unsafe {
            transpose_block(|r| Some(base.add(r * ell)), ell, |c| o.add(c * stride + e));
        }
        e += 16;
    }
}

/// [`deinterleave`] for ℓ = 3 as far as whole blocks go (the elements done are returned): 32
/// elements at a time by `PSHUFB` on AVX2 (each 128-bit lane gathers coefficient t of its 16
/// elements from three loads), 16 by `LD3` on NEON, none elsewhere.
fn deinterleave3(elems: &[u8], count: usize, out: &mut [u8], stride: usize) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::simd::avx2_allowed() {
        // SAFETY: AVX2 is present
        return unsafe { deinterleave3_avx2(elems, count, out, stride) };
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::{vld3q_u8, vst1q_u8};
        let mut e = 0;
        while e + 16 <= count {
            // SAFETY: NEON is in the target, and 48 bytes of 16 elements within `elems`, 16 bytes
            // of each plane within `out` (asserted by the caller).
            unsafe {
                let x = vld3q_u8(elems.as_ptr().add(3 * e));
                vst1q_u8(out.as_mut_ptr().add(e), x.0);
                vst1q_u8(out.as_mut_ptr().add(stride + e), x.1);
                vst1q_u8(out.as_mut_ptr().add(2 * stride + e), x.2);
            }
            e += 16;
        }
        e
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        let _ = (elems, count, out, stride);
        0
    }
}

/// [`deinterleave3`] on AVX2.
///
/// # Safety
/// AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn deinterleave3_avx2(elems: &[u8], count: usize, out: &mut [u8], stride: usize) -> usize {
    use core::arch::x86_64::{
        __m256i, _mm256_loadu2_m128i, _mm256_or_si256, _mm256_setzero_si256, _mm256_shuffle_epi8,
        _mm256_storeu_si256,
    };
    // for plane t, the places of its bytes in each of the three loads of a lane, −1 elsewhere
    const SHUFFLES: [[[i8; 16]; 3]; 3] = [
        [
            [0, 3, 6, 9, 12, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            [-1, -1, -1, -1, -1, -1, 2, 5, 8, 11, 14, -1, -1, -1, -1, -1],
            [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 1, 4, 7, 10, 13],
        ],
        [
            [1, 4, 7, 10, 13, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            [-1, -1, -1, -1, -1, 0, 3, 6, 9, 12, 15, -1, -1, -1, -1, -1],
            [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 2, 5, 8, 11, 14],
        ],
        [
            [2, 5, 8, 11, 14, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            [-1, -1, -1, -1, -1, 1, 4, 7, 10, 13, -1, -1, -1, -1, -1, -1],
            [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 3, 6, 9, 12, 15],
        ],
    ];
    let mut e = 0;
    // SAFETY: AVX2 (this function's feature), and 96 bytes of 32 elements within `elems`, 32
    // bytes of each plane within `out` (asserted by the caller), each shuffle the two copies of a
    // row of `SHUFFLES`.
    unsafe {
        let mut masks = [[_mm256_setzero_si256(); 3]; 3];
        for (mt, st) in masks.iter_mut().zip(&SHUFFLES) {
            for (m, sk) in mt.iter_mut().zip(st) {
                let p = sk.as_ptr().cast();
                *m = _mm256_loadu2_m128i(p, p);
            }
        }
        while e + 32 <= count {
            let base = elems.as_ptr().add(3 * e);
            let loads: [__m256i; 3] = [
                _mm256_loadu2_m128i(base.add(48).cast(), base.cast()),
                _mm256_loadu2_m128i(base.add(64).cast(), base.add(16).cast()),
                _mm256_loadu2_m128i(base.add(80).cast(), base.add(32).cast()),
            ];
            for (t, mt) in masks.iter().enumerate() {
                let v = _mm256_or_si256(
                    _mm256_or_si256(
                        _mm256_shuffle_epi8(loads[0], mt[0]),
                        _mm256_shuffle_epi8(loads[1], mt[1]),
                    ),
                    _mm256_shuffle_epi8(loads[2], mt[2]),
                );
                _mm256_storeu_si256(out.as_mut_ptr().add(t * stride + e).cast(), v);
            }
            e += 32;
        }
    }
    e
}

/// The offset of row i of the packed upper triangle of a V × V matrix: `i·V − i(i − 1)/2`.
pub(crate) const fn row_start(v: usize, i: usize) -> usize {
    i * v - i * i.saturating_sub(1) / 2
}

/// The rows of the symmetric V × V matrix whose upper triangle `packed` holds (row by row, from
/// the diagonal on), into `out`: V rows of `vp` bytes (vp a multiple of 16, at least V), the
/// bytes past column V zero and left as they are. The upper triangle row by row, then each block
/// of 16 × 16 below the diagonal the transpose of its mirror above it, the blocks on the diagonal
/// below their diagonal only.
pub(crate) fn symmetrize(packed: &[u8], v: usize, vp: usize, out: &mut [u8]) {
    symmetrize_at(packed, v, vp, out, vp, 0);
}

/// [`symmetrize`] with row i at `out[i·row + col0..]`, `vp` bytes from there.
pub(crate) fn symmetrize_at(
    packed: &[u8],
    v: usize,
    vp: usize,
    out: &mut [u8],
    row: usize,
    col0: usize,
) {
    assert!(vp.is_multiple_of(16) && vp >= v && v >= 16 && row >= vp);
    assert!(packed.len() >= v * (v + 1) / 2 && out.len() >= (v - 1) * row + col0 + vp);
    let out = &mut out[col0..];
    // the rows from the diagonal on. A row shorter than 16 copies the 16 bytes ending at column V,
    // the bytes before the diagonal among them written again below
    for i in 0..v {
        let end = row_start(v, i) + v - i;
        let len = (v - i).max(16);
        copy16(
            &packed[end - len..end],
            &mut out[i * row + v - len..i * row + v],
        );
    }
    let blocks = v.div_ceil(16);
    let o = out.as_mut_ptr();
    let mut diagonal = [[0u8; 16]; 16];
    let d = diagonal.as_mut_ptr();
    for bi in 0..blocks {
        let rows = (v - 16 * bi).min(16);
        for bj in 0..bi {
            // the mirror block: rows 16·bj on (all of them exist), columns 16·bi on
            // SAFETY: the rows read and written are below V, the columns below vp.
            unsafe {
                transpose_block(
                    |r| Some(o.add((16 * bj + r) * row + 16 * bi).cast_const()),
                    rows,
                    |c| o.add((16 * bi + c) * row + 16 * bj),
                );
            }
        }
        // the block on the diagonal: its transpose, then below its diagonal only
        // SAFETY: as above, the rows read below V, the transpose into `diagonal`.
        unsafe {
            transpose_block(
                |r| (r < rows).then(|| o.add((16 * bi + r) * row + 16 * bi).cast_const()),
                rows,
                |c| d.add(c).cast(),
            );
        }
        // below the diagonal of the block only: 16 bytes merged by a mask, rather than copies of
        // every length (calls of `memcpy`), the bytes past the row's end its own again
        for (r, t) in diagonal.iter().enumerate().take(rows) {
            // SAFETY: 16 bytes of row 16·bi + r < V from column 16·bi, within `out` (asserted),
            // which is written through `o` only
            unsafe { merge_below(o.add((16 * bi + r) * row + 16 * bi), t, r) };
        }
    }
}

/// The rows of the upper triangular V × V matrix whose packed upper triangle `packed` holds (row
/// by row, from the diagonal on), into `out`: V rows of `vp` bytes (vp a multiple of 16, at least
/// V), row i from column i to V, 16 bytes at a time and the 16 ending at column V last, a row
/// shorter than 16 merged by a mask ([`merge_from`]). The bytes before each row's diagonal and past
/// column V are never written: the caller keeps them zero (the rows of L'ᵀ of key generation,
/// whose products start at the diagonal, [`crate::emi`]).
pub(crate) fn upper_rows(packed: &[u8], v: usize, vp: usize, out: &mut [u8]) {
    assert!(vp.is_multiple_of(16) && vp >= v && v >= 16);
    assert!(packed.len() >= v * (v + 1) / 2 && out.len() >= v * vp);
    for i in 0..v {
        let (start, len) = (row_start(v, i), v - i);
        let row = &mut out[i * vp..(i + 1) * vp];
        if len >= 16 {
            copy16(&packed[start..start + len], &mut row[i..v]);
        } else {
            let t = packed[start + len - 16..start + len]
                .first_chunk::<16>()
                .expect("16 bytes");
            // SAFETY: the 16 bytes of the row ending at column V ≥ 16, within it
            unsafe { merge_from(row[v - 16..v].as_mut_ptr(), t, 16 - len) };
        }
    }
}

/// The transpose of the n × n matrix `a` (n rows of `stride` bytes, a multiple of 16, at least n)
/// into `out`, of the same shape, by blocks of 16 × 16 ([`transpose_block`]): the rows of `a` past
/// n read as zeros, so the bytes of `out` past column n in a block are zero, and those past the
/// last block are not written. Moves and unpacks only, for the secret products of key generation
/// too (`Zᵀ + Z`).
pub(crate) fn transpose_square(a: &[u8], n: usize, stride: usize, out: &mut [u8]) {
    assert!(stride.is_multiple_of(16) && stride >= n && n >= 1);
    assert!(a.len() >= n * stride && out.len() >= n * stride);
    let blocks = n.div_ceil(16);
    let (s, o) = (a.as_ptr(), out.as_mut_ptr());
    for bi in 0..blocks {
        for bj in 0..blocks {
            // SAFETY: rows below n of `a` read 16 bytes from column 16·bj < stride, and rows
            // 16·bj + c < n of `out` written 16 bytes from column 16·bi < stride (stride a multiple
            // of 16 at least n), within both slices (asserted)
            unsafe {
                transpose_block(
                    |r| (16 * bi + r < n).then(|| s.add((16 * bi + r) * stride + 16 * bj)),
                    (n - 16 * bj).min(16),
                    |c| o.add((16 * bj + c) * stride + 16 * bi),
                );
            }
        }
    }
}

/// For row r of a block: the masks of the bytes below its diagonal, the first r.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
))]
static BELOW: [[u8; 16]; 16] = {
    let mut m = [[0u8; 16]; 16];
    let mut r = 0;
    while r < 16 {
        let mut c = 0;
        while c < r {
            m[r][c] = 0xff;
            c += 1;
        }
        r += 1;
    }
    m
};

/// The 16 bytes at `d` with their first r taken from `t`.
///
/// # Safety
/// `d` is valid for reads and writes of 16 bytes.
#[inline(always)]
unsafe fn merge_below(d: *mut u8, t: &[u8; 16], r: usize) {
    // SAFETY: the caller's, and the mask is a row of `BELOW`.
    unsafe {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            use core::arch::x86_64::{
                _mm_and_si128, _mm_andnot_si128, _mm_loadu_si128, _mm_or_si128, _mm_storeu_si128,
            };
            let m = _mm_loadu_si128(BELOW[r].as_ptr().cast());
            let x = _mm_loadu_si128(d.cast_const().cast());
            let y = _mm_loadu_si128(t.as_ptr().cast());
            let v = _mm_or_si128(_mm_and_si128(m, y), _mm_andnot_si128(m, x));
            _mm_storeu_si128(d.cast(), v);
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            use core::arch::aarch64::{vbslq_u8, vld1q_u8, vst1q_u8};
            let m = vld1q_u8(BELOW[r].as_ptr());
            vst1q_u8(d, vbslq_u8(m, vld1q_u8(t.as_ptr()), vld1q_u8(d)));
        }
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        {
            let d = &mut *d.cast::<[u8; 16]>();
            d[..r].copy_from_slice(&t[..r]);
        }
    }
}

/// The 16 bytes at `d` with those from r on taken from `t`, the first r kept.
///
/// # Safety
/// `d` is valid for reads and writes of 16 bytes.
#[inline(always)]
unsafe fn merge_from(d: *mut u8, t: &[u8; 16], r: usize) {
    // SAFETY: the caller's, and the mask is a row of `BELOW`.
    unsafe {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            use core::arch::x86_64::{
                _mm_and_si128, _mm_andnot_si128, _mm_loadu_si128, _mm_or_si128, _mm_storeu_si128,
            };
            let m = _mm_loadu_si128(BELOW[r].as_ptr().cast());
            let x = _mm_loadu_si128(d.cast_const().cast());
            let y = _mm_loadu_si128(t.as_ptr().cast());
            let v = _mm_or_si128(_mm_and_si128(m, x), _mm_andnot_si128(m, y));
            _mm_storeu_si128(d.cast(), v);
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            use core::arch::aarch64::{vbslq_u8, vld1q_u8, vst1q_u8};
            let m = vld1q_u8(BELOW[r].as_ptr());
            vst1q_u8(d, vbslq_u8(m, vld1q_u8(d), vld1q_u8(t.as_ptr())));
        }
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(target_arch = "aarch64", target_feature = "neon")
        )))]
        {
            let d = &mut *d.cast::<[u8; 16]>();
            d[r..].copy_from_slice(&t[r..]);
        }
    }
}

/// The ℓ coefficient planes of the transpose of a `rows × cols` matrix of ring elements `a` (row
/// by row, ℓ coefficients an element): plane t (`out[t·cols·width..]`) holds, row j, coefficient
/// t of `a[i][j]` at column i, rows of `width` bytes (a multiple of 16, at least `rows`), zero
/// past column `rows`. `a` as bytes is a matrix of `rows` rows and `cols·ℓ` columns, whose
/// column `j·ℓ + t` is row j of plane t: transposed by blocks of 16 × 16.
pub(crate) fn transposed_planes(
    ell: usize,
    a: &[u8],
    rows: usize,
    cols: usize,
    width: usize,
    out: &mut [u8],
) {
    transposed_planes_at(ell, a, rows, cols, width, out, cols * width, width);
}

/// [`transposed_planes`] with row j of plane t at `out[t·plane + j·row..]` (`width` bytes).
#[allow(clippy::too_many_arguments)]
pub(crate) fn transposed_planes_at(
    ell: usize,
    a: &[u8],
    rows: usize,
    cols: usize,
    width: usize,
    out: &mut [u8],
    plane: usize,
    row: usize,
) {
    let row_bytes = cols * ell;
    assert!(a.len() >= rows * row_bytes && rows >= 1);
    assert!(width.is_multiple_of(16) && width >= rows);
    assert!(out.len() >= (ell - 1) * plane + (cols - 1) * row + width);
    let o = out.as_mut_ptr();
    // the last row of the matrix, read 16 bytes at a time from a copy padded with zeros
    let mut last = vec![0u8; row_bytes + 16];
    last[..row_bytes].copy_from_slice(&a[(rows - 1) * row_bytes..rows * row_bytes]);
    // the place of each column, plane c mod ℓ and row c/ℓ, counted rather than divided
    let mut places = vec![0usize; row_bytes];
    let (mut t, mut j) = (0, 0);
    for place in places.iter_mut() {
        *place = t * plane + j * row;
        t += 1;
        if t == ell {
            t = 0;
            j += 1;
        }
    }
    let mut i0 = 0;
    while i0 < rows {
        // the 16 rows of the band from i0: their starts (the last row's padded copy), none past
        // the matrix
        let starts: [Option<*const u8>; 16] = core::array::from_fn(|r| {
            let i = i0 + r;
            if i + 1 < rows {
                Some(a[i * row_bytes..].as_ptr())
            } else if i + 1 == rows {
                Some(last.as_ptr())
            } else {
                None
            }
        });
        let mut c0 = 0;
        while c0 < row_bytes {
            let take = (row_bytes - c0).min(16);
            // SAFETY: a row before the last reads 16 bytes from column c0 < cols·ℓ, which the next
            // row follows, and the last row reads its copy, padded by 16 bytes. Column c0 + k
            // (k < take, so below cols·ℓ, an index of `places`) is stored in plane (c0 + k) mod ℓ,
            // row (c0 + k)/ℓ < cols, from i0, 16 bytes within the width (asserted).
            unsafe {
                transpose_block(
                    |r| starts[r].map(|p| p.add(c0)),
                    take,
                    |k| o.add(*places.get_unchecked(c0 + k) + i0),
                );
            }
            c0 += 16;
        }
        i0 += 16;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn bytes(n: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect()
    }

    #[test]
    fn blocks_transpose() {
        let b = bytes(256, 1);
        for cols in [1usize, 3, 10, 16] {
            let mut t = [[0xaau8; 16]; 16];
            let p = t.as_mut_ptr();
            // SAFETY: rows of `b` and of `t`
            unsafe {
                transpose_block(
                    |r| (r != 5).then(|| b[16 * r..].as_ptr()),
                    cols,
                    |c| p.add(c).cast(),
                );
            }
            for c in 0..16 {
                for r in 0..16 {
                    let want = match (c < cols, r != 5) {
                        (false, _) => 0xaa,
                        (true, true) => b[16 * r + c],
                        (true, false) => 0,
                    };
                    assert_eq!(t[c][r], want);
                }
            }
        }
    }

    #[test]
    fn layouts_agree_with_their_definitions() {
        for ell in [3usize, 10] {
            for count in [1usize, 15, 16, 17, 1378, 2775] {
                let elems = bytes(count * ell, count as u64);
                let stride = count.div_ceil(16) * 16 + 16;
                let mut out = vec![0u8; ell * stride];
                deinterleave(ell, &elems, count, &mut out, stride);
                for e in 0..count {
                    for t in 0..ell {
                        assert_eq!(out[t * stride + e], elems[e * ell + t]);
                    }
                }
            }
        }
        for v in [16usize, 17, 52, 74, 149] {
            let vp = v.div_ceil(16) * 16;
            let packed = bytes(v * (v + 1) / 2, v as u64);
            let mut out = vec![0u8; v * vp];
            symmetrize(&packed, v, vp, &mut out);
            for i in 0..v {
                for j in 0..vp {
                    let want = match (j < v, i <= j) {
                        (false, _) => 0,
                        (true, true) => packed[row_start(v, i) + j - i],
                        (true, false) => packed[row_start(v, j) + i - j],
                    };
                    assert_eq!(out[i * vp + j], want, "v {v}, ({i}, {j})");
                }
            }
        }
        for ell in [3usize, 10] {
            for (rows, cols) in [(52usize, 18usize), (74, 10), (17, 1), (149, 19)] {
                let width = rows.div_ceil(16) * 16;
                let a = bytes(rows * cols * ell, (rows * cols) as u64);
                let mut out = vec![0xaa; ell * cols * width];
                transposed_planes(ell, &a, rows, cols, width, &mut out);
                for t in 0..ell {
                    for j in 0..cols {
                        for i in 0..width {
                            let want = if i < rows {
                                a[(i * cols + j) * ell + t]
                            } else {
                                0
                            };
                            assert_eq!(out[(t * cols + j) * width + i], want);
                        }
                    }
                }
            }
        }
    }

    /// The rows of the upper triangle from the diagonal on, zero before it and past V (as the
    /// zeros of the buffer, kept), for V around 16 and those of the instances, and the transpose
    /// of a square matrix against the definition, zeros past n in its blocks and the bytes past
    /// the last block untouched, for n around 16 and the M of the instances.
    #[test]
    fn upper_rows_and_transposes() {
        for v in [16usize, 17, 31, 52, 55, 74, 76, 149] {
            let vp = v.div_ceil(16) * 16;
            let packed = bytes(v * (v + 1) / 2, v as u64 + 7);
            let mut out = vec![0u8; v * vp];
            upper_rows(&packed, v, vp, &mut out);
            for i in 0..v {
                for j in 0..vp {
                    let want = if i <= j && j < v {
                        packed[row_start(v, i) + j - i]
                    } else {
                        0
                    };
                    assert_eq!(out[i * vp + j], want, "v {v}, ({i}, {j})");
                }
            }
        }
        for n in [1usize, 6, 15, 16, 17, 18, 32, 35, 38] {
            let stride = n.div_ceil(16) * 16;
            let a = bytes(n * stride, n as u64 + 3);
            let mut out = vec![0xaau8; n * stride];
            transpose_square(&a, n, stride, &mut out);
            for i in 0..n {
                for j in 0..stride {
                    let want = if j < n { a[j * stride + i] } else { 0 };
                    assert_eq!(out[i * stride + j], want, "n {n}, ({i}, {j})");
                }
            }
        }
    }
}
