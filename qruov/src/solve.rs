//! The linear system `L·x = t − u` of signing (Algorithm 2, lines 10 to 19), in constant time but
//! for the rank of L, which the specification treats as observable (Appendix A).
//!
//! [`Echelon::new`] brings `[L | I]` to row echelon form `[U | T]` with `T·L = U`: a pivot search
//! that examines every candidate row, masked row operations, and inverses by exponentiation, so
//! that the pivot columns stay secret (Appendix A.3). U has its pivots normalized to 1, and its
//! rows from the rank on are zero, so that the same rows of T span the left kernel of L: t is
//! consistent exactly when they annihilate `t − u`. [`Echelon::solve`] substitutes back with the
//! free variables taken from the package's random vector, the first one for the last free
//! column, as `linsys_sample_solution` does. The pivot columns of L do not depend on how the rows
//! are reduced, so the solution is the package's.
//!
//! Signing gives up when the rank is below m − ∆, and at most ∆ columns are then free. While
//! that holds, the pivot of column c lies in rows c − ∆ to c, so the search and the elimination
//! only visit the rows from c − ∆ on. Once more than ∆ columns are free the result is wrong, but
//! the count of free columns, which decides the failure, is exact up to that point.

use alloc::vec;

use side_channel_toolkit::{ctgrind, wipe};

use crate::field::{Field, splat};
use crate::simd::dispatched;

/// All ones if `x != 0`, for `x < 2^31`. The input and the mask pass through optimization
/// barriers (`black_box`), so that the compiler cannot tell the mask is 0 or all ones and turn the
/// masked selections that use it into branches, as LLVM did on the pivot count here without them
/// (AArch64, rustc 1.100.1), and on quadric-mayo's echelon form.
#[inline(always)]
fn nonzero(x: u32) -> u32 {
    let x = core::hint::black_box(x);
    core::hint::black_box(0u32.wrapping_sub(x.wrapping_neg() >> 31))
}

/// All ones if `a == b`, behind barriers as [`nonzero`].
#[inline(always)]
fn equal(a: u32, b: u32) -> u32 {
    core::hint::black_box(!nonzero(a ^ b))
}

/// All ones if `a < b`, for `a, b < 2^31`, behind barriers as [`nonzero`].
#[inline(always)]
fn less(a: u32, b: u32) -> u32 {
    let d = core::hint::black_box(a.wrapping_sub(b));
    core::hint::black_box(0u32.wrapping_sub(d >> 31))
}

/// The lanes of the portable row operations: the multiplier and the masks come from memory
/// ([`splat`]).
const LANES: usize = 16;

/// The row operations of the elimination, on rows of a length that is a multiple of 32 from a
/// start that is too. The defaults are portable code that the compiler vectorizes, and the secrets
/// (the multiplier, the masks) come from memory ([`splat`]), so that no secret is moved into a
/// vector register by `FMOV` (general) on AArch64.
pub(crate) trait RowOps: Copy {
    /// `p ← p | (x & take)`.
    #[inline(always)]
    fn or_masked(self, p: &mut [u8], x: &[u8], take: u8) {
        let take: [u8; LANES] = splat(take);
        for (pc, xc) in p.chunks_mut(LANES).zip(x.chunks(LANES)) {
            for ((p, &x), &t) in pc.iter_mut().zip(xc).zip(&take) {
                *p |= x & t;
            }
        }
    }

    /// `p ← p + (x & take)`, elementwise modulo q.
    #[inline(always)]
    fn add_masked(self, field: &Field, p: &mut [u8], x: &[u8], take: u8) {
        let take: [u8; LANES] = splat(take);
        for (pc, xc) in p.chunks_mut(LANES).zip(x.chunks(LANES)) {
            for ((p, &x), &t) in pc.iter_mut().zip(xc).zip(&take) {
                *p = field.reduce_small(u16::from(*p) + u16::from(x & t));
            }
        }
    }

    /// `p ← inv·p`, elementwise modulo q.
    #[inline(always)]
    fn scale(self, field: &Field, p: &mut [u8], inv: u8) {
        let inv: [u16; LANES] = splat(u16::from(inv));
        for pc in p.chunks_mut(LANES) {
            for (p, &i) in pc.iter_mut().zip(&inv) {
                *p = field.reduce_small(u16::from(*p) * i);
            }
        }
    }

    /// `x ← x + f·p` (f = q − x_c on the rows below the pivot, q elsewhere), or `x ← p` where
    /// `here`.
    #[inline(always)]
    fn eliminate(self, field: &Field, x: &mut [u8], p: &[u8], f: u16, here: u8) {
        let f: [u16; LANES] = splat(f);
        let here: [u8; LANES] = splat(here);
        for (xc, pc) in x.chunks_mut(LANES).zip(p.chunks(LANES)) {
            for (((x, &p), &f), &h) in xc.iter_mut().zip(pc).zip(&f).zip(&here) {
                // below q², f being at most q
                let eliminated = field.reduce_small(u16::from(*x) + f * u16::from(p));
                *x = (eliminated & !h) | (p & h);
            }
        }
    }
}

impl RowOps for crate::simd::Portable {}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl RowOps for crate::simd::Neon {}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl RowOps for crate::simd::NeonDot {}

/// AVX2, 32 bytes at a time: the masked operations on bytes (`VPAND`, `VPOR`, `VPADDB`, the
/// reduction by `VPSUBB` and `VPMINUB`), the products in 16-bit lanes: `x + f·p` by `VPMADDUBSW`
/// on x and p interleaved byte by byte against the pair (1, f) (at most 126 + 127·126 < 2^15),
/// `inv·p` against (inv, 0), each folded twice and reduced by `VPMINUW`, packed by `VPACKUSWB`
/// (whose order of the lanes is that of the interleaving).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_cvtsi32_si128, _mm256_add_epi8, _mm256_add_epi16, _mm256_and_si256,
        _mm256_andnot_si256, _mm256_loadu_si256, _mm256_maddubs_epi16, _mm256_min_epu8,
        _mm256_min_epu16, _mm256_or_si256, _mm256_packus_epi16, _mm256_set1_epi8,
        _mm256_set1_epi16, _mm256_setzero_si256, _mm256_srl_epi16, _mm256_storeu_si256,
        _mm256_sub_epi8, _mm256_sub_epi16, _mm256_unpackhi_epi8, _mm256_unpacklo_epi8,
    };

    use super::{Field, RowOps};
    use crate::simd::Avx2;

    /// `y mod q` for 16-bit lanes of at most 126 + 127·126 = 16,128: two folds leave at most q
    /// (127 + 126 = 253, then at most 127, and for q = 31 and 7 one fold leaves less than 2q), a
    /// subtraction where it does not wrap reduces below q.
    #[inline(always)]
    unsafe fn reduce(y: __m256i, q: __m256i, shift: __m128i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe {
            let y = _mm256_add_epi16(_mm256_and_si256(y, q), _mm256_srl_epi16(y, shift));
            let y = _mm256_add_epi16(_mm256_and_si256(y, q), _mm256_srl_epi16(y, shift));
            _mm256_min_epu16(y, _mm256_sub_epi16(y, q))
        }
    }

    /// `x·w.0 + p·w.1` modulo q for the 32 bytes of x and p, w the pair as a 16-bit lane.
    #[inline(always)]
    unsafe fn combine(x: __m256i, p: __m256i, w: __m256i, q: __m256i, shift: __m128i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe {
            let lo = _mm256_maddubs_epi16(_mm256_unpacklo_epi8(x, p), w);
            let hi = _mm256_maddubs_epi16(_mm256_unpackhi_epi8(x, p), w);
            _mm256_packus_epi16(reduce(lo, q, shift), reduce(hi, q, shift))
        }
    }

    impl RowOps for Avx2 {
        #[inline(always)]
        fn or_masked(self, p: &mut [u8], x: &[u8], take: u8) {
            assert!(p.len().is_multiple_of(32) && x.len() >= p.len());
            // SAFETY: the token proves AVX2, and every load and store is of 32 bytes below the
            // length of p, a multiple of 32, which x has at least.
            unsafe {
                let t = _mm256_set1_epi8(take as i8);
                for k in (0..p.len()).step_by(32) {
                    let pk = p.as_mut_ptr().add(k);
                    let xv = _mm256_loadu_si256(x.as_ptr().add(k).cast());
                    let v = _mm256_or_si256(_mm256_loadu_si256(pk.cast()), _mm256_and_si256(xv, t));
                    _mm256_storeu_si256(pk.cast(), v);
                }
            }
        }

        #[inline(always)]
        fn add_masked(self, field: &Field, p: &mut [u8], x: &[u8], take: u8) {
            assert!(p.len().is_multiple_of(32) && x.len() >= p.len());
            // SAFETY: as in `or_masked`.
            unsafe {
                let t = _mm256_set1_epi8(take as i8);
                let q = _mm256_set1_epi8(field.q() as i8);
                for k in (0..p.len()).step_by(32) {
                    let pk = p.as_mut_ptr().add(k);
                    let xv = _mm256_loadu_si256(x.as_ptr().add(k).cast());
                    let s = _mm256_add_epi8(_mm256_loadu_si256(pk.cast()), _mm256_and_si256(xv, t));
                    _mm256_storeu_si256(pk.cast(), _mm256_min_epu8(s, _mm256_sub_epi8(s, q)));
                }
            }
        }

        #[inline(always)]
        fn scale(self, field: &Field, p: &mut [u8], inv: u8) {
            assert!(p.len().is_multiple_of(32));
            // SAFETY: as in `or_masked`.
            unsafe {
                let q = _mm256_set1_epi16(field.q() as i16);
                let shift = _mm_cvtsi32_si128(field.bits() as i32);
                let w = _mm256_set1_epi16(i16::from(inv));
                let zero = _mm256_setzero_si256();
                for k in (0..p.len()).step_by(32) {
                    let pk = p.as_mut_ptr().add(k);
                    let v = combine(_mm256_loadu_si256(pk.cast()), zero, w, q, shift);
                    _mm256_storeu_si256(pk.cast(), v);
                }
            }
        }

        #[inline(always)]
        fn eliminate(self, field: &Field, x: &mut [u8], p: &[u8], f: u16, here: u8) {
            assert!(x.len().is_multiple_of(32) && p.len() >= x.len());
            // SAFETY: as in `or_masked`.
            unsafe {
                let q = _mm256_set1_epi16(field.q() as i16);
                let shift = _mm_cvtsi32_si128(field.bits() as i32);
                // (1, f): f at most q ≤ 127, a signed byte
                let w = _mm256_set1_epi16((1 | (f << 8)) as i16);
                let h = _mm256_set1_epi8(here as i8);
                for k in (0..x.len()).step_by(32) {
                    let xk = x.as_mut_ptr().add(k);
                    let pv = _mm256_loadu_si256(p.as_ptr().add(k).cast());
                    let e = combine(_mm256_loadu_si256(xk.cast()), pv, w, q, shift);
                    let v = _mm256_or_si256(_mm256_andnot_si256(h, e), _mm256_and_si256(h, pv));
                    _mm256_storeu_si256(xk.cast(), v);
                }
            }
        }
    }

    /// The row operations of the AVX-512 backend: those of AVX2, compiled into its entry points.
    impl RowOps for crate::simd::Avx512 {
        #[inline(always)]
        fn or_masked(self, p: &mut [u8], x: &[u8], take: u8) {
            Avx2(self.0.avx2()).or_masked(p, x, take);
        }

        #[inline(always)]
        fn add_masked(self, field: &Field, p: &mut [u8], x: &[u8], take: u8) {
            Avx2(self.0.avx2()).add_masked(field, p, x, take);
        }

        #[inline(always)]
        fn scale(self, field: &Field, p: &mut [u8], inv: u8) {
            Avx2(self.0.avx2()).scale(field, p, inv);
        }

        #[inline(always)]
        fn eliminate(self, field: &Field, x: &mut [u8], p: &[u8], f: u16, here: u8) {
            Avx2(self.0.avx2()).eliminate(field, x, p, f, here);
        }
    }

    /// The row operations of the AVX-512 backend with VNNI: those of AVX2 again (no dot product
    /// in them).
    #[cfg(not(feature = "constant-time"))]
    impl RowOps for crate::simd::Avx512Vnni {
        #[inline(always)]
        fn or_masked(self, p: &mut [u8], x: &[u8], take: u8) {
            Avx2(self.0.avx2()).or_masked(p, x, take);
        }

        #[inline(always)]
        fn add_masked(self, field: &Field, p: &mut [u8], x: &[u8], take: u8) {
            Avx2(self.0.avx2()).add_masked(field, p, x, take);
        }

        #[inline(always)]
        fn scale(self, field: &Field, p: &mut [u8], inv: u8) {
            Avx2(self.0.avx2()).scale(field, p, inv);
        }

        #[inline(always)]
        fn eliminate(self, field: &Field, x: &mut [u8], p: &[u8], f: u16, here: u8) {
            Avx2(self.0.avx2()).eliminate(field, x, p, f, here);
        }
    }
}

/// The elimination of the m rows of `rows` (`stride` bytes apart, a multiple of 32, the first m
/// columns those of L and the others carried along) to row echelon form, in place: for each
/// column c, row k (the rows with a pivot so far) gathered from the rows where it can be, the
/// later rows with a nonzero entry in column c added to it while its entry there is zero, the
/// pivot normalized to 1, and the rows after it cleared in column c. The rows from k on are zero
/// before column c, so each operation starts at column c rounded down to 32. The pivots of the
/// columns (all ones where there is one) and their rows go to `pivot` and `pivot_row`, and the
/// number of columns without a pivot is returned, secret.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn echelon_with<D: RowOps>(
    ops: D,
    field: &Field,
    rows: &mut [u8],
    m: usize,
    stride: usize,
    delta: usize,
    pivot: &mut [u32],
    pivot_row: &mut [u32],
    piv: &mut [u8],
) -> u32 {
    assert!(
        stride.is_multiple_of(32) && stride > m && rows.len() >= m * stride && piv.len() == stride
    );
    // the rows with a pivot so far, and the columns without one
    let mut k = 0u32;
    let mut free = 0u32;
    let q = field.q();
    for c in 0..m {
        let lo = c.saturating_sub(delta);
        let from = c / 32 * 32;
        let row = |r: usize| r * stride + from..(r + 1) * stride;
        // row k, gathered from the rows where it can be
        piv[from..].fill(0);
        for r in lo..=c {
            let take = equal(r as u32, k) as u8;
            ops.or_masked(&mut piv[from..], &rows[row(r)], take);
        }
        // add each later row with a nonzero entry in column c while the pivot is zero
        for r in lo + 1..m {
            let x = &rows[row(r)];
            let take =
                less(k, r as u32) & !nonzero(u32::from(piv[c])) & nonzero(u32::from(x[c - from]));
            ops.add_masked(field, &mut piv[from..], x, take as u8);
        }
        let has = nonzero(u32::from(piv[c]));
        // normalized: the pivot becomes 1 (and a zero row stays zero)
        let inv = field.inv(piv[c]);
        ops.scale(field, &mut piv[from..], inv);
        // row k becomes the pivot row, the rows after it lose their entry in column c
        for r in lo..m {
            let x = &mut rows[row(r)];
            let here = equal(r as u32, k) & has;
            let below = less(k, r as u32);
            let f = (q - u32::from(x[c - from] & below as u8)) as u16;
            ops.eliminate(field, x, &piv[from..], f, here as u8);
        }
        pivot[c] = has;
        pivot_row[c] = k & has;
        k += has & 1;
        free += !has & 1;
    }
    free
}

dispatched! {
    /// [`echelon_with`] with the backend `simd`.
    #[allow(clippy::too_many_arguments)]
    fn echelon_of(
        field: &Field,
        rows: &mut [u8],
        m: usize,
        stride: usize,
        delta: usize,
        pivot: &mut [u32],
        pivot_row: &mut [u32],
        piv: &mut [u8],
    ) -> u32 => echelon_with
}

/// The length of a row of `cols` elements in the elimination: a multiple of 32.
const fn row_stride(cols: usize) -> usize {
    cols.div_ceil(32) * 32
}

/// The solution of `L·x = b` (L m × m, row by row) when L has rank m, in constant time: the row
/// echelon form of `[L | b]` by the elimination of [`Echelon::new`] on m + 1 columns rather than
/// 2m, and from column c on rather than all, then back substitution, the pivot of row i being in
/// column i. `None` when the rank is below m, which is declassified (`ctgrind`) as in
/// [`Echelon::new`]: signing then takes [`Echelon`], which also gives the kernel and the free
/// variables.
pub(crate) fn solve_full_rank(
    field: Field,
    l: &[u8],
    b: &[u8],
    m: usize,
    delta: usize,
) -> Option<wipe::SecretVec<u8>> {
    let stride = row_stride(m + 1);
    let mut rows = wipe::SecretVec::from_vec(vec![0u8; m * stride]);
    for (r, row) in rows.chunks_exact_mut(stride).enumerate() {
        row[..m].copy_from_slice(&l[r * m..(r + 1) * m]);
        row[m] = b[r];
    }
    let mut pivot = wipe::SecretVec::from_vec(vec![0u32; m]);
    let mut pivot_row = wipe::SecretVec::from_vec(vec![0u32; m]);
    let mut piv = wipe::SecretVec::from_vec(vec![0u8; stride]);
    let free = echelon_of(
        field.simd(),
        &field,
        &mut rows,
        m,
        stride,
        delta,
        &mut pivot,
        &mut pivot_row,
        &mut piv,
    );
    if ctgrind::declassify(free) != 0 {
        return None;
    }
    // x_i = b'_i − Σ_(j > i) U_ij·x_j from the last row up: U is 1 at (i, i) and 0 before, and
    // x is still 0 from i down. Scalar code on secrets, so the reductions end in
    // side-channel-toolkit's masks ([`Field::reduce16_opaque`]): with `Field::sub` LLVM branched
    // on the sign bit here (`TBNZ` for aarch64-unknown-linux-gnu, rustc 1.100, CI's Memcheck).
    let mut x = wipe::SecretVec::from_vec(vec![0u8; m]);
    for i in (0..m).rev() {
        let row = &rows[i * stride..][..m + 1];
        let s = field.reduce_opaque(field.dot(&row[..m], &x));
        x[i] = field.reduce16_opaque(u32::from(row[m]) + field.q() - u32::from(s));
    }
    Some(x)
}

/// The row echelon form of `[L | I]` and what signing needs of it.
pub(crate) struct Echelon {
    field: Field,
    m: usize,
    /// The length of a row of `rows`.
    stride: usize,
    /// `[U | T]`, m rows of 2m elements (and zeros up to the stride).
    rows: wipe::SecretVec<u8>,
    /// For each column of L, all ones if it has a pivot.
    pivot: wipe::SecretVec<u32>,
    /// For each column with a pivot, the row of that pivot.
    pivot_row: wipe::SecretVec<u32>,
    /// The rank of L, public.
    rank: usize,
}

impl Echelon {
    /// The echelon form of L (m × m, row by row), or `None` if its rank is below m − ∆. The rank
    /// is declassified (`ctgrind`).
    pub(crate) fn new(field: Field, l: &[u8], m: usize, delta: usize) -> Option<Self> {
        let stride = row_stride(2 * m);
        let mut rows = wipe::SecretVec::from_vec(vec![0u8; m * stride]);
        for (r, row) in rows.chunks_exact_mut(stride).enumerate() {
            row[..m].copy_from_slice(&l[r * m..(r + 1) * m]);
            row[m + r] = 1;
        }
        let mut pivot = wipe::SecretVec::from_vec(vec![0u32; m]);
        let mut pivot_row = wipe::SecretVec::from_vec(vec![0u32; m]);
        let mut piv = wipe::SecretVec::from_vec(vec![0u8; stride]);
        let free = echelon_of(
            field.simd(),
            &field,
            &mut rows,
            m,
            stride,
            delta,
            &mut pivot,
            &mut pivot_row,
            &mut piv,
        );
        let failed = ctgrind::declassify(less(delta as u32, free) & 1) == 1;
        if failed {
            return None;
        }
        let rank = m - ctgrind::declassify(free) as usize;
        Some(Self {
            field,
            m,
            stride,
            rows,
            pivot,
            pivot_row,
            rank,
        })
    }

    /// The rank of L.
    #[cfg(test)]
    pub(crate) fn rank(&self) -> usize {
        self.rank
    }

    /// Row r of T.
    fn t_row(&self, r: usize) -> &[u8] {
        &self.rows[r * self.stride + self.m..r * self.stride + 2 * self.m]
    }

    /// The products of the rows of T that span the left kernel of L with `v`.
    pub(crate) fn kernel_products(&self, v: &[u8]) -> wipe::SecretVec<u8> {
        wipe::SecretVec::from_vec(
            (self.rank..self.m)
                .map(|r| self.field.reduce(self.field.dot(self.t_row(r), v)))
                .collect(),
        )
    }

    /// Whether `L·x = t − u` has a solution, given the kernel products of u. The answer is
    /// declassified: for t uniform, as the hash of a salt, it is true with probability
    /// q^−(m − rank) whatever L and u are, so the number of salts tried tells only the rank.
    pub(crate) fn is_consistent(&self, t: &[u8], ku: &[u8]) -> bool {
        if self.rank == self.m {
            return true;
        }
        let mut diff = 0u32;
        for (r, &b) in (self.rank..self.m).zip(ku) {
            let a = self.field.reduce(self.field.dot(self.t_row(r), t));
            diff |= u32::from(a ^ b);
        }
        ctgrind::declassify(nonzero(diff)) == 0
    }

    /// A solution of `L·x = b`, b consistent: the free columns from the last one take
    /// `free_values[0]`, `free_values[1]`, …, the pivot columns what the rows then require.
    pub(crate) fn solve(&self, b: &[u8], free_values: &[u8], x: &mut [u8]) {
        let (field, m) = (self.field, self.m);
        // the free values, in the columns without a pivot
        let mut later = 0u32;
        for c in (0..m).rev() {
            let is_free = !self.pivot[c];
            let mut value = 0u8;
            // fewer than ∆ + 1 columns are free, but the index is secret: a masked lookup, kept
            // scalar (a vectorized OR would leave its vector register by `FMOV`)
            for (i, &f) in free_values.iter().enumerate().take(m - self.rank) {
                value = core::hint::black_box(value | (f & equal(i as u32, later) as u8));
            }
            x[c] = value & is_free as u8;
            later += is_free & 1;
        }
        // T·b on the rows with a pivot, then back substitution from the last of them
        for i in (0..self.rank).rev() {
            let tb = field.reduce(field.dot(self.t_row(i), b));
            let row = &self.rows[i * self.stride..i * self.stride + m];
            // U is 1 in the pivot column of row i, where x is still 0, and 0 before it
            let value = field.sub(tb, field.reduce(field.dot(row, x)));
            for c in 0..m {
                let here = (self.pivot[c] & equal(self.pivot_row[c], i as u32)) as u8;
                x[c] |= value & here;
            }
        }
    }
}

/// The probes of this module for the repository's `tools/sites` ([`crate::probes`]): the masks of
/// the elimination of signing ([`nonzero`], [`equal`], [`less`]) on secret words read through the
/// probe's pointer. Not [`echelon_with`] as a whole: its rows on the probe's stack, which it indexes
/// by counters that the checker does not bound, make the checker take the whole stack as secret,
/// and its checks of bounds lead it into the panic handler, findings of its model and not of the
/// code (2026-12-17).
#[cfg(all(
    quadric_qruov_probes,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
pub(crate) mod probes {
    use super::{equal, less, nonzero};

    /// [`nonzero`] of the first word, [`equal`] and [`less`] of the first two.
    #[unsafe(no_mangle)]
    pub extern "C" fn quadric_qruov_probe_solve_masks(ab: &[u32; 2], out: &mut [u32; 3]) {
        let (a, b) = (ab[0] & 0x7fff_ffff, ab[1] & 0x7fff_ffff);
        *out = [nonzero(a), equal(a, b), less(a, b)];
    }

    /// The addresses of this module's probes.
    pub(crate) fn keep() -> usize {
        core::hint::black_box(quadric_qruov_probe_solve_masks as *const () as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Params;

    /// The package's `linsys_lu_decompose` and `linsys_sample_solution`, with branches, for
    /// comparison: the rank, the consistency of b, and the solution with the same free values.
    fn reference(
        field: &Field,
        l: &[u8],
        m: usize,
        b: &[u8],
        free: &[u8],
    ) -> (usize, Option<Vec<u8>>) {
        let q = field.q();
        let mut a: Vec<Vec<u8>> = (0..m)
            .map(|r| {
                let mut row = l[r * m..(r + 1) * m].to_vec();
                row.push(b[r]);
                row
            })
            .collect();
        let mut pivots = Vec::new();
        let mut rank = 0;
        for c in 0..m {
            let Some(p) = (rank..m).find(|&r| a[r][c] != 0) else {
                continue;
            };
            a.swap(rank, p);
            let inv = field.inv(a[rank][c]);
            for x in a[rank].iter_mut() {
                *x = field.mul(*x, inv);
            }
            for r in 0..m {
                if r != rank && a[r][c] != 0 {
                    let f = a[r][c];
                    for j in 0..=m {
                        let s =
                            (u32::from(a[r][j]) + (q - u32::from(f)) * u32::from(a[rank][j])) % q;
                        a[r][j] = s as u8;
                    }
                }
            }
            pivots.push(c);
            rank += 1;
        }
        if (rank..m).any(|r| a[r][m] != 0) {
            return (rank, None);
        }
        let mut x = vec![0u8; m];
        let mut f = 0;
        for c in (0..m).rev() {
            if !pivots.contains(&c) {
                x[c] = free[f];
                f += 1;
            }
        }
        for (i, &c) in pivots.iter().enumerate() {
            let mut v = u32::from(a[i][m]);
            for j in 0..m {
                if j != c && !pivots.contains(&j) {
                    v += (q - u32::from(a[i][j])) * u32::from(x[j]);
                }
            }
            x[c] = (v % q) as u8;
        }
        (rank, Some(x))
    }

    /// Random systems of every rank from m down to m − ∆ − 2, consistent and not, against the
    /// reference: the rank, the refusal below m − ∆, the consistency and the solution.
    #[test]
    fn solutions_agree_with_the_reference() {
        let mut state = 0x5eed_5eed_1234_9876u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for params in Params::ALL.iter().step_by(2) {
            let field = Field::new(params);
            let q = u64::from(field.q());
            let delta = params.delta();
            for m in [1usize, 2, 3, 5, 8, 13] {
                for deficit in 0..=(delta + 2).min(m) {
                    for _ in 0..20 {
                        // L of rank m − deficit: random rows, then `deficit` of them replaced by
                        // combinations of the others, at random places
                        let mut l: Vec<u8> = (0..m * m).map(|_| (next() % q) as u8).collect();
                        let mut dependent: Vec<usize> = (0..m).collect();
                        for i in (1..m).rev() {
                            dependent.swap(i, (next() % (i as u64 + 1)) as usize);
                        }
                        dependent.truncate(deficit);
                        for &d in &dependent {
                            let mut row = vec![0u32; m];
                            for r in (0..m).filter(|r| !dependent.contains(r)) {
                                let f = (next() % q) as u32;
                                for j in 0..m {
                                    row[j] += f * u32::from(l[r * m + j]);
                                }
                            }
                            for j in 0..m {
                                l[d * m + j] = (row[j] % field.q()) as u8;
                            }
                        }
                        let free: Vec<u8> = (0..m).map(|_| (next() % q) as u8).collect();
                        let x0: Vec<u8> = (0..m).map(|_| (next() % q) as u8).collect();
                        // b = L·x0 (consistent) or random
                        let consistent_b: Vec<u8> = (0..m)
                            .map(|r| field.reduce(field.dot(&l[r * m..(r + 1) * m], &x0)))
                            .collect();
                        let random_b: Vec<u8> = (0..m).map(|_| (next() % q) as u8).collect();
                        let echelon = Echelon::new(field, &l, m, delta);
                        for b in [&consistent_b, &random_b] {
                            let (rank, expected) = reference(&field, &l, m, b, &free);
                            let direct = solve_full_rank(field, &l, b, m, delta);
                            if rank == m {
                                let x = direct.expect("full rank");
                                assert_eq!(Some(x.to_vec()), expected, "m {m}, full rank");
                            } else {
                                assert!(direct.is_none(), "m {m}, rank {rank}");
                            }
                            if rank + delta < m {
                                assert!(echelon.is_none(), "rank {rank} of {m}");
                                continue;
                            }
                            let e = echelon.as_ref().expect("rank at least m − ∆");
                            assert_eq!(e.rank(), rank);
                            let zero = vec![0u8; m];
                            let ku = e.kernel_products(&zero);
                            assert_eq!(
                                e.is_consistent(b, &ku),
                                expected.is_some(),
                                "m {m}, rank {rank}"
                            );
                            if let Some(expected) = expected {
                                let mut x = vec![0u8; m];
                                e.solve(b, &free, &mut x);
                                assert_eq!(x, expected, "m {m}, rank {rank}");
                            }
                        }
                    }
                }
            }
        }
    }
}
