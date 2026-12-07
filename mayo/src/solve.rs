//! The linear system of an attempt of signing: its echelon form and a solution, in constant time
//! (`generic/echelon_form.h` and `sample_solution` of `arithmetic.c`, the reference's `ref`
//! build).
//!
//! The pivot row of each column is secret, its column is not. The search for it, the copy into
//! place and the elimination below run over every row that a full-rank matrix allows, selecting
//! with masks. The back substitution finds the first non-zero element of each row with masks
//! too. Two bounds come from the reference: the pivot of a column is sought in at most 32 rows
//! past the highest row it can take in a full-rank matrix, and the first non-zero element of row
//! `r` in the columns `r, …, r + ⌊32/(m − r)⌋`, which hold it except with a probability of about
//! $`16^{-32}`$ by the reference's account. Keeping them keeps every output equal to the
//! reference's.

use alloc::vec;
use core::hint::black_box;

use side_channel_toolkit::{ctgrind, wipe};
use zeroize::Zeroize;

use crate::gf16::{self, Masks, madd_masked, x_powers};
use crate::params::Params;

/// The most elements of `r`, `k·o` for MAYO_5.
const KO_MAX: usize = 144;

/// All ones if `a = b`, else zero (`~ct_compare_64`). The top bit of `x | −x` says whether
/// `x ≠ 0`. One barrier sits between that and the shift that spreads the bit, so that the compiler
/// cannot recognize the idiom as a comparison, and another on the mask, so that the code that uses
/// it cannot know it to be 0 or all ones and turn the use into a conditional select on a secret
/// (as LLVM did for AArch64 without it, rustc 1.100.1).
#[inline(always)]
pub(crate) fn eq_mask(a: usize, b: usize) -> u64 {
    let x = (a ^ b) as u64;
    let top = black_box(x | x.wrapping_neg());
    black_box(((!top as i64) >> 63) as u64)
}

/// All ones if `a > b`, else zero (`ct_64_is_greater_than`), for `a, b < 2⁶³`: the sign of
/// `b − a`, spread by an arithmetic shift, with the barriers of [`eq_mask`].
#[inline(always)]
pub(crate) fn gt_mask(a: usize, b: usize) -> u64 {
    let difference = black_box((b as i64).wrapping_sub(a as i64));
    black_box((difference >> 63) as u64)
}

/// Puts the `nrows × ncols` matrix `a`, one element a byte, row by row, in echelon form with
/// leading ones (`EF`). The rows are packed sixteen elements to a word, `W = ⌈ncols/16⌉` words, a
/// constant of the parameter set. For each column, the pivot row accumulates the current row and,
/// while its element in the column is zero, each row below it in the window, it is scaled to a
/// leading one, written to the current row if non-zero, and eliminated from the rows below. On
/// AArch64 the NEON backend takes its place (`neon::echelon_form`), on x86-64 with AVX2 the AVX2
/// backend (`avx2::echelon_form`), and the tests compare each with this.
#[cfg_attr(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ),
    allow(dead_code)
)]
pub(crate) fn echelon_form<const W: usize>(a: &mut [u8], nrows: usize, ncols: usize) {
    debug_assert_eq!(ncols.div_ceil(16), W);
    let mut packed = wipe::Secret::new(vec![[0u64; W]; nrows]);
    for (row, out) in a.chunks_exact(ncols).zip(packed.iter_mut()) {
        for (j, &e) in row.iter().enumerate() {
            out[j / 16] |= u64::from(e) << (4 * (j % 16));
        }
    }
    let mut pivot_row = [0u64; W];
    let mut scaled = [0u64; W];
    // the scaled pivot row times x, x² and x³, for the products of the elimination
    let mut powers = [[0u64; W]; 4];
    // the number of pivots found so far, secret
    let mut current = 0usize;
    for pivot_col in 0..ncols {
        // a full-rank matrix has its pivot of this column between these rows
        let lower = (pivot_col + nrows).saturating_sub(ncols);
        let upper = (nrows - 1).min(pivot_col);
        pivot_row.fill(0);
        let mut pivot = 0u8;
        let mut pivot_is_zero = u64::MAX;
        for row in lower..=(nrows - 1).min(upper + 32) {
            let take = eq_mask(row, current) | (gt_mask(row, current) & pivot_is_zero);
            for (p, &x) in pivot_row.iter_mut().zip(&packed[row]) {
                *p ^= take & x;
            }
            pivot = gf16::element(&pivot_row, pivot_col);
            pivot_is_zero = eq_mask(usize::from(pivot), 0);
        }
        scaled.fill(0);
        madd_masked(
            &mut scaled,
            &x_powers(&pivot_row),
            &Masks::new(gf16::inv(pivot)),
        );
        powers = x_powers(&scaled);
        // the scaled pivot row into the current row, if the pivot is not zero
        for row in lower..=upper {
            let copy = eq_mask(row, current) & !pivot_is_zero;
            for (x, &s) in packed[row].iter_mut().zip(&scaled) {
                *x = (!copy & *x) | (copy & s);
            }
        }
        // the rows below the current one lose their element in the pivot column
        for row in lower..nrows {
            let below = gt_mask(row, current) as u8;
            let e = gf16::element(&packed[row], pivot_col);
            madd_masked(&mut packed[row], &powers, &Masks::new(below & e));
        }
        current += (!pivot_is_zero & 1) as usize;
    }
    for (row, words_of_row) in a.chunks_exact_mut(ncols).zip(packed.iter()) {
        for (j, e) in row.iter_mut().enumerate() {
            *e = gf16::element(words_of_row, j);
        }
    }
    pivot_row.zeroize();
    scaled.zeroize();
    powers.as_flattened_mut().zeroize();
}

/// The bytes `bytes[8i..8i + 8]` as a word, zero past the end of `bytes`.
#[inline(always)]
fn word_of_bytes(bytes: &[u8], i: usize) -> u64 {
    match bytes.get(8 * i..8 * i + 8) {
        Some(full) => u64::from_le_bytes(full.try_into().expect("8 bytes")),
        None => bytes[8 * i..]
            .iter()
            .enumerate()
            .fold(0, |w, (j, &b)| w | u64::from(b) << (8 * j)),
    }
}

/// `y − A r` into the last column of the `m` rows of `a` (`k·o + 1` elements one a byte, the last
/// zero), eight elements at a time: the bytes of a word of a row times those of `r` below them by
/// the bit planes of `r`, spread to masks, the carry-less products (at most seven bits a byte)
/// summed unreduced along the row, the eight sums folded into one and reduced once
/// (`EF_mat_vec_mul` of MAYO-C's NEON backend does it with vector multiplications).
#[cfg_attr(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ),
    allow(dead_code)
)]
pub(crate) fn subtract_a_times_r(a: &mut [u8], y: &[u8], r: &[u8], ko: usize) {
    const LOW_BITS: u64 = 0x0101_0101_0101_0101;
    let words = ko.div_ceil(8);
    // bit b of each element of r spread over its byte, eight elements a word, zero past k·o
    let mut masks = [[0u64; 4]; KO_MAX.div_ceil(8)];
    for (w, mask) in masks.iter_mut().enumerate().take(words) {
        let rw = word_of_bytes(r, w);
        for (b, m) in mask.iter_mut().enumerate() {
            // 0 or 1 a byte, times 255 without a multiplication: no carry crosses a byte
            let bits = (rw >> b) & LOW_BITS;
            *m = (bits << 8).wrapping_sub(bits);
        }
    }
    for (row, &yi) in a.chunks_exact_mut(ko + 1).zip(y) {
        let mut sum = 0u64;
        for (w, mask) in masks.iter().enumerate().take(words) {
            let aw = word_of_bytes(&row[..ko], w);
            sum ^= (aw & mask[0])
                ^ ((aw << 1) & mask[1])
                ^ ((aw << 2) & mask[2])
                ^ ((aw << 3) & mask[3]);
        }
        sum ^= sum >> 32;
        sum ^= sum >> 16;
        sum ^= sum >> 8;
        // the sum has degree at most 6: x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2
        let top = sum & 0x70;
        row[ko] = yi ^ ((sum ^ (top >> 4) ^ (top >> 3)) & 0xf) as u8;
    }
    masks.as_flattened_mut().zeroize();
}

/// A solution `x` of `A x = y` drawn by the randomizer `r` (`sample_solution`, Algorithm 2 of the
/// specification), into `x`, or `false` if `A` has rank below `m`. `a` holds `m` rows of `k·o + 1`
/// elements, the last column free for `y − A r`, `r` holds `k·o` elements and `x` one more, a slot
/// for the last column that the back substitution may visit with a zero factor. `W` is the number
/// of words of a row in the echelon form, `⌈(k·o + 1)/16⌉`.
pub(crate) fn sample_solution<const W: usize>(
    p: &Params,
    a: &mut [u8],
    y: &[u8],
    r: &[u8],
    x: &mut [u8],
) -> bool {
    let (m, ko) = (p.m(), p.k() * p.o());
    let cols = ko + 1;
    debug_assert!(a.len() == m * cols && r.len() == ko && x.len() == ko + 1);
    x[..ko].copy_from_slice(r);
    x[ko] = 0;
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    {
        crate::neon::subtract_a_times_r::<W>(a, y, r, ko);
        crate::neon::echelon_form::<W>(a, m, cols);
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    match crate::avx2::detect() {
        Some(simd) => {
            crate::avx2::subtract_a_times_r(simd, a, y, r, ko);
            crate::avx2::echelon_form(simd, a, m, cols);
        }
        None => {
            subtract_a_times_r(a, y, r, ko);
            echelon_form::<W>(a, m, cols);
        }
    }
    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ),
        all(target_arch = "x86_64", target_feature = "sse2")
    )))]
    {
        subtract_a_times_r(a, y, r, ko);
        echelon_form::<W>(a, m, cols);
    }
    let mut full_rank = 0u8;
    for &e in &a[(m - 1) * cols..][..ko] {
        full_rank |= e;
    }
    // whether an attempt fails is public: the reference marks it so as well
    if ctgrind::declassify(full_rank) == 0 {
        return false;
    }
    // back substitution, the column of each row's leading one secret
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ))]
    crate::neon::back_substitution(a, x, m, ko);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    match crate::avx2::detect() {
        Some(simd) => crate::avx2::back_substitution(simd, a, x, m, ko),
        None => back_substitution(a, x, m, ko),
    }
    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            not(quadric_mayo_backend = "portable")
        ),
        all(target_arch = "x86_64", target_feature = "sse2")
    )))]
    back_substitution(a, x, m, ko);
    true
}

/// The back substitution of [`sample_solution`] on the echelon form `a` (`m` rows of `k·o + 1`
/// elements, one a byte), `x` holding `r`: from the last row up, the column of each row's leading
/// one, secret, is found under masks among `row, …, row + ⌊32/(m − row)⌋`, `x` gains the row's
/// value there, and the rows above lose that value times their element in that column, which
/// changes their last column (`y`). The vector backends do the same on columns transposed once.
#[cfg_attr(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        not(quadric_mayo_backend = "portable")
    ),
    allow(dead_code)
)]
pub(crate) fn back_substitution(a: &mut [u8], x: &mut [u8], m: usize, ko: usize) {
    let cols = ko + 1;
    for row in (0..m).rev() {
        let mut finished = 0u8;
        let col_upper_bound = (row + 32 / (m - row)).min(ko);
        for col in row..=col_upper_bound {
            let correct = (!eq_mask(usize::from(a[row * cols + col]), 0) as u8) & !finished;
            let u = correct & a[row * cols + ko];
            x[col] ^= u;
            // the rows above lose u times their element in this column, eight at a time. The
            // reference also runs over rows from `row` on in the last group of eight, where the
            // echelon form has zeros in this column or the update meets a finished row: the
            // solution is the same.
            for start in (0..row).step_by(8) {
                let len = 8.min(row - start);
                let mut column = 0u64;
                for i in 0..len {
                    column |= u64::from(a[(start + i) * cols + col]) << (8 * i);
                }
                let product = gf16::mul_fx8(u, column);
                for i in 0..len {
                    a[(start + i) * cols + ko] ^= ((product >> (8 * i)) & 0xf) as u8;
                }
            }
            finished |= correct;
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::params::with_shape;

    /// A plain Gaussian elimination with row swaps, independent of `echelon_form`: the solution
    /// with every free variable zero, plus `r`, or `None` below full rank.
    fn solve_plain(a: &[u8], y: &[u8], r: &[u8], m: usize, ko: usize) -> Option<Vec<u8>> {
        let cols = ko + 1;
        let mut b = vec![0u8; m * cols];
        for i in 0..m {
            let mut ar = 0;
            for j in 0..ko {
                b[i * cols + j] = a[i * ko + j];
                ar ^= gf16::mul(a[i * ko + j], r[j]);
            }
            b[i * cols + ko] = y[i] ^ ar;
        }
        let mut pivots = Vec::new();
        let mut row = 0;
        for col in 0..ko {
            let Some(found) = (row..m).find(|&i| b[i * cols + col] != 0) else {
                continue;
            };
            for j in 0..cols {
                b.swap(row * cols + j, found * cols + j);
            }
            let inv = gf16::inv(b[row * cols + col]);
            for j in 0..cols {
                b[row * cols + j] = gf16::mul(b[row * cols + j], inv);
            }
            for i in 0..m {
                let f = b[i * cols + col];
                if i != row && f != 0 {
                    for j in 0..cols {
                        b[i * cols + j] ^= gf16::mul(f, b[row * cols + j]);
                    }
                }
            }
            pivots.push(col);
            row += 1;
            if row == m {
                break;
            }
        }
        if row < m {
            return None;
        }
        let mut x = r.to_vec();
        for (i, &col) in pivots.iter().enumerate() {
            x[col] ^= b[i * cols + ko];
        }
        Some(x)
    }

    #[test]
    fn solutions_agree_with_plain_elimination() {
        let mut rng = StdRng::seed_from_u64(0x6566_0001);
        for &p in Params::ALL {
            let (m, ko) = (p.m(), p.k() * p.o());
            for trial in 0..20 {
                let mut a: Vec<u8> = (0..m * ko).map(|_| rng.random_range(0..16)).collect();
                if trial % 5 == 4 {
                    // rank below m: the last row a copy of the first
                    let first = a[..ko].to_vec();
                    a[(m - 1) * ko..].copy_from_slice(&first);
                }
                let y: Vec<u8> = (0..m).map(|_| rng.random_range(0..16)).collect();
                let r: Vec<u8> = (0..ko).map(|_| rng.random_range(0..16)).collect();
                let mut wide = vec![0u8; m * (ko + 1)];
                for i in 0..m {
                    wide[i * (ko + 1)..][..ko].copy_from_slice(&a[i * ko..][..ko]);
                }
                let mut x = vec![0u8; ko + 1];
                let found = with_shape!(p, [W = row_words] => {
                    sample_solution::<W>(&p, &mut wide, &y, &r, &mut x)
                });
                let expected = solve_plain(&a, &y, &r, m, ko);
                assert_eq!(found, expected.is_some(), "{} trial {trial}", p.name());
                if let Some(e) = expected {
                    assert_eq!(x[..ko], e[..], "{} trial {trial}", p.name());
                    // and it solves the system
                    for i in 0..m {
                        let ax = (0..ko).fold(0, |acc, j| acc ^ gf16::mul(a[i * ko + j], x[j]));
                        assert_eq!(ax, y[i]);
                    }
                }
            }
        }
    }

    #[test]
    fn the_bound_of_r_covers_every_set() {
        assert!(Params::ALL.iter().all(|p| p.k() * p.o() <= KO_MAX));
    }

    #[test]
    fn echelon_form_has_leading_ones() {
        let mut rng = StdRng::seed_from_u64(0x6566_0002);
        let (m, cols) = (64, 66);
        let mut a: Vec<u8> = (0..m * cols).map(|_| rng.random_range(0..16)).collect();
        echelon_form::<5>(&mut a, m, cols);
        let mut last = None;
        for i in 0..m {
            let lead = (0..cols)
                .find(|&j| a[i * cols + j] != 0)
                .expect("full rank");
            assert_eq!(a[i * cols + lead], 1);
            assert!(last.is_none_or(|l| lead > l));
            last = Some(lead);
        }
    }
}
