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

use core::hint::black_box;

use side_channel_toolkit::{ctgrind, wipe};
use zeroize::Zeroize;

use crate::gf16::{self, Mults};
use crate::params::Params;

/// The most words of a packed row: `⌈(k·o + 1)/16⌉` for MAYO_5, `⌈145/16⌉`.
const ROW_WORDS_MAX: usize = 10;

/// All ones if `a = b`, else zero (`~ct_compare_64`). The top bit of `x | −x` says whether
/// `x ≠ 0`. One barrier sits between that and the shift that spreads the bit, so that the compiler
/// cannot recognize the idiom as a comparison, and another on the mask, so that the code that uses
/// it cannot know it to be 0 or all ones and turn the use into a conditional select on a secret
/// (as LLVM did for AArch64 without it, rustc 1.100.1).
#[inline(always)]
fn eq_mask(a: usize, b: usize) -> u64 {
    let x = (a ^ b) as u64;
    let top = black_box(x | x.wrapping_neg());
    black_box(((!top as i64) >> 63) as u64)
}

/// All ones if `a > b`, else zero (`ct_64_is_greater_than`), for `a, b < 2⁶³`: the sign of
/// `b − a`, spread by an arithmetic shift, with the barriers of [`eq_mask`].
#[inline(always)]
fn gt_mask(a: usize, b: usize) -> u64 {
    let difference = black_box((b as i64).wrapping_sub(a as i64));
    black_box((difference >> 63) as u64)
}

/// Puts the `nrows × ncols` matrix `a`, one element a byte, row by row, in echelon form with
/// leading ones (`EF`). The rows are packed sixteen elements to a word. For each column, the
/// pivot row accumulates the current row and, while its element in the column is zero, each row
/// below it in the window, it is scaled to a leading one, written to the current row if non-zero,
/// and eliminated from the rows below.
pub(crate) fn echelon_form(a: &mut [u8], nrows: usize, ncols: usize) {
    let words = ncols.div_ceil(16);
    debug_assert!(words <= ROW_WORDS_MAX);
    let mut packed = wipe::Secret::new(vec![0u64; nrows * words]);
    for (row, out) in a.chunks_exact(ncols).zip(packed.chunks_exact_mut(words)) {
        for (j, &e) in row.iter().enumerate() {
            out[j / 16] |= u64::from(e) << (4 * (j % 16));
        }
    }
    let mut pivot_row = [0u64; ROW_WORDS_MAX];
    let mut scaled = [0u64; ROW_WORDS_MAX];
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
            for (p, &x) in pivot_row[..words]
                .iter_mut()
                .zip(&packed[row * words..][..words])
            {
                *p ^= take & x;
            }
            pivot = gf16::element(&pivot_row, pivot_col);
            pivot_is_zero = eq_mask(usize::from(pivot), 0);
        }
        let inverse = Mults::new(gf16::inv(pivot));
        for (s, &p) in scaled[..words].iter_mut().zip(&pivot_row[..words]) {
            *s = gf16::mul_limb(p, &inverse);
        }
        // the scaled pivot row into the current row, if the pivot is not zero
        for row in lower..=upper {
            let copy = eq_mask(row, current) & !pivot_is_zero;
            for (x, &s) in packed[row * words..][..words]
                .iter_mut()
                .zip(&scaled[..words])
            {
                *x = (!copy & *x) | (copy & s);
            }
        }
        // the rows below the current one lose their element in the pivot column
        for row in lower..nrows {
            let below = gt_mask(row, current) as u8;
            let e = gf16::element(&packed[row * words..][..words], pivot_col);
            let factor = Mults::new(below & e);
            for (x, &s) in packed[row * words..][..words]
                .iter_mut()
                .zip(&scaled[..words])
            {
                *x ^= gf16::mul_limb(s, &factor);
            }
        }
        current += (!pivot_is_zero & 1) as usize;
    }
    for (row, words_of_row) in a.chunks_exact_mut(ncols).zip(packed.chunks_exact(words)) {
        for (j, e) in row.iter_mut().enumerate() {
            *e = gf16::element(words_of_row, j);
        }
    }
    pivot_row.zeroize();
    scaled.zeroize();
}

/// A solution `x` of `A x = y` drawn by the randomizer `r` (`sample_solution`, Algorithm 2 of the
/// specification), into `x`, or `false` if `A` has rank below `m`. `a` holds `m` rows of `k·o + 1`
/// elements, the last column free for `y − A r`, `r` holds `k·o` elements and `x` one more, a slot
/// for the last column that the back substitution may visit with a zero factor.
pub(crate) fn sample_solution(p: &Params, a: &mut [u8], y: &[u8], r: &[u8], x: &mut [u8]) -> bool {
    let (m, ko) = (p.m(), p.k() * p.o());
    let cols = ko + 1;
    debug_assert!(a.len() == m * cols && r.len() == ko && x.len() == ko + 1);
    x[..ko].copy_from_slice(r);
    x[ko] = 0;
    // y − A r into the last column
    for (row, &yi) in a.chunks_exact_mut(cols).zip(y) {
        let mut ar = 0u8;
        for (&e, &ri) in row[..ko].iter().zip(r) {
            ar ^= gf16::mul(e, ri);
        }
        row[ko] = yi ^ ar;
    }
    echelon_form(a, m, cols);
    let mut full_rank = 0u8;
    for &e in &a[(m - 1) * cols..][..ko] {
        full_rank |= e;
    }
    // whether an attempt fails is public: the reference marks it so as well
    if ctgrind::declassify(full_rank) == 0 {
        return false;
    }
    // back substitution, the column of each row's leading one secret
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
    true
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng, rngs::StdRng};

    use super::*;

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
        for p in Params::ALL {
            let (m, ko) = (p.m(), p.k() * p.o());
            for trial in 0..20 {
                let mut a: Vec<u8> = (0..m * ko).map(|_| rng.gen_range(0..16)).collect();
                if trial % 5 == 4 {
                    // rank below m: the last row a copy of the first
                    let first = a[..ko].to_vec();
                    a[(m - 1) * ko..].copy_from_slice(&first);
                }
                let y: Vec<u8> = (0..m).map(|_| rng.gen_range(0..16)).collect();
                let r: Vec<u8> = (0..ko).map(|_| rng.gen_range(0..16)).collect();
                let mut wide = vec![0u8; m * (ko + 1)];
                for i in 0..m {
                    wide[i * (ko + 1)..][..ko].copy_from_slice(&a[i * ko..][..ko]);
                }
                let mut x = vec![0u8; ko + 1];
                let found = sample_solution(&p, &mut wide, &y, &r, &mut x);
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
    fn echelon_form_has_leading_ones() {
        let mut rng = StdRng::seed_from_u64(0x6566_0002);
        let (m, cols) = (64, 66);
        let mut a: Vec<u8> = (0..m * cols).map(|_| rng.gen_range(0..16)).collect();
        echelon_form(&mut a, m, cols);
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
