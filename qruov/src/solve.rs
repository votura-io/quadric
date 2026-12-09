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
use alloc::vec::Vec;

use side_channel_toolkit::{ctgrind, wipe};

use crate::field::{Field, splat};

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

/// The lanes of the row operations: the multiplier and the masks come from memory ([`splat`]).
const LANES: usize = 16;

/// `p ← p | (x & take)`.
fn or_masked(p: &mut [u8], x: &[u8], take: u8) {
    let take: [u8; LANES] = splat(take);
    for (pc, xc) in p.chunks_mut(LANES).zip(x.chunks(LANES)) {
        for ((p, &x), &t) in pc.iter_mut().zip(xc).zip(&take) {
            *p |= x & t;
        }
    }
}

/// `p ← p + (x & take)`, elementwise modulo q.
fn add_masked(field: &Field, p: &mut [u8], x: &[u8], take: u8) {
    let take: [u8; LANES] = splat(take);
    for (pc, xc) in p.chunks_mut(LANES).zip(x.chunks(LANES)) {
        for ((p, &x), &t) in pc.iter_mut().zip(xc).zip(&take) {
            *p = field.reduce_small(u16::from(*p) + u16::from(x & t));
        }
    }
}

/// `p ← inv·p`, elementwise modulo q.
fn scale(field: &Field, p: &mut [u8], inv: u8) {
    let inv: [u16; LANES] = splat(u16::from(inv));
    for pc in p.chunks_mut(LANES) {
        for (p, &i) in pc.iter_mut().zip(&inv) {
            *p = field.reduce_small(u16::from(*p) * i);
        }
    }
}

/// `x ← x + f·p` (f = q − x_c on the rows below the pivot, q elsewhere), or `x ← p` where `here`.
fn eliminate(field: &Field, x: &mut [u8], p: &[u8], f: u16, here: u8) {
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

/// The row echelon form of `[L | I]` and what signing needs of it.
pub(crate) struct Echelon {
    field: Field,
    m: usize,
    /// `[U | T]`, m rows of 2m elements.
    rows: wipe::Secret<Vec<u8>>,
    /// For each column of L, all ones if it has a pivot.
    pivot: wipe::Secret<Vec<u32>>,
    /// For each column with a pivot, the row of that pivot.
    pivot_row: wipe::Secret<Vec<u32>>,
    /// The rank of L, public.
    rank: usize,
}

impl Echelon {
    /// The echelon form of L (m × m, row by row), or `None` if its rank is below m − ∆. The rank
    /// is declassified (`ctgrind`).
    pub(crate) fn new(field: Field, l: &[u8], m: usize, delta: usize) -> Option<Self> {
        let width = 2 * m;
        let mut rows = wipe::Secret::new(vec![0u8; m * width]);
        for (r, row) in rows.chunks_exact_mut(width).enumerate() {
            row[..m].copy_from_slice(&l[r * m..(r + 1) * m]);
            row[m + r] = 1;
        }
        let mut pivot = wipe::Secret::new(vec![0u32; m]);
        let mut pivot_row = wipe::Secret::new(vec![0u32; m]);
        let mut piv = wipe::Secret::new(vec![0u8; width]);
        // the rows with a pivot so far, and the columns without one
        let mut k = 0u32;
        let mut free = 0u32;
        let q = field.q();
        for c in 0..m {
            let lo = c.saturating_sub(delta);
            // row k, gathered from the rows where it can be
            piv.fill(0);
            for r in lo..=c {
                let take = equal(r as u32, k) as u8;
                or_masked(&mut piv, &rows[r * width..(r + 1) * width], take);
            }
            // add each later row with a nonzero entry in column c while the pivot is zero
            for r in lo + 1..m {
                let row = &rows[r * width..(r + 1) * width];
                let take =
                    less(k, r as u32) & !nonzero(u32::from(piv[c])) & nonzero(u32::from(row[c]));
                add_masked(&field, &mut piv, row, take as u8);
            }
            let has = nonzero(u32::from(piv[c]));
            // normalized: the pivot becomes 1 (and a zero row stays zero)
            let inv = field.inv(piv[c]);
            scale(&field, &mut piv, inv);
            // row k becomes the pivot row, the rows after it lose their entry in column c
            for r in lo..m {
                let row = &mut rows[r * width..(r + 1) * width];
                let here = equal(r as u32, k) & has;
                let below = less(k, r as u32);
                let f = (q - u32::from(row[c] & below as u8)) as u16;
                eliminate(&field, row, &piv, f, here as u8);
            }
            pivot[c] = has;
            pivot_row[c] = k & has;
            k += has & 1;
            free += !has & 1;
        }
        let failed = ctgrind::declassify(less(delta as u32, free) & 1) == 1;
        if failed {
            return None;
        }
        let rank = m - ctgrind::declassify(free) as usize;
        Some(Self {
            field,
            m,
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
        &self.rows[r * 2 * self.m + self.m..(r + 1) * 2 * self.m]
    }

    /// The products of the rows of T that span the left kernel of L with `v`.
    pub(crate) fn kernel_products(&self, v: &[u8]) -> wipe::Secret<Vec<u8>> {
        wipe::Secret::new(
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
            let row = &self.rows[i * 2 * m..i * 2 * m + m];
            // U is 1 in the pivot column of row i, where x is still 0, and 0 before it
            let value = field.sub(tb, field.reduce(field.dot(row, x)));
            for c in 0..m {
                let here = (self.pivot[c] & equal(self.pivot_row[c], i as u32)) as u8;
                x[c] |= value & here;
            }
        }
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
