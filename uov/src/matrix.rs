//! The batched matrix operations of key generation and signing (`parallel_matrix_op.c`,
//! `blas_matrix_ref.c`).
//!
//! Layouts, as in the reference: a *batched* matrix has entries of `m` bytes, entry `e` of
//! which belongs to equation `e`. `P1` (`v × v`) and `P3` (`m × m`) are upper triangular and
//! stored row by row over the upper triangle. `P2` and `S` (`v × m`) are stored row by row.
//! The oil matrix `O` (`v × m`, one element per entry) is stored column by column: `O[k][j]` is
//! byte `j·v + k`.

use side_channel_toolkit::{
    ctgrind,
    wipe::{Scratch, Secret},
};

use crate::{
    gf256::{self, MulTable, madd_table},
    params::Params,
};

/// The byte offset of entry `(i, j)`, `i ≤ j`, of an upper triangular `dim × dim` matrix whose
/// entries have `width` bytes.
#[inline(always)]
pub(crate) const fn tri_offset(i: usize, j: usize, dim: usize, width: usize) -> usize {
    width * (i * dim - i * (i + 1) / 2 + j)
}

/// The multiplication tables of the elements of `values`.
pub(crate) fn tables(values: &[u8]) -> Vec<MulTable> {
    values.iter().map(|&c| MulTable::new(c)).collect()
}

/// `S = P2 + (P1 + P1ᵀ) O`, and with `p3` also `P3 = Upper(Oᵀ (P1 O + P2))`, in the order of
/// `calculate_F2_P3`: `S ← P2 + P1 O`, then `P3`, then `S ← S + P1ᵀ O`. The diagonal of `P1`
/// enters `S` twice and cancels, as `(P1 + P1ᵀ)` has a zero diagonal in characteristic 2.
pub(crate) fn s_and_p3(
    params: &Params,
    p1: &[u8],
    p2: &[u8],
    o: &[u8],
    p3: Option<&mut [u8]>,
) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let o_tables = Secret::new(tables(o));
    let mut s = p2.to_vec();
    // S += P1 O: S[i][j] += Σ_{k ≥ i} P1[i][k] O[k][j]
    for i in 0..v {
        for k in i..v {
            let entry = &p1[tri_offset(i, k, v, m)..][..m];
            let row = &mut s[i * m * m..][..m * m];
            for (j, dst) in row.chunks_exact_mut(m).enumerate() {
                madd_table(dst, entry, &o_tables[j * v + k]);
            }
        }
    }
    if let Some(p3) = p3 {
        upper_ot_times(params, p3, &o_tables, &s);
    }
    // S += P1ᵀ O: S[i][j] += Σ_{k ≤ i} P1[k][i] O[k][j]
    for k in 0..v {
        for i in k..v {
            let entry = &p1[tri_offset(k, i, v, m)..][..m];
            let row = &mut s[i * m * m..][..m * m];
            for (j, dst) in row.chunks_exact_mut(m).enumerate() {
                madd_table(dst, entry, &o_tables[j * v + k]);
            }
        }
    }
    s
}

/// `P3 = Upper(M)` for `M = Oᵀ T`, where `T` is a batched `v × m` matrix:
/// `P3[i][j] = M[i][j] + M[j][i]` above the diagonal and `P3[i][i] = M[i][i]`
/// (`batch_upper_matTr_x_mat`). Rows are processed in order, so every entry above the diagonal
/// is written before the transposed contribution is added to it.
fn upper_ot_times(params: &Params, p3: &mut [u8], o_tables: &[MulTable], t: &[u8]) {
    let (v, m) = (params.v(), params.m());
    let mut row = Scratch::zeroed(m * m);
    for i in 0..m {
        row.fill(0);
        for k in 0..v {
            madd_table(&mut row, &t[k * m * m..][..m * m], &o_tables[i * v + k]);
        }
        for j in 0..i {
            gf256::add(&mut p3[tri_offset(j, i, m, m)..][..m], &row[j * m..][..m]);
        }
        for j in i..m {
            p3[tri_offset(i, j, m, m)..][..m].copy_from_slice(&row[j * m..][..m]);
        }
    }
}

/// `L = vᵀ S` as `m` columns of `m` bytes: byte `j·m + e` is `(vᵀ S_e)_j`, the coefficient of
/// oil variable `j` in equation `e` (`gfmat_prod(mat_l1, S, …, vinegar)`).
pub(crate) fn linear_part(params: &Params, s: &[u8], vinegar: &[u8]) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let mut l = vec![0u8; m * m];
    for (i, &c) in vinegar.iter().enumerate().take(v) {
        gf256::madd(&mut l, &s[i * m * m..][..m * m], c);
    }
    l
}

/// `(vᵀ P1_e v)_e`, the vinegar part of the public map (`batch_quad_trimat_eval`).
pub(crate) fn vinegar_part(params: &Params, p1: &[u8], vinegar: &[u8]) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let vt = Secret::new(tables(vinegar));
    let mut y = vec![0u8; m];
    let mut tmp = Scratch::zeroed(m);
    for i in 0..v {
        tmp.fill(0);
        let row = &p1[tri_offset(i, i, v, m)..][..(v - i) * m];
        gf256::dot_entries(&mut tmp, row, &vt[i..v]);
        madd_table(&mut y, &tmp, &vt[i]);
    }
    y
}

/// Solves `A x = b` for the `m × m` matrix `A[e][j] = l[j·m + e]` with the Gaussian
/// elimination of the reference (`gf256mat_gaussian_elim_ref`, then
/// `gf256mat_back_substitute_ref`): constant time but for the result, which is `None` exactly
/// when `A` is singular. When `A` is invertible the solution is unique, so the signatures do not
/// depend on how the system is solved. The augmented matrix is wiped on return.
pub(crate) fn solve(m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    // The matrix lives in a buffer wiped on drop, also on unwind, and the elimination works on it
    // as a plain slice: through `Scratch`'s `DerefMut` in its loops, signing took 8 % longer.
    let mut a = Scratch::zeroed(m * (m + 1));
    solve_in(m, l, b, &mut a)
}

#[inline(never)]
fn solve_in(m: usize, l: &[u8], b: &[u8], a: &mut [u8]) -> Option<Vec<u8>> {
    let w = m + 1;
    for e in 0..m {
        for j in 0..m {
            a[e * w + j] = l[j * m + e];
        }
        a[e * w + m] = b[e];
    }
    let mut ok = 1u8;
    for i in 0..m {
        let (upper, lower) = a.split_at_mut((i + 1) * w);
        let row_i = &mut upper[i * w..];
        // if the pivot is zero, add the rows below it until it is not: under a mask, every row, with
        // the feature `constant-time`, and only those needed, by a branch, without it (the same
        // rows either way, so the same solution)
        for j in 0..m - i - 1 {
            let row_j = &lower[j * w..(j + 1) * w];
            #[cfg(feature = "constant-time")]
            {
                let mask = 0u8.wrapping_sub(1 ^ gf256::is_nonzero(row_i[i]));
                for c in i..w {
                    row_i[c] ^= row_j[c] & mask;
                }
            }
            #[cfg(not(feature = "constant-time"))]
            {
                if row_i[i] != 0 {
                    break;
                }
                for c in i..w {
                    row_i[c] ^= row_j[c];
                }
            }
        }
        let pivot = row_i[i];
        ok &= gf256::is_nonzero(pivot);
        gf256::scale(&mut row_i[i..], gf256::inv(pivot));
        let row_i = &row_i[i..];
        for j in 0..m - i - 1 {
            let row_j = &mut lower[j * w + i..(j + 1) * w];
            let factor = row_j[0];
            gf256::madd(row_j, row_i, factor);
        }
    }
    // the one decision on secrets, which signing reveals by its retry (`ct`)
    if ctgrind::declassify(ok) == 0 {
        return None;
    }
    // back substitution on the unit upper triangular system
    let mut x: Vec<u8> = (0..m).map(|e| a[e * w + m]).collect();
    for i in (1..m).rev() {
        for j in 0..i {
            x[j] ^= gf256::mul(a[j * w + i], x[i]);
        }
    }
    Some(x)
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn triangle_offsets_enumerate_the_upper_triangle() {
        let (dim, width) = (7, 3);
        let mut next = 0;
        for i in 0..dim {
            for j in i..dim {
                assert_eq!(tri_offset(i, j, dim, width), next);
                next += width;
            }
        }
        assert_eq!(next, width * crate::params::triangle(dim));
    }

    /// The solver returns the solution of random invertible systems and refuses a singular one.
    #[test]
    fn solver_inverts_and_detects_singular_systems() {
        let mut rng = StdRng::seed_from_u64(0x736f_6c76);
        let m = 45;
        let mut solved = 0;
        for _ in 0..50 {
            let l: Vec<u8> = (0..m * m).map(|_| rng.r#gen()).collect();
            let x: Vec<u8> = (0..m).map(|_| rng.r#gen()).collect();
            // b = A x with A[e][j] = l[j m + e]
            let b: Vec<u8> = (0..m)
                .map(|e| (0..m).fold(0u8, |acc, j| acc ^ gf256::mul(l[j * m + e], x[j])))
                .collect();
            if let Some(found) = solve(m, &l, &b) {
                assert_eq!(found, x);
                solved += 1;
            }
        }
        // a uniform 45 × 45 matrix over GF(256) is singular with probability about 1/255
        assert!(solved >= 45, "{solved}");
        // two equal columns: singular, whatever b is
        let mut l: Vec<u8> = (0..m * m).map(|_| rng.r#gen()).collect();
        let (first, rest) = l.split_at_mut(m);
        rest[..m].copy_from_slice(first);
        assert_eq!(solve(m, &l, &vec![1u8; m]), None);
        // a zero first pivot that a later row repairs
        let mut l = vec![0u8; 4];
        l[1] = 1; // A[1][0] = 1
        l[2] = 1; // A[0][1] = 1
        assert_eq!(solve(2, &l, &[5, 7]), Some(vec![7, 5]));
    }
}
