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
    gf256::{self, MulTable, Rows, madd_table},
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

/// `L = vᵀ S` with `S = (P1 + P1ᵀ) O + P2` left implicit, for signing from the seed
/// (`l1_mat_from_p2`): `vᵀ P2`, then `p = (P1 + P1ᵀ) v` (`v` entries of `m` bytes, the diagonal of
/// `P1` cancelling in characteristic 2), then column `j` of `L` gains `Σ_k O[k][j] · p_k`. About
/// `v² + 2vm` products of entries, where forming `S` takes about `v²m`. The result is that of
/// [`linear_part`] on `S`.
pub(crate) fn linear_part_implicit(
    params: &Params,
    p1: &[u8],
    p2: &[u8],
    o: &[u8],
    vinegar: &[u8],
) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let mut l = linear_part(params, p2, vinegar);
    let vt = Secret::new(tables(vinegar));
    // p_j = Σ_{k > j} P1[j][k] v_k + Σ_{k < j} P1[k][j] v_k: row j of P1 above the diagonal both
    // gives p_j (times v_k) and adds v_j times its entries to the p_k with k > j
    let mut p = Scratch::zeroed(v * m);
    for j in 0..v {
        let above = &p1[tri_offset(j, j, v, m) + m..][..(v - j - 1) * m];
        gf256::dot_entries(&mut p[j * m..][..m], above, &vt[j + 1..]);
        madd_table(&mut p[(j + 1) * m..], above, &vt[j]);
    }
    // O[k][j] is byte j·v + k
    for (j, column) in l.chunks_exact_mut(m).enumerate() {
        for (k, pk) in p.chunks_exact(m).enumerate() {
            gf256::madd(column, pk, o[j * v + k]);
        }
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

/// Solves `A x = b` for the `m × m` matrix `A[e][j] = l[j·m + e]`: constant time but for the
/// result, which is `None` exactly when `A` is singular. When `A` is invertible the solution is
/// unique, so the signatures do not depend on how the system is solved. With NEON, or SSSE3
/// where the processor has it, the elimination of the package's optimized builds
/// ([`solve_rows`]), elsewhere that of the reference ([`solve_scalar`]).
pub(crate) fn solve(m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        solve_rows(gf256::Neon, m, l, b)
    }
    #[cfg(target_arch = "x86_64")]
    {
        match gf256::Ssse3::detect() {
            // SAFETY: the token says that the processor has SSSE3.
            Some(token) => unsafe { solve_ssse3(token, m, l, b) },
            None => solve_scalar(m, l, b),
        }
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        solve_scalar(m, l, b)
    }
}

/// [`solve_rows`] compiled with SSSE3, so that its row operations inline.
///
/// # Safety
/// The processor has SSSE3 (the token's own guarantee, repeated for the attribute).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
#[inline(never)]
unsafe fn solve_ssse3(token: gf256::Ssse3, m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    solve_rows(token, m, l, b)
}

/// The elimination of the package's optimized builds (`gf256mat_gaussian_elim_neon` and
/// `gf256mat_back_substitute_neon`), on rows padded to `w`, the multiple of sixteen bytes from
/// `m + 1` on, and aligned to the right: `A[e][j]` is byte `offset + j` of row `e`, `b[e]` its
/// last byte. Step `i` works on whole vectors from the one that holds column `offset + i`, whose
/// bytes to the left of it are zero in every row from `i` on. The pivot search adds the rows below
/// under a mask while the pivot is zero (every row with the feature `constant-time`, until the
/// pivot is not zero without it), the pivot row is scaled by the inverse of its pivot and its
/// multiples are subtracted from the rows below, each with the table of its multiplier built in
/// registers. The back substitution adds `x_i` times column `i` above the diagonal to `x`, for
/// `i` from the last down, sixteen rows at a time. The buffers are wiped on drop.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )),
    allow(dead_code)
)]
#[inline(always)]
fn solve_rows<R: Rows>(rows: R, m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let w = (m + 1).next_multiple_of(16);
    let offset = w - (m + 1);
    let mut a = Scratch::zeroed(m * w);
    let a = &mut a[..];
    for e in 0..m {
        let row = &mut a[e * w..(e + 1) * w];
        for j in 0..m {
            row[offset + j] = l[j * m + e];
        }
        row[w - 1] = b[e];
    }
    let mut ok = 1u8;
    for i in 0..m {
        let col = offset + i;
        let start = col / 16 * 16;
        let (upper, lower) = a.split_at_mut((i + 1) * w);
        let row_i = &mut upper[i * w + start..];
        let mut pivot = row_i[col - start];
        for row_j in lower.chunks_exact(w) {
            let row_j = &row_j[start..];
            #[cfg(feature = "constant-time")]
            {
                let mask = 0u8.wrapping_sub(1 ^ gf256::is_nonzero(pivot));
                rows.xor_masked(row_i, row_j, mask);
                pivot ^= mask & row_j[col - start];
            }
            #[cfg(not(feature = "constant-time"))]
            {
                if pivot != 0 {
                    break;
                }
                rows.xor_masked(row_i, row_j, 0xff);
                pivot ^= row_j[col - start];
            }
        }
        ok &= gf256::is_nonzero(pivot);
        rows.scale(row_i, gf256::inv(pivot));
        for row_j in lower.chunks_exact_mut(w) {
            let row_j = &mut row_j[start..];
            let factor = row_j[col - start];
            rows.madd(row_j, row_i, factor);
        }
    }
    // the one decision on secrets, which signing reveals by its retry (`ct`)
    if ctgrind::declassify(ok) == 0 {
        return None;
    }
    let padded = m.next_multiple_of(16);
    let mut x = Scratch::zeroed(padded);
    let mut column = Scratch::zeroed(padded);
    for e in 0..m {
        x[e] = a[e * w + w - 1];
    }
    // column i above the diagonal, zero from row i on: each step writes rows 0..i and clears row
    // i, which the step before wrote, and the rows below i were cleared by the steps before
    for i in (1..m).rev() {
        for j in 0..i {
            column[j] = a[j * w + offset + i];
        }
        column[i] = 0;
        let n = i.next_multiple_of(16);
        let xi = x[i];
        rows.madd(&mut x[..n], &column[..n], xi);
    }
    Some(x[..m].to_vec())
}

/// The Gaussian elimination of the reference (`gf256mat_gaussian_elim_ref`, then
/// `gf256mat_back_substitute_ref`), for the targets without a vector backend and as the
/// reference of the tests. The augmented matrix is wiped on return.
#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon"),
    allow(dead_code)
)]
pub(crate) fn solve_scalar(m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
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

    /// The linear part with `S` implicit equals the one with `S` formed, for the three sets.
    #[test]
    fn implicit_s_gives_the_same_linear_part() {
        let mut rng = StdRng::seed_from_u64(0x6c31_6d61);
        for p in Params::ALL {
            let (v, m) = (p.v(), p.m());
            let p1: Vec<u8> = (0..p.p1_bytes()).map(|_| rng.r#gen()).collect();
            let p2: Vec<u8> = (0..p.p2_bytes()).map(|_| rng.r#gen()).collect();
            let o: Vec<u8> = (0..p.o_bytes()).map(|_| rng.r#gen()).collect();
            let s = s_and_p3(&p, &p1, &p2, &o, None);
            for _ in 0..3 {
                let vinegar: Vec<u8> = (0..v).map(|_| rng.r#gen()).collect();
                let expected = linear_part(&p, &s, &vinegar);
                assert_eq!(expected.len(), m * m);
                assert_eq!(
                    linear_part_implicit(&p, &p1, &p2, &o, &vinegar),
                    expected,
                    "{}",
                    p.name()
                );
            }
        }
    }

    /// The dispatched solver against the reference's elimination, for the sizes of the three sets
    /// and small ones (one vector a row and more), on random systems, systems whose pivots are
    /// zero until rows below repair them, and singular ones, so that both agree on which systems
    /// are singular and on the solutions of the others.
    #[test]
    fn vector_solver_agrees_with_the_reference() {
        let mut rng = StdRng::seed_from_u64(0x7665_6373);
        for m in [1usize, 2, 3, 15, 16, 17, 31, 44, 72, 96] {
            for trial in 0..60 {
                let mut l: Vec<u8> = (0..m * m).map(|_| rng.r#gen()).collect();
                match trial % 4 {
                    // the first few columns of every row zero but in the last rows: the pivot
                    // search adds rows below
                    1 => {
                        for j in 0..m.min(3) {
                            for e in 0..m.saturating_sub(2) {
                                l[j * m + e] = 0;
                            }
                        }
                    }
                    // two equal columns: singular
                    2 if m > 1 => {
                        let (first, rest) = l.split_at_mut(m);
                        rest[..m].copy_from_slice(first);
                    }
                    // sparse
                    3 => {
                        for v in l.iter_mut() {
                            if rng.gen_range(0..4) != 0 {
                                *v = 0;
                            }
                        }
                    }
                    _ => {}
                }
                let b: Vec<u8> = (0..m).map(|_| rng.r#gen()).collect();
                assert_eq!(
                    solve(m, &l, &b),
                    solve_scalar(m, &l, &b),
                    "m = {m}, trial {trial}"
                );
            }
        }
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
