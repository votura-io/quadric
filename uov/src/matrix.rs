//! The batched matrix operations of key generation and signing (`parallel_matrix_op.c`,
//! `blas_matrix_ref.c`), generic over the field (`F`, GF(256) or GF(16) one element a byte).
//!
//! Layouts, as in the reference: a *batched* matrix has entries of `m` elements, entry `e` of
//! which belongs to equation `e`. `P1` (`v × v`) and `P3` (`m × m`) are upper triangular and
//! stored row by row over the upper triangle. `P2` and `S` (`v × m`) are stored row by row.
//! The oil matrix `O` (`v × m`, one element per entry) is stored column by column: `O[k][j]` is
//! element `j·v + k`. Over GF(16) these are the reference's layouts unpacked, one element a byte
//! where the reference packs two: every vector of the reference starts on a byte, as `v` and `m`
//! are even.

use alloc::{vec, vec::Vec};

use side_channel_toolkit::{
    ctgrind,
    wipe::{Scratch, Secret},
};

use crate::{
    gf256::{self, Backend, Field, MulTable, Rows},
    params::Params,
};

/// The offset of entry `(i, j)`, `i ≤ j`, of an upper triangular `dim × dim` matrix whose entries
/// have `width` elements.
#[inline(always)]
pub(crate) const fn tri_offset(i: usize, j: usize, dim: usize, width: usize) -> usize {
    width * (i * dim - i * (i + 1) / 2 + j)
}

/// `S = P2 + (P1 + P1ᵀ) O`, computed in place in `p2`, and with `p3` also
/// `P3 = Upper(Oᵀ (P1 O + P2))`. Each entry of `S` is a sum of products of entries of `P1` by
/// elements of `O`, taken whole in registers ([`Backend::dot`]), as the package's optimized builds
/// do. With `p3`, in the order of `calculate_F2_P3`: `S ← P2 + P1 O`
/// (`batch_trimat_madd_multab`), then `P3`, then `S ← S + P1ᵀ O` (`batch_trimatTr_madd_multab`),
/// the diagonal of `P1` entering `S` twice and cancelling, as `(P1 + P1ᵀ)` has a zero diagonal in
/// characteristic 2. Without, in one pass over the rows of `P1 + P1ᵀ`
/// (`batch_2trimat_madd_multab`).
pub(crate) fn s_and_p3<F: Field>(
    b: Backend,
    params: &Params,
    p1: &[u8],
    p2: Vec<u8>,
    o: &[u8],
    p3: Option<&mut [u8]>,
) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    // O[k][j] is element j·v + k: the tables of column j are o_tables[j·v..(j + 1)·v]
    let o_tables = Secret::new(b.tables::<F>(o));
    let mut s = p2;
    // the entries (k, i) of P1, k ≤ i, or every entry of row i of P1 + P1ᵀ, one after another
    let mut row = vec![0u8; v * m];
    match p3 {
        Some(p3) => {
            // S[i][j] += Σ_{k ≥ i} P1[i][k] O[k][j], for every j at once
            for i in 0..v {
                let p1_row = &p1[tri_offset(i, i, v, m)..][..(v - i) * m];
                let s_row = &mut s[i * m * m..][..m * m];
                b.dot_multi::<F>(s_row, m, p1_row, m, &o_tables[i..], v, v - i);
            }
            upper_ot_times::<F>(b, params, p3, &o_tables, &s);
            // S[i][j] += Σ_{k ≤ i} P1[k][i] O[k][j]
            for i in 0..v {
                for k in 0..=i {
                    row[k * m..][..m].copy_from_slice(&p1[tri_offset(k, i, v, m)..][..m]);
                }
                let s_row = &mut s[i * m * m..][..m * m];
                b.dot_multi::<F>(s_row, m, &row[..(i + 1) * m], m, &o_tables, v, i + 1);
            }
        }
        None => {
            // S[i][j] += Σ_k (P1 + P1ᵀ)[i][k] O[k][j]
            for i in 0..v {
                for k in 0..i {
                    row[k * m..][..m].copy_from_slice(&p1[tri_offset(k, i, v, m)..][..m]);
                }
                row[i * m..][..m].fill(0);
                row[(i + 1) * m..]
                    .copy_from_slice(&p1[tri_offset(i, i, v, m) + m..][..(v - i - 1) * m]);
                b.dot_multi::<F>(&mut s[i * m * m..][..m * m], m, &row, m, &o_tables, v, v);
            }
        }
    }
    s
}

/// `P3 = Upper(M)` for `M = Oᵀ T`, where `T` is a batched `v × m` matrix:
/// `P3[i][j] = M[i][j] + M[j][i]` above the diagonal and `P3[i][i] = M[i][i]`
/// (`batch_upper_matTr_x_mat_multab`). Row `i` of `M` is the sum of the rows of `T` times the
/// elements of column `i` of `O` ([`Backend::dot_multi`] with the stride of a row, four rows of
/// `M` at a time). Rows are processed in order, so every entry above the diagonal is written
/// before the transposed contribution is added to it.
fn upper_ot_times<F: Field>(
    b: Backend,
    params: &Params,
    p3: &mut [u8],
    o_tables: &[MulTable],
    t: &[u8],
) {
    const ROWS: usize = 4;
    let (v, m) = (params.v(), params.m());
    let mut rows = Scratch::zeroed(ROWS * m * m);
    for first in (0..m).step_by(ROWS) {
        let n = ROWS.min(m - first);
        let rows = &mut rows[..n * m * m];
        rows.fill(0);
        b.dot_multi::<F>(rows, m * m, t, m * m, &o_tables[first * v..], v, v);
        for (i, row) in (first..).zip(rows.chunks_exact(m * m)) {
            for j in 0..i {
                gf256::add(&mut p3[tri_offset(j, i, m, m)..][..m], &row[j * m..][..m]);
            }
            for j in i..m {
                p3[tri_offset(i, j, m, m)..][..m].copy_from_slice(&row[j * m..][..m]);
            }
        }
    }
}

/// `L = vᵀ S` as `m` columns of `m` elements: element `j·m + e` is `(vᵀ S_e)_j`, the coefficient
/// of oil variable `j` in equation `e` (`gfmat_prod(mat_l1, S, …, vinegar)`), for the tables `vt`
/// of the vinegar values: the sum of the rows of `S` times them.
pub(crate) fn linear_part<F: Field>(
    b: Backend,
    params: &Params,
    s: &[u8],
    vt: &[MulTable],
) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let mut l = vec![0u8; m * m];
    b.dot::<F>(&mut l, s, m * m, &vt[..v]);
    l
}

/// `L = vᵀ S` with `S = (P1 + P1ᵀ) O + P2` left implicit, for signing from the seed
/// (`l1_mat_from_p2`): `vᵀ P2`, then `p = (P1 + P1ᵀ) v` (`v` entries of `m` elements, the diagonal
/// of `P1` cancelling in characteristic 2), then column `j` of `L` gains `Σ_k O[k][j] · p_k`. About
/// `v² + 2vm` products of entries, where forming `S` takes about `v²m`. The result is that of
/// [`linear_part`] on `S`.
pub(crate) fn linear_part_implicit<F: Field>(
    b: Backend,
    params: &Params,
    p1: &[u8],
    p2: &[u8],
    o: &[u8],
    vt: &[MulTable],
) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let mut l = linear_part::<F>(b, params, p2, vt);
    // p_j = Σ_{k > j} P1[j][k] v_k + Σ_{k < j} P1[k][j] v_k: row j of P1 above the diagonal both
    // gives p_j (times v_k) and adds v_j times its entries to the p_k with k > j
    let mut p = Scratch::zeroed(v * m);
    for j in 0..v {
        let above = &p1[tri_offset(j, j, v, m) + m..][..(v - j - 1) * m];
        b.dot::<F>(&mut p[j * m..][..m], above, m, &vt[j + 1..v]);
        b.madd_table::<F>(&mut p[(j + 1) * m..], above, &vt[j]);
    }
    // O[k][j] is element j·v + k: each element enters one sum, its table built in registers
    for (j, column) in l.chunks_exact_mut(m).enumerate() {
        b.dot_scalars::<F>(column, &p, m, &o[j * v..(j + 1) * v]);
    }
    l
}

/// `(vᵀ P1_e v)_e`, the vinegar part of the public map (`batch_quad_trimat_eval`), for the tables
/// `vt` of the vinegar values.
pub(crate) fn vinegar_part<F: Field>(
    b: Backend,
    params: &Params,
    p1: &[u8],
    vt: &[MulTable],
) -> Vec<u8> {
    let (v, m) = (params.v(), params.m());
    let mut y = vec![0u8; m];
    let mut tmp = Scratch::zeroed(m);
    for i in 0..v {
        tmp.fill(0);
        let row = &p1[tri_offset(i, i, v, m)..][..(v - i) * m];
        b.dot::<F>(&mut tmp, row, m, &vt[i..v]);
        b.madd_table::<F>(&mut y, &tmp, &vt[i]);
    }
    y
}

/// Solves `A x = b` for the `m × m` matrix `A[e][j] = l[j·m + e]` and `b = rhs` over the field
/// `F`: constant time but for the result, which is `None` exactly when `A` is singular. When `A`
/// is invertible the solution is unique, so the signatures do not depend on how the system is
/// solved. With NEON, AVX2 or SSSE3, the elimination of the package's optimized builds
/// ([`solve_rows`]), with the portable backend that of the reference ([`solve_scalar`]).
pub(crate) fn solve<F: Field>(b: Backend, m: usize, l: &[u8], rhs: &[u8]) -> Option<Vec<u8>> {
    match b {
        Backend::Portable => solve_scalar::<F>(m, l, rhs),
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        Backend::Neon => solve_rows::<_, F>(gf256::Neon, m, l, rhs),
        // SAFETY (of both): the token says that the processor has the instructions.
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Ssse3(token) => unsafe { solve_ssse3::<F>(token, m, l, rhs) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Avx2(token) => unsafe { solve_avx2::<F>(token, m, l, rhs) },
    }
}

/// [`solve_rows`] compiled with SSSE3, so that its row operations inline.
///
/// # Safety
/// The processor has SSSE3 (the token's own guarantee, repeated for the attribute).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "ssse3")]
#[inline(never)]
unsafe fn solve_ssse3<F: Field>(
    token: gf256::Ssse3,
    m: usize,
    l: &[u8],
    b: &[u8],
) -> Option<Vec<u8>> {
    solve_rows::<_, F>(token, m, l, b)
}

/// [`solve_rows`] compiled with AVX2, so that its row operations inline.
///
/// # Safety
/// The processor has AVX2 (the token's own guarantee, repeated for the attribute).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn solve_avx2<F: Field>(
    token: gf256::Avx2,
    m: usize,
    l: &[u8],
    b: &[u8],
) -> Option<Vec<u8>> {
    solve_rows::<_, F>(token, m, l, b)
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
/// `i` from the last down, sixteen rows at a time. The buffers are wiped on drop. Over GF(16)
/// the same, one element a byte.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
#[inline(always)]
fn solve_rows<R: Rows, F: Field>(rows: R, m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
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
        rows.scale::<F>(row_i, F::inv(pivot));
        for row_j in lower.chunks_exact_mut(w) {
            let row_j = &mut row_j[start..];
            let factor = row_j[col - start];
            rows.madd::<F>(row_j, row_i, factor);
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
        rows.madd::<F>(&mut x[..n], &column[..n], xi);
    }
    Some(x[..m].to_vec())
}

/// The Gaussian elimination of the reference (`gf256mat_gaussian_elim_ref`, then
/// `gf256mat_back_substitute_ref`, and their GF(16) forms), for the targets without a vector
/// backend and as the reference of the tests. The augmented matrix is wiped on return.
pub(crate) fn solve_scalar<F: Field>(m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    // The matrix lives in a buffer wiped on drop, also on unwind, and the elimination works on it
    // as a plain slice: through `Scratch`'s `DerefMut` in its loops, signing took 8 % longer.
    let mut a = Scratch::zeroed(m * (m + 1));
    solve_in::<F>(m, l, b, &mut a)
}

#[inline(never)]
fn solve_in<F: Field>(m: usize, l: &[u8], b: &[u8], a: &mut [u8]) -> Option<Vec<u8>> {
    let w = m + 1;
    for e in 0..m {
        for j in 0..m {
            a[e * w + j] = l[j * m + e];
        }
        a[e * w + m] = b[e];
    }
    let backend = Backend::detect();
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
                // the mask through an optimization barrier: without it LLVM knew it to be 0 or
                // all ones and skipped the loop by a branch when it was 0, that is when the pivot
                // was not zero (x86-64, rustc 1.100, found by `tests/ctgrind.rs` on the portable
                // path, which no CI job had run before 0.2.0)
                let zero_pivot = 1 ^ gf256::is_nonzero(row_i[i]);
                let mask = core::hint::black_box(0u8.wrapping_sub(zero_pivot));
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
        gf256::scale_in::<F>(&mut row_i[i..], F::inv(pivot));
        let row_i = &row_i[i..];
        for j in 0..m - i - 1 {
            let row_j = &mut lower[j * w + i..(j + 1) * w];
            let factor = row_j[0];
            backend.madd::<F>(row_j, row_i, factor);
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
            x[j] ^= F::mul(a[j * w + i], x[i]);
        }
    }
    Some(x)
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    /// `count` random elements of the field of `params`.
    fn random(rng: &mut StdRng, params: &Params, count: usize) -> Vec<u8> {
        let mask = if params.gf16() { 0x0f } else { 0xff };
        (0..count).map(|_| rng.random::<u8>() & mask).collect()
    }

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

    /// The linear part with `S` implicit equals the one with `S` formed, for every set.
    #[test]
    fn implicit_s_gives_the_same_linear_part() {
        let mut rng = StdRng::seed_from_u64(0x6c31_6d61);
        for &p in Params::ALL {
            with_field!(p, F => {
                let (v, m) = (p.v(), p.m());
                let p1 = random(&mut rng, &p, p.p1_len());
                let p2 = random(&mut rng, &p, p.p2_len());
                let o = random(&mut rng, &p, p.o_len());
                let b = Backend::detect();
                let s = s_and_p3::<F>(b, &p, &p1, p2.clone(), &o, None);
                for _ in 0..3 {
                    let vinegar = random(&mut rng, &p, v);
                    let vt = b.tables::<F>(&vinegar);
                    let expected = linear_part::<F>(b, &p, &s, &vt);
                    assert_eq!(expected.len(), m * m);
                    assert_eq!(
                        linear_part_implicit::<F>(b, &p, &p1, &p2, &o, &vt),
                        expected,
                        "{}",
                        p.name()
                    );
                }
            });
        }
    }

    /// Every backend of the processor gives the bytes of the portable one for `S` (with and
    /// without `P3`, which give the same `S`), `P3`, both linear parts and the vinegar part, for
    /// every set.
    #[test]
    fn backends_agree_on_the_matrix_operations() {
        let mut rng = StdRng::seed_from_u64(0x6261_636b);
        for &p in Params::ALL {
            with_field!(p, F => {
                let p1 = random(&mut rng, &p, p.p1_len());
                let p2 = random(&mut rng, &p, p.p2_len());
                let o = random(&mut rng, &p, p.o_len());
                let vinegar = random(&mut rng, &p, p.v());
                let vt = Backend::Portable.tables::<F>(&vinegar);
                let run = |b: Backend| {
                    let mut p3 = vec![0u8; p.p3_len()];
                    let s = s_and_p3::<F>(b, &p, &p1, p2.clone(), &o, Some(&mut p3));
                    assert_eq!(s, s_and_p3::<F>(b, &p, &p1, p2.clone(), &o, None), "{b:?}");
                    let l = linear_part::<F>(b, &p, &s, &vt);
                    let implicit = linear_part_implicit::<F>(b, &p, &p1, &p2, &o, &vt);
                    (s, p3, l, implicit, vinegar_part::<F>(b, &p, &p1, &vt))
                };
                let expected = run(Backend::Portable);
                if p.gf16() {
                    // every output is a vector of elements below 16
                    assert!(expected.0.iter().chain(&expected.1).all(|&e| e < 16));
                }
                for b in Backend::all() {
                    assert!(run(b) == expected, "{} with {b:?}", p.name());
                }
            });
        }
    }

    /// The dispatched solver against the reference's elimination, in both fields, for the sizes
    /// of the sets and small ones (one vector a row and more), on random systems, systems whose
    /// pivots are zero until rows below repair them, and singular ones, so that both agree on
    /// which systems are singular and on the solutions of the others.
    #[test]
    fn vector_solver_agrees_with_the_reference() {
        fn check<F: Field>(rng: &mut StdRng, mask: u8, sizes: &[usize]) {
            let field = F::NAME;
            for &m in sizes {
                for trial in 0..60 {
                    let mut l: Vec<u8> = (0..m * m).map(|_| rng.random::<u8>() & mask).collect();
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
                                if rng.random_range(0..4) != 0 {
                                    *v = 0;
                                }
                            }
                        }
                        _ => {}
                    }
                    let b: Vec<u8> = (0..m).map(|_| rng.random::<u8>() & mask).collect();
                    for backend in Backend::all() {
                        assert_eq!(
                            solve::<F>(backend, m, &l, &b),
                            solve_scalar::<F>(m, &l, &b),
                            "{field}, m = {m}, trial {trial}, {backend:?}"
                        );
                    }
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x7665_6373);
        check::<gf256::Gf256>(&mut rng, 0xff, &[1, 2, 3, 15, 16, 17, 31, 44, 72, 96]);
        check::<gf256::Gf16>(&mut rng, 0x0f, &[1, 2, 3, 15, 16, 17, 31, 64]);
    }

    /// The solver returns the solution of random invertible systems and refuses a singular one,
    /// in both fields.
    #[test]
    fn solver_inverts_and_detects_singular_systems() {
        fn check<F: Field>(rng: &mut StdRng, mask: u8, m: usize, at_least: usize) {
            let field = F::NAME;
            let mut solved = 0;
            for _ in 0..50 {
                let l: Vec<u8> = (0..m * m).map(|_| rng.random::<u8>() & mask).collect();
                let x: Vec<u8> = (0..m).map(|_| rng.random::<u8>() & mask).collect();
                // b = A x with A[e][j] = l[j m + e]
                let b: Vec<u8> = (0..m)
                    .map(|e| (0..m).fold(0u8, |acc, j| acc ^ F::mul(l[j * m + e], x[j])))
                    .collect();
                if let Some(found) = solve::<F>(Backend::detect(), m, &l, &b) {
                    assert_eq!(found, x);
                    solved += 1;
                }
            }
            assert!(solved >= at_least, "{field}: {solved}");
            // two equal columns: singular, whatever b is
            let mut l: Vec<u8> = (0..m * m).map(|_| rng.random::<u8>() & mask).collect();
            let (first, rest) = l.split_at_mut(m);
            rest[..m].copy_from_slice(first);
            assert_eq!(solve::<F>(Backend::detect(), m, &l, &vec![1u8; m]), None);
            // a zero first pivot that a later row repairs
            let mut l = vec![0u8; 4];
            l[1] = 1; // A[1][0] = 1
            l[2] = 1; // A[0][1] = 1
            assert_eq!(
                solve::<F>(Backend::detect(), 2, &l, &[5, 7]),
                Some(vec![7, 5])
            );
        }
        let mut rng = StdRng::seed_from_u64(0x736f_6c76);
        // a uniform 45 × 45 matrix over GF(256) is singular with probability about 1/255, a
        // 64 × 64 one over GF(16) with about 1/15 (the product of 1 − 16⁻ⁱ is about 0.934)
        check::<gf256::Gf256>(&mut rng, 0xff, 45, 45);
        check::<gf256::Gf16>(&mut rng, 0x0f, 64, 40);
    }
}
