//! The batched matrix operations of key generation and signing (`parallel_matrix_op.c`,
//! `blas_matrix_ref.c`), generic over the field and the layout of its vectors (`F`: GF(256), or
//! GF(16) two elements a byte as the keys keep it, [`gf256::Gf16Packed`]).
//!
//! Layouts, as in the reference: a *batched* matrix has entries of `m` elements, entry `e` of
//! which belongs to equation `e`, in `F::bytes(m)` bytes. `P1` (`v × v`) and `P3` (`m × m`) are
//! upper triangular and stored row by row over the upper triangle. `P2` and `S` (`v × m`) are
//! stored row by row. The oil matrix `O` (`v × m`, one element per entry) is stored column by
//! column: `O[k][j]` is element `j·v + k`, and its elements, the scalars of the products by `O`,
//! come one a byte. Over GF(16) these are the reference's layouts, two elements a byte, the
//! element of even index in the low nibble: every vector of the reference starts on a byte, as
//! `v` and `m` are even.

use alloc::{vec, vec::Vec};

use side_channel_toolkit::{
    ctgrind,
    wipe::{Scratch, Secret},
};

use crate::{
    aligned::Aligned,
    gf256::{self, Backend, Field, MulTable, Packed16, Rows},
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
    p2: Aligned,
    o: &[u8],
    p3: Option<&mut [u8]>,
) -> Aligned {
    let (v, m) = (params.v(), params.m());
    // the bytes of an entry
    let mb = F::bytes(m);
    // O[k][j] is element j·v + k: the tables of column j are o_tables[j·v..(j + 1)·v], in
    // `wipe::Secret`, which wipes each table by its two halves of 16 bytes (as `Evaluation` says)
    let o_tables = Secret::new(b.tables::<F>(o));
    let mut s = p2;
    // the entries (k, i) of P1, k ≤ i, or every entry of row i of P1 + P1ᵀ, one after another
    let mut row = vec![0u8; v * mb];
    match p3 {
        Some(p3) => {
            // S[i][j] += Σ_{k ≥ i} P1[i][k] O[k][j], for every j at once
            for i in 0..v {
                let p1_row = &p1[tri_offset(i, i, v, mb)..][..(v - i) * mb];
                let s_row = &mut s[i * m * mb..][..m * mb];
                b.dot_multi::<F>(s_row, mb, p1_row, mb, &o_tables[i..], v, v - i);
            }
            upper_ot_times::<F>(b, params, p3, &o_tables, &s);
            // S[i][j] += Σ_{k ≤ i} P1[k][i] O[k][j]
            for i in 0..v {
                for k in 0..=i {
                    row[k * mb..][..mb].copy_from_slice(&p1[tri_offset(k, i, v, mb)..][..mb]);
                }
                let s_row = &mut s[i * m * mb..][..m * mb];
                b.dot_multi::<F>(s_row, mb, &row[..(i + 1) * mb], mb, &o_tables, v, i + 1);
            }
        }
        None => {
            // S[i][j] += Σ_k (P1 + P1ᵀ)[i][k] O[k][j]
            for i in 0..v {
                for k in 0..i {
                    row[k * mb..][..mb].copy_from_slice(&p1[tri_offset(k, i, v, mb)..][..mb]);
                }
                row[i * mb..][..mb].fill(0);
                row[(i + 1) * mb..]
                    .copy_from_slice(&p1[tri_offset(i, i, v, mb) + mb..][..(v - i - 1) * mb]);
                b.dot_multi::<F>(
                    &mut s[i * m * mb..][..m * mb],
                    mb,
                    &row,
                    mb,
                    &o_tables,
                    v,
                    v,
                );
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
    let mb = F::bytes(m);
    let mut rows = Scratch::zeroed(ROWS * m * mb);
    for first in (0..m).step_by(ROWS) {
        let n = ROWS.min(m - first);
        let rows = &mut rows[..n * m * mb];
        rows.fill(0);
        b.dot_multi::<F>(rows, m * mb, t, m * mb, &o_tables[first * v..], v, v);
        for (i, row) in (first..).zip(rows.chunks_exact(m * mb)) {
            for j in 0..i {
                gf256::add(
                    &mut p3[tri_offset(j, i, m, mb)..][..mb],
                    &row[j * mb..][..mb],
                );
            }
            for j in i..m {
                p3[tri_offset(i, j, m, mb)..][..mb].copy_from_slice(&row[j * mb..][..mb]);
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
    let len = m * F::bytes(m);
    let mut l = vec![0u8; len];
    b.dot::<F>(&mut l, s, len, &vt[..v]);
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
    let mb = F::bytes(m);
    let mut l = linear_part::<F>(b, params, p2, vt);
    // p_j = Σ_{k > j} P1[j][k] v_k + Σ_{k < j} P1[k][j] v_k: row j of P1 above the diagonal both
    // gives p_j (times v_k) and adds v_j times its entries to the p_k with k > j
    let mut p = Scratch::zeroed(v * mb);
    for j in 0..v {
        let above = &p1[tri_offset(j, j, v, mb) + mb..][..(v - j - 1) * mb];
        b.dot::<F>(&mut p[j * mb..][..mb], above, mb, &vt[j + 1..v]);
        b.madd_table::<F>(&mut p[(j + 1) * mb..], above, &vt[j]);
    }
    // O[k][j] is element j·v + k: each element enters one sum, its table built in registers
    for (j, column) in l.chunks_exact_mut(mb).enumerate() {
        b.dot_scalars::<F>(column, &p, mb, &o[j * v..(j + 1) * v]);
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
    let (v, mb) = (params.v(), F::bytes(params.m()));
    let mut y = vec![0u8; mb];
    let mut tmp = Scratch::zeroed(mb);
    for i in 0..v {
        tmp.fill(0);
        let row = &p1[tri_offset(i, i, v, mb)..][..(v - i) * mb];
        b.dot::<F>(&mut tmp, row, mb, &vt[i..v]);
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
    if F::PACKED {
        if m <= 64 && m.is_multiple_of(2) {
            match b {
                Backend::Portable => {}
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                Backend::Neon => return solve_packed_neon(m, l, rhs),
                // SAFETY (of both): the token says that the processor has the instructions.
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Backend::Ssse3(token) => return unsafe { solve_packed_ssse3(token, m, l, rhs) },
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Backend::Avx2(token) => return unsafe { solve_packed_avx2(token, m, l, rhs) },
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                Backend::Avx512(token) => return unsafe { solve_packed_avx512(token, m, l, rhs) },
                // one element a byte, below
                #[cfg(all(
                    any(target_arch = "x86_64", target_arch = "x86"),
                    target_feature = "sse2"
                ))]
                Backend::Sse2(_) => {}
            }
        }
        // the portable path and SSE2, and sizes that uov-Is does not have: one element a byte
        let l = Scratch::from_vec(crate::gf16::unpack(l));
        let rhs = Scratch::from_vec(crate::gf16::unpack(rhs));
        return solve::<gf256::Gf16>(b, m, &l, &rhs);
    }
    match b {
        Backend::Portable => solve_scalar::<F>(m, l, rhs),
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        Backend::Neon => solve_rows::<_, F>(gf256::Neon, m, l, rhs),
        // SAFETY (of both): the token says that the processor has the instructions.
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Ssse3(token) => unsafe { solve_ssse3::<F>(token, m, l, rhs) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Avx2(token) => unsafe { solve_avx2::<F>(token, m, l, rhs) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Avx512(token) => unsafe { solve_avx512::<F>(token, m, l, rhs) },
        #[cfg(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        ))]
        Backend::Sse2(token) => solve_sse2::<F>(token, m, l, rhs),
    }
}

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
/// [`solve_rows`] with the row operations of SSE2, a function of its own as for the other backends.
#[inline(never)]
fn solve_sse2<F: Field>(token: gf256::Sse2, m: usize, l: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    solve_rows::<_, F>(token, m, l, b)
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

/// [`solve_rows`] compiled with AVX-512 and GFNI, so that its row operations inline.
///
/// # Safety
/// The processor has AVX-512 F, BW and VL, GFNI and AVX2 (the token's own guarantee, repeated for
/// the attribute).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,gfni")]
#[inline(never)]
unsafe fn solve_avx512<F: Field>(
    token: gf256::Avx512,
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
    debug_assert!(m < 128, "the zero tests of a column fit a u128");
    let mut ok = 1u8;
    for i in 0..m {
        let col = offset + i;
        let start = col / 16 * 16;
        let (upper, lower) = a.split_at_mut((i + 1) * w);
        let row_i = &mut upper[i * w + start..];
        #[cfg(feature = "constant-time")]
        {
            // the zero tests of column `col` from row i on as the bits of z, then the rows added
            // to row i: those up to the first whose element is not zero (all if none is), from
            // the lowest clear bit of z, each mask apart from the others, where the pivot as it
            // grew made a chain of dependent steps from row to row
            let mut z = u128::from(1 ^ gf256::is_nonzero(row_i[col - start]));
            for (d, row_j) in (1..).zip(lower.chunks_exact(w)) {
                z |= u128::from(1 ^ gf256::is_nonzero(row_j[col])) << d;
            }
            // the sum through optimization barriers, a half at a time: `!z & (z + 1)` is the
            // shape of TBM's `BLCIC` (`bdver2` to `bdver4`), which Intel does not list
            let next = z.wrapping_add(1);
            let next = u128::from(crate::opaque::word(next as u64))
                | (u128::from(crate::opaque::word((next >> 64) as u64)) << 64);
            let first = !z & next;
            let added = core::hint::black_box(first.wrapping_sub(1) << 1);
            for (d, row_j) in (1..).zip(lower.chunks_exact(w)) {
                // the shifted word through an optimization barrier: the shift and the mask
                // together LLVM made `BEXTR` (`znver3`, `znver4`), which Intel does not list
                let bit = crate::opaque::word((added >> d) as u64) & 1;
                let mask = 0u8.wrapping_sub(bit as u8);
                rows.xor_masked(row_i, &row_j[start..], mask);
            }
        }
        #[cfg(not(feature = "constant-time"))]
        for row_j in lower.chunks_exact(w) {
            if row_i[col - start] != 0 {
                break;
            }
            rows.xor_masked(row_i, &row_j[start..], 0xff);
        }
        let pivot = row_i[col - start];
        ok &= gf256::is_nonzero(pivot);
        rows.scale_inverse::<F>(row_i, pivot);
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

/// [`solve_packed`] with NEON.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(never)]
fn solve_packed_neon(m: usize, l: &[u8], rhs: &[u8]) -> Option<Vec<u8>> {
    solve_packed(gf256::Neon, m, l, rhs)
}

/// [`solve_packed`] compiled with SSSE3, so that its row operations inline.
///
/// # Safety
/// The processor has SSSE3 (the token's own guarantee, repeated for the attribute).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "ssse3")]
#[inline(never)]
unsafe fn solve_packed_ssse3(
    token: gf256::Ssse3,
    m: usize,
    l: &[u8],
    rhs: &[u8],
) -> Option<Vec<u8>> {
    solve_packed(token, m, l, rhs)
}

/// [`solve_packed`] compiled with AVX2, so that its row operations inline.
///
/// # Safety
/// The processor has AVX2 (the token's own guarantee, repeated for the attribute).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn solve_packed_avx2(token: gf256::Avx2, m: usize, l: &[u8], rhs: &[u8]) -> Option<Vec<u8>> {
    solve_packed(token, m, l, rhs)
}

/// [`solve_packed`] compiled with AVX-512 and GFNI, so that its row operations inline.
///
/// # Safety
/// The processor has AVX-512 F, BW and VL, GFNI and AVX2 (the token's own guarantee, repeated for
/// the attribute).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,gfni")]
#[inline(never)]
unsafe fn solve_packed_avx512(
    token: gf256::Avx512,
    m: usize,
    l: &[u8],
    rhs: &[u8],
) -> Option<Vec<u8>> {
    solve_packed(token, m, l, rhs)
}

/// `out[i] = x[i] & 0x0f`, or `x[i] >> 4` with `HIGH` (as long as `out`). On x86-64 and 32-bit x86
/// eight bytes at a time in general purpose registers, each word through an optimization barrier
/// ([`crate::opaque`]): a loop of bytes that only loads, masks and stores LLVM may vectorize in the
/// floating-point domain (`VANDPS`), which Intel does not list.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
#[inline(always)]
fn nibbles<const HIGH: bool>(out: &mut [u8], x: &[u8]) {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let (out, x) = {
        let (out8, out_tail) = out.as_chunks_mut::<8>();
        let (x8, x_tail) = x.as_chunks::<8>();
        for (o, w) in out8.iter_mut().zip(x8) {
            let w = crate::opaque::word(u64::from_le_bytes(*w));
            let n = if HIGH { w >> 4 } else { w };
            *o = (n & 0x0f0f_0f0f_0f0f_0f0f).to_le_bytes();
        }
        (out_tail, x_tail)
    };
    for (e, &b) in out.iter_mut().zip(x) {
        *e = if HIGH { b >> 4 } else { b & 0x0f };
    }
}

/// `out[i] = e[i] | (s[i] & 0x80)`, the multipliers of a step with the masks of the next search,
/// as [`nibbles`] on x86.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
#[inline(always)]
fn with_masks(out: &mut [u8], e: &[u8], s: &[u8]) {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let (out, e, s) = {
        let (out8, out_tail) = out.as_chunks_mut::<8>();
        let (e8, e_tail) = e.as_chunks::<8>();
        let (s8, s_tail) = s.as_chunks::<8>();
        for ((o, e), s) in out8.iter_mut().zip(e8).zip(s8) {
            let e = crate::opaque::word(u64::from_le_bytes(*e));
            let s = crate::opaque::word(u64::from_le_bytes(*s));
            *o = (e | (s & 0x8080_8080_8080_8080)).to_le_bytes();
        }
        (out_tail, e_tail, s_tail)
    };
    for (c, (&e, &s)) in out.iter_mut().zip(e.iter().zip(s)) {
        *c = e | (s & 0x80);
    }
}

/// Solves `A x = b` over GF(16) for `m ≤ 64` (even), `A[e][j]` element `e` of the vector
/// `l[j·m/2..(j + 1)·m/2]` and `b = rhs`, both packed two elements a byte, as the package's AVX2
/// `gf16mat_GE_64x64` and `gf16mat_BS_64x64` do, on rows of 64 elements (32 bytes) in registers:
///
/// - The columns of `l` are transposed into the rows of `A`, zero beyond `m`.
/// - Step `i` adds to row `i` the rows below it while its pivot is zero, under masks computed at
///   once from the elements of column `i` ([`Packed16::search`]): the rows up to the first
///   whose element is not zero (every row if all are, as the reference's search). Then row `i` is
///   scaled by the inverse of its pivot, and each row below gains the product of row `i` by its
///   own element in column `i`, the table of that element built in registers from a copy of it in
///   memory.
/// - From step 1 on, the search of step `i + 1` adds the rows of step `i` as they leave its
///   products, still in registers, under masks computed before them: column `i + 1` after step
///   `i` is, as a vector one element a byte, column `i + 1` before it plus column `i` times the
///   element of row `i` in column `i + 1`, and the elements before it come from the bytes that the
///   products of step `i − 1` stored, read a step later.
/// - The first step carries the right-hand side apart, one element a byte, and then puts it in
///   column 0, which the step has made `1, 0, …, 0` and no later step reads.
/// - The back substitution transposes the triangle back, so that column `k` above the diagonal is
///   a row, and adds `x_k` times it to column 0, for `k` from the last down.
///
/// Constant time but for the result, `None` exactly when `A` is singular, as [`solve_rows`]. The
/// buffers are wiped on drop.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
#[inline(always)]
fn solve_packed<P: Packed16 + Rows>(p: P, m: usize, l: &[u8], rhs: &[u8]) -> Option<Vec<u8>> {
    debug_assert!(m <= 64 && m.is_multiple_of(2));
    let mb = m / 2;
    let mut buf = Scratch::zeroed(3 * 2048 + 7 * 80 + 32);
    let (cols, rest) = buf.split_at_mut(2048);
    let (a, rest) = rest.split_at_mut(2048);
    let (tmp, rest) = rest.split_at_mut(2048);
    let (col, rest) = rest.split_at_mut(80);
    let (next, rest) = rest.split_at_mut(80);
    let (bytes, rest) = rest.split_at_mut(80);
    let (later, rest) = rest.split_at_mut(80);
    let (searched, rest) = rest.split_at_mut(80);
    let (multipliers, rest) = rest.split_at_mut(80);
    let (r, x) = rest.split_at_mut(80);
    let cols: &mut [u8; 2048] = cols.try_into().expect("2048 bytes");
    let a: &mut [u8; 2048] = a.try_into().expect("2048 bytes");
    let tmp: &mut [u8; 2048] = tmp.try_into().expect("2048 bytes");
    // col[d], next[d]: the elements of rows i + d in column i, and of rows i + 1 + d in column
    // i + 1. bytes[d]: the bytes of rows i + 1 + d that hold column i + 1, before step i.
    let mut col: &mut [u8; 80] = col.try_into().expect("80 bytes");
    let mut next: &mut [u8; 80] = next.try_into().expect("80 bytes");
    let mut bytes: &mut [u8; 80] = bytes.try_into().expect("80 bytes");
    let mut later: &mut [u8; 80] = later.try_into().expect("80 bytes");
    // a column with the masks of its search in bit 7 ([`Packed16::search`]), and the multipliers
    // of a step with the masks of the next search in bit 7
    let searched: &mut [u8; 80] = searched.try_into().expect("80 bytes");
    let multipliers: &mut [u8; 80] = multipliers.try_into().expect("80 bytes");
    let r: &mut [u8; 80] = r.try_into().expect("80 bytes");
    let x: &mut [u8; 32] = x.try_into().expect("32 bytes");
    for (j, column) in l.chunks_exact(mb).take(m).enumerate() {
        cols[j * 32..][..mb].copy_from_slice(column);
    }
    p.transpose(a, cols, tmp);
    crate::gf16::unpack_into(&rhs[..mb], &mut r[..m]);
    let search = |col: &[u8; 80], out: &mut [u8; 80]| {
        let (col, out) = (&col[..64], &mut out[..64]);
        p.search(col.try_into().expect("64"), out.try_into().expect("64"));
    };
    // the mask of the search in bit 7 of `searched[d]`, as a byte
    let mask = |s: u8| 0u8.wrapping_sub(s >> 7);
    let mut ok = 1u8;
    let mut pivot = [0u8];
    let mut element = [0u8];

    // step 0, the right-hand side apart. Here and below the bytes gathered from the rows or
    // scattered to them go through optimization barriers, as LLVM vectorized these loops with
    // AVX-512 VBMI's byte permutes (`znver4`, `sapphirerapids`), which Intel does not list
    for (c, row) in col.iter_mut().zip(&a.as_chunks::<32>().0[..m]) {
        *c = crate::opaque::byte(row[0]) & 0x0f;
    }
    search(col, searched);
    {
        let (first, lower) = a.split_at_mut(32);
        let row_0: &mut [u8; 32] = first.try_into().expect("32 bytes");
        let lower = &mut lower.as_chunks_mut::<32>().0[..m - 1];
        let mut acc = p.load(row_0);
        for (row_j, &s) in lower.iter().zip(&searched[1..]) {
            acc = p.xor(acc, p.masked(p.load(row_j), mask(s)));
        }
        p.store(row_0, acc);
        pivot[0] = row_0[0] & 0x0f;
        ok &= gf256::is_nonzero(pivot[0]);
        let scaled = p.scale_by_inverse(&pivot[0], acc);
        p.store(row_0, scaled);
        let prepared = p.prepare(scaled);
        for (row_j, e) in lower.iter_mut().zip(&col[1..]) {
            p.store(row_j, p.xor(p.load(row_j), p.product(e, prepared)));
        }
    }
    // the right-hand side as the rows: plus the rows added, scaled in row 0, less its multiples
    // below by the vector products (whose tables are built in registers: as a loop of scalar
    // products, LLVM branched on the bits of r[0]), then in column 0, 1 in row 0 and zero below
    for d in 1..m {
        r[0] ^= mask(searched[d]) & r[d];
    }
    gf256::scale_in::<gf256::Gf16>(&mut r[..1], crate::gf16::inv(pivot[0]));
    let r0 = r[0];
    p.madd::<gf256::Gf16>(&mut r[1..65], &col[1..65], r0);
    for (row, &b) in a.as_chunks_mut::<32>().0.iter_mut().zip(&r[..m]) {
        row[0] = (crate::opaque::byte(row[0]) & 0xf0) | b;
    }
    if m == 2 {
        // step 1 alone
        pivot[0] = a[32] >> 4;
        ok &= gf256::is_nonzero(pivot[0]);
        let row_1: &mut [u8; 32] = (&mut a[32..64]).try_into().expect("32 bytes");
        let scaled = p.scale_by_inverse(&pivot[0], p.load(row_1));
        p.store(row_1, scaled);
    }
    if m > 2 {
        // the search of step 1 over the rows in memory, and the bytes of column 2
        for ((c, b), row) in col
            .iter_mut()
            .zip(bytes.iter_mut())
            .zip(&a.as_chunks::<32>().0[1..m])
        {
            *c = crate::opaque::byte(row[0]) >> 4;
            *b = crate::opaque::byte(row[1]);
        }
        // bytes[d] is of row 2 + d
        bytes.copy_within(1..65, 0);
        search(col, searched);
        let mut acc = p.load((&a[32..64]).try_into().expect("32 bytes"));
        for (row_j, &s) in a.as_chunks::<32>().0[2..m].iter().zip(&searched[1..]) {
            acc = p.xor(acc, p.masked(p.load(row_j), mask(s)));
        }

        // steps 1 to m − 1: acc is row i after its search, col its column i
        for i in 1..m {
            let (upper, lower) = a.split_at_mut((i + 1) * 32);
            let row_i: &mut [u8; 32] = (&mut upper[i * 32..]).try_into().expect("32 bytes");
            let lower = &mut lower.as_chunks_mut::<32>().0[..m - i - 1];
            p.store(row_i, acc);
            pivot[0] = (row_i[(i / 2) % 32] >> (4 * (i % 2))) & 0x0f;
            ok &= gf256::is_nonzero(pivot[0]);
            let scaled = p.scale_by_inverse(&pivot[0], acc);
            p.store(row_i, scaled);
            let prepared = p.prepare(scaled);
            let Some((row_next, rest)) = lower.split_first_mut() else {
                break;
            };
            // column i + 1 after this step, and the search of step i + 1 over it: the nibble by
            // a branch on the parity of the step, which is public, as the shift by a variable
            // count LLVM vectorized with a mask that AVX-512 VBMI's VPERMB spread
            // (`sapphirerapids`), an instruction that Intel does not list
            let shift = 4 * ((i + 1) % 2);
            if shift == 0 {
                nibbles::<false>(&mut next[..64], &bytes[..64]);
            } else {
                nibbles::<true>(&mut next[..64], &bytes[..64]);
            }
            element[0] = (row_i[i.div_ceil(2) % 32] >> shift) & 0x0f;
            p.madd::<gf256::Gf16>(&mut next[..64], &col[1..65], element[0]);
            // without the feature `constant-time`, no search where the next pivot is not zero,
            // as in `solve_rows`
            let searching = cfg!(feature = "constant-time") || next[0] == 0;
            if searching {
                search(next, searched);
                // the multipliers of rows i + 1 + d with the masks of the search of step i + 1
                // (of the same rows)
                with_masks(&mut multipliers[1..65], &col[1..65], &searched[..64]);
            } else {
                multipliers[1..65].copy_from_slice(&col[1..65]);
            }
            // the products, the search of step i + 1, and the bytes of column i + 2
            acc = p.xor(p.load(row_next), p.product(&col[1], prepared));
            p.store(row_next, acc);
            let byte = (i / 2 + 1) % 32;
            for ((row_j, c), b) in rest.iter_mut().zip(&multipliers[2..]).zip(later.iter_mut()) {
                let (row, sum) = p.eliminate(p.load(row_j), c, prepared, acc);
                p.store(row_j, row);
                acc = sum;
                *b = row_j[byte];
            }
            core::mem::swap(&mut col, &mut next);
            core::mem::swap(&mut bytes, &mut later);
        }
    }
    // the one decision on secrets, which signing reveals by its retry (`ct`)
    if ctgrind::declassify(ok) == 0 {
        return None;
    }
    // the columns of the triangle, column 0 being the right-hand side, now that of x_0
    p.transpose(cols, a, tmp);
    x.copy_from_slice(&cols[..32]);
    for k in (1..m).rev() {
        let column: &mut [u8; 32] = (&mut cols[k * 32..][..32]).try_into().expect("32 bytes");
        // above the diagonal only: its element k, 1, cleared
        column[k / 2] &= 0xf0u8 >> (4 * (k % 2));
        let xk = [(x[k / 2] >> (4 * (k % 2))) & 0x0f];
        let sum = p.xor(p.load(x), p.product(&xk[0], p.prepare(p.load(column))));
        p.store(x, sum);
    }
    let mut solution = vec![0u8; m];
    crate::gf16::unpack_into(&x[..mb], &mut solution);
    Some(solution)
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
                // as `add` adds, which keeps x86-64 from `VXORPS`
                gf256::add_masked(&mut row_i[i..w], &row_j[i..w], mask);
            }
            #[cfg(not(feature = "constant-time"))]
            {
                if row_i[i] != 0 {
                    break;
                }
                gf256::add(&mut row_i[i..w], &row_j[i..w]);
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

    /// `count` random elements of the field of `params`, one a byte.
    fn random(rng: &mut StdRng, params: &Params, count: usize) -> Vec<u8> {
        let mask = if params.gf16() { 0x0f } else { 0xff };
        (0..count).map(|_| rng.random::<u8>() & mask).collect()
    }

    /// A random vector of `count` elements in the layout of `F`: `F::bytes(count)` bytes, any
    /// byte but over GF(16) one element a byte.
    fn random_vector<F: Field>(rng: &mut StdRng, count: usize) -> Vec<u8> {
        let mask = if F::ONE_LOOKUP { 0x0f } else { 0xff };
        (0..F::bytes(count))
            .map(|_| rng.random::<u8>() & mask)
            .collect()
    }

    /// [`s_and_p3`] of a copy of `p2`, as a vector.
    fn s_of<F: Field>(
        b: Backend,
        p: &Params,
        p1: &[u8],
        p2: &[u8],
        o: &[u8],
        p3: Option<&mut [u8]>,
    ) -> Vec<u8> {
        s_and_p3::<F>(b, p, p1, Aligned::from_slice(p2), o, p3).to_vec()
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
                let p1 = random_vector::<F>(&mut rng, p.p1_len());
                let p2 = random_vector::<F>(&mut rng, p.p2_len());
                let o = random(&mut rng, &p, p.o_len());
                let b = Backend::detect();
                let s = s_of::<F>(b, &p, &p1, &p2, &o, None);
                for _ in 0..3 {
                    let vinegar = random(&mut rng, &p, v);
                    let vt = b.tables::<F>(&vinegar);
                    let expected = linear_part::<F>(b, &p, &s, &vt);
                    assert_eq!(expected.len(), m * F::bytes(m));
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
                let p1 = random_vector::<F>(&mut rng, p.p1_len());
                let p2 = random_vector::<F>(&mut rng, p.p2_len());
                let o = random(&mut rng, &p, p.o_len());
                let vinegar = random(&mut rng, &p, p.v());
                let run = |b: Backend| {
                    // each backend's tables, which serve that backend (`Backend::tables`)
                    let vt = b.tables::<F>(&vinegar);
                    let mut p3 = vec![0u8; F::bytes(p.p3_len())];
                    let s = s_of::<F>(b, &p, &p1, &p2, &o, Some(&mut p3));
                    assert_eq!(s, s_of::<F>(b, &p, &p1, &p2, &o, None), "{b:?}");
                    let l = linear_part::<F>(b, &p, &s, &vt);
                    let implicit = linear_part_implicit::<F>(b, &p, &p1, &p2, &o, &vt);
                    (s, p3, l, implicit, vinegar_part::<F>(b, &p, &p1, &vt))
                };
                let expected = run(Backend::Portable);
                for b in Backend::all() {
                    assert!(run(b) == expected, "{} with {b:?}", p.name());
                }
            });
        }
    }

    /// Over GF(16) the products of the vectors packed two elements a byte, the layout of the
    /// keys, are the packed products of the vectors one element a byte, the layout of 0.2.2, on
    /// every backend: `S`, `P3`, both linear parts and the vinegar part.
    #[test]
    fn packed_layout_agrees_with_one_element_a_byte() {
        use crate::gf16::pack;
        use gf256::{Gf16, Gf16Packed};
        let mut rng = StdRng::seed_from_u64(0x7061_636b);
        let p = Params::IS;
        let p1 = random(&mut rng, &p, p.p1_len());
        let p2 = random(&mut rng, &p, p.p2_len());
        let o = random(&mut rng, &p, p.o_len());
        let vinegar = random(&mut rng, &p, p.v());
        for b in Backend::all() {
            let mut p3 = vec![0u8; p.p3_len()];
            let vt = b.tables::<Gf16>(&vinegar);
            let s = s_of::<Gf16>(b, &p, &p1, &p2, &o, Some(&mut p3));
            let l = linear_part::<Gf16>(b, &p, &s, &vt);
            let implicit = linear_part_implicit::<Gf16>(b, &p, &p1, &p2, &o, &vt);
            let y = vinegar_part::<Gf16>(b, &p, &p1, &vt);
            let (p1_packed, p2_packed) = (pack(&p1), pack(&p2));
            let mut p3_packed = vec![0u8; p.p3_len() / 2];
            let vt = b.tables::<Gf16Packed>(&vinegar);
            let s_packed =
                s_of::<Gf16Packed>(b, &p, &p1_packed, &p2_packed, &o, Some(&mut p3_packed));
            assert_eq!(s_packed, pack(&s), "S, {b:?}");
            assert_eq!(p3_packed, pack(&p3), "P3, {b:?}");
            assert_eq!(
                linear_part::<Gf16Packed>(b, &p, &s_packed, &vt),
                pack(&l),
                "L, {b:?}"
            );
            assert_eq!(
                linear_part_implicit::<Gf16Packed>(b, &p, &p1_packed, &p2_packed, &o, &vt),
                pack(&implicit),
                "implicit L, {b:?}"
            );
            assert_eq!(
                vinegar_part::<Gf16Packed>(b, &p, &p1_packed, &vt),
                pack(&y),
                "{b:?}"
            );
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
            let layout = |v: &[u8]| {
                if F::PACKED {
                    crate::gf16::pack(v)
                } else {
                    v.to_vec()
                }
            };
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
                    // the reference on one element a byte, the solver on the layout of `F`
                    let expected = if F::GF16 {
                        solve_scalar::<gf256::Gf16>(m, &l, &b)
                    } else {
                        solve_scalar::<F>(m, &l, &b)
                    };
                    let (l, b) = (layout(&l), layout(&b));
                    for backend in Backend::all() {
                        assert_eq!(
                            solve::<F>(backend, m, &l, &b),
                            expected,
                            "{field}, m = {m}, trial {trial}, {backend:?}"
                        );
                    }
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x7665_6373);
        check::<gf256::Gf256>(&mut rng, 0xff, &[1, 2, 3, 15, 16, 17, 31, 44, 72, 96]);
        check::<gf256::Gf16>(&mut rng, 0x0f, &[1, 2, 3, 15, 16, 17, 31, 64]);
        check::<gf256::Gf16Packed>(&mut rng, 0x0f, &[2, 4, 14, 16, 18, 30, 32, 34, 62, 64]);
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
