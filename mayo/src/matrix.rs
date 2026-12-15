//! The products of the scheme over its sequences of `m` matrices (`generic/generic_arithmetic.h`,
//! `arithmetic.c`, `arithmetic.h` and `mayo.c` of the reference).
//!
//! A sequence of `m` matrices of the same shape is stored entry by entry, each entry the m-vector
//! of the `m` matrices' elements at that position: row by row over the upper triangle for `P1`
//! and `P3` (`v(v+1)/2` and `o(o+1)/2` entries), row by row for `P2` and `L` (`v·o` entries). The
//! matrices `O` (`v × o`) and `V` (`k × v`, row `i` the vinegar vector `v_i`) hold one element a
//! byte, and the products take the masks of their elements ([`Masks`]), computed once. The
//! m-vectors are arrays of `L` limbs, `L` a constant of the parameter set
//! ([`crate::params::with_shape`]), and the buffers of the keys, flat limbs, are viewed as such
//! ([`mvecs`]).
//!
//! The products are split as MAYO-C's vector backends split them (`neon/shuffle_arithmetic.h`):
//! [`p1_times_o`], [`ot_times_p1o_p2`], [`p1p1t_times_o`], [`p1_times_vt`], [`v_times_pv`],
//! [`v_times_l`], [`wt_times_o`], [`lambda_times_o`] and [`o_times_x`], so that a vector backend
//! can take them over one at a time. Here each m-vector that several scalars multiply is first
//! multiplied by `x`, `x²` and `x³` ([`gf16::x_powers`]), and each product by a scalar then
//! selects with the masks of its bits ([`madd_masked`]): four masks and XORs a limb, where the
//! reference's `m_vec_mul_add` multiplies four times. The sums are the same. The loops over the
//! scalars that multiply one m-vector are [`gf16::madd_columns`], one assembly loop with SSE2.

use alloc::{vec, vec::Vec};
use core::hint::black_box;

use side_channel_toolkit::wipe;
use zeroize::Zeroize;

use crate::gf16::{self, Masks, add, madd_columns, madd_columns_two, madd_masked};
use crate::params::{F_TAIL_LEN, Params, TRI_K_MAX, triangle};

/// The m-vectors of a buffer of limbs, `L` limbs each.
#[inline(always)]
pub(crate) fn mvecs<const L: usize>(buf: &[u64]) -> &[[u64; L]] {
    let (vecs, rest) = buf.as_chunks::<L>();
    debug_assert!(rest.is_empty());
    vecs
}

/// The m-vectors of a buffer of limbs, to change them.
#[inline(always)]
pub(crate) fn mvecs_mut<const L: usize>(buf: &mut [u64]) -> &mut [[u64; L]] {
    let (vecs, rest) = buf.as_chunks_mut::<L>();
    debug_assert!(rest.is_empty());
    vecs
}

/// The masks of every element of a matrix ([`Masks`]).
pub(crate) fn masks(elements: &[u8]) -> Vec<Masks> {
    elements.iter().map(|&e| Masks::new(e)).collect()
}

/// The masks of the elements of `V` (`k × v`, row `j` the vinegar vector `v_j`) in the order of
/// `Vᵀ`: the `k` masks of column `c` of `V` side by side, as the products take them.
pub(crate) fn masks_transposed(v: &[u8], k: usize, out: &mut [Masks]) {
    let cols = v.len() / k;
    for (c, masks) in out.chunks_exact_mut(k).enumerate() {
        for (j, m) in masks.iter_mut().enumerate() {
            *m = Masks::new(v[j * cols + c]);
        }
    }
}

/// The `N` items of `s` from `start`, as an array, so that loops over them run `N` times.
#[inline(always)]
fn fixed<const N: usize, T>(s: &[T], start: usize) -> &[T; N] {
    s[start..][..N].try_into().expect("N items")
}

/// [`fixed`], to change the items.
#[inline(always)]
fn fixed_mut<const N: usize, T>(s: &mut [T], start: usize) -> &mut [T; N] {
    (&mut s[start..][..N]).try_into().expect("N items")
}

/// `acc += P1 O`, `v × o`, with `P1` upper triangular (`P1_times_O`).
pub(crate) fn p1_times_o<const L: usize, const O: usize>(
    p: &Params,
    p1: &[[u64; L]],
    om: &[Masks],
    acc: &mut [[u64; L]],
) {
    let v = p.v();
    let mut entries = p1.iter();
    for r in 0..v {
        let row = fixed_mut::<O, _>(acc, r * O);
        for c in r..v {
            let e = entries.next().expect("an entry of P1");
            madd_columns::<L, 1>(&mut row[..], e, fixed::<O, _>(om, c * O));
        }
    }
}

/// `acc += Oᵀ W` for `W` of `v × o` m-vectors, the `o × o` matrices (`Ot_times_P1O_P2`,
/// `mul_add_mat_trans_x_m_mat`).
pub(crate) fn ot_times_p1o_p2<const L: usize, const O: usize>(
    p: &Params,
    w: &[[u64; L]],
    om: &[Masks],
    acc: &mut [[u64; L]],
) {
    // of a constant length, as in `v_times_w`
    let acc = &mut acc[..O * O];
    for c in 0..p.v() {
        let factors = fixed::<O, _>(om, c * O);
        for (col, e) in fixed::<O, _>(w, c * O).iter().enumerate() {
            // acc[r O + col] for the rows r, a slice of a constant length
            madd_columns::<L, O>(&mut acc[col..][..(O - 1) * O + 1], e, factors);
        }
    }
}

/// `Upper(M)` of the `o × o` matrices `M`: the diagonal kept, `M[r][c] + M[c][r]` above it
/// (`m_upper`).
fn upper<const L: usize>(o: usize, full: &[[u64; L]]) -> Vec<[u64; L]> {
    let mut out = Vec::with_capacity(triangle(o));
    for r in 0..o {
        out.push(full[r * o + r]);
        for c in r + 1..o {
            let mut e = full[r * o + c];
            add(&mut e, &full[c * o + r]);
            out.push(e);
        }
    }
    out
}

/// `Upper(Oᵀ P1 O + Oᵀ P2)`, the block `P3` of the public key, as `o(o+1)/2` m-vectors
/// (`compute_P3` and `m_upper`, with `−1 = 1` in characteristic 2). `p2` becomes `P1 O + P2`, which
/// depends on the secret `O`.
pub(crate) fn p3_upper<const L: usize, const O: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &mut [[u64; L]],
    om: &[Masks],
) -> Vec<[u64; L]> {
    p1_times_o::<L, O>(p, p1, om, p2);
    let mut full = wipe::Secret::new(vec![[0u64; L]; O * O]);
    ot_times_p1o_p2::<L, O>(p, p2, om, &mut full);
    upper(O, &full)
}

/// `L = (P1 + P1ᵀ) O + P2`, in place of `P2` (`P1P1t_times_O`). The diagonal of `P1 + P1ᵀ`
/// vanishes in characteristic 2.
pub(crate) fn p1p1t_times_o<const L: usize, const O: usize>(
    p: &Params,
    p1: &[[u64; L]],
    om: &[Masks],
    l: &mut [[u64; L]],
) {
    let v = p.v();
    let mut entries = p1.iter();
    for r in 0..v {
        for c in r..v {
            let e = entries.next().expect("an entry of P1");
            if c != r {
                // rows r and c of L, different
                let (top, bottom) = l.split_at_mut(c * O);
                madd_columns_two::<L, 1>(
                    &mut top[r * O..][..O],
                    fixed::<O, _>(om, c * O),
                    &mut bottom[..O],
                    fixed::<O, _>(om, r * O),
                    e,
                );
            }
        }
    }
}

/// `acc += P1 Vᵀ`, `v × k`, with `P1` upper triangular (`P1_times_Vt`). `vt` holds the masks of
/// `V` in the order of `Vᵀ` ([`masks_transposed`]).
pub(crate) fn p1_times_vt<const L: usize, const K: usize>(
    p: &Params,
    p1: &[[u64; L]],
    vt: &[Masks],
    acc: &mut [[u64; L]],
) {
    let v = p.v();
    let mut entries = p1.iter();
    for r in 0..v {
        let row = fixed_mut::<K, _>(acc, r * K);
        for c in r..v {
            let e = entries.next().expect("an entry of P1");
            madd_columns::<L, 1>(&mut row[..], e, fixed::<K, _>(vt, c * K));
        }
    }
}

/// `pv += P1 Vᵀ` and `pt += P1ᵀ Vᵀ`, both `v × k`, in one pass over the upper triangle of `P1`
/// (`compute_M_and_VPV_implicit`). MAYO-C's vector backends take two passes (`P1_times_Vt` and
/// `P1t_times_Vt`).
pub(crate) fn p1_and_p1t_times_vt<const L: usize, const K: usize>(
    p: &Params,
    p1: &[[u64; L]],
    vt: &[Masks],
    pv: &mut [[u64; L]],
    pt: &mut [[u64; L]],
) {
    let v = p.v();
    let mut entries = p1.iter();
    for r in 0..v {
        for c in r..v {
            let e = entries.next().expect("an entry of P1");
            madd_columns_two::<L, 1>(
                &mut pv[r * K..][..K],
                fixed::<K, _>(vt, c * K),
                &mut pt[c * K..][..K],
                fixed::<K, _>(vt, r * K),
                e,
            );
        }
    }
}

/// `acc += V W` for `W` of `v × COLS` m-vectors: `k × COLS` m-vectors. With `W = P1 Vᵀ` and
/// `COLS = k` the `k × k` m-vectors `v_iᵀ P1 v_j` (`Vt_times_Pv`), with `W = L` or `P2` and
/// `COLS = o` the matrices `M_i = v_iᵀ L` (`Vt_times_L`, `mul_add_mat_x_m_mat`).
fn v_times_w<const L: usize, const K: usize, const COLS: usize>(
    p: &Params,
    w: &[[u64; L]],
    vt: &[Masks],
    acc: &mut [[u64; L]],
) {
    // of a constant length, so that the bounds of each column's slice below are known: with the
    // length of `acc` LLVM made a jump table of their checks
    let acc = &mut acc[..K * COLS];
    for c in 0..p.v() {
        let factors = fixed::<K, _>(vt, c * K);
        for (col, e) in fixed::<COLS, _>(w, c * COLS).iter().enumerate() {
            // acc[r COLS + col] for the rows r
            madd_columns::<L, COLS>(&mut acc[col..][..(K - 1) * COLS + 1], e, factors);
        }
    }
}

/// `acc += V (P1 Vᵀ)`, the `k × k` m-vectors `v_iᵀ P1 v_j` (`Vt_times_Pv`).
pub(crate) fn v_times_pv<const L: usize, const K: usize>(
    p: &Params,
    pv: &[[u64; L]],
    vt: &[Masks],
    acc: &mut [[u64; L]],
) {
    v_times_w::<L, K, K>(p, pv, vt, acc);
}

/// `acc += V L`, the `k` matrices `M_i = v_iᵀ L` of `o` m-vectors (`Vt_times_L`), or `V P2`.
pub(crate) fn v_times_l<const L: usize, const K: usize, const O: usize>(
    p: &Params,
    l: &[[u64; L]],
    vt: &[Masks],
    acc: &mut [[u64; L]],
) {
    v_times_w::<L, K, O>(p, l, vt, acc);
}

/// `acc += Wᵀ O` for `W` of `v × k` m-vectors: the `k` matrices of `o` m-vectors
/// (`Ut_times_O`, `Wt_times_O`).
pub(crate) fn wt_times_o<const L: usize, const K: usize, const O: usize>(
    p: &Params,
    w: &[[u64; L]],
    om: &[Masks],
    acc: &mut [[u64; L]],
) {
    for r in 0..p.v() {
        let factors = fixed::<O, _>(om, r * O);
        for (j, e) in fixed::<K, _>(w, r * K).iter().enumerate() {
            madd_columns::<L, 1>(&mut acc[j * O..][..O], e, factors);
        }
    }
}

/// `acc[c] += Σ_r O[r][c] λ_r` over the vinegar columns `λ_r` of Λ, `o` m-vectors
/// (`m_lambda_times_O`).
pub(crate) fn lambda_times_o<const L: usize, const O: usize>(
    p: &Params,
    lambda: &[[u64; L]],
    om: &[Masks],
    acc: &mut [[u64; L]],
) {
    let acc = fixed_mut::<O, _>(acc, 0);
    for (r, lam) in lambda.iter().enumerate().take(p.v()) {
        madd_columns::<L, 1>(&mut acc[..], lam, fixed::<O, _>(om, r * O));
    }
}

/// The columns of `O`, `v` elements each, sixteen to a limb, with their multiples by `x`, `x²` and
/// `x³` ([`gf16::x_powers`]), for [`o_times_x`].
pub(crate) fn o_columns<const VL: usize>(
    p: &Params,
    o: &[u8],
) -> wipe::Secret<Vec<[[u64; VL]; 4]>> {
    let (v, od) = (p.v(), p.o());
    let mut cols = wipe::Secret::new(vec![[[0u64; VL]; 4]; od]);
    for (row, elements) in o.chunks_exact(od).enumerate().take(v) {
        for (col, &e) in cols.iter_mut().zip(elements) {
            col[0][row / 16] |= gf16::opaque(u64::from(e)) << (4 * (row % 16));
        }
    }
    for col in cols.iter_mut() {
        gf16::x_powers_in_place(col);
    }
    cols
}

/// `O x` for `x` of `o` elements, `v` elements sixteen to a limb: the sum of `x_c` times column
/// `c` of `O` (`mayo_Ot_rows_times_x`), with the columns of [`o_columns`].
pub(crate) fn o_times_x<const VL: usize>(cols: &[[[u64; VL]; 4]], x: &[u8]) -> [u64; VL] {
    let mut acc = [0u64; VL];
    for (col, &xc) in cols.iter().zip(x) {
        madd_masked(&mut acc, col, &Masks::new(xc));
    }
    acc
}

/// The buffers of [`m_and_vpv`] (and of the vector backends'), allocated once per signature and
/// wiped on drop.
pub(crate) struct SignBuffers {
    /// The `k` matrices `M_i`, `o` m-vectors each (`Mtmp`).
    pub(crate) m: wipe::Secret<Vec<u64>>,
    /// The `k × k` m-vectors `v_iᵀ P1 v_j`.
    pub(crate) vpv: wipe::Secret<Vec<u64>>,
    /// `P1 Vᵀ`, `v × k` m-vectors.
    pub(crate) pv: wipe::Secret<Vec<u64>>,
    /// `P1ᵀ Vᵀ`, without `L` only, and not in the vector backends, which add it to `pv`.
    pub(crate) pt: wipe::Secret<Vec<u64>>,
    /// Whether no attempt has used the buffers since their allocation, which zeroed them.
    fresh: bool,
}

impl SignBuffers {
    /// The buffers of one attempt: `P1ᵀ Vᵀ` apart only for the portable products of a key that holds
    /// `P2` (`!use_l`), the vector backends adding it into `P1 Vᵀ`.
    pub(crate) fn new(p: &Params, use_l: bool, portable: bool) -> Self {
        let (v, o, k, mvl) = (p.v(), p.o(), p.k(), p.m_vec_limbs());
        Self {
            m: wipe::Secret::new(vec![0u64; k * o * mvl]),
            vpv: wipe::Secret::new(vec![0u64; k * k * mvl]),
            pv: wipe::Secret::new(vec![0u64; v * k * mvl]),
            pt: wipe::Secret::new(vec![0u64; if use_l || !portable { 0 } else { v * k * mvl }]),
            fresh: true,
        }
    }

    /// The buffers of an attempt whose products keep `P1 Vᵀ` in their own state and store every
    /// m-vector of `M` and `V P1 Vᵀ` before adding to it (the GFNI backend): no `P1 Vᵀ` here, and
    /// no zeroing between attempts.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    pub(crate) fn without_pv(p: &Params) -> Self {
        let (o, k, mvl) = (p.o(), p.k(), p.m_vec_limbs());
        Self {
            m: wipe::Secret::new(vec![0u64; k * o * mvl]),
            vpv: wipe::Secret::new(vec![0u64; k * k * mvl]),
            pv: wipe::Secret::new(Vec::new()),
            pt: wipe::Secret::new(Vec::new()),
            fresh: true,
        }
    }

    /// Zero buffers for an attempt, which accumulates into them: zeroed again only after an
    /// attempt that failed, the allocation having zeroed them for the first.
    pub(crate) fn start_attempt(&mut self) {
        if !self.fresh {
            self.m.fill(0);
            self.vpv.fill(0);
            self.pv.fill(0);
            self.pt.fill(0);
        }
        self.fresh = false;
    }
}

/// One attempt of signing: the `k` matrices `M_i = v_iᵀ L` and the `k × k` m-vectors
/// `v_iᵀ P1 v_j`, with the linear term folded in as the reference does it
/// (`m_calculate_M_and_VPV` of the generic backend): `Λ_v v_i` joins `v_iᵀ P1 v_0`, and
/// `Λ_v O + Λ_o` joins `M_0`. With `use_l` the key holds `L = (P1 + P1ᵀ) O + P2`
/// (`compute_M_and_VPV`). Without it the key holds `P2`, and `M` comes from `(P1 + P1ᵀ) Vᵀ`, which
/// reuses `P1 Vᵀ` (`compute_M_and_VPV_implicit`). Both give the same results.
#[allow(clippy::too_many_arguments)]
pub(crate) fn m_and_vpv<const L: usize, const K: usize, const O: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2_or_l: &[[u64; L]],
    use_l: bool,
    om: &[Masks],
    vt: &[Masks],
    lambda: &[[u64; L]],
    buf: &mut SignBuffers,
) {
    let v = p.v();
    debug_assert!(p.k() == K && p.o() == O);
    buf.start_attempt();
    let SignBuffers { m, vpv, pv, pt, .. } = buf;
    let (m, vpv, pv) = (mvecs_mut::<L>(m), mvecs_mut::<L>(vpv), mvecs_mut::<L>(pv));
    if use_l {
        v_times_l::<L, K, O>(p, p2_or_l, vt, m);
        p1_times_vt::<L, K>(p, p1, vt, pv);
    } else {
        p1_and_p1t_times_vt::<L, K>(p, p1, vt, pv, mvecs_mut::<L>(pt));
        // Λ_v into column 0 of P1 Vᵀ: V (P1 Vᵀ) then puts Λ_v v_i in entry (i, 0) of VPV, and
        // ((P1 + P1ᵀ) Vᵀ)ᵀ O puts Λ_v O in M_0, without products of their own
        for r in 0..v {
            add(&mut pv[r * K], &lambda[r]);
        }
    }
    v_times_pv::<L, K>(p, pv, vt, vpv);
    if use_l {
        // the linear term, explicitly: Λ_v v_i into VPV[i][0], Λ_v O into M_0
        for (r, lam) in lambda.iter().enumerate().take(v) {
            // vpv[i K] for the rows i
            madd_columns::<L, K>(&mut vpv[..(K - 1) * K + 1], lam, fixed::<K, _>(vt, r * K));
        }
        lambda_times_o::<L, O>(p, lambda, om, m);
    } else {
        // (P1 + P1ᵀ) Vᵀ, the diagonal cancelling, then M = ((P1 + P1ᵀ) Vᵀ)ᵀ O + V P2
        for (a, &b) in pv.as_flattened_mut().iter_mut().zip(pt.iter()) {
            *a = gf16::opaque(*a ^ b);
        }
        wt_times_o::<L, K, O>(p, pv, om, m);
        v_times_l::<L, K, O>(p, p2_or_l, vt, m);
    }
    // Λ_o into M_0 (m_lambda_oil)
    for col in 0..O {
        add(&mut m[col], &lambda[v + col]);
    }
}

/// [`clear_tails`] for public m-vectors, without `opaque` (verification).
pub(crate) fn clear_tails_public<const L: usize>(vecs: &mut [[u64; L]], m: usize) {
    if !m.is_multiple_of(16) {
        let mask = (1u64 << ((m % 16) * 4)) - 1;
        for v in vecs {
            v[L - 1] &= mask;
        }
    }
}

/// Clears the elements past `m` in the last limb of each m-vector.
pub(crate) fn clear_tails<const L: usize>(vecs: &mut [[u64; L]], m: usize) {
    if !m.is_multiple_of(16) {
        let mask = (1u64 << ((m % 16) * 4)) - 1;
        for v in vecs {
            // through `opaque`: with AVX2 and AVX-512 LLVM made this loop gathers and scatters
            v[L - 1] = gf16::opaque(v[L - 1] & mask);
        }
    }
}

/// `y = t − Σ_l z^l (VPV[r][c] + VPV[c][r])` over the whipping schedule, `z^l = Z[r][c]`, a single
/// term on the diagonal, the sum taken in $`\mathbb{F}_{16}[z]/(f(z))`$ by Horner's rule from the
/// highest power down (`compute_rhs`). Signing passes `t`, of secret products.
pub(crate) fn compute_rhs<const L: usize>(
    p: &Params,
    vpv: &mut [[u64; L]],
    t: &[u8],
    y: &mut [u8],
) {
    compute_rhs_with::<L, true>(p, vpv, t, y);
}

/// [`compute_rhs`] of public products: verification passes zero for `t`, which gives the image of
/// the signature. Its masks need no `black_box`, which costs each power of `z` a store and a load.
pub(crate) fn compute_rhs_public<const L: usize>(
    p: &Params,
    vpv: &mut [[u64; L]],
    t: &[u8],
    y: &mut [u8],
) {
    compute_rhs_with::<L, false>(p, vpv, t, y);
}

/// [`compute_rhs`], the masks behind `black_box` where `SECRET`.
#[inline]
fn compute_rhs_with<const L: usize, const SECRET: bool>(
    p: &Params,
    vpv: &mut [[u64; L]],
    t: &[u8],
    y: &mut [u8],
) {
    let (m, k) = (p.m(), p.k());
    if SECRET {
        clear_tails(vpv, m);
    } else {
        clear_tails_public(vpv, m);
    }
    let top_pos = ((m - 1) % 16) * 4;
    // the tail of f times 1, x, x² and x³, an element a nibble: `top · f` is the sum of those that
    // the bits of `top` select (public constants, so four masks for the four products of `mul`)
    let f = p.f_tail();
    let tails: [u64; 4] = core::array::from_fn(|i| {
        f.iter().enumerate().fold(0, |sum, (jj, &fj)| {
            sum | u64::from(gf16::mul(fj, 1 << i)) << (4 * jj)
        })
    });
    // the shifts of `temp` and their products through `gf16::opaque` where they are secret, so
    // that no shift and mask becomes `BEXTR` and no chain of the limbs a vector
    let barrier = |x: u64| if SECRET { gf16::opaque(x) } else { x };
    let mut temp = [0u64; L];
    for (row, col) in p.whip().rev() {
        // times z: every element one place up, the element of degree m − 1 out. The reference
        // leaves the element pushed past m − 1 in the last limb, where nothing reads it.
        let top = barrier(temp[L - 1] >> top_pos) & 0xf;
        temp[L - 1] <<= 4;
        for j in (0..L - 1).rev() {
            temp[j + 1] ^= barrier(temp[j] >> 60);
            temp[j] <<= 4;
        }
        // z^m = f(z) − z^m, as −1 = 1. Where `top` is secret the masks go through `black_box`, as
        // in `gf16::mul`, so that no select on it becomes a branch.
        // (each in general registers on i686, where LLVM put the four in a vector otherwise)
        let mask = |b: u64| {
            let v = 0u64.wrapping_sub(barrier(top >> b) & 1);
            if SECRET { gf16::opaque_x86(v) } else { v }
        };
        let masks = [mask(0), mask(1), mask(2), mask(3)];
        let masks = if SECRET { black_box(masks) } else { masks };
        temp[0] ^= barrier(masks[0] & tails[0])
            ^ barrier(masks[1] & tails[1])
            ^ barrier(masks[2] & tails[2])
            ^ barrier(masks[3] & tails[3]);
        if SECRET {
            add(&mut temp, &vpv[row * k + col]);
            if row != col {
                add(&mut temp, &vpv[col * k + row]);
            }
        } else {
            gf16::add_public(&mut temp, &vpv[row * k + col]);
            if row != col {
                gf16::add_public(&mut temp, &vpv[col * k + row]);
            }
        }
    }
    if SECRET {
        // the elements of the sum a vector at a time, then `t` added
        gf16::decode_limbs(&temp, &mut y[..m]);
        gf16::xor_bytes(&mut y[..m], &t[..m]);
    } else {
        for (i, yi) in y.iter_mut().enumerate().take(m) {
            *yi = t[i] ^ gf16::element_public(&temp, i);
        }
    }
}

/// The matrix of one attempt's linear system, `m` rows of `k·o + 1` elements, one a byte, its
/// last column zero (`compute_A`). For each `z^l = Z[r][c]`, the block of `x_r` gains `z^l M_c`
/// and, off the diagonal, the block of `x_c` gains `z^l M_r`. The products by `z^l` are shifts by
/// `l` rows in words that each hold sixteen rows of one column, transposed afterwards into words
/// that hold sixteen columns of one row, and the `k(k+1)/2` rows above `m` are then reduced
/// modulo `f` once.
pub(crate) fn compute_a<const L: usize>(p: &Params, mm: &mut [[u64; L]], a_out: &mut [u8]) {
    let (m, o, k) = (p.m(), p.o(), p.k());
    let ko = k * o;
    let cols = ko + 1;
    let width = ko.div_ceil(16) * 16;
    let tri = triangle(k);
    let row_blocks = (m + tri).div_ceil(16);
    // one block more: the carry of a shift out of the highest limb of an m-vector
    let mut a = wipe::Secret::new(vec![0u64; width * (row_blocks + 1)]);
    clear_tails(mm, m);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let simd = crate::avx2::detect();
    for (l, (row, col)) in p.whip().enumerate() {
        let (words, bits) = (l / 16, 4 * (l % 16));
        // the block of x_row gains z^l M_col and, off the diagonal, the block of x_col z^l M_row
        let blocks = [(row, col), (col, row)];
        for &(block, m_index) in &blocks[..if row == col { 1 } else { 2 }] {
            let (col0, mcols) = (o * block, &mm[m_index * o..][..o]);
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            match simd {
                Some(simd) => {
                    crate::avx2::add_shifted(simd, &mut a, width, words, col0, mcols, bits)
                }
                None => add_shifted(&mut a, width, words, col0, mcols, bits),
            }
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
            add_shifted(&mut a, width, words, col0, mcols, bits);
        }
    }
    // width is a multiple of 16: the blocks of 16 words tile the rows
    for block in a[..width * row_blocks].as_chunks_mut::<16>().0 {
        transpose_16x16_nibbles(block);
    }
    // the rows m + i fold into the rows i + t: z^(m+i) = Σ_t f_t z^(i+t)
    let f: [Masks; F_TAIL_LEN] = core::array::from_fn(|t| Masks::new(p.f_tail()[t]));
    let mut src = [0u64; TRI_K_MAX];
    let mut dst = [0u64; TRI_K_MAX + F_TAIL_LEN];
    for c in (0..width).step_by(16) {
        // the strided copies, the products and the sums through `gf16::opaque`, which keeps these
        // loops scalar on x86 (built for AVX-512, LLVM had made gathers and scatters of them)
        for (i, s) in src.iter_mut().enumerate().take(tri) {
            let r = m + i;
            *s = gf16::opaque(a[(r / 16) * width + c + r % 16]);
        }
        dst.fill(0);
        for (i, &s) in src.iter().enumerate().take(tri) {
            let powers = gf16::limb_x_powers(s);
            for (t, ft) in f.iter().enumerate() {
                dst[t + i] ^= gf16::opaque(gf16::mul_limb_masked(&powers, ft));
            }
        }
        for (i, &d) in dst.iter().enumerate().take(tri + F_TAIL_LEN - 1) {
            a[(i / 16) * width + c + i % 16] ^= gf16::opaque(d);
        }
    }
    src.zeroize();
    dst.zeroize();
    // the rows, sixteen elements a word, each nibble spread into a byte
    for row in 0..m {
        let base = (row / 16) * width + row % 16;
        let out = &mut a_out[row * cols..][..cols];
        for c in (0..ko).step_by(16) {
            let bytes = spread_nibbles(a[base + c]);
            let n = 16.min(ko - c);
            out[c..c + n].copy_from_slice(&bytes[..n]);
        }
        out[ko] = 0;
    }
}

/// The sixteen nibbles of `word` as sixteen bytes, nibble `j` in byte `j`: each half of eight
/// nibbles spread over eight bytes by shifts and masks (halves of 16 bits apart, then bytes, then
/// nibbles).
#[inline]
fn spread_nibbles(word: u64) -> [u8; 16] {
    #[cfg(not(target_arch = "x86"))]
    let spread = |half: u64| {
        let mut x = half & 0xffff_ffff;
        x = (x | (x << 16)) & 0x0000_ffff_0000_ffff;
        x = (x | (x << 8)) & 0x00ff_00ff_00ff_00ff;
        (x | (x << 4)) & 0x0f0f_0f0f_0f0f_0f0f
    };
    // on i686 the same steps on each 16 bits in a 32-bit word: in 64 bits LLVM took them to SSE2
    // registers and copied one by `MOVAPD`, which is not on Intel's list
    #[cfg(target_arch = "x86")]
    let spread = |half: u64| {
        let bytes = |y: u32| {
            let y = (y | (y << 8)) & 0x00ff_00ff;
            (y | (y << 4)) & 0x0f0f_0f0f
        };
        let half = half as u32;
        u64::from(bytes(half & 0xffff)) | (u64::from(bytes(half >> 16)) << 32)
    };
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&spread(word).to_le_bytes());
    out[8..].copy_from_slice(&spread(word >> 32).to_le_bytes());
    out
}

/// `A[(row0 + l)·width + col + c] ^= M_c[l] << bits` for the limbs `l` of the m-vectors `M_c`,
/// with the carry into the next block of rows (`m_compute_A_acc`). The AVX2 backend takes four
/// columns at a time and leaves an odd last one to this. Out of line: inlined into `compute_a`, it
/// grew that frame, the deepest of signing on AArch64, by 560 bytes.
#[inline(never)]
pub(crate) fn add_shifted<const L: usize>(
    a: &mut [u64],
    width: usize,
    row0: usize,
    col: usize,
    mcols: &[[u64; L]],
    bits: usize,
) {
    for (c, mvec) in mcols.iter().enumerate() {
        for (l, &v) in mvec.iter().enumerate() {
            let v = gf16::opaque(v);
            a[(row0 + l) * width + col + c] ^= v << bits;
            if bits > 0 {
                a[(row0 + l + 1) * width + col + c] ^= v >> (64 - bits);
            }
        }
    }
}

/// Transposes the 16 × 16 matrix of nibbles whose rows are the words of `m`, nibble `j` of word
/// `i` being entry `(i, j)` (`transpose_16x16_nibbles`): swaps of ever larger blocks.
fn transpose_16x16_nibbles(m: &mut [u64; 16]) {
    const EVEN_NIBBLES: u64 = 0x0f0f_0f0f_0f0f_0f0f;
    const EVEN_BYTES: u64 = 0x00ff_00ff_00ff_00ff;
    const EVEN_2BYTES: u64 = 0x0000_ffff_0000_ffff;
    const EVEN_HALF: u64 = 0x0000_0000_ffff_ffff;
    for i in (0..16).step_by(2) {
        let t = ((m[i] >> 4) ^ m[i + 1]) & EVEN_NIBBLES;
        m[i] ^= t << 4;
        m[i + 1] ^= t;
    }
    for i in (0..16).step_by(4) {
        let t0 = ((m[i] >> 8) ^ m[i + 2]) & EVEN_BYTES;
        let t1 = ((m[i + 1] >> 8) ^ m[i + 3]) & EVEN_BYTES;
        m[i] ^= t0 << 8;
        m[i + 1] ^= t1 << 8;
        m[i + 2] ^= t0;
        m[i + 3] ^= t1;
    }
    for i in 0..4 {
        let t0 = ((m[i] >> 16) ^ m[i + 4]) & EVEN_2BYTES;
        let t1 = ((m[i + 8] >> 16) ^ m[i + 12]) & EVEN_2BYTES;
        m[i] ^= t0 << 16;
        m[i + 8] ^= t1 << 16;
        m[i + 4] ^= t0;
        m[i + 12] ^= t1;
    }
    for i in 0..8 {
        let t = ((m[i] >> 32) ^ m[i + 8]) & EVEN_HALF;
        m[i] ^= t << 32;
        m[i + 8] ^= t;
    }
}

/// The `k × k` m-vectors `s_iᵀ P s_j` of the public map at a signature, with `Λ s_i` added to
/// entry `(i, 0)` (`m_calculate_PS_SPS` of the generic backend). `P` has the blocks `P1` and `P2`
/// above `P3`, and the signature `s` holds one element a byte, `k` vectors of `n`. The m-vectors
/// of `P` gather in sixteen bins by the element of `s` that multiplies them, and each set of bins
/// is then summed with its weights ([`gf16::multiply_bins`]). The bins index memory with `s`, as
/// in the reference: the signature is public, as all the inputs are, so the sums take no barrier
/// ([`gf16::add_public`]). The bins of one row of `P Sᵀ` at a time, `k` sets
/// of sixteen m-vectors, stay in the first-level cache where those of the whole product, as the
/// reference holds them, would not (563 KB for MAYO_1). The sums are the same.
pub(crate) fn sps<const L: usize, const K: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &[[u64; L]],
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    let (n, v, o) = (p.n(), p.v(), p.o());
    debug_assert_eq!(p.k(), K);
    // the elements of the k vectors of s that multiply column j of P, each below 16
    let columns: Vec<[u8; K]> = (0..n)
        .map(|j| core::array::from_fn(|col| s[col * n + j] & 0xf))
        .collect();
    let mut bins = vec![[[0u64; L]; 16]; K];
    let bins: &mut [[[u64; L]; 16]; K] = bins.as_mut_slice().try_into().expect("k sets");
    let gather = |bins: &mut [[[u64; L]; 16]; K], e: &[u64; L], j: usize| {
        for (set, &b) in bins.iter_mut().zip(&columns[j]) {
            gf16::add_public(&mut set[usize::from(b)], e);
        }
    };
    // PS = P Sᵀ, n × k, row by row
    let mut ps = Vec::with_capacity(n * K);
    let mut p1_entries = p1.iter();
    for row in 0..v {
        for j in row..v {
            gather(bins, p1_entries.next().expect("an entry of P1"), j);
        }
        for (j, e) in p2[row * o..][..o].iter().enumerate() {
            gather(bins, e, v + j);
        }
        sum_bins(bins, &mut ps);
    }
    let mut p3_entries = p3.iter();
    for row in v..n {
        for j in row..n {
            gather(bins, p3_entries.next().expect("an entry of P3"), j);
        }
        sum_bins(bins, &mut ps);
    }
    // Λ into column 0 of PS: S PS then puts Λ s_i in entry (i, 0) of SPS
    for (r, lam) in lambda.iter().enumerate().take(n) {
        gf16::add_public(&mut ps[r * K], lam);
    }
    // SPS = S PS, k × k, row by row
    let mut sps = Vec::with_capacity(K * K);
    for row in 0..K {
        for j in 0..n {
            let e = usize::from(s[row * n + j] & 0xf);
            for (set, x) in bins.iter_mut().zip(&ps[j * K..][..K]) {
                gf16::add_public(&mut set[e], x);
            }
        }
        sum_bins(bins, &mut sps);
    }
    sps
}

/// Appends the weighted sum of each set of bins to `out`, which leaves the bins empty but for bin
/// 0, whose content no sum reads ([`gf16::multiply_bins`]).
fn sum_bins<const L: usize>(bins: &mut [[[u64; L]; 16]], out: &mut Vec<[u64; L]>) {
    for set in bins {
        out.push(gf16::multiply_bins(set));
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    /// The spread of the nibbles of a word into bytes, against extracting each nibble.
    #[test]
    fn nibbles_spread_into_bytes() {
        let mut word = 0x0123_4567_89ab_cdefu64;
        for _ in 0..64 {
            let expected: [u8; 16] = core::array::from_fn(|j| ((word >> (4 * j)) & 0xf) as u8);
            assert_eq!(spread_nibbles(word), expected, "{word:#x}");
            word = word.rotate_left(13) ^ (word >> 3) ^ 0x9e37_79b9_7f4a_7c15;
        }
    }
    use crate::gf16::{Mults, madd};
    use crate::params::with_shape;

    /// A random m-vector, zero past its `m` elements.
    fn random_mvec<const L: usize>(rng: &mut StdRng, m: usize) -> [u64; L] {
        let mut v: [u64; L] = core::array::from_fn(|_| rng.random());
        if !m.is_multiple_of(16) {
            v[L - 1] &= (1u64 << (4 * (m % 16))) - 1;
        }
        v
    }

    fn random_mvecs<const L: usize>(rng: &mut StdRng, m: usize, len: usize) -> Vec<[u64; L]> {
        (0..len).map(|_| random_mvec(rng, m)).collect()
    }

    fn random_elements(rng: &mut StdRng, len: usize) -> Vec<u8> {
        (0..len).map(|_| rng.random_range(0..16)).collect()
    }

    /// The `dim × dim` matrix of an upper triangle stored row by row, zero below the diagonal.
    fn full_upper<const L: usize>(upper: &[[u64; L]], dim: usize) -> Vec<[u64; L]> {
        let mut full = vec![[0u64; L]; dim * dim];
        let mut entries = upper.iter();
        for r in 0..dim {
            for c in r..dim {
                full[r * dim + c] = *entries.next().expect("an entry");
            }
        }
        full
    }

    /// `out[i][j] = Σ_t a(i, t) · b(t, j)` for `rows × cols` m-vectors, with `a` the scalars and
    /// `b` the m-vectors, by [`madd`] (checked element by element in `gf16`).
    fn product<const L: usize>(
        rows: usize,
        cols: usize,
        inner: usize,
        a: impl Fn(usize, usize) -> u8,
        b: impl Fn(usize, usize) -> [u64; L],
    ) -> Vec<[u64; L]> {
        let mut out = vec![[0u64; L]; rows * cols];
        for i in 0..rows {
            for j in 0..cols {
                for t in 0..inner {
                    madd(&mut out[i * cols + j], &b(t, j), &Mults::new(a(i, t)));
                }
            }
        }
        out
    }

    /// Each kernel against the product of the matrices it stands for, written out.
    fn kernels_are_the_matrix_products<
        const L: usize,
        const VL: usize,
        const K: usize,
        const O: usize,
    >(
        p: &Params,
    ) {
        let mut rng = StdRng::seed_from_u64(0x6b65_726e);
        let (n, m, v, o, k) = (p.n(), p.m(), p.v(), p.o(), p.k());
        let name = p.name();
        let p1 = random_mvecs::<L>(&mut rng, m, triangle(v));
        let full = full_upper(&p1, v);
        let o_el = random_elements(&mut rng, v * o);
        let om = masks(&o_el);
        let v_el = random_elements(&mut rng, k * v);
        let mut vm = vec![Masks::default(); k * v];
        masks_transposed(&v_el, k, &mut vm);
        let w_vo = random_mvecs::<L>(&mut rng, m, v * o);
        let w_vk = random_mvecs::<L>(&mut rng, m, v * k);
        let lambda = random_mvecs::<L>(&mut rng, m, n);

        let mut got = vec![[0u64; L]; v * o];
        p1_times_o::<L, O>(p, &p1, &om, &mut got);
        // the scalars on the right of the m-vectors here
        let mut want = vec![[0u64; L]; v * o];
        for r in 0..v {
            for col in 0..o {
                for c in 0..v {
                    madd(
                        &mut want[r * o + col],
                        &full[r * v + c],
                        &Mults::new(o_el[c * o + col]),
                    );
                }
            }
        }
        assert_eq!(got, want, "P1 O, {name}");

        let mut got = vec![[0u64; L]; o * o];
        ot_times_p1o_p2::<L, O>(p, &w_vo, &om, &mut got);
        let want = product(o, o, v, |r, c| o_el[c * o + r], |c, col| w_vo[c * o + col]);
        assert_eq!(got, want, "Oᵀ W, {name}");

        let mut got = w_vo.clone();
        p1p1t_times_o::<L, O>(p, &p1, &om, &mut got);
        let mut want = w_vo.clone();
        for r in 0..v {
            for col in 0..o {
                for c in 0..v {
                    let mut sym = full[r * v + c];
                    add(&mut sym, &full[c * v + r]);
                    madd(&mut want[r * o + col], &sym, &Mults::new(o_el[c * o + col]));
                }
            }
        }
        assert_eq!(got, want, "(P1 + P1ᵀ) O + W, {name}");

        let mut pv = vec![[0u64; L]; v * k];
        p1_times_vt::<L, K>(p, &p1, &vm, &mut pv);
        let mut want_pv = vec![[0u64; L]; v * k];
        let mut want_pt = vec![[0u64; L]; v * k];
        for r in 0..v {
            for j in 0..k {
                for c in 0..v {
                    madd(
                        &mut want_pv[r * k + j],
                        &full[r * v + c],
                        &Mults::new(v_el[j * v + c]),
                    );
                    madd(
                        &mut want_pt[r * k + j],
                        &full[c * v + r],
                        &Mults::new(v_el[j * v + c]),
                    );
                }
            }
        }
        assert_eq!(pv, want_pv, "P1 Vᵀ, {name}");
        let (mut pv, mut pt) = (vec![[0u64; L]; v * k], vec![[0u64; L]; v * k]);
        p1_and_p1t_times_vt::<L, K>(p, &p1, &vm, &mut pv, &mut pt);
        assert_eq!(pv, want_pv, "P1 Vᵀ in one pass with P1ᵀ Vᵀ, {name}");
        assert_eq!(pt, want_pt, "P1ᵀ Vᵀ, {name}");

        let mut got = vec![[0u64; L]; k * k];
        v_times_pv::<L, K>(p, &w_vk, &vm, &mut got);
        let want = product(k, k, v, |i, c| v_el[i * v + c], |c, j| w_vk[c * k + j]);
        assert_eq!(got, want, "V W (k × k), {name}");

        let mut got = vec![[0u64; L]; k * o];
        v_times_l::<L, K, O>(p, &w_vo, &vm, &mut got);
        let want = product(k, o, v, |i, c| v_el[i * v + c], |c, col| w_vo[c * o + col]);
        assert_eq!(got, want, "V L, {name}");

        let mut got = vec![[0u64; L]; k * o];
        wt_times_o::<L, K, O>(p, &w_vk, &om, &mut got);
        let mut want = vec![[0u64; L]; k * o];
        for j in 0..k {
            for col in 0..o {
                for r in 0..v {
                    madd(
                        &mut want[j * o + col],
                        &w_vk[r * k + j],
                        &Mults::new(o_el[r * o + col]),
                    );
                }
            }
        }
        assert_eq!(got, want, "Wᵀ O, {name}");

        let mut got = vec![[0u64; L]; o];
        lambda_times_o::<L, O>(p, &lambda, &om, &mut got);
        let want = product(o, 1, v, |col, r| o_el[r * o + col], |r, _| lambda[r]);
        assert_eq!(got, want, "Λ_v O, {name}");

        let x = random_elements(&mut rng, o);
        let ox = o_times_x(&o_columns::<VL>(p, &o_el), &x);
        for row in 0..16 * VL {
            let want = if row < v {
                (0..o).fold(0, |acc, c| acc ^ gf16::mul(o_el[row * o + c], x[c]))
            } else {
                0
            };
            assert_eq!(gf16::element(&ox, row), want, "O x row {row}, {name}");
        }

        // s_iᵀ P s_j + (j = 0) Λ s_i, with P = [[P1, P2], [0, P3]] written out
        let p2 = random_mvecs::<L>(&mut rng, m, v * o);
        let p3 = random_mvecs::<L>(&mut rng, m, triangle(o));
        let full3 = full_upper(&p3, o);
        let mut pm = vec![[0u64; L]; n * n];
        for a in 0..n {
            for b in 0..n {
                pm[a * n + b] = match (a < v, b < v) {
                    (true, true) => full[a * v + b],
                    (true, false) => p2[a * o + (b - v)],
                    (false, false) => full3[(a - v) * o + (b - v)],
                    (false, true) => [0; L],
                };
            }
        }
        let s = random_elements(&mut rng, k * n);
        let mut ps = vec![[0u64; L]; n * k];
        for a in 0..n {
            for j in 0..k {
                for b in 0..n {
                    madd(
                        &mut ps[a * k + j],
                        &pm[a * n + b],
                        &Mults::new(s[j * n + b]),
                    );
                }
            }
            add(&mut ps[a * k], &lambda[a]);
        }
        let want = product(k, k, n, |i, a| s[i * n + a], |a, j| ps[a * k + j]);
        assert_eq!(
            sps::<L, K>(p, &p1, &p2, &p3, &s, &lambda),
            want,
            "S P Sᵀ, {name}"
        );
    }

    #[test]
    fn kernels_agree_with_the_matrix_products() {
        for &p in Params::ALL {
            with_shape!(p, [L = m_vec_limbs, VL = v_limbs, K = k, O = o] => {
                kernels_are_the_matrix_products::<L, VL, K, O>(&p)
            });
        }
    }

    #[test]
    fn transpose_is_the_nibble_transpose() {
        let mut m: [u64; 16] =
            core::array::from_fn(|i| (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let before = m;
        transpose_16x16_nibbles(&mut m);
        for i in 0..16 {
            for j in 0..16 {
                assert_eq!(gf16::element(&m[i..], j), gf16::element(&before[j..], i));
            }
        }
        transpose_16x16_nibbles(&mut m);
        assert_eq!(m, before);
    }
}
