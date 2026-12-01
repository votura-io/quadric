//! The products of the scheme over its sequences of `m` matrices (`generic/generic_arithmetic.h`,
//! `arithmetic.c`, `arithmetic.h` and `mayo.c` of the reference).
//!
//! A sequence of `m` matrices of the same shape is stored entry by entry, each entry the m-vector
//! of the `m` matrices' elements at that position: row by row over the upper triangle for `P1`
//! and `P3` (`v(v+1)/2` and `o(o+1)/2` entries), row by row for `P2` and `L` (`v·o` entries). The
//! matrices `O` (`v × o`) and `V` (`k × v`, row `i` the vinegar vector `v_i`) hold one element a
//! byte, and the products take the factors of their elements ([`Mults`]), computed once.

use side_channel_toolkit::wipe;
use zeroize::Zeroize;

use crate::gf16::{self, Mults, add, madd};
use crate::params::{F_TAIL_LEN, M_VEC_LIMBS_MAX, Params, TRI_K_MAX, triangle};

/// The m-vector `i` of a buffer of m-vectors of `mvl` limbs.
#[inline(always)]
fn at(buf: &[u64], i: usize, mvl: usize) -> &[u64] {
    &buf[i * mvl..][..mvl]
}

/// The m-vector `i` of a buffer of m-vectors of `mvl` limbs, to change it.
#[inline(always)]
fn at_mut(buf: &mut [u64], i: usize, mvl: usize) -> &mut [u64] {
    &mut buf[i * mvl..][..mvl]
}

/// The factors of every element of a matrix.
pub(crate) fn mults(elements: &[u8]) -> Vec<Mults> {
    elements.iter().map(|&e| Mults::new(e)).collect()
}

/// `Upper(Oᵀ P1 O + Oᵀ P2)`, the block `P3` of the public key, as `o(o+1)/2` m-vectors
/// (`compute_P3` and `m_upper`, with `−1 = 1` in characteristic 2). `p2` becomes `P1 O + P2`, which
/// depends on the secret `O`.
pub(crate) fn p3_upper(p: &Params, p1: &[u64], p2: &mut [u64], om: &[Mults]) -> Vec<u64> {
    let (v, o, mvl) = (p.v(), p.o(), p.m_vec_limbs());
    // P2 += P1 · O with P1 upper triangular (P1_times_O)
    let mut entry = 0;
    for r in 0..v {
        for c in r..v {
            let e = at(p1, entry, mvl);
            for col in 0..o {
                madd(at_mut(p2, r * o + col, mvl), e, &om[c * o + col]);
            }
            entry += 1;
        }
    }
    // the o × o matrices Oᵀ (P1 O + P2) (mul_add_mat_trans_x_m_mat)
    let mut full = wipe::Secret::new(vec![0u64; o * o * mvl]);
    for r in 0..o {
        for c in 0..v {
            for col in 0..o {
                madd(
                    at_mut(&mut full, r * o + col, mvl),
                    at(p2, c * o + col, mvl),
                    &om[c * o + r],
                );
            }
        }
    }
    // Upper: the diagonal kept, M[r][c] + M[c][r] above it (m_upper)
    let mut upper = vec![0u64; triangle(o) * mvl];
    let mut i = 0;
    for r in 0..o {
        for c in r..o {
            let dst = at_mut(&mut upper, i, mvl);
            dst.copy_from_slice(at(&full, r * o + c, mvl));
            if r != c {
                add(dst, at(&full, c * o + r, mvl));
            }
            i += 1;
        }
    }
    upper
}

/// `L = (P1 + P1ᵀ) O + P2`, in place of `P2` (`P1P1t_times_O`). The diagonal of `P1 + P1ᵀ`
/// vanishes in characteristic 2.
pub(crate) fn add_p1p1t_times_o(p: &Params, p1: &[u64], om: &[Mults], l: &mut [u64]) {
    let (v, o, mvl) = (p.v(), p.o(), p.m_vec_limbs());
    let mut entry = 0;
    for r in 0..v {
        for c in r..v {
            if c != r {
                let e = at(p1, entry, mvl);
                for col in 0..o {
                    madd(at_mut(l, r * o + col, mvl), e, &om[c * o + col]);
                    madd(at_mut(l, c * o + col, mvl), e, &om[r * o + col]);
                }
            }
            entry += 1;
        }
    }
}

/// The buffers of [`m_and_vpv`], allocated once per signature and wiped on drop.
pub(crate) struct SignBuffers {
    /// The `k` matrices `M_i`, `o` m-vectors each (`Mtmp`).
    pub(crate) m: wipe::Secret<Vec<u64>>,
    /// The `k × k` m-vectors `v_iᵀ P1 v_j`.
    pub(crate) vpv: wipe::Secret<Vec<u64>>,
    /// `P1 Vᵀ`, `v × k` m-vectors.
    pv: wipe::Secret<Vec<u64>>,
    /// `P1ᵀ Vᵀ`, without `L` only.
    pt: wipe::Secret<Vec<u64>>,
}

impl SignBuffers {
    pub(crate) fn new(p: &Params, use_l: bool) -> Self {
        let (v, o, k, mvl) = (p.v(), p.o(), p.k(), p.m_vec_limbs());
        Self {
            m: wipe::Secret::new(vec![0u64; k * o * mvl]),
            vpv: wipe::Secret::new(vec![0u64; k * k * mvl]),
            pv: wipe::Secret::new(vec![0u64; v * k * mvl]),
            pt: wipe::Secret::new(vec![0u64; if use_l { 0 } else { v * k * mvl }]),
        }
    }
}

/// One attempt of signing: the `k` matrices `M_i = v_iᵀ L` and the `k × k` m-vectors
/// `v_iᵀ P1 v_j`, with the linear term folded in as the reference does it
/// (`m_calculate_M_and_VPV` of the generic backend): `Λ_v v_i` joins `v_iᵀ P1 v_0`, and
/// `Λ_v O + Λ_o` joins `M_0`. With `use_l` the key holds `L = (P1 + P1ᵀ) O + P2`
/// (`compute_M_and_VPV`). Without it the key holds `P2`, and `M` comes from `(P1 + P1ᵀ) Vᵀ`, which
/// reuses `P1 Vᵀ` (`compute_M_and_VPV_implicit`). Both give the same results.
#[allow(clippy::too_many_arguments)]
pub(crate) fn m_and_vpv(
    p: &Params,
    p1: &[u64],
    p2_or_l: &[u64],
    use_l: bool,
    om: &[Mults],
    vm: &[Mults],
    lambda: &[u64],
    buf: &mut SignBuffers,
) {
    let (v, o, k, mvl) = (p.v(), p.o(), p.k(), p.m_vec_limbs());
    let SignBuffers { m, vpv, pv, pt } = buf;
    m.fill(0);
    vpv.fill(0);
    pv.fill(0);
    pt.fill(0);
    if use_l {
        // M = V L (mul_add_mat_x_m_mat)
        for r in 0..k {
            for c in 0..v {
                let f = &vm[r * v + c];
                for col in 0..o {
                    madd(
                        at_mut(m, r * o + col, mvl),
                        at(p2_or_l, c * o + col, mvl),
                        f,
                    );
                }
            }
        }
        // P1 Vᵀ (P1_times_Vt)
        let mut entry = 0;
        for r in 0..v {
            for c in r..v {
                let e = at(p1, entry, mvl);
                for j in 0..k {
                    madd(at_mut(pv, r * k + j, mvl), e, &vm[j * v + c]);
                }
                entry += 1;
            }
        }
    } else {
        // P1 Vᵀ and P1ᵀ Vᵀ in one pass over the upper triangle of P1
        let mut entry = 0;
        for r in 0..v {
            for c in r..v {
                let e = at(p1, entry, mvl);
                for j in 0..k {
                    madd(at_mut(pv, r * k + j, mvl), e, &vm[j * v + c]);
                    madd(at_mut(pt, c * k + j, mvl), e, &vm[j * v + r]);
                }
                entry += 1;
            }
        }
        // Λ_v into column 0 of P1 Vᵀ: V (P1 Vᵀ) then puts Λ_v v_i in entry (i, 0) of VPV, and
        // ((P1 + P1ᵀ) Vᵀ)ᵀ O puts Λ_v O in M_0, without products of their own
        for r in 0..v {
            add(at_mut(pv, r * k, mvl), at(lambda, r, mvl));
        }
    }
    // VPV = V (P1 Vᵀ) (mul_add_mat_x_m_mat)
    for r in 0..k {
        for c in 0..v {
            let f = &vm[r * v + c];
            for j in 0..k {
                madd(at_mut(vpv, r * k + j, mvl), at(pv, c * k + j, mvl), f);
            }
        }
    }
    if use_l {
        // the linear term, explicitly: Λ_v v_i into VPV[i][0], Λ_v O into M_0
        for i in 0..k {
            for r in 0..v {
                madd(at_mut(vpv, i * k, mvl), at(lambda, r, mvl), &vm[i * v + r]);
            }
        }
        for col in 0..o {
            for r in 0..v {
                madd(at_mut(m, col, mvl), at(lambda, r, mvl), &om[r * o + col]);
            }
        }
    } else {
        // (P1 + P1ᵀ) Vᵀ, the diagonal cancelling, then M = ((P1 + P1ᵀ) Vᵀ)ᵀ O (Wt_times_O)
        for (a, &b) in pv.iter_mut().zip(pt.iter()) {
            *a ^= b;
        }
        for r in 0..v {
            for j in 0..k {
                let w = at(pv, r * k + j, mvl);
                for col in 0..o {
                    madd(at_mut(m, j * o + col, mvl), w, &om[r * o + col]);
                }
            }
        }
        // M += V P2
        for r in 0..k {
            for c in 0..v {
                let f = &vm[r * v + c];
                for col in 0..o {
                    madd(
                        at_mut(m, r * o + col, mvl),
                        at(p2_or_l, c * o + col, mvl),
                        f,
                    );
                }
            }
        }
    }
    // Λ_o into M_0 (m_lambda_oil)
    for col in 0..o {
        add(at_mut(m, col, mvl), at(lambda, v + col, mvl));
    }
}

/// Clears the elements past `m` in the last limb of each m-vector.
fn clear_tails(vecs: &mut [u64], m: usize, mvl: usize) {
    if !m.is_multiple_of(16) {
        let mask = (1u64 << ((m % 16) * 4)) - 1;
        for v in vecs.chunks_exact_mut(mvl) {
            v[mvl - 1] &= mask;
        }
    }
}

/// `y = t − Σ_l z^l (VPV[r][c] + VPV[c][r])` over the whipping schedule, `z^l = Z[r][c]`, a single
/// term on the diagonal, the sum taken in $`\mathbb{F}_{16}[z]/(f(z))`$ by Horner's rule from the
/// highest power down (`compute_rhs`). Signing passes `t`, verification zero, which gives the
/// image of the signature.
pub(crate) fn compute_rhs(p: &Params, vpv: &mut [u64], t: &[u8], y: &mut [u8]) {
    let (m, k, mvl) = (p.m(), p.k(), p.m_vec_limbs());
    clear_tails(vpv, m, mvl);
    let top_pos = ((m - 1) % 16) * 4;
    let f = p.f_tail();
    let mut temp = [0u64; M_VEC_LIMBS_MAX];
    for (row, col) in p.whip().rev() {
        // times z: every element one place up, the element of degree m − 1 out. The reference
        // leaves the element pushed past m − 1 in the last limb, where nothing reads it.
        let top = ((temp[mvl - 1] >> top_pos) & 0xf) as u8;
        temp[mvl - 1] <<= 4;
        for j in (0..mvl - 1).rev() {
            temp[j + 1] ^= temp[j] >> 60;
            temp[j] <<= 4;
        }
        // z^m = f(z) − z^m, as −1 = 1
        for (jj, &fj) in f.iter().enumerate() {
            temp[0] ^= u64::from(gf16::mul(top, fj)) << (4 * jj);
        }
        add(&mut temp[..mvl], at(vpv, row * k + col, mvl));
        if row != col {
            add(&mut temp[..mvl], at(vpv, col * k + row, mvl));
        }
    }
    for (i, yi) in y.iter_mut().enumerate().take(m) {
        *yi = t[i] ^ gf16::element(&temp, i);
    }
}

/// The matrix of one attempt's linear system, `m` rows of `k·o + 1` elements, one a byte, its
/// last column zero (`compute_A`). For each `z^l = Z[r][c]`, the block of `x_r` gains `z^l M_c`
/// and, off the diagonal, the block of `x_c` gains `z^l M_r`. The products by `z^l` are shifts by
/// `l` rows in words that each hold sixteen rows of one column, transposed afterwards into words
/// that hold sixteen columns of one row, and the `k(k+1)/2` rows above `m` are then reduced
/// modulo `f` once.
pub(crate) fn compute_a(p: &Params, mm: &mut [u64], a_out: &mut [u8]) {
    let (m, o, k, mvl) = (p.m(), p.o(), p.k(), p.m_vec_limbs());
    let ko = k * o;
    let cols = ko + 1;
    let width = ko.div_ceil(16) * 16;
    let tri = triangle(k);
    let row_blocks = (m + tri).div_ceil(16);
    // one block more: the carry of a shift out of the highest limb of an m-vector
    let mut a = wipe::Secret::new(vec![0u64; width * (row_blocks + 1)]);
    clear_tails(mm, m, mvl);
    for (l, (row, col)) in p.whip().enumerate() {
        let (words, bits) = (l / 16, 4 * (l % 16));
        add_shifted(
            &mut a,
            width,
            words,
            o * row,
            &mm[col * o * mvl..][..o * mvl],
            mvl,
            bits,
        );
        if row != col {
            add_shifted(
                &mut a,
                width,
                words,
                o * col,
                &mm[row * o * mvl..][..o * mvl],
                mvl,
                bits,
            );
        }
    }
    // width is a multiple of 16: the blocks of 16 words tile the rows
    for block in a[..width * row_blocks].as_chunks_mut::<16>().0 {
        transpose_16x16_nibbles(block);
    }
    // the rows m + i fold into the rows i + t: z^(m+i) = Σ_t f_t z^(i+t)
    let f: [Mults; F_TAIL_LEN] = core::array::from_fn(|t| Mults::new(p.f_tail()[t]));
    let mut src = [0u64; TRI_K_MAX];
    let mut dst = [0u64; TRI_K_MAX + F_TAIL_LEN];
    for c in (0..width).step_by(16) {
        for (i, s) in src.iter_mut().enumerate().take(tri) {
            let r = m + i;
            *s = a[(r / 16) * width + c + r % 16];
        }
        dst.fill(0);
        for (t, ft) in f.iter().enumerate() {
            for i in 0..tri {
                dst[t + i] ^= gf16::mul_limb(src[i], ft);
            }
        }
        for (i, &d) in dst.iter().enumerate().take(tri + F_TAIL_LEN - 1) {
            a[(i / 16) * width + c + i % 16] ^= d;
        }
    }
    src.zeroize();
    dst.zeroize();
    // the rows, sixteen elements a word
    for row in 0..m {
        let base = (row / 16) * width + row % 16;
        let out = &mut a_out[row * cols..][..cols];
        for c in (0..ko).step_by(16) {
            let word = a[base + c];
            for j in 0..16.min(ko - c) {
                out[c + j] = ((word >> (4 * j)) & 0xf) as u8;
            }
        }
        out[ko] = 0;
    }
}

/// `A[(row0 + l)·width + col + c] ^= M_c[l] << bits` for the limbs `l` of the `o` m-vectors
/// `M_c`, with the carry into the next block of rows (`m_compute_A_acc`).
fn add_shifted(
    a: &mut [u64],
    width: usize,
    row0: usize,
    col: usize,
    mcols: &[u64],
    mvl: usize,
    bits: usize,
) {
    for (c, mvec) in mcols.chunks_exact(mvl).enumerate() {
        for (l, &v) in mvec.iter().enumerate() {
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
/// entry `(i, 0)` (`m_calculate_PS_SPS` of the generic backend). `P` has the blocks `P1` and `P2` above `P3`, and the
/// signature `s` hold one element a byte, `k` vectors of `n`. The m-vectors of `P` gather in
/// sixteen bins by the element of `s` that multiplies them, and each set of bins is then summed
/// with its weights ([`gf16::multiply_bins`]). The bins index memory with `s`, as in the
/// reference: the signature is public.
pub(crate) fn sps(
    p: &Params,
    p1: &[u64],
    p2: &[u64],
    p3: &[u64],
    s: &[u8],
    lambda: &[u64],
) -> Vec<u64> {
    let (n, v, o, k, mvl) = (p.n(), p.v(), p.o(), p.k(), p.m_vec_limbs());
    // PS = P Sᵀ, n × k
    let mut bins = vec![0u64; n * k * 16 * mvl];
    let bin = |row: usize, col: usize, e: u8| ((row * k + col) * 16 + usize::from(e)) * mvl;
    let mut entry = 0;
    for row in 0..v {
        for j in row..v {
            let e = at(p1, entry, mvl);
            for col in 0..k {
                let b = bin(row, col, s[col * n + j]);
                add(&mut bins[b..b + mvl], e);
            }
            entry += 1;
        }
        for j in 0..o {
            let e = at(p2, row * o + j, mvl);
            for col in 0..k {
                let b = bin(row, col, s[col * n + v + j]);
                add(&mut bins[b..b + mvl], e);
            }
        }
    }
    let mut entry = 0;
    for row in v..n {
        for j in row..n {
            let e = at(p3, entry, mvl);
            for col in 0..k {
                let b = bin(row, col, s[col * n + j]);
                add(&mut bins[b..b + mvl], e);
            }
            entry += 1;
        }
    }
    let mut ps = vec![0u64; n * k * mvl];
    for (i, set) in bins.chunks_exact_mut(16 * mvl).enumerate() {
        gf16::multiply_bins(set, at_mut(&mut ps, i, mvl), mvl);
    }
    // Λ into column 0 of PS: S PS then puts Λ s_i in entry (i, 0) of SPS
    for r in 0..n {
        add(at_mut(&mut ps, r * k, mvl), at(lambda, r, mvl));
    }
    // SPS = S PS, k × k
    let mut bins = vec![0u64; k * k * 16 * mvl];
    for row in 0..k {
        for j in 0..n {
            let e = s[row * n + j];
            for col in 0..k {
                let b = ((row * k + col) * 16 + usize::from(e)) * mvl;
                add(&mut bins[b..b + mvl], at(&ps, j * k + col, mvl));
            }
        }
    }
    let mut sps = vec![0u64; k * k * mvl];
    for (i, set) in bins.chunks_exact_mut(16 * mvl).enumerate() {
        gf16::multiply_bins(set, at_mut(&mut sps, i, mvl), mvl);
    }
    sps
}

#[cfg(test)]
mod tests {
    use super::*;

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
