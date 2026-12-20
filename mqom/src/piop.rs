//! The polynomial IOP (spec, sections 2.1.2 and 2.5.1, `mqom/piop.py`).
//!
//! For each repetition `e` and packed equation `i`, signing computes the coefficients of
//! `P_z,i = P_xᵀ Â_i P_x + b̂_iᵀ P_x·X − ŷ_i·X²` but its degree-2 term:
//! `z0 = t0ᵀ x0` and `z1 = t0ᵀ x + t1ᵀ x0` with `t0 = Â_i x0` and `t1 = Â_i x + b̂_i`
//! (`ComputePz`, Algorithm 6). Verification evaluates the same at `r`. The τ products `Â_i x0[e]`
//! come from one pass of `Equations::rows` over τ lanes.

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::blc::Commitment;
#[cfg(not(quadric_mqom_memory = "low"))]
use crate::blc::Evaluation;
use crate::field::LaneDot;
#[cfg(not(quadric_mqom_memory = "low"))]
use crate::mq::Equations;
use crate::mq::Lanes;
use crate::params::{Ext, Params};
use crate::xof::domain;
#[cfg(not(quadric_mqom_memory = "low"))]
use crate::xof::xof_of_inputs;

/// `$f::<W>($args)` for the words of a batch of τ lanes (τ from 10 to 36: two to five words).
macro_rules! with_words {
    ($words:expr, $f:ident($($arg:expr),*)) => {
        match $words {
            1 => $f::<1>($($arg),*),
            2 => $f::<2>($($arg),*),
            3 => $f::<3>($($arg),*),
            4 => $f::<4>($($arg),*),
            5 => $f::<5>($($arg),*),
            6 => $f::<6>($($arg),*),
            _ => unreachable!("at most 48 repetitions"),
        }
    };
}

/// The kernels of the lane products, over the accumulator `$dot`: [`LaneDot`] (NEON or portable),
/// or `field::avx2::Dot` in the copy compiled for AVX2 (x86-64), whose functions then run only
/// after the detection (`lane_z`, `lane_vz`).
macro_rules! lane_kernels {
    ($dot:ident $(, #[$attr:meta])*) => {
        /// `Σ_k a_k ⊙ b_k` over K into vector `v` of `out`, for the pairs of vectors that `pairs`
        /// gives (`(i, j)`: vector i of a, vector j of b), lane by lane.
        $(#[$attr])*
        fn lane_dot<const W: usize>(
            ext: Ext,
            pairs: impl Iterator<Item = (usize, usize)>,
            a: &Lanes,
            b: &Lanes,
            out: &mut Lanes,
            v: usize,
        ) {
            let mut acc = $dot::<W>::new();
            match ext {
                Ext::Gf256 => {
                    for (i, j) in pairs {
                        acc.add256(a.vector(i).0, b.vector(j).0);
                    }
                    acc.finish256(out.vector_mut(v).0);
                }
                Ext::Gf65536 => {
                    for (i, j) in pairs {
                        let ((a0, a1), (b0, b1)) = (a.vector(i), b.vector(j));
                        acc.add65536(a0, a1, b0, b1);
                    }
                    let (lo, hi) = out.vector_mut(v);
                    acc.finish65536(lo, hi);
                }
            }
        }

        /// `z0_i = Σ_j x0_j·t0_ij` and `z1_i = Σ_j t0_ij·x_j + t1_ij·x0_j` for every equation, lane
        /// by lane over the τ repetitions: `x` and `t1` (the same in every lane) come as broadcast
        /// batches.
        $(#[$attr])*
        #[cfg(not(quadric_mqom_memory = "low"))]
        #[allow(clippy::too_many_arguments)]
        pub(super) fn lane_z<const W: usize>(
            ext: Ext,
            t0: &Lanes,
            x0: &Lanes,
            lifted: &Lanes,
            t1: &Lanes,
            n: usize,
            m_hat: usize,
            tau: usize,
        ) -> (Lanes, Lanes) {
            let mut z0 = Lanes::zeroed(ext, m_hat, tau);
            let mut z1 = Lanes::zeroed(ext, m_hat, tau);
            for i in 0..m_hat {
                lane_dot::<W>(ext, (0..n).map(|j| (j, i * n + j)), x0, t0, &mut z0, i);
                // t0_ij·x_j, then t1_ij·x0_j: the second batch's pairs come after the first's
                let mut acc = $dot::<W>::new();
                match ext {
                    Ext::Gf256 => {
                        for j in 0..n {
                            acc.add256(t0.vector(i * n + j).0, lifted.vector(j).0);
                            acc.add256(t1.vector(i * n + j).0, x0.vector(j).0);
                        }
                        acc.finish256(z1.vector_mut(i).0);
                    }
                    Ext::Gf65536 => {
                        for j in 0..n {
                            let ((a0, a1), (b0, b1)) = (t0.vector(i * n + j), lifted.vector(j));
                            acc.add65536(a0, a1, b0, b1);
                            let ((a0, a1), (b0, b1)) = (t1.vector(i * n + j), x0.vector(j));
                            acc.add65536(a0, a1, b0, b1);
                        }
                        let (lo, hi) = z1.vector_mut(i);
                        acc.finish65536(lo, hi);
                    }
                }
            }
            (z0, z1)
        }

        /// `Σ_i g_ri ⊙ z_i` for every row `r` of the η × m̂ batch `g` (row by row), lane by lane:
        /// `Γ[e]·z[e]` of every repetition at once.
        $(#[$attr])*
        #[cfg(not(quadric_mqom_memory = "low"))]
        pub(super) fn lane_batch<const W: usize>(
            ext: Ext,
            g: &Lanes,
            z: &Lanes,
            eta: usize,
            m_hat: usize,
            tau: usize,
        ) -> Lanes {
            let mut out = Lanes::zeroed(ext, eta, tau);
            for r in 0..eta {
                lane_dot::<W>(ext, (0..m_hat).map(|i| (r * m_hat + i, i)), g, z, &mut out, r);
            }
            out
        }

        /// `v_z,i = (Â_i v_x + b̂_i·r)ᵀ v_x − ŷ_i·r² = Σ_j t_ij·v_x,j + r·Σ_j b̂_ij·v_x,j + ŷ_i·r²`
        /// for every equation, lane by lane: `b̂` and `ŷ` come as broadcast batches, `r` and `r²`
        /// as batches.
        $(#[$attr])*
        #[cfg(not(quadric_mqom_memory = "low"))]
        #[allow(clippy::too_many_arguments)]
        pub(super) fn lane_vz<const W: usize>(
            ext: Ext,
            t: &Lanes,
            vx: &Lanes,
            b: &Lanes,
            y: &Lanes,
            r: &Lanes,
            r2: &Lanes,
            n: usize,
            m_hat: usize,
            tau: usize,
        ) -> Lanes {
            let mut out = Lanes::zeroed(ext, m_hat, tau);
            let mut sums = Lanes::zeroed(ext, 2, tau);
            for i in 0..m_hat {
                lane_dot::<W>(ext, (0..n).map(|j| (i * n + j, j)), t, vx, &mut sums, 0);
                lane_dot::<W>(ext, (0..n).map(|j| (i * n + j, j)), b, vx, &mut sums, 1);
                // r·Σ b̂_ij·v_x,j + ŷ_i·r², then the first sum added
                let mut acc = Lanes::zeroed(ext, 2, tau);
                lane_dot::<W>(ext, [(0, 1)].into_iter(), r, &sums, &mut acc, 0);
                lane_dot::<W>(ext, [(i, 0)].into_iter(), y, r2, &mut acc, 1);
                let (o_lo, o_hi) = out.vector_mut(i);
                let ((s_lo, s_hi), (a_lo, a_hi), (c_lo, c_hi)) =
                    (sums.vector(0), acc.vector(0), acc.vector(1));
                for (k, o) in o_lo.iter_mut().enumerate() {
                    *o = s_lo[k] ^ a_lo[k] ^ c_lo[k];
                }
                for (k, o) in o_hi.iter_mut().enumerate() {
                    *o = s_hi[k] ^ a_hi[k] ^ c_hi[k];
                }
            }
            out
        }

        /// The low-memory mode's `lane_z` for one equation, from its column sums
        /// `acc_k = Σ_{j ≥ k} Â[j][k]·xl_j` (`mq::transposed_products`): `z0 = Σ_k x0_k ⊙ acc_k`
        /// and `z1 = Σ_k acc_k ⊙ lift(x_k) + t1_k ⊙ x0_k`, with `t1_k = acc_k(lane τ) + b̂_k`, into
        /// vector `v` of `z0` and `z1`, lane by lane. The scalars `lift(x_k)` and `t1_k` are the
        /// same in every lane, broadcast here rather than stored, on NEON from memory (`LD1R`): a
        /// secret moved from a general register into the vector registers would take `FMOV`
        /// (general), which DIT does not cover.
        $(#[$attr])*
        #[cfg(quadric_mqom_memory = "low")]
        #[allow(clippy::too_many_arguments)]
        pub(super) fn lane_z_row<const W: usize>(
            ext: Ext,
            acc: &Lanes,
            x0: &Lanes,
            lifted: &[u16],
            t1: &[u16],
            z0: &mut Lanes,
            z1: &mut Lanes,
            v: usize,
        ) {
            let n = lifted.len();
            lane_dot::<W>(ext, (0..n).map(|k| (k, k)), x0, acc, z0, v);
            // the scalars by reference: on NEON broadcast from memory
            let mut d = $dot::<W>::new();
            match ext {
                Ext::Gf256 => {
                    for k in 0..n {
                        d.add256_scalar(acc.vector(k).0, &lifted[k]);
                        d.add256_scalar(x0.vector(k).0, &t1[k]);
                    }
                    d.finish256(z1.vector_mut(v).0);
                }
                Ext::Gf65536 => {
                    for k in 0..n {
                        let (a_lo, a_hi) = acc.vector(k);
                        d.add65536_scalar(a_lo, a_hi, &lifted[k]);
                        let (x_lo, x_hi) = x0.vector(k);
                        d.add65536_scalar(x_lo, x_hi, &t1[k]);
                    }
                    let (lo, hi) = z1.vector_mut(v);
                    d.finish65536(lo, hi);
                }
            }
        }

        /// The low-memory mode's `lane_vz` for one equation, from its column sums
        /// `acc_k = Σ_{j ≥ k} Â[j][k]·v_x,j`: `Σ_k acc_k ⊙ v_x,k + r·Σ_j b̂_j·v_x,j + ŷ·r²` into
        /// vector `v` of `out`, lane by lane, `b̂` and `ŷ` broadcast here (as [`lane_z_row`]'s).
        $(#[$attr])*
        #[cfg(quadric_mqom_memory = "low")]
        #[allow(clippy::too_many_arguments)]
        pub(super) fn lane_vz_row<const W: usize>(
            ext: Ext,
            acc: &Lanes,
            vx: &Lanes,
            b: &[u16],
            y: u16,
            r: &Lanes,
            r2: &Lanes,
            out: &mut Lanes,
            v: usize,
        ) {
            let n = b.len();
            let lanes = r.lanes();
            let mut sums = Lanes::zeroed(ext, 2, lanes);
            lane_dot::<W>(ext, (0..n).map(|k| (k, k)), acc, vx, &mut sums, 0);
            // Σ_j b̂_j·v_x,j, then r times it and ŷ·r²
            let mut d = $dot::<W>::new();
            let mut e = $dot::<W>::new();
            let (r2_lo, r2_hi) = r2.vector(0);
            match ext {
                Ext::Gf256 => {
                    for j in 0..n {
                        d.add256_scalar(vx.vector(j).0, &b[j]);
                    }
                    d.finish256(sums.vector_mut(1).0);
                    e.add256_scalar(r2_lo, &y);
                }
                Ext::Gf65536 => {
                    for j in 0..n {
                        let (v_lo, v_hi) = vx.vector(j);
                        d.add65536_scalar(v_lo, v_hi, &b[j]);
                    }
                    let (lo, hi) = sums.vector_mut(1);
                    d.finish65536(lo, hi);
                    e.add65536_scalar(r2_lo, r2_hi, &y);
                }
            }
            let mut acc2 = Lanes::zeroed(ext, 2, lanes);
            lane_dot::<W>(ext, [(0, 1)].into_iter(), r, &sums, &mut acc2, 0);
            match ext {
                Ext::Gf256 => e.finish256(acc2.vector_mut(1).0),
                Ext::Gf65536 => {
                    let (lo, hi) = acc2.vector_mut(1);
                    e.finish65536(lo, hi);
                }
            }
            let (o_lo, o_hi) = out.vector_mut(v);
            let ((s_lo, s_hi), (a_lo, a_hi), (c_lo, c_hi)) =
                (sums.vector(0), acc2.vector(0), acc2.vector(1));
            for (k, o) in o_lo.iter_mut().enumerate() {
                *o = s_lo[k] ^ a_lo[k] ^ c_lo[k];
            }
            for (k, o) in o_hi.iter_mut().enumerate() {
                *o = s_hi[k] ^ a_hi[k] ^ c_hi[k];
            }
        }

        /// `Σ_i g_i ⊙ z_i` over the m̂ vectors of `g` (one row of every Γ\[e\]) into vector `v` of
        /// `out`, lane by lane: the low-memory mode's `lane_batch`, a row at a time.
        $(#[$attr])*
        #[cfg(quadric_mqom_memory = "low")]
        pub(super) fn lane_row<const W: usize>(
            ext: Ext,
            g: &Lanes,
            z: &Lanes,
            m_hat: usize,
            out: &mut Lanes,
            v: usize,
        ) {
            lane_dot::<W>(ext, (0..m_hat).map(|i| (i, i)), g, z, out, v);
        }
    };
}

/// The kernels on [`LaneDot`].
mod portable {
    use super::*;
    lane_kernels!(LaneDot);
}

/// The kernels on AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2 {
    use super::*;
    use crate::field::avx2::Dot;
    lane_kernels!(Dot, #[target_feature(enable = "avx2")]);
}

/// The kernels with GFNI ([`crate::field::avx2::DotGfni`]), after [`crate::x86::proof::Gfni`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod gfni {
    use super::*;
    use crate::field::avx2::DotGfni as Dot;
    lane_kernels!(Dot, #[target_feature(enable = "avx2,gfni")]);
}

/// [`portable::lane_z`], or its copy for AVX2 or for GFNI where the processor has them.
#[allow(clippy::too_many_arguments)]
#[cfg(not(quadric_mqom_memory = "low"))]
fn lane_z<const W: usize>(
    ext: Ext,
    t0: &Lanes,
    x0: &Lanes,
    lifted: &Lanes,
    t1: &Lanes,
    n: usize,
    m_hat: usize,
    tau: usize,
) -> (Lanes, Lanes) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::lane_z::<W>(ext, t0, x0, lifted, t1, n, m_hat, tau) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Avx2::detect() {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        return unsafe { avx2::lane_z::<W>(ext, t0, x0, lifted, t1, n, m_hat, tau) };
    }
    portable::lane_z::<W>(ext, t0, x0, lifted, t1, n, m_hat, tau)
}

/// [`portable::lane_batch`], or its copy for AVX2 or for GFNI where the processor has them.
#[cfg(not(quadric_mqom_memory = "low"))]
fn lane_batch<const W: usize>(
    ext: Ext,
    g: &Lanes,
    z: &Lanes,
    eta: usize,
    m_hat: usize,
    tau: usize,
) -> Lanes {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::lane_batch::<W>(ext, g, z, eta, m_hat, tau) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Avx2::detect() {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        return unsafe { avx2::lane_batch::<W>(ext, g, z, eta, m_hat, tau) };
    }
    portable::lane_batch::<W>(ext, g, z, eta, m_hat, tau)
}

/// `Γ[e]`, the η×m̂ batching matrix of repetition `e` (`XOF_8(com1[e])`, row by row), of every
/// repetition as one batch of η·m̂ vectors over τ lanes: entry `(r, i)` of `Γ[e]` in lane `e` of
/// vector `r·m̂ + i`. The τ calls of the XOF run several at a time ([`xof_of_inputs`]).
#[cfg(not(quadric_mqom_memory = "low"))]
fn gammas(params: &Params, com1: impl Iterator<Item = impl AsRef<[u8]>>) -> Lanes {
    let (ext, eta, m_hat, tau) = (params.ext(), params.eta(), params.m_hat(), params.tau());
    let inputs: Vec<Vec<u8>> = com1
        .map(|c| [&[domain::GAMMA][..], c.as_ref()].concat())
        .collect();
    let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let mut bytes = vec![vec![0u8; eta * m_hat * params.ext_bytes()]; inputs.len()];
    xof_of_inputs(params.lambda(), &refs, &mut bytes);
    let mut g = Lanes::zeroed(ext, eta * m_hat, tau);
    for (e, b) in bytes.iter().enumerate() {
        for k in 0..eta * m_hat {
            g.set(k, e, ext.get(b, k));
        }
    }
    g
}

/// The serialized `u[e] + Γ[e]·z[e]` of every repetition, from the lane sums of `lane_batch`.
fn batched<'a>(params: &Params, sums: &Lanes, u: impl Iterator<Item = &'a [u16]>) -> Vec<Vec<u8>> {
    let ext = params.ext();
    u.enumerate()
        .map(|(e, ue)| {
            let mut out = vec![0u8; params.u_bytes()];
            for (r, &v) in ue.iter().enumerate() {
                ext.set(&mut out, r, v ^ sums.get(r, e));
            }
            out
        })
        .collect()
}

/// [`portable::lane_vz`], or its copy for AVX2 or for GFNI where the processor has them.
#[allow(clippy::too_many_arguments)]
#[cfg(not(quadric_mqom_memory = "low"))]
fn lane_vz<const W: usize>(
    ext: Ext,
    t: &Lanes,
    vx: &Lanes,
    b: &Lanes,
    y: &Lanes,
    r: &Lanes,
    r2: &Lanes,
    n: usize,
    m_hat: usize,
    tau: usize,
) -> Lanes {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::lane_vz::<W>(ext, t, vx, b, y, r, r2, n, m_hat, tau) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Avx2::detect() {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        return unsafe { avx2::lane_vz::<W>(ext, t, vx, b, y, r, r2, n, m_hat, tau) };
    }
    portable::lane_vz::<W>(ext, t, vx, b, y, r, r2, n, m_hat, tau)
}

/// The bytes that [`compute_alpha`] and [`recompute_alpha0`] hold beside the expanded equations,
/// a lower bound: two vectors of lanes for every row of every equation (in τ lanes: `t0` and the
/// broadcast `t1`, or the products and the broadcast `b̂`), one for every unknown (`lift(x)`, or
/// `v_x`), and an element for every row (`t1`, or `b̂`).
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    target_os = "linux",
    target_env = "gnu"
))]
pub(crate) fn heap_bytes(params: &Params) -> usize {
    let (n, rows) = (params.n(), params.m_hat() * params.n());
    let vector = params.tau().div_ceil(8) * 8 * params.ext_bytes();
    (2 * rows + n) * vector + 2 * rows
}

/// `ComputePAlpha` (Algorithm 5): the serialized `α0[e]` and `α1[e]` of every repetition, `x`
/// serialized. The products run over the τ repetitions at once, lane by lane ([`LaneDot`]).
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn compute_alpha(
    params: &Params,
    eqs: &Equations,
    x: &[u8],
    com: &Commitment,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (ext, base, n, m_hat, tau) = (
        params.ext(),
        params.base(),
        params.n(),
        params.m_hat(),
        params.tau(),
    );
    let lifted_x: wipe::SecretVec<u16> =
        wipe::SecretVec::from_vec((0..n).map(|j| base.lift(base.get(x, j))).collect());
    // the lanes x0[e] and, in lane τ, lift(x): one product by the equations gives t0[e] = Âx0[e]
    // and Â·lift(x), so t1 = Âx + b̂ (one more lane is one more word only for τ = 16)
    let mut xl = com.x0.relaned(tau + 1);
    for (k, &v) in lifted_x.iter().enumerate() {
        xl.set(k, tau, v);
    }
    let t = eqs.rows(&xl);
    let t1: wipe::SecretVec<u16> = wipe::SecretVec::from_vec(
        (0..m_hat * n)
            .map(|v| t.get(v, tau) ^ eqs.b(v / n, v % n))
            .collect(),
    );
    let t0 = t.into_lanes(tau);
    let lifted = Lanes::broadcast(ext, &lifted_x, tau);
    let t1b = Lanes::broadcast(ext, &t1, tau);
    let words = com.x0.words();
    let (z0, z1) = with_words!(
        words,
        lane_z(ext, &t0, &com.x0, &lifted, &t1b, n, m_hat, tau)
    );
    // α0[e] = u0[e] + Γ[e]·z0[e] and α1[e] = u1[e] + Γ[e]·z1[e], every repetition at once
    let g = gammas(params, com.com1.iter());
    let eta = params.eta();
    let s0 = with_words!(words, lane_batch(ext, &g, &z0, eta, m_hat, tau));
    let s1 = with_words!(words, lane_batch(ext, &g, &z1, eta, m_hat, tau));
    (
        batched(params, &s0, com.u0.iter().map(|u| &u[..])),
        batched(params, &s1, com.u1.iter().map(|u| &u[..])),
    )
}

/// `RecomputePAlpha` (Algorithm 7): the serialized `α0[e]` of every repetition, from the
/// evaluations of the opening, the challenge and `ŷ`. Public data, the products lane by lane over
/// the τ repetitions as in signing.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn recompute_alpha0(
    params: &Params,
    eqs: &Equations,
    y: &[u8],
    evals: &[Evaluation],
    i_star: &[usize],
) -> Vec<Vec<u8>> {
    let (ext, n, m_hat, tau) = (params.ext(), params.n(), params.m_hat(), params.tau());
    let mut lanes = Lanes::zeroed(ext, n, tau);
    let mut r = Lanes::zeroed(ext, 1, tau);
    let mut r2 = Lanes::zeroed(ext, 1, tau);
    for (e, ev) in evals.iter().enumerate() {
        for (k, &v) in ev.x_eval.iter().enumerate() {
            lanes.set(k, e, v);
        }
        let re = Ext::omega(i_star[e]);
        r.set(0, e, re);
        r2.set(0, e, ext.mul(re, re));
    }
    let t = eqs.rows(&lanes);
    let b: Vec<u16> = (0..m_hat * n).map(|k| eqs.b(k / n, k % n)).collect();
    let b = Lanes::broadcast(ext, &b, tau);
    let ys: Vec<u16> = (0..m_hat).map(|i| ext.get(y, i)).collect();
    let ys = Lanes::broadcast(ext, &ys, tau);
    let words = lanes.words();
    let vz = with_words!(
        words,
        lane_vz(ext, &t, &lanes, &b, &ys, &r, &r2, n, m_hat, tau)
    );
    // α0 = P_α(r) − α1·r, P_α(r) = v_u + Γ·v_z, every repetition at once
    let g = gammas(params, evals.iter().map(|ev| &ev.com1));
    let s = with_words!(words, lane_batch(ext, &g, &vz, params.eta(), m_hat, tau));
    let mut out = batched(params, &s, evals.iter().map(|ev| ev.u_eval.as_slice()));
    for ((alpha0, ev), &i) in out.iter_mut().zip(evals).zip(i_star) {
        let re = Ext::omega(i);
        for k in 0..params.eta() {
            let a = ext.get(alpha0, k) ^ ext.mul(ext.get(&ev.alpha1, k), re);
            ext.set(alpha0, k, a);
        }
    }
    out
}

// The low-memory mode (`--cfg quadric_mqom_memory="low"`): the equations streamed from their PRG
// and applied to every repetition while each is at hand (`mq::transposed_products`), and Γ read a
// row at a time, so that neither the expanded triangles nor the products of every equation nor
// the Γ of every repetition are ever stored.

/// [`portable::lane_z_row`], or its copy for AVX2 or for GFNI where the processor has them.
#[cfg(quadric_mqom_memory = "low")]
#[allow(clippy::too_many_arguments)]
fn lane_z_row<const W: usize>(
    ext: Ext,
    acc: &Lanes,
    x0: &Lanes,
    lifted: &[u16],
    t1: &[u16],
    z0: &mut Lanes,
    z1: &mut Lanes,
    v: usize,
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::lane_z_row::<W>(ext, acc, x0, lifted, t1, z0, z1, v) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Avx2::detect() {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        return unsafe { avx2::lane_z_row::<W>(ext, acc, x0, lifted, t1, z0, z1, v) };
    }
    portable::lane_z_row::<W>(ext, acc, x0, lifted, t1, z0, z1, v)
}

/// [`portable::lane_vz_row`], or its copy for AVX2 or for GFNI where the processor has them.
#[cfg(quadric_mqom_memory = "low")]
#[allow(clippy::too_many_arguments)]
fn lane_vz_row<const W: usize>(
    ext: Ext,
    acc: &Lanes,
    vx: &Lanes,
    b: &[u16],
    y: u16,
    r: &Lanes,
    r2: &Lanes,
    out: &mut Lanes,
    v: usize,
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::lane_vz_row::<W>(ext, acc, vx, b, y, r, r2, out, v) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Avx2::detect() {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        return unsafe { avx2::lane_vz_row::<W>(ext, acc, vx, b, y, r, r2, out, v) };
    }
    portable::lane_vz_row::<W>(ext, acc, vx, b, y, r, r2, out, v)
}

/// [`portable::lane_row`], or its copy for AVX2 or for GFNI where the processor has them.
#[cfg(quadric_mqom_memory = "low")]
fn lane_row<const W: usize>(
    ext: Ext,
    g: &Lanes,
    z: &Lanes,
    m_hat: usize,
    out: &mut Lanes,
    v: usize,
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::lane_row::<W>(ext, g, z, m_hat, out, v) };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Avx2::detect() {
        // SAFETY: the processor has AVX2: `_proof` is the proof.
        return unsafe { avx2::lane_row::<W>(ext, g, z, m_hat, out, v) };
    }
    portable::lane_row::<W>(ext, g, z, m_hat, out, v)
}

/// The bytes that the equations of one pass over the rows take, their column sums and their streams
/// ([`crate::mq::transposed_products`]): more equations a pass form the multiples of each row fewer
/// times, for more memory.
#[cfg(quadric_mqom_memory = "low")]
const PASS_BYTES: usize = 16 * 1024;

/// The number of equations of a pass, their column sums and streams within [`PASS_BYTES`], at
/// least one. A stream holds a key schedule and a batch of blocks (at most 32), its cipher counted
/// as the 992 bytes of 0.1.4's ([`crate::rijndael::CIPHER_ROOM`]), so that a pass takes at least as
/// many equations as in 0.1.4 whatever the backend, for a stream smaller by the difference. Where
/// the pass forms tables of multiples (not with GFNI), as many more equations as the bytes that
/// its tables by halves of a byte save against the 256 rows of 0.1.7's hold, each counted at the
/// room above, so that a pass and its tables take no more memory than in 0.1.7
/// ([`crate::mq::table_room_saved`]).
#[cfg(quadric_mqom_memory = "low")]
fn equations_per_pass(params: &Params, words: usize) -> usize {
    let sums = params.n() * words * 8 * params.ext_bytes();
    let stream = core::mem::size_of::<crate::mq::EquationStream>()
        - core::mem::size_of::<crate::rijndael::Cipher>()
        + crate::rijndael::CIPHER_ROOM
        + 32 * params.lambda();
    let each = sums + stream;
    let per = (PASS_BYTES / each).clamp(1, params.m_hat());
    (per + crate::mq::table_room_saved(params.ext(), words) / each).min(params.m_hat())
}

/// The η sums `Σ_i Γ[e][r][i]·z_i[e]` of every repetition (in lanes) for each batch of `zs` (m̂
/// vectors each): `Γ[e] = XOF_8(com1[e])` read a row at a time from the τ calls, so that no Γ is
/// ever whole, the calls of a batch of repetitions in lockstep ([`crate::xof::GammaReaders`]).
#[cfg(quadric_mqom_memory = "low")]
fn gammas_streamed<'a>(
    params: &Params,
    com1: impl Iterator<Item = &'a Vec<u8>>,
    zs: &[&Lanes],
    lanes: usize,
) -> Vec<Lanes> {
    let (ext, eta, m_hat) = (params.ext(), params.eta(), params.m_hat());
    let com1: Vec<&[u8]> = com1.map(Vec::as_slice).collect();
    let tau = com1.len();
    let width = crate::xof::lockstep_width();
    // the calls of batch b are the repetitions b·w.., its spare calls repeating its last one
    let mut readers = crate::xof::GammaReaders::new(params.lambda(), domain::GAMMA, &com1, width);
    let row_bytes = m_hat * params.ext_bytes();
    // a row of each call of a batch, side by side
    let mut rows = vec![0u8; width * row_bytes];
    let mut g = Lanes::zeroed(ext, m_hat, lanes);
    let words = g.words();
    let mut outs: Vec<Lanes> = zs.iter().map(|_| Lanes::zeroed(ext, eta, lanes)).collect();
    for r in 0..eta {
        g.clear();
        for b in 0..tau.div_ceil(width) {
            {
                // the rows as an array of slices: no allocation a read
                let mut each = rows.chunks_exact_mut(row_bytes);
                let mut refs: [&mut [u8]; 4] =
                    core::array::from_fn(|_| each.next().unwrap_or_default());
                readers.read(b, &mut refs[..width]);
            }
            for (k, row) in rows
                .chunks_exact(row_bytes)
                .enumerate()
                .take((tau - b * width).min(width))
            {
                for i in 0..m_hat {
                    g.set(i, b * width + k, ext.get(row, i));
                }
            }
        }
        for (z, out) in zs.iter().zip(outs.iter_mut()) {
            with_words!(words, lane_row(ext, &g, z, m_hat, out, r));
        }
    }
    outs
}

/// `ComputePAlpha` (Algorithm 5) in the low-memory mode: the serialized `α0[e]` and `α1[e]` of
/// every repetition, `x` serialized, `com.x0` in τ + 1 lanes, the last one zero, which gets
/// `lift(x)`. Each pass streams a few equations ([`equations_per_pass`]), their seeds derived as
/// it begins, and their column sums give their `z0` and `z1` as [`compute_alpha`]'s products do.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn compute_alpha(
    params: &Params,
    mseed_eq: &[u8],
    x: &[u8],
    com: &mut Commitment,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (ext, base, n, m_hat, tau) = (
        params.ext(),
        params.base(),
        params.n(),
        params.m_hat(),
        params.tau(),
    );
    let lifted_x: wipe::SecretVec<u16> =
        wipe::SecretVec::from_vec((0..n).map(|j| base.lift(base.get(x, j))).collect());
    // lift(x) in lane τ, so that the column sums of the lanes give those of lift(x) too
    for (k, &v) in lifted_x.iter().enumerate() {
        com.x0.set(k, tau, v);
    }
    let xl = &com.x0;
    let (lanes, words) = (tau + 1, xl.words());
    let mut z0 = Lanes::zeroed(ext, m_hat, lanes);
    let mut z1 = Lanes::zeroed(ext, m_hat, lanes);
    let per = equations_per_pass(params, words);
    let mut t1 = wipe::SecretVec::from_vec(vec![0u16; n]);
    for first in (0..m_hat).step_by(per) {
        let count = per.min(m_hat - first);
        // the seeds of this pass's equations only
        let seeds = crate::mq::seeds(params, mseed_eq, first, count);
        let mut streams: Vec<crate::mq::EquationStream> = seeds
            .iter()
            .map(|s| crate::mq::EquationStream::new(s))
            .collect();
        let mut accs: Vec<Lanes> = (0..count).map(|_| Lanes::zeroed(ext, n, lanes)).collect();
        let mut bs = vec![vec![0u16; n]; count];
        crate::mq::transposed_products(ext, n, &mut streams, xl, &mut accs, &mut bs);
        for (c, (acc, b)) in accs.iter().zip(&bs).enumerate() {
            // t1_k = Σ_{j ≥ k} Â[j][k]·lift(x_j) + b̂_k, lane τ of the column sums
            for (k, t) in t1.iter_mut().enumerate() {
                *t = acc.get(k, tau) ^ b[k];
            }
            with_words!(
                words,
                lane_z_row(ext, acc, xl, &lifted_x, &t1, &mut z0, &mut z1, first + c)
            );
        }
    }
    // α0[e] = u0[e] + Γ[e]·z0[e] and α1[e] = u1[e] + Γ[e]·z1[e], the lane τ left out
    let sums = gammas_streamed(params, com.com1.iter(), &[&z0, &z1], lanes);
    (
        batched(params, &sums[0], com.u0.iter().map(|u| &u[..])),
        batched(params, &sums[1], com.u1.iter().map(|u| &u[..])),
    )
}

/// `RecomputePAlpha` (Algorithm 7) in the low-memory mode: the serialized `α0[e]` of every
/// repetition, from the evaluations of the opening, the challenge and `ŷ`, the equations
/// streamed as in signing. Public data.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn recompute_alpha0(
    params: &Params,
    mseed_eq: &[u8],
    y: &[u8],
    ev: &crate::blc::Evaluations,
    i_star: &[usize],
) -> Vec<Vec<u8>> {
    let (ext, n, m_hat, tau) = (params.ext(), params.n(), params.m_hat(), params.tau());
    let vx = &ev.x_eval;
    let words = vx.words();
    let mut r = Lanes::zeroed(ext, 1, tau);
    let mut r2 = Lanes::zeroed(ext, 1, tau);
    for (e, &i) in i_star.iter().enumerate() {
        let re = Ext::omega(i);
        r.set(0, e, re);
        r2.set(0, e, ext.mul(re, re));
    }
    let mut vz = Lanes::zeroed(ext, m_hat, tau);
    let per = equations_per_pass(params, words);
    for first in (0..m_hat).step_by(per) {
        let count = per.min(m_hat - first);
        // the seeds of this pass's equations only
        let seeds = crate::mq::seeds(params, mseed_eq, first, count);
        let mut streams: Vec<crate::mq::EquationStream> = seeds
            .iter()
            .map(|s| crate::mq::EquationStream::new(s))
            .collect();
        let mut accs: Vec<Lanes> = (0..count).map(|_| Lanes::zeroed(ext, n, tau)).collect();
        let mut bs = vec![vec![0u16; n]; count];
        crate::mq::transposed_products(ext, n, &mut streams, vx, &mut accs, &mut bs);
        for (c, (acc, b)) in accs.iter().zip(&bs).enumerate() {
            let i = first + c;
            with_words!(
                words,
                lane_vz_row(ext, acc, vx, b, ext.get(y, i), &r, &r2, &mut vz, i)
            );
        }
    }
    // α0 = P_α(r) − α1·r, P_α(r) = v_u + Γ·v_z
    let s = gammas_streamed(params, ev.com1.iter(), &[&vz], tau);
    let mut out = batched(params, &s[0], ev.u_eval.iter().map(|u| u.as_slice()));
    for ((alpha0, alpha1), &i) in out.iter_mut().zip(&ev.alpha1).zip(i_star) {
        let re = Ext::omega(i);
        for k in 0..params.eta() {
            let a = ext.get(alpha0, k) ^ ext.mul(ext.get(alpha1, k), re);
            ext.set(alpha0, k, a);
        }
    }
    out
}
