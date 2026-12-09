//! The polynomial IOP (spec, sections 2.1.2 and 2.5.1, `mqom/piop.py`).
//!
//! For each repetition `e` and packed equation `i`, signing computes the coefficients of
//! `P_z,i = P_xᵀ Â_i P_x + b̂_iᵀ P_x·X − ŷ_i·X²` but its degree-2 term:
//! `z0 = t0ᵀ x0` and `z1 = t0ᵀ x + t1ᵀ x0` with `t0 = Â_i x0` and `t1 = Â_i x + b̂_i`
//! (`ComputePz`, Algorithm 6). Verification evaluates the same at `r`. The τ products `Â_i x0[e]`
//! come from one pass of [`Equations::rows`] over τ lanes.

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::blc::{Commitment, Evaluation};
use crate::field::LaneDot;
use crate::mq::{Equations, Lanes};
use crate::params::{Ext, Params};
use crate::xof::{domain, xof};

/// `Γ[e]`, the η×m̂ batching matrix of repetition `e`, row by row, from `com1[e]`.
fn gamma(params: &Params, com1: &[u8]) -> Vec<u16> {
    let (ext, eta, m_hat) = (params.ext(), params.eta(), params.m_hat());
    let bytes = xof(
        params.lambda(),
        domain::GAMMA,
        &[com1],
        eta * m_hat * params.ext_bytes(),
    );
    (0..eta * m_hat).map(|k| ext.get(&bytes, k)).collect()
}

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
/// after the detection ([`lane_z`], [`lane_vz`]).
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

/// [`portable::lane_z`] or, where the processor has AVX2, its AVX2 copy.
#[allow(clippy::too_many_arguments)]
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
    if crate::field::avx2::available() {
        // SAFETY: the processor has AVX2.
        return unsafe { avx2::lane_z::<W>(ext, t0, x0, lifted, t1, n, m_hat, tau) };
    }
    portable::lane_z::<W>(ext, t0, x0, lifted, t1, n, m_hat, tau)
}

/// [`portable::lane_batch`] or, where the processor has AVX2, its AVX2 copy.
fn lane_batch<const W: usize>(
    ext: Ext,
    g: &Lanes,
    z: &Lanes,
    eta: usize,
    m_hat: usize,
    tau: usize,
) -> Lanes {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::field::avx2::available() {
        // SAFETY: the processor has AVX2.
        return unsafe { avx2::lane_batch::<W>(ext, g, z, eta, m_hat, tau) };
    }
    portable::lane_batch::<W>(ext, g, z, eta, m_hat, tau)
}

/// `Γ[e]` of every repetition as one batch of η·m̂ vectors over τ lanes, row by row: entry
/// `(r, i)` of `Γ[e]` in lane `e` of vector `r·m̂ + i`.
fn gammas(params: &Params, com1: impl Iterator<Item = impl AsRef<[u8]>>) -> Lanes {
    let (ext, eta, m_hat, tau) = (params.ext(), params.eta(), params.m_hat(), params.tau());
    let mut g = Lanes::zeroed(ext, eta * m_hat, tau);
    for (e, c) in com1.enumerate() {
        for (k, v) in gamma(params, c.as_ref()).into_iter().enumerate() {
            g.set(k, e, v);
        }
    }
    g
}

/// The serialized `u[e] + Γ[e]·z[e]` of every repetition, from the lane sums of [`lane_batch`].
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

/// [`portable::lane_vz`] or, where the processor has AVX2, its AVX2 copy.
#[allow(clippy::too_many_arguments)]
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
    if crate::field::avx2::available() {
        // SAFETY: the processor has AVX2.
        return unsafe { avx2::lane_vz::<W>(ext, t, vx, b, y, r, r2, n, m_hat, tau) };
    }
    portable::lane_vz::<W>(ext, t, vx, b, y, r, r2, n, m_hat, tau)
}

/// `ComputePAlpha` (Algorithm 5): the serialized `α0[e]` and `α1[e]` of every repetition.
/// `t1` holds `Â_i x + b̂_i` for every equation, `x` is serialized. The products run over the τ
/// repetitions at once, lane by lane ([`LaneDot`]).
pub(crate) fn compute_alpha(
    params: &Params,
    eqs: &Equations,
    x: &[u8],
    t1: &[u16],
    com: &Commitment,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (ext, base, n, m_hat, tau) = (
        params.ext(),
        params.base(),
        params.n(),
        params.m_hat(),
        params.tau(),
    );
    let t0 = eqs.rows(&com.x0);
    let lifted_x: wipe::Secret<Vec<u16>> =
        wipe::Secret::new((0..n).map(|j| base.lift(base.get(x, j))).collect());
    let lifted = Lanes::broadcast(ext, &lifted_x, tau);
    let t1b = Lanes::broadcast(ext, t1, tau);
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
        batched(params, &s0, com.u0.iter().map(|u| u.as_slice())),
        batched(params, &s1, com.u1.iter().map(|u| u.as_slice())),
    )
}

/// `RecomputePAlpha` (Algorithm 7): the serialized `α0[e]` of every repetition, from the
/// evaluations of the opening, the challenge and `ŷ`. Public data, the products lane by lane over
/// the τ repetitions as in signing.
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
