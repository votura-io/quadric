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

/// `u + Γ·z`, serialized.
fn batch(params: &Params, gamma: &[u16], u: &[u16], z: &[u16]) -> Vec<u8> {
    let (ext, eta, m_hat) = (params.ext(), params.eta(), params.m_hat());
    let mut out = vec![0u8; params.u_bytes()];
    for r in 0..eta {
        let mut acc = u[r];
        for i in 0..m_hat {
            acc ^= ext.mul(gamma[r * m_hat + i], z[i]);
        }
        ext.set(&mut out, r, acc);
    }
    out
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

/// `Σ_k a_k ⊙ b_k` over K into vector `v` of `out`, for the pairs of vectors that `pairs` gives
/// (`(a, i, b, j)`: vector i of a, vector j of b), lane by lane.
fn lane_dot<const W: usize>(
    ext: Ext,
    pairs: impl Iterator<Item = (usize, usize)>,
    a: &Lanes,
    b: &Lanes,
    out: &mut Lanes,
    v: usize,
) {
    let mut acc = LaneDot::<W>::new();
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

/// `z0_i = Σ_j x0_j·t0_ij` and `z1_i = Σ_j t0_ij·x_j + t1_ij·x0_j` for every equation, lane by
/// lane over the τ repetitions: `x` and `t1` (the same in every lane) come as broadcast batches.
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
    let mut z0 = Lanes::zeroed(ext, m_hat, tau);
    let mut z1 = Lanes::zeroed(ext, m_hat, tau);
    for i in 0..m_hat {
        lane_dot::<W>(ext, (0..n).map(|j| (j, i * n + j)), x0, t0, &mut z0, i);
        // t0_ij·x_j, then t1_ij·x0_j: the second batch's pairs come after the first's
        let mut acc = LaneDot::<W>::new();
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
    let (z0, z1) = with_words!(
        com.x0.words(),
        lane_z(ext, &t0, &com.x0, &lifted, &t1b, n, m_hat, tau)
    );
    let mut z0e = wipe::Secret::new(vec![0u16; m_hat]);
    let mut z1e = wipe::Secret::new(vec![0u16; m_hat]);
    let (mut alpha0, mut alpha1) = (Vec::with_capacity(tau), Vec::with_capacity(tau));
    for e in 0..tau {
        for i in 0..m_hat {
            z0e[i] = z0.get(i, e);
            z1e[i] = z1.get(i, e);
        }
        let g = gamma(params, &com.com1[e]);
        alpha0.push(batch(params, &g, &com.u0[e], &z0e));
        alpha1.push(batch(params, &g, &com.u1[e], &z1e));
    }
    (alpha0, alpha1)
}

/// `v_z,i = (Â_i v_x + b̂_i·r)ᵀ v_x − ŷ_i·r² = Σ_j t_ij·v_x,j + r·Σ_j b̂_ij·v_x,j + ŷ_i·r²` for every
/// equation, lane by lane: `b̂` and `ŷ` come as broadcast batches, `r` and `r²` as batches.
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
    let vz = with_words!(
        lanes.words(),
        lane_vz(ext, &t, &lanes, &b, &ys, &r, &r2, n, m_hat, tau)
    );
    let mut out = Vec::with_capacity(tau);
    let mut v_z = vec![0u16; m_hat];
    for (e, ev) in evals.iter().enumerate() {
        let re = Ext::omega(i_star[e]);
        for (i, z) in v_z.iter_mut().enumerate() {
            *z = vz.get(i, e);
        }
        let g = gamma(params, &ev.com1);
        // α0 = P_α(r) − α1·r, P_α(r) = v_u + Γ·v_z
        let mut alpha0 = batch(params, &g, &ev.u_eval, &v_z);
        for k in 0..params.eta() {
            let a = ext.get(&alpha0, k) ^ ext.mul(ext.get(&ev.alpha1, k), re);
            ext.set(&mut alpha0, k, a);
        }
        out.push(alpha0);
    }
    out
}
