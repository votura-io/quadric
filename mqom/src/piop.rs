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

/// `ComputePAlpha` (Algorithm 5): the serialized `α0[e]` and `α1[e]` of every repetition.
/// `t1` holds `Â_i x + b̂_i` for every equation, `x` is serialized.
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
    let lifted: wipe::Secret<Vec<u16>> =
        wipe::Secret::new((0..n).map(|j| base.lift(base.get(x, j))).collect());
    let mut x0e = wipe::Secret::new(vec![0u16; n]);
    let mut z0 = wipe::Secret::new(vec![0u16; m_hat]);
    let mut z1 = wipe::Secret::new(vec![0u16; m_hat]);
    let (mut alpha0, mut alpha1) = (Vec::with_capacity(tau), Vec::with_capacity(tau));
    for e in 0..tau {
        for (j, v) in x0e.iter_mut().enumerate() {
            *v = com.x0.get(j, e);
        }
        for i in 0..m_hat {
            let (mut a, mut b) = (0u16, 0u16);
            for j in 0..n {
                let t = t0.get(i * n + j, e);
                a ^= ext.mul(x0e[j], t);
                b ^= ext.mul(t, lifted[j]) ^ ext.mul(t1[i * n + j], x0e[j]);
            }
            z0[i] = a;
            z1[i] = b;
        }
        let g = gamma(params, &com.com1[e]);
        alpha0.push(batch(params, &g, &com.u0[e], &z0));
        alpha1.push(batch(params, &g, &com.u1[e], &z1));
    }
    (alpha0, alpha1)
}

/// `RecomputePAlpha` (Algorithm 7): the serialized `α0[e]` of every repetition, from the
/// evaluations of the opening, the challenge and `ŷ`. Public data.
pub(crate) fn recompute_alpha0(
    params: &Params,
    eqs: &Equations,
    y: &[u8],
    evals: &[Evaluation],
    i_star: &[usize],
) -> Vec<Vec<u8>> {
    let (ext, n, m_hat, tau) = (params.ext(), params.n(), params.m_hat(), params.tau());
    let mut lanes = Lanes::zeroed(ext, n, tau);
    for (e, ev) in evals.iter().enumerate() {
        for (k, &v) in ev.x_eval.iter().enumerate() {
            lanes.set(k, e, v);
        }
    }
    let t = eqs.rows(&lanes);
    let mut out = Vec::with_capacity(tau);
    let mut v_z = vec![0u16; m_hat];
    for (e, ev) in evals.iter().enumerate() {
        let r = Ext::omega(i_star[e]);
        let r2 = ext.mul(r, r);
        for (i, vz) in v_z.iter_mut().enumerate() {
            // v_z,i = (Â_i v_x + b̂_i·r)ᵀ v_x − ŷ_i·r²
            let mut acc = ext.mul(ext.get(y, i), r2);
            for (j, &vx) in ev.x_eval.iter().enumerate() {
                let vt = t.get(i * n + j, e) ^ ext.mul(eqs.b(i, j), r);
                acc ^= ext.mul(vt, vx);
            }
            *vz = acc;
        }
        let g = gamma(params, &ev.com1);
        // α0 = P_α(r) − α1·r, P_α(r) = v_u + Γ·v_z
        let mut alpha0 = batch(params, &g, &ev.u_eval, &v_z);
        for k in 0..params.eta() {
            let a = ext.get(&alpha0, k) ^ ext.mul(ext.get(&ev.alpha1, k), r);
            ext.set(&mut alpha0, k, a);
        }
        out.push(alpha0);
    }
    out
}
