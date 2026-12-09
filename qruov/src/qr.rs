//! The matrices of the scheme over the ring F_q\[x\]/(f) = F_{q^ℓ}: the expansion of P1 and P2 from
//! the public seed (Algorithms 7 and 8), the public matrices P3 of key generation (Algorithm 1),
//! the linear system of signing (Algorithm 2, lines 4 to 9) and the evaluation of verification
//! (Algorithm 3).
//!
//! Matrices are stored row by row, each ring element as its ℓ coefficients. A product of a matrix
//! over the ring by a vector y becomes F_q dot products of the rows with the ℓ rows of the matrix
//! Z(y) ([`Field::phi_rows`]), which fold the reduction modulo f in. Secrets only meet public
//! values through those products and additions: no branch and no address depends on them.
//!
//! The symmetric forms of the scheme are read through the trace-like map of W: the quadratic
//! form `zᵀ·W ϕ(A)·z` is coefficient `fe − 1` of `Σ A_ij·z_i·z_j` in the ring, and coefficient
//! `fe − 1` of `a·b` is `Σ_t a_t·b_perm(t)` ([`Field::perm`]).

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::field::Field;
use crate::params::{Params, SEED_PK_BYTES};
use crate::prg::PublicPrg;
use crate::sample;

/// P1 and P2 of each equation from the public seed.
pub(crate) struct Expander {
    params: Params,
    prg: PublicPrg,
    buf: Vec<u8>,
}

impl Expander {
    pub(crate) fn new(params: &Params, seed_pk: &[u8; SEED_PK_BYTES]) -> Self {
        Self {
            params: *params,
            prg: PublicPrg::new(params, seed_pk),
            buf: vec![0u8; params.tau_n1().max(params.tau_n2())],
        }
    }

    /// The n1 coefficients of the upper triangle of P1 of equation `eq` (from 0), row by row.
    pub(crate) fn p1_coeffs(&mut self, eq: usize) -> &[u8] {
        let (tau, n1) = (self.params.tau_n1(), self.params.n1());
        let buf = &mut self.buf[..tau];
        self.prg.fill(2 * eq as u16, buf);
        sample::public(buf, n1, self.params.q() as u8);
        &self.buf[..n1]
    }

    /// The n2 coefficients of P2 of equation `eq`, V rows of M elements.
    pub(crate) fn p2_coeffs(&mut self, eq: usize) -> &[u8] {
        let (tau, n2) = (self.params.tau_n2(), self.params.n2());
        let buf = &mut self.buf[..tau];
        self.prg.fill(2 * eq as u16 + 1, buf);
        sample::public(buf, n2, self.params.q() as u8);
        &self.buf[..n2]
    }

    /// P1 of equation `eq` as the whole symmetric V × V matrix, into `out` (V·V·ℓ bytes).
    pub(crate) fn p1_full(&mut self, eq: usize, out: &mut [u8]) {
        let (ell, v) = (self.params.ell(), self.params.big_v());
        let upper = self.p1_coeffs(eq);
        with_ell!(ell, symmetric(upper, v, out));
    }

    /// P2ᵀ of equation `eq`: M rows of V elements, into `out` (M·V·ℓ bytes).
    pub(crate) fn p2_transposed(&mut self, eq: usize, out: &mut [u8]) {
        let (ell, v, m) = (self.params.ell(), self.params.big_v(), self.params.big_m());
        let p2 = self.p2_coeffs(eq);
        with_ell!(ell, transpose(p2, v, m, out));
    }
}

/// `$f::<ℓ>($args)` for the ℓ of the instances, 3 or 10, so that the elements move as arrays of
/// a known size rather than through `memcpy` calls of three bytes.
macro_rules! with_ell {
    ($ell:expr, $f:ident($($arg:expr),*)) => {
        match $ell {
            3 => $f::<3>($($arg),*),
            10 => $f::<10>($($arg),*),
            _ => unreachable!("ℓ is 3 or 10"),
        }
    };
}
use with_ell;

/// The symmetric V × V matrix of the upper triangle `upper` (row by row), into `out`.
fn symmetric<const L: usize>(upper: &[u8], v: usize, out: &mut [u8]) {
    let row = v * L;
    let mut at = 0;
    for i in 0..v {
        // row i from the diagonal on, as stored
        let len = (v - i) * L;
        out[i * row + i * L..][..len].copy_from_slice(&upper[at..at + len]);
        // and down column i
        let (elems, _) = upper[at..at + len].as_chunks::<L>();
        for (j, e) in (i..v).zip(elems).skip(1) {
            out[j * row + i * L..][..L].copy_from_slice(e);
        }
        at += len;
    }
}

/// The transpose of a `rows × cols` matrix of ring elements.
fn transpose<const L: usize>(a: &[u8], rows: usize, cols: usize, out: &mut [u8]) {
    let (elems, _) = a.as_chunks::<L>();
    for i in 0..rows {
        for j in 0..cols {
            out[(j * rows + i) * L..][..L].copy_from_slice(&elems[i * cols + j]);
        }
    }
}

/// The Z matrices ([`Field::phi_rows`]) of the M columns of S' (V × M), one after the other.
pub(crate) fn column_phis(field: &Field, params: &Params, s: &[u8]) -> wipe::Secret<Vec<u8>> {
    let (ell, v, m) = (params.ell(), params.big_v(), params.big_m());
    let z_len = ell * v * ell;
    let mut zs = wipe::Secret::new(vec![0u8; m * z_len]);
    let mut col = wipe::Secret::new(vec![0u8; v * ell]);
    for k in 0..m {
        for i in 0..v {
            col[i * ell..][..ell].copy_from_slice(&s[(i * m + k) * ell..][..ell]);
        }
        field.phi_rows(&col, &mut zs[k * z_len..][..z_len]);
    }
    zs
}

/// The upper triangles of `P_i,3 = −S'ᵀ·P_i,1·S' + P_i,2ᵀ·S' + S'ᵀ·P_i,2` for every equation, as
/// the coefficients that the public key packs (m·ℓ·M(M + 1)/2), by F_q dot products of the
/// coefficients (0.1.0): the oracle of the tests for the transform of key generation
/// ([`crate::emi::public_p3`]).
#[cfg(test)]
pub(crate) fn public_p3(params: &Params, seed_pk: &[u8; SEED_PK_BYTES], s: &[u8]) -> Vec<u8> {
    let field = Field::new(params);
    let (ell, v, m) = (params.ell(), params.big_v(), params.big_m());
    let (row_v, row_m) = (v * ell, m * ell);
    let z_len = ell * row_v;
    let zs = column_phis(&field, params, s);
    let mut expander = Expander::new(params, seed_pk);
    let mut p1 = vec![0u8; v * row_v];
    let mut p2t = vec![0u8; m * row_v];
    // A = S'ᵀ·P1 (M rows of V elements), X = S'ᵀ·P2 (M rows of M elements), A·S' column by column
    let mut a = wipe::Secret::new(vec![0u8; m * row_v]);
    let mut x = wipe::Secret::new(vec![0u8; m * row_m]);
    let mut col = wipe::Secret::new(vec![0u8; row_m]);
    let mut out = Vec::with_capacity(params.m() * params.p3_eq_coeffs());
    for eq in 0..params.m() {
        expander.p1_full(eq, &mut p1);
        expander.p2_transposed(eq, &mut p2t);
        for k in 0..m {
            let z = &zs[k * z_len..][..z_len];
            // row k of S'ᵀ·P1 is (P1·s_k)ᵀ, P1 being symmetric
            field.mul_rows(&p1, z, &mut a[k * row_v..][..row_v]);
            // row k of S'ᵀ·P2 is (P2ᵀ·s_k)ᵀ
            field.mul_rows(&p2t, z, &mut x[k * row_m..][..row_m]);
        }
        let start = out.len();
        out.resize(start + params.p3_eq_coeffs(), 0);
        let mut at = start;
        // the upper triangle row by row: column j of A·S' is needed for the rows i ≤ j
        let mut upper = wipe::Secret::new(vec![0u8; m * row_m]);
        for j in 0..m {
            let z = &zs[j * z_len..][..z_len];
            field.mul_rows(&a[..(j + 1) * row_v], z, &mut col[..(j + 1) * ell]);
            for i in 0..=j {
                for t in 0..ell {
                    // −(A·S') + X + Xᵀ, below 3q, so one reduction
                    let sum = (field.q() - u32::from(col[i * ell + t]))
                        + u32::from(x[i * row_m + j * ell + t])
                        + u32::from(x[j * row_m + i * ell + t]);
                    upper[i * row_m + j * ell + t] = field.reduce16_opaque(sum);
                }
            }
        }
        for i in 0..m {
            for j in i..m {
                out[at..at + ell].copy_from_slice(&upper[i * row_m + j * ell..][..ell]);
                at += ell;
            }
        }
    }
    out
}

/// The linear system of signing for the vinegar variables y (V elements): the matrix L (m × m, row
/// by row) and the vector u, `L_i = perm(2·(P_i,2ᵀ·y − S'ᵀ·P_i,1·y))` and
/// `u_i = (yᵀ·P_i,1·y)_(fe − 1)`. `zs` holds the Z matrices of the columns of S'.
pub(crate) fn sign_system(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    zs: &[u8],
    y: &[u8],
    l_out: &mut [u8],
    u_out: &mut [u8],
) {
    let field = Field::new(params);
    let (ell, v, m) = (params.ell(), params.big_v(), params.big_m());
    let row_v = v * ell;
    let z_len = ell * row_v;
    let mut zy = wipe::Secret::new(vec![0u8; z_len]);
    field.phi_rows(y, &mut zy);
    let mut yp = wipe::Secret::new(vec![0u8; row_v]);
    field.permute(y, &mut yp);
    let mut expander = Expander::new(params, seed_pk);
    let mut p1 = vec![0u8; v * row_v];
    let mut p2t = vec![0u8; m * row_v];
    let mut w = wipe::Secret::new(vec![0u8; row_v]);
    let mut t1 = wipe::Secret::new(vec![0u8; m * ell]);
    let mut t2 = wipe::Secret::new(vec![0u8; m * ell]);
    let mut f2 = wipe::Secret::new(vec![0u8; m * ell]);
    for eq in 0..params.m() {
        expander.p1_full(eq, &mut p1);
        expander.p2_transposed(eq, &mut p2t);
        // w = P1·y, u = (yᵀ·w)_(fe − 1)
        field.mul_rows(&p1, &zy, &mut w);
        u_out[eq] = field.reduce(field.dot(&yp, &w));
        // S'ᵀ·w, element k the coefficients of Σ_i S'_ik·w_i
        for k in 0..m {
            field.mul_rows(&w, &zs[k * z_len..][..z_len], &mut t1[k * ell..][..ell]);
        }
        field.mul_rows(&p2t, &zy, &mut t2);
        for ((f, &a), &b) in f2.iter_mut().zip(t2.iter()).zip(t1.iter()) {
            // 2·(a − b) as 2·(a + q − b), below 4q, so one reduction
            *f = field.reduce16_opaque(2 * (u32::from(a) + field.q() - u32::from(b)));
        }
        field.permute(&f2, &mut l_out[eq * params.m()..][..params.m()]);
    }
}

/// `y − S'·o`: the vinegar part of the signature, from the vinegar variables y (V elements), S'
/// (V × M) and the oil variables o (M elements).
pub(crate) fn vinegar_part(params: &Params, s: &[u8], y: &[u8], o: &[u8], out: &mut [u8]) {
    let field = Field::new(params);
    let (ell, m) = (params.ell(), params.big_m());
    let mut zo = wipe::Secret::new(vec![0u8; ell * m * ell]);
    field.phi_rows(o, &mut zo);
    field.mul_rows(s, &zo, out);
    for (x, &a) in out.iter_mut().zip(y) {
        *x = field.sub(a, *x);
    }
}

/// The products `perm(c·z_i·z'_j)` of two vectors of ring elements that the coefficients of a
/// matrix meet in a quadratic form: for every i ≤ j (c = 2 off the diagonal, 1 on it) if
/// `upper`, else for every i, j (c = 1). The order is that of the coefficients of P1, P3
/// (upper) and P2 (all).
fn features(field: &Field, z: &[u8], z2: &[u8], upper: bool, out: &mut Vec<u8>) {
    with_ell!(field.ell(), features_by(field, z, z2, upper, out));
}

/// [`features`] for ℓ = L: the products in the ring by [`Field::mul_ring`], written in place.
fn features_by<const L: usize>(field: &Field, z: &[u8], z2: &[u8], upper: bool, out: &mut Vec<u8>) {
    let (za, _) = z.as_chunks::<L>();
    let (zb, _) = z2.as_chunks::<L>();
    let count = if upper {
        za.len() * (za.len() + 1) / 2
    } else {
        za.len() * zb.len()
    };
    let start = out.len();
    out.resize(start + count * L, 0);
    let (dst, _) = out[start..].as_chunks_mut::<L>();
    let perm: [usize; L] = core::array::from_fn(|t| field.perm(t));
    let mut k = 0;
    for (i, a) in za.iter().enumerate() {
        // the off-diagonal products count twice: 2·a, computed once
        let a2: [u8; L] = a.map(|x| field.reduce16(2 * u32::from(x)));
        for (j, b) in zb.iter().enumerate().skip(if upper { i } else { 0 }) {
            let factor = if upper && i != j { &a2 } else { a };
            let prod = field.mul_ring::<L>(factor, b);
            let d = &mut dst[k];
            for (&p, &t) in prod.iter().zip(&perm) {
                d[t] = p;
            }
            k += 1;
        }
    }
}

/// `P(s)`: the m values `sᵀ·P_i·s` of the signature s (V + M elements) under the public key, its
/// P3 coefficients unpacked.
pub(crate) fn evaluate(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    p3: &[u8],
    s: &[u8],
) -> Vec<u8> {
    let field = Field::new(params);
    let ell = params.ell();
    let (vinegar, oil) = s.split_at(params.big_v() * ell);
    let mut s11 = Vec::with_capacity(params.n1());
    features(&field, vinegar, vinegar, true, &mut s11);
    let mut s12 = Vec::with_capacity(params.n2());
    features(&field, vinegar, oil, false, &mut s12);
    let mut s22 = Vec::with_capacity(params.p3_eq_coeffs());
    features(&field, oil, oil, true, &mut s22);
    let mut expander = Expander::new(params, seed_pk);
    (0..params.m())
        .map(|eq| {
            let a = field.reduce(field.dot(expander.p1_coeffs(eq), &s11));
            let b = field.reduce(field.dot(expander.p2_coeffs(eq), &s12));
            let c = field.reduce(field.dot(&p3[eq * s22.len()..][..s22.len()], &s22));
            field.reduce16(u32::from(a) + 2 * u32::from(b) + u32::from(c))
        })
        .collect()
}
