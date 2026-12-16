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

use crate::emi::padded;
use crate::field::Field;
use crate::keccak;
use crate::layout;
use crate::params::{Params, SEED_PK_BYTES};
use crate::prg::PublicPrg;
use crate::sample;
use crate::simd::Simd;

/// P1 and P2 of each equation from the public seed.
pub(crate) struct Expander {
    params: Params,
    prg: PublicPrg,
    buf: Vec<u8>,
    /// The streams the SHAKE instances compute several at a time ([`keccak::width`]): 1 for the
    /// AES instances, which expand one stream at a time.
    width: usize,
    /// For P1 (0) and P2 (1), the group of `width` streams held: those of the equations from
    /// `first`, `tau` bytes each, and which of them are sampled already.
    groups: [Group; 2],
    /// The code of the rejection sampling on this processor, chosen once.
    sampler: sample::PublicCode,
    /// The packed tail of a stream, for the dot products of verification ([`sample::dot_public`]).
    scratch: Vec<u8>,
}

/// A group of streams of the SHAKE instances ([`Expander`]).
struct Group {
    first: usize,
    raw: Vec<u8>,
    sampled: u8,
}

impl Expander {
    /// The expansion of the public seed `seed_pk`, with the backend `simd` that the caller holds
    /// (for the rejection sampling of each stream).
    pub(crate) fn new(params: &Params, seed_pk: &[u8; SEED_PK_BYTES], simd: Simd) -> Self {
        let prg = PublicPrg::new(params, seed_pk);
        let width = if prg.shake_seed().is_some() {
            keccak::width()
        } else {
            1
        };
        let group = || Group {
            first: usize::MAX,
            raw: Vec::new(),
            sampled: 0,
        };
        Self {
            params: *params,
            prg,
            buf: vec![0u8; params.tau_n1().max(params.tau_n2())],
            width,
            groups: [group(), group()],
            sampler: sample::PublicCode::of(simd),
            scratch: Vec::new(),
        }
    }

    /// The n1 coefficients of the upper triangle of P1 of equation `eq` (from 0), row by row.
    pub(crate) fn p1_coeffs(&mut self, eq: usize) -> &[u8] {
        let (tau, n1) = (self.params.tau_n1(), self.params.n1());
        &self.coeffs(0, eq, tau, n1)[..n1]
    }

    /// The n2 coefficients of P2 of equation `eq`, V rows of M elements.
    pub(crate) fn p2_coeffs(&mut self, eq: usize) -> &[u8] {
        let (tau, n2) = (self.params.tau_n2(), self.params.n2());
        &self.coeffs(1, eq, tau, n2)[..n2]
    }

    /// [`Expander::p1_coeffs`] followed by the rest of the buffer they were sampled in (bytes of no
    /// meaning, at least the tail of the stream), for a layout that reads past the last
    /// coefficient.
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    pub(crate) fn p1_buffer(&mut self, eq: usize) -> &[u8] {
        let (tau, n1) = (self.params.tau_n1(), self.params.n1());
        self.coeffs(0, eq, tau, n1)
    }

    /// [`Expander::p2_coeffs`] followed by the rest of their buffer ([`Expander::p1_buffer`]).
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    pub(crate) fn p2_buffer(&mut self, eq: usize) -> &[u8] {
        let (tau, n2) = (self.params.tau_n2(), self.params.n2());
        self.coeffs(1, eq, tau, n2)
    }

    /// The `n` coefficients of stream `2·eq + kind` (P1 for `kind` 0, P2 for 1), sampled from its
    /// first `tau` bytes, and after them the rest of the buffer they are in. With a width above 1
    /// the streams of the equations of a group of `width` are computed together on the first
    /// request, and each is sampled when requested.
    fn coeffs(&mut self, kind: usize, eq: usize, tau: usize, n: usize) -> &[u8] {
        let q = self.params.q() as u8;
        let w = self.width;
        if w == 1 {
            let buf = &mut self.buf[..tau];
            self.prg.fill((2 * eq + kind) as u16, buf);
            sample::public(buf, n, q, self.sampler);
            return &self.buf;
        }
        self.hold(kind, eq, tau);
        let g = &mut self.groups[kind];
        let k = eq - g.first;
        let stream = &mut g.raw[k * tau..(k + 1) * tau];
        if g.sampled & (1 << k) == 0 {
            sample::public(stream, n, q, self.sampler);
            g.sampled |= 1 << k;
        }
        &g.raw[k * tau..]
    }

    /// The group of `width` streams of `kind` that holds equation `eq` computed, unsampled, unless
    /// it is held already (the SHAKE instances).
    fn hold(&mut self, kind: usize, eq: usize, tau: usize) {
        let w = self.width;
        let seed = *self.prg.shake_seed().expect("the SHAKE option");
        let m = self.params.m();
        let g = &mut self.groups[kind];
        if !(g.first <= eq && eq < g.first.saturating_add(w)) {
            let first = eq / w * w;
            // the streams past the last equation repeat its own, computed and not read
            let indices: [u16; 4] =
                core::array::from_fn(|k| (2 * (first + k).min(m - 1) + kind) as u16);
            if g.raw.len() != w * tau {
                g.raw = vec![0u8; w * tau];
            }
            keccak::streams(&seed, &indices[..w], &mut g.raw, tau);
            g.first = first;
            g.sampled = 0;
        }
    }

    /// The τ bytes of stream `2·eq + kind` as the PRG gives them, if they are to be had: always
    /// for the AES instances, which compute the stream into the buffer, and for the SHAKE ones
    /// unless the stream was sampled in place already (its group computed if it is not held).
    fn raw(&mut self, kind: usize, eq: usize, tau: usize) -> Option<&[u8]> {
        if self.width == 1 {
            let buf = &mut self.buf[..tau];
            self.prg.fill((2 * eq + kind) as u16, buf);
            return Some(buf);
        }
        self.hold(kind, eq, tau);
        let g = &self.groups[kind];
        let k = eq - g.first;
        (g.sampled & (1 << k) == 0).then(|| &g.raw[k * tau..(k + 1) * tau])
    }

    /// `Σ c_i·s_i` over the integers for the n coefficients c of stream `2·eq + kind` and the
    /// first n bytes of `s` (each below 128): where the sampler fuses rejection and products
    /// ([`sample::dot_public`]) from the stream's bytes, never writing the coefficients, else
    /// [`Field::dot_public`] of [`Expander::coeffs`].
    fn dot(
        &mut self,
        field: &Field,
        kind: usize,
        eq: usize,
        tau: usize,
        n: usize,
        s: &[u8],
    ) -> u32 {
        let (q, code) = (self.params.q() as u8, self.sampler);
        if sample::fuses(code) {
            let mut scratch = core::mem::take(&mut self.scratch);
            let sum = self
                .raw(kind, eq, tau)
                .and_then(|raw| sample::dot_public(raw, n, q, s, code, &mut scratch));
            self.scratch = scratch;
            if let Some(sum) = sum {
                return sum;
            }
        }
        field.dot_public(&self.coeffs(kind, eq, tau, n)[..n], s)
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
///
/// This and [`transpose`] lay out the public P1 and P2 of each equation for signing with ℓ = 10,
/// and are never inlined: inlined into [`sign_system`], their loops took the registers that its
/// other values left (in 0.1.5 a reload of one of those, placed inside the loop of [`transpose`],
/// cost an instruction an element). The strided side of each copy goes by whole rows
/// (`chunks_exact`), the element's place in a row the same for the whole loop, so that no bounds
/// check is left in it: about 9 instructions an element here and 7 in [`transpose`] (Callgrind,
/// x86-64), where the indexed copies took 26 and 19.
#[inline(never)]
fn symmetric<const L: usize>(upper: &[u8], v: usize, out: &mut [u8]) {
    let (tri, _) = upper.as_chunks::<L>();
    let (outs, _) = out.as_chunks_mut::<L>();
    let mut tri = &tri[..v * (v + 1) / 2];
    let outs = &mut outs[..v * v];
    for i in 0..v {
        let (row, rest) = tri.split_at(v - i);
        tri = rest;
        // row i from the diagonal on, as stored
        outs[i * v + i..][..v - i].copy_from_slice(row);
        // and down column i: element i of each row below
        for (below, e) in outs[(i + 1) * v..].chunks_exact_mut(v).zip(&row[1..]) {
            below[i] = *e;
        }
    }
}

/// The transpose of a `rows × cols` matrix of ring elements (see [`symmetric`]).
#[inline(never)]
fn transpose<const L: usize>(a: &[u8], rows: usize, cols: usize, out: &mut [u8]) {
    let (elems, _) = a.as_chunks::<L>();
    let (outs, _) = out.as_chunks_mut::<L>();
    let elems = &elems[..rows * cols];
    // row j of the transpose is column j of `a`, element j of each row
    for j in 0..cols {
        for (o, row) in outs[j * rows..][..rows]
            .iter_mut()
            .zip(elems.chunks_exact(cols))
        {
            *o = row[j];
        }
    }
}

/// The Z matrices ([`Field::phi_rows`]) of the M columns of S' (V × M), one after the other.
pub(crate) fn column_phis(field: &Field, params: &Params, s: &[u8]) -> wipe::SecretVec<u8> {
    let (ell, v, m) = (params.ell(), params.big_v(), params.big_m());
    let z_len = ell * v * ell;
    let mut zs = wipe::SecretVec::from_vec(vec![0u8; m * z_len]);
    let mut col = wipe::SecretVec::from_vec(vec![0u8; v * ell]);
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
    let mut expander = Expander::new(params, seed_pk, field.simd());
    let mut p1 = vec![0u8; v * row_v];
    let mut p2t = vec![0u8; m * row_v];
    // A = S'ᵀ·P1 (M rows of V elements), X = S'ᵀ·P2 (M rows of M elements), A·S' column by column
    let mut a = wipe::SecretVec::from_vec(vec![0u8; m * row_v]);
    let mut x = wipe::SecretVec::from_vec(vec![0u8; m * row_m]);
    let mut col = wipe::SecretVec::from_vec(vec![0u8; row_m]);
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
        let mut upper = wipe::SecretVec::from_vec(vec![0u8; m * row_m]);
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
    let mut zy = wipe::SecretVec::from_vec(vec![0u8; z_len]);
    field.phi_rows(y, &mut zy);
    let mut yp = wipe::SecretVec::from_vec(vec![0u8; row_v]);
    field.permute(y, &mut yp);
    // ℓ = 3: the rows of P1 and of P2ᵀ with their ℓ coefficient planes side by side (`vp` bytes
    // each, zero past V), laid out by transposes of bytes, and the Z matrix of y in the same
    // order: Zt[c][t·vp + j] = Z(y)[c][j·ℓ + t]. ℓ = 10: the rows element by element, as stored,
    // whose elements of 10 bytes copy whole for less than the transposes of their bytes.
    let planes = ell == 3;
    let vp = padded(v);
    let row = if planes { ell * vp } else { row_v };
    let zt = if planes {
        let mut zt = wipe::SecretVec::from_vec(vec![0u8; ell * row]);
        for c in 0..ell {
            for j in 0..v {
                for t in 0..ell {
                    zt[c * row + t * vp + j] = zy[c * row_v + j * ell + t];
                }
            }
        }
        zt
    } else {
        wipe::SecretVec::from_vec(zy.to_vec())
    };
    let tri = v * (v + 1) / 2;
    let tp = padded(tri);
    let mut p1c = vec![0u8; if planes { ell * tp } else { 0 }];
    let mut p1 = vec![0u8; v * row];
    let mut p2t = vec![0u8; m * row];
    let mut expander = Expander::new(params, seed_pk, field.simd());
    let mut w = wipe::SecretVec::from_vec(vec![0u8; row_v]);
    let mut t1 = wipe::SecretVec::from_vec(vec![0u8; m * ell]);
    let mut t2 = wipe::SecretVec::from_vec(vec![0u8; m * ell]);
    let mut f2 = wipe::SecretVec::from_vec(vec![0u8; m * ell]);
    for eq in 0..params.m() {
        if planes {
            layout::deinterleave(ell, expander.p1_coeffs(eq), tri, &mut p1c, tp);
            for t in 0..ell {
                layout::symmetrize_at(&p1c[t * tp..][..tri], v, vp, &mut p1, row, t * vp);
            }
            let p2 = expander.p2_coeffs(eq);
            layout::transposed_planes_at(ell, p2, v, m, vp, &mut p2t, vp, row);
        } else {
            expander.p1_full(eq, &mut p1);
            expander.p2_transposed(eq, &mut p2t);
        }
        // w = P1·y, u = (yᵀ·w)_(fe − 1)
        field.mul_rows(&p1, &zt, &mut w);
        u_out[eq] = field.reduce(field.dot(&yp, &w));
        // S'ᵀ·w, element k the coefficients of Σ_i S'_ik·w_i
        for k in 0..m {
            field.mul_rows(&w, &zs[k * z_len..][..z_len], &mut t1[k * ell..][..ell]);
        }
        field.mul_rows(&p2t, &zt, &mut t2);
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
    let mut zo = wipe::SecretVec::from_vec(vec![0u8; ell * m * ell]);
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
    features_of::<false, _>(field, z, z2, upper, out);
}

/// [`features`] of secret vectors: the reductions of side-channel-toolkit's selections
/// ([`Field::reduce16_opaque`], [`Field::mul_ring_opaque`]) in the scalar code, into a
/// [`wipe::SecretVec`].
fn features_secret(field: &Field, z: &[u8], z2: &[u8], upper: bool, out: &mut wipe::SecretVec<u8>) {
    features_of::<true, _>(field, z, z2, upper, out);
}

/// The output of [`features`]: a `Vec` for public vectors, a [`wipe::SecretVec`] for secret ones,
/// which wipes what it leaves behind when it grows or shrinks.
trait FeatureBuf {
    /// The bytes held.
    fn filled(&self) -> usize;
    /// Grows or shrinks to `len` bytes, with zeros.
    fn set_filled(&mut self, len: usize);
    /// The bytes, to write.
    fn bytes_mut(&mut self) -> &mut [u8];
}

impl FeatureBuf for Vec<u8> {
    fn filled(&self) -> usize {
        self.len()
    }
    fn set_filled(&mut self, len: usize) {
        self.resize(len, 0);
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        self
    }
}

impl FeatureBuf for wipe::SecretVec<u8> {
    fn filled(&self) -> usize {
        self.len()
    }
    fn set_filled(&mut self, len: usize) {
        self.resize(len, 0);
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        self
    }
}

/// [`features`] on AVX2 (`features_x86`), elsewhere by [`features_by`].
fn features_of<const OPAQUE: bool, B: FeatureBuf>(
    field: &Field,
    z: &[u8],
    z2: &[u8],
    upper: bool,
    out: &mut B,
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Simd::Avx2(token) = field.simd() {
        // SAFETY: the token proves AVX2
        unsafe {
            match field.ell() {
                3 => features_x86::features::<3, OPAQUE, B>(token, field, z, z2, upper, out),
                10 => features_x86::features::<10, OPAQUE, B>(token, field, z, z2, upper, out),
                _ => unreachable!("ℓ is 3 or 10"),
            }
        }
        return;
    }
    match field.ell() {
        3 => features_by::<3, OPAQUE, B>(field, z, z2, upper, out),
        10 => features_by::<10, OPAQUE, B>(field, z, z2, upper, out),
        _ => unreachable!("ℓ is 3 or 10"),
    }
}

/// [`features`] on AVX2: for each row i, the products with 16 elements z2_j at a time in 16-bit
/// lanes, from the coefficient planes of z2 (each coefficient of z_i, doubled off the diagonal,
/// broadcast): the ℓ² products of the schoolbook into 2ℓ − 1 sums (folded modulo q after every
/// four rows of products for q = 127 and ℓ = 10, which would pass 2^16), each sum folded below 2q,
/// the reduction modulo f (`x^ℓ = fc·x^fe + 1`, at most 2q·(1 + fc + fc²) < 2^11), the
/// coefficients folded and reduced below q, then laid out element by element in the order of the
/// trace-like map by a 16 × 16 transpose of bytes. The element on the diagonal (upper, j = i,
/// whose coefficient is not doubled) is computed again alone. No branch and no address depends
/// on the elements: the same code for the secret vinegar variables of signing with an expanded key.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod features_x86 {
    use alloc::vec;
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_cvtsi32_si128, _mm_loadu_si128, _mm_packus_epi16, _mm_storeu_si128,
        _mm256_add_epi16, _mm256_and_si256, _mm256_castsi256_si128, _mm256_cvtepu8_epi16,
        _mm256_extracti128_si256, _mm256_min_epu16, _mm256_mullo_epi16, _mm256_set1_epi16,
        _mm256_setzero_si256, _mm256_srl_epi16, _mm256_sub_epi16,
    };

    use side_channel_toolkit::wipe;

    use super::FeatureBuf;
    use crate::field::{Field, MAX_ELL};
    use crate::layout::transpose_block;
    use crate::simd::Avx2Token;

    /// `x ↦ (x & q) + (x >> k)` on 16-bit lanes.
    #[inline(always)]
    unsafe fn fold(x: __m256i, q: __m256i, shift: __m128i) -> __m256i {
        // SAFETY: AVX2, the caller's.
        unsafe { _mm256_add_epi16(_mm256_and_si256(x, q), _mm256_srl_epi16(x, shift)) }
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn features<const L: usize, const OPAQUE: bool, B: FeatureBuf>(
        _token: Avx2Token,
        field: &Field,
        z: &[u8],
        z2: &[u8],
        upper: bool,
        out: &mut B,
    ) {
        let (za, _) = z.as_chunks::<L>();
        let (zb, _) = z2.as_chunks::<L>();
        let (n, n2) = (za.len(), zb.len());
        let count = if upper { n * (n + 1) / 2 } else { n * n2 };
        let start = out.filled();
        // the stores go by whole blocks of 16 elements, 16 bytes each: room for the last block
        out.set_filled(start + (count + 16) * L + 16);
        // the coefficient planes of z2 (secret in signing with an expanded key), zeros past n2 up
        // to a whole block
        let np = n2.div_ceil(16) * 16 + 16;
        let mut planes = wipe::SecretVec::from_vec(vec![0u8; L * np]);
        for (j, e) in zb.iter().enumerate() {
            for (b, &c) in e.iter().enumerate() {
                // secret: unknown to the compiler, which would gather the bytes by permutes of its
                // own choosing (`VPERMT2B`, not on Intel's list, where VBMI is a target feature)
                planes[b * np + j] = if OPAQUE {
                    crate::barrier::opaque_u8(c)
                } else {
                    c
                };
            }
        }
        let perm: [usize; L] = core::array::from_fn(|t| field.perm(t));
        // the row of the transpose that takes coefficient t: its place under the map. The other
        // rows take row L of `bytes`, zeros, so that every source is a pointer and no compare is
        // left to the compiler (it chose `VMOVMSKPS` for those of public indices, not on Intel's
        // list, in a function on secrets)
        let mut source_of = [L; 16];
        for (t, &p) in perm.iter().enumerate() {
            source_of[p] = t;
        }
        // the coefficients of a block, row t for coefficient t, rows L and on zero
        let mut bytes = [[0u8; 16]; 16];
        let (fe, fc) = (field.fe(), field.fc());
        let o = out.bytes_mut().as_mut_ptr();
        // SAFETY: AVX2 (this function's feature). Every load of 16 bytes of a plane is below
        // `np`, every store of 16 bytes of an element at k·ℓ for k below count + 15 is within
        // `out` (sized above), and `out` is written through `o` only until the end.
        unsafe {
            let q = _mm256_set1_epi16(field.q() as i16);
            let shift = _mm_cvtsi32_si128(field.bits() as i32);
            let fcv = _mm256_set1_epi16(fc as i16);
            let mid_folds = field.q() == 127 && L == 10;
            let mut k = 0;
            for (i, x) in za.iter().enumerate() {
                // doubled off the diagonal of the upper triangle, as is for all the pairs
                let x2: [u8; L] = if upper {
                    x.map(|v| {
                        if OPAQUE {
                            field.reduce16_opaque(2 * u32::from(v))
                        } else {
                            field.reduce16(2 * u32::from(v))
                        }
                    })
                } else {
                    *x
                };
                let mut w = [_mm256_setzero_si256(); L];
                for (wa, &xa) in w.iter_mut().zip(&x2) {
                    *wa = _mm256_set1_epi16(i16::from(xa));
                }
                let j_start = if upper { i } else { 0 };
                let row_k = k;
                let mut j0 = j_start;
                while j0 < n2 {
                    let mut y = [_mm256_setzero_si256(); L];
                    for (b, yb) in y.iter_mut().enumerate() {
                        let at = planes.as_ptr().add(b * np + j0);
                        *yb = _mm256_cvtepu8_epi16(_mm_loadu_si128(at.cast()));
                    }
                    let mut acc = [_mm256_setzero_si256(); 2 * MAX_ELL - 1];
                    for (a, &wa) in w.iter().enumerate() {
                        for (b, &yb) in y.iter().enumerate() {
                            acc[a + b] = _mm256_add_epi16(acc[a + b], _mm256_mullo_epi16(wa, yb));
                        }
                        if mid_folds && a % 4 == 3 {
                            for s in acc.iter_mut().take(2 * L - 1) {
                                *s = fold(*s, q, shift);
                            }
                        }
                    }
                    // below 2q, then the reduction modulo f from the top degree down
                    for s in acc.iter_mut().take(2 * L - 1) {
                        *s = fold(fold(fold(*s, q, shift), q, shift), q, shift);
                    }
                    for t in (L..2 * L - 1).rev() {
                        let top = acc[t];
                        acc[t - L] = _mm256_add_epi16(acc[t - L], top);
                        acc[t - L + fe] =
                            _mm256_add_epi16(acc[t - L + fe], _mm256_mullo_epi16(fcv, top));
                    }
                    for (t, bt) in bytes.iter_mut().take(L).enumerate() {
                        let s = fold(fold(fold(acc[t], q, shift), q, shift), q, shift);
                        let s = _mm256_min_epu16(s, _mm256_sub_epi16(s, q));
                        let packed = _mm_packus_epi16(
                            _mm256_castsi256_si128(s),
                            _mm256_extracti128_si256::<1>(s),
                        );
                        _mm_storeu_si128(bt.as_mut_ptr().cast(), packed);
                    }
                    let first = row_k + (j0 - j_start);
                    let src = |p: usize| Some(bytes[source_of[p]].as_ptr());
                    transpose_block(src, 16, |e| o.add(start + (first + e) * L));
                    j0 += 16;
                }
                if upper {
                    // the diagonal, its coefficient not doubled
                    let prod = if OPAQUE {
                        field.mul_ring_opaque::<L>(x, &zb[i])
                    } else {
                        field.mul_ring::<L>(x, &zb[i])
                    };
                    // through the pointer of the stores, at the places of the map (a permutation of
                    // 0..L), with no bounds check: the compiler gathered those of public indices
                    // with `VMOVMSKPS`, not on Intel's list, in a function on secrets
                    let d = o.add(start + row_k * L);
                    for (&p, &t) in prod.iter().zip(&perm) {
                        debug_assert!(t < L);
                        d.add(t).write(p);
                    }
                }
                k += n2 - j_start;
            }
        }
        out.set_filled(start + count * L);
    }
}

/// [`features`] for ℓ = L: the products in the ring by [`Field::mul_ring`] (or its opaque form
/// with `OPAQUE`), written in place.
fn features_by<const L: usize, const OPAQUE: bool, B: FeatureBuf>(
    field: &Field,
    z: &[u8],
    z2: &[u8],
    upper: bool,
    out: &mut B,
) {
    let (za, _) = z.as_chunks::<L>();
    let (zb, _) = z2.as_chunks::<L>();
    let count = if upper {
        za.len() * (za.len() + 1) / 2
    } else {
        za.len() * zb.len()
    };
    let start = out.filled();
    out.set_filled(start + count * L);
    let (dst, _) = out.bytes_mut()[start..].as_chunks_mut::<L>();
    let perm: [usize; L] = core::array::from_fn(|t| field.perm(t));
    let mut k = 0;
    for (i, a) in za.iter().enumerate() {
        // the off-diagonal products count twice: 2·a, computed once
        let a2: [u8; L] = a.map(|x| {
            if OPAQUE {
                field.reduce16_opaque(2 * u32::from(x))
            } else {
                field.reduce16(2 * u32::from(x))
            }
        });
        for (j, b) in zb.iter().enumerate().skip(if upper { i } else { 0 }) {
            let factor = if upper && i != j { &a2 } else { a };
            let prod = if OPAQUE {
                field.mul_ring_opaque::<L>(factor, b)
            } else {
                field.mul_ring::<L>(factor, b)
            };
            let d = &mut dst[k];
            for (&p, &t) in prod.iter().zip(&perm) {
                d[t] = p;
            }
            k += 1;
        }
    }
}

/// The coefficients of P1 and P2 of each equation: expanded from the public seed
/// ([`Expander`]), or stored in an expanded key ([`Stored`]).
pub(crate) trait Matrices {
    /// The n1 coefficients of the upper triangle of P1 of equation `eq`.
    fn p1(&mut self, eq: usize) -> &[u8];
    /// The n2 coefficients of P2 of equation `eq`, row by row.
    fn p2(&mut self, eq: usize) -> &[u8];

    /// `Σ c_i·s_i` over the integers for the coefficients c of [`Matrices::p1`] and the n1 bytes
    /// of `s`, each below 128.
    fn dot_p1(&mut self, field: &Field, eq: usize, s: &[u8]) -> u32 {
        field.dot_public(self.p1(eq), s)
    }

    /// [`Matrices::dot_p1`] for the coefficients of [`Matrices::p2`] and the n2 bytes of `s`.
    fn dot_p2(&mut self, field: &Field, eq: usize, s: &[u8]) -> u32 {
        field.dot_public(self.p2(eq), s)
    }
}

impl Matrices for Expander {
    fn p1(&mut self, eq: usize) -> &[u8] {
        self.p1_coeffs(eq)
    }

    fn p2(&mut self, eq: usize) -> &[u8] {
        self.p2_coeffs(eq)
    }

    fn dot_p1(&mut self, field: &Field, eq: usize, s: &[u8]) -> u32 {
        let (tau, n1) = (self.params.tau_n1(), self.params.n1());
        self.dot(field, 0, eq, tau, n1, s)
    }

    fn dot_p2(&mut self, field: &Field, eq: usize, s: &[u8]) -> u32 {
        let (tau, n2) = (self.params.tau_n2(), self.params.n2());
        self.dot(field, 1, eq, tau, n2, s)
    }
}

/// P1 and P2 of every equation, one after the other.
pub(crate) struct Stored<'a> {
    pub(crate) p1: &'a [u8],
    pub(crate) p2: &'a [u8],
    pub(crate) n1: usize,
    pub(crate) n2: usize,
}

impl Matrices for Stored<'_> {
    fn p1(&mut self, eq: usize) -> &[u8] {
        &self.p1[eq * self.n1..][..self.n1]
    }

    fn p2(&mut self, eq: usize) -> &[u8] {
        &self.p2[eq * self.n2..][..self.n2]
    }
}

/// `P(s)`: the m values `sᵀ·P_i·s` of the signature s (V + M elements) under the public key, its
/// P3 coefficients unpacked, P1 and P2 from the seed.
pub(crate) fn evaluate(
    params: &Params,
    seed_pk: &[u8; SEED_PK_BYTES],
    p3: &[u8],
    s: &[u8],
) -> Vec<u8> {
    let mut expander = Expander::new(params, seed_pk, Simd::detect());
    evaluate_with(params, &mut expander, p3, s)
}

/// [`evaluate`] with P1 and P2 from `matrices`.
pub(crate) fn evaluate_with(
    params: &Params,
    matrices: &mut impl Matrices,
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
    (0..params.m())
        .map(|eq| {
            // public values: the matrices, the signature and its products
            let a = field.reduce(matrices.dot_p1(&field, eq, &s11));
            let b = field.reduce(matrices.dot_p2(&field, eq, &s12));
            let c = field.reduce(field.dot_public(&p3[eq * s22.len()..][..s22.len()], &s22));
            field.reduce16(u32::from(a) + 2 * u32::from(b) + u32::from(c))
        })
        .collect()
}

/// The linear system of signing ([`sign_system`]) from the matrices of an expanded secret key
/// (Appendix C): `L_i = perm(2·F_i,2ᵀ·y)`, `F2ᵀ` stored row by row (`f2t`, n2 coefficients an
/// equation), and `u_i = (yᵀ·P_i,1·y)_(fe − 1)` as the dot product of the coefficients of P_i,1
/// (`p1`, n1 an equation) with the products of the pairs of vinegar variables, as verification
/// takes them ([`features`], here with constant-time reductions: y is secret).
pub(crate) fn sign_system_expanded(
    params: &Params,
    p1: &[u8],
    f2t: &[u8],
    y: &[u8],
    l_out: &mut [u8],
    u_out: &mut [u8],
) {
    let field = Field::new(params);
    let (ell, v, m) = (params.ell(), params.big_v(), params.big_m());
    let (n1, n2) = (params.n1(), params.n2());
    let mut s11 = wipe::SecretVec::with_capacity(n1);
    features_secret(&field, y, y, true, &mut s11);
    let mut zy = wipe::SecretVec::from_vec(vec![0u8; ell * v * ell]);
    field.phi_rows(y, &mut zy);
    let mut t2 = wipe::SecretVec::from_vec(vec![0u8; m * ell]);
    let mut f2 = wipe::SecretVec::from_vec(vec![0u8; m * ell]);
    for eq in 0..params.m() {
        u_out[eq] = field.reduce(field.dot(&p1[eq * n1..][..n1], &s11));
        field.mul_rows(&f2t[eq * n2..][..n2], &zy, &mut t2);
        for (f, &a) in f2.iter_mut().zip(t2.iter()) {
            *f = field.reduce16_opaque(2 * u32::from(a));
        }
        field.permute(&f2, &mut l_out[eq * params.m()..][..params.m()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The evaluation of verification through the expansion (where the sampler fuses rejection and
    /// dot products, from the streams) against the same evaluation from the sampled coefficients,
    /// stored as an expanded key holds them, for an instance of each q, ℓ and PRG, random public
    /// seeds and signatures (s any vector), and for SHAKE equations in and across the groups of
    /// streams.
    #[test]
    fn evaluation_from_the_streams_agrees_with_the_coefficients() {
        let mut state = 0x6576_616c_7561_7465u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for params in [
            Params::QRUOV1_Q127_L3_AES,
            Params::QRUOV1_Q127_L3_SHAKE,
            Params::QRUOV1_Q127_L10_AES,
            Params::QRUOV1_Q31_L3_AES,
            Params::QRUOV1_Q31_L10_SHAKE,
            Params::QRUOV1_Q7_L10_AES,
            Params::QRUOV1_Q7_L10_SHAKE,
        ] {
            let q = u64::from(params.q());
            let seed_pk: [u8; SEED_PK_BYTES] = core::array::from_fn(|_| next() as u8);
            let s: Vec<u8> = (0..(params.big_v() + params.big_m()) * params.ell())
                .map(|_| (next() % q) as u8)
                .collect();
            let p3: Vec<u8> = (0..params.m() * params.p3_eq_coeffs())
                .map(|_| (next() % q) as u8)
                .collect();
            let mut expander = Expander::new(&params, &seed_pk, Simd::detect());
            let (mut p1, mut p2) = (Vec::new(), Vec::new());
            for eq in 0..params.m() {
                p1.extend_from_slice(expander.p1_coeffs(eq));
            }
            for eq in 0..params.m() {
                p2.extend_from_slice(expander.p2_coeffs(eq));
            }
            let mut stored = Stored {
                p1: &p1,
                p2: &p2,
                n1: params.n1(),
                n2: params.n2(),
            };
            let want = evaluate_with(&params, &mut stored, &p3, &s);
            assert_eq!(
                evaluate(&params, &seed_pk, &p3, &s),
                want,
                "{}",
                params.name()
            );
        }
    }

    /// The products of pairs of the backend of this processor (AVX2 on x86-64) against the scalar
    /// ones, with and without the opaque reductions, upper and full, for every q and ℓ, at the
    /// shapes of the vinegar and oil parts of instances and around the blocks of 16.
    #[test]
    fn features_agree_with_the_scalar_products() {
        let mut state = 0x6665_6174_7572_6573u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for params in Params::ALL.iter().step_by(2) {
            let field = Field::new(params);
            let (ell, q) = (params.ell(), u64::from(params.q()));
            for (n, n2) in [
                (1usize, 1usize),
                (15, 16),
                (16, 17),
                (17, 33),
                (52, 18),
                (74, 10),
            ] {
                let z: Vec<u8> = (0..n * ell).map(|_| (next() % q) as u8).collect();
                let z2: Vec<u8> = (0..n2 * ell).map(|_| (next() % q) as u8).collect();
                for (a, b, upper) in [(&z, &z, true), (&z, &z2, false), (&z2, &z2, true)] {
                    let mut want = vec![0xaa];
                    match ell {
                        3 => features_by::<3, false, _>(&field, a, b, upper, &mut want),
                        _ => features_by::<10, false, _>(&field, a, b, upper, &mut want),
                    }
                    let mut got = vec![0xaa];
                    features(&field, a, b, upper, &mut got);
                    assert_eq!(got, want, "{} n {n} n2 {n2} upper {upper}", params.name());
                    let mut got = wipe::SecretVec::from_vec(vec![0xaa]);
                    features_secret(&field, a, b, upper, &mut got);
                    assert_eq!(*got, want[..], "secret, {}", params.name());
                }
            }
        }
    }
}
