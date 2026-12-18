//! Arithmetic in F_q (q = 7, 31 or 127) and in the quotient ring F_q\[x\]/(f), f = x^ℓ − fc·x^fe − 1,
//! with no branch and no table: reductions by multiplication (Barrett), inverses by
//! exponentiation. Elements of F_q are bytes below q, elements of the ring ℓ bytes, the
//! coefficients of 1, x, …, x^(ℓ−1).

use crate::params::Params;
use crate::simd::{Dots, Simd, dispatched};

/// The largest ℓ of the instances.
pub(crate) const MAX_ELL: usize = 10;

/// F_q and the ring of an instance.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Field {
    q: u32,
    /// k with q = 2^k − 1.
    bits: u32,
    /// ⌊2^32/q⌋, for [`Field::reduce`] on x86, x86-64 and AArch64.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    m32: u64,
    /// c, the width of the folds of [`Field::reduce`] on the other targets ([`fold_width`]).
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    fold: u32,
    /// ⌊2^16/q⌋, for [`Field::reduce16`].
    m16: u32,
    ell: usize,
    fc: u32,
    fe: usize,
    /// [`Field::perm`] of each coefficient, a table, so that no compare or selection of it is
    /// left to the compiler in the code on secrets (it vectorized them with `VBLENDVPS` and
    /// `VMOVMSKPS`, not on Intel's list, on public values but in functions on secrets).
    perm: [u8; MAX_ELL],
    /// The vector code of the processor, for the dot products.
    simd: Simd,
}

impl Field {
    /// The constants of the field of `params`. Never inlined: its divisions and bit scans (`DIV`,
    /// `BSR`, `LZCNT` on q, public) stay out of the functions on secrets, for the instruction
    /// audit (`tools/doit`).
    #[inline(never)]
    pub(crate) fn new(params: &Params) -> Self {
        let q = params.q();
        Self {
            q,
            bits: params.q_bits(),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            m32: (1u64 << 32) / q as u64,
            #[cfg(not(any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "aarch64"
            )))]
            fold: fold_width(params.q_bits()),
            m16: (1 << 16) / q,
            ell: params.ell(),
            fc: params.fc(),
            fe: params.fe(),
            perm: core::array::from_fn(|t| {
                let (ell, fe) = (params.ell(), params.fe());
                (if t >= ell {
                    0
                } else if t < fe {
                    fe - 1 - t
                } else {
                    ell + fe - 1 - t
                }) as u8
            }),
            simd: Simd::detect(),
        }
    }

    /// The vector code of the processor.
    pub(crate) const fn simd(&self) -> Simd {
        self.simd
    }

    /// `Σ a_i·b_i` over the integers, for bytes below 128 and at most 2^18 terms.
    pub(crate) fn dot(&self, a: &[u8], b: &[u8]) -> u32 {
        dot_of(self.simd, a, b)
    }

    /// [`Field::dot`] of public bytes, for verification: with AVX-512 VNNI where the processor has
    /// it (`crate::simd::dot_vnni`, `VPDPBUSD`, which is not on Intel's list of
    /// data-independent-timing instructions), whatever the build.
    pub(crate) fn dot_public(&self, a: &[u8], b: &[u8]) -> u32 {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = self.simd
            && let Some(avx512) = token.avx512()
            && avx512.vnni()
        {
            // SAFETY: the token proves AVX2 and AVX-512 F, BW and VL, and VNNI, detected with it
            return unsafe { crate::simd::dot_vnni(avx512, a, b) };
        }
        self.dot(a, b)
    }

    pub(crate) const fn q(&self) -> u32 {
        self.q
    }

    pub(crate) const fn ell(&self) -> usize {
        self.ell
    }

    /// fc of f = x^ℓ − fc·x^fe − 1.
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    pub(crate) const fn fc(&self) -> u32 {
        self.fc
    }

    /// fe of f = x^ℓ − fc·x^fe − 1.
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    pub(crate) const fn fe(&self) -> usize {
        self.fe
    }

    /// k with q = 2^k − 1.
    pub(crate) const fn bits(&self) -> u32 {
        self.bits
    }

    /// `x mod q` for any `x`. On x86, x86-64 and AArch64 the quotient estimate
    /// `⌊x·⌊2^32/q⌋/2^32⌋` is ⌊x/q⌋ or one less, so one masked subtraction ends below q: a
    /// product into 64 bits, whose instructions the audits of `tools/doit` read there. Elsewhere
    /// `fold_at`, then [`Field::reduce16`], with products of 32 bits alone: on 32-bit Arm the
    /// 64-bit product is a long multiplication, `UMULL` (which ends early on the Cortex-M3) or a
    /// call of `__aeabi_lmul` (ARMv6-M), whose time may depend on the operands.
    #[inline(always)]
    pub(crate) fn reduce(&self, x: u32) -> u8 {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let t = ((u64::from(x) * self.m32) >> 32) as u32;
            Self::below_q(x - t * self.q, self.q)
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        {
            self.reduce16(fold_at(x, self.fold))
        }
    }

    /// [`Field::reduce`] with its last step as side-channel-toolkit's constant-time comparison and
    /// selection, for scalar code on secrets (see [`Field::reduce16_opaque`]). Its input and its
    /// output pass optimization barriers ([`crate::barrier`], nothing off x86): on i686, where
    /// side-channel-toolkit's selection is portable code, the compiler vectorized four of these
    /// with `SHUFPS`, not on Intel's list. Off x86, x86-64 and AArch64 it folds as
    /// [`Field::reduce`] does there, then reduces by [`Field::reduce16_opaque`].
    #[inline(always)]
    pub(crate) fn reduce_opaque(&self, x: u32) -> u8 {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let x = crate::barrier::opaque_u32(x);
            let t = ((u64::from(x) * self.m32) >> 32) as u32;
            let r = x - t * self.q;
            let s = side_channel_toolkit::ct::Mask::lt(r, self.q).select(r, r.wrapping_sub(self.q));
            crate::barrier::opaque_u8(s as u8)
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        {
            self.reduce16_opaque(fold_at(x, self.fold))
        }
    }

    /// `x mod q` for `x < 2^16`, in 32-bit arithmetic (vectorizable).
    #[inline(always)]
    pub(crate) fn reduce16(&self, x: u32) -> u8 {
        debug_assert!(x < 1 << 16);
        let t = (x * self.m16) >> 16;
        Self::below_q(x - t * self.q, self.q)
    }

    /// [`Field::reduce16`] with its last step as side-channel-toolkit's constant-time comparison
    /// and selection ([`ct::Mask`](side_channel_toolkit::ct::Mask), inline assembly on AArch64
    /// and x86-64), for scalar loops on secrets: in some of them LLVM turns the mask of
    /// [`Field::below_q`] into a branch on its sign bit (`TBNZ` for aarch64-unknown-linux-gnu,
    /// rustc 1.100.1). The assembly keeps a loop from vectorizing, so the vectorized loops keep
    /// [`Field::reduce16`].
    #[inline(always)]
    pub(crate) fn reduce16_opaque(&self, x: u32) -> u8 {
        debug_assert!(x < 1 << 16);
        // the barriers of [`Field::reduce_opaque`]
        let x = crate::barrier::opaque_u32(x);
        let t = (x * self.m16) >> 16;
        let r = x - t * self.q;
        let s = side_channel_toolkit::ct::Mask::lt(r, self.q).select(r, r.wrapping_sub(self.q));
        crate::barrier::opaque_u8(s as u8)
    }

    /// `x mod q` for `x < q²`, in 16-bit arithmetic that vectorizes eight lanes wide: q is the
    /// Mersenne number 2^k − 1, so two folds of the high bits onto the low ones leave at most
    /// q + 1, and a masked subtraction ends below q. Scalar where [`crate::barrier::KEEP_SCALAR`]
    /// holds: the vectorized shifts by k took its count by SSE4a's `EXTRQ` with
    /// `-C target-cpu=amdfam10` (in the elimination of signing). The mask passes
    /// [`crate::barrier::opaque_u16_other`]: Thumb-1 made the subtraction a branch on its sign.
    #[inline(always)]
    pub(crate) fn reduce_small(&self, x: u16) -> u8 {
        let x = crate::barrier::keep_scalar_u16(x);
        let (q, k) = (self.q as u16, self.bits);
        let y = (x & q) + (x >> k);
        let y = (y & q) + (y >> k);
        let d = y.wrapping_sub(q);
        let keep = crate::barrier::opaque_u16_other(0u16.wrapping_sub(d >> 15));
        d.wrapping_add(q & keep) as u8
    }

    /// `r mod q` for `r < 2q`, without a branch: the mask passes
    /// [`crate::barrier::opaque_u32_other`], without which Thumb-1 branched on the sign of `r − q`.
    #[inline(always)]
    fn below_q(r: u32, q: u32) -> u8 {
        let d = r.wrapping_sub(q);
        // all ones if r < q (d wrapped), zero otherwise
        let keep = crate::barrier::opaque_u32_other(0u32.wrapping_sub(d >> 31));
        (d.wrapping_add(q & keep)) as u8
    }

    /// `a·b mod q`.
    #[inline(always)]
    pub(crate) fn mul(&self, a: u8, b: u8) -> u8 {
        self.reduce16(u32::from(a) * u32::from(b))
    }

    /// `−a mod q`.
    #[inline(always)]
    pub(crate) fn neg(&self, a: u8) -> u8 {
        self.reduce16(self.q - u32::from(a))
    }

    /// `a − b mod q`.
    #[inline(always)]
    pub(crate) fn sub(&self, a: u8, b: u8) -> u8 {
        self.reduce16(u32::from(a) + self.q - u32::from(b))
    }

    /// `a^(q−2)`: the inverse of a nonzero `a`, and 0 for 0. The exponent is public.
    pub(crate) fn inv(&self, a: u8) -> u8 {
        let mut e = self.q - 2;
        let mut base = a;
        let mut acc = 1u8;
        while e != 0 {
            if e & 1 == 1 {
                acc = self.mul(acc, base);
            }
            base = self.mul(base, base);
            e >>= 1;
        }
        acc
    }

    /// The position of coefficient `t` under the involution of the trace-like map (`QRUOV_perm`):
    /// coefficient `fe − 1` of `a·b` is `Σ_t a_t·b_perm(t)`.
    #[inline]
    pub(crate) const fn perm(&self, t: usize) -> usize {
        self.perm[t] as usize
    }

    /// `elems` with the coefficients of each element permuted by [`Field::perm`]: `out[perm(t)] =
    /// a[t]`.
    pub(crate) fn permute(&self, elems: &[u8], out: &mut [u8]) {
        let ell = self.ell;
        for (o, a) in out.chunks_exact_mut(ell).zip(elems.chunks_exact(ell)) {
            for (t, &x) in a.iter().enumerate() {
                o[self.perm(t)] = x;
            }
        }
    }

    /// Reduces a product of degree below 2ℓ − 1 (its unreduced coefficients in `acc`) modulo f
    /// and q into `out`. `x^ℓ = fc·x^fe + 1`, folded from the top degree down. The coefficients
    /// stay below 2^32 for every sum this crate forms (at most 1,490 products of two elements
    /// below q, then at most three folds by fc ≤ 5).
    #[cfg(test)]
    pub(crate) fn reduce_poly(&self, acc: &mut [u32], out: &mut [u8]) {
        let ell = self.ell;
        for t in (ell..2 * ell - 1).rev() {
            let top = acc[t];
            acc[t - ell] += top;
            acc[t - ell + self.fe] += self.fc * top;
        }
        for (o, &a) in out.iter_mut().zip(&acc[..ell]) {
            *o = self.reduce(a);
        }
    }

    /// The product `a·b` in the ring for ℓ = L, the schoolbook sums, then the folds of
    /// `x^ℓ = fc·x^fe + 1` from the top degree down and the reductions modulo q: `Field::mul_poly`
    /// with the loops of a known length.
    #[inline]
    pub(crate) fn mul_ring<const L: usize>(&self, a: &[u8; L], b: &[u8; L]) -> [u8; L] {
        debug_assert_eq!(L, self.ell);
        let mut acc = [0u32; 2 * MAX_ELL - 1];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                acc[i + j] += u32::from(x) * u32::from(y);
            }
        }
        for t in (L..2 * L - 1).rev() {
            let top = acc[t];
            acc[t - L] += top;
            acc[t - L + self.fe] += self.fc * top;
        }
        core::array::from_fn(|t| self.reduce(acc[t]))
    }

    /// [`Field::mul_ring`] with the reductions of [`Field::reduce_opaque`], for scalar code on
    /// secrets. Each coefficient loaded alone and each product unknown to the compiler on x86, each
    /// product and each sum on AArch64 ([`crate::barrier`]), which would otherwise vectorize them
    /// or take the coefficients out of wider loads with instructions of its own choosing
    /// (`VPDPWSSD` where VNNI is a target feature, `BEXTR`, not on Intel's list, and on AArch64
    /// with fat LTO `FMOV` from a general register, not covered by DIT).
    #[inline]
    pub(crate) fn mul_ring_opaque<const L: usize>(&self, a: &[u8; L], b: &[u8; L]) -> [u8; L] {
        debug_assert_eq!(L, self.ell);
        let mut acc = [0u32; 2 * MAX_ELL - 1];
        for (i, x) in a.iter().enumerate() {
            let x = crate::barrier::load_u8(x);
            for (j, y) in b.iter().enumerate() {
                let y = crate::barrier::load_u8(y);
                let p = crate::barrier::opaque_u32(u32::from(x) * u32::from(y));
                let p = crate::barrier::opaque_u32_a64(p);
                acc[i + j] = crate::barrier::opaque_u32_a64(acc[i + j] + p);
            }
        }
        for t in (L..2 * L - 1).rev() {
            let top = acc[t];
            acc[t - L] += top;
            acc[t - L + self.fe] += self.fc * top;
        }
        core::array::from_fn(|t| self.reduce_opaque(acc[t]))
    }

    /// The product `a·b` in the ring: the oracle of the tests for [`Field::mul_ring`].
    #[cfg(test)]
    pub(crate) fn mul_poly(&self, a: &[u8], b: &[u8], out: &mut [u8]) {
        let mut acc = [0u32; 2 * MAX_ELL - 1];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                acc[i + j] += u32::from(x) * u32::from(y);
            }
        }
        self.reduce_poly(&mut acc[..2 * self.ell - 1], out);
    }

    /// The matrix Φ(y) of multiplication by `y`, row c and column t at `out[c·ℓ + t]`: column t
    /// holds the coefficients of `x^t·y`, so that `(a·y)_c = Σ_t Φ(y)[c][t]·a_t`.
    pub(crate) fn phi(&self, y: &[u8], out: &mut [u8]) {
        let ell = self.ell;
        let mut col = [0u8; MAX_ELL];
        col[..ell].copy_from_slice(y);
        for t in 0..ell {
            for c in 0..ell {
                out[c * ell + t] = col[c];
            }
            // col ← x·col: the top coefficient h wraps to h·(fc·x^fe + 1)
            let h = col[ell - 1];
            for c in (1..ell).rev() {
                col[c] = col[c - 1];
            }
            col[0] = h;
            col[self.fe] = self.reduce16(u32::from(col[self.fe]) + self.fc * u32::from(h));
        }
    }

    /// The matrix Z of a vector of K ring elements: ℓ rows of K·ℓ bytes, `Z[c][j·ℓ + t] =
    /// Φ(y_j)[c][t]`, so that the coefficient c of `Σ_j a_j·y_j` is the dot product of the
    /// coefficients of the a_j with row c.
    pub(crate) fn phi_rows(&self, y: &[u8], out: &mut [u8]) {
        let ell = self.ell;
        let k = y.len() / ell;
        let mut phi = [0u8; MAX_ELL * MAX_ELL];
        for (j, yj) in y.chunks_exact(ell).enumerate() {
            self.phi(yj, &mut phi);
            for c in 0..ell {
                out[c * k * ell + j * ell..][..ell].copy_from_slice(&phi[c * ell..(c + 1) * ell]);
            }
        }
        phi.fill(0);
    }

    /// `out[r·ℓ + c] = Σ_j rows[r]_j·y_j`, coefficient c, for the R rows of `rows` (each K ring
    /// elements) and the Z matrix `z` of y ([`Field::phi_rows`]): a product of a matrix over the
    /// ring by a vector, as F_q dot products.
    pub(crate) fn mul_rows(&self, rows: &[u8], z: &[u8], out: &mut [u8]) {
        mul_rows_of(self.simd, self, rows, z, out);
    }
}

dispatched! {
    /// [`Dots::dot`] with the backend `simd`.
    fn dot_of(a: &[u8], b: &[u8]) -> u32 => dot_with
}

#[inline(always)]
fn dot_with<D: Dots>(dots: D, a: &[u8], b: &[u8]) -> u32 {
    dots.dot(a, b)
}

dispatched! {
    /// [`Field::mul_rows`] with the backend `simd`.
    fn mul_rows_of(field: &Field, rows: &[u8], z: &[u8], out: &mut [u8]) => mul_rows_with
}

#[inline(always)]
fn mul_rows_with<D: Dots>(dots: D, field: &Field, rows: &[u8], z: &[u8], out: &mut [u8]) {
    match field.ell {
        3 => mul_rows_by::<D, 3>(dots, field, rows, z, out),
        10 => mul_rows_by::<D, 2>(dots, field, rows, z, out),
        _ => unreachable!("ℓ is 3 or 10"),
    }
}

/// [`Field::mul_rows`], N coefficients at a time (N divides ℓ), which load the row once.
#[inline(always)]
fn mul_rows_by<D: Dots, const N: usize>(
    dots: D,
    field: &Field,
    rows: &[u8],
    z: &[u8],
    out: &mut [u8],
) {
    let ell = field.ell;
    let width = z.len() / ell;
    for (row, o) in rows.chunks_exact(width).zip(out.chunks_exact_mut(ell)) {
        for (zs, os) in z.chunks_exact(N * width).zip(o.as_chunks_mut::<N>().0) {
            let sums = dots.dot_n::<N>(
                row,
                core::array::from_fn(|i| &zs[i * width..(i + 1) * width]),
            );
            for (oc, sum) in os.iter_mut().zip(sums) {
                *oc = field.reduce(sum);
            }
        }
    }
}

/// `[x; N]` that the compiler cannot see is a repeated scalar, so that a vectorized loop loads it
/// from memory rather than moving a secret into a vector register with `FMOV` (general), which
/// Arm's DIT does not cover.
#[inline(always)]
pub(crate) fn splat<T: Copy, const N: usize>(x: T) -> [T; N] {
    core::hint::black_box([x; N])
}

/// c, the width of the folds of [`Field::reduce`] off x86, x86-64 and AArch64: the largest
/// multiple of k up to 15, 15 for q = 7 and q = 31 (k = 3 and 5), 14 for q = 127 (k = 7).
#[cfg(any(
    test,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
const fn fold_width(k: u32) -> u32 {
    k * (15 / k)
}

/// `x` folded twice at c bits, c a multiple of k ([`fold_width`]): q = 2^k − 1 divides 2^c − 1,
/// so `(x >> c) + (x mod 2^c)` is congruent to x modulo q. The first fold leaves less than
/// 2^(32−c) + 2^c, the second at most ⌊(2^(32−c) + 2^c − 1)/2^c⌋ + 2^c − 1, that is 32,771 for
/// c = 15 and 16,399 for c = 14, below 2^16 as [`Field::reduce16`] takes it. Shifts, masks and
/// additions on 32 bits.
#[cfg(any(
    test,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
#[inline(always)]
fn fold_at(x: u32, c: u32) -> u32 {
    let mask = (1 << c) - 1;
    let y = (x >> c) + (x & mask);
    (y >> c) + (y & mask)
}

/// The probes of this module for the repository's `tools/sites` ([`crate::probes`]): the
/// reductions and the operations of F_q for q = 7, 31 and 127, inlined into each probe, the
/// field's constants computed at compile time and the operands read through the pointers that the
/// probes take. Not the products of the ring ([`Field::mul_ring`]): LLVM does not always inline
/// them, and the checker then takes the field's constants, which they read through `&self`, as
/// secret (it takes every value read through a pointer so) and follows their checks of bounds into
/// the panic handler, findings of its model and not of the code.
#[cfg(all(
    quadric_qruov_probes,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
pub(crate) mod probes {
    use super::{Field, MAX_ELL, fold_width};
    use crate::params::Params;
    use crate::simd::Simd;

    /// [`Field::new`] at compile time.
    const fn field(params: &Params) -> Field {
        let (ell, fe) = (params.ell(), params.fe());
        let mut perm = [0u8; MAX_ELL];
        let mut t = 0;
        while t < ell {
            perm[t] = (if t < fe { fe - 1 - t } else { ell + fe - 1 - t }) as u8;
            t += 1;
        }
        Field {
            q: params.q(),
            bits: params.q_bits(),
            fold: fold_width(params.q_bits()),
            m16: (1 << 16) / params.q(),
            ell,
            fc: params.fc(),
            fe,
            perm,
            simd: Simd::Portable,
        }
    }

    /// F_7 and its ring for ℓ = 10.
    pub(crate) const Q7: Field = field(&Params::QRUOV1_Q7_L10_AES);
    /// F_31 and its ring for ℓ = 10.
    pub(crate) const Q31: Field = field(&Params::QRUOV1_Q31_L10_AES);
    /// F_127 and its ring for ℓ = 3.
    pub(crate) const Q127: Field = field(&Params::QRUOV1_Q127_L3_AES);

    /// The probes of one field, exported as `quadric_qruov_probe_field_<operation>_<field>`.
    macro_rules! probes {
        ($($m:ident: $field:ident;)*) => {$(
            pub(crate) mod $m {
                use super::$field as F;

                /// [`Field::reduce`](super::Field::reduce).
                #[unsafe(export_name = concat!("quadric_qruov_probe_field_reduce_", stringify!($m)))]
                pub extern "C" fn reduce(x: &u32, out: &mut u8) {
                    *out = F.reduce(*x);
                }

                /// [`Field::reduce_opaque`](super::Field::reduce_opaque).
                #[unsafe(export_name = concat!(
                    "quadric_qruov_probe_field_reduce_opaque_", stringify!($m)
                ))]
                pub extern "C" fn reduce_opaque(x: &u32, out: &mut u8) {
                    *out = F.reduce_opaque(*x);
                }

                /// [`Field::reduce16`](super::Field::reduce16) of the low 16 bits.
                #[unsafe(export_name = concat!(
                    "quadric_qruov_probe_field_reduce16_", stringify!($m)
                ))]
                pub extern "C" fn reduce16(x: &u32, out: &mut u8) {
                    *out = F.reduce16(*x & 0xffff);
                }

                /// [`Field::reduce16_opaque`](super::Field::reduce16_opaque) of the low 16 bits.
                #[unsafe(export_name = concat!(
                    "quadric_qruov_probe_field_reduce16_opaque_", stringify!($m)
                ))]
                pub extern "C" fn reduce16_opaque(x: &u32, out: &mut u8) {
                    *out = F.reduce16_opaque(*x & 0xffff);
                }

                /// [`Field::reduce_small`](super::Field::reduce_small).
                #[unsafe(export_name = concat!(
                    "quadric_qruov_probe_field_reduce_small_", stringify!($m)
                ))]
                pub extern "C" fn reduce_small(x: &u16, out: &mut u8) {
                    *out = F.reduce_small(*x);
                }

                /// `Field::below_q`, the masked subtraction of the reductions.
                #[unsafe(export_name = concat!(
                    "quadric_qruov_probe_field_below_q_", stringify!($m)
                ))]
                pub extern "C" fn below_q(r: &u32, out: &mut u8) {
                    *out = super::Field::below_q(*r, F.q());
                }

                /// [`Field::sub`](super::Field::sub), as signing's differences.
                #[unsafe(export_name = concat!("quadric_qruov_probe_field_sub_", stringify!($m)))]
                pub extern "C" fn sub(ab: &[u8; 2], out: &mut u8) {
                    *out = F.sub(ab[0], ab[1]);
                }

                /// [`Field::neg`](super::Field::neg).
                #[unsafe(export_name = concat!("quadric_qruov_probe_field_neg_", stringify!($m)))]
                pub extern "C" fn neg(a: &u8, out: &mut u8) {
                    *out = F.neg(*a);
                }

                /// [`Field::mul`](super::Field::mul).
                #[unsafe(export_name = concat!("quadric_qruov_probe_field_mul_", stringify!($m)))]
                pub extern "C" fn mul(ab: &[u8; 2], out: &mut u8) {
                    *out = F.mul(ab[0], ab[1]);
                }

                /// [`Field::inv`](super::Field::inv), of a secret, by a public exponent.
                #[unsafe(export_name = concat!("quadric_qruov_probe_field_inv_", stringify!($m)))]
                pub extern "C" fn inv(a: &u8, out: &mut u8) {
                    *out = F.inv(*a);
                }

                /// The addresses of this field's probes ([`crate::probes::keep`]).
                pub(crate) fn keep() -> usize {
                    [
                        reduce as *const (),
                        reduce_opaque as *const (),
                        reduce16 as *const (),
                        reduce16_opaque as *const (),
                        reduce_small as *const (),
                        below_q as *const (),
                        sub as *const (),
                        neg as *const (),
                        mul as *const (),
                        inv as *const (),
                    ]
                    .iter()
                    .fold(0, |a, &p| a ^ core::hint::black_box(p as usize))
                }
            }
        )*};
    }

    probes! {
        q7: Q7;
        q31: Q31;
        q127: Q127;
    }

    /// The addresses of the probes of every field.
    pub(crate) fn keep() -> usize {
        q7::keep() ^ q31::keep() ^ q127::keep()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> impl Iterator<Item = (Params, Field)> {
        Params::ALL.iter().step_by(2).map(|p| (*p, Field::new(p)))
    }

    #[test]
    fn reductions_agree_with_the_remainder() {
        for (_, f) in fields() {
            let q = f.q();
            for x in (0..1u32 << 16).chain([u32::MAX, u32::MAX - 1, 1 << 31, 0xdead_beef]) {
                assert_eq!(u32::from(f.reduce(x)), x % q, "{x} mod {q}");
            }
            for x in 0..1u32 << 16 {
                assert_eq!(u32::from(f.reduce16(x)), x % q, "{x} mod {q}");
                assert_eq!(u32::from(f.reduce16_opaque(x)), x % q, "{x} mod {q}");
            }
            for x in 0..q * q {
                assert_eq!(u32::from(f.reduce_small(x as u16)), x % q, "{x} mod {q}");
            }
            for a in 0..q as u8 {
                let inv = f.inv(a);
                if a == 0 {
                    assert_eq!(inv, 0);
                } else {
                    assert_eq!(f.mul(a, inv), 1, "{a}⁻¹ mod {q}");
                }
            }
        }
    }

    /// The inputs of [`fold_and_reduce16_are_reduce`]: the 2^16 smallest and the 2^16 largest,
    /// each power of two and its neighbours, and 2^16 of a xorshift stream.
    fn wide_inputs() -> impl Iterator<Item = u32> {
        let mut state = 0x9e37_79b9u32;
        let stream = core::iter::repeat_with(move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        });
        (0..1u32 << 16)
            .chain((0..1u32 << 16).map(|i| u32::MAX - i))
            .chain((0..32).flat_map(|b| [(1u32 << b) - 1, 1 << b, (1u32 << b) + 1]))
            .chain(stream.take(1 << 16))
    }

    /// The folds of [`Field::reduce`] off x86, x86-64 and AArch64 ([`fold_at`]), checked on every
    /// target: below 2^16 and congruent to x, so that [`Field::reduce16`] then gives x mod q, as
    /// `reduce` and `reduce_opaque` of this target do.
    #[test]
    fn fold_and_reduce16_are_reduce() {
        for (_, f) in fields() {
            let (q, k) = (f.q(), f.bits());
            let c = fold_width(k);
            assert!(
                c.is_multiple_of(k) && c + k > 15 && c <= 15,
                "c = {c} for q = {q}"
            );
            for x in wide_inputs() {
                let y = fold_at(x, c);
                assert!(y < 1 << 16, "fold of {x} at {c}: {y}");
                assert_eq!(u32::from(f.reduce16(y)), x % q, "{x} mod {q}");
                assert_eq!(u32::from(f.reduce(x)), x % q, "{x} mod {q}");
                assert_eq!(u32::from(f.reduce_opaque(x)), x % q, "{x} mod {q}");
            }
        }
    }

    /// [`fold_and_reduce16_are_reduce`] on every input of 32 bits, for each q (about 13 billion
    /// folds): `cargo test --release --lib fold_and_reduce16_on_every_input -- --ignored`.
    #[test]
    #[ignore = "every u32 for each q, a minute in release"]
    fn fold_and_reduce16_on_every_input() {
        for params in [
            Params::QRUOV1_Q7_L10_AES,
            Params::QRUOV1_Q31_L3_AES,
            Params::QRUOV1_Q127_L3_AES,
        ] {
            let f = Field::new(&params);
            let (q, c) = (f.q(), fold_width(f.bits()));
            for x in 0..=u32::MAX {
                let y = fold_at(x, c);
                assert!(y < 1 << 16 && y % q == x % q, "{x} mod {q}: {y}");
                assert_eq!(u32::from(f.reduce16(y)), x % q, "{x} mod {q}");
            }
        }
    }

    /// Products in the ring against schoolbook multiplication and division by f, the matrix Φ and
    /// the permuted coefficient `fe − 1` (the trace-like map) on pseudorandom elements.
    #[test]
    fn ring_products() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move |q: u32| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % u64::from(q)) as u8
        };
        for (p, f) in fields() {
            let (ell, q) = (f.ell(), f.q());
            for _ in 0..200 {
                let a: Vec<u8> = (0..ell).map(|_| next(q)).collect();
                let b: Vec<u8> = (0..ell).map(|_| next(q)).collect();
                // schoolbook, then the remainder by x^ℓ − fc·x^fe − 1, one degree at a time
                let mut full = vec![0u64; 2 * ell - 1];
                for i in 0..ell {
                    for j in 0..ell {
                        full[i + j] += u64::from(a[i]) * u64::from(b[j]);
                    }
                }
                for t in (ell..2 * ell - 1).rev() {
                    let top = full[t] % u64::from(q);
                    full[t] = 0;
                    full[t - ell] += top;
                    full[t - ell + p.fe()] += u64::from(p.fc()) * top;
                }
                let expected: Vec<u8> = full[..ell]
                    .iter()
                    .map(|&c| (c % u64::from(q)) as u8)
                    .collect();
                let mut got = vec![0u8; ell];
                f.mul_poly(&a, &b, &mut got);
                assert_eq!(got, expected, "{}", p.name());
                let known = match ell {
                    3 => f
                        .mul_ring::<3>(a[..].try_into().unwrap(), b[..].try_into().unwrap())
                        .to_vec(),
                    _ => f
                        .mul_ring::<10>(a[..].try_into().unwrap(), b[..].try_into().unwrap())
                        .to_vec(),
                };
                assert_eq!(known, expected, "mul_ring, {}", p.name());
                let mut phi = vec![0u8; ell * ell];
                f.phi(&b, &mut phi);
                for c in 0..ell {
                    let s: u32 = (0..ell)
                        .map(|t| u32::from(phi[c * ell + t]) * u32::from(a[t]))
                        .sum();
                    assert_eq!(f.reduce(s), expected[c], "Φ, {}", p.name());
                }
                let traced: u32 = (0..ell)
                    .map(|t| u32::from(a[t]) * u32::from(b[f.perm(t)]))
                    .sum();
                assert_eq!(
                    f.reduce(traced),
                    expected[p.fe() - 1],
                    "trace, {}",
                    p.name()
                );
            }
        }
    }

    #[test]
    fn dot_products() {
        let a: Vec<u8> = (0..1490).map(|i| (i * 37 % 127) as u8).collect();
        let b: Vec<u8> = (0..1490).map(|i| (i * 91 % 127) as u8).collect();
        for len in [
            0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 100, 156, 1040, 1490,
        ] {
            let expected: u32 = a[..len]
                .iter()
                .zip(&b[..len])
                .map(|(&x, &y)| u32::from(x) * u32::from(y))
                .sum();
            let field = Field::new(&Params::ALL[0]);
            assert_eq!(field.dot(&a[..len], &b[..len]), expected);
        }
    }
}
