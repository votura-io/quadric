//! Arithmetic in F_q (q = 7, 31 or 127) and in the quotient ring F_q\[x\]/(f), f = x^ℓ − fc·x^fe − 1,
//! with no branch and no table: reductions by multiplication (Barrett), inverses by
//! exponentiation. Elements of F_q are bytes below q, elements of the ring ℓ bytes, the
//! coefficients of 1, x, …, x^(ℓ−1).

use crate::params::Params;

/// The largest ℓ of the instances.
pub(crate) const MAX_ELL: usize = 10;

/// F_q and the ring of an instance.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Field {
    q: u32,
    /// k with q = 2^k − 1.
    bits: u32,
    /// ⌊2^32/q⌋, for [`Field::reduce`].
    m32: u64,
    /// ⌊2^16/q⌋, for [`Field::reduce16`].
    m16: u32,
    ell: usize,
    fc: u32,
    fe: usize,
}

impl Field {
    pub(crate) const fn new(params: &Params) -> Self {
        let q = params.q();
        Self {
            q,
            bits: params.q_bits(),
            m32: (1u64 << 32) / q as u64,
            m16: (1 << 16) / q,
            ell: params.ell(),
            fc: params.fc(),
            fe: params.fe(),
        }
    }

    pub(crate) const fn q(&self) -> u32 {
        self.q
    }

    pub(crate) const fn ell(&self) -> usize {
        self.ell
    }

    /// `x mod q` for any `x`. The quotient estimate `⌊x·⌊2^32/q⌋/2^32⌋` is ⌊x/q⌋ or one less, so
    /// one masked subtraction ends below q.
    #[inline(always)]
    pub(crate) fn reduce(&self, x: u32) -> u8 {
        let t = ((u64::from(x) * self.m32) >> 32) as u32;
        Self::below_q(x - t * self.q, self.q)
    }

    /// [`Field::reduce`] with its last step as side-channel-toolkit's constant-time comparison and
    /// selection, for scalar code on secrets (see [`Field::reduce16_opaque`]).
    #[inline(always)]
    pub(crate) fn reduce_opaque(&self, x: u32) -> u8 {
        let t = ((u64::from(x) * self.m32) >> 32) as u32;
        let r = x - t * self.q;
        side_channel_toolkit::ct::Mask::lt(r, self.q).select(r, r.wrapping_sub(self.q)) as u8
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
        let t = (x * self.m16) >> 16;
        let r = x - t * self.q;
        side_channel_toolkit::ct::Mask::lt(r, self.q).select(r, r.wrapping_sub(self.q)) as u8
    }

    /// `x mod q` for `x < q²`, in 16-bit arithmetic that vectorizes eight lanes wide: q is the
    /// Mersenne number 2^k − 1, so two folds of the high bits onto the low ones leave at most
    /// q + 1, and a masked subtraction ends below q.
    #[inline(always)]
    pub(crate) fn reduce_small(&self, x: u16) -> u8 {
        let (q, k) = (self.q as u16, self.bits);
        let y = (x & q) + (x >> k);
        let y = (y & q) + (y >> k);
        let d = y.wrapping_sub(q);
        let keep = 0u16.wrapping_sub(d >> 15);
        d.wrapping_add(q & keep) as u8
    }

    /// `r mod q` for `r < 2q`, without a branch.
    #[inline(always)]
    fn below_q(r: u32, q: u32) -> u8 {
        let d = r.wrapping_sub(q);
        // all ones if r < q (d wrapped), zero otherwise
        let keep = 0u32.wrapping_sub(d >> 31);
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
        if t < self.fe {
            self.fe - 1 - t
        } else {
            self.ell + self.fe - 1 - t
        }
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
    #[inline]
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

    /// The product `a·b` in the ring.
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
        match self.ell {
            3 => self.mul_rows_by::<3>(rows, z, out),
            10 => self.mul_rows_by::<2>(rows, z, out),
            _ => unreachable!("ℓ is 3 or 10"),
        }
    }

    /// [`Field::mul_rows`], N coefficients at a time (N divides ℓ), which load the row once.
    fn mul_rows_by<const N: usize>(&self, rows: &[u8], z: &[u8], out: &mut [u8]) {
        let ell = self.ell;
        let width = z.len() / ell;
        for (row, o) in rows.chunks_exact(width).zip(out.chunks_exact_mut(ell)) {
            for (zs, os) in z.chunks_exact(N * width).zip(o.as_chunks_mut::<N>().0) {
                let sums = dot_n::<N>(
                    row,
                    core::array::from_fn(|i| &zs[i * width..(i + 1) * width]),
                );
                for (oc, sum) in os.iter_mut().zip(sums) {
                    *oc = self.reduce(sum);
                }
            }
        }
    }
}

/// [`dot`] of `a` with each of the N slices of `b`, which have its length.
#[inline(always)]
pub(crate) fn dot_n<const N: usize>(a: &[u8], b: [&[u8]; N]) -> [u32; N] {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        neon::dot_n(a, b)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        portable::dot_n(a, b)
    }
}

/// `Σ a_i·b_i` over the integers, for bytes below 128 and at most 2^18 terms.
#[inline]
pub(crate) fn dot(a: &[u8], b: &[u8]) -> u32 {
    dot_n::<1>(a, [b])[0]
}

/// The products by NEON: `UMULL` (8 × 8 → 16 bits) and `UADALP` (pairs added into 32-bit lanes),
/// 16 bytes at a time, then 8, then one by one. The accumulators stay in vector registers, and
/// each sum leaves by `ADDV` and `UMOV`, written as assembly: LLVM moves such a sum out with
/// `FMOV` (general), which is not among the data-independent-time instructions of Arm's DIT
/// (DDI 0487 M.d, C7.2.157), while `UMULL`, `UADALP`, `ADDV` and `UMOV` are (C7.2.432, C7.2.405,
/// C7.2.6, C7.2.430).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vdupq_n_u32, vget_low_u8, vld1_u8, vld1q_u8, vmull_high_u8,
        vmull_u8, vpadalq_u16,
    };

    /// The sum of the four lanes of `v`.
    #[inline(always)]
    fn sum_lanes(v: uint32x4_t) -> u32 {
        let sum: u32;
        // SAFETY: two register-only instructions, no memory, no flags.
        unsafe {
            core::arch::asm!(
                "addv {t:s}, {v:v}.4s",
                "umov {sum:w}, {t:v}.s[0]",
                v = in(vreg) v,
                t = out(vreg) _,
                sum = out(reg) sum,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        sum
    }

    #[inline(always)]
    pub(super) fn dot_n<const N: usize>(a: &[u8], b: [&[u8]; N]) -> [u32; N] {
        let len = a.len();
        for bi in &b {
            assert_eq!(bi.len(), len);
        }
        // SAFETY: NEON is in the target (the cfg), and every load reads 16 or 8 bytes below
        // `len` of slices of length `len`.
        unsafe {
            // the low and the high halves accumulate apart, two independent chains of `UADALP`
            // a sum rather than one, which its latency would bound
            let mut acc = [vdupq_n_u32(0); N];
            let mut acc_hi = [vdupq_n_u32(0); N];
            let mut at = 0;
            while at + 16 <= len {
                let x = vld1q_u8(a.as_ptr().add(at));
                for ((lo, hi), b_i) in acc.iter_mut().zip(acc_hi.iter_mut()).zip(&b) {
                    let y = vld1q_u8(b_i.as_ptr().add(at));
                    *lo = vpadalq_u16(*lo, vmull_u8(vget_low_u8(x), vget_low_u8(y)));
                    *hi = vpadalq_u16(*hi, vmull_high_u8(x, y));
                }
                at += 16;
            }
            if at + 8 <= len {
                let x = vld1_u8(a.as_ptr().add(at));
                for (acc_i, b_i) in acc.iter_mut().zip(&b) {
                    let y = vld1_u8(b_i.as_ptr().add(at));
                    *acc_i = vpadalq_u16(*acc_i, vmull_u8(x, y));
                }
                at += 8;
            }
            core::array::from_fn(|i| {
                let mut sum = sum_lanes(vaddq_u32(acc[i], acc_hi[i]));
                // at most seven products, kept scalar: vectorized, this loop would end in `FMOV`
                for (&x, &y) in a[at..].iter().zip(&b[i][at..]) {
                    sum = core::hint::black_box(sum + u32::from(x) * u32::from(y));
                }
                sum
            })
        }
    }
}

/// The products in portable code, 16 at a time, then 8, then one by one, left to the compiler's
/// vectorizer (no DIT on these targets).
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
mod portable {
    #[inline(always)]
    pub(super) fn dot_n<const N: usize>(a: &[u8], b: [&[u8]; N]) -> [u32; N] {
        core::array::from_fn(|i| dot(a, b[i]))
    }

    #[inline(always)]
    fn dot(a: &[u8], b: &[u8]) -> u32 {
        let mut acc = [0u32; 8];
        let (ca, ra) = a.as_chunks::<16>();
        let (cb, rb) = b.as_chunks::<16>();
        for (x, y) in ca.iter().zip(cb) {
            for k in 0..16 {
                acc[k % 8] += u32::from(u16::from(x[k]) * u16::from(y[k]));
            }
        }
        let (ca, ra) = ra.as_chunks::<8>();
        let (cb, rb) = rb.as_chunks::<8>();
        for (x, y) in ca.iter().zip(cb) {
            for k in 0..8 {
                acc[k] += u32::from(u16::from(x[k]) * u16::from(y[k]));
            }
        }
        let mut sum: u32 = acc.iter().sum();
        for (&x, &y) in ra.iter().zip(rb) {
            sum += u32::from(x) * u32::from(y);
        }
        sum
    }
}

/// `[x; N]` that the compiler cannot see is a repeated scalar, so that a vectorized loop loads it
/// from memory rather than moving a secret into a vector register with `FMOV` (general), which
/// Arm's DIT does not cover.
#[inline(always)]
pub(crate) fn splat<T: Copy, const N: usize>(x: T) -> [T; N] {
    core::hint::black_box([x; N])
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
            assert_eq!(dot(&a[..len], &b[..len]), expected);
        }
    }
}
