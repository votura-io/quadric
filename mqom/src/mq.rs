//! The packed MQ equations (spec, sections 2.1.2 and 2.4.1, `mqom/mq.py`): their expansion from
//! `mseed_eq` (`ExpandEquations`), and the products of their matrices by vectors.
//!
//! Each `Â_i` is lower triangular: the PRG of `seed_eq[i]` gives row `j` with its `j + 1` first
//! entries, then `b̂_i`. The matrices are public. The vectors they multiply are secret in key
//! generation and signing (x, and the coefficients `x0[e]` of the lines). [`Equations::rows`]
//! computes `Σ_{k ≤ j} Â_i[j][k]·X_k` for every equation and row, with `X_k` a batch of lanes
//! (the τ repetitions, or one), as follows: for each `k` it forms the 256 multiples `v·X_k` of
//! the lanes, and each public entry of column k selects one of them. No branch and no address
//! depends on the vectors, only on the public matrices. The triangles are stored column by
//! column, so that each column reads in one stream. Key generation streams the equations instead
//! ([`public_values`]).

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

#[cfg(not(quadric_mqom_memory = "low"))]
use crate::field::XI5;
use crate::field::{lift16, mul8, times_xi5_word, xtime_word};
use crate::params::{Base, Ext, Params};
use crate::rijndael::Cipher;
use crate::xof::{domain, xof_of_inputs};

/// `PRG(seed, n_bytes)` (Algorithm 36): Enc under the key `seed` of the counters
/// `Bits_λ(0), Bits_λ(1), …`, truncated to `n_bytes`. Its seeds are public.
/// `PRG(seed, …)` into the whole of `out`, whose length is a multiple of λ: a caller's buffer,
/// reused from seed to seed.
#[cfg(not(quadric_mqom_memory = "low"))]
fn prg_into(seed: &[u8], out: &mut [u8]) {
    let cipher = Cipher::new(seed);
    match seed.len() {
        16 => counters::<16>(out),
        24 => counters::<24>(out),
        32 => counters::<32>(out),
        _ => unreachable!("λ of 16, 24 or 32 bytes"),
    }
    cipher.encrypt_blocks(out);
}

/// `seed_eq[i] = XOF_0(mseed_eq, i)` (λ bytes, `i` on two bytes, little endian) for every packed
/// equation, the calls of the XOF several at a time ([`xof_of_inputs`]). Public: `mseed_eq` is.
#[cfg(not(quadric_mqom_memory = "low"))]
fn equation_seeds(lambda: usize, mseed_eq: &[u8], m_hat: usize) -> Vec<Vec<u8>> {
    let inputs: Vec<Vec<u8>> = (0..m_hat)
        .map(|i| {
            [
                &[domain::EQUATION_SEED][..],
                mseed_eq,
                &(i as u16).to_le_bytes(),
            ]
            .concat()
        })
        .collect();
    let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let mut seeds = vec![vec![0u8; lambda]; m_hat];
    xof_of_inputs(lambda, &refs, &mut seeds);
    seeds
}

/// The counter blocks `Bits_λ(0), Bits_λ(1), …` (`L` = λ bytes each) over `out`: stores of a size
/// known at compile time, no call of `memset` per block.
#[cfg(not(quadric_mqom_memory = "low"))]
fn counters<const L: usize>(out: &mut [u8]) {
    let (blocks, _) = out.as_chunks_mut::<L>();
    for (i, block) in blocks.iter_mut().enumerate() {
        *block = [0; L];
        block[..8].copy_from_slice(&(i as u64).to_le_bytes());
    }
}

/// The expanded equations of a public key.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) struct Equations {
    ext: Ext,
    n: usize,
    m_hat: usize,
    /// The entries of each lower triangle, column by column (column `k` holds the rows
    /// `k, …, n − 1`): the low bytes `e0`.
    a_lo: Vec<u8>,
    /// The high bytes `e1` (GF(2¹⁶) only).
    a_hi: Vec<u8>,
    /// `ξ⁵·e1` (GF(2¹⁶) only).
    a_hi5: Vec<u8>,
    /// `b̂_i`, n elements per equation.
    b: Vec<u16>,
}

/// The number of entries of an `n × n` lower triangle.
#[cfg(not(quadric_mqom_memory = "low"))]
const fn triangle(n: usize) -> usize {
    n * (n + 1) / 2
}

/// The offset of column `k` in a triangle stored column by column.
#[cfg(not(quadric_mqom_memory = "low"))]
const fn column_start(n: usize, k: usize) -> usize {
    k * n - k * k.saturating_sub(1) / 2
}

#[cfg(not(quadric_mqom_memory = "low"))]
impl Equations {
    /// The bytes of the expanded equations ([`Equations::expand`]).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub(crate) fn heap_bytes(params: &Params) -> usize {
        let (n, m_hat) = (params.n(), params.m_hat());
        let arrays = match params.ext() {
            Ext::Gf256 => 1,
            Ext::Gf65536 => 3,
        };
        arrays * m_hat * triangle(n) + 2 * m_hat * n
    }

    /// `ExpandEquations(mseed_eq)` (Algorithm 2), for the products of [`Equations::rows`] (key
    /// generation streams the equations instead, [`public_values`]).
    pub(crate) fn expand(params: &Params, mseed_eq: &[u8]) -> Self {
        let (n, m_hat, ext) = (params.n(), params.m_hat(), params.ext());
        let lambda = params.lambda();
        let kb = params.ext_bytes();
        let tri = triangle(n);
        let mut a_lo = vec![0u8; m_hat * tri];
        let (mut a_hi, mut a_hi5) = match ext {
            Ext::Gf256 => (Vec::new(), Vec::new()),
            Ext::Gf65536 => (vec![0u8; m_hat * tri], vec![0u8; m_hat * tri]),
        };
        let mut b = vec![0u16; m_hat * n];
        // the rows of a triangle over GF(2¹⁶), its low bytes and its high ones apart
        let (mut rows_lo, mut rows_hi) = match ext {
            Ext::Gf256 => (Vec::new(), Vec::new()),
            Ext::Gf65536 => (vec![0u8; tri], vec![0u8; tri]),
        };
        let mut stream = vec![0u8; ((tri + n) * kb).div_ceil(lambda) * lambda];
        for (i, seed_eq) in equation_seeds(lambda, mseed_eq, m_hat).iter().enumerate() {
            prg_into(seed_eq, &mut stream);
            // the PRG gives the rows of the triangle, row j with its j + 1 first entries
            let (rows, b_bytes) = stream.split_at(tri * kb);
            let lo = &mut a_lo[i * tri..(i + 1) * tri];
            match ext {
                Ext::Gf256 => transpose_triangle(n, rows, lo),
                Ext::Gf65536 => {
                    let (pairs, _) = rows.as_chunks::<2>();
                    for ((l, h), &[v0, v1]) in rows_lo.iter_mut().zip(rows_hi.iter_mut()).zip(pairs)
                    {
                        *l = v0;
                        *h = v1;
                    }
                    transpose_triangle(n, &rows_lo, lo);
                    transpose_triangle(n, &rows_hi, &mut a_hi[i * tri..(i + 1) * tri]);
                }
            }
            for j in 0..n {
                b[i * n + j] = ext.get(b_bytes, j);
            }
        }
        // ξ⁵·e1 for every entry, eight at a time
        let (words5, tail5) = a_hi5.as_chunks_mut::<8>();
        let (words, tail) = a_hi.as_chunks::<8>();
        for (d, s) in words5.iter_mut().zip(words) {
            *d = times_xi5_word(u64::from_le_bytes(*s)).to_le_bytes();
        }
        for (d, &s) in tail5.iter_mut().zip(tail) {
            *d = mul8(XI5, s);
        }
        Self {
            ext,
            n,
            m_hat,
            a_lo,
            a_hi,
            a_hi5,
            b,
        }
    }

    /// `b̂_i[j]`.
    pub(crate) fn b(&self, i: usize, j: usize) -> u16 {
        self.b[i * self.n + j]
    }

    /// `Σ_{k ≤ j} Â_i[j][k]·X_k` for every equation `i` and row `j`, for the lanes of `x`.
    pub(crate) fn rows(&self, x: &Lanes) -> Lanes {
        assert_eq!(x.vectors, self.n);
        debug_assert!(
            self.ext == Ext::Gf256 || self.a_hi5.len() == self.a_hi.len(),
            "equations expanded for the products (`Equations::expand`)"
        );
        match x.words {
            1 => self.rows_of::<1>(x),
            2 => self.rows_of::<2>(x),
            3 => self.rows_of::<3>(x),
            4 => self.rows_of::<4>(x),
            5 => self.rows_of::<5>(x),
            6 => self.rows_of::<6>(x),
            _ => unreachable!("at most 48 lanes"),
        }
    }

    /// [`Equations::rows`] for `W` words of lanes, so that the sums of the multiples run on arrays
    /// of a size known at compile time.
    fn rows_of<const W: usize>(&self, x: &Lanes) -> Lanes {
        let (n, m_hat) = (self.n, self.m_hat);
        let tri = triangle(n);
        let mut out = Lanes::zeroed(self.ext, m_hat * n, x.lanes);
        // the tables of multiples as arrays of 256, so that a byte selects one without a bounds
        // check
        let mut mul_store = wipe::SecretVec::from_vec(vec![[0u64; W]; 256]);
        let mul: &mut [[u64; W]; 256] = (&mut mul_store[..]).try_into().expect("256 multiples");
        let word = |v: &[u64], k: usize| *v[k * W..].first_chunk::<W>().unwrap();
        match self.ext {
            Ext::Gf256 => {
                let (out_lo, _) = out.lo.as_chunks_mut::<W>();
                for k in 0..n {
                    multiples::<W>(&word(&x.lo, k), mul);
                    for i in 0..m_hat {
                        let column = &self.a_lo[i * tri + column_start(n, k)..][..n - k];
                        for (t, &a) in out_lo[i * n + k..i * n + n].iter_mut().zip(column) {
                            let m = &mul[usize::from(a)];
                            for w in 0..W {
                                t[w] ^= m[w];
                            }
                        }
                    }
                }
            }
            Ext::Gf65536 => {
                let mut hi_store = wipe::SecretVec::from_vec(vec![[0u64; W]; 256]);
                let mut sum_store = wipe::SecretVec::from_vec(vec![[0u64; W]; 256]);
                let mul_hi: &mut [[u64; W]; 256] =
                    (&mut hi_store[..]).try_into().expect("256 multiples");
                let mul_sum: &mut [[u64; W]; 256] =
                    (&mut sum_store[..]).try_into().expect("256 multiples");
                let (out_lo, _) = out.lo.as_chunks_mut::<W>();
                let (out_hi, _) = out.hi.as_chunks_mut::<W>();
                for k in 0..n {
                    let (lo, hi) = (word(&x.lo, k), word(&x.hi, k));
                    let sum: [u64; W] = core::array::from_fn(|w| lo[w] ^ hi[w]);
                    multiples::<W>(&lo, mul);
                    multiples::<W>(&hi, mul_hi);
                    multiples::<W>(&sum, mul_sum);
                    for i in 0..m_hat {
                        let at = i * tri + column_start(n, k);
                        let (lo, hi, hi5) = (
                            &self.a_lo[at..][..n - k],
                            &self.a_hi[at..][..n - k],
                            &self.a_hi5[at..][..n - k],
                        );
                        let rows = i * n + k..i * n + n;
                        for (r, (t_lo, t_hi)) in out_lo[rows.clone()]
                            .iter_mut()
                            .zip(&mut out_hi[rows])
                            .enumerate()
                        {
                            // (a0 + a1ν)(c0 + c1ν) = a0c0 + (ξ⁵a1)c1 + (a0c1 + a1(c0 + c1))ν
                            let (m0, m15) =
                                (&mul[usize::from(lo[r])], &mul_hi[usize::from(hi5[r])]);
                            let (h0, s1) =
                                (&mul_hi[usize::from(lo[r])], &mul_sum[usize::from(hi[r])]);
                            for w in 0..W {
                                t_lo[w] ^= m0[w] ^ m15[w];
                                t_hi[w] ^= h0[w] ^ s1[w];
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

/// A triangle in the PRG's order (row `j` with its `j + 1` first entries, a byte each) into
/// `out`, column by column ([`column_start`]): the blocks of 8 × 8 below the diagonal as eight
/// words, each transposed in three steps of swaps (of 32, 16 and 8 bits), the blocks on the
/// diagonal entry by entry. Public data. `n` is a multiple of 8.
#[cfg(not(quadric_mqom_memory = "low"))]
fn transpose_triangle(n: usize, rows: &[u8], out: &mut [u8]) {
    debug_assert_eq!(n % 8, 0, "n is a multiple of 8");
    let word = |at: usize| u64::from_le_bytes(rows[at..at + 8].try_into().expect("eight bytes"));
    for j0 in (0..n).step_by(8) {
        for k0 in (0..j0).step_by(8) {
            // rows j0.., columns k0.. as words, then columns k0.. with rows j0..
            let mut w: [u64; 8] = core::array::from_fn(|r| word(triangle(j0 + r) + k0));
            swap::<4>(&mut w, 0x0000_0000_ffff_ffff);
            swap::<2>(&mut w, 0x0000_ffff_0000_ffff);
            swap::<1>(&mut w, 0x00ff_00ff_00ff_00ff);
            for (c, v) in w.iter().enumerate() {
                let k = k0 + c;
                let at = column_start(n, k) + j0 - k;
                out[at..at + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        for j in j0..j0 + 8 {
            for k in j0..=j {
                out[column_start(n, k) + j - k] = rows[triangle(j) + k];
            }
        }
    }
}

/// The swaps of blocks of `D` bytes between words `r` and `r + D`, a step of an 8 × 8 transpose
/// (byte `c` of word `r` the entry of row `r` and column `c`): `lo` masks the low block of each
/// pair of blocks.
#[inline(always)]
#[cfg(not(quadric_mqom_memory = "low"))]
fn swap<const D: usize>(w: &mut [u64; 8], lo: u64) {
    for r in 0..8 {
        if r & D == 0 {
            let (a, b) = (w[r], w[r + D]);
            w[r] = (a & lo) | ((b & lo) << (8 * D));
            w[r + D] = ((a >> (8 * D)) & lo) | (b & !lo);
        }
    }
}

/// `ŷ_i = xᵀÂ_i x + b̂_iᵀx` for every packed equation `i`, serialized (key generation), each
/// equation's PRG output read once in its own order, the rows of the triangle and then `b̂_i`,
/// without a store of the equations. Over that stream `s`, `ŷ_i = Σ_p lift(z_p)·s_p` with
/// `z_p = x_j·x_k` at `p = j(j + 1)/2 + k` (the triangle) and `z_p = x_j` at `p = n(n + 1)/2 + j`
/// (`b̂_i`), and `lift(z) = Σ_b z_b·lift(ρᵇ)` by the bits `z_b` of `z` (`z` itself over GF(2)):
/// `ŷ_i = Σ_b lift(ρᵇ)·Σ_p (z_b(p) ? s_p : 0)`, ANDs of the stream with the planes of masks of
/// [`keygen_masks`], built once, and XORs, folded to one element at the end. No branch and no
/// address depends on x.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn public_values(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
    let (n, m_hat, ext, base) = (params.n(), params.m_hat(), params.ext(), params.base());
    let (lambda, kb) = (params.lambda(), params.ext_bytes());
    let len = (triangle(n) + n) * kb;
    let chunks = len.div_ceil(16);
    let planes = keygen_masks(base, n, kb, x, chunks);
    let prg_len = len.div_ceil(lambda) * lambda;
    // the PRG's whole blocks, and whole chunks of sixteen bytes past them (masked out)
    let mut stream = vec![0u8; prg_len.max(16 * chunks)];
    let mut y = vec![0u8; m_hat * kb];
    for (i, seed_eq) in equation_seeds(lambda, mseed_eq, m_hat).iter().enumerate() {
        prg_into(seed_eq, &mut stream[..prg_len]);
        let s = &stream[..16 * chunks];
        let v = match base {
            Base::Gf2 => fold_masked::<1>(s, &planes, kb),
            Base::Gf16 => fold_masked::<4>(s, &planes, kb),
        };
        ext.set(&mut y, i, v);
    }
    y
}

/// `lift(ρᵇ)`, the images of the GF(2)-basis of GF(16) in GF(256) ([`lift16`]).
const LIFT_BASIS: [u8; 4] = [lift16(1), lift16(2), lift16(4), lift16(8)];

/// The mask planes of [`public_values`], wiped on drop (by words, [`wipe::Scratch`]): one plane per
/// bit of F (one for GF(2), four for GF(16)) of `16·chunks` bytes, in it the `kb` bytes of element
/// `p` all the mask of bit `b` of `z_p`, zeros past the last element. Row `j` of the triangle takes
/// `z_k = x_j·x_k` for `k ≤ j`, over GF(16) `Σ_c x_{j,c}·(ρᶜ·x_k)` by the bits `x_{j,c}` of `x_j`
/// (ρ⁴ = ρ + 1, the modulus `x⁴ + x + 1` of the specification's GF(16)). The masks of the bits of
/// every `x_k` are computed first, over arrays, so that a row only broadcasts masks loaded from
/// memory: no bit of x passes from a general register to a vector one by `FMOV` (general), outside
/// DIT.
#[cfg(not(quadric_mqom_memory = "low"))]
fn keygen_masks(base: Base, n: usize, kb: usize, x: &[u8], chunks: usize) -> wipe::Scratch {
    debug_assert_eq!(n % 16, 0, "n is a multiple of 16");
    let bits = match base {
        Base::Gf2 => 1,
        Base::Gf16 => 4,
    };
    let plane = 16 * chunks;
    let tri = triangle(n);
    let mut planes = wipe::Scratch::zeroed(bits * plane);
    // xm[c·n + k] the mask of bit c of x_k, xr[c·n + k] = ρᶜ·x_k (GF(16) only)
    let mut xs = wipe::Scratch::zeroed(n);
    for (k, v) in xs.iter_mut().enumerate() {
        *v = base.get(x, k);
    }
    let mut xm = wipe::Scratch::zeroed(bits * n);
    for (c, m) in xm.chunks_exact_mut(n).enumerate() {
        for (o, &v) in m.iter_mut().zip(xs.iter()) {
            *o = 0u8.wrapping_sub((v >> c) & 1);
        }
    }
    let mut xr = wipe::Scratch::zeroed(bits * n);
    xr[..n].copy_from_slice(&xs[..]);
    for c in 1..bits {
        let (done, next) = xr.split_at_mut(c * n);
        for (r, &v) in next[..n].iter_mut().zip(&done[(c - 1) * n..]) {
            // v·ρ = (v << 1) mod x⁴ + x + 1
            *r = ((v << 1) & 0xf) ^ (0u8.wrapping_sub(v >> 3) & 0x3);
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    // SAFETY: NEON is in the target.
    unsafe {
        triangle_masks_neon(n, kb, bits, &xm, &xr, &mut planes, plane);
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )))]
    {
        let mut z = wipe::Scratch::zeroed(n);
        for j in 0..n {
            let row = &mut z[..=j];
            if bits == 1 {
                let m = xm[j];
                for (o, &v) in row.iter_mut().zip(xs.iter()) {
                    *o = m & v;
                }
            } else {
                let m = [xm[j], xm[n + j], xm[2 * n + j], xm[3 * n + j]];
                for (k, o) in row.iter_mut().enumerate() {
                    *o = (m[0] & xr[k])
                        ^ (m[1] & xr[n + k])
                        ^ (m[2] & xr[2 * n + k])
                        ^ (m[3] & xr[3 * n + k]);
                }
            }
            let p0 = j * (j + 1) / 2;
            for b in 0..bits {
                spread_masks(
                    &mut planes[b * plane + p0 * kb..][..(j + 1) * kb],
                    &z[..=j],
                    b,
                    kb,
                );
            }
        }
    }
    // the products by b̂: the masks of the bits of x_j
    for b in 0..bits {
        let out = &mut planes[b * plane + tri * kb..][..n * kb];
        let m = &xm[b * n..(b + 1) * n];
        if kb == 1 {
            out.copy_from_slice(m);
        } else {
            double_masks(out, m);
        }
    }
    planes
}

/// The masks `m` with each byte doubled into `out` (`m_0, m_0, m_1, m_1, …`), for the two bytes
/// of an element of GF(2¹⁶). On NEON sixteen masks a step, loaded by `LD1` and stored by `ST2` of
/// one 128-bit register twice (C7.2.204, C7.2.367): the compiler had loaded eight masks into a
/// 64-bit register and copied it into a second one for `ST2` by `FMOV` (register) (C7.2.156,
/// AArch64 Linux), which DIT does not cover, where the copy of a 128-bit register is `ORR`
/// (vector) (C7.2.256), which it does. The masks past the last sixteen (none for the instances,
/// whose n is a multiple of 16) are doubled one by one.
#[cfg(not(quadric_mqom_memory = "low"))]
#[inline(always)]
fn double_masks(out: &mut [u8], m: &[u8]) {
    debug_assert_eq!(out.len(), 2 * m.len());
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    let (out, m) = {
        use core::arch::aarch64::{uint8x16x2_t, vld1q_u8, vst2q_u8};
        let (chunks, rest) = m.as_chunks::<16>();
        let (head, tail) = out.split_at_mut(32 * chunks.len());
        for (o, s) in head.as_chunks_mut::<32>().0.iter_mut().zip(chunks) {
            // SAFETY: NEON is in the target, sixteen bytes read and 32 written.
            unsafe {
                let v = vld1q_u8(s.as_ptr());
                vst2q_u8(o.as_mut_ptr(), uint8x16x2_t(v, v));
            }
        }
        (tail, rest)
    };
    for (o, &v) in out.as_chunks_mut::<2>().0.iter_mut().zip(m) {
        *o = [v, v];
    }
}

/// The rows of the triangle of [`keygen_masks`] on NEON, sixteen elements a step: the masks of
/// the bits of `x_j` broadcast by `LD1R` (C7.2.206), `z_k` by `AND` and `EOR`, the masks of its
/// bits by `CMTST` (C7.2.38), stored by `ST1` or, the bytes doubled for GF(2¹⁶), `ST2` (C7.2.365,
/// C7.2.367): data-independent-time instructions (DDI 0487 M.d). The last step of a row may
/// write past its end, into the next row, which is written after it (after the last row, the
/// part of b̂, written after).
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
#[target_feature(enable = "neon")]
unsafe fn triangle_masks_neon(
    n: usize,
    kb: usize,
    bits: usize,
    xm: &[u8],
    xr: &[u8],
    planes: &mut [u8],
    plane: usize,
) {
    use core::arch::aarch64::{
        uint8x16_t, uint8x16x2_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_dup_u8, vld1q_u8, vst1q_u8,
        vst2q_u8, vtstq_u8,
    };
    let load = |s: &[u8], at: usize| -> uint8x16_t {
        let s = &s[at..at + 16];
        // SAFETY: sixteen bytes.
        unsafe { vld1q_u8(s.as_ptr()) }
    };
    let mut store = |at: usize, mask: uint8x16_t| {
        if kb == 1 {
            let o = &mut planes[at..at + 16];
            // SAFETY: sixteen bytes.
            unsafe { vst1q_u8(o.as_mut_ptr(), mask) };
        } else {
            let o = &mut planes[at..at + 32];
            // SAFETY: 32 bytes.
            unsafe { vst2q_u8(o.as_mut_ptr(), uint8x16x2_t(mask, mask)) };
        }
    };
    for j in 0..n {
        let p0 = j * (j + 1) / 2;
        // SAFETY: one byte of each mask array.
        let m: [uint8x16_t; 4] =
            core::array::from_fn(|c| unsafe { vld1q_dup_u8(&xm[(c % bits) * n + j]) });
        for k in (0..=j).step_by(16) {
            if bits == 1 {
                store(p0 * kb + k * kb, vandq_u8(m[0], load(xm, k)));
                continue;
            }
            let mut z = vandq_u8(m[0], load(xr, k));
            for (c, mc) in m.iter().enumerate().skip(1) {
                z = veorq_u8(z, vandq_u8(*mc, load(xr, c * n + k)));
            }
            for b in 0..4 {
                store(b * plane + (p0 + k) * kb, vtstq_u8(z, vdupq_n_u8(1 << b)));
            }
        }
    }
}

/// The masks of bit `b` of the values `v` into `out`, `kb` bytes each.
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
))]
#[inline(always)]
fn spread_masks(out: &mut [u8], v: &[u8], b: usize, kb: usize) {
    if kb == 1 {
        for (o, &z) in out.iter_mut().zip(v) {
            *o = 0u8.wrapping_sub((z >> b) & 1);
        }
    } else {
        for (o, &z) in out.as_chunks_mut::<2>().0.iter_mut().zip(v) {
            let m = 0u8.wrapping_sub((z >> b) & 1);
            *o = [m, m];
        }
    }
}

/// `Σ_b lift(ρᵇ)·Σ_c (plane_b[c] & stream[c])` over the chunks `c` of sixteen bytes, folded to one
/// element of K (`kb` bytes): the core of [`public_values`], for `P` planes.
fn fold_masked<const P: usize>(stream: &[u8], planes: &[u8], kb: usize) -> u16 {
    let chunks = stream.len() / 16;
    debug_assert_eq!(planes.len(), P * 16 * chunks);
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    {
        // SAFETY: NEON is in the target.
        unsafe { fold_masked_neon::<P>(stream, planes, kb) }
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )))]
    {
        let mut acc = [[0u64; 2]; P];
        let word = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("eight bytes"));
        for (c, s) in stream.as_chunks::<16>().0.iter().enumerate() {
            let (s0, s1) = (word(&s[..8]), word(&s[8..]));
            for (p, a) in acc.iter_mut().enumerate() {
                let m = &planes[(p * chunks + c) * 16..][..16];
                a[0] ^= s0 & word(&m[..8]);
                a[1] ^= s1 & word(&m[8..]);
            }
        }
        let mut out = 0u16;
        for (a, &l) in acc.iter().zip(&LIFT_BASIS) {
            // the XOR of the 2-byte (or 1-byte) elements of the sixteen bytes
            let w = a[0] ^ a[1];
            let w = w ^ (w >> 32);
            let w = w ^ (w >> 16);
            let (e0, e1) = if kb == 1 {
                ((w ^ (w >> 8)) as u8, 0)
            } else {
                (w as u8, (w >> 8) as u8)
            };
            out ^= u16::from(mul8(l, e0)) | (u16::from(mul8(l, e1)) << 8);
        }
        out
    }
}

/// [`fold_masked`] on NEON: `LD1`, `AND`, `EOR`, the products by `lift(ρᵇ)` by `TBL` on the
/// nibbles (public tables), the fold by `EXT` and `EOR`, and the result into a general register
/// by `UMOV` in assembly, where LLVM would take `FMOV` (general), outside DIT (DDI 0487 M.d,
/// C7.2.157). The other instructions are data-independent-time ones (C7.2.204, C7.2.11, C7.2.43,
/// C7.2.397, C7.2.451, C7.2.44, C7.2.430).
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
#[target_feature(enable = "neon")]
unsafe fn fold_masked_neon<const P: usize>(stream: &[u8], planes: &[u8], kb: usize) -> u16 {
    use core::arch::aarch64::{
        uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vextq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8,
    };
    /// `l·v` for the sixteen low nibbles `v` and the sixteen high ones.
    const fn nibble_tables(l: u8) -> [[u8; 16]; 2] {
        let mut t = [[0u8; 16]; 2];
        let mut v = 0;
        while v < 16 {
            t[0][v] = mul8(l, v as u8);
            t[1][v] = mul8(l, (v as u8) << 4);
            v += 1;
        }
        t
    }
    const TABLES: [[[u8; 16]; 2]; 4] = [
        nibble_tables(LIFT_BASIS[0]),
        nibble_tables(LIFT_BASIS[1]),
        nibble_tables(LIFT_BASIS[2]),
        nibble_tables(LIFT_BASIS[3]),
    ];
    let chunks = stream.len() / 16;
    let (ss, _) = stream.as_chunks::<16>();
    let (ms, _) = planes.as_chunks::<16>();
    // SAFETY: every load is of one chunk of sixteen bytes.
    unsafe {
        let mut acc: [uint8x16_t; P] = [vdupq_n_u8(0); P];
        for (c, s) in ss.iter().enumerate() {
            let s = vld1q_u8(s.as_ptr());
            for (p, a) in acc.iter_mut().enumerate() {
                let m = vld1q_u8(ms[p * chunks + c].as_ptr());
                *a = veorq_u8(*a, vandq_u8(s, m));
            }
        }
        let low = vdupq_n_u8(0x0f);
        let mut sum = acc[0];
        for (a, t) in acc.iter().zip(&TABLES).skip(1) {
            let (tl, th) = (vld1q_u8(t[0].as_ptr()), vld1q_u8(t[1].as_ptr()));
            let prod = veorq_u8(
                vqtbl1q_u8(tl, vandq_u8(*a, low)),
                vqtbl1q_u8(th, vshrq_n_u8::<4>(*a)),
            );
            sum = veorq_u8(sum, prod);
        }
        sum = veorq_u8(sum, vextq_u8::<8>(sum, sum));
        sum = veorq_u8(sum, vextq_u8::<4>(sum, sum));
        sum = veorq_u8(sum, vextq_u8::<2>(sum, sum));
        if kb == 1 {
            sum = veorq_u8(sum, vextq_u8::<1>(sum, sum));
        }
        let w: u64;
        // SAFETY: one register-only instruction of NEON, no memory, no flags.
        core::arch::asm!(
            "umov {w:x}, {v:v}.d[0]",
            w = lateout(reg) w,
            v = in(vreg) sum,
            options(pure, nomem, nostack, preserves_flags),
        );
        if kb == 1 {
            u16::from(w as u8)
        } else {
            w as u16
        }
    }
}

/// `v·X` for every byte `v`, into `out` (256 rows of W words): the multiples by the powers of ξ
/// by doubling, then the 256 sums in Gray-code order, a running sum to which step `i` adds
/// `ξᵇ·X` for the bit `b` that changes (the trailing zeros of `i`), so that no row is read back.
/// The order of the stores depends on `i` alone.
fn multiples<const W: usize>(x: &[u64; W], out: &mut [[u64; W]]) {
    let mut powers = [*x; 8];
    for b in 1..8 {
        powers[b] = powers[b - 1].map(xtime_word);
    }
    let mut sum = [0u64; W];
    out[0] = sum;
    for i in 1..256usize {
        let p = &powers[i.trailing_zeros() as usize];
        for w in 0..W {
            sum[w] ^= p[w];
        }
        out[i ^ (i >> 1)] = sum;
    }
}

/// A batch of `vectors` extension field elements in `lanes` lanes (the τ repetitions, or one),
/// the lanes of an element packed eight bytes a word: the low bytes `e0` in one plane, the high
/// bytes `e1` (GF(2¹⁶) only) in another. Wiped on drop.
pub(crate) struct Lanes {
    ext: Ext,
    vectors: usize,
    lanes: usize,
    words: usize,
    lo: wipe::SecretVec<u64>,
    hi: wipe::SecretVec<u64>,
}

impl Lanes {
    pub(crate) fn zeroed(ext: Ext, vectors: usize, lanes: usize) -> Self {
        let words = lanes.div_ceil(8);
        let hi = match ext {
            Ext::Gf256 => Vec::new(),
            Ext::Gf65536 => vec![0u64; vectors * words],
        };
        Self {
            ext,
            vectors,
            lanes,
            words,
            lo: wipe::SecretVec::from_vec(vec![0u64; vectors * words]),
            hi: wipe::SecretVec::from_vec(hi),
        }
    }

    fn lo(&self, v: usize) -> &[u64] {
        &self.lo[v * self.words..][..self.words]
    }

    fn hi(&self, v: usize) -> &[u64] {
        &self.hi[v * self.words..][..self.words]
    }

    /// The words of a vector.
    pub(crate) const fn words(&self) -> usize {
        self.words
    }

    /// A batch whose every lane of vector `v` holds `values[v]`: the products of
    /// [`crate::field::LaneDot`] by a scalar.
    #[cfg(not(quadric_mqom_memory = "low"))]
    pub(crate) fn broadcast(ext: Ext, values: &[u16], lanes: usize) -> Self {
        const ONES: u64 = 0x0101_0101_0101_0101;
        let mut out = Self::zeroed(ext, values.len(), lanes);
        for (v, &x) in values.iter().enumerate() {
            let (lo, hi) = out.both_mut_any(v);
            lo.fill(u64::from(x as u8) * ONES);
            hi.fill(u64::from((x >> 8) as u8) * ONES);
        }
        out
    }

    /// The low words of vector `v` and its high words (none for GF(256)).
    pub(crate) fn vector(&self, v: usize) -> (&[u64], &[u64]) {
        let hi: &[u64] = match self.ext {
            Ext::Gf256 => &[],
            Ext::Gf65536 => self.hi(v),
        };
        (self.lo(v), hi)
    }

    /// [`Lanes::vector`], mutable.
    pub(crate) fn vector_mut(&mut self, v: usize) -> (&mut [u64], &mut [u64]) {
        self.both_mut_any(v)
    }

    fn both_mut_any(&mut self, v: usize) -> (&mut [u64], &mut [u64]) {
        let words = self.words;
        let lo = &mut self.lo[v * words..][..words];
        let hi: &mut [u64] = match self.ext {
            Ext::Gf256 => &mut [],
            Ext::Gf65536 => &mut self.hi[v * words..][..words],
        };
        (lo, hi)
    }

    /// Element `v` in lane `lane`.
    pub(crate) fn get(&self, v: usize, lane: usize) -> u16 {
        let (w, s) = (v * self.words + lane / 8, 8 * (lane % 8));
        let lo = (self.lo[w] >> s) as u8;
        let hi = match self.ext {
            Ext::Gf256 => 0,
            Ext::Gf65536 => (self.hi[w] >> s) as u8,
        };
        u16::from(lo) | (u16::from(hi) << 8)
    }

    /// The batch in `lanes` lanes, more or fewer: the lanes kept copied, the others zero.
    #[cfg(not(quadric_mqom_memory = "low"))]
    pub(crate) fn relaned(&self, lanes: usize) -> Self {
        let mut out = Self::zeroed(self.ext, self.vectors, lanes);
        let (sw, ow) = (self.words, out.words);
        let keep = self.lanes.min(lanes);
        let w = keep.div_ceil(8);
        // the lanes kept in the last word copied
        let last = keep - 8 * (w - 1);
        let mask = if last == 8 {
            u64::MAX
        } else {
            (1 << (8 * last)) - 1
        };
        let copy = |dst: &mut [u64], src: &[u64]| {
            for v in 0..self.vectors {
                let (d, s) = (&mut dst[v * ow..][..w], &src[v * sw..][..w]);
                // word by word, the last one masked: no call of memcpy per vector
                for (c, (d, s)) in d.iter_mut().zip(s).enumerate() {
                    *d = *s & if c + 1 == w { mask } else { u64::MAX };
                }
            }
        };
        copy(&mut out.lo, &self.lo);
        if self.ext == Ext::Gf65536 {
            copy(&mut out.hi, &self.hi);
        }
        out
    }

    /// The batch in its first `lanes` lanes (at most these), the others dropped: in place when
    /// the words stay as many, else by [`Lanes::relaned`].
    #[cfg(not(quadric_mqom_memory = "low"))]
    pub(crate) fn into_lanes(mut self, lanes: usize) -> Self {
        if lanes.div_ceil(8) != self.words {
            return self.relaned(lanes);
        }
        let last = lanes - 8 * (self.words - 1);
        if last < 8 {
            let (w, mask) = (self.words, (1u64 << (8 * last)) - 1);
            for v in 0..self.vectors {
                self.lo[v * w + w - 1] &= mask;
            }
            if self.ext == Ext::Gf65536 {
                for v in 0..self.vectors {
                    self.hi[v * w + w - 1] &= mask;
                }
            }
        }
        self.lanes = lanes;
        self
    }

    /// Writes element `v` in lane `lane` (the lane must be zero).
    pub(crate) fn set(&mut self, v: usize, lane: usize, value: u16) {
        let (w, s) = (v * self.words + lane / 8, 8 * (lane % 8));
        self.lo[w] |= u64::from(value as u8) << s;
        if self.ext == Ext::Gf65536 {
            self.hi[w] |= u64::from((value >> 8) as u8) << s;
        }
    }

    /// The number of lanes.
    #[cfg(quadric_mqom_memory = "low")]
    pub(crate) const fn lanes(&self) -> usize {
        self.lanes
    }

    /// Every element zero again.
    #[cfg(quadric_mqom_memory = "low")]
    pub(crate) fn clear(&mut self) {
        self.lo.fill(0);
        self.hi.fill(0);
    }
}

// The low-memory mode (`--cfg quadric_mqom_memory="low"`): the equations read from their PRG a
// batch of blocks at a time, never stored, each row of a triangle against the multiples of the
// vector that it multiplies.

/// The seeds `seed_eq[i]` of the packed equations `first..first + count` of a public key
/// (public), for a pass of signing or verification, which derives the seeds of its own
/// equations only.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn seeds(params: &Params, mseed_eq: &[u8], first: usize, count: usize) -> Vec<Vec<u8>> {
    equation_seeds_from(params.lambda(), mseed_eq, first, count)
}

/// The stream `PRG(seed_eq[i], …)` of one packed equation (Algorithm 36), read in its order: the
/// rows of the triangle (row `j` with its `j + 1` first entries), then `b̂_i`. Its blocks are
/// encrypted a batch at a time ([`Cipher::batch`]), so that no more of the equation than a batch
/// is ever stored. Public.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) struct EquationStream {
    cipher: Cipher,
    /// The counter of the next batch's first block.
    block: u64,
    buf: Vec<u8>,
    /// The next byte of `buf` to read.
    pos: usize,
}

#[cfg(quadric_mqom_memory = "low")]
impl EquationStream {
    pub(crate) fn new(seed: &[u8]) -> Self {
        let cipher = Cipher::new(seed);
        let len = cipher.batch() * seed.len();
        Self {
            cipher,
            block: 0,
            buf: vec![0u8; len],
            pos: len,
        }
    }

    /// The next `out.len()` bytes of the stream.
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            if self.pos == self.buf.len() {
                let lambda = self.cipher.lambda();
                match lambda {
                    16 => counters_from::<16>(&mut self.buf, self.block),
                    24 => counters_from::<24>(&mut self.buf, self.block),
                    32 => counters_from::<32>(&mut self.buf, self.block),
                    _ => unreachable!("λ of 16, 24 or 32 bytes"),
                }
                self.cipher.encrypt_blocks(&mut self.buf);
                self.block += (self.buf.len() / lambda) as u64;
                self.pos = 0;
            }
            let take = (self.buf.len() - self.pos).min(out.len() - done);
            out[done..done + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            done += take;
        }
    }
}

/// The counter blocks `Bits_λ(first), Bits_λ(first + 1), …` (`L` = λ bytes each) over `out`.
#[cfg(quadric_mqom_memory = "low")]
fn counters_from<const L: usize>(out: &mut [u8], first: u64) {
    let (blocks, _) = out.as_chunks_mut::<L>();
    for (i, block) in blocks.iter_mut().enumerate() {
        *block = [0; L];
        block[..8].copy_from_slice(&(first + i as u64).to_le_bytes());
    }
}

/// The column sums `acc[k] = Σ_{j ≥ k} Â_i[j][k]·X_j` for every column `k` and for each equation of
/// `streams` (its sums in the matching entry of `accs`, zero before, n vectors in the lanes of
/// `x`), then `b̂_i` into `bs`. Each equation's triangle is read row by row from its stream, and
/// row `j` meets the 256 multiples of `X_j`, formed once for every equation of the pass, each
/// public entry selecting one into its column's sum, as `Equations::rows` does with the multiples
/// of `X_k` down a column. The quadratic and bilinear forms of the PIOP then come out the same with
/// the roles of rows and columns exchanged: `Σ_j Y_j·(Σ_{k ≤ j} Â[j][k]·X_k) = Σ_k X_k·acc'[k]`
/// with `acc'` the sums of `Y`. No branch and no address depends on `x`, only on the public
/// entries.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn transposed_products(
    ext: Ext,
    n: usize,
    streams: &mut [EquationStream],
    x: &Lanes,
    accs: &mut [Lanes],
    bs: &mut [Vec<u16>],
) {
    assert_eq!(x.vectors, n);
    match x.words {
        1 => transposed_of::<1>(ext, n, streams, x, accs, bs),
        2 => transposed_of::<2>(ext, n, streams, x, accs, bs),
        3 => transposed_of::<3>(ext, n, streams, x, accs, bs),
        4 => transposed_of::<4>(ext, n, streams, x, accs, bs),
        5 => transposed_of::<5>(ext, n, streams, x, accs, bs),
        6 => transposed_of::<6>(ext, n, streams, x, accs, bs),
        _ => unreachable!("at most 48 lanes"),
    }
}

/// The tables of the high bytes and of the sums of the two bytes of the multiples of GF(2¹⁶), as
/// arrays of 256.
#[cfg(quadric_mqom_memory = "low")]
type WideTables<'a, const W: usize> = (&'a mut [[u64; W]; 256], &'a mut [[u64; W]; 256]);

/// [`transposed_products`] for `W` words of lanes.
#[cfg(quadric_mqom_memory = "low")]
fn transposed_of<const W: usize>(
    ext: Ext,
    n: usize,
    streams: &mut [EquationStream],
    x: &Lanes,
    accs: &mut [Lanes],
    bs: &mut [Vec<u16>],
) {
    let wide = ext == Ext::Gf65536;
    let kb = if wide { 2 } else { 1 };
    let mut row = vec![0u8; n * kb];
    // ξ⁵·e1 of a row's entries over GF(2¹⁶), public
    let mut hi5 = vec![0u8; if wide { n.next_multiple_of(8) } else { 0 }];
    let tables = if wide { 256 } else { 0 };
    // the tables of multiples as arrays of 256, so that a byte selects one without a bounds check,
    // the two of GF(2¹⁶) empty over GF(256)
    let mut mul_store = wipe::SecretVec::from_vec(vec![[0u64; W]; 256]);
    let mut hi_store = wipe::SecretVec::from_vec(vec![[0u64; W]; tables]);
    let mut sum_store = wipe::SecretVec::from_vec(vec![[0u64; W]; tables]);
    let mul: &mut [[u64; W]; 256] = (&mut mul_store[..]).try_into().expect("256 multiples");
    let mut wide_tables: Option<WideTables<'_, W>> = if wide {
        Some((
            (&mut hi_store[..]).try_into().expect("256 multiples"),
            (&mut sum_store[..]).try_into().expect("256 multiples"),
        ))
    } else {
        None
    };
    let word = |v: &[u64], k: usize| *v[k * W..].first_chunk::<W>().unwrap();
    for j in 0..n {
        let lo = word(&x.lo, j);
        multiples::<W>(&lo, mul);
        if let Some((mul_hi, mul_sum)) = wide_tables.as_mut() {
            let hi = word(&x.hi, j);
            let sum: [u64; W] = core::array::from_fn(|w| lo[w] ^ hi[w]);
            multiples::<W>(&hi, &mut mul_hi[..]);
            multiples::<W>(&sum, &mut mul_sum[..]);
        }
        for (stream, acc) in streams.iter_mut().zip(accs.iter_mut()) {
            debug_assert_eq!(acc.words, W);
            let entries = &mut row[..(j + 1) * kb];
            stream.read(entries);
            let (acc_lo, _) = acc.lo.as_chunks_mut::<W>();
            if let Some((mul_hi, mul_sum)) = wide_tables.as_ref() {
                // (a0 + a1ν)(c0 + c1ν) = a0c0 + (ξ⁵a1)c1 + (a0c1 + a1(c0 + c1))ν
                let (acc_hi, _) = acc.hi.as_chunks_mut::<W>();
                let (pairs, _) = entries.as_chunks::<2>();
                for (h, &[_, a1]) in hi5.iter_mut().zip(pairs) {
                    *h = a1;
                }
                for word in hi5[..(j + 1).next_multiple_of(8)].as_chunks_mut::<8>().0 {
                    *word = times_xi5_word(u64::from_le_bytes(*word)).to_le_bytes();
                }
                for (((t_lo, t_hi), &[a0, a1]), &a15) in acc_lo[..=j]
                    .iter_mut()
                    .zip(&mut acc_hi[..=j])
                    .zip(pairs)
                    .zip(hi5.iter())
                {
                    let (m0, m15) = (&mul[usize::from(a0)], &mul_hi[usize::from(a15)]);
                    let (h0, s1) = (&mul_hi[usize::from(a0)], &mul_sum[usize::from(a1)]);
                    for w in 0..W {
                        t_lo[w] ^= m0[w] ^ m15[w];
                        t_hi[w] ^= h0[w] ^ s1[w];
                    }
                }
            } else {
                for (t, &a) in acc_lo[..=j].iter_mut().zip(entries.iter()) {
                    let m = &mul[usize::from(a)];
                    for w in 0..W {
                        t[w] ^= m[w];
                    }
                }
            }
        }
    }
    for (stream, b) in streams.iter_mut().zip(bs.iter_mut()) {
        stream.read(&mut row[..n * kb]);
        for (j, v) in b.iter_mut().enumerate() {
            *v = ext.get(&row, j);
        }
    }
}

/// `ŷ_i = xᵀÂ_i x + b̂_iᵀx` for every packed equation `i`, serialized: the key generation of the
/// low-memory mode, which reads each equation row by row from its PRG ([`Prg`]), as the package's
/// memory-efficient key generation (`MEMORY_EFFICIENT_KEYGEN`) does. Row j gives
/// `t_j = Σ_{k ≤ j} lift(x_k)·Â_i[j][k]`, and `ŷ_i = Σ_j lift(x_j)·(t_j + b̂_i[j])`. With
/// `lift(v) = Σ_c v_c·lift(ρᶜ)` by the bits `v_c` of `v`, `t_j = Σ_c lift(ρᶜ)·T_{j,c}` for the
/// masked sums `T_{j,c} = Σ_k (x_{k,c} ? Â_i[j][k] : 0)`, ANDs of the row with planes of masks of
/// the bits of x that serve every row. Since lift embeds GF(16) into GF(256)
/// (`lift(ρᶜ)·lift(ρᵈ) = lift(ρᶜ⁺ᵈ)`), `ŷ_i` is the sum of
/// `Σ_{c,d} lift(ρᶜ⁺ᵈ)·Σ_j (x_{j,d} ? T_{j,c} : 0)` and `Σ_d lift(ρᵈ)·Σ_j (x_{j,d} ? b̂_i[j] : 0)`,
/// and the sums of `ρ⁴ = ρ + 1`, `ρ⁵ = ρ² + ρ` and `ρ⁶ = ρ³ + ρ²` join those of the four
/// `lift(ρᵇ)`, which [`fold_masked`] multiplies and folds into one element. Over GF(2) a single
/// plane serves, `lift(x_k) = x_k`. The rows come a group of up to [`ROW_GROUP`] bytes at a time,
/// encrypted in place ([`Prg`]) and each read where it lies, and the seeds of the equations four at
/// a time. The masks, their planes and the group take under 3 KiB. On x86-64 with AVX2 the sums
/// take 32 bytes a register ([`Rows::sums_avx2_gf2`], [`Rows::sums_avx2_gf16`]). No branch and no
/// address depends on x.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn public_values(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
    let (n, ext, base, kb) = (params.n(), params.ext(), params.base(), params.ext_bytes());
    let bits = params.base_bits();
    debug_assert_eq!(n % 16, 0, "n is a multiple of 16");
    let width = n * kb;
    // xm[c·n + k] the mask of bit c of x_k, computed over arrays as in the default build, so that
    // a row broadcasts masks loaded from memory
    let xm = {
        let mut xs = wipe::Scratch::zeroed(n);
        for (k, v) in xs.iter_mut().enumerate() {
            *v = base.get(x, k);
        }
        let mut xm = wipe::Scratch::zeroed(bits * n);
        for (c, m) in xm.chunks_exact_mut(n).enumerate() {
            for (o, &v) in m.iter_mut().zip(xs.iter()) {
                *o = 0u8.wrapping_sub((v >> c) & 1);
            }
        }
        xm
    };
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let avx2 = crate::field::avx2::available();
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let avx2 = false;
    let planes = row_planes(&xm, n, kb, avx2);
    let rows = Rows {
        n,
        kb,
        cap: width.max(ROW_GROUP),
        planes: &planes,
        xm: &xm,
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        avx2,
    };
    // the bytes past a group: the rest of its last block of the PRG (under λ), and the last
    // sixteen bytes of a row loaded whole
    let mut group = vec![0u8; rows.cap + 32];
    let (lambda, m_hat) = (params.lambda(), params.m_hat());
    let mut y = vec![0u8; m_hat * kb];
    // the seeds of the equations four at a time, as the XOF runs them at once (AVX2, or twice two
    // with the SHA-3 instructions of AArch64)
    for first in (0..m_hat).step_by(4) {
        let seeds = equation_seeds_from(lambda, mseed_eq, first, (m_hat - first).min(4));
        for (i, seed) in (first..).zip(&seeds) {
            let mut prg = Prg::new(seed);
            let v = match base {
                Base::Gf2 => rows.value::<1>(&mut prg, &mut group),
                Base::Gf16 => rows.value::<4>(&mut prg, &mut group),
            };
            ext.set(&mut y, i, v);
        }
    }
    y
}

/// The planes of masks of the bits of x over the bytes of a row, for [`Rows::value`]: in plane `c`
/// the `kb` bytes of element `k` all the mask of bit `c` of `x_k` (`xm[c·n + k]`). The planes come
/// one after the other (byte `p` of plane `c` at `c·width + p`), except for the AVX2 kernels: the
/// one plane of GF(2) padded with zeros to a multiple of 32 bytes, and the four of GF(16)
/// interleaved by chunks of sixteen bytes (chunk `q` of plane `c` at `64q + 16c`), so that one
/// load of 32 bytes takes a chunk of two planes. Secret masks at public places.
#[cfg(quadric_mqom_memory = "low")]
fn row_planes(xm: &[u8], n: usize, kb: usize, avx2: bool) -> wipe::Scratch {
    let (width, bits) = (n * kb, xm.len() / n);
    let (pad, interleaved) = (avx2 && bits == 1, avx2 && bits == 4);
    let len = if pad {
        width.next_multiple_of(32)
    } else {
        bits * width
    };
    let mut planes = wipe::Scratch::zeroed(len);
    for (c, m) in xm.chunks_exact(n).enumerate() {
        for (k, &v) in m.iter().enumerate() {
            for p in kb * k..kb * (k + 1) {
                let at = if interleaved {
                    64 * (p / 16) + 16 * c + p % 16
                } else {
                    c * width + p
                };
                planes[at] = v;
            }
        }
    }
    planes
}

/// `seed_eq[i] = XOF_0(mseed_eq, i)` (λ bytes, `i` on two bytes, little endian) for the packed
/// equations `first..first + count`, the calls of the XOF several at a time ([`xof_of_inputs`]).
/// Public.
#[cfg(quadric_mqom_memory = "low")]
fn equation_seeds_from(lambda: usize, mseed_eq: &[u8], first: usize, count: usize) -> Vec<Vec<u8>> {
    let inputs: Vec<Vec<u8>> = (first..first + count)
        .map(|i| {
            [
                &[domain::EQUATION_SEED][..],
                mseed_eq,
                &(i as u16).to_le_bytes(),
            ]
            .concat()
        })
        .collect();
    let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let mut seeds = vec![vec![0u8; lambda]; count];
    xof_of_inputs(lambda, &refs, &mut seeds);
    seeds
}

/// The bytes of rows that the low-memory key generation reads from the PRG at once (whole rows, at
/// least one), so that one call of [`Prg::read`] serves many short rows.
#[cfg(quadric_mqom_memory = "low")]
const ROW_GROUP: usize = 1024;

/// `PRG(seed_eq[i], …)` (Algorithm 36) of one packed equation for the low-memory key generation,
/// read in groups of whole rows: the counter blocks encrypted in the group's buffer, the last one
/// past the group's end, and the bytes of that block past the end kept for the next group, so that
/// each group takes one call of the cipher. Public.
#[cfg(quadric_mqom_memory = "low")]
struct Prg {
    cipher: Cipher,
    /// The counter of the next block.
    block: u64,
    /// The last block encrypted (λ bytes), its `left` last bytes not read yet.
    carry: [u8; 32],
    left: usize,
}

#[cfg(quadric_mqom_memory = "low")]
impl Prg {
    fn new(seed: &[u8]) -> Self {
        Self {
            cipher: Cipher::new(seed),
            block: 0,
            carry: [0; 32],
            left: 0,
        }
    }

    /// The next `len` bytes of the stream into `buf[..len]`, whose bytes up to `len + λ − 1` serve
    /// to encrypt the last block whole.
    fn read(&mut self, buf: &mut [u8], len: usize) {
        let lambda = self.cipher.lambda();
        let first = self.left.min(len);
        buf[..first].copy_from_slice(&self.carry[lambda - self.left..][..first]);
        self.left -= first;
        if len == first {
            return;
        }
        let end = first + (len - first).next_multiple_of(lambda);
        encrypt_counters(&self.cipher, &mut self.block, &mut buf[first..end]);
        let over = end - len;
        self.carry[lambda - over..lambda].copy_from_slice(&buf[len..end]);
        self.left = over;
    }
}

/// The counter blocks `Bits_λ(*block), Bits_λ(*block + 1), …` over `out` (whole blocks), encrypted
/// in place, and `*block` past them.
#[cfg(quadric_mqom_memory = "low")]
fn encrypt_counters(cipher: &Cipher, block: &mut u64, out: &mut [u8]) {
    let lambda = cipher.lambda();
    match lambda {
        16 => counters_from::<16>(out, *block),
        24 => counters_from::<24>(out, *block),
        32 => counters_from::<32>(out, *block),
        _ => unreachable!("λ of 16, 24 or 32 bytes"),
    }
    cipher.encrypt_blocks(out);
    *block += (out.len() / lambda) as u64;
}

/// `TAIL[16 − r..32 − r]`: `r` bytes of ones, then zeros, the mask of the last `r` bytes of a row
/// in its last chunk of sixteen (the bytes past it belong to the next row).
#[cfg(quadric_mqom_memory = "low")]
const TAIL: [u8; 32] = {
    let mut t = [0u8; 32];
    let mut i = 0;
    while i < 16 {
        t[i] = 0xff;
        i += 1;
    }
    t
};

/// `TAIL32[32 − r..64 − r]`: `r` bytes of ones, then zeros, the mask of the last `r` bytes of a row
/// in its last chunk of 32 ([`Rows::sums_avx2_gf2`]).
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
const TAIL32: [u8; 64] = {
    let mut t = [0u8; 64];
    let mut i = 0;
    while i < 32 {
        t[i] = 0xff;
        i += 1;
    }
    t
};

/// The masks of x that one equation of the low-memory key generation meets, `n` unknowns and `kb`
/// bytes an element.
#[cfg(quadric_mqom_memory = "low")]
struct Rows<'a> {
    n: usize,
    kb: usize,
    /// The bytes of a group of rows, at least a row's.
    cap: usize,
    /// The planes of [`row_planes`].
    planes: &'a [u8],
    xm: &'a [u8],
    /// Whether the AVX2 kernels serve, the planes laid out for them.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    avx2: bool,
}

#[cfg(quadric_mqom_memory = "low")]
impl Rows<'_> {
    /// `ŷ_i` of the equation of `prg`, `P` planes (one for GF(2), four for GF(16)): the sums of
    /// its rows and of `b̂_i` against the planes, then [`fold_masked`] of a stream of ones with the
    /// `P` sums as its planes, which multiplies them by the `lift(ρᵇ)` and folds them into one
    /// element. The sums are secret and on the stack, which key generation overwrites once it
    /// returns (with the feature `zeroize`).
    fn value<const P: usize>(&self, prg: &mut Prg, group: &mut [u8]) -> u16 {
        debug_assert_eq!(group.len(), self.cap + 32);
        let mut sums = [0u8; 64];
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        // SAFETY: NEON is in the target.
        unsafe {
            self.sums_neon::<P>(prg, group, &mut sums);
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if self.avx2 {
            // SAFETY: the processor has AVX2 (`avx2::available`).
            unsafe {
                if P == 1 {
                    self.sums_avx2_gf2(prg, group, &mut sums);
                } else {
                    self.sums_avx2_gf16(prg, group, &mut sums);
                }
            }
        } else {
            self.sums::<P>(prg, group, &mut sums);
        }
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        self.sums::<P>(prg, group, &mut sums);
        fold_masked::<P>(&[0xff; 16], &sums[..16 * P], self.kb)
    }

    /// The groups of rows of an equation, each `(first, end, bytes)`: whole rows, at
    /// most `cap` bytes (the rows grow, so a group holds at least one). Public: it depends on n
    /// and the field alone.
    fn groups(&self) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
        let mut j = 0;
        core::iter::from_fn(move || {
            if j == self.n {
                return None;
            }
            let (first, mut len) = (j, 0);
            while j < self.n && len + (j + 1) * self.kb <= self.cap {
                len += (j + 1) * self.kb;
                j += 1;
            }
            Some((first, j, len))
        })
    }

    /// The sums of [`Rows::value`] by words of 64 bits, sixteen bytes a chunk: `v[e]` collects the
    /// terms of `lift(ρᵉ)`, and `out` receives the `P` sums of the four `lift(ρᵇ)` (one over
    /// GF(2)). Each row is read in place in its group, the bytes past its end in its last chunk
    /// masked out ([`TAIL`]). The masks of the bits of `x_j` widen by a sign extension.
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )))]
    fn sums<const P: usize>(&self, prg: &mut Prg, group: &mut [u8], out: &mut [u8; 64]) {
        let (n, kb) = (self.n, self.kb);
        let width = n * kb;
        let word = |b: &[u8]| u64::from_le_bytes(*b.first_chunk::<8>().expect("eight bytes"));
        let pl: [&[[u8; 16]]; P] =
            core::array::from_fn(|c| self.planes[c * width..(c + 1) * width].as_chunks::<16>().0);
        /// `t[c]` plus chunk `q` of a row (`s0`, `s1`) against chunk `q` of plane `c`.
        #[inline(always)]
        fn add<const P: usize>(
            mut t: [[u64; 2]; P],
            s: [u64; 2],
            pl: &[&[[u8; 16]]; P],
            q: usize,
        ) -> [[u64; 2]; P] {
            for (tc, pc) in t.iter_mut().zip(pl) {
                let (m0, m1) = pc[q].split_at(8);
                tc[0] ^= s[0] & u64::from_le_bytes(m0.try_into().expect("eight bytes"));
                tc[1] ^= s[1] & u64::from_le_bytes(m1.try_into().expect("eight bytes"));
            }
            t
        }
        let mut v = [[0u64; 2]; 7];
        for (first, end, len) in self.groups() {
            prg.read(group, len);
            let mut at = 0;
            for j in first..end {
                let row = (j + 1) * kb;
                let mut t = [[0u64; 2]; P];
                for q in 0..row.div_ceil(16) {
                    let chunk = &group[at + 16 * q..at + 16 * q + 16];
                    let mut s = [word(chunk), word(&chunk[8..])];
                    let rest = row - 16 * q;
                    if rest < 16 {
                        // the bytes past the row's end
                        let tail = &TAIL[16 - rest..];
                        s = [s[0] & word(tail), s[1] & word(&tail[8..])];
                    }
                    t = add(t, s, &pl, q);
                }
                for d in 0..P {
                    // the mask of bit d of x_j: 0 or all ones
                    let m = i64::from(self.xm[d * n + j] as i8) as u64;
                    for (c, tc) in t.iter().enumerate() {
                        v[c + d][0] ^= m & tc[0];
                        v[c + d][1] ^= m & tc[1];
                    }
                }
                at += row;
            }
        }
        prg.read(group, width);
        for (q, chunk) in group[..width].as_chunks::<16>().0.iter().enumerate() {
            let (s0, s1) = (word(chunk), word(&chunk[8..]));
            for (vd, pd) in v.iter_mut().zip(&pl) {
                vd[0] ^= s0 & word(&pd[q]);
                vd[1] ^= s1 & word(&pd[q][8..]);
            }
        }
        let xor = |a: [u64; 2], b: [u64; 2]| [a[0] ^ b[0], a[1] ^ b[1]];
        // ρ⁴ = ρ + 1, ρ⁵ = ρ² + ρ, ρ⁶ = ρ³ + ρ²
        let sums: [[u64; 2]; 4] = if P == 4 {
            [
                xor(v[0], v[4]),
                xor(xor(v[1], v[4]), v[5]),
                xor(xor(v[2], v[5]), v[6]),
                xor(v[3], v[6]),
            ]
        } else {
            [v[0], [0; 2], [0; 2], [0; 2]]
        };
        let (outs, _) = out.as_chunks_mut::<8>();
        for (o, s) in outs.iter_mut().zip(sums.as_flattened()) {
            *o = s.to_le_bytes();
        }
    }

    /// [`Rows::sums`] on NEON: `LD1` of the rows, of the tail masks and of the planes, `AND` and
    /// `EOR`, the masks of the bits of `x_j` broadcast from memory by `LD1R`, and the sums stored
    /// by `ST1`, data-independent-time instructions (DDI 0487 M.d, C7.2.204, C7.2.11, C7.2.43,
    /// C7.2.206, C7.2.365): no bit of x passes through a general register.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    #[target_feature(enable = "neon")]
    unsafe fn sums_neon<const P: usize>(
        &self,
        prg: &mut Prg,
        group: &mut [u8],
        out: &mut [u8; 64],
    ) {
        use core::arch::aarch64::{
            uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_dup_u8, vld1q_u8, vst1q_u8,
        };
        let (n, kb) = (self.n, self.kb);
        let width = n * kb;
        let pl: [&[[u8; 16]]; P] =
            core::array::from_fn(|c| self.planes[c * width..(c + 1) * width].as_chunks::<16>().0);
        let load = |s: &[u8]| -> uint8x16_t {
            let s = &s[..16];
            // SAFETY: sixteen bytes.
            unsafe { vld1q_u8(s.as_ptr()) }
        };
        /// `t[c]` plus chunk `q` of a row (`s`) against chunk `q` of plane `c`.
        #[inline(always)]
        fn add<const P: usize>(
            mut t: [uint8x16_t; P],
            s: uint8x16_t,
            pl: &[&[[u8; 16]]; P],
            q: usize,
        ) -> [uint8x16_t; P] {
            for (tc, pc) in t.iter_mut().zip(pl) {
                // SAFETY: NEON is in the target (the kernel's cfg), and the load is of sixteen
                // bytes.
                *tc = unsafe { veorq_u8(*tc, vandq_u8(s, vld1q_u8(pc[q].as_ptr()))) };
            }
            t
        }
        // v[e] collects the terms of lift(ρᵉ)
        let mut v = [vdupq_n_u8(0); 7];
        for (first, end, len) in self.groups() {
            prg.read(group, len);
            let mut at = 0;
            for j in first..end {
                let row = (j + 1) * kb;
                let (full, rest) = (row / 16, row % 16);
                let mut t = [vdupq_n_u8(0); P];
                let (chunks, _) = group[at..at + 16 * full].as_chunks::<16>();
                for (q, chunk) in chunks.iter().enumerate() {
                    t = add(t, load(chunk), &pl, q);
                }
                if rest != 0 {
                    let s = vandq_u8(load(&group[at + 16 * full..]), load(&TAIL[16 - rest..]));
                    t = add(t, s, &pl, full);
                }
                // SAFETY: one byte of the mask array.
                let m: [uint8x16_t; P] =
                    core::array::from_fn(|d| unsafe { vld1q_dup_u8(&self.xm[d * n + j]) });
                for (c, tc) in t.iter().enumerate() {
                    for (d, md) in m.iter().enumerate() {
                        v[c + d] = veorq_u8(v[c + d], vandq_u8(*md, *tc));
                    }
                }
                at += row;
            }
        }
        prg.read(group, width);
        for (q, chunk) in group[..width].as_chunks::<16>().0.iter().enumerate() {
            let s = load(chunk);
            for (vd, pd) in v.iter_mut().zip(&pl) {
                *vd = veorq_u8(*vd, vandq_u8(s, load(&pd[q])));
            }
        }
        let (outs, _) = out.as_chunks_mut::<16>();
        // SAFETY: sixteen bytes each.
        unsafe {
            if P == 4 {
                // ρ⁴ = ρ + 1, ρ⁵ = ρ² + ρ, ρ⁶ = ρ³ + ρ²
                let sums = [
                    veorq_u8(v[0], v[4]),
                    veorq_u8(veorq_u8(v[1], v[4]), v[5]),
                    veorq_u8(veorq_u8(v[2], v[5]), v[6]),
                    veorq_u8(v[3], v[6]),
                ];
                for (o, s) in outs.iter_mut().zip(sums) {
                    vst1q_u8(o.as_mut_ptr(), s);
                }
            } else {
                vst1q_u8(outs[0].as_mut_ptr(), v[0]);
            }
        }
    }

    /// [`Rows::sums`] on AVX2 over GF(2), the one plane padded with zeros to a multiple of 32
    /// bytes ([`row_planes`]): each row 32 bytes a step, the bytes past its end in its last step
    /// masked out ([`TAIL32`]), against the plane by `VPAND` and `VPXOR`, then under the mask of
    /// `x_j` broadcast to every byte (`VPBROADCASTB`). The two halves of the sum fold together at
    /// the end, the elements lying alike in both. No branch and no address depends on x.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2")]
    fn sums_avx2_gf2(&self, prg: &mut Prg, group: &mut [u8], out: &mut [u8; 64]) {
        use core::arch::x86_64::{
            _mm_storeu_si128, _mm_xor_si128, _mm256_and_si256, _mm256_set1_epi8,
            _mm256_setzero_si256, _mm256_xor_si256,
        };
        use rows_avx2::{halves, load32};
        let (n, kb) = (self.n, self.kb);
        let width = n * kb;
        let (plane, _) = self.planes.as_chunks::<32>();
        let mut u = _mm256_setzero_si256();
        for (first, end, len) in self.groups() {
            prg.read(group, len);
            let mut at = 0;
            for (j, &mask) in (first..end).zip(&self.xm[first..end]) {
                let row = (j + 1) * kb;
                let (full, rest) = (row / 32, row % 32);
                let mut t = _mm256_setzero_si256();
                let (chunks, _) = group[at..at + 32 * full].as_chunks::<32>();
                for (s, p) in chunks.iter().zip(plane) {
                    t = _mm256_xor_si256(t, _mm256_and_si256(load32(s), load32(p)));
                }
                if rest != 0 {
                    let s = group[at + 32 * full..].first_chunk().expect("32 bytes");
                    let tail = TAIL32[32 - rest..].first_chunk().expect("32 bytes");
                    let s = _mm256_and_si256(load32(s), load32(tail));
                    t = _mm256_xor_si256(t, _mm256_and_si256(s, load32(&plane[full])));
                }
                // the mask of x_j: 0 or all ones
                let m = _mm256_set1_epi8(mask as i8);
                u = _mm256_xor_si256(u, _mm256_and_si256(m, t));
                at += row;
            }
        }
        // b̂_i, the bytes past its end against the zeros of the plane's padding
        prg.read(group, width);
        let (chunks, _) = group[..32 * plane.len()].as_chunks::<32>();
        for (s, p) in chunks.iter().zip(plane) {
            u = _mm256_xor_si256(u, _mm256_and_si256(load32(s), load32(p)));
        }
        let [lo, hi] = halves(u);
        // SAFETY: sixteen bytes.
        unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), _mm_xor_si128(lo, hi)) };
    }

    /// [`Rows::sums`] on AVX2 over GF(16), the four planes interleaved by chunks of sixteen bytes
    /// ([`row_planes`]): each chunk of a row, in both halves of a register (`VBROADCASTI128`),
    /// meets chunk `q` of planes 0 and 1 by one load and of planes 2 and 3 by another, so that
    /// `T_{j,0}` and `T_{j,1}` share a register, as `T_{j,2}` and `T_{j,3}` do. Under the masks of
    /// the bits of `x_j` broadcast to every byte (`VPBROADCASTB`), each pair goes into the sums
    /// `U_{d,c} = Σ_j (x_{j,d} ? T_{j,c} : 0)`, eight registers: eight `VPAND` and eight `VPXOR` a
    /// row, half as many as with sixteen bytes a register. At the end `v[e]` of [`Rows::sums`] is
    /// the sum of the `U_{d,c}` with `c + d = e`. No branch and no address depends on x.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2")]
    fn sums_avx2_gf16(&self, prg: &mut Prg, group: &mut [u8], out: &mut [u8; 64]) {
        use core::arch::x86_64::{
            _mm_setzero_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_and_si256, _mm256_set1_epi8,
            _mm256_setzero_si256, _mm256_xor_si256,
        };
        use rows_avx2::{both16, halves, load32};
        let (n, kb) = (self.n, self.kb);
        let width = n * kb;
        // quads[q]: chunk q of planes 0 and 1, then of planes 2 and 3
        let (pairs, _) = self.planes.as_chunks::<32>();
        let (quads, _) = pairs.as_chunks::<2>();
        let mut ua = [_mm256_setzero_si256(); 4];
        let mut ub = [_mm256_setzero_si256(); 4];
        for (first, end, len) in self.groups() {
            prg.read(group, len);
            let mut at = 0;
            for j in first..end {
                let row = (j + 1) * kb;
                let (full, rest) = (row / 16, row % 16);
                let (mut a, mut b) = (_mm256_setzero_si256(), _mm256_setzero_si256());
                let (chunks, _) = group[at..at + 16 * full].as_chunks::<16>();
                for (s, [p01, p23]) in chunks.iter().zip(quads) {
                    let s = both16(s);
                    a = _mm256_xor_si256(a, _mm256_and_si256(s, load32(p01)));
                    b = _mm256_xor_si256(b, _mm256_and_si256(s, load32(p23)));
                }
                if rest != 0 {
                    let s = group[at + 16 * full..]
                        .first_chunk()
                        .expect("sixteen bytes");
                    let tail = TAIL[16 - rest..].first_chunk().expect("sixteen bytes");
                    let s = _mm256_and_si256(both16(s), both16(tail));
                    let [p01, p23] = &quads[full];
                    a = _mm256_xor_si256(a, _mm256_and_si256(s, load32(p01)));
                    b = _mm256_xor_si256(b, _mm256_and_si256(s, load32(p23)));
                }
                for (d, (uda, udb)) in ua.iter_mut().zip(ub.iter_mut()).enumerate() {
                    // the mask of bit d of x_j: 0 or all ones
                    let m = _mm256_set1_epi8(self.xm[d * n + j] as i8);
                    *uda = _mm256_xor_si256(*uda, _mm256_and_si256(m, a));
                    *udb = _mm256_xor_si256(*udb, _mm256_and_si256(m, b));
                }
                at += row;
            }
        }
        // b̂_i against the planes: its terms of lift(ρᵈ), d < 4
        prg.read(group, width);
        let (mut ba, mut bb) = (_mm256_setzero_si256(), _mm256_setzero_si256());
        let (chunks, _) = group[..width].as_chunks::<16>();
        for (s, [p01, p23]) in chunks.iter().zip(quads) {
            let s = both16(s);
            ba = _mm256_xor_si256(ba, _mm256_and_si256(s, load32(p01)));
            bb = _mm256_xor_si256(bb, _mm256_and_si256(s, load32(p23)));
        }
        let [b0, b1] = halves(ba);
        let [b2, b3] = halves(bb);
        let mut v = [
            b0,
            b1,
            b2,
            b3,
            _mm_setzero_si128(),
            _mm_setzero_si128(),
            _mm_setzero_si128(),
        ];
        for (d, (uda, udb)) in ua.iter().zip(&ub).enumerate() {
            let [u0, u1] = halves(*uda);
            let [u2, u3] = halves(*udb);
            for (c, u) in [u0, u1, u2, u3].into_iter().enumerate() {
                v[c + d] = _mm_xor_si128(v[c + d], u);
            }
        }
        // ρ⁴ = ρ + 1, ρ⁵ = ρ² + ρ, ρ⁶ = ρ³ + ρ²
        let sums = [
            _mm_xor_si128(v[0], v[4]),
            _mm_xor_si128(_mm_xor_si128(v[1], v[4]), v[5]),
            _mm_xor_si128(_mm_xor_si128(v[2], v[5]), v[6]),
            _mm_xor_si128(v[3], v[6]),
        ];
        let (outs, _) = out.as_chunks_mut::<16>();
        for (o, s) in outs.iter_mut().zip(sums) {
            // SAFETY: sixteen bytes.
            unsafe { _mm_storeu_si128(o.as_mut_ptr().cast(), s) };
        }
    }
}

/// The loads of the AVX2 kernels of the low-memory key generation ([`Rows::sums_avx2_gf2`],
/// [`Rows::sums_avx2_gf16`]).
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
mod rows_avx2 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm256_broadcastsi128_si256, _mm256_castsi256_si128,
        _mm256_extracti128_si256, _mm256_loadu_si256,
    };

    /// 32 bytes into a register.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn load32(s: &[u8; 32]) -> __m256i {
        // SAFETY: 32 readable bytes.
        unsafe { _mm256_loadu_si256(s.as_ptr().cast()) }
    }

    /// Sixteen bytes into both halves of a register.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn both16(s: &[u8; 16]) -> __m256i {
        // SAFETY: sixteen readable bytes.
        unsafe { _mm256_broadcastsi128_si256(_mm_loadu_si128(s.as_ptr().cast())) }
    }

    /// The low half of a register and its high half.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn halves(y: __m256i) -> [__m128i; 2] {
        [_mm256_castsi256_si128(y), _mm256_extracti128_si256::<1>(y)]
    }
}

#[cfg(all(test, not(quadric_mqom_memory = "low")))]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    #[test]
    fn transpose_triangle_is_the_scatter() {
        let mut rng = StdRng::seed_from_u64(7);
        for n in [8usize, 16, 64, 96, 160, 320] {
            let tri = triangle(n);
            let mut rows = vec![0u8; tri];
            rng.fill(&mut rows[..]);
            let mut expected = vec![0u8; tri];
            for j in 0..n {
                for k in 0..=j {
                    expected[column_start(n, k) + j - k] = rows[triangle(j) + k];
                }
            }
            let mut out = vec![0u8; tri];
            transpose_triangle(n, &rows, &mut out);
            assert_eq!(out, expected, "n = {n}");
        }
    }
}
