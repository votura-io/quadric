//! The packed MQ equations (spec, sections 2.1.2 and 2.4.1, `mqom/mq.py`): their expansion from
//! `mseed_eq` (`ExpandEquations`), and the products of their matrices by vectors.
//!
//! Each `Â_i` is lower triangular: the PRG of `seed_eq[i]` gives row `j` with its `j + 1` first
//! entries, then `b̂_i`. The matrices are public. The vectors they multiply are secret in key
//! generation and signing (x, and the coefficients `x0[e]` of the lines). [`Equations::rows`]
//! computes `Σ_{k ≤ j} Â_i[j][k]·X_k` for every equation and row, with `X_k` a batch of lanes
//! (the τ repetitions, or one), as follows: for each `k` it forms the 256 multiples `v·X_k` of
//! the lanes, and each public entry selects one of them. No branch and no address depends on the
//! vectors, only on the public matrices.

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::field::{XI5, mul8, xtime_word};
use crate::params::{Ext, Params};
use crate::rijndael::Cipher;
use crate::xof::{domain, xof};

/// `PRG(seed, n_bytes)` (Algorithm 36): Enc under the key `seed` of the counters
/// `Bits_λ(0), Bits_λ(1), …`, truncated to `n_bytes`. Its seeds are public.
pub(crate) fn prg(seed: &[u8], n_bytes: usize) -> Vec<u8> {
    let cipher = Cipher::new(seed);
    let lambda = seed.len();
    let blocks = n_bytes.div_ceil(lambda);
    let mut out = vec![0u8; blocks * lambda];
    for (i, block) in out.chunks_mut(lambda).enumerate() {
        block[..8].copy_from_slice(&(i as u64).to_le_bytes());
    }
    cipher.encrypt_blocks(&mut out);
    out.truncate(n_bytes);
    out
}

/// The expanded equations of a public key.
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
const fn triangle(n: usize) -> usize {
    n * (n + 1) / 2
}

/// The offset of column `k` in a triangle stored column by column.
const fn column_start(n: usize, k: usize) -> usize {
    k * n - k * k.saturating_sub(1) / 2
}

impl Equations {
    /// `ExpandEquations(mseed_eq)` (Algorithm 2).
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
        for i in 0..m_hat {
            let seed_eq = xof(
                lambda,
                domain::EQUATION_SEED,
                &[mseed_eq, &(i as u16).to_le_bytes()],
                lambda,
            );
            let stream = prg(&seed_eq, (tri + n) * kb);
            let mut pos = 0;
            for j in 0..n {
                for k in 0..=j {
                    let at = i * tri + column_start(n, k) + (j - k);
                    a_lo[at] = stream[pos];
                    if ext == Ext::Gf65536 {
                        a_hi[at] = stream[pos + 1];
                        a_hi5[at] = mul8(XI5, stream[pos + 1]);
                    }
                    pos += kb;
                }
            }
            for j in 0..n {
                b[i * n + j] = ext.get(&stream[pos..], j);
            }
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
        let (n, m_hat) = (self.n, self.m_hat);
        assert_eq!(x.vectors, n);
        let words = x.words;
        let tri = triangle(n);
        let mut out = Lanes::zeroed(self.ext, m_hat * n, x.lanes);
        let mut mul = wipe::Secret::new(vec![0u64; 256 * words]);
        match self.ext {
            Ext::Gf256 => {
                for k in 0..n {
                    multiples(x.lo(k), &mut mul);
                    for i in 0..m_hat {
                        let column = &self.a_lo[i * tri + column_start(n, k)..][..n - k];
                        for (j, &a) in (k..n).zip(column) {
                            let t = out.lo_mut(i * n + j);
                            let m = &mul[usize::from(a) * words..][..words];
                            for (t, m) in t.iter_mut().zip(m) {
                                *t ^= m;
                            }
                        }
                    }
                }
            }
            Ext::Gf65536 => {
                let mut mul_hi = wipe::Secret::new(vec![0u64; 256 * words]);
                let mut mul_sum = wipe::Secret::new(vec![0u64; 256 * words]);
                let mut sum = wipe::Secret::new(vec![0u64; words]);
                for k in 0..n {
                    for ((s, lo), hi) in sum.iter_mut().zip(x.lo(k)).zip(x.hi(k)) {
                        *s = lo ^ hi;
                    }
                    multiples(x.lo(k), &mut mul);
                    multiples(x.hi(k), &mut mul_hi);
                    multiples(&sum, &mut mul_sum);
                    for i in 0..m_hat {
                        let at = i * tri + column_start(n, k);
                        let (lo, hi, hi5) = (
                            &self.a_lo[at..][..n - k],
                            &self.a_hi[at..][..n - k],
                            &self.a_hi5[at..][..n - k],
                        );
                        for (r, j) in (k..n).enumerate() {
                            // (a0 + a1ν)(c0 + c1ν) = a0c0 + (ξ⁵a1)c1 + (a0c1 + a1(c0 + c1))ν
                            let (a0, a1, a15) = (
                                usize::from(lo[r]) * words,
                                usize::from(hi[r]) * words,
                                usize::from(hi5[r]) * words,
                            );
                            let (t_lo, t_hi) = out.both_mut(i * n + j);
                            for w in 0..words {
                                t_lo[w] ^= mul[a0 + w] ^ mul_hi[a15 + w];
                                t_hi[w] ^= mul_hi[a0 + w] ^ mul_sum[a1 + w];
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

/// `v·X` for every byte `v`, into `out` (256 rows of `x.len()` words): the multiples by the
/// powers of ξ by doubling, the others as sums of those.
fn multiples(x: &[u64], out: &mut [u64]) {
    let words = x.len();
    out[..words].fill(0);
    out[words..2 * words].copy_from_slice(x);
    for b in 1..8 {
        let (done, rest) = out.split_at_mut((1 << b) * words);
        let prev = &done[(1 << (b - 1)) * words..][..words];
        for (o, p) in rest[..words].iter_mut().zip(prev) {
            *o = xtime_word(*p);
        }
    }
    for v in 3..256usize {
        if v.is_power_of_two() {
            continue;
        }
        let low = v & v.wrapping_neg();
        let (done, rest) = out.split_at_mut(v * words);
        let (a, b) = (
            &done[(v ^ low) * words..][..words],
            &done[low * words..][..words],
        );
        for ((o, a), b) in rest[..words].iter_mut().zip(a).zip(b) {
            *o = a ^ b;
        }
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
    lo: wipe::Secret<Vec<u64>>,
    hi: wipe::Secret<Vec<u64>>,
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
            lo: wipe::Secret::new(vec![0u64; vectors * words]),
            hi: wipe::Secret::new(hi),
        }
    }

    fn lo(&self, v: usize) -> &[u64] {
        &self.lo[v * self.words..][..self.words]
    }

    fn hi(&self, v: usize) -> &[u64] {
        &self.hi[v * self.words..][..self.words]
    }

    fn lo_mut(&mut self, v: usize) -> &mut [u64] {
        &mut self.lo[v * self.words..][..self.words]
    }

    fn both_mut(&mut self, v: usize) -> (&mut [u64], &mut [u64]) {
        (
            &mut self.lo[v * self.words..][..self.words],
            &mut self.hi[v * self.words..][..self.words],
        )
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

    /// Writes element `v` in lane `lane` (the lane must be zero).
    pub(crate) fn set(&mut self, v: usize, lane: usize, value: u16) {
        let (w, s) = (v * self.words + lane / 8, 8 * (lane % 8));
        self.lo[w] |= u64::from(value as u8) << s;
        if self.ext == Ext::Gf65536 {
            self.hi[w] |= u64::from((value >> 8) as u8) << s;
        }
    }
}
