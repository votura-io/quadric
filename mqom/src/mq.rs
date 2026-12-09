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

use crate::field::{LaneDot, XI5, lift16, mul8, times_xi5_word, xtime, xtime_word};
use crate::params::{Base, Ext, Params};
use crate::rijndael::Cipher;
use crate::xof::{domain, xof};

/// `PRG(seed, n_bytes)` (Algorithm 36): Enc under the key `seed` of the counters
/// `Bits_λ(0), Bits_λ(1), …`, truncated to `n_bytes`. Its seeds are public.
/// `PRG(seed, …)` into the whole of `out`, whose length is a multiple of λ: a caller's buffer,
/// reused from seed to seed.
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

/// The counter blocks `Bits_λ(0), Bits_λ(1), …` (`L` = λ bytes each) over `out`: stores of a size
/// known at compile time, no call of `memset` per block.
fn counters<const L: usize>(out: &mut [u8]) {
    let (blocks, _) = out.as_chunks_mut::<L>();
    for (i, block) in blocks.iter_mut().enumerate() {
        *block = [0; L];
        block[..8].copy_from_slice(&(i as u64).to_le_bytes());
    }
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
    /// `ExpandEquations(mseed_eq)` (Algorithm 2), for the products of [`Equations::rows`].
    pub(crate) fn expand(params: &Params, mseed_eq: &[u8]) -> Self {
        Self::expand_with(params, mseed_eq, true)
    }

    /// `ExpandEquations(mseed_eq)` for [`Equations::linear`] alone (key generation), without
    /// `ξ⁵·e1`, which only [`Equations::rows`] reads.
    pub(crate) fn expand_linear(params: &Params, mseed_eq: &[u8]) -> Self {
        Self::expand_with(params, mseed_eq, false)
    }

    fn expand_with(params: &Params, mseed_eq: &[u8], hi5: bool) -> Self {
        let (n, m_hat, ext) = (params.n(), params.m_hat(), params.ext());
        let lambda = params.lambda();
        let kb = params.ext_bytes();
        let tri = triangle(n);
        let mut a_lo = vec![0u8; m_hat * tri];
        let (mut a_hi, mut a_hi5) = match ext {
            Ext::Gf256 => (Vec::new(), Vec::new()),
            Ext::Gf65536 => (
                vec![0u8; m_hat * tri],
                vec![0u8; if hi5 { m_hat * tri } else { 0 }],
            ),
        };
        let mut b = vec![0u16; m_hat * n];
        // the entry (j, k) of a triangle sits at column_start(k) + j − k = shift[k] + j
        let shift: Vec<usize> = (0..n).map(|k| column_start(n, k) - k).collect();
        let mut stream = vec![0u8; ((tri + n) * kb).div_ceil(lambda) * lambda];
        for i in 0..m_hat {
            let seed_eq = xof(
                lambda,
                domain::EQUATION_SEED,
                &[mseed_eq, &(i as u16).to_le_bytes()],
                lambda,
            );
            prg_into(&seed_eq, &mut stream);
            // the PRG gives the rows of the triangle, row j with its j + 1 first entries
            let (rows, b_bytes) = stream.split_at(tri * kb);
            let lo = &mut a_lo[i * tri..(i + 1) * tri];
            let mut rest = rows;
            match ext {
                Ext::Gf256 => {
                    for j in 0..n {
                        let (row, next) = rest.split_at(j + 1);
                        for (&s, &v) in shift.iter().zip(row) {
                            lo[s + j] = v;
                        }
                        rest = next;
                    }
                }
                Ext::Gf65536 => {
                    let hi = &mut a_hi[i * tri..(i + 1) * tri];
                    for j in 0..n {
                        let (row, next) = rest.split_at(2 * (j + 1));
                        let (pairs, _) = row.as_chunks::<2>();
                        for (&s, &[v0, v1]) in shift.iter().zip(pairs) {
                            lo[s + j] = v0;
                            hi[s + j] = v1;
                        }
                        rest = next;
                    }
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
        let mut mul = wipe::Secret::new(vec![[0u64; W]; 256]);
        let word = |v: &[u64], k: usize| *v[k * W..].first_chunk::<W>().unwrap();
        match self.ext {
            Ext::Gf256 => {
                let (out_lo, _) = out.lo.as_chunks_mut::<W>();
                for k in 0..n {
                    multiples::<W>(&word(&x.lo, k), &mut mul);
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
                let mut mul_hi = wipe::Secret::new(vec![[0u64; W]; 256]);
                let mut mul_sum = wipe::Secret::new(vec![[0u64; W]; 256]);
                let (out_lo, _) = out.lo.as_chunks_mut::<W>();
                let (out_hi, _) = out.hi.as_chunks_mut::<W>();
                for k in 0..n {
                    let (lo, hi) = (word(&x.lo, k), word(&x.hi, k));
                    let sum: [u64; W] = core::array::from_fn(|w| lo[w] ^ hi[w]);
                    multiples::<W>(&lo, &mut mul);
                    multiples::<W>(&hi, &mut mul_hi);
                    multiples::<W>(&sum, &mut mul_sum);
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

    /// `t1_i = Â_i x + b̂_i` for every equation `i`, for `x` over the base field F (serialized):
    /// m̂·n elements, wiped on drop. Column k of each triangle times the lift of `x_k`: added under
    /// the mask of the bit for GF(2), and for GF(16) read through the 256 multiples of the lift,
    /// from which each public entry selects one (the lift lies in GF(256), so it multiplies the
    /// two bytes of an entry of GF(2¹⁶) apart). No branch and no address depends on x.
    pub(crate) fn linear(&self, base: Base, x: &[u8]) -> Linear {
        let (n, m_hat) = (self.n, self.m_hat);
        let tri = triangle(n);
        let wide = self.ext == Ext::Gf65536;
        let mut lo = wipe::Secret::new(vec![0u8; m_hat * n]);
        let mut hi = wipe::Secret::new(vec![0u8; if wide { m_hat * n } else { 0 }]);
        for (p, &b) in self.b.iter().enumerate() {
            lo[p] = b as u8;
            if wide {
                hi[p] = (b >> 8) as u8;
            }
        }
        let mut table = wipe::Secret::new([0u8; 256]);
        let mut nibbles = wipe::Secret::new(Nibbles::new());
        for k in 0..n {
            let v = base.get(x, k);
            match base {
                Base::Gf2 => {
                    let mask = 0u8.wrapping_sub(v);
                    for i in 0..m_hat {
                        let at = i * tri + column_start(n, k)..i * tri + column_start(n, k) + n - k;
                        let out = i * n + k..(i + 1) * n;
                        add_masked(&mut lo[out.clone()], &self.a_lo[at.clone()], mask);
                        if wide {
                            add_masked(&mut hi[out], &self.a_hi[at], mask);
                        }
                    }
                }
                Base::Gf16 => {
                    byte_multiples(lift16(v), &mut table);
                    nibbles.set(&table);
                    add_column(&mut lo, &self.a_lo, &table, &nibbles, n, k);
                    if wide {
                        add_column(&mut hi, &self.a_hi, &table, &nibbles, n, k);
                    }
                }
            }
        }
        Linear { n, lo, hi }
    }
}

/// `t1_i = Â_i x + b̂_i` of [`Equations::linear`], as the planes of its low bytes `e0` and, for
/// GF(2¹⁶), of its high bytes `e1`, m̂ rows of n each. Wiped on drop.
pub(crate) struct Linear {
    n: usize,
    lo: wipe::Secret<Vec<u8>>,
    hi: wipe::Secret<Vec<u8>>,
}

impl Linear {
    /// The m̂·n elements, row by row, wiped on drop.
    pub(crate) fn values(&self) -> wipe::Secret<Vec<u16>> {
        wipe::Secret::new(
            (0..self.lo.len())
                .map(|p| {
                    let h = self.hi.get(p).copied().unwrap_or(0);
                    u16::from(self.lo[p]) | (u16::from(h) << 8)
                })
                .collect(),
        )
    }

    /// `Σ_j lift(x_j)·t1_ij` for every row `i`, for `x` over the base field (serialized), both
    /// secret: under the masks of the bits for GF(2), and for GF(16) as lane products eight terms
    /// at a time ([`LaneDot`], the lift lying in GF(256)), whose eight sums then add up. The words
    /// of the planes are read from memory.
    pub(crate) fn dot(&self, base: Base, x: &[u8]) -> Vec<u16> {
        let n = self.n;
        let m_hat = self.lo.len() / n;
        let wide = !self.hi.is_empty();
        match base {
            Base::Gf2 => (0..m_hat)
                .map(|i| {
                    let (mut y0, mut y1) = (0u8, 0u8);
                    for j in 0..n {
                        let mask = 0u8.wrapping_sub(base.get(x, j));
                        y0 ^= self.lo[i * n + j] & mask;
                        if wide {
                            y1 ^= self.hi[i * n + j] & mask;
                        }
                    }
                    u16::from(y0) | (u16::from(y1) << 8)
                })
                .collect(),
            Base::Gf16 => {
                debug_assert_eq!(n % 8, 0, "n is 64, 96 or 128 over GF(16)");
                let words = n / 8;
                // the lifts of x, one byte a coordinate, in scalar code: each through a barrier,
                // so that the compiler does not vectorize them and move them between the general
                // and the vector registers with `FMOV` (general), which DIT does not cover
                let mut lifted = wipe::Secret::new(vec![0u64; words]);
                for j in 0..n {
                    let c = core::hint::black_box(lift16(base.get(x, j)));
                    lifted[j / 8] |= u64::from(c) << (8 * (j % 8));
                }
                let plane_dot = |plane: &[u8]| -> u8 {
                    let (row, _) = plane.as_chunks::<8>();
                    let mut acc = LaneDot::<1>::new();
                    let mut word = [0u64; 1];
                    for (w, bytes) in row.iter().enumerate() {
                        word[0] = u64::from_le_bytes(*bytes);
                        acc.add256(&lifted[w..], &word);
                    }
                    acc.finish256(&mut word);
                    // the sum leaves the vector registers through memory (a store, then a load
                    // into a general register), not by `FMOV`
                    fold_bytes(core::hint::black_box(word)[0])
                };
                (0..m_hat)
                    .map(|i| {
                        let y0 = plane_dot(&self.lo[i * n..(i + 1) * n]);
                        let y1 = if wide {
                            plane_dot(&self.hi[i * n..(i + 1) * n])
                        } else {
                            0
                        };
                        u16::from(y0) | (u16::from(y1) << 8)
                    })
                    .collect()
            }
        }
    }
}

/// The sum (XOR) of the eight bytes of a word.
#[inline(always)]
fn fold_bytes(w: u64) -> u8 {
    let w = w ^ (w >> 32);
    let w = w ^ (w >> 16);
    (w ^ (w >> 8)) as u8
}

/// `out ^= col & mask`, byte by byte.
#[inline(always)]
fn add_masked(out: &mut [u8], col: &[u8], mask: u8) {
    for (o, &a) in out.iter_mut().zip(col) {
        *o ^= a & mask;
    }
}

/// `out ^= table[col]`, byte by byte: the public entries select from the multiples. With NEON or
/// AVX2 the selection runs in registers, sixteen or 32 entries at a time ([`Nibbles`]).
#[inline(always)]
fn add_selected(out: &mut [u8], col: &[u8], table: &[u8; 256], nibbles: &Nibbles) {
    let done = nibbles.add(out, col);
    for (o, &a) in out[done..].iter_mut().zip(&col[done..]) {
        *o ^= table[usize::from(a)];
    }
}

/// [`add_selected`] of column `k` of every triangle into its row: `out` holds m̂ rows of n
/// elements, `a` m̂ triangles stored column by column. On AVX2 one call runs every equation.
fn add_column(out: &mut [u8], a: &[u8], table: &[u8; 256], nibbles: &Nibbles, n: usize, k: usize) {
    let (tri, start) = (triangle(n), column_start(n, k));
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if nibbles.avx2 {
        // SAFETY: the processor has AVX2.
        unsafe { column_avx2(out, a, table, nibbles, n, k) };
        return;
    }
    for (i, row) in out.chunks_exact_mut(n).enumerate() {
        add_selected(
            &mut row[k..],
            &a[i * tri + start..][..n - k],
            table,
            nibbles,
        );
    }
}

/// [`add_column`] on AVX2, the loop over the equations compiled for AVX2 too.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn column_avx2(
    out: &mut [u8],
    a: &[u8],
    table: &[u8; 256],
    nibbles: &Nibbles,
    n: usize,
    k: usize,
) {
    let (tri, start) = (triangle(n), column_start(n, k));
    for (i, row) in out.chunks_exact_mut(n).enumerate() {
        let (row, col) = (&mut row[k..], &a[i * tri + start..][..n - k]);
        // SAFETY: the processor has AVX2 (this function's own).
        let done = unsafe { nibbles_avx2(&nibbles.lo, &nibbles.hi, row, col) };
        for (o, &e) in row[done..].iter_mut().zip(&col[done..]) {
            *o ^= table[usize::from(e)];
        }
    }
}

/// The multiples of a scalar `c` by the sixteen low nibbles (`c·v`) and the sixteen high ones
/// (`c·16v`), from its 256 multiples: `c·a = lo[a & 15] ⊕ hi[a >> 4]`, both tables looked up in
/// registers by the public entries (`TBL` on NEON, `PSHUFB` on AVX2). The tables load from memory
/// into the vector registers, so no secret moves there from a general register.
struct Nibbles {
    lo: [u8; 16],
    hi: [u8; 16],
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    avx2: bool,
}

impl zeroize::Zeroize for Nibbles {
    fn zeroize(&mut self) {
        self.lo.zeroize();
        self.hi.zeroize();
    }
}

impl Nibbles {
    fn new() -> Self {
        Self {
            lo: [0; 16],
            hi: [0; 16],
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            avx2: crate::field::avx2::available(),
        }
    }

    /// The tables of the multiples `table`.
    fn set(&mut self, table: &[u8; 256]) {
        self.lo.copy_from_slice(&table[..16]);
        for (h, v) in self.hi.iter_mut().zip((0..256).step_by(16)) {
            *h = table[v];
        }
    }

    /// `out ^= c·col` for the longest prefix of whole registers: the number of entries done.
    #[inline(always)]
    fn add(&self, out: &mut [u8], col: &[u8]) -> usize {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            // SAFETY: NEON is in the target.
            unsafe { nibbles_neon(&self.lo, &self.hi, out, col) }
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if self.avx2 {
                // SAFETY: the processor has AVX2.
                unsafe { nibbles_avx2(&self.lo, &self.hi, out, col) }
            } else {
                0
            }
        }
        #[cfg(not(any(
            all(target_arch = "aarch64", target_feature = "neon"),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        {
            let _ = (out, col);
            0
        }
    }
}

/// [`Nibbles::add`] on NEON, sixteen entries a register: `TBL` (C7.2.398), `AND`, `USHR`, `EOR`,
/// `LD1` and `ST1`, data-independent-time instructions (DDI 0487 M.d).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
unsafe fn nibbles_neon(lo: &[u8; 16], hi: &[u8; 16], out: &mut [u8], col: &[u8]) -> usize {
    use core::arch::aarch64::{
        vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
    };
    let n = out.len().min(col.len()) / 16 * 16;
    // SAFETY: sixteen bytes each, and every load and store below is of sixteen of the first n.
    unsafe {
        let (tl, th, low) = (
            vld1q_u8(lo.as_ptr()),
            vld1q_u8(hi.as_ptr()),
            vdupq_n_u8(0x0f),
        );
        let (outs, _) = out[..n].as_chunks_mut::<16>();
        let (cols, _) = col[..n].as_chunks::<16>();
        for (o, c) in outs.iter_mut().zip(cols) {
            let a = vld1q_u8(c.as_ptr());
            let p = veorq_u8(
                vqtbl1q_u8(tl, vandq_u8(a, low)),
                vqtbl1q_u8(th, vshrq_n_u8::<4>(a)),
            );
            vst1q_u8(o.as_mut_ptr(), veorq_u8(vld1q_u8(o.as_ptr()), p));
        }
    }
    n
}

/// [`Nibbles::add`] on AVX2, 32 entries a register (`VPSHUFB` in each 128-bit lane, the tables in
/// both).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn nibbles_avx2(lo: &[u8; 16], hi: &[u8; 16], out: &mut [u8], col: &[u8]) -> usize {
    use core::arch::x86_64::{
        _mm_loadu_si128, _mm256_and_si256, _mm256_broadcastsi128_si256, _mm256_loadu_si256,
        _mm256_set1_epi8, _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_storeu_si256,
        _mm256_xor_si256,
    };
    let n = out.len().min(col.len()) / 32 * 32;
    // SAFETY: sixteen bytes each, and every load and store below is of 32 of the first n.
    unsafe {
        let tl = _mm256_broadcastsi128_si256(_mm_loadu_si128(lo.as_ptr().cast()));
        let th = _mm256_broadcastsi128_si256(_mm_loadu_si128(hi.as_ptr().cast()));
        let low = _mm256_set1_epi8(0x0f);
        let (outs, _) = out[..n].as_chunks_mut::<32>();
        let (cols, _) = col[..n].as_chunks::<32>();
        for (o, c) in outs.iter_mut().zip(cols) {
            let a = _mm256_loadu_si256(c.as_ptr().cast());
            let l = _mm256_shuffle_epi8(tl, _mm256_and_si256(a, low));
            let h = _mm256_shuffle_epi8(th, _mm256_and_si256(_mm256_srli_epi16::<4>(a), low));
            let acc = _mm256_loadu_si256(o.as_ptr().cast());
            _mm256_storeu_si256(
                o.as_mut_ptr().cast(),
                _mm256_xor_si256(acc, _mm256_xor_si256(l, h)),
            );
        }
    }
    n
}

/// `v·c` for every byte `v`, into `out`: the multiples by the powers of ξ by doubling, the others
/// as sums of those, as [`multiples`] for one byte.
fn byte_multiples(c: u8, out: &mut [u8; 256]) {
    out[0] = 0;
    out[1] = c;
    for b in 1..8 {
        out[1 << b] = xtime(out[1 << (b - 1)]);
    }
    for v in 3..256usize {
        if v.is_power_of_two() {
            continue;
        }
        let low = v & v.wrapping_neg();
        out[v] = out[v ^ low] ^ out[low];
    }
}

/// `v·X` for every byte `v`, into `out` (256 rows of W words): the multiples by the powers of ξ
/// by doubling, the others as sums of those.
fn multiples<const W: usize>(x: &[u64; W], out: &mut [[u64; W]]) {
    out[0] = [0; W];
    out[1] = *x;
    for b in 1..8 {
        let prev = out[1 << (b - 1)];
        out[1 << b] = prev.map(xtime_word);
    }
    for v in 3..256usize {
        if v.is_power_of_two() {
            continue;
        }
        let low = v & v.wrapping_neg();
        let (a, b) = (out[v ^ low], out[low]);
        out[v] = core::array::from_fn(|w| a[w] ^ b[w]);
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

    /// The words of a vector.
    pub(crate) const fn words(&self) -> usize {
        self.words
    }

    /// A batch whose every lane of vector `v` holds `values[v]`: the products of
    /// [`crate::field::LaneDot`] by a scalar.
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

    /// Writes element `v` in lane `lane` (the lane must be zero).
    pub(crate) fn set(&mut self, v: usize, lane: usize, value: u16) {
        let (w, s) = (v * self.words + lane / 8, 8 * (lane % 8));
        self.lo[w] |= u64::from(value as u8) << s;
        if self.ext == Ext::Gf65536 {
            self.hi[w] |= u64::from((value >> 8) as u8) << s;
        }
    }
}
