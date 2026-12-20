//! The packed MQ equations (spec, sections 2.1.2 and 2.4.1, `mqom/mq.py`): their expansion from
//! `mseed_eq` (`ExpandEquations`), and the products of their matrices by vectors.
//!
//! Each `Â_i` is lower triangular: the PRG of `seed_eq[i]` gives row `j` with its `j + 1` first
//! entries, then `b̂_i`. The matrices are public. The vectors they multiply are secret in key
//! generation and signing (x, and the coefficients `x0[e]` of the lines). `Equations::rows`
//! computes `Σ_{k ≤ j} Â_i[j][k]·X_k` for every equation and row, with `X_k` a batch of lanes
//! (the τ repetitions, or one), as follows: for each `k` it forms the 256 multiples `v·X_k` of
//! the lanes, and each public entry of column k selects one of them. No branch and no address
//! depends on the vectors, only on the public matrices. The triangles are stored column by
//! column, so that each column reads in one stream. Where the processor has GFNI
//! (`crate::x86::proof::Gfni`) the triangles stay row by row as the PRG gives them, and each
//! row's sum stays in registers: each public entry, broadcast to every lane, multiplies `X_k` by
//! `VGF2P8MULB` (the module `gfni`). Key generation streams the equations instead
//! ([`public_values`]).

use alloc::vec;
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

#[cfg(not(quadric_mqom_memory = "low"))]
use crate::field::XI5;
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
use crate::field::xtime_word;
use crate::field::{lift16, times_xi5_word};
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

/// The proof that the products of the triangles row by row (with GFNI) may run: on x86-64 that of
/// AVX2 and GFNI, elsewhere a type without values, so that the triangles stay column by column.
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    target_arch = "x86_64",
    target_feature = "sse2"
))]
type RowsProof = crate::x86::proof::Gfni;
#[cfg(all(
    not(quadric_mqom_memory = "low"),
    not(all(target_arch = "x86_64", target_feature = "sse2"))
))]
type RowsProof = core::convert::Infallible;

/// The expanded equations of a public key.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) struct Equations {
    ext: Ext,
    n: usize,
    m_hat: usize,
    /// The triangles row by row, for the products with GFNI, whose proof it holds, rather than
    /// column by column (`None`, and always elsewhere than on x86-64, where it is read).
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse2")),
        allow(dead_code)
    )]
    by_rows: Option<RowsProof>,
    /// The entries of each lower triangle, column by column (column `k` holds the rows
    /// `k, …, n − 1`), or with `by_rows` row by row (row `j` holds the columns `0, …, j`): the low
    /// bytes `e0`.
    a_lo: Vec<u8>,
    /// The high bytes `e1` (GF(2¹⁶) only).
    a_hi: Vec<u8>,
    /// `ξ⁵·e1`, or with `by_rows` `e0 + e1` (GF(2¹⁶) only).
    a_third: Vec<u8>,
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
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let by_rows = crate::x86::proof::Gfni::detect();
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let by_rows = None;
        Self::expand_as(params, mseed_eq, by_rows)
    }

    /// [`Equations::expand`], the triangles row by row (with the proof of AVX2 and GFNI) or column
    /// by column (`None`).
    fn expand_as(params: &Params, mseed_eq: &[u8], proof: Option<RowsProof>) -> Self {
        let by_rows = proof.is_some();
        let (n, m_hat, ext) = (params.n(), params.m_hat(), params.ext());
        let lambda = params.lambda();
        let kb = params.ext_bytes();
        let tri = triangle(n);
        let mut a_lo = vec![0u8; m_hat * tri];
        let (mut a_hi, mut a_third) = match ext {
            Ext::Gf256 => (Vec::new(), Vec::new()),
            Ext::Gf65536 => (vec![0u8; m_hat * tri], vec![0u8; m_hat * tri]),
        };
        let mut b = vec![0u16; m_hat * n];
        // the rows of a triangle over GF(2¹⁶), its low bytes and its high ones apart
        let (mut rows_lo, mut rows_hi) = match (ext, by_rows) {
            (Ext::Gf65536, false) => (vec![0u8; tri], vec![0u8; tri]),
            _ => (Vec::new(), Vec::new()),
        };
        let mut stream = vec![0u8; ((tri + n) * kb).div_ceil(lambda) * lambda];
        for (i, seed_eq) in equation_seeds(lambda, mseed_eq, m_hat).iter().enumerate() {
            prg_into(seed_eq, &mut stream);
            // the PRG gives the rows of the triangle, row j with its j + 1 first entries
            let (rows, b_bytes) = stream.split_at(tri * kb);
            let at = i * tri..(i + 1) * tri;
            match (ext, by_rows) {
                (Ext::Gf256, false) => transpose_triangle(n, rows, &mut a_lo[at]),
                (Ext::Gf256, true) => a_lo[at].copy_from_slice(rows),
                (Ext::Gf65536, false) => {
                    let (pairs, _) = rows.as_chunks::<2>();
                    for ((l, h), &[v0, v1]) in rows_lo.iter_mut().zip(rows_hi.iter_mut()).zip(pairs)
                    {
                        *l = v0;
                        *h = v1;
                    }
                    transpose_triangle(n, &rows_lo, &mut a_lo[at.clone()]);
                    transpose_triangle(n, &rows_hi, &mut a_hi[at]);
                }
                (Ext::Gf65536, true) => {
                    let (pairs, _) = rows.as_chunks::<2>();
                    let entries = a_lo[at.clone()]
                        .iter_mut()
                        .zip(&mut a_hi[at.clone()])
                        .zip(&mut a_third[at]);
                    for (((l, h), t), &[v0, v1]) in entries.zip(pairs) {
                        *l = v0;
                        *h = v1;
                        *t = v0 ^ v1;
                    }
                }
            }
            for j in 0..n {
                b[i * n + j] = ext.get(b_bytes, j);
            }
        }
        if !by_rows {
            // ξ⁵·e1 for every entry, eight at a time
            let (words5, tail5) = a_third.as_chunks_mut::<8>();
            let (words, tail) = a_hi.as_chunks::<8>();
            for (d, s) in words5.iter_mut().zip(words) {
                *d = times_xi5_word(u64::from_le_bytes(*s)).to_le_bytes();
            }
            for (d, &s) in tail5.iter_mut().zip(tail) {
                *d = crate::field::mul8_rt(XI5, s);
            }
        }
        Self {
            ext,
            n,
            m_hat,
            by_rows: proof,
            a_lo,
            a_hi,
            a_third,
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
            self.ext == Ext::Gf256 || self.a_third.len() == self.a_hi.len(),
            "equations expanded for the products (`Equations::expand`)"
        );
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(_proof) = self.by_rows {
            // SAFETY: the processor has AVX2 and GFNI: the equations, row by row, hold the proof.
            return unsafe {
                match x.words {
                    1 => gfni::rows::<1>(self, x),
                    2 => gfni::rows::<2>(self, x),
                    3 => gfni::rows::<3>(self, x),
                    4 => gfni::rows::<4>(self, x),
                    5 => gfni::rows::<5>(self, x),
                    6 => gfni::rows::<6>(self, x),
                    _ => unreachable!("at most 48 lanes"),
                }
            };
        }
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
                            add_words(t, &mul[usize::from(a)]);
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
                    let sum: [u64; W] = core::array::from_fn(|w| crate::xor::xor_u64(lo[w], hi[w]));
                    multiples::<W>(&lo, mul);
                    multiples::<W>(&hi, mul_hi);
                    multiples::<W>(&sum, mul_sum);
                    for i in 0..m_hat {
                        let at = i * tri + column_start(n, k);
                        let (lo, hi, hi5) = (
                            &self.a_lo[at..][..n - k],
                            &self.a_hi[at..][..n - k],
                            &self.a_third[at..][..n - k],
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
                            #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                            {
                                add_words2(t_lo, m0, m15);
                                add_words2(t_hi, h0, s1);
                            }
                            #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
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

/// [`Equations::rows`] with GFNI, on triangles stored row by row: for each row `j` of each
/// equation, `Σ_{k ≤ j} Â_i[j][k]·X_k` in registers, each public entry broadcast to every lane
/// (`VPBROADCASTB`) and multiplied into `X_k` by `VGF2P8MULB` (the field's polynomial, `0x11b`).
/// Over GF(2¹⁶), with `X_k = c0 + c1·ν` and an entry `a0 + a1·ν`, three sums run apart, of
/// `a0·c0`, `a1·c1` and `(a0 + a1)(c0 + c1)`, and each row ends as `Σ a0c0 + ξ⁵·Σ a1c1` and
/// `Σ a0c0 + Σ (a0 + a1)(c0 + c1)` ([`crate::field::mul16`]). The vectors `X_k` (secret in
/// signing) go through loads and stores at public addresses, `VGF2P8MULB` and `VPXOR` only, all
/// on Intel's list of data-operand-independent-timing instructions. No branch and no address
/// depends on them.
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse2",
    not(quadric_mqom_memory = "low")
))]
mod gfni {
    use alloc::vec::Vec;
    use core::arch::x86_64::{
        __m256i, _mm_srli_si128, _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
        _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_gf2p8mul_epi8, _mm256_loadu_si256,
        _mm256_set1_epi8, _mm256_setzero_si256, _mm256_storeu_si256, _mm256_xor_si256,
    };

    use crate::x86::v256;

    use side_channel_toolkit::wipe;

    use super::{Equations, Lanes, equation_seeds, prg_into, triangle};
    use crate::field::avx2::{regs, store, times_xi5_gfni};
    use crate::field::lift16_rt;
    use crate::params::{Base, Ext, Params};

    /// The words of a vector in [`packed`]: eight, two 256-bit registers.
    const STRIDE: usize = 8;

    /// The vectors of a plane of `x` (`W` words each) at a stride of two registers, the words
    /// past `W` zero, so that each loads with whole-register loads. Wiped on drop.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn packed<const W: usize>(plane: &[u64], vectors: usize) -> wipe::SecretVec<u64> {
        let mut out = wipe::SecretVec::from_vec(alloc::vec![0u64; vectors * STRIDE]);
        for (d, s) in out
            .as_chunks_mut::<STRIDE>()
            .0
            .iter_mut()
            .zip(plane.as_chunks::<W>().0)
        {
            d[..W].copy_from_slice(s);
            // a vector a step (no instruction): across the vectors LLVM stores the words by
            // `VPSCATTERQQ` where the target has AVX-512, which Intel's list does not name
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        out
    }

    /// The registers of the vector at word `at` of a [`packed`] plane.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn vector<const R: usize>(plane: &[u64], at: usize) -> [__m256i; 2] {
        let v = &plane[at..at + STRIDE];
        // SAFETY: eight readable words, two unaligned loads of four.
        unsafe {
            [
                _mm256_loadu_si256(v.as_ptr().cast()),
                if R == 2 {
                    _mm256_loadu_si256(v.as_ptr().add(4).cast())
                } else {
                    _mm256_setzero_si256()
                },
            ]
        }
    }

    /// `acc + e·v`, lane by lane, over the registers in use.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    fn madd<const R: usize>(acc: &mut [__m256i; 2], v: [__m256i; 2], e: u8) {
        let e = _mm256_set1_epi8(e as i8);
        for r in 0..R {
            acc[r] = _mm256_xor_si256(acc[r], _mm256_gf2p8mul_epi8(v[r], e));
        }
    }

    /// [`Equations::rows`] for `W` words of lanes, the triangles row by row.
    ///
    /// # Safety
    /// The processor has AVX2 and GFNI.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn rows<const W: usize>(eqs: &Equations, x: &Lanes) -> Lanes {
        match regs(W) {
            1 => rows_in::<W, 1>(eqs, x),
            _ => rows_in::<W, 2>(eqs, x),
        }
    }

    /// [`rows`] on `R` registers of lanes.
    #[target_feature(enable = "avx2,gfni")]
    fn rows_in<const W: usize, const R: usize>(eqs: &Equations, x: &Lanes) -> Lanes {
        let (n, m_hat) = (eqs.n, eqs.m_hat);
        let tri = triangle(n);
        let mut out = Lanes::zeroed(eqs.ext, m_hat * n, x.lanes);
        let zero = [_mm256_setzero_si256(); 2];
        match eqs.ext {
            Ext::Gf256 => {
                let c0 = packed::<W>(&x.lo, n);
                for i in 0..m_hat {
                    let a = &eqs.a_lo[i * tri..(i + 1) * tri];
                    for j in 0..n {
                        let row = &a[triangle(j)..triangle(j + 1)];
                        let mut acc = zero;
                        for (k, &e) in row.iter().enumerate() {
                            madd::<R>(&mut acc, vector::<R>(&c0, k * STRIDE), e);
                        }
                        store::<W>(&mut out.lo[(i * n + j) * W..], acc);
                    }
                }
            }
            Ext::Gf65536 => {
                let c0 = packed::<W>(&x.lo, n);
                let c1 = packed::<W>(&x.hi, n);
                let mut c2 = packed::<W>(&x.lo, n);
                for (s, h) in c2.iter_mut().zip(c1.iter()) {
                    // in a general register: a chain of loads, XORs and stores (`XORPS` otherwise)
                    *s = crate::xor::xor_u64(*s, *h);
                }
                for i in 0..m_hat {
                    let at = i * tri..(i + 1) * tri;
                    let (a0, a1, a2) = (
                        &eqs.a_lo[at.clone()],
                        &eqs.a_hi[at.clone()],
                        &eqs.a_third[at],
                    );
                    for j in 0..n {
                        let row = triangle(j)..triangle(j + 1);
                        let (r0, r1, r2) = (&a0[row.clone()], &a1[row.clone()], &a2[row]);
                        let (mut p0, mut p1, mut p2) = (zero, zero, zero);
                        for (k, ((&e0, &e1), &e2)) in r0.iter().zip(r1).zip(r2).enumerate() {
                            madd::<R>(&mut p0, vector::<R>(&c0, k * STRIDE), e0);
                            madd::<R>(&mut p1, vector::<R>(&c1, k * STRIDE), e1);
                            madd::<R>(&mut p2, vector::<R>(&c2, k * STRIDE), e2);
                        }
                        let (mut lo, mut hi) = (zero, zero);
                        for r in 0..R {
                            lo[r] = _mm256_xor_si256(p0[r], times_xi5_gfni(p1[r]));
                            hi[r] = _mm256_xor_si256(p0[r], p2[r]);
                        }
                        let v = (i * n + j) * W;
                        store::<W>(&mut out.lo[v..], lo);
                        store::<W>(&mut out.hi[v..], hi);
                    }
                }
            }
        }
        out
    }

    /// [`super::public_values`] over GF(16) with GFNI. The lift into K is a field embedding, so
    /// `lift(x_j·x_k) = lift(x_j)·lift(x_k)`: those products (`VGF2P8MULB` of the lifted x by
    /// each `lift(x_j)` broadcast), then the lifted `x_j` of `b̂`, are laid out once in the order
    /// of the PRG's stream, each doubled over GF(2¹⁶) (an element of GF(256) times `e0 + e1·ν` is
    /// the products of `e0` and `e1`). Each equation is then one `VGF2P8MULB` and one `VPXOR` per
    /// 32 bytes of its stream, and a fold of the sum's bytes (the even and the odd ones apart
    /// over GF(2¹⁶)). x goes through `VPBROADCASTB`, `VGF2P8MULB`, `VPUNPCKLBW`, `VPUNPCKHBW`,
    /// `VPXOR`, `VEXTRACTI128`, `VPSRLDQ` and `VMOVD`, and loads and stores at public addresses.
    ///
    /// # Safety
    /// The processor has AVX2 and GFNI.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn public_values(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
        let (n, m_hat, ext, base) = (params.n(), params.m_hat(), params.ext(), params.base());
        debug_assert_eq!(base, Base::Gf16);
        let (lambda, kb) = (params.lambda(), params.ext_bytes());
        let tri = triangle(n);
        let len = (tri + n) * kb;
        // whole registers, and room for the stores past the end of the last row
        let padded = len.next_multiple_of(32) + 64;
        let mut lx = wipe::Scratch::zeroed(n.next_multiple_of(32));
        for (k, l) in lx.iter_mut().enumerate().take(n) {
            *l = lift16_rt(base.get(x, k));
        }
        // lz: the stream's layout, row j of the triangle at j(j + 1)/2, then b̂ at tri
        let mut lz = wipe::Scratch::zeroed(padded);
        let place = |lz: &mut [u8], at: usize, p: __m256i| {
            assert!(kb * (at + 32) <= lz.len(), "within the padding");
            // SAFETY: 32 (or, doubled, 64) bytes from byte kb·at, checked above.
            unsafe {
                if kb == 1 {
                    _mm256_storeu_si256(lz.as_mut_ptr().add(at).cast(), p);
                } else {
                    let (a, b) = (_mm256_castsi256_si128(p), _mm256_extracti128_si256::<1>(p));
                    let d = lz.as_mut_ptr().add(2 * at);
                    _mm_storeu_si128(d.cast(), _mm_unpacklo_epi8(a, a));
                    _mm_storeu_si128(d.add(16).cast(), _mm_unpackhi_epi8(a, a));
                    _mm_storeu_si128(d.add(32).cast(), _mm_unpacklo_epi8(b, b));
                    _mm_storeu_si128(d.add(48).cast(), _mm_unpackhi_epi8(b, b));
                }
            }
        };
        let lxv = |c: usize| {
            // SAFETY: lx holds a whole number of registers.
            unsafe { _mm256_loadu_si256(lx[c..c + 32].as_ptr().cast()) }
        };
        // rows in order: a row's stores past its end are overwritten by the next row, the last
        // row's by b̂, whose own by the zeros below
        for j in 0..n {
            let s = _mm256_set1_epi8(lx[j] as i8);
            for c in (0..=j).step_by(32) {
                place(&mut lz, triangle(j) + c, _mm256_gf2p8mul_epi8(lxv(c), s));
            }
        }
        for c in (0..n).step_by(32) {
            place(&mut lz, tri + c, lxv(c));
        }
        lz[len..].fill(0);
        let prg_len = len.div_ceil(lambda) * lambda;
        let mut stream = alloc::vec![0u8; prg_len.max(padded)];
        let mut y = alloc::vec![0u8; m_hat * kb];
        for (i, seed_eq) in equation_seeds(lambda, mseed_eq, m_hat).iter().enumerate() {
            prg_into(seed_eq, &mut stream[..prg_len]);
            let mut acc = _mm256_setzero_si256();
            for (s, z) in stream[..len.next_multiple_of(32)]
                .as_chunks::<32>()
                .0
                .iter()
                .zip(lz.as_chunks::<32>().0)
            {
                // SAFETY: 32 bytes each, unaligned loads.
                let (s, z) = unsafe {
                    (
                        _mm256_loadu_si256(s.as_ptr().cast()),
                        _mm256_loadu_si256(z.as_ptr().cast()),
                    )
                };
                acc = _mm256_xor_si256(acc, _mm256_gf2p8mul_epi8(s, z));
            }
            // `VPXOR` in assembly (`v256::xor128`): LLVM took `VXORPD` for this fold where the
            // target has AVX-512, which Intel's list does not name
            let v = v256::xor128(
                _mm256_castsi256_si128(acc),
                _mm256_extracti128_si256::<1>(acc),
            );
            let v = v256::xor128(v, _mm_srli_si128::<8>(v));
            let v = v256::xor128(v, _mm_srli_si128::<4>(v));
            let v = v256::xor128(v, _mm_srli_si128::<2>(v));
            let e = if kb == 1 {
                v256::xor128(v, _mm_srli_si128::<1>(v))
            } else {
                v
            };
            // `VMOVD` in assembly (LLVM took `VEXTRACTPS`, or `VMOVW` of AVX-512 FP16)
            let w = v256::cvtsi128_si32(e) as u16;
            ext.set(&mut y, i, if kb == 1 { w & 0xff } else { w });
        }
        y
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
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if params.base() == Base::Gf16
        && let Some(_proof) = crate::x86::proof::Gfni::detect()
    {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        return unsafe { gfni::public_values(params, mseed_eq, x) };
    }
    public_values_masked(params, mseed_eq, x)
}

/// [`public_values`] by the planes of masks of [`keygen_masks`].
#[cfg(not(quadric_mqom_memory = "low"))]
fn public_values_masked(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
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
        bit_masks(m, &xs, c);
    }
    let mut xr = wipe::Scratch::zeroed(bits * n);
    xr[..n].copy_from_slice(&xs[..]);
    for c in 1..bits {
        let (done, next) = xr.split_at_mut(c * n);
        for (r, &v) in next[..n].iter_mut().zip(&done[(c - 1) * n..]) {
            // v·ρ = (v << 1) mod x⁴ + x + 1
            // through a barrier where the target has AVX but not AVX2 (`VANDPS`, `VXORPS`)
            *r =
                crate::barrier::opaque_avx1_u8(((v << 1) & 0xf) ^ (0u8.wrapping_sub(v >> 3) & 0x3));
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
                    *o = crate::barrier::opaque_avx1_u8(m & v);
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
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let (out, m) = {
        let (chunks, rest) = m.as_chunks::<16>();
        let (head, tail) = out.split_at_mut(32 * chunks.len());
        for (o, s) in head.as_chunks_mut::<32>().0.iter_mut().zip(chunks) {
            double16(o, s);
        }
        (tail, rest)
    };
    for (o, &v) in out.as_chunks_mut::<2>().0.iter_mut().zip(m) {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        ))]
        let v = crate::barrier::opaque(u64::from(v)) as u8;
        *o = [v, v];
    }
}

/// Sixteen bytes doubled into 32 (`b_0, b_0, b_1, b_1, …`) by `PUNPCKLBW` and `PUNPCKHBW` in
/// assembly ([`crate::x86::v128`]): with AVX-512 VBMI LLVM took `VPERMB` for the loops of
/// [`double_masks`] and `spread_masks`, which Intel's list does not name.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(always)]
fn double16(out: &mut [u8; 32], m: &[u8; 16]) {
    use crate::x86::v128;
    use core::arch::x86_64::{_mm_loadu_si128, _mm_storeu_si128};
    // SAFETY: sixteen bytes read and 32 written, unaligned loads and stores, SSE2 in the target.
    unsafe {
        let v = _mm_loadu_si128(m.as_ptr().cast());
        _mm_storeu_si128(out.as_mut_ptr().cast(), v128::unpacklo_epi8(v, v));
        _mm_storeu_si128(out.as_mut_ptr().add(16).cast(), v128::unpackhi_epi8(v, v));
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

/// The masks of bit `c` of the bytes `v` into `out` (`0 − ((v >> c) & 1)`, the same length). On
/// x86-64 eight bytes a word in a general register (`SHR`, `AND`, `SHL`, `SUB`): with AVX-512
/// VBMI LLVM built the mask of the byte shift by `VPERMB`, which Intel's list of
/// data-operand-independent-timing instructions does not name (on constants there, but the audit
/// would have to take that on trust).
#[inline(always)]
fn bit_masks(out: &mut [u8], v: &[u8], c: usize) {
    debug_assert_eq!(out.len(), v.len());
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "x86"
    ))]
    let (out, v) = {
        let (ow, ot) = out.as_chunks_mut::<8>();
        let (vw, vt) = v.as_chunks::<8>();
        for (o, w) in ow.iter_mut().zip(vw) {
            let x = (crate::barrier::opaque(u64::from_le_bytes(*w)) >> c) & 0x0101_0101_0101_0101;
            // each byte 0 or 1 into 0 or 0xff, without borrows between bytes
            *o = (x << 8).wrapping_sub(x).to_le_bytes();
        }
        (ot, vt)
    };
    let one = crate::barrier::mask8(1);
    for (o, &z) in out.iter_mut().zip(v) {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        ))]
        let z = crate::barrier::opaque(u64::from(z)) as u8;
        *o = 0u8.wrapping_sub((z >> c) & one);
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
        bit_masks(&mut out[..v.len()], v, b);
    } else {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let (out, v) = {
            let (chunks, rest) = v.as_chunks::<16>();
            let (head, tail) = out.split_at_mut(32 * chunks.len());
            for (o, s) in head.as_chunks_mut::<32>().0.iter_mut().zip(chunks) {
                let mut m = [0u8; 16];
                bit_masks(&mut m, s, b);
                double16(o, &m);
            }
            (tail, rest)
        };
        let one = crate::barrier::mask8(1);
        for (o, &z) in out.as_chunks_mut::<2>().0.iter_mut().zip(v) {
            let m = 0u8.wrapping_sub((z >> b) & one);
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                target_arch = "x86"
            ))]
            let m = crate::barrier::opaque(u64::from(m)) as u8;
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
        // on x86-64 with AVX2 thirty-two bytes a step ([`fold_avx2`], for streams of four chunks
        // and more: the low-memory mode folds single chunks, which its set-up would slow), else
        // sixteen by `PAND` and `PXOR` in assembly (`crate::x86::v128`): a chain of loads, ANDs
        // and XORs, which the compiler may give `ANDPS` and `XORPS`
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let acc: [[u64; 2]; P] = if chunks >= 4
            && let Some(_proof) = crate::x86::proof::Avx2::detect()
        {
            // SAFETY: the processor has AVX2: `_proof` is the proof.
            unsafe { fold_avx2::<P>(stream, planes, chunks) }
        } else {
            use crate::x86::v128;
            use core::arch::x86_64::{_mm_loadu_si128, _mm_setzero_si128, _mm_storeu_si128};
            // the planes' chunks, so that the loop indexes arrays of the stream's length
            let pl: [&[[u8; 16]]; P] =
                core::array::from_fn(|p| planes[p * chunks * 16..][..chunks * 16].as_chunks().0);
            // SAFETY: SSE2 is in the target (the cfg), loads of sixteen bytes within the slices.
            unsafe {
                let mut acc = [_mm_setzero_si128(); P];
                for (c, s) in stream.as_chunks::<16>().0.iter().enumerate() {
                    let s = _mm_loadu_si128(s.as_ptr().cast());
                    for (a, m) in acc.iter_mut().zip(&pl) {
                        *a = v128::xor(*a, v128::and(s, _mm_loadu_si128(m[c].as_ptr().cast())));
                    }
                }
                acc.map(|a| {
                    let mut w = [0u64; 2];
                    _mm_storeu_si128(w.as_mut_ptr().cast(), a);
                    w
                })
            }
        };
        // elsewhere by words, on x86 in general registers: LLVM vectorized this loop with SSE2's
        // `SHUFPS`, `MOVLHPS` and `UNPCKHPD`, outside Intel's list
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let acc = {
            let mut acc = [[0u64; 2]; P];
            let word = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("eight bytes"));
            #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
            let word = |b: &[u8]| crate::barrier::opaque(word(b));
            for (c, s) in stream.as_chunks::<16>().0.iter().enumerate() {
                let (s0, s1) = (word(&s[..8]), word(&s[8..]));
                for (p, a) in acc.iter_mut().enumerate() {
                    let m = &planes[(p * chunks + c) * 16..][..16];
                    a[0] ^= s0 & word(&m[..8]);
                    a[1] ^= s1 & word(&m[8..]);
                }
            }
            acc
        };
        // the element of each sum, its 16 bits (one byte over GF(256)) at bits 16p of a word, times
        // `lift(ρᵖ)` in both bytes of the same place: the eight products of GF(256) of one word
        // ([`mul_word_rt`], under the masks of the bits of the elements, in general registers on
        // x86), then the four places folded. One product of a word replaces the eight of
        // `mul8_rt`, each of eight steps in general registers, that a pass had taken for its four
        // sums (1.4 to 3.2 % of the instructions of the low-memory mode's key generation at level
        // 1 against 0.1.5, whose product LLVM had vectorized with instructions outside Intel's
        // list).
        let mut es = 0u64;
        for (p, a) in acc.iter().enumerate() {
            // the XOR of the 2-byte (or 1-byte) elements of the sixteen bytes, in a general
            // register on x86-64 (LLVM took `UNPCKHPD` and `SHUFPS` there, not on Intel's list)
            let w = crate::xor::xor_u64(a[0], a[1]);
            let w = w ^ (w >> 32);
            let w = w ^ (w >> 16);
            let e = if kb == 1 {
                u64::from((w ^ (w >> 8)) as u8)
            } else {
                u64::from(w as u16)
            };
            es |= e << (16 * p);
        }
        let prod = crate::field::mul_word_rt(LIFT_WORD, es);
        let prod = prod ^ (prod >> 32);
        (prod ^ (prod >> 16)) as u16
    }
}

/// [`LIFT_BASIS`] for [`fold_masked`]: `lift(ρᵖ)` in both bytes of bits 16p to 16p + 15 (not on
/// little-endian AArch64 with NEON, whose fold multiplies on NEON).
#[cfg(not(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
)))]
const LIFT_WORD: u64 = {
    let mut w = 0u64;
    let mut p = 0;
    while p < 4 {
        w |= (LIFT_BASIS[p] as u64 * 0x0101) << (16 * p);
        p += 1;
    }
    w
};

/// The sums of [`fold_masked`] on AVX2, `Σ_c (plane_p[c] & stream[c])` for each plane `p` as two
/// words: thirty-two bytes a step by `VPAND` and `VPXOR` in assembly (`crate::x86::v256`, which the
/// compiler would otherwise give `VANDPS` and `VXORPS`, outside Intel's list), an odd last chunk by
/// 64-bit words in general registers ([`crate::barrier::opaque`]), the halves of each sum added
/// there too. The SSE2 loop, sixteen bytes a step with one sum a plane, had made key generation
/// over GF(2) slower than 0.1.5's, whose loop the compiler vectorized.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn fold_avx2<const P: usize>(stream: &[u8], planes: &[u8], chunks: usize) -> [[u64; 2]; P] {
    use crate::barrier::opaque;
    use crate::x86::v256;
    use core::arch::x86_64::{
        __m256i, _mm256_loadu_si256, _mm256_setzero_si256, _mm256_storeu_si256,
    };
    let pairs = chunks / 2;
    let stream = &stream[..16 * chunks];
    let pl: [&[u8]; P] = core::array::from_fn(|p| &planes[p * chunks * 16..][..chunks * 16]);
    let mut acc: [__m256i; P] = [_mm256_setzero_si256(); P];
    for (c, s) in stream.as_chunks::<32>().0[..pairs].iter().enumerate() {
        // SAFETY: loads of thirty-two bytes within the slices (`c < pairs`).
        let s = unsafe { _mm256_loadu_si256(s.as_ptr().cast()) };
        for (a, m) in acc.iter_mut().zip(&pl) {
            let m = m[32 * c..].first_chunk().expect("32 bytes");
            *a = v256::xor(*a, v256::and_load(s, m));
        }
    }
    let word = |b: &[u8]| opaque(u64::from_le_bytes(b.try_into().expect("eight bytes")));
    core::array::from_fn(|p| {
        let mut w = [0u64; 4];
        // SAFETY: a store of thirty-two bytes.
        unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), acc[p]) };
        let mut sum = [opaque(w[0]) ^ w[2], opaque(w[1]) ^ w[3]];
        if chunks % 2 == 1 {
            let (s, m) = (&stream[16 * pairs * 2..], &pl[p][16 * pairs * 2..]);
            sum[0] = opaque(sum[0] ^ (word(&s[..8]) & word(&m[..8])));
            sum[1] = opaque(sum[1] ^ (word(&s[8..16]) & word(&m[8..16])));
        }
        sum
    })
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
            t[0][v] = crate::field::mul8(l, v as u8);
            t[1][v] = crate::field::mul8(l, (v as u8) << 4);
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

/// `t ⊕= a` for W words of a running sum of multiples (products of secrets), a chain of loads, XORs
/// and stores, which the compiler may give the floating-point `XORPS`, outside Intel's list: on
/// x86-64 two words a step by `PXOR` in assembly (`crate::x86::v128`), an odd last word in a
/// general register ([`crate::barrier::opaque`]), on x86 every word in general registers, and
/// elsewhere the plain loop.
#[inline(always)]
fn add_words<const W: usize>(t: &mut [u64; W], a: &[u64; W]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        use crate::x86::v128;
        use core::arch::x86_64::{_mm_loadu_si128, _mm_storeu_si128};
        let mut w = 0;
        while w + 2 <= W {
            // SAFETY: SSE2 is in the target, two words read and written within the arrays.
            unsafe {
                let x = _mm_loadu_si128(t.as_ptr().add(w).cast());
                let y = _mm_loadu_si128(a.as_ptr().add(w).cast());
                _mm_storeu_si128(t.as_mut_ptr().add(w).cast(), v128::xor(x, y));
            }
            w += 2;
        }
        if W % 2 == 1 {
            t[W - 1] ^= crate::barrier::opaque(a[W - 1]);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    for w in 0..W {
        t[w] ^= crate::barrier::opaque(a[w]);
    }
}

/// [`add_words`] of two terms, `t ⊕= a ⊕ b` (x86: elsewhere the callers keep their loop of before,
/// so that the code of other targets stays the same).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[inline(always)]
fn add_words2<const W: usize>(t: &mut [u64; W], a: &[u64; W], b: &[u64; W]) {
    add_words(t, a);
    add_words(t, b);
}

/// `v·X` for every byte `v`, into `out` (256 rows of W words): the multiples by the powers of ξ
/// by doubling, then the 256 sums in Gray-code order, a running sum to which step `i` adds
/// `ξᵇ·X` for the bit `b` that changes (the trailing zeros of `i`), so that no row is read back.
/// The order of the stores depends on `i` alone.
#[cfg(not(quadric_mqom_memory = "low"))]
fn multiples<const W: usize>(x: &[u64; W], out: &mut [[u64; W]]) {
    // on x86-64 and x86 the words in general registers (`crate::barrier::opaque`): on x86 LLVM
    // vectorized them with SSE2's `SHUFPS` and `MOVLHPS`, outside Intel's list
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let step = |w: u64| crate::barrier::opaque(xtime_word(crate::barrier::opaque(w)));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    let step = crate::field::xtime_word_rt;
    let mut powers = [*x; 8];
    for b in 1..8 {
        powers[b] = powers[b - 1].map(step);
    }
    let mut sum = [0u64; W];
    out[0] = sum;
    for i in 1..256usize {
        let p = &powers[i.trailing_zeros() as usize];
        // on x86-64 and x86 by `PXOR` in assembly or in general registers ([`add_words`])
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        add_words(&mut sum, p);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        for w in 0..W {
            sum[w] ^= p[w];
        }
        out[i ^ (i >> 1)] = sum;
    }
}

/// The multiples of `X` by halves of a byte: `v·X` into `out[v]` and `(v·ξ⁴)·X` into
/// `out[16 + v]` for every nibble `v`, so that a byte `a` adds `out[a & 15]` and
/// `out[16 + (a >> 4)]`, whose sum is `a·X`. The powers `ξᵇ·X` by doubling, then each half's 16
/// sums in Gray-code order, as the default build's `multiples` forms its 256. For the passes of
/// the low-memory mode, which meet each row with the entries of a few equations only: 32 rows to
/// form instead of 256, for two to add an entry instead of one. Not inlined: a function of its
/// own in every build, which the instruction audit requires of it (`tools/doit`).
#[cfg(quadric_mqom_memory = "low")]
#[inline(never)]
fn nibble_multiples<const W: usize>(x: &[u64; W], out: &mut [[u64; W]; 32]) {
    // on x86-64 and x86 the words in general registers, as in `multiples`, and on AArch64 too
    // (`crate::barrier::opaque_a64`): LLVM vectorized the doublings there, the words moved into
    // vector registers by `FMOV` (general), outside DIT
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let step = |w: u64| crate::barrier::opaque(xtime_word(crate::barrier::opaque(w)));
    #[cfg(target_arch = "aarch64")]
    let step = |w: u64| {
        crate::barrier::opaque_a64(crate::field::xtime_word_rt(crate::barrier::opaque_a64(w)))
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    let step = crate::field::xtime_word_rt;
    let mut powers = [*x; 8];
    for b in 1..8 {
        powers[b] = powers[b - 1].map(step);
    }
    let (halves, _) = out.as_chunks_mut::<16>();
    for (half, high) in halves.iter_mut().zip([&powers[..4], &powers[4..]]) {
        let mut sum = [0u64; W];
        half[0] = sum;
        for i in 1..16usize {
            add_words(&mut sum, &high[i.trailing_zeros() as usize]);
            #[cfg(target_arch = "aarch64")]
            {
                sum = sum.map(crate::barrier::opaque_a64);
            }
            half[i ^ (i >> 1)] = sum;
        }
    }
}

/// The bytes that the tables of [`nibble_multiples`] (32 rows of `words` words) save in a pass of
/// [`transposed_products`] against the 256 rows of multiples that 0.1.7's passes formed: one table
/// over GF(256), three over GF(2¹⁶), none where GFNI serves, which forms no table.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn table_room_saved(ext: Ext, words: usize) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::x86::proof::Gfni::detect().is_some() {
        return 0;
    }
    let tables = match ext {
        Ext::Gf256 => 1,
        Ext::Gf65536 => 3,
    };
    tables * (256 - 32) * words * 8
}

/// The row of [`nibble_multiples`] for the low half of `a` and the one for its high half.
#[cfg(quadric_mqom_memory = "low")]
#[inline(always)]
fn nibbles<const W: usize>(table: &[[u64; W]; 32], a: u8) -> (&[u64; W], &[u64; W]) {
    (
        &table[usize::from(a & 15)],
        &table[16 + usize::from(a >> 4)],
    )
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
        let mut out = Self::zeroed(ext, values.len(), lanes);
        for (v, &x) in values.iter().enumerate() {
            let (lo, hi) = out.both_mut_any(v);
            // on 32-bit Arm without a product (`crate::field::splat_byte_rt`)
            lo.fill(crate::field::splat_byte_rt(x as u8));
            hi.fill(crate::field::splat_byte_rt((x >> 8) as u8));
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
/// row `j` meets the multiples of `X_j` by the 16 values of each half of a byte, formed once for
/// every equation of the pass ([`nibble_multiples`]), each public entry selecting two of them into
/// its column's sum, as `Equations::rows` does with the 256 multiples of `X_k` down a column (a
/// pass meets each row with the entries of a few equations, where the default build meets each
/// column with those of all of them). The quadratic and bilinear forms of the PIOP then come out
/// the same with the roles of rows and columns exchanged: `Σ_j Y_j·(Σ_{k ≤ j} Â[j][k]·X_k) = Σ_k
/// X_k·acc'[k]` with `acc'` the sums of `Y`. No branch and no address depends on `x`, only on the
/// public entries.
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
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Some(_proof) = crate::x86::proof::Gfni::detect() {
        // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
        unsafe {
            match x.words {
                1 => gfni_low::transposed::<1>(ext, n, streams, x, accs, bs),
                2 => gfni_low::transposed::<2>(ext, n, streams, x, accs, bs),
                3 => gfni_low::transposed::<3>(ext, n, streams, x, accs, bs),
                4 => gfni_low::transposed::<4>(ext, n, streams, x, accs, bs),
                5 => gfni_low::transposed::<5>(ext, n, streams, x, accs, bs),
                6 => gfni_low::transposed::<6>(ext, n, streams, x, accs, bs),
                _ => unreachable!("at most 48 lanes"),
            }
        }
        return;
    }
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

/// [`transposed_products`] with GFNI: no table of multiples, each public entry `a` of row `j`,
/// broadcast to every lane, multiplies `X_j` by `VGF2P8MULB` into its column's sum. Over GF(2¹⁶)
/// four products an entry, `a0·c0 + (ξ⁵a1)·c1` and `a0·c1 + a1·(c0 + c1)`, the sums staying in
/// their final form. The lanes (secret in signing) go through loads and stores at public
/// addresses, `VGF2P8MULB` and `VPXOR` only. The memory is that of the table version or less.
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse2",
    quadric_mqom_memory = "low"
))]
mod gfni_low {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::arch::x86_64::{
        __m256i, _mm256_gf2p8mul_epi8, _mm256_set1_epi8, _mm256_setzero_si256, _mm256_xor_si256,
    };

    use super::{EquationStream, Lanes, times_xi5_word};
    use crate::field::avx2::{load, regs, store};
    use crate::params::Ext;

    /// `acc + e·v`, lane by lane, over the registers in use.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    fn madd(acc: [__m256i; 2], v: [__m256i; 2], e: u8, r: usize) -> [__m256i; 2] {
        let e = _mm256_set1_epi8(e as i8);
        let mut out = acc;
        for k in 0..r {
            out[k] = _mm256_xor_si256(acc[k], _mm256_gf2p8mul_epi8(v[k], e));
        }
        out
    }

    /// [`super::transposed_products`] for `W` words of lanes.
    ///
    /// # Safety
    /// The processor has AVX2 and GFNI.
    #[target_feature(enable = "avx2,gfni")]
    pub(super) unsafe fn transposed<const W: usize>(
        ext: Ext,
        n: usize,
        streams: &mut [EquationStream],
        x: &Lanes,
        accs: &mut [Lanes],
        bs: &mut [Vec<u16>],
    ) {
        let r = regs(W);
        let wide = ext == Ext::Gf65536;
        let kb = if wide { 2 } else { 1 };
        let mut row = vec![0u8; n * kb];
        // ξ⁵·e1 of a row's entries over GF(2¹⁶), public
        let mut hi5 = vec![0u8; if wide { n.next_multiple_of(8) } else { 0 }];
        let zero = [_mm256_setzero_si256(); 2];
        for j in 0..n {
            let c0 = load::<W>(&x.lo[j * W..]);
            let (c1, c2) = if wide {
                let c1 = load::<W>(&x.hi[j * W..]);
                (
                    c1,
                    [
                        _mm256_xor_si256(c0[0], c1[0]),
                        _mm256_xor_si256(c0[1], c1[1]),
                    ],
                )
            } else {
                (zero, zero)
            };
            for (stream, acc) in streams.iter_mut().zip(accs.iter_mut()) {
                debug_assert_eq!(acc.words, W);
                let entries = &mut row[..(j + 1) * kb];
                stream.read(entries);
                if wide {
                    let (pairs, _) = entries.as_chunks::<2>();
                    for (h, &[_, a1]) in hi5.iter_mut().zip(pairs) {
                        *h = a1;
                    }
                    for word in hi5[..(j + 1).next_multiple_of(8)].as_chunks_mut::<8>().0 {
                        *word = times_xi5_word(u64::from_le_bytes(*word)).to_le_bytes();
                    }
                    for (k, (&[a0, a1], &a15)) in pairs.iter().zip(hi5.iter()).enumerate() {
                        let (lo, hi) = (&mut acc.lo[k * W..], &mut acc.hi[k * W..]);
                        let t_lo = madd(madd(load::<W>(lo), c0, a0, r), c1, a15, r);
                        let t_hi = madd(madd(load::<W>(hi), c1, a0, r), c2, a1, r);
                        store::<W>(lo, t_lo);
                        store::<W>(hi, t_hi);
                    }
                } else {
                    for (k, &a) in entries.iter().enumerate() {
                        let lo = &mut acc.lo[k * W..];
                        store::<W>(lo, madd(load::<W>(lo), c0, a, r));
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
}

/// The tables of the high bytes and of the sums of the two bytes of the multiples of GF(2¹⁶), as
/// arrays of 256.
#[cfg(quadric_mqom_memory = "low")]
type WideTables<'a, const W: usize> = (&'a mut [[u64; W]; 32], &'a mut [[u64; W]; 32]);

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
    let tables = if wide { 32 } else { 0 };
    // the tables of multiples by nibbles ([`nibble_multiples`]) as arrays of 32, so that a byte
    // selects its two rows without a bounds check, the two of GF(2¹⁶) empty over GF(256)
    let mut mul_store = wipe::SecretVec::from_vec(vec![[0u64; W]; 32]);
    let mut hi_store = wipe::SecretVec::from_vec(vec![[0u64; W]; tables]);
    let mut sum_store = wipe::SecretVec::from_vec(vec![[0u64; W]; tables]);
    let mul: &mut [[u64; W]; 32] = (&mut mul_store[..]).try_into().expect("32 multiples");
    let mut wide_tables: Option<WideTables<'_, W>> = if wide {
        Some((
            (&mut hi_store[..]).try_into().expect("32 multiples"),
            (&mut sum_store[..]).try_into().expect("32 multiples"),
        ))
    } else {
        None
    };
    let word = |v: &[u64], k: usize| *v[k * W..].first_chunk::<W>().unwrap();
    for j in 0..n {
        let lo = word(&x.lo, j);
        nibble_multiples::<W>(&lo, mul);
        if let Some((mul_hi, mul_sum)) = wide_tables.as_mut() {
            let hi = word(&x.hi, j);
            let sum: [u64; W] = core::array::from_fn(|w| crate::xor::xor_u64(lo[w], hi[w]));
            nibble_multiples::<W>(&hi, mul_hi);
            nibble_multiples::<W>(&sum, mul_sum);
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
                    let ((m0, n0), (m15, n15)) = (nibbles(mul, a0), nibbles(mul_hi, a15));
                    let ((h0, g0), (s1, r1)) = (nibbles(mul_hi, a0), nibbles(mul_sum, a1));
                    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                    {
                        add_words2(t_lo, m0, n0);
                        add_words2(t_lo, m15, n15);
                        add_words2(t_hi, h0, g0);
                        add_words2(t_hi, s1, r1);
                    }
                    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
                    for w in 0..W {
                        t_lo[w] ^= m0[w] ^ n0[w] ^ m15[w] ^ n15[w];
                        t_hi[w] ^= h0[w] ^ g0[w] ^ s1[w] ^ r1[w];
                    }
                }
            } else {
                for (t, &a) in acc_lo[..=j].iter_mut().zip(entries.iter()) {
                    let (m, n) = nibbles(mul, a);
                    add_words(t, m);
                    add_words(t, n);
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
/// low-memory mode, which reads each equation from its PRG a chunk of the stream at a time
/// ([`Prg`], [`stream_chunk`]) and never holds more of it, as the package's memory-efficient key
/// generation (`MEMORY_EFFICIENT_KEYGEN`) does. Over the stream `s` of an equation (row `j` of the
/// triangle with its `j + 1` first entries, then `b̂_i`), `ŷ_i = Σ_p lift(z_p)·s_p`, with
/// `z_p = x_j·x_k` at entry `k` of row `j` and `z_p = x_j` at entry `j` of `b̂_i`, and
/// `lift(z) = Σ_b z_b·lift(ρᵇ)` by the bits `z_b` of `z` (`z` itself over GF(2)):
/// `ŷ_i = Σ_b lift(ρᵇ)·Σ_p (z_b(p) ? s_p : 0)`, ANDs of the stream with planes of masks and XORs,
/// folded into one element at the end ([`fold_masked`]), as in the default build, which keeps
/// those planes for a whole triangle. A chunk ends where its bytes do, within a row or at its end
/// ([`RowCursor`]): every read of a stream but its last is whole blocks of the cipher and whole
/// steps of its widest code, so that no bytes of a block wait for the next read and a stream
/// meets one short step of the cipher at most.
///
/// Over GF(16) the planes of a chunk ([`KeygenX::planes_at`]) serve the equations of a pass
/// ([`KEYGEN_PASS`] at most, the passes as even as they divide), whose PRGs advance side by side:
/// the masks of a row are formed once a pass, and each equation is ANDs and XORs over its stream,
/// sixteen or 32 bytes a step ([`KeygenX::accumulate`]), where 0.1.8 took sixteen masked sums of
/// each row of each equation. The planes of `b̂` are formed once and copied into the chunks. With
/// GFNI (x86-64) a single plane, `lift(x_j)·lift(x_k)`, serves by `VGF2P8MULB`, as in the default
/// build. Over GF(2) a row meets a single plane and a single masked sum, and the equations go one
/// at a time, each row against the masks of the `x_k` and then under that of `x_j` ([`RowsGf2`]),
/// as in 0.1.8: there the planes of the products, with four equations a pass, took 1.01 to 1.07
/// times as long on an AMD EPYC of the Milan generation. No branch and no address depends on x.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn public_values(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
    match params.base() {
        Base::Gf2 => public_values_gf2(params, mseed_eq, x),
        Base::Gf16 => public_values_gf16(Kernel::of(), params, mseed_eq, x),
    }
}

/// [`public_values`] over GF(16) by the kernel `kernel`, which the processor has.
#[cfg(quadric_mqom_memory = "low")]
fn public_values_gf16(kernel: Kernel, params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
    let (n, ext, kb) = (params.n(), params.ext(), params.ext_bytes());
    let (lambda, m_hat) = (params.lambda(), params.m_hat());
    debug_assert_eq!(n % 16, 0, "n is a multiple of 16");
    debug_assert_eq!(params.base(), Base::Gf16);
    let keys = KeygenX::new(kernel, n, kb, x);
    let (chunk, total) = (stream_chunk(lambda), stream_bytes(n, kb));
    // a plane: a chunk's bytes, then 32 zeros, into which the last register of its last part may
    // store and which the last register of the stream reads
    let stride = chunk + 32;
    let mut planes = wipe::Scratch::zeroed(keys.planes * stride);
    // the stream of a chunk, then the rest of its last block of the PRG (λ is 32 bytes at most)
    let mut group = vec![0u8; stride];
    let mut y = vec![0u8; m_hat * kb];
    // the fewest passes of at most KEYGEN_PASS equations, as even as they divide
    let pass = m_hat.div_ceil(m_hat.div_ceil(KEYGEN_PASS));
    // the sums of each equation of a pass, secret
    let mut sums = wipe::SecretVec::from_vec(vec![[[0u8; 16]; 4]; pass]);
    let mut first = 0;
    while first < m_hat {
        let count = (m_hat - first).min(pass);
        let seeds = equation_seeds_from(lambda, mseed_eq, first, count);
        let mut prgs: Vec<Prg> = seeds.iter().map(|seed| Prg::new(seed)).collect();
        sums.fill([[0; 16]; 4]);
        let (mut at, mut start) = (RowCursor::START, 0);
        while start < total {
            let len = chunk.min(total - start);
            at = keys.planes_at(at, len, &mut planes, stride);
            for (prg, s) in prgs.iter_mut().zip(sums.iter_mut()) {
                prg.read(&mut group, len);
                keys.accumulate(&group, len, &planes, stride, s);
            }
            start += len;
        }
        for (i, s) in (first..).zip(sums.iter()) {
            ext.set(&mut y, i, keys.fold(s));
        }
        first += count;
    }
    y
}

/// [`public_values`] over GF(2): the equations one at a time, the seeds four at a time, as the
/// XOF derives them at once (AVX2, or twice two with the SHA-3 instructions of AArch64), each
/// equation's rows against the plane of the masks of the `x_k` ([`RowsGf2::value`]). The plane
/// and the chunk take under 3 KiB.
#[cfg(quadric_mqom_memory = "low")]
fn public_values_gf2(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
    let (n, ext, base, kb) = (params.n(), params.ext(), params.base(), params.ext_bytes());
    debug_assert_eq!(n % 16, 0, "n is a multiple of 16");
    debug_assert_eq!(base, Base::Gf2);
    // the plane of the masks of the x_k, whose byte j·kb is the mask of x_j that row j takes: the
    // masks themselves are not kept
    let plane = {
        // xm[k] the mask of x_k, computed over arrays as in the default build, so that a row
        // broadcasts masks loaded from memory
        let xm = {
            let mut xs = wipe::Scratch::zeroed(n);
            for (k, v) in xs.iter_mut().enumerate() {
                *v = base.get(x, k);
            }
            let mut xm = wipe::Scratch::zeroed(n);
            bit_masks(&mut xm, &xs, 0);
            xm
        };
        row_plane(&xm, kb)
    };
    let (lambda, m_hat) = (params.lambda(), params.m_hat());
    let rows = RowsGf2 {
        n,
        kb,
        chunk: stream_chunk(lambda),
        plane: &plane,
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        avx2: crate::x86::proof::Avx2::detect(),
    };
    // the bytes past a chunk: the rest of its last block of the PRG (under λ), and the last
    // sixteen or 32 bytes of a part of a row loaded whole
    let mut group = vec![0u8; rows.chunk + 32];
    let mut y = vec![0u8; m_hat * kb];
    for first in (0..m_hat).step_by(4) {
        let seeds = equation_seeds_from(lambda, mseed_eq, first, (m_hat - first).min(4));
        for (i, seed) in (first..).zip(&seeds) {
            let mut prg = Prg::new(seed);
            ext.set(&mut y, i, rows.value(&mut prg, &mut group));
        }
    }
    y
}

/// The plane of the masks of x over the bytes of a row, for [`RowsGf2`]: the `kb` bytes of element
/// `k` all the mask of `x_k` (`xm[k]`), then zeros up to a multiple of 32 bytes and 32 more, which
/// the last register of a part of a row reads, wherever in the row the part starts. Secret masks at
/// public places.
#[cfg(quadric_mqom_memory = "low")]
fn row_plane(xm: &[u8], kb: usize) -> wipe::Scratch {
    let width = xm.len() * kb;
    let mut plane = wipe::Scratch::zeroed(width.next_multiple_of(32) + 32);
    for (k, &v) in xm.iter().enumerate() {
        for p in kb * k..kb * (k + 1) {
            plane[p] = v;
        }
    }
    plane
}

/// A place in the stream of an equation of the low-memory key generation: byte `c` of row `j` of
/// the triangle (`(j + 1)·kb` bytes), or with `j = n` byte `c` of `b̂_i` (`n·kb` bytes), which
/// follows the triangle. Public: it depends on n, the field and the chunks alone.
#[cfg(quadric_mqom_memory = "low")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RowCursor {
    j: usize,
    c: usize,
}

#[cfg(quadric_mqom_memory = "low")]
impl RowCursor {
    /// The start of a stream.
    const START: Self = Self { j: 0, c: 0 };

    /// The place `take` bytes on within row `j`, of `row` bytes: the next row's start where they
    /// end it.
    fn after(self, take: usize, row: usize) -> Self {
        if self.c + take == row {
            Self {
                j: self.j + 1,
                c: 0,
            }
        } else {
            Self {
                j: self.j,
                c: self.c + take,
            }
        }
    }
}

/// The bytes of the stream of an equation: the rows of its triangle, then `b̂_i`.
#[cfg(quadric_mqom_memory = "low")]
const fn stream_bytes(n: usize, kb: usize) -> usize {
    (n * (n + 1) / 2 + n) * kb
}

/// The bytes of the stream of an equation that the low-memory key generation reads from its PRG
/// at once ([`Prg::read`]), wherever rows start and end: whole blocks of λ bytes and whole steps of
/// the cipher's widest code, 64 blocks of AES-128 (two steps of VAES on 512-bit registers, four on
/// 256-bit ones), 40 blocks of 24 bytes and 32 of 32 bytes (five and four steps of eight blocks of
/// Rijndael-256), so that only the last read of a stream ends within a block or a step. A chunk
/// takes the buffer and the planes of the 1 KiB groups of rows that 0.2.0 read, or less.
#[cfg(quadric_mqom_memory = "low")]
const fn stream_chunk(lambda: usize) -> usize {
    if lambda == 24 { 960 } else { 1024 }
}

/// [`Prg::read`] drops the rest of a block that a read ends within, which only the last read of a
/// stream may do: a chunk that is not whole blocks of λ bytes fails to compile here, where it
/// would shift the stream of every equation and fail only the known answers.
#[cfg(quadric_mqom_memory = "low")]
const _: () = assert!(
    stream_chunk(16).is_multiple_of(16)
        && stream_chunk(24).is_multiple_of(24)
        && stream_chunk(32).is_multiple_of(32),
    "a chunk of whole blocks of λ bytes"
);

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

/// `PRG(seed_eq[i], …)` (Algorithm 36) of one packed equation for the low-memory key generation,
/// read a chunk at a time ([`stream_chunk`]): the counter blocks encrypted in the chunk's buffer,
/// one call of the cipher a chunk. Public.
#[cfg(quadric_mqom_memory = "low")]
struct Prg {
    cipher: Cipher,
    /// The counter of the next block.
    block: u64,
}

#[cfg(quadric_mqom_memory = "low")]
impl Prg {
    fn new(seed: &[u8]) -> Self {
        Self {
            cipher: Cipher::new(seed),
            block: 0,
        }
    }

    /// The next `len` bytes of the stream into `buf[..len]`, whose bytes up to `len + λ − 1` serve
    /// to encrypt the last block whole. Only the last read of a stream may end within a block:
    /// the next read starts at the next block.
    fn read(&mut self, buf: &mut [u8], len: usize) {
        let end = len.next_multiple_of(self.cipher.lambda());
        encrypt_counters(&self.cipher, &mut self.block, &mut buf[..end]);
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

/// The equations of a pass of the low-memory key generation over GF(16) at most, whose PRGs advance
/// side by side and share the planes of each chunk of their streams ([`public_values`]): each
/// takes a [`Prg`] (528 bytes on x86-64 and AArch64) and its sums (64), and more of them form the
/// planes fewer times. With 16, key generation over GF(16) takes 13.9 to 17.3 KiB of heap with NEON
/// and AVX2 (14.5 to 18.1 with the words of 64 bits), under the 24.5 KiB and more that the mode's
/// signing takes (README).
#[cfg(quadric_mqom_memory = "low")]
const KEYGEN_PASS: usize = 16;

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
/// in its last chunk of 32 (`RowsGf2::sums_avx2`).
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

/// The masks of x that one equation of the low-memory key generation over GF(2) meets, `n`
/// unknowns and `kb` bytes an element.
#[cfg(quadric_mqom_memory = "low")]
struct RowsGf2<'a> {
    n: usize,
    kb: usize,
    /// The bytes of a chunk of the stream ([`stream_chunk`]).
    chunk: usize,
    /// The plane of [`row_plane`], whose byte `j·kb` is the mask of `x_j`.
    plane: &'a [u8],
    /// The proof of AVX2 where its kernel serves (`crate::x86::proof`).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    avx2: Option<crate::x86::proof::Avx2>,
}

#[cfg(quadric_mqom_memory = "low")]
impl RowsGf2<'_> {
    /// `ŷ_i` of the equation of `prg`: the sum of its rows, each under the mask of `x_j`, and of
    /// `b̂_i` against the plane, folded into one element as [`fold_masked`] folds a stream of ones
    /// with the sum as its plane (by that function, or in the words of 64 bits by the same XORs).
    /// The stream comes a chunk at a time: a row that a chunk ends within takes the sum of its part
    /// on into the next chunk. The sum is secret and on the stack, which key generation overwrites
    /// once it returns (with the feature `zeroize`).
    fn value(&self, prg: &mut Prg, group: &mut [u8]) -> u16 {
        debug_assert_eq!(group.len(), self.chunk + 32);
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        {
            let mut sum = [0u8; 16];
            // SAFETY: NEON is in the target.
            unsafe { self.sums_neon(prg, group, &mut sum) };
            fold_masked::<1>(&[0xff; 16], &sum, self.kb)
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(_proof) = self.avx2 {
                let mut sum = [0u8; 16];
                // SAFETY: the processor has AVX2: the rows hold the proof.
                unsafe { self.sums_avx2(prg, group, &mut sum) };
                fold_masked::<1>(&[0xff; 16], &sum, self.kb)
            } else {
                self.sums(prg, group)
            }
        }
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        {
            self.sums(prg, group)
        }
    }

    /// The bytes of the part of the row at `at` in the next `left` bytes of the stream, and the
    /// row's bytes: rows `j < n` of the triangle, then `b̂_i` (`j = n`, `n·kb` bytes).
    fn part(&self, at: RowCursor, left: usize) -> (usize, usize) {
        let row = if at.j < self.n {
            (at.j + 1) * self.kb
        } else {
            self.n * self.kb
        };
        ((row - at.c).min(left), row)
    }

    /// [`RowsGf2::value`] by words of 64 bits, sixteen bytes a step, the sum folded into the
    /// element here. Each part of a row is read in place in its chunk, against the plane from the
    /// part's place in the row on, the bytes past its end in its last step masked out ([`TAIL`]).
    /// The mask of `x_j` widens by a sign extension. On x86-64 and x86 in general registers
    /// ([`crate::barrier::opaque`]): on x86 LLVM vectorized such loops with SSE2's `ANDPS` and
    /// `SHUFPS`, outside Intel's list.
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )))]
    fn sums(&self, prg: &mut Prg, group: &mut [u8]) -> u16 {
        let (n, kb) = (self.n, self.kb);
        let total = stream_bytes(n, kb);
        let word = |b: &[u8]| u64::from_le_bytes(*b.first_chunk::<8>().expect("eight bytes"));
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        let word = |b: &[u8]| crate::barrier::opaque(word(b));
        let sum = crate::barrier::opaque;
        let mut v = [0u64; 2];
        // the sum of the row's parts so far
        let mut t = [0u64; 2];
        let (mut at, mut start) = (RowCursor::START, 0);
        while start < total {
            let len = self.chunk.min(total - start);
            prg.read(group, len);
            let mut done = 0;
            while done < len {
                let (take, row) = self.part(at, len - done);
                let (full, rest) = (take / 16, take % 16);
                let (ss, _) = group[done..done + 16 * full].as_chunks::<16>();
                let (pl, _) = self.plane[at.c..at.c + 16 * full].as_chunks::<16>();
                // each step's sums through `sum` (in general registers on x86, as the words), so
                // that LLVM does not pack the two words into a vector register (on i686 it took
                // `VSHUFPS` and `VEXTRACTPS` for them, outside Intel's list)
                for (chunk, p) in ss.iter().zip(pl) {
                    t = [
                        sum(t[0] ^ (word(chunk) & word(p))),
                        sum(t[1] ^ (word(&chunk[8..]) & word(&p[8..]))),
                    ];
                }
                if rest != 0 {
                    // the bytes past the part's end
                    let chunk = &group[done + 16 * full..][..16];
                    let p = &self.plane[at.c + 16 * full..][..16];
                    let tail = &TAIL[16 - rest..];
                    let s = [
                        word(chunk) & word(tail),
                        word(&chunk[8..]) & word(&tail[8..]),
                    ];
                    t = [
                        sum(t[0] ^ (s[0] & word(p))),
                        sum(t[1] ^ (s[1] & word(&p[8..]))),
                    ];
                }
                done += take;
                if at.c + take == row {
                    // the mask of x_j: 0 or all ones, none for b̂_i
                    let m = if at.j < n {
                        i64::from(self.plane[at.j * kb] as i8) as u64
                    } else {
                        u64::MAX
                    };
                    // on x86-64 and x86 in general registers, as the words above
                    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                    let m = crate::barrier::opaque(m);
                    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                    let u = [
                        crate::barrier::opaque(m & t[0]),
                        crate::barrier::opaque(m & t[1]),
                    ];
                    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
                    let u = [m & t[0], m & t[1]];
                    // the sum over the rows through `sum` too: LLVM accumulated it in a vector
                    // register on i686 otherwise and took it out by `VSHUFPS` and `VEXTRACTPS`
                    v = [sum(v[0] ^ u[0]), sum(v[1] ^ u[1])];
                    t = [0; 2];
                }
                at = at.after(take, row);
            }
            start += len;
        }
        // the element: the XOR of the kb-byte elements of the two words, as `fold_masked` folds a
        // sum against a stream of ones (`lift(ρ⁰) = 1`), the words in general registers on x86
        // (`xor_u64`): handed to `fold_masked` through memory, the sum went into a vector register
        // on i686 and out by `VSHUFPS` and `VEXTRACTPS`
        let w = crate::xor::xor_u64(v[0], v[1]);
        let w = w ^ (w >> 32);
        let w = w ^ (w >> 16);
        if kb == 1 {
            u16::from((w ^ (w >> 8)) as u8)
        } else {
            w as u16
        }
    }

    /// `RowsGf2::sums` on NEON: `LD1` of the parts of rows, of the tail masks and of the plane,
    /// `AND` and `EOR`, the mask of `x_j` broadcast from memory by `LD1R`, and the sum stored by
    /// `ST1`, data-independent-time instructions (DDI 0487 M.d, C7.2.204, C7.2.11, C7.2.43,
    /// C7.2.206, C7.2.365): no bit of x passes through a general register.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    #[target_feature(enable = "neon")]
    unsafe fn sums_neon(&self, prg: &mut Prg, group: &mut [u8], out: &mut [u8; 16]) {
        use core::arch::aarch64::{
            uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_dup_u8, vld1q_u8, vst1q_u8,
        };
        let (n, kb) = (self.n, self.kb);
        let total = stream_bytes(n, kb);
        let load = |s: &[u8]| -> uint8x16_t {
            let s = &s[..16];
            // SAFETY: sixteen bytes.
            unsafe { vld1q_u8(s.as_ptr()) }
        };
        let mut v = vdupq_n_u8(0);
        // the sum of the row's parts so far
        let mut t = vdupq_n_u8(0);
        let (mut at, mut start) = (RowCursor::START, 0);
        while start < total {
            let len = self.chunk.min(total - start);
            prg.read(group, len);
            let mut done = 0;
            while done < len {
                let (take, row) = self.part(at, len - done);
                let (full, rest) = (take / 16, take % 16);
                let (ss, _) = group[done..done + 16 * full].as_chunks::<16>();
                let (pl, _) = self.plane[at.c..at.c + 16 * full].as_chunks::<16>();
                for (chunk, p) in ss.iter().zip(pl) {
                    t = veorq_u8(t, vandq_u8(load(chunk), load(p)));
                }
                if rest != 0 {
                    let s = vandq_u8(load(&group[done + 16 * full..]), load(&TAIL[16 - rest..]));
                    t = veorq_u8(t, vandq_u8(s, load(&self.plane[at.c + 16 * full..])));
                }
                done += take;
                if at.c + take == row {
                    // under the mask of x_j, none for b̂_i
                    v = if at.j < n {
                        // SAFETY: one byte of the mask array.
                        let m = unsafe { vld1q_dup_u8(&self.plane[at.j * kb]) };
                        veorq_u8(v, vandq_u8(m, t))
                    } else {
                        veorq_u8(v, t)
                    };
                    t = vdupq_n_u8(0);
                }
                at = at.after(take, row);
            }
            start += len;
        }
        // SAFETY: sixteen bytes.
        unsafe { vst1q_u8(out.as_mut_ptr(), v) };
    }

    /// `RowsGf2::sums` on AVX2, the plane padded with zeros ([`row_plane`]): each part of a row 32
    /// bytes a step, the bytes past its end in its last step masked out (`TAIL32`), against the
    /// plane by `VPAND` and `VPXOR`, then under the mask of `x_j` broadcast to every byte
    /// (`VPBROADCASTB`). The two halves of the sum fold together at the end, the elements lying
    /// alike in both. No branch and no address depends on x. The ANDs and XORs are single
    /// instructions in assembly ([`crate::x86::v256`]): a chain of loads, ANDs and XORs, which the
    /// compiler may give the floating-point `VANDPS` and `VXORPS`, outside Intel's list.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2")]
    fn sums_avx2(&self, prg: &mut Prg, group: &mut [u8], out: &mut [u8; 16]) {
        use crate::x86::v256::{and, and_load, xor, xor128};
        use core::arch::x86_64::{_mm256_set1_epi8, _mm256_setzero_si256};
        use keygen_avx2::{halves, load32, store16};
        let (n, kb) = (self.n, self.kb);
        let total = stream_bytes(n, kb);
        let mut u = _mm256_setzero_si256();
        // the sum of the row's parts so far
        let mut t = _mm256_setzero_si256();
        let (mut at, mut start) = (RowCursor::START, 0);
        while start < total {
            let len = self.chunk.min(total - start);
            prg.read(group, len);
            let mut done = 0;
            while done < len {
                let (take, row) = self.part(at, len - done);
                let (full, rest) = (take / 32, take % 32);
                let (ss, _) = group[done..done + 32 * full].as_chunks::<32>();
                let (pl, _) = self.plane[at.c..at.c + 32 * full].as_chunks::<32>();
                for (s, p) in ss.iter().zip(pl) {
                    t = xor(t, and_load(load32(s), p));
                }
                if rest != 0 {
                    let s = group[done + 32 * full..].first_chunk().expect("32 bytes");
                    let tail = TAIL32[32 - rest..].first_chunk().expect("32 bytes");
                    let p = self.plane[at.c + 32 * full..]
                        .first_chunk()
                        .expect("32 bytes");
                    t = xor(t, and_load(and_load(load32(s), tail), p));
                }
                done += take;
                if at.c + take == row {
                    // under the mask of x_j, 0 or all ones, none for b̂_i
                    u = if at.j < n {
                        xor(u, and(_mm256_set1_epi8(self.plane[at.j * kb] as i8), t))
                    } else {
                        xor(u, t)
                    };
                    t = _mm256_setzero_si256();
                }
                at = at.after(take, row);
            }
            start += len;
        }
        let [lo, hi] = halves(u);
        store16(out, xor128(lo, hi));
    }
}

/// The low bit of each byte of a word.
#[cfg(all(
    quadric_mqom_memory = "low",
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
))]
const LOW_BITS: u64 = 0x0101_0101_0101_0101;

/// `ρᵈ·v` in GF(16) for d < 4 and v < 16, twice (both halves of a register of AVX2): under the
/// masks of the bits `x_{j,d}` of `x_j` their sum is the table `x_j·v` of a row
/// (`KeygenX::rows_neon`, `KeygenX::rows_avx2`).
#[cfg(all(
    quadric_mqom_memory = "low",
    any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(target_arch = "x86_64", target_feature = "sse2")
    )
))]
const RHO_TABLES: [[u8; 32]; 4] = {
    let mut t = [[0u8; 32]; 4];
    let mut v = 0;
    while v < 16 {
        let mut r = v as u8;
        let mut d = 0;
        while d < 4 {
            t[d][v] = r;
            t[d][16 + v] = r;
            // r·ρ = (r << 1) mod ρ⁴ + ρ + 1
            r = ((r << 1) & 0xf) ^ if r & 8 != 0 { 0x3 } else { 0 };
            d += 1;
        }
        v += 1;
    }
    t
};

/// The masks of bit `b` of the values u < 16 (`0xff` where it is set), twice, which `VPSHUFB` reads
/// at the entries of a row's table (`KeygenX::rows_avx2`).
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
const BIT_TABLES: [[u8; 32]; 4] = {
    let mut t = [[0u8; 32]; 4];
    let mut b = 0;
    while b < 4 {
        let mut u = 0;
        while u < 16 {
            if (u >> b) & 1 == 1 {
                t[b][u] = 0xff;
                t[b][16 + u] = 0xff;
            }
            u += 1;
        }
        b += 1;
    }
    t
};

/// The code that forms and applies the planes of the low-memory key generation over GF(16). The
/// kernels of instruction sets detected at run time hold the proof of their check
/// (`crate::x86::proof`, x86-64 only), on which the calls of their code rest.
#[cfg(quadric_mqom_memory = "low")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kernel {
    /// Words of 64 bits in general registers.
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )))]
    Words,
    /// NEON, sixteen bytes a register.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Neon,
    /// AVX2, 32 bytes a register (detected at run time).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2(crate::x86::proof::Avx2),
    /// AVX2 and GFNI: one plane of the products `lift(x_j)·lift(x_k)`.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Gfni(crate::x86::proof::Gfni),
}

#[cfg(quadric_mqom_memory = "low")]
impl Kernel {
    /// The kernel of this processor.
    fn of() -> Self {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        let kernel = Self::Neon;
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let kernel = if let Some(p) = crate::x86::proof::Gfni::detect() {
            Self::Gfni(p)
        } else if let Some(p) = crate::x86::proof::Avx2::detect() {
            Self::Avx2(p)
        } else {
            Self::Words
        };
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        let kernel = Self::Words;
        kernel
    }

    /// Every kernel of this processor, for the tests.
    #[cfg(test)]
    fn all() -> Vec<Self> {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        let all = vec![Self::Neon];
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let all = {
            let mut all = vec![Self::Words];
            if let Some(p) = crate::x86::proof::Avx2::detect() {
                all.push(Self::Avx2(p));
            }
            if let Some(p) = crate::x86::proof::Gfni::detect() {
                all.push(Self::Gfni(p));
            }
            all
        };
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(target_arch = "x86_64", target_feature = "sse2")
        )))]
        let all = vec![Self::Words];
        all
    }

    /// Whether this is `Kernel::Gfni`.
    fn is_gfni(self) -> bool {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            matches!(self, Self::Gfni(_))
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        {
            false
        }
    }

    /// Whether this is `Kernel::Words` (never on NEON).
    fn is_words(self) -> bool {
        #[cfg(not(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )))]
        {
            self == Self::Words
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        {
            false
        }
    }
}

/// What x gives the low-memory key generation over GF(16), secret and wiped on drop, and the kernel
/// that forms and applies its planes ([`public_values`]).
#[cfg(quadric_mqom_memory = "low")]
struct KeygenX {
    kernel: Kernel,
    n: usize,
    kb: usize,
    /// The planes of a chunk: four, one with GFNI.
    planes: usize,
    /// `xm[d·n + j]`, the mask of bit `d` of `x_j`, which the rows broadcast (empty with GFNI,
    /// whose rows take `lift(x_j)` from `xk`).
    xm: wipe::Scratch,
    /// What the rows read, `kb` bytes for each `x_k` (`n·kb` bytes a plane): on NEON and AVX2 the
    /// values `x_k`, the indices into the tables of a row, with GFNI `lift(x_k)`, and in words of
    /// 64 bits the four planes of `ρᵈ·x_k`. Then 32 zeros: the last register of the part of a row
    /// that a chunk holds reads past the row's end, wherever in the row the part starts.
    xk: wipe::Scratch,
    /// The planes of `b̂`, `n·kb` bytes each: the masks of the bits of the `x_j`, `kb` bytes each,
    /// or with GFNI `lift(x_j)`. Then 32 zeros, which the last block of a copy of a part of `b̂`
    /// reads ([`KeygenX::planes_at`]).
    bp: wipe::Scratch,
}

#[cfg(quadric_mqom_memory = "low")]
impl KeygenX {
    fn new(kernel: Kernel, n: usize, kb: usize, x: &[u8]) -> Self {
        let width = n * kb;
        // the n bytes of `v` into `out`, each `kb` times
        let spread = |out: &mut [u8], v: &[u8]| {
            if kb == 1 {
                out.copy_from_slice(v);
            } else {
                double_masks(out, v);
            }
        };
        let planes = if kernel.is_gfni() { 1 } else { 4 };
        let mut xk = wipe::Scratch::zeroed(if kernel.is_words() { 4 * width } else { width } + 32);
        let mut bp = wipe::Scratch::zeroed(planes * width + 32);
        let xm = if kernel.is_gfni() {
            // from x itself, as the default build lifts it: each element through a general
            // register (`Base::get`), where LLVM vectorized the lift of an array with AVX's
            // floating-point logic (`VANDPS`, `VORPS`) for processors with AVX but not AVX2
            let mut lx = wipe::Scratch::zeroed(n);
            for (k, l) in lx.iter_mut().enumerate() {
                *l = crate::field::lift16_rt(Base::Gf16.get(x, k));
            }
            spread(&mut xk[..width], &lx);
            spread(&mut bp[..width], &lx);
            // no masks of the bits of x: the rows take `lift(x_j)` from `xk`
            // (`KeygenX::rows_gfni`)
            wipe::Scratch::zeroed(0)
        } else {
            let mut xs = wipe::Scratch::zeroed(n);
            for (k, v) in xs.iter_mut().enumerate() {
                *v = Base::Gf16.get(x, k);
            }
            // computed over arrays as in the default build, so that a row broadcasts masks loaded
            // from memory
            let mut xm = wipe::Scratch::zeroed(4 * n);
            for d in 0..4 {
                bit_masks(&mut xm[d * n..(d + 1) * n], &xs, d);
            }
            if kernel.is_words() {
                // xr[d·n + k] = ρᵈ·x_k, as the default build's key generation forms them
                let mut xr = wipe::Scratch::zeroed(4 * n);
                xr[..n].copy_from_slice(&xs);
                for d in 1..4 {
                    let (done, next) = xr.split_at_mut(d * n);
                    for (r, &v) in next[..n].iter_mut().zip(&done[(d - 1) * n..]) {
                        // v·ρ = (v << 1) mod x⁴ + x + 1
                        // through a barrier where the target has AVX but not AVX2 (`VANDPS`,
                        // `VXORPS`)
                        *r = crate::barrier::opaque_avx1_u8(
                            ((v << 1) & 0xf) ^ (0u8.wrapping_sub(v >> 3) & 0x3),
                        );
                    }
                }
                for d in 0..4 {
                    spread(&mut xk[d * width..(d + 1) * width], &xr[d * n..(d + 1) * n]);
                }
            } else {
                spread(&mut xk[..width], &xs);
            }
            for d in 0..4 {
                spread(&mut bp[d * width..(d + 1) * width], &xm[d * n..(d + 1) * n]);
            }
            xm
        };
        Self {
            kernel,
            n,
            kb,
            planes,
            xm,
            xk,
            bp,
        }
    }

    /// The planes of the `len` bytes of the stream from `at` on into `planes`, plane `b` at
    /// `b·stride`, in the layout of the stream (the part of a row after the parts before it, the
    /// part of `b̂` copied from `bp`), then 32 zeros past `len` in each: the last register of a part
    /// may store past its end, into the next part, which is formed after it, and past the chunk's
    /// end, which the zeros then cover. Returns the place of the next chunk's start.
    fn planes_at(&self, at: RowCursor, len: usize, planes: &mut [u8], stride: usize) -> RowCursor {
        let (n, kb) = (self.n, self.kb);
        // the bytes of the triangle from `at` on
        let left = if at.j < n {
            (n * (n + 1) / 2 - at.j * (at.j + 1) / 2) * kb - at.c
        } else {
            0
        };
        let rows = len.min(left);
        let mut next = at;
        if rows > 0 {
            next = match self.kernel {
                #[cfg(not(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little"
                )))]
                Kernel::Words => self.rows_words(at, rows, planes, stride),
                #[cfg(all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little"
                ))]
                // SAFETY: NEON is in the target.
                Kernel::Neon => unsafe { self.rows_neon(at, rows, planes, stride) },
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                // SAFETY: the processor has AVX2: the kernel holds the proof.
                Kernel::Avx2(_) => unsafe { self.rows_avx2(at, rows, planes, stride) },
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                // SAFETY: the processor has AVX2 and GFNI: the kernel holds the proof.
                Kernel::Gfni(_) => unsafe { self.rows_gfni(at, rows, planes) },
            };
        }
        if len > rows {
            // b̂_i from its byte `next.c` on (the triangle ended at or before this chunk), 32 bytes
            // at a time: no call of `memcpy`, whose address the loop over the planes kept in a
            // register in the fat-LTO build, where the audit cannot follow it. The last block
            // takes bytes past the part from `bp`, its next plane or its 32 zeros, into the
            // chunk's 32 bytes of slack, which the zeros below cover.
            let (c, more, width) = (next.c, len - rows, n * kb);
            for b in 0..self.planes {
                let (dst, src) = (&mut planes[b * stride + rows..], &self.bp[b * width + c..]);
                for k in (0..more).step_by(32) {
                    let d: &mut [u8; 32] = dst[k..].first_chunk_mut().expect("32 bytes");
                    *d = *src[k..].first_chunk().expect("32 bytes");
                }
            }
            next = RowCursor { j: n, c: c + more };
        }
        for b in 0..self.planes {
            planes[b * stride + len..][..32].fill(0);
        }
        next
    }

    /// `sums[b] ⊕= Σ_c (stream[c] & plane_b[c])` over the chunks `c` of sixteen bytes (32 with
    /// AVX2 and GFNI, whose halves then fold together) that cover the first `len` bytes of
    /// `stream`, plane `b` at `b·stride` of `planes`, zero past `len` up to the end of the last
    /// chunk. With GFNI `sums[0] ⊕= Σ_c stream[c]·plane[c]`, the products of GF(256).
    fn accumulate(
        &self,
        stream: &[u8],
        len: usize,
        planes: &[u8],
        stride: usize,
        sums: &mut [[u8; 16]; 4],
    ) {
        match self.kernel {
            #[cfg(not(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )))]
            Kernel::Words => accumulate_words(stream, len, planes, stride, sums),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            // SAFETY: NEON is in the target.
            Kernel::Neon => unsafe { accumulate_neon(stream, len, planes, stride, sums) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AVX2: the kernel holds the proof.
            Kernel::Avx2(_) => unsafe { accumulate_avx2(stream, len, planes, stride, sums) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AVX2 and GFNI: the kernel holds the proof.
            Kernel::Gfni(_) => unsafe { accumulate_gfni(stream, len, planes, &mut sums[0]) },
        }
    }

    /// `ŷ_i` from the sums of its equation: `Σ_b lift(ρᵇ)·fold(sums[b])` ([`fold_masked`] of a
    /// stream of ones with the sums as its planes), or with GFNI the fold of the sum of products.
    fn fold(&self, sums: &[[u8; 16]; 4]) -> u16 {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Kernel::Gfni(p) = self.kernel {
            let _avx2: crate::x86::proof::Avx2 = p.avx2();
            // SAFETY: the processor has AVX2: the kernel's proof of GFNI holds the proof of AVX2.
            return unsafe { keygen_avx2::fold_gfni(&sums[0], self.kb) };
        }
        fold_masked::<4>(&[0xff; 16], sums.as_flattened(), self.kb)
    }

    /// [`KeygenX::planes_at`] in words of 64 bits, eight bytes of a part of a row a step: `z = ⊕_d
    /// (x_{j,d} ? ρᵈ·x_k : 0)` and the masks of its bits by shifts (`product_masks`). On x86 the
    /// words stay in general registers ([`crate::barrier::opaque`]), where LLVM vectorized such
    /// loops with SSE2's `ANDPS` and `SHUFPS`, outside Intel's list.
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )))]
    fn rows_words(&self, at: RowCursor, len: usize, planes: &mut [u8], stride: usize) -> RowCursor {
        let (n, kb) = (self.n, self.kb);
        let width = n * kb;
        let word = |s: &[u8]| {
            let w = u64::from_le_bytes(*s.first_chunk::<8>().expect("eight bytes"));
            crate::barrier::opaque(w)
        };
        // the mask of a bit of x_j, 0 or all ones
        let mask = |m: u8| crate::barrier::opaque(i64::from(m as i8) as u64);
        let (mut at, mut done) = (at, 0);
        while done < len {
            let (j, row) = (at.j, (at.j + 1) * kb);
            let take = (row - at.c).min(len - done);
            let m: [u64; 4] = core::array::from_fn(|d| mask(self.xm[d * n + j]));
            for w in (0..take).step_by(8) {
                let xr: [u64; 4] = core::array::from_fn(|d| word(&self.xk[d * width + at.c + w..]));
                for (b, v) in product_masks(&m, xr).into_iter().enumerate() {
                    planes[b * stride + done + w..][..8].copy_from_slice(&v.to_le_bytes());
                }
            }
            done += take;
            at = at.after(take, row);
        }
        at
    }

    /// [`KeygenX::planes_at`] on NEON, sixteen bytes of a part of a row a step. The table of a row,
    /// `T[v] = x_j·v` for v < 16, is `⊕_d (x_{j,d} ? ρᵈ·v : 0)` from the masks of the bits of `x_j`
    /// broadcast by `LD1R` and the constant tables of `ρᵈ·v` (`AND`, `EOR`), the tables of the
    /// masks of the bits of its entries come by `CMTST`, and the masks of the bits of `z = x_j·x_k`
    /// are then `TBL` of those at the values `x_k`, stored by `ST1`: data-independent-time
    /// instructions (DDI 0487 M.d, C7.2.206, C7.2.204, C7.2.11, C7.2.43, C7.2.38, C7.2.397,
    /// C7.2.365). No bit of x passes through a general register.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    #[target_feature(enable = "neon")]
    unsafe fn rows_neon(
        &self,
        at: RowCursor,
        len: usize,
        planes: &mut [u8],
        stride: usize,
    ) -> RowCursor {
        use core::arch::aarch64::{
            uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_dup_u8, vld1q_u8, vqtbl1q_u8,
            vst1q_u8, vtstq_u8,
        };
        let (n, kb) = (self.n, self.kb);
        let load = |s: &[u8]| -> uint8x16_t {
            let s = &s[..16];
            // SAFETY: sixteen bytes.
            unsafe { vld1q_u8(s.as_ptr()) }
        };
        let (mut at, mut done) = (at, 0);
        while done < len {
            let (j, row) = (at.j, (at.j + 1) * kb);
            let take = (row - at.c).min(len - done);
            let mut t = vdupq_n_u8(0);
            for (d, r) in RHO_TABLES.iter().enumerate() {
                // SAFETY: one byte of the mask array.
                let m = unsafe { vld1q_dup_u8(&self.xm[d * n + j]) };
                t = veorq_u8(t, vandq_u8(m, load(r)));
            }
            let tables: [uint8x16_t; 4] = core::array::from_fn(|b| vtstq_u8(t, vdupq_n_u8(1 << b)));
            for v in (0..take).step_by(16) {
                let idx = load(&self.xk[at.c + v..]);
                for (b, tb) in tables.iter().enumerate() {
                    let o = &mut planes[b * stride + done + v..][..16];
                    // SAFETY: sixteen bytes.
                    unsafe { vst1q_u8(o.as_mut_ptr(), vqtbl1q_u8(*tb, idx)) };
                }
            }
            done += take;
            at = at.after(take, row);
        }
        at
    }

    /// [`KeygenX::planes_at`] on AVX2, 32 bytes of a part of a row a step: the table of a row as on
    /// NEON (`KeygenX::rows_neon`), from the masks of the bits of `x_j` broadcast by `VPBROADCASTB`
    /// and the constant tables (`VPAND`, `VPXOR`), the masks of the bits of its entries by
    /// `VPSHUFB` of constant tables, and the masks of the bits of `z = x_j·x_k` by `VPSHUFB` of
    /// those at the values `x_k`, both halves of each table alike. The ANDs, XORs and shuffles are
    /// single instructions in assembly ([`crate::x86::v256`]).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2")]
    fn rows_avx2(&self, at: RowCursor, len: usize, planes: &mut [u8], stride: usize) -> RowCursor {
        use crate::x86::v256::{and_load, shuffle_epi8, xor};
        use core::arch::x86_64::{__m256i, _mm256_set1_epi8, _mm256_setzero_si256};
        use keygen_avx2::{load32, store32};
        let (n, kb) = (self.n, self.kb);
        let (mut at, mut done) = (at, 0);
        while done < len {
            let (j, row) = (at.j, (at.j + 1) * kb);
            let take = (row - at.c).min(len - done);
            let mut t = _mm256_setzero_si256();
            for (d, r) in RHO_TABLES.iter().enumerate() {
                t = xor(t, and_load(_mm256_set1_epi8(self.xm[d * n + j] as i8), r));
            }
            let tables: [__m256i; 4] =
                core::array::from_fn(|b| shuffle_epi8(load32(&BIT_TABLES[b]), t));
            for v in (0..take).step_by(32) {
                // inside `xk`, whose 32 zeros past its end the last register may read
                let idx = load32(self.xk[at.c + v..].first_chunk().expect("32 bytes"));
                for (b, tb) in tables.iter().enumerate() {
                    store32(&mut planes[b * stride + done + v..], shuffle_epi8(*tb, idx));
                }
            }
            done += take;
            at = at.after(take, row);
        }
        at
    }

    /// [`KeygenX::planes_at`] with GFNI: the products `lift(x_j)·lift(x_k)`, 32 bytes of a part of
    /// a row a step, by `VGF2P8MULB` of the values `lift(x_k)` and `lift(x_j)` broadcast
    /// (`VPBROADCASTB`), as the default build's key generation forms them.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2,gfni")]
    fn rows_gfni(&self, at: RowCursor, len: usize, planes: &mut [u8]) -> RowCursor {
        use core::arch::x86_64::{_mm256_gf2p8mul_epi8, _mm256_set1_epi8};
        use keygen_avx2::{load32, store32};
        let kb = self.kb;
        let (mut at, mut done) = (at, 0);
        while done < len {
            let (j, row) = (at.j, (at.j + 1) * kb);
            let take = (row - at.c).min(len - done);
            let l = _mm256_set1_epi8(self.xk[j * kb] as i8);
            for v in (0..take).step_by(32) {
                // inside `xk`, whose 32 zeros past its end the last register may read
                let lx = load32(self.xk[at.c + v..].first_chunk().expect("32 bytes"));
                store32(&mut planes[done + v..], _mm256_gf2p8mul_epi8(lx, l));
            }
            done += take;
            at = at.after(take, row);
        }
        at
    }
}

/// The masks of the four bits of `z = ⊕_d (m_d & xr_d)`, eight elements of GF(16) in the bytes of a
/// word: the step of `KeygenX::rows_words`, `m_d` the mask of bit `d` of `x_j` and `xr_d` eight
/// values `ρᵈ·x_k`, so that `z` holds the products `x_j·x_k` (`byte_masks`).
#[cfg(all(
    quadric_mqom_memory = "low",
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
))]
#[inline(always)]
pub(crate) fn product_masks(m: &[u64; 4], xr: [u64; 4]) -> [u64; 4] {
    let mut z = 0;
    for (&md, x) in m.iter().zip(xr) {
        z ^= md & x;
    }
    [z, z >> 1, z >> 2, z >> 3].map(|t| byte_masks(t & LOW_BITS))
}

/// Each byte of `t`, 0 or 1, into 0 or `0xff`, without a borrow between bytes: `(t << 8) − t`, the
/// shift hidden from the optimizer on 32-bit Arm (`crate::barrier::opaque_arm`), where LLVM
/// would otherwise multiply by 255 (`__aeabi_lmul` on ARMv6-M, `UMULL` on ARMv7-M).
#[cfg(all(
    quadric_mqom_memory = "low",
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
))]
#[inline(always)]
fn byte_masks(t: u64) -> u64 {
    #[cfg(target_arch = "arm")]
    let s = crate::barrier::opaque_arm(t << 8);
    #[cfg(not(target_arch = "arm"))]
    let s = t << 8;
    s.wrapping_sub(t)
}

/// [`KeygenX::accumulate`] in words of 64 bits, sixteen bytes of the stream a step, on x86 in
/// general registers ([`crate::barrier::opaque`]).
#[cfg(all(
    quadric_mqom_memory = "low",
    not(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))
))]
fn accumulate_words(
    stream: &[u8],
    len: usize,
    planes: &[u8],
    stride: usize,
    sums: &mut [[u8; 16]; 4],
) {
    let word = |s: &[u8]| {
        crate::barrier::opaque(u64::from_le_bytes(
            *s.first_chunk::<8>().expect("eight bytes"),
        ))
    };
    let chunks = len.div_ceil(16);
    let (ss, _) = stream[..16 * chunks].as_chunks::<16>();
    let [p0, p1, p2, p3]: [&[[u8; 16]]; 4] =
        core::array::from_fn(|b| planes[b * stride..][..16 * chunks].as_chunks::<16>().0);
    let mut acc: [[u64; 2]; 4] =
        core::array::from_fn(|b| [word(&sums[b][..]), word(&sums[b][8..])]);
    // the chunks of the stream and of the four planes side by side, no index to check
    for ((s, q0), (q1, (q2, q3))) in ss.iter().zip(p0).zip(p1.iter().zip(p2.iter().zip(p3))) {
        let (s0, s1) = (word(&s[..]), word(&s[8..]));
        for (a, q) in acc.iter_mut().zip([q0, q1, q2, q3]) {
            a[0] ^= s0 & word(&q[..]);
            a[1] ^= s1 & word(&q[8..]);
        }
    }
    for (o, a) in sums.iter_mut().zip(&acc) {
        o[..8].copy_from_slice(&a[0].to_le_bytes());
        o[8..].copy_from_slice(&a[1].to_le_bytes());
    }
}

/// [`KeygenX::accumulate`] on NEON, sixteen bytes of the stream a step: `LD1`, `AND`, `EOR`, `ST1`
/// (DDI 0487 M.d, C7.2.204, C7.2.11, C7.2.43, C7.2.365).
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
#[target_feature(enable = "neon")]
unsafe fn accumulate_neon(
    stream: &[u8],
    len: usize,
    planes: &[u8],
    stride: usize,
    sums: &mut [[u8; 16]; 4],
) {
    use core::arch::aarch64::{uint8x16_t, vandq_u8, veorq_u8, vld1q_u8, vst1q_u8};
    let chunks = len.div_ceil(16);
    let (ss, _) = stream[..16 * chunks].as_chunks::<16>();
    let [p0, p1, p2, p3]: [&[[u8; 16]]; 4] =
        core::array::from_fn(|b| planes[b * stride..][..16 * chunks].as_chunks::<16>().0);
    // SAFETY: loads and stores of sixteen bytes.
    unsafe {
        let mut acc: [uint8x16_t; 4] = core::array::from_fn(|b| vld1q_u8(sums[b].as_ptr()));
        // the chunks of the stream and of the four planes side by side, no index to check
        for ((s, q0), (q1, (q2, q3))) in ss.iter().zip(p0).zip(p1.iter().zip(p2.iter().zip(p3))) {
            let s = vld1q_u8(s.as_ptr());
            for (a, q) in acc.iter_mut().zip([q0, q1, q2, q3]) {
                *a = veorq_u8(*a, vandq_u8(s, vld1q_u8(q.as_ptr())));
            }
        }
        for (o, a) in sums.iter_mut().zip(acc) {
            vst1q_u8(o.as_mut_ptr(), a);
        }
    }
}

/// [`KeygenX::accumulate`] on AVX2, 32 bytes of the stream a step (`VPAND` with a memory operand
/// and `VPXOR` in assembly, `crate::x86::v256`), the halves of each sum folded together at the
/// end.
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
#[target_feature(enable = "avx2")]
fn accumulate_avx2(
    stream: &[u8],
    len: usize,
    planes: &[u8],
    stride: usize,
    sums: &mut [[u8; 16]; 4],
) {
    use crate::x86::v256::{and_load, xor, xor128};
    use core::arch::x86_64::__m256i;
    use keygen_avx2::{halves, load16_low, load32, store16};
    let chunks = len.div_ceil(32);
    let (ss, _) = stream[..32 * chunks].as_chunks::<32>();
    // the four planes split off one after another: as `planes[b·stride..]` for b < 4 under one
    // caller's strides, LLVM bounded them by a division (`DIV`, outside Intel's list)
    let (q0, rest) = planes.split_at(stride);
    let (q1, rest) = rest.split_at(stride);
    let (q2, q3) = rest.split_at(stride);
    let [p0, p1, p2, p3]: [&[[u8; 32]]; 4] =
        [q0, q1, q2, q3].map(|q| q[..32 * chunks].as_chunks::<32>().0);
    let mut acc: [__m256i; 4] = core::array::from_fn(|b| load16_low(&sums[b]));
    // the chunks of the stream and of the four planes side by side, no index to check
    for ((s, q0), (q1, (q2, q3))) in ss.iter().zip(p0).zip(p1.iter().zip(p2.iter().zip(p3))) {
        let s = load32(s);
        for (a, q) in acc.iter_mut().zip([q0, q1, q2, q3]) {
            *a = xor(*a, and_load(s, q));
        }
    }
    for (o, a) in sums.iter_mut().zip(acc) {
        let [lo, hi] = halves(a);
        store16(o, xor128(lo, hi));
    }
}

/// [`KeygenX::accumulate`] with GFNI, 32 bytes of the stream a step: `VGF2P8MULB` of the stream
/// and the products of x, `VPXOR` in assembly, the halves of the sum folded together at the end.
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
#[target_feature(enable = "avx2,gfni")]
fn accumulate_gfni(stream: &[u8], len: usize, planes: &[u8], sum: &mut [u8; 16]) {
    use crate::x86::v256::{xor, xor128};
    use core::arch::x86_64::_mm256_gf2p8mul_epi8;
    use keygen_avx2::{halves, load16_low, load32, store16};
    let chunks = len.div_ceil(32);
    let (ss, _) = stream[..32 * chunks].as_chunks::<32>();
    let (zs, _) = planes[..32 * chunks].as_chunks::<32>();
    let mut acc = load16_low(sum);
    for (s, z) in ss.iter().zip(zs) {
        acc = xor(acc, _mm256_gf2p8mul_epi8(load32(s), load32(z)));
    }
    let [lo, hi] = halves(acc);
    store16(sum, xor128(lo, hi));
}

/// The loads, stores and folds of the AVX2 and GFNI kernels of the low-memory key generation.
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
mod keygen_avx2 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_loadu_si128, _mm_storeu_si128, _mm256_castsi256_si128,
        _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_storeu_si256, _mm256_zextsi128_si256,
    };

    use crate::x86::v256::{cvtsi128_si32, loadu128, srli_si128, xor128};

    /// 32 bytes into a register.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn load32(s: &[u8; 32]) -> __m256i {
        // SAFETY: 32 readable bytes.
        unsafe { _mm256_loadu_si256(s.as_ptr().cast()) }
    }

    /// A register into the first 32 bytes of `out`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn store32(out: &mut [u8], v: __m256i) {
        let out = out.first_chunk_mut::<32>().expect("32 bytes");
        // SAFETY: 32 writable bytes.
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), v) };
    }

    /// Sixteen bytes into the low half of a register, the high half zero.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn load16_low(s: &[u8; 16]) -> __m256i {
        // SAFETY: sixteen readable bytes.
        unsafe { _mm256_zextsi128_si256(_mm_loadu_si128(s.as_ptr().cast())) }
    }

    /// A register of sixteen bytes into `out`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn store16(out: &mut [u8; 16], v: __m128i) {
        // SAFETY: sixteen writable bytes.
        unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), v) };
    }

    /// The low half of a register and its high half.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(super) fn halves(y: __m256i) -> [__m128i; 2] {
        [_mm256_castsi256_si128(y), _mm256_extracti128_si256::<1>(y)]
    }

    /// The element of a sum of products with GFNI: the XOR of its sixteen bytes over GF(256), of
    /// its eight even bytes and of its eight odd ones over GF(2¹⁶) (`VMOVDQU`, `VPSRLDQ`, `VPXOR`
    /// and `VMOVD` in assembly, `crate::x86::v256`): LLVM took `VUNPCKHPD` for the shift by
    /// eight bytes where the target has no AVX of its own, outside Intel's list.
    #[target_feature(enable = "avx2")]
    pub(super) fn fold_gfni(sum: &[u8; 16], kb: usize) -> u16 {
        // `VMOVDQU` in assembly: LLVM loaded the sum by `VMOVUPD`, outside Intel's list
        let v = loadu128(sum);
        let v = xor128(v, srli_si128::<8>(v));
        let v = xor128(v, srli_si128::<4>(v));
        let v = xor128(v, srli_si128::<2>(v));
        let e = if kb == 1 {
            xor128(v, srli_si128::<1>(v))
        } else {
            v
        };
        let w = cvtsi128_si32(e) as u16;
        if kb == 1 { w & 0xff } else { w }
    }
}

#[cfg(all(test, quadric_mqom_memory = "low"))]
mod keygen_tests {
    use super::*;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    /// `ŷ` by its definition, entry by entry, each equation's stream read whole from its PRG.
    fn reference(params: &Params, mseed_eq: &[u8], x: &[u8]) -> Vec<u8> {
        let (n, ext, base, kb) = (params.n(), params.ext(), params.base(), params.ext_bytes());
        let (lambda, m_hat) = (params.lambda(), params.m_hat());
        let len = (n * (n + 1) / 2 + n) * kb;
        let lx: Vec<u16> = (0..n).map(|k| base.lift(base.get(x, k))).collect();
        let mut y = vec![0u8; m_hat * kb];
        for (i, seed) in equation_seeds_from(lambda, mseed_eq, 0, m_hat)
            .iter()
            .enumerate()
        {
            let mut s = vec![0u8; len + 32];
            Prg::new(seed).read(&mut s, len);
            let (mut acc, mut p) = (0u16, 0);
            for j in 0..n {
                for k in 0..=j {
                    acc ^= ext.mul(ext.mul(lx[j], lx[k]), ext.get(&s, p));
                    p += 1;
                }
            }
            for &l in &lx {
                acc ^= ext.mul(l, ext.get(&s, p));
                p += 1;
            }
            ext.set(&mut y, i, acc);
        }
        y
    }

    /// The low-memory key generation against the definition, for every instance, on random x and
    /// seeds: over GF(16) by every kernel of the processor.
    #[test]
    fn public_values_match_the_definition() {
        let mut rng = StdRng::seed_from_u64(20);
        for &params in Params::ALL {
            for _ in 0..2 {
                let mut mseed_eq = vec![0u8; 2 * params.lambda()];
                rng.fill(&mut mseed_eq[..]);
                let mut x = vec![0u8; params.x_bytes()];
                rng.fill(&mut x[..]);
                let want = reference(&params, &mseed_eq, &x);
                assert_eq!(
                    public_values(&params, &mseed_eq, &x),
                    want,
                    "{}",
                    params.name()
                );
                if params.base() == Base::Gf16 {
                    for kernel in Kernel::all() {
                        let got = public_values_gf16(kernel, &params, &mseed_eq, &x);
                        assert_eq!(got, want, "{} {kernel:?}", params.name());
                    }
                }
            }
        }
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

    /// The public values of key generation with GFNI against those of the planes of masks, for
    /// the instances over GF(16) at every level (where the processor has AVX2 and GFNI).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn public_values_with_gfni_match_the_masks() {
        let Some(_proof) = crate::x86::proof::Gfni::detect() else {
            return;
        };
        let mut rng = StdRng::seed_from_u64(17);
        for params in Params::ALL.iter().filter(|p| p.base() == Base::Gf16) {
            for _ in 0..3 {
                let mut mseed_eq = vec![0u8; 2 * params.lambda()];
                rng.fill(&mut mseed_eq[..]);
                let mut x = vec![0u8; params.x_bytes()];
                rng.fill(&mut x[..]);
                // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
                let with_gfni = unsafe { gfni::public_values(params, &mseed_eq, &x) };
                assert_eq!(
                    with_gfni,
                    public_values_masked(params, &mseed_eq, &x),
                    "{}",
                    params.name()
                );
            }
        }
    }

    /// The products of triangles stored row by row (with GFNI) against those of the same
    /// triangles stored column by column, over GF(256) and GF(2¹⁶), for one to 48 lanes (where
    /// the processor has AVX2 and GFNI).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn rows_by_rows_match_rows_by_columns() {
        let Some(proof) = crate::x86::proof::Gfni::detect() else {
            return;
        };
        let mut rng = StdRng::seed_from_u64(16);
        for params in [
            Params::L1_GF16_FAST_CT,
            Params::L1_GF2_SHORTER_OT,
            Params::L1_GF16_SHORT_CT,
        ] {
            let mut mseed_eq = vec![0u8; 2 * params.lambda()];
            rng.fill(&mut mseed_eq[..]);
            let by_columns = Equations::expand_as(&params, &mseed_eq, None);
            let by_rows = Equations::expand_as(&params, &mseed_eq, Some(proof));
            let mask = match params.ext() {
                Ext::Gf256 => 0xff,
                Ext::Gf65536 => 0xffff,
            };
            for lanes in [1usize, 7, 8, 9, 17, 25, 33, 48] {
                let mut x = Lanes::zeroed(params.ext(), params.n(), lanes);
                for v in 0..params.n() {
                    for lane in 0..lanes {
                        x.set(v, lane, rng.random::<u16>() & mask);
                    }
                }
                let (a, b) = (by_columns.rows(&x), by_rows.rows(&x));
                assert_eq!(&a.lo[..], &b.lo[..], "{} lanes {lanes}", params.name());
                assert_eq!(&a.hi[..], &b.hi[..], "{} lanes {lanes}", params.name());
            }
        }
    }
}

#[cfg(all(
    test,
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
mod low_tests {
    use super::*;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    /// [`transposed_products`]' two ways on the same equations and lanes: with GFNI
    /// ([`gfni_low::transposed`]) and with the tables of multiples ([`transposed_of`]).
    fn compare<const W: usize>(
        params: &Params,
        seeds: &[Vec<u8>],
        x: &Lanes,
        proof: crate::x86::proof::Gfni,
    ) {
        let (ext, n) = (params.ext(), params.n());
        let run = |gfni: Option<crate::x86::proof::Gfni>| {
            let mut streams: Vec<EquationStream> =
                seeds.iter().map(|s| EquationStream::new(s)).collect();
            let mut accs: Vec<Lanes> = (0..seeds.len())
                .map(|_| Lanes::zeroed(ext, n, x.lanes))
                .collect();
            let mut bs = vec![vec![0u16; n]; seeds.len()];
            if let Some(_proof) = gfni {
                // SAFETY: the processor has AVX2 and GFNI: `_proof` is the proof.
                unsafe { gfni_low::transposed::<W>(ext, n, &mut streams, x, &mut accs, &mut bs) };
            } else {
                transposed_of::<W>(ext, n, &mut streams, x, &mut accs, &mut bs);
            }
            (accs, bs)
        };
        let ((a, ab), (b, bb)) = (run(Some(proof)), run(None));
        for (u, v) in a.iter().zip(&b) {
            assert_eq!(&u.lo[..], &v.lo[..], "{} lanes {}", params.name(), x.lanes);
            assert_eq!(&u.hi[..], &v.hi[..], "{} lanes {}", params.name(), x.lanes);
        }
        assert_eq!(ab, bb, "{}", params.name());
    }

    /// The low-memory mode's products with GFNI against those of the tables of multiples, from the
    /// same equations, over GF(256) and GF(2¹⁶), for one to 48 lanes (where the processor has AVX2
    /// and GFNI).
    #[test]
    fn transposed_products_with_gfni_match_the_tables() {
        let Some(proof) = crate::x86::proof::Gfni::detect() else {
            return;
        };
        let mut rng = StdRng::seed_from_u64(18);
        for params in [
            Params::L1_GF16_FAST_CT,
            Params::L1_GF2_SHORTER_OT,
            Params::L1_GF16_SHORT_CT,
        ] {
            let mut mseed_eq = vec![0u8; 2 * params.lambda()];
            rng.fill(&mut mseed_eq[..]);
            let seeds = seeds(&params, &mseed_eq, 0, 3);
            let mask = match params.ext() {
                Ext::Gf256 => 0xff,
                Ext::Gf65536 => 0xffff,
            };
            for lanes in [1usize, 7, 9, 17, 25, 33, 48] {
                let mut x = Lanes::zeroed(params.ext(), params.n(), lanes);
                for v in 0..params.n() {
                    for lane in 0..lanes {
                        x.set(v, lane, rng.random::<u16>() & mask);
                    }
                }
                match x.words {
                    1 => compare::<1>(&params, &seeds, &x, proof),
                    2 => compare::<2>(&params, &seeds, &x, proof),
                    3 => compare::<3>(&params, &seeds, &x, proof),
                    4 => compare::<4>(&params, &seeds, &x, proof),
                    5 => compare::<5>(&params, &seeds, &x, proof),
                    6 => compare::<6>(&params, &seeds, &x, proof),
                    _ => unreachable!("at most 48 lanes"),
                }
            }
        }
    }
}
