//! Arithmetic in $`\mathbb{F}_{16} = \mathbb{F}_2[x]/(x^4 + x + 1)`$ (`simple_arithmetic.h`,
//! `generic/arithmetic_dynamic.h`) and the encodings of section 2.1.4 of the specification.
//!
//! An element is a nibble whose bit `i` is the coefficient of $`x^i`$ (`EncodeF16`). A vector of
//! `m` elements, an m-vector, lives in `⌈m/16⌉` 64-bit limbs, element `j` in bits
//! `4(j mod 16) .. 4(j mod 16) + 3` of limb `⌊j/16⌋`: the little-endian reading of its byte
//! encoding, which puts element `2i` in the low nibble of byte `i` (`Encode_vec`). Elements past
//! `m` in the last limb are zero.
//!
//! No product branches on its operands or indexes memory with them. The products of m-vectors
//! by a scalar `c` multiply masked limbs by the integers `c`, `c·x`, `c·x²` and `c·x³` (the
//! reference's `mul_table`), the scalar products select with masks. Both pass the scalar's
//! derived values through an optimization barrier, without which the compiler, knowing a mask to
//! be 0 or all ones, may turn a masked select into a branch (the reference XORs a volatile zero
//! into the scalar for the same reason).

use core::hint::black_box;

use zeroize::Zeroize;

use crate::params::M_VEC_LIMBS_MAX;

/// The low bit of every nibble.
const LSB: u64 = 0x1111_1111_1111_1111;
/// The high bit of every nibble.
const MSB: u64 = 0x8888_8888_8888_8888;

/// $`a \cdot b`$ (`mul_f`): the carry-less product of the nibbles by masks, then the reduction
/// modulo $`x^4 + x + 1`$.
#[inline]
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    let m = black_box([
        0u8.wrapping_sub(a & 1),
        0u8.wrapping_sub((a >> 1) & 1),
        0u8.wrapping_sub((a >> 2) & 1),
        0u8.wrapping_sub((a >> 3) & 1),
    ]);
    let p = (m[0] & b) ^ (m[1] & (b << 1)) ^ (m[2] & (b << 2)) ^ (m[3] & (b << 3));
    // x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2
    let top = p & 0xf0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f
}

/// $`a^{-1}`$ as $`a^{14}`$, and 0 for 0 (`inverse_f`).
#[inline]
pub(crate) fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    let a6 = mul(a2, a4);
    mul(a8, a6)
}

/// `a` times each of the eight elements that `b` holds in the low nibbles of its bytes
/// (`mul_fx8`).
#[inline]
pub(crate) fn mul_fx8(a: u8, b: u64) -> u64 {
    let m = black_box([
        0u64.wrapping_sub(u64::from(a & 1)),
        0u64.wrapping_sub(u64::from((a >> 1) & 1)),
        0u64.wrapping_sub(u64::from((a >> 2) & 1)),
        0u64.wrapping_sub(u64::from((a >> 3) & 1)),
    ]);
    let p = (m[0] & b) ^ (m[1] & (b << 1)) ^ (m[2] & (b << 2)) ^ (m[3] & (b << 3));
    let top = p & 0xf0f0_f0f0_f0f0_f0f0;
    (p ^ (top >> 4) ^ (top >> 3)) & 0x0f0f_0f0f_0f0f_0f0f
}

/// The bytes `c`, `c·x`, `c·x²` and `c·x³` in the low nibbles of a word, with the overflow of
/// each byte still in its high nibble (`mul_table`).
#[inline(always)]
fn mul_table(c: u8) -> u32 {
    let x = u32::from(c) * 0x0804_0201;
    let high = x & 0xf0f0_f0f0;
    x ^ (high >> 4) ^ (high >> 3)
}

/// The factors `c`, `c·x`, `c·x²` and `c·x³` of a scalar `c`, by which [`madd`] multiplies the
/// four bit planes of an m-vector. Computing them once per scalar serves every product with it.
#[derive(Clone, Copy, Default, Zeroize)]
pub(crate) struct Mults([u64; 4]);

impl Mults {
    /// The factors of `c`, a nibble.
    #[inline(always)]
    pub(crate) fn new(c: u8) -> Self {
        let t = black_box(mul_table(c));
        Self([
            u64::from(t & 0xf),
            u64::from((t >> 8) & 0xf),
            u64::from((t >> 16) & 0xf),
            u64::from((t >> 24) & 0xf),
        ])
    }
}

/// `c · s` for the sixteen elements of a limb: each bit plane times the factor of its power of
/// `x` (no carry crosses a nibble, as each factor is below 16).
#[inline(always)]
pub(crate) fn mul_limb(s: u64, c: &Mults) -> u64 {
    ((s & LSB) * c.0[0])
        ^ (((s >> 1) & LSB) * c.0[1])
        ^ (((s >> 2) & LSB) * c.0[2])
        ^ (((s >> 3) & LSB) * c.0[3])
}

/// `acc += c · src` for m-vectors (`m_vec_mul_add`).
#[inline(always)]
pub(crate) fn madd(acc: &mut [u64], src: &[u64], c: &Mults) {
    debug_assert_eq!(acc.len(), src.len());
    for (a, &s) in acc.iter_mut().zip(src) {
        *a ^= mul_limb(s, c);
    }
}

/// `acc += src` for m-vectors (`m_vec_add`).
#[inline(always)]
pub(crate) fn add(acc: &mut [u64], src: &[u64]) {
    debug_assert_eq!(acc.len(), src.len());
    for (a, &s) in acc.iter_mut().zip(src) {
        *a ^= s;
    }
}

/// `acc += x · src` (`m_vec_mul_add_x`).
#[inline(always)]
fn add_times_x(acc: &mut [u64], src: &[u64]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        let t = s & MSB;
        *a ^= ((s ^ t) << 1) ^ ((t >> 3) * 3);
    }
}

/// `acc += x⁻¹ · src`, with $`x^{-1} = x^3 + 1`$ (`m_vec_mul_add_x_inv`).
#[inline(always)]
fn add_times_x_inv(acc: &mut [u64], src: &[u64]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        let t = s & LSB;
        *a ^= ((s ^ t) >> 1) ^ (t * 9);
    }
}

/// $`\sum_{b=1}^{15} b \cdot \mathit{bins}_b`$ into `out`, for sixteen bins of `mvl` limbs each
/// (`m_vec_multiply_bins`): the reference's chain of multiplications by `x` and $`x^{-1}`$, which
/// leaves the sum in bin 1 and changes the other bins.
pub(crate) fn multiply_bins(bins: &mut [u64], out: &mut [u64], mvl: usize) {
    debug_assert_eq!(bins.len(), 16 * mvl);
    // (source, destination, multiply by x) in the reference's order
    const STEPS: [(usize, usize, bool); 14] = [
        (5, 10, false),
        (11, 12, true),
        (10, 7, false),
        (12, 6, true),
        (7, 14, false),
        (6, 3, true),
        (14, 15, false),
        (3, 8, true),
        (15, 13, false),
        (8, 4, true),
        (13, 9, false),
        (4, 2, true),
        (9, 1, false),
        (2, 1, true),
    ];
    let mut src = [0u64; M_VEC_LIMBS_MAX];
    for (from, to, times_x) in STEPS {
        src[..mvl].copy_from_slice(&bins[from * mvl..][..mvl]);
        let dst = &mut bins[to * mvl..][..mvl];
        if times_x {
            add_times_x(dst, &src[..mvl]);
        } else {
            add_times_x_inv(dst, &src[..mvl]);
        }
    }
    out.copy_from_slice(&bins[mvl..2 * mvl]);
}

/// `Decode_vec`: the first `out.len()` nibbles of `bytes`, the low nibble of each byte first.
pub(crate) fn decode(bytes: &[u8], out: &mut [u8]) {
    for (i, e) in out.iter_mut().enumerate() {
        *e = (bytes[i / 2] >> (4 * (i % 2))) & 0xf;
    }
}

/// `Encode_vec`: the nibbles two to a byte, the even index in the low nibble, and a zero nibble
/// after an odd count.
pub(crate) fn encode(nibbles: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), nibbles.len().div_ceil(2));
    for (i, byte) in out.iter_mut().enumerate() {
        let high = nibbles.get(2 * i + 1).copied().unwrap_or(0);
        *byte = nibbles[2 * i] | (high << 4);
    }
}

/// The m-vectors of `m_bytes` bytes each in `bytes` into limbs, `mvl` per vector, zero past the
/// last element (`unpack_m_vecs`).
pub(crate) fn unpack_m_vecs(bytes: &[u8], out: &mut [u64], m_bytes: usize, mvl: usize) {
    debug_assert_eq!(bytes.len() / m_bytes, out.len() / mvl);
    let mut buf = [0u8; 8 * M_VEC_LIMBS_MAX];
    for (src, dst) in bytes.chunks_exact(m_bytes).zip(out.chunks_exact_mut(mvl)) {
        buf[..m_bytes].copy_from_slice(src);
        for (l, limb) in dst.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(buf[8 * l..8 * l + 8].try_into().expect("8 bytes"));
        }
    }
    // the last vector may be secret (L, a secret key's own encoding)
    side_channel_toolkit::wipe::wipe(&mut buf);
}

/// The inverse of [`unpack_m_vecs`] (`pack_m_vecs`).
pub(crate) fn pack_m_vecs(limbs: &[u64], out: &mut [u8], m_bytes: usize, mvl: usize) {
    debug_assert_eq!(out.len() / m_bytes, limbs.len() / mvl);
    let mut buf = [0u8; 8 * M_VEC_LIMBS_MAX];
    for (src, dst) in limbs.chunks_exact(mvl).zip(out.chunks_exact_mut(m_bytes)) {
        for (l, limb) in src.iter().enumerate() {
            buf[8 * l..8 * l + 8].copy_from_slice(&limb.to_le_bytes());
        }
        dst.copy_from_slice(&buf[..m_bytes]);
    }
    side_channel_toolkit::wipe::wipe(&mut buf);
}

/// Element `j` of an m-vector or of a packed row.
#[inline(always)]
pub(crate) fn element(limbs: &[u64], j: usize) -> u8 {
    ((limbs[j / 16] >> (4 * (j % 16))) & 0xf) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Schoolbook multiplication of polynomials over GF(2), then reduction modulo x⁴ + x + 1,
    /// independent of `mul`.
    fn mul_reference(a: u8, b: u8) -> u8 {
        let mut p = 0u16;
        for i in 0..4 {
            if (b >> i) & 1 == 1 {
                p ^= u16::from(a) << i;
            }
        }
        for i in (4..8).rev() {
            if (p >> i) & 1 == 1 {
                p ^= 0b1_0011 << (i - 4);
            }
        }
        p as u8
    }

    #[test]
    fn scalar_arithmetic_is_the_field() {
        for a in 0..16 {
            for b in 0..16 {
                assert_eq!(mul(a, b), mul_reference(a, b), "{a} · {b}");
            }
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1, "{a}⁻¹");
            }
            let t = mul_table(a);
            for (i, x) in [1u8, 2, 4, 8].into_iter().enumerate() {
                assert_eq!((t >> (8 * i)) as u8 & 0xf, mul(a, x));
            }
        }
        assert_eq!(inv(0), 0);
        // the reference's table of inverses (simple_arithmetic.h)
        let table = [0, 1, 9, 14, 13, 11, 7, 6, 15, 2, 12, 5, 10, 4, 3, 8];
        for a in 0..16u8 {
            assert_eq!(inv(a), table[usize::from(a)]);
        }
    }

    #[test]
    fn vector_products_are_elementwise() {
        let mut state = 0x6d61_796f_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let s = [next(), next(), next()];
            let acc0 = [next(), next(), next()];
            let c = (next() & 0xf) as u8;
            let mut acc = acc0;
            madd(&mut acc, &s, &Mults::new(c));
            let mut times_x = acc0;
            add_times_x(&mut times_x, &s);
            let mut times_x_inv = acc0;
            add_times_x_inv(&mut times_x_inv, &s);
            for j in 0..48 {
                let (a, e) = (element(&acc0, j), element(&s, j));
                assert_eq!(element(&acc, j), a ^ mul(c, e));
                assert_eq!(element(&times_x, j), a ^ mul(2, e));
                assert_eq!(element(&times_x_inv, j), a ^ mul(9, e));
            }
            let w = next() & 0x0f0f_0f0f_0f0f_0f0f;
            let product = mul_fx8(c, w);
            for byte in 0..8 {
                let e = ((w >> (8 * byte)) & 0xf) as u8;
                assert_eq!(((product >> (8 * byte)) & 0xff) as u8, mul(c, e));
            }
        }
    }

    #[test]
    fn bins_sum_with_their_weights() {
        let mvl = 2;
        let mut bins: Vec<u64> = (0..16 * mvl as u64)
            .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(i as u32))
            .collect();
        let mut expected = vec![0u64; mvl];
        for b in 1..16 {
            madd(&mut expected, &bins[b * mvl..][..mvl], &Mults::new(b as u8));
        }
        let mut out = vec![0u64; mvl];
        multiply_bins(&mut bins, &mut out, mvl);
        assert_eq!(out, expected);
    }

    #[test]
    fn encodings_round_trip() {
        let nibbles: Vec<u8> = (0..37).map(|i| (i * 7 % 16) as u8).collect();
        let mut bytes = vec![0u8; 19];
        encode(&nibbles, &mut bytes);
        assert_eq!(bytes[0], nibbles[0] | (nibbles[1] << 4));
        assert_eq!(bytes[18], nibbles[36]);
        let mut back = vec![0u8; 37];
        decode(&bytes, &mut back);
        assert_eq!(back, nibbles);
        // m = 108: 54 bytes in 7 limbs, the last one with 12 elements
        let packed: Vec<u8> = (0..2 * 54).map(|i| (i * 31 + 5) as u8).collect();
        let mut limbs = vec![0u64; 2 * 7];
        unpack_m_vecs(&packed, &mut limbs, 54, 7);
        assert_eq!(limbs[6] >> 48, 0);
        assert_eq!(element(&limbs[7..], 1), packed[54] >> 4);
        let mut repacked = vec![0u8; 2 * 54];
        pack_m_vecs(&limbs, &mut repacked, 54, 7);
        assert_eq!(repacked, packed);
    }
}
