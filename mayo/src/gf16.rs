//! Arithmetic in $`\mathbb{F}_{16} = \mathbb{F}_2[x]/(x^4 + x + 1)`$ (`simple_arithmetic.h`,
//! `generic/arithmetic_dynamic.h`) and the encodings of section 2.1.4 of the specification.
//!
//! An element is a nibble whose bit `i` is the coefficient of $`x^i`$ (`EncodeF16`). A vector of
//! `m` elements, an m-vector, lives in `L = ⌈m/16⌉` 64-bit limbs, element `j` in bits
//! `4(j mod 16) .. 4(j mod 16) + 3` of limb `⌊j/16⌋`: the little-endian reading of its byte
//! encoding, which puts element `2i` in the low nibble of byte `i` (`Encode_vec`). Elements past
//! `m` in the last limb are zero. The operations on m-vectors take arrays `[u64; L]`, with `L` a
//! constant of the parameter set ([`crate::params::with_shape`]).
//!
//! No product branches on its operands, indexes memory with them or multiplies them as integers.
//! The product of an m-vector `e` by a scalar `c` sums the multiples `e`, `x·e`, `x²·e` and `x³·e`
//! ([`x_powers`], shifts and XORs) selected by masks of the bits of `c` ([`Masks`],
//! [`madd_masked`]). The multiples serve every scalar that multiplies `e`, so a product costs four
//! masks and XORs a limb, where the reference's `m_vec_mul_add` multiplies four times (its form is
//! kept for the tests, `Mults` and `madd`). The scalar products select with masks too. The masks
//! pass through an optimization barrier, without which the compiler, knowing a mask to be 0 or all
//! ones, may turn a masked select into a branch (the reference XORs a volatile zero into the
//! scalar for the same reason).

use alloc::vec::Vec;
use core::hint::black_box;

use zeroize::Zeroize;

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
#[cfg(test)]
#[inline(always)]
fn mul_table(c: u8) -> u32 {
    let x = u32::from(c) * 0x0804_0201;
    let high = x & 0xf0f0_f0f0;
    x ^ (high >> 4) ^ (high >> 3)
}

/// The factors `c`, `c·x`, `c·x²` and `c·x³` of a scalar `c`, by which [`madd`] multiplies the
/// four bit planes of an m-vector: the reference's form of the product, for the tests.
#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Mults([u64; 4]);

#[cfg(test)]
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
#[cfg(test)]
#[inline(always)]
pub(crate) fn mul_limb(s: u64, c: &Mults) -> u64 {
    ((s & LSB) * c.0[0])
        ^ (((s >> 1) & LSB) * c.0[1])
        ^ (((s >> 2) & LSB) * c.0[2])
        ^ (((s >> 3) & LSB) * c.0[3])
}

/// The masks of the bits of a scalar `c`: mask `b` all ones if bit `b` of `c` is set, else zero.
/// With the multiples of an m-vector by $`x^b`$ ([`x_powers`]) they give its product by `c`
/// without multiplications ([`madd_masked`]). The masks pass through an optimization barrier, so
/// that the compiler cannot turn their use into a select or a branch.
#[derive(Clone, Copy, Default, Zeroize)]
pub(crate) struct Masks([u64; 4]);

impl Masks {
    /// The masks of `c`, a nibble.
    #[inline(always)]
    pub(crate) fn new(c: u8) -> Self {
        Self(black_box(core::array::from_fn(|b| {
            0u64.wrapping_sub(u64::from((c >> b) & 1))
        })))
    }
}

/// `x · s` for the sixteen elements of a limb: each nibble shifted up, the bit pushed out of a
/// nibble folded back as `x^4 = x + 1`.
#[inline(always)]
fn times_x(s: u64) -> u64 {
    let t = s & MSB;
    let u = t >> 3;
    ((s ^ t) << 1) ^ u ^ (u << 1)
}

/// `s`, `x·s`, `x²·s` and `x³·s` for one limb, for [`mul_limb_masked`].
#[inline(always)]
pub(crate) fn limb_x_powers(s: u64) -> [u64; 4] {
    let x1 = times_x(s);
    let x2 = times_x(x1);
    [s, x1, x2, times_x(x2)]
}

/// `c · s` for the sixteen elements of a limb, from the multiples of [`limb_x_powers`] and the
/// masks of `c`.
#[inline(always)]
pub(crate) fn mul_limb_masked(powers: &[u64; 4], c: &Masks) -> u64 {
    (powers[0] & c.0[0]) ^ (powers[1] & c.0[1]) ^ (powers[2] & c.0[2]) ^ (powers[3] & c.0[3])
}

/// `e`, `x·e`, `x²·e` and `x³·e`, for [`madd_masked`]: computed once for an m-vector that many
/// scalars multiply.
#[inline(always)]
pub(crate) fn x_powers<const L: usize>(e: &[u64; L]) -> [[u64; L]; 4] {
    let x1 = e.map(times_x);
    let x2 = x1.map(times_x);
    let x3 = x2.map(times_x);
    [*e, x1, x2, x3]
}

/// `acc += c · e` from the multiples of `e` by the powers of `x` and the masks of `c`:
/// $`c \cdot e = \sum_b c_b x^b e`$.
#[inline(always)]
pub(crate) fn madd_masked<const L: usize>(acc: &mut [u64; L], powers: &[[u64; L]; 4], c: &Masks) {
    for (l, a) in acc.iter_mut().enumerate() {
        *a ^= (powers[0][l] & c.0[0])
            ^ (powers[1][l] & c.0[1])
            ^ (powers[2][l] & c.0[2])
            ^ (powers[3][l] & c.0[3]);
    }
}

/// `acc += c · src` for m-vectors (`m_vec_mul_add`), the reference's form, for the tests.
#[cfg(test)]
#[inline(always)]
pub(crate) fn madd<const L: usize>(acc: &mut [u64; L], src: &[u64; L], c: &Mults) {
    for (a, &s) in acc.iter_mut().zip(src) {
        *a ^= mul_limb(s, c);
    }
}

/// `acc += src` for m-vectors (`m_vec_add`).
#[inline(always)]
pub(crate) fn add<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        *a ^= s;
    }
}

/// `acc += x · src` (`m_vec_mul_add_x`): `(t >> 3) · 3` of the reference as `u ^ (u << 1)`, its
/// set bits four apart so that no carry occurs, which lets the compiler use vector instructions
/// that have no 64-bit multiplication (NEON).
#[inline(always)]
fn add_times_x<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        let t = s & MSB;
        let u = t >> 3;
        *a ^= ((s ^ t) << 1) ^ u ^ (u << 1);
    }
}

/// `acc += x⁻¹ · src`, with $`x^{-1} = x^3 + 1`$ (`m_vec_mul_add_x_inv`): `t · 9` of the
/// reference as `t ^ (t << 3)`, as in [`add_times_x`].
#[inline(always)]
fn add_times_x_inv<const L: usize>(acc: &mut [u64; L], src: &[u64; L]) {
    for (a, &s) in acc.iter_mut().zip(src) {
        let t = s & LSB;
        *a ^= ((s ^ t) >> 1) ^ t ^ (t << 3);
    }
}

/// $`\sum_{b=1}^{15} b \cdot \mathit{bins}_b`$ for sixteen bins (`m_vec_multiply_bins`): the
/// reference's chain of multiplications by `x` and $`x^{-1}`$, which leaves the sum in bin 1.
/// Each of the bins 2 to 15 is read once, as a source, and neither read nor written after that,
/// so the chain empties it there, and then bin 1: the bins are left empty for the next sum but for
/// bin 0, which no sum reads.
#[inline]
pub(crate) fn multiply_bins<const L: usize>(bins: &mut [[u64; L]; 16]) -> [u64; L] {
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
    for (from, to, times_x) in STEPS {
        let [src, dst] = bins
            .get_disjoint_mut([from, to])
            .expect("two different bins");
        if times_x {
            add_times_x(dst, src);
        } else {
            add_times_x_inv(dst, src);
        }
        *src = [0; L];
    }
    core::mem::replace(&mut bins[1], [0; L])
}

/// `Decode_vec`: the first `out.len()` nibbles of `bytes`, the low nibble of each byte first.
pub(crate) fn decode(bytes: &[u8], out: &mut [u8]) {
    // pairs of elements from whole bytes, a loop that LLVM vectorizes (one byte, its two nibbles
    // at a time, it ran at about 5 cycles a byte on Zen 3)
    let (pairs, last) = out.as_chunks_mut::<2>();
    for (pair, &byte) in pairs.iter_mut().zip(bytes) {
        *pair = [byte & 0xf, byte >> 4];
    }
    if let [e] = last {
        *e = bytes[pairs.len()] & 0xf;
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

/// One m-vector of `MB` bytes into `L` limbs, zero past its last element (`unpack_m_vecs`). The
/// bytes may be secret (`L`, a secret key's own encoding): the caller wipes `buf`, which holds a
/// copy.
#[inline(always)]
fn unpack_m_vec<const L: usize, const MB: usize>(
    bytes: &[u8; MB],
    buf: &mut [[u8; 8]; L],
) -> [u64; L] {
    buf.as_flattened_mut()[..MB].copy_from_slice(bytes);
    core::array::from_fn(|l| u64::from_le_bytes(buf[l]))
}

/// The m-vectors of `MB` bytes each in `bytes` into `out`, `L` limbs each (`unpack_m_vecs`).
pub(crate) fn unpack_m_vecs<const L: usize, const MB: usize>(bytes: &[u8], out: &mut [[u64; L]]) {
    let (vecs, rest) = bytes.as_chunks::<MB>();
    debug_assert!(rest.is_empty() && vecs.len() == out.len());
    let mut buf = [[0u8; 8]; L];
    for (src, dst) in vecs.iter().zip(out.iter_mut()) {
        *dst = unpack_m_vec(src, &mut buf);
    }
    // the last vector may be secret (L, a secret key's own encoding)
    side_channel_toolkit::wipe::wipe(buf.as_flattened_mut());
}

/// The m-vectors of `bytes`, `MB` bytes each, appended to `out` (for buffers filled without
/// being zeroed first). Public data only: the copies are not wiped.
pub(crate) fn unpack_m_vecs_into<const L: usize, const MB: usize>(
    bytes: &[u8],
    out: &mut Vec<[u64; L]>,
) {
    const { assert!(8 * (L - 1) < MB && MB <= 8 * L) };
    let (vecs, rest) = bytes.as_chunks::<MB>();
    debug_assert!(rest.is_empty());
    out.reserve(vecs.len());
    let start = out.len();
    let spare = &mut out.spare_capacity_mut()[..vecs.len()];
    // one copy a vector, written in place: the last limb zeroed, then the `MB` bytes over it,
    // which leave its padding (the bytes from `MB` to `8 L`) zero
    for (src, dst) in vecs.iter().zip(spare.iter_mut()) {
        let limbs = dst.as_mut_ptr().cast::<u64>();
        // SAFETY: `dst` is `L` limbs, `8 L ≥ MB` bytes, and `src` is `MB` bytes elsewhere.
        unsafe {
            limbs.add(L - 1).write(0);
            core::ptr::copy_nonoverlapping(src.as_ptr(), limbs.cast::<u8>(), MB);
        }
    }
    // SAFETY: every limb of the `vecs.len()` vectors past `start` was written.
    unsafe { out.set_len(start + vecs.len()) };
    if cfg!(target_endian = "big") {
        for limb in out[start..].as_flattened_mut() {
            *limb = u64::from_le(*limb);
        }
    }
}

/// The inverse of [`unpack_m_vecs`] (`pack_m_vecs`).
pub(crate) fn pack_m_vecs<const L: usize, const MB: usize>(limbs: &[[u64; L]], out: &mut [u8]) {
    let (vecs, rest) = out.as_chunks_mut::<MB>();
    debug_assert!(rest.is_empty() && vecs.len() == limbs.len());
    let mut buf = [[0u8; 8]; L];
    for (src, dst) in limbs.iter().zip(vecs.iter_mut()) {
        for (b, limb) in buf.iter_mut().zip(src) {
            *b = limb.to_le_bytes();
        }
        dst.copy_from_slice(&buf.as_flattened()[..MB]);
    }
    side_channel_toolkit::wipe::wipe(buf.as_flattened_mut());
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
            let mut masked = acc0;
            madd_masked(&mut masked, &x_powers(&s), &Masks::new(c));
            assert_eq!(masked, acc);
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
        let mut bins: [[u64; 2]; 16] = core::array::from_fn(|b| {
            core::array::from_fn(|l| {
                let i = (2 * b + l) as u64;
                i.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(i as u32)
            })
        });
        let mut expected = [0u64; 2];
        for (b, bin) in bins.iter().enumerate().skip(1) {
            madd(&mut expected, bin, &Mults::new(b as u8));
        }
        let bin0 = bins[0];
        assert_eq!(multiply_bins(&mut bins), expected);
        // emptied for the next sum, but for bin 0, which is not read
        assert_eq!(bins[0], bin0);
        assert!(bins[1..].iter().all(|b| *b == [0; 2]));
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
        let mut limbs = vec![[0u64; 7]; 2];
        unpack_m_vecs::<7, 54>(&packed, &mut limbs);
        assert_eq!(limbs[0][6] >> 48, 0);
        assert_eq!(element(&limbs[1], 1), packed[54] >> 4);
        let mut appended = Vec::new();
        unpack_m_vecs_into::<7, 54>(&packed, &mut appended);
        assert_eq!(appended, limbs);
        // appended after what a vector holds already, its padding zero over old memory
        let mut after = vec![[u64::MAX; 7]];
        after.reserve(8);
        unpack_m_vecs_into::<7, 54>(&packed, &mut after);
        assert_eq!(after[0], [u64::MAX; 7]);
        assert_eq!(&after[1..], &limbs[..]);
        let mut repacked = vec![0u8; 2 * 54];
        pack_m_vecs::<7, 54>(&limbs, &mut repacked);
        assert_eq!(repacked, packed);
    }
}
