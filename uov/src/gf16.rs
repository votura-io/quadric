//! Arithmetic in GF(16) = GF(2)\[x\]/(x⁴ + x + 1), the field of uov-Is (`gf16.h` of the reference,
//! the field of quadric-mayo), and the packing of its elements two to a byte.
//!
//! An element is a byte below 16, its bit `i` the coefficient of `xⁱ`. This crate keeps one
//! element a byte, so that the layouts and the vector code of GF(256) serve GF(16) as they are:
//! the table of a GF(16) scalar `c` has the products `c · i` in its low half and zeros in its high
//! half ([`table`]), and the lookups of GF(256) by the two nibbles of a byte below 16 give its
//! product.
//! The encodings pack two elements a byte, the element of even index in the low nibble, as the
//! reference's `gf16v_get_ele` and quadric-mayo's `Encode_vec`.
//!
//! Every function is free of branches and memory addresses that depend on its operands, which may
//! be secret.

use alloc::vec::Vec;

use crate::gf256::MulTable;

/// $`a \cdot x`$ for an element `a` (multiplication by the generator $`x`$): the shift, and
/// $`x^4 = x + 1`$ where the top bit was set.
#[inline(always)]
pub const fn xtime(a: u8) -> u8 {
    ((a << 1) & 0x0e) ^ (0u8.wrapping_sub((a >> 3) & 1) & 3)
}

/// $`a \cdot b`$ for elements `a` and `b`, constant time (the reference's `gf16_mul`): the
/// carry-less product of the nibbles under masks of the bits of `b`, then the reduction of the
/// bits from $`x^4`$ on by $`x^4 = x + 1`$, $`x^5 = x^2 + x`$, $`x^6 = x^3 + x^2`$, which is the
/// high part times $`1 + x`$. Only the low nibbles of the operands count.
#[inline]
pub const fn mul(a: u8, b: u8) -> u8 {
    let a = a & 0x0f;
    let mut p = 0u8;
    let mut i = 0;
    while i < 4 {
        p ^= (a << i) & 0u8.wrapping_sub((b >> i) & 1);
        i += 1;
    }
    let top = p >> 4;
    (p ^ top ^ (top << 1)) & 0x0f
}

/// $`a^{-1} = a^{14}`$, with $`0^{-1} = 0`$, constant time (the reference's `gf16_inv`,
/// $`a^8 \cdot a^4 \cdot a^2`$).
pub const fn inv(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a4 = mul(a2, a2);
    let a8 = mul(a4, a4);
    mul(a8, mul(a4, a2))
}

/// The table of `c` for the vector code of `gf256`: `lo[i] = c · i`, `hi` all zeros, so that the
/// lookups of an element below 16 by its two nibbles give its product.
pub(crate) const fn table(c: u8) -> MulTable {
    let mut lo = [0u8; 16];
    let mut i = 1;
    while i < 16 {
        lo[i] = mul(c, i as u8);
        i += 1;
    }
    MulTable::from_halves(lo, [0; 16])
}

/// The table of `c` for vectors packed two elements a byte: `lo[i] = c · i` and
/// `hi[i] = (c · i) << 4`, so that the lookups of GF(256) by the two nibbles of a byte give the
/// products of its two elements, each in its own nibble (`gf256::Gf16Packed`).
pub(crate) const fn packed_table(c: u8) -> MulTable {
    let mut lo = [0u8; 16];
    let mut hi = [0u8; 16];
    let mut i = 1;
    while i < 16 {
        lo[i] = mul(c, i as u8);
        hi[i] = lo[i] << 4;
        i += 1;
    }
    MulTable::from_halves(lo, hi)
}

/// Products of elements by a scalar without lookup tables, eight elements (bytes below 16) at a
/// time in a `u64`, as the module `swar` of `gf256`: the vector is doubled three times (`xtime` on
/// every byte at once, without a multiplication) and each multiple is added under a mask made from
/// one bit of the scalar. The `_packed` functions do the same on vectors packed two elements a
/// byte, sixteen elements a word, with `xtime` on every nibble.
#[cfg_attr(not(feature = "constant-time"), allow(dead_code))]
pub(crate) mod swar {
    /// The bits 0 to 2 of every byte.
    const LOW3: u64 = 0x0707_0707_0707_0707;
    /// The lowest bit of every byte.
    const ONES: u64 = 0x0101_0101_0101_0101;

    /// `xtime` on each of the eight elements of `v`: bit 3 of a byte, shifted out, comes back as
    /// $`x + 1`$, the bits `1 + x` of `t ⊕ (t << 1)`.
    #[inline(always)]
    fn xtime8(v: u64) -> u64 {
        let top = (v >> 3) & ONES;
        ((v & LOW3) << 1) ^ top ^ (top << 1)
    }

    /// The masks `0 − c_i` of the four bits `c_i` of `c`, through an optimization barrier (see
    /// `gf256`'s `swar::masks`).
    #[inline(always)]
    pub(crate) fn masks(c: u8) -> [u64; 4] {
        core::hint::black_box(core::array::from_fn(|i| {
            0u64.wrapping_sub(u64::from((c >> i) & 1))
        }))
    }

    /// `c` times each of the eight elements of `v`, for the masks `m` of `c` ([`masks`]).
    #[inline(always)]
    pub(crate) fn mul8(v: u64, m: &[u64; 4]) -> u64 {
        let mut v = v;
        let mut r = v & m[0];
        let mut i = 1;
        while i < 4 {
            v = xtime8(v);
            r ^= v & m[i];
            i += 1;
        }
        r
    }

    /// The `n < 8` bytes of `src` in the low bytes of a `u64`.
    #[inline(always)]
    fn load_tail(src: &[u8]) -> u64 {
        let mut b = [0u8; 8];
        b[..src.len()].copy_from_slice(src);
        u64::from_le_bytes(b)
    }

    /// `acc += c · x` over the common length of the two slices.
    #[inline]
    pub(crate) fn madd(acc: &mut [u8], x: &[u8], c: u8) {
        let n = acc.len().min(x.len());
        let m = masks(c);
        let (acc8, acc_tail) = acc[..n].as_chunks_mut::<8>();
        let (x8, x_tail) = x[..n].as_chunks::<8>();
        for (a, b) in acc8.iter_mut().zip(x8) {
            *a = (u64::from_le_bytes(*a) ^ mul8(u64::from_le_bytes(*b), &m)).to_le_bytes();
        }
        if !acc_tail.is_empty() {
            let r = load_tail(acc_tail) ^ mul8(load_tail(x_tail), &m);
            acc_tail.copy_from_slice(&r.to_le_bytes()[..x_tail.len()]);
        }
    }

    /// `x = c · x`.
    #[inline]
    pub(crate) fn scale(x: &mut [u8], c: u8) {
        let m = masks(c);
        let (x8, x_tail) = x.as_chunks_mut::<8>();
        for b in x8.iter_mut() {
            *b = mul8(u64::from_le_bytes(*b), &m).to_le_bytes();
        }
        if !x_tail.is_empty() {
            let r = mul8(load_tail(x_tail), &m).to_le_bytes();
            let n = x_tail.len();
            x_tail.copy_from_slice(&r[..n]);
        }
    }

    /// Bits 0 to 2 of every nibble.
    const LOW3_NIBBLES: u64 = 0x7777_7777_7777_7777;
    /// The lowest bit of every nibble.
    const ONES_NIBBLES: u64 = 0x1111_1111_1111_1111;

    /// `xtime` on each of the sixteen elements of `v`, packed two a byte: bit 3 of a nibble,
    /// shifted out, comes back as $`x + 1`$ within the nibble (`t · 3` for the bits `t` that stay
    /// one apart, so nothing carries into the next nibble).
    #[inline(always)]
    fn xtime16(v: u64) -> u64 {
        ((v & LOW3_NIBBLES) << 1) ^ (((v >> 3) & ONES_NIBBLES) * 3)
    }

    /// `c` times each of the sixteen elements of `v`, packed two a byte, for the masks `m` of `c`.
    #[inline(always)]
    pub(crate) fn mul16(v: u64, m: &[u64; 4]) -> u64 {
        let mut v = v;
        let mut r = v & m[0];
        let mut i = 1;
        while i < 4 {
            v = xtime16(v);
            r ^= v & m[i];
            i += 1;
        }
        r
    }

    /// `acc += c · x` over the common length of the two slices, packed two elements a byte.
    #[inline]
    pub(crate) fn madd_packed(acc: &mut [u8], x: &[u8], c: u8) {
        let n = acc.len().min(x.len());
        let m = masks(c);
        let (acc8, acc_tail) = acc[..n].as_chunks_mut::<8>();
        let (x8, x_tail) = x[..n].as_chunks::<8>();
        for (a, b) in acc8.iter_mut().zip(x8) {
            *a = (u64::from_le_bytes(*a) ^ mul16(u64::from_le_bytes(*b), &m)).to_le_bytes();
        }
        if !acc_tail.is_empty() {
            let r = load_tail(acc_tail) ^ mul16(load_tail(x_tail), &m);
            acc_tail.copy_from_slice(&r.to_le_bytes()[..x_tail.len()]);
        }
    }

    /// `x = c · x`, packed two elements a byte.
    #[inline]
    pub(crate) fn scale_packed(x: &mut [u8], c: u8) {
        let m = masks(c);
        let (x8, x_tail) = x.as_chunks_mut::<8>();
        for b in x8.iter_mut() {
            *b = mul16(u64::from_le_bytes(*b), &m).to_le_bytes();
        }
        if !x_tail.is_empty() {
            let r = mul16(load_tail(x_tail), &m).to_le_bytes();
            let n = x_tail.len();
            x_tail.copy_from_slice(&r[..n]);
        }
    }
}

/// Packs `elements` two to a byte into `out` (half as long), the element of even index in the low
/// nibble.
pub(crate) fn pack_into(elements: &[u8], out: &mut [u8]) {
    debug_assert_eq!(elements.len(), 2 * out.len());
    for (byte, pair) in out.iter_mut().zip(elements.as_chunks::<2>().0) {
        *byte = (pair[0] & 0x0f) | (pair[1] << 4);
    }
}

/// `elements` packed two to a byte.
#[cfg(test)]
pub(crate) fn pack(elements: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; elements.len() / 2];
    pack_into(elements, &mut out);
    out
}

/// Unpacks the bytes of `packed` into `out` (twice as long), the low nibble first.
pub(crate) fn unpack_into(packed: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), 2 * packed.len());
    for (pair, &byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(packed) {
        *pair = [byte & 0x0f, byte >> 4];
    }
}

/// `packed` unpacked, one element a byte.
pub(crate) fn unpack(packed: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * packed.len());
    unpack_append(&mut out, packed);
    out
}

/// Appends the elements of `packed` to `out`, one a byte, written once into the spare capacity:
/// zeroing them first, as `resize` would, took a sixth of the expansion of a uov-Is public key
/// (`memset`, M4, 2026-12-09).
pub(crate) fn unpack_append(out: &mut Vec<u8>, packed: &[u8]) {
    let n = 2 * packed.len();
    out.reserve(n);
    let spare = &mut out.spare_capacity_mut()[..n];
    for (pair, &byte) in spare.as_chunks_mut::<2>().0.iter_mut().zip(packed) {
        pair[0].write(byte & 0x0f);
        pair[1].write(byte >> 4);
    }
    // SAFETY: the loop wrote the `n` bytes after the length, two for each of the `n / 2` bytes of
    // `packed`, and `reserve` made room for them.
    unsafe { out.set_len(out.len() + n) };
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    /// Schoolbook multiplication followed by reduction modulo x⁴ + x + 1, independent of `mul`.
    fn mul_reference(a: u8, b: u8) -> u8 {
        let mut product: u8 = 0;
        for i in 0..4 {
            if (b >> i) & 1 == 1 {
                product ^= a << i;
            }
        }
        for i in (4..8).rev() {
            if (product >> i) & 1 == 1 {
                product ^= 0x13 << (i - 4);
            }
        }
        product
    }

    #[test]
    fn multiplication_matches_schoolbook_on_every_pair() {
        for a in 0..16u8 {
            let t = table(a);
            assert_eq!(t.scalar(), a);
            for b in 0..16u8 {
                let expected = mul_reference(a, b);
                assert_eq!(mul(a, b), expected, "{a} * {b}");
                assert_eq!(t.mul(b), expected, "{a} * {b} by table");
            }
            assert_eq!(xtime(a), mul_reference(a, 2), "x · {a}");
        }
    }

    /// The products of the reference's tables (x⁴ = x + 1): x · x³ = x + 1, (x + 1)² = x² + 1.
    #[test]
    fn known_products_of_the_field() {
        assert_eq!(mul(2, 8), 3);
        assert_eq!(mul(3, 3), 5);
        assert_eq!(inv(0), 0);
        for a in 1..16u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
    }

    /// The products without tables against the schoolbook, for every scalar and every length
    /// up to 40, and the packing both ways.
    #[test]
    fn products_without_tables_and_packing() {
        let mut rng = StdRng::seed_from_u64(0x6766_3136);
        for c in 0..16u8 {
            for len in 0..=40 {
                let x: Vec<u8> = (0..len).map(|_| rng.random_range(0..16)).collect();
                let acc: Vec<u8> = (0..len).map(|_| rng.random_range(0..16)).collect();
                let mut a = acc.clone();
                swar::madd(&mut a, &x, c);
                let expected: Vec<u8> = acc
                    .iter()
                    .zip(&x)
                    .map(|(&s, &t)| s ^ mul_reference(c, t))
                    .collect();
                assert_eq!(a, expected, "madd, c = {c}, len = {len}");
                let mut y = x.clone();
                swar::scale(&mut y, c);
                let expected: Vec<u8> = x.iter().map(|&t| mul_reference(c, t)).collect();
                assert_eq!(y, expected, "scale, c = {c}, len = {len}");
            }
        }
        let bytes: Vec<u8> = (0..=255).collect();
        let elements = unpack(&bytes);
        assert_eq!(&elements[..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(&elements[32..34], &[0, 1]);
        assert!(elements.iter().all(|&e| e < 16));
        assert_eq!(pack(&elements), bytes);
        let mut appended = vec![7u8];
        unpack_append(&mut appended, &bytes[..3]);
        assert_eq!(appended, [7, 0, 0, 1, 0, 2, 0]);
    }
}
