//! The fields of the specification (section 3.1, Table 6, `mqom/field.py`): GF(16) and GF(256)
//! over GF(2), GF(2¹⁶) over GF(256), and the lifts of the base fields into the extension.
//!
//! An extension element is a `u16`, `e0 + 256·e1` for `e0 + e1·ν` (a GF(256) element has
//! `e1 = 0`), as the integer representation of the Python reference. Every product here is
//! branch-free and reads no table, since its operands may be secret.

use crate::params::{Base, Ext};

/// ξ⁵, the constant term of ν² = ν + ξ⁵.
pub(crate) const XI5: u8 = 0x20;

/// `a·ξ` in GF(256) (the polynomial `0x11b`).
#[inline(always)]
pub(crate) const fn xtime(a: u8) -> u8 {
    (a << 1) ^ (0u8.wrapping_sub(a >> 7) & 0x1b)
}

/// `a·b` in GF(256), constant time: shift and add under the masks of the bits of `b`.
#[inline]
pub(crate) const fn mul8(a: u8, b: u8) -> u8 {
    let mut r = 0u8;
    let mut a = a;
    let mut i = 0;
    while i < 8 {
        r ^= a & 0u8.wrapping_sub((b >> i) & 1);
        a = xtime(a);
        i += 1;
    }
    r
}

/// `a·b` in GF(2¹⁶): `(a0 + a1ν)(b0 + b1ν) = a0b0 + ξ⁵a1b1 + (a0b1 + a1b0 + a1b1)ν`, with three
/// products of GF(256) (`F2to16.__mul__`).
#[inline]
pub(crate) const fn mul16(a: u16, b: u16) -> u16 {
    let (a0, a1) = (a as u8, (a >> 8) as u8);
    let (b0, b1) = (b as u8, (b >> 8) as u8);
    let lead = mul8(a1, b1);
    let cnst = mul8(a0, b0);
    let r0 = cnst ^ mul8(XI5, lead);
    let r1 = cnst ^ mul8(a0 ^ a1, b0 ^ b1);
    r0 as u16 | ((r1 as u16) << 8)
}

/// The image of the GF(16) element `v` (a nibble) in GF(256): the morphism `ρ ↦ ξ⁷ + ξ⁶ + ξ⁵`,
/// which is GF(2)-linear, as the sum of the images of its bits (`LUT_LIFTING_F16_F256`).
#[inline]
pub(crate) const fn lift16(v: u8) -> u8 {
    const IMAGES: [u8; 4] = [0x01, 0xe0, 0x5d, 0xb0];
    let mut r = 0;
    let mut i = 0;
    while i < 4 {
        r ^= IMAGES[i] & 0u8.wrapping_sub((v >> i) & 1);
        i += 1;
    }
    r
}

impl Ext {
    /// `a·b` in K.
    #[inline]
    pub(crate) fn mul(self, a: u16, b: u16) -> u16 {
        match self {
            Ext::Gf256 => u16::from(mul8(a as u8, b as u8)),
            Ext::Gf65536 => mul16(a, b),
        }
    }

    /// Element `j` of a serialized vector over K.
    #[inline]
    pub(crate) fn get(self, bytes: &[u8], j: usize) -> u16 {
        match self {
            Ext::Gf256 => u16::from(bytes[j]),
            Ext::Gf65536 => u16::from_le_bytes([bytes[2 * j], bytes[2 * j + 1]]),
        }
    }

    /// Writes element `j` of a serialized vector over K.
    #[inline]
    pub(crate) fn set(self, bytes: &mut [u8], j: usize, v: u16) {
        match self {
            Ext::Gf256 => bytes[j] = v as u8,
            Ext::Gf65536 => bytes[2 * j..2 * j + 2].copy_from_slice(&v.to_le_bytes()),
        }
    }

    /// The evaluation point ω_i, the Gray code of `i` read as coordinates in the canonical
    /// GF(2)-basis of K (spec, section 3.1).
    #[inline]
    pub(crate) const fn omega(i: usize) -> u16 {
        (i ^ (i >> 1)) as u16
    }
}

impl Base {
    /// Element `j` of a serialized vector over F: a bit or a nibble.
    #[inline]
    pub(crate) fn get(self, bytes: &[u8], j: usize) -> u8 {
        match self {
            Base::Gf2 => (bytes[j / 8] >> (j % 8)) & 1,
            Base::Gf16 => (bytes[j / 2] >> (4 * (j % 2))) & 0xf,
        }
    }

    /// The image of an element of F in K.
    #[inline]
    pub(crate) fn lift(self, v: u8) -> u16 {
        match self {
            Base::Gf2 => u16::from(v),
            Base::Gf16 => u16::from(lift16(v)),
        }
    }
}

/// Eight GF(256) elements times ξ, in a word.
#[inline(always)]
pub(crate) const fn xtime_word(x: u64) -> u64 {
    const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const HIGH: u64 = 0x0101_0101_0101_0101;
    ((x & LOW7) << 1) ^ (((x >> 7) & HIGH) * 0x1b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Peasant multiplication with reduction, as `_gf_mul` of `field_lut.py`.
    fn gf_mul(a: u32, b: u32, degree: u32, modulus: u32) -> u32 {
        let mut r = 0;
        for i in 0..degree {
            if (b >> i) & 1 == 1 {
                r ^= a << i;
            }
        }
        for i in (degree..2 * degree - 1).rev() {
            if (r >> i) & 1 == 1 {
                r ^= modulus << (i - degree);
            }
        }
        r
    }

    #[test]
    fn gf256_against_schoolbook() {
        for a in 0..=255u8 {
            assert_eq!(u32::from(xtime(a)), gf_mul(u32::from(a), 2, 8, 0x11b));
            for b in 0..=255u8 {
                assert_eq!(
                    u32::from(mul8(a, b)),
                    gf_mul(u32::from(a), u32::from(b), 8, 0x11b)
                );
            }
        }
        let x = u64::from_le_bytes([0x80, 0x01, 0xff, 0x53, 0, 0x7f, 0xca, 0x1b]);
        let expected = x.to_le_bytes().map(xtime);
        assert_eq!(xtime_word(x).to_le_bytes(), expected);
    }

    #[test]
    fn lift_is_the_table_of_the_reference() {
        const LUT_LIFTING_F16_F256: [u8; 16] = [
            0, 1, 224, 225, 93, 92, 189, 188, 176, 177, 80, 81, 237, 236, 13, 12,
        ];
        for v in 0..16u8 {
            assert_eq!(lift16(v), LUT_LIFTING_F16_F256[usize::from(v)]);
        }
        // a field morphism: products of GF(16) go to products of GF(256)
        for a in 0..16u8 {
            for b in 0..16u8 {
                let p = gf_mul(u32::from(a), u32::from(b), 4, 0x13) as u8;
                assert_eq!(lift16(p), mul8(lift16(a), lift16(b)));
            }
        }
    }

    #[test]
    fn gf65536_is_a_field() {
        // ν² = ν + ξ⁵, and the product is commutative, associative and distributive on samples
        let nu = 0x0100u16;
        assert_eq!(mul16(nu, nu), nu | u16::from(XI5));
        let samples = [
            0u16, 1, 2, 0x0100, 0xffff, 0x1234, 0xabcd, 0x8001, 0x00ff, 0x5a5a,
        ];
        for &a in &samples {
            assert_eq!(mul16(a, 1), a);
            for &b in &samples {
                assert_eq!(mul16(a, b), mul16(b, a));
                for &c in &samples {
                    assert_eq!(mul16(mul16(a, b), c), mul16(a, mul16(b, c)));
                    assert_eq!(mul16(a, b ^ c), mul16(a, b) ^ mul16(a, c));
                }
            }
        }
        // every non-zero element has an inverse (a^(2¹⁶−2)), on samples
        for &a in samples.iter().filter(|&&a| a != 0) {
            let mut inv = 1u16;
            let mut base = a;
            let mut e = 0xfffeu32;
            while e > 0 {
                if e & 1 == 1 {
                    inv = mul16(inv, base);
                }
                base = mul16(base, base);
                e >>= 1;
            }
            assert_eq!(mul16(a, inv), 1, "{a:#x}");
        }
    }
}
