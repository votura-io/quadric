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

/// [`mul8`] at run time: on x86-64 the running product and `b` in general registers
/// ([`crate::barrier::opaque`]). LLVM vectorized the eight steps of [`mul8`] where the target has
/// AVX2, with `VMOVMSKPS` and, for AMD Zen 3, `INSERTQ` (SSE4a), neither on Intel's list of
/// data-operand-independent-timing instructions. Elsewhere [`mul8`].
#[cfg_attr(
    all(
        quadric_mqom_memory = "low",
        target_arch = "aarch64",
        target_feature = "neon"
    ),
    allow(dead_code)
)]
#[inline]
pub(crate) fn mul8_rt(a: u8, b: u8) -> u8 {
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "x86"
    ))]
    {
        let b = crate::barrier::opaque(u64::from(b));
        // the bit's mask hidden too: `(b >> i) & 1` stays `SHR` and `AND`, not `BEXTR`
        let one = crate::barrier::opaque(1);
        let mut a = a;
        let mut r = 0u64;
        for i in 0..8 {
            r = crate::barrier::opaque(r ^ (u64::from(a) & 0u64.wrapping_sub((b >> i) & one)));
            a = xtime(a);
        }
        r as u8
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "x86"
    )))]
    {
        mul8(a, b)
    }
}

/// [`mul16`] at run time, by [`mul8_rt`].
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[inline]
pub(crate) fn mul16_rt(a: u16, b: u16) -> u16 {
    let (a0, a1) = (a as u8, (a >> 8) as u8);
    let (b0, b1) = (b as u8, (b >> 8) as u8);
    let lead = mul8_rt(a1, b1);
    let cnst = mul8_rt(a0, b0);
    let r0 = cnst ^ mul8_rt(XI5, lead);
    let r1 = cnst ^ mul8_rt(a0 ^ a1, b0 ^ b1);
    u16::from(r0) | (u16::from(r1) << 8)
}

/// `a·b` in GF(2¹⁶): `(a0 + a1ν)(b0 + b1ν) = a0b0 + ξ⁵a1b1 + (a0b1 + a1b0 + a1b1)ν`, with three
/// products of GF(256) (`F2to16.__mul__`). On AArch64 [`Ext::mul`] takes the assembly product, and
/// this one checks it in the tests and computes constants at compile time.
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
    let mut r = 0;
    let mut i = 0;
    while i < 4 {
        r ^= LIFT_IMAGES[i] & 0u8.wrapping_sub((v >> i) & 1);
        i += 1;
    }
    r
}

/// The images of the four bits of a nibble under [`lift16`].
const LIFT_IMAGES: [u8; 4] = [0x01, 0xe0, 0x5d, 0xb0];

/// [`lift16`] at run time, of secrets: on x86-64 and x86 the mask of each bit hidden
/// ([`crate::barrier::mask8`]), so that `(v >> i) & 1` stays `SHR` and `AND` and does not become
/// `BEXTR` (BMI), which Intel's list does not name. Elsewhere [`lift16`].
#[inline]
pub(crate) fn lift16_rt(v: u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let one = crate::barrier::mask8(1);
        let mut r = 0;
        for (i, &image) in LIFT_IMAGES.iter().enumerate() {
            r ^= image & 0u8.wrapping_sub((v >> i) & one);
        }
        r
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        lift16(v)
    }
}

impl Ext {
    /// `a·b` in K. On AArch64 by `clmul_bytes`: LLVM vectorizes the masks of [`mul8`] and
    /// moves the operands into vector registers by `FMOV` (general), which Arm's DIT does not
    /// cover, and the products of signing and of the folding take secrets.
    #[inline]
    pub(crate) fn mul(self, a: u16, b: u16) -> u16 {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        match self {
            Ext::Gf256 => u16::from(clmul_bytes(u64::from(a as u8), u64::from(b as u8)) as u8),
            Ext::Gf65536 => {
                // the three products of [`mul16`] at once: a0b0, a1b1 and (a0 + a1)(b0 + b1)
                let pack = |x: u16| {
                    let (x0, x1) = (u64::from(x as u8), u64::from((x >> 8) as u8));
                    x0 | (x1 << 8) | ((x0 ^ x1) << 16)
                };
                let p = clmul_bytes(pack(a), pack(b));
                let (cnst, lead, mid) = (p as u8, (p >> 8) as u8, (p >> 16) as u8);
                let lead5 = xtime(xtime(xtime(xtime(xtime(lead)))));
                u16::from(cnst ^ lead5) | (u16::from(cnst ^ mid) << 8)
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        match self {
            Ext::Gf256 => u16::from(mul8_rt(a as u8, b as u8)),
            Ext::Gf65536 => mul16_rt(a, b),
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
    /// Element `j` of a serialized vector over F: a bit or a nibble. On x86-64 and x86 the byte
    /// goes through a general register ([`crate::barrier::opaque`]): LLVM vectorized the loops over
    /// `j` that unpack x with `VPERMB` where the target has AVX-512 VBMI, which Intel's list of
    /// data-operand-independent-timing instructions does not name. The mask is hidden there too
    /// ([`crate::barrier::mask8`]), so that the shift and the `AND` do not become `BEXTR`.
    #[inline]
    pub(crate) fn get(self, bytes: &[u8], j: usize) -> u8 {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        ))]
        let byte = |i: usize| crate::barrier::opaque(u64::from(bytes[i])) as u8;
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            target_arch = "x86"
        )))]
        let byte = |i: usize| bytes[i];
        match self {
            Base::Gf2 => (byte(j / 8) >> (j % 8)) & crate::barrier::mask8(1),
            Base::Gf16 => (byte(j / 2) >> (4 * (j % 2))) & crate::barrier::mask8(0xf),
        }
    }

    /// The image of an element of F in K.
    #[inline]
    pub(crate) fn lift(self, v: u8) -> u16 {
        match self {
            Base::Gf2 => u16::from(v),
            Base::Gf16 => u16::from(lift16_rt(v)),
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

/// [`xtime_word`] at run time, for words of secrets: on 32-bit Arm the product of the top bits by
/// `0x1b` as XORs of shifts of their masks, hidden by `barrier::opaque_arm` (ARMv6-M has
/// no multiply of 64 bits, and LLVM called the C runtime's `__aeabi_lmul` with them), elsewhere
/// [`xtime_word`], so that the code of other targets stays the same.
#[inline(always)]
pub(crate) fn xtime_word_rt(x: u64) -> u64 {
    #[cfg(target_arch = "arm")]
    {
        const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
        const HIGH: u64 = 0x0101_0101_0101_0101;
        // bytes of 0 or 1: times 0x1b = 0b1_1011 by bits 0, 1, 3 and 4, within each byte
        let m = crate::barrier::opaque_arm((x >> 7) & HIGH);
        ((x & LOW7) << 1) ^ m ^ (m << 1) ^ (m << 3) ^ (m << 4)
    }
    #[cfg(not(target_arch = "arm"))]
    {
        xtime_word(x)
    }
}

/// The eight GF(256) products of the bytes of `a` and `b`, in assembly whose every instruction is
/// a data-independent-time instruction of Arm's DIT (DDI 0487 M.d): `INS` (general) into the
/// vector registers (C7.2.203), `PMULL` (C7.2.258), the reduction by `XTN`, `SHRN`, `PMULL` and
/// `PMUL` (C7.2.461, C7.2.300, C7.2.257), `EOR` (C7.2.43), and `UMOV` back (C7.2.430). Each
/// product of degree at most 14 reduces modulo ξ⁸ + ξ⁴ + ξ³ + ξ + 1 as in [`LaneDot`].
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
fn clmul_bytes(a: u64, b: u64) -> u64 {
    let r: u64;
    // SAFETY: register-only instructions of NEON, which the target has, no memory, no flags.
    unsafe {
        core::arch::asm!(
            "ins {va:v}.d[0], {a:x}",
            "ins {vb:v}.d[0], {b:x}",
            "pmull {p:v}.8h, {va:v}.8b, {vb:v}.8b",
            "movi {c:v}.8b, #0x1b",
            "xtn {va:v}.8b, {p:v}.8h",
            "shrn {vb:v}.8b, {p:v}.8h, #8",
            "pmull {p:v}.8h, {vb:v}.8b, {c:v}.8b",
            "xtn {vb:v}.8b, {p:v}.8h",
            "eor {va:v}.8b, {va:v}.8b, {vb:v}.8b",
            "shrn {vb:v}.8b, {p:v}.8h, #8",
            "pmul {vb:v}.8b, {vb:v}.8b, {c:v}.8b",
            "eor {va:v}.8b, {va:v}.8b, {vb:v}.8b",
            "umov {r:x}, {va:v}.d[0]",
            a = in(reg) a,
            b = in(reg) b,
            r = lateout(reg) r,
            va = out(vreg) _,
            vb = out(vreg) _,
            p = out(vreg) _,
            c = out(vreg) _,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    r
}

/// Eight GF(256) products in a word, byte by byte: shift and add under the masks of the bits of
/// `b`, `a` doubled each time (no branch, no table).
#[cfg_attr(
    any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "arm"
    ),
    allow(dead_code)
)]
#[inline(always)]
pub(crate) const fn mul_word(a: u64, b: u64) -> u64 {
    const LOW: u64 = 0x0101_0101_0101_0101;
    let mut r = 0u64;
    let mut a = a;
    let mut i = 0;
    while i < 8 {
        // each byte all ones where bit i of b is set: bytes of 0 or 1 times 0xff, no carry
        r ^= a & (((b >> i) & LOW) * 0xff);
        a = xtime_word(a);
        i += 1;
    }
    r
}

/// [`mul_word`] at run time: on x86-64 and x86 the running sum and `b` in general registers
/// ([`crate::barrier::opaque`]): on x86 LLVM vectorized the products of the lanes with SSE2's
/// `ANDPD`, `SHUFPS`, `UNPCKLPS` and `MOVLHPS`, which Intel's list of data-operand-independent-
/// timing instructions does not name, and x86-64 has the same chains. Elsewhere [`mul_word`].
#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon"),
    allow(dead_code)
)]
#[inline(always)]
pub(crate) fn mul_word_rt(a: u64, b: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        const LOW: u64 = 0x0101_0101_0101_0101;
        let b = crate::barrier::opaque(b);
        let mut a = crate::barrier::opaque(a);
        let mut r = 0u64;
        for i in 0..8 {
            // bytes of 0 or 1 into 0 or 0xff without borrows between them
            let m = (b >> i) & LOW;
            r = crate::barrier::opaque(r ^ (a & (m << 8).wrapping_sub(m)));
            a = crate::barrier::opaque(xtime_word(a));
        }
        r
    }
    // on 32-bit Arm the masks without a product by 0xff and the doublings by `xtime_word_rt`, so
    // that no secret goes into ARMv6-M's call of `__aeabi_lmul` (`crate::barrier::opaque_arm`)
    #[cfg(target_arch = "arm")]
    {
        const LOW: u64 = 0x0101_0101_0101_0101;
        let mut a = a;
        let mut r = 0u64;
        for i in 0..8 {
            // bytes of 0 or 1 into 0 or 0xff without borrows between them, the shifted masks
            // hidden so that the difference stays a subtraction
            let m = (b >> i) & LOW;
            r ^= a & crate::barrier::opaque_arm(m << 8).wrapping_sub(m);
            a = xtime_word_rt(a);
        }
        r
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm")))]
    {
        mul_word(a, b)
    }
}

/// Eight GF(256) elements times ξ⁵ in a word.
#[inline(always)]
pub(crate) const fn times_xi5_word(x: u64) -> u64 {
    xtime_word(xtime_word(xtime_word(xtime_word(xtime_word(x)))))
}

/// The word of eight copies of `v`: a scalar broadcast to the eight lanes of a word, for the
/// scalar sums of the AVX2 code (`avx2`), its only user.
#[cfg(all(
    quadric_mqom_memory = "low",
    target_arch = "x86_64",
    target_feature = "sse2"
))]
#[inline(always)]
pub(crate) const fn splat_byte(v: u8) -> u64 {
    v as u64 * 0x0101_0101_0101_0101
}

/// The word of eight copies of a secret `v` at run time: on 32-bit Arm by shifts of `v` hidden by
/// `barrier::opaque_arm`, not by a product (ARMv6-M's `__aeabi_lmul`), elsewhere the
/// product by `0x0101_0101_0101_0101` as before.
#[cfg_attr(
    all(
        quadric_mqom_memory = "low",
        target_arch = "aarch64",
        target_feature = "neon"
    ),
    allow(dead_code)
)]
#[inline(always)]
pub(crate) fn splat_byte_rt(v: u8) -> u64 {
    #[cfg(target_arch = "arm")]
    {
        let w = crate::barrier::opaque_arm(u64::from(v));
        let w = w | (w << 8);
        let w = w | (w << 16);
        w | (w << 32)
    }
    #[cfg(not(target_arch = "arm"))]
    {
        u64::from(v) * 0x0101_0101_0101_0101
    }
}

/// Sums of lane-by-lane products over the extension field K, `Σ a_k ⊙ b_k` for vectors of
/// lanes packed eight bytes a word (`mq::Lanes`), `W` words a vector: the low bytes `e0` and,
/// for GF(2¹⁶), the high bytes `e1` in words of their own. A product of GF(2¹⁶) is three of
/// GF(256) (`a0b0`, `a1b1` and `(a0 + a1)(b0 + b1)`, as [`mul16`]), and each sum keeps the three
/// apart, so that `ξ⁵·Σ a1b1` comes once at the end. On NEON each product is `PMULL` of eight
/// lanes, the sums stay unreduced (16-bit polynomials, the reduction being linear), and the
/// reduction comes once a sum by `SHRN`, `XTN`, `PMULL` and `PMUL`: data-independent-time
/// instructions (DDI 0487 M.d, C7.2.258, C7.2.300, C7.2.461, C7.2.257), the lanes loaded from and
/// stored to memory, never moved from a general register (`FMOV`). The portable sums are of
/// [`mul_word`].
pub(crate) struct LaneDot<const W: usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    acc: [[core::arch::aarch64::uint16x8_t; W]; 3],
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    acc: [[u64; W]; 3],
}

impl<const W: usize> LaneDot<W> {
    #[inline(always)]
    pub(crate) fn new() -> Self {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target.
        let zero = unsafe { core::arch::aarch64::vdupq_n_u16(0) };
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        let zero = 0u64;
        Self {
            acc: [[zero; W]; 3],
        }
    }

    /// Adds the products of GF(256) of the low words of `a` and `b` (W words each).
    #[inline(always)]
    pub(crate) fn add256(&mut self, a: &[u64], b: &[u64]) {
        let (a, b) = (a.first_chunk::<W>().unwrap(), b.first_chunk::<W>().unwrap());
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target, and every load reads one of the W words.
        unsafe {
            for w in 0..W {
                self.acc[0][w] = neon::mul_add(self.acc[0][w], &a[w], &b[w]);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        for w in 0..W {
            self.acc[0][w] ^= mul_word_rt(a[w], b[w]);
        }
    }

    /// Adds the products of GF(2¹⁶) of `(a_lo, a_hi)` and `(b_lo, b_hi)` (W words each).
    #[inline(always)]
    pub(crate) fn add65536(&mut self, a_lo: &[u64], a_hi: &[u64], b_lo: &[u64], b_hi: &[u64]) {
        let (a0, a1) = (
            a_lo.first_chunk::<W>().unwrap(),
            a_hi.first_chunk::<W>().unwrap(),
        );
        let (b0, b1) = (
            b_lo.first_chunk::<W>().unwrap(),
            b_hi.first_chunk::<W>().unwrap(),
        );
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target, and every load reads one of the W words.
        unsafe {
            for w in 0..W {
                let [c, l, m] = &mut self.acc;
                (c[w], l[w], m[w]) =
                    neon::mul_add16((c[w], l[w], m[w]), &a0[w], &a1[w], &b0[w], &b1[w]);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        for w in 0..W {
            self.acc[0][w] ^= mul_word_rt(a0[w], b0[w]);
            self.acc[1][w] ^= mul_word_rt(a1[w], b1[w]);
            self.acc[2][w] ^= mul_word_rt(a0[w] ^ a1[w], b0[w] ^ b1[w]);
        }
    }

    /// Adds the products of GF(256) of the low words of `a` (W words) and the element `s` in every
    /// lane. On NEON its byte is broadcast from memory (`LD1R`), never moved from a general
    /// register, and the words of `a` are loaded and multiplied in assembly (`neon::mul_add_by`):
    /// the low-memory mode's products by scalars, whose two factors are secret in signing.
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    pub(crate) fn add256_scalar(&mut self, a: &[u64], s: &u16) {
        let a = a.first_chunk::<W>().unwrap();
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target, every load reads one of the W words, and the broadcast
        // reads the low byte of `s` (`neon::bytes_of`).
        unsafe {
            let b = neon::dup(neon::bytes_of(s).0);
            for w in 0..W {
                self.acc[0][w] = neon::mul_add_by(self.acc[0][w], &a[w], b);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            let b = splat_byte_rt(*s as u8);
            for w in 0..W {
                self.acc[0][w] ^= mul_word_rt(a[w], b);
            }
        }
    }

    /// Adds the products of GF(2¹⁶) of `(a_lo, a_hi)` (W words each) and the element `s` in every
    /// lane, its bytes broadcast as [`LaneDot::add256_scalar`]'s.
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    pub(crate) fn add65536_scalar(&mut self, a_lo: &[u64], a_hi: &[u64], s: &u16) {
        let (a0, a1) = (
            a_lo.first_chunk::<W>().unwrap(),
            a_hi.first_chunk::<W>().unwrap(),
        );
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target, every load reads one of the W words, and the broadcasts
        // read the two bytes of `s`.
        unsafe {
            let (lo, hi) = neon::bytes_of(s);
            let (y0, y1) = (neon::dup(lo), neon::dup(hi));
            let y = (y0, y1, core::arch::aarch64::veorq_u8(y0, y1));
            for w in 0..W {
                let [c, l, m] = &mut self.acc;
                (c[w], l[w], m[w]) = neon::mul_add16_by((c[w], l[w], m[w]), &a0[w], &a1[w], y);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            let (b0, b1) = (splat_byte_rt(*s as u8), splat_byte_rt((*s >> 8) as u8));
            for w in 0..W {
                self.acc[0][w] ^= mul_word_rt(a0[w], b0);
                self.acc[1][w] ^= mul_word_rt(a1[w], b1);
                self.acc[2][w] ^= mul_word_rt(a0[w] ^ a1[w], b0 ^ b1);
            }
        }
    }

    /// The sums of GF(256), into the W words of `out`.
    #[inline(always)]
    pub(crate) fn finish256(&self, out: &mut [u64]) {
        let out = out.first_chunk_mut::<W>().unwrap();
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target, and every store writes one of the W words.
        unsafe {
            for w in 0..W {
                neon::store(&mut out[w], neon::reduce(self.acc[0][w]));
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        out.copy_from_slice(&self.acc[0]);
    }

    /// The sums of GF(2¹⁶): `Σ a0b0 + ξ⁵·Σ a1b1` into `out_lo`, `Σ a0b0 + Σ (a0 + a1)(b0 + b1)`
    /// into `out_hi`.
    #[inline(always)]
    pub(crate) fn finish65536(&self, out_lo: &mut [u64], out_hi: &mut [u64]) {
        let out_lo = out_lo.first_chunk_mut::<W>().unwrap();
        let out_hi = out_hi.first_chunk_mut::<W>().unwrap();
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        // SAFETY: NEON is in the target, and every store writes one of the W words.
        unsafe {
            for w in 0..W {
                let c = neon::reduce(self.acc[0][w]);
                let l = neon::times_xi5(neon::reduce(self.acc[1][w]));
                let m = neon::reduce(self.acc[2][w]);
                neon::store(&mut out_lo[w], core::arch::aarch64::veor_u8(c, l));
                neon::store(&mut out_hi[w], core::arch::aarch64::veor_u8(c, m));
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        for w in 0..W {
            // the sums in general registers where the target has AVX but not AVX2, against AVX's
            // floating-point logic (`VANDPS`, `VXORPS`)
            // (each of the five products by ξ too, which LLVM otherwise gathers into vectors)
            let a0 = crate::barrier::opaque_avx1(self.acc[0][w]);
            let mut t = crate::barrier::opaque_avx1(self.acc[1][w]);
            for _ in 0..5 {
                t = crate::barrier::opaque_avx1(xtime_word_rt(t));
            }
            let a2 = crate::barrier::opaque_avx1(self.acc[2][w]);
            out_lo[w] = crate::barrier::opaque_avx1(a0 ^ t);
            out_hi[w] = crate::barrier::opaque_avx1(a0 ^ a2);
        }
    }
}

/// [`LaneDot`] on AVX2 (x86-64), 32 lanes a register: each product of GF(256) by shift and add,
/// bit `k` of one factor, moved to the top of each byte by a shift of the 64-bit lanes, selecting
/// `ξ^k` times the other (`VPBLENDVB`), reduced as it goes. No branch, no table, and no address
/// depends on the lanes. The words of a vector load with loads of their exact size. Its functions
/// compile for AVX2, so they run in code compiled for AVX2, after [`avx2::available`].
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) mod avx2 {
    use core::arch::x86_64::{
        __m256i, _mm_loadl_epi64, _mm_loadu_si128, _mm256_add_epi8, _mm256_blendv_epi8,
        _mm256_gf2p8mul_epi8, _mm256_inserti128_si256, _mm256_loadu_si256, _mm256_set1_epi8,
        _mm256_setzero_si256, _mm256_slli_epi64, _mm256_storeu_si256, _mm256_xor_si256,
        _mm256_zextsi128_si256,
    };

    /// Whether the processor runs the AVX2 products: AVX2, detected at run time with the feature
    /// `std`, and not with `--cfg quadric_mqom_backend="portable"`.
    #[inline]
    pub(crate) fn available() -> bool {
        !cfg!(quadric_mqom_backend = "portable") && has_x86_feature!("avx2")
    }

    /// `a·ξ`, byte by byte.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn xtime(a: __m256i) -> __m256i {
        let reduced = _mm256_blendv_epi8(_mm256_setzero_si256(), _mm256_set1_epi8(0x1b), a);
        _mm256_xor_si256(_mm256_add_epi8(a, a), reduced)
    }

    /// The 32 products of GF(256) of the bytes of `a` and `b`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn mul(a: __m256i, b: __m256i) -> __m256i {
        let zero = _mm256_setzero_si256();
        // bit k of b, at the top of each byte after a shift of 7 − k
        let mut a = a;
        let mut acc = _mm256_blendv_epi8(zero, a, _mm256_slli_epi64::<7>(b));
        macro_rules! bit {
            ($shift:literal) => {
                a = xtime(a);
                acc = _mm256_xor_si256(
                    acc,
                    _mm256_blendv_epi8(zero, a, _mm256_slli_epi64::<$shift>(b)),
                );
            };
        }
        bit!(6);
        bit!(5);
        bit!(4);
        bit!(3);
        bit!(2);
        bit!(1);
        a = xtime(a);
        _mm256_xor_si256(acc, _mm256_blendv_epi8(zero, a, b))
    }

    /// The registers of `W` words.
    pub(crate) const fn regs(w: usize) -> usize {
        w.div_ceil(4)
    }

    /// The `W` words of `s` (one to six) in two registers, the rest zero: loads of their size.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load<const W: usize>(s: &[u64]) -> [__m256i; 2] {
        let s = s.first_chunk::<W>().expect("W words");
        let p = s.as_ptr();
        let zero = _mm256_setzero_si256();
        // SAFETY: W readable words at p, and each load reads the first W of them or fewer.
        unsafe {
            match W {
                1 => [_mm256_zextsi128_si256(_mm_loadl_epi64(p.cast())), zero],
                2 => [_mm256_zextsi128_si256(_mm_loadu_si128(p.cast())), zero],
                // two words and one, joined by `VINSERTI128`: `VPMASKMOVQ`, which loaded them
                // before, is not on Intel's list of data-operand-independent-timing
                // instructions, and the lanes are secret
                3 => [
                    _mm256_inserti128_si256::<1>(
                        _mm256_zextsi128_si256(_mm_loadu_si128(p.cast())),
                        _mm_loadl_epi64(p.add(2).cast()),
                    ),
                    zero,
                ],
                4 => [_mm256_loadu_si256(p.cast()), zero],
                5 => [
                    _mm256_loadu_si256(p.cast()),
                    _mm256_zextsi128_si256(_mm_loadl_epi64(p.add(4).cast())),
                ],
                6 => [
                    _mm256_loadu_si256(p.cast()),
                    _mm256_zextsi128_si256(_mm_loadu_si128(p.add(4).cast())),
                ],
                _ => unreachable!("one to six words"),
            }
        }
    }

    /// Stores the `W` first words of the two registers into `out`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn store<const W: usize>(out: &mut [u64], v: [__m256i; 2]) {
        let mut words = [0u64; 8];
        // SAFETY: eight words, two unaligned stores of four.
        unsafe {
            _mm256_storeu_si256(words.as_mut_ptr().cast(), v[0]);
            _mm256_storeu_si256(words.as_mut_ptr().add(4).cast(), v[1]);
        }
        out[..W].copy_from_slice(&words[..W]);
    }

    /// `ξ⁵·a`, byte by byte.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn times_xi5(a: __m256i) -> __m256i {
        xtime(xtime(xtime(xtime(xtime(a)))))
    }

    /// The 32 products of GF(256) of the bytes of `a` and `b` by `VGF2P8MULB`, whose polynomial
    /// is the field's (`0x11b`): one instruction for the 15 of [`mul`]. It is on Intel's list of
    /// data-operand-independent-timing instructions.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    fn mul_gfni(a: __m256i, b: __m256i) -> __m256i {
        _mm256_gf2p8mul_epi8(a, b)
    }

    /// `ξ⁵·a`, byte by byte, by `VGF2P8MULB`.
    #[target_feature(enable = "avx2,gfni")]
    #[inline]
    pub(crate) fn times_xi5_gfni(a: __m256i) -> __m256i {
        _mm256_gf2p8mul_epi8(a, _mm256_set1_epi8(super::XI5 as i8))
    }

    /// The accumulator `$name` of [`LaneDot`](super::LaneDot), compiled for `$feature`, its
    /// products by `$mul` and `$times_xi5`.
    macro_rules! dot {
        ($(#[$doc:meta])* $name:ident, $feature:tt, $mul:ident, $times_xi5:ident) => {
            $(#[$doc])*
            pub(crate) struct $name<const W: usize> {
                acc: [[__m256i; 2]; 3],
            }

            impl<const W: usize> $name<W> {
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn new() -> Self {
                    Self {
                        acc: [[_mm256_setzero_si256(); 2]; 3],
                    }
                }

                /// Adds the products of GF(256) of the low words of `a` and `b` (W words each).
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn add256(&mut self, a: &[u64], b: &[u64]) {
                    let (a, b) = (load::<W>(a), load::<W>(b));
                    for r in 0..regs(W) {
                        self.acc[0][r] = _mm256_xor_si256(self.acc[0][r], $mul(a[r], b[r]));
                    }
                }

                /// Adds the products of GF(2¹⁶) of `(a_lo, a_hi)` and `(b_lo, b_hi)` (W words
                /// each).
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn add65536(
                    &mut self,
                    a_lo: &[u64],
                    a_hi: &[u64],
                    b_lo: &[u64],
                    b_hi: &[u64],
                ) {
                    let (a0, a1) = (load::<W>(a_lo), load::<W>(a_hi));
                    let (b0, b1) = (load::<W>(b_lo), load::<W>(b_hi));
                    for r in 0..regs(W) {
                        let [c, l, m] = &mut self.acc;
                        c[r] = _mm256_xor_si256(c[r], $mul(a0[r], b0[r]));
                        l[r] = _mm256_xor_si256(l[r], $mul(a1[r], b1[r]));
                        let (s, t) = (
                            _mm256_xor_si256(a0[r], a1[r]),
                            _mm256_xor_si256(b0[r], b1[r]),
                        );
                        m[r] = _mm256_xor_si256(m[r], $mul(s, t));
                    }
                }

                /// [`LaneDot::add256_scalar`](super::LaneDot::add256_scalar): `s` in every lane.
                #[cfg(quadric_mqom_memory = "low")]
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn add256_scalar(&mut self, a: &[u64], s: &u16) {
                    self.add256(a, &[super::splat_byte(*s as u8); W]);
                }

                /// [`LaneDot::add65536_scalar`](super::LaneDot::add65536_scalar): `s` in every
                /// lane.
                #[cfg(quadric_mqom_memory = "low")]
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn add65536_scalar(&mut self, a_lo: &[u64], a_hi: &[u64], s: &u16) {
                    let (b0, b1) = (
                        [super::splat_byte(*s as u8); W],
                        [super::splat_byte((*s >> 8) as u8); W],
                    );
                    self.add65536(a_lo, a_hi, &b0, &b1);
                }

                /// The sums of GF(256), into the W words of `out`.
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn finish256(&self, out: &mut [u64]) {
                    store::<W>(out, self.acc[0]);
                }

                /// The sums of GF(2¹⁶): `Σ a0b0 + ξ⁵·Σ a1b1` into `out_lo`,
                /// `Σ a0b0 + Σ (a0 + a1)(b0 + b1)` into `out_hi`.
                #[target_feature(enable = $feature)]
                #[inline]
                pub(crate) fn finish65536(&self, out_lo: &mut [u64], out_hi: &mut [u64]) {
                    let [c, l, m] = &self.acc;
                    let mut lo = [_mm256_setzero_si256(); 2];
                    let mut hi = [_mm256_setzero_si256(); 2];
                    for r in 0..2 {
                        lo[r] = _mm256_xor_si256(c[r], $times_xi5(l[r]));
                        hi[r] = _mm256_xor_si256(c[r], m[r]);
                    }
                    store::<W>(out_lo, lo);
                    store::<W>(out_hi, hi);
                }
            }
        };
    }

    dot!(
        /// [`LaneDot`](super::LaneDot) on AVX2: the three sums of a GF(2¹⁶) product kept apart,
        /// as there, each reduced.
        Dot,
        "avx2",
        mul,
        times_xi5
    );

    dot!(
        /// [`Dot`] with GFNI: each product of GF(256) one `VGF2P8MULB` ([`mul_gfni`]). Its
        /// functions run after [`crate::x86::gfni`].
        DotGfni,
        "avx2,gfni",
        mul_gfni,
        times_xi5_gfni
    );
}

/// The NEON steps of [`LaneDot`].
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    #[cfg(quadric_mqom_memory = "low")]
    use core::arch::aarch64::uint8x16_t;
    use core::arch::aarch64::{
        uint8x8_t, uint16x8_t, vdup_n_p8, veor_u8, veorq_u16, vld1_u8, vmovn_u16, vmul_p8,
        vmull_p8, vreinterpret_p8_u8, vreinterpret_u8_p8, vreinterpretq_u16_p16, vshrn_n_u16,
        vst1_u8,
    };

    use super::XI5;

    /// The eight bytes of a word of lanes, loaded from memory.
    #[inline(always)]
    unsafe fn load(word: &u64) -> uint8x8_t {
        // SAFETY: eight readable bytes (the caller's NEON).
        unsafe { vld1_u8((word as *const u64).cast::<u8>()) }
    }

    /// Stores eight lanes into a word.
    #[inline(always)]
    pub(super) unsafe fn store(word: &mut u64, v: uint8x8_t) {
        // SAFETY: eight writable bytes (the caller's NEON).
        unsafe { vst1_u8((word as *mut u64).cast::<u8>(), v) }
    }

    /// The carry-less products of the lanes of `a` and `b`, 16-bit polynomials.
    #[inline(always)]
    unsafe fn clmul(a: uint8x8_t, b: uint8x8_t) -> uint16x8_t {
        // SAFETY: the caller's NEON.
        unsafe { vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(a), vreinterpret_p8_u8(b))) }
    }

    /// `acc + a ⊙ b`, unreduced.
    #[inline(always)]
    pub(super) unsafe fn mul_add(acc: uint16x8_t, a: &u64, b: &u64) -> uint16x8_t {
        // SAFETY: the caller's NEON.
        unsafe { veorq_u16(acc, clmul(load(a), load(b))) }
    }

    /// The addresses of the low and of the high byte of `s` (`e0` and `e1` of an element of
    /// GF(2¹⁶), `e0` alone of GF(256)), on either byte order: the NEON code of this module does not
    /// assume little endian, unlike the rest of the crate's.
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    pub(super) fn bytes_of(s: &u16) -> (*const u8, *const u8) {
        let p = (s as *const u16).cast::<u8>();
        if cfg!(target_endian = "little") {
            (p, p.wrapping_add(1))
        } else {
            (p.wrapping_add(1), p)
        }
    }

    /// The byte at `p` in all sixteen lanes of a 128-bit register, broadcast from memory (`LD1R`).
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    pub(super) unsafe fn dup(p: *const u8) -> uint8x16_t {
        // SAFETY: a readable byte (the caller's NEON).
        unsafe { core::arch::aarch64::vld1q_dup_u8(p) }
    }

    /// `acc + a ⊙ y` for the lanes of a broadcast `y` ([`dup`]), unreduced. The word of `a` is
    /// loaded and multiplied in assembly (`LD1`, `PMULL`, `EOR`, data-independent-time
    /// instructions, DDI 0487 M.d C7.2.204, C7.2.258, C7.2.43), and only 128-bit registers pass in
    /// and out: on AArch64 Linux the compiler had copied a 64-bit register holding a word of
    /// lanes into another by `FMOV` (register) (C7.2.156), which DIT does not cover, where a copy
    /// of a 128-bit register is `ORR` (vector) (C7.2.256), which it does.
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    pub(super) unsafe fn mul_add_by(mut acc: uint16x8_t, a: &u64, y: uint8x16_t) -> uint16x8_t {
        // SAFETY: NEON instructions on registers and one load of the eight bytes of `a` (the
        // caller's NEON), no flags, no stack.
        unsafe {
            core::arch::asm!(
                "ld1 {{ {x:v}.8b }}, [{a}]",
                "pmull {x:v}.8h, {x:v}.8b, {y:v}.8b",
                "eor {acc:v}.16b, {acc:v}.16b, {x:v}.16b",
                a = in(reg) a,
                y = in(vreg) y,
                acc = inout(vreg) acc,
                x = out(vreg) _,
                options(pure, readonly, nostack, preserves_flags),
            );
        }
        acc
    }

    /// [`mul_add16`] for the second factor broadcast, `(y0, y1, y0 + y1)` ([`dup`]), in assembly
    /// as [`mul_add_by`]: the words `a0` and `a1` loaded, their sum and the three products, `LD1`,
    /// `EOR` and `PMULL`.
    #[cfg(quadric_mqom_memory = "low")]
    #[inline(always)]
    pub(super) unsafe fn mul_add16_by(
        (mut c, mut l, mut m): (uint16x8_t, uint16x8_t, uint16x8_t),
        a0: &u64,
        a1: &u64,
        (y0, y1, y01): (uint8x16_t, uint8x16_t, uint8x16_t),
    ) -> (uint16x8_t, uint16x8_t, uint16x8_t) {
        // SAFETY: NEON instructions on registers and loads of the eight bytes of `a0` and `a1`
        // (the caller's NEON), no flags, no stack.
        unsafe {
            core::arch::asm!(
                "ld1 {{ {x0:v}.8b }}, [{a0}]",
                "ld1 {{ {x1:v}.8b }}, [{a1}]",
                "pmull {p0:v}.8h, {x0:v}.8b, {y0:v}.8b",
                "pmull {p1:v}.8h, {x1:v}.8b, {y1:v}.8b",
                "eor {x0:v}.8b, {x0:v}.8b, {x1:v}.8b",
                "eor {c:v}.16b, {c:v}.16b, {p0:v}.16b",
                "pmull {p2:v}.8h, {x0:v}.8b, {y01:v}.8b",
                "eor {l:v}.16b, {l:v}.16b, {p1:v}.16b",
                "eor {m:v}.16b, {m:v}.16b, {p2:v}.16b",
                a0 = in(reg) a0,
                a1 = in(reg) a1,
                y0 = in(vreg) y0,
                y1 = in(vreg) y1,
                y01 = in(vreg) y01,
                c = inout(vreg) c,
                l = inout(vreg) l,
                m = inout(vreg) m,
                x0 = out(vreg) _,
                x1 = out(vreg) _,
                p0 = out(vreg) _,
                p1 = out(vreg) _,
                p2 = out(vreg) _,
                options(pure, readonly, nostack, preserves_flags),
            );
        }
        (c, l, m)
    }

    /// The three unreduced sums of a GF(2¹⁶) product added: `a0b0`, `a1b1`, `(a0 + a1)(b0 + b1)`.
    #[inline(always)]
    pub(super) unsafe fn mul_add16(
        (c, l, m): (uint16x8_t, uint16x8_t, uint16x8_t),
        a0: &u64,
        a1: &u64,
        b0: &u64,
        b1: &u64,
    ) -> (uint16x8_t, uint16x8_t, uint16x8_t) {
        // SAFETY: the caller's NEON.
        unsafe {
            let (x0, x1, y0, y1) = (load(a0), load(a1), load(b0), load(b1));
            (
                veorq_u16(c, clmul(x0, y0)),
                veorq_u16(l, clmul(x1, y1)),
                veorq_u16(m, clmul(veor_u8(x0, x1), veor_u8(y0, y1))),
            )
        }
    }

    /// A sum of products of degree at most 14 reduced modulo ξ⁸ + ξ⁴ + ξ³ + ξ + 1: the high byte
    /// h times ξ⁸ = 0x1b gives at most 11 bits, whose high bits times 0x1b again fit a byte.
    #[inline(always)]
    pub(super) unsafe fn reduce(p: uint16x8_t) -> uint8x8_t {
        // SAFETY: the caller's NEON.
        unsafe {
            let poly = vdup_n_p8(0x1b);
            let low = vmovn_u16(p);
            let high = vshrn_n_u16::<8>(p);
            let q = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(high), poly));
            let top = vmul_p8(vreinterpret_p8_u8(vshrn_n_u16::<8>(q)), poly);
            veor_u8(veor_u8(low, vmovn_u16(q)), vreinterpret_u8_p8(top))
        }
    }

    /// Eight GF(256) elements times ξ⁵.
    #[inline(always)]
    pub(super) unsafe fn times_xi5(x: uint8x8_t) -> uint8x8_t {
        // SAFETY: the caller's NEON.
        unsafe {
            let p = vreinterpretq_u16_p16(vmull_p8(vreinterpret_p8_u8(x), vdup_n_p8(XI5)));
            reduce(p)
        }
    }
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

    /// The products at run time (on x86-64 in general registers) against the constant ones: every
    /// pair over GF(256), pairs of a walk over GF(2¹⁶).
    #[test]
    fn run_time_products_match() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul8_rt(a, b), mul8(a, b), "{a:#04x} {b:#04x}");
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            let (mut a, mut b) = (1u16, 0xbeefu16);
            for _ in 0..20_000 {
                assert_eq!(mul16_rt(a, b), mul16(a, b), "{a:#06x} {b:#06x}");
                a = a.wrapping_mul(25_173).wrapping_add(13_849);
                b = b.rotate_left(3) ^ a;
            }
        }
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

    /// `Ext::mul` (on AArch64 by `clmul_bytes`) against the products of the specification's
    /// arithmetic: every pair of GF(256), pairs of GF(2¹⁶) along a walk through the field.
    #[test]
    fn ext_mul_is_the_field_product() {
        for a in 0..=255u16 {
            for b in 0..=255u16 {
                assert_eq!(Ext::Gf256.mul(a, b), u16::from(mul8(a as u8, b as u8)));
            }
        }
        let (mut a, mut b) = (1u16, 0xffffu16);
        for _ in 0..100_000 {
            assert_eq!(Ext::Gf65536.mul(a, b), mul16(a, b), "{a:#06x} {b:#06x}");
            a = a.wrapping_mul(0x9e37).wrapping_add(0x79b9);
            b = b.rotate_left(5) ^ a;
        }
    }

    /// The eight products of a word are those of [`mul8`], for every pair of bytes in every lane.
    #[test]
    fn word_products_are_the_field_products() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let lane = (u32::from(a) * 7 + u32::from(b)) % 8;
                let (wa, wb) = (u64::from(a) << (8 * lane), u64::from(b) << (8 * lane));
                assert_eq!(mul_word(wa, wb), u64::from(mul8(a, b)) << (8 * lane));
            }
        }
        let x = 0x0123_4567_89ab_cdefu64;
        let bytes = times_xi5_word(x).to_le_bytes();
        for (k, &v) in x.to_le_bytes().iter().enumerate() {
            assert_eq!(bytes[k], mul8(XI5, v));
        }
    }

    /// The run-time forms (on 32-bit Arm shifts and XORs behind `barrier::opaque_arm`, no product
    /// by a constant, elsewhere the constant forms themselves) against the constant forms: every
    /// byte broadcast, words whose bytes take every value with and without the top bit, and a
    /// walk of pairs of words through the products.
    #[test]
    fn the_run_time_forms_agree_with_the_constant_forms() {
        for v in 0..=255u8 {
            assert_eq!(splat_byte_rt(v), u64::from(v) * 0x0101_0101_0101_0101);
            let w = u64::from_le_bytes([v, v ^ 0x80, !v, v.rotate_left(3), 0x80, 0x7f, 0xff, 0]);
            assert_eq!(xtime_word_rt(w), xtime_word(w), "{w:#018x}");
        }
        let (mut a, mut b) = (0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64);
        for _ in 0..10_000 {
            assert_eq!(xtime_word_rt(a), xtime_word(a), "{a:#018x}");
            assert_eq!(mul_word_rt(a, b), mul_word(a, b), "{a:#018x} {b:#018x}");
            a = a.rotate_left(7) ^ b.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            b = b.rotate_right(11).wrapping_add(a);
        }
    }

    /// The sums of lane products of [`LaneDot`] (NEON or portable, as compiled) against the
    /// scalar products, over GF(256) and GF(2¹⁶), for one to six words and sums of up to 130
    /// terms.
    #[test]
    fn lane_sums_are_sums_of_products() {
        fn check<const W: usize>(seed: u64) {
            let mut state = seed | 1;
            let mut next = move || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            for terms in [1usize, 2, 17, 130] {
                let words = |next: &mut dyn FnMut() -> u64| -> Vec<u64> {
                    (0..terms * W).map(|_| next()).collect()
                };
                let (a_lo, a_hi, b_lo, b_hi) = (
                    words(&mut next),
                    words(&mut next),
                    words(&mut next),
                    words(&mut next),
                );
                let byte =
                    |v: &[u64], t: usize, lane: usize| v[t * W + lane / 8].to_le_bytes()[lane % 8];
                // GF(256)
                let mut acc = LaneDot::<W>::new();
                for t in 0..terms {
                    acc.add256(&a_lo[t * W..], &b_lo[t * W..]);
                }
                let mut out = [0u64; W];
                acc.finish256(&mut out);
                for lane in 0..8 * W {
                    let want = (0..terms).fold(0u8, |s, t| {
                        s ^ mul8(byte(&a_lo, t, lane), byte(&b_lo, t, lane))
                    });
                    assert_eq!(
                        out[lane / 8].to_le_bytes()[lane % 8],
                        want,
                        "GF(256), W {W}, {terms} terms"
                    );
                }
                // GF(2¹⁶)
                let mut acc = LaneDot::<W>::new();
                for t in 0..terms {
                    acc.add65536(
                        &a_lo[t * W..],
                        &a_hi[t * W..],
                        &b_lo[t * W..],
                        &b_hi[t * W..],
                    );
                }
                let (mut lo, mut hi) = ([0u64; W], [0u64; W]);
                acc.finish65536(&mut lo, &mut hi);
                for lane in 0..8 * W {
                    let want = (0..terms).fold(0u16, |s, t| {
                        let x = u16::from_le_bytes([byte(&a_lo, t, lane), byte(&a_hi, t, lane)]);
                        let y = u16::from_le_bytes([byte(&b_lo, t, lane), byte(&b_hi, t, lane)]);
                        s ^ mul16(x, y)
                    });
                    let got = u16::from_le_bytes([
                        lo[lane / 8].to_le_bytes()[lane % 8],
                        hi[lane / 8].to_le_bytes()[lane % 8],
                    ]);
                    assert_eq!(got, want, "GF(2¹⁶), W {W}, {terms} terms");
                }
            }
        }
        check::<1>(1);
        check::<2>(2);
        check::<3>(3);
        check::<4>(4);
        check::<5>(5);
        check::<6>(6);
    }

    /// The lane sums of `$dot` (compiled for `$feature`) against the scalar products, over GF(256)
    /// and GF(2¹⁶), for one to six words and sums of up to 130 terms (where `$available`).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    macro_rules! lane_sums_test {
        ($test:ident, $dot:ident, $feature:tt, $available:expr) => {
            #[test]
            fn $test() {
                #[target_feature(enable = $feature)]
                fn check<const W: usize>(seed: u64) {
                    let mut state = seed | 1;
                    let mut next = move || {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state
                    };
                    for terms in [1usize, 2, 17, 130] {
                        let mut words = |n: usize| -> Vec<u64> { (0..n).map(|_| next()).collect() };
                        let (a_lo, a_hi, b_lo, b_hi) = (
                            words(terms * W),
                            words(terms * W),
                            words(terms * W),
                            words(terms * W),
                        );
                        let byte = |v: &[u64], t: usize, lane: usize| {
                            v[t * W + lane / 8].to_le_bytes()[lane % 8]
                        };
                        let mut acc = avx2::$dot::<W>::new();
                        for t in 0..terms {
                            acc.add256(&a_lo[t * W..], &b_lo[t * W..]);
                        }
                        let mut out = [0u64; W];
                        acc.finish256(&mut out);
                        let mut acc = avx2::$dot::<W>::new();
                        for t in 0..terms {
                            acc.add65536(
                                &a_lo[t * W..],
                                &a_hi[t * W..],
                                &b_lo[t * W..],
                                &b_hi[t * W..],
                            );
                        }
                        let (mut lo, mut hi) = ([0u64; W], [0u64; W]);
                        acc.finish65536(&mut lo, &mut hi);
                        for lane in 0..8 * W {
                            let want = (0..terms).fold(0u8, |s, t| {
                                s ^ mul8(byte(&a_lo, t, lane), byte(&b_lo, t, lane))
                            });
                            assert_eq!(
                                out[lane / 8].to_le_bytes()[lane % 8],
                                want,
                                "GF(256), W {W}"
                            );
                            let want = (0..terms).fold(0u16, |s, t| {
                                let x = u16::from_le_bytes([
                                    byte(&a_lo, t, lane),
                                    byte(&a_hi, t, lane),
                                ]);
                                let y = u16::from_le_bytes([
                                    byte(&b_lo, t, lane),
                                    byte(&b_hi, t, lane),
                                ]);
                                s ^ mul16(x, y)
                            });
                            let got = u16::from_le_bytes([
                                lo[lane / 8].to_le_bytes()[lane % 8],
                                hi[lane / 8].to_le_bytes()[lane % 8],
                            ]);
                            assert_eq!(got, want, "GF(2¹⁶), W {W}");
                        }
                    }
                }
                if !$available {
                    return;
                }
                // SAFETY: the processor has the instructions, checked above.
                unsafe {
                    check::<1>(1);
                    check::<2>(2);
                    check::<3>(3);
                    check::<4>(4);
                    check::<5>(5);
                    check::<6>(6);
                }
            }
        };
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    lane_sums_test!(
        avx2_lane_sums_are_sums_of_products,
        Dot,
        "avx2",
        avx2::available()
    );

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    lane_sums_test!(
        gfni_lane_sums_are_sums_of_products,
        DotGfni,
        "avx2,gfni",
        crate::x86::gfni()
    );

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
