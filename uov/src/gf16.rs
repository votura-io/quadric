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
/// $`x^4 = x + 1`$ where the top bit was set, its mask through an optimization barrier on the
/// targets other than x86 and AArch64.
#[inline(always)]
pub const fn xtime(a: u8) -> u8 {
    ((a << 1) & 0x0e) ^ (crate::opaque::mask((a >> 3) & 1) & 3)
}

/// $`a \cdot b`$ for elements `a` and `b`, constant time (the reference's `gf16_mul`): the
/// carry-less product of the nibbles, then the reduction of the bits from $`x^4`$ on by
/// $`x^4 = x + 1`$, $`x^5 = x^2 + x`$, $`x^6 = x^3 + x^2`$, which is the high part times
/// $`1 + x`$. Only the low nibbles of the operands count. On x86-64, 32-bit x86 and AArch64 the
/// carry-less product is one integer product of the bits spread four apart, as GF(256)'s `mul`
/// has it on x86, without a test of a single bit (`(b >> i) & 1` is the shape of BMI1's `BEXTR`,
/// which Intel does not list, and on AArch64 LLVM vectorized the loop of masks and moved its
/// values by `FMOV`, which Arm's DIT does not cover): Intel lists the integer product, and DIT
/// covers AArch64's. On other targets the product is the loop of masks of the bits of `b`, shifts,
/// AND and XOR only, as in 0.2.4, each mask through an optimization barrier (on thumbv6m-none-eabi
/// LLVM made the select of the top bit a branch): there an integer product may take a time that
/// depends on its operands (early termination on ARM7TDMI and ARM9TDMI, Cortex-M3's `UMULL`, some
/// MIPS and PowerPC cores, RISC-V without Zkt).
#[inline]
pub const fn mul(a: u8, b: u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
    {
        // the parity bit of every coefficient, four bits apart
        const PARITY: u32 = 0x1111_1111;
        let p = spread4(a).wrapping_mul(spread4(b)) & PARITY;
        // the coefficients from x⁴ on (bits 16 on) times x + 1 (spread: 0x11), degree 6 to 3
        let p = (p & 0xffff) ^ ((p >> 16).wrapping_mul(0x11) & PARITY);
        compact4(p)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        mul_masks(a, b)
    }
}

/// [`mul`] by the loop of masks of the bits of `b`, shifts, AND and XOR only, each mask through an
/// optimization barrier off x86 and AArch64 ([`crate::opaque::mask`]): the product on the targets
/// other than x86 and AArch64, and the check of the other form in the tests.
#[cfg_attr(
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"),
    allow(dead_code)
)]
const fn mul_masks(a: u8, b: u8) -> u8 {
    let a = a & 0x0f;
    let mut p = 0u8;
    let mut i = 0;
    while i < 4 {
        p ^= (a << i) & crate::opaque::mask((b >> i) & 1);
        i += 1;
    }
    let top = p >> 4;
    (p ^ top ^ (top << 1)) & 0x0f
}

/// The low four bits of `x`, bit `i` at bit `4i` ([`mul`]).
#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
#[inline(always)]
const fn spread4(x: u8) -> u32 {
    let mut v = (x & 0x0f) as u32;
    v = (v | (v << 6)) & 0x0303;
    (v | (v << 3)) & 0x1111
}

/// Bit `4i` of `v` at bit `i`, the inverse of [`spread4`] ([`mul`]), the last step by a product
/// and a shift from the top, as GF(256)'s `compact8` (the shape of `BEXTR`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
#[inline(always)]
const fn compact4(v: u32) -> u8 {
    let mut v = v & 0x1111;
    v = (v | (v >> 3)) & 0x0303;
    // bits 0 and 1 to 60 and 61, bits 8 and 9 to 62 and 63, the other terms below or beyond
    ((v as u64).wrapping_mul(0x1040_0000_0000_0000) >> 60) as u8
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
    let [lo0, lo1] = products(c);
    let [lo0, lo1] = core::hint::black_box([lo0, lo1]);
    MulTable::from_halves(bytes(lo0, lo1), [0; 16])
}

/// The table of `c` for vectors packed two elements a byte: `lo[i] = c · i` and
/// `hi[i] = (c · i) << 4`, so that the lookups of GF(256) by the two nibbles of a byte give the
/// products of its two elements, each in its own nibble (`gf256::Gf16Packed`).
pub(crate) const fn packed_table(c: u8) -> MulTable {
    // the products are below 16: shifted, no bit leaves its byte
    let [lo0, lo1] = products(c);
    let [lo0, lo1, hi0, hi1] = core::hint::black_box([lo0, lo1, lo0 << 4, lo1 << 4]);
    MulTable::from_halves(bytes(lo0, lo1), bytes(hi0, hi1))
}

/// `c · i` for the sixteen elements `i`, eight a word, the element `i` in byte `i mod 8` of word
/// `i / 8`: Horner's rule over the bits of `c` on the word of the elements 0 to 7, a chain of
/// steps, and the next word from it, `c · (i + 8) = c · i + c · 8`. The sixteen products
/// computed one by one, as elsewhere, LLVM put together with AVX-512 VBMI's byte permutes and
/// `VMOVSH` (`sapphirerapids`), and two words computed alike into one vector, which it took apart
/// with SSE4a's `INSERTQ` (`znver3`) and `VMOVW`: Intel lists none of them. The callers pass the
/// words through an optimization barrier before they become bytes. Each bit of `c` passes through
/// one too (`black_box`, which a `const fn` may call) between its shift and its mask, the shape
/// of BMI1's `BEXTR`, and `c · 8` is [`mul`]'s, without the three `xtime` of a bit each. On
/// AArch64 the sixteen products one by one LLVM vectorized and moved between general and vector
/// registers by `FMOV`, which Arm's DIT does not cover (the portable products, 0.2.4 and before).
const fn products(c: u8) -> [u64; 2] {
    const ELEMENTS: u64 = 0x0706_0504_0302_0100;
    let mut p = 0u64;
    let mut k = 4;
    while k > 0 {
        k -= 1;
        let bit = core::hint::black_box(c >> k) & 1;
        // off x86 and AArch64 through a barrier: a mask known to be all zeros or all ones makes
        // a select, a branch on Thumb-1 ([`crate::opaque`])
        let mask = crate::opaque::bits_const(0u64.wrapping_sub(bit as u64));
        p = swar::xtime8(p) ^ (ELEMENTS & mask);
    }
    // c · 8 in every byte: by an integer product on x86 and AArch64, by shifts elsewhere ([`mul`]),
    // of a byte through a barrier: knowing it below 256, LLVM put the shifts together into the
    // product again ([`crate::opaque`])
    #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
    let c8 = mul(c, 8) as u64 * 0x0101_0101_0101_0101;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    let c8 = {
        let b = crate::opaque::bits_const(mul(c, 8) as u64);
        let b = b | (b << 8);
        let b = b | (b << 16);
        b | (b << 32)
    };
    [p, p ^ c8]
}

/// The sixteen bytes of two words, little-endian.
const fn bytes(a: u64, b: u64) -> [u8; 16] {
    let (a, b) = (a.to_le_bytes(), b.to_le_bytes());
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        out[i] = a[i];
        out[8 + i] = b[i];
        i += 1;
    }
    out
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
    /// $`x + 1`$, the bits `1 + x` of `t ⊕ (t << 1)`, which is `t · 3` for these bits one a byte:
    /// they pass through a barrier off x86 and AArch64, so that LLVM cannot make it a product
    /// ([`crate::opaque`]).
    #[inline(always)]
    pub(crate) const fn xtime8(v: u64) -> u64 {
        let top = crate::opaque::bits_const((v >> 3) & ONES);
        ((v & LOW3) << 1) ^ top ^ (top << 1)
    }

    /// The masks `0 − c_i` of the four bits `c_i` of `c`, through an optimization barrier, each
    /// bit shifted down through another and each mask passed through a third (see `gf256`'s
    /// `swar::masks`).
    #[inline(always)]
    pub(crate) fn masks(c: u8) -> [u64; 4] {
        core::hint::black_box(core::array::from_fn(|i| {
            crate::opaque::word(0u64.wrapping_sub(u64::from(crate::opaque::byte(c >> i) & 1)))
        }))
    }

    /// `c` times each of the eight elements of `v`, for the masks `m` of `c` ([`masks`]), the
    /// sum through an optimization barrier at each step (see `gf256`'s `swar::mul8`).
    #[inline(always)]
    pub(crate) fn mul8(v: u64, m: &[u64; 4]) -> u64 {
        let mut v = v;
        let mut r = v & m[0];
        let mut i = 1;
        while i < 4 {
            v = xtime8(v);
            r = crate::opaque::word(r ^ (v & m[i]));
            i += 1;
        }
        r
    }

    /// The `n < 8` bytes of `src` in the low bytes of a `u64`. The callers pass the word of `x`
    /// through an optimization barrier: knowing its high bytes zero, LLVM made `BEXTR` of the
    /// doublings of a tail of one byte (`znver3`, `znver4`), which Intel does not list.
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
            let product = mul8(crate::opaque::word(u64::from_le_bytes(*b)), &m);
            *a = (u64::from_le_bytes(*a) ^ product).to_le_bytes();
        }
        if !acc_tail.is_empty() {
            let r = load_tail(acc_tail) ^ mul8(crate::opaque::word(load_tail(x_tail)), &m);
            acc_tail.copy_from_slice(&r.to_le_bytes()[..x_tail.len()]);
        }
    }

    /// `x = c · x`.
    #[inline]
    pub(crate) fn scale(x: &mut [u8], c: u8) {
        let m = masks(c);
        let (x8, x_tail) = x.as_chunks_mut::<8>();
        for b in x8.iter_mut() {
            *b = mul8(crate::opaque::word(u64::from_le_bytes(*b)), &m).to_le_bytes();
        }
        if !x_tail.is_empty() {
            let r = mul8(crate::opaque::word(load_tail(x_tail)), &m).to_le_bytes();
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
    /// one apart, so nothing carries into the next nibble, which is `t ⊕ (t << 1)`: an `LEA` or
    /// an `ADD` with a shift on x86 and AArch64, the shift written out elsewhere, where a product
    /// by a constant may become a multiply instruction, [`super::mul`], of `t` through a barrier:
    /// knowing its bits one a nibble, LLVM made the shift the product again, `__aeabi_lmul` on
    /// thumbv6m-none-eabi, [`crate::opaque`]).
    #[inline(always)]
    fn xtime16(v: u64) -> u64 {
        let t = (v >> 3) & ONES_NIBBLES;
        #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
        let t3 = t * 3;
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        let t3 = {
            let t = crate::opaque::bits(t);
            t ^ (t << 1)
        };
        ((v & LOW3_NIBBLES) << 1) ^ t3
    }

    /// `c` times each of the sixteen elements of `v`, packed two a byte, for the masks `m` of `c`,
    /// the sum through an optimization barrier at each step (see `gf256`'s `swar::mul8`).
    #[inline(always)]
    pub(crate) fn mul16(v: u64, m: &[u64; 4]) -> u64 {
        let mut v = v;
        let mut r = v & m[0];
        let mut i = 1;
        while i < 4 {
            v = xtime16(v);
            r = crate::opaque::word(r ^ (v & m[i]));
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
            let product = mul16(crate::opaque::word(u64::from_le_bytes(*b)), &m);
            *a = (u64::from_le_bytes(*a) ^ product).to_le_bytes();
        }
        if !acc_tail.is_empty() {
            let r = load_tail(acc_tail) ^ mul16(crate::opaque::word(load_tail(x_tail)), &m);
            acc_tail.copy_from_slice(&r.to_le_bytes()[..x_tail.len()]);
        }
    }

    /// `x = c · x`, packed two elements a byte.
    #[inline]
    pub(crate) fn scale_packed(x: &mut [u8], c: u8) {
        let m = masks(c);
        let (x8, x_tail) = x.as_chunks_mut::<8>();
        for b in x8.iter_mut() {
            *b = mul16(crate::opaque::word(u64::from_le_bytes(*b)), &m).to_le_bytes();
        }
        if !x_tail.is_empty() {
            let r = mul16(crate::opaque::word(load_tail(x_tail)), &m).to_le_bytes();
            let n = x_tail.len();
            x_tail.copy_from_slice(&r[..n]);
        }
    }
}

/// Packs `elements` two to a byte into `out` (half as long), the element of even index in the low
/// nibble.
pub(crate) fn pack_into(elements: &[u8], out: &mut [u8]) {
    debug_assert_eq!(elements.len(), 2 * out.len());
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2"
    ))]
    let (elements, out) = x86::pack(elements, out);
    for (byte, pair) in out.iter_mut().zip(elements.as_chunks::<2>().0) {
        let pair = [crate::opaque::byte(pair[0]), pair[1]];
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
    // the bytes that `out` has room for, as the loop of pairs below zips them: the blocks of SSE2
    // write through a pointer
    let packed = &packed[..packed.len().min(out.len() / 2)];
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2"
    ))]
    // SAFETY: `out` holds twice as many bytes as `packed`.
    let (packed, out) = unsafe {
        let done = x86::unpack(packed, out.as_mut_ptr());
        (&packed[done..], &mut out[2 * done..])
    };
    for (pair, &byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(packed) {
        let byte = crate::opaque::byte(byte);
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
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2"
    ))]
    // SAFETY: `spare` holds twice as many bytes as `packed`, written, not read.
    let (packed, spare) = unsafe {
        let done = x86::unpack(packed, spare.as_mut_ptr().cast());
        (&packed[done..], &mut spare[2 * done..])
    };
    for (pair, &byte) in spare.as_chunks_mut::<2>().0.iter_mut().zip(packed) {
        let byte = crate::opaque::byte(byte);
        pair[0].write(byte & 0x0f);
        pair[1].write(byte >> 4);
    }
    // SAFETY: the loop wrote the `n` bytes after the length, two for each of the `n / 2` bytes of
    // `packed`, and `reserve` made room for them.
    unsafe { out.set_len(out.len() + n) };
}

/// The packing and unpacking of x86-64 with SSE2, which every x86-64 processor has (targets that
/// leave it out, such as `x86_64-unknown-none`, take the loops of bytes): sixteen bytes of the
/// packed side at a time, by `PAND`, `PSRLW`, `POR` and the byte interleaves
/// `PUNPCKLBW` and `PUNPCKHBW` or the saturating `PACKUSWB`. The loops of bytes, as elsewhere, LLVM
/// vectorized with AVX-512 VBMI's byte permutes where the target has them (`znver4`,
/// `sapphirerapids`), which Intel does not list (README, "Side channels"): the interleaves and the
/// packs here take their operands and give their results through optimization barriers, so that
/// LLVM cannot merge them into such a permute.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
mod x86 {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{
        _mm_and_si128, _mm_loadu_si128, _mm_or_si128, _mm_packus_epi16, _mm_set1_epi8,
        _mm_set1_epi16, _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
    };
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        _mm_and_si128, _mm_loadu_si128, _mm_or_si128, _mm_packus_epi16, _mm_set1_epi8,
        _mm_set1_epi16, _mm_srli_epi16, _mm_storeu_si128, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
    };

    use crate::opaque::xmm;

    /// Unpacks the whole blocks of sixteen bytes of `packed` to `out`, 32 bytes for each, and
    /// returns how many bytes of `packed` that was.
    ///
    /// # Safety
    /// `out` is valid for writes of `2 · packed.len()` bytes.
    #[inline]
    pub(super) unsafe fn unpack(packed: &[u8], out: *mut u8) -> usize {
        let blocks = packed.as_chunks::<16>().0;
        // SAFETY: SSE2, which every x86-64 processor has, here and below.
        let low = unsafe { _mm_set1_epi8(0x0f) };
        for (k, block) in blocks.iter().enumerate() {
            // SAFETY: a load of the block, and two stores of sixteen bytes at 32·k, inside `out`
            // by the caller's condition.
            unsafe {
                let x = _mm_loadu_si128(block.as_ptr().cast());
                let lo = xmm(_mm_and_si128(x, low));
                let hi = xmm(_mm_and_si128(_mm_srli_epi16(x, 4), low));
                let at = out.add(32 * k);
                _mm_storeu_si128(at.cast(), xmm(_mm_unpacklo_epi8(lo, hi)));
                _mm_storeu_si128(at.add(16).cast(), xmm(_mm_unpackhi_epi8(lo, hi)));
            }
        }
        16 * blocks.len()
    }

    /// Packs the whole blocks of 32 elements of `elements` into `out`, sixteen bytes for each,
    /// and returns the rest of both.
    #[inline]
    pub(super) fn pack<'a, 'b>(elements: &'a [u8], out: &'b mut [u8]) -> (&'a [u8], &'b mut [u8]) {
        let (blocks, rest) = elements.as_chunks::<32>();
        let (bytes, out_rest) = out.split_at_mut(16 * blocks.len());
        // SAFETY: SSE2, which every x86-64 processor has, here and below.
        let (even, odd) = unsafe { (_mm_set1_epi16(0x000f), _mm_set1_epi16(0x00f0)) };
        for (block, byte) in blocks.iter().zip(bytes.as_chunks_mut::<16>().0) {
            // SAFETY: two loads of sixteen bytes inside the block, one store into `byte`.
            unsafe {
                let e0 = _mm_loadu_si128(block.as_ptr().cast());
                let e1 = _mm_loadu_si128(block.as_ptr().add(16).cast());
                // in each lane of sixteen bits the element of even index in the low byte and the
                // next in the high byte: the low nibbles of both, in the low byte, below 256
                let w0 = _mm_or_si128(
                    _mm_and_si128(e0, even),
                    _mm_and_si128(_mm_srli_epi16(e0, 4), odd),
                );
                let w1 = _mm_or_si128(
                    _mm_and_si128(e1, even),
                    _mm_and_si128(_mm_srli_epi16(e1, 4), odd),
                );
                let packed = xmm(_mm_packus_epi16(xmm(w0), xmm(w1)));
                _mm_storeu_si128(byte.as_mut_ptr().cast(), packed);
            }
        }
        (rest, out_rest)
    }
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

    /// The forms of the targets other than x86 and AArch64 compute what the forms of these do:
    /// the product by masks on every pair of bytes, the broadcast of a byte by shifts, `t · 3` by
    /// a shift for the bits of `xtime16` and of this module's `swar::xtime8`, `t · 0x1b` by four
    /// shifts for the bits of GF(256)'s `swar::xtime8` (one a byte, every pattern), `h · 3` by a
    /// shift for the high byte of GF(256)'s `square` (bits at even positions, every pattern), and
    /// the barriers of [`crate::opaque`] give back what they take.
    #[test]
    fn the_forms_of_other_targets_agree() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul_masks(a, b), mul(a, b), "{a} * {b}");
            }
            let c = u64::from(a);
            let b = c | (c << 8);
            let b = b | (b << 16);
            assert_eq!(
                b | (b << 32),
                c * 0x0101_0101_0101_0101,
                "the broadcast of {a}"
            );
        }
        let mut rng = StdRng::seed_from_u64(16);
        for _ in 0..10_000 {
            let t = rng.random::<u64>() & 0x1111_1111_1111_1111;
            assert_eq!(t ^ (t << 1), t * 3, "{t:#x}");
            let t = rng.random::<u64>() & 0x0101_0101_0101_0101;
            assert_eq!(t ^ (t << 1), t * 3, "{t:#x}");
            let x = rng.random::<u64>();
            assert_eq!(crate::opaque::bits_const(x), x);
        }
        for pattern in 0..=255u64 {
            // one bit a byte: bit i of the pattern at bit 8i
            let t = (0..8).fold(0u64, |t, i| t | (((pattern >> i) & 1) << (8 * i)));
            assert_eq!(t ^ (t << 1) ^ (t << 3) ^ (t << 4), t * 0x1b, "{t:#x}");
        }
        for pattern in 0..16u16 {
            // bits at even positions below x⁸: bit i of the pattern at bit 2i
            let h = (0..4).fold(0u16, |h, i| h | (((pattern >> i) & 1) << (2 * i)));
            assert_eq!(h ^ (h << 1), h * 3, "{h:#x}");
        }
        assert_eq!(crate::opaque::mask(0), 0);
        assert_eq!(crate::opaque::mask(1), 0xff);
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

    /// Packing and unpacking of every length up to 70 bytes packed, across the blocks of sixteen
    /// bytes of x86-64 and the bytes after them, against the definitions, the high nibbles of
    /// the elements to pack set at random (they do not count), and the tables of every scalar.
    #[test]
    fn packing_of_every_length_and_tables() {
        let mut rng = StdRng::seed_from_u64(0x7061_636b);
        for len in 0..=70 {
            let packed: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let elements: Vec<u8> = packed.iter().flat_map(|&b| [b & 0x0f, b >> 4]).collect();
            let mut out = vec![0xaau8; 2 * len];
            unpack_into(&packed, &mut out);
            assert_eq!(out, elements, "unpack_into, {len} bytes");
            let mut appended = vec![9u8, 8];
            unpack_append(&mut appended, &packed);
            assert_eq!(appended[..2], [9, 8]);
            assert_eq!(appended[2..], elements[..], "unpack_append, {len} bytes");
            let noisy: Vec<u8> = elements
                .iter()
                .map(|&e| e | (rng.random::<u8>() << 4))
                .collect();
            let mut repacked = vec![0x55u8; len];
            pack_into(&noisy, &mut repacked);
            assert_eq!(repacked, packed, "pack_into, {len} bytes");
        }
        for c in 0..16u8 {
            let (t, p) = (table(c), packed_table(c));
            for i in 0..16u8 {
                let product = mul_reference(c, i);
                assert_eq!(t.mul(i), product, "table({c}), {i}");
                assert_eq!(t.mul(i << 4), 0, "table({c}), high half");
                assert_eq!(p.mul(i), product, "packed_table({c}), {i}");
                assert_eq!(p.mul(i << 4), product << 4, "packed_table({c}), {i} high");
            }
        }
    }

    /// `unpack_into` with less room than the packed bytes need unpacks the bytes that fit, as
    /// 0.2.4's loop of pairs, and writes nothing beyond (release builds: debug builds assert the
    /// lengths).
    #[cfg(not(debug_assertions))]
    #[test]
    fn unpacking_into_less_room() {
        let mut rng = StdRng::seed_from_u64(0x726f_6f6d);
        for len in 0..=40 {
            let packed: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            for room in 0..=2 * len + 1 {
                let mut buffer = vec![0xaau8; room + 16];
                unpack_into(&packed, &mut buffer[..room]);
                let pairs = len.min(room / 2);
                for (i, &b) in buffer.iter().enumerate() {
                    let expected = match i {
                        i if i >= 2 * pairs => 0xaa,
                        i if i % 2 == 0 => packed[i / 2] & 0x0f,
                        i => packed[i / 2] >> 4,
                    };
                    assert_eq!(b, expected, "{len} bytes into {room}, at {i}");
                }
            }
        }
    }
}
