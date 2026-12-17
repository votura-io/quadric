//! Arithmetic in GF(256) = GF(2)\[x\]/(x⁸ + x⁴ + x³ + x + 1), the AES field of the reference
//! implementation (`gf16.h`, polynomial `0x11b`). A byte is a field element, its bit `i` the
//! coefficient of `xⁱ`.
//!
//! Every operation is free of branches and memory addresses that depend on its operands, which may
//! be secret. The scalar functions are those of the reference. The vector operation `acc += c·x`
//! uses a [`MulTable`] of `c`, the products of `c` with the sixteen low and the sixteen high
//! nibbles, so that `c·x = lo[x & 15] ⊕ hi[x >> 4]`: on AArch64 the lookups are NEON table
//! instructions (`TBL`), which read registers, not memory (crate docs, "Side channels"). The row
//! operations of the vector elimination ([`Rows`]) build the table of their scalar in registers as
//! well. Inputs shorter than sixteen bytes, [`scale`], and the [`portable`] path of other targets
//! (available on AArch64 for the tests) multiply without tables instead, eight bytes at a time in a
//! `u64` (`swar`). On x86-64 with AVX-512 and GFNI the products over GF(256) and over GF(16) packed
//! need no tables: `VGF2P8MULB` multiplies in this very field, and over GF(16) packed
//! `VGF2P8AFFINEQB` applies the matrix of the scalar to both nibbles of a byte. GF(16) one element
//! a byte still looks its bytes up by `VPSHUFB` there. The paths compute the same bytes (tested).
//! [`MulTable::mul`] itself reads the table in memory and is for public operands only.

use alloc::vec::Vec;

/// $`a \cdot x`$ (multiplication by the generator $`x`$, "xtime"). The mask of the top bit passes
/// through an optimization barrier on the targets other than x86 and AArch64.
#[inline(always)]
pub const fn xtime(a: u8) -> u8 {
    (a << 1) ^ (crate::opaque::mask(a >> 7) & 0x1b)
}

/// $`a \cdot b`$, constant time (the reference's `gf256_mul`). On x86-64 and 32-bit x86 the
/// carry-less product of the bits of `a` and `b`, each spread four bits apart, is one integer
/// product, whose every fourth bit is the parity of the terms of a coefficient (at most eight, so
/// no carry leaves its four bits), and the reduction by $`x^8 = x^4 + x^3 + x + 1`$ two more:
/// `IMUL`, shifts and logic, all on Intel's list, with no test of a single bit. The loop of masks
/// of the bits of `b` that other targets run (below) LLVM vectorized there with SSE4a's `INSERTQ`
/// (`znver3`), which Intel does not list (README, "Side channels"). This form takes less time than
/// the loop: 4.4 to 4.9 against 5.6 ns a product on an AMD EPYC Milan (two binaries). On the
/// targets other than x86 and AArch64 each mask of the loop passes through an optimization
/// barrier: knowing a mask all zeros or all ones, LLVM may make `a & mask` a select, which Thumb-1
/// (thumbv6m-none-eabi) has to branch for.
#[inline]
pub const fn mul(a: u8, b: u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // the parity bit of every coefficient, four bits apart
        const PARITY: u64 = 0x1111_1111_1111_1111;
        // x⁴ + x³ + x + 1, its bits spread
        const REDUCE: u64 = 0x1_1011;
        let p = spread8(a).wrapping_mul(spread8(b)) & PARITY;
        // the coefficients from x⁸ on (bits 32 on) times x⁴ + x³ + x + 1, twice: from degree 14
        // to 10, then to 6
        let p = (p & 0xffff_ffff) ^ ((p >> 32).wrapping_mul(REDUCE) & PARITY);
        let p = (p & 0xffff_ffff) ^ ((p >> 32).wrapping_mul(REDUCE) & PARITY);
        compact8(p)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        let mut a = a;
        let mut r = a & crate::opaque::mask(b & 1);
        let mut i = 1;
        while i < 8 {
            a = xtime(a);
            r ^= a & crate::opaque::mask((b >> i) & 1);
            i += 1;
        }
        r
    }
}

/// The bits of `x`, bit `i` at bit `4i` ([`mul`]).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[inline(always)]
const fn spread8(x: u8) -> u64 {
    let mut v = x as u64;
    v = (v | (v << 12)) & 0x000f_000f;
    v = (v | (v << 6)) & 0x0303_0303;
    (v | (v << 3)) & 0x1111_1111
}

/// Bit `4i` of `v` at bit `i`, the inverse of [`spread8`] ([`mul`]). The last step puts the two
/// nibbles at the top of the word by a product and shifts them down: a shift and a mask of
/// contiguous bits, or a shift and a truncation, LLVM made BMI1's `BEXTR` there (`znver3`,
/// `znver4`), which Intel does not list.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[inline(always)]
const fn compact8(v: u64) -> u8 {
    let mut v = v & 0x1111_1111;
    v = (v | (v >> 3)) & 0x0303_0303;
    v = (v | (v >> 6)) & 0x000f_000f;
    // bits 0 to 3 to 56 to 59, bits 16 to 19 to 60 to 63, the other terms below or beyond
    (v.wrapping_mul(0x0100_1000_0000_0000) >> 56) as u8
}

/// `a²`, constant time and without masks: squaring maps $`a(x)`$ to $`a(x^2)`$, so the bits of
/// `a` spread to the even positions of 15 bits, and the high byte `h` (from $`x^8`$ on) adds
/// $`h \cdot \mathtt{0x1b}`$ ($`x^8 = \mathtt{0x1b}`$), whose own bits from $`x^8`$ on add their
/// multiple of `0x1b` again. Each carry-less product by $`\mathtt{0x1b} = (1 + x)(1 + x^3)`$ is a
/// chain of two shifts and XORs: written as four terms, LLVM vectorized their sum and moved it
/// back with `FMOV`, which Arm's DIT does not cover.
#[inline]
pub const fn square(a: u8) -> u8 {
    let mut s = a as u16;
    s = (s | (s << 4)) & 0x0f0f;
    s = (s | (s << 2)) & 0x3333;
    s = (s | (s << 1)) & 0x5555;
    // the high byte has its bits at even positions, so that `h ⊕ (h << 1)` is `h · 3`, which LLVM
    // made an integer product on thumbv6m-none-eabi: `h` passes through a barrier off x86 and
    // AArch64 ([`crate::opaque`])
    let h = crate::opaque::bits_const((s >> 8) as u64) as u16;
    let mut t = h ^ (h << 1);
    t ^= t << 3;
    let g = t >> 8;
    let mut u = g ^ (g << 1);
    u ^= u << 3;
    ((s ^ t ^ u) & 0xff) as u8
}

/// $`a^{-1} = a^{254}`$, with $`0^{-1} = 0`$, constant time: the chain of the package's
/// optimized builds (Fermat), seven squarings and four multiplications ([`mul`], whose form on x86
/// makes it 55 to 57 ns against 60 with the loop of masks, AMD EPYC Milan).
pub const fn inv(a: u8) -> u8 {
    let a2 = square(a);
    let a4 = square(a2);
    let a8 = square(a4);
    let a6 = mul(a4, a2);
    let a14 = mul(a6, a8);
    let a112 = square(square(square(a14)));
    let a126 = mul(a112, a14);
    let a252 = square(a126);
    mul(a2, a252)
}

/// The products of a scalar `c` with every nibble: `lo[i] = c · i` and `hi[i] = c · (i << 4)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct MulTable {
    lo: [u8; 16],
    hi: [u8; 16],
}

impl zeroize::Zeroize for MulTable {
    /// Two volatile writes of sixteen bytes, where the derived wipe writes 32 single bytes.
    fn zeroize(&mut self) {
        // SAFETY: `repr(C, align(16))` puts each half of sixteen bytes at a 16-byte aligned
        // offset, and every bit pattern is a valid `[u8; 16]`.
        unsafe {
            core::ptr::write_volatile(self.lo.as_mut_ptr().cast::<u128>(), 0);
            core::ptr::write_volatile(self.hi.as_mut_ptr().cast::<u128>(), 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl MulTable {
    /// The table of `c` (8 doublings and 22 XORs, constant time).
    #[inline]
    pub const fn new(c: u8) -> Self {
        let mut pow = [0u8; 8];
        pow[0] = c;
        let mut i = 1;
        while i < 8 {
            pow[i] = xtime(pow[i - 1]);
            i += 1;
        }
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        let mut i: usize = 1;
        while i < 16 {
            // i is (i with its lowest set bit cleared) plus that bit
            let bit = i.trailing_zeros() as usize;
            lo[i] = lo[i & (i - 1)] ^ pow[bit];
            hi[i] = hi[i & (i - 1)] ^ pow[bit + 4];
            i += 1;
        }
        Self { lo, hi }
    }

    /// The table with these halves (the tables of GF(16), [`crate::gf16::table`]).
    pub(crate) const fn from_halves(lo: [u8; 16], hi: [u8; 16]) -> Self {
        Self { lo, hi }
    }

    /// $`c \cdot x`$ by two lookups in memory, at addresses that depend on `x`: for public `x` only.
    /// The vector operations of this module use the table in NEON registers or not at all.
    #[inline(always)]
    pub const fn mul(&self, x: u8) -> u8 {
        self.lo[(x & 15) as usize] ^ self.hi[(x >> 4) as usize]
    }

    /// The scalar `c` of the table (`c · 1`, at a fixed address).
    #[inline(always)]
    pub const fn scalar(&self) -> u8 {
        self.lo[1]
    }

    /// [`Self::mul`] for this crate's products on secrets without the feature `constant-time`,
    /// which leave the addresses of the lookups to the value, as documented. Where the target has
    /// BMI1 the index of the high half goes through an optimization barrier ([`crate::opaque`]):
    /// LLVM made the shift `BEXTR` there (`znver3`, `znver4`), which Intel does not list and which
    /// needs BMI1, so that the other builds keep the loop without it (the barrier costs the
    /// lookups about 40 %, AMD EPYC Milan). The mask after it spares the bounds check.
    #[inline(always)]
    #[cfg_attr(feature = "constant-time", allow(dead_code))]
    pub(crate) fn mul_lookup(&self, x: u8) -> u8 {
        let high = if cfg!(target_feature = "bmi1") {
            crate::opaque::byte(x >> 4)
        } else {
            x >> 4
        };
        self.lo[(x & 15) as usize] ^ self.hi[(high & 15) as usize]
    }
}

/// The field of a parameter set and the layout of its vectors, for the code that serves all:
/// GF(256), GF(16) with one element a byte ([`crate::gf16`]), or GF(16) packed two elements a
/// byte, the layout of the reference. The vector code takes the tables of each. The kernels of
/// GF(16) one a byte look each byte up once, by itself, as an element is its own low nibble. Those
/// of GF(16) packed look a byte up by its two nibbles as GF(256) does, in a table whose low half
/// holds the products `c · i` and whose high half holds them shifted to the high nibble, so that a
/// byte gives the products of both its elements at once (`linear_transform_8x8` of the package).
/// Scalars are single elements in every layout.
pub(crate) trait Field: Copy + core::fmt::Debug + 'static {
    /// Whether the field is GF(16).
    const GF16: bool;
    /// Whether vectors pack two elements a byte (GF(16) only).
    const PACKED: bool;
    /// Whether a product looks each byte up once (GF(16) one element a byte), rather than by its
    /// two nibbles.
    const ONE_LOOKUP: bool = Self::GF16 && !Self::PACKED;
    /// `"GF(256)"`, `"GF(16)"` or `"GF(16) packed"`, for the messages of the tests.
    #[cfg(test)]
    const NAME: &'static str;
    /// $`a \cdot b`$ for single elements, constant time.
    fn mul(a: u8, b: u8) -> u8;
    /// $`a^{-1}`$ of a single element, with $`0^{-1} = 0`$, constant time.
    fn inv(a: u8) -> u8;
    /// The table of the scalar `c`.
    fn table(c: u8) -> MulTable;
    /// The bytes that `count` elements take in a vector of this layout.
    #[inline(always)]
    fn bytes(count: usize) -> usize {
        if Self::PACKED { count / 2 } else { count }
    }
}

/// GF(256), the field of uov-Ip, uov-III and uov-V.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gf256;

/// GF(16), the field of uov-Is, one element a byte.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gf16;

/// GF(16) packed two elements a byte, the element of even index in the low nibble: the layout of
/// the reference, which this crate keeps inside the secret keys and the compressed public keys of
/// uov-Is ([`crate::gf16::packed_table`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gf16Packed;

impl Field for Gf256 {
    const GF16: bool = false;
    const PACKED: bool = false;
    #[cfg(test)]
    const NAME: &'static str = "GF(256)";

    #[inline(always)]
    fn mul(a: u8, b: u8) -> u8 {
        mul(a, b)
    }

    #[inline(always)]
    fn inv(a: u8) -> u8 {
        inv(a)
    }

    #[inline(always)]
    fn table(c: u8) -> MulTable {
        MulTable::new(c)
    }
}

impl Field for Gf16 {
    const GF16: bool = true;
    const PACKED: bool = false;
    #[cfg(test)]
    const NAME: &'static str = "GF(16)";

    #[inline(always)]
    fn mul(a: u8, b: u8) -> u8 {
        crate::gf16::mul(a, b)
    }

    #[inline(always)]
    fn inv(a: u8) -> u8 {
        crate::gf16::inv(a)
    }

    #[inline(always)]
    fn table(c: u8) -> MulTable {
        crate::gf16::table(c)
    }
}

impl Field for Gf16Packed {
    const GF16: bool = true;
    const PACKED: bool = true;
    #[cfg(test)]
    const NAME: &'static str = "GF(16) packed";

    #[inline(always)]
    fn mul(a: u8, b: u8) -> u8 {
        crate::gf16::mul(a, b)
    }

    #[inline(always)]
    fn inv(a: u8) -> u8 {
        crate::gf16::inv(a)
    }

    #[inline(always)]
    fn table(c: u8) -> MulTable {
        crate::gf16::packed_table(c)
    }
}

/// `x = c · x` in the field `F`, as [`scale`] for GF(256).
#[inline]
pub(crate) fn scale_in<F: Field>(x: &mut [u8], c: u8) {
    #[cfg(feature = "constant-time")]
    if F::PACKED {
        crate::gf16::swar::scale_packed(x, c);
    } else if F::GF16 {
        crate::gf16::swar::scale(x, c);
    } else {
        swar::scale(x, c);
    }
    #[cfg(not(feature = "constant-time"))]
    {
        let table = F::table(c);
        for b in x.iter_mut() {
            *b = table.mul_lookup(*b);
        }
    }
}

/// `acc += x & mask` over the common length, as [`add`] on x86-64 and 32-bit x86.
#[cfg_attr(not(feature = "constant-time"), allow(dead_code))]
#[inline]
pub(crate) fn add_masked(acc: &mut [u8], x: &[u8], mask: u8) {
    debug_assert_eq!(acc.len(), x.len());
    // the common length, as the loop of bytes zips them
    let n = acc.len().min(x.len());
    let (acc, x) = (&mut acc[..n], &x[..n]);
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let (acc, x) = {
        let wide = u64::from(mask) * 0x0101_0101_0101_0101;
        let (acc8, acc_tail) = acc.as_chunks_mut::<8>();
        let (x8, x_tail) = x.as_chunks::<8>();
        for (a, b) in acc8.iter_mut().zip(x8) {
            let sum = u64::from_ne_bytes(*a) ^ (crate::opaque::word(u64::from_ne_bytes(*b)) & wide);
            *a = sum.to_ne_bytes();
        }
        (acc_tail, x_tail)
    };
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= crate::opaque::byte(*b) & mask;
    }
}

/// `acc += x` over the common length of the two (of the same length in this crate). On x86-64 and
/// 32-bit x86 eight bytes at a time in general purpose registers, each word of `x` through an
/// optimization barrier (an empty `asm!`): the loop of bytes LLVM vectorized there with `VXORPS`
/// where the target has AVX, which Intel does not list. It takes 60 ns a KiB against 40 for the
/// vectorized loop on an AMD EPYC 9B14, about 80 against 50 on an AMD EPYC Milan.
#[inline]
pub fn add(acc: &mut [u8], x: &[u8]) {
    debug_assert_eq!(acc.len(), x.len());
    // the common length, as the loop of bytes zips them
    let n = acc.len().min(x.len());
    let (acc, x) = (&mut acc[..n], &x[..n]);
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    let (acc, x) = {
        let (acc8, acc_tail) = acc.as_chunks_mut::<8>();
        let (x8, x_tail) = x.as_chunks::<8>();
        for (a, b) in acc8.iter_mut().zip(x8) {
            let sum = u64::from_ne_bytes(*a) ^ crate::opaque::word(u64::from_ne_bytes(*b));
            *a = sum.to_ne_bytes();
        }
        (acc_tail, x_tail)
    };
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= crate::opaque::byte(*b);
    }
}

/// `acc += c · x` for the scalar of `table` (both slices of the same length): NEON on AArch64,
/// AVX-512 with GFNI, AVX2 or SSSE3 on x86-64 where the processor has them, the portable path
/// elsewhere.
#[inline]
pub fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
    debug_assert_eq!(acc.len(), x.len());
    Backend::detect().madd_table::<Gf256>(acc, x, table);
}

/// `acc += c · x`. On NEON, AVX2 and SSSE3 the table of `c` is built in registers, as the vector
/// elimination of signing builds it, so that many products by different scalars do not each
/// store a table and load it back, and with AVX-512 and GFNI `c` itself is.
#[inline]
pub fn madd(acc: &mut [u8], x: &[u8], c: u8) {
    debug_assert_eq!(acc.len(), x.len());
    Backend::detect().madd::<Gf256>(acc, x, c);
}

/// The vector backend of the products, chosen once per operation ([`Backend::detect`]) and passed
/// down, so that the loops of an operation call kernels that run with the widest instructions of
/// the processor: NEON on AArch64 (part of the target), on x86-64 AVX-512 with GFNI (32 or 64 bytes
/// per product by `VGF2P8MULB` or `VGF2P8AFFINEQB`, by the length of the vectors), or else AVX2 (32
/// bytes per lookup), or else SSSE3 (16 bytes), detected at run time with the feature `std`, and
/// the portable code otherwise. Each kernel takes a whole sum of products, as the
/// `gf256mat_prod_multab` functions of the package's optimized builds, with its accumulators in
/// registers.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Backend {
    /// The portable code ([`portable`]).
    Portable,
    /// NEON, part of every AArch64 target this variant is compiled for.
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    Neon,
    /// SSSE3, detected.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Ssse3(x86::Ssse3),
    /// AVX2, detected.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2(x86::Avx2),
    /// AVX-512 (F, BW and VL) and GFNI, detected.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx512(x86::Avx512),
    /// SSE2 alone ([`sse2`]), where nothing better is detected: part of the target.
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2"
    ))]
    Sse2(sse2::Sse2),
}

impl Backend {
    /// The backend of this processor (`has_x86_feature!`), at most the one that `--cfg
    /// quadric_uov_backend` allows: `"portable"` forces the portable code everywhere, `"sse2"`
    /// keeps x86-64 from SSSE3 and above, `"ssse3"` from AVX2 and `"avx2"` from AVX-512. Where
    /// SSE2 is part of the target and nothing better is detected (32-bit x86, processors without
    /// SSSE3), SSE2.
    #[inline]
    pub(crate) fn detect() -> Self {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            if cfg!(quadric_uov_backend = "portable") {
                Self::Portable
            } else {
                Self::Neon
            }
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            let avx512 = !cfg!(any(
                quadric_uov_backend = "portable",
                quadric_uov_backend = "sse2",
                quadric_uov_backend = "ssse3",
                quadric_uov_backend = "avx2"
            ));
            let avx2 = !cfg!(any(
                quadric_uov_backend = "portable",
                quadric_uov_backend = "sse2",
                quadric_uov_backend = "ssse3"
            ));
            let ssse3 = !cfg!(any(
                quadric_uov_backend = "portable",
                quadric_uov_backend = "sse2"
            ));
            if let Some(token) = x86::Avx512::detect().filter(|_| avx512) {
                Self::Avx512(token)
            } else if let Some(token) = x86::Avx2::detect().filter(|_| avx2) {
                Self::Avx2(token)
            } else if let Some(token) = x86::Ssse3::detect().filter(|_| ssse3) {
                Self::Ssse3(token)
            } else if cfg!(quadric_uov_backend = "portable") {
                Self::Portable
            } else {
                Self::Sse2(sse2::Sse2::new())
            }
        }
        #[cfg(all(target_arch = "x86", target_feature = "sse2"))]
        {
            if cfg!(quadric_uov_backend = "portable") {
                Self::Portable
            } else {
                Self::Sse2(sse2::Sse2::new())
            }
        }
        #[cfg(not(any(
            all(target_arch = "aarch64", target_feature = "neon"),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        )))]
        {
            Self::Portable
        }
    }

    /// Every backend of this processor, the portable one first, for the tests.
    #[cfg(test)]
    pub(crate) fn all() -> Vec<Self> {
        let mut all = vec![Self::Portable];
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        all.push(Self::Neon);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            all.extend(x86::Ssse3::detect().map(Self::Ssse3));
            all.extend(x86::Avx2::detect().map(Self::Avx2));
            all.extend(x86::Avx512::detect().map(Self::Avx512));
        }
        #[cfg(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        ))]
        all.push(Self::Sse2(sse2::Sse2::new()));
        all
    }

    /// `acc += Σ_i c_i · x_i` for `x_i = src[i·stride..][..acc.len()]` and the scalars `c_i` of
    /// `tables[i]`, `i < tables.len()`: a row of entries times a vector (`stride = acc.len()`),
    /// or rows of a batched matrix times a vector (`stride` the length of a row).
    ///
    /// # Panics
    /// If `src` is shorter than `(tables.len() − 1)·stride + acc.len()`.
    #[inline]
    pub(crate) fn dot<F: Field>(
        self,
        acc: &mut [u8],
        src: &[u8],
        stride: usize,
        tables: &[MulTable],
    ) {
        let count = tables.len();
        if count == 0 || acc.is_empty() {
            return;
        }
        assert!(
            src.len() >= (count - 1) * stride + acc.len(),
            "entries past the source"
        );
        match self {
            Self::Portable => portable::dot_in::<F>(acc, src, stride, tables),
            // SAFETY (of each call): the token or the target says that the processor has the
            // backend's instructions, and the length of `src` was checked above.
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe { neon::k::dot::<true, F>(acc, src, stride, tables, &[]) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) => unsafe { x86::k128::dot::<true, F>(acc, src, stride, tables, &[]) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx2(_) => unsafe { x86::k256::dot::<true, F>(acc, src, stride, tables, &[]) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx512(_) => unsafe { x86::gdot::<true, F>(acc, src, stride, tables, &[]) },
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            Self::Sse2(_) => unsafe { sse2::dot::<F>(acc, src, stride, tables) },
        }
    }

    /// [`Self::dot`] with scalars instead of tables: the table of each scalar is built in
    /// registers, for scalars that each enter one sum only.
    ///
    /// # Panics
    /// If `src` is shorter than `(scalars.len() − 1)·stride + acc.len()`.
    #[inline]
    pub(crate) fn dot_scalars<F: Field>(
        self,
        acc: &mut [u8],
        src: &[u8],
        stride: usize,
        scalars: &[u8],
    ) {
        let count = scalars.len();
        if count == 0 || acc.is_empty() {
            return;
        }
        assert!(
            src.len() >= (count - 1) * stride + acc.len(),
            "entries past the source"
        );
        match self {
            Self::Portable => portable::dot_scalars_in::<F>(acc, src, stride, scalars),
            // SAFETY: as in `dot`.
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe { neon::k::dot::<false, F>(acc, src, stride, &[], scalars) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) => unsafe { x86::k128::dot::<false, F>(acc, src, stride, &[], scalars) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx2(_) => unsafe { x86::k256::dot::<false, F>(acc, src, stride, &[], scalars) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx512(_) => unsafe { x86::gdot::<false, F>(acc, src, stride, &[], scalars) },
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            Self::Sse2(_) => unsafe { sse2::dot_scalars::<F>(acc, src, stride, scalars) },
        }
    }

    /// [`Self::dot`] for several outputs over the same entries: `accs` holds outputs of `len`
    /// bytes, and output `o` gains `Σ_i c_{o,i} · src[i·stride..][..len]` for the scalar
    /// `c_{o,i}` of `tables[o·tstride + i]`, `i < count`. The vector backends sum two or four
    /// outputs together, so that each entry is loaded and split into nibbles once for them (the
    /// products of `P1` and `O`, and of `Oᵀ` and `S`, in key generation).
    ///
    /// # Panics
    /// If `accs.len()` is not a multiple of `len`, or `src` or `tables` is too short.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dot_multi<F: Field>(
        self,
        accs: &mut [u8],
        len: usize,
        src: &[u8],
        stride: usize,
        tables: &[MulTable],
        tstride: usize,
        count: usize,
    ) {
        if count == 0 || len == 0 || accs.is_empty() {
            return;
        }
        assert!(accs.len().is_multiple_of(len), "whole outputs");
        let outputs = accs.len() / len;
        assert!(
            src.len() >= (count - 1) * stride + len,
            "entries past the source"
        );
        assert!(
            tables.len() >= (outputs - 1) * tstride + count,
            "tables past the end"
        );
        match self {
            Self::Portable => {
                for (o, acc) in accs.chunks_exact_mut(len).enumerate() {
                    portable::dot_in::<F>(acc, src, stride, &tables[o * tstride..][..count]);
                }
            }
            // SAFETY (of each call): the token or the target says that the processor has the
            // backend's instructions, and the lengths were checked above.
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe {
                neon::k::dot_multi::<F>(accs, len, src, stride, tables, tstride, count)
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) => unsafe {
                x86::k128::dot_multi::<F>(accs, len, src, stride, tables, tstride, count)
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx2(_) => unsafe {
                x86::k256::dot_multi::<F>(accs, len, src, stride, tables, tstride, count)
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx512(_) => unsafe {
                x86::gdot_multi::<F>(accs, len, src, stride, tables, tstride, count)
            },
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            Self::Sse2(_) => {
                for (o, acc) in accs.chunks_exact_mut(len).enumerate() {
                    // SAFETY: SSE2 is part of the target.
                    unsafe { sse2::dot::<F>(acc, src, stride, &tables[o * tstride..][..count]) };
                }
            }
        }
    }

    /// The tables of `values` in the field `F`, built in vector registers where the backend has
    /// them (as [`Field::table`], without loads at addresses that depend on a value), for this
    /// backend's products: with AVX-512 the tables of GF(16) packed hold the matrix of
    /// `VGF2P8AFFINEQB` of their scalar in place of the high half of [`Field::table`]'s, which that
    /// backend's products read alone, so that they serve only that backend.
    pub(crate) fn tables<F: Field>(self, values: &[u8]) -> Vec<MulTable> {
        match self {
            Self::Portable => values.iter().map(|&c| F::table(c)).collect(),
            // SAFETY (of each call): the token or the target says that the processor has the
            // instructions (AVX2 has SSSE3's).
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe { neon::tables::<F>(values) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) | Self::Avx2(_) => unsafe { x86::tables::<F>(values) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx512(_) => unsafe { x86::tables_gfni::<F>(values) },
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            Self::Sse2(_) => values.iter().map(|&c| F::table(c)).collect(),
        }
    }

    /// `acc += c · x` for the scalar of `table` (both of the same length).
    #[inline]
    pub(crate) fn madd_table<F: Field>(self, acc: &mut [u8], x: &[u8], table: &MulTable) {
        match self {
            Self::Portable => portable::madd_table_in::<F>(acc, x, table),
            // SAFETY (of each call): the token or the target says that the processor has the
            // backend's instructions.
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe { neon::k::madd::<true, F>(acc, x, table, 0) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) => unsafe { x86::k128::madd::<true, F>(acc, x, table, 0) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx2(_) => unsafe { x86::k256::madd::<true, F>(acc, x, table, 0) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx512(_) => unsafe { x86::gmadd::<true, F>(acc, x, table, 0) },
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            Self::Sse2(_) => unsafe { sse2::madd_table::<F>(acc, x, table) },
        }
    }

    /// `acc += c · x` (both of the same length), the table of `c` built in registers.
    #[inline]
    pub(crate) fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
        #[cfg(any(
            all(target_arch = "aarch64", target_feature = "neon"),
            all(target_arch = "x86_64", target_feature = "sse2")
        ))]
        const NONE: MulTable = MulTable::new(0);
        match self {
            Self::Portable => portable::madd_table_in::<F>(acc, x, &F::table(c)),
            // SAFETY: as in `madd_table`.
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe { neon::k::madd::<false, F>(acc, x, &NONE, c) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) => unsafe { x86::k128::madd::<false, F>(acc, x, &NONE, c) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx2(_) => unsafe { x86::k256::madd::<false, F>(acc, x, &NONE, c) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Avx512(_) => unsafe { x86::gmadd::<false, F>(acc, x, &NONE, c) },
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            ))]
            Self::Sse2(_) => unsafe { sse2::madd::<F>(acc, x, c) },
        }
    }
}

/// `x = c · x`: constant time without tables, with the feature `constant-time`, by the products of
/// SSE2 on x86-64 and 32-bit x86 targets that have it (as [`crate::Backend::Sse2`]'s, but with
/// `--cfg quadric_uov_backend="portable"`) and the private module `swar` elsewhere, or by table
/// lookups at addresses given by `x` without the feature. There, where the target has BMI1, the
/// index of each high half goes through an optimization barrier, against `BEXTR`, which costs the
/// lookups about 40 % (AMD EPYC Milan): builds without BMI1, the default target's among them, take
/// the time of 0.2.4.
#[inline]
pub fn scale(x: &mut [u8], c: u8) {
    #[cfg(all(
        feature = "constant-time",
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2"
    ))]
    if cfg!(quadric_uov_backend = "portable") {
        swar::scale(x, c);
    } else {
        // SAFETY: SSE2 is part of the target, as the cfg requires.
        unsafe { sse2::scale::<Gf256>(x, c) }
    }
    #[cfg(all(
        feature = "constant-time",
        not(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        ))
    ))]
    swar::scale(x, c);
    #[cfg(not(feature = "constant-time"))]
    {
        let table = MulTable::new(c);
        for b in x.iter_mut() {
            *b = table.mul_lookup(*b);
        }
    }
}

/// Whether `a ≠ 0`, as `0` or `1`, constant time. On x86-64 and 32-bit x86 bit 15 of `0 − a`,
/// shifted down alone and through an optimization barrier ([`crate::opaque`]): bit 8 under a mask
/// LLVM made `BEXTR` where the target favors it (`znver3`, `znver4`), which Intel does not list.
#[inline(always)]
pub(crate) fn is_nonzero(a: u8) -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        crate::opaque::byte((0u16.wrapping_sub(u16::from(a)) >> 15) as u8)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        ((0u16.wrapping_sub(a as u16)) >> 8) as u8 & 1
    }
}

/// The row operations of the vector elimination (`matrix::solve`), on rows of a multiple of
/// sixteen bytes, by the backends whose products look tables up in registers: the table of a
/// scalar is built in registers too, with no memory address that depends on it.
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
pub(crate) trait Rows: Copy {
    /// `dst ^= src & mask` for a mask of `0` or `0xff`.
    fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8);
    /// `x = c⁻¹ · x` in the field `F` (`0` for `c = 0`), the inverse looked up in registers: the
    /// pivot's, whose scalar inverse, a chain of some 150 dependent operations, held up every step
    /// of the elimination.
    fn scale_inverse<F: Field>(self, x: &mut [u8], c: u8);
    /// `acc += c · x` in the field `F`.
    fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8);
}

/// `INV256[k] = k⁻¹` in GF(256), `INV256[0] = 0`: the inverse of a pivot by lookups in registers
/// (`TBL` and `TBX` over its four quarters with NEON, `PSHUFB` of its sixteen rows on x86-64).
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
static INV256: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut k = 1;
    while k < 256 {
        t[k] = inv(k as u8);
        k += 1;
    }
    t
};

/// The operations of the elimination of uov-Is ([`crate::matrix`]'s `solve_packed`) on rows of
/// 64 elements of GF(16) packed two a byte, 32 bytes, in registers: two vectors of sixteen bytes
/// with NEON and SSSE3, one of 32 with AVX2. A multiplier comes from a byte in memory, broadcast,
/// so that no memory address depends on it: NEON and SSSE3 build its table in registers and look
/// the nibbles of the row up, AVX2 adds the multiples of the row by the powers of `x` under masks
/// made from its bits (`VPBLENDVB`).
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
pub(crate) trait Packed16: Copy {
    /// A row of 32 bytes.
    type Row: Copy;
    /// A row prepared to be multiplied: its nibbles, or its multiples by `1`, `x`, `x²`, `x³`.
    type Prepared: Copy;
    /// The row at `src`.
    fn load(self, src: &[u8; 32]) -> Self::Row;
    /// Stores `row` at `dst`.
    fn store(self, dst: &mut [u8; 32], row: Self::Row);
    /// `a + b`.
    fn xor(self, a: Self::Row, b: Self::Row) -> Self::Row;
    /// `row & mask` in every byte, for a mask of `0` or `0xff`.
    fn masked(self, row: Self::Row, mask: u8) -> Self::Row;
    /// `row` prepared for products.
    fn prepare(self, row: Self::Row) -> Self::Prepared;
    /// `e · row` for the element `e` in bits 0 to 3 of `*c` (bits 4 to 6 zero, bit 7 ignored).
    fn product(self, c: &u8, row: Self::Prepared) -> Self::Row;
    /// `e⁻¹ · row` for the element `e = *c`, below 16 (`0` for `0`).
    fn scale_by_inverse(self, c: &u8, row: Self::Row) -> Self::Row;
    /// One row of a step of the elimination and of the search of the next step: `r + e · p` for
    /// the element `e` in bits 0 to 3 of `*c` (bits 4 to 6 zero) and the prepared pivot row `p`,
    /// and `acc` plus that row if bit 7 of `*c` is set.
    fn eliminate(
        self,
        r: Self::Row,
        c: &u8,
        p: Self::Prepared,
        acc: Self::Row,
    ) -> (Self::Row, Self::Row);
    /// The elements `col[d]` (below 16) of a column from the pivot's row on, with the masks of
    /// the pivot search in bit 7: `out[d] = col[d] + 0x80` for `1 ≤ d` up to the first `d` with
    /// `col[d] ≠ 0` (every `d` if there is none), else `col[d]`. `out[0]` is unspecified.
    fn search(self, col: &[u8; 64], out: &mut [u8; 64]);
    /// `dst = srcᵀ` for 64 × 64 matrices of elements, each 64 rows of 32 bytes, through `tmp`.
    fn transpose(self, dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]);
}

/// `INV16[k] = k⁻¹` in GF(16), `INV16[0] = 0`: the inverse by one lookup in registers (NEON).
#[cfg_attr(
    not(all(target_arch = "aarch64", target_feature = "neon")),
    allow(dead_code)
)]
static INV16: [u8; 16] = {
    let mut t = [0u8; 16];
    let mut k = 0;
    while k < 16 {
        t[k] = crate::gf16::inv(k as u8);
        k += 1;
    }
    t
};

/// `EXP16[u] = xᵘ` for `u < 15` (`x` generates the multiplicative group of GF(16)), `LOG16[c]` the
/// `u` with `xᵘ = c` for `c ≠ 0`, and `LOGINV16[c]` that of `c⁻¹`, `(15 − LOG16[c]) mod 15`. Both
/// logarithms of `0` are `0xf0`: added with saturation to a logarithm below 15, or to itself, it
/// leaves a sum from `0xf0` on, whose reduction keeps bit 7 set, so that the lookup in `EXP16`
/// (`PSHUFB`) gives `0`. The x86 tables of GF(16) are `EXP16[(LOG16[c] + LOG16[i]) mod 15]`.
#[cfg_attr(
    not(all(target_arch = "x86_64", target_feature = "sse2")),
    allow(dead_code)
)]
static EXP16: [u8; 16] = {
    let mut t = [0u8; 16];
    t[0] = 1;
    let mut u = 1;
    while u < 15 {
        t[u] = crate::gf16::xtime(t[u - 1]);
        u += 1;
    }
    t
};

/// See [`EXP16`].
#[cfg_attr(
    not(all(target_arch = "x86_64", target_feature = "sse2")),
    allow(dead_code)
)]
static LOG16: [u8; 16] = {
    let mut t = [0xf0u8; 16];
    let mut u = 0;
    while u < 15 {
        t[EXP16[u] as usize] = u as u8;
        u += 1;
    }
    t
};

/// See [`EXP16`].
#[cfg_attr(
    not(all(target_arch = "x86_64", target_feature = "sse2")),
    allow(dead_code)
)]
static LOGINV16: [u8; 16] = {
    let mut t = [0xf0u8; 16];
    let mut c = 1;
    while c < 16 {
        t[c] = (15 - LOG16[c]) % 15;
        c += 1;
    }
    t
};

/// The masks of [`Packed16::search`] from `z`, whose bit `d` says that `col[d]` is zero:
/// bits 1 to the lowest clear bit of `z`, all from 1 on if every bit is set.
#[cfg_attr(
    not(all(target_arch = "x86_64", target_feature = "sse2")),
    allow(dead_code)
)]
#[inline(always)]
fn search_bits(z: u64) -> u64 {
    // the sum through an optimization barrier: `!z & (z + 1)` is the shape of TBM's `BLCIC`
    // (`bdver2` to `bdver4`), which Intel does not list
    let first = !z & crate::opaque::word(z.wrapping_add(1));
    first.wrapping_sub(1) << 1
}

/// The nibble transpose of 64 × 64 matrices of GF(16) elements, 64 rows of 32 bytes, one element
/// at a time: the reference of the vector transposes.
#[cfg(test)]
pub(crate) fn transpose64_reference(dst: &mut [u8; 2048], src: &[u8; 2048]) {
    let get = |m: &[u8; 2048], r: usize, c: usize| (m[r * 32 + c / 2] >> (4 * (c % 2))) & 15;
    let mut out = [0u8; 2048];
    for r in 0..64 {
        for c in 0..64 {
            out[c * 32 + r / 2] |= get(src, r, c) << (4 * (r % 2));
        }
    }
    *dst = out;
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) use neon::Neon;
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
pub(crate) use sse2::Sse2;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) use x86::{Avx2, Avx512, Ssse3};

/// `REDUCE[k] = k·x⁸`, `k < 16`: the reduction of the bits `x⁸` to `x¹¹` of a product (the
/// package's `__gf256_bit8_11_reduce`).
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "x86_64", target_feature = "sse2")
    )),
    allow(dead_code)
)]
static REDUCE: [u8; 16] = {
    let mut t = [0u8; 16];
    let mut k = 0;
    while k < 16 {
        t[k] = mul(k as u8, 0x1b);
        k += 1;
    }
    t
};

/// Products of a vector by a scalar without lookup tables, eight bytes at a time in a `u64`: the
/// vector is doubled seven times (`xtime` on every byte at once) and each multiple is added under
/// a mask made from one bit of the scalar. No branch and no memory address depends on the scalar
/// or on the vector, which may both be secret. Without the feature `constant-time`, only the
/// tests use it.
#[cfg_attr(not(feature = "constant-time"), allow(dead_code))]
mod swar {
    const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const ONES: u64 = 0x0101_0101_0101_0101;

    /// `xtime` on each of the eight bytes of `v` (`0x1b · 1` stays inside its byte). The product
    /// by `0x1b` is an integer product on x86 and AArch64, elsewhere four shifts of the top bits,
    /// `0x1b = 1 + 2 + 8 + 16`, which pass through an optimization barrier first: knowing them one
    /// a byte, LLVM put the shifts together into the product again ([`crate::opaque`]).
    #[inline(always)]
    fn xtime8(v: u64) -> u64 {
        let t = (v >> 7) & ONES;
        #[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
        let t27 = t * 0x1b;
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        let t27 = {
            let t = crate::opaque::bits(t);
            t ^ (t << 1) ^ (t << 3) ^ (t << 4)
        };
        ((v & LOW7) << 1) ^ t27
    }

    /// The masks `0 − c_i` of the bits `c_i` of `c`, computed once per vector and passed through
    /// an optimization barrier. Without it LLVM knows each mask to be 0 or all ones, turns
    /// `v & mask` into a select, and on x86-64 turned the select of bit 7 into a branch that
    /// skips the last doubling (rustc 1.100, LLVM 23), so that the time depended on the scalar.
    ///
    /// Each bit is shifted down through an optimization barrier ([`crate::opaque`]): the shift
    /// and the mask together LLVM made `BEXTR` where the target favors it (`znver3`, `znver4`),
    /// which Intel does not list. Each mask passes through another, so that the eight are made in
    /// general purpose registers: LLVM made them in vector registers with XOP's `VPSHAQ`
    /// (`bdver2`).
    #[inline(always)]
    pub(super) fn masks(c: u8) -> [u64; 8] {
        core::hint::black_box(core::array::from_fn(|i| {
            crate::opaque::word(0u64.wrapping_sub(u64::from(crate::opaque::byte(c >> i) & 1)))
        }))
    }

    /// `c` times each of the eight bytes of `v`, for the masks `m` of `c` ([`masks`]). The sum
    /// passes through an optimization barrier at each step ([`crate::opaque`]): LLVM gathered the
    /// eight terms into vector registers and added them up there, which on processors with AVX
    /// and without AVX2 (`sandybridge`, `bdver2`) takes `VANDPS`, `VXORPS` and `VSHUFPS` on
    /// integers, which Intel does not list.
    #[inline(always)]
    pub(super) fn mul8(v: u64, m: &[u64; 8]) -> u64 {
        let mut v = v;
        let mut r = v & m[0];
        let mut i = 1;
        while i < 8 {
            v = xtime8(v);
            r = crate::opaque::word(r ^ (v & m[i]));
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

    /// `acc += c · x` over the common length of the two slices. Each word of `x` passes through
    /// an optimization barrier ([`crate::opaque`]), so that the words stay in general purpose
    /// registers: LLVM vectorized the loop with `VXORPD` (`znver4`), which Intel does not list.
    #[inline]
    pub(super) fn madd(acc: &mut [u8], x: &[u8], c: u8) {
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

    /// `x = c · x`, each word through an optimization barrier as in [`madd`].
    #[inline]
    pub(super) fn scale(x: &mut [u8], c: u8) {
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
}

/// The products with SSE2 alone, part of every x86-64 target and of the 32-bit x86 targets that
/// enable it (`i686`): the backend of processors without SSSE3, whose `PSHUFB` the other x86
/// backends look their tables up with. A product takes the bits of each byte one by one, from the
/// top: the sign of the byte (`PCMPGTB` against zero) selects (`PAND`) the multiple of the scalar
/// by that bit's power of $`x`$, an exclusive or (`PXOR`) adds it, and the next bit comes to the
/// top as the byte is added to itself (`PADDB`). The multiples of the scalar are doublings in
/// registers too (`xtime` by `PADDB`, `PCMPGTB`, `PAND` and `PXOR`), so that no scalar bit is
/// tested. Every instruction is on Intel's list, no address and no branch depends on the data,
/// with the feature `constant-time` or without it.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
mod sse2 {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{
        __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_set1_epi8,
        _mm_setzero_si128, _mm_slli_epi16, _mm_storeu_si128, _mm_xor_si128,
    };
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_set1_epi8,
        _mm_setzero_si128, _mm_slli_epi16, _mm_storeu_si128, _mm_xor_si128,
    };

    use super::{Field, MulTable, Rows};

    /// The backend's token. SSE2 is part of the target, so that any code may make one.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Sse2(());

    impl Sse2 {
        /// The token.
        #[inline(always)]
        pub(crate) const fn new() -> Self {
            Self(())
        }
    }

    /// The multiples `c·xⁱ`, `i < 8`, of a scalar in the layout of the field, each in every byte.
    type Bits = [__m128i; 8];

    /// [`Bits`] of the scalar of `table`: entry `1 << (i mod 4)` of its low half for `i < 4` and
    /// of its high half from 4 on (zero over GF(16) one element a byte, the high nibbles packed),
    /// at addresses that do not depend on the scalar.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn bits(table: &MulTable) -> Bits {
        core::array::from_fn(|i| {
            let half = if i < 4 { &table.lo } else { &table.hi };
            _mm_set1_epi8(half[1 << (i % 4)] as i8)
        })
    }

    /// [`Bits`] of the scalar `c` in the field `F`, doubled in registers: over GF(256) `xtime` of
    /// each byte, over GF(16) the element below 16 doubled and reduced by `x⁴ = x + 1` where it
    /// reaches 16 (`0x13` adds `x + 1` and clears bit 4), its multiples moved to the high nibbles
    /// for the packed layout.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn bits_of<F: Field>(c: u8) -> Bits {
        let zero = _mm_setzero_si128();
        let mut k = [zero; 8];
        if F::GF16 {
            let fifteen = _mm_set1_epi8(15);
            let reduce = _mm_set1_epi8(0x13);
            let mut v = _mm_and_si128(_mm_set1_epi8(c as i8), _mm_set1_epi8(0x0f));
            for i in 0..4 {
                k[i] = v;
                if F::PACKED {
                    // the elements are below 16: the shift of the 16-bit lanes moves no bit into
                    // the next byte
                    k[i + 4] = _mm_slli_epi16::<4>(v);
                }
                let doubled = _mm_add_epi8(v, v);
                v = _mm_xor_si128(
                    doubled,
                    _mm_and_si128(_mm_cmpgt_epi8(doubled, fifteen), reduce),
                );
            }
        } else {
            let reduce = _mm_set1_epi8(0x1b);
            let mut v = _mm_set1_epi8(c as i8);
            for slot in &mut k {
                *slot = v;
                let top = _mm_cmpgt_epi8(zero, v);
                v = _mm_xor_si128(_mm_add_epi8(v, v), _mm_and_si128(top, reduce));
            }
        }
        k
    }

    /// `c · x` for the sixteen bytes of `x` and the multiples `k` of `c`: the bits of each byte
    /// from the top. Over GF(16) one element a byte only its low nibble counts, moved to the top
    /// first.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn product<F: Field>(k: &Bits, x: __m128i) -> __m128i {
        let zero = _mm_setzero_si128();
        let (mut t, top) = if F::ONE_LOOKUP {
            let low = _mm_and_si128(x, _mm_set1_epi8(0x0f));
            (_mm_slli_epi16::<4>(low), 3)
        } else {
            (x, 7)
        };
        let mut r = _mm_and_si128(_mm_cmpgt_epi8(zero, t), k[top]);
        for i in (0..top).rev() {
            t = _mm_add_epi8(t, t);
            r = _mm_xor_si128(r, _mm_and_si128(_mm_cmpgt_epi8(zero, t), k[i]));
        }
        r
    }

    /// `acc += c · x` over the common length of the two, sixteen bytes at a time, the last block
    /// of fewer through buffers on the stack, which the wipe of the stack after the operations on
    /// secrets covers.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn madd_bits<F: Field>(acc: &mut [u8], x: &[u8], k: &Bits) {
        let n = acc.len().min(x.len());
        let (acc16, acc_tail) = acc[..n].as_chunks_mut::<16>();
        let (x16, x_tail) = x[..n].as_chunks::<16>();
        for (a, b) in acc16.iter_mut().zip(x16) {
            // SAFETY: loads and a store of sixteen bytes, each inside its chunk.
            unsafe {
                let p = product::<F>(k, _mm_loadu_si128(b.as_ptr().cast()));
                let v = _mm_xor_si128(_mm_loadu_si128(a.as_ptr().cast()), p);
                _mm_storeu_si128(a.as_mut_ptr().cast(), v);
            }
        }
        if !acc_tail.is_empty() {
            let len = acc_tail.len();
            let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
            a[..len].copy_from_slice(acc_tail);
            b[..len].copy_from_slice(x_tail);
            // SAFETY: loads and a store of sixteen bytes, each inside its buffer.
            unsafe {
                let p = product::<F>(k, _mm_loadu_si128(b.as_ptr().cast()));
                let v = _mm_xor_si128(_mm_loadu_si128(a.as_ptr().cast()), p);
                _mm_storeu_si128(a.as_mut_ptr().cast(), v);
            }
            acc_tail.copy_from_slice(&a[..len]);
        }
    }

    /// `x = c · x`, as [`madd_bits`].
    #[inline]
    #[target_feature(enable = "sse2")]
    fn scale_bits<F: Field>(x: &mut [u8], k: &Bits) {
        let (x16, x_tail) = x.as_chunks_mut::<16>();
        for b in x16.iter_mut() {
            // SAFETY: a load and a store of sixteen bytes inside the chunk.
            unsafe {
                let p = product::<F>(k, _mm_loadu_si128(b.as_ptr().cast()));
                _mm_storeu_si128(b.as_mut_ptr().cast(), p);
            }
        }
        if !x_tail.is_empty() {
            let len = x_tail.len();
            let mut b = [0u8; 16];
            b[..len].copy_from_slice(x_tail);
            // SAFETY: a load and a store of sixteen bytes inside the buffer.
            unsafe {
                let p = product::<F>(k, _mm_loadu_si128(b.as_ptr().cast()));
                _mm_storeu_si128(b.as_mut_ptr().cast(), p);
            }
            x_tail.copy_from_slice(&b[..len]);
        }
    }

    /// `acc += c · x` for the scalar of `table`.
    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn madd_table<F: Field>(acc: &mut [u8], x: &[u8], table: &MulTable) {
        madd_bits::<F>(acc, x, &bits(table));
    }

    /// `acc += c · x`.
    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn madd<F: Field>(acc: &mut [u8], x: &[u8], c: u8) {
        madd_bits::<F>(acc, x, &bits_of::<F>(c));
    }

    /// `x = c · x`.
    #[cfg_attr(not(feature = "constant-time"), allow(dead_code))]
    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn scale<F: Field>(x: &mut [u8], c: u8) {
        scale_bits::<F>(x, &bits_of::<F>(c));
    }

    /// [`super::Backend::dot`], product by product, the multiples of each scalar made once.
    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn dot<F: Field>(acc: &mut [u8], src: &[u8], stride: usize, tables: &[MulTable]) {
        let n = acc.len();
        for (i, table) in tables.iter().enumerate() {
            madd_bits::<F>(acc, &src[i * stride..][..n], &bits(table));
        }
    }

    /// [`super::Backend::dot_scalars`], as [`dot`].
    #[inline]
    #[target_feature(enable = "sse2")]
    pub(super) fn dot_scalars<F: Field>(acc: &mut [u8], src: &[u8], stride: usize, scalars: &[u8]) {
        let n = acc.len();
        for (i, &c) in scalars.iter().enumerate() {
            madd_bits::<F>(acc, &src[i * stride..][..n], &bits_of::<F>(c));
        }
    }

    /// `dst ^= src & mask` over the common length.
    #[inline]
    #[target_feature(enable = "sse2")]
    fn xor_masked(dst: &mut [u8], src: &[u8], mask: u8) {
        let m = _mm_set1_epi8(mask as i8);
        let n = dst.len().min(src.len());
        let (d16, d_tail) = dst[..n].as_chunks_mut::<16>();
        let (s16, s_tail) = src[..n].as_chunks::<16>();
        for (d, s) in d16.iter_mut().zip(s16) {
            // SAFETY: loads and a store of sixteen bytes, each inside its chunk.
            unsafe {
                let v = _mm_xor_si128(
                    _mm_loadu_si128(d.as_ptr().cast()),
                    _mm_and_si128(_mm_loadu_si128(s.as_ptr().cast()), m),
                );
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
        for (d, s) in d_tail.iter_mut().zip(s_tail) {
            *d ^= crate::opaque::byte(*s) & mask;
        }
    }

    // SAFETY (of each call below): SSE2 is part of the target, as the cfg of this module requires.
    impl Rows for Sse2 {
        /// The mask through an optimization barrier, as with SSSE3, so that its `PAND` stays.
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            unsafe { xor_masked(dst, src, crate::opaque::byte(mask)) }
        }

        #[inline(always)]
        fn scale_inverse<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale_bits::<F>(x, &bits_of::<F>(F::inv(c))) }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd::<F>(acc, x, c) }
        }
    }
}
/// The portable vector operations: the path of targets with neither NEON nor SSSE3, the products
/// of fewer than sixteen bytes on the others, and the reference against which the vector paths
/// are tested. With the feature `constant-time` they multiply without lookup tables (the module
/// `swar`), without it by lookups in the 32-byte tables, at addresses given by `x`.
pub mod portable {
    use super::{Field, Gf256, MulTable};

    /// `acc += c · x`.
    #[inline]
    pub fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
        madd_table_in::<Gf256>(acc, x, table);
    }

    /// [`madd_table`] in the field `F`: without tables with the feature `constant-time` (the
    /// scalar of the table, `c · 1`, multiplied as `F` multiplies), by lookups in the table
    /// without it, which serve both fields.
    #[inline]
    pub(crate) fn madd_table_in<F: Field>(acc: &mut [u8], x: &[u8], table: &MulTable) {
        #[cfg(feature = "constant-time")]
        if F::PACKED {
            crate::gf16::swar::madd_packed(acc, x, table.scalar());
        } else if F::GF16 {
            crate::gf16::swar::madd(acc, x, table.scalar());
        } else {
            super::swar::madd(acc, x, table.scalar());
        }
        #[cfg(not(feature = "constant-time"))]
        for (a, &b) in acc.iter_mut().zip(x) {
            *a ^= table.mul_lookup(b);
        }
    }

    /// `acc += Σ_i c_i · e_i` entry by entry.
    #[inline]
    pub fn dot_entries(acc: &mut [u8], entries: &[u8], tables: &[MulTable]) {
        let m = acc.len();
        for (entry, table) in entries.chunks_exact(m).zip(tables) {
            madd_table(acc, entry, table);
        }
    }

    /// [`super::Backend::dot`], product by product.
    pub(crate) fn dot_in<F: Field>(acc: &mut [u8], src: &[u8], stride: usize, tables: &[MulTable]) {
        let n = acc.len();
        for (i, table) in tables.iter().enumerate() {
            madd_table_in::<F>(acc, &src[i * stride..][..n], table);
        }
    }

    /// [`super::Backend::dot_scalars`], product by product.
    pub(crate) fn dot_scalars_in<F: Field>(
        acc: &mut [u8],
        src: &[u8],
        stride: usize,
        scalars: &[u8],
    ) {
        let n = acc.len();
        for (i, &c) in scalars.iter().enumerate() {
            madd_table_in::<F>(acc, &src[i * stride..][..n], &F::table(c));
        }
    }
}

/// The arguments of one block of sums (`dot_kernels!`): the outputs of `len` bytes, of which
/// the bytes `off..off + bl`, the entries `src[i·stride..]`, `i < count`, and the scalars of
/// `tables[g·tstride + i]` for output `g`, or `scalars[i]`.
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[derive(Clone, Copy)]
struct Job<'a> {
    len: usize,
    off: usize,
    bl: usize,
    src: &'a [u8],
    stride: usize,
    tables: &'a [MulTable],
    tstride: usize,
    scalars: &'a [u8],
    count: usize,
}

/// The products of a vector backend, the same code for each ([`Backend::dot`],
/// [`Backend::dot_scalars`], [`Backend::dot_multi`], [`Backend::madd_table`], [`Backend::madd`]),
/// generic over the field `F`. The module that invokes it, with the target feature of its backend,
/// defines the vector type `Vector`, its width `W` in bytes, the register plan (`MAX_VECTORS`, the
/// most vectors of one sum, and `plan`, the outputs that a group sums together and the vectors of
/// its blocks), and `#[inline]` functions with that target feature: `zero`, `load`, `store`,
/// `xor`, `and` and `multab_of` (the scalar of `F` in the registers its products take). A product
/// is `mul::<F>(table, split::<F>(x))`: `table_of::<F>` puts a [`MulTable`] in registers, and
/// `split::<F>` prepares a vector of bytes. The backends that look tables up (`dot_kernels!` with
/// the target feature alone) define instead `nibbles` (the low and the high nibble of each byte),
/// `lookup` (the products of the bytes whose nibbles are given, by a table), `lookup1` (the
/// products of bytes below 16, each its own low nibble, by the low half of a table: the GF(16)
/// path) and `table` (a [`MulTable`] in registers), from which the macro makes `split`, `mul` and
/// `table_of`, and their tails go through zero-padded copies. With `asm` (`dot_kernels!(…, asm)`,
/// SSSE3 and AVX2, sixteen vector registers) the module defines `groups` too, the products of one
/// entry for several sums (see `groups`). Those that multiply otherwise
/// (`dot_kernels!(@custom …)`, AVX-512 and GFNI) define `split`, `mul` and `table_of`
/// themselves, and with `MASKED` the masked `load_n` and `store_n` of the first `n ≤ W` bytes of
/// a vector: every entry is read in place, the last vector of a block that does not fill a
/// register is the register that ends the block, overlapping the one before, its old bytes loaded
/// before any store, and only blocks shorter than a register (a short input, or the last block of a
/// long one) go under masks. The overlapping stores took less time than masked ones on the AMD EPYC
/// 9B14 (Zen 4): uov-Ip key generation 0.535 of AVX2's time against 0.575 (five processes each,
/// 2026-12-13), likely because loads of bytes just stored wait for a masked store (inferred from
/// the times, not counted).
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
macro_rules! dot_kernels {
    (@lookups $feature:literal) => {
        /// The vector `x` as the products take it: its nibbles, or over GF(16) one element a byte
        /// the vector itself.
        #[inline]
        #[target_feature(enable = $feature)]
        fn split<F: Field>(x: Vector) -> (Vector, Vector) {
            if F::ONE_LOOKUP { (x, x) } else { nibbles(x) }
        }

        /// The products of the bytes split into `(lo, hi)` by the table `(tl, th)`.
        #[inline]
        #[target_feature(enable = $feature)]
        fn mul<F: Field>(tl: Vector, th: Vector, lo: Vector, hi: Vector) -> Vector {
            if F::ONE_LOOKUP {
                lookup1(tl, lo)
            } else {
                lookup(tl, th, lo, hi)
            }
        }

        /// The table `t` in registers.
        #[inline]
        #[target_feature(enable = $feature)]
        fn table_of<F: Field>(t: &MulTable) -> (Vector, Vector) {
            table(t)
        }

        /// Without masked loads and stores: the tails go through copies.
        const MASKED: bool = false;

        /// Not called without masked loads.
        #[inline]
        unsafe fn load_n(_: *const u8, _: usize) -> Vector {
            unreachable!("no masked loads")
        }

        /// Not called without masked stores.
        #[inline]
        unsafe fn store_n(_: *mut u8, _: usize, _: Vector) {
            unreachable!("no masked stores")
        }
    };
    ($feature:literal) => {
        dot_kernels!(@lookups $feature);
        dot_kernels!(@groups $feature);
        dot_kernels!(@kernels $feature);
    };
    ($feature:literal, asm) => {
        dot_kernels!(@lookups $feature);
        dot_kernels!(@kernels $feature);
    };
    (@custom $feature:literal) => {
        dot_kernels!(@groups $feature);
        dot_kernels!(@kernels $feature);
    };
    (@groups $feature:literal) => {
        /// The products of one entry for several sums: [`groups_rust`].
        ///
        /// # Safety
        /// As for [`groups_rust`].
        #[inline]
        #[target_feature(enable = $feature)]
        unsafe fn groups<const V: usize, const G: usize, F: Field>(
            sum: &mut [[Vector; V]; G],
            ptr: *const u8,
            last: usize,
            tab: &[&[MulTable]; G],
            i: usize,
        ) {
            // SAFETY: the caller's.
            unsafe { groups_rust::<V, G, F>(sum, ptr, last, tab, i) }
        }
    };
    (@kernels $feature:literal) => {
        /// `acc += Σ_i c_i · src[i·stride..][..acc.len()]` with the scalars of `tables`
        /// (`TABLES`) or `scalars` (without, their tables built in registers): the accumulator in
        /// blocks of up to `MAX_VECTORS` vectors, each block the sum over every product in
        /// registers.
        ///
        /// # Safety
        /// The processor has the backend's instructions, and `src.len() ≥ (count − 1)·stride +
        /// acc.len()` for the count of the scalars, at least one.
        #[target_feature(enable = $feature)]
        pub(in crate::gf256) unsafe fn dot<const TABLES: bool, F: Field>(
            acc: &mut [u8],
            src: &[u8],
            stride: usize,
            tables: &[MulTable],
            scalars: &[u8],
        ) {
            let len = acc.len();
            let count = if TABLES { tables.len() } else { scalars.len() };
            let mut job = Job {
                len,
                off: 0,
                bl: 0,
                src,
                stride,
                tables,
                tstride: 0,
                scalars,
                count,
            };
            while job.off < len {
                job.bl = (len - job.off).min(W * MAX_VECTORS);
                // SAFETY: the instructions, `src` from `off` holds every entry of the block (the
                // condition on `src` shifted by `off`), and each kernel gets its own number of
                // vectors.
                unsafe {
                    match job.bl.div_ceil(W) {
                        1 => block::<1, 1, TABLES, F>(acc, &job),
                        2 => block::<2, 1, TABLES, F>(acc, &job),
                        3 => block::<3, 1, TABLES, F>(acc, &job),
                        4 => block::<4, 1, TABLES, F>(acc, &job),
                        5 => block::<5, 1, TABLES, F>(acc, &job),
                        6 => block::<6, 1, TABLES, F>(acc, &job),
                        7 => block::<7, 1, TABLES, F>(acc, &job),
                        _ => block::<8, 1, TABLES, F>(acc, &job),
                    }
                }
                job.off += job.bl;
            }
        }

        /// `accs[o·len..][..len] += Σ_i c_{o,i} · src[i·stride..][..len]` for every output `o`,
        /// with the scalar `c_{o,i}` of `tables[o·tstride + i]`, `i < count`: groups of outputs
        /// that `plan` allows, which load each entry and split its nibbles once for the group, in
        /// blocks of its vectors, and the last outputs one by one ([`dot`]).
        ///
        /// # Safety
        /// The processor has the backend's instructions, `accs.len()` is a multiple of `len`,
        /// `src.len() ≥ (count − 1)·stride + len`, and `tables.len() ≥ (outputs − 1)·tstride +
        /// count`, with `count ≥ 1`.
        #[target_feature(enable = $feature)]
        pub(in crate::gf256) unsafe fn dot_multi<F: Field>(
            accs: &mut [u8],
            len: usize,
            src: &[u8],
            stride: usize,
            tables: &[MulTable],
            tstride: usize,
            count: usize,
        ) {
            let outputs = accs.len() / len;
            let (group, vectors) = plan(len.div_ceil(W));
            let mut o = 0;
            while o < outputs {
                let n = if outputs - o >= group {
                    group
                } else if outputs - o >= 2 {
                    2
                } else {
                    1
                };
                let acc = &mut accs[o * len..(o + n) * len];
                let t = &tables[o * tstride..];
                if n == 1 {
                    // SAFETY: the caller's conditions, for one output.
                    unsafe { dot::<true, F>(acc, src, stride, &t[..count], &[]) };
                    o += 1;
                    continue;
                }
                let mut job = Job {
                    len,
                    off: 0,
                    bl: 0,
                    src,
                    stride,
                    tables: t,
                    tstride,
                    scalars: &[],
                    count,
                };
                while job.off < len {
                    job.bl = (len - job.off).min(W * vectors);
                    // SAFETY: the caller's conditions, for the outputs of the group and the
                    // block from `off`, and each kernel gets its own numbers of vectors and
                    // outputs (`plan` keeps four outputs to at most four vectors and two to at
                    // most six).
                    unsafe {
                        match (job.bl.div_ceil(W), n) {
                            (1, 2) => block::<1, 2, true, F>(acc, &job),
                            (1, _) => block::<1, 4, true, F>(acc, &job),
                            (2, 2) => block::<2, 2, true, F>(acc, &job),
                            (2, _) => block::<2, 4, true, F>(acc, &job),
                            (3, 2) => block::<3, 2, true, F>(acc, &job),
                            (3, _) => block::<3, 4, true, F>(acc, &job),
                            (4, 2) => block::<4, 2, true, F>(acc, &job),
                            (4, _) => block::<4, 4, true, F>(acc, &job),
                            (5, _) => block::<5, 2, true, F>(acc, &job),
                            (_, _) => block::<6, 2, true, F>(acc, &job),
                        }
                    }
                    job.off += job.bl;
                }
                o += n;
            }
        }

        /// One block of `G` sums of `V = ⌈bl/W⌉` vectors known at compile time, so that the
        /// sums stay in registers ([`Job`]): bytes `off..off + bl` of each output `g` of `acc`
        /// (outputs of `len` bytes), over the entries `src[i·stride + off..][..bl]`,
        /// `i < count`, by the scalars of `tables[g·tstride + i]` (`TABLES`) or `scalars[i]`
        /// (without, and `G = 1`). An entry is read in place if its `V` loads stay inside `src`,
        /// from a zero-padded copy otherwise, and only the first `bl` bytes of each sum are
        /// added to `acc`.
        ///
        /// # Safety
        /// The processor has the backend's instructions, `W·(V − 1) < bl ≤ W·V ≤
        /// W·MAX_VECTORS`, and the slices hold what the indices above reach.
        #[inline]
        #[target_feature(enable = $feature)]
        unsafe fn block<const V: usize, const G: usize, const TABLES: bool, F: Field>(
            acc: &mut [u8],
            job: &Job<'_>,
        ) {
            let Job {
                len,
                off,
                bl,
                src,
                stride,
                tables,
                tstride,
                scalars,
                count,
            } = *job;
            debug_assert_eq!(bl.div_ceil(W), V);
            // several sums only with tables, which `step` may index unchecked (`CHECKED_GROUPS`)
            const { assert!(TABLES || G == 1) };
            let src = &src[off..];
            let tab: [&[MulTable]; G] = core::array::from_fn(|g| {
                if TABLES {
                    &tables[g * tstride..][..count]
                } else {
                    &[][..]
                }
            });
            let sc = if TABLES { &[][..] } else { &scalars[..count] };
            let mut sum = [[zero(); V]; G];
            // the bytes of the last vector of an entry
            let last = bl - W * (V - 1);
            let mut ptr = src.as_ptr();
            if MASKED {
                for i in 0..count {
                    // SAFETY: the loads of entry i read src[i·stride..][..bl], the last vector
                    // under a mask of its `last` bytes, inside `src` by the caller's condition.
                    unsafe { step::<V, G, TABLES, F>(&mut sum, ptr, last, &tab, sc, i) };
                    ptr = ptr.wrapping_add(stride);
                }
            } else {
                // the entries i with i·stride + W·V ≤ src.len(), whose loads stay inside `src`
                let direct = src
                    .len()
                    .checked_sub(W * V)
                    .map_or(0, |r| (r / stride + 1).min(count));
                for i in 0..direct {
                    // SAFETY: the loads of entry i < direct read src[i·stride..][..W·V], inside
                    // `src` by the choice of `direct`.
                    unsafe { step::<V, G, TABLES, F>(&mut sum, ptr, W, &tab, sc, i) };
                    ptr = ptr.wrapping_add(stride);
                }
                let mut padded = [0u8; W * MAX_VECTORS];
                for i in direct..count {
                    padded[..bl].copy_from_slice(&src[i * stride..][..bl]);
                    // SAFETY: `padded` holds W·MAX_VECTORS ≥ W·V bytes.
                    unsafe { step::<V, G, TABLES, F>(&mut sum, padded.as_ptr(), W, &tab, sc, i) };
                }
            }
            for (g, s) in sum.iter().enumerate() {
                let a = &mut acc[g * len + off..][..bl];
                if MASKED && V >= 2 && last < W {
                    // the last sum covers the last W bytes, its first lanes the same sums as the
                    // vector before: both are added to the bytes as they were, the last loaded
                    // before either store, so that no store is masked and both write the same
                    // bytes where they overlap
                    // SAFETY: whole vectors inside `a` (bl > W), every pointer derived from one
                    // borrow of `a`, which `end` must outlive.
                    unsafe {
                        let base = a.as_mut_ptr();
                        let end = base.add(bl - W);
                        let tail = add_to(load(end), s[V - 1]);
                        for (v, x) in s[..V - 1].iter().enumerate() {
                            let p = base.add(W * v);
                            store(p, add_to(load(p), *x));
                        }
                        store(end, tail);
                    }
                    continue;
                }
                for (v, x) in s.iter().enumerate() {
                    if W * (v + 1) <= bl {
                        // SAFETY: a whole vector inside `a`.
                        unsafe {
                            let p = a.as_mut_ptr().add(W * v);
                            store(p, add_to(load(p), *x));
                        }
                    } else if MASKED {
                        // SAFETY: the `last` bytes of `a`, one vector, under a mask.
                        unsafe {
                            let p = a.as_mut_ptr().add(W * v);
                            store_n(p, last, add_to(load_n(p, last), *x));
                        }
                    } else {
                        let mut out = [0u8; W];
                        // SAFETY: `out` has W bytes.
                        unsafe { store(out.as_mut_ptr(), *x) };
                        // on x86-64 a word at a time, as `add` adds (a loop of bytes became
                        // `VXORPS` there)
                        #[cfg(target_arch = "x86_64")]
                        super::super::add(&mut a[W * v..], &out[..bl - W * v]);
                        #[cfg(not(target_arch = "x86_64"))]
                        for (b, o) in a[W * v..].iter_mut().zip(&out) {
                            *b ^= o;
                        }
                    }
                }
            }
        }

        /// `acc += c · x` in place (over the common length), for the scalar of `t` (`TABLES`) or
        /// `c` (without, the table built in registers): whole vectors, then the last vector of a
        /// longer input once more with its product masked to the lanes not yet added, and an
        /// input shorter than a vector through zero-padded copies. With `MASKED`, the last vector
        /// is the one that ends the input, added to the bytes as they were before the other
        /// stores, and an input shorter than a vector goes under a mask.
        ///
        /// # Safety
        /// The processor has the backend's instructions.
        #[target_feature(enable = $feature)]
        pub(in crate::gf256) unsafe fn madd<const TABLES: bool, F: Field>(
            acc: &mut [u8],
            x: &[u8],
            t: &MulTable,
            c: u8,
        ) {
            let n = acc.len().min(x.len());
            let (tl, th) = if TABLES {
                table_of::<F>(t)
            } else {
                multab_of::<F>(c)
            };
            if MASKED && n > W && !n.is_multiple_of(W) {
                // the last W bytes, which overlap the vector before, added to the bytes as they
                // were, loaded before the other stores, as in `block`
                // SAFETY: whole vectors inside both slices (n > W), every pointer into `acc`
                // derived from one borrow of it, which `end` must outlive.
                unsafe {
                    let base = acc.as_mut_ptr();
                    let source = x.as_ptr();
                    let end = base.add(n - W);
                    let tail = xor(load(end), product::<F>(tl, th, load(source.add(n - W))));
                    for v in 0..n / W {
                        let p = base.add(W * v);
                        let product = product::<F>(tl, th, load(source.add(W * v)));
                        store(p, xor(load(p), product));
                    }
                    store(end, tail);
                }
            } else if MASKED && n < W {
                if n > 0 {
                    // SAFETY: the n bytes of both slices, under a mask.
                    unsafe {
                        let p = acc.as_mut_ptr();
                        let product = product::<F>(tl, th, load_n(x.as_ptr(), n));
                        store_n(p, n, xor(load_n(p, n), product));
                    }
                }
            } else if n >= W {
                for v in 0..n / W {
                    // SAFETY: W·v + W ≤ n, inside both slices.
                    unsafe {
                        let p = acc.as_mut_ptr().add(W * v);
                        let product = product::<F>(tl, th, load(x.as_ptr().add(W * v)));
                        store(p, xor(load(p), product));
                    }
                }
                let tail = n % W;
                if tail != 0 {
                    let start = n - W;
                    // SAFETY: the last W bytes of both slices (n ≥ W), and the W bytes of
                    // `TAIL_MASKS` from tail < W.
                    unsafe {
                        let mask = load(TAIL_MASKS.as_ptr().add(tail));
                        let product = product::<F>(tl, th, load(x.as_ptr().add(start)));
                        let p = acc.as_mut_ptr().add(start);
                        store(p, xor(load(p), and(product, mask)));
                    }
                }
            } else if n > 0 {
                let (mut xs, mut a) = ([0u8; W], [0u8; W]);
                xs[..n].copy_from_slice(&x[..n]);
                a[..n].copy_from_slice(&acc[..n]);
                // SAFETY: the two buffers of W bytes.
                unsafe {
                    let product = product::<F>(tl, th, load(xs.as_ptr()));
                    store(a.as_mut_ptr(), xor(load(a.as_ptr()), product));
                }
                acc[..n].copy_from_slice(&a[..n]);
            }
        }

        /// The products of the bytes of `x` by the table `(tl, th)` of a scalar of `F` (`split`
        /// and `mul`).
        #[inline]
        #[target_feature(enable = $feature)]
        fn product<F: Field>(tl: Vector, th: Vector, x: Vector) -> Vector {
            let (lo, hi) = split::<F>(x);
            mul::<F>(tl, th, lo, hi)
        }

        /// `W` zero bytes, then `W` bytes `0xff`: the `W` bytes from `t < W` select the last `t`
        /// lanes of a vector.
        static TAIL_MASKS: [u8; 2 * W] = {
            let mut m = [0u8; 2 * W];
            let mut i = W;
            while i < 2 * W {
                m[i] = 0xff;
                i += 1;
            }
            m
        };

        /// Vector `v` of the entry at `ptr`, whole but for the last (`v = V − 1`) with `MASKED`
        /// when it has `last < W` bytes: then the vector that ends with them, `W − last` bytes into
        /// the one before (at least two vectors), or those bytes under a mask (one vector).
        ///
        /// # Safety
        /// The processor has the backend's instructions, and `ptr` is valid for reads of
        /// `W·(V − 1) + last` bytes with `MASKED`, of `W·V` without.
        #[inline]
        #[target_feature(enable = $feature)]
        unsafe fn entry_vector<const V: usize>(ptr: *const u8, v: usize, last: usize) -> Vector {
            // SAFETY: the caller's, for vector v (the overlapping one ends where the bytes do).
            unsafe {
                if MASKED && v == V - 1 && last < W {
                    if V >= 2 {
                        load(ptr.add(W * v - (W - last)))
                    } else {
                        load_n(ptr, last)
                    }
                } else {
                    load(ptr.add(W * v))
                }
            }
        }

        /// The products of one entry at `ptr` (`V` vectors) added to the `G` sums: with one sum,
        /// vector by vector, and with several by `groups` (the backend's, or [`groups_rust`]).
        ///
        /// # Safety
        /// The processor has the backend's instructions, `ptr` is valid for reads of
        /// `W·(V − 1) + last` bytes with `MASKED` (`1 ≤ last ≤ W`), of `W·V` without, `i` is
        /// below the lengths of the slices of `tab` (`TABLES`) or of `sc`, and several sums come
        /// with tables (`block` asserts it at compile time).
        #[inline]
        #[target_feature(enable = $feature)]
        unsafe fn step<const V: usize, const G: usize, const TABLES: bool, F: Field>(
            sum: &mut [[Vector; V]; G],
            ptr: *const u8,
            last: usize,
            tab: &[&[MulTable]; G],
            sc: &[u8],
            i: usize,
        ) {
            if G == 1 {
                // SAFETY (of both): `i` is below the lengths of the slices, the caller's
                // condition. Unchecked, the innermost loop loses a bounds check an entry: the
                // public map of uov-Is takes a fifth fewer instructions on AVX2 (Cachegrind)
                let (tl, th) = if TABLES {
                    table_of::<F>(unsafe { tab[0].get_unchecked(i) })
                } else {
                    multab_of::<F>(unsafe { *sc.get_unchecked(i) })
                };
                for (v, s) in sum[0].iter_mut().enumerate() {
                    // SAFETY: vector v of what `ptr` is valid for.
                    let x = unsafe { entry_vector::<V>(ptr, v, last) };
                    *s = xor(*s, product::<F>(tl, th, x));
                }
            } else {
                // SAFETY: the caller's conditions, which are those of `groups`.
                unsafe { groups::<V, G, F>(sum, ptr, last, tab, i) };
            }
        }

        /// The products of one entry at `ptr` (`V` vectors) added to the `G` sums, `G ≥ 2`: the
        /// nibbles of every vector first, shared by the sums (over GF(16) the vectors themselves,
        /// an element being its own low nibble), then each sum by its table of entry `i`.
        ///
        /// # Safety
        /// As for `step` with several sums: the processor has the backend's instructions, `ptr` is
        /// valid for reads of `W·(V − 1) + last` bytes with `MASKED` (`1 ≤ last ≤ W`), of `W·V`
        /// without, and `i` is below the length of every slice of `tab`.
        #[inline]
        #[target_feature(enable = $feature)]
        unsafe fn groups_rust<const V: usize, const G: usize, F: Field>(
            sum: &mut [[Vector; V]; G],
            ptr: *const u8,
            last: usize,
            tab: &[&[MulTable]; G],
            i: usize,
        ) {
            let mut lo = [zero(); V];
            let mut hi = [zero(); V];
            for v in 0..V {
                // SAFETY: vector v of what `ptr` is valid for.
                let x = unsafe { entry_vector::<V>(ptr, v, last) };
                (lo[v], hi[v]) = split::<F>(x);
            }
            for (s, t) in sum.iter_mut().zip(tab) {
                let t = if CHECKED_GROUPS {
                    &t[i]
                } else {
                    // SAFETY: `i` is below the length of each slice of `tab`, the caller's
                    // condition.
                    unsafe { t.get_unchecked(i) }
                };
                let (tl, th) = table_of::<F>(t);
                for v in 0..V {
                    s[v] = xor(s[v], mul::<F>(tl, th, lo[v], hi[v]));
                }
            }
        }
    };
}

/// The vector operations with SSSE3 on x86-64, as those of `neon` with `PSHUFB` for `TBL`: two
/// lookups in registers per sixteen bytes, by the low and the high nibble of each byte, so that
/// no branch and no memory address depends on the data. SSSE3 is in every x86-64 processor since
/// 2006 but not in the baseline target, so it is detected at run time (with the feature `std`)
/// unless the target has it. The module needs SSE2 in the target, which `x86_64-unknown-none`
/// lacks.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x86 {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_add_epi8, _mm_adds_epu8, _mm_and_si128, _mm_cmpeq_epi8,
        _mm_cmpgt_epi8, _mm_gf2p8mul_epi8, _mm_loadu_si128, _mm_min_epu8, _mm_movemask_epi8,
        _mm_or_si128, _mm_set1_epi8, _mm_set1_epi64x, _mm_setzero_si128, _mm_shuffle_epi8,
        _mm_slli_epi16, _mm_srli_epi16, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8,
        _mm_unpackhi_epi16, _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi8,
        _mm_unpacklo_epi16, _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128,
        _mm256_adds_epu8, _mm256_and_si256, _mm256_broadcastsi128_si256, _mm256_castsi256_si128,
        _mm256_cmpgt_epi8, _mm256_gf2p8affine_epi64_epi8, _mm256_gf2p8affineinv_epi64_epi8,
        _mm256_gf2p8mul_epi8, _mm256_loadu_si256, _mm256_min_epu8, _mm256_set1_epi8,
        _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi16,
        _mm256_srli_epi16, _mm256_storeu_si256, _mm256_sub_epi8, _mm256_xor_si256,
        _mm512_castsi512_si128, _mm512_castsi512_si256, _mm512_loadu_si512,
        _mm512_permutex2var_epi64, _mm512_set1_epi8,
    };

    use alloc::vec::Vec;

    use super::{
        EXP16, Field, INV256, LOG16, LOGINV16, MulTable, Packed16, REDUCE, Rows, search_bits,
    };

    /// A token that SSSE3 is available: only [`Ssse3::detect`] makes one, so that the row
    /// operations, safe functions, may use SSSE3.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Ssse3(());

    impl Ssse3 {
        /// The token, where the processor has SSSE3.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            available().then_some(Self(()))
        }
    }

    /// `BIT[b]` holds `0xff` in the lanes `i` with bit `b` of `i` set.
    static BITS: [[u8; 16]; 4] = {
        let mut t = [[0u8; 16]; 4];
        let mut b = 0;
        while b < 4 {
            let mut i = 0;
            while i < 16 {
                if (i >> b) & 1 == 1 {
                    t[b][i] = 0xff;
                }
                i += 1;
            }
            b += 1;
        }
        t
    };

    /// `xtime` on each byte: the byte doubled by an addition, and `0x1b` where its top bit was
    /// set (a signed comparison with zero).
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn xtime16(v: __m128i) -> __m128i {
        let top = _mm_cmpgt_epi8(_mm_setzero_si128(), v);
        _mm_xor_si128(_mm_add_epi8(v, v), _mm_and_si128(top, _mm_set1_epi8(0x1b)))
    }

    /// The table of `c` in registers, as [`MulTable::new`]: `lo` from the multiples `c·xᵇ`,
    /// `b < 4`, each in the lanes whose index has bit `b`, then `hi = lo·x⁴` as the shift of each
    /// byte by four bits with the reduction of the bits shifted out (`REDUCE`, by `PSHUFB`).
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn multab(c: u8) -> (__m128i, __m128i) {
        multab_v(_mm_set1_epi8(c as i8))
    }

    /// [`multab`] of the element in every byte of `c0`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn multab_v(c0: __m128i) -> (__m128i, __m128i) {
        let nibble = _mm_set1_epi8(0x0f);
        let c1 = xtime16(c0);
        let c2 = xtime16(c1);
        let c3 = xtime16(c2);
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (b0, b1, b2, b3, reduce) = unsafe {
            (
                _mm_loadu_si128(BITS[0].as_ptr().cast()),
                _mm_loadu_si128(BITS[1].as_ptr().cast()),
                _mm_loadu_si128(BITS[2].as_ptr().cast()),
                _mm_loadu_si128(BITS[3].as_ptr().cast()),
                _mm_loadu_si128(REDUCE.as_ptr().cast()),
            )
        };
        let lo = _mm_xor_si128(
            _mm_xor_si128(_mm_and_si128(b0, c0), _mm_and_si128(b1, c1)),
            _mm_xor_si128(_mm_and_si128(b2, c2), _mm_and_si128(b3, c3)),
        );
        let shifted = _mm_and_si128(_mm_slli_epi16::<4>(lo), _mm_set1_epi8(0xf0u8 as i8));
        let out = _mm_and_si128(_mm_srli_epi16::<4>(lo), nibble);
        (lo, _mm_xor_si128(shifted, _mm_shuffle_epi8(reduce, out)))
    }

    /// The products `c·i`, `i < 16`, of the GF(16) element `c` in every byte of `c` (one
    /// broadcast), or of its inverse with `LOGINV16` for `log`: `EXP16[(log[c] + LOG16[i]) mod 15]`
    /// by a lookup of the logarithm, a saturating addition, the reduction as the smaller of the sum
    /// and the sum less 15, and a lookup in `EXP16` (`PSHUFB` each), which gives `0` where either
    /// factor is `0` ([`EXP16`]).
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn multab16_by(c: __m128i, log: &[u8; 16]) -> __m128i {
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (logs, logs_of_c, exps) = unsafe {
            (
                _mm_loadu_si128(LOG16.as_ptr().cast()),
                _mm_loadu_si128(log.as_ptr().cast()),
                _mm_loadu_si128(EXP16.as_ptr().cast()),
            )
        };
        let sum = _mm_adds_epu8(_mm_shuffle_epi8(logs_of_c, c), logs);
        let reduced = _mm_min_epu8(sum, _mm_sub_epi8(sum, _mm_set1_epi8(15)));
        _mm_shuffle_epi8(exps, reduced)
    }

    /// The products `c·i`, `i < 16`, of the GF(16) element `c` in every byte of `c`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn multab16_of(c: __m128i) -> __m128i {
        multab16_by(c, &LOG16)
    }

    /// [`multab16_by`] in both lanes of AVX2.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn multab16_by256(c: __m256i, log: &[u8; 16]) -> __m256i {
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (logs, logs_of_c, exps) = unsafe {
            (
                _mm256_broadcastsi128_si256(_mm_loadu_si128(LOG16.as_ptr().cast())),
                _mm256_broadcastsi128_si256(_mm_loadu_si128(log.as_ptr().cast())),
                _mm256_broadcastsi128_si256(_mm_loadu_si128(EXP16.as_ptr().cast())),
            )
        };
        let sum = _mm256_adds_epu8(_mm256_shuffle_epi8(logs_of_c, c), logs);
        let reduced = _mm256_min_epu8(sum, _mm256_sub_epi8(sum, _mm256_set1_epi8(15)));
        _mm256_shuffle_epi8(exps, reduced)
    }

    /// The table of the GF(16) element `c` in registers, as [`crate::gf16::table`]: `lo` from
    /// [`multab16_of`], `hi` zero.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn multab16(c: u8) -> (__m128i, __m128i) {
        (
            multab16_of(_mm_set1_epi8((c & 0x0f) as i8)),
            _mm_setzero_si128(),
        )
    }

    /// The table of `c` in the field `F`, built in registers.
    #[inline]
    #[target_feature(enable = "ssse3")]
    pub(super) fn multab_of<F: Field>(c: u8) -> (__m128i, __m128i) {
        if F::PACKED {
            // the products below 16 shift to the high nibble within their bytes
            let (lo, _) = multab16(c);
            (lo, _mm_slli_epi16::<4>(lo))
        } else if F::GF16 {
            multab16(c)
        } else {
            multab(c)
        }
    }

    /// `c · x` for the sixteen bytes of `x` and the table `(lo, hi)` of `c` in the field `F`:
    /// over GF(16) one lookup of each byte, an element below 16.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn product_of<F: Field>(lo: __m128i, hi: __m128i, nibble: __m128i, x: __m128i) -> __m128i {
        if F::ONE_LOOKUP {
            _mm_shuffle_epi8(lo, x)
        } else {
            product(lo, hi, nibble, x)
        }
    }

    /// [`Rows::xor_masked`].
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn xor_masked(dst: &mut [u8], src: &[u8], mask: u8) {
        debug_assert!(dst.len() == src.len() && dst.len().is_multiple_of(16));
        let m = _mm_set1_epi8(mask as i8);
        for (d, s) in dst
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(src.as_chunks::<16>().0)
        {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let v = _mm_xor_si128(
                    _mm_loadu_si128(d.as_ptr().cast()),
                    _mm_and_si128(_mm_loadu_si128(s.as_ptr().cast()), m),
                );
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    /// The inverse of the GF(256) element in every byte of `c`: the sixteen rows of `INV256`
    /// looked up by the low nibble (`PSHUFB`), each kept where the high nibble is its row
    /// (`PCMPEQB`).
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn inverse256(c: __m128i) -> __m128i {
        let nibble = _mm_set1_epi8(0x0f);
        let low = _mm_and_si128(c, nibble);
        let high = _mm_and_si128(_mm_srli_epi16::<4>(c), nibble);
        let mut r = _mm_setzero_si128();
        for (h, row) in INV256.as_chunks::<16>().0.iter().enumerate() {
            // SAFETY: a load of sixteen bytes of the static table.
            let row = unsafe { _mm_loadu_si128(row.as_ptr().cast()) };
            let here = _mm_cmpeq_epi8(high, _mm_set1_epi8(h as i8));
            r = _mm_xor_si128(r, _mm_and_si128(here, _mm_shuffle_epi8(row, low)));
        }
        r
    }

    /// The table of `c⁻¹` in the field `F`, built in registers ([`Rows::scale_inverse`]).
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn inverse_multab_of<F: Field>(c: u8) -> (__m128i, __m128i) {
        if F::GF16 {
            let lo = multab16_by(_mm_set1_epi8((c & 0x0f) as i8), &LOGINV16);
            let hi = if F::PACKED {
                _mm_slli_epi16::<4>(lo)
            } else {
                _mm_setzero_si128()
            };
            (lo, hi)
        } else {
            multab_v(inverse256(_mm_set1_epi8(c as i8)))
        }
    }

    /// `x = c · x` for the table `(lo, hi)` of `c` in the field `F`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn scale_with<F: Field>(x: &mut [u8], (lo, hi): (__m128i, __m128i)) {
        debug_assert!(x.len().is_multiple_of(16));
        let nibble = _mm_set1_epi8(0x0f);
        for d in x.as_chunks_mut::<16>().0 {
            // SAFETY: one chunk of sixteen bytes.
            unsafe {
                let v = product_of::<F>(lo, hi, nibble, _mm_loadu_si128(d.as_ptr().cast()));
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    /// [`Rows::madd`].
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn madd<F: Field>(acc: &mut [u8], x: &[u8], c: u8) {
        debug_assert!(acc.len() == x.len() && acc.len().is_multiple_of(16));
        let (lo, hi) = multab_of::<F>(c);
        let nibble = _mm_set1_epi8(0x0f);
        for (d, s) in acc
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(x.as_chunks::<16>().0)
        {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let p = product_of::<F>(lo, hi, nibble, _mm_loadu_si128(s.as_ptr().cast()));
                let v = _mm_xor_si128(_mm_loadu_si128(d.as_ptr().cast()), p);
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    // SAFETY (of each call below): an `Ssse3` token exists only where the processor has SSSE3.
    impl Rows for Ssse3 {
        /// The mask through an optimization barrier, so that its `PAND` stays where it is all
        /// ones (`xor_masked` with a constant mask, `XORPS` on secrets loaded from memory, which
        /// became `VXORPS` with AVX, Intel listing the first alone).
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            unsafe { xor_masked(dst, src, crate::opaque::byte(mask)) }
        }

        #[inline(always)]
        fn scale_inverse<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale_with::<F>(x, inverse_multab_of::<F>(c)) }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd::<F>(acc, x, c) }
        }
    }

    /// [`super::Backend::tables`] with SSSE3.
    ///
    /// # Safety
    /// SSSE3 must be available.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn tables<F: Field>(values: &[u8]) -> Vec<MulTable> {
        values
            .iter()
            .map(|&c| {
                let (lo, hi) = multab_of::<F>(c);
                let mut t = MulTable {
                    lo: [0; 16],
                    hi: [0; 16],
                };
                // SAFETY: two stores of sixteen bytes into the halves of the table.
                unsafe {
                    _mm_storeu_si128(t.lo.as_mut_ptr().cast(), lo);
                    _mm_storeu_si128(t.hi.as_mut_ptr().cast(), hi);
                }
                t
            })
            .collect()
    }

    /// The table of `c` in the field `F` as [`multab_of`] builds it, for the tests.
    #[cfg(test)]
    pub(super) fn multab_bytes<F: Field>(_: Ssse3, c: u8) -> ([u8; 16], [u8; 16]) {
        let (mut l, mut h) = ([0u8; 16], [0u8; 16]);
        // SAFETY: the token, and two stores of sixteen bytes into arrays of sixteen.
        unsafe {
            let (lo, hi) = multab_of::<F>(c);
            _mm_storeu_si128(l.as_mut_ptr().cast(), lo);
            _mm_storeu_si128(h.as_mut_ptr().cast(), hi);
        }
        (l, h)
    }

    /// Whether SSSE3 is available (`has_x86_feature!`).
    #[inline]
    pub(super) fn available() -> bool {
        has_x86_feature!("ssse3")
    }

    /// A token that AVX2 is available: only [`Avx2::detect`] makes one.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Avx2(());

    impl Avx2 {
        /// The token, where the processor has AVX2 (`has_x86_feature!`).
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            has_x86_feature!("avx2").then_some(Self(()))
        }
    }

    /// `c · x` for the sixteen bytes of `x` and the halves `lo`, `hi` of the table of `c`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn product(lo: __m128i, hi: __m128i, nibble: __m128i, x: __m128i) -> __m128i {
        let low = _mm_and_si128(x, nibble);
        let high = _mm_and_si128(_mm_srli_epi16::<4>(x), nibble);
        _mm_xor_si128(_mm_shuffle_epi8(lo, low), _mm_shuffle_epi8(hi, high))
    }

    /// `c · x` for the 32 bytes of `x` and the table `(lo, hi)` of `c` in both 128-bit lanes
    /// (`VPSHUFB` looks up within each lane).
    #[inline]
    #[target_feature(enable = "avx2")]
    fn product256(lo: __m256i, hi: __m256i, nibble: __m256i, x: __m256i) -> __m256i {
        let low = _mm256_and_si256(x, nibble);
        let high = _mm256_and_si256(_mm256_srli_epi16::<4>(x), nibble);
        _mm256_xor_si256(_mm256_shuffle_epi8(lo, low), _mm256_shuffle_epi8(hi, high))
    }

    /// [`product256`] in the field `F`: over GF(16) one lookup of each byte.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn product256_of<F: Field>(lo: __m256i, hi: __m256i, nibble: __m256i, x: __m256i) -> __m256i {
        if F::ONE_LOOKUP {
            _mm256_shuffle_epi8(lo, x)
        } else {
            product256(lo, hi, nibble, x)
        }
    }

    /// `a ⊕ b` where a sum is added to the bytes loaded from memory (`dot_kernels!`), by `VPXOR`
    /// written out where the target has AVX: LLVM moves an exclusive or of vectors whose values
    /// all come from memory (loads and spilled sums) to the floating point domain, `VXORPS`,
    /// which Intel does not list (README, "Side channels"), and an `asm!` it cannot move. Without
    /// AVX the code of SSSE3 has the legacy encodings, whose `XORPS` Intel lists.
    #[inline(always)]
    fn xor128(a: __m128i, b: __m128i) -> __m128i {
        if cfg!(target_feature = "avx") {
            let mut a = a;
            // SAFETY: AVX, which the target has, and an instruction on the two registers alone.
            unsafe {
                core::arch::asm!(
                    "vpxor {0}, {0}, {1}",
                    inout(xmm_reg) a,
                    in(xmm_reg) b,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            a
        } else {
            // SAFETY: SSE2, which every x86-64 processor has.
            unsafe { _mm_xor_si128(a, b) }
        }
    }

    /// The sums of products with SSSE3 (`dot_kernels!`), sixteen bytes per vector.
    pub(super) mod k128 {
        use core::arch::x86_64::{
            __m128i, _mm_and_si128, _mm_loadu_si128, _mm_set1_epi8, _mm_setzero_si128,
            _mm_shuffle_epi8, _mm_srli_epi16, _mm_storeu_si128, _mm_xor_si128,
        };

        use super::multab_of;
        use crate::gf256::{Field, Job, MulTable};

        type Vector = __m128i;
        const W: usize = 16;
        /// One sum of eight vectors, with the vector, its nibbles, the table and the mask, in the
        /// sixteen vector registers.
        const MAX_VECTORS: usize = 8;
        /// Whether `groups_rust` checks the index of the table of each of several sums, where
        /// `groups` falls back to it (where the target has AVX, and over GF(16) one element a byte,
        /// which the products of several sums of key generation and of the expansion of a secret
        /// key do not take, only the tests). With sixteen registers LLVM spilled more without the
        /// check (2026-12-13).
        const CHECKED_GROUPS: bool = true;

        /// The outputs that a group sums together and the vectors of its blocks, for entries of
        /// `v` vectors: the sums of the group, the nibbles of one block of the entry, the table
        /// and the mask in the sixteen registers.
        const fn plan(v: usize) -> (usize, usize) {
            match v {
                3 => (2, 3),
                _ => (4, 2),
            }
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn zero() -> Vector {
            _mm_setzero_si128()
        }

        /// # Safety
        /// `p` is valid for reads of sixteen bytes.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn load(p: *const u8) -> Vector {
            // SAFETY: the caller's.
            unsafe { _mm_loadu_si128(p.cast()) }
        }

        /// # Safety
        /// `p` is valid for writes of sixteen bytes.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn store(p: *mut u8, x: Vector) {
            // SAFETY: the caller's.
            unsafe { _mm_storeu_si128(p.cast(), x) }
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn xor(a: Vector, b: Vector) -> Vector {
            _mm_xor_si128(a, b)
        }

        /// A sum added to the bytes loaded from memory ([`super::xor128`]).
        #[inline]
        #[target_feature(enable = "ssse3")]
        fn add_to(a: Vector, b: Vector) -> Vector {
            super::xor128(a, b)
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn and(a: Vector, b: Vector) -> Vector {
            _mm_and_si128(a, b)
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn nibbles(x: Vector) -> (Vector, Vector) {
            let mask = _mm_set1_epi8(0x0f);
            (
                _mm_and_si128(x, mask),
                _mm_and_si128(_mm_srli_epi16::<4>(x), mask),
            )
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn lookup(tl: Vector, th: Vector, lo: Vector, hi: Vector) -> Vector {
            _mm_xor_si128(_mm_shuffle_epi8(tl, lo), _mm_shuffle_epi8(th, hi))
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn lookup1(tl: Vector, x: Vector) -> Vector {
            _mm_shuffle_epi8(tl, x)
        }

        #[inline]
        #[target_feature(enable = "ssse3")]
        fn table(t: &MulTable) -> (Vector, Vector) {
            // SAFETY: the two halves of sixteen bytes of the table.
            unsafe {
                (
                    _mm_loadu_si128(t.lo.as_ptr().cast()),
                    _mm_loadu_si128(t.hi.as_ptr().cast()),
                )
            }
        }

        /// The products of one entry for two or four sums over GF(256) and GF(16) packed in `asm!`
        /// where the target lacks AVX: two sums of three vectors ([`two_sums_of_three`]) and four
        /// sums of two ([`four_sums_of_two`]) one `asm!` an entry, each half of a table loaded once
        /// and copied for its lookups but the last (`PSHUFB` overwrites the table it looks up), the
        /// other blocks one `asm!` a vector ([`group2`], [`group4`]). Compiled from the same
        /// products in Rust, LLVM's allocation of these loops changed with the code around them: in
        /// 0.2.5 the kernel of four sums of two vectors stored a sum to the stack and loaded it
        /// back in every entry, where 0.2.4's compiled form of the same source had not, and key
        /// generation took 1.05 to 1.07 times 0.2.4's time on an AMD EPYC Milan (2026-12-13). A
        /// table loaded for each of its lookups instead of copied, the first form of these kernels,
        /// took 1.03 to 1.04 times 0.2.4's time in key generation of uov-Ip with fewer instructions
        /// (2026-12-15). Where the target has AVX, the code of SSSE3 runs on processors with AVX
        /// but not AVX2, and legacy SSE code beside AVX code costs a transition on Intel's
        /// processors ([`super::xor128`]): there these products stay in Rust ([`groups_rust`]),
        /// whose VEX code LLVM writes, as they do over GF(16) one element a byte.
        ///
        /// # Safety
        /// As for `groups_rust`: `ptr` is valid for reads of `16·V` bytes (no masked loads here),
        /// and `i` is below the length of every slice of `tab`.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn groups<const V: usize, const G: usize, F: Field>(
            sum: &mut [[Vector; V]; G],
            ptr: *const u8,
            last: usize,
            tab: &[&[MulTable]; G],
            i: usize,
        ) {
            if !F::ONE_LOOKUP && !cfg!(target_feature = "avx") {
                let mask = _mm_set1_epi8(0x0f);
                // the table of entry i of sum g at `t + o(tab[g])` bytes, `tab[g]` from `tab[0]`,
                // whose provenance is exposed, as the `asm!` reads it through `t`
                let t = tab[0].as_ptr().wrapping_add(i);
                let o = |g: &&[MulTable]| {
                    g.as_ptr()
                        .expose_provenance()
                        .wrapping_sub(tab[0].as_ptr().addr())
                };
                match (&mut sum[..], &tab[..]) {
                    ([s0, s1], [_, t1]) => {
                        let o1 = o(t1);
                        if let ([a0, a1, a2], [b0, b1, b2]) = (&mut s0[..], &mut s1[..]) {
                            // SAFETY: the three vectors of the entry, the tables of entry i (`t +
                            // o1` is `t1.as_ptr() + i`, `i` below the slices' length), SSSE3.
                            unsafe {
                                two_sums_of_three([a0, a1, a2], [b0, b1, b2], ptr, t, o1, mask)
                            };
                        } else {
                            for v in 0..V {
                                // SAFETY: vector v of the entry, the tables as above, SSSE3.
                                unsafe {
                                    group2(&mut s0[v], &mut s1[v], ptr.add(W * v), t, o1, mask)
                                };
                            }
                        }
                        return;
                    }
                    ([s0, s1, s2, s3], [_, t1, t2, t3]) => {
                        let offsets = [o(t1), o(t2), o(t3)];
                        if let ([a0, a1], [b0, b1], [c0, c1], [d0, d1]) =
                            (&mut s0[..], &mut s1[..], &mut s2[..], &mut s3[..])
                        {
                            let a = [[a0, a1], [b0, b1], [c0, c1], [d0, d1]];
                            // SAFETY: the two vectors of the entry, the four tables of entry i,
                            // SSSE3.
                            unsafe { four_sums_of_two(a, ptr, t, offsets, mask) };
                        } else {
                            for v in 0..V {
                                let a = [&mut s0[v], &mut s1[v], &mut s2[v], &mut s3[v]];
                                // SAFETY: as above, for vector v.
                                unsafe { group4(a, ptr.add(W * v), t, offsets, mask) };
                            }
                        }
                        return;
                    }
                    _ => {}
                }
            }
            // SAFETY: the caller's.
            unsafe { groups_rust::<V, G, F>(sum, ptr, last, tab, i) }
        }

        /// The products of the 48 bytes at `p`, three vectors, by the tables at `t` and `t + o1`
        /// bytes added to `a` and `b`: the nibbles of the vectors split by `mask`, then each half
        /// of each table loaded once, looked up by the nibbles of every vector (`PSHUFB`), a copy
        /// for each lookup but the last, and the products added (`PXOR`). No address depends on
        /// the bytes.
        ///
        /// # Safety
        /// SSSE3, `p` valid for reads of 48 bytes and `t`, `t + o1` of a table each.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn two_sums_of_three(
            a: [&mut Vector; 3],
            b: [&mut Vector; 3],
            p: *const u8,
            t: *const MulTable,
            o1: usize,
            mask: Vector,
        ) {
            let [a0, a1, a2] = a;
            let [b0, b1, b2] = b;
            // SAFETY: the caller's: SSSE3, and the loads read the 48 bytes at `p` and the two
            // tables (each half 16-byte aligned, `MulTable`'s alignment), nothing else.
            unsafe {
                core::arch::asm!(
                    "movdqu {x0}, xmmword ptr [{p}]",
                    "movdqu {x1}, xmmword ptr [{p} + 16]",
                    "movdqu {x2}, xmmword ptr [{p} + 32]",
                    "movdqa {h0}, {x0}",
                    "psrlw {h0}, 4",
                    "pand {x0}, {m}",
                    "pand {h0}, {m}",
                    "movdqa {h1}, {x1}",
                    "psrlw {h1}, 4",
                    "pand {x1}, {m}",
                    "pand {h1}, {m}",
                    "movdqa {h2}, {x2}",
                    "psrlw {h2}, 4",
                    "pand {x2}, {m}",
                    "pand {h2}, {m}",
                    "movdqa {tb}, xmmword ptr [{t}]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x0}",
                    "pxor {a0}, {s}",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x1}",
                    "pxor {a1}, {s}",
                    "pshufb {tb}, {x2}",
                    "pxor {a2}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + 16]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h0}",
                    "pxor {a0}, {s}",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h1}",
                    "pxor {a1}, {s}",
                    "pshufb {tb}, {h2}",
                    "pxor {a2}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o1}]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x0}",
                    "pxor {b0}, {s}",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x1}",
                    "pxor {b1}, {s}",
                    "pshufb {tb}, {x2}",
                    "pxor {b2}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o1} + 16]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h0}",
                    "pxor {b0}, {s}",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h1}",
                    "pxor {b1}, {s}",
                    "pshufb {tb}, {h2}",
                    "pxor {b2}, {tb}",
                    p = in(reg) p,
                    t = in(reg) t,
                    o1 = in(reg) o1,
                    m = in(xmm_reg) mask,
                    x0 = out(xmm_reg) _,
                    x1 = out(xmm_reg) _,
                    x2 = out(xmm_reg) _,
                    h0 = out(xmm_reg) _,
                    h1 = out(xmm_reg) _,
                    h2 = out(xmm_reg) _,
                    tb = out(xmm_reg) _,
                    s = out(xmm_reg) _,
                    a0 = inout(xmm_reg) *a0,
                    a1 = inout(xmm_reg) *a1,
                    a2 = inout(xmm_reg) *a2,
                    b0 = inout(xmm_reg) *b0,
                    b1 = inout(xmm_reg) *b1,
                    b2 = inout(xmm_reg) *b2,
                    options(pure, readonly, nostack, preserves_flags),
                );
            }
        }

        /// [`two_sums_of_three`] for four sums of two vectors (the 32 bytes at `p`), whose tables
        /// are at `t` and `t + o[k]` bytes.
        ///
        /// # Safety
        /// SSSE3, `p` valid for reads of 32 bytes and the four addresses of a table each.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn four_sums_of_two(
            a: [[&mut Vector; 2]; 4],
            p: *const u8,
            t: *const MulTable,
            o: [usize; 3],
            mask: Vector,
        ) {
            let [[a0, a1], [b0, b1], [c0, c1], [d0, d1]] = a;
            // SAFETY: the caller's: SSSE3, and the loads read the 32 bytes at `p` and the four
            // tables, nothing else.
            unsafe {
                core::arch::asm!(
                    "movdqu {x0}, xmmword ptr [{p}]",
                    "movdqu {x1}, xmmword ptr [{p} + 16]",
                    "movdqa {h0}, {x0}",
                    "psrlw {h0}, 4",
                    "pand {x0}, {m}",
                    "pand {h0}, {m}",
                    "movdqa {h1}, {x1}",
                    "psrlw {h1}, 4",
                    "pand {x1}, {m}",
                    "pand {h1}, {m}",
                    "movdqa {tb}, xmmword ptr [{t}]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x0}",
                    "pxor {a0}, {s}",
                    "pshufb {tb}, {x1}",
                    "pxor {a1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + 16]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h0}",
                    "pxor {a0}, {s}",
                    "pshufb {tb}, {h1}",
                    "pxor {a1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o1}]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x0}",
                    "pxor {b0}, {s}",
                    "pshufb {tb}, {x1}",
                    "pxor {b1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o1} + 16]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h0}",
                    "pxor {b0}, {s}",
                    "pshufb {tb}, {h1}",
                    "pxor {b1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o2}]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x0}",
                    "pxor {c0}, {s}",
                    "pshufb {tb}, {x1}",
                    "pxor {c1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o2} + 16]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h0}",
                    "pxor {c0}, {s}",
                    "pshufb {tb}, {h1}",
                    "pxor {c1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o3}]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {x0}",
                    "pxor {d0}, {s}",
                    "pshufb {tb}, {x1}",
                    "pxor {d1}, {tb}",
                    "movdqa {tb}, xmmword ptr [{t} + {o3} + 16]",
                    "movdqa {s}, {tb}",
                    "pshufb {s}, {h0}",
                    "pxor {d0}, {s}",
                    "pshufb {tb}, {h1}",
                    "pxor {d1}, {tb}",
                    p = in(reg) p,
                    t = in(reg) t,
                    o1 = in(reg) o[0],
                    o2 = in(reg) o[1],
                    o3 = in(reg) o[2],
                    m = in(xmm_reg) mask,
                    x0 = out(xmm_reg) _,
                    x1 = out(xmm_reg) _,
                    h0 = out(xmm_reg) _,
                    h1 = out(xmm_reg) _,
                    tb = out(xmm_reg) _,
                    s = out(xmm_reg) _,
                    a0 = inout(xmm_reg) *a0,
                    a1 = inout(xmm_reg) *a1,
                    b0 = inout(xmm_reg) *b0,
                    b1 = inout(xmm_reg) *b1,
                    c0 = inout(xmm_reg) *c0,
                    c1 = inout(xmm_reg) *c1,
                    d0 = inout(xmm_reg) *d0,
                    d1 = inout(xmm_reg) *d1,
                    options(pure, readonly, nostack, preserves_flags),
                );
            }
        }

        /// The products of the sixteen bytes at `p` by the tables at `t` and `t + o1` bytes added
        /// to `a0` and `a1`: the nibbles split by `mask`, then for each sum the low half of its
        /// table looked up by the low nibbles and the high half by the high ones (`PSHUFB`), each
        /// half loaded for its one lookup, the products added (`PXOR`). No address depends on the
        /// bytes.
        ///
        /// # Safety
        /// SSSE3, `p` valid for reads of 16 bytes and `t`, `t + o1` of a table each.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn group2(
            a0: &mut Vector,
            a1: &mut Vector,
            p: *const u8,
            t: *const MulTable,
            o1: usize,
            mask: Vector,
        ) {
            // SAFETY: the caller's: SSSE3, and the loads read the 16 bytes at `p` and the two
            // tables (each half 16-byte aligned, `MulTable`'s alignment), nothing else.
            unsafe {
                core::arch::asm!(
                    "movdqu {x}, xmmword ptr [{p}]",
                    "movdqa {h}, {x}",
                    "psrlw {h}, 4",
                    "pand {x}, {m}",
                    "pand {h}, {m}",
                    "movdqa {s}, xmmword ptr [{t}]",
                    "pshufb {s}, {x}",
                    "pxor {a0}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + 16]",
                    "pshufb {s}, {h}",
                    "pxor {a0}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o1}]",
                    "pshufb {s}, {x}",
                    "pxor {a1}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o1} + 16]",
                    "pshufb {s}, {h}",
                    "pxor {a1}, {s}",
                    p = in(reg) p,
                    t = in(reg) t,
                    o1 = in(reg) o1,
                    m = in(xmm_reg) mask,
                    x = out(xmm_reg) _,
                    h = out(xmm_reg) _,
                    s = out(xmm_reg) _,
                    a0 = inout(xmm_reg) *a0,
                    a1 = inout(xmm_reg) *a1,
                    options(pure, readonly, nostack, preserves_flags),
                );
            }
        }

        /// [`group2`] for four sums, whose tables are at `t` and `t + o[k]` bytes.
        ///
        /// # Safety
        /// SSSE3, `p` valid for reads of 16 bytes and the four addresses of a table each.
        #[inline]
        #[target_feature(enable = "ssse3")]
        unsafe fn group4(
            a: [&mut Vector; 4],
            p: *const u8,
            t: *const MulTable,
            o: [usize; 3],
            mask: Vector,
        ) {
            let [a0, a1, a2, a3] = a;
            // SAFETY: as in `group2`, for the four tables.
            unsafe {
                core::arch::asm!(
                    "movdqu {x}, xmmword ptr [{p}]",
                    "movdqa {h}, {x}",
                    "psrlw {h}, 4",
                    "pand {x}, {m}",
                    "pand {h}, {m}",
                    "movdqa {s}, xmmword ptr [{t}]",
                    "pshufb {s}, {x}",
                    "pxor {a0}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + 16]",
                    "pshufb {s}, {h}",
                    "pxor {a0}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o1}]",
                    "pshufb {s}, {x}",
                    "pxor {a1}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o1} + 16]",
                    "pshufb {s}, {h}",
                    "pxor {a1}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o2}]",
                    "pshufb {s}, {x}",
                    "pxor {a2}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o2} + 16]",
                    "pshufb {s}, {h}",
                    "pxor {a2}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o3}]",
                    "pshufb {s}, {x}",
                    "pxor {a3}, {s}",
                    "movdqa {s}, xmmword ptr [{t} + {o3} + 16]",
                    "pshufb {s}, {h}",
                    "pxor {a3}, {s}",
                    p = in(reg) p,
                    t = in(reg) t,
                    o1 = in(reg) o[0],
                    o2 = in(reg) o[1],
                    o3 = in(reg) o[2],
                    m = in(xmm_reg) mask,
                    x = out(xmm_reg) _,
                    h = out(xmm_reg) _,
                    s = out(xmm_reg) _,
                    a0 = inout(xmm_reg) *a0,
                    a1 = inout(xmm_reg) *a1,
                    a2 = inout(xmm_reg) *a2,
                    a3 = inout(xmm_reg) *a3,
                    options(pure, readonly, nostack, preserves_flags),
                );
            }
        }

        dot_kernels!("ssse3", asm);
    }

    /// The sums of products with AVX2 (`dot_kernels!`), 32 bytes per vector, the tables in
    /// both 128-bit lanes (`VPSHUFB` looks up within each lane).
    pub(super) mod k256 {
        use core::arch::x86_64::{
            __m256i, _mm_loadu_si128, _mm256_and_si256, _mm256_broadcastsi128_si256,
            _mm256_loadu_si256, _mm256_set1_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8,
            _mm256_srli_epi16, _mm256_storeu_si256, _mm256_xor_si256,
        };

        use crate::gf256::{Field, Job, MulTable};

        type Vector = __m256i;
        const W: usize = 32;
        /// As for SSSE3, in the sixteen 256-bit registers.
        const MAX_VECTORS: usize = 8;
        /// As for SSSE3: `groups_rust` checks the index where `groups` falls back to it (over
        /// GF(16) one element a byte, and for blocks of more than three vectors, which AVX2's
        /// `plan` never makes).
        const CHECKED_GROUPS: bool = true;

        /// As for SSSE3.
        const fn plan(v: usize) -> (usize, usize) {
            match v {
                3 => (2, 3),
                _ => (4, 2),
            }
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn zero() -> Vector {
            _mm256_setzero_si256()
        }

        /// # Safety
        /// `p` is valid for reads of 32 bytes.
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn load(p: *const u8) -> Vector {
            // SAFETY: the caller's.
            unsafe { _mm256_loadu_si256(p.cast()) }
        }

        /// # Safety
        /// `p` is valid for writes of 32 bytes.
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn store(p: *mut u8, x: Vector) {
            // SAFETY: the caller's.
            unsafe { _mm256_storeu_si256(p.cast(), x) }
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn xor(a: Vector, b: Vector) -> Vector {
            _mm256_xor_si256(a, b)
        }

        /// A sum added to the bytes loaded from memory, by `VPXOR` written out (as
        /// [`super::xor128`] says).
        #[inline]
        #[target_feature(enable = "avx2")]
        fn add_to(a: Vector, b: Vector) -> Vector {
            let mut a = a;
            // SAFETY: AVX2, and an instruction on the two registers alone.
            unsafe {
                core::arch::asm!(
                    "vpxor {0}, {0}, {1}",
                    inout(ymm_reg) a,
                    in(ymm_reg) b,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            a
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn and(a: Vector, b: Vector) -> Vector {
            _mm256_and_si256(a, b)
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn nibbles(x: Vector) -> (Vector, Vector) {
            let mask = _mm256_set1_epi8(0x0f);
            (
                _mm256_and_si256(x, mask),
                _mm256_and_si256(_mm256_srli_epi16::<4>(x), mask),
            )
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn lookup(tl: Vector, th: Vector, lo: Vector, hi: Vector) -> Vector {
            _mm256_xor_si256(_mm256_shuffle_epi8(tl, lo), _mm256_shuffle_epi8(th, hi))
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn lookup1(tl: Vector, x: Vector) -> Vector {
            _mm256_shuffle_epi8(tl, x)
        }

        #[inline]
        #[target_feature(enable = "avx2")]
        fn table(t: &MulTable) -> (Vector, Vector) {
            // SAFETY: the two halves of sixteen bytes of the table.
            unsafe {
                (
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(t.lo.as_ptr().cast())),
                    _mm256_broadcastsi128_si256(_mm_loadu_si128(t.hi.as_ptr().cast())),
                )
            }
        }

        /// The table of `c` in the field `F` built in registers (SSSE3's), in both lanes.
        #[inline]
        #[target_feature(enable = "avx2")]
        fn multab_of<F: Field>(c: u8) -> (Vector, Vector) {
            let (lo, hi) = super::multab_of::<F>(c);
            (
                _mm256_broadcastsi128_si256(lo),
                _mm256_broadcastsi128_si256(hi),
            )
        }

        /// The products of one entry for several sums over GF(256) and GF(16) packed, for blocks
        /// of up to three vectors: the nibbles of the vectors by [`nibbles_of`], then each sum by
        /// [`lookup_sum`], both in `asm!`, and [`groups_rust`] otherwise. AVX2's lookups do not
        /// overwrite the table, so each half of a table is broadcast once for the vectors of the
        /// entry: the kernels of two sums of three vectors and of four sums of two keep their sums,
        /// the nibbles, the table and a product in fifteen of the sixteen registers, the mask read
        /// from memory. Compiled from the same products in Rust, LLVM's allocation of these loops
        /// changed with the code around them: in 0.2.5 they loaded two table offsets from the stack
        /// in every entry and the mask from memory, where 0.2.4's compiled form of the same source
        /// had kept them in registers (1.3 to 3.4 % more instructions in key generation and the
        /// expansion of the secret key, AMD EPYC Milan, 2026-12-13).
        ///
        /// # Safety
        /// As for `groups_rust`: `ptr` is valid for reads of `32·V` bytes (no masked loads here),
        /// and `i` is below the length of every slice of `tab`.
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn groups<const V: usize, const G: usize, F: Field>(
            sum: &mut [[Vector; V]; G],
            ptr: *const u8,
            last: usize,
            tab: &[&[MulTable]; G],
            i: usize,
        ) {
            if !F::ONE_LOOKUP && V <= 3 {
                // SAFETY: the `V` vectors of the entry, AVX2.
                let (lo, hi) = unsafe { nibbles_of::<V>(ptr) };
                // the table of entry i of sum g at `t + offset of g`, `tab[g]` from `tab[0]`, whose
                // provenance is exposed, as the `asm!` reads it through `t`
                let t = tab[0].as_ptr().wrapping_add(i);
                for (s, tg) in sum.iter_mut().zip(tab) {
                    let o = tg
                        .as_ptr()
                        .expose_provenance()
                        .wrapping_sub(tab[0].as_ptr().addr());
                    // SAFETY: `t + o` is `tg.as_ptr() + i`, the table of entry i of this sum (`i`
                    // below the slice's length), AVX2.
                    unsafe { lookup_sum(s, &lo, &hi, t, o) };
                }
                return;
            }
            // SAFETY: the caller's.
            unsafe { groups_rust::<V, G, F>(sum, ptr, last, tab, i) }
        }

        /// `0x0f` in every byte, the mask of the nibbles.
        static NIBBLES: [u8; 32] = [0x0f; 32];

        /// The low and the high nibbles of the `V` vectors of 32 bytes at `p` (one to three).
        ///
        /// # Safety
        /// AVX2, `p` valid for reads of `32·V` bytes, and `V ≤ 3`.
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn nibbles_of<const V: usize>(p: *const u8) -> ([Vector; V], [Vector; V]) {
            let mut lo = [zero(); V];
            let mut hi = [zero(); V];
            let m = NIBBLES.as_ptr();
            // SAFETY (of each): the caller's: AVX2, and the loads read the 32·V bytes at `p` and
            // the mask.
            match (&mut lo[..], &mut hi[..]) {
                ([l0], [h0]) => unsafe {
                    core::arch::asm!(
                        "vmovdqu {l0}, ymmword ptr [{p}]",
                        "vpsrlw {h0}, {l0}, 4",
                        "vpand {l0}, {l0}, ymmword ptr [{m}]",
                        "vpand {h0}, {h0}, ymmword ptr [{m}]",
                        p = in(reg) p,
                        m = in(reg) m,
                        l0 = out(ymm_reg) *l0,
                        h0 = out(ymm_reg) *h0,
                        options(pure, readonly, nostack, preserves_flags),
                    );
                },
                ([l0, l1], [h0, h1]) => unsafe {
                    core::arch::asm!(
                        "vmovdqu {l0}, ymmword ptr [{p}]",
                        "vmovdqu {l1}, ymmword ptr [{p} + 32]",
                        "vpsrlw {h0}, {l0}, 4",
                        "vpsrlw {h1}, {l1}, 4",
                        "vpand {l0}, {l0}, ymmword ptr [{m}]",
                        "vpand {h0}, {h0}, ymmword ptr [{m}]",
                        "vpand {l1}, {l1}, ymmword ptr [{m}]",
                        "vpand {h1}, {h1}, ymmword ptr [{m}]",
                        p = in(reg) p,
                        m = in(reg) m,
                        l0 = out(ymm_reg) *l0,
                        h0 = out(ymm_reg) *h0,
                        l1 = out(ymm_reg) *l1,
                        h1 = out(ymm_reg) *h1,
                        options(pure, readonly, nostack, preserves_flags),
                    );
                },
                ([l0, l1, l2], [h0, h1, h2]) => unsafe {
                    core::arch::asm!(
                        "vmovdqu {l0}, ymmword ptr [{p}]",
                        "vmovdqu {l1}, ymmword ptr [{p} + 32]",
                        "vmovdqu {l2}, ymmword ptr [{p} + 64]",
                        "vpsrlw {h0}, {l0}, 4",
                        "vpsrlw {h1}, {l1}, 4",
                        "vpsrlw {h2}, {l2}, 4",
                        "vpand {l0}, {l0}, ymmword ptr [{m}]",
                        "vpand {h0}, {h0}, ymmword ptr [{m}]",
                        "vpand {l1}, {l1}, ymmword ptr [{m}]",
                        "vpand {h1}, {h1}, ymmword ptr [{m}]",
                        "vpand {l2}, {l2}, ymmword ptr [{m}]",
                        "vpand {h2}, {h2}, ymmword ptr [{m}]",
                        p = in(reg) p,
                        m = in(reg) m,
                        l0 = out(ymm_reg) *l0,
                        h0 = out(ymm_reg) *h0,
                        l1 = out(ymm_reg) *l1,
                        h1 = out(ymm_reg) *h1,
                        l2 = out(ymm_reg) *l2,
                        h2 = out(ymm_reg) *h2,
                        options(pure, readonly, nostack, preserves_flags),
                    );
                },
                _ => unreachable!("at most three vectors"),
            }
            (lo, hi)
        }

        /// `a[v] += lo[v], hi[v] looked up in the table at t + o bytes` for the `V` vectors of an
        /// entry (one to three): both halves of the table broadcast to both lanes once
        /// (`VBROADCASTI128`), the low half looked up by the low nibbles and the high half by the
        /// high ones (`VPSHUFB`), the products added (`VPXOR`). No address depends on the bytes.
        ///
        /// # Safety
        /// AVX2, `t + o` (bytes) valid for reads of a table, and `V ≤ 3`.
        #[inline]
        #[target_feature(enable = "avx2")]
        unsafe fn lookup_sum<const V: usize>(
            a: &mut [Vector; V],
            lo: &[Vector; V],
            hi: &[Vector; V],
            t: *const MulTable,
            o: usize,
        ) {
            // SAFETY (of each): the caller's: AVX2, and the loads read the table at `t + o`.
            match (&mut a[..], &lo[..], &hi[..]) {
                ([a0], [l0], [h0]) => unsafe {
                    core::arch::asm!(
                        "vbroadcasti128 {tl}, xmmword ptr [{t} + {o}]",
                        "vbroadcasti128 {th}, xmmword ptr [{t} + {o} + 16]",
                        "vpshufb {s}, {tl}, {l0}",
                        "vpxor {a0}, {a0}, {s}",
                        "vpshufb {s}, {th}, {h0}",
                        "vpxor {a0}, {a0}, {s}",
                        t = in(reg) t,
                        o = in(reg) o,
                        l0 = in(ymm_reg) *l0,
                        h0 = in(ymm_reg) *h0,
                        tl = out(ymm_reg) _,
                        th = out(ymm_reg) _,
                        s = out(ymm_reg) _,
                        a0 = inout(ymm_reg) *a0,
                        options(pure, readonly, nostack, preserves_flags),
                    );
                },
                ([a0, a1], [l0, l1], [h0, h1]) => unsafe {
                    core::arch::asm!(
                        "vbroadcasti128 {tl}, xmmword ptr [{t} + {o}]",
                        "vbroadcasti128 {th}, xmmword ptr [{t} + {o} + 16]",
                        "vpshufb {s}, {tl}, {l0}",
                        "vpxor {a0}, {a0}, {s}",
                        "vpshufb {s}, {th}, {h0}",
                        "vpxor {a0}, {a0}, {s}",
                        "vpshufb {s}, {tl}, {l1}",
                        "vpxor {a1}, {a1}, {s}",
                        "vpshufb {s}, {th}, {h1}",
                        "vpxor {a1}, {a1}, {s}",
                        t = in(reg) t,
                        o = in(reg) o,
                        l0 = in(ymm_reg) *l0,
                        h0 = in(ymm_reg) *h0,
                        l1 = in(ymm_reg) *l1,
                        h1 = in(ymm_reg) *h1,
                        tl = out(ymm_reg) _,
                        th = out(ymm_reg) _,
                        s = out(ymm_reg) _,
                        a0 = inout(ymm_reg) *a0,
                        a1 = inout(ymm_reg) *a1,
                        options(pure, readonly, nostack, preserves_flags),
                    );
                },
                ([a0, a1, a2], [l0, l1, l2], [h0, h1, h2]) => unsafe {
                    core::arch::asm!(
                        "vbroadcasti128 {tl}, xmmword ptr [{t} + {o}]",
                        "vbroadcasti128 {th}, xmmword ptr [{t} + {o} + 16]",
                        "vpshufb {s}, {tl}, {l0}",
                        "vpxor {a0}, {a0}, {s}",
                        "vpshufb {s}, {th}, {h0}",
                        "vpxor {a0}, {a0}, {s}",
                        "vpshufb {s}, {tl}, {l1}",
                        "vpxor {a1}, {a1}, {s}",
                        "vpshufb {s}, {th}, {h1}",
                        "vpxor {a1}, {a1}, {s}",
                        "vpshufb {s}, {tl}, {l2}",
                        "vpxor {a2}, {a2}, {s}",
                        "vpshufb {s}, {th}, {h2}",
                        "vpxor {a2}, {a2}, {s}",
                        t = in(reg) t,
                        o = in(reg) o,
                        l0 = in(ymm_reg) *l0,
                        h0 = in(ymm_reg) *h0,
                        l1 = in(ymm_reg) *l1,
                        h1 = in(ymm_reg) *h1,
                        l2 = in(ymm_reg) *l2,
                        h2 = in(ymm_reg) *h2,
                        tl = out(ymm_reg) _,
                        th = out(ymm_reg) _,
                        s = out(ymm_reg) _,
                        a0 = inout(ymm_reg) *a0,
                        a1 = inout(ymm_reg) *a1,
                        a2 = inout(ymm_reg) *a2,
                        options(pure, readonly, nostack, preserves_flags),
                    );
                },
                _ => unreachable!("at most three vectors"),
            }
        }

        dot_kernels!("avx2", asm);
    }

    /// A token that AVX-512 (F, BW and VL), GFNI and AVX2 are available: only
    /// [`Avx512::detect`] makes one.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Avx512(());

    impl Avx512 {
        /// The token, where the processor has AVX-512 F, BW and VL, GFNI and AVX2
        /// (`has_x86_feature!`).
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (has_x86_feature!("avx512f")
                && has_x86_feature!("avx512bw")
                && has_x86_feature!("avx512vl")
                && has_x86_feature!("gfni")
                && has_x86_feature!("avx2"))
            .then_some(Self(()))
        }

        /// The token of AVX2, which this token's features include.
        #[inline(always)]
        pub(crate) fn avx2(self) -> Avx2 {
            Avx2(())
        }
    }

    /// `GF16_AFFINE[c]`: the matrix of `GF2P8AFFINEQB` that multiplies both nibbles of a byte by
    /// the GF(16) element `c`, each nibble an element. Column `j` of the map, the image of bit
    /// `j`, is `c·xʲ` in the low nibble for `j < 4` and `c·xʲ⁻⁴` in the high nibble from 4 on, and
    /// the instruction takes bit `i` of a product from byte `7 − i` of the matrix, whose bit `j`
    /// is bit `i` of column `j` (Intel's SDM, `GF2P8AFFINEQB`). The matrix of `1` is
    /// `0x0102_0408_1020_4080`.
    static GF16_AFFINE: [u64; 16] = {
        let mut t = [0u64; 16];
        let mut c = 0;
        while c < 16 {
            let mut q = 0u64;
            let mut i = 0;
            while i < 8 {
                let mut row = 0u64;
                let mut j = 0;
                while j < 8 {
                    let column = if j < 4 {
                        crate::gf16::mul(c as u8, 1 << j)
                    } else {
                        crate::gf16::mul(c as u8, 1 << (j - 4)) << 4
                    };
                    row |= (((column >> i) & 1) as u64) << j;
                    j += 1;
                }
                q |= row << (8 * (7 - i));
                i += 1;
            }
            t[c] = q;
            c += 1;
        }
        t
    };

    /// The matrix of the GF(16) element `c` (below 16), for the tests.
    #[cfg(test)]
    pub(super) fn gf16_affine(c: u8) -> u64 {
        GF16_AFFINE[usize::from(c & 15)]
    }

    /// The sums of products with AVX-512 and GFNI (`dot_kernels!(@custom …)`), 64 bytes per
    /// vector: over GF(256) `VGF2P8MULB`, the multiplication of the AES field, by the scalar in
    /// every byte, over GF(16) packed `VGF2P8AFFINEQB` by the matrix of the scalar
    /// ([`GF16_AFFINE`], picked from registers by `VPERMT2Q`), both nibbles of a byte at once, and
    /// over GF(16) one element a byte `VPSHUFB` by the low half of the table, as with AVX2. No
    /// memory address depends on a scalar or on a vector.
    pub(super) mod k512 {
        use core::arch::x86_64::{
            __m512i, _mm_loadu_si128, _mm512_and_si512, _mm512_broadcast_i32x4,
            _mm512_gf2p8affine_epi64_epi8, _mm512_gf2p8mul_epi8, _mm512_loadu_si512,
            _mm512_mask_storeu_epi8, _mm512_maskz_loadu_epi8, _mm512_permutex2var_epi64,
            _mm512_set1_epi8, _mm512_set1_epi64, _mm512_setzero_si512, _mm512_shuffle_epi8,
            _mm512_storeu_si512, _mm512_xor_si512,
        };

        use super::GF16_AFFINE;
        use crate::gf256::{Field, Job, MulTable};

        type Vector = __m512i;
        const W: usize = 64;
        /// One sum of eight vectors, well inside the 32 vector registers.
        const MAX_VECTORS: usize = 8;
        /// Unchecked (SSSE3's `CHECKED_GROUPS`): in 32 registers the kernels of several sums
        /// spill nothing either way, and unchecked they take two instructions fewer an entry.
        const CHECKED_GROUPS: bool = false;

        /// As for AVX2.
        const fn plan(v: usize) -> (usize, usize) {
            match v {
                3 => (2, 3),
                _ => (4, 2),
            }
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn zero() -> Vector {
            _mm512_setzero_si512()
        }

        /// # Safety
        /// `p` is valid for reads of 64 bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn load(p: *const u8) -> Vector {
            // SAFETY: the caller's.
            unsafe { _mm512_loadu_si512(p.cast()) }
        }

        /// # Safety
        /// `p` is valid for writes of 64 bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn store(p: *mut u8, x: Vector) {
            // SAFETY: the caller's.
            unsafe { _mm512_storeu_si512(p.cast(), x) }
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn xor(a: Vector, b: Vector) -> Vector {
            _mm512_xor_si512(a, b)
        }

        /// A sum added to the bytes loaded from memory, by `VPXORQ` written out (as
        /// [`super::xor128`] says).
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn add_to(a: Vector, b: Vector) -> Vector {
            let mut a = a;
            // SAFETY: AVX-512 F, and an instruction on the two registers alone.
            unsafe {
                core::arch::asm!(
                    "vpxorq {0}, {0}, {1}",
                    inout(zmm_reg) a,
                    in(zmm_reg) b,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            a
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn and(a: Vector, b: Vector) -> Vector {
            _mm512_and_si512(a, b)
        }

        /// Masked loads and stores (AVX-512 BW): the tails without copies.
        const MASKED: bool = true;

        /// The first `n ≤ 64` bytes at `p`, zeros in the other lanes.
        ///
        /// # Safety
        /// `p` is valid for reads of `n` bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn load_n(p: *const u8, n: usize) -> Vector {
            // SAFETY: the caller's, the lanes past `n` masked off (they do not fault).
            unsafe { _mm512_maskz_loadu_epi8(super::lanes(n), p.cast()) }
        }

        /// Stores the first `n ≤ 64` bytes of `x` at `p`.
        ///
        /// # Safety
        /// `p` is valid for writes of `n` bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn store_n(p: *mut u8, n: usize, x: Vector) {
            // SAFETY: the caller's, the lanes past `n` masked off.
            unsafe { _mm512_mask_storeu_epi8(p.cast(), super::lanes(n), x) }
        }

        /// The bytes as they are: every field here multiplies whole bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn split<F: Field>(x: Vector) -> (Vector, Vector) {
            (x, x)
        }

        /// The products of the bytes of `x` by the scalar `t` as [`scalar`] gives it.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn mul<F: Field>(t: Vector, _: Vector, x: Vector, _: Vector) -> Vector {
            if !F::GF16 {
                _mm512_gf2p8mul_epi8(x, t)
            } else if F::ONE_LOOKUP {
                _mm512_shuffle_epi8(t, x)
            } else {
                _mm512_gf2p8affine_epi64_epi8::<0>(x, t)
            }
        }

        /// The scalar in every byte of `c` as the products of `F` take it: itself over GF(256),
        /// over GF(16) packed the matrix of its low nibble, by `VPERMT2Q` of the sixteen matrices
        /// in two registers by the low four bits of each 64-bit lane.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn scalar<F: Field>(c: Vector) -> Vector {
            if F::GF16 {
                // SAFETY: two loads of 64 bytes inside the static matrices.
                let (low, high) = unsafe {
                    (
                        load(GF16_AFFINE.as_ptr().cast()),
                        load(GF16_AFFINE.as_ptr().add(8).cast()),
                    )
                };
                _mm512_permutex2var_epi64(low, c, high)
            } else {
                c
            }
        }

        /// The table `t` in registers, as this backend builds it ([`super::tables_gfni`]): over
        /// GF(256) its scalar in every byte, over GF(16) packed the matrix in its high half in
        /// every 64-bit lane, and over GF(16) one element a byte its low half in the four 128-bit
        /// lanes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn table_of<F: Field>(t: &MulTable) -> (Vector, Vector) {
            if F::ONE_LOOKUP {
                // SAFETY: the low half of sixteen bytes of the table.
                let lo = unsafe { _mm_loadu_si128(t.lo.as_ptr().cast()) };
                (_mm512_broadcast_i32x4(lo), zero())
            } else if F::PACKED {
                // SAFETY: the first eight bytes of the high half.
                let m = unsafe { core::ptr::read_unaligned(t.hi.as_ptr().cast::<u64>()) };
                (_mm512_set1_epi64(m as i64), zero())
            } else {
                (_mm512_set1_epi8(t.scalar() as i8), zero())
            }
        }

        /// The scalar `c` of `F` in registers, as [`table_of`] puts its table.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn multab_of<F: Field>(c: u8) -> (Vector, Vector) {
            if F::ONE_LOOKUP {
                let (lo, _) = super::multab_of::<F>(c);
                (_mm512_broadcast_i32x4(lo), zero())
            } else {
                (scalar::<F>(_mm512_set1_epi8(c as i8)), zero())
            }
        }

        dot_kernels!(@custom "avx512f,avx512bw,avx512vl,gfni");
    }

    /// [`k512`] on 256-bit vectors (AVX-512 VL), 32 bytes per vector.
    pub(super) mod k256g {
        use core::arch::x86_64::{
            __m256i, _mm_loadu_si128, _mm256_and_si256, _mm256_broadcastsi128_si256,
            _mm256_gf2p8affine_epi64_epi8, _mm256_gf2p8mul_epi8, _mm256_loadu_si256,
            _mm256_mask_storeu_epi8, _mm256_maskz_loadu_epi8, _mm256_set1_epi8, _mm256_set1_epi64x,
            _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_xor_si256,
            _mm512_castsi512_si256, _mm512_loadu_si512, _mm512_permutex2var_epi64,
            _mm512_set1_epi8,
        };

        use super::GF16_AFFINE;
        use crate::gf256::{Field, Job, MulTable};

        type Vector = __m256i;
        const W: usize = 32;
        /// One sum of eight vectors, well inside the 32 vector registers.
        const MAX_VECTORS: usize = 8;
        /// As for `k512`.
        const CHECKED_GROUPS: bool = false;

        /// As for AVX2.
        const fn plan(v: usize) -> (usize, usize) {
            match v {
                3 => (2, 3),
                _ => (4, 2),
            }
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn zero() -> Vector {
            _mm256_setzero_si256()
        }

        /// # Safety
        /// `p` is valid for reads of 32 bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn load(p: *const u8) -> Vector {
            // SAFETY: the caller's.
            unsafe { _mm256_loadu_si256(p.cast()) }
        }

        /// # Safety
        /// `p` is valid for writes of 32 bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn store(p: *mut u8, x: Vector) {
            // SAFETY: the caller's.
            unsafe { _mm256_storeu_si256(p.cast(), x) }
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn xor(a: Vector, b: Vector) -> Vector {
            _mm256_xor_si256(a, b)
        }

        /// A sum added to the bytes loaded from memory, by `VPXOR` written out (as
        /// [`super::xor128`] says).
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn add_to(a: Vector, b: Vector) -> Vector {
            let mut a = a;
            // SAFETY: AVX2, and an instruction on the two registers alone.
            unsafe {
                core::arch::asm!(
                    "vpxor {0}, {0}, {1}",
                    inout(ymm_reg) a,
                    in(ymm_reg) b,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            a
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn and(a: Vector, b: Vector) -> Vector {
            _mm256_and_si256(a, b)
        }

        /// Masked loads and stores (AVX-512 BW and VL).
        const MASKED: bool = true;

        /// The first `n ≤ 32` bytes at `p`, zeros in the other lanes.
        ///
        /// # Safety
        /// `p` is valid for reads of `n` bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn load_n(p: *const u8, n: usize) -> Vector {
            // SAFETY: the caller's, the lanes past `n` masked off.
            unsafe { _mm256_maskz_loadu_epi8(super::lanes(n) as u32, p.cast()) }
        }

        /// Stores the first `n ≤ 32` bytes of `x` at `p`.
        ///
        /// # Safety
        /// `p` is valid for writes of `n` bytes.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        unsafe fn store_n(p: *mut u8, n: usize, x: Vector) {
            // SAFETY: the caller's, the lanes past `n` masked off.
            unsafe { _mm256_mask_storeu_epi8(p.cast(), super::lanes(n) as u32, x) }
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn split<F: Field>(x: Vector) -> (Vector, Vector) {
            (x, x)
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn mul<F: Field>(t: Vector, _: Vector, x: Vector, _: Vector) -> Vector {
            if !F::GF16 {
                _mm256_gf2p8mul_epi8(x, t)
            } else if F::ONE_LOOKUP {
                _mm256_shuffle_epi8(t, x)
            } else {
                _mm256_gf2p8affine_epi64_epi8::<0>(x, t)
            }
        }

        /// As [`super::k512`]'s, the matrix picked in a 512-bit register.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn scalar<F: Field>(c: u8) -> Vector {
            if F::GF16 {
                // SAFETY: two loads of 64 bytes inside the static matrices.
                let (low, high) = unsafe {
                    (
                        _mm512_loadu_si512(GF16_AFFINE.as_ptr().cast()),
                        _mm512_loadu_si512(GF16_AFFINE.as_ptr().add(8).cast()),
                    )
                };
                _mm512_castsi512_si256(_mm512_permutex2var_epi64(
                    low,
                    _mm512_set1_epi8(c as i8),
                    high,
                ))
            } else {
                _mm256_set1_epi8(c as i8)
            }
        }

        /// As [`super::k512`]'s.
        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn table_of<F: Field>(t: &MulTable) -> (Vector, Vector) {
            if F::ONE_LOOKUP {
                // SAFETY: the low half of sixteen bytes of the table.
                let lo = unsafe { _mm_loadu_si128(t.lo.as_ptr().cast()) };
                (_mm256_broadcastsi128_si256(lo), zero())
            } else if F::PACKED {
                // SAFETY: the first eight bytes of the high half.
                let m = unsafe { core::ptr::read_unaligned(t.hi.as_ptr().cast::<u64>()) };
                (_mm256_set1_epi64x(m as i64), zero())
            } else {
                (_mm256_set1_epi8(t.scalar() as i8), zero())
            }
        }

        #[inline]
        #[target_feature(enable = "avx512f,avx512bw,avx512vl,gfni")]
        fn multab_of<F: Field>(c: u8) -> (Vector, Vector) {
            if F::ONE_LOOKUP {
                let (lo, _) = super::multab_of::<F>(c);
                (_mm256_broadcastsi128_si256(lo), zero())
            } else {
                (scalar::<F>(c), zero())
            }
        }

        dot_kernels!(@custom "avx512f,avx512bw,avx512vl,gfni");
    }

    /// [`super::Backend::tables`] with AVX-512 and GFNI: the tables of [`tables`], and over
    /// GF(16) packed the matrix of `VGF2P8AFFINEQB` of each scalar, picked from the sixteen in
    /// registers ([`GF16_AFFINE`]), in both halves of the high half, in place of the products
    /// shifted to the high nibble, which the kernels of this backend do not read. So each product
    /// takes its matrix by one load.
    ///
    /// # Safety
    /// AVX-512 F, BW and VL, GFNI and AVX2 must be available.
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,gfni")]
    pub(super) unsafe fn tables_gfni<F: Field>(values: &[u8]) -> Vec<MulTable> {
        // SAFETY: SSSE3 is part of the features above.
        let mut tables = unsafe { tables::<F>(values) };
        if F::PACKED {
            // SAFETY: two loads of 64 bytes inside the static matrices.
            let (low, high) = unsafe {
                (
                    _mm512_loadu_si512(GF16_AFFINE.as_ptr().cast()),
                    _mm512_loadu_si512(GF16_AFFINE.as_ptr().add(8).cast()),
                )
            };
            for t in &mut tables {
                let m = _mm512_permutex2var_epi64(low, _mm512_set1_epi8(t.scalar() as i8), high);
                // SAFETY: a store of sixteen bytes into the high half.
                unsafe { _mm_storeu_si128(t.hi.as_mut_ptr().cast(), _mm512_castsi512_si128(m)) };
            }
        }
        tables
    }

    /// The vectors of at least this many bytes go to the products on 512-bit registers
    /// ([`k512`]), shorter ones to those on 256-bit registers ([`k256g`]). On the AMD EPYC 9B14
    /// (Zen 4), which is reported to execute a 512-bit operation as two of 256 bits, the entries
    /// of 32 to 96 bytes of the parameter sets took less time in 256-bit registers, whose loads
    /// and products leave fewer lanes idle, and the long rows (the linear part of signing, the
    /// products of `P3`) took about the same on both (measured on 2026-12-13).
    const WIDE: usize = 128;

    /// `dot` of the GFNI kernels, on 512-bit or 256-bit registers by the length ([`WIDE`]).
    ///
    /// # Safety
    /// As [`k512::dot`].
    #[inline]
    pub(super) unsafe fn gdot<const TABLES: bool, F: Field>(
        acc: &mut [u8],
        src: &[u8],
        stride: usize,
        tables: &[MulTable],
        scalars: &[u8],
    ) {
        // SAFETY: the caller's.
        unsafe {
            if acc.len() < WIDE {
                k256g::dot::<TABLES, F>(acc, src, stride, tables, scalars);
            } else {
                k512::dot::<TABLES, F>(acc, src, stride, tables, scalars);
            }
        }
    }

    /// `dot_multi` of the GFNI kernels, as [`gdot`].
    ///
    /// # Safety
    /// As [`k512::dot_multi`].
    #[inline]
    pub(super) unsafe fn gdot_multi<F: Field>(
        accs: &mut [u8],
        len: usize,
        src: &[u8],
        stride: usize,
        tables: &[MulTable],
        tstride: usize,
        count: usize,
    ) {
        // SAFETY: the caller's.
        unsafe {
            if len < WIDE {
                k256g::dot_multi::<F>(accs, len, src, stride, tables, tstride, count);
            } else {
                k512::dot_multi::<F>(accs, len, src, stride, tables, tstride, count);
            }
        }
    }

    /// `madd` of the GFNI kernels, as [`gdot`].
    ///
    /// # Safety
    /// As [`k512::madd`].
    #[inline]
    pub(super) unsafe fn gmadd<const TABLES: bool, F: Field>(
        acc: &mut [u8],
        x: &[u8],
        t: &MulTable,
        c: u8,
    ) {
        // SAFETY: the caller's.
        unsafe {
            if acc.len().min(x.len()) < WIDE {
                k256g::madd::<TABLES, F>(acc, x, t, c);
            } else {
                k512::madd::<TABLES, F>(acc, x, t, c);
            }
        }
    }

    /// The mask of the first `n` lanes of 64.
    #[inline(always)]
    fn lanes(n: usize) -> u64 {
        if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
    }

    /// `acc += c · x` over GF(256) with GFNI for the element `c` in every byte of `c`, on rows of a
    /// multiple of sixteen bytes ([`Rows`]): 32 bytes per step and a last step of sixteen, whole
    /// vectors, as AVX2's [`Rows::madd`]. Masked 512-bit steps had made the elimination of uov-Ip
    /// (rows of 48 bytes) take longer than AVX2's on the AMD EPYC 9B14 (Zen 4), and that of
    /// uov-III (80 bytes, of which 64 in one unmasked step) less, likely because the following
    /// steps read single bytes of the rows just stored (the times measured on 2026-12-13, the cause
    /// inferred from them, not counted).
    #[inline]
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,gfni")]
    fn madd_rows(acc: &mut [u8], x: &[u8], c: __m256i) {
        debug_assert!(acc.len() == x.len() && acc.len().is_multiple_of(16));
        let (a32, a16) = acc.as_chunks_mut::<32>();
        let (x32, x16) = x.as_chunks::<32>();
        for (d, s) in a32.iter_mut().zip(x32) {
            // SAFETY: one chunk of 32 bytes each.
            unsafe {
                let p = _mm256_gf2p8mul_epi8(_mm256_loadu_si256(s.as_ptr().cast()), c);
                let v = _mm256_xor_si256(_mm256_loadu_si256(d.as_ptr().cast()), p);
                _mm256_storeu_si256(d.as_mut_ptr().cast(), v);
            }
        }
        // the step of sixteen bytes, if any, by `first_chunk`: the zip of the chunks of the two
        // tails LLVM counted with `BEXTR` of bit 4 of their lengths (`znver3`, `znver4`), which
        // Intel does not list (on public lengths, in a function on secrets)
        if let (Some(d), Some(s)) = (a16.first_chunk_mut::<16>(), x16.first_chunk::<16>()) {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let p = _mm_gf2p8mul_epi8(
                    _mm_loadu_si128(s.as_ptr().cast()),
                    _mm256_castsi256_si128(c),
                );
                let v = _mm_xor_si128(_mm_loadu_si128(d.as_ptr().cast()), p);
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    /// `x = c · x` over GF(256) with GFNI, as [`madd_rows`].
    #[inline]
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,gfni")]
    fn scale_rows(x: &mut [u8], c: __m256i) {
        debug_assert!(x.len().is_multiple_of(16));
        let (x32, x16) = x.as_chunks_mut::<32>();
        for d in x32 {
            // SAFETY: one chunk of 32 bytes.
            unsafe {
                let p = _mm256_gf2p8mul_epi8(_mm256_loadu_si256(d.as_ptr().cast()), c);
                _mm256_storeu_si256(d.as_mut_ptr().cast(), p);
            }
        }
        // the step of sixteen bytes, if any, as in `madd_rows`
        if let Some(d) = x16.first_chunk_mut::<16>() {
            // SAFETY: one chunk of sixteen bytes.
            unsafe {
                let p = _mm_gf2p8mul_epi8(
                    _mm_loadu_si128(d.as_ptr().cast()),
                    _mm256_castsi256_si128(c),
                );
                _mm_storeu_si128(d.as_mut_ptr().cast(), p);
            }
        }
    }

    /// The matrix of `GF2P8AFFINEINVQB` that leaves the inverse as it is.
    const IDENTITY: u64 = 0x0102_0408_1020_4080;

    // SAFETY (of each call below): an `Avx512` token exists only where the processor has AVX-512 F,
    // BW and VL, GFNI and AVX2. Over GF(16) the row operations are those of AVX2, and so is the
    // masked sum of rows, which has no product.
    impl Rows for Avx512 {
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            self.avx2().xor_masked(dst, src, mask);
        }

        #[inline(always)]
        fn scale_inverse<F: Field>(self, x: &mut [u8], c: u8) {
            if F::GF16 {
                self.avx2().scale_inverse::<F>(x, c);
            } else {
                unsafe {
                    // c⁻¹ in every byte, 0 for 0, the identity applied after the inversion
                    let inverse = _mm256_gf2p8affineinv_epi64_epi8::<0>(
                        _mm256_set1_epi8(c as i8),
                        _mm256_set1_epi64x(IDENTITY as i64),
                    );
                    scale_rows(x, inverse);
                }
            }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            if F::GF16 {
                self.avx2().madd::<F>(acc, x, c);
            } else {
                unsafe { madd_rows(acc, x, _mm256_set1_epi8(c as i8)) }
            }
        }
    }

    /// [`Rows::xor_masked`] with AVX2, 32 bytes per step and a last step of sixteen.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn xor_masked256(dst: &mut [u8], src: &[u8], mask: u8) {
        debug_assert!(dst.len() == src.len() && dst.len().is_multiple_of(16));
        let (d32, d16) = dst.as_chunks_mut::<32>();
        let (s32, s16) = src.as_chunks::<32>();
        let m = _mm256_set1_epi8(mask as i8);
        for (d, s) in d32.iter_mut().zip(s32) {
            // SAFETY: one chunk of 32 bytes each.
            unsafe {
                let v = _mm256_xor_si256(
                    _mm256_loadu_si256(d.as_ptr().cast()),
                    _mm256_and_si256(_mm256_loadu_si256(s.as_ptr().cast()), m),
                );
                _mm256_storeu_si256(d.as_mut_ptr().cast(), v);
            }
        }
        // the step of sixteen bytes, if any, as in `madd_rows`
        if let (Some(d), Some(s)) = (d16.first_chunk_mut::<16>(), s16.first_chunk::<16>()) {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let v = _mm_xor_si128(
                    _mm_loadu_si128(d.as_ptr().cast()),
                    _mm_and_si128(
                        _mm_loadu_si128(s.as_ptr().cast()),
                        _mm256_castsi256_si128(m),
                    ),
                );
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    /// `x = c · x` with AVX2 for the table `(lo, hi)` of `c` in the field `F`.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn scale256_with<F: Field>(x: &mut [u8], (lo, hi): (__m128i, __m128i)) {
        debug_assert!(x.len().is_multiple_of(16));
        let (lo2, hi2) = (
            _mm256_broadcastsi128_si256(lo),
            _mm256_broadcastsi128_si256(hi),
        );
        let nibble = _mm256_set1_epi8(0x0f);
        let (x32, x16) = x.as_chunks_mut::<32>();
        for d in x32 {
            // SAFETY: one chunk of 32 bytes.
            unsafe {
                let v = product256_of::<F>(lo2, hi2, nibble, _mm256_loadu_si256(d.as_ptr().cast()));
                _mm256_storeu_si256(d.as_mut_ptr().cast(), v);
            }
        }
        // the step of sixteen bytes, if any, as in `madd_rows`
        if let Some(d) = x16.first_chunk_mut::<16>() {
            // SAFETY: one chunk of sixteen bytes.
            unsafe {
                let v = product_of::<F>(
                    lo,
                    hi,
                    _mm_set1_epi8(0x0f),
                    _mm_loadu_si128(d.as_ptr().cast()),
                );
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    /// [`Rows::madd`] with AVX2.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn madd256<F: Field>(acc: &mut [u8], x: &[u8], c: u8) {
        debug_assert!(acc.len() == x.len() && acc.len().is_multiple_of(16));
        let (lo, hi) = multab_of::<F>(c);
        let (lo2, hi2) = (
            _mm256_broadcastsi128_si256(lo),
            _mm256_broadcastsi128_si256(hi),
        );
        let nibble = _mm256_set1_epi8(0x0f);
        let (a32, a16) = acc.as_chunks_mut::<32>();
        let (x32, x16) = x.as_chunks::<32>();
        for (d, s) in a32.iter_mut().zip(x32) {
            // SAFETY: one chunk of 32 bytes each.
            unsafe {
                let p = product256_of::<F>(lo2, hi2, nibble, _mm256_loadu_si256(s.as_ptr().cast()));
                let v = _mm256_xor_si256(_mm256_loadu_si256(d.as_ptr().cast()), p);
                _mm256_storeu_si256(d.as_mut_ptr().cast(), v);
            }
        }
        // the step of sixteen bytes, if any, by `first_chunk`: the zip of the chunks of the two
        // tails LLVM counted with `BEXTR` of bit 4 of their lengths (`znver3`, `znver4`), which
        // Intel does not list (on public lengths, in a function on secrets)
        if let (Some(d), Some(s)) = (a16.first_chunk_mut::<16>(), x16.first_chunk::<16>()) {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let p = product_of::<F>(
                    lo,
                    hi,
                    _mm_set1_epi8(0x0f),
                    _mm_loadu_si128(s.as_ptr().cast()),
                );
                let v = _mm_xor_si128(_mm_loadu_si128(d.as_ptr().cast()), p);
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    // SAFETY (of each call below): an `Avx2` token exists only where the processor has AVX2.
    impl Rows for Avx2 {
        /// The mask through an optimization barrier, as with SSSE3.
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            unsafe { xor_masked256(dst, src, crate::opaque::byte(mask)) }
        }

        #[inline(always)]
        fn scale_inverse<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale256_with::<F>(x, inverse_multab_of::<F>(c)) }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd256::<F>(acc, x, c) }
        }
    }

    /// 16 × 16 bytes: the rows at `src + k·ss`, `k < 16`, become the columns of the rows at
    /// `dst + k·ds`, by `PUNPCKL` and `PUNPCKH` on bytes, pairs, quadruples and halves.
    ///
    /// # Safety
    /// The sixteen rows of sixteen bytes at each are readable at `src` and writable at `dst`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    unsafe fn transpose16(src: *const u8, ss: usize, dst: *mut u8, ds: usize) {
        // SAFETY: the caller's.
        let r: [__m128i; 16] =
            core::array::from_fn(|k| unsafe { _mm_loadu_si128(src.add(k * ss).cast()) });
        // a[2k], a[2k + 1]: columns 0 to 7 and 8 to 15 of rows 2k and 2k + 1, interleaved
        let mut a = [_mm_setzero_si128(); 16];
        for k in 0..8 {
            a[2 * k] = _mm_unpacklo_epi8(r[2 * k], r[2 * k + 1]);
            a[2 * k + 1] = _mm_unpackhi_epi8(r[2 * k], r[2 * k + 1]);
        }
        // b[4g + q]: columns 4q to 4q + 3 of rows 4g to 4g + 3
        let mut b = [_mm_setzero_si128(); 16];
        for g in 0..4 {
            b[4 * g] = _mm_unpacklo_epi16(a[4 * g], a[4 * g + 2]);
            b[4 * g + 1] = _mm_unpackhi_epi16(a[4 * g], a[4 * g + 2]);
            b[4 * g + 2] = _mm_unpacklo_epi16(a[4 * g + 1], a[4 * g + 3]);
            b[4 * g + 3] = _mm_unpackhi_epi16(a[4 * g + 1], a[4 * g + 3]);
        }
        // c[8h + k]: columns 2k and 2k + 1 of rows 8h to 8h + 7
        let mut c = [_mm_setzero_si128(); 16];
        for h in 0..2 {
            for q in 0..4 {
                c[8 * h + 2 * q] = _mm_unpacklo_epi32(b[8 * h + q], b[8 * h + 4 + q]);
                c[8 * h + 2 * q + 1] = _mm_unpackhi_epi32(b[8 * h + q], b[8 * h + 4 + q]);
            }
        }
        for k in 0..8 {
            // SAFETY: the caller's.
            unsafe {
                _mm_storeu_si128(
                    dst.add(2 * k * ds).cast(),
                    _mm_unpacklo_epi64(c[k], c[k + 8]),
                );
                _mm_storeu_si128(
                    dst.add((2 * k + 1) * ds).cast(),
                    _mm_unpackhi_epi64(c[k], c[k + 8]),
                );
            }
        }
    }

    /// [`Packed16::transpose`], as NEON's: the 32 × 32 bytes of the even rows of `src` and those
    /// of its odd rows transposed into the halves of `tmp`, then rows `2b` and `2b + 1` of `dst`
    /// made of the nibbles of rows `b` of both halves.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn transpose64(dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]) {
        for parity in 0..2 {
            for a in 0..2 {
                for b in 0..2 {
                    // SAFETY: rows 2·(16a + k) + parity, k < 16, of src from byte 16b, and rows
                    // 16b + k of the half `parity` of tmp from byte 16a, all inside.
                    unsafe {
                        transpose16(
                            src.as_ptr().add((32 * a + parity) * 32 + 16 * b),
                            64,
                            tmp.as_mut_ptr().add(1024 * parity + 16 * b * 32 + 16 * a),
                            32,
                        );
                    }
                }
            }
        }
        let low = _mm_set1_epi8(0x0f);
        let high = _mm_set1_epi8(0xf0u8 as i8);
        let (even, odd) = tmp.split_at(1024);
        for (h, (e, o)) in even
            .as_chunks::<16>()
            .0
            .iter()
            .zip(odd.as_chunks::<16>().0)
            .enumerate()
        {
            // half h % 2 of row h / 2 of both halves: rows 2·(h / 2) and 2·(h / 2) + 1 of dst
            let at = (h / 2) * 64 + (h % 2) * 16;
            // SAFETY: loads and stores of sixteen bytes inside the arrays.
            unsafe {
                let e = _mm_loadu_si128(e.as_ptr().cast());
                let o = _mm_loadu_si128(o.as_ptr().cast());
                let first = _mm_or_si128(
                    _mm_and_si128(e, low),
                    _mm_slli_epi16::<4>(_mm_and_si128(o, low)),
                );
                let second = _mm_or_si128(
                    _mm_and_si128(_mm_srli_epi16::<4>(e), low),
                    _mm_and_si128(o, high),
                );
                _mm_storeu_si128(dst.as_mut_ptr().add(at).cast(), first);
                _mm_storeu_si128(dst.as_mut_ptr().add(at + 32).cast(), second);
            }
        }
    }

    /// The table `(lo, hi = lo·x⁴)` of the element in bits 0 to 3 of every byte of `c`, the
    /// products moved to the high nibbles by `PSLLW`, which keeps each in its byte.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn table16(c: __m128i) -> (__m128i, __m128i) {
        let lo = multab16_of(_mm_and_si128(c, _mm_set1_epi8(0x0f)));
        (lo, _mm_slli_epi16::<4>(lo))
    }

    /// [`table16`] of the inverse of the element in the byte at `c`, below 16, by its logarithm.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn table16_of_inverse(c: &u8) -> (__m128i, __m128i) {
        let lo = multab16_by(_mm_set1_epi8(*c as i8), &LOGINV16);
        (lo, _mm_slli_epi16::<4>(lo))
    }

    /// The nibbles of a row of two vectors.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn nibbles16(row: (__m128i, __m128i)) -> [__m128i; 4] {
        let low = _mm_set1_epi8(0x0f);
        [
            _mm_and_si128(row.0, low),
            _mm_and_si128(_mm_srli_epi16::<4>(row.0), low),
            _mm_and_si128(row.1, low),
            _mm_and_si128(_mm_srli_epi16::<4>(row.1), low),
        ]
    }

    /// `t · n` for the table `t` and the nibbles `n` of a row of two vectors.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn product16(t: (__m128i, __m128i), n: [__m128i; 4]) -> (__m128i, __m128i) {
        (
            _mm_xor_si128(_mm_shuffle_epi8(t.0, n[0]), _mm_shuffle_epi8(t.1, n[1])),
            _mm_xor_si128(_mm_shuffle_epi8(t.0, n[2]), _mm_shuffle_epi8(t.1, n[3])),
        )
    }

    /// `SELECT[b] = b / 8` and `BIT[b] = 1 << (b % 8)`, `b < 16`: byte `b` of a vector picks the
    /// byte of a `u64` that holds bit `b` (or `b + 16`, from the second byte pair on) and tests it.
    static SELECT: [[u8; 16]; 4] = {
        let mut t = [[0u8; 16]; 4];
        let mut q = 0;
        while q < 4 {
            let mut b = 0;
            while b < 16 {
                t[q][b] = (2 * q + b / 8) as u8;
                b += 1;
            }
            q += 1;
        }
        t
    };
    static BIT: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];

    /// [`Packed16::search`]: the zero tests of `col` as the bits of a `u64` (`PCMPEQB`,
    /// `PMOVMSKB`), [`search_bits`] of them, and the bits spread back to bytes (`PSHUFB` of the
    /// byte of each bit, tested against it) and merged into bit 7 of the elements.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn search16(col: &[u8; 64], out: &mut [u8; 64]) {
        let zero = _mm_setzero_si128();
        let mut z = 0u64;
        for (k, chunk) in col.as_chunks::<16>().0.iter().enumerate() {
            // SAFETY: a load of sixteen bytes.
            let v = unsafe { _mm_loadu_si128(chunk.as_ptr().cast()) };
            let bits = _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) as u16;
            z |= u64::from(bits) << (16 * k);
        }
        let bits = _mm_set1_epi64x(search_bits(z) as i64);
        let top = _mm_set1_epi8(0x80u8 as i8);
        // SAFETY: loads of the static tables of sixteen bytes and of sixteen bytes of col, stores
        // of sixteen bytes inside out.
        unsafe {
            let bit = _mm_loadu_si128(BIT.as_ptr().cast());
            for (q, (chunk, elements)) in out
                .as_chunks_mut::<16>()
                .0
                .iter_mut()
                .zip(col.as_chunks::<16>().0)
                .enumerate()
            {
                let select = _mm_loadu_si128(SELECT[q].as_ptr().cast());
                let tested = _mm_and_si128(_mm_shuffle_epi8(bits, select), bit);
                let masks = _mm_and_si128(_mm_cmpeq_epi8(tested, bit), top);
                let elements = _mm_loadu_si128(elements.as_ptr().cast());
                _mm_storeu_si128(chunk.as_mut_ptr().cast(), _mm_or_si128(elements, masks));
            }
        }
    }

    // SAFETY (of each block below): an `Ssse3` token exists only where the processor has SSSE3,
    // and the loads and stores stay inside their arrays.
    impl Packed16 for Ssse3 {
        type Row = (__m128i, __m128i);
        type Prepared = [__m128i; 4];

        #[inline(always)]
        fn load(self, src: &[u8; 32]) -> Self::Row {
            unsafe {
                (
                    _mm_loadu_si128(src.as_ptr().cast()),
                    _mm_loadu_si128(src.as_ptr().add(16).cast()),
                )
            }
        }

        #[inline(always)]
        fn store(self, dst: &mut [u8; 32], row: Self::Row) {
            unsafe {
                _mm_storeu_si128(dst.as_mut_ptr().cast(), row.0);
                _mm_storeu_si128(dst.as_mut_ptr().add(16).cast(), row.1);
            }
        }

        #[inline(always)]
        fn xor(self, a: Self::Row, b: Self::Row) -> Self::Row {
            unsafe { (_mm_xor_si128(a.0, b.0), _mm_xor_si128(a.1, b.1)) }
        }

        #[inline(always)]
        fn masked(self, row: Self::Row, mask: u8) -> Self::Row {
            unsafe {
                let m = _mm_set1_epi8(mask as i8);
                (_mm_and_si128(row.0, m), _mm_and_si128(row.1, m))
            }
        }

        #[inline(always)]
        fn prepare(self, row: Self::Row) -> Self::Prepared {
            unsafe { nibbles16(row) }
        }

        #[inline(always)]
        fn product(self, c: &u8, row: Self::Prepared) -> Self::Row {
            unsafe { product16(table16(_mm_set1_epi8(*c as i8)), row) }
        }

        #[inline(always)]
        fn scale_by_inverse(self, c: &u8, row: Self::Row) -> Self::Row {
            unsafe { product16(table16_of_inverse(c), nibbles16(row)) }
        }

        #[inline(always)]
        fn eliminate(
            self,
            r: Self::Row,
            c: &u8,
            p: Self::Prepared,
            acc: Self::Row,
        ) -> (Self::Row, Self::Row) {
            unsafe {
                let c = _mm_set1_epi8(*c as i8);
                let product = product16(table16(c), p);
                let row = (_mm_xor_si128(r.0, product.0), _mm_xor_si128(r.1, product.1));
                // bit 7 of c, spread over its byte (a signed comparison with zero)
                let m = _mm_cmpgt_epi8(_mm_setzero_si128(), c);
                let acc = (
                    _mm_xor_si128(acc.0, _mm_and_si128(row.0, m)),
                    _mm_xor_si128(acc.1, _mm_and_si128(row.1, m)),
                );
                (row, acc)
            }
        }

        #[inline(always)]
        fn search(self, col: &[u8; 64], out: &mut [u8; 64]) {
            unsafe { search16(col, out) }
        }

        #[inline(always)]
        fn transpose(self, dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]) {
            unsafe { transpose64(dst, src, tmp) }
        }
    }

    // SAFETY (of each block below): an `Avx2` token exists only where the processor has AVX2,
    // and with it SSSE3, and the loads and stores stay inside their arrays.
    impl Packed16 for Avx2 {
        type Row = __m256i;
        type Prepared = [__m256i; 2];

        #[inline(always)]
        fn load(self, src: &[u8; 32]) -> Self::Row {
            unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }
        }

        #[inline(always)]
        fn store(self, dst: &mut [u8; 32], row: Self::Row) {
            unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), row) }
        }

        #[inline(always)]
        fn xor(self, a: Self::Row, b: Self::Row) -> Self::Row {
            unsafe { _mm256_xor_si256(a, b) }
        }

        #[inline(always)]
        fn masked(self, row: Self::Row, mask: u8) -> Self::Row {
            unsafe { _mm256_and_si256(row, _mm256_set1_epi8(mask as i8)) }
        }

        #[inline(always)]
        fn prepare(self, row: Self::Row) -> Self::Prepared {
            unsafe {
                let low = _mm256_set1_epi8(0x0f);
                [
                    _mm256_and_si256(row, low),
                    _mm256_and_si256(_mm256_srli_epi16::<4>(row), low),
                ]
            }
        }

        #[inline(always)]
        fn product(self, c: &u8, row: Self::Prepared) -> Self::Row {
            unsafe {
                let c = _mm256_and_si256(_mm256_set1_epi8(*c as i8), _mm256_set1_epi8(0x0f));
                let lo = multab16_by256(c, &LOG16);
                let hi = _mm256_slli_epi16::<4>(lo);
                _mm256_xor_si256(
                    _mm256_shuffle_epi8(lo, row[0]),
                    _mm256_shuffle_epi8(hi, row[1]),
                )
            }
        }

        #[inline(always)]
        fn scale_by_inverse(self, c: &u8, row: Self::Row) -> Self::Row {
            unsafe {
                let lo = multab16_by256(_mm256_set1_epi8(*c as i8), &LOGINV16);
                let hi = _mm256_slli_epi16::<4>(lo);
                let n = self.prepare(row);
                _mm256_xor_si256(_mm256_shuffle_epi8(lo, n[0]), _mm256_shuffle_epi8(hi, n[1]))
            }
        }

        #[inline(always)]
        fn eliminate(
            self,
            r: Self::Row,
            c: &u8,
            p: Self::Prepared,
            acc: Self::Row,
        ) -> (Self::Row, Self::Row) {
            unsafe {
                let c = _mm256_set1_epi8(*c as i8);
                let lo = multab16_by256(_mm256_and_si256(c, _mm256_set1_epi8(0x0f)), &LOG16);
                let hi = _mm256_slli_epi16::<4>(lo);
                let product =
                    _mm256_xor_si256(_mm256_shuffle_epi8(lo, p[0]), _mm256_shuffle_epi8(hi, p[1]));
                let row = _mm256_xor_si256(r, product);
                // bit 7 of c, spread over its byte (a signed comparison with zero)
                let m = _mm256_cmpgt_epi8(_mm256_setzero_si256(), c);
                (row, _mm256_xor_si256(acc, _mm256_and_si256(row, m)))
            }
        }

        #[inline(always)]
        fn search(self, col: &[u8; 64], out: &mut [u8; 64]) {
            unsafe { search16(col, out) }
        }

        #[inline(always)]
        fn transpose(self, dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]) {
            unsafe { transpose64(dst, src, tmp) }
        }
    }

    /// `GF16_AFFINE_INV[c]`: the matrix of `c⁻¹` as [`GF16_AFFINE`] has that of `c`, `0` for `0`.
    static GF16_AFFINE_INV: [u64; 16] = {
        let mut t = [0u64; 16];
        let mut c = 0;
        while c < 16 {
            t[c] = GF16_AFFINE[crate::gf16::inv(c as u8) as usize];
            c += 1;
        }
        t
    };

    /// The matrix of the GF(16) element in bits 0 to 3 of the byte at `c` (the other bits ignored)
    /// from `matrices` ([`GF16_AFFINE`] or [`GF16_AFFINE_INV`]), picked in registers by
    /// `VPERMT2Q`, whose index is the low four bits of each 64-bit lane, in every lane of 256 bits.
    #[inline]
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,gfni")]
    fn matrix16(c: &u8, matrices: &[u64; 16]) -> __m256i {
        // SAFETY: two loads of 64 bytes inside the static matrices.
        let (low, high) = unsafe {
            (
                _mm512_loadu_si512(matrices.as_ptr().cast()),
                _mm512_loadu_si512(matrices.as_ptr().add(8).cast()),
            )
        };
        _mm512_castsi512_si256(_mm512_permutex2var_epi64(
            low,
            _mm512_set1_epi8(*c as i8),
            high,
        ))
    }

    // The elimination of uov-Is with AVX-512: the products of a row by an element in one
    // `VGF2P8AFFINEQB` by its matrix, which needs no preparation of the row, the rest as with
    // AVX2. SAFETY (of each block below): an `Avx512` token exists only where the processor has
    // AVX-512 F, BW and VL, GFNI and AVX2.
    impl Packed16 for Avx512 {
        type Row = __m256i;
        type Prepared = __m256i;

        #[inline(always)]
        fn load(self, src: &[u8; 32]) -> Self::Row {
            self.avx2().load(src)
        }

        #[inline(always)]
        fn store(self, dst: &mut [u8; 32], row: Self::Row) {
            self.avx2().store(dst, row);
        }

        #[inline(always)]
        fn xor(self, a: Self::Row, b: Self::Row) -> Self::Row {
            self.avx2().xor(a, b)
        }

        #[inline(always)]
        fn masked(self, row: Self::Row, mask: u8) -> Self::Row {
            self.avx2().masked(row, mask)
        }

        #[inline(always)]
        fn prepare(self, row: Self::Row) -> Self::Prepared {
            row
        }

        #[inline(always)]
        fn product(self, c: &u8, row: Self::Prepared) -> Self::Row {
            unsafe { _mm256_gf2p8affine_epi64_epi8::<0>(row, matrix16(c, &GF16_AFFINE)) }
        }

        #[inline(always)]
        fn scale_by_inverse(self, c: &u8, row: Self::Row) -> Self::Row {
            unsafe { _mm256_gf2p8affine_epi64_epi8::<0>(row, matrix16(c, &GF16_AFFINE_INV)) }
        }

        #[inline(always)]
        fn eliminate(
            self,
            r: Self::Row,
            c: &u8,
            p: Self::Prepared,
            acc: Self::Row,
        ) -> (Self::Row, Self::Row) {
            unsafe {
                let row = _mm256_xor_si256(r, self.product(c, p));
                // bit 7 of c, spread over its byte (a signed comparison with zero)
                let m = _mm256_cmpgt_epi8(_mm256_setzero_si256(), _mm256_set1_epi8(*c as i8));
                (row, _mm256_xor_si256(acc, _mm256_and_si256(row, m)))
            }
        }

        #[inline(always)]
        fn search(self, col: &[u8; 64], out: &mut [u8; 64]) {
            self.avx2().search(col, out);
        }

        #[inline(always)]
        fn transpose(self, dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]) {
            self.avx2().transpose(dst, src, tmp);
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint8x16_t, vandq_u8, vceqzq_u8, vdupq_laneq_u8, vdupq_n_u8, veorq_u8, vextq_u8,
        vld1q_dup_u8, vld1q_u8, vld1q_u8_x4, vmulq_p8, vorrq_u8, vqtbl1q_u8, vqtbl4q_u8,
        vqtbx4q_u8, vreinterpretq_p8_u8, vreinterpretq_s8_u8, vreinterpretq_u8_p8,
        vreinterpretq_u8_s8, vreinterpretq_u8_u16, vreinterpretq_u8_u32, vreinterpretq_u8_u64,
        vreinterpretq_u16_u8, vreinterpretq_u32_u8, vreinterpretq_u64_u8, vshlq_n_u8, vshrq_n_s8,
        vshrq_n_u8, vsliq_n_u8, vsriq_n_u8, vst1q_u8, vsubq_u8, vtrn1q_u8, vtrn1q_u16, vtrn1q_u32,
        vtrn1q_u64, vtrn2q_u8, vtrn2q_u16, vtrn2q_u32, vtrn2q_u64,
    };

    use alloc::vec::Vec;

    use super::{Field, INV16, INV256, MulTable, Packed16, REDUCE, Rows};

    /// The NEON row operations (NEON is part of every target this module is compiled for).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Neon;

    /// The sixteen nibbles `0, 1, …, 15`.
    static INDEX: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// The table of `c` in registers, as [`MulTable::new`] (the package's
    /// `_gf256v_get_multab_neon` for Apple silicon): `c = c_h·x⁴ + c_l`, the carry-less products
    /// `c_l·i` and `c_h·i` of four-bit polynomials by `PMUL`, which need no reduction, then
    /// `lo = c_l·i + (c_h·i)·x⁴` with the bits from `x⁸` on reduced by `REDUCE` (`TBL`), and
    /// `hi = lo·x⁴` the same way.
    #[inline]
    #[target_feature(enable = "neon")]
    fn multab(c: u8) -> (uint8x16_t, uint8x16_t) {
        multab_v(vdupq_n_u8(c))
    }

    /// [`multab`] of the element in every byte of `a`.
    #[inline]
    #[target_feature(enable = "neon")]
    fn multab_v(a: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (index, reduce) = unsafe { (vld1q_u8(INDEX.as_ptr()), vld1q_u8(REDUCE.as_ptr())) };
        let low = vreinterpretq_u8_p8(vmulq_p8(
            vreinterpretq_p8_u8(vandq_u8(a, vdupq_n_u8(0x0f))),
            vreinterpretq_p8_u8(index),
        ));
        let high = vreinterpretq_u8_p8(vmulq_p8(
            vreinterpretq_p8_u8(vshrq_n_u8::<4>(a)),
            vreinterpretq_p8_u8(index),
        ));
        let lo = veorq_u8(
            veorq_u8(low, vshlq_n_u8::<4>(high)),
            vqtbl1q_u8(reduce, vshrq_n_u8::<4>(high)),
        );
        let hi = veorq_u8(vshlq_n_u8::<4>(lo), vqtbl1q_u8(reduce, vshrq_n_u8::<4>(lo)));
        (lo, hi)
    }

    /// `c · x` for the sixteen bytes of `x` and the table `(lo, hi)` of `c`.
    #[inline]
    #[target_feature(enable = "neon")]
    fn product(lo: uint8x16_t, hi: uint8x16_t, x: uint8x16_t) -> uint8x16_t {
        veorq_u8(
            vqtbl1q_u8(lo, vandq_u8(x, vdupq_n_u8(0x0f))),
            vqtbl1q_u8(hi, vshrq_n_u8::<4>(x)),
        )
    }

    /// `REDUCE16[k] = k·x⁴ + k·x⁴` for `k < 16`, the first modulo x⁴ + x + 1, the second as the
    /// polynomial: added to a carry-less product of two elements of GF(16), whose bits reach `x⁶`
    /// and `k` of which are those from `x⁴` on, it gives the product reduced, below 16.
    static REDUCE16: [u8; 16] = {
        let mut t = [0u8; 16];
        let mut k = 0;
        while k < 16 {
            t[k] = crate::gf16::mul(k as u8, 3) ^ ((k as u8) << 4);
            k += 1;
        }
        t
    };

    /// The products `c·i`, `i < 16`, of the GF(16) element `c` in every byte of `c`: the
    /// carry-less products by `PMUL`, their bits from `x⁴` on reduced by `REDUCE16` (`TBL`).
    #[inline]
    #[target_feature(enable = "neon")]
    fn multab16_of(c: uint8x16_t) -> uint8x16_t {
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (index, reduce) = unsafe { (vld1q_u8(INDEX.as_ptr()), vld1q_u8(REDUCE16.as_ptr())) };
        let product =
            vreinterpretq_u8_p8(vmulq_p8(vreinterpretq_p8_u8(c), vreinterpretq_p8_u8(index)));
        veorq_u8(product, vqtbl1q_u8(reduce, vshrq_n_u8::<4>(product)))
    }

    /// The table of the GF(16) element `c` in registers, as [`crate::gf16::table`]: `lo` from
    /// [`multab16_of`], `hi` zero.
    #[inline]
    #[target_feature(enable = "neon")]
    fn multab16(c: u8) -> (uint8x16_t, uint8x16_t) {
        (multab16_of(vdupq_n_u8(c & 0x0f)), vdupq_n_u8(0))
    }

    /// The table of `c` in the field `F`, built in registers.
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) fn multab_of<F: Field>(c: u8) -> (uint8x16_t, uint8x16_t) {
        if F::PACKED {
            let (lo, _) = multab16(c);
            (lo, vshlq_n_u8::<4>(lo))
        } else if F::GF16 {
            multab16(c)
        } else {
            multab(c)
        }
    }

    /// `c · x` for the sixteen bytes of `x` and the table `(lo, hi)` of `c` in the field `F`:
    /// over GF(16) one lookup of each byte, an element below 16.
    #[inline]
    #[target_feature(enable = "neon")]
    fn product_of<F: Field>(lo: uint8x16_t, hi: uint8x16_t, x: uint8x16_t) -> uint8x16_t {
        if F::ONE_LOOKUP {
            vqtbl1q_u8(lo, x)
        } else {
            product(lo, hi, x)
        }
    }

    /// [`Rows::xor_masked`].
    #[inline]
    #[target_feature(enable = "neon")]
    fn xor_masked(dst: &mut [u8], src: &[u8], mask: u8) {
        debug_assert!(dst.len() == src.len() && dst.len().is_multiple_of(16));
        let m = vdupq_n_u8(mask);
        for (d, s) in dst
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(src.as_chunks::<16>().0)
        {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let v = veorq_u8(vld1q_u8(d.as_ptr()), vandq_u8(vld1q_u8(s.as_ptr()), m));
                vst1q_u8(d.as_mut_ptr(), v);
            }
        }
    }

    /// The inverse of the GF(256) element in every byte of `c`: `INV256` looked up by `TBL` in its
    /// first quarter and `TBX` in the three others, each with the index less the quarter's start,
    /// which leaves the lanes outside that quarter as they are.
    #[inline]
    #[target_feature(enable = "neon")]
    fn inverse256(c: uint8x16_t) -> uint8x16_t {
        // SAFETY: loads of 64 bytes inside the static table of 256.
        let quarter = |k: usize| unsafe { vld1q_u8_x4(INV256.as_ptr().add(64 * k)) };
        let r = vqtbl4q_u8(quarter(0), c);
        let r = vqtbx4q_u8(r, quarter(1), vsubq_u8(c, vdupq_n_u8(64)));
        let r = vqtbx4q_u8(r, quarter(2), vsubq_u8(c, vdupq_n_u8(128)));
        vqtbx4q_u8(r, quarter(3), vsubq_u8(c, vdupq_n_u8(192)))
    }

    /// The table of `c⁻¹` in the field `F`, built in registers ([`Rows::scale_inverse`]).
    #[inline]
    #[target_feature(enable = "neon")]
    fn inverse_multab_of<F: Field>(c: u8) -> (uint8x16_t, uint8x16_t) {
        if F::GF16 {
            // SAFETY: a load of the static table of sixteen bytes.
            let inverses = unsafe { vld1q_u8(INV16.as_ptr()) };
            let lo = multab16_of(vqtbl1q_u8(inverses, vdupq_n_u8(c & 0x0f)));
            let hi = if F::PACKED {
                vshlq_n_u8::<4>(lo)
            } else {
                vdupq_n_u8(0)
            };
            (lo, hi)
        } else {
            multab_v(inverse256(vdupq_n_u8(c)))
        }
    }

    /// `x = c · x` for the table `(lo, hi)` of `c` in the field `F`.
    #[inline]
    #[target_feature(enable = "neon")]
    fn scale_with<F: Field>(x: &mut [u8], (lo, hi): (uint8x16_t, uint8x16_t)) {
        debug_assert!(x.len().is_multiple_of(16));
        for d in x.as_chunks_mut::<16>().0 {
            // SAFETY: one chunk of sixteen bytes.
            unsafe {
                vst1q_u8(
                    d.as_mut_ptr(),
                    product_of::<F>(lo, hi, vld1q_u8(d.as_ptr())),
                )
            };
        }
    }

    /// [`Rows::madd`].
    #[inline]
    #[target_feature(enable = "neon")]
    fn madd<F: Field>(acc: &mut [u8], x: &[u8], c: u8) {
        debug_assert!(acc.len() == x.len() && acc.len().is_multiple_of(16));
        let (lo, hi) = multab_of::<F>(c);
        for (d, s) in acc
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(x.as_chunks::<16>().0)
        {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let p = product_of::<F>(lo, hi, vld1q_u8(s.as_ptr()));
                vst1q_u8(d.as_mut_ptr(), veorq_u8(vld1q_u8(d.as_ptr()), p));
            }
        }
    }

    // SAFETY (of each call below): NEON is part of every target this module is compiled for.
    impl Rows for Neon {
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            unsafe { xor_masked(dst, src, mask) }
        }

        #[inline(always)]
        fn scale_inverse<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale_with::<F>(x, inverse_multab_of::<F>(c)) }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd::<F>(acc, x, c) }
        }
    }

    /// 16 × 16 bytes: the rows at `src + k·ss`, `k < 16`, become the columns of the rows at
    /// `dst + k·ds`, by `TRN1` and `TRN2` on bytes, pairs, quadruples and halves.
    ///
    /// # Safety
    /// The sixteen rows of sixteen bytes at each are readable at `src` and writable at `dst`.
    #[inline]
    #[target_feature(enable = "neon")]
    unsafe fn transpose16(src: *const u8, ss: usize, dst: *mut u8, ds: usize) {
        // SAFETY: the caller's.
        let mut r: [uint8x16_t; 16] =
            core::array::from_fn(|k| unsafe { vld1q_u8(src.add(k * ss)) });
        for k in (0..16).step_by(2) {
            let (a, b) = (r[k], r[k + 1]);
            r[k] = vtrn1q_u8(a, b);
            r[k + 1] = vtrn2q_u8(a, b);
        }
        for g in (0..16).step_by(4) {
            for k in g..g + 2 {
                let (a, b) = (vreinterpretq_u16_u8(r[k]), vreinterpretq_u16_u8(r[k + 2]));
                r[k] = vreinterpretq_u8_u16(vtrn1q_u16(a, b));
                r[k + 2] = vreinterpretq_u8_u16(vtrn2q_u16(a, b));
            }
        }
        for g in (0..16).step_by(8) {
            for k in g..g + 4 {
                let (a, b) = (vreinterpretq_u32_u8(r[k]), vreinterpretq_u32_u8(r[k + 4]));
                r[k] = vreinterpretq_u8_u32(vtrn1q_u32(a, b));
                r[k + 4] = vreinterpretq_u8_u32(vtrn2q_u32(a, b));
            }
        }
        for k in 0..8 {
            let (a, b) = (vreinterpretq_u64_u8(r[k]), vreinterpretq_u64_u8(r[k + 8]));
            r[k] = vreinterpretq_u8_u64(vtrn1q_u64(a, b));
            r[k + 8] = vreinterpretq_u8_u64(vtrn2q_u64(a, b));
        }
        for (k, row) in r.iter().enumerate() {
            // SAFETY: the caller's.
            unsafe { vst1q_u8(dst.add(k * ds), *row) };
        }
    }

    /// [`Packed16::transpose`]: the 32 × 32 bytes of the even rows of `src` and those of its odd
    /// rows transposed into the halves of `tmp`, sixteen bytes square at a time, then rows `2b`
    /// and `2b + 1` of `dst` made of the nibbles of rows `b` of both halves (`SLI`, `SRI`).
    #[inline]
    #[target_feature(enable = "neon")]
    fn transpose64(dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]) {
        for parity in 0..2 {
            for a in 0..2 {
                for b in 0..2 {
                    // SAFETY: rows 2·(16a + k) + parity, k < 16, of src from byte 16b, and rows
                    // 16b + k of the half `parity` of tmp from byte 16a, all inside.
                    unsafe {
                        transpose16(
                            src.as_ptr().add((32 * a + parity) * 32 + 16 * b),
                            64,
                            tmp.as_mut_ptr().add(1024 * parity + 16 * b * 32 + 16 * a),
                            32,
                        );
                    }
                }
            }
        }
        let (even, odd) = tmp.split_at(1024);
        for (h, (e, o)) in even
            .as_chunks::<16>()
            .0
            .iter()
            .zip(odd.as_chunks::<16>().0)
            .enumerate()
        {
            // half h % 2 of row h / 2 of both halves: rows 2·(h / 2) and 2·(h / 2) + 1 of dst
            let at = (h / 2) * 64 + (h % 2) * 16;
            // SAFETY: loads and stores of sixteen bytes inside the arrays.
            unsafe {
                let (e, o) = (vld1q_u8(e.as_ptr()), vld1q_u8(o.as_ptr()));
                vst1q_u8(dst.as_mut_ptr().add(at), vsliq_n_u8::<4>(e, o));
                vst1q_u8(dst.as_mut_ptr().add(at + 32), vsriq_n_u8::<4>(o, e));
            }
        }
    }

    /// The table `(lo, hi = lo·x⁴)` of the element in bits 0 to 3 of every byte of `c`.
    #[inline]
    #[target_feature(enable = "neon")]
    fn table16(c: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
        let lo = multab16_of(vandq_u8(c, vdupq_n_u8(0x0f)));
        (lo, vshlq_n_u8::<4>(lo))
    }

    /// `t · n` for the table `t` and the nibbles `n` of a row.
    #[inline]
    #[target_feature(enable = "neon")]
    fn product16(t: (uint8x16_t, uint8x16_t), n: [uint8x16_t; 4]) -> (uint8x16_t, uint8x16_t) {
        (
            veorq_u8(vqtbl1q_u8(t.0, n[0]), vqtbl1q_u8(t.1, n[1])),
            veorq_u8(vqtbl1q_u8(t.0, n[2]), vqtbl1q_u8(t.1, n[3])),
        )
    }

    /// The nibbles of a row.
    #[inline]
    #[target_feature(enable = "neon")]
    fn nibbles16(row: (uint8x16_t, uint8x16_t)) -> [uint8x16_t; 4] {
        let low = vdupq_n_u8(0x0f);
        [
            vandq_u8(row.0, low),
            vshrq_n_u8::<4>(row.0),
            vandq_u8(row.1, low),
            vshrq_n_u8::<4>(row.1),
        ]
    }

    // SAFETY (of each block below): NEON is part of every target this module is compiled for,
    // and the loads and stores stay inside their arrays.
    impl Packed16 for Neon {
        type Row = (uint8x16_t, uint8x16_t);
        type Prepared = [uint8x16_t; 4];

        #[inline(always)]
        fn load(self, src: &[u8; 32]) -> Self::Row {
            unsafe { (vld1q_u8(src.as_ptr()), vld1q_u8(src.as_ptr().add(16))) }
        }

        #[inline(always)]
        fn store(self, dst: &mut [u8; 32], row: Self::Row) {
            unsafe {
                vst1q_u8(dst.as_mut_ptr(), row.0);
                vst1q_u8(dst.as_mut_ptr().add(16), row.1);
            }
        }

        #[inline(always)]
        fn xor(self, a: Self::Row, b: Self::Row) -> Self::Row {
            unsafe { (veorq_u8(a.0, b.0), veorq_u8(a.1, b.1)) }
        }

        #[inline(always)]
        fn masked(self, row: Self::Row, mask: u8) -> Self::Row {
            unsafe {
                let m = vdupq_n_u8(mask);
                (vandq_u8(row.0, m), vandq_u8(row.1, m))
            }
        }

        #[inline(always)]
        fn prepare(self, row: Self::Row) -> Self::Prepared {
            unsafe { nibbles16(row) }
        }

        #[inline(always)]
        fn product(self, c: &u8, row: Self::Prepared) -> Self::Row {
            unsafe { product16(table16(vld1q_dup_u8(c)), row) }
        }

        #[inline(always)]
        fn scale_by_inverse(self, c: &u8, row: Self::Row) -> Self::Row {
            unsafe {
                let inverse = vqtbl1q_u8(vld1q_u8(INV16.as_ptr()), vld1q_dup_u8(c));
                product16(table16(inverse), nibbles16(row))
            }
        }

        #[inline(always)]
        fn eliminate(
            self,
            r: Self::Row,
            c: &u8,
            p: Self::Prepared,
            acc: Self::Row,
        ) -> (Self::Row, Self::Row) {
            unsafe {
                let c = vld1q_dup_u8(c);
                let product = product16(table16(c), p);
                let row = (veorq_u8(r.0, product.0), veorq_u8(r.1, product.1));
                // bit 7 of c, spread over its byte
                let m = vreinterpretq_u8_s8(vshrq_n_s8::<7>(vreinterpretq_s8_u8(c)));
                let acc = (
                    veorq_u8(acc.0, vandq_u8(row.0, m)),
                    veorq_u8(acc.1, vandq_u8(row.1, m)),
                );
                (row, acc)
            }
        }

        /// The masks as the AND of the zero tests over each prefix, sixteen bytes at a time by
        /// `EXT` (shifts of 1, 2, 4 and 8 bytes, `0xff` shifted in), then across the vectors,
        /// each mask one byte after the prefix it closes, merged into bit 7 of the elements.
        #[inline(always)]
        fn search(self, col: &[u8; 64], out: &mut [u8; 64]) {
            unsafe {
                let ones = vdupq_n_u8(0xff);
                let top = vdupq_n_u8(0x80);
                // the AND over the chunks before, in every byte
                let mut carry = ones;
                for (chunk, out) in col
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .zip(out.as_chunks_mut::<16>().0)
                {
                    let elements = vld1q_u8(chunk.as_ptr());
                    let mut v = vceqzq_u8(elements);
                    v = vandq_u8(v, vextq_u8::<15>(ones, v));
                    v = vandq_u8(v, vextq_u8::<14>(ones, v));
                    v = vandq_u8(v, vextq_u8::<12>(ones, v));
                    v = vandq_u8(v, vextq_u8::<8>(ones, v));
                    v = vandq_u8(v, carry);
                    // the mask of byte t closes the prefix up to the byte before it
                    let masks = vextq_u8::<15>(carry, v);
                    vst1q_u8(out.as_mut_ptr(), vorrq_u8(elements, vandq_u8(masks, top)));
                    carry = vdupq_laneq_u8::<15>(v);
                }
            }
        }

        #[inline(always)]
        fn transpose(self, dst: &mut [u8; 2048], src: &[u8; 2048], tmp: &mut [u8; 2048]) {
            unsafe { transpose64(dst, src, tmp) }
        }
    }

    /// [`super::Backend::tables`] with NEON.
    ///
    /// # Safety
    /// NEON must be available.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn tables<F: Field>(values: &[u8]) -> Vec<MulTable> {
        values
            .iter()
            .map(|&c| {
                let (lo, hi) = multab_of::<F>(c);
                let mut t = MulTable {
                    lo: [0; 16],
                    hi: [0; 16],
                };
                // SAFETY: two stores of sixteen bytes into the halves of the table.
                unsafe {
                    vst1q_u8(t.lo.as_mut_ptr(), lo);
                    vst1q_u8(t.hi.as_mut_ptr(), hi);
                }
                t
            })
            .collect()
    }

    /// The table of `c` in the field `F` as [`multab_of`] builds it, for the tests.
    #[cfg(test)]
    pub(super) fn multab_bytes<F: Field>(c: u8) -> ([u8; 16], [u8; 16]) {
        let (mut l, mut h) = ([0u8; 16], [0u8; 16]);
        // SAFETY: NEON is part of the target, and two stores of sixteen bytes into arrays of
        // sixteen.
        unsafe {
            let (lo, hi) = multab_of::<F>(c);
            vst1q_u8(l.as_mut_ptr(), lo);
            vst1q_u8(h.as_mut_ptr(), hi);
        }
        (l, h)
    }

    /// The sums of products with NEON (`dot_kernels!`), sixteen bytes per vector.
    pub(super) mod k {
        use core::arch::aarch64::{
            uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
        };

        use super::multab_of;
        use crate::gf256::{Field, Job, MulTable};

        type Vector = uint8x16_t;
        const W: usize = 16;
        /// One sum of eight vectors, well inside the 32 vector registers.
        const MAX_VECTORS: usize = 8;
        /// Unchecked (SSSE3's `CHECKED_GROUPS`): with 32 registers, key generation and the
        /// expansion of the secret key went from 1.01 to 1.04 times 0.2.4's time on the Apple M4
        /// (checked) to 0.99 (2026-12-13).
        const CHECKED_GROUPS: bool = false;

        /// The outputs that a group sums together and the vectors of its blocks, for entries of
        /// `v` vectors: the sums of the group, the nibbles of one block of the entry, the table
        /// and the mask in the 32 registers.
        const fn plan(v: usize) -> (usize, usize) {
            match v {
                5 | 6 => (2, 6),
                _ => (4, 4),
            }
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn zero() -> Vector {
            vdupq_n_u8(0)
        }

        /// # Safety
        /// `p` is valid for reads of sixteen bytes.
        #[inline]
        #[target_feature(enable = "neon")]
        unsafe fn load(p: *const u8) -> Vector {
            // SAFETY: the caller's.
            unsafe { vld1q_u8(p) }
        }

        /// # Safety
        /// `p` is valid for writes of sixteen bytes.
        #[inline]
        #[target_feature(enable = "neon")]
        unsafe fn store(p: *mut u8, x: Vector) {
            // SAFETY: the caller's.
            unsafe { vst1q_u8(p, x) }
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn xor(a: Vector, b: Vector) -> Vector {
            veorq_u8(a, b)
        }

        /// A sum added to the bytes loaded from memory.
        #[inline]
        #[target_feature(enable = "neon")]
        fn add_to(a: Vector, b: Vector) -> Vector {
            xor(a, b)
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn and(a: Vector, b: Vector) -> Vector {
            vandq_u8(a, b)
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn nibbles(x: Vector) -> (Vector, Vector) {
            (vandq_u8(x, vdupq_n_u8(0x0f)), vshrq_n_u8::<4>(x))
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn lookup(tl: Vector, th: Vector, lo: Vector, hi: Vector) -> Vector {
            veorq_u8(vqtbl1q_u8(tl, lo), vqtbl1q_u8(th, hi))
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn lookup1(tl: Vector, x: Vector) -> Vector {
            vqtbl1q_u8(tl, x)
        }

        #[inline]
        #[target_feature(enable = "neon")]
        fn table(t: &MulTable) -> (Vector, Vector) {
            // SAFETY: the two halves of sixteen bytes of the table.
            unsafe { (vld1q_u8(t.lo.as_ptr()), vld1q_u8(t.hi.as_ptr())) }
        }

        dot_kernels!("neon");
    }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    /// Schoolbook multiplication followed by reduction modulo 0x11b, independent of `mul`.
    fn mul_reference(a: u8, b: u8) -> u8 {
        let mut product: u16 = 0;
        for i in 0..8 {
            if (b >> i) & 1 == 1 {
                product ^= (a as u16) << i;
            }
        }
        for i in (8..16).rev() {
            if (product >> i) & 1 == 1 {
                product ^= 0x11b << (i - 8);
            }
        }
        product as u8
    }

    /// The schoolbook product in GF(16) = GF(2)[x]/(x⁴ + x + 1), independent of `gf16::mul`.
    fn mul16_reference(a: u8, b: u8) -> u8 {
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

    /// The schoolbook product of the scalar `a` and the byte `b` of a vector of the field `F`:
    /// over GF(16) packed, the products of both elements of `b`, each in its nibble.
    fn reference<F: Field>(a: u8, b: u8) -> u8 {
        if F::PACKED {
            mul16_reference(a, b & 15) | (mul16_reference(a, b >> 4) << 4)
        } else if F::GF16 {
            mul16_reference(a, b)
        } else {
            mul_reference(a, b)
        }
    }

    /// A random byte of a vector of the field `F`: any byte, but below 16 for GF(16) one element
    /// a byte.
    fn element<F: Field>(rng: &mut StdRng) -> u8 {
        if F::ONE_LOOKUP {
            rng.random_range(0..16)
        } else {
            rng.random()
        }
    }

    /// A random scalar of the field `F`, a single element.
    fn scalar<F: Field>(rng: &mut StdRng) -> u8 {
        if F::GF16 {
            rng.random_range(0..16)
        } else {
            rng.random()
        }
    }

    /// Every scalar of the field `F`.
    fn elements<F: Field>() -> Vec<u8> {
        if F::GF16 {
            (0..16).collect()
        } else {
            (0..=255).collect()
        }
    }

    /// `add` and `add_masked` over the common length of slices of unequal lengths, as 0.2.4's
    /// loop of bytes (release builds: debug builds assert equal lengths).
    #[cfg(not(debug_assertions))]
    #[test]
    fn sums_over_the_common_length() {
        let mut rng = StdRng::seed_from_u64(0x6164_6421);
        for la in 0..40 {
            for lx in 0..40 {
                let acc: Vec<u8> = (0..la).map(|_| rng.random()).collect();
                let x: Vec<u8> = (0..lx).map(|_| rng.random()).collect();
                for mask in [0u8, 0x5a, 0xff] {
                    let mut expected = acc.clone();
                    for (a, b) in expected.iter_mut().zip(&x) {
                        *a ^= b & mask;
                    }
                    let mut a = acc.clone();
                    add_masked(&mut a, &x, mask);
                    assert_eq!(a, expected, "add_masked, {la} and {lx} bytes, {mask:#04x}");
                    if mask == 0xff {
                        let mut a = acc.clone();
                        add(&mut a, &x);
                        assert_eq!(a, expected, "add, {la} and {lx} bytes");
                    }
                }
            }
        }
    }

    #[test]
    fn multiplication_matches_schoolbook_on_every_pair() {
        // the products of the FIPS 197 example, evaluated at compile time too
        const PRODUCT: u8 = mul(0x57, 0x83);
        const PRODUCT16: u8 = crate::gf16::mul(0x0b, 0x0d);
        assert_eq!((PRODUCT, PRODUCT16), (0xc1, mul16_reference(0x0b, 0x0d)));
        for a in 0..=255u8 {
            let table = MulTable::new(a);
            for b in 0..=255u8 {
                let expected = mul_reference(a, b);
                assert_eq!(mul(a, b), expected, "{a} * {b}");
                assert_eq!(table.mul(b), expected, "{a} * {b} by table");
                assert_eq!(table.mul_lookup(b), expected, "{a} * {b} by lookups");
                // GF(16): the low nibbles alone count
                let expected16 = mul16_reference(a & 15, b & 15);
                assert_eq!(crate::gf16::mul(a, b), expected16, "GF(16) {a} * {b}");
            }
            // a⁻¹ = a²⁵⁴ by the schoolbook product
            let mut power = 1u8;
            for _ in 0..254 {
                power = mul_reference(power, a);
            }
            assert_eq!(inv(a), power, "{a}⁻¹");
        }
        for a in 0..16u8 {
            let table = Gf16::table(a);
            for b in 0..16u8 {
                assert_eq!(Gf16::mul(a, b), mul16_reference(a, b), "GF(16) {a} * {b}");
                assert_eq!(table.mul(b), mul16_reference(a, b), "GF(16) by table");
            }
        }
    }

    /// The linear squaring and the tables built in registers, for every element of both fields.
    #[test]
    fn squares_and_register_tables_of_every_element() {
        fn check<F: Field>() {
            let field = F::NAME;
            for a in elements::<F>() {
                let table = F::table(a);
                #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
                assert_eq!(
                    neon::multab_bytes::<F>(a),
                    (table.lo, table.hi),
                    "NEON table of {a} ({field})"
                );
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                if let Some(token) = x86::Ssse3::detect() {
                    assert_eq!(
                        x86::multab_bytes::<F>(token, a),
                        (table.lo, table.hi),
                        "SSSE3 table of {a} ({field})"
                    );
                }
                let _ = table;
            }
            let all = elements::<F>();
            let expected: Vec<MulTable> = all.iter().map(|&a| F::table(a)).collect();
            for b in Backend::all() {
                let tables = b.tables::<F>(&all);
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                if F::PACKED && matches!(b, Backend::Avx512(_)) {
                    // the matrix of each scalar in both halves of the high half
                    for ((t, e), &a) in tables.iter().zip(&expected).zip(&all) {
                        assert_eq!(t.lo, e.lo, "{b:?} ({field}) low half of {a}");
                        let m = x86::gf16_affine(a).to_le_bytes();
                        assert_eq!(t.hi[..8], m, "{b:?} ({field}) matrix of {a}");
                        assert_eq!(t.hi[8..], m, "{b:?} ({field}) matrix of {a}");
                    }
                    continue;
                }
                assert_eq!(tables, expected, "{b:?} ({field})");
            }
        }
        for a in 0..=255u8 {
            assert_eq!(square(a), mul_reference(a, a), "{a}²");
        }
        check::<Gf256>();
        check::<Gf16>();
        check::<Gf16Packed>();
        // the packed table of every scalar gives the packed products of every byte, and so does
        // its matrix for GF2P8AFFINEQB, applied as Intel's SDM defines the instruction
        for a in 0..16u8 {
            let table = Gf16Packed::table(a);
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            let m = x86::gf16_affine(a);
            for b in 0..=255u8 {
                assert_eq!(
                    table.mul(b),
                    reference::<Gf16Packed>(a, b),
                    "{a} * {b:#04x} packed"
                );
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                {
                    let affine = (0..8).fold(0u8, |r, i| {
                        let row = (m >> (8 * (7 - i))) as u8;
                        r | (((row & b).count_ones() & 1) as u8) << i
                    });
                    assert_eq!(
                        affine,
                        reference::<Gf16Packed>(a, b),
                        "matrix of {a}, {b:#04x}"
                    );
                }
            }
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        assert_eq!(x86::gf16_affine(1), 0x0102_0408_1020_4080, "the identity");
    }

    #[test]
    fn inverse_of_every_nonzero_element() {
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
        assert_eq!(Gf16::inv(0), 0);
        for a in 1..16u8 {
            assert_eq!(Gf16::mul(a, Gf16::inv(a)), 1, "GF(16) {a}");
        }
    }

    #[test]
    fn known_products_of_the_aes_field() {
        // FIPS 197, section 4.2: {57} • {83} = {c1}, {57} • {13} = {fe}
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        assert_eq!(is_nonzero(0), 0);
        assert!((1..=255u8).all(|a| is_nonzero(a) == 1));
    }

    /// The sums of products of every backend agree with the portable ones, with tables (each
    /// backend's) and with scalars, in both fields, for every width up to 300 (every block size
    /// and tail of the vector backends, and several blocks), rows of entries (`stride` the width)
    /// and rows of longer rows, and several counts (with AddressSanitizer, also that no load
    /// leaves the source, as 0.2.0 and 0.2.1 read up to 14 bytes past the entries for m < 15).
    #[test]
    fn dot_paths_agree() {
        fn check<F: Field>(rng: &mut StdRng) {
            let field = F::NAME;
            for len in 1..=300 {
                for count in [1, 2, 3, 7, 20] {
                    for extra in [0, 5, 64] {
                        let stride = len + extra;
                        let scalars: Vec<u8> = (0..count).map(|_| scalar::<F>(rng)).collect();
                        let src: Vec<u8> = (0..(count - 1) * stride + len)
                            .map(|_| element::<F>(rng))
                            .collect();
                        let acc: Vec<u8> = (0..len).map(|_| element::<F>(rng)).collect();
                        let mut expected = acc.clone();
                        for (i, &c) in scalars.iter().enumerate() {
                            for (e, &x) in expected.iter_mut().zip(&src[i * stride..][..len]) {
                                *e ^= reference::<F>(c, x);
                            }
                        }
                        for b in Backend::all() {
                            let tables = b.tables::<F>(&scalars);
                            let mut a = acc.clone();
                            b.dot::<F>(&mut a, &src, stride, &tables);
                            assert_eq!(
                                a, expected,
                                "{b:?} {field}, len {len}, count {count}, stride {stride}"
                            );
                            let mut a = acc.clone();
                            b.dot_scalars::<F>(&mut a, &src, stride, &scalars);
                            assert_eq!(
                                a, expected,
                                "{b:?} {field} scalars, len {len}, count {count}"
                            );
                        }
                    }
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x646f_7400);
        check::<Gf256>(&mut rng);
        check::<Gf16>(&mut rng);
        check::<Gf16Packed>(&mut rng);
    }

    /// Several outputs over the same entries ([`Backend::dot_multi`]) against the sums one by one,
    /// in both fields, for the widths of the outputs of the parameter sets, longer outputs, and
    /// the groups of one to nine outputs, with each backend's tables.
    #[test]
    fn dot_multi_agrees_with_single_sums() {
        fn check<F: Field>(rng: &mut StdRng) {
            let field = F::NAME;
            for len in [1, 16, 31, 32, 45, 64, 72, 96, 100, 128, 200] {
                for outputs in 1..=9 {
                    let count = 11;
                    let stride = len + 3;
                    let tstride = count + 2;
                    let src: Vec<u8> = (0..(count - 1) * stride + len)
                        .map(|_| element::<F>(rng))
                        .collect();
                    let scalars: Vec<u8> = (0..(outputs - 1) * tstride + count)
                        .map(|_| scalar::<F>(rng))
                        .collect();
                    let tables: Vec<MulTable> = scalars.iter().map(|&c| F::table(c)).collect();
                    let accs: Vec<u8> = (0..outputs * len).map(|_| element::<F>(rng)).collect();
                    let mut expected = accs.clone();
                    for (o, acc) in expected.chunks_exact_mut(len).enumerate() {
                        portable::dot_in::<F>(acc, &src, stride, &tables[o * tstride..][..count]);
                    }
                    for b in Backend::all() {
                        let tables = b.tables::<F>(&scalars);
                        let mut a = accs.clone();
                        b.dot_multi::<F>(&mut a, len, &src, stride, &tables, tstride, count);
                        assert_eq!(a, expected, "{b:?} {field}, len {len}, {outputs} outputs");
                    }
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x6d75_6c74);
        check::<Gf256>(&mut rng);
        check::<Gf16>(&mut rng);
        check::<Gf16Packed>(&mut rng);
    }

    /// The long vectors that the products on 512-bit registers take with AVX-512 (128 bytes and
    /// more): sums of one output whose blocks of eight vectors end with six, seven or eight vectors
    /// and a partial last one, lengths of 512k + r with 0 < r < 64 (a last block shorter than a
    /// register, under masks), sums of several outputs whose blocks of two vectors end with one
    /// partial vector (1,936 = 15·128 + 16, the rows of uov-Ip), and `acc += c · x` in both forms
    /// (with a table, with a scalar, and the public `field::madd` and `field::madd_table`) for
    /// every scalar, against the schoolbook products, on every backend with its own tables.
    #[test]
    fn long_products_agree() {
        fn check<F: Field>(rng: &mut StdRng) {
            let field = F::NAME;
            for len in [
                321, 350, 383, 384, 449, 480, 511, 512, 513, 540, 575, 1025, 1087, 1599, 1936,
            ] {
                for count in [1, 2, 7] {
                    for extra in [0, 5] {
                        let stride = len + extra;
                        let scalars: Vec<u8> = (0..count).map(|_| scalar::<F>(rng)).collect();
                        let src: Vec<u8> = (0..(count - 1) * stride + len)
                            .map(|_| element::<F>(rng))
                            .collect();
                        let acc: Vec<u8> = (0..len).map(|_| element::<F>(rng)).collect();
                        let mut expected = acc.clone();
                        for (i, &c) in scalars.iter().enumerate() {
                            for (e, &x) in expected.iter_mut().zip(&src[i * stride..][..len]) {
                                *e ^= reference::<F>(c, x);
                            }
                        }
                        for b in Backend::all() {
                            let tables = b.tables::<F>(&scalars);
                            let mut a = acc.clone();
                            b.dot::<F>(&mut a, &src, stride, &tables);
                            assert_eq!(a, expected, "{b:?} {field} dot, len {len}, count {count}");
                            let mut a = acc.clone();
                            b.dot_scalars::<F>(&mut a, &src, stride, &scalars);
                            assert_eq!(a, expected, "{b:?} {field} scalars, len {len}");
                        }
                    }
                }
            }
            for len in [129, 200, 640, 1000, 1936, 2048] {
                for outputs in 1..=5 {
                    let count = 5;
                    let stride = len + 3;
                    let tstride = count + 1;
                    let src: Vec<u8> = (0..(count - 1) * stride + len)
                        .map(|_| element::<F>(rng))
                        .collect();
                    let scalars: Vec<u8> = (0..(outputs - 1) * tstride + count)
                        .map(|_| scalar::<F>(rng))
                        .collect();
                    let tables: Vec<MulTable> = scalars.iter().map(|&c| F::table(c)).collect();
                    let accs: Vec<u8> = (0..outputs * len).map(|_| element::<F>(rng)).collect();
                    let mut expected = accs.clone();
                    for (o, acc) in expected.chunks_exact_mut(len).enumerate() {
                        portable::dot_in::<F>(acc, &src, stride, &tables[o * tstride..][..count]);
                    }
                    for b in Backend::all() {
                        let tables = b.tables::<F>(&scalars);
                        let mut a = accs.clone();
                        b.dot_multi::<F>(&mut a, len, &src, stride, &tables, tstride, count);
                        assert_eq!(a, expected, "{b:?} {field} dot_multi, len {len}, {outputs}");
                    }
                }
            }
            for len in [128, 129, 191, 192, 200, 255, 256, 300, 383, 512, 513, 1000] {
                for c in elements::<F>() {
                    let x: Vec<u8> = (0..len).map(|_| element::<F>(rng)).collect();
                    let acc: Vec<u8> = (0..len).map(|_| element::<F>(rng)).collect();
                    let expected: Vec<u8> = acc
                        .iter()
                        .zip(&x)
                        .map(|(&s, &t)| s ^ reference::<F>(c, t))
                        .collect();
                    for b in Backend::all() {
                        let table = &b.tables::<F>(&[c])[0];
                        let mut a = acc.clone();
                        b.madd_table::<F>(&mut a, &x, table);
                        assert_eq!(a, expected, "{b:?} {field} madd_table, len {len}, c {c}");
                        let mut a = acc.clone();
                        b.madd::<F>(&mut a, &x, c);
                        assert_eq!(a, expected, "{b:?} {field} madd, len {len}, c {c}");
                    }
                    if !F::GF16 {
                        let mut a = acc.clone();
                        madd(&mut a, &x, c);
                        assert_eq!(a, expected, "field::madd, len {len}, c {c}");
                        let mut a = acc.clone();
                        madd_table(&mut a, &x, &MulTable::new(c));
                        assert_eq!(a, expected, "field::madd_table, len {len}, c {c}");
                    }
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x6c6f_6e67);
        check::<Gf256>(&mut rng);
        check::<Gf16>(&mut rng);
        check::<Gf16Packed>(&mut rng);
    }

    /// The public products, which run on the backend of the processor, equal the schoolbook
    /// product at every length up to 70, as every backend does, in both fields.
    #[test]
    fn vector_paths_agree() {
        let mut rng = StdRng::seed_from_u64(0x6766_3235);
        for len in 0..70 {
            for _ in 0..20 {
                let c: u8 = rng.random();
                let x: Vec<u8> = (0..len).map(|_| rng.random()).collect();
                let acc: Vec<u8> = (0..len).map(|_| rng.random()).collect();
                let table = MulTable::new(c);
                let expected: Vec<u8> = acc
                    .iter()
                    .zip(&x)
                    .map(|(&s, &t)| s ^ mul_reference(c, t))
                    .collect();
                let mut a = acc.clone();
                madd_table(&mut a, &x, &table);
                assert_eq!(a, expected);
                let mut a = acc.clone();
                portable::madd_table(&mut a, &x, &table);
                assert_eq!(a, expected);
                if len > 0 {
                    let mut d = acc.clone();
                    portable::dot_entries(&mut d, &x, core::slice::from_ref(&table));
                    assert_eq!(d, expected);
                }
                for b in Backend::all() {
                    let mut a = acc.clone();
                    b.madd_table::<Gf256>(&mut a, &x, &table);
                    assert_eq!(a, expected, "{b:?}");
                }
                // GF(16): elements below 16
                let c16 = c & 15;
                let x16: Vec<u8> = x.iter().map(|&t| t & 15).collect();
                let acc16: Vec<u8> = acc.iter().map(|&t| t & 15).collect();
                let expected16: Vec<u8> = acc16
                    .iter()
                    .zip(&x16)
                    .map(|(&s, &t)| s ^ mul16_reference(c16, t))
                    .collect();
                let table16 = Gf16::table(c16);
                let mut a = acc16.clone();
                portable::madd_table_in::<Gf16>(&mut a, &x16, &table16);
                assert_eq!(a, expected16, "GF(16) portable");
                for b in Backend::all() {
                    let mut a = acc16.clone();
                    b.madd_table::<Gf16>(&mut a, &x16, &table16);
                    assert_eq!(a, expected16, "{b:?} GF(16)");
                }
            }
        }
    }

    /// `madd`, whose vector paths build the table in registers, against the portable product at
    /// every length up to 70 and for every scalar, in both fields.
    #[test]
    fn madd_with_register_tables_agrees() {
        fn check<F: Field>(rng: &mut StdRng) {
            let field = F::NAME;
            for len in 0..70 {
                for c in elements::<F>() {
                    let x: Vec<u8> = (0..len).map(|_| element::<F>(rng)).collect();
                    let acc: Vec<u8> = (0..len).map(|_| element::<F>(rng)).collect();
                    let mut expected = acc.clone();
                    portable::madd_table_in::<F>(&mut expected, &x, &F::table(c));
                    let product: Vec<u8> = acc
                        .iter()
                        .zip(&x)
                        .map(|(&s, &t)| s ^ reference::<F>(c, t))
                        .collect();
                    assert_eq!(expected, product, "portable {field}, len = {len}, c = {c}");
                    if !F::GF16 {
                        let mut a = acc.clone();
                        madd(&mut a, &x, c);
                        assert_eq!(a, expected, "len = {len}, c = {c}");
                    }
                    for b in Backend::all() {
                        let mut a = acc.clone();
                        b.madd::<F>(&mut a, &x, c);
                        assert_eq!(a, expected, "{b:?} {field}, len = {len}, c = {c}");
                    }
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x6d61_6464);
        check::<Gf256>(&mut rng);
        check::<Gf16>(&mut rng);
        check::<Gf16Packed>(&mut rng);
    }

    /// The row operations of the vector elimination on every backend that has them, against the
    /// portable products, for rows of one to eight vectors of sixteen bytes and every scalar of
    /// both fields.
    #[test]
    fn row_operations_agree() {
        fn check<R: Rows, F: Field>(rows: R, name: &str) {
            let field = F::NAME;
            let mut rng = StdRng::seed_from_u64(0x726f_7773);
            for len in (16..=128).step_by(16) {
                for c in elements::<F>() {
                    let x: Vec<u8> = (0..len).map(|_| element::<F>(&mut rng)).collect();
                    let acc: Vec<u8> = (0..len).map(|_| element::<F>(&mut rng)).collect();
                    let mut expected = acc.clone();
                    portable::madd_table_in::<F>(&mut expected, &x, &F::table(c));
                    let mut a = acc.clone();
                    rows.madd::<F>(&mut a, &x, c);
                    assert_eq!(a, expected, "{name} {field} madd, len {len}, c {c}");
                    let scaled: Vec<u8> = x.iter().map(|&t| reference::<F>(c, t)).collect();
                    let mut y = x.clone();
                    rows.scale_inverse::<F>(&mut y, c);
                    let by_inverse: Vec<u8> =
                        x.iter().map(|&t| reference::<F>(F::inv(c), t)).collect();
                    assert_eq!(
                        y, by_inverse,
                        "{name} {field} scale_inverse, len {len}, c {c}"
                    );
                    let mut y = x.clone();
                    scale_in::<F>(&mut y, c);
                    assert_eq!(y, scaled, "scale_in {field}, len {len}, c {c}");
                    let mut d = acc.clone();
                    rows.xor_masked(&mut d, &x, 0);
                    assert_eq!(d, acc, "{name} xor_masked 0");
                    rows.xor_masked(&mut d, &x, 0xff);
                    let xored: Vec<u8> = acc.iter().zip(&x).map(|(a, b)| a ^ b).collect();
                    assert_eq!(d, xored, "{name} xor_masked 0xff");
                }
            }
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            check::<_, Gf256>(neon::Neon, "NEON");
            check::<_, Gf16>(neon::Neon, "NEON");
            check::<_, Gf16Packed>(neon::Neon, "NEON");
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(token) = x86::Ssse3::detect() {
                check::<_, Gf256>(token, "SSSE3");
                check::<_, Gf16>(token, "SSSE3");
                check::<_, Gf16Packed>(token, "SSSE3");
            }
            if let Some(token) = x86::Avx2::detect() {
                check::<_, Gf256>(token, "AVX2");
                check::<_, Gf16>(token, "AVX2");
                check::<_, Gf16Packed>(token, "AVX2");
            }
            if let Some(token) = x86::Avx512::detect() {
                check::<_, Gf256>(token, "AVX-512");
                check::<_, Gf16>(token, "AVX-512");
                check::<_, Gf16Packed>(token, "AVX-512");
            }
        }
        #[cfg(all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        ))]
        {
            check::<_, Gf256>(sse2::Sse2::new(), "SSE2");
            check::<_, Gf16>(sse2::Sse2::new(), "SSE2");
            check::<_, Gf16Packed>(sse2::Sse2::new(), "SSE2");
        }
    }

    /// The packed row operations of every vector backend: the transpose of random 64 × 64
    /// matrices against the scalar one (twice gives the matrix back), the products of rows by
    /// every element and by its inverse against the portable products, the fused step of the
    /// elimination with and without bit 7, the masks, and the search.
    #[test]
    fn packed_row_operations_agree() {
        fn check<P: Packed16>(p: P, name: &str) {
            let mut rng = StdRng::seed_from_u64(0x7472_616e);
            let product = |c: u8, row: &[u8; 32]| {
                let mut out = [0u8; 32];
                portable::madd_table_in::<Gf16Packed>(&mut out, row, &Gf16Packed::table(c));
                out
            };
            let get = |row: P::Row| {
                let mut out = [0u8; 32];
                p.store(&mut out, row);
                out
            };
            let xor =
                |a: [u8; 32], b: [u8; 32]| -> [u8; 32] { core::array::from_fn(|k| a[k] ^ b[k]) };
            for _ in 0..20 {
                let src: [u8; 2048] = core::array::from_fn(|_| rng.random());
                let (mut dst, mut back, mut tmp) = ([0u8; 2048], [0u8; 2048], [0u8; 2048]);
                let mut expected = [0u8; 2048];
                transpose64_reference(&mut expected, &src);
                p.transpose(&mut dst, &src, &mut tmp);
                assert_eq!(dst, expected, "{name} transpose");
                p.transpose(&mut back, &dst, &mut tmp);
                assert_eq!(back, src, "{name} transpose twice");
                let row: [u8; 32] = core::array::from_fn(|_| rng.random());
                let other: [u8; 32] = core::array::from_fn(|_| rng.random());
                let acc: [u8; 32] = core::array::from_fn(|_| rng.random());
                let prepared = p.prepare(p.load(&row));
                for c in 0..16u8 {
                    assert_eq!(
                        get(p.product(&c, prepared)),
                        product(c, &row),
                        "{name} by {c}"
                    );
                    let with_bit = c | 0x80;
                    assert_eq!(
                        get(p.product(&with_bit, prepared)),
                        product(c, &row),
                        "{name} bit 7"
                    );
                    assert_eq!(
                        get(p.scale_by_inverse(&c, p.load(&row))),
                        product(crate::gf16::inv(c), &row),
                        "{name} by the inverse of {c}"
                    );
                    let sum = xor(other, product(c, &row));
                    for (byte, added) in [(c, false), (with_bit, true)] {
                        let (r, a) = p.eliminate(p.load(&other), &byte, prepared, p.load(&acc));
                        assert_eq!(get(r), sum, "{name} eliminate by {byte:#x}");
                        let expected = if added { xor(acc, sum) } else { acc };
                        assert_eq!(get(a), expected, "{name} search by {byte:#x}");
                    }
                }
                for mask in [0, 0xff] {
                    assert_eq!(
                        get(p.masked(p.load(&row), mask)),
                        row.map(|b| b & mask),
                        "{name}"
                    );
                }
            }
            // the search: columns with zeros up to a position, then a nonzero element and random
            // ones, or zeros only
            for first in 0..=64 {
                for _ in 0..4 {
                    let col: [u8; 64] = core::array::from_fn(|d| match d.cmp(&first) {
                        core::cmp::Ordering::Less => 0,
                        core::cmp::Ordering::Equal => rng.random_range(1..16),
                        core::cmp::Ordering::Greater => rng.random_range(0..16),
                    });
                    let mut out = [0u8; 64];
                    p.search(&col, &mut out);
                    for (d, &byte) in out.iter().enumerate().skip(1) {
                        let expected = col[d] | if d <= first { 0x80 } else { 0 };
                        assert_eq!(byte, expected, "{name} search, first {first}, d {d}");
                    }
                }
            }
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        check(neon::Neon, "NEON");
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(token) = x86::Ssse3::detect() {
                check(token, "SSSE3");
            }
            if let Some(token) = x86::Avx2::detect() {
                check(token, "AVX2");
            }
            if let Some(token) = x86::Avx512::detect() {
                check(token, "AVX-512");
            }
        }
    }

    /// The products without tables (`swar`) against the schoolbook product, for every scalar
    /// and every length up to 40 (five full words and every tail): `madd`, `scale`, the
    /// eight-byte product and the scalar a table returns. They run on every target.
    #[test]
    fn products_without_tables_match_the_schoolbook() {
        let mut rng = StdRng::seed_from_u64(0x7377_6172);
        for c in 0..=255u8 {
            assert_eq!(MulTable::new(c).scalar(), c);
            let v: u64 = rng.random();
            let expected = u64::from_le_bytes(v.to_le_bytes().map(|b| mul_reference(c, b)));
            assert_eq!(swar::mul8(v, &swar::masks(c)), expected, "c = {c}");
            for len in 0..=40 {
                let x: Vec<u8> = (0..len).map(|_| rng.random()).collect();
                let acc: Vec<u8> = (0..len).map(|_| rng.random()).collect();
                let mut a = acc.clone();
                swar::madd(&mut a, &x, c);
                let expected: Vec<u8> = acc
                    .iter()
                    .zip(&x)
                    .map(|(&s, &t)| s ^ mul_reference(c, t))
                    .collect();
                assert_eq!(a, expected, "madd, c = {c}, len = {len}");
                let mut y = x.clone();
                scale(&mut y, c);
                let expected: Vec<u8> = x.iter().map(|&t| mul_reference(c, t)).collect();
                assert_eq!(y, expected, "scale, c = {c}, len = {len}");
            }
        }
    }
}
