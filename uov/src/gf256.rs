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
//! (available on AArch64 for the tests) multiply without tables instead, eight bytes at a time in
//! a `u64` (`swar`). The paths compute the same bytes (tested). [`MulTable::mul`] itself reads the
//! table in memory and is for public operands only.

use alloc::vec::Vec;

/// $`a \cdot x`$ (multiplication by the generator $`x`$, "xtime").
#[inline(always)]
pub const fn xtime(a: u8) -> u8 {
    (a << 1) ^ (0u8.wrapping_sub(a >> 7) & 0x1b)
}

/// $`a \cdot b`$, constant time (the reference's `gf256_mul`).
#[inline]
pub const fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut r = a & 0u8.wrapping_sub(b & 1);
    let mut i = 1;
    while i < 8 {
        a = xtime(a);
        r ^= a & 0u8.wrapping_sub((b >> i) & 1);
        i += 1;
    }
    r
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
    let h = s >> 8;
    let mut t = h ^ (h << 1);
    t ^= t << 3;
    let g = t >> 8;
    let mut u = g ^ (g << 1);
    u ^= u << 3;
    ((s ^ t ^ u) & 0xff) as u8
}

/// $`a^{-1} = a^{254}`$, with $`0^{-1} = 0`$, constant time: the chain of the package's
/// optimized builds (Fermat), seven squarings and four multiplications.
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
}

/// The field of a parameter set, for the code that serves both: GF(256), or GF(16) with one element
/// a byte ([`crate::gf16`]). The vector code takes the tables of either, and the GF(16) kernels
/// look each byte up once, by itself, as an element is its own low nibble.
pub(crate) trait Field: Copy + core::fmt::Debug + 'static {
    /// Whether the field is GF(16).
    const GF16: bool;
    /// `"GF(256)"` or `"GF(16)"`, for the messages of the tests.
    #[cfg(test)]
    const NAME: &'static str;
    /// $`a \cdot b`$, constant time.
    fn mul(a: u8, b: u8) -> u8;
    /// $`a^{-1}`$, with $`0^{-1} = 0`$, constant time.
    fn inv(a: u8) -> u8;
    /// The table of `c`.
    fn table(c: u8) -> MulTable;
}

/// GF(256), the field of uov-Ip, uov-III and uov-V.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gf256;

/// GF(16), the field of uov-Is, one element a byte.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gf16;

impl Field for Gf256 {
    const GF16: bool = false;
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

/// `x = c · x` in the field `F`, as [`scale`] for GF(256).
#[inline]
pub(crate) fn scale_in<F: Field>(x: &mut [u8], c: u8) {
    #[cfg(feature = "constant-time")]
    if F::GF16 {
        crate::gf16::swar::scale(x, c);
    } else {
        swar::scale(x, c);
    }
    #[cfg(not(feature = "constant-time"))]
    {
        let table = F::table(c);
        for b in x.iter_mut() {
            *b = table.mul(*b);
        }
    }
}

/// `acc += x` (both of the same length).
#[inline]
pub fn add(acc: &mut [u8], x: &[u8]) {
    debug_assert_eq!(acc.len(), x.len());
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= *b;
    }
}

/// `acc += c · x` for the scalar of `table` (both slices of the same length): NEON on AArch64,
/// AVX2 or SSSE3 on x86-64 where the processor has them, the portable path elsewhere.
#[inline]
pub fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
    debug_assert_eq!(acc.len(), x.len());
    Backend::detect().madd_table::<Gf256>(acc, x, table);
}

/// `acc += c · x`. On NEON, AVX2 and SSSE3 the table of `c` is built in registers, as the vector
/// elimination of signing builds it, so that many products by different scalars do not each
/// store a table and load it back.
#[inline]
pub fn madd(acc: &mut [u8], x: &[u8], c: u8) {
    debug_assert_eq!(acc.len(), x.len());
    Backend::detect().madd::<Gf256>(acc, x, c);
}

/// The vector backend of the products, chosen once per operation ([`Backend::detect`]) and
/// passed down, so that the loops of an operation call kernels that run with the widest table
/// lookups of the processor: NEON on AArch64 (part of the target), AVX2 (32 bytes per lookup) or
/// else SSSE3 (16 bytes) on x86-64, detected at run time with the feature `std`, and the portable
/// code otherwise. Each
/// kernel takes a whole sum of products, as the `gf256mat_prod_multab` functions of the package's
/// optimized builds, with its accumulators in registers.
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
}

impl Backend {
    /// The backend of this processor (`has_x86_feature!`), at most the
    /// one that `--cfg quadric_uov_backend` allows: `"portable"` forces the portable code
    /// everywhere, `"ssse3"` keeps x86-64 from AVX2.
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
            let avx2 = !cfg!(any(
                quadric_uov_backend = "portable",
                quadric_uov_backend = "ssse3"
            ));
            let ssse3 = !cfg!(quadric_uov_backend = "portable");
            if let Some(token) = x86::Avx2::detect().filter(|_| avx2) {
                Self::Avx2(token)
            } else if let Some(token) = x86::Ssse3::detect().filter(|_| ssse3) {
                Self::Ssse3(token)
            } else {
                Self::Portable
            }
        }
        #[cfg(not(any(
            all(target_arch = "aarch64", target_feature = "neon"),
            all(target_arch = "x86_64", target_feature = "sse2")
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
        }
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
        }
    }

    /// The tables of `values` in the field `F`, built in vector registers where the backend has
    /// them (as [`Field::table`], without loads at addresses that depend on a value).
    pub(crate) fn tables<F: Field>(self, values: &[u8]) -> Vec<MulTable> {
        match self {
            Self::Portable => values.iter().map(|&c| F::table(c)).collect(),
            // SAFETY (of each call): the token or the target says that the processor has the
            // instructions (AVX2 has SSSE3's).
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            Self::Neon => unsafe { neon::tables::<F>(values) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Ssse3(_) | Self::Avx2(_) => unsafe { x86::tables::<F>(values) },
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
        }
    }
}

/// `x = c · x`: constant time without tables (the private module `swar`), or by table lookups at
/// addresses given by `x` without the feature `constant-time`.
#[inline]
pub fn scale(x: &mut [u8], c: u8) {
    #[cfg(feature = "constant-time")]
    swar::scale(x, c);
    #[cfg(not(feature = "constant-time"))]
    {
        let table = MulTable::new(c);
        for b in x.iter_mut() {
            *b = table.mul(*b);
        }
    }
}

/// Whether `a ≠ 0`, as `0` or `1`, constant time.
#[inline(always)]
pub const fn is_nonzero(a: u8) -> u8 {
    ((0u16.wrapping_sub(a as u16)) >> 8) as u8 & 1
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
    /// `x = c · x` in the field `F`.
    fn scale<F: Field>(self, x: &mut [u8], c: u8);
    /// `acc += c · x` in the field `F`.
    fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8);
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) use neon::Neon;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub(crate) use x86::{Avx2, Ssse3};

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

    /// `xtime` on each of the eight bytes of `v` (`0x1b · 1` stays inside its byte).
    #[inline(always)]
    fn xtime8(v: u64) -> u64 {
        ((v & LOW7) << 1) ^ (((v >> 7) & ONES) * 0x1b)
    }

    /// The masks `0 − c_i` of the bits `c_i` of `c`, computed once per vector and passed through
    /// an optimization barrier. Without it LLVM knows each mask to be 0 or all ones, turns
    /// `v & mask` into a select, and on x86-64 turned the select of bit 7 into a branch that
    /// skips the last doubling (rustc 1.100, LLVM 23), so that the time depended on the scalar.
    #[inline(always)]
    pub(super) fn masks(c: u8) -> [u64; 8] {
        core::hint::black_box(core::array::from_fn(|i| {
            0u64.wrapping_sub(u64::from((c >> i) & 1))
        }))
    }

    /// `c` times each of the eight bytes of `v`, for the masks `m` of `c` ([`masks`]).
    #[inline(always)]
    pub(super) fn mul8(v: u64, m: &[u64; 8]) -> u64 {
        let mut v = v;
        let mut r = v & m[0];
        let mut i = 1;
        while i < 8 {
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
    pub(super) fn madd(acc: &mut [u8], x: &[u8], c: u8) {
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
    pub(super) fn scale(x: &mut [u8], c: u8) {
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
        if F::GF16 {
            crate::gf16::swar::madd(acc, x, table.scalar());
        } else {
            super::swar::madd(acc, x, table.scalar());
        }
        #[cfg(not(feature = "constant-time"))]
        for (a, &b) in acc.iter_mut().zip(x) {
            *a ^= table.mul(b);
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
/// `xor`, `and`, `nibbles` (the low and the high nibble of each byte), `lookup` (the products of
/// the bytes whose nibbles are given, by a table), `lookup1` (the products of bytes below 16, each
/// its own low nibble, by the low half of a table: the GF(16) path), `table` (a [`MulTable`] in
/// registers) and `multab_of` (the table of a scalar of `F` built in registers).
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
macro_rules! dot_kernels {
    ($feature:literal) => {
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
            debug_assert!(TABLES || G == 1);
            let src = &src[off..];
            // the entries i with i·stride + W·V ≤ src.len(), whose loads stay inside `src`
            let direct = src
                .len()
                .checked_sub(W * V)
                .map_or(0, |r| (r / stride + 1).min(count));
            let tab: [&[MulTable]; G] = core::array::from_fn(|g| {
                if TABLES {
                    &tables[g * tstride..][..count]
                } else {
                    &[][..]
                }
            });
            let sc = if TABLES { &[][..] } else { &scalars[..count] };
            let mut sum = [[zero(); V]; G];
            let mut ptr = src.as_ptr();
            for i in 0..direct {
                // SAFETY: the loads of entry i < direct read src[i·stride..][..W·V], inside
                // `src` by the choice of `direct`.
                unsafe { step::<V, G, TABLES, F>(&mut sum, ptr, &tab, sc, i) };
                ptr = ptr.wrapping_add(stride);
            }
            let mut padded = [0u8; W * MAX_VECTORS];
            for i in direct..count {
                padded[..bl].copy_from_slice(&src[i * stride..][..bl]);
                // SAFETY: `padded` holds W·MAX_VECTORS ≥ W·V bytes.
                unsafe { step::<V, G, TABLES, F>(&mut sum, padded.as_ptr(), &tab, sc, i) };
            }
            for (g, s) in sum.iter().enumerate() {
                let a = &mut acc[g * len + off..][..bl];
                for (v, x) in s.iter().enumerate() {
                    if W * (v + 1) <= bl {
                        // SAFETY: a whole vector inside `a`.
                        unsafe {
                            let p = a.as_mut_ptr().add(W * v);
                            store(p, xor(load(p), *x));
                        }
                    } else {
                        let mut out = [0u8; W];
                        // SAFETY: `out` has W bytes.
                        unsafe { store(out.as_mut_ptr(), *x) };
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
        /// input shorter than a vector through zero-padded copies.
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
            let (tl, th) = if TABLES { table(t) } else { multab_of::<F>(c) };
            if n >= W {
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

        /// The products of the bytes of `x` by the table `(tl, th)` of a scalar of `F`: by the
        /// two nibbles of each byte, or over GF(16), where a byte is an element below 16, by the
        /// byte itself in the low half.
        #[inline]
        #[target_feature(enable = $feature)]
        fn product<F: Field>(tl: Vector, th: Vector, x: Vector) -> Vector {
            if F::GF16 {
                lookup1(tl, x)
            } else {
                let (lo, hi) = nibbles(x);
                lookup(tl, th, lo, hi)
            }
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

        /// The products of one entry at `ptr` (`V` vectors) added to the `G` sums: with one sum,
        /// vector by vector, and with several, the nibbles of every vector first, shared by the
        /// sums (over GF(16) the vectors themselves, an element being its own low nibble).
        ///
        /// # Safety
        /// The processor has the backend's instructions, `ptr` is valid for reads of `W·V`
        /// bytes, and `i` is below the lengths of the slices of `tab` (`TABLES`) or of `sc`.
        #[inline]
        #[target_feature(enable = $feature)]
        unsafe fn step<const V: usize, const G: usize, const TABLES: bool, F: Field>(
            sum: &mut [[Vector; V]; G],
            ptr: *const u8,
            tab: &[&[MulTable]; G],
            sc: &[u8],
            i: usize,
        ) {
            if G == 1 {
                let (tl, th) = if TABLES {
                    table(&tab[0][i])
                } else {
                    multab_of::<F>(sc[i])
                };
                for (v, s) in sum[0].iter_mut().enumerate() {
                    // SAFETY: W·v + W ≤ W·V, inside what `ptr` is valid for.
                    let x = unsafe { load(ptr.add(W * v)) };
                    *s = xor(*s, product::<F>(tl, th, x));
                }
            } else {
                let mut lo = [zero(); V];
                let mut hi = [zero(); V];
                for v in 0..V {
                    // SAFETY: as above.
                    let x = unsafe { load(ptr.add(W * v)) };
                    if F::GF16 {
                        lo[v] = x;
                    } else {
                        (lo[v], hi[v]) = nibbles(x);
                    }
                }
                for (s, t) in sum.iter_mut().zip(tab) {
                    let (tl, th) = table(&t[i]);
                    for v in 0..V {
                        let product = if F::GF16 {
                            lookup1(tl, lo[v])
                        } else {
                            lookup(tl, th, lo[v], hi[v])
                        };
                        s[v] = xor(s[v], product);
                    }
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
        __m128i, __m256i, _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_loadu_si128,
        _mm_set1_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi16, _mm_srli_epi16,
        _mm_storeu_si128, _mm_xor_si128, _mm256_and_si256, _mm256_broadcastsi128_si256,
        _mm256_loadu_si256, _mm256_set1_epi8, _mm256_shuffle_epi8, _mm256_srli_epi16,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    use alloc::vec::Vec;

    use super::{Field, MulTable, REDUCE, Rows};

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
        let nibble = _mm_set1_epi8(0x0f);
        let c0 = _mm_set1_epi8(c as i8);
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

    /// The table of the GF(16) element `c` in registers, as [`crate::gf16::table`]: `lo` from the
    /// multiples `c·xᵇ`, `b < 4` (`gf16::xtime`, without branches), each in the lanes whose index
    /// has bit `b`, and `hi` zero.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn multab16(c: u8) -> (__m128i, __m128i) {
        let c0 = c & 0x0f;
        let c1 = crate::gf16::xtime(c0);
        let c2 = crate::gf16::xtime(c1);
        let c3 = crate::gf16::xtime(c2);
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (b0, b1, b2, b3) = unsafe {
            (
                _mm_loadu_si128(BITS[0].as_ptr().cast()),
                _mm_loadu_si128(BITS[1].as_ptr().cast()),
                _mm_loadu_si128(BITS[2].as_ptr().cast()),
                _mm_loadu_si128(BITS[3].as_ptr().cast()),
            )
        };
        let lo = _mm_xor_si128(
            _mm_xor_si128(
                _mm_and_si128(b0, _mm_set1_epi8(c0 as i8)),
                _mm_and_si128(b1, _mm_set1_epi8(c1 as i8)),
            ),
            _mm_xor_si128(
                _mm_and_si128(b2, _mm_set1_epi8(c2 as i8)),
                _mm_and_si128(b3, _mm_set1_epi8(c3 as i8)),
            ),
        );
        (lo, _mm_setzero_si128())
    }

    /// The table of `c` in the field `F`, built in registers.
    #[inline]
    #[target_feature(enable = "ssse3")]
    pub(super) fn multab_of<F: Field>(c: u8) -> (__m128i, __m128i) {
        if F::GF16 { multab16(c) } else { multab(c) }
    }

    /// `c · x` for the sixteen bytes of `x` and the table `(lo, hi)` of `c` in the field `F`:
    /// over GF(16) one lookup of each byte, an element below 16.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn product_of<F: Field>(lo: __m128i, hi: __m128i, nibble: __m128i, x: __m128i) -> __m128i {
        if F::GF16 {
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

    /// [`Rows::scale`].
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn scale<F: Field>(x: &mut [u8], c: u8) {
        debug_assert!(x.len().is_multiple_of(16));
        let (lo, hi) = multab_of::<F>(c);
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
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            unsafe { xor_masked(dst, src, mask) }
        }

        #[inline(always)]
        fn scale<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale::<F>(x, c) }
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
        if F::GF16 {
            _mm256_shuffle_epi8(lo, x)
        } else {
            product256(lo, hi, nibble, x)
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

        dot_kernels!("ssse3");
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

        dot_kernels!("avx2");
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
        xor_masked(d16, s16, mask);
    }

    /// [`Rows::scale`] with AVX2.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn scale256<F: Field>(x: &mut [u8], c: u8) {
        debug_assert!(x.len().is_multiple_of(16));
        let (lo, hi) = multab_of::<F>(c);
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
        for d in x16.as_chunks_mut::<16>().0 {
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
        for (d, s) in a16
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(x16.as_chunks::<16>().0)
        {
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
        #[inline(always)]
        fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8) {
            unsafe { xor_masked256(dst, src, mask) }
        }

        #[inline(always)]
        fn scale<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale256::<F>(x, c) }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd256::<F>(acc, x, c) }
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vmulq_p8, vqtbl1q_u8,
        vreinterpretq_p8_u8, vreinterpretq_u8_p8, vshlq_n_u8, vshrq_n_u8, vst1q_u8,
    };

    use alloc::vec::Vec;

    use super::{Field, MulTable, REDUCE, Rows};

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
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (index, reduce) = unsafe { (vld1q_u8(INDEX.as_ptr()), vld1q_u8(REDUCE.as_ptr())) };
        let a = vdupq_n_u8(c);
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

    /// `REDUCE16[k] = k·x⁴` modulo x⁴ + x + 1, `k < 16`: the reduction of the bits from `x⁴` on
    /// of a carry-less product of two elements of GF(16), which reach `x⁶`.
    static REDUCE16: [u8; 16] = {
        let mut t = [0u8; 16];
        let mut k = 0;
        while k < 16 {
            t[k] = crate::gf16::mul(k as u8, 3);
            k += 1;
        }
        t
    };

    /// The table of the GF(16) element `c` in registers, as [`crate::gf16::table`]: the carry-less
    /// products `c·i` by `PMUL`, their bits from `x⁴` on reduced by `REDUCE16` (`TBL`), and `hi`
    /// zero.
    #[inline]
    #[target_feature(enable = "neon")]
    fn multab16(c: u8) -> (uint8x16_t, uint8x16_t) {
        // SAFETY: the loads read the static tables of sixteen bytes.
        let (index, reduce) = unsafe { (vld1q_u8(INDEX.as_ptr()), vld1q_u8(REDUCE16.as_ptr())) };
        let product = vreinterpretq_u8_p8(vmulq_p8(
            vreinterpretq_p8_u8(vdupq_n_u8(c & 0x0f)),
            vreinterpretq_p8_u8(index),
        ));
        let lo = veorq_u8(
            vandq_u8(product, vdupq_n_u8(0x0f)),
            vqtbl1q_u8(reduce, vshrq_n_u8::<4>(product)),
        );
        (lo, vdupq_n_u8(0))
    }

    /// The table of `c` in the field `F`, built in registers.
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) fn multab_of<F: Field>(c: u8) -> (uint8x16_t, uint8x16_t) {
        if F::GF16 { multab16(c) } else { multab(c) }
    }

    /// `c · x` for the sixteen bytes of `x` and the table `(lo, hi)` of `c` in the field `F`:
    /// over GF(16) one lookup of each byte, an element below 16.
    #[inline]
    #[target_feature(enable = "neon")]
    fn product_of<F: Field>(lo: uint8x16_t, hi: uint8x16_t, x: uint8x16_t) -> uint8x16_t {
        if F::GF16 {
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

    /// [`Rows::scale`].
    #[inline]
    #[target_feature(enable = "neon")]
    fn scale<F: Field>(x: &mut [u8], c: u8) {
        debug_assert!(x.len().is_multiple_of(16));
        let (lo, hi) = multab_of::<F>(c);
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
        fn scale<F: Field>(self, x: &mut [u8], c: u8) {
            unsafe { scale::<F>(x, c) }
        }

        #[inline(always)]
        fn madd<F: Field>(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd::<F>(acc, x, c) }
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

    /// The schoolbook product of the field `F`.
    fn reference<F: Field>(a: u8, b: u8) -> u8 {
        if F::GF16 {
            mul16_reference(a, b)
        } else {
            mul_reference(a, b)
        }
    }

    /// A random element of the field `F`.
    fn element<F: Field>(rng: &mut StdRng) -> u8 {
        if F::GF16 {
            rng.random_range(0..16)
        } else {
            rng.random()
        }
    }

    /// Every element of the field `F`.
    fn elements<F: Field>() -> Vec<u8> {
        if F::GF16 {
            (0..16).collect()
        } else {
            (0..=255).collect()
        }
    }

    #[test]
    fn multiplication_matches_schoolbook_on_every_pair() {
        for a in 0..=255u8 {
            let table = MulTable::new(a);
            for b in 0..=255u8 {
                let expected = mul_reference(a, b);
                assert_eq!(mul(a, b), expected, "{a} * {b}");
                assert_eq!(table.mul(b), expected, "{a} * {b} by table");
            }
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
                assert_eq!(b.tables::<F>(&all), expected, "{b:?} ({field})");
            }
        }
        for a in 0..=255u8 {
            assert_eq!(square(a), mul_reference(a, a), "{a}²");
        }
        check::<Gf256>();
        check::<Gf16>();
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

    /// The sums of products of every backend agree with the portable ones, with tables and with
    /// scalars, in both fields, for every width up to 300 (every block size and tail of the vector
    /// backends, and several blocks), rows of entries (`stride` the width) and rows of longer
    /// rows, and several counts (with AddressSanitizer, also that no load leaves the source, as
    /// 0.2.0 and 0.2.1 read up to 14 bytes past the entries for m < 15).
    #[test]
    fn dot_paths_agree() {
        fn check<F: Field>(rng: &mut StdRng) {
            let field = F::NAME;
            for len in 1..=300 {
                for count in [1, 2, 3, 7, 20] {
                    for extra in [0, 5, 64] {
                        let stride = len + extra;
                        let scalars: Vec<u8> = (0..count).map(|_| element::<F>(rng)).collect();
                        let tables: Vec<MulTable> = scalars.iter().map(|&c| F::table(c)).collect();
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
    }

    /// Several outputs over the same entries ([`Backend::dot_multi`]) against the sums one by one,
    /// in both fields, for the widths of the outputs of the parameter sets and the groups of one
    /// to nine outputs.
    #[test]
    fn dot_multi_agrees_with_single_sums() {
        fn check<F: Field>(rng: &mut StdRng) {
            let field = F::NAME;
            for len in [1, 16, 31, 45, 64, 72, 96, 100] {
                for outputs in 1..=9 {
                    let count = 11;
                    let stride = len + 3;
                    let tstride = count + 2;
                    let src: Vec<u8> = (0..(count - 1) * stride + len)
                        .map(|_| element::<F>(rng))
                        .collect();
                    let tables: Vec<MulTable> = (0..(outputs - 1) * tstride + count)
                        .map(|_| F::table(element::<F>(rng)))
                        .collect();
                    let accs: Vec<u8> = (0..outputs * len).map(|_| element::<F>(rng)).collect();
                    let mut expected = accs.clone();
                    for (o, acc) in expected.chunks_exact_mut(len).enumerate() {
                        portable::dot_in::<F>(acc, &src, stride, &tables[o * tstride..][..count]);
                    }
                    for b in Backend::all() {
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
                    let mut y = x.clone();
                    rows.scale::<F>(&mut y, c);
                    let scaled: Vec<u8> = x.iter().map(|&t| reference::<F>(c, t)).collect();
                    assert_eq!(y, scaled, "{name} {field} scale, len {len}, c {c}");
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
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(token) = x86::Ssse3::detect() {
                check::<_, Gf256>(token, "SSSE3");
                check::<_, Gf16>(token, "SSSE3");
            }
            if let Some(token) = x86::Avx2::detect() {
                check::<_, Gf256>(token, "AVX2");
                check::<_, Gf16>(token, "AVX2");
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
