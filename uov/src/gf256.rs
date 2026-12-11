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
    let first = !z & z.wrapping_add(1);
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
        if F::PACKED {
            crate::gf16::swar::madd_packed(acc, x, table.scalar());
        } else if F::GF16 {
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
            if F::ONE_LOOKUP {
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
                    if F::ONE_LOOKUP {
                        lo[v] = x;
                    } else {
                        (lo[v], hi[v]) = nibbles(x);
                    }
                }
                for (s, t) in sum.iter_mut().zip(tab) {
                    let (tl, th) = table(&t[i]);
                    for v in 0..V {
                        let product = if F::ONE_LOOKUP {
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
        __m128i, __m256i, _mm_add_epi8, _mm_adds_epu8, _mm_and_si128, _mm_cmpeq_epi8,
        _mm_cmpgt_epi8, _mm_loadu_si128, _mm_min_epu8, _mm_movemask_epi8, _mm_or_si128,
        _mm_set1_epi8, _mm_set1_epi64x, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi16,
        _mm_srli_epi16, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8, _mm_unpackhi_epi16,
        _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi8, _mm_unpacklo_epi16,
        _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_adds_epu8, _mm256_and_si256,
        _mm256_broadcastsi128_si256, _mm256_cmpgt_epi8, _mm256_loadu_si256, _mm256_min_epu8,
        _mm256_set1_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi16,
        _mm256_srli_epi16, _mm256_storeu_si256, _mm256_sub_epi8, _mm256_xor_si256,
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
        check::<Gf16Packed>();
        // the packed table of every scalar gives the packed products of every byte
        for a in 0..16u8 {
            let table = Gf16Packed::table(a);
            for b in 0..=255u8 {
                assert_eq!(
                    table.mul(b),
                    reference::<Gf16Packed>(a, b),
                    "{a} * {b:#04x} packed"
                );
            }
        }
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
                        let scalars: Vec<u8> = (0..count).map(|_| scalar::<F>(rng)).collect();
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
        check::<Gf16Packed>(&mut rng);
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
                        .map(|_| F::table(scalar::<F>(rng)))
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
