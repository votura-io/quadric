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

/// `acc += x` (both of the same length).
#[inline]
pub fn add(acc: &mut [u8], x: &[u8]) {
    debug_assert_eq!(acc.len(), x.len());
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= *b;
    }
}

/// `acc += c · x` for the scalar of `table` (both slices of the same length): NEON on AArch64,
/// SSSE3 on x86-64 where the processor has it, the portable path elsewhere.
#[inline]
pub fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
    debug_assert_eq!(acc.len(), x.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is part of the target (checked by the cfg above).
        unsafe { neon::madd_table(acc, x, table) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if x86::available() {
            // SAFETY: SSSE3 was detected.
            unsafe { x86::madd_table(acc, x, table) }
        } else {
            portable::madd_table(acc, x, table)
        }
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        portable::madd_table(acc, x, table)
    }
}

/// `acc += c · x`. On NEON and SSSE3 the table of `c` is built in registers, as the vector
/// elimination of signing builds it, so that many products by different scalars do not each
/// store a table and load it back.
#[inline]
pub fn madd(acc: &mut [u8], x: &[u8], c: u8) {
    debug_assert_eq!(acc.len(), x.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is part of the target (checked by the cfg above).
        unsafe { neon::madd_scalar(acc, x, c) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if x86::available() {
            // SAFETY: SSSE3 was detected.
            unsafe { x86::madd_scalar(acc, x, c) }
        } else {
            portable::madd_table(acc, x, &MulTable::new(c))
        }
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
    )))]
    {
        portable::madd_table(acc, x, &MulTable::new(c))
    }
}

/// `acc += Σ_i c_i · e_i` for the consecutive entries `e_i = entries[i·m..(i + 1)·m]`,
/// `m = acc.len()`, and the scalars `c_i` of `tables[i]` (`entries.len() = m · tables.len()`).
/// The row-times-vector product of the public map.
#[inline]
pub fn dot_entries(acc: &mut [u8], entries: &[u8], tables: &[MulTable]) {
    debug_assert_eq!(entries.len(), acc.len() * tables.len());
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        if acc.len() <= neon::MAX_DOT {
            // SAFETY: NEON is part of the target (checked by the cfg above).
            unsafe { neon::dot_entries(acc, entries, tables) };
            return;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if acc.len() <= x86::MAX_DOT && x86::available() {
            // SAFETY: SSSE3 was detected.
            unsafe { x86::dot_entries(acc, entries, tables) };
            return;
        }
    }
    portable::dot_entries(acc, entries, tables);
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
        target_arch = "x86_64"
    )),
    allow(dead_code)
)]
pub(crate) trait Rows: Copy {
    /// `dst ^= src & mask` for a mask of `0` or `0xff`.
    fn xor_masked(self, dst: &mut [u8], src: &[u8], mask: u8);
    /// `x = c · x`.
    fn scale(self, x: &mut [u8], c: u8);
    /// `acc += c · x`.
    fn madd(self, acc: &mut [u8], x: &[u8], c: u8);
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) use neon::Neon;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86::Ssse3;

/// `REDUCE[k] = k·x⁸`, `k < 16`: the reduction of the bits `x⁸` to `x¹¹` of a product (the
/// package's `__gf256_bit8_11_reduce`).
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "neon"),
        target_arch = "x86_64"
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
    use super::MulTable;

    /// `acc += c · x`.
    #[inline]
    pub fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
        #[cfg(feature = "constant-time")]
        super::swar::madd(acc, x, table.scalar());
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
}

/// The vector operations with SSSE3 on x86-64, as those of `neon` with `PSHUFB` for `TBL`: two
/// lookups in registers per sixteen bytes, by the low and the high nibble of each byte, so that
/// no branch and no memory address depends on the data. SSSE3 is in every x86-64 processor since
/// 2006 but not in the baseline target, so it is detected at run time unless the target has it.
#[cfg(target_arch = "x86_64")]
mod x86 {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi8, _mm_and_si128, _mm_cmpgt_epi8, _mm_loadu_si128, _mm_set1_epi8,
        _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi16, _mm_srli_epi16, _mm_storeu_si128,
        _mm_xor_si128,
    };

    use super::{MulTable, REDUCE, Rows};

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
    fn scale(x: &mut [u8], c: u8) {
        debug_assert!(x.len().is_multiple_of(16));
        let (lo, hi) = multab(c);
        let nibble = _mm_set1_epi8(0x0f);
        for d in x.as_chunks_mut::<16>().0 {
            // SAFETY: one chunk of sixteen bytes.
            unsafe {
                let v = product(lo, hi, nibble, _mm_loadu_si128(d.as_ptr().cast()));
                _mm_storeu_si128(d.as_mut_ptr().cast(), v);
            }
        }
    }

    /// [`Rows::madd`].
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn madd(acc: &mut [u8], x: &[u8], c: u8) {
        debug_assert!(acc.len() == x.len() && acc.len().is_multiple_of(16));
        let (lo, hi) = multab(c);
        let nibble = _mm_set1_epi8(0x0f);
        for (d, s) in acc
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(x.as_chunks::<16>().0)
        {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let p = product(lo, hi, nibble, _mm_loadu_si128(s.as_ptr().cast()));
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
        fn scale(self, x: &mut [u8], c: u8) {
            unsafe { scale(x, c) }
        }

        #[inline(always)]
        fn madd(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd(acc, x, c) }
        }
    }

    /// The table of `c` as [`multab`] builds it, for the tests.
    #[cfg(test)]
    pub(super) fn multab_bytes(_: Ssse3, c: u8) -> ([u8; 16], [u8; 16]) {
        let (mut l, mut h) = ([0u8; 16], [0u8; 16]);
        // SAFETY: the token, and two stores of sixteen bytes into arrays of sixteen.
        unsafe {
            let (lo, hi) = multab(c);
            _mm_storeu_si128(l.as_mut_ptr().cast(), lo);
            _mm_storeu_si128(h.as_mut_ptr().cast(), hi);
        }
        (l, h)
    }

    /// Whether SSSE3 is available (std caches the detection).
    #[inline]
    pub(super) fn available() -> bool {
        cfg!(target_feature = "ssse3") || std::arch::is_x86_feature_detected!("ssse3")
    }

    /// Sixteen zero bytes then sixteen `0xff`: the 16 bytes at offset `t` select the last `t`
    /// lanes of a vector.
    static TAIL_MASKS: [u8; 32] = {
        let mut m = [0u8; 32];
        let mut i = 16;
        while i < 32 {
            m[i] = 0xff;
            i += 1;
        }
        m
    };

    /// `c · x` for the sixteen bytes of `x` and the halves `lo`, `hi` of the table of `c`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    fn product(lo: __m128i, hi: __m128i, nibble: __m128i, x: __m128i) -> __m128i {
        let low = _mm_and_si128(x, nibble);
        let high = _mm_and_si128(_mm_srli_epi16::<4>(x), nibble);
        _mm_xor_si128(_mm_shuffle_epi8(lo, low), _mm_shuffle_epi8(hi, high))
    }

    /// `acc += c · x`, sixteen bytes per step. A tail of `t < 16` bytes after at least one full
    /// step is one more step on the LAST sixteen bytes, its product masked to its last `t` lanes,
    /// so that no byte is added twice. Shorter inputs take the portable path.
    ///
    /// # Safety
    /// SSSE3 must be available.
    #[inline]
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
        let n = acc.len().min(x.len());
        if n < 16 {
            super::portable::madd_table(&mut acc[..n], &x[..n], table);
            return;
        }
        // SAFETY: the table has two halves of 16 bytes, and n ≥ 16.
        unsafe {
            let lo = _mm_loadu_si128(table.lo.as_ptr().cast());
            let hi = _mm_loadu_si128(table.hi.as_ptr().cast());
            madd_regs(&mut acc[..n], &x[..n], lo, hi);
        }
    }

    /// `acc += c · x` as [`madd_table`], with the table of `c` built in registers.
    ///
    /// # Safety
    /// SSSE3 must be available.
    #[inline]
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn madd_scalar(acc: &mut [u8], x: &[u8], c: u8) {
        let n = acc.len().min(x.len());
        if n < 16 {
            super::portable::madd_table(&mut acc[..n], &x[..n], &MulTable::new(c));
            return;
        }
        let (lo, hi) = multab(c);
        // SAFETY: n ≥ 16.
        unsafe { madd_regs(&mut acc[..n], &x[..n], lo, hi) };
    }

    /// `acc += c · x` for the table `(lo, hi)` of `c`, sixteen bytes per step, the tail as in
    /// [`madd_table`].
    ///
    /// # Safety
    /// SSSE3 must be available, and `acc` and `x` have the same length, at least 16.
    #[inline]
    #[target_feature(enable = "ssse3")]
    unsafe fn madd_regs(acc: &mut [u8], x: &[u8], lo: __m128i, hi: __m128i) {
        let n = acc.len();
        debug_assert!(n >= 16 && x.len() == n);
        let chunks = n / 16;
        let tail = n % 16;
        // SAFETY: every load and store stays inside `acc` and `x` (n ≥ 16), and
        // `TAIL_MASKS[tail..tail + 16]` is in bounds for tail < 16. Unaligned loads and stores
        // have no alignment requirement.
        unsafe {
            let nibble = _mm_set1_epi8(0x0f);
            for i in 0..chunks {
                let xv = _mm_loadu_si128(x.as_ptr().add(16 * i).cast());
                let av = _mm_loadu_si128(acc.as_ptr().add(16 * i).cast());
                let r = _mm_xor_si128(av, product(lo, hi, nibble, xv));
                _mm_storeu_si128(acc.as_mut_ptr().add(16 * i).cast(), r);
            }
            if tail != 0 {
                let start = n - 16;
                let mask = _mm_loadu_si128(TAIL_MASKS.as_ptr().add(tail).cast());
                let xv = _mm_loadu_si128(x.as_ptr().add(start).cast());
                let av = _mm_loadu_si128(acc.as_ptr().add(start).cast());
                let p = _mm_and_si128(product(lo, hi, nibble, xv), mask);
                _mm_storeu_si128(acc.as_mut_ptr().add(start).cast(), _mm_xor_si128(av, p));
            }
        }
    }

    /// The largest entry width of [`dot_entries`] (uov-V has m = 96).
    pub(super) const MAX_DOT: usize = 96;

    /// `acc += Σ_i c_i · e_i` with the accumulator in up to six vector registers, as
    /// `neon::dot_entries`: an entry is read in place only if its loads stay inside `entries`,
    /// and from a zero-padded copy otherwise.
    ///
    /// # Safety
    /// SSSE3 must be available, and `acc.len() ≤ MAX_DOT`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn dot_entries(acc: &mut [u8], entries: &[u8], tables: &[MulTable]) {
        // SAFETY (of each call): SSSE3 is available, and each kernel gets its own ⌈m/16⌉
        unsafe {
            match acc.len().div_ceil(16) {
                0 => {}
                1 => dot_entries_in::<1>(acc, entries, tables),
                2 => dot_entries_in::<2>(acc, entries, tables),
                3 => dot_entries_in::<3>(acc, entries, tables),
                4 => dot_entries_in::<4>(acc, entries, tables),
                5 => dot_entries_in::<5>(acc, entries, tables),
                6 => dot_entries_in::<6>(acc, entries, tables),
                _ => super::portable::dot_entries(acc, entries, tables),
            }
        }
    }

    /// [`dot_entries`] with its `V = ⌈m/16⌉` vectors known at compile time, so that the
    /// accumulators stay in registers (as `neon::dot_entries_in`).
    ///
    /// # Safety
    /// SSSE3 must be available, and `V = ⌈acc.len()/16⌉ ≥ 1`.
    #[inline]
    #[target_feature(enable = "ssse3")]
    unsafe fn dot_entries_in<const V: usize>(acc: &mut [u8], entries: &[u8], tables: &[MulTable]) {
        let m = acc.len();
        debug_assert_eq!(m.div_ceil(16), V);
        let count = tables.len().min(entries.len() / m);
        if count == 0 {
            return;
        }
        // the entries i with i·m + 16·V ≤ entries.len(), whose loads stay inside `entries`
        let direct = entries
            .len()
            .checked_sub(16 * V)
            .map_or(0, |r| (r / m + 1).min(count));
        // SAFETY: the loads of entry i < direct read entries[i·m .. i·m + 16·V], inside `entries`
        // by the choice of `direct`. The other entries are read from `padded`, which has room for
        // V loads (16·V ≤ MAX_DOT as V ≤ 6), and `out` has room for their stores. Unaligned loads
        // and stores have no alignment requirement.
        unsafe {
            let nibble = _mm_set1_epi8(0x0f);
            let mut sum = [_mm_setzero_si128(); V];
            let mut padded = [0u8; MAX_DOT];
            for (i, table) in tables.iter().enumerate().take(count) {
                let ptr = if i < direct {
                    entries.as_ptr().add(i * m)
                } else {
                    padded[..m].copy_from_slice(&entries[i * m..(i + 1) * m]);
                    padded.as_ptr()
                };
                let lo = _mm_loadu_si128(table.lo.as_ptr().cast());
                let hi = _mm_loadu_si128(table.hi.as_ptr().cast());
                for (v, s) in sum.iter_mut().enumerate() {
                    let xv = _mm_loadu_si128(ptr.add(16 * v).cast());
                    *s = _mm_xor_si128(*s, product(lo, hi, nibble, xv));
                }
            }
            let mut out = [0u8; MAX_DOT];
            for (v, s) in sum.iter().enumerate() {
                _mm_storeu_si128(out.as_mut_ptr().add(16 * v).cast(), *s);
            }
            for (a, o) in acc.iter_mut().zip(&out[..m]) {
                *a ^= o;
            }
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use core::arch::aarch64::{
        uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vmulq_p8, vqtbl1q_u8,
        vreinterpretq_p8_u8, vreinterpretq_u8_p8, vshlq_n_u8, vshrq_n_u8, vst1q_u8,
    };

    use super::{MulTable, REDUCE, Rows};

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
    fn scale(x: &mut [u8], c: u8) {
        debug_assert!(x.len().is_multiple_of(16));
        let (lo, hi) = multab(c);
        for d in x.as_chunks_mut::<16>().0 {
            // SAFETY: one chunk of sixteen bytes.
            unsafe { vst1q_u8(d.as_mut_ptr(), product(lo, hi, vld1q_u8(d.as_ptr()))) };
        }
    }

    /// [`Rows::madd`].
    #[inline]
    #[target_feature(enable = "neon")]
    fn madd(acc: &mut [u8], x: &[u8], c: u8) {
        debug_assert!(acc.len() == x.len() && acc.len().is_multiple_of(16));
        let (lo, hi) = multab(c);
        for (d, s) in acc
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(x.as_chunks::<16>().0)
        {
            // SAFETY: one chunk of sixteen bytes each.
            unsafe {
                let v = veorq_u8(vld1q_u8(d.as_ptr()), product(lo, hi, vld1q_u8(s.as_ptr())));
                vst1q_u8(d.as_mut_ptr(), v);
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
        fn scale(self, x: &mut [u8], c: u8) {
            unsafe { scale(x, c) }
        }

        #[inline(always)]
        fn madd(self, acc: &mut [u8], x: &[u8], c: u8) {
            unsafe { madd(acc, x, c) }
        }
    }

    /// The table of `c` as [`multab`] builds it, for the tests.
    #[cfg(test)]
    pub(super) fn multab_bytes(c: u8) -> ([u8; 16], [u8; 16]) {
        let (mut l, mut h) = ([0u8; 16], [0u8; 16]);
        // SAFETY: NEON is part of the target, and two stores of sixteen bytes into arrays of
        // sixteen.
        unsafe {
            let (lo, hi) = multab(c);
            vst1q_u8(l.as_mut_ptr(), lo);
            vst1q_u8(h.as_mut_ptr(), hi);
        }
        (l, h)
    }

    /// Sixteen zero bytes then sixteen `0xff`: the 16 bytes at offset `t` select the last `t`
    /// lanes of a vector.
    static TAIL_MASKS: [u8; 32] = {
        let mut m = [0u8; 32];
        let mut i = 16;
        while i < 32 {
            m[i] = 0xff;
            i += 1;
        }
        m
    };

    /// `acc += c · x`, sixteen bytes per step with two `TBL` lookups. A tail of `t < 16` bytes
    /// after at least one full step is handled by one more step on the LAST sixteen bytes, whose
    /// product is masked to its last `t` lanes, so that no byte is added twice. Shorter inputs take
    /// the portable path.
    ///
    /// # Safety
    /// NEON must be available (it is part of every AArch64 target this module is compiled for).
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn madd_table(acc: &mut [u8], x: &[u8], table: &MulTable) {
        let n = acc.len().min(x.len());
        if n < 16 {
            // too short for one vector: the portable product (without tables, with the feature
            // `constant-time`)
            super::portable::madd_table(&mut acc[..n], &x[..n], table);
            return;
        }
        // SAFETY: the table is 32 aligned bytes, and n ≥ 16.
        unsafe {
            let lo = vld1q_u8(table.lo.as_ptr());
            let hi = vld1q_u8(table.hi.as_ptr());
            madd_regs(&mut acc[..n], &x[..n], lo, hi);
        }
    }

    /// `acc += c · x` as [`madd_table`], with the table of `c` built in registers.
    ///
    /// # Safety
    /// NEON must be available.
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn madd_scalar(acc: &mut [u8], x: &[u8], c: u8) {
        let n = acc.len().min(x.len());
        if n < 16 {
            super::portable::madd_table(&mut acc[..n], &x[..n], &MulTable::new(c));
            return;
        }
        let (lo, hi) = multab(c);
        // SAFETY: n ≥ 16.
        unsafe { madd_regs(&mut acc[..n], &x[..n], lo, hi) };
    }

    /// `acc += c · x` for the table `(lo, hi)` of `c`, sixteen bytes per step, the tail as in
    /// [`madd_table`].
    ///
    /// # Safety
    /// NEON must be available, and `acc` and `x` have the same length, at least 16.
    #[inline]
    #[target_feature(enable = "neon")]
    unsafe fn madd_regs(acc: &mut [u8], x: &[u8], lo: uint8x16_t, hi: uint8x16_t) {
        let n = acc.len();
        debug_assert!(n >= 16 && x.len() == n);
        let chunks = n / 16;
        let tail = n % 16;
        // SAFETY: every pointer below stays inside `acc` and `x` (n ≥ 16), and
        // `TAIL_MASKS[tail..tail + 16]` is in bounds for tail < 16.
        unsafe {
            let nibble = vdupq_n_u8(0x0f);
            let product = |xv| {
                veorq_u8(
                    vqtbl1q_u8(lo, vandq_u8(xv, nibble)),
                    vqtbl1q_u8(hi, vshrq_n_u8::<4>(xv)),
                )
            };
            for i in 0..chunks {
                let xv = vld1q_u8(x.as_ptr().add(16 * i));
                let av = vld1q_u8(acc.as_ptr().add(16 * i));
                vst1q_u8(acc.as_mut_ptr().add(16 * i), veorq_u8(av, product(xv)));
            }
            if tail != 0 {
                let start = n - 16;
                let mask = vld1q_u8(TAIL_MASKS.as_ptr().add(tail));
                let xv = vld1q_u8(x.as_ptr().add(start));
                let av = vld1q_u8(acc.as_ptr().add(start));
                let p = vandq_u8(product(xv), mask);
                vst1q_u8(acc.as_mut_ptr().add(start), veorq_u8(av, p));
            }
        }
    }

    /// The largest entry width of [`dot_entries`] (uov-V has m = 96).
    pub(super) const MAX_DOT: usize = 96;

    /// `acc += Σ_i c_i · e_i` with the accumulator in up to six vector registers. The last load
    /// of an entry may read up to 15 bytes past it, into the entries after it, whose lanes only
    /// reach accumulator lanes that are never stored. An entry is read in place only if its
    /// loads stay inside `entries`, and from a zero-padded copy otherwise (the last entry for
    /// m ≥ 15, up to the last ⌈15/m⌉ + 1 for smaller m).
    ///
    /// # Safety
    /// NEON must be available, and `acc.len() ≤ MAX_DOT`.
    #[inline]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn dot_entries(acc: &mut [u8], entries: &[u8], tables: &[MulTable]) {
        // SAFETY (of each call): NEON is available, and each kernel gets its own ⌈m/16⌉
        unsafe {
            match acc.len().div_ceil(16) {
                0 => {}
                1 => dot_entries_in::<1>(acc, entries, tables),
                2 => dot_entries_in::<2>(acc, entries, tables),
                3 => dot_entries_in::<3>(acc, entries, tables),
                4 => dot_entries_in::<4>(acc, entries, tables),
                5 => dot_entries_in::<5>(acc, entries, tables),
                6 => dot_entries_in::<6>(acc, entries, tables),
                _ => super::portable::dot_entries(acc, entries, tables),
            }
        }
    }

    /// [`dot_entries`] with its `V = ⌈m/16⌉` vectors known at compile time, so that the
    /// accumulators stay in registers. With a run-time count LLVM kept them on the stack, so that
    /// every entry stored and reloaded them, which DIT made 2.4 times slower on the M4.
    ///
    /// # Safety
    /// NEON must be available, and `V = ⌈acc.len()/16⌉ ≥ 1`.
    #[inline]
    #[target_feature(enable = "neon")]
    unsafe fn dot_entries_in<const V: usize>(acc: &mut [u8], entries: &[u8], tables: &[MulTable]) {
        let m = acc.len();
        debug_assert_eq!(m.div_ceil(16), V);
        let count = tables.len().min(entries.len() / m);
        if count == 0 {
            return;
        }
        // the entries i with i·m + 16·V ≤ entries.len(), whose loads stay inside `entries`
        let direct = entries
            .len()
            .checked_sub(16 * V)
            .map_or(0, |r| (r / m + 1).min(count));
        // SAFETY: the loads of entry i < direct read entries[i·m .. i·m + 16·V], inside `entries`
        // by the choice of `direct`. The other entries are read from `padded`, which has room for
        // V loads (16·V ≤ MAX_DOT as V ≤ 6), and `out` has room for their stores. The tables are
        // 32 aligned bytes.
        unsafe {
            let nibble = vdupq_n_u8(0x0f);
            let mut sum = [vdupq_n_u8(0); V];
            let mut padded = [0u8; MAX_DOT];
            for (i, table) in tables.iter().enumerate().take(count) {
                let ptr = if i < direct {
                    entries.as_ptr().add(i * m)
                } else {
                    padded[..m].copy_from_slice(&entries[i * m..(i + 1) * m]);
                    padded.as_ptr()
                };
                let lo = vld1q_u8(table.lo.as_ptr());
                let hi = vld1q_u8(table.hi.as_ptr());
                for (v, s) in sum.iter_mut().enumerate() {
                    let xv = vld1q_u8(ptr.add(16 * v));
                    let p = veorq_u8(
                        vqtbl1q_u8(lo, vandq_u8(xv, nibble)),
                        vqtbl1q_u8(hi, vshrq_n_u8::<4>(xv)),
                    );
                    *s = veorq_u8(*s, p);
                }
            }
            let mut out = [0u8; MAX_DOT];
            for (v, s) in sum.iter().enumerate() {
                vst1q_u8(out.as_mut_ptr().add(16 * v), *s);
            }
            for (a, o) in acc.iter_mut().zip(&out[..m]) {
                *a ^= o;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng, rngs::StdRng};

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
    }

    /// The linear squaring and the tables built in registers, for every element.
    #[test]
    fn squares_and_register_tables_of_every_element() {
        for a in 0..=255u8 {
            assert_eq!(square(a), mul_reference(a, a), "{a}²");
            let table = MulTable::new(a);
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            assert_eq!(
                neon::multab_bytes(a),
                (table.lo, table.hi),
                "NEON table of {a}"
            );
            #[cfg(target_arch = "x86_64")]
            if let Some(token) = x86::Ssse3::detect() {
                assert_eq!(
                    x86::multab_bytes(token, a),
                    (table.lo, table.hi),
                    "SSSE3 table of {a}"
                );
            }
            let _ = table;
        }
    }

    #[test]
    fn inverse_of_every_nonzero_element() {
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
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

    /// The dot product of entries agrees between the paths for every width up to 96 (with
    /// AddressSanitizer, also that no load leaves the entries, as 0.2.0 and 0.2.1 read up to 14
    /// bytes past them for m < 15).
    #[test]
    fn dot_paths_agree() {
        let mut rng = StdRng::seed_from_u64(0x646f_7400);
        for m in 1..=96 {
            for count in [1, 2, 3, 7, 20] {
                let tables: Vec<MulTable> =
                    (0..count).map(|_| MulTable::new(rng.r#gen())).collect();
                let entries: Vec<u8> = (0..m * count).map(|_| rng.r#gen()).collect();
                let acc: Vec<u8> = (0..m).map(|_| rng.r#gen()).collect();
                let mut a = acc.clone();
                let mut b = acc.clone();
                dot_entries(&mut a, &entries, &tables);
                portable::dot_entries(&mut b, &entries, &tables);
                assert_eq!(a, b, "m = {m}, count = {count}");
            }
        }
    }

    /// The dispatched path (NEON on AArch64, SSSE3 on x86-64) equals the portable one at every
    /// length up to 70, which covers the full chunks and every tail.
    #[test]
    fn vector_paths_agree() {
        let mut rng = StdRng::seed_from_u64(0x6766_3235);
        for len in 0..70 {
            for _ in 0..20 {
                let c: u8 = rng.r#gen();
                let x: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
                let acc: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
                let table = MulTable::new(c);
                let mut a = acc.clone();
                let mut b = acc.clone();
                madd_table(&mut a, &x, &table);
                portable::madd_table(&mut b, &x, &table);
                assert_eq!(a, b);
                let expected: Vec<u8> = acc
                    .iter()
                    .zip(&x)
                    .map(|(&s, &t)| s ^ mul_reference(c, t))
                    .collect();
                assert_eq!(a, expected);
            }
        }
    }

    /// `madd`, whose vector paths build the table in registers, against the portable product at
    /// every length up to 70 and for every scalar.
    #[test]
    fn madd_with_register_tables_agrees() {
        let mut rng = StdRng::seed_from_u64(0x6d61_6464);
        for len in 0..70 {
            for c in 0..=255u8 {
                let x: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
                let acc: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
                let mut a = acc.clone();
                let mut b = acc.clone();
                madd(&mut a, &x, c);
                portable::madd_table(&mut b, &x, &MulTable::new(c));
                assert_eq!(a, b, "len = {len}, c = {c}");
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
            let v: u64 = rng.r#gen();
            let expected = u64::from_le_bytes(v.to_le_bytes().map(|b| mul_reference(c, b)));
            assert_eq!(swar::mul8(v, &swar::masks(c)), expected, "c = {c}");
            for len in 0..=40 {
                let x: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
                let acc: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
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
