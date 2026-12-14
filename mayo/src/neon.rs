//! The NEON backend of AArch64: the products of m-vectors by scalars and the echelon form with
//! table lookups in vector registers, after MAYO-C's `neon/shuffle_arithmetic.h`,
//! `neon/arithmetic_common.h` and `neon/echelon_form_loop.h`. Compiled where NEON is part of the
//! target, which every AArch64 target of Rust has.
//!
//! A table of two scalars `a` and `b` ("multab") holds `a·i | (b·i) << 4` in byte `i`. An m-vector
//! is read sixteen bytes at a time and split into its low nibbles (the elements of even index) and
//! its high nibbles (odd index). `TBL` with those as indices gives `a` times each in the low nibble
//! of a byte and `b` times each in the high nibble. The products of one row of a matrix of
//! m-vectors with `2·NP` scalars accumulate in `4·NP·R` vector registers (`R` loads per
//! m-vector), and `SLI`/`SRI` sort the nibbles back into m-vectors once per row ([`flush`]). The
//! entries go two at a time, both lookups added to a sum with one `EOR3` ([`Xor3`]) where the
//! processor has the SHA-3 instructions, two `EOR` elsewhere: each product has an entry point of
//! each kind, both compiled for NEON alone, and its wrapper picks one at run time ([`eor3`]). In
//! verification of the sets with an odd number of limbs two rows share the register of their last
//! limb ([`tail_products`]).
//!
//! The tables are built without loads at addresses that depend on a scalar and without
//! multiplications: `a·i = x^(log a + log i)`, the logarithm and the powers of `x` by `TBL` on
//! constant tables in registers, masked to zero where `a = 0` or `i = 0` ([`multab1`]). So the
//! only operation here whose time could depend on a secret is `TBL` itself, with secret indices
//! or a secret table: as in quadric-uov's NEON path, the build relies on `TBL` taking the same
//! time for all data, which DIT asks of the processor with the feature `constant-time` (see the
//! crate's documentation). The Arm Architecture Reference Manual (DDI 0487 M.d, section B1.5.6
//! and each instruction's operational information) lists `TBL` and the other vector instructions
//! that the release build applies to secrets here among the data-independent-time instructions.
//! No branch and no memory address depends on a secret.
//!
//! The kernels give the sums of the portable ones in `matrix` and `solve` (the tests compare
//! them), and the echelon form follows the same steps on rows of bytes instead of packed words,
//! so every output stays the reference's.

#[cfg(target_feature = "sha3")]
use core::arch::aarch64::veor3q_u8;
use core::arch::aarch64::{
    uint8x16_t, uint8x16x2_t, uint64x1_t, vaddq_u8, vandq_u8, vbslq_u8, vcombine_u64, vdupq_n_u8,
    veorq_u8, vgetq_lane_u64, vld1_u64, vld1q_lane_u64, vld1q_u8, vqtbl1q_u8, vqtbl2q_u8,
    vreinterpretq_u8_u16, vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u16_u8,
    vreinterpretq_u32_u8, vreinterpretq_u64_u8, vshrq_n_u8, vsliq_n_u8, vsriq_n_u8, vst1q_u8,
    vtstq_u8, vzip1q_u8, vzip1q_u16, vzip1q_u32, vzip1q_u64, vzip2q_u8, vzip2q_u16, vzip2q_u32,
    vzip2q_u64,
};
use core::arch::asm;

use alloc::{vec, vec::Vec};

use zeroize::Zeroize;

use crate::gf16;
use crate::params::{Params, triangle};
use crate::solve::{eq_mask, gt_mask};

use side_channel_toolkit::wipe::SecretVec;

/// Types whose bytes all zero are a valid value: unsigned integers and arrays of them.
///
/// # Safety
///
/// Every value of all-zero bytes must be a valid value of the type.
unsafe trait ZeroBytes: Copy {}
// SAFETY: integers, whose every bit pattern is a value.
unsafe impl ZeroBytes for u8 {}
// SAFETY: as `u8`.
unsafe impl ZeroBytes for u64 {}
// SAFETY: an array of such elements, without padding.
unsafe impl<T: ZeroBytes, const N: usize> ZeroBytes for [T; N] {}

/// `n` zero elements, allocated zeroed as `vec![[0; N]; n]` allocates them (`alloc_zeroed`), but
/// without that macro's `alloc::vec::from_elem`, which tests the element for zero by moving it from
/// a vector register to a general one with `FMOV`, which DIT does not cover: `tools/doit` reads
/// that code wherever this crate instantiates it and could not tell a secret element there.
fn zeroed<T: ZeroBytes>(n: usize) -> Vec<T> {
    const { assert!(size_of::<T>() > 0, "elements of some size") };
    if n == 0 {
        return Vec::new();
    }
    let layout = core::alloc::Layout::array::<T>(n).expect("capacity overflow");
    // SAFETY: a layout of nonzero size, `n` elements of nonzero size.
    let p = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<T>();
    if p.is_null() {
        alloc::alloc::handle_alloc_error(layout);
    }
    // SAFETY: `n` elements of `T` from the global allocator with `T`'s layout, the capacity of the
    // allocation, all their bytes zero, which is a valid `T` (`ZeroBytes`).
    unsafe { Vec::from_raw_parts(p, n, n) }
}

/// `x^k` in GF(16) for `k = 0, …, 31` (`x` generates the multiplicative group, of order 15).
const EXP: [u8; 32] = {
    let mut t = [0u8; 32];
    let mut v = 1u8;
    let mut k = 0;
    while k < 32 {
        t[k] = v;
        v <<= 1;
        if v & 0x10 != 0 {
            v ^= 0x13;
        }
        k += 1;
    }
    t
};

/// The discrete logarithm to the base `x` of each non-zero element, 0 for 0 (masked where used).
const LOG: [u8; 16] = {
    let mut t = [0u8; 16];
    let mut k = 0;
    while k < 15 {
        t[EXP[k] as usize] = k as u8;
        k += 1;
    }
    t
};

/// Zero in the low eight lanes, all ones in the high eight.
const HIGH_HALF: [u8; 16] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// All ones but in lane 0: the products `a·0` are zero.
const NONZERO_LANES: [u8; 16] = {
    let mut t = [0xffu8; 16];
    t[0] = 0;
    t
};

/// The constant tables of [`multab1`], loaded once per kernel.
#[derive(Clone, Copy)]
struct Tables {
    log: uint8x16_t,
    exp: uint8x16x2_t,
    nonzero: uint8x16_t,
    low: uint8x16_t,
    high_half: uint8x16_t,
}

impl Tables {
    #[inline]
    #[target_feature(enable = "neon")]
    fn load() -> Self {
        // SAFETY: each load reads sixteen bytes of a constant array that has them.
        unsafe {
            Self {
                log: vld1q_u8(LOG.as_ptr()),
                exp: uint8x16x2_t(vld1q_u8(EXP.as_ptr()), vld1q_u8(EXP.as_ptr().add(16))),
                nonzero: vld1q_u8(NONZERO_LANES.as_ptr()),
                low: vdupq_n_u8(0x0f),
                high_half: vld1q_u8(HIGH_HALF.as_ptr()),
            }
        }
    }
}

/// `b·i` in byte `i`, for a nibble `b`: `x^(log b + log i)` (at most `x^28`), zero where `b = 0` or
/// `i = 0`. Every lookup is a `TBL` on a constant table in a register.
#[inline]
#[target_feature(enable = "neon")]
fn multab1(t: &Tables, b: u8) -> uint8x16_t {
    let bv = vdupq_n_u8(b);
    let log_b = vqtbl1q_u8(t.log, bv);
    let product = vqtbl2q_u8(t.exp, vaddq_u8(log_b, t.log));
    vandq_u8(product, vandq_u8(vtstq_u8(bv, bv), t.nonzero))
}

/// The table of two scalars: `a·i | (b·i) << 4` in byte `i`.
#[inline]
#[target_feature(enable = "neon")]
fn multab2(t: &Tables, a: u8, b: u8) -> uint8x16_t {
    vsliq_n_u8::<4>(multab1(t, a), multab1(t, b))
}

/// The tables of `rows` rows of scalars, `NP` tables of two scalars each: table `p` of row `r` holds
/// `scalar(r, 2p)` and `scalar(r, 2p + 1)`, the latter zero past `count`. Kept as bytes, so that a
/// table of secrets can be wiped.
#[target_feature(enable = "neon")]
fn multabs<const NP: usize>(
    rows: usize,
    count: usize,
    scalar: impl Fn(usize, usize) -> u8,
    mut out: impl FnMut([[u8; 16]; NP]),
) {
    debug_assert_eq!(count.div_ceil(2), NP);
    let t = Tables::load();
    for r in 0..rows {
        let mut tables = [[0u8; 16]; NP];
        for (pair, table) in tables.iter_mut().enumerate() {
            let a = scalar(r, 2 * pair);
            let b = if 2 * pair + 1 < count {
                scalar(r, 2 * pair + 1)
            } else {
                0
            };
            // SAFETY: the store writes the sixteen bytes of `table`.
            unsafe { vst1q_u8(table.as_mut_ptr(), multab2(&t, a, b)) };
        }
        out(tables);
    }
}

/// The tables of the rows of `O` (`v × o`, one element a byte): `⌈o/2⌉` per row.
// The kernels below that end in `_in` stay functions of their own: whether LLVM inlined one into
// its wrapper changed with unrelated code and moved its speed by several percent, and keeping them
// apart measured neutral.
#[inline(never)]
#[target_feature(enable = "neon")]
fn o_multabs_in<const OP: usize>(p: &Params, o: &[u8]) -> SecretVec<[[u8; 16]; OP]> {
    let od = p.o();
    let mut out = SecretVec::with_capacity(p.v());
    multabs::<OP>(p.v(), od, |r, j| o[r * od + j], |tables| out.push(tables));
    out
}

/// The tables of the columns of `V` (`k × v`, row `i` the vinegar vector `v_i`): `⌈k/2⌉` per
/// column `c`, of the scalars `V[2p][c]` and `V[2p + 1][c]`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn v_multabs_in<const KP: usize>(p: &Params, v: &[u8], out: &mut SecretVec<[[u8; 16]; KP]>) {
    let vd = p.v();
    // the tables of an attempt before, if any, wiped
    out.clear();
    multabs::<KP>(vd, p.k(), |c, j| v[j * vd + c], |tables| out.push(tables));
}

/// The accumulators of one row: for each table, the products with the low and with the high
/// nibbles of the `R` vectors of an m-vector.
type Acc<const R: usize, const NP: usize> = [[[uint8x16_t; R]; 2]; NP];

#[inline]
#[target_feature(enable = "neon")]
fn zero_acc<const R: usize, const NP: usize>() -> Acc<R, NP> {
    [[[vdupq_n_u8(0); R]; 2]; NP]
}

/// `acc += e · tables`: the m-vector `e` of `L` limbs, read in `R = ⌈L/2⌉` loads of sixteen bytes
/// (the last at limb `L − 2`, overlapping the one before when `L` is odd), times the `2·NP`
/// scalars of `tables` (`MULTIPLY_ACCUMULATE_M_VEC`).
#[inline]
#[target_feature(enable = "neon")]
fn madd_entry<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Acc<R, NP>,
    e: &[u64; L],
    tables: &[[u8; 16]; NP],
) {
    debug_assert_eq!(L.div_ceil(2), R);
    let (lo, hi) = nibbles::<L, R>(t, e);
    for (pair, table) in acc.iter_mut().zip(tables) {
        // SAFETY: a table is sixteen bytes.
        let tab = unsafe { vld1q_u8(table.as_ptr()) };
        for c in 0..R {
            pair[0][c] = veorq_u8(pair[0][c], vqtbl1q_u8(tab, lo[c]));
            pair[1][c] = veorq_u8(pair[1][c], vqtbl1q_u8(tab, hi[c]));
        }
    }
}

/// `a ⊕ b ⊕ c` in the kernels: [`Eor3`] in one `EOR3` (FEAT_SHA3), [`Eor2`] in two `EOR`. The
/// kernels take it as a type parameter, so that one source gives both builds: the entry points
/// `*_in_sha3` take [`Eor3`] and run where the processor has FEAT_SHA3 (part of
/// `aarch64-apple-darwin`, detected at run time with the feature `std` elsewhere, [`eor3`]), the
/// others [`Eor2`]. `EOR3` is a data-independent-time instruction (DDI 0487 M.d, C7.2.42), like
/// `EOR`.
trait Xor3 {
    /// `a ⊕ b ⊕ c`.
    fn xor3(a: uint8x16_t, b: uint8x16_t, c: uint8x16_t) -> uint8x16_t;
}

/// Two `EOR`, on every AArch64 processor.
enum Eor2 {}

/// One `EOR3`, only in the entry points `*_in_sha3`, which run where the processor has FEAT_SHA3.
enum Eor3 {}

impl Xor3 for Eor2 {
    #[inline(always)]
    fn xor3(a: uint8x16_t, b: uint8x16_t, c: uint8x16_t) -> uint8x16_t {
        // SAFETY: this module is compiled only where NEON is part of the target.
        unsafe { veorq_u8(veorq_u8(a, b), c) }
    }
}

impl Xor3 for Eor3 {
    #[inline(always)]
    fn xor3(a: uint8x16_t, b: uint8x16_t, c: uint8x16_t) -> uint8x16_t {
        #[cfg(target_feature = "sha3")]
        // SAFETY: the target has FEAT_SHA3.
        unsafe {
            veor3q_u8(a, b, c)
        }
        // Without FEAT_SHA3 in the target, the intrinsic would need the target feature `sha3` in
        // every kernel for LLVM to inline it, and it left calls instead (one a sum). One `EOR3` in
        // assembly keeps the kernels `neon` only, inlined as with two `EOR`.
        #[cfg(not(target_feature = "sha3"))]
        {
            let r: uint8x16_t;
            // SAFETY: the kernels take `Eor3` only inside the entry points `*_in_sha3`, which run
            // only where the processor has FEAT_SHA3 ([`eor3`]). `EOR3` reads its three registers
            // and writes the fourth, nothing else.
            unsafe {
                asm!(
                    ".arch_extension sha3",
                    "eor3 {r:v}.16b, {a:v}.16b, {b:v}.16b, {c:v}.16b",
                    r = lateout(vreg) r,
                    a = in(vreg) a,
                    b = in(vreg) b,
                    c = in(vreg) c,
                    options(pure, nomem, nostack, preserves_flags),
                );
            }
            r
        }
    }
}

/// Whether the kernels take `EOR3`: where the target has FEAT_SHA3 (`aarch64-apple-darwin`), or
/// with the feature `std` where the processor has it, never with
/// `--cfg quadric_mayo_backend="neon"`, which keeps two `EOR` for the tests of that path.
#[inline]
fn eor3() -> bool {
    if cfg!(quadric_mayo_backend = "neon") {
        return false;
    }
    if cfg!(target_feature = "sha3") {
        return true;
    }
    #[cfg(feature = "std")]
    return std::arch::is_aarch64_feature_detected!("sha3");
    #[cfg(not(feature = "std"))]
    false
}

/// The low and the high nibbles of the `R` loads of the m-vector `e`, as [`madd_entry`] reads it.
#[inline]
#[target_feature(enable = "neon")]
fn nibbles<const L: usize, const R: usize>(
    t: &Tables,
    e: &[u64; L],
) -> ([uint8x16_t; R], [uint8x16_t; R]) {
    let mut lo = [vdupq_n_u8(0); R];
    let mut hi = [vdupq_n_u8(0); R];
    let bytes = e.as_ptr().cast::<u8>();
    for c in 0..R {
        let offset = if c + 1 == R { 8 * L - 16 } else { 16 * c };
        // SAFETY: `e` has 8·L ≥ 16 bytes and offset + 16 ≤ 8·L.
        let x = unsafe { vld1q_u8(bytes.add(offset)) };
        lo[c] = vandq_u8(x, t.low);
        hi[c] = vshrq_n_u8::<4>(x);
    }
    (lo, hi)
}

/// [`madd_entry`] for two entries at once, `acc += e1 · tables1 + e2 · tables2`: each accumulator
/// takes both products in one [`Xor3`], so that a pair of entries costs one instruction less per
/// lookup pair than two entries one after the other.
#[inline]
#[target_feature(enable = "neon")]
fn madd_entries<X: Xor3, const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Acc<R, NP>,
    (e1, tables1): (&[u64; L], &[[u8; 16]; NP]),
    (e2, tables2): (&[u64; L], &[[u8; 16]; NP]),
) {
    debug_assert_eq!(L.div_ceil(2), R);
    let (lo1, hi1) = nibbles::<L, R>(t, e1);
    let (lo2, hi2) = nibbles::<L, R>(t, e2);
    for ((pair, table1), table2) in acc.iter_mut().zip(tables1).zip(tables2) {
        // SAFETY: a table is sixteen bytes.
        let (tab1, tab2) = unsafe { (vld1q_u8(table1.as_ptr()), vld1q_u8(table2.as_ptr())) };
        for c in 0..R {
            pair[0][c] = X::xor3(
                pair[0][c],
                vqtbl1q_u8(tab1, lo1[c]),
                vqtbl1q_u8(tab2, lo2[c]),
            );
            pair[1][c] = X::xor3(
                pair[1][c],
                vqtbl1q_u8(tab1, hi1[c]),
                vqtbl1q_u8(tab2, hi2[c]),
            );
        }
    }
}

/// `out[j·stride] += product j` for the `n ≤ 2·NP` products of a row (`DISENTANGLE_AND_ACCUMULATE_
/// M_VECS`): `SLI` gathers those of the first scalar of a table, `SRI` those of the second. The
/// last sixteen bytes of each m-vector are read before the others are written, so that the limb
/// that two loads share is added once.
#[inline]
#[target_feature(enable = "neon")]
fn flush<const L: usize, const R: usize, const NP: usize>(
    acc: &Acc<R, NP>,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) {
    for j in 0..n {
        let pair = &acc[j / 2];
        let dst = out[first + j * stride].as_mut_ptr().cast::<u8>();
        // SAFETY: every load and store stays in the 8·L bytes of the m-vector `dst` (8·L ≥ 16).
        unsafe {
            let last = vld1q_u8(dst.add(8 * L - 16));
            for c in 0..R {
                let r = if j % 2 == 0 {
                    vsliq_n_u8::<4>(pair[0][c], pair[1][c])
                } else {
                    vsriq_n_u8::<4>(pair[1][c], pair[0][c])
                };
                if c + 1 == R {
                    vst1q_u8(dst.add(8 * L - 16), veorq_u8(last, r));
                } else {
                    let d = dst.add(16 * c);
                    vst1q_u8(d, veorq_u8(vld1q_u8(d), r));
                }
            }
        }
    }
}

/// The accumulators of one chunk of sixteen bytes of a row: for each table, the products with the
/// low and with the high nibbles.
type Chunk<const NP: usize> = [[uint8x16_t; 2]; NP];

/// The most accumulators that a row keeps in registers at once. NEON has 32 vector registers, and
/// the indices of an m-vector and a table take some: above this, a row is taken one chunk of
/// sixteen bytes at a time, each pass reloading the tables, where one pass would spill its
/// accumulators to the stack at every entry (MAYO_3 and MAYO_5 have 48 and 60).
const SINGLE_PASS_MAX: usize = 24;

/// Whether a row that keeps every accumulator in a register also takes its entries two at a time
/// ([`madd_entries`]): the nibbles of two entries, `4·R` registers, must fit beside the `2·R·NP`
/// accumulators, the tables and the constants. They do for the products of MAYO_2 with `k` (12
/// and 8), but not for those of MAYO_1 with `o` (24 and 12), whose key generation then spilled to
/// the stack and took 9 % more time.
const fn pairs_in_one_pass<const R: usize, const NP: usize>() -> bool {
    2 * R * NP + 4 * R <= 28
}

/// [`madd_entry`] for chunk `c` of the m-vector only.
#[inline]
#[target_feature(enable = "neon")]
fn madd_chunk<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Chunk<NP>,
    e: &[u64; L],
    c: usize,
    tables: &[[u8; 16]; NP],
) {
    let offset = if c + 1 == R { 8 * L - 16 } else { 16 * c };
    // SAFETY: `e` has 8·L ≥ 16 bytes and offset + 16 ≤ 8·L.
    let x = unsafe { vld1q_u8(e.as_ptr().cast::<u8>().add(offset)) };
    let (lo, hi) = (vandq_u8(x, t.low), vshrq_n_u8::<4>(x));
    for (pair, table) in acc.iter_mut().zip(tables) {
        // SAFETY: a table is sixteen bytes.
        let tab = unsafe { vld1q_u8(table.as_ptr()) };
        pair[0] = veorq_u8(pair[0], vqtbl1q_u8(tab, lo));
        pair[1] = veorq_u8(pair[1], vqtbl1q_u8(tab, hi));
    }
}

/// [`madd_chunk`] for two entries at once, as [`madd_entries`].
#[inline]
#[target_feature(enable = "neon")]
fn madd_chunks<X: Xor3, const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Chunk<NP>,
    c: usize,
    (e1, tables1): (&[u64; L], &[[u8; 16]; NP]),
    (e2, tables2): (&[u64; L], &[[u8; 16]; NP]),
) {
    let offset = if c + 1 == R { 8 * L - 16 } else { 16 * c };
    // SAFETY: each m-vector has 8·L ≥ 16 bytes and offset + 16 ≤ 8·L.
    let (x1, x2) = unsafe {
        (
            vld1q_u8(e1.as_ptr().cast::<u8>().add(offset)),
            vld1q_u8(e2.as_ptr().cast::<u8>().add(offset)),
        )
    };
    let (lo1, hi1) = (vandq_u8(x1, t.low), vshrq_n_u8::<4>(x1));
    let (lo2, hi2) = (vandq_u8(x2, t.low), vshrq_n_u8::<4>(x2));
    for ((pair, table1), table2) in acc.iter_mut().zip(tables1).zip(tables2) {
        // SAFETY: a table is sixteen bytes.
        let (tab1, tab2) = unsafe { (vld1q_u8(table1.as_ptr()), vld1q_u8(table2.as_ptr())) };
        pair[0] = X::xor3(pair[0], vqtbl1q_u8(tab1, lo1), vqtbl1q_u8(tab2, lo2));
        pair[1] = X::xor3(pair[1], vqtbl1q_u8(tab1, hi1), vqtbl1q_u8(tab2, hi2));
    }
}

/// [`flush`] for chunk `c`. The last chunk of an m-vector of odd `L` repeats in its low eight bytes
/// the high limb of the chunk before, which that chunk's pass added already: only its high eight
/// bytes are added.
#[inline]
#[target_feature(enable = "neon")]
fn flush_chunk<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &Chunk<NP>,
    c: usize,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) {
    let offset = if c + 1 == R { 8 * L - 16 } else { 16 * c };
    let keep = if c + 1 == R && L % 2 == 1 {
        t.high_half
    } else {
        vdupq_n_u8(0xff)
    };
    for j in 0..n {
        let pair = &acc[j / 2];
        let r = if j % 2 == 0 {
            vsliq_n_u8::<4>(pair[0], pair[1])
        } else {
            vsriq_n_u8::<4>(pair[1], pair[0])
        };
        // SAFETY: the sixteen bytes at `offset` are inside the m-vector (8·L ≥ offset + 16).
        unsafe {
            let dst = out[first + j * stride]
                .as_mut_ptr()
                .cast::<u8>()
                .add(offset);
            vst1q_u8(dst, veorq_u8(vld1q_u8(dst), vandq_u8(r, keep)));
        }
    }
}

/// One row of a product: `out[first + j·stride] += Σ s_j · e` over the pairs `(e, tables)` that
/// `pairs()` yields, `s_j` scalar `j` of the tables, for the `n ≤ 2·NP` scalars. In one pass with
/// every accumulator in a register if they fit ([`SINGLE_PASS_MAX`]), else one chunk at a time,
/// each chunk walking the pairs anew. The entries go two at a time ([`madd_entries`]) where the
/// registers allow ([`pairs_in_one_pass`]), the last one alone if their number is odd.
#[inline]
#[target_feature(enable = "neon")]
fn row_products<'a, X: Xor3, const L: usize, const R: usize, const NP: usize, I>(
    t: &Tables,
    pairs: impl Fn() -> I,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) where
    I: Iterator<Item = (&'a [u64; L], &'a [[u8; 16]; NP])>,
{
    if 2 * R * NP <= SINGLE_PASS_MAX {
        let mut sum = zero_acc::<R, NP>();
        let mut entries = pairs();
        if pairs_in_one_pass::<R, NP>() {
            while let Some(first) = entries.next() {
                match entries.next() {
                    Some(second) => madd_entries::<X, L, R, NP>(t, &mut sum, first, second),
                    None => madd_entry(t, &mut sum, first.0, first.1),
                }
            }
        } else {
            for (e, tables) in entries {
                madd_entry(t, &mut sum, e, tables);
            }
        }
        flush(&sum, n, out, first, stride);
    } else {
        for c in 0..R {
            chunk_pass::<X, L, R, NP, _>(t, pairs(), c, n, out, first, stride);
        }
    }
}

/// The pass of [`row_products`] over chunk `c` of the m-vectors.
#[inline]
#[target_feature(enable = "neon")]
fn chunk_pass<'a, X: Xor3, const L: usize, const R: usize, const NP: usize, I>(
    t: &Tables,
    mut entries: I,
    c: usize,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) where
    I: Iterator<Item = (&'a [u64; L], &'a [[u8; 16]; NP])>,
{
    let mut sum: Chunk<NP> = [[vdupq_n_u8(0); 2]; NP];
    while let Some(one) = entries.next() {
        match entries.next() {
            Some(two) => madd_chunks::<X, L, R, NP>(t, &mut sum, c, one, two),
            None => madd_chunk::<L, R, NP>(t, &mut sum, one.0, c, one.1),
        }
    }
    flush_chunk::<L, R, NP>(t, &sum, c, n, out, first, stride);
}

/// Whether the products of verification take the last limbs of two rows in one register
/// ([`tail_products`]): for an odd number `L` of limbs, where the last load of an m-vector repeats
/// eight bytes of the one before, and where a row goes one chunk at a time anyway (MAYO_1, MAYO_3
/// and MAYO_5).
const fn shared_tails<const L: usize, const R: usize, const NP: usize>() -> bool {
    L % 2 == 1 && 2 * R * NP > SINGLE_PASS_MAX
}

/// The nibbles of the last limbs of two m-vectors, the first in the low eight bytes.
#[inline]
#[target_feature(enable = "neon")]
fn tail_nibbles<const L: usize>(
    t: &Tables,
    e1: &[u64; L],
    e2: &[u64; L],
) -> (uint8x16_t, uint8x16_t) {
    // SAFETY: limb `L − 1` is inside each m-vector.
    let x = unsafe {
        let low: uint64x1_t = vld1_u64(e1.as_ptr().add(L - 1));
        vreinterpretq_u8_u64(vld1q_lane_u64::<1>(
            e2.as_ptr().add(L - 1),
            vcombine_u64(low, low),
        ))
    };
    (vandq_u8(x, t.low), vshrq_n_u8::<4>(x))
}

/// The last limbs of the products of two rows that share their tables, entry by entry:
/// `out[first1 + j·stride] += Σ s_j · e1` and `out[first2 + j·stride] += Σ s_j · e2` over the
/// entries `(e1, e2, tables)`, in limb `L − 1` only, for the `n ≤ 2·NP` scalars. Each lookup takes
/// both rows, one in each half of the register, where [`chunk_pass`] would take one row per
/// register and repeat the limb before. An entry that a row lacks is a zero m-vector, and so is
/// the second row of a lone one (`first2` then `None`).
#[inline]
#[target_feature(enable = "neon")]
#[allow(clippy::type_complexity)]
fn tail_products<'a, X: Xor3, const L: usize, const NP: usize, I>(
    t: &Tables,
    mut entries: I,
    n: usize,
    out: &mut [[u64; L]],
    (first1, first2): (usize, Option<usize>),
    stride: usize,
) where
    I: Iterator<Item = (&'a [u64; L], &'a [u64; L], &'a [[u8; 16]; NP])>,
{
    let mut sum: Chunk<NP> = [[vdupq_n_u8(0); 2]; NP];
    while let Some((a1, a2, tables_a)) = entries.next() {
        let (lo_a, hi_a) = tail_nibbles::<L>(t, a1, a2);
        if let Some((b1, b2, tables_b)) = entries.next() {
            let (lo_b, hi_b) = tail_nibbles::<L>(t, b1, b2);
            for ((pair, ta), tb) in sum.iter_mut().zip(tables_a).zip(tables_b) {
                // SAFETY: a table is sixteen bytes.
                let (ta, tb) = unsafe { (vld1q_u8(ta.as_ptr()), vld1q_u8(tb.as_ptr())) };
                pair[0] = X::xor3(pair[0], vqtbl1q_u8(ta, lo_a), vqtbl1q_u8(tb, lo_b));
                pair[1] = X::xor3(pair[1], vqtbl1q_u8(ta, hi_a), vqtbl1q_u8(tb, hi_b));
            }
        } else {
            for (pair, ta) in sum.iter_mut().zip(tables_a) {
                // SAFETY: a table is sixteen bytes.
                let ta = unsafe { vld1q_u8(ta.as_ptr()) };
                pair[0] = veorq_u8(pair[0], vqtbl1q_u8(ta, lo_a));
                pair[1] = veorq_u8(pair[1], vqtbl1q_u8(ta, hi_a));
            }
        }
    }
    for j in 0..n {
        let pair = &sum[j / 2];
        let r = vreinterpretq_u64_u8(if j % 2 == 0 {
            vsliq_n_u8::<4>(pair[0], pair[1])
        } else {
            vsriq_n_u8::<4>(pair[1], pair[0])
        });
        out[first1 + j * stride][L - 1] ^= vgetq_lane_u64::<0>(r);
        if let Some(first2) = first2 {
            out[first2 + j * stride][L - 1] ^= vgetq_lane_u64::<1>(r);
        }
    }
}

/// The index of the first entry of row `r` of an upper triangular `dim × dim` matrix stored row by
/// row: `Σ_{i<r} (dim − i) = r·dim − r(r − 1)/2`.
#[inline(always)]
fn row_start(dim: usize, r: usize) -> usize {
    r * dim - r * r.saturating_sub(1) / 2
}

/// `acc += P1 O` (`P1_times_O`), `v × o`.
#[target_feature(enable = "neon")]
fn p1_times_o<X: Xor3, const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    let t = Tables::load();
    for r in 0..v {
        let pairs = || p1[row_start(v, r)..][..v - r].iter().zip(&ot[r..v]);
        row_products::<X, L, R, OP, _>(&t, pairs, o, acc, r * o, 1);
    }
}

/// `acc += Oᵀ W` for `W` of `v × o` m-vectors (`Ot_times_P1O_P2`), `o × o`.
#[target_feature(enable = "neon")]
fn ot_times_w<X: Xor3, const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    w: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    let t = Tables::load();
    for c in 0..o {
        let pairs = || (0..v).map(move |r| (&w[r * o + c], &ot[r]));
        row_products::<X, L, R, OP, _>(&t, pairs, o, acc, c, o);
    }
}

/// `Upper(Oᵀ P1 O + Oᵀ P2)`, the block `P3` of the public key, as [`crate::matrix::p3_upper`].
/// `p2` becomes `P1 O + P2`.
#[inline]
#[target_feature(enable = "neon")]
fn p3_upper_body<X: Xor3, const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &mut [[u64; L]],
    o: &[u8],
) -> Vec<[u64; L]> {
    let od = p.o();
    let ot = o_multabs_in::<OP>(p, o);
    p1_times_o::<X, L, R, OP>(p, p1, &ot, p2);
    let mut full = SecretVec::from_vec(zeroed::<[u64; L]>(od * od));
    ot_times_w::<X, L, R, OP>(p, p2, &ot, &mut full);
    let mut out = Vec::with_capacity(triangle(od));
    for r in 0..od {
        out.push(full[r * od + r]);
        for c in r + 1..od {
            let mut e = full[r * od + c];
            gf16::add(&mut e, &full[c * od + r]);
            out.push(e);
        }
    }
    out
}

/// `L = (P1 + P1ᵀ) O + P2`, in place of `P2` (`P1P1t_times_O`): row `r` gathers the entries
/// `P1[c][r]` (`c < r`) and `P1[r][c]` (`c > r`), the diagonal cancelling.
#[inline]
#[target_feature(enable = "neon")]
fn p1p1t_times_o_body<X: Xor3, const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    o: &[u8],
    l: &mut [[u64; L]],
) {
    let (v, od) = (p.v(), p.o());
    let tables = o_multabs_in::<OP>(p, o);
    let ot: &[[[u8; 16]; OP]] = &tables;
    let t = Tables::load();
    for r in 0..v {
        let pairs = || {
            let above = (0..r).map(move |c| (&p1[row_start(v, c) + (r - c)], &ot[c]));
            above.chain(
                p1[row_start(v, r) + 1..][..v - r - 1]
                    .iter()
                    .zip(&ot[r + 1..v]),
            )
        };
        row_products::<X, L, R, OP, _>(&t, pairs, od, l, r * od, 1);
    }
}

/// `acc += P1 Vᵀ` (`P1_times_Vt`), `v × k`, with the tables of the columns of `V`.
#[target_feature(enable = "neon")]
fn p1_times_vt<X: Xor3, const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    vt: &[[[u8; 16]; KP]],
    acc: &mut [[u64; L]],
) {
    let (v, k) = (p.v(), p.k());
    let t = Tables::load();
    for r in 0..v {
        let pairs = || p1[row_start(v, r)..][..v - r].iter().zip(&vt[r..v]);
        row_products::<X, L, R, KP, _>(&t, pairs, k, acc, r * k, 1);
    }
}

/// `acc += P1ᵀ Vᵀ` (`P1t_times_Vt`), `v × k`: row `r` gathers the entries `P1[c][r]`, `c ≤ r`.
#[target_feature(enable = "neon")]
fn p1t_times_vt<X: Xor3, const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    vt: &[[[u8; 16]; KP]],
    acc: &mut [[u64; L]],
) {
    let (v, k) = (p.v(), p.k());
    let t = Tables::load();
    for r in 0..v {
        let pairs = || (0..=r).map(move |c| (&p1[row_start(v, c) + (r - c)], &vt[c]));
        row_products::<X, L, R, KP, _>(&t, pairs, k, acc, r * k, 1);
    }
}

/// `acc += V W` for `W` of `v × cols` m-vectors, `k × cols`: `V (P1 Vᵀ)` with `cols = k`
/// (`Vt_times_Pv`), `V L` or `V P2` with `cols = o` (`Vt_times_L`).
#[target_feature(enable = "neon")]
fn v_times_w<X: Xor3, const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    w: &[[u64; L]],
    cols: usize,
    vt: &[[[u8; 16]; KP]],
    acc: &mut [[u64; L]],
) {
    let (v, k) = (p.v(), p.k());
    let t = Tables::load();
    for c in 0..cols {
        let pairs = || (0..v).map(move |r| (&w[r * cols + c], &vt[r]));
        row_products::<X, L, R, KP, _>(&t, pairs, k, acc, c, cols);
    }
}

/// `acc += Wᵀ O` for `W` of `v × k` m-vectors (`Ut_times_O`), `k × o`.
#[target_feature(enable = "neon")]
fn wt_times_o<X: Xor3, const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    w: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o, k) = (p.v(), p.o(), p.k());
    let t = Tables::load();
    for c in 0..k {
        let pairs = || (0..v).map(move |r| (&w[r * k + c], &ot[r]));
        row_products::<X, L, R, OP, _>(&t, pairs, o, acc, c * o, 1);
    }
}

/// `acc[c] += Σ_r O[r][c] λ_r` over the vinegar columns of Λ (`m_lambda_times_O`), `o` m-vectors.
#[target_feature(enable = "neon")]
fn lambda_times_o<X: Xor3, const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    lambda: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let t = Tables::load();
    let pairs = || lambda.iter().zip(ot).take(p.v());
    row_products::<X, L, R, OP, _>(&t, pairs, p.o(), acc, 0, 1);
}

/// One attempt of signing, as [`crate::matrix::m_and_vpv`], in the order of MAYO-C's multab
/// backends (`m_calculate_M_and_VPV`): `Λ_v` joins column 0 of `P1 Vᵀ` before `V (P1 Vᵀ)`, which
/// so gives `Λ_v v_i` in `VPV[i][0]` on both paths. With `use_l`, `M = V L` and `Λ_v O` joins
/// `M_0` explicitly. Without, `P1ᵀ Vᵀ` joins `P1 Vᵀ` (the diagonal twice, cancelling, column 0
/// still holding `Λ_v`) and `M = ((P1 + P1ᵀ) Vᵀ)ᵀ O + V P2`. `ot` and `vt` are the tables of `O`
/// and of `V`.
#[allow(clippy::too_many_arguments)]
#[inline]
#[target_feature(enable = "neon")]
fn m_and_vpv_body<X: Xor3, const L: usize, const R: usize, const KP: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2_or_l: &[[u64; L]],
    use_l: bool,
    ot: &[[[u8; 16]; OP]],
    vt: &[[[u8; 16]; KP]],
    lambda: &[[u64; L]],
    buf: &mut crate::matrix::SignBuffers,
) {
    use crate::matrix::mvecs_mut;
    let (v, o, k) = (p.v(), p.o(), p.k());
    buf.start_attempt();
    let crate::matrix::SignBuffers { m, vpv, pv, .. } = buf;
    let (m, vpv, pv) = (mvecs_mut::<L>(m), mvecs_mut::<L>(vpv), mvecs_mut::<L>(pv));
    p1_times_vt::<X, L, R, KP>(p, p1, vt, pv);
    for r in 0..v {
        gf16::add(&mut pv[r * k], &lambda[r]);
    }
    v_times_w::<X, L, R, KP>(p, pv, k, vt, vpv);
    if use_l {
        v_times_w::<X, L, R, KP>(p, p2_or_l, o, vt, m);
        lambda_times_o::<X, L, R, OP>(p, lambda, ot, m);
    } else {
        p1t_times_vt::<X, L, R, KP>(p, p1, vt, pv);
        wt_times_o::<X, L, R, OP>(p, pv, ot, m);
        v_times_w::<X, L, R, KP>(p, p2_or_l, o, vt, m);
    }
    // Λ_o into M_0 (m_lambda_oil)
    for col in 0..o {
        gf16::add(&mut m[col], &lambda[v + col]);
    }
}

/// The `k × k` m-vectors `s_iᵀ P s_j` with `Λ s_i` added to entry `(i, 0)`, as
/// [`crate::matrix::sps`], by the products of MAYO-C's NEON verification
/// (`P1_times_S1_plus_P2_times_S2`, `P3_times_S2`, `S1t_times_PS1`, `S2t_times_PS2`), the tables
/// those of the columns of `S`. The signature is public: nothing here needs to be constant time.
#[inline]
#[target_feature(enable = "neon")]
fn sps_body<X: Xor3, const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &[[u64; L]],
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    let (n, v, o, k) = (p.n(), p.v(), p.o(), p.k());
    let mut st = Vec::with_capacity(n);
    multabs::<KP>(n, k, |c, j| s[j * n + c] & 0xf, |tables| st.push(tables));
    let t = Tables::load();
    let tails = shared_tails::<L, R, KP>();
    // PS = P Sᵀ, n × k, row by row
    let mut ps = zeroed::<[u64; L]>(n * k);
    for r in 0..v {
        let pairs = || {
            let p1_row = p1[row_start(v, r)..][..v - r].iter().zip(&st[r..v]);
            p1_row.chain(p2[r * o..][..o].iter().zip(&st[v..n]))
        };
        head_products::<X, L, R, KP, _>(&t, pairs, k, &mut ps, r * k, 1);
    }
    for r in v..n {
        let pairs = || p3[row_start(o, r - v)..][..n - r].iter().zip(&st[r..n]);
        head_products::<X, L, R, KP, _>(&t, pairs, k, &mut ps, r * k, 1);
    }
    let zero = [0u64; L];
    if tails {
        // the last limbs two rows at a time, those of P1 ‖ P2 and those of P3 apart, the diagonal
        // entry of the first row with a zero one for the second
        for r in (0..v).step_by(2) {
            let first = row_start(v, r);
            let diagonal = core::iter::once((&p1[first], &zero, &st[r]));
            if r + 1 < v {
                let second = row_start(v, r + 1);
                let rest = p1[first + 1..][..v - r - 1]
                    .iter()
                    .zip(&p1[second..][..v - r - 1])
                    .chain(p2[r * o..][..o].iter().zip(&p2[(r + 1) * o..][..o]))
                    .zip(&st[r + 1..n])
                    .map(|((a, b), tables)| (a, b, tables));
                let rows = (r * k, Some(r * k + k));
                tail_products::<X, L, KP, _>(&t, diagonal.chain(rest), k, &mut ps, rows, 1);
            } else {
                let rest = p1[first + 1..][..v - r - 1]
                    .iter()
                    .chain(&p2[r * o..][..o])
                    .zip(&st[r + 1..n])
                    .map(|(a, tables)| (a, &zero, tables));
                tail_products::<X, L, KP, _>(
                    &t,
                    diagonal.chain(rest),
                    k,
                    &mut ps,
                    (r * k, None),
                    1,
                );
            }
        }
        for r in (v..n).step_by(2) {
            let first = row_start(o, r - v);
            let diagonal = core::iter::once((&p3[first], &zero, &st[r]));
            if r + 1 < n {
                let second = row_start(o, r + 1 - v);
                let rest = p3[first + 1..][..n - r - 1]
                    .iter()
                    .zip(&p3[second..][..n - r - 1])
                    .zip(&st[r + 1..n])
                    .map(|((a, b), tables)| (a, b, tables));
                let rows = (r * k, Some(r * k + k));
                tail_products::<X, L, KP, _>(&t, diagonal.chain(rest), k, &mut ps, rows, 1);
            } else {
                let rest = p3[first + 1..][..n - r - 1]
                    .iter()
                    .zip(&st[r + 1..n])
                    .map(|(a, tables)| (a, &zero, tables));
                tail_products::<X, L, KP, _>(
                    &t,
                    diagonal.chain(rest),
                    k,
                    &mut ps,
                    (r * k, None),
                    1,
                );
            }
        }
    }
    // Λ into column 0 of PS: S PS then puts Λ s_i in entry (i, 0) of SPS
    for (r, lam) in lambda.iter().enumerate().take(n) {
        gf16::add(&mut ps[r * k], lam);
    }
    // SPS = S PS, k × k, column by column
    let mut sps = zeroed::<[u64; L]>(k * k);
    for c in 0..k {
        let pairs = || (0..n).map(|r| (&ps[r * k + c], &st[r]));
        head_products::<X, L, R, KP, _>(&t, pairs, k, &mut sps, c, k);
    }
    if tails {
        // the last limbs two columns at a time
        for c in (0..k).step_by(2) {
            let c2 = (c + 1 < k).then_some(c + 1);
            let entries = ps
                .chunks_exact(k)
                .zip(&st)
                .map(|(row, tables)| (&row[c], c2.map_or(&zero, |c2| &row[c2]), tables));
            tail_products::<X, L, KP, _>(&t, entries, k, &mut sps, (c, c2), k);
        }
    }
    sps
}

/// [`row_products`], but without the last limb of each m-vector where [`shared_tails`] holds: the
/// caller adds those with [`tail_products`].
#[inline]
#[target_feature(enable = "neon")]
fn head_products<'a, X: Xor3, const L: usize, const R: usize, const NP: usize, I>(
    t: &Tables,
    pairs: impl Fn() -> I,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) where
    I: Iterator<Item = (&'a [u64; L], &'a [[u8; 16]; NP])>,
{
    if shared_tails::<L, R, NP>() {
        for c in 0..R - 1 {
            chunk_pass::<X, L, R, NP, _>(t, pairs(), c, n, out, first, stride);
        }
    } else {
        row_products::<X, L, R, NP, _>(t, pairs, n, out, first, stride);
    }
}

/// The most rows that the search for a pivot visits: 33 past the first row a full-rank matrix
/// allows, plus `ncols − nrows ≤ 3` (MAYO_3 and MAYO_5).
const WINDOW_MAX: usize = 40;

/// The echelon form of [`crate::solve::echelon_form`] on rows of bytes, sixteen elements a
/// register (MAYO-C's `neon/echelon_form_loop.h`): the same window, the same selections, so the
/// same matrix. The pivot row gathers the rows of the window under masks, is scaled by `TBL`
/// with the table of the inverse of its pivot, written into the current row with a bit select if
/// the pivot is not zero, and eliminated from the rows below by `TBL` with the table of each
/// row's element (zero above the current row). Every register of a row takes part, as in the
/// reference: MAYO-C's optimized loops skip the registers before the pivot column, which is exact
/// while each row of the window was eliminated in the columns before, but not when so many
/// columns lacked a pivot that the current row fell below the window (a matrix of rank below `m`,
/// which the tests include).
#[inline(never)]
#[target_feature(enable = "neon")]
fn echelon_form_in<const W: usize>(a: &mut [u8], nrows: usize, ncols: usize) {
    debug_assert_eq!(ncols.div_ceil(16), W);
    debug_assert!(ncols - nrows + 33 <= WINDOW_MAX);
    let t = Tables::load();
    let mut rows = SecretVec::from_vec(zeroed::<[[u8; 16]; W]>(nrows));
    for (row, src) in rows.iter_mut().zip(a.chunks_exact(ncols)) {
        row.as_flattened_mut()[..ncols].copy_from_slice(src);
    }
    let mut selected = [0u64; WINDOW_MAX];
    let mut current = 0usize;
    for pivot_col in 0..ncols {
        let lower = (pivot_col + nrows).saturating_sub(ncols);
        let upper = (nrows - 1).min(pivot_col);
        let last = (nrows - 1).min(upper + 32);
        let (word, lane) = (pivot_col / 16, pivot_col % 16);
        // the current row, and the rows below it while the pivot so far is zero
        let mut pivot = 0u8;
        let mut still_zero = u64::MAX;
        for row in lower..=last {
            let value = rows[row][word][lane];
            let (eq, gt) = (eq_mask(row, current), gt_mask(row, current));
            let take = eq | (gt & still_zero);
            selected[row - lower] = take;
            pivot ^= take as u8 & value;
            still_zero &= eq_mask(usize::from(value), 0) | !(eq | gt);
        }
        let pivot_is_zero = eq_mask(usize::from(pivot), 0);
        let mut pivot_row = [vdupq_n_u8(0); W];
        for row in lower..=last {
            let mask = vdupq_n_u8(selected[row - lower] as u8);
            for (j, pr) in pivot_row.iter_mut().enumerate() {
                // SAFETY: a register of a row is sixteen bytes.
                let x = unsafe { vld1q_u8(rows[row][j].as_ptr()) };
                *pr = veorq_u8(*pr, vandq_u8(mask, x));
            }
        }
        let inverse = multab1(&t, gf16::inv(pivot));
        for pr in pivot_row.iter_mut() {
            *pr = vqtbl1q_u8(inverse, *pr);
        }
        // the rows that may be the current one: it becomes the scaled pivot row if the pivot is
        // not zero, and the rows below it lose their element in the pivot column
        for row in lower..=upper {
            let below = gt_mask(row, current) as u8;
            let tab = multab1(&t, below & rows[row][word][lane]);
            let copy = vdupq_n_u8((eq_mask(row, current) & !pivot_is_zero) as u8);
            for (j, &pr) in pivot_row.iter().enumerate() {
                let dst = rows[row][j].as_mut_ptr();
                // SAFETY: a register of a row is sixteen bytes.
                unsafe {
                    let x = vbslq_u8(copy, pr, vld1q_u8(dst));
                    vst1q_u8(dst, veorq_u8(x, vqtbl1q_u8(tab, pr)));
                }
            }
        }
        // the rows past `upper`, all below the current one but in the elimination's arithmetic
        for row in upper + 1..nrows {
            let below = gt_mask(row, current) as u8;
            let tab = multab1(&t, below & rows[row][word][lane]);
            for (j, &pr) in pivot_row.iter().enumerate() {
                let dst = rows[row][j].as_mut_ptr();
                // SAFETY: a register of a row is sixteen bytes.
                unsafe { vst1q_u8(dst, veorq_u8(vld1q_u8(dst), vqtbl1q_u8(tab, pr))) };
            }
        }
        current += (!pivot_is_zero & 1) as usize;
    }
    for (row, dst) in rows.iter().zip(a.chunks_exact_mut(ncols)) {
        dst.copy_from_slice(&row.as_flattened()[..ncols]);
    }
    selected.zeroize();
}

/// `y − A r` into the last column of the `m` rows of `a` (`k·o + 1` elements one a byte), as
/// [`crate::solve::subtract_a_times_r`]: sixteen products a register, `x^(log a + log r)` masked
/// where either is zero, summed along the row and folded once (MAYO-C's `EF_mat_vec_mul`, which
/// multiplies with `PMUL`).
#[inline(never)]
#[target_feature(enable = "neon")]
fn subtract_a_times_r_in<const W: usize>(a: &mut [u8], y: &[u8], r: &[u8], ko: usize) {
    let t = Tables::load();
    let cols = ko + 1;
    debug_assert_eq!(cols.div_ceil(16), W);
    // r by registers, zero past k·o (the column of y among them), its logarithms and non-zero lanes
    let mut padded = [[0u8; 16]; W];
    padded.as_flattened_mut()[..ko].copy_from_slice(r);
    let mut log_r = [vdupq_n_u8(0); W];
    let mut nonzero_r = [vdupq_n_u8(0); W];
    for ((lr, nz), bytes) in log_r.iter_mut().zip(nonzero_r.iter_mut()).zip(&padded) {
        // SAFETY: a register of `padded` is sixteen bytes.
        let rv = unsafe { vld1q_u8(bytes.as_ptr()) };
        *lr = vqtbl1q_u8(t.log, rv);
        *nz = vtstq_u8(rv, rv);
    }
    // each row through a padded copy, so that no load runs past the row or the matrix
    let mut row_copy = [[0u8; 16]; W];
    for (row, &yi) in a.chunks_exact_mut(cols).zip(y) {
        row_copy.as_flattened_mut()[..cols].copy_from_slice(row);
        let mut sum = vdupq_n_u8(0);
        for ((bytes, &lr), &nz) in row_copy.iter().zip(&log_r).zip(&nonzero_r) {
            // SAFETY: a register of `row_copy` is sixteen bytes.
            let av = unsafe { vld1q_u8(bytes.as_ptr()) };
            let product = vqtbl2q_u8(t.exp, vaddq_u8(vqtbl1q_u8(t.log, av), lr));
            sum = veorq_u8(sum, vandq_u8(product, vandq_u8(vtstq_u8(av, av), nz)));
        }
        row[ko] = yi ^ (xor_bytes(sum) & 0xf);
    }
    padded.as_flattened_mut().zeroize();
    row_copy.as_flattened_mut().zeroize();
}

/// Sixteen bytes of ones, then sixteen of zeros: the sixteen bytes at `16 − n` keep the first `n`.
const FIRST_LANES: [u8; 32] = {
    let mut t = [0u8; 32];
    let mut i = 0;
    while i < 16 {
        t[i] = 0xff;
        i += 1;
    }
    t
};

/// The 16 × 16 bytes at `src` (rows `ss` bytes apart) transposed into `dst` (rows `ds` bytes
/// apart), `dst[j·ds + i] = src[i·ss + j]`, by `ZIP1` and `ZIP2` of ever wider lanes (MAYO-C's
/// `ef_transpose_16x16`).
///
/// # Safety
/// The sixteen rows of sixteen bytes at `src` and at `dst` are inside their buffers.
#[inline]
#[target_feature(enable = "neon")]
unsafe fn transpose_16x16(src: *const u8, ss: usize, dst: *mut u8, ds: usize) {
    let mut r = [vdupq_n_u8(0); 16];
    let mut t = [vdupq_n_u8(0); 16];
    for (i, ri) in r.iter_mut().enumerate() {
        // SAFETY: row `i` of the block at `src` is inside the caller's buffer.
        *ri = unsafe { vld1q_u8(src.add(i * ss)) };
    }
    for i in 0..8 {
        t[2 * i] = vzip1q_u8(r[2 * i], r[2 * i + 1]);
        t[2 * i + 1] = vzip2q_u8(r[2 * i], r[2 * i + 1]);
    }
    let (u16s, u8s) = (vreinterpretq_u16_u8, vreinterpretq_u8_u16);
    for g in 0..4 {
        let (a, b, c, d) = (t[4 * g], t[4 * g + 1], t[4 * g + 2], t[4 * g + 3]);
        r[4 * g] = u8s(vzip1q_u16(u16s(a), u16s(c)));
        r[4 * g + 1] = u8s(vzip2q_u16(u16s(a), u16s(c)));
        r[4 * g + 2] = u8s(vzip1q_u16(u16s(b), u16s(d)));
        r[4 * g + 3] = u8s(vzip2q_u16(u16s(b), u16s(d)));
    }
    let (u32s, u8w) = (vreinterpretq_u32_u8, vreinterpretq_u8_u32);
    for h in 0..2 {
        for j in 0..4 {
            let (a, b) = (r[8 * h + j], r[8 * h + j + 4]);
            t[8 * h + 2 * j] = u8w(vzip1q_u32(u32s(a), u32s(b)));
            t[8 * h + 2 * j + 1] = u8w(vzip2q_u32(u32s(a), u32s(b)));
        }
    }
    let (u64s, u8d) = (vreinterpretq_u64_u8, vreinterpretq_u8_u64);
    for j in 0..8 {
        r[2 * j] = u8d(vzip1q_u64(u64s(t[j]), u64s(t[j + 8])));
        r[2 * j + 1] = u8d(vzip2q_u64(u64s(t[j]), u64s(t[j + 8])));
    }
    for (i, &ri) in r.iter().enumerate() {
        // SAFETY: row `i` of the block at `dst` is inside the caller's buffer.
        unsafe { vst1q_u8(dst.add(i * ds), ri) };
    }
}

/// The back substitution of [`crate::solve::back_substitution`] (MAYO-C's `EF_backsub`): the
/// coefficient columns of `a` transposed once, so that the rows above lose `u` times their element
/// in a column sixteen at a time, with `TBL` and the table of `u`. The column that a row's leading
/// one may be in is `y` itself at most, read live, as in the portable code.
#[inline(never)]
#[target_feature(enable = "neon")]
fn back_substitution_in(a: &mut [u8], x: &mut [u8], m: usize, ko: usize) {
    let cols = ko + 1;
    assert!(m >= 16 && ko >= 16 && a.len() == m * cols && x.len() > ko);
    let t = Tables::load();
    let stride = m.div_ceil(16) * 16;
    // column c of the coefficients in tt[c·stride..][..m], zero past m; the last block of each
    // axis anchored at its end, overlapping the one before with the same values
    let mut tt = SecretVec::from_vec(vec![0u8; ko * stride]);
    for bc in 0..ko.div_ceil(16) {
        let col = (16 * bc).min(ko - 16);
        for br in 0..m.div_ceil(16) {
            let i = (16 * br).min(m - 16);
            // SAFETY: rows i..i + 16 < m and columns col..col + 16 ≤ ko of `a`, and rows
            // col..col + 16 ≤ ko and columns i..i + 16 ≤ stride of `tt`.
            unsafe {
                transpose_16x16(
                    a.as_ptr().add(i * cols + col),
                    cols,
                    tt.as_mut_ptr().add(col * stride + i),
                    stride,
                );
            }
        }
    }
    let mut y = SecretVec::from_vec(vec![0u8; stride]);
    for (yi, row) in y.iter_mut().zip(a.chunks_exact(cols)) {
        *yi = row[ko];
    }
    for row in (0..m).rev() {
        let mut finished = 0u8;
        let col_upper_bound = (row + 32 / (m - row)).min(ko);
        let (full, rem) = (row / 16, row % 16);
        // SAFETY: the sixteen bytes at 16 − rem are inside the 32 of the table.
        let above = unsafe { vld1q_u8(FIRST_LANES.as_ptr().add(16 - rem)) };
        for col in row..=col_upper_bound {
            let elt = if col < ko {
                a[row * cols + col]
            } else {
                y[row]
            };
            let correct = (!eq_mask(usize::from(elt), 0) as u8) & !finished;
            let u = correct & y[row];
            x[col] ^= u;
            let tab = multab1(&t, u);
            // the rows 0..row, sixteen a register, the last register masked to the rows below
            // `row`; row < m ≤ stride, so register `full` is inside `y`
            for c in 0..=full {
                // SAFETY: the sixteen bytes at 16c ≤ 16·full < stride are inside `y`, and inside
                // column `col` of `tt` when col < ko.
                unsafe {
                    let yp = y.as_mut_ptr().add(16 * c);
                    let yv = vld1q_u8(yp);
                    let cv = if col < ko {
                        vld1q_u8(tt.as_ptr().add(col * stride + 16 * c))
                    } else {
                        yv
                    };
                    let mut product = vqtbl1q_u8(tab, cv);
                    if c == full {
                        product = vandq_u8(product, above);
                    }
                    vst1q_u8(yp, veorq_u8(yv, product));
                }
            }
            finished |= correct;
        }
    }
}

/// The XOR of the sixteen bytes of `v`, folded in the vector register (`EXT`, `EOR`) and moved out
/// as one byte (`UMOV`), three data-independent-time instructions (DDI 0487 M.d). Written as
/// assembly because LLVM turns any fold written with intrinsics into its XOR reduction, which
/// moves a half of the register to a general-purpose register with `FMOV`, an instruction that the
/// manual does not list.
#[inline]
fn xor_bytes(v: uint8x16_t) -> u8 {
    let byte: u32;
    // SAFETY: the instructions read and write only the registers named here, with no memory, stack
    // or flags.
    unsafe {
        asm!(
            "ext {t:v}.16b, {v:v}.16b, {v:v}.16b, #8",
            "eor {v:v}.16b, {v:v}.16b, {t:v}.16b",
            "ext {t:v}.16b, {v:v}.16b, {v:v}.16b, #4",
            "eor {v:v}.16b, {v:v}.16b, {t:v}.16b",
            "ext {t:v}.16b, {v:v}.16b, {v:v}.16b, #2",
            "eor {v:v}.16b, {v:v}.16b, {t:v}.16b",
            "ext {t:v}.16b, {v:v}.16b, {v:v}.16b, #1",
            "eor {v:v}.16b, {v:v}.16b, {t:v}.16b",
            "umov {b:w}, {v:v}.b[0]",
            v = inout(vreg) v => _,
            t = out(vreg) _,
            b = out(reg) byte,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    byte as u8
}

// The entry points of the products: each body twice, with two `EOR` and with `EOR3`.

/// [`p3_upper_body`] with two `EOR`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn p3_upper_in<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &mut [[u64; L]],
    o: &[u8],
) -> Vec<[u64; L]> {
    p3_upper_body::<Eor2, L, R, OP>(p, p1, p2, o)
}

/// [`p3_upper_body`] with `EOR3`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn p3_upper_in_sha3<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &mut [[u64; L]],
    o: &[u8],
) -> Vec<[u64; L]> {
    p3_upper_body::<Eor3, L, R, OP>(p, p1, p2, o)
}

/// [`p1p1t_times_o_body`] with two `EOR`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn p1p1t_times_o_in<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    o: &[u8],
    l: &mut [[u64; L]],
) {
    p1p1t_times_o_body::<Eor2, L, R, OP>(p, p1, o, l)
}

/// [`p1p1t_times_o_body`] with `EOR3`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn p1p1t_times_o_in_sha3<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    o: &[u8],
    l: &mut [[u64; L]],
) {
    p1p1t_times_o_body::<Eor3, L, R, OP>(p, p1, o, l)
}

/// [`m_and_vpv_body`] with two `EOR`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[target_feature(enable = "neon")]
fn m_and_vpv_in<const L: usize, const R: usize, const KP: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2_or_l: &[[u64; L]],
    use_l: bool,
    ot: &[[[u8; 16]; OP]],
    vt: &[[[u8; 16]; KP]],
    lambda: &[[u64; L]],
    buf: &mut crate::matrix::SignBuffers,
) {
    m_and_vpv_body::<Eor2, L, R, KP, OP>(p, p1, p2_or_l, use_l, ot, vt, lambda, buf)
}

/// [`m_and_vpv_body`] with `EOR3`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[target_feature(enable = "neon")]
fn m_and_vpv_in_sha3<const L: usize, const R: usize, const KP: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2_or_l: &[[u64; L]],
    use_l: bool,
    ot: &[[[u8; 16]; OP]],
    vt: &[[[u8; 16]; KP]],
    lambda: &[[u64; L]],
    buf: &mut crate::matrix::SignBuffers,
) {
    m_and_vpv_body::<Eor3, L, R, KP, OP>(p, p1, p2_or_l, use_l, ot, vt, lambda, buf)
}

/// [`sps_body`] with two `EOR`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn sps_in<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &[[u64; L]],
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    sps_body::<Eor2, L, R, KP>(p, p1, p2, p3, s, lambda)
}

/// [`sps_body`] with `EOR3`.
#[inline(never)]
#[target_feature(enable = "neon")]
fn sps_in_sha3<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &[[u64; L]],
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    sps_body::<Eor3, L, R, KP>(p, p1, p2, p3, s, lambda)
}

// The entry points for the rest of the crate. The kernels above carry `#[target_feature(enable =
// "neon")]`, which makes their intrinsics callable without `unsafe`, and calling them needs the
// feature in the caller's context too: each wrapper below vouches for it.

/// The tables of the rows of `O` ([`o_multabs_in`]).
pub(crate) fn o_multabs<const OP: usize>(p: &Params, o: &[u8]) -> SecretVec<[[u8; 16]; OP]> {
    // SAFETY: this module is compiled only where NEON is part of the target.
    unsafe { o_multabs_in::<OP>(p, o) }
}

/// The tables of the columns of `V` ([`v_multabs_in`]).
pub(crate) fn v_multabs<const KP: usize>(
    p: &Params,
    v: &[u8],
    out: &mut SecretVec<[[u8; 16]; KP]>,
) {
    // SAFETY: as for `o_multabs`.
    unsafe { v_multabs_in::<KP>(p, v, out) }
}

/// `P3` of key generation ([`p3_upper_body`]).
pub(crate) fn p3_upper<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &mut [[u64; L]],
    o: &[u8],
) -> Vec<[u64; L]> {
    if eor3() {
        // SAFETY: NEON is part of the target, and the processor has FEAT_SHA3 ([`eor3`]).
        unsafe { p3_upper_in_sha3::<L, R, OP>(p, p1, p2, o) }
    } else {
        // SAFETY: as for `o_multabs`.
        unsafe { p3_upper_in::<L, R, OP>(p, p1, p2, o) }
    }
}

/// `L` of the expanded secret key ([`p1p1t_times_o_body`]).
pub(crate) fn p1p1t_times_o<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    o: &[u8],
    l: &mut [[u64; L]],
) {
    if eor3() {
        // SAFETY: NEON is part of the target, and the processor has FEAT_SHA3 ([`eor3`]).
        unsafe { p1p1t_times_o_in_sha3::<L, R, OP>(p, p1, o, l) }
    } else {
        // SAFETY: as for `o_multabs`.
        unsafe { p1p1t_times_o_in::<L, R, OP>(p, p1, o, l) }
    }
}

/// One attempt of signing ([`m_and_vpv_body`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn m_and_vpv<const L: usize, const R: usize, const KP: usize, const OP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2_or_l: &[[u64; L]],
    use_l: bool,
    ot: &[[[u8; 16]; OP]],
    vt: &[[[u8; 16]; KP]],
    lambda: &[[u64; L]],
    buf: &mut crate::matrix::SignBuffers,
) {
    if eor3() {
        // SAFETY: NEON is part of the target, and the processor has FEAT_SHA3 ([`eor3`]).
        unsafe { m_and_vpv_in_sha3::<L, R, KP, OP>(p, p1, p2_or_l, use_l, ot, vt, lambda, buf) }
    } else {
        // SAFETY: as for `o_multabs`.
        unsafe { m_and_vpv_in::<L, R, KP, OP>(p, p1, p2_or_l, use_l, ot, vt, lambda, buf) }
    }
}

/// `S P Sᵀ` of verification ([`sps_body`]).
pub(crate) fn sps<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: &[[u64; L]],
    p2: &[[u64; L]],
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    if eor3() {
        // SAFETY: NEON is part of the target, and the processor has FEAT_SHA3 ([`eor3`]).
        unsafe { sps_in_sha3::<L, R, KP>(p, p1, p2, p3, s, lambda) }
    } else {
        // SAFETY: as for `o_multabs`.
        unsafe { sps_in::<L, R, KP>(p, p1, p2, p3, s, lambda) }
    }
}

/// `y − A r` of signing ([`subtract_a_times_r_in`]).
pub(crate) fn subtract_a_times_r<const W: usize>(a: &mut [u8], y: &[u8], r: &[u8], ko: usize) {
    // SAFETY: as for `o_multabs`.
    unsafe { subtract_a_times_r_in::<W>(a, y, r, ko) }
}

/// The back substitution of signing ([`back_substitution_in`]).
pub(crate) fn back_substitution(a: &mut [u8], x: &mut [u8], m: usize, ko: usize) {
    // SAFETY: this module is compiled only where NEON is part of the target.
    unsafe { back_substitution_in(a, x, m, ko) }
}

/// The echelon form of signing ([`echelon_form_in`]).
pub(crate) fn echelon_form<const W: usize>(a: &mut [u8], nrows: usize, ncols: usize) {
    // SAFETY: as for `o_multabs`.
    unsafe { echelon_form_in::<W>(a, nrows, ncols) }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;
    use crate::matrix::{self, SignBuffers};
    use crate::params::with_shape;

    fn random_mvecs<const L: usize>(rng: &mut StdRng, m: usize, len: usize) -> Vec<[u64; L]> {
        (0..len)
            .map(|_| {
                let mut v: [u64; L] = core::array::from_fn(|_| rng.random());
                if !m.is_multiple_of(16) {
                    v[L - 1] &= (1u64 << (4 * (m % 16))) - 1;
                }
                v
            })
            .collect()
    }

    fn random_elements(rng: &mut StdRng, len: usize) -> Vec<u8> {
        (0..len).map(|_| rng.random_range(0..16)).collect()
    }

    /// Buffers for both backends: the portable one needs `P1ᵀ Vᵀ` apart.
    fn buffers(p: &Params) -> SignBuffers {
        // `P1ᵀ Vᵀ` apart, as the portable products of a key without `L` keep it
        SignBuffers::new(p, false, true)
    }

    fn kernels_match<
        const L: usize,
        const R: usize,
        const K: usize,
        const KP: usize,
        const O: usize,
        const OP: usize,
    >(
        p: &Params,
    ) {
        let mut rng = StdRng::seed_from_u64(0x6e65_6f6e);
        let (n, m, v, o, k) = (p.n(), p.m(), p.v(), p.o(), p.k());
        let name = p.name();
        for _ in 0..3 {
            let p1 = random_mvecs::<L>(&mut rng, m, triangle(v));
            let p2 = random_mvecs::<L>(&mut rng, m, v * o);
            let p3 = random_mvecs::<L>(&mut rng, m, triangle(o));
            let lambda = random_mvecs::<L>(&mut rng, m, n);
            let o_el = random_elements(&mut rng, v * o);
            let om = matrix::masks(&o_el);

            let (mut p2a, mut p2b) = (p2.clone(), p2.clone());
            let a = matrix::p3_upper::<L, O>(p, &p1, &mut p2a, &om);
            let b = p3_upper::<L, R, OP>(p, &p1, &mut p2b, &o_el);
            assert_eq!(a, b, "P3, {name}");
            assert_eq!(p2a, p2b, "P1 O + P2, {name}");

            let (mut la, mut lb) = (p2.clone(), p2.clone());
            matrix::p1p1t_times_o::<L, O>(p, &p1, &om, &mut la);
            p1p1t_times_o::<L, R, OP>(p, &p1, &o_el, &mut lb);
            assert_eq!(la, lb, "(P1 + P1ᵀ) O + P2, {name}");

            let v_el = random_elements(&mut rng, k * v);
            let mut vm = vec![gf16::Masks::default(); k * v];
            matrix::masks_transposed(&v_el, k, &mut vm);
            let mut vt = SecretVec::new();
            v_multabs::<KP>(p, &v_el, &mut vt);
            let ot = o_multabs::<OP>(p, &o_el);
            for (use_l, w) in [(false, &p2), (true, &la)] {
                let (mut ba, mut bb) = (buffers(p), buffers(p));
                matrix::m_and_vpv::<L, K, O>(p, &p1, w, use_l, &om, &vm, &lambda, &mut ba);
                m_and_vpv::<L, R, KP, OP>(p, &p1, w, use_l, &ot, &vt, &lambda, &mut bb);
                assert_eq!(*ba.m, *bb.m, "M, use_l = {use_l}, {name}");
                assert_eq!(*ba.vpv, *bb.vpv, "VPV, use_l = {use_l}, {name}");
            }

            let s = random_elements(&mut rng, k * n);
            assert_eq!(
                matrix::sps::<L, K>(p, &p1, &p2, &p3, &s, &lambda),
                sps::<L, R, KP>(p, &p1, &p2, &p3, &s, &lambda),
                "S P Sᵀ, {name}"
            );
        }
    }

    /// The verification of the sets whose last limbs two rows share (MAYO_1, MAYO_3, MAYO_5), with
    /// an odd number of rows of `P1 ‖ P2` and of `P3` too, which leaves one row of each alone.
    #[test]
    fn shared_tails_with_odd_numbers_of_rows() {
        let mut rng = StdRng::seed_from_u64(0x7461_696c);
        for p in [
            Params::MAYO_1.with_oil(9),
            Params::MAYO_3.with_oil(11),
            Params::MAYO_5.with_oil(13),
        ] {
            with_shape!(p, [L = m_vec_limbs, R = m_vec_regs, K = k, KP = k_pairs] => {
                assert!(shared_tails::<L, R, KP>());
                let (n, m, v, o, k) = (p.n(), p.m(), p.v(), p.o(), p.k());
                assert!(v % 2 == 1 && o % 2 == 1);
                let p1 = random_mvecs::<L>(&mut rng, m, triangle(v));
                let p2 = random_mvecs::<L>(&mut rng, m, v * o);
                let p3 = random_mvecs::<L>(&mut rng, m, triangle(o));
                let lambda = random_mvecs::<L>(&mut rng, m, n);
                let s = random_elements(&mut rng, k * n);
                assert_eq!(
                    matrix::sps::<L, K>(&p, &p1, &p2, &p3, &s, &lambda),
                    sps::<L, R, KP>(&p, &p1, &p2, &p3, &s, &lambda),
                    "S P Sᵀ, {} with o = {o}",
                    p.name()
                );
            });
        }
    }

    #[test]
    fn kernels_agree_with_the_portable_ones() {
        for &p in Params::ALL {
            with_shape!(p, [L = m_vec_limbs, R = m_vec_regs, K = k, KP = k_pairs, O = o, OP = o_pairs] => {
                kernels_match::<L, R, K, KP, O, OP>(&p)
            });
        }
    }

    /// The products with two `EOR` and with `EOR3` (where the processor has FEAT_SHA3), each entry
    /// point called directly, whatever [`eor3`] picks, against the portable ones.
    fn both_xors_match<
        const L: usize,
        const R: usize,
        const K: usize,
        const KP: usize,
        const O: usize,
        const OP: usize,
    >(
        p: &Params,
        sha3: bool,
    ) {
        let mut rng = StdRng::seed_from_u64(0x656f_7233);
        let (n, m, v, o, k) = (p.n(), p.m(), p.v(), p.o(), p.k());
        let name = p.name();
        let p1 = random_mvecs::<L>(&mut rng, m, triangle(v));
        let p2 = random_mvecs::<L>(&mut rng, m, v * o);
        let p3 = random_mvecs::<L>(&mut rng, m, triangle(o));
        let lambda = random_mvecs::<L>(&mut rng, m, n);
        let o_el = random_elements(&mut rng, v * o);
        let om = matrix::masks(&o_el);
        let v_el = random_elements(&mut rng, k * v);
        let mut vm = vec![gf16::Masks::default(); k * v];
        matrix::masks_transposed(&v_el, k, &mut vm);
        let mut vt = SecretVec::new();
        v_multabs::<KP>(p, &v_el, &mut vt);
        let ot = o_multabs::<OP>(p, &o_el);
        let s = random_elements(&mut rng, k * n);

        let mut p2a = p2.clone();
        let want_p3 = matrix::p3_upper::<L, O>(p, &p1, &mut p2a, &om);
        let mut want_l = p2.clone();
        matrix::p1p1t_times_o::<L, O>(p, &p1, &om, &mut want_l);
        let want_sps = matrix::sps::<L, K>(p, &p1, &p2, &p3, &s, &lambda);
        let mut want_sign = buffers(p);
        matrix::m_and_vpv::<L, K, O>(p, &p1, &p2, false, &om, &vm, &lambda, &mut want_sign);

        for eor3 in [false, true] {
            if eor3 && !sha3 {
                continue;
            }
            let (mut p2b, mut l, mut sign) = (p2.clone(), p2.clone(), buffers(p));
            // SAFETY: NEON is part of the target, and the `EOR3` entries run only where the
            // processor has FEAT_SHA3 (`sha3`).
            let (got_p3, got_sps) = unsafe {
                if eor3 {
                    p1p1t_times_o_in_sha3::<L, R, OP>(p, &p1, &o_el, &mut l);
                    m_and_vpv_in_sha3::<L, R, KP, OP>(
                        p, &p1, &p2, false, &ot, &vt, &lambda, &mut sign,
                    );
                    (
                        p3_upper_in_sha3::<L, R, OP>(p, &p1, &mut p2b, &o_el),
                        sps_in_sha3::<L, R, KP>(p, &p1, &p2, &p3, &s, &lambda),
                    )
                } else {
                    p1p1t_times_o_in::<L, R, OP>(p, &p1, &o_el, &mut l);
                    m_and_vpv_in::<L, R, KP, OP>(p, &p1, &p2, false, &ot, &vt, &lambda, &mut sign);
                    (
                        p3_upper_in::<L, R, OP>(p, &p1, &mut p2b, &o_el),
                        sps_in::<L, R, KP>(p, &p1, &p2, &p3, &s, &lambda),
                    )
                }
            };
            assert_eq!(got_p3, want_p3, "P3, EOR3 {eor3}, {name}");
            assert_eq!(p2b, p2a, "P1 O + P2, EOR3 {eor3}, {name}");
            assert_eq!(l, want_l, "(P1 + P1ᵀ) O + P2, EOR3 {eor3}, {name}");
            assert_eq!(got_sps, want_sps, "S P Sᵀ, EOR3 {eor3}, {name}");
            assert_eq!(*sign.m, *want_sign.m, "M, EOR3 {eor3}, {name}");
            assert_eq!(*sign.vpv, *want_sign.vpv, "VPV, EOR3 {eor3}, {name}");
        }
    }

    #[test]
    fn both_xors_agree_with_the_portable_products() {
        let sha3 = cfg!(target_feature = "sha3") || std::arch::is_aarch64_feature_detected!("sha3");
        eprintln!(
            "FEAT_SHA3 on this processor: {sha3}, the dispatch takes EOR3: {}",
            eor3()
        );
        // the dispatch sees the processor's features only with the feature `std`, the target's
        // without it
        let seen = cfg!(target_feature = "sha3") || (cfg!(feature = "std") && sha3);
        assert_eq!(eor3(), seen && !cfg!(quadric_mayo_backend = "neon"));
        for &p in Params::ALL {
            with_shape!(p, [L = m_vec_limbs, R = m_vec_regs, K = k, KP = k_pairs, O = o, OP = o_pairs] => {
                both_xors_match::<L, R, K, KP, O, OP>(&p, sha3)
            });
        }
    }

    #[test]
    fn echelon_form_agrees_with_the_portable_one() {
        let mut rng = StdRng::seed_from_u64(0x6e65_6f6f);
        for &p in Params::ALL {
            let (m, cols) = (p.m(), p.k() * p.o() + 1);
            for trial in 0..12 {
                let mut a = random_elements(&mut rng, m * cols);
                match trial % 4 {
                    // rank below m: a row repeated
                    1 => {
                        let first = a[..cols].to_vec();
                        a[(m - 1) * cols..].copy_from_slice(&first);
                    }
                    // a zero column in the middle, and zero pivots to skip
                    2 => {
                        for row in 0..m {
                            a[row * cols + cols / 2] = 0;
                        }
                    }
                    // sparse rows: few non-zero elements
                    3 => {
                        for e in a.iter_mut() {
                            if rng.random_range(0..8) != 0 {
                                *e = 0;
                            }
                        }
                    }
                    _ => {}
                }
                let mut b = a.clone();
                with_shape!(p, [W = row_words] => {
                    crate::solve::echelon_form::<W>(&mut a, m, cols);
                    echelon_form::<W>(&mut b, m, cols);
                });
                assert_eq!(a, b, "{} trial {trial}", p.name());
            }
        }
    }

    #[test]
    fn transpose_transposes() {
        let mut rng = StdRng::seed_from_u64(0x6e65_6f71);
        let (rows, cols, ds) = (20, 37, 24);
        let src = random_elements(&mut rng, rows * cols);
        for (i0, j0) in [(0, 0), (4, 21), (3, 7)] {
            let mut dst = vec![0u8; 16 * ds];
            // SAFETY: rows i0..i0 + 16 < 20 and columns j0..j0 + 16 < 37 of `src`, and the sixteen
            // rows of sixteen bytes of `dst`.
            unsafe {
                transpose_16x16(src.as_ptr().add(i0 * cols + j0), cols, dst.as_mut_ptr(), ds)
            };
            for i in 0..16 {
                for j in 0..16 {
                    assert_eq!(
                        dst[j * ds + i],
                        src[(i0 + i) * cols + j0 + j],
                        "({i0}, {j0}) {i} {j}"
                    );
                }
            }
        }
    }

    /// The back substitution against the portable one, on the echelon forms of random systems of
    /// full rank.
    #[test]
    fn back_substitution_agrees_with_the_portable_one() {
        let mut rng = StdRng::seed_from_u64(0x6e65_6f72);
        for &p in Params::ALL {
            let (m, ko) = (p.m(), p.k() * p.o());
            let cols = ko + 1;
            let mut done = 0;
            while done < 6 {
                let mut a = random_elements(&mut rng, m * cols);
                with_shape!(p, [W = row_words] => crate::solve::echelon_form::<W>(&mut a, m, cols));
                if a[(m - 1) * cols..][..ko].iter().all(|&e| e == 0) {
                    continue;
                }
                let mut x = random_elements(&mut rng, ko + 1);
                x[ko] = 0;
                let (mut a2, mut x2) = (a.clone(), x.clone());
                crate::solve::back_substitution(&mut a, &mut x, m, ko);
                back_substitution(&mut a2, &mut x2, m, ko);
                assert_eq!(x, x2, "{}", p.name());
                done += 1;
            }
        }
    }

    #[test]
    fn a_times_r_agrees_with_the_portable_one() {
        let mut rng = StdRng::seed_from_u64(0x6e65_6f70);
        for &p in Params::ALL {
            let (m, ko) = (p.m(), p.k() * p.o());
            for _ in 0..10 {
                // the last column holds anything: both overwrite it
                let mut a = random_elements(&mut rng, m * (ko + 1));
                let y = random_elements(&mut rng, m);
                let r = random_elements(&mut rng, ko);
                let mut b = a.clone();
                crate::solve::subtract_a_times_r(&mut a, &y, &r, ko);
                with_shape!(p, [W = row_words] => subtract_a_times_r::<W>(&mut b, &y, &r, ko));
                assert_eq!(a, b, "{}", p.name());
            }
        }
    }

    #[test]
    fn tables_hold_the_products() {
        // SAFETY: NEON is part of the target of this module.
        let t = unsafe { Tables::load() };
        for a in 0..16u8 {
            for b in 0..16u8 {
                let mut bytes = [0u8; 16];
                // SAFETY: as above, and the store writes the sixteen bytes of `bytes`.
                unsafe { vst1q_u8(bytes.as_mut_ptr(), multab2(&t, a, b)) };
                for (i, &byte) in bytes.iter().enumerate() {
                    let i = i as u8;
                    assert_eq!(
                        byte,
                        gf16::mul(a, i) | (gf16::mul(b, i) << 4),
                        "{a}, {b}, {i}"
                    );
                }
            }
        }
    }
}
