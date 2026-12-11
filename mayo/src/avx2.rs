//! The AVX2 backend of x86-64: the products of m-vectors by scalars with table lookups in vector
//! registers, after MAYO-C's `AVX2/shuffle_arithmetic.h`, as the NEON backend does on AArch64. The
//! baseline of x86-64 lacks AVX2, so it is detected at run time ([`detect`]): the kernels take an
//! [`Avx2`] token, which only [`detect`] makes.
//!
//! A table of two scalars `a` and `b` holds `a·i | (b·i) << 4` in byte `i`, the same bytes as on
//! NEON, copied into both 128-bit lanes of a register because `VPSHUFB` looks up within each
//! lane. An m-vector is read 32 bytes at a time (the last load at limb `L − 4`, overlapping the one
//! before when `L` is not a multiple of 4) and split into its low and high nibbles, `VPSHUFB` with
//! those as indices gives the products, and shifts with masks sort the nibbles back into m-vectors
//! once per row (MAYO-C's `DISENTANGLE_AND_ACCUMULATE_M_VECS`).
//!
//! The tables are built without loads at addresses that depend on a scalar and without
//! multiplications: `a·i = x^((log a + log i) mod 15)`, the logarithm and the powers of `x` by
//! `PSHUFB` on constant tables in registers, masked to zero where `a = 0` or `i = 0`. So the only
//! operation whose time could depend on a secret is the table lookup itself, as with `PSHUFB` in
//! quadric-uov and `TBL` on NEON. No branch and no memory address depends on a secret.

use core::arch::x86_64::{
    __m128i, __m256i, _mm_add_epi8, _mm_and_si128, _mm_andnot_si128, _mm_cmpeq_epi8,
    _mm_cmpgt_epi8, _mm_cvtsi32_si128, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_or_si128,
    _mm_set1_epi8, _mm_setzero_si128, _mm_shuffle_epi8, _mm_sll_epi64, _mm_slli_epi16,
    _mm_srl_epi64, _mm_srli_si128, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8,
    _mm_unpackhi_epi16, _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi8,
    _mm_unpacklo_epi16, _mm_unpacklo_epi32, _mm_unpacklo_epi64, _mm_xor_si128, _mm256_add_epi8,
    _mm256_and_si256, _mm256_andnot_si256, _mm256_blendv_epi8, _mm256_broadcastsi128_si256,
    _mm256_castsi256_si128, _mm256_cmpeq_epi8, _mm256_cmpgt_epi8, _mm256_extracti128_si256,
    _mm256_loadu_si256, _mm256_or_si256, _mm256_permute2x128_si256, _mm256_set1_epi8,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_sll_epi64, _mm256_slli_epi16,
    _mm256_srl_epi64, _mm256_srli_epi16, _mm256_storeu_si256, _mm256_sub_epi8,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi64, _mm256_xor_si256,
};

use alloc::{vec, vec::Vec};
use zeroize::Zeroize;

use crate::gf16;
use crate::params::{Params, triangle};
use crate::solve::{eq_mask, gt_mask};
use crate::wiped::Wiped;

/// Proof that the processor has AVX2, made only by [`detect`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Avx2(());

/// [`Avx2`] if the processor has AVX2: detected at run time with the feature `std` (cached by the
/// standard library after the first call), and otherwise only if the target enables AVX2 at
/// compile time. Never with `--cfg quadric_mayo_backend="portable"`.
pub(crate) fn detect() -> Option<Avx2> {
    #[cfg(feature = "std")]
    let avx2 = std::arch::is_x86_feature_detected!("avx2");
    #[cfg(not(feature = "std"))]
    let avx2 = cfg!(target_feature = "avx2");
    if avx2 && !cfg!(quadric_mayo_backend = "portable") {
        Some(Avx2(()))
    } else {
        None
    }
}

/// `x^k` in GF(16) for `k = 0, …, 14` (`x` generates the multiplicative group, of order 15), and
/// 0 in byte 15, which no reduced exponent indexes.
const EXP15: [u8; 16] = {
    let mut t = [0u8; 16];
    let mut v = 1u8;
    let mut k = 0;
    while k < 15 {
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
        t[EXP15[k] as usize] = k as u8;
        k += 1;
    }
    t
};

/// All ones but in lane 0: the products `a·0` are zero.
const NONZERO_LANES: [u8; 16] = {
    let mut t = [0xffu8; 16];
    t[0] = 0;
    t
};

/// 32 zero bytes, then 32 bytes of ones: the 32 bytes at offset `32 − s` keep all but the first `s`.
const KEEP_MASKS: [u8; 64] = {
    let mut t = [0u8; 64];
    let mut i = 32;
    while i < 64 {
        t[i] = 0xff;
        i += 1;
    }
    t
};

/// The constant tables of [`multab1`] and the nibble mask, loaded once per kernel.
#[derive(Clone, Copy)]
struct Tables {
    log: __m128i,
    exp: __m128i,
    nonzero: __m128i,
    fourteen: __m128i,
    fifteen: __m128i,
    low: __m256i,
}

impl Tables {
    #[inline]
    #[target_feature(enable = "avx2")]
    fn load() -> Self {
        // SAFETY: each load reads sixteen bytes of a constant array that has them.
        unsafe {
            Self {
                log: _mm_loadu_si128(LOG.as_ptr().cast()),
                exp: _mm_loadu_si128(EXP15.as_ptr().cast()),
                nonzero: _mm_loadu_si128(NONZERO_LANES.as_ptr().cast()),
                fourteen: _mm_set1_epi8(14),
                fifteen: _mm_set1_epi8(15),
                low: _mm256_set1_epi8(0x0f),
            }
        }
    }
}

/// `b·i` in byte `i`, for a nibble `b`: `x^(log b + log i)`, the exponent at most 28 and reduced
/// by 15 where it reaches 15 (a compare and a subtraction), zero where `b = 0` or `i = 0`. Every
/// lookup is a `PSHUFB` on a constant table in a register.
#[inline]
#[target_feature(enable = "avx2")]
fn multab1(t: &Tables, b: u8) -> __m128i {
    let bv = _mm_set1_epi8(b as i8);
    let sum = _mm_add_epi8(_mm_shuffle_epi8(t.log, bv), t.log);
    let wraps = _mm_cmpgt_epi8(sum, t.fourteen);
    let exponent = _mm_sub_epi8(sum, _mm_and_si128(wraps, t.fifteen));
    let product = _mm_shuffle_epi8(t.exp, exponent);
    let b_is_zero = _mm_cmpeq_epi8(bv, _mm_setzero_si128());
    _mm_and_si128(_mm_andnot_si128(b_is_zero, product), t.nonzero)
}

/// The table of two scalars: `a·i | (b·i) << 4` in byte `i`. The shift of 16-bit lanes moves no
/// bit across a byte, every byte of the second table being below 16.
#[inline]
#[target_feature(enable = "avx2")]
fn multab2(t: &Tables, a: u8, b: u8) -> __m128i {
    _mm_or_si128(multab1(t, a), _mm_slli_epi16::<4>(multab1(t, b)))
}

/// The products of the field, `a·b` in byte `b` of row `a`, for the tables of public scalars.
static PRODUCTS: [[u8; 16]; 16] = {
    let mut table = [[0u8; 16]; 16];
    let mut a = 0;
    while a < 16 {
        let mut b = 0;
        while b < 16 {
            let mut p = 0u8;
            let mut i = 0;
            while i < 4 {
                if (a >> i) & 1 == 1 {
                    p ^= (b as u8) << i;
                }
                i += 1;
            }
            // x^4 = x + 1, x^5 = x^2 + x, x^6 = x^3 + x^2, as `gf16::mul`
            let top = p & 0xf0;
            table[a][b] = (p ^ (top >> 4) ^ (top >> 3)) & 0x0f;
            b += 1;
        }
        a += 1;
    }
    table
};

/// [`multabs`] for public scalars, the signature in verification: each table from two rows of
/// [`PRODUCTS`] that the scalars index, as MAYO-C's `mayo_S1_multabs`, where `multabs` computes
/// every table without a load at an index that could be secret.
#[target_feature(enable = "avx2")]
fn multabs_public<const NP: usize>(
    rows: usize,
    count: usize,
    scalar: impl Fn(usize, usize) -> u8,
    out: &mut Vec<[[u8; 16]; NP]>,
) {
    debug_assert_eq!(count.div_ceil(2), NP);
    out.clear();
    for r in 0..rows {
        let mut tables = [[0u8; 16]; NP];
        for (pair, table) in tables.iter_mut().enumerate() {
            let a = &PRODUCTS[usize::from(scalar(r, 2 * pair) & 0xf)];
            let b = if 2 * pair + 1 < count {
                &PRODUCTS[usize::from(scalar(r, 2 * pair + 1) & 0xf)]
            } else {
                &PRODUCTS[0]
            };
            // SAFETY: the loads read the sixteen bytes of a row and the store writes those of
            // `table`. The shift of 16-bit lanes moves no bit across a byte, every product being
            // below 16.
            unsafe {
                let a = _mm_loadu_si128(a.as_ptr().cast());
                let b = _mm_slli_epi16::<4>(_mm_loadu_si128(b.as_ptr().cast()));
                _mm_storeu_si128(table.as_mut_ptr().cast(), _mm_or_si128(a, b));
            }
        }
        out.push(tables);
    }
}

/// The tables of `rows` rows of scalars, `NP` tables of two scalars each, as the NEON backend's:
/// table `p` of row `r` holds `scalar(r, 2p)` and `scalar(r, 2p + 1)`, the latter zero past `count`.
#[target_feature(enable = "avx2")]
fn multabs<const NP: usize>(
    rows: usize,
    count: usize,
    scalar: impl Fn(usize, usize) -> u8,
    out: &mut Vec<[[u8; 16]; NP]>,
) {
    debug_assert_eq!(count.div_ceil(2), NP);
    let t = Tables::load();
    out.clear();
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
            unsafe { _mm_storeu_si128(table.as_mut_ptr().cast(), multab2(&t, a, b)) };
        }
        out.push(tables);
    }
}

// The kernels below that end in `_in` stay functions of their own, as on NEON.

/// The tables of the rows of `O` (`v × o`, one element a byte): `⌈o/2⌉` per row.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn o_multabs_in<const OP: usize>(p: &Params, o: &[u8]) -> Wiped<[[u8; 16]; OP]> {
    let od = p.o();
    let mut out = Wiped::with_capacity(p.v());
    multabs::<OP>(p.v(), od, |r, j| o[r * od + j], &mut out);
    out
}

/// The tables of the columns of `V` (`k × v`): `⌈k/2⌉` per column `c`, of `V[2p][c]` and
/// `V[2p + 1][c]`.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn v_multabs_in<const KP: usize>(p: &Params, v: &[u8], out: &mut Vec<[[u8; 16]; KP]>) {
    let vd = p.v();
    multabs::<KP>(vd, p.k(), |c, j| v[j * vd + c], out);
}

/// A table of two scalars in both lanes of a register.
#[inline]
#[target_feature(enable = "avx2")]
fn load_table(table: &[u8; 16]) -> __m256i {
    // SAFETY: a table is sixteen bytes.
    _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(table.as_ptr().cast()) })
}

/// The byte offset of load `c` of an m-vector of `L` limbs in `R` loads of 32 bytes.
#[inline(always)]
const fn offset<const L: usize, const R: usize>(c: usize) -> usize {
    if c + 1 == R { 8 * L - 32 } else { 32 * c }
}

/// The accumulators of one row: for each table, the products with the low and with the high
/// nibbles of the `R` loads of an m-vector.
type Acc<const R: usize, const NP: usize> = [[[__m256i; R]; 2]; NP];

/// `acc += e · tables` (`MULTIPLY_ACCUMULATE_M_VEC`).
#[inline]
#[target_feature(enable = "avx2")]
fn madd_entry<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Acc<R, NP>,
    e: &[u64; L],
    tables: &[[u8; 16]; NP],
) {
    // SAFETY: an m-vector has its 8·L bytes.
    unsafe { madd_at::<L, R, NP>(t, acc, e.as_ptr().cast(), tables) }
}

/// [`madd_entry`] for the m-vector whose 8·L bytes start at `e`, where they need not be whole
/// limbs: in the packed layout (`MB` bytes an m-vector, [`Run::Packed`]) the bytes past the first
/// `MB` belong to the next m-vector, and their products land in the padding of the results, which
/// the caller ignores.
///
/// # Safety
/// The 8·L bytes from `e` are readable.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn madd_at<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Acc<R, NP>,
    e: *const u8,
    tables: &[[u8; 16]; NP],
) {
    debug_assert_eq!(L.div_ceil(4), R);
    let mut lo = [_mm256_setzero_si256(); R];
    let mut hi = [_mm256_setzero_si256(); R];
    for c in 0..R {
        // SAFETY: 8·L ≥ 32 bytes are readable from `e` and the offset leaves 32 of them.
        let x = unsafe { _mm256_loadu_si256(e.add(offset::<L, R>(c)).cast()) };
        lo[c] = _mm256_and_si256(x, t.low);
        hi[c] = _mm256_and_si256(_mm256_srli_epi16::<4>(x), t.low);
    }
    for (pair, table) in acc.iter_mut().zip(tables) {
        let tab = load_table(table);
        for c in 0..R {
            pair[0][c] = _mm256_xor_si256(pair[0][c], _mm256_shuffle_epi8(tab, lo[c]));
            pair[1][c] = _mm256_xor_si256(pair[1][c], _mm256_shuffle_epi8(tab, hi[c]));
        }
    }
}

/// The products of the two scalars of a table from its accumulators: `(first, second)`, with
/// `t = (high ^ (low >> 4)) & 0x0f`, `first = low ^ (t << 4)` and `second = high ^ t`. The shifts
/// of 16-bit lanes carry no bit across a byte that the masks keep.
#[inline]
#[target_feature(enable = "avx2")]
fn disentangle(t: &Tables, low: __m256i, high: __m256i) -> (__m256i, __m256i) {
    let mixed = _mm256_and_si256(_mm256_xor_si256(high, _mm256_srli_epi16::<4>(low)), t.low);
    (
        _mm256_xor_si256(low, _mm256_slli_epi16::<4>(mixed)),
        _mm256_xor_si256(high, mixed),
    )
}

/// `out[first + j·stride] += product j` for the `n ≤ 2·NP` products of a row. The last 32 bytes of
/// each m-vector are read before the others are written, so that the limbs that two loads share
/// are added once.
///
/// `Site`, the type of the closure of rows of [`products`], makes one copy of this function for
/// each product, called from one place, which LLVM inlines whatever its size.
#[inline]
#[target_feature(enable = "avx2")]
fn flush<const L: usize, const R: usize, const NP: usize, Site>(
    t: &Tables,
    acc: Acc<R, NP>,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) {
    for (pair_index, pair) in acc.iter().enumerate() {
        let mut products = [[_mm256_setzero_si256(); R]; 2];
        for c in 0..R {
            let (a, b) = disentangle(t, pair[0][c], pair[1][c]);
            products[0][c] = a;
            products[1][c] = b;
        }
        for (half, product) in products.iter().enumerate() {
            let j = 2 * pair_index + half;
            if j >= n {
                break;
            }
            let dst = out[first + j * stride].as_mut_ptr().cast::<u8>();
            // SAFETY: every load and store stays in the 8·L bytes of the m-vector `dst` (8·L ≥ 32).
            unsafe {
                let last = _mm256_loadu_si256(dst.add(8 * L - 32).cast());
                for (c, &r) in product.iter().enumerate() {
                    if c + 1 == R {
                        _mm256_storeu_si256(dst.add(8 * L - 32).cast(), _mm256_xor_si256(last, r));
                    } else {
                        let d = dst.add(32 * c).cast::<__m256i>();
                        _mm256_storeu_si256(d, _mm256_xor_si256(_mm256_loadu_si256(d), r));
                    }
                }
            }
        }
    }
}

/// The accumulators of one load of 32 bytes of a row: for each table, the products with the low
/// and with the high nibbles.
type Chunk<const NP: usize> = [[__m256i; 2]; NP];

/// The most accumulators that a row keeps in registers at once. AVX2 has sixteen vector registers,
/// and the nibbles of an m-vector, a table and the mask take some: above this, a row is taken one
/// load of 32 bytes at a time, each pass reloading the tables. Measured on an AMD EPYC (Zen 3) with
/// 8, 12, 16 and 24 (2026-12-02): 8 and 12 alike, 16 spilled and slowed key generation of MAYO_1
/// by 29 %, 24 slowed MAYO_3 by 8 to 29 %.
const SINGLE_PASS_MAX: usize = 12;

/// The most accumulators with which the runs of whole slices take two entries a turn of the loop:
/// with 12 (six tables a load, those of `k` for MAYO_3 and MAYO_5) the second entry's nibbles
/// spilled to the stack at every turn and slowed verification by 8 to 19 % on the EPYC, with 10
/// (the tables of `k` for MAYO_1, of `o` for MAYO_3) and 6 (of `k` for MAYO_2) the loops stay in
/// registers, and MAYO_2's take MAYO-C's 21 instructions an entry.
const UNROLL_MAX: usize = 10;

/// [`madd_entry`] for load `c` of the m-vector only.
#[inline]
#[target_feature(enable = "avx2")]
fn madd_chunk<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Chunk<NP>,
    e: &[u64; L],
    c: usize,
    tables: &[[u8; 16]; NP],
) {
    // SAFETY: an m-vector has its 8·L bytes.
    unsafe { madd_chunk_at::<L, R, NP>(t, acc, e.as_ptr().cast(), c, tables) }
}

/// [`madd_chunk`] for the m-vector whose 8·L bytes start at `e`, as [`madd_at`].
///
/// # Safety
/// The 8·L bytes from `e` are readable.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn madd_chunk_at<const L: usize, const R: usize, const NP: usize>(
    t: &Tables,
    acc: &mut Chunk<NP>,
    e: *const u8,
    c: usize,
    tables: &[[u8; 16]; NP],
) {
    // SAFETY: 8·L ≥ 32 bytes are readable from `e` and the offset leaves 32 of them.
    let x = unsafe { _mm256_loadu_si256(e.add(offset::<L, R>(c)).cast()) };
    let lo = _mm256_and_si256(x, t.low);
    let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(x), t.low);
    for (pair, table) in acc.iter_mut().zip(tables) {
        let tab = load_table(table);
        pair[0] = _mm256_xor_si256(pair[0], _mm256_shuffle_epi8(tab, lo));
        pair[1] = _mm256_xor_si256(pair[1], _mm256_shuffle_epi8(tab, hi));
    }
}

/// [`flush`] for load `c`. The last load of an m-vector whose limbs are not a multiple of 4
/// repeats, in its first `32·R − 8·L` bytes, limbs that the pass of the load before added already:
/// only the bytes past them are added.
///
/// `Site`, the type of the closure of rows of [`products`], makes one copy of this function for
/// each product, called from one place, which LLVM inlines whatever its size.
#[allow(clippy::too_many_arguments)]
#[inline]
#[target_feature(enable = "avx2")]
fn flush_chunk<const L: usize, const R: usize, const NP: usize, Site>(
    t: &Tables,
    acc: Chunk<NP>,
    c: usize,
    n: usize,
    out: &mut [[u64; L]],
    first: usize,
    stride: usize,
) {
    let skip = if c + 1 == R { 32 * R - 8 * L } else { 0 };
    // SAFETY: 32 − skip ≤ 32 and the 32 bytes from there are inside the 64 of the mask table.
    let keep = unsafe { _mm256_loadu_si256(KEEP_MASKS.as_ptr().add(32 - skip).cast()) };
    for (pair_index, pair) in acc.iter().enumerate() {
        let (a, b) = disentangle(t, pair[0], pair[1]);
        for (half, r) in [a, b].into_iter().enumerate() {
            let j = 2 * pair_index + half;
            if j >= n {
                break;
            }
            // SAFETY: the 32 bytes at the offset are inside the m-vector (8·L ≥ offset + 32).
            unsafe {
                let dst = out[first + j * stride]
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(offset::<L, R>(c))
                    .cast::<__m256i>();
                let sum = _mm256_xor_si256(_mm256_loadu_si256(dst), _mm256_and_si256(r, keep));
                _mm256_storeu_si256(dst, sum);
            }
        }
    }
}

/// The entries of a row of a product that go with consecutive tables: entry `i` with `tables[i]`.
/// A row is two runs, the second often [`Run::NONE`], each walked by a loop of its own: up to 0.2.2
/// a row was an iterator, and a chain of two cost each entry a test of which half it was in.
#[derive(Clone, Copy)]
enum Run<'a, const L: usize, const NP: usize> {
    /// Entry `i` is `entries[i]`.
    Slice {
        entries: &'a [[u64; L]],
        tables: &'a [[[u8; 16]; NP]],
    },
    /// Entry `i` is `entries[first + i·step]`, column `first` of a matrix of `step` columns.
    Strided {
        entries: &'a [[u64; L]],
        first: usize,
        step: usize,
        tables: &'a [[[u8; 16]; NP]],
    },
    /// Entry `i` is entry `(i, r)` of the upper triangular `dim × dim` matrix `entries` stored row
    /// by row ([`row_start`]). From entry `(c, r)` to entry `(c + 1, r)` the index grows by
    /// `dim − c − 1`, as MAYO-C's `pos += V_MAX − c − 1` in `P1t_times_Vt`.
    Column {
        entries: &'a [[u64; L]],
        dim: usize,
        r: usize,
        tables: &'a [[[u8; 16]; NP]],
    },
    /// Entry `i` is the m-vector whose bytes start at `bytes[i·stride]`, `stride` the bytes of an
    /// m-vector packed (`MB`, MAYO-C's `PINV`). Each entry's loads read 8·L bytes, so `bytes`
    /// holds 8·L − `stride` more past the last entry ([`packed_slack`]).
    Packed {
        bytes: &'a [u8],
        stride: usize,
        tables: &'a [[[u8; 16]; NP]],
    },
    /// [`Run::Column`] of the upper triangular `dim × dim` matrix packed in `bytes` as in
    /// [`Run::Packed`]: entry `(c, r)` starts at byte `(row_start(dim, c) + r − c)·stride`.
    PackedColumn {
        bytes: &'a [u8],
        stride: usize,
        dim: usize,
        r: usize,
        tables: &'a [[[u8; 16]; NP]],
    },
}

/// The bytes that the products of verification read past the last m-vector packed: the 8·L − MB
/// past its `MB` bytes, kept zero at the end of an expanded public key ([`Run::Packed`]).
pub(crate) const fn packed_slack<const L: usize>(mb: usize) -> usize {
    8 * L - mb
}

/// The start of the walk of a packed run: the first entry, after the check that every entry's 8·L
/// bytes are inside `bytes`.
#[inline(always)]
fn packed_start<const L: usize, T>(bytes: &[u8], stride: usize, tables: &[T]) -> *const u8 {
    if let Some(last) = tables.len().checked_sub(1) {
        assert!(
            last * stride + 8 * L <= bytes.len(),
            "a packed run reads past its bytes"
        );
    }
    bytes.as_ptr()
}

impl<const L: usize, const NP: usize> Run<'_, L, NP> {
    /// No entry.
    const NONE: Self = Run::Slice {
        entries: &[],
        tables: &[],
    };
}

/// `acc + Σ_i entry_i · tables_i` over a run ([`madd_entry`] for each entry). The loops stay in
/// functions with AVX2 (no closure through an iterator's `fold`, whose code has no AVX2 and so
/// cannot take the products in), and the accumulators go in and out by value: their address never
/// escapes to a function that is not inlined, so LLVM keeps them in registers through the loops.
///
/// `Site`, the type of the closure of rows of [`products`], makes one copy of this function for
/// each product, called from one place, which LLVM inlines whatever its size.
#[inline]
#[target_feature(enable = "avx2")]
fn madd_run<const L: usize, const R: usize, const NP: usize, Site>(
    t: &Tables,
    mut acc: Acc<R, NP>,
    run: Run<'_, L, NP>,
) -> Acc<R, NP> {
    match run {
        Run::Slice { entries, tables } if 2 * R * NP <= UNROLL_MAX => {
            // two entries a turn of the loop, as MAYO-C's loops come out of GCC
            let n = entries.len().min(tables.len());
            let (e2, e1) = entries[..n].as_chunks::<2>();
            let (t2, t1) = tables[..n].as_chunks::<2>();
            for (e, table) in e2.iter().zip(t2) {
                madd_entry(t, &mut acc, &e[0], &table[0]);
                madd_entry(t, &mut acc, &e[1], &table[1]);
            }
            for (e, table) in e1.iter().zip(t1) {
                madd_entry(t, &mut acc, e, table);
            }
        }
        Run::Slice { entries, tables } => {
            for (e, table) in entries.iter().zip(tables) {
                madd_entry(t, &mut acc, e, table);
            }
        }
        Run::Strided {
            entries,
            first,
            step,
            tables,
        } => {
            let mut pos = first;
            for table in tables {
                madd_entry(t, &mut acc, &entries[pos], table);
                pos += step;
            }
        }
        Run::Column {
            entries,
            dim,
            r,
            tables,
        } => {
            let mut pos = r;
            for (c, table) in tables.iter().enumerate() {
                madd_entry(t, &mut acc, &entries[pos], table);
                pos += dim - 1 - c;
            }
        }
        Run::Packed {
            bytes,
            stride,
            tables,
        } if 2 * R * NP <= UNROLL_MAX => {
            let mut e = packed_start::<L, _>(bytes, stride, tables);
            let (t2, t1) = tables.as_chunks::<2>();
            for table in t2 {
                // SAFETY: entries i and i + 1 start `i·stride` and `(i + 1)·stride` bytes into
                // `bytes`, which holds the 8·L bytes of each (`packed_start`).
                unsafe {
                    madd_at::<L, R, NP>(t, &mut acc, e, &table[0]);
                    madd_at::<L, R, NP>(t, &mut acc, e.wrapping_add(stride), &table[1]);
                }
                e = e.wrapping_add(2 * stride);
            }
            if let [table] = t1 {
                // SAFETY: as above, for the last entry.
                unsafe { madd_at::<L, R, NP>(t, &mut acc, e, table) };
            }
        }
        Run::Packed {
            bytes,
            stride,
            tables,
        } => {
            let mut e = packed_start::<L, _>(bytes, stride, tables);
            for table in tables {
                // SAFETY: entry i starts `i·stride` bytes into `bytes`, which holds its 8·L bytes
                // (`packed_start`).
                unsafe {
                    madd_at::<L, R, NP>(t, &mut acc, e, table);
                };
                e = e.wrapping_add(stride);
            }
        }
        Run::PackedColumn {
            bytes,
            stride,
            dim,
            r,
            tables,
        } => {
            let mut pos = r * stride;
            for (c, table) in tables.iter().enumerate() {
                let e = &bytes[pos..][..8 * L];
                // SAFETY: `e` holds the 8·L bytes of the entry.
                unsafe { madd_at::<L, R, NP>(t, &mut acc, e.as_ptr(), table) };
                pos += (dim - 1 - c) * stride;
            }
        }
    }
    acc
}

/// [`madd_run`] for load `c` of the m-vectors only ([`madd_chunk`]).
///
/// `Site`, the type of the closure of rows of [`products`], makes one copy of this function for
/// each product, called from one place, which LLVM inlines whatever its size.
#[inline]
#[target_feature(enable = "avx2")]
fn madd_chunk_run<const L: usize, const R: usize, const NP: usize, Site>(
    t: &Tables,
    mut acc: Chunk<NP>,
    run: Run<'_, L, NP>,
    c: usize,
) -> Chunk<NP> {
    match run {
        Run::Slice { entries, tables } if 2 * NP <= UNROLL_MAX => {
            let n = entries.len().min(tables.len());
            let (e2, e1) = entries[..n].as_chunks::<2>();
            let (t2, t1) = tables[..n].as_chunks::<2>();
            for (e, table) in e2.iter().zip(t2) {
                madd_chunk::<L, R, NP>(t, &mut acc, &e[0], c, &table[0]);
                madd_chunk::<L, R, NP>(t, &mut acc, &e[1], c, &table[1]);
            }
            for (e, table) in e1.iter().zip(t1) {
                madd_chunk::<L, R, NP>(t, &mut acc, e, c, table);
            }
        }
        Run::Slice { entries, tables } => {
            for (e, table) in entries.iter().zip(tables) {
                madd_chunk::<L, R, NP>(t, &mut acc, e, c, table);
            }
        }
        Run::Strided {
            entries,
            first,
            step,
            tables,
        } => {
            let mut pos = first;
            for table in tables {
                madd_chunk::<L, R, NP>(t, &mut acc, &entries[pos], c, table);
                pos += step;
            }
        }
        Run::Column {
            entries,
            dim,
            r,
            tables,
        } => {
            let mut pos = r;
            for (i, table) in tables.iter().enumerate() {
                madd_chunk::<L, R, NP>(t, &mut acc, &entries[pos], c, table);
                pos += dim - 1 - i;
            }
        }
        Run::Packed {
            bytes,
            stride,
            tables,
        } if 2 * NP <= UNROLL_MAX => {
            let mut e = packed_start::<L, _>(bytes, stride, tables);
            let (t2, t1) = tables.as_chunks::<2>();
            for table in t2 {
                // SAFETY: entries i and i + 1 start `i·stride` and `(i + 1)·stride` bytes into
                // `bytes`, which holds the 8·L bytes of each (`packed_start`).
                unsafe {
                    madd_chunk_at::<L, R, NP>(t, &mut acc, e, c, &table[0]);
                    let next = e.wrapping_add(stride);
                    madd_chunk_at::<L, R, NP>(t, &mut acc, next, c, &table[1]);
                }
                e = e.wrapping_add(2 * stride);
            }
            if let [table] = t1 {
                // SAFETY: as above, for the last entry.
                unsafe { madd_chunk_at::<L, R, NP>(t, &mut acc, e, c, table) };
            }
        }
        Run::Packed {
            bytes,
            stride,
            tables,
        } => {
            let mut e = packed_start::<L, _>(bytes, stride, tables);
            for table in tables {
                // SAFETY: entry i starts `i·stride` bytes into `bytes`, which holds its 8·L bytes
                // (`packed_start`).
                unsafe {
                    madd_chunk_at::<L, R, NP>(t, &mut acc, e, c, table);
                };
                e = e.wrapping_add(stride);
            }
        }
        Run::PackedColumn {
            bytes,
            stride,
            dim,
            r,
            tables,
        } => {
            let mut pos = r * stride;
            for (i, table) in tables.iter().enumerate() {
                let e = &bytes[pos..][..8 * L];
                // SAFETY: `e` holds the 8·L bytes of the entry.
                unsafe { madd_chunk_at::<L, R, NP>(t, &mut acc, e.as_ptr(), c, table) };
                pos += (dim - 1 - i) * stride;
            }
        }
    }
    acc
}

/// The first of the two runs of a row, for the copies of [`madd_run`] (`Site`).
enum FirstRun {}

/// The second of the two runs of a row, for the copies of [`madd_run`] (`Site`).
enum SecondRun {}

/// The rows `0..rows` of a product: with `(runs, first) = row(i)`, row `i` adds `Σ s_j · e` to
/// `out[first + j·stride]` over the entries `e` of the runs and the scalars `s_j` of their tables,
/// for the `n ≤ 2·NP` scalars, in one pass if the accumulators fit ([`SINGLE_PASS_MAX`]), else one
/// load of 32 bytes at a time.
///
/// Each product calls this from one place with a closure of its own type, so that this function,
/// [`madd_run`], [`flush`] and the like have one copy for each product (and for each of the two
/// runs) and one caller each, which LLVM inlines whatever their size, and the kind of each run is
/// known where it is walked, the loops of the other kinds gone. The
/// rows are then code without a call: a call after the loops, which no vector register outlives in
/// the x86-64 ABI, made LLVM store each accumulator to the stack after each entry (MAYO_5).
#[inline]
#[target_feature(enable = "avx2")]
fn products<'a, const L: usize, const R: usize, const NP: usize, F>(
    t: &Tables,
    rows: usize,
    row: F,
    n: usize,
    out: &mut [[u64; L]],
    stride: usize,
) where
    F: Fn(usize) -> ([Run<'a, L, NP>; 2], usize),
{
    for i in 0..rows {
        let (runs, first) = row(i);
        let [run_a, run_b] = runs;
        if 2 * R * NP <= SINGLE_PASS_MAX {
            let mut sum: Acc<R, NP> = [[[_mm256_setzero_si256(); R]; 2]; NP];
            sum = madd_run::<L, R, NP, (F, FirstRun)>(t, sum, run_a);
            sum = madd_run::<L, R, NP, (F, SecondRun)>(t, sum, run_b);
            flush::<L, R, NP, F>(t, sum, n, out, first, stride);
        } else {
            for c in 0..R {
                let mut sum: Chunk<NP> = [[_mm256_setzero_si256(); 2]; NP];
                sum = madd_chunk_run::<L, R, NP, (F, FirstRun)>(t, sum, run_a, c);
                sum = madd_chunk_run::<L, R, NP, (F, SecondRun)>(t, sum, run_b, c);
                flush_chunk::<L, R, NP, F>(t, sum, c, n, out, first, stride);
            }
        }
    }
}

/// The index of the first entry of row `r` of an upper triangular `dim × dim` matrix stored row by
/// row.
#[inline(always)]
fn row_start(dim: usize, r: usize) -> usize {
    r * dim - r * r.saturating_sub(1) / 2
}

/// `P1` of key generation, of the expanded secret key and of signing: in whole limbs, or packed
/// (`MB` bytes an m-vector, at least [`packed_slack`] bytes after it, as the stream gives them), as
/// MAYO-C reads it where an m-vector has padding. The bytes past an m-vector then land in the
/// padding of the products, which the readers of each product clear or ignore.
#[derive(Clone, Copy)]
pub(crate) enum P1<'a, const L: usize> {
    Limbs(&'a [[u64; L]]),
    Packed(&'a [u8]),
}

/// `acc += P1 O` (`P1_times_O`), `v × o`.
#[target_feature(enable = "avx2")]
fn p1_times_o<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o, mb) = (p.v(), p.o(), p.m_bytes());
    let t = Tables::load();
    let row = |r: usize| {
        let run = match p1 {
            P1::Limbs(p1) => Run::Slice {
                entries: &p1[row_start(v, r)..][..v - r],
                tables: &ot[r..v],
            },
            P1::Packed(bytes) => Run::Packed {
                bytes: &bytes[row_start(v, r) * mb..],
                stride: mb,
                tables: &ot[r..v],
            },
        };
        ([run, Run::NONE], r * o)
    };
    products::<L, R, OP, _>(&t, v, row, o, acc, 1);
}

/// `acc += Oᵀ W` for `W` of `v × o` m-vectors (`Ot_times_P1O_P2`), `o × o`.
#[target_feature(enable = "avx2")]
fn ot_times_w<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    w: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o) = (p.v(), p.o());
    let t = Tables::load();
    let column = |c: usize| {
        let run = Run::Strided {
            entries: w,
            first: c,
            step: o,
            tables: &ot[..v],
        };
        ([run, Run::NONE], c)
    };
    products::<L, R, OP, _>(&t, o, column, o, acc, o);
}

/// `Upper(Oᵀ P1 O + Oᵀ P2)`, as [`crate::matrix::p3_upper`]. `p2` becomes `P1 O + P2`.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn p3_upper_in<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    p2: &mut [[u64; L]],
    o: &[u8],
) -> Vec<[u64; L]> {
    let od = p.o();
    let ot = o_multabs_in::<OP>(p, o);
    p1_times_o::<L, R, OP>(p, p1, &ot, p2);
    let mut full = Wiped(vec![[0u64; L]; od * od]);
    ot_times_w::<L, R, OP>(p, p2, &ot, &mut full);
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

/// `L = (P1 + P1ᵀ) O + P2`, in place of `P2` (`P1P1t_times_O`).
#[inline(never)]
#[target_feature(enable = "avx2")]
fn p1p1t_times_o_in<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    o: &[u8],
    l: &mut [[u64; L]],
) {
    let (v, od, mb) = (p.v(), p.o(), p.m_bytes());
    let tables = o_multabs_in::<OP>(p, o);
    let ot: &[[[u8; 16]; OP]] = &tables;
    let t = Tables::load();
    let row = |r: usize| {
        let runs = match p1 {
            P1::Limbs(p1) => [
                Run::Column {
                    entries: p1,
                    dim: v,
                    r,
                    tables: &ot[..r],
                },
                Run::Slice {
                    entries: &p1[row_start(v, r) + 1..][..v - r - 1],
                    tables: &ot[r + 1..v],
                },
            ],
            P1::Packed(bytes) => [
                Run::PackedColumn {
                    bytes,
                    stride: mb,
                    dim: v,
                    r,
                    tables: &ot[..r],
                },
                Run::Packed {
                    bytes: &bytes[(row_start(v, r) + 1) * mb..],
                    stride: mb,
                    tables: &ot[r + 1..v],
                },
            ],
        };
        (runs, r * od)
    };
    products::<L, R, OP, _>(&t, v, row, od, l, 1);
}

/// `acc += P1 Vᵀ` (`P1_times_Vt`), `v × k`.
#[target_feature(enable = "avx2")]
fn p1_times_vt<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    vt: &[[[u8; 16]; KP]],
    acc: &mut [[u64; L]],
) {
    let (v, k, mb) = (p.v(), p.k(), p.m_bytes());
    let t = Tables::load();
    let row = |r: usize| {
        let run = match p1 {
            P1::Limbs(p1) => Run::Slice {
                entries: &p1[row_start(v, r)..][..v - r],
                tables: &vt[r..v],
            },
            P1::Packed(bytes) => Run::Packed {
                bytes: &bytes[row_start(v, r) * mb..],
                stride: mb,
                tables: &vt[r..v],
            },
        };
        ([run, Run::NONE], r * k)
    };
    products::<L, R, KP, _>(&t, v, row, k, acc, 1);
}

/// `acc += P1ᵀ Vᵀ` (`P1t_times_Vt`), `v × k`.
#[target_feature(enable = "avx2")]
fn p1t_times_vt<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    vt: &[[[u8; 16]; KP]],
    acc: &mut [[u64; L]],
) {
    let (v, k, mb) = (p.v(), p.k(), p.m_bytes());
    let t = Tables::load();
    let row = |r: usize| {
        let run = match p1 {
            P1::Limbs(p1) => Run::Column {
                entries: p1,
                dim: v,
                r,
                tables: &vt[..=r],
            },
            P1::Packed(bytes) => Run::PackedColumn {
                bytes,
                stride: mb,
                dim: v,
                r,
                tables: &vt[..=r],
            },
        };
        ([run, Run::NONE], r * k)
    };
    products::<L, R, KP, _>(&t, v, row, k, acc, 1);
}

/// `acc += V W` for `W` of `v × cols` m-vectors, `k × cols`.
#[target_feature(enable = "avx2")]
fn v_times_w<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    w: &[[u64; L]],
    cols: usize,
    vt: &[[[u8; 16]; KP]],
    acc: &mut [[u64; L]],
) {
    let (v, k) = (p.v(), p.k());
    let t = Tables::load();
    let column = |c: usize| {
        let run = Run::Strided {
            entries: w,
            first: c,
            step: cols,
            tables: &vt[..v],
        };
        ([run, Run::NONE], c)
    };
    products::<L, R, KP, _>(&t, cols, column, k, acc, cols);
}

/// `acc += Wᵀ O` for `W` of `v × k` m-vectors (`Ut_times_O`), `k × o`.
#[target_feature(enable = "avx2")]
fn wt_times_o<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    w: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let (v, o, k) = (p.v(), p.o(), p.k());
    let t = Tables::load();
    let column = |c: usize| {
        let run = Run::Strided {
            entries: w,
            first: c,
            step: k,
            tables: &ot[..v],
        };
        ([run, Run::NONE], c * o)
    };
    products::<L, R, OP, _>(&t, k, column, o, acc, 1);
}

/// `acc[c] += Σ_r O[r][c] λ_r` over the vinegar columns of Λ (`m_lambda_times_O`).
#[target_feature(enable = "avx2")]
fn lambda_times_o<const L: usize, const R: usize, const OP: usize>(
    p: &Params,
    lambda: &[[u64; L]],
    ot: &[[[u8; 16]; OP]],
    acc: &mut [[u64; L]],
) {
    let t = Tables::load();
    let v = p.v();
    let row = |_| {
        let run = Run::Slice {
            entries: &lambda[..v],
            tables: &ot[..v],
        };
        ([run, Run::NONE], 0)
    };
    products::<L, R, OP, _>(&t, 1, row, p.o(), acc, 1);
}

/// One attempt of signing, as the NEON backend's `m_and_vpv_in` and
/// [`crate::matrix::m_and_vpv`].
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[target_feature(enable = "avx2")]
fn m_and_vpv_in<const L: usize, const R: usize, const KP: usize, const OP: usize>(
    p: &Params,
    p1: P1<'_, L>,
    p2_or_l: &[[u64; L]],
    use_l: bool,
    ot: &[[[u8; 16]; OP]],
    vt: &[[[u8; 16]; KP]],
    lambda: &[[u64; L]],
    buf: &mut crate::matrix::SignBuffers,
) {
    use crate::matrix::mvecs_mut;
    let (v, o, k) = (p.v(), p.o(), p.k());
    let crate::matrix::SignBuffers { m, vpv, pv, .. } = buf;
    m.fill(0);
    vpv.fill(0);
    pv.fill(0);
    let (m, vpv, pv) = (mvecs_mut::<L>(m), mvecs_mut::<L>(vpv), mvecs_mut::<L>(pv));
    p1_times_vt::<L, R, KP>(p, p1, vt, pv);
    for r in 0..v {
        gf16::add(&mut pv[r * k], &lambda[r]);
    }
    v_times_w::<L, R, KP>(p, pv, k, vt, vpv);
    if use_l {
        v_times_w::<L, R, KP>(p, p2_or_l, o, vt, m);
        lambda_times_o::<L, R, OP>(p, lambda, ot, m);
    } else {
        p1t_times_vt::<L, R, KP>(p, p1, vt, pv);
        wt_times_o::<L, R, OP>(p, pv, ot, m);
        v_times_w::<L, R, KP>(p, p2_or_l, o, vt, m);
    }
    for col in 0..o {
        gf16::add(&mut m[col], &lambda[v + col]);
    }
}

/// `P1` and `P2` of verification: in whole limbs, or packed as the expanded public key keeps them
/// where an m-vector has padding (MAYO_3 and MAYO_5), `P1 ‖ P2` then `MB` bytes an m-vector and
/// [`packed_slack`] more.
#[derive(Clone, Copy)]
pub(crate) enum P12<'a, const L: usize> {
    Limbs(&'a [[u64; L]], &'a [[u64; L]]),
    Packed(&'a [u8]),
}

/// The `k × k` m-vectors `s_iᵀ P s_j` with `Λ s_i` added to entry `(i, 0)`, as
/// [`crate::matrix::sps`]. The signature is public: nothing here needs to be constant time. From
/// packed `P1` and `P2` the padding of the results holds the products of the bytes past each
/// m-vector, which [`crate::matrix::compute_rhs`] clears.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn sps_in<const L: usize, const R: usize, const KP: usize>(
    p: &Params,
    p12: P12<'_, L>,
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    let (n, v, o, k) = (p.n(), p.v(), p.o(), p.k());
    let mut st = Vec::with_capacity(n);
    multabs_public::<KP>(n, k, |c, j| s[j * n + c], &mut st);
    let t = Tables::load();
    let st: &[[[u8; 16]; KP]] = &st;
    let mut ps = vec![[0u64; L]; n * k];
    let (mb, p1_len) = (p.m_bytes(), triangle(v));
    let p1_p2_row = |r: usize| {
        let runs = match p12 {
            P12::Limbs(p1, p2) => [
                Run::Slice {
                    entries: &p1[row_start(v, r)..][..v - r],
                    tables: &st[r..v],
                },
                Run::Slice {
                    entries: &p2[r * o..][..o],
                    tables: &st[v..n],
                },
            ],
            P12::Packed(bytes) => [
                Run::Packed {
                    bytes: &bytes[row_start(v, r) * mb..],
                    stride: mb,
                    tables: &st[r..v],
                },
                Run::Packed {
                    bytes: &bytes[(p1_len + r * o) * mb..],
                    stride: mb,
                    tables: &st[v..n],
                },
            ],
        };
        (runs, r * k)
    };
    products::<L, R, KP, _>(&t, v, p1_p2_row, k, &mut ps, 1);
    let p3_row = |r: usize| {
        let run = Run::Slice {
            entries: &p3[row_start(o, r)..][..o - r],
            tables: &st[v + r..n],
        };
        ([run, Run::NONE], (v + r) * k)
    };
    products::<L, R, KP, _>(&t, o, p3_row, k, &mut ps, 1);
    for (r, lam) in lambda.iter().enumerate().take(n) {
        gf16::add(&mut ps[r * k], lam);
    }
    let mut sps = vec![[0u64; L]; k * k];
    let ps: &[[u64; L]] = &ps;
    let column = |c: usize| {
        let run = Run::Strided {
            entries: ps,
            first: c,
            step: k,
            tables: &st[..n],
        };
        ([run, Run::NONE], c)
    };
    products::<L, R, KP, _>(&t, k, column, k, &mut sps, k);
    sps
}

/// The most registers of 32 bytes that a row of the linear system of signing takes: `k·o + 1 ≤ 145`
/// elements (MAYO_5), one a byte.
const ROW_REGS_MAX: usize = 5;

/// The most rows that the search for a pivot visits, as on NEON.
const WINDOW_MAX: usize = 40;

/// A table of [`multab1`] in both lanes of a register.
#[inline]
#[target_feature(enable = "avx2")]
fn multab1_256(t: &Tables, b: u8) -> __m256i {
    _mm256_broadcastsi128_si256(multab1(t, b))
}

/// The echelon form of [`crate::solve::echelon_form`] on rows of bytes, 32 elements a register, as
/// the NEON backend's (MAYO-C's `AVX2/echelon_form_loop.h`): the same window, the same selections,
/// so the same matrix. The rows sit in one buffer, each padded to whole registers and aligned to
/// their end, as MAYO-C's (column `c` at byte `stride − ncols + c`). Only the registers from the
/// pivot column's on take part: in the rows at and below the current one the columns before the
/// pivot column are zero (they were eliminated, or held no pivot), the rows above it do not
/// change, so the registers before the pivot column's would only add zeros. Which registers take
/// part depends on the column alone, which is public. Each count of registers a row and each first
/// register is a function of its own (MAYO-C's six loops over the pivot columns), so that the loops
/// over registers have constant bounds and the pivot row stays in registers.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn echelon_form_in(a: &mut [u8], nrows: usize, ncols: usize) {
    debug_assert!(ncols - nrows + 33 <= WINDOW_MAX);
    match ncols.div_ceil(32) {
        1 => echelon_form_regs::<1>(a, nrows, ncols),
        2 => echelon_form_regs::<2>(a, nrows, ncols),
        3 => echelon_form_regs::<3>(a, nrows, ncols),
        4 => echelon_form_regs::<4>(a, nrows, ncols),
        5 => echelon_form_regs::<5>(a, nrows, ncols),
        _ => panic!("a row of at most {ROW_REGS_MAX} registers"),
    }
}

/// [`echelon_form_in`] for rows of `REGS` registers.
#[inline]
#[target_feature(enable = "avx2")]
fn echelon_form_regs<const REGS: usize>(a: &mut [u8], nrows: usize, ncols: usize) {
    let stride = 32 * REGS;
    let pad = stride - ncols;
    let t = Tables::load();
    let mut rows = Wiped(vec![0u8; nrows * stride]);
    for (row, src) in rows.chunks_exact_mut(stride).zip(a.chunks_exact(ncols)) {
        row[pad..].copy_from_slice(src);
    }
    let mut selected = [0u64; WINDOW_MAX];
    let mut current = 0usize;
    for pivot_col in 0..ncols {
        let (rows, s) = (&mut rows[..], &mut selected);
        let pivot_is_zero = match (pad + pivot_col) / 32 {
            0 => pivot_column::<REGS, 0>(&t, rows, s, current, nrows, ncols, pivot_col),
            1 => pivot_column::<REGS, 1>(&t, rows, s, current, nrows, ncols, pivot_col),
            2 => pivot_column::<REGS, 2>(&t, rows, s, current, nrows, ncols, pivot_col),
            3 => pivot_column::<REGS, 3>(&t, rows, s, current, nrows, ncols, pivot_col),
            _ => pivot_column::<REGS, 4>(&t, rows, s, current, nrows, ncols, pivot_col),
        };
        current += (!pivot_is_zero & 1) as usize;
    }
    for (row, dst) in rows.chunks_exact(stride).zip(a.chunks_exact_mut(ncols)) {
        dst.copy_from_slice(&row[pad..]);
    }
    selected.zeroize();
}

/// One pivot column of [`echelon_form_regs`] on the registers from `FIRST` on, the first that
/// holds the pivot column: the search for the pivot, its row scaled, the elimination. Returns the
/// mask of a zero pivot.
#[inline]
#[target_feature(enable = "avx2")]
fn pivot_column<const REGS: usize, const FIRST: usize>(
    t: &Tables,
    rows: &mut [u8],
    selected: &mut [u64; WINDOW_MAX],
    current: usize,
    nrows: usize,
    ncols: usize,
    pivot_col: usize,
) -> u64 {
    let stride = 32 * REGS;
    let col = stride - ncols + pivot_col;
    debug_assert_eq!(col / 32, FIRST);
    let reg = |row: usize, j: usize| row * stride + 32 * j;
    let lower = (pivot_col + nrows).saturating_sub(ncols);
    let upper = (nrows - 1).min(pivot_col);
    let last = (nrows - 1).min(upper + 32);
    // the current row, and the rows below it while the pivot so far is zero
    let mut pivot = 0u8;
    let mut still_zero = u64::MAX;
    for row in lower..=last {
        let value = rows[row * stride + col];
        let (eq, gt) = (eq_mask(row, current), gt_mask(row, current));
        let take = eq | (gt & still_zero);
        selected[row - lower] = take;
        pivot ^= take as u8 & value;
        still_zero &= eq_mask(usize::from(value), 0) | !(eq | gt);
    }
    let pivot_is_zero = eq_mask(usize::from(pivot), 0);
    let mut pivot_row = [_mm256_setzero_si256(); REGS];
    for row in lower..=last {
        let mask = _mm256_set1_epi8(selected[row - lower] as u8 as i8);
        for (i, pr) in pivot_row[FIRST..].iter_mut().enumerate() {
            // SAFETY: register `FIRST + i` of a row is inside the buffer.
            let x = unsafe { _mm256_loadu_si256(rows.as_ptr().add(reg(row, FIRST + i)).cast()) };
            *pr = _mm256_xor_si256(*pr, _mm256_and_si256(mask, x));
        }
    }
    let inverse = multab1_256(t, gf16::inv(pivot));
    for pr in &mut pivot_row[FIRST..] {
        *pr = _mm256_shuffle_epi8(inverse, *pr);
    }
    // the rows that may be the current one: it becomes the scaled pivot row if the pivot is not
    // zero, and the rows below it lose their element in the pivot column
    for row in lower..=upper {
        let below = gt_mask(row, current) as u8;
        let tab = multab1_256(t, below & rows[row * stride + col]);
        let copy = _mm256_set1_epi8((eq_mask(row, current) & !pivot_is_zero) as u8 as i8);
        for (i, &pr) in pivot_row[FIRST..].iter().enumerate() {
            // SAFETY: register `FIRST + i` of a row is inside the buffer.
            unsafe {
                let dst = rows.as_mut_ptr().add(reg(row, FIRST + i)).cast::<__m256i>();
                let x = _mm256_blendv_epi8(_mm256_loadu_si256(dst), pr, copy);
                _mm256_storeu_si256(dst, _mm256_xor_si256(x, _mm256_shuffle_epi8(tab, pr)));
            }
        }
    }
    // the rows past `upper`, all below the current one but in the elimination's arithmetic
    for row in upper + 1..nrows {
        let below = gt_mask(row, current) as u8;
        let tab = multab1_256(t, below & rows[row * stride + col]);
        for (i, &pr) in pivot_row[FIRST..].iter().enumerate() {
            // SAFETY: register `FIRST + i` of a row is inside the buffer.
            unsafe {
                let dst = rows.as_mut_ptr().add(reg(row, FIRST + i)).cast::<__m256i>();
                let x = _mm256_xor_si256(_mm256_loadu_si256(dst), _mm256_shuffle_epi8(tab, pr));
                _mm256_storeu_si256(dst, x);
            }
        }
    }
    pivot_is_zero
}

/// `y − A r` into the last column of the `m` rows of `a` (`k·o + 1` elements one a byte), as
/// [`crate::solve::subtract_a_times_r`]: 32 products a register, `x^((log a + log r) mod 15)`
/// masked where either is zero, summed along the row and folded once.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn subtract_a_times_r_in(a: &mut [u8], y: &[u8], r: &[u8], ko: usize) {
    let t = Tables::load();
    let (log, exp) = (
        _mm256_broadcastsi128_si256(t.log),
        _mm256_broadcastsi128_si256(t.exp),
    );
    let (fourteen, fifteen) = (_mm256_set1_epi8(14), _mm256_set1_epi8(15));
    let cols = ko + 1;
    let regs = cols.div_ceil(32);
    assert!(
        regs <= ROW_REGS_MAX,
        "a row of at most {ROW_REGS_MAX} registers"
    );
    // r by registers, zero past k·o (the column of y among them), its logarithms and non-zero lanes
    let mut padded = [0u8; 32 * ROW_REGS_MAX];
    padded[..ko].copy_from_slice(r);
    let mut log_r = [_mm256_setzero_si256(); ROW_REGS_MAX];
    let mut zero_r = [_mm256_setzero_si256(); ROW_REGS_MAX];
    for j in 0..regs {
        // SAFETY: register `j` of `padded` is inside it.
        let rv = unsafe { _mm256_loadu_si256(padded.as_ptr().add(32 * j).cast()) };
        log_r[j] = _mm256_shuffle_epi8(log, rv);
        zero_r[j] = _mm256_cmpeq_epi8(rv, _mm256_setzero_si256());
    }
    // each row through a padded copy, so that no load runs past the row or the matrix
    let mut row_copy = [0u8; 32 * ROW_REGS_MAX];
    for (row, &yi) in a.chunks_exact_mut(cols).zip(y) {
        row_copy[..cols].copy_from_slice(row);
        let mut sum = _mm256_setzero_si256();
        for j in 0..regs {
            // SAFETY: register `j` of `row_copy` is inside it.
            let av = unsafe { _mm256_loadu_si256(row_copy.as_ptr().add(32 * j).cast()) };
            let s = _mm256_add_epi8(_mm256_shuffle_epi8(log, av), log_r[j]);
            let wraps = _mm256_cmpgt_epi8(s, fourteen);
            let product =
                _mm256_shuffle_epi8(exp, _mm256_sub_epi8(s, _mm256_and_si256(wraps, fifteen)));
            let either_zero =
                _mm256_or_si256(_mm256_cmpeq_epi8(av, _mm256_setzero_si256()), zero_r[j]);
            sum = _mm256_xor_si256(sum, _mm256_andnot_si256(either_zero, product));
        }
        // the 32 sums folded into one
        let mut x = _mm_xor_si128(
            _mm256_castsi256_si128(sum),
            _mm256_extracti128_si256::<1>(sum),
        );
        x = _mm_xor_si128(x, _mm_srli_si128::<8>(x));
        x = _mm_xor_si128(x, _mm_srli_si128::<4>(x));
        x = _mm_xor_si128(x, _mm_srli_si128::<2>(x));
        x = _mm_xor_si128(x, _mm_srli_si128::<1>(x));
        row[ko] = yi ^ (_mm_cvtsi128_si32(x) as u8 & 0xf);
    }
    padded.zeroize();
    row_copy.zeroize();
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
/// apart), `dst[j·ds + i] = src[i·ss + j]`, by the unpacks of ever wider lanes, the network of the
/// NEON backend's `transpose_16x16`.
///
/// # Safety
/// The sixteen rows of sixteen bytes at `src` and at `dst` are inside their buffers.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn transpose_16x16(src: *const u8, ss: usize, dst: *mut u8, ds: usize) {
    let mut r = [_mm_setzero_si128(); 16];
    let mut t = [_mm_setzero_si128(); 16];
    for (i, ri) in r.iter_mut().enumerate() {
        // SAFETY: row `i` of the block at `src` is inside the caller's buffer.
        *ri = unsafe { _mm_loadu_si128(src.add(i * ss).cast()) };
    }
    for i in 0..8 {
        t[2 * i] = _mm_unpacklo_epi8(r[2 * i], r[2 * i + 1]);
        t[2 * i + 1] = _mm_unpackhi_epi8(r[2 * i], r[2 * i + 1]);
    }
    for g in 0..4 {
        let (a, b, c, d) = (t[4 * g], t[4 * g + 1], t[4 * g + 2], t[4 * g + 3]);
        r[4 * g] = _mm_unpacklo_epi16(a, c);
        r[4 * g + 1] = _mm_unpackhi_epi16(a, c);
        r[4 * g + 2] = _mm_unpacklo_epi16(b, d);
        r[4 * g + 3] = _mm_unpackhi_epi16(b, d);
    }
    for h in 0..2 {
        for j in 0..4 {
            let (a, b) = (r[8 * h + j], r[8 * h + j + 4]);
            t[8 * h + 2 * j] = _mm_unpacklo_epi32(a, b);
            t[8 * h + 2 * j + 1] = _mm_unpackhi_epi32(a, b);
        }
    }
    for j in 0..8 {
        r[2 * j] = _mm_unpacklo_epi64(t[j], t[j + 8]);
        r[2 * j + 1] = _mm_unpackhi_epi64(t[j], t[j + 8]);
    }
    for (i, &ri) in r.iter().enumerate() {
        // SAFETY: row `i` of the block at `dst` is inside the caller's buffer.
        unsafe { _mm_storeu_si128(dst.add(i * ds).cast(), ri) };
    }
}

/// The back substitution of [`crate::solve::back_substitution`], as the NEON backend's: the
/// coefficient columns transposed once, the rows above losing `u` times their element in a column
/// sixteen at a time with `PSHUFB` and the table of `u`.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn back_substitution_in(a: &mut [u8], x: &mut [u8], m: usize, ko: usize) {
    let cols = ko + 1;
    assert!(m >= 16 && ko >= 16 && a.len() == m * cols && x.len() > ko);
    let t = Tables::load();
    let stride = m.div_ceil(16) * 16;
    let mut tt = Wiped(vec![0u8; ko * stride]);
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
    let mut y = Wiped(vec![0u8; stride]);
    for (yi, row) in y.iter_mut().zip(a.chunks_exact(cols)) {
        *yi = row[ko];
    }
    for row in (0..m).rev() {
        let mut finished = 0u8;
        let col_upper_bound = (row + 32 / (m - row)).min(ko);
        let (full, rem) = (row / 16, row % 16);
        // SAFETY: the sixteen bytes at 16 − rem are inside the 32 of the table.
        let above = unsafe { _mm_loadu_si128(FIRST_LANES.as_ptr().add(16 - rem).cast()) };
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
            for c in 0..=full {
                // SAFETY: the sixteen bytes at 16c ≤ 16·full < stride are inside `y`, and inside
                // column `col` of `tt` when col < ko.
                unsafe {
                    let yp = y.as_mut_ptr().add(16 * c).cast::<__m128i>();
                    let yv = _mm_loadu_si128(yp);
                    let cv = if col < ko {
                        _mm_loadu_si128(tt.as_ptr().add(col * stride + 16 * c).cast())
                    } else {
                        yv
                    };
                    let mut product = _mm_shuffle_epi8(tab, cv);
                    if c == full {
                        product = _mm_and_si128(product, above);
                    }
                    _mm_storeu_si128(yp, _mm_xor_si128(yv, product));
                }
            }
            finished |= correct;
        }
    }
}

/// `d[..4] ^= v`.
#[inline]
#[target_feature(enable = "avx2")]
fn xor_words4(d: &mut [u64], v: __m256i) {
    let d = &mut d[..4];
    // SAFETY: the four words of `d`.
    unsafe {
        let p = d.as_mut_ptr().cast::<__m256i>();
        _mm256_storeu_si256(p, _mm256_xor_si256(_mm256_loadu_si256(p), v));
    }
}

/// `d[..2] ^= v`.
#[inline]
#[target_feature(enable = "avx2")]
fn xor_words2(d: &mut [u64], v: __m128i) {
    let d = &mut d[..2];
    // SAFETY: the two words of `d`.
    unsafe {
        let p = d.as_mut_ptr().cast::<__m128i>();
        _mm_storeu_si128(p, _mm_xor_si128(_mm_loadu_si128(p), v));
    }
}

/// The words `s[..4]`.
#[inline]
#[target_feature(enable = "avx2")]
fn load_words4(s: &[u64]) -> __m256i {
    let s = &s[..4];
    // SAFETY: the four words of `s`.
    unsafe { _mm256_loadu_si256(s.as_ptr().cast()) }
}

/// The words `s[..2]`.
#[inline]
#[target_feature(enable = "avx2")]
fn load_words2(s: &[u64]) -> __m128i {
    let s = &s[..2];
    // SAFETY: the two words of `s`.
    unsafe { _mm_loadu_si128(s.as_ptr().cast()) }
}

/// [`crate::matrix::add_shifted`] after MAYO-C's AVX2 `m_compute_A_acc`: limbs `l, …, l + 3` of
/// the m-vectors of four columns transposed in registers (`avx2_transpose_4x4_epi64`) into the
/// words of four rows, shifted left by `bits` and right by `64 − bits` into their rows of `A`;
/// then two columns with SSE2, and an odd last column with the portable code. Where MAYO-C reads
/// past the last limb into slack, a group of limbs short of four is the group that ends at the
/// last limb, of which the rows already done are skipped.
#[inline(never)]
#[target_feature(enable = "avx2")]
fn add_shifted_in<const L: usize>(
    a: &mut [u64],
    width: usize,
    row0: usize,
    col: usize,
    mcols: &[[u64; L]],
    bits: usize,
) {
    const { assert!(L >= 4) };
    let (shl, shr) = (
        _mm_cvtsi32_si128(bits as i32),
        _mm_cvtsi32_si128(64 - bits as i32),
    );
    let o = mcols.len();
    let mut c = 0;
    while c + 4 <= o {
        let mut l = 0;
        while l < L {
            let base = l.min(L - 4);
            let (t0, t1, t2, t3) = (
                load_words4(&mcols[c][base..]),
                load_words4(&mcols[c + 1][base..]),
                load_words4(&mcols[c + 2][base..]),
                load_words4(&mcols[c + 3][base..]),
            );
            let (u0, u1) = (_mm256_unpacklo_epi64(t0, t1), _mm256_unpackhi_epi64(t0, t1));
            let (u2, u3) = (_mm256_unpacklo_epi64(t2, t3), _mm256_unpackhi_epi64(t2, t3));
            let rows = [
                _mm256_permute2x128_si256::<0x20>(u0, u2),
                _mm256_permute2x128_si256::<0x20>(u1, u3),
                _mm256_permute2x128_si256::<0x31>(u0, u2),
                _mm256_permute2x128_si256::<0x31>(u1, u3),
            ];
            for (j, &r) in rows.iter().enumerate().skip(l - base) {
                let i = (row0 + base + j) * width + col + c;
                xor_words4(&mut a[i..], _mm256_sll_epi64(r, shl));
                if bits > 0 {
                    xor_words4(&mut a[i + width..], _mm256_srl_epi64(r, shr));
                }
            }
            l = base + 4;
        }
        c += 4;
    }
    if c + 2 <= o {
        let mut l = 0;
        while l < L {
            let base = l.min(L - 2);
            let (t0, t1) = (
                load_words2(&mcols[c][base..]),
                load_words2(&mcols[c + 1][base..]),
            );
            let rows = [_mm_unpacklo_epi64(t0, t1), _mm_unpackhi_epi64(t0, t1)];
            for (j, &r) in rows.iter().enumerate().skip(l - base) {
                let i = (row0 + base + j) * width + col + c;
                xor_words2(&mut a[i..], _mm_sll_epi64(r, shl));
                if bits > 0 {
                    xor_words2(&mut a[i + width..], _mm_srl_epi64(r, shr));
                }
            }
            l = base + 2;
        }
        c += 2;
    }
    crate::matrix::add_shifted(a, width, row0, col + c, &mcols[c..], bits);
}

// The entry points for the rest of the crate. Each takes the token that `detect` made, which is
// the safety argument of its one `unsafe` call.

/// The products by `z^l` of `compute_a`.
pub(crate) fn add_shifted<const L: usize>(
    _: Avx2,
    a: &mut [u64],
    width: usize,
    row0: usize,
    col: usize,
    mcols: &[[u64; L]],
    bits: usize,
) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { add_shifted_in(a, width, row0, col, mcols, bits) }
}

/// The back substitution of signing.
pub(crate) fn back_substitution(_: Avx2, a: &mut [u8], x: &mut [u8], m: usize, ko: usize) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { back_substitution_in(a, x, m, ko) }
}

/// The echelon form of the linear system of signing.
pub(crate) fn echelon_form(_: Avx2, a: &mut [u8], nrows: usize, ncols: usize) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { echelon_form_in(a, nrows, ncols) }
}

/// `y − A r` into the last column of the linear system of signing.
pub(crate) fn subtract_a_times_r(_: Avx2, a: &mut [u8], y: &[u8], r: &[u8], ko: usize) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { subtract_a_times_r_in(a, y, r, ko) }
}

/// The tables of the rows of `O`.
pub(crate) fn o_multabs<const OP: usize>(_: Avx2, p: &Params, o: &[u8]) -> Wiped<[[u8; 16]; OP]> {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { o_multabs_in::<OP>(p, o) }
}

/// The tables of the columns of `V`.
pub(crate) fn v_multabs<const KP: usize>(
    _: Avx2,
    p: &Params,
    v: &[u8],
    out: &mut Vec<[[u8; 16]; KP]>,
) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { v_multabs_in::<KP>(p, v, out) }
}

/// `P3` of key generation, `p2` becoming `P1 O + P2`.
pub(crate) fn p3_upper<const L: usize, const R: usize, const OP: usize>(
    _: Avx2,
    p: &Params,
    p1: P1<'_, L>,
    p2: &mut [[u64; L]],
    o: &[u8],
) -> Vec<[u64; L]> {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { p3_upper_in::<L, R, OP>(p, p1, p2, o) }
}

/// `L = (P1 + P1ᵀ) O + P2` in place of `P2`.
pub(crate) fn p1p1t_times_o<const L: usize, const R: usize, const OP: usize>(
    _: Avx2,
    p: &Params,
    p1: P1<'_, L>,
    o: &[u8],
    l: &mut [[u64; L]],
) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { p1p1t_times_o_in::<L, R, OP>(p, p1, o, l) }
}

/// One attempt of signing: `M` and `V P Vᵀ` into `buf`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn m_and_vpv<const L: usize, const R: usize, const KP: usize, const OP: usize>(
    _: Avx2,
    p: &Params,
    p1: P1<'_, L>,
    p2_or_l: &[[u64; L]],
    use_l: bool,
    ot: &[[[u8; 16]; OP]],
    vt: &[[[u8; 16]; KP]],
    lambda: &[[u64; L]],
    buf: &mut crate::matrix::SignBuffers,
) {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { m_and_vpv_in::<L, R, KP, OP>(p, p1, p2_or_l, use_l, ot, vt, lambda, buf) }
}

/// `S P Sᵀ` of verification, with `Λ s_i` in entry `(i, 0)`.
pub(crate) fn sps<const L: usize, const R: usize, const KP: usize>(
    _: Avx2,
    p: &Params,
    p12: P12<'_, L>,
    p3: &[[u64; L]],
    s: &[u8],
    lambda: &[[u64; L]],
) -> Vec<[u64; L]> {
    // SAFETY: an `Avx2` token exists only where the processor has AVX2.
    unsafe { sps_in::<L, R, KP>(p, p12, p3, s, lambda) }
}

#[cfg(test)]
mod tests {
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    use side_channel_toolkit::wipe;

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

    fn buffers(p: &Params) -> SignBuffers {
        let (v, o, k, mvl) = (p.v(), p.o(), p.k(), p.m_vec_limbs());
        SignBuffers {
            m: wipe::Secret::new(vec![0u64; k * o * mvl]),
            vpv: wipe::Secret::new(vec![0u64; k * k * mvl]),
            pv: wipe::Secret::new(vec![0u64; v * k * mvl]),
            pt: wipe::Secret::new(vec![0u64; v * k * mvl]),
        }
    }

    fn kernels_match<
        const L: usize,
        const MB: usize,
        const R: usize,
        const K: usize,
        const KP: usize,
        const O: usize,
        const OP: usize,
    >(
        simd: Avx2,
        p: &Params,
    ) {
        let mut rng = StdRng::seed_from_u64(0x6176_7832);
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
            let b = p3_upper::<L, R, OP>(simd, p, P1::Limbs(&p1), &mut p2b, &o_el);
            assert_eq!(a, b, "P3, {name}");
            assert_eq!(p2a, p2b, "P1 O + P2, {name}");
            // P1 packed, the bytes after it not zero: P1 O + P2 then differs at most in its
            // padding, and P3, from it, too
            let mb = p.m_bytes();
            let mut packed = vec![0xa5u8; p1.len() * mb + packed_slack::<L>(mb)];
            gf16::pack_m_vecs::<L, MB>(&p1, &mut packed[..p1.len() * mb]);
            let mut p2c = p2.clone();
            let c = p3_upper::<L, R, OP>(simd, p, P1::Packed(&packed), &mut p2c, &o_el);
            let tails = |vecs: &[[u64; L]]| -> Vec<[u64; L]> {
                vecs.iter()
                    .map(|e| {
                        let mut e = *e;
                        if !m.is_multiple_of(16) {
                            e[L - 1] &= (1u64 << (4 * (m % 16))) - 1;
                        }
                        e
                    })
                    .collect()
            };
            assert_eq!(tails(&a), tails(&c), "P3 from packed P1, {name}");
            assert_eq!(tails(&p2a), tails(&p2c), "P1 O + P2 from packed P1, {name}");

            let (mut la, mut lb, mut lc) = (p2.clone(), p2.clone(), p2.clone());
            matrix::p1p1t_times_o::<L, O>(p, &p1, &om, &mut la);
            p1p1t_times_o::<L, R, OP>(simd, p, P1::Limbs(&p1), &o_el, &mut lb);
            assert_eq!(la, lb, "(P1 + P1ᵀ) O + P2, {name}");
            p1p1t_times_o::<L, R, OP>(simd, p, P1::Packed(&packed), &o_el, &mut lc);
            assert_eq!(
                tails(&la),
                tails(&lc),
                "(P1 + P1ᵀ) O + P2 from packed P1, {name}"
            );

            let v_el = random_elements(&mut rng, k * v);
            let mut vm = vec![gf16::Masks::default(); k * v];
            matrix::masks_transposed(&v_el, k, &mut vm);
            let mut vt = Vec::new();
            v_multabs::<KP>(simd, p, &v_el, &mut vt);
            let ot = o_multabs::<OP>(simd, p, &o_el);
            for (use_l, w) in [(false, &p2), (true, &la)] {
                let (mut ba, mut bb, mut bc) = (buffers(p), buffers(p), buffers(p));
                matrix::m_and_vpv::<L, K, O>(p, &p1, w, use_l, &om, &vm, &lambda, &mut ba);
                let p1l = P1::Limbs(&p1);
                m_and_vpv::<L, R, KP, OP>(simd, p, p1l, w, use_l, &ot, &vt, &lambda, &mut bb);
                assert_eq!(*ba.m, *bb.m, "M, use_l = {use_l}, {name}");
                assert_eq!(*ba.vpv, *bb.vpv, "VPV, use_l = {use_l}, {name}");
                let p1p = P1::Packed(&packed);
                m_and_vpv::<L, R, KP, OP>(simd, p, p1p, w, use_l, &ot, &vt, &lambda, &mut bc);
                let (ma, mc) = (matrix::mvecs::<L>(&ba.m), matrix::mvecs::<L>(&bc.m));
                assert_eq!(
                    tails(ma),
                    tails(mc),
                    "M from packed P1, use_l = {use_l}, {name}"
                );
                let (va, vc) = (matrix::mvecs::<L>(&ba.vpv), matrix::mvecs::<L>(&bc.vpv));
                assert_eq!(
                    tails(va),
                    tails(vc),
                    "VPV from packed P1, use_l = {use_l}, {name}"
                );
            }

            let s = random_elements(&mut rng, k * n);
            let portable = matrix::sps::<L, K>(p, &p1, &p2, &p3, &s, &lambda);
            assert_eq!(
                portable,
                sps::<L, R, KP>(simd, p, P12::Limbs(&p1, &p2), &p3, &s, &lambda),
                "S P Sᵀ, {name}"
            );
            // P1 ‖ P2 packed, the slack past them not zero: the results differ at most in their
            // padding
            let mb = p.m_bytes();
            let mut packed = vec![0u8; (p1.len() + p2.len()) * mb + packed_slack::<L>(mb)];
            let (b1, rest) = packed.split_at_mut(p1.len() * mb);
            gf16::pack_m_vecs::<L, MB>(&p1, b1);
            gf16::pack_m_vecs::<L, MB>(&p2, &mut rest[..p2.len() * mb]);
            for b in &mut rest[p2.len() * mb..] {
                *b = 0xa5;
            }
            let mut from_packed = sps::<L, R, KP>(simd, p, P12::Packed(&packed), &p3, &s, &lambda);
            let mut expected = portable;
            for e in expected.iter_mut().chain(from_packed.iter_mut()) {
                if !m.is_multiple_of(16) {
                    e[L - 1] &= (1u64 << (4 * (m % 16))) - 1;
                }
            }
            assert_eq!(
                expected, from_packed,
                "S P Sᵀ from packed P1 and P2, {name}"
            );
        }
    }

    /// Each kernel against the portable one, for the four parameter sets. Skipped (with a note)
    /// where the processor lacks AVX2.
    #[test]
    fn kernels_agree_with_the_portable_ones() {
        let Some(simd) = detect() else {
            eprintln!("no AVX2: the AVX2 kernels were not run");
            return;
        };
        for &p in Params::ALL {
            with_shape!(p, [L = m_vec_limbs, MB = m_bytes, R = m_vec_regs32, K = k, KP = k_pairs, O = o, OP = o_pairs] => {
                kernels_match::<L, MB, R, K, KP, O, OP>(simd, &p)
            });
        }
    }

    #[test]
    fn echelon_form_agrees_with_the_portable_one() {
        let Some(simd) = detect() else {
            eprintln!("no AVX2: the AVX2 echelon form was not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(0x6176_7833);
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
                with_shape!(p, [W = row_words] => crate::solve::echelon_form::<W>(&mut a, m, cols));
                echelon_form(simd, &mut b, m, cols);
                assert_eq!(a, b, "{} trial {trial}", p.name());
            }
        }
    }

    #[test]
    fn transpose_transposes() {
        if detect().is_none() {
            eprintln!("no AVX2: the AVX2 transpose was not run");
            return;
        }
        let mut rng = StdRng::seed_from_u64(0x6176_7835);
        let (rows, cols, ds) = (20, 37, 24);
        let src = random_elements(&mut rng, rows * cols);
        for (i0, j0) in [(0, 0), (4, 21), (3, 7)] {
            let mut dst = vec![0u8; 16 * ds];
            // SAFETY: AVX2 was just detected, and the blocks are inside both buffers.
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
        let Some(simd) = detect() else {
            eprintln!("no AVX2: the AVX2 back substitution was not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(0x6176_7836);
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
                back_substitution(simd, &mut a2, &mut x2, m, ko);
                assert_eq!(x, x2, "{}", p.name());
                done += 1;
            }
        }
    }

    /// `add_shifted` against the portable one, for the limb counts of the four sets, every number
    /// of columns up to 17 and every shift of the first two blocks of rows.
    #[test]
    fn add_shifted_agrees_with_the_portable_one() {
        let Some(simd) = detect() else {
            eprintln!("no AVX2: the AVX2 add_shifted was not run");
            return;
        };
        fn check<const L: usize>(rng: &mut StdRng, simd: Avx2) {
            let (width, col) = (48, 3);
            for o in 1..=17 {
                let mcols: Vec<[u64; L]> = (0..o)
                    .map(|_| core::array::from_fn(|_| rng.random()))
                    .collect();
                for l in 0..32 {
                    let (row0, bits) = (l / 16, 4 * (l % 16));
                    let a: Vec<u64> = (0..width * (row0 + L + 1)).map(|_| rng.random()).collect();
                    let (mut a1, mut a2) = (a.clone(), a);
                    crate::matrix::add_shifted(&mut a1, width, row0, col, &mcols, bits);
                    add_shifted(simd, &mut a2, width, row0, col, &mcols, bits);
                    assert_eq!(a1, a2, "L {L}, o {o}, l {l}");
                }
            }
        }
        let mut rng = StdRng::seed_from_u64(0x6176_7837);
        check::<4>(&mut rng, simd);
        check::<5>(&mut rng, simd);
        check::<7>(&mut rng, simd);
        check::<9>(&mut rng, simd);
    }

    #[test]
    fn a_times_r_agrees_with_the_portable_one() {
        let Some(simd) = detect() else {
            eprintln!("no AVX2: the AVX2 y - A r was not run");
            return;
        };
        let mut rng = StdRng::seed_from_u64(0x6176_7834);
        for &p in Params::ALL {
            let (m, ko) = (p.m(), p.k() * p.o());
            for _ in 0..10 {
                let mut a = random_elements(&mut rng, m * (ko + 1));
                let y = random_elements(&mut rng, m);
                let r = random_elements(&mut rng, ko);
                let mut b = a.clone();
                crate::solve::subtract_a_times_r(&mut a, &y, &r, ko);
                subtract_a_times_r(simd, &mut b, &y, &r, ko);
                assert_eq!(a, b, "{}", p.name());
            }
        }
    }

    /// Every table of two scalars holds the products of the portable arithmetic.
    #[test]
    fn tables_hold_the_products() {
        if detect().is_none() {
            eprintln!("no AVX2: the AVX2 tables were not checked");
            return;
        }
        // SAFETY: AVX2 was just detected.
        let tables = unsafe {
            let mut out = Vec::new();
            multabs_all(&mut out);
            out
        };
        for a in 0..16u8 {
            for b in 0..16u8 {
                let table = tables[usize::from(a) * 16 + usize::from(b)][0];
                for i in 0..16u8 {
                    let expected = gf16::mul(a, i) | (gf16::mul(b, i) << 4);
                    assert_eq!(table[usize::from(i)], expected, "a = {a}, b = {b}, i = {i}");
                }
            }
        }
    }

    /// The tables of all pairs `(a, b)`, row `16 a + b`.
    #[target_feature(enable = "avx2")]
    fn multabs_all(out: &mut Vec<[[u8; 16]; 1]>) {
        multabs::<1>(
            256,
            2,
            |r, j| {
                if j == 0 {
                    (r / 16) as u8
                } else {
                    (r % 16) as u8
                }
            },
            out,
        );
    }
}
