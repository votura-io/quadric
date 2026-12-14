//! SHAKE128 of several streams of `PRG_pk` at once, for the public matrices of the SHAKE
//! instances: the streams `SHAKE128(seed_pk ‖ BE16(i))` of the equations are independent, so
//! Keccak-f\[1600\] (FIPS 202) runs on several states in the lanes of vector registers. Four on
//! x86-64 with AVX2 (a 256-bit register holds one lane of the four states, after quadric-mqom's
//! `keccak4`), two on AArch64 with the SHA-3 instructions (`EOR3`, `RAX1`, `XAR` and `BCAX` on the
//! two 64-bit lanes of a NEON register), one elsewhere (the `shake` crate). The package expands
//! the streams one at a time with OpenSSL. All that is public (the seed and the matrices it
//! expands), and no branch or address depends on the data anyway.
//!
//! [`f1600`] is the permutation on one state in general-purpose registers, for SHAKE256 of the
//! secret seeds ([`crate::prg::Shake256`]): this crate's code, which the instruction audit reads in
//! every build, where the `keccak` crate's (under the `shake` crate) chooses its code at run time
//! from version 0.2.3 on. It is a copy of that crate's portable code (see the NOTICE), changed
//! here: specialized to 64-bit lanes and the 24 rounds of Keccak-f\[1600\] (the generic lane type
//! and number of rounds, and the choice of the last round constants with `last_chunk` and its
//! check, removed), and its comments rewritten. On x86 and x86-64 it is compiled once more with
//! BMI1 and BMI2 (`ANDN` and `RORX`, both on Intel's list), chosen at run time, as that crate
//! compiles it from version 0.2.3 on.

use shake::{ExtendableOutput, Shake128, Update, XofReader};

use crate::params::SEED_PK_BYTES;

/// The rate of SHAKE128 in bytes, 21 lanes.
#[cfg_attr(
    not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    )),
    allow(dead_code)
)]
pub(crate) const RATE: usize = 168;

/// The round constants of ι (FIPS 202, section 3.2.5).
pub(crate) const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The lanes of the one block a stream absorbs: `seed ‖ BE16(index)`, SHAKE's domain bits 1111
/// and the padding 10*1, so lanes 0 and 1 the seed, lane 2 the index and `0x1f` (bytes 16, 17
/// and 18), lane 20 the final bit of the padding (byte 167). The other lanes are zero.
#[cfg_attr(
    not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    )),
    allow(dead_code)
)]
fn absorbed(seed: &[u8; SEED_PK_BYTES], index: u16) -> [u64; 3] {
    let [i0, i1] = index.to_be_bytes();
    [
        u64::from_le_bytes(seed[..8].try_into().expect("8 bytes")),
        u64::from_le_bytes(seed[8..].try_into().expect("8 bytes")),
        u64::from_le_bytes([i0, i1, 0x1f, 0, 0, 0, 0, 0]),
    ]
}

/// The final bit of the padding of SHAKE128, in lane 20.
#[cfg_attr(
    not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    )),
    allow(dead_code)
)]
const PAD_LANE20: u64 = 0x80 << 56;

/// How many streams this processor computes together: 4 with AVX2, 2 with the SHA-3 instructions
/// of AArch64 (both detected at run time with the feature `std`), 1 otherwise and with
/// `--cfg quadric_qruov_backend="portable"` (or `"sse2"` on x86-64).
pub(crate) fn width() -> usize {
    if cfg!(quadric_qruov_backend = "portable") {
        return 1;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::simd::avx2_allowed() {
        return 4;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if has_aarch64_feature!("sha3") {
        return 2;
    }
    1
}

/// The first `len` bytes of `SHAKE128(seed ‖ BE16(indices[k]))` into `out[k·len..(k + 1)·len]`
/// for every k, `indices.len()` a multiple of [`width`] (or any count where it is 1).
pub(crate) fn streams(seed: &[u8; SEED_PK_BYTES], indices: &[u16], out: &mut [u8], len: usize) {
    assert_eq!(out.len(), indices.len() * len);
    let w = width();
    assert_eq!(indices.len() % w, 0, "whole groups of streams");
    if w == 1 || len == 0 {
        for (&index, o) in indices.iter().zip(out.chunks_exact_mut(len.max(1))) {
            one(seed, index, &mut o[..len]);
        }
    } else {
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        ))]
        several(seed, indices, out, len, w);
        #[cfg(not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        )))]
        unreachable!("a width above 1 on a target without vector code");
    }
}

/// [`streams`] by groups of `w`, above 1.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
))]
fn several(seed: &[u8; SEED_PK_BYTES], indices: &[u16], out: &mut [u8], len: usize, w: usize) {
    for (group, o) in indices.chunks_exact(w).zip(out.chunks_exact_mut(w * len)) {
        match w {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            4 => {
                let idx: [u16; 4] = group.try_into().expect("four streams");
                // SAFETY: `width` returned 4, so the processor has AVX2.
                unsafe { x4::streams(seed, idx, o, len) }
            }
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            2 => {
                let idx: [u16; 2] = group.try_into().expect("two streams");
                // SAFETY: `width` returned 2, so the processor has the SHA-3 instructions.
                unsafe { x2::streams(seed, idx, o, len) }
            }
            _ => unreachable!("a width of this processor"),
        }
    }
}

/// The rotations of ρ, in the order of the lanes that π visits from lane 1 (FIPS 202, sections
/// 3.2.2 and 3.2.3), lane x + 5y being A\[x, y\].
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// The lanes that π visits from lane 1, each taking the one before it.
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The 24 rounds on the state in memory: θ, ρ and π, χ and ι, the loops of FIPS 202's steps, the
/// `keccak` crate's portable code (`keccak_p_inline` of version 0.2.3, RustCrypto, Apache-2.0 OR
/// MIT, see the NOTICE), changed here: specialized to `u64` lanes and 24 rounds, so the generic
/// lane type, the number of rounds as a parameter and the choice of the last `ROUNDS` constants
/// (`last_chunk` and its check) are gone, and the comments are this crate's. 0.1.4 ran that code
/// through the `shake` crate, which compiles it with BMI1 and BMI2 too from version 0.2.3 on: with
/// those Callgrind counts the same instructions as that version's code (2,802,657 for 20 signatures
/// of qruov1q127l3v156m54aes on Zen 3).
#[inline(always)]
fn rounds(state: &mut [u64; 25]) {
    for rc in &RC {
        let mut array = [0u64; 5];
        // θ
        for x in 0..5 {
            for y in 0..5 {
                array[x] ^= state[5 * y + x];
            }
        }
        for x in 0..5 {
            let t1 = array[(x + 4) % 5];
            let t2 = array[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[5 * y + x] ^= t1 ^ t2;
            }
        }
        // ρ and π
        let mut last = state[1];
        for x in 0..24 {
            array[0] = state[PI[x]];
            state[PI[x]] = last.rotate_left(RHO[x]);
            last = array[0];
        }
        // χ
        for y_step in 0..5 {
            let y = 5 * y_step;
            array.copy_from_slice(&state[y..][..5]);
            for x in 0..5 {
                let t1 = !array[(x + 1) % 5];
                let t2 = array[(x + 2) % 5];
                state[y + x] = array[x] ^ (t1 & t2);
            }
        }
        // ι
        state[0] ^= *rc;
    }
}

/// [`rounds`] with BMI1 and BMI2: `ANDN` for the complements of χ, `RORX` for the rotations (on
/// x86-64, `SHLD` and `SHRD` on the halves of the lanes on 32-bit x86), all on Intel's list.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "bmi1,bmi2")]
fn f1600_bmi(state: &mut [u64; 25]) {
    rounds(state);
}

/// [`rounds`] for any x86 processor. Never inlined: one copy of the 24 rounds for every caller.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[inline(never)]
fn f1600_plain(state: &mut [u64; 25]) {
    rounds(state);
}

/// Keccak-f\[1600\] (FIPS 202) on one state, in general-purpose registers: `XOR`, `AND`, `NOT`
/// and rotations by constants, with no branch or address that depends on the state. On x86 and
/// x86-64 compiled twice, once with BMI1 and BMI2, chosen at run time with the feature `std` and
/// by the target's features without it.
#[inline]
pub(crate) fn f1600(state: &mut [u64; 25]) {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        #[cfg(feature = "std")]
        let bmi = std::arch::is_x86_feature_detected!("bmi1")
            && std::arch::is_x86_feature_detected!("bmi2");
        #[cfg(not(feature = "std"))]
        let bmi = cfg!(target_feature = "bmi1") && cfg!(target_feature = "bmi2");
        if bmi {
            // SAFETY: the processor has BMI1 and BMI2.
            unsafe { f1600_bmi(state) }
        } else {
            f1600_plain(state);
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    rounds(state);
}

/// One stream with the `shake` crate.
pub(crate) fn one(seed: &[u8; SEED_PK_BYTES], index: u16, out: &mut [u8]) {
    let mut h = Shake128::default();
    h.update(seed);
    h.update(&index.to_be_bytes());
    h.finalize_xof().read(out);
}

/// Four states on AVX2: lane i of the four states in one 256-bit register, state k in its 64-bit
/// lane k.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod x4 {
    use core::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_or_si256, _mm256_permute2x128_si256, _mm256_rol_epi64,
        _mm256_set_epi64x, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_epi64,
        _mm256_srli_epi64, _mm256_storeu_si256, _mm256_ternarylogic_epi64, _mm256_unpackhi_epi64,
        _mm256_unpacklo_epi64, _mm256_xor_si256,
    };

    use super::{PAD_LANE20, RATE, RC, absorbed};
    use crate::params::SEED_PK_BYTES;
    use crate::simd::Avx512Token;

    /// The four streams of `idx` into `out` (four pieces of `len` bytes): by [`streams_evex`]
    /// where the processor has AVX-512 VL, else by [`streams_avx2`]. Each is a function of its own
    /// with its permutation inlined, which this one, with no target features, inlines neither of,
    /// so that the frame of each holds the spills of its own permutation only.
    ///
    /// # Safety
    /// The processor has AVX2.
    pub(super) unsafe fn streams(
        seed: &[u8; SEED_PK_BYTES],
        idx: [u16; 4],
        out: &mut [u8],
        len: usize,
    ) {
        match Avx512Token::detect() {
            // SAFETY: the token proves AVX-512 F and VL, and the caller AVX2.
            Some(token) => unsafe { streams_evex(token, seed, idx, out, len) },
            // SAFETY: the caller's.
            None => unsafe { streams_avx2(seed, idx, out, len) },
        }
    }

    /// [`streams`] with [`permute`].
    ///
    /// # Safety
    /// The processor has AVX2.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn streams_avx2(
        seed: &[u8; SEED_PK_BYTES],
        idx: [u16; 4],
        out: &mut [u8],
        len: usize,
    ) {
        // SAFETY: AVX2 (this function's feature).
        unsafe { streams_with(seed, idx, out, len, |a| permute(a)) }
    }

    /// [`streams`] with [`permute_evex`].
    ///
    /// # Safety
    /// The processor has AVX2 (and the token AVX-512 F and VL).
    #[target_feature(enable = "avx2,avx512f,avx512vl")]
    pub(super) unsafe fn streams_evex(
        token: Avx512Token,
        seed: &[u8; SEED_PK_BYTES],
        idx: [u16; 4],
        out: &mut [u8],
        len: usize,
    ) {
        // SAFETY: AVX2 and AVX-512 F and VL (this function's features).
        unsafe { streams_with(seed, idx, out, len, |a| permute_evex(token, a)) }
    }

    /// The body of [`streams_avx2`] and [`streams_evex`], with the permutation `permute`: an
    /// instance for each, inlined into it (one caller each), and the permutation into that.
    ///
    /// # Safety
    /// AVX2.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn streams_with(
        seed: &[u8; SEED_PK_BYTES],
        idx: [u16; 4],
        out: &mut [u8],
        len: usize,
        mut permute: impl FnMut(&mut [__m256i; 25]),
    ) {
        let lanes = idx.map(|i| absorbed(seed, i));
        let mut a = [_mm256_setzero_si256(); 25];
        for (i, lane) in a.iter_mut().enumerate().take(3) {
            *lane = _mm256_set_epi64x(
                lanes[3][i] as i64,
                lanes[2][i] as i64,
                lanes[1][i] as i64,
                lanes[0][i] as i64,
            );
        }
        a[20] = _mm256_set1_epi64x(PAD_LANE20 as i64);
        let (o0, rest) = out.split_at_mut(len);
        let (o1, rest) = rest.split_at_mut(len);
        let (o2, o3) = rest.split_at_mut(len);
        let mut outs = [o0, o1, o2, o3];
        let mut at = 0;
        while at < len {
            permute(&mut a);
            let take = (len - at).min(RATE);
            if take == RATE {
                // groups of four lanes transposed: the four words of a state for each store
                for g in 0..5 {
                    let l = &a[4 * g..4 * g + 4];
                    let t0 = _mm256_unpacklo_epi64(l[0], l[1]);
                    let t1 = _mm256_unpackhi_epi64(l[0], l[1]);
                    let t2 = _mm256_unpacklo_epi64(l[2], l[3]);
                    let t3 = _mm256_unpackhi_epi64(l[2], l[3]);
                    let s = [
                        _mm256_permute2x128_si256::<0x20>(t0, t2),
                        _mm256_permute2x128_si256::<0x20>(t1, t3),
                        _mm256_permute2x128_si256::<0x31>(t0, t2),
                        _mm256_permute2x128_si256::<0x31>(t1, t3),
                    ];
                    for (o, v) in outs.iter_mut().zip(s) {
                        // SAFETY: 32 bytes at `at + 32·g`, within the block of 168 bytes, which
                        // lies within the stream (`take == RATE`).
                        unsafe { _mm256_storeu_si256(o.as_mut_ptr().add(at + 32 * g).cast(), v) };
                    }
                }
                let mut last = [0u64; 4];
                // SAFETY: 32 bytes into `last`.
                unsafe { _mm256_storeu_si256(last.as_mut_ptr().cast(), a[20]) };
                for (o, w) in outs.iter_mut().zip(last) {
                    o[at + 160..at + 168].copy_from_slice(&w.to_le_bytes());
                }
            } else {
                let mut words = [[0u64; 4]; 21];
                for (w, lane) in words.iter_mut().zip(&a) {
                    // SAFETY: 32 bytes into `w`.
                    unsafe { _mm256_storeu_si256(w.as_mut_ptr().cast(), *lane) };
                }
                for (k, o) in outs.iter_mut().enumerate() {
                    let mut block = [0u8; RATE];
                    for (b, w) in block.as_chunks_mut::<8>().0.iter_mut().zip(&words) {
                        b.copy_from_slice(&w[k].to_le_bytes());
                    }
                    o[at..at + take].copy_from_slice(&block[..take]);
                }
            }
            at += take;
        }
    }

    /// Rotation of every lane left by `L` bits, `R = 64 − L`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn rol<const L: i32, const R: i32>(v: __m256i) -> __m256i {
        _mm256_or_si256(_mm256_slli_epi64::<L>(v), _mm256_srli_epi64::<R>(v))
    }

    /// Keccak-f\[1600\] on the four states, lane `x + 5y` of every state in `a[x + 5y]` (as
    /// quadric-mqom's `keccak4`).
    #[target_feature(enable = "avx2")]
    pub(super) fn permute(a: &mut [__m256i; 25]) {
        for rc in RC {
            // θ
            let mut c = [_mm256_setzero_si256(); 5];
            for (x, cx) in c.iter_mut().enumerate() {
                *cx = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[x], a[x + 5]), a[x + 10]),
                    _mm256_xor_si256(a[x + 15], a[x + 20]),
                );
            }
            for x in 0..5 {
                let d = _mm256_xor_si256(c[(x + 4) % 5], rol::<1, 63>(c[(x + 1) % 5]));
                for y in 0..5 {
                    a[x + 5 * y] = _mm256_xor_si256(a[x + 5 * y], d);
                }
            }
            // ρ and π: lane (x, y) rotated by its offset into lane (y, 2x + 3y)
            let b = [
                a[0],
                rol::<44, 20>(a[6]),
                rol::<43, 21>(a[12]),
                rol::<21, 43>(a[18]),
                rol::<14, 50>(a[24]),
                rol::<28, 36>(a[3]),
                rol::<20, 44>(a[9]),
                rol::<3, 61>(a[10]),
                rol::<45, 19>(a[16]),
                rol::<61, 3>(a[22]),
                rol::<1, 63>(a[1]),
                rol::<6, 58>(a[7]),
                rol::<25, 39>(a[13]),
                rol::<8, 56>(a[19]),
                rol::<18, 46>(a[20]),
                rol::<27, 37>(a[4]),
                rol::<36, 28>(a[5]),
                rol::<10, 54>(a[11]),
                rol::<15, 49>(a[17]),
                rol::<56, 8>(a[23]),
                rol::<62, 2>(a[2]),
                rol::<55, 9>(a[8]),
                rol::<39, 25>(a[14]),
                rol::<41, 23>(a[15]),
                rol::<2, 62>(a[21]),
            ];
            // χ
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] = _mm256_xor_si256(
                        b[x + 5 * y],
                        _mm256_andnot_si256(b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]),
                    );
                }
            }
            // ι
            a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
        }
    }

    /// [`permute`] with AVX-512 VL, on the same 256-bit registers: `VPROLQ` rotates a lane in one
    /// instruction where AVX2 takes three, `VPTERNLOGQ` computes χ (`a ⊕ (¬b ∧ c)`, table `0xd2`)
    /// in one where AVX2 takes two, and the column sums of θ in two (`a ⊕ b ⊕ c`, table `0x96`)
    /// where AVX2 takes four: about half the instructions of a round.
    #[target_feature(enable = "avx2,avx512f,avx512vl")]
    pub(super) fn permute_evex(_token: Avx512Token, a: &mut [__m256i; 25]) {
        for rc in RC {
            // θ
            let mut c = [_mm256_setzero_si256(); 5];
            for (x, cx) in c.iter_mut().enumerate() {
                let s = _mm256_ternarylogic_epi64::<0x96>(a[x], a[x + 5], a[x + 10]);
                *cx = _mm256_ternarylogic_epi64::<0x96>(s, a[x + 15], a[x + 20]);
            }
            for x in 0..5 {
                let d = _mm256_xor_si256(c[(x + 4) % 5], _mm256_rol_epi64::<1>(c[(x + 1) % 5]));
                for y in 0..5 {
                    a[x + 5 * y] = _mm256_xor_si256(a[x + 5 * y], d);
                }
            }
            // ρ and π: lane (x, y) rotated by its offset into lane (y, 2x + 3y)
            let b = [
                a[0],
                _mm256_rol_epi64::<44>(a[6]),
                _mm256_rol_epi64::<43>(a[12]),
                _mm256_rol_epi64::<21>(a[18]),
                _mm256_rol_epi64::<14>(a[24]),
                _mm256_rol_epi64::<28>(a[3]),
                _mm256_rol_epi64::<20>(a[9]),
                _mm256_rol_epi64::<3>(a[10]),
                _mm256_rol_epi64::<45>(a[16]),
                _mm256_rol_epi64::<61>(a[22]),
                _mm256_rol_epi64::<1>(a[1]),
                _mm256_rol_epi64::<6>(a[7]),
                _mm256_rol_epi64::<25>(a[13]),
                _mm256_rol_epi64::<8>(a[19]),
                _mm256_rol_epi64::<18>(a[20]),
                _mm256_rol_epi64::<27>(a[4]),
                _mm256_rol_epi64::<36>(a[5]),
                _mm256_rol_epi64::<10>(a[11]),
                _mm256_rol_epi64::<15>(a[17]),
                _mm256_rol_epi64::<56>(a[23]),
                _mm256_rol_epi64::<62>(a[2]),
                _mm256_rol_epi64::<55>(a[8]),
                _mm256_rol_epi64::<39>(a[14]),
                _mm256_rol_epi64::<41>(a[15]),
                _mm256_rol_epi64::<2>(a[21]),
            ];
            // χ
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] = _mm256_ternarylogic_epi64::<0xd2>(
                        b[x + 5 * y],
                        b[(x + 1) % 5 + 5 * y],
                        b[(x + 2) % 5 + 5 * y],
                    );
                }
            }
            // ι
            a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
        }
    }
}

/// Two states on AArch64 with the SHA-3 instructions: lane i of the two states in one NEON
/// register, state k in its 64-bit lane k. Each round is `EOR3` for the column sums of θ, `RAX1`
/// for its D, `XAR` for θ, ρ and π at once, `BCAX` for χ, and `EOR` for ι.
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod x2 {
    use core::arch::aarch64::{
        uint64x2_t, vbcaxq_u64, vcombine_u64, vcreate_u64, vdupq_n_u64, veor3q_u64, veorq_u64,
        vrax1q_u64, vst1q_u64, vxarq_u64, vzip1q_u64, vzip2q_u64,
    };

    use super::{PAD_LANE20, RATE, RC, absorbed};
    use crate::params::SEED_PK_BYTES;

    /// The two streams of `idx` into `out` (two pieces of `len` bytes).
    ///
    /// # Safety
    /// The processor has the SHA-3 instructions.
    #[target_feature(enable = "sha3")]
    pub(super) unsafe fn streams(
        seed: &[u8; SEED_PK_BYTES],
        idx: [u16; 2],
        out: &mut [u8],
        len: usize,
    ) {
        let lanes = idx.map(|i| absorbed(seed, i));
        let mut a = [vdupq_n_u64(0); 25];
        for (i, lane) in a.iter_mut().enumerate().take(3) {
            *lane = vcombine_u64(vcreate_u64(lanes[0][i]), vcreate_u64(lanes[1][i]));
        }
        a[20] = vdupq_n_u64(PAD_LANE20);
        let (o0, o1) = out.split_at_mut(len);
        let mut at = 0;
        while at < len {
            permute(&mut a);
            let take = (len - at).min(RATE);
            if take == RATE {
                // lanes two at a time: the two words of a state for each store
                for g in 0..10 {
                    let (l0, l1) = (a[2 * g], a[2 * g + 1]);
                    // SAFETY: 16 bytes at `at + 16·g`, within the block, within the stream.
                    unsafe {
                        vst1q_u64(o0.as_mut_ptr().add(at + 16 * g).cast(), vzip1q_u64(l0, l1));
                        vst1q_u64(o1.as_mut_ptr().add(at + 16 * g).cast(), vzip2q_u64(l0, l1));
                    }
                }
                let mut last = [0u64; 2];
                // SAFETY: 16 bytes into `last`.
                unsafe { vst1q_u64(last.as_mut_ptr(), a[20]) };
                o0[at + 160..at + 168].copy_from_slice(&last[0].to_le_bytes());
                o1[at + 160..at + 168].copy_from_slice(&last[1].to_le_bytes());
            } else {
                let mut words = [[0u64; 2]; 21];
                for (w, lane) in words.iter_mut().zip(&a) {
                    // SAFETY: 16 bytes into `w`.
                    unsafe { vst1q_u64(w.as_mut_ptr(), *lane) };
                }
                for (k, o) in [&mut *o0, &mut *o1].into_iter().enumerate() {
                    let mut block = [0u8; RATE];
                    for (b, w) in block.as_chunks_mut::<8>().0.iter_mut().zip(&words) {
                        b.copy_from_slice(&w[k].to_le_bytes());
                    }
                    o[at..at + take].copy_from_slice(&block[..take]);
                }
            }
            at += take;
        }
    }

    /// θ, ρ and π for lane (x, y) into its place: `XAR` rotates `a ⊕ d` right by `64 − r`, that
    /// is left by the offset r of the lane.
    macro_rules! xar {
        ($a:expr, $d:expr, $r:literal) => {
            vxarq_u64::<{ (64 - $r) % 64 }>($a, $d)
        };
    }

    /// Keccak-f\[1600\] on the two states, lane `x + 5y` of every state in `a[x + 5y]`.
    #[target_feature(enable = "sha3")]
    pub(super) fn permute(a: &mut [uint64x2_t; 25]) {
        for rc in RC {
            // θ: the column sums, then D[x] = C[x − 1] ⊕ rot(C[x + 1], 1)
            let c: [uint64x2_t; 5] = core::array::from_fn(|x| {
                veor3q_u64(veor3q_u64(a[x], a[x + 5], a[x + 10]), a[x + 15], a[x + 20])
            });
            let d: [uint64x2_t; 5] =
                core::array::from_fn(|x| vrax1q_u64(c[(x + 4) % 5], c[(x + 1) % 5]));
            // θ, ρ and π: lane (x, y), D[x] added and rotated by its offset, into lane
            // (y, 2x + 3y)
            let b = [
                veorq_u64(a[0], d[0]),
                xar!(a[6], d[1], 44),
                xar!(a[12], d[2], 43),
                xar!(a[18], d[3], 21),
                xar!(a[24], d[4], 14),
                xar!(a[3], d[3], 28),
                xar!(a[9], d[4], 20),
                xar!(a[10], d[0], 3),
                xar!(a[16], d[1], 45),
                xar!(a[22], d[2], 61),
                xar!(a[1], d[1], 1),
                xar!(a[7], d[2], 6),
                xar!(a[13], d[3], 25),
                xar!(a[19], d[4], 8),
                xar!(a[20], d[0], 18),
                xar!(a[4], d[4], 27),
                xar!(a[5], d[0], 36),
                xar!(a[11], d[1], 10),
                xar!(a[17], d[2], 15),
                xar!(a[23], d[3], 56),
                xar!(a[2], d[2], 62),
                xar!(a[8], d[3], 55),
                xar!(a[14], d[4], 39),
                xar!(a[15], d[0], 41),
                xar!(a[21], d[1], 2),
            ];
            // χ: a ⊕ (¬b ∧ c) as BCAX(a, c, b)
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] =
                        vbcaxq_u64(b[x + 5 * y], b[(x + 2) % 5 + 5 * y], b[(x + 1) % 5 + 5 * y]);
                }
            }
            // ι
            a[0] = veorq_u64(a[0], vdupq_n_u64(rc));
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// The streams of the processor's width against the `shake` crate's, for lengths around the
    /// blocks of 168 bytes and the lengths of the instances, and several groups of indices.
    #[test]
    fn streams_are_shake128() {
        let mut state = 0x6b65_6363_616bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let w = width();
        for len in [
            0usize, 1, 8, 167, 168, 169, 335, 336, 337, 1000, 4134, 4479, 27_750,
        ] {
            let seed: [u8; 16] = core::array::from_fn(|_| next() as u8);
            for first in [0u16, 1, 6, 107, 0xfffc] {
                let indices: Vec<u16> = (0..2 * w as u16).map(|k| first.wrapping_add(k)).collect();
                let mut out = vec![0u8; indices.len() * len];
                streams(&seed, &indices, &mut out, len);
                for (k, &index) in indices.iter().enumerate() {
                    let mut want = vec![0u8; len];
                    one(&seed, index, &mut want);
                    assert_eq!(
                        out[k * len..(k + 1) * len],
                        want,
                        "length {len}, stream {index}"
                    );
                }
            }
        }
    }

    /// The permutation compiled with BMI1 and BMI2 against the plain one, on states that chain
    /// one into the next.
    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), feature = "std"))]
    #[test]
    fn both_permutations_agree() {
        let mut a: [u64; 25] =
            core::array::from_fn(|i| (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for _ in 0..8 {
            let mut b = a;
            f1600_plain(&mut a);
            if std::arch::is_x86_feature_detected!("bmi1")
                && std::arch::is_x86_feature_detected!("bmi2")
            {
                // SAFETY: the processor has BMI1 and BMI2.
                unsafe { f1600_bmi(&mut b) };
                assert_eq!(a, b);
            }
        }
    }

    /// The streams with the permutation of AVX-512 VL against those with AVX2's, where the
    /// processor has both, for lengths around the rate and several groups of indices. Through the
    /// stream functions rather than the permutations, so that each permutation keeps its one
    /// caller and is inlined there in the tests' builds as in the library's (the stack test
    /// measures them).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn evex_streams_are_the_avx2_ones() {
        let Some(token) = crate::simd::Avx512Token::detect() else {
            return;
        };
        let mut state = 0x0070_6572_6d75_7465u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in [0usize, 1, 167, 168, 169, 337, 4479] {
            let seed: [u8; 16] = core::array::from_fn(|_| next() as u8);
            let first = next() as u16;
            let idx: [u16; 4] = core::array::from_fn(|k| first.wrapping_add(k as u16));
            let (mut a, mut b) = (vec![0u8; 4 * len], vec![0u8; 4 * len]);
            // SAFETY: AVX2 and AVX-512 F and VL (the token)
            unsafe {
                x4::streams_avx2(&seed, idx, &mut a, len);
                x4::streams_evex(token, &seed, idx, &mut b, len);
            }
            assert_eq!(a, b, "length {len}");
        }
    }
}
