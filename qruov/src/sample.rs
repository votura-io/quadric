//! Rejection sampling (Algorithm 10, `RejSamp`): τ pseudorandom bytes, each masked to ⌈log2 q⌉
//! bits, give n elements of F_q. The masked value q is rejected: each occurrence among the first n
//! is replaced, from left to right, by the next value other than q among the τ − n bytes after
//! them, and by 0 once those run out.
//!
//! [`public`] does so with branches, for P1, P2 and the hash of the message in verification.
//! [`secret`] gives the same output with no branch and no address that depends on the bytes, for
//! the secret matrix S', the vinegar variables, the free variables of the solution and the hashes
//! of the salts that signing tries: two order-preserving compactions and one expansion, each a
//! logarithmic number of data-parallel rounds.

use alloc::vec;

use side_channel_toolkit::wipe;

use crate::simd::Simd;

/// Rejection sampling on public bytes: the first `n` bytes of `buf` become the elements, and the
/// rest of `buf` is scratch space afterwards. The head goes by blocks of 64 bytes: the bytes equal
/// to q found by [`mask_word`] (or its vector forms) as the bits of a mask, then each of them
/// replaced, in order, by the next accepted byte of the tail ([`Accepted`]). The loops branch on
/// the masks, so a block costs about one mispredicted branch whatever the q, and the tail is read
/// only as far as the replacements need.
///
/// On AVX2 (with `POPCNT`) the tail is packed first and each block of 32 bytes of the head takes
/// its replacements by one shuffle, without a loop or a branch per rejected byte (`packed`):
/// verification, mostly this and AES, takes 1.32 times less time than with the scan of 0.1.3 for
/// qruov1q31l3v165m60aes, 1.64 times less for qruov1q7l10v740m100aes, 1.19 times less for
/// qruov3q127l3v228m78aes, and 0.94 times for qruov1q127l3v156m54aes, whose short streams of
/// q = 127, mostly without a byte to reject, the scan's branches serve well (EPYC Milan).
///
/// `code` is the code for this processor, chosen once by the caller ([`PublicCode::of`]), so that
/// the sampling of each stream detects nothing.
pub(crate) fn public(buf: &mut [u8], n: usize, q: u8, code: PublicCode) {
    debug_assert!(q < 128, "the word test of `mask_word` needs q below 128");
    match code.0 {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Code::Vbmi2(avx512) => {
            // SAFETY: the token proves AVX-512 F, BW and VL, and `PublicCode::of`, the only maker
            // of this variant, detected VBMI2 and POPCNT
            unsafe { packed::vbmi2(avx512, buf, n, q) };
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Code::Avx2(token) => {
            // SAFETY: the token proves AVX2, and `PublicCode::of`, the only maker of this variant,
            // detected POPCNT
            unsafe { packed::avx2(token, buf, n, q) };
            return;
        }
        Code::Scan => {}
    }
    let (head, aux) = buf.split_at_mut(n);
    let mut tail = Accepted {
        aux,
        q,
        pos: 0,
        base: 0,
        mask: 0,
    };
    let (blocks, rest) = head.as_chunks_mut::<64>();
    for block in blocks {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        let rejected = mask_block_neon(block, q);
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        let rejected = mask_block(block, q);
        replace(block, rejected, &mut tail);
    }
    for x in rest {
        let v = *x & q;
        *x = if v == q { tail.next() } else { v };
    }
}

/// Whether the code `code` fuses the sampling with the dot products ([`dot_public`]).
pub(crate) fn fuses(code: PublicCode) -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Code::Avx2(_) = code.0 {
        return true;
    }
    let _ = code;
    false
}

/// `Σ x_i·s_i` over the integers, for the `n` elements x that [`public`] makes of `raw` (the τ
/// bytes of a stream) and the first n bytes of `s` (each below 128), where the code of this
/// processor fuses the two (AVX2 with `POPCNT`, `packed::dot_avx2`): each block of elements goes
/// into the products as it is made, never written, and `raw` is left as it is, its tail packed in
/// `scratch`. `None` with the other codes, which sample with [`public`] before a dot product. On
/// public bytes, for verification.
pub(crate) fn dot_public(
    raw: &[u8],
    n: usize,
    q: u8,
    s: &[u8],
    code: PublicCode,
    scratch: &mut alloc::vec::Vec<u8>,
) -> Option<u32> {
    debug_assert!(q < 128, "the products of `VPMADDUBSW` need bytes below 128");
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Code::Avx2(token) = code.0 {
        // SAFETY: the token proves AVX2, and `PublicCode::of`, the only maker of this variant,
        // detected POPCNT
        return Some(unsafe { packed::dot_avx2(token, raw, n, q, s, scratch) });
    }
    let _ = (raw, n, q, s, code, scratch);
    None
}

/// The code of [`public`] on this processor, chosen once per expansion by [`PublicCode::of`] for
/// the backend that the caller holds. Its variants are private, so that no other code can claim
/// the instructions that they need.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PublicCode(Code);

#[derive(Clone, Copy, Debug)]
enum Code {
    /// The scan of blocks of 64 bytes.
    Scan,
    /// [`packed::avx2`]: AVX2 (the token) and `POPCNT`.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2(crate::simd::Avx2Token),
    /// [`packed::vbmi2`]: AVX-512 F, BW and VL (the token), VBMI2 and `POPCNT`.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vbmi2(crate::simd::Avx512Token),
}

impl PublicCode {
    /// The best code of [`public`] for the backend `simd` on this processor.
    pub(crate) fn of(simd: Simd) -> Self {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = simd
            && has_x86_feature!("popcnt")
        {
            if let Some(avx512) = token.avx512()
                && avx512.vbmi2()
            {
                return Self(Code::Vbmi2(avx512));
            }
            return Self(Code::Avx2(token));
        }
        let _ = simd;
        Self(Code::Scan)
    }
}

/// The shuffles of eight bytes of [`packed`], by the bits of a byte m: `LEFT[m]` the places of the
/// set bits in order, then `0x80` (a zero byte, for `PSHUFB` and `TBL` alike).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
static LEFT: [[u8; 8]; 256] = left();

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const fn left() -> [[u8; 8]; 256] {
    let mut left = [[0x80u8; 8]; 256];
    let mut m = 0;
    while m < 256 {
        let mut rank = 0;
        let mut i = 0;
        while i < 8 {
            if m >> i & 1 == 1 {
                left[m][rank] = i as u8;
                rank += 1;
            }
            i += 1;
        }
        m += 1;
    }
    left
}

/// [`public`] on AVX2, by the packed tail: the accepted bytes of the tail packed in place, to its
/// own front (a block is read before the packed bytes are written over it, and the writing place
/// never passes the reading one), then the head. A block of the head whose replacements would
/// pass the packed bytes, or whose reads would pass the tail, takes them one by one, zeros once
/// the tail runs out.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod packed {
    /// The packing state of the tail: the bytes read, and the accepted ones packed to the front.
    struct Tail {
        read: usize,
        filled: usize,
    }

    /// The `k`-th replacement: the k-th accepted byte of the tail, or 0 past them all.
    #[inline(always)]
    fn replacement(aux: &[u8], tail: &Tail, k: usize) -> u8 {
        if k < tail.filled { aux[k] } else { 0 }
    }

    /// The accepted bytes of the tail from `tail.read` on packed to `tail.filled`, until at
    /// least `need` are or the tail is read: by 32 bytes (`VPAND`, `VPCMPEQB`, `VPMOVMSKB`,
    /// `PSHUFB` by [`super::LEFT`] eight bytes at a time), the last ones one by one.
    ///
    /// # Safety
    /// AVX2 and POPCNT.
    #[inline(always)]
    unsafe fn pack_avx2(aux: &mut [u8], tail: &mut Tail, need: usize, q: u8) {
        use core::arch::x86_64::{
            __m128i, _mm_loadl_epi64, _mm_shuffle_epi8, _mm_storel_epi64, _mm_unpackhi_epi64,
            _mm256_and_si256, _mm256_castsi256_si128, _mm256_cmpeq_epi8, _mm256_extracti128_si256,
            _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
        };
        let len = aux.len();
        let a = aux.as_mut_ptr();
        // SAFETY: AVX2, the caller's. A block of 32 bytes is read below the length, and each of
        // its four words packed at `filled`, at most 8 bytes past the start of that word, before
        // the block's end.
        unsafe {
            let qv = _mm256_set1_epi8(q as i8);
            while tail.filled < need && tail.read + 32 <= len {
                let v = _mm256_and_si256(_mm256_loadu_si256(a.add(tail.read).cast()), qv);
                let accepted = !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, qv)) as u32);
                let (lo, hi) = (_mm256_castsi256_si128(v), _mm256_extracti128_si256::<1>(v));
                let words: [__m128i; 4] = [
                    lo,
                    _mm_unpackhi_epi64(lo, lo),
                    hi,
                    _mm_unpackhi_epi64(hi, hi),
                ];
                for (j, &w) in words.iter().enumerate() {
                    let m = (accepted >> (8 * j)) as u8;
                    let order = _mm_loadl_epi64(super::LEFT[usize::from(m)].as_ptr().cast());
                    _mm_storel_epi64(a.add(tail.filled).cast(), _mm_shuffle_epi8(w, order));
                    tail.filled += m.count_ones() as usize;
                }
                tail.read += 32;
            }
        }
        if tail.filled < need {
            while tail.read < len {
                let v = aux[tail.read] & q;
                if v != q {
                    aux[tail.filled] = v;
                    tail.filled += 1;
                }
                tail.read += 1;
            }
        }
    }

    /// [`fill_block`]'s replacement into a register, for [`dot_avx2`]: `v` with its rejected bytes
    /// (`reject`, `c0` of them in its low 128-bit lane) replaced by the packed replacements from
    /// the k-th: in each lane the rank of every rejected byte among
    /// those of the lane, by a prefix sum of the flags in four shifts (`VPSLLDQ`, `VPADDB`),
    /// indexes the next packed bytes (`PSHUFB`, the high lane's from past the low lane's), and
    /// `VPBLENDVB` takes them over the rejected bytes.
    ///
    /// # Safety
    /// AVX2, and `aux` valid for reads of 16 bytes from k and from k + c0.
    #[inline(always)]
    unsafe fn spread(
        v: core::arch::x86_64::__m256i,
        reject: core::arch::x86_64::__m256i,
        c0: usize,
        k: usize,
        aux: &[u8],
        one: core::arch::x86_64::__m256i,
    ) -> core::arch::x86_64::__m256i {
        use core::arch::x86_64::{
            _mm256_add_epi8, _mm256_blendv_epi8, _mm256_loadu2_m128i, _mm256_setzero_si256,
            _mm256_shuffle_epi8, _mm256_slli_si256, _mm256_sub_epi8,
        };
        // SAFETY: AVX2 and the reads, the caller's.
        unsafe {
            // 1 at the rejected bytes, then the sums of the flags up to each byte
            let s = _mm256_sub_epi8(_mm256_setzero_si256(), reject);
            let s = _mm256_add_epi8(s, _mm256_slli_si256::<1>(s));
            let s = _mm256_add_epi8(s, _mm256_slli_si256::<2>(s));
            let s = _mm256_add_epi8(s, _mm256_slli_si256::<4>(s));
            let s = _mm256_add_epi8(s, _mm256_slli_si256::<8>(s));
            let rank = _mm256_sub_epi8(s, one);
            let next =
                _mm256_loadu2_m128i(aux.as_ptr().add(k + c0).cast(), aux.as_ptr().add(k).cast());
            _mm256_blendv_epi8(v, _mm256_shuffle_epi8(next, rank), reject)
        }
    }

    /// [`block127`]'s replacement into a register, for [`dot_avx2`]: `v` with its rejected bytes,
    /// at most one in each 128-bit lane (`c0` in the low one), replaced by the packed replacements
    /// from the k-th: the next one broadcast into each lane (`PSHUFB` by `zero`) and blended in
    /// over the rejected byte.
    ///
    /// # Safety
    /// AVX2, and `aux` valid for reads of 16 bytes from k and from k + c0.
    #[inline(always)]
    unsafe fn next_one(
        v: core::arch::x86_64::__m256i,
        reject: core::arch::x86_64::__m256i,
        c0: usize,
        k: usize,
        aux: &[u8],
        zero: core::arch::x86_64::__m256i,
    ) -> core::arch::x86_64::__m256i {
        use core::arch::x86_64::{_mm256_blendv_epi8, _mm256_loadu2_m128i, _mm256_shuffle_epi8};
        // SAFETY: AVX2 and the reads, the caller's.
        unsafe {
            let next =
                _mm256_loadu2_m128i(aux.as_ptr().add(k + c0).cast(), aux.as_ptr().add(k).cast());
            _mm256_blendv_epi8(v, _mm256_shuffle_epi8(next, zero), reject)
        }
    }

    /// The block `b` (its bytes masked in `v`, those equal to q in `reject` and as the bits of
    /// `m`) with its rejected bytes replaced by the next replacements, from the k-th: by one
    /// shuffle of the packed tail when they are all packed and the reads stay within the tail,
    /// one by one otherwise.
    ///
    /// # Safety
    /// AVX2 and POPCNT.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn fill_block(
        b: &mut [u8; 32],
        v: core::arch::x86_64::__m256i,
        reject: core::arch::x86_64::__m256i,
        m: u32,
        k: &mut usize,
        aux: &[u8],
        tail: &Tail,
        q: u8,
        one: core::arch::x86_64::__m256i,
    ) {
        use core::arch::x86_64::{
            _mm256_add_epi8, _mm256_blendv_epi8, _mm256_loadu2_m128i, _mm256_setzero_si256,
            _mm256_shuffle_epi8, _mm256_slli_si256, _mm256_storeu_si256, _mm256_sub_epi8,
        };
        let count = m.count_ones() as usize;
        // SAFETY: AVX2, the caller's. The store is of the 32 bytes of `b`, and the replacements
        // are read from k and from k + c0 (c0 ≤ 16), 16 bytes each, below k + 32 ≤ the length of
        // the tail.
        unsafe {
            // the replacements used all packed, the bytes read past them within the tail
            if *k + count <= tail.filled && *k + 32 <= aux.len() {
                // 1 at the rejected bytes, then the sums of the flags up to each byte
                let s = _mm256_sub_epi8(_mm256_setzero_si256(), reject);
                let s = _mm256_add_epi8(s, _mm256_slli_si256::<1>(s));
                let s = _mm256_add_epi8(s, _mm256_slli_si256::<2>(s));
                let s = _mm256_add_epi8(s, _mm256_slli_si256::<4>(s));
                let s = _mm256_add_epi8(s, _mm256_slli_si256::<8>(s));
                let rank = _mm256_sub_epi8(s, one);
                let c0 = (m & 0xffff).count_ones() as usize;
                let next = _mm256_loadu2_m128i(
                    aux.as_ptr().add(*k + c0).cast(),
                    aux.as_ptr().add(*k).cast(),
                );
                let spread = _mm256_shuffle_epi8(next, rank);
                _mm256_storeu_si256(b.as_mut_ptr().cast(), _mm256_blendv_epi8(v, spread, reject));
                *k += count;
            } else {
                _mm256_storeu_si256(b.as_mut_ptr().cast(), v);
                for x in b.iter_mut() {
                    if *x == q {
                        *x = replacement(aux, tail, *k);
                        *k += 1;
                    }
                }
            }
        }
    }

    /// One block of [`avx2`] for q = 127: where each 128-bit lane holds at most one byte to reject
    /// and k is below `bound`, the next replacement broadcast into each lane (`PSHUFB` by zeros)
    /// and blended in over the rejected byte, else [`fill_block`].
    ///
    /// # Safety
    /// AVX2 and POPCNT, and `bound` as [`avx2`] computes it (the reads of the replacements within
    /// the tail and packed).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn block127(
        b: &mut [u8; 32],
        v: core::arch::x86_64::__m256i,
        reject: core::arch::x86_64::__m256i,
        m: u32,
        k: &mut usize,
        bound: usize,
        aux: &[u8],
        tail: &Tail,
        one: core::arch::x86_64::__m256i,
        zero: core::arch::x86_64::__m256i,
    ) {
        use core::arch::x86_64::{
            _mm256_blendv_epi8, _mm256_loadu2_m128i, _mm256_shuffle_epi8, _mm256_storeu_si256,
        };
        let c0 = (m & 0xffff).count_ones() as usize;
        let c1 = (m >> 16).count_ones() as usize;
        // SAFETY: AVX2 and POPCNT, the caller's. Below `bound` the reads are of 16 bytes from k and
        // from k + c0 (c0 ≤ 1), below k + 32 ≤ the length of the tail, and the store is of `b`.
        unsafe {
            if ((c0 | c1) < 2) & (*k < bound) {
                let next = _mm256_loadu2_m128i(
                    aux.as_ptr().add(*k + c0).cast(),
                    aux.as_ptr().add(*k).cast(),
                );
                _mm256_storeu_si256(
                    b.as_mut_ptr().cast(),
                    _mm256_blendv_epi8(v, _mm256_shuffle_epi8(next, zero), reject),
                );
                *k += c0 + c1;
            } else {
                fill_block(b, v, reject, m, k, aux, tail, 127, one);
            }
        }
    }

    /// The whole tail packed, then the head by blocks of 32 bytes (`VPAND`, `VPCMPEQB`,
    /// `VPMOVMSKB`): in each 128-bit lane the rank of every rejected byte among those of the lane,
    /// by a prefix sum of the flags in four shifts (`VPSLLDQ`, `VPADDB`), indexes the next packed
    /// bytes of the tail (`PSHUFB`, the second lane's from past the first's), and `VPBLENDVB`
    /// writes them over the rejected bytes, with no branch on the bytes but where the tail runs
    /// out. Even for q = 127, whose blocks hold no byte to reject 78 % of the time, a branch that
    /// stores those at once cost more in mispredictions than it saved, but where the same streams
    /// came again and again (AES expansion and sampling of P1 and P2, min of 21 alternated rounds,
    /// EPYC Milan: qruov3q127l3v228m78aes 164 µs without the branch, 225 with it), and so did a
    /// second pass over a list of the blocks to fill (178). For q = 127 a lane with at most one
    /// byte to reject (99.35 % of them) needs no rank: its byte takes the next replacement
    /// broadcast, and only a block with a lane of two or more takes the prefix sums, a branch
    /// that goes the same way for some 99 % of the blocks. `POPCNT` counts the rejected bytes
    /// (without it the counts of the masks take a dozen instructions each).
    #[target_feature(enable = "avx2,popcnt")]
    pub(super) fn avx2(_token: crate::simd::Avx2Token, buf: &mut [u8], n: usize, q: u8) {
        use core::arch::x86_64::{
            _mm256_and_si256, _mm256_blendv_epi8, _mm256_cmpeq_epi8, _mm256_loadu_si256,
            _mm256_loadu2_m128i, _mm256_movemask_epi8, _mm256_set1_epi8, _mm256_setzero_si256,
            _mm256_shuffle_epi8, _mm256_storeu_si256,
        };
        let (head, aux) = buf.split_at_mut(n);
        let mut tail = Tail { read: 0, filled: 0 };
        let mut k = 0;
        // SAFETY: AVX2 and POPCNT (this function's features), and the loads and stores of 32
        // bytes are those of a block of the head. The replacements of q = 127 are read from k
        // and from k + c0 (c0 ≤ 1), 16 bytes each, below k + 32 ≤ the length of the tail.
        unsafe {
            pack_avx2(aux, &mut tail, usize::MAX, q);
            let qv = _mm256_set1_epi8(q as i8);
            let one = _mm256_set1_epi8(1);
            let (blocks, rest) = head.as_chunks_mut::<32>();
            if q == 127 {
                // A byte is rejected with probability 1/128, and a 128-bit lane holds two or more
                // in 0.65 % of the lanes: a lane with one takes the next packed byte of the tail
                // there, broadcast (`PSHUFB` by zeros) and blended in, with no rank to compute,
                // and the blocks with a lane of two or more take [`fill_block`]. A branch on
                // public bytes that goes the same way for some 99 % of the blocks.
                let zero = _mm256_setzero_si256();
                // k below `bound`: the two replacements at most of such a block are packed
                // (k + 2 ≤ filled) and its reads stay within the tail (k + 32 ≤ its length), and
                // below `bound2` the four at most of two such blocks
                let bound_for = |most: usize| {
                    if aux.len() >= 32 && tail.filled >= most {
                        (aux.len() - 32).min(tail.filled - most) + 1
                    } else {
                        0
                    }
                };
                let (bound, bound2) = (bound_for(2), bound_for(4));
                // two blocks a step, one test of their four lanes, so that the test and the loop
                // cost half as much a block
                let (pairs, last) = blocks.as_chunks_mut::<2>();
                for [b0, b1] in pairs {
                    let v0 = _mm256_and_si256(_mm256_loadu_si256(b0.as_ptr().cast()), qv);
                    let r0 = _mm256_cmpeq_epi8(v0, qv);
                    let m0 = _mm256_movemask_epi8(r0) as u32;
                    let v1 = _mm256_and_si256(_mm256_loadu_si256(b1.as_ptr().cast()), qv);
                    let r1 = _mm256_cmpeq_epi8(v1, qv);
                    let m1 = _mm256_movemask_epi8(r1) as u32;
                    let c00 = (m0 & 0xffff).count_ones() as usize;
                    let c01 = (m0 >> 16).count_ones() as usize;
                    let c10 = (m1 & 0xffff).count_ones() as usize;
                    let c11 = (m1 >> 16).count_ones() as usize;
                    if ((c00 | c01 | c10 | c11) < 2) & (k < bound2) {
                        let k1 = k + c00 + c01;
                        let next0 = _mm256_loadu2_m128i(
                            aux.as_ptr().add(k + c00).cast(),
                            aux.as_ptr().add(k).cast(),
                        );
                        _mm256_storeu_si256(
                            b0.as_mut_ptr().cast(),
                            _mm256_blendv_epi8(v0, _mm256_shuffle_epi8(next0, zero), r0),
                        );
                        let next1 = _mm256_loadu2_m128i(
                            aux.as_ptr().add(k1 + c10).cast(),
                            aux.as_ptr().add(k1).cast(),
                        );
                        _mm256_storeu_si256(
                            b1.as_mut_ptr().cast(),
                            _mm256_blendv_epi8(v1, _mm256_shuffle_epi8(next1, zero), r1),
                        );
                        k = k1 + c10 + c11;
                    } else {
                        block127(b0, v0, r0, m0, &mut k, bound, aux, &tail, one, zero);
                        block127(b1, v1, r1, m1, &mut k, bound, aux, &tail, one, zero);
                    }
                }
                for b in last {
                    let v = _mm256_and_si256(_mm256_loadu_si256(b.as_ptr().cast()), qv);
                    let reject = _mm256_cmpeq_epi8(v, qv);
                    let m = _mm256_movemask_epi8(reject) as u32;
                    block127(b, v, reject, m, &mut k, bound, aux, &tail, one, zero);
                }
            } else {
                for b in blocks {
                    let v = _mm256_and_si256(_mm256_loadu_si256(b.as_ptr().cast()), qv);
                    let reject = _mm256_cmpeq_epi8(v, qv);
                    let m = _mm256_movemask_epi8(reject) as u32;
                    fill_block(b, v, reject, m, &mut k, aux, &tail, q, one);
                }
            }
            for x in rest {
                let v = *x & q;
                *x = if v == q {
                    let r = replacement(aux, &tail, k);
                    k += 1;
                    r
                } else {
                    v
                };
            }
        }
    }

    /// [`fill_block`] into a register: the block `v` (its bytes masked, those equal to q in
    /// `reject` and as the bits of `m`) with its rejected bytes replaced by the next replacements,
    /// from the k-th, by [`spread`] when they are all packed and the reads stay within the tail,
    /// one by one in a copy of the block otherwise.
    ///
    /// # Safety
    /// AVX2 and POPCNT.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn filled(
        v: core::arch::x86_64::__m256i,
        reject: core::arch::x86_64::__m256i,
        m: u32,
        k: &mut usize,
        aux: &[u8],
        tail: &Tail,
        q: u8,
        one: core::arch::x86_64::__m256i,
    ) -> core::arch::x86_64::__m256i {
        use core::arch::x86_64::{_mm256_loadu_si256, _mm256_storeu_si256};
        let count = m.count_ones() as usize;
        // SAFETY: AVX2, the caller's. The replacements are read from k and from k + c0 (c0 ≤ 16),
        // 16 bytes each, below k + 32 ≤ the length of the tail, and the copy is the 32 bytes of
        // `b`.
        unsafe {
            if *k + count <= tail.filled && *k + 32 <= aux.len() {
                let c0 = (m & 0xffff).count_ones() as usize;
                let x = spread(v, reject, c0, *k, aux, one);
                *k += count;
                x
            } else {
                let mut b = [0u8; 32];
                _mm256_storeu_si256(b.as_mut_ptr().cast(), v);
                for x in b.iter_mut() {
                    if *x == q {
                        *x = replacement(aux, tail, *k);
                        *k += 1;
                    }
                }
                _mm256_loadu_si256(b.as_ptr().cast())
            }
        }
    }

    /// [`block127`] into a register: where each 128-bit lane holds at most one byte to reject and
    /// k is below `bound`, [`next_one`], else [`filled`].
    ///
    /// # Safety
    /// AVX2 and POPCNT, and `bound` as [`avx2`] computes it.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn filled127(
        v: core::arch::x86_64::__m256i,
        reject: core::arch::x86_64::__m256i,
        m: u32,
        k: &mut usize,
        bound: usize,
        aux: &[u8],
        tail: &Tail,
        one: core::arch::x86_64::__m256i,
        zero: core::arch::x86_64::__m256i,
    ) -> core::arch::x86_64::__m256i {
        let c0 = (m & 0xffff).count_ones() as usize;
        let c1 = (m >> 16).count_ones() as usize;
        // SAFETY: AVX2 and POPCNT, the caller's. Below `bound` the reads are of 16 bytes from k and
        // from k + c0 (c0 ≤ 1), below k + 32 ≤ the length of the tail.
        unsafe {
            if ((c0 | c1) < 2) & (*k < bound) {
                let x = next_one(v, reject, c0, *k, aux, zero);
                *k += c0 + c1;
                x
            } else {
                filled(v, reject, m, k, aux, tail, 127, one)
            }
        }
    }

    /// `acc` plus the products of the 32 bytes of `x` with the 32 at `s` (all below 128), summed
    /// four by four into its 32-bit lanes: `VPMADDUBSW` (two products in each 16-bit lane, below
    /// 2·127² < 2^15, never saturated) and `VPMADDWD` by `ones`.
    ///
    /// # Safety
    /// AVX2, and `s` valid for reads of 32 bytes.
    #[inline(always)]
    unsafe fn mac(
        acc: core::arch::x86_64::__m256i,
        x: core::arch::x86_64::__m256i,
        s: *const u8,
        ones: core::arch::x86_64::__m256i,
    ) -> core::arch::x86_64::__m256i {
        use core::arch::x86_64::{
            _mm256_add_epi32, _mm256_loadu_si256, _mm256_madd_epi16, _mm256_maddubs_epi16,
        };
        // SAFETY: AVX2 and the read, the caller's.
        unsafe {
            let y = _mm256_loadu_si256(s.cast());
            _mm256_add_epi32(acc, _mm256_madd_epi16(_mm256_maddubs_epi16(x, y), ones))
        }
    }

    /// `Σ x_i·s_i` over the integers, x the `n` elements that [`avx2`] makes of `raw` (τ bytes),
    /// s the first n bytes of `s`: the tail of `raw` copied into `scratch` and packed there as
    /// [`avx2`] packs it in place, then the head by blocks of 32 bytes, each with its replacements
    /// in a register and into the products with the 32 bytes of s at its place ([`mac`]) rather
    /// than stored. For q = 127 a pair of blocks with at most one byte to reject takes the next
    /// packed byte by one broadcast and blends, the others go as in [`avx2`] ([`filled127`]), and
    /// for q = 31 and 7 each block goes by [`filled`]. `raw` is not written, and no pass stores
    /// the elements and reads them again: in verification, where nothing but these sums needs P1
    /// and P2, that pass and the dot products' loads of the elements took about a third of the
    /// instructions (qruov1q127l3v156m54aes).
    #[target_feature(enable = "avx2,popcnt")]
    pub(super) fn dot_avx2(
        _token: crate::simd::Avx2Token,
        raw: &[u8],
        n: usize,
        q: u8,
        s: &[u8],
        scratch: &mut alloc::vec::Vec<u8>,
    ) -> u32 {
        use core::arch::x86_64::{
            _mm_add_epi32, _mm_cvtsi128_si32, _mm_shuffle_epi32, _mm256_and_si256,
            _mm256_blendv_epi8, _mm256_castsi256_si128, _mm256_cmpeq_epi8,
            _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
            _mm256_set1_epi16, _mm256_setzero_si256,
        };
        let (head, rest_of_raw) = raw.split_at(n);
        let s = &s[..n];
        scratch.clear();
        scratch.extend_from_slice(rest_of_raw);
        let mut tail = Tail { read: 0, filled: 0 };
        let mut k = 0;
        // SAFETY: AVX2 and POPCNT (this function's features). The loads of 32 bytes are those of a
        // block of the head and of s at the same place (s holds n bytes), the broadcast reads a
        // byte of `packed` (at most its last), and `filled127` and `filled` read within the tail
        // (their own conditions).
        unsafe {
            pack_avx2(scratch, &mut tail, usize::MAX, q);
            let aux = &scratch[..];
            let qv = _mm256_set1_epi8(q as i8);
            let one = _mm256_set1_epi8(1);
            let ones = _mm256_set1_epi16(1);
            let mut acc = _mm256_setzero_si256();
            let (blocks, rest) = head.as_chunks::<32>();
            let sp = s.as_ptr();
            if q == 127 {
                // A pair of blocks holds at most one byte to reject 91 % of the time (64 bytes,
                // each rejected with probability 1/128): that byte, wherever it is, takes the
                // next packed byte, broadcast (`VPBROADCASTB`) and blended into both blocks, with
                // one count of the pair's mask. The other pairs go block by block as in `avx2`.
                let zero = _mm256_setzero_si256();
                let bound = if aux.len() >= 32 && tail.filled >= 2 {
                    (aux.len() - 32).min(tail.filled - 2) + 1
                } else {
                    0
                };
                // the packed bytes, or one zero byte for a tail of none, so that the broadcast
                // below always reads a byte of the slice (its value unused when c is 0)
                let pad = [0u8; 1];
                let packed = if aux.is_empty() { &pad[..] } else { aux };
                let last_packed = packed.len() - 1;
                let (pairs, last) = blocks.as_chunks::<2>();
                for (p, [b0, b1]) in pairs.iter().enumerate() {
                    let v0 = _mm256_and_si256(_mm256_loadu_si256(b0.as_ptr().cast()), qv);
                    let r0 = _mm256_cmpeq_epi8(v0, qv);
                    let m0 = _mm256_movemask_epi8(r0) as u32;
                    let v1 = _mm256_and_si256(_mm256_loadu_si256(b1.as_ptr().cast()), qv);
                    let r1 = _mm256_cmpeq_epi8(v1, qv);
                    let m1 = _mm256_movemask_epi8(r1) as u32;
                    let c = (u64::from(m0) | u64::from(m1) << 32).count_ones() as usize;
                    let (x0, x1) = if (c < 2) & (k + c <= tail.filled) {
                        // the replacement of the byte (none if c is 0: then the blends keep v)
                        let r = _mm256_set1_epi8(*packed.get_unchecked(k.min(last_packed)) as i8);
                        k += c;
                        (_mm256_blendv_epi8(v0, r, r0), _mm256_blendv_epi8(v1, r, r1))
                    } else {
                        let x0 = filled127(v0, r0, m0, &mut k, bound, aux, &tail, one, zero);
                        let x1 = filled127(v1, r1, m1, &mut k, bound, aux, &tail, one, zero);
                        (x0, x1)
                    };
                    acc = mac(acc, x0, sp.add(64 * p), ones);
                    acc = mac(acc, x1, sp.add(64 * p + 32), ones);
                }
                for b in last {
                    let v = _mm256_and_si256(_mm256_loadu_si256(b.as_ptr().cast()), qv);
                    let reject = _mm256_cmpeq_epi8(v, qv);
                    let m = _mm256_movemask_epi8(reject) as u32;
                    let x = filled127(v, reject, m, &mut k, bound, aux, &tail, one, zero);
                    acc = mac(acc, x, sp.add(64 * pairs.len()), ones);
                }
            } else {
                for (i, b) in blocks.iter().enumerate() {
                    let v = _mm256_and_si256(_mm256_loadu_si256(b.as_ptr().cast()), qv);
                    let reject = _mm256_cmpeq_epi8(v, qv);
                    let m = _mm256_movemask_epi8(reject) as u32;
                    let x = filled(v, reject, m, &mut k, aux, &tail, q, one);
                    acc = mac(acc, x, sp.add(32 * i), ones);
                }
            }
            let v = _mm_add_epi32(
                _mm256_castsi256_si128(acc),
                _mm256_extracti128_si256::<1>(acc),
            );
            let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b01_00_11_10>(v));
            let v = _mm_add_epi32(v, _mm_shuffle_epi32::<0b10_11_00_01>(v));
            let mut sum = _mm_cvtsi128_si32(v) as u32;
            let at = 32 * blocks.len();
            for (&x, &y) in rest.iter().zip(&s[at..]) {
                let v = x & q;
                let e = if v == q {
                    let r = replacement(aux, &tail, k);
                    k += 1;
                    r
                } else {
                    v
                };
                sum += u32::from(e) * u32::from(y);
            }
            sum
        }
    }

    /// [`avx2`] with AVX-512 VBMI2, by blocks of 64 bytes: the tail packed by `VPCOMPRESSB` of
    /// each block under the mask of its accepted bytes (`VPCMPB` into a mask register), then each
    /// block of the head takes its replacements by one `VPEXPANDB` of the next 64 packed bytes into
    /// the places of its rejected bytes, the counts by `POPCNT` of the masks. A block whose
    /// replacements would pass the packed bytes, or whose read would pass the tail, takes them one
    /// by one, zeros once the tail runs out. `VPCOMPRESSB` and `VPEXPANDB` are not on Intel's
    /// list of data-independent-timing instructions, which this sampler of public bytes needs
    /// not.
    #[target_feature(enable = "avx2,avx512f,avx512bw,avx512vl,avx512vbmi2,popcnt")]
    pub(super) fn vbmi2(_token: crate::simd::Avx512Token, buf: &mut [u8], n: usize, q: u8) {
        use core::arch::x86_64::{
            _mm512_and_si512, _mm512_cmpeq_epi8_mask, _mm512_cmpneq_epi8_mask, _mm512_loadu_si512,
            _mm512_mask_expand_epi8, _mm512_maskz_compress_epi8, _mm512_set1_epi8,
            _mm512_storeu_si512,
        };
        let (head, aux) = buf.split_at_mut(n);
        let len = aux.len();
        let mut tail = Tail { read: 0, filled: 0 };
        // SAFETY: AVX-512 F, BW and VBMI2 (this function's features). A block of 64 bytes is read
        // below the length of the tail, and its accepted bytes written from `filled`, which is at
        // most `read`, so within the block's end. The head's loads and stores are of its blocks,
        // and the replacements are read from k, 64 bytes, below k + 64 ≤ the length of the tail.
        unsafe {
            let qv = _mm512_set1_epi8(q as i8);
            while tail.read + 64 <= len {
                let v =
                    _mm512_and_si512(_mm512_loadu_si512(aux.as_ptr().add(tail.read).cast()), qv);
                let accepted = _mm512_cmpneq_epi8_mask(v, qv);
                _mm512_storeu_si512(
                    aux.as_mut_ptr().add(tail.filled).cast(),
                    _mm512_maskz_compress_epi8(accepted, v),
                );
                tail.filled += accepted.count_ones() as usize;
                tail.read += 64;
            }
            while tail.read < len {
                let v = aux[tail.read] & q;
                if v != q {
                    aux[tail.filled] = v;
                    tail.filled += 1;
                }
                tail.read += 1;
            }
            let mut k = 0;
            let (blocks, rest) = head.as_chunks_mut::<64>();
            for b in blocks {
                let v = _mm512_and_si512(_mm512_loadu_si512(b.as_ptr().cast()), qv);
                let reject = _mm512_cmpeq_epi8_mask(v, qv);
                let count = reject.count_ones() as usize;
                if k + count <= tail.filled && k + 64 <= len {
                    let next = _mm512_loadu_si512(aux.as_ptr().add(k).cast());
                    _mm512_storeu_si512(
                        b.as_mut_ptr().cast(),
                        _mm512_mask_expand_epi8(v, reject, next),
                    );
                    k += count;
                } else {
                    _mm512_storeu_si512(b.as_mut_ptr().cast(), v);
                    for x in b.iter_mut() {
                        if *x == q {
                            *x = replacement(aux, &tail, k);
                            k += 1;
                        }
                    }
                }
            }
            for x in rest {
                let v = *x & q;
                *x = if v == q {
                    let r = replacement(aux, &tail, k);
                    k += 1;
                    r
                } else {
                    v
                };
            }
        }
    }
}

/// Each byte of `block` equal to q after the masking (bit i of `rejected` for byte i) replaced, in
/// order, by the next accepted byte of the tail.
#[inline(always)]
fn replace(block: &mut [u8; 64], mut rejected: u64, tail: &mut Accepted<'_>) {
    while rejected != 0 {
        block[rejected.trailing_zeros() as usize] = tail.next();
        rejected &= rejected - 1;
    }
}

/// The bytes of `block` masked to the bits of q, and the bytes equal to q then as the bits of the
/// result, by [`mask_word`].
#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon"),
    allow(dead_code)
)]
#[inline(always)]
fn mask_block(block: &mut [u8; 64], q: u8) -> u64 {
    let mut rejected = 0u64;
    let (words, _) = block.as_chunks_mut::<8>();
    for (k, w) in words.iter_mut().enumerate() {
        let (v, flags) = mask_word(*w, q);
        *w = v.to_le_bytes();
        rejected |= flags << (8 * k);
    }
    rejected
}

/// [`mask_block`] on NEON: `AND` and `CMEQ` 16 bytes at a time, the flags weighted by the powers of
/// two of their places in a byte and summed by `ADDP` into the 64 bits of the result. On public
/// bytes (the result leaves by a move to a general register).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline(always)]
fn mask_block_neon(block: &mut [u8; 64], q: u8) -> u64 {
    use core::arch::aarch64::{
        uint8x16_t, vandq_u8, vceqq_u8, vdupq_n_u8, vgetq_lane_u64, vld1q_u8, vpaddq_u8,
        vreinterpretq_u64_u8, vst1q_u8,
    };
    const WEIGHTS: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    // SAFETY: NEON is in the target, and every load and store is of 16 bytes within the 64 of
    // `block`.
    unsafe {
        let qv = vdupq_n_u8(q);
        let weights = vld1q_u8(WEIGHTS.as_ptr());
        let flags: [uint8x16_t; 4] = core::array::from_fn(|k| {
            let at = block.as_mut_ptr().add(16 * k);
            let v = vandq_u8(vld1q_u8(at), qv);
            vst1q_u8(at, v);
            vandq_u8(vceqq_u8(v, qv), weights)
        });
        let s = vpaddq_u8(vpaddq_u8(flags[0], flags[1]), vpaddq_u8(flags[2], flags[3]));
        vgetq_lane_u64::<0>(vreinterpretq_u64_u8(vpaddq_u8(s, s)))
    }
}

/// Eight bytes masked to the bits of q (as a little-endian word), and the flags of those equal to
/// q as the bits of a byte, bit i for byte i. `v ^ q` has a zero byte exactly where v holds q, and
/// every byte of it is below 128 (q is), so adding `0x7f` to each sets the top bit of a byte
/// exactly where that byte is not zero, without a carry into the next. A multiplication gathers
/// the eight flags, bits 8i, into the top byte: the factor has the bits 7k + 7 for k below 8, so
/// flag i lands on bit 8i + 7k + 7, which is 56 + i for k = 7 − i and outside the top byte for
/// every other k, and no two of these bits coincide, so nothing carries.
#[inline(always)]
fn mask_word(w: [u8; 8], q: u8) -> (u64, u64) {
    const LOW: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    const GATHER: u64 = 0x0102_0408_1020_4080;
    let qs = u64::from_le_bytes([q; 8]);
    let v = u64::from_le_bytes(w) & qs;
    let zero = !((v ^ qs) + LOW) & HIGH;
    (v, (zero >> 7).wrapping_mul(GATHER) >> 56)
}

/// The accepted bytes of the tail of [`public`] (masked, other than q) in order, then zeros. The
/// tail is scanned 64 bytes at a time, as the head, and only as far as needed.
struct Accepted<'a> {
    aux: &'a [u8],
    q: u8,
    /// The start of the next block to scan.
    pos: usize,
    /// The start of the block scanned last.
    base: usize,
    /// Its accepted bytes not taken yet, bit i for byte `base + i`.
    mask: u64,
}

impl Accepted<'_> {
    /// The next accepted byte, or 0 once the tail runs out.
    #[inline(always)]
    fn next(&mut self) -> u8 {
        while self.mask == 0 {
            if self.pos == self.aux.len() {
                return 0;
            }
            self.scan();
        }
        let i = self.base + self.mask.trailing_zeros() as usize;
        self.mask &= self.mask - 1;
        self.aux[i] & self.q
    }

    /// The accepted bytes of the next block of the tail, up to 64 bytes.
    #[inline(never)]
    fn scan(&mut self) {
        let end = self.aux.len().min(self.pos + 64);
        let block = &self.aux[self.pos..end];
        let (words, rest) = block.as_chunks::<8>();
        let mut rejected = 0u64;
        for (k, w) in words.iter().enumerate() {
            rejected |= mask_word(*w, self.q).1 << (8 * k);
        }
        for (j, &x) in rest.iter().enumerate() {
            rejected |= u64::from(x & self.q == self.q) << (8 * words.len() + j);
        }
        // at least one byte: `next` scans only while bytes remain
        let all = u64::MAX >> (64 - block.len());
        self.base = self.pos;
        self.pos = end;
        self.mask = !rejected & all;
    }
}

/// The flag of an element in a compaction: it holds a value that still has to move.
const VALID: u32 = 1 << 31;
/// The shift of an element, the places it moves in all, in bits 8 to 30.
const SHIFT: u32 = 8;
/// The value carried, in the low byte.
const VALUE: u32 = 0xff;

/// Whether the target's features go beyond the baseline of x86-64 and of i686 (SSE2), which gives
/// the compiler instructions not on Intel's list for the loops on secret bytes below: SSE4.1's
/// `PMINSD` (and AVX2's `VPMINSD`), AVX-512's compares into mask registers (`VPCMPD`), BMI1's
/// `BEXTR`, SSE4a's `INSERTQ`, TBM's `BEXTRI`, and whatever a later extension brings. There the
/// scalars of those loops pass optimization barriers ([`crate::barrier`]), which keep them out of
/// vector registers. Only the baseline builds leave the loops to the vectorizer, whose instructions
/// there the audit finds all on the list, as 0.1.4's were. The features below are those that
/// rustc reports to `cfg`, SSE3 and the extensions after it, so a feature that it does not report
/// (an unstable one, given alone by `-C target-feature`) is not seen.
const TUNED: bool = cfg!(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    any(
        target_feature = "sse3",
        target_feature = "ssse3",
        target_feature = "sse4.1",
        target_feature = "sse4.2",
        target_feature = "sse4a",
        target_feature = "popcnt",
        target_feature = "lzcnt",
        target_feature = "bmi1",
        target_feature = "bmi2",
        target_feature = "tbm",
        target_feature = "movbe",
        target_feature = "fma",
        target_feature = "f16c",
        target_feature = "avx",
        target_feature = "avx2",
        target_feature = "avx512f",
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "sha",
        target_feature = "gfni",
        target_feature = "adx",
        target_feature = "cmpxchg16b"
    )
));

/// `x`, unknown to the compiler where the target is [`TUNED`].
#[inline(always)]
fn tuned_u32(x: u32) -> u32 {
    if TUNED {
        crate::barrier::opaque_u32(x)
    } else {
        x
    }
}

/// All ones if the element `e` moves in the round of `bit`: valid, with that bit of its shift set.
/// The element and the bit of its shift unknown to the compiler in the builds that need it
/// ([`TUNED`]): otherwise it vectorizes the loops on secrets with compares of its own choosing
/// (`VPCMPD`, `VPMINSD`), and `(e >> k) & 1` becomes `BEXTR`, none on Intel's list.
/// The mask passes [`crate::barrier::opaque_u32_other`] off x86 and AArch64, where Thumb-1 made
/// the selects of [`compact`] and [`expand`] branches on it.
#[inline(always)]
fn moves(e: u32, bit: u32) -> u32 {
    let e = tuned_u32(e);
    let b = tuned_u32(e >> (SHIFT + bit));
    crate::barrier::opaque_u32_other(0u32.wrapping_sub((e >> 31) & b & 1))
}

/// [`moves`] with the barriers in every build, for the tails of the AVX2 kernels, which are
/// compiled with AVX2 whatever the target's features.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline(always)]
fn moves_opaque(e: u32, bit: u32) -> u32 {
    let e = crate::barrier::opaque_u32(e);
    let b = crate::barrier::opaque_u32(e >> (SHIFT + bit));
    0u32.wrapping_sub((e >> 31) & b & 1)
}

/// 1 if `x == q`, 0 otherwise, `x` unknown to the compiler as in [`moves`], and the bit off x86
/// and AArch64 ([`crate::barrier::opaque_u32_other`]), where Thumb-1 branched on it in the masks
/// and the counts of [`secret`].
#[inline(always)]
fn is_q(x: u8, q: u8) -> u32 {
    let x = if TUNED {
        crate::barrier::opaque_u8(x)
    } else {
        x
    };
    crate::barrier::opaque_u32_other((u32::from(x ^ q).wrapping_sub(1)) >> 31)
}

/// The rounds of an order-preserving compaction: each valid element moves down by its shift, the
/// shifts never decreasing along the array and each at most the number of invalid elements
/// before it, so that no two elements meet (the bits of the shifts from the lowest, Goodrich's
/// argument). Each round is data-parallel: an element either receives the one `2^bit` above it,
/// or is left empty by its own move, or stays.
fn compact(simd: Simd, a: &mut [u32], tmp: &mut [u32], rounds: u32) {
    // the rounds from one buffer into the other, then back into `a` if they end in `tmp`
    for bit in 0..rounds {
        if bit % 2 == 0 {
            compact_round(simd, a, tmp, bit);
        } else {
            compact_round(simd, tmp, a, bit);
        }
    }
    if rounds % 2 == 1 {
        a.copy_from_slice(tmp);
    }
}

/// One round of [`compact`], from `src` into `dst`.
fn compact_round(simd: Simd, src: &[u32], dst: &mut [u32], bit: u32) {
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let _ = simd;
    let d = 1usize << bit;
    let len = src.len();
    let split = len.saturating_sub(d);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Simd::Avx2(token) = simd {
        // SAFETY: the token proves AVX2
        unsafe {
            avx2::round(
                token,
                &src[d.min(len)..],
                &src[..split],
                &mut dst[..split],
                bit,
            );
            avx2::stay(token, &src[split..], &mut dst[split..], bit);
        }
        return;
    }
    for ((t, &here), &up) in dst.iter_mut().zip(&src[..split]).zip(&src[d.min(len)..]) {
        let mu = moves(up, bit);
        *t = (up & mu) | (here & !moves(here, bit) & !mu);
    }
    for (t, &here) in dst[split..].iter_mut().zip(&src[split..]) {
        *t = here & !moves(here, bit);
    }
}

/// The inverse of [`compact`]: each valid element moves up by its shift, the bits of the shifts
/// from the highest.
fn expand(simd: Simd, a: &mut [u32], tmp: &mut [u32], rounds: u32) {
    for (k, bit) in (0..rounds).rev().enumerate() {
        if k % 2 == 0 {
            expand_round(simd, a, tmp, bit);
        } else {
            expand_round(simd, tmp, a, bit);
        }
    }
    if rounds % 2 == 1 {
        a.copy_from_slice(tmp);
    }
}

/// One round of [`expand`], from `src` into `dst`.
fn expand_round(simd: Simd, src: &[u32], dst: &mut [u32], bit: u32) {
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let _ = simd;
    let d = 1usize << bit;
    let len = src.len();
    let split = d.min(len);
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Simd::Avx2(token) = simd {
        // SAFETY: the token proves AVX2
        unsafe {
            avx2::stay(token, &src[..split], &mut dst[..split], bit);
            avx2::round(
                token,
                &src[..len - split],
                &src[split..],
                &mut dst[split..],
                bit,
            );
        }
        return;
    }
    for (t, &here) in dst[..split].iter_mut().zip(&src[..split]) {
        *t = here & !moves(here, bit);
    }
    for ((t, &here), &down) in dst[split..]
        .iter_mut()
        .zip(&src[split..])
        .zip(&src[..len - split])
    {
        let md = moves(down, bit);
        *t = (down & md) | (here & !moves(here, bit) & !md);
    }
}

/// The rounds of [`compact`] and [`expand`] on AVX2, eight elements at a time: an element moves in
/// the round of a bit when its flag and that bit of its shift are both set (`VPAND`, `VPCMPEQD`
/// against both bits), and the masks select (`VPAND`, `VPANDN`, `VPOR`). No branch and no address
/// depends on the elements.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod avx2 {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_andnot_si256, _mm256_cmpeq_epi32, _mm256_loadu_si256,
        _mm256_or_si256, _mm256_set1_epi32, _mm256_storeu_si256,
    };

    use super::{SHIFT, VALID, moves_opaque};
    use crate::simd::Avx2Token;

    /// All ones in the lanes of `x` where both bits of `m` are set, unknown to the compiler
    /// ([`crate::barrier::opaque256`]) where AVX-512 VL is among the target features: there it
    /// would compare into a mask register with the predicate turned around (`VPCMPNEQD`, a
    /// `VPCMPD`, not on Intel's list).
    #[target_feature(enable = "avx2")]
    #[inline]
    fn both(x: __m256i, m: __m256i) -> __m256i {
        let v = _mm256_cmpeq_epi32(_mm256_and_si256(x, m), m);
        if cfg!(target_feature = "avx512vl") {
            crate::barrier::opaque256(v)
        } else {
            v
        }
    }

    /// The places of a round that may receive an element: `dst[i]` becomes `from[i]` if that one
    /// moves in the round of `bit`, otherwise `here[i]`, or empty if that one moves itself.
    #[target_feature(enable = "avx2")]
    pub(super) fn round(_token: Avx2Token, from: &[u32], here: &[u32], dst: &mut [u32], bit: u32) {
        let len = here.len();
        assert!(from.len() == len && dst.len() == len);
        let mut i = 0;
        // SAFETY: AVX2 (this function's feature), and every load and store of eight lanes below
        // `len`, the length of the three slices.
        unsafe {
            let m = _mm256_set1_epi32((VALID | 1 << (SHIFT + bit)) as i32);
            while i + 8 <= len {
                let f = _mm256_loadu_si256(from.as_ptr().add(i).cast());
                let h = _mm256_loadu_si256(here.as_ptr().add(i).cast());
                let mf = both(f, m);
                let r = _mm256_or_si256(
                    _mm256_and_si256(f, mf),
                    _mm256_andnot_si256(_mm256_or_si256(both(h, m), mf), h),
                );
                _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), r);
                i += 8;
            }
        }
        for ((t, &h), &f) in dst[i..].iter_mut().zip(&here[i..]).zip(&from[i..]) {
            let mf = moves_opaque(f, bit);
            *t = (f & mf) | (h & !moves_opaque(h, bit) & !mf);
        }
    }

    /// The places of a round that receive nothing: `dst[i]` becomes `here[i]`, or empty if that
    /// one moves in the round of `bit`.
    #[target_feature(enable = "avx2")]
    pub(super) fn stay(_token: Avx2Token, here: &[u32], dst: &mut [u32], bit: u32) {
        let len = here.len();
        assert!(dst.len() == len);
        let mut i = 0;
        // SAFETY: AVX2 (this function's feature), and every load and store of eight lanes below
        // `len`.
        unsafe {
            let m = _mm256_set1_epi32((VALID | 1 << (SHIFT + bit)) as i32);
            while i + 8 <= len {
                let h = _mm256_loadu_si256(here.as_ptr().add(i).cast());
                let r = _mm256_andnot_si256(both(h, m), h);
                _mm256_storeu_si256(dst.as_mut_ptr().add(i).cast(), r);
                i += 8;
            }
        }
        for (t, &h) in dst[i..].iter_mut().zip(&here[i..]) {
            *t = h & !moves_opaque(h, bit);
        }
    }
}

/// The rounds for shifts below `len`. Never inlined: its bit scan (`BSR`, `LZCNT` on a length)
/// stays out of [`secret`], for the instruction audit (`tools/doit`).
#[inline(never)]
fn rounds_for(len: usize) -> u32 {
    usize::BITS - len.leading_zeros()
}

/// Rejection sampling on secret bytes, with the output of [`public`]: the first `n` bytes of
/// `buf` become the elements.
///
/// The accepted bytes of the tail are first compacted to its front, in order (`aux`). The
/// rejected places of the head are then compacted too, each carrying the number of accepted
/// places before it, which is how far the r-th accepted byte of `aux` has to move to reach the
/// r-th rejected place. Expanding `aux` by those distances puts every replacement in place, and a
/// masked selection writes them over the rejected bytes.
pub(crate) fn secret(buf: &mut [u8], n: usize, q: u8) {
    // scalar where AVX's floating-point `VANDPS` would take the bytes 32 at a time
    // (`barrier::KEEP_SCALAR`), as the merge of the replacements below
    for b in buf.iter_mut() {
        *b = crate::barrier::keep_scalar_u8(*b & q);
    }
    let (head, aux) = buf.split_at_mut(n);
    let len = n.max(aux.len());
    let mut a = wipe::SecretVec::from_vec(vec![0u32; len]);
    let mut tmp = wipe::SecretVec::from_vec(vec![0u32; len]);

    // the accepted bytes of the tail, each to move down by the number of rejected ones before it
    let mut rejected = 0u32;
    for (e, &x) in a.iter_mut().zip(aux.iter()) {
        let r = is_q(x, q);
        *e = (VALID & !0u32.wrapping_sub(r)) | (rejected << SHIFT) | u32::from(x);
        rejected += r;
    }
    let tail = aux.len();
    let simd = Simd::detect();
    compact(simd, &mut a[..tail], &mut tmp[..tail], rounds_for(tail));
    // the replacements, zero past the accepted bytes of the tail, in a buffer of its final size:
    // a vector collected short and then grown would leave its first allocation, replacements
    // included, unwiped to the allocator
    let mut replacements = wipe::SecretVec::from_vec(vec![0u32; n]);
    for (r, &e) in replacements.iter_mut().zip(&a[..tail.min(n)]) {
        let e = tuned_u32(e);
        *r = e & VALUE & 0u32.wrapping_sub(e >> 31);
    }

    // the rejected places of the head, each carrying the number of accepted places before it
    let mut accepted = 0u32;
    for (e, &x) in a.iter_mut().zip(head.iter()) {
        let r = is_q(x, q);
        *e = (VALID & 0u32.wrapping_sub(r)) | (accepted << SHIFT);
        accepted += 1 - r;
    }
    compact(simd, &mut a[..n], &mut tmp[..n], rounds_for(n));
    // the r-th replacement, to move up to the r-th rejected place
    for (e, &v) in a[..n].iter_mut().zip(replacements.iter()) {
        *e = crate::barrier::keep_scalar_u32((*e & !VALUE) | v);
    }
    expand(simd, &mut a[..n], &mut tmp[..n], rounds_for(n));
    for (x, &e) in head.iter_mut().zip(a.iter()) {
        let r = 0u8.wrapping_sub(is_q(*x, q) as u8);
        *x = (*x & !r) | ((e & VALUE) as u8 & r);
    }
}

/// The probes of this module for the repository's `tools/sites` ([`crate::probes`]): the masks of
/// the sampler of secret bytes, read through the probes' pointers. [`secret`] itself allocates,
/// and the checker would follow the allocator, whose state it takes as secret. Not the rounds of
/// its compaction and expansion (`compact_round`, `expand_round`): where LLVM does not inline them
/// into a probe, as on riscv64 once Cargo's hashes of the crate changed with its version, their
/// checks of bounds lead the checker into the standard library's panic handler, findings of its
/// model and not of the code (2026-12-17). The records of `tools/sites` hold their code in the
/// operations.
#[cfg(all(
    quadric_qruov_probes,
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))
))]
pub(crate) mod probes {
    use super::{is_q, moves};

    /// [`moves`] of an element in the round of bit 2.
    #[unsafe(no_mangle)]
    pub extern "C" fn quadric_qruov_probe_sample_moves(e: &u32, out: &mut u32) {
        *out = moves(*e, 2);
    }

    /// [`is_q`] for q = 7.
    #[unsafe(no_mangle)]
    pub extern "C" fn quadric_qruov_probe_sample_is_q_q7(x: &u8, out: &mut u32) {
        *out = is_q(*x, 7);
    }

    /// [`is_q`] for q = 31.
    #[unsafe(no_mangle)]
    pub extern "C" fn quadric_qruov_probe_sample_is_q_q31(x: &u8, out: &mut u32) {
        *out = is_q(*x, 31);
    }

    /// [`is_q`] for q = 127.
    #[unsafe(no_mangle)]
    pub extern "C" fn quadric_qruov_probe_sample_is_q_q127(x: &u8, out: &mut u32) {
        *out = is_q(*x, 127);
    }

    /// The addresses of this module's probes.
    pub(crate) fn keep() -> usize {
        [
            quadric_qruov_probe_sample_moves as *const (),
            quadric_qruov_probe_sample_is_q_q7 as *const (),
            quadric_qruov_probe_sample_is_q_q31 as *const (),
            quadric_qruov_probe_sample_is_q_q127 as *const (),
        ]
        .iter()
        .fold(0, |a, &p| a ^ core::hint::black_box(p as usize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule of Algorithm 10 as the package writes it (`fastop_rejection_sample`), one byte
    /// after the other.
    fn reference(buf: &[u8], n: usize, q: u8) -> Vec<u8> {
        let masked: Vec<u8> = buf.iter().map(|&x| x & q).collect();
        let mut aux = masked[n..].iter().copied().filter(|&x| x != q);
        masked[..n]
            .iter()
            .map(|&x| if x == q { aux.next().unwrap_or(0) } else { x })
            .collect()
    }

    /// Every code of [`public`] that this processor can run: the scan, and the vector ones where
    /// their instructions are detected.
    fn codes() -> Vec<PublicCode> {
        #[allow(unused_mut)]
        let mut codes = vec![PublicCode(Code::Scan)];
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Simd::Avx2(token) = Simd::detect()
            && has_x86_feature!("popcnt")
        {
            codes.push(PublicCode(Code::Avx2(token.without_avx512())));
            if let Some(avx512) = token.avx512()
                && avx512.vbmi2()
            {
                codes.push(PublicCode(Code::Vbmi2(avx512)));
            }
        }
        codes
    }

    /// Every code of the public sampler on this processor against the rule, for the three q, on
    /// streams with few and with many values to reject, tails that run out, and heads and tails
    /// around the words of eight bytes and the blocks of 64.
    #[test]
    fn public_sampling_follows_the_rule() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u8, 31, 127] {
            for (n, extra) in [
                (0, 0),
                (0, 70),
                (1, 0),
                (7, 3),
                (8, 1),
                (9, 40),
                (63, 5),
                (64, 0),
                (64, 1),
                (65, 64),
                (127, 65),
                (128, 130),
                (129, 0),
                (300, 30),
                (4134, 133),
                (27_750, 4_879),
            ] {
                for heavy in [false, true, false, true] {
                    let buf: Vec<u8> = (0..n + extra)
                        .map(|_| {
                            let r = next();
                            // a quarter of the bytes are q when heavy
                            if heavy && r % 4 == 0 {
                                q | (r >> 8) as u8 & !q
                            } else {
                                (r >> 8) as u8
                            }
                        })
                        .collect();
                    let want = reference(&buf, n, q);
                    for code in codes() {
                        let mut got = buf.clone();
                        public(&mut got, n, q, code);
                        assert_eq!(
                            &got[..n],
                            &want[..],
                            "q {q}, n {n}, extra {extra}, {code:?}"
                        );
                    }
                }
            }
        }
    }

    /// The fused sampling and dot products of verification ([`dot_public`]) against the rule and
    /// the dot product over the integers, where this processor has them, for the three q: no
    /// rejected value up to every byte rejected (tails that run out), heads around the blocks of
    /// 32 and of two blocks, the factors pseudorandom or all 127, and `raw` left as it was.
    #[test]
    fn fused_dot_products_follow_the_rule() {
        // the scan samples before a dot product: no sum of its own
        assert!(dot_public(&[1], 1, 7, &[1], PublicCode(Code::Scan), &mut Vec::new()).is_none());
        let codes: Vec<PublicCode> = codes().into_iter().filter(|&c| fuses(c)).collect();
        let mut state = 0x6675_7365_6464_6f74u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut scratch = Vec::new();
        for q in [7u8, 31, 127] {
            for (n, extra) in [
                (0, 0),
                (0, 70),
                (1, 0),
                (1, 1),
                (31, 2),
                (32, 0),
                (32, 1),
                (33, 40),
                (63, 64),
                (64, 0),
                (64, 63),
                (65, 200),
                (95, 33),
                (96, 31),
                (128, 1),
                (191, 300),
                (300, 30),
                (2808, 108),
                (4134, 133),
                (27_750, 4_879),
            ] {
                for density in [0u64, 1, 2, 8, 32, 63, 64] {
                    let raw: Vec<u8> = (0..n + extra)
                        .map(|_| {
                            let r = next();
                            if r % 64 < density {
                                q | (r >> 8) as u8 & !q
                            } else {
                                (r >> 8) as u8
                            }
                        })
                        .collect();
                    let elements = reference(&raw, n, q);
                    for largest in [false, true] {
                        let s: Vec<u8> = (0..n)
                            .map(|_| if largest { 127 } else { (next() % 128) as u8 })
                            .collect();
                        let want: u32 = elements
                            .iter()
                            .zip(&s)
                            .map(|(&x, &y)| u32::from(x) * u32::from(y))
                            .sum();
                        for &code in &codes {
                            let copy = raw.clone();
                            let got = dot_public(&copy, n, q, &s, code, &mut scratch);
                            assert_eq!(
                                got,
                                Some(want),
                                "q {q}, n {n}, extra {extra}, density {density}, {code:?}"
                            );
                            assert_eq!(copy, raw);
                        }
                    }
                }
            }
        }
    }

    /// The samplers of public bytes on AVX2 and on AVX-512 VBMI2 against the rule, where the
    /// processor has both, at more densities of rejected values than the test above.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn vector_samplers_follow_the_rule() {
        let Simd::Avx2(token) = Simd::detect() else {
            return;
        };
        let Some(avx512) = token.avx512() else {
            return;
        };
        if !(avx512.vbmi2() && has_x86_feature!("popcnt")) {
            return;
        }
        let mut state = 0x7662_6d69_3273_6d70u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u8, 31, 127] {
            for (n, extra) in [
                (0, 0),
                (0, 130),
                (1, 0),
                (63, 64),
                (64, 63),
                (64, 64),
                (65, 200),
                (128, 1),
                (191, 300),
                (300, 30),
                (4134, 133),
                (27_750, 4_879),
            ] {
                for density in [0u64, 1, 8, 32, 64] {
                    let buf: Vec<u8> = (0..n + extra)
                        .map(|_| {
                            let r = next();
                            if r % 64 < density {
                                q | (r >> 8) as u8 & !q
                            } else {
                                (r >> 8) as u8
                            }
                        })
                        .collect();
                    let want = reference(&buf, n, q);
                    let mut got = buf.clone();
                    // SAFETY: AVX2 (the token) and POPCNT, detected above
                    unsafe { packed::avx2(token, &mut got, n, q) };
                    assert_eq!(&got[..n], &want[..], "avx2, q {q}, n {n}, extra {extra}");
                    let mut got = buf.clone();
                    // SAFETY: AVX-512 F, BW and VL (the token), VBMI2 and POPCNT, detected above
                    unsafe { packed::vbmi2(avx512, &mut got, n, q) };
                    assert_eq!(&got[..n], &want[..], "vbmi2, q {q}, n {n}, extra {extra}");
                }
            }
        }
    }

    /// The constant-time sampler against the branching one, on bytes from a generator that
    /// draws the rejected value often, for tails shorter and longer than the head, and tails too
    /// short to replace every rejected value.
    #[test]
    fn secret_sampling_agrees_with_public_sampling() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for q in [7u8, 31, 127] {
            for (n, tau) in [
                (0, 5),
                (1, 1),
                (1, 2),
                (5, 5),
                (10, 13),
                (54, 82),
                (100, 300),
                (2808, 2916),
                (1900, 2400),
            ] {
                for density in [0u64, 1, 4, 16, 64] {
                    for _ in 0..8 {
                        let mut buf: Vec<u8> = (0..tau)
                            .map(|_| {
                                let r = next();
                                if density > 0 && r % 64 < density {
                                    q | (r >> 8) as u8
                                } else {
                                    (r >> 16) as u8
                                }
                            })
                            .collect();
                        let mut expected = buf.clone();
                        public(&mut expected, n, q, PublicCode::of(Simd::detect()));
                        secret(&mut buf, n, q);
                        assert_eq!(
                            buf[..n],
                            expected[..n],
                            "q {q}, n {n}, τ {tau}, density {density}"
                        );
                        assert!(buf[..n].iter().all(|&x| x < q));
                    }
                }
            }
        }
    }
}
