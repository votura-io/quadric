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
use alloc::vec::Vec;

use side_channel_toolkit::wipe;

use crate::simd::Simd;

/// Rejection sampling on public bytes: the first `n` bytes of `buf` become the elements, and the
/// rest of `buf` is scratch space afterwards. The head goes by blocks of 64 bytes: the bytes equal
/// to q found by [`mask_word`] (or its vector forms) as the bits of a mask, then each of them
/// replaced, in order, by the next accepted byte of the tail ([`Accepted`]). The loops branch on
/// the masks, so a block costs about one mispredicted branch whatever the q, and the tail is read
/// only as far as the replacements need.
///
/// For q = 7 on AVX2, which rejects one byte in eight, the tail is packed first ([`packed`]) and
/// each block of the head with values to reject takes the next ones by shuffles, without a loop
/// per rejected byte: about 10 % faster there (one stream of P1 of qruov1q7l10, EPYC Milan),
/// and 1.7 times slower for q = 127, which keeps the scan.
pub(crate) fn public(buf: &mut [u8], n: usize, q: u8) {
    debug_assert!(q < 128, "the word test of `mask_word` needs q below 128");
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let Simd::Avx2(token) = Simd::detect()
        && q == 7
    {
        // SAFETY: the token proves AVX2
        unsafe { packed::avx2(token, buf, n, q) };
        return;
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
    match Simd::detect() {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Simd::Avx2(token) => {
            // SAFETY: the token proves AVX2
            unsafe { blocks_avx2(token, blocks, q, &mut tail) }
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        _ => {
            for block in blocks {
                let rejected = mask_block_neon(block, q);
                replace(block, rejected, &mut tail);
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        _ => {
            for block in blocks {
                let rejected = mask_block(block, q);
                replace(block, rejected, &mut tail);
            }
        }
    }
    for x in rest {
        let v = *x & q;
        *x = if v == q { tail.next() } else { v };
    }
}

/// The shuffles of eight bytes of [`packed`], by the bits of a byte m: `LEFT[m]` the places of the
/// set bits in order, then `0x80` (a zero byte, for `PSHUFB` and `TBL` alike). `SPREAD[m]` at the
/// place of each set bit its rank among them, and `0x80` at the clear ones.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
static LEFT: [[u8; 8]; 256] = shuffles().0;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
static SPREAD: [[u8; 8]; 256] = shuffles().1;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const fn shuffles() -> ([[u8; 8]; 256], [[u8; 8]; 256]) {
    let mut left = [[0x80u8; 8]; 256];
    let mut spread = [[0x80u8; 8]; 256];
    let mut m = 0;
    while m < 256 {
        let mut rank = 0;
        let mut i = 0;
        while i < 8 {
            if m >> i & 1 == 1 {
                left[m][rank] = i as u8;
                spread[m][i] = rank as u8;
                rank += 1;
            }
            i += 1;
        }
        m += 1;
    }
    (left, spread)
}

/// [`public`] for q = 7 on AVX2, by the packed tail: the accepted bytes of the tail packed in
/// place, to its own front (a block is read before the packed bytes are written over it, and the
/// writing place never passes the reading one), then the head. A block of the head whose
/// replacements would read past the packed bytes or past the tail takes them one by one, zeros
/// once the tail runs out.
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
    /// AVX2.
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

    /// The whole tail packed, then the head by blocks of 32 bytes (`VPAND`, `VPCMPEQB`,
    /// `VPMOVMSKB`), a block with values to reject filled from the packed tail by `PSHUFB` of
    /// [`super::SPREAD`] eight bytes at a time and `VPBLENDVB`.
    #[target_feature(enable = "avx2")]
    pub(super) fn avx2(_token: crate::simd::Avx2Token, buf: &mut [u8], n: usize, q: u8) {
        use core::arch::x86_64::{
            _mm_loadl_epi64, _mm_setzero_si128, _mm_shuffle_epi8, _mm_unpacklo_epi64,
            _mm256_and_si256, _mm256_blendv_epi8, _mm256_cmpeq_epi8, _mm256_loadu_si256,
            _mm256_movemask_epi8, _mm256_set_m128i, _mm256_set1_epi8, _mm256_storeu_si256,
        };
        let (head, aux) = buf.split_at_mut(n);
        let mut tail = Tail { read: 0, filled: 0 };
        let mut k = 0;
        // SAFETY: AVX2 (this function's feature). The loads and stores of 32 bytes are those of a
        // block of the head, and a replacement word is read at k + 8 ≤ the length of the tail, the
        // tables are indexed by a byte.
        unsafe {
            pack_avx2(aux, &mut tail, usize::MAX, q);
            let qv = _mm256_set1_epi8(q as i8);
            let (blocks, rest) = head.as_chunks_mut::<32>();
            for b in blocks {
                let v = _mm256_and_si256(_mm256_loadu_si256(b.as_ptr().cast()), qv);
                let reject = _mm256_cmpeq_epi8(v, qv);
                let m = _mm256_movemask_epi8(reject) as u32;
                if m == 0 {
                    _mm256_storeu_si256(b.as_mut_ptr().cast(), v);
                    continue;
                }
                let count = m.count_ones() as usize;
                if k + count <= tail.filled && k + count + 8 <= aux.len() {
                    let mut r = [_mm_setzero_si128(); 4];
                    for (j, rj) in r.iter_mut().enumerate() {
                        let mj = (m >> (8 * j)) as u8;
                        let order = _mm_loadl_epi64(super::SPREAD[usize::from(mj)].as_ptr().cast());
                        let next = _mm_loadl_epi64(aux.as_ptr().add(k).cast());
                        *rj = _mm_shuffle_epi8(next, order);
                        k += mj.count_ones() as usize;
                    }
                    let spread = _mm256_set_m128i(
                        _mm_unpacklo_epi64(r[2], r[3]),
                        _mm_unpacklo_epi64(r[0], r[1]),
                    );
                    _mm256_storeu_si256(
                        b.as_mut_ptr().cast(),
                        _mm256_blendv_epi8(v, spread, reject),
                    );
                } else {
                    _mm256_storeu_si256(b.as_mut_ptr().cast(), v);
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

/// The blocks of [`public`] on AVX2: `VPAND`, `VPCMPEQB` and `VPMOVMSKB` 32 bytes at a time.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
fn blocks_avx2(
    _token: crate::simd::Avx2Token,
    blocks: &mut [[u8; 64]],
    q: u8,
    tail: &mut Accepted<'_>,
) {
    use core::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_set1_epi8, _mm256_storeu_si256,
    };
    for block in blocks {
        // SAFETY: AVX2 (this function's feature), and every load and store is of 32 bytes within
        // the 64 of `block`.
        let rejected = unsafe {
            let qv = _mm256_set1_epi8(q as i8);
            let mut halves = [0u64; 2];
            for (k, h) in halves.iter_mut().enumerate() {
                let at = block.as_mut_ptr().add(32 * k);
                let v = _mm256_and_si256(_mm256_loadu_si256(at.cast()), qv);
                _mm256_storeu_si256(at.cast(), v);
                *h = u64::from(_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, qv)) as u32);
            }
            halves[0] | halves[1] << 32
        };
        replace(block, rejected, tail);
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

/// All ones if the element `e` moves in the round of `bit`: valid, with that bit of its shift set.
#[inline(always)]
fn moves(e: u32, bit: u32) -> u32 {
    0u32.wrapping_sub((e >> 31) & (e >> (SHIFT + bit)) & 1)
}

/// All ones if `x == q`.
#[inline(always)]
fn is_q(x: u8, q: u8) -> u32 {
    (u32::from(x ^ q).wrapping_sub(1)) >> 31
}

/// The rounds of an order-preserving compaction: each valid element moves down by its shift, the
/// shifts never decreasing along the array and each at most the number of invalid elements
/// before it, so that no two elements meet (the bits of the shifts from the lowest, Goodrich's
/// argument). Each round is data-parallel: an element either receives the one `2^bit` above it,
/// or is left empty by its own move, or stays.
fn compact(a: &mut [u32], tmp: &mut [u32], rounds: u32) {
    // the rounds from one buffer into the other, then back into `a` if they end in `tmp`
    for bit in 0..rounds {
        if bit % 2 == 0 {
            compact_round(a, tmp, bit);
        } else {
            compact_round(tmp, a, bit);
        }
    }
    if rounds % 2 == 1 {
        a.copy_from_slice(tmp);
    }
}

/// One round of [`compact`], from `src` into `dst`.
fn compact_round(src: &[u32], dst: &mut [u32], bit: u32) {
    let d = 1usize << bit;
    let len = src.len();
    let split = len.saturating_sub(d);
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
fn expand(a: &mut [u32], tmp: &mut [u32], rounds: u32) {
    for (k, bit) in (0..rounds).rev().enumerate() {
        if k % 2 == 0 {
            expand_round(a, tmp, bit);
        } else {
            expand_round(tmp, a, bit);
        }
    }
    if rounds % 2 == 1 {
        a.copy_from_slice(tmp);
    }
}

/// One round of [`expand`], from `src` into `dst`.
fn expand_round(src: &[u32], dst: &mut [u32], bit: u32) {
    let d = 1usize << bit;
    let len = src.len();
    let split = d.min(len);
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

/// The rounds for shifts below `len`.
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
    for b in buf.iter_mut() {
        *b &= q;
    }
    let (head, aux) = buf.split_at_mut(n);
    let len = n.max(aux.len());
    let mut a = wipe::Secret::new(vec![0u32; len]);
    let mut tmp = wipe::Secret::new(vec![0u32; len]);

    // the accepted bytes of the tail, each to move down by the number of rejected ones before it
    let mut rejected = 0u32;
    for (e, &x) in a.iter_mut().zip(aux.iter()) {
        let r = is_q(x, q);
        *e = (VALID & !0u32.wrapping_sub(r)) | (rejected << SHIFT) | u32::from(x);
        rejected += r;
    }
    let tail = aux.len();
    compact(&mut a[..tail], &mut tmp[..tail], rounds_for(tail));
    let mut replacements: Vec<u32> = a[..tail.min(n)]
        .iter()
        .map(|&e| e & VALUE & 0u32.wrapping_sub(e >> 31))
        .collect();
    replacements.resize(n, 0);

    // the rejected places of the head, each carrying the number of accepted places before it
    let mut accepted = 0u32;
    for (e, &x) in a.iter_mut().zip(head.iter()) {
        let r = is_q(x, q);
        *e = (VALID & 0u32.wrapping_sub(r)) | (accepted << SHIFT);
        accepted += 1 - r;
    }
    compact(&mut a[..n], &mut tmp[..n], rounds_for(n));
    // the r-th replacement, to move up to the r-th rejected place
    for (e, &v) in a[..n].iter_mut().zip(replacements.iter()) {
        *e = (*e & !VALUE) | v;
    }
    expand(&mut a[..n], &mut tmp[..n], rounds_for(n));
    for (x, &e) in head.iter_mut().zip(a.iter()) {
        let r = 0u8.wrapping_sub(is_q(*x, q) as u8);
        *x = (*x & !r) | ((e & VALUE) as u8 & r);
    }
    wipe::wipe_vec(&mut replacements);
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

    /// The public sampler against the rule, for the three q, on streams with few and with many
    /// values to reject, tails that run out, and heads and tails around the words of eight bytes
    /// and the blocks of 64.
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
                    let mut got = buf.clone();
                    public(&mut got, n, q);
                    assert_eq!(&got[..n], &want[..], "q {q}, n {n}, extra {extra}");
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
                        public(&mut expected, n, q);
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
