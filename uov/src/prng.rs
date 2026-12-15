//! The expansion of the public blocks `P1 ‖ P2` from the 16-byte public seed: the keystream of
//! AES-128 in counter mode under the key `pk_seed`, with a zero nonce and a 32-bit big-endian
//! block counter in the last four bytes, starting at 0 (`prng_gen_publicinputs` of
//! `utils_prng.c`). The reference buffers its output in chunks of 64 bytes, which does not change
//! the stream. The counter of the reference wraps at 2³² blocks, far beyond the 2.8 MB of the
//! largest expansion (uov-V). Every input and output here is public, so the AES backend need not
//! be constant time.
//!
//! [`Ctr`] reads the stream in pieces of any length and from any byte offset, so that `P1` and
//! `P2` go straight into the row layout of [`PublicKey`](crate::PublicKey), or row by row into a
//! buffer for verification with the compressed key, without the copy of a whole expansion.
//!
//! On little-endian AArch64 processors with the AES instructions, and on x86-64 processors with
//! AES-NI, the stream comes from the instructions directly (`armv8`, `aesni`, after
//! quadric-mayo's): the counter blocks are formed in registers and eight blocks are in flight.
//! x86-64 processors with VAES (and AVX2) encrypt two blocks per instruction, sixteen in flight.
//! Elsewhere the `aes` crate serves.

use alloc::vec::Vec;
use core::mem::MaybeUninit;

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16},
};

/// The keystream of a public seed, read in pieces.
pub(crate) struct Ctr {
    backend: Backend,
    /// The counter of the next block to encrypt.
    next: usize,
    /// The last block encrypted, of which the bytes from `used` on are not read yet.
    rest: [u8; 16],
    used: usize,
}

/// Where the blocks are encrypted.
enum Backend {
    /// The AES instructions of AArch64, with the round keys.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Armv8(armv8::RoundKeys),
    /// AES-NI of x86-64, with the round keys.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    AesNi(aesni::RoundKeys),
    /// VAES of x86-64, two blocks to a 256-bit register, with the round keys.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vaes(aesni::RoundKeys),
    /// VAES of x86-64 on the 512-bit registers of AVX-512, four blocks to a register, with the
    /// round keys.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vaes512(aesni::RoundKeys),
    /// The `aes` crate.
    Crate(Aes128),
}

impl Backend {
    /// The round keys of `key` for the AES instructions where the processor has them: never with
    /// `--cfg quadric_uov_backend="portable"` or `"sse2"` (processors without SSSE3 have no
    /// AES-NI), without VAES with `"ssse3"`, and without the 512-bit registers with `"avx2"`.
    fn new(key: &[u8; 16]) -> Self {
        if cfg!(any(
            quadric_uov_backend = "portable",
            quadric_uov_backend = "sse2"
        )) {
            return Backend::Crate(Aes128::new(&Array::from(*key)));
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if has_aarch64_feature!("aes") {
            // SAFETY: the processor has the AES instructions, as just detected.
            return Backend::Armv8(unsafe { armv8::expand_key(key) });
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if has_x86_feature!("aes") {
            // SAFETY: the processor has AES-NI, as just detected (SSE2 is in the target, as the
            // cfg requires).
            let keys = unsafe { aesni::expand_key(key) };
            if !cfg!(quadric_uov_backend = "ssse3")
                && has_x86_feature!("vaes")
                && has_x86_feature!("avx2")
            {
                if !cfg!(quadric_uov_backend = "avx2")
                    && has_x86_feature!("avx512f")
                    && has_x86_feature!("avx512bw")
                {
                    return Backend::Vaes512(keys);
                }
                return Backend::Vaes(keys);
            }
            return Backend::AesNi(keys);
        }
        Backend::Crate(Aes128::new(&Array::from(*key)))
    }

    /// The blocks `first, first + 1, …` of the stream into `out`, a whole number of blocks.
    fn blocks(&self, first: usize, out: &mut [MaybeUninit<u8>]) {
        debug_assert_eq!(out.len() % 16, 0);
        if out.is_empty() {
            return;
        }
        assert!(
            u32::try_from(first + out.len() / 16).is_ok(),
            "fewer than 2^32 blocks"
        );
        match self {
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            // SAFETY: `Backend::Armv8` is made only where the processor has the AES instructions,
            // and `out` is valid for writes of `out.len()` bytes.
            Backend::Armv8(keys) => unsafe {
                armv8::blocks(keys, first as u32, out.as_mut_ptr().cast(), out.len() / 16);
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::AesNi` is made only where the processor has AES-NI, and `out` is
            // valid for writes of `out.len()` bytes.
            Backend::AesNi(keys) => unsafe {
                aesni::blocks(keys, first as u32, out.as_mut_ptr().cast(), out.len() / 16);
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::Vaes` is made only where the processor has AES-NI, VAES and
            // AVX2, and `out` is valid for writes of `out.len()` bytes.
            Backend::Vaes(keys) => unsafe {
                aesni::blocks_vaes(keys, first as u32, out.as_mut_ptr().cast(), out.len() / 16);
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::Vaes512` is made only where the processor has AES-NI, VAES, AVX2
            // and AVX-512 F and BW, and `out` is valid for writes of `out.len()` bytes.
            Backend::Vaes512(keys) => unsafe {
                aesni::blocks_vaes512(keys, first as u32, out.as_mut_ptr().cast(), out.len() / 16);
            },
            Backend::Crate(cipher) => {
                // the counter blocks first, which initializes every byte
                for (i, chunk) in out.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                    for (dst, &byte) in chunk.iter_mut().zip(counter_block(first + i).iter()) {
                        dst.write(byte);
                    }
                }
                // SAFETY: every byte of `out` was just written.
                let out = unsafe { &mut *(core::ptr::from_mut(out) as *mut [u8]) };
                // encrypted in place, in a batch that lets the AES backend pipeline blocks
                cipher.encrypt_blocks(Array::<u8, U16>::slice_as_chunks_mut(out).0);
            }
        }
    }
}

impl Ctr {
    /// The stream of `pk_seed` from its first byte. Not inlined on x86, as [`Self::at`] is not:
    /// the stream is public, and the audit of the instructions applied to secrets (`tools/doit`)
    /// passes over the functions of this module, but not over their code inlined into the public
    /// map, where LLVM took `BEXTR` for the offset (`znver4`), an instruction that Intel does not
    /// list, on a public value. Inlined elsewhere, as in 0.2.4: on AArch64 the audit pins the
    /// `FMOV` that the key schedule brings into the public functions there (`allow.txt`).
    #[cfg_attr(any(target_arch = "x86_64", target_arch = "x86"), inline(never))]
    pub(crate) fn new(pk_seed: &[u8; 16]) -> Self {
        Self {
            backend: Backend::new(pk_seed),
            next: 0,
            rest: [0; 16],
            used: 16,
        }
    }

    /// The stream of `pk_seed` from byte `offset` on (not inlined on x86, see [`Self::new`]).
    #[cfg_attr(any(target_arch = "x86_64", target_arch = "x86"), inline(never))]
    pub(crate) fn at(pk_seed: &[u8; 16], offset: usize) -> Self {
        let mut ctr = Self::new(pk_seed);
        ctr.next = offset / 16;
        if !offset.is_multiple_of(16) {
            ctr.refill();
            ctr.used = offset % 16;
        }
        ctr
    }

    /// The next block of the stream into `rest`, none of it read.
    fn refill(&mut self) {
        let mut block = [MaybeUninit::uninit(); 16];
        self.backend.blocks(self.next, &mut block);
        // SAFETY: `blocks` wrote all sixteen bytes.
        self.rest = unsafe { core::mem::transmute::<[MaybeUninit<u8>; 16], [u8; 16]>(block) };
        self.next += 1;
        self.used = 0;
    }

    /// The next `out.len()` bytes of the stream.
    #[cfg(test)]
    fn fill(&mut self, out: &mut [u8]) {
        // SAFETY: `fill_uninit` writes only initialized bytes, so `out` stays initialized.
        let out = unsafe { &mut *(core::ptr::from_mut(out) as *mut [MaybeUninit<u8>]) };
        self.fill_uninit(out);
    }

    /// Appends the next `len` bytes of the stream to `out`, written in place.
    pub(crate) fn append(&mut self, out: &mut Vec<u8>, len: usize) {
        out.reserve(len);
        let start = out.len();
        self.fill_uninit(&mut out.spare_capacity_mut()[..len]);
        // SAFETY: `fill_uninit` initialized the `len` bytes past `start`.
        unsafe { out.set_len(start + len) };
    }

    /// The next `out.len()` bytes of the stream, into memory that need not be initialized. The
    /// pieces of a block, fewer than 16 bytes, are copied by `copy_nonoverlapping`: as loops of
    /// bytes LLVM made them calls of `memcpy` in one build and loops in another, so that the
    /// default build of 0.2.5 and that with `constant-time` ran different code here (x86-64,
    /// rustc 1.100). A piece of no bytes is not copied: a call of `memcpy` for nothing at every
    /// row of uov-Is, whose rows are whole blocks, took about 0.5 % of the expansion of its public
    /// key (AMD EPYC Milan, 2026-12-15). The lengths are those of the rows of the public key,
    /// public.
    fn fill_uninit(&mut self, out: &mut [MaybeUninit<u8>]) {
        // what is left of the last block
        let head = out.len().min(16 - self.used);
        let (first, out) = out.split_at_mut(head);
        if head != 0 {
            let rest = &self.rest[self.used..][..head];
            // SAFETY: `first` and `rest` are `head` bytes each, and `rest` is part of `self`,
            // which `out` does not overlap (a `&mut` of each).
            unsafe {
                core::ptr::copy_nonoverlapping(rest.as_ptr(), first.as_mut_ptr().cast(), head)
            };
        }
        self.used += head;
        // whole blocks, straight into `out`
        let (whole, tail) = out.split_at_mut(out.len() / 16 * 16);
        self.backend.blocks(self.next, whole);
        self.next += whole.len() / 16;
        // and the start of one more
        if !tail.is_empty() {
            self.refill();
            // SAFETY: `tail` has fewer than 16 bytes (the rest of a division by 16), `rest` 16,
            // and they do not overlap, as above.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.rest.as_ptr(),
                    tail.as_mut_ptr().cast(),
                    tail.len(),
                );
            }
            self.used = tail.len();
        }
    }
}

/// The input block of counter `i`: twelve zero bytes and `i` as a big-endian 32-bit word.
fn counter_block(i: usize) -> Array<u8, U16> {
    let mut block = Array::default();
    block[12..].copy_from_slice(
        &u32::try_from(i)
            .expect("fewer than 2^32 blocks")
            .to_be_bytes(),
    );
    block
}

/// AES-128-CTR with the AES instructions of AArch64 (`AESE`, `AESMC`), which the `aes` target
/// feature names. Little-endian only, for the counter's place in a register.
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod armv8 {
    use core::arch::aarch64::{
        uint8x16_t, vaeseq_u8, vaesmcq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vgetq_lane_u32,
        vld1q_u8, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vsetq_lane_u32, vst1q_u8,
    };

    /// The eleven round keys of AES-128.
    pub(super) type RoundKeys = [uint8x16_t; 11];

    /// Blocks encrypted together, so that the AES units need not wait for one block's rounds:
    /// on the Apple M4, 8, 12 and 16 ran at the same speed, near 20 GB/s (quadric-mayo).
    const LANES: usize = 8;

    /// The key schedule of AES-128 (FIPS 197, section 5.2). `SubWord` is `AESE` with a zero round
    /// key on the word copied into the four columns, which `ShiftRows` then leaves in place, and
    /// `RotWord` follows it, the two commuting.
    #[target_feature(enable = "aes")]
    pub(super) fn expand_key(key: &[u8; 16]) -> RoundKeys {
        const RCON: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut w = [0u32; 44];
        for (word, bytes) in w.iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        for i in 4..44 {
            let mut temp = w[i - 1];
            if i % 4 == 0 {
                let columns = vreinterpretq_u8_u32(vdupq_n_u32(temp));
                let sub =
                    vgetq_lane_u32::<0>(vreinterpretq_u32_u8(vaeseq_u8(columns, vdupq_n_u8(0))));
                temp = sub.rotate_right(8) ^ RCON[i / 4 - 1];
            }
            w[i] = w[i - 4] ^ temp;
        }
        let mut keys = [vdupq_n_u8(0); 11];
        for (key, words) in keys.iter_mut().zip(w.as_chunks::<4>().0) {
            let mut bytes = [0u8; 16];
            for (b, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                *b = word.to_le_bytes();
            }
            // SAFETY: `bytes` is sixteen bytes.
            *key = unsafe { vld1q_u8(bytes.as_ptr()) };
        }
        keys
    }

    /// The counter block of `i`, big-endian in the last four bytes.
    #[target_feature(enable = "aes")]
    #[inline]
    fn counter_block(i: u32) -> uint8x16_t {
        vreinterpretq_u8_u32(vsetq_lane_u32::<3>(i.swap_bytes(), vdupq_n_u32(0)))
    }

    /// AES-128 of each block in `blocks`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn encrypt<const N: usize>(keys: &RoundKeys, blocks: &mut [uint8x16_t; N]) {
        for &key in &keys[..9] {
            for b in blocks.iter_mut() {
                *b = vaesmcq_u8(vaeseq_u8(*b, key));
            }
        }
        for b in blocks.iter_mut() {
            *b = veorq_u8(vaeseq_u8(*b, keys[9]), keys[10]);
        }
    }

    /// The `count` blocks `first, first + 1, …` of the stream into the `16 · count` bytes at
    /// `out`. The caller checks that the counter stays below 2³².
    ///
    /// # Safety
    /// The processor has the AES instructions, and `out` is valid for writes of `16 · count`
    /// bytes, which need not be initialized (they are written, never read).
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn blocks(keys: &RoundKeys, first: u32, out: *mut u8, count: usize) {
        let mut i = first;
        let mut at = 0;
        while at + LANES <= count {
            let mut blocks = [vdupq_n_u8(0); LANES];
            for (j, b) in (0u32..).zip(blocks.iter_mut()) {
                *b = counter_block(i + j);
            }
            encrypt(keys, &mut blocks);
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `at + j < count`, inside the caller's buffer.
                unsafe { vst1q_u8(out.add(16 * (at + j)), b) };
            }
            i += LANES as u32;
            at += LANES;
        }
        while at < count {
            let mut block = [counter_block(i)];
            encrypt(keys, &mut block);
            // SAFETY: `at < count`.
            unsafe { vst1q_u8(out.add(16 * at), block[0]) };
            i += 1;
            at += 1;
        }
    }
}

/// AES-128-CTR with AES-NI of x86-64 (`AESENC`, `AESENCLAST`, `AESKEYGENASSIST`), as `armv8`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod aesni {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_aeskeygenassist_si128,
        _mm_loadu_si128, _mm_set_epi8, _mm_set_epi32, _mm_setzero_si128, _mm_shuffle_epi32,
        _mm_slli_si128, _mm_storeu_si128, _mm_xor_si128, _mm256_aesenc_epi128,
        _mm256_aesenclast_epi128, _mm256_broadcastsi128_si256, _mm256_set_epi32,
        _mm256_setzero_si256, _mm256_storeu_si256, _mm256_xor_si256, _mm512_add_epi32,
        _mm512_aesenc_epi128, _mm512_aesenclast_epi128, _mm512_broadcast_i32x4, _mm512_set_epi32,
        _mm512_setzero_si512, _mm512_shuffle_epi8, _mm512_storeu_si512, _mm512_xor_si512,
    };

    /// The eleven round keys of AES-128.
    pub(super) type RoundKeys = [__m128i; 11];

    /// Blocks encrypted together, so that the AES unit need not wait for one block's rounds.
    const LANES: usize = 8;

    /// One step of the key schedule: the key before with each word added to the ones after it,
    /// plus the last word of `AESKEYGENASSIST`'s result (`RotWord(SubWord(w)) ⊕ rcon`) in every
    /// word.
    #[target_feature(enable = "aes")]
    #[inline]
    fn next_key(key: __m128i, assist: __m128i) -> __m128i {
        let mut key = key;
        key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
        key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
        key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
        _mm_xor_si128(key, _mm_shuffle_epi32::<0xff>(assist))
    }

    /// The key schedule of AES-128 (FIPS 197, section 5.2).
    #[target_feature(enable = "aes")]
    pub(super) fn expand_key(key: &[u8; 16]) -> RoundKeys {
        let mut keys = [_mm_setzero_si128(); 11];
        // SAFETY: `key` is sixteen bytes.
        keys[0] = unsafe { _mm_loadu_si128(key.as_ptr().cast()) };
        keys[1] = next_key(keys[0], _mm_aeskeygenassist_si128::<0x01>(keys[0]));
        keys[2] = next_key(keys[1], _mm_aeskeygenassist_si128::<0x02>(keys[1]));
        keys[3] = next_key(keys[2], _mm_aeskeygenassist_si128::<0x04>(keys[2]));
        keys[4] = next_key(keys[3], _mm_aeskeygenassist_si128::<0x08>(keys[3]));
        keys[5] = next_key(keys[4], _mm_aeskeygenassist_si128::<0x10>(keys[4]));
        keys[6] = next_key(keys[5], _mm_aeskeygenassist_si128::<0x20>(keys[5]));
        keys[7] = next_key(keys[6], _mm_aeskeygenassist_si128::<0x40>(keys[6]));
        keys[8] = next_key(keys[7], _mm_aeskeygenassist_si128::<0x80>(keys[7]));
        keys[9] = next_key(keys[8], _mm_aeskeygenassist_si128::<0x1b>(keys[8]));
        keys[10] = next_key(keys[9], _mm_aeskeygenassist_si128::<0x36>(keys[9]));
        keys
    }

    /// The counter block of `i`, big-endian in the last four bytes.
    #[target_feature(enable = "aes")]
    #[inline]
    fn counter_block(i: u32) -> __m128i {
        _mm_set_epi32(i.swap_bytes() as i32, 0, 0, 0)
    }

    /// AES-128 of each block in `blocks`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn encrypt<const N: usize>(keys: &RoundKeys, blocks: &mut [__m128i; N]) {
        for b in blocks.iter_mut() {
            *b = _mm_xor_si128(*b, keys[0]);
        }
        for &key in &keys[1..10] {
            for b in blocks.iter_mut() {
                *b = _mm_aesenc_si128(*b, key);
            }
        }
        for b in blocks.iter_mut() {
            *b = _mm_aesenclast_si128(*b, keys[10]);
        }
    }

    /// The `count` blocks `first, first + 1, …` of the stream into the `16 · count` bytes at
    /// `out`, as `armv8::blocks`.
    ///
    /// # Safety
    /// The processor has AES-NI, and `out` is valid for writes of `16 · count` bytes, which need
    /// not be initialized.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn blocks(keys: &RoundKeys, first: u32, out: *mut u8, count: usize) {
        let mut i = first;
        let mut at = 0;
        while at + LANES <= count {
            let mut blocks = [_mm_setzero_si128(); LANES];
            for (j, b) in (0u32..).zip(blocks.iter_mut()) {
                *b = counter_block(i + j);
            }
            encrypt(keys, &mut blocks);
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `at + j < count`, inside the caller's buffer.
                unsafe { _mm_storeu_si128(out.add(16 * (at + j)).cast(), b) };
            }
            i += LANES as u32;
            at += LANES;
        }
        while at < count {
            let mut block = [counter_block(i)];
            encrypt(keys, &mut block);
            // SAFETY: `at < count`.
            unsafe { _mm_storeu_si128(out.add(16 * at).cast(), block[0]) };
            i += 1;
            at += 1;
        }
    }

    /// Registers of two blocks that VAES encrypts together: AES-NI and VAES have the same
    /// throughput per instruction on the processors measured (AMD Zen 3), so that twice the
    /// blocks are in flight.
    const PAIRS: usize = 8;

    /// [`blocks`] with VAES: two counter blocks to a 256-bit register (blocks `i` and `i + 1` in
    /// the low and the high lane), [`PAIRS`] registers at a time, the last blocks with AES-NI.
    ///
    /// # Safety
    /// The processor has AES-NI, VAES and AVX2, and `out` is as for [`blocks`].
    #[target_feature(enable = "aes,avx2,vaes")]
    pub(super) unsafe fn blocks_vaes(keys: &RoundKeys, first: u32, out: *mut u8, count: usize) {
        let mut wide = [_mm256_setzero_si256(); 11];
        for (w, &k) in wide.iter_mut().zip(keys) {
            *w = _mm256_broadcastsi128_si256(k);
        }
        let mut i = first;
        let mut at = 0;
        while at + 2 * PAIRS <= count {
            let mut pairs = [_mm256_setzero_si256(); PAIRS];
            for (j, p) in (0u32..).zip(pairs.iter_mut()) {
                let low = (i + 2 * j).swap_bytes() as i32;
                let high = (i + 2 * j + 1).swap_bytes() as i32;
                *p = _mm256_xor_si256(_mm256_set_epi32(high, 0, 0, 0, low, 0, 0, 0), wide[0]);
            }
            for &key in &wide[1..10] {
                for p in pairs.iter_mut() {
                    *p = _mm256_aesenc_epi128(*p, key);
                }
            }
            for p in pairs.iter_mut() {
                *p = _mm256_aesenclast_epi128(*p, wide[10]);
            }
            for (j, p) in pairs.into_iter().enumerate() {
                // SAFETY: `at + 2j + 1 < count`, inside the caller's buffer.
                unsafe { _mm256_storeu_si256(out.add(16 * (at + 2 * j)).cast(), p) };
            }
            i += 2 * PAIRS as u32;
            at += 2 * PAIRS;
        }
        // SAFETY: AES-NI, and the rest of the caller's buffer.
        unsafe { blocks(keys, i, out.add(16 * at), count - at) };
    }

    /// Registers of four blocks that VAES encrypts together on 512-bit registers.
    const QUADS: usize = 8;

    /// [`blocks_vaes`] on 512-bit registers (AVX-512 F): four counter blocks to a register,
    /// [`QUADS`] registers at a time, the counters kept in a register (each in the last word of
    /// its 128-bit lane, little-endian, four added a register) and put in the byte order of the
    /// stream by `VPSHUFB`, the last blocks with [`blocks_vaes`].
    ///
    /// # Safety
    /// The processor has AES-NI, VAES, AVX2 and AVX-512 F and BW, and `out` is as for [`blocks`].
    #[target_feature(enable = "aes,avx2,vaes,avx512f,avx512bw")]
    pub(super) unsafe fn blocks_vaes512(keys: &RoundKeys, first: u32, out: *mut u8, count: usize) {
        let mut wide = [_mm512_setzero_si512(); 11];
        for (w, &k) in wide.iter_mut().zip(keys) {
            *w = _mm512_broadcast_i32x4(k);
        }
        // bytes 12 to 15 of each lane reversed, the others zero
        let swap = _mm512_broadcast_i32x4(_mm_set_epi8(
            12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        ));
        let step = _mm512_set_epi32(4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0);
        let mut i = first;
        let mut at = 0;
        while at + 4 * QUADS <= count {
            let mut counter = _mm512_set_epi32(
                (i + 3) as i32,
                0,
                0,
                0,
                (i + 2) as i32,
                0,
                0,
                0,
                (i + 1) as i32,
                0,
                0,
                0,
                i as i32,
                0,
                0,
                0,
            );
            let mut quads = [_mm512_setzero_si512(); QUADS];
            for q in quads.iter_mut() {
                *q = _mm512_xor_si512(_mm512_shuffle_epi8(counter, swap), wide[0]);
                counter = _mm512_add_epi32(counter, step);
            }
            for &key in &wide[1..10] {
                for q in quads.iter_mut() {
                    *q = _mm512_aesenc_epi128(*q, key);
                }
            }
            for q in quads.iter_mut() {
                *q = _mm512_aesenclast_epi128(*q, wide[10]);
            }
            for (j, q) in quads.into_iter().enumerate() {
                // SAFETY: `at + 4j + 3 < count`, inside the caller's buffer.
                unsafe { _mm512_storeu_si512(out.add(16 * (at + 4 * j)).cast(), q) };
            }
            i += 4 * QUADS as u32;
            at += 4 * QUADS;
        }
        // SAFETY: AES-NI, VAES and AVX2, and the rest of the caller's buffer.
        unsafe { blocks_vaes(keys, i, out.add(16 * at), count - at) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stream of the `aes` crate, block by block.
    fn reference(key: &[u8; 16], len: usize) -> Vec<u8> {
        let cipher = Aes128::new(&Array::from(*key));
        let mut out = Vec::with_capacity(len + 16);
        for i in 0..len.div_ceil(16) {
            let mut block = counter_block(i);
            cipher.encrypt_block(&mut block);
            out.extend_from_slice(&block);
        }
        out.truncate(len);
        out
    }

    /// NIST SP 800-38A, F.5.1 uses a non-zero initial counter, so this test checks the stream
    /// against single AES-128 encryptions of the counter blocks instead, with the key of FIPS 197
    /// Appendix C.1, whose first block (counter 0 is not that plaintext) is checked by
    /// `fips197_block`.
    #[test]
    fn stream_is_aes_of_big_endian_counters() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let cipher = Aes128::new(&Array::from(key));
        let mut out = vec![0u8; 16 * 5 + 7];
        Ctr::new(&key).fill(&mut out);
        for i in 0..6 {
            let mut block = counter_block(i);
            cipher.encrypt_block(&mut block);
            let end = (16 * (i + 1)).min(out.len());
            assert_eq!(&out[16 * i..end], &block[..end - 16 * i], "block {i}");
        }
        // prefixes of the stream are the stream of a shorter request
        let mut short = vec![0u8; 21];
        Ctr::new(&key).fill(&mut short);
        assert_eq!(short, out[..21]);
    }

    /// Every backend gives the stream block by block, for lengths around the groups of eight
    /// blocks, streams read in pieces of any length, and streams started at any byte offset.
    #[test]
    fn backends_agree() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..24 {
            let key: [u8; 16] = core::array::from_fn(|_| next() as u8);
            // the pieces below reach at most an offset below 300 plus 1,600 bytes and a last piece
            // below 150
            let expected = reference(&key, 2050);
            for len in [0, 1, 15, 16, 17, 127, 128, 129, 255, 256, 257, 1000, 2000] {
                for ctr in all_ctrs(&key, 0) {
                    let mut ctr = ctr;
                    let mut got = vec![0u8; len];
                    ctr.fill(&mut got);
                    assert_eq!(got, expected[..len], "round {round}, length {len}");
                }
            }
            // pieces of random lengths, by `fill` and `append`, from a random offset
            let offset = (next() % 300) as usize;
            for ctr in all_ctrs(&key, offset) {
                let mut ctr = ctr;
                let mut got = Vec::new();
                while got.len() < 1600 {
                    let piece = (next() % 150) as usize;
                    if next() % 2 == 0 {
                        ctr.append(&mut got, piece);
                    } else {
                        let start = got.len();
                        got.resize(start + piece, 0x5a);
                        ctr.fill(&mut got[start..]);
                    }
                }
                assert_eq!(
                    got,
                    expected[offset..][..got.len()],
                    "round {round}, from {offset}"
                );
            }
        }
    }

    /// The stream from counters that take more than one byte, or more than two, read from a block
    /// other than the first, so that the groups of 32 blocks of VAES on 512-bit registers start
    /// there, for lengths around 32 blocks, on every backend, against single encryptions of the
    /// counter blocks.
    #[test]
    fn stream_from_high_counters() {
        let key: [u8; 16] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let cipher = Aes128::new(&Array::from(key));
        for first in [1usize, 7, 255, 256, 257, 4095, 65535, 65536, 65537] {
            for len in [511, 512, 513, 1025] {
                let mut expected = Vec::with_capacity(len + 16);
                for i in first..first + len.div_ceil(16) {
                    let mut block = counter_block(i);
                    cipher.encrypt_block(&mut block);
                    expected.extend_from_slice(&block);
                }
                expected.truncate(len);
                for ctr in all_ctrs(&key, 16 * first) {
                    let mut ctr = ctr;
                    let mut got = vec![0u8; len];
                    ctr.fill(&mut got);
                    assert_eq!(got, expected, "from block {first}, length {len}");
                }
            }
        }
    }

    /// The stream from byte `offset` with the backend of the processor, the `aes` crate, and on
    /// x86-64 also AES-NI alone where VAES would be chosen, and VAES on 256-bit registers where
    /// those of 512 bits would.
    fn all_ctrs(key: &[u8; 16], offset: usize) -> Vec<Ctr> {
        let mut all = vec![Ctr::at(key, offset)];
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        let narrower = match all[0].backend {
            Backend::Vaes(keys) => vec![Backend::AesNi(keys)],
            Backend::Vaes512(keys) => vec![Backend::AesNi(keys), Backend::Vaes(keys)],
            _ => vec![],
        };
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
        let narrower = vec![];
        let crate_backend = Backend::Crate(Aes128::new(&Array::from(*key)));
        for backend in core::iter::once(crate_backend).chain(narrower) {
            let mut ctr = Ctr::at(key, 0);
            ctr.backend = backend;
            let mut skip = vec![0u8; offset];
            ctr.fill(&mut skip);
            all.push(ctr);
        }
        all
    }

    /// FIPS 197, Appendix C.1: AES-128 of 00112233…ff under the key 000102…0f.
    #[test]
    fn fips197_block() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let cipher = Aes128::new(&Array::from(key));
        let mut block = Array::from([
            0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        cipher.encrypt_block(&mut block);
        let expected = [
            0x69u8, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(block.as_slice(), &expected);
    }
}
