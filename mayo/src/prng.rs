//! `AES-128-CTR(seed, iv, l)` of section 2.1.3 of the specification: the first `l` bytes of the
//! AES-128 encryptions under the key `seed` of the blocks `iv ⊕ 0, iv ⊕ 1, …`, the counter a
//! 16-byte big-endian integer. With `iv = 0` it expands `P1 ‖ P2` from the public seed
//! (`AES_128_CTR`, a zero nonce and a 32-bit big-endian counter from 0), with the key and the IV
//! that follow `t` in the hash it expands the linear term Λ (`derive_lambda`, which forms the
//! same blocks and encrypts them in ECB mode). The counter is XORed into the IV, not added to it:
//! an IV whose last word carries would give another stream under addition. Every input and
//! output here is public, so the AES backend need not be constant time.
//!
//! On little-endian AArch64 processors with the AES instructions, and on x86-64 processors with
//! AES-NI, the stream comes from the instructions directly (`armv8`, `aesni`): the counter blocks
//! are formed in registers and eight blocks are in flight, which the `aes` crate's batches of
//! blocks prepared in memory do not reach. On x86-64 processors with VAES and AVX2 two blocks
//! share a 256-bit register and fourteen are in flight (`vaes`), which halves the instructions,
//! and with AVX-512 too four blocks share a 512-bit register (`vaes512`), in both the counters
//! kept and counted in registers as in MAYO-C's builds.
//! Elsewhere the `aes` crate serves, and so it does with `--cfg quadric_mayo_backend="portable"`
//! (`--cfg quadric_mayo_backend="aesni"` stops at AES-NI). Without the feature `std` the
//! instructions are used only where the target enables them at compile time (`has_aes`,
//! `has_vaes`).

use alloc::vec::Vec;
use core::mem::MaybeUninit;

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16},
};

/// Writes the first `out.len()` bytes of `AES-128-CTR(key, iv, ·)` into `out`, for the tests:
/// the crate reads its streams through [`Ctr`].
#[cfg(test)]
pub(crate) fn aes128_ctr(key: &[u8; 16], iv: &[u8; 16], out: &mut [u8]) {
    Ctr::new(key, iv).fill(out);
}

/// `AES-128-CTR(key, iv, ·)` read in pieces, each [`Ctr::fill`] going on where the last one
/// stopped, so that a long stream needs no buffer of its whole length. Every piece but the last
/// is a whole number of blocks.
pub(crate) struct Ctr {
    backend: Backend,
    iv: [u8; 16],
    /// The counter of the next block.
    next: usize,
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
    /// VAES of x86-64 (two blocks a 256-bit register), with the round keys of AES-NI's key
    /// schedule.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vaes(aesni::RoundKeys),
    /// VAES of x86-64 on 512-bit registers (four blocks a register), with the round keys of
    /// AES-NI's key schedule.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Vaes512(aesni::RoundKeys),
    /// The `aes` crate.
    Crate(Aes128),
}

impl Ctr {
    /// The stream of `key` and `iv`, from its first block.
    pub(crate) fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if has_aes() {
            return Self {
                // SAFETY: the processor has the AES instructions, as `has_aes` found.
                backend: Backend::Armv8(unsafe { armv8::expand_key(key) }),
                iv: *iv,
                next: 0,
            };
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if has_aes() {
            // SAFETY: the processor has AES-NI, as `has_aes` found (SSE2 is in the baseline).
            let keys = unsafe { aesni::expand_key(key) };
            return Self {
                backend: if has_vaes512() {
                    Backend::Vaes512(keys)
                } else if has_vaes() {
                    Backend::Vaes(keys)
                } else {
                    Backend::AesNi(keys)
                },
                iv: *iv,
                next: 0,
            };
        }
        Self::with_crate(key, iv)
    }

    /// The stream of `key` and `iv` on AES-NI, or `None` without it.
    #[cfg(all(test, target_arch = "x86_64", target_feature = "sse2"))]
    fn with_aesni(key: &[u8; 16], iv: &[u8; 16]) -> Option<Self> {
        has_aes().then(|| Self {
            // SAFETY: the processor has AES-NI, as `has_aes` found.
            backend: Backend::AesNi(unsafe { aesni::expand_key(key) }),
            iv: *iv,
            next: 0,
        })
    }

    /// The stream of `key` and `iv` on VAES, or `None` without it.
    #[cfg(all(test, target_arch = "x86_64", target_feature = "sse2"))]
    fn with_vaes(key: &[u8; 16], iv: &[u8; 16]) -> Option<Self> {
        (has_aes() && has_vaes()).then(|| Self {
            // SAFETY: the processor has AES-NI, as `has_aes` found.
            backend: Backend::Vaes(unsafe { aesni::expand_key(key) }),
            iv: *iv,
            next: 0,
        })
    }

    /// The stream of `key` and `iv` on VAES with 512-bit registers, or `None` without it.
    #[cfg(all(test, target_arch = "x86_64", target_feature = "sse2"))]
    fn with_vaes512(key: &[u8; 16], iv: &[u8; 16]) -> Option<Self> {
        (has_aes() && has_vaes512()).then(|| Self {
            // SAFETY: the processor has AES-NI, as `has_aes` found.
            backend: Backend::Vaes512(unsafe { aesni::expand_key(key) }),
            iv: *iv,
            next: 0,
        })
    }

    /// The stream of `key` and `iv` from the `aes` crate.
    fn with_crate(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self {
            backend: Backend::Crate(Aes128::new(&Array::from(*key))),
            iv: *iv,
            next: 0,
        }
    }

    /// Moves to block `block` of the stream: the next piece starts there, so that a reader of the
    /// stream in pieces of its own (key generation's rows of `P1` and `P2`) need not read it in
    /// order or in whole blocks.
    pub(crate) fn seek(&mut self, block: usize) {
        self.next = block;
    }

    /// The next `out.len()` bytes of the stream.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        // SAFETY: `fill_uninit` writes only initialized bytes, so `out` stays initialized.
        let out = unsafe { &mut *(core::ptr::from_mut(out) as *mut [MaybeUninit<u8>]) };
        self.fill_uninit(out);
    }

    /// Appends the next `8 · count` bytes of the stream to `out` as `count` limbs, eight bytes a
    /// limb in little-endian order, written in place: the m-vectors of MAYO_1 and MAYO_2 are their
    /// limbs without padding, so that `P1` and `P2` need no copy.
    pub(crate) fn fill_limbs(&mut self, out: &mut Vec<u64>, count: usize) {
        out.reserve(count);
        let start = out.len();
        let spare = &mut out.spare_capacity_mut()[..count];
        // SAFETY: `spare` is `8 · count` bytes of `count` limbs, and `MaybeUninit<u8>` has
        // alignment 1 and no invalid values.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(spare.as_mut_ptr().cast::<MaybeUninit<u8>>(), 8 * count)
        };
        self.fill_uninit(bytes);
        // SAFETY: `fill_uninit` initialized the `count` limbs past `start`.
        unsafe { out.set_len(start + count) };
        if cfg!(target_endian = "big") {
            for limb in &mut out[start..] {
                *limb = u64::from_le(*limb);
            }
        }
    }

    /// The next `out.len()` bytes of the stream, into memory that need not be initialized. A pass
    /// whose length is not a whole number of blocks drops the rest of its last block: the next
    /// pass starts at the next block.
    pub(crate) fn fill_uninit(&mut self, out: &mut [MaybeUninit<u8>]) {
        let blocks = out.len().div_ceil(16);
        assert!(
            u32::try_from(self.next + blocks).is_ok(),
            "fewer than 2^32 blocks"
        );
        match &self.backend {
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            // SAFETY: `Backend::Armv8` is made only where the processor has the AES instructions,
            // and `out` is valid for writes of `out.len()` bytes.
            Backend::Armv8(keys) => unsafe {
                armv8::fill(
                    keys,
                    &self.iv,
                    self.next,
                    out.as_mut_ptr().cast(),
                    out.len(),
                );
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::AesNi` is made only where the processor has AES-NI, and `out` is
            // valid for writes of `out.len()` bytes.
            Backend::AesNi(keys) => unsafe {
                aesni::fill(
                    keys,
                    &self.iv,
                    self.next,
                    out.as_mut_ptr().cast(),
                    out.len(),
                );
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::Vaes` is made only where the processor has AES-NI, AVX2 and VAES,
            // and `out` is valid for writes of `out.len()` bytes.
            Backend::Vaes(keys) => unsafe {
                vaes::fill(
                    keys,
                    &self.iv,
                    self.next,
                    out.as_mut_ptr().cast(),
                    out.len(),
                );
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::Vaes512` is made only where the processor has AES-NI, AVX2, VAES
            // and AVX-512 F and BW, and `out` is valid for writes of `out.len()` bytes.
            Backend::Vaes512(keys) => unsafe {
                vaes512::fill(
                    keys,
                    &self.iv,
                    self.next,
                    out.as_mut_ptr().cast(),
                    out.len(),
                );
            },
            Backend::Crate(cipher) => {
                // the counter blocks first, which initializes every byte
                for (i, chunk) in out.chunks_mut(16).enumerate() {
                    let block = counter_block(&self.iv, self.next + i);
                    for (dst, &byte) in chunk.iter_mut().zip(block.iter()) {
                        dst.write(byte);
                    }
                }
                // SAFETY: every byte of `out` was just written.
                let out = unsafe { &mut *(core::ptr::from_mut(out) as *mut [u8]) };
                let (whole, tail) = Array::<u8, U16>::slice_as_chunks_mut(out);
                // encrypted in place, in a batch that lets the AES backend pipeline blocks
                cipher.encrypt_blocks(whole);
                if !tail.is_empty() {
                    let mut block = counter_block(&self.iv, self.next + whole.len());
                    cipher.encrypt_block(&mut block);
                    tail.copy_from_slice(&block[..tail.len()]);
                }
            }
        }
        // a partial block ends the stream (the type's contract)
        self.next += blocks;
    }
}

/// Whether [`Ctr`] uses the AES instructions of the processor (FEAT_AES on AArch64, AES-NI on
/// x86-64): detected at run time with the feature `std`, otherwise only where the target enables
/// them at compile time, and never with `--cfg quadric_mayo_backend="portable"`.
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
fn has_aes() -> bool {
    if cfg!(quadric_mayo_backend = "portable") {
        return false;
    }
    #[cfg(all(feature = "std", target_arch = "aarch64"))]
    return std::arch::is_aarch64_feature_detected!("aes");
    #[cfg(all(feature = "std", all(target_arch = "x86_64", target_feature = "sse2")))]
    return std::arch::is_x86_feature_detected!("aes");
    #[cfg(not(feature = "std"))]
    cfg!(target_feature = "aes")
}

/// Whether [`Ctr`] encrypts on VAES, two blocks a 256-bit register, where AES-NI is there too
/// ([`has_aes`]): AVX2 and VAES detected at run time with the feature `std`, otherwise only where
/// the target enables them at compile time, and never with `--cfg quadric_mayo_backend="portable"`,
/// `"aesni"` or `"sse2"`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn has_vaes() -> bool {
    if cfg!(any(
        quadric_mayo_backend = "portable",
        quadric_mayo_backend = "aesni",
        quadric_mayo_backend = "sse2"
    )) {
        return false;
    }
    #[cfg(feature = "std")]
    return std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("vaes");
    #[cfg(not(feature = "std"))]
    cfg!(all(target_feature = "avx2", target_feature = "vaes"))
}

/// Whether [`Ctr`] encrypts on VAES with 512-bit registers, four blocks a register: where it
/// would on 256-bit ones ([`has_vaes`]) and AVX-512 F and BW are there too, detected at run time
/// with the feature `std`, otherwise only where the target enables them at compile time, and never
/// with `--cfg quadric_mayo_backend="avx2"`, which keeps the AVX2 code.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn has_vaes512() -> bool {
    if cfg!(quadric_mayo_backend = "avx2") || !has_vaes() {
        return false;
    }
    #[cfg(feature = "std")]
    return std::arch::is_x86_feature_detected!("avx512f")
        && std::arch::is_x86_feature_detected!("avx512bw");
    #[cfg(not(feature = "std"))]
    cfg!(all(target_feature = "avx512f", target_feature = "avx512bw"))
}

/// `iv ⊕ i` for the block counter `i`. The largest expansion, `P1 ‖ P2` of MAYO_5, takes 52,616
/// blocks, so `i < 2³²` and only the last four bytes of the 16-byte big-endian `i` can be
/// non-zero (the reference XORs a 32-bit counter into them).
fn counter_block(iv: &[u8; 16], i: usize) -> Array<u8, U16> {
    let mut block = Array::from(*iv);
    let counter = u32::try_from(i)
        .expect("fewer than 2^32 blocks")
        .to_be_bytes();
    for (b, c) in block[12..].iter_mut().zip(counter) {
        *b ^= c;
    }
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
    /// on the Apple M4, 8, 12 and 16 ran at the same speed, near 20 GB/s.
    const LANES: usize = 8;

    /// The key schedule of AES-128 (FIPS 197, section 5.2). `SubWord` is `AESE` with a zero round
    /// key on the word copied into the four columns, which `ShiftRows` then leaves in place, and
    /// `RotWord` follows it, the two commuting. Not inlined: it moves each word from a vector
    /// register to a general one with `FMOV`, which DIT does not cover, on the key, the public
    /// seed, and `tools/doit` reads this module as code of public data, which it could not tell
    /// in key generation's own code, where fat LTO inlined it.
    #[target_feature(enable = "aes")]
    #[inline(never)]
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

    /// The counter block `iv ⊕ i`, `i` big-endian in the last four bytes.
    #[target_feature(enable = "aes")]
    #[inline]
    fn counter_block(iv: uint8x16_t, i: u32) -> uint8x16_t {
        veorq_u8(
            iv,
            vreinterpretq_u8_u32(vsetq_lane_u32::<3>(i.swap_bytes(), vdupq_n_u32(0))),
        )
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

    /// The blocks `next, next + 1, …` of the stream into the `len` bytes at `out`, the last one
    /// cut to fit. The caller checks that the counter stays below 2³².
    ///
    /// # Safety
    /// The processor has the AES instructions, and `out` is valid for writes of `len` bytes, which
    /// need not be initialized (they are written, never read).
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn fill(
        keys: &RoundKeys,
        iv: &[u8; 16],
        next: usize,
        out: *mut u8,
        len: usize,
    ) {
        // SAFETY: `iv` is sixteen bytes.
        let iv = unsafe { vld1q_u8(iv.as_ptr()) };
        let mut i = next as u32;
        let mut at = 0;
        while at + 16 * LANES <= len {
            let mut blocks = [vdupq_n_u8(0); LANES];
            for (j, b) in (0u32..).zip(blocks.iter_mut()) {
                *b = counter_block(iv, i + j);
            }
            encrypt(keys, &mut blocks);
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `at + 16 j + 16 ≤ len`, inside the caller's buffer.
                unsafe { vst1q_u8(out.add(at + 16 * j), b) };
            }
            i += LANES as u32;
            at += 16 * LANES;
        }
        while at + 16 <= len {
            let mut block = [counter_block(iv, i)];
            encrypt(keys, &mut block);
            // SAFETY: `at + 16 ≤ len`.
            unsafe { vst1q_u8(out.add(at), block[0]) };
            i += 1;
            at += 16;
        }
        if at < len {
            let mut block = [counter_block(iv, i)];
            encrypt(keys, &mut block);
            let mut bytes = [0u8; 16];
            // SAFETY: `bytes` is sixteen bytes, and the `len - at < 16` bytes copied from it stay
            // inside the caller's buffer.
            unsafe {
                vst1q_u8(bytes.as_mut_ptr(), block[0]);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(at), len - at);
            }
        }
    }
}

/// AES-128-CTR with AES-NI of x86-64 (`AESENC`, `AESENCLAST`, `AESKEYGENASSIST`), as `armv8`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod aesni {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_aeskeygenassist_si128,
        _mm_loadu_si128, _mm_set_epi32, _mm_setzero_si128, _mm_shuffle_epi32, _mm_slli_si128,
        _mm_storeu_si128, _mm_xor_si128,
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

    /// The counter block `iv ⊕ i`, `i` big-endian in the last four bytes.
    #[target_feature(enable = "aes")]
    #[inline]
    fn counter_block(iv: __m128i, i: u32) -> __m128i {
        _mm_xor_si128(iv, _mm_set_epi32(i.swap_bytes() as i32, 0, 0, 0))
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

    /// The blocks `next, next + 1, …` of the stream into the `len` bytes at `out`, as
    /// `armv8::fill`.
    ///
    /// # Safety
    /// The processor has AES-NI, and `out` is valid for writes of `len` bytes, which need not be
    /// initialized.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn fill(
        keys: &RoundKeys,
        iv: &[u8; 16],
        next: usize,
        out: *mut u8,
        len: usize,
    ) {
        // SAFETY: `iv` is sixteen bytes.
        let iv = unsafe { _mm_loadu_si128(iv.as_ptr().cast()) };
        let mut i = next as u32;
        let mut at = 0;
        while at + 16 * LANES <= len {
            let blocks = group(keys, iv, i);
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `at + 16 j + 16 ≤ len`, inside the caller's buffer.
                unsafe { _mm_storeu_si128(out.add(at + 16 * j).cast(), b) };
            }
            i += LANES as u32;
            at += 16 * LANES;
        }
        if at < len {
            // the last blocks, fewer than a group, encrypted as a whole group too: a group in
            // flight takes about the time of one block alone
            let blocks = group(keys, iv, i);
            let mut bytes = [0u8; 16 * LANES];
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `bytes` has room for the `LANES` blocks.
                unsafe { _mm_storeu_si128(bytes.as_mut_ptr().add(16 * j).cast(), b) };
            }
            // SAFETY: `len - at < 16 · LANES` bytes, inside the caller's buffer.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(at), len - at) };
        }
    }

    /// The `LANES` blocks of the stream from block `i` on.
    #[target_feature(enable = "aes")]
    #[inline]
    fn group(keys: &RoundKeys, iv: __m128i, i: u32) -> [__m128i; LANES] {
        let mut blocks = [_mm_setzero_si128(); LANES];
        for (j, b) in (0u32..).zip(blocks.iter_mut()) {
            *b = counter_block(iv, i.wrapping_add(j));
        }
        encrypt(keys, &mut blocks);
        blocks
    }
}

/// AES-128-CTR with VAES of x86-64 (`VAESENC`, `VAESENCLAST` on 256-bit registers), two blocks a
/// register, after MAYO-C's `aes_ctr_vaes_bulk`: the blocks `i` and `i + 1` in the low and the
/// high 128-bit lane, the round keys of AES-NI's key schedule copied into both lanes, and the
/// counters kept and counted in a register. The last blocks, fewer than a group, are encrypted as
/// a whole group too.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod vaes {
    use core::arch::x86_64::{
        __m256i, _mm_loadu_si128, _mm256_add_epi32, _mm256_aesenc_epi128, _mm256_aesenclast_epi128,
        _mm256_broadcastsi128_si256, _mm256_set_epi32, _mm256_setzero_si256, _mm256_shuffle_epi8,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    use super::aesni::RoundKeys;

    /// Registers of two blocks encrypted together, so that the AES units need not wait for one
    /// register's rounds. With the eleven round keys in registers too, LLVM ran the rounds of each
    /// register one after the other, and eight registers took 2 to 3 % more time than MAYO-C's
    /// loop of four on an AMD EPYC (Zen 3), for 86 and 117 kilobytes. With each round's key read
    /// from memory where the round needs it (`fill`), the rounds of all registers stay
    /// interleaved, and seven registers took 5 % less time than MAYO-C's loop, while five and six
    /// came within 1 % of it and eight, which spilled, stayed 3 % slower (2026-12-11).
    const REGS: usize = 7;

    /// The counters of a register's two blocks, kept and counted in a register as in
    /// `vaes512`: each block's counter in the last word of its lane as a `u32`, put big-endian
    /// by `VPSHUFB` (`swap`) before the IV is XORed in, so that no counter block passes through
    /// a general register.
    struct Counters {
        next: __m256i,
        swap: __m256i,
        two: __m256i,
    }

    impl Counters {
        /// The counters of the blocks `i` (low lane) and `i + 1` (high lane).
        #[target_feature(enable = "aes,avx2,vaes")]
        #[inline]
        fn new(i: u32) -> Self {
            Self {
                next: _mm256_set_epi32(i.wrapping_add(1) as i32, 0, 0, 0, i as i32, 0, 0, 0),
                // the bytes of each word reversed
                swap: _mm256_set_epi32(
                    0x0c0d_0e0f,
                    0x0809_0a0b,
                    0x0405_0607,
                    0x0001_0203,
                    0x0c0d_0e0f,
                    0x0809_0a0b,
                    0x0405_0607,
                    0x0001_0203,
                ),
                two: _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0),
            }
        }

        /// The next register of two counter blocks XORed with `iv_k0`, the IV XORed with the
        /// first round key.
        #[target_feature(enable = "aes,avx2,vaes")]
        #[inline]
        fn block(&mut self, iv_k0: __m256i) -> __m256i {
            let b = _mm256_xor_si256(_mm256_shuffle_epi8(self.next, self.swap), iv_k0);
            self.next = _mm256_add_epi32(self.next, self.two);
            b
        }
    }

    /// The blocks `next, next + 1, …` of the stream into the `len` bytes at `out`, as
    /// `aesni::fill`.
    ///
    /// # Safety
    /// The processor has AES-NI, AVX2 and VAES, and `out` is valid for writes of `len` bytes, which
    /// need not be initialized.
    #[target_feature(enable = "aes,avx2,vaes")]
    pub(super) unsafe fn fill(
        keys: &RoundKeys,
        iv: &[u8; 16],
        next: usize,
        out: *mut u8,
        len: usize,
    ) {
        let k: [__m256i; 11] = core::array::from_fn(|r| _mm256_broadcastsi128_si256(keys[r]));
        // SAFETY: `iv` is sixteen bytes.
        let iv128 = unsafe { _mm_loadu_si128(iv.as_ptr().cast()) };
        // the counter block XORed with the first round key: the IV and the key fold into one
        let iv_k0 = _mm256_xor_si256(_mm256_broadcastsi128_si256(iv128), k[0]);
        // the caller keeps the counter below 2³², and the lanes count on from it as `u32`
        let mut counters = Counters::new(next as u32);
        let mut at = 0;
        while at + 32 * REGS <= len {
            // the keys behind a barrier, so that LLVM reads each round's key where the round
            // needs it rather than keeping all eleven in registers (`REGS`)
            let blocks = group(core::hint::black_box(&k), iv_k0, &mut counters);
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `at + 32 j + 32 ≤ len`, inside the caller's buffer.
                unsafe { _mm256_storeu_si256(out.add(at + 32 * j).cast(), b) };
            }
            at += 32 * REGS;
        }
        if at < len {
            // the last blocks, fewer than a group, encrypted as a whole group too
            let blocks = group(&k, iv_k0, &mut counters);
            let mut bytes = [0u8; 32 * REGS];
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `bytes` has room for the `REGS` registers.
                unsafe { _mm256_storeu_si256(bytes.as_mut_ptr().add(32 * j).cast(), b) };
            }
            // SAFETY: `len - at < 32 · REGS` bytes, inside the caller's buffer.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(at), len - at) };
        }
    }

    /// The `2 · REGS` blocks of the stream that `counters` count from, `iv_k0` the IV XORed with
    /// the first round key.
    #[target_feature(enable = "aes,avx2,vaes")]
    #[inline]
    fn group(k: &[__m256i; 11], iv_k0: __m256i, counters: &mut Counters) -> [__m256i; REGS] {
        let mut blocks = [_mm256_setzero_si256(); REGS];
        for b in blocks.iter_mut() {
            *b = counters.block(iv_k0);
        }
        for &key in &k[1..10] {
            for b in blocks.iter_mut() {
                *b = _mm256_aesenc_epi128(*b, key);
            }
        }
        for b in blocks.iter_mut() {
            *b = _mm256_aesenclast_epi128(*b, k[10]);
        }
        blocks
    }
}

/// AES-128-CTR with VAES on 512-bit registers, four blocks a register, after the GFNI build of
/// MAYO-C's `aes_ctr_vaes_bulk`: the round keys in registers, and the counters of the blocks in
/// the last word of each 128-bit lane, counted with `VPADDD` and put big-endian by `VPSHUFB`, so
/// that no counter block passes through a general register. The blocks past the last whole group
/// take as many registers as they need.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod vaes512 {
    use core::arch::x86_64::{
        __m512i, _mm_loadu_si128, _mm512_add_epi32, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
        _mm512_broadcast_i32x4, _mm512_set_epi32, _mm512_set4_epi32, _mm512_setzero_si512,
        _mm512_shuffle_epi8, _mm512_storeu_si512, _mm512_xor_si512,
    };

    use super::aesni::RoundKeys;

    /// Registers of four blocks encrypted together. Six took 0.2 to 2.5 % less time than four (as
    /// MAYO-C's loop has) for `P1 ‖ P2` and eight 0.5 to 1.7 % more than six, on an AMD EPYC 9B14
    /// (Zen 4) for MAYO_1, 2, 3 and 5 (2026-12-13).
    const REGS: usize = 6;

    // the tail of `fill` names the counts of one to five registers and takes `REGS` for the
    // rest, which holds only for six: another value needs other arms there
    const _: () = assert!(REGS == 6);

    /// The counters of the blocks of a register, one a lane, kept and counted in a register.
    struct Counters {
        next: __m512i,
        /// The bytes of each word reversed: the counter, in the last word of a lane, big-endian.
        swap: __m512i,
        four: __m512i,
    }

    impl Counters {
        /// The counters of the blocks `i` to `i + 3`.
        #[target_feature(enable = "aes,avx2,vaes,avx512f,avx512bw")]
        #[inline]
        fn new(i: u32) -> Self {
            // the caller keeps the counter below 2³², and the lanes count on from it as `u32`
            let lane = |d: u32| i.wrapping_add(d) as i32;
            Self {
                next: _mm512_set_epi32(
                    lane(3),
                    0,
                    0,
                    0,
                    lane(2),
                    0,
                    0,
                    0,
                    lane(1),
                    0,
                    0,
                    0,
                    lane(0),
                    0,
                    0,
                    0,
                ),
                swap: _mm512_set4_epi32(0x0c0d_0e0f, 0x0809_0a0b, 0x0405_0607, 0x0001_0203),
                four: _mm512_set4_epi32(4, 0, 0, 0),
            }
        }
    }

    /// The blocks `next, next + 1, …` of the stream into the `len` bytes at `out`, as
    /// `vaes::fill`.
    ///
    /// # Safety
    /// The processor has AES-NI, AVX2, VAES and AVX-512 F and BW, and `out` is valid for writes of
    /// `len` bytes, which need not be initialized.
    #[target_feature(enable = "aes,avx2,vaes,avx512f,avx512bw")]
    pub(super) unsafe fn fill(
        keys: &RoundKeys,
        iv: &[u8; 16],
        next: usize,
        out: *mut u8,
        len: usize,
    ) {
        let k: [__m512i; 11] = core::array::from_fn(|r| _mm512_broadcast_i32x4(keys[r]));
        // SAFETY: `iv` is sixteen bytes.
        let iv128 = unsafe { _mm_loadu_si128(iv.as_ptr().cast()) };
        // the IV XORed with the first round key: the counter block and the key fold into one
        let iv_k0 = _mm512_xor_si512(_mm512_broadcast_i32x4(iv128), k[0]);
        let mut counters = Counters::new(next as u32);
        let mut at = 0;
        while at + 64 * REGS <= len {
            let blocks = group::<REGS>(&k, iv_k0, &mut counters);
            for (j, b) in blocks.into_iter().enumerate() {
                // SAFETY: `at + 64 j + 64 ≤ len`, inside the caller's buffer.
                unsafe { _mm512_storeu_si512(out.add(at + 64 * j).cast(), b) };
            }
            at += 64 * REGS;
        }
        // the rest in as many registers as it needs, each in flight with the others: one
        // register's rounds take about the time of a whole group
        let (out, rest) = (out.wrapping_add(at), len - at);
        // SAFETY: the rest of the caller's buffer, `rest < 64 · REGS` bytes.
        unsafe {
            match rest.div_ceil(64) {
                0 => {}
                1 => tail::<1>(&k, iv_k0, &mut counters, out, rest),
                2 => tail::<2>(&k, iv_k0, &mut counters, out, rest),
                3 => tail::<3>(&k, iv_k0, &mut counters, out, rest),
                4 => tail::<4>(&k, iv_k0, &mut counters, out, rest),
                5 => tail::<5>(&k, iv_k0, &mut counters, out, rest),
                _ => tail::<REGS>(&k, iv_k0, &mut counters, out, rest),
            }
        }
    }

    /// The `4 · N` blocks of the stream that `counters` count from, `iv_k0` the IV XORed with the
    /// first round key.
    #[target_feature(enable = "aes,avx2,vaes,avx512f,avx512bw")]
    #[inline]
    fn group<const N: usize>(
        k: &[__m512i; 11],
        iv_k0: __m512i,
        counters: &mut Counters,
    ) -> [__m512i; N] {
        let mut blocks = [_mm512_setzero_si512(); N];
        for b in &mut blocks {
            *b = _mm512_xor_si512(_mm512_shuffle_epi8(counters.next, counters.swap), iv_k0);
            counters.next = _mm512_add_epi32(counters.next, counters.four);
        }
        for &key in &k[1..10] {
            for b in &mut blocks {
                *b = _mm512_aesenc_epi128(*b, key);
            }
        }
        for b in &mut blocks {
            *b = _mm512_aesenclast_epi128(*b, k[10]);
        }
        blocks
    }

    /// The last `len` bytes of the stream, `N = ⌈len / 64⌉` registers: the whole ones stored, the
    /// last one through a copy if it is cut.
    ///
    /// # Safety
    /// As [`fill`], `out` valid for writes of `len` bytes, `64 (N − 1) < len ≤ 64 N`.
    #[target_feature(enable = "aes,avx2,vaes,avx512f,avx512bw")]
    #[inline]
    unsafe fn tail<const N: usize>(
        k: &[__m512i; 11],
        iv_k0: __m512i,
        counters: &mut Counters,
        out: *mut u8,
        len: usize,
    ) {
        let blocks = group::<N>(k, iv_k0, counters);
        for (j, b) in blocks.into_iter().enumerate() {
            let at = 64 * j;
            if at + 64 <= len {
                // SAFETY: `at + 64 ≤ len`, inside the caller's buffer.
                unsafe { _mm512_storeu_si512(out.add(at).cast(), b) };
            } else {
                let mut bytes = [0u8; 64];
                // SAFETY: `bytes` is 64 bytes, and `len - at < 64` bytes are left at `out + at`.
                unsafe {
                    _mm512_storeu_si512(bytes.as_mut_ptr().cast(), b);
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.add(at), len - at);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stream is AES-128 of the blocks `iv ⊕ i`, checked against single encryptions, for a
    /// zero IV and for an IV whose last word would carry under addition.
    #[test]
    fn stream_is_aes_of_the_iv_xor_the_counter() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let cipher = Aes128::new(&Array::from(key));
        let mut iv = [0u8; 16];
        iv[15] = 0xff;
        iv[3] = 0x5a;
        for iv in [[0u8; 16], iv] {
            let mut out = vec![0u8; 16 * 5 + 7];
            aes128_ctr(&key, &iv, &mut out);
            for i in 0..6usize {
                let mut block = Array::from(iv);
                block[15] ^= i as u8;
                cipher.encrypt_block(&mut block);
                let end = (16 * (i + 1)).min(out.len());
                assert_eq!(&out[16 * i..end], &block[..end - 16 * i], "block {i}");
            }
            // prefixes of the stream are the stream of a shorter request
            let mut short = vec![0u8; 21];
            aes128_ctr(&key, &iv, &mut short);
            assert_eq!(short, out[..21]);
            // and the pieces of a stream read in parts are the stream
            let mut ctr = Ctr::new(&key, &iv);
            let mut parts = vec![0u8; out.len()];
            let (first, rest) = parts.split_at_mut(32);
            let (second, last) = rest.split_at_mut(48);
            ctr.fill(first);
            ctr.fill(second);
            ctr.fill(last);
            assert_eq!(parts, out);
        }
    }

    /// Every backend gives the stream of the `aes` crate, for lengths around the groups of
    /// blocks, IVs whose last word would carry under addition, and streams read in pieces.
    #[test]
    fn backends_agree() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut byte = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        for round in 0..40 {
            let key: [u8; 16] = core::array::from_fn(|_| byte());
            let mut iv: [u8; 16] = core::array::from_fn(|_| byte());
            if round % 4 == 0 {
                iv[12..].fill(0xff);
            }
            if round % 4 == 1 {
                iv = [0; 16];
            }
            // around the groups of eight blocks of AES-NI, of fourteen of VAES and of twenty-four
            // of VAES on 512-bit registers
            for len in [
                0, 1, 15, 16, 17, 127, 128, 129, 223, 224, 225, 255, 256, 257, 383, 384, 385, 447,
                448, 449, 511, 512, 513, 607, 608, 609, 640, 767, 768, 769, 864, 1000, 1151, 1152,
                1153, 1504,
            ] {
                let mut expected = vec![0u8; len];
                Ctr::with_crate(&key, &iv).fill(&mut expected);
                let mut got = vec![0u8; len];
                Ctr::new(&key, &iv).fill(&mut got);
                assert_eq!(got, expected, "round {round}, length {len}");
                // each backend of x86-64 the processor has, whichever `new` chose
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                for ctr in [
                    Ctr::with_aesni(&key, &iv),
                    Ctr::with_vaes(&key, &iv),
                    Ctr::with_vaes512(&key, &iv),
                ]
                .into_iter()
                .flatten()
                {
                    let mut ctr = ctr;
                    let mut got = vec![0u8; len];
                    let (first, rest) = got.split_at_mut(len.min(16 * 3));
                    ctr.fill(first);
                    ctr.fill(rest);
                    assert_eq!(got, expected, "round {round}, length {len}, x86 backend");
                }
                // in pieces of whole blocks, then the rest
                let mut parts = vec![0u8; len];
                let mut ctr = Ctr::new(&key, &iv);
                let mut at = 0;
                for piece in [16 * 9, 16, 16 * 3] {
                    if at + piece <= len {
                        ctr.fill(&mut parts[at..at + piece]);
                        at += piece;
                    }
                }
                ctr.fill(&mut parts[at..]);
                assert_eq!(parts, expected, "round {round}, length {len}, in pieces");
            }
        }
    }

    /// The limbs written in place are the stream's bytes, eight a limb in little-endian order,
    /// also when they follow pieces of bytes and end in a partial block.
    #[test]
    fn limbs_are_the_stream() {
        let key: [u8; 16] = core::array::from_fn(|i| (7 * i + 3) as u8);
        let mut iv = [0u8; 16];
        iv[12..].fill(0xff);
        for iv in [[0u8; 16], iv] {
            for (first, count) in [(0, 1), (0, 2), (16, 5), (32, 16), (0, 17), (128, 41)] {
                let mut expected = vec![0u8; first + 8 * count];
                Ctr::new(&key, &iv).fill(&mut expected);
                let mut ctr = Ctr::new(&key, &iv);
                let mut head = vec![0u8; first];
                ctr.fill(&mut head);
                let mut limbs = vec![0x5a5a_5a5a_5a5a_5a5au64; 3];
                ctr.fill_limbs(&mut limbs, count);
                assert_eq!(head, expected[..first]);
                assert_eq!(&limbs[..3], &[0x5a5a_5a5a_5a5a_5a5a; 3]);
                let got: Vec<u8> = limbs[3..].iter().flat_map(|l| l.to_le_bytes()).collect();
                assert_eq!(got, expected[first..], "after {first} bytes, {count} limbs");
                // the crate's backend gives the same limbs
                let mut ctr = Ctr::with_crate(&key, &iv);
                let mut head = vec![0u8; first];
                ctr.fill(&mut head);
                let mut crate_limbs = vec![0x5a5a_5a5a_5a5a_5a5au64; 3];
                ctr.fill_limbs(&mut crate_limbs, count);
                assert_eq!(crate_limbs, limbs);
            }
        }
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
