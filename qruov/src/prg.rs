//! The pseudorandom generators of section 4.8 and the hashes of the scheme.
//!
//! `PRG_pk` expands the public seed into P1 and P2, stream `2i` for the P1 of equation i and
//! `2i + 1` for its P2 (counting from 0). The AES option is AES-128 in counter mode under the
//! seed, block j of stream i being the encryption of `BE64(i) ‖ BE64(j)` (OpenSSL's counter mode
//! from the nonce `BE64(i) ‖ 0` in the package's `prim.c`). The SHAKE option is
//! `SHAKE128(seed ‖ BE16(i))`. Everything that passes through `PRG_pk` is public, so its AES
//! backend need not be constant time.
//!
//! On little-endian AArch64 processors with the AES instructions, and on x86-64 processors with
//! AES-NI, the stream comes from the instructions directly (`armv8`, `aesni`, after
//! quadric-uov's), eight blocks in flight, sixteen with VAES. Elsewhere the `aes` crate serves.
//!
//! The rest is SHAKE256: `PRG_sk(seed_sk, i) = SHAKE256(seed_sk ‖ BE16(i))` for S' (i = 0) and the
//! public seed (i = 1), the message representative `µ = SHAKE256(seed_pk ‖ M)` of 64 bytes, the
//! hash `SHAKE256(µ ‖ ρ)` of a salt, and the package's expansion of the three random seeds of
//! signing: the vinegar variables from `SHAKE256(seed_y)`, the salts as consecutive pieces of
//! `SHAKE256(seed_r)`, the free variables from `SHAKE256(seed_sol)`.

use core::mem::MaybeUninit;

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16},
};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::params::{Params, Prg, SEED_PK_BYTES};

/// `PRG_pk` of a public seed. The round keys of the AES option outweigh the seed of the SHAKE
/// option, which is fine for the one value an operation makes.
#[allow(clippy::large_enum_variant)]
pub(crate) enum PublicPrg {
    Aes(Backend),
    Shake([u8; SEED_PK_BYTES]),
}

impl PublicPrg {
    pub(crate) fn new(params: &Params, seed_pk: &[u8; SEED_PK_BYTES]) -> Self {
        match params.prg() {
            Prg::Aes128 => PublicPrg::Aes(Backend::new(seed_pk)),
            Prg::Shake128 => PublicPrg::Shake(*seed_pk),
        }
    }

    /// The first `out.len()` bytes of stream `index`.
    pub(crate) fn fill(&self, index: u16, out: &mut [u8]) {
        match self {
            PublicPrg::Aes(backend) => backend.stream(index, out),
            PublicPrg::Shake(seed) => crate::keccak::one(seed, index, out),
        }
    }

    /// The seed of the SHAKE option, whose streams [`crate::keccak::streams`] computes several at
    /// a time.
    pub(crate) fn shake_seed(&self) -> Option<&[u8; SEED_PK_BYTES]> {
        match self {
            PublicPrg::Aes(_) => None,
            PublicPrg::Shake(seed) => Some(seed),
        }
    }
}

/// Where the blocks of the AES option are encrypted.
pub(crate) enum Backend {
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
    /// The `aes` crate.
    Crate(Aes128),
}

impl Backend {
    /// The round keys of `key` for the AES instructions where the processor has them, never with
    /// `--cfg quadric_qruov_backend="portable"`.
    fn new(key: &[u8; 16]) -> Self {
        if cfg!(quadric_qruov_backend = "portable") {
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
            if has_x86_feature!("vaes") && has_x86_feature!("avx2") {
                return Backend::Vaes(keys);
            }
            return Backend::AesNi(keys);
        }
        Backend::Crate(Aes128::new(&Array::from(*key)))
    }

    /// The first `out.len()` bytes of stream `index`.
    fn stream(&self, index: u16, out: &mut [u8]) {
        // SAFETY: `blocks` writes only initialized bytes, so `out` stays initialized.
        let out = unsafe { &mut *(core::ptr::from_mut(out) as *mut [MaybeUninit<u8>]) };
        let (whole, tail) = out.split_at_mut(out.len() / 16 * 16);
        self.blocks(u32::from(index), 0, whole);
        if !tail.is_empty() {
            let mut block = [MaybeUninit::uninit(); 16];
            self.blocks(u32::from(index), whole.len() / 16, &mut block);
            tail.copy_from_slice(&block[..tail.len()]);
        }
    }

    /// The blocks `first, first + 1, …` of stream `index` into `out`, a whole number of blocks.
    fn blocks(&self, index: u32, first: usize, out: &mut [MaybeUninit<u8>]) {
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
                armv8::blocks(
                    keys,
                    index,
                    first as u32,
                    out.as_mut_ptr().cast(),
                    out.len() / 16,
                );
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::AesNi` is made only where the processor has AES-NI, and `out` is
            // valid for writes of `out.len()` bytes.
            Backend::AesNi(keys) => unsafe {
                aesni::blocks(
                    keys,
                    index,
                    first as u32,
                    out.as_mut_ptr().cast(),
                    out.len() / 16,
                );
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::Vaes` is made only where the processor has AES-NI, VAES and
            // AVX2, and `out` is valid for writes of `out.len()` bytes.
            Backend::Vaes(keys) => unsafe {
                aesni::blocks_vaes(
                    keys,
                    index,
                    first as u32,
                    out.as_mut_ptr().cast(),
                    out.len() / 16,
                );
            },
            Backend::Crate(cipher) => {
                // the counter blocks first, which initializes every byte
                for (i, chunk) in out.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                    for (dst, &byte) in chunk.iter_mut().zip(counter_block(index, first + i).iter())
                    {
                        dst.write(byte);
                    }
                }
                // SAFETY: every byte of `out` was just written.
                let out = unsafe { &mut *(core::ptr::from_mut(out) as *mut [u8]) };
                cipher.encrypt_blocks(Array::<u8, U16>::slice_as_chunks_mut(out).0);
            }
        }
    }
}

/// The input block of stream `index` and block `i`: `BE64(index) ‖ BE64(i)`.
fn counter_block(index: u32, i: usize) -> Array<u8, U16> {
    let mut block = Array::default();
    block[..8].copy_from_slice(&u64::from(index).to_be_bytes());
    block[8..].copy_from_slice(&(i as u64).to_be_bytes());
    block
}

/// `SHAKE256` of the concatenation of `parts`, `out.len()` bytes.
pub(crate) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().read(out);
}

/// The reader of `SHAKE256(seed)`, for the salts.
pub(crate) fn shake256_reader(seed: &[u8]) -> impl XofReader {
    let mut h = Shake256::default();
    h.update(seed);
    h.finalize_xof()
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

    /// The counter block of stream `index` and block `i`: `BE64(index) ‖ BE64(i)`, so
    /// big-endian `index` in bytes 4 to 7 and `i` in bytes 12 to 15.
    #[target_feature(enable = "aes")]
    #[inline]
    fn counter_block(index: u32, i: u32) -> uint8x16_t {
        vreinterpretq_u8_u32(vsetq_lane_u32::<3>(
            i.swap_bytes(),
            vsetq_lane_u32::<1>(index.swap_bytes(), vdupq_n_u32(0)),
        ))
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

    /// The `count` blocks `first, first + 1, …` of stream `index` into the `16 · count` bytes at
    /// `out`. The caller checks that the counter stays below 2³².
    ///
    /// # Safety
    /// The processor has the AES instructions, and `out` is valid for writes of `16 · count`
    /// bytes, which need not be initialized (they are written, never read).
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn blocks(
        keys: &RoundKeys,
        index: u32,
        first: u32,
        out: *mut u8,
        count: usize,
    ) {
        let mut i = first;
        let mut at = 0;
        while at + LANES <= count {
            let mut blocks = [vdupq_n_u8(0); LANES];
            for (j, b) in (0u32..).zip(blocks.iter_mut()) {
                *b = counter_block(index, i + j);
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
            let mut block = [counter_block(index, i)];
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
        _mm_loadu_si128, _mm_set_epi32, _mm_setzero_si128, _mm_shuffle_epi32, _mm_slli_si128,
        _mm_storeu_si128, _mm_xor_si128, _mm256_aesenc_epi128, _mm256_aesenclast_epi128,
        _mm256_broadcastsi128_si256, _mm256_set_epi32, _mm256_setzero_si256, _mm256_storeu_si256,
        _mm256_xor_si256,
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

    /// The counter block of stream `index` and block `i`, as `armv8::counter_block`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn counter_block(index: u32, i: u32) -> __m128i {
        _mm_set_epi32(i.swap_bytes() as i32, 0, index.swap_bytes() as i32, 0)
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

    /// The `count` blocks `first, first + 1, …` of stream `index` into the `16 · count` bytes at
    /// `out`, as `armv8::blocks`.
    ///
    /// # Safety
    /// The processor has AES-NI, and `out` is valid for writes of `16 · count` bytes, which need
    /// not be initialized.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn blocks(
        keys: &RoundKeys,
        index: u32,
        first: u32,
        out: *mut u8,
        count: usize,
    ) {
        let mut i = first;
        let mut at = 0;
        while at + LANES <= count {
            let mut blocks = [_mm_setzero_si128(); LANES];
            for (j, b) in (0u32..).zip(blocks.iter_mut()) {
                *b = counter_block(index, i + j);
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
            let mut block = [counter_block(index, i)];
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
    pub(super) unsafe fn blocks_vaes(
        keys: &RoundKeys,
        index: u32,
        first: u32,
        out: *mut u8,
        count: usize,
    ) {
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
                let nonce = index.swap_bytes() as i32;
                *p = _mm256_xor_si256(
                    _mm256_set_epi32(high, 0, nonce, 0, low, 0, nonce, 0),
                    wide[0],
                );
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
        unsafe { blocks(keys, index, i, out.add(16 * at), count - at) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stream of the `aes` crate, block by block.
    fn reference(key: &[u8; 16], index: u32, len: usize) -> Vec<u8> {
        let cipher = Aes128::new(&Array::from(*key));
        let mut out = Vec::with_capacity(len + 16);
        for i in 0..len.div_ceil(16) {
            let mut block = counter_block(index, i);
            cipher.encrypt_block(&mut block);
            out.extend_from_slice(&block);
        }
        out.truncate(len);
        out
    }

    /// Every backend gives the stream block by block, for lengths around the groups of eight and
    /// sixteen blocks and for several streams.
    #[test]
    fn backends_agree() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..16 {
            let key: [u8; 16] = core::array::from_fn(|_| next() as u8);
            #[allow(unused_mut)] // pushed to on x86-64 only
            let mut backends = vec![
                Backend::new(&key),
                Backend::Crate(Aes128::new(&Array::from(key))),
            ];
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            if let Backend::Vaes(keys) = backends[0] {
                backends.push(Backend::AesNi(keys));
            }
            for index in [0u16, 1, 2, 107, 379, 0xffff] {
                let expected = reference(&key, u32::from(index), 1000);
                for len in [0, 1, 15, 16, 17, 127, 128, 129, 255, 256, 257, 1000] {
                    for backend in &backends {
                        let mut got = vec![0u8; len];
                        backend.stream(index, &mut got);
                        assert_eq!(
                            got,
                            expected[..len],
                            "round {round}, index {index}, length {len}"
                        );
                    }
                }
            }
        }
    }

    /// FIPS 197, Appendix C.1, through the counter block of stream 0x0011223344556677 (outside
    /// the range of the scheme, which only uses 16-bit streams) and block 0x8899aabbccddeeff.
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
        // the layout of the counter block
        let b = counter_block(0x0102, 0x0304);
        assert_eq!(
            b.as_slice(),
            &[0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 3, 4]
        );
    }
}
