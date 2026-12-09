//! The block cipher Enc of the specification (section 2.5.6, Table 5): AES-128 for λ = 128,
//! Rijndael-256-256 for λ = 256, and for λ = 192 Rijndael-256-256 with the key and the plaintext
//! padded by 64 zero bits and the ciphertext truncated to 192 bits.
//!
//! The plaintexts are secret (the seeds of the GGM trees), so the encryption never reads a table
//! at an address that depends on them. It runs on the AES instructions where the processor has
//! them: `AESE` and `AESMC` on AArch64 (data-independent-time instructions, DDI 0487 M.d,
//! C7.2.8 and C7.2.10), AES-NI on x86-64. Rijndael-256 runs on them as two 128-bit halves, a
//! fixed byte permutation before each round turning the AES `ShiftRows` of the halves into the
//! row shifts of Rijndael-256 (the package's `rijndael_arm_aes.c`, `rijndael_aes_ni.c`).
//! Elsewhere, and with `--cfg quadric_mqom_backend="portable"`, the encryption is bitsliced: the
//! "ct64" representation of BearSSL (Thomas Pornin), in the version of the package's
//! `rijndael/rijndael_ct64_enc.h`, which holds four AES blocks or two Rijndael-256 blocks in
//! eight 64-bit words and computes the S-box with the circuit of Boyar and Peralta. Every key is
//! public (spec, section 3.4.3: "all the key schedules in MQOM only deal with public data"), so
//! the key schedule reads the S-box table.

/// The S-box of Rijndael, for the key schedule only (public keys).
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// The round constants of the key schedule.
const RCON: [u8; 15] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
];

/// The largest number of round-key words, Rijndael-256-256 (15 rounds keys of 8 words).
const MAX_SKEY: usize = 15 * 8;

/// The round-key words of a key (FIPS 197, section 5.2, for blocks of `nb` words), little
/// endian, the λ = 192 key padded with zero bits. Public keys only: `SubWord` reads the table.
fn key_words(key: &[u8]) -> ([u32; MAX_SKEY], usize, usize) {
    let mut w = [0u32; MAX_SKEY];
    let (nb, rounds) = key_words_into(key, &mut w);
    (w, nb, rounds)
}

/// [`key_words`] into `w`, without a copy of the array: the words, block length and rounds.
#[inline]
fn key_words_into(key: &[u8], w: &mut [u32; MAX_SKEY]) -> (usize, usize) {
    match key.len() {
        16 => expand::<4, 4, 10>(key, w),
        24 | 32 => expand::<8, 8, 14>(key, w),
        lambda => panic!("a key of {lambda} bytes"),
    }
}

/// The key expansions of `L` keys at once, word by word, so that their serial chains (each word
/// depends on the one before) run side by side: `w[l]` gets the words of `keys[l]`, for the
/// first `count` keys.
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline]
fn key_words_lanes<const L: usize>(
    keys: &[u8],
    lambda: usize,
    count: usize,
    w: &mut [[u32; MAX_SKEY]; L],
) {
    match lambda {
        16 => expand_lanes::<4, 4, 10, L>(keys, lambda, count, w),
        24 | 32 => expand_lanes::<8, 8, 14, L>(keys, lambda, count, w),
        _ => panic!("a key of {lambda} bytes"),
    }
}

/// [`expand`] for `L` keys in lockstep.
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
#[inline]
fn expand_lanes<const NK: usize, const NB: usize, const ROUNDS: usize, const L: usize>(
    keys: &[u8],
    lambda: usize,
    count: usize,
    w: &mut [[u32; MAX_SKEY]; L],
) {
    for (l, wl) in w.iter_mut().enumerate() {
        for (i, word) in wl.iter_mut().take(NK).enumerate() {
            *word = if l < count && 4 * i < lambda {
                let at = l * lambda + 4 * i;
                u32::from_le_bytes(keys[at..at + 4].try_into().expect("four bytes"))
            } else {
                0
            };
        }
    }
    let total = NB * (ROUNDS + 1);
    for i in (NK..total).step_by(NK) {
        for wl in w.iter_mut() {
            wl[i] = wl[i - NK] ^ sub_word(wl[i - 1].rotate_right(8)) ^ u32::from(RCON[i / NK]);
        }
        for j in 1..NK {
            if i + j >= total {
                break;
            }
            for wl in w.iter_mut() {
                let temp = if NK > 6 && j == 4 {
                    sub_word(wl[i + j - 1])
                } else {
                    wl[i + j - 1]
                };
                wl[i + j] = wl[i + j - NK] ^ temp;
            }
        }
    }
}

/// The key expansion for `NK` key words, blocks of `NB` words and `ROUNDS` rounds, constants so
/// that the positions of `SubWord` need no division (one schedule per node of the big tree).
#[inline]
fn expand<const NK: usize, const NB: usize, const ROUNDS: usize>(
    key: &[u8],
    w: &mut [u32; MAX_SKEY],
) -> (usize, usize) {
    for (i, word) in w.iter_mut().take(NK).enumerate() {
        // the λ = 192 key padded with zero bits
        *word = if 4 * i < key.len() {
            u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().expect("four bytes"))
        } else {
            0
        };
    }
    for i in (NK..NB * (ROUNDS + 1)).step_by(NK) {
        // the first word of each group of NK, then the rest
        w[i] = w[i - NK] ^ sub_word(w[i - 1].rotate_right(8)) ^ u32::from(RCON[i / NK]);
        for j in 1..NK {
            if i + j >= NB * (ROUNDS + 1) {
                break;
            }
            let temp = if NK > 6 && j == 4 {
                sub_word(w[i + j - 1])
            } else {
                w[i + j - 1]
            };
            w[i + j] = w[i + j - NK] ^ temp;
        }
    }
    (NB, ROUNDS)
}

/// A key of Enc, scheduled for the backend of this processor.
#[derive(Clone)]
pub(crate) struct Cipher {
    /// λ in bytes: the length of a key, a plaintext and a ciphertext of Enc.
    lambda: usize,
    imp: Imp,
}

/// One variant serves a process (the backend of its processor), so the sizes of the others do
/// not matter, and boxing would allocate for every key.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum Imp {
    Bitsliced(Bitsliced),
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Armv8(armv8::Keys),
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    AesNi(aesni::Keys),
}

/// Whether the AES instructions serve: never with `--cfg quadric_mqom_backend="portable"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    Bitsliced,
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Armv8,
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    AesNi,
}

impl Backend {
    /// The backend of this processor (the standard library caches the detection).
    #[inline]
    pub(crate) fn detect() -> Self {
        if cfg!(quadric_mqom_backend = "portable") {
            return Self::Bitsliced;
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if has_aarch64_feature!("aes") {
            return Self::Armv8;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if has_x86_feature!("aes") && has_x86_feature!("ssse3") {
            return Self::AesNi;
        }
        Self::Bitsliced
    }

    /// Every backend of this processor, for the tests.
    #[cfg(test)]
    pub(crate) fn all() -> alloc::vec::Vec<Self> {
        let mut all = alloc::vec![Self::Bitsliced];
        if Self::detect() != Self::Bitsliced {
            all.push(Self::detect());
        }
        all
    }
}

impl Cipher {
    /// Schedules `key`, of λ = 16, 24 or 32 bytes, for the backend of this processor.
    pub(crate) fn new(key: &[u8]) -> Self {
        Self::with_backend(Backend::detect(), key)
    }

    /// Schedules `key` for `backend`, which the processor has.
    pub(crate) fn with_backend(backend: Backend, key: &[u8]) -> Self {
        let (w, nb, rounds) = key_words(key);
        let words = &w[..nb * (rounds + 1)];
        let imp = match backend {
            Backend::Bitsliced => Imp::Bitsliced(Bitsliced::new(words, nb, rounds)),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            // SAFETY: `Backend::Armv8` is detected only where the processor has the AES
            // instructions.
            Backend::Armv8 => Imp::Armv8(unsafe { armv8::Keys::new(words, nb == 8) }),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: `Backend::AesNi` is detected only where the processor has AES-NI and SSSE3.
            Backend::AesNi => Imp::AesNi(unsafe { aesni::Keys::new(words, nb == 8) }),
        };
        Self {
            lambda: key.len(),
            imp,
        }
    }

    /// λ in bytes.
    pub(crate) fn lambda(&self) -> usize {
        self.lambda
    }

    /// How many blocks to encrypt together under this key: a bitsliced state's (four AES or two
    /// Rijndael-256 blocks), or on the AES instructions enough to keep them busy (32 AES or 16
    /// Rijndael-256 blocks, four groups in flight).
    pub(crate) fn batch(&self) -> usize {
        let wide = self.lambda != 16;
        match self.imp {
            Imp::Bitsliced(_) => {
                if wide {
                    2
                } else {
                    4
                }
            }
            #[allow(unreachable_patterns)]
            _ => {
                if wide {
                    16
                } else {
                    32
                }
            }
        }
    }

    /// Encrypts in place every λ-byte block of `data`, whose length is a multiple of λ.
    pub(crate) fn encrypt_blocks(&self, data: &mut [u8]) {
        let lambda = self.lambda;
        assert_eq!(data.len() % lambda, 0, "whole blocks");
        match &self.imp {
            Imp::Bitsliced(b) => b.encrypt_blocks(lambda, data),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            // SAFETY: the keys exist only where the processor has the AES instructions.
            Imp::Armv8(keys) => unsafe { armv8::encrypt(keys, lambda, data) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the keys exist only where the processor has AES-NI and SSSE3.
            Imp::AesNi(keys) => unsafe { aesni::encrypt(keys, lambda, data) },
        }
    }
}

/// Encrypts block `i` of `data` under key `i` of `keys` (λ bytes each), for every `i`: the
/// derivations of the big tree, one key per node. Up to eight blocks of different keys are in
/// flight together on the AES instructions, and up to four AES or two Rijndael-256 keys share a
/// bitsliced state, without a [`Cipher`] per key.
pub(crate) fn encrypt_each(lambda: usize, keys: &[u8], data: &mut [u8]) {
    assert_eq!(keys.len(), data.len());
    assert_eq!(data.len() % lambda, 0, "whole blocks");
    match Backend::detect() {
        Backend::Bitsliced => {
            let per_state = if lambda == 16 { 4 } else { 2 };
            for (k, d) in keys
                .chunks(per_state * lambda)
                .zip(data.chunks_mut(per_state * lambda))
            {
                Bitsliced::with_keys(k, lambda).encrypt_group(lambda, d);
            }
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        // SAFETY: `Backend::Armv8` is detected only where the processor has the AES instructions.
        Backend::Armv8 => unsafe { armv8::encrypt_each(lambda, keys, data) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: `Backend::AesNi` is detected only where the processor has AES-NI and SSSE3.
        Backend::AesNi => unsafe { aesni::encrypt_each(lambda, keys, data) },
    }
}

/// A key bitsliced into every lane of the "ct64" representation.
#[derive(Clone)]
struct Bitsliced {
    /// The bitsliced round keys, eight words per round.
    skey: [u64; MAX_SKEY],
    /// 10 for AES-128, 14 for Rijndael-256-256.
    rounds: usize,
    /// Rijndael-256-256 (two blocks per bitsliced state) rather than AES-128 (four).
    wide: bool,
}

impl Bitsliced {
    /// The round keys of `words` (`nb` words a round), the key copied into every lane.
    fn new(words: &[u32], nb: usize, rounds: usize) -> Self {
        let mut skey = [0u64; MAX_SKEY];
        for round in 0..=rounds {
            let q = &mut skey[8 * round..8 * round + 8];
            let rk = &words[nb * round..nb * round + nb];
            let mut state = [0u64; 8];
            if nb == 8 {
                let words = rijndael_interleave_in(rk.try_into().expect("eight words"));
                (state[0], state[4]) = interleave_in(&words[..4]);
                (state[2], state[6]) = interleave_in(&words[4..]);
                // the second block's lanes hold the same key
                (state[1], state[5]) = (state[0], state[4]);
                (state[3], state[7]) = (state[2], state[6]);
            } else {
                let (a, b) = interleave_in(rk);
                for lane in 0..4 {
                    state[lane] = a;
                    state[lane + 4] = b;
                }
            }
            ortho(&mut state);
            q.copy_from_slice(&state);
        }
        Self {
            skey,
            rounds,
            wide: nb == 8,
        }
    }

    /// The round keys of up to four AES keys or two Rijndael-256 keys, one per block lane, in
    /// the order of the blocks of [`Self::encrypt_group`] (unused lanes get zero keys).
    fn with_keys(keys: &[u8], lambda: usize) -> Self {
        let count = keys.len() / lambda;
        let mut words = [[0u32; MAX_SKEY]; 4];
        let (mut nb, mut rounds) = (4, 10);
        for (w, key) in words.iter_mut().zip(keys.chunks(lambda)) {
            (*w, nb, rounds) = key_words(key);
        }
        let wide = nb == 8;
        let mut skey = [0u64; MAX_SKEY];
        for round in 0..=rounds {
            let mut state = [0u64; 8];
            for (b, w) in words.iter().enumerate().take(count) {
                let rk = &w[nb * round..nb * round + nb];
                if wide {
                    let words = rijndael_interleave_in(rk.try_into().expect("eight words"));
                    (state[b], state[b + 4]) = interleave_in(&words[..4]);
                    (state[b + 2], state[b + 6]) = interleave_in(&words[4..]);
                } else {
                    (state[b], state[b + 4]) = interleave_in(rk);
                }
            }
            ortho(&mut state);
            skey[8 * round..8 * round + 8].copy_from_slice(&state);
        }
        Self { skey, rounds, wide }
    }

    /// Encrypts in place every λ-byte block of `data`.
    fn encrypt_blocks(&self, lambda: usize, data: &mut [u8]) {
        let per_state = if self.wide { 2 } else { 4 };
        for group in data.chunks_mut(per_state * lambda) {
            self.encrypt_group(lambda, group);
        }
    }

    /// One bitsliced state: up to four AES blocks or two Rijndael-256 blocks of `group`.
    fn encrypt_group(&self, lambda: usize, group: &mut [u8]) {
        let blocks = group.len() / lambda;
        let mut q = [0u64; 8];
        if self.wide {
            for b in 0..blocks {
                let mut w = [0u32; 8];
                for (i, word) in w.iter_mut().enumerate() {
                    // the λ = 192 plaintext padded with zero bits
                    if 4 * i < lambda {
                        let src = &group[b * lambda + 4 * i..b * lambda + 4 * i + 4];
                        *word = u32::from_le_bytes(src.try_into().expect("four bytes"));
                    }
                }
                let w = rijndael_interleave_in(&w);
                (q[b], q[b + 4]) = interleave_in(&w[..4]);
                (q[b + 2], q[b + 6]) = interleave_in(&w[4..]);
            }
        } else {
            for b in 0..blocks {
                let mut w = [0u32; 4];
                for (i, word) in w.iter_mut().enumerate() {
                    let src = &group[b * 16 + 4 * i..b * 16 + 4 * i + 4];
                    *word = u32::from_le_bytes(src.try_into().expect("four bytes"));
                }
                (q[b], q[b + 4]) = interleave_in(&w);
            }
        }
        ortho(&mut q);
        self.rounds(&mut q);
        ortho(&mut q);
        if self.wide {
            for b in 0..blocks {
                let mut w = [0u32; 8];
                w[..4].copy_from_slice(&interleave_out(q[b], q[b + 4]));
                w[4..].copy_from_slice(&interleave_out(q[b + 2], q[b + 6]));
                let w = rijndael_interleave_out(&w);
                for (i, word) in w.iter().enumerate() {
                    if 4 * i < lambda {
                        group[b * lambda + 4 * i..b * lambda + 4 * i + 4]
                            .copy_from_slice(&word.to_le_bytes());
                    }
                }
            }
        } else {
            for b in 0..blocks {
                let w = interleave_out(q[b], q[b + 4]);
                for (i, word) in w.iter().enumerate() {
                    group[b * 16 + 4 * i..b * 16 + 4 * i + 4].copy_from_slice(&word.to_le_bytes());
                }
            }
        }
        // the state held the plaintexts: wipe it
        side_channel_toolkit::wipe::wipe(bytes_of_mut(&mut q));
    }

    /// The rounds on a bitsliced state.
    fn rounds(&self, q: &mut [u64; 8]) {
        add_round_key(q, &self.skey[..8]);
        for round in 1..self.rounds {
            sbox(q);
            shift_rows(q, self.wide);
            mix_columns(q);
            add_round_key(q, &self.skey[8 * round..8 * round + 8]);
        }
        sbox(q);
        shift_rows(q, self.wide);
        add_round_key(q, &self.skey[8 * self.rounds..8 * self.rounds + 8]);
    }
}

/// The bytes of a bitsliced state, for its wiping.
fn bytes_of_mut(q: &mut [u64; 8]) -> &mut [u8] {
    // SAFETY: `[u64; 8]` is 64 initialized bytes without padding, and `u8` has no invalid value
    unsafe { core::slice::from_raw_parts_mut(q.as_mut_ptr().cast::<u8>(), 64) }
}

/// The S-box on each byte of a key word (public).
fn sub_word(x: u32) -> u32 {
    u32::from_le_bytes(x.to_le_bytes().map(|b| SBOX[usize::from(b)]))
}

/// The column order of a Rijndael-256 state before its two halves are bitsliced
/// (`br_rijndael_ct64_interleave_in`).
fn rijndael_interleave_in(w: &[u32; 8]) -> [u32; 8] {
    [w[0], w[2], w[4], w[6], w[1], w[3], w[5], w[7]]
}

/// The inverse of [`rijndael_interleave_in`] (`br_rijndael_ct64_interleave_out`).
fn rijndael_interleave_out(w: &[u32; 8]) -> [u32; 8] {
    [w[0], w[4], w[1], w[5], w[2], w[6], w[3], w[7]]
}

/// Spreads four words of a block over two 64-bit words (`br_aes_ct64_interleave_in`).
fn interleave_in(w: &[u32]) -> (u64, u64) {
    let mut x = [
        u64::from(w[0]),
        u64::from(w[1]),
        u64::from(w[2]),
        u64::from(w[3]),
    ];
    for v in &mut x {
        *v |= *v << 16;
        *v &= 0x0000_ffff_0000_ffff;
        *v |= *v << 8;
        *v &= 0x00ff_00ff_00ff_00ff;
    }
    (x[0] | (x[2] << 8), x[1] | (x[3] << 8))
}

/// The inverse of [`interleave_in`] (`br_aes_ct64_interleave_out`).
fn interleave_out(q0: u64, q1: u64) -> [u32; 4] {
    let mut x = [
        q0 & 0x00ff_00ff_00ff_00ff,
        q1 & 0x00ff_00ff_00ff_00ff,
        (q0 >> 8) & 0x00ff_00ff_00ff_00ff,
        (q1 >> 8) & 0x00ff_00ff_00ff_00ff,
    ];
    for v in &mut x {
        *v |= *v >> 8;
        *v &= 0x0000_ffff_0000_ffff;
    }
    x.map(|v| (v as u32) | ((v >> 16) as u32))
}

/// Exchanges the bits of `x` under `lo` with those of `y` under `hi` (`SWAPN`).
#[inline(always)]
fn swap(q: &mut [u64; 8], i: usize, j: usize, lo: u64, hi: u64, s: u32) {
    let (a, b) = (q[i], q[j]);
    q[i] = (a & lo) | ((b & lo) << s);
    q[j] = ((a & hi) >> s) | (b & hi);
}

/// The transposition into and out of the bitsliced representation (`br_aes_ct64_ortho`).
fn ortho(q: &mut [u64; 8]) {
    const L2: u64 = 0x5555_5555_5555_5555;
    const H2: u64 = 0xaaaa_aaaa_aaaa_aaaa;
    const L4: u64 = 0x3333_3333_3333_3333;
    const H4: u64 = 0xcccc_cccc_cccc_cccc;
    const L8: u64 = 0x0f0f_0f0f_0f0f_0f0f;
    const H8: u64 = 0xf0f0_f0f0_f0f0_f0f0;
    for i in [0, 2, 4, 6] {
        swap(q, i, i + 1, L2, H2, 1);
    }
    for (i, j) in [(0, 2), (1, 3), (4, 6), (5, 7)] {
        swap(q, i, j, L4, H4, 2);
    }
    for i in 0..4 {
        swap(q, i, i + 4, L8, H8, 4);
    }
}

/// The S-box on every byte of a bitsliced state: the circuit of Boyar and Peralta
/// (`br_aes_ct64_bitslice_Sbox`, eprint 2009/191). `x0` is the high bit.
#[allow(clippy::many_single_char_names)]
fn sbox(q: &mut [u64; 8]) {
    let (x0, x1, x2, x3, x4, x5, x6, x7) = (q[7], q[6], q[5], q[4], q[3], q[2], q[1], q[0]);

    // top linear transformation
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // non-linear section
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // bottom linear transformation
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

fn add_round_key(q: &mut [u64; 8], sk: &[u64]) {
    for (x, k) in q.iter_mut().zip(sk) {
        *x ^= k;
    }
}

/// ShiftRows: the rows rotate by 0, 1, 2, 3 columns for AES and by 0, 1, 3, 4 for Rijndael-256.
fn shift_rows(q: &mut [u64; 8], wide: bool) {
    for x in q.iter_mut() {
        let v = *x;
        *x = if wide {
            (v & 0x0000_0000_0000_ffff)
                | ((v & 0x0000_0000_fffc_0000) >> 2)
                | ((v & 0x0000_0000_0003_0000) << 14)
                | ((v & 0x0000_ffc0_0000_0000) >> 6)
                | ((v & 0x0000_003f_0000_0000) << 10)
                | ((v & 0xff00_0000_0000_0000) >> 8)
                | ((v & 0x00ff_0000_0000_0000) << 8)
        } else {
            (v & 0x0000_0000_0000_ffff)
                | ((v & 0x0000_0000_fff0_0000) >> 4)
                | ((v & 0x0000_0000_000f_0000) << 12)
                | ((v & 0x0000_ff00_0000_0000) >> 8)
                | ((v & 0x0000_00ff_0000_0000) << 8)
                | ((v & 0xf000_0000_0000_0000) >> 12)
                | ((v & 0x0fff_0000_0000_0000) << 4)
        };
    }
}

/// MixColumns on a bitsliced state.
fn mix_columns(q: &mut [u64; 8]) {
    let r = q.map(|x| x.rotate_right(16));
    let rot32 = |x: u64| x.rotate_left(32);
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let [r0, r1, r2, r3, r4, r5, r6, r7] = r;
    *q = [
        q7 ^ r7 ^ r0 ^ rot32(q0 ^ r0),
        q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rot32(q1 ^ r1),
        q1 ^ r1 ^ r2 ^ rot32(q2 ^ r2),
        q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rot32(q3 ^ r3),
        q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rot32(q4 ^ r4),
        q4 ^ r4 ^ r5 ^ rot32(q5 ^ r5),
        q5 ^ r5 ^ r6 ^ rot32(q6 ^ r6),
        q6 ^ r6 ^ r7 ^ rot32(q7 ^ r7),
    ];
}

/// The byte permutation π of a Rijndael-256 state split in two 128-bit halves `(l, r)` (columns
/// 0 to 3 and 4 to 7) that turns the AES `ShiftRows` of each half into the row shifts 0, 1, 3, 4
/// of Rijndael-256: the bytes under `PI_BLEND` change halves, then `PI_SHUFFLE` reorders each
/// half (`rijndael256_sr_blend` and `rijndael256_sr_shuff` of the package, as masks).
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const PI_BLEND: [u8; 16] = [
    0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff,
];
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    all(target_arch = "x86_64", target_feature = "sse2")
))]
const PI_SHUFFLE: [u8; 16] = [0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3];

/// Enc on the AES instructions of AArch64.
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod armv8 {
    use core::arch::aarch64::{
        uint8x16_t, vaeseq_u8, vaesmcq_u8, vbslq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vld1q_u32,
        vqtbl1q_u8, vreinterpretq_u8_u32, vst1q_u8,
    };

    use super::{PI_BLEND, PI_SHUFFLE};

    /// The round keys: eleven for AES-128, fifteen pairs of halves for Rijndael-256, the first
    /// fourteen pairs permuted by π, since `AESE` adds the key after the permutation.
    #[derive(Clone, Copy)]
    pub(super) struct Keys {
        rk: [uint8x16_t; 30],
        wide: bool,
    }

    /// Blocks encrypted together, so that the AES units need not wait for one block's rounds.
    const LANES: usize = 8;

    /// π on the halves of a state (or of a round key).
    #[target_feature(enable = "aes")]
    #[inline]
    fn pi(l: uint8x16_t, r: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
        // SAFETY: the constants are sixteen bytes.
        let (mask, shuffle) =
            unsafe { (vld1q_u8(PI_BLEND.as_ptr()), vld1q_u8(PI_SHUFFLE.as_ptr())) };
        (
            vqtbl1q_u8(vbslq_u8(mask, r, l), shuffle),
            vqtbl1q_u8(vbslq_u8(mask, l, r), shuffle),
        )
    }

    /// Loads sixteen bytes.
    #[inline(always)]
    fn load(bytes: &[u8]) -> uint8x16_t {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes.
        unsafe { vld1q_u8(bytes.as_ptr()) }
    }

    /// Stores sixteen bytes.
    #[inline(always)]
    fn store(bytes: &mut [u8], v: uint8x16_t) {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes.
        unsafe { vst1q_u8(bytes.as_mut_ptr(), v) }
    }

    /// The halves of a λ-byte Rijndael-256 block, the λ = 24 block padded with zeros: loads of
    /// fixed sizes, no call to `memcpy`.
    #[inline(always)]
    fn load_wide(block: &[u8]) -> (uint8x16_t, uint8x16_t) {
        if block.len() == 32 {
            (load(block), load(&block[16..]))
        } else {
            let mut p = [0u8; 32];
            p[..24].copy_from_slice(&block[..24]);
            (load(&p), load(&p[16..]))
        }
    }

    /// Stores the λ bytes of a Rijndael-256 block, as [`load_wide`].
    #[inline(always)]
    fn store_wide(block: &mut [u8], (l, r): (uint8x16_t, uint8x16_t)) {
        if block.len() == 32 {
            store(block, l);
            store(&mut block[16..], r);
        } else {
            let mut p = [0u8; 32];
            store(&mut p, l);
            store(&mut p[16..], r);
            block[..24].copy_from_slice(&p[..24]);
        }
    }

    impl Keys {
        /// The round keys of the words `words` (`key_words`).
        ///
        /// # Safety
        /// The processor has the AES instructions.
        #[target_feature(enable = "aes")]
        pub(super) unsafe fn new(words: &[u32], wide: bool) -> Self {
            let mut keys = Self {
                rk: [vdupq_n_u8(0); 30],
                wide,
            };
            keys.fill(words, wide);
            keys
        }

        /// Overwrites the round keys with those of `words`, in place.
        #[target_feature(enable = "aes")]
        #[inline]
        fn fill(&mut self, words: &[u32], wide: bool) {
            self.wide = wide;
            let vec = |i: usize| -> uint8x16_t {
                let w = &words[4 * i..4 * i + 4];
                // SAFETY: four words, sixteen bytes, little endian as the key bytes.
                unsafe { vreinterpretq_u8_u32(vld1q_u32(w.as_ptr())) }
            };
            if wide {
                for round in 0..15 {
                    let (mut l, mut r) = (vec(2 * round), vec(2 * round + 1));
                    if round < 14 {
                        (l, r) = pi(l, r);
                    }
                    self.rk[2 * round] = l;
                    self.rk[2 * round + 1] = r;
                }
            } else {
                for (round, k) in self.rk.iter_mut().take(11).enumerate() {
                    *k = vec(round);
                }
            }
        }
    }

    /// AES-128 of `N` blocks: `AESE` (key, `SubBytes`, `ShiftRows`) and `AESMC` per round.
    #[target_feature(enable = "aes")]
    #[inline]
    fn aes128<const N: usize>(rk: &[uint8x16_t; 30], blocks: &mut [uint8x16_t; N]) {
        for &key in &rk[..9] {
            for b in blocks.iter_mut() {
                *b = vaesmcq_u8(vaeseq_u8(*b, key));
            }
        }
        for b in blocks.iter_mut() {
            *b = veorq_u8(vaeseq_u8(*b, rk[9]), rk[10]);
        }
    }

    /// Rijndael-256 of `N` blocks, as pairs of halves: π, then `AESE` and `AESMC` on each half
    /// per round, the last round without `AESMC` and with the last key added.
    #[target_feature(enable = "aes")]
    #[inline]
    fn rijndael256<const N: usize>(
        rk: &[uint8x16_t; 30],
        blocks: &mut [(uint8x16_t, uint8x16_t); N],
    ) {
        for round in 0..13 {
            for (l, r) in blocks.iter_mut() {
                let (pl, pr) = pi(*l, *r);
                *l = vaesmcq_u8(vaeseq_u8(pl, rk[2 * round]));
                *r = vaesmcq_u8(vaeseq_u8(pr, rk[2 * round + 1]));
            }
        }
        for (l, r) in blocks.iter_mut() {
            let (pl, pr) = pi(*l, *r);
            *l = veorq_u8(vaeseq_u8(pl, rk[26]), rk[28]);
            *r = veorq_u8(vaeseq_u8(pr, rk[27]), rk[29]);
        }
    }

    /// AES-128 of `N` blocks under `N` keys.
    #[target_feature(enable = "aes")]
    #[inline]
    fn aes128_each<const N: usize>(keys: &[Keys; N], blocks: &mut [uint8x16_t; N]) {
        for round in 0..9 {
            for (b, k) in blocks.iter_mut().zip(keys) {
                *b = vaesmcq_u8(vaeseq_u8(*b, k.rk[round]));
            }
        }
        for (b, k) in blocks.iter_mut().zip(keys) {
            *b = veorq_u8(vaeseq_u8(*b, k.rk[9]), k.rk[10]);
        }
    }

    /// Rijndael-256 of `N` blocks under `N` keys.
    #[target_feature(enable = "aes")]
    #[inline]
    fn rijndael256_each<const N: usize>(
        keys: &[Keys; N],
        blocks: &mut [(uint8x16_t, uint8x16_t); N],
    ) {
        for round in 0..13 {
            for ((l, r), k) in blocks.iter_mut().zip(keys) {
                let (pl, pr) = pi(*l, *r);
                *l = vaesmcq_u8(vaeseq_u8(pl, k.rk[2 * round]));
                *r = vaesmcq_u8(vaeseq_u8(pr, k.rk[2 * round + 1]));
            }
        }
        for ((l, r), k) in blocks.iter_mut().zip(keys) {
            let (pl, pr) = pi(*l, *r);
            *l = veorq_u8(vaeseq_u8(pl, k.rk[26]), k.rk[28]);
            *r = veorq_u8(vaeseq_u8(pr, k.rk[27]), k.rk[29]);
        }
    }

    /// Block `i` of `data` under key `i` of `keys`, `N` at a time.
    #[target_feature(enable = "aes")]
    #[inline]
    fn each_group<const N: usize>(
        lambda: usize,
        keys: &[u8],
        data: &mut [u8],
        ks: &mut [Keys; LANES],
        w: &mut [[u32; super::MAX_SKEY]; LANES],
    ) {
        let wide = lambda != 16;
        let ks: &mut [Keys; N] = (&mut ks[..N]).try_into().expect("N ≤ LANES");
        let count = keys.len() / lambda;
        let w: &mut [[u32; super::MAX_SKEY]; N] = (&mut w[..N]).try_into().expect("N ≤ LANES");
        super::key_words_lanes(keys, lambda, count, w);
        let used = if wide { 120 } else { 44 };
        for (k, wl) in ks.iter_mut().zip(w.iter()) {
            k.fill(&wl[..used], wide);
        }
        let ks = &*ks;
        if wide {
            let mut blocks = [(vdupq_n_u8(0), vdupq_n_u8(0)); N];
            for (b, src) in blocks.iter_mut().zip(data.chunks(lambda)) {
                *b = load_wide(src);
            }
            rijndael256_each(ks, &mut blocks);
            for (b, dst) in blocks.iter().zip(data.chunks_mut(lambda)) {
                store_wide(dst, *b);
            }
        } else {
            let mut blocks = [vdupq_n_u8(0); N];
            for (b, src) in blocks.iter_mut().zip(data.chunks(16)) {
                *b = load(src);
            }
            aes128_each(ks, &mut blocks);
            for (b, dst) in blocks.iter().zip(data.chunks_mut(16)) {
                store(dst, *b);
            }
        }
    }

    /// Block `i` of `data` under key `i` of `keys` ([`super::encrypt_each`]).
    ///
    /// # Safety
    /// The processor has the AES instructions.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn encrypt_each(lambda: usize, keys: &[u8], data: &mut [u8]) {
        let group = if lambda == 16 { LANES } else { LANES / 2 };
        let mut ks = [Keys {
            rk: [vdupq_n_u8(0); 30],
            wide: false,
        }; LANES];
        let mut w = [[0u32; super::MAX_SKEY]; LANES];
        let mut keys = keys.chunks_exact(group * lambda);
        let mut data_chunks = data.chunks_exact_mut(group * lambda);
        for (k, d) in (&mut keys).zip(&mut data_chunks) {
            if lambda == 16 {
                each_group::<LANES>(lambda, k, d, &mut ks, &mut w);
            } else {
                each_group::<{ LANES / 2 }>(lambda, k, d, &mut ks, &mut w);
            }
        }
        for (k, d) in keys
            .remainder()
            .chunks(lambda)
            .zip(data_chunks.into_remainder().chunks_mut(lambda))
        {
            each_group::<1>(lambda, k, d, &mut ks, &mut w);
        }
    }

    /// Encrypts in place every λ-byte block of `data`.
    ///
    /// # Safety
    /// The processor has the AES instructions.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn encrypt(keys: &Keys, lambda: usize, data: &mut [u8]) {
        let rk = &keys.rk;
        if !keys.wide {
            let (groups, rest) = data.as_chunks_mut::<{ 16 * LANES }>();
            for group in groups {
                group128::<LANES>(rk, group);
            }
            // the last blocks in flight together too
            match rest.len() / 16 {
                0 => {}
                1 => group128::<1>(rk, rest),
                2 => group128::<2>(rk, rest),
                3 => group128::<3>(rk, rest),
                4 => group128::<4>(rk, rest),
                5 => group128::<5>(rk, rest),
                6 => group128::<6>(rk, rest),
                _ => group128::<7>(rk, rest),
            }
            return;
        }
        const WIDE_LANES: usize = LANES / 2;
        let mut chunks = data.chunks_exact_mut(lambda * WIDE_LANES);
        for group in &mut chunks {
            group_wide::<WIDE_LANES>(rk, lambda, group);
        }
        let rest = chunks.into_remainder();
        match rest.len() / lambda {
            0 => {}
            1 => group_wide::<1>(rk, lambda, rest),
            2 => group_wide::<2>(rk, lambda, rest),
            _ => group_wide::<3>(rk, lambda, rest),
        }
    }

    /// `N` AES-128 blocks of `data` in flight together.
    #[target_feature(enable = "aes")]
    #[inline]
    fn group128<const N: usize>(rk: &[uint8x16_t; 30], data: &mut [u8]) {
        let mut blocks = [vdupq_n_u8(0); N];
        for (b, src) in blocks.iter_mut().zip(data.chunks(16)) {
            *b = load(src);
        }
        aes128(rk, &mut blocks);
        for (b, dst) in blocks.iter().zip(data.chunks_mut(16)) {
            store(dst, *b);
        }
    }

    /// `N` Rijndael-256 blocks of λ bytes of `data` in flight together.
    #[target_feature(enable = "aes")]
    #[inline]
    fn group_wide<const N: usize>(rk: &[uint8x16_t; 30], lambda: usize, data: &mut [u8]) {
        let mut blocks = [(vdupq_n_u8(0), vdupq_n_u8(0)); N];
        for (b, src) in blocks.iter_mut().zip(data.chunks(lambda)) {
            *b = load_wide(src);
        }
        rijndael256(rk, &mut blocks);
        for (b, dst) in blocks.iter().zip(data.chunks_mut(lambda)) {
            store_wide(dst, *b);
        }
    }
}

/// Enc on AES-NI of x86-64 (`AESENC`, `AESENCLAST`), with SSSE3's `PSHUFB` for π.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod aesni {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_and_si128, _mm_andnot_si128,
        _mm_loadu_si128, _mm_or_si128, _mm_setzero_si128, _mm_shuffle_epi8, _mm_storeu_si128,
        _mm_xor_si128,
    };

    use super::{PI_BLEND, PI_SHUFFLE};

    /// The round keys: eleven for AES-128, fifteen pairs of halves for Rijndael-256. `AESENC`
    /// adds the key last, so no key is permuted.
    #[derive(Clone, Copy)]
    pub(super) struct Keys {
        rk: [__m128i; 30],
        wide: bool,
    }

    const LANES: usize = 8;

    #[inline(always)]
    fn load(bytes: &[u8]) -> __m128i {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes, unaligned load.
        unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) }
    }

    #[inline(always)]
    fn store(bytes: &mut [u8], v: __m128i) {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes, unaligned store.
        unsafe { _mm_storeu_si128(bytes.as_mut_ptr().cast(), v) }
    }

    /// The halves of a λ-byte Rijndael-256 block, the λ = 24 block padded with zeros: loads of
    /// fixed sizes, no call to `memcpy`.
    #[inline(always)]
    fn load_wide(block: &[u8]) -> (__m128i, __m128i) {
        if block.len() == 32 {
            (load(block), load(&block[16..]))
        } else {
            let mut p = [0u8; 32];
            p[..24].copy_from_slice(&block[..24]);
            (load(&p), load(&p[16..]))
        }
    }

    /// Stores the λ bytes of a Rijndael-256 block, as [`load_wide`].
    #[inline(always)]
    fn store_wide(block: &mut [u8], (l, r): (__m128i, __m128i)) {
        if block.len() == 32 {
            store(block, l);
            store(&mut block[16..], r);
        } else {
            let mut p = [0u8; 32];
            store(&mut p, l);
            store(&mut p[16..], r);
            block[..24].copy_from_slice(&p[..24]);
        }
    }

    /// π on the halves of a state.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn pi(l: __m128i, r: __m128i) -> (__m128i, __m128i) {
        let (mask, shuffle) = (load(&PI_BLEND), load(&PI_SHUFFLE));
        let pick = |a: __m128i, b: __m128i| {
            _mm_or_si128(_mm_and_si128(mask, b), _mm_andnot_si128(mask, a))
        };
        (
            _mm_shuffle_epi8(pick(l, r), shuffle),
            _mm_shuffle_epi8(pick(r, l), shuffle),
        )
    }

    impl Keys {
        /// The round keys of the words `words` (`key_words`).
        ///
        /// # Safety
        /// The processor has AES-NI and SSSE3.
        #[target_feature(enable = "aes,ssse3")]
        pub(super) unsafe fn new(words: &[u32], wide: bool) -> Self {
            let mut keys = Self {
                rk: [_mm_setzero_si128(); 30],
                wide,
            };
            keys.fill(words, wide);
            keys
        }

        /// Overwrites the round keys with those of `words`, in place.
        #[target_feature(enable = "aes,ssse3")]
        #[inline]
        fn fill(&mut self, words: &[u32], wide: bool) {
            self.wide = wide;
            let n = if wide { 30 } else { 11 };
            for i in 0..n {
                let w = &words[4 * i..4 * i + 4];
                // SAFETY: four words, sixteen bytes, little endian as the key bytes.
                self.rk[i] = unsafe { _mm_loadu_si128(w.as_ptr().cast()) };
            }
        }
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn aes128<const N: usize>(rk: &[__m128i; 30], blocks: &mut [__m128i; N]) {
        for b in blocks.iter_mut() {
            *b = _mm_xor_si128(*b, rk[0]);
        }
        for &key in &rk[1..10] {
            for b in blocks.iter_mut() {
                *b = _mm_aesenc_si128(*b, key);
            }
        }
        for b in blocks.iter_mut() {
            *b = _mm_aesenclast_si128(*b, rk[10]);
        }
    }

    /// Rijndael-256 of `N` blocks as pairs of halves: the first key added, then per round π and
    /// `AESENC` (`ShiftRows`, `SubBytes`, `MixColumns`, key) on each half, `AESENCLAST` last.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn rijndael256<const N: usize>(rk: &[__m128i; 30], blocks: &mut [(__m128i, __m128i); N]) {
        for (l, r) in blocks.iter_mut() {
            *l = _mm_xor_si128(*l, rk[0]);
            *r = _mm_xor_si128(*r, rk[1]);
        }
        for round in 1..14 {
            for (l, r) in blocks.iter_mut() {
                let (pl, pr) = pi(*l, *r);
                *l = _mm_aesenc_si128(pl, rk[2 * round]);
                *r = _mm_aesenc_si128(pr, rk[2 * round + 1]);
            }
        }
        for (l, r) in blocks.iter_mut() {
            let (pl, pr) = pi(*l, *r);
            *l = _mm_aesenclast_si128(pl, rk[28]);
            *r = _mm_aesenclast_si128(pr, rk[29]);
        }
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn aes128_each<const N: usize>(keys: &[Keys; N], blocks: &mut [__m128i; N]) {
        for (b, k) in blocks.iter_mut().zip(keys) {
            *b = _mm_xor_si128(*b, k.rk[0]);
        }
        for round in 1..10 {
            for (b, k) in blocks.iter_mut().zip(keys) {
                *b = _mm_aesenc_si128(*b, k.rk[round]);
            }
        }
        for (b, k) in blocks.iter_mut().zip(keys) {
            *b = _mm_aesenclast_si128(*b, k.rk[10]);
        }
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn rijndael256_each<const N: usize>(keys: &[Keys; N], blocks: &mut [(__m128i, __m128i); N]) {
        for ((l, r), k) in blocks.iter_mut().zip(keys) {
            *l = _mm_xor_si128(*l, k.rk[0]);
            *r = _mm_xor_si128(*r, k.rk[1]);
        }
        for round in 1..14 {
            for ((l, r), k) in blocks.iter_mut().zip(keys) {
                let (pl, pr) = pi(*l, *r);
                *l = _mm_aesenc_si128(pl, k.rk[2 * round]);
                *r = _mm_aesenc_si128(pr, k.rk[2 * round + 1]);
            }
        }
        for ((l, r), k) in blocks.iter_mut().zip(keys) {
            let (pl, pr) = pi(*l, *r);
            *l = _mm_aesenclast_si128(pl, k.rk[28]);
            *r = _mm_aesenclast_si128(pr, k.rk[29]);
        }
    }

    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn each_group<const N: usize>(
        lambda: usize,
        keys: &[u8],
        data: &mut [u8],
        ks: &mut [Keys; LANES],
        w: &mut [[u32; super::MAX_SKEY]; LANES],
    ) {
        let wide = lambda != 16;
        let ks: &mut [Keys; N] = (&mut ks[..N]).try_into().expect("N ≤ LANES");
        let count = keys.len() / lambda;
        let w: &mut [[u32; super::MAX_SKEY]; N] = (&mut w[..N]).try_into().expect("N ≤ LANES");
        super::key_words_lanes(keys, lambda, count, w);
        let used = if wide { 120 } else { 44 };
        for (k, wl) in ks.iter_mut().zip(w.iter()) {
            k.fill(&wl[..used], wide);
        }
        let ks = &*ks;
        if wide {
            let mut blocks = [(_mm_setzero_si128(), _mm_setzero_si128()); N];
            for (b, src) in blocks.iter_mut().zip(data.chunks(lambda)) {
                *b = load_wide(src);
            }
            rijndael256_each(ks, &mut blocks);
            for (b, dst) in blocks.iter().zip(data.chunks_mut(lambda)) {
                store_wide(dst, *b);
            }
        } else {
            let mut blocks = [_mm_setzero_si128(); N];
            for (b, src) in blocks.iter_mut().zip(data.chunks(16)) {
                *b = load(src);
            }
            aes128_each(ks, &mut blocks);
            for (b, dst) in blocks.iter().zip(data.chunks_mut(16)) {
                store(dst, *b);
            }
        }
    }

    /// Block `i` of `data` under key `i` of `keys` ([`super::encrypt_each`]).
    ///
    /// # Safety
    /// The processor has AES-NI and SSSE3.
    #[target_feature(enable = "aes,ssse3")]
    pub(super) unsafe fn encrypt_each(lambda: usize, keys: &[u8], data: &mut [u8]) {
        let group = if lambda == 16 { LANES } else { LANES / 2 };
        let mut ks = [Keys {
            rk: [_mm_setzero_si128(); 30],
            wide: false,
        }; LANES];
        let mut w = [[0u32; super::MAX_SKEY]; LANES];
        let mut keys = keys.chunks_exact(group * lambda);
        let mut data_chunks = data.chunks_exact_mut(group * lambda);
        for (k, d) in (&mut keys).zip(&mut data_chunks) {
            if lambda == 16 {
                each_group::<LANES>(lambda, k, d, &mut ks, &mut w);
            } else {
                each_group::<{ LANES / 2 }>(lambda, k, d, &mut ks, &mut w);
            }
        }
        for (k, d) in keys
            .remainder()
            .chunks(lambda)
            .zip(data_chunks.into_remainder().chunks_mut(lambda))
        {
            each_group::<1>(lambda, k, d, &mut ks, &mut w);
        }
    }

    /// Encrypts in place every λ-byte block of `data`.
    ///
    /// # Safety
    /// The processor has AES-NI and SSSE3.
    #[target_feature(enable = "aes,ssse3")]
    pub(super) unsafe fn encrypt(keys: &Keys, lambda: usize, data: &mut [u8]) {
        let rk = &keys.rk;
        if data.len() >= 4 * lambda && vaes::available() {
            // SAFETY: the processor has VAES and AVX2.
            unsafe { vaes::encrypt(rk, keys.wide, lambda, data) };
            return;
        }
        if !keys.wide {
            let (groups, rest) = data.as_chunks_mut::<{ 16 * LANES }>();
            for group in groups {
                group128::<LANES>(rk, group);
            }
            // the last blocks in flight together too
            match rest.len() / 16 {
                0 => {}
                1 => group128::<1>(rk, rest),
                2 => group128::<2>(rk, rest),
                3 => group128::<3>(rk, rest),
                4 => group128::<4>(rk, rest),
                5 => group128::<5>(rk, rest),
                6 => group128::<6>(rk, rest),
                _ => group128::<7>(rk, rest),
            }
            return;
        }
        const WIDE_LANES: usize = LANES / 2;
        let mut chunks = data.chunks_exact_mut(lambda * WIDE_LANES);
        for group in &mut chunks {
            group_wide::<WIDE_LANES>(rk, lambda, group);
        }
        let rest = chunks.into_remainder();
        match rest.len() / lambda {
            0 => {}
            1 => group_wide::<1>(rk, lambda, rest),
            2 => group_wide::<2>(rk, lambda, rest),
            _ => group_wide::<3>(rk, lambda, rest),
        }
    }

    /// `N` AES-128 blocks of `data` in flight together.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn group128<const N: usize>(rk: &[__m128i; 30], data: &mut [u8]) {
        let mut blocks = [_mm_setzero_si128(); N];
        for (b, src) in blocks.iter_mut().zip(data.chunks(16)) {
            *b = load(src);
        }
        aes128(rk, &mut blocks);
        for (b, dst) in blocks.iter().zip(data.chunks_mut(16)) {
            store(dst, *b);
        }
    }

    /// `N` Rijndael-256 blocks of λ bytes of `data` in flight together.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn group_wide<const N: usize>(rk: &[__m128i; 30], lambda: usize, data: &mut [u8]) {
        let mut blocks = [(_mm_setzero_si128(), _mm_setzero_si128()); N];
        for (b, src) in blocks.iter_mut().zip(data.chunks(lambda)) {
            *b = load_wide(src);
        }
        rijndael256(rk, &mut blocks);
        for (b, dst) in blocks.iter().zip(data.chunks_mut(lambda)) {
            store_wide(dst, *b);
        }
    }

    /// Enc on VAES with AVX2, for the round keys of [`Keys`]: AES-128 two blocks a 256-bit
    /// register, Rijndael-256 one block a register, its halves in the two 128-bit lanes, π by
    /// `VPERM2I128` (the halves swapped), `VPBLENDVB` and `VPSHUFB` within the lanes. Eight
    /// registers in flight. The same rounds as [`rijndael256`] and [`aes128`].
    mod vaes {
        use core::arch::x86_64::{
            __m128i, __m256i, _mm256_aesenc_epi128, _mm256_aesenclast_epi128, _mm256_blendv_epi8,
            _mm256_broadcastsi128_si256, _mm256_loadu_si256, _mm256_maskload_epi64,
            _mm256_maskstore_epi64, _mm256_permute2x128_si256, _mm256_set_epi64x, _mm256_set_m128i,
            _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_xor_si256,
        };

        use super::super::{PI_BLEND, PI_SHUFFLE};
        use super::load;

        /// Whether the processor has VAES and AVX2 (detected at run time with the feature `std`).
        #[inline]
        pub(super) fn available() -> bool {
            has_x86_feature!("vaes") && has_x86_feature!("avx2")
        }

        /// Registers in flight.
        const LANES: usize = 8;

        /// Encrypts in place every λ-byte block of `data`.
        ///
        /// # Safety
        /// The processor has VAES and AVX2.
        #[target_feature(enable = "avx2,vaes,aes")]
        pub(super) unsafe fn encrypt(
            rk: &[__m128i; 30],
            wide: bool,
            lambda: usize,
            data: &mut [u8],
        ) {
            if wide {
                let mut keys = [_mm256_setzero_si256(); 15];
                for (i, k) in keys.iter_mut().enumerate() {
                    *k = _mm256_set_m128i(rk[2 * i + 1], rk[2 * i]);
                }
                let mut chunks = data.chunks_exact_mut(lambda * LANES);
                for group in &mut chunks {
                    wide_group::<LANES>(&keys, lambda, group);
                }
                let rest = chunks.into_remainder();
                match rest.len() / lambda {
                    0 => {}
                    1 => wide_group::<1>(&keys, lambda, rest),
                    2 => wide_group::<2>(&keys, lambda, rest),
                    3 => wide_group::<3>(&keys, lambda, rest),
                    4 => wide_group::<4>(&keys, lambda, rest),
                    5 => wide_group::<5>(&keys, lambda, rest),
                    6 => wide_group::<6>(&keys, lambda, rest),
                    _ => wide_group::<7>(&keys, lambda, rest),
                }
                return;
            }
            let mut keys = [_mm256_setzero_si256(); 11];
            for (k, r) in keys.iter_mut().zip(rk) {
                *k = _mm256_broadcastsi128_si256(*r);
            }
            let (groups, rest) = data.as_chunks_mut::<{ 32 * LANES }>();
            for group in groups {
                pairs::<LANES>(&keys, group);
            }
            let (pairs_rest, single) = rest.split_at_mut(rest.len() / 32 * 32);
            match pairs_rest.len() / 32 {
                0 => {}
                1 => pairs::<1>(&keys, pairs_rest),
                2 => pairs::<2>(&keys, pairs_rest),
                3 => pairs::<3>(&keys, pairs_rest),
                4 => pairs::<4>(&keys, pairs_rest),
                5 => pairs::<5>(&keys, pairs_rest),
                6 => pairs::<6>(&keys, pairs_rest),
                _ => pairs::<7>(&keys, pairs_rest),
            }
            if !single.is_empty() {
                // the last block alone, in the low lane
                let mut two = [0u8; 32];
                two[..16].copy_from_slice(single);
                pairs::<1>(&keys, &mut two);
                single.copy_from_slice(&two[..16]);
            }
        }

        /// `N` pairs of AES-128 blocks, 32 bytes each, in flight together.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn pairs<const N: usize>(keys: &[__m256i; 11], data: &mut [u8]) {
            let mut x = [_mm256_setzero_si256(); N];
            for (v, src) in x.iter_mut().zip(data.chunks(32)) {
                // SAFETY: 32 bytes, unaligned load.
                *v = _mm256_xor_si256(unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }, keys[0]);
            }
            for &key in &keys[1..10] {
                for v in x.iter_mut() {
                    *v = _mm256_aesenc_epi128(*v, key);
                }
            }
            for (v, dst) in x.iter_mut().zip(data.chunks_mut(32)) {
                *v = _mm256_aesenclast_epi128(*v, keys[10]);
                // SAFETY: 32 bytes, unaligned store.
                unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), *v) };
            }
        }

        /// The words of a λ-byte Rijndael-256 block, the λ = 24 block padded with zeros.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn load_block(block: &[u8]) -> __m256i {
            if block.len() == 32 {
                // SAFETY: 32 bytes, unaligned load.
                unsafe { _mm256_loadu_si256(block.as_ptr().cast()) }
            } else {
                assert_eq!(block.len(), 24);
                // SAFETY: the mask reads the first three words, 24 bytes.
                unsafe {
                    _mm256_maskload_epi64(block.as_ptr().cast(), _mm256_set_epi64x(0, -1, -1, -1))
                }
            }
        }

        /// Stores the λ bytes of a Rijndael-256 block, as [`load_block`].
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn store_block(block: &mut [u8], v: __m256i) {
            if block.len() == 32 {
                // SAFETY: 32 bytes, unaligned store.
                unsafe { _mm256_storeu_si256(block.as_mut_ptr().cast(), v) }
            } else {
                assert_eq!(block.len(), 24);
                // SAFETY: the mask writes the first three words, 24 bytes.
                unsafe {
                    _mm256_maskstore_epi64(
                        block.as_mut_ptr().cast(),
                        _mm256_set_epi64x(0, -1, -1, -1),
                        v,
                    )
                }
            }
        }

        /// `N` Rijndael-256 blocks of λ bytes in flight together: the first key added, then per
        /// round π and `VAESENC`, `VAESENCLAST` last.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn wide_group<const N: usize>(keys: &[__m256i; 15], lambda: usize, data: &mut [u8]) {
            let mask = _mm256_broadcastsi128_si256(load(&PI_BLEND));
            let shuffle = _mm256_broadcastsi128_si256(load(&PI_SHUFFLE));
            let pi = |v: __m256i| {
                let swapped = _mm256_permute2x128_si256::<0x01>(v, v);
                _mm256_shuffle_epi8(_mm256_blendv_epi8(v, swapped, mask), shuffle)
            };
            let mut x = [_mm256_setzero_si256(); N];
            for (v, src) in x.iter_mut().zip(data.chunks(lambda)) {
                *v = _mm256_xor_si256(load_block(src), keys[0]);
            }
            for &key in &keys[1..14] {
                for v in x.iter_mut() {
                    *v = _mm256_aesenc_epi128(pi(*v), key);
                }
            }
            for (v, dst) in x.iter_mut().zip(data.chunks_mut(lambda)) {
                store_block(dst, _mm256_aesenclast_epi128(pi(*v), keys[14]));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    use super::*;

    /// Rijndael with blocks of `nb` words, byte by byte as FIPS 197 and the Python reference
    /// (`rijndael.py`), for the comparison with the bitsliced code.
    fn reference(key: &[u8], ptx: &[u8]) -> Vec<u8> {
        let (nk, nb, rounds) = if key.len() == 16 {
            (4, 4, 10)
        } else {
            (8, 8, 14)
        };
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
        for i in nk..nb * (rounds + 1) {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [temp[1], temp[2], temp[3], temp[0]].map(|b| SBOX[usize::from(b)]);
                temp[0] ^= RCON[i / nk];
            } else if nk > 6 && i % nk == 4 {
                temp = temp.map(|b| SBOX[usize::from(b)]);
            }
            w.push(core::array::from_fn(|j| w[i - nk][j] ^ temp[j]));
        }
        // state[c][r]: column c, row r
        let mut s: Vec<[u8; 4]> = ptx.chunks(4).map(|c| c.try_into().unwrap()).collect();
        let add = |s: &mut Vec<[u8; 4]>, round: usize| {
            for c in 0..nb {
                for r in 0..4 {
                    s[c][r] ^= w[round * nb + c][r];
                }
            }
        };
        let shifts = if nb == 8 { [0, 1, 3, 4] } else { [0, 1, 2, 3] };
        let xtime = |a: u8| (a << 1) ^ (0u8.wrapping_sub(a >> 7) & 0x1b);
        add(&mut s, 0);
        for round in 1..=rounds {
            for col in s.iter_mut() {
                *col = col.map(|b| SBOX[usize::from(b)]);
            }
            let old = s.clone();
            for c in 0..nb {
                for r in 0..4 {
                    s[c][r] = old[(c + shifts[r]) % nb][r];
                }
            }
            if round < rounds {
                for col in s.iter_mut() {
                    let a = *col;
                    let t = a[0] ^ a[1] ^ a[2] ^ a[3];
                    for r in 0..4 {
                        col[r] = a[r] ^ t ^ xtime(a[r] ^ a[(r + 1) % 4]);
                    }
                }
            }
            add(&mut s, round);
        }
        s.concat()
    }

    fn enc(key: &[u8], ptx: &[u8]) -> Vec<u8> {
        let mut block = ptx.to_vec();
        Cipher::new(key).encrypt_blocks(&mut block);
        block
    }

    #[test]
    fn one_key_per_block_agrees_with_one_cipher_per_key() {
        let mut rng = StdRng::seed_from_u64(2);
        for lambda in [16usize, 24, 32] {
            for blocks in [1usize, 2, 3, 4, 5, 7, 8, 9, 13, 17] {
                let mut keys = vec![0u8; lambda * blocks];
                rng.fill(&mut keys[..]);
                let mut data = vec![0u8; lambda * blocks];
                rng.fill(&mut data[..]);
                let expected: Vec<u8> = keys
                    .chunks(lambda)
                    .zip(data.chunks(lambda))
                    .flat_map(|(k, d)| enc(k, d))
                    .collect();
                let mut out = data.clone();
                encrypt_each(lambda, &keys, &mut out);
                assert_eq!(out, expected, "λ = {lambda}, {blocks} blocks");
                // and the bitsliced lanes with distinct keys
                let per = if lambda == 16 { 4 } else { 2 };
                let mut out = data.clone();
                for (k, d) in keys.chunks(per * lambda).zip(out.chunks_mut(per * lambda)) {
                    Bitsliced::with_keys(k, lambda).encrypt_group(lambda, d);
                }
                assert_eq!(out, expected, "bitsliced, λ = {lambda}, {blocks} blocks");
            }
        }
    }

    #[test]
    fn aes128_of_fips_197() {
        // FIPS 197, appendix C.1
        let key: Vec<u8> = (0u8..16).collect();
        let ptx: Vec<u8> = (0u8..16).map(|i| i * 0x11).collect();
        let expected = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(reference(&key, &ptx), expected);
        assert_eq!(enc(&key, &ptx), expected);
    }

    #[test]
    fn bitsliced_agrees_with_the_reference() {
        let mut rng = StdRng::seed_from_u64(1);
        for lambda in [16usize, 24, 32] {
            for blocks in 1..=19 {
                let mut key = vec![0u8; lambda];
                rng.fill(&mut key[..]);
                let mut data = vec![0u8; lambda * blocks];
                rng.fill(&mut data[..]);
                let mut padded_key = key.clone();
                padded_key.resize(if lambda == 16 { 16 } else { 32 }, 0);
                let expected: Vec<u8> = data
                    .chunks(lambda)
                    .flat_map(|ptx| {
                        let mut padded = ptx.to_vec();
                        padded.resize(padded_key.len(), 0);
                        reference(&padded_key, &padded)[..lambda].to_vec()
                    })
                    .collect();
                for backend in Backend::all() {
                    let mut out = data.clone();
                    Cipher::with_backend(backend, &key).encrypt_blocks(&mut out);
                    assert_eq!(out, expected, "{backend:?}, λ = {lambda}, {blocks} blocks");
                }
            }
        }
    }
}
