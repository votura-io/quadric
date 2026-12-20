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
//! the key schedule reads the S-box table. On NEON and SSE2 the rounds take two states at once,
//! word `i` of each in one 128-bit register. A cipher keeps its bitsliced round keys compressed, as
//! BearSSL's `comp_skey` does (a key copied into every block of a state repeats each bit over
//! four or two lanes): two 64-bit words a round for AES-128 and four for Rijndael-256, expanded
//! on the stack for each call.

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

/// A word of a bitsliced state (`u64`), or on NEON the words of two states side by side: the
/// operations of the rounds and of the transposition, so that both run the same circuit.
trait Slice:
    Copy
    + core::ops::BitXor<Output = Self>
    + core::ops::BitAnd<Output = Self>
    + core::ops::BitOr<Output = Self>
    + core::ops::Not<Output = Self>
{
    /// The constant `v` in every word.
    fn splat(v: u64) -> Self;
    /// Each 64-bit word shifted left by `N`.
    fn shl<const N: i32>(self) -> Self;
    /// Each 64-bit word shifted right by `N`.
    fn shr<const N: i32>(self) -> Self;
    /// Each 64-bit word rotated right by 16.
    fn rotr16(self) -> Self;
    /// Each 64-bit word rotated left by 32.
    fn rotl32(self) -> Self;
    /// The value out of the optimizer's sight: on x86 (32-bit) the words in general registers
    /// (`crate::barrier::opaque`), where LLVM vectorized the transposition [`ortho`] with SSE2's
    /// `SHUFPS`, outside Intel's list of data-operand-independent-timing instructions. Else as is.
    #[inline(always)]
    fn opaque(self) -> Self {
        self
    }

    /// ShiftRows on each 64-bit word, whose 16-bit quarters are the rows: row r rotated left by
    /// 0, 12, 8 and 4 bits (AES, a column four bits) or by 0, 14, 10 and 8 (Rijndael-256,
    /// `WIDE`, a column two bits), here by masks and shifts.
    #[inline(always)]
    fn shift_rows<const WIDE: bool>(self) -> Self {
        let (v, m) = (self, Self::splat);
        if WIDE {
            (v & m(0x0000_0000_0000_ffff))
                | (v & m(0x0000_0000_fffc_0000)).shr::<2>()
                | (v & m(0x0000_0000_0003_0000)).shl::<14>()
                | (v & m(0x0000_ffc0_0000_0000)).shr::<6>()
                | (v & m(0x0000_003f_0000_0000)).shl::<10>()
                | (v & m(0xff00_0000_0000_0000)).shr::<8>()
                | (v & m(0x00ff_0000_0000_0000)).shl::<8>()
        } else {
            (v & m(0x0000_0000_0000_ffff))
                | (v & m(0x0000_0000_fff0_0000)).shr::<4>()
                | (v & m(0x0000_0000_000f_0000)).shl::<12>()
                | (v & m(0x0000_ff00_0000_0000)).shr::<8>()
                | (v & m(0x0000_00ff_0000_0000)).shl::<8>()
                | (v & m(0xf000_0000_0000_0000)).shr::<12>()
                | (v & m(0x0fff_0000_0000_0000)).shl::<4>()
        }
    }
}

impl Slice for u64 {
    /// On x86-64 and x86 the mask hidden in a general register ([`crate::barrier::opaque`]), so
    /// that `(x >> k) & mask` of the bitsliced words stays `SHR` and `AND` and never becomes
    /// BMI's `BEXTR`, which Intel's list does not name (it did on x86 with BMI).
    #[inline(always)]
    fn splat(v: u64) -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            crate::barrier::opaque(v)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            v
        }
    }

    #[inline(always)]
    fn shl<const N: i32>(self) -> Self {
        // on x86-64 and x86 in general registers, as `opaque` below
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            crate::barrier::opaque(self << N)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            self << N
        }
    }

    #[inline(always)]
    fn shr<const N: i32>(self) -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            crate::barrier::opaque(self >> N)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            self >> N
        }
    }

    #[inline(always)]
    fn rotr16(self) -> Self {
        self.rotate_right(16)
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    #[inline(always)]
    fn opaque(self) -> Self {
        crate::barrier::opaque(self)
    }

    #[inline(always)]
    fn rotl32(self) -> Self {
        self.rotate_left(32)
    }
}

/// The round-key words of a key (FIPS 197, section 5.2, for blocks of `nb` words), little
/// endian, the λ = 192 key padded with zero bits. Public keys only: `SubWord` reads the table.
/// The tests' reference: the schedules write into the caller's words ([`key_words_into`]).
#[cfg(test)]
fn key_words(key: &[u8]) -> ([u32; MAX_SKEY], usize, usize) {
    let mut w = [0u32; MAX_SKEY];
    let (nb, rounds) = key_words_into(key, &mut w);
    (w, nb, rounds)
}

/// `key_words` (the tests' reference) into `w`, without a copy of the array: the words, block
/// length and rounds.
#[inline]
fn key_words_into(key: &[u8], w: &mut [u32; MAX_SKEY]) -> (usize, usize) {
    match key.len() {
        16 => expand::<4, 4, 10>(key, w),
        24 | 32 => expand::<8, 8, 14>(key, w),
        lambda => panic!("a key of {lambda} bytes"),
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

/// The bytes of the [`Cipher`] of 0.1.4, whose bitsliced key held its 960 bytes of round keys in
/// place: the room that the low-memory mode counts for each key it keeps, whatever the backend,
/// so that a pass takes as many equations as in 0.1.4 (a cipher takes 512 bytes now).
#[cfg(quadric_mqom_memory = "low")]
pub(crate) const CIPHER_ROOM: usize =
    core::mem::size_of::<Bitsliced>() + 2 * core::mem::size_of::<usize>();

/// A key of Enc, scheduled for the backend of this processor.
#[derive(Clone)]
pub(crate) struct Cipher {
    /// λ in bytes: the length of a key, a plaintext and a ciphertext of Enc.
    lambda: usize,
    imp: Imp,
}

/// One variant serves a process (the backend of its processor). Each holds 480 bytes of keys in
/// place, so that a cipher takes 512 bytes on every backend and its schedule allocates nothing:
/// the round keys of the AES instructions, read for every block, or the bitsliced round keys
/// compressed ([`CompactKey`]), which the encryption expands once a call (960 bytes in 0.1.4,
/// memory that the low-memory mode spends on its walks and passes).
#[derive(Clone)]
enum Imp {
    Bitsliced(CompactKey),
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Armv8(armv8::Keys),
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    AesNi(aesni::Keys),
}

/// Proofs that the processor has the AES instructions, each made only by its check here (the
/// private field keeps every other module from building one, this file's included): a backend of
/// the AES instructions holds one, and so does every key schedule of it (`armv8::Keys`,
/// `aesni::Keys`), so that the calls of their code (`#[target_feature]`) rest on a value that only
/// the check makes, not on how a backend was chosen. Zero-sized.
pub(crate) mod proof {
    /// The AES instructions of AArch64, detected.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Armv8(());

    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    impl Armv8 {
        /// The proof, where the processor has the AES instructions (detected at run time with the
        /// feature `std`), never with `--cfg quadric_mqom_backend="portable"`.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (!cfg!(quadric_mqom_backend = "portable") && has_aarch64_feature!("aes"))
                .then_some(Self(()))
        }
    }

    /// AES-NI and SSSE3, detected.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct AesNi(());

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    impl AesNi {
        /// The proof, where the processor has AES-NI and SSSE3 (detected at run time with the
        /// feature `std`), never with `--cfg quadric_mqom_backend="portable"`.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (!cfg!(quadric_mqom_backend = "portable")
                && has_x86_feature!("aes")
                && has_x86_feature!("ssse3"))
            .then_some(Self(()))
        }
    }
}

/// Whether the AES instructions serve: never with `--cfg quadric_mqom_backend="portable"`. Their
/// variants hold the proof of their check ([`proof`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    Bitsliced,
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Armv8(proof::Armv8),
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    AesNi(proof::AesNi),
}

impl Backend {
    /// The backend of this processor (the standard library caches the detection).
    #[inline]
    pub(crate) fn detect() -> Self {
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if let Some(p) = proof::Armv8::detect() {
            return Self::Armv8(p);
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(p) = proof::AesNi::detect() {
            return Self::AesNi(p);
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
        let imp = match backend {
            Backend::Bitsliced => Imp::Bitsliced(CompactKey::new(key)),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            Backend::Armv8(p) => Imp::Armv8(armv8::Keys::from_key(p, key)),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::AesNi(p) => Imp::AesNi(aesni::Keys::from_key(p, key)),
        };
        Self {
            lambda: key.len(),
            imp,
        }
    }

    /// A cipher of λ = `lambda` bytes on the backend of this processor whose round keys are still
    /// to come: the place that [`Cipher::schedule_many`] fills.
    pub(crate) fn unscheduled(lambda: usize) -> Self {
        let imp = match Backend::detect() {
            Backend::Bitsliced => Imp::Bitsliced(CompactKey::ZERO),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            Backend::Armv8(p) => Imp::Armv8(armv8::Keys::zero(p)),
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::AesNi(p) => Imp::AesNi(aesni::Keys::zero(p)),
        };
        Self { lambda, imp }
    }

    /// Schedules key `i` of `keys` (`N` keys of λ = `lambda` bytes) into `out[i]` for every `i`,
    /// ciphers of this processor's backend ([`Cipher::unscheduled`]): on the AES instructions the
    /// rounds of the `N` schedules interleaved and the round keys written into the ciphers in
    /// place, where `N` ciphers made one after the other each wait for one chain of dependent
    /// instructions (the schedules one after the other took 3.8 % of the signing of
    /// L1-gf16-fast-ct on an AMD EPYC 9B14). The bitsliced keys are compressed one after the
    /// other. Public keys.
    pub(crate) fn schedule_many<const N: usize>(out: [&mut Self; N], lambda: usize, keys: &[u8]) {
        assert_eq!(keys.len(), N * lambda, "N keys of λ bytes");
        match Backend::detect() {
            Backend::Bitsliced => Self::schedule_bitsliced(out, lambda, keys),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            Backend::Armv8(_) => {
                let slots = out.map(|c| {
                    c.lambda = lambda;
                    match &mut c.imp {
                        Imp::Armv8(k) => k,
                        _ => unreachable!("a cipher of this backend"),
                    }
                });
                // SAFETY: the processor has the AES instructions: every key schedule of this
                // backend holds the proof (`proof::Armv8`).
                unsafe { armv8::Keys::schedule_many(slots, keys, lambda) };
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Backend::AesNi(_) => {
                let slots = out.map(|c| {
                    c.lambda = lambda;
                    match &mut c.imp {
                        Imp::AesNi(k) => k,
                        _ => unreachable!("a cipher of this backend"),
                    }
                });
                // SAFETY: the processor has AES-NI and SSSE3: every key schedule of this backend
                // holds the proof (`proof::AesNi`).
                unsafe { aesni::Keys::schedule_many(slots, keys, lambda) };
            }
        }
    }

    /// [`Cipher::schedule_many`] in the bitsliced code: the keys compressed one after the other.
    /// Not inlined: in the callers of `schedule_many` (the five ciphers of `LeafCiphers::new`,
    /// with fat LTO on x86-64), the copies of the compressed keys called `memcpy` through
    /// registers that the instruction audit (`tools/doit`) could not follow on every path to the
    /// calls, a path that processors with the AES instructions never take.
    #[inline(never)]
    fn schedule_bitsliced<const N: usize>(out: [&mut Self; N], lambda: usize, keys: &[u8]) {
        for (i, c) in out.into_iter().enumerate() {
            c.lambda = lambda;
            c.imp = Imp::Bitsliced(CompactKey::new(&keys[i * lambda..(i + 1) * lambda]));
        }
    }

    /// λ in bytes.
    pub(crate) fn lambda(&self) -> usize {
        self.lambda
    }

    /// Whether the cipher is bitsliced (no AES instructions, or the portable configuration).
    pub(crate) fn is_bitsliced(&self) -> bool {
        matches!(self.imp, Imp::Bitsliced(_))
    }

    /// How many blocks to encrypt together under this key: a bitsliced state's (four AES or two
    /// Rijndael-256 blocks), on NEON and SSE2 two states' (eight or four), which its rounds take at
    /// once whether the second state holds blocks or not, or on the AES instructions enough to keep
    /// them busy (32 AES or 16 Rijndael-256 blocks, four groups in flight).
    pub(crate) fn batch(&self) -> usize {
        let wide = self.lambda != 16;
        match self.imp {
            Imp::Bitsliced(_) => {
                let states = if cfg!(any(
                    all(
                        target_arch = "aarch64",
                        target_feature = "neon",
                        target_endian = "little"
                    ),
                    all(
                        any(target_arch = "x86_64", target_arch = "x86"),
                        target_feature = "sse2"
                    )
                )) {
                    2
                } else {
                    1
                };
                states * if wide { 2 } else { 4 }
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
            Imp::Bitsliced(k) => k.encrypt_blocks(lambda, data),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            // SAFETY: the processor has the AES instructions: the keys hold the proof
            // (`proof::Armv8`).
            Imp::Armv8(keys) => unsafe { armv8::encrypt(keys, lambda, None, data) },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            // SAFETY: the processor has AES-NI and SSSE3: the keys hold the proof (`proof::AesNi`).
            Imp::AesNi(keys) => unsafe { aesni::encrypt(keys, lambda, None, data) },
        }
    }
}

impl Cipher {
    /// Encrypts every λ-byte block of `src` into `dst`, of the same length, a multiple of λ: on
    /// the AES instructions without a copy, in the bitsliced code as a copy encrypted in place.
    pub(crate) fn encrypt_blocks_into(&self, src: &[u8], dst: &mut [u8]) {
        let lambda = self.lambda;
        assert_eq!(src.len(), dst.len());
        assert_eq!(dst.len() % lambda, 0, "whole blocks");
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if let Imp::Armv8(keys) = &self.imp {
            // SAFETY: the processor has the AES instructions: the keys hold the proof
            // (`proof::Armv8`).
            unsafe { armv8::encrypt(keys, lambda, Some(src), dst) };
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Imp::AesNi(keys) = &self.imp {
            // SAFETY: the processor has AES-NI and SSSE3: the keys hold the proof (`proof::AesNi`).
            unsafe { aesni::encrypt(keys, lambda, Some(src), dst) };
            return;
        }
        dst.copy_from_slice(src);
        self.encrypt_blocks(dst);
    }
}

/// Two bitsliced ciphers of one λ whose round keys are expanded once for many calls: the two keys
/// of the grinding ([`Self::of`]), each batch of nonces one bitsliced state under each key (four
/// AES or two Rijndael-256 blocks a key), both encrypted in one call of the two-state rounds on
/// NEON and SSE2. [`Cipher::encrypt_blocks`] expands a compressed key on the stack at every call
/// and fills two states of the same key, so that a grinding by batches of it expanded both keys
/// for each batch and encrypted up to four nonces past the one it found, where the grinding is
/// short more than the code of 0.1.4 (one state of 64-bit words a call, the keys expanded once).
/// Public data (the keys and the nonces).
pub(crate) struct BitslicedPair {
    a: Bitsliced,
    b: Bitsliced,
}

impl BitslicedPair {
    /// The pair of `a` and `b`, of the same λ, where both are bitsliced, `None` on the AES
    /// instructions, whose round keys are already in place.
    pub(crate) fn of(a: &Cipher, b: &Cipher) -> Option<Self> {
        assert_eq!(a.lambda, b.lambda);
        match (&a.imp, &b.imp) {
            (Imp::Bitsliced(ka), Imp::Bitsliced(kb)) => Some(Self {
                a: ka.expand(a.lambda),
                b: kb.expand(b.lambda),
            }),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// How many blocks a call takes under each key: one bitsliced state's, four AES blocks or two
    /// Rijndael-256 blocks.
    pub(crate) fn batch(&self) -> usize {
        if self.a.wide { 2 } else { 4 }
    }

    /// Encrypts in place the λ-byte blocks of `a` under the first key and those of `b` under the
    /// second, at most [`Self::batch`] of each: on NEON and SSE2 in one call of the two-state
    /// rounds, elsewhere one state after the other.
    pub(crate) fn encrypt(&self, lambda: usize, a: &mut [u8], b: &mut [u8]) {
        let most = self.batch() * lambda;
        assert!(a.len() <= most && b.len() <= most);
        debug_assert!(
            a.len().is_multiple_of(lambda) && b.len().is_multiple_of(lambda),
            "whole blocks"
        );
        #[cfg(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        ))]
        encrypt_states(&self.a.skey, &self.b.skey, self.a.rounds, lambda, a, b);
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        )))]
        {
            self.a.encrypt_group(lambda, a);
            self.b.encrypt_group(lambda, b);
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
        Backend::Bitsliced => encrypt_each_bitsliced(lambda, keys, data),
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        // SAFETY: the processor has the AES instructions: the backend holds the proof
        // (`proof::Armv8`).
        Backend::Armv8(_) => unsafe { armv8::encrypt_each(lambda, keys, data) },
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        // SAFETY: the processor has AES-NI and SSSE3: the backend holds the proof (`proof::AesNi`).
        Backend::AesNi(_) => unsafe { aesni::encrypt_each(lambda, keys, data) },
    }
}

/// [`encrypt_each`] in the bitsliced code: up to four AES or two Rijndael-256 keys a state, on
/// NEON and SSE2 two states at once.
fn encrypt_each_bitsliced(lambda: usize, keys: &[u8], data: &mut [u8]) {
    let per_state = if lambda == 16 { 4 } else { 2 };
    // the round keys of the two states, scheduled in place for every pair
    #[cfg(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    ))]
    let (mut ska, mut skb) = ([0u64; MAX_SKEY], [0u64; MAX_SKEY]);
    #[cfg(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    ))]
    for (k, d) in keys
        .chunks(2 * per_state * lambda)
        .zip(data.chunks_mut(2 * per_state * lambda))
    {
        let (ka, kb) = k.split_at(k.len().min(per_state * lambda));
        let (a, b) = d.split_at_mut(d.len().min(per_state * lambda));
        let rounds = keys_into(ka, lambda, &mut ska);
        // a second state without blocks takes the first one's keys
        let kb: &[u64] = if kb.is_empty() {
            &ska
        } else {
            keys_into(kb, lambda, &mut skb);
            &skb
        };
        encrypt_states(&ska, kb, rounds, lambda, a, b);
    }
    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    )))]
    for (k, d) in keys
        .chunks(per_state * lambda)
        .zip(data.chunks_mut(per_state * lambda))
    {
        Bitsliced::with_keys(k, lambda).encrypt_group(lambda, d);
    }
}

/// The bitsliced round keys of a key, compressed: they hold the same key in every block of a
/// state, so each 64-bit word repeats a bit over the four lanes of a nibble (AES, four blocks) or
/// over the two lanes of a pair of bits (Rijndael-256, two blocks), and the words of a round pack
/// four (AES) or two (Rijndael-256) to a word, two or four words a round (the `comp_skey` of
/// BearSSL's `br_aes_ct64_keysched`): 176 or 480 bytes, no more than the keys of the AES
/// instructions. The encryption expands them into the eight words a round of [`Bitsliced`] on
/// the stack (`br_aes_ct64_skey_expand`), once a call. Public data (the keys are public).
#[derive(Clone)]
struct CompactKey {
    /// Two words a round for AES-128 (11 rounds keys), four for Rijndael-256 (15).
    words: [u64; MAX_SKEY / 2],
}

impl CompactKey {
    /// No round keys, the place that [`Cipher::schedule_many`] fills.
    const ZERO: Self = Self {
        words: [0; MAX_SKEY / 2],
    };
}

/// The masks of the lanes of a nibble (AES) and of a pair of bits (Rijndael-256).
const NIBBLE_LANE: u64 = 0x1111_1111_1111_1111;
const PAIR_LANE: u64 = 0x5555_5555_5555_5555;

impl CompactKey {
    /// The compressed round keys of `key` (λ = 16, 24 or 32 bytes). Not inlined, so that its
    /// frame (the round-key words) exists on the bitsliced path only.
    #[inline(never)]
    fn new(key: &[u8]) -> Self {
        let mut w = [0u32; MAX_SKEY];
        let (nb, rounds) = key_words_into(key, &mut w);
        let mut words = [0u64; MAX_SKEY / 2];
        for round in 0..=rounds {
            let q = round_state(&w[nb * round..nb * round + nb]);
            if nb == 8 {
                // the bits of a pair are equal: the even ones of word 2j, the odd ones of 2j + 1
                for j in 0..4 {
                    words[4 * round + j] = (q[2 * j] & PAIR_LANE) | (q[2 * j + 1] & !PAIR_LANE);
                }
            } else {
                // the bits of a nibble are equal: bit k of each nibble from word 4h + k
                for h in 0..2 {
                    words[2 * round + h] =
                        (0..4).fold(0, |c, k| c | (q[4 * h + k] & (NIBBLE_LANE << k)));
                }
            }
        }
        Self { words }
    }

    /// The round keys of [`Bitsliced`], eight words a round, for λ = `lambda` bytes, into `skey`.
    #[inline]
    fn expand_into(&self, lambda: usize, skey: &mut [u64; MAX_SKEY]) {
        let wide = lambda != 16;
        let rounds = if wide { 14 } else { 10 };
        if wide {
            for (k, &c) in skey.as_chunks_mut::<2>().0.iter_mut().zip(&self.words) {
                let (even, odd) = (c & PAIR_LANE, c & !PAIR_LANE);
                k[0] = even | (even << 1);
                k[1] = odd | (odd >> 1);
            }
        } else {
            for (k, &c) in skey[..8 * (rounds + 1)]
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(&self.words)
            {
                for (j, word) in k.iter_mut().enumerate() {
                    // 15 times each bit of a nibble's lane: the top nibble's bit leaves the word
                    // when shifted, so the difference wraps (as in BearSSL's unsigned C)
                    let x = (c >> j) & NIBBLE_LANE;
                    *word = (x << 4).wrapping_sub(x);
                }
            }
        }
    }

    /// The expanded round keys, a [`Bitsliced`] for λ = `lambda` bytes.
    fn expand(&self, lambda: usize) -> Bitsliced {
        let mut b = Bitsliced {
            skey: [0u64; MAX_SKEY],
            rounds: if lambda == 16 { 10 } else { 14 },
            wide: lambda != 16,
        };
        self.expand_into(lambda, &mut b.skey);
        b
    }

    /// Encrypts in place every λ-byte block of `data` under the expanded round keys, which live
    /// in this function's frame only (the frames of the AES instructions' paths stay as they are).
    #[inline(never)]
    fn encrypt_blocks(&self, lambda: usize, data: &mut [u8]) {
        let mut b = Bitsliced {
            skey: [0u64; MAX_SKEY],
            rounds: if lambda == 16 { 10 } else { 14 },
            wide: lambda != 16,
        };
        self.expand_into(lambda, &mut b.skey);
        b.encrypt_blocks(lambda, data);
    }
}

/// The bitsliced words of one round key (`nb` words) copied into every block of a state.
fn round_state(rk: &[u32]) -> [u64; 8] {
    let mut state = [0u64; 8];
    if rk.len() == 8 {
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
    state
}

/// The bitsliced round keys of up to four AES keys or two Rijndael-256 keys (λ bytes each), one per
/// block lane in the order of `Bitsliced::encrypt_group`'s blocks, into `skey` in place, the
/// lanes without a key zero: the number of rounds. The words of one key at a time, written into
/// the round keys in place: the derivations of the big tree schedule a key for every node, and
/// copies of every key's words and of the schedule had shown in the profile of the low-memory
/// mode's verification with the bitsliced code.
fn keys_into(keys: &[u8], lambda: usize, skey: &mut [u64; MAX_SKEY]) -> usize {
    let wide = lambda != 16;
    let rounds = if wide { 14 } else { 10 };
    let words = 8 * (rounds + 1);
    // the lanes without a key: zero words, in every round
    let (count, lanes) = (keys.len() / lambda, if wide { 2 } else { 4 });
    for q in skey[..words].as_chunks_mut::<8>().0 {
        for b in count..lanes {
            (q[b], q[b + 4]) = (0, 0);
            if wide {
                (q[b + 2], q[b + 6]) = (0, 0);
            }
        }
    }
    let mut w = [0u32; MAX_SKEY];
    for (b, key) in keys.chunks(lambda).enumerate() {
        let (nb, _) = key_words_into(key, &mut w);
        for (round, q) in skey[..words].as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let rk = &w[nb * round..nb * round + nb];
            if wide {
                let rk = rijndael_interleave_in(rk.try_into().expect("eight words"));
                (q[b], q[b + 4]) = interleave_in(&rk[..4]);
                (q[b + 2], q[b + 6]) = interleave_in(&rk[4..]);
            } else {
                (q[b], q[b + 4]) = interleave_in(rk);
            }
        }
    }
    for q in skey[..words].as_chunks_mut::<8>().0 {
        ortho(q);
    }
    rounds
}

/// A key bitsliced into every lane of the "ct64" representation, its round keys expanded.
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
    /// The round keys of `words` (`nb` words a round), the key copied into every lane, expanded
    /// whole: the reference of [`CompactKey`] in the tests.
    #[cfg(test)]
    fn new(words: &[u32], nb: usize, rounds: usize) -> Self {
        let mut skey = [0u64; MAX_SKEY];
        for round in 0..=rounds {
            skey[8 * round..8 * round + 8]
                .copy_from_slice(&round_state(&words[nb * round..nb * round + nb]));
        }
        Self {
            skey,
            rounds,
            wide: nb == 8,
        }
    }

    /// The round keys of up to four AES keys or two Rijndael-256 keys, one per block lane, in
    /// the order of the blocks of [`Self::encrypt_group`] (unused lanes get zero keys).
    #[cfg(any(
        test,
        not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        ))
    ))]
    fn with_keys(keys: &[u8], lambda: usize) -> Self {
        let mut skey = [0u64; MAX_SKEY];
        let rounds = keys_into(keys, lambda, &mut skey);
        Self {
            skey,
            rounds,
            wide: lambda != 16,
        }
    }

    /// Encrypts in place every λ-byte block of `data`: on NEON and SSE2 two bitsliced states at
    /// once.
    fn encrypt_blocks(&self, lambda: usize, data: &mut [u8]) {
        let per_state = if self.wide { 2 } else { 4 };
        #[cfg(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        ))]
        for pair in data.chunks_mut(2 * per_state * lambda) {
            let (a, b) = pair.split_at_mut(pair.len().min(per_state * lambda));
            encrypt_states(&self.skey, &self.skey, self.rounds, lambda, a, b);
        }
        #[cfg(not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        )))]
        for group in data.chunks_mut(per_state * lambda) {
            self.encrypt_group(lambda, group);
        }
    }

    /// One bitsliced state: up to four AES blocks or two Rijndael-256 blocks of `group`.
    #[cfg(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    ))]
    #[cfg(test)]
    fn encrypt_group(&self, lambda: usize, group: &mut [u8]) {
        encrypt_states(&self.skey, &self.skey, self.rounds, lambda, group, &mut []);
    }

    /// One bitsliced state: up to four AES blocks or two Rijndael-256 blocks of `group`.
    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    )))]
    fn encrypt_group(&self, lambda: usize, group: &mut [u8]) {
        self.encrypt_words(lambda, group);
    }

    /// One bitsliced state in 64-bit words, the code of the targets without NEON or SSE2 (and of
    /// the tests everywhere): up to four AES blocks or two Rijndael-256 blocks of `group`.
    #[cfg(any(
        test,
        not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        ))
    ))]
    fn encrypt_words(&self, lambda: usize, group: &mut [u8]) {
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

    /// The rounds on a bitsliced state in 64-bit words.
    #[cfg(any(
        test,
        not(any(
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ),
            all(
                any(target_arch = "x86_64", target_arch = "x86"),
                target_feature = "sse2"
            )
        ))
    ))]
    fn rounds(&self, q: &mut [u64; 8]) {
        encrypt_rounds(q, |i| self.skey[i], self.rounds, self.wide);
    }
}

/// The rounds of Enc on a bitsliced state (or on NEON and SSE2 two states), word `i` of the round
/// keys (round key `r` the words `8r..8r + 8`) from `key(i)`: a copy of the rounds for each width
/// of the block, whose row shifts take their masks and their shifts as constants (with the width
/// a value, the compiler had turned them into selected masks and shifts by a vector of counts,
/// which SSE2 has no instruction for). This and the steps below always inline into each backend's
/// kernel (`neon::encrypt_states`, `sse2::encrypt_states`, the 64-bit words), as the build of
/// 0.1.6 had them: left to the compiler, a later build kept `encrypt_rounds` and `shift_rows`
/// functions of their own, called each round, and signed with the bitsliced cipher on the Apple M4
/// in 1.19 times the time.
#[inline(always)]
fn encrypt_rounds<T: Slice>(q: &mut [T; 8], key: impl Fn(usize) -> T, rounds: usize, wide: bool) {
    if wide {
        rounds_of_width::<T, true>(q, key, rounds);
    } else {
        rounds_of_width::<T, false>(q, key, rounds);
    }
}

/// [`encrypt_rounds`] for Rijndael-256 (`WIDE`) or AES-128.
#[inline(always)]
fn rounds_of_width<T: Slice, const WIDE: bool>(
    q: &mut [T; 8],
    key: impl Fn(usize) -> T,
    rounds: usize,
) {
    add_round_key(q, &key, 0);
    for round in 1..rounds {
        sbox(q);
        shift_rows::<T, WIDE>(q);
        mix_columns(q);
        add_round_key(q, &key, round);
    }
    sbox(q);
    shift_rows::<T, WIDE>(q);
    add_round_key(q, &key, rounds);
}

/// The bytes of a bitsliced state, for its wiping.
#[cfg(any(
    test,
    not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    ))
))]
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
#[cfg(any(
    test,
    not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    ))
))]
fn rijndael_interleave_out(w: &[u32; 8]) -> [u32; 8] {
    [w[0], w[4], w[1], w[5], w[2], w[6], w[3], w[7]]
}

/// Spreads four words of a block over two 64-bit words (`br_aes_ct64_interleave_in`).
fn interleave_in(w: &[u32]) -> (u64, u64) {
    // on x86-64 and x86 by 32-bit halves in general registers: on x86 LLVM vectorized the loop
    // below with SSE2's `ANDPS`, `ORPS`, `SHUFPS` and `CVTTPS2DQ`, outside Intel's list
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let spread = |w: u32| -> u64 {
            let w = crate::barrier::opaque(u64::from(w)) as u32;
            let (lo, hi) = (w & 0xffff, w >> 16);
            let (lo, hi) = (
                (lo | (lo << 8)) & 0x00ff_00ff,
                (hi | (hi << 8)) & 0x00ff_00ff,
            );
            crate::barrier::opaque(u64::from(lo) | (u64::from(hi) << 32))
        };
        let x = [spread(w[0]), spread(w[1]), spread(w[2]), spread(w[3])];
        return (x[0] | (x[2] << 8), x[1] | (x[3] << 8));
    }
    #[allow(unreachable_code)]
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
#[cfg(any(
    test,
    not(any(
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ),
        all(
            any(target_arch = "x86_64", target_arch = "x86"),
            target_feature = "sse2"
        )
    ))
))]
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

/// Exchanges the bits of word `i` under `lo` with those of word `j` under `hi`, `S` apart
/// (`SWAPN`).
#[inline(always)]
fn swap<T: Slice, const S: i32>(q: &mut [T; 8], i: usize, j: usize, lo: u64, hi: u64) {
    let (a, b) = (q[i], q[j]);
    q[i] = (a & T::splat(lo)) | (b & T::splat(lo)).shl::<S>();
    q[j] = (a & T::splat(hi)).shr::<S>() | (b & T::splat(hi));
}

/// The transposition into and out of the bitsliced representation (`br_aes_ct64_ortho`).
#[inline(always)]
fn ortho<T: Slice>(q: &mut [T; 8]) {
    for v in q.iter_mut() {
        *v = v.opaque();
    }
    const L2: u64 = 0x5555_5555_5555_5555;
    const H2: u64 = 0xaaaa_aaaa_aaaa_aaaa;
    const L4: u64 = 0x3333_3333_3333_3333;
    const H4: u64 = 0xcccc_cccc_cccc_cccc;
    const L8: u64 = 0x0f0f_0f0f_0f0f_0f0f;
    const H8: u64 = 0xf0f0_f0f0_f0f0_f0f0;
    for i in [0, 2, 4, 6] {
        swap::<T, 1>(q, i, i + 1, L2, H2);
    }
    for (i, j) in [(0, 2), (1, 3), (4, 6), (5, 7)] {
        swap::<T, 2>(q, i, j, L4, H4);
    }
    for i in 0..4 {
        swap::<T, 4>(q, i, i + 4, L8, H8);
    }
}

/// The S-box on every byte of a bitsliced state: the circuit of Boyar and Peralta
/// (`br_aes_ct64_bitslice_Sbox`, eprint 2009/191). `x0` is the high bit.
#[allow(clippy::many_single_char_names)]
#[inline(always)]
fn sbox<T: Slice>(q: &mut [T; 8]) {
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

#[inline(always)]
fn add_round_key<T: Slice>(q: &mut [T; 8], key: &impl Fn(usize) -> T, round: usize) {
    for (i, x) in q.iter_mut().enumerate() {
        // a chain of loads, XORs and stores: on x86 the words of `u64` stay in general registers
        // (`Slice::opaque`), where the compiler took `VXORPS` for them with AVX
        *x = (*x ^ key(8 * round + i)).opaque();
    }
}

/// ShiftRows: the rows rotate by 0, 1, 2, 3 columns for AES and by 0, 1, 3, 4 for Rijndael-256
/// (`WIDE`).
#[inline(always)]
fn shift_rows<T: Slice, const WIDE: bool>(q: &mut [T; 8]) {
    for x in q.iter_mut() {
        *x = x.shift_rows::<WIDE>();
    }
}

/// MixColumns on a bitsliced state.
#[inline(always)]
fn mix_columns<T: Slice>(q: &mut [T; 8]) {
    let r = q.map(|x| x.rotr16());
    let rot32 = |x: T| x.rotl32();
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

/// Encrypts in place the blocks of `a` and of `b`, a bitsliced state each (up to four AES-128
/// blocks or two Rijndael-256 blocks of λ bytes, `b` possibly empty), under the bitsliced round
/// keys `ka` and `kb` (eight words a round), `rounds` rounds: the two states at once, on NEON or
/// SSE2.
#[cfg(any(
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ),
    all(
        any(target_arch = "x86_64", target_arch = "x86"),
        target_feature = "sse2"
    )
))]
#[inline(always)]
fn encrypt_states(
    ka: &[u64],
    kb: &[u64],
    rounds: usize,
    lambda: usize,
    a: &mut [u8],
    b: &mut [u8],
) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the target enables NEON (the cfg).
    unsafe {
        neon::encrypt_states(ka, kb, rounds, lambda, a, b)
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    // SAFETY: the target enables SSE2 (the cfg).
    unsafe {
        sse2::encrypt_states(ka, kb, rounds, lambda, a, b)
    };
}

/// The bitsliced Enc on NEON: two bitsliced states at once, word `i` of each in one register
/// (lane 0 the first state's, lane 1 the second's), through the circuit of the scalar code
/// ([`Slice`]). The blocks go from memory into vector registers by loads and back by stores, and
/// the round keys (public) by loads too, so that nothing passes between general and vector
/// registers: the compiler had vectorized parts of the scalar rounds and of the interleaving and
/// moved the S-box's outputs and the plaintext words into vector registers by `FMOV` (general),
/// which Arm's DIT does not cover. Every instruction on the blocks is one that DIT covers
/// (DDI 0487 M.d, rustc 1.100 on Linux: EOR, AND, ORR, BIC, MVN, BSL, BIT, BIF, SHL, USHR, USRA,
/// REV64, USHLL, USHLL2, UZP1, ZIP1, ZIP2, LDR, LDP, STR, STP, on macOS also EOR3 and XAR).
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod neon {
    use core::arch::aarch64::{
        uint32x4_t, uint64x2_t, vandq_u64, vcombine_u64, vdupq_n_u64, veorq_u64, vget_low_u32,
        vld1_u64, vld1q_u8, vmovl_high_u32, vmovl_u32, vmovn_high_u64, vmovn_u64, vmvnq_u32,
        vorrq_u64, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vreinterpretq_u32_u64,
        vreinterpretq_u64_u32, vshlq_n_u64, vshrq_n_u64, vsriq_n_u64, vst1q_u8, vuzp1q_u32,
        vuzp2q_u32, vzip1q_u32, vzip1q_u64, vzip2q_u32, vzip2q_u64,
    };

    use super::{Slice, encrypt_rounds, ortho};

    /// Word `i` of two bitsliced states.
    #[derive(Clone, Copy)]
    pub(super) struct Pair(uint64x2_t);

    impl core::ops::BitXor for Pair {
        type Output = Self;
        #[inline(always)]
        fn bitxor(self, o: Self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { veorq_u64(self.0, o.0) })
        }
    }

    impl core::ops::BitAnd for Pair {
        type Output = Self;
        #[inline(always)]
        fn bitand(self, o: Self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vandq_u64(self.0, o.0) })
        }
    }

    impl core::ops::BitOr for Pair {
        type Output = Self;
        #[inline(always)]
        fn bitor(self, o: Self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vorrq_u64(self.0, o.0) })
        }
    }

    impl core::ops::Not for Pair {
        type Output = Self;
        #[inline(always)]
        fn not(self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(self.0))) })
        }
    }

    impl Slice for Pair {
        #[inline(always)]
        fn splat(v: u64) -> Self {
            // constants only (the masks)
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vdupq_n_u64(v) })
        }

        #[inline(always)]
        fn shl<const N: i32>(self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vshlq_n_u64::<N>(self.0) })
        }

        #[inline(always)]
        fn shr<const N: i32>(self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vshrq_n_u64::<N>(self.0) })
        }

        #[inline(always)]
        fn rotr16(self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vsriq_n_u64::<16>(vshlq_n_u64::<48>(self.0), self.0) })
        }

        #[inline(always)]
        fn rotl32(self) -> Self {
            // SAFETY: the target enables NEON (the module's cfg).
            Self(unsafe { vsriq_n_u64::<32>(vshlq_n_u64::<32>(self.0), self.0) })
        }
    }

    /// The bytes of each 32-bit word of two 64-bit lanes spread to every other byte
    /// (`interleave_in`'s steps).
    #[target_feature(enable = "neon")]
    #[inline]
    fn spread(x: uint64x2_t) -> uint64x2_t {
        let x = vandq_u64(
            vorrq_u64(x, vshlq_n_u64::<16>(x)),
            vdupq_n_u64(0x0000_ffff_0000_ffff),
        );
        vandq_u64(
            vorrq_u64(x, vshlq_n_u64::<8>(x)),
            vdupq_n_u64(0x00ff_00ff_00ff_00ff),
        )
    }

    /// [`spread`] undone, the word in the low 32 bits of each lane (`interleave_out`'s steps).
    #[target_feature(enable = "neon")]
    #[inline]
    fn squeeze(x: uint64x2_t) -> uint64x2_t {
        let x = vandq_u64(
            vorrq_u64(x, vshrq_n_u64::<8>(x)),
            vdupq_n_u64(0x0000_ffff_0000_ffff),
        );
        vorrq_u64(x, vshrq_n_u64::<16>(x))
    }

    /// The words `(q[b], q[b + 4])` of one state from four words of a block, as `interleave_in`:
    /// the bytes of each word spread to every other byte, the words 2 and 3 a byte up.
    #[target_feature(enable = "neon")]
    #[inline]
    fn interleave4(w: uint32x4_t) -> uint64x2_t {
        let (lo, hi) = (
            spread(vmovl_u32(vget_low_u32(w))),
            spread(vmovl_high_u32(w)),
        );
        vorrq_u64(lo, vshlq_n_u64::<8>(hi))
    }

    /// The four words of a block from `(q[b], q[b + 4])` of one state, as `interleave_out`.
    #[target_feature(enable = "neon")]
    #[inline]
    fn deinterleave4(p: uint64x2_t) -> uint32x4_t {
        let m8 = vdupq_n_u64(0x00ff_00ff_00ff_00ff);
        let (lo, hi) = (
            squeeze(vandq_u64(p, m8)),
            squeeze(vandq_u64(vshrq_n_u64::<8>(p), m8)),
        );
        vmovn_high_u64(vmovn_u64(lo), hi)
    }

    /// Sixteen bytes as four little-endian words.
    #[target_feature(enable = "neon")]
    #[inline]
    fn load(bytes: &[u8]) -> uint32x4_t {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes.
        vreinterpretq_u32_u8(unsafe { vld1q_u8(bytes.as_ptr()) })
    }

    /// Four words as sixteen little-endian bytes.
    #[target_feature(enable = "neon")]
    #[inline]
    fn store(bytes: &mut [u8], w: uint32x4_t) {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes.
        unsafe { vst1q_u8(bytes.as_mut_ptr(), vreinterpretq_u8_u32(w)) }
    }

    /// `(q[b], q[b + 4])` and `(q[b + 2], q[b + 6])` of one state from the Rijndael-256 block `b`
    /// of `data` (λ bytes, the λ = 24 block padded with zeros), zeros if `data` has no such block:
    /// the even words, then the odd ones (`rijndael_interleave_in`).
    #[target_feature(enable = "neon")]
    #[inline]
    fn load_wide(data: &[u8], b: usize, lambda: usize) -> (uint64x2_t, uint64x2_t) {
        let Some(block) = data.get(lambda * b..lambda * (b + 1)) else {
            return (vdupq_n_u64(0), vdupq_n_u64(0));
        };
        let mut pad = [0u8; 32];
        let src: &[u8] = if lambda == 32 {
            block
        } else {
            pad[..24].copy_from_slice(block);
            &pad
        };
        let (v0, v1) = (load(src), load(&src[16..]));
        (
            interleave4(vuzp1q_u32(v0, v1)),
            interleave4(vuzp2q_u32(v0, v1)),
        )
    }

    /// The Rijndael-256 block `b` of `data` (λ bytes) from its even and odd pairs, as
    /// [`load_wide`] reversed, if `data` has the block.
    #[target_feature(enable = "neon")]
    #[inline]
    fn store_wide(data: &mut [u8], b: usize, lambda: usize, even: uint64x2_t, odd: uint64x2_t) {
        let Some(block) = data.get_mut(lambda * b..lambda * (b + 1)) else {
            return;
        };
        let (e, o) = (deinterleave4(even), deinterleave4(odd));
        let (lo, hi) = (vzip1q_u32(e, o), vzip2q_u32(e, o));
        if lambda == 32 {
            store(block, lo);
            store(&mut block[16..], hi);
        } else {
            let mut pad = [0u8; 32];
            store(&mut pad, lo);
            store(&mut pad[16..], hi);
            block.copy_from_slice(&pad[..24]);
        }
    }

    /// `(q[b], q[b + 4])` of one state from a sixteen-byte block.
    #[target_feature(enable = "neon")]
    #[inline]
    fn block_words(block: &[u8]) -> uint64x2_t {
        interleave4(load(block))
    }

    /// Encrypts in place the blocks of `a` and of `b`, a bitsliced state each (up to four AES-128
    /// blocks or two Rijndael-256 blocks of λ bytes, `b` possibly empty), under the bitsliced round
    /// keys `ka` and `kb` (eight words a round), `rounds` rounds.
    #[target_feature(enable = "neon")]
    #[inline(never)]
    pub(super) fn encrypt_states(
        ka: &[u64],
        kb: &[u64],
        rounds: usize,
        lambda: usize,
        a: &mut [u8],
        b: &mut [u8],
    ) {
        let wide = lambda != 16;
        let zero = vdupq_n_u64(0);
        let mut q = [Pair(zero); 8];
        if wide {
            for blk in 0..2 {
                let (ea, oa) = load_wide(a, blk, lambda);
                let (eb, ob) = load_wide(b, blk, lambda);
                (q[blk], q[blk + 4]) = (Pair(vzip1q_u64(ea, eb)), Pair(vzip2q_u64(ea, eb)));
                (q[blk + 2], q[blk + 6]) = (Pair(vzip1q_u64(oa, ob)), Pair(vzip2q_u64(oa, ob)));
            }
        } else {
            for blk in 0..4 {
                let (pa, pb) = (
                    a.get(16 * blk..16 * blk + 16)
                        .map_or(zero, |block| block_words(block)),
                    b.get(16 * blk..16 * blk + 16)
                        .map_or(zero, |block| block_words(block)),
                );
                (q[blk], q[blk + 4]) = (Pair(vzip1q_u64(pa, pb)), Pair(vzip2q_u64(pa, pb)));
            }
        }
        ortho(&mut q);
        let words = 8 * (rounds + 1);
        assert!(ka.len() >= words && kb.len() >= words);
        // the round keys (public) loaded word by word into the lanes, no move from a general
        // register
        let key = |i: usize| {
            assert!(i < words);
            // SAFETY: `i` is below `words`, inside both key arrays, and the target enables NEON.
            Pair(unsafe {
                vcombine_u64(vld1_u64(ka.as_ptr().add(i)), vld1_u64(kb.as_ptr().add(i)))
            })
        };
        encrypt_rounds(&mut q, key, rounds, wide);
        ortho(&mut q);
        if wide {
            for blk in 0..2 {
                let (e, o) = (q[blk].0, q[blk + 4].0);
                let (e2, o2) = (q[blk + 2].0, q[blk + 6].0);
                store_wide(a, blk, lambda, vzip1q_u64(e, o), vzip1q_u64(e2, o2));
                store_wide(b, blk, lambda, vzip2q_u64(e, o), vzip2q_u64(e2, o2));
            }
        } else {
            for blk in 0..4 {
                let (lo, hi) = (q[blk].0, q[blk + 4].0);
                if let Some(block) = a.get_mut(16 * blk..16 * blk + 16) {
                    store(block, deinterleave4(vzip1q_u64(lo, hi)));
                }
                if let Some(block) = b.get_mut(16 * blk..16 * blk + 16) {
                    store(block, deinterleave4(vzip2q_u64(lo, hi)));
                }
            }
        }
    }
}

/// The bitsliced Enc on SSE2, which every x86-64 processor has, and x86 (32-bit) where the target
/// enables it (`i686` does): two bitsliced states at once, word `i` of each in one 128-bit
/// register (the low half the first state's, the high half the second's), through the circuit of
/// the scalar code ([`Slice`]), as on NEON. A rotation of the 64-bit words by 32 bits is a shuffle
/// of their 32-bit halves (`PSHUFD`), by 16 bits a shuffle of their 16-bit quarters (`PSHUFLW`,
/// `PSHUFHW`), and ShiftRows rotates each 16-bit quarter by products (`PMULLW`, `PMULHUW`). The
/// blocks are loaded into the registers and stored from them, the round keys (public) loaded as
/// they are read. No instruction depends on the data for its time (bitwise operations, shifts,
/// shuffles and products by constants, loads and stores at public addresses), and each is on
/// Intel's list of data-operand-independent-timing instructions.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
mod sse2 {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{
        __m128i, _mm_loadl_epi64, _mm_loadu_si128, _mm_set1_epi32, _mm_set1_epi64x,
        _mm_setzero_si128, _mm_shufflehi_epi16, _mm_shufflelo_epi16, _mm_slli_epi64,
        _mm_srli_epi64, _mm_storeu_si128,
    };
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        __m128i, _mm_loadl_epi64, _mm_loadu_si128, _mm_set1_epi32, _mm_set1_epi64x,
        _mm_setzero_si128, _mm_shufflehi_epi16, _mm_shufflelo_epi16, _mm_slli_epi64,
        _mm_srli_epi64, _mm_storeu_si128,
    };

    use super::{Slice, encrypt_rounds, ortho};
    use crate::x86::v128;

    /// Word `i` of two bitsliced states.
    #[derive(Clone, Copy)]
    pub(super) struct Pair(__m128i);

    impl core::ops::BitXor for Pair {
        type Output = Self;
        #[inline(always)]
        fn bitxor(self, o: Self) -> Self {
            Self(v128::xor(self.0, o.0))
        }
    }

    impl core::ops::BitAnd for Pair {
        type Output = Self;
        #[inline(always)]
        fn bitand(self, o: Self) -> Self {
            Self(v128::and(self.0, o.0))
        }
    }

    impl core::ops::BitOr for Pair {
        type Output = Self;
        #[inline(always)]
        fn bitor(self, o: Self) -> Self {
            Self(v128::or(self.0, o.0))
        }
    }

    impl core::ops::Not for Pair {
        type Output = Self;
        #[inline(always)]
        fn not(self) -> Self {
            // SAFETY: the target enables SSE2 (the module's cfg).
            Self(v128::xor(self.0, unsafe { _mm_set1_epi32(-1) }))
        }
    }

    impl Slice for Pair {
        #[inline(always)]
        fn splat(v: u64) -> Self {
            // constants only (the masks)
            // SAFETY: the target enables SSE2 (the module's cfg).
            Self(unsafe { _mm_set1_epi64x(v as i64) })
        }

        #[inline(always)]
        fn shl<const N: i32>(self) -> Self {
            // SAFETY: the target enables SSE2 (the module's cfg).
            Self(unsafe { _mm_slli_epi64::<N>(self.0) })
        }

        #[inline(always)]
        fn shr<const N: i32>(self) -> Self {
            // SAFETY: the target enables SSE2 (the module's cfg).
            Self(unsafe { _mm_srli_epi64::<N>(self.0) })
        }

        #[inline(always)]
        fn rotr16(self) -> Self {
            // the 16-bit quarters (1, 2, 3, 0) of each word
            // SAFETY: the target enables SSE2 (the module's cfg).
            Self(unsafe { _mm_shufflehi_epi16::<0x39>(_mm_shufflelo_epi16::<0x39>(self.0)) })
        }

        #[inline(always)]
        fn rotl32(self) -> Self {
            // the 32-bit halves of each word swapped
            Self(v128::shuffle_epi32::<0xb1>(self.0))
        }

        /// Each 16-bit row rotated left by k bits as `x·2^k`, whose low 16 bits (`PMULLW`) are `x`
        /// shifted left by k and whose high 16 bits (`PMULHUW`) are `x` shifted right by 16 − k:
        /// their OR, four instructions with the copy for the nineteen of the masks and shifts.
        #[inline(always)]
        fn shift_rows<const WIDE: bool>(self) -> Self {
            // the factors 2^k of the rows, k = 0, 14, 10, 8 or 0, 12, 8, 4 (the trait's rotations)
            let k: u64 = if WIDE {
                0x0100_0400_4000_0001
            } else {
                0x0010_0100_1000_0001
            };
            // SAFETY: the target enables SSE2 (the module's cfg).
            let k = unsafe { _mm_set1_epi64x(k as i64) };
            Self(v128::or(
                v128::mullo_epi16(self.0, k),
                v128::mulhi_epu16(self.0, k),
            ))
        }
    }

    /// The bytes of each 32-bit word of two 64-bit lanes spread to every other byte
    /// (`interleave_in`'s steps).
    #[inline(always)]
    fn spread(x: __m128i) -> __m128i {
        // SAFETY: the target enables SSE2 (the module's cfg).
        unsafe {
            let x = v128::and(
                v128::or(x, _mm_slli_epi64::<16>(x)),
                _mm_set1_epi64x(0x0000_ffff_0000_ffff),
            );
            v128::and(
                v128::or(x, _mm_slli_epi64::<8>(x)),
                _mm_set1_epi64x(0x00ff_00ff_00ff_00ff),
            )
        }
    }

    /// [`spread`] undone, the word in the low 32 bits of each lane (`interleave_out`'s steps).
    #[inline(always)]
    fn squeeze(x: __m128i) -> __m128i {
        // SAFETY: the target enables SSE2 (the module's cfg).
        unsafe {
            let x = v128::and(
                v128::or(x, _mm_srli_epi64::<8>(x)),
                _mm_set1_epi64x(0x0000_ffff_0000_ffff),
            );
            v128::or(x, _mm_srli_epi64::<16>(x))
        }
    }

    /// The words `(q[b], q[b + 4])` of one state from four words of a block, as `interleave_in`:
    /// the bytes of each word spread to every other byte, the words 2 and 3 a byte up.
    #[inline(always)]
    fn interleave4(w: __m128i) -> __m128i {
        // SAFETY: the target enables SSE2 (the module's cfg).
        unsafe {
            let zero = _mm_setzero_si128();
            let (lo, hi) = (
                spread(v128::unpacklo_epi32(w, zero)),
                spread(v128::unpackhi_epi32(w, zero)),
            );
            v128::or(lo, _mm_slli_epi64::<8>(hi))
        }
    }

    /// The four words of a block from `(q[b], q[b + 4])` of one state, as `interleave_out`.
    #[inline(always)]
    fn deinterleave4(p: __m128i) -> __m128i {
        // SAFETY: the target enables SSE2 (the module's cfg).
        let (m8, shifted) = unsafe {
            (
                _mm_set1_epi64x(0x00ff_00ff_00ff_00ff),
                _mm_srli_epi64::<8>(p),
            )
        };
        let (lo, hi) = (squeeze(v128::and(p, m8)), squeeze(v128::and(shifted, m8)));
        // the low 32 bits of each lane, those of `lo` then those of `hi`
        v128::unpacklo_epi64(
            v128::shuffle_epi32::<0b10_00_10_00>(lo),
            v128::shuffle_epi32::<0b10_00_10_00>(hi),
        )
    }

    /// A word into the low half of a register, the high half zero (`MOVQ`).
    #[inline(always)]
    fn load_word(w: &u64) -> __m128i {
        // SAFETY: eight readable bytes (`w`), unaligned load.
        unsafe { _mm_loadl_epi64(core::ptr::from_ref(w).cast()) }
    }

    /// Sixteen bytes as four little-endian words.
    #[inline(always)]
    fn load(bytes: &[u8]) -> __m128i {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes, unaligned load.
        unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) }
    }

    /// Four words as sixteen little-endian bytes.
    #[inline(always)]
    fn store(bytes: &mut [u8], w: __m128i) {
        assert!(bytes.len() >= 16);
        // SAFETY: at least sixteen bytes, unaligned store.
        unsafe { _mm_storeu_si128(bytes.as_mut_ptr().cast(), w) }
    }

    /// `(q[b], q[b + 4])` and `(q[b + 2], q[b + 6])` of one state from the Rijndael-256 block `b`
    /// of `data` (λ bytes, the λ = 24 block padded with zeros), zeros if `data` has no such block:
    /// the even words, then the odd ones (`rijndael_interleave_in`).
    #[inline(always)]
    fn load_wide(data: &[u8], b: usize, lambda: usize) -> (__m128i, __m128i) {
        let Some(block) = data.get(lambda * b..lambda * (b + 1)) else {
            // SAFETY: the target enables SSE2 (the module's cfg).
            return unsafe { (_mm_setzero_si128(), _mm_setzero_si128()) };
        };
        let mut pad = [0u8; 32];
        let src: &[u8] = if lambda == 32 {
            block
        } else {
            pad[..24].copy_from_slice(block);
            &pad
        };
        // the words (0, 2, 1, 3) of each half
        let (v0, v1) = (
            v128::shuffle_epi32::<0b11_01_10_00>(load(src)),
            v128::shuffle_epi32::<0b11_01_10_00>(load(&src[16..])),
        );
        (
            interleave4(v128::unpacklo_epi64(v0, v1)),
            interleave4(v128::unpackhi_epi64(v0, v1)),
        )
    }

    /// The Rijndael-256 block `b` of `data` (λ bytes) from its even and odd pairs, as
    /// [`load_wide`] reversed, if `data` has the block.
    #[inline(always)]
    fn store_wide(data: &mut [u8], b: usize, lambda: usize, even: __m128i, odd: __m128i) {
        let Some(block) = data.get_mut(lambda * b..lambda * (b + 1)) else {
            return;
        };
        let (e, o) = (deinterleave4(even), deinterleave4(odd));
        let (lo, hi) = (v128::unpacklo_epi32(e, o), v128::unpackhi_epi32(e, o));
        store(block, lo);
        if lambda == 32 {
            store(&mut block[16..], hi);
        } else {
            // eight bytes by `MOVQ` in assembly: LLVM would store them by `MOVLPS`, which
            // Intel's list does not name
            let tail: &mut [u8; 8] = (&mut block[16..24]).try_into().expect("eight bytes");
            v128::storel_epi64(tail, hi);
        }
    }

    /// Encrypts in place the blocks of `a` and of `b`, a bitsliced state each (up to four AES-128
    /// blocks or two Rijndael-256 blocks of λ bytes, `b` possibly empty), under the bitsliced round
    /// keys `ka` and `kb` (eight words a round), `rounds` rounds.
    #[target_feature(enable = "sse2")]
    #[inline(never)]
    pub(super) fn encrypt_states(
        ka: &[u64],
        kb: &[u64],
        rounds: usize,
        lambda: usize,
        a: &mut [u8],
        b: &mut [u8],
    ) {
        let wide = lambda != 16;
        let zero = _mm_setzero_si128();
        let mut q = [Pair(zero); 8];
        if wide {
            for blk in 0..2 {
                let (ea, oa) = load_wide(a, blk, lambda);
                let (eb, ob) = load_wide(b, blk, lambda);
                (q[blk], q[blk + 4]) = (
                    Pair(v128::unpacklo_epi64(ea, eb)),
                    Pair(v128::unpackhi_epi64(ea, eb)),
                );
                (q[blk + 2], q[blk + 6]) = (
                    Pair(v128::unpacklo_epi64(oa, ob)),
                    Pair(v128::unpackhi_epi64(oa, ob)),
                );
            }
        } else {
            for blk in 0..4 {
                let (pa, pb) = (
                    a.get(16 * blk..16 * blk + 16)
                        .map_or(zero, |block| interleave4(load(block))),
                    b.get(16 * blk..16 * blk + 16)
                        .map_or(zero, |block| interleave4(load(block))),
                );
                (q[blk], q[blk + 4]) = (
                    Pair(v128::unpacklo_epi64(pa, pb)),
                    Pair(v128::unpackhi_epi64(pa, pb)),
                );
            }
        }
        ortho(&mut q);
        let words = 8 * (rounds + 1);
        let (ka, kb) = (&ka[..words], &kb[..words]);
        // the round keys (public), word `i` of each state into its lane (`MOVQ`, `PUNPCKLQDQ`)
        let key = |i: usize| Pair(v128::unpacklo_epi64(load_word(&ka[i]), load_word(&kb[i])));
        encrypt_rounds(&mut q, key, rounds, wide);
        ortho(&mut q);
        if wide {
            for blk in 0..2 {
                let (e, o) = (q[blk].0, q[blk + 4].0);
                let (e2, o2) = (q[blk + 2].0, q[blk + 6].0);
                store_wide(
                    a,
                    blk,
                    lambda,
                    v128::unpacklo_epi64(e, o),
                    v128::unpacklo_epi64(e2, o2),
                );
                store_wide(
                    b,
                    blk,
                    lambda,
                    v128::unpackhi_epi64(e, o),
                    v128::unpackhi_epi64(e2, o2),
                );
            }
        } else {
            for blk in 0..4 {
                let (lo, hi) = (q[blk].0, q[blk + 4].0);
                if let Some(block) = a.get_mut(16 * blk..16 * blk + 16) {
                    store(block, deinterleave4(v128::unpacklo_epi64(lo, hi)));
                }
                if let Some(block) = b.get_mut(16 * blk..16 * blk + 16) {
                    store(block, deinterleave4(v128::unpackhi_epi64(lo, hi)));
                }
            }
        }
    }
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
        uint8x16_t, vaeseq_u8, vaesmcq_u8, vbslq_u8, vdupq_n_u8, vdupq_n_u32, veorq_u8, vextq_u8,
        vld1q_u8, vqtbl1q_u8, vreinterpretq_u8_u32, vst1q_u8,
    };

    use super::{PI_BLEND, PI_SHUFFLE, RCON};

    /// The round keys: eleven for AES-128, fifteen pairs of halves for Rijndael-256, the first
    /// fourteen pairs permuted by π, since `AESE` adds the key after the permutation. They hold
    /// the proof that the processor has the AES instructions, on which the calls of this module's
    /// code with them rest.
    #[derive(Clone, Copy)]
    pub(super) struct Keys {
        rk: [uint8x16_t; 30],
        wide: bool,
        _proof: super::proof::Armv8,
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
        /// The round keys of `key` (λ = 16, 24 or 32 bytes, the λ = 24 key padded with zeros),
        /// expanded on the AES instructions ([`next_words`], [`next_words256`]): eleven for
        /// AES-128, and for Rijndael-256 fifteen pairs of halves, the first fourteen permuted by π.
        #[inline]
        pub(super) fn from_key(proof: super::proof::Armv8, key: &[u8]) -> Self {
            // SAFETY: the processor has the AES instructions (`proof`).
            unsafe { Self::expand(proof, key) }
        }

        /// [`Keys::from_key`] on the AES instructions.
        ///
        /// # Safety
        /// The processor has the AES instructions.
        #[target_feature(enable = "aes")]
        unsafe fn expand(proof: super::proof::Armv8, key: &[u8]) -> Self {
            let wide = key.len() != 16;
            let mut keys = Self {
                rk: [vdupq_n_u8(0); 30],
                wide,
                _proof: proof,
            };
            let rot = load(&ROT_WORD3);
            if !wide {
                let mut k = load(key);
                keys.rk[0] = k;
                for (round, slot) in keys.rk[..11].iter_mut().enumerate().skip(1) {
                    k = next_words(k, rot, rcon(round));
                    *slot = k;
                }
                return keys;
            }
            let word3 = load(&WORD3);
            let mut k = load_wide(key);
            for round in 0..15 {
                if round > 0 {
                    k = next_words256(k, rot, word3, rcon(round));
                }
                let (mut l, mut r) = k;
                if round < 14 {
                    (l, r) = pi(l, r);
                }
                keys.rk[2 * round] = l;
                keys.rk[2 * round + 1] = r;
            }
            keys
        }

        /// No round keys, the place that [`Keys::schedule_many`] fills.
        pub(super) fn zero(proof: super::proof::Armv8) -> Self {
            Self {
                // SAFETY: zero bits are a value of the vector type.
                rk: [unsafe { core::mem::zeroed() }; 30],
                wide: false,
                _proof: proof,
            }
        }

        /// The round keys of [`Keys::from_key`] for the `N` keys of λ bytes of `keys`, written
        /// into `out` in place, the rounds of the `N` schedules interleaved, so that their chains
        /// of dependent instructions overlap.
        ///
        /// # Safety
        /// The processor has the AES instructions.
        #[target_feature(enable = "aes")]
        pub(super) unsafe fn schedule_many<const N: usize>(
            out: [&mut Self; N],
            keys: &[u8],
            lambda: usize,
        ) {
            assert_eq!(keys.len(), N * lambda);
            let wide = lambda != 16;
            let rot = load(&ROT_WORD3);
            let mut out = out;
            if !wide {
                let mut k: [uint8x16_t; N] = core::array::from_fn(|i| load(&keys[16 * i..]));
                for (o, &ki) in out.iter_mut().zip(&k) {
                    o.wide = false;
                    o.rk[0] = ki;
                }
                for round in 1..11 {
                    let rc = rcon(round);
                    for (o, ki) in out.iter_mut().zip(k.iter_mut()) {
                        *ki = next_words(*ki, rot, rc);
                        o.rk[round] = *ki;
                    }
                }
                return;
            }
            let word3 = load(&WORD3);
            let mut k: [(uint8x16_t, uint8x16_t); N] =
                core::array::from_fn(|i| load_wide(&keys[lambda * i..lambda * (i + 1)]));
            for round in 0..15 {
                let rc = rcon(round);
                for (o, ki) in out.iter_mut().zip(k.iter_mut()) {
                    if round > 0 {
                        *ki = next_words256(*ki, rot, word3, rc);
                    }
                    let (mut l, mut r) = *ki;
                    if round < 14 {
                        (l, r) = pi(l, r);
                    }
                    o.wide = true;
                    o.rk[2 * round] = l;
                    o.rk[2 * round + 1] = r;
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

    /// `RotWord` of word 3 of a key, in every word: the bytes of `TBL`.
    const ROT_WORD3: [u8; 16] = [
        13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
    ];
    /// Word 3 of a key, in every word.
    const WORD3: [u8; 16] = [
        12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15,
    ];

    /// `SubWord` of the word that `TBL` by `pick` puts in every column of the state: `AESE` with a
    /// zero key, whose `ShiftRows` moves no byte when the four columns are equal.
    #[target_feature(enable = "aes")]
    #[inline]
    fn sub_word(key: uint8x16_t, pick: uint8x16_t) -> uint8x16_t {
        vaeseq_u8(vqtbl1q_u8(key, pick), vdupq_n_u8(0))
    }

    /// The XORs of the prefixes of the words of `v`: word `i` is `v₀ ⊕ … ⊕ vᵢ`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn prefix(v: uint8x16_t) -> uint8x16_t {
        let zero = vdupq_n_u8(0);
        let v = veorq_u8(v, vextq_u8::<12>(zero, v));
        veorq_u8(v, vextq_u8::<8>(zero, v))
    }

    /// `Rcon[i]` in the first byte of every word.
    #[target_feature(enable = "aes")]
    #[inline]
    fn rcon(i: usize) -> uint8x16_t {
        vreinterpretq_u8_u32(vdupq_n_u32(u32::from(RCON[i])))
    }

    /// The next four words of a key schedule (FIPS 197, section 5.2): the prefix XORs of the four
    /// before, plus `SubWord(RotWord(w₃)) ⊕ Rcon` in every word.
    #[target_feature(enable = "aes")]
    #[inline]
    fn next_words(k: uint8x16_t, rot: uint8x16_t, rcon: uint8x16_t) -> uint8x16_t {
        veorq_u8(veorq_u8(prefix(k), rcon), sub_word(k, rot))
    }

    /// The next eight words of a Rijndael-256 key schedule of eight key words: the prefix XORs of
    /// the first four before, plus `SubWord(RotWord(w₇)) ⊕ Rcon` of the last word before, then
    /// the prefix XORs of the next four before, plus `SubWord` of the new word 3 (no `RotWord`, no
    /// `Rcon`).
    #[target_feature(enable = "aes")]
    #[inline]
    fn next_words256(
        (a, b): (uint8x16_t, uint8x16_t),
        rot: uint8x16_t,
        word3: uint8x16_t,
        rcon: uint8x16_t,
    ) -> (uint8x16_t, uint8x16_t) {
        let a = veorq_u8(veorq_u8(prefix(a), rcon), sub_word(b, rot));
        (a, veorq_u8(prefix(b), sub_word(a, word3)))
    }

    /// AES-128 of `N` blocks under `N` keys, each round key expanded on the AES instructions just
    /// before its round. Public keys only, as every key of Enc.
    #[target_feature(enable = "aes")]
    #[inline]
    fn aes128_each<const N: usize>(keys: &mut [uint8x16_t; N], blocks: &mut [uint8x16_t; N]) {
        let rot = load(&ROT_WORD3);
        for round in 0..9 {
            let rc = rcon(round + 1);
            for (b, k) in blocks.iter_mut().zip(keys.iter_mut()) {
                *b = vaesmcq_u8(vaeseq_u8(*b, *k));
                *k = next_words(*k, rot, rc);
            }
        }
        let rc = rcon(10);
        for (b, k) in blocks.iter_mut().zip(keys.iter()) {
            *b = veorq_u8(vaeseq_u8(*b, *k), next_words(*k, rot, rc));
        }
    }

    /// Rijndael-256 of `N` blocks under `N` keys of eight words (the λ = 24 key padded with
    /// zeros), as [`aes128_each`]: each round key permuted by π but the last one.
    #[target_feature(enable = "aes")]
    #[inline]
    fn rijndael256_each<const N: usize>(
        keys: &mut [(uint8x16_t, uint8x16_t); N],
        blocks: &mut [(uint8x16_t, uint8x16_t); N],
    ) {
        let (rot, word3) = (load(&ROT_WORD3), load(&WORD3));
        for round in 0..13 {
            let rc = rcon(round + 1);
            for ((l, r), k) in blocks.iter_mut().zip(keys.iter_mut()) {
                let (pl, pr) = pi(*l, *r);
                let (kl, kr) = pi(k.0, k.1);
                *l = vaesmcq_u8(vaeseq_u8(pl, kl));
                *r = vaesmcq_u8(vaeseq_u8(pr, kr));
                *k = next_words256(*k, rot, word3, rc);
            }
        }
        let rc = rcon(14);
        for ((l, r), k) in blocks.iter_mut().zip(keys.iter()) {
            let (pl, pr) = pi(*l, *r);
            let (kl, kr) = pi(k.0, k.1);
            let (fl, fr) = next_words256(*k, rot, word3, rc);
            *l = veorq_u8(vaeseq_u8(pl, kl), fl);
            *r = veorq_u8(vaeseq_u8(pr, kr), fr);
        }
    }

    /// Block `i` of `data` under key `i` of `keys`, `N` at a time.
    #[target_feature(enable = "aes")]
    #[inline]
    fn each_group<const N: usize>(lambda: usize, keys: &[u8], data: &mut [u8]) {
        if lambda != 16 {
            let mut ks = [(vdupq_n_u8(0), vdupq_n_u8(0)); N];
            let mut blocks = [(vdupq_n_u8(0), vdupq_n_u8(0)); N];
            // the blocks by index, N of them: chunks of λ bytes would divide by λ (`UDIV`)
            for (i, (k, b)) in ks.iter_mut().zip(blocks.iter_mut()).enumerate() {
                *k = load_wide(&keys[i * lambda..(i + 1) * lambda]);
                *b = load_wide(&data[i * lambda..(i + 1) * lambda]);
            }
            rijndael256_each(&mut ks, &mut blocks);
            for (i, b) in blocks.iter().enumerate() {
                store_wide(&mut data[i * lambda..(i + 1) * lambda], *b);
            }
        } else {
            let mut ks = [vdupq_n_u8(0); N];
            let mut blocks = [vdupq_n_u8(0); N];
            for ((k, b), (key, src)) in ks
                .iter_mut()
                .zip(blocks.iter_mut())
                .zip(keys.chunks(16).zip(data.chunks(16)))
            {
                *k = load(key);
                *b = load(src);
            }
            aes128_each(&mut ks, &mut blocks);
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
        let mut keys = keys.chunks_exact(group * lambda);
        let mut data_chunks = data.chunks_exact_mut(group * lambda);
        for (k, d) in (&mut keys).zip(&mut data_chunks) {
            if lambda == 16 {
                each_group::<LANES>(lambda, k, d);
            } else {
                each_group::<{ LANES / 2 }>(lambda, k, d);
            }
        }
        // the last keys in flight together too (fewer than a group: at most 7 AES-128 or 3
        // Rijndael-256 keys), as the top levels of the low-memory mode's pieces of the big tree
        // come (1, 2 and 4 nodes)
        let (k, d) = (keys.remainder(), data_chunks.into_remainder());
        // the count of the last keys by constant divisors (shifts and a multiplication), not a
        // division by λ
        let count = match lambda {
            16 => k.len() / 16,
            24 => k.len() / 24,
            _ => k.len() / 32,
        };
        match count {
            0 => {}
            1 => each_group::<1>(lambda, k, d),
            2 => each_group::<2>(lambda, k, d),
            3 => each_group::<3>(lambda, k, d),
            4 => each_group::<4>(lambda, k, d),
            5 => each_group::<5>(lambda, k, d),
            6 => each_group::<6>(lambda, k, d),
            _ => each_group::<7>(lambda, k, d),
        }
    }

    /// Encrypts every λ-byte block of `src` into `dst`, of the same length, or of `dst` in place
    /// without `src`.
    ///
    /// # Safety
    /// The processor has the AES instructions.
    #[target_feature(enable = "aes")]
    pub(super) unsafe fn encrypt(keys: &Keys, lambda: usize, src: Option<&[u8]>, dst: &mut [u8]) {
        if let Some(s) = src {
            assert_eq!(s.len(), dst.len());
        }
        let rk = &keys.rk;
        if !keys.wide {
            const STEP: usize = 16 * LANES;
            let full = dst.len() / STEP * STEP;
            for at in (0..full).step_by(STEP) {
                group128::<LANES>(rk, src.map(|s| &s[at..at + STEP]), &mut dst[at..at + STEP]);
            }
            // the last blocks in flight together too
            let (s, rest) = (src.map(|s| &s[full..]), &mut dst[full..]);
            match rest.len() / 16 {
                0 => {}
                1 => group128::<1>(rk, s, rest),
                2 => group128::<2>(rk, s, rest),
                3 => group128::<3>(rk, s, rest),
                4 => group128::<4>(rk, s, rest),
                5 => group128::<5>(rk, s, rest),
                6 => group128::<6>(rk, s, rest),
                _ => group128::<7>(rk, s, rest),
            }
            return;
        }
        const WIDE_LANES: usize = LANES / 2;
        let step = lambda * WIDE_LANES;
        let full = dst.len() / step * step;
        for at in (0..full).step_by(step) {
            let s = src.map(|s| &s[at..at + step]);
            group_wide::<WIDE_LANES>(rk, lambda, s, &mut dst[at..at + step]);
        }
        let (s, rest) = (src.map(|s| &s[full..]), &mut dst[full..]);
        match rest.len() / lambda {
            0 => {}
            1 => group_wide::<1>(rk, lambda, s, rest),
            2 => group_wide::<2>(rk, lambda, s, rest),
            _ => group_wide::<3>(rk, lambda, s, rest),
        }
    }

    /// `N` AES-128 blocks of `src` (or of `dst` without it) in flight together, into `dst`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn group128<const N: usize>(rk: &[uint8x16_t; 30], src: Option<&[u8]>, dst: &mut [u8]) {
        let mut blocks = [vdupq_n_u8(0); N];
        let from = src.unwrap_or(&*dst);
        for (b, s) in blocks.iter_mut().zip(from.chunks(16)) {
            *b = load(s);
        }
        aes128(rk, &mut blocks);
        for (b, d) in blocks.iter().zip(dst.chunks_mut(16)) {
            store(d, *b);
        }
    }

    /// `N` Rijndael-256 blocks of λ bytes of `src` (or of `dst` without it) in flight together,
    /// into `dst`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn group_wide<const N: usize>(
        rk: &[uint8x16_t; 30],
        lambda: usize,
        src: Option<&[u8]>,
        dst: &mut [u8],
    ) {
        let mut blocks = [(vdupq_n_u8(0), vdupq_n_u8(0)); N];
        let from = src.unwrap_or(&*dst);
        for (b, s) in blocks.iter_mut().zip(from.chunks(lambda)) {
            *b = load_wide(s);
        }
        rijndael256(rk, &mut blocks);
        for (b, d) in blocks.iter().zip(dst.chunks_mut(lambda)) {
            store_wide(d, *b);
        }
    }
}

/// Enc on AES-NI of x86-64 (`AESENC`, `AESENCLAST`), with SSSE3's `PSHUFB` for π.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod aesni {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_cvtsi128_si64, _mm_loadu_si128,
        _mm_set1_epi32, _mm_setzero_si128, _mm_shuffle_epi8, _mm_storeu_si128, _mm_xor_si128,
    };

    use super::{PI_BLEND, PI_SHUFFLE, RCON};
    use crate::x86::v128;

    /// The round keys: eleven for AES-128, fifteen pairs of halves for Rijndael-256. `AESENC`
    /// adds the key last, so no key is permuted. They hold the proof that the processor has
    /// AES-NI and SSSE3, on which the calls of this module's code with them rest.
    #[derive(Clone, Copy)]
    pub(super) struct Keys {
        rk: [__m128i; 30],
        wide: bool,
        _proof: super::proof::AesNi,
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
        store(block, l);
        if block.len() == 32 {
            store(&mut block[16..], r);
        } else {
            // eight bytes from a general register (`MOVQ`, `MOV`): LLVM would store them from
            // the vector register by `VMOVLPS`, which Intel's list does not name
            // SAFETY: the target enables SSE2 (the module's cfg).
            let w = crate::barrier::opaque(unsafe { _mm_cvtsi128_si64(r) } as u64);
            block[16..24].copy_from_slice(&w.to_le_bytes());
        }
    }

    /// π on the halves of a state.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn pi(l: __m128i, r: __m128i) -> (__m128i, __m128i) {
        // the blend in assembly (`v128`): LLVM sees no blend to merge with the shuffle
        let (mask, shuffle) = (load(&PI_BLEND), load(&PI_SHUFFLE));
        let pick = |a: __m128i, b: __m128i| v128::or(v128::and(mask, b), v128::andnot(mask, a));
        (
            _mm_shuffle_epi8(pick(l, r), shuffle),
            _mm_shuffle_epi8(pick(r, l), shuffle),
        )
    }

    /// `RotWord` of word 3 of a key, in every word: the bytes of `PSHUFB`.
    const ROT_WORD3: [u8; 16] = [
        13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
    ];
    /// Word 3 of a key, in every word.
    const WORD3: [u8; 16] = [
        12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15,
    ];

    /// The XORs of the prefixes of the words of `v`: word `i` is `v₀ ⊕ … ⊕ vᵢ`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn prefix(v: __m128i) -> __m128i {
        let v = v128::xor(v, v128::slli_si128::<4>(v));
        v128::xor(v, v128::slli_si128::<8>(v))
    }

    /// `Rcon[i]` in the first byte of every word.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn rcon(i: usize) -> __m128i {
        _mm_set1_epi32(i32::from(RCON[i]))
    }

    /// `SubWord` of the word that `PSHUFB` by `pick` puts in every column, plus `add`: `AESENCLAST`
    /// (`ShiftRows`, which moves no byte when the four columns are equal, `SubBytes`, the key).
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn sub_word(key: __m128i, pick: __m128i, add: __m128i) -> __m128i {
        _mm_aesenclast_si128(_mm_shuffle_epi8(key, pick), add)
    }

    /// The next four words of a key schedule (FIPS 197, section 5.2): the prefix XORs of the four
    /// before, plus `SubWord(RotWord(w)) ⊕ Rcon` in every word, `w` word 3 of `last`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn next_words(k: __m128i, last: __m128i, rot: __m128i, rcon: __m128i) -> __m128i {
        v128::xor(prefix(k), sub_word(last, rot, rcon))
    }

    /// The next eight words of a Rijndael-256 key schedule of eight key words: [`next_words`] on
    /// the last word before, then the prefix XORs and `SubWord` of the new word 3.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn next_words256(
        (a, b): (__m128i, __m128i),
        rot: __m128i,
        word3: __m128i,
        rcon: __m128i,
    ) -> (__m128i, __m128i) {
        let a = next_words(a, b, rot, rcon);
        (
            a,
            v128::xor(prefix(b), sub_word(a, word3, _mm_setzero_si128())),
        )
    }

    impl Keys {
        /// The round keys of `key` (λ = 16, 24 or 32 bytes, the λ = 24 key padded with zeros),
        /// expanded on AES-NI ([`next_words`], [`next_words256`]): eleven for AES-128, fifteen
        /// pairs of halves for Rijndael-256.
        #[inline]
        pub(super) fn from_key(proof: super::proof::AesNi, key: &[u8]) -> Self {
            // SAFETY: the processor has AES-NI and SSSE3 (`proof`).
            unsafe { Self::expand(proof, key) }
        }

        /// [`Keys::from_key`] on AES-NI.
        ///
        /// # Safety
        /// The processor has AES-NI and SSSE3.
        #[target_feature(enable = "aes,ssse3")]
        unsafe fn expand(proof: super::proof::AesNi, key: &[u8]) -> Self {
            let wide = key.len() != 16;
            let mut keys = Self {
                rk: [_mm_setzero_si128(); 30],
                wide,
                _proof: proof,
            };
            let rot = v128::opaque(load(&ROT_WORD3));
            if !wide {
                let mut k = load(key);
                keys.rk[0] = k;
                for (round, slot) in keys.rk[..11].iter_mut().enumerate().skip(1) {
                    k = next_words(k, k, rot, rcon(round));
                    *slot = k;
                }
                return keys;
            }
            let word3 = v128::opaque(load(&WORD3));
            let mut k = load_wide(key);
            (keys.rk[0], keys.rk[1]) = k;
            for round in 1..15 {
                k = next_words256(k, rot, word3, rcon(round));
                (keys.rk[2 * round], keys.rk[2 * round + 1]) = k;
            }
            keys
        }

        /// No round keys, the place that [`Keys::schedule_many`] fills.
        pub(super) fn zero(proof: super::proof::AesNi) -> Self {
            Self {
                // SAFETY: zero bits are a value of the vector type.
                rk: [unsafe { core::mem::zeroed() }; 30],
                wide: false,
                _proof: proof,
            }
        }

        /// The round keys of [`Keys::from_key`] for the `N` keys of λ bytes of `keys`, written
        /// into `out` in place, the rounds of the `N` schedules interleaved, so that their chains
        /// of dependent instructions overlap.
        ///
        /// # Safety
        /// The processor has AES-NI and SSSE3.
        #[target_feature(enable = "aes,ssse3")]
        pub(super) unsafe fn schedule_many<const N: usize>(
            out: [&mut Self; N],
            keys: &[u8],
            lambda: usize,
        ) {
            assert_eq!(keys.len(), N * lambda);
            let wide = lambda != 16;
            let rot = v128::opaque(load(&ROT_WORD3));
            let mut out = out;
            if !wide {
                let mut k: [__m128i; N] = core::array::from_fn(|i| load(&keys[16 * i..]));
                for (o, &ki) in out.iter_mut().zip(&k) {
                    o.wide = false;
                    o.rk[0] = ki;
                }
                for round in 1..11 {
                    let rc = rcon(round);
                    for (o, ki) in out.iter_mut().zip(k.iter_mut()) {
                        *ki = next_words(*ki, *ki, rot, rc);
                        o.rk[round] = *ki;
                    }
                }
                return;
            }
            let word3 = v128::opaque(load(&WORD3));
            let mut k: [(__m128i, __m128i); N] =
                core::array::from_fn(|i| load_wide(&keys[lambda * i..lambda * (i + 1)]));
            for (o, &ki) in out.iter_mut().zip(&k) {
                o.wide = true;
                (o.rk[0], o.rk[1]) = ki;
            }
            for round in 1..15 {
                let rc = rcon(round);
                for (o, ki) in out.iter_mut().zip(k.iter_mut()) {
                    *ki = next_words256(*ki, rot, word3, rc);
                    (o.rk[2 * round], o.rk[2 * round + 1]) = *ki;
                }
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

    /// AES-128 of `N` blocks under `N` keys, each round key expanded on AES-NI just before its
    /// round. Public keys only, as every key of Enc.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn aes128_each<const N: usize>(keys: &mut [__m128i; N], blocks: &mut [__m128i; N]) {
        let rot = v128::opaque(load(&ROT_WORD3));
        for (b, k) in blocks.iter_mut().zip(keys.iter()) {
            *b = v128::xor(*b, *k);
        }
        for round in 1..10 {
            let rc = rcon(round);
            for (b, k) in blocks.iter_mut().zip(keys.iter_mut()) {
                *k = next_words(*k, *k, rot, rc);
                *b = _mm_aesenc_si128(*b, *k);
            }
        }
        let rc = rcon(10);
        for (b, k) in blocks.iter_mut().zip(keys.iter()) {
            *b = _mm_aesenclast_si128(*b, next_words(*k, *k, rot, rc));
        }
    }

    /// Rijndael-256 of `N` blocks under `N` keys of eight words (the λ = 24 key padded with
    /// zeros), as [`aes128_each`].
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn rijndael256_each<const N: usize>(
        keys: &mut [(__m128i, __m128i); N],
        blocks: &mut [(__m128i, __m128i); N],
    ) {
        let (rot, word3) = (v128::opaque(load(&ROT_WORD3)), v128::opaque(load(&WORD3)));
        for ((l, r), k) in blocks.iter_mut().zip(keys.iter()) {
            *l = v128::xor(*l, k.0);
            *r = v128::xor(*r, k.1);
        }
        for round in 1..14 {
            let rc = rcon(round);
            for ((l, r), k) in blocks.iter_mut().zip(keys.iter_mut()) {
                *k = next_words256(*k, rot, word3, rc);
                let (pl, pr) = pi(*l, *r);
                *l = _mm_aesenc_si128(pl, k.0);
                *r = _mm_aesenc_si128(pr, k.1);
            }
        }
        let rc = rcon(14);
        for ((l, r), k) in blocks.iter_mut().zip(keys.iter()) {
            let (fl, fr) = next_words256(*k, rot, word3, rc);
            let (pl, pr) = pi(*l, *r);
            *l = _mm_aesenclast_si128(pl, fl);
            *r = _mm_aesenclast_si128(pr, fr);
        }
    }

    /// Block `i` of `data` under key `i` of `keys`, `N` at a time.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn each_group<const N: usize>(lambda: usize, keys: &[u8], data: &mut [u8]) {
        if lambda != 16 {
            let mut ks = [(_mm_setzero_si128(), _mm_setzero_si128()); N];
            let mut blocks = [(_mm_setzero_si128(), _mm_setzero_si128()); N];
            // the blocks by index, N of them: chunks of λ bytes would divide by λ (`DIV`)
            for (i, (k, b)) in ks.iter_mut().zip(blocks.iter_mut()).enumerate() {
                *k = load_wide(&keys[i * lambda..(i + 1) * lambda]);
                *b = load_wide(&data[i * lambda..(i + 1) * lambda]);
            }
            rijndael256_each(&mut ks, &mut blocks);
            for (i, b) in blocks.iter().enumerate() {
                store_wide(&mut data[i * lambda..(i + 1) * lambda], *b);
            }
        } else {
            let mut ks = [_mm_setzero_si128(); N];
            let mut blocks = [_mm_setzero_si128(); N];
            for ((k, b), (key, src)) in ks
                .iter_mut()
                .zip(blocks.iter_mut())
                .zip(keys.chunks(16).zip(data.chunks(16)))
            {
                *k = load(key);
                *b = load(src);
            }
            aes128_each(&mut ks, &mut blocks);
            for (b, dst) in blocks.iter().zip(data.chunks_mut(16)) {
                store(dst, *b);
            }
        }
    }

    /// Block `i` of `data` under key `i` of `keys` ([`super::encrypt_each`]): on VAES with AVX2
    /// where the processor has them ([`vaes::encrypt_each`], [`crate::x86::proof::Vaes`]), else on
    /// AES-NI.
    ///
    /// # Safety
    /// The processor has AES-NI and SSSE3.
    #[target_feature(enable = "aes,ssse3")]
    pub(super) unsafe fn encrypt_each(lambda: usize, keys: &[u8], data: &mut [u8]) {
        if let Some(_vaes) = crate::x86::proof::Vaes::detect() {
            // SAFETY: the processor has VAES and AVX2 (`_vaes` is the proof) and AES-NI (the
            // caller).
            return unsafe { vaes::encrypt_each(lambda, keys, data) };
        }
        // SAFETY: the processor has AES-NI and SSSE3 (the caller).
        unsafe { encrypt_each_aesni(lambda, keys, data) }
    }

    /// [`encrypt_each`] on AES-NI, eight AES-128 or four Rijndael-256 blocks in flight. Never
    /// inlined: [`vaes::encrypt_each`] calls it for its last blocks after 256-bit code, and the
    /// legacy SSE of its assembly ([`v128`] without AVX in the target) must not run in the same
    /// function as that code, where the upper halves of the registers are not zeroed (Intel's
    /// penalty of the transitions between the two): before a call the compiler puts `VZEROUPPER`.
    ///
    /// # Safety
    /// The processor has AES-NI and SSSE3.
    #[target_feature(enable = "aes,ssse3")]
    #[inline(never)]
    pub(super) unsafe fn encrypt_each_aesni(lambda: usize, keys: &[u8], data: &mut [u8]) {
        let group = if lambda == 16 { LANES } else { LANES / 2 };
        let mut keys = keys.chunks_exact(group * lambda);
        let mut data_chunks = data.chunks_exact_mut(group * lambda);
        for (k, d) in (&mut keys).zip(&mut data_chunks) {
            if lambda == 16 {
                each_group::<LANES>(lambda, k, d);
            } else {
                each_group::<{ LANES / 2 }>(lambda, k, d);
            }
        }
        // the last keys in flight together too (fewer than a group: at most 7 AES-128 or 3
        // Rijndael-256 keys), as the top levels of the low-memory mode's pieces of the big tree
        // come (1, 2 and 4 nodes)
        let (k, d) = (keys.remainder(), data_chunks.into_remainder());
        // the count of the last keys by constant divisors (shifts and a multiplication), not a
        // division by λ
        let count = match lambda {
            16 => k.len() / 16,
            24 => k.len() / 24,
            _ => k.len() / 32,
        };
        match count {
            0 => {}
            1 => each_group::<1>(lambda, k, d),
            2 => each_group::<2>(lambda, k, d),
            3 => each_group::<3>(lambda, k, d),
            4 => each_group::<4>(lambda, k, d),
            5 => each_group::<5>(lambda, k, d),
            6 => each_group::<6>(lambda, k, d),
            _ => each_group::<7>(lambda, k, d),
        }
    }

    /// Encrypts every λ-byte block of `src` into `dst`, of the same length, or of `dst` in place
    /// without `src`.
    ///
    /// # Safety
    /// The processor has AES-NI and SSSE3.
    #[target_feature(enable = "aes,ssse3")]
    pub(super) unsafe fn encrypt(keys: &Keys, lambda: usize, src: Option<&[u8]>, dst: &mut [u8]) {
        if let Some(s) = src {
            assert_eq!(s.len(), dst.len());
        }
        let rk = &keys.rk;
        if dst.len() >= 4 * lambda
            && let Some(_vaes) = crate::x86::proof::Vaes::detect()
        {
            // SAFETY: the processor has VAES and AVX2 (`_vaes` is the proof) and AES-NI (the keys
            // hold the proof).
            unsafe { vaes::encrypt(rk, keys.wide, lambda, src, dst) };
            return;
        }
        if !keys.wide {
            const STEP: usize = 16 * LANES;
            let full = dst.len() / STEP * STEP;
            for at in (0..full).step_by(STEP) {
                group128::<LANES>(rk, src.map(|s| &s[at..at + STEP]), &mut dst[at..at + STEP]);
            }
            // the last blocks in flight together too
            let (s, rest) = (src.map(|s| &s[full..]), &mut dst[full..]);
            match rest.len() / 16 {
                0 => {}
                1 => group128::<1>(rk, s, rest),
                2 => group128::<2>(rk, s, rest),
                3 => group128::<3>(rk, s, rest),
                4 => group128::<4>(rk, s, rest),
                5 => group128::<5>(rk, s, rest),
                6 => group128::<6>(rk, s, rest),
                _ => group128::<7>(rk, s, rest),
            }
            return;
        }
        const WIDE_LANES: usize = LANES / 2;
        let step = lambda * WIDE_LANES;
        let full = dst.len() / step * step;
        for at in (0..full).step_by(step) {
            let s = src.map(|s| &s[at..at + step]);
            group_wide::<WIDE_LANES>(rk, lambda, s, &mut dst[at..at + step]);
        }
        let (s, rest) = (src.map(|s| &s[full..]), &mut dst[full..]);
        match rest.len() / lambda {
            0 => {}
            1 => group_wide::<1>(rk, lambda, s, rest),
            2 => group_wide::<2>(rk, lambda, s, rest),
            _ => group_wide::<3>(rk, lambda, s, rest),
        }
    }

    /// `N` AES-128 blocks of `src` (or of `dst` without it) in flight together, into `dst`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn group128<const N: usize>(rk: &[__m128i; 30], src: Option<&[u8]>, dst: &mut [u8]) {
        let mut blocks = [_mm_setzero_si128(); N];
        let from = src.unwrap_or(&*dst);
        for (b, s) in blocks.iter_mut().zip(from.chunks(16)) {
            *b = load(s);
        }
        aes128(rk, &mut blocks);
        for (b, d) in blocks.iter().zip(dst.chunks_mut(16)) {
            store(d, *b);
        }
    }

    /// `N` Rijndael-256 blocks of λ bytes of `src` (or of `dst` without it) in flight together,
    /// into `dst`.
    #[target_feature(enable = "aes,ssse3")]
    #[inline]
    fn group_wide<const N: usize>(
        rk: &[__m128i; 30],
        lambda: usize,
        src: Option<&[u8]>,
        dst: &mut [u8],
    ) {
        let mut blocks = [(_mm_setzero_si128(), _mm_setzero_si128()); N];
        let from = src.unwrap_or(&*dst);
        for (b, s) in blocks.iter_mut().zip(from.chunks(lambda)) {
            *b = load_wide(s);
        }
        rijndael256(rk, &mut blocks);
        for (b, d) in blocks.iter().zip(dst.chunks_mut(lambda)) {
            store_wide(d, *b);
        }
    }

    /// Enc on VAES with AVX2, for the round keys of [`Keys`]: AES-128 two blocks a 256-bit
    /// register, Rijndael-256 one block a register, its halves in the two 128-bit lanes, π by
    /// `VPERM2I128` (the halves swapped), `VPBLENDVB` and `VPSHUFB` within the lanes. Eight
    /// registers in flight. The same rounds as [`rijndael256`] and [`aes128`].
    mod vaes {
        use core::arch::x86_64::{
            __m128i, __m256i, _mm_loadl_epi64, _mm_loadu_si128, _mm_storel_epi64, _mm_storeu_si128,
            _mm256_aesenc_epi128, _mm256_aesenclast_epi128, _mm256_blendv_epi8,
            _mm256_broadcastsi128_si256, _mm256_castsi128_si256, _mm256_castsi256_si128,
            _mm256_extracti128_si256, _mm256_inserti128_si256, _mm256_loadu_si256,
            _mm256_permute2x128_si256, _mm256_set_m128i, _mm256_set1_epi32, _mm256_setzero_si256,
            _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_xor_si256, _mm512_aesenc_epi128,
            _mm512_aesenclast_epi128, _mm512_broadcast_i32x4, _mm512_loadu_si512,
            _mm512_setzero_si512, _mm512_storeu_si512, _mm512_xor_si512,
        };

        use super::super::{PI_BLEND, PI_SHUFFLE, RCON};
        use super::load;
        use crate::x86::v256;

        /// Registers in flight.
        const LANES: usize = 8;

        /// Encrypts every λ-byte block of `src` into `dst`, of the same length, or of `dst` in
        /// place without `src`.
        ///
        /// # Safety
        /// The processor has VAES and AVX2.
        #[target_feature(enable = "avx2,vaes,aes")]
        pub(super) unsafe fn encrypt(
            rk: &[__m128i; 30],
            wide: bool,
            lambda: usize,
            src: Option<&[u8]>,
            dst: &mut [u8],
        ) {
            if wide {
                let mut keys = [_mm256_setzero_si256(); 15];
                for (i, k) in keys.iter_mut().enumerate() {
                    *k = _mm256_set_m128i(rk[2 * i + 1], rk[2 * i]);
                }
                let step = lambda * LANES;
                let full = dst.len() / step * step;
                for at in (0..full).step_by(step) {
                    let s = src.map(|s| &s[at..at + step]);
                    wide_group::<LANES>(&keys, lambda, s, &mut dst[at..at + step]);
                }
                let (s, rest) = (src.map(|s| &s[full..]), &mut dst[full..]);
                match rest.len() / lambda {
                    0 => {}
                    1 => wide_group::<1>(&keys, lambda, s, rest),
                    2 => wide_group::<2>(&keys, lambda, s, rest),
                    3 => wide_group::<3>(&keys, lambda, s, rest),
                    4 => wide_group::<4>(&keys, lambda, s, rest),
                    5 => wide_group::<5>(&keys, lambda, s, rest),
                    6 => wide_group::<6>(&keys, lambda, s, rest),
                    _ => wide_group::<7>(&keys, lambda, s, rest),
                }
                return;
            }
            let mut start = 0;
            if dst.len() >= 64 * LANES
                && let Some(_vaes512) = crate::x86::proof::Vaes512::detect()
            {
                // SAFETY: the processor has VAES and AVX-512 F: `_vaes512` is the proof.
                start = unsafe { quads_all(rk, src, dst) };
                if start == dst.len() {
                    return;
                }
            }
            let (src, dst) = (src.map(|s| &s[start..]), &mut dst[start..]);
            let mut keys = [_mm256_setzero_si256(); 11];
            for (k, r) in keys.iter_mut().zip(rk) {
                *k = _mm256_broadcastsi128_si256(*r);
            }
            const STEP: usize = 32 * LANES;
            let full = dst.len() / STEP * STEP;
            for at in (0..full).step_by(STEP) {
                pairs::<LANES>(
                    &keys,
                    src.map(|s| &s[at..at + STEP]),
                    &mut dst[at..at + STEP],
                );
            }
            let pairs_end = full + (dst.len() - full) / 32 * 32;
            let s = src.map(|s| &s[full..pairs_end]);
            let rest = &mut dst[full..pairs_end];
            match rest.len() / 32 {
                0 => {}
                1 => pairs::<1>(&keys, s, rest),
                2 => pairs::<2>(&keys, s, rest),
                3 => pairs::<3>(&keys, s, rest),
                4 => pairs::<4>(&keys, s, rest),
                5 => pairs::<5>(&keys, s, rest),
                6 => pairs::<6>(&keys, s, rest),
                _ => pairs::<7>(&keys, s, rest),
            }
            if pairs_end < dst.len() {
                // the last block alone, in the low lane
                let mut two = [0u8; 32];
                let from = src.map_or(&dst[pairs_end..], |s| &s[pairs_end..]);
                two[..16].copy_from_slice(from);
                pairs::<1>(&keys, None, &mut two);
                dst[pairs_end..].copy_from_slice(&two[..16]);
            }
        }

        /// The AES-128 blocks of `src` (or of `dst` without it) into `dst` on 512-bit registers,
        /// four blocks each, eight registers in flight, as far as whole groups of 32 blocks go:
        /// returns the bytes done. On an AMD EPYC 9B14 (Zen 4) 0.76 ns a block against 0.79 on
        /// 256-bit registers.
        ///
        /// # Safety
        /// The processor has VAES and AVX-512 F.
        #[target_feature(enable = "avx512f,avx2,vaes,aes")]
        unsafe fn quads_all(rk: &[__m128i; 30], src: Option<&[u8]>, dst: &mut [u8]) -> usize {
            const STEP: usize = 64 * LANES;
            let mut keys = [_mm512_setzero_si512(); 11];
            for (k, r) in keys.iter_mut().zip(rk) {
                *k = _mm512_broadcast_i32x4(*r);
            }
            let full = dst.len() / STEP * STEP;
            for at in (0..full).step_by(STEP) {
                let mut x = [_mm512_setzero_si512(); LANES];
                let from = src.map_or(&dst[at..at + STEP], |s| &s[at..at + STEP]);
                for (v, s) in x.iter_mut().zip(from.as_chunks::<64>().0) {
                    // SAFETY: 64 bytes, unaligned load.
                    let b = unsafe { _mm512_loadu_si512(s.as_ptr().cast()) };
                    *v = _mm512_xor_si512(b, keys[0]);
                }
                for &key in &keys[1..10] {
                    for v in x.iter_mut() {
                        *v = _mm512_aesenc_epi128(*v, key);
                    }
                }
                for (v, d) in x.iter_mut().zip(dst[at..at + STEP].as_chunks_mut::<64>().0) {
                    *v = _mm512_aesenclast_epi128(*v, keys[10]);
                    // SAFETY: 64 bytes, unaligned store.
                    unsafe { _mm512_storeu_si512(d.as_mut_ptr().cast(), *v) };
                }
            }
            full
        }

        /// `N` pairs of AES-128 blocks of `src` (or of `data` without it), 32 bytes each, in
        /// flight together, into `data`.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn pairs<const N: usize>(keys: &[__m256i; 11], src: Option<&[u8]>, data: &mut [u8]) {
            let mut x = [_mm256_setzero_si256(); N];
            let from = src.unwrap_or(&*data);
            for (v, s) in x.iter_mut().zip(from.chunks(32)) {
                // SAFETY: 32 bytes, unaligned load.
                *v = _mm256_xor_si256(unsafe { _mm256_loadu_si256(s.as_ptr().cast()) }, keys[0]);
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
                // sixteen bytes and eight, joined by `VINSERTI128`: `VPMASKMOVQ`, which loaded
                // them before, is not on Intel's list of data-operand-independent-timing
                // instructions, and the blocks are secret seeds
                // SAFETY: 24 readable bytes, loads of sixteen and of eight within them.
                unsafe {
                    let p = block.as_ptr();
                    _mm256_inserti128_si256::<1>(
                        _mm256_castsi128_si256(_mm_loadu_si128(p.cast())),
                        _mm_loadl_epi64(p.add(16).cast()),
                    )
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
                // sixteen bytes and eight (`VPMASKMOVQ` before, as in `load_block`)
                // SAFETY: 24 writable bytes, stores of sixteen and of eight within them.
                unsafe {
                    let p = block.as_mut_ptr();
                    _mm_storeu_si128(p.cast(), _mm256_castsi256_si128(v));
                    _mm_storel_epi64(p.add(16).cast(), _mm256_extracti128_si256::<1>(v));
                }
            }
        }

        /// `N` Rijndael-256 blocks of λ bytes in flight together: the first key added, then per
        /// round π and `VAESENC`, `VAESENCLAST` last.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn wide_group<const N: usize>(
            keys: &[__m256i; 15],
            lambda: usize,
            src: Option<&[u8]>,
            data: &mut [u8],
        ) {
            // the blend's mask out of LLVM's sight (`both`): with AVX-512 VBMI it merges the blend
            // by a known mask and the shuffle into `VPERMB`, which Intel's list does not name
            let mask = both(&PI_BLEND);
            let shuffle = _mm256_broadcastsi128_si256(load(&PI_SHUFFLE));
            let pi = |v: __m256i| {
                let swapped = _mm256_permute2x128_si256::<0x01>(v, v);
                _mm256_shuffle_epi8(_mm256_blendv_epi8(v, swapped, mask), shuffle)
            };
            let mut x = [_mm256_setzero_si256(); N];
            let from = src.unwrap_or(&*data);
            for (v, s) in x.iter_mut().zip(from.chunks(lambda)) {
                *v = _mm256_xor_si256(load_block(s), keys[0]);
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

        /// The XORs of the prefixes of the words of each 128-bit lane of `v`, as
        /// [`super::prefix`].
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn prefix2(v: __m256i) -> __m256i {
            let v = v256::xor(v, v256::slli_si256::<4>(v));
            v256::xor(v, v256::slli_si256::<8>(v))
        }

        /// [`super::next_words`] of two keys at once, one a 128-bit lane.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn next_words2(k: __m256i, last: __m256i, rot: __m256i, rcon: __m256i) -> __m256i {
            let sub = _mm256_aesenclast_epi128(_mm256_shuffle_epi8(last, rot), rcon);
            v256::xor(prefix2(k), sub)
        }

        /// [`super::next_words256`] of two keys at once, one a 128-bit lane of each half.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn next_words256_2(
            (a, b): (__m256i, __m256i),
            rot: __m256i,
            word3: __m256i,
            rcon: __m256i,
        ) -> (__m256i, __m256i) {
            let a = next_words2(a, b, rot, rcon);
            let sub =
                _mm256_aesenclast_epi128(_mm256_shuffle_epi8(a, word3), _mm256_setzero_si256());
            (a, v256::xor(prefix2(b), sub))
        }

        /// `Rcon[i]` in the first byte of every word.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn rcon2(i: usize) -> __m256i {
            _mm256_set1_epi32(i32::from(RCON[i]))
        }

        /// A 16-byte constant in both lanes, hidden from LLVM (`v256::opaque`): a byte shuffle by
        /// a known constant it may replace by `VSHUFPS`, and with AVX-512 VBMI it merges a blend
        /// by a known mask with what comes before or after into `VPERMB` or `VPERMT2B`.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn both(c: &[u8; 16]) -> __m256i {
            v256::opaque(_mm256_broadcastsi128_si256(load(c)))
        }

        /// Block `i` of `data` under key `i` of `keys` ([`super::encrypt_each`]) on VAES: two
        /// keys and two blocks a register, one a 128-bit lane, each round key expanded by
        /// `VAESENCLAST` just before its round, as [`super::aes128_each`] and
        /// [`super::rijndael256_each`] do one key a register on AES-NI. Eight registers in flight
        /// (sixteen AES-128 blocks), or four pairs of halves (eight Rijndael-256 blocks), and a
        /// last odd block on AES-NI.
        ///
        /// # Safety
        /// The processor has VAES, AVX2, AES-NI and SSSE3.
        #[target_feature(enable = "avx2,vaes,aes,ssse3")]
        pub(super) unsafe fn encrypt_each(lambda: usize, keys: &[u8], data: &mut [u8]) {
            let per = if lambda == 16 { 2 * 8 } else { 2 * 4 };
            let mut keys_at = keys.chunks_exact(per * lambda);
            let mut data_at = data.chunks_exact_mut(per * lambda);
            for (k, d) in (&mut keys_at).zip(&mut data_at) {
                if lambda == 16 {
                    each128::<8>(k, d);
                } else {
                    each_wide::<4>(lambda, k, d);
                }
            }
            let (k, d) = (keys_at.remainder(), data_at.into_remainder());
            let pairs = k.len() / (2 * lambda);
            let (kp, kr) = k.split_at(2 * lambda * pairs);
            let (dp, dr) = d.split_at_mut(2 * lambda * pairs);
            if lambda == 16 {
                match pairs {
                    0 => {}
                    1 => each128::<1>(kp, dp),
                    2 => each128::<2>(kp, dp),
                    3 => each128::<3>(kp, dp),
                    4 => each128::<4>(kp, dp),
                    5 => each128::<5>(kp, dp),
                    6 => each128::<6>(kp, dp),
                    _ => each128::<7>(kp, dp),
                }
            } else {
                match pairs {
                    0 => {}
                    1 => each_wide::<1>(lambda, kp, dp),
                    2 => each_wide::<2>(lambda, kp, dp),
                    _ => each_wide::<3>(lambda, kp, dp),
                }
            }
            if !kr.is_empty() {
                // SAFETY: the processor has AES-NI and SSSE3 (the caller). A call, never inlined
                // (`VZEROUPPER` before it, see there).
                unsafe { super::encrypt_each_aesni(lambda, kr, dr) };
            }
        }

        /// `2N` AES-128 blocks under `2N` keys, two a register.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn each128<const N: usize>(keys: &[u8], data: &mut [u8]) {
            let rot = both(&super::ROT_WORD3);
            let mut ks = [_mm256_setzero_si256(); N];
            let mut bs = [_mm256_setzero_si256(); N];
            for ((k, b), (key, src)) in ks.iter_mut().zip(bs.iter_mut()).zip(
                keys.as_chunks::<32>()
                    .0
                    .iter()
                    .zip(data.as_chunks::<32>().0),
            ) {
                // SAFETY: 32 bytes each, unaligned loads.
                unsafe {
                    *k = _mm256_loadu_si256(key.as_ptr().cast());
                    *b = v256::xor(_mm256_loadu_si256(src.as_ptr().cast()), *k);
                }
            }
            for round in 1..10 {
                let rc = rcon2(round);
                for (b, k) in bs.iter_mut().zip(ks.iter_mut()) {
                    *k = next_words2(*k, *k, rot, rc);
                    *b = _mm256_aesenc_epi128(*b, *k);
                }
            }
            let rc = rcon2(10);
            for ((b, k), dst) in bs
                .iter_mut()
                .zip(ks.iter())
                .zip(data.as_chunks_mut::<32>().0)
            {
                *b = _mm256_aesenclast_epi128(*b, next_words2(*k, *k, rot, rc));
                // SAFETY: 32 bytes, unaligned store.
                unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), *b) };
            }
        }

        /// `2N` Rijndael-256 blocks under `2N` keys of eight words (the λ = 24 key padded with
        /// zeros): the halves of two blocks or keys in a pair of registers, one a lane.
        #[target_feature(enable = "avx2,vaes,aes")]
        #[inline]
        fn each_wide<const N: usize>(lambda: usize, keys: &[u8], data: &mut [u8]) {
            let (rot, word3) = (both(&super::ROT_WORD3), both(&super::WORD3));
            // the blend's mask hidden (`both`), as in `wide_group` (`VPERMT2B` otherwise)
            let mask = both(&PI_BLEND);
            let shuffle = _mm256_broadcastsi128_si256(load(&PI_SHUFFLE));
            let pi = |l: __m256i, r: __m256i| {
                (
                    _mm256_shuffle_epi8(_mm256_blendv_epi8(l, r, mask), shuffle),
                    _mm256_shuffle_epi8(_mm256_blendv_epi8(r, l, mask), shuffle),
                )
            };
            let join = |(l0, r0): (__m128i, __m128i), (l1, r1): (__m128i, __m128i)| {
                (v256::set_m128i(l1, l0), v256::set_m128i(r1, r0))
            };
            let mut ks = [(_mm256_setzero_si256(), _mm256_setzero_si256()); N];
            let mut bs = [(_mm256_setzero_si256(), _mm256_setzero_si256()); N];
            for ((k, b), (key, src)) in ks.iter_mut().zip(bs.iter_mut()).zip(
                keys.chunks_exact(2 * lambda)
                    .zip(data.chunks_exact(2 * lambda)),
            ) {
                let (key0, key1) = key.split_at(lambda);
                let (src0, src1) = src.split_at(lambda);
                *k = join(super::load_wide(key0), super::load_wide(key1));
                let (l, r) = join(super::load_wide(src0), super::load_wide(src1));
                *b = (v256::xor(l, k.0), v256::xor(r, k.1));
            }
            for round in 1..14 {
                let rc = rcon2(round);
                for ((l, r), k) in bs.iter_mut().zip(ks.iter_mut()) {
                    *k = next_words256_2(*k, rot, word3, rc);
                    let (pl, pr) = pi(*l, *r);
                    *l = _mm256_aesenc_epi128(pl, k.0);
                    *r = _mm256_aesenc_epi128(pr, k.1);
                }
            }
            let rc = rcon2(14);
            for (((l, r), k), dst) in bs
                .iter_mut()
                .zip(ks.iter())
                .zip(data.chunks_exact_mut(2 * lambda))
            {
                let (fl, fr) = next_words256_2(*k, rot, word3, rc);
                let (pl, pr) = pi(*l, *r);
                let (l, r) = (
                    _mm256_aesenclast_epi128(pl, fl),
                    _mm256_aesenclast_epi128(pr, fr),
                );
                let (first, second) = dst.split_at_mut(lambda);
                super::store_wide(
                    first,
                    (_mm256_castsi256_si128(l), _mm256_castsi256_si128(r)),
                );
                super::store_wide(
                    second,
                    (
                        _mm256_extracti128_si256::<1>(l),
                        _mm256_extracti128_si256::<1>(r),
                    ),
                );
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

    /// One key a block against one cipher per key and against the bitsliced code, for block
    /// counts that reach every group of the VAES loop of one key a block (one to seven pairs of
    /// AES-128 blocks after the groups of sixteen, one to three pairs of Rijndael-256 blocks after
    /// those of eight, and an odd last block).
    #[test]
    fn one_key_per_block_agrees_with_one_cipher_per_key() {
        let mut rng = StdRng::seed_from_u64(2);
        for lambda in [16usize, 24, 32] {
            for blocks in [
                1usize, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 17, 31, 33, 45,
            ] {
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
                // and AES-NI's own loop, which processors with VAES do not run
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
                if let Backend::AesNi(_) = Backend::detect() {
                    let mut out = data.clone();
                    // SAFETY: the processor has AES-NI and SSSE3: the backend holds the proof
                    // (`proof::AesNi`).
                    unsafe { aesni::encrypt_each_aesni(lambda, &keys, &mut out) };
                    assert_eq!(out, expected, "AES-NI, λ = {lambda}, {blocks} blocks");
                }
                // and the bitsliced lanes with distinct keys
                let per = if lambda == 16 { 4 } else { 2 };
                let mut out = data.clone();
                for (k, d) in keys.chunks(per * lambda).zip(out.chunks_mut(per * lambda)) {
                    Bitsliced::with_keys(k, lambda).encrypt_group(lambda, d);
                }
                assert_eq!(out, expected, "bitsliced, λ = {lambda}, {blocks} blocks");
                // and in the 64-bit words of the targets without NEON or SSE2
                let mut out = data.clone();
                for (k, d) in keys.chunks(per * lambda).zip(out.chunks_mut(per * lambda)) {
                    Bitsliced::with_keys(k, lambda).encrypt_words(lambda, d);
                }
                assert_eq!(out, expected, "64-bit words, λ = {lambda}, {blocks} blocks");
                // and the bitsliced code's own loop (on NEON and SSE2 two states of distinct keys
                // at once)
                let mut out = data.clone();
                encrypt_each_bitsliced(lambda, &keys, &mut out);
                assert_eq!(
                    out, expected,
                    "encrypt_each_bitsliced, λ = {lambda}, {blocks} blocks"
                );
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

    /// Every backend of the processor against the byte-wise reference, for 1 to 19 blocks and for
    /// 31 to 97: with AVX-512 the 512-bit path takes groups of 32 AES-128 blocks, and the rest goes
    /// to the 256-bit path, its pairs and its odd last block.
    #[test]
    fn bitsliced_agrees_with_the_reference() {
        let mut rng = StdRng::seed_from_u64(1);
        for lambda in [16usize, 24, 32] {
            for blocks in (1..=19).chain([31, 32, 33, 47, 63, 64, 65, 97]) {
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
                // and the 64-bit words of the targets without NEON or SSE2, a state at a time
                let per = if lambda == 16 { 4 } else { 2 };
                let words = CompactKey::new(&key).expand(lambda);
                let mut out = data.clone();
                for group in out.chunks_mut(per * lambda) {
                    words.encrypt_words(lambda, group);
                }
                assert_eq!(out, expected, "64-bit words, λ = {lambda}, {blocks} blocks");
            }
        }
    }

    /// The compressed bitsliced keys expand to the round keys of [`Bitsliced::new`], word for word,
    /// for random keys of every length: the lanes of a nibble (AES) or of a pair of bits
    /// (Rijndael-256) are equal in every word of a key copied into every block.
    #[test]
    fn compact_keys_expand_to_the_bitsliced_round_keys() {
        let mut rng = StdRng::seed_from_u64(7);
        for lambda in [16usize, 24, 32] {
            for _ in 0..200 {
                let mut key = vec![0u8; lambda];
                rng.fill(&mut key[..]);
                let (w, nb, rounds) = key_words(&key);
                let full = Bitsliced::new(&w[..nb * (rounds + 1)], nb, rounds);
                let compact = CompactKey::new(&key).expand(lambda);
                assert_eq!(compact.skey, full.skey, "λ = {lambda}");
                assert_eq!((compact.rounds, compact.wide), (full.rounds, full.wide));
            }
        }
    }

    /// Enc from a source into a destination agrees with Enc in place, on every backend, for
    /// block counts around the groups of each (8 AES and 4 Rijndael-256 blocks, 16 and 8 on VAES,
    /// the last AES block alone there).
    #[test]
    fn encrypt_into_is_encrypt_in_place() {
        let mut rng = StdRng::seed_from_u64(3);
        for lambda in [16usize, 24, 32] {
            let mut key = vec![0u8; lambda];
            rng.fill(&mut key[..]);
            for blocks in [1usize, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 40] {
                let mut src = vec![0u8; lambda * blocks];
                rng.fill(&mut src[..]);
                for backend in Backend::all() {
                    let cipher = Cipher::with_backend(backend, &key);
                    let mut in_place = src.clone();
                    cipher.encrypt_blocks(&mut in_place);
                    let mut into = vec![0u8; src.len()];
                    cipher.encrypt_blocks_into(&src, &mut into);
                    assert_eq!(into, in_place, "{backend:?}, λ = {lambda}, {blocks} blocks");
                }
            }
        }
    }

    /// The pair of the grinding, one state under each of two keys in one call, agrees with one
    /// cipher a key, for every count of blocks a state holds under each key (none to four AES
    /// blocks, none to two Rijndael-256 blocks), and is made only where both are bitsliced.
    #[test]
    fn bitsliced_pair_agrees_with_one_cipher_a_key() {
        let mut rng = StdRng::seed_from_u64(11);
        for lambda in [16usize, 24, 32] {
            for _ in 0..20 {
                let (mut ka, mut kb) = (vec![0u8; lambda], vec![0u8; lambda]);
                rng.fill(&mut ka[..]);
                rng.fill(&mut kb[..]);
                let (ca, cb) = (
                    Cipher::with_backend(Backend::Bitsliced, &ka),
                    Cipher::with_backend(Backend::Bitsliced, &kb),
                );
                let pair = BitslicedPair::of(&ca, &cb).expect("bitsliced");
                let per = pair.batch();
                assert_eq!(per, if lambda == 16 { 4 } else { 2 });
                for na in 0..=per {
                    for nb in 0..=per {
                        let mut a = vec![0u8; na * lambda];
                        let mut b = vec![0u8; nb * lambda];
                        rng.fill(&mut a[..]);
                        rng.fill(&mut b[..]);
                        let (mut wa, mut wb) = (a.clone(), b.clone());
                        ca.encrypt_blocks(&mut wa);
                        cb.encrypt_blocks(&mut wb);
                        pair.encrypt(lambda, &mut a, &mut b);
                        assert_eq!((a, b), (wa, wb), "λ = {lambda}, {na} and {nb} blocks");
                    }
                }
            }
            for backend in Backend::all() {
                let key = vec![7u8; lambda];
                let cipher = Cipher::with_backend(backend, &key);
                assert_eq!(
                    BitslicedPair::of(&cipher, &cipher).is_some(),
                    backend == Backend::Bitsliced
                );
            }
        }
    }
}
