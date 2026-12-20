//! The extendable-output function XOF of the specification (section 2.5.6): SHAKE-128 for λ = 128
//! and SHAKE-256 for λ = 192 and 256, each call prefixed with its domain byte (`XOF_i`), and
//! `Hash_i`, its output of 2λ bits.

use alloc::vec;
use alloc::vec::Vec;

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "x86",
    all(target_arch = "aarch64", target_endian = "little")
)))]
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
#[cfg(all(
    quadric_mqom_memory = "low",
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        all(target_arch = "aarch64", target_endian = "little")
    ))
))]
use shake::{Shake128Reader, Shake256Reader};
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    all(target_arch = "aarch64", target_endian = "little")
))]
use sponge::{Shake128, Shake256};
#[cfg(all(
    quadric_mqom_memory = "low",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        all(target_arch = "aarch64", target_endian = "little")
    )
))]
use sponge::{Shake128Reader, Shake256Reader};

/// SHAKE on one Keccak state for x86-64, x86 and AArch64 (little endian, every build of them), the
/// crate's own: the input added to the state by 64-bit words, on x86 in general registers
/// ([`crate::barrier::opaque`]), and Keccak-f\[1600\] on 64-bit words (`sponge::keccak_f1600`),
/// or on AArch64 with the SHA-3 instructions by the two-way permutation of `crate::keccak2` (each
/// lane in both halves of its register). Left to LLVM, the `shake` crate's absorption becomes
/// vector code with `VXORPS` where the target has AVX, which Intel's list of
/// data-operand-independent-timing instructions does not name, and the `keccak` crate from version
/// 0.2.3 on picks AVX2, AVX-512 and BMI permutations of its own at run time, which the crate's
/// audit would not see. On AArch64 the `keccak` crate's permutation, inlined with fat LTO on macOS,
/// cleared the upper halves of its registers by `FMOV` (register), which DIT does not cover (the
/// README's side channels). On these targets the crate does not depend on the `shake` and `keccak`
/// crates at all.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    all(target_arch = "aarch64", target_endian = "little")
))]
pub(crate) mod sponge {
    use side_channel_toolkit::wipe;
    use zeroize::Zeroize;

    pub(crate) type Shake128 = Shake<168>;
    pub(crate) type Shake256 = Shake<136>;
    #[cfg(quadric_mqom_memory = "low")]
    pub(crate) type Shake128Reader = Shake<168>;
    #[cfg(quadric_mqom_memory = "low")]
    pub(crate) type Shake256Reader = Shake<136>;

    /// A sponge of `RATE` bytes, absorbing until [`Shake::finalize_xof`], then squeezing.
    #[derive(Clone)]
    pub(crate) struct Shake<const RATE: usize> {
        state: [u64; 25],
        /// The next byte of the block, at most `RATE` (a full block not yet permuted).
        pos: usize,
    }

    impl<const RATE: usize> Default for Shake<RATE> {
        fn default() -> Self {
            Self {
                state: [0; 25],
                pos: 0,
            }
        }
    }

    impl<const RATE: usize> Drop for Shake<RATE> {
        fn drop(&mut self) {
            if wipe::ENABLED {
                self.state.zeroize();
            }
        }
    }

    impl<const RATE: usize> Shake<RATE> {
        fn permute(&mut self) {
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            if let Some(_proof) = crate::keccak2::proof::Sha3::detect() {
                // SAFETY: the processor has the SHA-3 instructions: `_proof` is the proof.
                unsafe { crate::keccak2::permute1(&mut self.state) };
                return;
            }
            keccak_f1600(&mut self.state);
        }

        /// Absorbs `data`. Not inlined, as the padding and the output below: functions of their
        /// own in every build, as the AArch64 audit requires of them (`tools/doit`), which the
        /// compiler had inlined in the macOS build after other changes of version 0.1.7.
        #[inline(never)]
        pub(crate) fn update(&mut self, mut data: &[u8]) {
            while !data.is_empty() {
                if self.pos == RATE {
                    self.permute();
                    self.pos = 0;
                }
                let (now, rest) = data.split_at((RATE - self.pos).min(data.len()));
                let mut at = self.pos;
                let mut bytes = now;
                while !at.is_multiple_of(8) && !bytes.is_empty() {
                    self.state[at / 8] ^=
                        crate::barrier::opaque(u64::from(bytes[0])) << (8 * (at % 8));
                    at += 1;
                    bytes = &bytes[1..];
                }
                let (words, tail) = bytes.as_chunks::<8>();
                for w in words {
                    self.state[at / 8] ^= crate::barrier::opaque(u64::from_le_bytes(*w));
                    at += 8;
                }
                for &b in tail {
                    self.state[at / 8] ^= crate::barrier::opaque(u64::from(b)) << (8 * (at % 8));
                    at += 1;
                }
                self.pos = at;
                data = rest;
            }
        }

        /// The padding of SHAKE (`1111` then `10*1`) and the first permutation of the output.
        #[inline(never)]
        pub(crate) fn finalize_xof(mut self) -> Self {
            if self.pos == RATE {
                self.permute();
                self.pos = 0;
            }
            self.state[self.pos / 8] ^= 0x1f << (8 * (self.pos % 8));
            self.state[RATE / 8 - 1] ^= 1 << 63;
            self.permute();
            self.pos = 0;
            self
        }

        /// The next `out.len()` bytes of the output.
        #[inline(never)]
        pub(crate) fn read(&mut self, mut out: &mut [u8]) {
            while !out.is_empty() {
                if self.pos == RATE {
                    self.permute();
                    self.pos = 0;
                }
                let take = (RATE - self.pos).min(out.len());
                let (now, rest) = out.split_at_mut(take);
                // the state's bytes in memory are its little-endian encoding (the targets)
                // SAFETY: 200 bytes of 25 words, u8 aligned.
                let bytes: &[u8; 200] = unsafe { &*self.state.as_ptr().cast() };
                now.copy_from_slice(&bytes[self.pos..self.pos + take]);
                self.pos += take;
                out = rest;
            }
        }
    }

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

    /// Keccak-f\[1600\] (FIPS 202, section 3.3) on one state, lane `x + 5y` in `a[x + 5y]`: the
    /// steps of the four-way permutation of `crate::keccak4` on 64-bit words (`XOR`, `AND`, `ANDN`
    /// or `NOT`, `ROL` or `RORX`, on x86 each on two halves of 32 bits, on AArch64 `EOR`, `BIC`
    /// and `ROR`).
    pub(crate) fn keccak_f1600(a: &mut [u64; 25]) {
        for rc in RC {
            // θ
            let c: [u64; 5] =
                core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[x + 5 * y] ^= d;
                }
            }
            // ρ and π: lane (x, y) rotated by its offset into lane (y, 2x + 3y)
            let b = [
                a[0],
                a[6].rotate_left(44),
                a[12].rotate_left(43),
                a[18].rotate_left(21),
                a[24].rotate_left(14),
                a[3].rotate_left(28),
                a[9].rotate_left(20),
                a[10].rotate_left(3),
                a[16].rotate_left(45),
                a[22].rotate_left(61),
                a[1].rotate_left(1),
                a[7].rotate_left(6),
                a[13].rotate_left(25),
                a[19].rotate_left(8),
                a[20].rotate_left(18),
                a[4].rotate_left(27),
                a[5].rotate_left(36),
                a[11].rotate_left(10),
                a[17].rotate_left(15),
                a[23].rotate_left(56),
                a[2].rotate_left(62),
                a[8].rotate_left(55),
                a[14].rotate_left(39),
                a[15].rotate_left(41),
                a[21].rotate_left(2),
            ];
            // χ
            for y in 0..5 {
                for x in 0..5 {
                    a[x + 5 * y] =
                        b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
                }
            }
            // ι
            a[0] ^= rc;
        }
    }
}

/// The domain bytes of the calls (`mqom/domains.py`).
pub(crate) mod domain {
    /// The seed of one packed equation (`XOF_0`).
    pub(crate) const EQUATION_SEED: u8 = 0;
    /// The commitment of the lines α (`Hash_1`).
    pub(crate) const COM2: u8 = 1;
    /// The pre-signature identifier (`Hash_2`).
    pub(crate) const PRESIG_ID: u8 = 2;
    /// The hash of the message (`Hash_3`).
    pub(crate) const MSG_HASH: u8 = 3;
    /// The signature identifier (`Hash_4`).
    pub(crate) const SIG_ID: u8 = 4;
    /// The keys and plaintexts of the grinding (`XOF_5`).
    pub(crate) const CHALLENGE: u8 = 5;
    /// The hidden leaf indexes (`XOF_6`).
    pub(crate) const I_STAR: u8 = 6;
    /// The commitment of one repetition (`Hash_7`).
    pub(crate) const COM1: u8 = 7;
    /// The batching matrix Γ of one repetition (`XOF_8`).
    pub(crate) const GAMMA: u8 = 8;
}

/// An XOF call being absorbed.
#[derive(Clone)]
pub(crate) enum Xof {
    Shake128(Shake128),
    Shake256(Shake256),
}

impl Xof {
    /// `XOF_domain` for λ bytes.
    pub(crate) fn new(lambda: usize, domain: u8) -> Self {
        let mut xof = Self::raw(lambda);
        xof.update(&[domain]);
        xof
    }

    /// SHAKE-128 (λ = 16) or SHAKE-256, without a domain byte.
    fn raw(lambda: usize) -> Self {
        if lambda == 16 {
            Xof::Shake128(Shake128::default())
        } else {
            Xof::Shake256(Shake256::default())
        }
    }

    /// Absorbs `data`. Not inlined, a function of its own in every build as the AArch64 audit
    /// requires of it (`tools/doit`), which the compiler had inlined in the build for Linux after
    /// other changes of version 0.1.7.
    #[inline(never)]
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Xof::Shake128(h) => h.update(data),
            Xof::Shake256(h) => h.update(data),
        }
    }

    /// The first `out.len()` bytes of the output.
    pub(crate) fn finalize_into(self, out: &mut [u8]) {
        match self {
            Xof::Shake128(h) => h.finalize_xof().read(out),
            Xof::Shake256(h) => h.finalize_xof().read(out),
        }
    }

    /// The first `len` bytes of the output.
    pub(crate) fn finalize(self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.finalize_into(&mut out);
        out
    }
}

/// An XOF's output read a piece at a time: the low-memory mode's batching matrices Γ, a row of
/// each at a time.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) enum Reader {
    Shake128(Shake128Reader),
    Shake256(Shake256Reader),
}

#[cfg(quadric_mqom_memory = "low")]
impl Xof {
    /// The output, to read in order.
    pub(crate) fn reader(self) -> Reader {
        match self {
            Xof::Shake128(h) => Reader::Shake128(h.finalize_xof()),
            Xof::Shake256(h) => Reader::Shake256(h.finalize_xof()),
        }
    }
}

#[cfg(quadric_mqom_memory = "low")]
impl Reader {
    /// The next `out.len()` bytes of the output.
    pub(crate) fn read(&mut self, out: &mut [u8]) {
        match self {
            Reader::Shake128(r) => r.read(out),
            Reader::Shake256(r) => r.read(out),
        }
    }
}

/// How many trees the low-memory mode walks at once, the calls of [`WalkSponges`] that hash their
/// commitments in lockstep: two with the SHA-3 instructions of AArch64 and on x86-64 with AVX2
/// (there on 128-bit registers, `keccak4::Sponge2`), else one. On x86-64 four walks at once took
/// more heap than 0.1.4's one, 7 to 21 KiB more for the correlated trees.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn walk_width() -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::x86::proof::Avx2::detect().is_some() {
        return 2;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if crate::keccak2::proof::Sha3::detect().is_some() {
        return 2;
    }
    1
}

/// How many calls of the matrices Γ [`GammaReaders`] reads in lockstep on this processor: four on
/// AVX2 (x86-64), two with the SHA-3 instructions of AArch64, else one.
#[cfg(quadric_mqom_memory = "low")]
pub(crate) fn lockstep_width() -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::x86::proof::Avx2::detect().is_some() {
        return 4;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if crate::keccak2::proof::Sha3::detect().is_some() {
        return 2;
    }
    1
}

/// The calls of `XOF_7` (`Hash_7`) of the commitments `com1[e]` of the repetitions whose trees the
/// low-memory mode walks together, in batches of [`walk_width`] calls (or one) that absorb the same
/// number of bytes at every step on one Keccak state of as many lanes, and then give their
/// outputs. Each variant keeps the sponges of one width in a vector of their own type, so that a
/// sponge takes its own size, whatever the widths the processor could take: one call a batch keeps
/// the `Xof` objects of 0.1.4. Public data only (not wiped).
#[cfg(quadric_mqom_memory = "low")]
pub(crate) enum WalkSponges {
    /// Two calls a batch on 128-bit registers (AVX2 processors).
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Two(Vec<crate::keccak4::Sponge2>),
    /// Two calls a batch by the SHA-3 instructions.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Two(Vec<crate::keccak2::Sponge2>),
    /// One call a batch.
    One(Vec<Xof>),
}

#[cfg(quadric_mqom_memory = "low")]
impl WalkSponges {
    /// `batches` batches of `width` calls of `XOF_domain` for λ bytes ([`walk_width`], or one),
    /// their domain byte absorbed.
    pub(crate) fn new(lambda: usize, domain: u8, width: usize, batches: usize) -> Self {
        assert!(
            width == 1 || width == walk_width(),
            "one call or the processor's width"
        );
        match width {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            2 => Self::Two(
                (0..batches)
                    .map(|_| {
                        let mut s = crate::keccak4::Sponge2::new(lambda);
                        s.update([&[domain][..]; 2]);
                        s
                    })
                    .collect(),
            ),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            2 => Self::Two(
                (0..batches)
                    .map(|_| {
                        let mut s = crate::keccak2::Sponge2::new(lambda);
                        s.update([&[domain][..]; 2]);
                        s
                    })
                    .collect(),
            ),
            _ => Self::One((0..batches).map(|_| Xof::new(lambda, domain)).collect()),
        }
    }

    /// The number of calls a batch (for the tests).
    #[cfg(test)]
    fn width(&self) -> usize {
        match self {
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little"
                )
            ))]
            Self::Two(_) => 2,
            Self::One(_) => 1,
        }
    }

    /// Absorbs `parts[i]` into call `i` of batch `b`: a part a call, all of one length.
    pub(crate) fn update(&mut self, b: usize, parts: &[&[u8]]) {
        match self {
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little"
                )
            ))]
            Self::Two(s) => s[b].update([parts[0], parts[1]]),
            Self::One(s) => s[b].update(parts[0]),
        }
    }

    /// Ends the calls of batch `b` and gives the first `outs[i].len()` bytes of call `i`: an output
    /// a call, all of one length.
    pub(crate) fn finish(&mut self, b: usize, outs: &mut [&mut [u8]]) {
        match self {
            #[cfg(any(
                all(target_arch = "x86_64", target_feature = "sse2"),
                all(
                    target_arch = "aarch64",
                    target_feature = "neon",
                    target_endian = "little"
                )
            ))]
            Self::Two(s) => {
                let [o0, o1] = outs else {
                    unreachable!("two outputs")
                };
                s[b].finalize();
                s[b].read([&mut o0[..], &mut o1[..]]);
            }
            Self::One(s) => {
                // the call ends in place, a placeholder after it
                core::mem::replace(&mut s[b], Xof::raw(16)).finalize_into(&mut *outs[0]);
            }
        }
    }
}

/// The calls of `XOF_8` of the matrices Γ, `XOF_domain(inputs[i])` for every input, in batches of
/// [`lockstep_width`] calls (or one) that read the same number of bytes at every step on one Keccak
/// state of as many lanes, a row of every Γ at a time. As [`WalkSponges`], each variant keeps the
/// sponges of one width in a vector of their own type: one call a batch keeps the readers of 0.1.4.
/// Public data only (not wiped).
#[cfg(quadric_mqom_memory = "low")]
pub(crate) enum GammaReaders {
    /// Four calls a batch on AVX2.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Four(Vec<crate::keccak4::Sponge4>),
    /// Two calls a batch by the SHA-3 instructions.
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    Two(Vec<crate::keccak2::Sponge2>),
    /// One call a batch.
    One(Vec<Reader>),
}

#[cfg(quadric_mqom_memory = "low")]
impl GammaReaders {
    /// The calls `XOF_domain(inputs[i])` for λ bytes, of inputs of one length, `width` a batch
    /// ([`lockstep_width`], or one), ended: batch `b` the inputs `b·width..`, its spare calls
    /// repeating its last one (their outputs dropped).
    pub(crate) fn new(lambda: usize, domain: u8, inputs: &[&[u8]], width: usize) -> Self {
        assert!(
            width == 1 || width == lockstep_width(),
            "one call or the processor's width"
        );
        // call k of batch b: the input b·width + k, or the batch's last
        #[cfg(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        ))]
        let (input, batches) = (
            |b: usize, k: usize| inputs[(b * width + k).min(inputs.len() - 1)],
            inputs.len().div_ceil(width),
        );
        match width {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            4 => Self::Four(
                (0..batches)
                    .map(|b| {
                        let mut s = crate::keccak4::Sponge4::new(lambda);
                        s.update([&[domain][..]; 4]);
                        s.update(core::array::from_fn(|k| input(b, k)));
                        s.finalize();
                        s
                    })
                    .collect(),
            ),
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            2 => Self::Two(
                (0..batches)
                    .map(|b| {
                        let mut s = crate::keccak2::Sponge2::new(lambda);
                        s.update([&[domain][..]; 2]);
                        s.update(core::array::from_fn(|k| input(b, k)));
                        s.finalize();
                        s
                    })
                    .collect(),
            ),
            _ => Self::One(
                inputs
                    .iter()
                    .map(|i| {
                        let mut h = Xof::new(lambda, domain);
                        h.update(i);
                        h.reader()
                    })
                    .collect(),
            ),
        }
    }

    /// The number of calls a batch (for the tests).
    #[cfg(test)]
    fn width(&self) -> usize {
        match self {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Four(_) => 4,
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            Self::Two(_) => 2,
            Self::One(_) => 1,
        }
    }

    /// The next `outs[i].len()` bytes of call `i` of batch `b`: an output a call, all of one length.
    pub(crate) fn read(&mut self, b: usize, outs: &mut [&mut [u8]]) {
        match self {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
            Self::Four(s) => {
                let [o0, o1, o2, o3] = outs else {
                    unreachable!("four outputs")
                };
                s[b].read([&mut o0[..], &mut o1[..], &mut o2[..], &mut o3[..]]);
            }
            #[cfg(all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            ))]
            Self::Two(s) => {
                let [o0, o1] = outs else {
                    unreachable!("two outputs")
                };
                s[b].read([&mut o0[..], &mut o1[..]]);
            }
            Self::One(s) => s[b].read(&mut *outs[0]),
        }
    }
}

/// `XOF_domain(parts, len)`.
pub(crate) fn xof(lambda: usize, domain: u8, parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut h = Xof::new(lambda, domain);
    for part in parts {
        h.update(part);
    }
    h.finalize(len)
}

/// `Hash_domain(parts)`, 2λ bytes.
pub(crate) fn hash(lambda: usize, domain: u8, parts: &[&[u8]]) -> Vec<u8> {
    xof(lambda, domain, parts, 2 * lambda)
}

/// The first `out.len()` bytes of SHAKE-128 (λ = 16) or SHAKE-256 of the parts, without a domain
/// byte: the mask `XOF(sk ‖ rnd)` of a pre-signature (Algorithm 44, the package's `Sign_Prepare`).
pub(crate) fn xof_untagged_into(lambda: usize, parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Xof::raw(lambda);
    for part in parts {
        h.update(part);
    }
    h.finalize_into(out);
}

/// The first `len` bytes of `XOF_i(…)` for its whole input `input`, the domain byte first.
#[cfg(not(quadric_mqom_memory = "low"))]
pub(crate) fn xof_of_input(lambda: usize, input: &[u8], len: usize) -> Vec<u8> {
    let mut h = Xof::raw(lambda);
    h.update(input);
    h.finalize(len)
}

/// `xof_of_input` of every input (whole inputs, the domain byte first, all of one length) into
/// the outputs of `outs` (all of one length): four at a time on AVX2 (x86-64), two at a time with
/// the SHA-3 instructions of AArch64, one at a time elsewhere and for the rest.
pub(crate) fn xof_of_inputs(lambda: usize, inputs: &[&[u8]], outs: &mut [Vec<u8>]) {
    assert_eq!(inputs.len(), outs.len());
    #[cfg_attr(
        not(any(
            all(target_arch = "x86_64", target_feature = "sse2"),
            all(
                target_arch = "aarch64",
                target_feature = "neon",
                target_endian = "little"
            )
        )),
        allow(unused_mut)
    )]
    let mut done = 0;
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::x86::proof::Avx2::detect().is_some() {
        while inputs.len() - done >= 4 {
            let [o0, o1, o2, o3] = &mut outs[done..done + 4] else {
                unreachable!("four outputs")
            };
            let i = &inputs[done..done + 4];
            crate::keccak4::shake_x4(
                lambda,
                [i[0], i[1], i[2], i[3]],
                [&mut o0[..], &mut o1[..], &mut o2[..], &mut o3[..]],
            );
            done += 4;
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    ))]
    if crate::keccak2::proof::Sha3::detect().is_some() {
        while inputs.len() - done >= 2 {
            let [o0, o1] = &mut outs[done..done + 2] else {
                unreachable!("two outputs")
            };
            crate::keccak2::shake_x2(
                lambda,
                [inputs[done], inputs[done + 1]],
                [&mut o0[..], &mut o1[..]],
            );
            done += 2;
        }
    }
    for (input, out) in inputs[done..].iter().zip(&mut outs[done..]) {
        let mut h = Xof::raw(lambda);
        h.update(input);
        h.finalize_into(out);
    }
}

#[cfg(all(test, quadric_mqom_memory = "low"))]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// The calls of [`WalkSponges`] and [`GammaReaders`] against one [`Xof`] each, for both
    /// rates, with one call a batch and with the processor's widths: the walks' calls absorbing in
    /// pieces of lengths around the rates and giving outputs of 2λ and of 200 bytes, the readers'
    /// inputs around the rates and their outputs read in pieces.
    #[test]
    fn lockstep_is_one_xof_per_call() {
        let mut state = 0x6c6f_636bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        let expected = |lambda: usize, pieces: &[Vec<u8>], len: usize| {
            let mut h = Xof::new(lambda, domain::COM1);
            for piece in pieces {
                h.update(piece);
            }
            h.finalize(len)
        };
        for width in [1, walk_width()] {
            for lambda in [16, 24, 32] {
                for pieces in [
                    &[0usize, 1, 7][..],
                    &[135, 1, 168, 2],
                    &[136, 136, 33],
                    &[167, 169, 1000],
                ] {
                    for out_len in [2 * lambda, 200] {
                        // two batches, the second one with one call when the width is two
                        let calls = 2 * width - 1;
                        let msgs: Vec<Vec<Vec<u8>>> = (0..calls)
                            .map(|_| {
                                pieces
                                    .iter()
                                    .map(|&n| (0..n).map(|_| next()).collect())
                                    .collect()
                            })
                            .collect();
                        let mut s = WalkSponges::new(lambda, domain::COM1, width, 2);
                        assert_eq!(s.width(), width);
                        for b in 0..2 {
                            for (p, _) in pieces.iter().enumerate() {
                                let parts: Vec<&[u8]> = (0..width)
                                    .map(|k| msgs[(b * width + k).min(calls - 1)][p].as_slice())
                                    .collect();
                                s.update(b, &parts);
                            }
                        }
                        for b in 0..2 {
                            let mut outs: Vec<Vec<u8>> =
                                (0..width).map(|_| vec![0u8; out_len]).collect();
                            {
                                let mut refs: Vec<&mut [u8]> =
                                    outs.iter_mut().map(Vec::as_mut_slice).collect();
                                s.finish(b, &mut refs);
                            }
                            for (k, out) in outs.iter().enumerate() {
                                let m = &msgs[(b * width + k).min(calls - 1)];
                                assert_eq!(
                                    *out,
                                    expected(lambda, m, out_len),
                                    "walks of {width}, λ {lambda}, pieces {pieces:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
        for width in [1, lockstep_width()] {
            for lambda in [16, 24, 32] {
                for len in [0usize, 1, 135, 136, 168, 200, 1000] {
                    let calls = width + 1;
                    let msgs: Vec<Vec<u8>> = (0..calls)
                        .map(|_| (0..len).map(|_| next()).collect())
                        .collect();
                    let inputs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
                    let mut s = GammaReaders::new(lambda, domain::COM1, &inputs, width);
                    assert_eq!(s.width(), width);
                    let reads = [1usize, 31, 136, 168, 200];
                    let mut got: Vec<Vec<u8>> = (0..calls).map(|_| Vec::new()).collect();
                    for &n in &reads {
                        for b in 0..calls.div_ceil(width) {
                            let mut outs: Vec<Vec<u8>> = (0..width).map(|_| vec![0u8; n]).collect();
                            {
                                let mut refs: Vec<&mut [u8]> =
                                    outs.iter_mut().map(Vec::as_mut_slice).collect();
                                s.read(b, &mut refs);
                            }
                            for (k, o) in outs.iter().enumerate() {
                                if b * width + k < calls {
                                    got[b * width + k].extend_from_slice(o);
                                }
                            }
                        }
                    }
                    for (m, g) in msgs.iter().zip(&got) {
                        let want = expected(lambda, core::slice::from_ref(m), g.len());
                        assert_eq!(*g, want, "readers of {width}, λ {lambda}, {len} bytes");
                    }
                }
            }
        }
    }
}

/// The crate's SHAKE on x86-64, x86 and AArch64 against the `shake` crate's.
#[cfg(all(
    test,
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        all(target_arch = "aarch64", target_endian = "little")
    )
))]
mod sponge_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use shake::{ExtendableOutput, Update, XofReader};

    /// Both rates, inputs absorbed in pieces of lengths around the rates and around the words
    /// (empty ones too), outputs read in pieces across the blocks.
    #[test]
    fn sponge_matches_the_shake_crate() {
        let mut state = 0x7368_616bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        let splits: [&[usize]; 6] = [
            &[],
            &[0],
            &[1, 7, 0, 9],
            &[135, 1, 168, 2],
            &[136, 136, 33],
            &[167, 1, 1, 300],
        ];
        let reads: [&[usize]; 3] = [&[32], &[1, 7, 128, 300], &[136, 168, 1]];
        for split in splits {
            let input: Vec<u8> = (0..split.iter().sum::<usize>()).map(|_| next()).collect();
            for read in reads {
                let total = read.iter().sum::<usize>();
                // SHAKE-128
                let mut ours = super::sponge::Shake128::default();
                let mut theirs = shake::Shake128::default();
                let mut at = 0;
                for &n in split {
                    ours.update(&input[at..at + n]);
                    Update::update(&mut theirs, &input[at..at + n]);
                    at += n;
                }
                let mut want = vec![0u8; total];
                theirs.finalize_xof().read(&mut want);
                let mut ours = ours.finalize_xof();
                let mut got = Vec::new();
                for &n in read {
                    let mut o = vec![0u8; n];
                    ours.read(&mut o);
                    got.extend_from_slice(&o);
                }
                assert_eq!(got, want, "SHAKE-128, pieces {split:?}, reads {read:?}");
                // SHAKE-256
                let mut ours = super::sponge::Shake256::default();
                let mut theirs = shake::Shake256::default();
                let mut at = 0;
                for &n in split {
                    ours.update(&input[at..at + n]);
                    Update::update(&mut theirs, &input[at..at + n]);
                    at += n;
                }
                let mut want = vec![0u8; total];
                theirs.finalize_xof().read(&mut want);
                let mut ours = ours.finalize_xof();
                let mut got = Vec::new();
                for &n in read {
                    let mut o = vec![0u8; n];
                    ours.read(&mut o);
                    got.extend_from_slice(&o);
                }
                assert_eq!(got, want, "SHAKE-256, pieces {split:?}, reads {read:?}");
            }
        }
    }
}
