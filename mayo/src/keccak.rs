//! SHAKE256 (FIPS 202): the seeds, the digest of the message, the salt, the target and the
//! vinegar vectors.
//!
//! On x86 (x86-64 and i686) the sponge runs on a Keccak-f\[1600\] of this crate, each round written
//! out lane by lane on a copy of the state that LLVM keeps in registers, two rounds a turn of the
//! loop, as MAYO-C's `KeccakF1600_StatePermute` does (`common/fips202.c`). Where the processor has
//! BMI1 and BMI2 the same code is compiled for them, `ANDN` taking the complements of χ and `RORX`
//! the rotations. The `shake` crate's `keccak` 0.2 takes about 6,400 instructions a permutation
//! there, its rounds looped over the state in memory. Elsewhere this is the `shake` crate, with the
//! SHA-3 instructions of AArch64 where the processor has them.
//!
//! Every position and length is public, and the permutation has no branch and no address that
//! depends on the data. With the feature `zeroize` the state of the sponge is wiped on drop, as the
//! `shake` crate's feature `zeroize` does: while signing, it holds the secret seed.

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub(crate) use x86::Shake256;

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
pub(crate) use other::Shake256;

// On i686 too, where LLVM built the `shake` crate's absorption for processors with AVX into
// `VXORPS` and `VMOVLPS` (not on Intel's list), and where the barrier of `absorb` holds.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
mod x86 {
    use side_channel_toolkit::wipe;
    use zeroize::Zeroize;

    /// The rate of SHAKE256 in bytes, `1600 − 2·256` bits.
    const RATE: usize = 136;

    /// The round constants of ι (FIPS 202, section 3.2.5).
    const RC: [u64; 24] = [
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

    /// One round on the lanes `a[x + 5y]` (FIPS 202, section 3.2): θ, then ρ and π into `b` (lane
    /// `(x, y)` rotated by its offset to `(y, 2x + 3y)`), then χ and ι. Every index is a constant,
    /// so that the arrays become values in registers.
    #[inline(always)]
    fn round(a: [u64; 25], rc: u64) -> [u64; 25] {
        let c = [
            a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20],
            a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21],
            a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22],
            a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23],
            a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24],
        ];
        let d = [
            c[4] ^ c[1].rotate_left(1),
            c[0] ^ c[2].rotate_left(1),
            c[1] ^ c[3].rotate_left(1),
            c[2] ^ c[4].rotate_left(1),
            c[3] ^ c[0].rotate_left(1),
        ];
        let b = [
            a[0] ^ d[0],
            (a[6] ^ d[1]).rotate_left(44),
            (a[12] ^ d[2]).rotate_left(43),
            (a[18] ^ d[3]).rotate_left(21),
            (a[24] ^ d[4]).rotate_left(14),
            (a[3] ^ d[3]).rotate_left(28),
            (a[9] ^ d[4]).rotate_left(20),
            (a[10] ^ d[0]).rotate_left(3),
            (a[16] ^ d[1]).rotate_left(45),
            (a[22] ^ d[2]).rotate_left(61),
            (a[1] ^ d[1]).rotate_left(1),
            (a[7] ^ d[2]).rotate_left(6),
            (a[13] ^ d[3]).rotate_left(25),
            (a[19] ^ d[4]).rotate_left(8),
            (a[20] ^ d[0]).rotate_left(18),
            (a[4] ^ d[4]).rotate_left(27),
            (a[5] ^ d[0]).rotate_left(36),
            (a[11] ^ d[1]).rotate_left(10),
            (a[17] ^ d[2]).rotate_left(15),
            (a[23] ^ d[3]).rotate_left(56),
            (a[2] ^ d[2]).rotate_left(62),
            (a[8] ^ d[3]).rotate_left(55),
            (a[14] ^ d[4]).rotate_left(39),
            (a[15] ^ d[0]).rotate_left(41),
            (a[21] ^ d[1]).rotate_left(2),
        ];
        [
            b[0] ^ (!b[1] & b[2]) ^ rc,
            b[1] ^ (!b[2] & b[3]),
            b[2] ^ (!b[3] & b[4]),
            b[3] ^ (!b[4] & b[0]),
            b[4] ^ (!b[0] & b[1]),
            b[5] ^ (!b[6] & b[7]),
            b[6] ^ (!b[7] & b[8]),
            b[7] ^ (!b[8] & b[9]),
            b[8] ^ (!b[9] & b[5]),
            b[9] ^ (!b[5] & b[6]),
            b[10] ^ (!b[11] & b[12]),
            b[11] ^ (!b[12] & b[13]),
            b[12] ^ (!b[13] & b[14]),
            b[13] ^ (!b[14] & b[10]),
            b[14] ^ (!b[10] & b[11]),
            b[15] ^ (!b[16] & b[17]),
            b[16] ^ (!b[17] & b[18]),
            b[17] ^ (!b[18] & b[19]),
            b[18] ^ (!b[19] & b[15]),
            b[19] ^ (!b[15] & b[16]),
            b[20] ^ (!b[21] & b[22]),
            b[21] ^ (!b[22] & b[23]),
            b[22] ^ (!b[23] & b[24]),
            b[23] ^ (!b[24] & b[20]),
            b[24] ^ (!b[20] & b[21]),
        ]
    }

    /// The 24 rounds on a copy of the state, two a turn of the loop.
    #[inline(always)]
    fn rounds(state: &mut [u64; 25]) {
        let mut a = *state;
        for pair in RC.as_chunks::<2>().0 {
            a = round(a, pair[0]);
            a = round(a, pair[1]);
        }
        *state = a;
    }

    /// [`rounds`] with `ANDN` and `RORX`.
    #[target_feature(enable = "bmi1,bmi2")]
    fn f1600_bmi(state: &mut [u64; 25]) {
        rounds(state);
    }

    /// [`rounds`] for any x86 processor.
    fn f1600_plain(state: &mut [u64; 25]) {
        rounds(state);
    }

    /// Keccak-f\[1600\] on `state`.
    #[inline]
    pub(super) fn f1600(state: &mut [u64; 25]) {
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

    /// `state` XOR `data` from byte `pos` of the state, its lanes little-endian.
    #[inline]
    fn xor_in(state: &mut [u64; 25], mut pos: usize, mut data: &[u8]) {
        while !pos.is_multiple_of(8) {
            let Some((&byte, rest)) = data.split_first() else {
                return;
            };
            state[pos / 8] ^= u64::from(byte) << (8 * (pos % 8));
            pos += 1;
            data = rest;
        }
        let (lanes, tail) = data.as_chunks::<8>();
        for (lane, bytes) in state[pos / 8..][..lanes.len()].iter_mut().zip(lanes) {
            // through `opaque`: LLVM made this loop `VXORPS` (the input may be secret)
            *lane = crate::gf16::opaque(*lane ^ u64::from_le_bytes(*bytes));
        }
        pos += 8 * lanes.len();
        for (i, &byte) in tail.iter().enumerate() {
            state[pos / 8] ^= u64::from(byte) << (8 * i);
        }
    }

    /// The bytes of `state` from byte `pos` on into `out`, its lanes little-endian.
    #[inline]
    fn copy_out(state: &[u64; 25], mut pos: usize, mut out: &mut [u8]) {
        while !pos.is_multiple_of(8) {
            let Some((byte, rest)) = out.split_first_mut() else {
                return;
            };
            *byte = (state[pos / 8] >> (8 * (pos % 8))) as u8;
            pos += 1;
            out = rest;
        }
        let (lanes, tail) = out.as_chunks_mut::<8>();
        for (bytes, lane) in lanes.iter_mut().zip(&state[pos / 8..]) {
            *bytes = lane.to_le_bytes();
        }
        pos += 8 * lanes.len();
        for (i, byte) in tail.iter_mut().enumerate() {
            *byte = (state[pos / 8] >> (8 * i)) as u8;
        }
    }

    /// SHAKE256 while it absorbs.
    #[derive(Clone, Default)]
    pub(crate) struct Shake256 {
        state: [u64; 25],
        /// The bytes of the current block absorbed, below the rate: a full block is permuted at
        /// once.
        pos: usize,
    }

    impl Shake256 {
        /// Absorbs `data`.
        pub(crate) fn update(&mut self, mut data: &[u8]) {
            while !data.is_empty() {
                let take = (RATE - self.pos).min(data.len());
                xor_in(&mut self.state, self.pos, &data[..take]);
                self.pos += take;
                data = &data[take..];
                if self.pos == RATE {
                    f1600(&mut self.state);
                    self.pos = 0;
                }
            }
        }

        /// The padding (SHAKE's suffix `1111` and pad10*1) and the first permutation of the
        /// output.
        pub(crate) fn finalize_xof(mut self) -> Shake256Reader {
            self.state[self.pos / 8] ^= 0x1f << (8 * (self.pos % 8));
            self.state[(RATE - 1) / 8] ^= 0x80 << (8 * ((RATE - 1) % 8));
            f1600(&mut self.state);
            Shake256Reader {
                state: self.state,
                pos: 0,
            }
        }
    }

    impl Drop for Shake256 {
        fn drop(&mut self) {
            if wipe::ENABLED {
                self.state.zeroize();
            }
        }
    }

    /// SHAKE256 while it squeezes.
    pub(crate) struct Shake256Reader {
        state: [u64; 25],
        /// The bytes of the current block read, at most the rate: the next block is permuted
        /// when more is read.
        pos: usize,
    }

    impl Shake256Reader {
        /// The next `out.len()` bytes of the output.
        pub(crate) fn read(&mut self, mut out: &mut [u8]) {
            while !out.is_empty() {
                if self.pos == RATE {
                    f1600(&mut self.state);
                    self.pos = 0;
                }
                let take = (RATE - self.pos).min(out.len());
                let (now, rest) = out.split_at_mut(take);
                copy_out(&self.state, self.pos, now);
                self.pos += take;
                out = rest;
            }
        }
    }

    impl Drop for Shake256Reader {
        fn drop(&mut self) {
            if wipe::ENABLED {
                self.state.zeroize();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use shake::digest::{ExtendableOutput, Update, XofReader};

        /// The `shake` crate's SHAKE256 of `parts`, `len` bytes.
        fn reference(parts: &[&[u8]], len: usize) -> Vec<u8> {
            let mut h = shake::Shake256::default();
            for part in parts {
                h.update(part);
            }
            let mut out = vec![0u8; len];
            h.finalize_xof().read(&mut out);
            out
        }

        fn ours(parts: &[&[u8]], len: usize) -> Vec<u8> {
            let mut h = Shake256::default();
            for part in parts {
                h.update(part);
            }
            let mut out = vec![0u8; len];
            h.finalize_xof().read(&mut out);
            out
        }

        #[test]
        fn agrees_with_the_shake_crate() {
            let data: Vec<u8> = (0..700u32).map(|i| (i * 131 + 7) as u8).collect();
            // inputs and outputs around one and two blocks of the rate, and empty
            for len in [0, 1, 7, 8, 9, 64, 135, 136, 137, 271, 272, 273, 500, 700] {
                for out_len in [1, 32, 135, 136, 137, 300, 409] {
                    assert_eq!(
                        ours(&[&data[..len]], out_len),
                        reference(&[&data[..len]], out_len),
                        "input {len}, output {out_len}"
                    );
                }
            }
            // the input in pieces of every alignment, the output in pieces
            for split in [1, 3, 8, 13, 135, 136, 137] {
                let (a, b) = data[..400].split_at(split);
                let (c, d) = b.split_at(b.len() / 2);
                let want = reference(&[&data[..400]], 333);
                assert_eq!(ours(&[a, c, d], 333), want, "split {split}");
                let mut h = Shake256::default();
                h.update(a);
                h.update(c);
                h.update(d);
                let mut reader = h.finalize_xof();
                let mut got = vec![0u8; 333];
                let (x, y) = got.split_at_mut(split.min(100));
                reader.read(x);
                let (y0, y1) = y.split_at_mut(137);
                reader.read(y0);
                reader.read(y1);
                assert_eq!(got, want, "read split {split}");
            }
        }

        #[test]
        fn both_permutations_agree() {
            let mut a = [0u64; 25];
            for (i, lane) in a.iter_mut().enumerate() {
                *lane = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            let mut b = a;
            f1600_plain(&mut a);
            let bmi = std::arch::is_x86_feature_detected!("bmi1")
                && std::arch::is_x86_feature_detected!("bmi2");
            if bmi {
                // SAFETY: the processor has BMI1 and BMI2.
                unsafe { f1600_bmi(&mut b) };
                assert_eq!(a, b);
            }
        }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
mod other {
    use shake::digest::{ExtendableOutput, Update, XofReader};

    /// The `shake` crate's SHAKE256 while it absorbs.
    #[derive(Clone, Default)]
    pub(crate) struct Shake256(shake::Shake256);

    impl Shake256 {
        /// Absorbs `data`.
        #[inline]
        pub(crate) fn update(&mut self, data: &[u8]) {
            Update::update(&mut self.0, data);
        }

        /// The padding and the first permutation of the output.
        #[inline]
        pub(crate) fn finalize_xof(self) -> Shake256Reader {
            Shake256Reader(ExtendableOutput::finalize_xof(self.0))
        }
    }

    /// The `shake` crate's SHAKE256 while it squeezes.
    pub(crate) struct Shake256Reader(<shake::Shake256 as ExtendableOutput>::Reader);

    impl Shake256Reader {
        /// The next `out.len()` bytes of the output.
        #[inline]
        pub(crate) fn read(&mut self, out: &mut [u8]) {
            XofReader::read(&mut self.0, out);
        }
    }
}
