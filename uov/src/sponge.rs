//! SHAKE256 (FIPS 202): the hash of message and salt, the vinegar vectors and the expansion of the
//! secret seed.
//!
//! On x86-64 and 32-bit x86 the sponge and its permutation are this crate's (`crate::f1600`): the
//! `shake` crate adds the input to the state by loops that LLVM vectorizes, with `VXORPS` where the
//! target has AVX, which Intel does not list (README, "Side channels"), and from version 0.2.3 on
//! the `keccak` crate under it dispatches at run time to code that this crate's audit does not see.
//! This sponge adds the input a lane of eight bytes at a time through an optimization barrier
//! ([`crate::opaque`]). Every position and length is public. Elsewhere this is the `shake` crate.
//! With the feature `zeroize` both wipe the state on drop: while signing, it holds the secret seed.

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub(crate) use x86::{Shake256, Shake256Reader};

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
pub(crate) use other::{Shake256, Shake256Reader};

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
mod x86 {
    use side_channel_toolkit::wipe;
    use zeroize::Zeroize;

    use crate::opaque;

    /// The rate of SHAKE256 in bytes, `1600 − 2·256` bits.
    const RATE: usize = 136;

    use crate::f1600::f1600;

    /// `state` XOR `data` from byte `pos` of the state, its lanes little-endian, each word of the
    /// input through an optimization barrier, so that the sums stay in general purpose registers.
    #[inline]
    fn xor_in(state: &mut [u64; 25], mut pos: usize, mut data: &[u8]) {
        while !pos.is_multiple_of(8) {
            let Some((&byte, rest)) = data.split_first() else {
                return;
            };
            state[pos / 8] ^= opaque::word(u64::from(byte)) << (8 * (pos % 8));
            pos += 1;
            data = rest;
        }
        let (lanes, tail) = data.as_chunks::<8>();
        for (lane, bytes) in state[pos / 8..][..lanes.len()].iter_mut().zip(lanes) {
            *lane ^= opaque::word(u64::from_le_bytes(*bytes));
        }
        pos += 8 * lanes.len();
        for (i, &byte) in tail.iter().enumerate() {
            state[pos / 8] ^= opaque::word(u64::from(byte)) << (8 * i);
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
        // the lane of the tail counted in lanes: as the byte `pos + 8·lanes` over 8, LLVM
        // computed it with BMI2's `BZHI`, which Intel does not list (on public values, but this
        // function moves secrets)
        let last = pos / 8 + lanes.len();
        for (i, byte) in tail.iter_mut().enumerate() {
            *byte = (state[last] >> (8 * i)) as u8;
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
