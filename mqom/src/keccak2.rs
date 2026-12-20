//! SHAKE of two messages of one length at once on AArch64 with the SHA-3 instructions:
//! Keccak-f\[1600\] (FIPS 202) on two states, each 128-bit register holding one lane of both. θ
//! is `EOR3` and `RAX1`, its last XOR, ρ and π one `XAR` per lane, χ `BCAX`, all of them
//! data-independent-time instructions (DDI 0487 M.d, C7.2.42, C7.2.260, C7.2.460, C7.2.12). It
//! hashes the commitments `com1[e]` of two repetitions together (`Hash_7`, whose inputs have one
//! length), as the four-way sponge of the module `keccak4` does on AVX2, and permutes the state of
//! the crate's single sponge (`crate::xof::sponge`, [`permute1`]). No branch and no address depends
//! on the data.

use core::arch::aarch64::{
    uint64x2_t, vbcaxq_u64, vcombine_u64, vdupq_n_u64, veor3q_u64, veorq_u64, vld1_u64, vrax1q_u64,
    vst1q_u64, vxarq_u64,
};
use core::arch::asm;

use crate::xof::sponge::RC;

/// The largest rate, SHAKE-128's, in bytes.
const RATE_MAX: usize = 168;

/// The proof that the processor has the SHA-3 instructions, made only by its check here (the
/// private field keeps every other module from building one, this file's included): the sponges
/// hold one, and the calls of the code compiled for those instructions rest on one, not on how
/// they were chosen. The crate's only check of them at run time, the tests aside. Zero-sized.
pub(crate) mod proof {
    /// The SHA-3 instructions of AArch64, detected.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Sha3(());

    impl Sha3 {
        /// The proof, where the processor has the SHA-3 instructions (detected at run time with
        /// the feature `std`, in the target otherwise), never with
        /// `--cfg quadric_mqom_backend="portable"`: the processor runs the two-way sponge.
        #[inline]
        pub(crate) fn detect() -> Option<Self> {
            (!cfg!(quadric_mqom_backend = "portable") && has_aarch64_feature!("sha3"))
                .then_some(Self(()))
        }
    }
}

/// The first `outs[i].len()` bytes of SHAKE-128 (`lambda` = 16) or SHAKE-256 of `msgs[i]`, for two
/// messages of one length and two outputs of one length.
///
/// # Panics
/// If the processor lacks the SHA-3 instructions or the lengths differ.
pub(crate) fn shake_x2(lambda: usize, msgs: [&[u8]; 2], outs: [&mut [u8]; 2]) {
    let Some(_proof) = proof::Sha3::detect() else {
        panic!("the SHA-3 instructions");
    };
    let rate = if lambda == 16 { 168 } else { 136 };
    let len = msgs[0].len();
    assert_eq!(msgs[1].len(), len, "messages of one length");
    assert_eq!(outs[0].len(), outs[1].len(), "outputs of one length");
    // SAFETY: the processor has the SHA-3 instructions: `_proof` is the proof.
    unsafe { sponge(rate, msgs, outs) }
}

/// [`shake_x2`] once checked.
///
/// # Safety
/// The processor has the SHA-3 instructions.
#[target_feature(enable = "sha3")]
unsafe fn sponge(rate: usize, msgs: [&[u8]; 2], mut outs: [&mut [u8]; 2]) {
    let lanes = rate / 8;
    let len = msgs[0].len();
    let mut a = [vdupq_n_u64(0); 25];
    let mut off = 0;
    while off + rate <= len {
        for (i, lane) in a.iter_mut().enumerate().take(lanes) {
            *lane = veorq_u64(*lane, pair(&msgs, off + 8 * i));
        }
        permute(&mut a);
        off += rate;
    }
    // the last block: the rest of each message, SHAKE's domain bits 1111 and the padding 10*1
    let mut last = [[0u8; RATE_MAX]; 2];
    for (block, msg) in last.iter_mut().zip(&msgs) {
        let rest = &msg[off..];
        block[..rest.len()].copy_from_slice(rest);
        block[rest.len()] ^= 0x1f;
        block[rate - 1] ^= 0x80;
    }
    let blocks = [&last[0][..], &last[1][..]];
    for (i, lane) in a.iter_mut().enumerate().take(lanes) {
        *lane = veorq_u64(*lane, pair(&blocks, 8 * i));
    }
    permute(&mut a);
    // the output, a block of the rate at a time
    let total = outs[0].len();
    let mut start = 0;
    loop {
        let mut words = [0u64; 2];
        for (i, lane) in a.iter().enumerate().take(lanes) {
            let at = start + 8 * i;
            if at >= total {
                break;
            }
            // SAFETY: two words, 16 bytes.
            unsafe { vst1q_u64(words.as_mut_ptr(), *lane) };
            let n = (total - at).min(8);
            for (out, w) in outs.iter_mut().zip(words) {
                out[at..at + n].copy_from_slice(&w.to_le_bytes()[..n]);
            }
        }
        start += rate;
        if start >= total {
            break;
        }
        permute(&mut a);
    }
}

/// Two SHAKE calls absorbed and then squeezed in lockstep, the same number of bytes into or out
/// of each at every step, as the module `keccak4`'s `Sponge4`: the low-memory mode's commitments
/// `com1[e]` and matrices Γ. Bytes that do not fill a block go straight into the state, so that the
/// state is the sponge's only memory. It holds the proof of the SHA-3 instructions, on which the
/// calls of their code rest. Public data only (not wiped).
#[cfg(quadric_mqom_memory = "low")]
pub(crate) struct Sponge2 {
    a: [uint64x2_t; 25],
    rate: usize,
    /// The bytes of the current block absorbed (absorbing) or read (squeezing).
    pos: usize,
    _proof: proof::Sha3,
}

#[cfg(quadric_mqom_memory = "low")]
impl Sponge2 {
    /// Two empty calls of SHAKE-128 (`lambda` = 16) or SHAKE-256.
    ///
    /// # Panics
    /// If the processor lacks the SHA-3 instructions.
    pub(crate) fn new(lambda: usize) -> Self {
        let Some(proof) = proof::Sha3::detect() else {
            panic!("the SHA-3 instructions");
        };
        Self {
            // SAFETY: the target enables NEON (the module's cfg).
            a: [unsafe { vdupq_n_u64(0) }; 25],
            rate: if lambda == 16 { 168 } else { 136 },
            pos: 0,
            _proof: proof,
        }
    }

    /// Byte `at` of the rate of call `k`: the state as bytes, lane `x + 5y` of the two calls side
    /// by side, the first call's in the low eight bytes.
    fn byte(&mut self, k: usize, at: usize) -> &mut u8 {
        // SAFETY: the state is 400 initialized bytes of plain data.
        let bytes: &mut [u8; 400] = unsafe { &mut *self.a.as_mut_ptr().cast::<[u8; 400]>() };
        &mut bytes[16 * (at / 8) + 8 * k + at % 8]
    }

    /// Lane `lane` of call `k` as a word: the state as 50 words, the lanes of the two calls side
    /// by side (little endian, the module's cfg).
    fn word(&mut self, k: usize, lane: usize) -> &mut u64 {
        // SAFETY: the state is 400 initialized bytes of plain data, 16-byte aligned.
        let words: &mut [u64; 50] = unsafe { &mut *self.a.as_mut_ptr().cast::<[u64; 50]>() };
        &mut words[2 * lane + k]
    }

    /// The bytes before the first whole lane, and the whole lanes, of `take` bytes of the rate from
    /// byte `self.pos` on (within one block).
    fn split(&self, take: usize) -> (usize, usize) {
        let head = ((8 - self.pos % 8) % 8).min(take);
        (head, (take - head) / 8)
    }

    /// XORs `part` into the rate of call `k` from byte `self.pos` on, within one block: the bytes
    /// up to the first whole lane one at a time, then a word a lane, then the last bytes.
    fn xor_part(&mut self, k: usize, part: &[u8]) {
        let pos = self.pos;
        let (head, lanes) = self.split(part.len());
        for (i, &b) in part[..head].iter().enumerate() {
            *self.byte(k, pos + i) ^= b;
        }
        let words = part[head..head + 8 * lanes].as_chunks::<8>().0;
        for (l, w) in words.iter().enumerate() {
            *self.word(k, (pos + head) / 8 + l) ^= u64::from_le_bytes(*w);
        }
        for (i, &b) in part.iter().enumerate().skip(head + 8 * lanes) {
            *self.byte(k, pos + i) ^= b;
        }
    }

    /// The bytes of the rate of call `k` from byte `self.pos` on into `out`, within one block, as
    /// [`Sponge2::xor_part`] reads them.
    fn copy_part(&mut self, k: usize, out: &mut [u8]) {
        let pos = self.pos;
        let (head, lanes) = self.split(out.len());
        for (i, o) in out[..head].iter_mut().enumerate() {
            *o = *self.byte(k, pos + i);
        }
        let words = out[head..head + 8 * lanes].as_chunks_mut::<8>().0;
        for (l, o) in words.iter_mut().enumerate() {
            *o = self.word(k, (pos + head) / 8 + l).to_le_bytes();
        }
        for (i, o) in out.iter_mut().enumerate().skip(head + 8 * lanes) {
            *o = *self.byte(k, pos + i);
        }
    }

    /// Absorbs `parts[i]` into call `i`, two parts of one length.
    pub(crate) fn update(&mut self, parts: [&[u8]; 2]) {
        let len = parts[0].len();
        assert_eq!(parts[1].len(), len, "parts of one length");
        let rate = self.rate;
        let mut off = 0;
        while off < len {
            if self.pos == 0 && len - off >= rate {
                // a whole block straight from the parts, a word of both calls at a time
                // SAFETY: the processor has the SHA-3 instructions: the sponge holds the proof.
                unsafe { absorb(&mut self.a, rate, &parts, off) };
                off += rate;
                continue;
            }
            let take = (rate - self.pos).min(len - off);
            for (k, part) in parts.iter().enumerate() {
                self.xor_part(k, &part[off..off + take]);
            }
            self.pos += take;
            off += take;
            if self.pos == rate {
                // SAFETY: the processor has the SHA-3 instructions: the sponge holds the proof.
                unsafe { permute(&mut self.a) };
                self.pos = 0;
            }
        }
    }

    /// Ends the input of the two calls (SHAKE's domain bits 1111 and the padding 10*1): the
    /// output follows ([`Sponge2::read`]).
    pub(crate) fn finalize(&mut self) {
        let (rate, pos) = (self.rate, self.pos);
        for k in 0..2 {
            *self.byte(k, pos) ^= 0x1f;
            *self.byte(k, rate - 1) ^= 0x80;
        }
        // SAFETY: the processor has the SHA-3 instructions: the sponge holds the proof.
        unsafe { permute(&mut self.a) };
        self.pos = 0;
    }

    /// The next `outs[i].len()` bytes of the output of call `i`, two outputs of one length.
    pub(crate) fn read(&mut self, mut outs: [&mut [u8]; 2]) {
        let len = outs[0].len();
        assert_eq!(outs[1].len(), len, "outputs of one length");
        let rate = self.rate;
        let mut done = 0;
        while done < len {
            if self.pos == rate {
                // SAFETY: the processor has the SHA-3 instructions: the sponge holds the proof.
                unsafe { permute(&mut self.a) };
                self.pos = 0;
            }
            let take = (rate - self.pos).min(len - done);
            for (k, out) in outs.iter_mut().enumerate() {
                self.copy_part(k, &mut out[done..done + take]);
            }
            self.pos += take;
            done += take;
        }
    }
}

/// XORs the rate's words at byte `at` of the two sources into the state, then the permutation.
///
/// # Safety
/// The processor has the SHA-3 instructions.
#[cfg(quadric_mqom_memory = "low")]
#[target_feature(enable = "sha3")]
unsafe fn absorb(a: &mut [uint64x2_t; 25], rate: usize, src: &[&[u8]; 2], at: usize) {
    for (i, lane) in a.iter_mut().enumerate().take(rate / 8) {
        *lane = veorq_u64(*lane, pair(src, at + 8 * i));
    }
    permute(a);
}

/// The words at byte `at` of the two messages, the first message's in the low lane: two loads
/// (`LD1`), no move from a general register.
#[target_feature(enable = "neon")]
#[inline]
fn pair(msgs: &[&[u8]; 2], at: usize) -> uint64x2_t {
    let p0 = msgs[0][at..at + 8].as_ptr().cast::<u64>();
    let p1 = msgs[1][at..at + 8].as_ptr().cast::<u64>();
    // SAFETY: 8 bytes each, bounds checked by the slicing, LD1 has no alignment requirement.
    unsafe { vcombine_u64(vld1_u64(p0), vld1_u64(p1)) }
}

/// Keccak-f\[1600\] on one state by the two-way permutation: each lane loaded into both halves of
/// its register (`LD1R`), the low halves stored back (`ST1`), both in assembly. No half is a known
/// zero, which the compiler may clear by `FMOV` (register), outside DIT (the `keccak` crate's
/// permutation of one state, which pairs it with a state of zeros, did so with fat LTO on macOS),
/// and no lane passes to a general register: with the stores left to it, the compiler kept the
/// first lane for the output by `FMOV` (general), outside DIT too (fat LTO on macOS, where the
/// SHA-3 instructions are in the target and the permutation inlines into the sponge). The
/// instructions are the two-way permutation's, at its cost.
///
/// # Safety
/// The processor has the SHA-3 instructions.
#[target_feature(enable = "sha3")]
pub(crate) unsafe fn permute1(a: &mut [u64; 25]) {
    let mut v = [vdupq_n_u64(0); 25];
    for (x, w) in v.iter_mut().zip(a.iter()) {
        // SAFETY: one load of the eight bytes of `w`, into both halves of a register.
        unsafe {
            asm!(
                "ld1r {{{x:v}.2d}}, [{p}]",
                x = lateout(vreg) *x,
                p = in(reg) core::ptr::from_ref(w),
                options(readonly, nostack, preserves_flags),
            );
        }
    }
    permute(&mut v);
    for (w, x) in a.iter_mut().zip(&v) {
        // SAFETY: one store of the low half of a register into the eight bytes of `w`.
        unsafe {
            asm!(
                "st1 {{{x:v}.d}}[0], [{p}]",
                x = in(vreg) *x,
                p = in(reg) core::ptr::from_mut(w),
                options(nostack, preserves_flags),
            );
        }
    }
}

/// Lane `x + 5y` XORed with `d[x]` and rotated left by its offset `R` (`XAR`, a rotation right by
/// 64 − R).
macro_rules! xar {
    ($a:expr, $d:expr, $r:literal) => {
        vxarq_u64::<{ (64 - $r) % 64 }>($a, $d)
    };
}

/// Keccak-f\[1600\] on the two states, lane `x + 5y` of both in `a[x + 5y]`.
#[target_feature(enable = "sha3")]
fn permute(a: &mut [uint64x2_t; 25]) {
    for rc in RC {
        // θ: the column parities, then D[x] = C[x − 1] ⊕ rotl(C[x + 1], 1)
        let c0 = veor3q_u64(veor3q_u64(a[0], a[5], a[10]), a[15], a[20]);
        let c1 = veor3q_u64(veor3q_u64(a[1], a[6], a[11]), a[16], a[21]);
        let c2 = veor3q_u64(veor3q_u64(a[2], a[7], a[12]), a[17], a[22]);
        let c3 = veor3q_u64(veor3q_u64(a[3], a[8], a[13]), a[18], a[23]);
        let c4 = veor3q_u64(veor3q_u64(a[4], a[9], a[14]), a[19], a[24]);
        let d0 = vrax1q_u64(c4, c1);
        let d1 = vrax1q_u64(c0, c2);
        let d2 = vrax1q_u64(c1, c3);
        let d3 = vrax1q_u64(c2, c4);
        let d4 = vrax1q_u64(c3, c0);
        // θ's XOR, ρ and π in place: lane (x, y) ⊕ D[x], rotated by its offset, into lane
        // (y, 2x + 3y), along π's one cycle of the 24 lanes but (0, 0), with one temporary, so
        // that no more than the state, D and one value are live (no spill)
        let t = a[1];
        a[1] = xar!(a[6], d1, 44);
        a[6] = xar!(a[9], d4, 20);
        a[9] = xar!(a[22], d2, 61);
        a[22] = xar!(a[14], d4, 39);
        a[14] = xar!(a[20], d0, 18);
        a[20] = xar!(a[2], d2, 62);
        a[2] = xar!(a[12], d2, 43);
        a[12] = xar!(a[13], d3, 25);
        a[13] = xar!(a[19], d4, 8);
        a[19] = xar!(a[23], d3, 56);
        a[23] = xar!(a[15], d0, 41);
        a[15] = xar!(a[4], d4, 27);
        a[4] = xar!(a[24], d4, 14);
        a[24] = xar!(a[21], d1, 2);
        a[21] = xar!(a[8], d3, 55);
        a[8] = xar!(a[16], d1, 45);
        a[16] = xar!(a[5], d0, 36);
        a[5] = xar!(a[3], d3, 28);
        a[3] = xar!(a[18], d3, 21);
        a[18] = xar!(a[17], d2, 15);
        a[17] = xar!(a[11], d1, 10);
        a[11] = xar!(a[7], d2, 6);
        a[7] = xar!(a[10], d0, 3);
        a[10] = xar!(t, d1, 1);
        a[0] = veorq_u64(a[0], d0);
        // χ row by row: a ⊕ (¬b ∧ c) is BCAX(a, c, b)
        for y in 0..5 {
            let r = 5 * y;
            let (b0, b1, b2, b3, b4) = (a[r], a[r + 1], a[r + 2], a[r + 3], a[r + 4]);
            a[r] = vbcaxq_u64(b0, b2, b1);
            a[r + 1] = vbcaxq_u64(b1, b3, b2);
            a[r + 2] = vbcaxq_u64(b2, b4, b3);
            a[r + 3] = vbcaxq_u64(b3, b0, b4);
            a[r + 4] = vbcaxq_u64(b4, b1, b0);
        }
        // ι
        a[0] = veorq_u64(a[0], vdupq_n_u64(rc));
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

    use super::*;

    /// The single state's permutation by the SHA-3 instructions against the portable one, on
    /// states of a walk.
    #[test]
    fn permute1_is_keccak_f1600() {
        let Some(_proof) = proof::Sha3::detect() else {
            return;
        };
        let mut x = 0x6b65_6363_616bu64;
        for _ in 0..64 {
            let a: [u64; 25] = core::array::from_fn(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            });
            let (mut ours, mut want) = (a, a);
            // SAFETY: the processor has the SHA-3 instructions: `_proof` is the proof.
            unsafe { permute1(&mut ours) };
            crate::xof::sponge::keccak_f1600(&mut want);
            assert_eq!(ours, want);
        }
    }

    /// The two-way sponge against the `shake` crate's, for both rates, messages around the block
    /// boundaries and outputs of 2λ bytes, then outputs around the rates.
    #[test]
    fn two_way_sponge_is_shake() {
        if proof::Sha3::detect().is_none() {
            return;
        }
        let mut state = 0x6b65_6363_616bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        for lambda in [16, 24, 32] {
            for len in [
                0usize, 1, 7, 8, 135, 136, 137, 167, 168, 169, 335, 336, 1000, 4099,
            ] {
                let msgs: Vec<Vec<u8>> =
                    (0..2).map(|_| (0..len).map(|_| next()).collect()).collect();
                let outs = if len == 335 {
                    [0usize, 1, 135, 136, 137, 167, 168, 169, 336, 337, 600, 2048].to_vec()
                } else {
                    [2 * lambda].to_vec()
                };
                for out_len in outs {
                    let mut o: Vec<Vec<u8>> = (0..2).map(|_| alloc::vec![0u8; out_len]).collect();
                    {
                        let [o0, o1] = &mut o[..] else { unreachable!() };
                        shake_x2(lambda, [&msgs[0], &msgs[1]], [&mut o0[..], &mut o1[..]]);
                    }
                    for (msg, out) in msgs.iter().zip(&o) {
                        let mut want = alloc::vec![0u8; out_len];
                        if lambda == 16 {
                            let mut h = Shake128::default();
                            h.update(msg);
                            h.finalize_xof().read(&mut want);
                        } else {
                            let mut h = Shake256::default();
                            h.update(msg);
                            h.finalize_xof().read(&mut want);
                        }
                        assert_eq!(*out, want, "λ {lambda}, {len} bytes, {out_len} out");
                    }
                }
            }
        }
    }
}
