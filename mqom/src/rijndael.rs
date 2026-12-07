//! The block cipher Enc of the specification (section 2.5.6, Table 5): AES-128 for λ = 128,
//! Rijndael-256-256 for λ = 256, and for λ = 192 Rijndael-256-256 with the key and the plaintext
//! padded by 64 zero bits and the ciphertext truncated to 192 bits.
//!
//! The plaintexts are secret (the seeds of the GGM trees), so the encryption is bitsliced and
//! constant time: the "ct64" representation of BearSSL (Thomas Pornin), in the version of the
//! package's `rijndael/rijndael_ct64_enc.h`, which holds four AES blocks or two Rijndael-256
//! blocks in eight 64-bit words and computes the S-box with the circuit of Boyar and Peralta.
//! Every key is public (spec, section 3.4.3: "all the key schedules in MQOM only deal with public
//! data"), so the key schedule reads the S-box table.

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

/// A key of Enc, scheduled and bitsliced into every lane, for the encryption of blocks under it.
#[derive(Clone)]
pub(crate) struct Cipher {
    /// The bitsliced round keys, eight words per round.
    skey: [u64; MAX_SKEY],
    /// 10 for AES-128, 14 for Rijndael-256-256.
    rounds: usize,
    /// Rijndael-256-256 (two blocks per bitsliced state) rather than AES-128 (four).
    wide: bool,
    /// λ in bytes: the length of a key, a plaintext and a ciphertext of Enc.
    lambda: usize,
}

impl Cipher {
    /// Schedules `key`, of λ = 16, 24 or 32 bytes.
    pub(crate) fn new(key: &[u8]) -> Self {
        let lambda = key.len();
        let (nk, nb, rounds) = match lambda {
            16 => (4, 4, 10),
            24 | 32 => (8, 8, 14),
            _ => panic!("a key of {lambda} bytes"),
        };
        // the key words, little endian, the λ = 192 key padded with zero bits
        let mut w = [0u32; MAX_SKEY];
        for (i, word) in w.iter_mut().take(lambda / 4).enumerate() {
            *word = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().expect("four bytes"));
        }
        let total = nb * (rounds + 1);
        for i in nk..total {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = sub_word(temp.rotate_right(8)) ^ u32::from(RCON[i / nk]);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            w[i] = w[i - nk] ^ temp;
        }
        let mut skey = [0u64; MAX_SKEY];
        for round in 0..=rounds {
            let q = &mut skey[8 * round..8 * round + 8];
            let rk = &w[nb * round..nb * round + nb];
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
            lambda,
        }
    }

    /// λ in bytes.
    pub(crate) fn lambda(&self) -> usize {
        self.lambda
    }

    /// Encrypts in place every λ-byte block of `data`, whose length is a multiple of λ.
    pub(crate) fn encrypt_blocks(&self, data: &mut [u8]) {
        let lambda = self.lambda;
        assert_eq!(data.len() % lambda, 0, "whole blocks");
        let per_state = if self.wide { 2 } else { 4 };
        for group in data.chunks_mut(per_state * lambda) {
            self.encrypt_group(group);
        }
    }

    /// One bitsliced state: up to four AES blocks or two Rijndael-256 blocks of `group`.
    fn encrypt_group(&self, group: &mut [u8]) {
        let lambda = self.lambda;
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
            for blocks in 1..=9 {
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
                Cipher::new(&key).encrypt_blocks(&mut data);
                assert_eq!(data, expected, "λ = {lambda}, {blocks} blocks");
            }
        }
    }
}
