//! `AES-128-CTR(seed, iv, l)` of section 2.1.3 of the specification: the first `l` bytes of the
//! AES-128 encryptions under the key `seed` of the blocks `iv ⊕ 0, iv ⊕ 1, …`, the counter a
//! 16-byte big-endian integer. With `iv = 0` it expands `P1 ‖ P2` from the public seed
//! (`AES_128_CTR`, a zero nonce and a 32-bit big-endian counter from 0), with the key and the IV
//! that follow `t` in the hash it expands the linear term Λ (`derive_lambda`, which forms the
//! same blocks and encrypts them in ECB mode). The counter is XORed into the IV, not added to it:
//! an IV whose last word carries would give another stream under addition. Every input and
//! output here is public, so the AES backend need not be constant time.

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit, consts::U16},
};

/// Writes the first `out.len()` bytes of `AES-128-CTR(key, iv, ·)` into `out`.
pub(crate) fn aes128_ctr(key: &[u8; 16], iv: &[u8; 16], out: &mut [u8]) {
    let cipher = Aes128::new(&Array::from(*key));
    let (blocks, tail) = Array::<u8, U16>::slice_as_chunks_mut(out);
    // counter blocks, encrypted in place, in a batch that lets the AES backend pipeline blocks
    for (counter, block) in blocks.iter_mut().enumerate() {
        *block = counter_block(iv, counter);
    }
    cipher.encrypt_blocks(blocks);
    if !tail.is_empty() {
        let mut block = counter_block(iv, blocks.len());
        cipher.encrypt_block(&mut block);
        tail.copy_from_slice(&block[..tail.len()]);
    }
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
