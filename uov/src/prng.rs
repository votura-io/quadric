//! The expansion of the public blocks `P1 ‖ P2` from the 16-byte public seed: the keystream of
//! AES-128 in counter mode under the key `pk_seed`, with a zero nonce and a 32-bit big-endian
//! block counter in the last four bytes, starting at 0 (`prng_gen_publicinputs` of
//! `utils_prng.c`). The reference buffers its output in chunks of 64 bytes, which does not change
//! the stream. The counter of the reference wraps at 2³² blocks, far beyond the 3.2 MB of the
//! largest expansion (uov-V).

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit},
};

/// Writes the first `out.len()` bytes of the keystream of `pk_seed` into `out`.
pub fn expand(pk_seed: &[u8; 16], out: &mut [u8]) {
    let cipher = Aes128::new(&Array::from(*pk_seed));
    let (blocks, tail) = Array::<u8, _>::slice_as_chunks_mut(out);
    // counter blocks, encrypted in place, in a batch that lets the AES backend pipeline blocks
    for (counter, block) in blocks.iter_mut().enumerate() {
        *block = counter_block(counter);
    }
    cipher.encrypt_blocks(blocks);
    if !tail.is_empty() {
        let mut block = counter_block(blocks.len());
        cipher.encrypt_block(&mut block);
        tail.copy_from_slice(&block[..tail.len()]);
    }
}

/// The input block of counter `i`: twelve zero bytes and `i` as a big-endian 32-bit word.
fn counter_block(i: usize) -> Array<u8, aes::cipher::consts::U16> {
    let mut block = Array::default();
    // usize → u32: the expansions are below 2^32 blocks (module docs)
    block[12..].copy_from_slice(&(i as u32).to_be_bytes());
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST SP 800-38A, F.5.1 uses a non-zero initial counter, so this test checks the stream
    /// against single AES-128 encryptions of the counter blocks instead, with the key of FIPS 197
    /// Appendix C.1, whose first block (counter 0 is not that plaintext) is checked by
    /// `fips197_block`.
    #[test]
    fn stream_is_aes_of_big_endian_counters() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let cipher = Aes128::new(&Array::from(key));
        let mut out = vec![0u8; 16 * 5 + 7];
        expand(&key, &mut out);
        for i in 0..6 {
            let mut block = counter_block(i);
            cipher.encrypt_block(&mut block);
            let end = (16 * (i + 1)).min(out.len());
            assert_eq!(&out[16 * i..end], &block[..end - 16 * i], "block {i}");
        }
        // prefixes of the stream are the stream of a shorter request
        let mut short = vec![0u8; 21];
        expand(&key, &mut short);
        assert_eq!(short, out[..21]);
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
