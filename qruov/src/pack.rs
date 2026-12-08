//! The encodings of section 4.4: elements of F_q packed at ⌈log2 q⌉ bits each, the first in the
//! low bits of the first byte (`fastop_store_fq` of the package), the last byte padded with
//! zeros.

use alloc::vec;
use alloc::vec::Vec;

/// `values`, each below 2^bits, packed.
pub(crate) fn pack(values: &[u8], bits: u32, out: &mut Vec<u8>) {
    let mut acc = 0u32;
    let mut have = 0u32;
    for &x in values {
        acc |= u32::from(x) << have;
        have += bits;
        while have >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            have -= 8;
        }
    }
    if have > 0 {
        out.push(acc as u8);
    }
}

/// The `count` elements packed in `bytes` (of the right length), or `None` if one equals q or a
/// padding bit is set (`load_fq_checked`).
pub(crate) fn unpack_checked(bytes: &[u8], count: usize, bits: u32, q: u8) -> Option<Vec<u8>> {
    let mut out = vec![0u8; count];
    let mask = (1u32 << bits) - 1;
    let mut acc = 0u32;
    let mut have = 0u32;
    let mut bytes_iter = bytes.iter();
    for x in out.iter_mut() {
        while have < bits {
            acc |= u32::from(*bytes_iter.next()?) << have;
            have += 8;
        }
        *x = (acc & mask) as u8;
        acc >>= bits;
        have -= bits;
    }
    // the padding: what is left of the last byte, and no byte after it
    if acc != 0 || bytes_iter.next().is_some() || out.contains(&q) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refusals() {
        for (bits, q) in [(3u32, 7u8), (5, 31), (7, 127)] {
            for count in [0usize, 1, 2, 7, 8, 9, 100, 1001] {
                let values: Vec<u8> = (0..count).map(|i| (i * 37 % q as usize) as u8).collect();
                let mut packed = Vec::new();
                pack(&values, bits, &mut packed);
                assert_eq!(packed.len(), (bits as usize * count).div_ceil(8));
                assert_eq!(
                    unpack_checked(&packed, count, bits, q),
                    Some(values.clone())
                );
                if count > 0 {
                    // an element equal to q
                    let mut with_q = values.clone();
                    with_q[count / 2] = q;
                    let mut packed_q = Vec::new();
                    pack(&with_q, bits, &mut packed_q);
                    assert_eq!(unpack_checked(&packed_q, count, bits, q), None);
                }
                // a padding bit
                if !(bits as usize * count).is_multiple_of(8) {
                    let mut padded = packed.clone();
                    *padded.last_mut().expect("a byte") |= 0x80;
                    assert_eq!(unpack_checked(&padded, count, bits, q), None);
                }
                // a byte too few, a byte too many
                if !packed.is_empty() {
                    assert_eq!(unpack_checked(&packed[1..], count, bits, q), None);
                }
                let mut longer = packed.clone();
                longer.push(0);
                assert_eq!(unpack_checked(&longer, count, bits, q), None);
            }
        }
    }
}
