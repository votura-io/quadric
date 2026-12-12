//! The encodings of section 4.4: elements of F_q packed at ⌈log2 q⌉ bits each, the first in the
//! low bits of the first byte (`fastop_store_fq` of the package), the last byte padded with
//! zeros.

use alloc::vec;
use alloc::vec::Vec;

/// `values`, each below 2^bits, packed (appended to `out`). On public values only (the public key
/// and the signature).
pub(crate) fn pack(values: &[u8], bits: u32, out: &mut Vec<u8>) {
    match bits {
        3 => pack_by::<3>(values, out),
        5 => pack_by::<5>(values, out),
        7 => pack_by::<7>(values, out),
        _ => unreachable!("q is 7, 31 or 127"),
    }
}

/// [`pack`] for B bits: eight elements at a time into the B bytes that hold them, as a
/// little-endian word, then the rest one by one.
fn pack_by<const B: usize>(values: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + (values.len() * B).div_ceil(8), 0);
    let dst = &mut out[start..];
    let (groups, rest) = values.as_chunks::<8>();
    for (e, d) in groups.iter().zip(dst.as_chunks_mut::<B>().0) {
        let mut x = 0u64;
        for (k, &v) in e.iter().enumerate() {
            x |= u64::from(v) << (k * B);
        }
        d.copy_from_slice(&x.to_le_bytes()[..B]);
    }
    let mut at = groups.len() * B;
    let mut acc = 0u32;
    let mut have = 0;
    for &x in rest {
        acc |= u32::from(x) << have;
        have += B;
        while have >= 8 {
            dst[at] = acc as u8;
            at += 1;
            acc >>= 8;
            have -= 8;
        }
    }
    if have > 0 {
        dst[at] = acc as u8;
    }
}

/// The `count` elements packed in `bytes`, or `None` if the length is not that of `count`
/// elements, one equals q or a padding bit is set (`load_fq_checked`). On public values only (the
/// public key and the signature): the checks return early.
pub(crate) fn unpack_checked(bytes: &[u8], count: usize, bits: u32, q: u8) -> Option<Vec<u8>> {
    let total = count * bits as usize;
    if bytes.len() != total.div_ceil(8) {
        return None;
    }
    // the padding, the bits of the last byte past the last element
    if !total.is_multiple_of(8) && bytes[bytes.len() - 1] >> (total % 8) != 0 {
        return None;
    }
    let mut out = vec![0u8; count];
    match bits {
        3 => unpack_by::<3>(bytes, &mut out),
        5 => unpack_by::<5>(bytes, &mut out),
        7 => unpack_by::<7>(bytes, &mut out),
        _ => unreachable!("q is 7, 31 or 127"),
    }
    // the value q anywhere, by one pass over every byte that the compiler vectorizes, the bytes
    // being public (`contains` goes through `memchr`, a word at a time)
    if out.iter().fold(false, |found, &x| found | (x == q)) {
        return None;
    }
    Some(out)
}

/// Unpacks `out.len()` elements of B bits from `bytes` (at least as many bytes as they take):
/// eight at a time from the B bytes that hold them, read as a little-endian word, then the rest
/// one by one.
fn unpack_by<const B: usize>(bytes: &[u8], out: &mut [u8]) {
    let mask = (1u64 << B) - 1;
    let (groups, rest) = out.as_chunks_mut::<8>();
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if has_x86_feature!("bmi2") {
        // SAFETY: BMI2 is present
        unsafe { groups_pdep::<B>(bytes, groups) };
    } else {
        groups_by_shifts::<B>(bytes, groups);
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    groups_by_shifts::<B>(bytes, groups);
    let mut acc = 0u64;
    let mut have = 0;
    let mut src = bytes[groups.len() * B..].iter();
    for e in rest.iter_mut() {
        while have < B {
            acc |= u64::from(*src.next().expect("enough bytes")) << have;
            have += 8;
        }
        *e = (acc & mask) as u8;
        acc >>= B;
        have -= B;
    }
}

/// The groups of eight elements of [`unpack_by`] by `PDEP` (BMI2): the B bytes that hold them, read
/// as a word, deposited into the low B bits of eight bytes.
///
/// # Safety
/// BMI2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "bmi2")]
fn groups_pdep<const B: usize>(bytes: &[u8], groups: &mut [[u8; 8]]) {
    use core::arch::x86_64::_pdep_u64;
    let spread = u64::from_le_bytes([((1u16 << B) - 1) as u8; 8]);
    for (g, o) in groups.iter_mut().enumerate() {
        let src = &bytes[g * B..];
        let x = match src.first_chunk::<8>() {
            Some(word) => u64::from_le_bytes(*word),
            None => {
                let mut word = [0u8; 8];
                word[..B].copy_from_slice(&src[..B]);
                u64::from_le_bytes(word)
            }
        };
        *o = _pdep_u64(x, spread).to_le_bytes();
    }
}

/// The groups of eight elements of [`unpack_by`] by shifts and masks.
#[inline(always)]
fn groups_by_shifts<const B: usize>(bytes: &[u8], groups: &mut [[u8; 8]]) {
    let mask = (1u64 << B) - 1;
    for (g, o) in groups.iter_mut().enumerate() {
        let src = &bytes[g * B..];
        let x = match src.first_chunk::<8>() {
            Some(word) => u64::from_le_bytes(*word),
            None => {
                let mut word = [0u8; 8];
                word[..B].copy_from_slice(&src[..B]);
                u64::from_le_bytes(word)
            }
        };
        for (k, e) in o.iter_mut().enumerate() {
            *e = ((x >> (k * B)) & mask) as u8;
        }
    }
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
