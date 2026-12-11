//! SHAKE of four messages of one length at once on AVX2 (x86-64): Keccak-f\[1600\] (FIPS 202) on
//! four states, each 256-bit register holding one lane of the four. It hashes the commitments
//! `com1[e]` of four repetitions together (`Hash_7`, whose inputs have one length), as the
//! package's `BLC_Hash_com1_batch` does. No branch and no address depends on the data.

use core::arch::x86_64::{
    __m256i, _mm256_andnot_si256, _mm256_or_si256, _mm256_set_epi64x, _mm256_set1_epi64x,
    _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64, _mm256_storeu_si256,
    _mm256_xor_si256,
};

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

/// The largest rate, SHAKE-128's, in bytes.
const RATE_MAX: usize = 168;

/// Whether this processor runs the four-way sponge: AVX2, detected at run time with the feature
/// `std`, and not with `--cfg quadric_mqom_backend="portable"`.
#[inline]
pub(crate) fn available() -> bool {
    !cfg!(quadric_mqom_backend = "portable") && has_x86_feature!("avx2")
}

/// The first `outs[i].len()` bytes of SHAKE-128 (`lambda` = 16) or SHAKE-256 of `msgs[i]`, for
/// four messages of one length and four outputs of one length.
///
/// # Panics
/// If the processor lacks AVX2 or the lengths differ.
pub(crate) fn shake_x4(lambda: usize, msgs: [&[u8]; 4], outs: [&mut [u8]; 4]) {
    assert!(available(), "AVX2");
    let rate = if lambda == 16 { 168 } else { 136 };
    let len = msgs[0].len();
    assert!(
        msgs.iter().all(|m| m.len() == len),
        "messages of one length"
    );
    assert!(
        outs.iter().all(|o| o.len() == outs[0].len()),
        "outputs of one length"
    );
    // SAFETY: the processor has AVX2, checked above.
    unsafe { sponge(rate, msgs, outs) }
}

/// [`shake_x4`] once checked.
///
/// # Safety
/// The processor has AVX2.
#[target_feature(enable = "avx2")]
unsafe fn sponge(rate: usize, msgs: [&[u8]; 4], mut outs: [&mut [u8]; 4]) {
    let lanes = rate / 8;
    let len = msgs[0].len();
    let mut a = [_mm256_setzero_si256(); 25];
    let mut off = 0;
    while off + rate <= len {
        for (i, lane) in a.iter_mut().enumerate().take(lanes) {
            *lane = _mm256_xor_si256(*lane, gather(&msgs, off + 8 * i));
        }
        permute(&mut a);
        off += rate;
    }
    // the last block: the rest of each message, SHAKE's domain bits 1111 and the padding 10*1
    let mut last = [[0u8; RATE_MAX]; 4];
    for (block, msg) in last.iter_mut().zip(&msgs) {
        let rest = &msg[off..];
        block[..rest.len()].copy_from_slice(rest);
        block[rest.len()] ^= 0x1f;
        block[rate - 1] ^= 0x80;
    }
    let blocks = [&last[0][..], &last[1][..], &last[2][..], &last[3][..]];
    for (i, lane) in a.iter_mut().enumerate().take(lanes) {
        *lane = _mm256_xor_si256(*lane, gather(&blocks, 8 * i));
    }
    permute(&mut a);
    // the output, a block of the rate at a time
    let total = outs[0].len();
    let mut start = 0;
    loop {
        let mut words = [0u64; 4];
        for (i, lane) in a.iter().enumerate().take(lanes) {
            let at = start + 8 * i;
            if at >= total {
                break;
            }
            // SAFETY: four words, 32 bytes, unaligned store.
            unsafe { _mm256_storeu_si256(words.as_mut_ptr().cast(), *lane) };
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

/// The words at byte `at` of the four messages, the first message's in the low lane.
#[target_feature(enable = "avx2")]
#[inline]
fn gather(msgs: &[&[u8]; 4], at: usize) -> __m256i {
    let word = |m: &[u8]| i64::from_le_bytes(m[at..at + 8].try_into().expect("8 bytes"));
    _mm256_set_epi64x(word(msgs[3]), word(msgs[2]), word(msgs[1]), word(msgs[0]))
}

/// Rotation of every lane left by `L` bits, `R = 64 − L`.
#[target_feature(enable = "avx2")]
#[inline]
fn rol<const L: i32, const R: i32>(v: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_slli_epi64::<L>(v), _mm256_srli_epi64::<R>(v))
}

/// Keccak-f\[1600\] on the four states, lane `x + 5y` of every state in `a[x + 5y]`.
#[target_feature(enable = "avx2")]
fn permute(a: &mut [__m256i; 25]) {
    for rc in RC {
        // θ
        let mut c = [_mm256_setzero_si256(); 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = _mm256_xor_si256(
                _mm256_xor_si256(_mm256_xor_si256(a[x], a[x + 5]), a[x + 10]),
                _mm256_xor_si256(a[x + 15], a[x + 20]),
            );
        }
        for x in 0..5 {
            let d = _mm256_xor_si256(c[(x + 4) % 5], rol::<1, 63>(c[(x + 1) % 5]));
            for y in 0..5 {
                a[x + 5 * y] = _mm256_xor_si256(a[x + 5 * y], d);
            }
        }
        // ρ and π: lane (x, y) rotated by its offset into lane (y, 2x + 3y)
        let b = [
            a[0],
            rol::<44, 20>(a[6]),
            rol::<43, 21>(a[12]),
            rol::<21, 43>(a[18]),
            rol::<14, 50>(a[24]),
            rol::<28, 36>(a[3]),
            rol::<20, 44>(a[9]),
            rol::<3, 61>(a[10]),
            rol::<45, 19>(a[16]),
            rol::<61, 3>(a[22]),
            rol::<1, 63>(a[1]),
            rol::<6, 58>(a[7]),
            rol::<25, 39>(a[13]),
            rol::<8, 56>(a[19]),
            rol::<18, 46>(a[20]),
            rol::<27, 37>(a[4]),
            rol::<36, 28>(a[5]),
            rol::<10, 54>(a[11]),
            rol::<15, 49>(a[17]),
            rol::<56, 8>(a[23]),
            rol::<62, 2>(a[2]),
            rol::<55, 9>(a[8]),
            rol::<39, 25>(a[14]),
            rol::<41, 23>(a[15]),
            rol::<2, 62>(a[21]),
        ];
        // χ
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = _mm256_xor_si256(
                    b[x + 5 * y],
                    _mm256_andnot_si256(b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]),
                );
            }
        }
        // ι
        a[0] = _mm256_xor_si256(a[0], _mm256_set1_epi64x(rc as i64));
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

    use super::*;

    /// The four-way sponge against the `shake` crate's, for both rates, messages around the block
    /// boundaries and outputs of 2λ bytes, then outputs around the rates.
    #[test]
    fn four_way_sponge_is_shake() {
        if !available() {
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
                    (0..4).map(|_| (0..len).map(|_| next()).collect()).collect();
                let outs = if len == 335 {
                    [0usize, 1, 135, 136, 137, 167, 168, 169, 336, 337, 600, 2048].to_vec()
                } else {
                    [2 * lambda].to_vec()
                };
                for out_len in outs {
                    let mut o: Vec<Vec<u8>> = (0..4).map(|_| alloc::vec![0u8; out_len]).collect();
                    {
                        let [o0, o1, o2, o3] = &mut o[..] else {
                            unreachable!()
                        };
                        shake_x4(
                            lambda,
                            [&msgs[0], &msgs[1], &msgs[2], &msgs[3]],
                            [&mut o0[..], &mut o1[..], &mut o2[..], &mut o3[..]],
                        );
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
