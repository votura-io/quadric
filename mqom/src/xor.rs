//! XORs of byte strings. On x86-64 and x86 (32-bit) with SSE2 (every x86-64 target but those
//! without SSE, such as `x86_64-unknown-none`), sixteen bytes a step by `PXOR` (`VPXOR` with AVX)
//! in assembly (`crate::x86::v128`), and on x86-64 and x86 the rest, or all without SSE2, by
//! 64-bit words in general-purpose registers (`XOR`, behind [`crate::barrier::opaque`]), a last
//! part word by the word that ends the string, under a mask: left to it, LLVM turns these loops
//! into vector code, and where the target has AVX it may take `VXORPS` for them (on x86, SSE2's
//! `MOVLPS` and `SHUFPS`), which Intel's list of data-operand-independent-timing instructions does
//! not name (the README's side channels). Elsewhere the plain loops.

#[cfg(all(target_arch = "x86", target_feature = "sse2"))]
use core::arch::x86::{_mm_loadu_si128, _mm_storeu_si128};
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64::{_mm_loadu_si128, _mm_storeu_si128};

/// `dst ⊕= src` sixteen bytes a step by `PXOR` in assembly, returning the rest of both.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
#[inline(always)]
fn xor_in16<'a, 'b>(dst: &'a mut [u8], src: &'b [u8]) -> (&'a mut [u8], &'b [u8]) {
    let (dc, dt) = dst.as_chunks_mut::<16>();
    let (sc, st) = src.as_chunks::<16>();
    for (d, s) in dc.iter_mut().zip(sc) {
        // SAFETY: SSE2 is in the target (the cfg), sixteen bytes read and written in each.
        unsafe {
            let x = _mm_loadu_si128(d.as_ptr().cast());
            let y = _mm_loadu_si128(s.as_ptr().cast());
            _mm_storeu_si128(d.as_mut_ptr().cast(), crate::x86::v128::xor(x, y));
        }
    }
    (dt, st)
}

/// `dst = a ⊕ b` sixteen bytes a step by `PXOR` in assembly, returning the rest of the three.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "x86"),
    target_feature = "sse2"
))]
#[inline(always)]
fn xor_to16<'a, 'b, 'c>(
    dst: &'a mut [u8],
    a: &'b [u8],
    b: &'c [u8],
) -> (&'a mut [u8], &'b [u8], &'c [u8]) {
    let (dc, dt) = dst.as_chunks_mut::<16>();
    let (ac, at) = a.as_chunks::<16>();
    let (bc, bt) = b.as_chunks::<16>();
    for ((d, a), b) in dc.iter_mut().zip(ac).zip(bc) {
        // SAFETY: SSE2 is in the target (the cfg), sixteen bytes read and written in each.
        unsafe {
            let x = _mm_loadu_si128(a.as_ptr().cast());
            let y = _mm_loadu_si128(b.as_ptr().cast());
            _mm_storeu_si128(d.as_mut_ptr().cast(), crate::x86::v128::xor(x, y));
        }
    }
    (dt, at, bt)
}

/// The mask of the last `r` bytes (1 to 7) of a little-endian word: those of a string's last word
/// that the whole words before it did not reach. Hidden from the compiler
/// ([`crate::barrier::opaque`]), so that the AND stays one. The lengths are public.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[inline(always)]
fn tail_mask(r: usize) -> u64 {
    crate::barrier::opaque(u64::MAX << (8 * (8 - r)))
}

/// `dst ⊕= src` (the lengths are equal).
#[inline]
pub(crate) fn xor_in(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "equal lengths");
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let (n, r) = (dst.len(), dst.len() % 8);
        {
            let (dst, src) = (&mut dst[..n - r], &src[..n - r]);
            #[cfg(target_feature = "sse2")]
            let (dst, src) = xor_in16(dst, src);
            for (d, s) in dst
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip(src.as_chunks::<8>().0)
            {
                let x = crate::barrier::opaque(u64::from_le_bytes(*d)) ^ u64::from_le_bytes(*s);
                *d = x.to_le_bytes();
            }
        }
        if r != 0 && n >= 8 {
            // the last eight bytes, of which the mask keeps the r that no word reached
            let d: &mut [u8; 8] = (&mut dst[n - 8..]).try_into().expect("eight bytes");
            let s: &[u8; 8] = src[n - 8..].try_into().expect("eight bytes");
            let x = crate::barrier::opaque(u64::from_le_bytes(*d))
                ^ (u64::from_le_bytes(*s) & tail_mask(r));
            *d = x.to_le_bytes();
        } else if r != 0 {
            for (d, s) in dst.iter_mut().zip(src) {
                *d = crate::barrier::opaque(u64::from(*d)) as u8 ^ s;
            }
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// `dst = a ⊕ b` (the lengths are equal).
#[inline]
pub(crate) fn xor_to(dst: &mut [u8], a: &[u8], b: &[u8]) {
    assert!(dst.len() == a.len() && a.len() == b.len(), "equal lengths");
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let (n, r) = (dst.len(), dst.len() % 8);
        {
            let (dst, a, b) = (&mut dst[..n - r], &a[..n - r], &b[..n - r]);
            #[cfg(target_feature = "sse2")]
            let (dst, a, b) = xor_to16(dst, a, b);
            let (d8, a8, b8) = (
                dst.as_chunks_mut::<8>().0,
                a.as_chunks::<8>().0,
                b.as_chunks::<8>().0,
            );
            for ((d, a), b) in d8.iter_mut().zip(a8).zip(b8) {
                let x = crate::barrier::opaque(u64::from_le_bytes(*a)) ^ u64::from_le_bytes(*b);
                *d = x.to_le_bytes();
            }
        }
        if r != 0 && n >= 8 {
            // the last eight bytes again: those that the words reached get the same values
            let d: &mut [u8; 8] = (&mut dst[n - 8..]).try_into().expect("eight bytes");
            let (a, b): (&[u8; 8], &[u8; 8]) = (
                a[n - 8..].try_into().expect("eight bytes"),
                b[n - 8..].try_into().expect("eight bytes"),
            );
            let x = crate::barrier::opaque(u64::from_le_bytes(*a)) ^ u64::from_le_bytes(*b);
            *d = x.to_le_bytes();
        } else if r != 0 {
            for ((d, a), b) in dst.iter_mut().zip(a).zip(b) {
                *d = crate::barrier::opaque(u64::from(*a)) as u8 ^ b;
            }
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    for ((d, a), b) in dst.iter_mut().zip(a).zip(b) {
        *d = a ^ b;
    }
}

/// `a ⊕ b` of two 64-bit words, on x86-64 and x86 in general-purpose registers (as above).
#[inline(always)]
pub(crate) fn xor_u64(a: u64, b: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // the sum too where the target has AVX but not AVX2, where LLVM gathers a few of these
        // into AVX's floating-point logic (`VXORPS`) otherwise
        crate::barrier::opaque_avx1(crate::barrier::opaque(a) ^ b)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        a ^ b
    }
}

/// Whether `a = b`, without an early exit: the OR of the XORs of their 64-bit words in a
/// general-purpose register, on x86-64 and x86 whatever the target's features (targets without
/// SSE, such as `x86_64-unknown-none`, too), for [`crate::SecretKey`]'s equality without the
/// feature `constant-time`. The lengths are public.
#[cfg(all(
    not(feature = "constant-time"),
    any(target_arch = "x86_64", target_arch = "x86")
))]
pub(crate) fn equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (a8, at) = a.as_chunks::<8>();
    let (b8, bt) = b.as_chunks::<8>();
    let mut d = 0u64;
    for (x, y) in a8.iter().zip(b8) {
        d = crate::barrier::opaque(d | (u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y)));
    }
    for (x, y) in at.iter().zip(bt) {
        d = crate::barrier::opaque(d | u64::from(x ^ y));
    }
    d == 0
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    /// The XORs and the comparison against byte loops, every length up to 41 and every offset of
    /// the eight bytes of a word.
    #[test]
    fn xors_match_the_byte_loops() {
        let mut state = 0x786f_7221u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        for len in 0..42 {
            for off in 0..8 {
                let a: Vec<u8> = (0..len + off).map(|_| next()).collect();
                let b: Vec<u8> = (0..len + off).map(|_| next()).collect();
                let (a, b) = (&a[off..], &b[off..]);
                let want: Vec<u8> = a.iter().zip(b).map(|(x, y)| x ^ y).collect();
                let mut d = a.to_vec();
                super::xor_in(&mut d, b);
                assert_eq!(d, want, "xor_in, {len} bytes");
                let mut d = alloc::vec![0u8; len];
                super::xor_to(&mut d, a, b);
                assert_eq!(d, want, "xor_to, {len} bytes");
                #[cfg(all(
                    not(feature = "constant-time"),
                    any(target_arch = "x86_64", target_arch = "x86")
                ))]
                {
                    assert!(super::equal(a, a));
                    assert_eq!(super::equal(a, b), a == b);
                    for i in 0..len {
                        let mut c = a.to_vec();
                        c[i] ^= 1 << (i % 8);
                        assert!(!super::equal(a, &c), "a difference in byte {i}");
                    }
                    assert!(len == 0 || !super::equal(a, &a[1..]), "lengths");
                }
            }
        }
    }
}
