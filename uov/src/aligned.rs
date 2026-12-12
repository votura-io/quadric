//! Byte buffers that start at a multiple of 128 bytes, for the matrices of the keys.
//!
//! Where a matrix starts relative to the cache lines decides how many vector loads of the
//! products straddle two lines. On an AMD EPYC (Zen 3), signing with an expanded key took 15 %
//! (uov-III) and 19 % (uov-V) longer at the worst of eight placements of the key than at the best
//! (2026-12-10), so the speed depended on where the allocator happened to put the key.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

use side_channel_toolkit::wipe;
use zeroize::Zeroize;

/// The alignment of the start: a cache line of Apple's cores, two of x86-64's.
const ALIGN: usize = 128;

/// The bytes of a vector past `start`, which is a multiple of [`ALIGN`] in memory, the padding
/// before it zero. The vector does not grow past the capacity given at creation, so `start`
/// stays where it was.
pub(crate) struct Aligned {
    buf: Vec<u8>,
    start: usize,
}

impl Aligned {
    /// An empty buffer with room for `len` bytes, appended through [`Self::vec`].
    pub(crate) fn with_capacity(len: usize) -> Self {
        let mut buf: Vec<u8> = Vec::with_capacity(len + ALIGN - 1);
        let start = buf.as_ptr().addr().wrapping_neg() % ALIGN;
        buf.resize(start, 0);
        Self { buf, start }
    }

    /// `len` zero bytes.
    pub(crate) fn zeroed(len: usize) -> Self {
        let mut a = Self::with_capacity(len);
        a.buf.resize(a.start + len, 0);
        a
    }

    /// A copy of `bytes`.
    pub(crate) fn from_slice(bytes: &[u8]) -> Self {
        let mut a = Self::with_capacity(bytes.len());
        a.buf.extend_from_slice(bytes);
        a
    }

    /// Empties the buffer and keeps its allocation, so that the next bytes start at the same
    /// aligned place.
    pub(crate) fn clear(&mut self) {
        self.buf.truncate(self.start);
    }

    /// The vector, to append the bytes to within the capacity given at creation. Past it the
    /// vector would move and its bytes lose their alignment, which costs only speed (debug builds
    /// check it).
    pub(crate) fn vec(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
}

impl Deref for Aligned {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        let bytes = &self.buf[self.start..];
        debug_assert!(bytes.is_empty() || bytes.as_ptr().addr().is_multiple_of(ALIGN));
        bytes
    }
}

impl DerefMut for Aligned {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..]
    }
}

impl Clone for Aligned {
    fn clone(&self) -> Self {
        Self::from_slice(self)
    }
}

impl PartialEq for Aligned {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for Aligned {}

impl Zeroize for Aligned {
    /// Wipes the whole allocation, padding and spare capacity included ([`wipe::wipe_vec`]), which
    /// leaves the buffer empty.
    fn zeroize(&mut self) {
        wipe::wipe_vec(&mut self.buf);
        self.start = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_start_aligned_and_keep_their_bytes() {
        for len in [0, 1, 45, 127, 128, 129, 4096, 100_000] {
            let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8 ^ 0x5a).collect();
            let a = Aligned::from_slice(&bytes);
            assert_eq!(a.as_ptr().addr() % ALIGN, 0);
            assert_eq!(&*a, &bytes[..]);
            let b = a.clone();
            assert_eq!(b.as_ptr().addr() % ALIGN, 0);
            assert!(a == b);
            let z = Aligned::zeroed(len);
            assert_eq!(z.as_ptr().addr() % ALIGN, 0);
            assert!(z.len() == len && z.iter().all(|&x| x == 0));
            let mut w = Aligned::with_capacity(len);
            w.vec().extend_from_slice(&bytes);
            assert_eq!(w.as_ptr().addr() % ALIGN, 0);
            assert_eq!(&*w, &bytes[..]);
            w.zeroize();
            assert!(w.is_empty());
        }
    }
}
