//! The bytes of an encoded secret key, wiped when they are dropped.

use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};

use side_channel_toolkit::wipe;

/// The bytes of an encoded secret key, which [`SecretKey::to_bytes`](crate::SecretKey::to_bytes)
/// and [`CompressedSecretKey::to_bytes`](crate::CompressedSecretKey::to_bytes) return: wiped over
/// their whole allocation when they are dropped, whatever the crate's features, by
/// side-channel-toolkit's `wipe` (`memset` followed by an optimization barrier where the target has
/// inline assembly, volatile writes of eight bytes elsewhere), where zeroize's
/// `Zeroizing<Vec<u8>>`, which `to_bytes` returned before 0.3.0, wrote one byte at a time.
///
/// They read as a slice of bytes (`Deref<Target = [u8]>`, `AsRef<[u8]>`) and can be changed in
/// place (`DerefMut`, `AsMut<[u8]>`), not resized. `Debug` shows their length, not the bytes, and
/// there is no `PartialEq`: a comparison of slices with `==` stops at the first difference.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Takes over `bytes`, to wipe them on drop. The caller makes them at the capacity of their
    /// length, so that no growth leaves a copy of them behind.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for SecretBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for SecretBytes {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Clone for SecretBytes {
    /// A copy at the capacity of its length, wiped on drop as well.
    fn clone(&self) -> Self {
        Self(self.0.as_slice().to_vec())
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

impl zeroize::Zeroize for SecretBytes {
    /// Wipes the bytes in place (side-channel-toolkit's `wipe`), keeping their length.
    fn zeroize(&mut self) {
        wipe::wipe(&mut self.0);
    }
}

impl zeroize::ZeroizeOnDrop for SecretBytes {}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        wipe::wipe_vec(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;
    use alloc::vec;

    #[test]
    fn reads_and_changes_as_a_slice() {
        let mut b = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(&*b, &[1, 2, 3]);
        b[0] = 9;
        assert_eq!(b.as_ref(), &[9, 2, 3]);
        let c = b.clone();
        assert_eq!(&*c, &*b);
        assert_eq!(alloc::format!("{c:?}"), "SecretBytes(3 bytes)");
        let mut d = c.clone();
        zeroize::Zeroize::zeroize(&mut d);
        assert_eq!(&*d, &[0, 0, 0]);
    }
}
