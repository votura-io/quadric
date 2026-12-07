//! A buffer of plain values wiped on drop over its whole allocation, for the tables and rows of the
//! vector backends.

use alloc::vec::Vec;
use side_channel_toolkit::wipe;

/// A buffer of plain values wiped on drop over its whole allocation, eight bytes per volatile
/// write ([`wipe::wipe_vec`]), with the feature `zeroize`. `wipe::Secret` of a vector of byte
/// arrays would wipe it one byte per write, about four microseconds per signature of MAYO_3 for
/// the tables of `O` and `V` alone.
pub(crate) struct Wiped<T: Copy>(pub(crate) Vec<T>);

impl<T: Copy> Wiped<T> {
    /// An empty buffer with room for `capacity` values.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }
}

impl<T: Copy> core::ops::Deref for Wiped<T> {
    type Target = Vec<T>;

    #[inline]
    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<T: Copy> core::ops::DerefMut for Wiped<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.0
    }
}

impl<T: Copy> Drop for Wiped<T> {
    fn drop(&mut self) {
        if wipe::ENABLED {
            wipe::wipe_vec(&mut self.0);
        }
    }
}
