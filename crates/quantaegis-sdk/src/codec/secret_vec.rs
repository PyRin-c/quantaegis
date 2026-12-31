//! Growable byte buffer for secret intermediates that wipes its whole allocation on drop.

use core::fmt;
use core::ops::{Deref, DerefMut};

use quantaegis_core::Zeroize;

/// Heap byte buffer for secret key material (DER bodies, base64 text, decoded PEM payloads).
///
/// # Security Properties
/// - **Zeroized on drop**: the entire allocation, including spare capacity left behind by
///   [`Vec::truncate`], is overwritten with zeros on every path (success, `?` early return,
///   unwinding).
/// - **No unzeroized reallocation**: a plain `Vec::push` past capacity frees the old region without
///   wiping it. [`SecretVec::push`] and [`SecretVec::extend_from_slice`] instead move the contents
///   into a larger buffer themselves and wipe the old one. Callers should still pre-size with
///   [`SecretVec::with_capacity`] so that this copy never happens.
/// - **Redacted formatting**: [`fmt::Debug`] never prints the contents.
pub(crate) struct SecretVec(Vec<u8>);

impl SecretVec {
    /// Creates an empty buffer that can hold `capacity` bytes without growing.
    #[inline]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Creates a buffer of `len` zero bytes.
    #[inline]
    pub(crate) fn zeroed(len: usize) -> Self {
        Self(vec![0u8; len])
    }

    /// Takes ownership of `bytes` so that its allocation is wiped when the result is dropped.
    #[inline]
    pub(crate) const fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Appends one byte.
    #[inline]
    pub(crate) fn push(&mut self, byte: u8) {
        self.reserve(1);
        self.0.push(byte);
    }

    /// Appends all bytes of `data`.
    #[inline]
    pub(crate) fn extend_from_slice(&mut self, data: &[u8]) {
        self.reserve(data.len());
        self.0.extend_from_slice(data);
    }

    /// Hands the buffer to a caller that takes over responsibility for the secret (for example,
    /// the DER or PEM value returned by a public encoder). No copy is made.
    #[inline]
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }

    /// Overwrites the entire allocation (including spare capacity) with zeros and resets length
    /// to zero while retaining the allocation for reuse.
    #[inline]
    pub(crate) fn clear_and_zeroize(&mut self) {
        zeroize_allocation(&mut self.0);
        self.0.clear();
    }

    /// Extends the buffer by `additional` zero bytes without allowing unzeroized reallocation,
    /// returning a mutable slice over the newly appended region.
    #[inline]
    pub(crate) fn extend_zeroed_mut(&mut self, additional: usize) -> &mut [u8] {
        self.reserve(additional);
        let start = self.0.len();
        self.0.resize(start + additional, 0);
        &mut self.0[start..]
    }

    /// Ensures room for `additional` more bytes without letting `Vec` reallocate (and free the
    /// old region unwiped) on its own.
    fn reserve(&mut self, additional: usize) {
        let needed = self.0.len().saturating_add(additional);
        if needed <= self.0.capacity() {
            return;
        }
        let new_capacity = needed.max(self.0.capacity().saturating_mul(2));
        let mut grown = Vec::with_capacity(new_capacity);
        grown.extend_from_slice(&self.0);
        let mut old = core::mem::replace(&mut self.0, grown);
        zeroize_allocation(&mut old);
    }
}

/// Overwrites every byte of `bytes`' allocation (`0..capacity`) with zeros and leaves
/// `len == capacity`.
///
/// `resize` up to the current capacity never reallocates, so this reaches spare capacity
/// (for example, bytes cut off by `truncate`) in safe Rust.
fn zeroize_allocation(bytes: &mut Vec<u8>) {
    let capacity = bytes.capacity();
    bytes.resize(capacity, 0);
    bytes.as_mut_slice().zeroize();
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        zeroize_allocation(&mut self.0);
        self.0.clear();
    }
}

impl Deref for SecretVec {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for SecretVec {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec([REDACTED; {} bytes])", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presized_pushes_do_not_reallocate() {
        let mut buf = SecretVec::with_capacity(8);
        let ptr = buf.0.as_ptr();
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
        buf.push(8);
        assert_eq!(&*buf, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(buf.0.as_ptr(), ptr);
        assert_eq!(buf.0.capacity(), 8);
    }

    #[test]
    fn growth_preserves_contents() {
        let mut buf = SecretVec::with_capacity(2);
        for b in 0u8..=200 {
            buf.push(b);
        }
        buf.extend_from_slice(&[0xAA; 300]);
        assert_eq!(buf.len(), 501);
        assert!(buf[..201].iter().copied().eq(0u8..=200));
        assert!(buf[201..].iter().all(|&b| b == 0xAA));
        assert_eq!(buf.into_vec().len(), 501);
    }

    #[test]
    fn zeroize_allocation_reaches_spare_capacity() {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&[0xA5u8; 16]);
        v.truncate(3);
        let ptr = v.as_ptr();
        zeroize_allocation(&mut v);
        assert_eq!(v.as_ptr(), ptr);
        assert_eq!(v.len(), v.capacity());
        assert!(v.iter().all(|&b| b == 0));
    }

    #[test]
    fn debug_is_redacted() {
        let buf = SecretVec::from_vec(vec![0x42; 4]);
        assert_eq!(format!("{buf:?}"), "SecretVec([REDACTED; 4 bytes])");
    }
}
