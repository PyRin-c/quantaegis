//! Type-safe secret wrappers that automatically zeroize on drop and redact debug output.

use core::fmt;

use crate::ct::{Choice, ct_eq_slice};
use crate::zeroize::Zeroize;

/// Fixed-size secret byte container.
///
/// # Security Properties
/// - **Automatic zeroization**: Memory is overwritten with zeros when dropped.
/// - **Redacted formatting**: [`fmt::Debug`] never prints the underlying secret bytes.
/// - **No implicit `Copy` or `Clone`**: Prevents accidental silent duplication on the stack.
/// - **Constant-time comparison**: [`SecretBytes::ct_eq`] compares without short-circuiting.
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Wraps a raw secret byte array.
    #[inline]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Explicitly borrows the underlying secret bytes.
    #[inline]
    pub const fn expose_secret(&self) -> &[u8; N] {
        &self.0
    }

    /// Explicitly borrows the underlying secret bytes mutably.
    #[inline]
    pub fn expose_secret_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Compares two secret values in constant time.
    #[inline]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        ct_eq_slice(&self.0, &other.0)
    }
}

impl<const N: usize> Zeroize for SecretBytes<N> {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {N}])")
    }
}

/// A 32-byte shared secret established by a KEM (such as ML-KEM or X25519MLKEM768).
pub type SharedSecret = SecretBytes<32>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_ct_eq_and_explicit_zeroize() {
        let mut s1 = SecretBytes::new([0x42u8; 32]);
        let s2 = SecretBytes::new([0x42u8; 32]);
        let s3 = SecretBytes::new([0x43u8; 32]);

        assert!(s1.ct_eq(&s2).into_bool());
        assert!(!s1.ct_eq(&s3).into_bool());

        for pos in 0..32 {
            s1.expose_secret_mut()[pos] ^= 1;
            assert!(!s1.ct_eq(&s2).into_bool());
            s1.expose_secret_mut()[pos] ^= 1;
        }
        assert!(s1.ct_eq(&s2).into_bool());
        assert!(
            SecretBytes::new([])
                .ct_eq(&SecretBytes::new([]))
                .into_bool()
        );

        s1.zeroize();
        assert_eq!(s1.expose_secret(), &[0u8; 32]);
    }
}
