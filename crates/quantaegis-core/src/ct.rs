//! Constant-time primitives for branchless cryptographic operations.
//!
//! All functions in this module are designed to avoid secret-dependent control flow and
//! secret-dependent memory accesses. Values pass through [`core::hint::black_box`] to inhibit
//! LLVM optimizations that might otherwise reintroduce branches.
//!
//! How far this is verified (release-assembly audit, `dudect` timing tests) is tracked in
//! [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#evidence-for-the-current-stage).

use core::hint::black_box;
use core::ops::{BitAnd, BitOr, BitXor, Not};

/// A constant-time boolean represented internally as `0u8` (false) or `1u8` (true).
#[derive(Copy, Clone, Debug)]
pub struct Choice(u8);

impl Choice {
    /// Constant-time `false` (`0`).
    pub const FALSE: Self = Self(0);

    /// Constant-time `true` (`1`).
    pub const TRUE: Self = Self(1);

    /// Constructs a [`Choice`] from a `u8` whose value MUST be `0` or `1`.
    ///
    /// Any non-zero input is normalized to `1` in constant time.
    #[inline]
    pub fn from_u8_nonzero(v: u8) -> Self {
        // If v != 0, then (v | v.wrapping_neg()) has bit 7 set.
        let nonzero = (v | v.wrapping_neg()) >> 7;
        Self(black_box(nonzero))
    }

    /// Returns the raw `0` or `1` representation.
    #[inline]
    pub fn unwrap_u8(self) -> u8 {
        black_box(self.0)
    }

    /// Converts to a standard `bool`.
    ///
    /// **Caution**: Branching on the returned `bool` when the `Choice` depends on secret data
    /// leaks timing information. Only convert at explicit non-secret boundaries (e.g., public
    /// verification results or tests).
    #[inline]
    pub fn into_bool(self) -> bool {
        self.unwrap_u8() == 1
    }

    /// Expands `0` -> `0x00` and `1` -> `0xFF` in constant time.
    #[inline]
    pub(crate) fn mask_u8(self) -> u8 {
        0u8.wrapping_sub(self.unwrap_u8())
    }

    /// Expands `0` -> `0x0000` and `1` -> `0xFFFF` in constant time.
    #[inline]
    pub(crate) fn mask_u16(self) -> u16 {
        0u16.wrapping_sub(u16::from(self.unwrap_u8()))
    }
}

impl BitAnd for Choice {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(black_box(self.unwrap_u8() & rhs.unwrap_u8()))
    }
}

impl BitOr for Choice {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(black_box(self.unwrap_u8() | rhs.unwrap_u8()))
    }
}

impl BitXor for Choice {
    type Output = Self;

    #[inline]
    fn bitxor(self, rhs: Self) -> Self::Output {
        Self(black_box(self.unwrap_u8() ^ rhs.unwrap_u8()))
    }
}

impl Not for Choice {
    type Output = Self;

    #[inline]
    fn not(self) -> Self::Output {
        Self(black_box(1u8 ^ self.unwrap_u8()))
    }
}

/// Constant-time equality for two `u8` values.
#[inline]
pub fn ct_eq_u8(a: u8, b: u8) -> Choice {
    let diff = a ^ b;
    !Choice::from_u8_nonzero(diff)
}

/// Constant-time equality for two byte slices.
///
/// Returns [`Choice::FALSE`] immediately if slice lengths differ (slice length is assumed to be
/// public metadata, e.g., fixed ciphertext size). When lengths are equal, every byte is inspected
/// without short-circuiting.
#[inline]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> Choice {
    if a.len() != b.len() {
        return Choice::FALSE;
    }

    let mut acc: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    !Choice::from_u8_nonzero(acc)
}

/// Constant-time selection between two `u8` values: returns `if_true` when `choice` is true,
/// otherwise `if_false`.
#[inline]
pub fn ct_select_u8(if_false: u8, if_true: u8, choice: Choice) -> u8 {
    let mask = choice.mask_u8();
    if_false ^ (mask & (if_false ^ if_true))
}

/// Constant-time selection between two `u16` values.
#[inline]
pub fn ct_select_u16(if_false: u16, if_true: u16, choice: Choice) -> u16 {
    let mask = choice.mask_u16();
    if_false ^ (mask & (if_false ^ if_true))
}

/// Constant-time selection between two `i16` values (used in lattice polynomial arithmetic).
#[inline]
pub fn ct_select_i16(if_false: i16, if_true: i16, choice: Choice) -> i16 {
    let mask = i16::from_ne_bytes(choice.mask_u16().to_ne_bytes());
    if_false ^ (mask & (if_false ^ if_true))
}

/// Constant-time selection of fixed-size byte arrays directly into `out`.
///
/// Used directly in ML-KEM implicit rejection (`FIPS 203, Algorithm 18`) to choose between the
/// real shared secret `K'` and the rejection key `K_bar` without branching or creating an
/// intermediate stack copy of the selected secret.
#[inline]
pub fn ct_select_array_into<const N: usize>(
    if_false: &[u8; N],
    if_true: &[u8; N],
    choice: Choice,
    out: &mut [u8; N],
) {
    let mask = choice.mask_u8();
    for i in 0..N {
        out[i] = if_false[i] ^ (mask & (if_false[i] ^ if_true[i]));
    }
}

/// Constant-time selection of fixed-size byte arrays, returning the selected array.
///
/// Used directly in ML-KEM implicit rejection (`FIPS 203, Algorithm 18`) to choose between the
/// real shared secret `K'` and the rejection key `K_bar` without branching.
#[inline]
pub fn ct_select_array<const N: usize>(
    if_false: &[u8; N],
    if_true: &[u8; N],
    choice: Choice,
) -> [u8; N] {
    let mut out = [0u8; N];
    ct_select_array_into(if_false, if_true, choice, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_normalization_and_logic() {
        assert!(!Choice::from_u8_nonzero(0).into_bool());
        for v in 1..=u8::MAX {
            assert!(Choice::from_u8_nonzero(v).into_bool());
        }
        for lhs in [0, 1, 0x80, 0xff] {
            let a = Choice::from_u8_nonzero(lhs);
            let x = lhs != 0;
            assert_eq!(a.unwrap_u8(), u8::from(x));
            assert_eq!((!a).into_bool(), !x);
            assert_eq!(a.mask_u8(), if x { u8::MAX } else { 0 });
            assert_eq!(a.mask_u16(), if x { u16::MAX } else { 0 });
            for rhs in [0, 1, 0x80, 0xff] {
                let b = Choice::from_u8_nonzero(rhs);
                let y = rhs != 0;
                assert_eq!((a & b).into_bool(), x & y);
                assert_eq!((a | b).into_bool(), x | y);
                assert_eq!((a ^ b).into_bool(), x ^ y);
            }
        }
    }

    #[test]
    fn constant_time_slice_equality() {
        let a = [0x12u8, 0x34, 0x56, 0x78];
        let b = [0x12u8, 0x34, 0x56, 0x78];
        let c = [0x12u8, 0x34, 0x56, 0x79];
        let short = [0x12u8, 0x34];

        assert!(ct_eq_slice(&a, &b).into_bool());
        assert!(!ct_eq_slice(&a, &c).into_bool());
        assert!(!ct_eq_slice(&a, &short).into_bool());

        // Empty slices are equal; empty vs non-empty are not.
        assert_eq!(ct_eq_slice(&[], &[]).unwrap_u8(), Choice::TRUE.unwrap_u8());
        assert!(ct_eq_slice(&[], &[]).into_bool());
        assert!(!ct_eq_slice(&[], &[0]).into_bool());
        assert!(!ct_eq_slice(&[0], &[]).into_bool());
    }

    #[test]
    fn constant_time_u8_equality() {
        for v in 0..=u8::MAX {
            for w in 0..=u8::MAX {
                assert_eq!(ct_eq_u8(v, w).into_bool(), v == w);
            }
        }
    }

    #[test]
    fn constant_time_selection() {
        assert_eq!(ct_select_u8(0xAA, 0x55, Choice::FALSE), 0xAA);
        assert_eq!(ct_select_u8(0xAA, 0x55, Choice::TRUE), 0x55);
        assert_eq!(ct_select_u16(0x1234, 0xABCD, Choice::FALSE), 0x1234);
        assert_eq!(ct_select_u16(0x1234, 0xABCD, Choice::TRUE), 0xABCD);
        assert_eq!(ct_select_i16(-1234, 3328, Choice::FALSE), -1234);
        assert_eq!(ct_select_i16(-1234, 3328, Choice::TRUE), 3328);
        assert_eq!(ct_select_i16(i16::MIN, i16::MAX, Choice::FALSE), i16::MIN);
        assert_eq!(ct_select_i16(i16::MIN, i16::MAX, Choice::TRUE), i16::MAX);
        assert_eq!(ct_select_i16(i16::MAX, i16::MIN, Choice::FALSE), i16::MAX);
        assert_eq!(ct_select_i16(i16::MAX, i16::MIN, Choice::TRUE), i16::MIN);
        assert_eq!(ct_select_i16(0, -1, Choice::FALSE), 0);
        assert_eq!(ct_select_i16(0, -1, Choice::TRUE), -1);

        let k_bar = [0x11u8; 32];
        let k_prime = [0x99u8; 32];
        assert_eq!(ct_select_array(&k_bar, &k_prime, Choice::FALSE), k_bar);
        assert_eq!(ct_select_array(&k_bar, &k_prime, Choice::TRUE), k_prime);
    }
}
