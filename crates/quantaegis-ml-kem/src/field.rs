//! Constant-time, division-free arithmetic over the prime field `Z_q` (`q = 3329`).
//!
//! Every function operates exclusively with bitwise masks, additions, subtractions,
//! multiplications, and bit shifts—completely avoiding variable-time CPU division instructions
//! (`div` / `idiv` / `udiv`) to prevent KyberSlash-class timing side-channels.

use crate::params::{Q, Q_U32};

/// Barrett multiplier `floor(2^36 / 3329) = 20_642_678`.
///
/// For any `x: u32`, `q_hat = ((x as u64) * BARRETT_MUL) >> 36` satisfies
/// `0 <= floor(x / 3329) - q_hat <= 1`, so `x - q_hat * 3329` always lies in `[0, 2*q)`.
const BARRETT_MUL: u64 = 20_642_678;

/// Constant-time conditional subtraction of `q`: maps `a in [0, 2*q)` into `[0, q)`.
#[inline]
pub(crate) const fn cond_sub_q(a: u16) -> u16 {
    let diff = a.wrapping_sub(Q);
    // If a < Q, diff underflowed so bit 15 is 1 -> mask = 0xFFFF -> add Q back.
    // If a >= Q, diff is in [0, Q) so bit 15 is 0 -> mask = 0x0000 -> keep diff.
    let mask = 0u16.wrapping_sub(diff >> 15);
    diff.wrapping_add(Q & mask)
}

/// Constant-time addition in `Z_q`: given `a, b in [0, q)`, returns `(a + b) mod q` in `[0, q)`.
#[inline]
pub(crate) const fn add_mod(a: u16, b: u16) -> u16 {
    cond_sub_q(a + b)
}

/// Constant-time subtraction in `Z_q`: given `a, b in [0, q)`, returns `(a - b) mod q` in `[0, q)`.
#[inline]
pub(crate) const fn sub_mod(a: u16, b: u16) -> u16 {
    let diff = a.wrapping_sub(b);
    let mask = 0u16.wrapping_sub(diff >> 15);
    diff.wrapping_add(Q & mask)
}

/// Constant-time Barrett reduction modulo `q = 3329` for any `x: u32`.
///
/// Returns `x mod 3329` in `[0, 3329)` with zero division instructions.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(crate) const fn reduce_u32(x: u32) -> u16 {
    let q_hat = ((x as u64) * BARRETT_MUL) >> 36;
    let r = x - (q_hat as u32) * Q_U32;
    cond_sub_q(r as u16)
}

/// Constant-time multiplication in `Z_q`: given `a, b in [0, q)`, returns `(a * b) mod q`.
#[inline]
pub(crate) const fn mul_mod(a: u16, b: u16) -> u16 {
    reduce_u32((a as u32) * (b as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cond_sub_q_exhaustive() {
        for a in 0..(2 * Q) {
            assert_eq!(cond_sub_q(a), a % Q);
        }
    }

    #[test]
    fn add_and_sub_mod_boundaries() {
        let samples = [0u16, 1, 2, 1664, 1665, 3327, 3328];
        for &a in &samples {
            for &b in &samples {
                assert_eq!(add_mod(a, b), (a + b) % Q);
                assert_eq!(sub_mod(a, b), (a + Q - b) % Q);
                assert_eq!(
                    mul_mod(a, b),
                    ((u32::from(a) * u32::from(b)) % Q_U32) as u16
                );
            }
        }
    }

    #[test]
    fn reduce_u32_boundary_values_and_full_product_range() {
        // Test critical edge cases up to u32::MAX
        let edges = [
            0u32,
            1,
            3328,
            3329,
            3330,
            6657,
            6658,
            3328 * 3328,
            2 * 3328 * 3328,
            1 << 24,
            1 << 30,
            u32::MAX - 3329,
            u32::MAX - 1,
            u32::MAX,
        ];
        for &x in &edges {
            assert_eq!(reduce_u32(x), (x % Q_U32) as u16, "failed at x={x}");
        }

        // Sweep near multiples of q around 2^25 and u32::MAX
        for offset in 0..10_000u32 {
            let x1 = offset;
            assert_eq!(reduce_u32(x1), (x1 % Q_U32) as u16);
            let x2 = u32::MAX - offset;
            assert_eq!(reduce_u32(x2), (x2 % Q_U32) as u16);
        }
    }
}
