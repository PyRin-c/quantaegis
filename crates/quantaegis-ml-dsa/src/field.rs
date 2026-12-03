//! Constant-time, division-free modular arithmetic over `Z_q` (`q = 8_380_417`).
//!
//! All field elements are represented canonically as `u32` in `[0, Q - 1]`.
//! No `%` or `/` operators are used in runtime execution paths so compiled release binaries
//! contain zero hardware division instructions.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use crate::params::Q;

/// `(q - 1) / 2 = 4_190_208`.
pub(crate) const HALF_Q: u32 = (Q - 1) / 2;

/// Barrett reciprocal `M = floor(2^64 / q)` for division-free 64-bit reduction.
///
/// For every `x: u64`, letting `q_est = floor(x * M / 2^64)`, the residual
/// `r = x - q_est * q` satisfies `0 <= r < 2q`, requiring only a single branchless
/// conditional subtraction of `Q`.
const BARRETT_M64: u64 = ((1u128 << 64) / (Q as u128)) as u64;

/// Branchless conditional subtraction: returns `x - Q` if `x >= Q`, else `x`.
///
/// Requires `x < 2 * Q`.
#[inline]
pub(crate) const fn cond_sub_q(x: u32) -> u32 {
    let (diff, borrow) = x.overflowing_sub(Q);
    let mask = (borrow as u32).wrapping_sub(1); // 0xFFFF_FFFF if x >= Q, else 0
    (x & !mask) | (diff & mask)
}

/// Constant-time modular addition `(a + b) mod Q` for `a, b < Q`.
#[inline]
pub(crate) const fn add_mod(a: u32, b: u32) -> u32 {
    cond_sub_q(a + b)
}

/// Constant-time modular subtraction `(a - b) mod Q` for `a, b < Q`.
#[inline]
pub(crate) const fn sub_mod(a: u32, b: u32) -> u32 {
    let (diff, borrow) = a.overflowing_sub(b);
    let mask = 0u32.wrapping_sub(borrow as u32); // 0xFFFF_FFFF if a < b, else 0
    diff.wrapping_add(Q & mask)
}

/// Constant-time modular negation `(-a) mod Q` for `a < Q`.
#[inline]
pub(crate) const fn neg_mod(a: u32) -> u32 {
    sub_mod(0, a)
}

/// Division-free constant-time Barrett reduction `x mod Q` valid for ALL `x: u64`.
#[inline]
pub(crate) const fn reduce_u64(x: u64) -> u32 {
    let q_est = (((x as u128) * (BARRETT_M64 as u128)) >> 64) as u64;
    let rem = x.wrapping_sub(q_est.wrapping_mul(Q as u64)) as u32;
    cond_sub_q(rem)
}

/// Constant-time modular multiplication `(a * b) mod Q` for `a, b < Q`.
#[inline]
pub(crate) const fn mul_mod(a: u32, b: u32) -> u32 {
    reduce_u64((a as u64) * (b as u64))
}

/// Converts a small signed integer `v` in `(-Q, Q)` into canonical `[0, Q - 1]` without branching.
#[cfg(test)]
#[inline]
pub(crate) const fn from_signed_small(v: i32) -> u32 {
    let neg_mask = (v >> 31) as u32;
    let adjusted = (v as u32).wrapping_add(Q & neg_mask);
    cond_sub_q(adjusted)
}

/// Returns the centered representative `a mod+- Q` in `[-(Q-1)/2, (Q-1)/2]` without branching.
#[inline]
pub(crate) const fn centered(a: u32) -> i32 {
    let (_, is_neg) = HALF_Q.overflowing_sub(a);
    let mask = 0u32.wrapping_sub(is_neg as u32);
    a.wrapping_sub(Q & mask) as i32
}

/// Returns `|a mod+- Q|` in `[0, (Q-1)/2]` in constant time (no branches).
#[inline]
pub(crate) const fn abs_centered(a: u32) -> u32 {
    let (_, is_neg) = HALF_Q.overflowing_sub(a);
    let mask = 0u32.wrapping_sub(is_neg as u32);
    let neg_abs = Q.wrapping_sub(a);
    (a & !mask) | (neg_abs & mask)
}

/// Returns `|v|` for `v: i32` in constant time without branching (safe for `|v| < i32::MAX`).
#[inline]
pub(crate) const fn abs_i32_ct(v: i32) -> u32 {
    let sign = v >> 31;
    (v ^ sign).wrapping_sub(sign) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cond_sub_and_add_sub_neg_boundaries() {
        assert_eq!(cond_sub_q(0), 0);
        assert_eq!(cond_sub_q(Q - 1), Q - 1);
        assert_eq!(cond_sub_q(Q), 0);
        assert_eq!(cond_sub_q(2 * Q - 1), Q - 1);

        for &a in &[0u32, 1, 2, HALF_Q, HALF_Q + 1, Q - 2, Q - 1] {
            assert_eq!(neg_mod(a), (Q - a) % Q);
            for &b in &[0u32, 1, 2, HALF_Q, HALF_Q + 1, Q - 2, Q - 1] {
                assert_eq!(add_mod(a, b), (a + b) % Q);
                assert_eq!(sub_mod(a, b), (a + Q - b) % Q);
                assert_eq!(
                    mul_mod(a, b),
                    ((u64::from(a) * u64::from(b)) % u64::from(Q)) as u32
                );
            }
        }
    }

    #[test]
    fn reduce_u64_boundaries_and_full_product_range() {
        let q64 = u64::from(Q);
        let max_prod = (q64 - 1) * (q64 - 1);
        let probes = [
            0u64,
            1,
            q64 - 1,
            q64,
            q64 + 1,
            2 * q64 - 1,
            2 * q64,
            max_prod - 1,
            max_prod,
            max_prod + 1,
            u64::MAX - q64,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &x in &probes {
            assert_eq!(reduce_u64(x), (x % q64) as u32, "failed at x={x}");
        }

        for k in 0u64..1000 {
            let base = k * q64;
            for delta in [0u64, 1, 2, q64 - 2, q64 - 1] {
                let x = base + delta;
                assert_eq!(reduce_u64(x), (x % q64) as u32);
            }
        }
    }

    #[test]
    fn centered_and_signed_conversions() {
        assert_eq!(centered(0), 0);
        assert_eq!(abs_centered(0), 0);
        assert_eq!(centered(HALF_Q), HALF_Q as i32);
        assert_eq!(abs_centered(HALF_Q), HALF_Q);
        assert_eq!(centered(HALF_Q + 1), -(HALF_Q as i32));
        assert_eq!(abs_centered(HALF_Q + 1), HALF_Q);
        assert_eq!(centered(Q - 1), -1);
        assert_eq!(abs_centered(Q - 1), 1);

        for v in [-4096i32, -100, -1, 0, 1, 100, 4096] {
            let c = from_signed_small(v);
            assert!(c < Q);
            assert_eq!(centered(c), v);
            assert_eq!(abs_i32_ct(v), v.unsigned_abs());
        }
    }
}
