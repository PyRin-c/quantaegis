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

/// `q` as a signed 32-bit integer (`8_380_417`).
pub(crate) const Q_I32: i32 = Q as i32;

/// Montgomery inverse `q^{-1} mod 2^32 = 58_728_449` (`q * QINV == 1 mod 2^32`).
const QINV: i32 = 58_728_449;

/// Montgomery factor `R = 2^32 mod q = 4_193_792`.
pub(crate) const MONT_R: u32 = ((1u64 << 32) % (Q as u64)) as u32;

/// Compile-time proof that `Q * QINV == 1 (mod 2^32)`.
const _: () = {
    assert!(Q_I32.wrapping_mul(QINV) == 1);
};

/// `(q - 1) / 2 = 4_190_208`.
pub(crate) const HALF_Q: u32 = (Q - 1) / 2;

/// Barrett reciprocal `M = floor(2^64 / q)` for division-free 64-bit reduction over all `u64`.
#[cfg(test)]
const BARRETT_M64: u64 = ((1u128 << 64) / (Q as u128)) as u64;

/// 64-bit Barrett reciprocal `M52 = floor(2^52 / q) = 537_395_648` for division-free,
/// `u128`-free reduction of accumulated products `x <= 8 * (q - 1)^2`.
///
/// Proof that `0 <= x - q_est * q < 2 * q` for every `0 <= x <= 8 * (q - 1)^2`:
/// Writing `x = 2^20 * h + l` (`l < 2^20`, `h <= floor(8 * (q - 1)^2 / 2^20) = 535_822_848`)
/// and `2^52 = M52 * q + r_m` (`r_m = 3_145_280 < q`),
/// `q_est = floor((h * M52) / 2^32) <= floor(x / q)` and
/// `x - q_est * q < 2^20 + q + (h * r_m) / 2^32 < 1_048_576 + 8_380_417 + 392_393 = 9_821_386 < 2 * q`.
const BARRETT_M52: u64 = (1u64 << 52) / (Q as u64);

/// Compile-time check of the Barrett proof constants (`h_max`, `r_m`, and `rem < 2 * q`).
const _: () = {
    let q64 = Q as u64;
    let h_max = (8 * (q64 - 1) * (q64 - 1)) >> 20;
    let r_m = (1u64 << 52) % q64;
    assert!(h_max == 535_822_848);
    assert!(r_m == 3_145_280);
    assert!((1u64 << 20) + q64 + ((h_max * r_m) >> 32) + 1 < 2 * q64);
};

/// Branchless conditional addition of `Q`: maps signed `a` in `(-Q, Q)` into canonical `[0, Q - 1]`.
#[inline]
pub(crate) const fn cadd_q(a: i32) -> u32 {
    a.wrapping_add((a >> 31) & Q_I32) as u32
}

/// Constant-time Montgomery reduction `a * 2^{-32} mod q` (FIPS 204 / Dilithium).
///
/// For any `a` in the half-open interval `[-2^31 * q, 2^31 * q)`, returns `r` in the open
/// interval `(-q, q)` congruent to `a * 2^{-32} (mod q)` with zero divisions and zero branches.
/// (At the excluded upper endpoint `+2^31 * q`, `t = -2^31` produces `+q`.)
#[inline]
pub(crate) const fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q_I32 as i64)) >> 32) as i32
}

/// Constant-time signed reduction modulo `q` (Dilithium `reduce32`).
///
/// Maps any `a` in `[i32::MIN, i32::MAX - (1 << 22)]` (`[-2^31, 2^31 - 2^22 - 1]`) without
/// overflowing `a + (1 << 22)` to `r` in `[-6_283_009, 6_283_008]` (strictly inside `(-q, q)`)
/// congruent to `a (mod q)`. For `|a| <= 16 * q`, strictly `|r| <= 4_325_360 < 0.52 * q`.
#[inline]
pub(crate) const fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q_I32
}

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

/// Division-free, `u128`-free constant-time Barrett reduction `x mod Q` for `x <= 8 * (Q - 1)^2`.
///
/// Covers single products (`a * b`) and up to 8-term row accumulations (`L <= 7` in ML-DSA-87)
/// using only native 64-bit multiplication.
#[inline]
pub(crate) const fn reduce_u64_accum(x: u64) -> u32 {
    let q_est = ((x >> 20).wrapping_mul(BARRETT_M52)) >> 32;
    let rem = x.wrapping_sub(q_est.wrapping_mul(Q as u64)) as u32;
    cond_sub_q(rem)
}

/// Division-free constant-time Barrett reduction `x mod Q` valid for ALL `x: u64`.
#[cfg(test)]
#[inline]
pub(crate) const fn reduce_u64(x: u64) -> u32 {
    let q_est = (((x as u128) * (BARRETT_M64 as u128)) >> 64) as u64;
    let rem = x.wrapping_sub(q_est.wrapping_mul(Q as u64)) as u32;
    cond_sub_q(rem)
}

/// Constant-time modular multiplication `(a * b) mod Q` for `a, b < Q`.
#[inline]
pub(crate) const fn mul_mod(a: u32, b: u32) -> u32 {
    reduce_u64_accum((a as u64) * (b as u64))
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

    #[test]
    fn montgomery_reduce32_and_barrett52_boundaries() {
        let q64 = u64::from(Q);
        let max_acc = 8 * (q64 - 1) * (q64 - 1);
        for &x in &[
            0u64,
            1,
            q64 - 1,
            q64,
            q64 + 1,
            (q64 - 1) * (q64 - 1),
            5 * (q64 - 1) * (q64 - 1),
            7 * (q64 - 1) * (q64 - 1),
            max_acc - 1,
            max_acc,
        ] {
            assert_eq!(reduce_u64_accum(x), (x % q64) as u32, "failed at x={x}");
        }

        let max_safe_red32 = i32::MAX - (1 << 22);
        for &a in &[
            i32::MIN,
            i32::MIN + 1,
            -255 * (1 << 23) - (1 << 22),
            -16 * Q_I32,
            -16 * Q_I32 + 1,
            -Q_I32,
            -Q_I32 + 1,
            -1,
            0,
            1,
            Q_I32 - 1,
            Q_I32,
            16 * Q_I32 - 1,
            16 * Q_I32,
            max_safe_red32 - 1,
            max_safe_red32,
        ] {
            let r = reduce32(a);
            assert!(
                r > -Q_I32 && r < Q_I32,
                "reduce32 out of range at a={a}: r={r}"
            );
            assert_eq!(cadd_q(r), a.rem_euclid(Q_I32) as u32);
        }

        // Exact Montgomery half-open domain [-2^31 * q, 2^31 * q) endpoints and extremal t values.
        let mont_lo = -(1i64 << 31) * i64::from(Q_I32);
        let mont_hi = (1i64 << 31) * i64::from(Q_I32);
        // Smallest a >= mont_lo with t == 2^31 - 1 (produces extremal negative output -q + 1).
        let target_mod = (((1u64 << 31) - 1) * u64::from(Q)) & 0xFFFF_FFFF;
        let offset = (target_mod.wrapping_sub(mont_lo as u64)) & 0xFFFF_FFFF;
        let mont_min_neg = mont_lo + (offset as i64);
        // Largest a < mont_hi with t == -2^31 (produces extremal positive output +q - 1).
        let mont_max_pos = mont_hi - (1i64 << 32);

        for &a in &[
            mont_lo,
            mont_lo + 1,
            mont_min_neg,
            mont_max_pos,
            mont_hi - 1,
        ] {
            let r = montgomery_reduce(a);
            assert!(
                r > -Q_I32 && r < Q_I32,
                "montgomery_reduce out of (-q,q) at a={a}: r={r}"
            );
            // Verify congruence: r * 2^32 == a (mod q)
            let lhs = (i128::from(r) << 32).rem_euclid(i128::from(Q_I32));
            let rhs = i128::from(a).rem_euclid(i128::from(Q_I32));
            assert_eq!(lhs, rhs, "montgomery_reduce congruence mismatch at a={a}");
        }
        assert_eq!(montgomery_reduce(mont_max_pos), Q_I32 - 1);
        assert_eq!(montgomery_reduce(mont_min_neg), -(Q_I32 - 1));
        assert_eq!(montgomery_reduce(mont_hi), Q_I32);

        for &a in &[0u32, 1, 1753, HALF_Q, Q - 2, Q - 1] {
            for &b in &[0u32, 1, 1753, HALF_Q, Q - 2, Q - 1] {
                let b_mont = centered(mul_mod(b, MONT_R));
                let prod = montgomery_reduce(i64::from(a) * i64::from(b_mont));
                assert!(prod > -Q_I32 && prod < Q_I32);
                assert_eq!(cadd_q(prod), mul_mod(a, b));
            }
        }
    }
}
