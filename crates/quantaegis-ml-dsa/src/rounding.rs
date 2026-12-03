//! FIPS 204 rounding, decomposition, and hint routines (Algorithms 35–40).
//!
//! All operations are completely division-free and branchless for secret-bearing paths
//! (`Power2Round`, `Decompose`, `HighBits`, `LowBits`, `MakeHint`).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use crate::field::add_mod;
use crate::params::{D, GAMMA2_44, GAMMA2_65_87, Q};

/// FIPS 204 Algorithm 35: `Power2Round(r)`.
///
/// Decomposes canonical `r` in `[0, q - 1]` into `(r1, r0)` such that
/// `r == r1 * 2^13 + r0 (mod q)` with `r0 in (-4096, 4096]` and `r1 in [0, 1023]`.
#[inline]
pub(crate) const fn power2round(r: u32) -> (u32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    let r0 = (r as i32) - ((r1 << D) as i32);
    (r1, r0)
}

/// FIPS 204 Algorithm 36: `Decompose(r)` for `gamma2 = (q - 1) / 88 = 95_232` (ML-DSA-44).
///
/// Division-free and branchless; exhaustively verified over all `r` in `[0, q - 1]`.
#[inline]
const fn decompose_95232(r: u32) -> (u32, i32) {
    let a1 = (r + 127) >> 7;
    let mut r1 = ((a1 * 11_275 + (1 << 23)) >> 24) as i32;
    // Wrap r1 == 44 -> 0 branchlessly: (43 - r1) >> 31 is -1 iff r1 >= 44, else 0.
    r1 ^= ((43 - r1) >> 31) & r1;
    let mut r0 = (r as i32) - r1 * ((2 * GAMMA2_44) as i32);
    // If r0 > (q - 1) / 2, subtract q (handles the wrap-around region near q - 1).
    r0 -= ((((Q - 1) / 2) as i32 - r0) >> 31) & (Q as i32);
    (r1 as u32, r0)
}

/// FIPS 204 Algorithm 36: `Decompose(r)` for `gamma2 = (q - 1) / 32 = 261_888` (ML-DSA-65 / 87).
///
/// Division-free and branchless; exhaustively verified over all `r` in `[0, q - 1]`.
#[inline]
const fn decompose_261888(r: u32) -> (u32, i32) {
    let a1 = (r + 127) >> 7;
    let r1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
    let mut r0 = (r as i32) - ((r1 * (2 * GAMMA2_65_87)) as i32);
    r0 -= ((((Q - 1) / 2) as i32 - r0) >> 31) & (Q as i32);
    (r1, r0)
}

/// FIPS 204 Algorithm 36: `Decompose(r)` dispatched at compile time on `GAMMA2`.
#[inline]
pub(crate) const fn decompose<const GAMMA2: u32>(r: u32) -> (u32, i32) {
    if GAMMA2 == GAMMA2_44 {
        decompose_95232(r)
    } else {
        decompose_261888(r)
    }
}

/// FIPS 204 Algorithm 37: `HighBits(r)`.
#[inline]
pub(crate) const fn high_bits<const GAMMA2: u32>(r: u32) -> u32 {
    decompose::<GAMMA2>(r).0
}

/// FIPS 204 Algorithm 38: `LowBits(r)`.
#[inline]
pub(crate) const fn low_bits<const GAMMA2: u32>(r: u32) -> i32 {
    decompose::<GAMMA2>(r).1
}

/// FIPS 204 Algorithm 39: `MakeHint(z, r)` (constant-time).
///
/// Returns `1` if `HighBits(r) != HighBits((r + z) mod q)`, else `0`.
#[inline]
pub(crate) const fn make_hint<const GAMMA2: u32>(z: u32, r: u32) -> u8 {
    let r1 = high_bits::<GAMMA2>(r);
    let v1 = high_bits::<GAMMA2>(add_mod(r, z));
    let diff = r1 ^ v1;
    // Non-zero -> 1, zero -> 0 without branching.
    (((diff | diff.wrapping_neg()) >> 31) & 1) as u8
}

/// FIPS 204 Algorithm 40: `UseHint(h, r)`.
///
/// Public verification routine (inputs are public signature & verification key components).
#[inline]
pub(crate) const fn use_hint<const GAMMA2: u32>(h: u8, r: u32) -> u32 {
    let m = if GAMMA2 == GAMMA2_44 { 44u32 } else { 16u32 };
    let (r1, r0) = decompose::<GAMMA2>(r);
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        if r1 == m - 1 { 0 } else { r1 + 1 }
    } else if r1 == 0 {
        m - 1
    } else {
        r1 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decompose_ref(r: u32, gamma2: u32) -> (u32, i32) {
        let alpha = 2 * gamma2;
        let rem = r % alpha;
        let r0 = if rem > gamma2 {
            (rem as i32) - (alpha as i32)
        } else {
            rem as i32
        };
        if (r as i32) - r0 == (Q - 1) as i32 {
            (0, r0 - 1)
        } else {
            ((((r as i32) - r0) / (alpha as i32)) as u32, r0)
        }
    }

    #[test]
    fn power2round_exhaustive_sample_and_boundaries() {
        for r in (0..Q)
            .step_by(97)
            .chain([0, 1, 4095, 4096, 4097, 8191, 8192, Q - 2, Q - 1])
        {
            let (r1, r0) = power2round(r);
            assert!(r1 < 1024);
            assert!(r0 > -4096 && r0 <= 4096);
            let reconstructed =
                (i64::from(r1) * (1i64 << D) + i64::from(r0)).rem_euclid(i64::from(Q));
            assert_eq!(reconstructed, i64::from(r), "failed at r={r}");
        }
    }

    #[test]
    fn decompose_matches_fips_204_exhaustively_for_all_q() {
        for r in 0..Q {
            let got44 = decompose::<GAMMA2_44>(r);
            let exp44 = decompose_ref(r, GAMMA2_44);
            assert_eq!(got44, exp44, "ML-DSA-44 mismatch at r={r}");

            let got65 = decompose::<GAMMA2_65_87>(r);
            let exp65 = decompose_ref(r, GAMMA2_65_87);
            assert_eq!(got65, exp65, "ML-DSA-65/87 mismatch at r={r}");
        }
    }

    #[test]
    fn make_hint_and_use_hint_consistency() {
        for &r in &[
            0u32,
            95_231,
            95_232,
            95_233,
            261_888,
            261_889,
            8_118_528,
            8_118_529,
            Q - 1,
        ] {
            for &delta in &[-50_000i32, -1, 0, 1, 50_000] {
                let z = crate::field::from_signed_small(delta);
                let h44 = make_hint::<GAMMA2_44>(z, r);
                assert_eq!(
                    use_hint::<GAMMA2_44>(h44, r),
                    high_bits::<GAMMA2_44>(add_mod(r, z))
                );

                let h65 = make_hint::<GAMMA2_65_87>(z, r);
                assert_eq!(
                    use_hint::<GAMMA2_65_87>(h65, r),
                    high_bits::<GAMMA2_65_87>(add_mod(r, z))
                );
            }
        }
    }
}
