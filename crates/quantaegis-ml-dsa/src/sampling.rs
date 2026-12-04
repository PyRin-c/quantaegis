//! FIPS 204 sampling routines (Algorithms 29–34):
//! `SampleInBall`, `RejNTTPoly` (`ExpandA`), `RejBoundedPoly` (`ExpandS`), `ExpandMask`.

use quantaegis_core::Zeroize;
use quantaegis_sha3::{Shake128, Shake256};

use crate::field::sub_mod;
use crate::packing::{unpack_z, z_poly_len};
use crate::params::{GAMMA1_44, N, Q};
use crate::poly::Poly;

/// FIPS 204 Algorithm 29: `SampleInBall(rho)`.
///
/// Samples a challenge polynomial `c` in `R_q` with exactly `TAU` coefficients in `{-1, +1}`
/// (encoded as `{Q - 1, 1}`) and all remaining coefficients equal to `0`.
pub(crate) fn sample_in_ball<const TAU: usize>(c_tilde: &[u8]) -> Poly {
    let mut shake = Shake256::new();
    shake.update(c_tilde);
    let mut xof = shake.finalize_xof();

    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = Poly::zero();
    let mut buf = [0u8; 1];
    for i in (N - TAU)..N {
        let j = loop {
            xof.squeeze(&mut buf);
            let candidate = usize::from(buf[0]);
            if candidate <= i {
                break candidate;
            }
        };
        c.coeffs[i] = c.coeffs[j];
        // sign bit 1 => -1 (Q - 1), sign bit 0 => +1 (1).
        c.coeffs[j] = if (signs & 1) != 0 { Q - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

/// FIPS 204 Algorithm 30 / 32: `RejNTTPoly(rho || s || r)` for matrix entry `A_hat[r][s]`.
///
/// Note byte order specified by FIPS 204 Algorithm 32 (`ExpandA`):
/// `rho` (32 bytes) || `col_s` (1 byte) || `row_r` (1 byte).
pub(crate) fn rej_ntt_poly(rho: &[u8; 32], col_s: u8, row_r: u8) -> Poly {
    let mut shake = Shake128::new();
    shake.update(rho);
    shake.update(&[col_s, row_r]);
    let mut xof = shake.finalize_xof();

    let mut poly = Poly::zero();
    let mut block = [0u8; 168]; // One SHAKE128 rate block at a time for efficiency
    let mut j = 0usize;
    while j < N {
        xof.squeeze(&mut block);
        for chunk in block.as_chunks::<3>().0 {
            let z = u32::from(chunk[0])
                | (u32::from(chunk[1]) << 8)
                | (u32::from(chunk[2] & 0x7F) << 16);
            if z < Q {
                poly.coeffs[j] = z;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
    poly
}

/// FIPS 204 Algorithm 15 `CoeffFromHalfByte(b)` for `eta = 2` (division-free).
///
/// For `b < 15`, computes `2 - (b mod 5)` in canonical `Z_q` without division.
#[inline]
const fn coeff_from_half_byte_eta2(b: u32) -> Option<u32> {
    if b < 15 {
        // b / 5 == (205 * b) >> 10 is exact for all b in 0..=14.
        let q5 = (205 * b) >> 10;
        let rem = b - 5 * q5;
        Some(sub_mod(2, rem))
    } else {
        None
    }
}

/// FIPS 204 Algorithm 15 `CoeffFromHalfByte(b)` for `eta = 4`.
#[inline]
const fn coeff_from_half_byte_eta4(b: u32) -> Option<u32> {
    if b < 9 { Some(sub_mod(4, b)) } else { None }
}

/// FIPS 204 Algorithm 31 / 33: `RejBoundedPoly(rho_prime || IntegerToBytes(nonce, 2))`.
pub(crate) fn rej_bounded_poly<const ETA: u32>(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut shake = Shake256::new();
    shake.update(rho_prime);
    shake.update(&nonce.to_le_bytes());
    let mut xof = shake.finalize_xof();

    let mut poly = Poly::zero();
    let mut block = [0u8; 136]; // One SHAKE256 rate block
    let mut j = 0usize;
    while j < N {
        xof.squeeze(&mut block);
        for &byte in &block {
            let z0 = u32::from(byte & 0x0F);
            let z1 = u32::from(byte >> 4);
            let c0 = if ETA == 2 {
                coeff_from_half_byte_eta2(z0)
            } else {
                coeff_from_half_byte_eta4(z0)
            };
            if let Some(v) = c0 {
                poly.coeffs[j] = v;
                j += 1;
                if j == N {
                    break;
                }
            }
            let c1 = if ETA == 2 {
                coeff_from_half_byte_eta2(z1)
            } else {
                coeff_from_half_byte_eta4(z1)
            };
            if let Some(v) = c1 {
                poly.coeffs[j] = v;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
    block.zeroize();
    poly
}

/// FIPS 204 Algorithm 34: One polynomial of `ExpandMask(rho_pp, nonce)`.
pub(crate) fn expand_mask_poly<const GAMMA1: u32>(rho_pp: &[u8; 64], nonce: u16) -> Poly {
    let mut shake = Shake256::new();
    shake.update(rho_pp);
    shake.update(&nonce.to_le_bytes());

    let mut buf = [0u8; 640]; // max(576, 640)
    let len = z_poly_len::<GAMMA1>();
    debug_assert!(len <= buf.len());
    shake.finalize_xof().squeeze(&mut buf[..len]);
    let poly = unpack_z::<GAMMA1>(&buf[..len]);
    buf.zeroize();
    poly
}

/// Helper to check whether `GAMMA1` is the ML-DSA-44 value (keeps constant visible).
#[allow(dead_code)]
const _GAMMA1_CHECK: u32 = GAMMA1_44;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::abs_centered;

    #[test]
    fn sample_in_ball_exact_weight_and_values() {
        let seed = [0x42u8; 32];
        let c = sample_in_ball::<39>(&seed);
        let mut nonzero = 0usize;
        for &coeff in &c.coeffs {
            assert!(coeff == 0 || coeff == 1 || coeff == Q - 1);
            if coeff != 0 {
                nonzero += 1;
            }
        }
        assert_eq!(nonzero, 39);
    }

    #[test]
    fn coeff_from_half_byte_eta2_matches_exact_mod_5() {
        for b in 0..16u32 {
            let got = coeff_from_half_byte_eta2(b);
            if b < 15 {
                let exp = sub_mod(2, b % 5);
                assert_eq!(got, Some(exp));
            } else {
                assert_eq!(got, None);
            }
        }
    }

    #[test]
    fn rej_bounded_poly_respects_eta_bounds() {
        let rho_p = [0x11u8; 64];
        let p2 = rej_bounded_poly::<2>(&rho_p, 0);
        assert!(p2.coeffs.iter().all(|&c| abs_centered(c) <= 2));

        let p4 = rej_bounded_poly::<4>(&rho_p, 1);
        assert!(p4.coeffs.iter().all(|&c| abs_centered(c) <= 4));
    }
}
