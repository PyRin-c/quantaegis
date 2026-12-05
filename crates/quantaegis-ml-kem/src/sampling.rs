//! Sampling algorithms for ML-KEM: `SampleNTT` (Algorithm 7) and `SamplePolyCBD_eta` (Algorithm 8).

use quantaegis_sha3::{Shake128, Shake256};

use crate::field::sub_mod;
use crate::params::{N, Q, SEED_LEN};
use crate::poly::Poly;

/// `SampleNTT(XOF(rho, j, i))` (FIPS 203, Algorithm 7).
///
/// Rejection-samples a uniformly random polynomial in the NTT domain `T_q` from the
/// `SHAKE128(rho || b0 || b1)` byte stream. Because `rho` is public (part of `ek`),
/// rejection branching does not touch secret data.
pub(crate) fn sample_ntt(rho: &[u8; SEED_LEN], b0: u8, b1: u8) -> Poly {
    let suffix = [b0, b1];
    let mut reader = Shake128::xof_reader_from_chunks(&[rho, &suffix]);

    let mut a_hat = Poly::zero();
    let mut j: usize = 0;
    // Squeeze one full SHAKE128 rate block (168 = 56 * 3 bytes) at a time to eliminate per-3B calls.
    let mut block = [0u8; 168];

    while j < N {
        reader.squeeze(&mut block);
        for chunk in block.as_chunks::<3>().0 {
            let d1 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
            let d2 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);

            if d1 < Q {
                a_hat.coeffs[j] = d1;
                j += 1;
                if j == N {
                    break;
                }
            }
            if d2 < Q {
                a_hat.coeffs[j] = d2;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }

    a_hat
}

/// `PRF_eta(s, b) = SHAKE256(s || b, 64 * eta)` (FIPS 203, Section 4.1) followed by
/// `SamplePolyCBD_eta` (FIPS 203, Algorithm 8).
///
/// Constant-time with respect to the secret seed `s`: uses only bitwise operations and
/// branchless `sub_mod`.
pub(crate) fn sample_poly_cbd<const ETA: usize>(seed: &[u8; SEED_LEN], domain_counter: u8) -> Poly {
    let counter_byte = [domain_counter];

    match ETA {
        2 => {
            let mut bytes = [0u8; 128];
            Shake256::xof_chunks(&[seed, &counter_byte], &mut bytes);
            let poly = cbd_eta2(&bytes);
            quantaegis_core::Zeroize::zeroize(&mut bytes);
            poly
        }
        3 => {
            let mut bytes = [0u8; 192];
            Shake256::xof_chunks(&[seed, &counter_byte], &mut bytes);
            let poly = cbd_eta3(&bytes);
            quantaegis_core::Zeroize::zeroize(&mut bytes);
            poly
        }
        _ => {
            debug_assert!(false, "FIPS 203 only defines eta in {{2, 3}}");
            Poly::zero()
        }
    }
}

/// `SamplePolyCBD_2(B)` (FIPS 203, Algorithm 8, `eta = 2`): 128 bytes -> 256 coefficients in `{-2..=2} mod q`.
fn cbd_eta2(bytes: &[u8; 128]) -> Poly {
    let mut poly = Poly::zero();
    for (i, &b) in bytes.iter().enumerate() {
        // Each byte holds 2 coefficients (4 bits each: 2 bits for x, 2 bits for y)
        let x0 = u16::from((b & 1) + ((b >> 1) & 1));
        let y0 = u16::from(((b >> 2) & 1) + ((b >> 3) & 1));
        poly.coeffs[2 * i] = sub_mod(x0, y0);

        let x1 = u16::from(((b >> 4) & 1) + ((b >> 5) & 1));
        let y1 = u16::from(((b >> 6) & 1) + ((b >> 7) & 1));
        poly.coeffs[2 * i + 1] = sub_mod(x1, y1);
    }
    poly
}

/// `SamplePolyCBD_3(B)` (FIPS 203, Algorithm 8, `eta = 3`): 192 bytes -> 256 coefficients in `{-3..=3} mod q`.
fn cbd_eta3(bytes: &[u8; 192]) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..64 {
        // Each 3-byte chunk (24 bits) holds 4 coefficients (6 bits each: 3 bits for x, 3 bits for y)
        let word = u32::from(bytes[3 * i])
            | (u32::from(bytes[3 * i + 1]) << 8)
            | (u32::from(bytes[3 * i + 2]) << 16);

        // Sum every 3-bit group in parallel:
        let d = (word & 0x0024_9249) + ((word >> 1) & 0x0024_9249) + ((word >> 2) & 0x0024_9249);

        for j in 0..4 {
            let x = ((d >> (6 * j)) & 0x07) as u16;
            let y = ((d >> (6 * j + 3)) & 0x07) as u16;
            poly.coeffs[4 * i + j] = sub_mod(x, y);
        }
    }
    poly
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// Literal bit-by-bit FIPS 203 Algorithm 8 reference for testing.
    fn ref_cbd(bytes: &[u8], eta: usize) -> Poly {
        let bit = |idx: usize| -> u16 { u16::from((bytes[idx / 8] >> (idx % 8)) & 1) };
        let mut poly = Poly::zero();
        for (i, coeff) in poly.coeffs.iter_mut().enumerate() {
            let mut x = 0u16;
            let mut y = 0u16;
            for j in 0..eta {
                x += bit(2 * i * eta + j);
                y += bit(2 * i * eta + eta + j);
            }
            *coeff = sub_mod(x, y);
        }
        poly
    }

    #[test]
    fn cbd_eta2_and_eta3_match_bit_reference() {
        let mut b2 = [0u8; 128];
        for (i, slot) in b2.iter_mut().enumerate() {
            *slot = ((i * 37 + 11) & 0xFF) as u8;
        }
        assert_eq!(cbd_eta2(&b2), ref_cbd(&b2, 2));

        let mut b3 = [0u8; 192];
        for (i, slot) in b3.iter_mut().enumerate() {
            *slot = ((i * 53 + 29) & 0xFF) as u8;
        }
        assert_eq!(cbd_eta3(&b3), ref_cbd(&b3, 3));
    }

    #[test]
    fn sample_ntt_produces_in_range_coefficients() {
        let rho = [0x42u8; 32];
        let poly = sample_ntt(&rho, 0, 1);
        for &c in &poly.coeffs {
            assert!(c < Q);
        }
    }
}
