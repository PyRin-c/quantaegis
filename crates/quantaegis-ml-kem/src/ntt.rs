//! Number Theoretic Transform (`NTT`), inverse `NTT^-1`, and base-case multiplication
//! over `Z_3329[X] / (X^256 + 1)` as specified in NIST FIPS 203, Section 4.3 (Algorithms 9–12).

use crate::field::{add_mod, mul_mod, reduce_u32, sub_mod};
use crate::params::{N, Q_U32};
use crate::poly::{Poly, PolyVec};

/// Primitive 256th root of unity in `Z_3329`: `17^128 = -1 mod 3329`.
const ZETA: u16 = 17;

/// Modular inverse of 128 in `Z_3329`: `128 * 3303 = 1 mod 3329` (FIPS 203, Algorithm 10).
const INV_128: u16 = 3303;

/// Reverses the lower 7 bits of `x` (`BitRev_7(x)` in FIPS 203, Section 4.3).
const fn bitrev7(x: u8) -> u8 {
    x.reverse_bits() >> 1
}

/// Compile-time modular exponentiation `base^exp mod q`.
const fn pow_mod_q(mut base: u16, mut exp: u16) -> u16 {
    let mut acc: u16 = 1;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mul_mod(acc, base);
        }
        base = mul_mod(base, base);
        exp >>= 1;
    }
    acc
}

/// Precomputed twiddle factors `ZETAS[i] = zeta^{BitRev_7(i)} mod q` for `0 <= i < 128`
/// (FIPS 203, Appendix A).
const ZETAS: [u16; 128] = {
    let mut table = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        #[allow(clippy::cast_possible_truncation)]
        let exp = bitrev7(i as u8) as u16;
        table[i] = pow_mod_q(ZETA, exp);
        i += 1;
    }
    table
};

/// Precomputed base-case multiplication factors `GAMMAS[i] = zeta^{2 * BitRev_7(i) + 1} mod q`
/// for `0 <= i < 128` (FIPS 203, Algorithm 11 & Appendix A).
const GAMMAS: [u16; 128] = {
    let mut table = [0u16; 128];
    let mut i = 0usize;
    while i < 128 {
        #[allow(clippy::cast_possible_truncation)]
        let exp = 2 * (bitrev7(i as u8) as u16) + 1;
        table[i] = pow_mod_q(ZETA, exp);
        i += 1;
    }
    table
};

/// Forward Number Theoretic Transform `NTT(f)` (FIPS 203, Algorithm 9).
///
/// Transforms a polynomial `f in R_q` into its NTT representation `f_hat in T_q` in place.
pub(crate) fn ntt(f: &mut Poly) {
    let mut i: usize = 1;
    let mut len: usize = 128;

    while len >= 2 {
        let mut start: usize = 0;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..(start + len) {
                let t = mul_mod(zeta, f.coeffs[j + len]);
                f.coeffs[j + len] = sub_mod(f.coeffs[j], t);
                f.coeffs[j] = add_mod(f.coeffs[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse Number Theoretic Transform `NTT^-1(f_hat)` (FIPS 203, Algorithm 10).
///
/// Transforms an NTT-domain polynomial `f_hat in T_q` back to standard form `f in R_q` in place.
pub(crate) fn intt(f: &mut Poly) {
    let mut i: usize = 127;
    let mut len: usize = 2;

    while len <= 128 {
        let mut start: usize = 0;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..(start + len) {
                let t = f.coeffs[j];
                f.coeffs[j] = add_mod(t, f.coeffs[j + len]);
                let diff = sub_mod(f.coeffs[j + len], t);
                f.coeffs[j + len] = mul_mod(zeta, diff);
            }
            start += 2 * len;
        }
        len <<= 1;
    }

    for coeff in &mut f.coeffs {
        *coeff = mul_mod(*coeff, INV_128);
    }
}

/// Base-case degree-1 polynomial multiplication modulo `X^2 - gamma` (FIPS 203, Algorithm 12).
#[inline]
const fn base_case_multiply(a0: u16, a1: u16, b0: u16, b1: u16, gamma: u16) -> (u16, u16) {
    let a1_b1 = mul_mod(a1, b1);
    let c0 = reduce_u32((a0 as u32) * (b0 as u32) + (a1_b1 as u32) * (gamma as u32));
    let c1 = reduce_u32((a0 as u32) * (b1 as u32) + (a1 as u32) * (b0 as u32));
    (c0, c1)
}

/// Multiplication of two NTT-domain polynomials `MultiplyNTTs(f_hat, g_hat)` (FIPS 203, Algorithm 11).
#[cfg(test)]
pub(crate) fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = Poly::zero();
    multiply_ntts_acc(&mut h, f, g);
    h
}

/// Fused multiply-accumulate in the NTT domain `T_q`: `acc += MultiplyNTTs(f_hat, g_hat)`.
pub(crate) fn multiply_ntts_acc(acc: &mut Poly, f: &Poly, g: &Poly) {
    for (i, &gamma) in GAMMAS.iter().enumerate() {
        let (c0, c1) = base_case_multiply(
            f.coeffs[2 * i],
            f.coeffs[2 * i + 1],
            g.coeffs[2 * i],
            g.coeffs[2 * i + 1],
            gamma,
        );
        acc.coeffs[2 * i] = add_mod(acc.coeffs[2 * i], c0);
        acc.coeffs[2 * i + 1] = add_mod(acc.coeffs[2 * i + 1], c1);
    }
}

/// Computes the NTT-domain inner product `sum_{j=0..K} a[j] * b[j]` in `T_q`.
pub(crate) fn polyvec_dot_ntt<const K: usize>(a: &PolyVec<K>, b: &PolyVec<K>) -> Poly {
    let mut acc = Poly::zero();
    for j in 0..K {
        multiply_ntts_acc(&mut acc, &a.polys[j], &b.polys[j]);
    }
    acc
}

/// Applies forward `NTT` to every polynomial in a vector.
pub(crate) fn polyvec_ntt<const K: usize>(v: &mut PolyVec<K>) {
    for p in &mut v.polys {
        ntt(p);
    }
}

/// Applies inverse `NTT^-1` to every polynomial in a vector.
pub(crate) fn polyvec_intt<const K: usize>(v: &mut PolyVec<K>) {
    for p in &mut v.polys {
        intt(p);
    }
}

/// Constant check: `128 * 3303 == 1 mod 3329`.
const _: () = {
    assert!((128 * (INV_128 as u32)) % Q_U32 == 1);
};

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::params::Q;

    /// Reference O(n^2) schoolbook multiplication in `Z_3329[X] / (X^256 + 1)`.
    fn schoolbook_mul(a: &Poly, b: &Poly) -> Poly {
        let mut out = [0u16; N];
        for i in 0..N {
            for j in 0..N {
                let prod = mul_mod(a.coeffs[i], b.coeffs[j]);
                if i + j < N {
                    out[i + j] = add_mod(out[i + j], prod);
                } else {
                    // X^256 == -1 mod (X^256 + 1)
                    out[i + j - N] = sub_mod(out[i + j - N], prod);
                }
            }
        }
        Poly { coeffs: out }
    }

    #[test]
    fn zetas_and_gammas_spot_check_fips_203_appendix_a() {
        // FIPS 203 Appendix A: zeta^0 = 1, zeta^{BitRev7(1)} = 17^64 mod 3329 = 1729,
        // zeta^{BitRev7(2)} = 17^32 mod 3329 = 2580, zeta^{BitRev7(127)} = 17^127 mod 3329 = 2154
        // (since 2154 * 17 = 36618 = 11 * 3329 - 1 = -1 mod 3329).
        assert_eq!(ZETAS[0], 1);
        assert_eq!(ZETAS[1], 1729);
        assert_eq!(ZETAS[2], 2580);
        assert_eq!(ZETAS[127], 2154);

        // FIPS 203 Appendix A: gamma_0 = 17, gamma_1 = 3312 (-17 mod 3329)
        assert_eq!(GAMMAS[0], 17);
        assert_eq!(GAMMAS[1], Q - 17);
        assert_eq!(pow_mod_q(ZETA, 128), Q - 1);
        assert_eq!(pow_mod_q(ZETA, 256), 1);
    }

    #[test]
    fn ntt_intt_roundtrip() {
        let mut f = Poly::zero();
        for (i, coeff) in f.coeffs.iter_mut().enumerate() {
            *coeff = ((i * 73 + 19) % (Q as usize)) as u16;
        }
        let orig = f.clone();
        ntt(&mut f);
        assert_ne!(f, orig);
        intt(&mut f);
        assert_eq!(f, orig);
    }

    #[test]
    fn ntt_multiplication_matches_schoolbook_negacyclic_mul() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for i in 0..N {
            a.coeffs[i] = ((i * i * 31 + i * 7 + 5) % (Q as usize)) as u16;
            b.coeffs[i] = ((i * 113 + 2027) % (Q as usize)) as u16;
        }

        let expected = schoolbook_mul(&a, &b);

        let mut a_hat = a;
        let mut b_hat = b;
        ntt(&mut a_hat);
        ntt(&mut b_hat);
        let mut c = multiply_ntts(&a_hat, &b_hat);
        intt(&mut c);

        assert_eq!(c, expected);
    }
}
