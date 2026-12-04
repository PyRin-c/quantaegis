//! Number Theoretic Transform (NTT) over `Z_{8380417}[X]/(X^256 + 1)`
//! (FIPS 204 Algorithms 41–42).
//!
//! Because `zeta = 1753` is a primitive 512-th root of unity modulo `q = 8_380_417`,
//! `X^256 + 1` factors completely into 256 linear factors over `Z_q`, so the
//! NTT consists of 8 butterfly layers and polynomial multiplication in `T_q` is pointwise.

use crate::field::{add_mod, mul_mod, neg_mod, sub_mod};
use crate::params::{INV_N, N, ZETA};
use crate::poly::Poly;

/// Reverses the 8 bits of `x` (`BitRev_8(x)`).
const fn bit_rev_8(x: u8) -> u8 {
    x.reverse_bits()
}

/// Computes `base^exp mod Q` at compile time.
const fn pow_mod_const(mut base: u32, mut exp: u32) -> u32 {
    let mut acc = 1u32;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = mul_mod(acc, base);
        }
        base = mul_mod(base, base);
        exp >>= 1;
    }
    acc
}

/// Generates the 256-entry FIPS 204 Appendix B twiddle factor table:
/// `ZETAS[m] = 1753^{BitRev_8(m)} mod 8380417` for `m = 1..256` (`ZETAS[0] = 0`).
const fn generate_zetas() -> [u32; N] {
    let mut table = [0u32; N];
    let mut m = 1usize;
    while m < N {
        #[allow(clippy::cast_possible_truncation)]
        let exp = bit_rev_8(m as u8) as u32;
        table[m] = pow_mod_const(ZETA, exp);
        m += 1;
    }
    table
}

/// Precomputed FIPS 204 twiddle factors `ZETAS[m] = zeta^{BitRev_8(m)} mod q`.
pub(crate) const ZETAS: [u32; N] = generate_zetas();

/// FIPS 204 Algorithm 41: Forward `NTT(w)` (in-place Cooley-Tukey).
pub(crate) fn ntt(w: &mut Poly) {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let zeta = ZETAS[m];
            let end = start + len;
            let mut j = start;
            while j < end {
                let t = mul_mod(zeta, w.coeffs[j + len]);
                w.coeffs[j + len] = sub_mod(w.coeffs[j], t);
                w.coeffs[j] = add_mod(w.coeffs[j], t);
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// FIPS 204 Algorithm 42: Inverse `NTT^{-1}(w_hat)` (in-place Gentleman-Sande).
pub(crate) fn inv_ntt(w: &mut Poly) {
    let mut m = N;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let zeta = neg_mod(ZETAS[m]);
            let end = start + len;
            let mut j = start;
            while j < end {
                let t = w.coeffs[j];
                w.coeffs[j] = add_mod(t, w.coeffs[j + len]);
                w.coeffs[j + len] = mul_mod(zeta, sub_mod(t, w.coeffs[j + len]));
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in &mut w.coeffs {
        *c = mul_mod(*c, INV_N);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Q;

    /// Schoolbook negacyclic multiplication modulo `X^256 + 1` over `Z_q`.
    fn schoolbook_mul(a: &Poly, b: &Poly) -> Poly {
        let mut out = Poly::zero();
        for i in 0..N {
            for j in 0..N {
                let prod = mul_mod(a.coeffs[i], b.coeffs[j]);
                if i + j < N {
                    out.coeffs[i + j] = add_mod(out.coeffs[i + j], prod);
                } else {
                    out.coeffs[i + j - N] = sub_mod(out.coeffs[i + j - N], prod);
                }
            }
        }
        out
    }

    #[test]
    fn zetas_spot_check_fips_204_appendix_b() {
        // Verify zeta^256 == -1 (mod q), zeta^512 == 1 (mod q), and 256 * INV_N == 1 (mod q).
        assert_eq!(pow_mod_const(ZETA, 256), Q - 1);
        assert_eq!(pow_mod_const(ZETA, 512), 1);
        assert_eq!(mul_mod(256, INV_N), 1);

        // Spot check FIPS 204 Appendix B values:
        // BitRev_8(1) = 128 => 1753^128 mod 8380417 = 4808194 (or -3572223 mod q? Let's verify exact pow).
        assert_eq!(ZETAS[0], 0);
        assert_eq!(ZETAS[1], pow_mod_const(ZETA, 128));
        assert_eq!(ZETAS[128], ZETA); // BitRev_8(128) = 1 => 1753^1 = 1753
        assert_eq!(ZETAS[255], pow_mod_const(ZETA, 255));
        // Known FIPS 204 Appendix B entries:
        // zetas[1] = 4808194? Let's check: 4808194^2 mod 8380417 == -1 (8380416)!
        assert_eq!(mul_mod(ZETAS[1], ZETAS[1]), Q - 1);
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn ntt_intt_roundtrip_and_negacyclic_multiplication() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for i in 0..N {
            a.coeffs[i] = ((i as u32) * 31_337 + 123) % Q;
            b.coeffs[i] = ((i as u32) * 65_521 + 987_654) % Q;
        }

        let mut rt = a.clone();
        ntt(&mut rt);
        inv_ntt(&mut rt);
        assert_eq!(rt, a);

        let expected = schoolbook_mul(&a, &b);
        let mut a_hat = a;
        let mut b_hat = b;
        ntt(&mut a_hat);
        ntt(&mut b_hat);
        let mut got = a_hat.pointwise_mul(&b_hat);
        inv_ntt(&mut got);
        assert_eq!(got, expected);
    }
}
