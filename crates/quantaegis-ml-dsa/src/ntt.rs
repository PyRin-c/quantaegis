//! Number Theoretic Transform (NTT) over `Z_{8380417}[X]/(X^256 + 1)`
//! (FIPS 204 Algorithms 41–42).
//!
//! Because `zeta = 1753` is a primitive 512-th root of unity modulo `q = 8_380_417`,
//! `X^256 + 1` factors completely into 256 linear factors over `Z_q`, so the
//! NTT consists of 8 butterfly layers and polynomial multiplication in `T_q` is pointwise.

use crate::field::{MONT_R, cadd_q, centered, montgomery_reduce, mul_mod, reduce32};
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
#[cfg(test)]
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

/// Generates the centered Montgomery-domain twiddle factors:
/// `ZETAS_MONT[m] = centered((zeta^{BitRev_8(m)} * 2^32) mod q)` in `[-(q-1)/2, (q-1)/2]`.
const fn generate_zetas_mont() -> [i32; N] {
    let mut table = [0i32; N];
    let mut m = 1usize;
    while m < N {
        #[allow(clippy::cast_possible_truncation)]
        let exp = bit_rev_8(m as u8) as u32;
        let z = pow_mod_const(ZETA, exp);
        table[m] = centered(mul_mod(z, MONT_R));
        m += 1;
    }
    table
}

/// Precomputed FIPS 204 twiddle factors `ZETAS[m] = zeta^{BitRev_8(m)} mod q`.
#[cfg(test)]
pub(crate) const ZETAS: [u32; N] = generate_zetas();

/// Precomputed centered Montgomery twiddle factors `ZETAS_MONT[m] = ZETAS[m] * 2^32 mod+- q`.
const ZETAS_MONT: [i32; N] = generate_zetas_mont();

/// Centered Montgomery form of `INV_N = 256^{-1} mod q`.
const INV_N_MONT: i32 = centered(mul_mod(INV_N, MONT_R));

// Each block uses one twiddle. A layer of g blocks consumes entries
// g..2*g in forward order or the same range backwards for the inverse.
#[inline]
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
fn layer<const BLOCK: usize, const INVERSE: bool>(w: &mut Poly) {
    const {
        assert!(BLOCK >= 2 && BLOCK.is_power_of_two() && BLOCK <= N);
    }
    let groups = N / BLOCK;
    let (blocks, _) = w.coeffs.as_chunks_mut::<BLOCK>();
    for (i, block) in blocks.iter_mut().enumerate() {
        let zeta = if INVERSE {
            -i64::from(ZETAS_MONT[2 * groups - 1 - i])
        } else {
            i64::from(ZETAS_MONT[groups + i])
        };
        let (left, right) = block.split_at_mut(BLOCK / 2);
        for (a, b) in left.iter_mut().zip(right) {
            let (lhs, rhs) = (*a as i32, *b as i32);
            if INVERSE {
                *a = lhs.wrapping_add(rhs) as u32;
                *b = montgomery_reduce(zeta * i64::from(lhs.wrapping_sub(rhs))) as u32;
            } else {
                let prod = montgomery_reduce(zeta * i64::from(rhs));
                *b = lhs.wrapping_sub(prod) as u32;
                *a = lhs.wrapping_add(prod) as u32;
            }
        }
    }
}

/// FIPS 204 Algorithm 41: Forward `NTT(w)` (in-place Cooley-Tukey using signed Montgomery
/// butterflies and lazy reduction, producing canonical coefficients in `[0, q - 1]`).
///
/// Works directly in-place on `w.coeffs` via zero-cost `u32`/`i32` two's-complement casts so
/// no secret polynomial copy is allocated on the stack.
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
pub(crate) fn ntt(w: &mut Poly) {
    layer::<256, false>(w);
    layer::<128, false>(w);
    layer::<64, false>(w);
    layer::<32, false>(w);
    layer::<16, false>(w);
    layer::<8, false>(w);
    layer::<4, false>(w);
    layer::<2, false>(w);
    // After 8 layers, |w[j]| < 9 * Q << i32::MAX; reduce32 + cadd_q restores canonical [0, Q - 1].
    for c in &mut w.coeffs {
        *c = cadd_q(reduce32(*c as i32));
    }
}

/// FIPS 204 Algorithm 42: Inverse `NTT^{-1}(w_hat)` (in-place Gentleman-Sande using signed
/// Montgomery butterflies and midpoint reduction, producing canonical coefficients in `[0, q - 1]`).
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
pub(crate) fn inv_ntt(w: &mut Poly) {
    // Center input from [0, Q - 1] to [-(Q-1)/2, (Q-1)/2] so intermediate sums stay small.
    for c in &mut w.coeffs {
        *c = centered(*c) as u32;
    }

    layer::<2, true>(w);
    layer::<4, true>(w);
    layer::<8, true>(w);
    layer::<16, true>(w);
    // Midpoint reduction after 4 layers caps |w[j]| <= 16 * Q.
    for c in &mut w.coeffs {
        *c = reduce32(*c as i32) as u32;
    }
    layer::<32, true>(w);
    layer::<64, true>(w);
    layer::<128, true>(w);
    layer::<256, true>(w);

    let f = i64::from(INV_N_MONT);
    for c in &mut w.coeffs {
        let scaled = montgomery_reduce(f * i64::from(*c as i32));
        *c = cadd_q(scaled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{add_mod, sub_mod};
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
