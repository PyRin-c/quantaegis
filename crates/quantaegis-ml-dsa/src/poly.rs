//! Polynomial arithmetic in `R_q = Z_q[X]/(X^256 + 1)` (`q = 8_380_417`).

use quantaegis_core::Zeroize;

use crate::field::{abs_centered, add_mod, mul_mod, reduce_u64_accum, sub_mod};
use crate::params::{D, N, Q};

/// A polynomial in `R_q` (or NTT domain `T_q`) with canonical coefficients in `[0, Q - 1]`.
///
/// Intentionally does NOT implement `Copy` so secret polynomials are never silently duplicated
/// across stack slots without an explicit copy/move.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Poly {
    pub(crate) coeffs: [u32; N],
}

impl Zeroize for Poly {
    #[inline]
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

impl Poly {
    /// Returns the zero polynomial.
    #[inline]
    pub(crate) const fn zero() -> Self {
        Self { coeffs: [0u32; N] }
    }

    /// Overwrites `self` with a copy of `src` in-place (avoids stack temporary copies).
    #[inline]
    pub(crate) fn copy_from(&mut self, src: &Self) {
        self.coeffs.copy_from_slice(&src.coeffs);
    }

    /// In-place coefficient-wise addition modulo $q$.
    #[inline]
    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] = add_mod(self.coeffs[i], rhs.coeffs[i]);
        }
    }

    /// In-place coefficient-wise subtraction modulo $q$.
    #[inline]
    pub(crate) fn sub_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] = sub_mod(self.coeffs[i], rhs.coeffs[i]);
        }
    }

    /// Multiplies every coefficient by `2^d = 8192` modulo `q` in-place (used on `t1` in verification).
    ///
    /// Note: `t1[i]` is in `[0, 1023]`, so `t1[i] * 2^13 <= 1023 * 8192 = 8_380_416 = q - 1 < q`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn shift_left_d_assign(&mut self) {
        for c in &mut self.coeffs {
            let shifted = u64::from(*c) << D;
            *c = if shifted < u64::from(Q) {
                shifted as u32
            } else {
                reduce_u64_accum(shifted)
            };
        }
    }

    /// Pointwise multiplication in the NTT domain `T_q` (FIPS 204 Algorithm 45 `MultiplyNTT`).
    #[cfg(test)]
    #[inline]
    pub(crate) fn pointwise_mul(&self, rhs: &Self) -> Self {
        let mut out = Self::zero();
        out.pointwise_mul_into(self, rhs);
        out
    }

    /// In-place pointwise multiplication in the NTT domain `T_q`: `self = a * b`.
    #[inline]
    pub(crate) fn pointwise_mul_into(&mut self, a: &Self, b: &Self) {
        for i in 0..N {
            self.coeffs[i] = mul_mod(a.coeffs[i], b.coeffs[i]);
        }
    }

    /// Accumulates unreduced 64-bit products `acc[i] += a[i] * b[i]` in the NTT domain.
    ///
    /// Up to 8 terms (`L <= 7` in FIPS 204 ML-DSA-87) can be accumulated before calling
    /// [`Poly::reduce_from_u64_acc`], cutting modular reductions by `L`x.
    #[inline]
    pub(crate) fn pointwise_mul_acc_u64(acc: &mut [u64; N], a: &Self, b: &Self) {
        for ((slot, &lhs), &rhs) in acc.iter_mut().zip(&a.coeffs).zip(&b.coeffs) {
            *slot += u64::from(lhs) * u64::from(rhs);
        }
    }

    /// Reduces an accumulated 64-bit product array (`<= 8 * (Q - 1)^2` per lane) into `self`.
    #[inline]
    pub(crate) fn reduce_from_u64_acc(&mut self, acc: &[u64; N]) {
        for (dst, &val) in self.coeffs.iter_mut().zip(acc) {
            *dst = reduce_u64_accum(val);
        }
    }

    /// Constant-time infinity-norm check: returns `1` if any coefficient has
    /// `|c mod+- q| >= bound`, else `0`.
    #[inline]
    pub(crate) fn exceeds_norm(&self, bound: u32) -> u32 {
        let mut bad = 0u32;
        for &c in &self.coeffs {
            let abs_c = abs_centered(c);
            let (_, lt) = abs_c.overflowing_sub(bound);
            bad |= u32::from(!lt);
        }
        bad
    }
}
