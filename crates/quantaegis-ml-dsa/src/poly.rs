//! Polynomial arithmetic in `R_q = Z_q[X]/(X^256 + 1)` (`q = 8_380_417`).

use quantaegis_core::Zeroize;

use crate::field::{abs_centered, add_mod, mul_mod, neg_mod, reduce_u64, sub_mod};
use crate::params::{D, N, Q};

/// A polynomial in `R_q` (or NTT domain `T_q`) with canonical coefficients in `[0, Q - 1]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

    /// Coefficient-wise addition modulo $q$.
    #[inline]
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            out.coeffs[i] = add_mod(self.coeffs[i], rhs.coeffs[i]);
        }
        out
    }

    /// In-place coefficient-wise addition modulo $q$.
    #[inline]
    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] = add_mod(self.coeffs[i], rhs.coeffs[i]);
        }
    }

    /// Coefficient-wise subtraction modulo $q$.
    #[inline]
    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            out.coeffs[i] = sub_mod(self.coeffs[i], rhs.coeffs[i]);
        }
        out
    }

    /// Coefficient-wise negation modulo $q$.
    #[inline]
    pub(crate) fn neg(&self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            out.coeffs[i] = neg_mod(self.coeffs[i]);
        }
        out
    }

    /// Multiplies every coefficient by `2^d = 8192` modulo `q` (used on `t1` in verification).
    ///
    /// Note: `t1[i]` is in `[0, 1023]`, so `t1[i] * 2^13 <= 1023 * 8192 = 8_380_416 = q - 1 < q`.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn shift_left_d(&self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            let shifted = u64::from(self.coeffs[i]) << D;
            out.coeffs[i] = if shifted < u64::from(Q) {
                shifted as u32
            } else {
                reduce_u64(shifted)
            };
        }
        out
    }

    /// Pointwise multiplication in the NTT domain `T_q` (FIPS 204 Algorithm 45 `MultiplyNTT`).
    #[inline]
    pub(crate) fn pointwise_mul(&self, rhs: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            out.coeffs[i] = mul_mod(self.coeffs[i], rhs.coeffs[i]);
        }
        out
    }

    /// Pointwise multiply-accumulate in the NTT domain: `self += a * b`.
    #[inline]
    pub(crate) fn pointwise_mul_acc(&mut self, a: &Self, b: &Self) {
        for i in 0..N {
            let prod = mul_mod(a.coeffs[i], b.coeffs[i]);
            self.coeffs[i] = add_mod(self.coeffs[i], prod);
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
