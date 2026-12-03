//! Polynomial ring `R_q = Z_3329[X] / (X^256 + 1)` and module vectors `R_q^k`.

use quantaegis_core::Zeroize;

use crate::field::{add_mod, sub_mod};
use crate::params::N;

/// A degree-255 polynomial with coefficients canonically reduced in `[0, 3329)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Poly {
    pub(crate) coeffs: [u16; N],
}

impl Poly {
    /// Zero polynomial.
    #[inline]
    pub(crate) const fn zero() -> Self {
        Self { coeffs: [0u16; N] }
    }

    /// Coefficient-wise addition in `R_q` (or `T_q`): `self += rhs mod q`.
    #[inline]
    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] = add_mod(self.coeffs[i], rhs.coeffs[i]);
        }
    }

    /// Coefficient-wise subtraction returning a new polynomial: `self - rhs mod q`.
    #[inline]
    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..N {
            out.coeffs[i] = sub_mod(self.coeffs[i], rhs.coeffs[i]);
        }
        out
    }
}

impl Default for Poly {
    #[inline]
    fn default() -> Self {
        Self::zero()
    }
}

impl Zeroize for Poly {
    #[inline]
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

/// A length-`K` vector of polynomials in `R_q^K` (or NTT domain `T_q^K`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PolyVec<const K: usize> {
    pub(crate) polys: [Poly; K],
}

impl<const K: usize> PolyVec<K> {
    /// Creates a zero polynomial vector.
    #[inline]
    pub(crate) const fn zero() -> Self {
        Self {
            polys: [const { Poly::zero() }; K],
        }
    }

    /// Component-wise addition: `self += rhs mod q`.
    #[inline]
    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for i in 0..K {
            self.polys[i].add_assign(&rhs.polys[i]);
        }
    }
}

impl<const K: usize> Zeroize for PolyVec<K> {
    #[inline]
    fn zeroize(&mut self) {
        for p in &mut self.polys {
            p.zeroize();
        }
    }
}
