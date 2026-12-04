//! Memory zeroization utilities for clearing sensitive cryptographic material.
//!
//! This module implements zeroization in pure safe Rust. It uses [`core::hint::black_box`] and a
//! [`core::sync::atomic::compiler_fence`] (`SeqCst`) to keep the compiler from removing the
//! stores as dead. Safe Rust has no volatile write, so this is a best-effort barrier rather than
//! a language-level guarantee.
//!
//! `xtask asm-audit` checks that the release codegen of each `zeroize_*` routine stores zeros to
//! memory. What that check covers and what it does not (inlined call sites) is tracked in
//! [SECURITY.md](https://github.com/PyRin-c/quantaegis/blob/main/SECURITY.md#evidence-for-the-current-stage).

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// Trait for types whose sensitive contents can be overwritten with zeros.
pub trait Zeroize {
    /// Overwrites all sensitive memory owned by `self` with zeros.
    fn zeroize(&mut self);
}

/// Zeroes a mutable byte slice while inhibiting dead-store elimination.
#[inline(never)]
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = 0;
    }
    black_box(bytes);
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes a mutable `u64` slice (such as `Keccak-f[1600]` sponge state).
#[inline(never)]
pub fn zeroize_u64s(words: &mut [u64]) {
    for w in words.iter_mut() {
        *w = 0;
    }
    black_box(words);
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes a mutable `u16` slice (such as ML-KEM secret polynomial coefficients).
#[inline(never)]
pub fn zeroize_u16s(coeffs: &mut [u16]) {
    for c in coeffs.iter_mut() {
        *c = 0;
    }
    black_box(coeffs);
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes a mutable `i16` slice (such as signed lattice polynomial coefficients).
#[inline(never)]
pub fn zeroize_i16s(coeffs: &mut [i16]) {
    for c in coeffs.iter_mut() {
        *c = 0;
    }
    black_box(coeffs);
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes a mutable `u32` slice (such as ML-DSA secret polynomial coefficients).
#[inline(never)]
pub fn zeroize_u32s(coeffs: &mut [u32]) {
    for c in coeffs.iter_mut() {
        *c = 0;
    }
    black_box(coeffs);
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes a mutable `i32` slice (such as signed ML-DSA polynomial coefficients).
#[inline(never)]
pub fn zeroize_i32s(coeffs: &mut [i32]) {
    for c in coeffs.iter_mut() {
        *c = 0;
    }
    black_box(coeffs);
    compiler_fence(Ordering::SeqCst);
}

impl Zeroize for [u8] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_bytes(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_bytes(self.as_mut_slice());
    }
}

impl Zeroize for [u64] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_u64s(self);
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_u64s(self.as_mut_slice());
    }
}

impl Zeroize for [u16] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_u16s(self);
    }
}

impl<const N: usize> Zeroize for [u16; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_u16s(self.as_mut_slice());
    }
}

impl Zeroize for [i16] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_i16s(self);
    }
}

impl<const N: usize> Zeroize for [i16; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_i16s(self.as_mut_slice());
    }
}

impl Zeroize for [u32] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_u32s(self);
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_u32s(self.as_mut_slice());
    }
}

impl Zeroize for [i32] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_i32s(self);
    }
}

impl<const N: usize> Zeroize for [i32; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_i32s(self.as_mut_slice());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizes_buffers() {
        let mut bytes = [0xABu8; 64];
        bytes.zeroize();
        assert_eq!(bytes, [0u8; 64]);

        let mut lanes = [0xDEAD_BEEF_CAFE_BABEu64; 25];
        lanes.zeroize();
        assert_eq!(lanes, [0u64; 25]);

        let mut coeffs = [3328i16; 256];
        coeffs.zeroize();
        assert_eq!(coeffs, [0i16; 256]);
    }
}
