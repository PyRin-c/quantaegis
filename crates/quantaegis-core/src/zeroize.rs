//! Memory zeroization utilities for clearing sensitive cryptographic material.
//!
//! This module implements zeroization in pure safe Rust. It uses [`core::hint::black_box`] and a
//! [`core::sync::atomic::compiler_fence`] (`SeqCst`) to keep the compiler from removing the
//! stores as dead. Safe Rust has no volatile write, so this is a best-effort barrier rather than
//! a language-level guarantee.
//!
//! `xtask asm-audit` checks both that each `zeroize_*` routine stores zeros to non-stack memory
//! in its own release codegen AND that pre-link cross-crate Fat-LTO (`-C lto=fat -C codegen-units=1`)
//! assemblies retain caller-side `zeroize_*` calls (including all-return-path checks on two
//! `#![no_std]` probes, exact length arguments on ML-KEM / native X-Wing decapsulation, and
//! call-graph reachability in `quantaegis-ffi` / `quantaegis-wasm`) across `x86_64`, `aarch64`,
//! `wasm32`, and `thumbv7em`. Full verification scope and limits (distinct from default `ThinLTO`
//! linked binaries, downstream builds on untested compilers, pointer-aliasing proof, and moved
//! stack copies) are tracked in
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

        let mut u16_buf = [0xCAFEu16; 32];
        zeroize_u16s(&mut u16_buf);
        assert_eq!(u16_buf, [0u16; 32]);
        let mut u16_arr = [0xBEEFu16; 16];
        u16_arr.zeroize();
        assert_eq!(u16_arr, [0u16; 16]);

        let mut u32_buf = [0xDEAD_BEEFu32; 32];
        zeroize_u32s(&mut u32_buf);
        assert_eq!(u32_buf, [0u32; 32]);
        let mut u32_arr = [0x1234_5678u32; 16];
        u32_arr.zeroize();
        assert_eq!(u32_arr, [0u32; 16]);

        let mut i32_buf = [i32::MIN; 32];
        zeroize_i32s(&mut i32_buf);
        assert_eq!(i32_buf, [0i32; 32]);
        let mut i32_arr = [i32::MAX; 16];
        i32_arr.zeroize();
        assert_eq!(i32_arr, [0i32; 16]);
    }

    #[test]
    fn zeroizes_empty_slices_without_error() {
        let bytes: &mut [u8] = &mut [];
        zeroize_bytes(bytes);
        bytes.zeroize();

        let unsigned16: &mut [u16] = &mut [];
        zeroize_u16s(unsigned16);
        unsigned16.zeroize();

        let signed16: &mut [i16] = &mut [];
        zeroize_i16s(signed16);
        signed16.zeroize();

        let unsigned32: &mut [u32] = &mut [];
        zeroize_u32s(unsigned32);
        unsigned32.zeroize();

        let signed32: &mut [i32] = &mut [];
        zeroize_i32s(signed32);
        signed32.zeroize();

        let words64: &mut [u64] = &mut [];
        zeroize_u64s(words64);
        words64.zeroize();
    }
}
