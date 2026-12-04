//! Keccak sponge construction (FIPS 202, Section 4, Algorithm 8).
//!
//! All internal sponge state (`[u64; 25]` and rate buffer) is automatically zeroized on drop so
//! absorbed secret seeds (such as ML-KEM `d`, `z`, `s`) do not linger in memory.

use quantaegis_core::Zeroize;

use crate::keccak::keccak_f1600;

/// Generic Keccak sponge parameterized by byte `RATE` (must be a multiple of 8, `<= 200`)
/// and `DOMAIN` separation byte (`0x06` for SHA-3, `0x1F` for SHAKE).
pub(crate) struct Sponge<const RATE: usize, const DOMAIN: u8> {
    state: [u64; 25],
    buf: [u8; RATE],
    pos: usize,
    squeezing: bool,
}

impl<const RATE: usize, const DOMAIN: u8> Sponge<RATE, DOMAIN> {
    const ASSERT_RATE_VALID: () = {
        assert!(RATE > 0 && RATE <= 200 && RATE.is_multiple_of(8));
    };

    /// Creates a new zero-initialized sponge in the absorbing phase.
    pub(crate) const fn new() -> Self {
        let () = Self::ASSERT_RATE_VALID;
        Self {
            state: [0u64; 25],
            buf: [0u8; RATE],
            pos: 0,
            squeezing: false,
        }
    }

    /// Absorbs `input` bytes into the sponge.
    pub(crate) fn absorb(&mut self, mut input: &[u8]) {
        debug_assert!(!self.squeezing, "cannot absorb after squeezing started");

        while !input.is_empty() {
            let space = RATE - self.pos;
            let take = input.len().min(space);
            self.buf[self.pos..self.pos + take].copy_from_slice(&input[..take]);
            self.pos += take;
            input = &input[take..];

            if self.pos == RATE {
                self.xor_block_and_permute();
                self.pos = 0;
            }
        }
    }

    /// Applies FIPS 202 domain separation + `pad10*1` and transitions to the squeezing phase.
    pub(crate) fn finalize_absorb(&mut self) {
        debug_assert!(!self.squeezing, "finalize_absorb called twice");

        self.buf[self.pos..RATE].fill(0);
        self.buf[self.pos] ^= DOMAIN;
        self.buf[RATE - 1] ^= 0x80;

        self.xor_block_and_permute();
        self.extract_rate_block();
        self.pos = 0;
        self.squeezing = true;
    }

    /// Squeezes arbitrary bytes from the finalized sponge into `out`.
    pub(crate) fn squeeze(&mut self, mut out: &mut [u8]) {
        debug_assert!(self.squeezing, "must call finalize_absorb before squeezing");

        while !out.is_empty() {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.extract_rate_block();
                self.pos = 0;
            }

            let avail = RATE - self.pos;
            let take = out.len().min(avail);
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }

    /// XORs the full `RATE`-byte buffer into `self.state` (little-endian lanes) and permutes.
    #[inline]
    fn xor_block_and_permute(&mut self) {
        let lanes = RATE / 8;
        for i in 0..lanes {
            let offset = i * 8;
            let lane = u64::from_le_bytes([
                self.buf[offset],
                self.buf[offset + 1],
                self.buf[offset + 2],
                self.buf[offset + 3],
                self.buf[offset + 4],
                self.buf[offset + 5],
                self.buf[offset + 6],
                self.buf[offset + 7],
            ]);
            self.state[i] ^= lane;
        }
        keccak_f1600(&mut self.state);
    }

    /// Extracts the first `RATE` bytes of `self.state` into `self.buf` (little-endian lanes).
    #[inline]
    fn extract_rate_block(&mut self) {
        let lanes = RATE / 8;
        for i in 0..lanes {
            let bytes = self.state[i].to_le_bytes();
            let offset = i * 8;
            self.buf[offset..offset + 8].copy_from_slice(&bytes);
        }
    }
}

impl<const RATE: usize, const DOMAIN: u8> Zeroize for Sponge<RATE, DOMAIN> {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.buf.zeroize();
        self.pos = 0;
    }
}

impl<const RATE: usize, const DOMAIN: u8> Drop for Sponge<RATE, DOMAIN> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}
