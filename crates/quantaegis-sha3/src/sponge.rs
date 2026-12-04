//! Keccak sponge construction (FIPS 202, Section 4, Algorithm 8).
//!
//! All internal sponge state (`[u64; 25]` and rate buffer) is automatically zeroized on drop so
//! absorbed secret seeds (such as ML-KEM `d`, `z`, `s`) do not linger in memory.

use quantaegis_core::Zeroize;

use crate::keccak::keccak_f1600;

/// Squeezes arbitrary bytes directly from a finalized Keccak state `(state, pos)` into `out`.
///
/// Operates exclusively through `&mut` references so callers never copy the 200-byte Keccak state.
fn squeeze_from_state<const RATE: usize>(
    state: &mut [u64; 25],
    pos: &mut usize,
    mut out: &mut [u8],
) {
    while !out.is_empty() {
        if *pos == RATE {
            keccak_f1600(state);
            *pos = 0;
        }

        // Fast path: emit a full `RATE`-byte block directly from `state` into `out`.
        if *pos == 0 && out.len() >= RATE {
            let (block, rest) = out.split_at_mut(RATE);
            let (chunks, _) = block.as_chunks_mut::<8>();
            for (chunk, &lane) in chunks.iter_mut().zip(&state[..RATE / 8]) {
                *chunk = lane.to_le_bytes();
            }
            *pos = RATE;
            out = rest;
            continue;
        }

        // Fast path: aligned prefix of full 8-byte lanes starting at `*pos == 0`.
        if *pos == 0 {
            let (chunks, rem) = out.as_chunks_mut::<8>();
            let n_lanes = chunks.len();
            for (chunk, &lane) in chunks.iter_mut().zip(&state[..n_lanes]) {
                *chunk = lane.to_le_bytes();
            }
            let copied = n_lanes << 3;
            if !rem.is_empty() {
                let lane_bytes = state[n_lanes].to_le_bytes();
                rem.copy_from_slice(&lane_bytes[..rem.len()]);
            }
            *pos = copied + rem.len();
            return;
        }

        // General unaligned partial-block extraction (no division instructions).
        let avail = RATE - *pos;
        let take = out.len().min(avail);
        let mut dst = &mut out[..take];
        let mut cur = *pos;
        while !dst.is_empty() {
            let lane_idx = cur >> 3;
            let byte_off = cur & 7;
            let chunk_len = dst.len().min(8 - byte_off);
            let lane_bytes = state[lane_idx].to_le_bytes();
            dst[..chunk_len].copy_from_slice(&lane_bytes[byte_off..byte_off + chunk_len]);
            dst = &mut dst[chunk_len..];
            cur += chunk_len;
        }
        *pos += take;
        out = &mut out[take..];
    }
}

/// Zeroized-on-drop Keccak-f[1600] squeezing reader carrying only the 200-byte state and
/// current byte offset (`pos <= RATE`), without retaining an absorption byte buffer.
pub(crate) struct XofReader<const RATE: usize> {
    state: [u64; 25],
    pos: usize,
}

impl<const RATE: usize> XofReader<RATE> {
    const ASSERT_RATE_VALID: () = {
        assert!(RATE > 0 && RATE <= 200 && RATE.is_multiple_of(8));
    };

    /// Creates a zero-initialized reader ready to be populated in place via `&mut`.
    #[inline]
    pub(crate) const fn new_zero() -> Self {
        let () = Self::ASSERT_RATE_VALID;
        Self {
            state: [0u64; 25],
            pos: 0,
        }
    }

    /// Creates a finalized reader from an already-permuted state array.
    ///
    /// Intended strictly for direct return expressions so the caller's return slot is populated
    /// directly while the source `Sponge`/`XofReader` is zeroized by its own `Drop`.
    #[inline]
    pub(crate) const fn from_state_array(state: [u64; 25]) -> Self {
        let () = Self::ASSERT_RATE_VALID;
        Self { state, pos: 0 }
    }

    /// Returns a copy of the 200-byte Keccak state array (the caller's `self` remains intact and
    /// is zeroized on `Drop`).
    #[inline]
    pub(crate) const fn state_array(&self) -> [u64; 25] {
        self.state
    }

    /// Absorbs `chunks` whose total length is strictly less than `RATE` directly into `self.state`
    /// (which must be zero-initialized), applies FIPS 202 domain separation + `pad10*1`, and
    /// permutes `self.state` in place without constructing or returning any by-value copy.
    ///
    /// Precondition: `chunks.iter().map(|c| c.len()).sum::<usize>() < RATE`.
    pub(crate) fn absorb_single_block_in_place<const DOMAIN: u8>(&mut self, chunks: &[&[u8]]) {
        debug_assert_eq!(self.pos, 0);
        let mut byte_pos = 0usize;

        for &chunk in chunks {
            let mut slice = chunk;
            // Fast path when current byte offset is 8-byte aligned: XOR full u64 lanes directly.
            if byte_pos.is_multiple_of(8) {
                let (full_lanes, rem) = slice.as_chunks::<8>();
                let base_lane = byte_pos >> 3;
                for (dst, src) in self.state[base_lane..base_lane + full_lanes.len()]
                    .iter_mut()
                    .zip(full_lanes)
                {
                    *dst ^= u64::from_le_bytes(*src);
                }
                byte_pos += full_lanes.len() << 3;
                slice = rem;
            }
            // Remaining bytes (unaligned prefix/suffix).
            for &b in slice {
                let lane_idx = byte_pos >> 3;
                let shift = (byte_pos & 7) << 3;
                self.state[lane_idx] ^= u64::from(b) << shift;
                byte_pos += 1;
            }
        }

        debug_assert!(byte_pos < RATE);
        // Domain separation byte at `byte_pos` and final `0x80` bit at `RATE - 1`.
        self.state[byte_pos >> 3] ^= u64::from(DOMAIN) << ((byte_pos & 7) << 3);
        self.state[(RATE - 1) >> 3] ^= 0x80u64 << (((RATE - 1) & 7) << 3);

        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    /// Squeezes arbitrary bytes directly from `self.state` into `out`.
    #[inline]
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        squeeze_from_state::<RATE>(&mut self.state, &mut self.pos, out);
    }
}

impl<const RATE: usize> Zeroize for XofReader<RATE> {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.pos = 0;
    }
}

impl<const RATE: usize> Drop for XofReader<RATE> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Generic Keccak absorbing sponge parameterized by byte `RATE` (must be a multiple of 8, `<= 200`)
/// and `DOMAIN` separation byte (`0x06` for SHA-3, `0x1F` for SHAKE).
pub(crate) struct Sponge<const RATE: usize, const DOMAIN: u8> {
    state: [u64; 25],
    buf: [u8; RATE],
    pos: usize,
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
        }
    }

    /// Absorbs `input` bytes into the sponge.
    pub(crate) fn absorb(&mut self, mut input: &[u8]) {
        // Finish a partially filled rate buffer first, if any.
        if self.pos != 0 {
            let space = RATE - self.pos;
            let take = input.len().min(space);
            self.buf[self.pos..self.pos + take].copy_from_slice(&input[..take]);
            self.pos += take;
            input = &input[take..];

            if self.pos == RATE {
                self.xor_buf_and_permute();
                self.pos = 0;
            }
        }

        // Fast path: absorb aligned full `RATE`-byte blocks directly into `state` without copying.
        while input.len() >= RATE {
            let (block, rest) = input.split_at(RATE);
            self.xor_slice_and_permute(block);
            input = rest;
        }

        // Buffer any trailing partial block (< RATE).
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.pos = input.len();
        }
    }

    /// Applies FIPS 202 domain separation + `pad10*1` and permutes in place.
    pub(crate) fn finalize_absorb(&mut self) {
        self.buf[self.pos..RATE].fill(0);
        self.buf[self.pos] ^= DOMAIN;
        self.buf[RATE - 1] ^= 0x80;

        self.xor_buf_and_permute();
        self.pos = 0;
    }

    /// Returns a copy of the 200-byte Keccak state array while leaving `self` in place so
    /// `Sponge::drop` zeroizes both `self.state` and `self.buf`.
    #[inline]
    pub(crate) const fn state_array(&self) -> [u64; 25] {
        self.state
    }

    /// Finalizes `self` in place via `&mut self` and squeezes output directly into `out`.
    ///
    /// Never moves `self` by value, ensuring `Drop` zeroizes the caller's original `Sponge`
    /// storage (both `state` and `buf`) in place.
    pub(crate) fn finalize_and_squeeze(&mut self, out: &mut [u8]) {
        self.finalize_absorb();
        squeeze_from_state::<RATE>(&mut self.state, &mut self.pos, out);
    }

    /// XORs `self.buf` into `self.state` (little-endian lanes) and permutes.
    #[inline]
    fn xor_buf_and_permute(&mut self) {
        let (chunks, _) = self.buf.as_chunks::<8>();
        for (lane, chunk) in self.state[..RATE / 8].iter_mut().zip(chunks) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut self.state);
    }

    /// XORs a `RATE`-byte input block directly into `self.state` and permutes.
    #[inline]
    fn xor_slice_and_permute(&mut self, block: &[u8]) {
        debug_assert_eq!(block.len(), RATE);
        let (chunks, _) = block.as_chunks::<8>();
        for (lane, chunk) in self.state[..RATE / 8].iter_mut().zip(chunks) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut self.state);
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
