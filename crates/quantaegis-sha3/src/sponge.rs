//! Keccak sponge construction (FIPS 202, Section 4, Algorithm 8).
//!
//! The Keccak state is automatically zeroized on drop so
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

        // Drain the current lane, then handle all subsequent aligned lanes
        // as one slice, even when a previous squeeze stopped inside a block.
        let offset = *pos & 7;
        if offset != 0 {
            let take = out.len().min(8 - offset);
            let bytes = state[*pos >> 3].to_le_bytes();
            out[..take].copy_from_slice(&bytes[offset..offset + take]);
            *pos += take;
            out = &mut out[take..];
            continue;
        }
        let take = out.len().min(RATE - *pos);
        let (block, rest) = out.split_at_mut(take);
        let (lanes, tail) = block.as_chunks_mut::<8>();
        let first = *pos >> 3;
        let src = &state[first..first + lanes.len()];
        for (dst, lane) in lanes.iter_mut().zip(src) {
            *dst = lane.to_le_bytes();
        }
        if !tail.is_empty() {
            let bytes = state[first + lanes.len()].to_le_bytes();
            tail.copy_from_slice(&bytes[..tail.len()]);
        }
        *pos += take;
        out = rest;
    }
}

/// XOR a fragment within a rate block. Only lengths and positions determine
/// which lanes are touched. Full loads may overlap in the input, but each
/// byte contributes to the state exactly once.
#[inline]
fn xor_partial(state: &mut [u64; 25], pos: usize, input: &[u8]) {
    let offset = pos & 7;
    let mut first = pos >> 3;
    if let (Some(start), Some(last)) = (input.first_chunk::<8>(), input.last_chunk::<8>()) {
        let prefix = pos.wrapping_neg() & 7;
        if offset != 0 {
            state[first] ^= u64::from_le_bytes(*start) << (8 * offset);
            first += 1;
        }
        let (lanes, tail) = input[prefix..].as_chunks::<8>();
        for (dst, src) in state[first..first + lanes.len()].iter_mut().zip(lanes) {
            *dst ^= u64::from_le_bytes(*src);
        }
        if !tail.is_empty() {
            state[first + lanes.len()] ^= u64::from_le_bytes(*last) >> (8 * (8 - tail.len()));
        }
        return;
    }
    // For 2..=7 bytes, overlapping end reads agree on the common bytes.
    // Assemble a little-endian value before XORing it across one or two lanes.
    let bits = if let (Some(lo), Some(hi)) = (input.first_chunk::<4>(), input.last_chunk::<4>()) {
        u64::from(u32::from_le_bytes(*lo))
            | (u64::from(u32::from_le_bytes(*hi)) << (8 * (input.len() - 4)))
    } else if let (Some(lo), Some(hi)) = (input.first_chunk::<2>(), input.last_chunk::<2>()) {
        u64::from(u16::from_le_bytes(*lo))
            | (u64::from(u16::from_le_bytes(*hi)) << (8 * (input.len() - 2)))
    } else {
        if let [b] = input {
            state[first] ^= u64::from(*b) << (8 * offset);
        }
        return;
    };
    state[first] ^= bits << (8 * offset);
    if offset + input.len() > 8 {
        state[first + 1] ^= bits >> (8 * (8 - offset));
    }
}

#[inline]
fn pad<const RATE: usize, const DOMAIN: u8>(state: &mut [u64; 25], pos: usize) {
    debug_assert!(pos < RATE);
    // Both XORs can target the same byte when the block has one byte left.
    state[pos >> 3] ^= u64::from(DOMAIN) << ((pos & 7) << 3);
    state[RATE / 8 - 1] ^= 0x80 << 56;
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

    /// Creates a finalized reader from an already-permuted state array.
    ///
    /// Intended strictly for direct return expressions so the caller's return slot is populated
    /// directly while the source `Sponge`/`XofReader` is zeroized by its own `Drop`.
    #[inline]
    pub(crate) const fn from_state_array(state: [u64; 25]) -> Self {
        let () = Self::ASSERT_RATE_VALID;
        Self { state, pos: 0 }
    }

    /// Squeezes arbitrary bytes directly from `self.state` into `out`.
    #[inline]
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        // Up to eight bytes within the block span at most two lanes.
        // A read crossing a block boundary needs the next permutation.
        if out.len() <= 8 && out.len() <= RATE - self.pos {
            if out.is_empty() {
                return;
            }
            let first = self.pos >> 3;
            let offset = self.pos & 7;
            let mut bits = self.state[first] >> (offset * 8);
            if offset + out.len() > 8 {
                bits |= self.state[first + 1] << ((8 - offset) * 8);
            }
            out.copy_from_slice(&bits.to_le_bytes()[..out.len()]);
            self.pos += out.len();
            return;
        }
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
            pos: 0,
        }
    }

    /// Process each chunk once. No total length or separate one-block path is needed.
    #[inline]
    pub(crate) fn absorb_chunks(&mut self, chunks: &[&[u8]]) {
        for &chunk in chunks {
            self.absorb(chunk);
        }
    }

    /// Absorbs `input` bytes into the sponge.
    pub(crate) fn absorb(&mut self, mut input: &[u8]) {
        if self.pos != 0 {
            let space = RATE - self.pos;
            if input.len() < space {
                xor_partial(&mut self.state, self.pos, input);
                self.pos += input.len();
                return;
            }
            let (end, rest) = input.split_at(space);
            xor_partial(&mut self.state, self.pos, end);
            keccak_f1600(&mut self.state);
            self.pos = 0;
            input = rest;
        }

        while input.len() >= RATE {
            let (block, rest) = input.split_at(RATE);
            self.xor_slice_and_permute(block);
            input = rest;
        }
        if !input.is_empty() {
            xor_partial(&mut self.state, 0, input);
            self.pos = input.len();
        }
    }

    /// Applies FIPS 202 domain separation and padding after the last input byte.
    pub(crate) fn finalize_absorb(&mut self) {
        pad::<RATE, DOMAIN>(&mut self.state, self.pos);
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    /// Returns a copy of the 200-byte Keccak state array while leaving `self` in place so
    /// `Sponge::drop` zeroizes `self.state`.
    #[inline]
    pub(crate) const fn state_array(&self) -> [u64; 25] {
        self.state
    }

    /// Finalizes `self` in place via `&mut self` and squeezes output directly into `out`.
    ///
    /// Never moves `self` by value, ensuring `Drop` zeroizes the caller's original `Sponge`
    /// storage in place.
    pub(crate) fn finalize_and_squeeze(&mut self, out: &mut [u8]) {
        self.finalize_absorb();
        // Only a streaming reader keeps an output cursor between calls.
        let mut cursor = 0;
        squeeze_from_state::<RATE>(&mut self.state, &mut cursor, out);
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
        self.pos = 0;
    }
}

impl<const RATE: usize, const DOMAIN: u8> Drop for Sponge<RATE, DOMAIN> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_xor_matches_bytewise_reference() {
        let input: [u8; 200] = core::array::from_fn(|i| u8::try_from(i + 1).unwrap_or(0));
        for start in 0..=input.len() {
            let mut expected = [0xa55a_a55a_a55a_a55au64; 25];
            for len in 0..=input.len() - start {
                if len != 0 {
                    let index = start + len - 1;
                    expected[index / 8] ^= u64::from(input[len - 1]) << (8 * (index % 8));
                }
                let mut actual = [0xa55a_a55a_a55a_a55au64; 25];
                xor_partial(&mut actual, start, &input[..len]);
                assert_eq!(actual, expected, "start {start}, length {len}");
            }
        }
    }

    #[test]
    fn explicit_wipe_clears_absorber_and_reader_state() {
        let mut sponge = Sponge::<136, 0x1f>::new();
        sponge.absorb(&[0x53; 149]);
        sponge.zeroize();
        assert_eq!(sponge.state, [0; 25]);
        assert_eq!(sponge.pos, 0);

        let mut reader = XofReader::<136>::from_state_array([u64::MAX; 25]);
        reader.squeeze(&mut [0; 17]);
        reader.zeroize();
        assert_eq!(reader.state, [0; 25]);
        assert_eq!(reader.pos, 0);
    }
}
