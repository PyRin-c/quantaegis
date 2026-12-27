//! **NIST FIPS 180-4 SHA-256** cryptographic hash function.
//!
//! Pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, division-free, zero-allocation
//! implementation with automatic state zeroization on drop and in-place digest output.

use core::fmt;

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, Zeroize};

/// SHA-256 initial hash values (`FIPS 180-4, Section 5.3.3`).
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (`FIPS 180-4, Section 4.2.2`).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming **SHA-256** hash context (`FIPS 180-4, Section 6.2`).
///
/// Internal state and partial input blocks are automatically zeroized on drop. Once finalized,
/// further [`Sha256::try_update`] or [`Sha256::try_finalize_into`] calls are rejected until
/// [`Sha256::reset`] is called.
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; Self::BLOCK_LEN],
    total_bytes: u64,
    finalized: bool,
    overflowed: bool,
}

impl Sha256 {
    /// Output digest length in bytes (`32` bytes / `256` bits).
    pub const DIGEST_LEN: usize = 32;

    /// Compression block size in bytes (`64` bytes / `512` bits).
    pub const BLOCK_LEN: usize = 64;

    /// Maximum supported message length in bytes (`2^61 - 1`, matching FIPS 180-4 §5.1.1's
    /// strict `< 2^64` bits ceiling without bit-counter wraparound).
    pub const MAX_MESSAGE_BYTES: u64 = (1u64 << 61) - 1;

    /// Creates a new SHA-256 hasher initialized to FIPS 180-4 Section 5.3.3 `H^(0)`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: H0,
            block: [0u8; Self::BLOCK_LEN],
            total_bytes: 0,
            finalized: false,
            overflowed: false,
        }
    }

    /// An empty slot that rejects input until reset by its HMAC owner.
    pub(super) const fn inactive() -> Self {
        let mut ctx = Self::new();
        ctx.finalized = true;
        ctx
    }

    /// Resets this hasher in place to FIPS 180-4 Section 5.3.3 `H^(0)` after zeroizing prior state.
    pub fn reset(&mut self) {
        // A finalized slot was either wiped by zeroize() or constructed
        // inactive. Live and overflowed contexts still require a full wipe.
        if !self.finalized {
            self.zeroize();
        }
        self.state = H0;
        self.finalized = false;
        self.overflowed = false;
    }

    // Only the low six bits are needed, including on 32-bit targets.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn buffered_len(&self) -> usize {
        self.total_bytes as usize & (Self::BLOCK_LEN - 1)
    }

    /// Absorbs `data` into the SHA-256 compression state, checking post-finalize misuse and the
    /// FIPS 180-4 Section 5.1.1 `< 2^64` bits (`MAX_MESSAGE_BYTES`) ceiling.
    #[inline]
    pub fn try_update(&mut self, mut data: &[u8]) -> Result<()> {
        if self.finalized || self.overflowed {
            return Err(Error::DrbgInvalidRequest);
        }

        let add = u64::try_from(data.len()).map_err(|_| {
            self.overflowed = true;
            Error::DrbgInvalidRequest
        })?;
        let Some(new_total) = self.total_bytes.checked_add(add) else {
            self.overflowed = true;
            return Err(Error::DrbgInvalidRequest);
        };
        if new_total > Self::MAX_MESSAGE_BYTES {
            self.overflowed = true;
            return Err(Error::DrbgInvalidRequest);
        }
        let buffered = self.buffered_len();
        self.total_bytes = new_total;

        if buffered > 0 {
            let space = Self::BLOCK_LEN - buffered;
            if data.len() < space {
                self.block[buffered..buffered + data.len()].copy_from_slice(data);
                return Ok(());
            }
            self.block[buffered..].copy_from_slice(&data[..space]);
            compress_block(&mut self.state, &self.block);
            data = &data[space..];
        }

        let (full_blocks, remainder) = data.as_chunks::<{ Self::BLOCK_LEN }>();
        for blk in full_blocks {
            compress_block(&mut self.state, blk);
        }

        if !remainder.is_empty() {
            self.block[..remainder.len()].copy_from_slice(remainder);
        }
        Ok(())
    }

    /// Absorbs `data` into the SHA-256 compression state.
    ///
    /// Prefer [`Self::try_update`] when callers need fallible checking of the `2^61 - 1` byte
    /// FIPS 180-4 message limit or post-finalize misuse.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let _ = self.try_update(data);
    }

    // The HMAC pad fills exactly one block. Only the chaining words are
    // needed for a new message. The working context is wiped on finalization
    // and on drop, while the pad context stays owned by the caller.
    pub(super) fn finish_after_pad(
        &self,
        suffix: &[u8; Self::DIGEST_LEN],
        out: &mut [u8; Self::DIGEST_LEN],
    ) {
        debug_assert_eq!(self.total_bytes, Self::BLOCK_LEN as u64);
        debug_assert!(!self.finalized && !self.overflowed);
        let mut work = Self::new();
        work.state = self.state;
        work.total_bytes = Self::BLOCK_LEN as u64;
        work.update(suffix);
        work.finalize_into(out);
    }

    /// Finalizes the digest directly into `out`, zeroizes internal state, and marks the hasher
    /// finalized so subsequent updates or double-finalizations fail until [`Self::reset`].
    pub fn try_finalize_into(&mut self, out: &mut [u8; Self::DIGEST_LEN]) -> Result<()> {
        if self.finalized || self.overflowed {
            return Err(Error::DrbgInvalidRequest);
        }
        let bit_len = self.total_bytes << 3;

        // Append 0x80 marker byte.
        let mut used = self.buffered_len();
        self.block[used] = 0x80;
        used += 1;

        // If fewer than 8 bytes remain for the 64-bit length field, pad and compress now.
        if used > Self::BLOCK_LEN - 8 {
            self.block[used..].fill(0);
            compress_block(&mut self.state, &self.block);
            used = 0;
        }

        self.block[used..Self::BLOCK_LEN - 8].fill(0);
        self.block[Self::BLOCK_LEN - 8..].copy_from_slice(&bit_len.to_be_bytes());
        compress_block(&mut self.state, &self.block);

        for (chunk, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            *chunk = word.to_be_bytes();
        }
        self.zeroize();
        Ok(())
    }

    /// Finalizes the digest directly into `out` and marks the hasher finalized.
    ///
    /// If already finalized or overflowed, zeroes `out` without emitting stale state.
    #[inline]
    pub fn finalize_into(&mut self, out: &mut [u8; Self::DIGEST_LEN]) {
        if self.try_finalize_into(out).is_err() {
            out.zeroize();
        }
    }

    /// Finalizes the hash and returns the 32-byte SHA-256 digest.
    ///
    /// For secret-derived digests, prefer [`Self::finalize_into`] or [`Self::digest_into`] to
    /// write directly into caller-owned zeroized storage without an intermediate return copy.
    pub fn finalize(mut self) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        self.finalize_into(&mut out);
        out
    }

    /// Computes `SHA-256(data)` directly into `out` without a by-value digest copy.
    pub fn digest_into(data: &[u8], out: &mut [u8; Self::DIGEST_LEN]) {
        Self::digest_chunks_into(&[data], out);
    }

    /// Computes `SHA-256(chunks[0] || chunks[1] || ...)` directly into `out`.
    pub fn digest_chunks_into(chunks: &[&[u8]], out: &mut [u8; Self::DIGEST_LEN]) {
        let mut hasher = Self::new();
        for &chunk in chunks {
            hasher.update(chunk);
        }
        hasher.finalize_into(out);
    }

    /// Computes `SHA-256(data)` in one shot.
    pub fn digest(data: &[u8]) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        Self::digest_into(data, &mut out);
        out
    }

    /// Computes `SHA-256(chunks[0] || chunks[1] || ...)` in one shot.
    pub fn digest_chunks(chunks: &[&[u8]]) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        Self::digest_chunks_into(chunks, &mut out);
        out
    }

    /// Executes the FIPS 140-3 known-answer self-test (CAST) for SHA-256.
    ///
    /// Verifies both a single-block input (`"abc"`, FIPS 180-4) and a two-block input
    /// (`"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"`, 56 bytes) in constant time.
    pub fn self_test() -> Result<()> {
        const EXPECTED_ABC: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        const EXPECTED_TWO_BLOCK: [u8; 32] = [
            0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
            0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
            0x19, 0xdb, 0x06, 0xc1,
        ];

        let mut d1 = [0u8; Self::DIGEST_LEN];
        let mut d2 = [0u8; Self::DIGEST_LEN];
        Self::digest_into(b"abc", &mut d1);
        Self::digest_into(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut d2,
        );
        let ok = ct_eq_slice(&d1, &EXPECTED_ABC) & ct_eq_slice(&d2, &EXPECTED_TWO_BLOCK);
        if ok.into_bool() {
            Ok(())
        } else {
            Err(Error::SelfTestFailed)
        }
    }
}

impl Default for Sha256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha256 {
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
        self.total_bytes = 0;
        self.finalized = true;
    }
}

impl Drop for Sha256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256([REDACTED])")
    }
}

/// FIPS 180-4 Section 6.2.2 SHA-256 compression function on a single 64-byte block.
#[inline(never)]
#[allow(clippy::many_single_char_names)]
pub(crate) fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    // Only the last 16 schedule words are live (FIPS 180-4, section 6.2.2).
    let mut w = [0u32; 16];
    for (slot, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *slot = u32::from_be_bytes(*chunk);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for (i, &k) in K.iter().enumerate() {
        let slot = i & 15;
        if i >= 16 {
            let x = w[(i - 15) & 15];
            let y = w[(i - 2) & 15];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[slot] = w[slot]
                .wrapping_add(s0)
                .wrapping_add(w[(i - 7) & 15])
                .wrapping_add(s1);
        }
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(w[slot]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    // Reload the chaining words directly from `*state` (which `Sha256::zeroize` wipes) rather than
    // allowing LLVM to spill hoisted copies of `state[1..8]` onto an unzeroized stack slot across
    // the 64-round loop.
    let state = core::hint::black_box(state);
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);

    w.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_split_with_empty_update_and_reset() {
        let data: [u8; 129] = core::array::from_fn(|i| i.to_le_bytes()[0]);
        let mut h = Sha256::default();
        for len in 0..=data.len() {
            let expected = Sha256::digest(&data[..len]);
            let mut contiguous = Sha256::new();
            contiguous.update(&data[..len]);
            for split in 0..=len {
                h.reset();
                h.update(&data[..split]);
                h.update(&[]);
                h.update(&data[split..len]);
                // All splits must leave the same live state. Bytes beyond the
                // buffered prefix are overwritten during finalization.
                let used = contiguous.buffered_len();
                assert_eq!(h.total_bytes, contiguous.total_bytes);
                assert_eq!(h.state, contiguous.state, "len {len} split {split}");
                assert_eq!(h.block[..used], contiguous.block[..used]);
                assert!(!h.finalized && !h.overflowed);
                // Interpret finalization and the wipe once per length in Miri.
                // Native runs also check the digest and wipe after every split.
                if cfg!(miri) && split != len / 2 {
                    continue;
                }
                let mut out = [0; 32];
                assert_eq!(h.try_finalize_into(&mut out), Ok(()));
                assert_eq!(out, expected, "len {len} split {split}");
                assert_eq!(h.state, [0; 8]);
                assert_eq!(h.block, [0; 64]);
                assert_eq!(h.total_bytes, 0);
            }
        }
        h.reset();
        h.update(&data[..79]);
        h.reset();
        assert_eq!(h.block, [0; 64]);
        h.total_bytes = Sha256::MAX_MESSAGE_BYTES;
        assert_eq!(h.try_update(&[1]), Err(Error::DrbgInvalidRequest));
        h.reset();
        assert_eq!(h.finalize(), Sha256::digest(&[]));
    }

    fn to_hex(bytes: &[u8; 32]) -> [u8; 64] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 64];
        for (i, &b) in bytes.iter().enumerate() {
            out[2 * i] = HEX[usize::from(b >> 4)];
            out[2 * i + 1] = HEX[usize::from(b & 0x0f)];
        }
        out
    }

    #[test]
    fn sha256_self_test_and_streaming_boundaries() {
        assert_eq!(Sha256::self_test(), Ok(()));

        // Padding and block boundary lengths: 55, 56, 63, 64, 65 bytes (independently verified).
        let cases: &[(usize, &str)] = &[
            (
                55,
                "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
            ),
            (
                56,
                "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
            ),
            (
                63,
                "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055",
            ),
            (
                64,
                "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
            ),
            (
                65,
                "aacca6ff74fdbb296d165a45cecfa04e5127bc008770fbbdd48006f2d2fae95e",
            ),
        ];

        for &(len, expected) in cases {
            let mut msg = [0u8; 65];
            for (i, slot) in msg[..len].iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                {
                    *slot = (i.wrapping_mul(7).wrapping_add(3)) as u8;
                }
            }
            let oneshot = Sha256::digest(&msg[..len]);
            assert_eq!(&to_hex(&oneshot)[..], expected.as_bytes());

            // Split across multiple updates including 1-byte and near-boundary chunks.
            let mut streamed = Sha256::new();
            assert_eq!(streamed.try_update(&msg[..1]), Ok(()));
            assert_eq!(streamed.try_update(&msg[1..len - 1]), Ok(()));
            assert_eq!(streamed.try_update(&msg[len - 1..len]), Ok(()));
            let mut out = [0u8; 32];
            assert_eq!(streamed.try_finalize_into(&mut out), Ok(()));
            assert_eq!(out, oneshot);

            // Post-finalize update and double-finalize are rejected until reset().
            assert_eq!(streamed.try_update(b"more"), Err(Error::DrbgInvalidRequest));
            assert_eq!(
                streamed.try_finalize_into(&mut out),
                Err(Error::DrbgInvalidRequest)
            );
            streamed.reset();
            assert_eq!(streamed.try_update(&msg[..len]), Ok(()));
            assert_eq!(streamed.try_finalize_into(&mut out), Ok(()));
            assert_eq!(out, oneshot);
        }
    }

    #[test]
    fn sha256_rejects_message_length_above_2_to_61_minus_1_bytes() {
        let mut h = Sha256::new();
        h.total_bytes = Sha256::MAX_MESSAGE_BYTES;
        assert_eq!(h.try_update(&[0u8; 1]), Err(Error::DrbgInvalidRequest));
        let mut out = [0xAAu8; 32];
        assert_eq!(
            h.try_finalize_into(&mut out),
            Err(Error::DrbgInvalidRequest)
        );
        // Output buffer untouched on fallible error.
        assert_eq!(out, [0xAAu8; 32]);
    }
}
