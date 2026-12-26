//! **NIST FIPS 198-1 HMAC-SHA-256** keyed-hash message authentication code.
//!
//! Shared primitive for both SP 800-90A Rev. 1 `HMAC_DRBG(SHA-256)` and FIPS 140-3
//! software integrity verification. Per FIPS 140-3 IG 10.2.A, [`HmacSha256::self_test`]
//! MUST execute before any integrity verification that relies on this implementation.

use core::fmt;

use quantaegis_core::ct::{Choice, ct_eq_slice};
use quantaegis_core::{Error, Result, SecretBytes, Zeroize};

use crate::sha256::Sha256;

/// Streaming **HMAC-SHA-256** authentication context (`FIPS 198-1, Section 4`).
///
/// Key-derived inner and outer hash states are automatically zeroized on drop. To avoid moving
/// key-derived hash states across stack frames, callers in FIPS boundary code should create an
/// [`HmacSha256::uninitialized`] slot and initialize it in place via [`HmacSha256::init_into`],
/// or use [`HmacSha256::mac_into`] / [`HmacSha256::mac_chunks_into`].
pub struct HmacSha256 {
    // The inner hash rejects updates and finalization until initialized
    // and again after finalization or explicit zeroization.
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    /// Output tag length in bytes (`32` bytes / `256` bits).
    pub const TAG_LEN: usize = Sha256::DIGEST_LEN;

    /// Underlying hash block length in bytes (`64` bytes).
    pub const BLOCK_LEN: usize = Sha256::BLOCK_LEN;

    /// Creates an uninitialized HMAC-SHA-256 slot that rejects updates and finalization until
    /// initialized in place via [`Self::init_into`].
    #[inline]
    pub const fn uninitialized() -> Self {
        Self {
            inner: Sha256::inactive(),
            outer: Sha256::inactive(),
        }
    }

    /// Initializes `self` in place with `key`, avoiding by-value stack moves of key-derived
    /// `ipad`/`opad` hash states.
    ///
    /// Keys longer than 64 bytes are hashed directly into a zeroized stack buffer per FIPS 198-1
    /// Table 1 Step 2; shorter keys (including 0-byte keys for non-approved low-level testing)
    /// are zero-padded to 64 bytes. Approved-mode minimum key length policies (`>= 112` bits) are
    /// enforced by the FIPS module boundary layer.
    pub fn init_into(&mut self, key: &[u8]) {
        // reset() wipes the previous state and block before installing the IV.
        self.inner.reset();
        self.outer.reset();
        let mut pad = SecretBytes::new([0u8; Self::BLOCK_LEN]);
        if key.len() > Self::BLOCK_LEN {
            let (halves, _) = pad.expose_secret_mut().as_chunks_mut::<{ Self::TAG_LEN }>();
            Sha256::digest_into(key, &mut halves[0]);
        } else {
            pad.expose_secret_mut()[..key.len()].copy_from_slice(key);
        }

        // FIPS 198-1, Section 4. Absorb the entire inner pad before deriving
        // the outer pad in the same zeroizing buffer.
        for byte in pad.expose_secret_mut() {
            *byte ^= 0x36;
        }
        self.inner.update(pad.expose_secret());
        for byte in pad.expose_secret_mut() {
            *byte ^= 0x36 ^ 0x5c;
        }
        self.outer.update(pad.expose_secret());
    }

    /// Initializes a new HMAC-SHA-256 context with `key`.
    ///
    /// For FIPS boundary code handling secret keys, prefer [`Self::uninitialized`] +
    /// [`Self::init_into`] or [`Self::mac_into`] to initialize states in their resting place.
    pub fn new(key: &[u8]) -> Self {
        let mut ctx = Self::uninitialized();
        ctx.init_into(key);
        ctx
    }

    // HMAC_DRBG step 4 only. The pad states belong to this request and
    // are wiped before the next key update, including on an early exit.
    pub(super) fn generate_blocks(
        key: &[u8; Self::TAG_LEN],
        value: &mut [u8; Self::TAG_LEN],
        mut out: &mut [u8],
    ) {
        if out.is_empty() {
            return;
        }
        let mut mac = Self::uninitialized();
        mac.init_into(key);
        while out.len() > Self::TAG_LEN {
            let mut inner = SecretBytes::new([0; Self::TAG_LEN]);
            mac.inner.finish_after_pad(value, inner.expose_secret_mut());
            mac.outer.finish_after_pad(inner.expose_secret(), value);
            let (dst, rest) = out.split_at_mut(Self::TAG_LEN);
            dst.copy_from_slice(value);
            out = rest;
        }
        // Consume the original contexts for the final (possibly partial)
        // block. A one-block request never copies the pad states.
        mac.update(value);
        mac.finalize_into(value);
        out.copy_from_slice(&value[..out.len()]);
    }

    /// Absorbs `data` into the inner HMAC hash, rejecting uninitialized or finalized contexts.
    #[inline]
    pub fn try_update(&mut self, data: &[u8]) -> Result<()> {
        self.inner.try_update(data)
    }

    /// Absorbs `data` into the inner HMAC hash.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let _ = self.try_update(data);
    }

    /// Finalizes the authentication tag directly into `out`, zeroizes internal states, and marks
    /// the context finalized until [`Self::init_into`] is called again.
    pub fn try_finalize_into(&mut self, out: &mut [u8; Self::TAG_LEN]) -> Result<()> {
        let mut inner_digest = SecretBytes::new([0u8; Self::TAG_LEN]);
        self.inner
            .try_finalize_into(inner_digest.expose_secret_mut())?;
        self.outer.try_update(inner_digest.expose_secret())?;
        self.outer.try_finalize_into(out)?;
        Ok(())
    }

    /// Finalizes the authentication tag directly into `out` and zeroizes internal states.
    ///
    /// If uninitialized or already finalized, zeroes `out`.
    #[inline]
    pub fn finalize_into(&mut self, out: &mut [u8; Self::TAG_LEN]) {
        if self.try_finalize_into(out).is_err() {
            out.zeroize();
        }
    }

    /// Finalizes the HMAC context and returns the 32-byte tag.
    pub fn finalize(mut self) -> [u8; Self::TAG_LEN] {
        let mut out = [0u8; Self::TAG_LEN];
        self.finalize_into(&mut out);
        out
    }

    /// Computes `HMAC-SHA-256(key, data)` directly into `out` without moving key states or tag.
    pub fn mac_into(key: &[u8], data: &[u8], out: &mut [u8; Self::TAG_LEN]) {
        Self::mac_chunks_into(key, &[data], out);
    }

    /// Computes `HMAC-SHA-256(key, chunks[0] || chunks[1] || ...)` directly into `out`.
    pub fn mac_chunks_into(key: &[u8], chunks: &[&[u8]], out: &mut [u8; Self::TAG_LEN]) {
        let mut ctx = Self::uninitialized();
        ctx.init_into(key);
        for &chunk in chunks {
            ctx.update(chunk);
        }
        ctx.finalize_into(out);
    }

    /// Computes `HMAC-SHA-256(key, data)` in one shot.
    pub fn mac(key: &[u8], data: &[u8]) -> [u8; Self::TAG_LEN] {
        let mut out = [0u8; Self::TAG_LEN];
        Self::mac_into(key, data, &mut out);
        out
    }

    /// Computes `HMAC-SHA-256(key, chunks[0] || chunks[1] || ...)` in one shot.
    pub fn mac_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; Self::TAG_LEN] {
        let mut out = [0u8; Self::TAG_LEN];
        Self::mac_chunks_into(key, chunks, &mut out);
        out
    }

    /// Computes `HMAC-SHA-256(key, data)` directly into zeroized storage and compares against
    /// `expected_tag` in constant time.
    pub fn verify(key: &[u8], data: &[u8], expected_tag: &[u8; Self::TAG_LEN]) -> Choice {
        let mut computed = SecretBytes::new([0u8; Self::TAG_LEN]);
        Self::mac_into(key, data, computed.expose_secret_mut());
        ct_eq_slice(computed.expose_secret(), expected_tag)
    }

    /// Executes the FIPS 140-3 known-answer self-test (CAST) for HMAC-SHA-256.
    ///
    /// Covers both a **256-bit (32-byte) approved-strength key** (meeting FIPS 140-3's minimum
    /// approved key-length requirement for pre-integrity HMAC CAST) and a **131-byte key**
    /// exceeding the 64-byte block size (RFC 4231 Test Case 6) in constant time.
    ///
    /// Per FIPS 140-3 IG 10.2.A, this CAST MUST succeed before running any software integrity
    /// check that relies on `HmacSha256`.
    pub fn self_test() -> Result<()> {
        // 32-byte (256-bit) approved key KAT (independently verified against Python hmac/hashlib).
        const KEY_32B: [u8; 32] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
            0x2c, 0x2d, 0x2e, 0x2f,
        ];
        const MSG_32B: &[u8] = b"quantaegis-fips-hmac-sha256-cast-v1";
        const EXPECTED_32B: [u8; 32] = [
            0xb2, 0x96, 0xd1, 0xc0, 0x7a, 0xc8, 0x37, 0xf5, 0xe5, 0xf6, 0x83, 0x2a, 0xf6, 0xdf,
            0x45, 0x3b, 0x99, 0x3f, 0x6a, 0xd2, 0x13, 0x2e, 0x77, 0xf7, 0xc5, 0x71, 0x59, 0x6c,
            0x4c, 0x0b, 0x98, 0xc5,
        ];
        // RFC 4231 Test Case 6 (131-byte key > 64-byte block size).
        const EXPECTED_TC6: [u8; 32] = [
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
            0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
            0x0e, 0xe3, 0x7f, 0x54,
        ];

        let mut t1 = [0u8; Self::TAG_LEN];
        Self::mac_into(&KEY_32B, MSG_32B, &mut t1);

        let long_key = [0xaau8; 131];
        let mut t6 = [0u8; Self::TAG_LEN];
        Self::mac_into(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            &mut t6,
        );

        let ok = ct_eq_slice(&t1, &EXPECTED_32B) & ct_eq_slice(&t6, &EXPECTED_TC6);
        if ok.into_bool() {
            Ok(())
        } else {
            Err(Error::SelfTestFailed)
        }
    }
}

impl Zeroize for HmacSha256 {
    #[inline]
    fn zeroize(&mut self) {
        self.inner.zeroize();
        self.outer.zeroize();
    }
}

impl Drop for HmacSha256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for HmacSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha256([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_blocks_match_individual_macs_and_preserve_tail() {
        let key = [0x51; 32];
        // Each request starts from the same value and consumes a prefix of
        // the same sequence. Compute each independent reference MAC only once.
        let mut values = [[0x23; 32]; 6];
        for i in 1..values.len() {
            values[i] = HmacSha256::mac(&key, &values[i - 1]);
        }
        let expected = values[1..].as_flattened();
        for len in 0..=130 {
            let mut value = values[0];
            let mut actual = [0xa5; 131];
            HmacSha256::generate_blocks(&key, &mut value, &mut actual[..len]);
            assert_eq!(actual[..len], expected[..len], "len {len}");
            assert!(actual[len..].iter().all(|&byte| byte == 0xa5), "len {len}");
            assert_eq!(value, values[len.div_ceil(32)], "len {len}");
        }
    }

    #[test]
    fn rekey_live_and_zeroized_contexts() {
        let mut ctx = HmacSha256::new(&[0x51; 32]);
        ctx.update(&[2; 79]);
        ctx.init_into(b"second");
        ctx.update(b"test");
        let mut out = [0; 32];
        assert_eq!(ctx.try_finalize_into(&mut out), Ok(()));
        assert_eq!(out, HmacSha256::mac(b"second", b"test"));
        ctx.init_into(b"third");
        ctx.update(b"unfinished");
        ctx.zeroize();
        assert_eq!(ctx.try_update(b"x"), Err(Error::DrbgInvalidRequest));
        assert_eq!(
            ctx.try_finalize_into(&mut out),
            Err(Error::DrbgInvalidRequest)
        );
        assert_eq!(out, HmacSha256::mac(b"second", b"test"));
        ctx.init_into(b"fourth");
        assert_eq!(ctx.finalize(), HmacSha256::mac(b"fourth", b""));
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
    fn hmac_sha256_self_test_key_boundaries_and_lifecycle() {
        assert_eq!(HmacSha256::self_test(), Ok(()));

        // Independent Python reference values for 0 B, 64 B, and 65 B keys.
        let t0 = HmacSha256::mac(b"", b"abc");
        assert_eq!(
            &to_hex(&t0)[..],
            b"fd7adb152c05ef80dccf50a1fa4c05d5a3ec6da95575fc312ae7c5d091836351"
        );
        let t64 = HmacSha256::mac(&[0x42u8; 64], b"abc");
        assert_eq!(
            &to_hex(&t64)[..],
            b"50f0e0ea48e489e346ef8a73ee3054aec3bd4a48b35f3462c60fb5238071027c"
        );
        let t65 = HmacSha256::mac(&[0x42u8; 65], b"abc");
        assert_eq!(
            &to_hex(&t65)[..],
            b"6cd602fe782b1354cb4ac34e0d625cfd2ea0dcefdae7ebb6b0977e3d729bc9f0"
        );

        // Uninitialized and post-finalize contexts reject updates and finalization.
        let mut ctx = HmacSha256::uninitialized();
        let mut out = [0xEEu8; 32];
        assert_eq!(ctx.try_update(b"abc"), Err(Error::DrbgInvalidRequest));
        assert_eq!(
            ctx.try_finalize_into(&mut out),
            Err(Error::DrbgInvalidRequest)
        );
        assert_eq!(out, [0xEEu8; 32]);

        ctx.init_into(&[0x42u8; 64]);
        assert_eq!(ctx.try_update(b"a"), Ok(()));
        assert_eq!(ctx.try_update(b"bc"), Ok(()));
        assert_eq!(ctx.try_finalize_into(&mut out), Ok(()));
        assert_eq!(out, t64);
        assert_eq!(ctx.try_update(b"more"), Err(Error::DrbgInvalidRequest));
        assert_eq!(
            ctx.try_finalize_into(&mut out),
            Err(Error::DrbgInvalidRequest)
        );

        assert!(HmacSha256::verify(&[0x42u8; 64], b"abc", &t64).into_bool());
        let mut bad = t64;
        bad[0] ^= 0x01;
        assert!(!HmacSha256::verify(&[0x42u8; 64], b"abc", &bad).into_bool());
    }
}
