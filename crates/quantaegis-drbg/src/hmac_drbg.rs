//! **NIST SP 800-90A Rev. 1 `HMAC_DRBG(SHA-256)`** with **SP 800-90C** reseed-budget enforcement.
//!
//! Implements SP 800-90A Rev. 1 Section 10.1.2 (`HMAC_DRBG_Update`, `HMAC_DRBG_Instantiate`,
//! `HMAC_DRBG_Reseed`, `HMAC_DRBG_Generate`) and Section 11.3 health-check KATs in pure `#![no_std]`
//! Rust with zero external dependencies and zero heap allocation.
//!
//! # SP 800-90A / SP 800-90C Alignment
//! - For 256-bit security strength (`RBG2`), initialization requires at least **384 bits (48 bytes)**
//!   of min-entropy ([`HmacDrbgSha256::instantiate_rbg2_in_place`]) or `>= 32` bytes entropy plus a
//!   `>= 16` byte nonce satisfying SP 800-90A Section 8.6.7 uniqueness/entropy requirements
//!   ([`HmacDrbgSha256::instantiate_in_place`]).
//! - Reseeding requires at least **256 bits (32 bytes)** of fresh min-entropy.
//! - After emitting **`2^17` bits (16,384 bytes)** since the last instantiation or reseed, the DRBG
//!   returns [`Error::DrbgReseedRequired`] before any subsequent `generate` call until reseeded
//!   (SP 800-90C §§5.2.3–5.3). A single request crossing the threshold completes (up to
//!   `MAX_BYTES_PER_REQUEST`), and the following `generate` call requires a reseed first.
//! - Zero-byte `generate` requests follow SP 800-90A §10.1.2.5: they still check preconditions,
//!   reseed when prediction resistance is enabled, advance `(K, V)` via backtracking-resistant
//!   `Update`, and increment `reseed_counter`.
//! - Once [`Zeroize::zeroize`] is called, the instance transitions to the uninitialized state and
//!   rejects all `generate`, `generate_with_prediction_resistance`, and `reseed` calls until
//!   explicitly re-instantiated in place.

use core::fmt;

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, Zeroize};

use crate::hmac::HmacSha256;

/// NIST SP 800-90A Rev. 1 `HMAC_DRBG(SHA-256)` state (`K`, `V`, counters, lifecycle flag).
///
/// All internal secret state (`key`, `val`, counters) is automatically zeroized on drop.
/// For FIPS module boundaries, prefer [`Self::uninitialized`] combined with
/// [`Self::instantiate_in_place`] or [`Self::instantiate_rbg2_in_place`] so `(K, V)` are
/// initialized directly in their final resting place without by-value stack moves.
pub struct HmacDrbgSha256 {
    key: [u8; Self::OUT_LEN],
    val: [u8; Self::OUT_LEN],
    reseed_counter: u64,
    bytes_since_reseed: u64,
    prediction_resistance: bool,
    initialized: bool,
}

impl HmacDrbgSha256 {
    /// Maximum supported DRBG security strength in bits (`256`, SP 800-90A Rev. 1 Table 2).
    pub const SECURITY_STRENGTH_BITS: usize = 256;

    /// Underlying HMAC-SHA-256 output block size in bytes (`32`).
    pub const OUT_LEN: usize = HmacSha256::TAG_LEN;

    /// Minimum entropy input length in bytes (`32` bytes / `256` bits, SP 800-90A Rev. 1 Table 2).
    pub const MIN_ENTROPY_LEN: usize = 32;

    /// Minimum nonce length in bytes (`16` bytes / `128` bits, SP 800-90A Rev. 1 Section 8.6.7).
    pub const MIN_NONCE_LEN: usize = 16;

    /// Minimum initialization min-entropy in bytes for 256-bit RBG2 (`48` bytes / `384` bits,
    /// SP 800-90C Section 5.2.3).
    pub const RBG2_INIT_MIN_ENTROPY_LEN: usize = 48;

    /// Maximum output length per single `generate` request (`65,536` bytes = `2^19` bits,
    /// SP 800-90A Rev. 1 Table 2).
    pub const MAX_BYTES_PER_REQUEST: usize = 65_536;

    /// Maximum `reseed_counter` before a reseed is mandatory (`2^48`, SP 800-90A Rev. 1 Table 2).
    pub const MAX_RESEED_INTERVAL: u64 = 1u64 << 48;

    /// SP 800-90C Sections 5.2.3–5.3 output threshold (`16,384` bytes = `2^17` bits): once total
    /// output since instantiation or last reseed reaches this threshold, the next `generate` call
    /// requires a reseed first.
    pub const SP800_90C_RESEED_BYTES: u64 = 16_384;

    /// Maximum length in bytes accepted for any single input (`entropy`, `nonce`,
    /// `personalization`, or `additional_input`), safely below the SP 800-90A `2^35`-bit ceiling.
    pub const MAX_INPUT_LEN: usize = 1 << 30;

    /// Creates an uninitialized DRBG slot (`initialized == false`).
    ///
    /// All `generate`, `generate_with_prediction_resistance`, and `reseed` calls fail with
    /// [`Error::DrbgInvalidRequest`] until [`Self::instantiate_in_place`] or
    /// [`Self::instantiate_rbg2_in_place`] succeeds.
    #[inline]
    pub const fn uninitialized() -> Self {
        Self {
            key: [0u8; Self::OUT_LEN],
            val: [0u8; Self::OUT_LEN],
            reseed_counter: 0,
            bytes_since_reseed: 0,
            prediction_resistance: false,
            initialized: false,
        }
    }

    /// Instantiates `self` **in place** (`SP 800-90A Rev. 1, Section 10.1.2.3`), avoiding
    /// by-value stack moves of `(K, V)`.
    ///
    /// Enforces:
    /// - `entropy.len() >= 32` (256 bits)
    /// - `nonce.len() >= 16` (128 bits; caller MUST guarantee SP 800-90A §8.6.7 nonce uniqueness
    ///   or `>= 128` bits of min-entropy so the nonce does not repeat across instantiations)
    /// - each input `<= MAX_INPUT_LEN`
    ///
    /// On error, `self` is left zeroized and uninitialized.
    pub fn instantiate_in_place(
        &mut self,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
        prediction_resistance: bool,
    ) -> Result<()> {
        self.zeroize();
        if entropy.len() < Self::MIN_ENTROPY_LEN
            || nonce.len() < Self::MIN_NONCE_LEN
            || entropy.len() > Self::MAX_INPUT_LEN
            || nonce.len() > Self::MAX_INPUT_LEN
            || personalization.len() > Self::MAX_INPUT_LEN
        {
            return Err(Error::DrbgInvalidRequest);
        }

        self.key.fill(0x00);
        self.val.fill(0x01);
        self.update(&[entropy, nonce, personalization]);
        self.reseed_counter = 1;
        self.bytes_since_reseed = 0;
        self.prediction_resistance = prediction_resistance;
        self.initialized = true;
        Ok(())
    }

    /// Instantiates `self` **in place** for a 256-bit **SP 800-90C RBG2** construction.
    ///
    /// Requires at least **384 bits (48 bytes)** of min-entropy in `entropy` (combining the
    /// 256-bit security strength and 128-bit nonce entropy per SP 800-90C §5.2.3).
    /// On error, `self` is left zeroized and uninitialized.
    pub fn instantiate_rbg2_in_place(
        &mut self,
        entropy: &[u8],
        personalization: &[u8],
        prediction_resistance: bool,
    ) -> Result<()> {
        self.zeroize();
        if entropy.len() < Self::RBG2_INIT_MIN_ENTROPY_LEN
            || entropy.len() > Self::MAX_INPUT_LEN
            || personalization.len() > Self::MAX_INPUT_LEN
        {
            return Err(Error::DrbgInvalidRequest);
        }

        self.key.fill(0x00);
        self.val.fill(0x01);
        self.update(&[entropy, personalization]);
        self.reseed_counter = 1;
        self.bytes_since_reseed = 0;
        self.prediction_resistance = prediction_resistance;
        self.initialized = true;
        Ok(())
    }

    /// Convenience constructor delegating to [`Self::instantiate_in_place`].
    ///
    /// Prefer [`Self::uninitialized`] + [`Self::instantiate_in_place`] in FIPS boundary code to
    /// initialize `(K, V)` directly in their final storage without a `Result<Self>` stack move.
    pub fn instantiate(
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
        prediction_resistance: bool,
    ) -> Result<Self> {
        let mut drbg = Self::uninitialized();
        drbg.instantiate_in_place(entropy, nonce, personalization, prediction_resistance)?;
        Ok(drbg)
    }

    /// Convenience constructor delegating to [`Self::instantiate_rbg2_in_place`].
    ///
    /// Prefer [`Self::uninitialized`] + [`Self::instantiate_rbg2_in_place`] in FIPS boundary code.
    pub fn instantiate_rbg2(
        entropy: &[u8],
        personalization: &[u8],
        prediction_resistance: bool,
    ) -> Result<Self> {
        let mut drbg = Self::uninitialized();
        drbg.instantiate_rbg2_in_place(entropy, personalization, prediction_resistance)?;
        Ok(drbg)
    }

    /// Reseeds an initialized DRBG with at least **256 bits (32 bytes)** of fresh entropy
    /// (`SP 800-90A Rev. 1, Section 10.1.2.4`).
    ///
    /// Returns [`Error::DrbgInvalidRequest`] if the DRBG is uninitialized/zeroized or inputs
    /// violate length bounds.
    pub fn reseed(&mut self, entropy: &[u8], additional_input: &[u8]) -> Result<()> {
        if !self.initialized
            || entropy.len() < Self::MIN_ENTROPY_LEN
            || entropy.len() > Self::MAX_INPUT_LEN
            || additional_input.len() > Self::MAX_INPUT_LEN
        {
            return Err(Error::DrbgInvalidRequest);
        }

        self.update(&[entropy, additional_input]);
        self.reseed_counter = 1;
        self.bytes_since_reseed = 0;
        Ok(())
    }

    /// Generates pseudorandom bytes into `out` (`SP 800-90A Rev. 1, Section 10.1.2.5`).
    ///
    /// On any error, `out` is left unmodified:
    /// - [`Error::DrbgInvalidRequest`] if uninitialized/zeroized or `out.len() > MAX_BYTES_PER_REQUEST`
    ///   or `additional_input.len() > MAX_INPUT_LEN`.
    /// - [`Error::DrbgReseedRequired`] if configured with `prediction_resistance == true`,
    ///   `reseed_counter > MAX_RESEED_INTERVAL`, or `bytes_since_reseed >= SP800_90C_RESEED_BYTES`.
    ///
    /// Note: a 0-byte `out` slice still executes SP 800-90A §10.1.2.5 state update and increments
    /// `reseed_counter` without emitting bytes.
    pub fn generate(&mut self, out: &mut [u8], additional_input: &[u8]) -> Result<()> {
        if !self.initialized {
            return Err(Error::DrbgInvalidRequest);
        }
        if self.prediction_resistance || self.needs_reseed() {
            return Err(Error::DrbgReseedRequired);
        }
        if out.len() > Self::MAX_BYTES_PER_REQUEST || additional_input.len() > Self::MAX_INPUT_LEN {
            return Err(Error::DrbgInvalidRequest);
        }
        self.generate_inner(out, additional_input);
        Ok(())
    }

    /// Reseeds an initialized DRBG with fresh `entropy` and generates pseudorandom bytes into
    /// `out` (`SP 800-90A Rev. 1, Section 9.3.1` with prediction resistance).
    ///
    /// Per SP 800-90A Rev. 1 Section 9.3.1 Step 5, returns [`Error::DrbgInvalidRequest`] without
    /// modifying state or `out` if `prediction_resistance == false` on this instance, if the DRBG
    /// is uninitialized/zeroized, or if length bounds are violated. Note: a 0-byte `out` slice
    /// still reseeds and advances internal state per SP 800-90A §9.3.1.
    pub fn generate_with_prediction_resistance(
        &mut self,
        out: &mut [u8],
        entropy: &[u8],
        additional_input: &[u8],
    ) -> Result<()> {
        if !self.initialized
            || !self.prediction_resistance
            || out.len() > Self::MAX_BYTES_PER_REQUEST
            || entropy.len() < Self::MIN_ENTROPY_LEN
            || entropy.len() > Self::MAX_INPUT_LEN
            || additional_input.len() > Self::MAX_INPUT_LEN
        {
            return Err(Error::DrbgInvalidRequest);
        }

        // SP 800-90A §9.3.1 Step 7: reseed with (entropy_input, additional_input), then
        // generate with empty additional_input.
        self.reseed(entropy, additional_input)?;
        self.generate_inner(out, &[]);
        Ok(())
    }

    /// Returns `true` if this DRBG is currently instantiated and usable.
    #[inline]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the current SP 800-90A `reseed_counter`.
    #[inline]
    pub const fn reseed_counter(&self) -> u64 {
        self.reseed_counter
    }

    /// Returns the cumulative number of bytes generated since instantiation or the last reseed.
    #[inline]
    pub const fn bytes_since_reseed(&self) -> u64 {
        self.bytes_since_reseed
    }

    /// Returns `true` if the DRBG is uninitialized or must be reseeded before calling
    /// [`Self::generate`].
    #[inline]
    pub const fn needs_reseed(&self) -> bool {
        !self.initialized
            || self.reseed_counter > Self::MAX_RESEED_INTERVAL
            || self.bytes_since_reseed >= Self::SP800_90C_RESEED_BYTES
    }

    /// Returns whether this instance enforces prediction resistance on every generate call.
    #[inline]
    pub const fn prediction_resistance(&self) -> bool {
        self.prediction_resistance
    }

    /// SP 800-90A Rev. 1 Section 10.1.2.2 `HMAC_DRBG_Update(provided_data, K, V)`.
    ///
    /// Reuses a single in-place [`HmacSha256`] slot without allocating or moving key-derived states.
    fn update(&mut self, provided_chunks: &[&[u8]]) {
        let has_data = provided_chunks.iter().any(|c| !c.is_empty());
        let mut mac = HmacSha256::uninitialized();

        // Step 1: K = HMAC(K, V || 0x00 || provided_data)
        mac.init_into(&self.key);
        mac.update(&self.val);
        mac.update(&[0x00u8]);
        for &chunk in provided_chunks {
            if !chunk.is_empty() {
                mac.update(chunk);
            }
        }
        mac.finalize_into(&mut self.key);

        // Step 2: V = HMAC(K, V)
        mac.init_into(&self.key);
        mac.update(&self.val);
        mac.finalize_into(&mut self.val);

        // Step 3: If provided_data == Null, return (K, V).
        if !has_data {
            return;
        }

        // Step 4: K = HMAC(K, V || 0x01 || provided_data)
        mac.init_into(&self.key);
        mac.update(&self.val);
        mac.update(&[0x01u8]);
        for &chunk in provided_chunks {
            if !chunk.is_empty() {
                mac.update(chunk);
            }
        }
        mac.finalize_into(&mut self.key);

        // Step 5: V = HMAC(K, V)
        mac.init_into(&self.key);
        mac.update(&self.val);
        mac.finalize_into(&mut self.val);
    }

    /// Core SP 800-90A Rev. 1 Section 10.1.2.5 generate steps 2–7 (after precondition checks).
    fn generate_inner(&mut self, out: &mut [u8], additional_input: &[u8]) {
        // Step 2: If additional_input != Null, (K, V) = HMAC_DRBG_Update(additional_input, K, V).
        if !additional_input.is_empty() {
            self.update(&[additional_input]);
        }

        // Step 4: While len(temp) < requested_number_of_bits: V = HMAC(K, V); temp = temp || V.
        let mut mac = HmacSha256::uninitialized();
        let mut offset = 0usize;
        while offset < out.len() {
            mac.init_into(&self.key);
            mac.update(&self.val);
            mac.finalize_into(&mut self.val);

            let take = (out.len() - offset).min(Self::OUT_LEN);
            out[offset..offset + take].copy_from_slice(&self.val[..take]);
            offset += take;
        }

        // Step 6: (K, V) = HMAC_DRBG_Update(additional_input, K, V) for backtracking resistance.
        if additional_input.is_empty() {
            self.update(&[]);
        } else {
            self.update(&[additional_input]);
        }

        // Step 7: reseed_counter = reseed_counter + 1, plus SP 800-90C cumulative output tracking.
        self.reseed_counter = self.reseed_counter.saturating_add(1);
        self.bytes_since_reseed = self
            .bytes_since_reseed
            .saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX));
    }

    /// Executes the **FIPS 140-3 / SP 800-90A Rev. 1 Section 11.3** DRBG self-test (CAST +
    /// health check).
    ///
    /// Uses independently computed fixed test inputs (verified against Python's `hmac`/`hashlib`
    /// SP 800-90A reference) to exercise all operational paths in constant time:
    /// 1. `instantiate_in_place` → `reseed` → `generate` → `generate` KAT.
    /// 2. `instantiate_rbg2_in_place` (384-bit RBG2 path) → `generate` → `reseed` → `generate` KAT.
    /// 3. `generate_with_prediction_resistance` KAT and prediction-resistance enforcement.
    /// 4. SP 800-90A §11.3 error-handling checks (short entropy, short RBG2 entropy, and post-
    ///    zeroization uninitialized rejection).
    #[allow(clippy::too_many_lines)]
    pub fn self_test() -> Result<()> {
        const ENT_INIT: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        const NONCE: [u8; 16] = [
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
            0x2e, 0x2f,
        ];
        const ENT_RBG2: [u8; 48] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
            0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        ];
        const PERSO: &[u8] = b"quantaegis-fips-drbg-cast-v1";
        const RBG2_PERSO: &[u8] = b"quantaegis-fips-rbg2-cast-v1";
        const ENT_RESEED: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        const ADD_1: &[u8] = b"cast-add-1";
        const ADD_2: &[u8] = b"cast-add-2";
        const RBG2_ADD_1: &[u8] = b"rbg2-reseed-add";
        const RBG2_ADD_2: &[u8] = b"rbg2-gen-add";

        const EXPECTED_GEN2: [u8; 64] = [
            0xbe, 0x5a, 0x8c, 0xd1, 0x05, 0x58, 0x51, 0xee, 0x70, 0xb0, 0x2f, 0x82, 0xa8, 0xbb,
            0x23, 0xd7, 0xed, 0x61, 0xce, 0x09, 0xd0, 0x81, 0x8d, 0x6c, 0x7b, 0x69, 0xfd, 0xf0,
            0xb0, 0xbe, 0x38, 0x0e, 0x77, 0x4b, 0xb6, 0x39, 0x38, 0x51, 0xc5, 0xeb, 0xe8, 0x26,
            0x05, 0x2c, 0x67, 0x1f, 0x21, 0x82, 0x4e, 0x43, 0xbb, 0x1e, 0x64, 0x34, 0xfb, 0x99,
            0x66, 0xb1, 0x8a, 0x24, 0x25, 0x01, 0xee, 0xf9,
        ];
        const EXPECTED_RBG2_G1: [u8; 32] = [
            0xeb, 0x35, 0xd3, 0x47, 0xf8, 0x3a, 0xeb, 0xe5, 0x6d, 0xfd, 0xab, 0xc7, 0x54, 0xaf,
            0x5d, 0xff, 0x23, 0x16, 0xa6, 0xb2, 0x8f, 0x58, 0x5e, 0x80, 0x21, 0x4e, 0x60, 0xac,
            0x97, 0x34, 0xc9, 0x4e,
        ];
        const EXPECTED_RBG2_G2: [u8; 64] = [
            0x31, 0x70, 0x0e, 0x73, 0xe2, 0x84, 0x32, 0xa6, 0xa0, 0x2a, 0x68, 0x04, 0x69, 0x9c,
            0x35, 0x1d, 0xb0, 0x8a, 0xbc, 0x56, 0x42, 0x64, 0x9b, 0x64, 0x50, 0xe2, 0x4f, 0x3c,
            0x2b, 0x55, 0xcf, 0xb5, 0x4b, 0x32, 0xda, 0xa8, 0x93, 0x87, 0x58, 0x6f, 0xe5, 0x4e,
            0xf4, 0xbc, 0x0a, 0x20, 0xad, 0x2d, 0xea, 0x73, 0xc8, 0xc7, 0x73, 0x22, 0xb5, 0x68,
            0x5e, 0x16, 0x80, 0x8b, 0xbb, 0x1f, 0xc2, 0xc3,
        ];
        const EXPECTED_PR_GEN: [u8; 32] = [
            0x89, 0x2b, 0x3f, 0xc1, 0x82, 0x3c, 0xf8, 0xf9, 0x05, 0x6e, 0x4b, 0xc5, 0x17, 0x96,
            0x4d, 0x99, 0x3f, 0xd1, 0x1b, 0xbc, 0xe7, 0x3f, 0x77, 0xc4, 0x24, 0xa6, 0xb4, 0x4e,
            0xf9, 0xa0, 0x8e, 0xc9,
        ];

        // 1. Standard Instantiate -> Reseed -> Generate -> Generate KAT.
        let mut drbg = Self::uninitialized();
        drbg.instantiate_in_place(&ENT_INIT, &NONCE, PERSO, false)
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.reseed(&ENT_RESEED, ADD_1)
            .map_err(|_| Error::SelfTestFailed)?;
        let mut out1 = [0u8; 64];
        let mut out2 = [0u8; 64];
        drbg.generate(&mut out1, ADD_1)
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.generate(&mut out2, ADD_2)
            .map_err(|_| Error::SelfTestFailed)?;
        let ok_non_pr = ct_eq_slice(&out2, &EXPECTED_GEN2);
        out1.zeroize();
        out2.zeroize();

        // 2. SP 800-90C RBG2 operational path: instantiate_rbg2 -> Generate -> Reseed -> Generate.
        drbg.instantiate_rbg2_in_place(&ENT_RBG2, RBG2_PERSO, false)
            .map_err(|_| Error::SelfTestFailed)?;
        let mut rbg2_g1 = [0u8; 32];
        let mut rbg2_g2 = [0u8; 64];
        drbg.generate(&mut rbg2_g1, &[])
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.reseed(&ENT_RESEED, RBG2_ADD_1)
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.generate(&mut rbg2_g2, RBG2_ADD_2)
            .map_err(|_| Error::SelfTestFailed)?;
        let ok_rbg2 =
            ct_eq_slice(&rbg2_g1, &EXPECTED_RBG2_G1) & ct_eq_slice(&rbg2_g2, &EXPECTED_RBG2_G2);
        rbg2_g1.zeroize();
        rbg2_g2.zeroize();

        // 3. Prediction-resistance KAT + enforcement check.
        drbg.instantiate_in_place(&ENT_INIT, &NONCE, PERSO, true)
            .map_err(|_| Error::SelfTestFailed)?;
        let mut pr_out = [0u8; 32];
        if drbg.generate(&mut pr_out, &[]) != Err(Error::DrbgReseedRequired) {
            return Err(Error::SelfTestFailed);
        }
        drbg.generate_with_prediction_resistance(&mut pr_out, &ENT_RESEED, ADD_1)
            .map_err(|_| Error::SelfTestFailed)?;
        let ok_pr = ct_eq_slice(&pr_out, &EXPECTED_PR_GEN);
        pr_out.zeroize();

        // 4. SP 800-90A §11.3 error-handling checks (including uninitialized-after-zeroize).
        drbg.zeroize();
        if drbg.generate(&mut pr_out, &[]) != Err(Error::DrbgInvalidRequest) {
            return Err(Error::SelfTestFailed);
        }
        if drbg.reseed(&ENT_RESEED, &[]) != Err(Error::DrbgInvalidRequest) {
            return Err(Error::SelfTestFailed);
        }
        if drbg.instantiate_in_place(&ENT_INIT[..31], &NONCE, &[], false)
            != Err(Error::DrbgInvalidRequest)
        {
            return Err(Error::SelfTestFailed);
        }
        if drbg.instantiate_rbg2_in_place(&ENT_INIT, &[], false) != Err(Error::DrbgInvalidRequest) {
            return Err(Error::SelfTestFailed);
        }

        if (ok_non_pr & ok_rbg2 & ok_pr).into_bool() {
            Ok(())
        } else {
            Err(Error::SelfTestFailed)
        }
    }
}

impl Zeroize for HmacDrbgSha256 {
    #[inline]
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.val.zeroize();
        self.reseed_counter = 0;
        self.bytes_since_reseed = 0;
        self.prediction_resistance = false;
        self.initialized = false;
    }
}

impl Drop for HmacDrbgSha256 {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for HmacDrbgSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacDrbgSha256([REDACTED])")
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn zeroized_drbg_is_unusable_and_leaves_output_untouched() {
        let mut drbg = HmacDrbgSha256::uninitialized();
        drbg.instantiate_rbg2_in_place(&[0x55u8; 48], b"zeroize-test", true)
            .expect("init succeeds");
        assert!(drbg.is_initialized());

        drbg.zeroize();
        assert!(!drbg.is_initialized());
        assert!(drbg.needs_reseed());

        let mut out = [0xCCu8; 32];
        assert_eq!(drbg.generate(&mut out, &[]), Err(Error::DrbgInvalidRequest));
        assert_eq!(out, [0xCCu8; 32]);
        assert_eq!(
            drbg.generate_with_prediction_resistance(&mut out, &[0x77u8; 32], &[]),
            Err(Error::DrbgInvalidRequest)
        );
        assert_eq!(out, [0xCCu8; 32]);
        assert_eq!(
            drbg.reseed(&[0x77u8; 32], &[]),
            Err(Error::DrbgInvalidRequest)
        );
    }

    #[test]
    fn reseed_counter_exact_2_to_48_boundary() {
        let mut drbg = HmacDrbgSha256::uninitialized();
        drbg.instantiate_rbg2_in_place(&[0x66u8; 48], b"counter-boundary", false)
            .expect("init succeeds");

        // At reseed_counter == 2^48, one final generate succeeds and advances counter to 2^48 + 1.
        drbg.reseed_counter = HmacDrbgSha256::MAX_RESEED_INTERVAL;
        assert!(!drbg.needs_reseed());
        let mut out = [0xAAu8; 32];
        assert_eq!(drbg.generate(&mut out, &[]), Ok(()));
        assert_eq!(
            drbg.reseed_counter(),
            HmacDrbgSha256::MAX_RESEED_INTERVAL + 1
        );
        assert!(drbg.needs_reseed());

        // Next generate MUST fail with DrbgReseedRequired without modifying `out`.
        let snapshot = out;
        assert_eq!(drbg.generate(&mut out, &[]), Err(Error::DrbgReseedRequired));
        assert_eq!(out, snapshot);
    }

    #[test]
    fn prediction_resistance_request_rejected_when_flag_disabled() {
        let mut drbg = HmacDrbgSha256::uninitialized();
        drbg.instantiate_rbg2_in_place(&[0x77u8; 48], b"no-pr", false)
            .expect("init succeeds");
        let k_before = drbg.key;
        let v_before = drbg.val;
        let counter_before = drbg.reseed_counter();
        let bytes_before = drbg.bytes_since_reseed();

        let mut out = [0x99u8; 32];
        assert_eq!(
            drbg.generate_with_prediction_resistance(&mut out, &[0x88u8; 32], b"add"),
            Err(Error::DrbgInvalidRequest)
        );
        assert_eq!(out, [0x99u8; 32]);
        assert_eq!(drbg.key, k_before);
        assert_eq!(drbg.val, v_before);
        assert_eq!(drbg.reseed_counter(), counter_before);
        assert_eq!(drbg.bytes_since_reseed(), bytes_before);
    }
}
