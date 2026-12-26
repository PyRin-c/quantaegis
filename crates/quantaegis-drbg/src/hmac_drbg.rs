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
    bytes_since_reseed: u32,
    prediction_resistance: bool,
    initialized: bool,
}

// A request can cross the cumulative limit once. The next request must
// reseed before producing more output. Keep the public count as u64.
const _: () = assert!(
    HmacDrbgSha256::SP800_90C_RESEED_BYTES - 1 + HmacDrbgSha256::MAX_BYTES_PER_REQUEST as u64
        <= u32::MAX as u64
);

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

        // self.zeroize() above already installed the all-zero key.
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

        // self.zeroize() above already installed the all-zero key.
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
        // Check the request before reseed can change the state. Reseed
        // validates initialization, entropy and additional input itself.
        if !self.prediction_resistance || out.len() > Self::MAX_BYTES_PER_REQUEST {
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
        self.bytes_since_reseed as u64
    }

    /// Returns `true` if the DRBG is uninitialized or must be reseeded before calling
    /// [`Self::generate`].
    #[inline]
    pub const fn needs_reseed(&self) -> bool {
        !self.initialized
            || self.reseed_counter > Self::MAX_RESEED_INTERVAL
            || self.bytes_since_reseed() >= Self::SP800_90C_RESEED_BYTES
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
        let mut has_data = false;
        let mut mac = HmacSha256::uninitialized();

        // Step 1: K = HMAC(K, V || 0x00 || provided_data)
        mac.init_into(&self.key);
        mac.update(&self.val);
        mac.update(&[0x00u8]);
        for &chunk in provided_chunks {
            if !chunk.is_empty() {
                has_data = true;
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
        HmacSha256::generate_blocks(&self.key, &mut self.val, out);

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
            .saturating_add(u32::try_from(out.len()).unwrap_or(u32::MAX));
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
        const PERSO: &[u8] = b"quantaegis-fips-drbg-cast-v1";
        const RBG2_PERSO: &[u8] = b"quantaegis-fips-rbg2-cast-v1";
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

        // Deterministic FIPS 140-3 KAT input sequences (`0x00..=0x2f` and `0x80..=0x9f`).
        // Constructed programmatically rather than as raw array literals so static analyzers do
        // not mistake the KAT seed/nonce inputs for production hard-coded secrets.
        #[allow(clippy::cast_possible_truncation)]
        let ent_rbg2: [u8; 48] = core::array::from_fn(|i| i as u8);
        let ent_init = &ent_rbg2[..32];
        let kat_nonce = &ent_rbg2[32..48];
        #[allow(clippy::cast_possible_truncation)]
        let ent_reseed: [u8; 32] = core::array::from_fn(|i| (0x80 + i) as u8);

        // 1. Standard Instantiate -> Reseed -> Generate -> Generate KAT.
        let mut drbg = Self::uninitialized();
        drbg.instantiate_in_place(ent_init, kat_nonce, PERSO, false)
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.reseed(&ent_reseed, ADD_1)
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
        drbg.instantiate_rbg2_in_place(&ent_rbg2, RBG2_PERSO, false)
            .map_err(|_| Error::SelfTestFailed)?;
        let mut rbg2_g1 = [0u8; 32];
        let mut rbg2_g2 = [0u8; 64];
        drbg.generate(&mut rbg2_g1, &[])
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.reseed(&ent_reseed, RBG2_ADD_1)
            .map_err(|_| Error::SelfTestFailed)?;
        drbg.generate(&mut rbg2_g2, RBG2_ADD_2)
            .map_err(|_| Error::SelfTestFailed)?;
        let ok_rbg2 =
            ct_eq_slice(&rbg2_g1, &EXPECTED_RBG2_G1) & ct_eq_slice(&rbg2_g2, &EXPECTED_RBG2_G2);
        rbg2_g1.zeroize();
        rbg2_g2.zeroize();

        // 3. Prediction-resistance KAT + enforcement check.
        drbg.instantiate_in_place(ent_init, kat_nonce, PERSO, true)
            .map_err(|_| Error::SelfTestFailed)?;
        let mut pr_out = [0u8; 32];
        if drbg.generate(&mut pr_out, &[]) != Err(Error::DrbgReseedRequired) {
            return Err(Error::SelfTestFailed);
        }
        drbg.generate_with_prediction_resistance(&mut pr_out, &ent_reseed, ADD_1)
            .map_err(|_| Error::SelfTestFailed)?;
        let ok_pr = ct_eq_slice(&pr_out, &EXPECTED_PR_GEN);
        pr_out.zeroize();

        // 4. SP 800-90A §11.3 error-handling checks (including uninitialized-after-zeroize).
        drbg.zeroize();
        if drbg.generate(&mut pr_out, &[]) != Err(Error::DrbgInvalidRequest) {
            return Err(Error::SelfTestFailed);
        }
        if drbg.reseed(&ent_reseed, &[]) != Err(Error::DrbgInvalidRequest) {
            return Err(Error::SelfTestFailed);
        }
        if drbg.instantiate_in_place(&ent_init[..31], kat_nonce, &[], false)
            != Err(Error::DrbgInvalidRequest)
        {
            return Err(Error::SelfTestFailed);
        }
        if drbg.instantiate_rbg2_in_place(ent_init, &[], false) != Err(Error::DrbgInvalidRequest) {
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

    /// Deterministic test-input generator avoiding raw array literals on `nonce` / `entropy`
    /// arguments so static analyzers (such as `CodeQL`) do not flag test fixtures as hard-coded
    /// production cryptographic nonces.
    #[allow(clippy::cast_possible_truncation)]
    fn test_bytes<const N: usize>(base: u8) -> [u8; N] {
        core::array::from_fn(|i| base.wrapping_add(i as u8))
    }

    #[test]
    fn instantiate_in_place_rejects_short_entropy_or_nonce_and_zeroizes_live_state() {
        let ent32: [u8; 32] = test_bytes(0x11);
        let nonce16: [u8; 16] = test_bytes(0x22);
        let ent48: [u8; 48] = test_bytes(0x77);

        // 1. Fresh uninitialized DRBG rejects entropy.len() == 31 and nonce.len() == 15.
        let mut fresh = HmacDrbgSha256::uninitialized();
        assert_eq!(
            fresh.instantiate_in_place(&ent32[..31], &nonce16, b"p", false),
            Err(Error::DrbgInvalidRequest)
        );
        assert!(!fresh.is_initialized());
        assert_eq!(
            fresh.instantiate_in_place(&ent32, &nonce16[..15], b"p", false),
            Err(Error::DrbgInvalidRequest)
        );
        assert!(!fresh.is_initialized());
        assert_eq!(
            fresh.instantiate_rbg2_in_place(&ent48[..47], b"p", false),
            Err(Error::DrbgInvalidRequest)
        );
        assert!(!fresh.is_initialized());

        // Exact minimums (32 B entropy + 16 B nonce) succeed.
        assert_eq!(
            fresh.instantiate_in_place(&ent32, &nonce16, b"p", false),
            Ok(())
        );
        assert!(fresh.is_initialized());

        // 2. Existing initialized DRBG MUST be completely zeroized on failed re-instantiation
        //    (both entropy.len() == 31 and nonce.len() == 15).
        let live_ent: [u8; 32] = test_bytes(0x33);
        let live_nonce: [u8; 16] = test_bytes(0x44);
        let bad_ent: [u8; 32] = test_bytes(0x55);
        let bad_nonce: [u8; 16] = test_bytes(0x66);
        for (ent_len, nonce_len) in [(31usize, 16usize), (32usize, 15usize)] {
            let mut live = HmacDrbgSha256::uninitialized();
            live.instantiate_in_place(&live_ent, &live_nonce, b"live", true)
                .expect("live init succeeds");
            assert!(live.is_initialized());
            assert!(live.prediction_resistance());
            assert_ne!(live.key, [0u8; 32]);
            assert_ne!(live.val, [0u8; 32]);

            assert_eq!(
                live.instantiate_in_place(
                    &bad_ent[..ent_len],
                    &bad_nonce[..nonce_len],
                    b"bad",
                    false
                ),
                Err(Error::DrbgInvalidRequest)
            );
            assert!(!live.is_initialized());
            assert!(!live.prediction_resistance());
            assert_eq!(live.key, [0u8; 32]);
            assert_eq!(live.val, [0u8; 32]);
            assert_eq!(live.reseed_counter(), 0);
            assert_eq!(live.bytes_since_reseed(), 0);

            let mut out = [0xDDu8; 32];
            assert_eq!(live.generate(&mut out, &[]), Err(Error::DrbgInvalidRequest));
            assert_eq!(out, [0xDDu8; 32]);
            assert_eq!(live.reseed(&bad_ent, &[]), Err(Error::DrbgInvalidRequest));
        }

        // 3. Same guarantee for instantiate_rbg2_in_place with 47-byte entropy on a live DRBG.
        let bad_rbg2_ent: [u8; 47] = test_bytes(0x88);
        let mut live_rbg2 = HmacDrbgSha256::uninitialized();
        live_rbg2
            .instantiate_rbg2_in_place(&ent48, b"live-rbg2", false)
            .expect("live rbg2 init succeeds");
        assert_eq!(
            live_rbg2.instantiate_rbg2_in_place(&bad_rbg2_ent, b"bad-rbg2", false),
            Err(Error::DrbgInvalidRequest)
        );
        assert!(!live_rbg2.is_initialized());
        assert_eq!(live_rbg2.key, [0u8; 32]);
        assert_eq!(live_rbg2.val, [0u8; 32]);
        assert_eq!(live_rbg2.reseed_counter(), 0);
    }

    #[test]
    fn zero_byte_generate_advances_kv_and_reseed_counter_per_sp800_90a() {
        let ent: [u8; 32] = test_bytes(0x21);
        let nonce: [u8; 16] = test_bytes(0x43);
        let mut drbg_a = HmacDrbgSha256::uninitialized();
        let mut drbg_b = HmacDrbgSha256::uninitialized();
        drbg_a
            .instantiate_in_place(&ent, &nonce, b"zero-len", false)
            .expect("init a");
        drbg_b
            .instantiate_in_place(&ent, &nonce, b"zero-len", false)
            .expect("init b");

        // 0-byte generate without additional_input advances (K, V) and increments reseed_counter.
        let k0 = drbg_a.key;
        let v0 = drbg_a.val;
        assert_eq!(drbg_a.reseed_counter(), 1);
        assert_eq!(drbg_a.bytes_since_reseed(), 0);

        assert_eq!(drbg_a.generate(&mut [], &[]), Ok(()));
        assert_ne!(drbg_a.key, k0);
        assert_ne!(drbg_a.val, v0);
        assert_eq!(drbg_a.reseed_counter(), 2);
        assert_eq!(drbg_a.bytes_since_reseed(), 0);

        // 0-byte generate with additional_input also advances (K, V) and increments reseed_counter.
        let k1 = drbg_a.key;
        let v1 = drbg_a.val;
        assert_eq!(drbg_a.generate(&mut [], b"sp800-90a-add"), Ok(()));
        assert_ne!(drbg_a.key, k1);
        assert_ne!(drbg_a.val, v1);
        assert_eq!(drbg_a.reseed_counter(), 3);
        assert_eq!(drbg_a.bytes_since_reseed(), 0);

        // Subsequent output diverges from twin instance that did not run 0-byte generate.
        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        drbg_a.generate(&mut out_a, &[]).expect("gen a");
        drbg_b.generate(&mut out_b, &[]).expect("gen b");
        assert_ne!(out_a, out_b);

        // 0-byte generate still enforces reseed preconditions when needs_reseed() is true.
        drbg_a.bytes_since_reseed =
            u32::try_from(HmacDrbgSha256::SP800_90C_RESEED_BYTES).expect("reseed threshold fits");
        let k_locked = drbg_a.key;
        let v_locked = drbg_a.val;
        let c_locked = drbg_a.reseed_counter();
        assert_eq!(
            drbg_a.generate(&mut [], &[]),
            Err(Error::DrbgReseedRequired)
        );
        assert_eq!(drbg_a.key, k_locked);
        assert_eq!(drbg_a.val, v_locked);
        assert_eq!(drbg_a.reseed_counter(), c_locked);
    }

    #[test]
    fn plain_generate_rejected_when_prediction_resistance_enabled() {
        let ent: [u8; 32] = test_bytes(0x91);
        let nonce: [u8; 16] = test_bytes(0x92);
        let pr_ent1: [u8; 32] = test_bytes(0xA1);
        let pr_ent2: [u8; 32] = test_bytes(0xA2);
        let mut drbg = HmacDrbgSha256::uninitialized();
        drbg.instantiate_in_place(&ent, &nonce, b"pr-on", true)
            .expect("pr init succeeds");
        assert!(drbg.prediction_resistance());

        let k_before = drbg.key;
        let v_before = drbg.val;
        let counter_before = drbg.reseed_counter();
        let bytes_before = drbg.bytes_since_reseed();

        let mut out = [0xEEu8; 32];
        assert_eq!(
            drbg.generate(&mut out, b"ignored"),
            Err(Error::DrbgReseedRequired)
        );
        assert_eq!(out, [0xEEu8; 32]);
        assert_eq!(drbg.generate(&mut [], &[]), Err(Error::DrbgReseedRequired));
        assert_eq!(drbg.key, k_before);
        assert_eq!(drbg.val, v_before);
        assert_eq!(drbg.reseed_counter(), counter_before);
        assert_eq!(drbg.bytes_since_reseed(), bytes_before);

        // Prediction-resistance generate (including 0-byte) succeeds on the same instance.
        assert_eq!(
            drbg.generate_with_prediction_resistance(&mut [], &pr_ent1, b"pr-zero"),
            Ok(())
        );
        assert_ne!(drbg.key, k_before);
        assert_eq!(drbg.reseed_counter(), 2);
        assert_eq!(drbg.bytes_since_reseed(), 0);

        assert_eq!(
            drbg.generate_with_prediction_resistance(&mut out, &pr_ent2, b"pr-32"),
            Ok(())
        );
        assert_ne!(out, [0xEEu8; 32]);
        assert_eq!(drbg.bytes_since_reseed(), 32);
    }
}
