//! Indexed, attempt-bounded keyrings with tolerance for structurally valid unknown-algorithm frames.
//!
//! [`KemKeyring`] and [`SignatureKeyring`] partition registered keys by algorithm wire ID so
//! envelope decryption and signature verification only touch keys matching the incoming frame's
//! algorithm, up to a configurable per-algorithm attempt budget (default:
//! [`DEFAULT_MAX_KEYRING_ATTEMPTS`]).
//!
//! During multi-version rollouts where a newer producer distributes keys for an algorithm unknown
//! to an older runtime, callers can register wire frames via
//! [`KemKeyring::add_wire_bytes_ignoring_unknown`] or
//! [`SignatureKeyring::add_wire_bytes_ignoring_unknown`]. Structurally valid frames carrying an
//! unknown algorithm wire ID are skipped with a diagnostic [`KeyringInsertOutcome::SkippedUnknownAlgorithm`]
//! result, while malformed frames, unsupported wire versions, and corrupted known-algorithm keys
//! remain hard errors.

use core::fmt;
use std::collections::{BTreeMap, HashMap};

use quantaegis_core::{Error, Result, Zeroize};

use crate::agility::AgileSecretKey;
use crate::algorithm::{AeadAlgorithm, KemAlgorithm, SignatureAlgorithm};
use crate::envelope::v2::{
    EnvelopeOptions, KeyId, decrypt_v2_with_key, derive_kid_from_pk_hash, pk_hash_from_secret,
};
use crate::envelope::{ParsedEnvelope, build_bound_aad_pub, decrypt_with_key, parse_envelope};
use crate::policy::SecurityPolicy;
use crate::signature_agility::{
    AgileSignature, AgileSignatureRef, AgileVerifyingKey, inspect_verifying_wire_frame, max_ctx_len,
};

/// Default maximum number of candidate keys of the same algorithm tried per `open` or `verify`.
pub const DEFAULT_MAX_KEYRING_ATTEMPTS: usize = 64;

/// Diagnostic result of inserting a wire-encoded key into a [`KemKeyring`] or [`SignatureKeyring`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyringInsertOutcome<A> {
    /// Key was validated and inserted at `slot` (0-based index within its algorithm bucket).
    Inserted {
        /// Algorithm of the inserted key.
        algorithm: A,
        /// 0-based index within the algorithm's key bucket.
        slot: usize,
    },
    /// Frame was structurally valid (`magic`, `version`, and framing checks passed) but declared
    /// an unknown algorithm wire ID, so it was skipped without aborting keyring loading.
    SkippedUnknownAlgorithm {
        /// Big-endian 16-bit wire identifier declared in the frame header.
        wire_id: u16,
    },
}

/// Authenticated metadata returned by [`KemKeyring::open_with_metadata`] and
/// [`KemKeyring::open_with_options`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct OpenOutcome {
    version: u8,
    kem: KemAlgorithm,
    aead: AeadAlgorithm,
    key_index: usize,
    attempts: usize,
    has_kid: bool,
}

impl OpenOutcome {
    /// Authenticated QAEN wire format version (`1` or `2`).
    #[inline]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Authenticated KEM algorithm of the opened envelope.
    #[inline]
    pub const fn kem(&self) -> KemAlgorithm {
        self.kem
    }

    /// Authenticated AEAD algorithm of the opened envelope.
    #[inline]
    pub const fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    /// 0-based slot index within `kem()`'s bucket for the key that opened the envelope.
    #[inline]
    pub const fn key_index(&self) -> usize {
        self.key_index
    }

    /// Number of candidate keys attempted before decryption succeeded (`>= 1`).
    #[inline]
    pub const fn attempts(&self) -> usize {
        self.attempts
    }

    /// Returns `true` if the opened envelope carried a QAEN v2 `kid` header.
    ///
    /// Raw `kid` bytes are intentionally omitted from `OpenOutcome` so CBOM / audit telemetry
    /// does not accidentally record static key correlation identifiers.
    #[inline]
    pub const fn has_kid(&self) -> bool {
        self.has_kid
    }
}

/// Verified metadata returned by [`SignatureKeyring::verify_with_metadata`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct VerifyOutcome {
    algorithm: SignatureAlgorithm,
    key_index: usize,
    attempts: usize,
}

impl VerifyOutcome {
    /// Verified signature algorithm.
    #[inline]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// 0-based slot index within `algorithm()`'s bucket for the key that verified the signature.
    #[inline]
    pub const fn key_index(&self) -> usize {
        self.key_index
    }

    /// Number of candidate keys attempted before verification succeeded (`>= 1`).
    #[inline]
    pub const fn attempts(&self) -> usize {
        self.attempts
    }
}

struct KemSlot {
    key: AgileSecretKey,
    pk_hash: [u8; 32],
}

/// Indexed collection of [`AgileSecretKey`]s for zero-downtime envelope decryption and migration.
///
/// Keys are partitioned by [`KemAlgorithm`] wire ID, with an optional O(1) `(KemAlgorithm, KeyId)`
/// index for QAEN v2 envelopes carrying a `kid` header. All secret keys are zeroized on drop.
pub struct KemKeyring {
    // At most four supported KEMs. Search only public algorithm identifiers.
    buckets: Vec<(KemAlgorithm, Vec<KemSlot>)>,
    kid_index: HashMap<(KemAlgorithm, KeyId), usize>,
    total_keys: usize,
    max_attempts_per_algorithm: usize,
}

impl Default for KemKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl KemKeyring {
    /// Creates an empty keyring with [`DEFAULT_MAX_KEYRING_ATTEMPTS`] per algorithm.
    pub fn new() -> Self {
        Self {
            buckets: Vec::new(),
            kid_index: HashMap::new(),
            total_keys: 0,
            max_attempts_per_algorithm: DEFAULT_MAX_KEYRING_ATTEMPTS,
        }
    }

    /// Sets the maximum number of candidate keys tried per `open` call for the envelope's KEM.
    #[must_use]
    pub fn with_max_attempts_per_algorithm(mut self, max_attempts: usize) -> Self {
        self.max_attempts_per_algorithm = max_attempts;
        self
    }

    /// Returns the configured per-algorithm attempt budget.
    #[inline]
    pub const fn max_attempts_per_algorithm(&self) -> usize {
        self.max_attempts_per_algorithm
    }

    /// Returns the total number of keys across all algorithms.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_keys
    }

    /// Returns `true` if no keys are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_keys == 0
    }

    /// Returns the number of registered keys for `algorithm`.
    pub fn len_for(&self, algorithm: KemAlgorithm) -> usize {
        self.candidates(algorithm).len()
    }

    /// Returns the number of keys registered with an explicit or derived `kid` index entry.
    #[inline]
    pub fn indexed_kid_count(&self) -> usize {
        self.kid_index.len()
    }

    fn candidates(&self, algorithm: KemAlgorithm) -> &[KemSlot] {
        self.buckets
            .iter()
            .find(|(alg, _)| *alg == algorithm)
            .map_or(&[], |(_, keys)| keys.as_slice())
    }

    fn push_slot(&mut self, key: AgileSecretKey, pk_hash: [u8; 32]) -> usize {
        let algorithm = key.algorithm();
        let slot_entry = KemSlot { key, pk_hash };
        let slot =
            if let Some((_, keys)) = self.buckets.iter_mut().find(|(alg, _)| *alg == algorithm) {
                let slot = keys.len();
                keys.push(slot_entry);
                slot
            } else {
                if self.buckets.is_empty() {
                    // Leave room for a second algorithm during key rotation.
                    self.buckets.reserve_exact(2);
                }
                let mut keys = Vec::with_capacity(4);
                keys.push(slot_entry);
                self.buckets.push((algorithm, keys));
                0
            };
        self.total_keys += 1;
        slot
    }

    /// Inserts an already-validated [`AgileSecretKey`] and returns its 0-based slot index within
    /// its algorithm bucket.
    ///
    /// Caches the recipient public-key hash `P` for QAEN v2 decryption. To register a `kid` for
    /// O(1) lookup, use [`Self::try_add_with_kid`] or [`Self::try_add_with_derived_kid`].
    pub fn add_key(&mut self, key: AgileSecretKey) -> usize {
        let pk_hash = pk_hash_from_secret(&key).unwrap_or([0u8; 32]);
        self.push_slot(key, pk_hash)
    }

    /// Inserts an already-validated [`AgileSecretKey`] bound to an explicit 16-byte `kid` for O(1)
    /// QAEN v2 lookup.
    ///
    /// Rejects duplicate `(key.algorithm(), kid)` registrations with
    /// [`Error::InvalidDecapsulationKey`] before mutating the keyring.
    pub fn try_add_with_kid(&mut self, key: AgileSecretKey, kid: KeyId) -> Result<usize> {
        let algorithm = key.algorithm();
        if self.kid_index.contains_key(&(algorithm, kid)) {
            return Err(Error::InvalidDecapsulationKey);
        }
        let pk_hash = pk_hash_from_secret(&key)?;
        let slot = self.push_slot(key, pk_hash);
        self.kid_index.insert((algorithm, kid), slot);
        Ok(slot)
    }

    /// Inserts an already-validated [`AgileSecretKey`] indexed by its deterministic QAEN v2
    /// derived `kid`, returning `(slot, kid)`.
    ///
    /// Rejects duplicate `(key.algorithm(), derived_kid)` registrations with
    /// [`Error::InvalidDecapsulationKey`] before mutating the keyring.
    pub fn try_add_with_derived_kid(&mut self, key: AgileSecretKey) -> Result<(usize, KeyId)> {
        let algorithm = key.algorithm();
        let pk_hash = pk_hash_from_secret(&key)?;
        let kid = derive_kid_from_pk_hash(&pk_hash);
        if self.kid_index.contains_key(&(algorithm, kid)) {
            return Err(Error::InvalidDecapsulationKey);
        }
        let slot = self.push_slot(key, pk_hash);
        self.kid_index.insert((algorithm, kid), slot);
        Ok((slot, kid))
    }

    /// Parses and inserts a `QASK` wire-encoded secret key under `policy`.
    ///
    /// Unknown algorithm wire IDs fail with [`Error::UnsupportedAlgorithm`].
    pub fn add_wire_bytes(
        &mut self,
        policy: SecurityPolicy,
        bytes: &[u8],
    ) -> Result<KeyringInsertOutcome<KemAlgorithm>> {
        let key = AgileSecretKey::from_wire_bytes(policy, bytes)?;
        let algorithm = key.algorithm();
        let slot = self.add_key(key);
        Ok(KeyringInsertOutcome::Inserted { algorithm, slot })
    }

    /// Parses and inserts a `QASK` wire-encoded secret key under `policy` with an explicit `kid`.
    ///
    /// Rejects duplicate `(algorithm, kid)` registrations before mutating the keyring.
    pub fn try_add_wire_bytes_with_kid(
        &mut self,
        policy: SecurityPolicy,
        bytes: &[u8],
        kid: KeyId,
    ) -> Result<KeyringInsertOutcome<KemAlgorithm>> {
        let key = AgileSecretKey::from_wire_bytes(policy, bytes)?;
        let algorithm = key.algorithm();
        let slot = self.try_add_with_kid(key, kid)?;
        Ok(KeyringInsertOutcome::Inserted { algorithm, slot })
    }

    /// Parses and inserts a `QASK` wire-encoded secret key under `policy`, indexed by its
    /// deterministic QAEN v2 derived `kid`.
    pub fn try_add_wire_bytes_with_derived_kid(
        &mut self,
        policy: SecurityPolicy,
        bytes: &[u8],
    ) -> Result<(KeyringInsertOutcome<KemAlgorithm>, KeyId)> {
        let key = AgileSecretKey::from_wire_bytes(policy, bytes)?;
        let algorithm = key.algorithm();
        let (slot, kid) = self.try_add_with_derived_kid(key)?;
        Ok((KeyringInsertOutcome::Inserted { algorithm, slot }, kid))
    }

    /// Parses and inserts a `QASK` wire-encoded secret key under `policy`, skipping structurally
    /// valid frames that declare an unknown algorithm wire ID.
    ///
    /// Pass [`SecurityPolicy::Permissive`] during keyring loading when legacy keys must coexist
    /// with newer keys, then enforce the active policy at [`Self::open`] time.
    ///
    /// Returns:
    /// - `Ok(KeyringInsertOutcome::Inserted { .. })` when a known key passes `policy` and spec validation.
    /// - `Ok(KeyringInsertOutcome::SkippedUnknownAlgorithm { wire_id })` for a `QASK` v1 frame with
    ///   non-empty payload and an unknown `wire_id`.
    /// - `Err(Error::InvalidDecapsulationKey)` / `Err(Error::InvalidLength)` / `Err(Error::UnsupportedVersion)` /
    ///   `Err(Error::PolicyViolation)` for malformed frames, unsupported versions, or invalid known keys.
    pub fn add_wire_bytes_ignoring_unknown(
        &mut self,
        policy: SecurityPolicy,
        bytes: &[u8],
    ) -> Result<KeyringInsertOutcome<KemAlgorithm>> {
        match AgileSecretKey::inspect_wire_header(bytes)? {
            Ok(alg) => {
                let key = AgileSecretKey::from_raw(policy, alg, &bytes[7..])?;
                let slot = self.add_key(key);
                Ok(KeyringInsertOutcome::Inserted {
                    algorithm: alg,
                    slot,
                })
            }
            Err(wire_id) => Ok(KeyringInsertOutcome::SkippedUnknownAlgorithm { wire_id }),
        }
    }

    /// Decrypts a QAEN v1 or v2 `envelope` under `policy`, using O(1) `(kem, kid)` lookup when a
    /// QAEN v2 `kid` is present, or trying up to [`Self::max_attempts_per_algorithm`] matching keys
    /// when `kid` is absent.
    pub fn open(&self, policy: SecurityPolicy, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.open_with_metadata(policy, envelope, aad)
            .map(|(pt, _)| pt)
    }

    /// Decrypts a QAEN v1 or v2 `envelope` under `policy` and returns `(plaintext, OpenOutcome)`.
    pub fn open_with_metadata(
        &self,
        policy: SecurityPolicy,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, OpenOutcome)> {
        self.open_with_options(policy, EnvelopeOptions::legacy_compat(), envelope, aad)
    }

    fn open_v1_candidates(
        &self,
        policy: SecurityPolicy,
        hdr: crate::envelope::EnvelopeHeader,
        header_end: usize,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, OpenOutcome)> {
        let kem = hdr.kem();
        let aead_alg = hdr.aead();
        let expected_ct_len = kem.ciphertext_len();
        if hdr.kem_ct_len() != expected_ct_len {
            return Err(Error::InvalidLength {
                expected: expected_ct_len,
                actual: hdr.kem_ct_len(),
            });
        }

        let candidates = self.candidates(kem);
        let limit = self.max_attempts_per_algorithm.min(candidates.len());
        if limit == 0 {
            return Err(Error::AuthenticationFailed);
        }

        let header_bytes = &envelope[..header_end];
        let aead_ct = &envelope[header_end..];
        let bound_aad = build_bound_aad_pub(header_bytes, aad);

        let mut spare = None;
        for (idx, slot) in candidates.iter().take(limit).enumerate() {
            if let Ok(pt) = decrypt_with_key(
                policy,
                &slot.key,
                aead_alg,
                header_bytes,
                aead_ct,
                &bound_aad,
                &mut spare,
            ) {
                return Ok((
                    pt,
                    OpenOutcome {
                        version: 1,
                        kem,
                        aead: aead_alg,
                        key_index: idx,
                        attempts: idx + 1,
                        has_kid: false,
                    },
                ));
            }
        }
        Err(Error::AuthenticationFailed)
    }

    fn open_v2_candidates(
        &self,
        policy: SecurityPolicy,
        layout: crate::envelope::v2::ParsedV2Layout,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, OpenOutcome)> {
        let hdr = layout.header;
        let kem = hdr.kem();
        let aead_alg = hdr.aead();
        let candidates = self.candidates(kem);
        if self.max_attempts_per_algorithm == 0 || candidates.is_empty() {
            return Err(Error::AuthenticationFailed);
        }

        // O(1) indexed lookup when `kid` is present: try at most 1 key, never fall back.
        if let Some(&kid) = hdr.kid() {
            let Some(&slot_idx) = self.kid_index.get(&(kem, kid)) else {
                return Err(Error::AuthenticationFailed);
            };
            let Some(slot) = candidates.get(slot_idx) else {
                return Err(Error::AuthenticationFailed);
            };
            let mut spare = None;
            let pt = decrypt_v2_with_key(
                policy,
                &slot.key,
                &slot.pk_hash,
                layout,
                envelope,
                aad,
                &mut spare,
            )?;
            return Ok((
                pt,
                OpenOutcome {
                    version: 2,
                    kem,
                    aead: aead_alg,
                    key_index: slot_idx,
                    attempts: 1,
                    has_kid: true,
                },
            ));
        }

        // `kid` omitted: try up to `max_attempts_per_algorithm` keys in the KEM bucket.
        let limit = self.max_attempts_per_algorithm.min(candidates.len());
        let mut spare = None;
        for (idx, slot) in candidates.iter().take(limit).enumerate() {
            if let Ok(pt) = decrypt_v2_with_key(
                policy,
                &slot.key,
                &slot.pk_hash,
                layout,
                envelope,
                aad,
                &mut spare,
            ) {
                return Ok((
                    pt,
                    OpenOutcome {
                        version: 2,
                        kem,
                        aead: aead_alg,
                        key_index: idx,
                        attempts: idx + 1,
                        has_kid: false,
                    },
                ));
            }
        }
        Err(Error::AuthenticationFailed)
    }

    /// Decrypts a QAEN v1 or v2 `envelope` under `policy` and `options`, returning
    /// `(plaintext, OpenOutcome)`.
    ///
    /// When a QAEN v2 envelope carries a `kid`:
    /// - If `max_attempts_per_algorithm == 0`, fails immediately with [`Error::AuthenticationFailed`]
    ///   without touching any key.
    /// - Otherwise performs an O(1) `(kem, kid)` lookup and attempts **at most 1 key**. Unknown
    ///   or mismatched `kid`s never fall back to linear scanning.
    pub fn open_with_options(
        &self,
        policy: SecurityPolicy,
        options: EnvelopeOptions,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, OpenOutcome)> {
        let parsed = parse_envelope(envelope)?;
        let hdr = parsed.header();
        options.validate_open(&hdr, parsed.ciphertext_body_len(), aad.len())?;
        policy.validate_kem(hdr.kem())?;

        match parsed {
            ParsedEnvelope::V1 { header_end, .. } => {
                self.open_v1_candidates(policy, hdr, header_end, envelope, aad)
            }
            ParsedEnvelope::V2(layout) => self.open_v2_candidates(policy, layout, envelope, aad),
        }
    }

    /// Initializes a QAEN v2 streaming opener ([`crate::envelope::EnvelopeStreamOpener`]) from
    /// the exact `H || C[32]` stream `prefix` using this keyring.
    pub fn open_stream(
        &self,
        policy: SecurityPolicy,
        options: crate::envelope::StreamOptions,
        prefix: &[u8],
        aad: &[u8],
    ) -> Result<crate::envelope::EnvelopeStreamOpener> {
        crate::envelope::EnvelopeStreamOpener::new_with_keyring(policy, self, options, prefix, aad)
    }

    pub(crate) fn lookup_by_kid(
        &self,
        kem: KemAlgorithm,
        kid: KeyId,
    ) -> Option<(usize, &AgileSecretKey, &[u8; 32])> {
        let &slot_idx = self.kid_index.get(&(kem, kid))?;
        let slot = self.candidates(kem).get(slot_idx)?;
        Some((slot_idx, &slot.key, &slot.pk_hash))
    }

    pub(crate) fn iter_candidates(
        &self,
        kem: KemAlgorithm,
    ) -> impl Iterator<Item = (&AgileSecretKey, &[u8; 32])> {
        self.candidates(kem)
            .iter()
            .map(|slot| (&slot.key, &slot.pk_hash))
    }
}

impl Zeroize for KemKeyring {
    fn zeroize(&mut self) {
        for (_, slots) in &mut self.buckets {
            for slot in slots.iter_mut() {
                slot.key.zeroize();
                slot.pk_hash.zeroize();
            }
        }
    }
}

impl Drop for KemKeyring {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for KemKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyring")
            .field("total_keys", &self.total_keys)
            .field("algorithm_buckets", &self.buckets.len())
            .field("indexed_kids", &self.kid_index.len())
            .field(
                "max_attempts_per_algorithm",
                &self.max_attempts_per_algorithm,
            )
            .finish()
    }
}

/// Indexed collection of [`AgileVerifyingKey`]s for zero-downtime signature verification and migration.
///
/// Keys are partitioned by [`SignatureAlgorithm`] wire ID.
#[derive(Clone)]
pub struct SignatureKeyring {
    buckets: BTreeMap<u16, Vec<AgileVerifyingKey>>,
    total_keys: usize,
    max_attempts_per_algorithm: usize,
}

impl Default for SignatureKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl SignatureKeyring {
    /// Creates an empty keyring with [`DEFAULT_MAX_KEYRING_ATTEMPTS`] per algorithm.
    pub fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
            total_keys: 0,
            max_attempts_per_algorithm: DEFAULT_MAX_KEYRING_ATTEMPTS,
        }
    }

    /// Sets the maximum number of candidate keys tried per `verify` call for the signature's algorithm.
    #[must_use]
    pub fn with_max_attempts_per_algorithm(mut self, max_attempts: usize) -> Self {
        self.max_attempts_per_algorithm = max_attempts;
        self
    }

    /// Returns the configured per-algorithm attempt budget.
    #[inline]
    pub const fn max_attempts_per_algorithm(&self) -> usize {
        self.max_attempts_per_algorithm
    }

    /// Returns the total number of keys across all algorithms.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_keys
    }

    /// Returns `true` if no keys are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_keys == 0
    }

    /// Returns the number of registered keys for `algorithm`.
    pub fn len_for(&self, algorithm: SignatureAlgorithm) -> usize {
        self.buckets.get(&algorithm.wire_id()).map_or(0, Vec::len)
    }

    /// Inserts an already-validated [`AgileVerifyingKey`] and returns its 0-based slot index
    /// within its algorithm bucket.
    pub fn add_key(&mut self, key: AgileVerifyingKey) -> usize {
        let bucket = self.buckets.entry(key.algorithm().wire_id()).or_default();
        let slot = bucket.len();
        bucket.push(key);
        self.total_keys += 1;
        slot
    }

    /// Parses and inserts a `QAVK` wire-encoded verifying key under `policy`.
    ///
    /// Unknown algorithm wire IDs fail with [`Error::UnsupportedAlgorithm`].
    pub fn add_wire_bytes(
        &mut self,
        policy: SecurityPolicy,
        bytes: &[u8],
    ) -> Result<KeyringInsertOutcome<SignatureAlgorithm>> {
        let key = AgileVerifyingKey::from_wire_bytes(policy, bytes)?;
        let algorithm = key.algorithm();
        let slot = self.add_key(key);
        Ok(KeyringInsertOutcome::Inserted { algorithm, slot })
    }

    /// Parses and inserts a `QAVK` wire-encoded verifying key under `policy`, skipping
    /// structurally valid frames (`QAVK`, v1, exact declared payload length) that declare an
    /// unknown algorithm wire ID.
    ///
    /// Malformed or truncated frames, unsupported versions, and invalid known-algorithm keys still
    /// return errors.
    pub fn add_wire_bytes_ignoring_unknown(
        &mut self,
        policy: SecurityPolicy,
        bytes: &[u8],
    ) -> Result<KeyringInsertOutcome<SignatureAlgorithm>> {
        match inspect_verifying_wire_frame(bytes)? {
            Ok((alg, raw)) => {
                let key = AgileVerifyingKey::from_raw(policy, alg, raw)?;
                let slot = self.add_key(key);
                Ok(KeyringInsertOutcome::Inserted {
                    algorithm: alg,
                    slot,
                })
            }
            Err(wire_id) => Ok(KeyringInsertOutcome::SkippedUnknownAlgorithm { wire_id }),
        }
    }

    /// Verifies `sig` over `msg` and `ctx` under `policy`, returning the verified algorithm.
    pub fn verify(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
        sig: &AgileSignature,
    ) -> Result<SignatureAlgorithm> {
        self.verify_with_metadata(policy, msg, ctx, sig)
            .map(|outcome| outcome.algorithm())
    }

    /// Verifies `sig` over `msg` and `ctx` under `policy`, returning [`VerifyOutcome`].
    pub fn verify_with_metadata(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
        sig: &AgileSignature,
    ) -> Result<VerifyOutcome> {
        self.verify_ref_with_metadata(policy, msg, ctx, sig.into())
    }

    /// Verifies a borrowed signature under the same policy and attempt limit
    /// as [`Self::verify_with_metadata`].
    pub fn verify_ref_with_metadata(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
        sig: AgileSignatureRef<'_>,
    ) -> Result<VerifyOutcome> {
        let sig_alg = sig.algorithm();
        policy.validate_signature(sig_alg)?;
        let max_ctx = max_ctx_len();
        if ctx.len() > max_ctx {
            return Err(Error::ContextTooLong {
                max: max_ctx,
                actual: ctx.len(),
            });
        }

        let Some(candidates) = self.buckets.get(&sig_alg.wire_id()) else {
            return Err(Error::InvalidSignature);
        };

        let limit = self.max_attempts_per_algorithm.min(candidates.len());
        for (idx, vk) in candidates.iter().take(limit).enumerate() {
            if vk.verify_ref(policy, msg, ctx, sig).is_ok() {
                return Ok(VerifyOutcome {
                    algorithm: sig_alg,
                    key_index: idx,
                    attempts: idx + 1,
                });
            }
        }
        Err(Error::InvalidSignature)
    }
}

impl fmt::Debug for SignatureKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignatureKeyring")
            .field("total_keys", &self.total_keys)
            .field("algorithm_buckets", &self.buckets.len())
            .field(
                "max_attempts_per_algorithm",
                &self.max_attempts_per_algorithm,
            )
            .finish()
    }
}

#[cfg(all(test, feature = "os-rng"))]
mod tests {
    use super::*;
    use crate::agility::AgileKeyPair;
    use crate::envelope::{Envelope, FIXED_HEADER_LEN};
    use crate::signature_agility::AgileSigningKeyPair;

    #[test]
    fn every_known_wire_id_has_a_distinct_bucket() -> Result<()> {
        let mut kem = KemKeyring::default();
        let mut sig = SignatureKeyring::default();
        let policy = SecurityPolicy::Permissive;
        assert_eq!(kem.buckets.len(), 0);
        assert_eq!(sig.buckets.len(), 0);
        for id in 0..=u16::MAX {
            if let Ok(alg) = KemAlgorithm::from_wire_id(id) {
                assert_eq!(kem.len_for(alg), 0);
                let pair = AgileKeyPair::generate(policy, alg)?;
                assert_eq!(kem.add_key(pair.secret), 0);
                assert_eq!(kem.len_for(alg), 1);
                assert_eq!(pair.public.algorithm(), alg);
            }
            if let Ok(alg) = SignatureAlgorithm::from_wire_id(id) {
                assert_eq!(sig.len_for(alg), 0);
                let key = AgileSigningKeyPair::generate(policy, alg)?.verifying;
                assert_eq!(sig.add_key(key.clone()), 0);
                assert_eq!(sig.add_key(key), 1);
                assert_eq!(sig.len_for(alg), 2);
            }
        }
        assert_eq!(kem.len(), 4);
        assert_eq!(sig.len(), 20);
        assert_eq!(kem.buckets.len(), 4);
        assert_eq!(sig.buckets.len(), 10);
        assert_eq!(format!("{:?}", sig.clone()), format!("{sig:?}"));
        assert!(format!("{kem:?}").contains("algorithm_buckets: 4"));
        kem.zeroize();
        assert_eq!(kem.buckets.len(), 4);
        for (alg, keys) in &kem.buckets {
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0].key.algorithm(), *alg);
            assert!(keys[0].key.expose_raw_bytes().iter().all(|&b| b == 0));
            assert!(keys[0].pk_hash.iter().all(|&b| b == 0));
        }
        Ok(())
    }

    #[test]
    fn kem_keyring_handles_unknown_frames_indexing_and_attempt_budget() {
        let old_kp = AgileKeyPair::generate(SecurityPolicy::Permissive, KemAlgorithm::MlKem768)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let xw1 = AgileKeyPair::generate(SecurityPolicy::HybridRequired, KemAlgorithm::XWing)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let xw2 = AgileKeyPair::generate(SecurityPolicy::HybridRequired, KemAlgorithm::XWing)
            .ok()
            .unwrap_or_else(|| unreachable!());

        let env = Envelope::seal(
            SecurityPolicy::HybridRequired,
            &xw2.public,
            AeadAlgorithm::Aes256Gcm,
            b"secret-payload",
            b"aad",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        let mut ring = KemKeyring::new().with_max_attempts_per_algorithm(2);

        // Unknown algorithm frame (e.g. future HQC wire ID 0x0901) is skipped cleanly.
        let mut unknown_frame = Vec::from(&b"QASK\x01\x09\x01"[..]);
        unknown_frame.extend_from_slice(&[0x42; 40]);
        assert_eq!(
            ring.add_wire_bytes(SecurityPolicy::Permissive, &unknown_frame),
            Err(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(SecurityPolicy::Permissive, &unknown_frame),
            Ok(KeyringInsertOutcome::SkippedUnknownAlgorithm { wire_id: 0x0901 })
        );

        // Empty-payload unknown frame or bad magic/version is still rejected.
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(SecurityPolicy::Permissive, b"QASK\x01\x09\x01"),
            Err(Error::InvalidDecapsulationKey)
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(
                SecurityPolicy::Permissive,
                b"QASK\x02\x09\x01\x00"
            ),
            Err(Error::UnsupportedVersion)
        );

        let mut old_wire = old_kp.secret.expose_wire_bytes();
        let mut xw1_wire = xw1.secret.expose_wire_bytes();
        let mut xw2_wire = xw2.secret.expose_wire_bytes();
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(SecurityPolicy::Permissive, &old_wire),
            Ok(KeyringInsertOutcome::Inserted {
                algorithm: KemAlgorithm::MlKem768,
                slot: 0
            })
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(SecurityPolicy::Permissive, &xw1_wire),
            Ok(KeyringInsertOutcome::Inserted {
                algorithm: KemAlgorithm::XWing,
                slot: 0
            })
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(SecurityPolicy::Permissive, &xw2_wire),
            Ok(KeyringInsertOutcome::Inserted {
                algorithm: KemAlgorithm::XWing,
                slot: 1
            })
        );
        old_wire.zeroize();
        xw1_wire.zeroize();
        xw2_wire.zeroize();

        assert_eq!(ring.len(), 3);
        assert_eq!(ring.len_for(KemAlgorithm::MlKem768), 1);
        assert_eq!(ring.len_for(KemAlgorithm::XWing), 2);

        let (pt, meta) = ring
            .open_with_metadata(SecurityPolicy::HybridRequired, &env, b"aad")
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(pt, b"secret-payload");
        assert_eq!(meta.kem(), KemAlgorithm::XWing);
        assert_eq!(meta.aead(), AeadAlgorithm::Aes256Gcm);
        assert_eq!(meta.key_index(), 1);
        assert_eq!(meta.attempts(), 2);

        // Tightening attempt budget to 1 stops before slot 1.
        let tight = ring.with_max_attempts_per_algorithm(1);
        assert_eq!(
            tight.open(SecurityPolicy::HybridRequired, &env, b"aad"),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn signature_keyring_handles_unknown_frames_indexing_and_attempt_budget() {
        let ml = AgileSigningKeyPair::generate(
            SecurityPolicy::CryptrecCategory3Plus,
            SignatureAlgorithm::MlDsa65,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let hyb1 = AgileSigningKeyPair::generate(
            SecurityPolicy::HybridRequired,
            SignatureAlgorithm::MlDsa65Ed25519,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let hyb2 = AgileSigningKeyPair::generate(
            SecurityPolicy::HybridRequired,
            SignatureAlgorithm::MlDsa65Ed25519,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        let sig = hyb2
            .signing
            .sign(SecurityPolicy::HybridRequired, b"release", b"ctx")
            .ok()
            .unwrap_or_else(|| unreachable!());

        let mut ring = SignatureKeyring::new().with_max_attempts_per_algorithm(2);

        // Structurally valid unknown-algorithm QAVK frame (declared_len == payload.len()).
        let mut unknown = Vec::from(&b"QAVK\x01\x06\x01"[..]);
        unknown.extend_from_slice(&16u32.to_be_bytes());
        unknown.extend_from_slice(&[0xAA; 16]);
        assert_eq!(
            ring.add_wire_bytes(SecurityPolicy::Permissive, &unknown),
            Err(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(SecurityPolicy::Permissive, &unknown),
            Ok(KeyringInsertOutcome::SkippedUnknownAlgorithm { wire_id: 0x0601 })
        );

        // Truncated unknown-algorithm frame MUST still fail with InvalidLength!
        assert!(matches!(
            ring.add_wire_bytes_ignoring_unknown(
                SecurityPolicy::Permissive,
                &unknown[..unknown.len() - 1]
            ),
            Err(Error::InvalidLength { .. })
        ));

        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(
                SecurityPolicy::Permissive,
                &ml.verifying.to_wire_bytes()
            ),
            Ok(KeyringInsertOutcome::Inserted {
                algorithm: SignatureAlgorithm::MlDsa65,
                slot: 0
            })
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(
                SecurityPolicy::Permissive,
                &hyb1.verifying.to_wire_bytes()
            ),
            Ok(KeyringInsertOutcome::Inserted {
                algorithm: SignatureAlgorithm::MlDsa65Ed25519,
                slot: 0
            })
        );
        assert_eq!(
            ring.add_wire_bytes_ignoring_unknown(
                SecurityPolicy::Permissive,
                &hyb2.verifying.to_wire_bytes()
            ),
            Ok(KeyringInsertOutcome::Inserted {
                algorithm: SignatureAlgorithm::MlDsa65Ed25519,
                slot: 1
            })
        );

        let meta = ring
            .verify_with_metadata(SecurityPolicy::HybridRequired, b"release", b"ctx", &sig)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(meta.algorithm(), SignatureAlgorithm::MlDsa65Ed25519);
        assert_eq!(meta.key_index(), 1);
        assert_eq!(meta.attempts(), 2);

        let tight = ring.with_max_attempts_per_algorithm(1);
        assert_eq!(
            tight.verify(SecurityPolicy::HybridRequired, b"release", b"ctx", &sig),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn kem_keyring_zero_budget_missing_bucket_and_invalid_ct_len() {
        let policy = SecurityPolicy::Permissive;
        let valid = AgileKeyPair::generate(policy, KemAlgorithm::MlKem512)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let xwing = AgileKeyPair::generate(policy, KemAlgorithm::XWing)
            .ok()
            .unwrap_or_else(|| unreachable!());

        let env = Envelope::seal(
            policy,
            &valid.public,
            AeadAlgorithm::Aes256Gcm,
            b"keyring-bound",
            b"aad",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let xwing_env = Envelope::seal(
            policy,
            &xwing.public,
            AeadAlgorithm::ChaCha20Poly1305,
            b"xwing-msg",
            b"aad",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        // Missing algorithm bucket (empty ring and ring holding only another algorithm).
        let empty_ring = KemKeyring::new();
        assert!(empty_ring.is_empty());
        assert_eq!(
            empty_ring.open(policy, &env, b"aad"),
            Err(Error::AuthenticationFailed)
        );

        let mut only_mlkem = KemKeyring::new();
        only_mlkem.add_key(
            AgileSecretKey::from_raw(
                policy,
                KemAlgorithm::MlKem512,
                valid.secret.expose_raw_bytes(),
            )
            .ok()
            .unwrap_or_else(|| unreachable!()),
        );
        assert_eq!(
            only_mlkem.open(policy, &xwing_env, b"aad"),
            Err(Error::AuthenticationFailed)
        );

        // with_max_attempts_per_algorithm(0) refuses even when slot 0 is the valid key.
        let zero_budget = only_mlkem.with_max_attempts_per_algorithm(0);
        assert_eq!(zero_budget.max_attempts_per_algorithm(), 0);
        assert_eq!(
            zero_budget.open(policy, &env, b"aad"),
            Err(Error::AuthenticationFailed)
        );

        // Declared kem_ct_len = expected - 1 / expected + 1 -> Err(Error::InvalidLength).
        let expected_ct_len = KemAlgorithm::MlKem512.ciphertext_len();
        for bad_ct_len in [expected_ct_len - 1, expected_ct_len + 1] {
            let mut framed = Vec::with_capacity(FIXED_HEADER_LEN + bad_ct_len + 16);
            framed.extend_from_slice(b"QAEN");
            framed.push(0x01);
            framed.extend_from_slice(&KemAlgorithm::MlKem512.wire_id().to_be_bytes());
            framed.push(AeadAlgorithm::Aes256Gcm.wire_id());
            let bad_len_u16 = u16::try_from(bad_ct_len)
                .ok()
                .unwrap_or_else(|| unreachable!());
            framed.extend_from_slice(&bad_len_u16.to_be_bytes());
            framed.resize(FIXED_HEADER_LEN + bad_ct_len + 16, 0x55);

            for ring in [&empty_ring, &zero_budget] {
                assert_eq!(
                    ring.open(policy, &framed, b"aad"),
                    Err(Error::InvalidLength {
                        expected: expected_ct_len,
                        actual: bad_ct_len,
                    })
                );
            }
        }
    }

    #[test]
    fn kem_keyring_enforces_default_attempt_limit_64_vs_65() {
        let policy = SecurityPolicy::Permissive;
        let wrong = AgileKeyPair::generate(policy, KemAlgorithm::MlKem512)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let valid = AgileKeyPair::generate(policy, KemAlgorithm::MlKem512)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let env = Envelope::seal(
            policy,
            &valid.public,
            AeadAlgorithm::Aes256Gcm,
            b"keyring-bound",
            b"aad",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        let mut ring64 = KemKeyring::new();
        assert_eq!(
            ring64.max_attempts_per_algorithm(),
            DEFAULT_MAX_KEYRING_ATTEMPTS
        );
        for _ in 0..(DEFAULT_MAX_KEYRING_ATTEMPTS - 1) {
            ring64.add_key(
                AgileSecretKey::from_raw(
                    policy,
                    KemAlgorithm::MlKem512,
                    wrong.secret.expose_raw_bytes(),
                )
                .ok()
                .unwrap_or_else(|| unreachable!()),
            );
        }
        let slot63 = ring64.add_key(
            AgileSecretKey::from_raw(
                policy,
                KemAlgorithm::MlKem512,
                valid.secret.expose_raw_bytes(),
            )
            .ok()
            .unwrap_or_else(|| unreachable!()),
        );
        assert_eq!(slot63, DEFAULT_MAX_KEYRING_ATTEMPTS - 1);
        let (pt, meta) = ring64
            .open_with_metadata(policy, &env, b"aad")
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(pt, b"keyring-bound");
        assert_eq!(meta.key_index(), DEFAULT_MAX_KEYRING_ATTEMPTS - 1);
        assert_eq!(meta.attempts(), DEFAULT_MAX_KEYRING_ATTEMPTS);

        let mut ring65 = KemKeyring::new();
        for _ in 0..DEFAULT_MAX_KEYRING_ATTEMPTS {
            ring65.add_key(
                AgileSecretKey::from_raw(
                    policy,
                    KemAlgorithm::MlKem512,
                    wrong.secret.expose_raw_bytes(),
                )
                .ok()
                .unwrap_or_else(|| unreachable!()),
            );
        }
        ring65.add_key(
            AgileSecretKey::from_raw(
                policy,
                KemAlgorithm::MlKem512,
                valid.secret.expose_raw_bytes(),
            )
            .ok()
            .unwrap_or_else(|| unreachable!()),
        );
        assert_eq!(
            ring65.open(policy, &env, b"aad"),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn signature_keyring_bounds_zero_budget_default_64_missing_bucket_and_context_too_long() {
        let policy = SecurityPolicy::Permissive;
        let wrong = AgileSigningKeyPair::generate(policy, SignatureAlgorithm::MlDsa44)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let valid = AgileSigningKeyPair::generate(policy, SignatureAlgorithm::MlDsa44)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let other_alg = AgileSigningKeyPair::generate(policy, SignatureAlgorithm::MlDsa65)
            .ok()
            .unwrap_or_else(|| unreachable!());

        let max_ctx = [0xC3u8; 255];
        let sig = valid
            .signing
            .sign(policy, b"signed-msg", &max_ctx)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let other_sig = other_alg
            .signing
            .sign(policy, b"signed-msg", b"ctx")
            .ok()
            .unwrap_or_else(|| unreachable!());

        // 1. Missing algorithm bucket (empty ring and ring with different algorithm).
        let empty_ring = SignatureKeyring::new();
        assert!(empty_ring.is_empty());
        assert_eq!(
            empty_ring.verify(policy, b"signed-msg", &max_ctx, &sig),
            Err(Error::InvalidSignature)
        );

        let mut single = SignatureKeyring::new();
        single.add_key(valid.verifying.clone());
        assert_eq!(
            single.verify(policy, b"signed-msg", b"ctx", &other_sig),
            Err(Error::InvalidSignature)
        );

        // 2. Context length boundary: 255 bytes succeeds; 256 bytes -> ContextTooLong.
        assert_eq!(
            single.verify(policy, b"signed-msg", &max_ctx, &sig),
            Ok(SignatureAlgorithm::MlDsa44)
        );
        let too_long_ctx = [0xC3u8; 256];
        assert_eq!(
            single.verify(policy, b"signed-msg", &too_long_ctx, &sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );
        assert_eq!(
            empty_ring.verify(policy, b"signed-msg", &too_long_ctx, &sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256,
            })
        );

        // 3. with_max_attempts_per_algorithm(0) refuses even when slot 0 matches.
        let zero_budget = single.with_max_attempts_per_algorithm(0);
        assert_eq!(zero_budget.max_attempts_per_algorithm(), 0);
        assert_eq!(
            zero_budget.verify(policy, b"signed-msg", &max_ctx, &sig),
            Err(Error::InvalidSignature)
        );

        // 4. Default attempt budget (DEFAULT_MAX_KEYRING_ATTEMPTS == 64):
        //    succeeds at 64th key (slot 63), rejected at 65th key (slot 64).
        let mut ring64 = SignatureKeyring::new();
        assert_eq!(
            ring64.max_attempts_per_algorithm(),
            DEFAULT_MAX_KEYRING_ATTEMPTS
        );
        for _ in 0..(DEFAULT_MAX_KEYRING_ATTEMPTS - 1) {
            ring64.add_key(wrong.verifying.clone());
        }
        let slot63 = ring64.add_key(valid.verifying.clone());
        assert_eq!(slot63, DEFAULT_MAX_KEYRING_ATTEMPTS - 1);
        let meta = ring64
            .verify_with_metadata(policy, b"signed-msg", &max_ctx, &sig)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(meta.algorithm(), SignatureAlgorithm::MlDsa44);
        assert_eq!(meta.key_index(), DEFAULT_MAX_KEYRING_ATTEMPTS - 1);
        assert_eq!(meta.attempts(), DEFAULT_MAX_KEYRING_ATTEMPTS);

        let mut ring65 = SignatureKeyring::new();
        for _ in 0..DEFAULT_MAX_KEYRING_ATTEMPTS {
            ring65.add_key(wrong.verifying.clone());
        }
        ring65.add_key(valid.verifying);
        assert_eq!(
            ring65.verify(policy, b"signed-msg", &max_ctx, &sig),
            Err(Error::InvalidSignature)
        );
    }
}
