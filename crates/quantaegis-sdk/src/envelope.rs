//! One-shot envelope encryption (`QAEN` v1 and `QAEN` v2).
//!
//! # Wire Formats
//! - **v1** (frozen): `"QAEN" | 0x01 | kem(2B) | aead(1B) | ctlen(2B) | kem_ct | aead_ct + tag16`
//! - **v2** (see [`v2`]): `"QAEN" | 0x02 | flags(1B) | kem(2B) | aead(1B) | encLen(2B) | kid?(16B) | enc | C(32B) | aead_ct + tag16`
//!
//! # Security Properties
//! - Every `seal` (v1) generates a fresh ephemeral KEM shared secret, derives a 256-bit AEAD key
//!   and 96-bit nonce via `SHAKE256("quantaegis-sdk-envelope-v1" || header || ss, 44)`, and binds
//!   the full header plus length-prefixed caller AAD in AEAD AAD.
//! - Every `seal_v2` (v2) additionally binds the recipient public key hash `P` and caller AAD into
//!   a `SHA3-256` transcript `T` fed into `SHAKE256` key/nonce/commitment derivation, verifies the
//!   32-byte commitment tag `C` in constant time before AEAD decryption, supports optional 16-byte
//!   `kid` headers for O(1) keyring lookup, and enforces size/policy limits via [`EnvelopeOptions`]
//!   before allocating payload buffers or invoking decapsulation.
//! - Legacy [`Envelope::open`] and [`Envelope::open_with_keyring`] open both v1 and v2 without the
//!   default `16 MiB` / `1 MiB` [`EnvelopeOptions`] caps for `v0.3.1` compatibility; use
//!   [`Envelope::open_auto`], [`Envelope::open_auto_with_keyring`], or
//!   [`crate::KemKeyring::open_with_options`] to enforce explicit version, AEAD, `kid`, and size
//!   bounds.
//! - All transient shared secrets, AEAD keys, and failed decryption buffers are zeroized
//!   immediately after use.

pub mod v2;
pub mod v2_stream;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, inout::InOutBuf};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::{CryptoRng, Error, Result, SecretBytes, Zeroize};
use quantaegis_sha3::Shake256;

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::{AeadAlgorithm, KemAlgorithm};
use crate::codec::SecretVec;
use crate::keyring::{DEFAULT_MAX_KEYRING_ATTEMPTS, KemKeyring};
use crate::policy::SecurityPolicy;

pub use v2::{
    COMMITMENT_LEN, DEFAULT_MAX_AAD_LEN, DEFAULT_MAX_PLAINTEXT_LEN, ENVELOPE_VERSION_V2,
    EnvelopeOptions, FLAG_HAS_KID, FLAG_STREAM, KEY_ID_LEN, KeyId, KidMode,
};
pub use v2_stream::{
    DEFAULT_MAX_STREAM_PLAINTEXT_LEN, EnvelopeStreamOpener, EnvelopeStreamSealer,
    HARD_MAX_STREAM_PLAINTEXT_LEN, OpenStreamOutcome, STREAM_CHUNK_LEN, STREAM_MAX_RECORD_WIRE_LEN,
    STREAM_RECORD_HEADER_LEN, STREAM_TAG_LEN, StreamOptions,
};

pub(crate) const ENVELOPE_MAGIC: &[u8; 4] = b"QAEN";
const ENVELOPE_VERSION: u8 = 0x01;
const KDF_DOMAIN: &[u8] = b"quantaegis-sdk-envelope-v1";
pub(crate) const FIXED_HEADER_LEN: usize = 10; // 4 (magic) + 1 (ver) + 2 (kem) + 1 (aead) + 2 (ct_len)

/// Parsed envelope header metadata (inspectable before decryption for routing / CBOM telemetry).
///
/// All fields are **unauthenticated** until decryption succeeds via [`Envelope::open`],
/// [`Envelope::open_auto`], or [`crate::KemKeyring`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EnvelopeHeader {
    version: u8,
    kem: KemAlgorithm,
    aead: AeadAlgorithm,
    kem_ct_len: usize,
    flags: u8,
    kid: Option<KeyId>,
}

impl EnvelopeHeader {
    pub(crate) const fn new_v2(
        kem: KemAlgorithm,
        aead: AeadAlgorithm,
        kem_ct_len: usize,
        flags: u8,
        kid: Option<KeyId>,
    ) -> Self {
        Self {
            version: ENVELOPE_VERSION_V2,
            kem,
            aead,
            kem_ct_len,
            flags,
            kid,
        }
    }

    /// Envelope wire format version (`1` for QAEN v1, `2` for QAEN v2).
    #[inline]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// KEM algorithm used to encapsulate the envelope key.
    #[inline]
    pub const fn kem(&self) -> KemAlgorithm {
        self.kem
    }

    /// 256-bit AEAD algorithm used to encrypt the payload.
    #[inline]
    pub const fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    /// Declared KEM ciphertext byte length.
    #[inline]
    pub const fn kem_ct_len(&self) -> usize {
        self.kem_ct_len
    }

    /// QAEN v2 header flags byte (`0` for QAEN v1).
    #[inline]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Unauthenticated 16-byte Key ID (`kid`), if present in a QAEN v2 header.
    #[inline]
    pub const fn kid(&self) -> Option<&KeyId> {
        self.kid.as_ref()
    }

    /// Returns `true` if the header carries a 16-byte `kid`.
    #[inline]
    pub const fn has_kid(&self) -> bool {
        self.kid.is_some()
    }

    /// Returns `true` if the QAEN v2 streaming flag bit is set (always `false` for one-shot envelopes).
    #[inline]
    pub const fn is_stream(&self) -> bool {
        (self.flags & FLAG_STREAM) != 0
    }
}

/// Unified parsed layout for QAEN v1 and QAEN v2 envelopes.
#[derive(Copy, Clone, Debug)]
pub(crate) enum ParsedEnvelope {
    V1 {
        header: EnvelopeHeader,
        header_end: usize,
        ciphertext_body_len: usize,
    },
    V2(v2::ParsedV2Layout),
}

impl ParsedEnvelope {
    #[inline]
    pub(crate) const fn header(&self) -> EnvelopeHeader {
        match *self {
            Self::V1 { header, .. } => header,
            Self::V2(layout) => layout.header,
        }
    }

    #[inline]
    pub(crate) const fn ciphertext_body_len(&self) -> usize {
        match *self {
            Self::V1 {
                ciphertext_body_len,
                ..
            } => ciphertext_body_len,
            Self::V2(layout) => layout.ciphertext_body_len,
        }
    }
}

/// Derives `(aead_key[32], nonce[12])` bound to the full envelope header and KEM shared secret.
fn derive_aead_key_and_nonce(
    header_bytes: &[u8],
    shared_secret: &[u8; 32],
) -> (SecretBytes<32>, SecretBytes<12>) {
    let mut xof = Shake256::new();
    xof.update(KDF_DOMAIN);
    xof.update(header_bytes);
    xof.update(shared_secret);
    let mut reader = xof.finalize_xof();

    let mut key = SecretBytes::new([0; 32]);
    let mut nonce = SecretBytes::new([0; 12]);
    reader.squeeze(key.expose_secret_mut());
    reader.squeeze(nonce.expose_secret_mut());
    (key, nonce)
}

/// Builds domain-separated AEAD AAD binding both the envelope header and caller `aad`.
fn build_bound_aad(header_bytes: &[u8], caller_aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_bytes.len() + 8 + caller_aad.len());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(&(caller_aad.len() as u64).to_be_bytes());
    out.extend_from_slice(caller_aad);
    out
}

/// High-level envelope encryption operations (`seal`, `open`, `open_with_keyring`, `inspect`).
pub struct Envelope;

impl Envelope {
    /// Inspects the envelope header metadata (QAEN v1 or v2) without decrypting.
    ///
    /// Returned fields are **unauthenticated** until `open` / `open_auto` succeeds.
    pub fn inspect(envelope: &[u8]) -> Result<EnvelopeHeader> {
        Ok(parse_envelope(envelope)?.header())
    }

    /// Alias of [`Self::inspect`] emphasizing that QAEN v2 metadata (`flags`, optional `kid`)
    /// is unauthenticated prior to decryption.
    pub fn inspect_detailed(envelope: &[u8]) -> Result<EnvelopeHeader> {
        Self::inspect(envelope)
    }

    /// Computes the deterministic 16-byte QAEN v2 Key ID for `recipient`:
    /// `SHA3-256("QAEN2/kid" || SHA3-256("QAEN2/pk" || kem_be || raw_ek))[..16]`.
    pub fn derive_kid(recipient: &AgilePublicKey) -> KeyId {
        v2::derive_kid(recipient)
    }

    /// Computes the deterministic 16-byte QAEN v2 Key ID for `secret`.
    pub fn derive_kid_from_secret(secret: &AgileSecretKey) -> Result<KeyId> {
        v2::derive_kid_from_secret(secret)
    }

    /// Inspects unauthenticated metadata from a QAEN v2 streaming header (`H` or `H || C || ...`).
    ///
    /// Rejects one-shot envelopes (`FLAG_STREAM` unset) with [`Error::UnsupportedVersion`].
    pub fn inspect_stream_header(bytes: &[u8]) -> Result<EnvelopeHeader> {
        v2_stream::inspect_stream_header(bytes)
    }

    /// Returns the exact byte length of the `H || C[32]` streaming prefix once at least 11 bytes
    /// are available (`Ok(None)` if fewer than 11 leading bytes are valid so far).
    pub fn stream_prefix_len(bytes: &[u8]) -> Result<Option<usize>> {
        v2_stream::stream_prefix_len(bytes)
    }

    /// Initializes a QAEN v2 streaming sealer using caller-supplied `rng`, returning
    /// `(sealer, prefix_bytes)`.
    #[allow(clippy::too_many_arguments)]
    pub fn stream_sealer_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        options: StreamOptions,
        associated_data: &[u8],
        rng: &mut R,
    ) -> Result<(EnvelopeStreamSealer, Vec<u8>)> {
        EnvelopeStreamSealer::new_with_rng(
            policy,
            recipient,
            aead,
            kid_mode,
            options,
            associated_data,
            rng,
        )
    }

    /// Initializes a QAEN v2 streaming sealer using the OS CSPRNG, returning
    /// `(sealer, prefix_bytes)`.
    #[cfg(feature = "os-rng")]
    pub fn stream_sealer(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        options: StreamOptions,
        associated_data: &[u8],
    ) -> Result<(EnvelopeStreamSealer, Vec<u8>)> {
        EnvelopeStreamSealer::new(policy, recipient, aead, kid_mode, options, associated_data)
    }

    /// Initializes a QAEN v2 streaming opener from the exact `H || C[32]` `prefix` and a single
    /// recipient secret key.
    pub fn stream_opener(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        options: StreamOptions,
        prefix: &[u8],
        associated_data: &[u8],
    ) -> Result<EnvelopeStreamOpener> {
        EnvelopeStreamOpener::new(policy, recipient_secret, options, prefix, associated_data)
    }

    /// Initializes a QAEN v2 streaming opener from the exact `H || C[32]` `prefix` using a
    /// [`KemKeyring`].
    pub fn stream_opener_with_keyring(
        policy: SecurityPolicy,
        keyring: &KemKeyring,
        options: StreamOptions,
        prefix: &[u8],
        associated_data: &[u8],
    ) -> Result<EnvelopeStreamOpener> {
        EnvelopeStreamOpener::new_with_keyring(policy, keyring, options, prefix, associated_data)
    }

    /// Encrypts `plaintext` into a **QAEN v2** one-shot envelope using caller-supplied `rng`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_v2_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        options: EnvelopeOptions,
        plaintext: &[u8],
        associated_data: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        v2::seal_v2_with_rng(
            policy,
            recipient,
            aead,
            kid_mode,
            options,
            plaintext,
            associated_data,
            rng,
        )
    }

    /// Encrypts `plaintext` into a **QAEN v2** one-shot envelope using the OS CSPRNG and
    /// default [`EnvelopeOptions`].
    #[cfg(feature = "os-rng")]
    pub fn seal_v2(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        Self::seal_v2_with_options(
            policy,
            recipient,
            aead,
            kid_mode,
            EnvelopeOptions::default(),
            plaintext,
            associated_data,
        )
    }

    /// Encrypts `plaintext` into a **QAEN v2** one-shot envelope using the OS CSPRNG and
    /// explicit [`EnvelopeOptions`].
    #[cfg(feature = "os-rng")]
    pub fn seal_v2_with_options(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        options: EnvelopeOptions,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut rng = OsRng;
        Self::seal_v2_with_rng(
            policy,
            recipient,
            aead,
            kid_mode,
            options,
            plaintext,
            associated_data,
            &mut rng,
        )
    }

    /// Encrypts `plaintext` for `recipient` under `policy` using caller-supplied `rng`,
    /// binding optional `associated_data`.
    pub fn seal_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        plaintext: &[u8],
        associated_data: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        let ((mut packet, packet_len), ss) =
            recipient.encaps_with_output(policy, rng, |kem_ct| {
                let ct_len_u16 =
                    u16::try_from(kem_ct.len()).map_err(|_| Error::EncryptionFailed)?;

                // QAEN v1 stores the tag after the ciphertext. Reserve the complete packet
                // before key derivation so the payload never needs a second allocation.
                let header_len = FIXED_HEADER_LEN + kem_ct.len();
                let packet_len = header_len
                    .checked_add(plaintext.len())
                    .and_then(|n| n.checked_add(aead.tag_len()))
                    .ok_or(Error::EncryptionFailed)?;
                let mut packet = Vec::new();
                packet
                    .try_reserve_exact(packet_len)
                    .map_err(|_| Error::EncryptionFailed)?;
                packet.extend_from_slice(ENVELOPE_MAGIC);
                packet.push(ENVELOPE_VERSION);
                packet.extend_from_slice(&recipient.algorithm().wire_id().to_be_bytes());
                packet.push(aead.wire_id());
                packet.extend_from_slice(&ct_len_u16.to_be_bytes());
                packet.extend_from_slice(kem_ct);
                Ok((packet, packet_len))
            })?;
        let header_len = packet.len();
        let bound_aad = build_bound_aad(&packet, associated_data);
        let (key, nonce) = derive_aead_key_and_nonce(&packet, ss.expose_secret());
        drop(ss);

        // Keep the input borrowed and wipe any partial output on failure.
        packet.resize(packet_len, 0);
        let mut packet = SecretVec::from_vec(packet);
        let (ciphertext, tag_out) = packet[header_len..].split_at_mut(plaintext.len());
        let io = InOutBuf::new(plaintext, ciphertext).map_err(|_| Error::EncryptionFailed)?;
        let tag = match aead {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(key.expose_secret().into());
                cipher.encrypt_inout_detached(nonce.expose_secret().into(), &bound_aad, io)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(key.expose_secret().into());
                cipher.encrypt_inout_detached(nonce.expose_secret().into(), &bound_aad, io)
            }
        }
        .map_err(|_| Error::EncryptionFailed)?;
        drop((key, nonce));
        tag_out.copy_from_slice(&tag);
        Ok(packet.into_vec())
    }

    /// Encrypts `plaintext` for `recipient` under `policy`, binding optional `associated_data`.
    #[cfg(feature = "os-rng")]
    pub fn seal(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut rng = OsRng;
        Self::seal_with_rng(
            policy,
            recipient,
            aead,
            plaintext,
            associated_data,
            &mut rng,
        )
    }

    /// Decrypts a QAEN v1 or v2 `envelope` with `recipient_secret`, enforcing `policy` and
    /// verifying `aad`.
    ///
    /// Validation order:
    /// 1. Parse the envelope header (`InvalidCiphertext`, `UnsupportedVersion`,
    ///    `UnsupportedAlgorithm`, or `InvalidLength` for non-canonical v2 `encLen`).
    /// 2. Validate the envelope KEM algorithm against `policy` (`PolicyViolation`).
    /// 3. Validate `recipient_secret`'s algorithm against `policy` (`PolicyViolation`).
    /// 4. Check algorithm match (`InvalidDecapsulationKey`).
    /// 5. Validate KEM ciphertext length (`InvalidLength`) and perform KEM decapsulation +
    ///    (for v2) constant-time commitment check + AEAD authentication (`AuthenticationFailed`).
    pub fn open(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        Self::open_auto(
            policy,
            recipient_secret,
            EnvelopeOptions::legacy_compat(),
            envelope,
            aad,
        )
    }

    /// Decrypts a QAEN v1 or v2 `envelope` with `recipient_secret`, enforcing both `policy` and
    /// `options` (version, AEAD, `kid` presence, and size bounds) prior to key operations.
    pub fn open_auto(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        options: EnvelopeOptions,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let parsed = parse_envelope(envelope)?;
        let hdr = parsed.header();
        options.validate_open(&hdr, parsed.ciphertext_body_len(), aad.len())?;
        policy.validate_kem(hdr.kem)?;
        policy.validate_kem(recipient_secret.algorithm())?;
        if recipient_secret.algorithm() != hdr.kem {
            return Err(Error::InvalidDecapsulationKey);
        }

        match parsed {
            ParsedEnvelope::V1 { header_end, .. } => {
                let header_bytes = &envelope[..header_end];
                let aead_ct = &envelope[header_end..];
                let bound_aad = build_bound_aad(header_bytes, aad);
                decrypt_with_key(
                    policy,
                    recipient_secret,
                    hdr.aead,
                    header_bytes,
                    aead_ct,
                    &bound_aad,
                    &mut None,
                )
            }
            ParsedEnvelope::V2(layout) => {
                let pk_hash = v2::pk_hash_from_secret(recipient_secret)?;
                v2::decrypt_v2_with_key(
                    policy,
                    recipient_secret,
                    &pk_hash,
                    layout,
                    envelope,
                    aad,
                    &mut None,
                )
            }
        }
    }

    /// Attempts decryption across a keyring of active/previous keys for zero-downtime key rotation
    /// and algorithm migration (e.g., transitioning from `ML-KEM-768` to `X-Wing` or `ML-KEM-1024`).
    ///
    /// Supports both QAEN v1 and QAEN v2 envelopes. Tries at most [`DEFAULT_MAX_KEYRING_ATTEMPTS`]
    /// keys matching the envelope's KEM algorithm. For O(1) `kid`-indexed lookup, unknown-frame
    /// tolerance, and configurable attempt budgets, use [`crate::KemKeyring`].
    pub fn open_with_keyring(
        policy: SecurityPolicy,
        keyring: &[&AgileSecretKey],
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        Self::open_auto_with_keyring(
            policy,
            keyring,
            EnvelopeOptions::legacy_compat(),
            envelope,
            aad,
        )
    }

    /// Attempts decryption across a slice of keys for QAEN v1 or v2 envelopes while enforcing
    /// `options` before attempting any decapsulation.
    pub fn open_auto_with_keyring(
        policy: SecurityPolicy,
        keyring: &[&AgileSecretKey],
        options: EnvelopeOptions,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let parsed = parse_envelope(envelope)?;
        let hdr = parsed.header();
        options.validate_open(&hdr, parsed.ciphertext_body_len(), aad.len())?;
        policy.validate_kem(hdr.kem)?;

        match parsed {
            ParsedEnvelope::V1 { header_end, .. } => {
                let expected_ct_len = hdr.kem.ciphertext_len();
                if hdr.kem_ct_len != expected_ct_len {
                    return Err(Error::InvalidLength {
                        expected: expected_ct_len,
                        actual: hdr.kem_ct_len,
                    });
                }

                let header_bytes = &envelope[..header_end];
                let aead_ct = &envelope[header_end..];
                let mut bound_aad = None;
                let mut spare = None;
                for key in keyring
                    .iter()
                    .filter(|key| key.algorithm() == hdr.kem)
                    .take(DEFAULT_MAX_KEYRING_ATTEMPTS)
                {
                    if let Ok(pt) = decrypt_with_key(
                        policy,
                        key,
                        hdr.aead,
                        header_bytes,
                        aead_ct,
                        bound_aad.get_or_insert_with(|| build_bound_aad(header_bytes, aad)),
                        &mut spare,
                    ) {
                        return Ok(pt);
                    }
                }
                Err(Error::AuthenticationFailed)
            }
            ParsedEnvelope::V2(layout) => {
                let mut spare = None;
                for key in keyring
                    .iter()
                    .filter(|key| key.algorithm() == hdr.kem)
                    .take(DEFAULT_MAX_KEYRING_ATTEMPTS)
                {
                    let Ok(pk_hash) = v2::pk_hash_from_secret(key) else {
                        continue;
                    };
                    if let Ok(pt) = v2::decrypt_v2_with_key(
                        policy, key, &pk_hash, layout, envelope, aad, &mut spare,
                    ) {
                        return Ok(pt);
                    }
                }
                Err(Error::AuthenticationFailed)
            }
        }
    }
}

pub(crate) fn decrypt_with_key(
    policy: SecurityPolicy,
    recipient_secret: &AgileSecretKey,
    aead: AeadAlgorithm,
    header_bytes: &[u8],
    aead_ct: &[u8],
    bound_aad: &[u8],
    spare: &mut Option<SecretVec>,
) -> Result<Vec<u8>> {
    let ss = recipient_secret.decaps(policy, &header_bytes[FIXED_HEADER_LEN..])?;
    let (key, nonce) = derive_aead_key_and_nonce(header_bytes, ss.expose_secret());
    drop(ss);

    // QAEN v1 appends a 16-byte tag for both algorithms. Borrow the ciphertext
    // and allocate only the plaintext, after successful KEM validation.
    let (ciphertext, tag) = aead_ct
        .split_last_chunk::<16>()
        .ok_or(Error::InvalidCiphertext)?;
    let mut plaintext = spare
        .take()
        .unwrap_or_else(|| SecretVec::zeroed(ciphertext.len()));
    let io = InOutBuf::new(ciphertext, &mut plaintext).map_err(|_| Error::AuthenticationFailed)?;
    let verified = match aead {
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.expose_secret().into());
            cipher.decrypt_inout_detached(nonce.expose_secret().into(), bound_aad, io, tag.into())
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(key.expose_secret().into());
            cipher.decrypt_inout_detached(nonce.expose_secret().into(), bound_aad, io, tag.into())
        }
    };
    drop((key, nonce));
    if verified.is_err() {
        // Do not rely on either cipher leaving its output untouched on failure.
        // Only a cleared buffer may survive until the next attempt on this packet.
        plaintext.zeroize();
        *spare = Some(plaintext);
        return Err(Error::AuthenticationFailed);
    }
    Ok(plaintext.into_vec())
}

pub(crate) fn parse_envelope(envelope: &[u8]) -> Result<ParsedEnvelope> {
    // Both QAEN v1 (min 26 bytes) and QAEN v2 (min 59 bytes) require at least 26 bytes.
    // Checking the 26-byte minimum before inspecting the version byte preserves exact v1
    // `InvalidCiphertext` precedence for truncated 5..25-byte frames carrying unknown versions.
    if envelope.len() < FIXED_HEADER_LEN + 16 || &envelope[0..4] != ENVELOPE_MAGIC {
        return Err(Error::InvalidCiphertext);
    }
    match envelope[4] {
        ENVELOPE_VERSION => {
            let (header, header_end) = parse_header(envelope)?;
            let ciphertext_body_len = envelope.len() - header_end - header.aead.tag_len();
            Ok(ParsedEnvelope::V1 {
                header,
                header_end,
                ciphertext_body_len,
            })
        }
        ENVELOPE_VERSION_V2 => Ok(ParsedEnvelope::V2(v2::parse_header_v2(envelope)?)),
        _ => Err(Error::UnsupportedVersion),
    }
}

pub(crate) fn parse_header(envelope: &[u8]) -> Result<(EnvelopeHeader, usize)> {
    if envelope.len() < FIXED_HEADER_LEN + 16 {
        return Err(Error::InvalidCiphertext);
    }
    if &envelope[0..4] != ENVELOPE_MAGIC {
        return Err(Error::InvalidCiphertext);
    }
    if envelope[4] != ENVELOPE_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let kem = KemAlgorithm::from_wire_id(u16::from_be_bytes([envelope[5], envelope[6]]))?;
    let aead = AeadAlgorithm::from_wire_id(envelope[7])?;
    let kem_ct_len = usize::from(u16::from_be_bytes([envelope[8], envelope[9]]));
    let header_end = FIXED_HEADER_LEN
        .checked_add(kem_ct_len)
        .ok_or(Error::InvalidCiphertext)?;
    let min_len = header_end
        .checked_add(aead.tag_len())
        .ok_or(Error::InvalidCiphertext)?;
    if envelope.len() < min_len {
        return Err(Error::InvalidCiphertext);
    }
    Ok((
        EnvelopeHeader {
            version: ENVELOPE_VERSION,
            kem,
            aead,
            kem_ct_len,
            flags: 0,
            kid: None,
        },
        header_end,
    ))
}

pub(crate) fn build_bound_aad_pub(header_bytes: &[u8], caller_aad: &[u8]) -> Vec<u8> {
    build_bound_aad(header_bytes, caller_aad)
}

#[cfg(all(test, feature = "os-rng"))]
mod tests {
    use super::*;
    use crate::agility::AgileKeyPair;
    use aes_gcm::aead::{Aead, Payload};

    #[test]
    fn only_cleared_storage_is_reused_between_key_attempts() -> Result<()> {
        let policy = SecurityPolicy::Permissive;
        let pair = AgileKeyPair::generate(policy, KemAlgorithm::MlKem768)?;
        let other = AgileKeyPair::generate(policy, KemAlgorithm::MlKem768)?;
        for alg in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            let msg = [0x77; 257];
            let packet = Envelope::seal(policy, &pair.public, alg, &msg, b"bound")?;
            let (_, end) = parse_header(&packet)?;
            let (header, sealed) = packet.split_at(end);
            let aad = build_bound_aad(header, b"bound");
            // An implementation may leave its destination untouched on failure.
            // Start with nonzero bytes so this also tests the SDK's own wipe.
            let storage = SecretVec::from_vec(vec![0xa5; msg.len()]);
            let address = storage.as_ptr();
            let mut spare = Some(storage);
            for _ in 0..2 {
                assert_eq!(
                    decrypt_with_key(policy, &other.secret, alg, header, sealed, &aad, &mut spare),
                    Err(Error::AuthenticationFailed)
                );
                let cleared = spare.as_mut().ok_or(Error::AuthenticationFailed)?;
                assert_eq!(cleared.as_ptr(), address);
                assert!(cleared.iter().all(|&b| b == 0));
                cleared.fill(0x5a);
            }
            let result =
                decrypt_with_key(policy, &pair.secret, alg, header, sealed, &aad, &mut spare)?;
            assert_eq!(result.as_ptr(), address);
            assert_eq!(result, msg);
            assert!(spare.is_none());
        }
        Ok(())
    }

    #[test]
    fn seal_and_encaps_validate_policy_before_drawing_randomness() -> Result<()> {
        struct Fail(usize);
        impl CryptoRng for Fail {
            fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<()> {
                self.0 += 1;
                bytes.fill(0xee);
                Err(Error::RngFailure)
            }
        }
        let policy = SecurityPolicy::Permissive;
        for kem in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::XWing,
        ] {
            let pair = AgileKeyPair::generate(policy, kem)?;
            for p in [SecurityPolicy::HybridRequired, policy] {
                let mut rng = Fail(0);
                let (expected, calls) = if p.validate_kem(kem).is_err() {
                    (Error::PolicyViolation, 0)
                } else {
                    (Error::RngFailure, 1)
                };
                assert_eq!(
                    pair.public.encaps_with_rng(p, &mut rng).err(),
                    Some(expected)
                );
                assert_eq!(rng.0, calls);
                assert_eq!(
                    Envelope::seal_with_rng(
                        p,
                        &pair.public,
                        AeadAlgorithm::Aes256Gcm,
                        b"",
                        b"",
                        &mut rng
                    ),
                    Err(expected)
                );
                assert_eq!(rng.0, calls * 2);
            }
        }
        Ok(())
    }

    #[test]
    fn seal_matches_combined_aead_at_block_boundaries() -> Result<()> {
        let policy = SecurityPolicy::Permissive;
        let kp = AgileKeyPair::generate(policy, KemAlgorithm::MlKem768)?;
        let aad = b"\0order=42";
        for aead in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            for len in [0, 1, 15, 16, 17, 63, 64, 65, 65_536] {
                let msg = vec![0xa5; len];
                let packet = Envelope::seal(policy, &kp.public, aead, &msg, aad)?;
                let header_len = FIXED_HEADER_LEN + kp.public.algorithm().ciphertext_len();
                let (header, sealed) = packet.split_at(header_len);
                let ss = kp.secret.decaps(policy, &header[FIXED_HEADER_LEN..])?;
                let (key, nonce) = derive_aead_key_and_nonce(header, ss.expose_secret());
                let bound = build_bound_aad(header, aad);
                let payload = Payload {
                    msg: &msg,
                    aad: &bound,
                };
                let expected = match aead {
                    AeadAlgorithm::Aes256Gcm => Aes256Gcm::new(key.expose_secret().into())
                        .encrypt(nonce.expose_secret().into(), payload),
                    AeadAlgorithm::ChaCha20Poly1305 => {
                        ChaCha20Poly1305::new(key.expose_secret().into())
                            .encrypt(nonce.expose_secret().into(), payload)
                    }
                }
                .map_err(|_| Error::EncryptionFailed)?;
                assert_eq!(sealed, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn envelope_roundtrip_all_kems_and_aeads() {
        let policy = SecurityPolicy::Permissive;
        let msg = b"Confidential post-quantum payload (HNDL-protected)";
        let aad = b"tenant=acme;schema=v1";

        for kem in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::XWing,
        ] {
            let kp = AgileKeyPair::generate(policy, kem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            for aead in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
                let ct = Envelope::seal(policy, &kp.public, aead, msg, aad)
                    .ok()
                    .unwrap_or_else(|| unreachable!());

                let hdr = Envelope::inspect(&ct)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(hdr.version(), 1);
                assert_eq!(hdr.kem(), kem);
                assert_eq!(hdr.aead(), aead);
                assert_eq!(hdr.kem_ct_len(), kem.ciphertext_len());

                let pt = Envelope::open(policy, &kp.secret, &ct, aad)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(pt, msg);

                // Wrong AAD must fail authentication
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &ct, b"wrong-aad"),
                    Err(Error::AuthenticationFailed)
                );

                // Tampering with ciphertext body or KEM ciphertext must fail authentication
                let mut tampered = ct.clone();
                let last = tampered.len() - 1;
                tampered[last] ^= 0x01;
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &tampered, aad),
                    Err(Error::AuthenticationFailed)
                );

                let mut tampered_kem = ct.clone();
                tampered_kem[FIXED_HEADER_LEN] ^= 0x01;
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &tampered_kem, aad),
                    Err(Error::AuthenticationFailed)
                );

                // Unsupported version and unknown algorithm IDs are separated from auth errors
                let mut bad_ver = ct.clone();
                bad_ver[4] = 0x03;
                assert_eq!(Envelope::inspect(&bad_ver), Err(Error::UnsupportedVersion));
                let mut bad_kem = ct.clone();
                bad_kem[5] = 0xFF;
                assert_eq!(
                    Envelope::inspect(&bad_kem),
                    Err(Error::UnsupportedAlgorithm)
                );
                let mut bad_aead = ct;
                bad_aead[7] = 0xFF;
                assert_eq!(
                    Envelope::inspect(&bad_aead),
                    Err(Error::UnsupportedAlgorithm)
                );
            }
        }
    }

    #[test]
    fn envelope_policy_enforcement_and_keyring_migration() {
        // Generate legacy ML-KEM-768 key and new X-Wing hybrid key
        let old_kp = AgileKeyPair::generate(
            SecurityPolicy::CryptrecCategory3Plus,
            KemAlgorithm::MlKem768,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let new_kp = AgileKeyPair::generate(SecurityPolicy::HybridRequired, KemAlgorithm::XWing)
            .ok()
            .unwrap_or_else(|| unreachable!());

        let env_old = Envelope::seal(
            SecurityPolicy::CryptrecCategory3Plus,
            &old_kp.public,
            AeadAlgorithm::Aes256Gcm,
            b"legacy-mlkem768-data",
            b"ctx",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        let env_new = Envelope::seal(
            SecurityPolicy::HybridRequired,
            &new_kp.public,
            AeadAlgorithm::Aes256Gcm,
            b"new-xwing-data",
            b"ctx",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        // Zero-downtime keyring accepts both under CRYPTREC Category 3+ policy
        let ring = [&new_kp.secret, &old_kp.secret];
        assert_eq!(
            Envelope::open_with_keyring(
                SecurityPolicy::CryptrecCategory3Plus,
                &[&new_kp.secret],
                &env_old,
                b"ctx",
            ),
            Err(Error::AuthenticationFailed)
        );
        assert_eq!(
            Envelope::open_with_keyring(
                SecurityPolicy::CryptrecCategory3Plus,
                &ring,
                &env_old,
                b"ctx"
            ),
            Ok(b"legacy-mlkem768-data".to_vec())
        );
        assert_eq!(
            Envelope::open_with_keyring(
                SecurityPolicy::CryptrecCategory3Plus,
                &ring,
                &env_new,
                b"ctx"
            ),
            Ok(b"new-xwing-data".to_vec())
        );

        // Once switched to HybridRequired policy, legacy non-hybrid ML-KEM-768 is rejected
        assert_eq!(
            Envelope::open_with_keyring(SecurityPolicy::HybridRequired, &ring, &env_old, b"ctx"),
            Err(Error::PolicyViolation)
        );

        // Policy validation order in single-key `open` matches `open_with_keyring`:
        // forbidden envelope or forbidden key -> PolicyViolation; both allowed but mismatched -> InvalidDecapsulationKey.
        assert_eq!(
            Envelope::open(
                SecurityPolicy::HybridRequired,
                &new_kp.secret,
                &env_old,
                b"ctx"
            ),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            Envelope::open(
                SecurityPolicy::HybridRequired,
                &old_kp.secret,
                &env_new,
                b"ctx"
            ),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            Envelope::open(
                SecurityPolicy::CryptrecCategory3Plus,
                &old_kp.secret,
                &env_new,
                b"ctx"
            ),
            Err(Error::InvalidDecapsulationKey)
        );

        // Sealing with a non-hybrid key under HybridRequired MUST fail with PolicyViolation.
        for aead in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            assert_eq!(
                Envelope::seal(
                    SecurityPolicy::HybridRequired,
                    &old_kp.public,
                    aead,
                    b"blocked-payload",
                    b"ctx"
                ),
                Err(Error::PolicyViolation)
            );
        }
    }

    #[test]
    fn envelope_empty_plaintext_and_empty_aad_roundtrip() {
        let policy = SecurityPolicy::Permissive;

        for kem in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
            KemAlgorithm::XWing,
        ] {
            let kp = AgileKeyPair::generate(policy, kem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            for aead in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
                for (pt, aad) in [
                    (&b""[..], &b""[..]),
                    (&b""[..], &b"non-empty-aad"[..]),
                    (&b"non-empty-pt"[..], &b""[..]),
                ] {
                    let ct = Envelope::seal(policy, &kp.public, aead, pt, aad)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    assert_eq!(
                        ct.len(),
                        FIXED_HEADER_LEN + kem.ciphertext_len() + pt.len() + aead.tag_len()
                    );
                    let opened = Envelope::open(policy, &kp.secret, &ct, aad)
                        .ok()
                        .unwrap_or_else(|| unreachable!());
                    assert_eq!(opened, pt);

                    // Flipping the last tag byte must fail authentication even for empty plaintext.
                    let mut tampered = ct.clone();
                    let last = tampered.len() - 1;
                    tampered[last] ^= 0x01;
                    assert_eq!(
                        Envelope::open(policy, &kp.secret, &tampered, aad),
                        Err(Error::AuthenticationFailed)
                    );
                }
            }
        }
    }

    #[test]
    fn envelope_parse_header_boundary_lengths_bad_magic_and_kem_ct_len_mismatch() {
        let policy = SecurityPolicy::Permissive;
        let kp = AgileKeyPair::generate(policy, KemAlgorithm::MlKem768)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let valid_empty = Envelope::seal(policy, &kp.public, AeadAlgorithm::Aes256Gcm, b"", b"")
            .ok()
            .unwrap_or_else(|| unreachable!());
        let expected_ct_len = KemAlgorithm::MlKem768.ciphertext_len();
        let min_len = FIXED_HEADER_LEN + expected_ct_len + AeadAlgorithm::Aes256Gcm.tag_len();
        assert_eq!(valid_empty.len(), min_len);

        // Truncated lengths: 0, 1, 9, 25, 26, and min_len - 1 -> InvalidCiphertext.
        for trunc in [0usize, 1, 9, 25, 26, min_len - 1] {
            let slice = &valid_empty[..trunc];
            assert_eq!(Envelope::inspect(slice), Err(Error::InvalidCiphertext));
            assert_eq!(
                Envelope::open(policy, &kp.secret, slice, b""),
                Err(Error::InvalidCiphertext)
            );
            assert_eq!(
                Envelope::open_with_keyring(policy, &[&kp.secret], slice, b""),
                Err(Error::InvalidCiphertext)
            );
        }

        // Exactly 26 bytes with bad magic -> InvalidCiphertext.
        assert_eq!(
            Envelope::inspect(&[0u8; FIXED_HEADER_LEN + 16]),
            Err(Error::InvalidCiphertext)
        );

        // Corrupting any byte of the 4-byte "QAEN" magic -> InvalidCiphertext.
        for pos in 0..4 {
            let mut bad_magic = valid_empty.clone();
            bad_magic[pos] ^= 0x01;
            assert_eq!(Envelope::inspect(&bad_magic), Err(Error::InvalidCiphertext));
            assert_eq!(
                Envelope::open(policy, &kp.secret, &bad_magic, b""),
                Err(Error::InvalidCiphertext)
            );
        }

        // Declared kem_ct_len = expected - 1 and expected + 1 with sufficient total buffer length:
        // inspect succeeds on framing, while open / open_with_keyring return InvalidLength.
        for bad_ct_len in [expected_ct_len - 1, expected_ct_len + 1] {
            let mut framed = Vec::with_capacity(FIXED_HEADER_LEN + bad_ct_len + 16);
            framed.extend_from_slice(ENVELOPE_MAGIC);
            framed.push(ENVELOPE_VERSION);
            framed.extend_from_slice(&KemAlgorithm::MlKem768.wire_id().to_be_bytes());
            framed.push(AeadAlgorithm::Aes256Gcm.wire_id());
            let bad_len_u16 = u16::try_from(bad_ct_len)
                .ok()
                .unwrap_or_else(|| unreachable!());
            framed.extend_from_slice(&bad_len_u16.to_be_bytes());
            framed.resize(FIXED_HEADER_LEN + bad_ct_len + 16, 0xAA);

            let hdr = Envelope::inspect(&framed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(hdr.kem_ct_len(), bad_ct_len);

            let expected_err = Err(Error::InvalidLength {
                expected: expected_ct_len,
                actual: bad_ct_len,
            });
            assert_eq!(
                Envelope::open(policy, &kp.secret, &framed, b""),
                expected_err
            );
            assert_eq!(
                Envelope::open_with_keyring(policy, &[&kp.secret], &framed, b""),
                expected_err
            );
            assert_eq!(
                Envelope::open_with_keyring(policy, &[], &framed, b""),
                expected_err
            );
        }
    }

    #[test]
    fn open_with_keyring_enforces_default_attempt_limit_64_vs_65() {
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
            b"limit-check",
            b"aad",
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        // 64th matching key (index 63) succeeds.
        let mut ring64 = vec![&wrong.secret; DEFAULT_MAX_KEYRING_ATTEMPTS - 1];
        ring64.push(&valid.secret);
        assert_eq!(
            Envelope::open_with_keyring(policy, &ring64, &env, b"aad"),
            Ok(b"limit-check".to_vec())
        );

        // 65th matching key (index 64) is cut off at DEFAULT_MAX_KEYRING_ATTEMPTS.
        let mut ring65 = vec![&wrong.secret; DEFAULT_MAX_KEYRING_ATTEMPTS];
        ring65.push(&valid.secret);
        assert_eq!(
            Envelope::open_with_keyring(policy, &ring65, &env, b"aad"),
            Err(Error::AuthenticationFailed)
        );
    }
}
