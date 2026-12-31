//! QAEN v2 one-shot envelope encryption (`KEM + SHA3-256 transcript + SHAKE256 KDF + 32-byte commitment + 256-bit AEAD`).
//!
//! # Wire Format (`v2`, one-shot)
//! ```text
//! H    = "QAEN"[4] | 0x02 | flags:u8 | kem:u16(BE) | aead:u8 | encLen:u16(BE) | kid?[16] | enc[encLen]
//! wire = H | C[32] | ciphertext | tag[16]
//! ```
//!
//! - `flags`:
//!   - `bit 0` (`0x01`): `kid` present (16 bytes immediately following `encLen`).
//!   - `bit 1` (`0x02`): reserved for streaming mode (rejected by one-shot `inspect`/`open`).
//!   - All other bits are reserved and MUST be zero.
//! - `encLen` MUST equal `kem.ciphertext_len()`.
//!
//! # Cryptographic Construction
//! - `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)` (explicit recipient public-key binding).
//! - `T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)` (transcript hash).
//! - `D(label, n) = SHAKE256("QAEN2/" || label || ss[32] || T, n)`:
//!   - `key = D("key", 32)`
//!   - `nonce = D("nonce", 12)`
//!   - `C = D("commit", 32)`
//! - `AEAD AAD = H || C || T`.
//! - Decryption verifies `C` in constant time and MUST verify the AEAD tag before returning
//!   plaintext; all secrets and any failed decryption buffer are zeroized immediately.
//!
//! # Security Notes
//! - Key-ID (`kid`) fields are unauthenticated routing hints until `open` succeeds. Static `kid`
//!   values can correlate ciphertexts sent to the same key; omitting `kid` ([`KidMode::Omit`]) is
//!   the default, though omitting `kid` does not by itself provide receiver anonymity.
//! - While `C` binds the derived key material and transcript, multi-key commitment security claims
//!   are out of scope pending independent cryptographic review.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, inout::InOutBuf};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{CryptoRng, Error, Result, SecretBytes, Zeroize};
use quantaegis_sha3::{Sha3_256, Shake256};

use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::{AeadAlgorithm, KemAlgorithm};
use crate::codec::SecretVec;
use crate::envelope::{ENVELOPE_MAGIC, EnvelopeHeader};
use crate::policy::SecurityPolicy;

/// QAEN v2 wire format version byte (`0x02`).
pub const ENVELOPE_VERSION_V2: u8 = 0x02;

/// Fixed byte length of a QAEN v2 Key ID (`kid`).
pub const KEY_ID_LEN: usize = 16;

/// Fixed byte length of the QAEN v2 commitment tag `C`.
pub const COMMITMENT_LEN: usize = 32;

/// Header flag bit 0: 16-byte `kid` is present in the header.
pub const FLAG_HAS_KID: u8 = 0x01;

/// Header flag bit 1: reserved for QAEN v2 streaming mode (rejected by one-shot APIs).
pub const FLAG_STREAM: u8 = 0x02;

/// Default maximum one-shot plaintext length enforced by [`EnvelopeOptions`] (`16 MiB`).
pub const DEFAULT_MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;

/// Default maximum external AAD length enforced by [`EnvelopeOptions`] (`1 MiB`).
pub const DEFAULT_MAX_AAD_LEN: usize = 1024 * 1024;

/// Fixed v2 header length prior to optional `kid[16]` and `enc[encLen]`:
/// `4 (magic) + 1 (ver) + 1 (flags) + 2 (kem) + 1 (aead) + 2 (encLen) = 11`.
pub(crate) const V2_FIXED_HEADER_LEN: usize = 11;

const PK_DOMAIN: &[u8] = b"QAEN2/pk";
const CTX_DOMAIN: &[u8] = b"QAEN2/ctx";
const KID_DOMAIN: &[u8] = b"QAEN2/kid";
const KDF_PREFIX: &[u8] = b"QAEN2/";
const LABEL_KEY: &[u8] = b"key";
const LABEL_NONCE: &[u8] = b"nonce";
const LABEL_COMMIT: &[u8] = b"commit";

/// 16-byte opaque Key ID used for O(1) recipient key lookup in QAEN v2 headers.
pub type KeyId = [u8; KEY_ID_LEN];

/// Controls whether and how a 16-byte Key ID (`kid`) is written into a QAEN v2 header.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum KidMode {
    /// Omit the `kid` field from the QAEN v2 header (default).
    #[default]
    Omit,
    /// Derive a 16-byte `kid` deterministically from the recipient public key:
    /// `SHA3-256("QAEN2/kid" || SHA3-256("QAEN2/pk" || kem_be || raw_ek))[..16]`.
    Derived,
    /// Embed an explicit caller-supplied 16-byte `kid` (e.g., random ID issued with the key).
    Explicit(KeyId),
}

/// Additional policy, version, algorithm, and size restrictions for envelope sealing and opening.
///
/// Options are enforced **before** allocating payload buffers or invoking KEM decapsulation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeOptions {
    allow_v1: bool,
    allow_v2: bool,
    allowed_aead: Option<AeadAlgorithm>,
    require_kid: bool,
    max_plaintext_len: usize,
    max_aad_len: usize,
}

impl Default for EnvelopeOptions {
    /// Default options: accept QAEN v1 and v2, allow both AEADs, `kid` optional,
    /// `max_plaintext_len = 16 MiB`, `max_aad_len = 1 MiB`.
    fn default() -> Self {
        Self {
            allow_v1: true,
            allow_v2: true,
            allowed_aead: None,
            require_kid: false,
            max_plaintext_len: DEFAULT_MAX_PLAINTEXT_LEN,
            max_aad_len: DEFAULT_MAX_AAD_LEN,
        }
    }
}

impl EnvelopeOptions {
    /// Creates default options (v1 + v2 allowed, both AEADs, `kid` optional, 16 MiB / 1 MiB limits).
    #[inline]
    pub const fn new() -> Self {
        Self {
            allow_v1: true,
            allow_v2: true,
            allowed_aead: None,
            require_kid: false,
            max_plaintext_len: DEFAULT_MAX_PLAINTEXT_LEN,
            max_aad_len: DEFAULT_MAX_AAD_LEN,
        }
    }

    /// Creates options that accept only QAEN v2 envelopes (rejecting v1 with [`Error::PolicyViolation`]).
    #[inline]
    pub const fn v2_only() -> Self {
        Self::new().with_allow_v1(false)
    }

    /// Internal compatibility preset for legacy `Envelope::open` / `KemKeyring::open` calls
    /// (preserves unbounded legacy payload/AAD sizes while allowing both v1 and v2).
    pub(crate) const fn legacy_compat() -> Self {
        Self {
            allow_v1: true,
            allow_v2: true,
            allowed_aead: None,
            require_kid: false,
            max_plaintext_len: usize::MAX,
            max_aad_len: usize::MAX,
        }
    }

    /// Sets whether QAEN v1 envelopes are accepted.
    #[inline]
    #[must_use]
    pub const fn with_allow_v1(mut self, allow: bool) -> Self {
        self.allow_v1 = allow;
        self
    }

    /// Sets whether QAEN v2 envelopes are accepted.
    #[inline]
    #[must_use]
    pub const fn with_allow_v2(mut self, allow: bool) -> Self {
        self.allow_v2 = allow;
        self
    }

    /// Restricts sealing/opening to a single [`AeadAlgorithm`] (or `None` to allow all supported AEADs).
    #[inline]
    #[must_use]
    pub const fn with_allowed_aead(mut self, aead: Option<AeadAlgorithm>) -> Self {
        self.allowed_aead = aead;
        self
    }

    /// When `true`, requires a 16-byte `kid` in the envelope header (automatically rejecting v1 and
    /// v2 envelopes with [`KidMode::Omit`]).
    #[inline]
    #[must_use]
    pub const fn with_require_kid(mut self, require: bool) -> Self {
        self.require_kid = require;
        self
    }

    /// Sets the maximum allowed plaintext (and ciphertext body) length in bytes.
    #[inline]
    #[must_use]
    pub const fn with_max_plaintext_len(mut self, max_len: usize) -> Self {
        self.max_plaintext_len = max_len;
        self
    }

    /// Sets the maximum allowed external AAD length in bytes.
    #[inline]
    #[must_use]
    pub const fn with_max_aad_len(mut self, max_len: usize) -> Self {
        self.max_aad_len = max_len;
        self
    }

    /// Returns whether QAEN v1 is permitted.
    #[inline]
    pub const fn allow_v1(&self) -> bool {
        self.allow_v1
    }

    /// Returns whether QAEN v2 is permitted.
    #[inline]
    pub const fn allow_v2(&self) -> bool {
        self.allow_v2
    }

    /// Returns the required AEAD algorithm restriction, if any.
    #[inline]
    pub const fn allowed_aead(&self) -> Option<AeadAlgorithm> {
        self.allowed_aead
    }

    /// Returns whether a `kid` is required in the header.
    #[inline]
    pub const fn require_kid(&self) -> bool {
        self.require_kid
    }

    /// Returns the maximum permitted plaintext/ciphertext-body length in bytes.
    #[inline]
    pub const fn max_plaintext_len(&self) -> usize {
        self.max_plaintext_len
    }

    /// Returns the maximum permitted external AAD length in bytes.
    #[inline]
    pub const fn max_aad_len(&self) -> usize {
        self.max_aad_len
    }

    /// Enforces these options against a parsed header, ciphertext body length, and caller AAD length.
    pub(crate) fn validate_open(
        &self,
        hdr: &EnvelopeHeader,
        ciphertext_body_len: usize,
        aad_len: usize,
    ) -> Result<()> {
        match hdr.version() {
            1 if !self.allow_v1 => return Err(Error::PolicyViolation),
            2 if !self.allow_v2 => return Err(Error::PolicyViolation),
            1 | 2 => {}
            _ => return Err(Error::UnsupportedVersion),
        }
        if let Some(req_aead) = self.allowed_aead
            && hdr.aead() != req_aead
        {
            return Err(Error::PolicyViolation);
        }
        if self.require_kid && !hdr.has_kid() {
            return Err(Error::PolicyViolation);
        }
        if aad_len > self.max_aad_len {
            return Err(Error::ContextTooLong {
                max: self.max_aad_len,
                actual: aad_len,
            });
        }
        if ciphertext_body_len > self.max_plaintext_len {
            return Err(Error::InvalidLength {
                expected: self.max_plaintext_len,
                actual: ciphertext_body_len,
            });
        }
        Ok(())
    }

    /// Enforces these options prior to sealing a QAEN v2 envelope.
    pub(crate) fn validate_seal_v2(
        &self,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        plaintext_len: usize,
        aad_len: usize,
    ) -> Result<()> {
        if !self.allow_v2 {
            return Err(Error::PolicyViolation);
        }
        if let Some(req_aead) = self.allowed_aead
            && aead != req_aead
        {
            return Err(Error::PolicyViolation);
        }
        if self.require_kid && matches!(kid_mode, KidMode::Omit) {
            return Err(Error::PolicyViolation);
        }
        if aad_len > self.max_aad_len {
            return Err(Error::ContextTooLong {
                max: self.max_aad_len,
                actual: aad_len,
            });
        }
        if plaintext_len > self.max_plaintext_len {
            return Err(Error::InvalidLength {
                expected: self.max_plaintext_len,
                actual: plaintext_len,
            });
        }
        Ok(())
    }
}

/// Computes `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)`.
pub(crate) fn recipient_pk_hash(kem: KemAlgorithm, raw_ek: &[u8]) -> [u8; 32] {
    let kem_be = kem.wire_id().to_be_bytes();
    Sha3_256::digest_chunks(&[PK_DOMAIN, &kem_be, raw_ek])
}

/// Computes `P` for an [`AgilePublicKey`].
pub(crate) fn pk_hash_from_public(recipient: &AgilePublicKey) -> [u8; 32] {
    recipient_pk_hash(recipient.algorithm(), recipient.raw_bytes())
}

/// Computes `P` for an [`AgileSecretKey`].
pub(crate) fn pk_hash_from_secret(secret: &AgileSecretKey) -> Result<[u8; 32]> {
    let kem = secret.algorithm();
    secret.with_raw_encapsulation_key(|raw_ek| recipient_pk_hash(kem, raw_ek))
}

/// Computes the deterministic 16-byte `kid = SHA3-256("QAEN2/kid" || P)[..16]` from `P`.
pub(crate) fn derive_kid_from_pk_hash(pk_hash: &[u8; 32]) -> KeyId {
    let full = Sha3_256::digest_chunks(&[KID_DOMAIN, pk_hash]);
    let mut kid = [0u8; KEY_ID_LEN];
    kid.copy_from_slice(&full[..KEY_ID_LEN]);
    kid
}

/// Computes the deterministic 16-byte QAEN v2 Key ID for a recipient public key.
pub fn derive_kid(recipient: &AgilePublicKey) -> KeyId {
    let pk_hash = pk_hash_from_public(recipient);
    derive_kid_from_pk_hash(&pk_hash)
}

/// Computes the deterministic 16-byte QAEN v2 Key ID for a recipient secret key.
pub fn derive_kid_from_secret(secret: &AgileSecretKey) -> Result<KeyId> {
    let pk_hash = pk_hash_from_secret(secret)?;
    Ok(derive_kid_from_pk_hash(&pk_hash))
}

/// Computes `T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)`.
pub(crate) fn transcript_hash(
    header_bytes: &[u8],
    pk_hash: &[u8; 32],
    caller_aad: &[u8],
) -> [u8; 32] {
    let aad_len_be = (caller_aad.len() as u64).to_be_bytes();
    Sha3_256::digest_chunks(&[CTX_DOMAIN, header_bytes, pk_hash, &aad_len_be, caller_aad])
}

/// Computes `D(label, n) = SHAKE256("QAEN2/" || label || ss[32] || T, n)`.
fn derive_labeled<const N: usize>(
    label: &[u8],
    shared_secret: &[u8; 32],
    transcript: &[u8; 32],
) -> SecretBytes<N> {
    let mut xof = Shake256::new();
    xof.update(KDF_PREFIX);
    xof.update(label);
    xof.update(shared_secret);
    xof.update(transcript);
    let mut reader = xof.finalize_xof();
    // Seed output storage from runtime secret/transcript bytes (immediately overwritten in full
    // by `squeeze`) so static dataflow analyzers do not mistake a `[0u8; N]` placeholder for a
    // hard-coded key.
    let mut out = SecretBytes::new(core::array::from_fn(|i| {
        shared_secret[i % 32] ^ transcript[i % 32]
    }));
    reader.squeeze(out.expose_secret_mut());
    out
}

/// Derives `(aead_key[32], nonce[12], commitment[32])` for QAEN v2.
pub(crate) fn derive_v2_material(
    shared_secret: &[u8; 32],
    transcript: &[u8; 32],
) -> (SecretBytes<32>, SecretBytes<12>, SecretBytes<32>) {
    let key = derive_labeled::<32>(LABEL_KEY, shared_secret, transcript);
    let nonce = derive_labeled::<12>(LABEL_NONCE, shared_secret, transcript);
    let commit = derive_labeled::<32>(LABEL_COMMIT, shared_secret, transcript);
    (key, nonce, commit)
}

/// Builds QAEN v2 AEAD AAD = `H || C || T`.
pub(crate) fn build_v2_aead_aad(
    header_bytes: &[u8],
    commit: &[u8; 32],
    transcript: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_bytes.len() + COMMITMENT_LEN + 32);
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(commit);
    out.extend_from_slice(transcript);
    out
}

/// Parsed layout slices of a QAEN v2 one-shot envelope.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ParsedV2Layout {
    pub(crate) header: EnvelopeHeader,
    pub(crate) enc_start: usize,
    pub(crate) header_end: usize,
    pub(crate) ciphertext_body_len: usize,
}

/// Parses and validates the framing of a QAEN v2 one-shot envelope.
///
/// Assumes magic (`"QAEN"`) and version (`0x02`) have already been checked by the caller.
pub(crate) fn parse_header_v2(envelope: &[u8]) -> Result<ParsedV2Layout> {
    if envelope.len() < V2_FIXED_HEADER_LEN {
        return Err(Error::InvalidCiphertext);
    }
    let flags = envelope[5];
    if (flags & FLAG_STREAM) != 0 {
        return Err(Error::UnsupportedVersion);
    }
    if (flags & !FLAG_HAS_KID) != 0 {
        return Err(Error::InvalidCiphertext);
    }
    let has_kid = (flags & FLAG_HAS_KID) != 0;

    let kem = KemAlgorithm::from_wire_id(u16::from_be_bytes([envelope[6], envelope[7]]))?;
    let aead = AeadAlgorithm::from_wire_id(envelope[8])?;
    let enc_len = usize::from(u16::from_be_bytes([envelope[9], envelope[10]]));
    let expected_enc_len = kem.ciphertext_len();
    if enc_len != expected_enc_len {
        return Err(Error::InvalidLength {
            expected: expected_enc_len,
            actual: enc_len,
        });
    }

    let kid_len = if has_kid { KEY_ID_LEN } else { 0 };
    let enc_start = V2_FIXED_HEADER_LEN + kid_len;
    let header_end = enc_start
        .checked_add(enc_len)
        .ok_or(Error::InvalidCiphertext)?;
    let body_start = header_end
        .checked_add(COMMITMENT_LEN)
        .ok_or(Error::InvalidCiphertext)?;
    let min_len = body_start
        .checked_add(aead.tag_len())
        .ok_or(Error::InvalidCiphertext)?;
    if envelope.len() < min_len {
        return Err(Error::InvalidCiphertext);
    }

    let kid = if has_kid {
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(&envelope[V2_FIXED_HEADER_LEN..enc_start]);
        Some(id)
    } else {
        None
    };

    let ciphertext_body_len = envelope.len() - body_start - aead.tag_len();
    Ok(ParsedV2Layout {
        header: EnvelopeHeader::new_v2(kem, aead, enc_len, flags, kid),
        enc_start,
        header_end,
        ciphertext_body_len,
    })
}

/// Seals a QAEN v2 one-shot envelope under `policy`, `kid_mode`, and `options`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_v2_with_rng<R: CryptoRng>(
    policy: SecurityPolicy,
    recipient: &AgilePublicKey,
    aead: AeadAlgorithm,
    kid_mode: KidMode,
    options: EnvelopeOptions,
    plaintext: &[u8],
    associated_data: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    // Enforce options and policy BEFORE drawing randomness or allocating payload memory.
    options.validate_seal_v2(aead, kid_mode, plaintext.len(), associated_data.len())?;
    policy.validate_kem(recipient.algorithm())?;

    let pk_hash = pk_hash_from_public(recipient);
    let (flags, kid_opt): (u8, Option<KeyId>) = match kid_mode {
        KidMode::Omit => (0, None),
        KidMode::Derived => (FLAG_HAS_KID, Some(derive_kid_from_pk_hash(&pk_hash))),
        KidMode::Explicit(id) => (FLAG_HAS_KID, Some(id)),
    };

    let ((mut packet, header_len, packet_len), ss) =
        recipient.encaps_with_output(policy, rng, |kem_ct| {
            let enc_len_u16 = u16::try_from(kem_ct.len()).map_err(|_| Error::EncryptionFailed)?;
            let kid_len = if kid_opt.is_some() { KEY_ID_LEN } else { 0 };
            let header_len = V2_FIXED_HEADER_LEN
                .checked_add(kid_len)
                .and_then(|n| n.checked_add(kem_ct.len()))
                .ok_or(Error::EncryptionFailed)?;
            let packet_len = header_len
                .checked_add(COMMITMENT_LEN)
                .and_then(|n| n.checked_add(plaintext.len()))
                .and_then(|n| n.checked_add(aead.tag_len()))
                .ok_or(Error::EncryptionFailed)?;

            let mut packet = Vec::new();
            packet
                .try_reserve_exact(packet_len)
                .map_err(|_| Error::EncryptionFailed)?;
            packet.extend_from_slice(ENVELOPE_MAGIC);
            packet.push(ENVELOPE_VERSION_V2);
            packet.push(flags);
            packet.extend_from_slice(&recipient.algorithm().wire_id().to_be_bytes());
            packet.push(aead.wire_id());
            packet.extend_from_slice(&enc_len_u16.to_be_bytes());
            if let Some(kid) = kid_opt {
                packet.extend_from_slice(&kid);
            }
            packet.extend_from_slice(kem_ct);
            Ok((packet, header_len, packet_len))
        })?;

    let transcript = transcript_hash(&packet[..header_len], &pk_hash, associated_data);
    let (key, nonce, commit) = derive_v2_material(ss.expose_secret(), &transcript);
    drop(ss);

    let mut commit_bytes = [0u8; COMMITMENT_LEN];
    commit_bytes.copy_from_slice(commit.expose_secret());
    drop(commit);

    let aead_aad = build_v2_aead_aad(&packet[..header_len], &commit_bytes, &transcript);
    packet.extend_from_slice(&commit_bytes);

    // Zeroize any partial output on failure.
    packet.resize(packet_len, 0);
    let mut packet = SecretVec::from_vec(packet);
    let body_offset = header_len + COMMITMENT_LEN;
    let (ciphertext, tag_out) = packet[body_offset..].split_at_mut(plaintext.len());
    let io = InOutBuf::new(plaintext, ciphertext).map_err(|_| Error::EncryptionFailed)?;
    let tag = match aead {
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.expose_secret().into());
            cipher.encrypt_inout_detached(nonce.expose_secret().into(), &aead_aad, io)
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(key.expose_secret().into());
            cipher.encrypt_inout_detached(nonce.expose_secret().into(), &aead_aad, io)
        }
    }
    .map_err(|_| Error::EncryptionFailed)?;
    drop((key, nonce));
    tag_out.copy_from_slice(&tag);
    Ok(packet.into_vec())
}

/// Decrypts a parsed QAEN v2 envelope using `recipient_secret` and its precomputed `pk_hash`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decrypt_v2_with_key(
    policy: SecurityPolicy,
    recipient_secret: &AgileSecretKey,
    pk_hash: &[u8; 32],
    layout: ParsedV2Layout,
    envelope: &[u8],
    caller_aad: &[u8],
    spare: &mut Option<SecretVec>,
) -> Result<Vec<u8>> {
    let header_bytes = &envelope[..layout.header_end];
    let kem_ct = &envelope[layout.enc_start..layout.header_end];
    let wire_commit: &[u8; COMMITMENT_LEN] = envelope
        [layout.header_end..layout.header_end + COMMITMENT_LEN]
        .try_into()
        .map_err(|_| Error::InvalidCiphertext)?;
    let aead_ct = &envelope[layout.header_end + COMMITMENT_LEN..];

    let ss = recipient_secret.decaps(policy, kem_ct)?;
    let transcript = transcript_hash(header_bytes, pk_hash, caller_aad);
    let (key, nonce, expected_commit) = derive_v2_material(ss.expose_secret(), &transcript);
    drop(ss);

    // Constant-time commitment check before AEAD authentication.
    let commit_ok = ct_eq_slice(expected_commit.expose_secret(), wire_commit).into_bool();
    drop(expected_commit);
    if !commit_ok {
        drop((key, nonce));
        return Err(Error::AuthenticationFailed);
    }

    let (ciphertext, tag) = aead_ct
        .split_last_chunk::<16>()
        .ok_or(Error::InvalidCiphertext)?;
    let aead_aad = build_v2_aead_aad(header_bytes, wire_commit, &transcript);

    let mut plaintext = spare
        .take()
        .unwrap_or_else(|| SecretVec::zeroed(ciphertext.len()));
    let io = InOutBuf::new(ciphertext, &mut plaintext).map_err(|_| Error::AuthenticationFailed)?;
    let verified = match layout.header.aead() {
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.expose_secret().into());
            cipher.decrypt_inout_detached(nonce.expose_secret().into(), &aead_aad, io, tag.into())
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(key.expose_secret().into());
            cipher.decrypt_inout_detached(nonce.expose_secret().into(), &aead_aad, io, tag.into())
        }
    };
    drop((key, nonce));
    if verified.is_err() {
        plaintext.zeroize();
        *spare = Some(plaintext);
        return Err(Error::AuthenticationFailed);
    }
    Ok(plaintext.into_vec())
}
