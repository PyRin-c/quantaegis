//! Standards-track **CMS `AuthEnvelopedData` + `KEMRecipientInfo`** adapter for **ML-KEM**
//! (`RFC 9629`, `RFC 9936`, `RFC 5083`, `RFC 5084`, `RFC 3394`).
//!
//! # Standards & Normative OIDs
//! - **RFC 5652 / RFC 5083 (`AuthEnvelopedData`)**:
//!   - `id-ct-authEnvelopedData`: `1.2.840.113549.1.9.16.1.23` (`version = 0`)
//!   - `id-data`: `1.2.840.113549.1.7.1`
//! - **RFC 9629 (`KEMRecipientInfo`)**:
//!   - `id-ori-kem`: `1.2.840.113549.1.9.16.13.3` (`OtherRecipientInfo [4]`)
//!   - `KEMRecipientInfo` (`version = 0`, `RecipientIdentifier` supporting both
//!     `subjectKeyIdentifier [0]` and `issuerAndSerialNumber`, optional `[0] EXPLICIT ukm`)
//!   - `CMSORIforKEMOtherInfo` DER-encoded as the `info` input to `HKDF-SHA256`
//! - **RFC 9936 (`ML-KEM` in CMS)** & **RFC 9935**:
//!   - `id-alg-ml-kem-512`: `2.16.840.1.101.3.4.4.1` (parameters absent)
//!   - `id-alg-ml-kem-768`: `2.16.840.1.101.3.4.4.2` (parameters absent)
//!   - `id-alg-ml-kem-1024`: `2.16.840.1.101.3.4.4.3` (parameters absent)
//!   - `id-alg-hkdf-with-sha256`: `1.2.840.113549.1.9.16.3.28` (`RFC 8619`, parameters absent,
//!     `salt = ""` per RFC 9936 §2.2.1)
//!   - `id-aes128-wrap`: `2.16.840.1.101.3.4.1.5` (`kekLength = 16`, parameters absent)
//!   - `id-aes256-wrap`: `2.16.840.1.101.3.4.1.45` (`kekLength = 32`, parameters absent)
//! - **RFC 5084 (`AES-GCM` in CMS)**:
//!   - `id-aes128-GCM`: `2.16.840.1.101.3.4.1.6` (`12`-byte nonce, `aes-ICVlen = 16`)
//!   - `id-aes256-GCM`: `2.16.840.1.101.3.4.1.46` (`12`-byte nonce, `aes-ICVlen = 16`)
//!
//! # Security Properties
//! - Pure safe Rust (`#![forbid(unsafe_code)]`) with zero OpenSSL linkage.
//! - Multi-recipient support: generates ONE fresh ephemeral CAEK + 12-byte GCM nonce per message
//!   and an independent fresh ML-KEM encapsulation + KEK + RFC 3394 wrapped CAEK per recipient.
//! - Enforces [`SecurityPolicy`] on every recipient KEM and rejects 128-bit symmetric components
//!   (`AES-128-GCM` / `AES-128-KW`) under [`SecurityPolicy::CryptrecCategory3Plus`].
//! - Constant-time RFC 3394 AES Key Wrap integrity verification (`0xA6A6A6A6A6A6A6A6`), strict
//!   canonical DER parsing, pre-allocation size/recipient limits, and immediate zeroization of
//!   all shared secrets, KEKs, CAEKs, and failed decryption buffers (RFC 9629 §7, RFC 9936 §4).
//! - **No data origin authentication**: per RFC 9629 §7, CMS `AuthEnvelopedData` with KEM
//!   recipients provides confidentiality and ciphertext integrity, not sender authentication.
//!   Wrap or nest a CMS `SignedData` / QADS signature when sender authenticity is required.

use aes_gcm::aead::{AeadInOut, KeyInit, inout::InOutBuf};
use aes_gcm::aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use aes_gcm::aes::{Aes128, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{CryptoRng, Error, Result, SecretBytes, Zeroize};

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::KemAlgorithm;
use crate::codec::hkdf_sha256::{extract_prk, hkdf_sha256_expand};
use crate::codec::{SecretVec, base64};
use crate::policy::SecurityPolicy;

/// Default maximum CMS plaintext payload length (`16 MiB`).
pub const DEFAULT_MAX_CMS_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;

/// Default maximum number of recipient entries processed per CMS message (`64`).
pub const DEFAULT_MAX_CMS_RECIPIENTS: usize = 64;

/// Hard maximum CMS DER size accepted by PEM/DER helpers (`32 MiB`).
pub const MAX_CMS_DER_LEN: usize = 32 * 1024 * 1024;

// Universal & context-specific ASN.1 DER tags.
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_0_PRIMITIVE: u8 = 0x80; // subjectKeyIdentifier / encryptedContent [0] IMPLICIT
const TAG_CTX_0_CONSTRUCTED: u8 = 0xA0; // ContentInfo.content [0] EXPLICIT / ukm [0] EXPLICIT / originatorInfo [0] IMPLICIT
const TAG_CTX_1_CONSTRUCTED: u8 = 0xA1; // authAttrs [1] IMPLICIT SET OF Attribute
const TAG_CTX_2_CONSTRUCTED: u8 = 0xA2; // unauthAttrs [2] IMPLICIT SET OF Attribute
const TAG_CTX_4_CONSTRUCTED: u8 = 0xA4; // OtherRecipientInfo [4] IMPLICIT SEQUENCE

// DER-encoded OID value octets (without outer 0x06 tag/length).
const OID_ID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_AUTH_ENVELOPED_DATA: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17,
];
const OID_ORI_KEM: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x0D, 0x03,
];
const OID_HKDF_SHA256: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x1C,
];
const OID_ML_KEM_512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];
const OID_ML_KEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
const OID_ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
const OID_AES128_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05];
const OID_AES256_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2D];
const OID_AES128_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06];
const OID_AES256_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2E];

const AES_GCM_NONCE_LEN: usize = 12;
const AES_GCM_TAG_LEN: usize = 16;
const AES_KW_IV: [u8; 8] = [0xA6; 8];

/// Supported CMS `AuthEnvelopedData` content-authenticated-encryption algorithms (RFC 5084).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum CmsContentAead {
    /// `id-aes128-GCM` (`2.16.840.1.101.3.4.1.6`, 16-byte CAEK, 12-byte nonce, 16-byte ICV).
    ///
    /// Permitted under [`SecurityPolicy::Permissive`] and [`SecurityPolicy::NistPost2030`]
    /// (for RFC 9936 Appendix C and ML-KEM-512 interoperability); rejected under
    /// [`SecurityPolicy::CryptrecCategory3Plus`].
    Aes128Gcm,
    /// `id-aes256-GCM` (`2.16.840.1.101.3.4.1.46`, 32-byte CAEK, 12-byte nonce, 16-byte ICV; default).
    #[default]
    Aes256Gcm,
}

impl CmsContentAead {
    /// Canonical algorithm name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "AES-128-GCM",
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }

    /// Content-authenticated-encryption key (CAEK) length in bytes (`16` or `32`).
    #[inline]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }

    /// DER-encoded OID value octets.
    #[inline]
    const fn oid_bytes(self) -> &'static [u8] {
        match self {
            Self::Aes128Gcm => OID_AES128_GCM,
            Self::Aes256Gcm => OID_AES256_GCM,
        }
    }

    fn from_oid_bytes(oid: &[u8]) -> Result<Self> {
        if oid == OID_AES128_GCM {
            Ok(Self::Aes128Gcm)
        } else if oid == OID_AES256_GCM {
            Ok(Self::Aes256Gcm)
        } else {
            Err(Error::UnsupportedAlgorithm)
        }
    }
}

/// Supported RFC 3394 AES Key Wrap algorithms for `KEMRecipientInfo.wrap` (RFC 9936 §2.1).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum CmsKeyWrap {
    /// `id-aes128-wrap` (`2.16.840.1.101.3.4.1.5`, `kekLength = 16`).
    Aes128Wrap,
    /// `id-aes256-wrap` (`2.16.840.1.101.3.4.1.45`, `kekLength = 32`; default).
    #[default]
    Aes256Wrap,
}

impl CmsKeyWrap {
    /// Canonical key-wrap algorithm name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Wrap => "AES-128-KW",
            Self::Aes256Wrap => "AES-256-KW",
        }
    }

    /// Expected `kekLength` in bytes (`16` or `32`).
    #[inline]
    pub const fn kek_len(self) -> usize {
        match self {
            Self::Aes128Wrap => 16,
            Self::Aes256Wrap => 32,
        }
    }

    /// DER-encoded OID value octets.
    #[inline]
    const fn oid_bytes(self) -> &'static [u8] {
        match self {
            Self::Aes128Wrap => OID_AES128_WRAP,
            Self::Aes256Wrap => OID_AES256_WRAP,
        }
    }

    fn from_oid_bytes(oid: &[u8]) -> Result<Self> {
        if oid == OID_AES128_WRAP {
            Ok(Self::Aes128Wrap)
        } else if oid == OID_AES256_WRAP {
            Ok(Self::Aes256Wrap)
        } else {
            Err(Error::UnsupportedAlgorithm)
        }
    }
}

/// RFC 5652 `RecipientIdentifier` carried inside `KEMRecipientInfo.rid`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CmsRecipientId {
    /// `subjectKeyIdentifier [0] IMPLICIT OCTET STRING` (matches X.509 SKI extension value).
    SubjectKeyIdentifier(Vec<u8>),
    /// `issuerAndSerialNumber SEQUENCE { issuer Name, serialNumber INTEGER }`.
    ///
    /// `issuer_der` MUST be a complete canonical DER `SEQUENCE` (X.509 `Name`), and
    /// `serial_number` MUST be canonical DER `INTEGER` value octets (without tag/length).
    IssuerAndSerialNumber {
        /// Complete DER-encoded X.509 `Name` (`SEQUENCE`).
        issuer_der: Vec<u8>,
        /// Canonical DER `INTEGER` value octets of the certificate serial number.
        serial_number: Vec<u8>,
    },
}

/// Recipient descriptor for CMS `AuthEnvelopedData` encryption.
#[derive(Clone, Debug)]
pub struct CmsRecipient<'a> {
    rid: CmsRecipientId,
    public_key: &'a AgilePublicKey,
    ukm: Option<&'a [u8]>,
    wrap: Option<CmsKeyWrap>,
}

impl<'a> CmsRecipient<'a> {
    /// Creates a recipient identified by `subjectKeyIdentifier` (`[0] IMPLICIT OCTET STRING`).
    pub fn with_ski(ski: impl Into<Vec<u8>>, public_key: &'a AgilePublicKey) -> Self {
        Self {
            rid: CmsRecipientId::SubjectKeyIdentifier(ski.into()),
            public_key,
            ukm: None,
            wrap: None,
        }
    }

    /// Creates a recipient identified by `issuerAndSerialNumber`.
    pub fn with_issuer_and_serial(
        issuer_der: impl Into<Vec<u8>>,
        serial_number: impl Into<Vec<u8>>,
        public_key: &'a AgilePublicKey,
    ) -> Self {
        Self {
            rid: CmsRecipientId::IssuerAndSerialNumber {
                issuer_der: issuer_der.into(),
                serial_number: serial_number.into(),
            },
            public_key,
            ukm: None,
            wrap: None,
        }
    }

    /// Attaches optional RFC 9629 `ukm` (`UserKeyingMaterial`) bound into `CMSORIforKEMOtherInfo`.
    #[must_use]
    pub const fn with_ukm(mut self, ukm: &'a [u8]) -> Self {
        self.ukm = Some(ukm);
        self
    }

    /// Overrides the RFC 3394 key-wrap algorithm for this recipient.
    #[must_use]
    pub const fn with_wrap(mut self, wrap: CmsKeyWrap) -> Self {
        self.wrap = Some(wrap);
        self
    }

    /// Returns the recipient identifier.
    #[inline]
    pub const fn rid(&self) -> &CmsRecipientId {
        &self.rid
    }

    /// Returns the recipient ML-KEM public key.
    #[inline]
    pub const fn public_key(&self) -> &'a AgilePublicKey {
        self.public_key
    }

    /// Returns optional `ukm` bytes.
    #[inline]
    pub const fn ukm(&self) -> Option<&'a [u8]> {
        self.ukm
    }

    /// Resolves the key-wrap algorithm (defaulting per RFC 9936 §2.1 & §2.2).
    const fn resolved_wrap(&self, content_aead: CmsContentAead) -> CmsKeyWrap {
        if let Some(w) = self.wrap {
            return w;
        }
        match (self.public_key.algorithm(), content_aead) {
            (KemAlgorithm::MlKem512, CmsContentAead::Aes128Gcm) => CmsKeyWrap::Aes128Wrap,
            _ => CmsKeyWrap::Aes256Wrap,
        }
    }
}

/// Resource limits and optional authenticated attributes for CMS `AuthEnvelopedData`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmsOptions {
    max_plaintext_len: usize,
    max_recipients: usize,
    auth_attrs_der: Option<Vec<u8>>,
}

impl Default for CmsOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CmsOptions {
    /// Creates default CMS options (`16 MiB` max plaintext, `64` max recipients, no `authAttrs`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            max_plaintext_len: DEFAULT_MAX_CMS_PLAINTEXT_LEN,
            max_recipients: DEFAULT_MAX_CMS_RECIPIENTS,
            auth_attrs_der: None,
        }
    }

    /// Sets the maximum allowed plaintext length in bytes.
    #[inline]
    #[must_use]
    pub const fn with_max_plaintext_len(mut self, max_len: usize) -> Self {
        self.max_plaintext_len = max_len;
        self
    }

    /// Sets the maximum number of recipient entries allowed when encrypting or decrypting.
    #[inline]
    #[must_use]
    pub const fn with_max_recipients(mut self, max_recipients: usize) -> Self {
        self.max_recipients = max_recipients;
        self
    }

    /// Attaches pre-encoded DER `Attribute` elements (`SET` body, without outer `0x31`/`0xA1`
    /// tag/length) as RFC 5083 `authAttrs [1] IMPLICIT SET OF Attribute` (authenticated as GCM AAD).
    #[must_use]
    pub fn with_auth_attrs_body_der(mut self, attrs_body_der: Vec<u8>) -> Self {
        self.auth_attrs_der = Some(attrs_body_der);
        self
    }

    /// Returns the maximum permitted plaintext length.
    #[inline]
    pub const fn max_plaintext_len(&self) -> usize {
        self.max_plaintext_len
    }

    /// Returns the maximum permitted recipient count.
    #[inline]
    pub const fn max_recipients(&self) -> usize {
        self.max_recipients
    }

    /// Returns the configured `authAttrs` DER body, if any.
    #[inline]
    pub fn auth_attrs_body_der(&self) -> Option<&[u8]> {
        self.auth_attrs_der.as_deref()
    }
}

/// Unauthenticated metadata of a single `KEMRecipientInfo` entry discovered by [`CmsAuthEnvelopedData::inspect`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmsRecipientInspection {
    rid: CmsRecipientId,
    kem: KemAlgorithm,
    wrap: CmsKeyWrap,
    kek_len: usize,
    has_ukm: bool,
}

impl CmsRecipientInspection {
    /// Recipient identifier (`subjectKeyIdentifier` or `issuerAndSerialNumber`).
    #[inline]
    pub const fn rid(&self) -> &CmsRecipientId {
        &self.rid
    }

    /// Declared ML-KEM algorithm.
    #[inline]
    pub const fn kem(&self) -> KemAlgorithm {
        self.kem
    }

    /// Declared RFC 3394 key-wrap algorithm.
    #[inline]
    pub const fn wrap(&self) -> CmsKeyWrap {
        self.wrap
    }

    /// Declared `kekLength` in bytes.
    #[inline]
    pub const fn kek_len(&self) -> usize {
        self.kek_len
    }

    /// Returns `true` if `ukm` is present on this recipient entry.
    #[inline]
    pub const fn has_ukm(&self) -> bool {
        self.has_ukm
    }
}

/// Unauthenticated metadata summary of a CMS `AuthEnvelopedData` message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmsInspection {
    content_aead: CmsContentAead,
    content_type_oid: Vec<u8>,
    has_auth_attrs: bool,
    total_recipient_infos: usize,
    kem_recipients: Vec<CmsRecipientInspection>,
}

impl CmsInspection {
    /// Declared content-authenticated-encryption algorithm (`AES-128-GCM` or `AES-256-GCM`).
    #[inline]
    pub const fn content_aead(&self) -> CmsContentAead {
        self.content_aead
    }

    /// DER-encoded OID value octets of `authEncryptedContentInfo.contentType` (normally `id-data`).
    #[inline]
    pub fn content_type_oid(&self) -> &[u8] {
        &self.content_type_oid
    }

    /// Returns `true` if RFC 5083 `authAttrs` are present.
    #[inline]
    pub const fn has_auth_attrs(&self) -> bool {
        self.has_auth_attrs
    }

    /// Total number of `RecipientInfo` entries in `recipientInfos` (including non-KEM entries).
    #[inline]
    pub const fn total_recipient_infos(&self) -> usize {
        self.total_recipient_infos
    }

    /// Parsed ML-KEM `KEMRecipientInfo` entries.
    #[inline]
    pub fn kem_recipients(&self) -> &[CmsRecipientInspection] {
        &self.kem_recipients
    }
}

/// Authenticated metadata returned when [`CmsAuthEnvelopedData::decrypt`] succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CmsDecryptOutcome {
    content_aead: CmsContentAead,
    kem: KemAlgorithm,
    wrap: CmsKeyWrap,
    rid: CmsRecipientId,
    recipient_index: usize,
    has_ukm: bool,
    has_auth_attrs: bool,
}

impl CmsDecryptOutcome {
    /// Content AEAD algorithm used to authenticate and decrypt the payload.
    #[inline]
    pub const fn content_aead(&self) -> CmsContentAead {
        self.content_aead
    }

    /// Matched recipient's ML-KEM algorithm.
    #[inline]
    pub const fn kem(&self) -> KemAlgorithm {
        self.kem
    }

    /// Matched recipient's RFC 3394 key-wrap algorithm.
    #[inline]
    pub const fn wrap(&self) -> CmsKeyWrap {
        self.wrap
    }

    /// Matched recipient's `RecipientIdentifier`.
    #[inline]
    pub const fn rid(&self) -> &CmsRecipientId {
        &self.rid
    }

    /// 0-based index among the parsed `KEMRecipientInfo` entries in the message.
    #[inline]
    pub const fn recipient_index(&self) -> usize {
        self.recipient_index
    }

    /// Returns `true` if `ukm` was present on the matched recipient entry.
    #[inline]
    pub const fn has_ukm(&self) -> bool {
        self.has_ukm
    }

    /// Returns `true` if RFC 5083 `authAttrs` were authenticated as GCM AAD.
    #[inline]
    pub const fn has_auth_attrs(&self) -> bool {
        self.has_auth_attrs
    }
}

// ---------------------------------------------------------------------------
// Strict canonical DER helpers (supports 1..=4 length octets up to MAX_CMS_DER_LEN)
// ---------------------------------------------------------------------------

#[allow(clippy::cast_possible_truncation)]
fn push_der_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    let len = value.len();
    if len > MAX_CMS_DER_LEN {
        return Err(Error::InvalidLength {
            expected: MAX_CMS_DER_LEN,
            actual: len,
        });
    }
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    Ok(())
}

fn encode_der_tlv_vec(tag: u8, value: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(value.len().saturating_add(6))
        .map_err(|_| Error::EncryptionFailed)?;
    push_der_tlv(&mut out, tag, value)?;
    Ok(out)
}

fn encode_alg_id_no_params(oid: &[u8]) -> Result<Vec<u8>> {
    let mut inner = Vec::with_capacity(oid.len() + 2);
    push_der_tlv(&mut inner, TAG_OID, oid)?;
    encode_der_tlv_vec(TAG_SEQUENCE, &inner)
}

fn encode_positive_u16_int(out: &mut Vec<u8>, value: u16) -> Result<()> {
    let bytes = value.to_be_bytes();
    let trimmed: &[u8] = if value == 0 {
        &[0x00]
    } else if value < 0x80 {
        &bytes[1..2]
    } else if value <= 0xFF {
        &[0x00, bytes[1]]
    } else if bytes[0] & 0x80 != 0 {
        &[0x00, bytes[0], bytes[1]]
    } else {
        &bytes[..]
    };
    push_der_tlv(out, TAG_INTEGER, trimmed)
}

fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::InvalidCiphertext);
    }
    let tag = input[0];
    let first = input[1];
    let (len, hdr_len) = match first {
        0..=0x7F => (usize::from(first), 2usize),
        0x81..=0x84 => {
            let n_octets = usize::from(first & 0x7F);
            let hdr_len = 2 + n_octets;
            let len_bytes = input.get(2..hdr_len).ok_or(Error::InvalidCiphertext)?;
            // Reject non-canonical leading zero length octets.
            if len_bytes[0] == 0 {
                return Err(Error::InvalidCiphertext);
            }
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            // Enforce minimal length encoding.
            let min_ok = match n_octets {
                1 => len >= 0x80,
                2 => len > 0xFF,
                3 => len > 0xFFFF,
                4 => len > 0xFF_FFFF,
                _ => false,
            };
            if !min_ok || len > MAX_CMS_DER_LEN {
                return Err(Error::InvalidCiphertext);
            }
            (len, hdr_len)
        }
        _ => return Err(Error::InvalidCiphertext),
    };
    let end = hdr_len.checked_add(len).ok_or(Error::InvalidCiphertext)?;
    if input.len() < end {
        return Err(Error::InvalidCiphertext);
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

fn parse_der_u16(val: &[u8]) -> Result<u16> {
    if val.is_empty() || val.len() > 3 {
        return Err(Error::InvalidCiphertext);
    }
    // Negative integers have MSB set.
    if (val[0] & 0x80) != 0 {
        return Err(Error::InvalidCiphertext);
    }
    // Minimal DER encoding: leading 0x00 is only valid when the next byte has MSB set.
    if val.len() > 1 && val[0] == 0x00 && (val[1] & 0x80) == 0 {
        return Err(Error::InvalidCiphertext);
    }
    let mut acc = 0u32;
    for &b in val {
        acc = (acc << 8) | u32::from(b);
    }
    u16::try_from(acc).map_err(|_| Error::InvalidCiphertext)
}

fn validate_der_integer_contents(val: &[u8]) -> Result<()> {
    if val.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    if val.len() > 1 {
        let redundant_zero = val[0] == 0x00 && (val[1] & 0x80) == 0;
        let redundant_ff = val[0] == 0xFF && (val[1] & 0x80) != 0;
        if redundant_zero || redundant_ff {
            return Err(Error::InvalidCiphertext);
        }
    }
    Ok(())
}

fn parse_alg_id_no_params(der: &[u8]) -> Result<&[u8]> {
    let (oid_tag, oid, extra) = parse_der_tlv(der)?;
    if oid_tag != TAG_OID || oid.is_empty() || !extra.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    Ok(oid)
}

fn validate_attributes_body(mut body: &[u8]) -> Result<()> {
    if body.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    while !body.is_empty() {
        let (tag, attr_body, rest) = parse_der_tlv(body)?;
        if tag != TAG_SEQUENCE {
            return Err(Error::InvalidCiphertext);
        }
        let (oid_tag, oid_val, after_oid) = parse_der_tlv(attr_body)?;
        if oid_tag != TAG_OID || oid_val.is_empty() {
            return Err(Error::InvalidCiphertext);
        }
        let (set_tag, mut set_body, extra) = parse_der_tlv(after_oid)?;
        if set_tag != TAG_SET || !extra.is_empty() || set_body.is_empty() {
            return Err(Error::InvalidCiphertext);
        }
        while !set_body.is_empty() {
            let (_, _, next) = parse_der_tlv(set_body)?;
            set_body = next;
        }
        body = rest;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Policy & OID mapping helpers
// ---------------------------------------------------------------------------

fn kem_oid_bytes(alg: KemAlgorithm) -> Result<&'static [u8]> {
    match alg {
        KemAlgorithm::MlKem512 => Ok(OID_ML_KEM_512),
        KemAlgorithm::MlKem768 => Ok(OID_ML_KEM_768),
        KemAlgorithm::MlKem1024 => Ok(OID_ML_KEM_1024),
        KemAlgorithm::XWing => Err(Error::UnsupportedAlgorithm),
    }
}

fn kem_from_oid_bytes(oid: &[u8]) -> Result<KemAlgorithm> {
    if oid == OID_ML_KEM_512 {
        Ok(KemAlgorithm::MlKem512)
    } else if oid == OID_ML_KEM_768 {
        Ok(KemAlgorithm::MlKem768)
    } else if oid == OID_ML_KEM_1024 {
        Ok(KemAlgorithm::MlKem1024)
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

fn validate_cms_symmetric_policy(
    policy: SecurityPolicy,
    content_aead: CmsContentAead,
    wrap: CmsKeyWrap,
) -> Result<()> {
    match policy {
        SecurityPolicy::CryptrecCategory3Plus | SecurityPolicy::HybridRequired => {
            if matches!(content_aead, CmsContentAead::Aes128Gcm)
                || matches!(wrap, CmsKeyWrap::Aes128Wrap)
            {
                return Err(Error::PolicyViolation);
            }
        }
        SecurityPolicy::Permissive | SecurityPolicy::NistPost2030 => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 3394 AES Key Wrap / Unwrap (pure safe Rust, constant-time ICV check)
// ---------------------------------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum AesBlockCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesBlockCipher {
    fn new(wrap: CmsKeyWrap, kek: &[u8]) -> Result<Self> {
        match wrap {
            CmsKeyWrap::Aes128Wrap => {
                let key: [u8; 16] = kek.try_into().map_err(|_| Error::InvalidLength {
                    expected: 16,
                    actual: kek.len(),
                })?;
                Ok(Self::Aes128(Aes128::new((&key).into())))
            }
            CmsKeyWrap::Aes256Wrap => {
                let key: [u8; 32] = kek.try_into().map_err(|_| Error::InvalidLength {
                    expected: 32,
                    actual: kek.len(),
                })?;
                Ok(Self::Aes256(Aes256::new((&key).into())))
            }
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => c.encrypt_block(block.into()),
            Self::Aes256(c) => c.encrypt_block(block.into()),
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => c.decrypt_block(block.into()),
            Self::Aes256(c) => c.decrypt_block(block.into()),
        }
    }
}

/// RFC 3394 Section 2.2.1 AES Key Wrap for a 16-byte (`n = 2`) or 32-byte (`n = 4`) CEK/CAEK.
fn aes_kw_wrap(wrap: CmsKeyWrap, kek: &[u8], plaintext_key: &[u8]) -> Result<Vec<u8>> {
    if plaintext_key.len() != 16 && plaintext_key.len() != 32 {
        return Err(Error::InvalidLength {
            expected: 32,
            actual: plaintext_key.len(),
        });
    }
    let cipher = AesBlockCipher::new(wrap, kek)?;
    let n = plaintext_key.len() / 8; // 2 or 4
    let mut a = AES_KW_IV;
    let mut r = [[0u8; 8]; 4];
    for (i, chunk) in plaintext_key.as_chunks::<8>().0.iter().enumerate() {
        r[i].copy_from_slice(chunk);
    }

    let mut block = [0u8; 16];
    for j in 0..6u64 {
        for (i, slot) in r.iter_mut().enumerate().take(n) {
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(slot);
            cipher.encrypt_block(&mut block);
            let t = (n as u64) * j + (i as u64) + 1;
            let a_val = u64::from_be_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]) ^ t;
            a = a_val.to_be_bytes();
            slot.copy_from_slice(&block[8..]);
        }
    }
    block.zeroize();

    let mut out = Vec::with_capacity((n + 1) * 8);
    out.extend_from_slice(&a);
    for slot in r.iter().take(n) {
        out.extend_from_slice(slot);
    }
    a.zeroize();
    for slot in &mut r {
        slot.zeroize();
    }
    Ok(out)
}

/// RFC 3394 Section 2.2.2 AES Key Unwrap returning a zeroize-on-drop `SecretBytes<N>` (`16` or `32`).
fn aes_kw_unwrap<const N: usize>(
    wrap: CmsKeyWrap,
    kek: &[u8],
    wrapped: &[u8],
) -> Result<SecretBytes<N>> {
    if wrapped.len() != N + 8 || (N != 16 && N != 32) {
        return Err(Error::AuthenticationFailed);
    }
    let cipher = AesBlockCipher::new(wrap, kek)?;
    let n = N / 8; // 2 or 4
    let mut a: [u8; 8] = wrapped[..8]
        .try_into()
        .map_err(|_| Error::AuthenticationFailed)?;
    let mut r = [[0u8; 8]; 4];
    for i in 0..n {
        r[i].copy_from_slice(&wrapped[(i + 1) * 8..(i + 2) * 8]);
    }

    let mut block = [0u8; 16];
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + (i as u64) + 1;
            let a_xor = u64::from_be_bytes(a) ^ t;
            block[..8].copy_from_slice(&a_xor.to_be_bytes());
            block[8..].copy_from_slice(&r[i]);
            cipher.decrypt_block(&mut block);
            a.copy_from_slice(&block[..8]);
            r[i].copy_from_slice(&block[8..]);
        }
    }
    block.zeroize();

    let iv_ok = ct_eq_slice(&a, &AES_KW_IV).into_bool();
    a.zeroize();
    if !iv_ok {
        for slot in &mut r {
            slot.zeroize();
        }
        return Err(Error::AuthenticationFailed);
    }
    let out = SecretBytes::new(core::array::from_fn(|i| r[i / 8][i % 8]));
    for slot in &mut r {
        slot.zeroize();
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// RFC 9629 §5 CMSORIforKEMOtherInfo & KEK derivation
// ---------------------------------------------------------------------------

fn encode_kem_other_info(wrap: CmsKeyWrap, ukm: Option<&[u8]>) -> Result<Vec<u8>> {
    let wrap_der = encode_alg_id_no_params(wrap.oid_bytes())?;
    let mut body = Vec::with_capacity(wrap_der.len() + 8 + ukm.map_or(0, |u| u.len() + 8));
    body.extend_from_slice(&wrap_der);
    let kek_len_u16 = u16::try_from(wrap.kek_len()).map_err(|_| Error::EncryptionFailed)?;
    encode_positive_u16_int(&mut body, kek_len_u16)?;
    if let Some(u) = ukm {
        let ukm_octet = encode_der_tlv_vec(TAG_OCTET_STRING, u)?;
        push_der_tlv(&mut body, TAG_CTX_0_CONSTRUCTED, &ukm_octet)?;
    }
    encode_der_tlv_vec(TAG_SEQUENCE, &body)
}

fn derive_cms_kek(
    shared_secret: &[u8; 32],
    wrap: CmsKeyWrap,
    ukm: Option<&[u8]>,
) -> Result<SecretVec> {
    let other_info = encode_kem_other_info(wrap, ukm)?;
    // RFC 9936 §2.2.1: salt is unused (zero-length ""), IKM = ss, info = DER(CMSORIforKEMOtherInfo).
    let prk = extract_prk(None, &[shared_secret]);
    let kek = match wrap {
        CmsKeyWrap::Aes128Wrap => {
            let k = hkdf_sha256_expand::<16>(prk.expose_secret(), &[&other_info])?;
            let mut v = SecretVec::with_capacity(16);
            v.extend_from_slice(k.expose_secret());
            drop(k);
            v
        }
        CmsKeyWrap::Aes256Wrap => {
            let k = hkdf_sha256_expand::<32>(prk.expose_secret(), &[&other_info])?;
            let mut v = SecretVec::with_capacity(32);
            v.extend_from_slice(k.expose_secret());
            drop(k);
            v
        }
    };
    drop(prk);
    Ok(kek)
}

fn encode_recipient_id(rid: &CmsRecipientId) -> Result<Vec<u8>> {
    match rid {
        CmsRecipientId::SubjectKeyIdentifier(ski) => {
            if ski.is_empty() {
                return Err(Error::InvalidLength {
                    expected: 1,
                    actual: 0,
                });
            }
            encode_der_tlv_vec(TAG_CTX_0_PRIMITIVE, ski)
        }
        CmsRecipientId::IssuerAndSerialNumber {
            issuer_der,
            serial_number,
        } => {
            // Validate issuer_der is a single canonical DER SEQUENCE.
            let (tag, _, rest) = parse_der_tlv(issuer_der)?;
            if tag != TAG_SEQUENCE || !rest.is_empty() {
                return Err(Error::InvalidCiphertext);
            }
            validate_der_integer_contents(serial_number)?;
            let mut body = Vec::with_capacity(issuer_der.len() + serial_number.len() + 6);
            body.extend_from_slice(issuer_der);
            push_der_tlv(&mut body, TAG_INTEGER, serial_number)?;
            encode_der_tlv_vec(TAG_SEQUENCE, &body)
        }
    }
}

fn parse_recipient_id(input: &[u8]) -> Result<(CmsRecipientId, &[u8])> {
    let (tag, val, rest) = parse_der_tlv(input)?;
    match tag {
        TAG_CTX_0_PRIMITIVE => {
            if val.is_empty() {
                return Err(Error::InvalidCiphertext);
            }
            Ok((CmsRecipientId::SubjectKeyIdentifier(val.to_vec()), rest))
        }
        TAG_SEQUENCE => {
            let (iss_tag, iss_body, after_iss) = parse_der_tlv(val)?;
            if iss_tag != TAG_SEQUENCE {
                return Err(Error::InvalidCiphertext);
            }
            let issuer_len = val.len() - after_iss.len();
            let issuer_der = val[..issuer_len].to_vec();
            let _ = iss_body;
            let (ser_tag, ser_val, extra) = parse_der_tlv(after_iss)?;
            if ser_tag != TAG_INTEGER || !extra.is_empty() {
                return Err(Error::InvalidCiphertext);
            }
            validate_der_integer_contents(ser_val)?;
            Ok((
                CmsRecipientId::IssuerAndSerialNumber {
                    issuer_der,
                    serial_number: ser_val.to_vec(),
                },
                rest,
            ))
        }
        _ => Err(Error::InvalidCiphertext),
    }
}

// ---------------------------------------------------------------------------
// Parsed CMS AuthEnvelopedData view
// ---------------------------------------------------------------------------

struct ParsedKemRecipient<'a> {
    rid: CmsRecipientId,
    kem: KemAlgorithm,
    kem_ct: &'a [u8],
    wrap: CmsKeyWrap,
    kek_len: usize,
    ukm: Option<&'a [u8]>,
    encrypted_key: &'a [u8],
}

struct ParsedAuthEnveloped<'a> {
    content_type_oid: &'a [u8],
    content_aead: CmsContentAead,
    nonce: [u8; AES_GCM_NONCE_LEN],
    encrypted_content: &'a [u8],
    auth_attrs_body: Option<&'a [u8]>,
    mac: [u8; AES_GCM_TAG_LEN],
    total_recipient_infos: usize,
    kem_recipients: Vec<ParsedKemRecipient<'a>>,
}

fn parse_kem_recipient_info(seq_body: &[u8]) -> Result<ParsedKemRecipient<'_>> {
    // version INTEGER (MUST be 0 per RFC 9629 §3)
    let (ver_tag, ver_val, rest) = parse_der_tlv(seq_body)?;
    if ver_tag != TAG_INTEGER || parse_der_u16(ver_val)? != 0 {
        return Err(Error::UnsupportedVersion);
    }
    // rid RecipientIdentifier
    let (rid, rest) = parse_recipient_id(rest)?;
    // kem KEMAlgorithmIdentifier (parameters absent per RFC 9935/9936)
    let (kem_tag, kem_alg_body, rest) = parse_der_tlv(rest)?;
    if kem_tag != TAG_SEQUENCE {
        return Err(Error::InvalidCiphertext);
    }
    let kem = kem_from_oid_bytes(parse_alg_id_no_params(kem_alg_body)?)?;
    // kemct OCTET STRING
    let (ct_tag, kem_ct, rest) = parse_der_tlv(rest)?;
    if ct_tag != TAG_OCTET_STRING {
        return Err(Error::InvalidCiphertext);
    }
    if kem_ct.len() != kem.ciphertext_len() {
        return Err(Error::InvalidLength {
            expected: kem.ciphertext_len(),
            actual: kem_ct.len(),
        });
    }
    // kdf KeyDerivationAlgorithmIdentifier (id-alg-hkdf-with-sha256, parameters absent per RFC 8619)
    let (kdf_tag, kdf_body, rest) = parse_der_tlv(rest)?;
    if kdf_tag != TAG_SEQUENCE {
        return Err(Error::InvalidCiphertext);
    }
    if parse_alg_id_no_params(kdf_body)? != OID_HKDF_SHA256 {
        return Err(Error::UnsupportedAlgorithm);
    }
    // kekLength INTEGER (1..65535)
    let (kl_tag, kl_val, mut rest) = parse_der_tlv(rest)?;
    if kl_tag != TAG_INTEGER {
        return Err(Error::InvalidCiphertext);
    }
    let kek_len = usize::from(parse_der_u16(kl_val)?);
    if kek_len == 0 {
        return Err(Error::InvalidCiphertext);
    }
    // ukm [0] EXPLICIT OCTET STRING OPTIONAL
    let mut ukm = None;
    if rest.first() == Some(&TAG_CTX_0_CONSTRUCTED) {
        let (_, ukm_wrap, after_ukm) = parse_der_tlv(rest)?;
        let (oct_tag, ukm_val, ukm_extra) = parse_der_tlv(ukm_wrap)?;
        if oct_tag != TAG_OCTET_STRING || !ukm_extra.is_empty() {
            return Err(Error::InvalidCiphertext);
        }
        ukm = Some(ukm_val);
        rest = after_ukm;
    }
    // wrap KeyEncryptionAlgorithmIdentifier (id-aes128-wrap / id-aes256-wrap, parameters absent)
    let (wrap_tag, wrap_body, rest) = parse_der_tlv(rest)?;
    if wrap_tag != TAG_SEQUENCE {
        return Err(Error::InvalidCiphertext);
    }
    let wrap = CmsKeyWrap::from_oid_bytes(parse_alg_id_no_params(wrap_body)?)?;
    // RFC 9629 §3 & RFC 9936 §2.2.1: MUST confirm kekLength matches wrap key size!
    if kek_len != wrap.kek_len() {
        return Err(Error::InvalidLength {
            expected: wrap.kek_len(),
            actual: kek_len,
        });
    }
    // encryptedKey OCTET STRING
    let (ek_tag, encrypted_key, extra) = parse_der_tlv(rest)?;
    if ek_tag != TAG_OCTET_STRING || !extra.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    Ok(ParsedKemRecipient {
        rid,
        kem,
        kem_ct,
        wrap,
        kek_len,
        ukm,
        encrypted_key,
    })
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
fn parse_auth_enveloped_data(der: &[u8], max_recipients: usize) -> Result<ParsedAuthEnveloped<'_>> {
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT AuthEnvelopedData }
    let (ci_tag, ci_body, trailing) = parse_der_tlv(der)?;
    if ci_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    let (ct_tag, ct_oid, rest) = parse_der_tlv(ci_body)?;
    if ct_tag != TAG_OID || ct_oid != OID_AUTH_ENVELOPED_DATA {
        return Err(Error::UnsupportedAlgorithm);
    }
    let (exp_tag, exp_body, extra) = parse_der_tlv(rest)?;
    if exp_tag != TAG_CTX_0_CONSTRUCTED || !extra.is_empty() {
        return Err(Error::InvalidCiphertext);
    }

    // AuthEnvelopedData ::= SEQUENCE { version, originatorInfo?, recipientInfos, authEncryptedContentInfo, authAttrs?, mac, unauthAttrs? }
    let (ae_tag, ae_body, ae_extra) = parse_der_tlv(exp_body)?;
    if ae_tag != TAG_SEQUENCE || !ae_extra.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    let (ver_tag, ver_val, mut rest) = parse_der_tlv(ae_body)?;
    if ver_tag != TAG_INTEGER || parse_der_u16(ver_val)? != 0 {
        return Err(Error::UnsupportedVersion);
    }

    // Optional originatorInfo [0] IMPLICIT
    if rest.first() == Some(&TAG_CTX_0_CONSTRUCTED) {
        let (_, _, after_orig) = parse_der_tlv(rest)?;
        rest = after_orig;
    }

    // recipientInfos SET OF RecipientInfo
    let (ri_tag, mut ri_body, rest) = parse_der_tlv(rest)?;
    if ri_tag != TAG_SET || ri_body.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    let mut total_recipient_infos = 0usize;
    let mut kem_recipients = Vec::new();
    while !ri_body.is_empty() {
        total_recipient_infos += 1;
        if total_recipient_infos > max_recipients {
            return Err(Error::InvalidLength {
                expected: max_recipients,
                actual: total_recipient_infos,
            });
        }
        let (entry_tag, entry_val, next_ri) = parse_der_tlv(ri_body)?;
        ri_body = next_ri;
        // Only OtherRecipientInfo [4] with id-ori-kem is parsed as KEMRecipientInfo;
        // other RecipientInfo types (e.g., KTRI/KARI in mixed multi-recipient CMS) are skipped.
        if entry_tag == TAG_CTX_4_CONSTRUCTED {
            let (ori_oid_tag, ori_oid, ori_rest) = parse_der_tlv(entry_val)?;
            if ori_oid_tag != TAG_OID {
                return Err(Error::InvalidCiphertext);
            }
            if ori_oid == OID_ORI_KEM {
                let (kri_tag, kri_body, kri_extra) = parse_der_tlv(ori_rest)?;
                if kri_tag != TAG_SEQUENCE || !kri_extra.is_empty() {
                    return Err(Error::InvalidCiphertext);
                }
                kem_recipients.push(parse_kem_recipient_info(kri_body)?);
            }
        }
    }

    // authEncryptedContentInfo EncryptedContentInfo
    let (eci_tag, eci_body, mut rest) = parse_der_tlv(rest)?;
    if eci_tag != TAG_SEQUENCE {
        return Err(Error::InvalidCiphertext);
    }
    let (c_oid_tag, content_type_oid, eci_rest) = parse_der_tlv(eci_body)?;
    if c_oid_tag != TAG_OID || content_type_oid.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    let (cea_tag, cea_body, eci_rest) = parse_der_tlv(eci_rest)?;
    if cea_tag != TAG_SEQUENCE {
        return Err(Error::InvalidCiphertext);
    }
    let (aead_oid_tag, aead_oid, cea_params) = parse_der_tlv(cea_body)?;
    if aead_oid_tag != TAG_OID {
        return Err(Error::InvalidCiphertext);
    }
    let content_aead = CmsContentAead::from_oid_bytes(aead_oid)?;

    // GCMParameters ::= SEQUENCE { aes-nonce OCTET STRING (12), aes-ICVlen INTEGER DEFAULT 12 }
    let (gp_tag, gp_body, cea_extra) = parse_der_tlv(cea_params)?;
    if gp_tag != TAG_SEQUENCE || !cea_extra.is_empty() {
        return Err(Error::InvalidCiphertext);
    }
    let (nonce_tag, nonce_val, gp_rest) = parse_der_tlv(gp_body)?;
    if nonce_tag != TAG_OCTET_STRING || nonce_val.len() != AES_GCM_NONCE_LEN {
        return Err(Error::InvalidCiphertext);
    }
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce.copy_from_slice(nonce_val);
    let icv_len = if gp_rest.is_empty() {
        12u16 // RFC 5084 DEFAULT 12
    } else {
        let (icv_tag, icv_val, gp_extra) = parse_der_tlv(gp_rest)?;
        if icv_tag != TAG_INTEGER || !gp_extra.is_empty() {
            return Err(Error::InvalidCiphertext);
        }
        parse_der_u16(icv_val)?
    };
    // Require full 16-byte GCM authentication tags.
    if usize::from(icv_len) != AES_GCM_TAG_LEN {
        return Err(Error::UnsupportedAlgorithm);
    }

    // encryptedContent [0] IMPLICIT OCTET STRING OPTIONAL
    let encrypted_content = if eci_rest.is_empty() {
        &[][..]
    } else {
        let (ec_tag, ec_val, ec_extra) = parse_der_tlv(eci_rest)?;
        if ec_tag != TAG_CTX_0_PRIMITIVE || !ec_extra.is_empty() {
            return Err(Error::InvalidCiphertext);
        }
        ec_val
    };

    // authAttrs [1] IMPLICIT SET OF Attribute OPTIONAL
    let mut auth_attrs_body = None;
    if rest.first() == Some(&TAG_CTX_1_CONSTRUCTED) {
        let (_, aa_body, after_aa) = parse_der_tlv(rest)?;
        validate_attributes_body(aa_body)?;
        auth_attrs_body = Some(aa_body);
        rest = after_aa;
    }

    // mac OCTET STRING (16-byte GCM tag)
    let (mac_tag, mac_val, mut rest) = parse_der_tlv(rest)?;
    if mac_tag != TAG_OCTET_STRING || mac_val.len() != AES_GCM_TAG_LEN {
        return Err(Error::InvalidCiphertext);
    }
    let mut mac = [0u8; AES_GCM_TAG_LEN];
    mac.copy_from_slice(mac_val);

    // unauthAttrs [2] IMPLICIT SET OF Attribute OPTIONAL
    if rest.first() == Some(&TAG_CTX_2_CONSTRUCTED) {
        let (_, ua_body, after_ua) = parse_der_tlv(rest)?;
        validate_attributes_body(ua_body)?;
        rest = after_ua;
    }
    if !rest.is_empty() {
        return Err(Error::InvalidCiphertext);
    }

    Ok(ParsedAuthEnveloped {
        content_type_oid,
        content_aead,
        nonce,
        encrypted_content,
        auth_attrs_body,
        mac,
        total_recipient_infos,
        kem_recipients,
    })
}

fn generate_random_secret<const N: usize, R: CryptoRng>(rng: &mut R) -> Result<SecretBytes<N>> {
    let mut buf = SecretVec::zeroed(N);
    rng.try_fill_bytes(&mut buf)?;
    Ok(SecretBytes::new(core::array::from_fn(|i| buf[i])))
}

/// Standards-track **CMS `AuthEnvelopedData`** adapter with **RFC 9629 / RFC 9936 ML-KEM**
/// `KEMRecipientInfo` multi-recipient encryption and decryption.
pub struct CmsAuthEnvelopedData;

impl CmsAuthEnvelopedData {
    /// Encrypts `plaintext` into a DER-encoded CMS `ContentInfo(AuthEnvelopedData)` for one or
    /// more ML-KEM recipients using caller-supplied `rng`.
    ///
    /// Enforces `policy` and `options` on all recipients and payload length BEFORE drawing
    /// randomness or allocating ciphertext buffers.
    #[allow(clippy::too_many_lines)]
    pub fn encrypt_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        content_aead: CmsContentAead,
        recipients: &[CmsRecipient<'_>],
        plaintext: &[u8],
        options: &CmsOptions,
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        if recipients.is_empty() || recipients.len() > options.max_recipients {
            return Err(Error::InvalidLength {
                expected: options.max_recipients,
                actual: recipients.len(),
            });
        }
        if plaintext.len() > options.max_plaintext_len || plaintext.len() > MAX_CMS_DER_LEN {
            return Err(Error::InvalidLength {
                expected: options.max_plaintext_len.min(MAX_CMS_DER_LEN),
                actual: plaintext.len(),
            });
        }
        if let Some(aa_body) = options.auth_attrs_der.as_deref() {
            validate_attributes_body(aa_body)?;
        }

        // Validate every recipient's KEM, policy, wrap, and RID BEFORE drawing randomness.
        let mut encoded_rids = Vec::with_capacity(recipients.len());
        for recip in recipients {
            let kem = recip.public_key.algorithm();
            let _ = kem_oid_bytes(kem)?;
            policy.validate_kem(kem)?;
            let wrap = recip.resolved_wrap(content_aead);
            validate_cms_symmetric_policy(policy, content_aead, wrap)?;
            encoded_rids.push(encode_recipient_id(&recip.rid)?);
        }

        // 1. Generate ephemeral CAEK and 12-byte GCM nonce.
        let nonce_secret = generate_random_secret::<AES_GCM_NONCE_LEN, _>(rng)?;
        let nonce = *nonce_secret.expose_secret();
        drop(nonce_secret);

        let aad_der = match options.auth_attrs_der.as_deref() {
            Some(body) => encode_der_tlv_vec(TAG_SET, body)?,
            None => Vec::new(),
        };

        let mut encrypted_content = SecretVec::zeroed(plaintext.len());
        let io = InOutBuf::new(plaintext, &mut encrypted_content)
            .map_err(|_| Error::EncryptionFailed)?;

        let (caek_bytes, mac_tag): (SecretVec, [u8; AES_GCM_TAG_LEN]) = match content_aead {
            CmsContentAead::Aes128Gcm => {
                let caek = generate_random_secret::<16, _>(rng)?;
                let cipher = Aes128Gcm::new(caek.expose_secret().into());
                let tag = cipher
                    .encrypt_inout_detached((&nonce).into(), &aad_der, io)
                    .map_err(|_| Error::EncryptionFailed)?;
                let mut caek_v = SecretVec::with_capacity(16);
                caek_v.extend_from_slice(caek.expose_secret());
                drop(caek);
                let mut mac = [0u8; AES_GCM_TAG_LEN];
                mac.copy_from_slice(&tag);
                (caek_v, mac)
            }
            CmsContentAead::Aes256Gcm => {
                let caek = generate_random_secret::<32, _>(rng)?;
                let cipher = Aes256Gcm::new(caek.expose_secret().into());
                let tag = cipher
                    .encrypt_inout_detached((&nonce).into(), &aad_der, io)
                    .map_err(|_| Error::EncryptionFailed)?;
                let mut caek_v = SecretVec::with_capacity(32);
                caek_v.extend_from_slice(caek.expose_secret());
                drop(caek);
                let mut mac = [0u8; AES_GCM_TAG_LEN];
                mac.copy_from_slice(&tag);
                (caek_v, mac)
            }
        };

        // 2. Build one OtherRecipientInfo [4] (KEMRecipientInfo) per recipient.
        let kdf_der = encode_alg_id_no_params(OID_HKDF_SHA256)?;
        let mut recipient_ders = Vec::with_capacity(recipients.len());
        for (recip, rid_der) in recipients.iter().zip(encoded_rids.iter()) {
            let kem = recip.public_key.algorithm();
            let wrap = recip.resolved_wrap(content_aead);
            let (kem_ct, ss) = recip
                .public_key
                .encaps_with_output(policy, rng, |ct| Ok(ct.to_vec()))?;
            let kek = derive_cms_kek(ss.expose_secret(), wrap, recip.ukm)?;
            drop(ss);
            let wrapped_key = aes_kw_wrap(wrap, &kek, &caek_bytes)?;
            drop(kek);

            let kem_alg_der = encode_alg_id_no_params(kem_oid_bytes(kem)?)?;
            let wrap_alg_der = encode_alg_id_no_params(wrap.oid_bytes())?;
            let kek_len_u16 = u16::try_from(wrap.kek_len()).map_err(|_| Error::EncryptionFailed)?;

            let mut kri_body = Vec::new();
            encode_positive_u16_int(&mut kri_body, 0)?; // version = 0
            kri_body.extend_from_slice(rid_der);
            kri_body.extend_from_slice(&kem_alg_der);
            push_der_tlv(&mut kri_body, TAG_OCTET_STRING, &kem_ct)?;
            kri_body.extend_from_slice(&kdf_der);
            encode_positive_u16_int(&mut kri_body, kek_len_u16)?;
            if let Some(u) = recip.ukm {
                let ukm_oct = encode_der_tlv_vec(TAG_OCTET_STRING, u)?;
                push_der_tlv(&mut kri_body, TAG_CTX_0_CONSTRUCTED, &ukm_oct)?;
            }
            kri_body.extend_from_slice(&wrap_alg_der);
            push_der_tlv(&mut kri_body, TAG_OCTET_STRING, &wrapped_key)?;

            let kri_seq = encode_der_tlv_vec(TAG_SEQUENCE, &kri_body)?;
            let mut ori_body = Vec::with_capacity(OID_ORI_KEM.len() + 2 + kri_seq.len());
            push_der_tlv(&mut ori_body, TAG_OID, OID_ORI_KEM)?;
            ori_body.extend_from_slice(&kri_seq);
            recipient_ders.push(encode_der_tlv_vec(TAG_CTX_4_CONSTRUCTED, &ori_body)?);
        }
        drop(caek_bytes);

        // X.690 §11.6: DER SET OF elements MUST be sorted in ascending lexicographic order.
        recipient_ders.sort();
        let mut recipients_body = Vec::new();
        for entry in &recipient_ders {
            recipients_body.extend_from_slice(entry);
        }
        let recipients_set = encode_der_tlv_vec(TAG_SET, &recipients_body)?;

        // 3. Build authEncryptedContentInfo.
        let mut gcm_params_body = Vec::with_capacity(2 + AES_GCM_NONCE_LEN + 3);
        push_der_tlv(&mut gcm_params_body, TAG_OCTET_STRING, &nonce)?;
        encode_positive_u16_int(
            &mut gcm_params_body,
            u16::try_from(AES_GCM_TAG_LEN).map_err(|_| Error::EncryptionFailed)?,
        )?;
        let gcm_params = encode_der_tlv_vec(TAG_SEQUENCE, &gcm_params_body)?;

        let mut cea_body =
            Vec::with_capacity(content_aead.oid_bytes().len() + 2 + gcm_params.len());
        push_der_tlv(&mut cea_body, TAG_OID, content_aead.oid_bytes())?;
        cea_body.extend_from_slice(&gcm_params);
        let cea_seq = encode_der_tlv_vec(TAG_SEQUENCE, &cea_body)?;

        let mut eci_body = Vec::new();
        push_der_tlv(&mut eci_body, TAG_OID, OID_ID_DATA)?;
        eci_body.extend_from_slice(&cea_seq);
        push_der_tlv(&mut eci_body, TAG_CTX_0_PRIMITIVE, &encrypted_content)?;
        drop(encrypted_content);
        let eci_seq = encode_der_tlv_vec(TAG_SEQUENCE, &eci_body)?;

        // 4. Assemble AuthEnvelopedData and wrap in ContentInfo.
        let mut ae_body = Vec::new();
        encode_positive_u16_int(&mut ae_body, 0)?; // version = 0
        ae_body.extend_from_slice(&recipients_set);
        ae_body.extend_from_slice(&eci_seq);
        if let Some(aa_body) = options.auth_attrs_der.as_deref() {
            push_der_tlv(&mut ae_body, TAG_CTX_1_CONSTRUCTED, aa_body)?;
        }
        push_der_tlv(&mut ae_body, TAG_OCTET_STRING, &mac_tag)?;
        let ae_seq = encode_der_tlv_vec(TAG_SEQUENCE, &ae_body)?;
        let explicit_content = encode_der_tlv_vec(TAG_CTX_0_CONSTRUCTED, &ae_seq)?;

        let mut ci_body =
            Vec::with_capacity(OID_AUTH_ENVELOPED_DATA.len() + 2 + explicit_content.len());
        push_der_tlv(&mut ci_body, TAG_OID, OID_AUTH_ENVELOPED_DATA)?;
        ci_body.extend_from_slice(&explicit_content);
        encode_der_tlv_vec(TAG_SEQUENCE, &ci_body)
    }

    /// Encrypts `plaintext` into a DER-encoded CMS `AuthEnvelopedData` using the OS CSPRNG.
    #[cfg(feature = "os-rng")]
    pub fn encrypt(
        policy: SecurityPolicy,
        content_aead: CmsContentAead,
        recipients: &[CmsRecipient<'_>],
        plaintext: &[u8],
        options: &CmsOptions,
    ) -> Result<Vec<u8>> {
        let mut rng = OsRng;
        Self::encrypt_with_rng(
            policy,
            content_aead,
            recipients,
            plaintext,
            options,
            &mut rng,
        )
    }

    /// Encrypts `plaintext` into a PEM-encoded `-----BEGIN CMS-----` message using the OS CSPRNG.
    #[cfg(feature = "os-rng")]
    pub fn encrypt_pem(
        policy: SecurityPolicy,
        content_aead: CmsContentAead,
        recipients: &[CmsRecipient<'_>],
        plaintext: &[u8],
        options: &CmsOptions,
    ) -> Result<String> {
        let der = Self::encrypt(policy, content_aead, recipients, plaintext, options)?;
        Self::encode_pem(&der)
    }

    /// Encodes CMS DER bytes into an RFC 7468 `-----BEGIN CMS-----` PEM block (64-char lines).
    pub fn encode_pem(der: &[u8]) -> Result<String> {
        if der.is_empty() || der.len() > MAX_CMS_DER_LEN {
            return Err(Error::InvalidLength {
                expected: MAX_CMS_DER_LEN,
                actual: der.len(),
            });
        }
        let b64_len = base64::encoded_len(der.len());
        let lines = b64_len.div_ceil(64);
        let mut out = String::with_capacity(22 + b64_len + lines + 20);
        out.push_str("-----BEGIN CMS-----\n");
        let mut col = 0usize;
        base64::encode(der, |group| {
            for b in group {
                out.push(char::from(b));
            }
            col += 4;
            if col == 64 {
                out.push('\n');
                col = 0;
            }
        });
        if col != 0 {
            out.push('\n');
        }
        out.push_str("-----END CMS-----\n");
        Ok(out)
    }

    /// Decodes a `-----BEGIN CMS-----` PEM block into CMS DER bytes (strict RFC 4648 base64).
    pub fn decode_pem(pem: &str) -> Result<Vec<u8>> {
        const BEGIN: &str = "-----BEGIN CMS-----";
        const END: &str = "-----END CMS-----";
        let start = pem.find(BEGIN).ok_or(Error::InvalidCiphertext)? + BEGIN.len();
        let rest = &pem[start..];
        let body_end = rest.find(END).ok_or(Error::InvalidCiphertext)?;
        let body = &rest.as_bytes()[..body_end];
        let kept = body.iter().filter(|b| !b.is_ascii_whitespace()).count();
        if kept == 0 || kept > base64::encoded_len(MAX_CMS_DER_LEN) {
            return Err(Error::InvalidCiphertext);
        }
        let chars = body.iter().copied().filter(|b| !b.is_ascii_whitespace());
        let decoded =
            base64::decode(chars, kept, MAX_CMS_DER_LEN).map_err(|_| Error::InvalidCiphertext)?;
        Ok(decoded.into_vec())
    }

    /// Inspects unauthenticated metadata from a DER-encoded CMS `AuthEnvelopedData`.
    pub fn inspect(der: &[u8]) -> Result<CmsInspection> {
        let parsed = parse_auth_enveloped_data(der, DEFAULT_MAX_CMS_RECIPIENTS)?;
        Ok(CmsInspection {
            content_aead: parsed.content_aead,
            content_type_oid: parsed.content_type_oid.to_vec(),
            has_auth_attrs: parsed.auth_attrs_body.is_some(),
            total_recipient_infos: parsed.total_recipient_infos,
            kem_recipients: parsed
                .kem_recipients
                .iter()
                .map(|r| CmsRecipientInspection {
                    rid: r.rid.clone(),
                    kem: r.kem,
                    wrap: r.wrap,
                    kek_len: r.kek_len,
                    has_ukm: r.ukm.is_some(),
                })
                .collect(),
        })
    }

    /// Inspects unauthenticated metadata from a PEM-encoded `-----BEGIN CMS-----` message.
    pub fn inspect_pem(pem: &str) -> Result<CmsInspection> {
        let der = Self::decode_pem(pem)?;
        Self::inspect(&der)
    }

    /// Decrypts a DER-encoded CMS `AuthEnvelopedData` using `recipient_secret`.
    ///
    /// - If `expected_rid` is `Some(rid)`, only recipient entries matching `rid` are attempted.
    /// - If `expected_rid` is `None`, all `KEMRecipientInfo` entries matching
    ///   `recipient_secret.algorithm()` are tried in order.
    /// - Enforces `policy` and `options` before allocating plaintext buffers or decapsulating.
    pub fn decrypt(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        expected_rid: Option<&CmsRecipientId>,
        der: &[u8],
        options: &CmsOptions,
    ) -> Result<(Vec<u8>, CmsDecryptOutcome)> {
        let parsed = parse_auth_enveloped_data(der, options.max_recipients)?;
        if parsed.encrypted_content.len() > options.max_plaintext_len {
            return Err(Error::InvalidLength {
                expected: options.max_plaintext_len,
                actual: parsed.encrypted_content.len(),
            });
        }

        let sk_kem = recipient_secret.algorithm();
        let _ = kem_oid_bytes(sk_kem)?;
        policy.validate_kem(sk_kem)?;

        let aad_der = match parsed.auth_attrs_body {
            Some(body) => encode_der_tlv_vec(TAG_SET, body)?,
            None => Vec::new(),
        };

        let mut saw_policy_violation = false;
        let mut plaintext = SecretVec::zeroed(parsed.encrypted_content.len());

        for (idx, recip) in parsed.kem_recipients.iter().enumerate() {
            if let Some(req_rid) = expected_rid
                && &recip.rid != req_rid
            {
                continue;
            }
            if recip.kem != sk_kem {
                continue;
            }
            if validate_cms_symmetric_policy(policy, parsed.content_aead, recip.wrap).is_err() {
                saw_policy_violation = true;
                continue;
            }

            let ss = recipient_secret.decaps(policy, recip.kem_ct)?;
            let kek = derive_cms_kek(ss.expose_secret(), recip.wrap, recip.ukm)?;
            drop(ss);

            let decrypted_ok = match parsed.content_aead {
                CmsContentAead::Aes128Gcm => {
                    let Ok(caek) = aes_kw_unwrap::<16>(recip.wrap, &kek, recip.encrypted_key)
                    else {
                        drop(kek);
                        continue;
                    };
                    drop(kek);
                    let io = InOutBuf::new(parsed.encrypted_content, &mut plaintext)
                        .map_err(|_| Error::AuthenticationFailed)?;
                    let cipher = Aes128Gcm::new(caek.expose_secret().into());
                    let res = cipher.decrypt_inout_detached(
                        (&parsed.nonce).into(),
                        &aad_der,
                        io,
                        (&parsed.mac).into(),
                    );
                    drop(caek);
                    res.is_ok()
                }
                CmsContentAead::Aes256Gcm => {
                    let Ok(caek) = aes_kw_unwrap::<32>(recip.wrap, &kek, recip.encrypted_key)
                    else {
                        drop(kek);
                        continue;
                    };
                    drop(kek);
                    let io = InOutBuf::new(parsed.encrypted_content, &mut plaintext)
                        .map_err(|_| Error::AuthenticationFailed)?;
                    let cipher = Aes256Gcm::new(caek.expose_secret().into());
                    let res = cipher.decrypt_inout_detached(
                        (&parsed.nonce).into(),
                        &aad_der,
                        io,
                        (&parsed.mac).into(),
                    );
                    drop(caek);
                    res.is_ok()
                }
            };

            if decrypted_ok {
                let outcome = CmsDecryptOutcome {
                    content_aead: parsed.content_aead,
                    kem: recip.kem,
                    wrap: recip.wrap,
                    rid: recip.rid.clone(),
                    recipient_index: idx,
                    has_ukm: recip.ukm.is_some(),
                    has_auth_attrs: parsed.auth_attrs_body.is_some(),
                };
                return Ok((plaintext.into_vec(), outcome));
            }
            plaintext.clear_and_zeroize();
            let _ = plaintext.extend_zeroed_mut(parsed.encrypted_content.len());
        }

        if saw_policy_violation {
            Err(Error::PolicyViolation)
        } else {
            Err(Error::AuthenticationFailed)
        }
    }

    /// Decrypts a PEM-encoded `-----BEGIN CMS-----` message using `recipient_secret`.
    pub fn decrypt_pem(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        expected_rid: Option<&CmsRecipientId>,
        pem: &str,
        options: &CmsOptions,
    ) -> Result<(Vec<u8>, CmsDecryptOutcome)> {
        let der = Self::decode_pem(pem)?;
        Self::decrypt(policy, recipient_secret, expected_rid, &der, options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok().unwrap_or(0))
            .collect()
    }

    #[test]
    fn rfc3394_aes_key_wrap_official_vectors() {
        // RFC 3394 §4.1: Wrap 128 bits of Key Data with a 128-bit KEK.
        let kek128 = decode_hex("000102030405060708090A0B0C0D0E0F");
        let kd128 = decode_hex("00112233445566778899AABBCCDDEEFF");
        let expected128 = decode_hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        let wrapped128 = aes_kw_wrap(CmsKeyWrap::Aes128Wrap, &kek128, &kd128)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(wrapped128, expected128);
        let unwrapped128 = aes_kw_unwrap::<16>(CmsKeyWrap::Aes128Wrap, &kek128, &wrapped128)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(unwrapped128.expose_secret().as_slice(), kd128.as_slice());

        // RFC 3394 §4.6: Wrap 256 bits of Key Data with a 256-bit KEK.
        let kek256 = decode_hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let kd256 = decode_hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
        let expected256 = decode_hex(
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
        );
        let wrapped256 = aes_kw_wrap(CmsKeyWrap::Aes256Wrap, &kek256, &kd256)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(wrapped256, expected256);
        let unwrapped256 = aes_kw_unwrap::<32>(CmsKeyWrap::Aes256Wrap, &kek256, &wrapped256)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(unwrapped256.expose_secret().as_slice(), kd256.as_slice());

        // Flip any bit -> AuthenticationFailed.
        let mut bad = wrapped256;
        bad[0] ^= 0x01;
        assert_eq!(
            aes_kw_unwrap::<32>(CmsKeyWrap::Aes256Wrap, &kek256, &bad).err(),
            Some(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn rfc9936_appendix_c_intermediate_other_info_kek_and_wrap_match_verbatim() {
        let other_info = encode_kem_other_info(CmsKeyWrap::Aes128Wrap, None)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            other_info,
            decode_hex("3010300B0609608648016503040105020110")
        );

        let ss_vec = decode_hex("7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8");
        let ss: [u8; 32] = ss_vec.try_into().ok().unwrap_or_else(|| unreachable!());
        let kek = derive_cms_kek(&ss, CmsKeyWrap::Aes128Wrap, None)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            &*kek,
            decode_hex("CF453A3E2BAE0A78701B8206C185A008").as_slice()
        );

        let cek = decode_hex("C5153005588269A0A59F3C01943FDD56");
        let wrapped = aes_kw_wrap(CmsKeyWrap::Aes128Wrap, &kek, &cek)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            wrapped,
            decode_hex("C050E4392F9C14DD0AC2220203F317D701F94F9DD92778F5")
        );
    }
}
