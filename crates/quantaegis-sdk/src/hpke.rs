//! Experimental one-shot **IETF HPKE Base** (`mode_base = 0x00`, `seq = 0`) encryption.
//!
//! # Specifications & Pinned Draft Revisions
//! - **RFC 9180** (Hybrid Public Key Encryption): Section 5.1 (Key Schedule, Base mode) and
//!   Section 6 (Single-Shot APIs). Per RFC 9180 Section 10, HPKE does not define an envelope
//!   header; callers MUST agree out-of-band on the [`HpkeSuite`], `info`, and message framing.
//! - **IANA HPKE Registry & `draft-ietf-hpke-pq-05`** (experimental Internet-Draft):
//!   - `ML-KEM-768` (`kem_id = 0x0041`, `Nenc = 1088`, `Npk = 1184`, `Nsecret = 32`)
//!   - `MLKEM768-X25519` (`kem_id = 0x647A`, `Nenc = 1120`, `Npk = 1216`, `Nsecret = 32`,
//!     aligned with `draft-connolly-cfrg-xwing-kem-11`)
//!   - `HKDF-SHA256` (`kdf_id = 0x0001`, `Nh = 32`)
//!   - `AES-256-GCM` (`aead_id = 0x0002`, `Nk = 32`, `Nn = 12`, `Nt = 16`)
//!
//! # Scope & Security Boundaries
//! - **Base mode (`0x00`), one-shot (`seq = 0`) only**: PSK, Auth, `AuthPSK`, secret export, and
//!   multi-message contexts are out of scope.
//! - **No cross-format wrapping or fallback**: Never wraps QAEN headers, never auto-detects
//!   ciphersuites from ciphertext bytes, and never falls back to another suite on failure.
//! - **ML-KEM secret key representation**: `AgileSecretKey` stores the FIPS 203 expanded
//!   decapsulation key (`2400` bytes for ML-KEM-768) and works directly for HPKE decapsulation,
//!   but MUST NOT be exported as an HPKE 64-byte `sk` seed. X-Wing (`MLKEM768-X25519`) uses the
//!   32-byte root seed directly.
//! - **No sender authentication or replay protection**: Both must be provided at an outer/inner
//!   application layer if required.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, inout::InOutBuf};
use quantaegis_core::{CryptoRng, Error, Result, SecretBytes, Zeroize};
use sha2::{Digest, Sha256};

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::KemAlgorithm;
use crate::codec::SecretVec;
use crate::policy::SecurityPolicy;

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";
const HPKE_SUITE_PREFIX: &[u8] = b"HPKE";
const HPKE_MODE_BASE: u8 = 0x00;

const SHA256_BLOCK_LEN: usize = 64;
const SHA256_OUT_LEN: usize = 32;

/// Supported IANA HPKE KEM identifiers (`draft-ietf-hpke-pq-05` / `draft-connolly-cfrg-xwing-kem-11`).
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum HpkeKem {
    /// Post-quantum `ML-KEM-768` (`kem_id = 0x0041`, `Nenc = 1088`).
    MlKem768 = 0x0041,
    /// Post-quantum / classical hybrid `MLKEM768-X25519` (X-Wing, `kem_id = 0x647A`, `Nenc = 1120`).
    MlKem768X25519 = 0x647A,
}

impl HpkeKem {
    /// IANA 16-bit HPKE KEM identifier.
    #[inline]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Parses an IANA 16-bit HPKE KEM identifier.
    pub const fn from_id(id: u16) -> Result<Self> {
        match id {
            0x0041 => Ok(Self::MlKem768),
            0x647A => Ok(Self::MlKem768X25519),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Corresponding [`KemAlgorithm`] in `quantaegis-sdk`.
    #[inline]
    pub const fn kem_algorithm(self) -> KemAlgorithm {
        match self {
            Self::MlKem768 => KemAlgorithm::MlKem768,
            Self::MlKem768X25519 => KemAlgorithm::XWing,
        }
    }

    /// Fixed encapsulated key (`enc`) length `Nenc` in bytes.
    #[inline]
    pub const fn enc_len(self) -> usize {
        self.kem_algorithm().ciphertext_len()
    }

    /// Fixed public key length `Npk` in bytes.
    #[inline]
    pub const fn public_key_len(self) -> usize {
        self.kem_algorithm().encapsulation_key_len()
    }

    /// Canonical IANA / draft name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem768X25519 => "MLKEM768-X25519",
        }
    }
}

/// Supported IANA HPKE KDF identifiers (RFC 9180 Section 7.2).
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum HpkeKdf {
    /// `HKDF-SHA256` (`kdf_id = 0x0001`, `Nh = 32`).
    #[default]
    HkdfSha256 = 0x0001,
}

impl HpkeKdf {
    /// IANA 16-bit HPKE KDF identifier.
    #[inline]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Parses an IANA 16-bit HPKE KDF identifier.
    pub const fn from_id(id: u16) -> Result<Self> {
        match id {
            0x0001 => Ok(Self::HkdfSha256),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Canonical RFC 9180 name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HkdfSha256 => "HKDF-SHA256",
        }
    }
}

/// Supported IANA HPKE AEAD identifiers (RFC 9180 Section 7.3).
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum HpkeAead {
    /// `AES-256-GCM` (`aead_id = 0x0002`, `Nk = 32`, `Nn = 12`, `Nt = 16`).
    #[default]
    Aes256Gcm = 0x0002,
}

impl HpkeAead {
    /// IANA 16-bit HPKE AEAD identifier.
    #[inline]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Parses an IANA 16-bit HPKE AEAD identifier.
    pub const fn from_id(id: u16) -> Result<Self> {
        match id {
            0x0002 => Ok(Self::Aes256Gcm),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Authentication tag length `Nt` in bytes (`16`).
    #[inline]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 16,
        }
    }

    /// Canonical RFC 9180 name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }
}

/// Fixed HPKE ciphersuite tuple `(KEM, KDF, AEAD)` agreed out-of-band between sender and recipient.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct HpkeSuite {
    kem: HpkeKem,
    kdf: HpkeKdf,
    aead: HpkeAead,
}

impl HpkeSuite {
    /// Recommended post-quantum-only suite: `ML-KEM-768` (`0x0041`) / `HKDF-SHA256` (`0x0001`) /
    /// `AES-256-GCM` (`0x0002`).
    pub const ML_KEM_768_HKDF_SHA256_AES_256_GCM: Self = Self {
        kem: HpkeKem::MlKem768,
        kdf: HpkeKdf::HkdfSha256,
        aead: HpkeAead::Aes256Gcm,
    };

    /// Recommended PQ/T hybrid suite: `MLKEM768-X25519` (`0x647A`) / `HKDF-SHA256` (`0x0001`) /
    /// `AES-256-GCM` (`0x0002`). Satisfies [`SecurityPolicy::HybridRequired`].
    pub const MLKEM768_X25519_HKDF_SHA256_AES_256_GCM: Self = Self {
        kem: HpkeKem::MlKem768X25519,
        kdf: HpkeKdf::HkdfSha256,
        aead: HpkeAead::Aes256Gcm,
    };

    /// Constructs a suite from explicit KEM, KDF, and AEAD identifiers.
    #[inline]
    pub const fn new(kem: HpkeKem, kdf: HpkeKdf, aead: HpkeAead) -> Self {
        Self { kem, kdf, aead }
    }

    /// Constructs a suite from raw IANA 16-bit `(kem_id, kdf_id, aead_id)` values.
    pub const fn from_ids(kem_id: u16, kdf_id: u16, aead_id: u16) -> Result<Self> {
        let kem = match HpkeKem::from_id(kem_id) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let kdf = match HpkeKdf::from_id(kdf_id) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let aead = match HpkeAead::from_id(aead_id) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(Self { kem, kdf, aead })
    }

    /// KEM component of this suite.
    #[inline]
    pub const fn kem(self) -> HpkeKem {
        self.kem
    }

    /// KDF component of this suite.
    #[inline]
    pub const fn kdf(self) -> HpkeKdf {
        self.kdf
    }

    /// AEAD component of this suite.
    #[inline]
    pub const fn aead(self) -> HpkeAead {
        self.aead
    }

    /// 10-byte RFC 9180 Section 5.1 `suite_id = "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
    #[inline]
    pub const fn suite_id(self) -> [u8; 10] {
        let kem = self.kem.id().to_be_bytes();
        let kdf = self.kdf.id().to_be_bytes();
        let aead = self.aead.id().to_be_bytes();
        [
            HPKE_SUITE_PREFIX[0],
            HPKE_SUITE_PREFIX[1],
            HPKE_SUITE_PREFIX[2],
            HPKE_SUITE_PREFIX[3],
            kem[0],
            kem[1],
            kdf[0],
            kdf[1],
            aead[0],
            aead[1],
        ]
    }
}

/// RFC 2104 HMAC-SHA256 with immediate zeroization of key blocks, SHA-256 states, and inner digest.
fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> SecretBytes<SHA256_OUT_LEN> {
    let mut key_block = SecretBytes::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let mut kh = Sha256::new();
        kh.update(key);
        let mut hashed = kh.finalize();
        key_block.expose_secret_mut()[..SHA256_OUT_LEN].copy_from_slice(hashed.as_slice());
        hashed.as_mut_slice().zeroize();
    } else {
        key_block.expose_secret_mut()[..key.len()].copy_from_slice(key);
    }

    let mut ipad = SecretBytes::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = SecretBytes::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        let kb = key_block.expose_secret()[i];
        ipad.expose_secret_mut()[i] ^= kb;
        opad.expose_secret_mut()[i] ^= kb;
    }
    drop(key_block);

    let mut inner = Sha256::new();
    inner.update(ipad.expose_secret());
    for chunk in chunks {
        inner.update(chunk);
    }
    let mut inner_digest = inner.finalize();
    drop(ipad);

    let mut outer = Sha256::new();
    outer.update(opad.expose_secret());
    outer.update(inner_digest.as_slice());
    let mut digest_out = outer.finalize();
    inner_digest.as_mut_slice().zeroize();
    drop(opad);

    let out = SecretBytes::new(core::array::from_fn(|i| digest_out[i]));
    digest_out.as_mut_slice().zeroize();
    out
}

/// RFC 5869 Section 2.2 `HKDF-Extract` for SHA-256.
///
/// Passing `None` or an empty slice uses the RFC 5869 default all-zero key of length `HashLen`,
/// which produces the identical HMAC-SHA256 key block as an empty key slice per RFC 2104.
fn extract_prk(prk_key: Option<&[u8]>, ikm_chunks: &[&[u8]]) -> SecretBytes<SHA256_OUT_LEN> {
    hmac_sha256(prk_key.unwrap_or(&[]), ikm_chunks)
}

/// RFC 5869 Section 2.3 `HKDF-Expand(PRK, info, L)` for SHA-256 (`L <= 255 * 32`).
fn hkdf_sha256_expand<const L: usize>(
    prk: &[u8; SHA256_OUT_LEN],
    info_chunks: &[&[u8]],
) -> Result<SecretBytes<L>> {
    if L > 255 * SHA256_OUT_LEN {
        return Err(Error::InvalidLength {
            expected: 255 * SHA256_OUT_LEN,
            actual: L,
        });
    }
    let mut out = SecretBytes::new(core::array::from_fn(|i| prk[i % SHA256_OUT_LEN]));
    let mut prev = SecretBytes::new(*prk);
    let mut written = 0usize;
    let mut counter = 1u8;

    while written < L {
        let ctr_slice = [counter];
        let mut block = if counter == 1 {
            let mut chunks = Vec::with_capacity(info_chunks.len() + 1);
            chunks.extend_from_slice(info_chunks);
            chunks.push(&ctr_slice);
            hmac_sha256(prk, &chunks)
        } else {
            let mut chunks = Vec::with_capacity(info_chunks.len() + 2);
            chunks.push(prev.expose_secret().as_slice());
            chunks.extend_from_slice(info_chunks);
            chunks.push(&ctr_slice);
            hmac_sha256(prk, &chunks)
        };

        let take = (L - written).min(SHA256_OUT_LEN);
        out.expose_secret_mut()[written..written + take]
            .copy_from_slice(&block.expose_secret()[..take]);
        prev.expose_secret_mut()
            .copy_from_slice(block.expose_secret());
        block.zeroize();
        written += take;
        counter = counter.wrapping_add(1);
    }
    drop(prev);
    Ok(out)
}

/// RFC 9180 Section 4 `LabeledExtract`.
fn hpke_labeled_extract(
    suite_id: &[u8; 10],
    prk_key: Option<&[u8]>,
    label: &[u8],
    ikm: &[u8],
) -> SecretBytes<SHA256_OUT_LEN> {
    extract_prk(prk_key, &[HPKE_VERSION_LABEL, suite_id, label, ikm])
}

/// RFC 9180 Section 4 `LabeledExpand(prk, label, info, L)`.
fn labeled_expand<const L: usize>(
    suite_id: &[u8; 10],
    prk: &[u8; SHA256_OUT_LEN],
    label: &[u8],
    info: &[u8],
) -> Result<SecretBytes<L>> {
    let len_u16 = u16::try_from(L).map_err(|_| Error::EncryptionFailed)?;
    let len_be = len_u16.to_be_bytes();
    hkdf_sha256_expand::<L>(prk, &[&len_be, HPKE_VERSION_LABEL, suite_id, label, info])
}

/// RFC 9180 Section 5.1 `KeySchedule` for Base mode (`mode = 0x00`, `psk = ""`, `psk_id = ""`),
/// returning `(key[32], base_nonce[12])` for one-shot (`seq = 0`) AEAD encryption/decryption.
fn key_schedule_base(
    suite: HpkeSuite,
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<(SecretBytes<32>, SecretBytes<12>)> {
    let suite_id = suite.suite_id();

    let psk_id_hash = hpke_labeled_extract(&suite_id, None, b"psk_id_hash", b"");
    let info_hash = hpke_labeled_extract(&suite_id, None, b"info_hash", info);

    let mut ks_context = [0u8; 1 + SHA256_OUT_LEN + SHA256_OUT_LEN];
    ks_context[0] = HPKE_MODE_BASE;
    ks_context[1..33].copy_from_slice(psk_id_hash.expose_secret());
    ks_context[33..65].copy_from_slice(info_hash.expose_secret());
    drop((psk_id_hash, info_hash));

    let secret = hpke_labeled_extract(&suite_id, Some(shared_secret.as_slice()), b"secret", b"");
    let key = labeled_expand::<32>(&suite_id, secret.expose_secret(), b"key", &ks_context)?;
    let base_nonce = labeled_expand::<12>(
        &suite_id,
        secret.expose_secret(),
        b"base_nonce",
        &ks_context,
    )?;
    drop(secret);
    Ok((key, base_nonce))
}

/// Single-shot **IETF HPKE Base** (`mode = 0x00`, `seq = 0`) encryption and decryption.
pub struct HpkeBase;

impl HpkeBase {
    /// Splits a concatenated `enc || ct_tag` HPKE message into `(enc, ct_tag)` using the exact
    /// fixed `Nenc` length of `suite.kem()`.
    ///
    /// Rejects inputs shorter than `Nenc + Nt` with [`Error::InvalidCiphertext`].
    pub fn split_concat(suite: HpkeSuite, combined: &[u8]) -> Result<(&[u8], &[u8])> {
        let enc_len = suite.kem().enc_len();
        let min_len = enc_len
            .checked_add(suite.aead().tag_len())
            .ok_or(Error::InvalidCiphertext)?;
        if combined.len() < min_len {
            return Err(Error::InvalidCiphertext);
        }
        Ok(combined.split_at(enc_len))
    }

    /// Single-shot HPKE Base seal using caller-supplied `rng`, returning `(enc, ct_tag)`.
    ///
    /// Enforces `policy` and recipient-key/suite algorithm match **before** drawing randomness.
    pub fn seal_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        suite: HpkeSuite,
        recipient: &AgilePublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let expected_kem = suite.kem().kem_algorithm();
        policy.validate_kem(expected_kem)?;
        policy.validate_kem(recipient.algorithm())?;
        if recipient.algorithm() != expected_kem {
            return Err(Error::InvalidEncapsulationKey);
        }

        let (enc, ss) = recipient.encaps_with_rng(policy, rng)?;
        let (key, nonce) = key_schedule_base(suite, ss.expose_secret(), info)?;
        drop(ss);

        let ct_len = plaintext
            .len()
            .checked_add(suite.aead().tag_len())
            .ok_or(Error::EncryptionFailed)?;
        let mut ct_buf = Vec::new();
        ct_buf
            .try_reserve_exact(ct_len)
            .map_err(|_| Error::EncryptionFailed)?;
        ct_buf.resize(ct_len, 0);
        let mut ct_buf = SecretVec::from_vec(ct_buf);
        let (ciphertext, tag_out) = ct_buf.split_at_mut(plaintext.len());
        let io = InOutBuf::new(plaintext, ciphertext).map_err(|_| Error::EncryptionFailed)?;

        let tag = match suite.aead() {
            HpkeAead::Aes256Gcm => {
                let cipher = Aes256Gcm::new(key.expose_secret().into());
                cipher.encrypt_inout_detached(nonce.expose_secret().into(), aad, io)
            }
        }
        .map_err(|_| Error::EncryptionFailed)?;
        drop((key, nonce));
        tag_out.copy_from_slice(&tag);
        Ok((enc, ct_buf.into_vec()))
    }

    /// Single-shot HPKE Base seal using the OS CSPRNG, returning `(enc, ct_tag)`.
    #[cfg(feature = "os-rng")]
    pub fn seal(
        policy: SecurityPolicy,
        suite: HpkeSuite,
        recipient: &AgilePublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut rng = OsRng;
        Self::seal_with_rng(policy, suite, recipient, info, aad, plaintext, &mut rng)
    }

    /// Single-shot HPKE Base seal returning a single concatenated buffer `enc || ct_tag`
    /// (compatible with Go's `crypto/hpke.Seal` when `aad` is empty).
    pub fn seal_concat_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        suite: HpkeSuite,
        recipient: &AgilePublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        let (enc, ct_tag) =
            Self::seal_with_rng(policy, suite, recipient, info, aad, plaintext, rng)?;
        let total = enc
            .len()
            .checked_add(ct_tag.len())
            .ok_or(Error::EncryptionFailed)?;
        let mut out = Vec::new();
        out.try_reserve_exact(total)
            .map_err(|_| Error::EncryptionFailed)?;
        out.extend_from_slice(&enc);
        out.extend_from_slice(&ct_tag);
        Ok(out)
    }

    /// Single-shot HPKE Base seal using the OS CSPRNG, returning `enc || ct_tag`.
    #[cfg(feature = "os-rng")]
    pub fn seal_concat(
        policy: SecurityPolicy,
        suite: HpkeSuite,
        recipient: &AgilePublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut rng = OsRng;
        Self::seal_concat_with_rng(policy, suite, recipient, info, aad, plaintext, &mut rng)
    }

    /// Single-shot HPKE Base open taking separate `enc` and `ct_tag` slices.
    ///
    /// Enforces `policy`, key algorithm match, exact `enc` length (`Nenc`), and minimum `ct_tag`
    /// length (`Nt`) before decapsulation. Zeroizes all secret material and failed plaintext
    /// buffers immediately.
    pub fn open(
        policy: SecurityPolicy,
        suite: HpkeSuite,
        recipient_secret: &AgileSecretKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ct_tag: &[u8],
    ) -> Result<Vec<u8>> {
        let expected_kem = suite.kem().kem_algorithm();
        policy.validate_kem(expected_kem)?;
        policy.validate_kem(recipient_secret.algorithm())?;
        if recipient_secret.algorithm() != expected_kem {
            return Err(Error::InvalidDecapsulationKey);
        }
        let expected_enc = suite.kem().enc_len();
        if enc.len() != expected_enc {
            return Err(Error::InvalidLength {
                expected: expected_enc,
                actual: enc.len(),
            });
        }
        let (ciphertext, tag) = ct_tag
            .split_last_chunk::<16>()
            .ok_or(Error::InvalidCiphertext)?;

        let ss = recipient_secret.decaps(policy, enc)?;
        let (key, nonce) = key_schedule_base(suite, ss.expose_secret(), info)?;
        drop(ss);

        let mut plaintext = SecretVec::zeroed(ciphertext.len());
        let io =
            InOutBuf::new(ciphertext, &mut plaintext).map_err(|_| Error::AuthenticationFailed)?;
        let verified = match suite.aead() {
            HpkeAead::Aes256Gcm => {
                let cipher = Aes256Gcm::new(key.expose_secret().into());
                cipher.decrypt_inout_detached(nonce.expose_secret().into(), aad, io, tag.into())
            }
        };
        drop((key, nonce));
        if verified.is_err() {
            plaintext.zeroize();
            return Err(Error::AuthenticationFailed);
        }
        Ok(plaintext.into_vec())
    }

    /// Single-shot HPKE Base open taking a concatenated `enc || ct_tag` slice.
    pub fn open_concat(
        policy: SecurityPolicy,
        suite: HpkeSuite,
        recipient_secret: &AgileSecretKey,
        combined: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let (enc, ct_tag) = Self::split_concat(suite, combined)?;
        Self::open(policy, suite, recipient_secret, enc, info, aad, ct_tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok().unwrap_or(0))
            .collect()
    }

    #[test]
    fn rfc5869_hkdf_sha256_appendix_a_test_cases() {
        // Test Case 1 (Basic test case with SHA-256, L = 42)
        let ikm = decode_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let prk_key = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = extract_prk(Some(&prk_key), &[&ikm]);
        assert_eq!(
            prk.expose_secret().as_slice(),
            decode_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
                .as_slice()
        );
        let okm = hkdf_sha256_expand::<42>(prk.expose_secret(), &[&info])
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            okm.expose_secret().as_slice(),
            decode_hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
            .as_slice()
        );

        // Test Case 3 (Zero-length salt and info, L = 42)
        let prk3 = extract_prk(None, &[&ikm]);
        assert_eq!(
            prk3.expose_secret().as_slice(),
            decode_hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
                .as_slice()
        );
        let okm3 = hkdf_sha256_expand::<42>(prk3.expose_secret(), &[b""])
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            okm3.expose_secret().as_slice(),
            decode_hex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
            )
            .as_slice()
        );
    }

    #[test]
    fn hpke_suite_ids_match_iana_registry() {
        assert_eq!(
            HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM.suite_id(),
            [b'H', b'P', b'K', b'E', 0x00, 0x41, 0x00, 0x01, 0x00, 0x02]
        );
        assert_eq!(
            HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM.suite_id(),
            [b'H', b'P', b'K', b'E', 0x64, 0x7A, 0x00, 0x01, 0x00, 0x02]
        );
        assert_eq!(HpkeKem::MlKem768.enc_len(), 1088);
        assert_eq!(HpkeKem::MlKem768X25519.enc_len(), 1120);
        assert_eq!(
            HpkeSuite::from_ids(0x0041, 0x0001, 0x0002),
            Ok(HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM)
        );
        assert_eq!(
            HpkeSuite::from_ids(0x647A, 0x0001, 0x0002),
            Ok(HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM)
        );
        assert_eq!(
            HpkeSuite::from_ids(0x9999, 0x0001, 0x0002),
            Err(Error::UnsupportedAlgorithm)
        );
    }
}
