//! One-shot misuse-resistant Envelope Encryption (`KEM + SHAKE256 KDF + 256-bit AEAD`).
//!
//! # Wire Format (`v1`)
//! ```text
//! +----------+---------+----------+----------+----------+--------+------------------+
//! | "QAEN"   | ver (1) | kem (2B) | aead(1B) | ctlen(2) | kem_ct | aead_ct + tag16  |
//! +----------+---------+----------+----------+----------+--------+------------------+
//! ```
//!
//! # Security Properties
//! - Every `seal` generates a fresh ephemeral KEM shared secret and derives a unique 256-bit AEAD
//!   key + 96-bit nonce via `SHAKE256("quantaegis-sdk-envelope-v1" || header || shared_secret, 44)`.
//! - The complete envelope header (`"QAEN" .. kem_ct`) is bound together with caller `aad` into
//!   AEAD Additional Authenticated Data, preventing algorithm downgrade or header tampering.
//! - All transient shared secrets and AEAD keys are zeroized immediately after use.
//! - Supports zero-downtime migration via [`Envelope::open_with_keyring`].

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use quantaegis_core::{Error, Result, Zeroize};
use quantaegis_sha3::Shake256;

use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::{AeadAlgorithm, KemAlgorithm};
use crate::policy::SecurityPolicy;

const ENVELOPE_MAGIC: &[u8; 4] = b"QAEN";
const ENVELOPE_VERSION: u8 = 0x01;
const KDF_DOMAIN: &[u8] = b"quantaegis-sdk-envelope-v1";
const FIXED_HEADER_LEN: usize = 10; // 4 (magic) + 1 (ver) + 2 (kem) + 1 (aead) + 2 (ct_len)

/// Parsed envelope header metadata (inspectable before decryption for routing / CBOM telemetry).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EnvelopeHeader {
    /// KEM algorithm used to encapsulate the envelope key.
    pub kem: KemAlgorithm,
    /// 256-bit AEAD algorithm used to encrypt the payload.
    pub aead: AeadAlgorithm,
    /// KEM ciphertext byte length.
    pub kem_ct_len: usize,
}

/// Derives `(aead_key[32], nonce[12])` bound to the full envelope header and KEM shared secret.
fn derive_aead_key_and_nonce(
    header_bytes: &[u8],
    shared_secret: &[u8; 32],
) -> ([u8; 32], [u8; 12]) {
    let mut xof = Shake256::new();
    xof.update(KDF_DOMAIN);
    xof.update(header_bytes);
    xof.update(shared_secret);
    let mut reader = xof.finalize_xof();

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    reader.squeeze(&mut key);
    reader.squeeze(&mut nonce);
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
    /// Inspects the envelope header metadata without decrypting.
    pub fn inspect(envelope: &[u8]) -> Result<EnvelopeHeader> {
        let (hdr, _header_end) = parse_header(envelope)?;
        Ok(hdr)
    }

    /// Encrypts `plaintext` for `recipient` under `policy`, binding optional `associated_data`.
    pub fn seal(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let (kem_ct, ss) = recipient.encaps(policy)?;
        let ct_len_u16 = u16::try_from(kem_ct.len()).map_err(|_| Error::InvalidCiphertext)?;

        let mut header = Vec::with_capacity(FIXED_HEADER_LEN + kem_ct.len());
        header.extend_from_slice(ENVELOPE_MAGIC);
        header.push(ENVELOPE_VERSION);
        header.extend_from_slice(&recipient.algorithm().wire_id().to_be_bytes());
        header.push(aead.wire_id());
        header.extend_from_slice(&ct_len_u16.to_be_bytes());
        header.extend_from_slice(&kem_ct);

        let (mut key, mut nonce) = derive_aead_key_and_nonce(&header, ss.expose_secret());
        let bound_aad = build_bound_aad(&header, associated_data);
        let payload = Payload {
            msg: plaintext,
            aad: &bound_aad,
        };

        let aead_ct = match aead {
            AeadAlgorithm::Aes256Gcm => {
                let cipher =
                    Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidCiphertext)?;
                let aes_nonce = AesNonce::from(nonce);
                cipher
                    .encrypt(&aes_nonce, payload)
                    .map_err(|_| Error::InvalidCiphertext)?
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher =
                    ChaCha20Poly1305::new_from_slice(&key).map_err(|_| Error::InvalidCiphertext)?;
                let chacha_nonce = ChaChaNonce::from(nonce);
                cipher
                    .encrypt(&chacha_nonce, payload)
                    .map_err(|_| Error::InvalidCiphertext)?
            }
        };

        key.zeroize();
        nonce.zeroize();

        let mut out = header;
        out.extend_from_slice(&aead_ct);
        Ok(out)
    }

    /// Decrypts an `envelope` with `recipient_secret`, enforcing `policy` and verifying `aad`.
    pub fn open(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let (hdr, header_end) = parse_header(envelope)?;
        policy.validate_kem(hdr.kem)?;
        if recipient_secret.algorithm() != hdr.kem {
            return Err(Error::InvalidDecapsulationKey);
        }

        let header_bytes = &envelope[..header_end];
        let kem_ct = &envelope[FIXED_HEADER_LEN..header_end];
        let aead_ct = &envelope[header_end..];

        let ss = recipient_secret.decaps(policy, kem_ct)?;
        let (mut key, mut nonce) = derive_aead_key_and_nonce(header_bytes, ss.expose_secret());
        let bound_aad = build_bound_aad(header_bytes, aad);
        let payload = Payload {
            msg: aead_ct,
            aad: &bound_aad,
        };

        let plaintext_res = match hdr.aead {
            AeadAlgorithm::Aes256Gcm => {
                let cipher =
                    Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidCiphertext)?;
                let aes_nonce = AesNonce::from(nonce);
                cipher
                    .decrypt(&aes_nonce, payload)
                    .map_err(|_| Error::InvalidCiphertext)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher =
                    ChaCha20Poly1305::new_from_slice(&key).map_err(|_| Error::InvalidCiphertext)?;
                let chacha_nonce = ChaChaNonce::from(nonce);
                cipher
                    .decrypt(&chacha_nonce, payload)
                    .map_err(|_| Error::InvalidCiphertext)
            }
        };

        key.zeroize();
        nonce.zeroize();

        plaintext_res
    }

    /// Attempts decryption across a keyring of active/previous keys for zero-downtime key rotation
    /// and algorithm migration (e.g., transitioning from `ML-KEM-768` to `X-Wing` or `ML-KEM-1024`).
    pub fn open_with_keyring(
        policy: SecurityPolicy,
        keyring: &[&AgileSecretKey],
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let (hdr, _header_end) = parse_header(envelope)?;
        policy.validate_kem(hdr.kem)?;

        for key in keyring {
            if key.algorithm() == hdr.kem
                && let Ok(pt) = Self::open(policy, key, envelope, aad)
            {
                return Ok(pt);
            }
        }
        Err(Error::InvalidCiphertext)
    }
}

fn parse_header(envelope: &[u8]) -> Result<(EnvelopeHeader, usize)> {
    if envelope.len() < FIXED_HEADER_LEN + 16 {
        return Err(Error::InvalidCiphertext);
    }
    if &envelope[0..4] != ENVELOPE_MAGIC || envelope[4] != ENVELOPE_VERSION {
        return Err(Error::InvalidCiphertext);
    }
    let kem = KemAlgorithm::from_wire_id(u16::from_be_bytes([envelope[5], envelope[6]]))?;
    let aead = AeadAlgorithm::from_wire_id(envelope[7])?;
    let kem_ct_len = usize::from(u16::from_be_bytes([envelope[8], envelope[9]]));
    let header_end = FIXED_HEADER_LEN
        .checked_add(kem_ct_len)
        .ok_or(Error::InvalidCiphertext)?;
    if envelope.len() < header_end + 16 {
        return Err(Error::InvalidCiphertext);
    }
    Ok((
        EnvelopeHeader {
            kem,
            aead,
            kem_ct_len,
        },
        header_end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agility::AgileKeyPair;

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
                assert_eq!(hdr.kem, kem);
                assert_eq!(hdr.aead, aead);

                let pt = Envelope::open(policy, &kp.secret, &ct, aad)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(pt, msg);

                // Wrong AAD must fail authentication
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &ct, b"wrong-aad"),
                    Err(Error::InvalidCiphertext)
                );

                // Tampering with ciphertext body or KEM ciphertext must fail
                let mut tampered = ct.clone();
                let last = tampered.len() - 1;
                tampered[last] ^= 0x01;
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &tampered, aad),
                    Err(Error::InvalidCiphertext)
                );

                let mut tampered_kem = ct;
                tampered_kem[FIXED_HEADER_LEN] ^= 0x01;
                assert_eq!(
                    Envelope::open(policy, &kp.secret, &tampered_kem, aad),
                    Err(Error::InvalidCiphertext)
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
    }
}
