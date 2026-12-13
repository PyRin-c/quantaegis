//! One-shot envelope encryption (`KEM + SHAKE256 KDF + 256-bit AEAD`).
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

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::{CryptoRng, Error, Result, SecretBytes};
use quantaegis_sha3::Shake256;

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::{AeadAlgorithm, KemAlgorithm};
use crate::keyring::DEFAULT_MAX_KEYRING_ATTEMPTS;
use crate::policy::SecurityPolicy;

const ENVELOPE_MAGIC: &[u8; 4] = b"QAEN";
const ENVELOPE_VERSION: u8 = 0x01;
const KDF_DOMAIN: &[u8] = b"quantaegis-sdk-envelope-v1";
const FIXED_HEADER_LEN: usize = 10; // 4 (magic) + 1 (ver) + 2 (kem) + 1 (aead) + 2 (ct_len)

/// Parsed envelope header metadata (inspectable before decryption for routing / CBOM telemetry).
///
/// The fields are unauthenticated until [`Envelope::open`] (or a keyring open) succeeds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EnvelopeHeader {
    version: u8,
    kem: KemAlgorithm,
    aead: AeadAlgorithm,
    kem_ct_len: usize,
}

impl EnvelopeHeader {
    /// Envelope wire format version (currently `1`).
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
    /// Inspects the envelope header metadata without decrypting.
    pub fn inspect(envelope: &[u8]) -> Result<EnvelopeHeader> {
        let (hdr, _header_end) = parse_header(envelope)?;
        Ok(hdr)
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
        let (kem_ct, ss) = recipient.encaps_with_rng(policy, rng)?;
        let ct_len_u16 = u16::try_from(kem_ct.len()).map_err(|_| Error::EncryptionFailed)?;

        let mut header = Vec::with_capacity(FIXED_HEADER_LEN + kem_ct.len());
        header.extend_from_slice(ENVELOPE_MAGIC);
        header.push(ENVELOPE_VERSION);
        header.extend_from_slice(&recipient.algorithm().wire_id().to_be_bytes());
        header.push(aead.wire_id());
        header.extend_from_slice(&ct_len_u16.to_be_bytes());
        header.extend_from_slice(&kem_ct);

        let bound_aad = build_bound_aad(&header, associated_data);
        let (key, nonce) = derive_aead_key_and_nonce(&header, ss.expose_secret());
        drop(ss);
        let payload = Payload {
            msg: plaintext,
            aad: &bound_aad,
        };

        let aead_ct = match aead {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(key.expose_secret().into());
                cipher
                    .encrypt(nonce.expose_secret().into(), payload)
                    .map_err(|_| Error::EncryptionFailed)?
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(key.expose_secret().into());
                cipher
                    .encrypt(nonce.expose_secret().into(), payload)
                    .map_err(|_| Error::EncryptionFailed)?
            }
        };

        drop((key, nonce));

        let mut out = header;
        out.extend_from_slice(&aead_ct);
        Ok(out)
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

    /// Decrypts an `envelope` with `recipient_secret`, enforcing `policy` and verifying `aad`.
    ///
    /// Validation order:
    /// 1. Parse the envelope header (`InvalidCiphertext`, `UnsupportedVersion`, or
    ///    `UnsupportedAlgorithm`).
    /// 2. Validate the envelope KEM algorithm against `policy` (`PolicyViolation`).
    /// 3. Validate `recipient_secret`'s algorithm against `policy` (`PolicyViolation`).
    /// 4. Check algorithm match (`InvalidDecapsulationKey`).
    /// 5. Validate KEM ciphertext length (`InvalidLength`) and perform KEM decapsulation + AEAD
    ///    authentication (`AuthenticationFailed`).
    pub fn open(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let (hdr, header_end) = parse_header(envelope)?;
        policy.validate_kem(hdr.kem)?;
        policy.validate_kem(recipient_secret.algorithm())?;
        if recipient_secret.algorithm() != hdr.kem {
            return Err(Error::InvalidDecapsulationKey);
        }

        let header_bytes = &envelope[..header_end];
        let kem_ct = &envelope[FIXED_HEADER_LEN..header_end];
        let aead_ct = &envelope[header_end..];
        let bound_aad = build_bound_aad(header_bytes, aad);

        decrypt_with_key(
            policy,
            recipient_secret,
            hdr.aead,
            header_bytes,
            kem_ct,
            aead_ct,
            &bound_aad,
        )
    }

    /// Attempts decryption across a keyring of active/previous keys for zero-downtime key rotation
    /// and algorithm migration (e.g., transitioning from `ML-KEM-768` to `X-Wing` or `ML-KEM-1024`).
    ///
    /// Parses the envelope header and builds the bound AAD once, filters to keys matching the
    /// envelope's KEM algorithm, and tries at most [`DEFAULT_MAX_KEYRING_ATTEMPTS`] matching keys.
    /// For indexed multi-algorithm storage, unknown-frame tolerance, and configurable attempt
    /// budgets, use [`crate::KemKeyring`].
    pub fn open_with_keyring(
        policy: SecurityPolicy,
        keyring: &[&AgileSecretKey],
        envelope: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let (hdr, header_end) = parse_header(envelope)?;
        policy.validate_kem(hdr.kem)?;

        let expected_ct_len = hdr.kem.ciphertext_len();
        if hdr.kem_ct_len != expected_ct_len {
            return Err(Error::InvalidLength {
                expected: expected_ct_len,
                actual: hdr.kem_ct_len,
            });
        }

        let header_bytes = &envelope[..header_end];
        let kem_ct = &envelope[FIXED_HEADER_LEN..header_end];
        let aead_ct = &envelope[header_end..];
        let bound_aad = build_bound_aad(header_bytes, aad);

        let mut attempts = 0usize;
        for key in keyring {
            if key.algorithm() != hdr.kem {
                continue;
            }
            if attempts >= DEFAULT_MAX_KEYRING_ATTEMPTS {
                break;
            }
            attempts += 1;
            if let Ok(pt) = decrypt_with_key(
                policy,
                key,
                hdr.aead,
                header_bytes,
                kem_ct,
                aead_ct,
                &bound_aad,
            ) {
                return Ok(pt);
            }
        }
        Err(Error::AuthenticationFailed)
    }
}

pub(crate) fn decrypt_with_key(
    policy: SecurityPolicy,
    recipient_secret: &AgileSecretKey,
    aead: AeadAlgorithm,
    header_bytes: &[u8],
    kem_ct: &[u8],
    aead_ct: &[u8],
    bound_aad: &[u8],
) -> Result<Vec<u8>> {
    let ss = recipient_secret.decaps(policy, kem_ct)?;
    let (key, nonce) = derive_aead_key_and_nonce(header_bytes, ss.expose_secret());
    drop(ss);
    let payload = Payload {
        msg: aead_ct,
        aad: bound_aad,
    };

    match aead {
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.expose_secret().into());
            cipher.decrypt(nonce.expose_secret().into(), payload)
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new(key.expose_secret().into());
            cipher.decrypt(nonce.expose_secret().into(), payload)
        }
    }
    .map_err(|_| Error::AuthenticationFailed)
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
        },
        header_end,
    ))
}

pub(crate) fn build_bound_aad_pub(header_bytes: &[u8], caller_aad: &[u8]) -> Vec<u8> {
    build_bound_aad(header_bytes, caller_aad)
}

pub(crate) const fn fixed_header_len() -> usize {
    FIXED_HEADER_LEN
}

#[cfg(all(test, feature = "os-rng"))]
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
                bad_ver[4] = 0x02;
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
