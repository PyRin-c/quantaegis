//! **RFC 9881** standard ASN.1 DER and PEM codecs for ML-DSA-44, ML-DSA-65, and ML-DSA-87
//! `SubjectPublicKeyInfo` (SPKI) and `PKCS#8` (`OneAsymmetricKey` / `PrivateKeyInfo`).
//!
//! # Official NIST CSOR OIDs (RFC 9881)
//! - `ML-DSA-44`: `2.16.840.1.101.3.4.3.17` (`06 09 60 86 48 01 65 03 04 03 11`)
//! - `ML-DSA-65`: `2.16.840.1.101.3.4.3.18` (`06 09 60 86 48 01 65 03 04 03 12`)
//! - `ML-DSA-87`: `2.16.840.1.101.3.4.3.19` (`06 09 60 86 48 01 65 03 04 03 13`)
//!
//! Per RFC 9881:
//! - `AlgorithmIdentifier.parameters` MUST be absent (no `NULL`).
//! - `PKCS#8` private keys support all three ASN.1 `CHOICE` representations:
//!   - `seed` (`[0] IMPLICIT OCTET STRING`, tag `0x80`, 32-byte `xi`, RFC 9881 recommended)
//!   - `expandedKey` (`OCTET STRING`, tag `0x04`, 2560 / 4032 / 4896 bytes)
//!   - `both` (`SEQUENCE { OCTET STRING (32), OCTET STRING (expanded) }`, tag `0x30`) —
//!     validated by recomputing `KeyGen_internal(seed)` and checking byte-for-byte equality
//!     in constant time.
//! - `PKCS#8` decoding strictly enforces RFC 5958 `OneAsymmetricKey`: `version` 0 MUST omit
//!   `[1] publicKey`, and `version` 1 MUST include `[1] publicKey`. For `seed` and `both` it must
//!   equal the key derived from the seed. For `expandedKey` it must match the `rho` and `tr`
//!   stored in the private key (an expanded key carries no seed to re-derive `t1` from).
//!   Well-formed `[0] attributes` are accepted and ignored. Encoders emit `version` 0 without a
//!   public key.
//! - Secret intermediates are held in zeroize-on-drop buffers, and private-key PEM uses
//!   constant-time base64.

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, SecretBytes};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};

use crate::algorithm::SignatureAlgorithm;
use crate::codec::SecretVec;
use crate::codec::pkcs8::{self, der_tlv_len, push_der_header};
use crate::policy::SecurityPolicy;
use crate::rfc9935::{
    TAG_BIT_STRING, TAG_CONTEXT_0_PRIMITIVE, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, decode_pem,
    encode_der_tlv, encode_pem, parse_der_tlv,
};
use crate::signature_agility::{AgileSigningKey, AgileVerifyingKey};

/// DER-encoded OID `2.16.840.1.101.3.4.3.17` (ML-DSA-44) without outer tag/length.
const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
/// DER-encoded OID `2.16.840.1.101.3.4.3.18` (ML-DSA-65) without outer tag/length.
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// DER-encoded OID `2.16.840.1.101.3.4.3.19` (ML-DSA-87) without outer tag/length.
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

const fn oid_bytes_for(alg: SignatureAlgorithm) -> Result<&'static [u8]> {
    match alg {
        SignatureAlgorithm::MlDsa44 => Ok(OID_ML_DSA_44),
        SignatureAlgorithm::MlDsa65 => Ok(OID_ML_DSA_65),
        SignatureAlgorithm::MlDsa87 => Ok(OID_ML_DSA_87),
        _ => Err(Error::InvalidVerifyingKey),
    }
}

fn alg_from_oid_bytes(oid: &[u8]) -> Result<SignatureAlgorithm> {
    if oid == OID_ML_DSA_44 {
        Ok(SignatureAlgorithm::MlDsa44)
    } else if oid == OID_ML_DSA_65 {
        Ok(SignatureAlgorithm::MlDsa65)
    } else if oid == OID_ML_DSA_87 {
        Ok(SignatureAlgorithm::MlDsa87)
    } else {
        Err(Error::InvalidVerifyingKey)
    }
}

/// Encodes an ML-DSA verifying key into RFC 9881 **SPKI DER** (`SubjectPublicKeyInfo`).
pub fn encode_spki_der(vk: &AgileVerifyingKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(vk.algorithm())?;
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid)?)?;

    let raw = vk.raw_bytes();
    let mut bit_string_val = Vec::with_capacity(1 + raw.len());
    bit_string_val.push(0x00); // 0 unused bits
    bit_string_val.extend_from_slice(raw);
    let bit_string = encode_der_tlv(TAG_BIT_STRING, &bit_string_val)?;

    let mut spki_body = Vec::with_capacity(alg_id.len() + bit_string.len());
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&bit_string);
    encode_der_tlv(TAG_SEQUENCE, &spki_body)
}

/// Decodes an RFC 9881 **SPKI DER** verifying key while enforcing `policy`.
pub fn decode_spki_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgileVerifyingKey> {
    let (seq_tag, spki_body, trailing) =
        parse_der_tlv(der).map_err(|_| Error::InvalidVerifyingKey)?;
    if seq_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return Err(Error::InvalidVerifyingKey);
    }

    let (alg_tag, alg_body, rest) =
        parse_der_tlv(spki_body).map_err(|_| Error::InvalidVerifyingKey)?;
    if alg_tag != TAG_SEQUENCE {
        return Err(Error::InvalidVerifyingKey);
    }
    // RFC 9881: AlgorithmIdentifier.parameters MUST be absent.
    let (oid_tag, oid_val, alg_extra) =
        parse_der_tlv(alg_body).map_err(|_| Error::InvalidVerifyingKey)?;
    if oid_tag != TAG_OID || !alg_extra.is_empty() {
        return Err(Error::InvalidVerifyingKey);
    }
    let alg = alg_from_oid_bytes(oid_val)?;

    let (bs_tag, bs_val, rest2) = parse_der_tlv(rest).map_err(|_| Error::InvalidVerifyingKey)?;
    if bs_tag != TAG_BIT_STRING || !rest2.is_empty() || bs_val.is_empty() || bs_val[0] != 0x00 {
        return Err(Error::InvalidVerifyingKey);
    }

    AgileVerifyingKey::from_raw(policy, alg, &bs_val[1..])
}

/// Encodes an ML-DSA 32-byte seed `xi` into RFC 9881 **PKCS#8 DER** (`seed` CHOICE tag `0x80`).
///
/// The seed is written directly into the returned buffer (no intermediate copies).
pub fn encode_pkcs8_seed_der(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(alg).map_err(|_| Error::InvalidSigningKey)?;
    pkcs8::encode_v1(
        oid,
        der_tlv_len(seed.len())?,
        Error::InvalidSigningKey,
        |out| {
            push_der_header(out, TAG_CONTEXT_0_PRIMITIVE, seed.len())?;
            out.extend_from_slice(seed);
            Ok(())
        },
    )
}

/// Encodes an expanded ML-DSA signing key into RFC 9881 **PKCS#8 DER** (`expandedKey` tag `0x04`).
///
/// The key is written directly into the returned buffer (no intermediate copies).
pub fn encode_pkcs8_expanded_der(sk: &AgileSigningKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(sk.algorithm()).map_err(|_| Error::InvalidSigningKey)?;
    let expanded = sk.expose_raw_bytes();
    pkcs8::encode_v1(
        oid,
        der_tlv_len(expanded.len())?,
        Error::InvalidSigningKey,
        |out| {
            push_der_header(out, TAG_OCTET_STRING, expanded.len())?;
            out.extend_from_slice(expanded);
            Ok(())
        },
    )
}

/// Encodes both the 32-byte seed `xi` and expanded key into RFC 9881 **PKCS#8 DER** (`both` tag `0x30`).
///
/// The seed and the freshly expanded key (borrowed from the typed key, which is wiped on drop)
/// are written directly into the returned buffer (no intermediate copies).
pub fn encode_pkcs8_both_der(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(alg).map_err(|_| Error::InvalidSigningKey)?;
    with_keypair_from_seed(alg, seed, |_, expanded| {
        let both_len = der_tlv_len(seed.len())? + der_tlv_len(expanded.len())?;
        pkcs8::encode_v1(
            oid,
            der_tlv_len(both_len)?,
            Error::InvalidSigningKey,
            |out| {
                push_der_header(out, TAG_SEQUENCE, both_len)?;
                push_der_header(out, TAG_OCTET_STRING, seed.len())?;
                out.extend_from_slice(seed);
                push_der_header(out, TAG_OCTET_STRING, expanded.len())?;
                out.extend_from_slice(expanded);
                Ok(())
            },
        )
    })
}

/// Runs `f(verifying_key, expanded_signing_key)` on FIPS 204 `ML-DSA.KeyGen_internal(seed)`.
///
/// `f` borrows the typed keys in place, so the expanded signing key is never copied into an
/// intermediate buffer. The typed signing key is wiped when it is dropped.
fn with_keypair_from_seed<T>(
    alg: SignatureAlgorithm,
    seed: &[u8; 32],
    f: impl FnOnce(&[u8], &[u8]) -> Result<T>,
) -> Result<T> {
    match alg {
        SignatureAlgorithm::MlDsa44 => {
            let (vk, sk) = MlDsa44::from_seed(seed);
            f(vk.as_bytes(), sk.expose_bytes())
        }
        SignatureAlgorithm::MlDsa65 => {
            let (vk, sk) = MlDsa65::from_seed(seed);
            f(vk.as_bytes(), sk.expose_bytes())
        }
        SignatureAlgorithm::MlDsa87 => {
            let (vk, sk) = MlDsa87::from_seed(seed);
            f(vk.as_bytes(), sk.expose_bytes())
        }
        _ => Err(Error::InvalidSigningKey),
    }
}

/// Byte range of `tr = SHAKE256(pk, 64)` inside an expanded ML-DSA signing key
/// (FIPS 204 Algorithm 24: `sk = rho (32) || K (32) || tr (64) || s1 || s2 || t0`).
const SK_TR_RANGE: core::ops::Range<usize> = 64..128;

/// Byte range of the public seed `rho` at the start of both an expanded ML-DSA signing key and a
/// verifying key (FIPS 204 Algorithm 22: `pk = rho (32) || t1`).
const RHO_RANGE: core::ops::Range<usize> = 0..32;

/// Checks an RFC 5958 `publicKey` against a verifying key derived from the seed.
fn check_derived_public_key(derived: &[u8], public_key: Option<&[u8]>) -> Result<()> {
    match public_key {
        Some(pk) if !ct_eq_slice(derived, pk).into_bool() => Err(Error::InvalidSigningKey),
        _ => Ok(()),
    }
}

/// Checks an RFC 5958 `publicKey` against an `expandedKey`-only signing key, which has no seed
/// to re-derive the verifying key from.
///
/// It compares `tr = SHAKE256(public_key, 64)` with the `tr` that FIPS 204 stores in the expanded
/// key, and the `rho` of both. By SHAKE256 collision resistance this binds `public_key` to the
/// key's `tr`.
///
/// This does **not** prove that `s1`, `s2` and `t0` belong to `public_key`: recomputing `t1`
/// from them would need a public key-derivation API in `quantaegis-ml-dsa`. The same limit
/// applies to an `expandedKey` imported without a `publicKey`, whose internal consistency is
/// not checked either. Only the `seed` and `both` forms are fully re-derived.
fn check_expanded_public_key(
    alg: SignatureAlgorithm,
    sk: &AgileSigningKey,
    public_key: Option<&[u8]>,
) -> Result<()> {
    let Some(public_key) = public_key else {
        return Ok(());
    };
    let tr = match alg {
        SignatureAlgorithm::MlDsa44 => ml_dsa_44::VerifyingKey::from_bytes(public_key)
            .map_err(|_| Error::InvalidSigningKey)?
            .tr(),
        SignatureAlgorithm::MlDsa65 => ml_dsa_65::VerifyingKey::from_bytes(public_key)
            .map_err(|_| Error::InvalidSigningKey)?
            .tr(),
        SignatureAlgorithm::MlDsa87 => ml_dsa_87::VerifyingKey::from_bytes(public_key)
            .map_err(|_| Error::InvalidSigningKey)?
            .tr(),
        _ => return Err(Error::InvalidSigningKey),
    };
    let raw = sk.expose_raw_bytes();
    let stored_tr = raw.get(SK_TR_RANGE).ok_or(Error::InvalidSigningKey)?;
    let stored_rho = raw.get(RHO_RANGE).ok_or(Error::InvalidSigningKey)?;
    let public_rho = public_key.get(RHO_RANGE).ok_or(Error::InvalidSigningKey)?;
    if (ct_eq_slice(&tr, stored_tr) & ct_eq_slice(public_rho, stored_rho)).into_bool() {
        Ok(())
    } else {
        Err(Error::InvalidSigningKey)
    }
}

/// Decodes an RFC 9881 **PKCS#8 DER** private key supporting `seed` (`0x80`), `expandedKey`
/// (`0x04`), and `both` (`0x30`, with mandatory constant-time seed consistency check).
///
/// Strictly enforces RFC 5958 `OneAsymmetricKey`: `version` 0 MUST omit `[1] publicKey`, and
/// `version` 1 MUST include `[1] publicKey`, which must belong to the private key; otherwise the
/// key is rejected. For `seed` and `both` it must equal the verifying key derived from the seed.
/// For `expandedKey` its hash must equal the stored `tr` and its `rho` the stored `rho`; the
/// secret vectors of an `expandedKey` are not checked against it. Well-formed `[0] attributes`
/// are accepted and ignored. See `crate::codec::pkcs8::parse` for the exact rules.
pub fn decode_pkcs8_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgileSigningKey> {
    let key = pkcs8::parse(der, Error::InvalidSigningKey)?;
    let alg = alg_from_oid_bytes(key.algorithm_oid).map_err(|_| Error::InvalidSigningKey)?;
    policy.validate_signature(alg)?;

    let (choice_tag, choice_val, choice_extra) =
        parse_der_tlv(key.private_key).map_err(|_| Error::InvalidSigningKey)?;
    if !choice_extra.is_empty() {
        return Err(Error::InvalidSigningKey);
    }

    match choice_tag {
        TAG_CONTEXT_0_PRIMITIVE => {
            if choice_val.len() != 32 {
                return Err(Error::InvalidSigningKey);
            }
            // Wiped on drop, including on early return.
            let mut seed = SecretBytes::new([0u8; 32]);
            seed.expose_secret_mut().copy_from_slice(choice_val);
            with_keypair_from_seed(alg, seed.expose_secret(), |vk, expanded| {
                check_derived_public_key(vk, key.public_key)?;
                AgileSigningKey::from_raw(policy, alg, expanded)
            })
        }
        TAG_OCTET_STRING => {
            let sk = AgileSigningKey::from_raw(policy, alg, choice_val)?;
            check_expanded_public_key(alg, &sk, key.public_key)?;
            Ok(sk)
        }
        TAG_SEQUENCE => {
            let (s_tag, s_val, rest_both) =
                parse_der_tlv(choice_val).map_err(|_| Error::InvalidSigningKey)?;
            let (e_tag, e_val, extra_both) =
                parse_der_tlv(rest_both).map_err(|_| Error::InvalidSigningKey)?;
            if s_tag != TAG_OCTET_STRING
                || e_tag != TAG_OCTET_STRING
                || !extra_both.is_empty()
                || s_val.len() != 32
            {
                return Err(Error::InvalidSigningKey);
            }
            let mut seed = SecretBytes::new([0u8; 32]);
            seed.expose_secret_mut().copy_from_slice(s_val);
            with_keypair_from_seed(alg, seed.expose_secret(), |vk, recomputed| {
                if !ct_eq_slice(recomputed, e_val).into_bool() {
                    return Err(Error::InvalidSigningKey);
                }
                check_derived_public_key(vk, key.public_key)?;
                AgileSigningKey::from_raw(policy, alg, recomputed)
            })
        }
        _ => Err(Error::InvalidSigningKey),
    }
}

/// Encodes an ML-DSA verifying key into RFC 9881 **PEM** (`-----BEGIN PUBLIC KEY-----`).
pub fn encode_spki_pem(vk: &AgileVerifyingKey) -> Result<String> {
    let der = encode_spki_der(vk)?;
    encode_pem("PUBLIC KEY", &der).map_err(|_| Error::InvalidVerifyingKey)
}

/// Decodes an RFC 9881 **PEM** verifying key (`-----BEGIN PUBLIC KEY-----`).
pub fn decode_spki_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileVerifyingKey> {
    let der = decode_pem("PUBLIC KEY", pem).map_err(|_| Error::InvalidVerifyingKey)?;
    decode_spki_der(policy, &der)
}

/// Encodes an ML-DSA 32-byte seed into RFC 9881 **PEM** (`-----BEGIN PRIVATE KEY-----`).
pub fn encode_pkcs8_seed_pem(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<String> {
    // The intermediate DER is wiped on drop, on both the success and the error path.
    let der = SecretVec::from_vec(encode_pkcs8_seed_der(alg, seed)?);
    encode_pem("PRIVATE KEY", &der).map_err(|_| Error::InvalidSigningKey)
}

/// Decodes an RFC 9881 **PEM** private key (`-----BEGIN PRIVATE KEY-----`).
pub fn decode_pkcs8_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileSigningKey> {
    // The decoded DER is a `SecretVec`, wiped on drop on every path.
    let der = decode_pem("PRIVATE KEY", pem).map_err(|_| Error::InvalidSigningKey)?;
    decode_pkcs8_der(policy, &der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_agility::AgileSigningKeyPair;

    #[test]
    fn rfc9881_spki_and_pkcs8_all_three_choices_roundtrip() {
        let policy = SecurityPolicy::Permissive;
        let seed = [0x5Au8; 32];

        for alg in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let kp = AgileSigningKeyPair::from_seed(policy, alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());

            // SPKI DER & PEM
            let spki_pem = encode_spki_pem(&kp.verifying)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
            let decoded_vk = decode_spki_pem(policy, &spki_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_vk, kp.verifying);

            // PKCS#8 seed [0] PEM
            let seed_pem = encode_pkcs8_seed_pem(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(seed_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            let from_seed_sk = decode_pkcs8_pem(policy, &seed_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(
                from_seed_sk.expose_raw_bytes(),
                kp.signing.expose_raw_bytes()
            );

            // PKCS#8 expandedKey DER
            let exp_der = encode_pkcs8_expanded_der(&kp.signing)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let from_exp_sk = decode_pkcs8_der(policy, &exp_der)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(
                from_exp_sk.expose_raw_bytes(),
                kp.signing.expose_raw_bytes()
            );

            // PKCS#8 both SEQUENCE DER + consistency check
            let mut both_der = encode_pkcs8_both_der(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let from_both_sk = decode_pkcs8_der(policy, &both_der)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(
                from_both_sk.expose_raw_bytes(),
                kp.signing.expose_raw_bytes()
            );

            // Tampering the last byte of expandedKey inside `both` MUST fail consistency check!
            let last = both_der.len() - 1;
            both_der[last] ^= 0x01;
            assert_eq!(
                decode_pkcs8_der(policy, &both_der).err(),
                Some(Error::InvalidSigningKey)
            );
        }

        // CRYPTREC Category 3+ rejects ML-DSA-44 SPKI PEM
        let kp44 = AgileSigningKeyPair::from_seed(
            SecurityPolicy::Permissive,
            SignatureAlgorithm::MlDsa44,
            &seed,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let pem44 = encode_spki_pem(&kp44.verifying)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            decode_spki_pem(SecurityPolicy::CryptrecCategory3Plus, &pem44),
            Err(Error::PolicyViolation)
        );
    }

    #[test]
    fn rfc9881_pkcs8_v1_and_v2_with_public_key_import_same_key() {
        use crate::codec::pkcs8::test_util::{public_key_field, rebuild, v2_with_public_key};

        let policy = SecurityPolicy::Permissive;
        let seed = [0x5Au8; 32];
        let other_seed = [0x5Bu8; 32];
        let decode_raw = |der: &[u8]| {
            decode_pkcs8_der(policy, der)
                .map(|sk| sk.expose_raw_bytes().to_vec())
                .ok()
        };

        for alg in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let kp = AgileSigningKeyPair::from_seed(policy, alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let other = AgileSigningKeyPair::from_seed(policy, alg, &other_seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let pk = kp.verifying.raw_bytes();
            let other_pk = other.verifying.raw_bytes();
            let expected = kp.signing.expose_raw_bytes();

            let seed_v1 = encode_pkcs8_seed_der(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let exp_v1 = encode_pkcs8_expanded_der(&kp.signing)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let both_v1 = encode_pkcs8_both_der(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());

            for v1 in [&seed_v1, &exp_v1, &both_v1] {
                // v1 (no publicKey) and v2 + publicKey: same private key.
                let v2 = v2_with_public_key(v1, pk);
                for der in [v1.clone(), v2.clone()] {
                    assert_eq!(decode_raw(&der).as_deref(), Some(expected));
                }
                // PEM of the v2 encoding.
                let pem = encode_pem("PRIVATE KEY", &v2)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                let from_pem = decode_pkcs8_pem(policy, &pem)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(from_pem.expose_raw_bytes(), expected);

                // Rejections (including strict RFC 5958 v2 without publicKey).
                let mut flipped = pk.to_vec();
                let last = flipped.len() - 1;
                flipped[last] ^= 0x01;
                for der in [
                    v2_with_public_key(v1, other_pk),
                    v2_with_public_key(v1, &flipped),
                    v2_with_public_key(v1, &pk[..pk.len() - 1]),
                    rebuild(v1, &[0x00], &public_key_field(pk)),
                    rebuild(v1, &[0x01], &[]),
                    rebuild(v1, &[0x02], &[]),
                    rebuild(v1, &[0x02], &public_key_field(pk)),
                ] {
                    assert_eq!(
                        decode_pkcs8_der(policy, &der).err(),
                        Some(Error::InvalidSigningKey)
                    );
                }
                let bad_pem = encode_pem("PRIVATE KEY", &v2_with_public_key(v1, other_pk))
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(
                    decode_pkcs8_pem(policy, &bad_pem).err(),
                    Some(Error::InvalidSigningKey)
                );
            }

            // `expandedKey` + `publicKey`: a key whose `tr` was replaced by another key's `tr` is
            // rejected together with that other public key, because its `rho` differs. So is the
            // honest pair once the private key's `rho` is damaged.
            let mut spliced = expected.to_vec();
            spliced[SK_TR_RANGE].copy_from_slice(&other.signing.expose_raw_bytes()[SK_TR_RANGE]);
            let mut bad_rho = expected.to_vec();
            bad_rho[5] ^= 0x01;
            for (raw, with_pk) in [(&spliced, other_pk), (&bad_rho, pk)] {
                let sk = AgileSigningKey::from_raw(policy, alg, raw)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                let der = encode_pkcs8_expanded_der(&sk)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(
                    decode_pkcs8_der(policy, &v2_with_public_key(&der, with_pk)).err(),
                    Some(Error::InvalidSigningKey)
                );
            }

            // PEM of the encoder output still round-trips.
            let seed_pem = encode_pkcs8_seed_pem(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let from_seed_pem = decode_pkcs8_pem(policy, &seed_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(from_seed_pem.expose_raw_bytes(), expected);
        }
    }
}
