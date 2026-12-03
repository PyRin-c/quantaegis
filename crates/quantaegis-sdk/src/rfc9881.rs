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

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, Zeroize};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

use crate::algorithm::SignatureAlgorithm;
use crate::policy::SecurityPolicy;
use crate::rfc9935::{
    TAG_BIT_STRING, TAG_CONTEXT_0_PRIMITIVE, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    decode_pem, encode_der_tlv, encode_pem, parse_der_tlv,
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
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));

    let raw = vk.raw_bytes();
    let mut bit_string_val = Vec::with_capacity(1 + raw.len());
    bit_string_val.push(0x00); // 0 unused bits
    bit_string_val.extend_from_slice(raw);
    let bit_string = encode_der_tlv(TAG_BIT_STRING, &bit_string_val);

    let mut spki_body = Vec::with_capacity(alg_id.len() + bit_string.len());
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&bit_string);
    Ok(encode_der_tlv(TAG_SEQUENCE, &spki_body))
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
pub fn encode_pkcs8_seed_der(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(alg).map_err(|_| Error::InvalidSigningKey)?;
    let version = encode_der_tlv(TAG_INTEGER, &[0x00]);
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));
    let mut inner_seed = encode_der_tlv(TAG_CONTEXT_0_PRIMITIVE, seed);
    let private_key_octet = encode_der_tlv(TAG_OCTET_STRING, &inner_seed);
    inner_seed.zeroize();

    let mut body = Vec::with_capacity(version.len() + alg_id.len() + private_key_octet.len());
    body.extend_from_slice(&version);
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&private_key_octet);
    Ok(encode_der_tlv(TAG_SEQUENCE, &body))
}

/// Encodes an expanded ML-DSA signing key into RFC 9881 **PKCS#8 DER** (`expandedKey` tag `0x04`).
pub fn encode_pkcs8_expanded_der(sk: &AgileSigningKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(sk.algorithm()).map_err(|_| Error::InvalidSigningKey)?;
    let version = encode_der_tlv(TAG_INTEGER, &[0x00]);
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));
    let mut inner_expanded = encode_der_tlv(TAG_OCTET_STRING, sk.expose_raw_bytes());
    let private_key_octet = encode_der_tlv(TAG_OCTET_STRING, &inner_expanded);
    inner_expanded.zeroize();

    let mut body = Vec::with_capacity(version.len() + alg_id.len() + private_key_octet.len());
    body.extend_from_slice(&version);
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&private_key_octet);
    Ok(encode_der_tlv(TAG_SEQUENCE, &body))
}

/// Encodes both the 32-byte seed `xi` and expanded key into RFC 9881 **PKCS#8 DER** (`both` tag `0x30`).
pub fn encode_pkcs8_both_der(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<Vec<u8>> {
    let (_, mut expanded) = expand_seed_raw(alg, seed)?;
    let oid = oid_bytes_for(alg).map_err(|_| Error::InvalidSigningKey)?;
    let version = encode_der_tlv(TAG_INTEGER, &[0x00]);
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));

    let mut seed_tlv = encode_der_tlv(TAG_OCTET_STRING, seed);
    let mut exp_tlv = encode_der_tlv(TAG_OCTET_STRING, &expanded);
    let mut seq_body = Vec::with_capacity(seed_tlv.len() + exp_tlv.len());
    seq_body.extend_from_slice(&seed_tlv);
    seq_body.extend_from_slice(&exp_tlv);
    let mut inner_both = encode_der_tlv(TAG_SEQUENCE, &seq_body);
    let private_key_octet = encode_der_tlv(TAG_OCTET_STRING, &inner_both);

    expanded.zeroize();
    seed_tlv.zeroize();
    exp_tlv.zeroize();
    seq_body.zeroize();
    inner_both.zeroize();

    let mut body = Vec::with_capacity(version.len() + alg_id.len() + private_key_octet.len());
    body.extend_from_slice(&version);
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&private_key_octet);
    Ok(encode_der_tlv(TAG_SEQUENCE, &body))
}

fn expand_seed_raw(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
    match alg {
        SignatureAlgorithm::MlDsa44 => {
            let (vk, sk) = MlDsa44::from_seed(seed);
            Ok((vk.as_bytes().to_vec(), sk.expose_bytes().to_vec()))
        }
        SignatureAlgorithm::MlDsa65 => {
            let (vk, sk) = MlDsa65::from_seed(seed);
            Ok((vk.as_bytes().to_vec(), sk.expose_bytes().to_vec()))
        }
        SignatureAlgorithm::MlDsa87 => {
            let (vk, sk) = MlDsa87::from_seed(seed);
            Ok((vk.as_bytes().to_vec(), sk.expose_bytes().to_vec()))
        }
        _ => Err(Error::InvalidSigningKey),
    }
}

/// Decodes an RFC 9881 **PKCS#8 DER** private key supporting `seed` (`0x80`), `expandedKey`
/// (`0x04`), and `both` (`0x30`, with mandatory constant-time seed consistency check).
pub fn decode_pkcs8_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgileSigningKey> {
    let (seq_tag, pki_body, trailing) = parse_der_tlv(der).map_err(|_| Error::InvalidSigningKey)?;
    if seq_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return Err(Error::InvalidSigningKey);
    }

    let (ver_tag, ver_val, rest) = parse_der_tlv(pki_body).map_err(|_| Error::InvalidSigningKey)?;
    if ver_tag != TAG_INTEGER || (ver_val != [0x00] && ver_val != [0x01]) {
        return Err(Error::InvalidSigningKey);
    }

    let (alg_tag, alg_body, rest2) = parse_der_tlv(rest).map_err(|_| Error::InvalidSigningKey)?;
    if alg_tag != TAG_SEQUENCE {
        return Err(Error::InvalidSigningKey);
    }
    let (oid_tag, oid_val, alg_extra) =
        parse_der_tlv(alg_body).map_err(|_| Error::InvalidSigningKey)?;
    if oid_tag != TAG_OID || !alg_extra.is_empty() {
        return Err(Error::InvalidSigningKey);
    }
    let alg = alg_from_oid_bytes(oid_val).map_err(|_| Error::InvalidSigningKey)?;
    policy.validate_signature(alg)?;

    let (pk_tag, pk_octet, _optional_attrs) =
        parse_der_tlv(rest2).map_err(|_| Error::InvalidSigningKey)?;
    if pk_tag != TAG_OCTET_STRING {
        return Err(Error::InvalidSigningKey);
    }

    let (choice_tag, choice_val, choice_extra) =
        parse_der_tlv(pk_octet).map_err(|_| Error::InvalidSigningKey)?;
    if !choice_extra.is_empty() {
        return Err(Error::InvalidSigningKey);
    }

    match choice_tag {
        TAG_CONTEXT_0_PRIMITIVE => {
            let mut seed = [0u8; 32];
            if choice_val.len() != 32 {
                return Err(Error::InvalidSigningKey);
            }
            seed.copy_from_slice(choice_val);
            let (_, mut expanded) = expand_seed_raw(alg, &seed)?;
            seed.zeroize();
            let res = AgileSigningKey::from_raw(policy, alg, &expanded);
            expanded.zeroize();
            res
        }
        TAG_OCTET_STRING => AgileSigningKey::from_raw(policy, alg, choice_val),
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
            let mut seed = [0u8; 32];
            seed.copy_from_slice(s_val);
            let (_, mut recomputed) = expand_seed_raw(alg, &seed)?;
            seed.zeroize();
            let matches = ct_eq_slice(&recomputed, e_val).into_bool();
            let res = if matches {
                AgileSigningKey::from_raw(policy, alg, &recomputed)
            } else {
                Err(Error::InvalidSigningKey)
            };
            recomputed.zeroize();
            res
        }
        _ => Err(Error::InvalidSigningKey),
    }
}

/// Encodes an ML-DSA verifying key into RFC 9881 **PEM** (`-----BEGIN PUBLIC KEY-----`).
pub fn encode_spki_pem(vk: &AgileVerifyingKey) -> Result<String> {
    let der = encode_spki_der(vk)?;
    Ok(encode_pem("PUBLIC KEY", &der))
}

/// Decodes an RFC 9881 **PEM** verifying key (`-----BEGIN PUBLIC KEY-----`).
pub fn decode_spki_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileVerifyingKey> {
    let der = decode_pem("PUBLIC KEY", pem).map_err(|_| Error::InvalidVerifyingKey)?;
    decode_spki_der(policy, &der)
}

/// Encodes an ML-DSA 32-byte seed into RFC 9881 **PEM** (`-----BEGIN PRIVATE KEY-----`).
pub fn encode_pkcs8_seed_pem(alg: SignatureAlgorithm, seed: &[u8; 32]) -> Result<String> {
    let mut der = encode_pkcs8_seed_der(alg, seed)?;
    let pem = encode_pem("PRIVATE KEY", &der);
    der.zeroize();
    Ok(pem)
}

/// Decodes an RFC 9881 **PEM** private key (`-----BEGIN PRIVATE KEY-----`).
pub fn decode_pkcs8_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileSigningKey> {
    let mut der = decode_pem("PRIVATE KEY", pem).map_err(|_| Error::InvalidSigningKey)?;
    let res = decode_pkcs8_der(policy, &der);
    der.zeroize();
    res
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
}
