//! **RFC 9909** standard ASN.1 DER and PEM codecs for FIPS 205 SLH-DSA-SHAKE
//! `SubjectPublicKeyInfo` (SPKI) and `PKCS#8` (`OneAsymmetricKey` / `PrivateKeyInfo`).
//!
//! # Official NIST CSOR OIDs (RFC 9909)
//! - `SLH-DSA-SHAKE-128s`: `2.16.840.1.101.3.4.3.26` (`... 04 03 1A`)
//! - `SLH-DSA-SHAKE-128f`: `2.16.840.1.101.3.4.3.27` (`... 04 03 1B`)
//! - `SLH-DSA-SHAKE-192s`: `2.16.840.1.101.3.4.3.28` (`... 04 03 1C`)
//! - `SLH-DSA-SHAKE-192f`: `2.16.840.1.101.3.4.3.29` (`... 04 03 1D`)
//! - `SLH-DSA-SHAKE-256s`: `2.16.840.1.101.3.4.3.30` (`... 04 03 1E`)
//! - `SLH-DSA-SHAKE-256f`: `2.16.840.1.101.3.4.3.31` (`... 04 03 1F`)
//!
//! Per RFC 9909:
//! - `AlgorithmIdentifier.parameters` MUST be absent (no `NULL`).
//! - `SPKI` carries the raw `2n`-byte public key (`PK.seed || PK.root`) inside `BIT STRING`.
//! - `PKCS#8` carries the raw `4n`-byte private key (`SK.seed || SK.prf || PK.seed || PK.root`)
//!   inside `privateKey OCTET STRING`.

use quantaegis_core::{Error, Result, Zeroize};

use crate::algorithm::SignatureAlgorithm;
use crate::policy::SecurityPolicy;
use crate::rfc9935::{
    TAG_BIT_STRING, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, decode_pem,
    encode_der_tlv, encode_pem, parse_der_tlv,
};
use crate::signature_agility::{AgileSigningKey, AgileVerifyingKey};

const OID_SLH_SHAKE_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1A];
const OID_SLH_SHAKE_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1B];
const OID_SLH_SHAKE_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1C];
const OID_SLH_SHAKE_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1D];
const OID_SLH_SHAKE_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1E];
const OID_SLH_SHAKE_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1F];

const fn oid_bytes_for(alg: SignatureAlgorithm) -> Result<&'static [u8]> {
    match alg {
        SignatureAlgorithm::SlhDsaShake128s => Ok(OID_SLH_SHAKE_128S),
        SignatureAlgorithm::SlhDsaShake128f => Ok(OID_SLH_SHAKE_128F),
        SignatureAlgorithm::SlhDsaShake192s => Ok(OID_SLH_SHAKE_192S),
        SignatureAlgorithm::SlhDsaShake192f => Ok(OID_SLH_SHAKE_192F),
        SignatureAlgorithm::SlhDsaShake256s => Ok(OID_SLH_SHAKE_256S),
        SignatureAlgorithm::SlhDsaShake256f => Ok(OID_SLH_SHAKE_256F),
        _ => Err(Error::InvalidVerifyingKey),
    }
}

fn alg_from_oid_bytes(oid: &[u8]) -> Result<SignatureAlgorithm> {
    if oid == OID_SLH_SHAKE_128S {
        Ok(SignatureAlgorithm::SlhDsaShake128s)
    } else if oid == OID_SLH_SHAKE_128F {
        Ok(SignatureAlgorithm::SlhDsaShake128f)
    } else if oid == OID_SLH_SHAKE_192S {
        Ok(SignatureAlgorithm::SlhDsaShake192s)
    } else if oid == OID_SLH_SHAKE_192F {
        Ok(SignatureAlgorithm::SlhDsaShake192f)
    } else if oid == OID_SLH_SHAKE_256S {
        Ok(SignatureAlgorithm::SlhDsaShake256s)
    } else if oid == OID_SLH_SHAKE_256F {
        Ok(SignatureAlgorithm::SlhDsaShake256f)
    } else {
        Err(Error::InvalidVerifyingKey)
    }
}

/// Encodes an SLH-DSA verifying key into RFC 9909 **SPKI DER**.
pub fn encode_spki_der(vk: &AgileVerifyingKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(vk.algorithm())?;
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));

    let raw = vk.raw_bytes();
    let mut bit_string_val = Vec::with_capacity(1 + raw.len());
    bit_string_val.push(0x00);
    bit_string_val.extend_from_slice(raw);
    let bit_string = encode_der_tlv(TAG_BIT_STRING, &bit_string_val);

    let mut spki_body = Vec::with_capacity(alg_id.len() + bit_string.len());
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&bit_string);
    Ok(encode_der_tlv(TAG_SEQUENCE, &spki_body))
}

/// Decodes an RFC 9909 **SPKI DER** verifying key while enforcing `policy`.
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

/// Encodes an SLH-DSA `4n`-byte private key into RFC 9909 **PKCS#8 DER**.
pub fn encode_pkcs8_der(sk: &AgileSigningKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(sk.algorithm()).map_err(|_| Error::InvalidSigningKey)?;
    let version = encode_der_tlv(TAG_INTEGER, &[0x00]);
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));
    let private_key_octet = encode_der_tlv(TAG_OCTET_STRING, sk.expose_raw_bytes());

    let mut body = Vec::with_capacity(version.len() + alg_id.len() + private_key_octet.len());
    body.extend_from_slice(&version);
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&private_key_octet);
    Ok(encode_der_tlv(TAG_SEQUENCE, &body))
}

/// Decodes an RFC 9909 **PKCS#8 DER** private key while enforcing `policy`.
///
/// Accepts both direct raw `4n`-byte `privateKey` content (RFC 9909 standard) and an inner
/// `OCTET STRING`-wrapped `4n`-byte payload for interoperability with legacy encoders.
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

    let (pk_tag, pk_octet, _attrs) = parse_der_tlv(rest2).map_err(|_| Error::InvalidSigningKey)?;
    if pk_tag != TAG_OCTET_STRING {
        return Err(Error::InvalidSigningKey);
    }

    // Try raw RFC 9909 layout first; fallback to double-wrapped OCTET STRING if exact length matches.
    if let Ok(sk) = AgileSigningKey::from_raw(policy, alg, pk_octet) {
        return Ok(sk);
    }
    let (inner_tag, inner_val, inner_extra) =
        parse_der_tlv(pk_octet).map_err(|_| Error::InvalidSigningKey)?;
    if inner_tag != TAG_OCTET_STRING || !inner_extra.is_empty() {
        return Err(Error::InvalidSigningKey);
    }
    AgileSigningKey::from_raw(policy, alg, inner_val)
}

/// Encodes an SLH-DSA verifying key into RFC 9909 **PEM** (`-----BEGIN PUBLIC KEY-----`).
pub fn encode_spki_pem(vk: &AgileVerifyingKey) -> Result<String> {
    let der = encode_spki_der(vk)?;
    Ok(encode_pem("PUBLIC KEY", &der))
}

/// Decodes an RFC 9909 **PEM** verifying key (`-----BEGIN PUBLIC KEY-----`).
pub fn decode_spki_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileVerifyingKey> {
    let der = decode_pem("PUBLIC KEY", pem).map_err(|_| Error::InvalidVerifyingKey)?;
    decode_spki_der(policy, &der)
}

/// Encodes an SLH-DSA private key into RFC 9909 **PEM** (`-----BEGIN PRIVATE KEY-----`).
pub fn encode_pkcs8_pem(sk: &AgileSigningKey) -> Result<String> {
    let mut der = encode_pkcs8_der(sk)?;
    let pem = encode_pem("PRIVATE KEY", &der);
    der.zeroize();
    Ok(pem)
}

/// Decodes an RFC 9909 **PEM** private key (`-----BEGIN PRIVATE KEY-----`).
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
    fn rfc9909_spki_and_pkcs8_pem_roundtrip_and_policy() {
        let policy = SecurityPolicy::Permissive;
        for alg in [
            SignatureAlgorithm::SlhDsaShake128f,
            SignatureAlgorithm::SlhDsaShake192f,
            SignatureAlgorithm::SlhDsaShake256f,
        ] {
            let kp = AgileSigningKeyPair::generate(policy, alg)
                .ok()
                .unwrap_or_else(|| unreachable!());

            let spki_pem = encode_spki_pem(&kp.verifying)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
            assert_eq!(
                decode_spki_pem(policy, &spki_pem)
                    .ok()
                    .unwrap_or_else(|| unreachable!()),
                kp.verifying
            );

            let pkcs8_pem = encode_pkcs8_pem(&kp.signing)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(pkcs8_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            let dec_sk = decode_pkcs8_pem(policy, &pkcs8_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(dec_sk.expose_raw_bytes(), kp.signing.expose_raw_bytes());
        }

        // CRYPTREC Category 3+ rejects SLH-DSA-SHAKE-128f SPKI PEM
        let kp128 = AgileSigningKeyPair::generate(
            SecurityPolicy::Permissive,
            SignatureAlgorithm::SlhDsaShake128f,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let pem128 = encode_spki_pem(&kp128.verifying)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            decode_spki_pem(SecurityPolicy::CryptrecCategory3Plus, &pem128),
            Err(Error::PolicyViolation)
        );
    }
}
