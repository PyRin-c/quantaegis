//! **RFC 9935** standard ASN.1 DER and PEM codecs for ML-KEM-512, ML-KEM-768, and ML-KEM-1024
//! `SubjectPublicKeyInfo` (SPKI) and `PKCS#8` (`PrivateKeyInfo`).
//!
//! # Official NIST CSOR OIDs (RFC 9935)
//! - `ML-KEM-512`:  `2.16.840.1.101.3.4.4.1` (`06 09 60 86 48 01 65 03 04 04 01`)
//! - `ML-KEM-768`:  `2.16.840.1.101.3.4.4.2` (`06 09 60 86 48 01 65 03 04 04 02`)
//! - `ML-KEM-1024`: `2.16.840.1.101.3.4.4.3` (`06 09 60 86 48 01 65 03 04 04 03`)
//!
//! Per RFC 9935:
//! - `AlgorithmIdentifier.parameters` MUST be absent (no `NULL`).
//! - `PKCS#8` private keys support all three ASN.1 `CHOICE` representations:
//!   - `seed` (`[0] IMPLICIT OCTET STRING`, tag `0x80`, 64 bytes `d || z`, RFC 9935 recommended)
//!   - `expandedKey` (`OCTET STRING`, tag `0x04`, 1632 / 2400 / 3168 bytes)
//!   - `both` (`SEQUENCE { OCTET STRING (64), OCTET STRING (expanded) }`, tag `0x30`)

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, Zeroize};
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};

use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::KemAlgorithm;
use crate::policy::SecurityPolicy;

/// DER-encoded OID `2.16.840.1.101.3.4.4.1` (ML-KEM-512) without outer tag/length.
const OID_ML_KEM_512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];
/// DER-encoded OID `2.16.840.1.101.3.4.4.2` (ML-KEM-768) without outer tag/length.
const OID_ML_KEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
/// DER-encoded OID `2.16.840.1.101.3.4.4.3` (ML-KEM-1024) without outer tag/length.
const OID_ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_CONTEXT_0_PRIMITIVE: u8 = 0x80; // [0] IMPLICIT OCTET STRING (RFC 9935 / 9881 seed)

fn oid_bytes_for(alg: KemAlgorithm) -> Result<&'static [u8]> {
    match alg {
        KemAlgorithm::MlKem512 => Ok(OID_ML_KEM_512),
        KemAlgorithm::MlKem768 => Ok(OID_ML_KEM_768),
        KemAlgorithm::MlKem1024 => Ok(OID_ML_KEM_1024),
        KemAlgorithm::XWing => Err(Error::InvalidEncapsulationKey),
    }
}

fn alg_from_oid_bytes(oid: &[u8]) -> Result<KemAlgorithm> {
    if oid == OID_ML_KEM_512 {
        Ok(KemAlgorithm::MlKem512)
    } else if oid == OID_ML_KEM_768 {
        Ok(KemAlgorithm::MlKem768)
    } else if oid == OID_ML_KEM_1024 {
        Ok(KemAlgorithm::MlKem1024)
    } else {
        Err(Error::InvalidEncapsulationKey)
    }
}

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(4 + len);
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
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

/// Strictly parses a canonical DER TLV element, returning `(tag, value, rest)`.
pub(crate) fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::InvalidEncapsulationKey);
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if first_len < 0x80 {
        (usize::from(first_len), 2usize)
    } else if first_len == 0x81 {
        if input.len() < 3 {
            return Err(Error::InvalidEncapsulationKey);
        }
        let l = usize::from(input[2]);
        if l < 0x80 {
            return Err(Error::InvalidEncapsulationKey); // non-canonical DER
        }
        (l, 3usize)
    } else if first_len == 0x82 {
        if input.len() < 4 {
            return Err(Error::InvalidEncapsulationKey);
        }
        let l = usize::from(u16::from_be_bytes([input[2], input[3]]));
        if l <= 0xFF {
            return Err(Error::InvalidEncapsulationKey); // non-canonical DER
        }
        (l, 4usize)
    } else {
        return Err(Error::InvalidEncapsulationKey);
    };

    let end = header_len
        .checked_add(len)
        .ok_or(Error::InvalidEncapsulationKey)?;
    if input.len() < end {
        return Err(Error::InvalidEncapsulationKey);
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

/// Encodes an ML-KEM public key into RFC 9935 **SPKI DER** (`SubjectPublicKeyInfo`).
pub fn encode_spki_der(pk: &AgilePublicKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(pk.algorithm())?;
    let alg_id = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid));

    let raw = pk.raw_bytes();
    let mut bit_string_val = Vec::with_capacity(1 + raw.len());
    bit_string_val.push(0x00); // 0 unused bits
    bit_string_val.extend_from_slice(raw);
    let bit_string = encode_der_tlv(TAG_BIT_STRING, &bit_string_val);

    let mut spki_body = Vec::with_capacity(alg_id.len() + bit_string.len());
    spki_body.extend_from_slice(&alg_id);
    spki_body.extend_from_slice(&bit_string);
    Ok(encode_der_tlv(TAG_SEQUENCE, &spki_body))
}

/// Decodes an RFC 9935 **SPKI DER** public key, enforcing `policy` and FIPS 203 Section 7.2 checks.
pub fn decode_spki_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgilePublicKey> {
    let (seq_tag, spki_body, trailing) = parse_der_tlv(der)?;
    if seq_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return Err(Error::InvalidEncapsulationKey);
    }

    let (alg_tag, alg_body, rest) = parse_der_tlv(spki_body)?;
    if alg_tag != TAG_SEQUENCE {
        return Err(Error::InvalidEncapsulationKey);
    }
    // RFC 9935: parameters MUST be absent (alg_body contains OID only)
    let (oid_tag, oid_val, alg_extra) = parse_der_tlv(alg_body)?;
    if oid_tag != TAG_OID || !alg_extra.is_empty() {
        return Err(Error::InvalidEncapsulationKey);
    }
    let alg = alg_from_oid_bytes(oid_val)?;

    let (bs_tag, bs_val, rest2) = parse_der_tlv(rest)?;
    if bs_tag != TAG_BIT_STRING || !rest2.is_empty() || bs_val.is_empty() || bs_val[0] != 0x00 {
        return Err(Error::InvalidEncapsulationKey);
    }

    AgilePublicKey::from_raw(policy, alg, &bs_val[1..])
}

/// Encodes an ML-KEM 64-byte `(d || z)` seed into RFC 9935 **PKCS#8 DER** (`seed` CHOICE tag `0x80`).
pub fn encode_pkcs8_seed_der(alg: KemAlgorithm, seed: &[u8; 64]) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(alg).map_err(|_| Error::InvalidDecapsulationKey)?;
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

/// Encodes an expanded ML-KEM decapsulation key into RFC 9935 **PKCS#8 DER** (`expandedKey` CHOICE tag `0x04`).
pub fn encode_pkcs8_expanded_der(sk: &AgileSecretKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(sk.algorithm()).map_err(|_| Error::InvalidDecapsulationKey)?;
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

fn expand_seed_to_secret(
    policy: SecurityPolicy,
    alg: KemAlgorithm,
    seed: &[u8],
) -> Result<AgileSecretKey> {
    if seed.len() != 64 {
        return Err(Error::InvalidDecapsulationKey);
    }
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..64]);

    let res = match alg {
        KemAlgorithm::MlKem512 => {
            let (_ek, dk) = ml_kem_512::hazmat::keygen_internal(&d, &z);
            AgileSecretKey::from_raw(policy, alg, dk.expose_bytes())
        }
        KemAlgorithm::MlKem768 => {
            let (_ek, dk) = ml_kem_768::hazmat::keygen_internal(&d, &z);
            AgileSecretKey::from_raw(policy, alg, dk.expose_bytes())
        }
        KemAlgorithm::MlKem1024 => {
            let (_ek, dk) = ml_kem_1024::hazmat::keygen_internal(&d, &z);
            AgileSecretKey::from_raw(policy, alg, dk.expose_bytes())
        }
        KemAlgorithm::XWing => Err(Error::InvalidDecapsulationKey),
    };

    d.zeroize();
    z.zeroize();
    res
}

/// Decodes an RFC 9935 **PKCS#8 DER** ML-KEM private key (supports all three `CHOICE` forms:
/// `seed [0]`, `expandedKey`, and `both`), enforcing `policy` and consistency checks.
pub fn decode_pkcs8_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgileSecretKey> {
    let (seq_tag, pki_body, trailing) =
        parse_der_tlv(der).map_err(|_| Error::InvalidDecapsulationKey)?;
    if seq_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return Err(Error::InvalidDecapsulationKey);
    }

    let (ver_tag, ver_val, rest) =
        parse_der_tlv(pki_body).map_err(|_| Error::InvalidDecapsulationKey)?;
    if ver_tag != TAG_INTEGER || ver_val != [0x00] {
        return Err(Error::InvalidDecapsulationKey);
    }

    let (alg_tag, alg_body, rest2) =
        parse_der_tlv(rest).map_err(|_| Error::InvalidDecapsulationKey)?;
    if alg_tag != TAG_SEQUENCE {
        return Err(Error::InvalidDecapsulationKey);
    }
    let (oid_tag, oid_val, alg_extra) =
        parse_der_tlv(alg_body).map_err(|_| Error::InvalidDecapsulationKey)?;
    if oid_tag != TAG_OID || !alg_extra.is_empty() {
        return Err(Error::InvalidDecapsulationKey);
    }
    let alg = alg_from_oid_bytes(oid_val).map_err(|_| Error::InvalidDecapsulationKey)?;
    policy.validate_kem(alg)?;

    let (oct_tag, pk_inner, _optional_attrs) =
        parse_der_tlv(rest2).map_err(|_| Error::InvalidDecapsulationKey)?;
    if oct_tag != TAG_OCTET_STRING {
        return Err(Error::InvalidDecapsulationKey);
    }

    let (choice_tag, choice_val, choice_extra) =
        parse_der_tlv(pk_inner).map_err(|_| Error::InvalidDecapsulationKey)?;
    if !choice_extra.is_empty() {
        return Err(Error::InvalidDecapsulationKey);
    }

    match choice_tag {
        TAG_CONTEXT_0_PRIMITIVE => expand_seed_to_secret(policy, alg, choice_val),
        TAG_OCTET_STRING => AgileSecretKey::from_raw(policy, alg, choice_val),
        TAG_SEQUENCE => {
            let (t1, seed_val, r1) =
                parse_der_tlv(choice_val).map_err(|_| Error::InvalidDecapsulationKey)?;
            let (t2, exp_val, r2) =
                parse_der_tlv(r1).map_err(|_| Error::InvalidDecapsulationKey)?;
            if t1 != TAG_OCTET_STRING || t2 != TAG_OCTET_STRING || !r2.is_empty() {
                return Err(Error::InvalidDecapsulationKey);
            }
            let derived = expand_seed_to_secret(policy, alg, seed_val)?;
            if !ct_eq_slice(derived.expose_raw_bytes(), exp_val).into_bool() {
                return Err(Error::InvalidDecapsulationKey);
            }
            Ok(derived)
        }
        _ => Err(Error::InvalidDecapsulationKey),
    }
}

/// Encodes an ML-KEM public key into RFC 9935 **PEM** (`-----BEGIN PUBLIC KEY-----`).
pub fn encode_spki_pem(pk: &AgilePublicKey) -> Result<String> {
    let der = encode_spki_der(pk)?;
    Ok(encode_pem("PUBLIC KEY", &der))
}

/// Decodes an RFC 9935 **PEM** public key (`-----BEGIN PUBLIC KEY-----`).
pub fn decode_spki_pem(policy: SecurityPolicy, pem: &str) -> Result<AgilePublicKey> {
    let der = decode_pem("PUBLIC KEY", pem).map_err(|_| Error::InvalidEncapsulationKey)?;
    decode_spki_der(policy, &der)
}

/// Encodes an ML-KEM 64-byte seed into RFC 9935 **PEM** (`-----BEGIN PRIVATE KEY-----`).
pub fn encode_pkcs8_seed_pem(alg: KemAlgorithm, seed: &[u8; 64]) -> Result<String> {
    let mut der = encode_pkcs8_seed_der(alg, seed)?;
    let pem = encode_pem("PRIVATE KEY", &der);
    der.zeroize();
    Ok(pem)
}

/// Decodes an RFC 9935 **PEM** private key (`-----BEGIN PRIVATE KEY-----`).
pub fn decode_pkcs8_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileSecretKey> {
    let mut der = decode_pem("PRIVATE KEY", pem).map_err(|_| Error::InvalidDecapsulationKey)?;
    let res = decode_pkcs8_der(policy, &der);
    der.zeroize();
    res
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            usize::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            usize::from(chunk[2])
        } else {
            0
        };

        b64.push(char::from(B64_TABLE[b0 >> 2]));
        b64.push(char::from(B64_TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]));
        if chunk.len() > 1 {
            b64.push(char::from(B64_TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)]));
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(char::from(B64_TABLE[b2 & 0x3F]));
        } else {
            b64.push('=');
        }
    }

    let mut pem = String::with_capacity(b64.len() + 64);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = core::str::from_utf8(line) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

fn decode_b64_char(c: u8) -> Result<u8> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Error::InvalidEncapsulationKey),
    }
}

pub(crate) fn decode_pem(expected_label: &str, pem: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");

    let start_idx = pem.find(&begin).ok_or(Error::InvalidEncapsulationKey)? + begin.len();
    let end_idx = pem[start_idx..]
        .find(&end)
        .ok_or(Error::InvalidEncapsulationKey)?
        + start_idx;

    let clean: Vec<u8> = pem[start_idx..end_idx]
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err(Error::InvalidEncapsulationKey);
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(Error::InvalidEncapsulationKey);
            }
            break;
        }
        let v2 = decode_b64_char(chunk[2])?;
        out.push((v1 << 4) | (v2 >> 2));

        if chunk[3] == b'=' {
            if !is_last {
                return Err(Error::InvalidEncapsulationKey);
            }
            break;
        }
        let v3 = decode_b64_char(chunk[3])?;
        out.push((v2 << 6) | v3);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agility::AgileKeyPair;

    #[test]
    fn rfc9935_spki_and_pkcs8_der_pem_roundtrip_all_ml_kem() {
        let policy = SecurityPolicy::Permissive;
        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ] {
            let kp = AgileKeyPair::generate(policy, alg)
                .ok()
                .unwrap_or_else(|| unreachable!());

            // SPKI DER & PEM
            let spki_der = encode_spki_der(&kp.public)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let decoded_pk = decode_spki_der(policy, &spki_der)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_pk, kp.public);

            let spki_pem = encode_spki_pem(&kp.public)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(spki_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
            assert_eq!(
                decode_spki_pem(policy, &spki_pem)
                    .ok()
                    .unwrap_or_else(|| unreachable!()),
                kp.public
            );

            // PKCS#8 expandedKey DER
            let pkcs8_exp = encode_pkcs8_expanded_der(&kp.secret)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let decoded_exp = decode_pkcs8_der(policy, &pkcs8_exp)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_exp.expose_raw_bytes(), kp.secret.expose_raw_bytes());

            // PKCS#8 seed [0] DER & PEM
            let seed = [0x42u8; 64];
            let pkcs8_seed_pem = encode_pkcs8_seed_pem(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert!(pkcs8_seed_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            let decoded_seed = decode_pkcs8_pem(policy, &pkcs8_seed_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_seed.algorithm(), alg);
        }

        // CRYPTREC policy rejects importing ML-KEM-512 SPKI
        let kp512 = AgileKeyPair::generate(SecurityPolicy::Permissive, KemAlgorithm::MlKem512)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let spki512 = encode_spki_der(&kp512.public)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            decode_spki_der(SecurityPolicy::CryptrecCategory3Plus, &spki512),
            Err(Error::PolicyViolation)
        );
    }
}
