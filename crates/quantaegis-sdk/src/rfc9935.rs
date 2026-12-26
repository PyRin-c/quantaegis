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
//! - `PKCS#8` decoding strictly enforces RFC 5958 `OneAsymmetricKey`: `version` 0 MUST omit
//!   `[1] publicKey`, and `version` 1 MUST include `[1] publicKey`, which must equal the
//!   encapsulation key belonging to the private key. Well-formed `[0] attributes` are accepted
//!   and ignored. Encoders emit `version` 0 without a public key.
//! - Secret intermediates are held in zeroize-on-drop buffers, and private-key PEM uses
//!   constant-time base64.

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result};
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};

use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::KemAlgorithm;
use crate::codec::pkcs8::{
    self, MAX_DER_LEN, der_header, der_header_len, der_tlv_len, push_der_header,
};
use crate::codec::{SecretVec, base64};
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
        KemAlgorithm::XWing => Err(Error::UnsupportedAlgorithm),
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
        Err(Error::UnsupportedAlgorithm)
    }
}

/// Builds a single TLV for reference encodings in codec tests.
#[cfg(test)]
pub(crate) fn encode_der_tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>> {
    let (header, header_len) = der_header(tag, value.len())?;
    let mut out = Vec::with_capacity(header_len + value.len());
    out.extend_from_slice(&header[..header_len]);
    out.extend_from_slice(value);
    Ok(out)
}

/// Strictly parses a canonical DER TLV element, returning `(tag, value, rest)`.
pub(crate) fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::InvalidEncapsulationKey);
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = match first_len {
        0..=0x7F => (usize::from(first_len), 2),
        0x81..=0x83 => {
            let header_len = 2 + usize::from(first_len & 0x7F);
            let len_bytes = input
                .get(2..header_len)
                .ok_or(Error::InvalidEncapsulationKey)?;
            let len = len_bytes
                .iter()
                .fold(0usize, |len, &byte| (len << 8) | usize::from(byte));
            if der_header_len(len) != Ok(header_len) {
                return Err(Error::InvalidEncapsulationKey); // non-canonical DER
            }
            (len, header_len)
        }
        _ => return Err(Error::InvalidEncapsulationKey),
    };

    let end = header_len
        .checked_add(len)
        .ok_or(Error::InvalidEncapsulationKey)?;
    if input.len() < end {
        return Err(Error::InvalidEncapsulationKey);
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

// Four DER headers (at most five bytes each), a nine-byte OID, the
// unused-bit count, and room to finish the first Base64 segment.
fn spki_prefix(oid: &[u8], raw_len: usize) -> Result<([u8; 32], usize)> {
    if oid.len() > 9 {
        return Err(Error::UnsupportedAlgorithm);
    }
    let oid_len = der_tlv_len(oid.len())?;
    let bits_len = raw_len
        .checked_add(1)
        .ok_or(Error::InvalidEncapsulationKey)?;
    let body_len = der_tlv_len(oid_len)? + der_tlv_len(bits_len)?;
    let mut prefix = [0; 32];
    let mut offset = 0;
    for (tag, len) in [
        (TAG_SEQUENCE, body_len),
        (TAG_SEQUENCE, oid_len),
        (TAG_OID, oid.len()),
    ] {
        let (header, n) = der_header(tag, len)?;
        prefix[offset..offset + n].copy_from_slice(&header[..n]);
        offset += n;
    }
    prefix[offset..offset + oid.len()].copy_from_slice(oid);
    offset += oid.len();
    let (header, n) = der_header(TAG_BIT_STRING, bits_len)?;
    prefix[offset..offset + n].copy_from_slice(&header[..n]);
    Ok((prefix, offset + n + 1)) // zero unused bits
}

/// Encode a parameter-free `AlgorithmIdentifier` and a byte-aligned BIT STRING.
pub(crate) fn encode_spki(oid: &[u8], raw: &[u8]) -> Result<Vec<u8>> {
    let (prefix, n) = spki_prefix(oid, raw.len())?;
    let mut out = Vec::with_capacity(n + raw.len());
    out.extend_from_slice(&prefix[..n]);
    out.extend_from_slice(raw);
    Ok(out)
}

/// Finish a three-byte group in the prefix so only the last segment is padded.
pub(crate) fn encode_public_pem(oid: &[u8], raw: &[u8]) -> Result<String> {
    let (mut prefix, n) = spki_prefix(oid, raw.len())?;
    let take = ((3 - n % 3) % 3).min(raw.len());
    prefix[n..n + take].copy_from_slice(&raw[..take]);
    encode_pem_parts("PUBLIC KEY", &prefix[..n + take], &raw[take..])
}

/// Encodes an ML-KEM public key into RFC 9935 **SPKI DER** (`SubjectPublicKeyInfo`).
pub fn encode_spki_der(pk: &AgilePublicKey) -> Result<Vec<u8>> {
    encode_spki(oid_bytes_for(pk.algorithm())?, pk.raw_bytes())
}

/// Decodes an RFC 9935 **SPKI DER** public key, enforcing `policy` and FIPS 203 Section 7.2 checks.
pub fn decode_spki_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgilePublicKey> {
    let (alg, raw) = parse_spki(der, Error::InvalidEncapsulationKey, alg_from_oid_bytes)?;
    AgilePublicKey::from_raw(policy, alg, raw)
}

/// Borrow the key and resolve the OID before decoding the BIT STRING, keeping
/// the same error precedence for unknown algorithms and malformed payloads.
pub(crate) fn parse_spki<A>(
    der: &[u8],
    invalid: Error,
    resolve: impl FnOnce(&[u8]) -> Result<A>,
) -> Result<(A, &[u8])> {
    let (TAG_SEQUENCE, body, []) = parse_der_tlv(der).map_err(|_| invalid)? else {
        return Err(invalid);
    };
    let (TAG_SEQUENCE, ident, rest) = parse_der_tlv(body).map_err(|_| invalid)? else {
        return Err(invalid);
    };
    let (TAG_OID, oid, []) = parse_der_tlv(ident).map_err(|_| invalid)? else {
        return Err(invalid);
    };
    let alg = resolve(oid)?;
    let (TAG_BIT_STRING, bits, []) = parse_der_tlv(rest).map_err(|_| invalid)? else {
        return Err(invalid);
    };
    let raw = bits.strip_prefix(&[0]).ok_or(invalid)?;
    Ok((alg, raw))
}

/// Encodes an ML-KEM 64-byte `(d || z)` seed into RFC 9935 **PKCS#8 DER** (`seed` CHOICE tag `0x80`).
///
/// The seed is written directly into the returned buffer (no intermediate copies).
pub fn encode_pkcs8_seed_der(alg: KemAlgorithm, seed: &[u8; 64]) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(alg)?;
    pkcs8::encode_v1(
        oid,
        der_tlv_len(seed.len())?,
        Error::InvalidDecapsulationKey,
        |out| {
            push_der_header(out, TAG_CONTEXT_0_PRIMITIVE, seed.len())?;
            out.extend_from_slice(seed);
            Ok(())
        },
    )
}

/// Encodes an expanded ML-KEM decapsulation key into RFC 9935 **PKCS#8 DER** (`expandedKey` CHOICE tag `0x04`).
///
/// The key is written directly into the returned buffer (no intermediate copies).
pub fn encode_pkcs8_expanded_der(sk: &AgileSecretKey) -> Result<Vec<u8>> {
    let oid = oid_bytes_for(sk.algorithm())?;
    let dk = sk.expose_raw_bytes();
    pkcs8::encode_v1(
        oid,
        der_tlv_len(dk.len())?,
        Error::InvalidDecapsulationKey,
        |out| {
            push_der_header(out, TAG_OCTET_STRING, dk.len())?;
            out.extend_from_slice(dk);
            Ok(())
        },
    )
}

fn expand_seed_to_secret(
    policy: SecurityPolicy,
    alg: KemAlgorithm,
    seed: &[u8],
) -> Result<AgileSecretKey> {
    if seed.len() != 64 {
        return Err(Error::InvalidDecapsulationKey);
    }
    // Borrow both halves from the checked DER input (FIPS 203, Algorithm 16).
    let (seeds, _) = seed.as_chunks::<32>();
    match alg {
        KemAlgorithm::MlKem512 => {
            let mut ek = ml_kem_512::EncapsulationKey::zeroed();
            let mut dk = ml_kem_512::DecapsulationKey::zeroed();
            ml_kem_512::hazmat::keygen_internal_into(&seeds[0], &seeds[1], &mut ek, &mut dk);
            AgileSecretKey::from_raw(policy, alg, dk.expose_bytes())
        }
        KemAlgorithm::MlKem768 => {
            let mut ek = ml_kem_768::EncapsulationKey::zeroed();
            let mut dk = ml_kem_768::DecapsulationKey::zeroed();
            ml_kem_768::hazmat::keygen_internal_into(&seeds[0], &seeds[1], &mut ek, &mut dk);
            AgileSecretKey::from_raw(policy, alg, dk.expose_bytes())
        }
        KemAlgorithm::MlKem1024 => {
            let mut ek = ml_kem_1024::EncapsulationKey::zeroed();
            let mut dk = ml_kem_1024::DecapsulationKey::zeroed();
            ml_kem_1024::hazmat::keygen_internal_into(&seeds[0], &seeds[1], &mut ek, &mut dk);
            AgileSecretKey::from_raw(policy, alg, dk.expose_bytes())
        }
        KemAlgorithm::XWing => Err(Error::InvalidDecapsulationKey),
    }
}

/// Returns the encapsulation key `ek` embedded in an ML-KEM decapsulation key.
///
/// FIPS 203 Algorithm 16 lays out `dk = dk_PKE || ek || H(ek) || z` with 32-byte `H(ek)` and `z`.
/// `DecapsulationKey::from_bytes` has already verified `H(ek)` (FIPS 203 Section 7.3), and for a
/// key expanded from a seed this is exactly the derived `ek`.
fn embedded_encapsulation_key(sk: &AgileSecretKey) -> Result<&[u8]> {
    let ek_len = match sk.algorithm() {
        KemAlgorithm::MlKem512 => ml_kem_512::EK_LEN,
        KemAlgorithm::MlKem768 => ml_kem_768::EK_LEN,
        KemAlgorithm::MlKem1024 => ml_kem_1024::EK_LEN,
        KemAlgorithm::XWing => return Err(Error::InvalidDecapsulationKey),
    };
    let dk = sk.expose_raw_bytes();
    let end = dk
        .len()
        .checked_sub(64)
        .ok_or(Error::InvalidDecapsulationKey)?;
    let start = end
        .checked_sub(ek_len)
        .ok_or(Error::InvalidDecapsulationKey)?;
    dk.get(start..end).ok_or(Error::InvalidDecapsulationKey)
}

/// Decodes an RFC 9935 **PKCS#8 DER** ML-KEM private key (supports all three `CHOICE` forms:
/// `seed [0]`, `expandedKey`, and `both`), enforcing `policy` and consistency checks.
///
/// Strictly enforces RFC 5958 `OneAsymmetricKey`: `version` 0 MUST omit `[1] publicKey`, and
/// `version` 1 MUST include `[1] publicKey`, which must equal the encapsulation key belonging
/// to the decoded private key; otherwise the key is rejected. Well-formed `[0] attributes` are
/// accepted and ignored. See `crate::codec::pkcs8::parse` for the exact rules.
pub fn decode_pkcs8_der(policy: SecurityPolicy, der: &[u8]) -> Result<AgileSecretKey> {
    let key = pkcs8::parse(der, Error::InvalidDecapsulationKey)?;
    let alg = alg_from_oid_bytes(key.algorithm_oid)?;
    policy.validate_kem(alg)?;

    let (choice_tag, choice_val, choice_extra) =
        parse_der_tlv(key.private_key).map_err(|_| Error::InvalidDecapsulationKey)?;
    if !choice_extra.is_empty() {
        return Err(Error::InvalidDecapsulationKey);
    }

    let sk = match choice_tag {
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
    }?;

    // RFC 5958 v2: an included public key must belong to the private key.
    if let Some(public_key) = key.public_key {
        let derived = embedded_encapsulation_key(&sk)?;
        if !ct_eq_slice(derived, public_key).into_bool() {
            return Err(Error::InvalidDecapsulationKey);
        }
    }
    Ok(sk)
}

/// Encodes an ML-KEM public key into RFC 9935 **PEM** (`-----BEGIN PUBLIC KEY-----`).
pub fn encode_spki_pem(pk: &AgilePublicKey) -> Result<String> {
    encode_public_pem(oid_bytes_for(pk.algorithm())?, pk.raw_bytes())
}

/// Decodes an RFC 9935 **PEM** public key (`-----BEGIN PUBLIC KEY-----`).
pub fn decode_spki_pem(policy: SecurityPolicy, pem: &str) -> Result<AgilePublicKey> {
    let der = decode_pem("PUBLIC KEY", pem).map_err(|_| Error::InvalidEncapsulationKey)?;
    decode_spki_der(policy, &der)
}

/// Encodes an ML-KEM 64-byte seed into RFC 9935 **PEM** (`-----BEGIN PRIVATE KEY-----`).
pub fn encode_pkcs8_seed_pem(alg: KemAlgorithm, seed: &[u8; 64]) -> Result<String> {
    // The intermediate DER is wiped on drop, on both the success and the error path.
    let der = SecretVec::from_vec(encode_pkcs8_seed_der(alg, seed)?);
    encode_pem("PRIVATE KEY", &der)
}

/// Decodes an RFC 9935 **PEM** private key (`-----BEGIN PRIVATE KEY-----`).
pub fn decode_pkcs8_pem(policy: SecurityPolicy, pem: &str) -> Result<AgileSecretKey> {
    // The decoded DER is a `SecretVec`, wiped on drop on every path.
    let der = decode_pem("PRIVATE KEY", pem).map_err(|_| Error::InvalidDecapsulationKey)?;
    decode_pkcs8_der(policy, &der)
}

/// Line length of the base64 body in PEM output (RFC 7468 Section 2).
const PEM_LINE_LEN: usize = 64;

/// Encodes `der` as an RFC 7468 PEM block labelled `label`, with 64-character base64 lines and
/// `\n` line endings.
///
/// The text is written directly into one pre-sized zeroize-on-drop buffer that becomes the
/// returned `String`, so no intermediate base64 copy is left behind. The base64 step is the
/// constant-time encoder in [`crate::codec::base64`]. Line breaks depend only on the output
/// position.
pub(crate) fn encode_pem(label: &str, der: &[u8]) -> Result<String> {
    encode_pem_parts(label, &[], der)
}

fn encode_pem_parts(label: &str, prefix: &[u8], der: &[u8]) -> Result<String> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";
    const DASHES_NL: &[u8] = b"-----\n";

    debug_assert!(der.is_empty() || prefix.len().is_multiple_of(3));
    let der_len = prefix
        .len()
        .checked_add(der.len())
        .ok_or(Error::InvalidEncapsulationKey)?;
    if der_len > MAX_DER_LEN {
        return Err(Error::InvalidEncapsulationKey);
    }
    let b64_len = base64::encoded_len(der_len);
    let total_len = BEGIN.len()
        + END.len()
        + 2 * (label.len() + DASHES_NL.len())
        + b64_len
        + b64_len.div_ceil(PEM_LINE_LEN);

    let mut pem = SecretVec::with_capacity(total_len);
    pem.extend_from_slice(BEGIN);
    pem.extend_from_slice(label.as_bytes());
    pem.extend_from_slice(DASHES_NL);
    let mut column = 0usize;
    let mut emit = |group: [u8; 4]| {
        pem.extend_from_slice(&group);
        column += group.len();
        if column == PEM_LINE_LEN {
            pem.push(b'\n');
            column = 0;
        }
    };
    base64::encode(prefix, &mut emit);
    base64::encode(der, emit);
    if column != 0 {
        pem.push(b'\n');
    }
    pem.extend_from_slice(END);
    pem.extend_from_slice(label.as_bytes());
    pem.extend_from_slice(DASHES_NL);

    // Always valid UTF-8 (`label` plus ASCII); on the impossible error path the bytes are wiped.
    String::from_utf8(pem.into_vec()).map_err(|e| {
        drop(SecretVec::from_vec(e.into_bytes()));
        Error::InvalidEncapsulationKey
    })
}

/// Returns `1` for the ASCII whitespace accepted inside a PEM body (`\t`, `\n`, `\x0C`, `\r`,
/// space), else `0`, using constant-time comparisons only.
#[inline]
fn is_pem_whitespace(c: u8) -> u8 {
    base64::ct_eq_byte(c, b' ')
        | base64::ct_eq_byte(c, b'\t')
        | base64::ct_eq_byte(c, b'\n')
        | base64::ct_eq_byte(c, 0x0C)
        | base64::ct_eq_byte(c, b'\r')
}

/// Returns the offset of the first occurrence of `boundary` (which starts with `-`) in `text`,
/// like `str::find`, but comparing it only at positions that hold a `-`.
///
/// The work done therefore depends only on where `-` occurs in `text`. Base64 text never
/// contains `-`, so a secret body is skipped without any step depending on its value.
fn find_boundary(text: &[u8], boundary: &[u8]) -> Option<usize> {
    debug_assert_eq!(boundary.first(), Some(&b'-'));
    text.iter()
        .enumerate()
        .find(|&(i, &c)| c == b'-' && text[i..].starts_with(boundary))
        .map(|(i, _)| i)
}

/// Decodes the first PEM block labelled `expected_label` in `pem` into a zeroize-on-drop buffer.
///
/// # Side channels
///
/// The base64 body may encode a private key. Each step that reads body characters either uses
/// constant-time arithmetic, or its outcome is the same for every base64 alphabet character.
/// Such a step can only reveal where non-alphabet characters (line breaks, the closing boundary)
/// are, i.e. the PEM layout, which is not secret:
///
/// - The opening boundary is compared only at positions that hold a `-`. `-` is not a base64
///   character, so the scan skips every body character of an earlier block (for example a
///   private key placed in front of the wanted block) with the same comparison outcome, and the
///   boundary text is compared only against boundary lines. A substring search such as
///   `str::find` is avoided for the same reason as for the closing boundary below.
/// - The body ends at the first `-` after the opening boundary. `-` is not a base64 character,
///   so the byte-by-byte comparison is false for every secret character and stops only at
///   the closing boundary, which is then compared in full. A substring search for
///   `-----END ...` over the body is deliberately avoided: its skip distances depend on whether
///   body characters such as `E`, `N` or `D` occur in the needle.
/// - Whitespace may appear anywhere in the body, as before. It is classified with
///   constant-time comparisons. The non-whitespace count bounds the allocation, and a second
///   pass skips whitespace based only on the public layout.
/// - The remaining characters go to the constant-time strict decoder in
///   [`crate::codec::base64`]. It accumulates errors instead of returning early and rejects
///   invalid characters, malformed padding and non-canonical trailing bits.
pub(crate) fn decode_pem(expected_label: &str, pem: &str) -> Result<SecretVec> {
    let custom;
    let (begin, end) = match expected_label {
        "PUBLIC KEY" => ("-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----"),
        "PRIVATE KEY" => ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
        label => {
            custom = (
                format!("-----BEGIN {label}-----"),
                format!("-----END {label}-----"),
            );
            (custom.0.as_str(), custom.1.as_str())
        }
    };

    let start = find_boundary(pem.as_bytes(), begin.as_bytes())
        .ok_or(Error::InvalidEncapsulationKey)?
        + begin.len();
    let after_begin = &pem.as_bytes()[start..];
    let body_len = after_begin
        .iter()
        .position(|&b| b == b'-')
        .ok_or(Error::InvalidEncapsulationKey)?;
    if !after_begin[body_len..].starts_with(end.as_bytes()) {
        return Err(Error::InvalidEncapsulationKey);
    }
    let body = &after_begin[..body_len];

    let kept = body
        .iter()
        .map(|&c| usize::from(1 - is_pem_whitespace(c)))
        .sum::<usize>();
    if kept == 0 || kept > base64::encoded_len(MAX_DER_LEN) {
        return Err(Error::InvalidEncapsulationKey);
    }
    // Leave one spare byte for storing trailing whitespace at the final cursor.
    let chars = body.iter().copied().filter(|&c| is_pem_whitespace(c) == 0);
    base64::decode(chars, kept, MAX_DER_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agility::AgileKeyPair;

    #[test]
    fn spki_checks_oid_before_bit_string_for_each_family() -> Result<()> {
        let policy = SecurityPolicy::Permissive;
        let mut der = encode_spki(OID_ML_KEM_768, &[1, 2, 3])?;
        // Unused-bit count is nonzero. The OID is only known to the KEM codec.
        let bits = der.len() - 4;
        der[bits] = 1;
        assert_eq!(
            decode_spki_der(policy, &der).err(),
            Some(Error::InvalidEncapsulationKey)
        );
        for decode in [
            crate::rfc9881::decode_spki_der,
            crate::rfc9909::decode_spki_der,
        ] {
            assert_eq!(
                decode(policy, &der).err(),
                Some(Error::UnsupportedAlgorithm)
            );
            assert_eq!(
                decode(policy, &der[..bits]).err(),
                Some(Error::InvalidVerifyingKey)
            );
        }
        Ok(())
    }

    #[test]
    fn pem_layout_preserves_strict_padding_and_all_octets() -> Result<()> {
        let data: Vec<u8> = (0..=255).collect();
        for n in 1..=data.len() {
            let pem = encode_pem("PRIVATE KEY", &data[..n])?;
            let mut iter = pem.lines();
            let mut spaced = String::from("-----BEGIN PRIVATE KEY-----");
            iter.next();
            for c in iter
                .take_while(|line| !line.starts_with('-'))
                .flat_map(str::chars)
            {
                spaced.push_str(" \t\r\n\x0c");
                spaced.push(c);
            }
            spaced.push_str("-----END PRIVATE KEY-----");
            assert_eq!(&*decode_pem("PRIVATE KEY", &spaced)?, &data[..n]);
        }
        for bad in [
            "Z g = A",
            "Z h = =",
            "Z m 9 =",
            "Z m = =",
            "A A A A A A A !",
        ] {
            let pem = format!("-----BEGIN PRIVATE KEY-----{bad}-----END PRIVATE KEY-----");
            assert!(decode_pem("PRIVATE KEY", &pem).is_err());
        }
        Ok(())
    }

    #[test]
    fn spki_matches_nested_tlvs_at_der_length_boundaries() -> Result<()> {
        let oid = OID_ML_KEM_768;
        let alg = encode_der_tlv(TAG_SEQUENCE, &encode_der_tlv(TAG_OID, oid)?)?;
        // Cross both the outer SEQUENCE and the BIT STRING length boundaries.
        for len in [
            0, 1, 2, 3, 111, 112, 126, 127, 238, 239, 254, 255, 65_534, 65_535,
        ] {
            let raw = vec![0xa5; len];
            assert_eq!(
                encode_public_pem(oid, &raw)?,
                encode_pem("PUBLIC KEY", &encode_spki(oid, &raw)?)?
            );
            let mut bits = vec![0];
            bits.extend_from_slice(&raw);
            let mut body = alg.clone();
            body.extend_from_slice(&encode_der_tlv(TAG_BIT_STRING, &bits)?);
            assert_eq!(
                encode_spki(oid, &raw)?,
                encode_der_tlv(TAG_SEQUENCE, &body)?
            );
        }
        Ok(())
    }

    #[test]
    fn rfc9935_spki_and_pkcs8_der_pem_roundtrip_all_ml_kem() {
        let mut rng = crate::test_rng::TestRng::new();
        let policy = SecurityPolicy::Permissive;
        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ] {
            let kp = AgileKeyPair::generate_with_rng(policy, alg, &mut rng)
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
        let kp512 = AgileKeyPair::generate_with_rng(
            SecurityPolicy::Permissive,
            KemAlgorithm::MlKem512,
            &mut rng,
        )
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

    /// Independently derives `ek` from a `(d || z)` seed via FIPS 203 `KeyGen_internal`.
    fn ek_from_seed(alg: KemAlgorithm, seed: &[u8; 64]) -> Vec<u8> {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        match alg {
            KemAlgorithm::MlKem512 => ml_kem_512::hazmat::keygen_internal(&d, &z)
                .0
                .as_bytes()
                .to_vec(),
            KemAlgorithm::MlKem768 => ml_kem_768::hazmat::keygen_internal(&d, &z)
                .0
                .as_bytes()
                .to_vec(),
            KemAlgorithm::MlKem1024 => ml_kem_1024::hazmat::keygen_internal(&d, &z)
                .0
                .as_bytes()
                .to_vec(),
            KemAlgorithm::XWing => unreachable!(),
        }
    }

    #[test]
    fn rfc9935_pkcs8_v1_and_v2_with_public_key_import_same_key() {
        use crate::codec::pkcs8::test_util::{public_key_field, rebuild, v2_with_public_key};

        let policy = SecurityPolicy::Permissive;
        let seed = [0x42u8; 64];
        let other_seed = [0x43u8; 64];
        let attrs: &[u8] = &[
            0xA0, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x31, 0x03, 0x0C, 0x01, 0x41,
        ];
        let decode_raw = |der: &[u8]| {
            decode_pkcs8_der(policy, der)
                .map(|sk| sk.expose_raw_bytes().to_vec())
                .ok()
        };

        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ] {
            let ek = ek_from_seed(alg, &seed);
            let other_ek = ek_from_seed(alg, &other_seed);

            // seed form: v1 (no publicKey) and v2 (with publicKey) give the same private key.
            let v1 = encode_pkcs8_seed_der(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let v2 = v2_with_public_key(&v1, &ek);
            let expected = decode_raw(&v1).unwrap_or_else(|| unreachable!());
            assert_eq!(decode_raw(&v2).as_deref(), Some(&expected[..]));
            // v2 with attributes + publicKey is accepted.
            assert_eq!(
                decode_raw(&rebuild(
                    &v1,
                    &[0x01],
                    &[attrs, &public_key_field(&ek)].concat()
                ))
                .as_deref(),
                Some(&expected[..])
            );

            // PEM: both versions import to the same key.
            let pem_v1 = encode_pkcs8_seed_pem(alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let pem_v2 = encode_pem("PRIVATE KEY", &v2)
                .ok()
                .unwrap_or_else(|| unreachable!());
            for pem in [&pem_v1, &pem_v2] {
                let sk = decode_pkcs8_pem(policy, pem)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(sk.expose_raw_bytes(), &expected[..]);
            }

            // expandedKey form with publicKey.
            let sk = decode_pkcs8_der(policy, &v1)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let exp_v1 = encode_pkcs8_expanded_der(&sk)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(
                decode_raw(&v2_with_public_key(&exp_v1, &ek)).as_deref(),
                Some(&expected[..])
            );

            // Rejections: mismatched / truncated publicKey, v1 + publicKey, v2 without publicKey, unknown versions.
            let mut flipped = ek.clone();
            flipped[0] ^= 0x01;
            let rejected = [
                v2_with_public_key(&v1, &flipped),
                v2_with_public_key(&v1, &other_ek),
                v2_with_public_key(&v1, &ek[..ek.len() - 1]),
                v2_with_public_key(&v1, &[]),
                v2_with_public_key(&exp_v1, &other_ek),
                rebuild(&v1, &[0x00], &public_key_field(&ek)),
                rebuild(&v1, &[0x01], &[]),
                rebuild(&v1, &[0x01], attrs),
                rebuild(&v1, &[0x02], &[]),
                rebuild(&v1, &[0x02], &public_key_field(&ek)),
                rebuild(
                    &v1,
                    &[0x01],
                    &[public_key_field(&ek), vec![0x05, 0x00]].concat(),
                ),
            ];
            for der in &rejected {
                assert_eq!(
                    decode_pkcs8_der(policy, der).err(),
                    Some(Error::InvalidDecapsulationKey)
                );
            }
            let bad_pem = encode_pem("PRIVATE KEY", &rejected[1])
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(
                decode_pkcs8_pem(policy, &bad_pem).err(),
                Some(Error::InvalidDecapsulationKey)
            );
        }

        // Policy is still enforced for v2 keys.
        let v1 = encode_pkcs8_seed_der(KemAlgorithm::MlKem512, &seed)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let v2 = v2_with_public_key(&v1, &ek_from_seed(KemAlgorithm::MlKem512, &seed));
        assert_eq!(
            decode_pkcs8_der(SecurityPolicy::CryptrecCategory3Plus, &v2).err(),
            Some(Error::PolicyViolation)
        );
    }

    fn encode_pkcs8_private_key_der_for_test(alg: KemAlgorithm, priv_key_body: &[u8]) -> Vec<u8> {
        let oid = oid_bytes_for(alg).ok().unwrap_or_else(|| unreachable!());
        pkcs8::encode_v1(
            oid,
            priv_key_body.len(),
            Error::InvalidDecapsulationKey,
            |out| {
                out.extend_from_slice(priv_key_body);
                Ok(())
            },
        )
        .ok()
        .unwrap_or_else(|| unreachable!())
    }

    fn encode_pkcs8_both_der_for_test(alg: KemAlgorithm, seed: &[u8], expanded: &[u8]) -> Vec<u8> {
        use crate::codec::pkcs8::test_util::fixture_tlv;

        let mut seq_body = fixture_tlv(TAG_OCTET_STRING, seed);
        seq_body.extend_from_slice(&fixture_tlv(TAG_OCTET_STRING, expanded));
        let both_choice = fixture_tlv(TAG_SEQUENCE, &seq_body);
        encode_pkcs8_private_key_der_for_test(alg, &both_choice)
    }

    #[test]
    fn rfc9935_pkcs8_both_choice_der_pem_and_v2_roundtrip() {
        use crate::codec::pkcs8::test_util::{public_key_field, rebuild, v2_with_public_key};

        let policy = SecurityPolicy::Permissive;
        let seed = [0x5Au8; 64];
        let attrs: &[u8] = &[
            0xA0, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x31, 0x03, 0x0C, 0x01, 0x41,
        ];

        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ] {
            let expected_sk = expand_seed_to_secret(policy, alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let expected_raw = expected_sk.expose_raw_bytes();
            let ek = ek_from_seed(alg, &seed);

            // Valid `both` CHOICE (`SEQUENCE { OCTET STRING(seed), OCTET STRING(expandedKey) }`)
            let both_v1 = encode_pkcs8_both_der_for_test(alg, &seed, expected_raw);
            let decoded = decode_pkcs8_der(policy, &both_v1)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded.algorithm(), alg);
            assert_eq!(decoded.expose_raw_bytes(), expected_raw);

            let both_pem = encode_pem("PRIVATE KEY", &both_v1)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let decoded_pem = decode_pkcs8_pem(policy, &both_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_pem.algorithm(), alg);
            assert_eq!(decoded_pem.expose_raw_bytes(), expected_raw);

            // RFC 5958 v2 `[1] publicKey` (and optional `[0] attributes`) with `both`
            let both_v2 = v2_with_public_key(&both_v1, &ek);
            let decoded_v2 = decode_pkcs8_der(policy, &both_v2)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_v2.expose_raw_bytes(), expected_raw);

            let both_v2_pem = encode_pem("PRIVATE KEY", &both_v2)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let decoded_v2_pem = decode_pkcs8_pem(policy, &both_v2_pem)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_v2_pem.expose_raw_bytes(), expected_raw);

            let both_v2_attrs =
                rebuild(&both_v1, &[0x01], &[attrs, &public_key_field(&ek)].concat());
            let decoded_v2_attrs = decode_pkcs8_der(policy, &both_v2_attrs)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(decoded_v2_attrs.expose_raw_bytes(), expected_raw);
        }

        // Policy enforcement applies to `both` form as well.
        let sk512 = expand_seed_to_secret(policy, KemAlgorithm::MlKem512, &seed)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let both512 =
            encode_pkcs8_both_der_for_test(KemAlgorithm::MlKem512, &seed, sk512.expose_raw_bytes());
        assert_eq!(
            decode_pkcs8_der(SecurityPolicy::CryptrecCategory3Plus, &both512).err(),
            Some(Error::PolicyViolation)
        );
    }

    #[test]
    fn rfc9935_pkcs8_both_choice_rejects_tampering_bad_tags_and_trailing_bytes() {
        use crate::codec::pkcs8::test_util::{
            fixture_tlv, public_key_field, rebuild, v2_with_public_key,
        };

        let policy = SecurityPolicy::Permissive;
        let seed = [0x5Au8; 64];
        let other_seed = [0x5Bu8; 64];

        for alg in [
            KemAlgorithm::MlKem512,
            KemAlgorithm::MlKem768,
            KemAlgorithm::MlKem1024,
        ] {
            let expected_sk = expand_seed_to_secret(policy, alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let expected_raw = expected_sk.expose_raw_bytes();
            let ek = ek_from_seed(alg, &seed);
            let other_ek = ek_from_seed(alg, &other_seed);
            let both_v1 = encode_pkcs8_both_der_for_test(alg, &seed, expected_raw);

            // 1-byte tampering in `expandedKey` (start, middle, end) -> ct_eq_slice mismatch
            for pos in [0usize, expected_raw.len() / 2, expected_raw.len() - 1] {
                let mut tampered_exp = expected_raw.to_vec();
                tampered_exp[pos] ^= 0x01;
                let bad_der = encode_pkcs8_both_der_for_test(alg, &seed, &tampered_exp);
                assert_eq!(
                    decode_pkcs8_der(policy, &bad_der).err(),
                    Some(Error::InvalidDecapsulationKey)
                );
                let bad_pem = encode_pem("PRIVATE KEY", &bad_der)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(
                    decode_pkcs8_pem(policy, &bad_pem).err(),
                    Some(Error::InvalidDecapsulationKey)
                );
            }

            // 1-byte tampering in `seed` while keeping `expandedKey` unchanged -> mismatch
            let mut tampered_seed = seed;
            tampered_seed[0] ^= 0x01;
            let bad_seed_both = encode_pkcs8_both_der_for_test(alg, &tampered_seed, expected_raw);

            // Malformed tags, trailing bytes, wrong lengths, and v1/v2 mismatches
            let mut wrong_t1_body = fixture_tlv(TAG_CONTEXT_0_PRIMITIVE, &seed);
            wrong_t1_body.extend_from_slice(&fixture_tlv(TAG_OCTET_STRING, expected_raw));
            let wrong_t1 = encode_pkcs8_private_key_der_for_test(
                alg,
                &fixture_tlv(TAG_SEQUENCE, &wrong_t1_body),
            );

            let mut wrong_t2_body = fixture_tlv(TAG_OCTET_STRING, &seed);
            wrong_t2_body.extend_from_slice(&fixture_tlv(TAG_BIT_STRING, expected_raw));
            let wrong_t2 = encode_pkcs8_private_key_der_for_test(
                alg,
                &fixture_tlv(TAG_SEQUENCE, &wrong_t2_body),
            );

            let mut trailing_inside_seq_body = fixture_tlv(TAG_OCTET_STRING, &seed);
            trailing_inside_seq_body
                .extend_from_slice(&fixture_tlv(TAG_OCTET_STRING, expected_raw));
            trailing_inside_seq_body.extend_from_slice(&[0x05, 0x00]);
            let trailing_inside_seq = encode_pkcs8_private_key_der_for_test(
                alg,
                &fixture_tlv(TAG_SEQUENCE, &trailing_inside_seq_body),
            );

            let mut valid_seq_body = fixture_tlv(TAG_OCTET_STRING, &seed);
            valid_seq_body.extend_from_slice(&fixture_tlv(TAG_OCTET_STRING, expected_raw));
            let mut trailing_after_seq = fixture_tlv(TAG_SEQUENCE, &valid_seq_body);
            trailing_after_seq.extend_from_slice(&[0x05, 0x00]);
            let trailing_after_choice =
                encode_pkcs8_private_key_der_for_test(alg, &trailing_after_seq);

            let unknown_choice_tag =
                encode_pkcs8_private_key_der_for_test(alg, &fixture_tlv(0x81, &seed));
            let short_seed_both = encode_pkcs8_both_der_for_test(alg, &seed[..63], expected_raw);
            let short_exp_both =
                encode_pkcs8_both_der_for_test(alg, &seed, &expected_raw[..expected_raw.len() - 1]);

            let mut flipped_ek = ek.clone();
            flipped_ek[0] ^= 0x01;

            for bad_der in [
                bad_seed_both,
                wrong_t1,
                wrong_t2,
                trailing_inside_seq,
                trailing_after_choice,
                unknown_choice_tag,
                short_seed_both,
                short_exp_both,
                v2_with_public_key(&both_v1, &flipped_ek),
                v2_with_public_key(&both_v1, &other_ek),
                v2_with_public_key(&both_v1, &ek[..ek.len() - 1]),
                rebuild(&both_v1, &[0x00], &public_key_field(&ek)),
                rebuild(&both_v1, &[0x01], &[]),
            ] {
                assert_eq!(
                    decode_pkcs8_der(policy, &bad_der).err(),
                    Some(Error::InvalidDecapsulationKey)
                );
            }
        }
    }

    #[test]
    fn pem_layout_and_strict_body_decoding() {
        // Line layout: 64-character lines, `\n` endings, and the exact pre-sized length.
        for len in [0usize, 1, 2, 3, 47, 48, 49, 96, 1000] {
            let der: Vec<u8> = (0u8..=255)
                .cycle()
                .take(len)
                .map(|b| b.wrapping_mul(37))
                .collect();
            let pem = encode_pem("PRIVATE KEY", &der)
                .ok()
                .unwrap_or_else(|| unreachable!());
            // Pre-sizing is exact, so the buffer never had to grow (and copy) while encoding.
            assert_eq!(pem.len(), pem.capacity());
            let lines: Vec<&str> = pem.lines().collect();
            assert_eq!(lines.first(), Some(&"-----BEGIN PRIVATE KEY-----"));
            assert_eq!(lines.last(), Some(&"-----END PRIVATE KEY-----"));
            let body = &lines[1..lines.len() - 1];
            assert!(body.iter().all(|l| !l.is_empty() && l.len() <= 64));
            assert!(
                body[..body.len().saturating_sub(1)]
                    .iter()
                    .all(|l| l.len() == 64)
            );
            if len > 0 {
                let decoded = decode_pem("PRIVATE KEY", &pem)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(&*decoded, &der[..]);
            }
        }

        let custom = decode_pem("TEST", "-----BEGIN TEST-----YQ==-----END TEST-----");
        assert_eq!(custom.ok().as_deref(), Some(&b"a"[..]));
        let ok = |pem: &str| decode_pem("PRIVATE KEY", pem).ok().map(|v| v.to_vec());
        // Explanatory text, CRLF line endings, inner whitespace and a following block are fine.
        assert_eq!(
            ok(concat!(
                "intro\r\n",
                "-----BEGIN PRIVATE KEY-----\r\n",
                "Zm9v\r\nYmFy\r\n",
                "-----END PRIVATE KEY-----\r\n",
            )),
            Some(b"foobar".to_vec())
        );
        assert_eq!(
            ok(concat!(
                "-----BEGIN PRIVATE KEY-----\n",
                " Zm9v\tYg==\x0C\n",
                "-----END PRIVATE KEY-----\n",
                "-----BEGIN X-----\n-----END X-----\n",
            )),
            Some(b"foob".to_vec())
        );
        assert_eq!(
            ok("-----BEGIN PRIVATE KEY-----\nZg==\n-----END PRIVATE KEY-----"),
            Some(b"f".to_vec())
        );
        // The wanted block may follow other blocks and text containing `-`. The opening boundary
        // is found exactly where `str::find` would find it.
        let bundle = concat!(
            "key - bundle --\n",
            "-----BEGIN PUBLIC KEY-----\nYmFy\n-----END PUBLIC KEY-----\n",
            "------BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n",
        );
        assert_eq!(ok(bundle), Some(b"foo".to_vec()));
        assert_eq!(
            decode_pem("PUBLIC KEY", bundle).ok().map(|v| v.to_vec()),
            Some(b"bar".to_vec())
        );
        for text in [bundle, "", "-", "no boundary", "-----BEGIN PRIVATE KEY----"] {
            for label in ["PRIVATE KEY", "PUBLIC KEY", "X"] {
                let boundary = format!("-----BEGIN {label}-----");
                assert_eq!(
                    find_boundary(text.as_bytes(), boundary.as_bytes()),
                    text.find(&boundary)
                );
            }
        }
        // Rejected: non-canonical trailing bits, bad padding, invalid characters, empty body,
        // missing / mismatched closing boundary.
        for bad in [
            "-----BEGIN PRIVATE KEY-----\nZh==\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZm9=\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZg=\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZg==Zg==\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZm9v*mFy\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZm9v_mFy\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\n \n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZm9v\n",
            "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PUBLIC KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nZm9v-YmFy\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\nZm9v\n-----END PUBLIC KEY-----\n",
        ] {
            assert!(ok(bad).is_none(), "{bad:?}");
        }
    }
}
