//! RFC 5958 `OneAsymmetricKey` (`PKCS#8` v1 / v2) framing shared by the RFC 9935 (ML-KEM),
//! RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA) private-key codecs.
//!
//! ```text
//! OneAsymmetricKey ::= SEQUENCE {
//!   version                   Version,                 -- v1(0) | v2(1)
//!   privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//!   privateKey                PrivateKey,              -- OCTET STRING
//!   attributes            [0] Attributes OPTIONAL,     -- IMPLICIT SET OF Attribute (0xA0)
//!   ...,
//!   [[2: publicKey        [1] PublicKey OPTIONAL ]],   -- IMPLICIT BIT STRING (0x81)
//!   ...
//! }
//! ```

use quantaegis_core::{Error, Result};

use super::SecretVec;
use crate::rfc9935::{TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, parse_der_tlv};

/// `attributes [0] IMPLICIT SET OF Attribute` (context-specific, constructed).
const TAG_ATTRIBUTES: u8 = 0xA0;
/// `SET` / `SET OF` (universal, constructed) for RFC 5958 `Attribute.attrValues`.
const TAG_SET: u8 = 0x31;
/// `publicKey [1] IMPLICIT BIT STRING` (context-specific, primitive).
pub(crate) const TAG_PUBLIC_KEY: u8 = 0x81;

/// DER contents of `Version` `v1` (0): `publicKey` MUST be absent.
const VERSION_V1: u8 = 0x00;
/// DER contents of `Version` `v2` (1): `publicKey` MUST be present.
const VERSION_V2: u8 = 0x01;

/// Largest content length in the supported DER length forms (three length octets).
const MAX_DER_CONTENT_LEN: usize = 0xFF_FFFF;
/// Largest complete DER element, including a tag and its length field.
pub(crate) const MAX_DER_LEN: usize = MAX_DER_CONTENT_LEN + 5;

/// Length in bytes of the DER tag + definite length header for `content_len` content bytes
/// (same length forms as [`crate::rfc9935::encode_der_tlv`]).
#[inline]
pub(crate) const fn der_header_len(content_len: usize) -> Result<usize> {
    match content_len {
        0..=0x7F => Ok(2),
        0x80..=0xFF => Ok(3),
        0x100..=0xFFFF => Ok(4),
        0x1_0000..=MAX_DER_CONTENT_LEN => Ok(5),
        _ => Err(Error::InvalidLength {
            expected: MAX_DER_CONTENT_LEN,
            actual: content_len,
        }),
    }
}

/// Length in bytes of a complete DER TLV with `content_len` content bytes.
#[inline]
pub(crate) fn der_tlv_len(content_len: usize) -> Result<usize> {
    // Both operands are bounded by the supported length forms.
    Ok(der_header_len(content_len)? + content_len)
}

/// Returns the DER tag + definite length header for `content_len` content bytes and its length.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn der_header(tag: u8, content_len: usize) -> Result<([u8; 5], usize)> {
    let header_len = der_header_len(content_len)?;
    let len = content_len;
    let header = if len < 0x80 {
        [tag, len as u8, 0, 0, 0]
    } else if len <= 0xFF {
        [tag, 0x81, len as u8, 0, 0]
    } else if len <= 0xFFFF {
        [tag, 0x82, (len >> 8) as u8, (len & 0xFF) as u8, 0]
    } else {
        [
            tag,
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ]
    };
    Ok((header, header_len))
}

/// Appends the DER tag + definite length header for `content_len` content bytes to `out`.
#[inline]
pub(crate) fn push_der_header(out: &mut SecretVec, tag: u8, content_len: usize) -> Result<()> {
    let (header, header_len) = der_header(tag, content_len)?;
    out.extend_from_slice(&header[..header_len]);
    Ok(())
}

/// Encodes a `version = v1 (0)` `OneAsymmetricKey` without `attributes` or `publicKey`.
///
/// The whole structure is written straight into one pre-sized buffer that becomes the returned
/// value, so the private key is never copied into an intermediate allocation.
/// `write_private_key` must append exactly `private_key_len` bytes: the contents of the
/// `privateKey` `OCTET STRING`. If it does not, the buffer is wiped and `err` is returned.
pub(crate) fn encode_v1(
    algorithm_oid: &[u8],
    private_key_len: usize,
    err: Error,
    write_private_key: impl FnOnce(&mut SecretVec) -> Result<()>,
) -> Result<Vec<u8>> {
    let oid_tlv_len = der_tlv_len(algorithm_oid.len()).map_err(|_| err)?;
    let alg_id_len = der_tlv_len(oid_tlv_len).map_err(|_| err)?;
    let key_len = der_tlv_len(private_key_len).map_err(|_| err)?;
    let body_len = 3 + alg_id_len + key_len;
    let total_len = der_tlv_len(body_len).map_err(|_| err)?;

    let mut out = SecretVec::with_capacity(total_len);
    push_der_header(&mut out, TAG_SEQUENCE, body_len).map_err(|_| err)?;
    out.extend_from_slice(&[TAG_INTEGER, 0x01, VERSION_V1]);
    push_der_header(&mut out, TAG_SEQUENCE, oid_tlv_len).map_err(|_| err)?;
    push_der_header(&mut out, TAG_OID, algorithm_oid.len()).map_err(|_| err)?;
    out.extend_from_slice(algorithm_oid);
    push_der_header(&mut out, TAG_OCTET_STRING, private_key_len).map_err(|_| err)?;
    write_private_key(&mut out).map_err(|_| err)?;

    if out.len() != total_len {
        return Err(err);
    }
    Ok(out.into_vec())
}

/// Borrowed view of a parsed `OneAsymmetricKey`.
pub(crate) struct OneAsymmetricKey<'a> {
    /// `privateKeyAlgorithm.algorithm` OID contents (`parameters` are required to be absent).
    pub(crate) algorithm_oid: &'a [u8],
    /// Contents of the `privateKey` `OCTET STRING`.
    pub(crate) private_key: &'a [u8],
    /// Contents of the `publicKey` `BIT STRING` without the unused-bits octet, if present.
    pub(crate) public_key: Option<&'a [u8]>,
}

/// Strictly parses a DER `OneAsymmetricKey` per RFC 5958 §2, returning `err` on any violation.
///
/// - `version` must be `v1` (0) or `v2` (1). Other values are rejected: their extension
///   fields are not defined.
/// - Strictly enforces RFC 5958 §2: `version = v1 (0)` MUST NOT include `[1] publicKey`, and
///   `version = v2 (1)` MUST include `[1] publicKey` (`v2` without `publicKey` is rejected).
/// - `privateKeyAlgorithm.parameters` must be absent (RFC 9935 / RFC 9881 / RFC 9909).
/// - `attributes`, if present, must be well-formed RFC 5958 `SET OF Attribute` where each
///   `Attribute` is `SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }`
///   with valid DER TLVs, and is then **ignored** (attributes carry descriptive metadata, not
///   key material).
/// - `publicKey` must use the primitive `[1]` tag and have zero unused bits. Callers MUST check it
///   against the key derived from `privateKey` (this function only parses).
/// - The fields must appear in the order above. Anything after the last field is rejected,
///   including the extension marker's unknown future fields.
pub(crate) fn parse(der: &[u8], err: Error) -> Result<OneAsymmetricKey<'_>> {
    let (seq_tag, body, trailing) = parse_der_tlv(der).map_err(|_| err)?;
    if seq_tag != TAG_SEQUENCE || !trailing.is_empty() {
        return Err(err);
    }

    let (ver_tag, ver_val, rest) = parse_der_tlv(body).map_err(|_| err)?;
    if ver_tag != TAG_INTEGER {
        return Err(err);
    }
    let public_key_required = match ver_val {
        [VERSION_V1] => false,
        [VERSION_V2] => true,
        _ => return Err(err),
    };

    let (alg_tag, alg_body, rest) = parse_der_tlv(rest).map_err(|_| err)?;
    if alg_tag != TAG_SEQUENCE {
        return Err(err);
    }
    let (oid_tag, algorithm_oid, alg_extra) = parse_der_tlv(alg_body).map_err(|_| err)?;
    if oid_tag != TAG_OID || !alg_extra.is_empty() {
        return Err(err);
    }

    let (priv_tag, private_key, mut rest) = parse_der_tlv(rest).map_err(|_| err)?;
    if priv_tag != TAG_OCTET_STRING {
        return Err(err);
    }

    if rest.first() == Some(&TAG_ATTRIBUTES) {
        let (_, attributes, after) = parse_der_tlv(rest).map_err(|_| err)?;
        check_attributes(attributes, err)?;
        rest = after;
    }

    let mut public_key = None;
    if rest.first() == Some(&TAG_PUBLIC_KEY) {
        if !public_key_required {
            return Err(err);
        }
        let (_, bits, after) = parse_der_tlv(rest).map_err(|_| err)?;
        // Key encodings are whole octets: the leading unused-bits count must be zero.
        match bits.split_first() {
            Some((&0, key)) => public_key = Some(key),
            _ => return Err(err),
        }
        rest = after;
    }

    // Strict RFC 5958 §2: version v2 (1) MUST carry `[1] publicKey`.
    if public_key_required && public_key.is_none() {
        return Err(err);
    }

    if !rest.is_empty() {
        return Err(err);
    }
    Ok(OneAsymmetricKey {
        algorithm_oid,
        private_key,
        public_key,
    })
}

/// Checks that `attributes` (the contents of `[0] IMPLICIT SET OF Attribute`) consists strictly of
/// well-formed RFC 5958 `Attribute ::= SEQUENCE { attrType OID, attrValues SET OF AttributeValue }`
/// DER elements. Their values are not interpreted.
fn check_attributes(mut attributes: &[u8], err: Error) -> Result<()> {
    while !attributes.is_empty() {
        let (tag, attr_body, rest) = parse_der_tlv(attributes).map_err(|_| err)?;
        if tag != TAG_SEQUENCE {
            return Err(err);
        }
        let (oid_tag, oid_val, after_oid) = parse_der_tlv(attr_body).map_err(|_| err)?;
        if oid_tag != TAG_OID || oid_val.is_empty() {
            return Err(err);
        }
        let (set_tag, mut set_body, attr_extra) = parse_der_tlv(after_oid).map_err(|_| err)?;
        if set_tag != TAG_SET || !attr_extra.is_empty() {
            return Err(err);
        }
        while !set_body.is_empty() {
            let (_, _, next) = parse_der_tlv(set_body).map_err(|_| err)?;
            set_body = next;
        }
        attributes = rest;
    }
    Ok(())
}

/// Test helpers for building `OneAsymmetricKey` variants from a `v1` encoding.
#[cfg(test)]
pub(crate) mod test_util {
    use super::{TAG_PUBLIC_KEY, TAG_SEQUENCE};
    use crate::rfc9935::{TAG_INTEGER, encode_der_tlv, parse_der_tlv};

    pub(crate) fn fixture_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        encode_der_tlv(tag, value).unwrap_or_else(|_| unreachable!())
    }

    /// Re-encodes a `v1` DER produced by [`super::encode_v1`] with the raw `version` contents
    /// replaced and `trailing_fields` (raw DER) appended after `privateKey`.
    pub(crate) fn rebuild(v1_der: &[u8], version: &[u8], trailing_fields: &[u8]) -> Vec<u8> {
        let (_, body, _) = parse_der_tlv(v1_der).ok().unwrap_or_else(|| unreachable!());
        let (_, _, after_version) = parse_der_tlv(body).ok().unwrap_or_else(|| unreachable!());
        let mut new_body = fixture_tlv(TAG_INTEGER, version);
        new_body.extend_from_slice(after_version);
        new_body.extend_from_slice(trailing_fields);
        fixture_tlv(TAG_SEQUENCE, &new_body)
    }

    /// `publicKey [1] IMPLICIT BIT STRING` field with zero unused bits.
    pub(crate) fn public_key_field(public_key: &[u8]) -> Vec<u8> {
        let mut bits = Vec::with_capacity(1 + public_key.len());
        bits.push(0x00);
        bits.extend_from_slice(public_key);
        fixture_tlv(TAG_PUBLIC_KEY, &bits)
    }

    /// Re-encodes `v1_der` as `version = v2 (1)` carrying `public_key`.
    pub(crate) fn v2_with_public_key(v1_der: &[u8], public_key: &[u8]) -> Vec<u8> {
        rebuild(v1_der, &[0x01], &public_key_field(public_key))
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::fixture_tlv;
    use super::test_util::{public_key_field, rebuild};
    use super::*;

    const ERR: Error = Error::InvalidSigningKey;
    const OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    const ATTRS: &[u8] = &[
        0xA0, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x31, 0x03, 0x0C, 0x01, 0x41,
    ];

    fn sample_v1(private_key: &[u8]) -> Vec<u8> {
        encode_v1(OID, private_key.len(), ERR, |out| {
            out.extend_from_slice(private_key);
            Ok(())
        })
        .ok()
        .unwrap_or_else(|| unreachable!())
    }

    #[test]
    fn der_header_matches_encode_der_tlv_for_all_length_forms() {
        for len in [0usize, 1, 0x7F, 0x80, 0xFF, 0x100, 0x1234, 0xFFFF, 0x1_0000] {
            let value = vec![0xEE; len];
            let tlv = fixture_tlv(0x04, &value);
            let (header, header_len) = der_header(0x04, len).unwrap_or_else(|_| unreachable!());
            assert_eq!(&tlv[..header_len], &header[..header_len]);
            assert_eq!(Ok(tlv.len()), der_tlv_len(len));
            assert_eq!(parse_der_tlv(&tlv), Ok((0x04, value.as_slice(), &[][..])));
        }
        assert_eq!(der_tlv_len(MAX_DER_CONTENT_LEN), Ok(MAX_DER_LEN));
        assert!(der_header(0x04, MAX_DER_CONTENT_LEN + 1).is_err());
        assert!(der_tlv_len(usize::MAX).is_err());
    }

    #[test]
    fn rejects_truncated_or_non_canonical_long_lengths() {
        for invalid in [
            &[0x04, 0x80][..],
            &[0x04, 0x83, 0x01, 0x00][..],
            &[0x04, 0x83, 0x01, 0x00, 0x00][..],
            &[0x04, 0x84, 0x01, 0x00, 0x00, 0x00][..],
        ] {
            assert_eq!(parse_der_tlv(invalid), Err(Error::InvalidEncapsulationKey));
        }
        let mut overlong = vec![0x04, 0x83, 0x00, 0xFF, 0xFF];
        overlong.resize(5 + 0xFFFF, 0);
        assert_eq!(
            parse_der_tlv(&overlong),
            Err(Error::InvalidEncapsulationKey)
        );
    }

    #[test]
    fn encode_v1_rejects_wrong_private_key_length() {
        let res = encode_v1(OID, 4, ERR, |out| {
            out.extend_from_slice(&[1, 2, 3]);
            Ok(())
        });
        assert_eq!(res.err(), Some(ERR));
        assert_eq!(
            encode_v1(OID, MAX_DER_CONTENT_LEN, ERR, |_| unreachable!()).err(),
            Some(ERR)
        );
    }

    #[test]
    fn parses_v1_and_v2_field_combinations() {
        let private_key = [0x11u8; 40];
        let public_key = [0x22u8; 32];
        let v1 = sample_v1(&private_key);

        let parsed = parse(&v1, ERR).ok().unwrap_or_else(|| unreachable!());
        assert_eq!(parsed.algorithm_oid, OID);
        assert_eq!(parsed.private_key, &private_key[..]);
        assert!(parsed.public_key.is_none());

        // v1 with attributes (accepted and ignored).
        let v1_attrs = rebuild(&v1, &[0x00], ATTRS);
        let parsed = parse(&v1_attrs, ERR).ok().unwrap_or_else(|| unreachable!());
        assert_eq!(parsed.private_key, &private_key[..]);
        assert!(parsed.public_key.is_none());

        // v2 with publicKey, and v2 with attributes + publicKey (strict RFC 5958 requires publicKey for v2).
        for trailing in [
            public_key_field(&public_key),
            [ATTRS, &public_key_field(&public_key)].concat(),
        ] {
            let v2 = rebuild(&v1, &[0x01], &trailing);
            let parsed = parse(&v2, ERR).ok().unwrap_or_else(|| unreachable!());
            assert_eq!(parsed.private_key, &private_key[..]);
            assert_eq!(parsed.public_key, Some(&public_key[..]));
        }
    }

    #[test]
    fn rejects_version_and_field_contradictions() {
        let v1 = sample_v1(&[0x11u8; 40]);
        let pk = public_key_field(&[0x22u8; 32]);
        let mut pk_unused_bits = pk.clone();
        pk_unused_bits[2] = 0x01;
        let mut pk_constructed = pk.clone();
        pk_constructed[0] = 0xA1;
        let empty_bits = fixture_tlv(TAG_PUBLIC_KEY, &[]);
        let bad_attrs = [0xA0, 0x03, 0x04, 0x01, 0x00];
        let bad_attr_shape = [0xA0, 0x04, 0x30, 0x02, 0x05, 0x00];

        let cases: [(&[u8], Vec<u8>); 15] = [
            // v1 MUST NOT carry publicKey.
            (&[0x00], pk.clone()),
            // Strict RFC 5958 §2: v2 MUST carry publicKey (missing with or without attributes).
            (&[0x01], Vec::new()),
            (&[0x01], ATTRS.to_vec()),
            // Unknown versions.
            (&[0x02], Vec::new()),
            (&[0x02], pk.clone()),
            (&[0xFF], Vec::new()),
            // Non-minimal INTEGER encodings of 0 / 1.
            (&[0x00, 0x00], Vec::new()),
            (&[0x00, 0x01], pk.clone()),
            // publicKey before attributes (wrong order).
            (&[0x01], [pk.as_slice(), ATTRS].concat()),
            // Malformed publicKey BIT STRING.
            (&[0x01], pk_unused_bits),
            (&[0x01], pk_constructed),
            (&[0x01], empty_bits),
            // Malformed attributes (element not a SEQUENCE or not SEQUENCE { OID, SET }).
            (&[0x01], bad_attrs.to_vec()),
            (&[0x01], [bad_attr_shape.as_slice(), pk.as_slice()].concat()),
            // Trailing data after the last field.
            (&[0x01], [pk.as_slice(), &[0x05, 0x00]].concat()),
        ];
        for (version, trailing) in cases {
            let der = rebuild(&v1, version, &trailing);
            assert_eq!(
                parse(&der, ERR).err(),
                Some(ERR),
                "{version:?} {trailing:02x?}"
            );
        }

        // Duplicate publicKey.
        let der = rebuild(&v1, &[0x01], &[pk.as_slice(), &pk].concat());
        assert_eq!(parse(&der, ERR).err(), Some(ERR));
    }

    #[test]
    fn rejects_algorithm_parameters_and_wrong_outer_tags() {
        let v1 = sample_v1(&[0x11u8; 40]);
        // AlgorithmIdentifier with NULL parameters.
        let mut alg = fixture_tlv(TAG_OID, OID);
        alg.extend_from_slice(&[0x05, 0x00]);
        let mut body = vec![TAG_INTEGER, 0x01, 0x00];
        body.extend_from_slice(&fixture_tlv(TAG_SEQUENCE, &alg));
        body.extend_from_slice(&fixture_tlv(TAG_OCTET_STRING, &[0x11; 40]));
        assert_eq!(
            parse(&fixture_tlv(TAG_SEQUENCE, &body), ERR).err(),
            Some(ERR)
        );

        // Trailing bytes after the outer SEQUENCE.
        let mut trailing = v1.clone();
        trailing.push(0x00);
        assert_eq!(parse(&trailing, ERR).err(), Some(ERR));

        // Outer tag is not SEQUENCE.
        let mut wrong_tag = v1;
        wrong_tag[0] = 0x31;
        assert_eq!(parse(&wrong_tag, ERR).err(), Some(ERR));
    }
}
