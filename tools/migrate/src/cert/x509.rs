//! Pure-Rust X.509 v3 Certificate and `SubjectPublicKeyInfo` (SPKI) parser.
//!
//! Enforces strict DER rules: v3-only extensions, inner/outer signature algorithm equality,
//! duplicate-extension rejection, calendar date validation, RSASSA-PSS hash extraction
//! (RFC 4055 §3.1), and SPKI key-length validation.

use crate::cert::asn1::{
    DerReader, Tlv, decode_bit_string, decode_non_negative_integer, decode_oid, decode_x509_string,
    decode_x509_time, hex_encode, tag, validate_canonical_integer,
};
use crate::error::{MigrateError, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Maximum single X.509 certificate DER size (64 KiB — generous for PQC certs like SLH-DSA).
pub const MAX_SINGLE_CERT_DER: usize = 64 * 1024;

/// Named elliptic curves recognized in SPKI `ECParameters`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EcCurve {
    /// NIST P-256 (`secp256r1` / `prime256v1`, OID `1.2.840.10045.3.1.7`).
    P256,
    /// NIST P-384 (`secp384r1`, OID `1.3.132.0.34`).
    P384,
    /// NIST P-521 (`secp521r1`, OID `1.3.132.0.35`).
    P521,
    /// NIST P-224 (`secp224r1`, OID `1.3.132.0.33`).
    P224,
    /// secp256k1 (OID `1.3.132.0.10`).
    Secp256k1,
    /// Brainpool / other named curve OID.
    OtherNamed(String),
    /// Explicit curve parameters (deprecated in RFC 5480).
    ExplicitParameters,
}

impl EcCurve {
    /// Canonical display name.
    pub fn name(&self) -> String {
        match self {
            Self::P256 => "P-256".to_owned(),
            Self::P384 => "P-384".to_owned(),
            Self::P521 => "P-521".to_owned(),
            Self::P224 => "P-224".to_owned(),
            Self::Secp256k1 => "secp256k1".to_owned(),
            Self::OtherNamed(oid) => format!("OID:{oid}"),
            Self::ExplicitParameters => "explicit".to_owned(),
        }
    }
}

/// Parsed public key classification from `SubjectPublicKeyInfo` (SPKI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKeyInfo {
    /// RSA public key with exact modulus bit length, RFC 8603 §3 exponent validity
    /// (`e` odd and `2^16 < e < 2^256`), and RFC 8603 §5.4.2 SPKI form (`rsaEncryption` + `NULL`).
    Rsa {
        bits: u32,
        exponent_cnsa1_ok: bool,
        spki_rsa_encryption_null: bool,
    },
    /// ECDSA public key with named curve.
    Ecdsa { curve: EcCurve },
    /// Ed25519 (`1.3.101.112`).
    Ed25519,
    /// Ed448 (`1.3.101.113`).
    Ed448,
    /// DSA (`1.2.840.10040.4.1`) — legacy/deprecated.
    Dsa { bits: Option<u32> },
    /// NIST FIPS 204 ML-DSA (RFC 9881).
    MlDsa { variant: &'static str },
    /// NIST FIPS 205 SLH-DSA (RFC 9909).
    SlhDsa { variant: &'static str },
    /// NIST FIPS 203 ML-KEM (RFC 9935).
    MlKem { variant: &'static str },
    /// IETF LAMPS RFC 10073 Composite `MLDSA65-Ed25519-SHA512`.
    CompositeMlDsa65Ed25519,
    /// Unrecognized SPKI algorithm OID.
    Unknown { oid: String },
}

impl PublicKeyInfo {
    /// Human-readable canonical label (e.g., `ECDSA P-256`, `RSA-3072`, `ML-DSA-65`).
    pub fn display_name(&self) -> String {
        match self {
            Self::Rsa { bits, .. } => format!("RSA-{bits}"),
            Self::Ecdsa { curve } => format!("ECDSA {}", curve.name()),
            Self::Ed25519 => "Ed25519".to_owned(),
            Self::Ed448 => "Ed448".to_owned(),
            Self::Dsa { bits: Some(b) } => format!("DSA-{b}"),
            Self::Dsa { bits: None } => "DSA".to_owned(),
            Self::MlDsa { variant } | Self::SlhDsa { variant } | Self::MlKem { variant } => {
                (*variant).to_owned()
            }
            Self::CompositeMlDsa65Ed25519 => "MLDSA65-Ed25519-SHA512".to_owned(),
            Self::Unknown { oid } => format!("Unknown({oid})"),
        }
    }

    /// Returns `true` if this public key is ECDSA P-256 (`secp256r1`).
    pub const fn is_ecdsa_p256(&self) -> bool {
        matches!(
            self,
            Self::Ecdsa {
                curve: EcCurve::P256
            }
        )
    }

    /// Returns `true` if this public key is post-quantum or PQ/classical hybrid.
    pub const fn is_pqc_or_hybrid(&self) -> bool {
        matches!(
            self,
            Self::MlDsa { .. }
                | Self::SlhDsa { .. }
                | Self::MlKem { .. }
                | Self::CompositeMlDsa65Ed25519
        )
    }

    /// Returns `true` if the SPKI algorithm OID or named EC curve OID is unrecognized.
    pub const fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::Unknown { .. }
                | Self::Ecdsa {
                    curve: EcCurve::OtherNamed(_)
                }
        )
    }
}

/// Hash digest associated with an X.509 signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureDigest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    /// Scheme has an intrinsic digest (Ed25519, Ed448, ML-DSA, SLH-DSA, RFC 10073 composite).
    Intrinsic,
    /// Unrecognized signature algorithm or digest OID.
    Unknown,
}

/// Decoded RFC 4055 §3.1 `RSASSA-PSS-params` (with RFC 4055 defaults applied when omitted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPssParams {
    /// `[0]` hashAlgorithm digest (defaults to `Sha1`).
    pub hash_digest: SignatureDigest,
    /// `[1]` maskGenAlgorithm OID (defaults to `id-mgf1` `1.2.840.113549.1.1.8`).
    pub mgf_oid: String,
    /// Underlying hash digest of MGF1 (defaults to `Sha1`).
    pub mgf_hash_digest: SignatureDigest,
    /// `[2]` saltLength in bytes (defaults to `20`).
    pub salt_length: u64,
    /// `[3]` trailerField (defaults to `1`).
    pub trailer_field: u64,
}

/// Parsed X.509 signature algorithm classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureAlgInfo {
    /// Raw dotted-decimal OID.
    pub oid: String,
    /// Human-readable canonical name (including PSS hash when applicable).
    pub name: String,
    /// Underlying hash digest classification.
    pub digest: SignatureDigest,
    /// Decoded `RSASSA-PSS-params` when `oid == 1.2.840.113549.1.1.10`.
    pub pss_params: Option<RsaPssParams>,
    /// `true` if the signature uses a cryptographically broken hash (MD5 or SHA-1).
    pub is_weak_hash: bool,
    /// `true` if the signature algorithm OID or PSS parameter OID is unrecognized.
    pub is_unknown: bool,
}

/// Parsed X.509 Distinguished Name retaining raw DER for exact issuer/subject comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistinguishedName {
    /// Human-readable `CN=..., O=..., C=...` summary.
    pub display: String,
    /// Raw DER bytes of the `Name` SEQUENCE for exact matching.
    pub raw_der: Vec<u8>,
}

/// Fully parsed X.509 certificate metadata.
#[derive(Clone, Debug)]
pub struct CertInfo {
    /// X.509 version (`1`, `2`, or `3`).
    pub version: u8,
    /// Hex-encoded serial number.
    pub serial_hex: String,
    /// Signature algorithm used by the issuer to sign this certificate.
    pub signature_algorithm: SignatureAlgInfo,
    /// Certificate issuer DN.
    pub issuer: DistinguishedName,
    /// Certificate subject DN.
    pub subject: DistinguishedName,
    /// Validity start in ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_before: String,
    /// Validity end in ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_after: String,
    /// Subject public key classification.
    pub public_key: PublicKeyInfo,
    /// Raw SPKI `subjectPublicKey` bit-string bytes (used for verifiable signatures).
    pub spki_key_bytes: Vec<u8>,
    /// Raw DER `TBSCertificate` bytes (signed payload).
    pub tbs_raw: Vec<u8>,
    /// Raw signature bytes from outer `signatureValue` BIT STRING.
    pub signature_raw: Vec<u8>,
    /// `BasicConstraints` `cA` flag if extension is present.
    pub is_ca: Option<bool>,
    /// `BasicConstraints` `pathLenConstraint` if present.
    pub path_len: Option<u32>,
    /// Decoded `KeyUsage` flag names (`None` when extension is absent).
    pub key_usage: Option<Vec<String>>,
    /// Decoded `ExtendedKeyUsage` names / OIDs.
    pub ext_key_usage: Vec<String>,
    /// Hex-encoded `SubjectKeyIdentifier` (if present).
    pub ski_hex: Option<String>,
    /// Hex-encoded `AuthorityKeyIdentifier.keyIdentifier` (if present).
    pub aki_key_id_hex: Option<String>,
    /// DNS names from `SubjectAlternativeName`.
    pub san_dns: Vec<String>,
    /// SHA-256 fingerprint of the complete DER certificate.
    pub sha256_fingerprint: String,
    /// `true` if `issuer.raw_der == subject.raw_der`.
    pub is_self_issued: bool,
}

/// Parses a single DER-encoded X.509 certificate with strict structural validation.
pub fn parse_certificate_der(der: &[u8]) -> Result<CertInfo> {
    if der.is_empty() || der.len() > MAX_SINGLE_CERT_DER {
        return Err(MigrateError::InvalidInput(format!(
            "X.509 DER certificate size {} out of bounds (1..={MAX_SINGLE_CERT_DER})",
            der.len()
        )));
    }
    let fp = Sha256::digest(der);
    let sha256_fingerprint = hex_encode(&fp);

    let mut root = DerReader::new(der);
    let cert_seq = root.expect_tag(tag::SEQUENCE)?;
    root.finish()?;

    let mut cert_reader = root.nested(cert_seq.value)?;
    let tbs_tlv = cert_reader.expect_tag(tag::SEQUENCE)?;
    let outer_sig_alg_tlv = cert_reader.expect_tag(tag::SEQUENCE)?;
    let sig_bits_tlv = cert_reader.expect_tag(tag::BIT_STRING)?;
    cert_reader.finish()?;

    let (sig_unused, sig_bytes) = decode_bit_string(sig_bits_tlv.value)?;
    if sig_unused != 0 || sig_bytes.is_empty() {
        return Err(MigrateError::InvalidInput(
            "certificate signatureValue is empty or has non-zero unused bits".to_owned(),
        ));
    }
    let outer_sig_alg = parse_algorithm_identifier(&cert_reader, outer_sig_alg_tlv.value)?;

    let mut tbs = cert_reader.nested(tbs_tlv.value)?;
    let version = if tbs.peek_tag() == Some(0xA0) {
        let ver_wrap = tbs.expect_tag(0xA0)?;
        let mut ver_r = tbs.nested(ver_wrap.value)?;
        let ver_int = ver_r.expect_tag(tag::INTEGER)?;
        ver_r.finish()?;
        let mag = decode_non_negative_integer(ver_int.value)?;
        match mag {
            [0] => 1,
            [1] => 2,
            [2] => 3,
            _ => {
                return Err(MigrateError::InvalidInput(
                    "unsupported X.509 version".to_owned(),
                ));
            }
        }
    } else {
        1
    };

    let serial_tlv = tbs.expect_tag(tag::INTEGER)?;
    validate_canonical_integer(serial_tlv.value)?;
    let serial_hex = hex_encode(serial_tlv.value);

    let tbs_sig_alg_tlv = tbs.expect_tag(tag::SEQUENCE)?;
    if tbs_sig_alg_tlv.raw != outer_sig_alg_tlv.raw {
        return Err(MigrateError::InvalidInput(
            "mismatched inner TBSCertificate.signature and outer signatureAlgorithm".to_owned(),
        ));
    }

    let issuer_tlv = tbs.expect_tag(tag::SEQUENCE)?;
    let issuer = parse_dn(&tbs, issuer_tlv)?;

    let validity_tlv = tbs.expect_tag(tag::SEQUENCE)?;
    let mut val_r = tbs.nested(validity_tlv.value)?;
    let not_before_tlv = val_r.read_tlv()?;
    let not_after_tlv = val_r.read_tlv()?;
    val_r.finish()?;
    let not_before = decode_x509_time(not_before_tlv)?;
    let not_after = decode_x509_time(not_after_tlv)?;
    if not_before > not_after {
        return Err(MigrateError::InvalidInput(
            "X.509 validity notBefore is after notAfter".to_owned(),
        ));
    }

    let subject_tlv = tbs.expect_tag(tag::SEQUENCE)?;
    let subject = parse_dn(&tbs, subject_tlv)?;

    let spki_tlv = tbs.expect_tag(tag::SEQUENCE)?;
    let (public_key, spki_key_bytes) = parse_spki_value(&tbs, spki_tlv.value)?;

    let mut is_ca = None;
    let mut path_len = None;
    let mut key_usage: Option<Vec<String>> = None;
    let mut ext_key_usage = Vec::new();
    let mut ski_hex = None;
    let mut aki_key_id_hex = None;
    let mut san_dns = Vec::new();
    let mut seen_ext_oids: BTreeSet<String> = BTreeSet::new();
    let mut seen_issuer_uid = false;
    let mut seen_subject_uid = false;
    let mut seen_extensions = false;

    while !tbs.is_empty() {
        let next = tbs.read_tlv()?;
        match next.tag {
            0x81 => {
                if version < 2 {
                    return Err(MigrateError::InvalidInput(
                        "issuerUniqueID requires X.509 v2 or v3".to_owned(),
                    ));
                }
                if seen_issuer_uid || seen_subject_uid || seen_extensions {
                    return Err(MigrateError::InvalidInput(
                        "duplicate or out-of-order issuerUniqueID [1] in TBSCertificate".to_owned(),
                    ));
                }
                seen_issuer_uid = true;
            }
            0x82 => {
                if version < 2 {
                    return Err(MigrateError::InvalidInput(
                        "subjectUniqueID requires X.509 v2 or v3".to_owned(),
                    ));
                }
                if seen_subject_uid || seen_extensions {
                    return Err(MigrateError::InvalidInput(
                        "duplicate or out-of-order subjectUniqueID [2] in TBSCertificate"
                            .to_owned(),
                    ));
                }
                seen_subject_uid = true;
            }
            0xA3 => {
                if version < 3 {
                    return Err(MigrateError::InvalidInput(
                        "X.509 extensions [3] are forbidden in v1/v2 certificates".to_owned(),
                    ));
                }
                if seen_extensions {
                    return Err(MigrateError::InvalidInput(
                        "duplicate extensions [3] block in TBSCertificate".to_owned(),
                    ));
                }
                seen_extensions = true;
                let mut ext_wrap = tbs.nested(next.value)?;
                let exts_seq = ext_wrap.expect_tag(tag::SEQUENCE)?;
                ext_wrap.finish()?;
                let mut exts = ext_wrap.nested(exts_seq.value)?;
                while !exts.is_empty() {
                    let ext_tlv = exts.expect_tag(tag::SEQUENCE)?;
                    let mut er = exts.nested(ext_tlv.value)?;
                    let oid_tlv = er.expect_tag(tag::OID)?;
                    let oid = decode_oid(oid_tlv.value)?;
                    if !seen_ext_oids.insert(oid.clone()) {
                        return Err(MigrateError::InvalidInput(format!(
                            "duplicate X.509 extension OID {oid}"
                        )));
                    }
                    if er.peek_tag() == Some(tag::BOOLEAN) {
                        let b = er.expect_tag(tag::BOOLEAN)?;
                        if b.value.len() != 1 || !matches!(b.value[0], 0x00 | 0xFF) {
                            return Err(MigrateError::InvalidInput(
                                "non-canonical DER BOOLEAN in extension".to_owned(),
                            ));
                        }
                    }
                    let val_octets = er.expect_tag(tag::OCTET_STRING)?;
                    er.finish()?;
                    parse_extension(
                        &er,
                        &oid,
                        val_octets.value,
                        &mut is_ca,
                        &mut path_len,
                        &mut key_usage,
                        &mut ext_key_usage,
                        &mut ski_hex,
                        &mut aki_key_id_hex,
                        &mut san_dns,
                    )?;
                }
            }
            _ => {
                return Err(MigrateError::InvalidInput(format!(
                    "unexpected tag 0x{:02x} in TBSCertificate",
                    next.tag
                )));
            }
        }
    }

    let is_self_issued = issuer.raw_der == subject.raw_der;
    Ok(CertInfo {
        version,
        serial_hex,
        signature_algorithm: outer_sig_alg,
        issuer,
        subject,
        not_before,
        not_after,
        public_key,
        spki_key_bytes,
        tbs_raw: tbs_tlv.raw.to_vec(),
        signature_raw: sig_bytes.to_vec(),
        is_ca,
        path_len,
        key_usage,
        ext_key_usage,
        ski_hex,
        aki_key_id_hex,
        san_dns,
        sha256_fingerprint,
        is_self_issued,
    })
}

/// Parses a standalone DER-encoded `SubjectPublicKeyInfo` (`PUBLIC KEY` PEM payload).
pub fn parse_spki_der(der: &[u8]) -> Result<PublicKeyInfo> {
    if der.is_empty() || der.len() > MAX_SINGLE_CERT_DER {
        return Err(MigrateError::InvalidInput(
            "SPKI DER size out of bounds".to_owned(),
        ));
    }
    let mut root = DerReader::new(der);
    let seq = root.expect_tag(tag::SEQUENCE)?;
    root.finish()?;
    let (pk, _) = parse_spki_value(&root, seq.value)?;
    Ok(pk)
}

fn parse_spki_value(parent: &DerReader<'_>, value: &[u8]) -> Result<(PublicKeyInfo, Vec<u8>)> {
    let mut spki = parent.nested(value)?;
    let alg_seq = spki.expect_tag(tag::SEQUENCE)?;
    let key_bits_tlv = spki.expect_tag(tag::BIT_STRING)?;
    spki.finish()?;

    let mut alg_r = spki.nested(alg_seq.value)?;
    let oid_tlv = alg_r.expect_tag(tag::OID)?;
    let alg_oid = decode_oid(oid_tlv.value)?;
    let alg_param = if alg_r.is_empty() {
        None
    } else {
        Some(alg_r.read_tlv()?)
    };
    alg_r.finish()?;

    let (unused, key_bytes) = decode_bit_string(key_bits_tlv.value)?;
    if unused != 0 || key_bytes.is_empty() {
        return Err(MigrateError::InvalidInput(
            "SPKI subjectPublicKey is empty or has non-zero unused bits".to_owned(),
        ));
    }

    let pk = match alg_oid.as_str() {
        // rsaEncryption / RSASSA-PSS
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let mut kr = spki.nested(key_bytes)?;
            let rsa_seq = kr.expect_tag(tag::SEQUENCE)?;
            kr.finish()?;
            let mut rr = kr.nested(rsa_seq.value)?;
            let modulus_tlv = rr.expect_tag(tag::INTEGER)?;
            let exp_tlv = rr.expect_tag(tag::INTEGER)?;
            rr.finish()?;
            let mag = decode_non_negative_integer(modulus_tlv.value)?;
            let exp = decode_non_negative_integer(exp_tlv.value)?;
            let bits = bit_length(mag);
            if bits < 128 {
                return Err(MigrateError::InvalidInput(
                    "invalid RSA modulus length in SPKI".to_owned(),
                ));
            }
            let spki_rsa_encryption_null = alg_oid == "1.2.840.113549.1.1.1"
                && alg_param.is_some_and(|p| p.tag == tag::NULL && p.value.is_empty());
            PublicKeyInfo::Rsa {
                bits,
                exponent_cnsa1_ok: is_cnsa1_rsa_exponent(exp),
                spki_rsa_encryption_null,
            }
        }
        // id-ecPublicKey
        "1.2.840.10045.2.1" => {
            let curve = match alg_param {
                Some(tlv) if tlv.tag == tag::OID => match decode_oid(tlv.value)?.as_str() {
                    "1.2.840.10045.3.1.7" => EcCurve::P256,
                    "1.3.132.0.34" => EcCurve::P384,
                    "1.3.132.0.35" => EcCurve::P521,
                    "1.3.132.0.33" => EcCurve::P224,
                    "1.3.132.0.10" => EcCurve::Secp256k1,
                    other => EcCurve::OtherNamed(other.to_owned()),
                },
                Some(tlv) if tlv.tag == tag::SEQUENCE => EcCurve::ExplicitParameters,
                _ => {
                    return Err(MigrateError::InvalidInput(
                        "ECDSA SPKI missing curve parameter".to_owned(),
                    ));
                }
            };
            validate_ec_point_len(&curve, key_bytes)?;
            PublicKeyInfo::Ecdsa { curve }
        }
        "1.3.101.112" => {
            if key_bytes.len() != 32 {
                return Err(MigrateError::InvalidInput(
                    "Ed25519 SPKI key must be 32 bytes".to_owned(),
                ));
            }
            PublicKeyInfo::Ed25519
        }
        "1.3.101.113" => {
            if key_bytes.len() != 57 {
                return Err(MigrateError::InvalidInput(
                    "Ed448 SPKI key must be 57 bytes".to_owned(),
                ));
            }
            PublicKeyInfo::Ed448
        }
        "1.2.840.10040.4.1" => {
            let bits = alg_param.and_then(|p| {
                if p.tag != tag::SEQUENCE {
                    return None;
                }
                let mut pr = spki.nested(p.value).ok()?;
                let p_int = pr.expect_tag(tag::INTEGER).ok()?;
                let mag = decode_non_negative_integer(p_int.value).ok()?;
                Some(bit_length(mag))
            });
            PublicKeyInfo::Dsa { bits }
        }
        // RFC 9881 ML-DSA (exact lengths: 1312, 1952, 2592)
        "2.16.840.1.101.3.4.3.17" => {
            require_exact_len(key_bytes, 1312, "ML-DSA-44")?;
            PublicKeyInfo::MlDsa {
                variant: "ML-DSA-44",
            }
        }
        "2.16.840.1.101.3.4.3.18" => {
            require_exact_len(key_bytes, 1952, "ML-DSA-65")?;
            PublicKeyInfo::MlDsa {
                variant: "ML-DSA-65",
            }
        }
        "2.16.840.1.101.3.4.3.19" => {
            require_exact_len(key_bytes, 2592, "ML-DSA-87")?;
            PublicKeyInfo::MlDsa {
                variant: "ML-DSA-87",
            }
        }
        // RFC 9909 SLH-DSA-SHAKE (exact lengths: 32, 48, 64)
        "2.16.840.1.101.3.4.3.26" => {
            require_exact_len(key_bytes, 32, "SLH-DSA-SHAKE-128s")?;
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-128s",
            }
        }
        "2.16.840.1.101.3.4.3.27" => {
            require_exact_len(key_bytes, 32, "SLH-DSA-SHAKE-128f")?;
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-128f",
            }
        }
        "2.16.840.1.101.3.4.3.28" => {
            require_exact_len(key_bytes, 48, "SLH-DSA-SHAKE-192s")?;
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-192s",
            }
        }
        "2.16.840.1.101.3.4.3.29" => {
            require_exact_len(key_bytes, 48, "SLH-DSA-SHAKE-192f")?;
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-192f",
            }
        }
        "2.16.840.1.101.3.4.3.30" => {
            require_exact_len(key_bytes, 64, "SLH-DSA-SHAKE-256s")?;
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-256s",
            }
        }
        "2.16.840.1.101.3.4.3.31" => {
            require_exact_len(key_bytes, 64, "SLH-DSA-SHAKE-256f")?;
            PublicKeyInfo::SlhDsa {
                variant: "SLH-DSA-SHAKE-256f",
            }
        }
        // RFC 9935 ML-KEM (exact lengths: 800, 1184, 1568)
        "2.16.840.1.101.3.4.4.1" => {
            require_exact_len(key_bytes, 800, "ML-KEM-512")?;
            PublicKeyInfo::MlKem {
                variant: "ML-KEM-512",
            }
        }
        "2.16.840.1.101.3.4.4.2" => {
            require_exact_len(key_bytes, 1184, "ML-KEM-768")?;
            PublicKeyInfo::MlKem {
                variant: "ML-KEM-768",
            }
        }
        "2.16.840.1.101.3.4.4.3" => {
            require_exact_len(key_bytes, 1568, "ML-KEM-1024")?;
            PublicKeyInfo::MlKem {
                variant: "ML-KEM-1024",
            }
        }
        // RFC 10073 id-MLDSA65-Ed25519-SHA512 (1952 + 32 = 1984 bytes)
        "1.3.6.1.5.5.7.6.48" => {
            require_exact_len(key_bytes, 1984, "MLDSA65-Ed25519-SHA512")?;
            PublicKeyInfo::CompositeMlDsa65Ed25519
        }
        _ => PublicKeyInfo::Unknown { oid: alg_oid },
    };

    Ok((pk, key_bytes.to_vec()))
}

fn require_exact_len(bytes: &[u8], expected: usize, name: &str) -> Result<()> {
    if bytes.len() != expected {
        return Err(MigrateError::InvalidInput(format!(
            "{name} SPKI public key length {} != expected {expected}",
            bytes.len()
        )));
    }
    Ok(())
}

fn validate_ec_point_len(curve: &EcCurve, key_bytes: &[u8]) -> Result<()> {
    let expected = match curve {
        EcCurve::P256 | EcCurve::Secp256k1 => Some((33usize, 65usize)),
        EcCurve::P384 => Some((49usize, 97usize)),
        EcCurve::P521 => Some((67usize, 133usize)),
        EcCurve::P224 => Some((29usize, 57usize)),
        EcCurve::OtherNamed(_) | EcCurve::ExplicitParameters => None,
    };
    if let Some((compressed, uncompressed)) = expected {
        let ok = (key_bytes.len() == uncompressed && key_bytes[0] == 0x04)
            || (key_bytes.len() == compressed && matches!(key_bytes[0], 0x02 | 0x03));
        if !ok {
            return Err(MigrateError::InvalidInput(format!(
                "invalid EC point encoding/length ({}) for {}",
                key_bytes.len(),
                curve.name()
            )));
        }
    }
    Ok(())
}

/// Checks RFC 8603 §3 RSA public exponent requirement: odd and strictly `2^16 < e < 2^256`.
pub fn is_cnsa1_rsa_exponent(big_endian_unsigned: &[u8]) -> bool {
    let mut slice = big_endian_unsigned;
    while let Some((&0, rest)) = slice.split_first() {
        slice = rest;
    }
    let Some(&last) = slice.last() else {
        return false;
    };
    if (last & 1) == 0 {
        return false;
    }
    let bits = bit_length(slice);
    // Odd integers with 17..=256 bits are strictly in (2^16, 2^256): min is 65537, max is 2^256 - 1.
    (17..=256).contains(&bits)
}

fn bit_length(big_endian_unsigned: &[u8]) -> u32 {
    let mut slice = big_endian_unsigned;
    while let Some((&0, rest)) = slice.split_first() {
        slice = rest;
    }
    let Some(&first) = slice.first() else {
        return 0;
    };
    let top_bits = 8 - first.leading_zeros();
    let tail_bits = u32::try_from(slice.len().saturating_sub(1))
        .unwrap_or(u32::MAX)
        .saturating_mul(8);
    tail_bits.saturating_add(top_bits)
}

fn parse_algorithm_identifier(parent: &DerReader<'_>, value: &[u8]) -> Result<SignatureAlgInfo> {
    let mut r = parent.nested(value)?;
    let oid_tlv = r.expect_tag(tag::OID)?;
    let oid = decode_oid(oid_tlv.value)?;
    let param = if r.is_empty() {
        None
    } else {
        Some(r.read_tlv()?)
    };
    r.finish()?;

    // RFC 4055 §3.1: RSASSA-PSS parameters (hashAlgorithm/MGF1 default to SHA-1, salt=20, trailer=1)
    if oid == "1.2.840.113549.1.1.10" {
        let (pss, hash_label, is_weak, is_unk) = parse_rsassa_pss_params(&r, param)?;
        return Ok(SignatureAlgInfo {
            oid,
            name: format!("RSASSA-PSS({hash_label})"),
            digest: pss.hash_digest,
            pss_params: Some(pss),
            is_weak_hash: is_weak,
            is_unknown: is_unk,
        });
    }

    let (name, digest, is_weak_hash, is_unknown) = match oid.as_str() {
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", SignatureDigest::Md5, true, false),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", SignatureDigest::Sha1, true, false),
        "1.2.840.113549.1.1.11" => (
            "sha256WithRSAEncryption",
            SignatureDigest::Sha256,
            false,
            false,
        ),
        "1.2.840.113549.1.1.12" => (
            "sha384WithRSAEncryption",
            SignatureDigest::Sha384,
            false,
            false,
        ),
        "1.2.840.113549.1.1.13" => (
            "sha512WithRSAEncryption",
            SignatureDigest::Sha512,
            false,
            false,
        ),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", SignatureDigest::Sha1, true, false),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", SignatureDigest::Sha256, false, false),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", SignatureDigest::Sha384, false, false),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", SignatureDigest::Sha512, false, false),
        "1.3.101.112" => ("Ed25519", SignatureDigest::Intrinsic, false, false),
        "1.3.101.113" => ("Ed448", SignatureDigest::Intrinsic, false, false),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", SignatureDigest::Intrinsic, false, false),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", SignatureDigest::Intrinsic, false, false),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", SignatureDigest::Intrinsic, false, false),
        "2.16.840.1.101.3.4.3.26" => (
            "SLH-DSA-SHAKE-128s",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        "2.16.840.1.101.3.4.3.27" => (
            "SLH-DSA-SHAKE-128f",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        "2.16.840.1.101.3.4.3.28" => (
            "SLH-DSA-SHAKE-192s",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        "2.16.840.1.101.3.4.3.29" => (
            "SLH-DSA-SHAKE-192f",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        "2.16.840.1.101.3.4.3.30" => (
            "SLH-DSA-SHAKE-256s",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        "2.16.840.1.101.3.4.3.31" => (
            "SLH-DSA-SHAKE-256f",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        "1.3.6.1.5.5.7.6.48" => (
            "MLDSA65-Ed25519-SHA512",
            SignatureDigest::Intrinsic,
            false,
            false,
        ),
        _ => (oid.as_str(), SignatureDigest::Unknown, false, true),
    };
    Ok(SignatureAlgInfo {
        oid: oid.clone(),
        name: name.to_owned(),
        digest,
        pss_params: None,
        is_weak_hash,
        is_unknown,
    })
}

fn classify_hash_oid(oid: &str) -> (SignatureDigest, String, bool, bool) {
    match oid {
        "1.2.840.113549.2.5" => (SignatureDigest::Md5, "MD5".to_owned(), true, false),
        "1.3.14.3.2.26" => (SignatureDigest::Sha1, "SHA-1".to_owned(), true, false),
        "2.16.840.1.101.3.4.2.1" => (SignatureDigest::Sha256, "SHA-256".to_owned(), false, false),
        "2.16.840.1.101.3.4.2.2" => (SignatureDigest::Sha384, "SHA-384".to_owned(), false, false),
        "2.16.840.1.101.3.4.2.3" => (SignatureDigest::Sha512, "SHA-512".to_owned(), false, false),
        other => (
            SignatureDigest::Unknown,
            format!("OID:{other}"),
            false,
            true,
        ),
    }
}

fn decode_u64_be(mag: &[u8]) -> Result<u64> {
    let mut slice = mag;
    while let Some((&0, rest)) = slice.split_first() {
        slice = rest;
    }
    if slice.len() > 8 {
        return Err(MigrateError::InvalidInput(
            "RSASSA-PSS integer parameter exceeds u64".to_owned(),
        ));
    }
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

fn parse_rsassa_pss_params(
    parent: &DerReader<'_>,
    param: Option<Tlv<'_>>,
) -> Result<(RsaPssParams, String, bool, bool)> {
    // Per RFC 4055 §3.1: defaults are hash=SHA-1, maskGen=MGF1(SHA-1), saltLength=20, trailerField=1.
    let mut pss = RsaPssParams {
        hash_digest: SignatureDigest::Sha1,
        mgf_oid: "1.2.840.113549.1.1.8".to_owned(),
        mgf_hash_digest: SignatureDigest::Sha1,
        salt_length: 20,
        trailer_field: 1,
    };
    let Some(p_tlv) = param else {
        return Ok((pss, "SHA-1-default".to_owned(), true, false));
    };
    if p_tlv.tag != tag::SEQUENCE {
        return Err(MigrateError::InvalidInput(
            "RSASSA-PSS parameters must be a SEQUENCE".to_owned(),
        ));
    }
    let mut seq = parent.nested(p_tlv.value)?;
    let mut hash_label = "SHA-1-default".to_owned();
    let mut is_weak = true;
    let mut is_unk = false;

    if seq.peek_tag() == Some(0xA0) {
        let h_wrap = seq.expect_tag(0xA0)?;
        let mut hw = seq.nested(h_wrap.value)?;
        let h_alg = hw.expect_tag(tag::SEQUENCE)?;
        hw.finish()?;
        let mut ha = hw.nested(h_alg.value)?;
        let h_oid_tlv = ha.expect_tag(tag::OID)?;
        let h_oid = decode_oid(h_oid_tlv.value)?;
        if !ha.is_empty() {
            let _ = ha.read_tlv()?;
        }
        ha.finish()?;
        let (d, lbl, weak, unk) = classify_hash_oid(&h_oid);
        pss.hash_digest = d;
        hash_label = lbl;
        is_weak = weak;
        is_unk = unk;
    }
    // Validate and extract RFC 4055 §3.1 [1] maskGenAlgorithm, [2] saltLength, [3] trailerField.
    if seq.peek_tag() == Some(0xA1) {
        let m_wrap = seq.expect_tag(0xA1)?;
        let mut mw = seq.nested(m_wrap.value)?;
        let m_alg = mw.expect_tag(tag::SEQUENCE)?;
        mw.finish()?;
        let mut ma = mw.nested(m_alg.value)?;
        let m_oid_tlv = ma.expect_tag(tag::OID)?;
        let m_oid = decode_oid(m_oid_tlv.value)?;
        pss.mgf_oid.clone_from(&m_oid);
        if m_oid == "1.2.840.113549.1.1.8" {
            // id-mgf1: parameter MUST be HashAlgorithm AlgorithmIdentifier SEQUENCE
            let mgf_param = ma.expect_tag(tag::SEQUENCE)?;
            ma.finish()?;
            let mut mha = ma.nested(mgf_param.value)?;
            let mgf_hash_tlv = mha.expect_tag(tag::OID)?;
            let mgf_hash_oid = decode_oid(mgf_hash_tlv.value)?;
            if !mha.is_empty() {
                let _ = mha.read_tlv()?;
            }
            mha.finish()?;
            let (md, _, _, munk) = classify_hash_oid(&mgf_hash_oid);
            pss.mgf_hash_digest = md;
            if munk {
                is_unk = true;
            }
        } else {
            if !ma.is_empty() {
                let _ = ma.read_tlv()?;
            }
            ma.finish()?;
            pss.mgf_hash_digest = SignatureDigest::Unknown;
            is_unk = true;
        }
    }
    if seq.peek_tag() == Some(0xA2) {
        let s_wrap = seq.expect_tag(0xA2)?;
        let mut sw = seq.nested(s_wrap.value)?;
        let s_int = sw.expect_tag(tag::INTEGER)?;
        sw.finish()?;
        let mag = decode_non_negative_integer(s_int.value)?;
        pss.salt_length = decode_u64_be(mag)?;
    }
    if seq.peek_tag() == Some(0xA3) {
        let t_wrap = seq.expect_tag(0xA3)?;
        let mut tw = seq.nested(t_wrap.value)?;
        let t_int = tw.expect_tag(tag::INTEGER)?;
        tw.finish()?;
        let mag = decode_non_negative_integer(t_int.value)?;
        pss.trailer_field = decode_u64_be(mag)?;
    }
    seq.finish()?;
    Ok((pss, hash_label, is_weak, is_unk))
}

fn parse_dn(parent: &DerReader<'_>, dn_seq_tlv: Tlv<'_>) -> Result<DistinguishedName> {
    let mut rdns = parent.nested(dn_seq_tlv.value)?;
    let mut parts = Vec::new();
    while !rdns.is_empty() {
        let rdn_set_tlv = rdns.expect_tag(tag::SET)?;
        let mut set_r = rdns.nested(rdn_set_tlv.value)?;
        while !set_r.is_empty() {
            let atv = set_r.expect_tag(tag::SEQUENCE)?;
            let mut ar = set_r.nested(atv.value)?;
            let oid_tlv = ar.expect_tag(tag::OID)?;
            let val_tlv = ar.read_tlv()?;
            ar.finish()?;
            let oid = decode_oid(oid_tlv.value)?;
            let label = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                _ => oid.as_str(),
            };
            parts.push(format!("{label}={}", decode_x509_string(val_tlv)));
        }
    }
    Ok(DistinguishedName {
        display: if parts.is_empty() {
            "<empty>".to_owned()
        } else {
            parts.join(", ")
        },
        raw_der: dn_seq_tlv.raw.to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_extension(
    parent: &DerReader<'_>,
    oid: &str,
    value: &[u8],
    is_ca: &mut Option<bool>,
    path_len: &mut Option<u32>,
    key_usage: &mut Option<Vec<String>>,
    ext_key_usage: &mut Vec<String>,
    ski_hex: &mut Option<String>,
    aki_key_id_hex: &mut Option<String>,
    san_dns: &mut Vec<String>,
) -> Result<()> {
    match oid {
        // BasicConstraints
        "2.5.29.19" => {
            let mut r = parent.nested(value)?;
            let seq = r.expect_tag(tag::SEQUENCE)?;
            r.finish()?;
            let mut inner = r.nested(seq.value)?;
            let mut ca_flag = false;
            if inner.peek_tag() == Some(tag::BOOLEAN) {
                let b = inner.expect_tag(tag::BOOLEAN)?;
                if b.value.len() != 1 || !matches!(b.value[0], 0x00 | 0xFF) {
                    return Err(MigrateError::InvalidInput(
                        "non-canonical BOOLEAN in BasicConstraints".to_owned(),
                    ));
                }
                ca_flag = b.value[0] != 0;
            }
            *is_ca = Some(ca_flag);
            if inner.peek_tag() == Some(tag::INTEGER) {
                let int_tlv = inner.expect_tag(tag::INTEGER)?;
                let mag = decode_non_negative_integer(int_tlv.value)?;
                if mag.len() > 4 {
                    return Err(MigrateError::InvalidInput(
                        "pathLenConstraint exceeds u32".to_owned(),
                    ));
                }
                let mut v = 0u32;
                for &byte in mag {
                    v = (v << 8) | u32::from(byte);
                }
                *path_len = Some(v);
            }
            inner.finish()?;
        }
        // KeyUsage
        "2.5.29.15" => {
            const NAMES: [&str; 9] = [
                "digitalSignature",
                "contentCommitment",
                "keyEncipherment",
                "dataEncipherment",
                "keyAgreement",
                "keyCertSign",
                "cRLSign",
                "encipherOnly",
                "decipherOnly",
            ];
            let mut r = parent.nested(value)?;
            let bs = r.expect_tag(tag::BIT_STRING)?;
            r.finish()?;
            let (_unused, bytes) = decode_bit_string(bs.value)?;
            if !bytes.iter().any(|&b| b != 0) {
                return Err(MigrateError::InvalidInput(
                    "X.509 KeyUsage extension must set at least one bit (RFC 5280 §4.2.1.3)"
                        .to_owned(),
                ));
            }
            let mut usages = Vec::new();
            for (bit_idx, name) in NAMES.iter().enumerate() {
                let byte_idx = bit_idx / 8;
                let mask = 0x80u8 >> (bit_idx % 8);
                if bytes.get(byte_idx).is_some_and(|&b| (b & mask) != 0) {
                    usages.push((*name).to_owned());
                }
            }
            *key_usage = Some(usages);
        }
        // ExtendedKeyUsage
        "2.5.29.37" => {
            let mut r = parent.nested(value)?;
            let seq = r.expect_tag(tag::SEQUENCE)?;
            r.finish()?;
            let mut inner = r.nested(seq.value)?;
            while !inner.is_empty() {
                let oid_tlv = inner.expect_tag(tag::OID)?;
                let eku_oid = decode_oid(oid_tlv.value)?;
                let label = match eku_oid.as_str() {
                    "1.3.6.1.5.5.7.3.1" => "serverAuth".to_owned(),
                    "1.3.6.1.5.5.7.3.2" => "clientAuth".to_owned(),
                    "1.3.6.1.5.5.7.3.3" => "codeSigning".to_owned(),
                    "1.3.6.1.5.5.7.3.4" => "emailProtection".to_owned(),
                    "1.3.6.1.5.5.7.3.8" => "timeStamping".to_owned(),
                    "1.3.6.1.5.5.7.3.9" => "OCSPSigning".to_owned(),
                    other => other.to_owned(),
                };
                ext_key_usage.push(label);
            }
        }
        // SubjectKeyIdentifier
        "2.5.29.14" => {
            let mut r = parent.nested(value)?;
            let oct = r.expect_tag(tag::OCTET_STRING)?;
            r.finish()?;
            *ski_hex = Some(hex_encode(oct.value));
        }
        // AuthorityKeyIdentifier
        "2.5.29.35" => {
            let mut r = parent.nested(value)?;
            let seq = r.expect_tag(tag::SEQUENCE)?;
            r.finish()?;
            let mut inner = r.nested(seq.value)?;
            while !inner.is_empty() {
                let item = inner.read_tlv()?;
                if item.tag == 0x80 {
                    *aki_key_id_hex = Some(hex_encode(item.value));
                }
            }
        }
        // SubjectAlternativeName
        "2.5.29.17" => {
            let mut r = parent.nested(value)?;
            let seq = r.expect_tag(tag::SEQUENCE)?;
            r.finish()?;
            let mut inner = r.nested(seq.value)?;
            while !inner.is_empty() {
                let item = inner.read_tlv()?;
                if item.tag == 0x82 {
                    let dns = std::str::from_utf8(item.value).map_err(|_| {
                        MigrateError::InvalidInput("non-UTF-8 dNSName in SAN".to_owned())
                    })?;
                    san_dns.push(dns.to_owned());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Synthetic X.509 v3 DER certificate builder for deterministic offline testing.
#[cfg(test)]
pub mod test_fixtures {
    use super::*;
    use crate::cert::asn1::test_builder as der;

    pub fn spki_ecdsa_p256() -> Vec<u8> {
        let alg = der::sequence(&[
            der::oid(&[1, 2, 840, 10045, 2, 1]),
            der::oid(&[1, 2, 840, 10045, 3, 1, 7]),
        ]);
        let mut pubkey = vec![0x04u8];
        pubkey.extend_from_slice(&[0x11u8; 64]);
        der::sequence(&[alg, der::bit_string(&pubkey)])
    }

    pub fn spki_ecdsa_p384() -> Vec<u8> {
        let alg = der::sequence(&[
            der::oid(&[1, 2, 840, 10045, 2, 1]),
            der::oid(&[1, 3, 132, 0, 34]),
        ]);
        let mut pubkey = vec![0x04u8];
        pubkey.extend_from_slice(&[0x22u8; 96]);
        der::sequence(&[alg, der::bit_string(&pubkey)])
    }

    pub fn spki_ecdsa_p521() -> Vec<u8> {
        let alg = der::sequence(&[
            der::oid(&[1, 2, 840, 10045, 2, 1]),
            der::oid(&[1, 3, 132, 0, 35]),
        ]);
        let mut pubkey = vec![0x04u8];
        pubkey.extend_from_slice(&[0x33u8; 132]);
        der::sequence(&[alg, der::bit_string(&pubkey)])
    }

    pub fn spki_rsa(bits: usize) -> Vec<u8> {
        spki_rsa_with_exp(bits, 65_537)
    }

    pub fn spki_rsa_with_exp(bits: usize, exp: u64) -> Vec<u8> {
        let alg = der::sequence(&[der::oid(&[1, 2, 840, 113_549, 1, 1, 1]), der::null()]);
        let byte_len = bits / 8;
        let mut modulus = vec![0x81u8];
        modulus.resize(byte_len, 0xAB);
        let mut int_body = vec![0x00u8];
        int_body.extend_from_slice(&modulus);
        let rsa_pub_seq =
            der::sequence(&[der::tlv(tag::INTEGER, &int_body), der::integer_u64(exp)]);
        der::sequence(&[alg, der::bit_string(&rsa_pub_seq)])
    }

    #[allow(clippy::similar_names)]
    pub fn make_cert_with_sig_alg(
        subject_cn: &str,
        issuer_cn: &str,
        spki: Vec<u8>,
        sig_alg: Vec<u8>,
        is_ca: bool,
        ski: Option<&[u8]>,
        aki: Option<&[u8]>,
    ) -> Vec<u8> {
        let dn = |cn: &str| {
            der::sequence(&[der::set(&[der::sequence(&[
                der::oid(&[2, 5, 4, 3]),
                der::utf8_string(cn),
            ])])])
        };
        let mut exts = Vec::new();
        let not_ca_or_ca = if is_ca {
            der::sequence(&[der::boolean(true)])
        } else {
            der::sequence(&[])
        };
        exts.push(der::sequence(&[
            der::oid(&[2, 5, 29, 19]),
            der::boolean(true),
            der::octet_string(&not_ca_or_ca),
        ]));
        if let Some(s) = ski {
            exts.push(der::sequence(&[
                der::oid(&[2, 5, 29, 14]),
                der::octet_string(&der::octet_string(s)),
            ]));
        }
        if let Some(a) = aki {
            let aki_seq = der::sequence(&[der::tlv(0x80, a)]);
            exts.push(der::sequence(&[
                der::oid(&[2, 5, 29, 35]),
                der::octet_string(&aki_seq),
            ]));
        }
        let tbs = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)), // v3
            der::integer_u64(42),
            sig_alg.clone(),
            dn(issuer_cn),
            der::sequence(&[
                der::utc_time("260101000000Z"),
                der::utc_time("280101000000Z"),
            ]),
            dn(subject_cn),
            spki,
            der::explicit(3, &der::sequence(&exts)),
        ]);
        der::sequence(&[tbs, sig_alg, der::bit_string(&[0x01u8; 32])])
    }

    pub fn spki_ml_dsa_65() -> Vec<u8> {
        let alg = der::sequence(&[der::oid(&[2, 16, 840, 1, 101, 3, 4, 3, 18])]);
        der::sequence(&[alg, der::bit_string(&[0x55u8; 1952])])
    }

    pub fn spki_ml_dsa_87() -> Vec<u8> {
        let alg = der::sequence(&[der::oid(&[2, 16, 840, 1, 101, 3, 4, 3, 19])]);
        der::sequence(&[alg, der::bit_string(&[0x66u8; 2592])])
    }

    pub fn spki_ml_kem_1024() -> Vec<u8> {
        let alg = der::sequence(&[der::oid(&[2, 16, 840, 1, 101, 3, 4, 4, 3])]);
        der::sequence(&[alg, der::bit_string(&[0x77u8; 1568])])
    }

    pub fn spki_slh_dsa_256s() -> Vec<u8> {
        let alg = der::sequence(&[der::oid(&[2, 16, 840, 1, 101, 3, 4, 3, 30])]);
        der::sequence(&[alg, der::bit_string(&[0x88u8; 64])])
    }

    pub fn spki_ed25519(pk: &[u8; 32]) -> Vec<u8> {
        let alg = der::sequence(&[der::oid(&[1, 3, 101, 112])]);
        der::sequence(&[alg, der::bit_string(pk)])
    }

    #[allow(clippy::similar_names)]
    pub fn make_signed_ed25519_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_spki: Vec<u8>,
        signer: &ed25519_dalek::SigningKey,
        is_ca: bool,
        ski: Option<&[u8]>,
        aki: Option<&[u8]>,
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let dn = |cn: &str| {
            der::sequence(&[der::set(&[der::sequence(&[
                der::oid(&[2, 5, 4, 3]),
                der::utf8_string(cn),
            ])])])
        };
        let sig_alg = der::sequence(&[der::oid(&[1, 3, 101, 112])]);
        let mut exts = Vec::new();
        let bc = if is_ca {
            der::sequence(&[der::boolean(true)])
        } else {
            der::sequence(&[])
        };
        exts.push(der::sequence(&[
            der::oid(&[2, 5, 29, 19]),
            der::boolean(true),
            der::octet_string(&bc),
        ]));
        if let Some(s) = ski {
            exts.push(der::sequence(&[
                der::oid(&[2, 5, 29, 14]),
                der::octet_string(&der::octet_string(s)),
            ]));
        }
        if let Some(a) = aki {
            let aki_seq = der::sequence(&[der::tlv(0x80, a)]);
            exts.push(der::sequence(&[
                der::oid(&[2, 5, 29, 35]),
                der::octet_string(&aki_seq),
            ]));
        }
        let tbs = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(99),
            sig_alg.clone(),
            dn(issuer_cn),
            der::sequence(&[
                der::utc_time("260101000000Z"),
                der::utc_time("280101000000Z"),
            ]),
            dn(subject_cn),
            subject_spki,
            der::explicit(3, &der::sequence(&exts)),
        ]);
        let sig = signer.sign(&tbs);
        der::sequence(&[tbs, sig_alg, der::bit_string(&sig.to_bytes())])
    }

    #[allow(clippy::similar_names)]
    pub fn make_cert(
        subject_cn: &str,
        issuer_cn: &str,
        spki: Vec<u8>,
        sig_oid: &[u32],
        is_ca: bool,
        ski: Option<&[u8]>,
        aki: Option<&[u8]>,
    ) -> Vec<u8> {
        let dn = |cn: &str| {
            der::sequence(&[der::set(&[der::sequence(&[
                der::oid(&[2, 5, 4, 3]),
                der::utf8_string(cn),
            ])])])
        };
        let sig_alg = der::sequence(&[der::oid(sig_oid)]);
        let mut exts = Vec::new();
        let not_ca_or_ca = if is_ca {
            der::sequence(&[der::boolean(true)])
        } else {
            der::sequence(&[])
        };
        exts.push(der::sequence(&[
            der::oid(&[2, 5, 29, 19]),
            der::boolean(true),
            der::octet_string(&not_ca_or_ca),
        ]));
        if let Some(s) = ski {
            exts.push(der::sequence(&[
                der::oid(&[2, 5, 29, 14]),
                der::octet_string(&der::octet_string(s)),
            ]));
        }
        if let Some(a) = aki {
            let aki_seq = der::sequence(&[der::tlv(0x80, a)]);
            exts.push(der::sequence(&[
                der::oid(&[2, 5, 29, 35]),
                der::octet_string(&aki_seq),
            ]));
        }
        let tbs = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)), // v3
            der::integer_u64(42),
            sig_alg.clone(),
            dn(issuer_cn),
            der::sequence(&[
                der::utc_time("260101000000Z"),
                der::utc_time("280101000000Z"),
            ]),
            dn(subject_cn),
            spki,
            der::explicit(3, &der::sequence(&exts)),
        ]);
        der::sequence(&[tbs, sig_alg, der::bit_string(&[0x01u8; 32])])
    }

    #[test]
    fn rejects_v2_extensions_mismatched_sig_and_impossible_date() {
        let dn = der::sequence(&[der::set(&[der::sequence(&[
            der::oid(&[2, 5, 4, 3]),
            der::utf8_string("bad"),
        ])])]);
        let sig1 = der::sequence(&[der::oid(&[1, 2, 840, 10045, 4, 3, 2])]);
        let sig2 = der::sequence(&[der::oid(&[1, 2, 840, 10045, 4, 3, 3])]);
        let valid_time = der::sequence(&[
            der::utc_time("260101000000Z"),
            der::utc_time("280101000000Z"),
        ]);

        // 1. v2 with extensions -> Err
        let tbs_v2_ext = der::sequence(&[
            der::explicit(0, &der::integer_u64(1)),
            der::integer_u64(1),
            sig1.clone(),
            dn.clone(),
            valid_time.clone(),
            dn.clone(),
            spki_ecdsa_p384(),
            der::explicit(3, &der::sequence(&[])),
        ]);
        let cert_v2 = der::sequence(&[tbs_v2_ext, sig1.clone(), der::bit_string(&[0x01; 32])]);
        assert!(parse_certificate_der(&cert_v2).is_err());

        // 2. Mismatched inner/outer sig -> Err
        let tbs_mismatch = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(1),
            sig1,
            dn.clone(),
            valid_time,
            dn.clone(),
            spki_ecdsa_p384(),
        ]);
        let cert_mismatch =
            der::sequence(&[tbs_mismatch, sig2.clone(), der::bit_string(&[0x01; 32])]);
        assert!(parse_certificate_der(&cert_mismatch).is_err());

        // 3. Impossible date (Feb 30) -> Err
        let bad_time = der::sequence(&[
            der::utc_time("260230000000Z"),
            der::utc_time("280101000000Z"),
        ]);
        let tbs_bad_date = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(1),
            sig2.clone(),
            dn.clone(),
            bad_time,
            dn,
            spki_ecdsa_p384(),
        ]);
        let cert_bad_date = der::sequence(&[tbs_bad_date, sig2, der::bit_string(&[0x01; 32])]);
        assert!(parse_certificate_der(&cert_bad_date).is_err());
    }

    #[test]
    fn rsassa_pss_defaults_to_weak_sha1_when_hash_omitted() -> Result<()> {
        let cert_der = make_cert(
            "pss.example.com",
            "pss.example.com",
            spki_rsa(3072),
            &[1, 2, 840, 113_549, 1, 1, 10],
            true,
            None,
            None,
        );
        let parsed = parse_certificate_der(&cert_der)?;
        assert_eq!(parsed.signature_algorithm.digest, SignatureDigest::Sha1);
        assert!(parsed.signature_algorithm.is_weak_hash);
        Ok(())
    }

    #[test]
    fn parses_synthetic_p256_rsa_and_mldsa_certs() -> Result<()> {
        let p256 = make_cert(
            "Example Intermediate",
            "Example Root",
            spki_ecdsa_p256(),
            &[1, 2, 840, 10045, 4, 3, 2],
            true,
            Some(&[0xAA; 8]),
            Some(&[0xBB; 8]),
        );
        let c1 = parse_certificate_der(&p256)?;
        assert_eq!(c1.version, 3);
        assert_eq!(c1.is_ca, Some(true));
        assert!(c1.public_key.is_ecdsa_p256());
        assert_eq!(c1.ski_hex.as_deref(), Some("aaaaaaaaaaaaaaaa"));
        assert_eq!(c1.aki_key_id_hex.as_deref(), Some("bbbbbbbbbbbbbbbb"));

        let rsa = make_cert(
            "leaf.example.com",
            "Example Intermediate",
            spki_rsa(3072),
            &[1, 2, 840, 113_549, 1, 1, 11],
            false,
            None,
            Some(&[0xAA; 8]),
        );
        let c2 = parse_certificate_der(&rsa)?;
        assert_eq!(
            c2.public_key,
            PublicKeyInfo::Rsa {
                bits: 3072,
                exponent_cnsa1_ok: true,
                spki_rsa_encryption_null: true,
            }
        );
        assert_eq!(c2.is_ca, Some(false));

        let pq = make_cert(
            "pq.example.com",
            "PQ Root",
            spki_ml_dsa_65(),
            &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            true,
            None,
            None,
        );
        let c3 = parse_certificate_der(&pq)?;
        assert!(c3.public_key.is_pqc_or_hybrid());
        assert_eq!(c3.public_key.display_name(), "ML-DSA-65");
        Ok(())
    }

    #[test]
    fn m1_strict_der_rejects_empty_ku_empty_sig_redundant_serial_dup_tbs_and_bad_pss() {
        let dn = der::sequence(&[der::set(&[der::sequence(&[
            der::oid(&[2, 5, 4, 3]),
            der::utf8_string("strict"),
        ])])]);
        let sig_alg = der::sequence(&[der::oid(&[1, 2, 840, 10045, 4, 3, 3])]);
        let time = der::sequence(&[
            der::utc_time("260101000000Z"),
            der::utc_time("280101000000Z"),
        ]);

        // 1. Empty KeyUsage BIT STRING (all zero bits) -> Err
        let empty_ku = der::sequence(&[
            der::oid(&[2, 5, 29, 15]),
            der::octet_string(&der::tlv(tag::BIT_STRING, &[0x00])),
        ]);
        let tbs_empty_ku = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(1),
            sig_alg.clone(),
            dn.clone(),
            time.clone(),
            dn.clone(),
            spki_ecdsa_p384(),
            der::explicit(3, &der::sequence(&[empty_ku])),
        ]);
        let c_empty_ku = der::sequence(&[tbs_empty_ku, sig_alg.clone(), der::bit_string(&[1; 32])]);
        assert!(parse_certificate_der(&c_empty_ku).is_err());

        // 2. Empty signatureValue -> Err
        let tbs_ok = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(1),
            sig_alg.clone(),
            dn.clone(),
            time.clone(),
            dn.clone(),
            spki_ecdsa_p384(),
        ]);
        let c_empty_sig = der::sequence(&[
            tbs_ok.clone(),
            sig_alg.clone(),
            der::tlv(tag::BIT_STRING, &[0x00]),
        ]);
        assert!(parse_certificate_der(&c_empty_sig).is_err());

        // 3. Redundant 0x00 padding in serialNumber -> Err
        let tbs_bad_serial = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::tlv(tag::INTEGER, &[0x00, 0x01]),
            sig_alg.clone(),
            dn.clone(),
            time.clone(),
            dn.clone(),
            spki_ecdsa_p384(),
        ]);
        let c_bad_serial =
            der::sequence(&[tbs_bad_serial, sig_alg.clone(), der::bit_string(&[1; 32])]);
        assert!(parse_certificate_der(&c_bad_serial).is_err());

        // 4. Duplicate [3] extensions wrapper in TBS -> Err
        let tbs_dup_ext = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(1),
            sig_alg.clone(),
            dn.clone(),
            time.clone(),
            dn.clone(),
            spki_ecdsa_p384(),
            der::explicit(3, &der::sequence(&[])),
            der::explicit(3, &der::sequence(&[])),
        ]);
        let c_dup_ext = der::sequence(&[tbs_dup_ext, sig_alg, der::bit_string(&[1; 32])]);
        assert!(parse_certificate_der(&c_dup_ext).is_err());

        // 5. RSASSA-PSS with trailing junk tag 0xA9 -> Err
        let pss_params = der::sequence(&[
            der::explicit(
                0,
                &der::sequence(&[der::oid(&[2, 16, 840, 1, 101, 3, 4, 2, 2])]),
            ),
            der::tlv(0xA9, &[0x05, 0x00]),
        ]);
        let pss_sig = der::sequence(&[der::oid(&[1, 2, 840, 113_549, 1, 1, 10]), pss_params]);
        let tbs_bad_pss = der::sequence(&[
            der::explicit(0, &der::integer_u64(2)),
            der::integer_u64(1),
            pss_sig.clone(),
            dn.clone(),
            time,
            dn,
            spki_rsa(3072),
        ]);
        let c_bad_pss = der::sequence(&[tbs_bad_pss, pss_sig, der::bit_string(&[1; 32])]);
        assert!(parse_certificate_der(&c_bad_pss).is_err());

        // 6. OtherNamed EC curve OID is classified as unknown
        let other_ec = PublicKeyInfo::Ecdsa {
            curve: EcCurve::OtherNamed("1.3.36.3.3.2.8.1.1.7".to_owned()),
        };
        assert!(other_ec.is_unknown());
    }
}
