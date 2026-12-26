//! X.509 certificate, PEM, ASN.1 DER, and chain-resolution subsystem.

pub mod asn1;
pub mod chain;
pub mod pem;
pub mod x509;

use crate::cert::chain::MAX_CHAIN_LENGTH;
use crate::cert::pem::{
    MAX_CERT_INPUT_BYTES, file_contains_private_key_streaming, parse_pem_blocks,
};
use crate::cert::x509::{CertInfo, parse_certificate_der};
use crate::error::{MigrateError, Result};
use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use zeroize::Zeroizing;

/// Reads a public file with a strict upper bound to prevent unbounded memory allocation.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = File::open(path)
        .map_err(|e| MigrateError::Io(format!("cannot open '{}': {e}", path.display())))?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(MigrateError::InvalidInput(format!(
            "file '{}' exceeds {max_bytes}-byte limit",
            path.display()
        )));
    }
    if buf.is_empty() {
        return Err(MigrateError::InvalidInput(format!(
            "file '{}' is empty",
            path.display()
        )));
    }
    Ok(buf)
}

/// Reads a secret key file into a preallocated `Zeroizing<Vec<u8>>` so the buffer never
/// reallocates (avoiding unzeroized heap remnants) and wipes automatically on any error path.
pub fn read_secret_file_bounded(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)
        .map_err(|e| MigrateError::Io(format!("cannot open key file '{}': {e}", path.display())))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(max_bytes.saturating_add(1)));
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.by_ref().take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(MigrateError::InvalidInput(format!(
            "key file '{}' exceeds {max_bytes}-byte limit",
            path.display()
        )));
    }
    if buf.is_empty() {
        return Err(MigrateError::InvalidInput(format!(
            "key file '{}' is empty",
            path.display()
        )));
    }
    Ok(buf)
}

/// Loads one or more X.509 certificates from raw bytes (auto-detecting PEM vs single DER).
///
/// Rejects private key PEM blocks immediately.
pub fn load_certificates_from_bytes(bytes: &[u8], max_certs: usize) -> Result<Vec<CertInfo>> {
    if bytes.is_empty() || bytes.len() > MAX_CERT_INPUT_BYTES {
        return Err(MigrateError::InvalidInput(
            "certificate input empty or exceeds size limit".to_owned(),
        ));
    }
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        let blocks = parse_pem_blocks(bytes, true)?;
        let mut certs = Vec::new();
        for block in blocks {
            if matches!(
                block.label.as_str(),
                "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE"
            ) {
                if certs.len() >= max_certs {
                    return Err(MigrateError::InvalidInput(format!(
                        "certificate count exceeds limit ({max_certs})"
                    )));
                }
                certs.push(parse_certificate_der(&block.der)?);
            }
        }
        if certs.is_empty() {
            return Err(MigrateError::InvalidInput(
                "no CERTIFICATE PEM blocks found".to_owned(),
            ));
        }
        Ok(certs)
    } else {
        Ok(vec![parse_certificate_der(bytes)?])
    }
}

/// Loads a certificate chain (capped at `MAX_CHAIN_LENGTH`) from a local file,
/// rejecting private-key PEM files via streaming scan before buffering.
pub fn load_chain_from_file(path: &Path) -> Result<Vec<CertInfo>> {
    if file_contains_private_key_streaming(path, MAX_CERT_INPUT_BYTES)? {
        return Err(MigrateError::PrivateKeyRejected);
    }
    let bytes = read_bounded_file(path, MAX_CERT_INPUT_BYTES)?;
    load_certificates_from_bytes(&bytes, MAX_CHAIN_LENGTH)
}

/// Loads a root store bundle (up to 1,024 trust anchors) from a local PEM/DER file.
pub fn load_root_store_from_file(path: &Path) -> Result<chain::RootStore> {
    if file_contains_private_key_streaming(path, MAX_CERT_INPUT_BYTES)? {
        return Err(MigrateError::PrivateKeyRejected);
    }
    let bytes = read_bounded_file(path, MAX_CERT_INPUT_BYTES)?;
    let certs = load_certificates_from_bytes(&bytes, 1024)?;
    Ok(chain::RootStore::from_certs(certs))
}
