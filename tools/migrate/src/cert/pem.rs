//! Strict PEM parser, streaming private-key boundary detector, and RFC 4648 Base64 decoder.
//!
//! Never echoes extracted private-key labels or payloads. Handles flattened single-line PEM
//! boundaries (`-----BEGIN ...-----BODY-----END ...-----`) safely without leaking secrets.

use crate::error::{MigrateError, Result};
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

/// Maximum PEM/DER input size permitted for certificate auditing (4 MiB).
pub const MAX_CERT_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PEM_LABEL_LEN: usize = 64;

/// A decoded PEM block with its canonical ASCII label and DER payload.
#[derive(Clone, Debug)]
pub struct PemBlock {
    /// PEM header label (e.g. `CERTIFICATE`, `PUBLIC KEY`).
    pub label: String,
    /// Decoded DER bytes.
    pub der: Vec<u8>,
}

/// Returns `true` if a PEM label represents private/secret key material.
pub fn is_private_key_label(label: &str) -> bool {
    let upper = label.to_ascii_uppercase();
    upper.contains("PRIVATE KEY")
        || upper.contains("SECRET KEY")
        || upper == "PGP PRIVATE KEY BLOCK"
}

/// Extracts a strictly bounded PEM label from the first `-----BEGIN <LABEL>-----` header in `slice`,
/// scanning up to the **first** closing `-----` (never past the header into a flattened body).
fn extract_header_label(after_marker: &str) -> Option<(&str, &str)> {
    let end_pos = after_marker.find("-----")?;
    if end_pos == 0 || end_pos > MAX_PEM_LABEL_LEN {
        return None;
    }
    let label = after_marker[..end_pos].trim();
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some((label, &after_marker[end_pos + 5..]))
}

/// Scans a file in fixed 8 KiB streaming chunks (never buffering the full body in RAM)
/// and returns `true` if any private-key PEM boundary is encountered.
pub fn file_contains_private_key_streaming(path: &Path, max_bytes: usize) -> Result<bool> {
    let mut file = File::open(path)
        .map_err(|e| MigrateError::Io(format!("cannot open '{}': {e}", path.display())))?;
    let mut buf = [0u8; 8192];
    let mut tail = Vec::new();
    let mut total = 0usize;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > max_bytes {
            return Err(MigrateError::InvalidInput(format!(
                "file '{}' exceeds {max_bytes}-byte limit",
                path.display()
            )));
        }
        let mut window = Vec::with_capacity(tail.len() + n);
        window.extend_from_slice(&tail);
        window.extend_from_slice(&buf[..n]);
        if bytes_contain_private_key_marker(&window) {
            return Ok(true);
        }
        // Keep last 96 bytes overlap to catch headers split across chunk boundaries.
        let keep = window.len().min(96);
        tail.clear();
        tail.extend_from_slice(&window[window.len() - keep..]);
    }
    Ok(false)
}

/// Detects private-key PEM markers anywhere in `data`, including flattened single-line PEM.
pub fn bytes_contain_private_key_marker(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        // Check ASCII marker directly on non-UTF-8 inputs too.
        let mut pos = 0usize;
        while let Some(rel) = find_bytes(&data[pos..], b"-----BEGIN ") {
            let start = pos + rel + 11;
            let end_limit = (start + MAX_PEM_LABEL_LEN + 5).min(data.len());
            if let Ok(seg) = std::str::from_utf8(&data[start..end_limit])
                && let Some((label, _)) = extract_header_label(seg)
                && is_private_key_label(label)
            {
                return true;
            }
            pos = start;
        }
        return false;
    };

    let mut rest = text;
    while let Some(idx) = rest.find("-----BEGIN ") {
        let after = &rest[idx + 11..];
        if let Some((label, rem)) = extract_header_label(after) {
            if is_private_key_label(label) {
                return true;
            }
            rest = rem;
        } else {
            rest = after;
        }
    }
    false
}

/// Finds 1-based line numbers where private-key PEM headers occur (never returns label or body text).
pub fn find_private_key_header_lines(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let mut rest = line;
        let mut matched = false;
        while let Some(pos) = rest.find("-----BEGIN ") {
            let after = &rest[pos + 11..];
            if let Some((label, rem)) = extract_header_label(after) {
                if is_private_key_label(label) {
                    matched = true;
                    break;
                }
                rest = rem;
            } else {
                rest = after;
            }
        }
        if matched {
            lines.push(idx + 1);
        }
    }
    lines
}

/// Extracts all PEM blocks strictly; rejects private-key blocks when `reject_private_keys` is `true`,
/// or skips private-key blocks without decoding their bodies when `reject_private_keys` is `false`.
pub fn parse_pem_blocks(input: &[u8], reject_private_keys: bool) -> Result<Vec<PemBlock>> {
    if input.len() > MAX_CERT_INPUT_BYTES {
        return Err(MigrateError::InvalidInput(format!(
            "input exceeds {MAX_CERT_INPUT_BYTES}-byte limit"
        )));
    }
    if reject_private_keys && bytes_contain_private_key_marker(input) {
        return Err(MigrateError::PrivateKeyRejected);
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| MigrateError::InvalidInput("PEM input is not valid UTF-8".to_owned()))?;

    let mut blocks = Vec::new();
    let mut rest = text;

    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos + 11..];
        let Some((label, after_hdr)) = extract_header_label(after_begin) else {
            return Err(MigrateError::InvalidInput(
                "malformed PEM BEGIN header".to_owned(),
            ));
        };
        let end_marker = format!("-----END {label}-----");
        let Some(end_pos) = after_hdr.find(&end_marker) else {
            return Err(MigrateError::InvalidInput(
                "unterminated PEM block (missing matching END marker)".to_owned(),
            ));
        };
        let body = &after_hdr[..end_pos];
        if body.contains("-----BEGIN ") {
            return Err(MigrateError::InvalidInput(
                "nested PEM BEGIN marker without matching END".to_owned(),
            ));
        }
        rest = &after_hdr[end_pos + end_marker.len()..];

        if is_private_key_label(label) {
            if reject_private_keys {
                return Err(MigrateError::PrivateKeyRejected);
            }
            // Skip private key body completely without base64 decoding.
            continue;
        }

        let der = decode_base64(body)?;
        blocks.push(PemBlock {
            label: label.to_owned(),
            der,
        });
    }

    if rest.contains("-----END ") {
        return Err(MigrateError::InvalidInput(
            "unexpected PEM END marker without matching BEGIN".to_owned(),
        ));
    }

    Ok(blocks)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Strict RFC 4648 Base64 decoder ignoring ASCII whitespace.
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let mut clean: Vec<u8> = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        clean.push(b);
    }
    if clean.is_empty() {
        return Err(MigrateError::InvalidInput(
            "empty Base64 payload in PEM block".to_owned(),
        ));
    }
    if !clean.len().is_multiple_of(4) {
        return Err(MigrateError::InvalidInput(
            "invalid Base64 length (not a multiple of 4)".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let total_chunks = clean.len() / 4;
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !is_last) {
            return Err(MigrateError::InvalidInput(
                "invalid Base64 padding".to_owned(),
            ));
        }
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        match pad {
            0 => {
                let c = b64_val(chunk[2])?;
                let d = b64_val(chunk[3])?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            1 => {
                let c = b64_val(chunk[2])?;
                if (c & 0x03) != 0 {
                    return Err(MigrateError::InvalidInput(
                        "non-zero trailing bits in Base64 padding".to_owned(),
                    ));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            2 => {
                if chunk[2] != b'=' || (b & 0x0F) != 0 {
                    return Err(MigrateError::InvalidInput(
                        "non-zero trailing bits in Base64 padding".to_owned(),
                    ));
                }
                out.push((a << 2) | (b >> 4));
            }
            _ => unreachable!(),
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(MigrateError::InvalidInput(
            "invalid Base64 character".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_key_blocks_including_flattened_single_line() {
        let pem = b"-----BEGIN PRIVATE KEY-----SUPERSECRET-----END PRIVATE KEY-----\n";
        assert!(bytes_contain_private_key_marker(pem));
        let res = parse_pem_blocks(pem, true);
        assert!(matches!(res, Err(MigrateError::PrivateKeyRejected)));
    }

    #[test]
    fn mixed_pem_skips_private_and_keeps_certificate_when_non_rejecting() -> Result<()> {
        let mixed = b"-----BEGIN PRIVATE KEY-----SECRET-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let blocks = parse_pem_blocks(mixed, false)?;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "CERTIFICATE");
        assert_eq!(blocks[0].der, vec![1, 2, 3]);
        Ok(())
    }

    #[test]
    fn decodes_valid_certificate_block() -> Result<()> {
        let pem = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let blocks = parse_pem_blocks(pem, true)?;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "CERTIFICATE");
        assert_eq!(blocks[0].der, vec![1, 2, 3]);
        Ok(())
    }
}
