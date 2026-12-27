//! The application format is independent of the QAEN version.
//! Signature: RFC 10073 MLDSA65-Ed25519-SHA512 via the SDK.
use crate::{HYBRID, Result};
use quantaegis_sdk::{AgileSignature, AgileSigningKey, AgileVerifyingKey, SignatureAlgorithm};
use zeroize::Zeroizing;

pub const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::MlDsa65Ed25519;
const CONTEXT: &[u8] = b"quantaegis-vault-cli-v1";
const VERSION: u8 = 1;
const SIGNATURE_LEN: usize = 3309 + 64;
pub const MAX_ID: usize = 255;
pub const MAX_PLAINTEXT: usize = 1024 * 1024;
// Four u32 big-endian length prefixes (version, ID, plaintext, raw signature).
pub const MAX_FRAME: usize = 4 * 4 + 1 + MAX_ID + MAX_PLAINTEXT + SIGNATURE_LEN;

fn prefix(id: &[u8], size: usize, reserve_body: bool) -> Result<Vec<u8>> {
    if id.is_empty() || id.len() > MAX_ID || size > MAX_PLAINTEXT {
        return Err("invalid record ID or plaintext size".into());
    }
    let body = if reserve_body {
        size + 4 + SIGNATURE_LEN
    } else {
        0
    };
    let mut header = Vec::with_capacity(13 + id.len() + body);
    header.extend_from_slice(&1_u32.to_be_bytes());
    header.push(VERSION);
    header.extend_from_slice(&u32::try_from(id.len())?.to_be_bytes());
    header.extend_from_slice(id);
    header.extend_from_slice(&u32::try_from(size)?.to_be_bytes());
    Ok(header)
}

pub fn sign(id: &[u8], plaintext: &[u8], key: &AgileSigningKey) -> Result<Zeroizing<Vec<u8>>> {
    if key.algorithm() != ALGORITHM {
        return Err("unexpected signing algorithm".into());
    }
    let mut frame = Zeroizing::new(prefix(id, plaintext.len(), true)?);
    frame.extend_from_slice(plaintext);
    let signature = key.sign(HYBRID, &frame, CONTEXT)?;
    frame.extend_from_slice(&u32::try_from(signature.raw_bytes().len())?.to_be_bytes());
    frame.extend_from_slice(signature.raw_bytes());
    Ok(frame)
}

pub fn verify<'a>(id: &[u8], frame: &'a [u8], key: &AgileVerifyingKey) -> Result<&'a [u8]> {
    if frame.len() > MAX_FRAME || key.algorithm() != ALGORITHM {
        return Err("invalid frame or verifying key".into());
    }
    // Derive all offsets from the external ID and actual buffer size. No
    // allocation or indexing based on lengths claimed by the sender.
    let sig_start = frame
        .len()
        .checked_sub(4 + SIGNATURE_LEN)
        .ok_or("missing signature")?;
    let (message, trailer) = frame.split_at(sig_start);
    let (header, plaintext) = message
        .split_at_checked(13 + id.len())
        .ok_or("short frame")?;
    if header != prefix(id, plaintext.len(), false)?
        || trailer[..4] != u32::try_from(SIGNATURE_LEN)?.to_be_bytes()
    {
        return Err("noncanonical frame or wrong ID".into());
    }
    let signature = AgileSignature::from_raw(ALGORITHM, &trailer[4..])?;
    key.verify(HYBRID, message, CONTEXT, &signature)?;
    Ok(plaintext)
}
