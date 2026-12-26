//! Bounded, line-oriented transport. Never resolve paths from a record.
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgileSigningKeyPair, Envelope, KemAlgorithm, SecurityPolicy,
    SignatureAlgorithm,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{BufRead, Read},
};
use zeroize::Zeroizing;

use crate::{
    HYBRID, Result,
    check::{CONTEXT, Format, Record},
    frame,
    report::Report,
};

const MAX_RECORDS: usize = 256;
const MAX_LINE: u64 = 2_220_000;
const MAX_TOTAL: u64 = 16 * 1024 * 1024;
const MAX_KEY: usize = 4096;
const MAX_ENVELOPE: usize = 10
    + KemAlgorithm::MlKem1024.ciphertext_len()
    + frame::MAX_FRAME
    + AeadAlgorithm::Aes256Gcm.tag_len();
const MAX_SIGNATURE: usize = 50_000;

#[derive(Default)]
pub struct Keys {
    pub recipient: Option<Zeroizing<Vec<u8>>>,
    pub trusted: Option<Zeroizing<Vec<u8>>>,
}

fn local(path: OsString) -> Result<Zeroizing<Vec<u8>>> {
    if !std::fs::symlink_metadata(&path)?.is_file() {
        return Err("expected a regular file".into());
    }
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    // Never reallocate after reading a key. Probe one byte past the cap.
    let mut bytes = Zeroizing::new(vec![0; MAX_KEY + 1]);
    let mut n = 0;
    while n <= MAX_KEY {
        let got = file.read(&mut bytes[n..])?;
        if got == 0 {
            break;
        }
        n += got;
    }
    if !(1..=MAX_KEY).contains(&n) {
        return Err("invalid key file size".into());
    }
    bytes.truncate(n);
    Ok(bytes)
}

impl Keys {
    pub fn load(recipient: Option<OsString>, trusted: Option<OsString>) -> Result<Self> {
        Ok(Self {
            recipient: recipient.map(local).transpose()?,
            trusted: trusted.map(local).transpose()?,
        })
    }
}

fn decode(field: &mut [u8], max: usize) -> Result<&[u8]> {
    if field == b"-" {
        return Ok(&[]);
    }
    if field.is_empty() || field.len() > 2 * max || !field.len().is_multiple_of(2) {
        return Err("invalid field".into());
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid field"),
    };
    // Consume both input bytes before overwriting the already-read prefix.
    let len = field.len() / 2;
    for i in 0..len {
        field[i] = (digit(field[2 * i])? << 4) | digit(field[2 * i + 1])?;
    }
    Ok(&field[..len])
}

#[test]
fn hex_fields_reuse_storage_and_accept_both_cases() -> Result<()> {
    // Include decoded delimiters, NUL and non-ASCII bytes.
    for value in 0u8..=255 {
        for pair in [format!("{value:02x}"), format!("{value:02X}")] {
            let mut bytes = pair.into_bytes();
            let first = bytes.as_ptr();
            let decoded = decode(&mut bytes, 1)?;
            assert_eq!(decoded, [value]);
            assert_eq!(decoded.as_ptr(), first);
        }
    }
    let mut field = *b"00200aFf";
    assert!(decode(&mut field, 3).is_err());
    assert_eq!(decode(&mut field, 4)?, [0, 32, 10, 255]);
    let mut invalid = *b"FF0g";
    assert!(decode(&mut invalid, 2).is_err());
    Ok(())
}

pub fn scan(
    mut reader: impl BufRead,
    kind: &str,
    keys: &Keys,
    report: &mut Report,
    policies: [SecurityPolicy; 2],
) -> Result<()> {
    let mut left = MAX_TOTAL;
    let mut count = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let budget = if count == MAX_RECORDS {
            0
        } else {
            MAX_LINE.min(left)
        };
        let size = (&mut reader)
            .take(budget + 1)
            .read_until(b'\n', &mut line)? as u64;
        if size == 0 {
            break;
        }
        count += 1;
        if size > budget {
            return Err("batch limit".into());
        }
        left -= size;
        let text = std::str::from_utf8(&line)?;
        let text = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        let len = text.len();
        let mut fields = line[..len].split_mut(|b| *b == b' ');
        let aad = decode(fields.next().ok_or("missing AAD")?, frame::MAX_ID)?;
        let envelope = decode(fields.next().ok_or("missing envelope")?, MAX_ENVELOPE)?;
        let format = match kind {
            "vault" => Format::Vault,
            "qaen" => Format::Bare,
            "signed" => {
                let signature = match fields.next() {
                    Some(field) => decode(field, MAX_SIGNATURE)?,
                    None => &[],
                };
                Format::Signed(signature)
            }
            _ => return Err("invalid format".into()),
        };
        if fields.next().is_some() {
            return Err("unexpected field".into());
        }
        report.add(
            Record {
                format,
                aad,
                envelope,
            },
            keys,
            policies,
        );
    }
    if count == 0 {
        return Err("empty batch".into());
    }
    Ok(())
}

pub fn demo(report: &mut Report, policies: [SecurityPolicy; 2]) -> Result<()> {
    const ID: &[u8] = b"migration-sample";
    const DATA: &[u8] = b"synthetic-private-payload";
    let baseline = SecurityPolicy::CryptrecCategory3Plus;
    let signer = AgileSigningKeyPair::generate(HYBRID, frame::ALGORITHM)?;
    let signed = frame::sign(ID, DATA, &signer.signing)?;
    for kem in [KemAlgorithm::MlKem768, KemAlgorithm::XWing] {
        let recipient = AgileKeyPair::generate(baseline, kem)?;
        let envelope = Envelope::seal(
            baseline,
            &recipient.public,
            AeadAlgorithm::Aes256Gcm,
            &signed,
            ID,
        )?;
        let keys = Keys {
            recipient: Some(Zeroizing::new(recipient.secret.expose_wire_bytes())),
            trusted: Some(Zeroizing::new(signer.verifying.to_wire_bytes())),
        };
        report.add(
            Record {
                format: Format::Vault,
                aad: ID,
                envelope: &envelope,
            },
            &keys,
            policies,
        );
    }
    let recipient = AgileKeyPair::generate(HYBRID, KemAlgorithm::XWing)?;
    let envelope = Envelope::seal(
        HYBRID,
        &recipient.public,
        AeadAlgorithm::ChaCha20Poly1305,
        DATA,
        ID,
    )?;
    let signer = AgileSigningKeyPair::generate(baseline, SignatureAlgorithm::MlDsa65)?;
    let signature = signer
        .signing
        .sign(baseline, &envelope, CONTEXT)?
        .to_wire_bytes();
    let keys = Keys {
        recipient: Some(Zeroizing::new(recipient.secret.expose_wire_bytes())),
        trusted: Some(Zeroizing::new(signer.verifying.to_wire_bytes())),
    };
    report.add(
        Record {
            format: Format::Signed(&signature),
            aad: ID,
            envelope: &envelope,
        },
        &keys,
        policies,
    );
    Ok(())
}
