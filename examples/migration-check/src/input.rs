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

fn decode(s: &str, max: usize) -> Result<Vec<u8>> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if s.is_empty()
        || s.len() > 2 * max
        || !s.len().is_multiple_of(2)
        || !s.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return Err("invalid field".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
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
    loop {
        let mut line = Vec::new();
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
        let mut fields = text.split(' ');
        let aad = decode(fields.next().ok_or("missing AAD")?, frame::MAX_ID)?;
        let envelope = decode(fields.next().ok_or("missing envelope")?, MAX_ENVELOPE)?;
        let signature;
        let format = match kind {
            "vault" => Format::Vault,
            "qaen" => Format::Bare,
            "signed" => {
                signature = decode(fields.next().unwrap_or("-"), MAX_SIGNATURE)?;
                Format::Signed(&signature)
            }
            _ => return Err("invalid format".into()),
        };
        if fields.next().is_some() {
            return Err("unexpected field".into());
        }
        report.add(
            Record {
                format,
                aad: &aad,
                envelope: &envelope,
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
