#![forbid(unsafe_code)]
mod files;
mod frame;

use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgilePublicKey, AgileSecretKey, AgileSigningKey,
    AgileSigningKeyPair, AgileVerifyingKey, Envelope, KemAlgorithm, SecurityPolicy,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HYBRID: SecurityPolicy = SecurityPolicy::HybridRequired;
const MAX_KEY: usize = 4096;
const AEAD: AeadAlgorithm = AeadAlgorithm::Aes256Gcm;
const USAGE: &str = "Use only disposable demo data in private directories.
  rust-vault-cli demo
  rust-vault-cli seal ID INPUT XWING_PUBLIC SIGNING_SECRET OUTPUT
  rust-vault-cli open ID INPUT XWING_SECRET TRUSTED_VERIFYING_KEY OUTPUT
  rust-vault-cli migrate ID INPUT MLKEM768_SECRET TRUSTED_VERIFYING_KEY XWING_PUBLIC OUTPUT
  rust-vault-cli inspect INPUT    (unauthenticated)";

// QAEN v1 fixed header, KEM ciphertext, encrypted frame and AEAD tag.
const fn max_envelope(kem: KemAlgorithm) -> usize {
    10 + kem.ciphertext_len() + frame::MAX_FRAME + AEAD.tag_len()
}

fn seal(id: &[u8], input: &Path, recipient: &Path, signing: &Path, output: &Path) -> Result<()> {
    let signed = {
        let key = AgileSigningKey::from_wire_bytes(HYBRID, &files::read(signing, MAX_KEY)?)?;
        let plaintext = files::read(input, frame::MAX_PLAINTEXT)?;
        frame::sign(id, &plaintext, &key)?
    };
    encrypt(id, &signed, recipient, output)
}

fn encrypt(id: &[u8], signed: &[u8], recipient: &Path, output: &Path) -> Result<()> {
    let public = AgilePublicKey::from_wire_bytes(HYBRID, &files::read(recipient, MAX_KEY)?)?;
    if public.algorithm() != KemAlgorithm::XWing {
        return Err("expected X-Wing recipient".into());
    }
    let envelope = Envelope::seal(HYBRID, &public, AEAD, signed, id)?;
    files::publish(output, &envelope)?;
    Ok(())
}

enum Operation<'a> {
    Open,
    Migrate { recipient: &'a Path },
}

fn decrypt(
    op: Operation<'_>,
    id: &[u8],
    input: &Path,
    secret: &Path,
    trusted: &Path,
    output: &Path,
) -> Result<()> {
    let (policy, kem) = match op {
        Operation::Open => (HYBRID, KemAlgorithm::XWing),
        Operation::Migrate { .. } => (
            SecurityPolicy::CryptrecCategory3Plus,
            KemAlgorithm::MlKem768,
        ),
    };
    let key = AgileSecretKey::from_wire_bytes(policy, &files::read(secret, MAX_KEY)?)?;
    if key.algorithm() != kem {
        return Err("wrong recipient type".into());
    }
    let verifier = AgileVerifyingKey::from_wire_bytes(HYBRID, &files::read(trusted, MAX_KEY)?)?;
    let envelope = files::read(input, max_envelope(kem))?;
    // The SDK authenticates the header and AAD and requires a matching KEM.
    // Anybody with the public key can seal. Authenticate the sender separately.
    let frame = Zeroizing::new(Envelope::open(policy, &key, &envelope, id)?);
    // Release the old input and recipient key before verifying or re-encrypting.
    drop(envelope);
    drop(key);
    let plaintext = frame::verify(id, &frame, &verifier)?;
    match op {
        Operation::Open => files::publish(output, plaintext)?,
        Operation::Migrate { recipient } => encrypt(id, &frame, recipient, output)?,
    }
    Ok(())
}

fn inspect(input: &Path) -> Result<()> {
    let envelope = files::read(input, max_envelope(KemAlgorithm::XWing))?;
    let header = Envelope::inspect(&envelope)?;
    println!(
        "UNAUTHENTICATED version={} kem={} aead={} kem_ct_len={}",
        header.version(),
        header.kem().name(),
        header.aead().name(),
        header.kem_ct_len()
    );
    Ok(())
}

fn demo() -> Result<()> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.prefix("vault-demo-").tempdir()?;
    let [input, public, secret, signing, verifying, sealed, recovered] = [
        "input",
        "public",
        "secret",
        "signing",
        "verifying",
        "sealed",
        "recovered",
    ]
    .map(|name| dir.path().join(name));
    let kem = AgileKeyPair::generate(HYBRID, KemAlgorithm::XWing)?;
    let signer = AgileSigningKeyPair::generate(HYBRID, frame::ALGORITHM)?;
    files::publish(&public, &kem.public.to_wire_bytes())?;
    files::publish(&secret, &Zeroizing::new(kem.secret.expose_wire_bytes()))?;
    files::publish(
        &signing,
        &Zeroizing::new(signer.signing.expose_wire_bytes()),
    )?;
    files::publish(&verifying, &signer.verifying.to_wire_bytes())?;
    let data = b"disposable example";
    files::publish(&input, data)?;
    seal(b"record-7", &input, &public, &signing, &sealed)?;
    inspect(&sealed)?;
    decrypt(
        Operation::Open,
        b"record-7",
        &sealed,
        &secret,
        &verifying,
        &recovered,
    )?;
    if files::read(&recovered, data.len())?.as_slice() != data {
        return Err("round trip failed".into());
    }
    dir.close()?;
    println!("Verified demo round trip. Temporary files removed.");
    Ok(())
}

fn record_id(arg: &Path) -> Result<&[u8]> {
    let bytes = arg.to_str().ok_or("expected UTF-8 ID")?.as_bytes();
    if !(1..=frame::MAX_ID).contains(&bytes.len()) {
        return Err("ID must contain 1 to 255 UTF-8 bytes".into());
    }
    Ok(bytes)
}

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let paths: Vec<_> = args.map(PathBuf::from).collect();
    match (
        command.as_deref().and_then(std::ffi::OsStr::to_str),
        paths.as_slice(),
    ) {
        (Some("demo"), []) => demo(),
        (Some("seal"), [id, input, public, signing, output]) => {
            seal(record_id(id)?, input, public, signing, output)
        }
        (Some("open"), [id, input, secret, trusted, output]) => decrypt(
            Operation::Open,
            record_id(id)?,
            input,
            secret,
            trusted,
            output,
        ),
        (Some("migrate"), [id, input, secret, trusted, recipient, output]) => decrypt(
            Operation::Migrate { recipient },
            record_id(id)?,
            input,
            secret,
            trusted,
            output,
        ),
        (Some("inspect"), [input]) => inspect(input),
        (Some("--help" | "-h"), []) => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vault: {err}");
            ExitCode::FAILURE
        }
    }
}
