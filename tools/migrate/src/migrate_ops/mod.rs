//! Phase 3 safe `QAEN` v1 envelope inspection & Keyring-backed re-encryption (`migrate` subcommand).
//!
//! Uses preallocated zeroizing secret buffers, validates resealed envelope size against the
//! inspect limit, and publishes output via a restricted synced temporary file + atomic no-clobber link.

use crate::cert::{read_bounded_file, read_secret_file_bounded};
use crate::error::{MigrateError, Result};
use crate::json::JsonValue;
use crate::rehearse::parse_sdk_policy;
use crate::report::sanitize_terminal_text;
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgilePublicKey, Envelope, KemAlgorithm, KemKeyring, SecurityPolicy,
};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAX_KEY_BYTES: usize = 4096;
/// Maximum `QAEN` v1 envelope size accepted by `inspect` and produced by `reseal` (16 MiB).
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024 * 1024;

/// Unauthenticated inspection of a `QAEN` v1 envelope file.
pub fn inspect_envelope_file(path: &Path, json_output: bool) -> Result<String> {
    let bytes = read_bounded_file(path, MAX_ENVELOPE_BYTES)?;
    let hdr = Envelope::inspect(&bytes)?;
    if json_output {
        Ok(JsonValue::object([
            ("schema", JsonValue::from("quantaegis-envelope-inspect-v1")),
            ("authenticated", JsonValue::Bool(false)),
            ("file", JsonValue::from(path.display().to_string())),
            ("version", JsonValue::from(usize::from(hdr.version()))),
            ("kem", JsonValue::from(hdr.kem().name())),
            ("aead", JsonValue::from(hdr.aead().name())),
            ("kem_ct_len", JsonValue::from(hdr.kem_ct_len())),
            ("total_bytes", JsonValue::from(bytes.len())),
        ])
        .to_pretty_string())
    } else {
        Ok(format!(
            "UNAUTHENTICATED file={} version={} kem={} aead={} kem_ct_len={} total_bytes={}\n",
            sanitize_terminal_text(&path.display().to_string()),
            hdr.version(),
            hdr.kem().name(),
            hdr.aead().name(),
            hdr.kem_ct_len(),
            bytes.len()
        ))
    }
}

/// Parameters for `migrate reseal`.
pub struct ResealParams<'a> {
    pub input: &'a Path,
    pub output: &'a Path,
    pub keyring_paths: &'a [&'a Path],
    pub recipient_path: &'a Path,
    pub aad: &'a [u8],
    pub source_policy: SecurityPolicy,
    pub target_policy: SecurityPolicy,
    pub aead: AeadAlgorithm,
}

/// Opens a `QAEN` v1 envelope using a `KemKeyring` under `source_policy` and re-seals the exact
/// authenticated plaintext to `recipient_path` under `target_policy` without overwriting `output`.
pub fn reseal_envelope(params: &ResealParams<'_>) -> Result<String> {
    if params.keyring_paths.is_empty() {
        return Err(MigrateError::InvalidArgs(
            "at least one --keyring <QASK_FILE> is required".to_owned(),
        ));
    }
    if params.output.exists() {
        return Err(MigrateError::Io(format!(
            "output file '{}' already exists (refusing to overwrite)",
            params.output.display()
        )));
    }

    let envelope = read_bounded_file(params.input, MAX_ENVELOPE_BYTES)?;
    let src_hdr = Envelope::inspect(&envelope)?;

    let mut keyring = KemKeyring::new();
    for kp in params.keyring_paths {
        let key_bytes = read_secret_file_bounded(kp, MAX_KEY_BYTES)?;
        keyring.add_wire_bytes(params.source_policy, &key_bytes)?;
    }

    let (raw_pt, _outcome) =
        keyring.open_with_metadata(params.source_policy, &envelope, params.aad)?;
    let plaintext = Zeroizing::new(raw_pt);

    let recipient_bytes = read_bounded_file(params.recipient_path, MAX_KEY_BYTES)?;
    let recipient_pk = AgilePublicKey::from_wire_bytes(params.target_policy, &recipient_bytes)?;
    let resealed = Envelope::seal(
        params.target_policy,
        &recipient_pk,
        params.aead,
        &plaintext,
        params.aad,
    )?;

    if resealed.len() > MAX_ENVELOPE_BYTES {
        return Err(MigrateError::InvalidInput(format!(
            "resealed envelope ({} bytes) exceeds maximum supported envelope size ({MAX_ENVELOPE_BYTES} bytes)",
            resealed.len()
        )));
    }

    write_new_file(params.output, &resealed)?;

    Ok(format!(
        "MIGRATED input={} output={} source_kem={} target_kem={} aead={} plaintext_bytes={} output_bytes={}\n",
        sanitize_terminal_text(&params.input.display().to_string()),
        sanitize_terminal_text(&params.output.display().to_string()),
        src_hdr.kem().name(),
        recipient_pk.algorithm().name(),
        params.aead.name(),
        plaintext.len(),
        resealed.len()
    ))
}

/// Runs a complete 3-stage migration demonstration in memory (zero leftover files):
/// Stage 1: seal under ML-KEM-768 -> Stage 2: Keyring open + reseal to X-Wing -> Stage 3: enforce `HybridRequired`.
pub fn run_migration_demo() -> Result<String> {
    let aad = b"quantaegis-migrate-demo-record-1";
    let payload = b"confidential long-lived record protected against Harvest-Now-Decrypt-Later";

    let legacy_kp = AgileKeyPair::generate(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
    )?;
    let legacy_env = Envelope::seal(
        SecurityPolicy::CryptrecCategory3Plus,
        &legacy_kp.public,
        AeadAlgorithm::Aes256Gcm,
        payload,
        aad,
    )?;

    let target_kp = AgileKeyPair::generate(SecurityPolicy::HybridRequired, KemAlgorithm::XWing)?;
    let mut keyring = KemKeyring::new();
    let legacy_wire = Zeroizing::new(legacy_kp.secret.expose_wire_bytes());
    let target_wire = Zeroizing::new(target_kp.secret.expose_wire_bytes());
    keyring.add_wire_bytes(SecurityPolicy::CryptrecCategory3Plus, &legacy_wire)?;
    keyring.add_wire_bytes(SecurityPolicy::CryptrecCategory3Plus, &target_wire)?;

    let (raw_pt, _outcome) =
        keyring.open_with_metadata(SecurityPolicy::CryptrecCategory3Plus, &legacy_env, aad)?;
    let pt = Zeroizing::new(raw_pt);
    if pt.as_slice() != payload {
        return Err(MigrateError::Crypto(
            "demo stage 2 plaintext mismatch".to_owned(),
        ));
    }

    let migrated_env = Envelope::seal(
        SecurityPolicy::HybridRequired,
        &target_kp.public,
        AeadAlgorithm::Aes256Gcm,
        &pt,
        aad,
    )?;

    let legacy_rejected = Envelope::open(
        SecurityPolicy::HybridRequired,
        &legacy_kp.secret,
        &legacy_env,
        aad,
    )
    .is_err();
    if !legacy_rejected {
        return Err(MigrateError::Crypto(
            "demo stage 3 failed: legacy ML-KEM-768 was not rejected under HybridRequired"
                .to_owned(),
        ));
    }
    let final_pt = Zeroizing::new(Envelope::open(
        SecurityPolicy::HybridRequired,
        &target_kp.secret,
        &migrated_env,
        aad,
    )?);
    if final_pt.as_slice() != payload {
        return Err(MigrateError::Crypto(
            "demo stage 3 migrated plaintext mismatch".to_owned(),
        ));
    }

    Ok(format!(
        "Migration demo PASSED (3-stage lifecycle):\n  Stage 1: Sealed ML-KEM-768 envelope ({} bytes)\n  Stage 2: Keyring opened ML-KEM-768 and resealed to X-Wing ({} bytes)\n  Stage 3: HybridRequired rejected legacy ML-KEM-768 and opened migrated X-Wing ({} plaintext bytes)\n",
        legacy_env.len(),
        migrated_env.len(),
        final_pt.len()
    ))
}

/// Parses an AEAD algorithm CLI flag.
pub fn parse_aead(s: &str) -> Result<AeadAlgorithm> {
    match s {
        "aes-256-gcm" | "aes_256_gcm" => Ok(AeadAlgorithm::Aes256Gcm),
        "chacha20-poly1305" | "chacha20_poly1305" => Ok(AeadAlgorithm::ChaCha20Poly1305),
        _ => Err(MigrateError::InvalidArgs(format!(
            "unknown AEAD '{s}'; expected aes-256-gcm or chacha20-poly1305"
        ))),
    }
}

/// Publishes `bytes` to a brand-new file using a synced restricted staging file in the same
/// directory and atomic `hard_link` (refuses to overwrite existing destination; cleans up temp file on error).
pub fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd)
        .map_err(|_| MigrateError::Crypto("OS CSPRNG failed for temp filename".to_owned()))?;
    let mut hex = String::with_capacity(16);
    for b in rnd {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
    }
    let tmp_path: PathBuf = parent.join(format!(".quantaegis-migrate-tmp-{hex}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    let mut tmp = opts.open(&tmp_path).map_err(|e| {
        MigrateError::Io(format!(
            "cannot create staging file in '{}': {e}",
            parent.display()
        ))
    })?;

    let write_res = (|| -> std::io::Result<()> {
        tmp.write_all(bytes)?;
        tmp.sync_all()?;
        Ok(())
    })();
    drop(tmp);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(MigrateError::Io(format!(
            "failed writing staging file for '{}': {err}",
            path.display()
        )));
    }

    // Atomic no-clobber link into final destination; fails with AlreadyExists if target exists.
    let link_res = fs::hard_link(&tmp_path, path);
    let _ = fs::remove_file(&tmp_path);
    link_res.map_err(|e| {
        MigrateError::Io(format!(
            "cannot publish new output file '{}': {e}",
            path.display()
        ))
    })
}

/// Re-export helper for CLI parsing.
pub fn parse_policy_flag(s: &str) -> Result<SecurityPolicy> {
    parse_sdk_policy(s)
}
