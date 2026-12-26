//! Exercise the actual executable using only disposable keys and synthetic bytes.
#![forbid(unsafe_code)]

use quantaegis_sdk::{
    AeadAlgorithm::Aes256Gcm,
    AgileKeyPair, AgileSignature, AgileSigningKeyPair, Envelope,
    KemAlgorithm::{MlKem768, MlKem1024, XWing},
    SecurityPolicy::{self, CryptrecCategory3Plus as LEGACY, HybridRequired as HYBRID},
    SignatureAlgorithm::MlDsa65Ed25519,
};
use std::{
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const ID: &str = "record-7";
const DATA: &[u8] = b"disposable\0record";
const CTX: &[u8] = b"quantaegis-vault-cli-v1";
const SEAL: &[&str] = &["seal", ID, "data", "public", "signing", "sealed"];
const OPEN: &[&str] = &["open", ID, "sealed", "secret", "trusted", "out"];
const MIGRATE: &[&str] = &[
    "migrate", ID, "legacy", "old", "trusted", "public", "sealed",
];
const MAX: usize = 1024 * 1024;
const MAX_FRAME: usize = MAX + 17 + 255 + 3373;

struct Fixture {
    dir: TempDir,
    signer: AgileSigningKeyPair,
    current: AgileKeyPair,
    old: AgileKeyPair,
}

impl Fixture {
    fn new() -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let f = Self {
            dir: builder.prefix("vault-test-").tempdir()?,
            signer: AgileSigningKeyPair::generate(HYBRID, MlDsa65Ed25519)?,
            current: AgileKeyPair::generate(HYBRID, XWing)?,
            old: AgileKeyPair::generate(LEGACY, MlKem768)?,
        };
        f.write("data", DATA)?;
        f.write("public", &f.current.public.to_wire_bytes())?;
        f.write(
            "secret",
            &Zeroizing::new(f.current.secret.expose_wire_bytes()),
        )?;
        f.write("old", &Zeroizing::new(f.old.secret.expose_wire_bytes()))?;
        f.write(
            "signing",
            &Zeroizing::new(f.signer.signing.expose_wire_bytes()),
        )?;
        f.write("trusted", &f.signer.verifying.to_wire_bytes())?;
        Ok(f)
    }

    fn write(&self, name: &str, data: &[u8]) -> Result {
        Ok(fs::write(self.dir.path().join(name), data)?)
    }

    fn read(&self, name: &str) -> Result<Vec<u8>> {
        Ok(fs::read(self.dir.path().join(name))?)
    }

    fn cli(&self, args: &[&str], success: bool) -> Result<Output> {
        let result = Command::new(env!("CARGO_BIN_EXE_rust-vault-cli"))
            .current_dir(self.dir.path())
            .args(args)
            .output()?;
        assert_eq!(
            result.status.code(),
            Some(i32::from(!success)),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if !success {
            assert!(result.stdout.is_empty());
            assert!(!result.stderr.windows(DATA.len()).any(|bytes| bytes == DATA));
        }
        for entry in self.dir.path().read_dir()? {
            assert!(!entry?.file_name().to_string_lossy().starts_with(".vault-"));
        }
        Ok(result)
    }

    fn reject(&self, args: &[&str]) -> Result<String> {
        let result = self.cli(args, false)?;
        assert!(
            !self
                .dir
                .path()
                .join(args.last().ok_or("missing output")?)
                .try_exists()?
        );
        Ok(String::from_utf8(result.stderr)?)
    }

    // Seal independently as someone with the public key could do. Prove
    // AEAD succeeds before checking that the CLI rejects the inner frame.
    fn reject_inner(&self, frame: &[u8]) -> Result {
        for (kem, policy, name, command) in [
            (&self.current, HYBRID, "sealed", OPEN),
            (&self.old, LEGACY, "legacy", MIGRATE),
        ] {
            let ct = wrap(kem, policy, frame, ID)?;
            assert_eq!(
                Envelope::open(policy, &kem.secret, &ct, ID.as_bytes())?,
                frame
            );
            self.write(name, &ct)?;
            self.reject(command)?;
            assert_eq!(self.read(name)?, ct);
            fs::remove_file(self.dir.path().join(name))?;
        }
        Ok(())
    }

    fn sign(&self, mut message: Vec<u8>, ctx: &[u8]) -> Result<Vec<u8>> {
        let sig = self.signer.signing.sign(HYBRID, &message, ctx)?;
        field(&mut message, sig.raw_bytes())?;
        Ok(message)
    }
}

fn wrap(pair: &AgileKeyPair, policy: SecurityPolicy, frame: &[u8], id: &str) -> Result<Vec<u8>> {
    Ok(Envelope::seal(
        policy,
        &pair.public,
        Aes256Gcm,
        frame,
        id.as_bytes(),
    )?)
}

fn field(out: &mut Vec<u8>, value: &[u8]) -> Result {
    out.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn message(id: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    field(&mut bytes, &[1])?;
    field(&mut bytes, id.as_bytes())?;
    field(&mut bytes, data)?;
    Ok(bytes)
}

#[test]
fn seal_signs_the_canonical_message_and_inspect_cannot_detect_damage() -> Result {
    let f = Fixture::new()?;
    f.cli(SEAL, true)?;
    let mut ct = f.read("sealed")?;
    let inner = Envelope::open(HYBRID, &f.current.secret, &ct, ID.as_bytes())?;
    let msg = message(ID, DATA)?;
    let (signed, trailer) = inner.split_at(msg.len());
    assert_eq!(signed, msg);
    assert_eq!(&trailer[..4], &3373_u32.to_be_bytes());
    let sig = AgileSignature::from_raw(MlDsa65Ed25519, &trailer[4..])?;
    f.signer.verifying.verify(HYBRID, signed, CTX, &sig)?;
    *ct.last_mut().ok_or("no tag")? ^= 1;
    f.write("sealed", &ct)?;
    let report = String::from_utf8(f.cli(&["inspect", "sealed"], true)?.stdout)?;
    assert_eq!(
        report.trim(),
        "UNAUTHENTICATED version=1 kem=X-Wing aead=AES-256-GCM kem_ct_len=1120"
    );
    f.reject(OPEN)?;
    f.write("sealed", &ct[..9])?;
    f.reject(OPEN)?;
    Ok(())
}

#[test]
fn migrate_preserves_every_signed_byte_and_legacy_is_input_only() -> Result {
    let f = Fixture::new()?;
    let signed = f.sign(message(ID, DATA)?, CTX)?;
    let legacy = wrap(&f.old, LEGACY, &signed, ID)?;
    f.write("legacy", &legacy)?;
    f.write("old-public", &f.old.public.to_wire_bytes())?;
    f.reject(&["open", ID, "legacy", "old", "trusted", "out"])?;
    f.reject(&["open", ID, "legacy", "secret", "trusted", "out"])?;
    f.reject(&["seal", ID, "data", "old-public", "signing", "sealed"])?;
    f.reject(&[
        "migrate",
        ID,
        "legacy",
        "old",
        "trusted",
        "old-public",
        "sealed",
    ])?;
    f.cli(MIGRATE, true)?;
    let migrated = f.read("sealed")?;
    assert_eq!(Envelope::inspect(&migrated)?.kem(), XWing);
    assert_eq!(
        Envelope::open(HYBRID, &f.current.secret, &migrated, ID.as_bytes())?,
        signed
    );
    f.cli(OPEN, true)?;
    assert_eq!(f.read("out")?, DATA);
    f.cli(MIGRATE, false)?;
    assert_eq!(f.read("legacy")?, legacy);
    assert_eq!(f.read("sealed")?, migrated);
    Ok(())
}

#[test]
fn migrate_rejects_other_cryptrec_kems_even_with_matching_keys() -> Result {
    let f = Fixture::new()?;
    let signed = f.sign(message(ID, DATA)?, CTX)?;
    for alg in [XWing, MlKem1024] {
        let pair = AgileKeyPair::generate(LEGACY, alg)?;
        f.write("old", &Zeroizing::new(pair.secret.expose_wire_bytes()))?;
        f.write("legacy", &wrap(&pair, LEGACY, &signed, ID)?)?;
        f.reject(MIGRATE)?;
    }
    Ok(())
}

#[test]
fn both_paths_require_a_valid_signature_version_lengths_context_and_signed_id() -> Result {
    let f = Fixture::new()?;
    let msg = message(ID, DATA)?;
    f.reject_inner(DATA)?;
    f.reject_inner(&msg)?;
    f.reject_inner(&f.sign(msg.clone(), b"wrong-context")?)?;
    f.reject_inner(&f.sign(message("record-8", DATA)?, CTX)?)?;
    // Even valid signatures cannot legitimize unsupported versions or bad lengths.
    for offset in [0, 4, 5, 9 + ID.len()] {
        let mut invalid = msg.clone();
        invalid[offset] ^= 1;
        f.reject_inner(&f.sign(invalid, CTX)?)?;
    }
    let good = f.sign(msg.clone(), CTX)?;
    for offset in [msg.len() - 1, msg.len(), msg.len() + 4, good.len() - 1] {
        let mut bad = good.clone();
        bad[offset] ^= 1;
        f.reject_inner(&bad)?;
    }
    f.reject_inner(&good[..good.len() - 1])?;
    let mut trailing = good;
    trailing.push(0);
    f.reject_inner(&trailing)
}

#[test]
fn wrong_keys_aad_and_whole_file_substitution_produce_no_output() -> Result {
    let f = Fixture::new()?;
    let other = Fixture::new()?;
    let signed = f.sign(message(ID, DATA)?, CTX)?;
    let replacement = f.sign(message("record-8", DATA)?, CTX)?;
    for (pair, wrong, policy, input, command) in [
        (&f.current, &other.current, HYBRID, "sealed", OPEN),
        (&f.old, &other.old, LEGACY, "legacy", MIGRATE),
    ] {
        f.write(input, &wrap(pair, policy, &replacement, "record-8")?)?;
        f.reject(command)?;
        f.write(input, &wrap(pair, policy, &signed, "wrong-aad")?)?;
        f.reject(command)?;
        f.write(input, &wrap(wrong, policy, &signed, ID)?)?;
        f.reject(command)?;
        let mut damaged = wrap(pair, policy, &signed, ID)?;
        damaged[10] ^= 1;
        f.write(input, &damaged)?;
        f.reject(command)?;
        fs::remove_file(f.dir.path().join(input))?;
    }
    f.write("trusted", &other.signer.verifying.to_wire_bytes())?;
    f.reject_inner(&signed)?;
    f.write(
        "signing",
        &Zeroizing::new(other.signer.signing.expose_wire_bytes()),
    )?;
    f.write("trusted", &f.signer.verifying.to_wire_bytes())?;
    f.cli(SEAL, true)?;
    f.reject(OPEN)?;
    Ok(())
}

#[test]
fn retries_and_aliases_never_overwrite_inputs_or_outputs() -> Result {
    let f = Fixture::new()?;
    f.cli(SEAL, true)?;
    let sealed = f.read("sealed")?;
    f.cli(SEAL, false)?;
    f.cli(&["seal", ID, "data", "public", "signing", "data"], false)?;
    f.cli(
        &["open", ID, "sealed", "secret", "trusted", "sealed"],
        false,
    )?;
    f.write("out", b"existing")?;
    for _ in 0..2 {
        f.cli(OPEN, false)?;
        assert_eq!(f.read("out")?, b"existing");
    }
    assert_eq!(f.read("data")?, DATA);
    assert_eq!(f.read("sealed")?, sealed);
    Ok(())
}

#[test]
fn open_and_migrate_enforce_their_read_limits_before_parsing() -> Result {
    for (command, input, kem_ct_len) in [(OPEN, "sealed", 1120), (MIGRATE, "legacy", 1088)] {
        let f = Fixture::new()?;
        // Invalid QAEN magic reaches the SDK only when the entire input fits.
        let path = f.dir.path().join(input);
        let limit = u64::try_from(10 + kem_ct_len + MAX_FRAME + 16)?;
        fs::File::create(&path)?.set_len(limit)?;
        assert_eq!(f.reject(command)?.trim_end(), "vault: invalid ciphertext");

        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len(limit + 1)?;
        assert_eq!(f.reject(command)?.trim_end(), "vault: input too large");
    }
    Ok(())
}

#[test]
fn independent_plaintext_frame_and_envelope_boundaries() -> Result {
    let f = Fixture::new()?;
    let max_id = "X".repeat(255);
    for (id, data) in [("x", vec![]), (max_id.as_str(), vec![7; MAX])] {
        f.write("data", &data)?;
        f.cli(&["seal", id, "data", "public", "signing", "sealed"], true)?;
        f.cli(&["open", id, "sealed", "secret", "trusted", "out"], true)?;
        assert_eq!(f.read("out")?, data);
        let inner = Envelope::open(HYBRID, &f.current.secret, &f.read("sealed")?, id.as_bytes())?;
        fs::remove_file(f.dir.path().join("sealed"))?;
        if data.len() == MAX {
            assert_eq!(inner.len(), MAX_FRAME);
            f.write("legacy", &wrap(&f.old, LEGACY, &inner, id)?)?;
            f.cli(
                &[
                    "migrate", id, "legacy", "old", "trusted", "public", "sealed",
                ],
                true,
            )?;
            assert_eq!(
                fs::metadata(f.dir.path().join("sealed"))?.len(),
                u64::try_from(MAX_FRAME + 10 + 1120 + 16)?
            );
            fs::remove_file(f.dir.path().join("sealed"))?;
        }
        fs::remove_file(f.dir.path().join("out"))?;
    }
    for invalid in ["", &"x".repeat(256)] {
        f.reject(&["seal", invalid, "data", "public", "signing", "sealed"])?;
    }
    let oversized = vec![9; MAX + 1];
    f.write("data", &oversized)?;
    f.reject(SEAL)?;
    // Validly signed, below the global frame limit thanks to the short ID.
    f.reject_inner(&f.sign(message(ID, &oversized)?, CTX)?)?;
    let frame = f.sign(message(&max_id, &oversized)?, CTX)?;
    assert_eq!(frame.len(), MAX_FRAME + 1);
    f.write("legacy", &wrap(&f.old, LEGACY, &frame, &max_id)?)?;
    f.reject(&[
        "migrate", &max_id, "legacy", "old", "trusted", "public", "sealed",
    ])?;
    f.write("sealed", &wrap(&f.current, HYBRID, &frame, &max_id)?)?;
    f.reject(&["open", &max_id, "sealed", "secret", "trusted", "out"])?;
    f.cli(&["inspect", "sealed"], false)?;
    Ok(())
}
