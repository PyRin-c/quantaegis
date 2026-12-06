//! Live SDK interoperability tests with the OpenSSL default provider.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use quantaegis_core::{CryptoRng, Result as PqcResult, Signature};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sdk::{
    AgilePublicKey, AgileSigningKey, AgileSigningKeyPair, AgileVerifyingKey, KemAlgorithm,
    SecurityPolicy, SignatureAlgorithm, rfc9881, rfc9909, rfc9935,
};
use quantaegis_slh_dsa::{
    slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
    slh_dsa_shake_256f, slh_dsa_shake_256s,
};

use super::{OsRng, to_hex};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> PqcResult<()>;

const POLICY: SecurityPolicy = SecurityPolicy::Permissive;
const MESSAGE: &[u8] = b"QuantAegis OpenSSL interoperability\x00\xff";
const WRONG_MESSAGE: &[u8] = b"QuantAegis OpenSSL interoperability\x00\xfe";
// Public test seeds. The OpenSSL-generated peer uses fresh ephemeral keys.
const KEM_SEED: [u8; 64] = {
    let mut seed = [0x40; 64];
    // Distinct d and z detect swapped fields in the implicit-rejection check.
    seed[63] = 0x42;
    seed
};
const DSA_SEED: [u8; 32] = [0x41; 32];
const CTX: &[u8] = b"qa\x00interop";

#[derive(Clone, Copy, Debug)]
enum Encoding {
    Der,
    Pem,
}

impl Encoding {
    fn name(self) -> &'static str {
        match self {
            Self::Der => "DER",
            Self::Pem => "PEM",
        }
    }

    fn context(self) -> &'static [u8] {
        match self {
            Self::Der => b"",
            Self::Pem => CTX,
        }
    }
}

const ENCODINGS: [Encoding; 2] = [Encoding::Der, Encoding::Pem];

struct Scratch(PathBuf);

impl Scratch {
    fn create() -> TestResult<Self> {
        let mut random = [0; 16];
        OsRng.try_fill_bytes(&mut random)?;
        let path = env::temp_dir().join(format!("qa-openssl-{}", to_hex(&random)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "could not remove OpenSSL test files at {}: {e}",
                self.0.display()
            );
        }
    }
}

struct OpenSsl {
    exe: PathBuf,
    dir: Scratch,
}

impl OpenSsl {
    fn new() -> TestResult<Self> {
        let exe = PathBuf::from(
            env::var_os("QUANTAEGIS_OPENSSL")
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "openssl".into()),
        );
        let exe = if exe.is_absolute() || exe.components().count() > 1 {
            std::path::absolute(exe)?
        } else {
            exe
        };
        let peer = Self {
            exe,
            dir: Scratch::create()?,
        };
        peer.write("openssl.cnf", b"")?;
        let version = peer.checked("version", &[])?;
        let version = String::from_utf8_lossy(&version.stdout);
        if !supported_version(&version) {
            return Err(format!(
                "expected OpenSSL 3.5 or later for both the CLI and its library, found {}",
                version.trim()
            )
            .into());
        }
        println!("=== [Interop] {} (default provider) ===", version.trim());
        Ok(peer)
    }

    fn output(&self, command: &str, args: &[&str]) -> TestResult<Output> {
        let mut process = Command::new(&self.exe);
        process.arg(command);
        if command != "version" {
            process.args(["-provider", "default"]);
        }
        process
            .args(args)
            .current_dir(&self.dir.0)
            .env("OPENSSL_CONF", "openssl.cnf")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                format!(
                    "cannot run {} (set QUANTAEGIS_OPENSSL to an OpenSSL 3.5+ executable): {e}",
                    self.exe.display()
                )
                .into()
            })
    }

    fn checked(&self, command: &str, args: &[&str]) -> TestResult<Output> {
        let output = self.output(command, args)?;
        if !output.status.success() {
            return Err(format!(
                "openssl {command} {} failed ({}): {}",
                args.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim(),
            )
            .into());
        }
        Ok(output)
    }

    fn read(&self, file: &str) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.dir.0.join(file)).map_err(|e| format!("read {file}: {e}"))?)
    }

    fn write(&self, file: &str, bytes: impl AsRef<[u8]>) -> TestResult {
        Ok(fs::write(self.dir.0.join(file), bytes).map_err(|e| format!("write {file}: {e}"))?)
    }

    fn keygen(&self, algorithm: &str) -> TestResult {
        self.checked(
            "genpkey",
            &["-algorithm", algorithm, "-out", "generated.pem"],
        )?;
        Ok(())
    }

    fn export_keys(&self, encoding: Encoding) -> TestResult {
        let args = ["-in", "generated.pem", "-outform", encoding.name()];
        self.checked(
            "pkey",
            &[args.as_slice(), &["-out", "peer-private.key"]].concat(),
        )?;
        self.checked(
            "pkey",
            &[args.as_slice(), &["-pubout", "-out", "peer-public.key"]].concat(),
        )?;
        Ok(())
    }

    fn decaps(&self, private_key: &str, encoding: Encoding) -> TestResult<Vec<u8>> {
        self.checked(
            "pkeyutl",
            &[
                "-decap",
                "-inkey",
                private_key,
                "-keyform",
                encoding.name(),
                "-in",
                "ciphertext.bin",
                "-secret",
                "secret.bin",
            ],
        )?;
        self.read("secret.bin")
    }

    fn encaps(&self, encoding: Encoding) -> TestResult<(Vec<u8>, Vec<u8>)> {
        self.checked(
            "pkeyutl",
            &[
                "-encap",
                "-pubin",
                "-inkey",
                "qa-public.key",
                "-keyform",
                encoding.name(),
                "-out",
                "ciphertext.bin",
                "-secret",
                "secret.bin",
            ],
        )?;
        Ok((self.read("ciphertext.bin")?, self.read("secret.bin")?))
    }

    fn verify(
        &self,
        options: &[&str],
        public_key: &str,
        signature: &[u8],
        check_changed_message: bool,
    ) -> TestResult {
        self.write("signature.bin", signature)?;
        let args = [
            options,
            &[
                "-verify",
                "-pubin",
                "-inkey",
                public_key,
                "-sigfile",
                "signature.bin",
            ],
        ]
        .concat();
        self.checked(
            "pkeyutl",
            &[args.as_slice(), &["-in", "message.bin"]].concat(),
        )?;
        if check_changed_message {
            let rejected = self.output(
                "pkeyutl",
                &[args.as_slice(), &["-in", "wrong-message.bin"]].concat(),
            )?;
            check(
                rejected.status.code() == Some(1)
                    && String::from_utf8_lossy(&rejected.stdout)
                        .contains("Signature Verification Failure"),
                "OpenSSL did not report signature verification failure for a changed message",
            )?;
        }
        Ok(())
    }
}

fn supported_version(version: &str) -> bool {
    if let Some((cli, library)) = version.split_once("(Library:") {
        return supported_release(cli) && supported_release(library);
    }
    supported_release(version)
}

fn supported_release(version: &str) -> bool {
    let mut words = version.split_whitespace();
    if words.next() != Some("OpenSSL") {
        return false;
    }
    let mut parts = words.next().unwrap_or_default().split('.');
    matches!(
        (
            parts.next().and_then(|s| s.parse::<u32>().ok()),
            parts.next().and_then(|s| s.parse::<u32>().ok())
        ),
        (Some(3), Some(5..)) | (Some(4..), Some(_))
    )
}

fn kem_case(peer: &OpenSsl, alg: KemAlgorithm, qa_public: &[u8]) -> TestResult {
    let qa_public = AgilePublicKey::from_raw(POLICY, alg, qa_public)?;
    let qa_secret =
        rfc9935::decode_pkcs8_der(POLICY, &rfc9935::encode_pkcs8_seed_der(alg, &KEM_SEED)?)?;
    peer.keygen(alg.name())?;
    for encoding in ENCODINGS {
        (|| -> TestResult {
            peer.export_keys(encoding)?;
            let (peer_public, peer_private) = (
                peer.read("peer-public.key")?,
                peer.read("peer-private.key")?,
            );
            let (public, private) = match encoding {
                Encoding::Der => {
                    peer.write("qa-public.key", rfc9935::encode_spki_der(&qa_public)?)?;
                    peer.write(
                        "qa-private.key",
                        rfc9935::encode_pkcs8_seed_der(alg, &KEM_SEED)?,
                    )?;
                    (
                        rfc9935::decode_spki_der(POLICY, &peer_public)?,
                        rfc9935::decode_pkcs8_der(POLICY, &peer_private)?,
                    )
                }
                Encoding::Pem => {
                    peer.write("qa-public.key", rfc9935::encode_spki_pem(&qa_public)?)?;
                    peer.write(
                        "qa-private.key",
                        rfc9935::encode_pkcs8_seed_pem(alg, &KEM_SEED)?,
                    )?;
                    (
                        rfc9935::decode_spki_pem(POLICY, std::str::from_utf8(&peer_public)?)?,
                        rfc9935::decode_pkcs8_pem(POLICY, std::str::from_utf8(&peer_private)?)?,
                    )
                }
            };
            check(
                public.algorithm() == alg && private.algorithm() == alg,
                "unexpected ML-KEM OID",
            )?;

            // OpenSSL encapsulates to the QA SPKI. Both peers decapsulate with the QA key.
            let (mut ciphertext, secret) = peer.encaps(encoding)?;
            check(
                qa_secret.decaps(POLICY, &ciphertext)?.expose_secret() == secret.as_slice(),
                "OpenSSL encapsulation / QuantAegis decapsulation mismatch",
            )?;
            check(
                peer.decaps("qa-private.key", encoding)? == secret,
                "OpenSSL PKCS#8 seed import mismatch",
            )?;

            if matches!(encoding, Encoding::Der) {
                peer.write(
                    "qa-expanded.der",
                    rfc9935::encode_pkcs8_expanded_der(&qa_secret)?,
                )?;
                check(
                    peer.decaps("qa-expanded.der", encoding)? == secret,
                    "OpenSSL expanded PKCS#8 import mismatch",
                )?;
            }

            ciphertext[0] ^= 1;
            peer.write("ciphertext.bin", &ciphertext)?;
            let rejected = peer.decaps("qa-private.key", encoding)?;
            check(
                rejected != secret
                    && qa_secret.decaps(POLICY, &ciphertext)?.expose_secret()
                        == rejected.as_slice(),
                "implicit rejection mismatch",
            )?;

            // QA imports both OpenSSL key files. Exercise the imported private key as well.
            let (ciphertext, secret) = public.encaps(POLICY)?;
            peer.write("ciphertext.bin", &ciphertext)?;
            let peer_secret = peer.decaps("peer-private.key", encoding)?;
            check(
                secret.expose_secret() == peer_secret.as_slice(),
                "QuantAegis encapsulation / OpenSSL decapsulation mismatch",
            )?;
            check(
                private.decaps(POLICY, &ciphertext)?.expose_secret() == peer_secret.as_slice(),
                "QuantAegis PKCS#8 import mismatch",
            )
        })()
        .map_err(|e| format!("{} {}: {e}", alg.name(), encoding.name()))?;
    }
    println!(
        "  [PASS] {} SPKI/PKCS#8 DER and PEM, bidirectional KEM and implicit rejection",
        alg.name()
    );
    Ok(())
}

fn exchange_signature_keys(
    peer: &OpenSsl,
    qa: &AgileSigningKeyPair,
    ml_dsa: bool,
    encoding: Encoding,
) -> TestResult<(AgileVerifyingKey, AgileSigningKey)> {
    peer.export_keys(encoding)?;
    let alg = qa.verifying.algorithm();
    let peer_public = peer.read("peer-public.key")?;
    let peer_private = peer.read("peer-private.key")?;
    let keys = match (ml_dsa, encoding) {
        (true, Encoding::Der) => {
            peer.write("qa-public.key", rfc9881::encode_spki_der(&qa.verifying)?)?;
            peer.write(
                "qa-private.key",
                rfc9881::encode_pkcs8_seed_der(alg, &DSA_SEED)?,
            )?;
            (
                rfc9881::decode_spki_der(POLICY, &peer_public)?,
                rfc9881::decode_pkcs8_der(POLICY, &peer_private)?,
            )
        }
        (true, Encoding::Pem) => {
            peer.write("qa-public.key", rfc9881::encode_spki_pem(&qa.verifying)?)?;
            peer.write(
                "qa-private.key",
                rfc9881::encode_pkcs8_seed_pem(alg, &DSA_SEED)?,
            )?;
            (
                rfc9881::decode_spki_pem(POLICY, std::str::from_utf8(&peer_public)?)?,
                rfc9881::decode_pkcs8_pem(POLICY, std::str::from_utf8(&peer_private)?)?,
            )
        }
        (false, Encoding::Der) => {
            peer.write("qa-public.key", rfc9909::encode_spki_der(&qa.verifying)?)?;
            peer.write("qa-private.key", rfc9909::encode_pkcs8_der(&qa.signing)?)?;
            (
                rfc9909::decode_spki_der(POLICY, &peer_public)?,
                rfc9909::decode_pkcs8_der(POLICY, &peer_private)?,
            )
        }
        (false, Encoding::Pem) => {
            peer.write("qa-public.key", rfc9909::encode_spki_pem(&qa.verifying)?)?;
            peer.write("qa-private.key", rfc9909::encode_pkcs8_pem(&qa.signing)?)?;
            (
                rfc9909::decode_spki_pem(POLICY, std::str::from_utf8(&peer_public)?)?,
                rfc9909::decode_pkcs8_pem(POLICY, std::str::from_utf8(&peer_private)?)?,
            )
        }
    };
    check(
        keys.0.algorithm() == alg && keys.1.algorithm() == alg,
        "unexpected signature OID",
    )?;
    Ok(keys)
}

fn signature_case(peer: &OpenSsl, alg: SignatureAlgorithm, verify: Verify) -> TestResult {
    let ml_dsa = matches!(
        alg,
        SignatureAlgorithm::MlDsa44 | SignatureAlgorithm::MlDsa65 | SignatureAlgorithm::MlDsa87
    );
    let qa = if ml_dsa {
        AgileSigningKeyPair::from_seed(POLICY, alg, &DSA_SEED)?
    } else {
        AgileSigningKeyPair::generate(POLICY, alg)?
    };
    peer.keygen(alg.name())?;
    for encoding in ENCODINGS {
        (|| -> TestResult {
            let (public, private) = exchange_signature_keys(peer, &qa, ml_dsa, encoding)?;
            let ctx = encoding.context();
            let ctx_option = format!("hexcontext-string:{}", to_hex(ctx));
            let mut args = vec!["-rawin", "-keyform", encoding.name()];
            if !ctx.is_empty() {
                args.extend(["-pkeyopt", &ctx_option]);
            }
            let sign = |key| -> TestResult<Vec<u8>> {
                peer.checked(
                    "pkeyutl",
                    &[
                        args.as_slice(),
                        &[
                            "-sign",
                            "-inkey",
                            key,
                            "-in",
                            "message.bin",
                            "-out",
                            "signature.bin",
                        ],
                    ]
                    .concat(),
                )?;
                peer.read("signature.bin")
            };
            // OpenSSL signs using QA's PKCS#8, QA verifies against its original key.
            verify(
                qa.verifying.raw_bytes(),
                MESSAGE,
                ctx,
                &sign("qa-private.key")?,
            )?;
            if ml_dsa && matches!(encoding, Encoding::Der) {
                peer.write(
                    "qa-expanded.der",
                    rfc9881::encode_pkcs8_expanded_der(&qa.signing)?,
                )?;
                verify(
                    qa.verifying.raw_bytes(),
                    MESSAGE,
                    ctx,
                    &sign("qa-expanded.der")?,
                )?;
                peer.write(
                    "qa-both.der",
                    rfc9881::encode_pkcs8_both_der(alg, &DSA_SEED)?,
                )?;
                verify(
                    qa.verifying.raw_bytes(),
                    MESSAGE,
                    ctx,
                    &sign("qa-both.der")?,
                )?;
            }
            // OpenSSL signs with its key. QA imports the peer SPKI and verifies.
            let peer_signature = sign("peer-private.key")?;
            verify(public.raw_bytes(), MESSAGE, ctx, &peer_signature)?;
            check(
                verify(public.raw_bytes(), WRONG_MESSAGE, ctx, &peer_signature).is_err(),
                "QuantAegis accepted an OpenSSL signature for a changed message",
            )?;
            peer.verify(
                &args,
                "peer-public.key",
                private.sign(POLICY, MESSAGE, ctx)?.raw_bytes(),
                false,
            )?;

            // QA signs with its key. OpenSSL imports the QA SPKI and verifies.
            peer.verify(
                &args,
                "qa-public.key",
                qa.signing.sign(POLICY, MESSAGE, ctx)?.raw_bytes(),
                true,
            )
        })()
        .map_err(|e| format!("{} {}: {e}", alg.name(), encoding.name()))?;
    }
    println!(
        "  [PASS] {} SPKI/PKCS#8 DER and PEM, bidirectional signatures",
        alg.name()
    );
    Ok(())
}

fn check(condition: bool, message: &str) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

pub(super) fn run() -> TestResult {
    let peer = OpenSsl::new()?;
    peer.write("message.bin", MESSAGE)?;
    peer.write("wrong-message.bin", WRONG_MESSAGE)?;

    let (d, z) = KEM_SEED.split_at(32);
    let (d, z) = (d.try_into()?, z.try_into()?);
    macro_rules! kem_case {
        ($variant:ident, $module:ident) => {{
            let (public, _) = $module::hazmat::keygen_internal(d, z);
            kem_case(&peer, KemAlgorithm::$variant, public.as_bytes())?;
        }};
    }
    kem_case!(MlKem512, ml_kem_512);
    kem_case!(MlKem768, ml_kem_768);
    kem_case!(MlKem1024, ml_kem_1024);

    macro_rules! ml_dsa_case {
        ($variant:ident, $module:ident) => {
            signature_case(
                &peer,
                SignatureAlgorithm::$variant,
                |key, message, ctx, sig| {
                    let key = $module::VerifyingKey::from_bytes(key)?;
                    let sig = $module::Signature::from_bytes(sig)?;
                    $variant::verify(&key, message, ctx, &sig)
                },
            )?;
        };
    }
    ml_dsa_case!(MlDsa44, ml_dsa_44);
    ml_dsa_case!(MlDsa65, ml_dsa_65);
    ml_dsa_case!(MlDsa87, ml_dsa_87);

    macro_rules! slh_dsa_case {
        ($variant:ident, $module:ident) => {
            signature_case(
                &peer,
                SignatureAlgorithm::$variant,
                |key, message, ctx, sig| {
                    $module::VerifyingKey::from_bytes(key)?.verify_bytes(message, ctx, sig)
                },
            )?;
        };
    }
    slh_dsa_case!(SlhDsaShake128s, slh_dsa_shake_128s);
    slh_dsa_case!(SlhDsaShake128f, slh_dsa_shake_128f);
    slh_dsa_case!(SlhDsaShake192s, slh_dsa_shake_192s);
    slh_dsa_case!(SlhDsaShake192f, slh_dsa_shake_192f);
    slh_dsa_case!(SlhDsaShake256s, slh_dsa_shake_256s);
    slh_dsa_case!(SlhDsaShake256f, slh_dsa_shake_256f);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn recognizes_supported_openssl_releases() {
        for version in [
            "OpenSSL 3.5.0",
            "OpenSSL 3.10.0",
            "OpenSSL 4.1.0",
            "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.10 1 Dec 2026)",
        ] {
            assert!(super::supported_version(version));
        }
        for version in [
            "",
            "OpenSSL 3.4.10",
            "LibreSSL 4.1.0",
            "OpenSSL 4.x",
            "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.0.13 30 Jan 2024)",
        ] {
            assert!(!super::supported_version(version));
        }
    }
}
