//! RFC 10073 composite raw public key and signature exchange with Bouncy Castle Java.

use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use quantaegis_core::Signature as _;
use quantaegis_hybrid::mldsa65_ed25519::{MlDsa65Ed25519, Signature, VerifyingKey};

use super::{OsRng, from_hex, to_hex};

const MESSAGE: &[u8] = b"QuantAegis composite interoperability\x00\xff";
const BCPROV_VERSION: &str = "1.87";

pub(super) fn run() -> Result<(), String> {
    let jar = env::var_os("QUANTAEGIS_BCPROV_JAR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            format!("set QUANTAEGIS_BCPROV_JAR to the bcprov-jdk18on {BCPROV_VERSION} jar")
        })?;
    if !jar.is_file() {
        return Err(format!(
            "QUANTAEGIS_BCPROV_JAR is not a file: {}",
            jar.display()
        ));
    }
    let helper =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/interop/CompositeInterop.java");
    let mut rng = OsRng;
    let (vk, sk) = MlDsa65Ed25519::keygen(&mut rng).map_err(|e| e.to_string())?;
    for ctx in [b"".as_slice(), b"qa\x00interop"] {
        let sig = MlDsa65Ed25519::sign(&sk, MESSAGE, ctx, &mut rng).map_err(|e| e.to_string())?;
        let mut child = Command::new("java")
            .arg("--class-path")
            .arg(&jar)
            .arg(&helper)
            .arg(BCPROV_VERSION)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!("cannot run Bouncy Castle helper (install Java 21 or later): {e}")
            })?;
        let mut stdin = child.stdin.take().ok_or("failed to open Java stdin")?;
        let sent = writeln!(
            stdin,
            "{}\n{}\n{}\n{}",
            to_hex(MESSAGE),
            to_hex(ctx),
            to_hex(vk.as_bytes()),
            to_hex(sig.as_bytes())
        );
        drop(stdin);
        let output = child
            .wait_with_output()
            .map_err(|e| format!("waiting for Java: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "Bouncy Castle helper failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        sent.map_err(|e| format!("writing to Java: {e}"))?;
        let stdout = String::from_utf8(output.stdout).map_err(|e| e.to_string())?;
        let fields: Vec<_> = stdout.lines().collect();
        let [version, peer_vk, peer_sig] = fields.as_slice() else {
            return Err(format!(
                "expected three lines from the Bouncy Castle helper, got {}",
                fields.len()
            ));
        };
        let peer_vk = VerifyingKey::from_bytes(&from_hex(peer_vk)?)
            .map_err(|e| format!("peer public key: {e}"))?;
        let peer_sig = Signature::from_bytes(&from_hex(peer_sig)?)
            .map_err(|e| format!("peer signature: {e}"))?;
        MlDsa65Ed25519::verify(&peer_vk, MESSAGE, ctx, &peer_sig)
            .map_err(|e| format!("QuantAegis rejected the Bouncy Castle signature: {e}"))?;
        if MlDsa65Ed25519::verify(&peer_vk, b"changed", ctx, &peer_sig).is_ok() {
            return Err(String::from("QuantAegis accepted a changed message"));
        }
        println!(
            "  [PASS] Bouncy Castle {version}: RFC 10073 MLDSA65-Ed25519-SHA512, context length {}",
            ctx.len()
        );
    }
    Ok(())
}
