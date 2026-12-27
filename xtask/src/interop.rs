//! Live bidirectional interoperability with Go, OpenSSL and Bouncy Castle.
//!
//! Go is the default backend. A missing Go toolchain is an error. When Go lacks `crypto/mldsa`
//! (Go 1.26+), the ML-DSA checks are reported as `[SKIP]`. By default a SKIP does not fail the run
//! (convenient for local development with an older Go); in strict mode (`--strict` or
//! `QUANTAEGIS_INTEROP_STRICT=1`, intended for CI) every SKIP is a failure.

mod bouncycastle;
mod openssl;

use std::env;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use quantaegis_core::{CryptoRng, Error, Kem, Result as PqcResult, Signature};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{MlKem768, MlKem1024, ml_kem_768, ml_kem_1024};

struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> PqcResult<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0F) as usize]));
    }
    out
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(String::from("odd hex length"));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(chunk[0])?;
        let lo = decode_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: {b}")),
    }
}

fn send_cmd<W: Write, R: BufRead>(
    stdin: &mut W,
    stdout: &mut R,
    cmd: &str,
) -> Result<String, String> {
    writeln!(stdin, "{cmd}").map_err(|e| format!("write to go helper failed: {e}"))?;
    stdin.flush().map_err(|e| format!("flush failed: {e}"))?;
    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .map_err(|e| format!("read from go helper failed: {e}"))?;
    line.truncate(line.trim_end().len());
    let leading = line.len() - line.trim_start().len();
    if leading > 0 {
        line.drain(..leading);
    }
    Ok(line)
}

fn ok_fields<const N: usize>(line: &str) -> Option<[&str; N]> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "OK" {
        return None;
    }
    let mut values = [""; N];
    for value in &mut values {
        *value = fields.next()?;
    }
    fields.next().is_none().then_some(values)
}

/// Environment variable enabling strict mode (every SKIP is a failure).
const STRICT_ENV: &str = "QUANTAEGIS_INTEROP_STRICT";

/// Parses a boolean environment value (`1`/`true`/`yes`/`on`, `0`/`false`/`no`/`off`/empty).
fn parse_flag(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "" | "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid {STRICT_ENV} value `{other}` (expected 1/0, true/false, yes/no, on/off)"
        )),
    }
}

/// Strict mode is enabled by `--strict` or by `QUANTAEGIS_INTEROP_STRICT`.
fn strict_mode(flag: bool) -> Result<bool, String> {
    match env::var(STRICT_ENV) {
        Ok(raw) => Ok(flag || parse_flag(&raw)?),
        Err(env::VarError::NotPresent) => Ok(flag),
        Err(e) => Err(format!("{STRICT_ENV}: {e}")),
    }
}

/// Reports a skipped check: printed as `[SKIP]` normally, returned as an error in strict mode.
fn skip(reason: &str, strict: bool) -> Result<(), String> {
    if strict {
        Err(format!(
            "{reason} (SKIP is treated as a failure in strict mode: --strict / {STRICT_ENV}=1)"
        ))
    } else {
        println!("  [SKIP] {reason}");
        Ok(())
    }
}

/// Whether the `go` command can be executed.
fn go_available() -> bool {
    Command::new("go")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Backend {
    #[default]
    Go,
    OpenSsl,
    BouncyCastle,
}

impl Backend {
    pub(crate) fn parse(value: Option<&str>) -> Result<Self, String> {
        match value {
            Some("go") => Ok(Self::Go),
            Some("openssl") => Ok(Self::OpenSsl),
            Some("bouncycastle") => Ok(Self::BouncyCastle),
            _ => Err(String::from(
                "`--backend` requires `go`, `openssl` or `bouncycastle`",
            )),
        }
    }
}

/// Runs the selected interop suite; `strict_flag` mirrors `--strict`.
pub(crate) fn run(backend: Backend, strict_flag: bool) -> Result<(), String> {
    let strict = strict_mode(strict_flag)?;
    match backend {
        Backend::Go => run_go(strict),
        Backend::OpenSsl => openssl::run().map_err(|e| format!("{e:#}")),
        Backend::BouncyCastle => bouncycastle::run(),
    }
}

#[allow(clippy::too_many_lines)]
fn run_go(strict: bool) -> Result<(), String> {
    const ROUNDS: usize = 50;
    println!(
        "=== [Interop] Bidirectional Interop: Rust quantaegis-ml-kem <-> Go stdlib crypto/mlkem ==="
    );
    if strict {
        println!("  [INFO] strict mode: every SKIP is treated as a failure");
    }
    // A missing toolchain is always fatal (as before strict mode existed), so a CI runner that
    // lost Go can never turn the interop gate into a silent pass.
    if !go_available() {
        return Err(String::from(
            "Go toolchain not found on PATH (`go version` failed); install Go 1.26+ to run the ML-KEM and ML-DSA interop checks",
        ));
    }

    let mut child = Command::new("go")
        .args(["run", "tests/interop/go_mlkem_interop.go"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch Go interop helper (is `go` installed?): {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| String::from("failed to capture go stdin"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| String::from("failed to capture go stdout"))?;
    let mut stdout = BufReader::new(stdout_pipe);
    let mut rng = OsRng;

    // 1. ML-KEM-768 bidirectional handshakes
    for round in 0..ROUNDS {
        // Direction A: Rust KeyGen -> Go Encaps -> Rust Decaps
        let (ek, dk) = MlKem768::keygen(&mut rng).map_err(|e| e.to_string())?;
        let resp = send_cmd(
            &mut stdin,
            &mut stdout,
            &format!("ENCAPS 768 {}", to_hex(ek.as_bytes())),
        )?;
        let Some([ct_hex, ss_hex]) = ok_fields(&resp) else {
            return Err(format!(
                "768 Rust->Go encaps failed at round {round}: {resp}"
            ));
        };
        let ct_bytes = from_hex(ct_hex)?;
        let ss_go = from_hex(ss_hex)?;
        let ct = ml_kem_768::Ciphertext::from_bytes(&ct_bytes).map_err(|e| e.to_string())?;
        let ss_rust = MlKem768::decaps(&dk, &ct).map_err(|e| e.to_string())?;
        if ss_rust.expose_secret().as_slice() != ss_go.as_slice() {
            return Err(format!(
                "768 Rust->Go shared secret mismatch at round {round}"
            ));
        }

        // Tamper 1 bit -> Rust implicit rejection must differ from Go shared secret
        let mut bad_ct = ct_bytes;
        let bad_idx = round % bad_ct.len();
        bad_ct[bad_idx] ^= 0x01;
        let bad_ct_parsed =
            ml_kem_768::Ciphertext::from_bytes(&bad_ct).map_err(|e| e.to_string())?;
        let ss_rej = MlKem768::decaps(&dk, &bad_ct_parsed).map_err(|e| e.to_string())?;
        if ss_rej.expose_secret().as_slice() == ss_go.as_slice() {
            return Err(format!("768 implicit rejection failed at round {round}"));
        }

        // Direction B: Go KeyGen -> Rust Encaps -> Go Decaps
        let resp = send_cmd(&mut stdin, &mut stdout, "KEYGEN 768")?;
        let Some([go_seed_hex, ek_hex]) = ok_fields(&resp) else {
            return Err(format!("768 Go keygen failed at round {round}: {resp}"));
        };
        let go_ek_bytes = from_hex(ek_hex)?;
        let go_ek = ml_kem_768::EncapsulationKey::from_bytes(&go_ek_bytes)
            .map_err(|e| format!("Rust rejected valid Go ML-KEM-768 ek: {e}"))?;
        let (ct_rust, ss_rust) = MlKem768::encaps(&go_ek, &mut rng).map_err(|e| e.to_string())?;

        let resp = send_cmd(
            &mut stdin,
            &mut stdout,
            &format!("DECAPS 768 {go_seed_hex} {}", to_hex(ct_rust.as_bytes())),
        )?;
        let Some([ss_hex]) = ok_fields(&resp) else {
            return Err(format!("768 Go decaps failed at round {round}: {resp}"));
        };
        let ss_go = from_hex(ss_hex)?;
        if ss_rust.expose_secret().as_slice() != ss_go.as_slice() {
            return Err(format!(
                "768 Go->Rust shared secret mismatch at round {round}"
            ));
        }
    }
    println!(
        "  [PASS] ML-KEM-768:  {ROUNDS} Rust->Go + {ROUNDS} Go->Rust live handshakes & tampering checks"
    );

    // 2. ML-KEM-1024 bidirectional handshakes
    for round in 0..ROUNDS {
        // Direction A: Rust KeyGen -> Go Encaps -> Rust Decaps
        let (ek, dk) = MlKem1024::keygen(&mut rng).map_err(|e| e.to_string())?;
        let resp = send_cmd(
            &mut stdin,
            &mut stdout,
            &format!("ENCAPS 1024 {}", to_hex(ek.as_bytes())),
        )?;
        let Some([ct_hex, ss_hex]) = ok_fields(&resp) else {
            return Err(format!(
                "1024 Rust->Go encaps failed at round {round}: {resp}"
            ));
        };
        let ct_bytes = from_hex(ct_hex)?;
        let ss_go = from_hex(ss_hex)?;
        let ct = ml_kem_1024::Ciphertext::from_bytes(&ct_bytes).map_err(|e| e.to_string())?;
        let ss_rust = MlKem1024::decaps(&dk, &ct).map_err(|e| e.to_string())?;
        if ss_rust.expose_secret().as_slice() != ss_go.as_slice() {
            return Err(format!(
                "1024 Rust->Go shared secret mismatch at round {round}"
            ));
        }

        // Direction B: Go KeyGen -> Rust Encaps -> Go Decaps
        let resp = send_cmd(&mut stdin, &mut stdout, "KEYGEN 1024")?;
        let Some([go_seed_hex, ek_hex]) = ok_fields(&resp) else {
            return Err(format!("1024 Go keygen failed at round {round}: {resp}"));
        };
        let go_ek_bytes = from_hex(ek_hex)?;
        let go_ek = ml_kem_1024::EncapsulationKey::from_bytes(&go_ek_bytes)
            .map_err(|e| format!("Rust rejected valid Go ML-KEM-1024 ek: {e}"))?;
        let (ct_rust, ss_rust) = MlKem1024::encaps(&go_ek, &mut rng).map_err(|e| e.to_string())?;

        let resp = send_cmd(
            &mut stdin,
            &mut stdout,
            &format!("DECAPS 1024 {go_seed_hex} {}", to_hex(ct_rust.as_bytes())),
        )?;
        let Some([ss_hex]) = ok_fields(&resp) else {
            return Err(format!("1024 Go decaps failed at round {round}: {resp}"));
        };
        let ss_go = from_hex(ss_hex)?;
        if ss_rust.expose_secret().as_slice() != ss_go.as_slice() {
            return Err(format!(
                "1024 Go->Rust shared secret mismatch at round {round}"
            ));
        }
    }
    println!("  [PASS] ML-KEM-1024: {ROUNDS} Rust->Go + {ROUNDS} Go->Rust live handshakes");

    // 3. Invalid encapsulation key agreement (coeff 0 == 3329)
    let (ek, _dk) = MlKem768::keygen(&mut rng).map_err(|e| e.to_string())?;
    let mut bad_ek = *ek.as_bytes();
    bad_ek[0] = 0x01;
    bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D;
    let rust_rejected = ml_kem_768::EncapsulationKey::from_bytes(&bad_ek).is_err();
    let go_resp = send_cmd(
        &mut stdin,
        &mut stdout,
        &format!("ENCAPS 768 {}", to_hex(&bad_ek)),
    )?;
    if !rust_rejected || !go_resp.starts_with("ERR") {
        return Err(format!(
            "invalid ek agreement failed: rust_rejected={rust_rejected}, go_resp={go_resp}"
        ));
    }
    println!("  [PASS] Invalid ek (coeff == 3329) rejected identically by both Rust and Go");

    let _ = writeln!(stdin, "QUIT");
    let _ = child.wait();

    run_mldsa_interop(&mut rng, strict)?;
    Ok(())
}

fn opt_hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        String::from("-")
    } else {
        to_hex(bytes)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_mldsa_variant<S, V, G>(
    stdin: &mut impl Write,
    stdout: &mut impl BufRead,
    rng: &mut OsRng,
    tag: &str,
    rounds: usize,
    parse_vk: impl Fn(&[u8]) -> PqcResult<V>,
    parse_sig: impl Fn(&[u8]) -> PqcResult<G>,
    vk_bytes: impl Fn(&V) -> &[u8],
    sig_bytes: impl Fn(&G) -> &[u8],
) -> Result<(), String>
where
    S: Signature<VerifyingKey = V, Sig = G>,
{
    for round in 0..rounds {
        let msg = format!("interop-mldsa-{tag}-round-{round}");
        let ctx = if round % 2 == 0 {
            format!("ctx-{round}")
        } else {
            String::new()
        };

        // Direction A: Rust KeyGen + Sign -> Go Verify
        let (vk, sk) = S::keygen(rng).map_err(|e| e.to_string())?;
        let sig = S::sign(&sk, msg.as_bytes(), ctx.as_bytes(), rng).map_err(|e| e.to_string())?;
        let resp = send_cmd(
            stdin,
            stdout,
            &format!(
                "VERIFY {tag} {} {} {} {}",
                to_hex(vk_bytes(&vk)),
                opt_hex(msg.as_bytes()),
                opt_hex(ctx.as_bytes()),
                to_hex(sig_bytes(&sig))
            ),
        )?;
        if resp != "OK" {
            return Err(format!(
                "ML-DSA-{tag} Rust->Go verify failed at round {round}: {resp}"
            ));
        }

        // Tampered signature must be rejected by Go too.
        let mut bad_sig = sig_bytes(&sig).to_vec();
        let flip_idx = round % bad_sig.len();
        bad_sig[flip_idx] ^= 0x01;
        let resp_bad = send_cmd(
            stdin,
            stdout,
            &format!(
                "VERIFY {tag} {} {} {} {}",
                to_hex(vk_bytes(&vk)),
                opt_hex(msg.as_bytes()),
                opt_hex(ctx.as_bytes()),
                to_hex(&bad_sig)
            ),
        )?;
        if !resp_bad.starts_with("ERR") {
            return Err(format!(
                "ML-DSA-{tag} Go accepted tampered Rust signature at round {round}"
            ));
        }

        // Direction B: Go KeyGen + Sign -> Rust Verify
        let resp = send_cmd(
            stdin,
            stdout,
            &format!(
                "KEYGEN_SIGN {tag} {} {}",
                opt_hex(msg.as_bytes()),
                opt_hex(ctx.as_bytes())
            ),
        )?;
        let Some([vk_hex, sig_hex]) = ok_fields(&resp) else {
            return Err(format!(
                "ML-DSA-{tag} Go keygen/sign failed at round {round}: {resp}"
            ));
        };
        let go_vk = parse_vk(&from_hex(vk_hex)?).map_err(|e| e.to_string())?;
        let go_sig = parse_sig(&from_hex(sig_hex)?).map_err(|e| e.to_string())?;
        S::verify(&go_vk, msg.as_bytes(), ctx.as_bytes(), &go_sig).map_err(|e| {
            format!("ML-DSA-{tag} Rust rejected valid Go signature at round {round}: {e}")
        })?;
    }
    println!("  [PASS] ML-DSA-{tag}: {rounds} Rust->Go + {rounds} Go->Rust live signatures");
    Ok(())
}

fn run_mldsa_interop(rng: &mut OsRng, strict: bool) -> Result<(), String> {
    const ROUNDS: usize = 20;
    // `crypto/mldsa` was added in Go 1.26; skip on older Go toolchains (a failure in strict mode).
    let has_mldsa = Command::new("go")
        .args(["doc", "crypto/mldsa"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_mldsa {
        return skip(
            "Go toolchain does not include crypto/mldsa (requires Go 1.26+)",
            strict,
        );
    }

    println!(
        "=== [Interop] Bidirectional Interop: Rust quantaegis-ml-dsa <-> Go stdlib crypto/mldsa ==="
    );
    let mut child = Command::new("go")
        .args(["run", "tests/interop/go_mldsa_interop.go"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch Go ML-DSA interop helper: {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| String::from("failed to capture go stdin"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| String::from("failed to capture go stdout"))?;
    let mut stdout = BufReader::new(stdout_pipe);

    run_mldsa_variant::<MlDsa44, _, _>(
        &mut stdin,
        &mut stdout,
        rng,
        "44",
        ROUNDS,
        ml_dsa_44::VerifyingKey::from_bytes,
        ml_dsa_44::Signature::from_bytes,
        |v| v.as_bytes(),
        |s| s.as_bytes(),
    )?;
    run_mldsa_variant::<MlDsa65, _, _>(
        &mut stdin,
        &mut stdout,
        rng,
        "65",
        ROUNDS,
        ml_dsa_65::VerifyingKey::from_bytes,
        ml_dsa_65::Signature::from_bytes,
        |v| v.as_bytes(),
        |s| s.as_bytes(),
    )?;
    run_mldsa_variant::<MlDsa87, _, _>(
        &mut stdin,
        &mut stdout,
        rng,
        "87",
        ROUNDS,
        ml_dsa_87::VerifyingKey::from_bytes,
        ml_dsa_87::Signature::from_bytes,
        |v| v.as_bytes(),
        |s| s.as_bytes(),
    )?;

    let _ = writeln!(stdin, "QUIT");
    let _ = child.wait();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ok_fields, parse_flag, send_cmd, skip};

    #[test]
    fn reply_fields_require_exact_arity_and_preserve_trimming() -> Result<(), String> {
        let mut commands = Vec::new();
        let mut replies = " \u{3000}OK\t aa  bb \r\n  \n".as_bytes();
        let line = send_cmd(&mut commands, &mut replies, "TEST")?;
        assert_eq!(line, "OK\t aa  bb");
        assert_eq!(ok_fields(&line), Some(["aa", "bb"]));
        assert_eq!(ok_fields::<1>(&line), None);
        assert_eq!(ok_fields::<2>("OK aa"), None);
        assert_eq!(ok_fields::<2>("ERR aa bb"), None);
        assert_eq!(send_cmd(&mut commands, &mut replies, "NEXT")?, "");
        assert_eq!(commands, b"TEST\nNEXT\n");
        Ok(())
    }

    #[test]
    fn skip_fails_only_in_strict_mode() {
        assert!(skip("Go missing", false).is_ok());
        let err = skip("Go missing", true).err().unwrap_or_default();
        assert!(
            err.contains("Go missing") && err.contains("strict mode"),
            "{err}"
        );
    }

    #[test]
    fn strict_env_values_are_parsed() {
        for on in ["1", "true", "TRUE", "yes", "on", " 1 "] {
            assert_eq!(parse_flag(on), Ok(true), "{on}");
        }
        for off in ["", "0", "false", "no", "off"] {
            assert_eq!(parse_flag(off), Ok(false), "{off}");
        }
        assert!(parse_flag("strict").is_err());
    }
}
