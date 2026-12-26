//! Phase 3 offline SDK `SecurityPolicy` transition rehearsal (`rehearse` subcommand).
//!
//! Uses bounded streaming byte reads (enforcing line, total, and per-field caps before allocation)
//! and preallocated zeroizing key buffers. Emits human summary or `quantaegis-usage-v1` JSON
//! directly consumable by `tools/cbom/cbom.py`.

use crate::cert::{read_bounded_file, read_secret_file_bounded};
use crate::error::{MigrateError, Result};
use quantaegis_core::Error as CoreError;
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgileSecretKey, AgileSignature, AgileSigningKeyPair,
    AgileVerifyingKey, Envelope, KemAlgorithm, SecurityPolicy, SignatureAlgorithm,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// Domain-separation context for detached signed envelopes (matches `examples/migration-check`).
pub const SIGNED_ENVELOPE_CONTEXT: &[u8] = b"quantaegis-migration-envelope-v1";
const MAX_KEY_BYTES: usize = 4096;
const MAX_RECORDS: usize = 256;
const MAX_LINE_BYTES: usize = 2_220_000;
const MAX_STDIN_BYTES: usize = 16 * 1024 * 1024;
const MAX_AAD_BYTES: usize = 255;
const MAX_ENVELOPE_BYTES: usize = 1_053_815;
const MAX_SIG_BYTES: usize = 50_000;

/// Parses an SDK `SecurityPolicy` CLI token.
pub fn parse_sdk_policy(s: &str) -> Result<SecurityPolicy> {
    match s {
        "permissive" => Ok(SecurityPolicy::Permissive),
        "nist_post_2030" | "nist-post-2030" => Ok(SecurityPolicy::NistPost2030),
        "cryptrec_category3_plus" | "cryptrec-category3-plus" => {
            Ok(SecurityPolicy::CryptrecCategory3Plus)
        }
        "hybrid_required" | "hybrid-required" => Ok(SecurityPolicy::HybridRequired),
        _ => Err(MigrateError::InvalidArgs(format!(
            "invalid SDK policy '{s}'; expected one of: permissive, nist_post_2030, cryptrec_category3_plus, hybrid_required"
        ))),
    }
}

/// Optional pinned local wire keys for verifying/opening records during rehearsal.
#[derive(Default)]
pub struct RehearsalKeys {
    pub recipient: Option<Zeroizing<Vec<u8>>>,
    pub trusted: Option<Vec<u8>>,
}

impl RehearsalKeys {
    /// Loads optional `--recipient` (QASK, preallocated zeroizing buffer) and `--trusted` (QAVK).
    pub fn load(recipient: Option<&Path>, trusted: Option<&Path>) -> Result<Self> {
        let rec = match recipient {
            Some(p) => Some(read_secret_file_bounded(p, MAX_KEY_BYTES)?),
            None => None,
        };
        let tru = match trusted {
            Some(p) => Some(read_bounded_file(p, MAX_KEY_BYTES)?),
            None => None,
        };
        Ok(Self {
            recipient: rec,
            trusted: tru,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    Policy,
    Unsupported,
    Malformed,
    Authentication,
    InvalidKey,
    Signature,
    MissingRecipient,
    MissingVerifier,
    MissingSignature,
    NoSignature,
    Blocked,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Pass,
    Reject(Reason),
    Unknown(Reason),
}

impl From<CoreError> for Outcome {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::PolicyViolation => Self::Reject(Reason::Policy),
            CoreError::UnsupportedAlgorithm | CoreError::UnsupportedVersion => {
                Self::Unknown(Reason::Unsupported)
            }
            CoreError::InvalidLength { .. } | CoreError::InvalidCiphertext => {
                Self::Reject(Reason::Malformed)
            }
            CoreError::InvalidSignature => Self::Reject(Reason::Signature),
            CoreError::InvalidVerifyingKey | CoreError::InvalidDecapsulationKey => {
                Self::Reject(Reason::InvalidKey)
            }
            CoreError::AuthenticationFailed => Self::Reject(Reason::Authentication),
            _ => Self::Unknown(Reason::Unavailable),
        }
    }
}

#[derive(Default)]
struct OpCounts {
    pass: u32,
    reject: u32,
    unknown: u32,
    reasons: BTreeMap<Reason, u32>,
}

impl OpCounts {
    fn add(&mut self, o: Outcome) {
        match o {
            Outcome::Pass => self.pass += 1,
            Outcome::Reject(_) => self.reject += 1,
            Outcome::Unknown(_) => self.unknown += 1,
        }
        if let Outcome::Reject(r) | Outcome::Unknown(r) = o {
            *self.reasons.entry(r).or_default() += 1;
        }
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
struct UsageGroup {
    profile: &'static str,
    role: &'static str,
    algorithm: &'static str,
    evidence: &'static str,
    decision: &'static str,
}

/// Aggregate policy transition rehearsal report.
#[derive(Default)]
pub struct RehearsalReport {
    records: u32,
    counts: [[OpCounts; 5]; 2],
    lost_reads: u32,
    read_became_unknown: u32,
    incomplete_pairs: u32,
    usage: BTreeMap<UsageGroup, u32>,
}

impl RehearsalReport {
    /// Evaluates one record (`aad`, `envelope`, optional detached `signature`) under `[current, candidate]`.
    pub fn evaluate_record(
        &mut self,
        aad: &[u8],
        envelope: &[u8],
        detached_sig: Option<&[u8]>,
        keys: &RehearsalKeys,
        policies: [SecurityPolicy; 2],
    ) {
        const PROFILES: [&str; 2] = ["current", "candidate"];
        let results = policies.map(|p| check_one(aad, envelope, detached_sig, keys, p));
        self.records += 1;
        match (results[0].read, results[1].read) {
            (Outcome::Pass, Outcome::Pass) => {}
            (Outcome::Pass, Outcome::Reject(_)) => {
                self.lost_reads += 1;
                self.incomplete_pairs += 1;
            }
            (Outcome::Pass, Outcome::Unknown(_)) => {
                self.read_became_unknown += 1;
                self.incomplete_pairs += 1;
            }
            _ => {
                self.incomplete_pairs += 1;
            }
        }
        for (idx, r) in results.iter().enumerate() {
            let outcomes = [r.create_kem, r.create_signature, r.open, r.verify, r.read];
            for (c, o) in self.counts[idx].iter_mut().zip(outcomes) {
                c.add(o);
            }
            self.record_usage(PROFILES[idx], r);
        }
    }

    fn record_usage(&mut self, profile: &'static str, r: &SingleCheck) {
        let kem = kem_label(r.kem);
        let aead = aead_label(r.aead);
        let sig = sig_label(r.signature);
        self.observe(profile, "kem", kem, r.open);
        let aead_outcome = match r.open {
            Outcome::Pass | Outcome::Reject(Reason::Authentication) => r.open,
            _ => Outcome::Unknown(Reason::Blocked),
        };
        self.observe(profile, "aead", aead, aead_outcome);
        self.observe(profile, "signature", sig, r.verify);
    }

    fn observe(
        &mut self,
        profile: &'static str,
        role: &'static str,
        algorithm: &'static str,
        outcome: Outcome,
    ) {
        let claim = if algorithm == "unknown" {
            "unverified"
        } else {
            "declared"
        };
        let (evidence, decision) = match outcome {
            Outcome::Pass if algorithm != "unknown" => ("verified", "allow"),
            Outcome::Unknown(Reason::NoSignature) => ("absent", "unknown"),
            Outcome::Reject(Reason::MissingSignature) => ("absent", "reject"),
            Outcome::Reject(Reason::Policy | Reason::InvalidKey) => (claim, "reject"),
            Outcome::Reject(_) => ("failed", "reject"),
            _ => (claim, "unknown"),
        };
        let group = UsageGroup {
            profile,
            role,
            algorithm,
            evidence,
            decision,
        };
        *self.usage.entry(group).or_default() += 1;
    }

    /// Deterministic exit code matching `examples/migration-check`: 0 pass, 1 lost reads, 2 incomplete.
    pub const fn exit_code(&self) -> u8 {
        if self.lost_reads > 0 {
            1
        } else if self.incomplete_pairs > 0 {
            2
        } else {
            0
        }
    }

    /// Renders a human-readable transition report.
    pub fn render_human(&self, policies: [SecurityPolicy; 2]) -> String {
        const OPS: [&str; 5] = ["create_kem", "create_signature", "open", "verify", "read"];
        const PROFILES: [&str; 2] = ["current", "candidate"];
        let mut out = format!(
            "records={} lost_reads={} read_became_unknown={} incomplete_pairs={}\n",
            self.records, self.lost_reads, self.read_became_unknown, self.incomplete_pairs
        );
        for (idx, p) in policies.iter().enumerate() {
            let _ = writeln!(out, "{} {p:?}", PROFILES[idx]);
            for (name, c) in OPS.iter().zip(&self.counts[idx]) {
                let _ = write!(
                    out,
                    "  {name:<17} pass={} reject={} unknown={}",
                    c.pass, c.reject, c.unknown
                );
                for (reason, count) in &c.reasons {
                    let _ = write!(out, " {reason:?}={count}");
                }
                out.push('\n');
            }
        }
        out
    }

    /// Emits strict `quantaegis-usage-v1` JSON directly accepted by `tools/cbom/cbom.py`.
    pub fn render_usage_v1_json(&self) -> Result<String> {
        if self.usage.len() > 4096 {
            return Err(MigrateError::InvalidInput(
                "usage group count exceeds quantaegis-usage-v1 limit".to_owned(),
            ));
        }
        let mut out = String::from(r#"{"schema":"quantaegis-usage-v1","observations":["#);
        for (i, (g, n)) in self.usage.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                r#"{{"profile":"{}","role":"{}","algorithm":"{}","evidence":"{}","decision":"{}","count":{n}}}"#,
                g.profile, g.role, g.algorithm, g.evidence, g.decision
            );
        }
        out.push_str("]}\n");
        Ok(out)
    }
}

struct SingleCheck {
    kem: Option<KemAlgorithm>,
    aead: Option<AeadAlgorithm>,
    signature: Option<SignatureAlgorithm>,
    create_kem: Outcome,
    create_signature: Outcome,
    open: Outcome,
    verify: Outcome,
    read: Outcome,
}

fn check_one(
    aad: &[u8],
    envelope: &[u8],
    detached_sig: Option<&[u8]>,
    keys: &RehearsalKeys,
    policy: SecurityPolicy,
) -> SingleCheck {
    let header = Envelope::inspect(envelope);
    let kem = header
        .as_ref()
        .ok()
        .map(quantaegis_sdk::EnvelopeHeader::kem);
    let aead_alg = header
        .as_ref()
        .ok()
        .map(quantaegis_sdk::EnvelopeHeader::aead);
    let signature = detached_sig.and_then(|s| AgileSignature::wire_algorithm(s).ok());

    let create_kem = match kem {
        Some(k) => policy
            .validate_kem(k)
            .map_or_else(Outcome::from, |()| Outcome::Pass),
        None => Outcome::Unknown(Reason::Unavailable),
    };
    let create_signature = match signature {
        Some(s) => policy
            .validate_signature(s)
            .map_or_else(Outcome::from, |()| Outcome::Pass),
        None => Outcome::Unknown(Reason::Unavailable),
    };

    let mut verify = Outcome::Unknown(Reason::Blocked);
    let mut open = Outcome::Unknown(Reason::Blocked);

    let read = (|| -> std::result::Result<(), Outcome> {
        if let Some(sig_bytes) = detached_sig {
            let v_res = verify_detached(envelope, sig_bytes, keys, policy);
            verify = v_res.map_or_else(|e| e, |()| Outcome::Pass);
            v_res?;
        } else {
            verify = Outcome::Unknown(Reason::NoSignature);
        }

        let o_res = open_envelope(header, envelope, aad, keys, policy);
        open = o_res.map_or_else(|e| e, |()| Outcome::Pass);
        o_res?;
        Ok(())
    })()
    .map_or_else(|e| e, |()| Outcome::Pass);

    SingleCheck {
        kem,
        aead: aead_alg,
        signature,
        create_kem,
        create_signature,
        open,
        verify,
        read,
    }
}

fn verify_detached(
    envelope: &[u8],
    sig_bytes: &[u8],
    keys: &RehearsalKeys,
    policy: SecurityPolicy,
) -> std::result::Result<(), Outcome> {
    if sig_bytes.is_empty() {
        return Err(Outcome::Reject(Reason::MissingSignature));
    }
    let sig = AgileSignature::from_wire_bytes(sig_bytes)?;
    policy.validate_signature(sig.algorithm())?;
    let wire = keys
        .trusted
        .as_ref()
        .ok_or(Outcome::Unknown(Reason::MissingVerifier))?;
    let verifier = AgileVerifyingKey::from_wire_bytes(policy, wire).map_err(map_key_err)?;
    verifier.verify(policy, envelope, SIGNED_ENVELOPE_CONTEXT, &sig)?;
    Ok(())
}

fn open_envelope(
    header: quantaegis_core::Result<quantaegis_sdk::EnvelopeHeader>,
    envelope: &[u8],
    aad: &[u8],
    keys: &RehearsalKeys,
    policy: SecurityPolicy,
) -> std::result::Result<(), Outcome> {
    let hdr = header?;
    policy.validate_kem(hdr.kem())?;
    let Some(wire) = keys.recipient.as_ref() else {
        if hdr.kem_ct_len() != hdr.kem().ciphertext_len() {
            return Err(Outcome::Reject(Reason::Malformed));
        }
        return Err(Outcome::Unknown(Reason::MissingRecipient));
    };
    let sk = AgileSecretKey::from_wire_bytes(policy, wire).map_err(map_key_err)?;
    let _pt = Zeroizing::new(Envelope::open(policy, &sk, envelope, aad)?);
    Ok(())
}

fn map_key_err(err: CoreError) -> Outcome {
    match err {
        CoreError::InvalidLength { .. } => Outcome::Reject(Reason::InvalidKey),
        other => other.into(),
    }
}

/// Runs a built-in synthetic 3-record detached-signature rehearsal demo.
pub fn run_demo(policies: [SecurityPolicy; 2]) -> Result<RehearsalReport> {
    let perm = SecurityPolicy::Permissive;
    let mlkem_kp = AgileKeyPair::generate(perm, KemAlgorithm::MlKem768)?;
    let xwing_kp = AgileKeyPair::generate(perm, KemAlgorithm::XWing)?;
    let mldsa_kp = AgileSigningKeyPair::generate(perm, SignatureAlgorithm::MlDsa65)?;
    let comp_kp = AgileSigningKeyPair::generate(perm, SignatureAlgorithm::MlDsa65Ed25519)?;

    let mut report = RehearsalReport::default();

    let env1 = Envelope::seal(
        perm,
        &mlkem_kp.public,
        AeadAlgorithm::Aes256Gcm,
        b"rec-1",
        b"id-1",
    )?;
    let sig1 = comp_kp
        .signing
        .sign(perm, &env1, SIGNED_ENVELOPE_CONTEXT)?
        .to_wire_bytes();
    let keys1 = RehearsalKeys {
        recipient: Some(Zeroizing::new(mlkem_kp.secret.expose_wire_bytes())),
        trusted: Some(comp_kp.verifying.to_wire_bytes()),
    };
    report.evaluate_record(b"id-1", &env1, Some(&sig1), &keys1, policies);

    let env2 = Envelope::seal(
        perm,
        &xwing_kp.public,
        AeadAlgorithm::Aes256Gcm,
        b"rec-2",
        b"id-2",
    )?;
    let sig2 = comp_kp
        .signing
        .sign(perm, &env2, SIGNED_ENVELOPE_CONTEXT)?
        .to_wire_bytes();
    let keys2 = RehearsalKeys {
        recipient: Some(Zeroizing::new(xwing_kp.secret.expose_wire_bytes())),
        trusted: Some(comp_kp.verifying.to_wire_bytes()),
    };
    report.evaluate_record(b"id-2", &env2, Some(&sig2), &keys2, policies);

    let env3 = Envelope::seal(
        perm,
        &xwing_kp.public,
        AeadAlgorithm::ChaCha20Poly1305,
        b"rec-3",
        b"id-3",
    )?;
    let sig3 = mldsa_kp
        .signing
        .sign(perm, &env3, SIGNED_ENVELOPE_CONTEXT)?
        .to_wire_bytes();
    let keys3 = RehearsalKeys {
        recipient: Some(Zeroizing::new(xwing_kp.secret.expose_wire_bytes())),
        trusted: Some(mldsa_kp.verifying.to_wire_bytes()),
    };
    report.evaluate_record(b"id-3", &env3, Some(&sig3), &keys3, policies);

    Ok(report)
}

/// Scans hex-encoded `AAD_HEX ENVELOPE_HEX [SIG_HEX]` lines from `reader` using bounded chunked
/// reads (enforces total, per-line, and per-field caps BEFORE full allocation; rejects blank lines and lone CR).
pub fn run_batch_stream(
    mut reader: impl Read,
    signed_mode: bool,
    keys: &RehearsalKeys,
    policies: [SecurityPolicy; 2],
) -> Result<RehearsalReport> {
    let mut report = RehearsalReport::default();
    let mut chunk = [0u8; 8192];
    let mut line_bytes: Vec<u8> = Vec::new();
    let mut total_bytes = 0usize;
    let mut count = 0usize;

    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > MAX_STDIN_BYTES {
            return Err(MigrateError::InvalidInput(
                "rehearsal input exceeds 16 MiB limit".to_owned(),
            ));
        }
        for &b in &chunk[..n] {
            if b == b'\n' {
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                if line_bytes.contains(&b'\r') {
                    return Err(MigrateError::InvalidInput(
                        "lone CR forbidden in rehearsal input".to_owned(),
                    ));
                }
                count += 1;
                if count > MAX_RECORDS {
                    return Err(MigrateError::InvalidInput(format!(
                        "rehearsal batch exceeds {MAX_RECORDS}-record limit"
                    )));
                }
                process_record_line(&line_bytes, signed_mode, keys, policies, &mut report)?;
                line_bytes.clear();
            } else {
                if line_bytes.len() >= MAX_LINE_BYTES {
                    return Err(MigrateError::InvalidInput(
                        "rehearsal line exceeds byte limit".to_owned(),
                    ));
                }
                line_bytes.push(b);
            }
        }
    }

    if !line_bytes.is_empty() {
        if line_bytes.contains(&b'\r') {
            return Err(MigrateError::InvalidInput(
                "lone CR forbidden in rehearsal input".to_owned(),
            ));
        }
        count += 1;
        if count > MAX_RECORDS {
            return Err(MigrateError::InvalidInput(format!(
                "rehearsal batch exceeds {MAX_RECORDS}-record limit"
            )));
        }
        process_record_line(&line_bytes, signed_mode, keys, policies, &mut report)?;
    }

    if count == 0 {
        return Err(MigrateError::InvalidInput(
            "empty rehearsal input".to_owned(),
        ));
    }
    Ok(report)
}

fn process_record_line(
    raw: &[u8],
    signed_mode: bool,
    keys: &RehearsalKeys,
    policies: [SecurityPolicy; 2],
    report: &mut RehearsalReport,
) -> Result<()> {
    if raw.is_empty() {
        return Err(MigrateError::InvalidInput(
            "blank record line forbidden in rehearsal input".to_owned(),
        ));
    }
    let line = std::str::from_utf8(raw)
        .map_err(|_| MigrateError::InvalidInput("non-UTF-8 rehearsal line".to_owned()))?;
    let fields: Vec<&str> = line.split(' ').collect();
    if fields.iter().any(|f| f.is_empty()) {
        return Err(MigrateError::InvalidInput(
            "empty field (extra space) forbidden in rehearsal line".to_owned(),
        ));
    }
    if signed_mode {
        if fields.len() != 2 && fields.len() != 3 {
            return Err(MigrateError::InvalidInput(
                "signed rehearsal line expects 2 or 3 space-separated hex fields".to_owned(),
            ));
        }
        let aad = decode_hex_field(fields[0], MAX_AAD_BYTES)?;
        let env = decode_hex_field(fields[1], MAX_ENVELOPE_BYTES)?;
        let sig = if fields.len() == 3 {
            decode_hex_field(fields[2], MAX_SIG_BYTES)?
        } else {
            Vec::new()
        };
        report.evaluate_record(&aad, &env, Some(&sig), keys, policies);
    } else {
        if fields.len() != 2 {
            return Err(MigrateError::InvalidInput(
                "qaen rehearsal line expects 2 space-separated hex fields".to_owned(),
            ));
        }
        let aad = decode_hex_field(fields[0], MAX_AAD_BYTES)?;
        let env = decode_hex_field(fields[1], MAX_ENVELOPE_BYTES)?;
        report.evaluate_record(&aad, &env, None, keys, policies);
    }
    Ok(())
}

fn decode_hex_field(token: &str, max_decoded_bytes: usize) -> Result<Vec<u8>> {
    if token == "-" {
        return Ok(Vec::new());
    }
    if !token.len().is_multiple_of(2) {
        return Err(MigrateError::InvalidInput(
            "odd-length hex token in rehearsal input".to_owned(),
        ));
    }
    let decoded_len = token.len() / 2;
    if decoded_len > max_decoded_bytes {
        return Err(MigrateError::InvalidInput(format!(
            "hex field exceeds {max_decoded_bytes}-byte decoded limit"
        )));
    }
    let mut out = Vec::with_capacity(decoded_len);
    for pair in token.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MigrateError::InvalidInput(
            "invalid hex character in rehearsal input".to_owned(),
        )),
    }
}

fn kem_label(k: Option<KemAlgorithm>) -> &'static str {
    match k {
        Some(
            alg @ (KemAlgorithm::MlKem512
            | KemAlgorithm::MlKem768
            | KemAlgorithm::MlKem1024
            | KemAlgorithm::XWing),
        ) => alg.name(),
        _ => "unknown",
    }
}

fn aead_label(a: Option<AeadAlgorithm>) -> &'static str {
    match a {
        Some(alg @ (AeadAlgorithm::Aes256Gcm | AeadAlgorithm::ChaCha20Poly1305)) => alg.name(),
        _ => "unknown",
    }
}

fn sig_label(s: Option<SignatureAlgorithm>) -> &'static str {
    match s {
        Some(
            alg @ (SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87
            | SignatureAlgorithm::MlDsa65Ed25519
            | SignatureAlgorithm::SlhDsaShake128s
            | SignatureAlgorithm::SlhDsaShake128f
            | SignatureAlgorithm::SlhDsaShake192s
            | SignatureAlgorithm::SlhDsaShake192f
            | SignatureAlgorithm::SlhDsaShake256s
            | SignatureAlgorithm::SlhDsaShake256f),
        ) => alg.name(),
        _ => "unknown",
    }
}
