//! Only aggregate counters and finite SDK labels cross the reporting boundary.
use crate::{
    Result,
    check::{Checks, Outcome, Reason, Record},
    input::Keys,
};
use Outcome::{Pass, Reject, Unknown};
use quantaegis_sdk::{AeadAlgorithm, KemAlgorithm, SecurityPolicy, SignatureAlgorithm};
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Default)]
struct Counts {
    pass: u32,
    reject: u32,
    unknown: u32,
    reasons: BTreeMap<Reason, u32>,
}

impl Counts {
    fn add(&mut self, value: Outcome) {
        match value {
            Pass => self.pass += 1,
            Reject(_) => self.reject += 1,
            Unknown(_) => self.unknown += 1,
        }
        if let Reject(reason) | Unknown(reason) = value {
            *self.reasons.entry(reason).or_default() += 1;
        }
    }
}

const OPERATIONS: [&str; 5] = ["create_kem", "create_signature", "open", "verify", "read"];
const PROFILES: [&str; 2] = ["current", "candidate"];

#[derive(Default)]
pub struct Report {
    records: u32,
    counts: [[Counts; 5]; 2],
    lost: u32,
    uncertain: u32,
    incomplete: u32,
    pub usage: Usage,
}

impl Report {
    fn count_reads(&mut self, current: Outcome, candidate: Outcome) {
        self.records += 1;
        match (current, candidate) {
            (Pass, Pass) => return,
            (Pass, Reject(_)) => self.lost += 1,
            (Pass, Unknown(_)) => self.uncertain += 1,
            _ => {}
        }
        self.incomplete += 1;
    }

    pub fn add(&mut self, record: Record<'_>, keys: &Keys, policies: [SecurityPolicy; 2]) {
        let results = policies.map(|policy| record.check(keys, policy));
        self.count_reads(results[0].read, results[1].read);
        for (idx, r) in results.iter().enumerate() {
            let outcomes = [r.create_kem, r.create_signature, r.open, r.verify, r.read];
            for (counts, outcome) in self.counts[idx].iter_mut().zip(outcomes) {
                counts.add(outcome);
            }
            self.usage.record(PROFILES[idx], r);
        }
    }

    pub fn human(&self, policies: [SecurityPolicy; 2]) -> String {
        let mut out = format!(
            "records={} lost_reads={} read_became_unknown={} incomplete_pairs={}\n",
            self.records, self.lost, self.uncertain, self.incomplete
        );
        for (idx, policy) in policies.iter().enumerate() {
            let _ = writeln!(out, "{} {policy:?}", PROFILES[idx]);
            for (name, c) in OPERATIONS.iter().zip(&self.counts[idx]) {
                let _ = write!(
                    out,
                    "  {name:<17} pass={} reject={} unknown={}",
                    c.pass, c.reject, c.unknown
                );
                for (reason, n) in &c.reasons {
                    let _ = write!(out, " {reason:?}={n}");
                }
                out.push('\n');
            }
        }
        out
    }

    pub fn exit(&self) -> u8 {
        if self.lost > 0 {
            1
        } else if self.incomplete > 0 {
            2
        } else {
            0
        }
    }
}

// Do not implicitly extend the v1 allowlist when an SDK enum grows.
fn kem_name(k: Option<KemAlgorithm>) -> &'static str {
    use KemAlgorithm::*;
    match k {
        Some(alg @ (MlKem512 | MlKem768 | MlKem1024 | XWing)) => alg.name(),
        _ => "unknown",
    }
}
fn aead_name(a: Option<AeadAlgorithm>) -> &'static str {
    use AeadAlgorithm::*;
    match a {
        Some(alg @ (Aes256Gcm | ChaCha20Poly1305)) => alg.name(),
        _ => "unknown",
    }
}
fn signature_name(s: Option<SignatureAlgorithm>) -> &'static str {
    use SignatureAlgorithm::*;
    match s {
        Some(
            alg @ (MlDsa44 | MlDsa65 | MlDsa87 | MlDsa65Ed25519 | SlhDsaShake128s | SlhDsaShake128f
            | SlhDsaShake192s | SlhDsaShake192f | SlhDsaShake256s | SlhDsaShake256f),
        ) => alg.name(),
        _ => "unknown",
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
struct Group {
    profile: &'static str,
    role: &'static str,
    algorithm: &'static str,
    evidence: &'static str,
    decision: &'static str,
}

#[derive(Default)]
pub struct Usage(BTreeMap<Group, u32>);

impl Usage {
    fn record(&mut self, profile: &'static str, checks: &Checks) {
        let kem = kem_name(checks.kem);
        let aead = aead_name(checks.aead);
        self.observe(profile, "kem", kem, checks.open);
        // No independent AEAD policy. Only a joint authenticated open confirms
        // either algorithm. A KEM policy rejection does not reject the AEAD.
        let aead_result = match checks.open {
            Pass | Reject(Reason::Authentication) => checks.open,
            _ => Unknown(Reason::Blocked),
        };
        self.observe(profile, "aead", aead, aead_result);
        self.observe(
            profile,
            "signature",
            signature_name(checks.signature),
            checks.verify,
        );
    }

    fn observe(
        &mut self,
        profile: &'static str,
        role: &'static str,
        algorithm: &'static str,
        outcome: Outcome,
    ) {
        use Reason::*;
        let claim = if algorithm == "unknown" {
            "unverified"
        } else {
            "declared"
        };
        let (evidence, decision) = match outcome {
            Pass if algorithm != "unknown" => ("verified", "allow"),
            Unknown(NoSignature) => ("absent", "unknown"),
            Reject(MissingSignature) => ("absent", "reject"),
            Reject(Policy | InvalidKey) => (claim, "reject"),
            Reject(_) => ("failed", "reject"),
            _ => (claim, "unknown"),
        };
        let group = Group {
            profile,
            role,
            algorithm,
            evidence,
            decision,
        };
        *self.0.entry(group).or_default() += 1;
    }

    pub fn json(&self) -> Result<String> {
        if self.0.len() > 4096 {
            return Err("too many groups".into());
        }
        let mut out = String::from(r#"{"schema":"quantaegis-usage-v1","observations":["#);
        for (i, (g, n)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            // All strings are constant tokens from this module, never caller input.
            write!(
                out,
                r#"{{"profile":"{}","role":"{}","algorithm":"{}","evidence":"{}","decision":"{}","count":{n}}}"#,
                g.profile, g.role, g.algorithm, g.evidence, g.decision
            )?;
        }
        out.push_str("]}\n");
        if out.len() > 1024 * 1024 {
            return Err("usage too large".into());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_after_pass_is_not_a_lost_read() {
        let mut report = Report::default();
        report.count_reads(Pass, Unknown(Reason::Unsupported));
        report.count_reads(Unknown(Reason::MissingRecipient), Reject(Reason::Policy));
        assert_eq!(
            (
                report.lost,
                report.uncertain,
                report.incomplete,
                report.exit()
            ),
            (0, 1, 2, 2)
        );
        report.count_reads(Pass, Reject(Reason::Policy));
        report.count_reads(Pass, Pass);
        assert_eq!(
            (
                report.lost,
                report.uncertain,
                report.incomplete,
                report.exit()
            ),
            (1, 1, 3, 1)
        );
    }

    #[test]
    fn cbom_contract() -> Result<()> {
        let mut usage = Usage::default();
        usage.observe(
            "candidate",
            "kem",
            kem_name(Some(KemAlgorithm::MlKem768)),
            Pass,
        );
        let sample = include_str!("../tests/usage-v1.json").trim();
        assert_eq!(usage.json()?.trim(), sample);
        assert!(include_str!("../USAGE.md").contains(sample));
        Ok(())
    }
}
