//! TLS endpoint probing subsystem: single-target and bounded-concurrency batch orchestration.

pub mod client;
pub mod hkdf;
pub mod wire;

use crate::cert::chain::{ResolvedChain, RootStore, resolve_chain};
use crate::error::{MigrateError, Result};
use crate::policy::{
    AuditPolicy, AuditStatus, ChainEvaluation, Finding, FindingLocation, evaluate_chain,
};
use crate::probe::client::{ProbeConfig, TlsProbeResult, probe_endpoint};
use std::sync::{Arc, Mutex};

/// Maximum targets accepted in a single batch file.
pub const MAX_BATCH_TARGETS: usize = 1024;
/// Maximum concurrent worker threads for batch probing.
pub const MAX_CONCURRENCY: usize = 32;

/// Combined audit report for one probed TLS endpoint (or local certificate file).
#[derive(Clone, Debug)]
pub struct TargetAuditReport {
    /// Target identifier (hostname:port or file path).
    pub target: String,
    /// Optional TLS probe details (`None` for offline `cert-check`).
    pub tls: Option<TlsProbeResult>,
    /// Resolved X.509 certificate chain (empty on connection failure or `--pqc-only`).
    pub chain: Option<ResolvedChain>,
    /// Policy evaluation summary.
    pub evaluation: ChainEvaluation,
}

/// Probes a list of TLS targets with bounded concurrency, preserving deterministic input order.
pub fn probe_targets_batch(
    targets: &[String],
    concurrency: usize,
    cfg: &ProbeConfig,
    root_store: &RootStore,
    policy: AuditPolicy,
) -> Result<Vec<TargetAuditReport>> {
    if targets.is_empty() {
        return Err(MigrateError::InvalidArgs(
            "no targets provided for tls-probe".to_owned(),
        ));
    }
    if targets.len() > MAX_BATCH_TARGETS {
        return Err(MigrateError::InvalidInput(format!(
            "target count {} exceeds batch limit ({MAX_BATCH_TARGETS})",
            targets.len()
        )));
    }
    let workers = concurrency.clamp(1, MAX_CONCURRENCY).min(targets.len());
    let next_idx = Arc::new(Mutex::new(0usize));
    let results: Arc<Mutex<Vec<Option<TargetAuditReport>>>> =
        Arc::new(Mutex::new(vec![None; targets.len()]));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let next_idx = Arc::clone(&next_idx);
            let results = Arc::clone(&results);
            scope.spawn(move || {
                loop {
                    let idx = {
                        let Ok(mut guard) = next_idx.lock() else {
                            break;
                        };
                        if *guard >= targets.len() {
                            break;
                        }
                        let i = *guard;
                        *guard += 1;
                        i
                    };
                    let target = &targets[idx];
                    let report = probe_and_evaluate_one(target, cfg, root_store, policy);
                    if let Ok(mut out) = results.lock() {
                        out[idx] = Some(report);
                    }
                }
            });
        }
    });

    let mut guard = results
        .lock()
        .map_err(|_| MigrateError::Io("worker synchronization error".to_owned()))?;
    let mut final_out = Vec::with_capacity(targets.len());
    for item in guard.drain(..).flatten() {
        final_out.push(item);
    }
    Ok(final_out)
}

fn probe_and_evaluate_one(
    target: &str,
    cfg: &ProbeConfig,
    root_store: &RootStore,
    policy: AuditPolicy,
) -> TargetAuditReport {
    match probe_endpoint(target, cfg) {
        Ok(tls) => {
            let loc = FindingLocation::Endpoint(tls.target.clone());
            if cfg.pqc_only {
                let mut status = AuditStatus::Pass;
                let mut findings = Vec::new();
                if let Some(err_msg) = &tls.tls13_probe_error {
                    status = status.worst(AuditStatus::Unknown);
                    findings.push(Finding {
                        rule_id: "TLS13_PROBE_INCOMPLETE".to_owned(),
                        status: AuditStatus::Unknown,
                        cert_depth: None,
                        location: loc.clone(),
                        message: err_msg.clone(),
                        remediation:
                            "Inspect server TLS 1.3 group configuration and network reachability."
                                .to_owned(),
                    });
                } else if !tls.pqc_kex_negotiated && !tls.pqc_kex_supported {
                    status = status.worst(AuditStatus::Warn);
                    findings.push(Finding {
                        rule_id: "TLS_PQC_KEX_NOT_NEGOTIATED".to_owned(),
                        status: AuditStatus::Warn,
                        cert_depth: None,
                        location: loc,
                        message: "Server did not negotiate or advertise a standardized TLS 1.3 hybrid PQC key exchange (X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024).".to_owned(),
                        remediation: "Enable X25519MLKEM768 on your TLS terminator / CDN / reverse proxy.".to_owned(),
                    });
                }
                return TargetAuditReport {
                    target: tls.target.clone(),
                    tls: Some(tls),
                    chain: None,
                    evaluation: ChainEvaluation { status, findings },
                };
            }

            let resolved = resolve_chain(&tls.certs, root_store);
            let mut eval = evaluate_chain(&loc, &resolved, policy);
            if let Some(err_msg) = &tls.tls13_probe_error {
                eval.status = eval.status.worst(AuditStatus::Unknown);
                let msg = if tls.negotiated_tls_version.as_deref() == Some("TLS 1.3") {
                    format!("TLS 1.3 probe was incomplete ({err_msg}).")
                } else {
                    format!(
                        "TLS 1.3 probe was incomplete ({err_msg}); certificate chain was retrieved via fallback."
                    )
                };
                eval.findings.push(Finding {
                    rule_id: "TLS13_PROBE_INCOMPLETE".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: None,
                    location: loc.clone(),
                    message: msg,
                    remediation: "Verify TLS 1.3 supported groups on the server (e.g. X25519MLKEM768 / X25519).".to_owned(),
                });
            }
            if !cfg.skip_pqc_probe && !tls.pqc_kex_supported && tls.tls13_probe_error.is_none() {
                eval.status = eval.status.worst(AuditStatus::Warn);
                eval.findings.push(Finding {
                    rule_id: "TLS_PQC_KEX_NOT_NEGOTIATED".to_owned(),
                    status: AuditStatus::Warn,
                    cert_depth: None,
                    location: loc,
                    message: "TLS endpoint did not negotiate or advertise standardized hybrid PQC key exchange (X25519MLKEM768).".to_owned(),
                    remediation: "Enable TLS 1.3 hybrid key agreement (X25519MLKEM768) alongside CA certificate modernization.".to_owned(),
                });
            }
            TargetAuditReport {
                target: tls.target.clone(),
                tls: Some(tls),
                chain: Some(resolved),
                evaluation: eval,
            }
        }
        Err(err) => TargetAuditReport {
            target: target.to_owned(),
            tls: None,
            chain: None,
            evaluation: ChainEvaluation {
                status: AuditStatus::Unknown,
                findings: vec![Finding {
                    rule_id: "TLS_PROBE_ERROR".to_owned(),
                    status: AuditStatus::Unknown,
                    cert_depth: None,
                    location: FindingLocation::Endpoint(target.to_owned()),
                    message: err.to_string(),
                    remediation: "Verify DNS, network connectivity, firewall rules, and TLS port."
                        .to_owned(),
                }],
            },
        },
    }
}
