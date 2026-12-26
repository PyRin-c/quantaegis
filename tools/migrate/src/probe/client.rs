//! Pure-Rust TLS 1.3 (including real `X25519MLKEM768` via `quantaegis-ml-kem`) and TLS 1.2
//! non-destructive endpoint prober.
//!
//! Enforces strict RFC 8446 / RFC 10024 validation (session echo, suite/version/share checks,
//! X25519 contributory check, HRR cookie echo, single handshake deadline) and IANA public-unicast
//! SSRF filtering (`--deny-private-ip`).

use crate::cert::chain::MAX_CHAIN_LENGTH;
use crate::cert::x509::{CertInfo, parse_certificate_der};
use crate::error::{MigrateError, Result};
use crate::probe::hkdf::{ServerHandshakeKeys, Tls13CipherSuite, derive_server_handshake_keys};
use crate::probe::wire::{
    MAX_TLS_READ_BUDGET, ParsedServerHello, TLS12_OFFERED_SUITES, apply_deadline,
    build_tls12_client_hello, build_tls13_client_hello, content_type, drain_handshake_messages,
    handshake_type, named_group, parse_server_hello_body, parse_tls12_certificate_body,
    parse_tls13_certificate_body, read_record_deadline, wrap_handshake, write_record,
};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, aead::AeadInOut};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::{CryptoRng, Kem};
use quantaegis_ml_kem::ml_kem_768::{Ciphertext as MlKem768Ct, MlKem768};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

/// Hard upper bound on concurrent DNS resolver threads across all probes (matches `MAX_CONCURRENCY`).
const MAX_INFLIGHT_DNS_WORKERS: usize = 32;
static INFLIGHT_DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);

struct DnsWorkerPermit;

impl DnsWorkerPermit {
    fn try_acquire() -> Option<Self> {
        let mut cur = INFLIGHT_DNS_WORKERS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_INFLIGHT_DNS_WORKERS {
                return None;
            }
            match INFLIGHT_DNS_WORKERS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for DnsWorkerPermit {
    fn drop(&mut self) {
        INFLIGHT_DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> quantaegis_core::Result<()> {
        getrandom::fill(dest).map_err(|_| quantaegis_core::Error::RngFailure)
    }
}

/// Configuration for a TLS endpoint probe.
#[derive(Clone, Debug)]
pub struct ProbeConfig {
    /// Total deadline per handshake/probe connection.
    pub timeout: Duration,
    /// Optional explicit SNI override (defaults to target host).
    pub sni_override: Option<String>,
    /// When `true`, refuses connections to any non-public-unicast IP (IANA IPv4/IPv6 registries).
    pub deny_private_ip: bool,
    /// Skip ALL TLS 1.3 PQC group probing (offers classical `x25519` only).
    pub skip_pqc_probe: bool,
    /// Probe PQC key exchange only (skip certificate chain extraction).
    pub pqc_only: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            sni_override: None,
            deny_private_ip: false,
            skip_pqc_probe: false,
            pqc_only: false,
        }
    }
}

/// Observation of a single PQC / hybrid `NamedGroup` probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqcGroupProbe {
    /// IANA `NamedGroup` code (e.g. `0x11EC`).
    pub group_id: u16,
    /// Canonical group name (e.g. `X25519MLKEM768`).
    pub group_name: String,
    /// `true` if the server completed key-share negotiation or advertised the group via HRR.
    pub supported: bool,
    /// Exact observation mode: `server_hello_1rtt`, `negotiated_after_hrr`,
    /// `hello_retry_request_advertised`, `rejected_or_fallback`, `error`.
    pub evidence: &'static str,
}

/// Result of probing a single TLS endpoint.
#[derive(Clone, Debug)]
pub struct TlsProbeResult {
    /// Target string (`host:port`).
    pub target: String,
    /// SNI sent in `ClientHello`.
    pub sni: String,
    /// Negotiated TLS version string (e.g. `TLS 1.3`, `TLS 1.2`).
    pub negotiated_tls_version: Option<String>,
    /// Negotiated cipher suite name/hex.
    pub negotiated_cipher_suite: Option<String>,
    /// Preferred key-exchange group observed in primary handshake.
    pub negotiated_key_exchange: Option<String>,
    /// `true` only if a standardized PQC hybrid group completed `ServerHello` key-share negotiation.
    pub pqc_kex_negotiated: bool,
    /// `true` if a standardized PQC hybrid group was negotiated OR advertised via HRR.
    pub pqc_kex_supported: bool,
    /// Non-empty when TLS 1.3 probing hit a non-version error (keeps overall audit `UNKNOWN`).
    pub tls13_probe_error: Option<String>,
    /// Detailed per-group PQC probe observations.
    pub pqc_groups: Vec<PqcGroupProbe>,
    /// Extracted X.509 certificate chain.
    pub certs: Vec<CertInfo>,
}

/// Parses `host[:port]` (defaulting port to 443) and handles bracketed IPv6 `[::1]:443`.
pub fn parse_host_port(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MigrateError::InvalidArgs("empty target host".to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(MigrateError::InvalidArgs(format!(
                "invalid IPv6 target '{trimmed}'"
            )));
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| MigrateError::InvalidArgs(format!("invalid port in '{trimmed}'")))?
        } else if after.is_empty() {
            443
        } else {
            return Err(MigrateError::InvalidArgs(format!(
                "invalid IPv6 target '{trimmed}'"
            )));
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| MigrateError::InvalidArgs(format!("invalid port in '{trimmed}'")))?;
        if host.is_empty() {
            return Err(MigrateError::InvalidArgs(format!(
                "missing hostname in '{trimmed}'"
            )));
        }
        return Ok((host.to_owned(), port));
    }
    Ok((trimmed.to_owned(), 443))
}

/// Strict IANA Special-Purpose Address Registry filter: returns `true` for ANY non-public-unicast
/// IPv4 or IPv6 address (including IPv4-mapped IPv6 `::ffff:127.0.0.1`, ULA `fc00::/7`,
/// link-local `fe80::/10`, CGNAT `100.64.0.0/10`, NAT64 `64:ff9b::/96`, benchmarking, multicast).
pub const fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_ipv4(mapped);
            }
            is_non_public_ipv6(v6)
        }
    }
}

const fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    // 0.0.0.0/8 (this host/network)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 Shared Address Space / CGNAT)
    if a == 100 && (b & 0xC0) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (b & 0xF0) == 16 {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return true;
    }
    // 192.31.196.0/24 (AS112-v4, RFC 7535)
    if a == 192 && b == 31 && c == 196 {
        return true;
    }
    // 192.52.193.0/24 (AMT, RFC 7450)
    if a == 192 && b == 52 && c == 193 {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 192.175.48.0/24 (Direct Delegation AS112, RFC 7534)
    if a == 192 && b == 175 && c == 48 {
        return true;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if a >= 224 {
        return true;
    }
    false
}

const fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Require Global Unicast (2000::/3). Everything outside 2000::/3 — including
    // ::, ::1, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, fc00::/7 (ULA), fe80::/10 (link-local),
    // fec0::/10, ff00::/8 (multicast) — is non-public.
    if (segs[0] & 0xE000) != 0x2000 {
        return true;
    }
    // Exclude IANA special-purpose blocks inside 2000::/3:
    // 2001::/23 (Teredo 2001::/32, Benchmarking 2001:2::/48, ORCHID 2001:10::/28 & 2001:20::/28, etc.)
    if segs[0] == 0x2001 && (segs[1] & 0xFE00) == 0x0000 {
        return true;
    }
    // 2001:db8::/32 (documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 (6to4)
    if segs[0] == 0x2002 {
        return true;
    }
    // 2620:4f:8000::/48 (Direct Delegation AS112 Service, RFC 7534)
    if segs[0] == 0x2620 && segs[1] == 0x004f && segs[2] == 0x8000 {
        return true;
    }
    // 3fff::/20 (RFC 9637 documentation)
    if segs[0] == 0x3fff && (segs[1] & 0xF000) == 0x0000 {
        return true;
    }
    false
}

fn resolve_with_deadline(host: &str, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let now = Instant::now();
    if now >= deadline {
        return Err(MigrateError::Network(
            "TLS DNS resolution deadline exceeded".to_owned(),
        ));
    }
    let Some(permit) = DnsWorkerPermit::try_acquire() else {
        return Err(MigrateError::Network(format!(
            "DNS resolver worker limit ({MAX_INFLIGHT_DNS_WORKERS}) reached while resolving {host}:{port}"
        )));
    };
    let rem = deadline.saturating_duration_since(now);
    let host_owned = host.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _permit = permit;
        let res = (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect::<Vec<SocketAddr>>);
        let _ = tx.send(res);
    });
    match rx.recv_timeout(rem) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(e)) => Err(MigrateError::Network(format!(
            "DNS resolution failed for {host}:{port}: {e}"
        ))),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(MigrateError::Network(format!(
            "DNS resolution timed out for {host}:{port}"
        ))),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(MigrateError::Network(
            format!("DNS resolution worker failed for {host}:{port}"),
        )),
    }
}

fn connect_target(
    host: &str,
    port: u16,
    cfg: &ProbeConfig,
    deadline: Instant,
) -> Result<TcpStream> {
    let addrs = resolve_with_deadline(host, port, deadline)?;
    if addrs.is_empty() {
        return Err(MigrateError::Network(format!(
            "no addresses resolved for {host}:{port}"
        )));
    }
    // Enforce SSRF check across ALL resolved addresses before connecting to any of them.
    if cfg.deny_private_ip {
        for addr in &addrs {
            if is_private_or_local_ip(addr.ip()) {
                return Err(MigrateError::Network(format!(
                    "refused non-public IP {} (--deny-private-ip enabled)",
                    addr.ip()
                )));
            }
        }
    }
    let mut last_err = None;
    for addr in addrs {
        let now = Instant::now();
        if now >= deadline {
            return Err(MigrateError::Network(
                "TLS connect deadline exceeded".to_owned(),
            ));
        }
        let rem = deadline.saturating_duration_since(now);
        match TcpStream::connect_timeout(&addr, rem) {
            Ok(stream) => {
                apply_deadline(&stream, deadline)?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(MigrateError::Network(format!(
        "TCP connect to {host}:{port} failed: {}",
        last_err.map_or_else(|| "unknown error".to_owned(), |e| e.to_string())
    )))
}

/// Probes a single TLS endpoint for certificate chain + TLS 1.3 PQC hybrid key exchange.
pub fn probe_endpoint(target_raw: &str, cfg: &ProbeConfig) -> Result<TlsProbeResult> {
    let (host, port) = parse_host_port(target_raw)?;
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let sni = cfg.sni_override.clone().unwrap_or_else(|| host.clone());

    let mut result = TlsProbeResult {
        target,
        sni: sni.clone(),
        negotiated_tls_version: None,
        negotiated_cipher_suite: None,
        negotiated_key_exchange: None,
        pqc_kex_negotiated: false,
        pqc_kex_supported: false,
        tls13_probe_error: None,
        pqc_groups: Vec::new(),
        certs: Vec::new(),
    };

    let primary = run_tls13_primary(&host, port, &sni, cfg);
    match primary {
        Ok(p) => {
            result.negotiated_tls_version = Some(format_tls_version(p.version));
            result.negotiated_cipher_suite = Some(p.cipher_suite_name);
            result.negotiated_key_exchange = p.selected_group.map(named_group::name);
            if !cfg.skip_pqc_probe {
                if p.selected_group == Some(named_group::X25519_MLKEM768) {
                    result.pqc_kex_negotiated = true;
                    result.pqc_kex_supported = true;
                    result.pqc_groups.push(PqcGroupProbe {
                        group_id: named_group::X25519_MLKEM768,
                        group_name: named_group::name(named_group::X25519_MLKEM768),
                        supported: true,
                        evidence: if p.via_hrr {
                            "negotiated_after_hrr"
                        } else {
                            "server_hello_1rtt"
                        },
                    });
                } else {
                    result.pqc_groups.push(PqcGroupProbe {
                        group_id: named_group::X25519_MLKEM768,
                        group_name: named_group::name(named_group::X25519_MLKEM768),
                        supported: false,
                        evidence: "rejected_or_fallback",
                    });
                }
            }
            if !cfg.pqc_only {
                result.certs = p.certs;
            }
        }
        Err(Tls13OutcomeError::ProtocolDowngrade(reason)) => {
            if cfg.pqc_only {
                return Err(MigrateError::Network(reason));
            }
            let (ver, suite, certs) = run_tls12_cert_fallback(&host, port, &sni, cfg)?;
            result.negotiated_tls_version = Some(format_tls_version(ver));
            result.negotiated_cipher_suite = Some(format!("0x{suite:04x}"));
            result.certs = certs;
            if !cfg.skip_pqc_probe {
                result.pqc_groups.push(PqcGroupProbe {
                    group_id: named_group::X25519_MLKEM768,
                    group_name: named_group::name(named_group::X25519_MLKEM768),
                    supported: false,
                    evidence: "rejected_or_fallback",
                });
            }
        }
        Err(Tls13OutcomeError::HandshakeRejectedTryFallback(reason)) => {
            if cfg.pqc_only {
                return Err(MigrateError::Network(reason));
            }
            // Server rejected our TLS 1.3 group/cipher offer (e.g. P-384-only dual-version peer).
            // Attempt TLS 1.2 to still audit the certificate chain, but record tls13_probe_error so
            // the overall probe stays UNKNOWN rather than falsely claiming TLS 1.2-only PASS!
            result.tls13_probe_error = Some(reason);
            let (ver, suite, certs) = run_tls12_cert_fallback(&host, port, &sni, cfg)?;
            result.negotiated_tls_version = Some(format_tls_version(ver));
            result.negotiated_cipher_suite = Some(format!("0x{suite:04x}"));
            result.certs = certs;
        }
        Err(Tls13OutcomeError::Fatal(err)) => {
            // Decryption errors, malformed shares, non-contributory X25519, timeouts, or SSRF errors
            // MUST NOT silently downgrade to TLS 1.2.
            return Err(err);
        }
    }

    // Secondary HRR PQC group probes (distinct from negotiated support)
    if !cfg.skip_pqc_probe && result.negotiated_tls_version.as_deref() == Some("TLS 1.3") {
        for group_id in [
            named_group::SECP256R1_MLKEM768,
            named_group::SECP384R1_MLKEM1024,
            named_group::X25519_KYBER768_DRAFT00,
        ] {
            let probe = probe_single_pqc_group_via_hrr(&host, port, &sni, group_id, cfg);
            if probe.supported && named_group::is_pqc_hybrid(group_id) {
                result.pqc_kex_supported = true;
            }
            if probe.evidence == "error" && result.tls13_probe_error.is_none() {
                result.tls13_probe_error = Some(format!(
                    "secondary PQC group probe for {} failed due to network/protocol error",
                    probe.group_name
                ));
            }
            result.pqc_groups.push(probe);
        }
    }

    Ok(result)
}

enum Tls13OutcomeError {
    /// Clean version downgrade (server replied TLS < 1.3 or `protocol_version` alert 70).
    ProtocolDowngrade(String),
    /// Server sent `handshake_failure` (40) or `illegal_parameter` on `ClientHello` (e.g. unsupported group).
    HandshakeRejectedTryFallback(String),
    /// Fatal error that must NOT fall back to TLS 1.2.
    Fatal(MigrateError),
}

struct PrimaryOutcome {
    version: u16,
    cipher_suite_name: String,
    selected_group: Option<u16>,
    via_hrr: bool,
    certs: Vec<CertInfo>,
}

fn run_tls13_primary(
    host: &str,
    port: u16,
    sni: &str,
    cfg: &ProbeConfig,
) -> std::result::Result<PrimaryOutcome, Tls13OutcomeError> {
    let deadline = Instant::now() + cfg.timeout;
    let mut stream = connect_target(host, port, cfg, deadline).map_err(Tls13OutcomeError::Fatal)?;
    let mut budget = MAX_TLS_READ_BUDGET;

    let mut client_random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut x25519_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut client_random).map_err(|_| {
        Tls13OutcomeError::Fatal(MigrateError::Crypto("OS CSPRNG failed".to_owned()))
    })?;
    getrandom::fill(&mut session_id).map_err(|_| {
        Tls13OutcomeError::Fatal(MigrateError::Crypto("OS CSPRNG failed".to_owned()))
    })?;
    getrandom::fill(x25519_seed.as_mut()).map_err(|_| {
        Tls13OutcomeError::Fatal(MigrateError::Crypto("OS CSPRNG failed".to_owned()))
    })?;

    let mut os_rng = OsRng;
    let (mlkem_pub, mlkem_sec) =
        MlKem768::keygen(&mut os_rng).map_err(|e| Tls13OutcomeError::Fatal(e.into()))?;
    let x_secret = X25519Secret::from(*x25519_seed);
    let x_public = X25519Public::from(&x_secret);

    let mut hybrid_share = Vec::with_capacity(1184 + 32);
    hybrid_share.extend_from_slice(mlkem_pub.as_bytes());
    hybrid_share.extend_from_slice(x_public.as_bytes());

    let (groups, shares): (Vec<u16>, Vec<(u16, &[u8])>) = if cfg.skip_pqc_probe {
        (
            vec![named_group::X25519],
            vec![(named_group::X25519, x_public.as_bytes())],
        )
    } else {
        (
            vec![named_group::X25519_MLKEM768, named_group::X25519],
            vec![
                (named_group::X25519_MLKEM768, &hybrid_share),
                (named_group::X25519, x_public.as_bytes()),
            ],
        )
    };

    let ch1 = build_tls13_client_hello(
        Some(sni),
        &client_random,
        &session_id,
        &groups,
        &shares,
        None,
    )
    .map_err(Tls13OutcomeError::Fatal)?;
    apply_deadline(&stream, deadline).map_err(Tls13OutcomeError::Fatal)?;
    write_record(&mut stream, content_type::HANDSHAKE, 0x0301, &ch1)
        .map_err(Tls13OutcomeError::Fatal)?;

    let (sh1_raw, sh1) = match read_server_hello(&mut stream, &mut budget, deadline) {
        Ok(v) => v,
        Err(ServerHelloReadErr::Alert(70)) => {
            return Err(Tls13OutcomeError::ProtocolDowngrade(
                "server returned protocol_version alert (70) to TLS 1.3 ClientHello".to_owned(),
            ));
        }
        Err(ServerHelloReadErr::Alert(40)) => {
            return Err(Tls13OutcomeError::HandshakeRejectedTryFallback(
                "server returned handshake_failure alert (40) to TLS 1.3 ClientHello (offered X25519MLKEM768/X25519)".to_owned(),
            ));
        }
        Err(ServerHelloReadErr::Alert(desc)) => {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                "TLS 1.3 alert received during ServerHello (description={desc})"
            ))));
        }
        Err(ServerHelloReadErr::Other(e)) => return Err(Tls13OutcomeError::Fatal(e)),
    };

    // Distinguish a legitimate legacy ServerHello (without supported_versions, 0x0300..=0x0303)
    // from an illegal HRR or unoffered supported_versions selection (RFC 8446 §4.1.4 / §4.2.1).
    if sh1.negotiated_version != 0x0304 {
        if sh1.is_hello_retry_request
            || sh1.has_supported_versions_ext
            || !(0x0300..=0x0303).contains(&sh1.legacy_version)
        {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                "illegal TLS ServerHello/HRR version selection 0x{:04x} (is_hrr={}, supported_versions_ext={})",
                sh1.negotiated_version, sh1.is_hello_retry_request, sh1.has_supported_versions_ext
            ))));
        }
        return Err(Tls13OutcomeError::ProtocolDowngrade(format!(
            "server negotiated legacy TLS version 0x{:04x}",
            sh1.negotiated_version
        )));
    }
    validate_tls13_server_hello(&sh1, &session_id).map_err(Tls13OutcomeError::Fatal)?;

    let Some(suite) = Tls13CipherSuite::from_u16(sh1.cipher_suite) else {
        return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
            "server selected unoffered TLS 1.3 cipher suite 0x{:04x}",
            sh1.cipher_suite
        ))));
    };

    let (via_hrr, final_sh, transcript_hash) = if sh1.is_hello_retry_request {
        let req_group = sh1.key_share_group;
        // RFC 8446 §4.1.4 / §4.2.8: HRR MUST NOT request a key_share group already sent in CH1,
        // and MUST request either a cookie or an unshared group from supported_groups.
        if let Some(g) = req_group
            && shares.iter().any(|&(sg, _)| sg == g)
        {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                "invalid TLS 1.3 HelloRetryRequest: group {} was already provided in ClientHello key_share",
                named_group::name(g)
            ))));
        }
        if sh1.cookie.is_none() && req_group.is_none() {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(
                "invalid TLS 1.3 HelloRetryRequest: requested neither cookie nor new key_share group"
                    .to_owned(),
            )));
        }
        let retry_shares: Vec<(u16, &[u8])> = match req_group {
            None => shares.clone(),
            Some(other) => {
                return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                    "server requested unsupported HRR group {}",
                    named_group::name(other)
                ))));
            }
        };
        let ch2 = build_tls13_client_hello(
            Some(sni),
            &client_random,
            &session_id,
            &groups,
            &retry_shares,
            sh1.cookie.as_deref(),
        )
        .map_err(Tls13OutcomeError::Fatal)?;
        apply_deadline(&stream, deadline).map_err(Tls13OutcomeError::Fatal)?;
        write_record(&mut stream, content_type::HANDSHAKE, 0x0303, &ch2)
            .map_err(Tls13OutcomeError::Fatal)?;
        let (sh2_raw, sh2) = read_server_hello(&mut stream, &mut budget, deadline)
            .map_err(|e| Tls13OutcomeError::Fatal(e.into_error()))?;
        if sh2.is_hello_retry_request {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(
                "server sent consecutive HelloRetryRequest".to_owned(),
            )));
        }
        if sh2.negotiated_version != 0x0304 || sh2.cipher_suite != sh1.cipher_suite {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(
                "ServerHello after HRR changed TLS version or cipher suite".to_owned(),
            )));
        }
        validate_tls13_server_hello(&sh2, &session_id).map_err(Tls13OutcomeError::Fatal)?;
        if let Some(expected_grp) = req_group
            && sh2.key_share_group != Some(expected_grp)
        {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(
                "ServerHello after HRR did not use the requested key_share group".to_owned(),
            )));
        }
        let alg = suite.hash();
        let ch1_hash = alg.digest(&ch1);
        let msg_hash_hdr = wrap_handshake(handshake_type::MESSAGE_HASH, &ch1_hash)
            .map_err(Tls13OutcomeError::Fatal)?;
        let th = alg.digest_slices(&[&msg_hash_hdr, &sh1_raw, &ch2, &sh2_raw]);
        (true, sh2, th)
    } else {
        let th = suite.hash().digest_slices(&[&ch1, &sh1_raw]);
        (false, sh1, th)
    };

    // Always validate server key_share group & exact length — even in --pqc-only mode!
    let selected_group = final_sh.key_share_group.ok_or_else(|| {
        Tls13OutcomeError::Fatal(MigrateError::Network(
            "TLS 1.3 ServerHello missing key_share".to_owned(),
        ))
    })?;
    if !groups.contains(&selected_group) {
        return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
            "server selected unoffered key_share group {}",
            named_group::name(selected_group)
        ))));
    }

    let shared_secret: Zeroizing<Vec<u8>> = match selected_group {
        named_group::X25519_MLKEM768 => {
            if final_sh.key_share_data.len() != 1088 + 32 {
                return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                    "invalid X25519MLKEM768 server share length: {}",
                    final_sh.key_share_data.len()
                ))));
            }
            let mlkem_ct = MlKem768Ct::from_bytes(&final_sh.key_share_data[..1088])
                .map_err(|e| Tls13OutcomeError::Fatal(e.into()))?;
            let mlkem_ss = MlKem768::decaps(&mlkem_sec, &mlkem_ct)
                .map_err(|e| Tls13OutcomeError::Fatal(e.into()))?;
            let mut peer_x = [0u8; 32];
            peer_x.copy_from_slice(&final_sh.key_share_data[1088..1120]);
            let x_ss = x_secret.diffie_hellman(&X25519Public::from(peer_x));
            // RFC 8446 §7.4.2 / RFC 7748 §6.1: reject all-zero non-contributory X25519 result
            if !x_ss.was_contributory() {
                return Err(Tls13OutcomeError::Fatal(MigrateError::Network(
                    "non-contributory (all-zero) X25519 shared secret in X25519MLKEM768".to_owned(),
                )));
            }
            let mut combined = Zeroizing::new(Vec::with_capacity(64));
            combined.extend_from_slice(mlkem_ss.expose_secret());
            combined.extend_from_slice(x_ss.as_bytes());
            combined
        }
        named_group::X25519 => {
            if final_sh.key_share_data.len() != 32 {
                return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                    "invalid X25519 server share length: {}",
                    final_sh.key_share_data.len()
                ))));
            }
            let mut peer_x = [0u8; 32];
            peer_x.copy_from_slice(&final_sh.key_share_data);
            let x_ss = x_secret.diffie_hellman(&X25519Public::from(peer_x));
            if !x_ss.was_contributory() {
                return Err(Tls13OutcomeError::Fatal(MigrateError::Network(
                    "non-contributory (all-zero) X25519 shared secret".to_owned(),
                )));
            }
            Zeroizing::new(x_ss.as_bytes().to_vec())
        }
        other => {
            return Err(Tls13OutcomeError::Fatal(MigrateError::Network(format!(
                "unexpected TLS 1.3 server key_share group {}",
                named_group::name(other)
            ))));
        }
    };

    if cfg.pqc_only {
        return Ok(PrimaryOutcome {
            version: final_sh.negotiated_version,
            cipher_suite_name: suite.name().to_owned(),
            selected_group: Some(selected_group),
            via_hrr,
            certs: Vec::new(),
        });
    }

    let hs_keys = derive_server_handshake_keys(suite, &shared_secret, &transcript_hash)
        .map_err(Tls13OutcomeError::Fatal)?;
    let raw_certs =
        decrypt_server_certificate_flight(&mut stream, &mut budget, deadline, suite, &hs_keys)
            .map_err(Tls13OutcomeError::Fatal)?;

    if raw_certs.len() > MAX_CHAIN_LENGTH {
        return Err(Tls13OutcomeError::Fatal(MigrateError::InvalidInput(
            format!(
                "server sent {} certificates (limit {MAX_CHAIN_LENGTH})",
                raw_certs.len()
            ),
        )));
    }
    let mut certs = Vec::with_capacity(raw_certs.len());
    for der in raw_certs {
        certs.push(parse_certificate_der(&der).map_err(Tls13OutcomeError::Fatal)?);
    }

    Ok(PrimaryOutcome {
        version: final_sh.negotiated_version,
        cipher_suite_name: suite.name().to_owned(),
        selected_group: Some(selected_group),
        via_hrr,
        certs,
    })
}

fn validate_tls13_server_hello(sh: &ParsedServerHello, expected_sid: &[u8; 32]) -> Result<()> {
    if !sh.has_supported_versions_ext || sh.negotiated_version != 0x0304 {
        return Err(MigrateError::Network(
            "TLS 1.3 ServerHello missing valid supported_versions (0x0304)".to_owned(),
        ));
    }
    if sh.legacy_version != 0x0303 {
        return Err(MigrateError::Network(format!(
            "TLS 1.3 ServerHello legacy_version 0x{:04x} != 0x0303",
            sh.legacy_version
        )));
    }
    if sh.compression_method != 0 {
        return Err(MigrateError::Network(
            "TLS 1.3 ServerHello non-zero compression method".to_owned(),
        ));
    }
    if sh.session_id_echo.as_slice() != expected_sid {
        return Err(MigrateError::Network(
            "TLS 1.3 ServerHello legacy_session_id_echo mismatch".to_owned(),
        ));
    }
    // RFC 8446 §4.1.3 / §4.1.4 / §4.2: reject any unsolicited or misplaced extensions
    // (our ClientHello offers no PSK/ALPN/early_data; only supported_versions/key_share,
    // plus cookie in HRR, are permitted in ServerHello/HRR).
    for &ext in &sh.extension_types {
        let allowed = if sh.is_hello_retry_request {
            matches!(ext, 0x002B | 0x002C | 0x0033)
        } else {
            matches!(ext, 0x002B | 0x0033)
        };
        if !allowed {
            return Err(MigrateError::Network(format!(
                "TLS 1.3 {} contained unsolicited or misplaced extension 0x{ext:04x} (RFC 8446 §4.2)",
                if sh.is_hello_retry_request {
                    "HelloRetryRequest"
                } else {
                    "ServerHello"
                }
            )));
        }
    }
    Ok(())
}

enum ServerHelloReadErr {
    Alert(u8),
    Other(MigrateError),
}

impl ServerHelloReadErr {
    fn into_error(self) -> MigrateError {
        match self {
            Self::Alert(desc) => {
                MigrateError::Network(format!("TLS alert received (description={desc})"))
            }
            Self::Other(e) => e,
        }
    }
}

fn read_server_hello(
    stream: &mut TcpStream,
    budget: &mut usize,
    deadline: Instant,
) -> std::result::Result<(Vec<u8>, ParsedServerHello), ServerHelloReadErr> {
    let mut hs_buf = Vec::new();
    for _ in 0..8 {
        let rec =
            read_record_deadline(stream, budget, deadline).map_err(ServerHelloReadErr::Other)?;
        match rec.content_type {
            content_type::CHANGE_CIPHER_SPEC => {}
            content_type::ALERT => {
                let desc = rec.payload.get(1).copied().unwrap_or(0);
                return Err(ServerHelloReadErr::Alert(desc));
            }
            content_type::HANDSHAKE => {
                hs_buf.extend_from_slice(&rec.payload);
                if let Some((msg_type, raw)) =
                    drain_handshake_messages(&mut hs_buf).into_iter().next()
                {
                    if msg_type == handshake_type::SERVER_HELLO {
                        let parsed = parse_server_hello_body(&raw[4..])
                            .map_err(ServerHelloReadErr::Other)?;
                        return Ok((raw, parsed));
                    }
                    return Err(ServerHelloReadErr::Other(MigrateError::Network(format!(
                        "expected ServerHello (2), got handshake message type {msg_type}"
                    ))));
                }
            }
            other => {
                return Err(ServerHelloReadErr::Other(MigrateError::Network(format!(
                    "unexpected TLS record type {other} before ServerHello"
                ))));
            }
        }
    }
    Err(ServerHelloReadErr::Other(MigrateError::Network(
        "did not receive TLS ServerHello".to_owned(),
    )))
}

fn decrypt_server_certificate_flight(
    stream: &mut TcpStream,
    budget: &mut usize,
    deadline: Instant,
    suite: Tls13CipherSuite,
    keys: &ServerHandshakeKeys,
) -> Result<Vec<Vec<u8>>> {
    let mut seq: u64 = 0;
    let mut hs_buf = Vec::new();

    for _ in 0..32 {
        let rec = read_record_deadline(stream, budget, deadline)?;
        match rec.content_type {
            content_type::CHANGE_CIPHER_SPEC => {}
            content_type::ALERT => {
                let desc = rec.payload.get(1).copied().unwrap_or(0);
                return Err(MigrateError::Network(format!(
                    "TLS alert received before Certificate (description={desc})"
                )));
            }
            content_type::APPLICATION_DATA => {
                let aad = rec.header_bytes();
                let nonce = make_tls13_nonce(&keys.iv, seq);
                seq = seq.checked_add(1).ok_or_else(|| {
                    MigrateError::Network("TLS sequence number overflow".to_owned())
                })?;

                let mut buf = rec.payload;
                aead_decrypt_in_place(suite, &keys.key, &nonce, &aad, &mut buf)?;

                while buf.last() == Some(&0) {
                    buf.pop();
                }
                let inner_ct = buf.pop().ok_or_else(|| {
                    MigrateError::Network("TLS 1.3 inner plaintext missing content type".to_owned())
                })?;
                if inner_ct == content_type::ALERT {
                    let desc = buf.get(1).copied().unwrap_or(0);
                    return Err(MigrateError::Network(format!(
                        "encrypted TLS alert received (description={desc})"
                    )));
                }
                if inner_ct != content_type::HANDSHAKE {
                    continue;
                }

                hs_buf.extend_from_slice(&buf);
                for (msg_type, raw) in drain_handshake_messages(&mut hs_buf) {
                    match msg_type {
                        handshake_type::CERTIFICATE => {
                            return parse_tls13_certificate_body(&raw[4..]);
                        }
                        handshake_type::FINISHED => {
                            return Err(MigrateError::Network(
                                "server reached Finished without sending Certificate".to_owned(),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            other => {
                return Err(MigrateError::Network(format!(
                    "unexpected TLS record type {other} during encrypted handshake"
                )));
            }
        }
    }

    Err(MigrateError::Network(
        "TLS 1.3 Certificate message not received within record limit".to_owned(),
    ))
}

fn make_tls13_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn aead_decrypt_in_place(
    suite: Tls13CipherSuite,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut Vec<u8>,
) -> Result<()> {
    match suite {
        Tls13CipherSuite::Aes128GcmSha256 => {
            let cipher = Aes128Gcm::new_from_slice(key)
                .map_err(|_| MigrateError::Crypto("invalid AES-128-GCM key length".to_owned()))?;
            cipher
                .decrypt_in_place(nonce.into(), aad, buf)
                .map_err(|_| {
                    MigrateError::Network("TLS 1.3 AES-128-GCM decryption failed".to_owned())
                })
        }
        Tls13CipherSuite::Aes256GcmSha384 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| MigrateError::Crypto("invalid AES-256-GCM key length".to_owned()))?;
            cipher
                .decrypt_in_place(nonce.into(), aad, buf)
                .map_err(|_| {
                    MigrateError::Network("TLS 1.3 AES-256-GCM decryption failed".to_owned())
                })
        }
        Tls13CipherSuite::ChaCha20Poly1305Sha256 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                MigrateError::Crypto("invalid ChaCha20-Poly1305 key length".to_owned())
            })?;
            cipher
                .decrypt_in_place(nonce.into(), aad, buf)
                .map_err(|_| {
                    MigrateError::Network("TLS 1.3 ChaCha20-Poly1305 decryption failed".to_owned())
                })
        }
    }
}

fn run_tls12_cert_fallback(
    host: &str,
    port: u16,
    sni: &str,
    cfg: &ProbeConfig,
) -> Result<(u16, u16, Vec<CertInfo>)> {
    let deadline = Instant::now() + cfg.timeout;
    let mut stream = connect_target(host, port, cfg, deadline)?;
    let mut budget = MAX_TLS_READ_BUDGET;
    let mut client_random = [0u8; 32];
    getrandom::fill(&mut client_random)
        .map_err(|_| MigrateError::Crypto("OS CSPRNG failed".to_owned()))?;
    let ch = build_tls12_client_hello(Some(sni), &client_random)?;
    apply_deadline(&stream, deadline)?;
    write_record(&mut stream, content_type::HANDSHAKE, 0x0301, &ch)?;

    let mut hs_buf = Vec::new();
    let mut saw_server_hello = false;
    let mut version = 0u16;
    let mut suite = 0u16;
    for _ in 0..24 {
        let rec = read_record_deadline(&mut stream, &mut budget, deadline)?;
        match rec.content_type {
            content_type::ALERT => {
                let desc = rec.payload.get(1).copied().unwrap_or(0);
                return Err(MigrateError::Network(format!(
                    "TLS 1.2 fallback alert (description={desc})"
                )));
            }
            content_type::HANDSHAKE => {
                hs_buf.extend_from_slice(&rec.payload);
                for (msg_type, raw) in drain_handshake_messages(&mut hs_buf) {
                    match msg_type {
                        handshake_type::SERVER_HELLO => {
                            if saw_server_hello {
                                return Err(MigrateError::Network(
                                    "duplicate TLS 1.2 ServerHello received".to_owned(),
                                ));
                            }
                            let parsed = parse_server_hello_body(&raw[4..])?;
                            // RFC 8446 §4.2.1: TLS <= 1.2 ServerHello MUST NOT be an HRR, MUST NOT
                            // carry supported_versions, and MUST select a legacy version 0x0300..=0x0303.
                            if parsed.is_hello_retry_request
                                || parsed.has_supported_versions_ext
                                || !(0x0300..=0x0303).contains(&parsed.legacy_version)
                                || parsed.negotiated_version != parsed.legacy_version
                                || parsed.compression_method != 0
                                || !TLS12_OFFERED_SUITES.contains(&parsed.cipher_suite)
                            {
                                return Err(MigrateError::Network(
                                    "invalid TLS 1.2 ServerHello parameters".to_owned(),
                                ));
                            }
                            saw_server_hello = true;
                            version = parsed.legacy_version;
                            suite = parsed.cipher_suite;
                        }
                        handshake_type::CERTIFICATE => {
                            if !saw_server_hello {
                                return Err(MigrateError::Network(
                                    "TLS 1.2 server sent Certificate before ServerHello".to_owned(),
                                ));
                            }
                            let raw_certs = parse_tls12_certificate_body(&raw[4..])?;
                            if raw_certs.len() > MAX_CHAIN_LENGTH {
                                return Err(MigrateError::InvalidInput(format!(
                                    "server sent {} certificates (limit {MAX_CHAIN_LENGTH})",
                                    raw_certs.len()
                                )));
                            }
                            let mut certs = Vec::with_capacity(raw_certs.len());
                            for der in raw_certs {
                                certs.push(parse_certificate_der(&der)?);
                            }
                            return Ok((version, suite, certs));
                        }
                        handshake_type::SERVER_HELLO_DONE => {
                            return Err(MigrateError::Network(
                                "TLS 1.2 server sent ServerHelloDone without Certificate"
                                    .to_owned(),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Err(MigrateError::Network(
        "TLS 1.2 Certificate message not received".to_owned(),
    ))
}

/// Probes whether a TLS 1.3 server advertises `group_id` via `HelloRetryRequest`.
/// Distinguishes clean alert rejection (`rejected_or_fallback`) from transport/timeout failures (`error`).
fn probe_single_pqc_group_via_hrr(
    host: &str,
    port: u16,
    sni: &str,
    group_id: u16,
    cfg: &ProbeConfig,
) -> PqcGroupProbe {
    let group_name = named_group::name(group_id);
    let deadline = Instant::now() + cfg.timeout;
    let Ok(mut stream) = connect_target(host, port, cfg, deadline) else {
        return PqcGroupProbe {
            group_id,
            group_name,
            supported: false,
            evidence: "error",
        };
    };
    let mut budget = 32 * 1024;
    let mut client_random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let _ = getrandom::fill(&mut client_random);
    let _ = getrandom::fill(&mut session_id);

    let Ok(ch) = build_tls13_client_hello(
        Some(sni),
        &client_random,
        &session_id,
        &[group_id],
        &[],
        None,
    ) else {
        return PqcGroupProbe {
            group_id,
            group_name,
            supported: false,
            evidence: "error",
        };
    };
    if apply_deadline(&stream, deadline).is_err()
        || write_record(&mut stream, content_type::HANDSHAKE, 0x0301, &ch).is_err()
    {
        return PqcGroupProbe {
            group_id,
            group_name,
            supported: false,
            evidence: "error",
        };
    }

    match read_server_hello(&mut stream, &mut budget, deadline) {
        Ok((_raw, sh)) => {
            if sh.negotiated_version != 0x0304 {
                if sh.is_hello_retry_request
                    || sh.has_supported_versions_ext
                    || !(0x0300..=0x0303).contains(&sh.legacy_version)
                {
                    return PqcGroupProbe {
                        group_id,
                        group_name,
                        supported: false,
                        evidence: "error",
                    };
                }
                return PqcGroupProbe {
                    group_id,
                    group_name,
                    supported: false,
                    evidence: "rejected_or_fallback",
                };
            }
            // Enforce full RFC 8446 ServerHello/HRR validity including offered cipher suite check.
            if !sh.is_hello_retry_request
                || validate_tls13_server_hello(&sh, &session_id).is_err()
                || Tls13CipherSuite::from_u16(sh.cipher_suite).is_none()
                || sh.key_share_group != Some(group_id)
            {
                return PqcGroupProbe {
                    group_id,
                    group_name,
                    supported: false,
                    evidence: "error",
                };
            }
            PqcGroupProbe {
                group_id,
                group_name,
                supported: true,
                evidence: "hello_retry_request_advertised",
            }
        }
        Err(ServerHelloReadErr::Alert(_)) => PqcGroupProbe {
            group_id,
            group_name,
            supported: false,
            evidence: "rejected_or_fallback",
        },
        Err(ServerHelloReadErr::Other(_)) => PqcGroupProbe {
            group_id,
            group_name,
            supported: false,
            evidence: "error",
        },
    }
}

fn format_tls_version(v: u16) -> String {
    match v {
        0x0304 => "TLS 1.3".to_owned(),
        0x0303 => "TLS 1.2".to_owned(),
        0x0302 => "TLS 1.1".to_owned(),
        0x0301 => "TLS 1.0".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_all_nonpublic_ipv4_and_ipv6_ranges() {
        let blocked = [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.99.1",
            "192.168.1.1",
            "192.175.48.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::1.1.1.1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "2002:c000:0201::1",
            "2620:4f:8000::1",
            "3fff::1",
        ];
        for s in blocked {
            if let Ok(ip) = s.parse::<IpAddr>() {
                assert!(is_private_or_local_ip(ip), "expected {s} to be blocked");
            }
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ];
        for s in allowed {
            if let Ok(ip) = s.parse::<IpAddr>() {
                assert!(!is_private_or_local_ip(ip), "expected {s} to be allowed");
            }
        }
    }
}
