//! Minimal, strict RFC 8446 / RFC 5246 TLS wire-protocol record and handshake builders/parsers.
//!
//! Enforces RFC 8446 §5.2 16,640-byte TLS 1.3 ciphertext limits, single handshake deadlines,
//! `legacy_session_id_echo`, HRR `cookie` extraction/echoing, and strict `ServerHello` parsing.

use crate::error::{MigrateError, Result};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// RFC 8446 §5.2 maximum TLS 1.3 `TLSCiphertext` payload length (`16384 + 256`).
pub const MAX_TLS13_CIPHERTEXT_LEN: usize = 16_640;
/// RFC 5246 §6.2.1 maximum TLS 1.2 plaintext/handshake record payload (`16384`).
pub const MAX_TLS_PLAINTEXT_LEN: usize = 16_384;
/// Maximum total bytes read from a single TLS probe connection (256 KiB).
pub const MAX_TLS_READ_BUDGET: usize = 256 * 1024;

/// RFC 8446 §4.1.3 `HelloRetryRequest` sentinel `server_random`.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// TLS record content types.
pub mod content_type {
    pub const CHANGE_CIPHER_SPEC: u8 = 20;
    pub const ALERT: u8 = 21;
    pub const HANDSHAKE: u8 = 22;
    pub const APPLICATION_DATA: u8 = 23;
}

/// TLS handshake message types.
pub mod handshake_type {
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const CERTIFICATE: u8 = 11;
    pub const SERVER_KEY_EXCHANGE: u8 = 12;
    pub const CERTIFICATE_REQUEST: u8 = 13;
    pub const SERVER_HELLO_DONE: u8 = 14;
    pub const FINISHED: u8 = 20;
    pub const MESSAGE_HASH: u8 = 254;
}

/// IANA TLS `NamedGroups` relevant to classical and PQC hybrid key exchange.
pub mod named_group {
    pub const SECP256R1: u16 = 0x0017;
    pub const SECP384R1: u16 = 0x0018;
    pub const SECP521R1: u16 = 0x0019;
    pub const X25519: u16 = 0x001D;
    pub const X448: u16 = 0x001E;
    /// IETF `SecP256r1MLKEM768` (`0x11EB`).
    pub const SECP256R1_MLKEM768: u16 = 0x11EB;
    /// IETF `X25519MLKEM768` (`0x11EC`).
    pub const X25519_MLKEM768: u16 = 0x11EC;
    /// IETF `SecP384r1MLKEM1024` (`0x11ED`).
    pub const SECP384R1_MLKEM1024: u16 = 0x11ED;
    /// Legacy `X25519Kyber768Draft00` (`0x6399`).
    pub const X25519_KYBER768_DRAFT00: u16 = 0x6399;

    /// Canonical display name for a TLS `NamedGroup` ID.
    pub fn name(id: u16) -> String {
        match id {
            SECP256R1 => "secp256r1".to_owned(),
            SECP384R1 => "secp384r1".to_owned(),
            SECP521R1 => "secp521r1".to_owned(),
            X25519 => "x25519".to_owned(),
            X448 => "x448".to_owned(),
            SECP256R1_MLKEM768 => "SecP256r1MLKEM768".to_owned(),
            X25519_MLKEM768 => "X25519MLKEM768".to_owned(),
            SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024".to_owned(),
            X25519_KYBER768_DRAFT00 => "X25519Kyber768Draft00".to_owned(),
            other => format!("0x{other:04x}"),
        }
    }

    /// Returns `true` if the `NamedGroup` is a standardized post-quantum hybrid group.
    pub const fn is_pqc_hybrid(id: u16) -> bool {
        matches!(
            id,
            SECP256R1_MLKEM768 | X25519_MLKEM768 | SECP384R1_MLKEM1024
        )
    }
}

/// Raw TLS record header + body.
#[derive(Clone, Debug)]
pub struct TlsRecord {
    pub content_type: u8,
    pub legacy_version: u16,
    pub payload: Vec<u8>,
}

impl TlsRecord {
    /// Returns the 5-byte TLS record header used as AEAD additional data in TLS 1.3.
    pub fn header_bytes(&self) -> [u8; 5] {
        let len = u16::try_from(self.payload.len()).unwrap_or(u16::MAX);
        [
            self.content_type,
            (self.legacy_version >> 8) as u8,
            (self.legacy_version & 0xFF) as u8,
            (len >> 8) as u8,
            (len & 0xFF) as u8,
        ]
    }
}

/// Applies the remaining time until `deadline` to `stream`'s socket timeouts.
pub fn apply_deadline(stream: &TcpStream, deadline: Instant) -> Result<()> {
    let now = Instant::now();
    if now >= deadline {
        return Err(MigrateError::Network(
            "TLS handshake deadline exceeded".to_owned(),
        ));
    }
    let rem = deadline
        .saturating_duration_since(now)
        .max(Duration::from_millis(1));
    stream
        .set_read_timeout(Some(rem))
        .map_err(|e| MigrateError::Network(format!("set_read_timeout failed: {e}")))?;
    stream
        .set_write_timeout(Some(rem))
        .map_err(|e| MigrateError::Network(format!("set_write_timeout failed: {e}")))?;
    Ok(())
}

/// Reads a single TLS record enforcing `MAX_TLS13_CIPHERTEXT_LEN` (16,640 B) and `remaining_budget`.
pub fn read_record(stream: &mut impl Read, remaining_budget: &mut usize) -> Result<TlsRecord> {
    if *remaining_budget < 5 {
        return Err(MigrateError::Network(
            "TLS read byte budget exceeded".to_owned(),
        ));
    }
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| MigrateError::Network(format!("TLS record header read failed: {e}")))?;
    *remaining_budget = remaining_budget.saturating_sub(5);

    let ct = hdr[0];
    let legacy_version = u16::from_be_bytes([hdr[1], hdr[2]]);
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let max_for_type = if ct == content_type::APPLICATION_DATA {
        MAX_TLS13_CIPHERTEXT_LEN
    } else {
        MAX_TLS_PLAINTEXT_LEN
    };
    if len > max_for_type {
        return Err(MigrateError::Network(format!(
            "TLS record length {len} exceeds maximum {max_for_type} for record type {ct}"
        )));
    }
    if len > *remaining_budget {
        return Err(MigrateError::Network(
            "TLS read byte budget exceeded while reading record body".to_owned(),
        ));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| MigrateError::Network(format!("TLS record body read failed: {e}")))?;
    *remaining_budget = remaining_budget.saturating_sub(len);

    Ok(TlsRecord {
        content_type: ct,
        legacy_version,
        payload,
    })
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    while !buf.is_empty() {
        apply_deadline(stream, deadline)?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(MigrateError::Network(
                    "unexpected EOF while reading TLS record".to_owned(),
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(MigrateError::Network(format!(
                    "TLS record read failed: {e}"
                )));
            }
        }
    }
    Ok(())
}

/// Reads a single TLS record from a `TcpStream` while enforcing a single handshake deadline
/// across every underlying `read()` syscall (resists slow/fragmented reads).
pub fn read_record_deadline(
    stream: &mut TcpStream,
    remaining_budget: &mut usize,
    deadline: Instant,
) -> Result<TlsRecord> {
    if *remaining_budget < 5 {
        return Err(MigrateError::Network(
            "TLS read byte budget exceeded".to_owned(),
        ));
    }
    let mut hdr = [0u8; 5];
    read_exact_deadline(stream, &mut hdr, deadline)?;
    *remaining_budget = remaining_budget.saturating_sub(5);

    let ct = hdr[0];
    let legacy_version = u16::from_be_bytes([hdr[1], hdr[2]]);
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let max_for_type = if ct == content_type::APPLICATION_DATA {
        MAX_TLS13_CIPHERTEXT_LEN
    } else {
        MAX_TLS_PLAINTEXT_LEN
    };
    if len > max_for_type {
        return Err(MigrateError::Network(format!(
            "TLS record length {len} exceeds maximum {max_for_type} for record type {ct}"
        )));
    }
    if len > *remaining_budget {
        return Err(MigrateError::Network(
            "TLS read byte budget exceeded while reading record body".to_owned(),
        ));
    }
    let mut payload = vec![0u8; len];
    read_exact_deadline(stream, &mut payload, deadline)?;
    *remaining_budget = remaining_budget.saturating_sub(len);

    Ok(TlsRecord {
        content_type: ct,
        legacy_version,
        payload,
    })
}

/// Writes a TLS record (fragmenting if payload > 16384 bytes).
pub fn write_record(
    stream: &mut impl Write,
    ct: u8,
    legacy_version: u16,
    payload: &[u8],
) -> Result<()> {
    for chunk in payload.chunks(MAX_TLS_PLAINTEXT_LEN) {
        let len = u16::try_from(chunk.len())
            .map_err(|_| MigrateError::Network("TLS record chunk too large".to_owned()))?;
        let hdr = [
            ct,
            (legacy_version >> 8) as u8,
            (legacy_version & 0xFF) as u8,
            (len >> 8) as u8,
            (len & 0xFF) as u8,
        ];
        stream
            .write_all(&hdr)
            .map_err(|e| MigrateError::Network(format!("TLS write failed: {e}")))?;
        stream
            .write_all(chunk)
            .map_err(|e| MigrateError::Network(format!("TLS write failed: {e}")))?;
    }
    stream
        .flush()
        .map_err(|e| MigrateError::Network(format!("TLS flush failed: {e}")))?;
    Ok(())
}

/// Builds a handshake message (`msg_type || uint24 len || body`).
pub fn wrap_handshake(msg_type: u8, body: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(body.len())
        .map_err(|_| MigrateError::Network("handshake message too large".to_owned()))?;
    if len > 0x00FF_FFFF {
        return Err(MigrateError::Network(
            "handshake message exceeds 24-bit length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(body);
    Ok(out)
}

/// Builds a TLS 1.3 `ClientHello` handshake message with optional HRR `cookie` extension (`0x002C`).
pub fn build_tls13_client_hello(
    sni: Option<&str>,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    supported_groups: &[u16],
    key_shares: &[(u16, &[u8])],
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(1600);
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(session_id);

    let suites: [u16; 3] = [0x1301, 0x1302, 0x1303];
    body.extend_from_slice(&u16::try_from(suites.len() * 2).unwrap_or(0).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.push(1);
    body.push(0);

    let mut exts = Vec::with_capacity(1400);

    // 1. server_name (0x0000) when SNI is a DNS hostname (not an IP literal)
    if let Some(host) = sni
        && host.parse::<std::net::IpAddr>().is_err()
        && !host.is_empty()
        && host.len() <= 253
    {
        let host_bytes = host.as_bytes();
        let host_len_u16 = u16::try_from(host_bytes.len())
            .map_err(|_| MigrateError::Network("SNI hostname too long".to_owned()))?;
        let entry_len_u16 = host_len_u16
            .checked_add(3)
            .ok_or_else(|| MigrateError::Network("SNI extension length overflow".to_owned()))?;
        let mut sni_data = Vec::with_capacity(2 + usize::from(entry_len_u16));
        sni_data.extend_from_slice(&entry_len_u16.to_be_bytes());
        sni_data.push(0x00);
        sni_data.extend_from_slice(&host_len_u16.to_be_bytes());
        sni_data.extend_from_slice(host_bytes);
        push_extension(&mut exts, 0x0000, &sni_data)?;
    }

    // 2. supported_versions (0x002B): [TLS 1.3 (0x0304)]
    push_extension(&mut exts, 0x002B, &[0x02, 0x03, 0x04])?;

    // 3. supported_groups (0x000A)
    let grp_bytes_len = u16::try_from(supported_groups.len() * 2)
        .map_err(|_| MigrateError::Network("supported_groups too large".to_owned()))?;
    let mut grp_data = Vec::with_capacity(2 + usize::from(grp_bytes_len));
    grp_data.extend_from_slice(&grp_bytes_len.to_be_bytes());
    for &g in supported_groups {
        grp_data.extend_from_slice(&g.to_be_bytes());
    }
    push_extension(&mut exts, 0x000A, &grp_data)?;

    // 4. signature_algorithms (0x000D) — classical + PQC ML-DSA
    let sig_algs: [u16; 14] = [
        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808,
        0x0904, 0x0905, 0x0906,
    ];
    let sig_bytes_len = u16::try_from(sig_algs.len() * 2)
        .map_err(|_| MigrateError::Network("signature_algorithms too large".to_owned()))?;
    let mut sig_data = Vec::with_capacity(2 + usize::from(sig_bytes_len));
    sig_data.extend_from_slice(&sig_bytes_len.to_be_bytes());
    for s in sig_algs {
        sig_data.extend_from_slice(&s.to_be_bytes());
    }
    push_extension(&mut exts, 0x000D, &sig_data)?;

    // 5. Optional HRR cookie (0x002C)
    if let Some(c) = cookie {
        let c_len = u16::try_from(c.len())
            .map_err(|_| MigrateError::Network("TLS 1.3 cookie too large".to_owned()))?;
        let mut c_ext = Vec::with_capacity(2 + c.len());
        c_ext.extend_from_slice(&c_len.to_be_bytes());
        c_ext.extend_from_slice(c);
        push_extension(&mut exts, 0x002C, &c_ext)?;
    }

    // 6. key_share (0x0033)
    let mut ks_entries = Vec::new();
    for &(group, share) in key_shares {
        ks_entries.extend_from_slice(&group.to_be_bytes());
        let share_len = u16::try_from(share.len())
            .map_err(|_| MigrateError::Network("key_share too large".to_owned()))?;
        ks_entries.extend_from_slice(&share_len.to_be_bytes());
        ks_entries.extend_from_slice(share);
    }
    let mut ks_data = Vec::with_capacity(2 + ks_entries.len());
    let entries_len = u16::try_from(ks_entries.len())
        .map_err(|_| MigrateError::Network("key_share list too large".to_owned()))?;
    ks_data.extend_from_slice(&entries_len.to_be_bytes());
    ks_data.extend_from_slice(&ks_entries);
    push_extension(&mut exts, 0x0033, &ks_data)?;

    let exts_len = u16::try_from(exts.len())
        .map_err(|_| MigrateError::Network("ClientHello extensions too large".to_owned()))?;
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake(handshake_type::CLIENT_HELLO, &body)
}

/// TLS 1.2 cipher suites offered in fallback mode.
pub const TLS12_OFFERED_SUITES: [u16; 10] = [
    0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0x009C, 0x009D, 0x002F, 0x0035,
];

/// Builds a minimal TLS 1.2 `ClientHello` for version-downgrade plaintext `Certificate` retrieval.
pub fn build_tls12_client_hello(sni: Option<&str>, client_random: &[u8; 32]) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(client_random);
    body.push(0);

    body.extend_from_slice(
        &u16::try_from(TLS12_OFFERED_SUITES.len() * 2)
            .unwrap_or(0)
            .to_be_bytes(),
    );
    for s in TLS12_OFFERED_SUITES {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.push(1);
    body.push(0);

    let mut exts = Vec::with_capacity(128);
    if let Some(host) = sni
        && host.parse::<std::net::IpAddr>().is_err()
        && !host.is_empty()
        && host.len() <= 253
    {
        let hb = host.as_bytes();
        let host_len_u16 = u16::try_from(hb.len())
            .map_err(|_| MigrateError::Network("SNI hostname too long".to_owned()))?;
        let entry_len_u16 = host_len_u16
            .checked_add(3)
            .ok_or_else(|| MigrateError::Network("SNI extension length overflow".to_owned()))?;
        let mut sni_data = Vec::with_capacity(2 + usize::from(entry_len_u16));
        sni_data.extend_from_slice(&entry_len_u16.to_be_bytes());
        sni_data.push(0x00);
        sni_data.extend_from_slice(&host_len_u16.to_be_bytes());
        sni_data.extend_from_slice(hb);
        push_extension(&mut exts, 0x0000, &sni_data)?;
    }
    push_extension(
        &mut exts,
        0x000A,
        &[0x00, 0x08, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19],
    )?;
    push_extension(&mut exts, 0x000B, &[0x01, 0x00])?;
    push_extension(
        &mut exts,
        0x000D,
        &[
            0x00, 0x12, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
            0x04, 0x01, 0x05, 0x01, 0x06, 0x01,
        ],
    )?;

    let exts_len = u16::try_from(exts.len()).map_err(|_| {
        MigrateError::Network("TLS 1.2 ClientHello extensions too large".to_owned())
    })?;
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(handshake_type::CLIENT_HELLO, &body)
}

fn push_extension(buf: &mut Vec<u8>, ext_type: u16, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| MigrateError::Network("TLS extension exceeds u16 length".to_owned()))?;
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

/// Parsed fields of a TLS `ServerHello` or `HelloRetryRequest`.
#[derive(Clone, Debug)]
pub struct ParsedServerHello {
    /// Legacy version field (`0x0303` required for TLS 1.3).
    pub legacy_version: u16,
    /// Negotiated TLS version (`0x0304` for TLS 1.3, `0x0303` for TLS 1.2, etc.).
    pub negotiated_version: u16,
    /// `true` when the `supported_versions` (`0x002B`) extension was explicitly present.
    pub has_supported_versions_ext: bool,
    /// `true` when `server_random == HELLO_RETRY_REQUEST_RANDOM`.
    pub is_hello_retry_request: bool,
    /// Echoed `legacy_session_id_echo` bytes.
    pub session_id_echo: Vec<u8>,
    /// Negotiated 16-bit cipher suite.
    pub cipher_suite: u16,
    /// Legacy compression method (must be `0`).
    pub compression_method: u8,
    /// Selected `key_share` `NamedGroup` (present in TLS 1.3 `ServerHello` and HRR).
    pub key_share_group: Option<u16>,
    /// Server `key_share` opaque bytes (empty for HRR).
    pub key_share_data: Vec<u8>,
    /// Optional HRR `cookie` extension (`0x002C`) payload.
    pub cookie: Option<Vec<u8>>,
    /// All extension types present in the `ServerHello` / `HelloRetryRequest`.
    pub extension_types: Vec<u16>,
}

/// Parses a `ServerHello` handshake message body (bytes after the 4-byte handshake header).
pub fn parse_server_hello_body(body: &[u8]) -> Result<ParsedServerHello> {
    if body.len() < 38 {
        return Err(MigrateError::Network(
            "truncated TLS ServerHello".to_owned(),
        ));
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let is_hrr = body[2..34] == HELLO_RETRY_REQUEST_RANDOM;
    let mut pos = 34usize;
    let sid_len = usize::from(*body.get(pos).ok_or_else(|| {
        MigrateError::Network("truncated ServerHello session_id length".to_owned())
    })?);
    pos += 1;
    if sid_len > 32 || pos + sid_len + 3 > body.len() {
        return Err(MigrateError::Network(
            "truncated or invalid ServerHello session_id".to_owned(),
        ));
    }
    let session_id_echo = body[pos..pos + sid_len].to_vec();
    pos += sid_len;
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let compression_method = body[pos + 2];
    pos += 3;

    let mut negotiated_version = legacy_version;
    let mut has_supported_versions_ext = false;
    let mut key_share_group = None;
    let mut key_share_data = Vec::new();
    let mut cookie = None;
    let mut extension_types = Vec::new();

    if pos < body.len() {
        if pos + 2 > body.len() {
            return Err(MigrateError::Network(
                "truncated ServerHello extensions length".to_owned(),
            ));
        }
        let exts_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        let exts_end = pos.checked_add(exts_len).ok_or_else(|| {
            MigrateError::Network("ServerHello extension length overflow".to_owned())
        })?;
        if exts_end != body.len() {
            return Err(MigrateError::Network(
                "ServerHello extensions length mismatch / trailing bytes".to_owned(),
            ));
        }
        let mut seen_exts = BTreeSet::new();
        while pos < exts_end {
            if pos + 4 > exts_end {
                return Err(MigrateError::Network(
                    "truncated ServerHello extension header".to_owned(),
                ));
            }
            let ext_kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_size = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
            pos += 4;
            if pos + ext_size > exts_end {
                return Err(MigrateError::Network(
                    "truncated ServerHello extension body".to_owned(),
                ));
            }
            if !seen_exts.insert(ext_kind) {
                return Err(MigrateError::Network(format!(
                    "duplicate ServerHello extension 0x{ext_kind:04x} (RFC 8446 §4.2)"
                )));
            }
            extension_types.push(ext_kind);
            let ext_val = &body[pos..pos + ext_size];
            pos += ext_size;

            match ext_kind {
                // supported_versions
                0x002B => {
                    if ext_val.len() != 2 {
                        return Err(MigrateError::Network(
                            "malformed ServerHello supported_versions extension".to_owned(),
                        ));
                    }
                    has_supported_versions_ext = true;
                    negotiated_version = u16::from_be_bytes([ext_val[0], ext_val[1]]);
                }
                // cookie (HRR)
                0x002C => {
                    if ext_val.len() < 2 {
                        return Err(MigrateError::Network(
                            "malformed TLS 1.3 cookie extension".to_owned(),
                        ));
                    }
                    let clen = usize::from(u16::from_be_bytes([ext_val[0], ext_val[1]]));
                    if 2 + clen != ext_val.len() || clen == 0 {
                        return Err(MigrateError::Network(
                            "invalid TLS 1.3 cookie length".to_owned(),
                        ));
                    }
                    cookie = Some(ext_val[2..].to_vec());
                }
                // key_share
                0x0033 => {
                    if is_hrr {
                        if ext_val.len() != 2 {
                            return Err(MigrateError::Network(
                                "malformed HRR key_share extension".to_owned(),
                            ));
                        }
                        key_share_group = Some(u16::from_be_bytes([ext_val[0], ext_val[1]]));
                    } else {
                        if ext_val.len() < 4 {
                            return Err(MigrateError::Network(
                                "malformed ServerHello key_share extension".to_owned(),
                            ));
                        }
                        let grp = u16::from_be_bytes([ext_val[0], ext_val[1]]);
                        let klen = usize::from(u16::from_be_bytes([ext_val[2], ext_val[3]]));
                        if 4 + klen != ext_val.len() {
                            return Err(MigrateError::Network(
                                "ServerHello key_share length mismatch".to_owned(),
                            ));
                        }
                        key_share_group = Some(grp);
                        key_share_data = ext_val[4..].to_vec();
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedServerHello {
        legacy_version,
        negotiated_version,
        has_supported_versions_ext,
        is_hello_retry_request: is_hrr,
        session_id_echo,
        cipher_suite,
        compression_method,
        key_share_group,
        key_share_data,
        cookie,
        extension_types,
    })
}

/// Parses a TLS 1.3 `Certificate` handshake message body (`request_context || certificate_list`).
pub fn parse_tls13_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let (&ctx_len, rest) = body
        .split_first()
        .ok_or_else(|| MigrateError::Network("empty TLS 1.3 Certificate message".to_owned()))?;
    let ctx_len = usize::from(ctx_len);
    if rest.len() < ctx_len + 3 {
        return Err(MigrateError::Network(
            "truncated TLS 1.3 Certificate header".to_owned(),
        ));
    }
    let list_slice = &rest[ctx_len..];
    let list_len = read_u24(&list_slice[..3]);
    if 3 + list_len > list_slice.len() {
        return Err(MigrateError::Network(
            "truncated TLS 1.3 certificate_list".to_owned(),
        ));
    }
    let mut pos = 3usize;
    let end = 3 + list_len;
    let mut certs = Vec::new();
    while pos < end {
        if pos + 3 > end {
            return Err(MigrateError::Network(
                "truncated TLS 1.3 CertificateEntry length".to_owned(),
            ));
        }
        let cert_len = read_u24(&list_slice[pos..pos + 3]);
        pos += 3;
        if pos + cert_len + 2 > end {
            return Err(MigrateError::Network(
                "truncated TLS 1.3 CertificateEntry data".to_owned(),
            ));
        }
        certs.push(list_slice[pos..pos + cert_len].to_vec());
        pos += cert_len;
        let ext_len = usize::from(u16::from_be_bytes([list_slice[pos], list_slice[pos + 1]]));
        pos += 2;
        if pos + ext_len > end {
            return Err(MigrateError::Network(
                "truncated TLS 1.3 CertificateEntry extensions".to_owned(),
            ));
        }
        pos += ext_len;
    }
    Ok(certs)
}

/// Parses a TLS 1.2 `Certificate` handshake message body (`certificate_list`).
pub fn parse_tls12_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    if body.len() < 3 {
        return Err(MigrateError::Network(
            "truncated TLS 1.2 Certificate message".to_owned(),
        ));
    }
    let list_len = read_u24(&body[..3]);
    if 3 + list_len > body.len() {
        return Err(MigrateError::Network(
            "truncated TLS 1.2 certificate_list".to_owned(),
        ));
    }
    let mut pos = 3usize;
    let end = 3 + list_len;
    let mut certs = Vec::new();
    while pos < end {
        if pos + 3 > end {
            return Err(MigrateError::Network(
                "truncated TLS 1.2 cert entry length".to_owned(),
            ));
        }
        let cert_len = read_u24(&body[pos..pos + 3]);
        pos += 3;
        if pos + cert_len > end {
            return Err(MigrateError::Network(
                "truncated TLS 1.2 cert entry data".to_owned(),
            ));
        }
        certs.push(body[pos..pos + cert_len].to_vec());
        pos += cert_len;
    }
    Ok(certs)
}

/// Reads a big-endian 24-bit unsigned integer.
pub fn read_u24(b: &[u8]) -> usize {
    (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
}

/// Extracts complete handshake messages `(msg_type, raw_message_bytes)` from a reassembly buffer.
pub fn drain_handshake_messages(buf: &mut Vec<u8>) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        if buf.len() < 4 {
            break;
        }
        let body_len = read_u24(&buf[1..4]);
        let total = 4usize.saturating_add(body_len);
        if buf.len() < total {
            break;
        }
        let msg_type = buf[0];
        let raw: Vec<u8> = buf.drain(..total).collect();
        out.push((msg_type, raw));
    }
    out
}
