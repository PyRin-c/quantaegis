//! End-to-end integration and regression tests for `quantaegis-migrate` (Phases 1, 2, and 3).
//!
//! Covers every security and correctness boundary: strict X.509 path linking, rollover roots,
//! flattened/mixed private keys, IANA SSRF guard, real TLS 1.3 `X25519MLKEM768` + fragmented
//! encrypted `Certificate` flight + HRR cookie echo, TLS 1.2 validation, static scan accuracy,
//! SARIF/CBOM provenance, `rehearse` strict stdin parsing, and `migrate` atomic no-clobber reseal.

#![forbid(unsafe_code)]
#![allow(clippy::cast_possible_truncation, clippy::similar_names)]

use aes_gcm::{Aes128Gcm, KeyInit, aead::AeadInOut};
use quantaegis_core::{CryptoRng, Kem};
use quantaegis_migrate::probe::hkdf::{Tls13CipherSuite, derive_server_handshake_keys};
use quantaegis_migrate::probe::wire::{
    HELLO_RETRY_REQUEST_RANDOM, content_type, drain_handshake_messages, handshake_type,
    named_group, read_record, wrap_handshake, write_record,
};
use quantaegis_ml_kem::ml_kem_768::{EncapsulationKey as MlKem768Ek, MlKem768};
use quantaegis_sdk::{AeadAlgorithm, AgileKeyPair, Envelope, KemAlgorithm, SecurityPolicy};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

type TestResult = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_quantaegis-migrate"))
}

struct TestRng;
impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> quantaegis_core::Result<()> {
        getrandom::fill(dest).map_err(|_| quantaegis_core::Error::RngFailure)
    }
}

fn accept_with_timeout(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<TcpStream, std::io::Error> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "mock listener accept timed out",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

fn unique_temp_dir(label: &str) -> Result<PathBuf, std::io::Error> {
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    let mut hex = String::with_capacity(16);
    for b in rnd {
        let _ = write!(hex, "{b:02x}");
    }
    let dir = std::env::temp_dir().join(format!("quantaegis-migrate-it-{label}-{hex}"));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

mod der {
    use std::fmt::Write as _;

    pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }
    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        tlv(0x30, &b)
    }
    pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        tlv(0x31, &b)
    }
    pub fn oid(arcs: &[u32]) -> Vec<u8> {
        let mut b = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &a in &arcs[2..] {
            let mut v = a;
            let mut tmp = vec![(v & 0x7F) as u8];
            v >>= 7;
            while v > 0 {
                tmp.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            b.extend_from_slice(&tmp);
        }
        tlv(0x06, &b)
    }
    pub fn bits(d: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8];
        b.extend_from_slice(d);
        tlv(0x03, &b)
    }
    pub fn oct(d: &[u8]) -> Vec<u8> {
        tlv(0x04, d)
    }
    pub fn int_u64(v: u64) -> Vec<u8> {
        let bs = v.to_be_bytes();
        let i = bs.iter().position(|&b| b != 0).unwrap_or(7);
        let mut body = Vec::new();
        if (bs[i] & 0x80) != 0 {
            body.push(0);
        }
        body.extend_from_slice(&bs[i..]);
        tlv(0x02, &body)
    }
    pub fn spki_p256() -> Vec<u8> {
        let mut pt = vec![0x04u8];
        pt.extend_from_slice(&[0x11u8; 64]);
        seq(&[
            seq(&[
                oid(&[1, 2, 840, 10045, 2, 1]),
                oid(&[1, 2, 840, 10045, 3, 1, 7]),
            ]),
            bits(&pt),
        ])
    }
    pub fn spki_p384() -> Vec<u8> {
        let mut pt = vec![0x04u8];
        pt.extend_from_slice(&[0x22u8; 96]);
        seq(&[
            seq(&[oid(&[1, 2, 840, 10045, 2, 1]), oid(&[1, 3, 132, 0, 34])]),
            bits(&pt),
        ])
    }
    pub fn make_cert(
        subject: &str,
        issuer: &str,
        spki: Vec<u8>,
        is_ca: bool,
        ski: Option<&[u8]>,
        aki: Option<&[u8]>,
    ) -> Vec<u8> {
        let dn = |cn: &str| seq(&[set(&[seq(&[oid(&[2, 5, 4, 3]), tlv(0x0C, cn.as_bytes())])])]);
        let sig_alg = seq(&[oid(&[1, 2, 840, 10045, 4, 3, 3])]);
        let bc = if is_ca {
            seq(&[tlv(0x01, &[0xFF])])
        } else {
            seq(&[])
        };
        let mut exts = vec![seq(&[oid(&[2, 5, 29, 19]), tlv(0x01, &[0xFF]), oct(&bc)])];
        if let Some(s) = ski {
            exts.push(seq(&[oid(&[2, 5, 29, 14]), oct(&oct(s))]));
        }
        if let Some(a) = aki {
            exts.push(seq(&[oid(&[2, 5, 29, 35]), oct(&seq(&[tlv(0x80, a)]))]));
        }
        let tbs = seq(&[
            tlv(0xA0, &int_u64(2)),
            int_u64(101),
            sig_alg.clone(),
            dn(issuer),
            seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"280101000000Z")]),
            dn(subject),
            spki,
            tlv(0xA3, &seq(&exts)),
        ]);
        seq(&[tbs, sig_alg, bits(&[0x07u8; 32])])
    }
    pub fn to_pem(label: &str, der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            b64.push(TABLE[(b0 >> 2) as usize] as char);
            b64.push(TABLE[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                b64.push(TABLE[(((b1 & 0xF) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                b64.push('=');
            }
            if chunk.len() > 2 {
                b64.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                b64.push('=');
            }
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or(""));
            out.push('\n');
        }
        let _ = writeln!(out, "-----END {label}-----");
        out
    }
}

#[test]
fn phase1_cert_check_chain_linking_rollover_and_private_key_rejection() -> TestResult {
    let dir = unique_temp_dir("cert-check")?;
    let leaf = der::make_cert(
        "app.example.com",
        "P384 Inter",
        der::spki_p384(),
        false,
        None,
        Some(&[1; 8]),
    );
    let inter_p384 = der::make_cert(
        "P384 Inter",
        "P256 Root",
        der::spki_p384(),
        true,
        Some(&[1; 8]),
        Some(&[2; 8]),
    );
    let root_p256 = der::make_cert(
        "P256 Root",
        "P256 Root",
        der::spki_p256(),
        true,
        Some(&[2; 8]),
        None,
    );
    let unrelated_p384 = der::make_cert(
        "Unrelated P384",
        "Unrelated P384",
        der::spki_p384(),
        true,
        Some(&[9; 8]),
        None,
    );

    let chain_path = dir.join("chain.pem");
    let disconnected_path = dir.join("disconnected chain.pem");
    let root_path = dir.join("roots.pem");
    let flat_priv = dir.join("flat-secret.pem");

    fs::write(
        &chain_path,
        format!(
            "{}{}",
            der::to_pem("CERTIFICATE", &leaf),
            der::to_pem("CERTIFICATE", &inter_p384)
        ),
    )?;
    fs::write(
        &disconnected_path,
        format!(
            "{}{}",
            der::to_pem("CERTIFICATE", &leaf),
            der::to_pem("CERTIFICATE", &unrelated_p384)
        ),
    )?;
    fs::write(&root_path, der::to_pem("CERTIFICATE", &root_p256))?;
    fs::write(
        &flat_priv,
        "-----BEGIN PRIVATE KEY-----FLAT_SECRET_DO_NOT_LEAK-----END PRIVATE KEY-----\n",
    )?;

    // 1. Disconnected unrelated P-384 root MUST stay UNKNOWN (exit 2), NEVER PASS!
    let o_disc = Command::new(bin())
        .args(["cert-check", "--format", "sarif"])
        .arg(&disconnected_path)
        .output()?;
    assert_eq!(o_disc.status.code(), Some(2));
    let s_disc = String::from_utf8_lossy(&o_disc.stdout);
    assert!(s_disc.contains("UNLINKED_EXTRA_CERTIFICATES"));
    assert!(s_disc.contains("INCOMPLETE_CHAIN_ROOT_UNRESOLVED"));
    assert!(s_disc.contains("disconnected%20chain.pem"));

    // 2. With --root-store: catches off-wire P-256 Root CA -> exit 1 (FAIL) + CBOM has nist/P-256
    let o_cbom = Command::new(bin())
        .args(["cert-check", "--format", "cbom", "--root-store"])
        .arg(&root_path)
        .arg(&chain_path)
        .output()?;
    assert_eq!(o_cbom.status.code(), Some(1));
    let s_cbom = String::from_utf8_lossy(&o_cbom.stdout);
    assert!(s_cbom.contains("\"bomFormat\": \"CycloneDX\""));
    assert!(s_cbom.contains("\"ellipticCurve\": \"nist/P-256\""));
    assert!(s_cbom.contains("\"certificateFileExtension\": \"der\""));

    // 3. Flattened 1-line private key rejected (exit 3) without echoing body
    let o_priv = Command::new(bin())
        .arg("cert-check")
        .arg(&flat_priv)
        .output()?;
    assert_eq!(o_priv.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&o_priv.stdout).contains("FLAT_SECRET_DO_NOT_LEAK"));
    assert!(!String::from_utf8_lossy(&o_priv.stderr).contains("FLAT_SECRET_DO_NOT_LEAK"));

    let _ = fs::remove_dir_all(&dir);

    // Separate SSH file: valid ssh-ed25519 followed by bare incomplete `ssh-ed25519` MUST exit 2 (UNKNOWN)
    let ssh_dir = unique_temp_dir("ssh-bare")?;
    let mut ed_blob = Vec::new();
    ed_blob.extend_from_slice(&(11u32).to_be_bytes());
    ed_blob.extend_from_slice(b"ssh-ed25519");
    ed_blob.extend_from_slice(&(32u32).to_be_bytes());
    ed_blob.extend_from_slice(&[0x5Au8; 32]);
    let ed_pem = der::to_pem("X", &ed_blob);
    let ed_b64: String = ed_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    fs::write(
        ssh_dir.join("authorized_keys"),
        format!("ssh-ed25519 {ed_b64} good@host\nssh-ed25519\n"),
    )?;
    let o_ssh = Command::new(bin())
        .args(["scan", "--format", "json"])
        .arg(&ssh_dir)
        .output()?;
    assert_eq!(o_ssh.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o_ssh.stdout).contains("SCAN_MALFORMED_SSH_KEY"));
    let _ = fs::remove_dir_all(&ssh_dir);
    Ok(())
}

#[test]
fn phase1_tls_probe_mock_tls13_x25519mlkem768_fragmented_cert_and_sarif() -> TestResult {
    let leaf = der::make_cert(
        "pqc-mock.local",
        "P256 Inter",
        der::spki_p384(),
        false,
        None,
        Some(&[5; 8]),
    );
    let inter_p256 = der::make_cert(
        "P256 Inter",
        "P384 Root",
        der::spki_p256(),
        true,
        Some(&[5; 8]),
        Some(&[6; 8]),
    );
    let root_p384 = der::make_cert(
        "P384 Root",
        "P384 Root",
        der::spki_p384(),
        true,
        Some(&[6; 8]),
        None,
    );
    let server_certs = vec![leaf, inter_p256, root_p384];

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = thread::spawn(move || -> TestResult {
        for _ in 0..4 {
            let mut stream = accept_with_timeout(&listener, Duration::from_secs(5))?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut budget = 64 * 1024;
            let rec = read_record(&mut stream, &mut budget)?;
            let mut hs_buf = rec.payload;
            let msgs = drain_handshake_messages(&mut hs_buf);
            let Some((handshake_type::CLIENT_HELLO, ch_raw)) = msgs.into_iter().next() else {
                continue;
            };
            let cli_sid = extract_client_session_id(&ch_raw[4..]).unwrap_or_default();

            if let Some(client_hybrid_share) =
                extract_client_key_share(&ch_raw[4..], named_group::X25519_MLKEM768)
                && client_hybrid_share.len() == 1184 + 32
            {
                let ek = MlKem768Ek::from_bytes(&client_hybrid_share[..1184])?;
                let mut rng = TestRng;
                let (ct, mlkem_ss) = MlKem768::encaps(&ek, &mut rng)?;

                let mut srv_x_seed = [0u8; 32];
                let _ = getrandom::fill(&mut srv_x_seed);
                let srv_x_sec = X25519Secret::from(srv_x_seed);
                let srv_x_pub = X25519Public::from(&srv_x_sec);
                let mut cli_x_bytes = [0u8; 32];
                cli_x_bytes.copy_from_slice(&client_hybrid_share[1184..1216]);
                let x_ss = srv_x_sec.diffie_hellman(&X25519Public::from(cli_x_bytes));

                let mut server_share = Vec::with_capacity(1088 + 32);
                server_share.extend_from_slice(ct.as_bytes());
                server_share.extend_from_slice(srv_x_pub.as_bytes());

                let mut shared_secret = Vec::with_capacity(64);
                shared_secret.extend_from_slice(mlkem_ss.expose_secret());
                shared_secret.extend_from_slice(x_ss.as_bytes());

                let sh_raw = build_mock_server_hello(
                    false,
                    &cli_sid,
                    0x1301,
                    Some(named_group::X25519_MLKEM768),
                    &server_share,
                    None,
                );
                write_record(&mut stream, content_type::HANDSHAKE, 0x0303, &sh_raw)?;

                let suite = Tls13CipherSuite::Aes128GcmSha256;
                let th = suite.hash().digest_slices(&[&ch_raw, &sh_raw]);
                let keys = derive_server_handshake_keys(suite, &shared_secret, &th)?;

                // Fragment EncryptedExtensions + Certificate across TWO encrypted records (seq=0 and seq=1)!
                let ee = wrap_handshake(handshake_type::ENCRYPTED_EXTENSIONS, &[0, 0])?;
                let cert_msg = build_tls13_cert_msg(&server_certs);
                let mut full_hs = Vec::new();
                full_hs.extend_from_slice(&ee);
                full_hs.extend_from_slice(&cert_msg);
                let split = full_hs.len() / 2;

                let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| "aes key error")?;
                for (seq, chunk) in [(&full_hs[..split]), (&full_hs[split..])]
                    .iter()
                    .enumerate()
                {
                    let mut inner = chunk.to_vec();
                    inner.push(content_type::HANDSHAKE);
                    let ct_len = inner.len() + 16;
                    let aad = [
                        content_type::APPLICATION_DATA,
                        0x03,
                        0x03,
                        ((ct_len >> 8) & 0xFF) as u8,
                        (ct_len & 0xFF) as u8,
                    ];
                    let mut nonce = *keys.iv;
                    let sb = (seq as u64).to_be_bytes();
                    for i in 0..8 {
                        nonce[4 + i] ^= sb[i];
                    }
                    cipher
                        .encrypt_in_place((&nonce).into(), &aad, &mut inner)
                        .map_err(|_| "encrypt error")?;
                    write_record(&mut stream, content_type::APPLICATION_DATA, 0x0303, &inner)?;
                }
            } else if ch_raw
                .windows(2)
                .any(|w| w == named_group::SECP256R1_MLKEM768.to_be_bytes())
            {
                let hrr = build_mock_server_hello(
                    true,
                    &cli_sid,
                    0x1301,
                    Some(named_group::SECP256R1_MLKEM768),
                    &[],
                    None,
                );
                write_record(&mut stream, content_type::HANDSHAKE, 0x0303, &hrr)?;
            } else {
                write_record(&mut stream, content_type::ALERT, 0x0303, &[2, 40])?;
            }
        }
        Ok(())
    });

    let out = Command::new(bin())
        .args(["tls-probe", "--format", "json", "--timeout-ms", "5000"])
        .arg(format!("127.0.0.1:{}", addr.port()))
        .output()?;
    let srv_res = handle.join().map_err(|_| "server thread panicked")?;
    srv_res?;

    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("\"negotiated_tls_version\": \"TLS 1.3\""));
    assert!(s.contains("\"negotiated_key_exchange\": \"X25519MLKEM768\""));
    assert!(s.contains("\"pqc_kex_negotiated\": true"));
    assert!(s.contains("\"evidence\": \"hello_retry_request_advertised\""));
    assert!(s.contains("CHROME_2027_CA_P256"));
    Ok(())
}

#[test]
fn phase1_tls_probe_hrr_with_cookie_and_tls12_rejects_missing_server_hello() -> TestResult {
    // 1. Mock TLS 1.3 server requiring RFC 8446 cookie-only HRR (omitting key_share since CH1
    //    already provided X25519MLKEM768), then decrypting the encrypted Certificate flight!
    let dir = unique_temp_dir("hrr-cookie")?;
    let root_p384 = der::make_cert(
        "HRR P384 Root",
        "HRR P384 Root",
        der::spki_p384(),
        true,
        Some(&[7; 8]),
        None,
    );
    let root_pem_path = dir.join("hrr-root.pem");
    fs::write(&root_pem_path, der::to_pem("CERTIFICATE", &root_p384))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = thread::spawn(move || -> TestResult {
        // Primary connection: cookie-only HRR -> CH2 with cookie -> SH2 -> encrypted Certificate
        let mut stream = accept_with_timeout(&listener, Duration::from_secs(5))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut budget = 64 * 1024;
        let rec1 = read_record(&mut stream, &mut budget)?;
        let mut buf1 = rec1.payload;
        let (_, ch1_raw) = drain_handshake_messages(&mut buf1)
            .into_iter()
            .next()
            .ok_or("missing ch1")?;
        let sid = extract_client_session_id(&ch1_raw[4..]).ok_or("missing sid")?;
        let cookie = b"hrr-cookie-token-1234";

        // RFC 8446 §4.1.4/§4.2.8 compliant cookie-only HRR omits key_share.
        let hrr_raw = build_mock_server_hello(true, &sid, 0x1301, None, &[], Some(cookie));
        write_record(&mut stream, content_type::HANDSHAKE, 0x0303, &hrr_raw)?;

        // Read ClientHello2 and assert cookie was echoed!
        let rec2 = read_record(&mut stream, &mut budget)?;
        let mut buf2 = rec2.payload;
        let (_, ch2_raw) = drain_handshake_messages(&mut buf2)
            .into_iter()
            .next()
            .ok_or("missing ch2")?;
        if !ch2_raw.windows(cookie.len()).any(|w| w == cookie) {
            return Err("CH2 did not echo HRR cookie".into());
        }

        let client_share = extract_client_key_share(&ch2_raw[4..], named_group::X25519_MLKEM768)
            .ok_or("missing ch2 hybrid share")?;
        let ek = MlKem768Ek::from_bytes(&client_share[..1184])?;
        let mut rng = TestRng;
        let (ct, mlkem_ss) = MlKem768::encaps(&ek, &mut rng)?;
        let mut srv_x_seed = [0u8; 32];
        let _ = getrandom::fill(&mut srv_x_seed);
        let srv_x_sec = X25519Secret::from(srv_x_seed);
        let srv_x_pub = X25519Public::from(&srv_x_sec);
        let mut cli_x_bytes = [0u8; 32];
        cli_x_bytes.copy_from_slice(&client_share[1184..1216]);
        let x_ss = srv_x_sec.diffie_hellman(&X25519Public::from(cli_x_bytes));

        let mut server_share = Vec::with_capacity(1120);
        server_share.extend_from_slice(ct.as_bytes());
        server_share.extend_from_slice(srv_x_pub.as_bytes());
        let mut shared_secret = Vec::with_capacity(64);
        shared_secret.extend_from_slice(mlkem_ss.expose_secret());
        shared_secret.extend_from_slice(x_ss.as_bytes());

        let sh2_raw = build_mock_server_hello(
            false,
            &sid,
            0x1301,
            Some(named_group::X25519_MLKEM768),
            &server_share,
            None,
        );
        write_record(&mut stream, content_type::HANDSHAKE, 0x0303, &sh2_raw)?;

        let suite = Tls13CipherSuite::Aes128GcmSha256;
        let ch1_hash = suite.hash().digest(&ch1_raw);
        let msg_hash_hdr = wrap_handshake(handshake_type::MESSAGE_HASH, &ch1_hash)?;
        let th = suite
            .hash()
            .digest_slices(&[&msg_hash_hdr, &hrr_raw, &ch2_raw, &sh2_raw]);
        let keys = derive_server_handshake_keys(suite, &shared_secret, &th)?;

        let mut inner = build_tls13_cert_msg(&[root_p384]);
        inner.push(content_type::HANDSHAKE);
        let ct_len = inner.len() + 16;
        let aad = [
            content_type::APPLICATION_DATA,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xFF) as u8,
            (ct_len & 0xFF) as u8,
        ];
        let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| "aes key")?;
        let nonce: &[u8; 12] = &keys.iv;
        cipher
            .encrypt_in_place(nonce.into(), &aad, &mut inner)
            .map_err(|_| "encrypt")?;
        write_record(&mut stream, content_type::APPLICATION_DATA, 0x0303, &inner)?;

        // Secondary 3 PQC group HRR probes -> reply with clean handshake_failure alert
        for _ in 0..3 {
            let mut s = accept_with_timeout(&listener, Duration::from_secs(5))?;
            let mut b = 32 * 1024;
            let _ = read_record(&mut s, &mut b)?;
            write_record(&mut s, content_type::ALERT, 0x0303, &[2, 40])?;
        }
        Ok(())
    });

    // Full probe (NOT --pqc-only): proves HRR transcript hash + encrypted Certificate decryption!
    let out = Command::new(bin())
        .args([
            "tls-probe",
            "--format",
            "json",
            "--timeout-ms",
            "5000",
            "--root-store",
        ])
        .arg(&root_pem_path)
        .arg(format!("127.0.0.1:{}", addr.port()))
        .output()?;
    handle.join().map_err(|_| "hrr server thread panicked")??;
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("\"evidence\": \"negotiated_after_hrr\""));
    assert!(s.contains("\"pqc_kex_negotiated\": true"));
    assert!(s.contains("CN=HRR P384 Root"));
    let _ = fs::remove_dir_all(&dir);

    // 2. Mock TLS 1.2 server sending Certificate WITHOUT ServerHello -> MUST fail as UNKNOWN (exit 2)
    let bad_listener = TcpListener::bind("127.0.0.1:0")?;
    let bad_addr = bad_listener.local_addr()?;
    let cert_for_bad = der::make_cert(
        "bad12.local",
        "bad12.local",
        der::spki_p384(),
        true,
        None,
        None,
    );
    let h2 = thread::spawn(move || -> TestResult {
        // Conn 1: alert protocol_version (70) to trigger TLS 1.2 fallback
        let mut s1 = accept_with_timeout(&bad_listener, Duration::from_secs(5))?;
        let mut b = 32 * 1024;
        let _ = read_record(&mut s1, &mut b);
        write_record(&mut s1, content_type::ALERT, 0x0303, &[2, 70])?;
        // Conn 2: send Certificate directly WITHOUT ServerHello!
        let mut s2 = accept_with_timeout(&bad_listener, Duration::from_secs(5))?;
        let _ = read_record(&mut s2, &mut b);
        let len = cert_for_bad.len();
        let mut body = vec![
            0,
            0,
            0,
            ((len >> 16) & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ];
        body.extend_from_slice(&cert_for_bad);
        let ll = body.len() - 3;
        body[0] = ((ll >> 16) & 0xFF) as u8;
        body[1] = ((ll >> 8) & 0xFF) as u8;
        body[2] = (ll & 0xFF) as u8;
        let msg = wrap_handshake(handshake_type::CERTIFICATE, &body)?;
        write_record(&mut s2, content_type::HANDSHAKE, 0x0303, &msg)?;
        Ok(())
    });
    let o_bad = Command::new(bin())
        .args(["tls-probe", "--format", "sarif", "--timeout-ms", "5000"])
        .arg(format!("127.0.0.1:{}", bad_addr.port()))
        .output()?;
    h2.join().map_err(|_| "h2 panicked")??;
    assert_eq!(o_bad.status.code(), Some(2));
    let s_bad = String::from_utf8_lossy(&o_bad.stdout);
    assert!(s_bad.contains("Certificate before ServerHello"));
    // SARIF for endpoint must NEVER turn port into startLine!
    assert!(!s_bad.contains("\"startLine\""));
    Ok(())
}

#[test]
fn phase1_tls_probe_rejects_unoffered_secondary_hrr_suite_and_enforces_single_deadline()
-> TestResult {
    // 1. Secondary HRR returning unoffered cipher suite 0xFFFF MUST NOT set pqc_kex_supported=true
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let h_bad_hrr = thread::spawn(move || -> TestResult {
        // Conn 1: Primary selects classical X25519
        let mut s1 = accept_with_timeout(&listener, Duration::from_secs(5))?;
        let mut b = 64 * 1024;
        let rec1 = read_record(&mut s1, &mut b)?;
        let mut hs1 = rec1.payload;
        let (_, ch1) = drain_handshake_messages(&mut hs1)
            .into_iter()
            .next()
            .ok_or("missing ch1")?;
        let sid = extract_client_session_id(&ch1[4..]).ok_or("missing sid")?;
        let mut srv_x_seed = [0u8; 32];
        let _ = getrandom::fill(&mut srv_x_seed);
        let srv_x_pub = X25519Public::from(&X25519Secret::from(srv_x_seed));
        let sh1 = build_mock_server_hello(
            false,
            &sid,
            0x1301,
            Some(named_group::X25519),
            srv_x_pub.as_bytes(),
            None,
        );
        write_record(&mut s1, content_type::HANDSHAKE, 0x0303, &sh1)?;

        // Conn 2..4: Secondary HRR probes reply with INVALID unoffered suite 0xFFFF!
        for _ in 0..3 {
            let mut s = accept_with_timeout(&listener, Duration::from_secs(5))?;
            let rec = read_record(&mut s, &mut b)?;
            let mut hs = rec.payload;
            let (_, ch) = drain_handshake_messages(&mut hs)
                .into_iter()
                .next()
                .ok_or("missing sec ch")?;
            let sec_sid = extract_client_session_id(&ch[4..]).ok_or("missing sec sid")?;
            let bad_hrr = build_mock_server_hello(
                true,
                &sec_sid,
                0xFFFF,
                Some(named_group::SECP256R1_MLKEM768),
                &[],
                None,
            );
            write_record(&mut s, content_type::HANDSHAKE, 0x0303, &bad_hrr)?;
        }
        Ok(())
    });

    let out = Command::new(bin())
        .args([
            "tls-probe",
            "--pqc-only",
            "--format",
            "json",
            "--timeout-ms",
            "5000",
        ])
        .arg(format!("127.0.0.1:{}", addr.port()))
        .output()?;
    h_bad_hrr.join().map_err(|_| "bad_hrr panicked")??;
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("\"pqc_kex_supported\": false"));
    assert!(s.contains("\"evidence\": \"error\""));

    // 2. Slow fragmented server (1 byte every 35 ms) must hit single 150 ms deadline promptly
    let slow_listener = TcpListener::bind("127.0.0.1:0")?;
    let slow_addr = slow_listener.local_addr()?;
    let h_slow = thread::spawn(move || -> TestResult {
        let mut stream = accept_with_timeout(&slow_listener, Duration::from_secs(5))?;
        let mut b = 64 * 1024;
        let _ = read_record(&mut stream, &mut b);
        for _ in 0..20 {
            if stream.write_all(&[content_type::HANDSHAKE]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(35));
        }
        Ok(())
    });

    let started = Instant::now();
    let o_slow = Command::new(bin())
        .args(["tls-probe", "--pqc-only", "--timeout-ms", "150"])
        .arg(format!("127.0.0.1:{}", slow_addr.port()))
        .output()?;
    let elapsed = started.elapsed();
    h_slow.join().map_err(|_| "slow thread panicked")??;
    assert_eq!(o_slow.status.code(), Some(2));
    assert!(
        elapsed < Duration::from_millis(650),
        "fragmented read bypassed single deadline: took {elapsed:?}"
    );

    // 3. Primary HRR selecting unoffered version 0x0305 MUST fail as UNKNOWN (never fallback to TLS 1.2)
    let v0305_listener = TcpListener::bind("127.0.0.1:0")?;
    let v0305_addr = v0305_listener.local_addr()?;
    let h_v0305 = thread::spawn(move || -> TestResult {
        let mut s = accept_with_timeout(&v0305_listener, Duration::from_secs(5))?;
        let mut b = 64 * 1024;
        let rec = read_record(&mut s, &mut b)?;
        let mut hs = rec.payload;
        let (_, ch) = drain_handshake_messages(&mut hs)
            .into_iter()
            .next()
            .ok_or("missing ch")?;
        let sid = extract_client_session_id(&ch[4..]).ok_or("missing sid")?;
        let mut bad_hrr = build_mock_server_hello(
            true,
            &sid,
            0x1301,
            Some(named_group::SECP256R1_MLKEM768),
            &[],
            None,
        );
        // Patch supported_versions 0x0304 -> unoffered 0x0305
        if let Some(pos) = bad_hrr
            .windows(4)
            .position(|w| w == [0x00, 0x2B, 0x00, 0x02])
        {
            bad_hrr[pos + 4] = 0x03;
            bad_hrr[pos + 5] = 0x05;
        }
        write_record(&mut s, content_type::HANDSHAKE, 0x0303, &bad_hrr)?;
        Ok(())
    });
    let o_v0305 = Command::new(bin())
        .args(["tls-probe", "--format", "json", "--timeout-ms", "5000"])
        .arg(format!("127.0.0.1:{}", v0305_addr.port()))
        .output()?;
    h_v0305.join().map_err(|_| "v0305 thread panicked")??;
    assert_eq!(o_v0305.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o_v0305.stdout).contains("illegal TLS ServerHello/HRR"));

    // 4. Secondary HRR containing unsolicited ALPN (0x0010) MUST NOT report pqc_kex_supported=true
    let alpn_listener = TcpListener::bind("127.0.0.1:0")?;
    let alpn_addr = alpn_listener.local_addr()?;
    let h_alpn = thread::spawn(move || -> TestResult {
        let mut s1 = accept_with_timeout(&alpn_listener, Duration::from_secs(5))?;
        let mut b = 64 * 1024;
        let rec1 = read_record(&mut s1, &mut b)?;
        let mut hs1 = rec1.payload;
        let (_, ch1) = drain_handshake_messages(&mut hs1)
            .into_iter()
            .next()
            .ok_or("missing ch1")?;
        let sid = extract_client_session_id(&ch1[4..]).ok_or("missing sid")?;
        let mut srv_x_seed = [0u8; 32];
        let _ = getrandom::fill(&mut srv_x_seed);
        let srv_x_pub = X25519Public::from(&X25519Secret::from(srv_x_seed));
        let sh1 = build_mock_server_hello(
            false,
            &sid,
            0x1301,
            Some(named_group::X25519),
            srv_x_pub.as_bytes(),
            None,
        );
        write_record(&mut s1, content_type::HANDSHAKE, 0x0303, &sh1)?;

        for _ in 0..3 {
            let mut s = accept_with_timeout(&alpn_listener, Duration::from_secs(5))?;
            let rec = read_record(&mut s, &mut b)?;
            let mut hs = rec.payload;
            let (_, ch) = drain_handshake_messages(&mut hs)
                .into_iter()
                .next()
                .ok_or("missing sec ch")?;
            let sec_sid = extract_client_session_id(&ch[4..]).ok_or("missing sec sid")?;
            let bad_hrr = build_mock_server_hello_with_extra_ext(
                true,
                &sec_sid,
                0x1301,
                Some(named_group::SECP256R1_MLKEM768),
                &[],
                None,
                Some((0x0010, &[0x00, 0x03, 0x02, b'h', b'2'])),
            );
            write_record(&mut s, content_type::HANDSHAKE, 0x0303, &bad_hrr)?;
        }
        Ok(())
    });
    let o_alpn = Command::new(bin())
        .args([
            "tls-probe",
            "--pqc-only",
            "--format",
            "json",
            "--timeout-ms",
            "5000",
        ])
        .arg(format!("127.0.0.1:{}", alpn_addr.port()))
        .output()?;
    h_alpn.join().map_err(|_| "alpn thread panicked")??;
    assert_eq!(o_alpn.status.code(), Some(2));
    let s_alpn = String::from_utf8_lossy(&o_alpn.stdout);
    assert!(s_alpn.contains("\"pqc_kex_supported\": false"));
    assert!(s_alpn.contains("\"evidence\": \"error\""));

    // 5. TLS 1.2 fallback receiving an illegal HRR with supported_versions=0x0303 + valid pinned cert
    //    MUST fail as UNKNOWN (exit 2), never PASS!
    let dir12 = unique_temp_dir("tls12-bad-hrr")?;
    let pinned_p384 = der::make_cert(
        "TLS12 P384 Root",
        "TLS12 P384 Root",
        der::spki_p384(),
        true,
        Some(&[0xD1; 8]),
        None,
    );
    let pinned_pem = dir12.join("pinned.pem");
    fs::write(&pinned_pem, der::to_pem("CERTIFICATE", &pinned_p384))?;
    let bad12_listener = TcpListener::bind("127.0.0.1:0")?;
    let bad12_addr = bad12_listener.local_addr()?;
    let h_bad12 = thread::spawn(move || -> TestResult {
        // Conn 1: alert protocol_version (70) -> triggers TLS 1.2 fallback
        let mut s1 = accept_with_timeout(&bad12_listener, Duration::from_secs(5))?;
        let mut b = 32 * 1024;
        let _ = read_record(&mut s1, &mut b)?;
        write_record(&mut s1, content_type::ALERT, 0x0303, &[2, 70])?;

        // Conn 2: TLS 1.2 fallback sends illegal HRR with supported_versions=0x0303 + Certificate
        let mut s2 = accept_with_timeout(&bad12_listener, Duration::from_secs(5))?;
        let _ = read_record(&mut s2, &mut b)?;
        let mut bad_sh = build_mock_server_hello(true, &[], 0xC02F, None, &[], None);
        if let Some(pos) = bad_sh
            .windows(4)
            .position(|w| w == [0x00, 0x2B, 0x00, 0x02])
        {
            bad_sh[pos + 4] = 0x03;
            bad_sh[pos + 5] = 0x03;
        }
        write_record(&mut s2, content_type::HANDSHAKE, 0x0303, &bad_sh)?;
        let len = pinned_p384.len();
        let mut body = vec![
            0,
            0,
            0,
            ((len >> 16) & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            (len & 0xFF) as u8,
        ];
        body.extend_from_slice(&pinned_p384);
        let ll = body.len() - 3;
        body[0] = ((ll >> 16) & 0xFF) as u8;
        body[1] = ((ll >> 8) & 0xFF) as u8;
        body[2] = (ll & 0xFF) as u8;
        let cert_msg = wrap_handshake(handshake_type::CERTIFICATE, &body)?;
        write_record(&mut s2, content_type::HANDSHAKE, 0x0303, &cert_msg)?;
        Ok(())
    });
    let o_bad12 = Command::new(bin())
        .args([
            "tls-probe",
            "--format",
            "json",
            "--timeout-ms",
            "5000",
            "--root-store",
        ])
        .arg(&pinned_pem)
        .arg(format!("127.0.0.1:{}", bad12_addr.port()))
        .output()?;
    h_bad12.join().map_err(|_| "bad12 thread panicked")??;
    assert_eq!(o_bad12.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o_bad12.stdout).contains("invalid TLS 1.2 ServerHello"));
    let _ = fs::remove_dir_all(&dir12);
    Ok(())
}

#[test]
fn phase1_tls_probe_deny_private_ip_blocks_ipv4_and_ipv6_special_ranges() -> TestResult {
    for target in [
        "127.0.0.1:443",
        "100.64.0.1:443",
        "[::ffff:127.0.0.1]:443",
        "[fc00::1]:443",
        "[fe80::1]:443",
    ] {
        let out = Command::new(bin())
            .args(["tls-probe", "--deny-private-ip", "--format", "json", target])
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "target {target} must be blocked"
        );
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("refused non-public IP"), "target {target}: {s}");
    }
    Ok(())
}

#[test]
fn phase2_static_scan_hardening_flattened_mixed_malformed_and_tokens() -> TestResult {
    let dir = unique_temp_dir("scan-hardened")?;
    let root_p256 = der::make_cert(
        "Legacy P256 Root",
        "Legacy P256 Root",
        der::spki_p256(),
        true,
        None,
        None,
    );

    // 1. Mixed file: flattened private key + P-256 CA cert -> MUST catch BOTH without leaking secret!
    fs::write(
        dir.join("mixed.pem"),
        format!(
            "-----BEGIN PRIVATE KEY-----TOP_SECRET_INLINE_BLOB-----END PRIVATE KEY-----\n{}",
            der::to_pem("CERTIFICATE", &root_p256)
        ),
    )?;
    // 2. Extensionless id_rsa private key -> MUST be detected
    fs::write(
        dir.join("id_rsa"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_SSH_BODY\n-----END OPENSSH PRIVATE KEY-----\n",
    )?;
    // 3. Malformed ssh-rsa pub key + authorized_keys with quoted options -> MUST emit UNKNOWN
    fs::write(
        dir.join("broken.pub"),
        "ssh-rsa NOT_VALID_BASE64!!! user@host\n",
    )?;
    fs::write(
        dir.join("authorized_keys"),
        "command=\"echo hello world\",no-pty ssh-ed25519 AAAA_INVALID_ED25519 user@host\n",
    )?;
    // 4. Config: TLSv1 caught, buffer_size: 1024 NOT flagged
    fs::write(
        dir.join("nginx.conf"),
        "ssl_protocols TLSv1 TLSv1.2;\nbuffer_size: 1024;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
    )?;
    // 5. Requirements: pycryptodome MUST NOT trigger pycrypto warning
    fs::write(
        dir.join("requirements.txt"),
        "pycryptodome==3.21.0\nquantaegis==0.3.0\n",
    )?;

    let o_json = Command::new(bin())
        .args(["scan", "--format", "json"])
        .arg(&dir)
        .output()?;
    assert_eq!(o_json.status.code(), Some(1));
    let s = String::from_utf8_lossy(&o_json.stdout);
    assert!(s.contains("SCAN_PRIVATE_KEY_IN_REPO"));
    assert!(s.contains("CHROME_2027_CA_P256"));
    assert!(s.contains("SCAN_MALFORMED_SSH_KEY"));
    assert!(s.contains("SCAN_LEGACY_TLS_PROTOCOL"));
    assert!(!s.contains("TOP_SECRET_INLINE_BLOB"));
    assert!(!s.contains("SECRET_SSH_BODY"));
    assert!(!s.contains("SCAN_CONFIG_WEAK_RSA_1024"));
    assert!(!s.contains("SCAN_LEGACY_CRYPTO_DEPENDENCY"));

    // CBOM preserves certificate + protocol + algorithm asset types!
    let o_cbom = Command::new(bin())
        .args(["scan", "--format", "cbom"])
        .arg(&dir)
        .output()?;
    let cbom_s = String::from_utf8_lossy(&o_cbom.stdout);
    assert!(cbom_s.contains("\"assetType\": \"certificate\""));
    assert!(cbom_s.contains("\"assetType\": \"protocol\""));
    assert!(cbom_s.contains("\"assetType\": \"algorithm\""));

    let _ = fs::remove_dir_all(&dir);

    // Separate SSH file: valid ssh-ed25519 followed by bare incomplete `ssh-ed25519` MUST exit 2 (UNKNOWN)
    let ssh_dir = unique_temp_dir("ssh-bare")?;
    let mut ed_blob = Vec::new();
    ed_blob.extend_from_slice(&(11u32).to_be_bytes());
    ed_blob.extend_from_slice(b"ssh-ed25519");
    ed_blob.extend_from_slice(&(32u32).to_be_bytes());
    ed_blob.extend_from_slice(&[0x5Au8; 32]);
    let ed_pem = der::to_pem("X", &ed_blob);
    let ed_b64: String = ed_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    fs::write(
        ssh_dir.join("authorized_keys"),
        format!("ssh-ed25519 {ed_b64} good@host\nssh-ed25519\n"),
    )?;
    let o_ssh = Command::new(bin())
        .args(["scan", "--format", "json"])
        .arg(&ssh_dir)
        .output()?;
    assert_eq!(o_ssh.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o_ssh.stdout).contains("SCAN_MALFORMED_SSH_KEY"));
    let _ = fs::remove_dir_all(&ssh_dir);
    Ok(())
}

#[test]
fn phase3_rehearse_strict_stdin_and_migrate_atomic_reseal() -> TestResult {
    // 1. rehearse rejects blank lines in stdin (exit 3)
    let mut child = Command::new(bin())
        .args([
            "rehearse",
            "cryptrec_category3_plus",
            "hybrid_required",
            "qaen",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"\n")?;
    }
    let blank_out = child.wait_with_output()?;
    assert_eq!(blank_out.status.code(), Some(3));

    // 2. rehearse demo --usage
    let reh = Command::new(bin())
        .args([
            "rehearse",
            "cryptrec_category3_plus",
            "hybrid_required",
            "demo",
            "--usage",
        ])
        .output()?;
    assert_eq!(reh.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&reh.stdout).contains("\"schema\":\"quantaegis-usage-v1\""));

    // 3. migrate reseal atomic no-clobber round-trip
    let dir = unique_temp_dir("migrate-reseal")?;
    let lkp = AgileKeyPair::generate(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
    )?;
    let tkp = AgileKeyPair::generate(SecurityPolicy::HybridRequired, KemAlgorithm::XWing)?;
    let env_in = dir.join("legacy.qaen");
    let env_out = dir.join("migrated.qaen");
    let lsk_path = dir.join("legacy.qask");
    let tpk_path = dir.join("target.qapk");

    let env_bytes = Envelope::seal(
        SecurityPolicy::CryptrecCategory3Plus,
        &lkp.public,
        AeadAlgorithm::Aes256Gcm,
        b"secret-record-payload",
        b"rec-42",
    )?;
    fs::write(&env_in, &env_bytes)?;
    fs::write(&lsk_path, lkp.secret.expose_wire_bytes())?;
    fs::write(&tpk_path, tkp.public.to_wire_bytes())?;

    let res = Command::new(bin())
        .args(["migrate", "reseal", "--aad", "rec-42", "--input"])
        .arg(&env_in)
        .arg("--output")
        .arg(&env_out)
        .arg("--keyring")
        .arg(&lsk_path)
        .arg("--recipient")
        .arg(&tpk_path)
        .output()?;
    assert_eq!(res.status.code(), Some(0));

    let migrated_bytes = fs::read(&env_out)?;
    let pt = Envelope::open(
        SecurityPolicy::HybridRequired,
        &tkp.secret,
        &migrated_bytes,
        b"rec-42",
    )?;
    assert_eq!(pt.as_slice(), b"secret-record-payload");

    // No-clobber check (exit 3)
    let clobber = Command::new(bin())
        .args(["migrate", "reseal", "--aad", "rec-42", "--input"])
        .arg(&env_in)
        .arg("--output")
        .arg(&env_out)
        .arg("--keyring")
        .arg(&lsk_path)
        .arg("--recipient")
        .arg(&tpk_path)
        .output()?;
    assert_eq!(clobber.status.code(), Some(3));

    let _ = fs::remove_dir_all(&dir);

    // Separate SSH file: valid ssh-ed25519 followed by bare incomplete `ssh-ed25519` MUST exit 2 (UNKNOWN)
    let ssh_dir = unique_temp_dir("ssh-bare")?;
    let mut ed_blob = Vec::new();
    ed_blob.extend_from_slice(&(11u32).to_be_bytes());
    ed_blob.extend_from_slice(b"ssh-ed25519");
    ed_blob.extend_from_slice(&(32u32).to_be_bytes());
    ed_blob.extend_from_slice(&[0x5Au8; 32]);
    let ed_pem = der::to_pem("X", &ed_blob);
    let ed_b64: String = ed_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    fs::write(
        ssh_dir.join("authorized_keys"),
        format!("ssh-ed25519 {ed_b64} good@host\nssh-ed25519\n"),
    )?;
    let o_ssh = Command::new(bin())
        .args(["scan", "--format", "json"])
        .arg(&ssh_dir)
        .output()?;
    assert_eq!(o_ssh.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o_ssh.stdout).contains("SCAN_MALFORMED_SSH_KEY"));
    let _ = fs::remove_dir_all(&ssh_dir);
    Ok(())
}

fn extract_client_session_id(ch_body: &[u8]) -> Option<Vec<u8>> {
    let sid_len = usize::from(*ch_body.get(34)?);
    Some(ch_body.get(35..35 + sid_len)?.to_vec())
}

fn extract_client_key_share(ch_body: &[u8], target_group: u16) -> Option<Vec<u8>> {
    let mut pos = 34usize;
    let sid_len = usize::from(*ch_body.get(pos)?);
    pos += 1 + sid_len;
    let cs_len = usize::from(u16::from_be_bytes([
        *ch_body.get(pos)?,
        *ch_body.get(pos + 1)?,
    ]));
    pos += 2 + cs_len;
    let cm_len = usize::from(*ch_body.get(pos)?);
    pos += 1 + cm_len;
    let exts_len = usize::from(u16::from_be_bytes([
        *ch_body.get(pos)?,
        *ch_body.get(pos + 1)?,
    ]));
    pos += 2;
    let exts_end = pos + exts_len;
    while pos + 4 <= exts_end {
        let et = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]);
        let el = usize::from(u16::from_be_bytes([ch_body[pos + 2], ch_body[pos + 3]]));
        pos += 4;
        if et == 0x0033 && el >= 2 {
            let ks_end = pos + el;
            let mut kp = pos + 2;
            while kp + 4 <= ks_end {
                let g = u16::from_be_bytes([ch_body[kp], ch_body[kp + 1]]);
                let kl = usize::from(u16::from_be_bytes([ch_body[kp + 2], ch_body[kp + 3]]));
                kp += 4;
                if g == target_group && kp + kl <= ks_end {
                    return Some(ch_body[kp..kp + kl].to_vec());
                }
                kp += kl;
            }
        }
        pos += el;
    }
    None
}

fn build_mock_server_hello(
    is_hrr: bool,
    session_id_echo: &[u8],
    suite: u16,
    group: Option<u16>,
    share: &[u8],
    cookie: Option<&[u8]>,
) -> Vec<u8> {
    build_mock_server_hello_with_extra_ext(
        is_hrr,
        session_id_echo,
        suite,
        group,
        share,
        cookie,
        None,
    )
}

fn build_mock_server_hello_with_extra_ext(
    is_hrr: bool,
    session_id_echo: &[u8],
    suite: u16,
    group: Option<u16>,
    share: &[u8],
    cookie: Option<&[u8]>,
    extra_ext: Option<(u16, &[u8])>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    if is_hrr {
        body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
    } else {
        body.extend_from_slice(&[0x42u8; 32]);
    }
    body.push(session_id_echo.len() as u8);
    body.extend_from_slice(session_id_echo);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x002Bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    if let Some(c) = cookie {
        exts.extend_from_slice(&0x002Cu16.to_be_bytes());
        exts.extend_from_slice(&((2 + c.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&(c.len() as u16).to_be_bytes());
        exts.extend_from_slice(c);
    }
    if let Some(g) = group {
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        if is_hrr {
            exts.extend_from_slice(&2u16.to_be_bytes());
            exts.extend_from_slice(&g.to_be_bytes());
        } else {
            let len = (4 + share.len()) as u16;
            exts.extend_from_slice(&len.to_be_bytes());
            exts.extend_from_slice(&g.to_be_bytes());
            exts.extend_from_slice(&(share.len() as u16).to_be_bytes());
            exts.extend_from_slice(share);
        }
    }
    if let Some((et, ev)) = extra_ext {
        exts.extend_from_slice(&et.to_be_bytes());
        exts.extend_from_slice(&(ev.len() as u16).to_be_bytes());
        exts.extend_from_slice(ev);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(handshake_type::SERVER_HELLO, &body).unwrap_or_default()
}

fn build_tls13_cert_msg(certs: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for c in certs {
        let len = c.len();
        list.push(((len >> 16) & 0xFF) as u8);
        list.push(((len >> 8) & 0xFF) as u8);
        list.push((len & 0xFF) as u8);
        list.extend_from_slice(c);
        list.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut body = vec![0u8];
    let ll = list.len();
    body.push(((ll >> 16) & 0xFF) as u8);
    body.push(((ll >> 8) & 0xFF) as u8);
    body.push((ll & 0xFF) as u8);
    body.extend_from_slice(&list);
    wrap_handshake(handshake_type::CERTIFICATE, &body).unwrap_or_default()
}
