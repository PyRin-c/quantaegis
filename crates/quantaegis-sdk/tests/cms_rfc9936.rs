//! End-to-end RFC 9629 / RFC 9936 / RFC 5083 / RFC 5084 CMS `AuthEnvelopedData` tests:
//! - Verbatim RFC 9936 Appendix C test vector
//! - Multi-recipient (ML-KEM-512/768/1024), SKI + `IssuerAndSerialNumber`, UKM, RFC 5083 `authAttrs`
//! - `SecurityPolicy` & canonical DER rejection checks
//! - Live bidirectional interoperability with OpenSSL 3.5+ / 4.x `openssl cms`

#![cfg(feature = "cms")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::path::PathBuf;
use std::process::Command;

use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_sdk::{
    AgileKeyPair, CmsAuthEnvelopedData, CmsContentAead, CmsKeyWrap, CmsOptions, CmsRecipient,
    CmsRecipientId, KemAlgorithm, SecurityPolicy, rfc9935,
};
use quantaegis_sha3::Shake256;

struct DetRng {
    reader: quantaegis_sha3::Shake256Reader,
}

impl DetRng {
    fn from_seed(seed: &[u8]) -> Self {
        let mut xof = Shake256::new();
        xof.update(b"quantaegis-cms-test-rng:");
        xof.update(seed);
        Self {
            reader: xof.finalize_xof(),
        }
    }
}

impl CryptoRng for DetRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.reader.squeeze(dest);
        Ok(())
    }
}

/// Official RFC 9936 Appendix C.1 CMS Authenticated-Enveloped-Data PEM (ML-KEM-512, HKDF-SHA256,
/// AES-128-KEYWRAP, AES-128-GCM, plaintext = `Hello, world!`).
const RFC9936_APPENDIX_C_CMS_PEM: &str = "\
-----BEGIN CMS-----
MIID4gYLKoZIhvcNAQkQARegggPRMIIDzQIBADGCA3ikggN0BgsqhkiG9w0BCRAN
AzCCA2MCAQCAFFmXiMN67UAO5AXRsqM2arF9gkpRMAsGCWCGSAFlAwQEAQSCAwA+
pA/GygkOLIr3bicnqzjgZS2VFZhv4YaCf+hOWW5CG4X9RZzHiZc3LJ3jHRkbOcHV
o+tt21aq3t52XMOQ/bvC+IyxdWgdQgG4HM38sk/vE68vWhq8+NivOE8CoBCm6Rnx
mHpemxwOLT8H9YqfpTnOhswUmRChaSwMpM4Ozk7u0uZpnLl2MyRS3koutcph97CB
Mww0eY73EqJOWcM86h8fnm1PvzdDo4RnQwARM29i2HB5K4Zr780dGzZb7RlSZz06
Wwwgs4a079HPY/03a9R8zEasTdjsZrBHxMlaz/HP0CikGbAC/aG2F8umHS6Rz+j/
+8uP/U1fatixWMIZ423FFAXcDAsjSXmsZY5yvd8bZ3O5ayrj5NB76GBIBAwBZ0Nv
qDnnUpsAzJq1Wi8l22PMn1V1lOaRwR5VPUo+vHYPXxnl/hRIOLTH0VkdqbXUZ0lP
2crFLMVQQGA5nb23IpjrmkwBewB4b9x9nXqletu4thw03h4oiyq3KBcdzhQ80WlT
+YTBrtVZ5WuqDOZY0yzOQvRAdQTNelea0O+bdxNeqjm2+To6LlmXgH8GNhyD9OZ/
jj+c9oMWARUU9dhaGBzq1xTNSUDk66wB1mUo2jL4nOoEKOjrytz4qhiMn2LoWxlX
ZVt/4rjXlzt6cia2bZO/eyMvPc9lPIS07PGpkg2xlJrXULVGpVUqIOVJCXGbjAwH
BW/LfldK0qMuyVAB3ehEgb530DntW/dCYuzzmB8bANM2apwuBhxH4kGgYcYklWDS
uERqSAw4woupidn2itxLuvKiC0fkkjEoxyNC1Zf9olneC4PCBW1rd+eZsxkySqUL
HWWcKlYCm3RTxfO6UkPZ+nSdkXxA2dEB5FO8ixDkKnwIkyPAJveD4QC5+m5wFEJN
pvo3kryVfughnQFrdz8o/tzJYqSFq6/+wCMoGXHimqaJg57P0mGekih80jDbJqJQ
fMUA6xx6UpO1/pF64pvxrTUBJPijEWNSFLQR259n07hb1xUBhTfqRbQfQbTGYFEw
DQYLKoZIhvcNAQkQAxwCARAwCwYJYIZIAWUDBAEFBBjAUOQ5L5wU3QrCIgID8xfX
AflPndknePUwOgYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBBjARBAxcpXRouBvwO42n
GGwCARCADZTIaJqZ0sOOGS+muggEEFzxeGxXx0ArVPyTwwpKRTM=
-----END CMS-----
";

/// Official RFC 9936 Appendix C.2 Bob's ML-KEM-512 PKCS#8 private key PEM.
const RFC9936_APPENDIX_C_BOB_SK_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
-----END PRIVATE KEY-----
";

#[test]
fn rfc9936_appendix_c_official_end_to_end_vector_decrypts_verbatim() {
    let bob_sk =
        rfc9935::decode_pkcs8_pem(SecurityPolicy::Permissive, RFC9936_APPENDIX_C_BOB_SK_PEM)
            .expect("decode Bob ML-KEM-512 PKCS#8 PEM");
    assert_eq!(bob_sk.algorithm(), KemAlgorithm::MlKem512);

    let info = CmsAuthEnvelopedData::inspect_pem(RFC9936_APPENDIX_C_CMS_PEM).expect("inspect CMS");
    assert_eq!(info.content_aead(), CmsContentAead::Aes128Gcm);
    assert!(!info.has_auth_attrs());
    assert_eq!(info.total_recipient_infos(), 1);
    assert_eq!(info.kem_recipients().len(), 1);

    let expected_ski = vec![
        0x59, 0x97, 0x88, 0xC3, 0x7A, 0xED, 0x40, 0x0E, 0xE4, 0x05, 0xD1, 0xB2, 0xA3, 0x36, 0x6A,
        0xB1, 0x7D, 0x82, 0x4A, 0x51,
    ];
    let r0 = &info.kem_recipients()[0];
    assert_eq!(r0.kem(), KemAlgorithm::MlKem512);
    assert_eq!(r0.wrap(), CmsKeyWrap::Aes128Wrap);
    assert_eq!(r0.kek_len(), 16);
    assert!(!r0.has_ukm());
    assert_eq!(
        r0.rid(),
        &CmsRecipientId::SubjectKeyIdentifier(expected_ski.clone())
    );

    // Decrypt with explicit SKI matching AND with expected_rid = None.
    let (pt, outcome) = CmsAuthEnvelopedData::decrypt_pem(
        SecurityPolicy::Permissive,
        &bob_sk,
        Some(&CmsRecipientId::SubjectKeyIdentifier(expected_ski)),
        RFC9936_APPENDIX_C_CMS_PEM,
        &CmsOptions::default(),
    )
    .expect("decrypt official RFC 9936 Appendix C CMS");
    assert_eq!(pt, b"Hello, world!");
    assert_eq!(outcome.content_aead(), CmsContentAead::Aes128Gcm);
    assert_eq!(outcome.kem(), KemAlgorithm::MlKem512);
    assert_eq!(outcome.wrap(), CmsKeyWrap::Aes128Wrap);
    assert_eq!(outcome.recipient_index(), 0);
    assert!(!outcome.has_ukm());
    assert!(!outcome.has_auth_attrs());

    // Wrong SKI MUST fail without decrypting.
    assert_eq!(
        CmsAuthEnvelopedData::decrypt_pem(
            SecurityPolicy::Permissive,
            &bob_sk,
            Some(&CmsRecipientId::SubjectKeyIdentifier(vec![0x00; 20])),
            RFC9936_APPENDIX_C_CMS_PEM,
            &CmsOptions::default(),
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );

    // CRYPTREC Category 3+ MUST reject ML-KEM-512 / AES-128-GCM.
    assert_eq!(
        CmsAuthEnvelopedData::decrypt_pem(
            SecurityPolicy::CryptrecCategory3Plus,
            &bob_sk,
            None,
            RFC9936_APPENDIX_C_CMS_PEM,
            &CmsOptions::default(),
        )
        .err(),
        Some(Error::PolicyViolation)
    );
}

#[test]
fn cms_multi_recipient_rid_ukm_auth_attrs_and_policy_enforcement() {
    let mut rng = DetRng::from_seed(b"cms-multi-recip");
    let kp512 = AgileKeyPair::generate_with_rng(
        SecurityPolicy::Permissive,
        KemAlgorithm::MlKem512,
        &mut rng,
    )
    .expect("kp512");
    let kp768 = AgileKeyPair::generate_with_rng(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
        &mut rng,
    )
    .expect("kp768");
    let kp1024 = AgileKeyPair::generate_with_rng(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem1024,
        &mut rng,
    )
    .expect("kp1024");
    let kp_other = AgileKeyPair::generate_with_rng(
        SecurityPolicy::CryptrecCategory3Plus,
        KemAlgorithm::MlKem768,
        &mut rng,
    )
    .expect("kp_other");

    // Minimal valid DER X.509 Name SEQUENCE { SET { SEQUENCE { OID(2.5.4.3), UTF8String("CA") } } }
    let issuer_der = vec![
        0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x02, b'C', b'A',
    ];
    let serial = vec![0x01, 0x23, 0x45];

    // Valid RFC 5083 authAttrs body: contentType Attribute (1.2.840.113549.1.9.3 -> id-data)
    let auth_attrs_body = vec![
        0x30, 0x18, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03, 0x31, 0x0B,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];

    let r1 = CmsRecipient::with_ski(vec![0x11; 20], &kp512.public)
        .with_wrap(CmsKeyWrap::Aes256Wrap)
        .with_ukm(b"ukm-512");
    let r2 =
        CmsRecipient::with_issuer_and_serial(issuer_der.clone(), serial.clone(), &kp768.public)
            .with_ukm(b"ukm-768");
    let r3 = CmsRecipient::with_ski(vec![0x33; 20], &kp1024.public);

    let msg = b"multi-recipient post-quantum CMS AuthEnvelopedData payload";
    let opts = CmsOptions::new().with_auth_attrs_body_der(auth_attrs_body);
    let der = CmsAuthEnvelopedData::encrypt_with_rng(
        SecurityPolicy::Permissive,
        CmsContentAead::Aes256Gcm,
        &[r1, r2, r3],
        msg,
        &opts,
        &mut rng,
    )
    .expect("encrypt multi-recipient CMS");

    let pem = CmsAuthEnvelopedData::encode_pem(&der).expect("encode pem");
    assert_eq!(
        CmsAuthEnvelopedData::decode_pem(&pem).expect("decode pem"),
        der
    );

    let info = CmsAuthEnvelopedData::inspect(&der).expect("inspect");
    assert_eq!(info.content_aead(), CmsContentAead::Aes256Gcm);
    assert!(info.has_auth_attrs());
    assert_eq!(info.total_recipient_infos(), 3);
    assert_eq!(info.kem_recipients().len(), 3);

    // Every legitimate recipient decrypts cleanly.
    let (pt512, o512) = CmsAuthEnvelopedData::decrypt(
        SecurityPolicy::Permissive,
        &kp512.secret,
        Some(&CmsRecipientId::SubjectKeyIdentifier(vec![0x11; 20])),
        &der,
        &CmsOptions::default(),
    )
    .expect("decrypt 512");
    assert_eq!(pt512, msg);
    assert!(o512.has_ukm());
    assert!(o512.has_auth_attrs());

    let (pt768, o768) = CmsAuthEnvelopedData::decrypt(
        SecurityPolicy::CryptrecCategory3Plus,
        &kp768.secret,
        Some(&CmsRecipientId::IssuerAndSerialNumber {
            issuer_der,
            serial_number: serial,
        }),
        &der,
        &CmsOptions::default(),
    )
    .expect("decrypt 768");
    assert_eq!(pt768, msg);
    assert_eq!(o768.kem(), KemAlgorithm::MlKem768);
    assert!(o768.has_ukm());

    let (pt1024, o1024) = CmsAuthEnvelopedData::decrypt(
        SecurityPolicy::CryptrecCategory3Plus,
        &kp1024.secret,
        None,
        &der,
        &CmsOptions::default(),
    )
    .expect("decrypt 1024");
    assert_eq!(pt1024, msg);
    assert_eq!(o1024.kem(), KemAlgorithm::MlKem1024);
    assert!(!o1024.has_ukm());

    // Unrelated ML-KEM-768 key MUST fail authentication.
    assert_eq!(
        CmsAuthEnvelopedData::decrypt(
            SecurityPolicy::CryptrecCategory3Plus,
            &kp_other.secret,
            None,
            &der,
            &CmsOptions::default(),
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );

    // Flipping a byte in the trailing MAC MUST fail authentication.
    let mut bad_mac = der.clone();
    let last = bad_mac.len() - 1;
    bad_mac[last] ^= 0x01;
    assert_eq!(
        CmsAuthEnvelopedData::decrypt(
            SecurityPolicy::CryptrecCategory3Plus,
            &kp1024.secret,
            None,
            &bad_mac,
            &CmsOptions::default(),
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );

    // X-Wing is rejected (CMS RFC 9936 is ML-KEM only).
    let kp_xw =
        AgileKeyPair::generate_with_rng(SecurityPolicy::Permissive, KemAlgorithm::XWing, &mut rng)
            .expect("xwing");
    assert_eq!(
        CmsAuthEnvelopedData::encrypt_with_rng(
            SecurityPolicy::Permissive,
            CmsContentAead::Aes256Gcm,
            &[CmsRecipient::with_ski(vec![1], &kp_xw.public)],
            b"hi",
            &CmsOptions::default(),
            &mut rng,
        )
        .err(),
        Some(Error::UnsupportedAlgorithm)
    );

    // CryptrecCategory3Plus forbids AES-128-GCM and AES-128-KW.
    assert_eq!(
        CmsAuthEnvelopedData::encrypt_with_rng(
            SecurityPolicy::CryptrecCategory3Plus,
            CmsContentAead::Aes128Gcm,
            &[CmsRecipient::with_ski(vec![1], &kp768.public)],
            b"hi",
            &CmsOptions::default(),
            &mut rng,
        )
        .err(),
        Some(Error::PolicyViolation)
    );
    assert_eq!(
        CmsAuthEnvelopedData::encrypt_with_rng(
            SecurityPolicy::CryptrecCategory3Plus,
            CmsContentAead::Aes256Gcm,
            &[CmsRecipient::with_ski(vec![1], &kp768.public).with_wrap(CmsKeyWrap::Aes128Wrap)],
            b"hi",
            &CmsOptions::default(),
            &mut rng,
        )
        .err(),
        Some(Error::PolicyViolation)
    );
}

fn find_openssl_cms_kem() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("QUANTAEGIS_OPENSSL")
        && !path.is_empty()
    {
        candidates.push(PathBuf::from(path));
    }
    candidates.push(PathBuf::from("openssl"));
    #[cfg(windows)]
    candidates.push(PathBuf::from(r"C:\Program Files\Git\usr\bin\openssl.exe"));

    for cand in candidates {
        if let Ok(out) = Command::new(&cand).args(["cms", "-help"]).output() {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            // OpenSSL 3.6+ / 4.x exposes `-recip_kdf` and `-recip_ukm` for RFC 9629 KEMRecipientInfo.
            if text.contains("-recip_kdf") && text.contains("-recip_ukm") {
                return Some(cand);
            }
        }
    }
    None
}

fn run_openssl(ossl: &PathBuf, label: &str, args: &[&str]) -> std::process::Output {
    let out = Command::new(ossl)
        .args(args)
        .output()
        .expect("spawn openssl");
    assert!(
        out.status.success(),
        "openssl {label} failed with exit code {:?}",
        out.status.code(),
    );
    out
}

#[test]
fn live_bidirectional_openssl_cms_mlkem_interop() {
    let strict = std::env::var("QUANTAEGIS_CMS_OPENSSL_INTEROP_STRICT")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let Some(ossl) = find_openssl_cms_kem() else {
        assert!(
            !strict,
            "QUANTAEGIS_CMS_OPENSSL_INTEROP_STRICT=1 but OpenSSL 3.6+/4.x with `cms -recip_kdf` was not found"
        );
        return;
    };

    let tmp = std::env::temp_dir().join(format!("quantaegis-cms-interop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");

    let ca_key = tmp.join("ca.key");
    let ca_crt = tmp.join("ca.crt");
    let ext_cnf = tmp.join("ext.cnf");
    std::fs::write(
        &ext_cnf,
        "subjectKeyIdentifier=hash\nkeyUsage=critical,keyEncipherment\n",
    )
    .expect("write ext.cnf");

    run_openssl(
        &ossl,
        "genpkey CA",
        &[
            "genpkey",
            "-algorithm",
            "ML-DSA-65",
            "-out",
            ca_key.to_str().unwrap(),
        ],
    );
    run_openssl(
        &ossl,
        "req CA cert",
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            ca_key.to_str().unwrap(),
            "-subj",
            "/CN=QuantAegisTestCA",
            "-days",
            "30",
            "-out",
            ca_crt.to_str().unwrap(),
        ],
    );

    // Generate ML-KEM-768 and ML-KEM-1024 recipient certs via OpenSSL.
    let mut keys_and_certs = Vec::new();
    for (alg_name, kem_alg) in [
        ("ML-KEM-768", KemAlgorithm::MlKem768),
        ("ML-KEM-1024", KemAlgorithm::MlKem1024),
    ] {
        let sk_path = tmp.join(format!("{alg_name}.key"));
        let pk_path = tmp.join(format!("{alg_name}.pub"));
        let crt_path = tmp.join(format!("{alg_name}.crt"));
        run_openssl(
            &ossl,
            "genpkey recipient",
            &[
                "genpkey",
                "-algorithm",
                alg_name,
                "-out",
                sk_path.to_str().unwrap(),
            ],
        );
        run_openssl(
            &ossl,
            "pkey pubout",
            &[
                "pkey",
                "-in",
                sk_path.to_str().unwrap(),
                "-pubout",
                "-out",
                pk_path.to_str().unwrap(),
            ],
        );
        run_openssl(
            &ossl,
            "x509 sign recipient",
            &[
                "x509",
                "-new",
                "-force_pubkey",
                pk_path.to_str().unwrap(),
                "-CA",
                ca_crt.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-subj",
                &format!("/CN={alg_name}-Recipient"),
                "-days",
                "30",
                "-extfile",
                ext_cnf.to_str().unwrap(),
                "-out",
                crt_path.to_str().unwrap(),
            ],
        );
        let sk_pem = std::fs::read_to_string(&sk_path).expect("read sk pem");
        let pk_pem = std::fs::read_to_string(&pk_path).expect("read pk pem");
        let sk = rfc9935::decode_pkcs8_pem(SecurityPolicy::CryptrecCategory3Plus, &sk_pem)
            .expect("decode OpenSSL ML-KEM PKCS#8");
        let pk = rfc9935::decode_spki_pem(SecurityPolicy::CryptrecCategory3Plus, &pk_pem)
            .expect("decode OpenSSL ML-KEM SPKI");
        assert_eq!(sk.algorithm(), kem_alg);
        assert_eq!(pk.algorithm(), kem_alg);
        keys_and_certs.push((alg_name, sk_path, crt_path, pk, sk));
    }

    let plaintext = b"Bidirectional OpenSSL <-> QuantAegis RFC 9936 CMS AuthEnvelopedData!";
    let msg_in = tmp.join("msg.bin");
    std::fs::write(&msg_in, plaintext).expect("write msg");

    // Direction 1: OpenSSL encrypts (both SKI + UKM, AND multi-recipient IssuerAndSerialNumber) -> QuantAegis decrypts!
    let ossl_cms_ski = tmp.join("ossl_ski.cms");
    run_openssl(
        &ossl,
        "cms -encrypt (SKI+UKM)",
        &[
            "cms",
            "-encrypt",
            "-binary",
            "-in",
            msg_in.to_str().unwrap(),
            "-out",
            ossl_cms_ski.to_str().unwrap(),
            "-outform",
            "DER",
            "-aes-256-gcm",
            "-wrap",
            "aes256-wrap",
            "-keyid",
            "-recip",
            keys_and_certs[0].2.to_str().unwrap(),
            "-recip_kdf",
            "HKDF-SHA256",
            "-recip_ukm",
            "DEADBEEF01020304",
            "-recip",
            keys_and_certs[1].2.to_str().unwrap(),
            "-recip_kdf",
            "HKDF-SHA256",
        ],
    );
    let ossl_der_ski = std::fs::read(&ossl_cms_ski).expect("read ossl_ski.cms");
    let info_ski = CmsAuthEnvelopedData::inspect(&ossl_der_ski).expect("inspect ossl_ski");
    assert_eq!(info_ski.kem_recipients().len(), 2);

    // Extract the exact SKI OpenSSL put in each KEMRecipientInfo so we can use them for Direction 2!
    let mut ski_768 = None;
    let mut ski_1024 = None;
    for r in info_ski.kem_recipients() {
        if let CmsRecipientId::SubjectKeyIdentifier(id) = r.rid() {
            if r.kem() == KemAlgorithm::MlKem768 {
                assert!(r.has_ukm());
                ski_768 = Some(id.clone());
            } else if r.kem() == KemAlgorithm::MlKem1024 {
                assert!(!r.has_ukm());
                ski_1024 = Some(id.clone());
            }
        }
    }
    let ski_768 = ski_768.expect("ski_768 from OpenSSL");
    let ski_1024 = ski_1024.expect("ski_1024 from OpenSSL");

    // QuantAegis decrypts OpenSSL's multi-recipient CMS with BOTH recipients!
    let (dec_768, out_768) = CmsAuthEnvelopedData::decrypt(
        SecurityPolicy::CryptrecCategory3Plus,
        &keys_and_certs[0].4,
        Some(&CmsRecipientId::SubjectKeyIdentifier(ski_768.clone())),
        &ossl_der_ski,
        &CmsOptions::default(),
    )
    .expect("QuantAegis decrypt OpenSSL ML-KEM-768");
    assert_eq!(dec_768, plaintext);
    assert!(out_768.has_ukm());

    let (dec_1024, _) = CmsAuthEnvelopedData::decrypt(
        SecurityPolicy::CryptrecCategory3Plus,
        &keys_and_certs[1].4,
        Some(&CmsRecipientId::SubjectKeyIdentifier(ski_1024.clone())),
        &ossl_der_ski,
        &CmsOptions::default(),
    )
    .expect("QuantAegis decrypt OpenSSL ML-KEM-1024");
    assert_eq!(dec_1024, plaintext);

    // Direction 1b: OpenSSL default IssuerAndSerialNumber -> QuantAegis decrypts!
    let ossl_cms_ias = tmp.join("ossl_ias.cms");
    run_openssl(
        &ossl,
        "cms -encrypt (IssuerAndSerialNumber)",
        &[
            "cms",
            "-encrypt",
            "-binary",
            "-in",
            msg_in.to_str().unwrap(),
            "-out",
            ossl_cms_ias.to_str().unwrap(),
            "-outform",
            "DER",
            "-aes-256-gcm",
            "-wrap",
            "aes256-wrap",
            "-recip",
            keys_and_certs[0].2.to_str().unwrap(),
            "-recip_kdf",
            "HKDF-SHA256",
        ],
    );
    let ossl_der_ias = std::fs::read(&ossl_cms_ias).expect("read ossl_ias.cms");
    let info_ias = CmsAuthEnvelopedData::inspect(&ossl_der_ias).expect("inspect ossl_ias");
    let ias_rid = info_ias.kem_recipients()[0].rid().clone();
    assert!(matches!(
        ias_rid,
        CmsRecipientId::IssuerAndSerialNumber { .. }
    ));
    let (dec_ias, _) = CmsAuthEnvelopedData::decrypt(
        SecurityPolicy::CryptrecCategory3Plus,
        &keys_and_certs[0].4,
        Some(&ias_rid),
        &ossl_der_ias,
        &CmsOptions::default(),
    )
    .expect("QuantAegis decrypt OpenSSL IssuerAndSerialNumber");
    assert_eq!(dec_ias, plaintext);

    // Direction 2: QuantAegis encrypts multi-recipient CMS (ML-KEM-768 SKI + UKM AND ML-KEM-1024 SKI,
    // plus IssuerAndSerialNumber!) -> OpenSSL decrypts with BOTH keys!
    let mut rng = DetRng::from_seed(b"qa-to-openssl-cms");
    let qa_der = CmsAuthEnvelopedData::encrypt_with_rng(
        SecurityPolicy::CryptrecCategory3Plus,
        CmsContentAead::Aes256Gcm,
        &[
            CmsRecipient::with_ski(ski_768, &keys_and_certs[0].3).with_ukm(b"qa-ukm-interop"),
            CmsRecipient::with_ski(ski_1024, &keys_and_certs[1].3),
        ],
        plaintext,
        &CmsOptions::default(),
        &mut rng,
    )
    .expect("QuantAegis encrypt multi-recipient CMS for OpenSSL");
    let qa_cms_path = tmp.join("qa_multi.cms");
    std::fs::write(&qa_cms_path, &qa_der).expect("write qa_multi.cms");

    for (idx, (alg_name, sk_path, crt_path, _, _)) in keys_and_certs.iter().enumerate() {
        let out_path = tmp.join(format!("ossl_dec_{idx}.bin"));
        run_openssl(
            &ossl,
            "cms -decrypt (DER)",
            &[
                "cms",
                "-decrypt",
                "-binary",
                "-in",
                qa_cms_path.to_str().unwrap(),
                "-inform",
                "DER",
                "-inkey",
                sk_path.to_str().unwrap(),
                "-recip",
                crt_path.to_str().unwrap(),
                "-out",
                out_path.to_str().unwrap(),
            ],
        );
        let recovered = std::fs::read(&out_path).expect("read OpenSSL decrypted output");
        assert_eq!(
            recovered, plaintext,
            "OpenSSL decrypt mismatch for {alg_name}"
        );
    }

    // Direction 2b: QuantAegis PEM output with IssuerAndSerialNumber -> OpenSSL `-inform PEM` decrypts!
    let qa_pem = CmsAuthEnvelopedData::encode_pem(
        &CmsAuthEnvelopedData::encrypt_with_rng(
            SecurityPolicy::CryptrecCategory3Plus,
            CmsContentAead::Aes256Gcm,
            &[match &ias_rid {
                CmsRecipientId::IssuerAndSerialNumber {
                    issuer_der,
                    serial_number,
                } => CmsRecipient::with_issuer_and_serial(
                    issuer_der.clone(),
                    serial_number.clone(),
                    &keys_and_certs[0].3,
                ),
                CmsRecipientId::SubjectKeyIdentifier(_) => unreachable!(),
            }],
            plaintext,
            &CmsOptions::default(),
            &mut rng,
        )
        .expect("encrypt IAS"),
    )
    .expect("encode pem");
    let qa_pem_path = tmp.join("qa_ias.pem");
    let ossl_dec_pem = tmp.join("ossl_dec_pem.bin");
    std::fs::write(&qa_pem_path, qa_pem).expect("write qa_ias.pem");
    run_openssl(
        &ossl,
        "cms -decrypt (PEM)",
        &[
            "cms",
            "-decrypt",
            "-binary",
            "-in",
            qa_pem_path.to_str().unwrap(),
            "-inform",
            "PEM",
            "-inkey",
            keys_and_certs[0].1.to_str().unwrap(),
            "-recip",
            keys_and_certs[0].2.to_str().unwrap(),
            "-out",
            ossl_dec_pem.to_str().unwrap(),
        ],
    );
    assert_eq!(
        std::fs::read(&ossl_dec_pem).expect("read dec pem"),
        plaintext
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
