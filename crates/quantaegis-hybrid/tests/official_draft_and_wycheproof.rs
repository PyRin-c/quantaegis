//! Official hybrid draft & C2SP Wycheproof v1 test vectors for `quantaegis-hybrid`:
//! - **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`): 100% of official `spec/test-vectors.json` (3 vectors)
//! - **Composite MLDSA65-Ed25519-SHA512** (`RFC 10073` / `draft-ietf-lamps-pq-composite-sigs-19`):
//!   official `src/testvectors.json` vectors (empty context + non-empty context)
//! - **C2SP Wycheproof v1 X25519** (518 vectors) and **Ed25519** (210 vectors) exercising the exact
//!   classical primitives (`x25519-dalek` / `ed25519-dalek`) used by X-Wing and Composite signatures.
//!
//! Provenance: see `tests/vectors/PROVENANCE.md`.

#![allow(clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::Path;

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use quantaegis_core::{Error, Kem as _, Signature as _};
use quantaegis_hybrid::{MlDsa65Ed25519, XWing, mldsa65_ed25519, xwing};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

fn b64_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "invalid base64 length");
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let val = |c: u8| -> u8 {
        match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 char: {c}"),
        }
    };
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0]);
        let b = val(chunk[1]);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]);
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]);
                out.push((c << 6) | d);
            }
        }
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}

fn load_blocks(rel_path: &str) -> Vec<BTreeMap<String, String>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel_path);
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let mut blocks = Vec::new();
    let mut cur = BTreeMap::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if !cur.is_empty() {
                blocks.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').expect("expected key=value line");
        cur.insert(k.to_owned(), v.to_owned());
    }
    if !cur.is_empty() {
        blocks.push(cur);
    }
    blocks
}

#[test]
fn official_xwing_draft11_all_test_vectors() {
    let blocks = load_blocks("tests/vectors/xwing_draft11.txt");
    assert_eq!(
        blocks.len(),
        3,
        "expected all 3 official X-Wing draft-11 vectors"
    );

    for blk in &blocks {
        let tc = blk["tc"].as_str();
        let seed: [u8; 32] = b64_decode(&blk["seed"]).try_into().expect("seed len");
        let eseed: [u8; 64] = b64_decode(&blk["eseed"]).try_into().expect("eseed len");
        let expected_secret_key = b64_decode(&blk["sk"]);
        let expected_public_key = b64_decode(&blk["pk"]);
        let expected_ciphertext = b64_decode(&blk["ct"]);
        let expected_shared_secret = blk["ss"].as_str();

        let (ek, dk) = xwing::hazmat::keygen_derand(&seed);
        assert_eq!(
            dk.expose_bytes().as_slice(),
            expected_secret_key.as_slice(),
            "X-Wing tc={tc} sk"
        );
        assert_eq!(
            ek.as_bytes().as_slice(),
            expected_public_key.as_slice(),
            "X-Wing tc={tc} pk"
        );
        assert_eq!(dk.encapsulation_key(), ek, "X-Wing tc={tc} derived ek");

        let (ct, ss_enc) =
            xwing::hazmat::encaps_derand(&ek, &eseed).expect("X-Wing encaps_derand must succeed");
        assert_eq!(
            ct.as_bytes().as_slice(),
            expected_ciphertext.as_slice(),
            "X-Wing tc={tc} ct"
        );
        assert_eq!(
            to_hex(ss_enc.expose_secret()),
            expected_shared_secret,
            "X-Wing tc={tc} encaps ss"
        );

        let ss_dec = XWing::decaps(&dk, &ct).expect("X-Wing decaps must succeed");
        assert_eq!(
            to_hex(ss_dec.expose_secret()),
            expected_shared_secret,
            "X-Wing tc={tc} decaps ss"
        );
    }
}

#[test]
fn official_rfc10073_composite_mldsa65_ed25519_sha512_test_vectors() {
    let blocks = load_blocks("tests/vectors/composite_rfc10073.txt");
    assert_eq!(blocks.len(), 1);
    let blk = &blocks[0];

    let msg = b64_decode(&blk["m"]);
    let ctx = b64_decode(&blk["ctx"]);
    let sk_bytes = b64_decode(&blk["sk"]);
    let pk_bytes = b64_decode(&blk["pk"]);
    let sig_noctx_bytes = b64_decode(&blk["s"]);
    let sig_ctx_bytes = b64_decode(&blk["s_ctx"]);

    // 1. Key import and deterministic public-key derivation from 64-byte composite seed.
    let sk = mldsa65_ed25519::SigningKey::from_bytes(&sk_bytes).expect("RFC 10073 sk");
    let pk = mldsa65_ed25519::VerifyingKey::from_bytes(&pk_bytes).expect("RFC 10073 pk");
    assert_eq!(
        sk.verifying_key().as_bytes(),
        pk.as_bytes(),
        "RFC 10073 derived composite pk must match official vector bit-for-bit"
    );

    // 2. Verify official signatures (empty context and non-empty context).
    let sig_noctx = mldsa65_ed25519::Signature::from_bytes(&sig_noctx_bytes).expect("sig noctx");
    let sig_ctx = mldsa65_ed25519::Signature::from_bytes(&sig_ctx_bytes).expect("sig ctx");
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, &msg, b"", &sig_noctx),
        Ok(()),
        "RFC 10073 empty-context signature must verify"
    );
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, &msg, &ctx, &sig_ctx),
        Ok(()),
        "RFC 10073 with-context signature must verify"
    );

    // 3. Cross-context confusion MUST fail.
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, &msg, &ctx, &sig_noctx),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, &msg, b"", &sig_ctx),
        Err(Error::InvalidSignature)
    );

    // 4. Deterministic signing produces valid signatures (and matches Ed25519 tail bit-for-bit).
    let our_noctx = MlDsa65Ed25519::sign_deterministic(&sk, &msg, b"").expect("sign det noctx");
    let our_ctx = MlDsa65Ed25519::sign_deterministic(&sk, &msg, &ctx).expect("sign det ctx");
    assert_eq!(MlDsa65Ed25519::verify(&pk, &msg, b"", &our_noctx), Ok(()));
    assert_eq!(MlDsa65Ed25519::verify(&pk, &msg, &ctx, &our_ctx), Ok(()));
    // Ed25519 (last 64 bytes) is always deterministic per RFC 8032!
    let ed_start = mldsa65_ed25519::SIG_LEN - 64;
    assert_eq!(
        &our_noctx.as_bytes()[ed_start..],
        &sig_noctx.as_bytes()[ed_start..],
        "RFC 10073 Ed25519 component (no ctx) must match bit-for-bit"
    );
    assert_eq!(
        &our_ctx.as_bytes()[ed_start..],
        &sig_ctx.as_bytes()[ed_start..],
        "RFC 10073 Ed25519 component (with ctx) must match bit-for-bit"
    );
}

#[test]
fn wycheproof_v1_x25519_and_ed25519_classical_components() {
    let blocks = load_blocks("tests/vectors/wycheproof_classical.txt");
    let mut x25519_count = 0usize;
    let mut ed25519_count = 0usize;

    for blk in &blocks {
        let alg = blk["alg"].as_str();
        let tc = blk["tc"].as_str();
        let result = blk["result"].as_str();

        match alg {
            "X25519" => {
                let priv_bytes: [u8; 32] = b64_decode(&blk["priv"]).try_into().expect("priv len");
                let pub_bytes: [u8; 32] = b64_decode(&blk["pub"]).try_into().expect("pub len");
                let secret = X25519Secret::from(priv_bytes);
                let public = X25519PublicKey::from(pub_bytes);
                let shared = secret.diffie_hellman(&public);
                // X-Wing (draft-connolly-cfrg-xwing-kem-11 §5.3) explicitly relies on raw RFC 7748
                // X25519 without rejecting low-order points (ML-KEM provides IND-CCA security and
                // the combiner binds ct_X || pk_X), matching all valid & acceptable Wycheproof rows.
                assert_eq!(
                    to_hex(shared.as_bytes()),
                    blk["shared"],
                    "WP X25519 tc={tc} result={result} flags={}",
                    blk["flags"]
                );
                x25519_count += 1;
            }
            "Ed25519" => {
                let pk_bytes = b64_decode(&blk["pk"]);
                let msg = b64_decode(&blk["msg"]);
                let sig_bytes = b64_decode(&blk["sig"]);
                let verified = <[u8; 32]>::try_from(pk_bytes.as_slice())
                    .ok()
                    .and_then(|pk_arr| EdVerifyingKey::from_bytes(&pk_arr).ok())
                    .and_then(|vk| {
                        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().ok()?;
                        let sig = EdSignature::from_bytes(&sig_arr);
                        // Exact same strict verifier used by MlDsa65Ed25519::verify.
                        vk.verify_strict(&msg, &sig).ok()
                    })
                    .is_some();

                match result {
                    "valid" => assert!(verified, "WP Ed25519 valid tc={tc} rejected"),
                    "invalid" => assert!(!verified, "WP Ed25519 invalid tc={tc} accepted"),
                    "acceptable" => {
                        // Strict Ed25519 verification is permitted to reject malleable/cofactor cases.
                    }
                    other => panic!("unexpected Wycheproof result: {other}"),
                }
                ed25519_count += 1;
            }
            _ => {}
        }
    }

    assert_eq!(
        x25519_count, 518,
        "expected all 518 Wycheproof X25519 vectors"
    );
    assert_eq!(
        ed25519_count, 210,
        "expected all 210 Wycheproof Ed25519 vectors"
    );
}
