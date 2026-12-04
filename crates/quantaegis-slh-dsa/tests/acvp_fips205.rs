//! Official NIST ACVP FIPS 205 SLH-DSA-SHAKE compliance test suite covering all 6 SHAKE
//! parameter sets: `128f`, `128s`, `192f`, `192s`, `256f`, and `256s`.
//!
//! - **`KeyGen`**: 6 smoke vectors (1 per parameter set) on default `cargo test`; full 60/60 in
//!   `#[ignore]` (`cargo test --locked --release -- --ignored`)
//! - **`SigVer`** (non-preHash external + internal): all 168/168 vectors (84 `-f` + 84 `-s`) on
//!   default `cargo test`
//! - **`SigGen`** (non-preHash external + internal, deterministic + hedged): 12 smoke `-f` vectors
//!   on default `cargo test`; full 84 `-f` + 84 `-s` vectors in `#[ignore]` (enforced in CI via
//!   `cargo test --locked --release -- --ignored`)
//!
//! Provenance: see `tests/vectors/PROVENANCE.md`.

#![allow(clippy::expect_used, clippy::panic, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::Path;

use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_sha3::Sha3_256;
use quantaegis_slh_dsa::{
    slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
    slh_dsa_shake_256f, slh_dsa_shake_256s,
};

struct FixedRndRng<'a>(&'a [u8]);

impl CryptoRng for FixedRndRng<'_> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        if self.0.len() < dest.len() {
            return Err(Error::RngFailure);
        }
        dest.copy_from_slice(&self.0[..dest.len()]);
        self.0 = &self.0[dest.len()..];
        Ok(())
    }
}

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

fn sha3_hex(bytes: &[u8]) -> String {
    to_hex(&Sha3_256::digest(bytes))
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

macro_rules! dispatch_slh {
    ($param:expr, $mod_ident:ident => $body:block) => {
        match $param {
            "SLH-DSA-SHAKE-128f" => {
                use slh_dsa_shake_128f as $mod_ident;
                $body
            }
            "SLH-DSA-SHAKE-128s" => {
                use slh_dsa_shake_128s as $mod_ident;
                $body
            }
            "SLH-DSA-SHAKE-192f" => {
                use slh_dsa_shake_192f as $mod_ident;
                $body
            }
            "SLH-DSA-SHAKE-192s" => {
                use slh_dsa_shake_192s as $mod_ident;
                $body
            }
            "SLH-DSA-SHAKE-256f" => {
                use slh_dsa_shake_256f as $mod_ident;
                $body
            }
            "SLH-DSA-SHAKE-256s" => {
                use slh_dsa_shake_256s as $mod_ident;
                $body
            }
            other => panic!("unexpected SLH-DSA parameter set: {other}"),
        }
    };
}

fn run_keygen(max_per_param: Option<usize>) -> usize {
    let blocks = load_blocks("tests/vectors/acvp_fips205_slhdsa_keygen_siggen.txt");
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut count = 0usize;

    for blk in &blocks {
        if blk["fn"] != "keyGen" {
            continue;
        }
        let param = blk["param"].as_str();
        let entry = seen.entry(param.to_owned()).or_insert(0);
        if max_per_param.is_some_and(|limit| *entry >= limit) {
            continue;
        }
        *entry += 1;
        let tc = blk["tc"].as_str();
        dispatch_slh!(param, slh => {
            let sk_seed: [u8; slh::N] = b64_decode(&blk["sk_seed"]).try_into().expect("sk_seed");
            let sk_prf: [u8; slh::N] = b64_decode(&blk["sk_prf"]).try_into().expect("sk_prf");
            let pk_seed: [u8; slh::N] = b64_decode(&blk["pk_seed"]).try_into().expect("pk_seed");
            let (pk, sk) = slh::hazmat::keygen_internal(&sk_seed, &sk_prf, &pk_seed);
            assert_eq!(to_hex(pk.as_bytes()), blk["pk"], "ACVP {param} keyGen pk tc={tc}");
            assert_eq!(to_hex(sk.expose_bytes()), blk["sk"], "ACVP {param} keyGen sk tc={tc}");
        });
        count += 1;
    }

    count
}

#[test]
fn nist_acvp_fips205_shake_keygen_all_6_variants_smoke() {
    // Runs 1 official ACVP KeyGen vector for each of the 6 SHAKE variants (128f/s, 192f/s, 256f/s)
    // in default debug `cargo test`; all 60 vectors run in release via `--ignored`.
    let count = run_keygen(Some(1));
    assert_eq!(count, 6);
}

#[test]
#[ignore = "full 60-vector SLH-DSA-SHAKE KeyGen runs in release mode: cargo test -p quantaegis-slh-dsa --release -- --ignored"]
fn nist_acvp_fips205_all_60_shake_keygen_vectors() {
    let count = run_keygen(None);
    assert_eq!(count, 60, "expected all 60 SLH-DSA-SHAKE keyGen vectors");
}

fn run_siggen(want_small: bool, max_per_group: Option<usize>) -> usize {
    let blocks = load_blocks("tests/vectors/acvp_fips205_slhdsa_keygen_siggen.txt");
    let mut seen: BTreeMap<(String, String, bool), usize> = BTreeMap::new();
    let mut count = 0usize;

    for blk in &blocks {
        if blk["fn"] != "sigGen" {
            continue;
        }
        let param = blk["param"].as_str();
        let is_small = param.ends_with('s');
        if is_small != want_small {
            continue;
        }
        let tc = blk["tc"].as_str();
        let iface = blk["iface"].as_str();
        let det = blk["det"] == "1";
        let key = (param.to_owned(), iface.to_owned(), det);
        let entry = seen.entry(key).or_insert(0);
        if max_per_group.is_some_and(|limit| *entry >= limit) {
            continue;
        }
        *entry += 1;
        let sk_bytes = b64_decode(&blk["sk"]);
        let msg = b64_decode(&blk["msg"]);
        let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
        let rnd_bytes = blk.get("rnd").map(|s| b64_decode(s));

        dispatch_slh!(param, slh => {
            let sk = slh::SigningKey::from_bytes(&sk_bytes)
                .unwrap_or_else(|e| panic!("ACVP {param} sigGen sk failed tc={tc}: {e}"));
            let mut sig_out = vec![0u8; slh::SIG_LEN];
            if iface == "external" {
                let sig_arr: &mut [u8; slh::SIG_LEN] = sig_out.as_mut_slice().try_into().expect("sig len");
                if det {
                    sk.sign_deterministic_into(&msg, &ctx, sig_arr)
                        .unwrap_or_else(|e| panic!("ACVP {param} sigGen ext det failed tc={tc}: {e}"));
                } else {
                    let rnd = rnd_bytes.as_deref().expect("additionalRandomness");
                    let mut rng = FixedRndRng(rnd);
                    sk.sign_into(&msg, &ctx, &mut rng, sig_arr)
                        .unwrap_or_else(|e| panic!("ACVP {param} sigGen ext hedged failed tc={tc}: {e}"));
                }
            } else {
                let opt_rand: Option<[u8; slh::N]> = if det {
                    None
                } else {
                    Some(
                        rnd_bytes
                            .as_deref()
                            .expect("additionalRandomness")
                            .try_into()
                            .expect("opt_rand len"),
                    )
                };
                let sig = slh::hazmat::sign_internal(&sk, &msg, opt_rand.as_ref());
                sig_out.copy_from_slice(sig.as_bytes());
            }

            assert_eq!(
                sha3_hex(&sig_out),
                blk["sig_sha3"],
                "ACVP {param} sigGen mismatch tc={tc} iface={iface} det={det}"
            );
        });
        count += 1;
    }

    count
}

#[test]
fn nist_acvp_fips205_shake_fast_siggen_all_modes_smoke() {
    // Runs 1 vector per (128f/192f/256f x external/internal x det/hedged) = 12 vectors in debug;
    // all 84 `-f` + 84 `-s` = 168 vectors run in release via `--ignored`.
    let count = run_siggen(false, Some(1));
    assert_eq!(count, 12);
}

#[test]
#[ignore = "full 84-vector SLH-DSA-SHAKE-*f SigGen runs in release mode: cargo test -p quantaegis-slh-dsa --release -- --ignored"]
fn nist_acvp_fips205_all_84_shake_fast_siggen_vectors() {
    let count = run_siggen(false, None);
    assert_eq!(count, 84, "expected all 84 SLH-DSA-SHAKE-*f sigGen vectors");
}

#[test]
#[ignore = "full 84-vector SLH-DSA-SHAKE-*s SigGen runs in release mode: cargo test -p quantaegis-slh-dsa --release -- --ignored"]
fn nist_acvp_fips205_all_84_shake_small_siggen_vectors() {
    let count = run_siggen(true, None);
    assert_eq!(count, 84, "expected all 84 SLH-DSA-SHAKE-*s sigGen vectors");
}

fn run_sigver_file(rel_path: &str, expected_count: usize) {
    let blocks = load_blocks(rel_path);
    assert_eq!(blocks.len(), expected_count);

    for blk in &blocks {
        let param = blk["param"].as_str();
        let tc = blk["tc"].as_str();
        let iface = blk["iface"].as_str();
        let expected_ok = blk["passed"] == "1";
        let pk_bytes = b64_decode(&blk["pk"]);
        let msg = b64_decode(&blk["msg"]);
        let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
        let sig_bytes = b64_decode(&blk["sig"]);

        dispatch_slh!(param, slh => {
            let res = slh::VerifyingKey::from_bytes(&pk_bytes).and_then(|pk| {
                if iface == "external" {
                    pk.verify_bytes(&msg, &ctx, &sig_bytes)
                } else {
                    let sig = slh::Signature::from_bytes(&sig_bytes)?;
                    slh::hazmat::verify_internal(&pk, &msg, &sig)
                }
            });
            assert_eq!(
                res.is_ok(),
                expected_ok,
                "ACVP {param} sigVer tc={tc} iface={iface} expected={expected_ok}"
            );
        });
    }
}

#[test]
fn nist_acvp_fips205_all_168_shake_sigver_vectors() {
    run_sigver_file("tests/vectors/acvp_fips205_slhdsa_sigver_fast.txt", 84);
    run_sigver_file("tests/vectors/acvp_fips205_slhdsa_sigver_small.txt", 84);
}
