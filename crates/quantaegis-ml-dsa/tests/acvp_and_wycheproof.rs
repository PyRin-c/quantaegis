//! Official NIST ACVP FIPS 204 (480 non-preHash vectors) and C2SP Wycheproof v1 ML-DSA
//! (1,138 vectors) compliance test suite covering ML-DSA-44, ML-DSA-65, and ML-DSA-87.
//!
//! The Python binding exercises the nine malformed seed lengths that the fixed-size Rust API excludes.
//! Provenance: see `tests/vectors/PROVENANCE.md`.

#![allow(clippy::expect_used, clippy::panic, clippy::too_many_lines)]

#[path = "../../../tests/vector_blocks.rs"]
mod vector_blocks;
use vector_blocks::{b64_decode, load_blocks, to_hex};

use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_sha3::Sha3_256;

/// Deterministic fixed-byte RNG for ACVP / Wycheproof hedged (`rnd`) signature vectors.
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

fn sha3_hex(bytes: &[u8]) -> String {
    to_hex(&Sha3_256::digest(bytes))
}

macro_rules! dispatch_mldsa {
    ($param:expr, $mod_ident:ident => $body:block) => {
        match $param {
            "ML-DSA-44" => {
                use ml_dsa_44 as $mod_ident;
                $body
            }
            "ML-DSA-65" => {
                use ml_dsa_65 as $mod_ident;
                $body
            }
            "ML-DSA-87" => {
                use ml_dsa_87 as $mod_ident;
                $body
            }
            other => panic!("unexpected ML-DSA parameter set: {other}"),
        }
    };
}

#[test]
fn nist_acvp_fips204_all_480_non_prehash_vectors() {
    let blocks = load_blocks("tests/vectors/acvp_fips204_mldsa.txt");
    let mut block_count = 0;

    for blk in blocks {
        block_count += 1;
        let func = blk["fn"].as_str();
        let param = blk["param"].as_str();
        let tc = blk["tc"].as_str();

        dispatch_mldsa!(param, dsa => {
            match func {
                "keyGen" => {
                    let seed: [u8; 32] = b64_decode(&blk["seed"]).try_into().expect("seed len");
                    let (pk, sk) = dsa::hazmat::keygen_internal(&seed);
                    assert_eq!(sha3_hex(pk.as_bytes()), blk["pk_sha3"], "ACVP {param} keyGen pk tc={tc}");
                    assert_eq!(sha3_hex(sk.expose_bytes()), blk["sk_sha3"], "ACVP {param} keyGen sk tc={tc}");
                }
                "sigGen" => {
                    let sk_bytes = b64_decode(&blk["sk"]);
                    let sk = dsa::SigningKey::from_bytes(&sk_bytes)
                        .unwrap_or_else(|e| panic!("ACVP {param} sigGen sk failed tc={tc}: {e}"));
                    let iface = blk["iface"].as_str();
                    let det = blk["det"] == "1";
                    let ext_mu = blk["ext_mu"] == "1";
                    let rnd: [u8; 32] = if det {
                        [0u8; 32]
                    } else {
                        b64_decode(&blk["rnd"]).try_into().expect("rnd len")
                    };

                    let external = (iface == "external").then(|| {
                        let msg = b64_decode(&blk["msg"]);
                        let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
                        (msg, ctx)
                    });
                    let sig = if let Some((msg, ctx)) = &external {
                        if det {
                            sk.sign_deterministic(msg, ctx)
                        } else {
                            let mut rng = FixedRndRng(&rnd);
                            sk.sign(msg, ctx, &mut rng)
                        }
                    } else if ext_mu {
                        let mu: [u8; 64] = b64_decode(&blk["mu"]).try_into().expect("mu len");
                        dsa::hazmat::sign_mu_internal(&sk, &mu, &rnd)
                    } else {
                        let msg = b64_decode(&blk["msg"]);
                        dsa::hazmat::sign_internal(&sk, &msg, &rnd)
                    }
                    .unwrap_or_else(|e| panic!("ACVP {param} sigGen failed tc={tc}: {e}"));

                    if let Some((msg, ctx)) = external {
                        let mut workspace = vec![u32::MAX; dsa::SIGNING_WORKSPACE_WORDS];
                        let mut cached = [0; dsa::SIG_LEN];
                        sk.sign_into_with_workspace(
                            &msg,
                            &ctx,
                            &mut FixedRndRng(&rnd),
                            &mut cached,
                            &mut workspace,
                        )
                        .unwrap_or_else(|e| panic!("ACVP {param} workspace sigGen tc={tc}: {e}"));
                        assert_eq!(&cached, sig.as_bytes(), "ACVP {param} workspace tc={tc}");
                    }

                    assert_eq!(
                        sha3_hex(sig.as_bytes()),
                        blk["sig_sha3"],
                        "ACVP {param} sigGen mismatch tc={tc} iface={iface} det={det} ext_mu={ext_mu}"
                    );
                }
                "sigVer" => {
                    let pk_bytes = b64_decode(&blk["pk"]);
                    let sig_bytes = b64_decode(&blk["sig"]);
                    let iface = blk["iface"].as_str();
                    let ext_mu = blk["ext_mu"] == "1";
                    let expected_ok = blk["passed"] == "1";

                    let res = dsa::VerifyingKey::from_bytes(&pk_bytes).and_then(|pk| {
                        let sig = dsa::Signature::from_bytes(&sig_bytes)?;
                        if iface == "external" {
                            let msg = b64_decode(&blk["msg"]);
                            let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
                            pk.verify(&msg, &ctx, &sig)
                        } else if ext_mu {
                            let mu: [u8; 64] = b64_decode(&blk["mu"]).try_into().expect("mu len");
                            dsa::hazmat::verify_mu_internal(&pk, &mu, &sig)
                        } else {
                            let msg = b64_decode(&blk["msg"]);
                            dsa::hazmat::verify_internal(&pk, &msg, &sig)
                        }
                    });

                    assert_eq!(
                        res.is_ok(),
                        expected_ok,
                        "ACVP {param} sigVer tc={tc} iface={iface} ext_mu={ext_mu} expected={expected_ok}"
                    );
                }
                other => panic!("unexpected ACVP ML-DSA fn: {other}"),
            }
        });
    }
    assert_eq!(block_count, 480);
}

#[test]
fn wycheproof_v1_mldsa_fixed_size_seed_api() {
    let blocks = load_blocks("tests/vectors/wycheproof_mldsa.txt");

    let mut cur_suite = String::new();
    let mut cur_param = String::new();
    let mut cur_public_key = Vec::new();
    let mut cur_secret_key = Vec::new();
    let mut cur_seed = Vec::new();
    let mut cur_pk_sha3: Option<String> = None;
    let mut test_count = 0usize;
    let mut binding_cases = 0;

    for blk in blocks {
        if blk["kind"] == "group" {
            cur_suite = blk["suite"].clone();
            cur_param = blk["param"].clone();
            cur_public_key = blk.get("pk").map(|s| b64_decode(s)).unwrap_or_default();
            cur_secret_key = blk.get("sk").map(|s| b64_decode(s)).unwrap_or_default();
            cur_seed = blk.get("seed").map(|s| b64_decode(s)).unwrap_or_default();
            cur_pk_sha3 = blk.get("pk_sha3").cloned();
            continue;
        }

        assert_eq!(blk["kind"], "test");
        let tc = blk["tc"].as_str();
        let result = blk["result"].as_str();
        let flags = blk["flags"].as_str();
        let param = cur_param.as_str();
        let is_internal = flags.split(',').any(|f| f == "Internal");

        dispatch_mldsa!(param, dsa => {
            match cur_suite.as_str() {
                "verify" => {
                    let sig_bytes = b64_decode(&blk["sig"]);
                    let res = dsa::VerifyingKey::from_bytes(&cur_public_key).and_then(|pk| {
                        let sig = dsa::Signature::from_bytes(&sig_bytes)?;
                        if let Some(mu_b64) = blk.get("mu") {
                            let mu: [u8; 64] = b64_decode(mu_b64)
                                .try_into()
                                .map_err(|_| Error::InvalidSignature)?;
                            dsa::hazmat::verify_mu_internal(&pk, &mu, &sig)
                        } else {
                            let msg = blk.get("msg").map(|s| b64_decode(s)).unwrap_or_default();
                            let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
                            pk.verify(&msg, &ctx, &sig)
                        }
                    });
                    if result == "valid" {
                        assert_eq!(res, Ok(()), "WP {param} verify valid tc={tc} flags={flags}");
                    } else {
                        assert!(res.is_err(), "WP {param} verify invalid tc={tc} flags={flags} accepted!");
                    }
                }
                "sign_seed" => {
                    let rnd: [u8; 32] = blk
                        .get("rnd")
                        .map_or([0u8; 32], |s| b64_decode(s).try_into().expect("rnd len"));
                    let has_rnd = blk.contains_key("rnd");

                    if cur_seed.len() != 32 {
                        assert_eq!(result, "invalid");
                        binding_cases += 1;
                        continue; // Exercised in python/tests/test_wycheproof_seeds.py.
                    }
                    let sig_res = {
                        let seed_arr: [u8; 32] = cur_seed.as_slice().try_into().expect("seed");
                        let (pk, sk) = dsa::hazmat::keygen_internal(&seed_arr);
                        if let Some(ref exp_pk) = cur_pk_sha3 {
                            assert_eq!(sha3_hex(pk.as_bytes()), *exp_pk, "WP {param} sign_seed pk tc={tc}");
                        }
                        if is_internal {
                            let mu: [u8; 64] = b64_decode(&blk["mu"]).try_into().expect("mu");
                            dsa::hazmat::sign_mu_internal(&sk, &mu, &rnd)
                        } else {
                            let msg = blk.get("msg").map(|s| b64_decode(s)).unwrap_or_default();
                            let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
                            if has_rnd {
                                let mut rng = FixedRndRng(&rnd);
                                sk.sign(&msg, &ctx, &mut rng)
                            } else {
                                sk.sign_deterministic(&msg, &ctx)
                            }
                        }
                    };

                    if result == "valid" {
                        let sig = sig_res
                            .unwrap_or_else(|e| panic!("WP {param} sign_seed valid tc={tc} failed: {e}"));
                        assert_eq!(
                            sha3_hex(sig.as_bytes()),
                            blk["sig_sha3"],
                            "WP {param} sign_seed sig mismatch tc={tc} flags={flags}"
                        );
                    } else {
                        assert!(
                            sig_res.is_err(),
                            "WP {param} sign_seed invalid tc={tc} flags={flags} unexpectedly succeeded"
                        );
                    }
                }
                "sign_noseed" => {
                    let rnd: [u8; 32] = blk
                        .get("rnd")
                        .map_or([0u8; 32], |s| b64_decode(s).try_into().expect("rnd len"));
                    let has_rnd = blk.contains_key("rnd");

                    let sig_res = dsa::SigningKey::from_bytes(&cur_secret_key).and_then(|sk| {
                        if is_internal {
                            let mu: [u8; 64] = b64_decode(&blk["mu"]).try_into().expect("mu");
                            dsa::hazmat::sign_mu_internal(&sk, &mu, &rnd)
                        } else {
                            let msg = blk.get("msg").map(|s| b64_decode(s)).unwrap_or_default();
                            let ctx = blk.get("ctx").map(|s| b64_decode(s)).unwrap_or_default();
                            if has_rnd {
                                let mut rng = FixedRndRng(&rnd);
                                sk.sign(&msg, &ctx, &mut rng)
                            } else {
                                sk.sign_deterministic(&msg, &ctx)
                            }
                        }
                    });

                    if result == "valid" {
                        let sig = sig_res
                            .unwrap_or_else(|e| panic!("WP {param} sign_noseed valid tc={tc} failed: {e}"));
                        assert_eq!(
                            sha3_hex(sig.as_bytes()),
                            blk["sig_sha3"],
                            "WP {param} sign_noseed sig mismatch tc={tc} flags={flags}"
                        );
                    } else {
                        assert!(
                            sig_res.is_err(),
                            "WP {param} sign_noseed invalid tc={tc} flags={flags} unexpectedly succeeded"
                        );
                    }
                }
                other => panic!("unexpected Wycheproof ML-DSA suite: {other}"),
            }
        });
        test_count += 1;
    }

    assert_eq!(test_count, 1129);
    assert_eq!(binding_cases, 9);
}
