//! Black-box FIPS 140-3 Level 1 compliance integration tests for `quantaegis-fips`.
//!
//! Exercises the complete public API surface without relying on internal test hooks:
//! - Management services (`show_status`, `show_version`, `perform_self_test`,
//!   `perform_full_self_test`, `zeroize_all`, `destroy_handle`)
//! - FIPS 180-4 (`SHA-256`), FIPS 202 (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`),
//!   FIPS 198-1 (`HMAC-SHA-256` KeyGen/MAC/Verify)
//! - FIPS 203 / SP 800-227 (`ML-KEM-512/768/1024`, static & single-use ephemeral)
//! - FIPS 204 (`ML-DSA-44/65/87`) and FIPS 205 (`SLH-DSA-SHAKE-128/192/256 (s/f)`)
//! - Normal input error preservation vs fatal integrity / parent-RBG / periodic self-test lockout
//! - Cross-instance handle isolation and handle-table exhaustion

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use quantaegis_core::Error;
use quantaegis_fips::{
    FipsConfig, FipsModule, FipsModuleState, IntegrityVerifier, KemKeyUsage, KeyAlgorithm,
    KeyUsage, MODULE_NAME, MlDsaParam, MlKemParam, ParentRbgSource,
    REQUIRED_PARENT_SECURITY_STRENGTH_BITS, ServiceIndicator, SlhDsaParam, TARGET_SECURITY_LEVEL,
};

struct TestIntegrity {
    fail: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

impl TestIntegrity {
    fn ok() -> (Self, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let fail = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                fail: Arc::clone(&fail),
                calls: Arc::clone(&calls),
            },
            fail,
            calls,
        )
    }
}

impl IntegrityVerifier for TestIntegrity {
    fn verify_integrity(&mut self) -> quantaegis_core::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            Err(Error::SelfTestFailed)
        } else {
            Ok(())
        }
    }
}

struct TestParentRbg {
    fail_after: usize,
    calls: Arc<AtomicUsize>,
    state: u64,
}

impl TestParentRbg {
    fn ok(seed: u64) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                fail_after: usize::MAX,
                calls: Arc::clone(&calls),
                state: seed,
            },
            calls,
        )
    }

    fn failing_after(seed: u64, fail_after: usize) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                fail_after,
                calls: Arc::clone(&calls),
                state: seed,
            },
            calls,
        )
    }
}

impl ParentRbgSource for TestParentRbg {
    fn fill_seed(
        &mut self,
        dest: &mut [u8],
        requested_security_strength_bits: u16,
    ) -> quantaegis_core::Result<usize> {
        let c = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        assert_eq!(
            requested_security_strength_bits,
            REQUIRED_PARENT_SECURITY_STRENGTH_BITS
        );
        if c > self.fail_after {
            return Err(Error::RngFailure);
        }
        for b in dest.iter_mut() {
            self.state = self
                .state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (self.state >> 56) as u8;
        }
        Ok(dest.len())
    }
}

fn new_operational_module(seed: u64) -> FipsModule<TestIntegrity, TestParentRbg> {
    let (integrity, _, _) = TestIntegrity::ok();
    let (parent, _) = TestParentRbg::ok(seed);
    let mut m = FipsModule::new(integrity, parent, FipsConfig::default()).expect("valid config");
    m.init().expect("init succeeds");
    m
}

#[test]
fn management_services_and_gating_across_lifecycle() {
    let (integrity, fail_int, int_calls) = TestIntegrity::ok();
    let (parent, rbg_calls) = TestParentRbg::ok(0x1234_5678);
    let mut m = FipsModule::new(integrity, parent, FipsConfig::default()).expect("new");

    let ver = m.show_version();
    assert_eq!(ver.name, MODULE_NAME);
    assert_eq!(ver.security_level, TARGET_SECURITY_LEVEL);
    assert_eq!(m.show_status().state, FipsModuleState::Uninitialized);

    // Approved services MUST refuse before init().
    let mut digest = [0xAAu8; 32];
    assert_eq!(m.sha256(b"abc", &mut digest), Err(Error::SelfTestFailed));
    assert_eq!(digest, [0xAAu8; 32]);

    m.init().expect("init");
    assert_eq!(int_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rbg_calls.load(Ordering::SeqCst), 1);
    assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);
    assert!(m.show_status().approved_mode);

    // On-demand self-test preserves handles.
    let (h, _) = m.hmac_sha256_keygen().expect("hmac keygen");
    m.perform_self_test().expect("on-demand self-test");
    assert_eq!(int_calls.load(Ordering::SeqCst), 2);
    assert_eq!(m.show_status().active_handles, 1);

    let mut tag = [0u8; 32];
    m.hmac_sha256_mac(h, b"msg", &mut tag)
        .expect("handle survived self-test");

    // Zeroize wipes handles & requires re-init.
    m.zeroize_all().expect("zeroize_all");
    assert_eq!(m.show_status().state, FipsModuleState::Zeroized);
    assert_eq!(m.show_status().active_handles, 0);
    assert_eq!(
        m.hmac_sha256_mac(h, b"msg", &mut tag),
        Err(Error::SelfTestFailed)
    );

    m.init().expect("re-init from Zeroized");
    assert_eq!(
        m.hmac_sha256_mac(h, b"msg", &mut tag),
        Err(Error::PolicyViolation)
    );

    // Integrity failure during on-demand self-test permanently locks ErrorState.
    fail_int.store(true, Ordering::SeqCst);
    assert_eq!(m.perform_self_test(), Err(Error::SelfTestFailed));
    assert_eq!(m.show_status().state, FipsModuleState::ErrorState);

    fail_int.store(false, Ordering::SeqCst);
    assert_eq!(m.init(), Err(Error::ModuleInErrorState));
    assert_eq!(m.zeroize_all(), Err(Error::ModuleInErrorState));
    assert_eq!(
        m.sha256(b"abc", &mut digest),
        Err(Error::ModuleInErrorState)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn approved_hash_xof_and_hmac_services() {
    let mut m = new_operational_module(0xABCD_0001);

    // SHA-256("abc")
    let mut d256 = [0u8; 32];
    let ind = m.sha256(b"abc", &mut d256).expect("sha256");
    assert_eq!(
        ind,
        ServiceIndicator::Approved {
            standard: "FIPS 180-4"
        }
    );
    assert_eq!(
        d256,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );

    // SHA3-256(""), SHA3-512(""), SHAKE128("abc", 32), SHAKE256("abc", 48)
    // Pre-fill every output buffer with a 0xAA sentinel and assert exact full-length NIST KATs.
    let mut s3_256 = [0xAAu8; 32];
    assert_eq!(
        m.sha3_256(b"", &mut s3_256).expect("sha3_256"),
        ServiceIndicator::Approved {
            standard: "FIPS 202"
        }
    );
    assert_eq!(
        s3_256,
        [
            0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
            0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
            0x80, 0xf8, 0x43, 0x4a,
        ]
    );

    let mut s3_512 = [0xAAu8; 64];
    assert_eq!(
        m.sha3_512(b"", &mut s3_512).expect("sha3_512"),
        ServiceIndicator::Approved {
            standard: "FIPS 202"
        }
    );
    assert_eq!(
        s3_512,
        [
            0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a,
            0x75, 0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1,
            0x47, 0x5c, 0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3,
            0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
            0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26,
        ]
    );

    let mut x128 = [0xAAu8; 32];
    assert_eq!(
        m.shake128(b"abc", &mut x128).expect("shake128"),
        ServiceIndicator::Approved {
            standard: "FIPS 202"
        }
    );
    assert_eq!(
        x128,
        [
            0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c, 0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb,
            0xcb, 0xa7, 0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f, 0x97, 0xb8, 0x33, 0x51,
            0x94, 0x0f, 0x2c, 0xc8,
        ]
    );

    let mut x256 = [0xAAu8; 48];
    assert_eq!(
        m.shake256(b"abc", &mut x256).expect("shake256"),
        ServiceIndicator::Approved {
            standard: "FIPS 202"
        }
    );
    assert_eq!(
        x256,
        [
            0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4,
            0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37,
            0xe7, 0x8b, 0x57, 0x39, 0xd5, 0xa1, 0x5b, 0xef, 0x18, 0x6a, 0x53, 0x86, 0xc7, 0x57,
            0x44, 0xc0, 0x52, 0x7e, 0x1f, 0xaa,
        ]
    );

    // HMAC-SHA-256 KeyGen / MAC / Verify
    let (h, ind_kg) = m.hmac_sha256_keygen().expect("hmac keygen");
    assert_eq!(h.algorithm(), KeyAlgorithm::HmacSha256);
    assert_eq!(h.usage(), KeyUsage::HmacSha256);
    assert_eq!(
        ind_kg,
        ServiceIndicator::Approved {
            standard: "FIPS 198-1 / SP 800-133 Rev. 2"
        }
    );

    let mut tag = [0u8; 32];
    m.hmac_sha256_mac(h, b"fips-198-1-message", &mut tag)
        .expect("hmac mac");
    m.hmac_sha256_verify(h, b"fips-198-1-message", &tag)
        .expect("hmac verify ok");

    // Tampered tag returns InvalidSignature while keeping OperationalApproved!
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert_eq!(
        m.hmac_sha256_verify(h, b"fips-198-1-message", &bad_tag),
        Err(Error::InvalidSignature)
    );
    assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);

    m.destroy_handle(h).expect("destroy hmac handle");
    assert_eq!(
        m.hmac_sha256_mac(h, b"fips-198-1-message", &mut tag),
        Err(Error::PolicyViolation)
    );
}

#[test]
fn approved_ml_kem_static_ephemeral_and_error_handling() {
    let mut m = new_operational_module(0xABCD_0002);

    for param in [
        MlKemParam::MlKem512,
        MlKemParam::MlKem768,
        MlKemParam::MlKem1024,
    ] {
        // 1. Static keygen + encaps + reusable decaps + implicit rejection on tampered ct.
        let mut ek = vec![0u8; param.ek_len()];
        let (h_static, ind) = m
            .ml_kem_keygen(param, KemKeyUsage::Static, &mut ek)
            .expect("static keygen");
        assert_eq!(h_static.algorithm(), param.algorithm());
        assert_eq!(h_static.usage(), KeyUsage::MlKemStatic);
        assert_eq!(
            ind,
            ServiceIndicator::Approved {
                standard: "FIPS 203 / SP 800-227"
            }
        );

        let mut ct = vec![0u8; param.ct_len()];
        let mut ss_enc = [0u8; 32];
        m.ml_kem_encaps(param, &ek, &mut ct, &mut ss_enc)
            .expect("encaps");

        let mut ss_dec1 = [0u8; 32];
        let mut ss_dec2 = [0u8; 32];
        m.ml_kem_decaps(h_static, &ct, &mut ss_dec1)
            .expect("static decaps #1");
        m.ml_kem_decaps(h_static, &ct, &mut ss_dec2)
            .expect("static decaps #2");
        assert_eq!(ss_enc, ss_dec1);
        assert_eq!(ss_enc, ss_dec2);

        // Static handle MUST be rejected by ephemeral decaps!
        let mut ss_wrong = [0xEEu8; 32];
        assert_eq!(
            m.ml_kem_decaps_ephemeral(h_static, &ct, &mut ss_wrong),
            Err(Error::PolicyViolation)
        );
        assert_eq!(ss_wrong, [0xEEu8; 32]);

        // Implicit rejection on valid-length mutated ciphertext returns distinct shared secret.
        let mut ct_bad = ct.clone();
        ct_bad[0] ^= 0x80;
        let mut ss_rej = [0u8; 32];
        m.ml_kem_decaps(h_static, &ct_bad, &mut ss_rej)
            .expect("implicit rejection succeeds");
        assert_ne!(ss_rej, ss_enc);

        // Invalid ciphertext length is a normal error (does not lock module).
        assert!(matches!(
            m.ml_kem_decaps(h_static, &ct[..ct.len() - 1], &mut ss_wrong),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);

        // Invalid encapsulation key (modulus violation: 0xFF bytes) is a normal error.
        let bad_ek = vec![0xFFu8; param.ek_len()];
        let previous_ct = ct.clone();
        assert_eq!(
            m.ml_kem_encaps(param, &bad_ek, &mut ct, &mut ss_wrong),
            Err(Error::InvalidEncapsulationKey)
        );
        assert_eq!(ct, previous_ct);
        assert_eq!(ss_wrong, [0xEE; 32]);
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);

        // 2. Ephemeral single-use keygen + rejection by static decaps + single-use consumption.
        let mut ek_eph = vec![0u8; param.ek_len()];
        let (h_eph, _) = m
            .ml_kem_keygen(param, KemKeyUsage::Ephemeral, &mut ek_eph)
            .expect("ephemeral keygen");
        assert_eq!(h_eph.usage(), KeyUsage::MlKemEphemeral);

        let mut ct_eph = vec![0u8; param.ct_len()];
        let mut ss_eph_enc = [0u8; 32];
        m.ml_kem_encaps(param, &ek_eph, &mut ct_eph, &mut ss_eph_enc)
            .expect("ephemeral encaps");

        // Ephemeral key MUST be rejected by static ml_kem_decaps (and still remain alive for ephemeral call).
        assert_eq!(
            m.ml_kem_decaps(h_eph, &ct_eph, &mut ss_wrong),
            Err(Error::PolicyViolation)
        );
        assert_eq!(ss_wrong, [0xEEu8; 32]);

        // First ml_kem_decaps_ephemeral succeeds and destroys the key.
        let mut ss_eph_dec = [0u8; 32];
        m.ml_kem_decaps_ephemeral(h_eph, &ct_eph, &mut ss_eph_dec)
            .expect("ephemeral decaps #1");
        assert_eq!(ss_eph_enc, ss_eph_dec);

        // Second attempt MUST fail because handle was unconditionally destroyed!
        assert_eq!(
            m.ml_kem_decaps_ephemeral(h_eph, &ct_eph, &mut ss_wrong),
            Err(Error::PolicyViolation)
        );

        // Ephemeral key is ALSO unconditionally destroyed if first decaps attempt passes bad ct len.
        let (h_eph_bad, _) = m
            .ml_kem_keygen(param, KemKeyUsage::Ephemeral, &mut ek_eph)
            .expect("ephemeral keygen #2");
        assert!(matches!(
            m.ml_kem_decaps_ephemeral(h_eph_bad, &ct_eph[..10], &mut ss_wrong),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(ss_wrong, [0xEE; 32]);
        assert_eq!(
            m.ml_kem_decaps_ephemeral(h_eph_bad, &ct_eph, &mut ss_wrong),
            Err(Error::PolicyViolation)
        );

        m.destroy_handle(h_static).expect("cleanup static");
    }
    assert_eq!(m.show_status().active_handles, 0);
}

#[test]
fn approved_ml_dsa_all_parameter_sets_and_error_handling() {
    let mut m = new_operational_module(0xABCD_0003);

    for param in [
        MlDsaParam::MlDsa44,
        MlDsaParam::MlDsa65,
        MlDsaParam::MlDsa87,
    ] {
        let mut vk = vec![0u8; param.pk_len()];
        let (h_sk, ind) = m.ml_dsa_keygen(param, &mut vk).expect("ml-dsa keygen");
        assert_eq!(h_sk.algorithm(), param.algorithm());
        assert_eq!(h_sk.usage(), KeyUsage::MlDsaSigning);
        assert_eq!(
            ind,
            ServiceIndicator::Approved {
                standard: "FIPS 204"
            }
        );

        let mut sig = vec![0u8; param.sig_len()];
        m.ml_dsa_sign(h_sk, b"fips-204-payload", b"ctx-v1", &mut sig)
            .expect("ml-dsa sign");
        m.ml_dsa_verify(param, &vk, b"fips-204-payload", b"ctx-v1", &sig)
            .expect("ml-dsa verify ok");

        // Wrong context or tampered message returns InvalidSignature while keeping OperationalApproved.
        assert_eq!(
            m.ml_dsa_verify(param, &vk, b"fips-204-payload", b"ctx-v2", &sig),
            Err(Error::InvalidSignature)
        );
        let long_ctx = [0x41u8; 256];
        // The service checks the context first, then the encoded key and signature.
        assert!(matches!(
            m.ml_dsa_verify(param, &[], b"msg", &long_ctx, &[]),
            Err(Error::ContextTooLong { .. })
        ));
        assert_eq!(
            m.ml_dsa_verify(param, &[], b"msg", b"", &[]),
            Err(Error::InvalidLength {
                expected: param.pk_len(),
                actual: 0
            })
        );
        assert_eq!(
            m.ml_dsa_verify(param, &vk, b"msg", b"", &[]),
            Err(Error::InvalidLength {
                expected: param.sig_len(),
                actual: 0
            })
        );
        assert_eq!(
            m.ml_dsa_sign(h_sk, b"msg", &long_ctx, &mut sig),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256
            })
        );
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);

        m.destroy_handle(h_sk).expect("destroy sk");
    }
}

#[test]
fn approved_slh_dsa_all_6_parameter_sets_and_error_handling() {
    let mut m = new_operational_module(0xABCD_0004);

    for param in [
        SlhDsaParam::Shake128s,
        SlhDsaParam::Shake128f,
        SlhDsaParam::Shake192s,
        SlhDsaParam::Shake192f,
        SlhDsaParam::Shake256s,
        SlhDsaParam::Shake256f,
    ] {
        let mut vk = vec![0u8; param.pk_len()];
        let (h_sk, ind) = m.slh_dsa_keygen(param, &mut vk).expect("slh-dsa keygen");
        assert_eq!(h_sk.algorithm(), param.algorithm());
        assert_eq!(h_sk.usage(), KeyUsage::SlhDsaSigning);
        assert_eq!(
            ind,
            ServiceIndicator::Approved {
                standard: "FIPS 205"
            }
        );

        let mut sig = vec![0u8; param.sig_len()];
        m.slh_dsa_sign(h_sk, b"fips-205-payload", b"ctx-slh", &mut sig)
            .expect("slh-dsa sign");
        m.slh_dsa_verify(param, &vk, b"fips-205-payload", b"ctx-slh", &sig)
            .expect("slh-dsa verify ok");

        // Tampered signature returns InvalidSignature while keeping OperationalApproved.
        sig[0] ^= 0x01;
        assert_eq!(
            m.slh_dsa_verify(param, &vk, b"fips-205-payload", b"ctx-slh", &sig),
            Err(Error::InvalidSignature)
        );
        assert_eq!(m.show_status().state, FipsModuleState::OperationalApproved);

        m.destroy_handle(h_sk).expect("destroy slh sk");
    }
}

#[test]
fn public_output_callbacks_are_single_commit_and_keep_errors_private() {
    let mut m = new_operational_module(0xA11C_E000);
    let p = MlKemParam::MlKem768;
    let mut ek = vec![0; p.ek_len()];
    let mut ct = vec![0; p.ct_len()];
    let mut ss = [0xa5; 32];
    let mut calls = 0;
    let (h, _) = m
        .ml_kem_keygen_with(p, KemKeyUsage::Static, ek.len(), |key| {
            ek.copy_from_slice(key);
            calls += 1;
        })
        .expect("keygen");
    assert!(
        m.ml_kem_encaps_with(p, &ek, ct.len() - 1, &mut ss, |_| calls += 1)
            .is_err()
    );
    assert!(
        m.ml_kem_encaps_with(p, &ek[..ek.len() - 1], ct.len(), &mut ss, |_| calls += 1)
            .is_err()
    );
    assert_eq!(ss, [0xa5; 32]);
    m.ml_kem_encaps_with(p, &ek, ct.len(), &mut ss, |bytes| {
        ct.copy_from_slice(bytes);
        calls += 1;
    })
    .expect("encaps");
    let mut recovered = [0; 32];
    m.ml_kem_decaps(h, &ct, &mut recovered).expect("decaps");
    assert!(
        ss.as_slice() == recovered.as_slice(),
        "shared secret mismatch"
    );
    m.destroy_handle(h).expect("destroy");
    assert_eq!(calls, 2);

    let p = MlDsaParam::MlDsa65;
    let mut vk = vec![0; p.pk_len()];
    let (h, _) = m
        .ml_dsa_keygen_with(p, vk.len(), |key| {
            vk.copy_from_slice(key);
            calls += 1;
        })
        .expect("keygen");
    let mut sig = vec![0; p.sig_len()];
    let stage = vec![0x7b; sig.len()];
    let original = stage.as_ptr();
    m.ml_dsa_sign_staged(h, b"message", b"", stage, |bytes| {
        assert_eq!(original, bytes.as_ptr());
        sig.copy_from_slice(bytes);
        calls += 1;
    })
    .expect("sign");
    m.ml_dsa_verify(p, &vk, b"message", b"", &sig)
        .expect("verify");
    assert!(
        m.ml_dsa_sign_staged(h, b"", &[0; 256], vec![0; sig.len()], |_| calls += 1)
            .is_err()
    );
    assert!(
        m.ml_dsa_sign_staged(h, b"", b"", vec![0; sig.len() - 1], |_| calls += 1)
            .is_err()
    );
    m.destroy_handle(h).expect("destroy");
    assert!(
        m.ml_dsa_sign_staged(h, b"", b"", vec![0; sig.len()], |_| calls += 1)
            .is_err()
    );
    assert_eq!(calls, 4);
    assert_eq!(m.show_status().active_handles, 0);
}

#[test]
#[allow(clippy::panic)] // Inject a failure inside the output callback.
fn keygen_callback_unwind_leaves_no_registered_key() {
    let mut m = new_operational_module(0xA11C_E001);
    let p = MlKemParam::MlKem512;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = m.ml_kem_keygen_with(p, KemKeyUsage::Static, p.ek_len(), |_| {
            panic!("simulated sink failure");
        });
    }));
    assert!(result.is_err());
    assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
    assert_eq!(m.show_status().active_handles, 0);
}

#[test]
fn staged_slh_dsa_reuses_storage_and_only_commits_after_success() {
    let mut m = new_operational_module(0xABCD_0005);
    let p = SlhDsaParam::Shake256f;
    let mut vk = vec![0; p.pk_len()];
    let (h, _) = m.slh_dsa_keygen(p, &mut vk).expect("generate");
    let buf = vec![0xa5; p.sig_len()];
    let ptr = buf.as_ptr();
    let mut sig = vec![0; p.sig_len()];
    let ind = m
        .slh_dsa_sign_staged(h, b"msg", b"ctx", buf, |result| {
            assert_eq!(ptr, result.as_ptr());
            sig.copy_from_slice(result);
        })
        .expect("sign");
    assert_eq!(
        ind,
        ServiceIndicator::Approved {
            standard: "FIPS 205"
        }
    );
    m.slh_dsa_verify(p, &vk, b"msg", b"ctx", &sig)
        .expect("verify");
    let mut called = false;
    let mut attempt = |m: &mut FipsModule<TestIntegrity, TestParentRbg>, ctx: &[u8], len| {
        m.slh_dsa_sign_staged(h, b"msg", ctx, vec![0; len], |_| called = true)
    };
    assert_eq!(
        attempt(&mut m, &[], p.sig_len() - 1),
        Err(Error::InvalidLength {
            expected: p.sig_len(),
            actual: p.sig_len() - 1,
        })
    );
    assert_eq!(
        attempt(&mut m, &[1; 256], p.sig_len()),
        Err(Error::ContextTooLong {
            max: 255,
            actual: 256,
        })
    );
    m.destroy_handle(h).expect("destroy");
    assert_eq!(
        attempt(&mut m, &[], p.sig_len()),
        Err(Error::PolicyViolation)
    );
    assert!(!called);
}

#[test]
fn cross_instance_handle_rejection_table_full_and_runtime_parent_rbg_failure() {
    // 1. Cross-instance handle confusion rejected cleanly.
    let mut m1 = new_operational_module(0x1111);
    let mut m2 = new_operational_module(0x2222);
    let (h1, _) = m1.hmac_sha256_keygen().expect("m1 keygen");
    let (_h2, _) = m2.hmac_sha256_keygen().expect("m2 keygen");
    let mut tag = [0xAAu8; 32];
    assert_eq!(
        m2.hmac_sha256_mac(h1, b"x", &mut tag),
        Err(Error::PolicyViolation)
    );
    assert_eq!(tag, [0xAAu8; 32]);
    assert_eq!(m2.destroy_handle(h1), Err(Error::PolicyViolation));
    assert_eq!(m2.show_status().state, FipsModuleState::OperationalApproved);

    // 2. Handle table exhaustion is a normal error that preserves OperationalApproved & handles.
    let (int_small, _, _) = TestIntegrity::ok();
    let (rbg_small, _) = TestParentRbg::ok(0x3333);
    let mut m_small = FipsModule::new(
        int_small,
        rbg_small,
        FipsConfig {
            max_handles: 1,
            periodic_self_test_interval: 10_000,
        },
    )
    .expect("cfg");
    m_small.init().expect("init");
    let (h_only, _) = m_small.hmac_sha256_keygen().expect("slot 0");
    assert_eq!(m_small.hmac_sha256_keygen(), Err(Error::PolicyViolation));
    assert_eq!(
        m_small.show_status().state,
        FipsModuleState::OperationalApproved
    );
    m_small
        .hmac_sha256_mac(h_only, b"still-alive", &mut tag)
        .expect("existing handle intact");

    // 3. Runtime parent RBG failure during automatic 32 B reseed locks ErrorState & wipes handles.
    let (int_rbg, _, _) = TestIntegrity::ok();
    let (rbg_fail, rbg_calls) = TestParentRbg::failing_after(0x4444, 1);
    let mut m_fail = FipsModule::new(int_rbg, rbg_fail, FipsConfig::default()).expect("cfg");
    m_fail.init().expect("init (call #1)");
    assert_eq!(rbg_calls.load(Ordering::SeqCst), 1);

    let (h_keep, _) = m_fail.hmac_sha256_keygen().expect("live handle");
    // Draw 16,384 B via repeated ML-KEM-512 encaps (32 B each -> 512 calls = 16,384 B)
    // until reseed triggers on call #2 and fails!
    let mut ek = vec![0u8; MlKemParam::MlKem512.ek_len()];
    let (h_kem, _) = m_fail
        .ml_kem_keygen(MlKemParam::MlKem512, KemKeyUsage::Static, &mut ek)
        .expect("kem keygen");
    let mut ct = vec![0u8; MlKemParam::MlKem512.ct_len()];
    let mut ss = [0xDDu8; 32];
    let mut hit_err = None;
    for _ in 0..600 {
        ct.fill(0xCC);
        ss.fill(0xDD);
        match m_fail.ml_kem_encaps(MlKemParam::MlKem512, &ek, &mut ct, &mut ss) {
            Ok(_) => {}
            Err(e) => {
                hit_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(hit_err, Some(Error::RngFailure));
    assert!(ct.iter().all(|&b| b == 0xCC));
    assert_eq!(ss, [0xDDu8; 32]);
    assert_eq!(m_fail.show_status().state, FipsModuleState::ErrorState);
    assert_eq!(m_fail.show_status().active_handles, 0);
    assert_eq!(
        m_fail.destroy_handle(h_keep),
        Err(Error::ModuleInErrorState)
    );
    assert_eq!(m_fail.destroy_handle(h_kem), Err(Error::ModuleInErrorState));
}

#[test]
fn scheduled_periodic_self_test_failure_through_integrity_verifier_locks_module() {
    let (integrity, fail_int, int_calls) = TestIntegrity::ok();
    let (parent, _) = TestParentRbg::ok(0x5555);
    let mut m = FipsModule::new(
        integrity,
        parent,
        FipsConfig {
            max_handles: 8,
            periodic_self_test_interval: 2,
        },
    )
    .expect("cfg");
    m.init().expect("init");
    assert_eq!(int_calls.load(Ordering::SeqCst), 1);

    let (h_hmac, _) = m.hmac_sha256_keygen().expect("op 1");
    let mut digest = [0u8; 32];
    m.sha256(b"op2", &mut digest).expect("op 2");
    assert_eq!(int_calls.load(Ordering::SeqCst), 1);

    // Op 3 triggers production periodic perform_self_test() -> passes, preserving handle.
    m.sha256(b"op3", &mut digest).expect("op 3 periodic pass");
    assert_eq!(int_calls.load(Ordering::SeqCst), 2);
    assert_eq!(m.show_status().active_handles, 1);

    // Op 4 completes, then real IntegrityVerifier fails on op 5's scheduled self-test!
    m.sha256(b"op4", &mut digest).expect("op 4");
    fail_int.store(true, Ordering::SeqCst);
    let mut out_sentinel = [0x9Bu8; 32];
    assert_eq!(
        m.sha256(b"op5", &mut out_sentinel),
        Err(Error::SelfTestFailed)
    );
    assert_eq!(int_calls.load(Ordering::SeqCst), 3);
    assert_eq!(out_sentinel, [0x9Bu8; 32]);
    assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
    assert_eq!(m.show_status().active_handles, 0);
    assert_eq!(m.destroy_handle(h_hmac), Err(Error::ModuleInErrorState));
    assert_eq!(m.init(), Err(Error::ModuleInErrorState));
}

#[test]
fn shake_streaming_matches_oneshot_across_chunk_and_rate_boundaries() {
    let mut m = new_operational_module(0x5A4E_0001);
    let messages: [&[u8]; 3] = [b"", b"abc", &[0xA3u8; 200]];
    let lengths = [
        0usize, 1, 32, 48, 127, 128, 129, 136, 168, 256, 1023, 1024, 1025, 2048, 4097,
    ];

    let max_len = *lengths.iter().max().expect("nonempty length list");
    let mut reference = vec![0u8; max_len];
    let mut output = vec![0u8; max_len];
    for msg in messages {
        for &len in &lengths {
            // SHAKE128: slice API and streaming API both match reference one-shot XOF.
            let expected = &mut reference[..len];
            expected.fill(0);
            quantaegis_sha3::Shake128::xof(msg, expected);

            let actual = &mut output[..len];
            actual.fill(0x5A);
            let ind = m.shake128(msg, actual).expect("shake128");
            assert_eq!(
                ind,
                ServiceIndicator::Approved {
                    standard: "FIPS 202"
                }
            );
            assert_eq!(actual, expected);

            let mut offset = 0;
            let ind_stream = m
                .shake128_stream(msg, len, |chunk| {
                    assert_ne!(chunk, []);
                    assert_eq!(chunk.len(), (len - offset).min(1024));
                    assert_eq!(chunk, &expected[offset..offset + chunk.len()]);
                    offset += chunk.len();
                })
                .expect("shake128_stream");
            assert_eq!(ind_stream, ind);
            assert_eq!(offset, len);

            // SHAKE256: slice API and streaming API both match reference one-shot XOF.
            let expected = &mut reference[..len];
            expected.fill(0);
            quantaegis_sha3::Shake256::xof(msg, expected);

            let actual = &mut output[..len];
            actual.fill(0xA5);
            let ind = m.shake256(msg, actual).expect("shake256");
            assert_eq!(
                ind,
                ServiceIndicator::Approved {
                    standard: "FIPS 202"
                }
            );
            assert_eq!(actual, expected);

            let mut offset = 0;
            let ind_stream = m
                .shake256_stream(msg, len, |chunk| {
                    assert_ne!(chunk, []);
                    assert_eq!(chunk.len(), (len - offset).min(1024));
                    assert_eq!(chunk, &expected[offset..offset + chunk.len()]);
                    offset += chunk.len();
                })
                .expect("shake256_stream");
            assert_eq!(ind_stream, ind);
            assert_eq!(offset, len);
        }
    }
}

#[test]
fn shake_stream_rejects_non_operational_states_with_huge_out_len() {
    let (integrity, fail_int, _) = TestIntegrity::ok();
    let (parent, _) = TestParentRbg::ok(0x5A4E_0002);
    let mut m = FipsModule::new(integrity, parent, FipsConfig::default()).expect("new");
    let huge_len = usize::try_from(isize::MAX).unwrap_or(usize::MAX / 2);

    // Uninitialized
    let mut called = false;
    assert_eq!(
        m.shake128_stream(b"abc", huge_len, |_| called = true),
        Err(Error::SelfTestFailed)
    );
    assert_eq!(
        m.shake256_stream(b"abc", huge_len, |_| called = true),
        Err(Error::SelfTestFailed)
    );
    assert!(!called);

    // Zeroized (after operational init)
    m.init().expect("init");
    m.zeroize_all().expect("zeroize");
    assert_eq!(
        m.shake128_stream(b"abc", huge_len, |_| called = true),
        Err(Error::SelfTestFailed)
    );
    assert_eq!(
        m.shake256_stream(b"abc", huge_len, |_| called = true),
        Err(Error::SelfTestFailed)
    );
    assert!(!called);

    // ErrorState (integrity failure during init)
    fail_int.store(true, Ordering::SeqCst);
    assert_eq!(m.init(), Err(Error::SelfTestFailed));
    assert_eq!(m.show_status().state, FipsModuleState::ErrorState);
    assert_eq!(
        m.shake128_stream(b"abc", huge_len, |_| called = true),
        Err(Error::ModuleInErrorState)
    );
    assert_eq!(
        m.shake256_stream(b"abc", huge_len, |_| called = true),
        Err(Error::ModuleInErrorState)
    );
    assert!(!called);
}
