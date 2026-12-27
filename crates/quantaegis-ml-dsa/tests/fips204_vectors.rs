//! FIPS 204 ML-DSA known-answer tests, cross-verified bit-for-bit against Go 1.27.4 standard
//! library `crypto/mldsa` (FIPS 140-3 / FIPS 204 Final), plus adversarial negative & boundary tests.

#![allow(clippy::expect_used, clippy::cast_possible_truncation)]

use quantaegis_core::{CryptoRng, Error, Result, Signature};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_sha3::{Sha3_256, Shake128, Shake256};

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}

/// Deterministic DRBG backed by SHAKE128 for reproducible hedged-mode testing.
struct ShakeDrbg {
    reader: quantaegis_sha3::Shake128Reader,
}

impl ShakeDrbg {
    fn new(seed: &[u8]) -> Self {
        let mut h = Shake128::new();
        h.update(seed);
        Self {
            reader: h.finalize_xof(),
        }
    }
}

impl CryptoRng for ShakeDrbg {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.reader.squeeze(dest);
        Ok(())
    }
}

macro_rules! verify_go_kats {
    (
        test_name: $test_name:ident,
        scheme: $scheme:ident,
        mod_name: $mod_name:ident,
        exp_pk: $exp_pk:literal,
        exp_sig_empty: $exp_sig_empty:literal,
        exp_sig_ctx: $exp_sig_ctx:literal,
        exp_acc25: $exp_acc25:literal
    ) => {
        #[test]
        fn $test_name() {
            let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
            let (vk, sk) = $scheme::from_seed(&seed);
            // Overwrite a different key pair, including the complete secret key.
            let (mut vk_out, mut sk_out) = $scheme::from_seed(&[0xa5; 32]);
            $scheme::from_seed_into(&seed, &mut vk_out, &mut sk_out);
            assert_eq!(vk_out.as_bytes(), vk.as_bytes());
            assert!(sk_out.expose_bytes() == sk.expose_bytes());
            let msg = b"Post-Quantum Cryptography FIPS 204 ML-DSA KAT message";

            let sig_empty = $scheme::sign_deterministic(&sk, msg, b"").expect("sign empty ctx");
            assert_eq!($scheme::verify(&vk, msg, b"", &sig_empty), Ok(()));

            let ctx = b"pqc-rs-phase4-context";
            let sig_ctx = $scheme::sign_deterministic(&sk, msg, ctx).expect("sign with ctx");
            assert_eq!($scheme::verify(&vk, msg, ctx, &sig_ctx), Ok(()));
            let mut output = [0xa5; $mod_name::SIG_LEN];
            sk.sign_deterministic_into(msg, ctx, &mut output)
                .expect("sign into caller buffer");
            assert_eq!(&output, sig_ctx.as_bytes());
            assert_eq!(vk.verify_bytes(msg, ctx, &output), Ok(()));
            assert_eq!(
                $mod_name::VerifyingKey::verify_encoded(vk.as_bytes(), msg, ctx, &output),
                Ok(())
            );
            output[0] ^= 1;
            assert_eq!(
                $mod_name::VerifyingKey::verify_encoded(vk.as_bytes(), msg, ctx, &output),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                vk.verify_bytes(msg, ctx, &output),
                Err(Error::InvalidSignature)
            );

            assert_eq!(to_hex(&Sha3_256::digest(vk.as_bytes())), $exp_pk);
            assert_eq!(
                to_hex(&Sha3_256::digest(sig_empty.as_bytes())),
                $exp_sig_empty
            );
            assert_eq!(to_hex(&Sha3_256::digest(sig_ctx.as_bytes())), $exp_sig_ctx);

            // External-mu matches pure ML-DSA deterministic signature bit-for-bit.
            let mut h = Shake256::new();
            h.update(&vk.tr());
            h.update(&[0u8, ctx.len() as u8]);
            h.update(ctx);
            h.update(msg);
            let mut mu = [0u8; 64];
            h.finalize_xof().squeeze(&mut mu);
            let sig_mu =
                $mod_name::hazmat::sign_mu_internal(&sk, &mu, &[0u8; 32]).expect("sign mu");
            assert_eq!(sig_mu, sig_ctx);
            assert_eq!(
                $mod_name::hazmat::verify_mu_internal(&vk, &mu, &sig_mu),
                Ok(())
            );

            // 25-cycle accumulated SHAKE256 digest matching Go 1.27.4 crypto/mldsa.
            let mut drbg = Shake128::new().finalize_xof();
            let mut acc = Shake256::new();
            for i in 0usize..25 {
                let mut s = [0u8; 32];
                let mut m = [0u8; 64];
                let mut c = [0u8; 16];
                drbg.squeeze(&mut s);
                drbg.squeeze(&mut m);
                drbg.squeeze(&mut c);

                let (k_vk, k_sk) = $scheme::from_seed(&s);
                let msg_slice = &m[..i * 2 + 1];
                let ctx_slice = &c[..i % 17];
                let sig = $scheme::sign_deterministic(&k_sk, msg_slice, ctx_slice)
                    .expect("deterministic sign");
                assert_eq!($scheme::verify(&k_vk, msg_slice, ctx_slice, &sig), Ok(()));
                acc.update(k_vk.as_bytes());
                acc.update(sig.as_bytes());
            }
            let mut acc_digest = [0u8; 32];
            acc.finalize_xof().squeeze(&mut acc_digest);
            assert_eq!(to_hex(&acc_digest), $exp_acc25);
        }
    };
}

#[test]
fn borrowed_signature_checks_lengths_first_and_preserves_output() {
    let (vk, sk) = MlDsa65::from_seed(&[0x11; 32]);
    let ctx = [0; 256];
    let expected = ml_dsa_65::SIG_LEN;
    for actual in [0, expected - 1, expected, expected + 1] {
        let mut out = vec![0xa5; actual];
        let error = if actual == expected {
            Error::ContextTooLong {
                max: 255,
                actual: ctx.len(),
            }
        } else {
            Error::InvalidLength { expected, actual }
        };
        assert_eq!(sk.sign_deterministic_into(b"", &ctx, &mut out), Err(error));
        assert!(out.iter().all(|&b| b == 0xa5));
        assert_eq!(vk.verify_bytes(b"", &ctx, &out), Err(error));
        assert_eq!(
            ml_dsa_65::VerifyingKey::verify_encoded(vk.as_bytes(), b"", &ctx, &out),
            Err(error)
        );
        assert_eq!(
            ml_dsa_65::VerifyingKey::verify_encoded(&[], b"", &ctx, &out),
            Err(Error::InvalidLength {
                expected: ml_dsa_65::PK_LEN,
                actual: 0
            })
        );
    }
}

#[test]
fn keygen_consumes_one_seed_and_preserves_outputs_on_failure() {
    struct Seed {
        calls: usize,
        fail: bool,
    }
    impl CryptoRng for Seed {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<()> {
            assert_eq!(out.len(), 32);
            self.calls += 1;
            out.fill(0x43);
            if self.fail {
                Err(Error::RngFailure)
            } else {
                Ok(())
            }
        }
    }
    macro_rules! check {
        ($alg:ident) => {{
            let mut rng = Seed {
                calls: 0,
                fail: true,
            };
            assert!(matches!($alg::keygen(&mut rng), Err(Error::RngFailure)));
            assert_eq!(rng.calls, 1);
            let (mut vk, mut sk) = $alg::from_seed(&[0x21; 32]);
            let previous = (
                Sha3_256::digest(vk.as_bytes()),
                Sha3_256::digest(sk.expose_bytes()),
            );
            assert_eq!(
                $alg::keygen_into(&mut rng, &mut vk, &mut sk),
                Err(Error::RngFailure)
            );
            assert_eq!(rng.calls, 2);
            assert_eq!(Sha3_256::digest(vk.as_bytes()), previous.0);
            assert_eq!(Sha3_256::digest(sk.expose_bytes()), previous.1);
            rng.fail = false;
            let (actual_pk, actual_sk) = $alg::keygen(&mut rng).expect("rng");
            assert_eq!(rng.calls, 3);
            $alg::from_seed_into(&[0x43; 32], &mut vk, &mut sk);
            assert_eq!(actual_pk.as_bytes(), vk.as_bytes());
            assert_eq!(actual_sk.expose_bytes(), sk.expose_bytes());
        }};
    }
    check!(MlDsa44);
    check!(MlDsa65);
    check!(MlDsa87);
}

#[test]
fn expanded_key_validation_checks_each_encoded_polynomial() {
    macro_rules! check {
        ($scheme:ident, $variant:ident, $count:expr, $width:expr) => {{
            let (_, sk) = $scheme::from_seed(&[0x19; 32]);
            let encoded = sk.expose_bytes();
            let parsed = $variant::SigningKey::from_bytes(encoded).expect("valid key");
            assert_eq!(parsed.expose_bytes(), encoded);
            for row in 0..$count {
                let mut invalid = *encoded;
                invalid[128 + (row + 1) * $width - 1] = 0xff;
                assert!(matches!(
                    $variant::SigningKey::from_bytes(&invalid),
                    Err(Error::InvalidSigningKey)
                ));
            }
        }};
    }
    check!(MlDsa44, ml_dsa_44, 8, 96);
    check!(MlDsa65, ml_dsa_65, 11, 128);
    check!(MlDsa87, ml_dsa_87, 15, 96);
}

verify_go_kats! {
    test_name: ml_dsa_44_matches_go_stdlib_fips204_kats,
    scheme: MlDsa44,
    mod_name: ml_dsa_44,
    exp_pk: "373c7bf2cac5bd2a6c35933bab0fa1c951f22247e1333383fcb618822080373f",
    exp_sig_empty: "0a9ebe32e4941b7c114ad449933458b388eb66b83c5338eefe1cff69d51d972a",
    exp_sig_ctx: "de0334f57abddbb61aa2442cf206e7e2dbdc276d6503956194ab58a9e110b99d",
    exp_acc25: "dcd606d995fa8601a398f42293f0a95bec37ac7f3a79fdcf95b7caa467ae4336"
}

verify_go_kats! {
    test_name: ml_dsa_65_matches_go_stdlib_fips204_kats,
    scheme: MlDsa65,
    mod_name: ml_dsa_65,
    exp_pk: "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f",
    exp_sig_empty: "e57315b36bf82ab09b68101ecf56306f2325351837b84f2fd94661d6de23316b",
    exp_sig_ctx: "2c78da9914aadde5910bffaf2308f20b7fdfe455ac8b101334a6a04d000fea3e",
    exp_acc25: "ddfe3efa7a8578107b7b12943f52ef3fd1f3ae8f95b699f5f22363bc1cf9683c"
}

verify_go_kats! {
    test_name: ml_dsa_87_matches_go_stdlib_fips204_kats,
    scheme: MlDsa87,
    mod_name: ml_dsa_87,
    exp_pk: "e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e",
    exp_sig_empty: "61e48263d6dcceeb65b3f52ec64d2067d0df877e8dd3b069f93a95b866663912",
    exp_sig_ctx: "216f5ddc104afbe3b2e3f4858e0ff827e00361b9ccf1ac1ee102c18f074250dc",
    exp_acc25: "06e3a457896b4248624a5fdad11e6ca4354c90b5f10b001d29c63fcdaffcefa9"
}

#[test]
fn hedged_signing_and_adversarial_tampering_checks() {
    let mut rng = ShakeDrbg::new(b"phase4-hedged-test");
    let (vk, sk) = MlDsa65::keygen(&mut rng).expect("keygen");
    let msg = b"commercial code-signing payload";
    let ctx = b"release-v1";

    let sig1 = MlDsa65::sign(&sk, msg, ctx, &mut rng).expect("hedged sign 1");
    let sig2 = MlDsa65::sign(&sk, msg, ctx, &mut rng).expect("hedged sign 2");
    assert_ne!(sig1, sig2, "hedged signing must randomize signatures");
    assert_eq!(MlDsa65::verify(&vk, msg, ctx, &sig1), Ok(()));
    assert_eq!(MlDsa65::verify(&vk, msg, ctx, &sig2), Ok(()));

    // Wrong message or wrong context must fail.
    assert_eq!(
        MlDsa65::verify(&vk, b"tampered payload", ctx, &sig1),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        MlDsa65::verify(&vk, msg, b"wrong-ctx", &sig1),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        MlDsa65::verify(&vk, msg, b"", &sig1),
        Err(Error::InvalidSignature)
    );

    // Context > 255 bytes must be rejected on both sign and verify.
    let long_ctx = [b'a'; 256];
    assert_eq!(
        MlDsa65::sign(&sk, msg, &long_ctx, &mut rng),
        Err(Error::ContextTooLong {
            max: 255,
            actual: 256
        })
    );
    assert_eq!(
        MlDsa65::verify(&vk, msg, &long_ctx, &sig1),
        Err(Error::ContextTooLong {
            max: 255,
            actual: 256
        })
    );

    // Flipping bytes in c_tilde, z, and hint regions must fail verification.
    for pos in [
        0usize,
        23,
        47,
        48,
        500,
        1500,
        ml_dsa_65::SIG_LEN - 10,
        ml_dsa_65::SIG_LEN - 1,
    ] {
        let mut tampered = *sig1.as_bytes();
        tampered[pos] ^= 0x01;
        let bad_sig = ml_dsa_65::Signature::from_array(tampered);
        assert_eq!(
            MlDsa65::verify(&vk, msg, ctx, &bad_sig),
            Err(Error::InvalidSignature),
            "tampered signature at byte {pos} should fail"
        );
    }

    // Secret key roundtrip & malformed s1/s2 coefficient rejection.
    let sk_bytes = *sk.expose_bytes();
    assert!(ml_dsa_65::SigningKey::from_bytes(&sk_bytes).is_ok());
    let mut bad_sk = sk_bytes;
    bad_sk[128] = 0xFF; // nibble 0xF > 2*eta = 8 for ML-DSA-65
    assert_eq!(
        ml_dsa_65::SigningKey::from_bytes(&bad_sk).err(),
        Some(Error::InvalidSigningKey)
    );
}

#[test]
fn exact_max_context_len_255_roundtrip() {
    let mut rng = ShakeDrbg::new(b"fips204-max-ctx-255");
    let msg = b"FIPS 204 max-length context boundary payload";
    let max_ctx: [u8; 255] = core::array::from_fn(|i| i as u8);
    let mut wrong_ctx = max_ctx;
    wrong_ctx[254] ^= 0x01;

    // ML-DSA-44 / 65 / 87 all accept exact 255-byte contexts in hedged & deterministic modes.
    let (vk44, sk44) = MlDsa44::from_seed(&[0x11; 32]);
    let sig44 = MlDsa44::sign_deterministic(&sk44, msg, &max_ctx).expect("ml-dsa-44 ctx=255");
    assert_eq!(MlDsa44::verify(&vk44, msg, &max_ctx, &sig44), Ok(()));
    assert_eq!(
        MlDsa44::verify(&vk44, msg, &wrong_ctx, &sig44),
        Err(Error::InvalidSignature)
    );

    let (vk65, sk65) = MlDsa65::from_seed(&[0x22; 32]);
    let sig65_det =
        MlDsa65::sign_deterministic(&sk65, msg, &max_ctx).expect("ml-dsa-65 det ctx=255");
    let sig65_hedged =
        MlDsa65::sign(&sk65, msg, &max_ctx, &mut rng).expect("ml-dsa-65 hedged ctx=255");
    assert_eq!(MlDsa65::verify(&vk65, msg, &max_ctx, &sig65_det), Ok(()));
    assert_eq!(MlDsa65::verify(&vk65, msg, &max_ctx, &sig65_hedged), Ok(()));
    assert_eq!(
        MlDsa65::verify(&vk65, msg, &wrong_ctx, &sig65_det),
        Err(Error::InvalidSignature)
    );

    let (vk87, sk87) = MlDsa87::from_seed(&[0x33; 32]);
    let sig87 = MlDsa87::sign_deterministic(&sk87, msg, &max_ctx).expect("ml-dsa-87 ctx=255");
    assert_eq!(MlDsa87::verify(&vk87, msg, &max_ctx, &sig87), Ok(()));
    assert_eq!(
        MlDsa87::verify(&vk87, msg, &wrong_ctx, &sig87),
        Err(Error::InvalidSignature)
    );
}
