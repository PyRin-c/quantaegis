//! FIPS 205 SLH-DSA known-answer tests:
//! - Official NIST ACVP FIPS 205 `SLH-DSA-SHAKE-128s` `KeyGen` vector (`tcId = 11`).
//! - Independent recursive Python (OpenSSL `hashlib.shake_256`) FIPS 205 reference vectors
//!   for `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192f`, and `SLH-DSA-SHAKE-256f`.
//! - Hedged signing, context validation, and adversarial tampering checks.

#![allow(clippy::expect_used, clippy::cast_possible_truncation)]

use quantaegis_core::{CryptoRng, Error, Result, Signature};
use quantaegis_sha3::{Sha3_256, Shake128};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
};

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}

fn from_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let mut out = [0u8; N];
    let b = hex.as_bytes();
    for i in 0..N {
        let hi = nibble(b[2 * i]);
        let lo = nibble(b[2 * i + 1]);
        out[i] = (hi << 4) | lo;
    }
    out
}

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => unreachable!(),
    }
}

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

/// Official NIST ACVP FIPS 205 `SLH-DSA-SHAKE-128s` `KeyGen` test vector (`tcId = 11`).
#[test]
fn nist_acvp_fips205_slh_dsa_shake_128s_keygen_tc11() {
    let sk_seed = from_hex::<16>("C151951F3811029239B74ADD24C506AF");
    let sk_prf = from_hex::<16>("DD30363E156E6FE936EC6ED0231FEB5C");
    let pk_seed = from_hex::<16>("529FFE86200D1F32C2B60D0CD909F190");

    let (vk, sk) = slh_dsa_shake_128s::hazmat::keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(
        to_hex(vk.as_bytes()),
        "529ffe86200d1f32c2b60d0cd909f1900761f9b727afa724b47223016bb5b2ba"
    );
    assert_eq!(
        to_hex(sk.expose_bytes()),
        "c151951f3811029239b74add24c506afdd30363e156e6fe936ec6ed0231feb5c529ffe86200d1f32c2b60d0cd909f1900761f9b727afa724b47223016bb5b2ba"
    );
    assert_eq!(sk.verifying_key(), vk);
}

macro_rules! verify_fast_kat {
    (
        test_name: $test_name:ident,
        scheme: $scheme:ident,
        mod_name: $mod_name:ident,
        n: $n:literal,
        exp_pk: $exp_pk:literal,
        exp_sig_sha3_256: $exp_sig:literal
    ) => {
        #[test]
        fn $test_name() {
            let sk_seed: [u8; $n] = core::array::from_fn(|i| i as u8);
            let sk_prf: [u8; $n] = core::array::from_fn(|i| (0x20 + i) as u8);
            let pk_seed: [u8; $n] = core::array::from_fn(|i| (0x40 + i) as u8);

            let (vk, sk) = $mod_name::hazmat::keygen_internal(&sk_seed, &sk_prf, &pk_seed);
            assert_eq!(to_hex(vk.as_bytes()), $exp_pk);

            let ctx = b"pqc-rs-fips205";
            let msg = b"FIPS 205 SLH-DSA deterministic KAT message";
            let sig = $scheme::sign_deterministic(&sk, msg, ctx).expect("deterministic sign");
            assert_eq!(to_hex(&Sha3_256::digest(sig.as_bytes())), $exp_sig);
            assert_eq!($scheme::verify(&vk, msg, ctx, &sig), Ok(()));
        }
    };
}

verify_fast_kat! {
    test_name: slh_dsa_shake_128f_matches_independent_reference,
    scheme: SlhDsaShake128f,
    mod_name: slh_dsa_shake_128f,
    n: 16,
    exp_pk: "404142434445464748494a4b4c4d4e4fe2c3ae05263420d30b8ae6c1bd7d11ca",
    exp_sig_sha3_256: "dd6322e8905499dbc5c997f35d8f4d8d4b89cccfa734da5a31fc7905bf424fa6"
}

verify_fast_kat! {
    test_name: slh_dsa_shake_192f_matches_independent_reference,
    scheme: SlhDsaShake192f,
    mod_name: slh_dsa_shake_192f,
    n: 24,
    exp_pk: "404142434445464748494a4b4c4d4e4f5051525354555657c147d44e3e892c76c5b41a9bfc313adf0d292a0567af88d9",
    exp_sig_sha3_256: "4411ed8c5534771fa6b6e350b65c5f7b90fd61fe01a893f0177d48fc677436e5"
}

verify_fast_kat! {
    test_name: slh_dsa_shake_256f_matches_independent_reference,
    scheme: SlhDsaShake256f,
    mod_name: slh_dsa_shake_256f,
    n: 32,
    exp_pk: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6",
    exp_sig_sha3_256: "c4bce261bc6c56cdc9027c3787da76496781ffb1590110c95338fedbb61f8cc0"
}

#[test]
fn hedged_signing_context_and_tamper_resistance() {
    let mut rng = ShakeDrbg::new(b"phase4-slh-dsa-hedged");
    let (vk, sk) = SlhDsaShake128f::keygen(&mut rng).expect("keygen");
    let msg = b"stateless hash-based code-signing manifest";
    let ctx = b"firmware-v2";

    let sig1 = SlhDsaShake128f::sign(&sk, msg, ctx, &mut rng).expect("sign 1");
    let sig2 = SlhDsaShake128f::sign(&sk, msg, ctx, &mut rng).expect("sign 2");
    assert_ne!(sig1, sig2, "hedged SLH-DSA must randomize R");
    assert_eq!(SlhDsaShake128f::verify(&vk, msg, ctx, &sig1), Ok(()));
    assert_eq!(SlhDsaShake128f::verify(&vk, msg, ctx, &sig2), Ok(()));

    // Wrong message or context must fail
    assert_eq!(
        SlhDsaShake128f::verify(&vk, b"wrong msg", ctx, &sig1),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        SlhDsaShake128f::verify(&vk, msg, b"wrong ctx", &sig1),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        SlhDsaShake128f::verify(&vk, msg, b"", &sig1),
        Err(Error::InvalidSignature)
    );

    // Context > 255 bytes must fail on both sign and verify
    let long_ctx = [b'x'; 256];
    assert_eq!(
        SlhDsaShake128f::sign(&sk, msg, &long_ctx, &mut rng),
        Err(Error::ContextTooLong {
            max: 255,
            actual: 256
        })
    );
    assert_eq!(
        SlhDsaShake128f::verify(&vk, msg, &long_ctx, &sig1),
        Err(Error::ContextTooLong {
            max: 255,
            actual: 256
        })
    );

    // Flipping bytes in R, FORS, and Hypertree segments must fail verification
    for pos in [
        0usize,
        15,
        16,
        500,
        3712,
        10_000,
        slh_dsa_shake_128f::SIG_LEN - 1,
    ] {
        let mut tampered = *sig1.as_bytes();
        tampered[pos] ^= 0x01;
        let bad = slh_dsa_shake_128f::Signature::from_array(tampered);
        assert_eq!(
            SlhDsaShake128f::verify(&vk, msg, ctx, &bad),
            Err(Error::InvalidSignature),
            "tampered byte at {pos} should fail"
        );
    }
}

#[test]
fn exact_max_context_len_255_roundtrip() {
    let mut rng = ShakeDrbg::new(b"fips205-max-ctx-255");
    let (vk, sk) = SlhDsaShake128f::keygen(&mut rng).expect("keygen");
    let msg = b"FIPS 205 max-length context boundary payload";
    let max_ctx: [u8; 255] = core::array::from_fn(|i| i as u8);
    let mut wrong_ctx = max_ctx;
    wrong_ctx[254] ^= 0x01;

    let sig_det =
        SlhDsaShake128f::sign_deterministic(&sk, msg, &max_ctx).expect("slh-dsa det ctx=255");
    let sig_hedged =
        SlhDsaShake128f::sign(&sk, msg, &max_ctx, &mut rng).expect("slh-dsa hedged ctx=255");

    assert_eq!(
        SlhDsaShake128f::verify(&vk, msg, &max_ctx, &sig_det),
        Ok(())
    );
    assert_eq!(
        SlhDsaShake128f::verify(&vk, msg, &max_ctx, &sig_hedged),
        Ok(())
    );
    assert_eq!(
        SlhDsaShake128f::verify(&vk, msg, &wrong_ctx, &sig_det),
        Err(Error::InvalidSignature)
    );
}

#[test]
#[ignore = "small (-s) SLH-DSA signing is heavier; run in release mode: cargo test -p quantaegis-slh-dsa --release -- --ignored"]
fn slh_dsa_small_variants_roundtrip_128s_192s_256s() {
    let mut rng = ShakeDrbg::new(b"phase4-slh-dsa-small");
    let msg = b"long-term archival root CA certificate";
    let ctx = b"root-ca";

    let (vk128, sk128) = SlhDsaShake128s::keygen(&mut rng).expect("128s keygen");
    let sig128 = SlhDsaShake128s::sign(&sk128, msg, ctx, &mut rng).expect("128s sign");
    assert_eq!(sig128.as_bytes().len(), slh_dsa_shake_128s::SIG_LEN);
    assert_eq!(SlhDsaShake128s::verify(&vk128, msg, ctx, &sig128), Ok(()));

    let (vk192, sk192) = SlhDsaShake192s::keygen(&mut rng).expect("192s keygen");
    let sig192 = SlhDsaShake192s::sign(&sk192, msg, ctx, &mut rng).expect("192s sign");
    assert_eq!(sig192.as_bytes().len(), slh_dsa_shake_192s::SIG_LEN);
    assert_eq!(SlhDsaShake192s::verify(&vk192, msg, ctx, &sig192), Ok(()));

    let (vk256, sk256) = SlhDsaShake256s::keygen(&mut rng).expect("256s keygen");
    let sig256 = SlhDsaShake256s::sign(&sk256, msg, ctx, &mut rng).expect("256s sign");
    assert_eq!(sig256.as_bytes().len(), slh_dsa_shake_256s::SIG_LEN);
    assert_eq!(SlhDsaShake256s::verify(&vk256, msg, ctx, &sig256), Ok(()));
}
