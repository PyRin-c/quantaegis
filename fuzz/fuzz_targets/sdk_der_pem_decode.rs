#![no_main]

//! Untrusted DER / PEM key decoding in the SDK: RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and
//! RFC 9909 (SLH-DSA) `SubjectPublicKeyInfo` and PKCS#8 decoders.

use libfuzzer_sys::fuzz_target;
use quantaegis_sdk::{SecurityPolicy, rfc9881, rfc9909, rfc9935};

/// `Permissive` admits every algorithm, so policy checks never short-circuit the parsers.
const POLICY: SecurityPolicy = SecurityPolicy::Permissive;

fuzz_target!(|data: &[u8]| {
    // 1. DER decoders must never panic on arbitrary input.
    let kem_pk = rfc9935::decode_spki_der(POLICY, data);
    let _ = rfc9935::decode_pkcs8_der(POLICY, data);
    let dsa_vk = rfc9881::decode_spki_der(POLICY, data);
    let _ = rfc9881::decode_pkcs8_der(POLICY, data);
    let slh_vk = rfc9909::decode_spki_der(POLICY, data);
    let _ = rfc9909::decode_pkcs8_der(POLICY, data);

    // 2. An accepted public key must survive an encode -> decode round trip unchanged.
    if let Ok(pk) = kem_pk {
        let der = rfc9935::encode_spki_der(&pk).expect("re-encoding a decoded ML-KEM SPKI failed");
        let again = rfc9935::decode_spki_der(POLICY, &der).expect("re-decoding ML-KEM SPKI failed");
        assert_eq!(again.algorithm(), pk.algorithm());
        assert_eq!(again.raw_bytes(), pk.raw_bytes());
    }
    if let Ok(vk) = dsa_vk {
        let der = rfc9881::encode_spki_der(&vk).expect("re-encoding a decoded ML-DSA SPKI failed");
        let again = rfc9881::decode_spki_der(POLICY, &der).expect("re-decoding ML-DSA SPKI failed");
        assert_eq!(again.algorithm(), vk.algorithm());
        assert_eq!(again.raw_bytes(), vk.raw_bytes());
    }
    if let Ok(vk) = slh_vk {
        let der = rfc9909::encode_spki_der(&vk).expect("re-encoding a decoded SLH-DSA SPKI failed");
        let again =
            rfc9909::decode_spki_der(POLICY, &der).expect("re-decoding SLH-DSA SPKI failed");
        assert_eq!(again.algorithm(), vk.algorithm());
        assert_eq!(again.raw_bytes(), vk.raw_bytes());
    }

    // 3. PEM decoders take `&str`; non-UTF-8 inputs are fed through a lossy conversion.
    let pem = String::from_utf8_lossy(data);
    let _ = rfc9935::decode_spki_pem(POLICY, &pem);
    let _ = rfc9935::decode_pkcs8_pem(POLICY, &pem);
    let _ = rfc9881::decode_spki_pem(POLICY, &pem);
    let _ = rfc9881::decode_pkcs8_pem(POLICY, &pem);
    let _ = rfc9909::decode_spki_pem(POLICY, &pem);
    let _ = rfc9909::decode_pkcs8_pem(POLICY, &pem);
});
