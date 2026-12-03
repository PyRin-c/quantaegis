#![no_main]

use libfuzzer_sys::fuzz_target;
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};

fuzz_target!(|data: &[u8]| {
    // 1. Parsing untrusted keys and ciphertexts must never panic
    let _ = ml_kem_512::EncapsulationKey::from_bytes(data);
    let _ = ml_kem_512::DecapsulationKey::from_bytes(data);
    let _ = ml_kem_512::Ciphertext::from_bytes(data);

    let _ = ml_kem_768::EncapsulationKey::from_bytes(data);
    let _ = ml_kem_768::DecapsulationKey::from_bytes(data);
    let _ = ml_kem_768::Ciphertext::from_bytes(data);

    let _ = ml_kem_1024::EncapsulationKey::from_bytes(data);
    let _ = ml_kem_1024::DecapsulationKey::from_bytes(data);
    let _ = ml_kem_1024::Ciphertext::from_bytes(data);

    // 2. If enough bytes exist, exercise encaps/decaps on validated inputs
    if data.len() >= ml_kem_768::EK_LEN + 32 {
        if let Ok(ek) = ml_kem_768::EncapsulationKey::from_bytes(&data[..ml_kem_768::EK_LEN]) {
            let mut m = [0u8; 32];
            m.copy_from_slice(&data[ml_kem_768::EK_LEN..ml_kem_768::EK_LEN + 32]);
            let _ = ml_kem_768::hazmat::encaps_internal(&ek, &m);
        }
    }

    if data.len() >= ml_kem_768::CT_LEN + 64 {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&data[..32]);
        z.copy_from_slice(&data[32..64]);
        let (_ek, dk) = ml_kem_768::hazmat::keygen_internal(&d, &z);
        if let Ok(ct) =
            ml_kem_768::Ciphertext::from_bytes(&data[64..64 + ml_kem_768::CT_LEN])
        {
            let _ = ml_kem_768::hazmat::decaps_internal(&dk, &ct);
        }
    }
});
