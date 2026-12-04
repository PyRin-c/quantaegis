#![no_main]

//! ML-DSA-44/65/87 signature parsing and verification (including hint unpacking) of untrusted
//! signatures against fixed verifying keys.
//!
//! Input: `selector || payload`. `selector % 3` picks the parameter set; bit 7 selects whether
//! `payload` is the signature itself or is XORed into a valid signature (keeping mutations close
//! to well-formed encodings so the `z` norm and hint checks are exercised past the first byte).
//! In the XOR mode `payload` is `offset (2 bytes, big-endian) || mask`, and `mask` is applied
//! starting at `offset * SIG_LEN / 65536`. This reaches the hint bytes at the end of the
//! signature (beyond libFuzzer's default 4,096-byte input limit for ML-DSA-87) with short inputs.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantaegis_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

const MSG: &[u8] = b"quantaegis fuzz message";
const CTX: &[u8] = b"fuzz";

macro_rules! ml_dsa_case {
    ($fn_name:ident, $m:ident, $seed:expr) => {
        fn $fn_name(xor_into_valid: bool, payload: &[u8]) {
            static FIXTURE: LazyLock<($m::VerifyingKey, Vec<u8>)> = LazyLock::new(|| {
                let (vk, sk) = $m::hazmat::keygen_internal(&[$seed; 32]);
                let sig = sk
                    .sign_deterministic(MSG, CTX)
                    .expect("fixed-key signing failed");
                (vk, sig.as_bytes().to_vec())
            });
            let (vk, valid_sig) = &*FIXTURE;

            // Untrusted verifying-key parsing.
            let _ = $m::VerifyingKey::from_bytes(payload);

            let candidate: Vec<u8> = if xor_into_valid {
                let Some((offset, mask)) = payload.split_first_chunk::<2>() else {
                    return;
                };
                let start = usize::from(u16::from_be_bytes(*offset)) * valid_sig.len() / 65536;
                let mut sig = valid_sig.clone();
                for (byte, mask) in sig[start..].iter_mut().zip(mask) {
                    *byte ^= mask;
                }
                sig
            } else {
                payload.to_vec()
            };

            if let Ok(sig) = $m::Signature::from_bytes(&candidate) {
                let accepted = vk.verify(MSG, CTX, &sig).is_ok();
                // Deterministic signing yields exactly one valid encoding for this message: the
                // original must verify and any other byte string must be rejected (no malleability).
                assert_eq!(
                    accepted,
                    candidate == *valid_sig,
                    "signature acceptance does not match byte-equality with the valid signature"
                );
            }
        }
    };
}

ml_dsa_case!(case_44, ml_dsa_44, 0x44u8);
ml_dsa_case!(case_65, ml_dsa_65, 0x65u8);
ml_dsa_case!(case_87, ml_dsa_87, 0x87u8);

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let xor_into_valid = selector & 0x80 != 0;
    match (selector & 0x7F) % 3 {
        0 => case_44(xor_into_valid, payload),
        1 => case_65(xor_into_valid, payload),
        _ => case_87(xor_into_valid, payload),
    }
});
