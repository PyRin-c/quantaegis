#![no_main]

//! `MLDSA65-Ed25519-SHA512` composite key / signature parsing and verification of untrusted
//! signatures against a fixed verifying key.
//!
//! Input: `selector || payload`. Bit 0 of `selector` selects whether `payload` is the signature
//! itself or is XORed into a valid composite signature (mutating either component in place).

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantaegis_hybrid::mldsa65_ed25519::{self, MlDsa65Ed25519};

const MSG: &[u8] = b"quantaegis fuzz message";
const CTX: &[u8] = b"fuzz";

static FIXTURE: LazyLock<(mldsa65_ed25519::VerifyingKey, Vec<u8>)> = LazyLock::new(|| {
    let (vk, sk) = MlDsa65Ed25519::from_seed(&[0x65u8; mldsa65_ed25519::SK_LEN]);
    let sig = MlDsa65Ed25519::sign_deterministic(&sk, MSG, CTX).expect("fixed-key signing failed");
    (vk, sig.as_bytes().to_vec())
});

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let (vk, valid_sig) = &*FIXTURE;

    // Untrusted composite verifying-key parsing (validates the Ed25519 point encoding).
    let _ = mldsa65_ed25519::VerifyingKey::from_bytes(payload);

    let candidate: Vec<u8> = if selector & 1 == 1 {
        let mut sig = valid_sig.clone();
        for (byte, mask) in sig.iter_mut().zip(payload) {
            *byte ^= mask;
        }
        sig
    } else {
        payload.to_vec()
    };

    if let Ok(sig) = mldsa65_ed25519::Signature::from_bytes(&candidate) {
        let accepted = vk.verify(MSG, CTX, &sig).is_ok();
        // Both components are deterministic and strictly verified: only the original encoding
        // may verify for this message and context.
        assert_eq!(
            accepted,
            candidate == *valid_sig,
            "composite signature acceptance does not match byte-equality with the valid signature"
        );
    }
});
