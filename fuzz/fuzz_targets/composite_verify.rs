#![no_main]

//! `MLDSA65-Ed25519-SHA512` composite key / signature parsing and verification of untrusted
//! signatures against a fixed verifying key.
//!
//! Input: `selector || payload`. Bit 0 of `selector` selects whether `payload` is the signature
//! itself or is XORed into a valid composite signature (mutating either component in place).

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantaegis_fuzz::{CTX, FixtureCoins, MSG, check_signature, check_signing_modes};
use quantaegis_hybrid::mldsa65_ed25519::{self, MlDsa65Ed25519};
use quantaegis_ml_dsa::ml_dsa_65;

fn verify(vk: &mldsa65_ed25519::VerifyingKey, msg: &[u8], ctx: &[u8], data: &[u8]) -> bool {
    mldsa65_ed25519::Signature::from_bytes(data).is_ok_and(|sig| vk.verify(msg, ctx, &sig).is_ok())
}

static FIXTURE: LazyLock<(mldsa65_ed25519::VerifyingKey, Vec<u8>)> = LazyLock::new(|| {
    let (vk, sk) = MlDsa65Ed25519::from_seed(&[0x65u8; mldsa65_ed25519::SK_LEN]);
    let sig = MlDsa65Ed25519::sign_deterministic(&sk, MSG, CTX).expect("fixed-key signing failed");
    let hedged = sk
        .sign(MSG, CTX, &mut FixtureCoins)
        .expect("hedged signing");
    check_signing_modes(sig.as_bytes(), hedged.as_bytes(), |msg, ctx, bytes| {
        verify(&vk, msg, ctx, bytes)
    });

    // Exactly one component of the mixed signature matches each message.
    let other_msg = b"second composite fixture";
    let other = sk
        .sign_deterministic(other_msg, CTX)
        .expect("second signature");
    assert!(verify(&vk, other_msg, CTX, other.as_bytes()));
    let mut mixed = *sig.as_bytes();
    mixed[ml_dsa_65::SIG_LEN..].copy_from_slice(&other.as_bytes()[ml_dsa_65::SIG_LEN..]);
    assert!(!verify(&vk, MSG, CTX, &mixed));
    assert!(!verify(&vk, other_msg, CTX, &mixed));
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

    check_signature(valid_sig, &candidate, |msg, ctx, bytes| {
        verify(vk, msg, ctx, bytes)
    });
});
