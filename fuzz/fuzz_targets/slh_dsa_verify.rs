#![no_main]

//! SLH-DSA-SHAKE-{128,192,256}{s,f} key / signature parsing and verification of untrusted
//! signatures against fixed verifying keys.
//!
//! Input: `selector || payload`. `selector % 6` picks the parameter set.
//!
//! - Bit 7 of `selector` clear: `payload` is parsed as a verifying key and as a signature. A
//!   signature must have exactly `SIG_LEN` bytes (7,856 to 49,856), which libFuzzer does not find
//!   on its own, so this mode mostly exercises the length checks and key parsing.
//! - Bit 7 set: `payload` is `offset (2 bytes, big-endian) || mask`. `mask` is XORed into a valid
//!   signature starting at `offset * SIG_LEN / 65536`. This reaches every region of the signature
//!   (randomizer, FORS, each hypertree layer) with inputs far shorter than the signature, so FORS,
//!   WOTS+ and Merkle verification run on every input.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use quantaegis_fuzz::{CTX, FixtureCoins, MSG, check_signature, check_signing_modes};
use quantaegis_slh_dsa::{
    slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
    slh_dsa_shake_256f, slh_dsa_shake_256s,
};

macro_rules! slh_dsa_case {
    ($fn_name:ident, $m:ident, $seed:expr) => {
        fn $fn_name(xor_into_valid: bool, payload: &[u8]) {
            fn verify(vk: &$m::VerifyingKey, msg: &[u8], ctx: &[u8], data: &[u8]) -> bool {
                let accepted = vk.verify_bytes(msg, ctx, data).is_ok();
                let typed = $m::Signature::from_bytes(data)
                    .is_ok_and(|sig| vk.verify(msg, ctx, &sig).is_ok());
                assert_eq!(accepted, typed);
                accepted
            }

            static FIXTURE: LazyLock<($m::VerifyingKey, Vec<u8>)> = LazyLock::new(|| {
                let (vk, sk) = $m::hazmat::keygen_internal(
                    &[$seed; $m::N],
                    &[$seed ^ 0xFF; $m::N],
                    &[$seed ^ 0x5A; $m::N],
                );
                let sig = sk
                    .sign_deterministic(MSG, CTX)
                    .expect("fixed-key signing failed");
                let hedged = sk.sign(MSG, CTX, &mut FixtureCoins).expect("hedged signing");
                check_signing_modes(sig.as_bytes(), hedged.as_bytes(), |msg, ctx, bytes| {
                    verify(&vk, msg, ctx, bytes)
                });
                (vk, sig.as_bytes().to_vec())
            });

            if !xor_into_valid {
                let _ = $m::VerifyingKey::from_bytes(payload);
                let (vk, valid_sig) = &*FIXTURE;
                check_signature(valid_sig, payload, |msg, ctx, bytes| verify(vk, msg, ctx, bytes));
                return;
            }

            let (vk, valid_sig) = &*FIXTURE;
            let Some((offset, mask)) = payload.split_first_chunk::<2>() else {
                return;
            };
            let start = usize::from(u16::from_be_bytes(*offset)) * valid_sig.len() / 65536;
            let mut candidate = valid_sig.clone();
            for (byte, mask) in candidate[start..].iter_mut().zip(mask) {
                *byte ^= mask;
            }

            check_signature(valid_sig, &candidate, |msg, ctx, bytes| verify(vk, msg, ctx, bytes));
        }
    };
}

slh_dsa_case!(case_128s, slh_dsa_shake_128s, 0x01u8);
slh_dsa_case!(case_128f, slh_dsa_shake_128f, 0x02u8);
slh_dsa_case!(case_192s, slh_dsa_shake_192s, 0x03u8);
slh_dsa_case!(case_192f, slh_dsa_shake_192f, 0x04u8);
slh_dsa_case!(case_256s, slh_dsa_shake_256s, 0x05u8);
slh_dsa_case!(case_256f, slh_dsa_shake_256f, 0x06u8);

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let xor_into_valid = selector & 0x80 != 0;
    match (selector & 0x7F) % 6 {
        0 => case_128s(xor_into_valid, payload),
        1 => case_128f(xor_into_valid, payload),
        2 => case_192s(xor_into_valid, payload),
        3 => case_192f(xor_into_valid, payload),
        4 => case_256s(xor_into_valid, payload),
        _ => case_256f(xor_into_valid, payload),
    }
});
