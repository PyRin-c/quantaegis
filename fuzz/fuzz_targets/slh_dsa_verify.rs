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
use quantaegis_slh_dsa::{
    slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
    slh_dsa_shake_256f, slh_dsa_shake_256s,
};

const MSG: &[u8] = b"quantaegis fuzz message";
const CTX: &[u8] = b"fuzz";

macro_rules! slh_dsa_case {
    ($fn_name:ident, $m:ident, $seed:expr) => {
        fn $fn_name(xor_into_valid: bool, payload: &[u8]) {
            // Key generation and signing are expensive for the `s` variants: once per process.
            static FIXTURE: LazyLock<($m::VerifyingKey, Vec<u8>)> = LazyLock::new(|| {
                let (vk, sk) = $m::hazmat::keygen_internal(
                    &[$seed; $m::N],
                    &[$seed ^ 0xFF; $m::N],
                    &[$seed ^ 0x5A; $m::N],
                );
                let sig = sk
                    .sign_deterministic(MSG, CTX)
                    .expect("fixed-key signing failed");
                (vk, sig.as_bytes().to_vec())
            });

            if !xor_into_valid {
                let _ = $m::VerifyingKey::from_bytes(payload);
                if let Ok(sig) = $m::Signature::from_bytes(payload) {
                    let _ = FIXTURE.0.verify(MSG, CTX, &sig);
                }
                // Slice-based verification path (length checked inside).
                let _ = FIXTURE.0.verify_bytes(MSG, CTX, payload);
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

            let accepted = vk.verify_bytes(MSG, CTX, &candidate).is_ok();
            // Every byte of an SLH-DSA signature is bound to the public key through hashes: the
            // original must verify, and any other byte string must be rejected.
            assert_eq!(
                accepted,
                candidate == *valid_sig,
                "signature acceptance does not match byte-equality with the valid signature"
            );
            if let Ok(sig) = $m::Signature::from_bytes(&candidate) {
                assert_eq!(vk.verify(MSG, CTX, &sig).is_ok(), accepted);
            }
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
