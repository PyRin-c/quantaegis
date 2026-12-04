#![no_main]

//! SLH-DSA-SHAKE-{128,192,256}{s,f} key / signature parsing and verification of untrusted
//! signatures against fixed verifying keys.
//!
//! Input: `selector || payload`. `selector % 6` picks the parameter set; `payload` is parsed as a
//! verifying key and a signature, and verified as a signature over a fixed message.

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
        fn $fn_name(payload: &[u8]) {
            // Key generation is expensive for the `s` variants: do it once per process.
            static VK: LazyLock<$m::VerifyingKey> = LazyLock::new(|| {
                let (vk, _sk) = $m::hazmat::keygen_internal(
                    &[$seed; $m::N],
                    &[$seed ^ 0xFF; $m::N],
                    &[$seed ^ 0x5A; $m::N],
                );
                vk
            });

            let _ = $m::VerifyingKey::from_bytes(payload);
            if let Ok(sig) = $m::Signature::from_bytes(payload) {
                let _ = VK.verify(MSG, CTX, &sig);
            }
            // Slice-based verification path (length checked inside).
            let _ = VK.verify_bytes(MSG, CTX, payload);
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
    match selector % 6 {
        0 => case_128s(payload),
        1 => case_128f(payload),
        2 => case_192s(payload),
        3 => case_192f(payload),
        4 => case_256s(payload),
        _ => case_256f(payload),
    }
});
