//! Shared test inputs and verification properties for the signature fuzz targets.
use quantaegis_core::{CryptoRng, Result};

pub const MSG: &[u8] = b"quantaegis fuzz message";
pub const CTX: &[u8] = b"fuzz";

/// Reproducible nonzero signing coins for fuzz fixtures only.
pub struct FixtureCoins;

impl CryptoRng for FixtureCoins {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0x9b);
        Ok(())
    }
}

/// Both signing modes must pass the same checks as fuzzer-provided candidates.
pub fn check_signing_modes(
    det: &[u8],
    hedged: &[u8],
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) {
    assert_ne!(det, hedged, "signing modes must yield distinct fixtures");
    assert!(check_signature(det, det, &verify));
    assert!(check_signature(det, hedged, &verify));
}

pub fn check_signature(
    reference: &[u8],
    candidate: &[u8],
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> bool {
    let accepted = verify(MSG, CTX, candidate);
    if candidate == reference {
        assert!(accepted, "known valid signature rejected");
    }
    if accepted {
        assert!(!verify(b"other message", CTX, candidate));
        assert!(!verify(MSG, b"other context", candidate));
    }
    accepted
}
