//! Migrate an existing ML-KEM envelope to X-Wing and enforce the new policy.

use quantaegis_core::{Error, Result};
use quantaegis_sdk::{AeadAlgorithm, AgileKeyPair, Envelope, KemAlgorithm, SecurityPolicy};

fn main() -> Result<()> {
    let transition = SecurityPolicy::CryptrecCategory3Plus;
    let hybrid_only = SecurityPolicy::HybridRequired;
    let old = AgileKeyPair::generate(transition, KemAlgorithm::MlKem768)?;
    let new = AgileKeyPair::generate(hybrid_only, KemAlgorithm::XWing)?;

    let aad = b"order=42";
    let old_packet = Envelope::seal(
        transition,
        &old.public,
        AeadAlgorithm::Aes256Gcm,
        b"ship on Friday",
        aad,
    )?;

    let keyring = [&new.secret, &old.secret];
    let plaintext = Envelope::open_with_keyring(transition, &keyring, &old_packet, aad)?;
    assert_eq!(plaintext, b"ship on Friday");
    let replacement = Envelope::seal(
        hybrid_only,
        &new.public,
        AeadAlgorithm::Aes256Gcm,
        &plaintext,
        aad,
    )?;

    assert_eq!(
        Envelope::open_with_keyring(hybrid_only, &keyring, &replacement, aad)?,
        plaintext
    );
    assert_eq!(
        Envelope::open_with_keyring(hybrid_only, &keyring, &old_packet, aad),
        Err(Error::PolicyViolation)
    );
    println!("Opened the X-Wing replacement and rejected the old envelope");
    Ok(())
}
