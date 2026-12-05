//! Encrypt and open an order message with authenticated associated data.

use quantaegis_core::Result;
use quantaegis_sdk::{AeadAlgorithm, AgileKeyPair, Envelope, KemAlgorithm, SecurityPolicy};

fn main() -> Result<()> {
    let policy = SecurityPolicy::CryptrecCategory3Plus;
    let recipient = AgileKeyPair::generate(policy, KemAlgorithm::MlKem768)?;
    let aad = b"order=42";
    let packet = Envelope::seal(
        policy,
        &recipient.public,
        AeadAlgorithm::Aes256Gcm,
        b"ship on Friday",
        aad,
    )?;
    let message = Envelope::open(policy, &recipient.secret, &packet, aad)?;
    assert_eq!(message, b"ship on Friday");
    Ok(())
}
