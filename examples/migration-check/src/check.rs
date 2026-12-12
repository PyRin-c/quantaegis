//! Prospective policy checks and existing reads are deliberately independent.
use crate::{frame, input::Keys};
use quantaegis_core::Error;
use quantaegis_sdk::{
    AeadAlgorithm, AgileSecretKey, AgileSignature, AgileVerifyingKey, Envelope, EnvelopeHeader,
    KemAlgorithm, SecurityPolicy, SignatureAlgorithm,
};
use zeroize::Zeroizing;

pub const CONTEXT: &[u8] = b"quantaegis-migration-envelope-v1";

#[derive(Clone, Copy)]
pub enum Format<'a> {
    Vault,
    Signed(&'a [u8]),
    Bare,
}

pub struct Record<'a> {
    pub format: Format<'a>,
    pub aad: &'a [u8],
    pub envelope: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Reason {
    Policy,
    Unsupported,
    Malformed,
    Authentication,
    InvalidKey,
    Signature,
    VaultFrameOrSignature,
    MissingRecipient,
    MissingVerifier,
    MissingSignature,
    NoSignature,
    Blocked,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Pass,
    Reject(Reason),
    Unknown(Reason),
}
use Outcome::{Pass, Reject, Unknown};
use Reason::*;

impl From<Error> for Outcome {
    fn from(error: Error) -> Self {
        match error {
            Error::PolicyViolation => Reject(Policy),
            Error::UnsupportedAlgorithm | Error::UnsupportedVersion => Unknown(Unsupported),
            Error::InvalidLength { .. } | Error::InvalidCiphertext => Reject(Malformed),
            Error::InvalidSignature => Reject(Signature),
            Error::InvalidVerifyingKey | Error::InvalidDecapsulationKey => Reject(InvalidKey),
            Error::AuthenticationFailed => Reject(Authentication),
            _ => Unknown(Unavailable),
        }
    }
}

pub struct Checks {
    pub kem: Option<KemAlgorithm>,
    pub aead: Option<AeadAlgorithm>,
    pub signature: Option<SignatureAlgorithm>,
    pub create_kem: Outcome,
    pub create_signature: Outcome,
    pub open: Outcome,
    pub verify: Outcome,
    pub read: Outcome,
}

fn prospective<T>(
    algorithm: Option<T>,
    validate: impl FnOnce(T) -> quantaegis_core::Result<()>,
) -> Outcome {
    match algorithm {
        Some(alg) => validate(alg).map_or_else(Outcome::from, |()| Pass),
        None => Unknown(Unavailable),
    }
}

fn key_error(error: Error) -> Outcome {
    match error {
        // Length errors here refer to a key, not the envelope or signature.
        Error::InvalidLength { .. } => Reject(InvalidKey),
        other => other.into(),
    }
}

fn verifier(keys: &Keys, policy: SecurityPolicy) -> Result<AgileVerifyingKey, Outcome> {
    let wire = keys.trusted.as_ref().ok_or(Unknown(MissingVerifier))?;
    AgileVerifyingKey::from_wire_bytes(policy, wire).map_err(key_error)
}

impl Record<'_> {
    pub fn check(&self, keys: &Keys, policy: SecurityPolicy) -> Checks {
        // Inspect for inventory only. A parsed header is never evidence of success.
        let header = Envelope::inspect(self.envelope);
        let kem = header.ok().map(|h| h.kem());
        let aead = header.ok().map(|h| h.aead());
        let signature = match self.format {
            Format::Vault => Some(frame::ALGORITHM),
            Format::Signed(bytes) => AgileSignature::wire_algorithm(bytes).ok(),
            Format::Bare => None,
        };
        let mut checks = Checks {
            kem,
            aead,
            signature,
            create_kem: prospective(kem, |k| policy.validate_kem(k)),
            create_signature: prospective(signature, |s| policy.validate_signature(s)),
            open: Unknown(Blocked),
            verify: Unknown(Blocked),
            read: Unknown(Blocked),
        };
        checks.read = self
            .read(header, keys, policy, &mut checks)
            .map_or_else(|stop| stop, |()| Pass);
        // Vault has no outer signature header. Its required algorithm informs
        // creation eligibility, but a blocked or malformed frame provides no
        // independent algorithm observation for the usage inventory.
        if matches!(self.format, Format::Vault) && checks.verify != Pass {
            checks.signature = None;
        }
        checks
    }

    fn read(
        &self,
        header: quantaegis_core::Result<EnvelopeHeader>,
        keys: &Keys,
        policy: SecurityPolicy,
        checks: &mut Checks,
    ) -> Result<(), Outcome> {
        match self.format {
            Format::Signed(bytes) => {
                let result = self.verify_outer(bytes, keys, policy);
                checks.verify = result.map_or_else(|stop| stop, |()| Pass);
                result?; // No open on a missing, disallowed or invalid outer signature.
            }
            Format::Bare => checks.verify = Unknown(NoSignature),
            Format::Vault => {}
        }
        let plaintext = self
            .open(header, keys, policy)
            .inspect_err(|stop| checks.open = *stop)?;
        checks.open = Pass;
        if matches!(self.format, Format::Vault) {
            let result = verify_inner(self.aad, &plaintext, keys, policy);
            checks.verify = result.map_or_else(|stop| stop, |()| Pass);
            result?;
        }
        Ok(())
    }

    fn verify_outer(
        &self,
        bytes: &[u8],
        keys: &Keys,
        policy: SecurityPolicy,
    ) -> Result<(), Outcome> {
        if bytes.is_empty() {
            return Err(Reject(MissingSignature));
        }
        let signature = AgileSignature::from_wire_bytes(bytes)?;
        policy.validate_signature(signature.algorithm())?;
        verifier(keys, policy)?.verify(policy, self.envelope, CONTEXT, &signature)?;
        Ok(())
    }

    fn open(
        &self,
        header: quantaegis_core::Result<EnvelopeHeader>,
        keys: &Keys,
        policy: SecurityPolicy,
    ) -> Result<Zeroizing<Vec<u8>>, Outcome> {
        let header = header?;
        if matches!(self.format, Format::Vault) {
            if !matches!(header.kem(), KemAlgorithm::MlKem768 | KemAlgorithm::XWing) {
                return Err(Unknown(Unsupported));
            }
            if self.aad.is_empty()
                || std::str::from_utf8(self.aad).is_err()
                || self.envelope.len()
                    > 10 + header.kem().ciphertext_len()
                        + frame::MAX_FRAME
                        + header.aead().tag_len()
            {
                return Err(Reject(Malformed));
            }
        }
        // As in the bindings, check the envelope policy before parsing the key.
        // With a key, let Envelope::open order key matching and length errors.
        policy.validate_kem(header.kem())?;
        let Some(wire) = keys.recipient.as_ref() else {
            if header.kem_ct_len() != header.kem().ciphertext_len() {
                return Err(Reject(Malformed));
            }
            return Err(Unknown(MissingRecipient));
        };
        let key = AgileSecretKey::from_wire_bytes(policy, wire).map_err(key_error)?;
        Ok(Zeroizing::new(Envelope::open(
            policy,
            &key,
            self.envelope,
            self.aad,
        )?))
    }
}

fn verify_inner(
    id: &[u8],
    bytes: &[u8],
    keys: &Keys,
    policy: SecurityPolicy,
) -> Result<(), Outcome> {
    // Apply the selected policy as well as the vault's fixed HybridRequired verifier.
    policy.validate_signature(frame::ALGORITHM)?;
    let key = verifier(keys, policy)?;
    frame::verify(id, bytes, &key).map_err(|_| Reject(VaultFrameOrSignature))?;
    Ok(())
}
