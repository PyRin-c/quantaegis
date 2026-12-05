//! Approved FIPS 180-4 (`SHA-256`), FIPS 202 (`SHA-3` / `SHAKE`), and FIPS 198-1
//! (`HMAC-SHA-256`) cryptographic services for [`FipsModule`].

use alloc::boxed::Box;

use quantaegis_core::{Error, Result, SecretBytes, Zeroize};
use quantaegis_drbg::{HmacSha256, Sha256};
use quantaegis_sha3::{Sha3_256, Sha3_512, Shake128, Shake256};

use crate::handles::{KeyAlgorithm, KeyHandle, KeyUsage, StoredKey, ZeroizingVec};
use crate::traits::{IntegrityVerifier, ParentRbgSource};
use crate::{FipsModule, ServiceIndicator};

impl<I: IntegrityVerifier, P: ParentRbgSource> FipsModule<I, P> {
    /// Approved **FIPS 180-4 `SHA-256`** hashing service.
    ///
    /// Computes the 32-byte digest into an internal boundary buffer and commits to `out` only
    /// after verifying module operational state.
    pub fn sha256(&mut self, msg: &[u8], out: &mut [u8; 32]) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let mut digest = [0u8; 32];
        Sha256::digest_into(msg, &mut digest);
        self.require_operational()?;
        out.copy_from_slice(&digest);
        digest.zeroize();
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 180-4",
        })
    }

    /// Approved **FIPS 202 `SHA3-256`** hashing service.
    pub fn sha3_256(&mut self, msg: &[u8], out: &mut [u8; 32]) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let mut digest = Sha3_256::digest(msg);
        self.require_operational()?;
        out.copy_from_slice(&digest);
        digest.zeroize();
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 202",
        })
    }

    /// Approved **FIPS 202 `SHA3-512`** hashing service.
    pub fn sha3_512(&mut self, msg: &[u8], out: &mut [u8; 64]) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let mut digest = Sha3_512::digest(msg);
        self.require_operational()?;
        out.copy_from_slice(&digest);
        digest.zeroize();
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 202",
        })
    }

    /// Approved **FIPS 202 `SHAKE128`** extendable-output function (XOF) service.
    pub fn shake128(&mut self, msg: &[u8], out: &mut [u8]) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let mut buf = ZeroizingVec::try_zeroed(out.len())?;
        let mut xof = Shake128::new();
        xof.update(msg);
        xof.finalize_xof().squeeze(&mut buf);
        self.require_operational()?;
        out.copy_from_slice(&buf);
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 202",
        })
    }

    /// Approved **FIPS 202 `SHAKE256`** extendable-output function (XOF) service.
    pub fn shake256(&mut self, msg: &[u8], out: &mut [u8]) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let mut buf = ZeroizingVec::try_zeroed(out.len())?;
        let mut xof = Shake256::new();
        xof.update(msg);
        xof.finalize_xof().squeeze(&mut buf);
        self.require_operational()?;
        out.copy_from_slice(&buf);
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 202",
        })
    }

    /// Approved **FIPS 198-1 / SP 800-133 Rev. 2 `HMAC-SHA-256` Key Generation** service.
    ///
    /// Generates a fresh 256-bit HMAC key from the module's operational Case 4 DRBG directly
    /// inside the cryptographic boundary and returns an opaque [`KeyHandle`] bound to
    /// [`KeyAlgorithm::HmacSha256`] and [`KeyUsage::HmacSha256`]. Raw key bytes never leave the
    /// module boundary.
    pub fn hmac_sha256_keygen(&mut self) -> Result<(KeyHandle, ServiceIndicator)> {
        self.enter_approved_service()?;
        if !self.handles.has_free_slot() {
            return Err(Error::PolicyViolation);
        }

        let mut key_box = Box::new(SecretBytes::new([0u8; 32]));
        self.fill_drbg_fail_closed(key_box.expose_secret_mut())?;
        let handle = self
            .handles
            .insert(KeyUsage::HmacSha256, StoredKey::HmacSha256(key_box))?;
        Ok((
            handle,
            ServiceIndicator::Approved {
                standard: "FIPS 198-1 / SP 800-133 Rev. 2",
            },
        ))
    }

    /// Approved **FIPS 198-1 `HMAC-SHA-256` MAC Generation** service using a module-owned key
    /// handle.
    pub fn hmac_sha256_mac(
        &mut self,
        key: KeyHandle,
        msg: &[u8],
        tag_out: &mut [u8; 32],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let StoredKey::HmacSha256(secret_key) =
            self.handles
                .get(key, KeyAlgorithm::HmacSha256, KeyUsage::HmacSha256)?
        else {
            return Err(Error::PolicyViolation);
        };

        let mut tag = [0u8; 32];
        HmacSha256::mac_into(secret_key.expose_secret(), msg, &mut tag);
        self.require_operational()?;
        tag_out.copy_from_slice(&tag);
        tag.zeroize();
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 198-1",
        })
    }

    /// Approved **FIPS 198-1 `HMAC-SHA-256` MAC Verification** service using a module-owned key
    /// handle.
    ///
    /// Returns [`Error::InvalidSignature`] on tag mismatch while keeping the module in
    /// [`crate::FipsModuleState::OperationalApproved`].
    pub fn hmac_sha256_verify(
        &mut self,
        key: KeyHandle,
        msg: &[u8],
        expected_tag: &[u8; 32],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        let StoredKey::HmacSha256(secret_key) =
            self.handles
                .get(key, KeyAlgorithm::HmacSha256, KeyUsage::HmacSha256)?
        else {
            return Err(Error::PolicyViolation);
        };

        if HmacSha256::verify(secret_key.expose_secret(), msg, expected_tag).into_bool() {
            Ok(ServiceIndicator::Approved {
                standard: "FIPS 198-1",
            })
        } else {
            Err(Error::InvalidSignature)
        }
    }
}
