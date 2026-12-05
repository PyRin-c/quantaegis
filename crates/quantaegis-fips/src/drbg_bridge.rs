//! Operational IG D.U Case 4 non-root `HMAC_DRBG(SHA-256)` bridge owned by [`crate::FipsModule`].
//!
//! Draws 48 bytes (384 bits) on initialization and 32 bytes (256 bits) on mandatory reseed
//! directly from [`ParentRbgSource`] at 256-bit security strength (SSP input), consumes each seed
//! buffer once, and immediately zeroizes it. Prediction resistance is disabled (`false`) because
//! reseeding comes from a parent DRBG's `Generate` output (IG D.U Case 4).
//!
//! The underlying [`HmacDrbgSha256`] state is heap-boxed before instantiation so moving
//! [`crate::FipsModule`] moves only a heap pointer and never leaves inline `(K, V)` copies on
//! previous stack frames.

use alloc::boxed::Box;
use alloc::vec::Vec;

use quantaegis_core::{CryptoRng, Error, Result, SecretBytes, Zeroize};
use quantaegis_drbg::HmacDrbgSha256;

use crate::traits::{ParentRbgSource, REQUIRED_PARENT_SECURITY_STRENGTH_BITS};

/// Fixed domain-separation personalization string for the Case 4 non-root DRBG.
const CASE4_PERSONALIZATION: &[u8] = b"quantaegis-fips-case4-rbgc-v1";

/// Operational non-root `HMAC_DRBG(SHA-256)` managed exclusively by [`crate::FipsModule`].
pub(crate) struct OperationalDrbg {
    /// Single-element boxed slice allocated fallibly before seeding so `(K, V)` never moves.
    drbg: Box<[HmacDrbgSha256]>,
}

impl OperationalDrbg {
    /// Fallibly allocates an uninitialized heap-boxed operational DRBG slot.
    pub(crate) fn try_uninitialized() -> Result<Self> {
        let mut slot = Vec::new();
        slot.try_reserve_exact(1)
            .map_err(|_| Error::PolicyViolation)?;
        slot.push(HmacDrbgSha256::uninitialized());
        Ok(Self {
            drbg: slot.into_boxed_slice(),
        })
    }

    #[inline]
    fn inner(&self) -> Option<&HmacDrbgSha256> {
        self.drbg.first()
    }

    #[inline]
    fn inner_mut(&mut self) -> Option<&mut HmacDrbgSha256> {
        self.drbg.first_mut()
    }

    /// Returns `true` iff the operational DRBG is currently initialized.
    #[inline]
    pub(crate) fn is_initialized(&self) -> bool {
        self.inner().is_some_and(HmacDrbgSha256::is_initialized)
    }

    /// Initializes the non-root DRBG **in place** on the heap using 48 bytes (384 bits) of SSP
    /// input drawn at 256-bit security strength directly from `parent`.
    ///
    /// On any error (including short write or parent error), both the temporary 48-byte seed buffer
    /// and the DRBG state are zeroized.
    pub(crate) fn init_from_parent<P: ParentRbgSource>(&mut self, parent: &mut P) -> Result<()> {
        self.zeroize();
        let mut seed = SecretBytes::new([0u8; HmacDrbgSha256::RBG2_INIT_MIN_ENTROPY_LEN]);
        let expected_len = seed.expose_secret().len();
        match parent.fill_seed(
            seed.expose_secret_mut(),
            REQUIRED_PARENT_SECURITY_STRENGTH_BITS,
        ) {
            Ok(written) if written == expected_len => {}
            _ => return Err(Error::RngFailure),
        }
        let Some(drbg) = self.inner_mut() else {
            return Err(Error::ModuleInErrorState);
        };
        if let Err(e) =
            drbg.instantiate_rbg2_in_place(seed.expose_secret(), CASE4_PERSONALIZATION, false)
        {
            drbg.zeroize();
            return Err(e);
        }
        Ok(())
    }

    /// Fills `dest` from the operational DRBG, automatically performing a 32-byte (256-bit) Case 4
    /// reseed from `parent` whenever `needs_reseed()` is true.
    ///
    /// On any error (including parent RBGC failure or short write during mandatory reseed), both
    /// `dest` and the operational DRBG state are immediately zeroized and the caller MUST latch
    /// [`crate::FipsModuleState::ErrorState`].
    pub(crate) fn fill_bytes<P: ParentRbgSource>(
        &mut self,
        parent: &mut P,
        dest: &mut [u8],
    ) -> Result<()> {
        if !self.is_initialized() {
            dest.zeroize();
            return Err(Error::ModuleInErrorState);
        }

        if dest.is_empty() {
            let needs_reseed = self.inner().is_some_and(HmacDrbgSha256::needs_reseed);
            if needs_reseed && let Err(e) = self.reseed_from_parent(parent) {
                self.zeroize();
                return Err(e);
            }
            let Some(drbg) = self.inner_mut() else {
                return Err(Error::ModuleInErrorState);
            };
            if let Err(e) = drbg.generate(&mut [], &[]) {
                drbg.zeroize();
                return Err(e);
            }
            return Ok(());
        }

        let mut offset = 0usize;
        while offset < dest.len() {
            let needs_reseed = self.inner().is_some_and(HmacDrbgSha256::needs_reseed);
            if needs_reseed && let Err(e) = self.reseed_from_parent(parent) {
                self.zeroize();
                dest.zeroize();
                return Err(e);
            }
            let take = (dest.len() - offset).min(HmacDrbgSha256::MAX_BYTES_PER_REQUEST);
            let Some(drbg) = self.inner_mut() else {
                dest.zeroize();
                return Err(Error::ModuleInErrorState);
            };
            if let Err(e) = drbg.generate(&mut dest[offset..offset + take], &[]) {
                drbg.zeroize();
                dest.zeroize();
                return Err(e);
            }
            offset += take;
        }
        Ok(())
    }

    fn reseed_from_parent<P: ParentRbgSource>(&mut self, parent: &mut P) -> Result<()> {
        let mut entropy = SecretBytes::new([0u8; HmacDrbgSha256::MIN_ENTROPY_LEN]);
        let expected_len = entropy.expose_secret().len();
        match parent.fill_seed(
            entropy.expose_secret_mut(),
            REQUIRED_PARENT_SECURITY_STRENGTH_BITS,
        ) {
            Ok(written) if written == expected_len => {}
            _ => {
                self.zeroize();
                return Err(Error::RngFailure);
            }
        }
        let Some(drbg) = self.inner_mut() else {
            return Err(Error::ModuleInErrorState);
        };
        if let Err(e) = drbg.reseed(entropy.expose_secret(), &[]) {
            drbg.zeroize();
            return Err(e);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn bytes_since_reseed(&self) -> u64 {
        self.inner().map_or(0, HmacDrbgSha256::bytes_since_reseed)
    }
}

impl Zeroize for OperationalDrbg {
    #[inline]
    fn zeroize(&mut self) {
        if let Some(drbg) = self.inner_mut() {
            drbg.zeroize();
        }
    }
}

impl Drop for OperationalDrbg {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Single-use [`CryptoRng`] cursor over a freshly drawn operational-DRBG secret slice.
///
/// Consumes each byte at most once (zeroizing consumed bytes immediately) and fails with
/// [`Error::RngFailure`] if the callee requests more bytes than were drawn from the operational
/// DRBG. Used when drawing signing randomness under [`crate::FailClosedGuard`] prior to borrowing
/// a module-owned signing key from [`crate::handles::HandleTable`].
pub(crate) struct OneShotDrbgRng<'a> {
    buf: &'a mut [u8],
    offset: usize,
}

impl<'a> OneShotDrbgRng<'a> {
    #[inline]
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl CryptoRng for OneShotDrbgRng<'_> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        let Some(end) = self.offset.checked_add(dest.len()) else {
            dest.zeroize();
            return Err(Error::RngFailure);
        };
        if end > self.buf.len() {
            dest.zeroize();
            return Err(Error::RngFailure);
        }
        dest.copy_from_slice(&self.buf[self.offset..end]);
        self.buf[self.offset..end].zeroize();
        self.offset = end;
        Ok(())
    }
}

impl Drop for OneShotDrbgRng<'_> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}
