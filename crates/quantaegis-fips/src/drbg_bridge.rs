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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use alloc::vec;

    use super::*;

    struct MockBridgeParent {
        fail_after: usize,
        short_write_on: Option<usize>,
        calls: usize,
        last_len: usize,
        last_strength: u16,
        next_byte: u8,
    }

    impl MockBridgeParent {
        fn new(seed: u8) -> Self {
            Self {
                fail_after: usize::MAX,
                short_write_on: None,
                calls: 0,
                last_len: 0,
                last_strength: 0,
                next_byte: seed,
            }
        }
    }

    impl ParentRbgSource for MockBridgeParent {
        fn fill_seed(
            &mut self,
            dest: &mut [u8],
            requested_security_strength_bits: u16,
        ) -> Result<usize> {
            self.calls += 1;
            self.last_len = dest.len();
            self.last_strength = requested_security_strength_bits;
            if self.calls > self.fail_after {
                return Err(Error::RngFailure);
            }
            for b in dest.iter_mut() {
                *b = self.next_byte;
                self.next_byte = self.next_byte.wrapping_add(1);
            }
            if self.short_write_on == Some(self.calls) {
                Ok(dest.len().saturating_sub(1))
            } else {
                Ok(dest.len())
            }
        }
    }

    #[test]
    fn zero_byte_fill_bytes_normal_reseed_boundary_and_parent_failure() {
        // 1. Uninitialized DRBG rejects 0-byte and non-empty fill_bytes, zeroizing non-empty dest.
        let mut parent_uninit = MockBridgeParent::new(0x10);
        let mut drbg_uninit = OperationalDrbg::try_uninitialized().expect("alloc");
        assert_eq!(
            drbg_uninit.fill_bytes(&mut parent_uninit, &mut []),
            Err(Error::ModuleInErrorState)
        );
        let mut sentinel = [0xAAu8; 32];
        assert_eq!(
            drbg_uninit.fill_bytes(&mut parent_uninit, &mut sentinel),
            Err(Error::ModuleInErrorState)
        );
        assert_eq!(sentinel, [0u8; 32]);
        assert_eq!(parent_uninit.calls, 0);

        // 2. Normal 0-byte fill_bytes advances (K, V) & reseed_counter without reseeding.
        let mut parent_a = MockBridgeParent::new(0x20);
        let mut parent_b = MockBridgeParent::new(0x20);
        let mut drbg_a = OperationalDrbg::try_uninitialized().expect("alloc a");
        let mut drbg_b = OperationalDrbg::try_uninitialized().expect("alloc b");
        drbg_a.init_from_parent(&mut parent_a).expect("init a");
        drbg_b.init_from_parent(&mut parent_b).expect("init b");

        assert_eq!(drbg_a.fill_bytes(&mut parent_a, &mut []), Ok(()));
        assert_eq!(parent_a.calls, 1);
        assert_eq!(drbg_a.bytes_since_reseed(), 0);
        assert_eq!(drbg_a.inner().map(HmacDrbgSha256::reseed_counter), Some(2));

        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        drbg_a.fill_bytes(&mut parent_a, &mut out_a).expect("gen a");
        drbg_b.fill_bytes(&mut parent_b, &mut out_b).expect("gen b");
        assert_ne!(out_a, out_b);

        // 3. 0-byte fill_bytes at exact 16,384 B reseed boundary triggers 32 B reseed from parent.
        let mut parent_reseed = MockBridgeParent::new(0x30);
        let mut drbg_reseed = OperationalDrbg::try_uninitialized().expect("alloc reseed");
        drbg_reseed
            .init_from_parent(&mut parent_reseed)
            .expect("init reseed");
        let mut window = vec![0u8; 16_384];
        drbg_reseed
            .fill_bytes(&mut parent_reseed, &mut window)
            .expect("fill 16,384 B");
        assert_eq!(parent_reseed.calls, 1);
        assert_eq!(drbg_reseed.bytes_since_reseed(), 16_384);

        assert_eq!(drbg_reseed.fill_bytes(&mut parent_reseed, &mut []), Ok(()));
        assert_eq!(parent_reseed.calls, 2);
        assert_eq!(parent_reseed.last_len, 32);
        assert_eq!(
            parent_reseed.last_strength,
            REQUIRED_PARENT_SECURITY_STRENGTH_BITS
        );
        assert_eq!(drbg_reseed.bytes_since_reseed(), 0);
        assert_eq!(
            drbg_reseed.inner().map(HmacDrbgSha256::reseed_counter),
            Some(2)
        );
        assert!(drbg_reseed.is_initialized());

        // 4. 0-byte fill_bytes at reseed boundary when parent RBG fails (error or short write)
        //    zeroizes the DRBG so all future calls fail with ModuleInErrorState.
        for short_write in [false, true] {
            let mut parent_fail = MockBridgeParent::new(0x40);
            if short_write {
                parent_fail.short_write_on = Some(2);
            } else {
                parent_fail.fail_after = 1;
            }
            let mut drbg_fail = OperationalDrbg::try_uninitialized().expect("alloc fail");
            drbg_fail
                .init_from_parent(&mut parent_fail)
                .expect("init fail");
            drbg_fail
                .fill_bytes(&mut parent_fail, &mut window)
                .expect("fill 16,384 B");
            assert_eq!(
                drbg_fail.fill_bytes(&mut parent_fail, &mut []),
                Err(Error::RngFailure)
            );
            assert!(!drbg_fail.is_initialized());

            // Even if parent recovers, zeroized DRBG remains unusable.
            parent_fail.fail_after = usize::MAX;
            parent_fail.short_write_on = None;
            assert_eq!(
                drbg_fail.fill_bytes(&mut parent_fail, &mut []),
                Err(Error::ModuleInErrorState)
            );
        }
    }

    #[test]
    fn abnormal_termination_zeroizes_entire_dest_including_partial_prefix() {
        // Multi-chunk request (65,536 + 32 bytes): first 65,536-byte chunk succeeds and writes
        // pseudorandom bytes into dest[..65_536], then chunk 2 requires a reseed and fails
        // (both explicit parent error and short write). The ENTIRE dest buffer MUST be zeroized.
        for short_write in [false, true] {
            let mut parent = MockBridgeParent::new(0x50);
            if short_write {
                parent.short_write_on = Some(2);
            } else {
                parent.fail_after = 1;
            }
            let mut drbg = OperationalDrbg::try_uninitialized().expect("alloc");
            drbg.init_from_parent(&mut parent).expect("init");

            let mut dest = vec![0xCCu8; HmacDrbgSha256::MAX_BYTES_PER_REQUEST + 32];
            assert_eq!(
                drbg.fill_bytes(&mut parent, &mut dest),
                Err(Error::RngFailure)
            );
            assert!(dest.iter().all(|&b| b == 0));
            assert!(!drbg.is_initialized());
        }

        // Single-chunk short write at reseed boundary also zeroizes dest and DRBG.
        let mut parent_short = MockBridgeParent::new(0x60);
        parent_short.short_write_on = Some(2);
        let mut drbg_short = OperationalDrbg::try_uninitialized().expect("alloc");
        drbg_short
            .init_from_parent(&mut parent_short)
            .expect("init");
        let mut window = vec![0u8; 16_384];
        drbg_short
            .fill_bytes(&mut parent_short, &mut window)
            .expect("fill 16,384 B");
        let mut dest = [0xEEu8; 64];
        assert_eq!(
            drbg_short.fill_bytes(&mut parent_short, &mut dest),
            Err(Error::RngFailure)
        );
        assert_eq!(dest, [0u8; 64]);
        assert!(!drbg_short.is_initialized());

        // Short write during init_from_parent leaves DRBG uninitialized.
        let mut parent_init_short = MockBridgeParent::new(0x70);
        parent_init_short.short_write_on = Some(1);
        let mut drbg_init_short = OperationalDrbg::try_uninitialized().expect("alloc");
        assert_eq!(
            drbg_init_short.init_from_parent(&mut parent_init_short),
            Err(Error::RngFailure)
        );
        assert!(!drbg_init_short.is_initialized());

        // OneShotDrbgRng handles 0-byte read cleanly and zeroizes dest on over-read.
        let mut seed = [0x11u8, 0x22, 0x33, 0x44];
        let mut rng = OneShotDrbgRng::new(&mut seed);
        assert_eq!(rng.try_fill_bytes(&mut []), Ok(()));
        let mut over = [0xFFu8; 5];
        assert_eq!(rng.try_fill_bytes(&mut over), Err(Error::RngFailure));
        assert_eq!(over, [0u8; 5]);
    }
}
