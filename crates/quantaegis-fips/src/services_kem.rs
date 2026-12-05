//! Approved **FIPS 203 / SP 800-227 `ML-KEM`** services (`ML-KEM-512`, `ML-KEM-768`,
//! `ML-KEM-1024`) for [`FipsModule`].
//!
//! # CMVP Compliance Invariants
//! - **Conditional CAST (`IG 10.3.A`)**: Runs per-parameter-set CAST prior to first operational
//!   use.
//! - **Key Validation (`FIPS 203 §7.2 / §7.3`)**: Encapsulation keys are validated on every
//!   `ml_kem_encaps` call; generated decapsulation keys are initialized directly into heap-boxed
//!   storage via `keygen_into` and validated in place via `DecapsulationKey::validate` prior to
//!   PCT and handle registration; ciphertext lengths are validated on every `ml_kem_decaps` /
//!   `ml_kem_decaps_ephemeral` call.
//! - **Pairwise Consistency Test (`IG 10.3.A`)**: Every `ml_kem_keygen` performs an internal
//!   `Encaps -> Decaps` constant-time shared-secret equality check using the operational DRBG
//!   under a fail-closed unwind guard (covering both errors and panic unwinds) and zeroizes all
//!   secret intermediates in place before registering the handle or committing `ek_out`.
//! - **Ephemeral Single-Use (`SP 800-227 §4.2`)**: Keys created with [`KemKeyUsage::Ephemeral`]
//!   are rejected by [`FipsModule::ml_kem_decaps`] and destroyed/zeroized unconditionally on the
//!   first [`FipsModule::ml_kem_decaps_ephemeral`] call.
//! - **Plaintext Shared-Secret Output (`IG D.S Scenario 1` / `IG 9.5.A` / `TE09.16.01`)**:
//!   `ml_kem_encaps`, `ml_kem_decaps`, and `ml_kem_decaps_ephemeral` separate cryptographic
//!   establishment directly into an in-place boundary `SharedSecret` under a fail-closed guard
//!   (Action 1) from an independent operational-state re-check + caller-buffer commit + immediate
//!   in-place boundary zeroization (Action 2).

use alloc::boxed::Box;

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, SecretBytes, SharedSecret, Zeroize};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};

use crate::cast::PqcCastSlot;
use crate::drbg_bridge::OneShotDrbgRng;
use crate::handles::{KeyAlgorithm, KeyHandle, KeyUsage, StoredKey};
use crate::traits::{IntegrityVerifier, ParentRbgSource};
use crate::{FailClosedGuard, FipsModule, ServiceIndicator};

/// Approved FIPS 203 ML-KEM parameter set selector.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum MlKemParam {
    /// FIPS 203 `ML-KEM-512` (NIST Security Category 1).
    MlKem512,
    /// FIPS 203 `ML-KEM-768` (NIST Security Category 3).
    MlKem768,
    /// FIPS 203 `ML-KEM-1024` (NIST Security Category 5).
    MlKem1024,
}

impl MlKemParam {
    /// Returns the canonical encapsulation (public) key byte length.
    #[inline]
    pub const fn ek_len(self) -> usize {
        match self {
            Self::MlKem512 => ml_kem_512::EK_LEN,
            Self::MlKem768 => ml_kem_768::EK_LEN,
            Self::MlKem1024 => ml_kem_1024::EK_LEN,
        }
    }

    /// Returns the canonical ciphertext byte length.
    #[inline]
    pub const fn ct_len(self) -> usize {
        match self {
            Self::MlKem512 => ml_kem_512::CT_LEN,
            Self::MlKem768 => ml_kem_768::CT_LEN,
            Self::MlKem1024 => ml_kem_1024::CT_LEN,
        }
    }

    /// Returns the [`KeyAlgorithm`] corresponding to this parameter set.
    #[inline]
    pub const fn algorithm(self) -> KeyAlgorithm {
        match self {
            Self::MlKem512 => KeyAlgorithm::MlKem512,
            Self::MlKem768 => KeyAlgorithm::MlKem768,
            Self::MlKem1024 => KeyAlgorithm::MlKem1024,
        }
    }

    /// Returns the [`PqcCastSlot`] corresponding to this parameter set.
    #[inline]
    pub const fn cast_slot(self) -> PqcCastSlot {
        match self {
            Self::MlKem512 => PqcCastSlot::MlKem512,
            Self::MlKem768 => PqcCastSlot::MlKem768,
            Self::MlKem1024 => PqcCastSlot::MlKem1024,
        }
    }

    const fn from_algorithm(alg: KeyAlgorithm) -> Option<Self> {
        match alg {
            KeyAlgorithm::MlKem512 => Some(Self::MlKem512),
            KeyAlgorithm::MlKem768 => Some(Self::MlKem768),
            KeyAlgorithm::MlKem1024 => Some(Self::MlKem1024),
            _ => None,
        }
    }
}

/// Lifecycle policy for a generated ML-KEM decapsulation key handle (`SP 800-227 §4.2`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum KemKeyUsage {
    /// Static decapsulation key reusable across multiple [`FipsModule::ml_kem_decaps`] calls.
    Static,
    /// Ephemeral single-use decapsulation key accepted ONLY by
    /// [`FipsModule::ml_kem_decaps_ephemeral`] and destroyed unconditionally on first use.
    Ephemeral,
}

impl KemKeyUsage {
    #[inline]
    const fn to_key_usage(self) -> KeyUsage {
        match self {
            Self::Static => KeyUsage::MlKemStatic,
            Self::Ephemeral => KeyUsage::MlKemEphemeral,
        }
    }
}

/// Independent Action 2 (`IG 9.5.A` / `TE09.16.01`): re-verifies operational state, commits the
/// 32-byte shared secret into `ss_out`, and immediately zeroizes the boundary `SharedSecret`
/// **in place**.
#[inline(never)]
fn commit_shared_secret<I: IntegrityVerifier, P: ParentRbgSource>(
    module: &mut FipsModule<I, P>,
    ss: &mut SharedSecret,
    ss_out: &mut [u8; 32],
) -> Result<()> {
    #[cfg(test)]
    if module.fault == crate::FaultTarget::KemCommitGate {
        // Inject ErrorState transition and fall through to the real production gate below.
        module.enter_error_state();
    }
    if let Err(e) = module.require_operational() {
        ss.zeroize();
        return Err(e);
    }
    ss_out.copy_from_slice(ss.expose_secret());
    ss.zeroize();
    Ok(())
}

/// Independent Action 2 (`IG 9.5.A` / `TE09.16.01`): re-verifies operational state and output
/// bounds, commits `(ct, ss)` into caller buffers, and immediately zeroizes the boundary
/// `SharedSecret` **in place**.
#[inline(never)]
fn commit_kem_encaps_output<I: IntegrityVerifier, P: ParentRbgSource>(
    module: &mut FipsModule<I, P>,
    ct_bytes: &[u8],
    ss: &mut SharedSecret,
    ct_out: &mut [u8],
    ss_out: &mut [u8; 32],
) -> Result<()> {
    #[cfg(test)]
    if module.fault == crate::FaultTarget::KemCommitGate {
        // Inject ErrorState transition and fall through to the real production gate below.
        module.enter_error_state();
    }
    if let Err(e) = module.require_operational() {
        ss.zeroize();
        return Err(e);
    }
    if ct_out.len() != ct_bytes.len() {
        ss.zeroize();
        return Err(Error::InvalidLength {
            expected: ct_bytes.len(),
            actual: ct_out.len(),
        });
    }
    ct_out.copy_from_slice(ct_bytes);
    ss_out.copy_from_slice(ss.expose_secret());
    ss.zeroize();
    Ok(())
}

/// Distinguishes normal caller ciphertext-length errors from fatal internal decapsulation errors.
enum DecapsError {
    BadCiphertextLength(Error),
    PrimitiveFatal(Error),
}

fn decaps_stored_key_into(
    stored: &StoredKey,
    ct_bytes: &[u8],
    ss_out: &mut SharedSecret,
) -> core::result::Result<(), DecapsError> {
    match stored {
        StoredKey::MlKem512(dk) => {
            let ct = ml_kem_512::Ciphertext::from_bytes(ct_bytes)
                .map_err(DecapsError::BadCiphertextLength)?;
            MlKem512::decaps_into(dk, &ct, ss_out).map_err(DecapsError::PrimitiveFatal)
        }
        StoredKey::MlKem768(dk) => {
            let ct = ml_kem_768::Ciphertext::from_bytes(ct_bytes)
                .map_err(DecapsError::BadCiphertextLength)?;
            MlKem768::decaps_into(dk, &ct, ss_out).map_err(DecapsError::PrimitiveFatal)
        }
        StoredKey::MlKem1024(dk) => {
            let ct = ml_kem_1024::Ciphertext::from_bytes(ct_bytes)
                .map_err(DecapsError::BadCiphertextLength)?;
            MlKem1024::decaps_into(dk, &ct, ss_out).map_err(DecapsError::PrimitiveFatal)
        }
        _ => Err(DecapsError::PrimitiveFatal(Error::PolicyViolation)),
    }
}

macro_rules! impl_ml_kem_keygen_helper {
    ($fn_name:ident, $alg:ty, $mod_path:path, $variant:ident) => {
        #[inline(never)]
        fn $fn_name<I: IntegrityVerifier, P: ParentRbgSource>(
            module: &mut FipsModule<I, P>,
            usage: KeyUsage,
            seed_kg: &mut [u8; 64],
            seed_pct: &mut [u8; 32],
            ek_out: &mut [u8],
        ) -> Result<KeyHandle> {
            use $mod_path as M;
            #[cfg(test)]
            let fault = module.fault;
            let guard = FailClosedGuard::arm(
                &mut module.state,
                &mut module.handles,
                &mut module.drbg,
                &mut module.parent_rbg,
                &mut module.cast_tracker,
                &mut module.ops_since_periodic,
            );

            // Allocate heap-boxed `dk` BEFORE writing secret key bytes so `dk` never moves across
            // stack frames.
            let mut ek = M::EncapsulationKey::zeroed();
            let mut dk = Box::new(M::DecapsulationKey::zeroed());
            {
                let mut rng_kg = OneShotDrbgRng::new(seed_kg);
                <$alg>::keygen_into(&mut rng_kg, &mut ek, &mut dk)
                    .map_err(|_| Error::RngFailure)?;
            }

            // FIPS 203 §7.3 decapsulation key validation in place before PCT and storage.
            dk.validate()
                .map_err(|_| Error::PairwiseConsistencyFailed)?;

            // Mandatory FIPS 140-3 IG 10.3.A PCT: in-place Encaps -> Decaps constant-time check.
            let pct_passed = {
                #[cfg(test)]
                #[allow(clippy::panic)]
                {
                    assert!(
                        fault != crate::FaultTarget::MlKemPctUnwind,
                        "injected ML-KEM PCT unwind"
                    );
                }
                let mut ct = M::Ciphertext::zeroed();
                let mut ss1 = SharedSecret::new([0u8; 32]);
                let mut ss2 = SharedSecret::new([0u8; 32]);
                let mut rng_pct = OneShotDrbgRng::new(seed_pct);
                <$alg>::encaps_into(&ek, &mut rng_pct, &mut ct, &mut ss1)
                    .map_err(|_| Error::PairwiseConsistencyFailed)?;
                <$alg>::decaps_into(&dk, &ct, &mut ss2)
                    .map_err(|_| Error::PairwiseConsistencyFailed)?;
                let eq = ct_eq_slice(ss1.expose_secret(), ss2.expose_secret()).into_bool();
                #[cfg(test)]
                let eq = eq && fault != crate::FaultTarget::MlKemPct;
                eq
            };
            if !pct_passed {
                return Err(Error::PairwiseConsistencyFailed);
            }

            let handle = guard.handles.insert(usage, StoredKey::$variant(dk))?;
            guard.disarm();
            ek_out.copy_from_slice(ek.as_bytes());
            Ok(handle)
        }
    };
}

impl_ml_kem_keygen_helper!(ml_kem_512_keygen, MlKem512, ml_kem_512, MlKem512);
impl_ml_kem_keygen_helper!(ml_kem_768_keygen, MlKem768, ml_kem_768, MlKem768);
impl_ml_kem_keygen_helper!(ml_kem_1024_keygen, MlKem1024, ml_kem_1024, MlKem1024);

impl<I: IntegrityVerifier, P: ParentRbgSource> FipsModule<I, P> {
    /// Approved **FIPS 203 / SP 800-227 `ML-KEM.KeyGen`** service.
    ///
    /// Runs conditional CAST (if not yet passed), generates `(ek, dk)` from the operational DRBG
    /// directly into heap-boxed key storage, validates `dk` per FIPS 203 §7.3, runs a mandatory
    /// `Encaps -> Decaps` PCT under a fail-closed unwind guard, and only on success stores `dk`
    /// in a module-owned handle and writes `ek` into `ek_out`.
    pub fn ml_kem_keygen(
        &mut self,
        param: MlKemParam,
        usage: KemKeyUsage,
        ek_out: &mut [u8],
    ) -> Result<(KeyHandle, ServiceIndicator)> {
        self.enter_approved_service()?;
        if ek_out.len() != param.ek_len() {
            return Err(Error::InvalidLength {
                expected: param.ek_len(),
                actual: ek_out.len(),
            });
        }
        if !self.handles.has_free_slot() {
            return Err(Error::PolicyViolation);
        }
        self.ensure_pqc_cast(param.cast_slot())?;

        // Draw 64 B for KeyGen (d || z) + 32 B for mandatory PCT Encaps (m) under FailClosedGuard.
        let mut seed_kg = SecretBytes::new([0u8; 64]);
        let mut seed_pct = SecretBytes::new([0u8; 32]);
        self.fill_drbg_fail_closed(seed_kg.expose_secret_mut())?;
        self.fill_drbg_fail_closed(seed_pct.expose_secret_mut())?;

        let key_usage = usage.to_key_usage();
        let handle = match param {
            MlKemParam::MlKem512 => ml_kem_512_keygen(
                self,
                key_usage,
                seed_kg.expose_secret_mut(),
                seed_pct.expose_secret_mut(),
                ek_out,
            )?,
            MlKemParam::MlKem768 => ml_kem_768_keygen(
                self,
                key_usage,
                seed_kg.expose_secret_mut(),
                seed_pct.expose_secret_mut(),
                ek_out,
            )?,
            MlKemParam::MlKem1024 => ml_kem_1024_keygen(
                self,
                key_usage,
                seed_kg.expose_secret_mut(),
                seed_pct.expose_secret_mut(),
                ek_out,
            )?,
        };

        Ok((
            handle,
            ServiceIndicator::Approved {
                standard: "FIPS 203 / SP 800-227",
            },
        ))
    }

    /// Approved **FIPS 203 / SP 800-227 `ML-KEM.Encaps`** service (`IG D.S Scenario 1`).
    ///
    /// Validates `ek_bytes` per FIPS 203 §7.2 (normal error on invalid modulus or length), runs
    /// conditional CAST, establishes `(ct, ss)` in place inside the boundary under a fail-closed
    /// unwind guard (Action 1), and independently commits `(ct, ss)` to caller buffers while
    /// zeroizing the boundary shared secret in place (Action 2).
    pub fn ml_kem_encaps(
        &mut self,
        param: MlKemParam,
        ek_bytes: &[u8],
        ct_out: &mut [u8],
        ss_out: &mut [u8; 32],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        if ct_out.len() != param.ct_len() {
            return Err(Error::InvalidLength {
                expected: param.ct_len(),
                actual: ct_out.len(),
            });
        }
        self.ensure_pqc_cast(param.cast_slot())?;

        let mut ss = SharedSecret::new([0u8; 32]);
        match param {
            MlKemParam::MlKem512 => {
                let ek = ml_kem_512::EncapsulationKey::from_bytes(ek_bytes)?;
                let mut seed = SecretBytes::new([0u8; 32]);
                self.fill_drbg_fail_closed(seed.expose_secret_mut())?;
                let mut ct = ml_kem_512::Ciphertext::zeroed();
                {
                    let guard = FailClosedGuard::arm(
                        &mut self.state,
                        &mut self.handles,
                        &mut self.drbg,
                        &mut self.parent_rbg,
                        &mut self.cast_tracker,
                        &mut self.ops_since_periodic,
                    );
                    let mut rng = OneShotDrbgRng::new(seed.expose_secret_mut());
                    MlKem512::encaps_into(&ek, &mut rng, &mut ct, &mut ss)
                        .map_err(|_| Error::RngFailure)?;
                    guard.disarm();
                }
                commit_kem_encaps_output(self, ct.as_bytes(), &mut ss, ct_out, ss_out)?;
            }
            MlKemParam::MlKem768 => {
                let ek = ml_kem_768::EncapsulationKey::from_bytes(ek_bytes)?;
                let mut seed = SecretBytes::new([0u8; 32]);
                self.fill_drbg_fail_closed(seed.expose_secret_mut())?;
                let mut ct = ml_kem_768::Ciphertext::zeroed();
                {
                    let guard = FailClosedGuard::arm(
                        &mut self.state,
                        &mut self.handles,
                        &mut self.drbg,
                        &mut self.parent_rbg,
                        &mut self.cast_tracker,
                        &mut self.ops_since_periodic,
                    );
                    let mut rng = OneShotDrbgRng::new(seed.expose_secret_mut());
                    MlKem768::encaps_into(&ek, &mut rng, &mut ct, &mut ss)
                        .map_err(|_| Error::RngFailure)?;
                    guard.disarm();
                }
                commit_kem_encaps_output(self, ct.as_bytes(), &mut ss, ct_out, ss_out)?;
            }
            MlKemParam::MlKem1024 => {
                let ek = ml_kem_1024::EncapsulationKey::from_bytes(ek_bytes)?;
                let mut seed = SecretBytes::new([0u8; 32]);
                self.fill_drbg_fail_closed(seed.expose_secret_mut())?;
                let mut ct = ml_kem_1024::Ciphertext::zeroed();
                {
                    let guard = FailClosedGuard::arm(
                        &mut self.state,
                        &mut self.handles,
                        &mut self.drbg,
                        &mut self.parent_rbg,
                        &mut self.cast_tracker,
                        &mut self.ops_since_periodic,
                    );
                    let mut rng = OneShotDrbgRng::new(seed.expose_secret_mut());
                    MlKem1024::encaps_into(&ek, &mut rng, &mut ct, &mut ss)
                        .map_err(|_| Error::RngFailure)?;
                    guard.disarm();
                }
                commit_kem_encaps_output(self, ct.as_bytes(), &mut ss, ct_out, ss_out)?;
            }
        }

        Ok(ServiceIndicator::Approved {
            standard: "FIPS 203 / SP 800-227",
        })
    }

    /// Approved **FIPS 203 / SP 800-227 `ML-KEM.Decaps`** service for **static** key handles
    /// (`IG D.S Scenario 1`).
    ///
    /// Rejects [`KeyUsage::MlKemEphemeral`] handles with [`Error::PolicyViolation`].
    pub fn ml_kem_decaps(
        &mut self,
        handle: KeyHandle,
        ct_bytes: &[u8],
        ss_out: &mut [u8; 32],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        if handle.usage() != KeyUsage::MlKemStatic {
            return Err(Error::PolicyViolation);
        }
        let param = MlKemParam::from_algorithm(handle.algorithm()).ok_or(Error::PolicyViolation)?;
        if ct_bytes.len() != param.ct_len() {
            return Err(Error::InvalidLength {
                expected: param.ct_len(),
                actual: ct_bytes.len(),
            });
        }
        self.ensure_pqc_cast(param.cast_slot())?;
        // Validate handle before arming fail-closed primitive guard (missing handle is a normal error).
        let _ = self
            .handles
            .get(handle, param.algorithm(), KeyUsage::MlKemStatic)?;

        // Action 1: decapsulate in place under FailClosedGuard (covers fatal errors & unwinds).
        let mut ss = SharedSecret::new([0u8; 32]);
        {
            let guard = FailClosedGuard::arm(
                &mut self.state,
                &mut self.handles,
                &mut self.drbg,
                &mut self.parent_rbg,
                &mut self.cast_tracker,
                &mut self.ops_since_periodic,
            );
            let stored = guard
                .handles
                .get(handle, param.algorithm(), KeyUsage::MlKemStatic)?;
            match decaps_stored_key_into(stored, ct_bytes, &mut ss) {
                Ok(()) => guard.disarm(),
                Err(DecapsError::BadCiphertextLength(e)) => {
                    guard.disarm();
                    return Err(e);
                }
                Err(DecapsError::PrimitiveFatal(e)) => return Err(e),
            }
        }

        // Action 2: independently verify operational state, commit `ss_out`, and wipe in place.
        commit_shared_secret(self, &mut ss, ss_out)?;
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 203 / SP 800-227",
        })
    }

    /// Approved **FIPS 203 / SP 800-227 §4.2 `ML-KEM.Decaps` (Ephemeral Single-Use)** service
    /// (`IG D.S Scenario 1`).
    ///
    /// Accepts ONLY [`KeyUsage::MlKemEphemeral`] handles and unconditionally destroys and zeroizes
    /// the key on the first decapsulation attempt (even if ciphertext length validation fails).
    pub fn ml_kem_decaps_ephemeral(
        &mut self,
        handle: KeyHandle,
        ct_bytes: &[u8],
        ss_out: &mut [u8; 32],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        if handle.usage() != KeyUsage::MlKemEphemeral {
            return Err(Error::PolicyViolation);
        }
        let param = MlKemParam::from_algorithm(handle.algorithm()).ok_or(Error::PolicyViolation)?;
        self.ensure_pqc_cast(param.cast_slot())?;
        // Verify handle exists before arming fail-closed guard (invalid/stale handle is a normal error).
        let _ = self
            .handles
            .get(handle, param.algorithm(), KeyUsage::MlKemEphemeral)?;

        // Action 1: unconditionally consume & zeroize ephemeral handle while decapsulating in place
        // under FailClosedGuard.
        let mut ss = SharedSecret::new([0u8; 32]);
        {
            let guard = FailClosedGuard::arm(
                &mut self.state,
                &mut self.handles,
                &mut self.drbg,
                &mut self.parent_rbg,
                &mut self.cast_tracker,
                &mut self.ops_since_periodic,
            );
            let outcome = guard
                .handles
                .consume_ephemeral(handle, param.algorithm(), |stored| {
                    Ok(decaps_stored_key_into(stored, ct_bytes, &mut ss))
                })?;
            match outcome {
                Ok(()) => guard.disarm(),
                Err(DecapsError::BadCiphertextLength(e)) => {
                    guard.disarm();
                    return Err(e);
                }
                Err(DecapsError::PrimitiveFatal(e)) => return Err(e),
            }
        }

        // Action 2: independently verify operational state, commit `ss_out`, and wipe in place.
        commit_shared_secret(self, &mut ss, ss_out)?;
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 203 / SP 800-227",
        })
    }
}
