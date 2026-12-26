//! Approved **FIPS 204 `ML-DSA`** and **FIPS 205 `SLH-DSA`** digital signature services for
//! [`FipsModule`].
//!
//! # CMVP Compliance Invariants
//! - **Conditional CAST (`IG 10.3.A`)**: Runs per-parameter-set CAST prior to first operational
//!   use.
//! - **In-Place Key Generation**: Signing keys are allocated in heap-boxed storage prior to
//!   generation via `keygen_into`, preventing unwiped stack copies of private keys.
//! - **ML-DSA PCT (`IG 10.3.A`)**: Every `ml_dsa_keygen` signs a fixed internal message using the
//!   operational DRBG under a fail-closed unwind guard and verifies it against `vk`, zeroizing
//!   transient buffers before registering the handle or committing `vk_out`.
//! - **SLH-DSA PCT (`IG 10.3.A`)**: Every `slh_dsa_keygen` directly compares `PK.seed` in
//!   `vk.as_bytes()[..N]` (returned by `KeyGen`) against `sk.expose_bytes()[2*N..3*N]` in constant
//!   time under a fail-closed unwind guard — never calling `sk.verifying_key()`.
//! - **Stack Safety**: SLH-DSA signing allocates a [`ZeroizingVec`] on the heap (`sign_into`) and
//!   verification uses `verify_bytes` directly, avoiding 50 KiB stack frames.

use alloc::boxed::Box;
use alloc::vec::Vec;

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Error, Result, SecretBytes};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
};

use crate::cast::PqcCastSlot;
use crate::drbg_bridge::OneShotDrbgRng;
use crate::handles::{KeyAlgorithm, KeyHandle, KeyUsage, StoredKey, ZeroizingVec};
use crate::traits::{IntegrityVerifier, ParentRbgSource};
use crate::{FailClosedGuard, FipsModule, ServiceIndicator};

/// Fixed internal message for ML-DSA Pairwise Consistency Tests (PCTs).
const PCT_MSG: &[u8] = b"quantaegis-fips-140-3-pct-v1";
/// Fixed internal context string for ML-DSA PCTs.
const PCT_CTX: &[u8] = b"quantaegis-fips-pct";

/// Approved FIPS 204 ML-DSA parameter set selector.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum MlDsaParam {
    /// FIPS 204 `ML-DSA-44` (NIST Security Category 2).
    MlDsa44,
    /// FIPS 204 `ML-DSA-65` (NIST Security Category 3).
    MlDsa65,
    /// FIPS 204 `ML-DSA-87` (NIST Security Category 5).
    MlDsa87,
}

impl MlDsaParam {
    /// Returns the verifying (public) key length in bytes.
    #[inline]
    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::PK_LEN,
            Self::MlDsa65 => ml_dsa_65::PK_LEN,
            Self::MlDsa87 => ml_dsa_87::PK_LEN,
        }
    }

    /// Returns the signature length in bytes.
    #[inline]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::SIG_LEN,
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
            Self::MlDsa87 => ml_dsa_87::SIG_LEN,
        }
    }

    /// Returns the [`KeyAlgorithm`] corresponding to this parameter set.
    #[inline]
    pub const fn algorithm(self) -> KeyAlgorithm {
        match self {
            Self::MlDsa44 => KeyAlgorithm::MlDsa44,
            Self::MlDsa65 => KeyAlgorithm::MlDsa65,
            Self::MlDsa87 => KeyAlgorithm::MlDsa87,
        }
    }

    /// Returns the [`PqcCastSlot`] corresponding to this parameter set.
    #[inline]
    pub const fn cast_slot(self) -> PqcCastSlot {
        match self {
            Self::MlDsa44 => PqcCastSlot::MlDsa44,
            Self::MlDsa65 => PqcCastSlot::MlDsa65,
            Self::MlDsa87 => PqcCastSlot::MlDsa87,
        }
    }

    const fn from_algorithm(alg: KeyAlgorithm) -> Option<Self> {
        match alg {
            KeyAlgorithm::MlDsa44 => Some(Self::MlDsa44),
            KeyAlgorithm::MlDsa65 => Some(Self::MlDsa65),
            KeyAlgorithm::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }
}

/// Approved FIPS 205 SLH-DSA (SHAKE256) parameter set selector.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SlhDsaParam {
    /// FIPS 205 `SLH-DSA-SHAKE-128s`.
    Shake128s,
    /// FIPS 205 `SLH-DSA-SHAKE-128f`.
    Shake128f,
    /// FIPS 205 `SLH-DSA-SHAKE-192s`.
    Shake192s,
    /// FIPS 205 `SLH-DSA-SHAKE-192f`.
    Shake192f,
    /// FIPS 205 `SLH-DSA-SHAKE-256s`.
    Shake256s,
    /// FIPS 205 `SLH-DSA-SHAKE-256f`.
    Shake256f,
}

impl SlhDsaParam {
    /// Returns the security parameter `n` in bytes (`16`, `24`, or `32`).
    #[inline]
    pub const fn n_bytes(self) -> usize {
        match self {
            Self::Shake128s => slh_dsa_shake_128s::N,
            Self::Shake128f => slh_dsa_shake_128f::N,
            Self::Shake192s => slh_dsa_shake_192s::N,
            Self::Shake192f => slh_dsa_shake_192f::N,
            Self::Shake256s => slh_dsa_shake_256s::N,
            Self::Shake256f => slh_dsa_shake_256f::N,
        }
    }

    /// Returns the verifying (public) key length in bytes (`2n`).
    #[inline]
    pub const fn pk_len(self) -> usize {
        match self {
            Self::Shake128s => slh_dsa_shake_128s::PK_LEN,
            Self::Shake128f => slh_dsa_shake_128f::PK_LEN,
            Self::Shake192s => slh_dsa_shake_192s::PK_LEN,
            Self::Shake192f => slh_dsa_shake_192f::PK_LEN,
            Self::Shake256s => slh_dsa_shake_256s::PK_LEN,
            Self::Shake256f => slh_dsa_shake_256f::PK_LEN,
        }
    }

    /// Returns the signature length in bytes.
    #[inline]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::Shake128s => slh_dsa_shake_128s::SIG_LEN,
            Self::Shake128f => slh_dsa_shake_128f::SIG_LEN,
            Self::Shake192s => slh_dsa_shake_192s::SIG_LEN,
            Self::Shake192f => slh_dsa_shake_192f::SIG_LEN,
            Self::Shake256s => slh_dsa_shake_256s::SIG_LEN,
            Self::Shake256f => slh_dsa_shake_256f::SIG_LEN,
        }
    }

    /// Returns the [`KeyAlgorithm`] corresponding to this parameter set.
    #[inline]
    pub const fn algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Shake128s => KeyAlgorithm::SlhDsaShake128s,
            Self::Shake128f => KeyAlgorithm::SlhDsaShake128f,
            Self::Shake192s => KeyAlgorithm::SlhDsaShake192s,
            Self::Shake192f => KeyAlgorithm::SlhDsaShake192f,
            Self::Shake256s => KeyAlgorithm::SlhDsaShake256s,
            Self::Shake256f => KeyAlgorithm::SlhDsaShake256f,
        }
    }

    /// Returns the [`PqcCastSlot`] corresponding to this parameter set.
    #[inline]
    pub const fn cast_slot(self) -> PqcCastSlot {
        match self {
            Self::Shake128s => PqcCastSlot::SlhDsaShake128s,
            Self::Shake128f => PqcCastSlot::SlhDsaShake128f,
            Self::Shake192s => PqcCastSlot::SlhDsaShake192s,
            Self::Shake192f => PqcCastSlot::SlhDsaShake192f,
            Self::Shake256s => PqcCastSlot::SlhDsaShake256s,
            Self::Shake256f => PqcCastSlot::SlhDsaShake256f,
        }
    }

    const fn from_algorithm(alg: KeyAlgorithm) -> Option<Self> {
        match alg {
            KeyAlgorithm::SlhDsaShake128s => Some(Self::Shake128s),
            KeyAlgorithm::SlhDsaShake128f => Some(Self::Shake128f),
            KeyAlgorithm::SlhDsaShake192s => Some(Self::Shake192s),
            KeyAlgorithm::SlhDsaShake192f => Some(Self::Shake192f),
            KeyAlgorithm::SlhDsaShake256s => Some(Self::Shake256s),
            KeyAlgorithm::SlhDsaShake256f => Some(Self::Shake256f),
            _ => None,
        }
    }
}

macro_rules! impl_ml_dsa_keygen_helper {
    ($fn_name:ident, $alg:ty, $mod_path:path, $variant:ident) => {
        #[inline(never)]
        fn $fn_name<I: IntegrityVerifier, P: ParentRbgSource>(
            module: &mut FipsModule<I, P>,
            seed_kg: &mut [u8; 32],
            seed_pct: &mut [u8; 32],
            commit: impl FnOnce(&[u8]),
        ) -> Result<KeyHandle> {
            use $mod_path as M;

            #[inline(never)]
            fn do_keygen_into(
                seed: &mut [u8; 32],
                vk_out: &mut M::VerifyingKey,
                sk_out: &mut M::SigningKey,
            ) -> Result<()> {
                let mut rng = OneShotDrbgRng::new(seed);
                <$alg>::keygen_into(&mut rng, vk_out, sk_out)
            }

            #[inline(never)]
            fn do_pct(vk: &M::VerifyingKey, sk: &M::SigningKey, seed: &mut [u8; 32]) -> Result<()> {
                let mut rng = OneShotDrbgRng::new(seed);
                let mut sig = SecretBytes::new([0u8; M::SIG_LEN]);
                sk.sign_into(PCT_MSG, PCT_CTX, &mut rng, sig.expose_secret_mut())?;
                vk.verify_bytes(PCT_MSG, PCT_CTX, sig.expose_secret())
            }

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

            // Allocate heap-boxed `sk` BEFORE writing private key bytes (no stack-to-heap copy).
            let mut vk = Box::new(M::VerifyingKey::zeroed());
            let mut sk = Box::new(M::SigningKey::zeroed());
            do_keygen_into(seed_kg, &mut vk, &mut sk).map_err(|_| Error::RngFailure)?;

            let pct_ok = do_pct(&vk, &sk, seed_pct).is_ok();
            #[cfg(test)]
            let pct_ok = pct_ok && fault != crate::FaultTarget::MlDsaPct;
            if !pct_ok {
                return Err(Error::PairwiseConsistencyFailed);
            }

            let handle = guard
                .handles
                .insert(KeyUsage::MlDsaSigning, StoredKey::$variant(sk))?;
            commit(vk.as_bytes());
            guard.disarm();
            Ok(handle)
        }
    };
}

impl_ml_dsa_keygen_helper!(ml_dsa_44_keygen, MlDsa44, ml_dsa_44, MlDsa44);
impl_ml_dsa_keygen_helper!(ml_dsa_65_keygen, MlDsa65, ml_dsa_65, MlDsa65);
impl_ml_dsa_keygen_helper!(ml_dsa_87_keygen, MlDsa87, ml_dsa_87, MlDsa87);

macro_rules! impl_slh_dsa_keygen_helper {
    ($fn_name:ident, $alg:ty, $mod_path:path, $variant:ident) => {
        #[inline(never)]
        fn $fn_name<I: IntegrityVerifier, P: ParentRbgSource>(
            module: &mut FipsModule<I, P>,
            seed_kg: &mut [u8],
            vk_out: &mut [u8],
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

            // Allocate heap-boxed `sk` BEFORE writing private key bytes (no stack-to-heap copy).
            let mut vk = M::VerifyingKey::zeroed();
            let mut sk = Box::new(M::SigningKey::zeroed());
            {
                let mut rng = OneShotDrbgRng::new(seed_kg);
                <$alg>::keygen_into(&mut rng, &mut vk, &mut sk).map_err(|_| Error::RngFailure)?;
            }

            // FIPS 140-3 IG 10.3.A SLH-DSA PCT: directly compare `PK.seed` from `vk` returned by
            // `KeyGen` against `sk.expose_bytes()[2*N..3*N]` (never `sk.verifying_key()`!).
            let pct_ok = ct_eq_slice(
                &vk.as_bytes()[..M::N],
                &sk.expose_bytes()[2 * M::N..3 * M::N],
            )
            .into_bool();
            #[cfg(test)]
            let pct_ok = pct_ok && fault != crate::FaultTarget::SlhDsaPct;
            if !pct_ok {
                return Err(Error::PairwiseConsistencyFailed);
            }

            let handle = guard
                .handles
                .insert(KeyUsage::SlhDsaSigning, StoredKey::$variant(sk))?;
            guard.disarm();
            vk_out.copy_from_slice(vk.as_bytes());
            Ok(handle)
        }
    };
}

impl_slh_dsa_keygen_helper!(
    slh_dsa_128s_keygen,
    SlhDsaShake128s,
    slh_dsa_shake_128s,
    SlhDsaShake128s
);
impl_slh_dsa_keygen_helper!(
    slh_dsa_128f_keygen,
    SlhDsaShake128f,
    slh_dsa_shake_128f,
    SlhDsaShake128f
);
impl_slh_dsa_keygen_helper!(
    slh_dsa_192s_keygen,
    SlhDsaShake192s,
    slh_dsa_shake_192s,
    SlhDsaShake192s
);
impl_slh_dsa_keygen_helper!(
    slh_dsa_192f_keygen,
    SlhDsaShake192f,
    slh_dsa_shake_192f,
    SlhDsaShake192f
);
impl_slh_dsa_keygen_helper!(
    slh_dsa_256s_keygen,
    SlhDsaShake256s,
    slh_dsa_shake_256s,
    SlhDsaShake256s
);
impl_slh_dsa_keygen_helper!(
    slh_dsa_256f_keygen,
    SlhDsaShake256f,
    slh_dsa_shake_256f,
    SlhDsaShake256f
);

impl<I: IntegrityVerifier, P: ParentRbgSource> FipsModule<I, P> {
    /// Approved **FIPS 204 `ML-DSA.KeyGen`** service.
    ///
    /// Runs conditional CAST, generates `(vk, sk)` directly into heap-boxed key storage from the
    /// operational DRBG, executes a mandatory `Sign -> Verify` PCT under a fail-closed unwind
    /// guard, and only on success registers `sk` in a module-owned handle and writes `vk` into
    /// `vk_out`.
    pub fn ml_dsa_keygen(
        &mut self,
        param: MlDsaParam,
        vk_out: &mut [u8],
    ) -> Result<(KeyHandle, ServiceIndicator)> {
        self.ml_dsa_keygen_with(param, vk_out.len(), |key| vk_out.copy_from_slice(key))
    }

    /// FIPS 204, Algorithm 1. Variant of [`Self::ml_dsa_keygen`] that calls `commit` with the key
    /// after all checks and handle registration. The callback runs once on success
    /// and must accept exactly `vk_len` bytes. Unwinding from it locks the module.
    pub fn ml_dsa_keygen_with(
        &mut self,
        param: MlDsaParam,
        vk_len: usize,
        commit: impl FnOnce(&[u8]),
    ) -> Result<(KeyHandle, ServiceIndicator)> {
        self.enter_approved_service()?;
        if vk_len != param.pk_len() {
            return Err(Error::InvalidLength {
                expected: param.pk_len(),
                actual: vk_len,
            });
        }
        if !self.handles.has_free_slot() {
            return Err(Error::PolicyViolation);
        }
        self.ensure_pqc_cast(param.cast_slot())?;

        let mut seed_kg = SecretBytes::new([0u8; 32]);
        let mut seed_pct = SecretBytes::new([0u8; 32]);
        self.fill_drbg_fail_closed(seed_kg.expose_secret_mut())?;
        self.fill_drbg_fail_closed(seed_pct.expose_secret_mut())?;

        let handle = match param {
            MlDsaParam::MlDsa44 => ml_dsa_44_keygen(
                self,
                seed_kg.expose_secret_mut(),
                seed_pct.expose_secret_mut(),
                commit,
            )?,
            MlDsaParam::MlDsa65 => ml_dsa_65_keygen(
                self,
                seed_kg.expose_secret_mut(),
                seed_pct.expose_secret_mut(),
                commit,
            )?,
            MlDsaParam::MlDsa87 => ml_dsa_87_keygen(
                self,
                seed_kg.expose_secret_mut(),
                seed_pct.expose_secret_mut(),
                commit,
            )?,
        };

        Ok((
            handle,
            ServiceIndicator::Approved {
                standard: "FIPS 204",
            },
        ))
    }

    /// Approved **FIPS 204 `ML-DSA.Sign`** service (hedged mode using operational DRBG).
    pub fn ml_dsa_sign(
        &mut self,
        handle: KeyHandle,
        msg: &[u8],
        ctx: &[u8],
        sig_out: &mut [u8],
    ) -> Result<ServiceIndicator> {
        let sig = self.ml_dsa_signature(handle, msg, ctx, sig_out.len(), None)?;
        sig_out.copy_from_slice(&sig);
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 204",
        })
    }

    /// FIPS 204, Algorithm 2. Variant of [`Self::ml_dsa_sign`] that takes a staging buffer of
    /// exactly [`MlDsaParam::sig_len`] bytes. Calls `commit` once after the final state check,
    /// never on error. The buffer is zeroized on drop, including during unwinding.
    pub fn ml_dsa_sign_staged(
        &mut self,
        handle: KeyHandle,
        msg: &[u8],
        ctx: &[u8],
        staging: Vec<u8>,
        commit: impl FnOnce(&[u8]),
    ) -> Result<ServiceIndicator> {
        let buf = ZeroizingVec::from_vec(staging);
        let sig = self.ml_dsa_signature(handle, msg, ctx, buf.len(), Some(buf))?;
        commit(&sig);
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 204",
        })
    }

    /// FIPS 204, Algorithm 2. Keep the signature private until the final state check.
    fn ml_dsa_signature(
        &mut self,
        handle: KeyHandle,
        msg: &[u8],
        ctx: &[u8],
        sig_len: usize,
        staging: Option<ZeroizingVec>,
    ) -> Result<ZeroizingVec> {
        self.enter_approved_service()?;
        if ctx.len() > quantaegis_ml_dsa::MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: quantaegis_ml_dsa::MAX_CTX_LEN,
                actual: ctx.len(),
            });
        }
        if handle.usage() != KeyUsage::MlDsaSigning {
            return Err(Error::PolicyViolation);
        }
        let param = MlDsaParam::from_algorithm(handle.algorithm()).ok_or(Error::PolicyViolation)?;
        if sig_len != param.sig_len() {
            return Err(Error::InvalidLength {
                expected: param.sig_len(),
                actual: sig_len,
            });
        }
        // Verify handle validity BEFORE drawing randomness from the operational DRBG.
        let _ = self
            .handles
            .get(handle, param.algorithm(), KeyUsage::MlDsaSigning)?;
        self.ensure_pqc_cast(param.cast_slot())?;

        let mut rnd = SecretBytes::new([0u8; 32]);
        self.fill_drbg_fail_closed(rnd.expose_secret_mut())?;

        let mut sig_buf = match staging {
            Some(buf) => buf,
            None => ZeroizingVec::try_zeroed(param.sig_len())?,
        };
        {
            // Guard primitive execution so any fatal error or panic unwind latches ErrorState.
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
                .get(handle, param.algorithm(), KeyUsage::MlDsaSigning)?;
            let mut rng = OneShotDrbgRng::new(rnd.expose_secret_mut());
            match stored {
                StoredKey::MlDsa44(sk) => sk.sign_into(msg, ctx, &mut rng, &mut sig_buf)?,
                StoredKey::MlDsa65(sk) => sk.sign_into(msg, ctx, &mut rng, &mut sig_buf)?,
                StoredKey::MlDsa87(sk) => sk.sign_into(msg, ctx, &mut rng, &mut sig_buf)?,
                _ => return Err(Error::PolicyViolation),
            }
            guard.disarm();
        }

        self.require_operational()?;
        Ok(sig_buf)
    }

    /// Approved **FIPS 204 `ML-DSA.Verify`** service.
    ///
    /// Returns [`Error::InvalidSignature`] on signature mismatch while keeping the module in
    /// [`crate::FipsModuleState::OperationalApproved`].
    pub fn ml_dsa_verify(
        &mut self,
        param: MlDsaParam,
        vk_bytes: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        if ctx.len() > quantaegis_ml_dsa::MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: quantaegis_ml_dsa::MAX_CTX_LEN,
                actual: ctx.len(),
            });
        }
        self.ensure_pqc_cast(param.cast_slot())?;

        match param {
            MlDsaParam::MlDsa44 => {
                ml_dsa_44::VerifyingKey::verify_encoded(vk_bytes, msg, ctx, sig_bytes)?;
            }
            MlDsaParam::MlDsa65 => {
                ml_dsa_65::VerifyingKey::verify_encoded(vk_bytes, msg, ctx, sig_bytes)?;
            }
            MlDsaParam::MlDsa87 => {
                ml_dsa_87::VerifyingKey::verify_encoded(vk_bytes, msg, ctx, sig_bytes)?;
            }
        }

        Ok(ServiceIndicator::Approved {
            standard: "FIPS 204",
        })
    }

    /// Approved **FIPS 205 `SLH-DSA.KeyGen`** service.
    ///
    /// Runs conditional CAST, generates `(vk, sk)` directly into heap-boxed key storage from the
    /// operational DRBG, executes the mandatory **IG 10.3.A `PK.seed` PCT** comparing
    /// `vk.as_bytes()[..N]` directly against `sk.expose_bytes()[2*N..3*N]` under a fail-closed
    /// unwind guard, and only on success registers `sk` in a module-owned handle and writes `vk`
    /// into `vk_out`.
    pub fn slh_dsa_keygen(
        &mut self,
        param: SlhDsaParam,
        vk_out: &mut [u8],
    ) -> Result<(KeyHandle, ServiceIndicator)> {
        self.enter_approved_service()?;
        if vk_out.len() != param.pk_len() {
            return Err(Error::InvalidLength {
                expected: param.pk_len(),
                actual: vk_out.len(),
            });
        }
        if !self.handles.has_free_slot() {
            return Err(Error::PolicyViolation);
        }
        self.ensure_pqc_cast(param.cast_slot())?;

        // SLH-DSA KeyGen draws 3 * N bytes (SK.seed || SK.prf || PK.seed), up to 96 bytes.
        let seed_len = 3 * param.n_bytes();
        let mut seed_kg = SecretBytes::new([0u8; 96]);
        self.fill_drbg_fail_closed(&mut seed_kg.expose_secret_mut()[..seed_len])?;
        let seed_slice = &mut seed_kg.expose_secret_mut()[..seed_len];

        let handle = match param {
            SlhDsaParam::Shake128s => slh_dsa_128s_keygen(self, seed_slice, vk_out)?,
            SlhDsaParam::Shake128f => slh_dsa_128f_keygen(self, seed_slice, vk_out)?,
            SlhDsaParam::Shake192s => slh_dsa_192s_keygen(self, seed_slice, vk_out)?,
            SlhDsaParam::Shake192f => slh_dsa_192f_keygen(self, seed_slice, vk_out)?,
            SlhDsaParam::Shake256s => slh_dsa_256s_keygen(self, seed_slice, vk_out)?,
            SlhDsaParam::Shake256f => slh_dsa_256f_keygen(self, seed_slice, vk_out)?,
        };

        Ok((
            handle,
            ServiceIndicator::Approved {
                standard: "FIPS 205",
            },
        ))
    }

    /// Approved **FIPS 205 `SLH-DSA.Sign`** service (hedged mode using operational DRBG and
    /// heap-allocated zeroizing signature buffer).
    pub fn slh_dsa_sign(
        &mut self,
        handle: KeyHandle,
        msg: &[u8],
        ctx: &[u8],
        sig_out: &mut [u8],
    ) -> Result<ServiceIndicator> {
        let sig = self.slh_dsa_signature(handle, msg, ctx, sig_out.len(), None)?;
        sig_out.copy_from_slice(&sig);
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 205",
        })
    }

    /// Signs as in [`Self::slh_dsa_sign`], taking ownership of a preallocated staging
    /// buffer of exactly [`SlhDsaParam::sig_len`] bytes. The module calls `commit` once
    /// with the complete signature after the final state check, never on error.
    /// The staging buffer is zeroized on drop, including during unwinding.
    pub fn slh_dsa_sign_staged(
        &mut self,
        handle: KeyHandle,
        msg: &[u8],
        ctx: &[u8],
        staging: Vec<u8>,
        commit: impl FnOnce(&[u8]),
    ) -> Result<ServiceIndicator> {
        let buf = ZeroizingVec::from_vec(staging);
        let sig = self.slh_dsa_signature(handle, msg, ctx, buf.len(), Some(buf))?;
        commit(&sig);
        Ok(ServiceIndicator::Approved {
            standard: "FIPS 205",
        })
    }

    fn slh_dsa_signature(
        &mut self,
        handle: KeyHandle,
        msg: &[u8],
        ctx: &[u8],
        sig_len: usize,
        staging: Option<ZeroizingVec>,
    ) -> Result<ZeroizingVec> {
        self.enter_approved_service()?;
        if ctx.len() > quantaegis_slh_dsa::MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: quantaegis_slh_dsa::MAX_CTX_LEN,
                actual: ctx.len(),
            });
        }
        if handle.usage() != KeyUsage::SlhDsaSigning {
            return Err(Error::PolicyViolation);
        }
        let param =
            SlhDsaParam::from_algorithm(handle.algorithm()).ok_or(Error::PolicyViolation)?;
        if sig_len != param.sig_len() {
            return Err(Error::InvalidLength {
                expected: param.sig_len(),
                actual: sig_len,
            });
        }
        // Verify handle validity BEFORE drawing randomness from the operational DRBG.
        let _ = self
            .handles
            .get(handle, param.algorithm(), KeyUsage::SlhDsaSigning)?;
        self.ensure_pqc_cast(param.cast_slot())?;

        // SLH-DSA hedged Sign draws `N` bytes of `opt_rand` (`16`, `24`, or `32`).
        let n_len = param.n_bytes();
        let mut opt_rand = SecretBytes::new([0u8; 32]);
        self.fill_drbg_fail_closed(&mut opt_rand.expose_secret_mut()[..n_len])?;

        let mut sig_buf = match staging {
            Some(buf) => buf,
            None => ZeroizingVec::try_zeroed(param.sig_len())?,
        };
        {
            // Guard primitive execution so any fatal error or panic unwind latches ErrorState.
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
                .get(handle, param.algorithm(), KeyUsage::SlhDsaSigning)?;
            let mut rng = OneShotDrbgRng::new(&mut opt_rand.expose_secret_mut()[..n_len]);
            match stored {
                StoredKey::SlhDsaShake128s(sk) => {
                    let arr: &mut [u8; slh_dsa_shake_128s::SIG_LEN] = (&mut *sig_buf)
                        .try_into()
                        .map_err(|_| Error::PolicyViolation)?;
                    sk.sign_into(msg, ctx, &mut rng, arr)?;
                }
                StoredKey::SlhDsaShake128f(sk) => {
                    let arr: &mut [u8; slh_dsa_shake_128f::SIG_LEN] = (&mut *sig_buf)
                        .try_into()
                        .map_err(|_| Error::PolicyViolation)?;
                    sk.sign_into(msg, ctx, &mut rng, arr)?;
                }
                StoredKey::SlhDsaShake192s(sk) => {
                    let arr: &mut [u8; slh_dsa_shake_192s::SIG_LEN] = (&mut *sig_buf)
                        .try_into()
                        .map_err(|_| Error::PolicyViolation)?;
                    sk.sign_into(msg, ctx, &mut rng, arr)?;
                }
                StoredKey::SlhDsaShake192f(sk) => {
                    let arr: &mut [u8; slh_dsa_shake_192f::SIG_LEN] = (&mut *sig_buf)
                        .try_into()
                        .map_err(|_| Error::PolicyViolation)?;
                    sk.sign_into(msg, ctx, &mut rng, arr)?;
                }
                StoredKey::SlhDsaShake256s(sk) => {
                    let arr: &mut [u8; slh_dsa_shake_256s::SIG_LEN] = (&mut *sig_buf)
                        .try_into()
                        .map_err(|_| Error::PolicyViolation)?;
                    sk.sign_into(msg, ctx, &mut rng, arr)?;
                }
                StoredKey::SlhDsaShake256f(sk) => {
                    let arr: &mut [u8; slh_dsa_shake_256f::SIG_LEN] = (&mut *sig_buf)
                        .try_into()
                        .map_err(|_| Error::PolicyViolation)?;
                    sk.sign_into(msg, ctx, &mut rng, arr)?;
                }
                _ => return Err(Error::PolicyViolation),
            }
            guard.disarm();
        }

        self.require_operational()?;
        Ok(sig_buf)
    }

    /// Approved **FIPS 205 `SLH-DSA.Verify`** service (zero stack-copy via `verify_bytes`).
    ///
    /// Returns [`Error::InvalidSignature`] on signature mismatch while keeping the module in
    /// [`crate::FipsModuleState::OperationalApproved`].
    pub fn slh_dsa_verify(
        &mut self,
        param: SlhDsaParam,
        vk_bytes: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<ServiceIndicator> {
        self.enter_approved_service()?;
        if ctx.len() > quantaegis_slh_dsa::MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: quantaegis_slh_dsa::MAX_CTX_LEN,
                actual: ctx.len(),
            });
        }
        self.ensure_pqc_cast(param.cast_slot())?;

        match param {
            SlhDsaParam::Shake128s => {
                let vk = slh_dsa_shake_128s::VerifyingKey::from_bytes(vk_bytes)?;
                vk.verify_bytes(msg, ctx, sig_bytes)?;
            }
            SlhDsaParam::Shake128f => {
                let vk = slh_dsa_shake_128f::VerifyingKey::from_bytes(vk_bytes)?;
                vk.verify_bytes(msg, ctx, sig_bytes)?;
            }
            SlhDsaParam::Shake192s => {
                let vk = slh_dsa_shake_192s::VerifyingKey::from_bytes(vk_bytes)?;
                vk.verify_bytes(msg, ctx, sig_bytes)?;
            }
            SlhDsaParam::Shake192f => {
                let vk = slh_dsa_shake_192f::VerifyingKey::from_bytes(vk_bytes)?;
                vk.verify_bytes(msg, ctx, sig_bytes)?;
            }
            SlhDsaParam::Shake256s => {
                let vk = slh_dsa_shake_256s::VerifyingKey::from_bytes(vk_bytes)?;
                vk.verify_bytes(msg, ctx, sig_bytes)?;
            }
            SlhDsaParam::Shake256f => {
                let vk = slh_dsa_shake_256f::VerifyingKey::from_bytes(vk_bytes)?;
                vk.verify_bytes(msg, ctx, sig_bytes)?;
            }
        }

        Ok(ServiceIndicator::Approved {
            standard: "FIPS 205",
        })
    }
}
