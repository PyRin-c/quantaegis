//! `hazmat`-free FIPS 140-3 Conditional Cryptographic Algorithm Self-Test (CAST) engine.
//!
//! Exercises Layer 1's public `Kem` and `Signature` APIs without enabling any `hazmat` Cargo
//! feature on `quantaegis-ml-kem`, `quantaegis-ml-dsa`, or `quantaegis-slh-dsa`.
//!
//! # Security Design
//! - Deterministic CAST randomness is supplied exclusively by the private [`FixedSeedRng`] type
//!   inside this module (explicitly documented sole internal exception to [`CryptoRng`]
//!   unpredictability, restricted strictly to self-tests).
//! - Every ML-KEM CAST verifies `KeyGen` (`ek` + `dk` + FIPS 203 §7.3 `dk` check), `Encaps` (`ct` +
//!   raw 32-byte `ss`), `Decaps` normal (raw 32-byte `ss`), AND `Decaps` implicit rejection (valid-
//!   length tampered `ct` matching precomputed raw 32-byte `ss_implicit_reject`).
//! - Every ML-DSA CAST verifies `KeyGen` (`vk` + `sk`), `Sign` on fixed inputs proven to traverse
//!   Stage 1 (`||z||_inf >= GAMMA1 - BETA` and `||r0||_inf >= GAMMA2 - BETA`) AND Stage 2
//!   (`hint_weight > OMEGA`) rejection sampling branches, `Verify` positive, and `Verify` negative
//!   (1-bit-tampered signature). `ML-DSA-44` additionally exercises the deterministic
//!   `||ct0||_inf >= GAMMA2` rejection branch (`CMVP IG 10.3.A Note 23`) via public
//!   `sign_mu_deterministic`.
//! - Every SLH-DSA CAST verifies `KeyGen` (`vk` + `sk`), `Sign` via a zeroize-on-drop heap
//!   `sign_into` buffer (no 50 KiB stack frames), `Verify` positive, and `Verify` negative
//!   (1-bit-tampered signature).
//! - Every per-parameter-set worker is marked `#[inline(never)]` so the dispatcher does not merge
//!   their stack frames on small-stack threads.

use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{Choice, CryptoRng, Error, Kem, Result, SecretBytes, Signature};
use quantaegis_drbg::Sha256;
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024};
use quantaegis_sha3::{Shake256, Shake256Reader};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s,
};

use crate::cast_vectors::{self, MlDsaCastVector, MlKemCastVector, SlhDsaCastVector};
use crate::handles::ZeroizingVec;

/// Fixed domain-separation context string for ML-DSA and SLH-DSA CAST signatures.
const CAST_CTX: &[u8] = b"quantaegis-fips-cast";

/// Fixed message bytes for SLH-DSA CAST signatures.
const SLH_DSA_CAST_MSG: &[u8] = b"quantaegis-fips-140-3-slh-dsa-cast-v1";

/// Parameter-set slot for on-demand FIPS 140-3 PQC CAST tracking (`IG 10.3.A`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PqcCastSlot {
    /// FIPS 203 `ML-KEM-512`.
    MlKem512,
    /// FIPS 203 `ML-KEM-768`.
    MlKem768,
    /// FIPS 203 `ML-KEM-1024`.
    MlKem1024,
    /// FIPS 204 `ML-DSA-44`.
    MlDsa44,
    /// FIPS 204 `ML-DSA-65`.
    MlDsa65,
    /// FIPS 204 `ML-DSA-87`.
    MlDsa87,
    /// FIPS 205 `SLH-DSA-SHAKE-128s`.
    SlhDsaShake128s,
    /// FIPS 205 `SLH-DSA-SHAKE-128f`.
    SlhDsaShake128f,
    /// FIPS 205 `SLH-DSA-SHAKE-192s`.
    SlhDsaShake192s,
    /// FIPS 205 `SLH-DSA-SHAKE-192f`.
    SlhDsaShake192f,
    /// FIPS 205 `SLH-DSA-SHAKE-256s`.
    SlhDsaShake256s,
    /// FIPS 205 `SLH-DSA-SHAKE-256f`.
    SlhDsaShake256f,
}

impl PqcCastSlot {
    /// Ordered list of all 12 approved PQC parameter sets.
    pub const ALL: [Self; 12] = [
        Self::MlKem512,
        Self::MlKem768,
        Self::MlKem1024,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::SlhDsaShake128s,
        Self::SlhDsaShake128f,
        Self::SlhDsaShake192s,
        Self::SlhDsaShake192f,
        Self::SlhDsaShake256s,
        Self::SlhDsaShake256f,
    ];

    #[inline]
    const fn bit(self) -> u16 {
        match self {
            Self::MlKem512 => 1 << 0,
            Self::MlKem768 => 1 << 1,
            Self::MlKem1024 => 1 << 2,
            Self::MlDsa44 => 1 << 3,
            Self::MlDsa65 => 1 << 4,
            Self::MlDsa87 => 1 << 5,
            Self::SlhDsaShake128s => 1 << 6,
            Self::SlhDsaShake128f => 1 << 7,
            Self::SlhDsaShake192s => 1 << 8,
            Self::SlhDsaShake192f => 1 << 9,
            Self::SlhDsaShake256s => 1 << 10,
            Self::SlhDsaShake256f => 1 << 11,
        }
    }
}

/// Bitmask tracking which on-demand PQC CASTs have passed in the current operational lifecycle.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CastTracker(u16);

impl CastTracker {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self(0)
    }

    #[inline]
    pub(crate) const fn is_passed(self, slot: PqcCastSlot) -> bool {
        (self.0 & slot.bit()) != 0
    }

    #[inline]
    pub(crate) fn mark_passed(&mut self, slot: PqcCastSlot) {
        self.0 |= slot.bit();
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.0 = 0;
    }
}

/// Deterministic CAST-only [`CryptoRng`] backed by domain-separated `SHAKE256`.
///
/// # Security Exception
/// This private type is the **sole** internal FIPS 140-3 CAST exception to [`CryptoRng`]'s
/// unpredictability contract. It is module-private to `cast`, constructed strictly from static
/// domain-separation labels, and NEVER accessible to or used by any operational cryptographic
/// service.
struct FixedSeedRng {
    reader: Shake256Reader,
}

impl FixedSeedRng {
    fn from_label(label: &[u8]) -> Self {
        let mut xof = Shake256::new();
        xof.update(label);
        Self {
            reader: xof.finalize_xof(),
        }
    }
}

impl CryptoRng for FixedSeedRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.reader.squeeze(dest);
        Ok(())
    }
}

#[inline]
fn sha256_eq(data: &[u8], expected: &[u8; 32], #[cfg(test)] corrupt: bool) -> Choice {
    #[cfg(test)]
    let expected = {
        let mut e = *expected;
        if corrupt {
            e[0] ^= 0x01;
        }
        e
    };
    let digest = Sha256::digest(data);
    #[cfg(test)]
    {
        ct_eq_slice(&digest, &expected)
    }
    #[cfg(not(test))]
    {
        ct_eq_slice(&digest, expected)
    }
}

/// Executes the full Known-Answer CAST for `slot`.
#[inline(never)]
pub(crate) fn run_pqc_cast(slot: PqcCastSlot, #[cfg(test)] corrupt_golden: bool) -> Result<()> {
    match slot {
        PqcCastSlot::MlKem512 => cast_ml_kem_512(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::MlKem768 => cast_ml_kem_768(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::MlKem1024 => cast_ml_kem_1024(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::MlDsa44 => cast_ml_dsa_44(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::MlDsa65 => cast_ml_dsa_65(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::MlDsa87 => cast_ml_dsa_87(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::SlhDsaShake128s => cast_slh_dsa_128s(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::SlhDsaShake128f => cast_slh_dsa_128f(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::SlhDsaShake192s => cast_slh_dsa_192s(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::SlhDsaShake192f => cast_slh_dsa_192f(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::SlhDsaShake256s => cast_slh_dsa_256s(
            #[cfg(test)]
            corrupt_golden,
        ),
        PqcCastSlot::SlhDsaShake256f => cast_slh_dsa_256f(
            #[cfg(test)]
            corrupt_golden,
        ),
    }
}

#[inline(never)]
fn cast_ml_kem_512(#[cfg(test)] corrupt_golden: bool) -> Result<()> {
    cast_ml_kem::<MlKem512>(
        b"quantaegis-fips-cast-v1:ml-kem-512:keygen",
        b"quantaegis-fips-cast-v1:ml-kem-512:encaps",
        &cast_vectors::ML_KEM_512,
        |b| quantaegis_ml_kem::ml_kem_512::DecapsulationKey::from_bytes(b).map(|_| ()),
        |ek| ek.as_bytes(),
        |dk| dk.expose_bytes(),
        |ct| ct.as_bytes(),
        quantaegis_ml_kem::ml_kem_512::Ciphertext::from_bytes,
        #[cfg(test)]
        corrupt_golden,
    )
}

#[inline(never)]
fn cast_ml_kem_768(#[cfg(test)] corrupt_golden: bool) -> Result<()> {
    cast_ml_kem::<MlKem768>(
        b"quantaegis-fips-cast-v1:ml-kem-768:keygen",
        b"quantaegis-fips-cast-v1:ml-kem-768:encaps",
        &cast_vectors::ML_KEM_768,
        |b| quantaegis_ml_kem::ml_kem_768::DecapsulationKey::from_bytes(b).map(|_| ()),
        |ek| ek.as_bytes(),
        |dk| dk.expose_bytes(),
        |ct| ct.as_bytes(),
        quantaegis_ml_kem::ml_kem_768::Ciphertext::from_bytes,
        #[cfg(test)]
        corrupt_golden,
    )
}

#[inline(never)]
fn cast_ml_kem_1024(#[cfg(test)] corrupt_golden: bool) -> Result<()> {
    cast_ml_kem::<MlKem1024>(
        b"quantaegis-fips-cast-v1:ml-kem-1024:keygen",
        b"quantaegis-fips-cast-v1:ml-kem-1024:encaps",
        &cast_vectors::ML_KEM_1024,
        |b| quantaegis_ml_kem::ml_kem_1024::DecapsulationKey::from_bytes(b).map(|_| ()),
        |ek| ek.as_bytes(),
        |dk| dk.expose_bytes(),
        |ct| ct.as_bytes(),
        quantaegis_ml_kem::ml_kem_1024::Ciphertext::from_bytes,
        #[cfg(test)]
        corrupt_golden,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn cast_ml_kem<K: Kem<SharedSecret = quantaegis_core::SharedSecret>>(
    keygen_label: &[u8],
    encaps_label: &[u8],
    vec: &MlKemCastVector,
    validate_dk: fn(&[u8]) -> Result<()>,
    ek_bytes: fn(&K::EncapsulationKey) -> &[u8],
    dk_bytes: fn(&K::DecapsulationKey) -> &[u8],
    ct_bytes: fn(&K::Ciphertext) -> &[u8],
    ct_from_bytes: fn(&[u8]) -> Result<K::Ciphertext>,
    #[cfg(test)] corrupt_golden: bool,
) -> Result<()> {
    let mut rng_kg = FixedSeedRng::from_label(keygen_label);
    let (ek, dk) = K::keygen(&mut rng_kg).map_err(|_| Error::SelfTestFailed)?;

    validate_dk(dk_bytes(&dk)).map_err(|_| Error::SelfTestFailed)?;
    let kg_ok = sha256_eq(
        ek_bytes(&ek),
        &vec.ek_sha256,
        #[cfg(test)]
        corrupt_golden,
    ) & sha256_eq(
        dk_bytes(&dk),
        &vec.dk_sha256,
        #[cfg(test)]
        false,
    );

    let mut rng_enc = FixedSeedRng::from_label(encaps_label);
    let (ct, ss_enc) = K::encaps(&ek, &mut rng_enc).map_err(|_| Error::SelfTestFailed)?;
    let enc_ok = sha256_eq(
        ct_bytes(&ct),
        &vec.ct_sha256,
        #[cfg(test)]
        false,
    ) & ct_eq_slice(ss_enc.expose_secret(), &vec.ss);

    let ss_dec = K::decaps(&dk, &ct).map_err(|_| Error::SelfTestFailed)?;
    let dec_ok = ct_eq_slice(ss_dec.expose_secret(), &vec.ss);

    // Implicit rejection CAST: mutate 1 bit of ciphertext while keeping valid CT_LEN.
    let mut tampered =
        ZeroizingVec::try_from_slice(ct_bytes(&ct)).map_err(|_| Error::SelfTestFailed)?;
    if let Some(first) = tampered.first_mut() {
        *first ^= 0x01;
    } else {
        return Err(Error::SelfTestFailed);
    }
    let ct_tampered = ct_from_bytes(&tampered).map_err(|_| Error::SelfTestFailed)?;
    let ss_reject = K::decaps(&dk, &ct_tampered).map_err(|_| Error::SelfTestFailed)?;
    let reject_match = ct_eq_slice(ss_reject.expose_secret(), &vec.ss_implicit_reject);
    let reject_differs = !ct_eq_slice(ss_reject.expose_secret(), ss_dec.expose_secret());

    let all_ok = kg_ok & enc_ok & dec_ok & reject_match & reject_differs;
    if all_ok.into_bool() {
        Ok(())
    } else {
        Err(Error::SelfTestFailed)
    }
}

/// Deterministic `ML-DSA-44` `||ct0||_inf >= GAMMA2` rejection CAST (`CMVP IG 10.3.A Note 23`).
///
/// Constructs a valid `ml_dsa_44::SigningKey` derived from the ML-DSA-44 CAST key with packed
/// `t0[0]` zeroed (representing `+4096` per coefficient) and signs a fixed deterministic `mu`
/// via public `sign_mu_deterministic`, which traverses `||ct0||_inf >= 95,232` before accepting.
#[inline(never)]
fn cast_ml_dsa_44_ct0(
    base_sk_bytes: &[u8; quantaegis_ml_dsa::ml_dsa_44::SK_LEN],
    #[cfg(test)] corrupt_golden: bool,
) -> Result<()> {
    // FIPS 204 ML-DSA-44 sk layout: rho(32) || K(32) || tr(64) || s1(384) || s2(384) || t0(4*416).
    const T0_OFFSET: usize = 32 + 32 + 64 + 384 + 384;
    const T0_POLY_LEN: usize = 416;

    let mut sk_raw = SecretBytes::new(*base_sk_bytes);
    sk_raw.expose_secret_mut()[T0_OFFSET..T0_OFFSET + T0_POLY_LEN].fill(0x00);
    let sk_ct0 = quantaegis_ml_dsa::ml_dsa_44::SigningKey::from_bytes(sk_raw.expose_secret())
        .map_err(|_| Error::SelfTestFailed)?;

    let mut mu = [0u8; quantaegis_ml_dsa::MU_LEN];
    let mut xof = Shake256::new();
    xof.update(b"quantaegis-fips-cast-v1:ml-dsa-44:ct0:");
    xof.update(&cast_vectors::ML_DSA_44_CT0_MU_IDX.to_le_bytes());
    xof.finalize_xof().squeeze(&mut mu);

    let sig = sk_ct0
        .sign_mu_deterministic(&mu)
        .map_err(|_| Error::SelfTestFailed)?;
    let ok = sha256_eq(
        sig.as_bytes(),
        &cast_vectors::ML_DSA_44_CT0_SIG_SHA256,
        #[cfg(test)]
        corrupt_golden,
    );
    if ok.into_bool() {
        Ok(())
    } else {
        Err(Error::SelfTestFailed)
    }
}

macro_rules! impl_ml_dsa_cast {
    ($fn_name:ident, $alg:ty, $mod_path:path, $kg_label:literal, $sg_label:literal, $vec:expr, $run_ct0:expr) => {
        #[inline(never)]
        fn $fn_name(#[cfg(test)] corrupt_golden: bool) -> Result<()> {
            use alloc::boxed::Box;
            use $mod_path as M;

            #[inline(never)]
            fn step_keygen(label: &[u8]) -> Result<(Box<M::VerifyingKey>, Box<M::SigningKey>)> {
                let mut rng_kg = FixedSeedRng::from_label(label);
                let (vk, sk) =
                    <$alg as Signature>::keygen(&mut rng_kg).map_err(|_| Error::SelfTestFailed)?;
                Ok((Box::new(vk), Box::new(sk)))
            }

            #[inline(never)]
            fn step_sign(
                sk: &M::SigningKey,
                msg: &[u8],
                label: &[u8],
            ) -> Result<Box<M::Signature>> {
                let mut rng_sg = FixedSeedRng::from_label(label);
                let sig = sk
                    .sign(msg, CAST_CTX, &mut rng_sg)
                    .map_err(|_| Error::SelfTestFailed)?;
                Ok(Box::new(sig))
            }

            #[inline(never)]
            fn step_verify_pos_neg(
                vk: &M::VerifyingKey,
                msg: &[u8],
                sig: &M::Signature,
            ) -> Result<()> {
                vk.verify(msg, CAST_CTX, sig)
                    .map_err(|_| Error::SelfTestFailed)?;
                let mut bad_buf = ZeroizingVec::try_from_slice(sig.as_bytes())
                    .map_err(|_| Error::SelfTestFailed)?;
                bad_buf[0] ^= 0x01;
                let bad_sig =
                    M::Signature::from_bytes(&bad_buf).map_err(|_| Error::SelfTestFailed)?;
                if vk.verify(msg, CAST_CTX, &bad_sig).is_ok() {
                    return Err(Error::SelfTestFailed);
                }
                Ok(())
            }

            let vec: &MlDsaCastVector = &$vec;
            let msg = vec.msg_idx.to_le_bytes();

            let (vk, sk) = step_keygen($kg_label)?;
            let kg_ok = sha256_eq(
                vk.as_bytes(),
                &vec.vk_sha256,
                #[cfg(test)]
                false,
            ) & sha256_eq(
                sk.expose_bytes(),
                &vec.sk_sha256,
                #[cfg(test)]
                false,
            );

            let sig = step_sign(&sk, &msg, $sg_label)?;
            let sg_ok = sha256_eq(
                sig.as_bytes(),
                &vec.sig_sha256,
                #[cfg(test)]
                corrupt_golden,
            );

            step_verify_pos_neg(&vk, &msg, &sig)?;

            if $run_ct0 {
                let sk_arr: &[u8; quantaegis_ml_dsa::ml_dsa_44::SK_LEN] = sk
                    .expose_bytes()
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::SelfTestFailed)?;
                cast_ml_dsa_44_ct0(
                    sk_arr,
                    #[cfg(test)]
                    false,
                )?;
            }

            if (kg_ok & sg_ok).into_bool() {
                Ok(())
            } else {
                Err(Error::SelfTestFailed)
            }
        }
    };
}

impl_ml_dsa_cast!(
    cast_ml_dsa_44,
    MlDsa44,
    quantaegis_ml_dsa::ml_dsa_44,
    b"quantaegis-fips-cast-v1:ml-dsa-44:keygen",
    b"quantaegis-fips-cast-v1:ml-dsa-44:sign",
    cast_vectors::ML_DSA_44,
    true
);
impl_ml_dsa_cast!(
    cast_ml_dsa_65,
    MlDsa65,
    quantaegis_ml_dsa::ml_dsa_65,
    b"quantaegis-fips-cast-v1:ml-dsa-65:keygen",
    b"quantaegis-fips-cast-v1:ml-dsa-65:sign",
    cast_vectors::ML_DSA_65,
    false
);
impl_ml_dsa_cast!(
    cast_ml_dsa_87,
    MlDsa87,
    quantaegis_ml_dsa::ml_dsa_87,
    b"quantaegis-fips-cast-v1:ml-dsa-87:keygen",
    b"quantaegis-fips-cast-v1:ml-dsa-87:sign",
    cast_vectors::ML_DSA_87,
    false
);

macro_rules! impl_slh_dsa_cast {
    ($fn_name:ident, $alg:ty, $mod_path:path, $kg_label:literal, $sg_label:literal, $vec:expr) => {
        #[inline(never)]
        fn $fn_name(#[cfg(test)] corrupt_golden: bool) -> Result<()> {
            use $mod_path as M;
            let vec: &SlhDsaCastVector = &$vec;

            let mut rng_kg = FixedSeedRng::from_label($kg_label);
            let (vk, sk) =
                <$alg as Signature>::keygen(&mut rng_kg).map_err(|_| Error::SelfTestFailed)?;
            let kg_ok = sha256_eq(
                vk.as_bytes(),
                &vec.vk,
                #[cfg(test)]
                false,
            ) & sha256_eq(
                sk.expose_bytes(),
                &vec.sk,
                #[cfg(test)]
                false,
            );

            // Heap-allocate zeroize-on-drop signature buffer to avoid 50 KiB stack frames and
            // guarantee cleanup on early return or panic unwind.
            let mut sig_buf =
                ZeroizingVec::try_zeroed(M::SIG_LEN).map_err(|_| Error::SelfTestFailed)?;
            let sig_arr: &mut [u8; M::SIG_LEN] = (&mut *sig_buf)
                .try_into()
                .map_err(|_| Error::SelfTestFailed)?;
            let mut rng_sg = FixedSeedRng::from_label($sg_label);
            sk.sign_into(SLH_DSA_CAST_MSG, CAST_CTX, &mut rng_sg, sig_arr)
                .map_err(|_| Error::SelfTestFailed)?;
            let sg_ok = sha256_eq(
                &sig_buf,
                &vec.sig,
                #[cfg(test)]
                corrupt_golden,
            );

            // Positive verification CAST on golden signature.
            vk.verify_bytes(SLH_DSA_CAST_MSG, CAST_CTX, &sig_buf)
                .map_err(|_| Error::SelfTestFailed)?;

            // Negative verification CAST on 1-bit-tampered signature.
            sig_buf[0] ^= 0x01;
            if vk
                .verify_bytes(SLH_DSA_CAST_MSG, CAST_CTX, &sig_buf)
                .is_ok()
            {
                return Err(Error::SelfTestFailed);
            }

            if (kg_ok & sg_ok).into_bool() {
                Ok(())
            } else {
                Err(Error::SelfTestFailed)
            }
        }
    };
}

impl_slh_dsa_cast!(
    cast_slh_dsa_128s,
    SlhDsaShake128s,
    quantaegis_slh_dsa::slh_dsa_shake_128s,
    b"quantaegis-fips-cast-v1:slh-dsa-shake-128s:keygen",
    b"quantaegis-fips-cast-v1:slh-dsa-shake-128s:sign",
    cast_vectors::SLH_DSA_SHAKE_128S
);
impl_slh_dsa_cast!(
    cast_slh_dsa_128f,
    SlhDsaShake128f,
    quantaegis_slh_dsa::slh_dsa_shake_128f,
    b"quantaegis-fips-cast-v1:slh-dsa-shake-128f:keygen",
    b"quantaegis-fips-cast-v1:slh-dsa-shake-128f:sign",
    cast_vectors::SLH_DSA_SHAKE_128F
);
impl_slh_dsa_cast!(
    cast_slh_dsa_192s,
    SlhDsaShake192s,
    quantaegis_slh_dsa::slh_dsa_shake_192s,
    b"quantaegis-fips-cast-v1:slh-dsa-shake-192s:keygen",
    b"quantaegis-fips-cast-v1:slh-dsa-shake-192s:sign",
    cast_vectors::SLH_DSA_SHAKE_192S
);
impl_slh_dsa_cast!(
    cast_slh_dsa_192f,
    SlhDsaShake192f,
    quantaegis_slh_dsa::slh_dsa_shake_192f,
    b"quantaegis-fips-cast-v1:slh-dsa-shake-192f:keygen",
    b"quantaegis-fips-cast-v1:slh-dsa-shake-192f:sign",
    cast_vectors::SLH_DSA_SHAKE_192F
);
impl_slh_dsa_cast!(
    cast_slh_dsa_256s,
    SlhDsaShake256s,
    quantaegis_slh_dsa::slh_dsa_shake_256s,
    b"quantaegis-fips-cast-v1:slh-dsa-shake-256s:keygen",
    b"quantaegis-fips-cast-v1:slh-dsa-shake-256s:sign",
    cast_vectors::SLH_DSA_SHAKE_256S
);
impl_slh_dsa_cast!(
    cast_slh_dsa_256f,
    SlhDsaShake256f,
    quantaegis_slh_dsa::slh_dsa_shake_256f,
    b"quantaegis-fips-cast-v1:slh-dsa-shake-256f:keygen",
    b"quantaegis-fips-cast-v1:slh-dsa-shake-256f:sign",
    cast_vectors::SLH_DSA_SHAKE_256F
);

#[cfg(test)]
#[allow(clippy::expect_used)]
mod cast_unit_tests {
    use super::*;

    fn run_all_12_and_check_tracker() {
        let mut tracker = CastTracker::new();
        for slot in PqcCastSlot::ALL {
            assert!(!tracker.is_passed(slot));
            assert_eq!(
                run_pqc_cast(slot, false),
                Ok(()),
                "CAST failed for {slot:?}"
            );
            tracker.mark_passed(slot);
            assert!(tracker.is_passed(slot));
        }
        tracker.reset();
        for slot in PqcCastSlot::ALL {
            assert!(!tracker.is_passed(slot));
        }
    }

    #[test]
    fn all_12_pqc_casts_pass_and_tracker_records_bits() {
        run_all_12_and_check_tracker();
    }

    #[test]
    #[ignore = "run in release mode (cargo test --release -p quantaegis-fips -- --ignored)"]
    fn all_12_pqc_casts_pass_on_128kib_stack() {
        // Release-profile regression test ensuring out-of-line CAST workers never overflow a
        // 128 KiB thread stack (executed by CI's `--release -- --ignored` gate).
        let handle = std::thread::Builder::new()
            .name(alloc::string::String::from("cast-128kib-stack"))
            .stack_size(128 * 1024)
            .spawn(run_all_12_and_check_tracker)
            .expect("spawn 128 KiB thread");
        handle
            .join()
            .expect("128 KiB stack thread completed without overflow");
    }
}
