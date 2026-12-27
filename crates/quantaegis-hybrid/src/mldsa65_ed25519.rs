//! **IETF LAMPS Composite ML-DSA (`id-MLDSA65-Ed25519-SHA512`)** hybrid digital signature scheme.
//!
//! Conforms to **RFC 10073** (`draft-ietf-lamps-pq-composite-sigs-19`, OID `1.3.6.1.5.5.7.6.48`),
//! combining **NIST FIPS 204 ML-DSA-65** (NIST Security Category 3) with **RFC 8032 Ed25519**
//! using **SHA-512** pre-hashing and mandatory domain separation:
//!
//! ```text
//! Prefix = "CompositeAlgorithmSignatures2025"  (32 bytes)
//! Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"    (30 bytes)
//! M'     = Prefix || Label || len(ctx) || ctx || SHA512(M)
//! sig    = ML-DSA-65.Sign(sk_mldsa, M', ctx = Label) || Ed25519.Sign(sk_ed, M')
//! ```
//!
//! Verified against the official `lamps-wg/draft-composite-sigs` (`RFC 10073` / `-19`)
//! `id-MLDSA65-Ed25519-SHA512` test vectors (both empty and non-empty context).
//!
//! # Security Properties
//! - **Hybrid AND-Gate**: Verification succeeds if and only if **both** ML-DSA-65 and Ed25519
//!   verify cleanly over `M'`, preserving EUF-CMA unforgeability as long as either primitive holds.
//! - **Anti-stripping domain separation**: Binding `Label` into both `M'` and the ML-DSA-65
//!   internal context string prevents cross-protocol component-signature reuse.
//! - **Compact 64-byte composite seed**: `sk = seed_mldsa65 (32 B) || seed_ed25519 (32 B)`.
//! - `#![no_std]` (zero heap allocation) and `#![forbid(unsafe_code)]`.

use core::fmt;

use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey as EdSigningKey};
use quantaegis_core::{
    CryptoRng, Error, Result, SecretBytes, Signature as SignatureTrait, Zeroize,
};
use quantaegis_ml_dsa::{MlDsa65, ml_dsa_65};
use sha2::{Digest as _, Sha512};

/// IETF LAMPS composite signature prefix (`"CompositeAlgorithmSignatures2025"`, 32 bytes).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Algorithm-specific domain separator (`"COMPSIG-MLDSA65-Ed25519-SHA512"`, 30 bytes).
pub const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Maximum application context string length (`255` bytes).
pub const MAX_CTX_LEN: usize = 255;

/// Composite public verifying key length: `1952 (ML-DSA-65) + 32 (Ed25519) = 1984` bytes.
pub const PK_LEN: usize = ml_dsa_65::PK_LEN + 32;

/// Composite private signing key length: `32 (ML-DSA-65 seed) + 32 (Ed25519 seed) = 64` bytes.
pub const SK_LEN: usize = 64;

/// Composite signature length: `3309 (ML-DSA-65) + 64 (Ed25519) = 3373` bytes.
pub const SIG_LEN: usize = ml_dsa_65::SIG_LEN + 64;

/// Maximum encoded length of `M' = Prefix (32) || Label (30) || len(ctx) (1) || ctx (255) || SHA512 (64)`.
const MAX_M_PRIME_LEN: usize = 32 + 30 + 1 + MAX_CTX_LEN + 64;

/// Builds `M' = Prefix || Label || len(ctx) || ctx || SHA512(msg)` on the stack (no heap alloc).
fn build_m_prime(msg: &[u8], ctx: &[u8]) -> Result<([u8; MAX_M_PRIME_LEN], usize)> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(Error::ContextTooLong {
            max: MAX_CTX_LEN,
            actual: ctx.len(),
        });
    }
    let ph = Sha512::digest(msg);
    let mut buf = [0u8; MAX_M_PRIME_LEN];
    let mut off = 0usize;

    buf[off..off + PREFIX.len()].copy_from_slice(PREFIX);
    off += PREFIX.len();
    buf[off..off + LABEL.len()].copy_from_slice(LABEL);
    off += LABEL.len();
    #[allow(clippy::cast_possible_truncation)]
    {
        buf[off] = ctx.len() as u8;
    }
    off += 1;
    buf[off..off + ctx.len()].copy_from_slice(ctx);
    off += ctx.len();
    buf[off..off + 64].copy_from_slice(&ph);
    off += 64;

    Ok((buf, off))
}

/// Composite verifying key (`pk_mldsa65[1952] || pk_ed25519[32]`).
#[derive(Clone, Eq, PartialEq)]
pub struct VerifyingKey {
    bytes: [u8; PK_LEN],
}

fn exact_encoding<const N: usize>(bytes: &[u8]) -> Result<&[u8; N]> {
    bytes.try_into().map_err(|_| Error::InvalidLength {
        expected: N,
        actual: bytes.len(),
    })
}

impl VerifyingKey {
    fn parse_ed_key(bytes: &[u8; PK_LEN]) -> Result<ed25519_dalek::VerifyingKey> {
        let (_, ed_key) = bytes
            .split_last_chunk::<32>()
            .ok_or(Error::InvalidVerifyingKey)?;
        ed25519_dalek::VerifyingKey::from_bytes(ed_key).map_err(|_| Error::InvalidVerifyingKey)
    }

    /// Parses and validates a 1,984-byte composite verifying key (checks Ed25519 point encoding).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes = exact_encoding(bytes)?;
        Self::parse_ed_key(bytes)?;
        Ok(Self { bytes: *bytes })
    }

    /// Returns the canonical 1,984-byte composite public key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; PK_LEN] {
        &self.bytes
    }

    /// Verifies `sig` over `msg` and `ctx` — requires **both** ML-DSA-65 and Ed25519 to succeed.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<()> {
        Self::verify_encoded(self.as_bytes(), msg, ctx, sig.as_bytes())
    }

    /// Verifies borrowed composite key and signature encodings without copying
    /// either into an owned object. Checks the key, signature length, and context
    /// in that order. Both signature components must verify.
    pub fn verify_encoded(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
        let pk = exact_encoding::<PK_LEN>(pk)?;
        let ed_pub = Self::parse_ed_key(pk)?;
        let sig = exact_encoding::<SIG_LEN>(sig)?;
        let (m_prime_buf, m_prime_len) = build_m_prime(msg, ctx)?;
        let m_prime = &m_prime_buf[..m_prime_len];

        let (pq_sig, ed_bytes) = sig
            .split_last_chunk::<64>()
            .ok_or(Error::InvalidSignature)?;
        let ed_sig = EdSignature::from_bytes(ed_bytes);
        let classical_valid = ed_pub.verify_strict(m_prime, &ed_sig).is_ok();
        let pq_valid = ml_dsa_65::VerifyingKey::verify_encoded(
            &pk[..ml_dsa_65::PK_LEN],
            m_prime,
            LABEL,
            pq_sig,
        )
        .is_ok();

        if classical_valid && pq_valid {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const { assert!(PK_LEN == 1984) };
        f.write_str("MlDsa65Ed25519::VerifyingKey([1984 bytes])")
    }
}

/// Compact 64-byte composite signing key seed (`seed_mldsa65[32] || seed_ed25519[32]`).
///
/// Automatically zeroized on drop and redacted in `Debug`.
pub struct SigningKey {
    seed: SecretBytes<SK_LEN>,
}

impl SigningKey {
    /// Parses a 64-byte composite signing key seed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SK_LEN {
            return Err(Error::InvalidLength {
                expected: SK_LEN,
                actual: bytes.len(),
            });
        }
        let mut seed = SecretBytes::new([0u8; SK_LEN]);
        seed.expose_secret_mut().copy_from_slice(bytes);
        Ok(Self { seed })
    }

    fn seeds(&self) -> (&[u8; 32], &[u8; 32]) {
        let (halves, _) = self.seed.expose_secret().as_chunks::<32>();
        (&halves[0], &halves[1])
    }

    /// Exposes the raw 64-byte composite seed (handle with extreme care!).
    #[inline]
    pub fn expose_bytes(&self) -> &[u8; SK_LEN] {
        self.seed.expose_secret()
    }

    /// Derives the corresponding 1,984-byte composite verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let (mldsa_seed, ed_seed) = self.seeds();
        let mut pq_pub = ml_dsa_65::VerifyingKey::zeroed();
        let mut pq_sec = ml_dsa_65::SigningKey::zeroed();
        MlDsa65::from_seed_into(mldsa_seed, &mut pq_pub, &mut pq_sec);
        let ed_sec = EdSigningKey::from_bytes(ed_seed);
        let ed_pub = ed_sec.verifying_key();

        let mut pk = [0u8; PK_LEN];
        pk[..ml_dsa_65::PK_LEN].copy_from_slice(pq_pub.as_bytes());
        pk[ml_dsa_65::PK_LEN..].copy_from_slice(ed_pub.as_bytes());

        pq_sec.zeroize();
        VerifyingKey { bytes: pk }
    }

    /// Signs `msg` with context `ctx` (hedged ML-DSA-65 + RFC 8032 Ed25519).
    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Signature> {
        self.sign_with(msg, ctx, |sk, m_prime, out| {
            sk.sign_into(m_prime, LABEL, rng, out)
        })
    }

    /// Signs `msg` with context `ctx` deterministically (deterministic ML-DSA-65 + RFC 8032 Ed25519).
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
        self.sign_with(msg, ctx, |sk, m_prime, out| {
            sk.sign_deterministic_into(m_prime, LABEL, out)
        })
    }

    // Keep expanded keys out of dispatchers that handle multiple schemes.
    #[inline(never)]
    fn sign_with(
        &self,
        msg: &[u8],
        ctx: &[u8],
        sign_pq: impl FnOnce(&ml_dsa_65::SigningKey, &[u8], &mut [u8]) -> Result<()>,
    ) -> Result<Signature> {
        let (m_prime_buf, m_prime_len) = build_m_prime(msg, ctx)?;
        let m_prime = &m_prime_buf[..m_prime_len];
        let (mldsa_seed, ed_seed) = self.seeds();
        let mut out = [0u8; SIG_LEN];
        {
            let mut mldsa_sk = ml_dsa_65::SigningKey::zeroed();
            MlDsa65::from_seed_into(
                mldsa_seed,
                &mut ml_dsa_65::VerifyingKey::zeroed(),
                &mut mldsa_sk,
            );
            // Drop the expanded signing key (including on error) before signing with Ed25519.
            sign_pq(&mldsa_sk, m_prime, &mut out[..ml_dsa_65::SIG_LEN])?;
        }
        let ed_sk = EdSigningKey::from_bytes(ed_seed);
        out[ml_dsa_65::SIG_LEN..].copy_from_slice(&ed_sk.sign(m_prime).to_bytes());
        Ok(Signature { bytes: out })
    }
}

impl Zeroize for SigningKey {
    #[inline]
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa65Ed25519::SigningKey([REDACTED])")
    }
}

/// Composite signature (`sig_mldsa65[3309] || sig_ed25519[64]`, 3,373 bytes).
#[derive(Clone, Eq, PartialEq)]
pub struct Signature {
    bytes: [u8; SIG_LEN],
}

impl Signature {
    /// Parses a 3,373-byte composite signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            bytes: *exact_encoding(bytes)?,
        })
    }

    /// Returns the canonical 3,373-byte signature representation.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; SIG_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const { assert!(SIG_LEN == 3373) };
        f.write_str("MlDsa65Ed25519::Signature([3373 bytes])")
    }
}

/// Marker struct implementing [`quantaegis_core::Signature`] for **IETF LAMPS `MLDSA65-Ed25519-SHA512`**.
pub struct MlDsa65Ed25519;

impl MlDsa65Ed25519 {
    /// Derives a `(VerifyingKey, SigningKey)` pair deterministically from a 64-byte composite seed
    /// (`mldsa65_seed[32] || ed25519_seed[32]`).
    pub fn from_seed(seed: &[u8; SK_LEN]) -> (VerifyingKey, SigningKey) {
        let sk = SigningKey {
            seed: SecretBytes::new(*seed),
        };
        let vk = sk.verifying_key();
        (vk, sk)
    }

    /// Signs `msg` with context `ctx` in deterministic mode.
    pub fn sign_deterministic(sk: &SigningKey, msg: &[u8], ctx: &[u8]) -> Result<Signature> {
        sk.sign_deterministic(msg, ctx)
    }
}

impl SignatureTrait for MlDsa65Ed25519 {
    type VerifyingKey = VerifyingKey;
    type SigningKey = SigningKey;
    type Sig = Signature;

    fn keygen<R: CryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<(Self::VerifyingKey, Self::SigningKey)> {
        let mut seed = SecretBytes::new([0u8; SK_LEN]);
        rng.try_fill_bytes(seed.expose_secret_mut())?;
        Ok(Self::from_seed(seed.expose_secret()))
    }

    fn sign<R: CryptoRng + ?Sized>(
        sk: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Self::Sig> {
        sk.sign(msg, ctx, rng)
    }

    fn verify(vk: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &Self::Sig) -> Result<()> {
        vk.verify(msg, ctx, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quantaegis_sha3::{Sha3_256, Shake128};

    fn to_hex(bytes: &[u8]) -> [u8; 64] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 64];
        for (i, &b) in bytes.iter().take(32).enumerate() {
            out[2 * i] = HEX[usize::from(b >> 4)];
            out[2 * i + 1] = HEX[usize::from(b & 0x0F)];
        }
        out
    }

    struct TestRng(quantaegis_sha3::Shake128Reader);
    impl CryptoRng for TestRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
            self.0.squeeze(dest);
            Ok(())
        }
    }

    #[test]
    fn debug_output_keeps_fixed_lengths_and_redacts_secrets() -> Result<()> {
        extern crate std;

        for value in [0x31, 0xa5] {
            let (pk, sk) = MlDsa65Ed25519::from_seed(&[value; SK_LEN]);
            let sig = Signature::from_bytes(&[value; SIG_LEN])?;
            assert_eq!(
                std::format!("{pk:?}"),
                std::format!("MlDsa65Ed25519::VerifyingKey([{PK_LEN} bytes])")
            );
            assert_eq!(
                std::format!("{sk:#?}"),
                "MlDsa65Ed25519::SigningKey([REDACTED])"
            );
            assert_eq!(
                std::format!("{sig:?}"),
                std::format!("MlDsa65Ed25519::Signature([{SIG_LEN} bytes])")
            );
        }
        Ok(())
    }

    #[test]
    fn mldsa65_ed25519_matches_independent_go_stdlib_kat() {
        let mut seed = [0u8; SK_LEN];
        for i in 0..32 {
            #[allow(clippy::cast_possible_truncation)]
            {
                seed[i] = (0x10 + i) as u8;
                seed[32 + i] = (0x50 + i) as u8;
            }
        }
        let (vk, sk) = MlDsa65Ed25519::from_seed(&seed);
        let msg = b"IETF LAMPS Composite MLDSA65-Ed25519-SHA512 KAT message";
        let ctx = b"hybrid-release-v1";

        let sig = MlDsa65Ed25519::sign_deterministic(&sk, msg, ctx)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(MlDsa65Ed25519::verify(&vk, msg, ctx, &sig), Ok(()));

        assert_eq!(
            &to_hex(&Sha3_256::digest(vk.as_bytes())),
            b"a658289d6190d7575a65e90a2f99600a35892eebadc3540ff67f1eba78936dbc"
        );
        assert_eq!(
            &to_hex(&Sha3_256::digest(sig.as_bytes())),
            b"7b00df25673fca4c696719ae679d4726bd8c299997a08b9f7c187db858c39123"
        );
    }

    #[test]
    fn mldsa65_ed25519_and_gate_rejects_either_component_tamper() {
        let mut h = Shake128::new();
        h.update(b"composite-and-gate-test");
        let mut rng = TestRng(h.finalize_xof());

        let (vk, sk) = MlDsa65Ed25519::keygen(&mut rng)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let msg = b"dual-signature security invariant";
        let ctx = b"audit-v1";
        let sig = MlDsa65Ed25519::sign(&sk, msg, ctx, &mut rng)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(MlDsa65Ed25519::verify(&vk, msg, ctx, &sig), Ok(()));

        // Flip 1 bit in ML-DSA-65 half -> MUST reject even though Ed25519 still matches!
        let mut bad_pq = *sig.as_bytes();
        bad_pq[0] ^= 0x01;
        let bad_pq_sig = Signature::from_bytes(&bad_pq)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            MlDsa65Ed25519::verify(&vk, msg, ctx, &bad_pq_sig),
            Err(Error::InvalidSignature)
        );

        // Flip 1 bit in Ed25519 half -> MUST reject even though ML-DSA-65 still matches!
        let mut bad_ed = *sig.as_bytes();
        bad_ed[SIG_LEN - 1] ^= 0x01;
        let bad_ed_sig = Signature::from_bytes(&bad_ed)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            MlDsa65Ed25519::verify(&vk, msg, ctx, &bad_ed_sig),
            Err(Error::InvalidSignature)
        );

        // Wrong context -> MUST reject
        assert_eq!(
            MlDsa65Ed25519::verify(&vk, msg, b"wrong", &sig),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn encoded_verify_checks_key_before_signature_before_context() {
        let long = &[0; MAX_CTX_LEN + 1];
        let (pk, _) = MlDsa65Ed25519::from_seed(&[0; SK_LEN]);
        assert_eq!(
            VerifyingKey::verify_encoded(&[], b"", long, &[]),
            Err(Error::InvalidLength {
                expected: PK_LEN,
                actual: 0
            })
        );
        assert_eq!(
            VerifyingKey::verify_encoded(pk.as_bytes(), b"", long, &[]),
            Err(Error::InvalidLength {
                expected: SIG_LEN,
                actual: 0
            })
        );
        assert_eq!(
            VerifyingKey::verify_encoded(pk.as_bytes(), b"", long, &[0; SIG_LEN]),
            Err(Error::ContextTooLong {
                max: MAX_CTX_LEN,
                actual: long.len()
            })
        );
    }

    #[test]
    fn sign_propagates_rng_failure() {
        struct FailRng;
        impl CryptoRng for FailRng {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
                let half = dest.len() / 2;
                dest[..half].fill(0xA5);
                Err(Error::RngFailure)
            }
        }

        let (_vk, sk) = MlDsa65Ed25519::from_seed(&[0x33u8; SK_LEN]);
        let mut rng = FailRng;
        assert_eq!(
            MlDsa65Ed25519::sign(&sk, b"msg", b"ctx", &mut rng),
            Err(Error::RngFailure)
        );
    }
}
