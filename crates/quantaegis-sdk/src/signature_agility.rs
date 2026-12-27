//! Crypto-agile digital signature keys, self-describing wire formats, and zero-downtime
//! verification keyrings across **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205), and
//! **Composite `MLDSA65-Ed25519-SHA512`** (IETF LAMPS hybrid).

use core::fmt;

use quantaegis_core::{CryptoRng, Error, Result, Signature as SignatureTrait, Zeroize};
use quantaegis_hybrid::{MlDsa65Ed25519, mldsa65_ed25519};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
};

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::algorithm::SignatureAlgorithm;
use crate::keyring::DEFAULT_MAX_KEYRING_ATTEMPTS;
use crate::policy::SecurityPolicy;

/// Maximum context length shared by every supported signature scheme (FIPS 204, FIPS 205 and the
/// composite scheme all use 255).
const MAX_CTX_LEN: usize = quantaegis_ml_dsa::MAX_CTX_LEN;
const _: () = assert!(
    quantaegis_slh_dsa::MAX_CTX_LEN == MAX_CTX_LEN && mldsa65_ed25519::MAX_CTX_LEN == MAX_CTX_LEN
);

const VERIFYING_KEY_MAGIC: [u8; 4] = *b"QAVK";
const SIGNING_KEY_MAGIC: [u8; 4] = *b"QASG";
const SIGNATURE_MAGIC: [u8; 4] = *b"QADS";
const WIRE_VERSION: u8 = 1;
const WIRE_HEADER_LEN: usize = 4 + 1 + 2 + 4;

fn wire_header(magic: [u8; 4], alg: SignatureAlgorithm, len: usize) -> [u8; WIRE_HEADER_LEN] {
    // All callers hold keys or signatures of a validated, fixed algorithm length.
    #[allow(clippy::cast_possible_truncation)]
    let size = (len as u32).to_be_bytes();
    let mut header = [0; WIRE_HEADER_LEN];
    header[..4].copy_from_slice(&magic);
    header[4] = WIRE_VERSION;
    header[5..7].copy_from_slice(&alg.wire_id().to_be_bytes());
    header[7..].copy_from_slice(&size);
    header
}

#[derive(Clone, Eq, PartialEq)]
enum VerifyingInner {
    MlDsa44(Box<ml_dsa_44::VerifyingKey>),
    MlDsa65(Box<ml_dsa_65::VerifyingKey>),
    MlDsa87(Box<ml_dsa_87::VerifyingKey>),
    SlhDsaShake128s(Box<slh_dsa_shake_128s::VerifyingKey>),
    SlhDsaShake128f(Box<slh_dsa_shake_128f::VerifyingKey>),
    SlhDsaShake192s(Box<slh_dsa_shake_192s::VerifyingKey>),
    SlhDsaShake192f(Box<slh_dsa_shake_192f::VerifyingKey>),
    SlhDsaShake256s(Box<slh_dsa_shake_256s::VerifyingKey>),
    SlhDsaShake256f(Box<slh_dsa_shake_256f::VerifyingKey>),
    MlDsa65Ed25519(Box<mldsa65_ed25519::VerifyingKey>),
}

/// Self-describing crypto-agile public verifying key (`ML-DSA`, `SLH-DSA`, or `MLDSA65-Ed25519`).
#[derive(Clone, Eq, PartialEq)]
pub struct AgileVerifyingKey {
    inner: VerifyingInner,
}

impl AgileVerifyingKey {
    /// Returns the signature algorithm of this verifying key.
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match &self.inner {
            VerifyingInner::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            VerifyingInner::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            VerifyingInner::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            VerifyingInner::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsaShake128s,
            VerifyingInner::SlhDsaShake128f(_) => SignatureAlgorithm::SlhDsaShake128f,
            VerifyingInner::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsaShake192s,
            VerifyingInner::SlhDsaShake192f(_) => SignatureAlgorithm::SlhDsaShake192f,
            VerifyingInner::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsaShake256s,
            VerifyingInner::SlhDsaShake256f(_) => SignatureAlgorithm::SlhDsaShake256f,
            VerifyingInner::MlDsa65Ed25519(_) => SignatureAlgorithm::MlDsa65Ed25519,
        }
    }

    /// Returns the raw algorithm verifying key bytes without agile framing.
    pub fn raw_bytes(&self) -> &[u8] {
        match &self.inner {
            VerifyingInner::MlDsa44(k) => k.as_bytes(),
            VerifyingInner::MlDsa65(k) => k.as_bytes(),
            VerifyingInner::MlDsa87(k) => k.as_bytes(),
            VerifyingInner::SlhDsaShake128s(k) => k.as_bytes(),
            VerifyingInner::SlhDsaShake128f(k) => k.as_bytes(),
            VerifyingInner::SlhDsaShake192s(k) => k.as_bytes(),
            VerifyingInner::SlhDsaShake192f(k) => k.as_bytes(),
            VerifyingInner::SlhDsaShake256s(k) => k.as_bytes(),
            VerifyingInner::SlhDsaShake256f(k) => k.as_bytes(),
            VerifyingInner::MlDsa65Ed25519(k) => k.as_bytes(),
        }
    }

    /// Constructs an agile verifying key from raw algorithm bytes, enforcing `policy`.
    pub fn from_raw(policy: SecurityPolicy, alg: SignatureAlgorithm, raw: &[u8]) -> Result<Self> {
        policy.validate_signature(alg)?;
        let inner = match alg {
            SignatureAlgorithm::MlDsa44 => {
                VerifyingInner::MlDsa44(Box::new(ml_dsa_44::VerifyingKey::from_bytes(raw)?))
            }
            SignatureAlgorithm::MlDsa65 => {
                VerifyingInner::MlDsa65(Box::new(ml_dsa_65::VerifyingKey::from_bytes(raw)?))
            }
            SignatureAlgorithm::MlDsa87 => {
                VerifyingInner::MlDsa87(Box::new(ml_dsa_87::VerifyingKey::from_bytes(raw)?))
            }
            SignatureAlgorithm::SlhDsaShake128s => VerifyingInner::SlhDsaShake128s(Box::new(
                slh_dsa_shake_128s::VerifyingKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake128f => VerifyingInner::SlhDsaShake128f(Box::new(
                slh_dsa_shake_128f::VerifyingKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake192s => VerifyingInner::SlhDsaShake192s(Box::new(
                slh_dsa_shake_192s::VerifyingKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake192f => VerifyingInner::SlhDsaShake192f(Box::new(
                slh_dsa_shake_192f::VerifyingKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake256s => VerifyingInner::SlhDsaShake256s(Box::new(
                slh_dsa_shake_256s::VerifyingKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake256f => VerifyingInner::SlhDsaShake256f(Box::new(
                slh_dsa_shake_256f::VerifyingKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::MlDsa65Ed25519 => VerifyingInner::MlDsa65Ed25519(Box::new(
                mldsa65_ed25519::VerifyingKey::from_bytes(raw)?,
            )),
        };
        Ok(Self { inner })
    }

    /// Returns the fixed wire header. Append [`Self::raw_bytes`] to serialize the key.
    pub fn wire_header(&self) -> [u8; WIRE_HEADER_LEN] {
        wire_header(
            VERIFYING_KEY_MAGIC,
            self.algorithm(),
            self.raw_bytes().len(),
        )
    }

    /// Serializes into self-describing wire bytes (`QAVK || ver || alg_id || len || raw`).
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let raw = self.raw_bytes();
        let mut out = Vec::with_capacity(WIRE_HEADER_LEN + raw.len());
        out.extend_from_slice(&self.wire_header());
        out.extend_from_slice(raw);
        out
    }

    /// Reads the signature algorithm declared by a self-describing verifying key wire frame
    /// **without** enforcing any policy or validating the key material.
    ///
    /// Intended for keyring routing: callers holding serialized keys can select the candidates
    /// whose algorithm matches [`AgileSignature::algorithm`] and parse only those with
    /// [`AgileVerifyingKey::from_wire_bytes`] under the active policy, so that unrelated legacy
    /// keys in the ring never trigger a policy violation.
    ///
    /// Returns the same framing errors as [`AgileVerifyingKey::from_wire_bytes`]
    /// ([`Error::InvalidVerifyingKey`] or [`Error::InvalidLength`]).
    pub fn wire_algorithm(bytes: &[u8]) -> Result<SignatureAlgorithm> {
        parse_wire_frame(VERIFYING_KEY_MAGIC, bytes, Error::InvalidVerifyingKey).map(|(alg, _)| alg)
    }

    /// Deserializes from self-describing wire bytes while enforcing `policy`.
    pub fn from_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<Self> {
        let (alg, raw) = parse_wire_frame(VERIFYING_KEY_MAGIC, bytes, Error::InvalidVerifyingKey)?;
        Self::from_raw(policy, alg, raw)
    }

    /// Verifies an agile signature `sig` over `msg` and context `ctx` while enforcing `policy`.
    ///
    /// Validation order (unified with [`Self::verify_with_keyring`] and [`crate::Envelope::open`]):
    /// 1. Validate `sig.algorithm()` against `policy` (`PolicyViolation`).
    /// 2. Validate `self.algorithm()` against `policy` (`PolicyViolation`).
    /// 3. Check algorithm match (`InvalidSignature`).
    /// 4. Verify signature cryptographically (`ContextTooLong` or `InvalidSignature`).
    pub fn verify(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
        sig: &AgileSignature,
    ) -> Result<()> {
        self.verify_ref(policy, msg, ctx, sig.into())
    }

    /// Like [`Self::verify`] with a borrowed signature and the same validation order.
    pub fn verify_ref(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
        sig: AgileSignatureRef<'_>,
    ) -> Result<()> {
        let sig_alg = sig.algorithm();
        policy.validate_signature(sig_alg)?;
        let alg = self.algorithm();
        policy.validate_signature(alg)?;
        if sig_alg != alg {
            return Err(Error::InvalidSignature);
        }
        let raw = sig.raw_bytes();
        match &self.inner {
            VerifyingInner::MlDsa44(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::MlDsa65(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::MlDsa87(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::SlhDsaShake128s(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::SlhDsaShake128f(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::SlhDsaShake192s(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::SlhDsaShake192f(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::SlhDsaShake256s(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::SlhDsaShake256f(vk) => vk.verify_bytes(msg, ctx, raw),
            VerifyingInner::MlDsa65Ed25519(vk) => {
                mldsa65_ed25519::VerifyingKey::verify_encoded(vk.as_bytes(), msg, ctx, raw)
            }
        }
    }

    /// Verifies `sig` against a keyring of trusted verifying keys for zero-downtime migration
    /// across signature algorithms (e.g., `ML-DSA-65`, `MLDSA65-Ed25519-SHA512`, `SLH-DSA-SHAKE-192f`).
    ///
    /// Tries at most [`DEFAULT_MAX_KEYRING_ATTEMPTS`] keys matching `sig.algorithm()`. For indexed
    /// multi-algorithm storage, unknown-frame tolerance, and configurable attempt budgets, use
    /// [`crate::SignatureKeyring`].
    ///
    /// Returns [`Error::PolicyViolation`] if the signature's algorithm is not allowed,
    /// [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes, and [`Error::InvalidSignature`] if
    /// no key of the signature's algorithm verifies it.
    pub fn verify_with_keyring(
        policy: SecurityPolicy,
        keyring: &[&Self],
        msg: &[u8],
        ctx: &[u8],
        sig: &AgileSignature,
    ) -> Result<SignatureAlgorithm> {
        Self::verify_with_keyring_ref(policy, keyring, msg, ctx, sig.into())
    }

    /// Like [`Self::verify_with_keyring`] with a borrowed signature and the same validation order.
    pub fn verify_with_keyring_ref(
        policy: SecurityPolicy,
        keyring: &[&Self],
        msg: &[u8],
        ctx: &[u8],
        sig: AgileSignatureRef<'_>,
    ) -> Result<SignatureAlgorithm> {
        let sig_alg = sig.algorithm();
        policy.validate_signature(sig_alg)?;
        // Every supported scheme limits `ctx` to 255 bytes. Report the caller's argument error
        // here, as `verify` does. The loop below would turn it into `InvalidSignature`.
        if ctx.len() > MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: MAX_CTX_LEN,
                actual: ctx.len(),
            });
        }
        let mut attempts = 0usize;
        for vk in keyring {
            if vk.algorithm() != sig_alg {
                continue;
            }
            if attempts >= DEFAULT_MAX_KEYRING_ATTEMPTS {
                break;
            }
            attempts += 1;
            if vk.verify_ref(policy, msg, ctx, sig).is_ok() {
                return Ok(sig_alg);
            }
        }
        Err(Error::InvalidSignature)
    }
}

impl fmt::Debug for AgileVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AgileVerifyingKey({}, {} bytes)",
            self.algorithm().name(),
            self.raw_bytes().len()
        )
    }
}

enum SigningInner {
    MlDsa44(Box<ml_dsa_44::SigningKey>),
    MlDsa65(Box<ml_dsa_65::SigningKey>),
    MlDsa87(Box<ml_dsa_87::SigningKey>),
    SlhDsaShake128s(Box<slh_dsa_shake_128s::SigningKey>),
    SlhDsaShake128f(Box<slh_dsa_shake_128f::SigningKey>),
    SlhDsaShake192s(Box<slh_dsa_shake_192s::SigningKey>),
    SlhDsaShake192f(Box<slh_dsa_shake_192f::SigningKey>),
    SlhDsaShake256s(Box<slh_dsa_shake_256s::SigningKey>),
    SlhDsaShake256f(Box<slh_dsa_shake_256f::SigningKey>),
    MlDsa65Ed25519(Box<mldsa65_ed25519::SigningKey>),
}

/// Self-describing crypto-agile private signing key (zeroized on drop, redacted in `Debug`).
pub struct AgileSigningKey {
    inner: SigningInner,
}

/// Fill the final signature allocation directly, including large SLH-DSA signatures.
fn alloc_sig_buf<const N: usize>(
    ctx: &[u8],
    sign: impl FnOnce(&mut [u8; N]) -> Result<()>,
) -> Result<Vec<u8>> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(Error::ContextTooLong {
            max: MAX_CTX_LEN,
            actual: ctx.len(),
        });
    }
    let mut bytes = vec![0u8; N];
    let actual = bytes.len();
    let out = bytes
        .as_mut_slice()
        .try_into()
        .map_err(|_| Error::InvalidLength {
            expected: N,
            actual,
        })?;
    sign(out)?;
    Ok(bytes)
}

impl AgileSigningKey {
    /// Returns the signature algorithm of this signing key.
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match &self.inner {
            SigningInner::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            SigningInner::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            SigningInner::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            SigningInner::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsaShake128s,
            SigningInner::SlhDsaShake128f(_) => SignatureAlgorithm::SlhDsaShake128f,
            SigningInner::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsaShake192s,
            SigningInner::SlhDsaShake192f(_) => SignatureAlgorithm::SlhDsaShake192f,
            SigningInner::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsaShake256s,
            SigningInner::SlhDsaShake256f(_) => SignatureAlgorithm::SlhDsaShake256f,
            SigningInner::MlDsa65Ed25519(_) => SignatureAlgorithm::MlDsa65Ed25519,
        }
    }

    /// Exposes the raw signing key bytes.
    pub fn expose_raw_bytes(&self) -> &[u8] {
        match &self.inner {
            SigningInner::MlDsa44(k) => k.expose_bytes(),
            SigningInner::MlDsa65(k) => k.expose_bytes(),
            SigningInner::MlDsa87(k) => k.expose_bytes(),
            SigningInner::SlhDsaShake128s(k) => k.expose_bytes(),
            SigningInner::SlhDsaShake128f(k) => k.expose_bytes(),
            SigningInner::SlhDsaShake192s(k) => k.expose_bytes(),
            SigningInner::SlhDsaShake192f(k) => k.expose_bytes(),
            SigningInner::SlhDsaShake256s(k) => k.expose_bytes(),
            SigningInner::SlhDsaShake256f(k) => k.expose_bytes(),
            SigningInner::MlDsa65Ed25519(k) => k.expose_bytes(),
        }
    }

    /// Imports raw signing key bytes while enforcing `policy` and algorithm validation.
    pub fn from_raw(policy: SecurityPolicy, alg: SignatureAlgorithm, raw: &[u8]) -> Result<Self> {
        policy.validate_signature(alg)?;
        let inner = match alg {
            SignatureAlgorithm::MlDsa44 => {
                SigningInner::MlDsa44(ml_dsa_44::SigningKey::from_bytes(raw).map(Box::new)?)
            }
            SignatureAlgorithm::MlDsa65 => {
                SigningInner::MlDsa65(ml_dsa_65::SigningKey::from_bytes(raw).map(Box::new)?)
            }
            SignatureAlgorithm::MlDsa87 => {
                SigningInner::MlDsa87(ml_dsa_87::SigningKey::from_bytes(raw).map(Box::new)?)
            }
            SignatureAlgorithm::SlhDsaShake128s => SigningInner::SlhDsaShake128s(Box::new(
                slh_dsa_shake_128s::SigningKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake128f => SigningInner::SlhDsaShake128f(Box::new(
                slh_dsa_shake_128f::SigningKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake192s => SigningInner::SlhDsaShake192s(Box::new(
                slh_dsa_shake_192s::SigningKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake192f => SigningInner::SlhDsaShake192f(Box::new(
                slh_dsa_shake_192f::SigningKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake256s => SigningInner::SlhDsaShake256s(Box::new(
                slh_dsa_shake_256s::SigningKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::SlhDsaShake256f => SigningInner::SlhDsaShake256f(Box::new(
                slh_dsa_shake_256f::SigningKey::from_bytes(raw)?,
            )),
            SignatureAlgorithm::MlDsa65Ed25519 => SigningInner::MlDsa65Ed25519(Box::new(
                mldsa65_ed25519::SigningKey::from_bytes(raw)?,
            )),
        };
        Ok(Self { inner })
    }

    /// Returns the fixed wire header. Append [`Self::expose_raw_bytes`] to serialize the key.
    pub fn wire_header(&self) -> [u8; WIRE_HEADER_LEN] {
        wire_header(
            SIGNING_KEY_MAGIC,
            self.algorithm(),
            self.expose_raw_bytes().len(),
        )
    }

    /// Serializes into self-describing wire bytes (`QASG || ver || alg_id || len || raw`).
    pub fn expose_wire_bytes(&self) -> Vec<u8> {
        let raw = self.expose_raw_bytes();
        let mut out = Vec::with_capacity(WIRE_HEADER_LEN + raw.len());
        out.extend_from_slice(&self.wire_header());
        out.extend_from_slice(raw);
        out
    }

    /// Deserializes from self-describing wire bytes while enforcing `policy`.
    pub fn from_wire_bytes(policy: SecurityPolicy, bytes: &[u8]) -> Result<Self> {
        let (alg, raw) = parse_wire_frame(SIGNING_KEY_MAGIC, bytes, Error::InvalidSigningKey)?;
        Self::from_raw(policy, alg, raw)
    }

    /// Signs `msg` with context `ctx` using caller-supplied `rng` (hedged mode).
    pub fn sign_with_rng<R: CryptoRng>(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<AgileSignature> {
        let alg = self.algorithm();
        policy.validate_signature(alg)?;
        let raw = match &self.inner {
            SigningInner::MlDsa44(sk) => alloc_sig_buf::<{ ml_dsa_44::SIG_LEN }>(ctx, |out| {
                sk.sign_into(msg, ctx, rng, out)
            })?,
            SigningInner::MlDsa65(sk) => alloc_sig_buf::<{ ml_dsa_65::SIG_LEN }>(ctx, |out| {
                sk.sign_into(msg, ctx, rng, out)
            })?,
            SigningInner::MlDsa87(sk) => alloc_sig_buf::<{ ml_dsa_87::SIG_LEN }>(ctx, |out| {
                sk.sign_into(msg, ctx, rng, out)
            })?,
            SigningInner::SlhDsaShake128s(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_128s::SIG_LEN }>(ctx, |out| {
                    sk.sign_into(msg, ctx, rng, out)
                })?
            }
            SigningInner::SlhDsaShake128f(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_128f::SIG_LEN }>(ctx, |out| {
                    sk.sign_into(msg, ctx, rng, out)
                })?
            }
            SigningInner::SlhDsaShake192s(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_192s::SIG_LEN }>(ctx, |out| {
                    sk.sign_into(msg, ctx, rng, out)
                })?
            }
            SigningInner::SlhDsaShake192f(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_192f::SIG_LEN }>(ctx, |out| {
                    sk.sign_into(msg, ctx, rng, out)
                })?
            }
            SigningInner::SlhDsaShake256s(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_256s::SIG_LEN }>(ctx, |out| {
                    sk.sign_into(msg, ctx, rng, out)
                })?
            }
            SigningInner::SlhDsaShake256f(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_256f::SIG_LEN }>(ctx, |out| {
                    sk.sign_into(msg, ctx, rng, out)
                })?
            }
            SigningInner::MlDsa65Ed25519(sk) => {
                MlDsa65Ed25519::sign(sk, msg, ctx, rng)?.as_bytes().to_vec()
            }
        };
        Ok(AgileSignature { alg, raw })
    }

    /// Signs `msg` with context `ctx` using fresh OS CSPRNG randomness (hedged mode).
    #[cfg(feature = "os-rng")]
    pub fn sign(&self, policy: SecurityPolicy, msg: &[u8], ctx: &[u8]) -> Result<AgileSignature> {
        let mut rng = OsRng;
        self.sign_with_rng(policy, msg, ctx, &mut rng)
    }

    /// Signs `msg` with context `ctx` in deterministic mode.
    pub fn sign_deterministic(
        &self,
        policy: SecurityPolicy,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<AgileSignature> {
        let alg = self.algorithm();
        policy.validate_signature(alg)?;
        let raw = match &self.inner {
            SigningInner::MlDsa44(sk) => alloc_sig_buf::<{ ml_dsa_44::SIG_LEN }>(ctx, |out| {
                sk.sign_deterministic_into(msg, ctx, out)
            })?,
            SigningInner::MlDsa65(sk) => alloc_sig_buf::<{ ml_dsa_65::SIG_LEN }>(ctx, |out| {
                sk.sign_deterministic_into(msg, ctx, out)
            })?,
            SigningInner::MlDsa87(sk) => alloc_sig_buf::<{ ml_dsa_87::SIG_LEN }>(ctx, |out| {
                sk.sign_deterministic_into(msg, ctx, out)
            })?,
            SigningInner::SlhDsaShake128s(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_128s::SIG_LEN }>(ctx, |out| {
                    sk.sign_deterministic_into(msg, ctx, out)
                })?
            }
            SigningInner::SlhDsaShake128f(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_128f::SIG_LEN }>(ctx, |out| {
                    sk.sign_deterministic_into(msg, ctx, out)
                })?
            }
            SigningInner::SlhDsaShake192s(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_192s::SIG_LEN }>(ctx, |out| {
                    sk.sign_deterministic_into(msg, ctx, out)
                })?
            }
            SigningInner::SlhDsaShake192f(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_192f::SIG_LEN }>(ctx, |out| {
                    sk.sign_deterministic_into(msg, ctx, out)
                })?
            }
            SigningInner::SlhDsaShake256s(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_256s::SIG_LEN }>(ctx, |out| {
                    sk.sign_deterministic_into(msg, ctx, out)
                })?
            }
            SigningInner::SlhDsaShake256f(sk) => {
                alloc_sig_buf::<{ slh_dsa_shake_256f::SIG_LEN }>(ctx, |out| {
                    sk.sign_deterministic_into(msg, ctx, out)
                })?
            }
            SigningInner::MlDsa65Ed25519(sk) => MlDsa65Ed25519::sign_deterministic(sk, msg, ctx)?
                .as_bytes()
                .to_vec(),
        };
        Ok(AgileSignature { alg, raw })
    }
}

impl Zeroize for AgileSigningKey {
    fn zeroize(&mut self) {
        match &mut self.inner {
            SigningInner::MlDsa44(k) => k.zeroize(),
            SigningInner::MlDsa65(k) => k.zeroize(),
            SigningInner::MlDsa87(k) => k.zeroize(),
            SigningInner::SlhDsaShake128s(k) => k.zeroize(),
            SigningInner::SlhDsaShake128f(k) => k.zeroize(),
            SigningInner::SlhDsaShake192s(k) => k.zeroize(),
            SigningInner::SlhDsaShake192f(k) => k.zeroize(),
            SigningInner::SlhDsaShake256s(k) => k.zeroize(),
            SigningInner::SlhDsaShake256f(k) => k.zeroize(),
            SigningInner::MlDsa65Ed25519(k) => k.zeroize(),
        }
    }
}

impl Drop for AgileSigningKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for AgileSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AgileSigningKey({}, [REDACTED])",
            self.algorithm().name()
        )
    }
}

/// A borrowed, length-checked signature. Parsing does not verify the signature
/// or apply a security policy. Use [`AgileVerifyingKey::verify_ref`] to verify it.
#[derive(Clone, Copy)]
pub struct AgileSignatureRef<'a> {
    alg: SignatureAlgorithm,
    raw: &'a [u8],
}

impl<'a> AgileSignatureRef<'a> {
    /// Checks the algorithm-specific length and borrows the signature bytes.
    pub fn from_raw(alg: SignatureAlgorithm, raw: &'a [u8]) -> Result<Self> {
        AgileSignature::check_raw_len(alg, raw.len())?;
        Ok(Self { alg, raw })
    }

    /// Checks the wire header and payload length without allocating a signature.
    pub fn from_wire_bytes(bytes: &'a [u8]) -> Result<Self> {
        let (alg, raw) = parse_wire_frame(SIGNATURE_MAGIC, bytes, Error::InvalidSignature)?;
        Self::from_raw(alg, raw)
    }

    /// Returns the declared algorithm.
    pub const fn algorithm(self) -> SignatureAlgorithm {
        self.alg
    }

    /// Returns the original payload without its wire header.
    pub const fn raw_bytes(self) -> &'a [u8] {
        self.raw
    }

    /// Returns the fixed wire header. Append [`Self::raw_bytes`] to serialize the signature.
    pub fn wire_header(self) -> [u8; WIRE_HEADER_LEN] {
        wire_header(SIGNATURE_MAGIC, self.alg, self.raw.len())
    }
}

impl<'a> From<&'a AgileSignature> for AgileSignatureRef<'a> {
    fn from(sig: &'a AgileSignature) -> Self {
        Self {
            alg: sig.alg,
            raw: &sig.raw,
        }
    }
}

/// Self-describing crypto-agile signature (`QADS || ver || alg_id || len || raw_sig`).
#[derive(Clone, Eq, PartialEq)]
pub struct AgileSignature {
    alg: SignatureAlgorithm,
    raw: Vec<u8>,
}

impl AgileSignature {
    /// Returns the signature algorithm declared in this signature.
    #[inline]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// Returns the raw signature bytes.
    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Wraps a raw signature in an agile signature with the specified algorithm.
    ///
    /// Checks that the byte length matches `alg`. Use [`AgileVerifyingKey::verify`] to
    /// authenticate the signature for a message and context.
    ///
    /// Returns [`Error::InvalidLength`] if the length does not match the algorithm.
    pub fn from_raw(alg: SignatureAlgorithm, raw: &[u8]) -> Result<Self> {
        Self::check_raw_len(alg, raw.len())?;
        Ok(Self {
            alg,
            raw: raw.to_vec(),
        })
    }

    /// Serializes into self-describing wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(WIRE_HEADER_LEN + self.raw.len());
        out.extend_from_slice(&AgileSignatureRef::from(self).wire_header());
        out.extend_from_slice(&self.raw);
        out
    }

    /// Parses a self-describing agile signature wire frame.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self> {
        let (alg, raw) = parse_wire_frame(SIGNATURE_MAGIC, bytes, Error::InvalidSignature)?;
        Self::from_raw(alg, raw)
    }

    /// Returns the algorithm declared by a well-formed agile signature frame.
    ///
    /// Checks the header and length. The returned algorithm is unauthenticated until
    /// [`AgileVerifyingKey::verify`] succeeds.
    pub fn wire_algorithm(bytes: &[u8]) -> Result<SignatureAlgorithm> {
        AgileSignatureRef::from_wire_bytes(bytes).map(AgileSignatureRef::algorithm)
    }

    fn check_raw_len(alg: SignatureAlgorithm, actual: usize) -> Result<()> {
        let expected_len = match alg {
            SignatureAlgorithm::MlDsa44 => ml_dsa_44::SIG_LEN,
            SignatureAlgorithm::MlDsa65 => ml_dsa_65::SIG_LEN,
            SignatureAlgorithm::MlDsa87 => ml_dsa_87::SIG_LEN,
            SignatureAlgorithm::SlhDsaShake128s => slh_dsa_shake_128s::SIG_LEN,
            SignatureAlgorithm::SlhDsaShake128f => slh_dsa_shake_128f::SIG_LEN,
            SignatureAlgorithm::SlhDsaShake192s => slh_dsa_shake_192s::SIG_LEN,
            SignatureAlgorithm::SlhDsaShake192f => slh_dsa_shake_192f::SIG_LEN,
            SignatureAlgorithm::SlhDsaShake256s => slh_dsa_shake_256s::SIG_LEN,
            SignatureAlgorithm::SlhDsaShake256f => slh_dsa_shake_256f::SIG_LEN,
            SignatureAlgorithm::MlDsa65Ed25519 => mldsa65_ed25519::SIG_LEN,
        };
        if actual != expected_len {
            return Err(Error::InvalidLength {
                expected: expected_len,
                actual,
            });
        }
        Ok(())
    }
}

impl fmt::Debug for AgileSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AgileSignature({}, {} bytes)",
            self.alg.name(),
            self.raw.len()
        )
    }
}

/// Generated crypto-agile signing keypair.
pub struct AgileSigningKeyPair {
    /// Public verifying key.
    pub verifying: AgileVerifyingKey,
    /// Private signing key (zeroized on drop).
    pub signing: AgileSigningKey,
}

impl AgileSigningKeyPair {
    /// Generates a fresh signing keypair using caller-supplied `rng`, enforcing `policy`.
    pub fn generate_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        alg: SignatureAlgorithm,
        rng: &mut R,
    ) -> Result<Self> {
        policy.validate_signature(alg)?;
        let (verifying, signing) = match alg {
            SignatureAlgorithm::MlDsa44 => {
                let mut vk = Box::new(ml_dsa_44::VerifyingKey::zeroed());
                let mut sk = Box::new(ml_dsa_44::SigningKey::zeroed());
                MlDsa44::keygen_into(rng, &mut vk, &mut sk)?;
                (VerifyingInner::MlDsa44(vk), SigningInner::MlDsa44(sk))
            }
            SignatureAlgorithm::MlDsa65 => {
                let mut vk = Box::new(ml_dsa_65::VerifyingKey::zeroed());
                let mut sk = Box::new(ml_dsa_65::SigningKey::zeroed());
                MlDsa65::keygen_into(rng, &mut vk, &mut sk)?;
                (VerifyingInner::MlDsa65(vk), SigningInner::MlDsa65(sk))
            }
            SignatureAlgorithm::MlDsa87 => {
                let mut vk = Box::new(ml_dsa_87::VerifyingKey::zeroed());
                let mut sk = Box::new(ml_dsa_87::SigningKey::zeroed());
                MlDsa87::keygen_into(rng, &mut vk, &mut sk)?;
                (VerifyingInner::MlDsa87(vk), SigningInner::MlDsa87(sk))
            }
            SignatureAlgorithm::SlhDsaShake128s => {
                let (vk, sk) = SlhDsaShake128s::keygen(rng)?;
                (
                    VerifyingInner::SlhDsaShake128s(Box::new(vk)),
                    SigningInner::SlhDsaShake128s(Box::new(sk)),
                )
            }
            SignatureAlgorithm::SlhDsaShake128f => {
                let (vk, sk) = SlhDsaShake128f::keygen(rng)?;
                (
                    VerifyingInner::SlhDsaShake128f(Box::new(vk)),
                    SigningInner::SlhDsaShake128f(Box::new(sk)),
                )
            }
            SignatureAlgorithm::SlhDsaShake192s => {
                let (vk, sk) = SlhDsaShake192s::keygen(rng)?;
                (
                    VerifyingInner::SlhDsaShake192s(Box::new(vk)),
                    SigningInner::SlhDsaShake192s(Box::new(sk)),
                )
            }
            SignatureAlgorithm::SlhDsaShake192f => {
                let (vk, sk) = SlhDsaShake192f::keygen(rng)?;
                (
                    VerifyingInner::SlhDsaShake192f(Box::new(vk)),
                    SigningInner::SlhDsaShake192f(Box::new(sk)),
                )
            }
            SignatureAlgorithm::SlhDsaShake256s => {
                let (vk, sk) = SlhDsaShake256s::keygen(rng)?;
                (
                    VerifyingInner::SlhDsaShake256s(Box::new(vk)),
                    SigningInner::SlhDsaShake256s(Box::new(sk)),
                )
            }
            SignatureAlgorithm::SlhDsaShake256f => {
                let (vk, sk) = SlhDsaShake256f::keygen(rng)?;
                (
                    VerifyingInner::SlhDsaShake256f(Box::new(vk)),
                    SigningInner::SlhDsaShake256f(Box::new(sk)),
                )
            }
            SignatureAlgorithm::MlDsa65Ed25519 => {
                let (vk, sk) = MlDsa65Ed25519::keygen(rng)?;
                (
                    VerifyingInner::MlDsa65Ed25519(Box::new(vk)),
                    SigningInner::MlDsa65Ed25519(Box::new(sk)),
                )
            }
        };
        Ok(Self {
            verifying: AgileVerifyingKey { inner: verifying },
            signing: AgileSigningKey { inner: signing },
        })
    }

    /// Generates a fresh signing keypair using OS CSPRNG, enforcing `policy`.
    #[cfg(feature = "os-rng")]
    pub fn generate(policy: SecurityPolicy, alg: SignatureAlgorithm) -> Result<Self> {
        let mut rng = OsRng;
        Self::generate_with_rng(policy, alg, &mut rng)
    }

    /// Derives an ML-DSA signing keypair deterministically from a 32-byte FIPS 204 seed `xi`.
    ///
    /// Returns [`Error::UnsupportedAlgorithm`] for signature schemes that do not accept a 32-byte
    /// FIPS 204 seed.
    pub fn from_seed(
        policy: SecurityPolicy,
        alg: SignatureAlgorithm,
        seed: &[u8; 32],
    ) -> Result<Self> {
        policy.validate_signature(alg)?;
        let (verifying, signing) = match alg {
            SignatureAlgorithm::MlDsa44 => {
                let mut vk = Box::new(ml_dsa_44::VerifyingKey::zeroed());
                let mut sk = Box::new(ml_dsa_44::SigningKey::zeroed());
                MlDsa44::from_seed_into(seed, &mut vk, &mut sk);
                (VerifyingInner::MlDsa44(vk), SigningInner::MlDsa44(sk))
            }
            SignatureAlgorithm::MlDsa65 => {
                let mut vk = Box::new(ml_dsa_65::VerifyingKey::zeroed());
                let mut sk = Box::new(ml_dsa_65::SigningKey::zeroed());
                MlDsa65::from_seed_into(seed, &mut vk, &mut sk);
                (VerifyingInner::MlDsa65(vk), SigningInner::MlDsa65(sk))
            }
            SignatureAlgorithm::MlDsa87 => {
                let mut vk = Box::new(ml_dsa_87::VerifyingKey::zeroed());
                let mut sk = Box::new(ml_dsa_87::SigningKey::zeroed());
                MlDsa87::from_seed_into(seed, &mut vk, &mut sk);
                (VerifyingInner::MlDsa87(vk), SigningInner::MlDsa87(sk))
            }
            _ => return Err(Error::UnsupportedAlgorithm),
        };
        Ok(Self {
            verifying: AgileVerifyingKey { inner: verifying },
            signing: AgileSigningKey { inner: signing },
        })
    }
}

pub(crate) fn inspect_verifying_wire_frame(
    bytes: &[u8],
) -> Result<core::result::Result<(SignatureAlgorithm, &[u8]), u16>> {
    let (alg_id, payload) =
        parse_wire_frame_raw(VERIFYING_KEY_MAGIC, bytes, Error::InvalidVerifyingKey)?;
    match SignatureAlgorithm::from_wire_id(alg_id) {
        Ok(alg) => Ok(Ok((alg, payload))),
        Err(Error::UnsupportedAlgorithm) => Ok(Err(alg_id)),
        Err(other) => Err(other),
    }
}

pub(crate) const fn max_ctx_len() -> usize {
    MAX_CTX_LEN
}

fn parse_wire_frame_raw(expected_magic: [u8; 4], bytes: &[u8], err: Error) -> Result<(u16, &[u8])> {
    if bytes.len() < WIRE_HEADER_LEN || bytes[0..4] != expected_magic {
        return Err(err);
    }
    if bytes[4] != WIRE_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let alg_id = u16::from_be_bytes([bytes[5], bytes[6]]);
    let declared_len = usize::try_from(u32::from_be_bytes([
        bytes[7], bytes[8], bytes[9], bytes[10],
    ]))
    .map_err(|_| err)?;
    let payload = &bytes[WIRE_HEADER_LEN..];
    if payload.len() != declared_len {
        return Err(Error::InvalidLength {
            expected: declared_len,
            actual: payload.len(),
        });
    }
    Ok((alg_id, payload))
}

fn parse_wire_frame(
    expected_magic: [u8; 4],
    bytes: &[u8],
    err: Error,
) -> Result<(SignatureAlgorithm, &[u8])> {
    let (alg_id, payload) = parse_wire_frame_raw(expected_magic, bytes, err)?;
    let alg = SignatureAlgorithm::from_wire_id(alg_id)?;
    Ok((alg, payload))
}

#[cfg(test)]
mod buffer_tests {
    use super::*;

    #[test]
    fn borrowed_signature_preserves_wire_and_keyring_checks() -> Result<()> {
        let policy = SecurityPolicy::Permissive;
        let alg = SignatureAlgorithm::MlDsa44;
        let pair = AgileSigningKeyPair::from_seed(policy, alg, &[0x35; 32])?;
        let sig = pair.signing.sign_deterministic(policy, b"msg", b"ctx")?;
        let wire = sig.to_wire_bytes();
        let view = AgileSignatureRef::from_wire_bytes(&wire)?;
        assert_eq!(view.raw_bytes().as_ptr(), wire[WIRE_HEADER_LEN..].as_ptr());
        assert_eq!(view.wire_header(), wire[..WIRE_HEADER_LEN]);
        assert_eq!(view.raw_bytes(), sig.raw_bytes());
        pair.verifying.verify_ref(policy, b"msg", b"ctx", view)?;
        assert!(
            pair.verifying
                .verify_ref(policy, b"other", b"ctx", view)
                .is_err()
        );
        let mut ring = crate::SignatureKeyring::new();
        ring.add_key(pair.verifying);
        let info = ring.verify_ref_with_metadata(policy, b"msg", b"ctx", view)?;
        assert_eq!(
            (info.algorithm(), info.key_index(), info.attempts()),
            (alg, 0, 1)
        );
        assert!(
            ring.with_max_attempts_per_algorithm(0)
                .verify_ref_with_metadata(policy, b"msg", b"ctx", view)
                .is_err()
        );
        for len in [0, 4, WIRE_HEADER_LEN, wire.len() - 1] {
            assert_eq!(
                AgileSignatureRef::from_wire_bytes(&wire[..len]).err(),
                AgileSignature::from_wire_bytes(&wire[..len]).err()
            );
        }
        Ok(())
    }

    #[test]
    fn borrowed_signature_checks_large_payload_length() -> Result<()> {
        let alg = SignatureAlgorithm::SlhDsaShake256f;
        let raw = vec![0xa5; slh_dsa_shake_256f::SIG_LEN];
        let borrowed = AgileSignatureRef::from_raw(alg, &raw)?;
        assert_eq!(borrowed.raw_bytes().as_ptr(), raw.as_ptr());
        let mut wire = borrowed.wire_header().to_vec();
        wire.extend_from_slice(borrowed.raw_bytes());
        assert_eq!(AgileSignatureRef::from_wire_bytes(&wire)?.raw_bytes(), raw);
        wire.pop();
        let len = u32::try_from(raw.len() - 1).map_err(|_| Error::InvalidSignature)?;
        wire[7..11].copy_from_slice(&len.to_be_bytes());
        assert!(matches!(
            AgileSignatureRef::from_wire_bytes(&wire),
            Err(Error::InvalidLength { .. })
        ));
        Ok(())
    }

    #[test]
    fn direct_signing_checks_policy_and_context_before_rng() -> Result<()> {
        struct FailingRng(usize);
        impl CryptoRng for FailingRng {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
                self.0 += 1;
                dest.fill(0x42);
                Err(Error::RngFailure)
            }
        }

        let policy = SecurityPolicy::Permissive;
        for alg in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let pair = AgileSigningKeyPair::from_seed(policy, alg, &[0x31; 32])?;
            let sk = AgileSigningKey::from_raw(policy, alg, pair.signing.expose_raw_bytes())?;
            let mut rng = FailingRng(0);
            let long = [0; 256];
            assert_eq!(
                sk.sign_with_rng(SecurityPolicy::HybridRequired, b"", &long, &mut rng)
                    .err(),
                Some(Error::PolicyViolation)
            );
            let too_long = Some(Error::ContextTooLong {
                max: 255,
                actual: 256,
            });
            assert_eq!(
                sk.sign_with_rng(policy, b"", &long, &mut rng).err(),
                too_long
            );
            assert_eq!(sk.sign_deterministic(policy, b"", &long).err(), too_long);
            assert_eq!(rng.0, 0);
            assert_eq!(
                sk.sign_with_rng(policy, b"", b"", &mut rng).err(),
                Some(Error::RngFailure)
            );
            assert_eq!(rng.0, 1);
            let sig = sk.sign_deterministic(policy, b"", &long[..255])?;
            pair.verifying.verify(policy, b"", &long[..255], &sig)?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "os-rng"))]
mod tests {
    use super::*;

    #[test]
    fn agile_signing_policy_and_zero_downtime_cross_family_keyring_rotation() {
        // CRYPTREC Category 3+ rejects ML-DSA-44 and SLH-DSA-SHAKE-128f
        assert_eq!(
            AgileSigningKeyPair::generate(
                SecurityPolicy::CryptrecCategory3Plus,
                SignatureAlgorithm::MlDsa44
            )
            .err(),
            Some(Error::PolicyViolation)
        );
        assert_eq!(
            AgileSigningKeyPair::generate(
                SecurityPolicy::CryptrecCategory3Plus,
                SignatureAlgorithm::SlhDsaShake128f
            )
            .err(),
            Some(Error::PolicyViolation)
        );

        // HybridRequired rejects pure ML-DSA-65, accepts MLDSA65-Ed25519-SHA512!
        assert_eq!(
            AgileSigningKeyPair::generate(
                SecurityPolicy::HybridRequired,
                SignatureAlgorithm::MlDsa65
            )
            .err(),
            Some(Error::PolicyViolation)
        );

        let kp_hybrid = AgileSigningKeyPair::generate(
            SecurityPolicy::HybridRequired,
            SignatureAlgorithm::MlDsa65Ed25519,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let kp_mldsa = AgileSigningKeyPair::generate(
            SecurityPolicy::CryptrecCategory3Plus,
            SignatureAlgorithm::MlDsa65,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let kp_slh = AgileSigningKeyPair::generate(
            SecurityPolicy::CryptrecCategory3Plus,
            SignatureAlgorithm::SlhDsaShake192f,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        let msg = b"cross-family PQC signed release manifest";
        let ctx = b"ci-release-v2";

        let sig_hybrid = kp_hybrid
            .signing
            .sign(SecurityPolicy::HybridRequired, msg, ctx)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig_mldsa = kp_mldsa
            .signing
            .sign(SecurityPolicy::CryptrecCategory3Plus, msg, ctx)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig_slh = kp_slh
            .signing
            .sign(SecurityPolicy::CryptrecCategory3Plus, msg, ctx)
            .ok()
            .unwrap_or_else(|| unreachable!());

        // Wire roundtrip and cross-family verification keyring (ML-DSA + Hybrid + SLH-DSA!)
        let sig_hybrid_rt = AgileSignature::from_wire_bytes(&sig_hybrid.to_wire_bytes())
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig_mldsa_rt = AgileSignature::from_wire_bytes(&sig_mldsa.to_wire_bytes())
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig_slh_rt = AgileSignature::from_wire_bytes(&sig_slh.to_wire_bytes())
            .ok()
            .unwrap_or_else(|| unreachable!());

        let keyring = [&kp_hybrid.verifying, &kp_mldsa.verifying, &kp_slh.verifying];
        assert_eq!(
            AgileVerifyingKey::verify_with_keyring(
                SecurityPolicy::CryptrecCategory3Plus,
                &keyring,
                msg,
                ctx,
                &sig_hybrid_rt
            ),
            Ok(SignatureAlgorithm::MlDsa65Ed25519)
        );
        assert_eq!(
            AgileVerifyingKey::verify_with_keyring(
                SecurityPolicy::CryptrecCategory3Plus,
                &keyring,
                msg,
                ctx,
                &sig_mldsa_rt
            ),
            Ok(SignatureAlgorithm::MlDsa65)
        );
        assert_eq!(
            AgileVerifyingKey::verify_with_keyring(
                SecurityPolicy::CryptrecCategory3Plus,
                &keyring,
                msg,
                ctx,
                &sig_slh_rt
            ),
            Ok(SignatureAlgorithm::SlhDsaShake192f)
        );
    }

    #[test]
    fn keyring_verification_reports_an_over_long_context_as_such() {
        let policy = SecurityPolicy::CryptrecCategory3Plus;
        let kp = AgileSigningKeyPair::generate(policy, SignatureAlgorithm::MlDsa65)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig = kp
            .signing
            .sign(policy, b"msg", b"ctx")
            .ok()
            .unwrap_or_else(|| unreachable!());
        let keyring = [&kp.verifying];
        let verify = |ctx: &[u8]| {
            AgileVerifyingKey::verify_with_keyring(policy, &keyring, b"msg", ctx, &sig)
        };

        assert_eq!(verify(b"ctx"), Ok(SignatureAlgorithm::MlDsa65));
        // The caller's argument error, not a forged signature.
        assert_eq!(
            verify(&[0u8; 256]),
            Err(Error::ContextTooLong {
                max: 255,
                actual: 256
            })
        );
        assert_eq!(verify(&[0u8; 255]), Err(Error::InvalidSignature));
    }

    #[test]
    fn verifying_key_wire_algorithm_reads_header_without_policy_check() {
        let kp =
            AgileSigningKeyPair::generate(SecurityPolicy::Permissive, SignatureAlgorithm::MlDsa65)
                .ok()
                .unwrap_or_else(|| unreachable!());
        let wire = kp.verifying.to_wire_bytes();

        // ML-DSA-65 violates HybridRequired, but routing only reads the declared algorithm.
        assert_eq!(
            AgileVerifyingKey::wire_algorithm(&wire),
            Ok(SignatureAlgorithm::MlDsa65)
        );
        assert_eq!(
            AgileVerifyingKey::from_wire_bytes(SecurityPolicy::HybridRequired, &wire).err(),
            Some(Error::PolicyViolation)
        );

        // Malformed frames are still rejected.
        assert_eq!(
            AgileVerifyingKey::wire_algorithm(&wire[..WIRE_HEADER_LEN - 1]),
            Err(Error::InvalidVerifyingKey)
        );
        assert!(matches!(
            AgileVerifyingKey::wire_algorithm(&wire[..wire.len() - 1]),
            Err(Error::InvalidLength { .. })
        ));
        let mut bad_ver = wire.clone();
        bad_ver[4] = 0x02;
        assert_eq!(
            AgileVerifyingKey::wire_algorithm(&bad_ver),
            Err(Error::UnsupportedVersion)
        );
        let mut bad_alg = wire.clone();
        bad_alg[5] = 0xFF;
        assert_eq!(
            AgileVerifyingKey::wire_algorithm(&bad_alg),
            Err(Error::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn verify_and_keyring_share_policy_validation_order_and_from_seed_reports_unsupported() {
        let kp_mldsa = AgileSigningKeyPair::generate(
            SecurityPolicy::CryptrecCategory3Plus,
            SignatureAlgorithm::MlDsa65,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());
        let kp_hyb = AgileSigningKeyPair::generate(
            SecurityPolicy::HybridRequired,
            SignatureAlgorithm::MlDsa65Ed25519,
        )
        .ok()
        .unwrap_or_else(|| unreachable!());

        let sig_mldsa = kp_mldsa
            .signing
            .sign(SecurityPolicy::CryptrecCategory3Plus, b"doc", b"ctx")
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig_hyb = kp_hyb
            .signing
            .sign(SecurityPolicy::HybridRequired, b"doc", b"ctx")
            .ok()
            .unwrap_or_else(|| unreachable!());

        // Allowed key + forbidden signature -> PolicyViolation (matches verify_with_keyring)
        assert_eq!(
            kp_hyb
                .verifying
                .verify(SecurityPolicy::HybridRequired, b"doc", b"ctx", &sig_mldsa),
            Err(Error::PolicyViolation)
        );
        assert_eq!(
            AgileVerifyingKey::verify_with_keyring(
                SecurityPolicy::HybridRequired,
                &[&kp_hyb.verifying],
                b"doc",
                b"ctx",
                &sig_mldsa,
            ),
            Err(Error::PolicyViolation)
        );
        // Forbidden key + allowed signature -> PolicyViolation in single-key verify
        assert_eq!(
            kp_mldsa
                .verifying
                .verify(SecurityPolicy::HybridRequired, b"doc", b"ctx", &sig_hyb),
            Err(Error::PolicyViolation)
        );
        // Both allowed but mismatched algorithms -> InvalidSignature
        assert_eq!(
            kp_mldsa.verifying.verify(
                SecurityPolicy::CryptrecCategory3Plus,
                b"doc",
                b"ctx",
                &sig_hyb
            ),
            Err(Error::InvalidSignature)
        );

        // Non-ML-DSA algorithms return UnsupportedAlgorithm for 32-byte FIPS 204 seed derivation
        assert_eq!(
            AgileSigningKeyPair::from_seed(
                SecurityPolicy::HybridRequired,
                SignatureAlgorithm::MlDsa65Ed25519,
                &[0x11; 32]
            )
            .err(),
            Some(Error::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn agile_dispatch_ml_dsa_44_and_87_roundtrip_and_tamper() {
        let policy = SecurityPolicy::Permissive;
        let msg = b"agile signature dispatch verification payload";
        let ctx = b"sdk-dispatch-v1";

        for alg in [SignatureAlgorithm::MlDsa44, SignatureAlgorithm::MlDsa87] {
            let seed = [0x6Bu8; 32];
            let kp_seed = AgileSigningKeyPair::from_seed(policy, alg, &seed)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let kp_rand = AgileSigningKeyPair::generate(policy, alg)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(kp_seed.verifying.algorithm(), alg);
            assert_eq!(kp_seed.signing.algorithm(), alg);
            assert_eq!(kp_rand.verifying.algorithm(), alg);

            let vk_wire = kp_seed.verifying.to_wire_bytes();
            assert_eq!(AgileVerifyingKey::wire_algorithm(&vk_wire), Ok(alg));
            let vk_rt = AgileVerifyingKey::from_wire_bytes(policy, &vk_wire)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(vk_rt, kp_seed.verifying);

            let mut sk_wire = kp_seed.signing.expose_wire_bytes();
            let sk_rt = AgileSigningKey::from_wire_bytes(policy, &sk_wire)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(sk_rt.algorithm(), alg);
            assert_eq!(sk_rt.expose_raw_bytes(), kp_seed.signing.expose_raw_bytes());
            sk_wire.zeroize();

            let sig_det = sk_rt
                .sign_deterministic(policy, msg, ctx)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let sig_hedged = kp_seed
                .signing
                .sign(policy, msg, ctx)
                .ok()
                .unwrap_or_else(|| unreachable!());
            for sig in [&sig_det, &sig_hedged] {
                let sig_wire = sig.to_wire_bytes();
                assert_eq!(AgileSignature::wire_algorithm(&sig_wire), Ok(alg));
                let sig_rt = AgileSignature::from_wire_bytes(&sig_wire)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(vk_rt.verify(policy, msg, ctx, &sig_rt), Ok(()));
                assert_eq!(
                    AgileVerifyingKey::verify_with_keyring(
                        policy,
                        &[&kp_rand.verifying, &vk_rt],
                        msg,
                        ctx,
                        &sig_rt
                    ),
                    Ok(alg)
                );

                let mut raw = sig_rt.raw_bytes().to_vec();
                raw[0] ^= 0x01;
                let bad_sig = AgileSignature::from_raw(alg, &raw)
                    .ok()
                    .unwrap_or_else(|| unreachable!());
                assert_eq!(
                    vk_rt.verify(policy, msg, ctx, &bad_sig),
                    Err(Error::InvalidSignature)
                );
            }
        }
    }

    #[test]
    fn agile_dispatch_all_six_slh_dsa_from_raw_and_wire_roundtrip() {
        let policy = SecurityPolicy::Permissive;
        let msg = b"agile signature dispatch verification payload";
        let ctx = b"sdk-dispatch-v1";
        let slh_specs: [(SignatureAlgorithm, usize, usize, usize); 6] = [
            (
                SignatureAlgorithm::SlhDsaShake128s,
                slh_dsa_shake_128s::PK_LEN,
                slh_dsa_shake_128s::SK_LEN,
                slh_dsa_shake_128s::SIG_LEN,
            ),
            (
                SignatureAlgorithm::SlhDsaShake128f,
                slh_dsa_shake_128f::PK_LEN,
                slh_dsa_shake_128f::SK_LEN,
                slh_dsa_shake_128f::SIG_LEN,
            ),
            (
                SignatureAlgorithm::SlhDsaShake192s,
                slh_dsa_shake_192s::PK_LEN,
                slh_dsa_shake_192s::SK_LEN,
                slh_dsa_shake_192s::SIG_LEN,
            ),
            (
                SignatureAlgorithm::SlhDsaShake192f,
                slh_dsa_shake_192f::PK_LEN,
                slh_dsa_shake_192f::SK_LEN,
                slh_dsa_shake_192f::SIG_LEN,
            ),
            (
                SignatureAlgorithm::SlhDsaShake256s,
                slh_dsa_shake_256s::PK_LEN,
                slh_dsa_shake_256s::SK_LEN,
                slh_dsa_shake_256s::SIG_LEN,
            ),
            (
                SignatureAlgorithm::SlhDsaShake256f,
                slh_dsa_shake_256f::PK_LEN,
                slh_dsa_shake_256f::SK_LEN,
                slh_dsa_shake_256f::SIG_LEN,
            ),
        ];

        for (alg, pk_len, sk_len, sig_len) in slh_specs {
            let signing_bytes = vec![0xA5u8; sk_len];
            let verifying_bytes = &signing_bytes[pk_len..];
            let bogus_sig_bytes = vec![0x5Au8; sig_len];

            let vk = AgileVerifyingKey::from_raw(policy, alg, verifying_bytes)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let sk = AgileSigningKey::from_raw(policy, alg, &signing_bytes)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let sig = AgileSignature::from_raw(alg, &bogus_sig_bytes)
                .ok()
                .unwrap_or_else(|| unreachable!());

            assert_eq!(vk.algorithm(), alg);
            assert_eq!(vk.raw_bytes(), verifying_bytes);
            assert_eq!(sk.algorithm(), alg);
            assert_eq!(sk.expose_raw_bytes(), signing_bytes.as_slice());
            assert_eq!(sig.algorithm(), alg);
            assert_eq!(sig.raw_bytes(), bogus_sig_bytes.as_slice());

            let vk_wire = vk.to_wire_bytes();
            assert_eq!(AgileVerifyingKey::wire_algorithm(&vk_wire), Ok(alg));
            assert_eq!(
                AgileVerifyingKey::from_wire_bytes(policy, &vk_wire)
                    .ok()
                    .unwrap_or_else(|| unreachable!()),
                vk
            );

            let mut sk_wire = sk.expose_wire_bytes();
            let sk_rt = AgileSigningKey::from_wire_bytes(policy, &sk_wire)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(sk_rt.algorithm(), alg);
            assert_eq!(sk_rt.expose_raw_bytes(), signing_bytes.as_slice());
            sk_wire.zeroize();

            let sig_wire = sig.to_wire_bytes();
            assert_eq!(AgileSignature::wire_algorithm(&sig_wire), Ok(alg));
            assert_eq!(
                AgileSignature::from_wire_bytes(&sig_wire)
                    .ok()
                    .unwrap_or_else(|| unreachable!()),
                sig
            );

            assert_eq!(
                AgileSignature::from_raw(alg, &bogus_sig_bytes[..sig_len - 1]),
                Err(Error::InvalidLength {
                    expected: sig_len,
                    actual: sig_len - 1,
                })
            );
            assert_eq!(
                vk.verify(policy, msg, ctx, &sig),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                AgileSigningKeyPair::from_seed(policy, alg, &[0x11; 32]).err(),
                Some(Error::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn agile_dispatch_slh_dsa_128f_and_256f_sign_verify_and_tamper() {
        let policy = SecurityPolicy::Permissive;
        let msg = b"agile signature dispatch verification payload";
        let ctx = b"sdk-dispatch-v1";

        for alg in [
            SignatureAlgorithm::SlhDsaShake128f,
            SignatureAlgorithm::SlhDsaShake256f,
        ] {
            let kp = AgileSigningKeyPair::generate(policy, alg)
                .ok()
                .unwrap_or_else(|| unreachable!());
            let sig = kp
                .signing
                .sign_deterministic(policy, msg, ctx)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(kp.verifying.verify(policy, msg, ctx, &sig), Ok(()));

            let mut tampered = sig.raw_bytes().to_vec();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            let bad = AgileSignature::from_raw(alg, &tampered)
                .ok()
                .unwrap_or_else(|| unreachable!());
            assert_eq!(
                kp.verifying.verify(policy, msg, ctx, &bad),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn verify_with_keyring_enforces_default_attempt_limit_64_vs_65() {
        let policy = SecurityPolicy::Permissive;
        let wrong = AgileSigningKeyPair::generate(policy, SignatureAlgorithm::MlDsa44)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let valid = AgileSigningKeyPair::generate(policy, SignatureAlgorithm::MlDsa44)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let sig = valid
            .signing
            .sign(policy, b"limit", b"ctx")
            .ok()
            .unwrap_or_else(|| unreachable!());

        let mut ring64 = vec![&wrong.verifying; DEFAULT_MAX_KEYRING_ATTEMPTS - 1];
        ring64.push(&valid.verifying);
        assert_eq!(
            AgileVerifyingKey::verify_with_keyring(policy, &ring64, b"limit", b"ctx", &sig),
            Ok(SignatureAlgorithm::MlDsa44)
        );

        let mut ring65 = vec![&wrong.verifying; DEFAULT_MAX_KEYRING_ATTEMPTS];
        ring65.push(&valid.verifying);
        assert_eq!(
            AgileVerifyingKey::verify_with_keyring(policy, &ring65, b"limit", b"ctx", &sig),
            Err(Error::InvalidSignature)
        );
    }
}
