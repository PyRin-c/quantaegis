//! `PyO3` Python bindings (`quantaegis._native`) for:
//! - **FIPS 202**: SHA3-256, SHA3-512, SHAKE128, SHAKE256
//! - **FIPS 203**: ML-KEM-512, ML-KEM-768, ML-KEM-1024
//! - **FIPS 204**: ML-DSA-44, ML-DSA-65, ML-DSA-87
//! - **FIPS 205**: All six SLH-DSA SHAKE parameter sets
//! - **Hybrid and composite**: X-Wing (draft-11) and MLDSA65-Ed25519-SHA512 (RFC 10073)
//! - **SDK**: `Envelope`, agile KEM and signature framing, policies, keyrings, and SPKI /
//!   PKCS#8 DER and PEM codecs for ML-KEM, ML-DSA, and SLH-DSA.
//!
//! Cryptographic operations such as key generation, signing, and envelope encryption release
//! the Python GIL via `Python::detach`.
//!
//! # Secret memory hygiene
//! Binding-owned buffers for copied keys and seeds, decrypted plaintext, SHAKE output, and
//! PKCS#8 DER/PEM use drop guards (`SecretBytes`, `SecretVec`, `SecretString`). Secret arguments
//! are borrowed from the caller's `bytes` objects. Python owns the immutable `bytes` and `str`
//! objects passed in or returned and controls their lifetime.

use std::ops::{Deref, DerefMut};
use std::sync::Mutex;

use pyo3::create_exception;
use pyo3::exceptions::{PyMemoryError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};

use quantaegis_core::{CryptoRng, Error, Kem, Result as QaResult, SecretBytes, Signature, Zeroize};
use quantaegis_hybrid::{MlDsa65Ed25519, XWing, mldsa65_ed25519, xwing};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MuHasher, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgilePublicKey, AgileSecretKey, AgileSignature, AgileSignatureRef,
    AgileSigningKey, AgileSigningKeyPair, AgileVerifyingKey, CmsAuthEnvelopedData, CmsContentAead,
    CmsKeyWrap, CmsOptions, CmsRecipient, CmsRecipientId, DEFAULT_MAX_KEYRING_ATTEMPTS,
    DEFAULT_MAX_STREAM_PLAINTEXT_LEN, Envelope, EnvelopeOptions, EnvelopeStreamOpener,
    EnvelopeStreamSealer, HARD_MAX_STREAM_PLAINTEXT_LEN, HpkeBase, HpkeSuite, KEY_ID_LEN,
    KemAlgorithm, KemKeyring, KeyId, KeyringInsertOutcome, KidMode, STREAM_CHUNK_LEN,
    SecurityPolicy, SignatureAlgorithm, SignatureKeyring, StreamOptions, rfc9881, rfc9909, rfc9935,
};
use quantaegis_sha3::{Sha3_256, Sha3_512, Shake128, Shake256};
use quantaegis_slh_dsa::{
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
};

create_exception!(
    quantaegis._native,
    QuantAegisError,
    PyValueError,
    "Base exception raised when a `QuantAegis` cryptographic, policy, or serialization operation fails."
);
create_exception!(
    quantaegis._native,
    VerificationError,
    QuantAegisError,
    "Raised when digital signature verification fails or a signature is malformed or has an invalid length."
);
create_exception!(
    quantaegis._native,
    InvalidKeyError,
    QuantAegisError,
    "Raised when an encapsulation, decapsulation, verifying, or signing key (or key seed) is malformed, has an invalid length, or fails validation."
);
create_exception!(
    quantaegis._native,
    InvalidCiphertextError,
    QuantAegisError,
    "Raised when a KEM ciphertext is malformed or has an invalid length."
);
create_exception!(
    quantaegis._native,
    DecryptionError,
    QuantAegisError,
    "Raised on envelope format/length errors and failed AEAD authentication. Single-key open may also raise `PolicyViolationError` or `InvalidKeyError` before authentication."
);
create_exception!(
    quantaegis._native,
    PolicyViolationError,
    QuantAegisError,
    "Raised when a requested algorithm or key violates the active `SecurityPolicy`."
);
create_exception!(
    quantaegis._native,
    SerializationError,
    QuantAegisError,
    "Raised when PEM, DER, SPKI, or PKCS#8 encoding/decoding fails."
);
create_exception!(
    quantaegis._native,
    UnsupportedAlgorithmError,
    QuantAegisError,
    "Raised when an unknown or unsupported algorithm, OID, wire ID, or security policy name is encountered."
);

/// Operating system CSPRNG adapter implementing [`quantaegis_core::CryptoRng`].
struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> QaResult<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

/// Generic mapping of a core [`Error`] to the Python exception hierarchy.
///
/// [`Error::InvalidLength`] is not tied to a specific argument here and therefore maps to the base
/// `QuantAegisError`, as does [`Error::ContextTooLong`] (an over-long `ctx`). Parsing of caller-supplied keys, signatures, and
/// ciphertexts must go through [`map_key_err`], [`map_signature_err`], or [`map_ciphertext_err`]
/// so that a wrong-length input raises the documented subclass.
fn map_qa_err(err: Error) -> PyErr {
    match err {
        Error::InvalidSignature => VerificationError::new_err(err.to_string()),
        Error::InvalidEncapsulationKey
        | Error::InvalidDecapsulationKey
        | Error::InvalidVerifyingKey
        | Error::InvalidSigningKey => InvalidKeyError::new_err(err.to_string()),
        Error::InvalidCiphertext => InvalidCiphertextError::new_err(err.to_string()),
        Error::AuthenticationFailed => DecryptionError::new_err(err.to_string()),
        Error::PolicyViolation => PolicyViolationError::new_err(err.to_string()),
        Error::UnsupportedAlgorithm => UnsupportedAlgorithmError::new_err(err.to_string()),
        _ => QuantAegisError::new_err(err.to_string()),
    }
}

/// Maps errors from parsing a caller-supplied key: a wrong-length key or unsupported wire version
/// raises `InvalidKeyError`; an unknown algorithm wire ID raises `UnsupportedAlgorithmError`.
fn map_key_err(err: Error) -> PyErr {
    match err {
        Error::InvalidLength { .. } | Error::UnsupportedVersion => {
            InvalidKeyError::new_err(format!("invalid key: {err}"))
        }
        other => map_qa_err(other),
    }
}

/// Maps errors from parsing a caller-supplied signature: a wrong-length signature or unsupported
/// wire version raises `VerificationError`; an unknown algorithm wire ID raises
/// `UnsupportedAlgorithmError`.
fn map_signature_err(err: Error) -> PyErr {
    match err {
        Error::InvalidLength { .. } | Error::UnsupportedVersion => {
            VerificationError::new_err(format!("invalid signature: {err}"))
        }
        other => map_qa_err(other),
    }
}

/// Maps errors from parsing a caller-supplied KEM ciphertext: a wrong-length ciphertext raises
/// `InvalidCiphertextError`.
fn map_ciphertext_err(err: Error) -> PyErr {
    match err {
        Error::InvalidLength { .. } => {
            InvalidCiphertextError::new_err(format!("invalid ciphertext: {err}"))
        }
        other => map_qa_err(other),
    }
}

/// Maps errors from envelope parsing / decryption: a malformed envelope (bad header, unsupported
/// version, wrong embedded KEM ciphertext length) or failed authentication raises
/// `DecryptionError`. An unknown KEM/AEAD wire ID raises `UnsupportedAlgorithmError`.
fn map_decryption_err(err: Error) -> PyErr {
    match err {
        Error::InvalidCiphertext
        | Error::InvalidLength { .. }
        | Error::AuthenticationFailed
        | Error::UnsupportedVersion => DecryptionError::new_err(err.to_string()),
        other => map_qa_err(other),
    }
}

fn map_serialization_err(err: Error) -> PyErr {
    match err {
        Error::PolicyViolation => PolicyViolationError::new_err(err.to_string()),
        Error::UnsupportedAlgorithm => UnsupportedAlgorithmError::new_err(err.to_string()),
        Error::RngFailure => QuantAegisError::new_err(err.to_string()),
        other => SerializationError::new_err(other.to_string()),
    }
}

fn length_mismatch(name: &str, expected: usize, actual: usize) -> String {
    format!("invalid {name} length: expected {expected}, got {actual}")
}

/// Check exact length before borrowing an immutable Python input. The borrow
/// ends within the call, including when the computation runs detached.
fn exact_bytes<'a, const N: usize>(
    bytes: &'a [u8],
    name: &str,
    err: fn(String) -> PyErr,
) -> PyResult<&'a [u8; N]> {
    bytes
        .try_into()
        .map_err(|_| err(length_mismatch(name, N, bytes.len())))
}

/// Key generation and PKCS#8 seed inputs share the same key-specific exception.
fn exact_key_seed<'a, const N: usize>(bytes: &'a [u8], name: &str) -> PyResult<&'a [u8; N]> {
    exact_bytes(bytes, name, InvalidKeyError::new_err)
}

/// Validates a 64-byte ML-KEM `(d || z)` seed for RFC 9935 PKCS#8 encoding, adding an
/// actionable hint when the caller passes an expanded decapsulation key from `keygen()`.
fn exact_ml_kem_pkcs8_seed(alg: KemAlgorithm, bytes: &[u8]) -> PyResult<&[u8; 64]> {
    bytes.try_into().map_err(|_| {
        if bytes.len() == alg.decapsulation_key_len() {
            InvalidKeyError::new_err(format!(
                "invalid seed length: expected 64, got {} (this matches an expanded {} decapsulation key from keygen(); RFC 9935 seed-only PKCS#8 encoding requires a 64-byte CSPRNG seed (d || z) — generate 64 random bytes, encode with ml_kem_seed_to_pkcs8_*, and expand via ml_kem_private_from_pkcs8_*)",
                bytes.len(),
                alg.name(),
            ))
        } else {
            InvalidKeyError::new_err(length_mismatch("seed", 64, bytes.len()))
        }
    })
}

/// Validates a 32-byte ML-DSA seed `xi` for RFC 9881 PKCS#8 encoding, adding an actionable
/// hint when the caller passes an expanded signing key from `keygen()`.
fn exact_ml_dsa_pkcs8_seed(alg: SignatureAlgorithm, bytes: &[u8]) -> PyResult<&[u8; 32]> {
    let expanded_sk_len = match alg {
        SignatureAlgorithm::MlDsa44 => Some(quantaegis_ml_dsa::ml_dsa_44::SK_LEN),
        SignatureAlgorithm::MlDsa65 => Some(quantaegis_ml_dsa::ml_dsa_65::SK_LEN),
        SignatureAlgorithm::MlDsa87 => Some(quantaegis_ml_dsa::ml_dsa_87::SK_LEN),
        _ => None,
    };
    bytes.try_into().map_err(|_| {
        if expanded_sk_len == Some(bytes.len()) {
            InvalidKeyError::new_err(format!(
                "invalid seed length: expected 32, got {} (this matches an expanded {} signing key from keygen(); RFC 9881 seed-only PKCS#8 encoding requires a 32-byte CSPRNG seed — generate 32 random bytes, derive the key pair with from_seed(seed), and pass that 32-byte seed here)",
                bytes.len(),
                alg.name(),
            ))
        } else {
            InvalidKeyError::new_err(length_mismatch("seed", 32, bytes.len()))
        }
    })
}

/// Heap byte buffer holding secret material (wire-format secret keys, PKCS#8 DER, decrypted
/// plaintext). Zeroized on drop, so every exit path (success, `?` early return, or unwinding)
/// clears the binding's private copy.
struct SecretVec(Vec<u8>);

impl Deref for SecretVec {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// UTF-8 text holding secret material (PKCS#8 private-key PEM). Zeroized on drop.
struct SecretString(String);

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // `into_bytes` reuses the same heap allocation, so this clears the original buffer.
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.zeroize();
    }
}

/// Maximum `output_len` accepted by [`shake128`] and [`shake256`]: 16 MiB.
const MAX_XOF_OUTPUT: usize = 16 * 1024 * 1024;

/// Allocates a bounded zero-filled XOF staging buffer without aborting the process.
///
/// Raises `QuantAegisError` (a `ValueError`) above [`MAX_XOF_OUTPUT`] and `MemoryError` if the
/// allocation fails.
fn xof_output_buffer(output_len: usize) -> PyResult<SecretVec> {
    if output_len > MAX_XOF_OUTPUT {
        return Err(QuantAegisError::new_err(format!(
            "output_len {output_len} exceeds the maximum XOF output length of {MAX_XOF_OUTPUT} bytes (16 MiB)"
        )));
    }
    let output_len = output_len.min(256 * 1024);
    let mut buf = Vec::new();
    buf.try_reserve_exact(output_len)
        .map_err(|_| PyMemoryError::new_err("cannot allocate XOF output buffer"))?;
    buf.resize(output_len, 0);
    Ok(SecretVec(buf))
}

// Keep the accepted spellings explicit. Avoid allocating a lowercase copy
// on every call, and preserve the caller's spelling in errors.
macro_rules! parse_ascii_name {
    ($name:ident, $kind:literal, $($($alias:literal)|+ => $value:expr,)+) => {
        match $name {
            $(n if $(n.eq_ignore_ascii_case($alias))||+ => Ok($value),)+
            _ => Err(UnsupportedAlgorithmError::new_err(format!(
                "unknown {}: {}", $kind, $name
            ))),
        }
    };
}

fn parse_policy(name: &str) -> PyResult<SecurityPolicy> {
    parse_ascii_name!(name, "security policy",
        "permissive" => SecurityPolicy::Permissive,
        "nist_post_2030" => SecurityPolicy::NistPost2030,
        "cryptrec_category3_plus" => SecurityPolicy::CryptrecCategory3Plus,
        "hybrid_required" => SecurityPolicy::HybridRequired,
    )
}

fn parse_kem_alg(name: &str) -> PyResult<KemAlgorithm> {
    parse_ascii_name!(name, "KEM algorithm",
        "ml-kem-512" | "ml_kem_512" => KemAlgorithm::MlKem512,
        "ml-kem-768" | "ml_kem_768" => KemAlgorithm::MlKem768,
        "ml-kem-1024" | "ml_kem_1024" => KemAlgorithm::MlKem1024,
        "x-wing" | "xwing" => KemAlgorithm::XWing,
    )
}

fn parse_aead_alg(name: &str) -> PyResult<AeadAlgorithm> {
    parse_ascii_name!(name, "AEAD algorithm",
        "aes-256-gcm" | "aes_256_gcm" => AeadAlgorithm::Aes256Gcm,
        "chacha20-poly1305" | "chacha20_poly1305" => AeadAlgorithm::ChaCha20Poly1305,
    )
}

/// Computes `SHA3-256(data)` (32-byte digest).
#[pyfunction]
fn sha3_256<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let digest = py.detach(|| Sha3_256::digest(data));
    PyBytes::new(py, &digest)
}

/// Computes `SHA3-512(data)` (64-byte digest).
#[pyfunction]
fn sha3_512<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let digest = py.detach(|| Sha3_512::digest(data));
    PyBytes::new(py, &digest)
}

/// Copies a Rust buffer into a new Python `bytes` object.
///
/// `PyBytes::new` panics if Python cannot allocate the object, and a `PanicException` is not an
/// `Exception`. `PyBytes::new_with` reports the failure as `MemoryError` instead.
fn copy_to_py_bytes<'py>(py: Python<'py>, buf: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, buf.len(), |out| {
        out.copy_from_slice(buf);
        Ok(())
    })
}

// The SDK has checked the algorithm's fixed payload length. Assemble the
// wire bytes directly in the Python-owned allocation, including secret keys.
fn copy_wire_to_py(py: Python<'_>, header: &[u8], raw: &[u8]) -> PyResult<Py<PyBytes>> {
    PyBytes::new_with(py, header.len() + raw.len(), |out| {
        let (prefix, payload) = out.split_at_mut(header.len());
        prefix.copy_from_slice(header);
        payload.copy_from_slice(raw);
        Ok(())
    })
    .map(Bound::unbind)
}

/// Wipe a partially initialized Python byte string if the reader unwinds.
fn generate_kem_keys(
    py: Python<'_>,
    policy: SecurityPolicy,
    alg: KemAlgorithm,
) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let kp = py
        .detach(|| AgileKeyPair::generate(policy, alg))
        .map_err(map_qa_err)?;
    Ok((
        copy_wire_to_py(py, &kp.public.wire_header(), kp.public.raw_bytes())?,
        copy_wire_to_py(py, &kp.secret.wire_header(), kp.secret.expose_raw_bytes())?,
    ))
}

struct PendingBytes<'a>(&'a mut [u8]);

impl Drop for PendingBytes<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Only the Rust scratch buffer and reader are accessed while detached.
fn shake_bytes<'py, R: Send>(
    py: Python<'py>,
    data: &[u8],
    output_len: usize,
    reader: fn(&[&[u8]]) -> R,
    squeeze: fn(&mut R, &mut [u8]),
) -> PyResult<Bound<'py, PyBytes>> {
    let mut scratch = xof_output_buffer(output_len)?;
    if scratch.len() == output_len {
        py.detach(|| squeeze(&mut reader(&[data]), &mut scratch));
        return copy_to_py_bytes(py, &scratch);
    }
    PyBytes::new_with(py, output_len, |out| {
        let mut pending = PendingBytes(out);
        let mut reader = py.detach(|| reader(&[data]));
        for chunk in pending.0.chunks_mut(scratch.len()) {
            let n = chunk.len();
            py.detach(|| squeeze(&mut reader, &mut scratch[..n]));
            chunk.copy_from_slice(&scratch[..n]);
        }
        // Disarm only after every byte is initialized.
        pending.0 = &mut [];
        Ok(())
    })
}

/// Computes `SHAKE128(data, output_len * 8)`.
///
/// `output_len` is limited to 16 MiB; larger values raise `QuantAegisError` (a `ValueError`),
/// and an allocation failure raises `MemoryError`.
#[pyfunction]
fn shake128<'py>(py: Python<'py>, data: &[u8], output_len: usize) -> PyResult<Bound<'py, PyBytes>> {
    shake_bytes(
        py,
        data,
        output_len,
        Shake128::xof_reader_from_chunks,
        quantaegis_sha3::Shake128Reader::squeeze,
    )
}

/// Computes `SHAKE256(data, output_len * 8)`.
///
/// `output_len` is limited to 16 MiB; larger values raise `QuantAegisError` (a `ValueError`),
/// and an allocation failure raises `MemoryError`.
#[pyfunction]
fn shake256<'py>(py: Python<'py>, data: &[u8], output_len: usize) -> PyResult<Bound<'py, PyBytes>> {
    shake_bytes(
        py,
        data,
        output_len,
        Shake256::xof_reader_from_chunks,
        quantaegis_sha3::Shake256Reader::squeeze,
    )
}

macro_rules! define_py_ml_kem {
    (
        py_name: $py_name:ident,
        hazmat_name: $hazmat_name:ident,
        rust_mod: $rust_mod:ident,
        rust_kem: $rust_kem:ident,
        doc: $doc:literal,
    ) => {
        #[doc = $doc]
        #[pyclass(frozen)]
        pub struct $py_name;

        #[pymethods]
        impl $py_name {
            /// Encapsulation (public) key length in bytes.
            #[classattr]
            pub const EK_LEN: usize = $rust_mod::EK_LEN;

            /// Decapsulation (private) key length in bytes.
            #[classattr]
            pub const DK_LEN: usize = $rust_mod::DK_LEN;

            /// Ciphertext length in bytes.
            #[classattr]
            pub const CT_LEN: usize = $rust_mod::CT_LEN;

            /// Shared secret length in bytes (32).
            #[classattr]
            pub const SHARED_SECRET_LEN: usize = 32;

            /// Deterministic seed component length in bytes (32).
            #[classattr]
            pub const SEED_LEN: usize = 32;

            /// Generates a fresh `(ek, dk)` key pair using the OS CSPRNG (`FIPS 203, Algorithm 19`).
            #[staticmethod]
            fn keygen(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let mut ek = $rust_mod::EncapsulationKey::zeroed();
                let mut dk = $rust_mod::DecapsulationKey::zeroed();
                py.detach(|| $rust_kem::keygen_into(&mut OsRng, &mut ek, &mut dk))
                    .map_err(map_qa_err)?;
                Ok((
                    PyBytes::new(py, ek.as_bytes()).unbind(),
                    PyBytes::new(py, dk.expose_bytes()).unbind(),
                ))
            }

            /// Validates `ek` per FIPS 203 Section 7.2 and encapsulates `(ct, shared_secret)`
            /// using the OS CSPRNG (`FIPS 203, Algorithm 20`).
            #[staticmethod]
            fn encaps(py: Python<'_>, ek: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let mut ct = $rust_mod::Ciphertext::zeroed();
                let mut ss = SecretBytes::new([0; 32]);
                py.detach(|| {
                    let parsed =
                        $rust_mod::EncapsulationKeyRef::from_bytes(ek).map_err(map_key_err)?;
                    parsed
                        .encaps_into(&mut OsRng, &mut ct, &mut ss)
                        .map_err(map_qa_err)
                })?;
                Ok((
                    PyBytes::new(py, ct.as_bytes()).unbind(),
                    PyBytes::new(py, ss.expose_secret()).unbind(),
                ))
            }

            /// Validates `dk` per FIPS 203 Section 7.3 and decapsulates `ct` with constant-time
            /// implicit rejection (`FIPS 203, Algorithm 21`).
            #[staticmethod]
            fn decaps(py: Python<'_>, dk: &[u8], ct: &[u8]) -> PyResult<Py<PyBytes>> {
                let mut ss = SecretBytes::new([0; 32]);
                py.detach(|| $rust_kem::decaps_bytes_into(dk, ct, &mut ss))
                    .map_err(|err| match err {
                        Error::InvalidLength {
                            expected: $rust_mod::CT_LEN,
                            ..
                        } => map_ciphertext_err(err),
                        _ => map_key_err(err),
                    })?;
                Ok(PyBytes::new(py, ss.expose_secret()).unbind())
            }

            /// Validates an encapsulation key per FIPS 203 Section 7.2.
            #[staticmethod]
            fn validate_ek(ek: &[u8]) -> PyResult<()> {
                $rust_mod::EncapsulationKey::validate_bytes(ek).map_err(map_key_err)
            }

            /// Validates a decapsulation key per FIPS 203 Section 7.3.
            #[staticmethod]
            fn validate_dk(dk: &[u8]) -> PyResult<()> {
                $rust_mod::DecapsulationKey::validate_bytes(dk).map_err(map_key_err)
            }
        }

        /// Hazardous deterministic internal FIPS 203 interface (exposed under `quantaegis.hazmat`).
        #[pyclass(frozen)]
        pub struct $hazmat_name;

        #[pymethods]
        impl $hazmat_name {
            /// Deterministic seed component length in bytes (32).
            #[classattr]
            pub const SEED_LEN: usize = 32;

            /// Deterministic `ML-KEM.KeyGen_internal(d, z)` (`FIPS 203, Algorithm 16`) for KAT testing.
            ///
            /// Hazardous outside known-answer tests: `d` and `z` must be fresh CSPRNG output that is
            /// kept secret and never reused. Use `keygen()` in production.
            #[staticmethod]
            fn keygen_derand(
                py: Python<'_>,
                d: &[u8],
                z: &[u8],
            ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let d_arr = exact_key_seed::<32>(d, "d")?;
                let z_arr = exact_key_seed::<32>(z, "z")?;
                let mut ek = $rust_mod::EncapsulationKey::zeroed();
                let mut dk = $rust_mod::DecapsulationKey::zeroed();
                py.detach(|| {
                    $rust_mod::hazmat::keygen_internal_into(d_arr, z_arr, &mut ek, &mut dk)
                });
                Ok((
                    PyBytes::new(py, ek.as_bytes()).unbind(),
                    PyBytes::new(py, dk.expose_bytes()).unbind(),
                ))
            }

            /// Deterministic `ML-KEM.Encaps_internal(ek, m)` (`FIPS 203, Algorithm 17`) for KAT testing.
            ///
            /// Hazardous outside known-answer tests: reusing or predicting `m` reproduces the same
            /// ciphertext and shared secret. Use `encaps()` in production.
            #[staticmethod]
            fn encaps_derand(
                py: Python<'_>,
                ek: &[u8],
                m: &[u8],
            ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let m_arr = exact_bytes::<32>(m, "m", QuantAegisError::new_err)?;
                let mut ct = [0; $rust_mod::CT_LEN];
                let mut ss = SecretBytes::new([0; 32]);
                py.detach(|| {
                    let parsed =
                        $rust_mod::EncapsulationKeyRef::from_bytes(ek).map_err(map_key_err)?;
                    $rust_mod::hazmat::encaps_internal_into(&parsed, m_arr, &mut ct, &mut ss);
                    Ok::<_, PyErr>(())
                })?;
                Ok((
                    PyBytes::new(py, &ct).unbind(),
                    PyBytes::new(py, ss.expose_secret()).unbind(),
                ))
            }
        }
    };
}

define_py_ml_kem! {
    py_name: PyMlKem512,
    hazmat_name: PyHazmatMlKem512,
    rust_mod: ml_kem_512,
    rust_kem: MlKem512,
    doc: "NIST FIPS 203 ML-KEM-512 (NIST Security Category 1).",
}

define_py_ml_kem! {
    py_name: PyMlKem768,
    hazmat_name: PyHazmatMlKem768,
    rust_mod: ml_kem_768,
    rust_kem: MlKem768,
    doc: "NIST FIPS 203 ML-KEM-768 (NIST Security Category 3).",
}

define_py_ml_kem! {
    py_name: PyMlKem1024,
    hazmat_name: PyHazmatMlKem1024,
    rust_mod: ml_kem_1024,
    rust_kem: MlKem1024,
    doc: "NIST FIPS 203 ML-KEM-1024 (NIST Security Category 5).",
}

/// IETF/CFRG X-Wing hybrid KEM (`ML-KEM-768` + `X25519`).
#[pyclass(frozen)]
pub struct PyXWing;

#[pymethods]
impl PyXWing {
    /// Encapsulation (public) key length in bytes (`1216`).
    #[classattr]
    pub const EK_LEN: usize = xwing::EK_LEN;

    /// Decapsulation (private) root seed length in bytes (`32`).
    #[classattr]
    pub const DK_LEN: usize = xwing::DK_LEN;

    /// Ciphertext length in bytes (`1120`).
    #[classattr]
    pub const CT_LEN: usize = xwing::CT_LEN;

    /// Shared secret length in bytes (`32`).
    #[classattr]
    pub const SHARED_SECRET_LEN: usize = xwing::SHARED_SECRET_LEN;

    /// Generates a fresh `(ek, dk)` X-Wing hybrid key pair using the OS CSPRNG.
    #[staticmethod]
    fn keygen(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let (ek, dk) = py
            .detach(|| {
                let mut rng = OsRng;
                XWing::keygen(&mut rng)
            })
            .map_err(map_qa_err)?;
        Ok((
            PyBytes::new(py, ek.as_bytes()).unbind(),
            PyBytes::new(py, dk.expose_bytes()).unbind(),
        ))
    }

    /// Validates `ek` and encapsulates `(ct, shared_secret)` using the OS CSPRNG.
    #[staticmethod]
    fn encaps(py: Python<'_>, ek: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let (ct, ss) = py.detach(|| -> PyResult<_> {
            let parsed_ek = xwing::EncapsulationKey::from_bytes(ek).map_err(map_key_err)?;
            let mut rng = OsRng;
            XWing::encaps(&parsed_ek, &mut rng).map_err(map_qa_err)
        })?;
        Ok((
            PyBytes::new(py, ct.as_bytes()).unbind(),
            PyBytes::new(py, ss.expose_secret()).unbind(),
        ))
    }

    /// Decapsulates an X-Wing ciphertext `ct` using the 32-byte root seed `dk`.
    #[staticmethod]
    fn decaps(py: Python<'_>, dk: &[u8], ct: &[u8]) -> PyResult<Py<PyBytes>> {
        let ss = py.detach(|| -> PyResult<_> {
            let parsed_dk = xwing::DecapsulationKey::from_bytes(dk).map_err(map_key_err)?;
            XWing::decaps_bytes(&parsed_dk, ct).map_err(map_ciphertext_err)
        })?;
        Ok(PyBytes::new(py, ss.expose_secret()).unbind())
    }

    /// Validates an X-Wing encapsulation key (1216 bytes + FIPS 203 Section 7.2 check).
    #[staticmethod]
    fn validate_ek(ek: &[u8]) -> PyResult<()> {
        xwing::EncapsulationKey::validate_bytes(ek).map_err(map_key_err)
    }
}

/// Hazardous deterministic X-Wing interface (exposed under `quantaegis.hazmat`).
#[pyclass(frozen)]
pub struct PyHazmatXWing;

#[pymethods]
impl PyHazmatXWing {
    /// Deterministic encapsulation seed length in bytes (`64`).
    #[classattr]
    pub const ENCAPS_SEED_LEN: usize = xwing::ENCAPS_SEED_LEN;

    /// Deterministic `GenerateKeyPairDerand(sk)` for KAT testing.
    ///
    /// Hazardous outside known-answer tests: `sk` must be fresh CSPRNG output that is kept secret.
    /// Use `XWing.keygen()` in production.
    #[staticmethod]
    fn keygen_derand(py: Python<'_>, sk: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let sk_arr = exact_key_seed::<32>(sk, "sk")?;
        let (ek, dk) = py.detach(|| xwing::hazmat::keygen_derand(sk_arr));
        Ok((
            PyBytes::new(py, ek.as_bytes()).unbind(),
            PyBytes::new(py, dk.expose_bytes()).unbind(),
        ))
    }

    /// Deterministic `EncapsulateDerand(ek, eseed)` for KAT testing.
    ///
    /// Hazardous outside known-answer tests: reusing or predicting `eseed` reproduces the same
    /// ciphertext and shared secret. Use `XWing.encaps()` in production.
    #[staticmethod]
    fn encaps_derand(
        py: Python<'_>,
        ek: &[u8],
        eseed: &[u8],
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let eseed_arr = exact_bytes::<64>(eseed, "eseed", QuantAegisError::new_err)?;
        let (ct, ss) = py.detach(|| -> PyResult<_> {
            let parsed_ek = xwing::EncapsulationKey::from_bytes(ek).map_err(map_key_err)?;
            xwing::hazmat::encaps_derand(&parsed_ek, eseed_arr).map_err(map_qa_err)
        })?;
        Ok((
            PyBytes::new(py, ct.as_bytes()).unbind(),
            PyBytes::new(py, ss.expose_secret()).unbind(),
        ))
    }
}

/// High-level commercial migration Envelope Encryption (`KEM + SHAKE256 KDF + 256-bit AEAD`).
#[pyclass(frozen)]
pub struct PyEnvelope;

#[pymethods]
impl PyEnvelope {
    /// Generates a self-describing `(public_wire_bytes, secret_wire_bytes)` agile key pair.
    ///
    /// When `algorithm` is omitted (`None`), uses the policy's default KEM (`SecurityPolicy::default_kem`).
    #[staticmethod]
    #[pyo3(signature = (algorithm = None, policy = "cryptrec_category3_plus"))]
    fn generate_keypair(
        py: Python<'_>,
        algorithm: Option<&str>,
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let pol = parse_policy(policy)?;
        let alg = match algorithm {
            Some(name) => parse_kem_alg(name)?,
            None => pol.default_kem(),
        };
        generate_kem_keys(py, pol, alg)
    }

    /// Encrypts `plaintext` to `public_key` (agile wire bytes) under `policy`.
    #[staticmethod]
    #[allow(clippy::similar_names)]
    #[pyo3(signature = (public_key, plaintext, *, aad = None, aead = "aes-256-gcm", policy = "cryptrec_category3_plus"))]
    fn seal(
        py: Python<'_>,
        public_key: &[u8],
        plaintext: &[u8],
        aad: Option<&[u8]>,
        aead: &str,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let aead_alg = parse_aead_alg(aead)?;
        let aad = aad.unwrap_or(&[]);
        let ct = py.detach(|| -> PyResult<_> {
            let pk = AgilePublicKey::from_wire_bytes(pol, public_key).map_err(map_key_err)?;
            Envelope::seal(pol, &pk, aead_alg, plaintext, aad).map_err(map_qa_err)
        })?;
        Ok(copy_to_py_bytes(py, &ct)?.unbind())
    }

    /// Decrypts `envelope` with `secret_key` (agile wire bytes) under `policy`.
    ///
    /// Validation order matches `open_with_keyring` and Rust `Envelope::open`: the envelope header
    /// and its KEM policy compliance are checked before parsing `secret_key`.
    #[staticmethod]
    #[pyo3(signature = (secret_key, envelope, *, aad = None, policy = "cryptrec_category3_plus"))]
    fn open(
        py: Python<'_>,
        secret_key: &[u8],
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let aad = aad.unwrap_or(&[]);
        let pt = py.detach(|| -> PyResult<_> {
            let hdr = Envelope::inspect(envelope).map_err(map_decryption_err)?;
            pol.validate_kem(hdr.kem()).map_err(map_qa_err)?;
            let sk = AgileSecretKey::from_wire_bytes(pol, secret_key).map_err(map_key_err)?;
            Envelope::open(pol, &sk, envelope, aad)
                .map(SecretVec)
                .map_err(map_decryption_err)
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }

    /// Decrypts `envelope` using a keyring of agile secret keys for zero-downtime key rotation.
    ///
    /// The envelope's KEM algorithm is checked against `policy` first; only keys declaring that
    /// algorithm are then parsed and tried, so legacy keys of other (possibly policy-forbidden)
    /// algorithms may stay in the ring during a migration.
    ///
    /// Every key's 7-byte wire header must be readable (`InvalidKeyError` otherwise); when
    /// `ignore_unknown_algorithms=True`, structurally valid `QASK` v1 frames carrying an unknown
    /// algorithm wire ID and non-empty payload are skipped instead of raising
    /// `UnsupportedAlgorithmError`. For indexed multi-algorithm storage and configurable attempt
    /// budgets, use `KemKeyring`.
    #[staticmethod]
    #[pyo3(signature = (secret_keys, envelope, *, aad = None, policy = "cryptrec_category3_plus", ignore_unknown_algorithms = false))]
    fn open_with_keyring(
        py: Python<'_>,
        secret_keys: Vec<Bound<'_, PyBytes>>,
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
        ignore_unknown_algorithms: bool,
    ) -> PyResult<Py<PyBytes>> {
        // Borrow the key bytes from the Python objects instead of extracting `Vec<Vec<u8>>`:
        // PyO3 would drop such copies unwiped if a later element or argument failed to convert.
        // `bytes` is immutable and the list keeps every object alive for the whole call.
        let secret_keys: Vec<&[u8]> = secret_keys.iter().map(PyBytesMethods::as_bytes).collect();
        let pol = parse_policy(policy)?;
        let aad = aad.unwrap_or(&[]);
        let pt = py.detach(|| -> PyResult<_> {
            let hdr = Envelope::inspect(envelope).map_err(map_decryption_err)?;
            pol.validate_kem(hdr.kem()).map_err(map_qa_err)?;
            let mut candidates = Vec::new();
            for &raw in &secret_keys {
                // Keys of other algorithms are skipped without being parsed or policy-checked.
                match AgileSecretKey::wire_algorithm(raw) {
                    Ok(alg) if alg == hdr.kem() => {
                        // Validate even the tail before any attempt. Drop excess keys immediately.
                        let key = AgileSecretKey::from_wire_bytes(pol, raw).map_err(map_key_err)?;
                        if candidates.len() < DEFAULT_MAX_KEYRING_ATTEMPTS {
                            candidates.push(key);
                        }
                    }
                    Ok(_) => {}
                    Err(Error::UnsupportedAlgorithm)
                        if ignore_unknown_algorithms && raw.len() > 7 => {}
                    Err(err) => return Err(map_key_err(err)),
                }
            }
            let refs: Vec<&AgileSecretKey> = candidates.iter().collect();
            Envelope::open_with_keyring(pol, &refs, envelope, aad)
                .map(SecretVec)
                .map_err(map_decryption_err)
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }

    /// Inspects `(kem_name, aead_name, kem_ct_len)` from an envelope header without decrypting.
    #[staticmethod]
    fn inspect(envelope: &[u8]) -> PyResult<(&'static str, &'static str, usize)> {
        let hdr = Envelope::inspect(envelope).map_err(map_decryption_err)?;
        Ok((hdr.kem().name(), hdr.aead().name(), hdr.kem_ct_len()))
    }

    /// Inspects detailed (unauthenticated) QAEN v1/v2 header metadata:
    /// `(version, kem_name, aead_name, kem_ct_len, flags, kid_or_none)`.
    #[staticmethod]
    #[allow(clippy::type_complexity)]
    fn inspect_detailed(
        py: Python<'_>,
        envelope: &[u8],
    ) -> PyResult<(
        u8,
        &'static str,
        &'static str,
        usize,
        u8,
        Option<Py<PyBytes>>,
    )> {
        let hdr = Envelope::inspect_detailed(envelope).map_err(map_decryption_err)?;
        let kid = match hdr.kid() {
            Some(id) => Some(copy_to_py_bytes(py, id)?.unbind()),
            None => None,
        };
        Ok((
            hdr.version(),
            hdr.kem().name(),
            hdr.aead().name(),
            hdr.kem_ct_len(),
            hdr.flags(),
            kid,
        ))
    }

    /// Computes the deterministic 16-byte QAEN v2 Key ID for a `QAPK` wire public key.
    #[staticmethod]
    #[pyo3(signature = (public_key, *, policy = "cryptrec_category3_plus"))]
    fn derive_kid(py: Python<'_>, public_key: &[u8], policy: &str) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let pk = AgilePublicKey::from_wire_bytes(pol, public_key).map_err(map_key_err)?;
        let kid = Envelope::derive_kid(&pk);
        Ok(copy_to_py_bytes(py, &kid)?.unbind())
    }

    /// Computes the deterministic 16-byte QAEN v2 Key ID for a `QASK` wire secret key.
    #[staticmethod]
    #[pyo3(signature = (secret_key, *, policy = "cryptrec_category3_plus"))]
    fn derive_kid_from_secret(
        py: Python<'_>,
        secret_key: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let sk = AgileSecretKey::from_wire_bytes(pol, secret_key).map_err(map_key_err)?;
        let kid = Envelope::derive_kid_from_secret(&sk).map_err(map_key_err)?;
        Ok(copy_to_py_bytes(py, &kid)?.unbind())
    }

    /// Encrypts `plaintext` into a **QAEN v2** one-shot envelope under `policy`.
    #[staticmethod]
    #[allow(clippy::similar_names, clippy::too_many_arguments)]
    #[pyo3(signature = (
        public_key,
        plaintext,
        *,
        aad = None,
        aead = "aes-256-gcm",
        policy = "cryptrec_category3_plus",
        kid_mode = "omit",
        kid = None,
        require_kid = false,
        max_plaintext_len = 16_777_216,
        max_aad_len = 1_048_576,
    ))]
    fn seal_v2(
        py: Python<'_>,
        public_key: &[u8],
        plaintext: &[u8],
        aad: Option<&[u8]>,
        aead: &str,
        policy: &str,
        kid_mode: &str,
        kid: Option<&[u8]>,
        require_kid: bool,
        max_plaintext_len: usize,
        max_aad_len: usize,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let aead_alg = parse_aead_alg(aead)?;
        let mode = parse_kid_mode(kid_mode, kid)?;
        let opts = EnvelopeOptions::new()
            .with_require_kid(require_kid)
            .with_max_plaintext_len(max_plaintext_len)
            .with_max_aad_len(max_aad_len);
        let aad = aad.unwrap_or(&[]);
        let ct = py.detach(|| -> PyResult<_> {
            let pk = AgilePublicKey::from_wire_bytes(pol, public_key).map_err(map_key_err)?;
            Envelope::seal_v2_with_options(pol, &pk, aead_alg, mode, opts, plaintext, aad)
                .map_err(map_qa_err)
        })?;
        Ok(copy_to_py_bytes(py, &ct)?.unbind())
    }

    /// Decrypts a QAEN v1 or v2 `envelope` with `secret_key`, enforcing `policy` and options.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        secret_key,
        envelope,
        *,
        aad = None,
        policy = "cryptrec_category3_plus",
        allow_v1 = true,
        allow_v2 = true,
        allowed_aead = None,
        require_kid = false,
        max_plaintext_len = 16_777_216,
        max_aad_len = 1_048_576,
    ))]
    fn open_auto(
        py: Python<'_>,
        secret_key: &[u8],
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
        allow_v1: bool,
        allow_v2: bool,
        allowed_aead: Option<&str>,
        require_kid: bool,
        max_plaintext_len: usize,
        max_aad_len: usize,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let opts = build_envelope_options(
            allow_v1,
            allow_v2,
            allowed_aead,
            require_kid,
            max_plaintext_len,
            max_aad_len,
        )?;
        let aad = aad.unwrap_or(&[]);
        let pt = py.detach(|| -> PyResult<_> {
            let hdr = Envelope::inspect(envelope).map_err(map_decryption_err)?;
            pol.validate_kem(hdr.kem()).map_err(map_qa_err)?;
            let sk = AgileSecretKey::from_wire_bytes(pol, secret_key).map_err(map_key_err)?;
            Envelope::open_auto(pol, &sk, opts, envelope, aad)
                .map(SecretVec)
                .map_err(map_decryption_err)
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }

    /// Inspects unauthenticated metadata from a QAEN v2 streaming header (`H` or `H || C || ...`):
    /// `(version, kem_name, aead_name, kem_ct_len, flags, kid_or_none)`.
    #[staticmethod]
    #[allow(clippy::type_complexity)]
    fn inspect_stream_header(
        py: Python<'_>,
        envelope: &[u8],
    ) -> PyResult<(
        u8,
        &'static str,
        &'static str,
        usize,
        u8,
        Option<Py<PyBytes>>,
    )> {
        let hdr = Envelope::inspect_stream_header(envelope).map_err(map_decryption_err)?;
        envelope_header_to_py(py, hdr)
    }

    /// Returns the exact byte length of the QAEN v2 streaming `H || C[32]` prefix once at least
    /// 11 bytes are available, or `None` if fewer than 11 valid leading bytes were provided.
    #[staticmethod]
    fn stream_prefix_len(buf: &[u8]) -> PyResult<Option<usize>> {
        Envelope::stream_prefix_len(buf).map_err(map_decryption_err)
    }
}

fn build_stream_options(
    allowed_aead: Option<&str>,
    require_kid: bool,
    max_total_plaintext_len: u64,
    max_aad_len: usize,
) -> PyResult<StreamOptions> {
    let aead_opt = match allowed_aead {
        Some(name) => Some(parse_aead_alg(name)?),
        None => None,
    };
    Ok(StreamOptions::new()
        .with_allowed_aead(aead_opt)
        .with_require_kid(require_kid)
        .with_max_total_plaintext_len(max_total_plaintext_len)
        .with_max_aad_len(max_aad_len))
}

#[allow(clippy::type_complexity)]
fn envelope_header_to_py(
    py: Python<'_>,
    hdr: quantaegis_sdk::EnvelopeHeader,
) -> PyResult<(
    u8,
    &'static str,
    &'static str,
    usize,
    u8,
    Option<Py<PyBytes>>,
)> {
    let kid = match hdr.kid() {
        Some(id) => Some(copy_to_py_bytes(py, id)?.unbind()),
        None => None,
    };
    Ok((
        hdr.version(),
        hdr.kem().name(),
        hdr.aead().name(),
        hdr.kem_ct_len(),
        hdr.flags(),
        kid,
    ))
}

/// Incremental QAEN v2 streaming sealer (`push` -> `finish`) with context-manager hygiene.
#[pyclass(name = "EnvelopeStreamSealer")]
struct PyEnvelopeStreamSealer {
    inner: Mutex<Option<EnvelopeStreamSealer>>,
    prefix: Vec<u8>,
    header: quantaegis_sdk::EnvelopeHeader,
}

#[pymethods]
impl PyEnvelopeStreamSealer {
    /// Fixed non-final chunk length (`1 MiB`).
    #[classattr]
    const CHUNK_LEN: usize = STREAM_CHUNK_LEN;

    /// Default maximum total plaintext length per stream (`4 GiB`).
    #[classattr]
    const DEFAULT_MAX_TOTAL_PLAINTEXT_LEN: u64 = DEFAULT_MAX_STREAM_PLAINTEXT_LEN;

    /// Hard cryptographic upper bound on total plaintext length per stream (`64 GiB`).
    #[classattr]
    const HARD_MAX_TOTAL_PLAINTEXT_LEN: u64 = HARD_MAX_STREAM_PLAINTEXT_LEN;

    /// Initializes a QAEN v2 streaming sealer. Write `.prefix` first, then `.push(...)` and `.finish()`.
    #[new]
    #[allow(clippy::similar_names, clippy::too_many_arguments)]
    #[pyo3(signature = (
        public_key,
        *,
        aad = None,
        aead = "aes-256-gcm",
        policy = "cryptrec_category3_plus",
        kid_mode = "omit",
        kid = None,
        require_kid = false,
        max_total_plaintext_len = 4_294_967_296,
        max_aad_len = 1_048_576,
    ))]
    fn new(
        py: Python<'_>,
        public_key: &[u8],
        aad: Option<&[u8]>,
        aead: &str,
        policy: &str,
        kid_mode: &str,
        kid: Option<&[u8]>,
        require_kid: bool,
        max_total_plaintext_len: u64,
        max_aad_len: usize,
    ) -> PyResult<Self> {
        let pol = parse_policy(policy)?;
        let aead_alg = parse_aead_alg(aead)?;
        let mode = parse_kid_mode(kid_mode, kid)?;
        let opts = build_stream_options(None, require_kid, max_total_plaintext_len, max_aad_len)?;
        let aad = aad.unwrap_or(&[]);
        let (sealer, prefix) = py.detach(|| -> PyResult<_> {
            let pk = AgilePublicKey::from_wire_bytes(pol, public_key).map_err(map_key_err)?;
            EnvelopeStreamSealer::new(pol, &pk, aead_alg, mode, opts, aad).map_err(map_qa_err)
        })?;
        let header = sealer.header();
        Ok(Self {
            inner: Mutex::new(Some(sealer)),
            prefix,
            header,
        })
    }

    /// Stream prefix bytes (`H || C[32]`) to write before any ciphertext records.
    #[getter]
    fn prefix(&self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        Ok(copy_to_py_bytes(py, &self.prefix)?.unbind())
    }

    /// Stream header metadata `(version, kem_name, aead_name, kem_ct_len, flags, kid_or_none)`.
    #[getter]
    #[allow(clippy::type_complexity)]
    fn header(
        &self,
        py: Python<'_>,
    ) -> PyResult<(
        u8,
        &'static str,
        &'static str,
        usize,
        u8,
        Option<Py<PyBytes>>,
    )> {
        envelope_header_to_py(py, self.header)
    }

    /// Total plaintext bytes accepted so far (0 once closed/finished).
    #[getter]
    fn total_plaintext_len(&self) -> PyResult<u64> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("stream sealer lock poisoned"))?;
        Ok(guard
            .as_ref()
            .map_or(0, EnvelopeStreamSealer::total_plaintext_len))
    }

    /// Feeds plaintext bytes and returns zero or more complete authenticated non-final records.
    fn push(&self, py: Python<'_>, plaintext: &[u8]) -> PyResult<Py<PyBytes>> {
        let ct = py.detach(|| -> PyResult<_> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("stream sealer lock poisoned"))?;
            let Some(sealer) = guard.as_mut() else {
                return Err(QuantAegisError::new_err(
                    "stream sealer is already finished or closed",
                ));
            };
            match sealer.push(plaintext) {
                Ok(bytes) => Ok(bytes),
                Err(e) => {
                    *guard = None;
                    Err(map_qa_err(e))
                }
            }
        })?;
        Ok(copy_to_py_bytes(py, &ct)?.unbind())
    }

    /// Emits the mandatory final authenticated record and wipes all internal secret state.
    fn finish(&self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        let ct = py.detach(|| -> PyResult<_> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("stream sealer lock poisoned"))?;
            let Some(sealer) = guard.take() else {
                return Err(QuantAegisError::new_err(
                    "stream sealer is already finished or closed",
                ));
            };
            sealer.finish().map_err(map_qa_err)
        })?;
        Ok(copy_to_py_bytes(py, &ct)?.unbind())
    }

    /// Immediately wipes and releases all internal secret state.
    fn close(&self) -> PyResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("stream sealer lock poisoned"))?;
        *guard = None;
        Ok(())
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type = None, _exc_val = None, _exc_tb = None))]
    fn __exit__(
        &self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close()?;
        Ok(false)
    }
}

/// Incremental QAEN v2 streaming opener (`push` -> `finish`) with context-manager hygiene.
///
/// Chunks returned by `push()` are authenticated individually but **provisional** until
/// `finish()` succeeds (proving that the `final = 1` record arrived with no trailing bytes).
#[pyclass(name = "EnvelopeStreamOpener")]
struct PyEnvelopeStreamOpener {
    inner: Mutex<Option<EnvelopeStreamOpener>>,
    header: quantaegis_sdk::EnvelopeHeader,
}

#[pymethods]
impl PyEnvelopeStreamOpener {
    /// Initializes a QAEN v2 streaming opener from `secret_key` and the exact `H || C[32]` prefix.
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        secret_key,
        prefix,
        *,
        aad = None,
        policy = "cryptrec_category3_plus",
        allowed_aead = None,
        require_kid = false,
        max_total_plaintext_len = 4_294_967_296,
        max_aad_len = 1_048_576,
    ))]
    fn new(
        py: Python<'_>,
        secret_key: &[u8],
        prefix: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
        allowed_aead: Option<&str>,
        require_kid: bool,
        max_total_plaintext_len: u64,
        max_aad_len: usize,
    ) -> PyResult<Self> {
        let pol = parse_policy(policy)?;
        let opts = build_stream_options(
            allowed_aead,
            require_kid,
            max_total_plaintext_len,
            max_aad_len,
        )?;
        let aad = aad.unwrap_or(&[]);
        let opener = py.detach(|| -> PyResult<_> {
            let hdr = Envelope::inspect_stream_header(prefix).map_err(map_decryption_err)?;
            pol.validate_kem(hdr.kem()).map_err(map_qa_err)?;
            let sk = AgileSecretKey::from_wire_bytes(pol, secret_key).map_err(map_key_err)?;
            EnvelopeStreamOpener::new(pol, &sk, opts, prefix, aad).map_err(map_decryption_err)
        })?;
        let header = opener.header();
        Ok(Self {
            inner: Mutex::new(Some(opener)),
            header,
        })
    }

    /// Initializes a QAEN v2 streaming opener from an indexed `KemKeyring` and `H || C[32]` prefix.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        keyring,
        prefix,
        *,
        aad = None,
        policy = "cryptrec_category3_plus",
        allowed_aead = None,
        require_kid = false,
        max_total_plaintext_len = 4_294_967_296,
        max_aad_len = 1_048_576,
    ))]
    fn from_keyring(
        py: Python<'_>,
        keyring: &PyKemKeyring,
        prefix: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
        allowed_aead: Option<&str>,
        require_kid: bool,
        max_total_plaintext_len: u64,
        max_aad_len: usize,
    ) -> PyResult<Self> {
        let pol = parse_policy(policy)?;
        let opts = build_stream_options(
            allowed_aead,
            require_kid,
            max_total_plaintext_len,
            max_aad_len,
        )?;
        let aad = aad.unwrap_or(&[]);
        let opener = py.detach(|| -> PyResult<_> {
            let ring = keyring
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            ring.open_stream(pol, opts, prefix, aad)
                .map_err(map_decryption_err)
        })?;
        let header = opener.header();
        Ok(Self {
            inner: Mutex::new(Some(opener)),
            header,
        })
    }

    /// Returns the exact byte length of the `H || C[32]` prefix once 11 bytes are available.
    #[staticmethod]
    fn prefix_len(buf: &[u8]) -> PyResult<Option<usize>> {
        Envelope::stream_prefix_len(buf).map_err(map_decryption_err)
    }

    /// Inspects unauthenticated metadata from a QAEN v2 streaming header (`H` or `H || C || ...`).
    #[staticmethod]
    #[allow(clippy::type_complexity)]
    fn inspect_header(
        py: Python<'_>,
        buf: &[u8],
    ) -> PyResult<(
        u8,
        &'static str,
        &'static str,
        usize,
        u8,
        Option<Py<PyBytes>>,
    )> {
        let hdr = Envelope::inspect_stream_header(buf).map_err(map_decryption_err)?;
        envelope_header_to_py(py, hdr)
    }

    /// Stream header metadata `(version, kem_name, aead_name, kem_ct_len, flags, kid_or_none)`.
    #[getter]
    #[allow(clippy::type_complexity)]
    fn header(
        &self,
        py: Python<'_>,
    ) -> PyResult<(
        u8,
        &'static str,
        &'static str,
        usize,
        u8,
        Option<Py<PyBytes>>,
    )> {
        envelope_header_to_py(py, self.header)
    }

    /// `True` once the authenticated final record has been received.
    #[getter]
    fn is_finished(&self) -> PyResult<bool> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("stream opener lock poisoned"))?;
        Ok(guard
            .as_ref()
            .is_some_and(EnvelopeStreamOpener::is_finished))
    }

    /// Total authenticated plaintext bytes emitted so far (0 once closed/finished).
    #[getter]
    fn total_plaintext_len(&self) -> PyResult<u64> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("stream opener lock poisoned"))?;
        Ok(guard
            .as_ref()
            .map_or(0, EnvelopeStreamOpener::total_plaintext_len))
    }

    /// Feeds ciphertext record bytes and returns zero or more provisional authenticated plaintext bytes.
    fn push(&self, py: Python<'_>, ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
        let pt = py.detach(|| -> PyResult<_> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("stream opener lock poisoned"))?;
            let Some(opener) = guard.as_mut() else {
                return Err(DecryptionError::new_err(
                    "stream opener is already finished or closed",
                ));
            };
            match opener.push(ciphertext) {
                Ok(bytes) => Ok(SecretVec(bytes)),
                Err(e) => {
                    *guard = None;
                    Err(map_decryption_err(e))
                }
            }
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }

    /// Verifies that the authenticated `final = 1` record arrived with zero trailing bytes, wipes
    /// all state, and returns `(version, kem_name, aead_name, key_index, attempts, has_kid, total_plaintext_len, record_count)`.
    #[allow(clippy::type_complexity)]
    fn finish(
        &self,
        py: Python<'_>,
    ) -> PyResult<(u8, &'static str, &'static str, usize, usize, bool, u64, u64)> {
        let meta = py.detach(|| -> PyResult<_> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("stream opener lock poisoned"))?;
            let Some(opener) = guard.take() else {
                return Err(DecryptionError::new_err(
                    "stream opener is already finished or closed",
                ));
            };
            opener.finish().map_err(map_decryption_err)
        })?;
        Ok((
            meta.header().version(),
            meta.header().kem().name(),
            meta.header().aead().name(),
            meta.key_index(),
            meta.attempts(),
            meta.header().has_kid(),
            meta.total_plaintext_len(),
            meta.record_count(),
        ))
    }

    /// Immediately wipes and releases all internal secret state.
    fn close(&self) -> PyResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("stream opener lock poisoned"))?;
        *guard = None;
        Ok(())
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type = None, _exc_val = None, _exc_tb = None))]
    fn __exit__(
        &self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close()?;
        Ok(false)
    }
}

fn parse_kid_mode(kid_mode: &str, kid: Option<&[u8]>) -> PyResult<KidMode> {
    match kid_mode.to_ascii_lowercase().as_str() {
        "omit" => {
            if kid.is_some() {
                return Err(QuantAegisError::new_err(
                    "explicit `kid` bytes may only be provided when kid_mode='explicit'",
                ));
            }
            Ok(KidMode::Omit)
        }
        "derived" => {
            if kid.is_some() {
                return Err(QuantAegisError::new_err(
                    "explicit `kid` bytes may only be provided when kid_mode='explicit'",
                ));
            }
            Ok(KidMode::Derived)
        }
        "explicit" => {
            let raw = kid.ok_or_else(|| {
                QuantAegisError::new_err("kid_mode='explicit' requires a 16-byte `kid`")
            })?;
            let id: KeyId = raw.try_into().map_err(|_| {
                QuantAegisError::new_err(format!(
                    "invalid kid length: expected {KEY_ID_LEN}, got {}",
                    raw.len()
                ))
            })?;
            Ok(KidMode::Explicit(id))
        }
        other => Err(QuantAegisError::new_err(format!(
            "unknown kid_mode '{other}' (expected 'omit', 'derived', or 'explicit')"
        ))),
    }
}

fn build_envelope_options(
    allow_v1: bool,
    allow_v2: bool,
    allowed_aead: Option<&str>,
    require_kid: bool,
    max_plaintext_len: usize,
    max_aad_len: usize,
) -> PyResult<EnvelopeOptions> {
    let aead_opt = match allowed_aead {
        Some(name) => Some(parse_aead_alg(name)?),
        None => None,
    };
    Ok(EnvelopeOptions::new()
        .with_allow_v1(allow_v1)
        .with_allow_v2(allow_v2)
        .with_allowed_aead(aead_opt)
        .with_require_kid(require_kid)
        .with_max_plaintext_len(max_plaintext_len)
        .with_max_aad_len(max_aad_len))
}

fn parse_hpke_suite(suite: &str) -> PyResult<HpkeSuite> {
    match suite.to_ascii_lowercase().as_str() {
        "ml-kem-768/hkdf-sha256/aes-256-gcm"
        | "mlkem768/hkdf-sha256/aes-256-gcm"
        | "ml-kem-768" => Ok(HpkeSuite::ML_KEM_768_HKDF_SHA256_AES_256_GCM),
        "mlkem768-x25519/hkdf-sha256/aes-256-gcm"
        | "x-wing/hkdf-sha256/aes-256-gcm"
        | "mlkem768-x25519"
        | "x-wing" => Ok(HpkeSuite::MLKEM768_X25519_HKDF_SHA256_AES_256_GCM),
        other => Err(UnsupportedAlgorithmError::new_err(format!(
            "unsupported HPKE suite '{other}'"
        ))),
    }
}

fn parse_hpke_public_key(
    pol: SecurityPolicy,
    suite: HpkeSuite,
    bytes: &[u8],
) -> PyResult<AgilePublicKey> {
    let kem = suite.kem().kem_algorithm();
    if bytes.starts_with(b"QAPK") && bytes.len() == 7 + kem.encapsulation_key_len() {
        AgilePublicKey::from_wire_bytes(pol, bytes).map_err(map_key_err)
    } else {
        AgilePublicKey::from_raw(pol, kem, bytes).map_err(map_key_err)
    }
}

fn parse_hpke_secret_key(
    pol: SecurityPolicy,
    suite: HpkeSuite,
    bytes: &[u8],
) -> PyResult<AgileSecretKey> {
    let kem = suite.kem().kem_algorithm();
    if bytes.starts_with(b"QASK") && bytes.len() == 7 + kem.decapsulation_key_len() {
        AgileSecretKey::from_wire_bytes(pol, bytes).map_err(map_key_err)
    } else {
        AgileSecretKey::from_raw(pol, kem, bytes).map_err(map_key_err)
    }
}

/// Experimental one-shot IETF HPKE Base (`RFC 9180` + `draft-ietf-hpke-pq-05`).
#[pyclass(name = "HpkeBase", frozen)]
struct PyHpkeBase;

#[pymethods]
impl PyHpkeBase {
    /// Post-quantum suite: `ML-KEM-768` (`0x0041`) / `HKDF-SHA256` (`0x0001`) / `AES-256-GCM` (`0x0002`).
    #[classattr]
    const SUITE_ML_KEM_768: &'static str = "ML-KEM-768/HKDF-SHA256/AES-256-GCM";

    /// Hybrid suite: `MLKEM768-X25519` (`0x647A`) / `HKDF-SHA256` (`0x0001`) / `AES-256-GCM` (`0x0002`).
    #[classattr]
    const SUITE_MLKEM768_X25519: &'static str = "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM";

    /// Single-shot HPKE Base seal returning `(enc, ct_tag)`.
    ///
    /// Accepts either raw KEM public key bytes or `QAPK` wire bytes.
    #[staticmethod]
    #[pyo3(signature = (
        public_key,
        plaintext,
        *,
        suite = "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM",
        info = None,
        aad = None,
        policy = "cryptrec_category3_plus",
    ))]
    fn seal(
        py: Python<'_>,
        public_key: &[u8],
        plaintext: &[u8],
        suite: &str,
        info: Option<&[u8]>,
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let pol = parse_policy(policy)?;
        let suite = parse_hpke_suite(suite)?;
        let info = info.unwrap_or(&[]);
        let aad = aad.unwrap_or(&[]);
        let (enc, ct_tag) = py.detach(|| -> PyResult<_> {
            pol.validate_kem(suite.kem().kem_algorithm())
                .map_err(map_qa_err)?;
            let pk = parse_hpke_public_key(pol, suite, public_key)?;
            HpkeBase::seal(pol, suite, &pk, info, aad, plaintext).map_err(map_qa_err)
        })?;
        Ok((
            copy_to_py_bytes(py, &enc)?.unbind(),
            copy_to_py_bytes(py, &ct_tag)?.unbind(),
        ))
    }

    /// Single-shot HPKE Base open taking separate `(enc, ct_tag)`.
    ///
    /// Accepts either raw KEM secret key bytes or `QASK` wire bytes.
    #[staticmethod]
    #[pyo3(signature = (
        secret_key,
        enc,
        ct_tag,
        *,
        suite = "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM",
        info = None,
        aad = None,
        policy = "cryptrec_category3_plus",
    ))]
    #[allow(clippy::too_many_arguments)]
    fn open(
        py: Python<'_>,
        secret_key: &[u8],
        enc: &[u8],
        ct_tag: &[u8],
        suite: &str,
        info: Option<&[u8]>,
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let suite = parse_hpke_suite(suite)?;
        let info = info.unwrap_or(&[]);
        let aad = aad.unwrap_or(&[]);
        let pt = py.detach(|| -> PyResult<_> {
            pol.validate_kem(suite.kem().kem_algorithm())
                .map_err(map_qa_err)?;
            let sk = parse_hpke_secret_key(pol, suite, secret_key)?;
            HpkeBase::open(pol, suite, &sk, enc, info, aad, ct_tag)
                .map(SecretVec)
                .map_err(map_decryption_err)
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }

    /// Single-shot HPKE Base seal returning concatenated `enc || ct_tag`.
    #[staticmethod]
    #[pyo3(signature = (
        public_key,
        plaintext,
        *,
        suite = "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM",
        info = None,
        aad = None,
        policy = "cryptrec_category3_plus",
    ))]
    fn seal_concat(
        py: Python<'_>,
        public_key: &[u8],
        plaintext: &[u8],
        suite: &str,
        info: Option<&[u8]>,
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let suite = parse_hpke_suite(suite)?;
        let info = info.unwrap_or(&[]);
        let aad = aad.unwrap_or(&[]);
        let combined = py.detach(|| -> PyResult<_> {
            pol.validate_kem(suite.kem().kem_algorithm())
                .map_err(map_qa_err)?;
            let pk = parse_hpke_public_key(pol, suite, public_key)?;
            HpkeBase::seal_concat(pol, suite, &pk, info, aad, plaintext).map_err(map_qa_err)
        })?;
        Ok(copy_to_py_bytes(py, &combined)?.unbind())
    }

    /// Single-shot HPKE Base open taking concatenated `enc || ct_tag`.
    #[staticmethod]
    #[pyo3(signature = (
        secret_key,
        combined,
        *,
        suite = "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM",
        info = None,
        aad = None,
        policy = "cryptrec_category3_plus",
    ))]
    fn open_concat(
        py: Python<'_>,
        secret_key: &[u8],
        combined: &[u8],
        suite: &str,
        info: Option<&[u8]>,
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let suite = parse_hpke_suite(suite)?;
        let info = info.unwrap_or(&[]);
        let aad = aad.unwrap_or(&[]);
        let pt = py.detach(|| -> PyResult<_> {
            pol.validate_kem(suite.kem().kem_algorithm())
                .map_err(map_qa_err)?;
            let sk = parse_hpke_secret_key(pol, suite, secret_key)?;
            HpkeBase::open_concat(pol, suite, &sk, combined, info, aad)
                .map(SecretVec)
                .map_err(map_decryption_err)
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }
}

fn parse_cms_content_aead(name: &str) -> PyResult<CmsContentAead> {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aes_128_gcm" | "aes128-gcm" => Ok(CmsContentAead::Aes128Gcm),
        "aes-256-gcm" | "aes_256_gcm" | "aes256-gcm" => Ok(CmsContentAead::Aes256Gcm),
        other => Err(UnsupportedAlgorithmError::new_err(format!(
            "unsupported CMS content AEAD '{other}' (expected 'aes-128-gcm' or 'aes-256-gcm')"
        ))),
    }
}

fn parse_cms_wrap(name: &str) -> PyResult<CmsKeyWrap> {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-kw" | "aes128-wrap" | "aes_128_kw" => Ok(CmsKeyWrap::Aes128Wrap),
        "aes-256-kw" | "aes256-wrap" | "aes_256_kw" => Ok(CmsKeyWrap::Aes256Wrap),
        other => Err(UnsupportedAlgorithmError::new_err(format!(
            "unsupported CMS key wrap '{other}' (expected 'aes-128-kw' or 'aes-256-kw')"
        ))),
    }
}

fn parse_cms_public_key(pol: SecurityPolicy, bytes: &[u8]) -> PyResult<AgilePublicKey> {
    if bytes.starts_with(b"QAPK") {
        AgilePublicKey::from_wire_bytes(pol, bytes).map_err(map_key_err)
    } else {
        rfc9935::decode_spki_der(pol, bytes).map_err(map_key_err)
    }
}

fn parse_cms_secret_key(pol: SecurityPolicy, bytes: &[u8]) -> PyResult<AgileSecretKey> {
    if bytes.starts_with(b"QASK") {
        AgileSecretKey::from_wire_bytes(pol, bytes).map_err(map_key_err)
    } else {
        rfc9935::decode_pkcs8_der(pol, bytes).map_err(map_key_err)
    }
}

type PyCmsRecipientInput = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// Standards-track **CMS `AuthEnvelopedData` + `KEMRecipientInfo`** adapter for ML-KEM
/// (`RFC 9629`, `RFC 9936`, `RFC 5083`, `RFC 5084`, `RFC 3394`).
#[pyclass(name = "CmsAuthEnvelopedData", frozen)]
struct PyCmsAuthEnvelopedData;

#[pymethods]
impl PyCmsAuthEnvelopedData {
    /// Encrypts `plaintext` into DER-encoded CMS `AuthEnvelopedData` for one or more recipients.
    ///
    /// Each entry in `recipients` is `(public_key, ski, ukm_or_none)`, where `public_key` is
    /// either `QAPK` wire bytes or an RFC 9935 SPKI DER public key for ML-KEM-512/768/1024.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        recipients,
        plaintext,
        *,
        content_aead = "aes-256-gcm",
        policy = "cryptrec_category3_plus",
        wrap = None,
        auth_attrs_der = None,
        max_plaintext_len = 16_777_216,
        max_recipients = 64,
    ))]
    fn encrypt(
        py: Python<'_>,
        recipients: Vec<PyCmsRecipientInput>,
        plaintext: &[u8],
        content_aead: &str,
        policy: &str,
        wrap: Option<&str>,
        auth_attrs_der: Option<Vec<u8>>,
        max_plaintext_len: usize,
        max_recipients: usize,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let aead = parse_cms_content_aead(content_aead)?;
        let wrap_opt = match wrap {
            Some(w) => Some(parse_cms_wrap(w)?),
            None => None,
        };
        let mut opts = CmsOptions::new()
            .with_max_plaintext_len(max_plaintext_len)
            .with_max_recipients(max_recipients);
        if let Some(aa) = auth_attrs_der {
            opts = opts.with_auth_attrs_body_der(aa);
        }
        let der = py.detach(|| -> PyResult<Vec<u8>> {
            let mut parsed_pks = Vec::with_capacity(recipients.len());
            for (pk_bytes, _, _) in &recipients {
                parsed_pks.push(parse_cms_public_key(pol, pk_bytes)?);
            }
            let mut cms_recips = Vec::with_capacity(recipients.len());
            for ((_, ski, ukm), pk) in recipients.iter().zip(parsed_pks.iter()) {
                let mut r = CmsRecipient::with_ski(ski.clone(), pk);
                if let Some(u) = ukm.as_deref() {
                    r = r.with_ukm(u);
                }
                if let Some(w) = wrap_opt {
                    r = r.with_wrap(w);
                }
                cms_recips.push(r);
            }
            CmsAuthEnvelopedData::encrypt(pol, aead, &cms_recips, plaintext, &opts)
                .map_err(map_qa_err)
        })?;
        Ok(copy_to_py_bytes(py, &der)?.unbind())
    }

    /// Encrypts `plaintext` into a PEM-encoded `-----BEGIN CMS-----` message.
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        recipients,
        plaintext,
        *,
        content_aead = "aes-256-gcm",
        policy = "cryptrec_category3_plus",
        wrap = None,
        auth_attrs_der = None,
        max_plaintext_len = 16_777_216,
        max_recipients = 64,
    ))]
    fn encrypt_pem(
        py: Python<'_>,
        recipients: Vec<PyCmsRecipientInput>,
        plaintext: &[u8],
        content_aead: &str,
        policy: &str,
        wrap: Option<&str>,
        auth_attrs_der: Option<Vec<u8>>,
        max_plaintext_len: usize,
        max_recipients: usize,
    ) -> PyResult<String> {
        let der = Self::encrypt(
            py,
            recipients,
            plaintext,
            content_aead,
            policy,
            wrap,
            auth_attrs_der,
            max_plaintext_len,
            max_recipients,
        )?;
        CmsAuthEnvelopedData::encode_pem(der.as_bytes(py)).map_err(map_serialization_err)
    }

    /// Encodes CMS DER bytes into a `-----BEGIN CMS-----` PEM block.
    #[staticmethod]
    fn encode_pem(der: &[u8]) -> PyResult<String> {
        CmsAuthEnvelopedData::encode_pem(der).map_err(map_serialization_err)
    }

    /// Decodes a `-----BEGIN CMS-----` PEM block into CMS DER bytes.
    #[staticmethod]
    fn decode_pem(py: Python<'_>, pem: &str) -> PyResult<Py<PyBytes>> {
        let der = CmsAuthEnvelopedData::decode_pem(pem).map_err(map_decryption_err)?;
        Ok(copy_to_py_bytes(py, &der)?.unbind())
    }

    /// Inspects unauthenticated metadata from DER-encoded CMS `AuthEnvelopedData`:
    /// `(content_aead, has_auth_attrs, total_recipient_infos, [(rid_kind, kem, wrap, rid_bytes, has_ukm), ...])`.
    #[staticmethod]
    #[allow(clippy::type_complexity)]
    fn inspect(
        py: Python<'_>,
        der: &[u8],
    ) -> PyResult<(
        &'static str,
        bool,
        usize,
        Vec<(&'static str, &'static str, &'static str, Py<PyBytes>, bool)>,
    )> {
        let info = CmsAuthEnvelopedData::inspect(der).map_err(map_decryption_err)?;
        let mut recips = Vec::with_capacity(info.kem_recipients().len());
        for r in info.kem_recipients() {
            let (kind, raw_id) = match r.rid() {
                CmsRecipientId::SubjectKeyIdentifier(ski) => ("ski", ski.as_slice()),
                CmsRecipientId::IssuerAndSerialNumber { serial_number, .. } => {
                    ("issuer_and_serial", serial_number.as_slice())
                }
            };
            recips.push((
                kind,
                r.kem().name(),
                r.wrap().name(),
                copy_to_py_bytes(py, raw_id)?.unbind(),
                r.has_ukm(),
            ));
        }
        Ok((
            info.content_aead().name(),
            info.has_auth_attrs(),
            info.total_recipient_infos(),
            recips,
        ))
    }

    /// Inspects unauthenticated metadata from a PEM-encoded `-----BEGIN CMS-----` message.
    #[staticmethod]
    #[allow(clippy::type_complexity)]
    fn inspect_pem(
        py: Python<'_>,
        pem: &str,
    ) -> PyResult<(
        &'static str,
        bool,
        usize,
        Vec<(&'static str, &'static str, &'static str, Py<PyBytes>, bool)>,
    )> {
        let der = CmsAuthEnvelopedData::decode_pem(pem).map_err(map_decryption_err)?;
        Self::inspect(py, &der)
    }

    /// Decrypts DER-encoded CMS `AuthEnvelopedData` with `secret_key` (`QASK` or RFC 9935 PKCS#8 DER),
    /// returning `(plaintext, content_aead, kem, wrap, recipient_index, has_ukm, has_auth_attrs)`.
    #[staticmethod]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    #[pyo3(signature = (
        secret_key,
        der,
        *,
        expected_ski = None,
        policy = "cryptrec_category3_plus",
        max_plaintext_len = 16_777_216,
        max_recipients = 64,
    ))]
    fn decrypt(
        py: Python<'_>,
        secret_key: &[u8],
        der: &[u8],
        expected_ski: Option<&[u8]>,
        policy: &str,
        max_plaintext_len: usize,
        max_recipients: usize,
    ) -> PyResult<(
        Py<PyBytes>,
        &'static str,
        &'static str,
        &'static str,
        usize,
        bool,
        bool,
    )> {
        let pol = parse_policy(policy)?;
        let opts = CmsOptions::new()
            .with_max_plaintext_len(max_plaintext_len)
            .with_max_recipients(max_recipients);
        let expected_rid = expected_ski.map(|s| CmsRecipientId::SubjectKeyIdentifier(s.to_vec()));
        let (pt, meta) = py.detach(|| -> PyResult<_> {
            let sk = parse_cms_secret_key(pol, secret_key)?;
            let (pt, meta) =
                CmsAuthEnvelopedData::decrypt(pol, &sk, expected_rid.as_ref(), der, &opts)
                    .map_err(map_decryption_err)?;
            Ok((SecretVec(pt), meta))
        })?;
        Ok((
            copy_to_py_bytes(py, &pt)?.unbind(),
            meta.content_aead().name(),
            meta.kem().name(),
            meta.wrap().name(),
            meta.recipient_index(),
            meta.has_ukm(),
            meta.has_auth_attrs(),
        ))
    }

    /// Decrypts a PEM-encoded `-----BEGIN CMS-----` message with `secret_key` (`QASK` or RFC 9935 PKCS#8 DER).
    #[staticmethod]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    #[pyo3(signature = (
        secret_key,
        pem,
        *,
        expected_ski = None,
        policy = "cryptrec_category3_plus",
        max_plaintext_len = 16_777_216,
        max_recipients = 64,
    ))]
    fn decrypt_pem(
        py: Python<'_>,
        secret_key: &[u8],
        pem: &str,
        expected_ski: Option<&[u8]>,
        policy: &str,
        max_plaintext_len: usize,
        max_recipients: usize,
    ) -> PyResult<(
        Py<PyBytes>,
        &'static str,
        &'static str,
        &'static str,
        usize,
        bool,
        bool,
    )> {
        let der = CmsAuthEnvelopedData::decode_pem(pem).map_err(map_decryption_err)?;
        Self::decrypt(
            py,
            secret_key,
            &der,
            expected_ski,
            policy,
            max_plaintext_len,
            max_recipients,
        )
    }
}

/// Self-describing crypto-agile KEM key management & encapsulation/decapsulation.
#[pyclass(name = "AgileKem", frozen)]
struct PyAgileKem;

#[pymethods]
impl PyAgileKem {
    /// Generates a self-describing `(public_wire, secret_wire)` agile KEM keypair.
    ///
    /// When `algorithm` is omitted (`None`), uses the policy's default KEM (`SecurityPolicy::default_kem`).
    #[staticmethod]
    #[pyo3(signature = (algorithm = None, policy = "cryptrec_category3_plus"))]
    fn generate_keypair(
        py: Python<'_>,
        algorithm: Option<&str>,
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let pol = parse_policy(policy)?;
        let alg = match algorithm {
            Some(name) => parse_kem_alg(name)?,
            None => pol.default_kem(),
        };
        generate_kem_keys(py, pol, alg)
    }

    /// Encapsulates `(ciphertext, shared_secret)` to a self-describing agile public key.
    #[staticmethod]
    #[pyo3(signature = (public_key, *, policy = "cryptrec_category3_plus"))]
    fn encaps(
        py: Python<'_>,
        public_key: &[u8],
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let pol = parse_policy(policy)?;
        let (ct, ss) = py.detach(|| -> PyResult<_> {
            let pk = AgilePublicKey::from_wire_bytes(pol, public_key).map_err(map_key_err)?;
            pk.encaps(pol).map_err(map_qa_err)
        })?;
        Ok((
            PyBytes::new(py, &ct).unbind(),
            PyBytes::new(py, ss.expose_secret()).unbind(),
        ))
    }

    /// Decapsulates `ciphertext` using a self-describing agile secret key.
    #[staticmethod]
    #[pyo3(signature = (secret_key, ciphertext, *, policy = "cryptrec_category3_plus"))]
    fn decaps(
        py: Python<'_>,
        secret_key: &[u8],
        ciphertext: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let ss = py.detach(|| -> PyResult<_> {
            let sk = AgileSecretKey::from_wire_bytes(pol, secret_key).map_err(map_key_err)?;
            // The key is already parsed, so a length error here refers to `ciphertext`.
            sk.decaps(pol, ciphertext).map_err(map_ciphertext_err)
        })?;
        Ok(PyBytes::new(py, ss.expose_secret()).unbind())
    }

    /// Inspects and returns the algorithm name declared by an agile public key.
    #[staticmethod]
    #[pyo3(signature = (public_key, *, policy = "permissive"))]
    fn inspect_public_key(public_key: &[u8], policy: &str) -> PyResult<&'static str> {
        let pol = parse_policy(policy)?;
        let (alg, _) = AgilePublicKey::parse_wire_bytes(pol, public_key).map_err(map_key_err)?;
        Ok(alg.name())
    }

    /// Wraps raw KEM encapsulation key bytes into a self-describing agile public key wire frame.
    #[staticmethod]
    #[pyo3(signature = (algorithm, raw_ek, *, policy = "cryptrec_category3_plus"))]
    fn public_from_raw(
        py: Python<'_>,
        algorithm: &str,
        raw_ek: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let alg = parse_kem_alg(algorithm)?;
        let pol = parse_policy(policy)?;
        let header = AgilePublicKey::checked_wire_header(pol, alg, raw_ek).map_err(map_key_err)?;
        copy_wire_to_py(py, &header, raw_ek)
    }

    /// Wraps raw KEM decapsulation key bytes into a self-describing agile secret key wire frame.
    #[staticmethod]
    #[pyo3(signature = (algorithm, raw_dk, *, policy = "cryptrec_category3_plus"))]
    fn secret_from_raw(
        py: Python<'_>,
        algorithm: &str,
        raw_dk: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let alg = parse_kem_alg(algorithm)?;
        let pol = parse_policy(policy)?;
        let header = AgileSecretKey::checked_wire_header(pol, alg, raw_dk).map_err(map_key_err)?;
        copy_wire_to_py(py, &header, raw_dk)
    }

    /// Returns the raw encapsulation key from a validated agile public key.
    #[staticmethod]
    #[pyo3(signature = (public_key, *, policy = "cryptrec_category3_plus"))]
    fn public_to_raw(py: Python<'_>, public_key: &[u8], policy: &str) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let (_, raw) = py
            .detach(|| AgilePublicKey::parse_wire_bytes(pol, public_key))
            .map_err(map_key_err)?;
        Ok(copy_to_py_bytes(py, raw)?.unbind())
    }

    /// Returns the raw decapsulation key from a validated agile secret key.
    #[staticmethod]
    #[pyo3(signature = (secret_key, *, policy = "cryptrec_category3_plus"))]
    fn secret_to_raw(py: Python<'_>, secret_key: &[u8], policy: &str) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let (_, raw) = py
            .detach(|| AgileSecretKey::parse_wire_bytes(pol, secret_key))
            .map_err(map_key_err)?;
        Ok(copy_to_py_bytes(py, raw)?.unbind())
    }
}

/// Self-describing crypto-agile digital signatures and cross-family keyring verification
/// across `ML-DSA`, `SLH-DSA`, and composite `MLDSA65-Ed25519-SHA512`.
#[pyclass(name = "AgileSignature", frozen)]
struct PyAgileSignature;

#[pymethods]
impl PyAgileSignature {
    /// Wraps a raw verifying key in a self-describing agile wire frame.
    #[staticmethod]
    #[pyo3(signature = (algorithm, raw_vk, *, policy = "cryptrec_category3_plus"))]
    fn verifying_from_raw(
        py: Python<'_>,
        algorithm: &str,
        raw_vk: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let alg = parse_sig_alg(algorithm)?;
        let pol = parse_policy(policy)?;
        let vk = py
            .detach(|| AgileVerifyingKey::from_raw(pol, alg, raw_vk))
            .map_err(map_key_err)?;
        copy_wire_to_py(py, &vk.wire_header(), vk.raw_bytes())
    }

    /// Returns the raw verifying key from a validated agile verifying key.
    #[staticmethod]
    #[pyo3(signature = (verifying_key, *, policy = "cryptrec_category3_plus"))]
    fn verifying_to_raw(
        py: Python<'_>,
        verifying_key: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let vk = py
            .detach(|| AgileVerifyingKey::from_wire_bytes(pol, verifying_key))
            .map_err(map_key_err)?;
        Ok(copy_to_py_bytes(py, vk.raw_bytes())?.unbind())
    }

    /// Wraps a raw signing key in a self-describing agile wire frame.
    #[staticmethod]
    #[pyo3(signature = (algorithm, raw_sk, *, policy = "cryptrec_category3_plus"))]
    fn signing_from_raw(
        py: Python<'_>,
        algorithm: &str,
        raw_sk: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let alg = parse_sig_alg(algorithm)?;
        let pol = parse_policy(policy)?;
        let sk = py
            .detach(|| AgileSigningKey::from_raw(pol, alg, raw_sk))
            .map_err(map_key_err)?;
        copy_wire_to_py(py, &sk.wire_header(), sk.expose_raw_bytes())
    }

    /// Returns the raw signing key from a validated agile signing key.
    #[staticmethod]
    #[pyo3(signature = (signing_key, *, policy = "cryptrec_category3_plus"))]
    fn signing_to_raw(py: Python<'_>, signing_key: &[u8], policy: &str) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let sk = py
            .detach(|| AgileSigningKey::from_wire_bytes(pol, signing_key))
            .map_err(map_key_err)?;
        Ok(copy_to_py_bytes(py, sk.expose_raw_bytes())?.unbind())
    }

    /// Wraps a correctly sized raw signature in a self-describing agile wire frame.
    #[staticmethod]
    #[pyo3(signature = (algorithm, raw_sig, *, policy = "cryptrec_category3_plus"))]
    fn signature_from_raw(
        py: Python<'_>,
        algorithm: &str,
        raw_sig: &[u8],
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let alg = parse_sig_alg(algorithm)?;
        let pol = parse_policy(policy)?;
        pol.validate_signature(alg).map_err(map_qa_err)?;
        let sig = AgileSignatureRef::from_raw(alg, raw_sig).map_err(map_signature_err)?;
        copy_wire_to_py(py, &sig.wire_header(), sig.raw_bytes())
    }

    /// Returns the raw signature from a well-formed agile signature frame.
    #[staticmethod]
    #[pyo3(signature = (signature, *, policy = "cryptrec_category3_plus"))]
    fn signature_to_raw(py: Python<'_>, signature: &[u8], policy: &str) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let sig = AgileSignatureRef::from_wire_bytes(signature).map_err(map_signature_err)?;
        pol.validate_signature(sig.algorithm())
            .map_err(map_qa_err)?;
        Ok(copy_to_py_bytes(py, sig.raw_bytes())?.unbind())
    }

    /// Generates a self-describing `(verifying_key_wire, signing_key_wire)` agile signing keypair.
    ///
    /// When `algorithm` is omitted (`None`), selects the policy's default signature scheme
    /// (`MLDSA65-Ed25519-SHA512` for `hybrid_required`, `ML-DSA-65` otherwise).
    #[staticmethod]
    #[pyo3(signature = (algorithm = None, policy = "cryptrec_category3_plus"))]
    fn generate_keypair(
        py: Python<'_>,
        algorithm: Option<&str>,
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let pol = parse_policy(policy)?;
        let alg = match algorithm {
            Some(name) => parse_sig_alg(name)?,
            None => pol.default_signature(),
        };
        let kp = py
            .detach(|| AgileSigningKeyPair::generate(pol, alg))
            .map_err(map_qa_err)?;
        Ok((
            copy_wire_to_py(py, &kp.verifying.wire_header(), kp.verifying.raw_bytes())?,
            copy_wire_to_py(py, &kp.signing.wire_header(), kp.signing.expose_raw_bytes())?,
        ))
    }

    /// Signs `msg` with optional `ctx` using a self-describing agile signing key (hedged mode).
    #[staticmethod]
    #[pyo3(signature = (signing_key, msg, *, ctx = None, policy = "cryptrec_category3_plus"))]
    fn sign(
        py: Python<'_>,
        signing_key: &[u8],
        msg: &[u8],
        ctx: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let ctx = ctx.unwrap_or(&[]);
        let sig = py.detach(|| {
            let sk = AgileSigningKey::from_wire_bytes(pol, signing_key).map_err(map_key_err)?;
            sk.sign(pol, msg, ctx).map_err(map_qa_err)
        })?;
        let view = AgileSignatureRef::from(&sig);
        copy_wire_to_py(py, &view.wire_header(), view.raw_bytes())
    }

    /// Signs `msg` with optional `ctx` using a self-describing agile signing key (deterministic mode).
    #[staticmethod]
    #[pyo3(signature = (signing_key, msg, *, ctx = None, policy = "cryptrec_category3_plus"))]
    fn sign_deterministic(
        py: Python<'_>,
        signing_key: &[u8],
        msg: &[u8],
        ctx: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let ctx = ctx.unwrap_or(&[]);
        let sig = py.detach(|| {
            let sk = AgileSigningKey::from_wire_bytes(pol, signing_key).map_err(map_key_err)?;
            sk.sign_deterministic(pol, msg, ctx).map_err(map_qa_err)
        })?;
        let view = AgileSignatureRef::from(&sig);
        copy_wire_to_py(py, &view.wire_header(), view.raw_bytes())
    }

    /// Verifies a self-describing agile signature against a single agile verifying key.
    ///
    /// Validation order matches `verify_with_keyring` and Rust `AgileVerifyingKey::verify`:
    /// the signature's algorithm is checked against `policy` before parsing `verifying_key`.
    #[staticmethod]
    #[pyo3(signature = (verifying_key, msg, signature, *, ctx = None, policy = "cryptrec_category3_plus"))]
    fn verify(
        py: Python<'_>,
        verifying_key: &[u8],
        msg: &[u8],
        signature: &[u8],
        ctx: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<()> {
        let pol = parse_policy(policy)?;
        let ctx = ctx.unwrap_or(&[]);
        py.detach(|| -> PyResult<()> {
            let sig = AgileSignatureRef::from_wire_bytes(signature).map_err(map_signature_err)?;
            pol.validate_signature(sig.algorithm())
                .map_err(map_qa_err)?;
            let vk = AgileVerifyingKey::from_wire_bytes(pol, verifying_key).map_err(map_key_err)?;
            vk.verify_ref(pol, msg, ctx, sig).map_err(map_qa_err)
        })
    }

    /// Verifies an agile signature across a keyring of trusted verifying keys (supports
    /// zero-downtime migration across ML-DSA, SLH-DSA, and composite MLDSA65-Ed25519).
    ///
    /// The signature's algorithm is checked against `policy` first; only keys declaring that
    /// algorithm are then parsed and tried, so legacy keys of other (possibly policy-forbidden)
    /// algorithms may stay in the ring during a migration.
    ///
    /// Every key's wire frame (11-byte header and declared length) must be well-formed
    /// (`InvalidKeyError` otherwise); when `ignore_unknown_algorithms=True`, structurally valid
    /// `QAVK` v1 frames carrying an unknown algorithm wire ID are skipped instead of raising
    /// `UnsupportedAlgorithmError`. For indexed multi-algorithm storage and configurable attempt
    /// budgets, use `SignatureKeyring`.
    ///
    /// Returns the matched signature algorithm name on success; raises `VerificationError`
    /// or `PolicyViolationError` otherwise, and `QuantAegisError` if `ctx` exceeds 255 bytes.
    #[staticmethod]
    #[pyo3(signature = (verifying_keys, msg, signature, *, ctx = None, policy = "cryptrec_category3_plus", ignore_unknown_algorithms = false))]
    fn verify_with_keyring(
        py: Python<'_>,
        verifying_keys: Vec<Vec<u8>>,
        msg: &[u8],
        signature: &[u8],
        ctx: Option<&[u8]>,
        policy: &str,
        ignore_unknown_algorithms: bool,
    ) -> PyResult<&'static str> {
        let pol = parse_policy(policy)?;
        let ctx = ctx.unwrap_or(&[]);
        let matched = py.detach(|| -> PyResult<_> {
            let sig = AgileSignatureRef::from_wire_bytes(signature).map_err(map_signature_err)?;
            let sig_alg = sig.algorithm();
            pol.validate_signature(sig_alg).map_err(map_qa_err)?;
            let mut candidates = Vec::new();
            for raw in &verifying_keys {
                // Keys of other algorithms are skipped without being parsed or policy-checked.
                match AgileVerifyingKey::wire_algorithm(raw) {
                    Ok(alg) if alg == sig_alg => {
                        // Validate the entire ring in order, even beyond the SDK attempt limit.
                        let key =
                            AgileVerifyingKey::from_wire_bytes(pol, raw).map_err(map_key_err)?;
                        if candidates.len() < DEFAULT_MAX_KEYRING_ATTEMPTS {
                            candidates.push(key);
                        }
                    }
                    Ok(_) => {}
                    Err(Error::UnsupportedAlgorithm) if ignore_unknown_algorithms => {}
                    Err(err) => return Err(map_key_err(err)),
                }
            }
            let refs: Vec<&AgileVerifyingKey> = candidates.iter().collect();
            AgileVerifyingKey::verify_with_keyring_ref(pol, &refs, msg, ctx, sig)
                .map_err(map_qa_err)
        })?;
        Ok(matched.name())
    }

    /// Inspects and returns the algorithm name of an agile verifying key.
    #[staticmethod]
    #[pyo3(signature = (verifying_key, *, policy = "permissive"))]
    fn inspect_verifying_key(verifying_key: &[u8], policy: &str) -> PyResult<&'static str> {
        let pol = parse_policy(policy)?;
        let vk = AgileVerifyingKey::from_wire_bytes(pol, verifying_key).map_err(map_key_err)?;
        Ok(vk.algorithm().name())
    }

    /// Inspects and returns the algorithm name declared by an agile signature wire frame.
    #[staticmethod]
    fn inspect_signature(signature: &[u8]) -> PyResult<&'static str> {
        let alg = AgileSignature::wire_algorithm(signature).map_err(map_signature_err)?;
        Ok(alg.name())
    }
}

const _: () = assert!(DEFAULT_MAX_KEYRING_ATTEMPTS == 64);

/// Indexed, attempt-bounded keyring of agile KEM secret keys (zeroized on drop).
#[pyclass(name = "KemKeyring")]
struct PyKemKeyring {
    inner: Mutex<KemKeyring>,
}

#[pymethods]
impl PyKemKeyring {
    /// Creates an empty KEM keyring with `max_attempts_per_algorithm` attempt budget.
    #[new]
    #[pyo3(signature = (*, max_attempts_per_algorithm = 64))]
    fn new(max_attempts_per_algorithm: usize) -> Self {
        Self {
            inner: Mutex::new(
                KemKeyring::new().with_max_attempts_per_algorithm(max_attempts_per_algorithm),
            ),
        }
    }

    /// Configured maximum candidate keys tried per algorithm on `open`.
    #[getter]
    fn max_attempts_per_algorithm(&self) -> PyResult<usize> {
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.max_attempts_per_algorithm())
    }

    /// Total number of registered keys across all KEM algorithms.
    fn __len__(&self) -> PyResult<usize> {
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.len())
    }

    /// Number of registered keys for `algorithm`.
    fn len_for(&self, algorithm: &str) -> PyResult<usize> {
        let alg = parse_kem_alg(algorithm)?;
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.len_for(alg))
    }

    /// Number of keys registered with a QAEN v2 `kid` index entry.
    #[getter]
    fn indexed_kid_count(&self) -> PyResult<usize> {
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.indexed_kid_count())
    }

    /// Validates and adds a `QASK` wire-encoded secret key indexed by an explicit 16-byte `kid`.
    ///
    /// Rejects duplicate `(algorithm, kid)` registrations with `InvalidKeyError`.
    #[pyo3(signature = (secret_key, kid, *, policy = "permissive"))]
    fn add_wire_key_with_kid(
        &self,
        py: Python<'_>,
        secret_key: &[u8],
        kid: &[u8],
        policy: &str,
    ) -> PyResult<&'static str> {
        let pol = parse_policy(policy)?;
        let kid_arr: KeyId = kid.try_into().map_err(|_| {
            QuantAegisError::new_err(format!(
                "invalid kid length: expected {KEY_ID_LEN}, got {}",
                kid.len()
            ))
        })?;
        py.detach(|| {
            let mut ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            let outcome = ring
                .try_add_wire_bytes_with_kid(pol, secret_key, kid_arr)
                .map_err(map_key_err)?;
            match outcome {
                KeyringInsertOutcome::Inserted { algorithm, .. } => Ok(algorithm.name()),
                _ => Err(InvalidKeyError::new_err("unexpected keyring outcome")),
            }
        })
    }

    /// Validates and adds a `QASK` wire-encoded secret key indexed by its deterministic QAEN v2
    /// derived `kid`, returning `(algorithm_name, kid_bytes)`.
    #[pyo3(signature = (secret_key, *, policy = "permissive"))]
    fn add_wire_key_with_derived_kid(
        &self,
        py: Python<'_>,
        secret_key: &[u8],
        policy: &str,
    ) -> PyResult<(&'static str, Py<PyBytes>)> {
        let pol = parse_policy(policy)?;
        let (alg_name, kid) = py.detach(|| -> PyResult<_> {
            let mut ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            let (outcome, kid) = ring
                .try_add_wire_bytes_with_derived_kid(pol, secret_key)
                .map_err(map_key_err)?;
            match outcome {
                KeyringInsertOutcome::Inserted { algorithm, .. } => Ok((algorithm.name(), kid)),
                _ => Err(InvalidKeyError::new_err("unexpected keyring outcome")),
            }
        })?;
        Ok((alg_name, copy_to_py_bytes(py, &kid)?.unbind()))
    }

    /// Validates and adds a `QASK` wire-encoded secret key.
    ///
    /// Returns the canonical algorithm name if inserted, or `None` if `ignore_unknown_algorithm`
    /// is `True` and a structurally valid frame declared an unknown algorithm wire ID.
    #[pyo3(signature = (secret_key, *, policy = "permissive", ignore_unknown_algorithm = false))]
    fn add_wire_key(
        &self,
        py: Python<'_>,
        secret_key: &[u8],
        policy: &str,
        ignore_unknown_algorithm: bool,
    ) -> PyResult<Option<&'static str>> {
        let pol = parse_policy(policy)?;
        py.detach(|| {
            let mut ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            let outcome = if ignore_unknown_algorithm {
                ring.add_wire_bytes_ignoring_unknown(pol, secret_key)
            } else {
                ring.add_wire_bytes(pol, secret_key)
            }
            .map_err(map_key_err)?;
            Ok(match outcome {
                KeyringInsertOutcome::Inserted { algorithm, .. } => Some(algorithm.name()),
                KeyringInsertOutcome::SkippedUnknownAlgorithm { .. } | _ => None,
            })
        })
    }

    /// Decrypts `envelope` under `policy`, trying only indexed keys for the envelope's KEM.
    #[pyo3(signature = (envelope, *, aad = None, policy = "cryptrec_category3_plus"))]
    fn open(
        &self,
        py: Python<'_>,
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let aad = aad.unwrap_or(&[]);
        let pt = py.detach(|| -> PyResult<_> {
            let ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            ring.open(pol, envelope, aad)
                .map(SecretVec)
                .map_err(map_decryption_err)
        })?;
        Ok(copy_to_py_bytes(py, &pt)?.unbind())
    }

    /// Decrypts `envelope` and returns `(plaintext, kem_name, aead_name, key_index, attempts)`.
    #[pyo3(signature = (envelope, *, aad = None, policy = "cryptrec_category3_plus"))]
    fn open_with_metadata(
        &self,
        py: Python<'_>,
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, &'static str, &'static str, usize, usize)> {
        let pol = parse_policy(policy)?;
        let aad = aad.unwrap_or(&[]);
        let (pt, meta) = py.detach(|| -> PyResult<_> {
            let ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            let (pt, meta) = ring
                .open_with_metadata(pol, envelope, aad)
                .map_err(map_decryption_err)?;
            Ok((SecretVec(pt), meta))
        })?;
        Ok((
            copy_to_py_bytes(py, &pt)?.unbind(),
            meta.kem().name(),
            meta.aead().name(),
            meta.key_index(),
            meta.attempts(),
        ))
    }

    /// Decrypts a QAEN v1 or v2 `envelope` enforcing `EnvelopeOptions`, returning
    /// `(plaintext, version, kem_name, aead_name, key_index, attempts, has_kid)`.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    #[pyo3(signature = (
        envelope,
        *,
        aad = None,
        policy = "cryptrec_category3_plus",
        allow_v1 = true,
        allow_v2 = true,
        allowed_aead = None,
        require_kid = false,
        max_plaintext_len = 16_777_216,
        max_aad_len = 1_048_576,
    ))]
    fn open_with_options(
        &self,
        py: Python<'_>,
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
        allow_v1: bool,
        allow_v2: bool,
        allowed_aead: Option<&str>,
        require_kid: bool,
        max_plaintext_len: usize,
        max_aad_len: usize,
    ) -> PyResult<(
        Py<PyBytes>,
        u8,
        &'static str,
        &'static str,
        usize,
        usize,
        bool,
    )> {
        let pol = parse_policy(policy)?;
        let opts = build_envelope_options(
            allow_v1,
            allow_v2,
            allowed_aead,
            require_kid,
            max_plaintext_len,
            max_aad_len,
        )?;
        let aad = aad.unwrap_or(&[]);
        let (pt, meta) = py.detach(|| -> PyResult<_> {
            let ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            let (pt, meta) = ring
                .open_with_options(pol, opts, envelope, aad)
                .map_err(map_decryption_err)?;
            Ok((SecretVec(pt), meta))
        })?;
        Ok((
            copy_to_py_bytes(py, &pt)?.unbind(),
            meta.version(),
            meta.kem().name(),
            meta.aead().name(),
            meta.key_index(),
            meta.attempts(),
            meta.has_kid(),
        ))
    }
    /// Opens a QAEN v2 stream from `prefix` using this keyring, returning an `EnvelopeStreamOpener`.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        prefix,
        *,
        aad = None,
        policy = "cryptrec_category3_plus",
        allowed_aead = None,
        require_kid = false,
        max_total_plaintext_len = 4_294_967_296,
        max_aad_len = 1_048_576,
    ))]
    fn open_stream(
        &self,
        py: Python<'_>,
        prefix: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
        allowed_aead: Option<&str>,
        require_kid: bool,
        max_total_plaintext_len: u64,
        max_aad_len: usize,
    ) -> PyResult<PyEnvelopeStreamOpener> {
        PyEnvelopeStreamOpener::from_keyring(
            py,
            self,
            prefix,
            aad,
            policy,
            allowed_aead,
            require_kid,
            max_total_plaintext_len,
            max_aad_len,
        )
    }
}

/// Indexed, attempt-bounded keyring of agile signature verifying keys.
#[pyclass(name = "SignatureKeyring")]
struct PySignatureKeyring {
    inner: Mutex<SignatureKeyring>,
}

#[pymethods]
impl PySignatureKeyring {
    /// Creates an empty signature keyring with `max_attempts_per_algorithm` attempt budget.
    #[new]
    #[pyo3(signature = (*, max_attempts_per_algorithm = 64))]
    fn new(max_attempts_per_algorithm: usize) -> Self {
        Self {
            inner: Mutex::new(
                SignatureKeyring::new().with_max_attempts_per_algorithm(max_attempts_per_algorithm),
            ),
        }
    }

    /// Configured maximum candidate keys tried per algorithm on `verify`.
    #[getter]
    fn max_attempts_per_algorithm(&self) -> PyResult<usize> {
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.max_attempts_per_algorithm())
    }

    /// Total number of registered keys across all signature algorithms.
    fn __len__(&self) -> PyResult<usize> {
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.len())
    }

    /// Number of registered keys for `algorithm`.
    fn len_for(&self, algorithm: &str) -> PyResult<usize> {
        let alg = parse_sig_alg(algorithm)?;
        let ring = self
            .inner
            .lock()
            .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
        Ok(ring.len_for(alg))
    }

    /// Validates and adds a `QAVK` wire-encoded verifying key.
    ///
    /// Returns the canonical algorithm name if inserted, or `None` if `ignore_unknown_algorithm`
    /// is `True` and a structurally valid frame declared an unknown algorithm wire ID.
    #[pyo3(signature = (verifying_key, *, policy = "permissive", ignore_unknown_algorithm = false))]
    fn add_wire_key(
        &self,
        py: Python<'_>,
        verifying_key: &[u8],
        policy: &str,
        ignore_unknown_algorithm: bool,
    ) -> PyResult<Option<&'static str>> {
        let pol = parse_policy(policy)?;
        py.detach(|| {
            let mut ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            let outcome = if ignore_unknown_algorithm {
                ring.add_wire_bytes_ignoring_unknown(pol, verifying_key)
            } else {
                ring.add_wire_bytes(pol, verifying_key)
            }
            .map_err(map_key_err)?;
            Ok(match outcome {
                KeyringInsertOutcome::Inserted { algorithm, .. } => Some(algorithm.name()),
                KeyringInsertOutcome::SkippedUnknownAlgorithm { .. } | _ => None,
            })
        })
    }

    /// Verifies `signature` over `msg` and `ctx` under `policy`, returning the algorithm name.
    #[pyo3(signature = (msg, signature, *, ctx = None, policy = "cryptrec_category3_plus"))]
    fn verify(
        &self,
        py: Python<'_>,
        msg: &[u8],
        signature: &[u8],
        ctx: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<&'static str> {
        let pol = parse_policy(policy)?;
        let ctx = ctx.unwrap_or(&[]);
        let alg = py.detach(|| -> PyResult<_> {
            let sig = AgileSignatureRef::from_wire_bytes(signature).map_err(map_signature_err)?;
            let ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            ring.verify_ref_with_metadata(pol, msg, ctx, sig)
                .map(|meta| meta.algorithm())
                .map_err(map_qa_err)
        })?;
        Ok(alg.name())
    }

    /// Verifies `signature` and returns `(algorithm_name, key_index, attempts)`.
    #[pyo3(signature = (msg, signature, *, ctx = None, policy = "cryptrec_category3_plus"))]
    fn verify_with_metadata(
        &self,
        py: Python<'_>,
        msg: &[u8],
        signature: &[u8],
        ctx: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<(&'static str, usize, usize)> {
        let pol = parse_policy(policy)?;
        let ctx = ctx.unwrap_or(&[]);
        let meta = py.detach(|| -> PyResult<_> {
            let sig = AgileSignatureRef::from_wire_bytes(signature).map_err(map_signature_err)?;
            let ring = self
                .inner
                .lock()
                .map_err(|_| QuantAegisError::new_err("keyring lock poisoned"))?;
            ring.verify_ref_with_metadata(pol, msg, ctx, sig)
                .map_err(map_qa_err)
        })?;
        Ok((meta.algorithm().name(), meta.key_index(), meta.attempts()))
    }
}

fn parse_rfc9935_alg(name: &str) -> PyResult<KemAlgorithm> {
    match parse_kem_alg(name)? {
        alg @ (KemAlgorithm::MlKem512 | KemAlgorithm::MlKem768 | KemAlgorithm::MlKem1024) => {
            Ok(alg)
        }
        _ => Err(UnsupportedAlgorithmError::new_err(format!(
            "RFC 9935 requires ML-KEM-512/768/1024, got {name}"
        ))),
    }
}

/// Encodes a raw ML-KEM encapsulation key into RFC 9935 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
#[pyfunction]
fn ml_kem_public_to_spki_pem(algorithm: &str, raw_ek: &[u8]) -> PyResult<String> {
    let alg = parse_rfc9935_alg(algorithm)?;
    let pk =
        AgilePublicKey::from_raw(SecurityPolicy::Permissive, alg, raw_ek).map_err(map_key_err)?;
    rfc9935::encode_spki_pem(&pk).map_err(map_serialization_err)
}

/// Decodes an RFC 9935 SPKI PEM public key, returning `(algorithm_name, raw_ek_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_kem_public_from_spki_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let pk = rfc9935::decode_spki_pem(pol, pem).map_err(map_serialization_err)?;
    Ok((
        pk.algorithm().name(),
        PyBytes::new(py, pk.raw_bytes()).unbind(),
    ))
}

/// Encodes a raw ML-KEM encapsulation key into RFC 9935 SPKI DER bytes.
#[pyfunction]
fn ml_kem_public_to_spki_der(
    py: Python<'_>,
    algorithm: &str,
    raw_ek: &[u8],
) -> PyResult<Py<PyBytes>> {
    let alg = parse_rfc9935_alg(algorithm)?;
    let pk =
        AgilePublicKey::from_raw(SecurityPolicy::Permissive, alg, raw_ek).map_err(map_key_err)?;
    let der = rfc9935::encode_spki_der(&pk).map_err(map_serialization_err)?;
    Ok(PyBytes::new(py, &der).unbind())
}

/// Decodes an RFC 9935 SPKI DER public key, returning `(algorithm_name, raw_ek_bytes)`.
#[pyfunction]
#[pyo3(signature = (der, *, policy = "cryptrec_category3_plus"))]
fn ml_kem_public_from_spki_der(
    py: Python<'_>,
    der: &[u8],
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let pk = rfc9935::decode_spki_der(pol, der).map_err(map_serialization_err)?;
    Ok((
        pk.algorithm().name(),
        PyBytes::new(py, pk.raw_bytes()).unbind(),
    ))
}

/// Encodes an ML-KEM 64-byte `(d || z)` seed into RFC 9935 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
#[pyfunction]
fn ml_kem_seed_to_pkcs8_pem(
    py: Python<'_>,
    algorithm: &str,
    seed: &[u8],
) -> PyResult<Py<PyString>> {
    let alg = parse_rfc9935_alg(algorithm)?;
    let seed_arr = exact_ml_kem_pkcs8_seed(alg, seed)?;
    let pem =
        SecretString(rfc9935::encode_pkcs8_seed_pem(alg, seed_arr).map_err(map_serialization_err)?);
    Ok(PyString::new(py, &pem).unbind())
}

/// Decodes an RFC 9935 PKCS#8 PEM ML-KEM private key, returning `(algorithm_name, expanded_dk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_kem_private_from_pkcs8_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9935::decode_pkcs8_pem(pol, pem).map_err(map_serialization_err)?;
    Ok((
        sk.algorithm().name(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

/// Encodes an ML-KEM 64-byte `(d || z)` seed into RFC 9935 PKCS#8 DER bytes.
#[pyfunction]
fn ml_kem_seed_to_pkcs8_der(py: Python<'_>, algorithm: &str, seed: &[u8]) -> PyResult<Py<PyBytes>> {
    let alg = parse_rfc9935_alg(algorithm)?;
    let seed_arr = exact_ml_kem_pkcs8_seed(alg, seed)?;
    let der =
        SecretVec(rfc9935::encode_pkcs8_seed_der(alg, seed_arr).map_err(map_serialization_err)?);
    Ok(PyBytes::new(py, &der).unbind())
}

/// Decodes an RFC 9935 PKCS#8 DER ML-KEM private key, returning `(algorithm_name, expanded_dk_bytes)`.
#[pyfunction]
#[pyo3(signature = (der, *, policy = "cryptrec_category3_plus"))]
fn ml_kem_private_from_pkcs8_der(
    py: Python<'_>,
    der: &[u8],
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9935::decode_pkcs8_der(pol, der).map_err(map_serialization_err)?;
    Ok((
        sk.algorithm().name(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

fn parse_sig_alg(name: &str) -> PyResult<SignatureAlgorithm> {
    parse_ascii_name!(name, "signature algorithm",
        "ml-dsa-44" | "mldsa44" | "ml_dsa_44" => SignatureAlgorithm::MlDsa44,
        "ml-dsa-65" | "mldsa65" | "ml_dsa_65" => SignatureAlgorithm::MlDsa65,
        "ml-dsa-87" | "mldsa87" | "ml_dsa_87" => SignatureAlgorithm::MlDsa87,
        "slh-dsa-shake-128s" | "slh_dsa_shake_128s" => SignatureAlgorithm::SlhDsaShake128s,
        "slh-dsa-shake-128f" | "slh_dsa_shake_128f" => SignatureAlgorithm::SlhDsaShake128f,
        "slh-dsa-shake-192s" | "slh_dsa_shake_192s" => SignatureAlgorithm::SlhDsaShake192s,
        "slh-dsa-shake-192f" | "slh_dsa_shake_192f" => SignatureAlgorithm::SlhDsaShake192f,
        "slh-dsa-shake-256s" | "slh_dsa_shake_256s" => SignatureAlgorithm::SlhDsaShake256s,
        "slh-dsa-shake-256f" | "slh_dsa_shake_256f" => SignatureAlgorithm::SlhDsaShake256f,
        "mldsa65-ed25519-sha512" | "mldsa65-ed25519" | "ml_dsa_65_ed25519" => SignatureAlgorithm::MlDsa65Ed25519,
    )
}

/// Streaming FIPS 204 External-mu (`mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || M, 64)`)
/// hasher for chunked large-message signing and verification.
#[pyclass(name = "MlDsaMuHasher", frozen)]
struct PyMlDsaMuHasher {
    state: Mutex<Option<MuHasher>>,
}

#[pymethods]
impl PyMlDsaMuHasher {
    /// Output `mu` digest length in bytes (`64`).
    #[classattr]
    const MU_LEN: usize = quantaegis_ml_dsa::MU_LEN;

    /// Initializes a streaming External-mu hasher from an ML-DSA verifying key (`pk`).
    #[staticmethod]
    #[pyo3(signature = (algorithm, pk, *, ctx = None))]
    fn from_verifying_key(algorithm: &str, pk: &[u8], ctx: Option<&[u8]>) -> PyResult<Self> {
        let alg = parse_sig_alg(algorithm)?;
        let ctx = ctx.unwrap_or(&[]);
        let hasher = match alg {
            SignatureAlgorithm::MlDsa44 => ml_dsa_44::VerifyingKey::mu_hasher_from_bytes(pk, ctx),
            SignatureAlgorithm::MlDsa65 => ml_dsa_65::VerifyingKey::mu_hasher_from_bytes(pk, ctx),
            SignatureAlgorithm::MlDsa87 => ml_dsa_87::VerifyingKey::mu_hasher_from_bytes(pk, ctx),
            _ => {
                return Err(UnsupportedAlgorithmError::new_err(format!(
                    "MlDsaMuHasher requires ML-DSA-44/65/87, got {algorithm}"
                )));
            }
        }
        .map_err(map_key_err)?;
        Ok(Self {
            state: Mutex::new(Some(hasher)),
        })
    }

    /// Initializes a streaming External-mu hasher from an ML-DSA signing key (`sk`).
    #[staticmethod]
    #[pyo3(signature = (algorithm, sk, *, ctx = None))]
    fn from_signing_key(algorithm: &str, sk: &[u8], ctx: Option<&[u8]>) -> PyResult<Self> {
        let alg = parse_sig_alg(algorithm)?;
        let ctx = ctx.unwrap_or(&[]);
        let hasher = match alg {
            SignatureAlgorithm::MlDsa44 => ml_dsa_44::SigningKey::mu_hasher_from_bytes(sk, ctx),
            SignatureAlgorithm::MlDsa65 => ml_dsa_65::SigningKey::mu_hasher_from_bytes(sk, ctx),
            SignatureAlgorithm::MlDsa87 => ml_dsa_87::SigningKey::mu_hasher_from_bytes(sk, ctx),
            _ => {
                return Err(UnsupportedAlgorithmError::new_err(format!(
                    "MlDsaMuHasher requires ML-DSA-44/65/87, got {algorithm}"
                )));
            }
        }
        .map_err(map_key_err)?;
        Ok(Self {
            state: Mutex::new(Some(hasher)),
        })
    }

    /// Absorbs the next message chunk into the streaming SHAKE256 sponge.
    fn update(&self, py: Python<'_>, chunk: &[u8]) -> PyResult<()> {
        py.detach(|| {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| QuantAegisError::new_err("MlDsaMuHasher lock poisoned"))?;
            let hasher = guard.as_mut().ok_or_else(|| {
                QuantAegisError::new_err("MlDsaMuHasher has already been finalized")
            })?;
            hasher.update(chunk);
            Ok(())
        })
    }

    /// Finalizes the stream and returns the 64-byte External-mu representative `mu`.
    fn finalize(&self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        let mu = py.detach(|| {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| QuantAegisError::new_err("MlDsaMuHasher lock poisoned"))?;
            let hasher = guard.take().ok_or_else(|| {
                QuantAegisError::new_err("MlDsaMuHasher has already been finalized")
            })?;
            Ok::<[u8; 64], PyErr>(hasher.finalize())
        })?;
        Ok(PyBytes::new(py, &mu).unbind())
    }
}

macro_rules! define_py_ml_dsa {
    ($py_name:ident, $class_name:literal, $scheme:ident, $mod_name:ident) => {
        /// NIST FIPS 204 ML-DSA digital signature parameter set.
        #[pyclass(name = $class_name, frozen)]
        struct $py_name;

        #[pymethods]
        impl $py_name {
            /// Public verifying key size in bytes.
            #[classattr]
            const PK_LEN: usize = $mod_name::PK_LEN;
            /// Expanded private signing key size in bytes.
            #[classattr]
            const SK_LEN: usize = $mod_name::SK_LEN;
            /// Signature size in bytes.
            #[classattr]
            const SIG_LEN: usize = $mod_name::SIG_LEN;
            /// Key generation seed size in bytes (`32`).
            #[classattr]
            const SEED_LEN: usize = $mod_name::SEED_LEN;
            /// Maximum context string length in bytes (`255`).
            #[classattr]
            const MAX_CTX_LEN: usize = quantaegis_ml_dsa::MAX_CTX_LEN;
            /// External-mu digest length in bytes (`64`).
            #[classattr]
            const MU_LEN: usize = quantaegis_ml_dsa::MU_LEN;

            /// Generates a fresh `(pk, sk)` keypair using the OS CSPRNG.
            #[staticmethod]
            fn keygen(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let mut vk = $mod_name::VerifyingKey::zeroed();
                let mut sk = $mod_name::SigningKey::zeroed();
                py.detach(|| $scheme::keygen_into(&mut OsRng, &mut vk, &mut sk))
                    .map_err(map_qa_err)?;
                Ok((
                    PyBytes::new(py, vk.as_bytes()).unbind(),
                    PyBytes::new(py, sk.expose_bytes()).unbind(),
                ))
            }

            /// Derives a `(pk, sk)` keypair deterministically from a 32-byte FIPS 204 seed `xi`.
            #[staticmethod]
            fn from_seed(py: Python<'_>, seed: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let seed_arr = exact_key_seed::<32>(seed, "seed")?;
                let mut vk = $mod_name::VerifyingKey::zeroed();
                let mut sk = $mod_name::SigningKey::zeroed();
                py.detach(|| $scheme::from_seed_into(seed_arr, &mut vk, &mut sk));
                Ok((
                    PyBytes::new(py, vk.as_bytes()).unbind(),
                    PyBytes::new(py, sk.expose_bytes()).unbind(),
                ))
            }

            /// Signs `msg` with optional context `ctx` using fresh OS CSPRNG randomness (hedged mode).
            #[staticmethod]
            #[pyo3(signature = (sk, msg, *, ctx = None))]
            fn sign(
                py: Python<'_>,
                sk: &[u8],
                msg: &[u8],
                ctx: Option<&[u8]>,
            ) -> PyResult<Py<PyBytes>> {
                let ctx = ctx.unwrap_or(&[]);
                let sig = py.detach(|| -> PyResult<_> {
                    let parsed_sk = $mod_name::SigningKey::from_bytes(sk).map_err(map_key_err)?;
                    let mut rng = OsRng;
                    $scheme::sign(&parsed_sk, msg, ctx, &mut rng).map_err(map_qa_err)
                })?;
                Ok(PyBytes::new(py, sig.as_bytes()).unbind())
            }

            /// Signs `msg` with optional context `ctx` in deterministic mode (`rnd = 0`).
            #[staticmethod]
            #[pyo3(signature = (sk, msg, *, ctx = None))]
            fn sign_deterministic(
                py: Python<'_>,
                sk: &[u8],
                msg: &[u8],
                ctx: Option<&[u8]>,
            ) -> PyResult<Py<PyBytes>> {
                let ctx = ctx.unwrap_or(&[]);
                let sig = py.detach(|| -> PyResult<_> {
                    let parsed_sk = $mod_name::SigningKey::from_bytes(sk).map_err(map_key_err)?;
                    $scheme::sign_deterministic(&parsed_sk, msg, ctx).map_err(map_qa_err)
                })?;
                Ok(PyBytes::new(py, sig.as_bytes()).unbind())
            }

            /// Verifies `sig` over `msg` and optional context `ctx`; raises `VerificationError` if
            /// the signature is invalid or has the wrong length.
            #[staticmethod]
            #[pyo3(signature = (pk, msg, sig, *, ctx = None))]
            fn verify(
                py: Python<'_>,
                pk: &[u8],
                msg: &[u8],
                sig: &[u8],
                ctx: Option<&[u8]>,
            ) -> PyResult<()> {
                let ctx = ctx.unwrap_or(&[]);
                py.detach(|| -> PyResult<()> {
                    let parsed_vk = $mod_name::VerifyingKey::from_bytes(pk).map_err(map_key_err)?;
                    parsed_vk
                        .verify_bytes(msg, ctx, sig)
                        .map_err(map_signature_err)
                })
            }

            /// Creates a streaming [`MlDsaMuHasher`] bound to `pk` and optional `ctx`.
            #[staticmethod]
            #[pyo3(signature = (pk, *, ctx = None))]
            fn mu_hasher(pk: &[u8], ctx: Option<&[u8]>) -> PyResult<PyMlDsaMuHasher> {
                let ctx = ctx.unwrap_or(&[]);
                let hasher =
                    $mod_name::VerifyingKey::mu_hasher_from_bytes(pk, ctx).map_err(map_key_err)?;
                Ok(PyMlDsaMuHasher {
                    state: Mutex::new(Some(hasher)),
                })
            }

            /// Creates a streaming [`MlDsaMuHasher`] bound to `sk` and optional `ctx`.
            #[staticmethod]
            #[pyo3(signature = (sk, *, ctx = None))]
            fn mu_hasher_from_sk(sk: &[u8], ctx: Option<&[u8]>) -> PyResult<PyMlDsaMuHasher> {
                let ctx = ctx.unwrap_or(&[]);
                let hasher =
                    $mod_name::SigningKey::mu_hasher_from_bytes(sk, ctx).map_err(map_key_err)?;
                Ok(PyMlDsaMuHasher {
                    state: Mutex::new(Some(hasher)),
                })
            }

            /// Signs a precomputed 64-byte External-mu `mu` in hedged mode.
            #[staticmethod]
            fn sign_mu(py: Python<'_>, sk: &[u8], mu: &[u8]) -> PyResult<Py<PyBytes>> {
                let mu_arr = exact_bytes::<64>(mu, "mu", QuantAegisError::new_err)?;
                let sig = py.detach(|| -> PyResult<_> {
                    let parsed_sk = $mod_name::SigningKey::from_bytes(sk).map_err(map_key_err)?;
                    let mut rng = OsRng;
                    $scheme::sign_mu(&parsed_sk, mu_arr, &mut rng).map_err(map_qa_err)
                })?;
                Ok(PyBytes::new(py, sig.as_bytes()).unbind())
            }

            /// Signs a precomputed 64-byte External-mu `mu` in deterministic mode (`rnd = 0`).
            #[staticmethod]
            fn sign_mu_deterministic(
                py: Python<'_>,
                sk: &[u8],
                mu: &[u8],
            ) -> PyResult<Py<PyBytes>> {
                let mu_arr = exact_bytes::<64>(mu, "mu", QuantAegisError::new_err)?;
                let sig = py.detach(|| -> PyResult<_> {
                    let parsed_sk = $mod_name::SigningKey::from_bytes(sk).map_err(map_key_err)?;
                    $scheme::sign_mu_deterministic(&parsed_sk, mu_arr).map_err(map_qa_err)
                })?;
                Ok(PyBytes::new(py, sig.as_bytes()).unbind())
            }

            /// Verifies `sig` against a precomputed 64-byte External-mu `mu`; raises
            /// `VerificationError` if the signature is invalid or has the wrong length.
            #[staticmethod]
            fn verify_mu(py: Python<'_>, pk: &[u8], mu: &[u8], sig: &[u8]) -> PyResult<()> {
                let mu_arr = exact_bytes::<64>(mu, "mu", QuantAegisError::new_err)?;
                py.detach(|| -> PyResult<()> {
                    let parsed_vk = $mod_name::VerifyingKey::from_bytes(pk).map_err(map_key_err)?;
                    let parsed_sig =
                        $mod_name::Signature::from_bytes(sig).map_err(map_signature_err)?;
                    $scheme::verify_mu(&parsed_vk, mu_arr, &parsed_sig).map_err(map_qa_err)
                })
            }
        }
    };
}

define_py_ml_dsa!(PyMlDsa44, "MlDsa44", MlDsa44, ml_dsa_44);
define_py_ml_dsa!(PyMlDsa65, "MlDsa65", MlDsa65, ml_dsa_65);
define_py_ml_dsa!(PyMlDsa87, "MlDsa87", MlDsa87, ml_dsa_87);

fn parse_rfc9881_alg(name: &str) -> PyResult<SignatureAlgorithm> {
    match parse_sig_alg(name)? {
        alg @ (SignatureAlgorithm::MlDsa44
        | SignatureAlgorithm::MlDsa65
        | SignatureAlgorithm::MlDsa87) => Ok(alg),
        _ => Err(UnsupportedAlgorithmError::new_err(format!(
            "RFC 9881 requires ML-DSA-44/65/87, got {name}"
        ))),
    }
}

/// Encodes a raw ML-DSA verifying key into RFC 9881 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
#[pyfunction]
fn ml_dsa_public_to_spki_pem(algorithm: &str, raw_pk: &[u8]) -> PyResult<String> {
    let alg = parse_rfc9881_alg(algorithm)?;
    let vk = AgileVerifyingKey::from_raw(SecurityPolicy::Permissive, alg, raw_pk)
        .map_err(map_key_err)?;
    rfc9881::encode_spki_pem(&vk).map_err(map_serialization_err)
}

/// Decodes an RFC 9881 SPKI PEM verifying key, returning `(algorithm_name, raw_pk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_dsa_public_from_spki_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let vk = rfc9881::decode_spki_pem(pol, pem).map_err(map_serialization_err)?;
    Ok((
        vk.algorithm().name(),
        PyBytes::new(py, vk.raw_bytes()).unbind(),
    ))
}

/// Encodes a raw ML-DSA verifying key into RFC 9881 SPKI DER bytes.
#[pyfunction]
fn ml_dsa_public_to_spki_der(
    py: Python<'_>,
    algorithm: &str,
    raw_pk: &[u8],
) -> PyResult<Py<PyBytes>> {
    let alg = parse_rfc9881_alg(algorithm)?;
    let vk = AgileVerifyingKey::from_raw(SecurityPolicy::Permissive, alg, raw_pk)
        .map_err(map_key_err)?;
    let der = rfc9881::encode_spki_der(&vk).map_err(map_serialization_err)?;
    Ok(PyBytes::new(py, &der).unbind())
}

/// Decodes an RFC 9881 SPKI DER verifying key, returning `(algorithm_name, raw_pk_bytes)`.
#[pyfunction]
#[pyo3(signature = (der, *, policy = "cryptrec_category3_plus"))]
fn ml_dsa_public_from_spki_der(
    py: Python<'_>,
    der: &[u8],
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let vk = rfc9881::decode_spki_der(pol, der).map_err(map_serialization_err)?;
    Ok((
        vk.algorithm().name(),
        PyBytes::new(py, vk.raw_bytes()).unbind(),
    ))
}

/// Encodes an ML-DSA 32-byte seed `xi` into RFC 9881 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
#[pyfunction]
fn ml_dsa_seed_to_pkcs8_pem(
    py: Python<'_>,
    algorithm: &str,
    seed: &[u8],
) -> PyResult<Py<PyString>> {
    let alg = parse_rfc9881_alg(algorithm)?;
    let seed_arr = exact_ml_dsa_pkcs8_seed(alg, seed)?;
    let pem =
        SecretString(rfc9881::encode_pkcs8_seed_pem(alg, seed_arr).map_err(map_serialization_err)?);
    Ok(PyString::new(py, &pem).unbind())
}

/// Decodes an RFC 9881 PKCS#8 PEM ML-DSA private key, returning `(algorithm_name, expanded_sk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_dsa_private_from_pkcs8_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9881::decode_pkcs8_pem(pol, pem).map_err(map_serialization_err)?;
    Ok((
        sk.algorithm().name(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

/// Encodes an ML-DSA 32-byte seed `xi` into RFC 9881 PKCS#8 DER bytes.
#[pyfunction]
fn ml_dsa_seed_to_pkcs8_der(py: Python<'_>, algorithm: &str, seed: &[u8]) -> PyResult<Py<PyBytes>> {
    let alg = parse_rfc9881_alg(algorithm)?;
    let seed_arr = exact_ml_dsa_pkcs8_seed(alg, seed)?;
    let der =
        SecretVec(rfc9881::encode_pkcs8_seed_der(alg, seed_arr).map_err(map_serialization_err)?);
    Ok(PyBytes::new(py, &der).unbind())
}

/// Decodes an RFC 9881 PKCS#8 DER ML-DSA private key, returning `(algorithm_name, expanded_sk_bytes)`.
#[pyfunction]
#[pyo3(signature = (der, *, policy = "cryptrec_category3_plus"))]
fn ml_dsa_private_from_pkcs8_der(
    py: Python<'_>,
    der: &[u8],
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9881::decode_pkcs8_der(pol, der).map_err(map_serialization_err)?;
    Ok((
        sk.algorithm().name(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

/// IETF LAMPS Composite Hybrid Signature (`MLDSA65-Ed25519-SHA512`).
#[pyclass(name = "MlDsa65Ed25519", frozen)]
struct PyMlDsa65Ed25519;

#[pymethods]
impl PyMlDsa65Ed25519 {
    /// Composite verifying key size (`1984` bytes).
    #[classattr]
    const PK_LEN: usize = mldsa65_ed25519::PK_LEN;
    /// Composite signing key seed size (`64` bytes).
    #[classattr]
    const SK_LEN: usize = mldsa65_ed25519::SK_LEN;
    /// Length of the seed accepted by `from_seed`.
    #[classattr]
    const SEED_LEN: usize = mldsa65_ed25519::SK_LEN;
    /// Composite signature size (`3373` bytes).
    #[classattr]
    const SIG_LEN: usize = mldsa65_ed25519::SIG_LEN;
    /// Maximum context string length (`255` bytes).
    #[classattr]
    const MAX_CTX_LEN: usize = mldsa65_ed25519::MAX_CTX_LEN;

    /// Generates a fresh `(pk, sk)` composite keypair using OS CSPRNG.
    #[staticmethod]
    fn keygen(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let (vk, sk) = py
            .detach(|| {
                let mut rng = OsRng;
                MlDsa65Ed25519::keygen(&mut rng)
            })
            .map_err(map_qa_err)?;
        Ok((
            PyBytes::new(py, vk.as_bytes()).unbind(),
            PyBytes::new(py, sk.expose_bytes()).unbind(),
        ))
    }

    /// Derives a `(pk, sk)` composite keypair deterministically from a 64-byte composite seed.
    #[staticmethod]
    fn from_seed(py: Python<'_>, seed: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let seed_arr = exact_key_seed::<{ Self::SEED_LEN }>(seed, "seed")?;
        let (vk, sk) = py.detach(|| MlDsa65Ed25519::from_seed(seed_arr));
        Ok((
            PyBytes::new(py, vk.as_bytes()).unbind(),
            PyBytes::new(py, sk.expose_bytes()).unbind(),
        ))
    }

    /// Signs `msg` with optional `ctx` using composite `MLDSA65-Ed25519-SHA512` (hedged mode).
    #[staticmethod]
    #[pyo3(signature = (sk, msg, *, ctx = None))]
    fn sign(py: Python<'_>, sk: &[u8], msg: &[u8], ctx: Option<&[u8]>) -> PyResult<Py<PyBytes>> {
        let ctx = ctx.unwrap_or(&[]);
        let sig = py.detach(|| -> PyResult<_> {
            let parsed_sk = mldsa65_ed25519::SigningKey::from_bytes(sk).map_err(map_key_err)?;
            let mut rng = OsRng;
            MlDsa65Ed25519::sign(&parsed_sk, msg, ctx, &mut rng).map_err(map_qa_err)
        })?;
        Ok(PyBytes::new(py, sig.as_bytes()).unbind())
    }

    /// Signs `msg` with optional `ctx` in deterministic mode.
    #[staticmethod]
    #[pyo3(signature = (sk, msg, *, ctx = None))]
    fn sign_deterministic(
        py: Python<'_>,
        sk: &[u8],
        msg: &[u8],
        ctx: Option<&[u8]>,
    ) -> PyResult<Py<PyBytes>> {
        let ctx = ctx.unwrap_or(&[]);
        let sig = py.detach(|| -> PyResult<_> {
            let parsed_sk = mldsa65_ed25519::SigningKey::from_bytes(sk).map_err(map_key_err)?;
            MlDsa65Ed25519::sign_deterministic(&parsed_sk, msg, ctx).map_err(map_qa_err)
        })?;
        Ok(PyBytes::new(py, sig.as_bytes()).unbind())
    }

    /// Verifies `sig` over `msg` and `ctx` (requires both ML-DSA-65 and Ed25519 to pass); raises
    /// `VerificationError` if the signature is invalid or has the wrong length.
    #[staticmethod]
    #[pyo3(signature = (pk, msg, sig, *, ctx = None))]
    fn verify(
        py: Python<'_>,
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
        ctx: Option<&[u8]>,
    ) -> PyResult<()> {
        let ctx = ctx.unwrap_or(&[]);
        py.detach(|| mldsa65_ed25519::VerifyingKey::verify_encoded(pk, msg, ctx, sig))
            .map_err(|err| match err {
                Error::InvalidLength {
                    expected: mldsa65_ed25519::PK_LEN,
                    ..
                } => map_key_err(err),
                Error::InvalidLength {
                    expected: mldsa65_ed25519::SIG_LEN,
                    ..
                } => map_signature_err(err),
                other => map_qa_err(other),
            })
    }
}

macro_rules! define_py_slh_dsa {
    ($py_name:ident, $class_name:literal, $scheme:ident, $mod_name:ident) => {
        /// NIST FIPS 205 SLH-DSA stateless hash-based signature parameter set.
        #[pyclass(name = $class_name, frozen)]
        struct $py_name;

        #[pymethods]
        impl $py_name {
            /// Public verifying key size in bytes (`2n`).
            #[classattr]
            const PK_LEN: usize = $mod_name::PK_LEN;
            /// Private signing key size in bytes (`4n`).
            #[classattr]
            const SK_LEN: usize = $mod_name::SK_LEN;
            /// Signature size in bytes.
            #[classattr]
            const SIG_LEN: usize = $mod_name::SIG_LEN;
            /// Maximum context string length (`255`).
            #[classattr]
            const MAX_CTX_LEN: usize = quantaegis_slh_dsa::MAX_CTX_LEN;

            /// Generates a fresh `(pk, sk)` keypair using OS CSPRNG.
            #[staticmethod]
            fn keygen(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let (vk, sk) = py
                    .detach(|| {
                        let mut rng = OsRng;
                        $scheme::keygen(&mut rng)
                    })
                    .map_err(map_qa_err)?;
                Ok((
                    PyBytes::new(py, vk.as_bytes()).unbind(),
                    PyBytes::new(py, sk.expose_bytes()).unbind(),
                ))
            }

            /// Signs `msg` with optional `ctx` using OS CSPRNG (hedged mode).
            #[staticmethod]
            #[pyo3(signature = (sk, msg, *, ctx = None))]
            fn sign(
                py: Python<'_>,
                sk: &[u8],
                msg: &[u8],
                ctx: Option<&[u8]>,
            ) -> PyResult<Py<PyBytes>> {
                let ctx = ctx.unwrap_or(&[]);
                let sig_vec = py.detach(|| -> PyResult<Vec<u8>> {
                    let parsed_sk = $mod_name::SigningKey::from_bytes(sk).map_err(map_key_err)?;
                    let mut boxed = vec![0u8; $mod_name::SIG_LEN].into_boxed_slice();
                    let arr: &mut [u8; $mod_name::SIG_LEN] =
                        boxed.as_mut().try_into().map_err(|_| {
                            map_qa_err(Error::InvalidLength {
                                expected: $mod_name::SIG_LEN,
                                actual: 0,
                            })
                        })?;
                    let mut rng = OsRng;
                    parsed_sk
                        .sign_into(msg, ctx, &mut rng, arr)
                        .map_err(map_qa_err)?;
                    Ok(boxed.into_vec())
                })?;
                Ok(PyBytes::new(py, &sig_vec).unbind())
            }

            /// Signs `msg` with optional `ctx` in deterministic mode (`opt_rand = PK.seed`).
            #[staticmethod]
            #[pyo3(signature = (sk, msg, *, ctx = None))]
            fn sign_deterministic(
                py: Python<'_>,
                sk: &[u8],
                msg: &[u8],
                ctx: Option<&[u8]>,
            ) -> PyResult<Py<PyBytes>> {
                let ctx = ctx.unwrap_or(&[]);
                let sig_vec = py.detach(|| -> PyResult<Vec<u8>> {
                    let parsed_sk = $mod_name::SigningKey::from_bytes(sk).map_err(map_key_err)?;
                    let mut boxed = vec![0u8; $mod_name::SIG_LEN].into_boxed_slice();
                    let arr: &mut [u8; $mod_name::SIG_LEN] =
                        boxed.as_mut().try_into().map_err(|_| {
                            map_qa_err(Error::InvalidLength {
                                expected: $mod_name::SIG_LEN,
                                actual: 0,
                            })
                        })?;
                    parsed_sk
                        .sign_deterministic_into(msg, ctx, arr)
                        .map_err(map_qa_err)?;
                    Ok(boxed.into_vec())
                })?;
                Ok(PyBytes::new(py, &sig_vec).unbind())
            }

            /// Verifies `sig` over `msg` and optional `ctx`; raises `VerificationError` if the
            /// signature is invalid or has the wrong length.
            #[staticmethod]
            #[pyo3(signature = (pk, msg, sig, *, ctx = None))]
            fn verify(
                py: Python<'_>,
                pk: &[u8],
                msg: &[u8],
                sig: &[u8],
                ctx: Option<&[u8]>,
            ) -> PyResult<()> {
                let ctx = ctx.unwrap_or(&[]);
                py.detach(|| -> PyResult<()> {
                    let parsed_vk = $mod_name::VerifyingKey::from_bytes(pk).map_err(map_key_err)?;
                    // Classify a wrong-length signature here, before the call, so it raises
                    // `VerificationError` regardless of which other argument is also invalid.
                    if sig.len() != $mod_name::SIG_LEN {
                        return Err(map_signature_err(Error::InvalidLength {
                            expected: $mod_name::SIG_LEN,
                            actual: sig.len(),
                        }));
                    }
                    parsed_vk.verify_bytes(msg, ctx, sig).map_err(map_qa_err)
                })
            }
        }
    };
}

define_py_slh_dsa!(
    PySlhDsaShake128s,
    "SlhDsaShake128s",
    SlhDsaShake128s,
    slh_dsa_shake_128s
);
define_py_slh_dsa!(
    PySlhDsaShake128f,
    "SlhDsaShake128f",
    SlhDsaShake128f,
    slh_dsa_shake_128f
);
define_py_slh_dsa!(
    PySlhDsaShake192s,
    "SlhDsaShake192s",
    SlhDsaShake192s,
    slh_dsa_shake_192s
);
define_py_slh_dsa!(
    PySlhDsaShake192f,
    "SlhDsaShake192f",
    SlhDsaShake192f,
    slh_dsa_shake_192f
);
define_py_slh_dsa!(
    PySlhDsaShake256s,
    "SlhDsaShake256s",
    SlhDsaShake256s,
    slh_dsa_shake_256s
);
define_py_slh_dsa!(
    PySlhDsaShake256f,
    "SlhDsaShake256f",
    SlhDsaShake256f,
    slh_dsa_shake_256f
);

fn parse_rfc9909_alg(name: &str) -> PyResult<SignatureAlgorithm> {
    match parse_sig_alg(name)? {
        alg @ (SignatureAlgorithm::SlhDsaShake128s
        | SignatureAlgorithm::SlhDsaShake128f
        | SignatureAlgorithm::SlhDsaShake192s
        | SignatureAlgorithm::SlhDsaShake192f
        | SignatureAlgorithm::SlhDsaShake256s
        | SignatureAlgorithm::SlhDsaShake256f) => Ok(alg),
        _ => Err(UnsupportedAlgorithmError::new_err(format!(
            "RFC 9909 requires SLH-DSA-SHAKE-128s/128f/192s/192f/256s/256f, got {name}"
        ))),
    }
}

/// Encodes a raw SLH-DSA verifying key into RFC 9909 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
#[pyfunction]
fn slh_dsa_public_to_spki_pem(algorithm: &str, raw_pk: &[u8]) -> PyResult<String> {
    let alg = parse_rfc9909_alg(algorithm)?;
    let vk = AgileVerifyingKey::from_raw(SecurityPolicy::Permissive, alg, raw_pk)
        .map_err(map_key_err)?;
    rfc9909::encode_spki_pem(&vk).map_err(map_serialization_err)
}

/// Decodes an RFC 9909 SPKI PEM verifying key, returning `(algorithm_name, raw_pk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn slh_dsa_public_from_spki_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let vk = rfc9909::decode_spki_pem(pol, pem).map_err(map_serialization_err)?;
    Ok((
        vk.algorithm().name(),
        PyBytes::new(py, vk.raw_bytes()).unbind(),
    ))
}

/// Encodes a raw SLH-DSA verifying key into RFC 9909 SPKI DER bytes.
#[pyfunction]
fn slh_dsa_public_to_spki_der(
    py: Python<'_>,
    algorithm: &str,
    raw_pk: &[u8],
) -> PyResult<Py<PyBytes>> {
    let alg = parse_rfc9909_alg(algorithm)?;
    let vk = AgileVerifyingKey::from_raw(SecurityPolicy::Permissive, alg, raw_pk)
        .map_err(map_key_err)?;
    let der = rfc9909::encode_spki_der(&vk).map_err(map_serialization_err)?;
    Ok(PyBytes::new(py, &der).unbind())
}

/// Decodes an RFC 9909 SPKI DER verifying key, returning `(algorithm_name, raw_pk_bytes)`.
#[pyfunction]
#[pyo3(signature = (der, *, policy = "cryptrec_category3_plus"))]
fn slh_dsa_public_from_spki_der(
    py: Python<'_>,
    der: &[u8],
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let vk = rfc9909::decode_spki_der(pol, der).map_err(map_serialization_err)?;
    Ok((
        vk.algorithm().name(),
        PyBytes::new(py, vk.raw_bytes()).unbind(),
    ))
}

/// Encodes a raw SLH-DSA `4n`-byte private key into RFC 9909 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
#[pyfunction]
fn slh_dsa_private_to_pkcs8_pem(
    py: Python<'_>,
    algorithm: &str,
    raw_sk: &[u8],
) -> PyResult<Py<PyString>> {
    let alg = parse_rfc9909_alg(algorithm)?;
    let sk =
        AgileSigningKey::from_raw(SecurityPolicy::Permissive, alg, raw_sk).map_err(map_key_err)?;
    let pem = SecretString(rfc9909::encode_pkcs8_pem(&sk).map_err(map_serialization_err)?);
    Ok(PyString::new(py, &pem).unbind())
}

/// Decodes an RFC 9909 PKCS#8 PEM private key, returning `(algorithm_name, raw_sk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn slh_dsa_private_from_pkcs8_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9909::decode_pkcs8_pem(pol, pem).map_err(map_serialization_err)?;
    Ok((
        sk.algorithm().name(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

/// Encodes a raw SLH-DSA `4n`-byte private key into RFC 9909 PKCS#8 DER bytes.
#[pyfunction]
fn slh_dsa_private_to_pkcs8_der(
    py: Python<'_>,
    algorithm: &str,
    raw_sk: &[u8],
) -> PyResult<Py<PyBytes>> {
    let alg = parse_rfc9909_alg(algorithm)?;
    let sk =
        AgileSigningKey::from_raw(SecurityPolicy::Permissive, alg, raw_sk).map_err(map_key_err)?;
    let der = SecretVec(rfc9909::encode_pkcs8_der(&sk).map_err(map_serialization_err)?);
    Ok(PyBytes::new(py, &der).unbind())
}

/// Decodes an RFC 9909 PKCS#8 DER private key, returning `(algorithm_name, raw_sk_bytes)`.
#[pyfunction]
#[pyo3(signature = (der, *, policy = "cryptrec_category3_plus"))]
fn slh_dsa_private_from_pkcs8_der(
    py: Python<'_>,
    der: &[u8],
    policy: &str,
) -> PyResult<(&'static str, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9909::decode_pkcs8_der(pol, der).map_err(map_serialization_err)?;
    Ok((
        sk.algorithm().name(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

/// Native Rust extension module `quantaegis._native` (free-threaded / no-GIL safe).
///
/// The native layer zeroizes its own copies of secret material on every exit path, but Python
/// `bytes` / `str` objects holding secrets (keys, seeds, shared secrets, PEM text) are immutable
/// and owned by the Python allocator, so this library cannot zeroize them.
#[pymodule(name = "_native", gil_used = false)]
fn native_module(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    // Exception hierarchy
    m.add("QuantAegisError", py.get_type::<QuantAegisError>())?;
    m.add("VerificationError", py.get_type::<VerificationError>())?;
    m.add("InvalidKeyError", py.get_type::<InvalidKeyError>())?;
    m.add(
        "InvalidCiphertextError",
        py.get_type::<InvalidCiphertextError>(),
    )?;
    m.add("DecryptionError", py.get_type::<DecryptionError>())?;
    m.add(
        "PolicyViolationError",
        py.get_type::<PolicyViolationError>(),
    )?;
    m.add("SerializationError", py.get_type::<SerializationError>())?;
    m.add(
        "UnsupportedAlgorithmError",
        py.get_type::<UnsupportedAlgorithmError>(),
    )?;
    // Primitives & Hybrids
    m.add("MlKem512", py.get_type::<PyMlKem512>())?;
    m.add("MlKem768", py.get_type::<PyMlKem768>())?;
    m.add("MlKem1024", py.get_type::<PyMlKem1024>())?;
    m.add("MlDsa44", py.get_type::<PyMlDsa44>())?;
    m.add("MlDsa65", py.get_type::<PyMlDsa65>())?;
    m.add("MlDsa87", py.get_type::<PyMlDsa87>())?;
    m.add("MlDsaMuHasher", py.get_type::<PyMlDsaMuHasher>())?;
    m.add("SlhDsaShake128s", py.get_type::<PySlhDsaShake128s>())?;
    m.add("SlhDsaShake128f", py.get_type::<PySlhDsaShake128f>())?;
    m.add("SlhDsaShake192s", py.get_type::<PySlhDsaShake192s>())?;
    m.add("SlhDsaShake192f", py.get_type::<PySlhDsaShake192f>())?;
    m.add("SlhDsaShake256s", py.get_type::<PySlhDsaShake256s>())?;
    m.add("SlhDsaShake256f", py.get_type::<PySlhDsaShake256f>())?;
    m.add("XWing", py.get_type::<PyXWing>())?;
    m.add("MlDsa65Ed25519", py.get_type::<PyMlDsa65Ed25519>())?;
    // Hazardous deterministic KEM internals (re-exported only via `quantaegis.hazmat`)
    m.add("_HazmatMlKem512", py.get_type::<PyHazmatMlKem512>())?;
    m.add("_HazmatMlKem768", py.get_type::<PyHazmatMlKem768>())?;
    m.add("_HazmatMlKem1024", py.get_type::<PyHazmatMlKem1024>())?;
    m.add("_HazmatXWing", py.get_type::<PyHazmatXWing>())?;
    // Commercial Migration & Crypto-Agility SDK
    m.add("Envelope", py.get_type::<PyEnvelope>())?;
    m.add(
        "EnvelopeStreamSealer",
        py.get_type::<PyEnvelopeStreamSealer>(),
    )?;
    m.add(
        "EnvelopeStreamOpener",
        py.get_type::<PyEnvelopeStreamOpener>(),
    )?;
    m.add("HpkeBase", py.get_type::<PyHpkeBase>())?;
    m.add(
        "CmsAuthEnvelopedData",
        py.get_type::<PyCmsAuthEnvelopedData>(),
    )?;
    m.add("AgileKem", py.get_type::<PyAgileKem>())?;
    m.add("AgileSignature", py.get_type::<PyAgileSignature>())?;
    m.add("KemKeyring", py.get_type::<PyKemKeyring>())?;
    m.add("SignatureKeyring", py.get_type::<PySignatureKeyring>())?;
    // FIPS 202
    m.add_function(wrap_pyfunction!(sha3_256, m)?)?;
    m.add_function(wrap_pyfunction!(sha3_512, m)?)?;
    m.add_function(wrap_pyfunction!(shake128, m)?)?;
    m.add_function(wrap_pyfunction!(shake256, m)?)?;
    // RFC 9935 (ML-KEM PEM & DER)
    m.add_function(wrap_pyfunction!(ml_kem_public_to_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_public_from_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_public_to_spki_der, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_public_from_spki_der, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_seed_to_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_private_from_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_seed_to_pkcs8_der, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_private_from_pkcs8_der, m)?)?;
    // RFC 9881 (ML-DSA PEM & DER)
    m.add_function(wrap_pyfunction!(ml_dsa_public_to_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_public_from_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_public_to_spki_der, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_public_from_spki_der, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_seed_to_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_private_from_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_seed_to_pkcs8_der, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_private_from_pkcs8_der, m)?)?;
    // RFC 9909 (SLH-DSA PEM & DER)
    m.add_function(wrap_pyfunction!(slh_dsa_public_to_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_public_from_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_public_to_spki_der, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_public_from_spki_der, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_private_to_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_private_from_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_private_to_pkcs8_der, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_private_from_pkcs8_der, m)?)?;
    Ok(())
}
