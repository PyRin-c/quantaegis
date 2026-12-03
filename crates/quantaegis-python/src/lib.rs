//! `PyO3` Python bindings (`quantaegis._native`) for:
//! - **FIPS 202**: SHA3-256, SHA3-512, SHAKE128, SHAKE256
//! - **FIPS 203**: ML-KEM-512, ML-KEM-768, ML-KEM-1024
//! - **FIPS 204**: ML-DSA-44, ML-DSA-65, ML-DSA-87
//! - **CFRG Hybrid**: X-Wing (`ML-KEM-768` + `X25519`)
//! - **Commercial Migration SDK**: `Envelope` (KEM + AEAD + Policy + Keyring rotation) and
//!   **RFC 9935** / **RFC 9881** SPKI / PKCS#8 PEM codecs.
//!
//! All heavy cryptographic operations release the Python GIL via `Python::detach`.

use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use quantaegis_core::{CryptoRng, Error, Kem, Result as QaResult, Signature, Zeroize};
use quantaegis_hybrid::{MlDsa65Ed25519, XWing, mldsa65_ed25519, xwing};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024, ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_sdk::{
    AeadAlgorithm, AgileKeyPair, AgilePublicKey, AgileSecretKey, AgileSigningKey,
    AgileVerifyingKey, Envelope, KemAlgorithm, SecurityPolicy, SignatureAlgorithm, rfc9881,
    rfc9909, rfc9935,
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
    "Raised when a PQC key, ciphertext, parameter, policy, or RNG operation fails."
);

/// Operating system CSPRNG adapter implementing [`quantaegis_core::CryptoRng`].
struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> QaResult<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

fn map_qa_err(err: Error) -> PyErr {
    QuantAegisError::new_err(err.to_string())
}

fn exact_bytes<const N: usize>(bytes: &[u8], name: &str) -> PyResult<[u8; N]> {
    bytes.try_into().map_err(|_| {
        QuantAegisError::new_err(format!(
            "invalid {name} length: expected {N}, got {}",
            bytes.len()
        ))
    })
}

fn parse_policy(name: &str) -> PyResult<SecurityPolicy> {
    match name.to_ascii_lowercase().as_str() {
        "permissive" => Ok(SecurityPolicy::Permissive),
        "nist_post_2030" => Ok(SecurityPolicy::NistPost2030),
        "cryptrec_category3_plus" => Ok(SecurityPolicy::CryptrecCategory3Plus),
        "hybrid_required" => Ok(SecurityPolicy::HybridRequired),
        _ => Err(QuantAegisError::new_err(format!(
            "unknown security policy: {name}"
        ))),
    }
}

fn parse_kem_alg(name: &str) -> PyResult<KemAlgorithm> {
    match name.to_ascii_lowercase().as_str() {
        "ml-kem-512" | "ml_kem_512" => Ok(KemAlgorithm::MlKem512),
        "ml-kem-768" | "ml_kem_768" => Ok(KemAlgorithm::MlKem768),
        "ml-kem-1024" | "ml_kem_1024" => Ok(KemAlgorithm::MlKem1024),
        "x-wing" | "xwing" => Ok(KemAlgorithm::XWing),
        _ => Err(QuantAegisError::new_err(format!(
            "unknown KEM algorithm: {name}"
        ))),
    }
}

fn parse_aead_alg(name: &str) -> PyResult<AeadAlgorithm> {
    match name.to_ascii_lowercase().as_str() {
        "aes-256-gcm" | "aes_256_gcm" => Ok(AeadAlgorithm::Aes256Gcm),
        "chacha20-poly1305" | "chacha20_poly1305" => Ok(AeadAlgorithm::ChaCha20Poly1305),
        _ => Err(QuantAegisError::new_err(format!(
            "unknown AEAD algorithm: {name}"
        ))),
    }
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

/// Computes `SHAKE128(data, output_len * 8)`.
#[pyfunction]
fn shake128<'py>(py: Python<'py>, data: &[u8], output_len: usize) -> Bound<'py, PyBytes> {
    let out = py.detach(|| {
        let mut buf = vec![0u8; output_len];
        Shake128::xof(data, &mut buf);
        buf
    });
    PyBytes::new(py, &out)
}

/// Computes `SHAKE256(data, output_len * 8)`.
#[pyfunction]
fn shake256<'py>(py: Python<'py>, data: &[u8], output_len: usize) -> Bound<'py, PyBytes> {
    let out = py.detach(|| {
        let mut buf = vec![0u8; output_len];
        Shake256::xof(data, &mut buf);
        buf
    });
    PyBytes::new(py, &out)
}

macro_rules! define_py_ml_kem {
    (
        py_name: $py_name:ident,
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
                let (ek, dk) = py
                    .detach(|| {
                        let mut rng = OsRng;
                        $rust_kem::keygen(&mut rng)
                    })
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
                let (ct, ss) = py
                    .detach(|| {
                        let parsed_ek = $rust_mod::EncapsulationKey::from_bytes(ek)?;
                        let mut rng = OsRng;
                        $rust_kem::encaps(&parsed_ek, &mut rng)
                    })
                    .map_err(map_qa_err)?;
                Ok((
                    PyBytes::new(py, ct.as_bytes()).unbind(),
                    PyBytes::new(py, ss.expose_secret()).unbind(),
                ))
            }

            /// Validates `dk` per FIPS 203 Section 7.3 and decapsulates `ct` with constant-time
            /// implicit rejection (`FIPS 203, Algorithm 21`).
            #[staticmethod]
            fn decaps(py: Python<'_>, dk: &[u8], ct: &[u8]) -> PyResult<Py<PyBytes>> {
                let ss = py
                    .detach(|| {
                        let parsed_dk = $rust_mod::DecapsulationKey::from_bytes(dk)?;
                        let parsed_ct = $rust_mod::Ciphertext::from_bytes(ct)?;
                        $rust_kem::decaps(&parsed_dk, &parsed_ct)
                    })
                    .map_err(map_qa_err)?;
                Ok(PyBytes::new(py, ss.expose_secret()).unbind())
            }

            /// Validates an encapsulation key per FIPS 203 Section 7.2.
            #[staticmethod]
            fn validate_ek(ek: &[u8]) -> PyResult<()> {
                let _ = $rust_mod::EncapsulationKey::from_bytes(ek).map_err(map_qa_err)?;
                Ok(())
            }

            /// Validates a decapsulation key per FIPS 203 Section 7.3.
            #[staticmethod]
            fn validate_dk(dk: &[u8]) -> PyResult<()> {
                let _ = $rust_mod::DecapsulationKey::from_bytes(dk).map_err(map_qa_err)?;
                Ok(())
            }

            /// Deterministic `ML-KEM.KeyGen_internal(d, z)` (`FIPS 203, Algorithm 16`) for KAT testing.
            #[staticmethod]
            fn keygen_derand(
                py: Python<'_>,
                d: &[u8],
                z: &[u8],
            ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let d_arr = exact_bytes::<32>(d, "d")?;
                let z_arr = exact_bytes::<32>(z, "z")?;
                let (ek, dk) = py.detach(|| $rust_mod::hazmat::keygen_internal(&d_arr, &z_arr));
                Ok((
                    PyBytes::new(py, ek.as_bytes()).unbind(),
                    PyBytes::new(py, dk.expose_bytes()).unbind(),
                ))
            }

            /// Deterministic `ML-KEM.Encaps_internal(ek, m)` (`FIPS 203, Algorithm 17`) for KAT testing.
            #[staticmethod]
            fn encaps_derand(
                py: Python<'_>,
                ek: &[u8],
                m: &[u8],
            ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let m_arr = exact_bytes::<32>(m, "m")?;
                let (ct, ss) = py
                    .detach(|| -> QaResult<_> {
                        let parsed_ek = $rust_mod::EncapsulationKey::from_bytes(ek)?;
                        Ok($rust_mod::hazmat::encaps_internal(&parsed_ek, &m_arr))
                    })
                    .map_err(map_qa_err)?;
                Ok((
                    PyBytes::new(py, ct.as_bytes()).unbind(),
                    PyBytes::new(py, ss.expose_secret()).unbind(),
                ))
            }
        }
    };
}

define_py_ml_kem! {
    py_name: PyMlKem512,
    rust_mod: ml_kem_512,
    rust_kem: MlKem512,
    doc: "NIST FIPS 203 ML-KEM-512 (NIST Security Category 1).",
}

define_py_ml_kem! {
    py_name: PyMlKem768,
    rust_mod: ml_kem_768,
    rust_kem: MlKem768,
    doc: "NIST FIPS 203 ML-KEM-768 (NIST Security Category 3).",
}

define_py_ml_kem! {
    py_name: PyMlKem1024,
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

    /// Deterministic encapsulation seed length in bytes (`64`).
    #[classattr]
    pub const ENCAPS_SEED_LEN: usize = xwing::ENCAPS_SEED_LEN;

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
        let (ct, ss) = py
            .detach(|| {
                let parsed_ek = xwing::EncapsulationKey::from_bytes(ek)?;
                let mut rng = OsRng;
                XWing::encaps(&parsed_ek, &mut rng)
            })
            .map_err(map_qa_err)?;
        Ok((
            PyBytes::new(py, ct.as_bytes()).unbind(),
            PyBytes::new(py, ss.expose_secret()).unbind(),
        ))
    }

    /// Decapsulates an X-Wing ciphertext `ct` using the 32-byte root seed `dk`.
    #[staticmethod]
    fn decaps(py: Python<'_>, dk: &[u8], ct: &[u8]) -> PyResult<Py<PyBytes>> {
        let ss = py
            .detach(|| {
                let parsed_dk = xwing::DecapsulationKey::from_bytes(dk)?;
                let parsed_ct = xwing::Ciphertext::from_bytes(ct)?;
                XWing::decaps(&parsed_dk, &parsed_ct)
            })
            .map_err(map_qa_err)?;
        Ok(PyBytes::new(py, ss.expose_secret()).unbind())
    }

    /// Validates an X-Wing encapsulation key (1216 bytes + FIPS 203 Section 7.2 check).
    #[staticmethod]
    fn validate_ek(ek: &[u8]) -> PyResult<()> {
        let _ = xwing::EncapsulationKey::from_bytes(ek).map_err(map_qa_err)?;
        Ok(())
    }

    /// Deterministic `GenerateKeyPairDerand(sk)` for KAT testing.
    #[staticmethod]
    fn keygen_derand(py: Python<'_>, sk: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let sk_arr = exact_bytes::<32>(sk, "sk")?;
        let (ek, dk) = py.detach(|| xwing::hazmat::keygen_derand(&sk_arr));
        Ok((
            PyBytes::new(py, ek.as_bytes()).unbind(),
            PyBytes::new(py, dk.expose_bytes()).unbind(),
        ))
    }

    /// Deterministic `EncapsulateDerand(ek, eseed)` for KAT testing.
    #[staticmethod]
    fn encaps_derand(
        py: Python<'_>,
        ek: &[u8],
        eseed: &[u8],
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let eseed_arr = exact_bytes::<64>(eseed, "eseed")?;
        let (ct, ss) = py
            .detach(|| -> QaResult<_> {
                let parsed_ek = xwing::EncapsulationKey::from_bytes(ek)?;
                xwing::hazmat::encaps_derand(&parsed_ek, &eseed_arr)
            })
            .map_err(map_qa_err)?;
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
    #[staticmethod]
    #[pyo3(signature = (algorithm = "x-wing", policy = "cryptrec_category3_plus"))]
    fn generate_keypair(
        py: Python<'_>,
        algorithm: &str,
        policy: &str,
    ) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
        let alg = parse_kem_alg(algorithm)?;
        let pol = parse_policy(policy)?;
        let (pk_bytes, mut sk_bytes) = py
            .detach(|| -> QaResult<_> {
                let kp = AgileKeyPair::generate(pol, alg)?;
                Ok((kp.public.to_wire_bytes(), kp.secret.expose_wire_bytes()))
            })
            .map_err(map_qa_err)?;
        let res = (
            PyBytes::new(py, &pk_bytes).unbind(),
            PyBytes::new(py, &sk_bytes).unbind(),
        );
        sk_bytes.zeroize();
        Ok(res)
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
        let ct = py
            .detach(|| -> QaResult<_> {
                let pk = AgilePublicKey::from_wire_bytes(pol, public_key)?;
                Envelope::seal(pol, &pk, aead_alg, plaintext, aad)
            })
            .map_err(map_qa_err)?;
        Ok(PyBytes::new(py, &ct).unbind())
    }

    /// Decrypts `envelope` with `secret_key` (agile wire bytes) under `policy`.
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
        let pt = py
            .detach(|| -> QaResult<_> {
                let sk = AgileSecretKey::from_wire_bytes(pol, secret_key)?;
                Envelope::open(pol, &sk, envelope, aad)
            })
            .map_err(map_qa_err)?;
        Ok(PyBytes::new(py, &pt).unbind())
    }

    /// Decrypts `envelope` using a keyring of agile secret keys for zero-downtime key rotation.
    #[staticmethod]
    #[pyo3(signature = (secret_keys, envelope, *, aad = None, policy = "cryptrec_category3_plus"))]
    fn open_with_keyring(
        py: Python<'_>,
        mut secret_keys: Vec<Vec<u8>>,
        envelope: &[u8],
        aad: Option<&[u8]>,
        policy: &str,
    ) -> PyResult<Py<PyBytes>> {
        let pol = parse_policy(policy)?;
        let aad = aad.unwrap_or(&[]);
        let res = py.detach(|| -> QaResult<_> {
            let mut parsed = Vec::with_capacity(secret_keys.len());
            for raw in &mut secret_keys {
                let parse_res = AgileSecretKey::from_wire_bytes(pol, raw);
                raw.zeroize();
                parsed.push(parse_res?);
            }
            let refs: Vec<&AgileSecretKey> = parsed.iter().collect();
            Envelope::open_with_keyring(pol, &refs, envelope, aad)
        });
        for raw in &mut secret_keys {
            raw.zeroize();
        }
        let pt = res.map_err(map_qa_err)?;
        Ok(PyBytes::new(py, &pt).unbind())
    }

    /// Inspects `(kem_name, aead_name, kem_ct_len)` from an envelope header without decrypting.
    #[staticmethod]
    fn inspect(envelope: &[u8]) -> PyResult<(String, String, usize)> {
        let hdr = Envelope::inspect(envelope).map_err(map_qa_err)?;
        Ok((
            hdr.kem.name().to_string(),
            hdr.aead.name().to_string(),
            hdr.kem_ct_len,
        ))
    }
}

/// Encodes a raw ML-KEM encapsulation key into RFC 9935 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
#[pyfunction]
fn ml_kem_public_to_spki_pem(algorithm: &str, raw_ek: &[u8]) -> PyResult<String> {
    let alg = parse_kem_alg(algorithm)?;
    let pk =
        AgilePublicKey::from_raw(SecurityPolicy::Permissive, alg, raw_ek).map_err(map_qa_err)?;
    rfc9935::encode_spki_pem(&pk).map_err(map_qa_err)
}

/// Decodes an RFC 9935 SPKI PEM public key, returning `(algorithm_name, raw_ek_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_kem_public_from_spki_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(String, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let pk = rfc9935::decode_spki_pem(pol, pem).map_err(map_qa_err)?;
    Ok((
        pk.algorithm().name().to_string(),
        PyBytes::new(py, pk.raw_bytes()).unbind(),
    ))
}

/// Encodes an ML-KEM 64-byte `(d || z)` seed into RFC 9935 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
#[pyfunction]
fn ml_kem_seed_to_pkcs8_pem(algorithm: &str, seed: &[u8]) -> PyResult<String> {
    let alg = parse_kem_alg(algorithm)?;
    let seed_arr = exact_bytes::<64>(seed, "seed")?;
    rfc9935::encode_pkcs8_seed_pem(alg, &seed_arr).map_err(map_qa_err)
}

/// Decodes an RFC 9935 PKCS#8 PEM ML-KEM private key, returning `(algorithm_name, expanded_dk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_kem_private_from_pkcs8_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(String, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9935::decode_pkcs8_pem(pol, pem).map_err(map_qa_err)?;
    Ok((
        sk.algorithm().name().to_string(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

fn parse_sig_alg(name: &str) -> PyResult<SignatureAlgorithm> {
    match name.to_ascii_lowercase().as_str() {
        "ml-dsa-44" | "mldsa44" | "ml_dsa_44" => Ok(SignatureAlgorithm::MlDsa44),
        "ml-dsa-65" | "mldsa65" | "ml_dsa_65" => Ok(SignatureAlgorithm::MlDsa65),
        "ml-dsa-87" | "mldsa87" | "ml_dsa_87" => Ok(SignatureAlgorithm::MlDsa87),
        "slh-dsa-shake-128s" | "slh_dsa_shake_128s" => Ok(SignatureAlgorithm::SlhDsaShake128s),
        "slh-dsa-shake-128f" | "slh_dsa_shake_128f" => Ok(SignatureAlgorithm::SlhDsaShake128f),
        "slh-dsa-shake-192s" | "slh_dsa_shake_192s" => Ok(SignatureAlgorithm::SlhDsaShake192s),
        "slh-dsa-shake-192f" | "slh_dsa_shake_192f" => Ok(SignatureAlgorithm::SlhDsaShake192f),
        "slh-dsa-shake-256s" | "slh_dsa_shake_256s" => Ok(SignatureAlgorithm::SlhDsaShake256s),
        "slh-dsa-shake-256f" | "slh_dsa_shake_256f" => Ok(SignatureAlgorithm::SlhDsaShake256f),
        "mldsa65-ed25519-sha512" | "mldsa65-ed25519" | "ml_dsa_65_ed25519" => {
            Ok(SignatureAlgorithm::MlDsa65Ed25519)
        }
        _ => Err(QuantAegisError::new_err(format!(
            "unknown signature algorithm: {name}"
        ))),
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

            /// Generates a fresh `(pk, sk)` keypair using the OS CSPRNG.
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

            /// Derives a `(pk, sk)` keypair deterministically from a 32-byte FIPS 204 seed `xi`.
            #[staticmethod]
            fn from_seed(py: Python<'_>, seed: &[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
                let mut seed_arr = exact_bytes::<32>(seed, "seed")?;
                let (vk, sk) = py.detach(|| $scheme::from_seed(&seed_arr));
                seed_arr.zeroize();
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
                let sig = py
                    .detach(|| -> QaResult<_> {
                        let parsed_sk = $mod_name::SigningKey::from_bytes(sk)?;
                        let mut rng = OsRng;
                        $scheme::sign(&parsed_sk, msg, ctx, &mut rng)
                    })
                    .map_err(map_qa_err)?;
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
                let sig = py
                    .detach(|| -> QaResult<_> {
                        let parsed_sk = $mod_name::SigningKey::from_bytes(sk)?;
                        $scheme::sign_deterministic(&parsed_sk, msg, ctx)
                    })
                    .map_err(map_qa_err)?;
                Ok(PyBytes::new(py, sig.as_bytes()).unbind())
            }

            /// Verifies `sig` over `msg` and optional context `ctx`; raises `QuantAegisError` if invalid.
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
                py.detach(|| -> QaResult<()> {
                    let parsed_vk = $mod_name::VerifyingKey::from_bytes(pk)?;
                    let parsed_sig = $mod_name::Signature::from_bytes(sig)?;
                    $scheme::verify(&parsed_vk, msg, ctx, &parsed_sig)
                })
                .map_err(map_qa_err)
            }
        }
    };
}

define_py_ml_dsa!(PyMlDsa44, "MlDsa44", MlDsa44, ml_dsa_44);
define_py_ml_dsa!(PyMlDsa65, "MlDsa65", MlDsa65, ml_dsa_65);
define_py_ml_dsa!(PyMlDsa87, "MlDsa87", MlDsa87, ml_dsa_87);

/// Encodes a raw ML-DSA verifying key into RFC 9881 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
#[pyfunction]
fn ml_dsa_public_to_spki_pem(algorithm: &str, raw_pk: &[u8]) -> PyResult<String> {
    let alg = parse_sig_alg(algorithm)?;
    let vk =
        AgileVerifyingKey::from_raw(SecurityPolicy::Permissive, alg, raw_pk).map_err(map_qa_err)?;
    rfc9881::encode_spki_pem(&vk).map_err(map_qa_err)
}

/// Decodes an RFC 9881 SPKI PEM verifying key, returning `(algorithm_name, raw_pk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_dsa_public_from_spki_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(String, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let vk = rfc9881::decode_spki_pem(pol, pem).map_err(map_qa_err)?;
    Ok((
        vk.algorithm().name().to_string(),
        PyBytes::new(py, vk.raw_bytes()).unbind(),
    ))
}

/// Encodes an ML-DSA 32-byte seed `xi` into RFC 9881 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
#[pyfunction]
fn ml_dsa_seed_to_pkcs8_pem(algorithm: &str, seed: &[u8]) -> PyResult<String> {
    let alg = parse_sig_alg(algorithm)?;
    let mut seed_arr = exact_bytes::<32>(seed, "seed")?;
    let pem = rfc9881::encode_pkcs8_seed_pem(alg, &seed_arr).map_err(map_qa_err)?;
    seed_arr.zeroize();
    Ok(pem)
}

/// Decodes an RFC 9881 PKCS#8 PEM ML-DSA private key, returning `(algorithm_name, expanded_sk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn ml_dsa_private_from_pkcs8_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(String, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9881::decode_pkcs8_pem(pol, pem).map_err(map_qa_err)?;
    Ok((
        sk.algorithm().name().to_string(),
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
        let mut seed_arr = exact_bytes::<64>(seed, "seed")?;
        let (vk, sk) = py.detach(|| MlDsa65Ed25519::from_seed(&seed_arr));
        seed_arr.zeroize();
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
        let sig = py
            .detach(|| -> QaResult<_> {
                let parsed_sk = mldsa65_ed25519::SigningKey::from_bytes(sk)?;
                let mut rng = OsRng;
                MlDsa65Ed25519::sign(&parsed_sk, msg, ctx, &mut rng)
            })
            .map_err(map_qa_err)?;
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
        let sig = py
            .detach(|| -> QaResult<_> {
                let parsed_sk = mldsa65_ed25519::SigningKey::from_bytes(sk)?;
                MlDsa65Ed25519::sign_deterministic(&parsed_sk, msg, ctx)
            })
            .map_err(map_qa_err)?;
        Ok(PyBytes::new(py, sig.as_bytes()).unbind())
    }

    /// Verifies `sig` over `msg` and `ctx` (requires both ML-DSA-65 and Ed25519 to pass).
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
        py.detach(|| -> QaResult<()> {
            let parsed_vk = mldsa65_ed25519::VerifyingKey::from_bytes(pk)?;
            let parsed_sig = mldsa65_ed25519::Signature::from_bytes(sig)?;
            MlDsa65Ed25519::verify(&parsed_vk, msg, ctx, &parsed_sig)
        })
        .map_err(map_qa_err)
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
                let sig_vec = py
                    .detach(|| -> QaResult<Vec<u8>> {
                        let parsed_sk = $mod_name::SigningKey::from_bytes(sk)?;
                        let mut boxed = vec![0u8; $mod_name::SIG_LEN].into_boxed_slice();
                        let arr: &mut [u8; $mod_name::SIG_LEN] = boxed
                            .as_mut()
                            .try_into()
                            .map_err(|_| Error::InvalidLength {
                                expected: $mod_name::SIG_LEN,
                                actual: 0,
                            })?;
                        let mut rng = OsRng;
                        parsed_sk.sign_into(msg, ctx, &mut rng, arr)?;
                        Ok(boxed.into_vec())
                    })
                    .map_err(map_qa_err)?;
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
                let sig_vec = py
                    .detach(|| -> QaResult<Vec<u8>> {
                        let parsed_sk = $mod_name::SigningKey::from_bytes(sk)?;
                        let mut boxed = vec![0u8; $mod_name::SIG_LEN].into_boxed_slice();
                        let arr: &mut [u8; $mod_name::SIG_LEN] = boxed
                            .as_mut()
                            .try_into()
                            .map_err(|_| Error::InvalidLength {
                                expected: $mod_name::SIG_LEN,
                                actual: 0,
                            })?;
                        parsed_sk.sign_deterministic_into(msg, ctx, arr)?;
                        Ok(boxed.into_vec())
                    })
                    .map_err(map_qa_err)?;
                Ok(PyBytes::new(py, &sig_vec).unbind())
            }

            /// Verifies `sig` over `msg` and optional `ctx`; raises `QuantAegisError` if invalid.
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
                py.detach(|| -> QaResult<()> {
                    let parsed_vk = $mod_name::VerifyingKey::from_bytes(pk)?;
                    parsed_vk.verify_bytes(msg, ctx, sig)
                })
                .map_err(map_qa_err)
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

/// Encodes a raw SLH-DSA verifying key into RFC 9909 SPKI PEM (`-----BEGIN PUBLIC KEY-----`).
#[pyfunction]
fn slh_dsa_public_to_spki_pem(algorithm: &str, raw_pk: &[u8]) -> PyResult<String> {
    let alg = parse_sig_alg(algorithm)?;
    let vk =
        AgileVerifyingKey::from_raw(SecurityPolicy::Permissive, alg, raw_pk).map_err(map_qa_err)?;
    rfc9909::encode_spki_pem(&vk).map_err(map_qa_err)
}

/// Decodes an RFC 9909 SPKI PEM verifying key, returning `(algorithm_name, raw_pk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn slh_dsa_public_from_spki_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(String, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let vk = rfc9909::decode_spki_pem(pol, pem).map_err(map_qa_err)?;
    Ok((
        vk.algorithm().name().to_string(),
        PyBytes::new(py, vk.raw_bytes()).unbind(),
    ))
}

/// Encodes a raw SLH-DSA `4n`-byte private key into RFC 9909 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
#[pyfunction]
fn slh_dsa_private_to_pkcs8_pem(algorithm: &str, raw_sk: &[u8]) -> PyResult<String> {
    let alg = parse_sig_alg(algorithm)?;
    let sk =
        AgileSigningKey::from_raw(SecurityPolicy::Permissive, alg, raw_sk).map_err(map_qa_err)?;
    rfc9909::encode_pkcs8_pem(&sk).map_err(map_qa_err)
}

/// Decodes an RFC 9909 PKCS#8 PEM private key, returning `(algorithm_name, raw_sk_bytes)`.
#[pyfunction]
#[pyo3(signature = (pem, *, policy = "cryptrec_category3_plus"))]
fn slh_dsa_private_from_pkcs8_pem(
    py: Python<'_>,
    pem: &str,
    policy: &str,
) -> PyResult<(String, Py<PyBytes>)> {
    let pol = parse_policy(policy)?;
    let sk = rfc9909::decode_pkcs8_pem(pol, pem).map_err(map_qa_err)?;
    Ok((
        sk.algorithm().name().to_string(),
        PyBytes::new(py, sk.expose_raw_bytes()).unbind(),
    ))
}

/// Native Rust extension module `quantaegis._native` (free-threaded / no-GIL safe).
#[pymodule(gil_used = false)]
fn _native(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("QuantAegisError", py.get_type::<QuantAegisError>())?;
    m.add("MlKem512", py.get_type::<PyMlKem512>())?;
    m.add("MlKem768", py.get_type::<PyMlKem768>())?;
    m.add("MlKem1024", py.get_type::<PyMlKem1024>())?;
    m.add("MlDsa44", py.get_type::<PyMlDsa44>())?;
    m.add("MlDsa65", py.get_type::<PyMlDsa65>())?;
    m.add("MlDsa87", py.get_type::<PyMlDsa87>())?;
    m.add("SlhDsaShake128s", py.get_type::<PySlhDsaShake128s>())?;
    m.add("SlhDsaShake128f", py.get_type::<PySlhDsaShake128f>())?;
    m.add("SlhDsaShake192s", py.get_type::<PySlhDsaShake192s>())?;
    m.add("SlhDsaShake192f", py.get_type::<PySlhDsaShake192f>())?;
    m.add("SlhDsaShake256s", py.get_type::<PySlhDsaShake256s>())?;
    m.add("SlhDsaShake256f", py.get_type::<PySlhDsaShake256f>())?;
    m.add("XWing", py.get_type::<PyXWing>())?;
    m.add("MlDsa65Ed25519", py.get_type::<PyMlDsa65Ed25519>())?;
    m.add("Envelope", py.get_type::<PyEnvelope>())?;
    m.add_function(wrap_pyfunction!(sha3_256, m)?)?;
    m.add_function(wrap_pyfunction!(sha3_512, m)?)?;
    m.add_function(wrap_pyfunction!(shake128, m)?)?;
    m.add_function(wrap_pyfunction!(shake256, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_public_to_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_public_from_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_seed_to_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_kem_private_from_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_public_to_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_public_from_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_seed_to_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(ml_dsa_private_from_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_public_to_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_public_from_spki_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_private_to_pkcs8_pem, m)?)?;
    m.add_function(wrap_pyfunction!(slh_dsa_private_from_pkcs8_pem, m)?)?;
    Ok(())
}
