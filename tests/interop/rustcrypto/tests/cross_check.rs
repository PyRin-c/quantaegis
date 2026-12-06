//! Live operation and key exchange tests against the pinned RustCrypto crates.

use ml_dsa::{Generate as _, Keypair};
use ml_kem::kem::{Decapsulate, Decapsulator, Encapsulate, Kem as _, KeyExport};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use quantaegis_core::Signature as _;
use quantaegis_hybrid::xwing;
use quantaegis_sdk::{
    AgilePublicKey, AgileSecretKey, AgileSigningKey, AgileSigningKeyPair, AgileVerifyingKey,
    KemAlgorithm, SecurityPolicy, SignatureAlgorithm, rfc9881, rfc9935,
};

const POLICY: SecurityPolicy = SecurityPolicy::Permissive;
const MSG: &[u8] = b"QuantAegis RustCrypto interoperability\x00\xff";
const CONTEXT: &[u8] = b"qa\x00interop";
const CONTEXTS: [&[u8]; 2] = [b"", CONTEXT];
// Public test seeds for testing the SDK's seed-only exporters.
const D: [u8; 32] = [0x12; 32];
const Z: [u8; 32] = [0x34; 32];
const XI: [u8; 32] = [0x56; 32];
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn export_kem<K: DecodePublicKey, D: DecodePrivateKey>(
    qa_public: &AgilePublicKey,
    seed: &[u8; 64],
) -> TestResult<[(K, D); 2]> {
    let alg = qa_public.algorithm();
    Ok([
        (
            K::from_public_key_der(&rfc9935::encode_spki_der(qa_public)?)?,
            D::from_pkcs8_der(&rfc9935::encode_pkcs8_seed_der(alg, seed)?)?,
        ),
        (
            K::from_public_key_pem(&rfc9935::encode_spki_pem(qa_public)?)?,
            D::from_pkcs8_pem(&rfc9935::encode_pkcs8_seed_pem(alg, seed)?)?,
        ),
    ])
}

fn import_kem(
    public: &impl EncodePublicKey,
    private: &impl EncodePrivateKey,
) -> TestResult<[(AgilePublicKey, AgileSecretKey); 2]> {
    Ok([
        (
            rfc9935::decode_spki_der(POLICY, public.to_public_key_der()?.as_bytes())?,
            rfc9935::decode_pkcs8_der(POLICY, private.to_pkcs8_der()?.as_bytes())?,
        ),
        (
            rfc9935::decode_spki_pem(POLICY, &public.to_public_key_pem(LineEnding::LF)?)?,
            rfc9935::decode_pkcs8_pem(POLICY, &private.to_pkcs8_pem(LineEnding::CRLF)?)?,
        ),
    ])
}

macro_rules! kem_test {
    ($module:ident, $variant:ident) => {
        #[test]
        fn $module() -> TestResult {
            use ml_kem::$module::{Ciphertext, DecapsulationKey, EncapsulationKey, $variant};

            let alg = KemAlgorithm::$variant;
            let mut seed = [0; 64];
            seed[..32].copy_from_slice(&D);
            seed[32..].copy_from_slice(&Z);
            let (public, _) = quantaegis_ml_kem::$module::hazmat::keygen_internal(&D, &Z);
            let qa_public = AgilePublicKey::from_raw(POLICY, alg, public.as_bytes())?;
            let qa_private =
                rfc9935::decode_pkcs8_der(POLICY, &rfc9935::encode_pkcs8_seed_der(alg, &seed)?)?;

            for (public, private) in
                export_kem::<EncapsulationKey, DecapsulationKey>(&qa_public, &seed)?
            {
                let (ct, secret) = public.encapsulate();
                assert!(
                    qa_private.decaps(POLICY, &ct)?.expose_secret() == secret.as_slice(),
                    "RustCrypto -> QuantAegis shared secret mismatch"
                );
                assert!(
                    private.decapsulate(&ct) == secret,
                    "RustCrypto PKCS#8 import mismatch"
                );

                let mut tampered = ct;
                tampered[0] ^= 1;
                let rejected = private.decapsulate(&tampered);
                assert!(
                    rejected != secret
                        && qa_private.decaps(POLICY, &tampered)?.expose_secret()
                            == rejected.as_slice(),
                    "implicit rejection mismatch"
                );
            }

            let (peer_private, peer_public) = $variant::generate_keypair();
            for (public, private) in import_kem(&peer_public, &peer_private)? {
                assert_eq!(public.algorithm(), alg);
                assert_eq!(private.algorithm(), alg);
                let (ct, secret) = public.encaps(POLICY)?;
                let ct = Ciphertext::try_from(ct.as_slice())?;
                assert!(
                    secret.expose_secret() == peer_private.decapsulate(&ct).as_slice(),
                    "QuantAegis -> RustCrypto shared secret mismatch"
                );
                assert!(
                    secret.expose_secret() == private.decaps(POLICY, &ct)?.expose_secret(),
                    "QuantAegis PKCS#8 import mismatch"
                );
            }
            Ok(())
        }
    };
}

kem_test!(ml_kem_512, MlKem512);
kem_test!(ml_kem_768, MlKem768);
kem_test!(ml_kem_1024, MlKem1024);

fn export_dsa<V: DecodePublicKey, S: DecodePrivateKey>(
    qa_public: &AgileVerifyingKey,
) -> TestResult<[(V, S); 2]> {
    let alg = qa_public.algorithm();
    Ok([
        (
            V::from_public_key_der(&rfc9881::encode_spki_der(qa_public)?)?,
            S::from_pkcs8_der(&rfc9881::encode_pkcs8_seed_der(alg, &XI)?)?,
        ),
        (
            V::from_public_key_pem(&rfc9881::encode_spki_pem(qa_public)?)?,
            S::from_pkcs8_pem(&rfc9881::encode_pkcs8_seed_pem(alg, &XI)?)?,
        ),
    ])
}

fn import_dsa(
    public: &impl EncodePublicKey,
    private: &impl EncodePrivateKey,
) -> TestResult<[(AgileVerifyingKey, AgileSigningKey); 2]> {
    Ok([
        (
            rfc9881::decode_spki_der(POLICY, public.to_public_key_der()?.as_bytes())?,
            rfc9881::decode_pkcs8_der(POLICY, private.to_pkcs8_der()?.as_bytes())?,
        ),
        (
            rfc9881::decode_spki_pem(POLICY, &public.to_public_key_pem(LineEnding::LF)?)?,
            rfc9881::decode_pkcs8_pem(POLICY, &private.to_pkcs8_pem(LineEnding::CRLF)?)?,
        ),
    ])
}

macro_rules! dsa_test {
    ($module:ident, $variant:ident) => {
        #[test]
        fn $module() -> TestResult {
            type Peer = ml_dsa::$variant;
            use quantaegis_ml_dsa::{$module as qa, $variant};

            let alg = SignatureAlgorithm::$variant;
            let keys = AgileSigningKeyPair::from_seed(POLICY, alg, &XI)?;
            let qa_public = qa::VerifyingKey::from_bytes(keys.verifying.raw_bytes())?;
            let exports = export_dsa::<ml_dsa::VerifyingKey<Peer>, ml_dsa::SigningKey<Peer>>(
                &keys.verifying,
            )?;
            for ((public, private), ctx) in exports.into_iter().zip(CONTEXTS) {
                let sig = keys.signing.sign(POLICY, MSG, ctx)?;
                let sig = ml_dsa::Signature::<Peer>::try_from(sig.raw_bytes())?;
                assert!(
                    public.verify_with_context(MSG, ctx, &sig),
                    "RustCrypto SPKI import mismatch"
                );
                assert!(
                    !public.verify_with_context(b"changed", ctx, &sig),
                    "RustCrypto accepted a changed message"
                );

                let sig = private.expanded_key().sign_deterministic(MSG, ctx)?;
                let sig = qa::Signature::from_bytes(&sig.encode())?;
                $variant::verify(&qa_public, MSG, ctx, &sig)?;
            }

            let private = ml_dsa::SigningKey::<Peer>::generate();
            let public = private.verifying_key();
            let imports = import_dsa(&public, &private)?;
            for ((imported_public, imported_private), ctx) in imports.into_iter().zip(CONTEXTS) {
                assert_eq!(imported_public.algorithm(), alg);
                assert_eq!(imported_private.algorithm(), alg);
                let sig = private.expanded_key().sign_deterministic(MSG, ctx)?;
                let sig = qa::Signature::from_bytes(&sig.encode())?;
                let imported_public = qa::VerifyingKey::from_bytes(imported_public.raw_bytes())?;
                $variant::verify(&imported_public, MSG, ctx, &sig)?;
                assert!(
                    $variant::verify(&imported_public, b"changed", ctx, &sig).is_err(),
                    "QuantAegis accepted a changed message"
                );

                let sig = imported_private.sign(POLICY, MSG, ctx)?;
                let sig = ml_dsa::Signature::<Peer>::try_from(sig.raw_bytes())?;
                assert!(
                    public.verify_with_context(MSG, ctx, &sig),
                    "QuantAegis PKCS#8 import mismatch"
                );
            }
            Ok(())
        }
    };
}

dsa_test!(ml_dsa_44, MlDsa44);
dsa_test!(ml_dsa_65, MlDsa65);
dsa_test!(ml_dsa_87, MlDsa87);

#[test]
fn xwing_raw_keys_and_ciphertexts() -> TestResult {
    // The two revisions share these raw encodings and the successful KEM path.
    let (local_public, local_private) = xwing::hazmat::keygen_derand(&XI);
    let peer_public = x_wing::EncapsulationKey::try_from(local_public.as_bytes().as_slice())?;
    let (ct, secret) = peer_public.encapsulate();
    let raw_ct = xwing::Ciphertext::from_bytes(&ct)?;
    let local_secret = xwing::hazmat::decaps_internal(&local_private, &raw_ct)?;
    assert!(
        local_secret.expose_secret() == secret.as_slice(),
        "RustCrypto -> QuantAegis X-Wing mismatch"
    );

    let (peer_private, _) = x_wing::XWingKem::generate_keypair();
    let peer_public = peer_private.encapsulation_key().to_bytes();
    let peer_public = AgilePublicKey::from_raw(POLICY, KemAlgorithm::XWing, &peer_public)?;
    let (ct, secret) = peer_public.encaps(POLICY)?;
    let ct = x_wing::Ciphertext::try_from(ct.as_slice())?;
    assert!(
        secret.expose_secret() == peer_private.decapsulate(&ct).as_slice(),
        "QuantAegis -> RustCrypto X-Wing mismatch"
    );

    // Compare public-key derivation from a shared test seed as a separate encoding check.
    let peer_private = x_wing::DecapsulationKey::from(XI);
    assert_eq!(
        peer_private.encapsulation_key().to_bytes().as_slice(),
        local_public.as_bytes()
    );
    Ok(())
}
