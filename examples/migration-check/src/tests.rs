//! Compare the simulation with direct SDK operations.
use super::*;
use check::{
    CONTEXT, Format,
    Outcome::{Pass, Reject, Unknown},
    Reason::*,
    Record,
};
use input::Keys;
use quantaegis_core::Error;
use quantaegis_sdk::{
    AeadAlgorithm::Aes256Gcm, AgileKeyPair, AgileSigningKeyPair, Envelope, KemAlgorithm::*,
    SecurityPolicy::*, SignatureAlgorithm::*,
};
use zeroize::Zeroizing;

const POLICIES: [SecurityPolicy; 4] = [
    Permissive,
    NistPost2030,
    CryptrecCategory3Plus,
    HybridRequired,
];
const AAD: &[u8] = b"private-id";
const DATA: &[u8] = b"sensitive-content";

fn recipient(key: &AgileKeyPair) -> Keys {
    Keys {
        recipient: Some(Zeroizing::new(key.secret.expose_wire_bytes())),
        trusted: None,
    }
}

#[test]
fn kem_creation_and_existing_open_match_sdk_across_policies() -> Result<()> {
    for alg in [MlKem512, MlKem768, MlKem1024, XWing] {
        let kp = AgileKeyPair::generate(Permissive, alg)?;
        let envelope = Envelope::seal(Permissive, &kp.public, Aes256Gcm, DATA, AAD)?;
        let record = Record {
            format: Format::Bare,
            envelope: &envelope,
            aad: AAD,
        };
        for policy in POLICIES {
            let result = record.check(&recipient(&kp), policy);
            assert_eq!(result.create_kem == Pass, policy.validate_kem(alg).is_ok());
            assert_eq!(
                result.open == Pass,
                Envelope::open(policy, &kp.secret, &envelope, AAD)
                    .map(Zeroizing::new)
                    .is_ok()
            );
            assert_eq!(result.verify, Unknown(NoSignature));
            assert_eq!(result.read, result.open);
        }
    }
    Ok(())
}

#[test]
fn detached_signature_matches_sdk_and_blocks_open_on_policy_error() -> Result<()> {
    let kp = AgileKeyPair::generate(HYBRID, XWing)?;
    let envelope = Envelope::seal(HYBRID, &kp.public, Aes256Gcm, DATA, AAD)?;
    for alg in [MlDsa44, MlDsa65, MlDsa87, MlDsa65Ed25519] {
        let signer = AgileSigningKeyPair::generate(Permissive, alg)?;
        let sig = signer.signing.sign(Permissive, &envelope, CONTEXT)?;
        let wire = sig.to_wire_bytes();
        let record = Record {
            format: Format::Signed(&wire),
            envelope: &envelope,
            aad: AAD,
        };
        let mut keys = recipient(&kp);
        keys.trusted = Some(Zeroizing::new(signer.verifying.to_wire_bytes()));
        for policy in POLICIES {
            let result = record.check(&keys, policy);
            let verified = signer
                .verifying
                .verify(policy, &envelope, CONTEXT, &sig)
                .is_ok();
            assert_eq!(
                result.create_signature == Pass,
                policy.validate_signature(alg).is_ok()
            );
            assert_eq!(result.verify == Pass, verified);
            assert_eq!(result.open, if verified { Pass } else { Unknown(Blocked) });
            assert_eq!(result.read == Pass, verified);
        }
    }
    Ok(())
}

#[test]
fn key_import_distinguishes_unknown_wire_values_from_damage() -> Result<()> {
    let kp = AgileKeyPair::generate(HYBRID, XWing)?;
    let signer = AgileSigningKeyPair::generate(HYBRID, frame::ALGORITHM)?;
    let secret = Zeroizing::new(kp.secret.expose_wire_bytes());
    let verifier = signer.verifying.to_wire_bytes();
    let env = Envelope::seal(HYBRID, &kp.public, Aes256Gcm, DATA, AAD)?;
    let sig = signer.signing.sign(HYBRID, &env, CONTEXT)?.to_wire_bytes();
    let record = Record {
        format: Format::Signed(&sig),
        envelope: &env,
        aad: AAD,
    };
    for (offset, sdk_error, status) in [
        (4, Error::UnsupportedVersion, Unknown(Unsupported)),
        (5, Error::UnsupportedAlgorithm, Unknown(Unsupported)),
    ] {
        let mut sk = secret.clone();
        let mut vk = verifier.clone();
        sk[offset] = 0xff;
        vk[offset] = 0xff;
        assert_eq!(
            quantaegis_sdk::AgileSecretKey::from_wire_bytes(HYBRID, &sk).err(),
            Some(sdk_error)
        );
        assert_eq!(
            quantaegis_sdk::AgileVerifyingKey::from_wire_bytes(HYBRID, &vk).err(),
            Some(sdk_error)
        );
        let keys = Keys {
            recipient: Some(sk),
            trusted: Some(Zeroizing::new(verifier.clone())),
        };
        let r = record.check(&keys, HYBRID);
        assert_eq!((r.open, r.verify, r.read), (status, Pass, status));
        let keys = Keys {
            recipient: Some(secret.clone()),
            trusted: Some(Zeroizing::new(vk)),
        };
        let r = record.check(&keys, HYBRID);
        assert_eq!(
            (r.open, r.verify, r.read),
            (Unknown(Blocked), status, status)
        );
    }
    let mut keys = Keys {
        recipient: Some(secret),
        trusted: Some(Zeroizing::new(verifier)),
    };
    keys.recipient.as_mut().ok_or("missing test key")?.pop();
    assert_eq!(record.check(&keys, HYBRID).open, Reject(InvalidKey));
    keys.trusted.as_mut().ok_or("missing test key")?.pop();
    let checks = record.check(&keys, HYBRID);
    assert_eq!(
        (checks.open, checks.verify),
        (Unknown(Blocked), Reject(InvalidKey))
    );
    Ok(())
}

#[test]
fn composite_errors_follow_envelope_open_after_signature_gate() -> Result<()> {
    let kp = AgileKeyPair::generate(Permissive, MlKem768)?;
    let other = AgileKeyPair::generate(HYBRID, XWing)?;
    let mut env = Envelope::seal(Permissive, &kp.public, Aes256Gcm, DATA, AAD)?;
    env[8..10].copy_from_slice(&1087_u16.to_be_bytes());
    let signer = AgileSigningKeyPair::generate(HYBRID, frame::ALGORITHM)?;
    let sig = signer.signing.sign(HYBRID, &env, CONTEXT)?.to_wire_bytes();
    for format in [Format::Bare, Format::Signed(&sig)] {
        let record = Record {
            format,
            envelope: &env,
            aad: AAD,
        };
        for (key, policy, expected) in [
            (
                &kp,
                CryptrecCategory3Plus,
                Error::InvalidLength {
                    expected: 1088,
                    actual: 1087,
                },
            ),
            (
                &other,
                CryptrecCategory3Plus,
                Error::InvalidDecapsulationKey,
            ),
            (&kp, HYBRID, Error::PolicyViolation),
        ] {
            assert_eq!(
                Envelope::open(policy, &key.secret, &env, AAD)
                    .map(Zeroizing::new)
                    .err(),
                Some(expected)
            );
            let mut keys = recipient(key);
            keys.trusted = Some(Zeroizing::new(signer.verifying.to_wire_bytes()));
            let checks = record.check(&keys, policy);
            assert_eq!(checks.open, expected.into());
            assert_eq!(checks.read, checks.open);
            keys.recipient = None;
            assert_eq!(
                record.check(&keys, policy).read,
                if policy == HYBRID {
                    Reject(Policy)
                } else {
                    Reject(Malformed)
                }
            );
        }
    }
    Ok(())
}

#[test]
fn vault_requires_valid_inner_frame_even_after_authenticated_open() -> Result<()> {
    let kp = AgileKeyPair::generate(HYBRID, XWing)?;
    let signer = AgileSigningKeyPair::generate(HYBRID, frame::ALGORITHM)?;
    let mut keys = recipient(&kp);
    keys.trusted = Some(Zeroizing::new(signer.verifying.to_wire_bytes()));
    let mut wrong_frame = frame::sign(AAD, DATA, &signer.signing)?;
    wrong_frame.push(0);
    let wrong_id = frame::sign(b"another-id", DATA, &signer.signing)?;
    for bytes in [DATA, wrong_frame.as_slice(), wrong_id.as_slice()] {
        let envelope = Envelope::seal(HYBRID, &kp.public, Aes256Gcm, bytes, AAD)?;
        let result = Record {
            format: Format::Vault,
            envelope: &envelope,
            aad: AAD,
        }
        .check(&keys, HYBRID);
        assert_eq!(result.open, Pass);
        assert_eq!(result.verify, Reject(VaultFrameOrSignature));
        assert_eq!(result.read, result.verify);
    }
    Ok(())
}

#[test]
fn detached_failure_never_reaches_recipient_or_authentication() -> Result<()> {
    let kp = AgileKeyPair::generate(HYBRID, XWing)?;
    let signer = AgileSigningKeyPair::generate(HYBRID, frame::ALGORITHM)?;
    let mut envelope = Envelope::seal(HYBRID, &kp.public, Aes256Gcm, DATA, AAD)?;
    let sig = signer
        .signing
        .sign(HYBRID, &envelope, CONTEXT)?
        .to_wire_bytes();
    *envelope.last_mut().ok_or("empty envelope")? ^= 1;
    let mut keys = recipient(&kp);
    keys.trusted = Some(Zeroizing::new(signer.verifying.to_wire_bytes()));
    for bytes in [sig.as_slice(), b"", b"junk"] {
        let result = Record {
            format: Format::Signed(bytes),
            envelope: &envelope,
            aad: AAD,
        }
        .check(&keys, HYBRID);
        assert_eq!(result.open, Unknown(Blocked));
        assert_ne!(result.verify, Pass);
        assert_eq!(result.read, result.verify);
    }
    Ok(())
}

fn batch(input: &[u8]) -> Result<report::Report> {
    let mut report = report::Report::default();
    input::scan(
        input,
        "qaen",
        &Keys::default(),
        &mut report,
        [Permissive, HYBRID],
    )?;
    Ok(report)
}

#[test]
fn input_is_strict_and_count_is_bounded() -> Result<()> {
    for bytes in [
        b"".as_slice(),
        b"\n",
        b"- +0",
        b"- 0",
        b"00 00 00",
        b"- \xff",
        b"- 00\n\n",
        b"- 00\r",
        b"- 00\r\r\n",
    ] {
        assert!(batch(bytes).is_err());
    }
    let accepted = batch(&b"- 00\r\n".repeat(256))?;
    assert!(accepted.human([Permissive, HYBRID]).contains("records=256"));
    assert!(batch(&b"- 00\n".repeat(257)).is_err());
    Ok(())
}

#[test]
fn line_field_and_total_limits_are_independent() {
    use std::io::Read;

    let mut bytes = vec![b'0'; 2_300_000];
    let mut remaining = &bytes[..];
    assert!(
        input::scan(
            &mut remaining,
            "qaen",
            &Keys::default(),
            &mut report::Report::default(),
            [Permissive, HYBRID]
        )
        .is_err()
    );
    assert_eq!(bytes.len() - remaining.len(), 2_220_001);
    // Reuse the same zero digits for the oversized field, then a valid line.
    bytes[..2].copy_from_slice(b"- ");
    let field_len = 2 + 2 * 1_053_816 + 1;
    bytes[field_len - 1] = b'\n';
    assert!(batch(&bytes[..field_len]).is_err());

    let line_len = 2 + 2 * 1_048_576 + 1;
    bytes[line_len - 1] = b'\n';
    let line = &bytes[..line_len];
    // Feed eight identical lines, keeping the final slice to check exact consumption.
    let pair = || line.chain(line);
    let mut last = line;
    let total = pair()
        .chain(pair())
        .chain(pair())
        .chain(line)
        .chain(&mut last);
    assert!(
        input::scan(
            total,
            "qaen",
            &Keys::default(),
            &mut report::Report::default(),
            [Permissive, HYBRID]
        )
        .is_err()
    );
    assert_eq!(line_len * 8 - last.len(), 16 * 1024 * 1024 + 1);
}

#[test]
fn demo_is_reproducible_and_counts_only_new_losses() -> Result<()> {
    let mut report = report::Report::default();
    let policies = [CryptrecCategory3Plus, HYBRID];
    input::demo(&mut report, policies)?;
    assert_eq!(report.exit(), 1);
    assert!(
        report
            .human(policies)
            .starts_with("records=3 lost_reads=2 ")
    );
    let mut second = report::Report::default();
    input::demo(&mut second, policies)?;
    assert_eq!(report.usage.json()?, second.usage.json()?);
    let mut inverse = report::Report::default();
    input::demo(&mut inverse, [HYBRID, CryptrecCategory3Plus])?;
    assert_eq!(inverse.exit(), 2);
    assert!(
        inverse
            .human([HYBRID, CryptrecCategory3Plus])
            .starts_with("records=3 lost_reads=0 ")
    );
    Ok(())
}
