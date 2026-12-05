from quantaegis import AgileSignature, PolicyViolationError, SecurityPolicy

transition = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
hybrid_only = SecurityPolicy.HYBRID_REQUIRED
context = b"release-manifest-v1"

old_verify, old_sign = AgileSignature.generate_keypair("ml-dsa-65", policy=transition)
old_manifest = b"release=1.0"
old_signature = AgileSignature.sign(
    old_sign, old_manifest, ctx=context, policy=transition
)

new_verify, new_sign = AgileSignature.generate_keypair(
    "mldsa65-ed25519-sha512", policy=hybrid_only
)
new_manifest = b"release=2.0"
new_signature = AgileSignature.sign(
    new_sign, new_manifest, ctx=context, policy=hybrid_only
)

# Distribute the updated set of trusted verification keys before the cutover.
trusted_keys = [new_verify, old_verify]
for manifest, signature in (
    (old_manifest, old_signature),
    (new_manifest, new_signature),
):
    algorithm = AgileSignature.verify_with_keyring(
        trusted_keys, manifest, signature, ctx=context, policy=transition
    )
    print(f"Verified with {algorithm}")

AgileSignature.verify_with_keyring(
    trusted_keys, new_manifest, new_signature, ctx=context, policy=hybrid_only
)
try:
    AgileSignature.verify_with_keyring(
        trusted_keys, old_manifest, old_signature, ctx=context, policy=hybrid_only
    )
except PolicyViolationError:
    print("Rejected the earlier ML-DSA-only signature after cutover")
else:
    raise AssertionError("Expected the hybrid-only policy to reject the old signature")
