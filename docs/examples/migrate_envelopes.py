from quantaegis import Envelope, PolicyViolationError, SecurityPolicy

transition = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS
hybrid_only = SecurityPolicy.HYBRID_REQUIRED

# Stand in for an existing stored record and its recipient key.
old_public, old_secret = Envelope.generate_keypair("ml-kem-768", policy=transition)
old_aad = b"order=42"
old_packet = Envelope.seal(old_public, b"ship on Friday", aad=old_aad, policy=transition)

# Write new records with X-Wing. Keep both keys available for reads.
new_public, new_secret = Envelope.generate_keypair("x-wing", policy=hybrid_only)
keyring = [new_secret, old_secret]
new_aad = b"order=43"
new_packet = Envelope.seal(
    new_public, b"ship on Monday", aad=new_aad, policy=hybrid_only
)

old_plaintext = Envelope.open_with_keyring(
    keyring, old_packet, aad=old_aad, policy=transition
)
assert old_plaintext == b"ship on Friday"
assert Envelope.open_with_keyring(
    keyring, new_packet, aad=new_aad, policy=transition
) == b"ship on Monday"
print("Read both records during migration")

# Re-encrypt the authenticated old record and check the replacement before saving it.
replacement = Envelope.seal(new_public, old_plaintext, aad=old_aad, policy=hybrid_only)
assert Envelope.open(
    new_secret, replacement, aad=old_aad, policy=hybrid_only
) == old_plaintext
print("Re-encrypted the old record with X-Wing")

try:
    Envelope.open_with_keyring(keyring, old_packet, aad=old_aad, policy=hybrid_only)
except PolicyViolationError:
    print("Rejected the original ML-KEM envelope after cutover")
else:
    raise AssertionError("Expected the hybrid-only policy to reject the old envelope")
