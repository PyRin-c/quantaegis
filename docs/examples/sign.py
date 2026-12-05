from quantaegis import MlDsa65, VerificationError

verify_key, signing_key = MlDsa65.keygen()
manifest = b"release=1.0"
context = b"release-manifest-v1"
signature = MlDsa65.sign(signing_key, manifest, ctx=context)

# Recipient
MlDsa65.verify(verify_key, manifest, signature, ctx=context)
print("Verified signature")

try:
    MlDsa65.verify(verify_key, b"release=2.0", signature, ctx=context)
except VerificationError:
    print("Rejected modified manifest")
else:
    raise AssertionError("Unexpected success with a different message")
