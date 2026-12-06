from quantaegis import (
    AgileKem,
    Envelope,
    MlKem768,
    ml_kem_public_from_spki_pem,
    ml_kem_public_to_spki_pem,
)

# The recipient exports a raw public key for distribution as SPKI PEM.
raw_public, raw_secret = MlKem768.keygen()
recipient_pem = ml_kem_public_to_spki_pem("ml-kem-768", raw_public)

# The sender loads a trusted copy of the PEM and adapts the key for Envelope.
algorithm, raw_public = ml_kem_public_from_spki_pem(recipient_pem)
recipient = AgileKem.public_from_raw(algorithm, raw_public)
assert AgileKem.public_to_raw(recipient) == raw_public
packet = Envelope.seal(recipient, b"ship on Friday", aad=b"order=42")

# The recipient adapts the private key locally and recovers the message.
secret = AgileKem.secret_from_raw("ml-kem-768", raw_secret)
assert Envelope.open(secret, packet, aad=b"order=42") == b"ship on Friday"
print("Opened an envelope addressed to an imported SPKI key")
