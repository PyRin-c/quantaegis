from quantaegis import DecryptionError, Envelope

# Recipient
public_key, secret_key = Envelope.generate_keypair("ml-kem-768")

# Sender
order_id = b"order=42"
packet = Envelope.seal(public_key, b"ship on Friday", aad=order_id)

# Recipient
message = Envelope.open(secret_key, packet, aad=order_id)
assert message == b"ship on Friday"
print(message.decode())

# This check demonstrates the wrong-AAD case for a locally generated packet.
try:
    Envelope.open(secret_key, packet, aad=b"order=99")
except DecryptionError:
    print("Rejected a different order ID")
else:
    raise AssertionError("Unexpected success with different AAD")
