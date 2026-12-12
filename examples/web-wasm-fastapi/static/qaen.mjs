/** The demo uses native Wasm for QAEN v1 KEM, KDF and AES-256-GCM. */

const FIXED_HEADER_LEN = 10;
const KEM_NAMES = new Set(["X-Wing", "ML-KEM-768"]);

export function requireNativeEnvelope(qa) {
  if (
    typeof qa?.AgileKem?.publicFromRaw !== "function" ||
    typeof qa?.AgileKem?.secretFromRaw !== "function" ||
    typeof qa?.Envelope?.seal !== "function" ||
    typeof qa?.Envelope?.open !== "function" ||
    typeof qa?.Envelope?.inspect !== "function"
  ) {
    throw new Error("The demo requires native Wasm Envelope and AgileKem. Install @quantaegis/wasm@0.2.0 with npm ci or rebuild the checkout Wasm.");
  }
}

export function sealQaenV1(qa, kemName, recipientEk, plaintextBytes, callerAadBytes) {
  requireNativeEnvelope(qa);
  if (!KEM_NAMES.has(kemName)) {
    throw new Error(`Unsupported KEM for demo suite: ${kemName}`);
  }

  const publicKey = qa.AgileKem.publicFromRaw(kemName, recipientEk, { policy: "permissive" });
  const envelope = qa.Envelope.seal(publicKey, plaintextBytes, {
    aad: callerAadBytes,
    aead: "aes-256-gcm",
    policy: "permissive",
  });
  const header = qa.Envelope.inspect(envelope);
  const headerLen = FIXED_HEADER_LEN + header.kemCtLen;
  return {
    envelope,
    kemCtLen: header.kemCtLen,
    aeadCtLen: envelope.length - headerLen,
    kemName: header.kem,
  };
}

export function openQaenV1(qa, kemName, recipientDk, envelope, callerAadBytes) {
  requireNativeEnvelope(qa);
  const header = qa.Envelope.inspect(envelope);
  if (!KEM_NAMES.has(kemName) || header.kem !== kemName || header.aead !== "AES-256-GCM") {
    throw new Error("Envelope does not match the requested demo suite");
  }

  const secretKey = qa.AgileKem.secretFromRaw(kemName, recipientDk, { policy: "permissive" });
  try {
    return qa.Envelope.open(secretKey, envelope, {
      aad: callerAadBytes,
      policy: "permissive",
    });
  } finally {
    secretKey.fill(0);
  }
}
