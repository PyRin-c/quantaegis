/**
 * QAEN v1 envelope helper for the Web/Wasm <-> FastAPI demo.
 *
 * Uses native `@quantaegis/wasm` (`qa.Envelope` + `qa.AgileKem`, ABI v2 / v0.2.0+) whenever
 * available — executing KEM, SHAKE256 KDF, AEAD, and linear-memory zeroization entirely inside
 * WASM without WebCrypto — and falls back to the `@quantaegis/wasm@0.1.1` + WebCrypto AES-256-GCM
 * bridge when running against published `0.1.1` npm artifacts.
 *
 * Wire format (`crates/quantaegis-sdk/src/envelope.rs`):
 *   magic("QAEN", 4B) || version(0x01, 1B) || kem_wire_id(u16 BE)
 *   || aead_wire_id(0x01 = AES-256-GCM, 1B) || kem_ct_len(u16 BE)
 *   || kem_ct || aead_ct_with_tag16
 *
 * KDF:
 *   SHAKE256("quantaegis-sdk-envelope-v1" || header || shared_secret[32], 44)
 *   -> key = derived[0..32], nonce = derived[32..44]
 *
 * Bound AAD:
 *   header || u64_be(caller_aad.length) || caller_aad
 *
 * Memory hygiene note:
 *   - Native `@quantaegis/wasm` (`qa.Envelope` / `qa.AgileKem`, `QUANTAEGIS_DEMO_LOCAL=1` / 0.2.0+):
 *     plaintext, secret keys, shared secrets, derived AEAD keys/nonces, and the 128 KiB shadow
 *     stack are zeroized inside WASM on every exit path.
 *   - Fallback (`@quantaegis/wasm@0.1.1` + WebCrypto): KEM encapsulation/decapsulation wipes its
 *     secret WASM heap buffers and shadow stack, while published `0.1.1` releases `qa.shake256()`
 *     buffers via `freePublic` without `scrubStack()`. JS-owned secret `Uint8Array` buffers are
 *     wiped with `.fill(0)` in `finally` blocks. WebCrypto internal `CryptoKey` storage and JS/DOM
 *     strings are outside JS zeroization scope.
 */

const textEncoder = new TextEncoder();

export const QAEN_MAGIC = Uint8Array.from([0x51, 0x41, 0x45, 0x4e]); // "QAEN"
export const QAEN_VERSION = 0x01;
export const FIXED_HEADER_LEN = 10;
export const AEAD_TAG_LEN = 16;
export const AEAD_WIRE_ID_AES_256_GCM = 0x01;
export const KDF_DOMAIN = textEncoder.encode("quantaegis-sdk-envelope-v1");

export const KEM_SPECS = Object.freeze({
  "X-Wing": Object.freeze({ wireId: 0x0201, ekLen: 1216, ctLen: 1120 }),
  "ML-KEM-768": Object.freeze({ wireId: 0x0102, ekLen: 1184, ctLen: 1088 }),
});

const WIRE_ID_TO_KEM = new Map([
  [0x0201, "X-Wing"],
  [0x0102, "ML-KEM-768"],
]);

/**
 * Build the QAEN v1 header (`"QAEN" || 0x01 || kem_id || 0x01 || ct_len || kem_ct`).
 * @param {string} kemName
 * @param {Uint8Array} kemCt
 * @returns {Uint8Array}
 */
export function buildQaenHeader(kemName, kemCt) {
  const spec = KEM_SPECS[kemName];
  if (!spec) {
    throw new Error(`Unsupported KEM for demo suite: ${kemName}`);
  }
  if (!(kemCt instanceof Uint8Array) || kemCt.length !== spec.ctLen) {
    throw new Error(`Invalid ${kemName} ciphertext length: expected ${spec.ctLen}`);
  }

  const header = new Uint8Array(FIXED_HEADER_LEN + kemCt.length);
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  header.set(QAEN_MAGIC, 0);
  header[4] = QAEN_VERSION;
  view.setUint16(5, spec.wireId, false);
  header[7] = AEAD_WIRE_ID_AES_256_GCM;
  view.setUint16(8, kemCt.length, false);
  header.set(kemCt, FIXED_HEADER_LEN);
  return header;
}

/**
 * Build bound AAD: `header || u64_be(callerAad.length) || callerAad`.
 * @param {Uint8Array} headerBytes
 * @param {Uint8Array} callerAad
 * @returns {Uint8Array}
 */
export function buildBoundAad(headerBytes, callerAad) {
  const out = new Uint8Array(headerBytes.length + 8 + callerAad.length);
  out.set(headerBytes, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(headerBytes.length, BigInt(callerAad.length), false);
  out.set(callerAad, headerBytes.length + 8);
  return out;
}

/**
 * Derive `(key[32], nonce[12])` using SHAKE256("quantaegis-sdk-envelope-v1" || header || ss, 44).
 * Callers must clear the returned `key` and `nonce` buffers with `.fill(0)` in `finally`.
 *
 * @param {any} qa Initialized `@quantaegis/wasm` handle
 * @param {Uint8Array} headerBytes
 * @param {Uint8Array} sharedSecret
 * @returns {{ key: Uint8Array, nonce: Uint8Array }}
 */
export function deriveAeadKeyAndNonce(qa, headerBytes, sharedSecret) {
  if (!(sharedSecret instanceof Uint8Array) || sharedSecret.length !== 32) {
    throw new Error("sharedSecret must be 32 bytes");
  }
  const kdfInput = new Uint8Array(KDF_DOMAIN.length + headerBytes.length + sharedSecret.length);
  let derived = null;
  try {
    kdfInput.set(KDF_DOMAIN, 0);
    kdfInput.set(headerBytes, KDF_DOMAIN.length);
    kdfInput.set(sharedSecret, KDF_DOMAIN.length + headerBytes.length);
    // Note: published npm `@quantaegis/wasm@0.1.1` releases `qa.shake256()` WASM buffers via
    // `freePublic` without `scrubStack()`, while the current `main` checkout (`QUANTAEGIS_DEMO_LOCAL=1`)
    // wipes them via `freeSecret` + `scrubStack()`. JS-owned buffers are always wiped below.
    derived = qa.shake256(kdfInput, 44);
    const key = derived.slice(0, 32);
    const nonce = derived.slice(32, 44);
    return { key, nonce };
  } finally {
    kdfInput.fill(0);
    if (derived) derived.fill(0);
  }
}

/**
 * Seal a QAEN v1 envelope from an already-computed `(kemCt, sharedSecret)` pair.
 * Does NOT zeroize caller's `sharedSecret` (caller owns its lifecycle).
 *
 * @param {any} qa
 * @param {"X-Wing" | "ML-KEM-768"} kemName
 * @param {Uint8Array} kemCt
 * @param {Uint8Array} sharedSecret
 * @param {Uint8Array} plaintextBytes
 * @param {Uint8Array} callerAadBytes
 */
export async function sealQaenV1WithKemOutput(
  qa,
  kemName,
  kemCt,
  sharedSecret,
  plaintextBytes,
  callerAadBytes,
) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable (requires Secure Context / HTTPS or localhost)");
  }
  const header = buildQaenHeader(kemName, kemCt);
  const boundAad = buildBoundAad(header, callerAadBytes);
  let key = null;
  let nonce = null;
  try {
    ({ key, nonce } = deriveAeadKeyAndNonce(qa, header, sharedSecret));
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      key,
      { name: "AES-GCM" },
      false, // non-extractable
      ["encrypt"],
    );
    key.fill(0);
    const encryptedBuf = await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: boundAad,
        tagLength: 128,
      },
      cryptoKey,
      plaintextBytes,
    );
    const aeadCt = new Uint8Array(encryptedBuf);
    const envelope = new Uint8Array(header.length + aeadCt.length);
    envelope.set(header, 0);
    envelope.set(aeadCt, header.length);
    return {
      envelope,
      headerLen: header.length,
      kemCtLen: kemCt.length,
      aeadCtLen: aeadCt.length,
      kemName,
      aeadName: "AES-256-GCM",
      backend: "webcrypto-bridge",
    };
  } finally {
    if (key) key.fill(0);
    if (nonce) nonce.fill(0);
  }
}

/**
 * Seal a QAEN v1 envelope using native `@quantaegis/wasm` (`qa.Envelope` + `qa.AgileKem`) when
 * available, falling back to `@quantaegis/wasm@0.1.1` + WebCrypto AES-256-GCM otherwise.
 *
 * @param {any} qa
 * @param {"X-Wing" | "ML-KEM-768"} kemName
 * @param {Uint8Array} recipientEk
 * @param {Uint8Array} plaintextBytes
 * @param {Uint8Array} callerAadBytes
 */
export async function sealQaenV1(qa, kemName, recipientEk, plaintextBytes, callerAadBytes) {
  const spec = KEM_SPECS[kemName];
  if (!spec) {
    throw new Error(`Unsupported KEM: ${kemName}`);
  }
  if (!(recipientEk instanceof Uint8Array) || recipientEk.length !== spec.ekLen) {
    throw new Error(`Invalid ${kemName} encapsulation key length: expected ${spec.ekLen}`);
  }

  if (qa?.Envelope && qa?.AgileKem) {
    const publicKey = qa.AgileKem.publicFromRaw(kemName, recipientEk, { policy: "permissive" });
    const envelope = qa.Envelope.seal(publicKey, plaintextBytes, {
      aad: callerAadBytes,
      aead: "aes-256-gcm",
      policy: "permissive",
    });
    const hdr = qa.Envelope.inspect(envelope);
    const headerLen = FIXED_HEADER_LEN + hdr.kemCtLen;
    return {
      envelope,
      headerLen,
      kemCtLen: hdr.kemCtLen,
      aeadCtLen: envelope.length - headerLen,
      kemName: hdr.kem,
      aeadName: hdr.aead,
      backend: "native-wasm",
    };
  }

  const kemApi = kemName === "X-Wing" ? qa.XWing : qa.MlKem768;
  const { ct, sharedSecret } = kemApi.encaps(recipientEk);
  try {
    return await sealQaenV1WithKemOutput(
      qa,
      kemName,
      ct,
      sharedSecret,
      plaintextBytes,
      callerAadBytes,
    );
  } finally {
    sharedSecret.fill(0);
  }
}

/**
 * Inspect a QAEN v1 envelope header without decrypting.
 * @param {Uint8Array} envelope
 */
export function inspectQaenV1(envelope) {
  if (!(envelope instanceof Uint8Array) || envelope.length < FIXED_HEADER_LEN + AEAD_TAG_LEN) {
    throw new Error("QAEN v1 envelope too short");
  }
  for (let i = 0; i < 4; i += 1) {
    if (envelope[i] !== QAEN_MAGIC[i]) {
      throw new Error("Invalid QAEN magic");
    }
  }
  if (envelope[4] !== QAEN_VERSION) {
    throw new Error(`Unsupported QAEN version: ${envelope[4]}`);
  }
  const view = new DataView(envelope.buffer, envelope.byteOffset, envelope.byteLength);
  const kemWireId = view.getUint16(5, false);
  const aeadWireId = envelope[7];
  const kemCtLen = view.getUint16(8, false);
  const headerLen = FIXED_HEADER_LEN + kemCtLen;
  if (envelope.length < headerLen + AEAD_TAG_LEN) {
    throw new Error("Truncated QAEN v1 envelope");
  }
  const kemName = WIRE_ID_TO_KEM.get(kemWireId) ?? null;
  if (!kemName || KEM_SPECS[kemName].ctLen !== kemCtLen) {
    throw new Error("Unsupported KEM or ciphertext length in QAEN v1 header");
  }
  if (aeadWireId !== AEAD_WIRE_ID_AES_256_GCM) {
    throw new Error("Unsupported AEAD in QAEN v1 header (only AES-256-GCM is supported)");
  }
  return {
    version: QAEN_VERSION,
    kemWireId,
    kemName,
    aeadWireId,
    aeadName: "AES-256-GCM",
    kemCtLen,
    headerLen,
    aeadCtLen: envelope.length - headerLen,
    totalLen: envelope.length,
  };
}

/**
 * Open a QAEN v1 envelope using native `@quantaegis/wasm` (`qa.Envelope` + `qa.AgileKem`) when
 * available, falling back to `@quantaegis/wasm@0.1.1` + WebCrypto AES-256-GCM otherwise.
 *
 * @param {any} qa
 * @param {"X-Wing" | "ML-KEM-768"} kemName
 * @param {Uint8Array} recipientDk
 * @param {Uint8Array} envelope
 * @param {Uint8Array} callerAadBytes
 * @returns {Promise<Uint8Array>}
 */
export async function openQaenV1(qa, kemName, recipientDk, envelope, callerAadBytes) {
  const info = inspectQaenV1(envelope);
  if (info.kemName !== kemName) {
    throw new Error(`KEM mismatch: envelope uses ${info.kemName}, expected ${kemName}`);
  }

  if (qa?.Envelope && qa?.AgileKem) {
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

  const headerBytes = envelope.subarray(0, info.headerLen);
  const kemCt = envelope.subarray(FIXED_HEADER_LEN, info.headerLen);
  const aeadCt = envelope.subarray(info.headerLen);
  const boundAad = buildBoundAad(headerBytes, callerAadBytes);

  const kemApi = kemName === "X-Wing" ? qa.XWing : qa.MlKem768;
  const sharedSecret = kemApi.decaps(recipientDk, kemCt);
  let key = null;
  let nonce = null;
  try {
    ({ key, nonce } = deriveAeadKeyAndNonce(qa, headerBytes, sharedSecret));
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      key,
      { name: "AES-GCM" },
      false,
      ["decrypt"],
    );
    key.fill(0);
    const decryptedBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: boundAad,
        tagLength: 128,
      },
      cryptoKey,
      aeadCt,
    );
    return new Uint8Array(decryptedBuf);
  } finally {
    sharedSecret.fill(0);
    if (key) key.fill(0);
    if (nonce) nonce.fill(0);
  }
}
