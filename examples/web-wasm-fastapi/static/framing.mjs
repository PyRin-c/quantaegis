/**
 * Canonical binary framing, strict Base64url helpers, AAD builder, and RFC 9935
 * ML-KEM-768 SPKI derivation shared with the Python FastAPI backend (`framing.py`).
 *
 * Every variable-length field is prefixed with an unsigned 32-bit big-endian
 * length so Python and JavaScript produce byte-identical signed payloads.
 */

export const CTX_KEYBUNDLE = "quantaegis-demo-keybundle-v1";
export const CTX_SUBMIT = "quantaegis-demo-submit-v1";
export const CTX_RECEIPT = "quantaegis-demo-receipt-v1";

export const SERVICE_ID = "quantaegis-secure-drop-demo";
export const KEYBUNDLE_PURPOSE = "pqc-secure-drop-key-bundle";

export const XWING_EK_LEN = 1216;
export const XWING_CT_LEN = 1120;
export const MLKEM768_EK_LEN = 1184;
export const MLKEM768_CT_LEN = 1088;
export const SHA3_256_LEN = 32;
export const CHALLENGE_RAW_LEN = 16;
export const CHALLENGE_B64U_LEN = 22;

const B64U_RE = /^[A-Za-z0-9_-]*$/;
const UUID4_LOWER_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ALLOWED_KEMS = new Set(["X-Wing", "ML-KEM-768"]);

// RFC 9935 ML-KEM-768 SubjectPublicKeyInfo ASN.1 DER prefix (22 bytes):
// SEQUENCE (1202) { SEQUENCE (11) { OID 2.16.840.1.101.3.4.4.2 }, BIT STRING (1185, 0 unused) }
const RFC9935_MLKEM768_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
  0x03, 0x04, 0x04, 0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
]);

const textEncoder = new TextEncoder();

/**
 * Encode raw bytes to standard Base64 without external dependencies.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function b64EncodeStandard(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/**
 * Encode raw bytes as canonical unpadded Base64url (RFC 4648 Section 5).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function b64uEncode(bytes) {
  if (bytes instanceof Uint8Array && typeof Uint8Array.prototype.toBase64 === "function") {
    return Uint8Array.prototype.toBase64.call(bytes, { alphabet: "base64url", omitPadding: true });
  }
  return b64EncodeStandard(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/**
 * Strictly decode canonical unpadded Base64url, rejecting padding or non-canonical bits.
 * @param {string} text
 * @param {number | null} [expectedLen]
 * @returns {Uint8Array}
 */
export function b64uDecodeStrict(text, expectedLen = null) {
  if (typeof text !== "string") {
    throw new TypeError("base64url input must be a string");
  }
  if (text.length % 4 === 1 || !B64U_RE.test(text)) {
    throw new Error("invalid base64url encoding");
  }
  const padLen = (4 - (text.length % 4)) % 4;
  const standard = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(standard);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  if (b64uEncode(out) !== text) {
    throw new Error("non-canonical base64url encoding");
  }
  if (expectedLen !== null && out.length !== expectedLen) {
    throw new Error(`expected ${expectedLen} bytes, got ${out.length}`);
  }
  return out;
}

/**
 * Convert bytes to lowercase hex.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Convert lowercase/uppercase hex string to bytes.
 * @param {string} hex
 * @param {number | null} [expectedLen]
 * @returns {Uint8Array}
 */
export function hexToBytes(hex, expectedLen = null) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  if (expectedLen !== null && out.length !== expectedLen) {
    throw new Error(`expected ${expectedLen} bytes, got ${out.length}`);
  }
  return out;
}

/**
 * Constant-time-style byte array equality helper for public hashes / keys.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Validate canonical lowercase UUIDv4.
 * @param {string} value
 * @returns {boolean}
 */
export function isValidLowercaseUuid4(value) {
  return typeof value === "string" && UUID4_LOWER_RE.test(value);
}

/**
 * Validate canonical 128-bit Base64url challenge ID.
 * @param {string} value
 * @returns {boolean}
 */
export function isValidChallengeId(value) {
  if (typeof value !== "string" || value.length !== CHALLENGE_B64U_LEN) {
    return false;
  }
  try {
    b64uDecodeStrict(value, CHALLENGE_RAW_LEN);
    return true;
  } catch {
    return false;
  }
}

/**
 * Encode `tag` and `fields` with u32 big-endian length prefixes:
 *   u32_be(tag.length) || tag_utf8 || u32_be(fields.length)
 *   || for f in fields: u32_be(f.length) || f_bytes
 *
 * @param {string} tag
 * @param {Array<string | Uint8Array>} fields
 * @returns {Uint8Array}
 */
export function encodeFrame(tag, fields) {
  const tagBytes = textEncoder.encode(tag);
  const encodedFields = fields.map((field) => {
    if (typeof field === "string") return textEncoder.encode(field);
    if (field instanceof Uint8Array) return field;
    throw new TypeError("frame field must be a string or Uint8Array");
  });

  let totalLen = 4 + tagBytes.length + 4;
  for (const f of encodedFields) {
    totalLen += 4 + f.length;
  }

  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  let offset = 0;

  view.setUint32(offset, tagBytes.length, false);
  offset += 4;
  out.set(tagBytes, offset);
  offset += tagBytes.length;

  view.setUint32(offset, encodedFields.length, false);
  offset += 4;

  for (const f of encodedFields) {
    view.setUint32(offset, f.length, false);
    offset += 4;
    out.set(f, offset);
    offset += f.length;
  }

  return out;
}

/**
 * Encode the canonical Key Bundle payload signed with `CTX_KEYBUNDLE`.
 * @param {{
 *   service: string,
 *   purpose: string,
 *   bundleId: string,
 *   issuedAt: string,
 *   expiresAt: string,
 *   rawEkXwing: Uint8Array,
 *   rawEk768: Uint8Array,
 * }} params
 * @returns {Uint8Array}
 */
export function encodeKeybundleFrame({
  service,
  purpose,
  bundleId,
  issuedAt,
  expiresAt,
  rawEkXwing,
  rawEk768,
}) {
  if (!(rawEkXwing instanceof Uint8Array) || rawEkXwing.length !== XWING_EK_LEN) {
    throw new Error(`rawEkXwing must be ${XWING_EK_LEN} bytes`);
  }
  if (!(rawEk768 instanceof Uint8Array) || rawEk768.length !== MLKEM768_EK_LEN) {
    throw new Error(`rawEk768 must be ${MLKEM768_EK_LEN} bytes`);
  }
  return encodeFrame("keybundle-v1", [
    service,
    purpose,
    bundleId,
    issuedAt,
    expiresAt,
    "X-Wing",
    rawEkXwing,
    "ML-KEM-768",
    rawEk768,
  ]);
}

/**
 * Encode the canonical submission payload signed with `CTX_SUBMIT`.
 * @param {{
 *   challengeId: string,
 *   submissionId: string,
 *   envelopeSha3256: Uint8Array,
 * }} params
 * @returns {Uint8Array}
 */
export function encodeSubmitFrame({ challengeId, submissionId, envelopeSha3256 }) {
  if (!(envelopeSha3256 instanceof Uint8Array) || envelopeSha3256.length !== SHA3_256_LEN) {
    throw new Error("envelopeSha3256 must be 32 bytes");
  }
  return encodeFrame("submit-v1", [challengeId, submissionId, envelopeSha3256]);
}

/**
 * Encode the canonical receipt payload signed with `CTX_RECEIPT`.
 * @param {{
 *   submissionId: string,
 *   challengeId: string,
 *   kemName: string,
 *   aeadName: string,
 *   activePolicy: string,
 *   policyEpoch: number,
 *   envelopeSha3256: Uint8Array,
 *   receivedAt: string,
 *   clientSigned: boolean,
 * }} params
 * @returns {Uint8Array}
 */
export function encodeReceiptFrame({
  submissionId,
  challengeId,
  kemName,
  aeadName,
  activePolicy,
  policyEpoch,
  envelopeSha3256,
  receivedAt,
  clientSigned,
}) {
  if (!Number.isInteger(policyEpoch) || policyEpoch < 0) {
    throw new Error("policyEpoch must be a non-negative integer");
  }
  if (!(envelopeSha3256 instanceof Uint8Array) || envelopeSha3256.length !== SHA3_256_LEN) {
    throw new Error("envelopeSha3256 must be 32 bytes");
  }
  return encodeFrame("receipt-v1", [
    submissionId,
    challengeId,
    kemName,
    aeadName,
    activePolicy,
    String(policyEpoch),
    envelopeSha3256,
    receivedAt,
    clientSigned ? "true" : "false",
  ]);
}

/**
 * Build the canonical ASCII caller AAD bound into the QAEN v1 envelope.
 * @param {{ challengeId: string, submissionId: string, kemName: string }} params
 * @returns {Uint8Array}
 */
export function buildCallerAad({ challengeId, submissionId, kemName }) {
  if (!isValidChallengeId(challengeId)) {
    throw new Error("invalid challengeId");
  }
  if (!isValidLowercaseUuid4(submissionId)) {
    throw new Error("invalid submissionId");
  }
  if (!ALLOWED_KEMS.has(kemName)) {
    throw new Error(`unsupported kemName: ${kemName}`);
  }
  return textEncoder.encode(
    `quantaegis-demo-v1|ch=${challengeId}|sub=${submissionId}|kem=${kemName}`,
  );
}

/**
 * Derive RFC 9935 ML-KEM-768 SPKI PEM directly from a verified signed raw encapsulation key.
 * Matches `quantaegis.ml_kem_public_to_spki_pem("ml-kem-768", raw_ek_768)` byte-for-byte.
 * @param {Uint8Array} rawEk768
 * @returns {string}
 */
export function deriveMlKem768SpkiPem(rawEk768) {
  if (!(rawEk768 instanceof Uint8Array) || rawEk768.length !== MLKEM768_EK_LEN) {
    throw new Error(`rawEk768 must be ${MLKEM768_EK_LEN} bytes`);
  }
  const der = new Uint8Array(RFC9935_MLKEM768_SPKI_PREFIX.length + rawEk768.length);
  der.set(RFC9935_MLKEM768_SPKI_PREFIX, 0);
  der.set(rawEk768, RFC9935_MLKEM768_SPKI_PREFIX.length);

  const b64 = b64EncodeStandard(der);
  const lines = ["-----BEGIN PUBLIC KEY-----"];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  lines.push("-----END PUBLIC KEY-----");
  return `${lines.join("\n")}\n`;
}
