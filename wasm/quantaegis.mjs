/**
 * Zero-dependency WebAssembly ESM wrapper for `quantaegis-wasm` (Browser / Node.js / Cloudflare Workers).
 *
 * Uses standard WebCrypto (`globalThis.crypto.getRandomValues`) for CSPRNG entropy, explicitly
 * zeroizes every secret buffer this wrapper allocates in WASM linear memory before freeing it
 * (on success and on every error path), and scrubs the WASM shadow stack (`quantaegis_wasm_scrub_stack`)
 * on every secret-handling exit path so transient Rust stack copies do not linger in linear memory.
 */

export class QuantAegisWasmError extends Error {
  /** @param {number} code @param {string} message */
  constructor(code, message) {
    super(message);
    this.name = "QuantAegisWasmError";
    this.code = code;
  }
}

export const SecurityPolicy = Object.freeze({
  PERMISSIVE: "permissive",
  NIST_POST_2030: "nist_post_2030",
  CRYPTREC_CATEGORY3_PLUS: "cryptrec_category3_plus",
  HYBRID_REQUIRED: "hybrid_required",
});

const WASM_ABI_VERSION = 2;
const MAX_SLICE_LEN = 0x7fffffff; // Rust isize::MAX on wasm32.
const DEFAULT_MAX_KEYRING_ATTEMPTS = 64;
const EMPTY_OPTIONS = Object.freeze({});
const EMPTY_INPUT = new Uint8Array(0);
const MAX_KEM_CT_LEN = 1568;
const AGILE_KEM_HEADER_LEN = 7;
const ENVELOPE_FIXED_HEADER_LEN = 10;
const ENVELOPE_V2_FIXED_HEADER_LEN = 11;
const COMMITMENT_LEN = 32;
const ENVELOPE_V2_OVERHEAD = 11 + 16 + MAX_KEM_CT_LEN + 32 + 16;
const DEFAULT_MAX_PLAINTEXT_LEN = 16 * 1024 * 1024;
const DEFAULT_MAX_AAD_LEN = 1024 * 1024;
const KEY_ID_LEN = 16;
const AEAD_TAG_LEN = 16;
const STREAM_CHUNK_LEN = 1024 * 1024;
const STREAM_RECORD_HEADER_LEN = 9;
const STREAM_MAX_RECORD_WIRE_LEN = STREAM_RECORD_HEADER_LEN + STREAM_CHUNK_LEN + AEAD_TAG_LEN;
const DEFAULT_MAX_STREAM_PLAINTEXT_LEN = 4 * 1024 * 1024 * 1024;
const HARD_MAX_STREAM_PLAINTEXT_LEN = 64 * 1024 * 1024 * 1024;
const STREAM_MAX_PREFIX_LEN =
  ENVELOPE_V2_FIXED_HEADER_LEN + KEY_ID_LEN + MAX_KEM_CT_LEN + COMMITMENT_LEN;

const HPKE_SUITE_ML_KEM_768 = Object.freeze({
  name: "ML-KEM-768/HKDF-SHA256/AES-256-GCM",
  kemId: 0x0041,
  kdfId: 0x0001,
  aeadId: 0x0002,
  encLen: 1088,
});
const HPKE_SUITE_MLKEM768_X25519 = Object.freeze({
  name: "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM",
  kemId: 0x647a,
  kdfId: 0x0001,
  aeadId: 0x0002,
  encLen: 1120,
});
const HPKE_SUITES_BY_ALIAS = new Map([
  ["ml-kem-768/hkdf-sha256/aes-256-gcm", HPKE_SUITE_ML_KEM_768],
  ["mlkem768/hkdf-sha256/aes-256-gcm", HPKE_SUITE_ML_KEM_768],
  ["ml-kem-768", HPKE_SUITE_ML_KEM_768],
  ["mlkem768-x25519/hkdf-sha256/aes-256-gcm", HPKE_SUITE_MLKEM768_X25519],
  ["x-wing/hkdf-sha256/aes-256-gcm", HPKE_SUITE_MLKEM768_X25519],
  ["mlkem768-x25519", HPKE_SUITE_MLKEM768_X25519],
  ["x-wing", HPKE_SUITE_MLKEM768_X25519],
]);

const STATUS_MESSAGES = new Map([
  [-1, "null pointer argument"],
  [-2, "invalid buffer length"],
  [-3, "invalid encapsulation key"],
  [-4, "invalid decapsulation key"],
  [-5, "invalid ciphertext"],
  [-6, "WebCrypto CSPRNG failure"],
  [-7, "invalid verifying key"],
  [-8, "invalid signing key"],
  [-9, "invalid signature"],
  [-11, "algorithm violates active security policy"],
  [-12, "unsupported algorithm"],
  [-13, "unsupported format version"],
  [-14, "authentication failed"],
  [-15, "encryption failed"],
  [-99, "internal error"],
]);

const POLICY_TO_ID = new Map([
  ["permissive", 0],
  ["nist_post_2030", 1],
  ["cryptrec_category3_plus", 2],
  ["hybrid_required", 3],
]);

// Aliases and the fixed-size APIs share the same immutable descriptors.
const ML_KEM_512 = Object.freeze({ wireId: 0x0101, name: "ML-KEM-512", ekLen: 800, dkLen: 1632, ctLen: 768 });
const ML_KEM_768 = Object.freeze({ wireId: 0x0102, name: "ML-KEM-768", ekLen: 1184, dkLen: 2400, ctLen: 1088 });
const ML_KEM_1024 = Object.freeze({ wireId: 0x0103, name: "ML-KEM-1024", ekLen: 1568, dkLen: 3168, ctLen: 1568 });
const X_WING = Object.freeze({ wireId: 0x0201, name: "X-Wing", ekLen: 1216, dkLen: 32, ctLen: 1120 });
const KEM_SPECS_BY_ALIAS = new Map([
  ["ml-kem-512", ML_KEM_512], ["ml_kem_512", ML_KEM_512],
  ["ml-kem-768", ML_KEM_768], ["ml_kem_768", ML_KEM_768],
  ["ml-kem-1024", ML_KEM_1024], ["ml_kem_1024", ML_KEM_1024],
  ["x-wing", X_WING], ["xwing", X_WING],
]);
const KEM_NAME_BY_WIRE_ID = new Map([
  [ML_KEM_512.wireId, ML_KEM_512.name],
  [ML_KEM_768.wireId, ML_KEM_768.name],
  [ML_KEM_1024.wireId, ML_KEM_1024.name],
  [X_WING.wireId, X_WING.name],
]);
const KEM_CT_LEN_BY_WIRE_ID = new Map([
  [ML_KEM_512.wireId, ML_KEM_512.ctLen],
  [ML_KEM_768.wireId, ML_KEM_768.ctLen],
  [ML_KEM_1024.wireId, ML_KEM_1024.ctLen],
  [X_WING.wireId, X_WING.ctLen],
]);

const AES_256_GCM = Object.freeze({ wireId: 0x01, name: "AES-256-GCM" });
const CHACHA20_POLY1305 = Object.freeze({ wireId: 0x02, name: "ChaCha20-Poly1305" });
const AEAD_SPECS_BY_ALIAS = new Map([
  ["aes-256-gcm", AES_256_GCM], ["aes_256_gcm", AES_256_GCM],
  ["chacha20-poly1305", CHACHA20_POLY1305], ["chacha20_poly1305", CHACHA20_POLY1305],
]);
const AEAD_NAME_BY_WIRE_ID = new Map([
  [AES_256_GCM.wireId, AES_256_GCM.name],
  [CHACHA20_POLY1305.wireId, CHACHA20_POLY1305.name],
]);

function checkStatus(rc, op, method) {
  if (rc !== 0) {
    const detail = STATUS_MESSAGES.get(rc) ?? `unknown error (${rc})`;
    const label = method === undefined ? op : `${op}.${method}`;
    throw new QuantAegisWasmError(rc, `${label} failed: ${detail}`);
  }
}

function asBytes(input, label) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return new TextEncoder().encode(input);
  throw new TypeError(`${label} must be a Uint8Array or UTF-8 string`);
}

function asOptions(options) {
  if (options === undefined || options === null) return EMPTY_OPTIONS;
  if (typeof options !== "object") {
    throw new TypeError("options must be an object");
  }
  return options;
}

function parsePolicyId(policy) {
  if (policy === undefined) return POLICY_TO_ID.get(SecurityPolicy.CRYPTREC_CATEGORY3_PLUS);
  if (typeof policy !== "string") {
    throw new TypeError("policy must be a string");
  }
  const id = POLICY_TO_ID.get(policy.toLowerCase());
  if (id === undefined) {
    throw new QuantAegisWasmError(-12, `unknown security policy: ${policy}`);
  }
  return id;
}

function parseKemSpec(algorithm) {
  if (algorithm === undefined) return X_WING;
  if (typeof algorithm !== "string") {
    throw new TypeError("algorithm must be a string");
  }
  const spec = KEM_SPECS_BY_ALIAS.get(algorithm.toLowerCase());
  if (!spec) {
    throw new QuantAegisWasmError(-12, `unknown KEM algorithm: ${algorithm}`);
  }
  return spec;
}

function parseAeadSpec(aead) {
  if (aead === undefined) return AES_256_GCM;
  if (typeof aead !== "string") {
    throw new TypeError("aead must be a string");
  }
  const spec = AEAD_SPECS_BY_ALIAS.get(aead.toLowerCase());
  if (!spec) {
    throw new QuantAegisWasmError(-12, `unknown AEAD algorithm: ${aead}`);
  }
  return spec;
}

function parseKidMode(kidMode, kid) {
  const mode = kidMode === undefined ? "omit" : String(kidMode).toLowerCase();
  if (mode === "omit") {
    if (kid !== undefined && kid !== null) {
      throw new QuantAegisWasmError(-2, "kid bytes may only be provided when kidMode is 'explicit'");
    }
    return { code: 0, bytes: EMPTY_INPUT };
  }
  if (mode === "derived") {
    if (kid !== undefined && kid !== null) {
      throw new QuantAegisWasmError(-2, "kid bytes may only be provided when kidMode is 'explicit'");
    }
    return { code: 1, bytes: EMPTY_INPUT };
  }
  if (mode === "explicit") {
    if (!(kid instanceof Uint8Array) || kid.length !== KEY_ID_LEN) {
      throw new QuantAegisWasmError(-2, `kidMode 'explicit' requires a ${KEY_ID_LEN}-byte Uint8Array`);
    }
    return { code: 2, bytes: kid };
  }
  throw new QuantAegisWasmError(-12, `unknown kidMode: ${kidMode}`);
}

function parseEnvelopeOptionsFlags(opts) {
  const allowV1 = opts.allowV1 === undefined ? true : Boolean(opts.allowV1);
  const allowV2 = opts.allowV2 === undefined ? true : Boolean(opts.allowV2);
  const requireKid = Boolean(opts.requireKid);
  const optFlags = (allowV1 ? 0x01 : 0) | (allowV2 ? 0x02 : 0) | (requireKid ? 0x04 : 0);
  const allowedAead =
    opts.allowedAead === undefined || opts.allowedAead === null
      ? 0
      : parseAeadSpec(opts.allowedAead).wireId;
  const maxPlaintextLen =
    opts.maxPlaintextLen === undefined ? DEFAULT_MAX_PLAINTEXT_LEN : opts.maxPlaintextLen;
  const maxAadLen = opts.maxAadLen === undefined ? DEFAULT_MAX_AAD_LEN : opts.maxAadLen;
  if (!Number.isInteger(maxPlaintextLen) || maxPlaintextLen < 0 || maxPlaintextLen > MAX_SLICE_LEN) {
    throw new RangeError("maxPlaintextLen must be a valid non-negative 32-bit integer");
  }
  if (!Number.isInteger(maxAadLen) || maxAadLen < 0 || maxAadLen > MAX_SLICE_LEN) {
    throw new RangeError("maxAadLen must be a valid non-negative 32-bit integer");
  }
  return { optFlags, allowedAead, maxPlaintextLen, maxAadLen };
}

function parseStreamOptions(opts) {
  const requireKid = opts.requireKid ? 1 : 0;
  const allowedAead =
    opts.allowedAead === undefined || opts.allowedAead === null
      ? 0
      : parseAeadSpec(opts.allowedAead).wireId;
  const maxTotalPlaintextLen =
    opts.maxTotalPlaintextLen === undefined
      ? DEFAULT_MAX_STREAM_PLAINTEXT_LEN
      : opts.maxTotalPlaintextLen;
  const maxAadLen = opts.maxAadLen === undefined ? DEFAULT_MAX_AAD_LEN : opts.maxAadLen;
  if (
    !Number.isSafeInteger(maxTotalPlaintextLen) ||
    maxTotalPlaintextLen < 0 ||
    maxTotalPlaintextLen > HARD_MAX_STREAM_PLAINTEXT_LEN
  ) {
    throw new QuantAegisWasmError(
      -11,
      "stream options invalid: maxTotalPlaintextLen must be in [0, 64 GiB]",
    );
  }
  if (!Number.isInteger(maxAadLen) || maxAadLen < 0 || maxAadLen > MAX_SLICE_LEN) {
    throw new RangeError("maxAadLen must be a valid non-negative 32-bit integer");
  }
  const maxPtLo = maxTotalPlaintextLen >>> 0;
  const maxPtHi = Math.floor(maxTotalPlaintextLen / 0x100000000) >>> 0;
  return { requireKid, allowedAead, maxTotalPlaintextLen, maxPtLo, maxPtHi, maxAadLen };
}

function concatUint8Arrays(parts) {
  if (parts.length === 0) return new Uint8Array(0);
  if (parts.length === 1) return parts[0];
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function precheckOpenEnvelope(envBytes, aadBytes, envOpts, opName) {
  if (envBytes.length < ENVELOPE_FIXED_HEADER_LEN + AEAD_TAG_LEN) {
    throw new QuantAegisWasmError(-5, `${opName} failed: invalid ciphertext`);
  }
  if (
    envBytes[0] !== 0x51 ||
    envBytes[1] !== 0x41 ||
    envBytes[2] !== 0x45 ||
    envBytes[3] !== 0x4e
  ) {
    throw new QuantAegisWasmError(-5, `${opName} failed: invalid ciphertext`);
  }
  const version = envBytes[4];
  let kemWireId;
  let aeadWireId;
  let encLen;
  let hasKid = false;
  let overhead;
  if (version === 1) {
    kemWireId = (envBytes[5] << 8) | envBytes[6];
    aeadWireId = envBytes[7];
    encLen = (envBytes[8] << 8) | envBytes[9];
    if (!KEM_NAME_BY_WIRE_ID.has(kemWireId) || !AEAD_NAME_BY_WIRE_ID.has(aeadWireId)) {
      throw new QuantAegisWasmError(-12, `${opName} failed: unsupported algorithm`);
    }
    overhead = ENVELOPE_FIXED_HEADER_LEN + encLen + AEAD_TAG_LEN;
    if (envBytes.length < overhead) {
      throw new QuantAegisWasmError(-5, `${opName} failed: invalid ciphertext`);
    }
  } else if (version === 2) {
    const flags = envBytes[5];
    if ((flags & 0x02) !== 0) {
      throw new QuantAegisWasmError(-13, `${opName} failed: unsupported format version`);
    }
    if ((flags & ~0x01) !== 0) {
      throw new QuantAegisWasmError(-5, `${opName} failed: invalid ciphertext`);
    }
    hasKid = (flags & 0x01) !== 0;
    kemWireId = (envBytes[6] << 8) | envBytes[7];
    aeadWireId = envBytes[8];
    encLen = (envBytes[9] << 8) | envBytes[10];
    if (!KEM_NAME_BY_WIRE_ID.has(kemWireId) || !AEAD_NAME_BY_WIRE_ID.has(aeadWireId)) {
      throw new QuantAegisWasmError(-12, `${opName} failed: unsupported algorithm`);
    }
    if (encLen !== KEM_CT_LEN_BY_WIRE_ID.get(kemWireId)) {
      throw new QuantAegisWasmError(-2, `${opName} failed: invalid buffer length`);
    }
    overhead = 11 + (hasKid ? KEY_ID_LEN : 0) + encLen + 32 + AEAD_TAG_LEN;
    if (envBytes.length < overhead) {
      throw new QuantAegisWasmError(-5, `${opName} failed: invalid ciphertext`);
    }
  } else {
    throw new QuantAegisWasmError(-13, `${opName} failed: unsupported format version`);
  }

  if (
    (version === 1 && (envOpts.optFlags & 0x01) === 0) ||
    (version === 2 && (envOpts.optFlags & 0x02) === 0)
  ) {
    throw new QuantAegisWasmError(
      -11,
      `${opName} failed: algorithm violates active security policy`,
    );
  }
  if (envOpts.allowedAead !== 0 && aeadWireId !== envOpts.allowedAead) {
    throw new QuantAegisWasmError(
      -11,
      `${opName} failed: algorithm violates active security policy`,
    );
  }
  if ((envOpts.optFlags & 0x04) !== 0 && !hasKid) {
    throw new QuantAegisWasmError(
      -11,
      `${opName} failed: algorithm violates active security policy`,
    );
  }
  if (aadBytes.length > envOpts.maxAadLen) {
    throw new QuantAegisWasmError(-2, `${opName} failed: invalid buffer length`);
  }
  const bodyLen = envBytes.length - overhead;
  if (bodyLen > envOpts.maxPlaintextLen) {
    throw new QuantAegisWasmError(-2, `${opName} failed: invalid buffer length`);
  }
  if (envBytes.length > MAX_SLICE_LEN || bodyLen > MAX_SLICE_LEN) {
    throw new RangeError("envelope length exceeds maximum WASM slice capacity");
  }
  return bodyLen;
}

function parseHpkeSuite(suite) {
  if (suite === undefined) return HPKE_SUITE_MLKEM768_X25519;
  if (typeof suite !== "string") {
    throw new TypeError("suite must be a string");
  }
  const spec = HPKE_SUITES_BY_ALIAS.get(suite.toLowerCase());
  if (!spec) {
    throw new QuantAegisWasmError(-12, `unsupported HPKE suite: ${suite}`);
  }
  return spec;
}

/**
 * Instantiates the compiled `quantaegis_wasm.wasm` binary from a `BufferSource`,
 * `WebAssembly.Module`, `Response`, or `Promise<Response>`.
 *
 * @param {BufferSource | WebAssembly.Module | Response | PromiseLike<Response>} wasmSource
 */
export async function initQuantAegisWasm(wasmSource) {
  /** @type {WebAssembly.Memory | null} */
  let memory = null;

  const imports = {
    env: {
      quantaegis_host_random_bytes(ptr, len) {
        try {
          if (!memory || !globalThis.crypto?.getRandomValues) return -6;
          // wasm32 `usize` arguments arrive as signed i32: normalise so addresses >= 2 GiB stay valid.
          const size = len >>> 0;
          const view = new Uint8Array(memory.buffer, ptr >>> 0, size);
          // WebCrypto limits single getRandomValues calls to 65,536 bytes.
          for (let offset = 0; offset < size; offset += 65536) {
            const end = Math.min(offset + 65536, size);
            globalThis.crypto.getRandomValues(view.subarray(offset, end));
          }
          return 0;
        } catch {
          return -6;
        }
      },
    },
  };

  const resolvedSource = await wasmSource;
  let result;
  if (typeof Response === "function" && resolvedSource instanceof Response) {
    if (!resolvedSource.ok) {
      throw new Error(
        `Failed to fetch Wasm binary (${resolvedSource.status} ${resolvedSource.statusText})`,
      );
    }
    const fallbackClone = resolvedSource.clone();
    if (typeof WebAssembly.instantiateStreaming === "function") {
      try {
        result = await WebAssembly.instantiateStreaming(resolvedSource, imports);
      } catch {
        const bytes = await fallbackClone.arrayBuffer();
        result = await WebAssembly.instantiate(bytes, imports);
      }
    } else {
      const bytes = await fallbackClone.arrayBuffer();
      result = await WebAssembly.instantiate(bytes, imports);
    }
  } else if (resolvedSource instanceof WebAssembly.Module) {
    result = { instance: await WebAssembly.instantiate(resolvedSource, imports) };
  } else {
    result = await WebAssembly.instantiate(resolvedSource, imports);
  }

  const exp = /** @type {any} */ (result.instance.exports);
  if (typeof exp.quantaegis_wasm_abi_version !== "function") {
    throw new WebAssembly.LinkError("Missing QuantAegis Wasm ABI version export");
  }
  const abiVersion = exp.quantaegis_wasm_abi_version() >>> 0;
  if (abiVersion !== WASM_ABI_VERSION) {
    throw new WebAssembly.LinkError(
      `QuantAegis Wasm ABI version ${abiVersion} is incompatible with expected version ${WASM_ABI_VERSION}`,
    );
  }
  memory = exp.memory;

  // Every exported operation below follows the same allocation discipline: all pointers start
  // at 0 and every allocation/copy happens inside `try`, so `finally` always releases whatever was
  // allocated before a failure (secret regions via `freeSecret`; both helpers ignore pointer 0
  // and the cached 1-byte empty-input sentinel).

  // Fixed-size output pairs occupy disjoint ranges of one allocation.
  // Copy each result to JS independently and wipe the entire block if
  // either part is secret. Never keep a view across an allocation or call.
  let emptySentinelPtr = 0;

  function allocBytes(len) {
    if (len === 0) return 0;
    // Check the complete allocation before the JS number is narrowed to wasm32.
    if (len > MAX_SLICE_LEN) throw new QuantAegisWasmError(-99, `WASM allocation of ${len} bytes failed`);
    // wasm32 pointers are returned as signed i32; `>>> 0` keeps addresses >= 2 GiB positive.
    const ptr = exp.quantaegis_wasm_alloc(len) >>> 0;
    if (ptr === 0) throw new QuantAegisWasmError(-99, `WASM allocation of ${len} bytes failed`);
    return ptr;
  }

  /**
   * Returns a cached 1-byte non-null linear-memory address for zero-length required inputs so the
   * raw Wasm ABI v2 can distinguish a valid empty `Uint8Array(0)` from a NULL pointer (`-1`).
   * Allocated lazily once per instance and retained for its lifetime.
   */
  function getEmptySentinel() {
    if (emptySentinelPtr === 0) {
      emptySentinelPtr = allocBytes(1);
    }
    return emptySentinelPtr;
  }

  /**
   * Copies required input `data` into a new linear-memory allocation and returns its pointer.
   * For empty required inputs (`data.length === 0`), returns the cached 1-byte non-null sentinel
   * so Wasm rejects empty keys, envelopes, ciphertexts, and signatures with their domain/length
   * status code instead of `-1` ("null pointer argument").
   * If the copy fails, the allocation is released with `free` (`freePublic` / `freeSecret`)
   * before rethrowing, so the caller only owns the region once this returns.
   */
  function writeBytes(data, free, allowEmptyNull = false) {
    if (data.length === 0) return allowEmptyNull ? 0 : getEmptySentinel();
    const ptr = allocBytes(data.length);
    try {
      new Uint8Array(memory.buffer, ptr, data.length).set(data);
    } catch (err) {
      free(ptr, data.length);
      throw err;
    }
    return ptr;
  }

  /**
   * Copies optional / empty-allowed input `data` (message, context, plaintext, AAD)
   * into linear memory, returning pointer `0` when empty without allocating.
   */
  function writeOptionalBytes(data, free) {
    return writeBytes(data, free, true);
  }

  function readCopy(ptr, len) {
    if (len === 0) return new Uint8Array(0);
    return new Uint8Array(memory.buffer, ptr, len).slice();
  }

  function readU32(ptr) {
    return new DataView(memory.buffer, ptr, 4).getUint32(0, true);
  }

  function freePublic(ptr, len) {
    if (ptr !== 0 && ptr !== emptySentinelPtr && len > 0) exp.quantaegis_wasm_free(ptr, len);
  }

  function freeSecret(ptr, len) {
    if (ptr !== 0 && ptr !== emptySentinelPtr && len > 0) exp.quantaegis_wasm_zeroize_free(ptr, len);
  }

  function scrubStack() {
    if (typeof exp.quantaegis_wasm_scrub_stack === "function") {
      exp.quantaegis_wasm_scrub_stack();
    }
  }

  function makeMlKem(prefix, { ekLen, dkLen, ctLen }, hasValidateDk = true) {
    const keygenFn = exp[`${prefix}_keygen`];
    const pairLen = ekLen + dkLen;
    const encapsFn = exp[`${prefix}_encaps`];
    const decapsFn = exp[`${prefix}_decaps`];
    const validateEkFn = exp[`${prefix}_validate_ek`];
    const validateDkFn = exp[`${prefix}_validate_dk`];
    const api = {
      EK_LEN: ekLen,
      DK_LEN: dkLen,
      CT_LEN: ctLen,
      SHARED_SECRET_LEN: 32,
      keygen() {
        let ekPtr = 0;
        try {
          ekPtr = allocBytes(pairLen);
          const dkPtr = ekPtr + ekLen;
          checkStatus(keygenFn(ekPtr, ekLen, dkPtr, dkLen), prefix, "keygen");
          return { ek: readCopy(ekPtr, ekLen), dk: readCopy(dkPtr, dkLen) };
        } finally {
          freeSecret(ekPtr, pairLen);
          scrubStack();
        }
      },
      encaps(ek) {
        const ekBytes = asBytes(ek, "ek");
        let ekPtr = 0;
        let ctPtr = 0;
        try {
          ekPtr = writeBytes(ekBytes, freePublic);
          ctPtr = allocBytes(ctLen + 32);
          const ssPtr = ctPtr + ctLen;
          checkStatus(
            encapsFn(ekPtr, ekBytes.length, ctPtr, ctLen, ssPtr, 32),
            prefix, "encaps",
          );
          return { ct: readCopy(ctPtr, ctLen), sharedSecret: readCopy(ssPtr, 32) };
        } finally {
          freePublic(ekPtr, ekBytes.length);
          freeSecret(ctPtr, ctLen + 32);
          scrubStack();
        }
      },
      decaps(dk, ct) {
        const dkBytes = asBytes(dk, "dk");
        const ctBytes = asBytes(ct, "ct");
        let dkPtr = 0;
        let ctPtr = 0;
        let ssPtr = 0;
        try {
          dkPtr = writeBytes(dkBytes, freeSecret);
          ctPtr = writeBytes(ctBytes, freePublic);
          ssPtr = allocBytes(32);
          checkStatus(
            decapsFn(dkPtr, dkBytes.length, ctPtr, ctBytes.length, ssPtr, 32),
            prefix, "decaps",
          );
          return readCopy(ssPtr, 32);
        } finally {
          freeSecret(dkPtr, dkBytes.length);
          freePublic(ctPtr, ctBytes.length);
          freeSecret(ssPtr, 32);
          scrubStack();
        }
      },
      validateEk(ek) {
        const ekBytes = asBytes(ek, "ek");
        let ekPtr = 0;
        try {
          ekPtr = writeBytes(ekBytes, freePublic);
          checkStatus(validateEkFn(ekPtr, ekBytes.length), prefix, "validateEk");
        } finally {
          freePublic(ekPtr, ekBytes.length);
        }
      },
    };
    if (hasValidateDk) {
      api.validateDk = function validateDk(dk) {
        const dkBytes = asBytes(dk, "dk");
        let dkPtr = 0;
        try {
          dkPtr = writeBytes(dkBytes, freeSecret);
          checkStatus(validateDkFn(dkPtr, dkBytes.length), prefix, "validateDk");
        } finally {
          freeSecret(dkPtr, dkBytes.length);
          scrubStack();
        }
      };
    }
    return Object.freeze(api);
  }

  function makeSig(prefix, pkLen, skLen, sigLen, seedLen) {
    const keygenFn = exp[`${prefix}_keygen`];
    const pairLen = pkLen + skLen;
    const signFn = exp[`${prefix}_sign`];
    const signDeterministicFn = exp[`${prefix}_sign_deterministic`];
    const verifyFn = exp[`${prefix}_verify`];
    const fromSeedFn = exp[`${prefix}_from_seed`];
    const api = {
      PK_LEN: pkLen,
      SK_LEN: skLen,
      SIG_LEN: sigLen,
      MAX_CTX_LEN: 255,
      keygen() {
        let pkPtr = 0;
        try {
          pkPtr = allocBytes(pairLen);
          const skPtr = pkPtr + pkLen;
          checkStatus(keygenFn(pkPtr, pkLen, skPtr, skLen), prefix, "keygen");
          return { pk: readCopy(pkPtr, pkLen), sk: readCopy(skPtr, skLen) };
        } finally {
          freeSecret(pkPtr, pairLen);
          scrubStack();
        }
      },
      sign(sk, msg, ctx = EMPTY_INPUT) {
        const skBytes = asBytes(sk, "sk");
        const msgBytes = asBytes(msg, "msg");
        const ctxBytes = asBytes(ctx, "ctx");
        let skPtr = 0;
        let msgPtr = 0;
        let ctxPtr = 0;
        let sigPtr = 0;
        try {
          skPtr = writeBytes(skBytes, freeSecret);
          msgPtr = writeOptionalBytes(msgBytes, freePublic);
          ctxPtr = writeOptionalBytes(ctxBytes, freePublic);
          sigPtr = allocBytes(sigLen);
          checkStatus(
            signFn(
              skPtr, skBytes.length, msgPtr, msgBytes.length, ctxPtr, ctxBytes.length, sigPtr, sigLen,
            ),
            prefix, "sign",
          );
          return readCopy(sigPtr, sigLen);
        } finally {
          freeSecret(skPtr, skBytes.length);
          freePublic(msgPtr, msgBytes.length);
          freePublic(ctxPtr, ctxBytes.length);
          freePublic(sigPtr, sigLen);
          scrubStack();
        }
      },
      signDeterministic(sk, msg, ctx = EMPTY_INPUT) {
        const skBytes = asBytes(sk, "sk");
        const msgBytes = asBytes(msg, "msg");
        const ctxBytes = asBytes(ctx, "ctx");
        let skPtr = 0;
        let msgPtr = 0;
        let ctxPtr = 0;
        let sigPtr = 0;
        try {
          skPtr = writeBytes(skBytes, freeSecret);
          msgPtr = writeOptionalBytes(msgBytes, freePublic);
          ctxPtr = writeOptionalBytes(ctxBytes, freePublic);
          sigPtr = allocBytes(sigLen);
          checkStatus(
            signDeterministicFn(
              skPtr, skBytes.length, msgPtr, msgBytes.length, ctxPtr, ctxBytes.length, sigPtr, sigLen,
            ),
            prefix, "signDeterministic",
          );
          return readCopy(sigPtr, sigLen);
        } finally {
          freeSecret(skPtr, skBytes.length);
          freePublic(msgPtr, msgBytes.length);
          freePublic(ctxPtr, ctxBytes.length);
          freePublic(sigPtr, sigLen);
          scrubStack();
        }
      },
      verify(pk, msg, sig, ctx = EMPTY_INPUT) {
        const pkBytes = asBytes(pk, "pk");
        const msgBytes = asBytes(msg, "msg");
        const ctxBytes = asBytes(ctx, "ctx");
        const sigBytes = asBytes(sig, "sig");
        let pkPtr = 0;
        let msgPtr = 0;
        let ctxPtr = 0;
        let sigPtr = 0;
        try {
          pkPtr = writeBytes(pkBytes, freePublic);
          msgPtr = writeOptionalBytes(msgBytes, freePublic);
          ctxPtr = writeOptionalBytes(ctxBytes, freePublic);
          sigPtr = writeBytes(sigBytes, freePublic);
          checkStatus(
            verifyFn(
              pkPtr, pkBytes.length, msgPtr, msgBytes.length, ctxPtr, ctxBytes.length, sigPtr, sigBytes.length,
            ),
            prefix, "verify",
          );
        } finally {
          freePublic(pkPtr, pkBytes.length);
          freePublic(msgPtr, msgBytes.length);
          freePublic(ctxPtr, ctxBytes.length);
          freePublic(sigPtr, sigBytes.length);
        }
      },
    };

    if (seedLen !== null) {
      api.SEED_LEN = seedLen;
      api.fromSeed = function fromSeed(seed) {
        const seedBytes = asBytes(seed, "seed");
        let seedPtr = 0;
        let pkPtr = 0;
        try {
          seedPtr = writeBytes(seedBytes, freeSecret);
          pkPtr = allocBytes(pairLen);
          const skPtr = pkPtr + pkLen;
          checkStatus(
            fromSeedFn(seedPtr, seedBytes.length, pkPtr, pkLen, skPtr, skLen),
            prefix, "fromSeed",
          );
          return { pk: readCopy(pkPtr, pkLen), sk: readCopy(skPtr, skLen) };
        } finally {
          freeSecret(seedPtr, seedBytes.length);
          freeSecret(pkPtr, pairLen);
          scrubStack();
        }
      };
    }

    return Object.freeze(api);
  }

  function readWireAlgorithm(skBytes) {
    let skPtr = 0;
    let idPtr = 0;
    try {
      skPtr = writeBytes(skBytes, freeSecret);
      idPtr = allocBytes(4);
      checkStatus(
        exp.quantaegis_wasm_agile_kem_wire_algorithm(skPtr, skBytes.length, idPtr),
        "AgileKem.wireAlgorithm",
      );
      return readU32(idPtr);
    } finally {
      freeSecret(skPtr, skBytes.length);
      freePublic(idPtr, 4);
      scrubStack();
    }
  }

  function generateAgileKemKeypair(options) {
    const opts = asOptions(options);
    const policyId = parsePolicyId(opts.policy);
    const kemSpec = parseKemSpec(opts.algorithm);
    const pkCap = AGILE_KEM_HEADER_LEN + kemSpec.ekLen;
    const skCap = AGILE_KEM_HEADER_LEN + kemSpec.dkLen;
    const size = 8 + pkCap + skCap;
    let lengths = 0;
    try {
      lengths = allocBytes(size);
      const pkLenPtr = lengths;
      const skLenPtr = lengths + 4;
      const pkPtr = lengths + 8;
      const skPtr = pkPtr + pkCap;
      checkStatus(
        exp.quantaegis_wasm_agile_kem_keygen(
          policyId,
          kemSpec.wireId,
          pkPtr,
          pkCap,
          pkLenPtr,
          skPtr,
          skCap,
          skLenPtr,
        ),
        "AgileKem.generateKeypair",
      );
      return {
        publicKey: readCopy(pkPtr, readU32(pkLenPtr)),
        secretKey: readCopy(skPtr, readU32(skLenPtr)),
      };
    } finally {
      freeSecret(lengths, size);
      scrubStack();
    }
  }

  // QAPK/QASK conversion supports overlap. Keep the payload at the same
  // address in both layouts. The four-byte length field is outside both.
  function convertKey(bytes, policyId, secret, wireId) {
    const wrap = wireId !== undefined;
    const len = bytes.length;
    const header = AGILE_KEM_HEADER_LEN;
    const frameLen = wrap ? header + len : Math.max(header, len);
    const size = 4 + frameLen;
    let base = 0;
    try {
      base = allocBytes(size);
      const frame = base + 4;
      // Even empty required inputs need an in-bounds, non-null pointer.
      const raw = frameLen > header ? frame + header : frame;
      if (len) new Uint8Array(memory.buffer, wrap ? raw : frame, len).set(bytes);
      if (wrap) {
        const encode = secret ? exp.quantaegis_wasm_agile_kem_secret_from_raw : exp.quantaegis_wasm_agile_kem_public_from_raw;
        checkStatus(
          encode(policyId, wireId, raw, len, frame, frameLen, base),
          secret ? "AgileKem.secretFromRaw" : "AgileKem.publicFromRaw",
        );
      } else {
        const decode = secret ? exp.quantaegis_wasm_agile_kem_secret_to_raw : exp.quantaegis_wasm_agile_kem_public_to_raw;
        checkStatus(
          decode(policyId, frame, len, raw, frameLen - header, base),
          secret ? "AgileKem.secretToRaw" : "AgileKem.publicToRaw",
        );
      }
      return readCopy(wrap ? frame : raw, readU32(base));
    } finally {
      if (secret) {
        freeSecret(base, size);
        scrubStack();
      } else {
        freePublic(base, size);
      }
    }
  }

  const AgileKem = Object.freeze({
    generateKeypair(options) {
      return generateAgileKemKeypair(options);
    },
    encaps(publicKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const pkBytes = asBytes(publicKey, "publicKey");
      let pkPtr = 0;
      const size = 4 + MAX_KEM_CT_LEN + 32;
      let ctLenPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        ctLenPtr = allocBytes(size);
        const ctPtr = ctLenPtr + 4;
        const ssPtr = ctPtr + MAX_KEM_CT_LEN;
        checkStatus(
          exp.quantaegis_wasm_agile_kem_encaps(
            policyId,
            pkPtr,
            pkBytes.length,
            ctPtr,
            MAX_KEM_CT_LEN,
            ctLenPtr,
            ssPtr,
            32,
          ),
          "AgileKem.encaps",
        );
        return {
          ct: readCopy(ctPtr, readU32(ctLenPtr)),
          sharedSecret: readCopy(ssPtr, 32),
        };
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freeSecret(ctLenPtr, size);
        scrubStack();
      }
    },
    decaps(secretKey, ct, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const skBytes = asBytes(secretKey, "secretKey");
      const ctBytes = asBytes(ct, "ct");
      let skPtr = 0;
      let ctPtr = 0;
      let ssPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        ctPtr = writeBytes(ctBytes, freePublic);
        ssPtr = allocBytes(32);
        checkStatus(
          exp.quantaegis_wasm_agile_kem_decaps(
            policyId,
            skPtr,
            skBytes.length,
            ctPtr,
            ctBytes.length,
            ssPtr,
            32,
          ),
          "AgileKem.decaps",
        );
        return readCopy(ssPtr, 32);
      } finally {
        freeSecret(skPtr, skBytes.length);
        freePublic(ctPtr, ctBytes.length);
        freeSecret(ssPtr, 32);
        scrubStack();
      }
    },
    inspectPublicKey(publicKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy ?? SecurityPolicy.PERMISSIVE);
      const pkBytes = asBytes(publicKey, "publicKey");
      let pkPtr = 0;
      let idPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        idPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_agile_kem_inspect_public_key(policyId, pkPtr, pkBytes.length, idPtr),
          "AgileKem.inspectPublicKey",
        );
        const wireId = readU32(idPtr);
        const name = KEM_NAME_BY_WIRE_ID.get(wireId);
        if (!name) throw new QuantAegisWasmError(-12, `unknown KEM wire ID: ${wireId}`);
        return name;
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freePublic(idPtr, 4);
      }
    },
    publicFromRaw(algorithm, rawEk, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const kemSpec = parseKemSpec(algorithm);
      const rawBytes = asBytes(rawEk, "rawEk");
      return convertKey(rawBytes, policyId, false, kemSpec.wireId);
    },
    secretFromRaw(algorithm, rawDk, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const kemSpec = parseKemSpec(algorithm);
      const rawBytes = asBytes(rawDk, "rawDk");
      return convertKey(rawBytes, policyId, true, kemSpec.wireId);
    },
    publicToRaw(publicKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      return convertKey(asBytes(publicKey, "publicKey"), policyId, false);
    },
    secretToRaw(secretKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      return convertKey(asBytes(secretKey, "secretKey"), policyId, true);
    },
  });

  const Envelope = Object.freeze({
    generateKeypair(options) {
      return generateAgileKemKeypair(options);
    },
    inspect(envelope) {
      const envBytes = asBytes(envelope, "envelope");
      let envPtr = 0;
      let fields = 0;
      try {
        envPtr = writeBytes(envBytes, freePublic);
        fields = allocBytes(16);
        const verPtr = fields;
        const kemPtr = fields + 4;
        const aeadPtr = fields + 8;
        const ctLenPtr = fields + 12;
        checkStatus(
          exp.quantaegis_wasm_envelope_inspect(
            envPtr,
            envBytes.length,
            verPtr,
            kemPtr,
            aeadPtr,
            ctLenPtr,
          ),
          "Envelope.inspect",
        );
        const version = readU32(verPtr);
        const kemWireId = readU32(kemPtr);
        const aeadWireId = readU32(aeadPtr);
        const kemCtLen = readU32(ctLenPtr);
        const kem = KEM_NAME_BY_WIRE_ID.get(kemWireId);
        const aead = AEAD_NAME_BY_WIRE_ID.get(aeadWireId);
        if (!kem || !aead) {
          throw new QuantAegisWasmError(-12, "Envelope.inspect failed: unsupported algorithm");
        }
        return Object.freeze({ version, kem, aead, kemCtLen });
      } finally {
        freePublic(envPtr, envBytes.length);
        freePublic(fields, 16);
      }
    },
    seal(publicKey, plaintext, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const aeadSpec = parseAeadSpec(opts.aead);
      const pkBytes = asBytes(publicKey, "publicKey");
      const ptBytes = asBytes(plaintext, "plaintext");
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      const outCap = ENVELOPE_FIXED_HEADER_LEN + MAX_KEM_CT_LEN + ptBytes.length + AEAD_TAG_LEN;
      if (outCap > MAX_SLICE_LEN) {
        throw new RangeError(`plaintext length exceeds maximum WASM envelope capacity`);
      }
      let pkPtr = 0;
      let ptPtr = 0;
      let aadPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        ptPtr = writeOptionalBytes(ptBytes, freeSecret);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        outPtr = allocBytes(outCap);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_envelope_seal(
            policyId,
            pkPtr,
            pkBytes.length,
            aeadSpec.wireId,
            ptPtr,
            ptBytes.length,
            aadPtr,
            aadBytes.length,
            outPtr,
            outCap,
            outLenPtr,
          ),
          "Envelope.seal",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freeSecret(ptPtr, ptBytes.length);
        freePublic(aadPtr, aadBytes.length);
        freePublic(outPtr, outCap);
        freePublic(outLenPtr, 4);
        scrubStack();
      }
    },
    open(secretKey, envelope, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const skBytes = asBytes(secretKey, "secretKey");
      const envBytes = asBytes(envelope, "envelope");
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      const ptCap = envBytes.length;
      if (ptCap > MAX_SLICE_LEN) {
        throw new RangeError(`envelope length exceeds maximum WASM slice capacity`);
      }
      let skPtr = 0;
      let envPtr = 0;
      let aadPtr = 0;
      let ptPtr = 0;
      let ptLenPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        envPtr = writeBytes(envBytes, freePublic);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        ptPtr = allocBytes(ptCap);
        ptLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_envelope_open(
            policyId,
            skPtr,
            skBytes.length,
            envPtr,
            envBytes.length,
            aadPtr,
            aadBytes.length,
            ptPtr,
            ptCap,
            ptLenPtr,
          ),
          "Envelope.open",
        );
        return readCopy(ptPtr, readU32(ptLenPtr));
      } finally {
        freeSecret(skPtr, skBytes.length);
        freePublic(envPtr, envBytes.length);
        freePublic(aadPtr, aadBytes.length);
        freeSecret(ptPtr, ptCap);
        freePublic(ptLenPtr, 4);
        scrubStack();
      }
    },
    openWithKeyring(secretKeys, envelope, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const ignoreUnknown = Boolean(opts.ignoreUnknownAlgorithms);
      const maxAttempts = opts.maxAttempts ?? DEFAULT_MAX_KEYRING_ATTEMPTS;
      if (!Number.isInteger(maxAttempts) || maxAttempts < 0) {
        throw new RangeError("maxAttempts must be a non-negative integer");
      }
      if (!secretKeys || typeof secretKeys[Symbol.iterator] !== "function") {
        throw new TypeError("secretKeys must be an iterable of Uint8Array");
      }
      const envBytes = asBytes(envelope, "envelope");
      const hdr = Envelope.inspect(envBytes);
      const kemSpec = parseKemSpec(hdr.kem);
      checkStatus(
        exp.quantaegis_wasm_policy_validate_kem(policyId, kemSpec.wireId),
        "Envelope.openWithKeyring",
      );
      if (hdr.kemCtLen !== kemSpec.ctLen) {
        throw new QuantAegisWasmError(-2, "Envelope.openWithKeyring failed: invalid buffer length");
      }

      const candidates = [];
      for (const raw of secretKeys) {
        if (!(raw instanceof Uint8Array)) {
          throw new TypeError("each key in secretKeys must be a Uint8Array");
        }
        try {
          const wireId = readWireAlgorithm(raw);
          // Keep checking every header, but retain only keys we can actually try.
          if (wireId === kemSpec.wireId && candidates.length < maxAttempts) {
            candidates.push(raw);
          }
        } catch (err) {
          if (
            ignoreUnknown &&
            err instanceof QuantAegisWasmError &&
            err.code === -12 &&
            raw.length > AGILE_KEM_HEADER_LEN
          ) {
            continue;
          }
          throw err;
        }
      }

      for (const candidate of candidates) {
        try {
          return Envelope.open(candidate, envBytes, {
            aad: opts.aad,
            policy: opts.policy,
          });
        } catch (err) {
          if (err instanceof QuantAegisWasmError && err.code === -14) {
            continue;
          }
          throw err;
        }
      }
      throw new QuantAegisWasmError(-14, "Envelope.openWithKeyring failed: authentication failed");
    },
    inspectDetailed(envelope) {
      const envBytes = asBytes(envelope, "envelope");
      let envPtr = 0;
      let fields = 0;
      try {
        envPtr = writeBytes(envBytes, freePublic);
        fields = allocBytes(24 + KEY_ID_LEN);
        const verPtr = fields;
        const kemPtr = fields + 4;
        const aeadPtr = fields + 8;
        const ctLenPtr = fields + 12;
        const flagsPtr = fields + 16;
        const hasKidPtr = fields + 20;
        const kidPtr = fields + 24;
        checkStatus(
          exp.quantaegis_wasm_envelope_inspect_v2(
            envPtr,
            envBytes.length,
            verPtr,
            kemPtr,
            aeadPtr,
            ctLenPtr,
            flagsPtr,
            hasKidPtr,
            kidPtr,
            KEY_ID_LEN,
          ),
          "Envelope.inspectDetailed",
        );
        const version = readU32(verPtr);
        const kem = KEM_NAME_BY_WIRE_ID.get(readU32(kemPtr));
        const aead = AEAD_NAME_BY_WIRE_ID.get(readU32(aeadPtr));
        const kemCtLen = readU32(ctLenPtr);
        const flags = readU32(flagsPtr);
        const hasKid = readU32(hasKidPtr) !== 0;
        if (!kem || !aead) {
          throw new QuantAegisWasmError(-12, "Envelope.inspectDetailed failed: unsupported algorithm");
        }
        const kid = hasKid ? readCopy(kidPtr, KEY_ID_LEN) : null;
        return Object.freeze({ version, kem, aead, kemCtLen, flags, kid });
      } finally {
        freePublic(envPtr, envBytes.length);
        freePublic(fields, 24 + KEY_ID_LEN);
      }
    },
    deriveKid(publicKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const pkBytes = asBytes(publicKey, "publicKey");
      let pkPtr = 0;
      let kidPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        kidPtr = allocBytes(KEY_ID_LEN);
        checkStatus(
          exp.quantaegis_wasm_envelope_derive_kid(policyId, pkPtr, pkBytes.length, kidPtr, KEY_ID_LEN),
          "Envelope.deriveKid",
        );
        return readCopy(kidPtr, KEY_ID_LEN);
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freePublic(kidPtr, KEY_ID_LEN);
      }
    },
    deriveKidFromSecret(secretKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const skBytes = asBytes(secretKey, "secretKey");
      let skPtr = 0;
      let kidPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        kidPtr = allocBytes(KEY_ID_LEN);
        checkStatus(
          exp.quantaegis_wasm_envelope_derive_kid_from_secret(
            policyId,
            skPtr,
            skBytes.length,
            kidPtr,
            KEY_ID_LEN,
          ),
          "Envelope.deriveKidFromSecret",
        );
        return readCopy(kidPtr, KEY_ID_LEN);
      } finally {
        freeSecret(skPtr, skBytes.length);
        freePublic(kidPtr, KEY_ID_LEN);
        scrubStack();
      }
    },
    sealV2(publicKey, plaintext, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const aeadSpec = parseAeadSpec(opts.aead);
      const kidSpec = parseKidMode(opts.kidMode, opts.kid);
      const envOpts = parseEnvelopeOptionsFlags(opts);
      const pkBytes = asBytes(publicKey, "publicKey");
      const ptBytes = asBytes(plaintext, "plaintext");
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      if ((envOpts.optFlags & 0x02) === 0) {
        throw new QuantAegisWasmError(
          -11,
          "Envelope.sealV2 failed: algorithm violates active security policy",
        );
      }
      if (envOpts.allowedAead !== 0 && aeadSpec.wireId !== envOpts.allowedAead) {
        throw new QuantAegisWasmError(
          -11,
          "Envelope.sealV2 failed: algorithm violates active security policy",
        );
      }
      if ((envOpts.optFlags & 0x04) !== 0 && kidSpec.code === 0) {
        throw new QuantAegisWasmError(
          -11,
          "Envelope.sealV2 failed: algorithm violates active security policy",
        );
      }
      if (aadBytes.length > envOpts.maxAadLen || ptBytes.length > envOpts.maxPlaintextLen) {
        throw new QuantAegisWasmError(-2, "Envelope.sealV2 failed: invalid buffer length");
      }
      const outCap = ENVELOPE_V2_OVERHEAD + ptBytes.length;
      if (outCap > MAX_SLICE_LEN) {
        throw new RangeError("plaintext length exceeds maximum WASM envelope capacity");
      }
      let pkPtr = 0;
      let kidPtr = 0;
      let ptPtr = 0;
      let aadPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        kidPtr = writeOptionalBytes(kidSpec.bytes, freePublic);
        ptPtr = writeOptionalBytes(ptBytes, freeSecret);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        outPtr = allocBytes(outCap);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_envelope_seal_v2(
            policyId,
            pkPtr,
            pkBytes.length,
            aeadSpec.wireId,
            kidSpec.code,
            kidPtr,
            kidSpec.bytes.length,
            envOpts.optFlags,
            envOpts.allowedAead,
            envOpts.maxPlaintextLen,
            envOpts.maxAadLen,
            ptPtr,
            ptBytes.length,
            aadPtr,
            aadBytes.length,
            outPtr,
            outCap,
            outLenPtr,
          ),
          "Envelope.sealV2",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freePublic(kidPtr, kidSpec.bytes.length);
        freeSecret(ptPtr, ptBytes.length);
        freePublic(aadPtr, aadBytes.length);
        freePublic(outPtr, outCap);
        freePublic(outLenPtr, 4);
        scrubStack();
      }
    },
    openAuto(secretKey, envelope, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const envOpts = parseEnvelopeOptionsFlags(opts);
      const skBytes = asBytes(secretKey, "secretKey");
      const envBytes = asBytes(envelope, "envelope");
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      const ptCap = precheckOpenEnvelope(envBytes, aadBytes, envOpts, "Envelope.openAuto");
      let skPtr = 0;
      let envPtr = 0;
      let aadPtr = 0;
      let ptPtr = 0;
      let ptLenPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        envPtr = writeBytes(envBytes, freePublic);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        ptPtr = allocBytes(ptCap);
        ptLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_envelope_open_auto(
            policyId,
            skPtr,
            skBytes.length,
            envOpts.optFlags,
            envOpts.allowedAead,
            envOpts.maxPlaintextLen,
            envOpts.maxAadLen,
            envPtr,
            envBytes.length,
            aadPtr,
            aadBytes.length,
            ptPtr,
            ptCap,
            ptLenPtr,
          ),
          "Envelope.openAuto",
        );
        return readCopy(ptPtr, readU32(ptLenPtr));
      } finally {
        freeSecret(skPtr, skBytes.length);
        freePublic(envPtr, envBytes.length);
        freePublic(aadPtr, aadBytes.length);
        freeSecret(ptPtr, ptCap);
        freePublic(ptLenPtr, 4);
        scrubStack();
      }
    },
    createKeyring(options) {
      const opts = asOptions(options);
      const maxAttempts = opts.maxAttempts ?? DEFAULT_MAX_KEYRING_ATTEMPTS;
      if (!Number.isInteger(maxAttempts) || maxAttempts < 0 || maxAttempts > MAX_SLICE_LEN) {
        throw new RangeError("maxAttempts must be a non-negative 32-bit integer");
      }
      let handle = exp.quantaegis_wasm_kem_keyring_new(maxAttempts);
      if (handle <= 0) {
        checkStatus(handle, "Envelope.createKeyring");
      }
      function ensureOpen() {
        if (handle <= 0) {
          throw new QuantAegisWasmError(-1, "KemKeyring handle is closed");
        }
      }
      const ring = {
        get size() {
          ensureOpen();
          const n = exp.quantaegis_wasm_kem_keyring_len(handle);
          if (n < 0) checkStatus(n, "KemKeyring.size");
          return n;
        },
        addKey(secretKey, addOptions) {
          ensureOpen();
          const aOpts = asOptions(addOptions);
          const policyId = parsePolicyId(aOpts.policy ?? SecurityPolicy.PERMISSIVE);
          const kidSpec = parseKidMode(aOpts.kidMode, aOpts.kid);
          const ignoreUnknown = aOpts.ignoreUnknownAlgorithms ? 1 : 0;
          const skBytes = asBytes(secretKey, "secretKey");
          let skPtr = 0;
          let kidInPtr = 0;
          let kemOutPtr = 0;
          let kidOutPtr = 0;
          try {
            skPtr = writeBytes(skBytes, freeSecret);
            kidInPtr = writeOptionalBytes(kidSpec.bytes, freePublic);
            kemOutPtr = allocBytes(4);
            kidOutPtr = kidSpec.code === 1 ? allocBytes(KEY_ID_LEN) : 0;
            const rc = exp.quantaegis_wasm_kem_keyring_add_wire_key(
              handle,
              policyId,
              skPtr,
              skBytes.length,
              kidSpec.code,
              kidInPtr,
              kidSpec.bytes.length,
              ignoreUnknown,
              kemOutPtr,
              kidOutPtr,
              kidSpec.code === 1 ? KEY_ID_LEN : 0,
            );
            if (rc === 1) {
              return Object.freeze({ skipped: true, algorithm: null, kid: null });
            }
            checkStatus(rc, "KemKeyring.addKey");
            const algorithm = KEM_NAME_BY_WIRE_ID.get(readU32(kemOutPtr)) ?? null;
            const kid =
              kidSpec.code === 1
                ? readCopy(kidOutPtr, KEY_ID_LEN)
                : kidSpec.code === 2
                  ? kidSpec.bytes.slice()
                  : null;
            return Object.freeze({ skipped: false, algorithm, kid });
          } finally {
            freeSecret(skPtr, skBytes.length);
            freePublic(kidInPtr, kidSpec.bytes.length);
            freePublic(kemOutPtr, 4);
            freePublic(kidOutPtr, kidSpec.code === 1 ? KEY_ID_LEN : 0);
            scrubStack();
          }
        },
        openWithMetadata(envelope, openOptions) {
          ensureOpen();
          const oOpts = asOptions(openOptions);
          const policyId = parsePolicyId(oOpts.policy);
          const envOpts = parseEnvelopeOptionsFlags(oOpts);
          const envBytes = asBytes(envelope, "envelope");
          const aadBytes = oOpts.aad !== undefined ? asBytes(oOpts.aad, "aad") : EMPTY_INPUT;
          const ptCap = precheckOpenEnvelope(envBytes, aadBytes, envOpts, "KemKeyring.open");
          let envPtr = 0;
          let aadPtr = 0;
          let ptPtr = 0;
          let ptLenPtr = 0;
          let metaPtr = 0;
          try {
            envPtr = writeBytes(envBytes, freePublic);
            aadPtr = writeOptionalBytes(aadBytes, freePublic);
            ptPtr = allocBytes(ptCap);
            ptLenPtr = allocBytes(4);
            metaPtr = allocBytes(24);
            checkStatus(
              exp.quantaegis_wasm_kem_keyring_open(
                handle,
                policyId,
                envOpts.optFlags,
                envOpts.allowedAead,
                envOpts.maxPlaintextLen,
                envOpts.maxAadLen,
                envPtr,
                envBytes.length,
                aadPtr,
                aadBytes.length,
                ptPtr,
                ptCap,
                ptLenPtr,
                metaPtr,
              ),
              "KemKeyring.open",
            );
            const plaintext = readCopy(ptPtr, readU32(ptLenPtr));
            const version = readU32(metaPtr);
            const kem = KEM_NAME_BY_WIRE_ID.get(readU32(metaPtr + 4));
            const aead = AEAD_NAME_BY_WIRE_ID.get(readU32(metaPtr + 8));
            const keyIndex = readU32(metaPtr + 12);
            const attempts = readU32(metaPtr + 16);
            const hasKid = readU32(metaPtr + 20) !== 0;
            return Object.freeze({ plaintext, version, kem, aead, keyIndex, attempts, hasKid });
          } finally {
            freePublic(envPtr, envBytes.length);
            freePublic(aadPtr, aadBytes.length);
            freeSecret(ptPtr, ptCap);
            freePublic(ptLenPtr, 4);
            freePublic(metaPtr, 24);
            scrubStack();
          }
        },
        open(envelope, openOptions) {
          return ring.openWithMetadata(envelope, openOptions).plaintext;
        },
        openStream(prefix, openOptions) {
          ensureOpen();
          return createStreamOpenerFromHandleOrKey(null, handle, prefix, openOptions);
        },
        close() {
          if (handle > 0) {
            const h = handle;
            handle = 0;
            exp.quantaegis_wasm_kem_keyring_free(h);
            scrubStack();
          }
        },
      };
      if (typeof Symbol !== "undefined" && typeof Symbol.dispose === "symbol") {
        ring[Symbol.dispose] = () => ring.close();
      }
      return Object.freeze(ring);
    },
    STREAM_CHUNK_LEN,
    DEFAULT_MAX_STREAM_PLAINTEXT_LEN,
    HARD_MAX_STREAM_PLAINTEXT_LEN,
    streamPrefixLen(buf) {
      const bytes = asBytes(buf, "buf");
      let bufPtr = 0;
      let lenPtr = 0;
      try {
        bufPtr = writeOptionalBytes(bytes, freePublic);
        lenPtr = allocBytes(4);
        const rc = exp.quantaegis_wasm_stream_prefix_len(bufPtr, bytes.length, lenPtr);
        if (rc === 0) return null;
        if (rc === 1) return readU32(lenPtr);
        checkStatus(rc, "Envelope.streamPrefixLen");
        return null;
      } finally {
        freePublic(bufPtr, bytes.length);
        freePublic(lenPtr, 4);
      }
    },
    inspectStreamHeader(buf) {
      const bytes = asBytes(buf, "buf");
      let bufPtr = 0;
      let fields = 0;
      try {
        bufPtr = writeBytes(bytes, freePublic);
        fields = allocBytes(24 + KEY_ID_LEN);
        checkStatus(
          exp.quantaegis_wasm_stream_inspect_header(
            bufPtr,
            bytes.length,
            fields,
            fields + 4,
            fields + 8,
            fields + 12,
            fields + 16,
            fields + 20,
            fields + 24,
            KEY_ID_LEN,
          ),
          "Envelope.inspectStreamHeader",
        );
        const version = readU32(fields);
        const kem = KEM_NAME_BY_WIRE_ID.get(readU32(fields + 4));
        const aead = AEAD_NAME_BY_WIRE_ID.get(readU32(fields + 8));
        const kemCtLen = readU32(fields + 12);
        const flags = readU32(fields + 16);
        const hasKid = readU32(fields + 20) !== 0;
        if (!kem || !aead) {
          throw new QuantAegisWasmError(-12, "Envelope.inspectStreamHeader failed: unsupported algorithm");
        }
        const kid = hasKid ? readCopy(fields + 24, KEY_ID_LEN) : null;
        return Object.freeze({ version, kem, aead, kemCtLen, flags, kid });
      } finally {
        freePublic(bufPtr, bytes.length);
        freePublic(fields, 24 + KEY_ID_LEN);
      }
    },
    createStreamSealer(publicKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const aeadSpec = parseAeadSpec(opts.aead);
      const kidSpec = parseKidMode(opts.kidMode, opts.kid);
      const sOpts = parseStreamOptions(opts);
      const pkBytes = asBytes(publicKey, "publicKey");
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      if (aadBytes.length > sOpts.maxAadLen) {
        throw new QuantAegisWasmError(-2, "Envelope.createStreamSealer failed: invalid buffer length");
      }
      if (sOpts.allowedAead !== 0 && aeadSpec.wireId !== sOpts.allowedAead) {
        throw new QuantAegisWasmError(
          -11,
          "Envelope.createStreamSealer failed: algorithm violates active security policy",
        );
      }
      if (sOpts.requireKid !== 0 && kidSpec.code === 0) {
        throw new QuantAegisWasmError(
          -11,
          "Envelope.createStreamSealer failed: algorithm violates active security policy",
        );
      }
      let pkPtr = 0;
      let kidPtr = 0;
      let aadPtr = 0;
      let prefixPtr = 0;
      let prefixLenPtr = 0;
      let handle = 0;
      let prefix;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        kidPtr = writeOptionalBytes(kidSpec.bytes, freePublic);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        prefixPtr = allocBytes(STREAM_MAX_PREFIX_LEN);
        prefixLenPtr = allocBytes(4);
        const rc = exp.quantaegis_wasm_stream_sealer_new(
          policyId,
          pkPtr,
          pkBytes.length,
          aeadSpec.wireId,
          kidSpec.code,
          kidPtr,
          kidSpec.bytes.length,
          sOpts.requireKid,
          sOpts.allowedAead,
          sOpts.maxPtLo,
          sOpts.maxPtHi,
          sOpts.maxAadLen,
          aadPtr,
          aadBytes.length,
          prefixPtr,
          STREAM_MAX_PREFIX_LEN,
          prefixLenPtr,
        );
        if (rc <= 0) checkStatus(rc, "Envelope.createStreamSealer");
        handle = rc;
        prefix = readCopy(prefixPtr, readU32(prefixLenPtr));
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freePublic(kidPtr, kidSpec.bytes.length);
        freePublic(aadPtr, aadBytes.length);
        freePublic(prefixPtr, STREAM_MAX_PREFIX_LEN);
        freePublic(prefixLenPtr, 4);
        scrubStack();
      }
      const ensureOpen = () => {
        if (handle <= 0) {
          throw new QuantAegisWasmError(-1, "EnvelopeStreamSealer handle is closed");
        }
      };
      const sealer = {
        get prefix() {
          return prefix.slice();
        },
        push(plaintext) {
          ensureOpen();
          const ptBytes = asBytes(plaintext, "plaintext");
          if (ptBytes.length === 0) return new Uint8Array(0);
          const parts = [];
          for (let off = 0; off < ptBytes.length; off += STREAM_CHUNK_LEN) {
            const slice = ptBytes.subarray(off, Math.min(off + STREAM_CHUNK_LEN, ptBytes.length));
            const outCap = STREAM_MAX_RECORD_WIRE_LEN;
            let ptPtr = 0;
            let outPtr = 0;
            let outLenPtr = 0;
            try {
              ptPtr = writeBytes(slice, freeSecret);
              outPtr = allocBytes(outCap);
              outLenPtr = allocBytes(4);
              const rc = exp.quantaegis_wasm_stream_sealer_push(
                handle,
                ptPtr,
                slice.length,
                outPtr,
                outCap,
                outLenPtr,
              );
              if (rc !== 0) {
                handle = 0;
                checkStatus(rc, "EnvelopeStreamSealer.push");
              }
              const n = readU32(outLenPtr);
              if (n > 0) parts.push(readCopy(outPtr, n));
            } finally {
              freeSecret(ptPtr, slice.length);
              freePublic(outPtr, outCap);
              freePublic(outLenPtr, 4);
              scrubStack();
            }
          }
          return concatUint8Arrays(parts);
        },
        finish() {
          ensureOpen();
          const h = handle;
          handle = 0;
          const outCap = STREAM_MAX_RECORD_WIRE_LEN;
          let outPtr = 0;
          let outLenPtr = 0;
          try {
            outPtr = allocBytes(outCap);
            outLenPtr = allocBytes(4);
            checkStatus(
              exp.quantaegis_wasm_stream_sealer_finish(h, outPtr, outCap, outLenPtr),
              "EnvelopeStreamSealer.finish",
            );
            return readCopy(outPtr, readU32(outLenPtr));
          } finally {
            freePublic(outPtr, outCap);
            freePublic(outLenPtr, 4);
            scrubStack();
          }
        },
        close() {
          if (handle > 0) {
            const h = handle;
            handle = 0;
            exp.quantaegis_wasm_stream_sealer_free(h);
            scrubStack();
          }
        },
      };
      if (typeof Symbol !== "undefined" && typeof Symbol.dispose === "symbol") {
        sealer[Symbol.dispose] = () => sealer.close();
      }
      return Object.freeze(sealer);
    },
    createStreamOpener(secretKey, prefix, options) {
      return createStreamOpenerFromHandleOrKey(secretKey, 0, prefix, options);
    },
    createSealTransformStream(publicKey, options) {
      if (typeof TransformStream === "undefined") {
        throw new Error("TransformStream is not available in this JavaScript runtime");
      }
      const sealer = Envelope.createStreamSealer(publicKey, options);
      let prefixSent = false;
      return new TransformStream({
        start(controller) {
          controller.enqueue(sealer.prefix);
          prefixSent = true;
        },
        transform(chunk, controller) {
          try {
            if (!prefixSent) {
              controller.enqueue(sealer.prefix);
              prefixSent = true;
            }
            const out = sealer.push(chunk);
            if (out.length > 0) controller.enqueue(out);
          } catch (err) {
            sealer.close();
            throw err;
          }
        },
        flush(controller) {
          try {
            const tail = sealer.finish();
            if (tail.length > 0) controller.enqueue(tail);
          } finally {
            sealer.close();
          }
        },
        cancel() {
          sealer.close();
        },
      });
    },
    createOpenTransformStream(secretKeyOrKeyring, options) {
      if (typeof TransformStream === "undefined") {
        throw new Error("TransformStream is not available in this JavaScript runtime");
      }
      const isKeyring =
        secretKeyOrKeyring !== null &&
        typeof secretKeyOrKeyring === "object" &&
        typeof secretKeyOrKeyring.openStream === "function";
      let prefixParts = [];
      let prefixBuffered = 0;
      let expectedPrefixLen = null;
      let opener = null;
      const cleanup = () => {
        if (opener !== null) {
          opener.close();
          opener = null;
        }
        prefixParts = [];
        prefixBuffered = 0;
      };
      return new TransformStream({
        transform(chunk, controller) {
          try {
            let bytes = asBytes(chunk, "chunk");
            if (bytes.length === 0) return;
            if (opener === null) {
              if (expectedPrefixLen === null) {
                const needHdr = Math.max(0, ENVELOPE_V2_FIXED_HEADER_LEN - prefixBuffered);
                const take = bytes.subarray(0, Math.min(needHdr, bytes.length));
                prefixParts.push(take);
                prefixBuffered += take.length;
                bytes = bytes.subarray(take.length);
                const joined = concatUint8Arrays(prefixParts);
                expectedPrefixLen = Envelope.streamPrefixLen(joined);
                prefixParts = [joined];
                if (expectedPrefixLen === null) return;
              }
              const need = expectedPrefixLen - prefixBuffered;
              if (need > 0) {
                const take = bytes.subarray(0, Math.min(need, bytes.length));
                prefixParts.push(take);
                prefixBuffered += take.length;
                bytes = bytes.subarray(take.length);
              }
              if (prefixBuffered < expectedPrefixLen) return;
              const prefixBytes = concatUint8Arrays(prefixParts);
              prefixParts = [];
              opener = isKeyring
                ? secretKeyOrKeyring.openStream(prefixBytes, options)
                : Envelope.createStreamOpener(secretKeyOrKeyring, prefixBytes, options);
              if (bytes.length === 0) return;
            }
            const pt = opener.push(bytes);
            if (pt.length > 0) controller.enqueue(pt);
          } catch (err) {
            cleanup();
            throw err;
          }
        },
        flush() {
          try {
            if (opener === null) {
              throw new QuantAegisWasmError(
                -5,
                "Envelope.createOpenTransformStream failed: truncated stream prefix",
              );
            }
            opener.finish();
          } finally {
            cleanup();
          }
        },
        cancel() {
          cleanup();
        },
      });
    },
  });

  function createStreamOpenerFromHandleOrKey(secretKey, ringHandle, prefix, options) {
    const opts = asOptions(options);
    const policyId = parsePolicyId(opts.policy);
    const sOpts = parseStreamOptions(opts);
    const prefixBytes = asBytes(prefix, "prefix");
    const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
    if (aadBytes.length > sOpts.maxAadLen) {
      throw new QuantAegisWasmError(-2, "Envelope.createStreamOpener failed: invalid buffer length");
    }
    if (prefixBytes.length > STREAM_MAX_PREFIX_LEN) {
      throw new QuantAegisWasmError(-5, "Envelope.createStreamOpener failed: invalid ciphertext");
    }
    const skBytes = secretKey !== null ? asBytes(secretKey, "secretKey") : EMPTY_INPUT;
    let skPtr = 0;
    let prefixPtr = 0;
    let aadPtr = 0;
    let handle = 0;
    try {
      if (secretKey !== null) {
        skPtr = writeBytes(skBytes, freeSecret);
      }
      prefixPtr = writeBytes(prefixBytes, freePublic);
      aadPtr = writeOptionalBytes(aadBytes, freePublic);
      const rc =
        secretKey !== null
          ? exp.quantaegis_wasm_stream_opener_new(
              policyId,
              skPtr,
              skBytes.length,
              sOpts.requireKid,
              sOpts.allowedAead,
              sOpts.maxPtLo,
              sOpts.maxPtHi,
              sOpts.maxAadLen,
              prefixPtr,
              prefixBytes.length,
              aadPtr,
              aadBytes.length,
            )
          : exp.quantaegis_wasm_stream_opener_new_with_keyring(
              ringHandle,
              policyId,
              sOpts.requireKid,
              sOpts.allowedAead,
              sOpts.maxPtLo,
              sOpts.maxPtHi,
              sOpts.maxAadLen,
              prefixPtr,
              prefixBytes.length,
              aadPtr,
              aadBytes.length,
            );
      if (rc <= 0) checkStatus(rc, "Envelope.createStreamOpener");
      handle = rc;
    } finally {
      freeSecret(skPtr, skBytes.length);
      freePublic(prefixPtr, prefixBytes.length);
      freePublic(aadPtr, aadBytes.length);
      scrubStack();
    }
    const ensureOpen = () => {
      if (handle <= 0) {
        throw new QuantAegisWasmError(-1, "EnvelopeStreamOpener handle is closed");
      }
    };
    const opener = {
      push(ciphertext) {
        ensureOpen();
        const ctBytes = asBytes(ciphertext, "ciphertext");
        if (ctBytes.length === 0) return new Uint8Array(0);
        const parts = [];
        const outCap = STREAM_CHUNK_LEN * 2;
        for (let off = 0; off < ctBytes.length; off += STREAM_CHUNK_LEN) {
          const slice = ctBytes.subarray(off, Math.min(off + STREAM_CHUNK_LEN, ctBytes.length));
          let ctPtr = 0;
          let outPtr = 0;
          let outLenPtr = 0;
          try {
            ctPtr = writeBytes(slice, freePublic);
            outPtr = allocBytes(outCap);
            outLenPtr = allocBytes(4);
            const rc = exp.quantaegis_wasm_stream_opener_push(
              handle,
              ctPtr,
              slice.length,
              outPtr,
              outCap,
              outLenPtr,
            );
            if (rc !== 0) {
              handle = 0;
              checkStatus(rc, "EnvelopeStreamOpener.push");
            }
            const n = readU32(outLenPtr);
            if (n > 0) parts.push(readCopy(outPtr, n));
          } finally {
            freePublic(ctPtr, slice.length);
            freeSecret(outPtr, outCap);
            freePublic(outLenPtr, 4);
            scrubStack();
          }
        }
        return concatUint8Arrays(parts);
      },
      finish() {
        ensureOpen();
        const h = handle;
        handle = 0;
        let metaPtr = 0;
        try {
          metaPtr = allocBytes(40);
          checkStatus(
            exp.quantaegis_wasm_stream_opener_finish(h, metaPtr),
            "EnvelopeStreamOpener.finish",
          );
          const version = readU32(metaPtr);
          const kem = KEM_NAME_BY_WIRE_ID.get(readU32(metaPtr + 4));
          const aead = AEAD_NAME_BY_WIRE_ID.get(readU32(metaPtr + 8));
          const keyIndex = readU32(metaPtr + 12);
          const attempts = readU32(metaPtr + 16);
          const hasKid = readU32(metaPtr + 20) !== 0;
          const totalPlaintextLen = readU32(metaPtr + 24) + readU32(metaPtr + 28) * 0x100000000;
          const recordCount = readU32(metaPtr + 32) + readU32(metaPtr + 36) * 0x100000000;
          return Object.freeze({
            version,
            kem,
            aead,
            keyIndex,
            attempts,
            hasKid,
            totalPlaintextLen,
            recordCount,
          });
        } finally {
          freePublic(metaPtr, 40);
          scrubStack();
        }
      },
      close() {
        if (handle > 0) {
          const h = handle;
          handle = 0;
          exp.quantaegis_wasm_stream_opener_free(h);
          scrubStack();
        }
      },
    };
    if (typeof Symbol !== "undefined" && typeof Symbol.dispose === "symbol") {
      opener[Symbol.dispose] = () => opener.close();
    }
    return Object.freeze(opener);
  }

  const HpkeBase = Object.freeze({
    SUITE_ML_KEM_768: HPKE_SUITE_ML_KEM_768.name,
    SUITE_MLKEM768_X25519: HPKE_SUITE_MLKEM768_X25519.name,
    seal(publicKey, plaintext, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const suite = parseHpkeSuite(opts.suite);
      const pkBytes = asBytes(publicKey, "publicKey");
      const ptBytes = asBytes(plaintext, "plaintext");
      const infoBytes = opts.info !== undefined ? asBytes(opts.info, "info") : EMPTY_INPUT;
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      const ctCap = ptBytes.length + AEAD_TAG_LEN;
      if (ctCap > MAX_SLICE_LEN) {
        throw new RangeError("plaintext length exceeds maximum WASM HPKE capacity");
      }
      let pkPtr = 0;
      let infoPtr = 0;
      let aadPtr = 0;
      let ptPtr = 0;
      let encPtr = 0;
      let encLenPtr = 0;
      let ctPtr = 0;
      let ctLenPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        infoPtr = writeOptionalBytes(infoBytes, freePublic);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        ptPtr = writeOptionalBytes(ptBytes, freeSecret);
        encPtr = allocBytes(suite.encLen);
        encLenPtr = allocBytes(4);
        ctPtr = allocBytes(ctCap);
        ctLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_hpke_base_seal(
            policyId,
            suite.kemId,
            suite.kdfId,
            suite.aeadId,
            pkPtr,
            pkBytes.length,
            infoPtr,
            infoBytes.length,
            aadPtr,
            aadBytes.length,
            ptPtr,
            ptBytes.length,
            encPtr,
            suite.encLen,
            encLenPtr,
            ctPtr,
            ctCap,
            ctLenPtr,
          ),
          "HpkeBase.seal",
        );
        return Object.freeze({
          enc: readCopy(encPtr, readU32(encLenPtr)),
          ctTag: readCopy(ctPtr, readU32(ctLenPtr)),
        });
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freePublic(infoPtr, infoBytes.length);
        freePublic(aadPtr, aadBytes.length);
        freeSecret(ptPtr, ptBytes.length);
        freePublic(encPtr, suite.encLen);
        freePublic(encLenPtr, 4);
        freePublic(ctPtr, ctCap);
        freePublic(ctLenPtr, 4);
        scrubStack();
      }
    },
    open(secretKey, enc, ctTag, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const suite = parseHpkeSuite(opts.suite);
      const skBytes = asBytes(secretKey, "secretKey");
      const encBytes = asBytes(enc, "enc");
      const ctBytes = asBytes(ctTag, "ctTag");
      const infoBytes = opts.info !== undefined ? asBytes(opts.info, "info") : EMPTY_INPUT;
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : EMPTY_INPUT;
      const ptCap = ctBytes.length;
      let skPtr = 0;
      let encPtr = 0;
      let infoPtr = 0;
      let aadPtr = 0;
      let ctPtr = 0;
      let ptPtr = 0;
      let ptLenPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        encPtr = writeBytes(encBytes, freePublic);
        infoPtr = writeOptionalBytes(infoBytes, freePublic);
        aadPtr = writeOptionalBytes(aadBytes, freePublic);
        ctPtr = writeBytes(ctBytes, freePublic);
        ptPtr = allocBytes(ptCap);
        ptLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_hpke_base_open(
            policyId,
            suite.kemId,
            suite.kdfId,
            suite.aeadId,
            skPtr,
            skBytes.length,
            encPtr,
            encBytes.length,
            infoPtr,
            infoBytes.length,
            aadPtr,
            aadBytes.length,
            ctPtr,
            ctBytes.length,
            ptPtr,
            ptCap,
            ptLenPtr,
          ),
          "HpkeBase.open",
        );
        return readCopy(ptPtr, readU32(ptLenPtr));
      } finally {
        freeSecret(skPtr, skBytes.length);
        freePublic(encPtr, encBytes.length);
        freePublic(infoPtr, infoBytes.length);
        freePublic(aadPtr, aadBytes.length);
        freePublic(ctPtr, ctBytes.length);
        freeSecret(ptPtr, ptCap);
        freePublic(ptLenPtr, 4);
        scrubStack();
      }
    },
    sealConcat(publicKey, plaintext, options) {
      const { enc, ctTag } = HpkeBase.seal(publicKey, plaintext, options);
      const out = new Uint8Array(enc.length + ctTag.length);
      out.set(enc, 0);
      out.set(ctTag, enc.length);
      return out;
    },
    openConcat(secretKey, combined, options) {
      const opts = asOptions(options);
      const suite = parseHpkeSuite(opts.suite);
      const bytes = asBytes(combined, "combined");
      if (bytes.length < suite.encLen + AEAD_TAG_LEN) {
        throw new QuantAegisWasmError(-5, "HpkeBase.openConcat failed: invalid ciphertext");
      }
      return HpkeBase.open(
        secretKey,
        bytes.subarray(0, suite.encLen),
        bytes.subarray(suite.encLen),
        options,
      );
    },
  });

  // Both raw hash exports finish reading their input before writing output.
  // Keep the full allocation length for cleanup even when the output is shorter.
  function hashIntoCopy(data, outLen, hash, op) {
    const input = asBytes(data, "data");
    const len = input.length;
    const size = Math.max(len, outLen);
    let ptr = 0;
    try {
      ptr = allocBytes(size);
      if (len) new Uint8Array(memory.buffer, ptr, len).set(input);
      checkStatus(hash(len ? ptr : 0, len, outLen ? ptr : 0, outLen), op);
      return readCopy(ptr, outLen);
    } finally {
      freeSecret(ptr, size);
      scrubStack();
    }
  }

  const CMS_AEAD_TO_ID = new Map([
    ["aes-128-gcm", 1],
    ["aes_128_gcm", 1],
    ["aes128-gcm", 1],
    ["aes-256-gcm", 2],
    ["aes_256_gcm", 2],
    ["aes256-gcm", 2],
  ]);
  const CMS_AEAD_NAME_BY_ID = new Map([
    [1, "AES-128-GCM"],
    [2, "AES-256-GCM"],
  ]);
  const CMS_WRAP_TO_ID = new Map([
    ["aes-128-kw", 1],
    ["aes128-wrap", 1],
    ["aes_128_kw", 1],
    ["aes-256-kw", 2],
    ["aes256-wrap", 2],
    ["aes_256_kw", 2],
  ]);
  const CMS_WRAP_NAME_BY_ID = new Map([
    [1, "AES-128-KW"],
    [2, "AES-256-KW"],
  ]);

  function packCmsRecipients(recipients) {
    if (!Array.isArray(recipients) || recipients.length === 0) {
      throw new QuantAegisWasmError(-2, "Cms.encrypt failed: recipients must be a non-empty array");
    }
    const items = [];
    let totalLen = 4;
    let overheadEst = 256;
    for (const r of recipients) {
      if (r === null || typeof r !== "object") {
        throw new TypeError("each CMS recipient must be an object { publicKey, ski, ukm?, wrap? }");
      }
      const pk = asBytes(r.publicKey, "recipient.publicKey");
      const ski = asBytes(r.ski, "recipient.ski");
      const hasUkm = r.ukm !== undefined && r.ukm !== null ? 1 : 0;
      const ukm = hasUkm ? asBytes(r.ukm, "recipient.ukm") : EMPTY_INPUT;
      let wrapId = 0;
      if (r.wrap !== undefined && r.wrap !== null) {
        if (typeof r.wrap !== "string") throw new TypeError("recipient.wrap must be a string");
        wrapId = CMS_WRAP_TO_ID.get(r.wrap.toLowerCase()) ?? -1;
        if (wrapId < 0) {
          throw new QuantAegisWasmError(-12, `unsupported CMS wrap algorithm: ${r.wrap}`);
        }
      }
      totalLen += 4 + pk.length + 4 + ski.length + 4 + 4 + ukm.length + 4;
      overheadEst += 2048 + ski.length + ukm.length;
      items.push({ pk, ski, hasUkm, ukm, wrapId });
    }
    const buf = new Uint8Array(totalLen);
    const dv = new DataView(buf.buffer);
    let off = 0;
    dv.setUint32(off, items.length, true);
    off += 4;
    for (const it of items) {
      dv.setUint32(off, it.pk.length, true);
      off += 4;
      buf.set(it.pk, off);
      off += it.pk.length;
      dv.setUint32(off, it.ski.length, true);
      off += 4;
      buf.set(it.ski, off);
      off += it.ski.length;
      dv.setUint32(off, it.hasUkm, true);
      off += 4;
      dv.setUint32(off, it.ukm.length, true);
      off += 4;
      buf.set(it.ukm, off);
      off += it.ukm.length;
      dv.setUint32(off, it.wrapId, true);
      off += 4;
    }
    return { blob: buf, overheadEst };
  }

  const Cms = Object.freeze({
    encrypt(recipients, plaintext, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const aeadName = opts.contentAead === undefined ? "aes-256-gcm" : opts.contentAead;
      if (typeof aeadName !== "string") throw new TypeError("contentAead must be a string");
      const contentAeadId = CMS_AEAD_TO_ID.get(aeadName.toLowerCase());
      if (contentAeadId === undefined) {
        throw new QuantAegisWasmError(-12, `unsupported CMS contentAead: ${aeadName}`);
      }
      const maxPtLen =
        opts.maxPlaintextLen === undefined ? DEFAULT_MAX_PLAINTEXT_LEN : opts.maxPlaintextLen;
      const maxRecipients =
        opts.maxRecipients === undefined ? DEFAULT_MAX_KEYRING_ATTEMPTS : opts.maxRecipients;
      if (!Number.isInteger(maxPtLen) || maxPtLen < 0 || maxPtLen > MAX_SLICE_LEN) {
        throw new RangeError("maxPlaintextLen must be a valid non-negative 32-bit integer");
      }
      if (!Number.isInteger(maxRecipients) || maxRecipients < 1 || maxRecipients > MAX_SLICE_LEN) {
        throw new RangeError("maxRecipients must be a positive 32-bit integer");
      }
      const ptBytes = asBytes(plaintext, "plaintext");
      if (ptBytes.length > maxPtLen) {
        throw new QuantAegisWasmError(-2, "Cms.encrypt failed: invalid buffer length");
      }
      const authAttrsBytes =
        opts.authAttrsDer !== undefined && opts.authAttrsDer !== null
          ? asBytes(opts.authAttrsDer, "authAttrsDer")
          : EMPTY_INPUT;
      const { blob, overheadEst } = packCmsRecipients(recipients);
      const outCap = overheadEst + authAttrsBytes.length + ptBytes.length;
      if (outCap > MAX_SLICE_LEN) {
        throw new RangeError("CMS message exceeds maximum WASM capacity");
      }
      let blobPtr = 0;
      let aaPtr = 0;
      let ptPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        blobPtr = writeBytes(blob, freePublic);
        aaPtr = writeOptionalBytes(authAttrsBytes, freePublic);
        ptPtr = writeOptionalBytes(ptBytes, freeSecret);
        outPtr = allocBytes(outCap);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_cms_encrypt(
            policyId,
            contentAeadId,
            blobPtr,
            blob.length,
            aaPtr,
            authAttrsBytes.length,
            maxPtLen,
            maxRecipients,
            ptPtr,
            ptBytes.length,
            outPtr,
            outCap,
            outLenPtr,
          ),
          "Cms.encrypt",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freePublic(blobPtr, blob.length);
        freePublic(aaPtr, authAttrsBytes.length);
        freeSecret(ptPtr, ptBytes.length);
        freePublic(outPtr, outCap);
        freePublic(outLenPtr, 4);
        scrubStack();
      }
    },
    encodePem(der) {
      const derBytes = asBytes(der, "der");
      const b64Len = Math.ceil(derBytes.length / 3) * 4;
      const pemCap = 64 + b64Len + Math.ceil(b64Len / 64) + 16;
      let derPtr = 0;
      let pemPtr = 0;
      let pemLenPtr = 0;
      try {
        derPtr = writeBytes(derBytes, freePublic);
        pemPtr = allocBytes(pemCap);
        pemLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_cms_encode_pem(derPtr, derBytes.length, pemPtr, pemCap, pemLenPtr),
          "Cms.encodePem",
        );
        return new TextDecoder().decode(readCopy(pemPtr, readU32(pemLenPtr)));
      } finally {
        freePublic(derPtr, derBytes.length);
        freePublic(pemPtr, pemCap);
        freePublic(pemLenPtr, 4);
      }
    },
    decodePem(pem) {
      const pemBytes = asBytes(pem, "pem");
      const derCap = pemBytes.length + 16;
      let pemPtr = 0;
      let derPtr = 0;
      let derLenPtr = 0;
      try {
        pemPtr = writeBytes(pemBytes, freePublic);
        derPtr = allocBytes(derCap);
        derLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_cms_decode_pem(pemPtr, pemBytes.length, derPtr, derCap, derLenPtr),
          "Cms.decodePem",
        );
        return readCopy(derPtr, readU32(derLenPtr));
      } finally {
        freePublic(pemPtr, pemBytes.length);
        freePublic(derPtr, derCap);
        freePublic(derLenPtr, 4);
      }
    },
    encryptPem(recipients, plaintext, options) {
      return Cms.encodePem(Cms.encrypt(recipients, plaintext, options));
    },
    decrypt(secretKey, cmsDer, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const maxPtLen =
        opts.maxPlaintextLen === undefined ? DEFAULT_MAX_PLAINTEXT_LEN : opts.maxPlaintextLen;
      const maxRecipients =
        opts.maxRecipients === undefined ? DEFAULT_MAX_KEYRING_ATTEMPTS : opts.maxRecipients;
      if (!Number.isInteger(maxPtLen) || maxPtLen < 0 || maxPtLen > MAX_SLICE_LEN) {
        throw new RangeError("maxPlaintextLen must be a valid non-negative 32-bit integer");
      }
      if (!Number.isInteger(maxRecipients) || maxRecipients < 1 || maxRecipients > MAX_SLICE_LEN) {
        throw new RangeError("maxRecipients must be a positive 32-bit integer");
      }
      const skBytes = asBytes(secretKey, "secretKey");
      const derBytes = asBytes(cmsDer, "cmsDer");
      const skiBytes =
        opts.expectedSki !== undefined && opts.expectedSki !== null
          ? asBytes(opts.expectedSki, "expectedSki")
          : EMPTY_INPUT;
      const ptCap = Math.min(derBytes.length, maxPtLen);
      let skPtr = 0;
      let skiPtr = 0;
      let derPtr = 0;
      let ptPtr = 0;
      let ptLenPtr = 0;
      let metaPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        skiPtr = writeOptionalBytes(skiBytes, freePublic);
        derPtr = writeBytes(derBytes, freePublic);
        ptPtr = ptCap > 0 ? allocBytes(ptCap) : 0;
        ptLenPtr = allocBytes(4);
        metaPtr = allocBytes(24);
        checkStatus(
          exp.quantaegis_wasm_cms_decrypt(
            policyId,
            skPtr,
            skBytes.length,
            skiPtr,
            skiBytes.length,
            maxPtLen,
            maxRecipients,
            derPtr,
            derBytes.length,
            ptPtr,
            ptCap,
            ptLenPtr,
            metaPtr,
          ),
          "Cms.decrypt",
        );
        const plaintext = readCopy(ptPtr, readU32(ptLenPtr));
        const contentAead = CMS_AEAD_NAME_BY_ID.get(readU32(metaPtr));
        const kem = KEM_NAME_BY_WIRE_ID.get(readU32(metaPtr + 4));
        const wrap = CMS_WRAP_NAME_BY_ID.get(readU32(metaPtr + 8));
        const recipientIndex = readU32(metaPtr + 12);
        const hasUkm = readU32(metaPtr + 16) !== 0;
        const hasAuthAttrs = readU32(metaPtr + 20) !== 0;
        return Object.freeze({
          plaintext,
          contentAead,
          kem,
          wrap,
          recipientIndex,
          hasUkm,
          hasAuthAttrs,
        });
      } finally {
        freeSecret(skPtr, skBytes.length);
        freePublic(skiPtr, skiBytes.length);
        freePublic(derPtr, derBytes.length);
        freeSecret(ptPtr, ptCap);
        freePublic(ptLenPtr, 4);
        freePublic(metaPtr, 24);
        scrubStack();
      }
    },
    decryptPem(secretKey, cmsPem, options) {
      return Cms.decrypt(secretKey, Cms.decodePem(cmsPem), options);
    },
  });

  const XWing = makeMlKem("quantaegis_wasm_xwing", X_WING, false);

  const hazmat = Object.freeze({
    XWing: Object.freeze({
      ENCAPS_SEED_LEN: 64,
      keygenDerand(skSeed) {
        const s = asBytes(skSeed, "skSeed");
        let sPtr = 0;
        let ekPtr = 0;
        try {
          sPtr = writeBytes(s, freeSecret);
          ekPtr = allocBytes(1216 + 32);
          const dkPtr = ekPtr + 1216;
          checkStatus(
            exp.quantaegis_wasm_xwing_keygen_derand(sPtr, s.length, ekPtr, 1216, dkPtr, 32),
            "hazmat.XWing.keygenDerand",
          );
          return { ek: readCopy(ekPtr, 1216), dk: readCopy(dkPtr, 32) };
        } finally {
          freeSecret(sPtr, s.length);
          freeSecret(ekPtr, 1216 + 32);
          scrubStack();
        }
      },
      encapsDerand(ek, eseed) {
        const ekBytes = asBytes(ek, "ek");
        const es = asBytes(eseed, "eseed");
        let ekPtr = 0;
        let esPtr = 0;
        let ctPtr = 0;
        try {
          ekPtr = writeBytes(ekBytes, freePublic);
          esPtr = writeBytes(es, freeSecret);
          ctPtr = allocBytes(1120 + 32);
          const ssPtr = ctPtr + 1120;
          checkStatus(
            exp.quantaegis_wasm_xwing_encaps_derand(
              ekPtr, ekBytes.length, esPtr, es.length, ctPtr, 1120, ssPtr, 32,
            ),
            "hazmat.XWing.encapsDerand",
          );
          return { ct: readCopy(ctPtr, 1120), sharedSecret: readCopy(ssPtr, 32) };
        } finally {
          freePublic(ekPtr, ekBytes.length);
          freeSecret(esPtr, es.length);
          freeSecret(ctPtr, 1120 + 32);
          scrubStack();
        }
      },
    }),
  });

  return Object.freeze({
    abiVersion,
    SecurityPolicy,
    sha3_256(data) {
      return hashIntoCopy(data, 32, exp.quantaegis_wasm_sha3_256, "sha3_256");
    },
    shake256(data, outLen) {
      if (!Number.isInteger(outLen) || outLen < 0 || outLen > MAX_SLICE_LEN) {
        throw new RangeError(`outLen must be an integer between 0 and ${MAX_SLICE_LEN}`);
      }
      return hashIntoCopy(data, outLen, exp.quantaegis_wasm_shake256, "shake256");
    },
    MlKem512: makeMlKem("quantaegis_wasm_ml_kem_512", ML_KEM_512),
    MlKem768: makeMlKem("quantaegis_wasm_ml_kem_768", ML_KEM_768),
    MlKem1024: makeMlKem("quantaegis_wasm_ml_kem_1024", ML_KEM_1024),
    XWing,
    AgileKem,
    Envelope,
    HpkeBase,
    Cms,
    MlDsa44: makeSig("quantaegis_wasm_ml_dsa_44", 1312, 2560, 2420, 32),
    MlDsa65: makeSig("quantaegis_wasm_ml_dsa_65", 1952, 4032, 3309, 32),
    MlDsa87: makeSig("quantaegis_wasm_ml_dsa_87", 2592, 4896, 4627, 32),
    MlDsa65Ed25519: makeSig("quantaegis_wasm_mldsa65_ed25519", 1984, 64, 3373, 64),
    SlhDsaShake128f: makeSig("quantaegis_wasm_slh_dsa_shake_128f", 32, 64, 17088, null),
    SlhDsaShake192f: makeSig("quantaegis_wasm_slh_dsa_shake_192f", 48, 96, 35664, null),
    SlhDsaShake256f: makeSig("quantaegis_wasm_slh_dsa_shake_256f", 64, 128, 49856, null),
    hazmat,
  });
}
