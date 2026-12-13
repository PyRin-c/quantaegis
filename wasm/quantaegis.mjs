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
const MAX_KEM_EK_LEN = 1568;
const MAX_KEM_DK_LEN = 3168;
const MAX_KEM_CT_LEN = 1568;
const AGILE_KEM_HEADER_LEN = 7;
const ENVELOPE_FIXED_HEADER_LEN = 10;
const AEAD_TAG_LEN = 16;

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

const KEM_SPECS_BY_ALIAS = new Map([
  ["ml-kem-512", Object.freeze({ wireId: 0x0101, name: "ML-KEM-512", ekLen: 800, dkLen: 1632, ctLen: 768 })],
  ["ml_kem_512", Object.freeze({ wireId: 0x0101, name: "ML-KEM-512", ekLen: 800, dkLen: 1632, ctLen: 768 })],
  ["ml-kem-768", Object.freeze({ wireId: 0x0102, name: "ML-KEM-768", ekLen: 1184, dkLen: 2400, ctLen: 1088 })],
  ["ml_kem_768", Object.freeze({ wireId: 0x0102, name: "ML-KEM-768", ekLen: 1184, dkLen: 2400, ctLen: 1088 })],
  ["ml-kem-1024", Object.freeze({ wireId: 0x0103, name: "ML-KEM-1024", ekLen: 1568, dkLen: 3168, ctLen: 1568 })],
  ["ml_kem_1024", Object.freeze({ wireId: 0x0103, name: "ML-KEM-1024", ekLen: 1568, dkLen: 3168, ctLen: 1568 })],
  ["x-wing", Object.freeze({ wireId: 0x0201, name: "X-Wing", ekLen: 1216, dkLen: 32, ctLen: 1120 })],
  ["xwing", Object.freeze({ wireId: 0x0201, name: "X-Wing", ekLen: 1216, dkLen: 32, ctLen: 1120 })],
]);

const KEM_NAME_BY_WIRE_ID = new Map([
  [0x0101, "ML-KEM-512"],
  [0x0102, "ML-KEM-768"],
  [0x0103, "ML-KEM-1024"],
  [0x0201, "X-Wing"],
]);

const AEAD_SPECS_BY_ALIAS = new Map([
  ["aes-256-gcm", Object.freeze({ wireId: 0x01, name: "AES-256-GCM" })],
  ["aes_256_gcm", Object.freeze({ wireId: 0x01, name: "AES-256-GCM" })],
  ["chacha20-poly1305", Object.freeze({ wireId: 0x02, name: "ChaCha20-Poly1305" })],
  ["chacha20_poly1305", Object.freeze({ wireId: 0x02, name: "ChaCha20-Poly1305" })],
]);

const AEAD_NAME_BY_WIRE_ID = new Map([
  [0x01, "AES-256-GCM"],
  [0x02, "ChaCha20-Poly1305"],
]);

function checkStatus(rc, op) {
  if (rc !== 0) {
    const detail = STATUS_MESSAGES.get(rc) ?? `unknown error (${rc})`;
    throw new QuantAegisWasmError(rc, `${op} failed: ${detail}`);
  }
}

function asBytes(input, label) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return new TextEncoder().encode(input);
  throw new TypeError(`${label} must be a Uint8Array or UTF-8 string`);
}

function asOptions(options) {
  if (options === undefined || options === null) return {};
  if (typeof options !== "object") {
    throw new TypeError("options must be an object");
  }
  return options;
}

function parsePolicyId(policy = SecurityPolicy.CRYPTREC_CATEGORY3_PLUS) {
  if (typeof policy !== "string") {
    throw new TypeError("policy must be a string");
  }
  const id = POLICY_TO_ID.get(policy.toLowerCase());
  if (id === undefined) {
    throw new QuantAegisWasmError(-12, `unknown security policy: ${policy}`);
  }
  return id;
}

function parseKemSpec(algorithm = "x-wing") {
  if (typeof algorithm !== "string") {
    throw new TypeError("algorithm must be a string");
  }
  const spec = KEM_SPECS_BY_ALIAS.get(algorithm.toLowerCase());
  if (!spec) {
    throw new QuantAegisWasmError(-12, `unknown KEM algorithm: ${algorithm}`);
  }
  return spec;
}

function parseAeadSpec(aead = "aes-256-gcm") {
  if (typeof aead !== "string") {
    throw new TypeError("aead must be a string");
  }
  const spec = AEAD_SPECS_BY_ALIAS.get(aead.toLowerCase());
  if (!spec) {
    throw new QuantAegisWasmError(-12, `unknown AEAD algorithm: ${aead}`);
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

  let emptySentinelPtr = 0;

  function allocBytes(len) {
    if (len === 0) return 0;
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
   * Copies optional / empty-allowed input `data` (message, context, plaintext, AAD, hash input)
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

  function makeMlKem(prefix, ekLen, dkLen, ctLen, hasValidateDk = true) {
    const api = {
      EK_LEN: ekLen,
      DK_LEN: dkLen,
      CT_LEN: ctLen,
      SHARED_SECRET_LEN: 32,
      keygen() {
        let ekPtr = 0;
        let dkPtr = 0;
        try {
          ekPtr = allocBytes(ekLen);
          dkPtr = allocBytes(dkLen);
          checkStatus(exp[`${prefix}_keygen`](ekPtr, ekLen, dkPtr, dkLen), `${prefix}.keygen`);
          return { ek: readCopy(ekPtr, ekLen), dk: readCopy(dkPtr, dkLen) };
        } finally {
          freePublic(ekPtr, ekLen);
          freeSecret(dkPtr, dkLen);
          scrubStack();
        }
      },
      encaps(ek) {
        const ekBytes = asBytes(ek, "ek");
        let ekPtr = 0;
        let ctPtr = 0;
        let ssPtr = 0;
        try {
          ekPtr = writeBytes(ekBytes, freePublic);
          ctPtr = allocBytes(ctLen);
          ssPtr = allocBytes(32);
          checkStatus(
            exp[`${prefix}_encaps`](ekPtr, ekBytes.length, ctPtr, ctLen, ssPtr, 32),
            `${prefix}.encaps`,
          );
          return { ct: readCopy(ctPtr, ctLen), sharedSecret: readCopy(ssPtr, 32) };
        } finally {
          freePublic(ekPtr, ekBytes.length);
          freePublic(ctPtr, ctLen);
          freeSecret(ssPtr, 32);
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
            exp[`${prefix}_decaps`](dkPtr, dkBytes.length, ctPtr, ctBytes.length, ssPtr, 32),
            `${prefix}.decaps`,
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
          checkStatus(exp[`${prefix}_validate_ek`](ekPtr, ekBytes.length), `${prefix}.validateEk`);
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
          checkStatus(exp[`${prefix}_validate_dk`](dkPtr, dkBytes.length), `${prefix}.validateDk`);
        } finally {
          freeSecret(dkPtr, dkBytes.length);
          scrubStack();
        }
      };
    }
    return Object.freeze(api);
  }

  function makeSig(prefix, pkLen, skLen, sigLen, seedLen) {
    const api = {
      PK_LEN: pkLen,
      SK_LEN: skLen,
      SIG_LEN: sigLen,
      MAX_CTX_LEN: 255,
      keygen() {
        let pkPtr = 0;
        let skPtr = 0;
        try {
          pkPtr = allocBytes(pkLen);
          skPtr = allocBytes(skLen);
          checkStatus(exp[`${prefix}_keygen`](pkPtr, pkLen, skPtr, skLen), `${prefix}.keygen`);
          return { pk: readCopy(pkPtr, pkLen), sk: readCopy(skPtr, skLen) };
        } finally {
          freePublic(pkPtr, pkLen);
          freeSecret(skPtr, skLen);
          scrubStack();
        }
      },
      sign(sk, msg, ctx = new Uint8Array(0)) {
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
            exp[`${prefix}_sign`](
              skPtr, skBytes.length, msgPtr, msgBytes.length, ctxPtr, ctxBytes.length, sigPtr, sigLen,
            ),
            `${prefix}.sign`,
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
      signDeterministic(sk, msg, ctx = new Uint8Array(0)) {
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
            exp[`${prefix}_sign_deterministic`](
              skPtr, skBytes.length, msgPtr, msgBytes.length, ctxPtr, ctxBytes.length, sigPtr, sigLen,
            ),
            `${prefix}.signDeterministic`,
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
      verify(pk, msg, sig, ctx = new Uint8Array(0)) {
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
            exp[`${prefix}_verify`](
              pkPtr, pkBytes.length, msgPtr, msgBytes.length, ctxPtr, ctxBytes.length, sigPtr, sigBytes.length,
            ),
            `${prefix}.verify`,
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
        let skPtr = 0;
        try {
          seedPtr = writeBytes(seedBytes, freeSecret);
          pkPtr = allocBytes(pkLen);
          skPtr = allocBytes(skLen);
          checkStatus(
            exp[`${prefix}_from_seed`](seedPtr, seedBytes.length, pkPtr, pkLen, skPtr, skLen),
            `${prefix}.fromSeed`,
          );
          return { pk: readCopy(pkPtr, pkLen), sk: readCopy(skPtr, skLen) };
        } finally {
          freeSecret(seedPtr, seedBytes.length);
          freePublic(pkPtr, pkLen);
          freeSecret(skPtr, skLen);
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
    let pkPtr = 0;
    let pkLenPtr = 0;
    let skPtr = 0;
    let skLenPtr = 0;
    try {
      pkPtr = allocBytes(pkCap);
      pkLenPtr = allocBytes(4);
      skPtr = allocBytes(skCap);
      skLenPtr = allocBytes(4);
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
      freePublic(pkPtr, pkCap);
      freePublic(pkLenPtr, 4);
      freeSecret(skPtr, skCap);
      freePublic(skLenPtr, 4);
      scrubStack();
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
      let ctPtr = 0;
      let ctLenPtr = 0;
      let ssPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        ctPtr = allocBytes(MAX_KEM_CT_LEN);
        ctLenPtr = allocBytes(4);
        ssPtr = allocBytes(32);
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
        freePublic(ctPtr, MAX_KEM_CT_LEN);
        freePublic(ctLenPtr, 4);
        freeSecret(ssPtr, 32);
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
      const outCap = AGILE_KEM_HEADER_LEN + kemSpec.ekLen;
      let rawPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        rawPtr = writeBytes(rawBytes, freePublic);
        outPtr = allocBytes(outCap);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_agile_kem_public_from_raw(
            policyId,
            kemSpec.wireId,
            rawPtr,
            rawBytes.length,
            outPtr,
            outCap,
            outLenPtr,
          ),
          "AgileKem.publicFromRaw",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freePublic(rawPtr, rawBytes.length);
        freePublic(outPtr, outCap);
        freePublic(outLenPtr, 4);
      }
    },
    secretFromRaw(algorithm, rawDk, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const kemSpec = parseKemSpec(algorithm);
      const rawBytes = asBytes(rawDk, "rawDk");
      const outCap = AGILE_KEM_HEADER_LEN + kemSpec.dkLen;
      let rawPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        rawPtr = writeBytes(rawBytes, freeSecret);
        outPtr = allocBytes(outCap);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_agile_kem_secret_from_raw(
            policyId,
            kemSpec.wireId,
            rawPtr,
            rawBytes.length,
            outPtr,
            outCap,
            outLenPtr,
          ),
          "AgileKem.secretFromRaw",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freeSecret(rawPtr, rawBytes.length);
        freeSecret(outPtr, outCap);
        freePublic(outLenPtr, 4);
        scrubStack();
      }
    },
    publicToRaw(publicKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const pkBytes = asBytes(publicKey, "publicKey");
      let pkPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        pkPtr = writeBytes(pkBytes, freePublic);
        outPtr = allocBytes(MAX_KEM_EK_LEN);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_agile_kem_public_to_raw(
            policyId,
            pkPtr,
            pkBytes.length,
            outPtr,
            MAX_KEM_EK_LEN,
            outLenPtr,
          ),
          "AgileKem.publicToRaw",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freePublic(pkPtr, pkBytes.length);
        freePublic(outPtr, MAX_KEM_EK_LEN);
        freePublic(outLenPtr, 4);
      }
    },
    secretToRaw(secretKey, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const skBytes = asBytes(secretKey, "secretKey");
      let skPtr = 0;
      let outPtr = 0;
      let outLenPtr = 0;
      try {
        skPtr = writeBytes(skBytes, freeSecret);
        outPtr = allocBytes(MAX_KEM_DK_LEN);
        outLenPtr = allocBytes(4);
        checkStatus(
          exp.quantaegis_wasm_agile_kem_secret_to_raw(
            policyId,
            skPtr,
            skBytes.length,
            outPtr,
            MAX_KEM_DK_LEN,
            outLenPtr,
          ),
          "AgileKem.secretToRaw",
        );
        return readCopy(outPtr, readU32(outLenPtr));
      } finally {
        freeSecret(skPtr, skBytes.length);
        freeSecret(outPtr, MAX_KEM_DK_LEN);
        freePublic(outLenPtr, 4);
        scrubStack();
      }
    },
  });

  const Envelope = Object.freeze({
    generateKeypair(options) {
      return generateAgileKemKeypair(options);
    },
    inspect(envelope) {
      const envBytes = asBytes(envelope, "envelope");
      let envPtr = 0;
      let verPtr = 0;
      let kemPtr = 0;
      let aeadPtr = 0;
      let ctLenPtr = 0;
      try {
        envPtr = writeBytes(envBytes, freePublic);
        verPtr = allocBytes(4);
        kemPtr = allocBytes(4);
        aeadPtr = allocBytes(4);
        ctLenPtr = allocBytes(4);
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
        freePublic(verPtr, 4);
        freePublic(kemPtr, 4);
        freePublic(aeadPtr, 4);
        freePublic(ctLenPtr, 4);
      }
    },
    seal(publicKey, plaintext, options) {
      const opts = asOptions(options);
      const policyId = parsePolicyId(opts.policy);
      const aeadSpec = parseAeadSpec(opts.aead);
      const pkBytes = asBytes(publicKey, "publicKey");
      const ptBytes = asBytes(plaintext, "plaintext");
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : new Uint8Array(0);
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
      const aadBytes = opts.aad !== undefined ? asBytes(opts.aad, "aad") : new Uint8Array(0);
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
          if (wireId === kemSpec.wireId) {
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

      const limit = Math.min(maxAttempts, candidates.length);
      for (let i = 0; i < limit; i += 1) {
        try {
          return Envelope.open(candidates[i], envBytes, {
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
  });

  const XWing = makeMlKem("quantaegis_wasm_xwing", 1216, 32, 1120, false);

  const hazmat = Object.freeze({
    XWing: Object.freeze({
      ENCAPS_SEED_LEN: 64,
      keygenDerand(skSeed) {
        const s = asBytes(skSeed, "skSeed");
        let sPtr = 0;
        let ekPtr = 0;
        let dkPtr = 0;
        try {
          sPtr = writeBytes(s, freeSecret);
          ekPtr = allocBytes(1216);
          dkPtr = allocBytes(32);
          checkStatus(
            exp.quantaegis_wasm_xwing_keygen_derand(sPtr, s.length, ekPtr, 1216, dkPtr, 32),
            "hazmat.XWing.keygenDerand",
          );
          return { ek: readCopy(ekPtr, 1216), dk: readCopy(dkPtr, 32) };
        } finally {
          freeSecret(sPtr, s.length);
          freePublic(ekPtr, 1216);
          freeSecret(dkPtr, 32);
          scrubStack();
        }
      },
      encapsDerand(ek, eseed) {
        const ekBytes = asBytes(ek, "ek");
        const es = asBytes(eseed, "eseed");
        let ekPtr = 0;
        let esPtr = 0;
        let ctPtr = 0;
        let ssPtr = 0;
        try {
          ekPtr = writeBytes(ekBytes, freePublic);
          esPtr = writeBytes(es, freeSecret);
          ctPtr = allocBytes(1120);
          ssPtr = allocBytes(32);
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
          freePublic(ctPtr, 1120);
          freeSecret(ssPtr, 32);
          scrubStack();
        }
      },
    }),
  });

  return Object.freeze({
    abiVersion,
    SecurityPolicy,
    sha3_256(data) {
      const inp = asBytes(data, "data");
      let inPtr = 0;
      let outPtr = 0;
      try {
        inPtr = writeOptionalBytes(inp, freeSecret);
        outPtr = allocBytes(32);
        checkStatus(exp.quantaegis_wasm_sha3_256(inPtr, inp.length, outPtr, 32), "sha3_256");
        return readCopy(outPtr, 32);
      } finally {
        freeSecret(inPtr, inp.length);
        freeSecret(outPtr, 32);
        scrubStack();
      }
    },
    shake256(data, outLen) {
      if (!Number.isInteger(outLen) || outLen < 0 || outLen > MAX_SLICE_LEN) {
        throw new RangeError(`outLen must be an integer between 0 and ${MAX_SLICE_LEN}`);
      }
      const inp = asBytes(data, "data");
      let inPtr = 0;
      let outPtr = 0;
      try {
        inPtr = writeOptionalBytes(inp, freeSecret);
        outPtr = allocBytes(outLen);
        checkStatus(exp.quantaegis_wasm_shake256(inPtr, inp.length, outPtr, outLen), "shake256");
        return readCopy(outPtr, outLen);
      } finally {
        freeSecret(inPtr, inp.length);
        freeSecret(outPtr, outLen);
        scrubStack();
      }
    },
    MlKem512: makeMlKem("quantaegis_wasm_ml_kem_512", 800, 1632, 768, true),
    MlKem768: makeMlKem("quantaegis_wasm_ml_kem_768", 1184, 2400, 1088, true),
    MlKem1024: makeMlKem("quantaegis_wasm_ml_kem_1024", 1568, 3168, 1568, true),
    XWing,
    AgileKem,
    Envelope,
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
