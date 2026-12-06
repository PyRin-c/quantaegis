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

const WASM_ABI_VERSION = 1;
const MAX_SLICE_LEN = 0x7fffffff; // Rust isize::MAX on wasm32.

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
  [-99, "internal error"],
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

/**
 * Instantiates the compiled `quantaegis_wasm.wasm` binary (BufferSource or WebAssembly.Module).
 *
 * @param {BufferSource | WebAssembly.Module} wasmSource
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

  const result =
    wasmSource instanceof WebAssembly.Module
      ? { instance: await WebAssembly.instantiate(wasmSource, imports) }
      : await WebAssembly.instantiate(wasmSource, imports);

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
  // allocated before a failure (secret regions via `freeSecret`; both helpers ignore pointer 0).

  function allocBytes(len) {
    if (len === 0) return 0;
    // wasm32 pointers are returned as signed i32; `>>> 0` keeps addresses >= 2 GiB positive.
    const ptr = exp.quantaegis_wasm_alloc(len) >>> 0;
    if (ptr === 0) throw new QuantAegisWasmError(-99, `WASM allocation of ${len} bytes failed`);
    return ptr;
  }

  /**
   * Copies `data` into a new linear-memory allocation and returns its pointer (0 if empty).
   * If the copy fails, the allocation is released with `free` (`freePublic` / `freeSecret`)
   * before rethrowing, so the caller only owns the region once this returns.
   */
  function writeBytes(data, free) {
    if (data.length === 0) return 0;
    const ptr = allocBytes(data.length);
    try {
      new Uint8Array(memory.buffer, ptr, data.length).set(data);
    } catch (err) {
      free(ptr, data.length);
      throw err;
    }
    return ptr;
  }

  function readCopy(ptr, len) {
    return new Uint8Array(memory.buffer, ptr, len).slice();
  }

  function freePublic(ptr, len) {
    if (ptr !== 0 && len > 0) exp.quantaegis_wasm_free(ptr, len);
  }

  function freeSecret(ptr, len) {
    if (ptr !== 0 && len > 0) exp.quantaegis_wasm_zeroize_free(ptr, len);
  }

  function scrubStack() {
    if (typeof exp.quantaegis_wasm_scrub_stack === "function") {
      exp.quantaegis_wasm_scrub_stack();
    }
  }

  function makeMlKem(prefix, ekLen, dkLen, ctLen) {
    return Object.freeze({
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
    });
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
          msgPtr = writeBytes(msgBytes, freePublic);
          ctxPtr = writeBytes(ctxBytes, freePublic);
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
          msgPtr = writeBytes(msgBytes, freePublic);
          ctxPtr = writeBytes(ctxBytes, freePublic);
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
          msgPtr = writeBytes(msgBytes, freePublic);
          ctxPtr = writeBytes(ctxBytes, freePublic);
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

  const XWing = makeMlKem("quantaegis_wasm_xwing", 1216, 32, 1120);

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
    sha3_256(data) {
      const inp = asBytes(data, "data");
      let inPtr = 0;
      let outPtr = 0;
      try {
        inPtr = writeBytes(inp, freeSecret);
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
        inPtr = writeBytes(inp, freeSecret);
        outPtr = allocBytes(outLen);
        checkStatus(exp.quantaegis_wasm_shake256(inPtr, inp.length, outPtr, outLen), "shake256");
        return readCopy(outPtr, outLen);
      } finally {
        freeSecret(inPtr, inp.length);
        freeSecret(outPtr, outLen);
        scrubStack();
      }
    },
    MlKem512: makeMlKem("quantaegis_wasm_ml_kem_512", 800, 1632, 768),
    MlKem768: makeMlKem("quantaegis_wasm_ml_kem_768", 1184, 2400, 1088),
    MlKem1024: makeMlKem("quantaegis_wasm_ml_kem_1024", 1568, 3168, 1568),
    XWing,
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
