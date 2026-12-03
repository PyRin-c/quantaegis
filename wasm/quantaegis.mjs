/**
 * Zero-dependency WebAssembly ESM wrapper for `quantaegis-wasm` (Browser / Node.js / Cloudflare Workers).
 *
 * Uses standard WebCrypto (`globalThis.crypto.getRandomValues`) for CSPRNG entropy and
 * explicitly zeroizes every secret buffer in WASM linear memory before freeing.
 */

export class QuantAegisWasmError extends Error {
  /** @param {number} code @param {string} message */
  constructor(code, message) {
    super(message);
    this.name = "QuantAegisWasmError";
    this.code = code;
  }
}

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
          const view = new Uint8Array(memory.buffer, ptr, len);
          // WebCrypto limits single getRandomValues calls to 65,536 bytes.
          for (let offset = 0; offset < len; offset += 65536) {
            const end = Math.min(offset + 65536, len);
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
  memory = exp.memory;

  function allocBytes(len) {
    if (len === 0) return 0;
    const ptr = exp.quantaegis_wasm_alloc(len);
    if (ptr === 0) throw new QuantAegisWasmError(-99, `WASM allocation of ${len} bytes failed`);
    return ptr;
  }

  function writeBytes(data) {
    if (data.length === 0) return 0;
    const ptr = allocBytes(data.length);
    new Uint8Array(memory.buffer, ptr, data.length).set(data);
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

  function makeMlKem(prefix, ekLen, dkLen, ctLen) {
    return Object.freeze({
      EK_LEN: ekLen,
      DK_LEN: dkLen,
      CT_LEN: ctLen,
      SHARED_SECRET_LEN: 32,
      keygen() {
        const ekPtr = allocBytes(ekLen);
        const dkPtr = allocBytes(dkLen);
        try {
          checkStatus(exp[`${prefix}_keygen`](ekPtr, ekLen, dkPtr, dkLen), `${prefix}.keygen`);
          return { ek: readCopy(ekPtr, ekLen), dk: readCopy(dkPtr, dkLen) };
        } finally {
          freePublic(ekPtr, ekLen);
          freeSecret(dkPtr, dkLen);
        }
      },
      encaps(ek) {
        const ekBytes = asBytes(ek, "ek");
        const ekPtr = writeBytes(ekBytes);
        const ctPtr = allocBytes(ctLen);
        const ssPtr = allocBytes(32);
        try {
          checkStatus(
            exp[`${prefix}_encaps`](ekPtr, ekBytes.length, ctPtr, ctLen, ssPtr, 32),
            `${prefix}.encaps`,
          );
          return { ct: readCopy(ctPtr, ctLen), sharedSecret: readCopy(ssPtr, 32) };
        } finally {
          freePublic(ekPtr, ekBytes.length);
          freePublic(ctPtr, ctLen);
          freeSecret(ssPtr, 32);
        }
      },
      decaps(dk, ct) {
        const dkBytes = asBytes(dk, "dk");
        const ctBytes = asBytes(ct, "ct");
        const dkPtr = writeBytes(dkBytes);
        const ctPtr = writeBytes(ctBytes);
        const ssPtr = allocBytes(32);
        try {
          checkStatus(
            exp[`${prefix}_decaps`](dkPtr, dkBytes.length, ctPtr, ctBytes.length, ssPtr, 32),
            `${prefix}.decaps`,
          );
          return readCopy(ssPtr, 32);
        } finally {
          freeSecret(dkPtr, dkBytes.length);
          freePublic(ctPtr, ctBytes.length);
          freeSecret(ssPtr, 32);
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
        const pkPtr = allocBytes(pkLen);
        const skPtr = allocBytes(skLen);
        try {
          checkStatus(exp[`${prefix}_keygen`](pkPtr, pkLen, skPtr, skLen), `${prefix}.keygen`);
          return { pk: readCopy(pkPtr, pkLen), sk: readCopy(skPtr, skLen) };
        } finally {
          freePublic(pkPtr, pkLen);
          freeSecret(skPtr, skLen);
        }
      },
      sign(sk, msg, ctx = new Uint8Array(0)) {
        const skBytes = asBytes(sk, "sk");
        const msgBytes = asBytes(msg, "msg");
        const ctxBytes = asBytes(ctx, "ctx");
        const skPtr = writeBytes(skBytes);
        const msgPtr = writeBytes(msgBytes);
        const ctxPtr = writeBytes(ctxBytes);
        const sigPtr = allocBytes(sigLen);
        try {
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
        }
      },
      signDeterministic(sk, msg, ctx = new Uint8Array(0)) {
        const skBytes = asBytes(sk, "sk");
        const msgBytes = asBytes(msg, "msg");
        const ctxBytes = asBytes(ctx, "ctx");
        const skPtr = writeBytes(skBytes);
        const msgPtr = writeBytes(msgBytes);
        const ctxPtr = writeBytes(ctxBytes);
        const sigPtr = allocBytes(sigLen);
        try {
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
        }
      },
      verify(pk, msg, sig, ctx = new Uint8Array(0)) {
        const pkBytes = asBytes(pk, "pk");
        const msgBytes = asBytes(msg, "msg");
        const ctxBytes = asBytes(ctx, "ctx");
        const sigBytes = asBytes(sig, "sig");
        const pkPtr = writeBytes(pkBytes);
        const msgPtr = writeBytes(msgBytes);
        const ctxPtr = writeBytes(ctxBytes);
        const sigPtr = writeBytes(sigBytes);
        try {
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
        const seedPtr = writeBytes(seedBytes);
        const pkPtr = allocBytes(pkLen);
        const skPtr = allocBytes(skLen);
        try {
          checkStatus(
            exp[`${prefix}_from_seed`](seedPtr, seedBytes.length, pkPtr, pkLen, skPtr, skLen),
            `${prefix}.fromSeed`,
          );
          return { pk: readCopy(pkPtr, pkLen), sk: readCopy(skPtr, skLen) };
        } finally {
          freeSecret(seedPtr, seedBytes.length);
          freePublic(pkPtr, pkLen);
          freeSecret(skPtr, skLen);
        }
      };
    }

    return Object.freeze(api);
  }

  const XWing = Object.freeze({
    ...makeMlKem("quantaegis_wasm_xwing", 1216, 32, 1120),
    ENCAPS_SEED_LEN: 64,
    keygenDerand(skSeed) {
      const s = asBytes(skSeed, "skSeed");
      const sPtr = writeBytes(s);
      const ekPtr = allocBytes(1216);
      const dkPtr = allocBytes(32);
      try {
        checkStatus(
          exp.quantaegis_wasm_xwing_keygen_derand(sPtr, s.length, ekPtr, 1216, dkPtr, 32),
          "XWing.keygenDerand",
        );
        return { ek: readCopy(ekPtr, 1216), dk: readCopy(dkPtr, 32) };
      } finally {
        freeSecret(sPtr, s.length);
        freePublic(ekPtr, 1216);
        freeSecret(dkPtr, 32);
      }
    },
    encapsDerand(ek, eseed) {
      const ekBytes = asBytes(ek, "ek");
      const es = asBytes(eseed, "eseed");
      const ekPtr = writeBytes(ekBytes);
      const esPtr = writeBytes(es);
      const ctPtr = allocBytes(1120);
      const ssPtr = allocBytes(32);
      try {
        checkStatus(
          exp.quantaegis_wasm_xwing_encaps_derand(ekPtr, ekBytes.length, esPtr, es.length, ctPtr, 1120, ssPtr, 32),
          "XWing.encapsDerand",
        );
        return { ct: readCopy(ctPtr, 1120), sharedSecret: readCopy(ssPtr, 32) };
      } finally {
        freePublic(ekPtr, ekBytes.length);
        freeSecret(esPtr, es.length);
        freePublic(ctPtr, 1120);
        freeSecret(ssPtr, 32);
      }
    },
  });

  return Object.freeze({
    abiVersion: exp.quantaegis_wasm_abi_version(),
    sha3_256(data) {
      const inp = asBytes(data, "data");
      const inPtr = writeBytes(inp);
      const outPtr = allocBytes(32);
      try {
        checkStatus(exp.quantaegis_wasm_sha3_256(inPtr, inp.length, outPtr, 32), "sha3_256");
        return readCopy(outPtr, 32);
      } finally {
        freePublic(inPtr, inp.length);
        freePublic(outPtr, 32);
      }
    },
    shake256(data, outLen) {
      if (!Number.isInteger(outLen) || outLen < 0) {
        throw new RangeError("outLen must be a non-negative integer");
      }
      const inp = asBytes(data, "data");
      let inPtr = 0;
      let outPtr = 0;
      try {
        inPtr = writeBytes(inp);
        outPtr = allocBytes(outLen);
        checkStatus(exp.quantaegis_wasm_shake256(inPtr, inp.length, outPtr, outLen), "shake256");
        return readCopy(outPtr, outLen);
      } finally {
        freePublic(inPtr, inp.length);
        freePublic(outPtr, outLen);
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
  });
}
