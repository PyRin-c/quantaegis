import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";

const installed = process.env.QUANTAEGIS_TEST_NPM === "1";
const { QuantAegisWasmError, SecurityPolicy, initQuantAegisWasm } = installed
  ? await import("@quantaegis/wasm")
  : await import("../quantaegis.mjs");
const wasmUrl = installed
  ? new URL(import.meta.resolve("@quantaegis/wasm/quantaegis_wasm.wasm"))
  : new URL("../../target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm", import.meta.url);

const toHex = (bytes) => Buffer.from(bytes).toString("hex");

const wasmBytes = await readFile(wasmUrl);
const qa = await initQuantAegisWasm(wasmBytes);

test("WASM ABI metadata and FIPS 202 SHA3-256 / SHAKE256", () => {
  assert.equal(qa.abiVersion, 2);
  assert.equal(qa.SecurityPolicy.HYBRID_REQUIRED, SecurityPolicy.HYBRID_REQUIRED);
  assert.equal(
    toHex(qa.sha3_256("abc")),
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
  );
  assert.equal(
    toHex(qa.shake256("abc", 32)),
    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
  );
});

test("WASM FIPS 203 ML-KEM-512 / 768 / 1024 roundtrip & implicit rejection", () => {
  for (const kem of [qa.MlKem512, qa.MlKem768, qa.MlKem1024]) {
    const { ek, dk } = kem.keygen();
    assert.equal(ek.length, kem.EK_LEN);
    assert.equal(dk.length, kem.DK_LEN);
    const { ct, sharedSecret } = kem.encaps(ek);
    assert.deepEqual(kem.decaps(dk, ct), sharedSecret);

    // Implicit rejection on 1-bit tamper
    const badCt = ct.slice();
    badCt[0] ^= 0x01;
    const rej = kem.decaps(dk, badCt);
    assert.equal(rej.length, 32);
    assert.notDeepEqual(rej, sharedSecret);
  }
});

test("WASM CFRG X-Wing roundtrip & Go-verified KAT", () => {
  assert.equal("keygenDerand" in qa.XWing, false);
  assert.equal("encapsDerand" in qa.XWing, false);
  assert.equal(qa.hazmat.XWing.ENCAPS_SEED_LEN, 64);

  const { ek, dk } = qa.XWing.keygen();
  const { ct, sharedSecret } = qa.XWing.encaps(ek);
  assert.deepEqual(qa.XWing.decaps(dk, ct), sharedSecret);

  const skSeed = new Uint8Array(32).fill(0x7f);
  const eseed = new Uint8Array(64).fill(0x3e);
  const katKeys = qa.hazmat.XWing.keygenDerand(skSeed);
  const katEnc = qa.hazmat.XWing.encapsDerand(katKeys.ek, eseed);
  assert.equal(
    toHex(katEnc.sharedSecret),
    "619ad73cda73270d9444e15f2f1b433aad8c08f18507a7511ce64406226a3f09",
  );
});

test("WASM FIPS 204 ML-DSA-44 / 65 / 87 roundtrip & Go-verified KATs", () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const msg = "Post-Quantum Cryptography FIPS 204 ML-DSA KAT message";
  const ctx = "pqc-rs-phase4-context";

  const cases = [
    [
      qa.MlDsa44,
      "373c7bf2cac5bd2a6c35933bab0fa1c951f22247e1333383fcb618822080373f",
      "de0334f57abddbb61aa2442cf206e7e2dbdc276d6503956194ab58a9e110b99d",
    ],
    [
      qa.MlDsa65,
      "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f",
      "2c78da9914aadde5910bffaf2308f20b7fdfe455ac8b101334a6a04d000fea3e",
    ],
    [
      qa.MlDsa87,
      "e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e",
      "216f5ddc104afbe3b2e3f4858e0ff827e00361b9ccf1ac1ee102c18f074250dc",
    ],
  ];

  for (const [dsa, expPk, expSig] of cases) {
    const { pk, sk } = dsa.fromSeed(seed);
    assert.equal(toHex(qa.sha3_256(pk)), expPk);
    const sig = dsa.signDeterministic(sk, msg, ctx);
    assert.equal(toHex(qa.sha3_256(sig)), expSig);
    dsa.verify(pk, msg, sig, ctx);

    const badSig = sig.slice();
    badSig[0] ^= 0x01;
    assert.throws(
      () => dsa.verify(pk, msg, badSig, ctx),
      (err) => err instanceof QuantAegisWasmError && err.code === -9,
    );
  }
});

test("WASM Composite MLDSA65-Ed25519-SHA512 KAT & AND-gate tamper check", () => {
  const seed = new Uint8Array(64);
  for (let i = 0; i < 32; i++) {
    seed[i] = 0x10 + i;
    seed[32 + i] = 0x50 + i;
  }
  const msg = "IETF LAMPS Composite MLDSA65-Ed25519-SHA512 KAT message";
  const ctx = "hybrid-release-v1";

  const { pk, sk } = qa.MlDsa65Ed25519.fromSeed(seed);
  const sig = qa.MlDsa65Ed25519.signDeterministic(sk, msg, ctx);
  assert.equal(
    toHex(qa.sha3_256(pk)),
    "a658289d6190d7575a65e90a2f99600a35892eebadc3540ff67f1eba78936dbc",
  );
  assert.equal(
    toHex(qa.sha3_256(sig)),
    "7b00df25673fca4c696719ae679d4726bd8c299997a08b9f7c187db858c39123",
  );
  qa.MlDsa65Ed25519.verify(pk, msg, sig, ctx);

  // Tamper ML-DSA-65 half -> must fail
  const badPq = sig.slice();
  badPq[0] ^= 0x01;
  assert.throws(
    () => qa.MlDsa65Ed25519.verify(pk, msg, badPq, ctx),
    (err) => err instanceof QuantAegisWasmError && err.code === -9,
  );

  // Tamper Ed25519 half -> must fail
  const badEd = sig.slice();
  badEd[badEd.length - 1] ^= 0x01;
  assert.throws(
    () => qa.MlDsa65Ed25519.verify(pk, msg, badEd, ctx),
    (err) => err instanceof QuantAegisWasmError && err.code === -9,
  );
});

test("WASM FIPS 205 SLH-DSA-SHAKE-128f / 192f / 256f roundtrip & tamper rejection", () => {
  for (const slh of [qa.SlhDsaShake128f, qa.SlhDsaShake192f, qa.SlhDsaShake256f]) {
    const { pk, sk } = slh.keygen();
    assert.equal(pk.length, slh.PK_LEN);
    assert.equal(sk.length, slh.SK_LEN);
    const sig = slh.sign(sk, "wasm firmware bundle", "edge-v1");
    assert.equal(sig.length, slh.SIG_LEN);
    slh.verify(pk, "wasm firmware bundle", sig, "edge-v1");

    const bad = sig.slice();
    bad[42] ^= 0x01;
    assert.throws(
      () => slh.verify(pk, "wasm firmware bundle", bad, "edge-v1"),
      (err) => err instanceof QuantAegisWasmError && err.code === -9,
    );
  }
});

test("WASM edge cases: empty message, 255-byte context boundary, oversized context rejection, and zero-length SHAKE", () => {
  assert.equal(qa.shake256("", 0).length, 0);
  const { pk, sk } = qa.MlDsa65.keygen();
  const sig = qa.MlDsa65.sign(sk, "", "");
  qa.MlDsa65.verify(pk, "", sig, "");

  // Exact 255-byte maximum context length is accepted and roundtrips cleanly.
  const ctx255 = Uint8Array.from({ length: 255 }, (_, i) => i & 0xff);
  const sig255 = qa.MlDsa65.sign(sk, "max-context-boundary", ctx255);
  qa.MlDsa65.verify(pk, "max-context-boundary", sig255, ctx255);
  const detSig255 = qa.MlDsa65.signDeterministic(sk, "max-context-boundary", ctx255);
  qa.MlDsa65.verify(pk, "max-context-boundary", detSig255, ctx255);

  const wrongCtx255 = ctx255.slice();
  wrongCtx255[254] ^= 0x01;
  assert.throws(
    () => qa.MlDsa65.verify(pk, "max-context-boundary", sig255, wrongCtx255),
    (err) => err instanceof QuantAegisWasmError && err.code === -9,
  );

  // 256-byte context exceeds FIPS 204 maximum (255) and is rejected with -2.
  const ctx256 = new Uint8Array(256);
  assert.throws(
    () => qa.MlDsa65.sign(sk, "msg", ctx256),
    (err) => err instanceof QuantAegisWasmError && err.code === -2,
  );
  assert.throws(
    () => qa.MlDsa65.verify(pk, "msg", sig255, ctx256),
    (err) => err instanceof QuantAegisWasmError && err.code === -2,
  );
});

// ---------------------------------------------------------------------------------------------
// Allocation-failure and pointer-normalisation harness.
//
// The glue has no test hook: `initQuantAegisWasm` resolves `WebAssembly.instantiate` when it is
// called, so `initWithExports` swaps that function for the duration of the call and hands the
// glue a substitute `exports` object (either the real module's exports with instrumented
// allocator functions, or a fully fake module), capturing the glue's import object on the way.
// ---------------------------------------------------------------------------------------------

/**
 * @param {(imports: WebAssembly.Imports, instantiate: typeof WebAssembly.instantiate) =>
 *   object | Promise<object>} makeExports
 */
async function initWithExports(makeExports) {
  const instantiate = WebAssembly.instantiate;
  let imports = null;
  WebAssembly.instantiate = async (_source, importObject) => {
    imports = importObject;
    return { instance: { exports: await makeExports(importObject, instantiate) } };
  };
  try {
    // Any non-Module BufferSource selects the `{ instance }` result path; the source is ignored.
    const glue = await initQuantAegisWasm(new Uint8Array(0));
    return { glue, imports };
  } finally {
    WebAssembly.instantiate = instantiate;
  }
}

test("WASM loader rejects missing and incompatible ABI versions", async () => {
  await assert.rejects(
    initWithExports(() => ({})),
    { name: "LinkError", message: /Missing QuantAegis Wasm ABI version export/ },
  );
  await assert.rejects(
    initWithExports(() => ({ quantaegis_wasm_abi_version: () => 1 })),
    { name: "LinkError", message: /ABI version 1.*expected version 2/ },
  );
});

test("WASM loader supports Response and Promise<Response> with fallback", async () => {
  const okResp = new Response(wasmBytes, {
    status: 200,
    headers: { "content-type": "application/octet-stream" },
  });
  const fromResp = await initQuantAegisWasm(okResp);
  assert.equal(fromResp.abiVersion, 2);
  assert.equal(
    toHex(fromResp.sha3_256("abc")),
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
  );

  const fromPromise = await initQuantAegisWasm(
    Promise.resolve(
      new Response(wasmBytes, {
        status: 200,
        headers: { "content-type": "application/wasm" },
      }),
    ),
  );
  assert.equal(fromPromise.abiVersion, 2);

  await assert.rejects(
    initQuantAegisWasm(new Response("not found", { status: 404, statusText: "Not Found" })),
    /Failed to fetch Wasm binary \(404 Not Found\)/,
  );
});

test("SHAKE256 and key conversions validate the wasm32 slice limit before allocation or narrowing", async () => {
  const allocs = [];
  const { glue } = await initWithExports(() => ({
    quantaegis_wasm_abi_version: () => 2,
    quantaegis_wasm_alloc(len) {
      allocs.push(len);
      return 0;
    },
  }));
  const max = 0x7fffffff;
  for (const len of [-1, 0.5, NaN, Infinity, max + 1, 2 ** 32 + 32]) {
    assert.throws(() => glue.shake256("abc", len), RangeError);
  }
  assert.deepEqual(allocs, []);
  assert.throws(
    () => glue.shake256("", max),
    (err) => err instanceof QuantAegisWasmError && err.code === -99,
  );
  // Simulate the length without reserving 2 GiB. The frame also needs its length and header.
  const huge = Object.defineProperty(new Uint8Array(), "length", { value: max });
  assert.throws(() => glue.AgileKem.secretFromRaw("xwing", huge), { code: -99 });
  assert.throws(() => glue.AgileKem.publicToRaw(huge), { code: -99 });
  assert.deepEqual(allocs, [max]);
});

test("WASM raw hashes preserve null and oversized-length status codes", async () => {
  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasmBytes, {
    env: { quantaegis_host_random_bytes: () => -6 },
  });
  const ptr = raw.quantaegis_wasm_alloc(32);
  try {
    const oversized = 0x80000000;
    assert.equal(raw.quantaegis_wasm_sha3_256(ptr, 3, 0, 32), -1);
    assert.equal(raw.quantaegis_wasm_sha3_256(ptr, 3, ptr, oversized), -2);
    assert.equal(raw.quantaegis_wasm_sha3_256(ptr, oversized, ptr, 32), -2);
    assert.equal(raw.quantaegis_wasm_shake256(ptr, 3, 0, 32), -1);
    assert.equal(raw.quantaegis_wasm_shake256(ptr, 3, ptr, oversized), -2);
    assert.equal(raw.quantaegis_wasm_shake256(ptr, oversized, ptr, 32), -2);
  } finally {
    raw.quantaegis_wasm_free(ptr, 32);
  }
});

/**
 * Instantiates the real module with its allocator exports wrapped to record every allocation and
 * release. `tracker.reset(n)` makes the n-th allocation (1-based; 0 = never) return null, exactly
 * as `quantaegis_wasm_alloc` does when the Rust allocator is out of memory.
 */
async function createTrackedInstance({ growAfterAlloc = false } = {}) {
  const tracker = {
    failAt: 0,
    allocCalls: 0,
    scrubs: 0,
    /** @type {{ ptr: number, len: number }[]} */ allocs: [],
    /** @type {{ ptr: number, len: number, zeroized: boolean }[]} */ frees: [],
    reset(failAt = 0) {
      this.failAt = failAt;
      this.allocCalls = 0;
      this.scrubs = 0;
      this.allocs = [];
      this.frees = [];
    },
  };
  const { glue } = await initWithExports(async (imports, instantiate) => {
    const { instance } = await instantiate.call(WebAssembly, wasmBytes, imports);
    const real = instance.exports;
    return {
      ...real,
      quantaegis_wasm_scrub_stack() {
        tracker.scrubs += 1;
        real.quantaegis_wasm_scrub_stack();
      },
      quantaegis_wasm_alloc(len) {
        tracker.allocCalls += 1;
        if (tracker.allocCalls === tracker.failAt) return 0;
        const ptr = real.quantaegis_wasm_alloc(len);
        if (ptr !== 0) tracker.allocs.push({ ptr: ptr >>> 0, len });
        if (growAfterAlloc && ptr !== 0) real.memory.grow(1);
        return ptr;
      },
      quantaegis_wasm_free(ptr, len) {
        tracker.frees.push({ ptr: ptr >>> 0, len, zeroized: false });
        real.quantaegis_wasm_free(ptr, len);
      },
      quantaegis_wasm_zeroize_free(ptr, len) {
        tracker.frees.push({ ptr: ptr >>> 0, len, zeroized: true });
        real.quantaegis_wasm_zeroize_free(ptr, len);
      },
    };
  });
  return { glue, tracker };
}

const SECRET = "secret";
const PUBLIC = "public";

/** Asserts that each recorded allocation was released exactly once, via the path for its kind. */
function assertReleasedOnce(tracker, kinds, label) {
  assert.equal(tracker.allocs.length, kinds.length, `${label}: unexpected number of allocations`);
  tracker.allocs.forEach(({ ptr, len }, i) => {
    const which = `${label}: allocation #${i + 1} (${kinds[i]}, ${len} bytes)`;
    const releases = tracker.frees.filter((f) => f.ptr === ptr);
    assert.equal(releases.length, 1, `${which} must be freed exactly once`);
    assert.equal(releases[0].len, len, `${which} freed with a different length`);
    assert.equal(
      releases[0].zeroized,
      kinds[i] === SECRET,
      `${which} must be released via ${kinds[i] === SECRET ? "quantaegis_wasm_zeroize_free" : "quantaegis_wasm_free"}`,
    );
  });
  assert.equal(tracker.frees.length, tracker.allocs.length, `${label}: released an unknown region`);
}

test("WASM key lengths and envelope fields survive linear memory growth", async () => {
  const { glue, tracker } = await createTrackedInstance({ growAfterAlloc: true });
  const pair = glue.Envelope.generateKeypair({ algorithm: "ml-kem-768" });
  assert.deepEqual(tracker.allocs.map((a) => a.len), [8 + pair.publicKey.length + pair.secretKey.length]);
  assertReleasedOnce(tracker, [SECRET], "keypair lengths");

  const packet = qa.Envelope.seal(pair.publicKey, "metadata");
  tracker.reset();
  assert.deepEqual(glue.Envelope.inspect(packet), qa.Envelope.inspect(packet));
  assert.deepEqual(tracker.allocs.map((a) => a.len), [packet.length, 16]);
  assertReleasedOnce(tracker, [PUBLIC, PUBLIC], "envelope fields");
});

test("WASM hash buffers cover both input and output across memory growth", async () => {
  const { glue, tracker } = await createTrackedInstance({ growAfterAlloc: true });
  for (const len of [0, 1, 31, 32, 33, 135, 136, 137, 65536]) {
    const data = Uint8Array.from({ length: len }, (_, i) => i + 1);
    const original = data.slice();
    for (const out of [null, 0, 1, len, len + 1]) {
      tracker.reset();
      const expected = out === null ? createHash("sha3-256") : createHash("shake256", { outputLength: out });
      const result = out === null ? glue.sha3_256(data) : glue.shake256(data, out);
      assert.deepEqual(result, new Uint8Array(expected.update(original).digest()));
      assert.deepEqual(data, original);
      const size = Math.max(len, out ?? 32);
      assert.deepEqual(tracker.allocs.map((a) => a.len), size ? [size] : []);
      assertReleasedOnce(tracker, size ? [SECRET] : [], "hash scratch");
      assert.equal(tracker.scrubs, 1);
    }
  }
});

test("WASM key conversions keep one region and independent JS results for all KEMs", async () => {
  const { glue, tracker } = await createTrackedInstance({ growAfterAlloc: true });
  const options = { policy: "PERMISSIVE" };
  for (const [algorithm, api] of [
    ["ML_KEM_512", glue.MlKem512], ["Ml-Kem-768", glue.MlKem768],
    ["ML_KEM_1024", glue.MlKem1024], ["XWING", glue.XWing],
  ]) {
    tracker.reset();
    const { ek, dk } = api.keygen();
    assert.notEqual(ek.buffer, dk.buffer);
    assertReleasedOnce(tracker, [SECRET], algorithm);
    assert.equal(tracker.scrubs, 1);
    for (const [kind, raw] of [[PUBLIC, ek], [SECRET, dk]]) {
      const original = raw.slice();
      tracker.reset();
      const wire = glue.AgileKem[kind + "FromRaw"](algorithm, raw, options);
      assert.deepEqual(raw, original);
      assert.deepEqual(wire.slice(7), original);
      assert.deepEqual(tracker.allocs.map((a) => a.len), [raw.length + 11]);
      assertReleasedOnce(tracker, [kind], "wrap");
      assert.equal(tracker.scrubs, Number(kind === SECRET));
      const saved = wire.slice();
      tracker.reset();
      const result = glue.AgileKem[kind + "ToRaw"](wire, options);
      assert.deepEqual(result, original);
      assert.deepEqual(wire, saved);
      assert.notEqual(wire.buffer, result.buffer);
      assert.deepEqual(tracker.allocs.map((a) => a.len), [wire.length + 4]);
      assertReleasedOnce(tracker, [kind], "unwrap");
      assert.equal(tracker.scrubs, Number(kind === SECRET));
    }
  }
});

test("WASM key conversion errors preserve codes and cleanup", async () => {
  const { glue, tracker } = await createTrackedInstance();
  const opts = { policy: "permissive" };
  const pair = qa.AgileKem.generateKeypair({ ...opts, algorithm: "ml-kem-512" });
  for (const kind of [PUBLIC, SECRET]) {
    const wire = pair[kind + "Key"];
    const decode = glue.AgileKem[kind + "ToRaw"];
    for (const [input, policy, code] of [
      [wire.slice(0, 0), opts, kind === SECRET ? -4 : -3],
      [wire.slice(0, -1), opts, -2],
      [wire, undefined, -11],
    ]) {
      tracker.reset();
      assert.throws(() => decode(input, policy), { name: "QuantAegisWasmError", code });
      assertReleasedOnce(tracker, [kind], "invalid wire");
      assert.equal(tracker.scrubs, Number(kind === SECRET));
    }
    tracker.reset();
    assert.throws(() => glue.AgileKem[kind + "FromRaw"]("ml-kem-512", new Uint8Array(), opts), { code: -2 });
    assertReleasedOnce(tracker, [kind], "empty raw");
    assert.equal(tracker.scrubs, Number(kind === SECRET));
  }
});

test("WASM failure labels retain the export prefix and operation", async () => {
  const { glue } = await initWithExports(async (imports, instantiate) => {
    const { instance } = await instantiate.call(WebAssembly, wasmBytes, imports);
    return { ...instance.exports, quantaegis_wasm_ml_kem_512_keygen: () => -6 };
  });
  assert.throws(() => glue.MlKem512.keygen(), {
    name: "QuantAegisWasmError",
    code: -6,
    message: "quantaegis_wasm_ml_kem_512.keygen failed: WebCrypto CSPRNG failure",
  });
});

test("WASM policy and wire IDs reject out-of-range values before narrowing", async () => {
  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasmBytes, {
    env: { quantaegis_host_random_bytes: () => -6 },
  });
  const validate = raw.quantaegis_wasm_policy_validate_kem;
  assert.equal(validate(0, 0x0101), 0);
  assert.equal(validate(3, 0x0101), -11);
  assert.equal(validate(4, 0x0101), -12);
  assert.equal(validate(0, 0x10101), -12);
  assert.equal(raw.quantaegis_wasm_envelope_seal(0, 0, 0, 0x101, 0, 0, 0, 0, 0, 0, 0), -12);
});

test("WASM glue releases every region exactly once when an allocation fails", async (t) => {
  const { glue, tracker } = await createTrackedInstance();
  const msg = "allocation failure injection";
  const ctx = "ctx";
  const S = SECRET;
  const P = PUBLIC;

  // [label, operation, kind of each linear-memory allocation in the order the glue makes them]
  const scenarios = [
    ["sha3_256", (q) => q.sha3_256("abc"), [S]],
    ["shake256", (q) => q.shake256("abc", 64), [S]],
  ];
  for (const name of ["MlKem512", "MlKem768", "MlKem1024", "XWing"]) {
    const { ek, dk } = qa[name].keygen();
    const { ct } = qa[name].encaps(ek);
    scenarios.push(
      [`${name}.keygen`, (q) => q[name].keygen(), [S]],
      [`${name}.encaps`, (q) => q[name].encaps(ek), [P, S]],
      [`${name}.decaps`, (q) => q[name].decaps(dk, ct), [S, P, S]],
      [`${name}.validateEk`, (q) => q[name].validateEk(ek), [P]],
    );
    if (name !== "XWing") {
      scenarios.push([`${name}.validateDk`, (q) => q[name].validateDk(dk), [S]]);
    }
  }
  const agileKp = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const agileEnc = qa.AgileKem.encaps(agileKp.publicKey, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const agileEnv = qa.Envelope.seal(agileKp.publicKey, "alloc-failure-envelope", {
    aad: "aad",
    aead: "chacha20-poly1305",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const rawXw = qa.XWing.keygen();
  scenarios.push(
    [
      "AgileKem.generateKeypair",
      (q) => q.AgileKem.generateKeypair({ algorithm: "x-wing", policy: SecurityPolicy.HYBRID_REQUIRED }),
      [S],
    ],
    [
      "AgileKem.encaps",
      (q) => q.AgileKem.encaps(agileKp.publicKey, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      [P, S],
    ],
    [
      "AgileKem.decaps",
      (q) => q.AgileKem.decaps(agileKp.secretKey, agileEnc.ct, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      [S, P, S],
    ],
    [
      "AgileKem.inspectPublicKey",
      (q) => q.AgileKem.inspectPublicKey(agileKp.publicKey),
      [P, P],
    ],
    [
      "AgileKem.publicFromRaw",
      (q) => q.AgileKem.publicFromRaw("x-wing", rawXw.ek, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      [P],
    ],
    [
      "AgileKem.secretFromRaw",
      (q) => q.AgileKem.secretFromRaw("x-wing", rawXw.dk, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      [S],
    ],
    [
      "AgileKem.publicToRaw",
      (q) => q.AgileKem.publicToRaw(agileKp.publicKey, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      [P],
    ],
    [
      "AgileKem.secretToRaw",
      (q) => q.AgileKem.secretToRaw(agileKp.secretKey, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      [S],
    ],
    [
      "Envelope.inspect",
      (q) => q.Envelope.inspect(agileEnv),
      [P, P],
    ],
    [
      "Envelope.seal",
      (q) =>
        q.Envelope.seal(agileKp.publicKey, "alloc-failure-envelope", {
          aad: "aad",
          aead: "aes-256-gcm",
          policy: SecurityPolicy.HYBRID_REQUIRED,
        }),
      [P, S, P, P, P],
    ],
    [
      "Envelope.open",
      (q) =>
        q.Envelope.open(agileKp.secretKey, agileEnv, {
          aad: "aad",
          policy: SecurityPolicy.HYBRID_REQUIRED,
        }),
      [S, P, P, S, P],
    ],
  );
  const skSeed = new Uint8Array(32).fill(0x7f);
  const eseed = new Uint8Array(64).fill(0x3e);
  const xwingEk = qa.hazmat.XWing.keygenDerand(skSeed).ek;
  scenarios.push(
    ["hazmat.XWing.keygenDerand", (q) => q.hazmat.XWing.keygenDerand(skSeed), [S, S]],
    ["hazmat.XWing.encapsDerand", (q) => q.hazmat.XWing.encapsDerand(xwingEk, eseed), [P, S, S]],
  );
  for (const name of [
    "MlDsa44",
    "MlDsa65",
    "MlDsa87",
    "MlDsa65Ed25519",
    "SlhDsaShake128f",
    "SlhDsaShake192f",
    "SlhDsaShake256f",
  ]) {
    const { pk, sk } = qa[name].keygen();
    const sig = qa[name].signDeterministic(sk, msg, ctx);
    scenarios.push(
      [`${name}.keygen`, (q) => q[name].keygen(), [S]],
      [`${name}.sign`, (q) => q[name].sign(sk, msg, ctx), [S, P, P, P]],
      [`${name}.signDeterministic`, (q) => q[name].signDeterministic(sk, msg, ctx), [S, P, P, P]],
      [`${name}.verify`, (q) => q[name].verify(pk, msg, sig, ctx), [P, P, P, P]],
    );
    if (qa[name].SEED_LEN !== undefined) {
      const seed = new Uint8Array(qa[name].SEED_LEN).fill(0x42);
      scenarios.push([`${name}.fromSeed`, (q) => q[name].fromSeed(seed), [S, S]]);
    }
  }

  for (const [label, run, kinds] of scenarios) {
    await t.test(label, () => {
      for (let failAt = 1; failAt <= kinds.length; failAt++) {
        tracker.reset(failAt);
        assert.throws(
          () => run(glue),
          (err) => err instanceof QuantAegisWasmError && err.code === -99,
          `${label}: allocation #${failAt} failure must surface as QuantAegisWasmError(-99)`,
        );
        if (kinds.includes(S)) assert.equal(tracker.scrubs, 1, label);
        assert.equal(tracker.allocCalls, failAt, `${label}: allocated after a failed allocation`);
        assertReleasedOnce(tracker, kinds.slice(0, failAt - 1), `${label} [allocation #${failAt} fails]`);
      }
      tracker.reset();
      run(glue);
      if (kinds.includes(S)) assert.equal(tracker.scrubs, 1, label);
      assert.equal(tracker.allocCalls, kinds.length, `${label}: unexpected number of allocations`);
      assertReleasedOnce(tracker, kinds, `${label} [no failure]`);
    });
  }
});

test("WASM glue releases a region whose copy-in fails via the matching free path", async () => {
  const OUT_OF_BOUNDS = 2 ** 31 + 16; // far beyond the 64 KiB fake memory below
  const frees = [];
  const { glue } = await initWithExports(() => ({
    memory: { buffer: new ArrayBuffer(64 * 1024) },
    quantaegis_wasm_abi_version: () => 2,
    quantaegis_wasm_alloc: () => OUT_OF_BOUNDS | 0, // how a wasm i32 result reaches JS
    quantaegis_wasm_free: (ptr, len) => void frees.push({ ptr, len, zeroized: false }),
    quantaegis_wasm_zeroize_free: (ptr, len) => void frees.push({ ptr, len, zeroized: true }),
  }));

  const sk = new Uint8Array(glue.MlDsa65.SK_LEN).fill(7);
  assert.throws(() => glue.MlDsa65.sign(sk, "msg"), RangeError);
  assert.deepEqual(frees, [{ ptr: OUT_OF_BOUNDS, len: sk.length, zeroized: true }]);

  frees.length = 0;
  assert.throws(() => glue.sha3_256("abc"), RangeError);
  assert.deepEqual(frees, [{ ptr: OUT_OF_BOUNDS, len: 32, zeroized: true }]);
});

test("WASM glue treats i32 pointers at or above 2 GiB as unsigned addresses", async (t) => {
  const HIGH = 2 ** 31;
  let buffer;
  try {
    // Lazily committed by the OS: only the few pages touched below are actually backed.
    buffer = new ArrayBuffer(HIGH + 64 * 1024);
  } catch {
    t.skip("cannot allocate an ArrayBuffer larger than 2 GiB on this host");
    return;
  }
  const mem = new Uint8Array(buffer);
  const allocs = [];
  const frees = [];
  let next = HIGH + 16;
  const { glue, imports } = await initWithExports(() => ({
    memory: { buffer },
    quantaegis_wasm_abi_version: () => 2,
    // Bump allocator above 2 GiB; `| 0` reproduces the negative i32 that JS receives from wasm.
    quantaegis_wasm_alloc(len) {
      const ptr = next;
      next += len;
      allocs.push({ ptr, len });
      return ptr | 0;
    },
    quantaegis_wasm_free: (ptr, len) => void frees.push({ ptr, len, zeroized: false }),
    quantaegis_wasm_zeroize_free: (ptr, len) => void frees.push({ ptr, len, zeroized: true }),
    // Fake operations read their i32 pointer arguments as u32, like the wasm side does.
    quantaegis_wasm_shake256(inPtr, inLen, outPtr, outLen) {
      mem.copyWithin(outPtr >>> 0, inPtr >>> 0, (inPtr >>> 0) + Math.min(inLen, outLen));
      return 0;
    },
    quantaegis_wasm_ml_kem_512_keygen(ekPtr, ekLen, dkPtr, dkLen) {
      mem.fill(0xaa, ekPtr >>> 0, (ekPtr >>> 0) + ekLen);
      mem.fill(0x55, dkPtr >>> 0, (dkPtr >>> 0) + dkLen);
      return 0;
    },
  }));

  const data = Uint8Array.from({ length: 48 }, (_, i) => i + 1);
  assert.deepEqual(glue.shake256(data, data.length), data);
  const { ek, dk } = glue.MlKem512.keygen();
  assert.deepEqual(ek, new Uint8Array(glue.MlKem512.EK_LEN).fill(0xaa));
  assert.deepEqual(dk, new Uint8Array(glue.MlKem512.DK_LEN).fill(0x55));
  // Both combined allocations are wiped at their unsigned addresses.
  assert.deepEqual(allocs.map(({ len }) => len), [data.length, ek.length + dk.length]);
  assert.deepEqual(
    frees,
    allocs.map(({ ptr, len }) => ({ ptr, len, zeroized: true })),
  );

  // The host CSPRNG import receives its `usize` pointer and length as signed i32 as well.
  const rngPtr = HIGH + 32 * 1024;
  assert.equal(imports.env.quantaegis_host_random_bytes(rngPtr | 0, 64), 0);
  assert.ok(mem.subarray(rngPtr, rngPtr + 64).some((b) => b !== 0));
});

async function initWithMemory() {
  let memory;
  const { glue } = await initWithExports(async (imports, instantiate) => {
    const { instance } = await instantiate.call(WebAssembly, wasmBytes, imports);
    memory = instance.exports.memory;
    return instance.exports;
  });
  return { glue, memory };
}

function countSliceInLinearMemory(memory, needle) {
  const mem = new Uint8Array(memory.buffer);
  let count = 0;
  outer: for (let i = 0; i <= mem.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (mem[i + j] !== needle[j]) continue outer;
    }
    count++;
  }
  return count;
}

test("WASM SHA-3 and SHAKE leave no input or output residue in linear memory", async () => {
  const input = Uint8Array.from({ length: 32 }, (_, i) => i + 0x90);
  for (const name of ["sha3_256", "shake256"]) {
    const { glue, memory } = await initWithMemory();
    const output = name === "sha3_256" ? glue.sha3_256(input) : glue.shake256(input, 96);
    assert.equal(countSliceInLinearMemory(memory, input), 0, name + " input residue");
    for (let offset = 0; offset < output.length; offset += 32) {
      const block = output.subarray(offset, offset + 32);
      assert.equal(countSliceInLinearMemory(memory, block), 0, name + " output residue");
    }
  }
});

test("WASM glue leaves zero secret-key residue anywhere in linear memory (heap + shadow stack)", async () => {
  const { glue: capturedGlue, memory } = await initWithMemory();
  const count = (needle) => countSliceInLinearMemory(memory, needle);

  // ML-KEM-768 keygen + encaps + decaps
  const kem = capturedGlue.MlKem768.keygen();
  const kemEnc = capturedGlue.MlKem768.encaps(kem.ek);
  const kemSs = capturedGlue.MlKem768.decaps(kem.dk, kemEnc.ct);
  assert.equal(count(kem.dk.subarray(0, 32)), 0, "ML-KEM-768 s_hat leaked in WASM linear memory");
  assert.equal(count(kem.dk.subarray(2368, 2400)), 0, "ML-KEM-768 z leaked in WASM linear memory");
  assert.equal(count(kemSs), 0, "ML-KEM-768 shared secret leaked in WASM linear memory");

  // X-Wing keygen + encaps + decaps
  const xw = capturedGlue.XWing.keygen();
  const xwEnc = capturedGlue.XWing.encaps(xw.ek);
  const xwSs = capturedGlue.XWing.decaps(xw.dk, xwEnc.ct);
  assert.equal(count(xw.dk), 0, "X-Wing dk leaked in WASM linear memory");
  assert.equal(count(xwSs), 0, "X-Wing shared secret leaked in WASM linear memory");

  // ML-DSA-87 (deepest shadow-stack frame: ~80.6 KiB) keygen + sign
  const dsa87 = capturedGlue.MlDsa87.keygen();
  capturedGlue.MlDsa87.sign(dsa87.sk, "zero-residue-test-payload", "ctx");
  assert.equal(count(dsa87.sk.subarray(32, 64)), 0, "ML-DSA-87 secret K leaked in WASM linear memory");
  assert.equal(count(dsa87.sk.subarray(128, 160)), 0, "ML-DSA-87 s1 leaked in WASM linear memory");

  // Composite MLDSA65-Ed25519 keygen + sign
  const comp = capturedGlue.MlDsa65Ed25519.keygen();
  capturedGlue.MlDsa65Ed25519.sign(comp.sk, "zero-residue-composite", "ctx");
  assert.equal(count(comp.sk.subarray(0, 32)), 0, "Composite ML-DSA seed leaked in WASM linear memory");
  assert.equal(count(comp.sk.subarray(32, 64)), 0, "Composite Ed25519 seed leaked in WASM linear memory");

  // Native Envelope (AES-256-GCM & ChaCha20-Poly1305) + AgileKem + validateDk zero-residue
  for (const [algorithm, policy] of [
    ["x-wing", SecurityPolicy.HYBRID_REQUIRED],
    ["ml-kem-768", SecurityPolicy.CRYPTREC_CATEGORY3_PLUS],
  ]) {
    const kp = capturedGlue.Envelope.generateKeypair({ algorithm, policy });
    const rawDk = capturedGlue.AgileKem.secretToRaw(kp.secretKey, { policy });
    const wrappedSk = capturedGlue.AgileKem.secretFromRaw(algorithm, rawDk, { policy });
    assert.deepEqual(wrappedSk, kp.secretKey);
    if (algorithm === "ml-kem-768") {
      capturedGlue.MlKem768.validateDk(rawDk);
    }
    const enc = capturedGlue.AgileKem.encaps(kp.publicKey, { policy });
    const ss = capturedGlue.AgileKem.decaps(kp.secretKey, enc.ct, { policy });
    assert.deepEqual(ss, enc.sharedSecret);

    for (const aead of ["aes-256-gcm", "chacha20-poly1305"]) {
      const pt = Uint8Array.from({ length: 64 }, (_, i) => ((i * 7 + (aead === "aes-256-gcm" ? 0x31 : 0x67)) & 0xff));
      const env = capturedGlue.Envelope.seal(kp.publicKey, pt, { aad: "zero-residue-aad", aead, policy });
      const opened = capturedGlue.Envelope.open(kp.secretKey, env, { aad: "zero-residue-aad", policy });
      assert.deepEqual(opened, pt);

      assert.equal(count(pt.subarray(0, 32)), 0, `${algorithm}/${aead} plaintext block 0 leaked in WASM linear memory`);
      assert.equal(count(pt.subarray(32, 64)), 0, `${algorithm}/${aead} plaintext block 1 leaked in WASM linear memory`);
    }
    assert.equal(count(rawDk.subarray(0, 32)), 0, `${algorithm} raw dk leaked in WASM linear memory`);
    assert.equal(count(ss), 0, `${algorithm} agile shared secret leaked in WASM linear memory`);
  }
});

test("WASM KEM validateEk and validateDk accept valid keys and reject malformed keys", () => {
  for (const kem of [qa.MlKem512, qa.MlKem768, qa.MlKem1024]) {
    const { ek, dk } = kem.keygen();
    kem.validateEk(ek);
    kem.validateDk(dk);
    const badEk = ek.slice();
    badEk[0] = 0xff;
    badEk[1] = 0x0f;
    assert.throws(() => kem.validateEk(badEk), (e) => e instanceof QuantAegisWasmError && e.code === -3);
    const badDk = dk.slice();
    badDk[badDk.length - 40] ^= 0xff;
    assert.throws(() => kem.validateDk(badDk), (e) => e instanceof QuantAegisWasmError && e.code === -4);
    assert.throws(() => kem.validateEk(ek.subarray(0, 10)), (e) => e instanceof QuantAegisWasmError && e.code === -2);
  }
  const xw = qa.XWing.keygen();
  qa.XWing.validateEk(xw.ek);
  assert.equal("validateDk" in qa.XWing, false);
  const badXwEk = xw.ek.slice();
  badXwEk[0] = 0xff;
  badXwEk[1] = 0x0f;
  assert.throws(() => qa.XWing.validateEk(badXwEk), (e) => e instanceof QuantAegisWasmError && e.code === -3);
});

test("WASM native Envelope (QAEN v1), AgileKem, SecurityPolicy, and archived v1 compatibility", () => {
  // Archived QAEN v1 vectors (identical to crates/quantaegis-sdk/tests/fixtures/envelope_v1/)
  const v1RecipientRaw = Uint8Array.from(
    Buffer.from("f5wrpOiPgn1hYEVQdgWFPtc7gJP277yI6xpurPpm7yY=", "base64"),
  );
  const v1Aes = Uint8Array.from(
    Buffer.from(
      "UUFFTgECAQEEYLg6qCjU1iuag87/4dPTux7zEmRkPAcMV5iSfkH7B5FKJz+PlueCbNU3Wig9faiFMExd4FFqDwZUJD3FuX+L/rgx9oJRIZqr3XI7xlEgQay674r0QmVSSUK5AuaP/SMiHNpwsbVdd2qS0RQ+o6DEdfY+5okBV8cRba4/Yr9y9grNK7jMMc4roN42T1K47TjHnXGXFZY6XdOELY6LQ6twTkdZtTJ78CfGPI+oV8SQjVqKe4isfyvjlNk8Nwbd1OaYzGzjcBAfTQITJUI4tKLoghtuQUoc8g9sEkS2mQRvWgHKoKGlVRYwC0DSBIx3zHOvunmv7qnSwBGL3yrbiHDcMoxVFsxFsaIFgUEDniyQoRCp4WsxjftTvUmhJta3PyFXh1F7iRfMAcq9EH0GhZhU7otPmGHCJtN2TIczmrFsNmfS9JOE5VRW3UBBS3Cmr4QVhfTJDGhyXVdwTujufObi+b5YLb7pheA4/8NG6/tOIhWLbIQ3Spq0pE4fkd5arFGX+JvF5UQvUfmlk3sQK6O+rr9uHFg4Ckpf7c5KTlAm+I9Sj1n/0ttBdSs6PZDvq+RjiZt9QIcMUwyIQehxK3M2aO0DOtv6+y1J03pE1AZOWGPrCvCgjUezzIiDc7wF96M7hBvCWHxX62lVToo3Z7dQaRe2twSYcn8W6sGjbsjYz691FUnyJ32yd+ilWppRBrI6Aga0ch+pswSFUsW9W1lNbiR/OMGMWRrqf1YknHLOexF6/MOoYhWC+c9xeH4YPe4JNnl26YQJrZIXpJffiIBCOE13B6a3j19/uECeO1NRdTc0Ybd2AC15nLrWKGC+cFc+y+E7JG4Np+k6UhaOD7apdWuJXvfwFHoNyBv6ZEsIipIoFgwPms8TeaKUHNKMBuvIDkTheqL4F3AQr9eKl84IaNFinrspTFFRgSxYPa64hoUiD02pEYES4HBB/MJNVWSpn9veKIaf4HIjh9eppNFuHMhVWRfgmUSqXrqq7Cz2JpOvrUKj9Rj85n0nPMbJ+1Rys4DoVz7H3gajui/V+THXJbSTAmywrL0/5i0A5MeQ2WXXoDo8C0IiuowqmhbirGWPVyrg50bq/E/roCNXbwiUInigQfuCpwpZXVusvyl84gKYmKceXDsNHGIotIWxreUJs1+8p+ypeyEy58trxGU3UUa33OrJaTCKwMKsieeGPriUMBWyQxTK+5x8DoX+VD1WZYwhNjJZnvq/wexJ3YyIVHuyzEDJ04y9MJm0VHhAVgUx0BiM0enCOg6+4KA9VXfWax0ry0uq8hzH/vHgOAbKlimd8N+8VuGytD5Pwgw3+DTEr2ISfn2uhsPCWi9pasi1id7HHVlb++lLXtS8B9gAszB5b9qJ7bd74ClBNhOTVOuM03WRV4+cYA3Zvo7GIZ/dUHrfM5ftTWhwe40TskzkzY+yKFG/6dYyQH8x7W98sWAN5W8XV2dAzioy/FFFAwFFz7l+Y+DkHTVCdKB50+b7LhVM+siGkMuwe/a92/1gvd5B3VbYrQUjqq4Bip/8R20QlTNzkS4=",
      "base64",
    ),
  );
  const v1Chacha = Uint8Array.from(
    Buffer.from(
      "UUFFTgECAQIEYLg6qCjU1iuag87/4dPTux7zEmRkPAcMV5iSfkH7B5FKJz+PlueCbNU3Wig9faiFMExd4FFqDwZUJD3FuX+L/rgx9oJRIZqr3XI7xlEgQay674r0QmVSSUK5AuaP/SMiHNpwsbVdd2qS0RQ+o6DEdfY+5okBV8cRba4/Yr9y9grNK7jMMc4roN42T1K47TjHnXGXFZY6XdOELY6LQ6twTkdZtTJ78CfGPI+oV8SQjVqKe4isfyvjlNk8Nwbd1OaYzGzjcBAfTQITJUI4tKLoghtuQUoc8g9sEkS2mQRvWgHKoKGlVRYwC0DSBIx3zHOvunmv7qnSwBGL3yrbiHDcMoxVFsxFsaIFgUEDniyQoRCp4WsxjftTvUmhJta3PyFXh1F7iRfMAcq9EH0GhZhU7otPmGHCJtN2TIczmrFsNmfS9JOE5VRW3UBBS3Cmr4QVhfTJDGhyXVdwTujufObi+b5YLb7pheA4/8NG6/tOIhWLbIQ3Spq0pE4fkd5arFGX+JvF5UQvUfmlk3sQK6O+rr9uHFg4Ckpf7c5KTlAm+I9Sj1n/0ttBdSs6PZDvq+RjiZt9QIcMUwyIQehxK3M2aO0DOtv6+y1J03pE1AZOWGPrCvCgjUezzIiDc7wF96M7hBvCWHxX62lVToo3Z7dQaRe2twSYcn8W6sGjbsjYz691FUnyJ32yd+ilWppRBrI6Aga0ch+pswSFUsW9W1lNbiR/OMGMWRrqf1YknHLOexF6/MOoYhWC+c9xeH4YPe4JNnl26YQJrZIXpJffiIBCOE13B6a3j19/uECeO1NRdTc0Ybd2AC15nLrWKGC+cFc+y+E7JG4Np+k6UhaOD7apdWuJXvfwFHoNyBv6ZEsIipIoFgwPms8TeaKUHNKMBuvIDkTheqL4F3AQr9eKl84IaNFinrspTFFRgSxYPa64hoUiD02pEYES4HBB/MJNVWSpn9veKIaf4HIjh9eppNFuHMhVWRfgmUSqXrqq7Cz2JpOvrUKj9Rj85n0nPMbJ+1Rys4DoVz7H3gajui/V+THXJbSTAmywrL0/5i0A5MeQ2WXXoDo8C0IiuowqmhbirGWPVyrg50bq/E/roCNXbwiUInigQfuCpwpZXVusvyl84gKYmKceXDsNHGIotIWxreUJs1+8p+ypeyEy58trxGU3UUa33OrJaTCKwMKsieeGPriUMBWyQxTK+5x8DoX+VD1WZYwhNjJZnvq/wexJ3YyIVHuyzEDJ04y9MJm0VHhAVgUx0BiM0enCOg6+4KA9VXfWax0ry0uq8hzH/vHgOAbKlimd8N+8VuGytD5Pwgw3+DTEr2ISfn2uhsPCWi9pasi1id7HHVlb++lLXtS8B9gAszB5b9qJ7bd74ClBNhOTVOuM03WRV4+cYA3Zvo7GIZ/dUHrfM5ftTWhwe40TskzkzY+yKFG/6dYyQH8x7W98sWAN5W8XV2dAzioy/FFFAwFFz7l+Y+DkHTVCdKB50+b7LhXu1EmTwDL54Vv15Npd0A8Ey2xR98WA5mHOQRJ1dVxEL2jtHq4=",
      "base64",
    ),
  );
  const v1Sk = qa.AgileKem.secretFromRaw("x-wing", v1RecipientRaw, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  for (const [blob, aeadName] of [
    [v1Aes, "AES-256-GCM"],
    [v1Chacha, "ChaCha20-Poly1305"],
  ]) {
    assert.deepEqual(qa.Envelope.inspect(blob), {
      version: 1,
      kem: "X-Wing",
      aead: aeadName,
      kemCtLen: 1120,
    });
    const opened = qa.Envelope.open(v1Sk, blob, {
      aad: "quantaegis-fuzz-aad",
      policy: SecurityPolicy.HYBRID_REQUIRED,
    });
    assert.equal(new TextDecoder().decode(opened), "archived envelope v1");
  }

  // Roundtrip all KEMs x AEADs + empty plaintext
  for (const [alg, canonical] of [
    ["ml-kem-512", "ML-KEM-512"],
    ["ml-kem-768", "ML-KEM-768"],
    ["ml-kem-1024", "ML-KEM-1024"],
    ["x-wing", "X-Wing"],
  ]) {
    const { publicKey, secretKey } = qa.Envelope.generateKeypair({
      algorithm: alg,
      policy: SecurityPolicy.PERMISSIVE,
    });
    assert.equal(qa.AgileKem.inspectPublicKey(publicKey), canonical);
    assert.deepEqual(
      qa.AgileKem.publicFromRaw(
        alg,
        qa.AgileKem.publicToRaw(publicKey, { policy: SecurityPolicy.PERMISSIVE }),
        { policy: SecurityPolicy.PERMISSIVE },
      ),
      publicKey,
    );
    for (const [aead, aeadCanonical] of [
      ["aes-256-gcm", "AES-256-GCM"],
      ["chacha20-poly1305", "ChaCha20-Poly1305"],
    ]) {
      for (const msg of ["", "QuantAegis native WASM QAEN v1"]) {
        const env = qa.Envelope.seal(publicKey, msg, {
          aad: "tenant=acme",
          aead,
          policy: SecurityPolicy.PERMISSIVE,
        });
        const hdr = qa.Envelope.inspect(env);
        assert.equal(hdr.version, 1);
        assert.equal(hdr.kem, canonical);
        assert.equal(hdr.aead, aeadCanonical);
        const pt = qa.Envelope.open(secretKey, env, {
          aad: "tenant=acme",
          policy: SecurityPolicy.PERMISSIVE,
        });
        assert.equal(new TextDecoder().decode(pt), msg);
      }
    }
  }

  // Policy enforcement, error separation, and keyring rotation with unknown-frame tolerance
  const legacy = qa.Envelope.generateKeypair({
    algorithm: "ml-kem-768",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const hybrid1 = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const hybrid2 = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const envLegacy = qa.Envelope.seal(legacy.publicKey, "legacy-data", {
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const envHybrid = qa.Envelope.seal(hybrid2.publicKey, "hybrid-data", {
    aad: "k=v",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });

  // Policy violation (-11) in unified order
  assert.throws(
    () => qa.Envelope.open(hybrid2.secretKey, envLegacy, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    (e) => e instanceof QuantAegisWasmError && e.code === -11,
  );
  assert.throws(
    () => qa.Envelope.open(legacy.secretKey, envHybrid, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    (e) => e instanceof QuantAegisWasmError && e.code === -11,
  );

  // Authentication failure (-14), unsupported version (-13), unsupported algorithm (-12)
  assert.throws(
    () => qa.Envelope.open(hybrid2.secretKey, envHybrid, { aad: "wrong", policy: SecurityPolicy.HYBRID_REQUIRED }),
    (e) => e instanceof QuantAegisWasmError && e.code === -14,
  );
  const badVer = envHybrid.slice();
  badVer[4] = 2;
  assert.throws(() => qa.Envelope.inspect(badVer), (e) => e instanceof QuantAegisWasmError && e.code === -13);
  const badKem = envHybrid.slice();
  badKem[5] = 0xff;
  assert.throws(() => qa.Envelope.inspect(badKem), (e) => e instanceof QuantAegisWasmError && e.code === -12);

  // Keyring with unknown future algorithm frame + attempt limit
  const unknownSk = new Uint8Array(7 + 40);
  unknownSk.set(new TextEncoder().encode("QASK"), 0);
  unknownSk[4] = 1;
  unknownSk[5] = 0x09;
  unknownSk[6] = 0x01;
  unknownSk.fill(0x42, 7);

  assert.throws(
    () =>
      qa.Envelope.openWithKeyring([unknownSk, hybrid2.secretKey], envHybrid, {
        aad: "k=v",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    (e) => e instanceof QuantAegisWasmError && e.code === -12,
  );
  const openedRing = qa.Envelope.openWithKeyring(
    [legacy.secretKey, unknownSk, hybrid1.secretKey, hybrid2.secretKey],
    envHybrid,
    {
      aad: "k=v",
      policy: SecurityPolicy.HYBRID_REQUIRED,
      ignoreUnknownAlgorithms: true,
      maxAttempts: 2,
    },
  );
  assert.equal(new TextDecoder().decode(openedRing), "hybrid-data");

  // maxAttempts: 1 stops before hybrid2
  assert.throws(
    () =>
      qa.Envelope.openWithKeyring([hybrid1.secretKey, hybrid2.secretKey], envHybrid, {
        aad: "k=v",
        policy: SecurityPolicy.HYBRID_REQUIRED,
        maxAttempts: 1,
      }),
    (e) => e instanceof QuantAegisWasmError && e.code === -14,
  );
});

test("WASM empty Uint8Array(0) required inputs return documented error codes and preserve Envelope.open policy order", async () => {
  const empty = new Uint8Array(0);
  const assertCode = (fn, expectedCode, label) => {
    assert.throws(
      fn,
      (err) => err instanceof QuantAegisWasmError && err.code === expectedCode,
      `${label}: expected QuantAegisWasmError(${expectedCode})`,
    );
  };

  // Prepare valid fixtures for cross-argument checks and policy-order checks.
  const legacyKp = qa.Envelope.generateKeypair({
    algorithm: "ml-kem-768",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const envMlKem768 = qa.Envelope.seal(legacyKp.publicKey, "legacy", {
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const hybridKp = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const envXWing = qa.Envelope.seal(hybridKp.publicKey, "hybrid", {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const agileEnc = qa.AgileKem.encaps(hybridKp.publicKey, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });

  // Envelope: empty required inputs + unified policy validation order (-11 before sk parsing)
  assertCode(() => qa.Envelope.inspect(empty), -5, "Envelope.inspect(empty)");
  assertCode(() => qa.Envelope.seal(empty, "hi"), -3, "Envelope.seal(empty, pt)");
  assertCode(() => qa.Envelope.open(hybridKp.secretKey, empty), -5, "Envelope.open(sk, empty)");
  assertCode(() => qa.Envelope.open(empty, empty), -5, "Envelope.open(empty, empty)");
  assertCode(
    () => qa.Envelope.open(empty, envXWing, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -4,
    "Envelope.open(empty, envXWing)",
  );
  assertCode(
    () => qa.Envelope.open(empty, envMlKem768, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -11,
    "Envelope.open(empty, envMlKem768, HYBRID_REQUIRED) must enforce policy before sk parsing",
  );
  assertCode(
    () => qa.Envelope.openWithKeyring([empty], envXWing, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -4,
    "Envelope.openWithKeyring([empty], envXWing)",
  );
  assertCode(
    () =>
      qa.Envelope.openWithKeyring([empty], envXWing, {
        policy: SecurityPolicy.HYBRID_REQUIRED,
        ignoreUnknownAlgorithms: true,
      }),
    -4,
    "Envelope.openWithKeyring([empty], envXWing, ignoreUnknownAlgorithms)",
  );
  assertCode(
    () => qa.Envelope.openWithKeyring([empty], envMlKem768, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -11,
    "Envelope.openWithKeyring([empty], envMlKem768, HYBRID_REQUIRED)",
  );
  assertCode(
    () => qa.Envelope.openWithKeyring([hybridKp.secretKey], empty, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -5,
    "Envelope.openWithKeyring([sk], empty)",
  );

  // AgileKem: empty required inputs (and policy-before-length in fromRaw)
  assertCode(() => qa.AgileKem.encaps(empty), -3, "AgileKem.encaps(empty)");
  assertCode(() => qa.AgileKem.decaps(empty, agileEnc.ct), -4, "AgileKem.decaps(empty, ct)");
  assertCode(
    () => qa.AgileKem.decaps(hybridKp.secretKey, empty, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -2,
    "AgileKem.decaps(sk, empty)",
  );
  assertCode(() => qa.AgileKem.inspectPublicKey(empty), -3, "AgileKem.inspectPublicKey(empty)");
  assertCode(
    () => qa.AgileKem.publicFromRaw("x-wing", empty, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -2,
    "AgileKem.publicFromRaw(x-wing, empty)",
  );
  assertCode(
    () => qa.AgileKem.publicFromRaw("ml-kem-768", empty, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -11,
    "AgileKem.publicFromRaw(ml-kem-768, empty, HYBRID_REQUIRED)",
  );
  assertCode(
    () => qa.AgileKem.secretFromRaw("x-wing", empty, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -2,
    "AgileKem.secretFromRaw(x-wing, empty)",
  );
  assertCode(
    () => qa.AgileKem.secretFromRaw("ml-kem-768", empty, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    -11,
    "AgileKem.secretFromRaw(ml-kem-768, empty, HYBRID_REQUIRED)",
  );
  assertCode(() => qa.AgileKem.publicToRaw(empty), -3, "AgileKem.publicToRaw(empty)");
  assertCode(() => qa.AgileKem.secretToRaw(empty), -4, "AgileKem.secretToRaw(empty)");

  // Low-level KEMs (ML-KEM-512/768/1024 + X-Wing + hazmat.XWing)
  for (const name of ["MlKem512", "MlKem768", "MlKem1024", "XWing"]) {
    const kem = qa[name];
    const { ek, dk } = kem.keygen();
    const { ct } = kem.encaps(ek);
    assertCode(() => kem.encaps(empty), -2, `${name}.encaps(empty)`);
    assertCode(() => kem.decaps(empty, ct), -2, `${name}.decaps(empty, ct)`);
    assertCode(() => kem.decaps(dk, empty), -2, `${name}.decaps(dk, empty)`);
    assertCode(() => kem.validateEk(empty), -2, `${name}.validateEk(empty)`);
    if (name !== "XWing") {
      assertCode(() => kem.validateDk(empty), -2, `${name}.validateDk(empty)`);
    }
  }
  const xw = qa.XWing.keygen();
  const eseed = new Uint8Array(64).fill(0x2a);
  assertCode(() => qa.hazmat.XWing.keygenDerand(empty), -2, "hazmat.XWing.keygenDerand(empty)");
  assertCode(() => qa.hazmat.XWing.encapsDerand(empty, eseed), -2, "hazmat.XWing.encapsDerand(empty, eseed)");
  assertCode(() => qa.hazmat.XWing.encapsDerand(xw.ek, empty), -2, "hazmat.XWing.encapsDerand(ek, empty)");

  // Signatures (ML-DSA-44/65/87, Composite MLDSA65-Ed25519, SLH-DSA-SHAKE-128f/192f/256f)
  for (const name of [
    "MlDsa44",
    "MlDsa65",
    "MlDsa87",
    "MlDsa65Ed25519",
    "SlhDsaShake128f",
    "SlhDsaShake192f",
    "SlhDsaShake256f",
  ]) {
    const sigApi = qa[name];
    const { pk, sk } = sigApi.keygen();
    const sig = sigApi.signDeterministic(sk, "msg", "ctx");
    if (sigApi.SEED_LEN !== undefined) {
      assertCode(() => sigApi.fromSeed(empty), -2, `${name}.fromSeed(empty)`);
    }
    assertCode(() => sigApi.sign(empty, "msg"), -2, `${name}.sign(empty, msg)`);
    assertCode(() => sigApi.signDeterministic(empty, "msg"), -2, `${name}.signDeterministic(empty, msg)`);
    assertCode(() => sigApi.verify(empty, "msg", sig), -2, `${name}.verify(empty, msg, sig)`);
    assertCode(() => sigApi.verify(pk, "msg", empty), -2, `${name}.verify(pk, msg, empty)`);
  }

  // Optional / empty-allowed arguments continue to work cleanly (omitted and explicit empty Uint8Array)
  assert.equal(
    toHex(qa.sha3_256(empty)),
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
  );
  assert.equal(qa.shake256(empty, 0).length, 0);
  assert.equal(qa.shake256(empty, 32).length, 32);

  const emptyPtEnv1 = qa.Envelope.seal(hybridKp.publicKey, empty, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  assert.deepEqual(
    qa.Envelope.open(hybridKp.secretKey, emptyPtEnv1, { policy: SecurityPolicy.HYBRID_REQUIRED }),
    empty,
  );
  const emptyPtEnv2 = qa.Envelope.seal(hybridKp.publicKey, empty, {
    aad: empty,
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  assert.deepEqual(
    qa.Envelope.open(hybridKp.secretKey, emptyPtEnv2, {
      aad: empty,
      policy: SecurityPolicy.HYBRID_REQUIRED,
    }),
    empty,
  );

  const dsa = qa.MlDsa65.keygen();
  const emptyMsgSig = qa.MlDsa65.sign(dsa.sk, empty);
  qa.MlDsa65.verify(dsa.pk, empty, emptyMsgSig);
  qa.MlDsa65.verify(dsa.pk, empty, emptyMsgSig, empty);

  // Raw Wasm ABI v2 still rejects actual NULL pointers (ptr = 0, len = 0) with -1 on required args.
  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasmBytes, {
    env: { quantaegis_host_random_bytes: () => -6 },
  });
  const outPtr = raw.quantaegis_wasm_alloc(16);
  try {
    assert.equal(raw.quantaegis_wasm_ml_kem_768_validate_ek(0, 0), -1);
    assert.equal(raw.quantaegis_wasm_envelope_inspect(0, 0, outPtr, outPtr + 4, outPtr + 8, outPtr + 12), -1);
  } finally {
    raw.quantaegis_wasm_free(outPtr, 16);
  }
});

test("WASM empty-input sentinel is allocated lazily once, never freed, and skipped for optional empty inputs", async () => {
  const empty = new Uint8Array(0);
  const { glue, tracker } = await createTrackedInstance();

  // Optional empty inputs do not allocate the sentinel.
  tracker.reset();
  assert.equal(glue.sha3_256(empty).length, 32);
  assert.deepEqual(
    tracker.allocs.map((a) => a.len),
    [32],
  );
  assert.equal(tracker.frees.length, 1);

  tracker.reset();
  assert.equal(glue.shake256(empty, 0).length, 0);
  assert.equal(tracker.allocs.length, 0);
  assert.equal(tracker.frees.length, 0);

  // First empty required input allocates a single 1-byte sentinel (never freed).
  tracker.reset();
  assert.throws(
    () => glue.MlKem768.validateEk(empty),
    (err) => err instanceof QuantAegisWasmError && err.code === -2,
  );
  assert.equal(tracker.allocs.length, 1);
  assert.equal(tracker.allocs[0].len, 1);
  assert.equal(tracker.frees.length, 0);
  const sentinelPtr = tracker.allocs[0].ptr;

  // Subsequent empty required inputs reuse the cached sentinel without allocating again,
  // and still free all temporary non-sentinel allocations cleanly.
  tracker.reset();
  assert.throws(
    () => glue.MlKem768.validateEk(empty),
    (err) => err instanceof QuantAegisWasmError && err.code === -2,
  );
  assert.equal(tracker.allocs.length, 0);
  assert.equal(tracker.frees.length, 0);

  tracker.reset();
  assert.throws(
    () => glue.Envelope.inspect(empty),
    (err) => err instanceof QuantAegisWasmError && err.code === -5,
  );
  assert.deepEqual(
    tracker.allocs.map((a) => a.len),
    [16],
  );
  assertReleasedOnce(tracker, [PUBLIC], "empty inspect metadata");
  assert.equal(
    tracker.frees.some((f) => f.ptr === sentinelPtr),
    false,
    "sentinel must never be freed",
  );
});

test("WASM loader supports direct WebAssembly.Module and Promise<WebAssembly.Module>", async () => {
  const wasmModule = await WebAssembly.compile(wasmBytes);
  for (const source of [wasmModule, Promise.resolve(wasmModule)]) {
    const instance = await initQuantAegisWasm(source);
    assert.equal(instance.abiVersion, 2);
    assert.equal(
      toHex(instance.sha3_256("abc")),
      "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    );
    const { ek, dk } = instance.XWing.keygen();
    const { ct, sharedSecret } = instance.XWing.encaps(ek);
    assert.deepEqual(instance.XWing.decaps(dk, ct), sharedSecret);
  }
});

test("WASM option parsers reject unknown values with -12 and non-string/invalid types with TypeError", () => {
  const { publicKey, secretKey } = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const env = qa.Envelope.seal(publicKey, "parser-test", {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const rawXw = qa.XWing.keygen();

  // parsePolicyId: unknown strings -> QuantAegisWasmError(-12), non-strings -> TypeError
  for (const badPolicy of ["unknown_policy", ""]) {
    assert.throws(
      () => qa.Envelope.generateKeypair({ algorithm: "x-wing", policy: badPolicy }),
      (err) => err instanceof QuantAegisWasmError && err.code === -12,
    );
    assert.throws(
      () => qa.Envelope.open(secretKey, env, { policy: badPolicy }),
      (err) => err instanceof QuantAegisWasmError && err.code === -12,
    );
  }
  for (const invalidPolicy of [123, null, {}, true]) {
    assert.throws(
      () => qa.Envelope.generateKeypair({ algorithm: "x-wing", policy: invalidPolicy }),
      TypeError,
    );
    assert.throws(
      () => qa.Envelope.openWithKeyring([secretKey], env, { policy: invalidPolicy }),
      TypeError,
    );
  }

  // parseKemSpec: unknown strings -> QuantAegisWasmError(-12), non-strings -> TypeError
  for (const badAlg of ["rsa-2048", ""]) {
    assert.throws(
      () => qa.Envelope.generateKeypair({ algorithm: badAlg, policy: SecurityPolicy.PERMISSIVE }),
      (err) => err instanceof QuantAegisWasmError && err.code === -12,
    );
    assert.throws(
      () => qa.AgileKem.publicFromRaw(badAlg, rawXw.ek, { policy: SecurityPolicy.PERMISSIVE }),
      (err) => err instanceof QuantAegisWasmError && err.code === -12,
    );
    assert.throws(
      () => qa.AgileKem.secretFromRaw(badAlg, rawXw.dk, { policy: SecurityPolicy.PERMISSIVE }),
      (err) => err instanceof QuantAegisWasmError && err.code === -12,
    );
  }
  for (const invalidAlg of [123, null, {}]) {
    assert.throws(
      () => qa.Envelope.generateKeypair({ algorithm: invalidAlg, policy: SecurityPolicy.PERMISSIVE }),
      TypeError,
    );
    assert.throws(
      () => qa.AgileKem.publicFromRaw(invalidAlg, rawXw.ek, { policy: SecurityPolicy.PERMISSIVE }),
      TypeError,
    );
    assert.throws(
      () => qa.AgileKem.secretFromRaw(invalidAlg, rawXw.dk, { policy: SecurityPolicy.PERMISSIVE }),
      TypeError,
    );
  }

  // parseAeadSpec: unknown strings -> QuantAegisWasmError(-12), non-strings -> TypeError
  for (const badAead of ["aes-128-gcm", ""]) {
    assert.throws(
      () => qa.Envelope.seal(publicKey, "msg", { aead: badAead, policy: SecurityPolicy.HYBRID_REQUIRED }),
      (err) => err instanceof QuantAegisWasmError && err.code === -12,
    );
  }
  for (const invalidAead of [123, null, {}]) {
    assert.throws(
      () => qa.Envelope.seal(publicKey, "msg", { aead: invalidAead, policy: SecurityPolicy.HYBRID_REQUIRED }),
      TypeError,
    );
  }

  // Invalid options container and non-bytes inputs -> TypeError
  assert.throws(() => qa.Envelope.generateKeypair("not-an-object"), TypeError);
  assert.throws(() => qa.Envelope.inspect(123), TypeError);
});

test("WASM Envelope.inspect and Envelope.open reject truncated inputs and invalid magic with -5", () => {
  const { publicKey, secretKey } = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const env = qa.Envelope.seal(publicKey, "truncation-check", {
    aad: "aad",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  // QAEN v1 fixed header (10) + X-Wing kem_ct (1120) + AEAD tag (16) = 1146.
  const minLen = 10 + 1120 + 16;

  const badMagic = env.slice();
  badMagic[0] = 0x58; // "XAEN" != "QAEN"

  const cases = [
    ["9-byte truncation", env.subarray(0, 9)],
    ["25-byte truncation", env.subarray(0, 25)],
    ["min_len - 1 truncation", env.subarray(0, minLen - 1)],
    ["invalid magic", badMagic],
  ];

  for (const [label, input] of cases) {
    assert.throws(
      () => qa.Envelope.inspect(input),
      (err) => err instanceof QuantAegisWasmError && err.code === -5,
      `Envelope.inspect(${label}) must throw QuantAegisWasmError(-5)`,
    );
    assert.throws(
      () => qa.Envelope.open(secretKey, input, { aad: "aad", policy: SecurityPolicy.HYBRID_REQUIRED }),
      (err) => err instanceof QuantAegisWasmError && err.code === -5,
      `Envelope.open(${label}) must throw QuantAegisWasmError(-5)`,
    );
  }
});

test("WASM Envelope.openWithKeyring validates maxAttempts, secretKeys, kemCtLen, and rethrows non--14 candidate errors", () => {
  const hybrid = qa.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const envHybrid = qa.Envelope.seal(hybrid.publicKey, "keyring-boundary", {
    aad: "aad",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });

  // maxAttempts: 0 returns -14 even when the valid key is present.
  assert.throws(
    () =>
      qa.Envelope.openWithKeyring([hybrid.secretKey], envHybrid, {
        aad: "aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
        maxAttempts: 0,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -14,
  );

  // Even after filling the budget a malformed tail takes precedence over a valid key.
  const opts = { aad: "aad", policy: SecurityPolicy.HYBRID_REQUIRED };
  for (const maxAttempts of [0, 1, 64]) {
    const keys = [...Array(64).fill(hybrid.secretKey), new Uint8Array()];
    assert.throws(
      () => qa.Envelope.openWithKeyring(keys.values(), envHybrid, { ...opts, maxAttempts }),
      (err) => err instanceof QuantAegisWasmError && err.code === -4,
    );
  }
  const other = qa.Envelope.generateKeypair({ algorithm: "x-wing", policy: opts.policy });
  const ring = [...Array(63).fill(other.secretKey), hybrid.secretKey];
  assert.equal(
    new TextDecoder().decode(qa.Envelope.openWithKeyring(ring.values(), envHybrid, opts)),
    "keyring-boundary",
  );
  assert.throws(
    () => qa.Envelope.openWithKeyring([other.secretKey, ...ring], envHybrid, opts),
    (err) => err instanceof QuantAegisWasmError && err.code === -14,
  );

  // Invalid maxAttempts values throw RangeError.
  for (const badMax of [-1, 1.5, NaN, Infinity, "1"]) {
    assert.throws(
      () =>
        qa.Envelope.openWithKeyring([hybrid.secretKey], envHybrid, {
          aad: "aad",
          policy: SecurityPolicy.HYBRID_REQUIRED,
          maxAttempts: badMax,
        }),
      RangeError,
    );
  }

  // Empty keyring returns -14.
  assert.throws(
    () =>
      qa.Envelope.openWithKeyring([], envHybrid, {
        aad: "aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -14,
  );

  // Non-iterable secretKeys throw TypeError.
  for (const badKeys of [null, 123, undefined, {}]) {
    assert.throws(
      () =>
        qa.Envelope.openWithKeyring(badKeys, envHybrid, {
          aad: "aad",
          policy: SecurityPolicy.HYBRID_REQUIRED,
        }),
      TypeError,
    );
  }

  // Non-Uint8Array elements in secretKeys throw TypeError.
  for (const badRing of [["not-bytes"], [hybrid.secretKey, 42], [null]]) {
    assert.throws(
      () =>
        qa.Envelope.openWithKeyring(badRing, envHybrid, {
          aad: "aad",
          policy: SecurityPolicy.HYBRID_REQUIRED,
        }),
      TypeError,
    );
  }

  // Header kemCtLen !== kemSpec.ctLen returns -2 (while Envelope.inspect still parses the header).
  const badCtLenEnv = envHybrid.slice();
  const wrongCtLen = 1119; // X-Wing expects 1120; 10 + 1119 + 16 <= envHybrid.length
  badCtLenEnv[8] = (wrongCtLen >>> 8) & 0xff;
  badCtLenEnv[9] = wrongCtLen & 0xff;
  assert.equal(qa.Envelope.inspect(badCtLenEnv).kemCtLen, wrongCtLen);
  assert.throws(
    () =>
      qa.Envelope.openWithKeyring([hybrid.secretKey], badCtLenEnv, {
        aad: "aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -2,
  );

  // Non--14 error inside the candidate loop (corrupted ML-KEM-768 secret key -> -4) is not
  // swallowed and is rethrown immediately before reaching a later valid key.
  const mlKemValid = qa.Envelope.generateKeypair({
    algorithm: "ml-kem-768",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const mlKemOther = qa.Envelope.generateKeypair({
    algorithm: "ml-kem-768",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const envMlKem = qa.Envelope.seal(mlKemValid.publicKey, "candidate-rethrow", {
    aad: "aad",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  // Control: wrong valid key (-14) continues to mlKemValid and succeeds.
  assert.equal(
    new TextDecoder().decode(
      qa.Envelope.openWithKeyring([mlKemOther.secretKey, mlKemValid.secretKey], envMlKem, {
        aad: "aad",
        policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
      }),
    ),
    "candidate-rethrow",
  );
  // Corrupt the FIPS 203 H(ek) digest inside QASK payload so wire_algorithm() matches ML-KEM-768
  // and enters the candidate loop, where Envelope.open() fails with InvalidDecapsulationKey (-4).
  const corruptedMlKemSk = mlKemValid.secretKey.slice();
  corruptedMlKemSk[corruptedMlKemSk.length - 40] ^= 0xff;
  assert.throws(
    () =>
      qa.Envelope.openWithKeyring([corruptedMlKemSk, mlKemValid.secretKey], envMlKem, {
        aad: "aad",
        policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -4,
  );
});

test("WASM QAEN v2 sealV2/openAuto, indexed KemKeyring handle with close() zeroization, and HpkeBase", async () => {
  const { glue, memory } = await initWithMemory();
  const kp = glue.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const derivedPub = glue.Envelope.deriveKid(kp.publicKey, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const derivedSec = glue.Envelope.deriveKidFromSecret(kp.secretKey, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  assert.equal(derivedPub.length, 16);
  assert.deepEqual(derivedPub, derivedSec);

  const explicitKid = Uint8Array.from({ length: 16 }, (_, i) => 0x50 + i);
  for (const [kidMode, kid, expKid] of [
    ["omit", undefined, null],
    ["derived", undefined, derivedPub],
    ["explicit", explicitKid, explicitKid],
  ]) {
    const wire = glue.Envelope.sealV2(kp.publicKey, "wasm-qaen-v2-payload", {
      aad: "wasm-aad",
      aead: "aes-256-gcm",
      policy: SecurityPolicy.HYBRID_REQUIRED,
      kidMode,
      kid,
    });
    const detail = glue.Envelope.inspectDetailed(wire);
    assert.equal(detail.version, 2);
    assert.equal(detail.kem, "X-Wing");
    assert.equal(detail.aead, "AES-256-GCM");
    assert.equal(detail.kemCtLen, 1120);
    assert.equal(detail.flags, expKid ? 1 : 0);
    assert.deepEqual(detail.kid, expKid);

    const opened = glue.Envelope.openAuto(kp.secretKey, wire, {
      aad: "wasm-aad",
      policy: SecurityPolicy.HYBRID_REQUIRED,
      allowV1: false,
      requireKid: expKid !== null,
    });
    assert.equal(new TextDecoder().decode(opened), "wasm-qaen-v2-payload");
  }

  // Options enforcement: v1 rejected when allowV1=false, omit rejected when requireKid=true.
  const v1Env = glue.Envelope.seal(kp.publicKey, "legacy", {
    aad: "wasm-aad",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  assert.throws(
    () =>
      glue.Envelope.openAuto(kp.secretKey, v1Env, {
        aad: "wasm-aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
        allowV1: false,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -11,
  );

  // Indexed WASM KemKeyring handle: O(1) lookup beyond 64-key linear limit + close() zeroization.
  const ring = glue.Envelope.createKeyring();
  try {
    for (let i = 0; i < 66; i += 1) {
      const decoy = glue.Envelope.generateKeypair({
        algorithm: "ml-kem-512",
        policy: SecurityPolicy.PERMISSIVE,
      });
      ring.addKey(decoy.secretKey, {
        policy: SecurityPolicy.PERMISSIVE,
        kidMode: "derived",
      });
    }
    const target = glue.Envelope.generateKeypair({
      algorithm: "ml-kem-512",
      policy: SecurityPolicy.PERMISSIVE,
    });
    const added = ring.addKey(target.secretKey, {
      policy: SecurityPolicy.PERMISSIVE,
      kidMode: "derived",
    });
    assert.equal(added.skipped, false);
    assert.equal(added.algorithm, "ML-KEM-512");
    assert.equal(added.kid.length, 16);
    assert.equal(ring.size, 67);

    // Duplicate (kem, kid) rejected with -4 without mutating size.
    assert.throws(
      () =>
        ring.addKey(target.secretKey, {
          policy: SecurityPolicy.PERMISSIVE,
          kidMode: "explicit",
          kid: added.kid,
        }),
      (err) => err instanceof QuantAegisWasmError && err.code === -4,
    );
    assert.equal(ring.size, 67);

    const indexedEnv = glue.Envelope.sealV2(target.publicKey, "wasm-o1-indexed", {
      aad: "ctx",
      policy: SecurityPolicy.PERMISSIVE,
      kidMode: "derived",
    });
    const res = ring.openWithMetadata(indexedEnv, {
      aad: "ctx",
      policy: SecurityPolicy.PERMISSIVE,
      allowV1: false,
      requireKid: true,
    });
    assert.equal(new TextDecoder().decode(res.plaintext), "wasm-o1-indexed");
    assert.equal(res.version, 2);
    assert.equal(res.kem, "ML-KEM-512");
    assert.equal(res.keyIndex, 66);
    assert.equal(res.attempts, 1);
    assert.equal(res.hasKid, true);

    // Unknown kid never falls back to linear scan (-14).
    const unknownKidEnv = glue.Envelope.sealV2(target.publicKey, "no-fallback", {
      aad: "ctx",
      policy: SecurityPolicy.PERMISSIVE,
      kidMode: "explicit",
      kid: Uint8Array.from({ length: 16 }, () => 0xee),
    });
    assert.throws(
      () =>
        ring.open(unknownKidEnv, {
          aad: "ctx",
          policy: SecurityPolicy.PERMISSIVE,
        }),
      (err) => err instanceof QuantAegisWasmError && err.code === -14,
    );

    const rawTargetDk = glue.AgileKem.secretToRaw(target.secretKey, {
      policy: SecurityPolicy.PERMISSIVE,
    });
    // Also insert 12 X-Wing keys (crossing Vec capacity growths 4 -> 8 -> 16) and verify
    // EVERY registered X-Wing seed (including index 0 before reallocation) leaves 0 residue on close().
    const xwingSeeds = [];
    for (let i = 0; i < 12; i += 1) {
      const xwPair = glue.Envelope.generateKeypair({
        algorithm: "x-wing",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      });
      xwingSeeds.push(
        glue.AgileKem.secretToRaw(xwPair.secretKey, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      );
      ring.addKey(xwPair.secretKey, {
        policy: SecurityPolicy.HYBRID_REQUIRED,
        kidMode: "derived",
      });
    }
    // ignoreUnknownAlgorithms=true skips unknown QASK frames consistently across all kidModes.
    const unknownQask = Uint8Array.from([
      0x51, 0x41, 0x53, 0x4b, 0x01, 0xfe, 0xfe, 0xaa, 0xbb, 0xcc, 0xdd,
    ]);
    for (const [kidMode, kid] of [
      ["omit", undefined],
      ["derived", undefined],
      ["explicit", explicitKid],
    ]) {
      const skipped = ring.addKey(unknownQask, {
        policy: SecurityPolicy.PERMISSIVE,
        kidMode,
        kid,
        ignoreUnknownAlgorithms: true,
      });
      assert.equal(skipped.skipped, true);
      assert.equal(skipped.algorithm, null);
      assert.equal(skipped.kid, null);
    }

    // Oversized plaintext / AAD / envelope (including 20 MiB > default 16 MiB) fail BEFORE allocating WASM linear memory.
    const memPagesBefore = memory.buffer.byteLength;
    const huge20M = new Uint8Array(20 * 1024 * 1024);
    assert.throws(
      () => glue.Envelope.sealV2(kp.publicKey, huge20M, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    const huge20MEnv = new Uint8Array(11 + 1120 + 32 + 16 + 20 * 1024 * 1024);
    huge20MEnv.set([0x51, 0x41, 0x45, 0x4e, 0x02, 0x00, 0x02, 0x01, 0x01, 0x04, 0x60], 0);
    assert.throws(
      () => glue.Envelope.openAuto(kp.secretKey, huge20MEnv, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    assert.throws(
      () => ring.open(huge20MEnv, { policy: SecurityPolicy.HYBRID_REQUIRED }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    const hugePt = new Uint8Array(64);
    assert.throws(
      () =>
        glue.Envelope.sealV2(kp.publicKey, hugePt, {
          policy: SecurityPolicy.HYBRID_REQUIRED,
          maxPlaintextLen: 32,
        }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    assert.throws(
      () =>
        glue.Envelope.sealV2(kp.publicKey, "ok", {
          aad: hugePt,
          policy: SecurityPolicy.HYBRID_REQUIRED,
          maxAadLen: 16,
        }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    const bigEnv = glue.Envelope.sealV2(kp.publicKey, hugePt, {
      policy: SecurityPolicy.HYBRID_REQUIRED,
      kidMode: "derived",
    });
    assert.throws(
      () =>
        glue.Envelope.openAuto(kp.secretKey, bigEnv, {
          policy: SecurityPolicy.HYBRID_REQUIRED,
          maxPlaintextLen: 32,
        }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    assert.throws(
      () =>
        ring.open(bigEnv, {
          policy: SecurityPolicy.HYBRID_REQUIRED,
          maxPlaintextLen: 32,
        }),
      (err) => err instanceof QuantAegisWasmError && err.code === -2,
    );
    assert.equal(memory.buffer.byteLength, memPagesBefore);

    ring.close();
    assert.throws(() => ring.size, (err) => err instanceof QuantAegisWasmError && err.code === -1);
    assert.equal(
      countSliceInLinearMemory(memory, rawTargetDk.subarray(0, 32)),
      0,
      "KemKeyring.close() must zeroize registered ML-KEM secret keys in WASM linear memory",
    );
    for (let i = 0; i < xwingSeeds.length; i += 1) {
      assert.equal(
        countSliceInLinearMemory(memory, xwingSeeds[i]),
        0,
        `KemKeyring.close() must zeroize X-Wing seed #${i} across Vec capacity reallocations`,
      );
    }
  } finally {
    ring.close();
  }

  // Experimental HpkeBase: ML-KEM-768 (raw keys) and MLKEM768-X25519 (QAPK/QASK wire keys + concat).
  const raw768 = glue.MlKem768.keygen();
  const { enc, ctTag } = glue.HpkeBase.seal(raw768.ek, "wasm-hpke-768", {
    suite: glue.HpkeBase.SUITE_ML_KEM_768,
    info: "info-768",
    aad: "aad-768",
  });
  assert.equal(enc.length, 1088);
  const pt768 = glue.HpkeBase.open(raw768.dk, enc, ctTag, {
    suite: glue.HpkeBase.SUITE_ML_KEM_768,
    info: "info-768",
    aad: "aad-768",
  });
  assert.equal(new TextDecoder().decode(pt768), "wasm-hpke-768");
  assert.throws(
    () =>
      glue.HpkeBase.seal(raw768.ek, "blocked", {
        suite: glue.HpkeBase.SUITE_ML_KEM_768,
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -11,
  );

  const combinedXw = glue.HpkeBase.sealConcat(kp.publicKey, "wasm-hpke-xwing", {
    suite: glue.HpkeBase.SUITE_MLKEM768_X25519,
    info: "info-xw",
    aad: "aad-xw",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  assert.equal(combinedXw.length, 1120 + "wasm-hpke-xwing".length + 16);
  const ptXw = glue.HpkeBase.openConcat(kp.secretKey, combinedXw, {
    suite: glue.HpkeBase.SUITE_MLKEM768_X25519,
    info: "info-xw",
    aad: "aad-xw",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  assert.equal(new TextDecoder().decode(ptXw), "wasm-hpke-xwing");
  assert.throws(
    () =>
      glue.HpkeBase.openConcat(kp.secretKey, combinedXw, {
        suite: glue.HpkeBase.SUITE_MLKEM768_X25519,
        info: "wrong-info",
        aad: "aad-xw",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -14,
  );
});

test("QAEN v2 streaming handles, TransformStream, keyring, and adversarial rejections", async () => {
  const { glue } = await initWithMemory();
  assert.equal(glue.Envelope.STREAM_CHUNK_LEN, 1024 * 1024);
  assert.equal(glue.Envelope.DEFAULT_MAX_STREAM_PLAINTEXT_LEN, 4 * 1024 * 1024 * 1024);

  const kp = glue.Envelope.generateKeypair({
    algorithm: "x-wing",
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });
  const aad = "wasm-stream-aad";
  const derivedKid = glue.Envelope.deriveKid(kp.publicKey, {
    policy: SecurityPolicy.HYBRID_REQUIRED,
  });

  // 1. Exact 1 MiB and > 1 MiB handle roundtrip (also empty 0 B).
  for (const [len, expectedRecords] of [
    [0, 1],
    [1024 * 1024, 2],
    [1024 * 1024 + 55, 2],
  ]) {
    const payload = new Uint8Array(len);
    for (let i = 0; i < len; i += 1) payload[i] = (i * 29 + 5) & 0xff;
    const sealer = glue.Envelope.createStreamSealer(kp.publicKey, {
      aad,
      aead: "aes-256-gcm",
      policy: SecurityPolicy.HYBRID_REQUIRED,
      kidMode: "derived",
    });
    const prefix = sealer.prefix;
    assert.equal(glue.Envelope.streamPrefixLen(prefix.subarray(0, 4)), null);
    assert.equal(glue.Envelope.streamPrefixLen(prefix.subarray(0, 11)), prefix.length);
    const hdr = glue.Envelope.inspectStreamHeader(prefix);
    assert.equal(hdr.version, 2);
    assert.equal(hdr.kem, "X-Wing");
    assert.equal(hdr.aead, "AES-256-GCM");
    assert.equal(hdr.flags, 0x03);
    assert.deepEqual(hdr.kid, derivedKid);

    // One-shot inspect MUST reject streaming header.
    assert.throws(
      () => glue.Envelope.inspectDetailed(prefix),
      (err) => err instanceof QuantAegisWasmError && err.code === -13,
    );

    const p1 = sealer.push(payload.subarray(0, Math.floor(len / 2)));
    const p2 = sealer.push(payload.subarray(Math.floor(len / 2)));
    const p3 = sealer.finish();
    const body = new Uint8Array(p1.length + p2.length + p3.length);
    body.set(p1, 0);
    body.set(p2, p1.length);
    body.set(p3, p1.length + p2.length);

    // Closed/finished sealer rejects reuse.
    assert.throws(
      () => sealer.push(new Uint8Array(1)),
      (err) => err instanceof QuantAegisWasmError && err.code === -1,
    );

    const opener = glue.Envelope.createStreamOpener(kp.secretKey, prefix, {
      aad,
      policy: SecurityPolicy.HYBRID_REQUIRED,
      requireKid: true,
    });
    const outChunks = [];
    for (let off = 0; off < body.length; off += 131071) {
      const dec = opener.push(body.subarray(off, Math.min(off + 131071, body.length)));
      if (dec.length > 0) outChunks.push(dec);
    }
    const meta = opener.finish();
    let total = 0;
    for (const c of outChunks) total += c.length;
    const recovered = new Uint8Array(total);
    let pos = 0;
    for (const c of outChunks) {
      recovered.set(c, pos);
      pos += c.length;
    }
    assert.deepEqual(recovered, payload);
    assert.equal(meta.version, 2);
    assert.equal(meta.kem, "X-Wing");
    assert.equal(meta.aead, "AES-256-GCM");
    assert.equal(meta.keyIndex, 0);
    assert.equal(meta.attempts, 1);
    assert.equal(meta.hasKid, true);
    assert.equal(meta.totalPlaintextLen, len);
    assert.equal(meta.recordCount, expectedRecords);
  }

  // 2. Web Streams TransformStream + KemKeyring handle roundtrip.
  const ring = glue.Envelope.createKeyring();
  try {
    const explicitKid = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
    ring.addKey(kp.secretKey, {
      policy: SecurityPolicy.HYBRID_REQUIRED,
      kidMode: "explicit",
      kid: explicitKid,
    });

    const bigMsg = new Uint8Array(1024 * 1024 + 123);
    for (let i = 0; i < bigMsg.length; i += 1) bigMsg[i] = (i * 7 + 11) & 0xff;

    const src = new ReadableStream({
      start(controller) {
        for (let off = 0; off < bigMsg.length; off += 250000) {
          controller.enqueue(bigMsg.subarray(off, Math.min(off + 250000, bigMsg.length)));
        }
        controller.close();
      },
    });
    const encryptedStream = src.pipeThrough(
      glue.Envelope.createSealTransformStream(kp.publicKey, {
        aad: "ts-aad",
        aead: "chacha20-poly1305",
        policy: SecurityPolicy.HYBRID_REQUIRED,
        kidMode: "explicit",
        kid: explicitKid,
      }),
    );
    const encParts = [];
    for await (const c of encryptedStream) encParts.push(c);
    let encLen = 0;
    for (const c of encParts) encLen += c.length;
    const rawWire = new Uint8Array(encLen);
    let encPos = 0;
    for (const c of encParts) {
      rawWire.set(c, encPos);
      encPos += c.length;
    }

    // Feed through createOpenTransformStream with awkward prefix splits (3 B + 8 B + rest).
    const encReadable = new ReadableStream({
      start(controller) {
        controller.enqueue(rawWire.subarray(0, 3));
        controller.enqueue(rawWire.subarray(3, 11));
        controller.enqueue(rawWire.subarray(11, 400));
        controller.enqueue(rawWire.subarray(400));
        controller.close();
      },
    });
    const decStream = encReadable.pipeThrough(
      glue.Envelope.createOpenTransformStream(ring, {
        aad: "ts-aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
        requireKid: true,
      }),
    );
    const decParts = [];
    for await (const c of decStream) decParts.push(c);
    let decLen = 0;
    for (const c of decParts) decLen += c.length;
    const decMsg = new Uint8Array(decLen);
    let decPos = 0;
    for (const c of decParts) {
      decMsg.set(c, decPos);
      decPos += c.length;
    }
    assert.deepEqual(decMsg, bigMsg);

    // 3. Truncated stream MUST reject in createOpenTransformStream flush().
    const truncReadable = new ReadableStream({
      start(controller) {
        controller.enqueue(rawWire.subarray(0, rawWire.length - 50));
        controller.close();
      },
    });
    const truncDec = truncReadable.pipeThrough(
      glue.Envelope.createOpenTransformStream(ring, {
        aad: "ts-aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    );
    await assert.rejects(
      async () => {
        for await (const _ of truncDec) {
          // consume until flush throws
        }
      },
      (err) => err instanceof QuantAegisWasmError && err.code === -5,
    );

    // 4. Trailing garbage byte MUST reject.
    const trailWire = new Uint8Array(rawWire.length + 1);
    trailWire.set(rawWire, 0);
    trailWire[rawWire.length] = 0x42;
    const trailReadable = new ReadableStream({
      start(controller) {
        controller.enqueue(trailWire);
        controller.close();
      },
    });
    const trailDec = trailReadable.pipeThrough(
      glue.Envelope.createOpenTransformStream(kp.secretKey, {
        aad: "ts-aad",
        policy: SecurityPolicy.HYBRID_REQUIRED,
      }),
    );
    await assert.rejects(
      async () => {
        for await (const _ of trailDec) {
          // consume until trailing check throws
        }
      },
      (err) => err instanceof QuantAegisWasmError && err.code === -5,
    );
  } finally {
    ring.close();
  }
});

test("WASM CMS AuthEnvelopedData (RFC 9629 / RFC 9936): official Appendix C vector + multi-recipient", async () => {
  const { glue } = await initWithMemory();

  // Official RFC 9936 Appendix C CMS PEM & Bob ML-KEM-512 PKCS#8 DER.
  const appendixCCmsPem = [
    "-----BEGIN CMS-----",
    "MIID4gYLKoZIhvcNAQkQARegggPRMIIDzQIBADGCA3ikggN0BgsqhkiG9w0BCRAN",
    "AzCCA2MCAQCAFFmXiMN67UAO5AXRsqM2arF9gkpRMAsGCWCGSAFlAwQEAQSCAwA+",
    "pA/GygkOLIr3bicnqzjgZS2VFZhv4YaCf+hOWW5CG4X9RZzHiZc3LJ3jHRkbOcHV",
    "o+tt21aq3t52XMOQ/bvC+IyxdWgdQgG4HM38sk/vE68vWhq8+NivOE8CoBCm6Rnx",
    "mHpemxwOLT8H9YqfpTnOhswUmRChaSwMpM4Ozk7u0uZpnLl2MyRS3koutcph97CB",
    "Mww0eY73EqJOWcM86h8fnm1PvzdDo4RnQwARM29i2HB5K4Zr780dGzZb7RlSZz06",
    "Wwwgs4a079HPY/03a9R8zEasTdjsZrBHxMlaz/HP0CikGbAC/aG2F8umHS6Rz+j/",
    "+8uP/U1fatixWMIZ423FFAXcDAsjSXmsZY5yvd8bZ3O5ayrj5NB76GBIBAwBZ0Nv",
    "qDnnUpsAzJq1Wi8l22PMn1V1lOaRwR5VPUo+vHYPXxnl/hRIOLTH0VkdqbXUZ0lP",
    "2crFLMVQQGA5nb23IpjrmkwBewB4b9x9nXqletu4thw03h4oiyq3KBcdzhQ80WlT",
    "+YTBrtVZ5WuqDOZY0yzOQvRAdQTNelea0O+bdxNeqjm2+To6LlmXgH8GNhyD9OZ/",
    "jj+c9oMWARUU9dhaGBzq1xTNSUDk66wB1mUo2jL4nOoEKOjrytz4qhiMn2LoWxlX",
    "ZVt/4rjXlzt6cia2bZO/eyMvPc9lPIS07PGpkg2xlJrXULVGpVUqIOVJCXGbjAwH",
    "BW/LfldK0qMuyVAB3ehEgb530DntW/dCYuzzmB8bANM2apwuBhxH4kGgYcYklWDS",
    "uERqSAw4woupidn2itxLuvKiC0fkkjEoxyNC1Zf9olneC4PCBW1rd+eZsxkySqUL",
    "HWWcKlYCm3RTxfO6UkPZ+nSdkXxA2dEB5FO8ixDkKnwIkyPAJveD4QC5+m5wFEJN",
    "pvo3kryVfughnQFrdz8o/tzJYqSFq6/+wCMoGXHimqaJg57P0mGekih80jDbJqJQ",
    "fMUA6xx6UpO1/pF64pvxrTUBJPijEWNSFLQR259n07hb1xUBhTfqRbQfQbTGYFEw",
    "DQYLKoZIhvcNAQkQAxwCARAwCwYJYIZIAWUDBAEFBBjAUOQ5L5wU3QrCIgID8xfX",
    "AflPndknePUwOgYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBBjARBAxcpXRouBvwO42n",
    "GGwCARCADZTIaJqZ0sOOGS+muggEEFzxeGxXx0ArVPyTwwpKRTM=",
    "-----END CMS-----",
  ].join("\n");
  const bobPkcs8Der = Uint8Array.from(
    Buffer.from(
      "MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
      "base64",
    ),
  );
  const bobSki = Uint8Array.from(Buffer.from("599788C37AED400EE405D1B2A3366AB17D824A51", "hex"));

  const rfcOut = glue.Cms.decryptPem(bobPkcs8Der, appendixCCmsPem, {
    expectedSki: bobSki,
    policy: SecurityPolicy.PERMISSIVE,
  });
  assert.equal(new TextDecoder().decode(rfcOut.plaintext), "Hello, world!");
  assert.equal(rfcOut.contentAead, "AES-128-GCM");
  assert.equal(rfcOut.kem, "ML-KEM-512");
  assert.equal(rfcOut.wrap, "AES-128-KW");
  assert.equal(rfcOut.recipientIndex, 0);
  assert.equal(rfcOut.hasUkm, false);
  assert.equal(rfcOut.hasAuthAttrs, false);

  // Multi-recipient ML-KEM-768 + ML-KEM-1024 roundtrip (PEM + DER + UKM).
  const kp768 = glue.Envelope.generateKeypair({
    algorithm: "ml-kem-768",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const kp1024 = glue.Envelope.generateKeypair({
    algorithm: "ml-kem-1024",
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  const ski768 = Uint8Array.from({ length: 20 }, (_, i) => 0x10 + i);
  const ski1024 = Uint8Array.from({ length: 20 }, (_, i) => 0x80 + i);
  const cmsPem = glue.Cms.encryptPem(
    [
      { publicKey: kp768.publicKey, ski: ski768, ukm: "wasm-ukm-768" },
      { publicKey: kp1024.publicKey, ski: ski1024 },
    ],
    "Multi-recipient WASM CMS AuthEnvelopedData",
    { contentAead: "aes-256-gcm", policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS },
  );
  assert.ok(cmsPem.startsWith("-----BEGIN CMS-----\n"));

  const d1 = glue.Cms.decryptPem(kp768.secretKey, cmsPem, {
    expectedSki: ski768,
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  assert.equal(new TextDecoder().decode(d1.plaintext), "Multi-recipient WASM CMS AuthEnvelopedData");
  assert.equal(d1.kem, "ML-KEM-768");
  assert.equal(d1.wrap, "AES-256-KW");
  assert.equal(d1.hasUkm, true);

  const d2 = glue.Cms.decrypt(kp1024.secretKey, glue.Cms.decodePem(cmsPem), {
    expectedSki: ski1024,
    policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
  });
  assert.equal(new TextDecoder().decode(d2.plaintext), "Multi-recipient WASM CMS AuthEnvelopedData");
  assert.equal(d2.kem, "ML-KEM-1024");
  assert.equal(d2.hasUkm, false);

  // Wrong SKI rejected with -14; AES-128-GCM under CRYPTREC rejected with -11.
  assert.throws(
    () =>
      glue.Cms.decryptPem(kp768.secretKey, cmsPem, {
        expectedSki: new Uint8Array(20),
        policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -14,
  );
  assert.throws(
    () =>
      glue.Cms.encrypt([{ publicKey: kp768.publicKey, ski: ski768 }], "blocked", {
        contentAead: "aes-128-gcm",
        policy: SecurityPolicy.CRYPTREC_CATEGORY3_PLUS,
      }),
    (err) => err instanceof QuantAegisWasmError && err.code === -11,
  );
});
