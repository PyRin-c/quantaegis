import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { QuantAegisWasmError, initQuantAegisWasm } from "../quantaegis.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WASM_PATH = resolve(
  __dirname,
  "../../target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm",
);

const toHex = (bytes) => Buffer.from(bytes).toString("hex");

const qa = await initQuantAegisWasm(await readFile(WASM_PATH));

test("WASM ABI metadata and FIPS 202 SHA3-256 / SHAKE256", () => {
  assert.equal(qa.abiVersion, 1);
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
  const { ek, dk } = qa.XWing.keygen();
  const { ct, sharedSecret } = qa.XWing.encaps(ek);
  assert.deepEqual(qa.XWing.decaps(dk, ct), sharedSecret);

  const skSeed = new Uint8Array(32).fill(0x7f);
  const eseed = new Uint8Array(64).fill(0x3e);
  const katKeys = qa.XWing.keygenDerand(skSeed);
  const katEnc = qa.XWing.encapsDerand(katKeys.ek, eseed);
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
    assert.throws(() => dsa.verify(pk, msg, badSig, ctx), QuantAegisWasmError);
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

  // Tamper Ed25519 half -> must fail
  const badEd = sig.slice();
  badEd[badEd.length - 1] ^= 0x01;
  assert.throws(() => qa.MlDsa65Ed25519.verify(pk, msg, badEd, ctx), QuantAegisWasmError);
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
      QuantAegisWasmError,
    );
  }
});

test("WASM edge cases: empty message, oversized context rejection, and zero-length SHAKE", () => {
  assert.equal(qa.shake256("", 0).length, 0);
  const { pk, sk } = qa.MlDsa65.keygen();
  const sig = qa.MlDsa65.sign(sk, "", "");
  qa.MlDsa65.verify(pk, "", sig, "");
  assert.throws(
    () => qa.MlDsa65.sign(sk, "msg", new Uint8Array(256)),
    (err) => err instanceof QuantAegisWasmError && err.code === -2,
  );
});
