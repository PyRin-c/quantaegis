/**
 * Node.js 20+ native @quantaegis/wasm <-> FastAPI E2E interoperability.
 *
 * Dual-mode asset loading:
 *   - Default: uses `node_modules/@quantaegis/wasm/` (published npm 0.2.0).
 *   - `QUANTAEGIS_DEMO_LOCAL=1`: uses checked-out `wasm/quantaegis.mjs` +
 *     `target/wasm32-unknown-unknown/release/quantaegis_wasm.wasm` (or `QUANTAEGIS_WASM_PATH`).
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  CTX_KEYBUNDLE,
  CTX_RECEIPT,
  CTX_SUBMIT,
  b64uDecodeStrict,
  b64uEncode,
  buildCallerAad,
  bytesToHex,
  deriveMlKem768SpkiPem,
  encodeKeybundleFrame,
  encodeReceiptFrame,
  encodeSubmitFrame,
  hexToBytes,
} from "../static/framing.mjs";
import { openQaenV1, requireNativeEnvelope, sealQaenV1 } from "../static/qaen.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEMO_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(DEMO_DIR, "..", "..");
const LOCAL_MODE = process.env.QUANTAEGIS_DEMO_LOCAL === "1";
const NPM_PACKAGE = path.join(DEMO_DIR, "node_modules", "@quantaegis", "wasm");
const MJS_PATH = path.join(LOCAL_MODE ? path.join(REPO_ROOT, "wasm") : NPM_PACKAGE, "quantaegis.mjs");
const WASM_PATH = LOCAL_MODE
  ? process.env.QUANTAEGIS_WASM_PATH ||
    path.join(REPO_ROOT, "target", "wasm32-unknown-unknown", "release", "quantaegis_wasm.wasm")
  : path.join(NPM_PACKAGE, "quantaegis_wasm.wasm");

async function loadWasmArtifacts() {
  const mod = await import(pathToFileURL(MJS_PATH).href);
  const wasmBytes = await readFile(WASM_PATH);
  const wasmModule = await WebAssembly.compile(wasmBytes);
  const qa = await mod.initQuantAegisWasm(wasmModule);
  return { qa, wasmModule, QuantAegisWasmError: mod.QuantAegisWasmError };
}

function resolvePythonExecutable() {
  if (process.env.DEMO_PYTHON) return process.env.DEMO_PYTHON;
  const winVenv = path.join(DEMO_DIR, ".venv", "Scripts", "python.exe");
  if (existsSync(winVenv)) return winVenv;
  const posixVenv = path.join(DEMO_DIR, ".venv", "bin", "python");
  if (existsSync(posixVenv)) return posixVenv;
  return process.platform === "win32" ? "python" : "python3";
}

async function getFreePort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function startFastApiServer({ allowPolicyToggle }) {
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const pythonExe = resolvePythonExecutable();

  const env = {
    ...process.env,
    DEMO_ALLOW_POLICY_TOGGLE: allowPolicyToggle ? "1" : "0",
    QUANTAEGIS_DEMO_LOCAL: LOCAL_MODE ? "1" : "0",
    PYTHONUNBUFFERED: "1",
  };

  const child = spawn(
    pythonExe,
    [
      "-m",
      "uvicorn",
      "app:app",
      "--app-dir",
      DEMO_DIR,
      "--host",
      "127.0.0.1",
      "--port",
      String(port),
      "--no-proxy-headers",
      "--log-level",
      "warning",
    ],
    { env, stdio: ["ignore", "pipe", "pipe"] },
  );

  let stderrBuf = "";
  let adminToken = null;
  child.stderr.on("data", (chunk) => {
    const text = chunk.toString("utf8");
    stderrBuf += text;
    const m = /QUANTAEGIS_DEMO_ADMIN_TOKEN=([A-Za-z0-9_-]+)/.exec(stderrBuf);
    if (m) adminToken = m[1];
  });
  const safeStderr = () =>
    stderrBuf.replace(/QUANTAEGIS_DEMO_ADMIN_TOKEN=[^\r\n]*/g, "QUANTAEGIS_DEMO_ADMIN_TOKEN=[redacted]");

  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`FastAPI exited early (${child.exitCode}): ${safeStderr()}`);
    }
    try {
      const resp = await fetch(`${baseUrl}/api/v1/bootstrap`);
      if (resp.ok && (!allowPolicyToggle || adminToken !== null)) {
        return {
          baseUrl,
          adminToken,
          async stop() {
            if (child.exitCode === null) {
              child.kill("SIGTERM");
              await new Promise((resolve) => {
                const timer = setTimeout(() => {
                  if (child.exitCode === null) child.kill("SIGKILL");
                  resolve();
                }, 3000);
                child.once("exit", () => {
                  clearTimeout(timer);
                  resolve();
                });
              });
            }
          },
        };
      }
    } catch {
      // Server still starting.
    }
    await new Promise((r) => setTimeout(r, 100));
  }

  child.kill("SIGKILL");
  throw new Error(`Timed out waiting for FastAPI on ${baseUrl}. stderr:\n${safeStderr()}`);
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

test("Base64url stays canonical for subarrays, tail bytes and chunk boundaries", () => {
  const storage = Uint8Array.from({ length: 32772 }, (_, i) => (i * 31 + 251) & 255);
  for (const n of [0, 1, 2, 3, 32767, 32768, 32769]) {
    const input = storage.subarray(1, 1 + n);
    const expected = Buffer.from(input).toString("base64url");
    assert.equal(b64uEncode(input), expected);
    assert.deepEqual(b64uDecodeStrict(expected, n), input);
  }
  for (const invalid of ["A", "AB", "AAB", "AA==", "+/8"]) {
    assert.throws(() => b64uDecodeStrict(invalid));
  }
});

test("Python and JS binary framing vectors match byte-for-byte (keybundle, submit, receipt, AAD, SPKI)", async () => {
  const { qa } = await loadWasmArtifacts();
  const vectors = JSON.parse(await readFile(path.join(__dirname, "framing_vectors.json"), "utf8"));

  assert.equal(CTX_KEYBUNDLE, vectors.contexts.keybundle);
  assert.equal(CTX_SUBMIT, vectors.contexts.submit);
  assert.equal(CTX_RECEIPT, vectors.contexts.receipt);

  const kbIn = vectors.keybundle.input;
  const kbFrame = encodeKeybundleFrame({
    service: kbIn.service,
    purpose: kbIn.purpose,
    bundleId: kbIn.bundle_id,
    issuedAt: kbIn.issued_at,
    expiresAt: kbIn.expires_at,
    rawEkXwing: b64uDecodeStrict(kbIn.raw_ek_xwing_b64u, 1216),
    rawEk768: b64uDecodeStrict(kbIn.raw_ek_768_b64u, 1184),
  });
  assert.equal(kbFrame.length, vectors.keybundle.expected_len);
  assert.equal(bytesToHex(qa.sha3_256(kbFrame)), vectors.keybundle.expected_sha3_256_hex);
  assert.deepEqual(kbFrame, b64uDecodeStrict(vectors.keybundle.expected_frame_b64u));

  const subIn = vectors.submit.input;
  const subFrame = encodeSubmitFrame({
    challengeId: subIn.challenge_id,
    submissionId: subIn.submission_id,
    envelopeSha3256: hexToBytes(subIn.envelope_sha3_256_hex, 32),
  });
  assert.equal(bytesToHex(subFrame), vectors.submit.expected_frame_hex);

  const rcptIn = vectors.receipt.input;
  const rcptFrame = encodeReceiptFrame({
    submissionId: rcptIn.submission_id,
    challengeId: rcptIn.challenge_id,
    kemName: rcptIn.kem_name,
    aeadName: rcptIn.aead_name,
    activePolicy: rcptIn.active_policy,
    policyEpoch: rcptIn.policy_epoch,
    envelopeSha3256: hexToBytes(rcptIn.envelope_sha3_256_hex, 32),
    receivedAt: rcptIn.received_at,
    clientSigned: rcptIn.client_signed,
  });
  assert.equal(bytesToHex(rcptFrame), vectors.receipt.expected_frame_hex);

  const aad = buildCallerAad({
    challengeId: vectors.caller_aad.input.challenge_id,
    submissionId: vectors.caller_aad.input.submission_id,
    kemName: vectors.caller_aad.input.kem_name,
  });
  assert.equal(textDecoder.decode(aad), vectors.caller_aad.expected_utf8);

  const rawEk768 = b64uDecodeStrict(vectors.spki_pem_768.raw_ek_768_b64u, 1184);
  assert.equal(deriveMlKem768SpkiPem(rawEk768), vectors.spki_pem_768.expected_pem);
});

test("The demo requires native Wasm Envelope and AgileKem", async () => {
  const { qa } = await loadWasmArtifacts();
  assert.equal(qa.abiVersion, 2);
  requireNativeEnvelope(qa);
  if (!LOCAL_MODE) {
    const pkg = JSON.parse(await readFile(path.join(NPM_PACKAGE, "package.json"), "utf8"));
    assert.equal(pkg.version, "0.2.0");
  }

  for (const incomplete of [{ ...qa, Envelope: undefined }, { ...qa, AgileKem: undefined }]) {
    const missingApis = /requires native Wasm Envelope and AgileKem/;
    assert.throws(() => requireNativeEnvelope(incomplete), missingApis);
    assert.throws(() => sealQaenV1(incomplete), missingApis);
    assert.throws(() => openQaenV1(incomplete), missingApis);
  }
});

test("Native Wasm opens the archived QAEN v1 fixture and rejects altered AAD or tag", async () => {
  const { qa, QuantAegisWasmError } = await loadWasmArtifacts();
  const fixtureDir = path.join(REPO_ROOT, "crates", "quantaegis-sdk", "tests", "fixtures", "envelope_v1");
  const fixtureEnv = new Uint8Array(await readFile(path.join(fixtureDir, "corpus", "aes-256-gcm.bin")));
  const recipientDk = new Uint8Array(await readFile(path.join(fixtureDir, "recipient.bin")));

  assert.equal(fixtureEnv.length, 1166);
  const aad = textEncoder.encode("quantaegis-fuzz-aad");
  const badTag = fixtureEnv.slice();
  badTag[badTag.length - 1] ^= 1;
  const authenticationFailed = (err) => err instanceof QuantAegisWasmError && err.code === -14;
  let recoveredPt;
  try {
    recoveredPt = openQaenV1(qa, "X-Wing", recipientDk, fixtureEnv, aad);
    assert.equal(textDecoder.decode(recoveredPt), "archived envelope v1");
    assert.throws(
      () => openQaenV1(qa, "X-Wing", recipientDk, fixtureEnv, textEncoder.encode("wrong-aad")),
      authenticationFailed,
    );
    assert.throws(() => openQaenV1(qa, "X-Wing", recipientDk, badTag, aad), authenticationFailed);
  } finally {
    recoveredPt?.fill(0);
    recipientDk.fill(0);
  }
});

test("Default FastAPI server enforces CSP, application/wasm MIME, whitelist static, and default-disabled admin toggle (403)", async () => {
  const server = await startFastApiServer({ allowPolicyToggle: false });
  try {
    const indexResp = await fetch(`${server.baseUrl}/`);
    assert.equal(indexResp.status, 200);
    assert.equal(
      indexResp.headers.get("content-security-policy"),
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    );
    assert.equal(indexResp.headers.get("x-content-type-options"), "nosniff");
    assert.equal(indexResp.headers.get("referrer-policy"), "no-referrer");
    assert.equal(indexResp.headers.get("cache-control"), "no-store");
    assert.equal(indexResp.headers.get("access-control-allow-origin"), null);

    const wasmResp = await fetch(`${server.baseUrl}/vendor/quantaegis/quantaegis_wasm.wasm`);
    assert.equal(wasmResp.status, 200);
    assert.ok(wasmResp.headers.get("content-type")?.startsWith("application/wasm"));
    assert.deepEqual(Buffer.from(await wasmResp.arrayBuffer()), await readFile(WASM_PATH));
    const mjsResp = await fetch(`${server.baseUrl}/vendor/quantaegis/quantaegis.mjs`);
    assert.equal(mjsResp.status, 200);
    assert.deepEqual(Buffer.from(await mjsResp.arrayBuffer()), await readFile(MJS_PATH));

    const forbiddenStatic = await fetch(`${server.baseUrl}/vendor/quantaegis/package.json`);
    assert.equal(forbiddenStatic.status, 404);

    const adminResp = await fetch(`${server.baseUrl}/api/v1/admin/policy`, {
      method: "POST",
      headers: {
        Origin: server.baseUrl,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ policy: "hybrid_required" }),
    });
    assert.equal(adminResp.status, 403);
  } finally {
    await server.stop();
  }
});

test("Full E2E: Wasm <-> FastAPI (both KEMs, wrong AAD, cutover with fresh challenge, concurrent replay, receipt AND-gate, admin guards)", async () => {
  const { qa, QuantAegisWasmError } = await loadWasmArtifacts();
  const envelopeQa = { Envelope: qa.Envelope, AgileKem: qa.AgileKem };
  const server = await startFastApiServer({ allowPolicyToggle: true });

  const clientKp = qa.MlDsa65Ed25519.keygen();
  try {
    assert.ok(server.adminToken && server.adminToken.length >= 32, "expected startup admin token");

    const sameOriginHeaders = {
      Origin: server.baseUrl,
      "Content-Type": "application/json",
      "Sec-Fetch-Site": "same-origin",
    };

    // 1. Bootstrap & verify key bundle + RFC 9935 SPKI equivalence
    const bootResp = await fetch(`${server.baseUrl}/api/v1/bootstrap`);
    assert.equal(bootResp.status, 200);
    const boot = await bootResp.json();
    if (!LOCAL_MODE) assert.equal(boot.quantaegis_version, "0.2.0");
    assert.equal(boot.policy_toggle_enabled, true);
    assert.equal(boot.active_policy, "cryptrec_category3_plus");
    assert.equal(boot.policy_epoch, 1);

    const rawEkXwing = b64uDecodeStrict(boot.kems[0].ek_b64u, 1216);
    const rawEk768 = b64uDecodeStrict(boot.kems[1].ek_b64u, 1184);
    const serverSigPk = b64uDecodeStrict(boot.server_sig_pk_b64u, qa.MlDsa65Ed25519.PK_LEN);
    const bundleSig = b64uDecodeStrict(boot.bundle_sig_b64u, qa.MlDsa65Ed25519.SIG_LEN);

    const kbFrame = encodeKeybundleFrame({
      service: boot.service,
      purpose: boot.purpose,
      bundleId: boot.bundle_id,
      issuedAt: boot.issued_at,
      expiresAt: boot.expires_at,
      rawEkXwing,
      rawEk768,
    });
    qa.MlDsa65Ed25519.verify(serverSigPk, kbFrame, bundleSig, CTX_KEYBUNDLE);
    assert.equal(boot.kems[1].spki_pem, deriveMlKem768SpkiPem(rawEk768));

    async function getChallenge(requireClientSignature = true) {
      const resp = await fetch(`${server.baseUrl}/api/v1/challenge`, {
        method: "POST",
        headers: sameOriginHeaders,
        body: JSON.stringify({ require_client_signature: requireClientSignature }),
      });
      assert.equal(resp.status, 200);
      return await resp.json();
    }

    async function buildSignedSubmission({ kemName, plaintext, corruptAad = false }) {
      const ch = await getChallenge(true);
      const submissionId = globalThis.crypto.randomUUID().toLowerCase();
      const ek = kemName === "X-Wing" ? rawEkXwing : rawEk768;
      const aad = corruptAad
        ? textEncoder.encode(`quantaegis-demo-v1|ch=${ch.challenge_id}|sub=wrong-aad|kem=${kemName}`)
        : buildCallerAad({ challengeId: ch.challenge_id, submissionId, kemName });
      const ptBytes = textEncoder.encode(plaintext);
      let sealed;
      try {
        sealed = sealQaenV1(envelopeQa, kemName, ek, ptBytes, aad);
      } finally {
        ptBytes.fill(0);
      }
      const envSha3 = qa.sha3_256(sealed.envelope);
      const submitFrame = encodeSubmitFrame({
        challengeId: ch.challenge_id,
        submissionId,
        envelopeSha3256: envSha3,
      });
      const clientSig = qa.MlDsa65Ed25519.sign(clientKp.sk, submitFrame, CTX_SUBMIT);
      const payload = {
        challenge_id: ch.challenge_id,
        submission_id: submissionId,
        envelope_b64u: b64uEncode(sealed.envelope),
        client_vk_b64u: b64uEncode(clientKp.pk),
        client_sig_b64u: b64uEncode(clientSig),
      };
      return { ch, submissionId, envSha3Hex: bytesToHex(envSha3), payload };
    }

    function verifyReceipt(rcpt, sent, expectedKem, expectedPolicy, expectedEpoch) {
      assert.equal(rcpt.submission_id, sent.submissionId);
      assert.equal(rcpt.challenge_id, sent.ch.challenge_id);
      assert.equal(rcpt.kem_name, expectedKem);
      assert.equal(rcpt.aead_name, "AES-256-GCM");
      assert.equal(rcpt.active_policy, expectedPolicy);
      assert.equal(rcpt.policy_epoch, expectedEpoch);
      assert.equal(rcpt.envelope_sha3_256_hex, sent.envSha3Hex);
      assert.equal(rcpt.client_signed, true);

      const frame = encodeReceiptFrame({
        submissionId: rcpt.submission_id,
        challengeId: rcpt.challenge_id,
        kemName: rcpt.kem_name,
        aeadName: rcpt.aead_name,
        activePolicy: rcpt.active_policy,
        policyEpoch: rcpt.policy_epoch,
        envelopeSha3256: hexToBytes(rcpt.envelope_sha3_256_hex, 32),
        receivedAt: rcpt.received_at,
        clientSigned: rcpt.client_signed,
      });
      const sig = b64uDecodeStrict(rcpt.receipt_sig_b64u, qa.MlDsa65Ed25519.SIG_LEN);
      qa.MlDsa65Ed25519.verify(serverSigPk, frame, sig, CTX_RECEIPT);
      return { frame, sig };
    }

    // 2. Both KEMs succeed under CRYPTREC_CATEGORY3_PLUS + verify receipts & AND-gate tampering
    const secretText = "E2E-CONFIDENTIAL-PAYLOAD-DO-NOT-ECHO";
    const secretHashHex = bytesToHex(qa.sha3_256(secretText));

    for (const kemName of ["X-Wing", "ML-KEM-768"]) {
      const sent = await buildSignedSubmission({ kemName, plaintext: secretText });
      const resp = await fetch(`${server.baseUrl}/api/v1/submissions`, {
        method: "POST",
        headers: sameOriginHeaders,
        body: JSON.stringify(sent.payload),
      });
      assert.equal(resp.status, 200);
      const rawText = await resp.text();
      assert.ok(!rawText.includes(secretText), "response must never contain plaintext");
      assert.ok(!rawText.includes(secretHashHex), "response must never contain plaintext hash");
      const rcpt = JSON.parse(rawText);
      const { frame, sig } = verifyReceipt(rcpt, sent, kemName, "cryptrec_category3_plus", 1);

      if (kemName === "X-Wing") {
        // Flip 1 bit in PQ half (sig[0]) and Ed25519 half (sig[3372])
        for (const idx of [0, 3372]) {
          const badSig = sig.slice();
          badSig[idx] ^= 0x01;
          assert.throws(
            () => qa.MlDsa65Ed25519.verify(serverSigPk, frame, badSig, CTX_RECEIPT),
            (err) => err instanceof QuantAegisWasmError && err.code === -9,
          );
        }
      }
    }

    // 3. Dedicated Wrong-AAD case (valid fresh challenge + valid client signature)
    const wrongAadDrop = await buildSignedSubmission({
      kemName: "X-Wing",
      plaintext: "wrong-aad-e2e",
      corruptAad: true,
    });
    const wrongAadResp = await fetch(`${server.baseUrl}/api/v1/submissions`, {
      method: "POST",
      headers: sameOriginHeaders,
      body: JSON.stringify(wrongAadDrop.payload),
    });
    assert.equal(wrongAadResp.status, 400);
    assert.equal((await wrongAadResp.json()).error, "decryption_failed");

    // Replaying the consumed wrong-AAD challenge must return 409
    const wrongAadReplay = await fetch(`${server.baseUrl}/api/v1/submissions`, {
      method: "POST",
      headers: sameOriginHeaders,
      body: JSON.stringify(wrongAadDrop.payload),
    });
    assert.equal(wrongAadReplay.status, 409);

    // 4. Concurrent replay -> strictly one 200 and three 409
    const replayDrop = await buildSignedSubmission({
      kemName: "X-Wing",
      plaintext: "concurrent-replay-e2e",
    });
    const concurrentStatuses = (
      await Promise.all(
        Array.from({ length: 4 }, () =>
          fetch(`${server.baseUrl}/api/v1/submissions`, {
            method: "POST",
            headers: sameOriginHeaders,
            body: JSON.stringify(replayDrop.payload),
          }).then((r) => r.status),
        ),
      )
    ).sort((a, b) => a - b);
    assert.deepEqual(concurrentStatuses, [200, 409, 409, 409]);

    // 5. Admin policy toggle guards & live cutover
    const badTokResp = await fetch(`${server.baseUrl}/api/v1/admin/policy`, {
      method: "POST",
      headers: { ...sameOriginHeaders, "X-Demo-Admin-Token": "invalid-token" },
      body: JSON.stringify({ policy: "hybrid_required" }),
    });
    assert.equal(badTokResp.status, 403);

    const badOriginResp = await fetch(`${server.baseUrl}/api/v1/admin/policy`, {
      method: "POST",
      headers: {
        Origin: "https://evil.example",
        "Content-Type": "application/json",
        "X-Demo-Admin-Token": server.adminToken,
      },
      body: JSON.stringify({ policy: "hybrid_required" }),
    });
    assert.equal(badOriginResp.status, 403);

    const cutoverResp = await fetch(`${server.baseUrl}/api/v1/admin/policy`, {
      method: "POST",
      headers: { ...sameOriginHeaders, "X-Demo-Admin-Token": server.adminToken },
      body: JSON.stringify({ policy: "hybrid_required" }),
    });
    assert.equal(cutoverResp.status, 200);
    assert.deepEqual(await cutoverResp.json(), {
      active_policy: "hybrid_required",
      policy_epoch: 2,
    });

    // Fresh challenge + ML-KEM-768 -> 422 PolicyViolationError
    const legacyAfterCutover = await buildSignedSubmission({
      kemName: "ML-KEM-768",
      plaintext: "blocked-by-cutover",
    });
    const legacyResp = await fetch(`${server.baseUrl}/api/v1/submissions`, {
      method: "POST",
      headers: sameOriginHeaders,
      body: JSON.stringify(legacyAfterCutover.payload),
    });
    assert.equal(legacyResp.status, 422);
    assert.equal((await legacyResp.json()).error, "policy_violation");

    // Fresh challenge + X-Wing -> 200 OK with epoch 2
    const hybridAfterCutover = await buildSignedSubmission({
      kemName: "X-Wing",
      plaintext: "accepted-after-cutover",
    });
    const hybridResp = await fetch(`${server.baseUrl}/api/v1/submissions`, {
      method: "POST",
      headers: sameOriginHeaders,
      body: JSON.stringify(hybridAfterCutover.payload),
    });
    assert.equal(hybridResp.status, 200);
    verifyReceipt(await hybridResp.json(), hybridAfterCutover, "X-Wing", "hybrid_required", 2);
  } finally {
    clientKp.sk.fill(0);
    await server.stop();
  }
});

test("Isolated direct-export WASM linear-memory probe finds 0 matches for selected 32-byte secret patterns", async () => {
  const { wasmModule } = await loadWasmArtifacts();
  let memory = null;
  const instance = await WebAssembly.instantiate(wasmModule, {
    env: {
      quantaegis_host_random_bytes(ptr, len) {
        const view = new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0);
        globalThis.crypto.getRandomValues(view);
        return 0;
      },
    },
  });
  const exp = instance.exports;
  memory = exp.memory;

  function countMatches(needle) {
    const mem = new Uint8Array(memory.buffer);
    let count = 0;
    outer: for (let i = 0; i <= mem.length - needle.length; i += 1) {
      for (let j = 0; j < needle.length; j += 1) {
        if (mem[i + j] !== needle[j]) continue outer;
      }
      count += 1;
    }
    return count;
  }

  let dkCopy = null;
  try {
    const ekPtr = exp.quantaegis_wasm_alloc(1216) >>> 0;
    const dkPtr = exp.quantaegis_wasm_alloc(32) >>> 0;
    try {
      assert.equal(exp.quantaegis_wasm_xwing_keygen(ekPtr, 1216, dkPtr, 32), 0);
      dkCopy = new Uint8Array(memory.buffer, dkPtr, 32).slice();
    } finally {
      exp.quantaegis_wasm_free(ekPtr, 1216);
      exp.quantaegis_wasm_zeroize_free(dkPtr, 32);
      exp.quantaegis_wasm_scrub_stack();
    }
    assert.equal(countMatches(dkCopy), 0);
  } finally {
    if (dkCopy) dkCopy.fill(0);
  }
});
