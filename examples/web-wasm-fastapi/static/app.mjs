/**
 * QuantAegis PQC Secure Drop & Policy Cutover — Zero-Bundler Browser App.
 *
 * Strict CSP compliant (no inline scripts/styles, no global WebAssembly.instantiate
 * monkey-patching, no web storage of secret material).
 */

import { initQuantAegisWasm, QuantAegisWasmError } from "/vendor/quantaegis/quantaegis.mjs";
import {
  CTX_KEYBUNDLE,
  CTX_RECEIPT,
  CTX_SUBMIT,
  KEYBUNDLE_PURPOSE,
  MLKEM768_EK_LEN,
  SERVICE_ID,
  XWING_EK_LEN,
  b64uDecodeStrict,
  b64uEncode,
  buildCallerAad,
  bytesToHex,
  deriveMlKem768SpkiPem,
  encodeKeybundleFrame,
  encodeReceiptFrame,
  encodeSubmitFrame,
  hexToBytes,
} from "/static/framing.mjs";
import { requireNativeEnvelope, sealQaenV1 } from "/static/qaen.mjs";

const textEncoder = new TextEncoder();

const state = {
  qa: null,
  wasmModule: null,
  bootstrap: null,
  serverSigPk: null,
  ekByKem: new Map(),
  clientKeypair: null,
  lastRequestPayload: null,
  lastReceipt: null,
  lastSentMeta: null,
  checklist: {
    xwing: false,
    cutover: false,
    tamper: false,
    hygiene: false,
  },
};

function $(id) {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element: #${id}`);
  return el;
}

function setBadge(el, text, kind) {
  el.textContent = text;
  el.className = `badge badge-${kind}`;
}

function setStatusBox(el, text, kind = "") {
  el.textContent = text;
  el.className = kind ? `status-box status-${kind}` : "status-box";
}

function updateChecklist() {
  const items = [
    ["xwing", "chk-xwing", "Sealed & verified X-Wing drop + receipt"],
    ["cutover", "chk-cutover", "Observed PolicyViolationError (422) after cutover to HYBRID_REQUIRED"],
    ["tamper", "chk-tamper", "Verified tamper / replay / AND-gate rejection"],
    ["hygiene", "chk-hygiene", "Ran isolated 32-byte WASM linear-memory pattern probe"],
  ];
  let count = 0;
  for (const [key, domId, label] of items) {
    const done = Boolean(state.checklist[key]);
    if (done) count += 1;
    const li = $(domId);
    li.textContent = `${done ? "\u2611" : "\u2610"} ${label}`;
    li.className = done ? "done" : "";
  }
  setBadge($("checklist-badge"), `${count} / 4`, count === 4 ? "ok" : "muted");

  const abi = state.qa ? state.qa.abiVersion : "unknown";
  const sdkVer = state.bootstrap?.quantaegis_version ?? "unknown";
  const envSummary = `Wasm ABI v${abi}, quantaegis ${sdkVer}, checklist ${count}/4`;
  const url = new URL("https://github.com/PyRin-c/quantaegis/issues/new");
  url.searchParams.set("template", "demo_feedback.yml");
  url.searchParams.set("environment", envSummary);
  $("feedback-link").setAttribute("href", url.toString());
}

function zeroizeClientKeypair() {
  if (state.clientKeypair?.sk instanceof Uint8Array) {
    state.clientKeypair.sk.fill(0);
  }
  state.clientKeypair = null;
}

function rotateClientKeypair() {
  zeroizeClientKeypair();
  state.clientKeypair = state.qa.MlDsa65Ed25519.keygen();
}

window.addEventListener("pagehide", () => {
  zeroizeClientKeypair();
  const tokenInput = document.getElementById("admin-token-input");
  if (tokenInput) tokenInput.value = "";
});

/**
 * Fetch and compile the Wasm module safely:
 * - Check response.ok BEFORE calling compileStreaming / initQuantAegisWasm.
 * - Clone the response before compileStreaming so fallback arrayBuffer() does not fail.
 */
async function fetchAndCompileWasm(url) {
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`Failed to fetch Wasm binary (${response.status} ${response.statusText})`);
  }
  const fallbackClone = response.clone();
  if (typeof WebAssembly.compileStreaming === "function") {
    try {
      return await WebAssembly.compileStreaming(response);
    } catch {
      const bytes = await fallbackClone.arrayBuffer();
      return await WebAssembly.compile(bytes);
    }
  }
  const bytes = await fallbackClone.arrayBuffer();
  return await WebAssembly.compile(bytes);
}

async function fetchJson(url, options = {}) {
  const resp = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
  });
  let body = null;
  try {
    body = await resp.json();
  } catch {
    body = { error: "non_json_response", detail: `HTTP ${resp.status}` };
  }
  return { status: resp.status, ok: resp.ok, body };
}

function updatePolicyDisplay(policy, epoch) {
  setBadge($("policy-badge"), `Policy: ${policy}`, policy === "hybrid_required" ? "ok" : "info");
  $("current-policy-text").textContent = policy;
  $("current-epoch-text").textContent = String(epoch);
}

/**
 * Verify key bundle signature and RFC 9935 SPKI equivalence against the signed raw ML-KEM-768 key.
 */
function verifyBootstrapBundle(qa, bootstrap) {
  if (bootstrap.service !== SERVICE_ID || bootstrap.purpose !== KEYBUNDLE_PURPOSE) {
    throw new Error("Unexpected service or purpose in key bundle");
  }
  const issuedMs = Date.parse(bootstrap.issued_at);
  const expiresMs = Date.parse(bootstrap.expires_at);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    throw new Error("Invalid key bundle validity window");
  }
  if (Date.now() > expiresMs) {
    throw new Error("Key bundle has expired");
  }

  const kemMap = new Map();
  let serverSpkiPem768 = null;
  for (const item of bootstrap.kems ?? []) {
    if (item.algorithm === "X-Wing") {
      if (item.ek_len !== XWING_EK_LEN) throw new Error("Unexpected X-Wing ek_len");
      kemMap.set("X-Wing", b64uDecodeStrict(item.ek_b64u, XWING_EK_LEN));
    } else if (item.algorithm === "ML-KEM-768") {
      if (item.ek_len !== MLKEM768_EK_LEN) throw new Error("Unexpected ML-KEM-768 ek_len");
      kemMap.set("ML-KEM-768", b64uDecodeStrict(item.ek_b64u, MLKEM768_EK_LEN));
      serverSpkiPem768 = item.spki_pem;
    }
  }

  const rawEkXwing = kemMap.get("X-Wing");
  const rawEk768 = kemMap.get("ML-KEM-768");
  if (!rawEkXwing || !rawEk768) {
    throw new Error("Key bundle missing required KEM public keys");
  }

  const serverSigPk = b64uDecodeStrict(bootstrap.server_sig_pk_b64u, qa.MlDsa65Ed25519.PK_LEN);
  const bundleSig = b64uDecodeStrict(bootstrap.bundle_sig_b64u, qa.MlDsa65Ed25519.SIG_LEN);

  const frame = encodeKeybundleFrame({
    service: bootstrap.service,
    purpose: bootstrap.purpose,
    bundleId: bootstrap.bundle_id,
    issuedAt: bootstrap.issued_at,
    expiresAt: bootstrap.expires_at,
    rawEkXwing,
    rawEk768,
  });

  qa.MlDsa65Ed25519.verify(serverSigPk, frame, bundleSig, CTX_KEYBUNDLE);

  // Derive RFC 9935 SPKI PEM directly from the verified signed raw ML-KEM-768 key and
  // confirm exact equivalence with the server's returned SPKI PEM.
  const derivedSpkiPem = deriveMlKem768SpkiPem(rawEk768);
  if (serverSpkiPem768 !== derivedSpkiPem) {
    throw new Error("Server ML-KEM-768 SPKI PEM does not match signed raw key");
  }

  return { serverSigPk, rawEkXwing, rawEk768, derivedSpkiPem };
}

/**
 * Verify receipt signature AND strict field equality with what the browser actually sent.
 */
function verifyReceiptStrict(qa, serverSigPk, receipt, sentMeta) {
  if (receipt.submission_id !== sentMeta.submissionId) {
    throw new Error("Receipt submission_id mismatch");
  }
  if (receipt.challenge_id !== sentMeta.challengeId) {
    throw new Error("Receipt challenge_id mismatch");
  }
  if (receipt.kem_name !== sentMeta.kemName) {
    throw new Error("Receipt kem_name mismatch");
  }
  if (receipt.aead_name !== "AES-256-GCM") {
    throw new Error("Receipt aead_name mismatch");
  }
  if (receipt.envelope_sha3_256_hex !== sentMeta.envelopeSha3Hex) {
    throw new Error("Receipt envelope SHA3-256 mismatch");
  }
  if (receipt.client_signed !== sentMeta.clientSigned) {
    throw new Error("Receipt client_signed mismatch");
  }

  const envelopeSha3 = hexToBytes(receipt.envelope_sha3_256_hex, 32);
  const receiptSig = b64uDecodeStrict(receipt.receipt_sig_b64u, qa.MlDsa65Ed25519.SIG_LEN);
  const receiptFrame = encodeReceiptFrame({
    submissionId: receipt.submission_id,
    challengeId: receipt.challenge_id,
    kemName: receipt.kem_name,
    aeadName: receipt.aead_name,
    activePolicy: receipt.active_policy,
    policyEpoch: receipt.policy_epoch,
    envelopeSha3256: envelopeSha3,
    receivedAt: receipt.received_at,
    clientSigned: receipt.client_signed,
  });

  qa.MlDsa65Ed25519.verify(serverSigPk, receiptFrame, receiptSig, CTX_RECEIPT);
  return { receiptFrame, receiptSig };
}

async function requestChallenge(requireClientSignature) {
  const res = await fetchJson("/api/v1/challenge", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ require_client_signature: requireClientSignature }),
  });
  if (!res.ok) {
    throw new Error(`Challenge request failed (${res.status}): ${res.body?.detail ?? res.body?.error}`);
  }
  return res.body;
}

function makeUuid4Lower() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID().toLowerCase();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytesToHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function buildAndSubmitDrop({ kemName, plaintextStr, signClient, corruptAad = false }) {
  const challenge = await requestChallenge(signClient);
  const submissionId = makeUuid4Lower();
  const recipientEk = state.ekByKem.get(kemName);
  if (!recipientEk) throw new Error(`Unknown KEM: ${kemName}`);

  const callerAad = corruptAad
    ? textEncoder.encode(`quantaegis-demo-v1|ch=${challenge.challenge_id}|sub=tampered-aad|kem=${kemName}`)
    : buildCallerAad({
        challengeId: challenge.challenge_id,
        submissionId,
        kemName,
      });

  const plaintextBytes = textEncoder.encode(plaintextStr);
  const t0 = performance.now();
  let sealed = null;
  let envelopeSha3 = null;
  let clientSig = null;

  try {
    sealed = sealQaenV1(state.qa, kemName, recipientEk, plaintextBytes, callerAad);
    envelopeSha3 = state.qa.sha3_256(sealed.envelope);
    if (signClient) {
      const submitFrame = encodeSubmitFrame({
        challengeId: challenge.challenge_id,
        submissionId,
        envelopeSha3256: envelopeSha3,
      });
      clientSig = state.qa.MlDsa65Ed25519.sign(state.clientKeypair.sk, submitFrame, CTX_SUBMIT);
    }
  } finally {
    plaintextBytes.fill(0);
  }
  const elapsedMs = performance.now() - t0;

  const payload = {
    challenge_id: challenge.challenge_id,
    submission_id: submissionId,
    envelope_b64u: b64uEncode(sealed.envelope),
  };
  if (signClient && clientSig) {
    payload.client_vk_b64u = b64uEncode(state.clientKeypair.pk);
    payload.client_sig_b64u = b64uEncode(clientSig);
  }

  const res = await fetchJson("/api/v1/submissions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  return {
    res,
    payload,
    sealed,
    elapsedMs,
    sentMeta: {
      submissionId,
      challengeId: challenge.challenge_id,
      kemName,
      envelopeSha3Hex: bytesToHex(envelopeSha3),
      clientSigned: signClient,
    },
  };
}

function renderWireAndReceipt(sealed, receipt, elapsedMs, matchText) {
  $("wire-kem-seg").textContent = `${sealed.kemName} CT (${sealed.kemCtLen} B)`;
  $("wire-aead-seg").textContent = `AES-256-GCM + Tag16 (${sealed.aeadCtLen} B)`;
  $("rcpt-sub-id").textContent = receipt.submission_id;
  $("rcpt-ch-id").textContent = receipt.challenge_id;
  $("rcpt-suite").textContent = `${receipt.kem_name} + ${receipt.aead_name}`;
  $("rcpt-policy").textContent = `${receipt.active_policy} (epoch ${receipt.policy_epoch})`;
  $("rcpt-sha3").textContent = receipt.envelope_sha3_256_hex;
  $("rcpt-sizes").textContent = `${receipt.client_signed ? "Signed" : "Unsigned"} | ${receipt.envelope_bytes} B env (${receipt.plaintext_bytes} B pt)`;
  $("rcpt-timing").textContent = `${elapsedMs.toFixed(1)} ms`;
  $("rcpt-match").textContent = matchText;
}

/**
 * Isolated direct-export linear memory pattern probe WITHOUT monkey-patching
 * global WebAssembly.instantiate.
 */
async function runIsolatedLinearMemoryProbe(wasmModule) {
  let memory = null;
  const imports = {
    env: {
      quantaegis_host_random_bytes(ptr, len) {
        try {
          if (!memory || !globalThis.crypto?.getRandomValues) return -6;
          const size = len >>> 0;
          const view = new Uint8Array(memory.buffer, ptr >>> 0, size);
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

  const instance = await WebAssembly.instantiate(wasmModule, imports);
  const exp = instance.exports;
  memory = exp.memory;

  function countPattern(needle) {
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

  let xwingDkCopy = null;
  let compSkCopy = null;
  try {
    // 1. X-Wing keygen + zeroize_free + scrub_stack
    const ekPtr = exp.quantaegis_wasm_alloc(1216) >>> 0;
    const dkPtr = exp.quantaegis_wasm_alloc(32) >>> 0;
    try {
      const rc = exp.quantaegis_wasm_xwing_keygen(ekPtr, 1216, dkPtr, 32);
      if (rc !== 0) throw new Error(`xwing_keygen failed: ${rc}`);
      xwingDkCopy = new Uint8Array(memory.buffer, dkPtr, 32).slice();
    } finally {
      exp.quantaegis_wasm_free(ekPtr, 1216);
      exp.quantaegis_wasm_zeroize_free(dkPtr, 32);
      exp.quantaegis_wasm_scrub_stack();
    }
    const xwingMatches = countPattern(xwingDkCopy);

    // 2. MLDSA65-Ed25519 keygen + sign + zeroize_free + scrub_stack
    const pkPtr = exp.quantaegis_wasm_alloc(1984) >>> 0;
    const skPtr = exp.quantaegis_wasm_alloc(64) >>> 0;
    const msgBytes = textEncoder.encode("isolated-memory-probe");
    const msgPtr = exp.quantaegis_wasm_alloc(msgBytes.length) >>> 0;
    const sigPtr = exp.quantaegis_wasm_alloc(3373) >>> 0;
    try {
      const rc1 = exp.quantaegis_wasm_mldsa65_ed25519_keygen(pkPtr, 1984, skPtr, 64);
      if (rc1 !== 0) throw new Error(`mldsa65_ed25519_keygen failed: ${rc1}`);
      compSkCopy = new Uint8Array(memory.buffer, skPtr, 64).slice();
      new Uint8Array(memory.buffer, msgPtr, msgBytes.length).set(msgBytes);
      const rc2 = exp.quantaegis_wasm_mldsa65_ed25519_sign(
        skPtr,
        64,
        msgPtr,
        msgBytes.length,
        0,
        0,
        sigPtr,
        3373,
      );
      if (rc2 !== 0) throw new Error(`mldsa65_ed25519_sign failed: ${rc2}`);
    } finally {
      exp.quantaegis_wasm_free(pkPtr, 1984);
      exp.quantaegis_wasm_zeroize_free(skPtr, 64);
      exp.quantaegis_wasm_free(msgPtr, msgBytes.length);
      exp.quantaegis_wasm_free(sigPtr, 3373);
      exp.quantaegis_wasm_scrub_stack();
    }

    const mldsaSeedMatches = countPattern(compSkCopy.subarray(0, 32));
    const edSeedMatches = countPattern(compSkCopy.subarray(32, 64));

    return {
      linearMemoryBytes: memory.buffer.byteLength,
      xwingDk32Matches: xwingMatches,
      mldsaSeed32Matches: mldsaSeedMatches,
      ed25519Seed32Matches: edSeedMatches,
      totalMatches: xwingMatches + mldsaSeedMatches + edSeedMatches,
    };
  } finally {
    if (xwingDkCopy) xwingDkCopy.fill(0);
    if (compSkCopy) compSkCopy.fill(0);
  }
}

async function handleSubmit(event) {
  event.preventDefault();
  const submitBtn = $("submit-btn");
  submitBtn.disabled = true;
  setStatusBox($("submit-status"), "Fetching single-use challenge and sealing QAEN v1 envelope\u2026");

  try {
    const kemName = $("kem-select").value;
    const plaintextStr = $("plaintext-input").value;
    const signClient = $("client-sign-toggle").checked;
    const { res, payload, sealed, elapsedMs, sentMeta } = await buildAndSubmitDrop({
      kemName,
      plaintextStr,
      signClient,
      corruptAad: false,
    });

    if (res.status === 422 && res.body?.error === "policy_violation") {
      setBadge($("receipt-badge"), "Rejected (422 Policy)", "err");
      setStatusBox(
        $("submit-status"),
        `422 PolicyViolationError: ${res.body.detail} (active_policy=${res.body.active_policy}, epoch=${res.body.policy_epoch})`,
        "err",
      );
      if (res.body.active_policy === "hybrid_required") {
        state.checklist.cutover = true;
        updateChecklist();
      }
      return;
    }

    if (!res.ok) {
      setBadge($("receipt-badge"), `Error (${res.status})`, "err");
      setStatusBox(
        $("submit-status"),
        `HTTP ${res.status} (${res.body?.error ?? "error"}): ${res.body?.detail ?? "Request rejected."}`,
        "err",
      );
      return;
    }

    const verified = verifyReceiptStrict(state.qa, state.serverSigPk, res.body, sentMeta);
    state.lastRequestPayload = payload;
    state.lastReceipt = { body: res.body, ...verified };
    state.lastSentMeta = sentMeta;

    renderWireAndReceipt(
      sealed,
      res.body,
      elapsedMs,
      "Verified (MLDSA65-Ed25519 + submission/challenge/suite/SHA3 match)",
    );
    setBadge($("receipt-badge"), "\u2713 Verified Receipt", "ok");
    setStatusBox(
      $("submit-status"),
      `200 OK: ${res.body.kem_name} drop accepted & receipt verified (no plaintext echoed by server).`,
      "ok",
    );

    $("lab-replay-btn").disabled = false;
    $("lab-tamper-pq-btn").disabled = false;
    $("lab-tamper-ed-btn").disabled = false;

    if (kemName === "X-Wing") {
      state.checklist.xwing = true;
      updateChecklist();
    }
  } catch (err) {
    setBadge($("receipt-badge"), "Verification Failed", "err");
    setStatusBox($("submit-status"), `Error: ${err.message}`, "err");
  } finally {
    submitBtn.disabled = false;
  }
}

async function handlePolicySwitch(targetPolicy) {
  const token = $("admin-token-input").value.trim();
  if (!token) {
    setStatusBox($("policy-status"), "Enter the startup session admin token printed on server stderr.", "err");
    return;
  }
  const res = await fetchJson("/api/v1/admin/policy", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Demo-Admin-Token": token,
    },
    body: JSON.stringify({ policy: targetPolicy }),
  });
  if (!res.ok) {
    setStatusBox(
      $("policy-status"),
      `Policy toggle rejected (HTTP ${res.status}): ${res.body?.detail ?? res.body?.error}`,
      "err",
    );
    return;
  }
  updatePolicyDisplay(res.body.active_policy, res.body.policy_epoch);
  setStatusBox(
    $("policy-status"),
    `Active policy updated to ${res.body.active_policy} (epoch ${res.body.policy_epoch}). Submit with a fresh challenge to observe enforcement.`,
    "ok",
  );
}

async function handleLabWrongAad() {
  $("lab-output").textContent = "Running wrong-AAD probe with a fresh valid challenge and valid client signature\u2026";
  try {
    const { res } = await buildAndSubmitDrop({
      kemName: "X-Wing",
      plaintextStr: "wrong-aad-test",
      signClient: true,
      corruptAad: true,
    });
    $("lab-output").textContent =
      `[Wrong AAD Lab] HTTP ${res.status} (${res.body?.error}): ${res.body?.detail}\n` +
      `Expected: HTTP 400 decryption_failed (server reconstructed expected AAD from consumed challenge + submission_id + inspected KEM).`;
    if (res.status === 400) {
      state.checklist.tamper = true;
      updateChecklist();
    }
  } catch (err) {
    $("lab-output").textContent = `Wrong AAD Lab error: ${err.message}`;
  }
}

async function handleLabReplay() {
  if (!state.lastRequestPayload) return;
  $("lab-output").textContent = "Replaying last submission payload with the already-consumed challenge\u2026";
  const res = await fetchJson("/api/v1/submissions", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(state.lastRequestPayload),
  });
  $("lab-output").textContent =
    `[Replay Lab] HTTP ${res.status} (${res.body?.error}): ${res.body?.detail}\n` +
    `Expected: HTTP 409 challenge_invalid_or_used (challenge was atomically consumed on first attempt).`;
  if (res.status === 409) {
    state.checklist.tamper = true;
    updateChecklist();
  }
}

function handleLabTamperReceipt(byteIndex, label) {
  if (!state.lastReceipt) return;
  const tampered = state.lastReceipt.receiptSig.slice();
  tampered[byteIndex] ^= 0x01;
  try {
    state.qa.MlDsa65Ed25519.verify(
      state.serverSigPk,
      state.lastReceipt.receiptFrame,
      tampered,
      CTX_RECEIPT,
    );
    $("lab-output").textContent = `[UNEXPECTED] Tampered ${label} signature verified!`;
  } catch (err) {
    const code = err instanceof QuantAegisWasmError ? err.code : "unknown";
    $("lab-output").textContent =
      `[AND-Gate Tamper Lab: ${label} (sig[${byteIndex}] ^= 1)]\n` +
      `Rejected as expected: ${err.name}(code=${code}): ${err.message}`;
    if (code === -9) {
      state.checklist.tamper = true;
      updateChecklist();
    }
  }
}

async function handleHygieneProbe() {
  $("hygiene-probe-btn").disabled = true;
  setBadge($("hygiene-badge"), "Scanning\u2026", "pending");
  try {
    const report = await runIsolatedLinearMemoryProbe(state.wasmModule);
    $("hygiene-output").textContent =
      `Isolated WASM linear memory scanned: ${report.linearMemoryBytes.toLocaleString()} bytes\n` +
      `- X-Wing dk (32 B pattern) matches:             ${report.xwingDk32Matches}\n` +
      `- MLDSA65-Ed25519 ML-DSA seed (32 B) matches:   ${report.mldsaSeed32Matches}\n` +
      `- MLDSA65-Ed25519 Ed25519 seed (32 B) matches:  ${report.ed25519Seed32Matches}\n` +
      `Result: ${report.totalMatches} matches for selected 32-byte patterns (isolated probe; full wrapper CI test in wasm/test/quantaegis.test.mjs).`;
    setBadge(
      $("hygiene-badge"),
      report.totalMatches === 0 ? "0 matches (selected 32 B patterns)" : `${report.totalMatches} matches!`,
      report.totalMatches === 0 ? "ok" : "err",
    );
    if (report.totalMatches === 0) {
      state.checklist.hygiene = true;
      updateChecklist();
    }
  } catch (err) {
    setBadge($("hygiene-badge"), "Probe Failed", "err");
    $("hygiene-output").textContent = `Probe error: ${err.message}`;
  } finally {
    $("hygiene-probe-btn").disabled = false;
  }
}

async function init() {
  try {
    const wasmModule = await fetchAndCompileWasm("/vendor/quantaegis/quantaegis_wasm.wasm");
    const qa = await initQuantAegisWasm(wasmModule);
    requireNativeEnvelope(qa);
    state.wasmModule = wasmModule;
    state.qa = qa;

    const bootRes = await fetchJson("/api/v1/bootstrap");
    if (!bootRes.ok) {
      throw new Error(`Bootstrap failed (${bootRes.status}): ${bootRes.body?.detail ?? bootRes.body?.error}`);
    }
    const bootstrap = bootRes.body;
    const verified = verifyBootstrapBundle(qa, bootstrap);

    state.bootstrap = bootstrap;
    state.serverSigPk = verified.serverSigPk;
    state.ekByKem.set("X-Wing", verified.rawEkXwing);
    state.ekByKem.set("ML-KEM-768", verified.rawEk768);
    rotateClientKeypair();

    setBadge($("bundle-badge"), "\u2713 Self-Consistent Key Bundle", "ok");
    $("bootstrap-summary").textContent =
      "Wasm loaded and key bundle signature verified against the startup server_sig_pk (local self-consistency check).";
    $("meta-versions").textContent = `Wasm ABI v${qa.abiVersion} / Python quantaegis ${bootstrap.quantaegis_version}`;
    $("meta-bundle-id").textContent = bootstrap.bundle_id;
    $("meta-validity").textContent = `${bootstrap.issued_at} \u2192 ${bootstrap.expires_at}`;
    $("meta-spki-status").textContent = "Derived & matched signed raw ML-KEM-768 key";
    $("spki-pem-pre").textContent = verified.derivedSpkiPem;

    updatePolicyDisplay(bootstrap.active_policy, bootstrap.policy_epoch);

    if (bootstrap.policy_toggle_enabled) {
      setBadge($("toggle-state-badge"), "Opt-In Enabled", "info");
      $("policy-toggle-help").textContent =
        "DEMO_ALLOW_POLICY_TOGGLE=1 is active. Enter the startup session admin token printed to stderr to switch policies.";
      $("admin-token-input").disabled = false;
      $("policy-cryptrec-btn").disabled = false;
      $("policy-hybrid-btn").disabled = false;
    }

    $("submit-btn").disabled = false;
    $("regen-client-key-btn").disabled = false;
    $("lab-wrong-aad-btn").disabled = false;
    $("hygiene-probe-btn").disabled = false;
    setStatusBox($("submit-status"), "Ready. Choose a KEM and click Encrypt & Submit.");

    $("drop-form").addEventListener("submit", handleSubmit);
    $("regen-client-key-btn").addEventListener("click", () => {
      rotateClientKeypair();
      setStatusBox($("submit-status"), "Rotated ephemeral browser MLDSA65-Ed25519 keypair (previous sk zeroized).");
    });
    $("policy-cryptrec-btn").addEventListener("click", () => handlePolicySwitch("cryptrec_category3_plus"));
    $("policy-hybrid-btn").addEventListener("click", () => handlePolicySwitch("hybrid_required"));
    $("lab-wrong-aad-btn").addEventListener("click", handleLabWrongAad);
    $("lab-replay-btn").addEventListener("click", handleLabReplay);
    $("lab-tamper-pq-btn").addEventListener("click", () => handleLabTamperReceipt(0, "PQ / ML-DSA-65 half"));
    $("lab-tamper-ed-btn").addEventListener("click", () => handleLabTamperReceipt(3372, "Ed25519 half"));
    $("hygiene-probe-btn").addEventListener("click", handleHygieneProbe);

    updateChecklist();
  } catch (err) {
    setBadge($("bundle-badge"), "Initialization Error", "err");
    $("bootstrap-summary").textContent = `Initialization failed: ${err.message}`;
    setStatusBox($("submit-status"), `Unavailable: ${err.message}`, "err");
  }
}

init();
