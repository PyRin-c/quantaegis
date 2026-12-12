// Synthetic test peer only. Wasm has raw signature verification, no AgileSignature policy API.
import { readFileSync } from "node:fs";
import { initQuantAegisWasm, QuantAegisWasmError } from "../../../wasm/quantaegis.mjs";

const qa = await initQuantAegisWasm(readFileSync(process.argv[2]));
const { mode, policy, env, sk, aad, vk, sig, algorithm } = JSON.parse(readFileSync(0, "utf8"));
const bytes = (hex) => Buffer.from(hex, "hex");

function field(data) {
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(data.length);
  return Buffer.concat([prefix, data]);
}

function valid(api, msg, signature, context) {
  try {
    api.verify(bytes(vk), msg, signature, context);
    return true;
  } catch (error) {
    if (error instanceof QuantAegisWasmError && error.code === -9) return false;
    throw error;
  }
}

function check() {
  if (mode === "signed") {
    if (!sig) return ["blocked", "missing"];
    const api = { "ML-DSA-65": qa.MlDsa65, "MLDSA65-Ed25519-SHA512": qa.MlDsa65Ed25519 }[algorithm];
    if (!valid(api, bytes(env), bytes(sig), "quantaegis-migration-envelope-v1")) {
      return ["blocked", "invalid"];
    }
  }
  let verify = { vault: "blocked", signed: "pass", qaen: "absent" }[mode];
  let frame;
  try {
    qa.Envelope.inspect(bytes(env));
    frame = qa.Envelope.open(bytes(sk), bytes(env), { aad: bytes(aad), policy });
  } catch (error) {
    // -2 can refer to the wire key or the KEM ciphertext length.
    const reason = {
      "-2": "length-error", "-4": "invalid-key", "-5": "malformed", "-11": "policy",
      "-12": "unsupported", "-13": "version-key", "-14": "auth",
    }[error.code];
    if (!(error instanceof QuantAegisWasmError) || !reason) throw error;
    return [reason, verify];
  }
  try {
    if (mode === "vault") {
      const msg = Buffer.concat([
        field(Buffer.of(1)), field(bytes(aad)), field(Buffer.from("never-print-plaintext-marker")),
      ]);
      const raw = frame.subarray(msg.length + 4);
      if (!Buffer.concat([msg, field(raw)]).equals(frame)) throw new Error("unexpected fixture frame");
      verify = valid(qa.MlDsa65Ed25519, msg, raw, "quantaegis-vault-cli-v1") ? "pass" : "invalid";
    }
    return ["pass", verify];
  } finally {
    frame.fill(0);
  }
}

process.stdout.write(JSON.stringify(check()));
