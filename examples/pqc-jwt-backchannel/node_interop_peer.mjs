/**
 * Independent Node.js (>= 24.6) ML-DSA-65 RFC 9964 AKP JWK & JWS interop peer.
 *
 * Reads a single JSON command from stdin and writes a JSON response to stdout.
 * Commands:
 *   - { op: "verify_jws", jwk: <public AKP JWK>, jws: <compact JWS> }
 *   - { op: "sign_backchannel_jwt", issuer, subject, audience, iat, exp, jti }
 */

import crypto from "node:crypto";
import fs from "node:fs";

function computeAkpThumbprint(jwk) {
  const canonical = JSON.stringify({
    alg: jwk.alg,
    kty: jwk.kty,
    pub: jwk.pub,
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("base64url");
}

function handleCommand(req) {
  if (req.op === "verify_jws") {
    const parts = req.jws.split(".", 4);
    if (parts.length !== 3) {
      return { ok: false, error: "expected 3 compact JWS segments" };
    }
    const [protected64, payload64, sig64] = parts;
    const signingInput = Buffer.from(`${protected64}.${payload64}`, "ascii");
    const sig = Buffer.from(sig64, "base64url");
    const pubKey = crypto.createPublicKey({ key: req.jwk, format: "jwk" });
    const ok = crypto.verify(null, signingInput, pubKey, sig);
    return { ok };
  }

  if (req.op === "sign_backchannel_jwt") {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
    const publicJwk = publicKey.export({ format: "jwk" });
    const kid = computeAkpThumbprint(publicJwk);
    publicJwk.kid = kid;

    const header = {
      alg: "ML-DSA-65",
      typ: "quantaegis-backchannel+jwt",
      kid,
    };
    const claims = {
      iss: req.issuer,
      sub: req.subject,
      aud: req.audience,
      iat: req.iat,
      exp: req.exp,
      jti: req.jti,
    };

    const protected64 = Buffer.from(JSON.stringify(header), "utf8").toString("base64url");
    const payload64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
    const signingInput = Buffer.from(`${protected64}.${payload64}`, "ascii");
    const sig = crypto.sign(null, signingInput, privateKey);
    const jwt = `${protected64}.${payload64}.${sig.toString("base64url")}`;
    return { ok: true, public_jwk: publicJwk, jwt };
  }

  throw new Error(`Unsupported op: ${req.op}`);
}

const raw = fs.readFileSync(0, "utf8");
const req = JSON.parse(raw);
const res = handleCommand(req);
process.stdout.write(`${JSON.stringify(res)}\n`);
