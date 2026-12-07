export type BytesLike = Uint8Array | string;

export type SecurityPolicyName =
  | "permissive"
  | "nist_post_2030"
  | "cryptrec_category3_plus"
  | "hybrid_required";

export type KemAlgorithmName = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" | "X-Wing";

export type KemAlgorithmInput =
  | KemAlgorithmName
  | "ml-kem-512"
  | "ml_kem_512"
  | "ml-kem-768"
  | "ml_kem_768"
  | "ml-kem-1024"
  | "ml_kem_1024"
  | "x-wing"
  | "xwing";

export type AeadAlgorithmName = "AES-256-GCM" | "ChaCha20-Poly1305";

export type AeadAlgorithmInput =
  | AeadAlgorithmName
  | "aes-256-gcm"
  | "aes_256_gcm"
  | "chacha20-poly1305"
  | "chacha20_poly1305";

export interface SecurityPolicyEnum {
  readonly PERMISSIVE: "permissive";
  readonly NIST_POST_2030: "nist_post_2030";
  readonly CRYPTREC_CATEGORY3_PLUS: "cryptrec_category3_plus";
  readonly HYBRID_REQUIRED: "hybrid_required";
}

export const SecurityPolicy: SecurityPolicyEnum;

export class QuantAegisWasmError extends Error {
  readonly code: number;
  constructor(code: number, message: string);
}

export interface KemKeyPair {
  readonly ek: Uint8Array;
  readonly dk: Uint8Array;
}

export interface KemEncapsResult {
  readonly ct: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

export interface KemApi {
  readonly EK_LEN: number;
  readonly DK_LEN: number;
  readonly CT_LEN: number;
  readonly SHARED_SECRET_LEN: 32;
  keygen(): KemKeyPair;
  encaps(ek: Uint8Array): KemEncapsResult;
  /** An invalid capsule of the correct length also produces a secret. Authenticate the payload separately. */
  decaps(dk: Uint8Array, ct: Uint8Array): Uint8Array;
  /** Validates an encapsulation (public) key per FIPS 203 Section 7.2 / X-Wing draft-11. */
  validateEk(ek: Uint8Array): void;
}

export interface MlKemApi extends KemApi {
  /** Validates a decapsulation (secret) key per FIPS 203 Section 7.3. */
  validateDk(dk: Uint8Array): void;
}

export interface AgileKemKeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface AgileKemKeygenOptions {
  readonly algorithm?: KemAlgorithmInput;
  readonly policy?: SecurityPolicyName;
}

export interface PolicyOptions {
  readonly policy?: SecurityPolicyName;
}

export interface AgileKemApi {
  /** Generates a self-describing `(publicKey, secretKey)` (`QAPK`/`QASK`) pair. Defaults to `X-Wing` under `cryptrec_category3_plus`. */
  generateKeypair(options?: AgileKemKeygenOptions): AgileKemKeyPair;
  encaps(publicKey: Uint8Array, options?: PolicyOptions): KemEncapsResult;
  decaps(secretKey: Uint8Array, ct: Uint8Array, options?: PolicyOptions): Uint8Array;
  /** Validates a `QAPK` wire key and returns its canonical algorithm name. Defaults to `permissive`. */
  inspectPublicKey(publicKey: Uint8Array, options?: PolicyOptions): KemAlgorithmName;
  publicFromRaw(algorithm: KemAlgorithmInput, rawEk: Uint8Array, options?: PolicyOptions): Uint8Array;
  secretFromRaw(algorithm: KemAlgorithmInput, rawDk: Uint8Array, options?: PolicyOptions): Uint8Array;
  publicToRaw(publicKey: Uint8Array, options?: PolicyOptions): Uint8Array;
  secretToRaw(secretKey: Uint8Array, options?: PolicyOptions): Uint8Array;
}

export interface EnvelopeHeader {
  readonly version: number;
  readonly kem: KemAlgorithmName;
  readonly aead: AeadAlgorithmName;
  readonly kemCtLen: number;
}

export interface EnvelopeSealOptions {
  readonly aad?: BytesLike;
  readonly aead?: AeadAlgorithmInput;
  readonly policy?: SecurityPolicyName;
}

export interface EnvelopeOpenOptions {
  readonly aad?: BytesLike;
  readonly policy?: SecurityPolicyName;
}

export interface EnvelopeKeyringOpenOptions extends EnvelopeOpenOptions {
  readonly ignoreUnknownAlgorithms?: boolean;
  readonly maxAttempts?: number;
}

export interface EnvelopeApi {
  generateKeypair(options?: AgileKemKeygenOptions): AgileKemKeyPair;
  /** Inspects a `QAEN` v1 header without decrypting. Values are unauthenticated until `open` succeeds. */
  inspect(envelope: Uint8Array): EnvelopeHeader;
  /** Seals `plaintext` into a `QAEN` v1 envelope (`AES-256-GCM` or `ChaCha20-Poly1305`) synchronously inside WASM. */
  seal(publicKey: Uint8Array, plaintext: BytesLike, options?: EnvelopeSealOptions): Uint8Array;
  /** Opens a `QAEN` v1 envelope synchronously inside WASM. */
  open(secretKey: Uint8Array, envelope: Uint8Array, options?: EnvelopeOpenOptions): Uint8Array;
  /** Attempts decryption across a rotation keyring of `QASK` wire keys (attempt-bounded, optional unknown-algorithm skip). */
  openWithKeyring(
    secretKeys: Iterable<Uint8Array>,
    envelope: Uint8Array,
    options?: EnvelopeKeyringOpenOptions,
  ): Uint8Array;
}

export interface XWingHazmatApi {
  /** Length in bytes of the `eseed` accepted by {@link XWingHazmatApi.encapsDerand}. */
  readonly ENCAPS_SEED_LEN: 64;
  /**
   * Deterministic X-Wing `GenerateKeyPairDerand(skSeed)`.
   *
   * **Hazardous: intended for known-answer testing (KAT) only.** The 32-byte `skSeed` is the
   * decapsulation key itself: it must come from a CSPRNG, be kept secret and never be reused for
   * another key pair. Anyone who knows or can guess the seed recovers `dk`. Use
   * {@link KemApi.keygen} for normal key generation.
   */
  keygenDerand(skSeed: Uint8Array): KemKeyPair;
  /**
   * Deterministic X-Wing `EncapsulateDerand(ek, eseed)`.
   *
   * **Hazardous: intended for known-answer testing (KAT) only.** The 64-byte `eseed` replaces the
   * encapsulation randomness. Reusing it, or using a predictable value, produces the same
   * ciphertext and shared secret again and lets anyone who knows `eseed` compute the shared
   * secret, which breaks security. Use {@link KemApi.encaps} in production.
   */
  encapsDerand(ek: Uint8Array, eseed: Uint8Array): KemEncapsResult;
}

export interface QuantAegisWasmHazmat {
  readonly XWing: XWingHazmatApi;
}

export interface SigKeyPair {
  readonly pk: Uint8Array;
  readonly sk: Uint8Array;
}

export interface SignatureApi {
  readonly PK_LEN: number;
  readonly SK_LEN: number;
  readonly SIG_LEN: number;
  readonly MAX_CTX_LEN: 255;
  keygen(): SigKeyPair;
  sign(sk: Uint8Array, msg: BytesLike, ctx?: BytesLike): Uint8Array;
  /**
   * Signs without fresh per-signature randomness (ML-DSA: `rnd = 0`; SLH-DSA:
   * `opt_rand = PK.seed`), so the same `(sk, msg, ctx)` always yields the same signature.
   *
   * **Intended for known-answer testing (KAT) and reproducibility.** The deterministic variant is
   * permitted by FIPS 204 / FIPS 205, but it drops the hedging randomness that mitigates
   * fault-injection and side-channel attacks on the signing key. Prefer {@link SignatureApi.sign}
   * (hedged) in production.
   */
  signDeterministic(sk: Uint8Array, msg: BytesLike, ctx?: BytesLike): Uint8Array;
  verify(pk: Uint8Array, msg: BytesLike, sig: Uint8Array, ctx?: BytesLike): void;
}

export interface SeededSignatureApi extends SignatureApi {
  /** Length in bytes of the seed accepted by {@link SeededSignatureApi.fromSeed}. */
  readonly SEED_LEN: number;
  /**
   * Derives a key pair deterministically from a `SEED_LEN`-byte seed (ML-DSA: the FIPS 204 `xi`
   * seed; MLDSA65-Ed25519: the 64-byte composite seed).
   *
   * **Hazardous: intended for known-answer testing (KAT).** The seed is equivalent to the signing
   * key: it must come from a CSPRNG, be kept secret and never be reused for another key pair.
   * Anyone who knows or can guess the seed recovers `sk`. Use {@link SignatureApi.keygen} to
   * generate new keys.
   */
  fromSeed(seed: Uint8Array): SigKeyPair;
}

export interface QuantAegisWasmInstance {
  readonly abiVersion: number;
  readonly SecurityPolicy: SecurityPolicyEnum;
  sha3_256(data: BytesLike): Uint8Array;
  /** Takes an integer outLen from 0 to 2,147,483,647. Other lengths throw RangeError. */
  shake256(data: BytesLike, outLen: number): Uint8Array;
  readonly MlKem512: MlKemApi;
  readonly MlKem768: MlKemApi;
  readonly MlKem1024: MlKemApi;
  readonly XWing: KemApi;
  readonly AgileKem: AgileKemApi;
  readonly Envelope: EnvelopeApi;
  readonly MlDsa44: SeededSignatureApi;
  readonly MlDsa65: SeededSignatureApi;
  readonly MlDsa87: SeededSignatureApi;
  readonly MlDsa65Ed25519: SeededSignatureApi;
  readonly SlhDsaShake128f: SignatureApi;
  readonly SlhDsaShake192f: SignatureApi;
  readonly SlhDsaShake256f: SignatureApi;
  readonly hazmat: QuantAegisWasmHazmat;
}

/** Rejects with WebAssembly.LinkError if the module's ABI version is missing or incompatible. */
export function initQuantAegisWasm(
  wasmSource: BufferSource | WebAssembly.Module | Response | PromiseLike<Response>,
): Promise<QuantAegisWasmInstance>;
