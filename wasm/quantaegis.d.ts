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

export type KidModeName = "omit" | "derived" | "explicit";

export interface EnvelopeHeader {
  readonly version: number;
  readonly kem: KemAlgorithmName;
  readonly aead: AeadAlgorithmName;
  readonly kemCtLen: number;
}

export interface DetailedEnvelopeHeader extends EnvelopeHeader {
  readonly flags: number;
  /** Unauthenticated 16-byte Key ID (`kid`), or `null` when absent. */
  readonly kid: Uint8Array | null;
}

export interface EnvelopeSealOptions {
  readonly aad?: BytesLike;
  readonly aead?: AeadAlgorithmInput;
  readonly policy?: SecurityPolicyName;
}

export interface EnvelopeSealV2Options extends EnvelopeSealOptions {
  readonly kidMode?: KidModeName;
  readonly kid?: Uint8Array;
  readonly requireKid?: boolean;
  readonly maxPlaintextLen?: number;
  readonly maxAadLen?: number;
}

export interface EnvelopeOpenOptions {
  readonly aad?: BytesLike;
  readonly policy?: SecurityPolicyName;
}

export interface EnvelopeAutoOpenOptions extends EnvelopeOpenOptions {
  readonly allowV1?: boolean;
  readonly allowV2?: boolean;
  readonly allowedAead?: AeadAlgorithmInput | null;
  readonly requireKid?: boolean;
  readonly maxPlaintextLen?: number;
  readonly maxAadLen?: number;
}

export interface EnvelopeKeyringOpenOptions extends EnvelopeOpenOptions {
  readonly ignoreUnknownAlgorithms?: boolean;
  readonly maxAttempts?: number;
}

export interface KemKeyringCreateOptions {
  readonly maxAttempts?: number;
}

export interface KemKeyringAddOptions {
  readonly policy?: SecurityPolicyName;
  readonly kidMode?: KidModeName;
  readonly kid?: Uint8Array;
  readonly ignoreUnknownAlgorithms?: boolean;
}

export interface KemKeyringAddResult {
  readonly skipped: boolean;
  readonly algorithm: KemAlgorithmName | null;
  readonly kid: Uint8Array | null;
}

export interface KemKeyringOpenResult {
  readonly plaintext: Uint8Array;
  readonly version: number;
  readonly kem: KemAlgorithmName;
  readonly aead: AeadAlgorithmName;
  readonly keyIndex: number;
  readonly attempts: number;
  readonly hasKid: boolean;
}

export interface EnvelopeStreamSealOptions {
  readonly aad?: BytesLike;
  readonly aead?: AeadAlgorithmName;
  readonly policy?: SecurityPolicyName;
  readonly kidMode?: KidModeName;
  readonly kid?: Uint8Array;
  readonly requireKid?: boolean;
  readonly allowedAead?: AeadAlgorithmName;
  readonly maxTotalPlaintextLen?: number;
  readonly maxAadLen?: number;
}

export interface EnvelopeStreamOpenOptions {
  readonly aad?: BytesLike;
  readonly policy?: SecurityPolicyName;
  readonly allowedAead?: AeadAlgorithmName;
  readonly requireKid?: boolean;
  readonly maxTotalPlaintextLen?: number;
  readonly maxAadLen?: number;
}

export interface StreamOpenOutcome {
  readonly version: number;
  readonly kem: KemAlgorithmName;
  readonly aead: AeadAlgorithmName;
  readonly keyIndex: number;
  readonly attempts: number;
  readonly hasKid: boolean;
  readonly totalPlaintextLen: number;
  readonly recordCount: number;
}

export interface EnvelopeStreamSealerHandle {
  /** Stream `H || C[32]` prefix bytes to emit before any records from `push()` / `finish()`. */
  readonly prefix: Uint8Array;
  push(plaintext: BytesLike): Uint8Array;
  finish(): Uint8Array;
  /** Zeroizes and frees the WASM stream sealer handle. */
  close(): void;
}

export interface EnvelopeStreamOpenerHandle {
  /**
   * Feeds ciphertext record bytes and returns provisional authenticated plaintext bytes.
   * Do not commit output durably until `finish()` succeeds (confirming EOF and zero trailing bytes).
   */
  push(ciphertext: Uint8Array): Uint8Array;
  finish(): StreamOpenOutcome;
  /** Zeroizes and frees the WASM stream opener handle. */
  close(): void;
}

export interface KemKeyringHandle {
  readonly size: number;
  addKey(secretKey: Uint8Array, options?: KemKeyringAddOptions): KemKeyringAddResult;
  open(envelope: Uint8Array, options?: EnvelopeAutoOpenOptions): Uint8Array;
  openWithMetadata(envelope: Uint8Array, options?: EnvelopeAutoOpenOptions): KemKeyringOpenResult;
  /** Opens a QAEN v2 stream from its `H || C[32]` prefix using this indexed keyring handle. */
  openStream(prefix: Uint8Array, options?: EnvelopeStreamOpenOptions): EnvelopeStreamOpenerHandle;
  /** Zeroizes and frees all keys held by this WASM keyring handle. */
  close(): void;
}

export interface EnvelopeApi {
  readonly STREAM_CHUNK_LEN: 1048576;
  readonly DEFAULT_MAX_STREAM_PLAINTEXT_LEN: 4294967296;
  readonly HARD_MAX_STREAM_PLAINTEXT_LEN: 68719476736;
  generateKeypair(options?: AgileKemKeygenOptions): AgileKemKeyPair;
  /** Inspects a `QAEN` v1/v2 header without decrypting. Values are unauthenticated until `open` succeeds. */
  inspect(envelope: Uint8Array): EnvelopeHeader;
  /** Inspects detailed (unauthenticated) `QAEN` v1/v2 header fields including `flags` and optional `kid`. */
  inspectDetailed(envelope: Uint8Array): DetailedEnvelopeHeader;
  /** Returns the exact `H || C[32]` prefix byte length once 11 bytes are available, or `null` if more bytes are needed. */
  streamPrefixLen(buf: Uint8Array): number | null;
  /** Inspects unauthenticated metadata from a QAEN v2 streaming header (`H` or `H || C || ...`). */
  inspectStreamHeader(buf: Uint8Array): DetailedEnvelopeHeader;
  /** Computes the deterministic 16-byte QAEN v2 Key ID from a `QAPK` wire public key. */
  deriveKid(publicKey: Uint8Array, options?: PolicyOptions): Uint8Array;
  /** Computes the deterministic 16-byte QAEN v2 Key ID from a `QASK` wire secret key. */
  deriveKidFromSecret(secretKey: Uint8Array, options?: PolicyOptions): Uint8Array;
  /** Seals `plaintext` into a `QAEN` v1 envelope (`AES-256-GCM` or `ChaCha20-Poly1305`) synchronously inside WASM. */
  seal(publicKey: Uint8Array, plaintext: BytesLike, options?: EnvelopeSealOptions): Uint8Array;
  /** Seals `plaintext` into a `QAEN` v2 one-shot envelope with explicit recipient-key binding, commitment, and optional `kid`. */
  sealV2(publicKey: Uint8Array, plaintext: BytesLike, options?: EnvelopeSealV2Options): Uint8Array;
  /** Opens a `QAEN` v1 or v2 envelope synchronously inside WASM. */
  open(secretKey: Uint8Array, envelope: Uint8Array, options?: EnvelopeOpenOptions): Uint8Array;
  /** Opens a `QAEN` v1 or v2 envelope enforcing version, AEAD, `kid`, and size options prior to decapsulation. */
  openAuto(secretKey: Uint8Array, envelope: Uint8Array, options?: EnvelopeAutoOpenOptions): Uint8Array;
  /** Attempts decryption across a rotation keyring of `QASK` wire keys (attempt-bounded, optional unknown-algorithm skip). */
  openWithKeyring(
    secretKeys: Iterable<Uint8Array>,
    envelope: Uint8Array,
    options?: EnvelopeKeyringOpenOptions,
  ): Uint8Array;
  /** Creates an indexed WASM `KemKeyring` handle supporting O(1) QAEN v2 `kid` lookup and explicit `close()` zeroization. */
  createKeyring(options?: KemKeyringCreateOptions): KemKeyringHandle;
  /** Creates a WASM QAEN v2 streaming sealer handle (`push` -> `finish` / `close`). */
  createStreamSealer(publicKey: Uint8Array, options?: EnvelopeStreamSealOptions): EnvelopeStreamSealerHandle;
  /** Creates a WASM QAEN v2 streaming opener handle from a `QASK` wire secret key and `H || C[32]` prefix. */
  createStreamOpener(
    secretKey: Uint8Array,
    prefix: Uint8Array,
    options?: EnvelopeStreamOpenOptions,
  ): EnvelopeStreamOpenerHandle;
  /** Creates a Web Streams `TransformStream` that encrypts incoming `Uint8Array` chunks into a QAEN v2 stream. */
  createSealTransformStream(
    publicKey: Uint8Array,
    options?: EnvelopeStreamSealOptions,
  ): TransformStream<BytesLike, Uint8Array>;
  /**
   * Creates a Web Streams `TransformStream` that decrypts a QAEN v2 stream using a `QASK` key or
   * indexed `KemKeyringHandle`. Emitted chunks are provisional until stream flush completes without error.
   */
  createOpenTransformStream(
    secretKeyOrKeyring: Uint8Array | KemKeyringHandle,
    options?: EnvelopeStreamOpenOptions,
  ): TransformStream<Uint8Array, Uint8Array>;
}

export type HpkeSuiteName =
  | "ML-KEM-768/HKDF-SHA256/AES-256-GCM"
  | "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM";

export interface HpkeBaseOptions {
  readonly suite?: HpkeSuiteName | string;
  readonly info?: BytesLike;
  readonly aad?: BytesLike;
  readonly policy?: SecurityPolicyName;
}

export interface HpkeSealResult {
  readonly enc: Uint8Array;
  readonly ctTag: Uint8Array;
}

export interface HpkeBaseApi {
  readonly SUITE_ML_KEM_768: "ML-KEM-768/HKDF-SHA256/AES-256-GCM";
  readonly SUITE_MLKEM768_X25519: "MLKEM768-X25519/HKDF-SHA256/AES-256-GCM";
  seal(publicKey: Uint8Array, plaintext: BytesLike, options?: HpkeBaseOptions): HpkeSealResult;
  open(secretKey: Uint8Array, enc: Uint8Array, ctTag: Uint8Array, options?: HpkeBaseOptions): Uint8Array;
  sealConcat(publicKey: Uint8Array, plaintext: BytesLike, options?: HpkeBaseOptions): Uint8Array;
  openConcat(secretKey: Uint8Array, combined: Uint8Array, options?: HpkeBaseOptions): Uint8Array;
}

export type CmsContentAeadName = "aes-128-gcm" | "aes-256-gcm" | "AES-128-GCM" | "AES-256-GCM";
export type CmsWrapName = "aes-128-kw" | "aes-256-kw" | "AES-128-KW" | "AES-256-KW";

export interface CmsRecipientInput {
  /** Recipient ML-KEM public key (`QAPK` wire bytes or RFC 9935 SPKI DER). */
  readonly publicKey: Uint8Array;
  /** Recipient `subjectKeyIdentifier` bytes. */
  readonly ski: Uint8Array;
  /** Optional RFC 9629 `UserKeyingMaterial` bound into KDF `CMSORIforKEMOtherInfo`. */
  readonly ukm?: BytesLike;
  /** Optional RFC 3394 key-wrap override (`aes-128-kw` or `aes-256-kw`). */
  readonly wrap?: CmsWrapName;
}

export interface CmsEncryptOptions {
  readonly contentAead?: CmsContentAeadName;
  readonly policy?: SecurityPolicyName;
  readonly authAttrsDer?: Uint8Array;
  readonly maxPlaintextLen?: number;
  readonly maxRecipients?: number;
}

export interface CmsDecryptOptions {
  readonly expectedSki?: Uint8Array;
  readonly policy?: SecurityPolicyName;
  readonly maxPlaintextLen?: number;
  readonly maxRecipients?: number;
}

export interface CmsDecryptResult {
  readonly plaintext: Uint8Array;
  readonly contentAead: "AES-128-GCM" | "AES-256-GCM";
  readonly kem: KemAlgorithmName;
  readonly wrap: "AES-128-KW" | "AES-256-KW";
  readonly recipientIndex: number;
  readonly hasUkm: boolean;
  readonly hasAuthAttrs: boolean;
}

export interface CmsApi {
  encrypt(
    recipients: readonly CmsRecipientInput[],
    plaintext: BytesLike,
    options?: CmsEncryptOptions,
  ): Uint8Array;
  encryptPem(
    recipients: readonly CmsRecipientInput[],
    plaintext: BytesLike,
    options?: CmsEncryptOptions,
  ): string;
  encodePem(der: Uint8Array): string;
  decodePem(pem: string): Uint8Array;
  decrypt(secretKey: Uint8Array, cmsDer: Uint8Array, options?: CmsDecryptOptions): CmsDecryptResult;
  decryptPem(secretKey: Uint8Array, cmsPem: string, options?: CmsDecryptOptions): CmsDecryptResult;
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
  readonly HpkeBase: HpkeBaseApi;
  readonly Cms: CmsApi;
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
