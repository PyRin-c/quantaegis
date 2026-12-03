export type BytesLike = Uint8Array | string;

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
  decaps(dk: Uint8Array, ct: Uint8Array): Uint8Array;
}

export interface XWingApi extends KemApi {
  readonly ENCAPS_SEED_LEN: 64;
  keygenDerand(skSeed: Uint8Array): KemKeyPair;
  encapsDerand(ek: Uint8Array, eseed: Uint8Array): KemEncapsResult;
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
  signDeterministic(sk: Uint8Array, msg: BytesLike, ctx?: BytesLike): Uint8Array;
  verify(pk: Uint8Array, msg: BytesLike, sig: Uint8Array, ctx?: BytesLike): void;
}

export interface SeededSignatureApi extends SignatureApi {
  readonly SEED_LEN: number;
  fromSeed(seed: Uint8Array): SigKeyPair;
}

export interface QuantAegisWasmInstance {
  readonly abiVersion: number;
  sha3_256(data: BytesLike): Uint8Array;
  shake256(data: BytesLike, outLen: number): Uint8Array;
  readonly MlKem512: KemApi;
  readonly MlKem768: KemApi;
  readonly MlKem1024: KemApi;
  readonly XWing: XWingApi;
  readonly MlDsa44: SeededSignatureApi;
  readonly MlDsa65: SeededSignatureApi;
  readonly MlDsa87: SeededSignatureApi;
  readonly MlDsa65Ed25519: SeededSignatureApi;
  readonly SlhDsaShake128f: SignatureApi;
  readonly SlhDsaShake192f: SignatureApi;
  readonly SlhDsaShake256f: SignatureApi;
}

export function initQuantAegisWasm(
  wasmSource: BufferSource | WebAssembly.Module,
): Promise<QuantAegisWasmInstance>;
