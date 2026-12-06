/*
 * QuantAegis (quantaegis-ffi) C ABI Header
 *
 * Licensed under the Apache License, Version 2.0.
 *
 * NOTE: Pre-1.0.0 software — an independent third-party cryptographic audit has
 * not yet been completed; please take this into account when using this header.
 * The maturity stage is tracked in SECURITY.md.
 */

#ifndef QUANTAEGIS_FFI_H
#define QUANTAEGIS_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * ABI Version & Status Codes
 * ========================================================================== */

#define QUANTAEGIS_ABI_VERSION 1u

typedef int32_t quantaegis_status_t;

#define QUANTAEGIS_OK                           ((quantaegis_status_t)0)
#define QUANTAEGIS_ERR_NULL_POINTER             ((quantaegis_status_t)-1)
#define QUANTAEGIS_ERR_INVALID_LENGTH           ((quantaegis_status_t)-2)
#define QUANTAEGIS_ERR_INVALID_ENCAPSULATION_KEY ((quantaegis_status_t)-3)
#define QUANTAEGIS_ERR_INVALID_DECAPSULATION_KEY ((quantaegis_status_t)-4)
#define QUANTAEGIS_ERR_INVALID_CIPHERTEXT       ((quantaegis_status_t)-5)
#define QUANTAEGIS_ERR_RNG_FAILURE              ((quantaegis_status_t)-6)
#define QUANTAEGIS_ERR_INVALID_VERIFYING_KEY    ((quantaegis_status_t)-7)
#define QUANTAEGIS_ERR_INVALID_SIGNING_KEY      ((quantaegis_status_t)-8)
#define QUANTAEGIS_ERR_INVALID_SIGNATURE        ((quantaegis_status_t)-9)
#define QUANTAEGIS_ERR_BUFFER_OVERLAP           ((quantaegis_status_t)-10)
#define QUANTAEGIS_ERR_INTERNAL                 ((quantaegis_status_t)-99)

/* ============================================================================
 * Buffer Contract (applies to every function in this header)
 *
 * Every buffer is passed as a (pointer, length in bytes) pair.
 *
 * [B1] Validity: a non-NULL pointer must be valid for reads (const inputs) or
 *      writes (outputs) of `len` bytes for the duration of the call, and no
 *      other thread may write an input or access an output during the call.
 *      Output-only bytes may be uninitialized on entry.
 *      This is the only precondition the library cannot check; violating it is
 *      undefined behavior. B2-B4 are checked and reported as status codes.
 * [B2] NULL: a pointer may be NULL only where its function says "NULL allowed
 *      if len == 0". Any other NULL returns QUANTAEGIS_ERR_NULL_POINTER.
 * [B3] Lengths: key, seed, ciphertext, shared-secret, signature and digest
 *      buffers must be exactly the documented QUANTAEGIS_*_LEN size. Any length
 *      above PTRDIFF_MAX is rejected. Both return QUANTAEGIS_ERR_INVALID_LENGTH.
 * [B4] No overlap: an output buffer must not overlap any input buffer or any
 *      other output buffer of the same call; this is detected before any buffer
 *      is read or written and returns QUANTAEGIS_ERR_BUFFER_OVERLAP. Input
 *      buffers may overlap each other, and zero-length buffers never overlap.
 *      Exception: the SHA-3 and SHAKE functions allow the output to overlap the
 *      input, including fully in-place hashing.
 * ========================================================================== */

/* ============================================================================
 * Caller-Supplied Randomness and Deterministic Signing (*_keygen_derand,
 * *_encaps_derand, *_keygen_from_seed, *_sign_deterministic)
 *
 * *_keygen_derand, *_encaps_derand and *_keygen_from_seed take their randomness
 * from the caller instead of the OS CSPRNG. The *_keygen_derand and
 * *_encaps_derand declarations are hidden by default and require defining
 * `#define QUANTAEGIS_HAZMAT` before `#include "quantaegis.h"`. They exist for
 * known-answer tests and for re-deriving a key pair from a seed the caller
 * already stores securely. Their security rests entirely on the caller:
 *   - Every value (d, z, seed, the X-Wing sk seed, m, eseed) MUST come from a
 *     CSPRNG and MUST be kept secret.
 *   - A key seed (d and z, seed, the X-Wing sk seed) may be passed again only
 *     to re-derive the same key pair. Never use it for anything else.
 *   - Encapsulation randomness (m, eseed) MUST be fresh for every call: reusing
 *     it yields the same ciphertext and shared secret every time.
 * Prefer the randomized functions (keygen, encaps) in production.
 *
 * *_sign_deterministic takes no randomness: the same key, message and context
 * always give the same signature. The ML-DSA and SLH-DSA variants are the
 * deterministic modes of FIPS 204 / FIPS 205. All of them, including the
 * MLDSA65-Ed25519 composite, give up the per-signature randomness that hardens
 * signing against fault and side-channel attacks. Prefer sign in production.
 * ========================================================================== */

/* ============================================================================
 * Algorithm Byte Size Constants (NIST FIPS 202 / 203 / 204 / 205 & IETF Hybrids)
 * ========================================================================== */

#define QUANTAEGIS_SHA3_256_DIGEST_LEN          32u
#define QUANTAEGIS_SHA3_512_DIGEST_LEN          64u

#define QUANTAEGIS_ML_KEM_SEED_LEN              32u
#define QUANTAEGIS_ML_KEM_SHARED_SECRET_LEN     32u

#define QUANTAEGIS_ML_KEM_512_EK_LEN            800u
#define QUANTAEGIS_ML_KEM_512_DK_LEN            1632u
#define QUANTAEGIS_ML_KEM_512_CT_LEN            768u

#define QUANTAEGIS_ML_KEM_768_EK_LEN            1184u
#define QUANTAEGIS_ML_KEM_768_DK_LEN            2400u
#define QUANTAEGIS_ML_KEM_768_CT_LEN            1088u

#define QUANTAEGIS_ML_KEM_1024_EK_LEN           1568u
#define QUANTAEGIS_ML_KEM_1024_DK_LEN           3168u
#define QUANTAEGIS_ML_KEM_1024_CT_LEN           1568u

#define QUANTAEGIS_XWING_EK_LEN                 1216u
#define QUANTAEGIS_XWING_DK_LEN                 32u
#define QUANTAEGIS_XWING_CT_LEN                 1120u
#define QUANTAEGIS_XWING_ENCAPS_SEED_LEN        64u
#define QUANTAEGIS_XWING_SHARED_SECRET_LEN      32u

#define QUANTAEGIS_ML_DSA_SEED_LEN              32u
#define QUANTAEGIS_ML_DSA_MAX_CTX_LEN           255u

#define QUANTAEGIS_ML_DSA_44_PK_LEN             1312u
#define QUANTAEGIS_ML_DSA_44_SK_LEN             2560u
#define QUANTAEGIS_ML_DSA_44_SIG_LEN            2420u

#define QUANTAEGIS_ML_DSA_65_PK_LEN             1952u
#define QUANTAEGIS_ML_DSA_65_SK_LEN             4032u
#define QUANTAEGIS_ML_DSA_65_SIG_LEN            3309u

#define QUANTAEGIS_ML_DSA_87_PK_LEN             2592u
#define QUANTAEGIS_ML_DSA_87_SK_LEN             4896u
#define QUANTAEGIS_ML_DSA_87_SIG_LEN            4627u

#define QUANTAEGIS_MLDSA65_ED25519_PK_LEN       1984u
#define QUANTAEGIS_MLDSA65_ED25519_SK_LEN       64u
#define QUANTAEGIS_MLDSA65_ED25519_SIG_LEN      3373u

#define QUANTAEGIS_SLH_DSA_SHAKE_128S_PK_LEN    32u
#define QUANTAEGIS_SLH_DSA_SHAKE_128S_SK_LEN    64u
#define QUANTAEGIS_SLH_DSA_SHAKE_128S_SIG_LEN   7856u

#define QUANTAEGIS_SLH_DSA_SHAKE_128F_PK_LEN    32u
#define QUANTAEGIS_SLH_DSA_SHAKE_128F_SK_LEN    64u
#define QUANTAEGIS_SLH_DSA_SHAKE_128F_SIG_LEN   17088u

#define QUANTAEGIS_SLH_DSA_SHAKE_192S_PK_LEN    48u
#define QUANTAEGIS_SLH_DSA_SHAKE_192S_SK_LEN    96u
#define QUANTAEGIS_SLH_DSA_SHAKE_192S_SIG_LEN   16224u

#define QUANTAEGIS_SLH_DSA_SHAKE_192F_PK_LEN    48u
#define QUANTAEGIS_SLH_DSA_SHAKE_192F_SK_LEN    96u
#define QUANTAEGIS_SLH_DSA_SHAKE_192F_SIG_LEN   35664u

#define QUANTAEGIS_SLH_DSA_SHAKE_256S_PK_LEN    64u
#define QUANTAEGIS_SLH_DSA_SHAKE_256S_SK_LEN    128u
#define QUANTAEGIS_SLH_DSA_SHAKE_256S_SIG_LEN   29792u

#define QUANTAEGIS_SLH_DSA_SHAKE_256F_PK_LEN    64u
#define QUANTAEGIS_SLH_DSA_SHAKE_256F_SK_LEN    128u
#define QUANTAEGIS_SLH_DSA_SHAKE_256F_SIG_LEN   49856u

/* ============================================================================
 * Runtime Metadata & Memory Hygiene
 * ========================================================================== */

uint32_t quantaegis_abi_version(void);
const char *quantaegis_version_string(void);
const char *quantaegis_status_message(quantaegis_status_t status);

/* Securely zeroes ptr[0..len). No-op if ptr is NULL, len == 0, or len > PTRDIFF_MAX. */
void quantaegis_zeroize(uint8_t *ptr, size_t len);

/* ============================================================================
 * FIPS 202: SHA-3 & SHAKE XOF
 *
 * input: NULL allowed if input_len == 0.
 * out may overlap input, including fully in-place use such as
 * quantaegis_sha3_256(buf, buf_len, buf, 32): the input is read completely
 * before the output is written (exception to Buffer Contract B4).
 * ========================================================================== */

/* out_len must be QUANTAEGIS_SHA3_256_DIGEST_LEN (32). */
quantaegis_status_t quantaegis_sha3_256(
    const uint8_t *input, size_t input_len,
    uint8_t *out, size_t out_len
);

/* out_len must be QUANTAEGIS_SHA3_512_DIGEST_LEN (64). */
quantaegis_status_t quantaegis_sha3_512(
    const uint8_t *input, size_t input_len,
    uint8_t *out, size_t out_len
);

/* Writes out_len bytes of SHAKE128 output. out: NULL allowed if out_len == 0. */
quantaegis_status_t quantaegis_shake128(
    const uint8_t *input, size_t input_len,
    uint8_t *out, size_t out_len
);

/* Writes out_len bytes of SHAKE256 output. out: NULL allowed if out_len == 0. */
quantaegis_status_t quantaegis_shake256(
    const uint8_t *input, size_t input_len,
    uint8_t *out, size_t out_len
);

/* ============================================================================
 * FIPS 203: ML-KEM-512 (NIST Security Category 1)
 * ========================================================================== */

/*
 * Buffer rules (see Buffer Contract above). No pointer may be NULL.
 * Exact lengths: ek = QUANTAEGIS_ML_KEM_512_EK_LEN, dk = QUANTAEGIS_ML_KEM_512_DK_LEN,
 * ct = QUANTAEGIS_ML_KEM_512_CT_LEN, ss = QUANTAEGIS_ML_KEM_SHARED_SECRET_LEN,
 * d / z / m = QUANTAEGIS_ML_KEM_SEED_LEN.
 *   keygen:        outputs ek_out, dk_out
 *   keygen_derand: inputs d, z;   outputs ek_out, dk_out
 *   encaps:        input ek;      outputs ct_out, ss_out
 *   encaps_derand: inputs ek, m;  outputs ct_out, ss_out
 *   decaps:        inputs dk, ct; output ss_out
 *   validate_ek, validate_dk: input only
 * No output may overlap an input or another output of the same call
 * (QUANTAEGIS_ERR_BUFFER_OVERLAP).
 */

quantaegis_status_t quantaegis_ml_kem_512_keygen(
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_ml_kem_512_keygen_derand(
    const uint8_t *d, size_t d_len,
    const uint8_t *z, size_t z_len,
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);
#endif

quantaegis_status_t quantaegis_ml_kem_512_encaps(
    const uint8_t *ek, size_t ek_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_ml_kem_512_encaps_derand(
    const uint8_t *ek, size_t ek_len,
    const uint8_t *m, size_t m_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);
#endif

quantaegis_status_t quantaegis_ml_kem_512_decaps(
    const uint8_t *dk, size_t dk_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

quantaegis_status_t quantaegis_ml_kem_512_validate_ek(const uint8_t *ek, size_t ek_len);
quantaegis_status_t quantaegis_ml_kem_512_validate_dk(const uint8_t *dk, size_t dk_len);

/* ============================================================================
 * FIPS 203: ML-KEM-768 (NIST Security Category 3)
 * ========================================================================== */

/*
 * Same buffer rules as ML-KEM-512 above, with the QUANTAEGIS_ML_KEM_768_* lengths.
 */

quantaegis_status_t quantaegis_ml_kem_768_keygen(
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_ml_kem_768_keygen_derand(
    const uint8_t *d, size_t d_len,
    const uint8_t *z, size_t z_len,
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);
#endif

quantaegis_status_t quantaegis_ml_kem_768_encaps(
    const uint8_t *ek, size_t ek_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_ml_kem_768_encaps_derand(
    const uint8_t *ek, size_t ek_len,
    const uint8_t *m, size_t m_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);
#endif

quantaegis_status_t quantaegis_ml_kem_768_decaps(
    const uint8_t *dk, size_t dk_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

quantaegis_status_t quantaegis_ml_kem_768_validate_ek(const uint8_t *ek, size_t ek_len);
quantaegis_status_t quantaegis_ml_kem_768_validate_dk(const uint8_t *dk, size_t dk_len);

/* ============================================================================
 * FIPS 203: ML-KEM-1024 (NIST Security Category 5)
 * ========================================================================== */

/*
 * Same buffer rules as ML-KEM-512 above, with the QUANTAEGIS_ML_KEM_1024_* lengths.
 */

quantaegis_status_t quantaegis_ml_kem_1024_keygen(
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_ml_kem_1024_keygen_derand(
    const uint8_t *d, size_t d_len,
    const uint8_t *z, size_t z_len,
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);
#endif

quantaegis_status_t quantaegis_ml_kem_1024_encaps(
    const uint8_t *ek, size_t ek_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_ml_kem_1024_encaps_derand(
    const uint8_t *ek, size_t ek_len,
    const uint8_t *m, size_t m_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);
#endif

quantaegis_status_t quantaegis_ml_kem_1024_decaps(
    const uint8_t *dk, size_t dk_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

quantaegis_status_t quantaegis_ml_kem_1024_validate_ek(const uint8_t *ek, size_t ek_len);
quantaegis_status_t quantaegis_ml_kem_1024_validate_dk(const uint8_t *dk, size_t dk_len);

/* ============================================================================
 * CFRG X-Wing Hybrid KEM (ML-KEM-768 + X25519)
 * ========================================================================== */

/*
 * Buffer rules (see Buffer Contract above). No pointer may be NULL.
 * Exact lengths: ek = QUANTAEGIS_XWING_EK_LEN, dk and keygen_derand sk =
 * QUANTAEGIS_XWING_DK_LEN, ct = QUANTAEGIS_XWING_CT_LEN,
 * ss = QUANTAEGIS_XWING_SHARED_SECRET_LEN, eseed = QUANTAEGIS_XWING_ENCAPS_SEED_LEN.
 *   keygen:        outputs ek_out, dk_out
 *   keygen_derand: input sk;          outputs ek_out, dk_out
 *   encaps:        input ek;          outputs ct_out, ss_out
 *   encaps_derand: inputs ek, eseed;  outputs ct_out, ss_out
 *   decaps:        inputs dk, ct;     output ss_out
 *   validate_ek:   input only
 * No output may overlap an input or another output of the same call
 * (QUANTAEGIS_ERR_BUFFER_OVERLAP).
 */

quantaegis_status_t quantaegis_xwing_keygen(
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_xwing_keygen_derand(
    const uint8_t *sk, size_t sk_len,
    uint8_t *ek_out, size_t ek_len,
    uint8_t *dk_out, size_t dk_len
);
#endif

quantaegis_status_t quantaegis_xwing_encaps(
    const uint8_t *ek, size_t ek_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

#ifdef QUANTAEGIS_HAZMAT
quantaegis_status_t quantaegis_xwing_encaps_derand(
    const uint8_t *ek, size_t ek_len,
    const uint8_t *eseed, size_t eseed_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);
#endif

quantaegis_status_t quantaegis_xwing_decaps(
    const uint8_t *dk, size_t dk_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_len
);

quantaegis_status_t quantaegis_xwing_validate_ek(const uint8_t *ek, size_t ek_len);

/* ============================================================================
 * FIPS 204: ML-DSA-44 / ML-DSA-65 / ML-DSA-87 Digital Signatures
 * ========================================================================== */

/*
 * Buffer rules (see Buffer Contract above).
 * Exact lengths: pk / sk / sig = QUANTAEGIS_ML_DSA_<44|65|87>_PK_LEN / _SK_LEN /
 * _SIG_LEN, seed = QUANTAEGIS_ML_DSA_SEED_LEN.
 * Functions:
 *   keygen:           outputs pk_out, sk_out
 *   keygen_from_seed: input seed; outputs pk_out, sk_out
 *   sign, sign_deterministic: inputs sk, msg, ctx; output sig_out
 *   verify:           inputs pk, msg, ctx, sig (no outputs)
 * msg: NULL allowed if msg_len == 0. ctx: NULL allowed if ctx_len == 0;
 * ctx_len must not exceed 255. All other pointers must be non-NULL.
 * No output may overlap an input or another output of the same call
 * (QUANTAEGIS_ERR_BUFFER_OVERLAP); inputs (e.g. msg and ctx) may overlap.
 */

quantaegis_status_t quantaegis_ml_dsa_44_keygen(
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_ml_dsa_44_keygen_from_seed(
    const uint8_t *seed, size_t seed_len,
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_ml_dsa_44_sign(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_44_sign_deterministic(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_44_verify(
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *sig, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_65_keygen(
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_ml_dsa_65_keygen_from_seed(
    const uint8_t *seed, size_t seed_len,
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_ml_dsa_65_sign(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_65_sign_deterministic(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_65_verify(
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *sig, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_87_keygen(
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_ml_dsa_87_keygen_from_seed(
    const uint8_t *seed, size_t seed_len,
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_ml_dsa_87_sign(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_87_sign_deterministic(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_ml_dsa_87_verify(
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *sig, size_t sig_len
);

/* ============================================================================
 * IETF LAMPS Composite Hybrid Signature: MLDSA65-Ed25519-SHA512
 * ========================================================================== */

/*
 * Buffer rules (see Buffer Contract above).
 * Exact lengths: pk / sk / sig = QUANTAEGIS_MLDSA65_ED25519_PK_LEN / _SK_LEN /
 * _SIG_LEN; keygen_from_seed seed = QUANTAEGIS_MLDSA65_ED25519_SK_LEN.
 * Functions:
 *   keygen:           outputs pk_out, sk_out
 *   keygen_from_seed: input seed; outputs pk_out, sk_out
 *   sign, sign_deterministic: inputs sk, msg, ctx; output sig_out
 *   verify:           inputs pk, msg, ctx, sig (no outputs)
 * msg: NULL allowed if msg_len == 0. ctx: NULL allowed if ctx_len == 0;
 * ctx_len must not exceed 255. All other pointers must be non-NULL.
 * No output may overlap an input or another output of the same call
 * (QUANTAEGIS_ERR_BUFFER_OVERLAP); inputs (e.g. msg and ctx) may overlap.
 */

quantaegis_status_t quantaegis_mldsa65_ed25519_keygen(
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_mldsa65_ed25519_keygen_from_seed(
    const uint8_t *seed, size_t seed_len,
    uint8_t *pk_out, size_t pk_len,
    uint8_t *sk_out, size_t sk_len
);

quantaegis_status_t quantaegis_mldsa65_ed25519_sign(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_mldsa65_ed25519_sign_deterministic(
    const uint8_t *sk, size_t sk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len
);

quantaegis_status_t quantaegis_mldsa65_ed25519_verify(
    const uint8_t *pk, size_t pk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *sig, size_t sig_len
);

/* ============================================================================
 * FIPS 205: SLH-DSA-SHAKE (128s/f, 192s/f, 256s/f)
 * ========================================================================== */

/*
 * Buffer rules (see Buffer Contract above).
 * Exact lengths: pk / sk / sig = QUANTAEGIS_SLH_DSA_SHAKE_<set>_PK_LEN / _SK_LEN /
 * _SIG_LEN for the parameter set in the function name.
 * Functions:
 *   keygen:           outputs pk_out, sk_out
 *   sign, sign_deterministic: inputs sk, msg, ctx; output sig_out
 *   verify:           inputs pk, msg, ctx, sig (no outputs)
 * msg: NULL allowed if msg_len == 0. ctx: NULL allowed if ctx_len == 0;
 * ctx_len must not exceed 255. All other pointers must be non-NULL.
 * No output may overlap an input or another output of the same call
 * (QUANTAEGIS_ERR_BUFFER_OVERLAP); inputs (e.g. msg and ctx) may overlap.
 */

quantaegis_status_t quantaegis_slh_dsa_shake_128s_keygen(uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
quantaegis_status_t quantaegis_slh_dsa_shake_128s_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_128s_sign_deterministic(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_128s_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

quantaegis_status_t quantaegis_slh_dsa_shake_128f_keygen(uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
quantaegis_status_t quantaegis_slh_dsa_shake_128f_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_128f_sign_deterministic(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_128f_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

quantaegis_status_t quantaegis_slh_dsa_shake_192s_keygen(uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
quantaegis_status_t quantaegis_slh_dsa_shake_192s_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_192s_sign_deterministic(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_192s_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

quantaegis_status_t quantaegis_slh_dsa_shake_192f_keygen(uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
quantaegis_status_t quantaegis_slh_dsa_shake_192f_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_192f_sign_deterministic(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_192f_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

quantaegis_status_t quantaegis_slh_dsa_shake_256s_keygen(uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
quantaegis_status_t quantaegis_slh_dsa_shake_256s_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_256s_sign_deterministic(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_256s_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

quantaegis_status_t quantaegis_slh_dsa_shake_256f_keygen(uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
quantaegis_status_t quantaegis_slh_dsa_shake_256f_sign(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_256f_sign_deterministic(const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_len);
quantaegis_status_t quantaegis_slh_dsa_shake_256f_verify(const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* QUANTAEGIS_FFI_H */
