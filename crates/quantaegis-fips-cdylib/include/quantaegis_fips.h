/*
 * QuantAegis FIPS 140-3 Level 1 Cryptographic Module C11 ABI (`libquantaegis_fips.so`)
 *
 * Copyright (c) QuantAegis Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Target Operating Environment: Linux x86_64 LP64 GNU (`x86_64-unknown-linux-gnu`)
 *
 * Lifecycle & Concurrency Contract:
 *   1. No cryptographic ELF constructor runs at `dlopen()` time. Call `quantaegis_fips_init()`
 *      explicitly before invoking any cryptographic service.
 *   2. The shared library is linked with `-Wl,-z,now -Wl,-z,relro -Wl,-z,nodelete` (process-lifetime
 *      residency). `dlclose()` will not unmap the singleton or reset terminal `ErrorState`.
 *   3. Post-`fork()` child processes are rejected before mutex acquisition via a dual
 *      `MADV_WIPEONFORK` + PID guard (`QUANTAEGIS_FIPS_ERR_FORK_DETECTED`). Pre-init `fork()`
 *      (prior to any call that claims the singleton) allows the child to initialize independently.
 *      Only POSIX `fork()` and `pthread_create()` are supported (shared-address-space `clone(CLONE_VM)`
 *      without `CLONE_THREAD`, e.g., calling module APIs between `vfork()` and `exec()`, is
 *      unsupported). Parent `AF_ALG` sockets use `SOCK_CLOEXEC`; callers performing a non-`exec`
 *      `fork()` after initialization MUST quiesce all threads calling module APIs and call
 *      `quantaegis_fips_zeroize_all()` beforehand so child processes do not retain parent sockets.
 *   4. All output buffers MUST be non-overlapping with all input buffers and with each other.
 *   5. For `quantaegis_fips_ml_kem_decaps_ephemeral()`, ANY malformed ciphertext length or NULL
 *      ciphertext pointer (including `(NULL, 0)`, `(NULL, >0)`, `ct_len > SIZE_MAX/2`, or wrong
 *      `ct_len`) STILL consumes and zeroizes the ephemeral key handle (SP 800-227 Section 4.2
 *      single-use enforcement). Uninitialized C output buffers are valid; outputs are written only
 *      on success.
 *   6. IG 2.4.C explicit indicator: `status.approved_mode == 1` ONLY when `state ==
 *      QUANTAEGIS_FIPS_STATE_OPERATIONAL_APPROVED` AND `version.fips_submission_build == 1`.
 *      Non-submission builds (`dev-os-getrandom`) ALWAYS report `approved_mode == 0`.
 *   7. Do not issue `pthread_cancel` against threads executing inside this library; all internal
 *      Linux I/O invokes non-cancellable syscalls, and cancellation points are not defined here.
 */

#ifndef QUANTAEGIS_FIPS_H
#define QUANTAEGIS_FIPS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QUANTAEGIS_FIPS_ABI_VERSION 1u

/* ============================================================================
 * Status / Error Codes (`int32_t`)
 * ============================================================================ */
#define QUANTAEGIS_FIPS_OK                         0
#define QUANTAEGIS_FIPS_ERR_INVALID_ARG           (-1)
#define QUANTAEGIS_FIPS_ERR_INVALID_LENGTH        (-2)
#define QUANTAEGIS_FIPS_ERR_INVALID_ENCODING      (-3)
#define QUANTAEGIS_FIPS_ERR_INVALID_SIGNATURE     (-4)
#define QUANTAEGIS_FIPS_ERR_CONTEXT_TOO_LONG      (-5)
#define QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION      (-6)
#define QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED      (-7)
#define QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE (-8)
#define QUANTAEGIS_FIPS_ERR_FORK_DETECTED         (-9)
#define QUANTAEGIS_FIPS_ERR_ENTROPY_FAILED        (-10)
#define QUANTAEGIS_FIPS_ERR_PCT_FAILED            (-11)
#define QUANTAEGIS_FIPS_ERR_ALLOC_FAILED          (-12)

/* ============================================================================
 * Module FSM States (`quantaegis_fips_status_t.state`)
 * ============================================================================ */
#define QUANTAEGIS_FIPS_STATE_UNINITIALIZED        0u
#define QUANTAEGIS_FIPS_STATE_PRE_OP_SELF_TEST     1u
#define QUANTAEGIS_FIPS_STATE_OPERATIONAL_APPROVED 2u
#define QUANTAEGIS_FIPS_STATE_ZEROIZED             3u
#define QUANTAEGIS_FIPS_STATE_ERROR                4u

/* ============================================================================
 * Algorithm Parameter Set IDs & Exact Buffer Sizes
 * ============================================================================ */
#define QUANTAEGIS_FIPS_SHA256_LEN      32u
#define QUANTAEGIS_FIPS_SHA3_256_LEN    32u
#define QUANTAEGIS_FIPS_SHA3_512_LEN    64u
#define QUANTAEGIS_FIPS_HMAC_SHA256_LEN 32u
#define QUANTAEGIS_FIPS_SHARED_SECRET_LEN 32u
#define QUANTAEGIS_FIPS_MAX_CTX_LEN     255u

/* FIPS 203 ML-KEM */
#define QUANTAEGIS_FIPS_ML_KEM_512  1u
#define QUANTAEGIS_FIPS_ML_KEM_768  2u
#define QUANTAEGIS_FIPS_ML_KEM_1024 3u

#define QUANTAEGIS_FIPS_KEM_USAGE_STATIC    1u
#define QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL 2u

#define QUANTAEGIS_FIPS_ML_KEM_512_EK_LEN  800u
#define QUANTAEGIS_FIPS_ML_KEM_512_CT_LEN  768u
#define QUANTAEGIS_FIPS_ML_KEM_768_EK_LEN  1184u
#define QUANTAEGIS_FIPS_ML_KEM_768_CT_LEN  1088u
#define QUANTAEGIS_FIPS_ML_KEM_1024_EK_LEN 1568u
#define QUANTAEGIS_FIPS_ML_KEM_1024_CT_LEN 1568u

/* FIPS 204 ML-DSA */
#define QUANTAEGIS_FIPS_ML_DSA_44 1u
#define QUANTAEGIS_FIPS_ML_DSA_65 2u
#define QUANTAEGIS_FIPS_ML_DSA_87 3u

#define QUANTAEGIS_FIPS_ML_DSA_44_VK_LEN  1312u
#define QUANTAEGIS_FIPS_ML_DSA_44_SIG_LEN 2420u
#define QUANTAEGIS_FIPS_ML_DSA_65_VK_LEN  1952u
#define QUANTAEGIS_FIPS_ML_DSA_65_SIG_LEN 3309u
#define QUANTAEGIS_FIPS_ML_DSA_87_VK_LEN  2592u
#define QUANTAEGIS_FIPS_ML_DSA_87_SIG_LEN 4627u

/* FIPS 205 SLH-DSA (SHAKE parameter sets) */
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128S 1u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F 2u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192S 3u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192F 4u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256S 5u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F 6u

#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128S_VK_LEN  32u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128S_SIG_LEN 7856u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F_VK_LEN  32u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_128F_SIG_LEN 17088u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192S_VK_LEN  48u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192S_SIG_LEN 16224u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192F_VK_LEN  48u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_192F_SIG_LEN 35664u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256S_VK_LEN  64u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256S_SIG_LEN 29792u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_VK_LEN  64u
#define QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_SIG_LEN 49856u

/* ============================================================================
 * Wire Structures
 * ============================================================================ */

/** Opaque 24-byte handle referencing a module-owned SSP (treat as opaque). */
typedef struct {
    uint32_t table_id;
    uint32_t slot;
    uint64_t generation;
    uint8_t  algorithm;
    uint8_t  usage;
    uint8_t  reserved[6];
} quantaegis_fips_handle_t;

/** Current module FSM status & IG 2.4.C approved-mode indicator. */
typedef struct {
    uint32_t state;
    uint8_t  approved_mode;
    uint8_t  reserved[3];
    size_t   active_handles;
} quantaegis_fips_status_t;

/** Static caller-owned module version & RBG profile metadata. */
typedef struct {
    uint32_t abi_version;
    uint8_t  security_level;
    uint8_t  fips_submission_build;
    uint16_t reserved;
    char     name[64];
    char     version[32];
    char     rbg_profile[96];
} quantaegis_fips_version_t;

/* ============================================================================
 * Management Services (8 symbols)
 * ============================================================================ */

uint32_t quantaegis_fips_abi_version(void);
int32_t  quantaegis_fips_init(void);
int32_t  quantaegis_fips_show_status(quantaegis_fips_status_t *status_out);
int32_t  quantaegis_fips_show_version(quantaegis_fips_version_t *version_out);
int32_t  quantaegis_fips_zeroize_all(void);
int32_t  quantaegis_fips_destroy_handle(quantaegis_fips_handle_t handle);
int32_t  quantaegis_fips_perform_self_test(void);
int32_t  quantaegis_fips_perform_full_self_test(void);

/* ============================================================================
 * Approved Hash & XOF Services (5 symbols)
 * ============================================================================ */

int32_t quantaegis_fips_sha256(
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len);

int32_t quantaegis_fips_sha3_256(
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len);

int32_t quantaegis_fips_sha3_512(
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len);

int32_t quantaegis_fips_shake128(
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len);

int32_t quantaegis_fips_shake256(
    const uint8_t *msg, size_t msg_len,
    uint8_t *out, size_t out_len);

/* ============================================================================
 * Approved HMAC-SHA-256 Services (3 symbols)
 * ============================================================================ */

int32_t quantaegis_fips_hmac_sha256_keygen(quantaegis_fips_handle_t *handle_out);

int32_t quantaegis_fips_hmac_sha256_mac(
    quantaegis_fips_handle_t handle,
    const uint8_t *msg, size_t msg_len,
    uint8_t *tag_out, size_t tag_len);

int32_t quantaegis_fips_hmac_sha256_verify(
    quantaegis_fips_handle_t handle,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *tag, size_t tag_len);

/* ============================================================================
 * Approved FIPS 203 / SP 800-227 ML-KEM Services (4 symbols)
 * ============================================================================ */

int32_t quantaegis_fips_ml_kem_keygen(
    uint32_t param, uint32_t usage,
    uint8_t *ek_out, size_t ek_len,
    quantaegis_fips_handle_t *handle_out);

int32_t quantaegis_fips_ml_kem_encaps(
    uint32_t param,
    const uint8_t *ek, size_t ek_len,
    uint8_t *ct_out, size_t ct_len,
    uint8_t *ss_out, size_t ss_len);

int32_t quantaegis_fips_ml_kem_decaps(
    quantaegis_fips_handle_t handle,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_len);

int32_t quantaegis_fips_ml_kem_decaps_ephemeral(
    quantaegis_fips_handle_t handle,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_len);

/* ============================================================================
 * Approved FIPS 204 ML-DSA Services (3 symbols)
 * ============================================================================ */

int32_t quantaegis_fips_ml_dsa_keygen(
    uint32_t param,
    uint8_t *vk_out, size_t vk_len,
    quantaegis_fips_handle_t *handle_out);

int32_t quantaegis_fips_ml_dsa_sign(
    quantaegis_fips_handle_t handle,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len);

int32_t quantaegis_fips_ml_dsa_verify(
    uint32_t param,
    const uint8_t *vk, size_t vk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *sig, size_t sig_len);

/* ============================================================================
 * Approved FIPS 205 SLH-DSA Services (3 symbols)
 * ============================================================================ */

int32_t quantaegis_fips_slh_dsa_keygen(
    uint32_t param,
    uint8_t *vk_out, size_t vk_len,
    quantaegis_fips_handle_t *handle_out);

int32_t quantaegis_fips_slh_dsa_sign(
    quantaegis_fips_handle_t handle,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    uint8_t *sig_out, size_t sig_len);

int32_t quantaegis_fips_slh_dsa_verify(
    uint32_t param,
    const uint8_t *vk, size_t vk_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* QUANTAEGIS_FIPS_H */
