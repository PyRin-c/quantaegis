/*
 * Comprehensive C11 smoke test for `quantaegis-ffi` covering:
 *   - FIPS 202 SHA3-256 ("abc" NIST KAT)
 *   - FIPS 203 ML-KEM-768 (keygen -> encaps -> decaps + 1-bit implicit rejection)
 *   - CFRG X-Wing Hybrid KEM (keygen -> encaps -> decaps + 1-bit implicit rejection)
 *   - FIPS 204 ML-DSA-65 (keygen -> hedged sign with ctx -> verify + tamper rejection)
 *   - IETF LAMPS Composite MLDSA65-Ed25519-SHA512 (AND-gate tamper check on both halves)
 *   - FIPS 205 SLH-DSA-SHAKE-128f (keygen -> sign -> verify + tamper rejection)
 *
 * Build example (Linux / macOS):
 *   cargo build -p quantaegis-ffi --release
 *   cc -std=c11 -Wall -Wextra -Werror -I crates/quantaegis-ffi/include crates/quantaegis-ffi/examples/smoke.c \
 *      -L target/release -lquantaegis_ffi -Wl,-rpath,target/release -o quantaegis_smoke
 *   ./quantaegis_smoke
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "quantaegis.h"

static int test_sha3_256(void) {
    static const uint8_t msg[3] = { 'a', 'b', 'c' };
    static const uint8_t expected[QUANTAEGIS_SHA3_256_DIGEST_LEN] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    uint8_t digest[QUANTAEGIS_SHA3_256_DIGEST_LEN];

    quantaegis_status_t rc = quantaegis_sha3_256(msg, sizeof(msg), digest, sizeof(digest));
    if (rc != QUANTAEGIS_OK || memcmp(digest, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "SHA3-256 KAT failed: %s\n", quantaegis_status_message(rc));
        return 1;
    }
    printf("  [OK] FIPS 202 SHA3-256 NIST KAT\n");
    return 0;
}

static int test_ml_kem_768(void) {
    uint8_t ek[QUANTAEGIS_ML_KEM_768_EK_LEN];
    uint8_t dk[QUANTAEGIS_ML_KEM_768_DK_LEN];
    uint8_t ct[QUANTAEGIS_ML_KEM_768_CT_LEN];
    uint8_t ss_enc[QUANTAEGIS_ML_KEM_SHARED_SECRET_LEN];
    uint8_t ss_dec[QUANTAEGIS_ML_KEM_SHARED_SECRET_LEN];
    uint8_t ss_rej[QUANTAEGIS_ML_KEM_SHARED_SECRET_LEN];
    int failed = 0;

    quantaegis_status_t rc = quantaegis_ml_kem_768_keygen(ek, sizeof(ek), dk, sizeof(dk));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "ML-KEM-768 keygen failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_ml_kem_768_encaps(ek, sizeof(ek), ct, sizeof(ct), ss_enc, sizeof(ss_enc));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "ML-KEM-768 encaps failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_ml_kem_768_decaps(dk, sizeof(dk), ct, sizeof(ct), ss_dec, sizeof(ss_dec));
    if (rc != QUANTAEGIS_OK || memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0) {
        fprintf(stderr, "ML-KEM-768 decaps mismatch: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    /* Tamper 1 bit and verify constant-time implicit rejection */
    ct[0] ^= 0x01;
    rc = quantaegis_ml_kem_768_decaps(dk, sizeof(dk), ct, sizeof(ct), ss_rej, sizeof(ss_rej));
    if (rc != QUANTAEGIS_OK || memcmp(ss_enc, ss_rej, sizeof(ss_enc)) == 0) {
        fprintf(stderr, "ML-KEM-768 implicit rejection failed\n");
        failed = 1;
        goto cleanup;
    }

    printf("  [OK] FIPS 203 ML-KEM-768 round-trip + implicit rejection\n");

cleanup:
    quantaegis_zeroize(dk, sizeof(dk));
    quantaegis_zeroize(ss_enc, sizeof(ss_enc));
    quantaegis_zeroize(ss_dec, sizeof(ss_dec));
    quantaegis_zeroize(ss_rej, sizeof(ss_rej));
    return failed;
}

static int test_xwing(void) {
    uint8_t ek[QUANTAEGIS_XWING_EK_LEN];
    uint8_t dk[QUANTAEGIS_XWING_DK_LEN];
    uint8_t ct[QUANTAEGIS_XWING_CT_LEN];
    uint8_t ss_enc[QUANTAEGIS_XWING_SHARED_SECRET_LEN];
    uint8_t ss_dec[QUANTAEGIS_XWING_SHARED_SECRET_LEN];
    uint8_t ss_rej[QUANTAEGIS_XWING_SHARED_SECRET_LEN];
    int failed = 0;

    quantaegis_status_t rc = quantaegis_xwing_keygen(ek, sizeof(ek), dk, sizeof(dk));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "X-Wing keygen failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_xwing_encaps(ek, sizeof(ek), ct, sizeof(ct), ss_enc, sizeof(ss_enc));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "X-Wing encaps failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_xwing_decaps(dk, sizeof(dk), ct, sizeof(ct), ss_dec, sizeof(ss_dec));
    if (rc != QUANTAEGIS_OK || memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0) {
        fprintf(stderr, "X-Wing decaps mismatch: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    ct[0] ^= 0x01;
    rc = quantaegis_xwing_decaps(dk, sizeof(dk), ct, sizeof(ct), ss_rej, sizeof(ss_rej));
    if (rc != QUANTAEGIS_OK || memcmp(ss_enc, ss_rej, sizeof(ss_enc)) == 0) {
        fprintf(stderr, "X-Wing implicit rejection failed\n");
        failed = 1;
        goto cleanup;
    }

    printf("  [OK] CFRG X-Wing hybrid KEM round-trip + implicit rejection\n");

cleanup:
    quantaegis_zeroize(dk, sizeof(dk));
    quantaegis_zeroize(ss_enc, sizeof(ss_enc));
    quantaegis_zeroize(ss_dec, sizeof(ss_dec));
    quantaegis_zeroize(ss_rej, sizeof(ss_rej));
    return failed;
}

static int test_ml_dsa_65(void) {
    static const uint8_t msg[] = "quantaegis-ffi C11 ML-DSA-65 message";
    static const uint8_t ctx[] = "c11-smoke-v1";
    uint8_t pk[QUANTAEGIS_ML_DSA_65_PK_LEN];
    uint8_t sk[QUANTAEGIS_ML_DSA_65_SK_LEN];
    uint8_t sig[QUANTAEGIS_ML_DSA_65_SIG_LEN];
    int failed = 0;

    quantaegis_status_t rc = quantaegis_ml_dsa_65_keygen(pk, sizeof(pk), sk, sizeof(sk));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "ML-DSA-65 keygen failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_ml_dsa_65_sign(
        sk, sizeof(sk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "ML-DSA-65 sign failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_ml_dsa_65_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "ML-DSA-65 verify failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    sig[0] ^= 0x01;
    rc = quantaegis_ml_dsa_65_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_ERR_INVALID_SIGNATURE) {
        fprintf(stderr, "ML-DSA-65 tamper rejection failed (rc=%d)\n", (int)rc);
        failed = 1;
        goto cleanup;
    }

    printf("  [OK] FIPS 204 ML-DSA-65 sign/verify + tamper rejection\n");

cleanup:
    quantaegis_zeroize(sk, sizeof(sk));
    return failed;
}

static int test_mldsa65_ed25519(void) {
    static const uint8_t msg[] = "quantaegis-ffi C11 composite signature payload";
    static const uint8_t ctx[] = "hybrid-c11";
    uint8_t pk[QUANTAEGIS_MLDSA65_ED25519_PK_LEN];
    uint8_t sk[QUANTAEGIS_MLDSA65_ED25519_SK_LEN];
    uint8_t sig[QUANTAEGIS_MLDSA65_ED25519_SIG_LEN];
    int failed = 0;

    quantaegis_status_t rc = quantaegis_mldsa65_ed25519_keygen(pk, sizeof(pk), sk, sizeof(sk));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "MLDSA65-Ed25519 keygen failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_mldsa65_ed25519_sign(
        sk, sizeof(sk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "MLDSA65-Ed25519 sign failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_mldsa65_ed25519_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "MLDSA65-Ed25519 verify failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    /* Tamper PQ component (first byte) -> must reject */
    sig[0] ^= 0x01;
    rc = quantaegis_mldsa65_ed25519_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_ERR_INVALID_SIGNATURE) {
        fprintf(stderr, "MLDSA65-Ed25519 PQ-half tamper rejection failed\n");
        failed = 1;
        goto cleanup;
    }
    sig[0] ^= 0x01;

    /* Tamper Ed25519 component (last byte) -> must reject */
    sig[sizeof(sig) - 1u] ^= 0x01;
    rc = quantaegis_mldsa65_ed25519_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, sizeof(sig)
    );
    if (rc != QUANTAEGIS_ERR_INVALID_SIGNATURE) {
        fprintf(stderr, "MLDSA65-Ed25519 Ed25519-half tamper rejection failed\n");
        failed = 1;
        goto cleanup;
    }

    printf("  [OK] IETF LAMPS Composite MLDSA65-Ed25519-SHA512 AND-gate verified\n");

cleanup:
    quantaegis_zeroize(sk, sizeof(sk));
    return failed;
}

static int test_slh_dsa_shake_128f(void) {
    static const uint8_t msg[] = "quantaegis-ffi C11 firmware image";
    static const uint8_t ctx[] = "firmware-v1";
    uint8_t pk[QUANTAEGIS_SLH_DSA_SHAKE_128F_PK_LEN];
    uint8_t sk[QUANTAEGIS_SLH_DSA_SHAKE_128F_SK_LEN];
    uint8_t *sig = (uint8_t *)malloc(QUANTAEGIS_SLH_DSA_SHAKE_128F_SIG_LEN);
    int failed = 0;

    if (sig == NULL) {
        fprintf(stderr, "SLH-DSA signature buffer allocation failed\n");
        return 1;
    }

    quantaegis_status_t rc = quantaegis_slh_dsa_shake_128f_keygen(pk, sizeof(pk), sk, sizeof(sk));
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "SLH-DSA-SHAKE-128f keygen failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_slh_dsa_shake_128f_sign(
        sk, sizeof(sk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, QUANTAEGIS_SLH_DSA_SHAKE_128F_SIG_LEN
    );
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "SLH-DSA-SHAKE-128f sign failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    rc = quantaegis_slh_dsa_shake_128f_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, QUANTAEGIS_SLH_DSA_SHAKE_128F_SIG_LEN
    );
    if (rc != QUANTAEGIS_OK) {
        fprintf(stderr, "SLH-DSA-SHAKE-128f verify failed: %s\n", quantaegis_status_message(rc));
        failed = 1;
        goto cleanup;
    }

    sig[42] ^= 0x01;
    rc = quantaegis_slh_dsa_shake_128f_verify(
        pk, sizeof(pk),
        msg, sizeof(msg) - 1u,
        ctx, sizeof(ctx) - 1u,
        sig, QUANTAEGIS_SLH_DSA_SHAKE_128F_SIG_LEN
    );
    if (rc != QUANTAEGIS_ERR_INVALID_SIGNATURE) {
        fprintf(stderr, "SLH-DSA-SHAKE-128f tamper rejection failed\n");
        failed = 1;
        goto cleanup;
    }

    printf("  [OK] FIPS 205 SLH-DSA-SHAKE-128f sign/verify + tamper rejection\n");

cleanup:
    quantaegis_zeroize(sk, sizeof(sk));
    free(sig);
    return failed;
}

int main(void) {
    printf("quantaegis-ffi ABI v%u (version %s)\n", quantaegis_abi_version(), quantaegis_version_string());
    if (quantaegis_abi_version() != QUANTAEGIS_ABI_VERSION) {
        fprintf(stderr, "Header and shared library ABI versions differ\n");
        return 1;
    }

    if (test_sha3_256() != 0) {
        return 1;
    }
    if (test_ml_kem_768() != 0) {
        return 1;
    }
    if (test_xwing() != 0) {
        return 1;
    }
    if (test_ml_dsa_65() != 0) {
        return 1;
    }
    if (test_mldsa65_ed25519() != 0) {
        return 1;
    }
    if (test_slh_dsa_shake_128f() != 0) {
        return 1;
    }

    printf("All C11 smoke checks passed.\n");
    return 0;
}
