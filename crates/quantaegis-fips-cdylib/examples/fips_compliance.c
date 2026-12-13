/*
 * QuantAegis FIPS 140-3 Level 1 C11 Compliance, Tamper, Fork, & 128 KiB Stack Harness
 *
 * Build on Linux x86_64:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -pthread \
 *      -Icrates/quantaegis-fips-cdylib/include \
 *      crates/quantaegis-fips-cdylib/examples/fips_compliance.c \
 *      -ldl -o fips_compliance
 *
 * Usage:
 *   ./fips_compliance --mode=dev <sealed_dev_so> <unsealed_dev_so>
 *   ./fips_compliance --mode=production-fail-closed <sealed_prod_so>
 *   ./fips_compliance --mode=production-fips-host <sealed_prod_so> [unsealed_prod_so]
 */

#define _GNU_SOURCE
#include "quantaegis_fips.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                                   \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));              \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

typedef struct {
    void *dl;
    uint32_t (*abi_version)(void);
    int32_t  (*init)(void);
    int32_t  (*show_status)(quantaegis_fips_status_t *);
    int32_t  (*show_version)(quantaegis_fips_version_t *);
    int32_t  (*zeroize_all)(void);
    int32_t  (*destroy_handle)(quantaegis_fips_handle_t);
    int32_t  (*perform_self_test)(void);
    int32_t  (*perform_full_self_test)(void);
    int32_t  (*sha256)(const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*sha3_256)(const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*sha3_512)(const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*shake128)(const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*shake256)(const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*hmac_keygen)(quantaegis_fips_handle_t *);
    int32_t  (*hmac_mac)(quantaegis_fips_handle_t, const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*hmac_verify)(quantaegis_fips_handle_t, const uint8_t *, size_t, const uint8_t *, size_t);
    int32_t  (*ml_kem_keygen)(uint32_t, uint32_t, uint8_t *, size_t, quantaegis_fips_handle_t *);
    int32_t  (*ml_kem_encaps)(uint32_t, const uint8_t *, size_t, uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*ml_kem_decaps)(quantaegis_fips_handle_t, const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*ml_kem_decaps_ephemeral)(quantaegis_fips_handle_t, const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*ml_dsa_keygen)(uint32_t, uint8_t *, size_t, quantaegis_fips_handle_t *);
    int32_t  (*ml_dsa_sign)(quantaegis_fips_handle_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*ml_dsa_verify)(uint32_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
    int32_t  (*slh_dsa_keygen)(uint32_t, uint8_t *, size_t, quantaegis_fips_handle_t *);
    int32_t  (*slh_dsa_sign)(quantaegis_fips_handle_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);
    int32_t  (*slh_dsa_verify)(uint32_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
} fips_api_t;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void wipe_bytes(uint8_t *buf, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static bool read_proc_trimmed(const char *path, char *out, size_t out_cap) {
    if (out_cap < 2) return false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, out, out_cap - 1);
    close(fd);
    if (n <= 0) return false;
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) {
        out[--n] = '\0';
    }
    return true;
}

static int wait_child_bounded(pid_t pid, int timeout_ms, int *status_out) {
    double deadline = now_ms() + (double)timeout_ms;
    for (;;) {
        pid_t rc = waitpid(pid, status_out, WNOHANG);
        if (rc == pid) {
            return 0;
        }
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (now_ms() >= deadline) {
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, status_out, 0);
            return -2; /* timeout (possible deadlock!) */
        }
        struct timespec sl = { 0, 5 * 1000 * 1000 }; /* 5 ms */
        (void)nanosleep(&sl, NULL);
    }
}

static int load_sym(void *dl, const char *name, void **out) {
    dlerror();
    void *p = dlsym(dl, name);
    const char *err = dlerror();
    if (err != NULL || p == NULL) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, err ? err : "NULL");
        return 1;
    }
    *out = p;
    return 0;
}

#define LOAD(api, field, sym)                                                              \
    do {                                                                                   \
        void *tmp_ = NULL;                                                                 \
        if (load_sym((api)->dl, (sym), &tmp_) != 0) return 1;                              \
        memcpy(&(api)->field, &tmp_, sizeof(tmp_));                                        \
    } while (0)

static int load_fips_api(const char *so_path, fips_api_t *api) {
    memset(api, 0, sizeof(*api));
    api->dl = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (api->dl == NULL) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", so_path, dlerror());
        return 1;
    }
    LOAD(api, abi_version, "quantaegis_fips_abi_version");
    LOAD(api, init, "quantaegis_fips_init");
    LOAD(api, show_status, "quantaegis_fips_show_status");
    LOAD(api, show_version, "quantaegis_fips_show_version");
    LOAD(api, zeroize_all, "quantaegis_fips_zeroize_all");
    LOAD(api, destroy_handle, "quantaegis_fips_destroy_handle");
    LOAD(api, perform_self_test, "quantaegis_fips_perform_self_test");
    LOAD(api, perform_full_self_test, "quantaegis_fips_perform_full_self_test");
    LOAD(api, sha256, "quantaegis_fips_sha256");
    LOAD(api, sha3_256, "quantaegis_fips_sha3_256");
    LOAD(api, sha3_512, "quantaegis_fips_sha3_512");
    LOAD(api, shake128, "quantaegis_fips_shake128");
    LOAD(api, shake256, "quantaegis_fips_shake256");
    LOAD(api, hmac_keygen, "quantaegis_fips_hmac_sha256_keygen");
    LOAD(api, hmac_mac, "quantaegis_fips_hmac_sha256_mac");
    LOAD(api, hmac_verify, "quantaegis_fips_hmac_sha256_verify");
    LOAD(api, ml_kem_keygen, "quantaegis_fips_ml_kem_keygen");
    LOAD(api, ml_kem_encaps, "quantaegis_fips_ml_kem_encaps");
    LOAD(api, ml_kem_decaps, "quantaegis_fips_ml_kem_decaps");
    LOAD(api, ml_kem_decaps_ephemeral, "quantaegis_fips_ml_kem_decaps_ephemeral");
    LOAD(api, ml_dsa_keygen, "quantaegis_fips_ml_dsa_keygen");
    LOAD(api, ml_dsa_sign, "quantaegis_fips_ml_dsa_sign");
    LOAD(api, ml_dsa_verify, "quantaegis_fips_ml_dsa_verify");
    LOAD(api, slh_dsa_keygen, "quantaegis_fips_slh_dsa_keygen");
    LOAD(api, slh_dsa_sign, "quantaegis_fips_slh_dsa_sign");
    LOAD(api, slh_dsa_verify, "quantaegis_fips_slh_dsa_verify");
    return 0;
}

static int copy_file_exclusive(const char *src, const char *dst) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) return 1;
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0700);
    if (out_fd < 0) {
        close(in_fd);
        return 1;
    }
    uint8_t buf[16384];
    for (;;) {
        ssize_t n = read(in_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(in_fd);
            close(out_fd);
            return 1;
        }
        if (n == 0) break;
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = write(out_fd, buf + written, (size_t)(n - written));
            if (w < 0) {
                if (errno == EINTR) continue;
                close(in_fd);
                close(out_fd);
                return 1;
            }
            written += w;
        }
    }
    close(in_fd);
    close(out_fd);
    return 0;
}

static int run_in_child(
    int (*fn)(const char *, const char *, const char *),
    const char *a,
    const char *b,
    const char *tmpdir,
    const char *label
) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork() failed");
    if (pid == 0) {
        int rc = fn(a, b, tmpdir);
        fflush(stdout);
        fflush(stderr);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    int wrc = wait_child_bounded(pid, 60000, &status);
    if (wrc == -2) {
        fprintf(stderr, "FAIL: child test `%s` timed out (possible deadlock)\n", label);
        return 1;
    }
    CHECK(wrc == 0, "wait_child_bounded() failed");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: child test `%s` exited abnormally (status=%d)\n", label, status);
        return 1;
    }
    printf("  [PASS] %s\n", label);
    return 0;
}

/* ============================================================================
 * 128 KiB pthread stack worker for cold (first-use CAST) + warm SLH-DSA-256f
 * ============================================================================ */
typedef struct {
    const fips_api_t *api;
    int rc;
    double cold_keygen_cast_ms;
    double cold_sign_ms;
    double warm_sign_ms;
} slh_stack_ctx_t;

static void *slh_128kib_worker(void *arg) {
    slh_stack_ctx_t *ctx = (slh_stack_ctx_t *)arg;
    const fips_api_t *api = ctx->api;
    /* Deliberately uninitialized stack & malloc output buffers to verify zero Rust UB. */
    uint8_t vk[QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_VK_LEN];
    uint8_t *sig = (uint8_t *)malloc(QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_SIG_LEN);
    if (sig == NULL) {
        ctx->rc = 1;
        return NULL;
    }
    quantaegis_fips_handle_t handle;
    const uint8_t msg[] = "QuantAegis FIPS 140-3 128KiB stack check";
    const uint8_t ctx_bytes[] = "stack-ctx";

    double t0 = now_ms();
    int32_t rc = api->slh_dsa_keygen(
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F, vk, sizeof(vk), &handle);
    double t1 = now_ms();
    if (rc != QUANTAEGIS_FIPS_OK) {
        free(sig);
        ctx->rc = 2;
        return NULL;
    }
    ctx->cold_keygen_cast_ms = t1 - t0;

    double t2 = now_ms();
    rc = api->slh_dsa_sign(
        handle, msg, sizeof(msg) - 1, ctx_bytes, sizeof(ctx_bytes) - 1,
        sig, QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_SIG_LEN);
    double t3 = now_ms();
    if (rc != QUANTAEGIS_FIPS_OK) {
        free(sig);
        ctx->rc = 3;
        return NULL;
    }
    ctx->cold_sign_ms = t3 - t2;

    rc = api->slh_dsa_verify(
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F, vk, sizeof(vk),
        msg, sizeof(msg) - 1, ctx_bytes, sizeof(ctx_bytes) - 1,
        sig, QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_SIG_LEN);
    if (rc != QUANTAEGIS_FIPS_OK) {
        free(sig);
        ctx->rc = 4;
        return NULL;
    }

    /* Warm sign (CAST already cached in this operational lifecycle). */
    double t4 = now_ms();
    rc = api->slh_dsa_sign(
        handle, msg, sizeof(msg) - 1, ctx_bytes, sizeof(ctx_bytes) - 1,
        sig, QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_SIG_LEN);
    double t5 = now_ms();
    if (rc != QUANTAEGIS_FIPS_OK) {
        free(sig);
        ctx->rc = 5;
        return NULL;
    }
    ctx->warm_sign_ms = t5 - t4;

    rc = api->slh_dsa_verify(
        QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F, vk, sizeof(vk),
        msg, sizeof(msg) - 1, ctx_bytes, sizeof(ctx_bytes) - 1,
        sig, QUANTAEGIS_FIPS_SLH_DSA_SHAKE_256F_SIG_LEN);
    if (rc != QUANTAEGIS_FIPS_OK) {
        free(sig);
        ctx->rc = 6;
        return NULL;
    }

    (void)api->destroy_handle(handle);
    free(sig);
    ctx->rc = 0;
    return NULL;
}

/* ============================================================================
 * Contended-lock worker used to prove post-fork rejection never deadlocks
 * even when fork() occurs while another thread holds `MODULE.lock()`.
 * ============================================================================ */
typedef struct {
    const fips_api_t *api;
    atomic_int entered;
    atomic_int stop;
    int rc;
} lock_holder_ctx_t;

static void *lock_holder_worker(void *arg) {
    lock_holder_ctx_t *ctx = (lock_holder_ctx_t *)arg;
    while (!atomic_load(&ctx->stop)) {
        atomic_store(&ctx->entered, 1);
        /* `perform_full_self_test()` holds `MODULE.lock()` across all 12 PQC CASTs. */
        int32_t rc = ctx->api->perform_full_self_test();
        if (rc != QUANTAEGIS_FIPS_OK) {
            ctx->rc = 1;
            return NULL;
        }
    }
    ctx->rc = 0;
    return NULL;
}

/* ============================================================================
 * Child test 1: Full functional compliance, mandatory >16,384 B reseed,
 *               pre/post/locked fork, and 128 KiB stack suite (dev or prod OE)
 * ============================================================================ */
static int run_full_operational_suite(const char *sealed_so, bool expect_production) {
    if (expect_production) {
        char fips_flag[16];
        CHECK(read_proc_trimmed("/proc/sys/crypto/fips_enabled", fips_flag, sizeof(fips_flag)),
              "production-fips-host requires readable /proc/sys/crypto/fips_enabled");
        printf("    [HOST] /proc/sys/crypto/fips_enabled = \"%s\"\n", fips_flag);
        CHECK(strcmp(fips_flag, "1") == 0,
              "production-fips-host requires /proc/sys/crypto/fips_enabled == \"1\"");
        char fips_ver[128];
        if (read_proc_trimmed("/proc/sys/crypto/fips_version", fips_ver, sizeof(fips_ver))) {
            printf("    [HOST] /proc/sys/crypto/fips_version = \"%s\"\n", fips_ver);
        }
    }

    fips_api_t api;
    CHECK(load_fips_api(sealed_so, &api) == 0, "load sealed .so");

    CHECK(api.abi_version() == QUANTAEGIS_FIPS_ABI_VERSION, "abi_version == 1");

    quantaegis_fips_version_t ver;
    CHECK(api.show_version(&ver) == QUANTAEGIS_FIPS_OK, "show_version");
    CHECK(ver.abi_version == QUANTAEGIS_FIPS_ABI_VERSION, "ver.abi_version == 1");
    CHECK(ver.security_level == 1, "security_level == 1");
    CHECK(ver.fips_submission_build == (expect_production ? 1 : 0),
          expect_production
              ? "production build must report fips_submission_build == 1"
              : "dev build must report fips_submission_build == 0");
    CHECK(ver.name[sizeof(ver.name) - 1] == '\0', "name NUL terminated");
    CHECK(ver.version[sizeof(ver.version) - 1] == '\0', "version NUL terminated");
    CHECK(ver.rbg_profile[sizeof(ver.rbg_profile) - 1] == '\0', "rbg_profile NUL terminated");
    if (expect_production) {
        printf("    [MODULE] name=\"%s\" version=\"%s\" rbg_profile=\"%s\" submission=%u\n",
               ver.name, ver.version, ver.rbg_profile, (unsigned)ver.fips_submission_build);
    }

    /* Pre-init status must be Uninitialized without locking or claiming PID. */
    quantaegis_fips_status_t st;
    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK, "pre-init show_status");
    CHECK(st.state == QUANTAEGIS_FIPS_STATE_UNINITIALIZED, "pre-init state");
    CHECK(st.approved_mode == 0, "pre-init approved_mode == 0");

    /* Pre-init fork(): child independently initializes and executes SHA-256 without deadlock. */
    pid_t pre_child = fork();
    CHECK(pre_child >= 0, "pre-init fork");
    if (pre_child == 0) {
        if (api.init() != QUANTAEGIS_FIPS_OK) _exit(10);
        uint8_t digest[32];
        if (api.sha256((const uint8_t *)"abc", 3, digest, sizeof(digest)) != QUANTAEGIS_FIPS_OK) _exit(11);
        _exit(0);
    }
    int pre_status = 0;
    CHECK(wait_child_bounded(pre_child, 10000, &pre_status) == 0, "wait pre-init child bounded");
    CHECK(WIFEXITED(pre_status) && WEXITSTATUS(pre_status) == 0, "pre-init child succeeded");

    /* Uninitialized: huge SHAKE out_len MUST fail with SELF_TEST_FAILED (-7), NOT ALLOC_FAILED (-12). */
    uint8_t huge_buf[64];
    memset(huge_buf, 0xAA, sizeof(huge_buf));
    memcpy(huge_buf, "abc", 3);
    const size_t huge_out_len = (size_t)PTRDIFF_MAX;
    CHECK(api.shake128(huge_buf, 3, huge_buf + 32, huge_out_len) == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED,
          "uninitialized shake128 huge out_len returns SELF_TEST_FAILED");
    CHECK(api.shake256(huge_buf, 3, huge_buf + 32, huge_out_len) == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED,
          "uninitialized shake256 huge out_len returns SELF_TEST_FAILED");
    CHECK(huge_buf[32] == 0xAA, "uninitialized shake preserves output byte");

    /* Initialize parent module and record startup latency. */
    double t_init0 = now_ms();
    CHECK(api.init() == QUANTAEGIS_FIPS_OK, "parent init()");
    double t_init1 = now_ms();

    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK, "post-init show_status");
    CHECK(st.state == QUANTAEGIS_FIPS_STATE_OPERATIONAL_APPROVED, "OperationalApproved");
    /* IG 2.4.C: production build reports approved_mode == 1; dev build MUST force 0. */
    CHECK(st.approved_mode == (expect_production ? 1 : 0),
          expect_production
              ? "production build MUST report approved_mode == 1 when OperationalApproved"
              : "dev build MUST force approved_mode == 0 (IG 2.4.C)");

    /* Cold + warm SLH-DSA-SHAKE-256f on a strict 128 KiB pthread stack. */
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0, "pthread_attr_init");
    CHECK(pthread_attr_setstacksize(&attr, 128 * 1024) == 0, "set 128 KiB stack");
    slh_stack_ctx_t sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.api = &api;
    pthread_t tid;
    CHECK(pthread_create(&tid, &attr, slh_128kib_worker, &sctx) == 0, "pthread_create 128 KiB");
    CHECK(pthread_join(tid, NULL) == 0, "pthread_join");
    pthread_attr_destroy(&attr);
    CHECK(sctx.rc == 0, "128 KiB pthread SLH-DSA-256f cold+warm passed");

    /* Hash & XOF services (FIPS 180-4 / FIPS 202) */
    uint8_t d32[32], d64[64], xof[48];
    const uint8_t abc[] = "abc";
    CHECK(api.sha256(abc, 3, d32, sizeof(d32)) == QUANTAEGIS_FIPS_OK, "sha256");
    static const uint8_t exp_sha256_abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    CHECK(memcmp(d32, exp_sha256_abc, 32) == 0, "sha256(abc) KAT");
    CHECK(api.sha256(abc, 3, d32, 31) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "sha256 bad len");
    CHECK(api.sha3_256(abc, 3, d32, sizeof(d32)) == QUANTAEGIS_FIPS_OK, "sha3_256");
    static const uint8_t exp_sha3_256_abc[32] = {
        0x3a,0x98,0x5d,0xa7,0x4f,0xe2,0x25,0xb2,0x04,0x5c,0x17,0x2d,0x6b,0xd3,0x90,0xbd,
        0x85,0x5f,0x08,0x6e,0x3e,0x9d,0x52,0x5b,0x46,0xbf,0xe2,0x45,0x11,0x43,0x15,0x32
    };
    CHECK(memcmp(d32, exp_sha3_256_abc, 32) == 0, "sha3_256(abc) KAT");
    CHECK(api.sha3_256(abc, 3, d32, 31) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "sha3_256 bad len");
    CHECK(api.sha3_512(abc, 3, d64, sizeof(d64)) == QUANTAEGIS_FIPS_OK, "sha3_512");
    static const uint8_t exp_sha3_512_abc[64] = {
        0xb7,0x51,0x85,0x0b,0x1a,0x57,0x16,0x8a,0x56,0x93,0xcd,0x92,0x4b,0x6b,0x09,0x6e,
        0x08,0xf6,0x21,0x82,0x74,0x44,0xf7,0x0d,0x88,0x4f,0x5d,0x02,0x40,0xd2,0x71,0x2e,
        0x10,0xe1,0x16,0xe9,0x19,0x2a,0xf3,0xc9,0x1a,0x7e,0xc5,0x76,0x47,0xe3,0x93,0x40,
        0x57,0x34,0x0b,0x4c,0xf4,0x08,0xd5,0xa5,0x65,0x92,0xf8,0x27,0x4e,0xec,0x53,0xf0
    };
    CHECK(memcmp(d64, exp_sha3_512_abc, 64) == 0, "sha3_512(abc) KAT");
    CHECK(api.sha3_512(abc, 3, d64, 32) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "sha3_512 bad len");
    CHECK(api.shake128(NULL, 0, NULL, 0) == QUANTAEGIS_FIPS_OK, "shake128 empty");
    CHECK(api.shake128(abc, 3, xof, 0) == QUANTAEGIS_FIPS_OK, "shake128 non-null zero len");
    CHECK(api.shake128(abc, 3, xof, sizeof(xof)) == QUANTAEGIS_FIPS_OK, "shake128");
    static const uint8_t exp_shake128_abc[32] = {
        0x58,0x81,0x09,0x2d,0xd8,0x18,0xbf,0x5c,0xf8,0xa3,0xdd,0xb7,0x93,0xfb,0xcb,0xa7,
        0x40,0x97,0xd5,0xc5,0x26,0xa6,0xd3,0x5f,0x97,0xb8,0x33,0x51,0x94,0x0f,0x2c,0xc8
    };
    CHECK(memcmp(xof, exp_shake128_abc, 32) == 0, "shake128(abc, 32) KAT");
    CHECK(api.shake256(NULL, 0, NULL, 0) == QUANTAEGIS_FIPS_OK, "shake256 empty");
    CHECK(api.shake256(abc, 3, xof, 0) == QUANTAEGIS_FIPS_OK, "shake256 non-null zero len");
    CHECK(api.shake256(abc, 3, xof, sizeof(xof)) == QUANTAEGIS_FIPS_OK, "shake256");
    static const uint8_t exp_shake256_abc[32] = {
        0x48,0x33,0x66,0x60,0x13,0x60,0xa8,0x77,0x1c,0x68,0x63,0x08,0x0c,0xc4,0x11,0x4d,
        0x8d,0xb4,0x45,0x30,0xf8,0xf1,0xe1,0xee,0x4f,0x94,0xea,0x37,0xe7,0x8b,0x57,0x39
    };
    CHECK(memcmp(xof, exp_shake256_abc, 32) == 0, "shake256(abc, 32) KAT");
    CHECK(api.sha256(xof, 32, xof + 16, 32) == QUANTAEGIS_FIPS_ERR_INVALID_ARG, "overlap rejected");
    CHECK(api.shake128(xof, 32, xof + 16, 32) == QUANTAEGIS_FIPS_ERR_INVALID_ARG, "shake128 overlap rejected");
    CHECK(api.shake256(abc, 3, NULL, 1) == QUANTAEGIS_FIPS_ERR_INVALID_ARG, "shake256 null out rejected");

    /* SHAKE128/SHAKE256 streaming chunk-boundary (1023, 1024, 1025) & large (4096) consistency */
    uint8_t *xof_large = (uint8_t *)malloc(4096);
    uint8_t *xof_edge = (uint8_t *)malloc(1025);
    CHECK(xof_large != NULL && xof_edge != NULL, "malloc shake boundary buffers");
    static const size_t shake_edge_lens[3] = { 1023u, 1024u, 1025u };
    CHECK(api.shake128(abc, 3, xof_large, 4096) == QUANTAEGIS_FIPS_OK, "shake128 4096");
    CHECK(memcmp(xof_large, exp_shake128_abc, 32) == 0, "shake128 4096 prefix KAT");
    for (size_t i = 0; i < 3; i++) {
        size_t n = shake_edge_lens[i];
        CHECK(api.shake128(abc, 3, xof_edge, n) == QUANTAEGIS_FIPS_OK, "shake128 chunk boundary");
        CHECK(memcmp(xof_edge, xof_large, n) == 0, "shake128 chunk boundary matches 4096 prefix");
    }
    CHECK(api.shake256(abc, 3, xof_large, 4096) == QUANTAEGIS_FIPS_OK, "shake256 4096");
    CHECK(memcmp(xof_large, exp_shake256_abc, 32) == 0, "shake256 4096 prefix KAT");
    for (size_t i = 0; i < 3; i++) {
        size_t n = shake_edge_lens[i];
        CHECK(api.shake256(abc, 3, xof_edge, n) == QUANTAEGIS_FIPS_OK, "shake256 chunk boundary");
        CHECK(memcmp(xof_edge, xof_large, n) == 0, "shake256 chunk boundary matches 4096 prefix");
    }
    wipe_bytes(xof_large, 4096);
    wipe_bytes(xof_edge, 1025);
    free(xof_large);
    free(xof_edge);

    /* HMAC-SHA-256 keygen / mac / verify / tamper / destroy */
    quantaegis_fips_handle_t h_hmac;
    uint8_t tag[32];
    CHECK(api.hmac_keygen(&h_hmac) == QUANTAEGIS_FIPS_OK, "hmac keygen");
    CHECK(api.hmac_mac(h_hmac, NULL, 0, tag, sizeof(tag)) == QUANTAEGIS_FIPS_OK, "hmac mac empty");
    CHECK(api.hmac_verify(h_hmac, NULL, 0, tag, sizeof(tag)) == QUANTAEGIS_FIPS_OK, "hmac verify empty");
    CHECK(api.hmac_mac(h_hmac, abc, 3, tag, 16) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "hmac mac bad len");
    CHECK(api.hmac_mac(h_hmac, abc, 3, tag, sizeof(tag)) == QUANTAEGIS_FIPS_OK, "hmac mac");
    CHECK(api.hmac_verify(h_hmac, abc, 3, tag, sizeof(tag)) == QUANTAEGIS_FIPS_OK, "hmac verify");
    tag[0] ^= 0x01;
    CHECK(api.hmac_verify(h_hmac, abc, 3, tag, sizeof(tag)) == QUANTAEGIS_FIPS_ERR_INVALID_SIGNATURE, "hmac tamper");
    CHECK(api.destroy_handle(h_hmac) == QUANTAEGIS_FIPS_OK, "destroy hmac handle");
    CHECK(api.hmac_mac(h_hmac, abc, 3, tag, sizeof(tag)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "stale handle rejected");

    /* Mandatory >16,384-byte DRBG reseed exercise:
     * 520 x 32-byte HMAC keygens = 16,640 bytes (> 2^17 bits = 16,384 bytes), deterministically
     * triggering at least one 32-byte parent RBGC reseed across the persistent parent session. */
    double t_reseed0 = now_ms();
    for (int i = 0; i < 520; i++) {
        quantaegis_fips_handle_t h_tmp;
        CHECK(api.hmac_keygen(&h_tmp) == QUANTAEGIS_FIPS_OK, "mandatory reseed loop hmac_keygen");
        CHECK(api.destroy_handle(h_tmp) == QUANTAEGIS_FIPS_OK, "mandatory reseed loop destroy");
    }
    double t_reseed1 = now_ms();

    /* ML-KEM-768 static + ephemeral + malformed ephemeral consumption (SP 800-227 §4.2) */
    uint8_t ek[QUANTAEGIS_FIPS_ML_KEM_768_EK_LEN];
    uint8_t ct[QUANTAEGIS_FIPS_ML_KEM_768_CT_LEN];
    uint8_t ss1[32], ss2[32];
    quantaegis_fips_handle_t h_kem_static, h_kem_eph, h_kem_eph_bad;

    double t_kem0 = now_ms();
    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_STATIC, ek, sizeof(ek), &h_kem_static) == QUANTAEGIS_FIPS_OK, "ml_kem_768 static keygen");
    double t_kem1 = now_ms();
    CHECK(api.ml_kem_encaps(QUANTAEGIS_FIPS_ML_KEM_768, ek, sizeof(ek), ct, sizeof(ct), ss1, sizeof(ss1)) == QUANTAEGIS_FIPS_OK, "ml_kem_768 encaps");
    CHECK(api.ml_kem_decaps(h_kem_static, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_OK, "ml_kem_768 static decaps");
    CHECK(memcmp(ss1, ss2, 32) == 0, "ml_kem_768 shared secret match");
    wipe_bytes(ss1, sizeof(ss1));
    wipe_bytes(ss2, sizeof(ss2));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_static, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "static handle rejected by ephemeral decaps");
    CHECK(api.destroy_handle(h_kem_static) == QUANTAEGIS_FIPS_OK, "destroy static kem handle");

    double t_kem_warm0 = now_ms();
    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph) == QUANTAEGIS_FIPS_OK, "ml_kem_768 eph keygen");
    double t_kem_warm1 = now_ms();
    CHECK(api.ml_kem_encaps(QUANTAEGIS_FIPS_ML_KEM_768, ek, sizeof(ek), ct, sizeof(ct), ss1, sizeof(ss1)) == QUANTAEGIS_FIPS_OK, "ml_kem_768 eph encaps");
    CHECK(api.ml_kem_decaps(h_kem_eph, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "eph handle rejected by static decaps");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_OK, "ml_kem_768 eph decaps");
    CHECK(memcmp(ss1, ss2, 32) == 0, "ml_kem_768 eph ss match");
    wipe_bytes(ss1, sizeof(ss1));
    wipe_bytes(ss2, sizeof(ss2));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "eph handle second use rejected");

    /* Malformed ephemeral decaps cases: (NULL, 0), short non-null (ct, 17), and (NULL, >0)
     * MUST ALL consume & destroy the ephemeral handle while preserving caller ss_out! */
    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph_bad) == QUANTAEGIS_FIPS_OK, "eph bad-ct (NULL,0) keygen");
    memset(ss2, 0xCC, sizeof(ss2));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, NULL, 0, ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "malformed (NULL,0) returns INVALID_LENGTH");
    CHECK(ss2[0] == 0xCC && ss2[31] == 0xCC, "caller ss_out preserved on (NULL,0)");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "ephemeral handle destroyed after (NULL,0)");

    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph_bad) == QUANTAEGIS_FIPS_OK, "eph bad-ct (short) keygen");
    memset(ss2, 0xDD, sizeof(ss2));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, 17, ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "malformed (ct,17) returns INVALID_LENGTH");
    CHECK(ss2[0] == 0xDD && ss2[31] == 0xDD, "caller ss_out preserved on (ct,17)");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "ephemeral handle destroyed after (ct,17)");

    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph_bad) == QUANTAEGIS_FIPS_OK, "eph bad-ct (NULL,>0) keygen");
    memset(ss2, 0xEE, sizeof(ss2));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, NULL, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_INVALID_ARG, "malformed (NULL,1088) returns INVALID_ARG");
    CHECK(ss2[0] == 0xEE && ss2[31] == 0xEE, "caller ss_out preserved on (NULL,1088)");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "ephemeral handle destroyed after (NULL,1088)");

    /* Additional SP 800-227 §4.2 single-use consumption cases: ss_out == NULL, ss_len == 31,
     * and overlapping (ct, ss_out) MUST ALL consume & destroy the ephemeral key handle! */
    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph_bad) == QUANTAEGIS_FIPS_OK, "eph bad-ss (NULL) keygen");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), NULL, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_INVALID_ARG, "malformed ss_out==NULL returns INVALID_ARG");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "ephemeral handle destroyed after ss_out==NULL");

    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph_bad) == QUANTAEGIS_FIPS_OK, "eph bad-ss (len=31) keygen");
    memset(ss2, 0xA1, sizeof(ss2));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, 31) == QUANTAEGIS_FIPS_ERR_INVALID_LENGTH, "malformed ss_len==31 returns INVALID_LENGTH");
    CHECK(ss2[0] == 0xA1 && ss2[31] == 0xA1, "caller ss_out preserved on ss_len==31");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "ephemeral handle destroyed after ss_len==31");

    CHECK(api.ml_kem_keygen(QUANTAEGIS_FIPS_ML_KEM_768, QUANTAEGIS_FIPS_KEM_USAGE_EPHEMERAL, ek, sizeof(ek), &h_kem_eph_bad) == QUANTAEGIS_FIPS_OK, "eph overlap (ct,ss_out) keygen");
    uint8_t ct_snap[32];
    memcpy(ct_snap, ct + 16, sizeof(ct_snap));
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ct + 16, 32) == QUANTAEGIS_FIPS_ERR_INVALID_ARG, "overlapping (ct,ss_out) returns INVALID_ARG");
    CHECK(memcmp(ct + 16, ct_snap, sizeof(ct_snap)) == 0, "overlapping ct buffer preserved on overlap error");
    CHECK(api.ml_kem_decaps_ephemeral(h_kem_eph_bad, ct, sizeof(ct), ss2, sizeof(ss2)) == QUANTAEGIS_FIPS_ERR_POLICY_VIOLATION, "ephemeral handle destroyed after (ct,ss_out) overlap");
    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK && st.state == QUANTAEGIS_FIPS_STATE_OPERATIONAL_APPROVED && st.active_handles == 0, "no ephemeral handle leaked & module remains OperationalApproved");
    wipe_bytes(ct_snap, sizeof(ct_snap));
    wipe_bytes(ss2, sizeof(ss2));

    /* ML-DSA-65 keygen / sign / verify / tamper */
    uint8_t dsa_vk[QUANTAEGIS_FIPS_ML_DSA_65_VK_LEN];
    uint8_t dsa_sig[QUANTAEGIS_FIPS_ML_DSA_65_SIG_LEN];
    quantaegis_fips_handle_t h_dsa;
    double t_dsa0 = now_ms();
    CHECK(api.ml_dsa_keygen(QUANTAEGIS_FIPS_ML_DSA_65, dsa_vk, sizeof(dsa_vk), &h_dsa) == QUANTAEGIS_FIPS_OK, "ml_dsa_65 keygen");
    double t_dsa1 = now_ms();
    double t_dsa_sign0 = now_ms();
    CHECK(api.ml_dsa_sign(h_dsa, abc, 3, (const uint8_t *)"ctx", 3, dsa_sig, sizeof(dsa_sig)) == QUANTAEGIS_FIPS_OK, "ml_dsa_65 sign");
    double t_dsa_sign1 = now_ms();
    CHECK(api.ml_dsa_verify(QUANTAEGIS_FIPS_ML_DSA_65, dsa_vk, sizeof(dsa_vk), abc, 3, (const uint8_t *)"ctx", 3, dsa_sig, sizeof(dsa_sig)) == QUANTAEGIS_FIPS_OK, "ml_dsa_65 verify");
    dsa_sig[0] ^= 0x80;
    CHECK(api.ml_dsa_verify(QUANTAEGIS_FIPS_ML_DSA_65, dsa_vk, sizeof(dsa_vk), abc, 3, (const uint8_t *)"ctx", 3, dsa_sig, sizeof(dsa_sig)) == QUANTAEGIS_FIPS_ERR_INVALID_SIGNATURE, "ml_dsa_65 tamper");
    CHECK(api.destroy_handle(h_dsa) == QUANTAEGIS_FIPS_OK, "destroy ml_dsa handle");

    printf("    [TIMING] init=%.2f ms, ml_kem_768 cold_kg+CAST=%.2f ms warm_kg=%.2f ms, "
           "ml_dsa_65 cold_kg+CAST=%.2f ms warm_sign=%.2f ms, "
           "slh_dsa_256f cold_kg+CAST=%.2f ms cold_sign=%.2f ms warm_sign=%.2f ms, "
           "reseed_520x_hmac=%.2f ms\n",
           t_init1 - t_init0,
           t_kem1 - t_kem0, t_kem_warm1 - t_kem_warm0,
           t_dsa1 - t_dsa0, t_dsa_sign1 - t_dsa_sign0,
           sctx.cold_keygen_cast_ms, sctx.cold_sign_ms, sctx.warm_sign_ms,
           t_reseed1 - t_reseed0);

    /* On-demand self-tests (incremental + full 12-PQC) */
    CHECK(api.perform_self_test() == QUANTAEGIS_FIPS_OK, "perform_self_test");
    CHECK(api.perform_full_self_test() == QUANTAEGIS_FIPS_OK, "perform_full_self_test");

    /* Negative concurrency stress test (outside the documented quiesced non-exec fork procedure):
     * fork() while a sibling thread actively invokes perform_full_self_test(), with a strict 5s
     * timeout proving the pre-lock fork guard rejects the child promptly without deadlocking. */
    lock_holder_ctx_t lh;
    lh.api = &api;
    atomic_init(&lh.entered, 0);
    atomic_init(&lh.stop, 0);
    lh.rc = 0;
    pthread_t holder_tid;
    CHECK(pthread_create(&holder_tid, NULL, lock_holder_worker, &lh) == 0, "create lock holder");
    while (!atomic_load(&lh.entered)) {
        struct timespec sl = { 0, 1000 * 1000 }; /* 1 ms */
        (void)nanosleep(&sl, NULL);
    }
    struct timespec sl_in = { 0, 2 * 1000 * 1000 }; /* 2 ms to enter MODULE.lock() */
    (void)nanosleep(&sl_in, NULL);

    pid_t post_child = fork();
    CHECK(post_child >= 0, "contended post-init fork");
    if (post_child == 0) {
        quantaegis_fips_status_t cst;
        if (api.show_status(&cst) != QUANTAEGIS_FIPS_ERR_FORK_DETECTED) _exit(20);
        uint8_t out[32];
        if (api.sha256(abc, 3, out, sizeof(out)) != QUANTAEGIS_FIPS_ERR_FORK_DETECTED) _exit(21);
        if (api.shake128(huge_buf, 3, huge_buf + 32, huge_out_len) != QUANTAEGIS_FIPS_ERR_FORK_DETECTED) _exit(23);
        if (api.shake256(huge_buf, 3, huge_buf + 32, huge_out_len) != QUANTAEGIS_FIPS_ERR_FORK_DETECTED) _exit(24);
        if (api.init() != QUANTAEGIS_FIPS_ERR_FORK_DETECTED) _exit(22);
        _exit(0);
    }
    int post_status = 0;
    int post_wrc = wait_child_bounded(post_child, 5000, &post_status);
    atomic_store(&lh.stop, 1);
    CHECK(pthread_join(holder_tid, NULL) == 0, "join lock holder");
    CHECK(lh.rc == 0, "lock holder completed cleanly");
    CHECK(post_wrc == 0, "contended post-init child returned promptly without deadlock");
    CHECK(WIFEXITED(post_status) && WEXITSTATUS(post_status) == 0, "post-init child returned FORK_DETECTED");

    /* Zeroize -> blocked -> explicit re-init -> operational again */
    CHECK(api.zeroize_all() == QUANTAEGIS_FIPS_OK, "zeroize_all");
    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK && st.state == QUANTAEGIS_FIPS_STATE_ZEROIZED && st.active_handles == 0, "zeroized status");
    CHECK(api.sha256(abc, 3, d32, sizeof(d32)) == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED, "service blocked after zeroize");
    CHECK(api.shake128(huge_buf, 3, huge_buf + 32, huge_out_len) == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED,
          "zeroized shake128 huge out_len returns SELF_TEST_FAILED");
    CHECK(api.shake256(huge_buf, 3, huge_buf + 32, huge_out_len) == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED,
          "zeroized shake256 huge out_len returns SELF_TEST_FAILED");
    CHECK(api.init() == QUANTAEGIS_FIPS_OK, "re-init after zeroize");
    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK && st.approved_mode == (expect_production ? 1 : 0), "approved_mode after re-init");
    CHECK(api.sha256(abc, 3, d32, sizeof(d32)) == QUANTAEGIS_FIPS_OK, "service works after re-init");
    CHECK(api.zeroize_all() == QUANTAEGIS_FIPS_OK, "final zeroize_all");
    return 0;
}

static int test_full_dev_suite(const char *sealed_so, const char *unused, const char *tmpdir) {
    (void)unused;
    (void)tmpdir;
    return run_full_operational_suite(sealed_so, false);
}

static int test_production_fips_host_suite(const char *sealed_prod_so, const char *unused, const char *tmpdir) {
    (void)unused;
    (void)tmpdir;
    return run_full_operational_suite(sealed_prod_so, true);
}

/* ============================================================================
 * Child test 2: Unsealed .so fails closed & permanently latches ErrorState
 * ============================================================================ */
static int test_unsealed_rejected(const char *unsealed_so, const char *unused, const char *tmpdir) {
    (void)unused;
    (void)tmpdir;
    fips_api_t api;
    CHECK(load_fips_api(unsealed_so, &api) == 0, "load unsealed .so");
    CHECK(api.init() == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED, "unsealed init must fail");
    quantaegis_fips_status_t st;
    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK, "show_status after failure");
    CHECK(st.state == QUANTAEGIS_FIPS_STATE_ERROR && st.approved_mode == 0, "latched ErrorState");
    CHECK(api.init() == QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE, "second init permanently locked");
    uint8_t huge_buf[64];
    memset(huge_buf, 0xBB, sizeof(huge_buf));
    memcpy(huge_buf, "abc", 3);
    CHECK(api.shake128(huge_buf, 3, huge_buf + 32, (size_t)PTRDIFF_MAX) == QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE,
          "error-state shake128 huge out_len returns MODULE_IN_ERROR_STATE");
    CHECK(api.shake256(huge_buf, 3, huge_buf + 32, (size_t)PTRDIFF_MAX) == QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE,
          "error-state shake256 huge out_len returns MODULE_IN_ERROR_STATE");
    CHECK(huge_buf[32] == 0xBB, "error-state shake preserves output byte");
    return 0;
}

/* ============================================================================
 * Child test 3: 1-byte tampered .so fails closed & permanently latches ErrorState
 * ============================================================================ */
static int test_one_byte_tamper_rejected(const char *sealed_so, const char *unused, const char *tmpdir) {
    (void)unused;
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s/tampered.so", tmpdir);
    CHECK(copy_file_exclusive(sealed_so, tmp_path) == 0, "copy sealed .so for tamper");

    /* Flip 1 bit in the last byte of the ELF file (trailing section header area, still dlopenable). */
    int fd = open(tmp_path, O_RDWR);
    CHECK(fd >= 0, "open tampered copy");
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size > 64, "stat tampered copy");
    uint8_t b = 0;
    CHECK(pread(fd, &b, 1, st.st_size - 1) == 1, "pread last byte");
    b ^= 0x01;
    CHECK(pwrite(fd, &b, 1, st.st_size - 1) == 1, "pwrite last byte");
    close(fd);

    fips_api_t api;
    CHECK(load_fips_api(tmp_path, &api) == 0, "dlopen tampered .so must succeed so integrity check runs");
    CHECK(api.init() == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED, "tampered init must fail with SELF_TEST_FAILED");
    quantaegis_fips_status_t fst;
    CHECK(api.show_status(&fst) == QUANTAEGIS_FIPS_OK && fst.state == QUANTAEGIS_FIPS_STATE_ERROR, "tampered latched ErrorState");
    CHECK(api.init() == QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE, "tampered second init permanently locked");
    unlink(tmp_path);
    return 0;
}

/* ============================================================================
 * Child test 4: Post-dlopen path swap (different inode at same path) fails closed
 * ============================================================================ */
static int test_path_swap_rejected(const char *sealed_so, const char *unused, const char *tmpdir) {
    (void)unused;
    char path_a[512], path_b[512];
    snprintf(path_a, sizeof(path_a), "%s/swap_a.so", tmpdir);
    snprintf(path_b, sizeof(path_b), "%s/swap_b.so", tmpdir);
    CHECK(copy_file_exclusive(sealed_so, path_a) == 0, "copy path_a");
    CHECK(copy_file_exclusive(sealed_so, path_b) == 0, "copy path_b");

    fips_api_t api;
    CHECK(load_fips_api(path_a, &api) == 0, "dlopen path_a");
    CHECK(api.init() == QUANTAEGIS_FIPS_OK, "init on path_a");

    /* Atomically replace path_a with a different inode (even a valid sealed copy!). */
    CHECK(rename(path_b, path_a) == 0, "rename path_b -> path_a");
    CHECK(api.perform_self_test() == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED, "path swap detected by self-test");
    quantaegis_fips_status_t fst;
    CHECK(api.show_status(&fst) == QUANTAEGIS_FIPS_OK && fst.state == QUANTAEGIS_FIPS_STATE_ERROR, "path swap latched ErrorState");

    unlink(path_a);
    unlink(path_b);
    return 0;
}

/* ============================================================================
 * Child test 5: Post-dlopen same-inode overwrite fails closed
 * ============================================================================ */
static int test_same_inode_overwrite_rejected(const char *sealed_so, const char *unused, const char *tmpdir) {
    (void)unused;
    char path_a[512];
    snprintf(path_a, sizeof(path_a), "%s/inplace.so", tmpdir);
    CHECK(copy_file_exclusive(sealed_so, path_a) == 0, "copy for in-place overwrite");

    fips_api_t api;
    CHECK(load_fips_api(path_a, &api) == 0, "dlopen inplace copy");
    CHECK(api.init() == QUANTAEGIS_FIPS_OK, "init before overwrite");

    /* Modify the SAME inode in place (1-byte tail flip + mtime/ctime change). */
    int fd = open(path_a, O_RDWR);
    CHECK(fd >= 0, "open inplace copy O_RDWR");
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size > 64, "fstat inplace copy");
    uint8_t b = 0;
    CHECK(pread(fd, &b, 1, st.st_size - 1) == 1, "pread tail");
    b ^= 0x80;
    CHECK(pwrite(fd, &b, 1, st.st_size - 1) == 1, "pwrite tail");
    close(fd);

    CHECK(api.perform_self_test() == QUANTAEGIS_FIPS_ERR_SELF_TEST_FAILED, "same-inode overwrite detected");
    quantaegis_fips_status_t fst;
    CHECK(api.show_status(&fst) == QUANTAEGIS_FIPS_OK && fst.state == QUANTAEGIS_FIPS_STATE_ERROR, "overwrite latched ErrorState");

    unlink(path_a);
    return 0;
}

/* ============================================================================
 * Child test 6: Production build fail-closed on non-FIPS host (`fips_enabled != 1`)
 * ============================================================================ */
static int test_production_fail_closed(const char *sealed_prod_so, const char *unused, const char *tmpdir) {
    (void)unused;
    (void)tmpdir;
    /* Log host `/proc/sys/crypto/fips_enabled` precondition explicitly for CI auditability. */
    int pfd = open("/proc/sys/crypto/fips_enabled", O_RDONLY);
    if (pfd >= 0) {
        char pbuf[16];
        ssize_t n = read(pfd, pbuf, sizeof(pbuf) - 1);
        close(pfd);
        if (n > 0) {
            pbuf[n] = '\0';
            while (n > 0 && (pbuf[n - 1] == '\n' || pbuf[n - 1] == '\r')) pbuf[--n] = '\0';
            printf("    [HOST] /proc/sys/crypto/fips_enabled = \"%s\"\n", pbuf);
            CHECK(strcmp(pbuf, "1") != 0, "host must have fips_enabled != 1 for fail-closed test");
        }
    } else {
        printf("    [HOST] /proc/sys/crypto/fips_enabled unavailable (errno=%d)\n", errno);
    }

    fips_api_t api;
    CHECK(load_fips_api(sealed_prod_so, &api) == 0, "load sealed production .so");

    quantaegis_fips_version_t ver;
    CHECK(api.show_version(&ver) == QUANTAEGIS_FIPS_OK, "prod show_version");
    CHECK(ver.fips_submission_build == 1, "prod must report fips_submission_build == 1");
    CHECK(ver.security_level == 1, "prod security_level == 1");

    /* On a non-FIPS host, ELF integrity and base CASTs pass, and Case 4 AF_ALG parent RBGC MUST
     * fail closed with ERR_ENTROPY_FAILED and permanently latch ErrorState! */
    int32_t rc = api.init();
    CHECK(rc == QUANTAEGIS_FIPS_ERR_ENTROPY_FAILED, "prod init must fail with ERR_ENTROPY_FAILED on non-FIPS host");

    quantaegis_fips_status_t st;
    CHECK(api.show_status(&st) == QUANTAEGIS_FIPS_OK, "prod show_status after failure");
    CHECK(st.state == QUANTAEGIS_FIPS_STATE_ERROR, "prod latched ErrorState");
    CHECK(st.approved_mode == 0, "prod approved_mode == 0 in ErrorState");
    CHECK(api.init() == QUANTAEGIS_FIPS_ERR_MODULE_IN_ERROR_STATE, "prod permanently locked after failure");
    return 0;
}

int main(int argc, char **argv) {
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    (void)setvbuf(stderr, NULL, _IONBF, 0);
    char tmp_template[] = "/tmp/quantaegis_fips_test_XXXXXX";
    const char *tmpdir = mkdtemp(tmp_template);
    if (tmpdir == NULL) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    int rc = 2;
    if (argc >= 3 && strcmp(argv[1], "--mode=production-fail-closed") == 0) {
        printf("=== [FIPS 140-3 C11 Harness] Production Fail-Closed Check ===\n");
        rc = run_in_child(
            test_production_fail_closed,
            argv[2],
            NULL,
            tmpdir,
            "Production AF_ALG build fails closed on non-FIPS host & latches ErrorState");
    } else if (argc >= 3 && strcmp(argv[1], "--mode=production-fips-host") == 0) {
        printf("=== [FIPS 140-3 C11 Harness] Production FIPS-Host Acceptance Suite (AF_ALG Case 4) ===\n");
        rc = 0;
        if (run_in_child(test_production_fips_host_suite, argv[2], NULL, tmpdir,
                         "Production AF_ALG Case 4 + approved_mode=1 + >16,384 B reseed + 26 APIs + fork + 128 KiB SLH-DSA") != 0) rc = 1;
        if (rc == 0 && argc >= 4 &&
            run_in_child(test_unsealed_rejected, argv[3], NULL, tmpdir,
                         "Production unsealed .so rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_one_byte_tamper_rejected, argv[2], NULL, tmpdir,
                                    "Production 1-byte tampered .so rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_path_swap_rejected, argv[2], NULL, tmpdir,
                                    "Production post-dlopen path swap rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_same_inode_overwrite_rejected, argv[2], NULL, tmpdir,
                                    "Production post-dlopen same-inode overwrite rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0) {
            printf("=== ALL PRODUCTION FIPS-HOST ACCEPTANCE CHECKS PASSED ===\n");
        }
    } else if (argc >= 4 && strcmp(argv[1], "--mode=dev") == 0) {
        printf("=== [FIPS 140-3 C11 Harness] Full Dev/CI Compliance, Tamper, Fork & 128 KiB Stack Suite ===\n");
        rc = 0;
        if (run_in_child(test_full_dev_suite, argv[2], NULL, tmpdir, "All 26 C ABI services + IG 2.4.C + >16,384 B reseed + pre/contended fork + 128 KiB SLH-DSA") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_unsealed_rejected, argv[3], NULL, tmpdir, "Unsealed .so rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_one_byte_tamper_rejected, argv[2], NULL, tmpdir, "1-byte tampered .so rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_path_swap_rejected, argv[2], NULL, tmpdir, "Post-dlopen path swap rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0 && run_in_child(test_same_inode_overwrite_rejected, argv[2], NULL, tmpdir, "Post-dlopen same-inode overwrite rejected & latches ErrorState") != 0) rc = 1;
        if (rc == 0) {
            printf("=== ALL FIPS 140-3 C11 COMPLIANCE & TAMPER CHECKS PASSED ===\n");
        }
    } else {
        fprintf(stderr, "Usage:\n");
        fprintf(stderr, "  %s --mode=dev <sealed_dev_so> <unsealed_dev_so>\n", argv[0]);
        fprintf(stderr, "  %s --mode=production-fail-closed <sealed_prod_so>\n", argv[0]);
        fprintf(stderr, "  %s --mode=production-fips-host <sealed_prod_so> [unsealed_prod_so]\n", argv[0]);
    }

    (void)rmdir(tmpdir);
    return rc;
}
