/*
 * QuantAegis C11 <-> Python Cross-Language Quickstart
 *
 * Demonstrates two practical ABI-boundary workflows against a packaged
 * `quantaegis-ffi` release archive (`quantaegis.h` + shared library):
 *
 *   Flow 1 (`verify-manifest`):
 *     Offline distribution manifest + payload verification (Python signs -> C11 verifies).
 *     Enforces strict 5-stage validation:
 *       1. Hard read-size caps on manifest (<= 512 B) and payload (<= 1 MiB)
 *          before signature verification or one-shot SHA3-256 hashing.
 *       2. RFC 10073 composite signature verification (`MLDSA65-Ed25519-SHA512`)
 *          under a caller-supplied pre-pinned trusted verifying key and purpose-specific ctx.
 *       3. Bounded canonical binary manifest parsing with strict trailing-byte rejection.
 *       4. Exact match of `product` and `version` against caller expectations.
 *       5. One-shot `quantaegis_sha3_256` recomputation over the candidate payload file
 *          and constant-time comparison with the manifest's `payload_sha3_256`.
 *
 *   Flow 2 (`xwing-responder` and test-only `xwing-harness`):
 *     Cross-language CFRG X-Wing hybrid KEM exchange (C11 keygen -> Python encaps -> C11 decaps).
 *     In normal mode (`xwing-responder`), only the public encapsulation key (`ek`, 1,216 B)
 *     and public ciphertext (`ct`, 1,120 B) cross the process boundary; `dk` and the derived
 *     shared secret stay inside C11 memory and are wiped via `quantaegis_zeroize`.
 *
 * Build against an extracted `quantaegis-ffi` release archive (see README.md):
 *   Linux:
 *     cc -std=c11 -Wall -Wextra -Werror -I<archive>/include c/quantaegis_quickstart.c \
 *        -L<archive>/lib -lquantaegis_ffi -Wl,-rpath,<archive>/lib -o quantaegis_quickstart
 *   macOS:
 *     cc -std=c11 -Wall -Wextra -Werror -I<archive>/include c/quantaegis_quickstart.c \
 *        -L<archive>/lib -lquantaegis_ffi -Wl,-rpath,<archive>/lib -o quantaegis_quickstart
 *   Windows (x64 Native Tools Command Prompt):
 *     cl /nologo /std:c11 /utf-8 /W4 /WX /I<archive>\include c\quantaegis_quickstart.c \
 *        <archive>\lib\quantaegis_ffi.dll.lib /Fe:quantaegis_quickstart.exe /link /STACK:8388608
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <wchar.h>
#ifdef _MSC_VER
#pragma warning(push, 3)
#pragma warning(disable : 5105)
#endif
#include <windows.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif
#else
#include <signal.h>
#ifndef SIGPIPE
#error "SIGPIPE must be defined on POSIX platforms"
#endif
#endif

#include "quantaegis.h"

/* Distinct exit codes for stage-by-stage verification in automated tests. */
enum {
    EXIT_OK              = 0,
    EXIT_USAGE           = 2,
    EXIT_STAGE_ABI       = 10,
    EXIT_STAGE_LIMIT     = 11,
    EXIT_STAGE_SIGNATURE = 12,
    EXIT_STAGE_PARSE     = 13,
    EXIT_STAGE_METADATA  = 14,
    EXIT_STAGE_DIGEST    = 15,
    EXIT_STAGE_KEM       = 16
};

/* Canonical binary manifest specification (`QAMG` v1). */
static const uint8_t MANIFEST_MAGIC[4] = { 'Q', 'A', 'M', 'G' };
static const uint8_t MANIFEST_FORMAT_VERSION = 0x01u;
static const char DEFAULT_MANIFEST_CTX[] = "quantaegis-example-manifest-v1";

enum {
    MANIFEST_MAX_PRODUCT_LEN = 128u,
    MANIFEST_MAX_VERSION_LEN = 64u,
    /*
     * Max valid manifest is 4 + 1 + 4 + 128 + 4 + 64 + 32 = 237 bytes.
     * Capping reads at 512 bytes rejects oversized inputs before signature
     * verification while still letting smaller validly-signed trailing-byte
     * inputs reach and fail Stage 3 (strict parser).
     */
    MANIFEST_MAX_BYTES       = 512u,
    /* Hard cap for one-shot `quantaegis_sha3_256` payload reads (1 MiB). */
    PAYLOAD_MAX_BYTES        = 1048576u,
    /* Upper bounds for reading untrusted key/signature inputs before C ABI length checks. */
    PK_READ_CAP              = QUANTAEGIS_MLDSA65_ED25519_PK_LEN + 64u,
    SIG_READ_CAP             = QUANTAEGIS_MLDSA65_ED25519_SIG_LEN + 64u,
    /* Upper bound for hex-encoded X-Wing inputs in Flow 2 line protocol. */
    XWING_BIN_BUF_CAP        = 2048u,
    XWING_LINE_BUF_CAP       = 8192u
};

/* Non-NULL 1-byte sentinel used when passing a 0-length buffer to APIs that forbid NULL. */
static const uint8_t NON_NULL_SENTINEL = 0u;

#ifdef _WIN32
static wchar_t *utf8_to_wide(const char *utf8) {
    if (utf8 == NULL) {
        return NULL;
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (needed <= 0) {
        return NULL;
    }
    wchar_t *wide = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (wide == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, wide, needed) <= 0) {
        free(wide);
        return NULL;
    }
    return wide;
}

static char *wide_to_utf8(const wchar_t *wide) {
    if (wide == NULL) {
        return NULL;
    }
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) {
        return NULL;
    }
    char *utf8 = (char *)malloc((size_t)needed);
    if (utf8 == NULL) {
        return NULL;
    }
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, utf8, needed, NULL, NULL) <= 0) {
        free(utf8);
        return NULL;
    }
    return utf8;
}
#endif

static FILE *open_binary_read(const char *path) {
    FILE *fp = NULL;
#ifdef _WIN32
    wchar_t *wide_path = utf8_to_wide(path);
    if (wide_path == NULL) {
        return NULL;
    }
#ifdef _MSC_VER
    if (_wfopen_s(&fp, wide_path, L"rb") != 0) {
        fp = NULL;
    }
#else
    fp = _wfopen(wide_path, L"rb");
#endif
    free(wide_path);
#else
    fp = fopen(path, "rb");
#endif
    return fp;
}

/*
 * Reads a file into a freshly allocated buffer while enforcing `max_bytes`
 * strictly during streaming `fread` (immune to `fseek`/`ftell` TOCTOU or pipes).
 *
 * Returns:
 *   0  on success (`*out_buf` may be NULL if `*out_len == 0`)
 *   1  if the file exceeded `max_bytes` (`*out_too_large = 1`)
 *  -1  on I/O or allocation error
 */
static int read_file_bounded(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len,
    int *out_too_large
) {
    FILE *fp = NULL;
    uint8_t *buf = NULL;
    size_t cap = 0u;
    size_t total = 0u;
    int status = -1;

    *out_buf = NULL;
    *out_len = 0u;
    *out_too_large = 0;

    if (max_bytes > (size_t)PTRDIFF_MAX - 1u) {
        return -1;
    }

    fp = open_binary_read(path);
    if (fp == NULL) {
        return -1;
    }

    for (;;) {
        if (total == cap) {
            /* Probe before growing. At the limit, read exactly one more byte. */
            int next = fgetc(fp);
            if (next == EOF) {
                if (ferror(fp)) {
                    goto cleanup;
                }
                break;
            }
            if (total == max_bytes) {
                *out_too_large = 1;
                status = 1;
                goto cleanup;
            }
            size_t new_cap = max_bytes;
            if (cap == 0u) {
                if (new_cap > 256u) {
                    new_cap = 256u;
                }
            } else if (cap <= max_bytes / 2u) {
                new_cap = cap * 2u;
            }
            uint8_t *grown = (uint8_t *)realloc(buf, new_cap);
            if (grown == NULL) {
                goto cleanup;
            }
            buf = grown;
            cap = new_cap;
            buf[total++] = (uint8_t)next;
        }

        if (total < cap) {
            /* Read directly into the unused tail of the bounded allocation. */
            size_t n = fread(buf + total, 1u, cap - total, fp);
            total += n;
            if (ferror(fp)) {
                goto cleanup;
            }
            if (feof(fp)) {
                break;
            }
        }
    }

    *out_buf = buf;
    *out_len = total;
    buf = NULL;
    status = 0;

cleanup:
    if (fp != NULL) {
        fclose(fp);
    }
    if (buf != NULL) {
        quantaegis_zeroize(buf, cap);
        free(buf);
    }
    return status;
}

static uint32_t read_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         | (uint32_t)p[3];
}

static int has_disallowed_control_byte(const uint8_t *data, size_t len) {
    for (size_t i = 0u; i < len; ++i) {
        if (data[i] < 0x20u || data[i] == 0x7Fu) {
            return 1;
        }
    }
    return 0;
}

static int ct_equal_bytes(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

typedef struct {
    const uint8_t *product;
    size_t product_len;
    const uint8_t *version;
    size_t version_len;
    const uint8_t *payload_sha3_256;
} parsed_manifest_t;

/*
 * Stage 3: Strict bounded canonical parser for `QAMG` v1 manifests.
 * Rejects bad magic, unsupported format version, zero-length or overlong fields,
 * embedded NUL bytes, truncation, and any trailing bytes.
 */
static int parse_manifest_strict(
    const uint8_t *data,
    size_t len,
    parsed_manifest_t *out,
    const char **err_reason
) {
    const size_t min_len = 4u + 1u + 4u + 4u + QUANTAEGIS_SHA3_256_DIGEST_LEN;
    size_t pos = 0u;
    uint32_t product_len = 0u;
    uint32_t version_len = 0u;

    memset(out, 0, sizeof(*out));
    *err_reason = "unknown parse error";

    if (data == NULL || len < min_len) {
        *err_reason = "manifest shorter than minimum header + digest length";
        return 1;
    }

    if (memcmp(data + pos, MANIFEST_MAGIC, sizeof(MANIFEST_MAGIC)) != 0) {
        *err_reason = "invalid manifest magic";
        return 1;
    }
    pos += sizeof(MANIFEST_MAGIC);

    if (data[pos] != MANIFEST_FORMAT_VERSION) {
        *err_reason = "unsupported manifest format version";
        return 1;
    }
    pos += 1u;

    if (len - pos < 4u) {
        *err_reason = "truncated product length";
        return 1;
    }
    product_len = read_be32(data + pos);
    pos += 4u;
    if (product_len == 0u || product_len > MANIFEST_MAX_PRODUCT_LEN) {
        *err_reason = "product length out of allowed range [1, 128]";
        return 1;
    }
    if ((size_t)product_len > len - pos) {
        *err_reason = "truncated product bytes";
        return 1;
    }
    if (has_disallowed_control_byte(data + pos, (size_t)product_len)) {
        *err_reason = "disallowed control/NUL byte in product";
        return 1;
    }
    out->product = data + pos;
    out->product_len = (size_t)product_len;
    pos += (size_t)product_len;

    if (len - pos < 4u) {
        *err_reason = "truncated version length";
        return 1;
    }
    version_len = read_be32(data + pos);
    pos += 4u;
    if (version_len == 0u || version_len > MANIFEST_MAX_VERSION_LEN) {
        *err_reason = "version length out of allowed range [1, 64]";
        return 1;
    }
    if ((size_t)version_len > len - pos) {
        *err_reason = "truncated version bytes";
        return 1;
    }
    if (has_disallowed_control_byte(data + pos, (size_t)version_len)) {
        *err_reason = "disallowed control/NUL byte in version";
        return 1;
    }
    out->version = data + pos;
    out->version_len = (size_t)version_len;
    pos += (size_t)version_len;

    if (len - pos < QUANTAEGIS_SHA3_256_DIGEST_LEN) {
        *err_reason = "truncated payload_sha3_256 digest";
        return 1;
    }
    if (len - pos > QUANTAEGIS_SHA3_256_DIGEST_LEN) {
        *err_reason = "unexpected trailing bytes after payload_sha3_256";
        return 1;
    }
    out->payload_sha3_256 = data + pos;
    return 0;
}

static int cmd_verify_manifest(int argc, char **argv) {
    const char *pk_path = NULL;
    const char *manifest_path = NULL;
    const char *sig_path = NULL;
    const char *payload_path = NULL;
    const char *expected_product = NULL;
    const char *expected_version = NULL;
    const char *ctx_str = DEFAULT_MANIFEST_CTX;

    uint8_t *pk_buf = NULL;
    size_t pk_len = 0u;
    uint8_t *sig_buf = NULL;
    size_t sig_len = 0u;
    uint8_t *manifest_buf = NULL;
    size_t manifest_len = 0u;
    uint8_t *payload_buf = NULL;
    size_t payload_len = 0u;
    uint8_t actual_digest[QUANTAEGIS_SHA3_256_DIGEST_LEN];
    parsed_manifest_t parsed;
    const char *parse_err = NULL;
    int too_large = 0;
    int rc_read = 0;
    int exit_code = EXIT_USAGE;

    memset(actual_digest, 0, sizeof(actual_digest));

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--pk") == 0 && i + 1 < argc) {
            pk_path = argv[++i];
        } else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
            manifest_path = argv[++i];
        } else if (strcmp(argv[i], "--sig") == 0 && i + 1 < argc) {
            sig_path = argv[++i];
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload_path = argv[++i];
        } else if (strcmp(argv[i], "--expected-product") == 0 && i + 1 < argc) {
            expected_product = argv[++i];
        } else if (strcmp(argv[i], "--expected-version") == 0 && i + 1 < argc) {
            expected_version = argv[++i];
        } else if (strcmp(argv[i], "--ctx") == 0 && i + 1 < argc) {
            ctx_str = argv[++i];
        } else {
            fprintf(stderr, "[usage] unknown or incomplete option: %s\n", argv[i]);
            goto cleanup;
        }
    }

    if (pk_path == NULL || manifest_path == NULL || sig_path == NULL || payload_path == NULL
        || expected_product == NULL || expected_version == NULL) {
        fprintf(
            stderr,
            "[usage] verify-manifest requires --pk --manifest --sig --payload "
            "--expected-product --expected-version [--ctx]\n"
        );
        goto cleanup;
    }

    /*
     * Stage 1: Enforce hard read limits on manifest and candidate payload BEFORE
     * calling signature verification or one-shot `quantaegis_sha3_256`.
     */
    rc_read = read_file_bounded(manifest_path, MANIFEST_MAX_BYTES, &manifest_buf, &manifest_len, &too_large);
    if (too_large) {
        fprintf(stderr, "[stage:limit] manifest exceeds maximum allowed size (%u bytes)\n",
                (unsigned)MANIFEST_MAX_BYTES);
        exit_code = EXIT_STAGE_LIMIT;
        goto cleanup;
    }
    if (rc_read != 0) {
        fprintf(stderr, "[usage] failed to read manifest file: %s\n", manifest_path);
        exit_code = EXIT_USAGE;
        goto cleanup;
    }

    rc_read = read_file_bounded(payload_path, PAYLOAD_MAX_BYTES, &payload_buf, &payload_len, &too_large);
    if (too_large) {
        fprintf(stderr, "[stage:limit] payload exceeds maximum allowed size (%u bytes)\n",
                (unsigned)PAYLOAD_MAX_BYTES);
        exit_code = EXIT_STAGE_LIMIT;
        goto cleanup;
    }
    if (rc_read != 0) {
        fprintf(stderr, "[usage] failed to read payload file: %s\n", payload_path);
        exit_code = EXIT_USAGE;
        goto cleanup;
    }

    rc_read = read_file_bounded(pk_path, PK_READ_CAP, &pk_buf, &pk_len, &too_large);
    if (too_large) {
        fprintf(stderr, "[stage:limit] public key file exceeds read cap (%u bytes)\n",
                (unsigned)PK_READ_CAP);
        exit_code = EXIT_STAGE_LIMIT;
        goto cleanup;
    }
    if (rc_read != 0) {
        fprintf(stderr, "[usage] failed to read public key file: %s\n", pk_path);
        exit_code = EXIT_USAGE;
        goto cleanup;
    }

    rc_read = read_file_bounded(sig_path, SIG_READ_CAP, &sig_buf, &sig_len, &too_large);
    if (too_large) {
        fprintf(stderr, "[stage:limit] signature file exceeds read cap (%u bytes)\n",
                (unsigned)SIG_READ_CAP);
        exit_code = EXIT_STAGE_LIMIT;
        goto cleanup;
    }
    if (rc_read != 0) {
        fprintf(stderr, "[usage] failed to read signature file: %s\n", sig_path);
        exit_code = EXIT_USAGE;
        goto cleanup;
    }

    /*
     * Stage 2: Verify composite MLDSA65-Ed25519-SHA512 signature under the
     * caller-pinned trusted verifying key BEFORE parsing any manifest field.
     * Respects Buffer Contract [B2]: `pk` and `sig` must be non-NULL even if len == 0.
     */
    {
        size_t ctx_len = strlen(ctx_str);
        quantaegis_status_t st = quantaegis_mldsa65_ed25519_verify(
            pk_buf != NULL ? pk_buf : &NON_NULL_SENTINEL,
            pk_len,
            manifest_buf,
            manifest_len,
            ctx_len > 0u ? (const uint8_t *)ctx_str : NULL,
            ctx_len,
            sig_buf != NULL ? sig_buf : &NON_NULL_SENTINEL,
            sig_len
        );
        if (st != QUANTAEGIS_OK) {
            fprintf(stderr, "[stage:signature] MLDSA65-Ed25519 verification failed: %s (code=%d)\n",
                    quantaegis_status_message(st), (int)st);
            exit_code = EXIT_STAGE_SIGNATURE;
            goto cleanup;
        }
    }

    /* Stage 3: Strict bounded parse of the authenticated manifest & trailing-byte rejection. */
    if (parse_manifest_strict(manifest_buf, manifest_len, &parsed, &parse_err) != 0) {
        fprintf(stderr, "[stage:parse] canonical manifest rejected: %s\n", parse_err);
        exit_code = EXIT_STAGE_PARSE;
        goto cleanup;
    }

    /* Stage 4: Exact match of `product` and `version` against caller expectations. */
    {
        size_t expected_product_len = strlen(expected_product);
        size_t expected_version_len = strlen(expected_version);
        if (parsed.product_len != expected_product_len
            || memcmp(parsed.product, expected_product, expected_product_len) != 0) {
            fprintf(stderr, "[stage:metadata] product mismatch (manifest='%.*s', expected='%s')\n",
                    (int)parsed.product_len, (const char *)parsed.product, expected_product);
            exit_code = EXIT_STAGE_METADATA;
            goto cleanup;
        }
        if (parsed.version_len != expected_version_len
            || memcmp(parsed.version, expected_version, expected_version_len) != 0) {
            fprintf(stderr, "[stage:metadata] version mismatch (manifest='%.*s', expected='%s')\n",
                    (int)parsed.version_len, (const char *)parsed.version, expected_version);
            exit_code = EXIT_STAGE_METADATA;
            goto cleanup;
        }
    }

    /* Stage 5: Recompute SHA3-256 of the candidate payload and compare with manifest digest. */
    {
        quantaegis_status_t st = quantaegis_sha3_256(
            payload_buf,
            payload_len,
            actual_digest,
            sizeof(actual_digest)
        );
        if (st != QUANTAEGIS_OK) {
            fprintf(stderr, "[stage:digest] quantaegis_sha3_256 failed: %s (code=%d)\n",
                    quantaegis_status_message(st), (int)st);
            exit_code = EXIT_STAGE_DIGEST;
            goto cleanup;
        }
        if (!ct_equal_bytes(actual_digest, parsed.payload_sha3_256, sizeof(actual_digest))) {
            fprintf(stderr, "[stage:digest] candidate payload SHA3-256 does not match signed manifest\n");
            exit_code = EXIT_STAGE_DIGEST;
            goto cleanup;
        }
    }

    printf("[ok] verified manifest and payload: product=%.*s version=%.*s payload_bytes=%zu\n",
           (int)parsed.product_len, (const char *)parsed.product,
           (int)parsed.version_len, (const char *)parsed.version,
           payload_len);
    exit_code = EXIT_OK;

cleanup:
    quantaegis_zeroize(actual_digest, sizeof(actual_digest));
    if (pk_buf != NULL) {
        free(pk_buf);
    }
    if (sig_buf != NULL) {
        free(sig_buf);
    }
    if (manifest_buf != NULL) {
        free(manifest_buf);
    }
    if (payload_buf != NULL) {
        free(payload_buf);
    }
    return exit_code;
}

/* Reuse the line buffer before the first input read. Only the public EK is printed. */
static int print_hex_lower_checked(const uint8_t *data, size_t len, char *line, size_t capacity) {
    static const char hex[] = "0123456789abcdef";
    if (len > capacity / 2u) {
        return 1;
    }
    for (size_t i = 0u; i < len; ++i) {
        line[2u * i] = hex[data[i] >> 4];
        line[2u * i + 1u] = hex[data[i] & 0x0Fu];
    }
    return fwrite(line, 1u, 2u * len, stdout) == 2u * len ? 0 : 1;
}

static int flush_stdout_checked(void) {
    if (ferror(stdout) != 0 || fflush(stdout) != 0) {
        return 1;
    }
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static int decode_hex(const char *str, size_t str_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if ((str_len % 2u) != 0u) {
        return 1;
    }
    size_t bin_len = str_len / 2u;
    if (bin_len > out_cap) {
        return 1;
    }
    for (size_t i = 0u; i < bin_len; ++i) {
        int hi = hex_nibble(str[2u * i]);
        int lo = hex_nibble(str[2u * i + 1u]);
        if (hi < 0 || lo < 0) {
            return 1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = bin_len;
    return 0;
}

static size_t trim_line_end(char *line) {
    size_t len = strlen(line);
    while (len > 0u && (line[len - 1u] == '\n' || line[len - 1u] == '\r')) {
        line[--len] = '\0';
    }
    return len;
}

/*
 * Flow 2 (normal boundary): C11 generates an ephemeral X-Wing keypair, emits ONLY the
 * public encapsulation key (`ek`, 1,216 B), receives ONLY the public ciphertext (`ct`, 1,120 B)
 * on stdin (`CT <hex>\n`), decapsulates inside C11, and zeroizes both `dk` and `ss`.
 * Neither `dk` nor `ss` ever leaves C11 memory.
 */
static int cmd_xwing_responder(void) {
    uint8_t ek[QUANTAEGIS_XWING_EK_LEN];
    uint8_t dk[QUANTAEGIS_XWING_DK_LEN];
    uint8_t ct[XWING_BIN_BUF_CAP];
    uint8_t ss[QUANTAEGIS_XWING_SHARED_SECRET_LEN];
    char line[XWING_LINE_BUF_CAP];
    size_t ct_len = 0u;
    int exit_code = EXIT_STAGE_KEM;

    memset(dk, 0, sizeof(dk));
    memset(ss, 0, sizeof(ss));

    {
        quantaegis_status_t st = quantaegis_xwing_keygen(ek, sizeof(ek), dk, sizeof(dk));
        if (st != QUANTAEGIS_OK) {
            fprintf(stderr, "[stage:kem] quantaegis_xwing_keygen failed: %s (code=%d)\n",
                    quantaegis_status_message(st), (int)st);
            goto cleanup;
        }
        st = quantaegis_xwing_validate_ek(ek, sizeof(ek));
        if (st != QUANTAEGIS_OK) {
            fprintf(stderr, "[stage:kem] quantaegis_xwing_validate_ek failed: %s (code=%d)\n",
                    quantaegis_status_message(st), (int)st);
            goto cleanup;
        }
    }

    if (printf("EK ") < 0
        || print_hex_lower_checked(ek, sizeof(ek), line, sizeof(line)) != 0
        || putchar('\n') == EOF
        || flush_stdout_checked() != 0) {
        fprintf(stderr, "[stage:kem] failed writing public ek to stdout\n");
        goto cleanup;
    }

    if (fgets(line, (int)sizeof(line), stdin) == NULL) {
        fprintf(stderr, "[stage:kem] expected 'CT <hex>' line on stdin\n");
        goto cleanup;
    }
    if (strchr(line, '\n') == NULL && !feof(stdin)) {
        fprintf(stderr, "[stage:kem] input line exceeds buffer limit\n");
        goto cleanup;
    }
    {
        size_t line_len = trim_line_end(line);
        if (line_len < 3u || strncmp(line, "CT ", 3u) != 0) {
            fprintf(stderr, "[stage:kem] malformed input line (expected 'CT <hex>')\n");
            goto cleanup;
        }
        if (decode_hex(line + 3u, line_len - 3u, ct, sizeof(ct), &ct_len) != 0) {
            fprintf(stderr, "[stage:kem] invalid hex in ciphertext input\n");
            goto cleanup;
        }
    }

    {
        quantaegis_status_t st = quantaegis_xwing_decaps(
            dk, sizeof(dk),
            ct, ct_len,
            ss, sizeof(ss)
        );
        if (st != QUANTAEGIS_OK) {
            (void)printf("DECAPS_ERR %d %s\n", (int)st, quantaegis_status_message(st));
            (void)flush_stdout_checked();
            exit_code = EXIT_STAGE_KEM;
            goto cleanup;
        }
    }

    /*
     * Production reminder: `quantaegis_xwing_decaps` uses implicit rejection and
     * returns QUANTAEGIS_OK even for modified 1,120-byte ciphertexts. Derive a
     * session key (e.g. via HKDF/SHAKE) and verify an AEAD tag or MAC to check
     * shared-secret consistency (not sender identity; authenticate peers separately
     * with a signature or authenticated channel). Never print or export `ss`.
     */
    if (printf("DECAPS_OK\n") < 0 || flush_stdout_checked() != 0) {
        fprintf(stderr, "[stage:kem] failed writing DECAPS_OK to stdout\n");
        exit_code = EXIT_STAGE_KEM;
        goto cleanup;
    }
    exit_code = EXIT_OK;

cleanup:
    quantaegis_zeroize(dk, sizeof(dk));
    quantaegis_zeroize(ss, sizeof(ss));
    return exit_code;
}

/*
 * Flow 2 (TEST HARNESS ONLY): Keeps `dk` strictly inside C11 memory, emits public `ek`,
 * and lets the automated cross-language test harness verify:
 *   - Valid Python-encapsulated `ct` -> QUANTAEGIS_OK + `memcmp(ss_dec, ss_py, 32) == 0`
 *   - 1-bit tampered ML-KEM portion of `ct` -> QUANTAEGIS_OK + `memcmp != 0` (implicit rejection)
 *   - Wrong-length `ct` / `ek` -> QUANTAEGIS_ERR_INVALID_LENGTH (-2)
 *
 * Production callers must NEVER send expected shared secrets across a process boundary;
 * use `xwing-responder` as the normal-mode template.
 */
static int cmd_xwing_harness(void) {
    uint8_t ek[QUANTAEGIS_XWING_EK_LEN];
    uint8_t dk[QUANTAEGIS_XWING_DK_LEN];
    uint8_t bin_a[XWING_BIN_BUF_CAP];
    uint8_t ss_dec[QUANTAEGIS_XWING_SHARED_SECRET_LEN];
    uint8_t ss_expected[QUANTAEGIS_XWING_SHARED_SECRET_LEN];
    char line[XWING_LINE_BUF_CAP];
    int exit_code = EXIT_STAGE_KEM;

    memset(dk, 0, sizeof(dk));
    memset(ss_dec, 0, sizeof(ss_dec));
    memset(ss_expected, 0, sizeof(ss_expected));
    memset(line, 0, sizeof(line));

    {
        quantaegis_status_t st = quantaegis_xwing_keygen(ek, sizeof(ek), dk, sizeof(dk));
        if (st != QUANTAEGIS_OK) {
            fprintf(stderr, "[stage:kem] quantaegis_xwing_keygen failed: %s (code=%d)\n",
                    quantaegis_status_message(st), (int)st);
            goto cleanup;
        }
    }

    if (printf("EK ") < 0
        || print_hex_lower_checked(ek, sizeof(ek), line, sizeof(line)) != 0
        || putchar('\n') == EOF
        || flush_stdout_checked() != 0) {
        fprintf(stderr, "[stage:kem] failed writing public ek to stdout\n");
        goto cleanup;
    }

    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(stdin)) {
            fprintf(stderr, "[stage:kem] harness input line exceeds buffer limit\n");
            goto cleanup;
        }
        size_t line_len = trim_line_end(line);
        if (line_len == 0u) {
            continue;
        }
        if (strcmp(line, "QUIT") == 0) {
            exit_code = EXIT_OK;
            goto cleanup;
        }
        if (strncmp(line, "DECAPS_CHECK ", 13u) == 0) {
            const char *arg1 = line + 13u;
            const char *space = strchr(arg1, ' ');
            size_t ct_hex_len = 0u;
            size_t ss_hex_len = 0u;
            size_t ct_len = 0u;
            size_t ss_exp_len = 0u;
            quantaegis_status_t st = QUANTAEGIS_ERR_INTERNAL;
            int write_err = 0;

            if (space == NULL) {
                (void)printf("RESULT USAGE missing expected_ss_hex\n");
                (void)flush_stdout_checked();
                goto cleanup;
            }
            ct_hex_len = (size_t)(space - arg1);
            ss_hex_len = strlen(space + 1u);

            if (decode_hex(arg1, ct_hex_len, bin_a, sizeof(bin_a), &ct_len) != 0
                || decode_hex(space + 1u, ss_hex_len, ss_expected, sizeof(ss_expected), &ss_exp_len) != 0
                || ss_exp_len != QUANTAEGIS_XWING_SHARED_SECRET_LEN) {
                (void)printf("RESULT USAGE invalid hex arguments\n");
                (void)flush_stdout_checked();
                goto cleanup;
            }

            st = quantaegis_xwing_decaps(
                dk, sizeof(dk),
                bin_a, ct_len,
                ss_dec, sizeof(ss_dec)
            );
            if (st != QUANTAEGIS_OK) {
                write_err = (printf("RESULT ERR %d %s\n", (int)st, quantaegis_status_message(st)) < 0);
            } else if (memcmp(ss_dec, ss_expected, QUANTAEGIS_XWING_SHARED_SECRET_LEN) == 0) {
                write_err = (printf("RESULT OK MATCH\n") < 0);
            } else {
                write_err = (printf("RESULT OK MISMATCH\n") < 0);
            }
            if (write_err || flush_stdout_checked() != 0) {
                goto cleanup;
            }

            quantaegis_zeroize(ss_dec, sizeof(ss_dec));
            quantaegis_zeroize(ss_expected, sizeof(ss_expected));
            quantaegis_zeroize((uint8_t *)line, sizeof(line));
            continue;
        }
        if (strncmp(line, "VALIDATE_EK ", 12u) == 0) {
            size_t ek_len = 0u;
            int write_err = 0;
            if (decode_hex(line + 12u, line_len - 12u, bin_a, sizeof(bin_a), &ek_len) != 0) {
                (void)printf("RESULT USAGE invalid ek hex\n");
                (void)flush_stdout_checked();
                goto cleanup;
            }
            quantaegis_status_t st = quantaegis_xwing_validate_ek(bin_a, ek_len);
            if (st == QUANTAEGIS_OK) {
                write_err = (printf("RESULT OK\n") < 0);
            } else {
                write_err = (printf("RESULT ERR %d %s\n", (int)st, quantaegis_status_message(st)) < 0);
            }
            if (write_err || flush_stdout_checked() != 0) {
                goto cleanup;
            }
            continue;
        }

        fprintf(stderr, "[stage:kem] unknown harness command\n");
        goto cleanup;
    }

    exit_code = EXIT_OK;

cleanup:
    quantaegis_zeroize(dk, sizeof(dk));
    quantaegis_zeroize(ss_dec, sizeof(ss_dec));
    quantaegis_zeroize(ss_expected, sizeof(ss_expected));
    quantaegis_zeroize((uint8_t *)line, sizeof(line));
    return exit_code;
}

static int cmd_version(void) {
    printf("abi=%u version=%s\n",
           (unsigned)quantaegis_abi_version(),
           quantaegis_version_string());
    return EXIT_OK;
}

static int run_main(int argc, char **argv) {
#ifndef _WIN32
    /*
     * Ignore SIGPIPE so a closed stdout pipe yields a stdio write/flush error
     * and routes through `cleanup:` (`quantaegis_zeroize`) instead of killing
     * the process mid-flight.
     */
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        fprintf(stderr, "[stage:init] failed to configure SIGPIPE handling\n");
        return EXIT_STAGE_KEM;
    }
#endif

    if (quantaegis_abi_version() != QUANTAEGIS_ABI_VERSION) {
        fprintf(stderr, "[stage:abi] header ABI v%u != shared library ABI v%u\n",
                (unsigned)QUANTAEGIS_ABI_VERSION, (unsigned)quantaegis_abi_version());
        return EXIT_STAGE_ABI;
    }

    if (argc < 2) {
        fprintf(stderr,
                "Usage: %s <version | verify-manifest ... | xwing-responder | xwing-harness>\n",
                argc > 0 ? argv[0] : "quantaegis_quickstart");
        return EXIT_USAGE;
    }

    if (strcmp(argv[1], "version") == 0) {
        return cmd_version();
    }
    if (strcmp(argv[1], "verify-manifest") == 0) {
        return cmd_verify_manifest(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "xwing-responder") == 0) {
        return cmd_xwing_responder();
    }
    if (strcmp(argv[1], "xwing-harness") == 0) {
        return cmd_xwing_harness();
    }

    fprintf(stderr, "[usage] unknown subcommand: %s\n", argv[1]);
    return EXIT_USAGE;
}

#ifdef _WIN32
int wmain(int argc, wchar_t **wargv) {
    int count = argc > 0 ? argc : 0;
    char **utf8_argv = (char **)calloc((size_t)(count > 0 ? count : 1), sizeof(char *));
    int exit_code = EXIT_USAGE;

    if (utf8_argv == NULL) {
        fprintf(stderr, "[usage] out of memory converting UTF-16 arguments\n");
        return EXIT_USAGE;
    }

    for (int i = 0; i < count; ++i) {
        utf8_argv[i] = wide_to_utf8(wargv[i]);
        if (utf8_argv[i] == NULL) {
            fprintf(stderr, "[usage] failed to convert command-line argument %d to UTF-8\n", i);
            goto cleanup;
        }
    }

    exit_code = run_main(count, utf8_argv);

cleanup:
    for (int i = 0; i < count; ++i) {
        free(utf8_argv[i]);
    }
    free(utf8_argv);
    return exit_code;
}
#else
int main(int argc, char **argv) {
    return run_main(argc, argv);
}
#endif
