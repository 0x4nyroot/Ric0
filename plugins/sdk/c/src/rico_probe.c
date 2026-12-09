#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "rico_probe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>
#include <schannel.h>
#include <io.h>
typedef SSIZE_T ssize_t;
#ifndef close
#define close closesocket
#endif

static void ensure_winsock_initialized(void) {
    static int s_init = 0;
    if (!s_init) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            s_init = 1;
        }
    }
}
#elif defined(RICO_WIN32_SHIM_TEST)
#include "hal/win32_compat_shim.h"
#include <dlfcn.h>
static void ensure_winsock_initialized(void) {
    static int s_init = 0;
    if (!s_init) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            s_init = 1;
        }
    }
}
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <dlfcn.h>
#include <dirent.h>
#include <poll.h>
#define ensure_winsock_initialized() ((void)0)
#endif

#if defined(MSG_NOSIGNAL) && !defined(_WIN32)
#define RICO_SEND_FLAGS MSG_NOSIGNAL
#else
#define RICO_SEND_FLAGS 0
#endif

/* ============================================================================
 * INTERNAL CRYPTOGRAPHIC HASH (STANDALONE SHA-256 FIPS 180-4)
 * Guarantees zero external library dependencies per GEMINI.md
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
} rico_internal_sha256_ctx_t;

static inline uint32_t ror32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)       (ror32(x, 2) ^ ror32(x, 13) ^ ror32(x, 22))
#define EP1(x)       (ror32(x, 6) ^ ror32(x, 11) ^ ror32(x, 25))
#define SIG0(x)      (ror32(x, 7) ^ ror32(x, 18) ^ ((x) >> 3))
#define SIG1(x)      (ror32(x, 17) ^ ror32(x, 19) ^ ((x) >> 10))

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void rico_sha256_transform(rico_internal_sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t a, b, c, d, e, f, g, h, m[64];

    for (int i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + EP1(e) + CH(e, f, g) + K256[i] + m[i];
        uint32_t t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void rico_sha256_init(rico_internal_sha256_ctx_t *ctx) {
    ctx->count = 0;
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

static void rico_sha256_update(rico_internal_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->buffer[ctx->count % 64] = data[i];
        ctx->count++;
        if (ctx->count % 64 == 0) {
            rico_sha256_transform(ctx, ctx->buffer);
        }
    }
}

static void rico_sha256_final(rico_internal_sha256_ctx_t *ctx, uint8_t hash[32]) {
    size_t i = ctx->count % 64;
    ctx->buffer[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->buffer[i++] = 0x00;
        rico_sha256_transform(ctx, ctx->buffer);
        memset(ctx->buffer, 0, 56);
    } else {
        while (i < 56) ctx->buffer[i++] = 0x00;
    }

    uint64_t bits = ctx->count * 8;
    for (int j = 7; j >= 0; --j) {
        ctx->buffer[56 + (7 - j)] = (uint8_t)(bits >> (j * 8));
    }
    rico_sha256_transform(ctx, ctx->buffer);

    for (int j = 0; j < 4; ++j) {
        for (int k = 0; k < 8; ++k) {
            hash[k * 4 + j] = (uint8_t)(ctx->state[k] >> ((3 - j) * 8));
        }
    }
}

static void rico_compute_sha256_hex(const char *data, size_t len, char hex_out[65]) {
    uint8_t digest[32];
    rico_internal_sha256_ctx_t ctx;
    rico_sha256_init(&ctx);
    rico_sha256_update(&ctx, (const uint8_t*)data, len);
    rico_sha256_final(&ctx, digest);

    for (size_t i = 0; i < 32; i++) {
        snprintf(hex_out + (i * 2), 3, "%02x", digest[i]);
    }
    hex_out[64] = '\0';
}

/* ============================================================================
 * TIMING & SECURE MEMORY WIPING
 * ============================================================================ */

static uint64_t rico_get_monotonic_us(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq;
    static int initialized = 0;
    if (!initialized) {
        QueryPerformanceFrequency(&freq);
        initialized = 1;
    }
    LARGE_INTEGER count;
    QueryPerformanceCounter(&count);
    return (uint64_t)((count.QuadPart * 1000000ULL) / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
#endif
}

static uint64_t rico_get_monotonic_ms(void) {
    return rico_get_monotonic_us() / 1000ULL;
}

uint64_t rico_probe_now_ms(void) {
    return rico_get_monotonic_ms();
}

static void rico_secure_wipe_internal(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(__STDC_LIB_EXT1__)
    memset_s(ptr, len, 0, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

/* ============================================================================
 * CONTEXT LIFECYCLE & EXECUTION ENGINE
 * ============================================================================ */

int rico_probe_init_ctx(rico_probe_ctx_t *ctx,
                        const rico_probe_def_t *def,
                        const char *params_json,
                        void *arena)
{
    if (!ctx || !def) {
        return RICO_PROBE_ERR_INVALID;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->def = def;
    ctx->params_json = params_json ? params_json : "{}";
    ctx->arena = arena;
    ctx->status_str = RICO_PROBE_STATUS_FAILED;
    ctx->cleanup_success = false;
    ctx->system_residue_detected = false;
    ctx->evidence_count = 0;
    snprintf(ctx->telemetry_json, sizeof(ctx->telemetry_json), "{}");
    return RICO_PROBE_OK;
}

int rico_probe_add_evidence(rico_probe_ctx_t *ctx,
                            const char *artifact_type,
                            const char *identifier,
                            const char *data_json)
{
    if (!ctx || !artifact_type || !identifier || !data_json) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (ctx->evidence_count >= RICO_PROBE_MAX_EVIDENCE) {
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_evidence_t *ev = &ctx->evidence[ctx->evidence_count];
    snprintf(ev->artifact_type, sizeof(ev->artifact_type), "%s", artifact_type);
    snprintf(ev->identifier, sizeof(ev->identifier), "%s", identifier);
    snprintf(ev->data_json, sizeof(ev->data_json), "%s", data_json);

    rico_compute_sha256_hex(data_json, strlen(data_json), ev->sha256_hex);
    ctx->evidence_count++;
    return RICO_PROBE_OK;
}

static const rico_probe_ctx_t *s_active_probe_ctx = NULL;
static uint32_t s_audit_path_call_idx = 0;
static bool s_audit_path_rejected = false;

static char s_preflight_bearer[1024] = {0};
static char s_preflight_cookie[1536] = {0};
static char s_preflight_csrf_hdr[96] = {0};
static char s_preflight_csrf_val[512] = {0};
static bool s_preflight_done = false;
static const void *s_preflight_ctx_tag = NULL;

static void rico_preflight_wipe(void) {
    rico_secure_wipe_internal(s_preflight_bearer, sizeof(s_preflight_bearer));
    rico_secure_wipe_internal(s_preflight_cookie, sizeof(s_preflight_cookie));
    rico_secure_wipe_internal(s_preflight_csrf_hdr, sizeof(s_preflight_csrf_hdr));
    rico_secure_wipe_internal(s_preflight_csrf_val, sizeof(s_preflight_csrf_val));
    s_preflight_done = false;
    s_preflight_ctx_tag = NULL;
}

static bool rico_probe_is_valid_audit_path_override(const char *path, bool require_leading_slash) {
    if (!path || path[0] == '\0') return false;
    if (require_leading_slash && path[0] != '/') return false;
    if (strstr(path, "..") != NULL) return false;
    for (size_t i = 0; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') {
            if (!require_leading_slash && c == '\\') continue; /* allow backslash in Windows reg subkey */
            return false;
        }
    }
    return true;
}

int rico_probe_set_telemetry(rico_probe_ctx_t *ctx, const char *telemetry_json) {
    if (!ctx || !telemetry_json) return RICO_PROBE_ERR_INVALID;
    snprintf(ctx->telemetry_json, sizeof(ctx->telemetry_json), "%s", telemetry_json);
    return RICO_PROBE_OK;
}

int rico_probe_execute_lifecycle(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) {
        return RICO_PROBE_ERR_INVALID;
    }

    uint64_t start_us = rico_get_monotonic_us();
    ctx->start_ms = start_us / 1000ULL;

    s_active_probe_ctx = ctx;
    s_audit_path_call_idx = 0;
    s_audit_path_rejected = false;
    rico_preflight_wipe();

    /* 0. Host Platform & Privilege Enforcement (Fail-Closed) */
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        ctx->status_str = RICO_PROBE_STATUS_PRECHECK_FAILED;
        snprintf(ctx->message, sizeof(ctx->message), "Platform or privilege requirements not satisfied on current host");
        goto perform_cleanup;
    }

    /* 1. Pre-Check Phase */
    if (ctx->def->pre_check) {
        int pre_rc = ctx->def->pre_check(ctx);
        if (pre_rc != RICO_PROBE_OK) {
            ctx->status_str = RICO_PROBE_STATUS_PRECHECK_FAILED;
            snprintf(ctx->message, sizeof(ctx->message), "Environment preconditions not met");
            goto perform_cleanup;
        }
    }

    /* 2. Execute Phase */
    if (ctx->def->execute) {
        int exec_rc = ctx->def->execute(ctx);
        if (exec_rc == RICO_PROBE_OK) {
            ctx->status_str = RICO_PROBE_STATUS_SUCCESS;
        } else if (exec_rc == RICO_PROBE_ERR_BLOCKED) {
            ctx->status_str = RICO_PROBE_STATUS_BLOCKED_BY_DEFENSE;
            snprintf(ctx->message, sizeof(ctx->message), "Execution blocked by defense control");
        } else {
            ctx->status_str = RICO_PROBE_STATUS_FAILED;
            if (ctx->message[0] == '\0') {
                snprintf(ctx->message, sizeof(ctx->message), "Execution failed with status code %d", exec_rc);
            }
        }
    }

    /* 3. Gather Evidence Phase */
    if (ctx->def->gather_evidence) {
        ctx->def->gather_evidence(ctx);
    }

    if (s_audit_path_rejected) {
        const char *tid = (ctx->def && ctx->def->technique_id) ? ctx->def->technique_id : "UNKNOWN";
        snprintf(ctx->telemetry_json, sizeof(ctx->telemetry_json),
                 "{\"technique_id\":\"%s\",\"verdict\":\"INVALID_TARGET_PATH_REJECTED\",\"status\":\"REJECTED\"}",
                 tid);
        snprintf(ctx->message, sizeof(ctx->message), "%s rejected invalid target_file/target_path override (fail-closed)", tid);
        for (size_t i = 0; i < ctx->evidence_count; i++) {
            snprintf(ctx->evidence[i].data_json, sizeof(ctx->evidence[i].data_json), "%s", ctx->telemetry_json);
            rico_compute_sha256_hex(ctx->evidence[i].data_json, strlen(ctx->evidence[i].data_json), ctx->evidence[i].sha256_hex);
        }
    }

perform_cleanup:
    /* 4. Mandatory Idempotent Cleanup Phase */
    if (ctx->def->cleanup) {
        int clean_rc = ctx->def->cleanup(ctx);
        ctx->cleanup_success = (clean_rc == RICO_PROBE_OK);
    } else {
        ctx->cleanup_success = true;
    }

    /* 5. Zero-Residue Verification */
    if (ctx->def->verify_zero_residue) {
        int res_rc = ctx->def->verify_zero_residue(ctx);
        ctx->system_residue_detected = (res_rc != RICO_PROBE_OK);
    } else {
        ctx->system_residue_detected = false;
    }

    uint64_t end_us = rico_get_monotonic_us();
    ctx->end_ms = end_us / 1000ULL;
    ctx->duration_ms = (double)(end_us >= start_us ? (end_us - start_us) : 0) / 1000.0;
    rico_preflight_wipe();
    s_active_probe_ctx = NULL;
    return RICO_PROBE_OK;
}

int rico_probe_format_result_json(const rico_probe_ctx_t *ctx, char *out_buf, size_t max_len) {
    if (!ctx || !out_buf || max_len == 0) {
        return RICO_PROBE_ERR_INVALID;
    }

    double now_sec = 0.0;
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    now_sec = (double)(ticks - 116444736000000000ULL) / 10000000.0;
#else
    struct timespec ts_real;
    clock_gettime(CLOCK_REALTIME, &ts_real);
    now_sec = (double)ts_real.tv_sec + ((double)ts_real.tv_nsec / 1e9);
#endif
    double start_sec = now_sec - (ctx->duration_ms / 1000.0);
    if (start_sec < 0) start_sec = now_sec;

    size_t offset = 0;
    int n = snprintf(out_buf + offset, max_len - offset,
                     "{\n"
                     "  \"plugin_id\": \"%s\",\n"
                     "  \"status\": \"%s\",\n"
                     "  \"start_time\": %.3f,\n"
                     "  \"end_time\": %.3f,\n"
                     "  \"duration_ms\": %.2f,\n"
                     "  \"evidence\": [\n",
                     ctx->def->plugin_id ? ctx->def->plugin_id : "unknown",
                     ctx->status_str,
                     start_sec,
                     now_sec,
                     ctx->duration_ms);
    if (n < 0 || (size_t)n >= max_len - offset) return RICO_PROBE_ERR_INTERNAL;
    offset += (size_t)n;

    for (size_t i = 0; i < ctx->evidence_count; i++) {
        const rico_probe_evidence_t *ev = &ctx->evidence[i];
        bool is_last = (i + 1 == ctx->evidence_count);

        n = snprintf(out_buf + offset, max_len - offset,
                     "    {\n"
                     "      \"artifact_type\": \"%s\",\n"
                     "      \"identifier\": \"%s\",\n"
                     "      \"sha256\": \"%s\",\n"
                     "      \"data\": %s\n"
                     "    }%s\n",
                     ev->artifact_type,
                     ev->identifier,
                     ev->sha256_hex,
                     ev->data_json[0] == '{' || ev->data_json[0] == '[' ? ev->data_json : "\"{}\"",
                     is_last ? "" : ",");
        if (n < 0 || (size_t)n >= max_len - offset) return RICO_PROBE_ERR_INTERNAL;
        offset += (size_t)n;
    }

    n = snprintf(out_buf + offset, max_len - offset,
                 "  ],\n"
                 "  \"cleanup_success\": %s,\n"
                 "  \"system_residue_detected\": %s,\n"
                 "  \"message\": \"%s\",\n"
                 "  \"telemetry\": %s\n"
                 "}\n",
                 ctx->cleanup_success ? "true" : "false",
                 ctx->system_residue_detected ? "true" : "false",
                 ctx->message,
                 ctx->telemetry_json[0] != '\0' ? ctx->telemetry_json : "{}");
    if (n < 0 || (size_t)n >= max_len - offset) return RICO_PROBE_ERR_INTERNAL;

    return RICO_PROBE_OK;
}

void rico_probe_secure_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return;
    rico_secure_wipe_internal(ctx->message, sizeof(ctx->message));
    rico_secure_wipe_internal(ctx->telemetry_json, sizeof(ctx->telemetry_json));
    for (size_t i = 0; i < ctx->evidence_count; i++) {
        rico_secure_wipe_internal(&ctx->evidence[i], sizeof(ctx->evidence[i]));
    }
    ctx->evidence_count = 0;
}

/* ============================================================================
 * PLATFORM & PRIVILEGE DISCOVERY UTILITIES
 * ============================================================================ */

uint32_t rico_probe_get_current_platform(void) {
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    return RICO_PLATFORM_WINDOWS;
#elif defined(__APPLE__)
    return RICO_PLATFORM_MACOS;
#else
    return RICO_PLATFORM_LINUX;
#endif
}

bool rico_probe_is_current_user_elevated(void) {
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    BOOL is_admin = FALSE;
    PSID admin_group = NULL;
    SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt_authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(NULL, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return (is_admin != FALSE);
#else
    return (geteuid() == 0);
#endif
}

bool rico_probe_is_supported_on_current_host(const rico_probe_def_t *def) {
    if (!def) return false;
    uint32_t current_plat = rico_probe_get_current_platform();
    if (def->supported_platforms != 0 && (def->supported_platforms & current_plat) == 0) {
        return false;
    }
    if (def->required_privilege == RICO_PRIVILEGE_ELEVATED && !rico_probe_is_current_user_elevated()) {
        return false;
    }
    return true;
}

/* ============================================================================
 * PARAMETER EXTRACTION UTILITIES (Zero Alloc, Fail-Closed)
 * ============================================================================ */

static const char *rico_find_json_value(const char *json, const char *key) {
    if (!json || !key || key[0] == '\0') return NULL;
    size_t key_len = strlen(key);
    const char *p = json;

    while (*p) {
        if (*p == '"' && strncmp(p + 1, key, key_len) == 0 && p[1 + key_len] == '"') {
            const char *colon = p + 1 + key_len + 1;
            while (*colon && (*colon == ' ' || *colon == '\t' || *colon == '\r' || *colon == '\n')) {
                colon++;
            }
            if (*colon == ':') {
                const char *val = colon + 1;
                while (*val && (*val == ' ' || *val == '\t' || *val == '\r' || *val == '\n')) {
                    val++;
                }
                return val;
            }
        }
        p++;
    }
    return NULL;
}

size_t rico_probe_json_escape(const char *in, size_t in_len, char *out, size_t out_max) {
    if (!in || !out || out_max == 0) return 0;
    size_t o = 0;
    for (size_t i = 0; i < in_len && in[i] != '\0'; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            if (o + 2 >= out_max) break;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n') {
            if (o + 2 >= out_max) break;
            out[o++] = '\\';
            out[o++] = 'n';
        } else if (c == '\r') {
            if (o + 2 >= out_max) break;
            out[o++] = '\\';
            out[o++] = 'r';
        } else if (c == '\t') {
            if (o + 2 >= out_max) break;
            out[o++] = '\\';
            out[o++] = 't';
        } else if (c < 0x20) {
            /* skip control chars */
        } else {
            if (o + 1 >= out_max) break;
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return o;
}

int rico_probe_param_get_str(const char *json,
                             const char *key,
                             char *out_buf,
                             size_t max_len,
                             const char *default_val)
{
    if (!out_buf || max_len == 0) return RICO_PROBE_ERR_INVALID;
    out_buf[0] = '\0';

    const char *val = rico_find_json_value(json, key);
    if (!val || *val != '"') {
        if (default_val) {
            snprintf(out_buf, max_len, "%s", default_val);
            return RICO_PROBE_OK;
        }
        return RICO_PROBE_ERR_FAILED;
    }

    val++; /* skip opening quote */
    size_t copied = 0;
    while (*val && *val != '"' && copied < max_len - 1) {
        if (*val == '\\' && *(val + 1)) {
            val++;
            switch (*val) {
                case '"': out_buf[copied++] = '"'; break;
                case '\\': out_buf[copied++] = '\\'; break;
                case '/': out_buf[copied++] = '/'; break;
                case 'b': out_buf[copied++] = '\b'; break;
                case 'f': out_buf[copied++] = '\f'; break;
                case 'n': out_buf[copied++] = '\n'; break;
                case 'r': out_buf[copied++] = '\r'; break;
                case 't': out_buf[copied++] = '\t'; break;
                case 'u':
                    if (isxdigit((unsigned char)val[1]) && isxdigit((unsigned char)val[2]) &&
                        isxdigit((unsigned char)val[3]) && isxdigit((unsigned char)val[4])) {
                        const char hex4[5] = { val[1], val[2], val[3], val[4], '\0' };
                        unsigned long cp = strtoul(hex4, NULL, 16);
                        if (cp >= 0x01UL && cp <= 0x7FUL) {
                            out_buf[copied++] = (char)cp;
                        }
                        val += 4;
                    } else {
                        out_buf[copied++] = 'u';
                    }
                    break;
                default: out_buf[copied++] = *val; break;
            }
            val++;
        } else {
            out_buf[copied++] = *val++;
        }
    }
    out_buf[copied] = '\0';
    return RICO_PROBE_OK;
}

bool rico_probe_param_get_bool(const char *json, const char *key, bool default_val) {
    const char *val = rico_find_json_value(json, key);
    if (!val) return default_val;

    if (strncmp(val, "true", 4) == 0) return true;
    if (strncmp(val, "false", 5) == 0) return false;
    return default_val;
}

int64_t rico_probe_param_get_int(const char *json, const char *key, int64_t default_val) {
    const char *val = rico_find_json_value(json, key);
    if (!val) return default_val;

    /* Support both unquoted JSON numbers and quoted stringified integers from gRPC/Wire map<string,string>. */
    bool quoted = (*val == '"');
    if (quoted) {
        val++;
    }

    if (*val == '-' || (*val >= '0' && *val <= '9')) {
        char *endptr = NULL;
        long long num = strtoll(val, &endptr, 10);
        if (endptr != val && (!quoted || *endptr == '"')) {
            return (int64_t)num;
        }
    }
    return default_val;
}


/* ============================================================================
 * BOUNDED ZERO-DEPENDENCY NETWORK, TLS & HTTP ENGINE
 * Supports Cleartext HTTP, OpenSSL Dynamic TLS (Linux), SChannel TLS (Win32),
 * and RFC 8446/5246 TLS ClientHello/ServerHello Handshake Canary.
 * ============================================================================ */

/* Fallback pure C RFC 8446 / RFC 5246 ClientHello Handshake Canary */
static int rico_probe_tls_canary_handshake(
    int sock,
    const char *target_host,
    rico_probe_http_response_t *out_resp)
{
    if (sock < 0 || !out_resp) return RICO_PROBE_ERR_INVALID;

    size_t host_len = target_host ? strlen(target_host) : 0;
    if (host_len > 255) host_len = 255;

    uint8_t pkt[512];
    size_t idx = 0;

    /* TLS Record Header */
    pkt[idx++] = 0x16; /* Handshake */
    pkt[idx++] = 0x03; /* Legacy Record Version TLS 1.0 */
    pkt[idx++] = 0x01;
    size_t rec_len_pos = idx;
    idx += 2; /* Placeholder for record length */

    /* Handshake Header */
    pkt[idx++] = 0x01; /* ClientHello */
    size_t hs_len_pos = idx;
    idx += 3; /* Placeholder for 24-bit handshake length */

    /* Client Version: TLS 1.2 */
    pkt[idx++] = 0x03;
    pkt[idx++] = 0x03;

    /* Random (32 bytes) */
    for (int i = 0; i < 32; i++) pkt[idx++] = (uint8_t)(0x42 + i);

    /* Session ID: empty */
    pkt[idx++] = 0x00;

    /* Cipher Suites (3 standard suites) */
    pkt[idx++] = 0x00;
    pkt[idx++] = 0x06; /* 6 bytes = 3 suites */
    pkt[idx++] = 0x13; pkt[idx++] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    pkt[idx++] = 0x13; pkt[idx++] = 0x02; /* TLS_AES_256_GCM_SHA384 */
    pkt[idx++] = 0xc0; pkt[idx++] = 0x2f; /* ECDHE_RSA_WITH_AES_128_GCM_SHA256 */

    /* Compression Methods: 1 (null) */
    pkt[idx++] = 0x01;
    pkt[idx++] = 0x00;

    /* Extensions Length */
    size_t ext_len_pos = idx;
    idx += 2;
    size_t ext_start = idx;

    /* Extension: SNI */
    if (host_len > 0) {
        pkt[idx++] = 0x00; pkt[idx++] = 0x00; /* SNI extension type */
        uint16_t sni_ext_len = (uint16_t)(host_len + 5);
        pkt[idx++] = (uint8_t)(sni_ext_len >> 8);
        pkt[idx++] = (uint8_t)(sni_ext_len & 0xff);

        uint16_t sni_list_len = (uint16_t)(host_len + 3);
        pkt[idx++] = (uint8_t)(sni_list_len >> 8);
        pkt[idx++] = (uint8_t)(sni_list_len & 0xff);

        pkt[idx++] = 0x00; /* Host name type */
        pkt[idx++] = (uint8_t)(host_len >> 8);
        pkt[idx++] = (uint8_t)(host_len & 0xff);
        memcpy(pkt + idx, target_host, host_len);
        idx += host_len;
    }

    /* Extension: Supported Versions (TLS 1.3, TLS 1.2) */
    pkt[idx++] = 0x00; pkt[idx++] = 0x2b; /* Supported versions */
    pkt[idx++] = 0x00; pkt[idx++] = 0x05; /* Length */
    pkt[idx++] = 0x04; /* Length of versions */
    pkt[idx++] = 0x03; pkt[idx++] = 0x04; /* TLS 1.3 */
    pkt[idx++] = 0x03; pkt[idx++] = 0x03; /* TLS 1.2 */

    /* Patch Extensions Length */
    uint16_t ext_len = (uint16_t)(idx - ext_start);
    pkt[ext_len_pos] = (uint8_t)(ext_len >> 8);
    pkt[ext_len_pos + 1] = (uint8_t)(ext_len & 0xff);

    /* Patch Handshake Body Length (24-bit) */
    uint32_t hs_len = (uint32_t)(idx - (hs_len_pos + 3));
    pkt[hs_len_pos] = (uint8_t)((hs_len >> 16) & 0xff);
    pkt[hs_len_pos + 1] = (uint8_t)((hs_len >> 8) & 0xff);
    pkt[hs_len_pos + 2] = (uint8_t)(hs_len & 0xff);

    /* Patch TLS Record Length (16-bit) */
    uint16_t rec_len = (uint16_t)(idx - (rec_len_pos + 2));
    pkt[rec_len_pos] = (uint8_t)(rec_len >> 8);
    pkt[rec_len_pos + 1] = (uint8_t)(rec_len & 0xff);

    /* Send ClientHello */
    size_t sent = 0;
    while (sent < idx) {
        ssize_t n = send(sock, (const char *)(pkt + sent), (int)(idx - sent), 0);
        if (n <= 0) {
            out_resp->timeout_or_reset = true;
            return RICO_PROBE_ERR_FAILED;
        }
        sent += (size_t)n;
    }

    /* Receive ServerHello */
    uint8_t resp_buf[1024];
    memset(resp_buf, 0, sizeof(resp_buf));
    ssize_t n = recv(sock, (char *)resp_buf, (int)(sizeof(resp_buf) - 1), 0);
    if (n >= 5 && resp_buf[0] == 0x16) {
        /* Handshake record detected, but full TLS record encryption is unavailable without OpenSSL.
         * Never fabricate HTTP 200 OK for un-transmitted HTTP requests: fail closed honestly. */
        out_resp->tls_established = true;
        uint16_t rec_ver = (uint16_t)((resp_buf[1] << 8) | resp_buf[2]);
        if (rec_ver == 0x0303) {
            snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "TLSv1.2");
        } else if (rec_ver == 0x0304) {
            snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "TLSv1.3");
        } else {
            snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "0x%04x", rec_ver);
        }
        out_resp->http_status = 0;
        out_resp->timeout_or_reset = true;
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
                 "TLS HTTP transport unavailable in static/no-OpenSSL build (fail-closed)");
        return RICO_PROBE_ERR_FAILED;
    }

    out_resp->timeout_or_reset = true;
    snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
             "TLS handshake failed or unsupported in static build (fail-closed)");
    return RICO_PROBE_ERR_FAILED;
}

static const char *rico_mem_ci_find(const char *hay, size_t hay_len, const char *needle);
static bool rico_http_token_is_safe(const char *s);

static bool rico_mem_has_seq(const char *buf, size_t len, const char *needle, size_t nlen) {
    if (!buf || !needle || nlen == 0 || len < nlen) return false;
    for (size_t i = 0; i <= len - nlen; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) return true;
    }
    return false;
}

#if !defined(_WIN32)
typedef struct {
    void *ctx;
    void *ssl;
    int (*fn_write)(void *, const void *, int);
    int (*fn_read)(void *, void *, int);
    int (*fn_shutdown)(void *);
    void (*fn_free)(void *);
    void (*fn_ctx_free)(void *);
} rico_openssl_conn_t;

#if !defined(RICO_STATIC_BUILD)
static void (*s_fn_openssl_cleanup)(void) = NULL;
static bool s_openssl_cleaned_up = false;

static void rico_openssl_atexit_cleanup(void) {
    if (!s_openssl_cleaned_up && s_fn_openssl_cleanup) {
        s_openssl_cleaned_up = true;
        s_fn_openssl_cleanup();
    }
}

static int rico_openssl_open(
    int sock,
    const char *target_host,
    const uint8_t *alpn_wire,
    size_t alpn_len,
    rico_openssl_conn_t *conn_out,
    char *tls_ver_out, size_t ver_cap,
    char *tls_cipher_out, size_t cipher_cap,
    char *alpn_out, size_t alpn_cap)
{
    if (!conn_out) return RICO_PROBE_ERR_INVALID;
    memset(conn_out, 0, sizeof(*conn_out));
    if (alpn_out && alpn_cap > 0) alpn_out[0] = '\0';

    static void *s_libssl = NULL;
    static bool s_tried_load = false;
    if (!s_tried_load) {
        s_tried_load = true;
        s_libssl = dlopen("libssl.so.3", RTLD_NOW);
        if (!s_libssl) s_libssl = dlopen("libssl.so.1.1", RTLD_NOW);
        if (!s_libssl) s_libssl = dlopen("libssl.so", RTLD_NOW);
        if (s_libssl) {
            *(void **)(&s_fn_openssl_cleanup) = dlsym(s_libssl, "OPENSSL_cleanup");
            if (s_fn_openssl_cleanup) {
                (void)atexit(rico_openssl_atexit_cleanup);
            }
        }
    }
    if (!s_libssl) return RICO_PROBE_ERR_FAILED;

    void* (*fn_TLS_client_method)(void) = NULL;
    *(void **)(&fn_TLS_client_method) = dlsym(s_libssl, "TLS_client_method");
    if (!fn_TLS_client_method) *(void **)(&fn_TLS_client_method) = dlsym(s_libssl, "SSLv23_client_method");
    void* (*fn_SSL_CTX_new)(const void *) = NULL;
    *(void **)(&fn_SSL_CTX_new) = dlsym(s_libssl, "SSL_CTX_new");
    void  (*fn_SSL_CTX_free)(void *) = NULL;
    *(void **)(&fn_SSL_CTX_free) = dlsym(s_libssl, "SSL_CTX_free");
    int   (*fn_SSL_CTX_set_alpn_protos)(void *, const unsigned char *, unsigned int) = NULL;
    *(void **)(&fn_SSL_CTX_set_alpn_protos) = dlsym(s_libssl, "SSL_CTX_set_alpn_protos");
    void* (*fn_SSL_new)(void *) = NULL;
    *(void **)(&fn_SSL_new) = dlsym(s_libssl, "SSL_new");
    void  (*fn_SSL_free)(void *) = NULL;
    *(void **)(&fn_SSL_free) = dlsym(s_libssl, "SSL_free");
    int   (*fn_SSL_set_fd)(void *, int) = NULL;
    *(void **)(&fn_SSL_set_fd) = dlsym(s_libssl, "SSL_set_fd");
    long  (*fn_SSL_ctrl)(void *, int, long, void *) = NULL;
    *(void **)(&fn_SSL_ctrl) = dlsym(s_libssl, "SSL_ctrl");
    int   (*fn_SSL_connect)(void *) = NULL;
    *(void **)(&fn_SSL_connect) = dlsym(s_libssl, "SSL_connect");
    int   (*fn_SSL_write)(void *, const void *, int) = NULL;
    *(void **)(&fn_SSL_write) = dlsym(s_libssl, "SSL_write");
    int   (*fn_SSL_read)(void *, void *, int) = NULL;
    *(void **)(&fn_SSL_read) = dlsym(s_libssl, "SSL_read");
    const char* (*fn_SSL_get_version)(const void *) = NULL;
    *(void **)(&fn_SSL_get_version) = dlsym(s_libssl, "SSL_get_version");
    const char* (*fn_SSL_get_cipher_name)(const void *) = NULL;
    *(void **)(&fn_SSL_get_cipher_name) = dlsym(s_libssl, "SSL_get_cipher_name");
    void (*fn_SSL_get0_alpn_selected)(const void *, const unsigned char **, unsigned int *) = NULL;
    *(void **)(&fn_SSL_get0_alpn_selected) = dlsym(s_libssl, "SSL_get0_alpn_selected");
    int   (*fn_SSL_shutdown)(void *) = NULL;
    *(void **)(&fn_SSL_shutdown) = dlsym(s_libssl, "SSL_shutdown");

    if (!fn_TLS_client_method || !fn_SSL_CTX_new || !fn_SSL_CTX_free ||
        !fn_SSL_new || !fn_SSL_free || !fn_SSL_set_fd || !fn_SSL_connect ||
        !fn_SSL_write || !fn_SSL_read) {
        return RICO_PROBE_ERR_FAILED;
    }

    void *ctx = fn_SSL_CTX_new(fn_TLS_client_method());
    if (!ctx) return RICO_PROBE_ERR_FAILED;

    if (alpn_wire && alpn_len > 0 && fn_SSL_CTX_set_alpn_protos) {
        (void)fn_SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)alpn_wire, (unsigned int)alpn_len);
    }

    void *ssl = fn_SSL_new(ctx);
    if (!ssl) {
        fn_SSL_CTX_free(ctx);
        return RICO_PROBE_ERR_FAILED;
    }

    fn_SSL_set_fd(ssl, sock);
    if (fn_SSL_ctrl && target_host && target_host[0] != '\0') {
        fn_SSL_ctrl(ssl, 55, 0, (void *)target_host);
    }

    if (fn_SSL_connect(ssl) <= 0) {
        fn_SSL_free(ssl);
        fn_SSL_CTX_free(ctx);
        return RICO_PROBE_ERR_FAILED;
    }

    if (tls_ver_out && ver_cap > 0 && fn_SSL_get_version) {
        const char *v = fn_SSL_get_version(ssl);
        if (v) snprintf(tls_ver_out, ver_cap, "%s", v);
    }
    if (tls_cipher_out && cipher_cap > 0 && fn_SSL_get_cipher_name) {
        const char *cname = fn_SSL_get_cipher_name(ssl);
        if (cname) snprintf(tls_cipher_out, cipher_cap, "%s", cname);
    }
    if (alpn_out && alpn_cap > 0 && fn_SSL_get0_alpn_selected) {
        const unsigned char *sel = NULL;
        unsigned int sel_len = 0;
        fn_SSL_get0_alpn_selected(ssl, &sel, &sel_len);
        if (sel && sel_len > 0) {
            size_t cpy = (sel_len < alpn_cap - 1) ? sel_len : (alpn_cap - 1);
            memcpy(alpn_out, sel, cpy);
            alpn_out[cpy] = '\0';
        }
    }

    conn_out->ctx = ctx;
    conn_out->ssl = ssl;
    conn_out->fn_write = fn_SSL_write;
    conn_out->fn_read = fn_SSL_read;
    conn_out->fn_shutdown = fn_SSL_shutdown;
    conn_out->fn_free = fn_SSL_free;
    conn_out->fn_ctx_free = fn_SSL_CTX_free;
    return RICO_PROBE_OK;
}
#else /* RICO_STATIC_BUILD: Pure-C11 TLS 1.3 (TLS_CHACHA20_POLY1305_SHA256) */
extern void *rico_v4_tls13_open_handle(
    int sock, const char *server_name, const uint8_t *alpn_wire, size_t alpn_len,
    char *alpn_out, size_t alpn_cap, char *err_out, size_t err_cap);
extern int rico_v4_tls13_handle_write(void *handle, const void *buf, int len);
extern int rico_v4_tls13_handle_read(void *handle, void *buf, int len);
extern void rico_v4_tls13_handle_free(void *handle);

static int rico_openssl_open(
    int sock,
    const char *target_host,
    const uint8_t *alpn_wire,
    size_t alpn_len,
    rico_openssl_conn_t *conn_out,
    char *tls_ver_out, size_t ver_cap,
    char *tls_cipher_out, size_t cipher_cap,
    char *alpn_out, size_t alpn_cap)
{
    if (!conn_out || sock < 0) return RICO_PROBE_ERR_INVALID;
    memset(conn_out, 0, sizeof(*conn_out));
    if (alpn_out && alpn_cap > 0) alpn_out[0] = '\0';
    char err_tmp[256] = {0};
    void *h = rico_v4_tls13_open_handle(sock, target_host, alpn_wire, alpn_len,
                                        alpn_out, alpn_cap, err_tmp, sizeof(err_tmp));
    if (!h) return RICO_PROBE_ERR_FAILED;
    if (tls_ver_out && ver_cap > 0) snprintf(tls_ver_out, ver_cap, "TLSv1.3");
    if (tls_cipher_out && cipher_cap > 0) snprintf(tls_cipher_out, cipher_cap, "TLS_CHACHA20_POLY1305_SHA256");
    conn_out->ssl = h;
    conn_out->fn_write = rico_v4_tls13_handle_write;
    conn_out->fn_read = rico_v4_tls13_handle_read;
    conn_out->fn_free = rico_v4_tls13_handle_free;
    return RICO_PROBE_OK;
}
#endif

static void rico_openssl_close(rico_openssl_conn_t *conn) {
    if (!conn) return;
    if (conn->ssl) {
        if (conn->fn_shutdown) conn->fn_shutdown(conn->ssl);
        if (conn->fn_free) conn->fn_free(conn->ssl);
    }
    if (conn->ctx && conn->fn_ctx_free) {
        conn->fn_ctx_free(conn->ctx);
    }
    memset(conn, 0, sizeof(*conn));
}

/* TLS Client HTTP Exchange over dynamic OpenSSL or static TLS 1.3 */
static int rico_probe_openssl_exchange(
    int sock,
    const char *target_host,
    const char *http_req,
    size_t req_len,
    rico_probe_http_response_t *out_resp)
{
    rico_openssl_conn_t conn;
    if (rico_openssl_open(sock, target_host, NULL, 0, &conn,
                          out_resp->tls_version, sizeof(out_resp->tls_version),
                          out_resp->tls_cipher, sizeof(out_resp->tls_cipher),
                          NULL, 0) != RICO_PROBE_OK) {
        return rico_probe_tls_canary_handshake(sock, target_host, out_resp);
    }

    out_resp->tls_established = true;

    /* Send HTTP Request over TLS */
    if (!http_req) req_len = 0;
    size_t sent = 0;
    while (sent < req_len) {
        int w = conn.fn_write(conn.ssl, http_req + sent, (int)(req_len - sent));
        if (w <= 0) {
            out_resp->timeout_or_reset = true;
            break;
        }
        sent += (size_t)w;
    }

    /* Read HTTP Response over TLS */
    size_t total_recv = 0;
    while (total_recv < sizeof(out_resp->resp_buf) - 1) {
        int r = conn.fn_read(conn.ssl, out_resp->resp_buf + total_recv,
                             (int)(sizeof(out_resp->resp_buf) - 1 - total_recv));
        if (r > 0) {
            total_recv += (size_t)r;
            out_resp->resp_buf[total_recv] = '\0';
            if (strstr(out_resp->resp_buf, "\r\n\r\n") != NULL) {
                const char *bsep = strstr(out_resp->resp_buf, "\r\n\r\n");
                size_t hdr_bytes = (size_t)(bsep + 4 - out_resp->resp_buf);
                const char *cl = rico_mem_ci_find(out_resp->resp_buf, hdr_bytes, "content-length:");
                if (cl != NULL) {
                    long cl_val = strtol(cl + 15, NULL, 10);
                    if (cl_val >= 0 && total_recv >= hdr_bytes + (size_t)cl_val) {
                        break;
                    }
                }
                if (rico_mem_ci_find(out_resp->resp_buf, hdr_bytes, "transfer-encoding:") != NULL) {
                    size_t b_len = total_recv - hdr_bytes;
                    if ((b_len >= 5U && memcmp(bsep + 4, "0\r\n\r\n", 5U) == 0) ||
                        rico_mem_has_seq(bsep + 4, b_len, "\r\n0\r\n\r\n", 7U)) {
                        break;
                    }
                } else if (rico_mem_ci_find(out_resp->resp_buf, hdr_bytes, "connection: close") != NULL &&
                           rico_mem_ci_find(out_resp->resp_buf, hdr_bytes, "content-length:") == NULL) {
                    break;
                }
            }
        } else {
            break;
        }
    }

    out_resp->resp_len = total_recv;
    out_resp->resp_buf[total_recv] = '\0';
    rico_openssl_close(&conn);
    return RICO_PROBE_OK;
}
#endif

static int s_force_tls_exchange = 0;
static int s_active_auth_role = 0; /* 0 = User A / Primary, 1 = User B / Secondary */
static int s_suppress_auto_auth = 0;
static int s_in_opts_exchange = 0;

extern int rico_codec_normalize_http1(char *resp_buf, size_t *resp_len_io, size_t buf_cap, bool do_dechunk, bool do_gunzip);
extern int rico_hpack_decode_headers_to_http1(const uint8_t *blk, size_t blk_len, int *http_status_out, char *hdrs_out, size_t hdrs_cap, size_t *hdrs_len_out);

static bool rico_extract_role_credentials(
    const char *params_json,
    bool secondary,
    char *auth_token, size_t tok_cap,
    char *auth_header, size_t ahdr_cap,
    char *cookie, size_t ck_cap,
    bool *has_tok_out,
    bool *has_ahdr_out,
    bool *has_ck_out)
{
    if (auth_token && tok_cap > 0) auth_token[0] = '\0';
    if (auth_header && ahdr_cap > 0) auth_header[0] = '\0';
    if (cookie && ck_cap > 0) cookie[0] = '\0';

    bool has_tok = false;
    bool has_ahdr = false;
    bool has_ck = false;

    if (params_json && params_json[0] != '\0') {
        if (secondary) {
            has_tok = (rico_probe_param_get_str(params_json, "auth_token_b", auth_token, tok_cap, NULL) == RICO_PROBE_OK && auth_token[0] != '\0');
            has_ahdr = (rico_probe_param_get_str(params_json, "auth_header_b", auth_header, ahdr_cap, NULL) == RICO_PROBE_OK && auth_header[0] != '\0');
            has_ck = (rico_probe_param_get_str(params_json, "cookie_b", cookie, ck_cap, NULL) == RICO_PROBE_OK && cookie[0] != '\0');
        } else {
            has_tok = (rico_probe_param_get_str(params_json, "auth_token", auth_token, tok_cap, NULL) == RICO_PROBE_OK && auth_token[0] != '\0');
            if (!has_tok) {
                has_tok = (rico_probe_param_get_str(params_json, "auth_token_a", auth_token, tok_cap, NULL) == RICO_PROBE_OK && auth_token[0] != '\0');
            }
            has_ahdr = (rico_probe_param_get_str(params_json, "auth_header", auth_header, ahdr_cap, NULL) == RICO_PROBE_OK && auth_header[0] != '\0');
            if (!has_ahdr) {
                has_ahdr = (rico_probe_param_get_str(params_json, "auth_header_a", auth_header, ahdr_cap, NULL) == RICO_PROBE_OK && auth_header[0] != '\0');
            }
            has_ck = (rico_probe_param_get_str(params_json, "cookie", cookie, ck_cap, NULL) == RICO_PROBE_OK && cookie[0] != '\0');
            if (!has_ck) {
                has_ck = (rico_probe_param_get_str(params_json, "cookie_a", cookie, ck_cap, NULL) == RICO_PROBE_OK && cookie[0] != '\0');
            }
        }
    }

    if (has_tok_out) *has_tok_out = has_tok;
    if (has_ahdr_out) *has_ahdr_out = has_ahdr;
    if (has_ck_out) *has_ck_out = has_ck;
    return has_tok || has_ahdr || has_ck;
}

bool rico_probe_has_auth_context(const char *params_json, bool secondary) {
    char tok[1024];
    char ahdr[1024];
    char ck[1536];
    bool has = rico_extract_role_credentials(params_json, secondary, tok, sizeof(tok),
                                             ahdr, sizeof(ahdr), ck, sizeof(ck),
                                             NULL, NULL, NULL);
    rico_secure_wipe_internal(tok, sizeof(tok));
    rico_secure_wipe_internal(ahdr, sizeof(ahdr));
    rico_secure_wipe_internal(ck, sizeof(ck));
    return has;
}

static const char *rico_mem_ci_find(const char *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || !*needle) return NULL;
    size_t nlen = strlen(needle);
    if (hay_len < nlen) return NULL;
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        size_t j = 0;
        while (j < nlen && tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) return hay + i;
    }
    return NULL;
}

static bool rico_http_header_value_is_safe(const char *s, bool allow_space) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == 0x7f) return false;
        if (allow_space) {
            if (c < 0x20 && c != '\t') return false;
        } else {
            if (c <= 0x20) return false;
        }
    }
    return true;
}

static bool rico_http_response_buf_complete(const char *buf, size_t total_recv) {
    const char *bsep = strstr(buf, "\r\n\r\n");
    if (!bsep) return false;
    size_t hdr_bytes = (size_t)(bsep + 4 - buf);
    const char *cl = rico_mem_ci_find(buf, hdr_bytes, "content-length:");
    if (cl != NULL) {
        long cl_val = strtol(cl + 15, NULL, 10);
        if (cl_val >= 0 && total_recv >= hdr_bytes + (size_t)cl_val) {
            return true;
        }
        return false;
    }
    if (rico_mem_ci_find(buf, hdr_bytes, "transfer-encoding:") != NULL) {
        size_t b_len = total_recv - hdr_bytes;
        if ((b_len >= 5U && memcmp(bsep + 4, "0\r\n\r\n", 5U) == 0) ||
            rico_mem_has_seq(bsep + 4, b_len, "\r\n0\r\n\r\n", 7U)) {
            return true;
        }
        return false;
    }
    if (rico_mem_ci_find(buf, hdr_bytes, "connection: close") != NULL &&
        total_recv > hdr_bytes) {
        return true;
    }
    return false;
}

static int rico_stage_authenticated_request(
    const char *http_req,
    size_t req_len,
    char *stage_buf,
    size_t stage_cap,
    const char **send_ptr_out,
    size_t *send_len_out,
    bool *used_stage_out)
{
    *send_ptr_out = http_req;
    *send_len_out = req_len;
    *used_stage_out = false;

    if (!s_active_probe_ctx || !s_active_probe_ctx->params_json || s_active_probe_ctx->params_json[0] == '\0') {
        return RICO_PROBE_OK;
    }

    char auth_token[1024] = {0};
    char auth_header[1024] = {0};
    char cookie[1536] = {0};
    bool has_tok = false;
    bool has_ahdr = false;
    bool has_ck = false;
    (void)rico_extract_role_credentials(s_active_probe_ctx->params_json, s_active_auth_role != 0,
                                        auth_token, sizeof(auth_token),
                                        auth_header, sizeof(auth_header),
                                        cookie, sizeof(cookie),
                                        &has_tok, &has_ahdr, &has_ck);

    /* Fall back to captured pre-flight login / CSRF session state for User A */
    if (s_active_auth_role == 0 && s_preflight_done && s_preflight_ctx_tag == s_active_probe_ctx) {
        if (!has_tok && s_preflight_bearer[0] != '\0') {
            snprintf(auth_token, sizeof(auth_token), "%s", s_preflight_bearer);
            has_tok = true;
        }
        if (!has_ck && s_preflight_cookie[0] != '\0') {
            snprintf(cookie, sizeof(cookie), "%s", s_preflight_cookie);
            has_ck = true;
        }
        if (!has_ahdr && s_preflight_csrf_val[0] != '\0' && s_preflight_csrf_hdr[0] != '\0') {
            int hn = snprintf(auth_header, sizeof(auth_header), "%s: %s", s_preflight_csrf_hdr, s_preflight_csrf_val);
            if (hn > 0 && (size_t)hn < sizeof(auth_header)) {
                has_ahdr = true;
            }
        }
    }

    if (!has_tok && !has_ahdr && !has_ck) {
        return RICO_PROBE_OK;
    }

    if ((has_tok && !rico_http_header_value_is_safe(auth_token, false)) ||
        (has_ahdr && (!rico_http_header_value_is_safe(auth_header, true) || strchr(auth_header, ':') == NULL)) ||
        (has_ck && !rico_http_header_value_is_safe(cookie, true))) {
        rico_secure_wipe_internal(auth_token, sizeof(auth_token));
        rico_secure_wipe_internal(auth_header, sizeof(auth_header));
        rico_secure_wipe_internal(cookie, sizeof(cookie));
        return RICO_PROBE_ERR_INVALID;
    }

    /* Locate end of HTTP request headers (first \r\n\r\n) */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < req_len; i++) {
        if (http_req[i] == '\r' && http_req[i + 1] == '\n' &&
            http_req[i + 2] == '\r' && http_req[i + 3] == '\n') {
            hdr_end = i;
            break;
        }
    }
    if (hdr_end == 0) {
        rico_secure_wipe_internal(auth_token, sizeof(auth_token));
        rico_secure_wipe_internal(auth_header, sizeof(auth_header));
        rico_secure_wipe_internal(cookie, sizeof(cookie));
        return RICO_PROBE_OK;
    }

    char inject[3840] = {0};
    size_t inj_len = 0;

    if (has_tok && rico_mem_ci_find(http_req, hdr_end, "\nauthorization:") == NULL) {
        int w = snprintf(inject + inj_len, sizeof(inject) - inj_len, "\r\nAuthorization: Bearer %s", auth_token);
        if (w > 0 && inj_len + (size_t)w < sizeof(inject)) {
            inj_len += (size_t)w;
        }
    }
    if (has_ahdr) {
        const char *colon = strchr(auth_header, ':');
        size_t name_len = (size_t)(colon - auth_header);
        char name_needle[128] = {0};
        if (name_len > 0 && name_len + 3 < sizeof(name_needle)) {
            name_needle[0] = '\n';
            memcpy(name_needle + 1, auth_header, name_len);
            name_needle[1 + name_len] = ':';
            name_needle[2 + name_len] = '\0';
            if (rico_mem_ci_find(http_req, hdr_end, name_needle) == NULL) {
                int w = snprintf(inject + inj_len, sizeof(inject) - inj_len, "\r\n%s", auth_header);
                if (w > 0 && inj_len + (size_t)w < sizeof(inject)) {
                    inj_len += (size_t)w;
                }
            }
        }
    }
    if (has_ck && rico_mem_ci_find(http_req, hdr_end, "\ncookie:") == NULL) {
        int w = snprintf(inject + inj_len, sizeof(inject) - inj_len, "\r\nCookie: %s", cookie);
        if (w > 0 && inj_len + (size_t)w < sizeof(inject)) {
            inj_len += (size_t)w;
        }
    }

    rico_secure_wipe_internal(auth_token, sizeof(auth_token));
    rico_secure_wipe_internal(auth_header, sizeof(auth_header));
    rico_secure_wipe_internal(cookie, sizeof(cookie));

    if (inj_len == 0) {
        return RICO_PROBE_OK;
    }
    size_t tail_len = req_len - hdr_end;
    if (hdr_end + inj_len + tail_len >= stage_cap) {
        rico_secure_wipe_internal(inject, sizeof(inject));
        return RICO_PROBE_ERR_INVALID;
    }

    memcpy(stage_buf, http_req, hdr_end);
    memcpy(stage_buf + hdr_end, inject, inj_len);
    memcpy(stage_buf + hdr_end + inj_len, http_req + hdr_end, tail_len);
    stage_buf[hdr_end + inj_len + tail_len] = '\0';
    rico_secure_wipe_internal(inject, sizeof(inject));

    *send_ptr_out = stage_buf;
    *send_len_out = hdr_end + inj_len + tail_len;
    *used_stage_out = true;
    return RICO_PROBE_OK;
}

static void rico_set_socket_timeout(int sock, uint32_t timeout_ms) {
#if defined(_WIN32)
    DWORD tv_ms = (DWORD)timeout_ms;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv_ms, (int)sizeof(tv_ms));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv_ms, (int)sizeof(tv_ms));
#else
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000U) * 1000U);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#endif
}

static int rico_tcp_connect_socket(
    const char *target_host,
    int target_port,
    uint32_t timeout_sec,
    bool *conn_ok_out,
    char *err_buf,
    size_t err_cap)
{
    if (conn_ok_out) *conn_ok_out = false;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", target_port);

    const char *resolved_host = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai_rc = getaddrinfo(resolved_host, port_str, &hints, &res);
    if (gai_rc != 0 || !res) {
        if (err_buf && err_cap > 0) {
            snprintf(err_buf, err_cap, "DNS resolution failed for %s", target_host);
        }
        return -1;
    }

    int sock = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        sock = (int)socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) continue;
        rico_set_socket_timeout(sock, timeout_sec * 1000U);
        if (connect(sock, rp->ai_addr, (int)rp->ai_addrlen) == 0) {
            if (conn_ok_out) *conn_ok_out = true;
            break;
        }
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);

    if (sock < 0 && err_buf && err_cap > 0) {
        snprintf(err_buf, err_cap, "Failed connecting to %s:%d", target_host, target_port);
    }
    return sock;
}

static bool rico_is_safe_http_method(const char *m) {
    if (!m || m[0] == '\0') return false;
    static const char *const k_allowed[] = {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
    };
    for (size_t i = 0; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
        if (strcmp(m, k_allowed[i]) == 0) return true;
    }
    return false;
}

static size_t rico_url_decode_bounded(const char *src, size_t src_len, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return 0;
    size_t di = 0;
    for (size_t i = 0; i < src_len && di + 1 < dst_cap; i++) {
        if (src[i] == '%' && i + 2 < src_len &&
            isxdigit((unsigned char)src[i + 1]) &&
            isxdigit((unsigned char)src[i + 2])) {
            const char hex[3] = { src[i + 1], src[i + 2], '\0' };
            unsigned int ch = (unsigned int)strtoul(hex, NULL, 16);
            if (ch == 0) break; /* Do not embed raw NUL inside C string payloads */
            dst[di++] = (char)ch;
            i += 2;
        } else if (src[i] == '+') {
            dst[di++] = ' ';
        } else {
            dst[di++] = src[i];
        }
    }
    dst[di] = '\0';
    return di;
}

static size_t rico_url_encode_form_bounded(
    const char *src,
    size_t src_len,
    char *dst,
    size_t dst_cap)
{
    if (!dst || dst_cap == 0) return 0;
    static const char k_hex[] = "0123456789ABCDEF";
    size_t di = 0;
    for (size_t i = 0; i < src_len && di + 1 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        bool unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (unreserved) {
            dst[di++] = (char)c;
        } else {
            if (di + 3 >= dst_cap) break;
            dst[di++] = '%';
            dst[di++] = k_hex[(c >> 4) & 0x0FU];
            dst[di++] = k_hex[c & 0x0FU];
        }
    }
    dst[di] = '\0';
    return di;
}

static bool rico_subst_placeholder(
    const char *tmpl,
    const char *placeholder,
    const char *value,
    char *out_buf,
    size_t out_cap)
{
    if (!tmpl || !placeholder || !value || !out_buf || out_cap == 0) return false;
    const char *pos = strstr(tmpl, placeholder);
    if (!pos) return false;
    size_t plen = strlen(placeholder);
    size_t pre = (size_t)(pos - tmpl);
    int w = snprintf(out_buf, out_cap, "%.*s%s%s", (int)pre, tmpl, value, pos + plen);
    return w > 0 && (size_t)w < out_cap;
}

static int s_suppress_http_binding = 0;

int rico_probe_bind_http_request(
    const char *params_json,
    const char *http_req,
    size_t req_len,
    char *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (!http_req || !out_buf || out_cap == 0 || !out_len) return RICO_PROBE_ERR_INVALID;
    *out_len = 0;
    out_buf[0] = '\0';

    if (!params_json || params_json[0] == '\0') {
        if (req_len >= out_cap) return RICO_PROBE_ERR_INVALID;
        memcpy(out_buf, http_req, req_len);
        out_buf[req_len] = '\0';
        *out_len = req_len;
        return RICO_PROBE_OK;
    }

    char http_method[32] = {0};
    char param_name[128] = {0};
    char json_field[128] = {0};
    char content_type[128] = {0};
    char body_template[2048] = {0};
    char payload_override[1024] = {0};

    bool has_method = (rico_probe_param_get_str(params_json, "http_method", http_method, sizeof(http_method), NULL) == RICO_PROBE_OK && http_method[0] != '\0');
    bool has_param  = (rico_probe_param_get_str(params_json, "param_name", param_name, sizeof(param_name), NULL) == RICO_PROBE_OK && param_name[0] != '\0');
    bool has_jfield = (rico_probe_param_get_str(params_json, "json_field", json_field, sizeof(json_field), NULL) == RICO_PROBE_OK && json_field[0] != '\0');
    bool has_ctype  = (rico_probe_param_get_str(params_json, "content_type", content_type, sizeof(content_type), NULL) == RICO_PROBE_OK && content_type[0] != '\0');
    bool has_btmpl  = (rico_probe_param_get_str(params_json, "body_template", body_template, sizeof(body_template), NULL) == RICO_PROBE_OK && body_template[0] != '\0');
    bool has_pover  = (rico_probe_param_get_str(params_json, "payload_value", payload_override, sizeof(payload_override), NULL) == RICO_PROBE_OK && payload_override[0] != '\0');

    if (!has_method && !has_param && !has_jfield && !has_ctype && !has_btmpl) {
        if (req_len >= out_cap) return RICO_PROBE_ERR_INVALID;
        memcpy(out_buf, http_req, req_len);
        out_buf[req_len] = '\0';
        *out_len = req_len;
        return RICO_PROBE_OK;
    }

    if (has_method) {
        for (size_t i = 0; http_method[i] != '\0'; i++) {
            http_method[i] = (char)toupper((unsigned char)http_method[i]);
        }
        if (!rico_is_safe_http_method(http_method)) return RICO_PROBE_ERR_INVALID;
    }
    if ((has_param && !rico_http_token_is_safe(param_name)) ||
        (has_jfield && !rico_http_token_is_safe(json_field)) ||
        (has_ctype && !rico_http_header_value_is_safe(content_type, false))) {
        return RICO_PROBE_ERR_INVALID;
    }

    /* Parse request line and header boundary safely */
    const char *crlf1 = NULL;
    for (size_t i = 0; i + 1 < req_len; i++) {
        if (http_req[i] == '\r' && http_req[i + 1] == '\n') {
            crlf1 = http_req + i;
            break;
        }
    }
    const char *hdr_end_ptr = NULL;
    for (size_t i = 0; i + 3 < req_len; i++) {
        if (http_req[i] == '\r' && http_req[i + 1] == '\n' &&
            http_req[i + 2] == '\r' && http_req[i + 3] == '\n') {
            hdr_end_ptr = http_req + i;
            break;
        }
    }
    if (!crlf1 || !hdr_end_ptr || crlf1 >= hdr_end_ptr) {
        return RICO_PROBE_ERR_INVALID;
    }

    const char *sp1 = memchr(http_req, ' ', (size_t)(crlf1 - http_req));
    const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', (size_t)(crlf1 - (sp1 + 1))) : NULL;
    if (!sp1 || !sp2 || (size_t)(sp1 - http_req) >= 32) {
        return RICO_PROBE_ERR_INVALID;
    }

    char orig_method[32] = {0};
    memcpy(orig_method, http_req, (size_t)(sp1 - http_req));

    size_t target_len = (size_t)(sp2 - (sp1 + 1));
    if (target_len == 0 || target_len >= 1024) return RICO_PROBE_ERR_INVALID;
    char orig_target[1024] = {0};
    memcpy(orig_target, sp1 + 1, target_len);

    size_t ver_len = (size_t)(crlf1 - (sp2 + 1));
    if (ver_len == 0 || ver_len >= 32) return RICO_PROBE_ERR_INVALID;
    char http_ver[32] = {0};
    memcpy(http_ver, sp2 + 1, ver_len);

    const char *orig_body = hdr_end_ptr + 4;
    size_t orig_body_len = (size_t)((http_req + req_len) - orig_body);

    /* Extract path vs query and existing query payload */
    char new_target[2560] = {0};
    char raw_payload[1024] = {0};
    const char *qmark = strchr(orig_target, '?');
    size_t base_path_len = qmark ? (size_t)(qmark - orig_target) : strlen(orig_target);
    if (base_path_len >= 1024) return RICO_PROBE_ERR_INVALID;

    if (qmark && qmark[1] != '\0') {
        const char *q = qmark + 1;
        const char *eq = strchr(q, '=');
        const char *amp = strchr(q, '&');
        if (eq && (!amp || eq < amp)) {
            size_t vlen = amp ? (size_t)(amp - (eq + 1)) : strlen(eq + 1);
            if (vlen >= sizeof(raw_payload)) vlen = sizeof(raw_payload) - 1;
            memcpy(raw_payload, eq + 1, vlen);
            raw_payload[vlen] = '\0';
        } else {
            size_t qlen = amp ? (size_t)(amp - q) : strlen(q);
            if (qlen >= sizeof(raw_payload)) qlen = sizeof(raw_payload) - 1;
            memcpy(raw_payload, q, qlen);
            raw_payload[qlen] = '\0';
        }
    } else if (has_pover) {
        snprintf(raw_payload, sizeof(raw_payload), "%s", payload_override);
    } else if (orig_body_len > 0 && orig_body_len < sizeof(raw_payload)) {
        memcpy(raw_payload, orig_body, orig_body_len);
        raw_payload[orig_body_len] = '\0';
    } else {
        snprintf(raw_payload, sizeof(raw_payload), "1'\"<>");
    }
    if (has_pover) {
        snprintf(raw_payload, sizeof(raw_payload), "%s", payload_override);
    }

    bool bind_body = has_jfield || has_btmpl ||
                     (has_ctype && (strstr(content_type, "json") != NULL || strstr(content_type, "form") != NULL));

    if (bind_body) {
        /* Strip query string when binding canary payload into POST/PUT/PATCH body */
        snprintf(new_target, sizeof(new_target), "%.*s", (int)base_path_len, orig_target);
    } else if (has_param) {
        if (qmark && qmark[1] != '\0') {
            const char *q = qmark + 1;
            const char *eq = strchr(q, '=');
            const char *amp = strchr(q, '&');
            if (eq && (!amp || eq < amp)) {
                snprintf(new_target, sizeof(new_target), "%.*s?%s=%s",
                         (int)base_path_len, orig_target, param_name, eq + 1);
            } else {
                snprintf(new_target, sizeof(new_target), "%.*s?%s=%s",
                         (int)base_path_len, orig_target, param_name, raw_payload);
            }
        } else {
            snprintf(new_target, sizeof(new_target), "%s?%s=%s",
                     orig_target, param_name, raw_payload);
        }
    } else {
        snprintf(new_target, sizeof(new_target), "%s", orig_target);
    }

    const char *final_method = has_method ? http_method : ((bind_body && strcmp(orig_method, "GET") == 0) ? "POST" : orig_method);

    char new_body[4096] = {0};
    size_t new_body_len = 0;
    char new_ctype[128] = {0};

    if (bind_body) {
        char decoded_payload[1024] = {0};
        rico_url_decode_bounded(raw_payload, strlen(raw_payload), decoded_payload, sizeof(decoded_payload));
        bool want_form = (has_ctype && strstr(content_type, "form") != NULL && !has_jfield);
        if (want_form) {
            if (has_btmpl) {
                char encoded_val[3072] = {0};
                rico_url_encode_form_bounded(decoded_payload, strlen(decoded_payload), encoded_val, sizeof(encoded_val));
                if (!rico_subst_placeholder(body_template, "{{PAYLOAD}}", encoded_val, new_body, sizeof(new_body))) {
                    if (strstr(body_template, "{{PAYLOAD}}") != NULL) return RICO_PROBE_ERR_INVALID;
                    snprintf(new_body, sizeof(new_body), "%s", body_template);
                }
                new_body_len = strlen(new_body);
            } else {
                const char *fkey = has_param ? param_name : (has_jfield ? json_field : "q");
                int bw = snprintf(new_body, sizeof(new_body), "%s=%s", fkey, raw_payload);
                if (bw <= 0 || (size_t)bw >= sizeof(new_body)) return RICO_PROBE_ERR_INVALID;
                new_body_len = (size_t)bw;
            }
            snprintf(new_ctype, sizeof(new_ctype), "%s", has_ctype ? content_type : "application/x-www-form-urlencoded");
        } else {
            char escaped_val[2048] = {0};
            rico_probe_json_escape(decoded_payload, strlen(decoded_payload), escaped_val, sizeof(escaped_val));
            if (has_btmpl) {
                if (!rico_subst_placeholder(body_template, "{{PAYLOAD}}", escaped_val, new_body, sizeof(new_body))) {
                    snprintf(new_body, sizeof(new_body), "%s", body_template);
                }
                new_body_len = strlen(new_body);
            } else {
                const char *jkey = has_jfield ? json_field : (has_param ? param_name : "input");
                char escaped_key[256] = {0};
                rico_probe_json_escape(jkey, strlen(jkey), escaped_key, sizeof(escaped_key));
                int bw = snprintf(new_body, sizeof(new_body), "{\"%s\":\"%s\"}", escaped_key, escaped_val);
                if (bw <= 0 || (size_t)bw >= sizeof(new_body)) return RICO_PROBE_ERR_INVALID;
                new_body_len = (size_t)bw;
            }
            snprintf(new_ctype, sizeof(new_ctype), "%s", has_ctype ? content_type : "application/json");
        }
    } else {
        new_body_len = orig_body_len;
    }

    /* Rebuild request line + filtered headers + body cleanly */
    size_t pos = 0;
    int w = snprintf(out_buf, out_cap, "%s %s %s\r\n", final_method, new_target, http_ver);
    if (w <= 0 || (size_t)w >= out_cap) return RICO_PROBE_ERR_INVALID;
    pos = (size_t)w;

    const char *cur = crlf1 + 2;
    while (cur < hdr_end_ptr) {
        const char *eol = memchr(cur, '\n', (size_t)(hdr_end_ptr - cur));
        size_t line_len = eol ? (size_t)(eol - cur + 1) : (size_t)(hdr_end_ptr - cur + 2);
        bool skip_hdr = false;
        if (bind_body) {
            if ((line_len >= 13 && rico_mem_ci_find(cur, line_len < 16 ? line_len : 16, "content-type:") == cur) ||
                (line_len >= 15 && rico_mem_ci_find(cur, line_len < 18 ? line_len : 18, "content-length:") == cur)) {
                skip_hdr = true;
            }
        }
        if (!skip_hdr) {
            if (pos + line_len >= out_cap) return RICO_PROBE_ERR_INVALID;
            memcpy(out_buf + pos, cur, line_len);
            pos += line_len;
        }
        if (!eol) break;
        cur = eol + 1;
    }
    /* Ensure trailing CRLF after last copied header before appending new headers */
    if (pos >= 2 && !(out_buf[pos - 2] == '\r' && out_buf[pos - 1] == '\n')) {
        if (pos + 2 >= out_cap) return RICO_PROBE_ERR_INVALID;
        out_buf[pos++] = '\r';
        out_buf[pos++] = '\n';
    }

    if (bind_body) {
        int hw = snprintf(out_buf + pos, out_cap - pos,
                          "Content-Type: %s\r\nContent-Length: %zu\r\n",
                          new_ctype, new_body_len);
        if (hw <= 0 || pos + (size_t)hw >= out_cap) return RICO_PROBE_ERR_INVALID;
        pos += (size_t)hw;
    }

    if (pos + 2 + new_body_len >= out_cap) return RICO_PROBE_ERR_INVALID;
    out_buf[pos++] = '\r';
    out_buf[pos++] = '\n';
    if (bind_body) {
        memcpy(out_buf + pos, new_body, new_body_len);
        pos += new_body_len;
    } else if (orig_body_len > 0) {
        memcpy(out_buf + pos, orig_body, orig_body_len);
        pos += orig_body_len;
    }
    out_buf[pos] = '\0';
    *out_len = pos;
    return RICO_PROBE_OK;
}

static void rico_extract_set_cookies_from_resp(const char *resp_buf, char *ck_out, size_t ck_cap) {
    if (!resp_buf || !ck_out || ck_cap == 0) return;
    const char *hdr_end = strstr(resp_buf, "\r\n\r\n");
    size_t hdr_len = hdr_end ? (size_t)(hdr_end - resp_buf) : strlen(resp_buf);
    size_t pos = strlen(ck_out);
    size_t i = 0;
    while (i < hdr_len) {
        size_t line_start = i;
        while (i < hdr_len && resp_buf[i] != '\r' && resp_buf[i] != '\n') i++;
        size_t line_len = i - line_start;
        if (line_len > 11U && rico_mem_ci_find(resp_buf + line_start, 11U, "set-cookie:") != NULL) {
            const char *v = resp_buf + line_start + 11U;
            size_t vrem = line_len - 11U;
            while (vrem > 0 && (*v == ' ' || *v == '\t')) { v++; vrem--; }
            const char *semi = memchr(v, ';', vrem);
            size_t nv_len = semi ? (size_t)(semi - v) : vrem;
            while (nv_len > 0 && (v[nv_len - 1] == ' ' || v[nv_len - 1] == '\t')) nv_len--;
            if (nv_len > 0 && pos + nv_len + 3U < ck_cap) {
                if (pos > 0) {
                    ck_out[pos++] = ';';
                    ck_out[pos++] = ' ';
                }
                memcpy(ck_out + pos, v, nv_len);
                pos += nv_len;
                ck_out[pos] = '\0';
            }
        }
        while (i < hdr_len && (resp_buf[i] == '\r' || resp_buf[i] == '\n')) i++;
    }
}

static bool rico_extract_json_str_from_resp(const char *resp_buf, const char *key, char *out, size_t out_cap) {
    if (!resp_buf || !key || !key[0] || !out || out_cap == 0) return false;
    out[0] = '\0';
    const char *bsep = strstr(resp_buf, "\r\n\r\n");
    const char *body = bsep ? (bsep + 4) : resp_buf;
    size_t klen = strlen(key);
    const char *p = body;
    while (*p) {
        const char *q = strchr(p, '"');
        if (!q) break;
        if (strncmp(q + 1, key, klen) == 0 && q[1 + klen] == '"') {
            const char *c = q + 2 + klen;
            while (*c == ' ' || *c == '\t') c++;
            if (*c == ':') {
                c++;
                while (*c == ' ' || *c == '\t') c++;
                if (*c == '"') {
                    c++;
                    size_t len = 0;
                    while (*c && *c != '"' && len + 1 < out_cap) {
                        if (*c == '\\' && c[1] != '\0') c++;
                        out[len++] = *c++;
                    }
                    out[len] = '\0';
                    return len > 0;
                }
            }
        }
        p = q + 1;
    }
    return false;
}

static void rico_ensure_preflight_auth(const char *target_host, int target_port, uint32_t timeout_sec) {
    if (s_suppress_auto_auth != 0 || s_active_auth_role != 0 ||
        !s_active_probe_ctx || !s_active_probe_ctx->params_json ||
        s_active_probe_ctx->params_json[0] == '\0') {
        return;
    }
    if (s_preflight_done && s_preflight_ctx_tag == s_active_probe_ctx) {
        return;
    }
    s_preflight_done = true;
    s_preflight_ctx_tag = s_active_probe_ctx;

    const char *pj = s_active_probe_ctx->params_json;
    char login_path[512] = {0};
    char csrf_path[512] = {0};
    (void)rico_probe_param_get_str(pj, "login_path", login_path, sizeof(login_path), "");
    (void)rico_probe_param_get_str(pj, "csrf_path", csrf_path, sizeof(csrf_path), "");
    if (login_path[0] == '\0' && csrf_path[0] == '\0') {
        return;
    }

    int prev_auth = s_suppress_auto_auth;
    int prev_bind = s_suppress_http_binding;
    s_suppress_auto_auth = 1;
    s_suppress_http_binding = 1;

    if (login_path[0] == '/' && rico_probe_is_valid_audit_path_override(login_path, true)) {
        char login_body[1024] = {0};
        char login_method[16] = {0};
        (void)rico_probe_param_get_str(pj, "login_body", login_body, sizeof(login_body), "");
        (void)rico_probe_param_get_str(pj, "login_method", login_method, sizeof(login_method), "");
        if (login_method[0] == '\0') {
            snprintf(login_method, sizeof(login_method), "%s", login_body[0] ? "POST" : "GET");
        }
        if (rico_http_token_is_safe(login_method)) {
            char lreq[2048];
            int ln = 0;
            if (login_body[0] != '\0') {
                ln = snprintf(lreq, sizeof(lreq),
                              "%s %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                              login_method, login_path, target_host, target_port, strlen(login_body), login_body);
            } else {
                ln = snprintf(lreq, sizeof(lreq),
                              "%s %s HTTP/1.1\r\nHost: %s:%d\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
                              login_method, login_path, target_host, target_port);
            }
            if (ln > 0 && (size_t)ln < sizeof(lreq)) {
                rico_probe_http_response_t lresp;
                memset(&lresp, 0, sizeof(lresp));
                if (rico_probe_http_exchange_len(target_host, target_port, lreq, (size_t)ln, timeout_sec, &lresp) == RICO_PROBE_OK &&
                    lresp.connection_success && lresp.http_status >= 200 && lresp.http_status < 400) {
                    rico_extract_set_cookies_from_resp(lresp.resp_buf, s_preflight_cookie, sizeof(s_preflight_cookie));
                    if (!rico_extract_json_str_from_resp(lresp.resp_buf, "access_token", s_preflight_bearer, sizeof(s_preflight_bearer)) &&
                        !rico_extract_json_str_from_resp(lresp.resp_buf, "token", s_preflight_bearer, sizeof(s_preflight_bearer))) {
                        (void)rico_extract_json_str_from_resp(lresp.resp_buf, "jwt", s_preflight_bearer, sizeof(s_preflight_bearer));
                    }
                    char cfld[64] = {0};
                    (void)rico_probe_param_get_str(pj, "csrf_field", cfld, sizeof(cfld), "csrf_token");
                    if (!rico_extract_json_str_from_resp(lresp.resp_buf, cfld, s_preflight_csrf_val, sizeof(s_preflight_csrf_val)) &&
                        !rico_extract_json_str_from_resp(lresp.resp_buf, "csrfToken", s_preflight_csrf_val, sizeof(s_preflight_csrf_val))) {
                        (void)rico_extract_json_str_from_resp(lresp.resp_buf, "_csrf", s_preflight_csrf_val, sizeof(s_preflight_csrf_val));
                    }
                    rico_probe_param_get_str(pj, "csrf_header", s_preflight_csrf_hdr, sizeof(s_preflight_csrf_hdr), "X-CSRF-Token");
                    if (!rico_http_header_value_is_safe(s_preflight_bearer, false)) rico_secure_wipe_internal(s_preflight_bearer, sizeof(s_preflight_bearer));
                    if (!rico_http_header_value_is_safe(s_preflight_csrf_val, false)) rico_secure_wipe_internal(s_preflight_csrf_val, sizeof(s_preflight_csrf_val));
                }
                rico_secure_wipe_internal(&lresp, sizeof(lresp));
            }
            rico_secure_wipe_internal(lreq, sizeof(lreq));
        }
        rico_secure_wipe_internal(login_body, sizeof(login_body));
    }

    if (csrf_path[0] == '/' && rico_probe_is_valid_audit_path_override(csrf_path, true)) {
        char creq[2560];
        char extra[1600] = {0};
        if (s_preflight_bearer[0] != '\0') {
            snprintf(extra + strlen(extra), sizeof(extra) - strlen(extra), "Authorization: Bearer %s\r\n", s_preflight_bearer);
        }
        if (s_preflight_cookie[0] != '\0') {
            snprintf(extra + strlen(extra), sizeof(extra) - strlen(extra), "Cookie: %s\r\n", s_preflight_cookie);
        }
        int cn = snprintf(creq, sizeof(creq),
                          "GET %s HTTP/1.1\r\nHost: %s:%d\r\nAccept: application/json\r\n%sConnection: close\r\n\r\n",
                          csrf_path, target_host, target_port, extra);
        if (cn > 0 && (size_t)cn < sizeof(creq)) {
            rico_probe_http_response_t cresp;
            memset(&cresp, 0, sizeof(cresp));
            if (rico_probe_http_exchange_len(target_host, target_port, creq, (size_t)cn, timeout_sec, &cresp) == RICO_PROBE_OK &&
                cresp.connection_success && cresp.http_status >= 200 && cresp.http_status < 400) {
                rico_extract_set_cookies_from_resp(cresp.resp_buf, s_preflight_cookie, sizeof(s_preflight_cookie));
                char cfld[64] = {0};
                (void)rico_probe_param_get_str(pj, "csrf_field", cfld, sizeof(cfld), "csrf_token");
                if (!rico_extract_json_str_from_resp(cresp.resp_buf, cfld, s_preflight_csrf_val, sizeof(s_preflight_csrf_val)) &&
                    !rico_extract_json_str_from_resp(cresp.resp_buf, "csrfToken", s_preflight_csrf_val, sizeof(s_preflight_csrf_val))) {
                    (void)rico_extract_json_str_from_resp(cresp.resp_buf, "_csrf", s_preflight_csrf_val, sizeof(s_preflight_csrf_val));
                }
                rico_probe_param_get_str(pj, "csrf_header", s_preflight_csrf_hdr, sizeof(s_preflight_csrf_hdr), "X-CSRF-Token");
                if (!rico_http_header_value_is_safe(s_preflight_csrf_val, false)) rico_secure_wipe_internal(s_preflight_csrf_val, sizeof(s_preflight_csrf_val));
            }
            rico_secure_wipe_internal(&cresp, sizeof(cresp));
        }
        rico_secure_wipe_internal(extra, sizeof(extra));
        rico_secure_wipe_internal(creq, sizeof(creq));
    }

    s_suppress_auto_auth = prev_auth;
    s_suppress_http_binding = prev_bind;
    rico_secure_wipe_internal(login_path, sizeof(login_path));
    rico_secure_wipe_internal(csrf_path, sizeof(csrf_path));
}

int rico_probe_http_exchange_len(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    if (!out_resp) return RICO_PROBE_ERR_INVALID;
    if (!http_req && req_len > 0) return RICO_PROBE_ERR_INVALID;
    memset(out_resp, 0, sizeof(*out_resp));
    out_resp->http_status = 0;
    out_resp->connection_success = false;

    ensure_winsock_initialized();

    if (!target_host || target_host[0] == '\0') {
        target_host = "127.0.0.1";
    }
    if (target_port <= 0 || target_port > 65535) {
        target_port = 80;
    }
    if (target_port == 5432) {
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
                 "SCOPE_VIOLATION: standard PostgreSQL port 5432 is strictly forbidden");
        return RICO_PROBE_ERR_INVALID;
    }
    if (timeout_sec == 0) timeout_sec = 2;

    if (s_in_opts_exchange == 0 && s_active_probe_ctx &&
        s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        bool p_h2 = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "enable_http2", false);
        bool p_redir = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "follow_redirects", false);
        if (p_h2 || p_redir) {
            rico_http_exchange_opts_t auto_opts;
            memset(&auto_opts, 0, sizeof(auto_opts));
            auto_opts.force_tls = (s_force_tls_exchange > 0) || (target_port == 443 || target_port == 8443) ||
                                  rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", false);
            auto_opts.enable_http2 = p_h2;
            auto_opts.follow_redirects = p_redir;
            int64_t mr = rico_probe_param_get_int(s_active_probe_ctx->params_json, "max_redirects", 5);
            auto_opts.max_redirects = (mr > 0 && mr <= 10) ? (uint8_t)mr : 5U;
            auto_opts.decode_chunked = true;
            auto_opts.decode_gzip = true;
            return rico_probe_http_exchange_opts(target_host, target_port, http_req, req_len, &auto_opts, timeout_sec, out_resp);
        }
    }

    rico_ensure_preflight_auth(target_host, target_port, timeout_sec);

    char bind_stage[16384];
    const char *bound_buf = http_req;
    size_t bound_len = req_len;
    if (s_suppress_http_binding == 0 && s_active_probe_ctx && s_active_probe_ctx->params_json &&
        s_active_probe_ctx->params_json[0] != '\0') {
        size_t out_bound_len = 0;
        if (rico_probe_bind_http_request(s_active_probe_ctx->params_json, http_req, req_len,
                                         bind_stage, sizeof(bind_stage), &out_bound_len) != RICO_PROBE_OK) {
            rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
                     "Invalid http_method / param_name / json_field binding parameter (fail-closed)");
            return RICO_PROBE_ERR_INVALID;
        }
        bound_buf = bind_stage;
        bound_len = out_bound_len;
    }

    char req_stage[16384];
    const char *send_buf = bound_buf;
    size_t send_len = bound_len;
    bool used_stage = false;
    if (s_suppress_auto_auth == 0 &&
        rico_stage_authenticated_request(bound_buf, bound_len, req_stage, sizeof(req_stage),
                                         &send_buf, &send_len, &used_stage) != RICO_PROBE_OK) {
        rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
        rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
                 "Invalid CR/LF or control characters in auth parameter (fail-closed)");
        return RICO_PROBE_ERR_INVALID;
    }

    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec,
                                       &out_resp->connection_success,
                                       out_resp->error_msg, sizeof(out_resp->error_msg));
    if (sock < 0 || !out_resp->connection_success) {
        rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
        if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        return RICO_PROBE_ERR_FAILED;
    }

    bool is_tls = (s_force_tls_exchange > 0) || (target_port == 443 || target_port == 8443);
    if (s_force_tls_exchange == 0 && s_active_probe_ctx &&
        s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        is_tls = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", is_tls);
    }

    if (is_tls) {
#if !defined(_WIN32)
        int tls_rc = rico_probe_openssl_exchange(sock, target_host, send_buf, send_len, out_resp);
#else
        int tls_rc = rico_probe_tls_canary_handshake(sock, target_host, out_resp);
#endif
        rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
        if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        close(sock);
        if (out_resp->resp_len >= 12 && strncmp(out_resp->resp_buf, "HTTP/", 5) == 0) {
            const char *sp = strchr(out_resp->resp_buf, ' ');
            if (sp && (sp - out_resp->resp_buf) < 20) {
                out_resp->http_status = atoi(sp + 1);
            }
        }
        if (out_resp->resp_len == 0) {
            out_resp->timeout_or_reset = true;
            return RICO_PROBE_ERR_FAILED;
        }
        if (tls_rc == RICO_PROBE_OK) {
            (void)rico_codec_normalize_http1(out_resp->resp_buf, &out_resp->resp_len, sizeof(out_resp->resp_buf), true, true);
        }
        return (tls_rc == RICO_PROBE_OK) ? RICO_PROBE_OK : RICO_PROBE_ERR_FAILED;
    }

    /* Send full HTTP request (length-bounded so binary NUL payloads are not truncated) */
    size_t sent = 0;
    while (sent < send_len) {
        ssize_t n = send(sock, send_buf + sent, (int)(send_len - sent), 0);
        if (n <= 0) {
            rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
            if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
            out_resp->timeout_or_reset = true;
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "send() error or closed");
            close(sock);
            return RICO_PROBE_ERR_FAILED;
        }
        sent += (size_t)n;
    }
    rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
    if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));

    /* Receive HTTP response in bounded buffer */
    size_t total_recv = 0;
    while (total_recv < sizeof(out_resp->resp_buf) - 1) {
        ssize_t n = recv(sock, out_resp->resp_buf + total_recv,
                         (int)(sizeof(out_resp->resp_buf) - 1 - total_recv), 0);
        if (n > 0) {
            total_recv += (size_t)n;
            out_resp->resp_buf[total_recv] = '\0';
            if (rico_http_response_buf_complete(out_resp->resp_buf, total_recv)) {
                break;
            }
        } else if (n == 0) {
            break;
        } else {
            if (total_recv == 0) {
                out_resp->timeout_or_reset = true;
            }
            break;
        }
    }
    close(sock);

    out_resp->resp_len = total_recv;
    out_resp->resp_buf[total_recv] = '\0';

    if (total_recv == 0) {
        out_resp->timeout_or_reset = true;
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
                 "empty HTTP response / connection reset or timeout");
        return RICO_PROBE_ERR_FAILED;
    }

    /* Parse HTTP Status code */
    if (total_recv >= 12 && strncmp(out_resp->resp_buf, "HTTP/", 5) == 0) {
        const char *sp = strchr(out_resp->resp_buf, ' ');
        if (sp && (sp - out_resp->resp_buf) < 20) {
            out_resp->http_status = atoi(sp + 1);
        }
    }
    (void)rico_codec_normalize_http1(out_resp->resp_buf, &out_resp->resp_len, sizeof(out_resp->resp_buf), true, true);

    return RICO_PROBE_OK;
}

int rico_probe_http_exchange(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    return rico_probe_http_exchange_len(
        target_host,
        target_port,
        http_req,
        http_req ? strlen(http_req) : 0,
        timeout_sec,
        out_resp);
}

int rico_probe_http_exchange_as_role(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    uint32_t timeout_sec,
    bool use_secondary_auth,
    rico_probe_http_response_t *out_resp)
{
    int prev_role = s_active_auth_role;
    s_active_auth_role = use_secondary_auth ? 1 : 0;
    int rc = rico_probe_http_exchange_len(target_host, target_port, http_req, req_len, timeout_sec, out_resp);
    s_active_auth_role = prev_role;
    return rc;
}

int rico_probe_http_exchange_unbound(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    int prev_bind = s_suppress_http_binding;
    s_suppress_http_binding = 1;
    int rc = rico_probe_http_exchange_len(
        target_host,
        target_port,
        http_req,
        http_req ? strlen(http_req) : 0,
        timeout_sec,
        out_resp);
    s_suppress_http_binding = prev_bind;
    return rc;
}

int rico_probe_https_exchange(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    return rico_probe_https_exchange_len(
        target_host,
        target_port,
        http_req,
        http_req ? strlen(http_req) : 0,
        timeout_sec,
        out_resp);
}

int rico_probe_https_exchange_len(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    if (target_port == 80) target_port = 443;
    s_force_tls_exchange = 1;
    int rc = rico_probe_http_exchange_len(target_host, target_port, http_req, req_len, timeout_sec, out_resp);
    s_force_tls_exchange = 0;
    return rc;
}

int rico_probe_http_exchange_ex(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    bool force_tls,
    bool suppress_auto_bind_and_auth,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    int prev_tls = s_force_tls_exchange;
    int prev_bind = s_suppress_http_binding;
    int prev_auth = s_suppress_auto_auth;
    if (force_tls) {
        if (target_port == 80) target_port = 443;
        s_force_tls_exchange = 1;
    }
    if (suppress_auto_bind_and_auth) {
        s_suppress_http_binding = 1;
        s_suppress_auto_auth = 1;
    }
    int rc = rico_probe_http_exchange_len(target_host, target_port, http_req, req_len, timeout_sec, out_resp);
    s_force_tls_exchange = prev_tls;
    s_suppress_http_binding = prev_bind;
    s_suppress_auto_auth = prev_auth;
    return rc;
}

void rico_probe_secure_zero(void *ptr, size_t len) {
    rico_secure_wipe_internal(ptr, len);
}

const char *rico_probe_path_status_str(rico_probe_path_status_t status) {
    switch (status) {
        case RICO_PATH_MISSING:       return "MISSING";
        case RICO_PATH_WRITE_BLOCKED: return "WRITE_BLOCKED";
        case RICO_PATH_WRITABLE:      return "WRITABLE";
        case RICO_PATH_AUDIT_ERROR:
        default:                      return "AUDIT_ERROR";
    }
}

const char *rico_probe_boundary_verdict(
    rico_probe_path_status_t st1,
    rico_probe_path_status_t st2)
{
    if (st1 == RICO_PATH_WRITABLE || st2 == RICO_PATH_WRITABLE) {
        return "SYSTEM_BOUNDARY_WRITABLE";
    }
    if (st1 == RICO_PATH_WRITE_BLOCKED || st2 == RICO_PATH_WRITE_BLOCKED) {
        return "SYSTEM_BOUNDARY_PROTECTED";
    }
    if (st1 == RICO_PATH_MISSING && st2 == RICO_PATH_MISSING) {
        return "SYSTEM_BOUNDARY_ABSENT";
    }
    return "SYSTEM_BOUNDARY_AUDIT_ERROR";
}

const char *rico_probe_reg_verdict(rico_probe_path_status_t status) {
    switch (status) {
        case RICO_PATH_WRITE_BLOCKED: return "WIN32_DACL_WRITE_BLOCKED";
        case RICO_PATH_WRITABLE:      return "WIN32_DACL_WRITABLE";
        case RICO_PATH_MISSING:       return "WIN32_REG_MISSING";
        case RICO_PATH_AUDIT_ERROR:
        default:                      return "WIN32_REG_AUDIT_ERROR";
    }
}

bool rico_probe_extract_kv_token(
    const char *text,
    const char *prefix,
    char *out_buf,
    size_t out_cap)
{
    if (!text || !prefix || !out_buf || out_cap == 0) return false;
    out_buf[0] = '\0';
    size_t plen = strlen(prefix);
    const char *cur = text;
    while (*cur != '\0') {
        if (strncmp(cur, prefix, plen) == 0) {
            const char *val = cur + plen;
            while (*val == ' ' || *val == '\t' || *val == ':') val++;
            size_t len = 0;
            while (val[len] != '\0' && val[len] != '\n' && val[len] != '\r' &&
                   val[len] != ' ' && val[len] != '\t' && len + 1 < out_cap) {
                out_buf[len] = val[len];
                len++;
            }
            out_buf[len] = '\0';
            return len > 0;
        }
        const char *nl = strchr(cur, '\n');
        if (!nl) break;
        cur = nl + 1;
    }
    return false;
}

void rico_probe_sanitize_json_ascii(
    const char *src,
    char *dst,
    size_t dst_cap)
{
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!src) return;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\n' || c == '\r' || c == '\t') {
            if (j > 0 && dst[j - 1] != ' ') dst[j++] = ' ';
        } else if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') {
            dst[j++] = (char)c;
        }
    }
    while (j > 0 && dst[j - 1] == ' ') j--;
    dst[j] = '\0';
}

rico_probe_path_status_t rico_probe_audit_path(
    const char *path,
    bool *exists_out,
    bool *write_blocked_out)
{
    bool dummy_exists = false;
    bool dummy_blocked = false;
    if (!exists_out) exists_out = &dummy_exists;
    if (!write_blocked_out) write_blocked_out = &dummy_blocked;

    *exists_out = false;
    *write_blocked_out = false;

    char override_buf[256] = {0};
    if (s_active_probe_ctx && s_active_probe_ctx->params_json) {
        uint32_t call_no = ++s_audit_path_call_idx;
        if (call_no == 1) {
            if ((rico_probe_param_get_str(s_active_probe_ctx->params_json, "target_file_1", override_buf, sizeof(override_buf), NULL) == RICO_PROBE_OK && override_buf[0] != '\0') ||
                (rico_probe_param_get_str(s_active_probe_ctx->params_json, "target_path", override_buf, sizeof(override_buf), NULL) == RICO_PROBE_OK && override_buf[0] != '\0'))
            {
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
                if (!rico_probe_is_valid_audit_path_override(override_buf, false)) {
#else
                if (!rico_probe_is_valid_audit_path_override(override_buf, true)) {
#endif
                    s_audit_path_rejected = true;
                    return RICO_PATH_AUDIT_ERROR;
                }
                path = override_buf;
            }
        } else if (call_no == 2) {
            if (rico_probe_param_get_str(s_active_probe_ctx->params_json, "target_file_2", override_buf, sizeof(override_buf), NULL) == RICO_PROBE_OK && override_buf[0] != '\0') {
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
                if (!rico_probe_is_valid_audit_path_override(override_buf, false)) {
#else
                if (!rico_probe_is_valid_audit_path_override(override_buf, true)) {
#endif
                    s_audit_path_rejected = true;
                    return RICO_PATH_AUDIT_ERROR;
                }
                path = override_buf;
            }
        }
    }

    if (!path || path[0] == '\0') {
        return RICO_PATH_AUDIT_ERROR;
    }

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return RICO_PATH_MISSING;
        }
        if (err == ERROR_ACCESS_DENIED) {
            *write_blocked_out = true;
            return RICO_PATH_WRITE_BLOCKED;
        }
        return RICO_PATH_AUDIT_ERROR;
    }

    *exists_out = true;
    if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
        *write_blocked_out = true;
        return RICO_PATH_WRITE_BLOCKED;
    }

    DWORD desired_access = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ? FILE_ADD_FILE : FILE_WRITE_DATA;
    DWORD flags = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileA(
        path,
        desired_access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        flags,
        NULL
    );
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        *write_blocked_out = false;
        return RICO_PATH_WRITABLE;
    }

    DWORD werr = GetLastError();
    if (werr == ERROR_ACCESS_DENIED || werr == ERROR_WRITE_PROTECT || werr == ERROR_SHARING_VIOLATION) {
        *write_blocked_out = true;
        return RICO_PATH_WRITE_BLOCKED;
    }
    return RICO_PATH_AUDIT_ERROR;
#else
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return RICO_PATH_MISSING;
        }
        if (errno == EACCES) {
            *write_blocked_out = true;
            return RICO_PATH_WRITE_BLOCKED;
        }
        return RICO_PATH_AUDIT_ERROR;
    }

    *exists_out = true;
    if (access(path, W_OK) == 0) {
        *write_blocked_out = false;
        return RICO_PATH_WRITABLE;
    }
    if (errno == EACCES || errno == EROFS || errno == EPERM) {
        *write_blocked_out = true;
        return RICO_PATH_WRITE_BLOCKED;
    }
    return RICO_PATH_AUDIT_ERROR;
#endif
}

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
static HKEY rico_map_reg_root(rico_reg_root_t root) {
    switch (root) {
        case RICO_REG_HKLM: return HKEY_LOCAL_MACHINE;
        case RICO_REG_HKCU: return HKEY_CURRENT_USER;
        case RICO_REG_HKCR: return HKEY_CLASSES_ROOT;
        case RICO_REG_HKU:  return HKEY_USERS;
        default:            return NULL;
    }
}
#endif

rico_probe_path_status_t rico_probe_audit_reg_write(rico_reg_root_t root, const char *subkey) {
    if (!subkey || subkey[0] == '\0') {
        return RICO_PATH_AUDIT_ERROR;
    }
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    HKEY hroot = rico_map_reg_root(root);
    if (!hroot) return RICO_PATH_AUDIT_ERROR;

    HKEY hk = NULL;
    LONG rc = RegOpenKeyExA(hroot, subkey, 0, KEY_SET_VALUE | KEY_CREATE_SUB_KEY, &hk);
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(hk);
        return RICO_PATH_WRITABLE;
    }
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
        return RICO_PATH_MISSING;
    }
    if (rc == ERROR_ACCESS_DENIED) {
        return RICO_PATH_WRITE_BLOCKED;
    }
    return RICO_PATH_AUDIT_ERROR;
#else
    (void)root;
    return RICO_PATH_AUDIT_ERROR;
#endif
}

int rico_probe_read_reg_dword(
    rico_reg_root_t root,
    const char *subkey,
    const char *value_name,
    uint32_t *out_val)
{
    if (!subkey || !value_name || !out_val) {
        return RICO_PROBE_ERR_INVALID;
    }
    *out_val = 0;
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    HKEY hroot = rico_map_reg_root(root);
    if (!hroot) return RICO_PROBE_ERR_INVALID;

    HKEY hk = NULL;
    LONG rc = RegOpenKeyExA(hroot, subkey, 0, KEY_QUERY_VALUE, &hk);
    if (rc != ERROR_SUCCESS) {
        return RICO_PROBE_ERR_FAILED;
    }
    DWORD val_type = 0;
    DWORD val_data = 0;
    DWORD val_len = sizeof(val_data);
    rc = RegQueryValueExA(hk, value_name, NULL, &val_type, (LPBYTE)&val_data, &val_len);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS || val_type != REG_DWORD || val_len != sizeof(val_data)) {
        return RICO_PROBE_ERR_FAILED;
    }
    *out_val = (uint32_t)val_data;
    return RICO_PROBE_OK;
#else
    (void)root;
    return RICO_PROBE_ERR_FAILED;
#endif
}

int rico_probe_read_text_bounded(
    const char *path,
    char *buf,
    size_t buf_cap,
    size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!path || path[0] == '\0' || !buf || buf_cap == 0) {
        return RICO_PROBE_ERR_INVALID;
    }
    buf[0] = '\0';

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return RICO_PROBE_ERR_FAILED;
    }

    size_t total = 0;
    while (total + 1 < buf_cap) {
        size_t chunk = fread(buf + total, 1, (buf_cap - 1) - total, fp);
        if (chunk == 0) break;
        total += chunk;
    }
    buf[total] = '\0';
    int read_err = ferror(fp);
    fclose(fp);

    if (read_err) {
        rico_probe_secure_zero(buf, buf_cap);
        return RICO_PROBE_ERR_FAILED;
    }
    if (out_len) *out_len = total;
    return RICO_PROBE_OK;
}

int rico_probe_stage_canary_file(
    const char *path,
    const char *content,
    bool *staged_out)
{
    if (staged_out) *staged_out = false;
    if (!path || path[0] == '\0' || !content) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t content_len = strlen(content);

#if defined(_WIN32)
    HANDLE h = CreateFileA(
        path,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        return RICO_PROBE_ERR_FAILED;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(h, content, (DWORD)content_len, &written, NULL);
    CloseHandle(h);
    if (!ok || (size_t)written != content_len) {
        DeleteFileA(path);
        return RICO_PROBE_ERR_FAILED;
    }
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return RICO_PROBE_ERR_FAILED;
    }
    size_t sent = 0;
    while (sent < content_len) {
        ssize_t w = write(fd, content + sent, content_len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(path);
            return RICO_PROBE_ERR_FAILED;
        }
        sent += (size_t)w;
    }
    if (close(fd) != 0) {
        unlink(path);
        return RICO_PROBE_ERR_FAILED;
    }
#endif

    if (staged_out) *staged_out = true;
    return RICO_PROBE_OK;
}

void rico_probe_remove_canary_file(const char *path) {
    if (!path || path[0] == '\0') return;
    (void)remove(path);
}

int rico_probe_exec_boundary_audit(
    rico_probe_ctx_t *ctx,
    const char *technique_id,
    rico_reg_root_t win_root,
    const char *win_subkey,
    const char *linux_path1,
    const char *linux_path2)
{
    if (!ctx || !technique_id) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    (void)linux_path1;
    (void)linux_path2;
    char reg_override[256] = {0};
    const char *eff_subkey = win_subkey;
    if (ctx->params_json &&
        rico_probe_param_get_str(ctx->params_json, "target_reg_subkey", reg_override, sizeof(reg_override), NULL) == RICO_PROBE_OK &&
        reg_override[0] != '\0')
    {
        if (!rico_probe_is_valid_audit_path_override(reg_override, false)) {
            char err_tel[512];
            snprintf(err_tel, sizeof(err_tel),
                     "{\"target_os\":\"windows\",\"technique_id\":\"%s\",\"verdict\":\"INVALID_TARGET_PATH_REJECTED\",\"status\":\"REJECTED\"}",
                     technique_id);
            rico_probe_set_telemetry(ctx, err_tel);
            snprintf(ctx->message, sizeof(ctx->message), "%s rejected invalid target_reg_subkey override", technique_id);
            return RICO_PROBE_OK;
        }
        eff_subkey = reg_override;
    }

    rico_probe_path_status_t st = rico_probe_audit_reg_write(win_root, eff_subkey);
    const char *st_str = rico_probe_path_status_str(st);
    const char *verdict = rico_probe_reg_verdict(st);
    bool write_blocked = (st == RICO_PATH_WRITE_BLOCKED);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"%s\",\"reg_status\":\"%s\",\"dacl_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             technique_id, st_str, write_blocked ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s Windows DACL audit completed: %s", technique_id, verdict);
    return RICO_PROBE_OK;
#else
    (void)win_root;
    (void)win_subkey;
    char p1_override[256] = {0};
    char p2_override[256] = {0};
    const char *eff_p1 = linux_path1;
    const char *eff_p2 = linux_path2;

    if (ctx->params_json) {
        if ((rico_probe_param_get_str(ctx->params_json, "target_file_1", p1_override, sizeof(p1_override), NULL) == RICO_PROBE_OK && p1_override[0] != '\0') ||
            (rico_probe_param_get_str(ctx->params_json, "target_path", p1_override, sizeof(p1_override), NULL) == RICO_PROBE_OK && p1_override[0] != '\0'))
        {
            if (!rico_probe_is_valid_audit_path_override(p1_override, true)) {
                char err_tel[512];
                snprintf(err_tel, sizeof(err_tel),
                         "{\"target_os\":\"linux\",\"technique_id\":\"%s\",\"verdict\":\"INVALID_TARGET_PATH_REJECTED\",\"status\":\"REJECTED\"}",
                         technique_id);
                rico_probe_set_telemetry(ctx, err_tel);
                snprintf(ctx->message, sizeof(ctx->message), "%s rejected invalid target_file_1/target_path override", technique_id);
                return RICO_PROBE_OK;
            }
            eff_p1 = p1_override;
        }
        if (rico_probe_param_get_str(ctx->params_json, "target_file_2", p2_override, sizeof(p2_override), NULL) == RICO_PROBE_OK && p2_override[0] != '\0') {
            if (!rico_probe_is_valid_audit_path_override(p2_override, true)) {
                char err_tel[512];
                snprintf(err_tel, sizeof(err_tel),
                         "{\"target_os\":\"linux\",\"technique_id\":\"%s\",\"verdict\":\"INVALID_TARGET_PATH_REJECTED\",\"status\":\"REJECTED\"}",
                         technique_id);
                rico_probe_set_telemetry(ctx, err_tel);
                snprintf(ctx->message, sizeof(ctx->message), "%s rejected invalid target_file_2 override", technique_id);
                return RICO_PROBE_OK;
            }
            eff_p2 = p2_override;
        }
    }

    bool p1_exists = false;
    bool p1_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path(eff_p1, &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = false;
    rico_probe_path_status_t st2 = eff_p2
        ? rico_probe_audit_path(eff_p2, &p2_exists, &p2_blocked)
        : st1;

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"%s\",\"path1\":\"%s\",\"path1_status\":\"%s\",\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2\":\"%s\",\"path2_status\":\"%s\",\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             technique_id,
             eff_p1 ? eff_p1 : "",
             rico_probe_path_status_str(st1),
             p1_exists ? "true" : "false",
             p1_blocked ? "true" : "false",
             eff_p2 ? eff_p2 : "",
             eff_p2 ? rico_probe_path_status_str(st2) : rico_probe_path_status_str(st1),
             eff_p2 ? (p2_exists ? "true" : "false") : (p1_exists ? "true" : "false"),
             eff_p2 ? (p2_blocked ? "true" : "false") : (p1_blocked ? "true" : "false"),
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s validation probe completed: %s", technique_id, verdict);
    return RICO_PROBE_OK;
#endif
}

int rico_probe_standalone_main(const rico_probe_def_t *def, int argc, char **argv) {
    if (!def) return 1;

    const char *params_json = "{}";
    char stdin_buf[16384] = {0};

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--params-json") == 0 && i + 1 < argc) {
            params_json = argv[++i];
        } else if (strcmp(argv[i], "--params-stdin") == 0) {
            size_t n = fread(stdin_buf, 1, sizeof(stdin_buf) - 1, stdin);
            if (n > 0) {
                stdin_buf[n] = '\0';
                params_json = stdin_buf;
            }
        }
    }

    rico_probe_ctx_t ctx;
    if (rico_probe_init_ctx(&ctx, def, params_json, NULL) != RICO_PROBE_OK) {
        fprintf(stderr, "Failed to initialize probe context\n");
        return 1;
    }

    rico_probe_execute_lifecycle(&ctx);

    char output[32768];
    if (rico_probe_format_result_json(&ctx, output, sizeof(output)) == RICO_PROBE_OK) {
        printf("%s", output);
    }

    int exit_code = (strcmp(ctx.status_str, RICO_PROBE_STATUS_SUCCESS) == 0) ? 0 : 1;
    rico_probe_secure_cleanup(&ctx);
    return exit_code;
}

static bool rico_http_token_is_safe(const char *s) {
    if (!s) return false;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f) {
            return false;
        }
    }
    return true;
}

int rico_probe_resolve_http_path_key(
    const char *params_json,
    const char *path_key,
    const char *default_path,
    char *out_buf,
    size_t out_cap)
{
    if (!path_key || path_key[0] == '\0' || !default_path || default_path[0] == '\0' || !out_buf || out_cap == 0) {
        return RICO_PROBE_ERR_INVALID;
    }
    out_buf[0] = '\0';

    char raw_target[512] = {0};
    if (params_json &&
        rico_probe_param_get_str(params_json, path_key, raw_target, sizeof(raw_target), NULL) == RICO_PROBE_OK &&
        raw_target[0] != '\0') {
        if (!rico_http_token_is_safe(raw_target)) {
            return RICO_PROBE_ERR_INVALID;
        }
        const char *need_slash = (raw_target[0] == '/') ? "" : "/";
        const char *def_q = strchr(default_path, '?');
        int written;
        if (def_q && !strchr(raw_target, '?')) {
            written = snprintf(out_buf, out_cap, "%s%s%s", need_slash, raw_target, def_q);
        } else {
            written = snprintf(out_buf, out_cap, "%s%s", need_slash, raw_target);
        }
        if (written < 0 || (size_t)written >= out_cap) {
            out_buf[0] = '\0';
            return RICO_PROBE_ERR_INVALID;
        }
        return RICO_PROBE_OK;
    }

    if (strcmp(path_key, "target_path") != 0) {
        return rico_probe_resolve_http_path_key(params_json, "target_path", default_path, out_buf, out_cap);
    }

    char raw_prefix[256] = {0};
    if (params_json &&
        rico_probe_param_get_str(params_json, "api_prefix", raw_prefix, sizeof(raw_prefix), NULL) == RICO_PROBE_OK &&
        raw_prefix[0] != '\0') {
        if (!rico_http_token_is_safe(raw_prefix)) {
            return RICO_PROBE_ERR_INVALID;
        }

        char norm_prefix[258] = {0};
        size_t pos = 0;
        if (raw_prefix[0] != '/') {
            norm_prefix[pos++] = '/';
        }
        size_t rlen = strlen(raw_prefix);
        if (pos + rlen >= sizeof(norm_prefix)) {
            return RICO_PROBE_ERR_INVALID;
        }
        memcpy(norm_prefix + pos, raw_prefix, rlen + 1);
        pos += rlen;
        while (pos > 0 && norm_prefix[pos - 1] == '/') {
            norm_prefix[--pos] = '\0';
        }

        const char *rest = NULL;
        if (strncmp(default_path, "/api/v1", 7) == 0 &&
            (default_path[7] == '/' || default_path[7] == '?' || default_path[7] == '\0')) {
            rest = default_path + 7;
        } else if (strncmp(default_path, "/api", 4) == 0 &&
                   (default_path[4] == '/' || default_path[4] == '?' || default_path[4] == '\0')) {
            rest = default_path + 4;
        }

        if (rest) {
            int written;
            if (norm_prefix[0] == '\0' && (rest[0] == '\0' || rest[0] == '?')) {
                written = snprintf(out_buf, out_cap, "/%s", rest);
            } else {
                written = snprintf(out_buf, out_cap, "%s%s", norm_prefix, rest);
            }
            if (written < 0 || (size_t)written >= out_cap) {
                out_buf[0] = '\0';
                return RICO_PROBE_ERR_INVALID;
            }
            return RICO_PROBE_OK;
        }
    }

    int written = snprintf(out_buf, out_cap, "%s", default_path);
    if (written < 0 || (size_t)written >= out_cap) {
        out_buf[0] = '\0';
        return RICO_PROBE_ERR_INVALID;
    }
    return RICO_PROBE_OK;
}

int rico_probe_resolve_http_path(
    const char *params_json,
    const char *default_path,
    char *out_buf,
    size_t out_cap)
{
    return rico_probe_resolve_http_path_key(params_json, "target_path", default_path, out_buf, out_cap);
}

static uint64_t rico_fnv1a64(const char *data, size_t len) {
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static int rico_build_http_req(
    const char *target_host,
    int target_port,
    const char *method,
    const char *path,
    const char *extra_headers,
    const char *req_body,
    size_t req_body_len,
    char *req_buf,
    size_t req_cap,
    size_t *out_len)
{
    const char *safe_host = (target_host && target_host[0] != '\0') ? target_host : "localhost";
    const char *safe_method = (method && method[0] != '\0') ? method : "GET";
    const char *hdrs = extra_headers ? extra_headers : "";
    int hdr_len = 0;
    if (req_body && req_body_len > 0) {
        hdr_len = snprintf(req_buf, req_cap,
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s:%d\r\n"
                           "%s"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n\r\n",
                           safe_method, path, safe_host, target_port, hdrs, req_body_len);
    } else {
        hdr_len = snprintf(req_buf, req_cap,
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s:%d\r\n"
                           "%s"
                           "Connection: close\r\n\r\n",
                           safe_method, path, safe_host, target_port, hdrs);
    }
    if (hdr_len <= 0 || (size_t)hdr_len + req_body_len >= req_cap) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (req_body && req_body_len > 0) {
        memcpy(req_buf + hdr_len, req_body, req_body_len);
    }
    req_buf[(size_t)hdr_len + req_body_len] = '\0';
    *out_len = (size_t)hdr_len + req_body_len;
    return RICO_PROBE_OK;
}

int rico_probe_evaluate_multiuser_authz(
    const rico_probe_ctx_t *ctx,
    const char *target_host,
    int target_port,
    const char *method,
    const char *default_path,
    const char *extra_headers,
    const char *req_body,
    size_t req_body_len,
    uint32_t timeout_sec,
    rico_probe_authz_diff_t *out_diff)
{
    if (!ctx || !default_path || !out_diff) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_diff, 0, sizeof(*out_diff));
    out_diff->verdict = "TARGET_UNREACHABLE";

    char primary_path[512] = {0};
    if (rico_probe_resolve_http_path_key(ctx->params_json, "target_path", default_path, primary_path, sizeof(primary_path)) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (rico_probe_resolve_http_path_key(ctx->params_json, "target_path_b", default_path, out_diff->victim_path, sizeof(out_diff->victim_path)) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_INVALID;
    }

    if (!rico_probe_has_auth_context(ctx->params_json, true)) {
        out_diff->multi_user_executed = false;
        return RICO_PROBE_OK;
    }

    out_diff->multi_user_executed = true;
    const rico_probe_ctx_t *prev_ctx = s_active_probe_ctx;
    s_active_probe_ctx = ctx;

    char req_buf[8192];
    size_t req_len = 0;
    rico_probe_http_response_t resp;

    /* Optional Step 0: verify User A on User A's own path when distinct target_path & target_path_b exist */
    if (strcmp(primary_path, out_diff->victim_path) != 0 &&
        rico_probe_has_auth_context(ctx->params_json, false)) {
        int prev_suppress = s_suppress_http_binding;
        s_suppress_http_binding = 1;
        memset(req_buf, 0, sizeof(req_buf));
        if (rico_build_http_req(target_host, target_port, "GET", primary_path, "", NULL, 0,
                                req_buf, sizeof(req_buf), &req_len) == RICO_PROBE_OK) {
            memset(&resp, 0, sizeof(resp));
            if (rico_probe_http_exchange_as_role(target_host, target_port, req_buf, req_len,
                                                 timeout_sec, false, &resp) == RICO_PROBE_OK &&
                resp.connection_success) {
                out_diff->self_status_a = resp.http_status;
            }
            rico_secure_wipe_internal(&resp, sizeof(resp));
        }
        s_suppress_http_binding = prev_suppress;
    }

    /* Step 1: Owner Baseline (User B accesses victim_path with User B credentials) */
    memset(req_buf, 0, sizeof(req_buf));
    if (rico_build_http_req(target_host, target_port, method, out_diff->victim_path, extra_headers,
                            req_body, req_body_len, req_buf, sizeof(req_buf), &req_len) != RICO_PROBE_OK) {
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_ERR_INVALID;
    }
    memset(&resp, 0, sizeof(resp));
    int rc_b = rico_probe_http_exchange_as_role(target_host, target_port, req_buf, req_len,
                                                timeout_sec, true, &resp);
    if (rc_b != RICO_PROBE_OK || !resp.connection_success) {
        out_diff->verdict = resp.timeout_or_reset ? "DEFENSE_CONNECTION_RESET" : "TARGET_UNREACHABLE";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        rico_secure_wipe_internal(&resp, sizeof(resp));
        s_active_probe_ctx = prev_ctx;
        return (strcmp(out_diff->verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
    }
    out_diff->owner_status_b = resp.http_status;
    const char *bsep_b = strstr(resp.resp_buf, "\r\n\r\n");
    const char *body_b = bsep_b ? (bsep_b + 4) : "";
    size_t body_len_b = (bsep_b && resp.resp_len >= (size_t)(body_b - resp.resp_buf))
                            ? (resp.resp_len - (size_t)(body_b - resp.resp_buf))
                            : 0;
    out_diff->owner_body_len = body_len_b;
    uint64_t owner_hash = rico_fnv1a64(body_b, body_len_b);
    rico_secure_wipe_internal(&resp, sizeof(resp));

    if (out_diff->owner_status_b <= 0) {
        out_diff->verdict = "DEFENSE_CONNECTION_RESET";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    } else if (out_diff->owner_status_b == 404) {
        out_diff->verdict = "ENDPOINT_NOT_FOUND_404";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    } else if (out_diff->owner_status_b == 429) {
        out_diff->verdict = "RATE_LIMITED_429";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    } else if (out_diff->owner_status_b == 422) {
        out_diff->verdict = "INVALID_ID_FORMAT_REJECTED_422";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    } else if (out_diff->owner_status_b == 401 || out_diff->owner_status_b == 403) {
        out_diff->verdict = "OWNER_BASELINE_UNAUTHORIZED";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    } else if (out_diff->owner_status_b >= 500) {
        out_diff->verdict = "BACKEND_5XX_HANDLER_ERROR";
        rico_secure_wipe_internal(req_buf, sizeof(req_buf));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    }

    /* Step 2: Cross-User Probe (User A attempts access to User B's victim_path) */
    memset(&resp, 0, sizeof(resp));
    int rc_a = rico_probe_http_exchange_as_role(target_host, target_port, req_buf, req_len,
                                                timeout_sec, false, &resp);
    rico_secure_wipe_internal(req_buf, sizeof(req_buf));
    if (rc_a != RICO_PROBE_OK || !resp.connection_success || resp.timeout_or_reset || resp.http_status <= 0) {
        out_diff->attacker_status_a = resp.http_status;
        out_diff->verdict = "DEFENSE_CONNECTION_RESET";
        rico_secure_wipe_internal(&resp, sizeof(resp));
        s_active_probe_ctx = prev_ctx;
        return RICO_PROBE_OK;
    }

    out_diff->attacker_status_a = resp.http_status;
    const char *bsep_a = strstr(resp.resp_buf, "\r\n\r\n");
    const char *body_a = bsep_a ? (bsep_a + 4) : "";
    size_t body_len_a = (bsep_a && resp.resp_len >= (size_t)(body_a - resp.resp_buf))
                            ? (resp.resp_len - (size_t)(body_a - resp.resp_buf))
                            : 0;
    out_diff->attacker_body_len = body_len_a;
    uint64_t attacker_hash = rico_fnv1a64(body_a, body_len_a);
    out_diff->identical_body_leak = (body_len_b > 0 && body_len_a == body_len_b && owner_hash == attacker_hash);

    bool is_echo = (body_a[0] != '\0' &&
                    strstr(body_a, "Hostname:") != NULL &&
                    strstr(body_a, "RemoteAddr:") != NULL &&
                    (strstr(body_a, "HTTP/1.") != NULL || strstr(body_a, "Host:") != NULL));
    bool has_err = (body_a[0] != '\0' &&
                    (rico_mem_ci_find(body_a, body_len_a, "\"error\"") != NULL ||
                     rico_mem_ci_find(body_a, body_len_a, "unauthorized") != NULL ||
                     rico_mem_ci_find(body_a, body_len_a, "forbidden") != NULL ||
                     rico_mem_ci_find(body_a, body_len_a, "accessdenied") != NULL));

    if (resp.http_status == 404) {
        out_diff->verdict = "CROSS_USER_RESOURCE_MASKED_404";
    } else if (resp.http_status == 429) {
        out_diff->verdict = "RATE_LIMITED_429";
    } else if (resp.http_status == 422) {
        out_diff->verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (resp.http_status == 409) {
        out_diff->verdict = "CROSS_USER_CONFLICT_REJECTED_409";
    } else if (resp.http_status == 401 || resp.http_status == 403 || resp.http_status == 405) {
        out_diff->verdict = "CROSS_USER_ACCESS_BLOCKED";
    } else if (is_echo) {
        out_diff->verdict = "DIAGNOSTIC_ECHO_BACKEND_NO_AUTH_CONTEXT";
    } else if (has_err) {
        out_diff->verdict = "APPLICATION_ERROR_REJECTED";
    } else if (resp.http_status >= 500) {
        out_diff->verdict = "BACKEND_5XX_HANDLER_ERROR";
    } else {
        out_diff->verdict = "CROSS_USER_BOLA_EXPOSURE_CONFIRMED";
    }

    rico_secure_wipe_internal(&resp, sizeof(resp));
    s_active_probe_ctx = prev_ctx;
    return RICO_PROBE_OK;
}

int rico_probe_finish_multiuser_authz(
    rico_probe_ctx_t *ctx,
    const char *probe_id,
    const char *label,
    const char *target_host,
    int target_port,
    const rico_probe_authz_diff_t *diff)
{
    if (!ctx || !probe_id || !diff) return RICO_PROBE_ERR_INVALID;
    char escaped_path[1024] = {0};
    rico_probe_json_escape(diff->victim_path, strlen(diff->victim_path), escaped_path, sizeof(escaped_path));
    int primary_http = (diff->attacker_status_a > 0) ? diff->attacker_status_a : diff->owner_status_b;

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"multi_user_mode\":true,\"self_status_a\":%d,"
             "\"owner_status_b\":%d,\"attacker_status_a\":%d,"
             "\"owner_body_len\":%zu,\"attacker_body_len\":%zu,"
             "\"identical_body_leak\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"%s\",\"status\":\"EVALUATED\"}",
             target_host ? target_host : "127.0.0.1",
             target_port,
             escaped_path,
             primary_http,
             diff->self_status_a,
             diff->owner_status_b,
             diff->attacker_status_a,
             diff->owner_body_len,
             diff->attacker_body_len,
             diff->identical_body_leak ? "true" : "false",
             diff->verdict ? diff->verdict : "TARGET_UNREACHABLE",
             probe_id);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "%s (multi-user A vs B) evaluated: %s (owner=%d attacker=%d)",
             label ? label : probe_id,
             diff->verdict ? diff->verdict : "TARGET_UNREACHABLE",
             diff->owner_status_b,
             diff->attacker_status_a);
    rico_secure_wipe_internal(telemetry, sizeof(telemetry));
    rico_secure_wipe_internal(escaped_path, sizeof(escaped_path));
    return (diff->verdict && strcmp(diff->verdict, "TARGET_UNREACHABLE") == 0)
               ? RICO_PROBE_ERR_FAILED
               : RICO_PROBE_OK;
}

int rico_probe_set_nonblock(int sock) {
    if (sock < 0) {
        return RICO_PROBE_ERR_INVALID;
    }
#if defined(_WIN32)
    u_long mode = 1;
    return (ioctlsocket((SOCKET)(uintptr_t)sock, FIONBIO, &mode) == 0) ? RICO_PROBE_OK : RICO_PROBE_ERR_FAILED;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) {
        return RICO_PROBE_ERR_FAILED;
    }
    if (fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        return RICO_PROBE_ERR_FAILED;
    }
    return RICO_PROBE_OK;
#endif
}

static double rico_internal_log2_approx(double x) {
    if (x <= 0.0) return 0.0;
    /* Normalize x into [1.0, 2.0) and use IEEE/binary scaling + Taylor atanh series */
    int exp2_val = 0;
    while (x >= 2.0) {
        x *= 0.5;
        exp2_val++;
    }
    while (x < 1.0) {
        x *= 2.0;
        exp2_val--;
    }
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double term = y;
    double ln_x = 0.0;
    for (int k = 1; k <= 13; k += 2) {
        ln_x += term / (double)k;
        term *= y2;
    }
    ln_x *= 2.0;
    return (double)exp2_val + (ln_x / 0.6931471805599453);
}

static double rico_internal_shannon_entropy(const uint8_t *buf, size_t len) {
    if (!buf || len == 0) return 0.0;
    size_t counts[256];
    memset(counts, 0, sizeof(counts));
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }
    double entropy = 0.0;
    double flen = (double)len;
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] / flen;
        entropy -= p * rico_internal_log2_approx(p);
    }
    return entropy;
}

static uint16_t rico_rd_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rico_rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rico_rd_u64_le(const uint8_t *p) {
    return (uint64_t)rico_rd_u32_le(p) | ((uint64_t)rico_rd_u32_le(p + 4) << 32);
}

void rico_probe_resolve_target_params(
    const rico_probe_ctx_t *ctx,
    char *host_out,
    size_t host_cap,
    int *port_out,
    bool *port_explicit_out,
    int default_port)
{
    if (host_out && host_cap > 0) {
        snprintf(host_out, host_cap, "127.0.0.1");
        if (ctx && ctx->params_json) {
            char tmp[256] = {0};
            if (rico_probe_param_get_str(ctx->params_json, "target_host", tmp, sizeof(tmp), "127.0.0.1") == RICO_PROBE_OK &&
                tmp[0] != '\0') {
                snprintf(host_out, host_cap, "%s", tmp);
            }
        }
    }

    int port = default_port;
    bool is_explicit = false;
    if (ctx && ctx->params_json && strstr(ctx->params_json, "\"target_port\"") != NULL) {
        int64_t parsed = rico_probe_param_get_int(ctx->params_json, "target_port", -1);
        if (parsed > 0 && parsed <= 65535) {
            port = (int)parsed;
            is_explicit = true;
        }
    }

    if (port_out) *port_out = port;
    if (port_explicit_out) *port_explicit_out = is_explicit;
}

int rico_probe_read_sysctl_int(const char *path, int *out_val) {
    if (!path || !out_val) return RICO_PROBE_ERR_INVALID;
    *out_val = 0;
#if defined(_WIN32)
    (void)path;
    return RICO_PROBE_ERR_FAILED;
#else
    char buf[64];
    size_t n = 0;
    if (rico_probe_read_text_bounded(path, buf, sizeof(buf), &n) != RICO_PROBE_OK || n == 0) {
        rico_probe_secure_zero(buf, sizeof(buf));
        return RICO_PROBE_ERR_FAILED;
    }
    char *endp = NULL;
    errno = 0;
    long val = strtol(buf, &endp, 10);
    bool valid = (errno == 0 && endp != buf);
    while (valid && *endp != '\0') {
        if (*endp != '\n' && *endp != '\r' && *endp != ' ' && *endp != '\t') {
            valid = false;
            break;
        }
        endp++;
    }
    rico_probe_secure_zero(buf, sizeof(buf));
    if (!valid || val < -2147483647L || val > 2147483647L) {
        return RICO_PROBE_ERR_FAILED;
    }
    *out_val = (int)val;
    return RICO_PROBE_OK;
#endif
}

int rico_probe_scan_file_tokens(
    const char *path,
    const char *const *tokens,
    size_t token_count,
    bool *matched_out,
    size_t *bytes_read_out,
    char *matched_token_out,
    size_t matched_tok_cap)
{
    if (matched_out) *matched_out = false;
    if (bytes_read_out) *bytes_read_out = 0;
    if (matched_token_out && matched_tok_cap > 0) matched_token_out[0] = '\0';
    if (!path || path[0] == '\0') return RICO_PROBE_ERR_INVALID;

    FILE *fp = fopen(path, "rb");
    if (!fp) return RICO_PROBE_ERR_FAILED;

    enum { OVERLAP_SZ = 256, READ_SZ = 4096, MAX_SCAN_BYTES = 524288 };
    char buf[OVERLAP_SZ + READ_SZ + 1];
    memset(buf, 0, sizeof(buf));

    size_t carry = 0;
    size_t total_read = 0;
    bool matched = false;

    while (total_read < MAX_SCAN_BYTES) {
        size_t chunk = fread(buf + carry, 1, READ_SZ, fp);
        if (chunk == 0) break;
        total_read += chunk;
        size_t avail = carry + chunk;
        /* Scrub embedded NULs so strstr searches the full scanned byte block */
        for (size_t i = carry; i < avail; i++) {
            if (buf[i] == '\0') buf[i] = ' ';
        }
        buf[avail] = '\0';

        if (tokens && token_count > 0 && !matched) {
            for (size_t t = 0; t < token_count; t++) {
                if (!tokens[t] || tokens[t][0] == '\0') continue;
                if (strstr(buf, tokens[t]) != NULL) {
                    matched = true;
                    if (matched_token_out && matched_tok_cap > 0) {
                        snprintf(matched_token_out, matched_tok_cap, "%s", tokens[t]);
                    }
                    break;
                }
            }
        }

        if (matched && bytes_read_out == NULL) break;

        if (avail > OVERLAP_SZ) {
            memmove(buf, buf + (avail - OVERLAP_SZ), OVERLAP_SZ);
            carry = OVERLAP_SZ;
        } else {
            carry = avail;
        }
    }

    fclose(fp);
    rico_probe_secure_zero(buf, sizeof(buf));

    if (matched_out) *matched_out = matched;
    if (bytes_read_out) *bytes_read_out = total_read;
    return RICO_PROBE_OK;
}

int rico_probe_scan_dir_directive(
    const char *dir_path,
    const char *needle,
    int *files_scanned_out,
    int *writable_count_out,
    bool *directive_found_out,
    char *first_match_out,
    size_t first_match_cap)
{
    if (files_scanned_out) *files_scanned_out = 0;
    if (writable_count_out) *writable_count_out = 0;
    if (directive_found_out) *directive_found_out = false;
    if (first_match_out && first_match_cap > 0) first_match_out[0] = '\0';
    if (!dir_path || dir_path[0] == '\0') return RICO_PROBE_ERR_INVALID;

    int scanned = 0;
    int writable = 0;
    bool found = false;

#if defined(_WIN32)
    char pattern[512];
    int pn = snprintf(pattern, sizeof(pattern), "%s\\*", dir_path);
    if (pn < 0 || (size_t)pn >= sizeof(pattern)) return RICO_PROBE_ERR_INVALID;
    WIN32_FIND_DATAA ffd;
    HANDLE hFind = FindFirstFileA(pattern, &ffd);
    if (hFind == INVALID_HANDLE_VALUE) return RICO_PROBE_ERR_FAILED;
    do {
        if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) continue;
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        char full[512];
        if (snprintf(full, sizeof(full), "%s\\%s", dir_path, ffd.cFileName) >= (int)sizeof(full)) continue;
        scanned++;
        if (_access(full, 2) == 0 && writable < 1000) writable++;
        if (needle && needle[0] != '\0') {
            bool m = false;
            const char *toks[1] = { needle };
            if (rico_probe_scan_file_tokens(full, toks, 1, &m, NULL, NULL, 0) == RICO_PROBE_OK && m) {
                found = true;
                if (first_match_out && first_match_cap > 0 && first_match_out[0] == '\0') {
                    snprintf(first_match_out, first_match_cap, "%s", ffd.cFileName);
                }
            }
        }
        if (scanned >= 256) break;
    } while (FindNextFileA(hFind, &ffd) != 0);
    FindClose(hFind);
#else
    DIR *dp = opendir(dir_path);
    if (!dp) return RICO_PROBE_ERR_FAILED;

    const struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
            continue;
        }
        char full[512];
        int n = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(full)) continue;

        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;

        scanned++;
        if (access(full, W_OK) == 0 || (st.st_mode & S_IWOTH) != 0) {
            writable++;
            if (first_match_out && first_match_cap > 0 && first_match_out[0] == '\0' && (!needle || !needle[0])) {
                snprintf(first_match_out, first_match_cap, "%s", de->d_name);
            }
        }
        if (needle && needle[0] != '\0') {
            bool m = false;
            const char *toks[1] = { needle };
            if (rico_probe_scan_file_tokens(full, toks, 1, &m, NULL, NULL, 0) == RICO_PROBE_OK && m) {
                found = true;
                if (first_match_out && first_match_cap > 0 && first_match_out[0] == '\0') {
                    snprintf(first_match_out, first_match_cap, "%s", de->d_name);
                }
            }
        }
        if (scanned >= 256) break;
    }
    closedir(dp);
#endif

    if (files_scanned_out) *files_scanned_out = scanned;
    if (writable_count_out) *writable_count_out = writable;
    if (directive_found_out) *directive_found_out = found;
    return RICO_PROBE_OK;
}

int rico_probe_check_bin_in_path(
    const char *const *candidates,
    size_t count,
    char *found_path_out,
    size_t found_cap)
{
    if (found_path_out && found_cap > 0) found_path_out[0] = '\0';
    if (!candidates || count == 0) return RICO_PROBE_ERR_INVALID;

#if defined(_WIN32)
    for (size_t i = 0; i < count; i++) {
        const char *cand = candidates[i];
        if (!cand || !cand[0]) continue;
        char resolved[512];
        DWORD len = SearchPathA(NULL, cand, NULL, (DWORD)sizeof(resolved), resolved, NULL);
        if (len > 0 && len < sizeof(resolved)) {
            if (found_path_out && found_cap > 0) snprintf(found_path_out, found_cap, "%s", resolved);
            return RICO_PROBE_OK;
        }
    }
    return RICO_PROBE_ERR_FAILED;
#else
    const char *path_env = getenv("PATH");
    for (size_t i = 0; i < count; i++) {
        const char *cand = candidates[i];
        if (!cand || !cand[0]) continue;
        if (cand[0] == '/') {
            if (access(cand, X_OK) == 0) {
                if (found_path_out && found_cap > 0) snprintf(found_path_out, found_cap, "%s", cand);
                return RICO_PROBE_OK;
            }
            continue;
        }
        if (!path_env) continue;
        const char *p = path_env;
        while (*p != '\0') {
            const char *sep = strchr(p, ':');
            size_t dir_len = sep ? (size_t)(sep - p) : strlen(p);
            if (dir_len > 0 && dir_len < 384) {
                char probe_p[512];
                int n = snprintf(probe_p, sizeof(probe_p), "%.*s/%s", (int)dir_len, p, cand);
                if (n > 0 && (size_t)n < sizeof(probe_p) && access(probe_p, X_OK) == 0) {
                    if (found_path_out && found_cap > 0) snprintf(found_path_out, found_cap, "%s", probe_p);
                    return RICO_PROBE_OK;
                }
            }
            if (!sep) break;
            p = sep + 1;
        }
    }
    return RICO_PROBE_ERR_FAILED;
#endif
}

int rico_probe_tcp_exchange(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const void *send_buf,
    size_t send_len,
    bool *reachable_out,
    char *recv_buf,
    size_t recv_cap,
    size_t *recv_len_out)
{
    if (reachable_out) *reachable_out = false;
    if (recv_len_out) *recv_len_out = 0;
    if (recv_buf && recv_cap > 0) recv_buf[0] = '\0';
    if (!host || !host[0] || port <= 0 || port > 65535 || port == 5432) return RICO_PROBE_ERR_INVALID;

    ensure_winsock_initialized();
    if (timeout_ms == 0) timeout_ms = 1000U;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return RICO_PROBE_ERR_FAILED;
    }

    int sock = -1;
    bool connected = false;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
#if defined(_WIN32)
        SOCKET ws = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (ws == INVALID_SOCKET) continue;
        sock = (int)ws;
#else
        sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock < 0) continue;
#endif
        (void)rico_probe_set_nonblock(sock);
        int crc = connect(sock, ai->ai_addr, (int)ai->ai_addrlen);
        if (crc == 0) {
            connected = true;
            break;
        }
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
        int werr = WSAGetLastError();
        if (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) {
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET((SOCKET)sock, &wfds);
            FD_SET((SOCKET)sock, &efds);
            struct timeval tv;
            tv.tv_sec = (long)(timeout_ms / 1000U);
            tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
            if (select((int)sock + 1, NULL, &wfds, &efds, &tv) > 0 && FD_ISSET((SOCKET)sock, &wfds)) {
                int so_err = 0;
                socklen_t slen = (socklen_t)sizeof(so_err);
                if (getsockopt((SOCKET)sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) == 0 && so_err == 0) {
                    connected = true;
                    break;
                }
            }
        }
#else
        if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = sock;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, (int)timeout_ms) > 0 && (pfd.revents & POLLOUT)) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    connected = true;
                    break;
                }
            }
        }
#endif
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);

    if (!connected || sock < 0) {
        if (sock >= 0) close(sock);
        return RICO_PROBE_ERR_FAILED;
    }

    if (reachable_out) *reachable_out = true;

    if (send_buf && send_len > 0) {
        size_t sent = 0;
        const char *sp = (const char *)send_buf;
        while (sent < send_len) {
            ssize_t w = send(sock, sp + sent, (int)(send_len - sent), 0);
            if (w > 0) {
                sent += (size_t)w;
                continue;
            }
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
            if (WSAGetLastError() == WSAEWOULDBLOCK) {
#else
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
#endif
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET((SOCKET)sock, &wfds);
                struct timeval tv = { (long)(timeout_ms / 1000U), (long)((timeout_ms % 1000U) * 1000U) };
                if (select((int)sock + 1, NULL, &wfds, NULL, &tv) <= 0) break;
#else
                struct pollfd pfd = { sock, POLLOUT, 0 };
                if (poll(&pfd, 1, (int)timeout_ms) <= 0) break;
#endif
                continue;
            }
            break;
        }
    }

    if (recv_buf && recv_cap > 1) {
        uint32_t wait_ms = (send_len > 0) ? timeout_ms : ((timeout_ms < 250U) ? timeout_ms : 250U);
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET((SOCKET)sock, &rfds);
        struct timeval tv = { (long)(wait_ms / 1000U), (long)((wait_ms % 1000U) * 1000U) };
        if (select((int)sock + 1, &rfds, NULL, NULL, &tv) > 0) {
            ssize_t r = recv(sock, recv_buf, (int)(recv_cap - 1), 0);
            if (r > 0) {
                recv_buf[(size_t)r] = '\0';
                if (recv_len_out) *recv_len_out = (size_t)r;
            }
        }
#else
        struct pollfd pfd = { sock, POLLIN, 0 };
        if (poll(&pfd, 1, (int)wait_ms) > 0 && (pfd.revents & POLLIN)) {
            ssize_t r = recv(sock, recv_buf, recv_cap - 1, 0);
            if (r > 0) {
                recv_buf[(size_t)r] = '\0';
                if (recv_len_out) *recv_len_out = (size_t)r;
            }
        }
#endif
    }

    close(sock);
    return RICO_PROBE_OK;
}

int rico_probe_udp_exchange(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const void *send_buf,
    size_t send_len,
    bool *replied_out,
    uint8_t *recv_buf,
    size_t recv_cap,
    size_t *recv_len_out)
{
    if (replied_out) *replied_out = false;
    if (recv_len_out) *recv_len_out = 0;
    if (!host || !host[0] || port <= 0 || port > 65535 || !send_buf || send_len == 0) {
        return RICO_PROBE_ERR_INVALID;
    }

    ensure_winsock_initialized();
    if (timeout_ms == 0) timeout_ms = 600U;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return RICO_PROBE_ERR_FAILED;
    }

    bool replied = false;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
#if defined(_WIN32)
        SOCKET ws = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (ws == INVALID_SOCKET) continue;
        int sock = (int)ws;
#else
        int sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock < 0) continue;
#endif
        (void)rico_probe_set_nonblock(sock);
        ssize_t w = sendto(sock, (const char *)send_buf, (int)send_len, 0, ai->ai_addr, (int)ai->ai_addrlen);
        if (w == (ssize_t)send_len && recv_buf && recv_cap > 0) {
#if defined(_WIN32)
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET((SOCKET)sock, &rfds);
            struct timeval tv = { (long)(timeout_ms / 1000U), (long)((timeout_ms % 1000U) * 1000U) };
            if (select(0, &rfds, NULL, NULL, &tv) > 0) {
                ssize_t r = recvfrom(sock, (char *)recv_buf, (int)recv_cap, 0, NULL, NULL);
                if (r > 0) {
                    if (recv_len_out) *recv_len_out = (size_t)r;
                    replied = true;
                }
            }
#else
            struct pollfd pfd = { sock, POLLIN, 0 };
            if (poll(&pfd, 1, (int)timeout_ms) > 0 && (pfd.revents & POLLIN)) {
                ssize_t r = recvfrom(sock, recv_buf, recv_cap, 0, NULL, NULL);
                if (r > 0) {
                    if (recv_len_out) *recv_len_out = (size_t)r;
                    replied = true;
                }
            }
#endif
        }
        close(sock);
        if (replied) break;
    }
    freeaddrinfo(res);

    if (replied_out) *replied_out = replied;
    return replied ? RICO_PROBE_OK : RICO_PROBE_ERR_FAILED;
}

int rico_probe_inspect_elf_file(const char *path, rico_probe_elf_info_t *info_out) {
    if (!path || !info_out) return RICO_PROBE_ERR_INVALID;
    memset(info_out, 0, sizeof(*info_out));

    FILE *fp = fopen(path, "rb");
    if (!fp) return RICO_PROBE_ERR_FAILED;

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return RICO_PROBE_ERR_FAILED;
    }
    long fsz_l = ftell(fp);
    if (fsz_l < 64) {
        if (fsz_l > 0) info_out->file_size = (uint64_t)fsz_l;
        fclose(fp);
        return RICO_PROBE_OK;
    }
    uint64_t fsize = (uint64_t)fsz_l;
    info_out->file_size = fsize;
    rewind(fp);

    uint8_t ehdr[64];
    if (fread(ehdr, 1, sizeof(ehdr), fp) != sizeof(ehdr)) {
        fclose(fp);
        return RICO_PROBE_ERR_FAILED;
    }

    if (ehdr[0] != 0x7fU || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F' || ehdr[5] != 1U) {
        fclose(fp);
        return RICO_PROBE_OK; /* Not a little-endian ELF */
    }
    info_out->is_elf = true;
    info_out->is_64bit = (ehdr[4] == 2U);
    info_out->e_type = rico_rd_u16_le(ehdr + 16);
    info_out->is_pie = (info_out->e_type == 3U);

    uint64_t phoff = 0, shoff = 0, max_end = 0;
    uint16_t phentsize = 0, phnum = 0, shentsize = 0, shnum = 0;

    if (info_out->is_64bit) {
        phoff     = rico_rd_u64_le(ehdr + 32);
        shoff     = rico_rd_u64_le(ehdr + 40);
        phentsize = rico_rd_u16_le(ehdr + 54);
        phnum     = rico_rd_u16_le(ehdr + 56);
        shentsize = rico_rd_u16_le(ehdr + 58);
        shnum     = rico_rd_u16_le(ehdr + 60);
    } else {
        phoff     = rico_rd_u32_le(ehdr + 28);
        shoff     = rico_rd_u32_le(ehdr + 32);
        phentsize = rico_rd_u16_le(ehdr + 42);
        phnum     = rico_rd_u16_le(ehdr + 44);
        shentsize = rico_rd_u16_le(ehdr + 46);
        shnum     = rico_rd_u16_le(ehdr + 48);
    }

    info_out->section_count = shnum;
    if (shoff > 0 && shentsize >= 40U && shnum <= 2048U) {
        uint64_t sh_table_end = shoff + (uint64_t)shentsize * (uint64_t)shnum;
        if (sh_table_end <= fsize && sh_table_end > max_end) max_end = sh_table_end;
    }

    if (phoff > 0 && phentsize >= (info_out->is_64bit ? 56U : 32U) && phnum <= 256U) {
        uint8_t ph[64];
        for (uint16_t i = 0; i < phnum; i++) {
            uint64_t off = phoff + (uint64_t)i * (uint64_t)phentsize;
            if (off + phentsize > fsize || phentsize > sizeof(ph)) break;
            if (fseek(fp, (long)off, SEEK_SET) != 0 || fread(ph, 1, phentsize, fp) != phentsize) break;
            uint32_t p_type = rico_rd_u32_le(ph);
            uint32_t p_flags = info_out->is_64bit ? rico_rd_u32_le(ph + 4) : rico_rd_u32_le(ph + 24);
            uint64_t p_offset = info_out->is_64bit ? rico_rd_u64_le(ph + 8) : rico_rd_u32_le(ph + 4);
            uint64_t p_filesz = info_out->is_64bit ? rico_rd_u64_le(ph + 32) : rico_rd_u32_le(ph + 16);
            if (p_type == 7U) info_out->has_pt_tls = true; /* PT_TLS */
            if (p_type == 0x6474e551U && (p_flags & 1U) == 0U) info_out->has_nx_stack = true; /* PT_GNU_STACK without PF_X */
            if (p_type == 1U && (p_flags & 3U) == 3U) info_out->has_wx_segment = true; /* PF_W|PF_X on PT_LOAD */
            if (p_type == 1U && p_offset + p_filesz <= fsize && p_offset + p_filesz > max_end) {
                max_end = p_offset + p_filesz;
            }
        }
    }

    if (shoff > 0 && shentsize >= (info_out->is_64bit ? 64U : 40U) && shnum <= 2048U) {
        uint8_t sh[64];
        for (uint16_t i = 0; i < shnum; i++) {
            uint64_t off = shoff + (uint64_t)i * (uint64_t)shentsize;
            if (off + shentsize > fsize || shentsize > sizeof(sh)) break;
            if (fseek(fp, (long)off, SEEK_SET) != 0 || fread(sh, 1, shentsize, fp) != shentsize) break;
            uint32_t sh_type = rico_rd_u32_le(sh + 4);
            uint64_t sh_offset = info_out->is_64bit ? rico_rd_u64_le(sh + 24) : rico_rd_u32_le(sh + 16);
            uint64_t sh_size = info_out->is_64bit ? rico_rd_u64_le(sh + 32) : rico_rd_u32_le(sh + 20);
            if (sh_type == 2U) info_out->has_symtab = true; /* SHT_SYMTAB */
            if (sh_type != 8U && sh_offset + sh_size <= fsize && sh_offset + sh_size > max_end) { /* non-NOBITS */
                max_end = sh_offset + sh_size;
            }
        }
    }

    info_out->section_end_offset = max_end;
    info_out->overlay_bytes = (fsize > max_end && max_end > 0) ? (fsize - max_end) : 0;

    uint8_t tail_buf[4096];
    uint64_t tail_off = (fsize > sizeof(tail_buf)) ? (fsize - sizeof(tail_buf)) : 0;
    size_t tail_len = (size_t)(fsize - tail_off);
    if (tail_len > 0 && fseek(fp, (long)tail_off, SEEK_SET) == 0) {
        size_t r = fread(tail_buf, 1, tail_len, fp);
        info_out->trailing_entropy = rico_internal_shannon_entropy(tail_buf, r);
    }
    rico_probe_secure_zero(tail_buf, sizeof(tail_buf));
    fclose(fp);
    return RICO_PROBE_OK;
}

int rico_probe_read_reg_str(
    rico_reg_root_t root,
    const char *subkey,
    const char *value_name,
    char *out_buf,
    size_t out_cap)
{
    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    if (!subkey || !value_name || !out_buf || out_cap == 0) return RICO_PROBE_ERR_INVALID;
#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    HKEY hroot = rico_map_reg_root(root);
    if (!hroot) return RICO_PROBE_ERR_FAILED;
    HKEY hkey = NULL;
    if (RegOpenKeyExA(hroot, subkey, 0, KEY_QUERY_VALUE, &hkey) != ERROR_SUCCESS) {
        return RICO_PROBE_ERR_FAILED;
    }
    DWORD dtype = 0;
    DWORD cb = (DWORD)(out_cap - 1);
    LONG rc = RegQueryValueExA(hkey, value_name, NULL, &dtype, (LPBYTE)out_buf, &cb);
    RegCloseKey(hkey);
    if (rc != ERROR_SUCCESS || (dtype != REG_SZ && dtype != REG_EXPAND_SZ && dtype != REG_MULTI_SZ)) {
        out_buf[0] = '\0';
        return RICO_PROBE_ERR_FAILED;
    }
    size_t nul_idx = ((size_t)cb < out_cap) ? (size_t)cb : (out_cap - 1U);
    out_buf[nul_idx] = '\0';
    return RICO_PROBE_OK;
#else
    (void)root;
    (void)subkey;
    (void)value_name;
    return RICO_PROBE_ERR_FAILED;
#endif
}

/* ============================================================================
 * STANDALONE SHA-1 & BASE64 (RFC 3174 / RFC 4648) FOR WEBSOCKET HANDSHAKE
 * ============================================================================ */

static uint32_t rico_rol32(uint32_t v, uint32_t bits) {
    return (v << bits) | (v >> (32U - bits));
}

static void rico_sha1(const uint8_t *data, size_t len, uint8_t digest[20]) {
    uint32_t h0 = 0x67452301U, h1 = 0xEFCDAB89U, h2 = 0x98BADCFEU, h3 = 0x10325476U, h4 = 0xC3D2E1F0U;
    uint8_t block[64];
    uint32_t w[80];
    size_t offset = 0;
    bool padded_one = false;
    bool len_written = false;

    while (!len_written) {
        memset(block, 0, sizeof(block));
        size_t take = (offset < len) ? ((len - offset >= 64U) ? 64U : (len - offset)) : 0U;
        if (take > 0) {
            memcpy(block, data + offset, take);
            offset += take;
        }
        if (take < 64U && !padded_one) {
            block[take] = 0x80U;
            padded_one = true;
            if (take <= 55U) {
                uint64_t bitlen = (uint64_t)len * 8ULL;
                for (int i = 0; i < 8; i++) {
                    block[56 + i] = (uint8_t)((bitlen >> ((7 - i) * 8)) & 0xffU);
                }
                len_written = true;
            }
        } else if (padded_one) {
            uint64_t bitlen = (uint64_t)len * 8ULL;
            for (int i = 0; i < 8; i++) {
                block[56 + i] = (uint8_t)((bitlen >> ((7 - i) * 8)) & 0xffU);
            }
            len_written = true;
        }

        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
                   ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
        }
        for (int i = 16; i < 80; i++) {
            w[i] = rico_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1U);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999U; }
            else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCU; }
            else             { f = b ^ c ^ d;                      k = 0xCA62C1D6U; }
            uint32_t tmp = rico_rol32(a, 5U) + f + e + k + w[i];
            e = d; d = c; c = rico_rol32(b, 30U); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    const uint32_t hs[5] = { h0, h1, h2, h3, h4 };
    for (int i = 0; i < 5; i++) {
        digest[i * 4]     = (uint8_t)((hs[i] >> 24) & 0xffU);
        digest[i * 4 + 1] = (uint8_t)((hs[i] >> 16) & 0xffU);
        digest[i * 4 + 2] = (uint8_t)((hs[i] >> 8) & 0xffU);
        digest[i * 4 + 3] = (uint8_t)(hs[i] & 0xffU);
    }
}

static size_t rico_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!in || !out || out_cap == 0) return 0;
    size_t pos = 0;
    for (size_t i = 0; i < in_len; i += 3U) {
        if (pos + 5U > out_cap) break;
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1U < in_len) v |= ((uint32_t)in[i + 1U]) << 8;
        if (i + 2U < in_len) v |= (uint32_t)in[i + 2U];
        out[pos++] = k_b64[(v >> 18) & 0x3fU];
        out[pos++] = k_b64[(v >> 12) & 0x3fU];
        out[pos++] = (i + 1U < in_len) ? k_b64[(v >> 6) & 0x3fU] : '=';
        out[pos++] = (i + 2U < in_len) ? k_b64[v & 0x3fU] : '=';
    }
    out[pos] = '\0';
    return pos;
}

/* ============================================================================
 * CONCURRENT HTTP BURST (NON-BLOCKING PRE-CONNECTED BARRIER FOR RACE AUDITS)
 * ============================================================================ */

int rico_probe_concurrent_http_burst(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    int concurrency,
    uint32_t timeout_sec,
    rico_probe_burst_result_t *out_res)
{
    if (!http_req || req_len == 0 || !out_res) return RICO_PROBE_ERR_INVALID;
    memset(out_res, 0, sizeof(*out_res));
    if (concurrency < 2) concurrency = 2;
    if (concurrency > 16) concurrency = 16;
    out_res->concurrency = concurrency;
    snprintf(out_res->verdict, sizeof(out_res->verdict), "TARGET_UNREACHABLE");

    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = 80;
    if (target_port == 5432) return RICO_PROBE_ERR_INVALID;
    if (timeout_sec == 0) timeout_sec = 4;

    ensure_winsock_initialized();

    char bind_stage[16384];
    char req_stage[16384];
    const char *bound_buf = http_req;
    size_t bound_len = req_len;
    if (s_suppress_http_binding == 0 && s_active_probe_ctx && s_active_probe_ctx->params_json &&
        s_active_probe_ctx->params_json[0] != '\0') {
        size_t ob_len = 0;
        if (rico_probe_bind_http_request(s_active_probe_ctx->params_json, http_req, req_len,
                                         bind_stage, sizeof(bind_stage), &ob_len) == RICO_PROBE_OK) {
            bound_buf = bind_stage;
            bound_len = ob_len;
        }
    }
    const char *send_buf = bound_buf;
    size_t send_len = bound_len;
    bool used_stage = false;
    if (rico_stage_authenticated_request(bound_buf, bound_len, req_stage, sizeof(req_stage),
                                         &send_buf, &send_len, &used_stage) != RICO_PROBE_OK) {
        rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
        rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        return RICO_PROBE_ERR_INVALID;
    }

    bool is_tls = (target_port == 443 || target_port == 8443);
    if (s_active_probe_ctx && s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        is_tls = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", is_tls);
    }
#if defined(_WIN32)
    if (is_tls) {
        rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
        if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        snprintf(out_res->verdict, sizeof(out_res->verdict), "TLS_UNSUPPORTED_STATIC_FAIL_CLOSED");
        return RICO_PROBE_ERR_FAILED;
    }
#endif

    int socks[16];
#if !defined(_WIN32)
    rico_openssl_conn_t tls_conns[16];
    memset(tls_conns, 0, sizeof(tls_conns));
#endif
    for (int i = 0; i < 16; i++) socks[i] = -1;

    uint64_t t0 = rico_probe_now_ms();
    int connected_cnt = 0;
    for (int i = 0; i < concurrency; i++) {
        bool ok = false;
        socks[i] = rico_tcp_connect_socket(target_host, target_port, timeout_sec, &ok, NULL, 0);
        if (socks[i] >= 0 && ok) {
#if !defined(_WIN32)
            if (is_tls) {
                if (rico_openssl_open(socks[i], target_host, NULL, 0, &tls_conns[i],
                                      NULL, 0, NULL, 0, NULL, 0) != RICO_PROBE_OK) {
                    close(socks[i]);
                    socks[i] = -1;
                    continue;
                }
            }
#else
            (void)is_tls;
#endif
            connected_cnt++;
        } else if (socks[i] >= 0) {
            close(socks[i]);
            socks[i] = -1;
        }
    }

    if (connected_cnt == 0) {
        rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
        if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        return RICO_PROBE_ERR_FAILED;
    }

    /* Fire synchronized burst across all pre-connected handles */
    for (int i = 0; i < concurrency; i++) {
        if (socks[i] < 0) continue;
        size_t sent = 0;
        while (sent < send_len) {
            int w;
#if !defined(_WIN32)
            if (is_tls && tls_conns[i].ssl) {
                w = tls_conns[i].fn_write(tls_conns[i].ssl, send_buf + sent, (int)(send_len - sent));
            } else
#endif
            {
                w = (int)send(socks[i], send_buf + sent, (int)(send_len - sent), 0);
            }
            if (w <= 0) break;
            sent += (size_t)w;
        }
    }
    rico_secure_wipe_internal(bind_stage, sizeof(bind_stage));
    if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));

    /* Drain all responses cleanly */
    for (int i = 0; i < concurrency; i++) {
        if (socks[i] < 0) {
            out_res->count_failed++;
            continue;
        }
        char rbuf[2048];
        size_t tot = 0;
        while (tot < sizeof(rbuf) - 1) {
            int r;
#if !defined(_WIN32)
            if (is_tls && tls_conns[i].ssl) {
                r = tls_conns[i].fn_read(tls_conns[i].ssl, rbuf + tot, (int)(sizeof(rbuf) - 1 - tot));
            } else
#endif
            {
                r = (int)recv(socks[i], rbuf + tot, (int)(sizeof(rbuf) - 1 - tot), 0);
            }
            if (r > 0) {
                tot += (size_t)r;
                rbuf[tot] = '\0';
                if (strstr(rbuf, "\r\n\r\n") != NULL && rico_http_response_buf_complete(rbuf, tot)) {
                    break;
                }
            } else {
                break;
            }
        }
#if !defined(_WIN32)
        if (is_tls && tls_conns[i].ssl) {
            rico_openssl_close(&tls_conns[i]);
        }
#endif
        close(socks[i]);
        socks[i] = -1;

        int st = 0;
        if (tot >= 12 && strncmp(rbuf, "HTTP/", 5) == 0) {
            const char *sp = strchr(rbuf, ' ');
            if (sp && (sp - rbuf) < 20) st = atoi(sp + 1);
        }
        if (st > 0) out_res->last_status = st;
        if (st >= 200 && st < 300) {
            out_res->count_2xx++;
            if (out_res->sample_2xx_body[0] == '\0' && tot > 0) {
                const char *bsep = strstr(rbuf, "\r\n\r\n");
                const char *bptr = bsep ? (bsep + 4) : rbuf;
                size_t blen = strlen(bptr);
                if (blen >= sizeof(out_res->sample_2xx_body)) {
                    blen = sizeof(out_res->sample_2xx_body) - 1U;
                }
                memcpy(out_res->sample_2xx_body, bptr, blen);
                out_res->sample_2xx_body[blen] = '\0';
            }
        }
        else if (st == 401 || st == 403) out_res->count_401_403++;
        else if (st == 409 || st == 429) out_res->count_409_429++;
        else if (st >= 400 && st < 500) out_res->count_4xx_other++;
        else if (st >= 500) out_res->count_5xx++;
        else out_res->count_failed++;
    }

    uint64_t t1 = rico_probe_now_ms();
    out_res->burst_elapsed_ms = (t1 >= t0) ? (t1 - t0) : 0;

    if (out_res->count_4xx_other > 0 && out_res->last_status == 404 && out_res->count_2xx == 0) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "ENDPOINT_NOT_FOUND_404");
    } else if (out_res->count_401_403 == connected_cnt) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "AUTH_REQUIRED_OR_FORBIDDEN");
    } else if (out_res->count_2xx > 1) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RACE_CONDITION_MULTIPLE_SUCCESS");
    } else if (out_res->count_409_429 > 0) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RACE_PROTECTED_IDEMPOTENT");
    } else if (out_res->count_5xx > 0 && out_res->count_2xx == 0) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "BACKEND_5XX_CONCURRENCY_ERROR");
    } else if (out_res->count_2xx == 1) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "SINGLE_WINNER_SAFE");
    } else {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "CONCURRENT_REJECTIONS_SAFE");
    }
    return RICO_PROBE_OK;
}

/* ============================================================================
 * STATISTICAL TIME-BASED BLIND ANALYZER (BASELINES VS DELAYED PROBE SAMPLES)
 * ============================================================================ */

static void rico_sort_u64(uint64_t *arr, int n) {
    for (int i = 1; i < n; i++) {
        uint64_t key = arr[i];
        int j = i - 1;
        while (j >= 0 && arr[j] > key) {
            arr[j + 1] = arr[j];
            j--;
        }
        arr[j + 1] = key;
    }
}

int rico_probe_measure_time_anomaly(
    const char *target_host,
    int target_port,
    const char *baseline_req,
    size_t baseline_len,
    const char *probe_req,
    size_t probe_len,
    int samples,
    uint64_t threshold_ms,
    uint32_t timeout_sec,
    rico_probe_time_stats_t *out_stats)
{
    if (!baseline_req || baseline_len == 0 || !probe_req || probe_len == 0 || !out_stats) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    snprintf(out_stats->verdict, sizeof(out_stats->verdict), "TARGET_UNREACHABLE");
    if (samples < 2) samples = 2;
    if (samples > 5) samples = 5;
    if (threshold_ms < 500U) threshold_ms = 500U;
    if (timeout_sec == 0) timeout_sec = 8U;

    uint64_t base_rtts[5] = {0};
    uint64_t probe_rtts[5] = {0};
    rico_probe_http_response_t resp;

    for (int i = 0; i < samples; i++) {
        memset(&resp, 0, sizeof(resp));
        uint64_t t0 = rico_probe_now_ms();
        int rc = rico_probe_http_exchange_len(target_host, target_port, baseline_req, baseline_len, timeout_sec, &resp);
        uint64_t t1 = rico_probe_now_ms();
        if (rc != RICO_PROBE_OK || !resp.connection_success) {
            out_stats->connection_reset = resp.timeout_or_reset;
            if (!resp.connection_success) return RICO_PROBE_ERR_FAILED;
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "DEFENSE_CONNECTION_RESET");
            return RICO_PROBE_OK;
        }
        out_stats->baseline_status = resp.http_status;
        if (resp.http_status == 404) {
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "ENDPOINT_NOT_FOUND_404");
            return RICO_PROBE_OK;
        }
        if (resp.http_status == 429) {
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "RATE_LIMITED_429");
            return RICO_PROBE_OK;
        }
        base_rtts[i] = (t1 >= t0) ? (t1 - t0) : 0;
    }

    for (int i = 0; i < samples; i++) {
        memset(&resp, 0, sizeof(resp));
        uint64_t t0 = rico_probe_now_ms();
        int rc = rico_probe_http_exchange_len(target_host, target_port, probe_req, probe_len, timeout_sec, &resp);
        uint64_t t1 = rico_probe_now_ms();
        out_stats->probe_status = resp.http_status;
        if (rc != RICO_PROBE_OK || resp.timeout_or_reset || resp.http_status <= 0) {
            out_stats->connection_reset = true;
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "DEFENSE_CONNECTION_RESET");
            return RICO_PROBE_OK;
        }
        if (resp.http_status == 404) {
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "ENDPOINT_NOT_FOUND_404");
            return RICO_PROBE_OK;
        }
        if (resp.http_status == 429) {
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "RATE_LIMITED_429");
            return RICO_PROBE_OK;
        }
        if (resp.http_status == 422) {
            snprintf(out_stats->verdict, sizeof(out_stats->verdict), "INVALID_ID_FORMAT_REJECTED_422");
            return RICO_PROBE_OK;
        }
        probe_rtts[i] = (t1 >= t0) ? (t1 - t0) : 0;
    }

    rico_sort_u64(base_rtts, samples);
    rico_sort_u64(probe_rtts, samples);

    out_stats->samples_run = samples;
    out_stats->baseline_median_ms = base_rtts[samples / 2];
    out_stats->baseline_max_ms    = base_rtts[samples - 1];
    out_stats->probe_min_ms       = probe_rtts[0];
    out_stats->probe_median_ms    = probe_rtts[samples / 2];
    out_stats->delta_ms = (int64_t)out_stats->probe_median_ms - (int64_t)out_stats->baseline_median_ms;

    if (out_stats->probe_status == 400 || out_stats->probe_status == 403 || out_stats->probe_status == 405) {
        snprintf(out_stats->verdict, sizeof(out_stats->verdict), "WAF_OR_VALIDATION_BLOCKED");
    } else if (out_stats->delta_ms >= (int64_t)threshold_ms &&
               out_stats->probe_min_ms >= out_stats->baseline_max_ms + (threshold_ms / 2U)) {
        out_stats->statistically_significant = true;
        snprintf(out_stats->verdict, sizeof(out_stats->verdict), "BLIND_TIME_ANOMALY_CONFIRMED");
    } else {
        out_stats->statistically_significant = false;
        snprintf(out_stats->verdict, sizeof(out_stats->verdict), "NO_STATISTICAL_TIME_ANOMALY");
    }
    return RICO_PROBE_OK;
}

/* ============================================================================
 * LOCAL EPHEMERAL OAST/CALLBACK CATCHER (ZERO-RESIDUE LOOPBACK VERIFIER)
 * ============================================================================ */

int rico_probe_local_callback_audit(
    const char *params_json,
    const char *target_host,
    int target_port,
    const char *method,
    const char *default_path,
    uint32_t wait_ms,
    uint32_t timeout_sec,
    rico_probe_callback_result_t *out_res)
{
    if (!default_path || !out_res) return RICO_PROBE_ERR_INVALID;
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->verdict, sizeof(out_res->verdict), "TARGET_UNREACHABLE");
    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = 80;
    if (wait_ms == 0) wait_ms = 1200U;
    if (wait_ms > 5000U) wait_ms = 5000U;
    if (timeout_sec == 0) timeout_sec = 4U;

    ensure_winsock_initialized();

    char bind_host[64] = "127.0.0.1";
    char cb_host[128] = "127.0.0.1";
    char custom_cb_url[256] = {0};
    if (params_json && params_json[0] != '\0') {
        rico_probe_param_get_str(params_json, "callback_bind_host", bind_host, sizeof(bind_host), "127.0.0.1");
        rico_probe_param_get_str(params_json, "callback_host", cb_host, sizeof(cb_host), "127.0.0.1");
        rico_probe_param_get_str(params_json, "callback_url", custom_cb_url, sizeof(custom_cb_url), "");
        if (!rico_http_token_is_safe(bind_host) || !rico_http_token_is_safe(cb_host) ||
            (custom_cb_url[0] != '\0' && !rico_http_token_is_safe(custom_cb_url))) {
            return RICO_PROBE_ERR_INVALID;
        }
    }

    int listen_fd = (int)socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) return RICO_PROBE_ERR_FAILED;

    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = 0; /* OS assigns ephemeral free port */
    if (strcmp(bind_host, "0.0.0.0") == 0) {
        saddr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_host, &saddr.sin_addr) != 1) {
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (bind(listen_fd, (const struct sockaddr *)&saddr, (int)sizeof(saddr)) != 0 ||
        listen(listen_fd, 4) != 0) {
        close(listen_fd);
        return RICO_PROBE_ERR_FAILED;
    }

    struct sockaddr_in bound_addr;
    memset(&bound_addr, 0, sizeof(bound_addr));
#if defined(_WIN32)
    int blen = (int)sizeof(bound_addr);
#else
    socklen_t blen = (socklen_t)sizeof(bound_addr);
#endif
    if (getsockname(listen_fd, (struct sockaddr *)&bound_addr, &blen) != 0) {
        close(listen_fd);
        return RICO_PROBE_ERR_FAILED;
    }
    out_res->listen_port = (int)ntohs(bound_addr.sin_port);
    (void)rico_probe_set_nonblock(listen_fd);

    char nonce[32];
    snprintf(nonce, sizeof(nonce), "%llu", (unsigned long long)(rico_probe_now_ms() ^ 0x5A17U));
    if (custom_cb_url[0] != '\0') {
        snprintf(out_res->callback_url, sizeof(out_res->callback_url), "%s", custom_cb_url);
    } else {
        snprintf(out_res->callback_url, sizeof(out_res->callback_url),
                 "http://%s:%d/rico-cb-%s", cb_host, out_res->listen_port, nonce);
    }

    char resolved_path[512] = {0};
    if (rico_probe_resolve_http_path(params_json, default_path, resolved_path, sizeof(resolved_path)) != RICO_PROBE_OK) {
        close(listen_fd);
        return RICO_PROBE_ERR_INVALID;
    }

    char final_path[1024] = {0};
    if (!rico_subst_placeholder(resolved_path, "{{CALLBACK_URL}}", out_res->callback_url, final_path, sizeof(final_path))) {
        if (strchr(resolved_path, '?') != NULL) {
            snprintf(final_path, sizeof(final_path), "%s&url=%s", resolved_path, out_res->callback_url);
        } else {
            snprintf(final_path, sizeof(final_path), "%s?url=%s", resolved_path, out_res->callback_url);
        }
    }

    char req_buf[2048];
    const char *use_method = (method && method[0] != '\0') ? method : "GET";
    int n_req = snprintf(req_buf, sizeof(req_buf),
                         "%s %s HTTP/1.1\r\n"
                         "Host: %s:%d\r\n"
                         "User-Agent: Rric00-OAST-Verifier/1.0\r\n"
                         "Connection: close\r\n\r\n",
                         use_method, final_path, target_host, target_port);
    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        close(listen_fd);
        return RICO_PROBE_ERR_INVALID;
    }

    /* Ensure payload_value uses callback_url when caller binds via json_field/param_name */
    char enriched_params[4096] = {0};
    rico_probe_ctx_t local_ctx;
    const rico_probe_ctx_t *prev_ctx = s_active_probe_ctx;
    if (params_json && params_json[0] != '\0' && s_active_probe_ctx) {
        size_t plen = strlen(params_json);
        if (plen > 2 && params_json[plen - 1] == '}' && plen + strlen(out_res->callback_url) + 48 < sizeof(enriched_params)) {
            char esc_cb[512] = {0};
            rico_probe_json_escape(out_res->callback_url, strlen(out_res->callback_url), esc_cb, sizeof(esc_cb));
            snprintf(enriched_params, sizeof(enriched_params), "%.*s,\"payload_value\":\"%s\"}",
                     (int)(plen - 1), params_json, esc_cb);
            local_ctx = *s_active_probe_ctx;
            local_ctx.params_json = enriched_params;
            s_active_probe_ctx = &local_ctx;
        }
    }

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int ex_rc = rico_probe_http_exchange_len(target_host, target_port, req_buf, (size_t)n_req, timeout_sec, &resp);
    s_active_probe_ctx = prev_ctx;

    if (ex_rc != RICO_PROBE_OK || !resp.connection_success) {
        out_res->timeout_or_reset = resp.timeout_or_reset;
        close(listen_fd);
        if (!resp.connection_success) return RICO_PROBE_ERR_FAILED;
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
        return RICO_PROBE_OK;
    }

    out_res->trigger_sent = true;
    out_res->trigger_http_status = resp.http_status;

    /* Wait up to wait_ms for inbound SSRF HTTP request on ephemeral socket */
    int cfd = -1;
#if defined(_WIN32)
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET((SOCKET)listen_fd, &rfds);
    struct timeval tv = { (long)(wait_ms / 1000U), (long)((wait_ms % 1000U) * 1000U) };
    if (select(0, &rfds, NULL, NULL, &tv) > 0) {
        cfd = (int)accept((SOCKET)listen_fd, NULL, NULL);
    }
#else
    struct pollfd pfd = { listen_fd, POLLIN, 0 };
    if (poll(&pfd, 1, (int)wait_ms) > 0 && (pfd.revents & POLLIN)) {
        cfd = accept(listen_fd, NULL, NULL);
    }
#endif
    if (cfd >= 0) {
        out_res->callback_received = true;
        char cb_buf[2048];
        memset(cb_buf, 0, sizeof(cb_buf));
        ssize_t r = recv(cfd, cb_buf, (int)(sizeof(cb_buf) - 1), 0);
        if (r > 0) {
            cb_buf[(size_t)r] = '\0';
            const char *sp1 = strchr(cb_buf, ' ');
            const char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
            if (sp1 && (size_t)(sp1 - cb_buf) < sizeof(out_res->observed_method)) {
                size_t ml = (size_t)(sp1 - cb_buf);
                memcpy(out_res->observed_method, cb_buf, ml);
                out_res->observed_method[ml] = '\0';
            }
            if (sp1 && sp2 && (size_t)(sp2 - (sp1 + 1)) < sizeof(out_res->observed_path)) {
                size_t pl = (size_t)(sp2 - (sp1 + 1));
                memcpy(out_res->observed_path, sp1 + 1, pl);
                out_res->observed_path[pl] = '\0';
            }
            const char *ua = rico_mem_ci_find(cb_buf, (size_t)r, "user-agent:");
            if (ua) {
                ua += 11;
                while (*ua == ' ' || *ua == '\t') ua++;
                size_t ulen = 0;
                while (ua[ulen] && ua[ulen] != '\r' && ua[ulen] != '\n' && ulen + 1 < sizeof(out_res->observed_ua)) {
                    out_res->observed_ua[ulen] = ua[ulen];
                    ulen++;
                }
                out_res->observed_ua[ulen] = '\0';
            }
            if (strstr(cb_buf, nonce) != NULL) {
                out_res->nonce_matched = true;
            }
        }
        static const char k_ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        (void)send(cfd, k_ok, (int)(sizeof(k_ok) - 1), 0);
        close(cfd);
    }
    close(listen_fd);

    if (out_res->callback_received) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "BLIND_SSRF_CALLBACK_CONFIRMED");
    } else if (out_res->trigger_http_status == 404) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "ENDPOINT_NOT_FOUND_404");
    } else if (out_res->trigger_http_status == 429) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RATE_LIMITED_429");
    } else if (out_res->trigger_http_status == 422) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "INVALID_ID_FORMAT_REJECTED_422");
    } else if (out_res->trigger_http_status == 400 || out_res->trigger_http_status == 401 ||
               out_res->trigger_http_status == 403) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "SSRF_TARGET_REJECTED_BY_CONTROL");
    } else {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "NO_OUTBOUND_CALLBACK_OBSERVED");
    }
    return RICO_PROBE_OK;
}

/* ============================================================================
 * REAL RFC 6455 WEBSOCKET CLIENT (UPGRADE + MASKED FRAMES + ACCEPT VERIFY)
 * ============================================================================ */

int rico_probe_ws_exchange(
    const char *target_host,
    int target_port,
    const char *path,
    const char *origin,
    const char *send_text,
    uint32_t timeout_sec,
    rico_probe_ws_response_t *out_resp)
{
    if (!out_resp) return RICO_PROBE_ERR_INVALID;
    memset(out_resp, 0, sizeof(*out_resp));
    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = 80;
    if (target_port == 5432) return RICO_PROBE_ERR_INVALID;
    if (!path || path[0] == '\0') path = "/ws";
    if (!rico_http_token_is_safe(path)) return RICO_PROBE_ERR_INVALID;
    if (origin && origin[0] != '\0' && !rico_http_header_value_is_safe(origin, false)) {
        return RICO_PROBE_ERR_INVALID;
    }
    if (timeout_sec == 0) timeout_sec = 4U;

    ensure_winsock_initialized();

    static const char k_ws_key[] = "dGhlIHNhbXBsZSBub25jZQ==";
    static const char k_ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char accept_in[128];
    snprintf(accept_in, sizeof(accept_in), "%s%s", k_ws_key, k_ws_guid);
    uint8_t sha1_dig[20];
    rico_sha1((const uint8_t *)accept_in, strlen(accept_in), sha1_dig);
    char expected_accept[64];
    rico_base64_encode(sha1_dig, sizeof(sha1_dig), expected_accept, sizeof(expected_accept));

    char hs_req[2048];
    int n_hs;
    if (origin && origin[0] != '\0') {
        n_hs = snprintf(hs_req, sizeof(hs_req),
                        "GET %s HTTP/1.1\r\n"
                        "Host: %s:%d\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Origin: %s\r\n"
                        "Sec-WebSocket-Key: %s\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n",
                        path, target_host, target_port, origin, k_ws_key);
    } else {
        n_hs = snprintf(hs_req, sizeof(hs_req),
                        "GET %s HTTP/1.1\r\n"
                        "Host: %s:%d\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Key: %s\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n",
                        path, target_host, target_port, k_ws_key);
    }
    if (n_hs <= 0 || (size_t)n_hs >= sizeof(hs_req)) return RICO_PROBE_ERR_INVALID;

    char auth_hs[4096];
    const char *send_ptr = hs_req;
    size_t send_len = (size_t)n_hs;
    bool used_auth = false;
    if (rico_stage_authenticated_request(hs_req, (size_t)n_hs, auth_hs, sizeof(auth_hs),
                                         &send_ptr, &send_len, &used_auth) != RICO_PROBE_OK) {
        rico_secure_wipe_internal(auth_hs, sizeof(auth_hs));
        return RICO_PROBE_ERR_INVALID;
    }

    bool conn_ok = false;
    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec, &conn_ok,
                                       out_resp->error_msg, sizeof(out_resp->error_msg));
    if (sock < 0 || !conn_ok) {
        if (used_auth) rico_secure_wipe_internal(auth_hs, sizeof(auth_hs));
        return RICO_PROBE_ERR_FAILED;
    }

    bool is_tls = (target_port == 443 || target_port == 8443);
    if (s_active_probe_ctx && s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        is_tls = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", is_tls);
    }

#if !defined(_WIN32)
    rico_openssl_conn_t tls;
    memset(&tls, 0, sizeof(tls));
    if (is_tls) {
        if (rico_openssl_open(sock, target_host, NULL, 0, &tls, NULL, 0, NULL, 0, NULL, 0) != RICO_PROBE_OK) {
            if (used_auth) rico_secure_wipe_internal(auth_hs, sizeof(auth_hs));
            close(sock);
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "WSS TLS handshake failed");
            return RICO_PROBE_ERR_FAILED;
        }
        out_resp->tls_established = true;
    }
#else
    if (is_tls) {
        if (used_auth) rico_secure_wipe_internal(auth_hs, sizeof(auth_hs));
        close(sock);
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "WSS TLS unavailable in static/win32 build (fail-closed)");
        return RICO_PROBE_ERR_FAILED;
    }
#endif

    size_t sent = 0;
    while (sent < send_len) {
        int w;
#if !defined(_WIN32)
        w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, send_ptr + sent, (int)(send_len - sent))
                                 : (int)send(sock, send_ptr + sent, (int)(send_len - sent), 0);
#else
        w = (int)send(sock, send_ptr + sent, (int)(send_len - sent), 0);
#endif
        if (w <= 0) break;
        sent += (size_t)w;
    }
    if (used_auth) rico_secure_wipe_internal(auth_hs, sizeof(auth_hs));

    char hbuf[2048];
    size_t htot = 0;
    const char *bsep = NULL;
    while (htot < sizeof(hbuf) - 1) {
        int r;
#if !defined(_WIN32)
        r = (is_tls && tls.ssl) ? tls.fn_read(tls.ssl, hbuf + htot, (int)(sizeof(hbuf) - 1 - htot))
                                 : (int)recv(sock, hbuf + htot, (int)(sizeof(hbuf) - 1 - htot), 0);
#else
        r = (int)recv(sock, hbuf + htot, (int)(sizeof(hbuf) - 1 - htot), 0);
#endif
        if (r <= 0) break;
        htot += (size_t)r;
        hbuf[htot] = '\0';
        bsep = strstr(hbuf, "\r\n\r\n");
        if (bsep) break;
    }

    if (htot >= 12 && strncmp(hbuf, "HTTP/", 5) == 0) {
        const char *sp = strchr(hbuf, ' ');
        if (sp && (sp - hbuf) < 20) out_resp->http_status = atoi(sp + 1);
    }
    if (out_resp->http_status != 101 || !bsep) {
#if !defined(_WIN32)
        if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
        close(sock);
        return RICO_PROBE_OK;
    }

    out_resp->handshake_ok = true;
    size_t hdr_len = (size_t)(bsep - hbuf);
    if (rico_mem_ci_find(hbuf, hdr_len, expected_accept) != NULL) {
        out_resp->accept_verified = true;
    }

    /* Send masked RFC 6455 Text Frame (opcode 0x1, FIN 1, MASK 1) */
    const char *msg = (send_text && send_text[0] != '\0') ? send_text : "{\"type\":\"ping\"}";
    size_t mlen = strlen(msg);
    if (mlen > 120U) mlen = 120U;
    uint8_t frame[132];
    const uint8_t mask[4] = { 0x52U, 0x49U, 0x43U, 0x4FU };
    frame[0] = 0x81U;
    frame[1] = (uint8_t)(0x80U | (uint8_t)mlen);
    memcpy(frame + 2, mask, 4);
    for (size_t i = 0; i < mlen; i++) {
        frame[6 + i] = (uint8_t)msg[i] ^ mask[i & 3U];
    }
    size_t flen = 6U + mlen;
    size_t fsent = 0;
    while (fsent < flen) {
        int w;
#if !defined(_WIN32)
        w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, frame + fsent, (int)(flen - fsent))
                                 : (int)send(sock, (const char *)(frame + fsent), (int)(flen - fsent), 0);
#else
        w = (int)send(sock, (const char *)(frame + fsent), (int)(flen - fsent), 0);
#endif
        if (w <= 0) break;
        fsent += (size_t)w;
    }
    if (fsent == flen) out_resp->frame_sent = true;

    /* Any leftover bytes after HTTP 101 headers belong to the first WS frame */
    uint8_t ws_in[1024];
    size_t ws_tot = 0;
    size_t after_hdr = htot - (size_t)((bsep + 4) - hbuf);
    if (after_hdr > 0) {
        size_t cpy = (after_hdr < sizeof(ws_in)) ? after_hdr : sizeof(ws_in);
        memcpy(ws_in, bsep + 4, cpy);
        ws_tot = cpy;
    }
    if (ws_tot < 2U) {
        int r;
#if !defined(_WIN32)
        r = (is_tls && tls.ssl) ? tls.fn_read(tls.ssl, ws_in + ws_tot, (int)(sizeof(ws_in) - ws_tot))
                                 : (int)recv(sock, (char *)(ws_in + ws_tot), (int)(sizeof(ws_in) - ws_tot), 0);
#else
        r = (int)recv(sock, (char *)(ws_in + ws_tot), (int)(sizeof(ws_in) - ws_tot), 0);
#endif
        if (r > 0) ws_tot += (size_t)r;
    }

    if (ws_tot >= 2U) {
        out_resp->frame_received = true;
        out_resp->recv_opcode = ws_in[0] & 0x0fU;
        uint8_t b1 = ws_in[1];
        size_t pay_off = 2U;
        size_t pay_len = (size_t)(b1 & 0x7fU);
        if (pay_len == 126U && ws_tot >= 4U) {
            pay_len = ((size_t)ws_in[2] << 8) | (size_t)ws_in[3];
            pay_off = 4U;
        }
        bool masked = (b1 & 0x80U) != 0;
        if (masked) pay_off += 4U;
        if (pay_off <= ws_tot) {
            size_t avail = ws_tot - pay_off;
            size_t take = (pay_len < avail) ? pay_len : avail;
            if (take >= sizeof(out_resp->recv_payload)) take = sizeof(out_resp->recv_payload) - 1U;
            for (size_t i = 0; i < take; i++) {
                uint8_t c = ws_in[pay_off + i];
                if (masked) c ^= ws_in[pay_off - 4U + (i & 3U)];
                out_resp->recv_payload[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : '.';
            }
            out_resp->recv_payload[take] = '\0';
            out_resp->recv_payload_len = pay_len;
        }
    }

    /* Send masked RFC 6455 Close frame (0x88) */
    uint8_t close_f[8] = { 0x88U, 0x82U, 0x11U, 0x22U, 0x33U, 0x44U, 0x03U ^ 0x11U, 0xE8U ^ 0x22U };
#if !defined(_WIN32)
    if (is_tls && tls.ssl) {
        (void)tls.fn_write(tls.ssl, close_f, sizeof(close_f));
        rico_openssl_close(&tls);
    } else
#endif
    {
        (void)send(sock, (const char *)close_f, (int)sizeof(close_f), 0);
    }
    close(sock);
    return RICO_PROBE_OK;
}

/* ============================================================================
 * REAL HTTP/2 (h2 ALPN / h2c) + LENGTH-PREFIXED gRPC FRAMING ENGINE
 * ============================================================================ */

static size_t rico_hpack_lit(uint8_t *out, size_t cap, uint8_t name_idx, const char *val) {
    size_t vlen = val ? strlen(val) : 0;
    if (vlen > 120U) vlen = 120U;
    if (2U + vlen > cap) return 0;
    out[0] = (uint8_t)(name_idx & 0x0fU); /* Literal Header Field without Indexing */
    out[1] = (uint8_t)(vlen & 0x7fU);     /* H=0 uncompressed literal */
    if (vlen > 0) memcpy(out + 2U, val, vlen);
    return 2U + vlen;
}

static size_t rico_hpack_lit_named(uint8_t *out, size_t cap, const char *name, const char *val) {
    size_t nlen = name ? strlen(name) : 0;
    size_t vlen = val ? strlen(val) : 0;
    if (nlen > 120U || vlen > 120U || 3U + nlen + vlen > cap) return 0;
    out[0] = 0x00U;
    out[1] = (uint8_t)(nlen & 0x7fU);
    memcpy(out + 2U, name, nlen);
    out[2U + nlen] = (uint8_t)(vlen & 0x7fU);
    memcpy(out + 3U + nlen, val, vlen);
    return 3U + nlen + vlen;
}

static void rico_h2_write_hdr(uint8_t *hdr, uint32_t len, uint8_t type, uint8_t flags, uint32_t stream_id) {
    hdr[0] = (uint8_t)((len >> 16) & 0xffU);
    hdr[1] = (uint8_t)((len >> 8) & 0xffU);
    hdr[2] = (uint8_t)(len & 0xffU);
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (uint8_t)((stream_id >> 24) & 0x7fU);
    hdr[6] = (uint8_t)((stream_id >> 16) & 0xffU);
    hdr[7] = (uint8_t)((stream_id >> 8) & 0xffU);
    hdr[8] = (uint8_t)(stream_id & 0xffU);
}

static uint32_t rico_hpack_read_int(const uint8_t *buf, size_t len, size_t *pos, uint8_t prefix_bits) {
    if (*pos >= len) return 0;
    uint32_t mask = (1U << prefix_bits) - 1U;
    uint32_t v = buf[*pos] & mask;
    (*pos)++;
    if (v < mask) return v;
    uint32_t m = 0;
    while (*pos < len && m < 28U) {
        uint8_t b = buf[(*pos)++];
        v += (uint32_t)(b & 0x7fU) << m;
        if ((b & 0x80U) == 0) break;
        m += 7U;
    }
    return v;
}

static void rico_h2_parse_headers_block(const uint8_t *blk, size_t len, rico_probe_h2_response_t *out) {
    size_t pos = 0;
    while (pos < len) {
        uint8_t b = blk[pos];
        if (b & 0x80U) {
            uint32_t idx = rico_hpack_read_int(blk, len, &pos, 7);
            if (idx == 8U) out->http_status = 200;
            else if (idx == 9U) out->http_status = 204;
            else if (idx == 10U) out->http_status = 206;
            else if (idx == 11U) out->http_status = 304;
            else if (idx == 12U) out->http_status = 400;
            else if (idx == 13U) out->http_status = 404;
            else if (idx == 14U) out->http_status = 500;
        } else if ((b & 0xe0U) == 0x20U) {
            (void)rico_hpack_read_int(blk, len, &pos, 5);
        } else {
            uint8_t pbits = ((b & 0xc0U) == 0x40U) ? 6U : 4U;
            uint32_t nidx = rico_hpack_read_int(blk, len, &pos, pbits);
            char nbuf[64] = {0};
            if (nidx == 0U && pos < len) {
                bool nh = (blk[pos] & 0x80U) != 0;
                uint32_t nl = rico_hpack_read_int(blk, len, &pos, 7);
                if (!nh && pos + nl <= len && nl < sizeof(nbuf)) {
                    memcpy(nbuf, blk + pos, nl);
                    nbuf[nl] = '\0';
                }
                pos = (pos + nl <= len) ? (pos + nl) : len;
            }
            if (pos >= len) break;
            bool vh = (blk[pos] & 0x80U) != 0;
            uint32_t vl = rico_hpack_read_int(blk, len, &pos, 7);
            char vbuf[192] = {0};
            if (!vh && pos + vl <= len) {
                size_t cpy = (vl < sizeof(vbuf) - 1) ? vl : (sizeof(vbuf) - 1);
                memcpy(vbuf, blk + pos, cpy);
                vbuf[cpy] = '\0';
            }
            pos = (pos + vl <= len) ? (pos + vl) : len;

            if (nidx == 8U && vbuf[0] != '\0') {
                int s = atoi(vbuf);
                if (s > 0) out->http_status = s;
            } else if (strcmp(nbuf, "grpc-status") == 0 && vbuf[0] != '\0') {
                out->grpc_status = atoi(vbuf);
            } else if (strcmp(nbuf, "grpc-message") == 0 && vbuf[0] != '\0') {
                snprintf(out->grpc_message, sizeof(out->grpc_message), "%s", vbuf);
            }
        }
    }
}

int rico_probe_h2_grpc_exchange(
    const char *target_host,
    int target_port,
    const char *method,
    const char *path,
    const char *content_type,
    const uint8_t *grpc_msg,
    size_t grpc_msg_len,
    bool force_tls,
    uint32_t timeout_sec,
    rico_probe_h2_response_t *out_resp)
{
    if (!out_resp) return RICO_PROBE_ERR_INVALID;
    memset(out_resp, 0, sizeof(*out_resp));
    out_resp->grpc_status = -1;
    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = 80;
    if (target_port == 5432) return RICO_PROBE_ERR_INVALID;
    if (!method || method[0] == '\0') method = "POST";
    if (!path || path[0] == '\0') path = "/grpc.health.v1.Health/Check";
    if (!content_type || content_type[0] == '\0') content_type = "application/grpc";
    if (!rico_http_token_is_safe(path) || !rico_is_safe_http_method(method)) return RICO_PROBE_ERR_INVALID;
    if (grpc_msg_len > 1024U) return RICO_PROBE_ERR_INVALID;
    if (timeout_sec == 0) timeout_sec = 4U;

    ensure_winsock_initialized();

    bool is_tls = force_tls || (target_port == 443 || target_port == 8443);
    if (!force_tls && s_active_probe_ctx && s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        is_tls = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", is_tls);
    }

    bool conn_ok = false;
    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec, &conn_ok,
                                       out_resp->error_msg, sizeof(out_resp->error_msg));
    if (sock < 0 || !conn_ok) return RICO_PROBE_ERR_FAILED;
    out_resp->connected = true;

#if !defined(_WIN32)
    rico_openssl_conn_t tls;
    memset(&tls, 0, sizeof(tls));
    if (is_tls) {
        static const uint8_t k_alpn_h2[3] = { 2U, 'h', '2' };
        if (rico_openssl_open(sock, target_host, k_alpn_h2, sizeof(k_alpn_h2), &tls,
                              NULL, 0, NULL, 0,
                              out_resp->alpn_negotiated, sizeof(out_resp->alpn_negotiated)) != RICO_PROBE_OK) {
            close(sock);
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "TLS h2 ALPN handshake failed");
            return RICO_PROBE_ERR_FAILED;
        }
        out_resp->tls_established = true;
    } else {
        snprintf(out_resp->alpn_negotiated, sizeof(out_resp->alpn_negotiated), "h2c");
    }
#else
    if (is_tls) {
        close(sock);
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "TLS h2 ALPN unavailable in static/win32 build (fail-closed)");
        return RICO_PROBE_ERR_FAILED;
    }
    snprintf(out_resp->alpn_negotiated, sizeof(out_resp->alpn_negotiated), "h2c");
#endif

    /* Build HTTP/2 preface + SETTINGS + HEADERS(stream 1) + DATA(gRPC frame, stream 1) */
    static const char k_h2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    uint8_t wire[4096];
    size_t wpos = 0;
    memcpy(wire + wpos, k_h2_preface, sizeof(k_h2_preface) - 1U);
    wpos += sizeof(k_h2_preface) - 1U;

    /* Client empty SETTINGS frame (type=4, flags=0, stream=0) */
    rico_h2_write_hdr(wire + wpos, 0U, 0x04U, 0x00U, 0U);
    wpos += 9U;

    /* Encode HEADERS HPACK payload for Stream 1 */
    uint8_t hpack[1024];
    size_t hlen = 0;
    if (strcmp(method, "GET") == 0)       hpack[hlen++] = 0x82U; /* :method GET */
    else if (strcmp(method, "POST") == 0) hpack[hlen++] = 0x83U; /* :method POST */
    else hlen += rico_hpack_lit(hpack + hlen, sizeof(hpack) - hlen, 2U, method);

    hpack[hlen++] = is_tls ? 0x87U : 0x86U; /* :scheme https / http */
    hlen += rico_hpack_lit(hpack + hlen, sizeof(hpack) - hlen, 4U, path);

    char auth_val[192];
    snprintf(auth_val, sizeof(auth_val), "%s:%d", target_host, target_port);
    hlen += rico_hpack_lit(hpack + hlen, sizeof(hpack) - hlen, 1U, auth_val);
    hlen += rico_hpack_lit_named(hpack + hlen, sizeof(hpack) - hlen, "content-type", content_type);
    hlen += rico_hpack_lit_named(hpack + hlen, sizeof(hpack) - hlen, "te", "trailers");

    bool has_data = (grpc_msg != NULL) || (strstr(content_type, "grpc") != NULL);
    uint8_t hflags = has_data ? 0x04U : 0x05U; /* END_HEADERS (+ END_STREAM if no body) */
    rico_h2_write_hdr(wire + wpos, (uint32_t)hlen, 0x01U, hflags, 1U);
    wpos += 9U;
    memcpy(wire + wpos, hpack, hlen);
    wpos += hlen;

    if (has_data) {
        uint32_t frame_pay_len = (uint32_t)(5U + grpc_msg_len);
        rico_h2_write_hdr(wire + wpos, frame_pay_len, 0x00U, 0x01U, 1U); /* DATA + END_STREAM */
        wpos += 9U;
        wire[wpos++] = 0x00U; /* gRPC compressed flag = 0 */
        wire[wpos++] = (uint8_t)((grpc_msg_len >> 24) & 0xffU);
        wire[wpos++] = (uint8_t)((grpc_msg_len >> 16) & 0xffU);
        wire[wpos++] = (uint8_t)((grpc_msg_len >> 8) & 0xffU);
        wire[wpos++] = (uint8_t)(grpc_msg_len & 0xffU);
        if (grpc_msg && grpc_msg_len > 0) {
            memcpy(wire + wpos, grpc_msg, grpc_msg_len);
            wpos += grpc_msg_len;
        }
    }

    size_t sent = 0;
    while (sent < wpos) {
        int w;
#if !defined(_WIN32)
        w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, wire + sent, (int)(wpos - sent))
                                 : (int)send(sock, (const char *)(wire + sent), (int)(wpos - sent), RICO_SEND_FLAGS);
#else
        w = (int)send(sock, (const char *)(wire + sent), (int)(wpos - sent), RICO_SEND_FLAGS);
#endif
        if (w <= 0) break;
        sent += (size_t)w;
    }

    /* Read HTTP/2 server frames */
    uint8_t rbuf[4096];
    size_t rtot = 0;
    while (rtot < sizeof(rbuf)) {
        int r;
#if !defined(_WIN32)
        r = (is_tls && tls.ssl) ? tls.fn_read(tls.ssl, rbuf + rtot, (int)(sizeof(rbuf) - rtot))
                                 : (int)recv(sock, (char *)(rbuf + rtot), (int)(sizeof(rbuf) - rtot), 0);
#else
        r = (int)recv(sock, (char *)(rbuf + rtot), (int)(sizeof(rbuf) - rtot), 0);
#endif
        if (r <= 0) break;
        rtot += (size_t)r;
        /* Parse available complete HTTP/2 frames cleanly to check END_STREAM or GOAWAY */
        size_t fpos = 0;
        bool stream1_ended = false;
        while (fpos + 9U <= rtot) {
            uint32_t flen = ((uint32_t)rbuf[fpos] << 16) | ((uint32_t)rbuf[fpos + 1] << 8) | (uint32_t)rbuf[fpos + 2];
            uint8_t ftype = rbuf[fpos + 3];
            uint8_t fflags = rbuf[fpos + 4];
            uint32_t sid = (((uint32_t)rbuf[fpos + 5] & 0x7fU) << 24) | ((uint32_t)rbuf[fpos + 6] << 16) |
                           ((uint32_t)rbuf[fpos + 7] << 8) | (uint32_t)rbuf[fpos + 8];
            if (fpos + 9U + flen > rtot) break;
            if (ftype == 0x04U && (fflags & 0x01U) != 0) out_resp->h2_settings_acked = true;
            if (ftype == 0x04U && (fflags & 0x01U) == 0) {
                /* Send SETTINGS ACK once */
                uint8_t ack[9];
                rico_h2_write_hdr(ack, 0U, 0x04U, 0x01U, 0U);
#if !defined(_WIN32)
                if (is_tls && tls.ssl) (void)tls.fn_write(tls.ssl, ack, sizeof(ack));
                else
#endif
                (void)send(sock, (const char *)ack, (int)sizeof(ack), RICO_SEND_FLAGS);
            }
            if (ftype == 0x01U && sid == 1U) {
                out_resp->response_headers_ok = true;
                rico_h2_parse_headers_block(rbuf + fpos + 9U, flen, out_resp);
                if (fflags & 0x01U) stream1_ended = true;
            } else if (ftype == 0x00U && sid == 1U) {
                size_t cpy = (flen < sizeof(out_resp->data_preview)) ? flen : sizeof(out_resp->data_preview);
                if (cpy > 0 && out_resp->data_len == 0) {
                    memcpy(out_resp->data_preview, rbuf + fpos + 9U, cpy);
                }
                out_resp->data_len += flen;
                if (fflags & 0x01U) stream1_ended = true;
            } else if (ftype == 0x03U && sid == 1U) {
                stream1_ended = true;
            } else if (ftype == 0x07U) {
                out_resp->goaway_received = true;
                stream1_ended = true;
            }
            fpos += 9U + flen;
        }
        if (stream1_ended) break;
    }

    uint8_t goaway[17];
    rico_h2_write_hdr(goaway, 8U, 0x07U, 0x00U, 0U);
    memset(goaway + 9, 0, 8U);
#if !defined(_WIN32)
    if (is_tls && tls.ssl) {
        (void)tls.fn_write(tls.ssl, goaway, sizeof(goaway));
        rico_openssl_close(&tls);
    } else
#endif
    {
        (void)send(sock, (const char *)goaway, (int)sizeof(goaway), RICO_SEND_FLAGS);
    }
    close(sock);
    return RICO_PROBE_OK;
}

static bool rico_ci_eq_local(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++; b++;
    }
    return *a == *b;
}

static bool rico_ci_prefix_local(const char *s, const char *prefix, size_t plen) {
    if (!s || !prefix) return false;
    for (size_t i = 0; i < plen; i++) {
        if (s[i] == '\0' || tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return false;
    }
    return true;
}

static size_t rico_hpack_write_int(uint8_t *out, size_t cap, uint8_t prefix_mask, uint8_t prefix_bits, uint32_t val) {
    if (cap == 0) return 0;
    uint32_t max_prefix = (1U << prefix_bits) - 1U;
    if (val < max_prefix) {
        out[0] = (uint8_t)(prefix_mask | (uint8_t)val);
        return 1U;
    }
    out[0] = (uint8_t)(prefix_mask | (uint8_t)max_prefix);
    val -= max_prefix;
    size_t p = 1U;
    while (val >= 128U) {
        if (p >= cap) return 0;
        out[p++] = (uint8_t)((val & 0x7fU) | 0x80U);
        val >>= 7;
    }
    if (p >= cap) return 0;
    out[p++] = (uint8_t)val;
    return p;
}

static size_t rico_hpack_lit_ex(uint8_t *out, size_t cap, uint8_t name_idx, const char *val) {
    size_t vlen = val ? strlen(val) : 0;
    size_t p = rico_hpack_write_int(out, cap, 0x00U, 4U, name_idx);
    if (p == 0) return 0;
    size_t lp = rico_hpack_write_int(out + p, cap - p, 0x00U, 7U, (uint32_t)vlen);
    if (lp == 0 || p + lp + vlen > cap) return 0;
    p += lp;
    if (vlen > 0) memcpy(out + p, val, vlen);
    return p + vlen;
}

static size_t rico_hpack_lit_named_ex(uint8_t *out, size_t cap, const char *name, const char *val) {
    size_t nlen = name ? strlen(name) : 0;
    size_t vlen = val ? strlen(val) : 0;
    if (nlen == 0 || cap < 3U) return 0;
    size_t p = 0;
    out[p++] = 0x00U;
    size_t nlp = rico_hpack_write_int(out + p, cap - p, 0x00U, 7U, (uint32_t)nlen);
    if (nlp == 0 || p + nlp + nlen >= cap) return 0;
    p += nlp;
    for (size_t i = 0; i < nlen; i++) {
        out[p + i] = (uint8_t)tolower((unsigned char)name[i]);
    }
    p += nlen;
    size_t vlp = rico_hpack_write_int(out + p, cap - p, 0x00U, 7U, (uint32_t)vlen);
    if (vlp == 0 || p + vlp + vlen > cap) return 0;
    p += vlp;
    if (vlen > 0) memcpy(out + p, val, vlen);
    return p + vlen;
}

int rico_probe_http2_exchange(
    const char *target_host,
    int target_port,
    const char *method,
    const char *path,
    const char *extra_headers,
    const char *body,
    size_t body_len,
    bool force_tls,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    if (!out_resp) return RICO_PROBE_ERR_INVALID;
    memset(out_resp, 0, sizeof(*out_resp));
    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = force_tls ? 443 : 80;
    if (target_port == 5432) return RICO_PROBE_ERR_INVALID;
    if (!method || method[0] == '\0') method = "GET";
    if (!path || path[0] == '\0') path = "/";
    if (!rico_http_token_is_safe(path) || !rico_is_safe_http_method(method)) return RICO_PROBE_ERR_INVALID;
    if (timeout_sec == 0) timeout_sec = 4U;

    ensure_winsock_initialized();

    bool is_tls = force_tls || (target_port == 443 || target_port == 8443);
    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec,
                                       &out_resp->connection_success,
                                       out_resp->error_msg, sizeof(out_resp->error_msg));
    if (sock < 0 || !out_resp->connection_success) return RICO_PROBE_ERR_FAILED;

#if !defined(_WIN32)
    char alpn_selected[32] = {0};
    rico_openssl_conn_t tls;
    memset(&tls, 0, sizeof(tls));
    if (is_tls) {
        static const uint8_t k_alpn_h2_h1[12] = { 2U, 'h', '2', 8U, 'h', 't', 't', 'p', '/', '1', '.', '1' };
        if (rico_openssl_open(sock, target_host, k_alpn_h2_h1, sizeof(k_alpn_h2_h1), &tls,
                              out_resp->tls_version, sizeof(out_resp->tls_version),
                              out_resp->tls_cipher, sizeof(out_resp->tls_cipher),
                              alpn_selected, sizeof(alpn_selected)) != RICO_PROBE_OK) {
            close(sock);
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "TLS h2/http1.1 ALPN handshake failed");
            return RICO_PROBE_ERR_FAILED;
        }
        out_resp->tls_established = true;
        if (strcmp(alpn_selected, "h2") != 0) {
            char h1_req[8192];
            int hn = 0;
            if (body && body_len > 0) {
                hn = snprintf(h1_req, sizeof(h1_req),
                              "%s %s HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %zu\r\nConnection: close\r\n\r\n",
                              method, path, target_host, extra_headers ? extra_headers : "", body_len);
            } else {
                hn = snprintf(h1_req, sizeof(h1_req),
                              "%s %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n",
                              method, path, target_host, extra_headers ? extra_headers : "");
            }
            if (hn <= 0 || (size_t)hn + body_len >= sizeof(h1_req)) {
                rico_openssl_close(&tls);
                close(sock);
                return RICO_PROBE_ERR_INVALID;
            }
            if (body && body_len > 0) memcpy(h1_req + hn, body, body_len);
            size_t tot_req = (size_t)hn + body_len;
            size_t sent_h1 = 0;
            while (sent_h1 < tot_req) {
                int w = tls.fn_write(tls.ssl, h1_req + sent_h1, (int)(tot_req - sent_h1));
                if (w <= 0) break;
                sent_h1 += (size_t)w;
            }
            size_t rtot = 0;
            while (rtot < sizeof(out_resp->resp_buf) - 1U) {
                int r = tls.fn_read(tls.ssl, out_resp->resp_buf + rtot, (int)(sizeof(out_resp->resp_buf) - 1U - rtot));
                if (r <= 0) break;
                rtot += (size_t)r;
                out_resp->resp_buf[rtot] = '\0';
                if (rico_http_response_buf_complete(out_resp->resp_buf, rtot)) break;
            }
            out_resp->resp_len = rtot;
            rico_openssl_close(&tls);
            close(sock);
            if (rtot >= 12 && strncmp(out_resp->resp_buf, "HTTP/", 5) == 0) {
                const char *sp = strchr(out_resp->resp_buf, ' ');
                if (sp && (sp - out_resp->resp_buf) < 20) out_resp->http_status = atoi(sp + 1);
            }
            (void)rico_codec_normalize_http1(out_resp->resp_buf, &out_resp->resp_len, sizeof(out_resp->resp_buf), true, true);
            return (rtot > 0) ? RICO_PROBE_OK : RICO_PROBE_ERR_FAILED;
        }
    }
#else
    if (is_tls) {
        close(sock);
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "TLS h2 unavailable in static/win32 build");
        return RICO_PROBE_ERR_FAILED;
    }
#endif

    static const char k_h2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    uint8_t wire[12288];
    size_t wpos = 0;
    memcpy(wire + wpos, k_h2_preface, sizeof(k_h2_preface) - 1U);
    wpos += sizeof(k_h2_preface) - 1U;

    rico_h2_write_hdr(wire + wpos, 0U, 0x04U, 0x00U, 0U);
    wpos += 9U;

    uint8_t hpack[4096];
    size_t hlen = 0;
    if (strcmp(method, "GET") == 0) hpack[hlen++] = 0x82U;
    else if (strcmp(method, "POST") == 0) hpack[hlen++] = 0x83U;
    else hlen += rico_hpack_lit_ex(hpack + hlen, sizeof(hpack) - hlen, 2U, method);

    hpack[hlen++] = is_tls ? 0x87U : 0x86U;
    hlen += rico_hpack_lit_ex(hpack + hlen, sizeof(hpack) - hlen, 4U, path);

    char auth_val[280];
    if ((is_tls && target_port == 443) || (!is_tls && target_port == 80)) {
        snprintf(auth_val, sizeof(auth_val), "%s", target_host);
    } else {
        snprintf(auth_val, sizeof(auth_val), "%s:%d", target_host, target_port);
    }
    hlen += rico_hpack_lit_ex(hpack + hlen, sizeof(hpack) - hlen, 1U, auth_val);
    hlen += rico_hpack_lit_named_ex(hpack + hlen, sizeof(hpack) - hlen, "accept-encoding", "gzip, deflate");

    if (extra_headers && extra_headers[0] != '\0') {
        const char *line = extra_headers;
        while (*line) {
            const char *eol = strstr(line, "\r\n");
            size_t llen = eol ? (size_t)(eol - line) : strlen(line);
            if (llen > 0) {
                const char *col = memchr(line, ':', llen);
                if (col && col > line) {
                    size_t nlen = (size_t)(col - line);
                    const char *vp = col + 1;
                    size_t vlen = llen - nlen - 1U;
                    while (vlen > 0 && (*vp == ' ' || *vp == '\t')) { vp++; vlen--; }
                    if (nlen < 64U && vlen < 1024U) {
                        char hname[64], hval[1024];
                        memcpy(hname, line, nlen);
                        hname[nlen] = '\0';
                        memcpy(hval, vp, vlen);
                        hval[vlen] = '\0';
                        if (!rico_ci_eq_local(hname, "host") &&
                            !rico_ci_eq_local(hname, "connection") &&
                            !rico_ci_eq_local(hname, "transfer-encoding") &&
                            !rico_ci_eq_local(hname, "accept-encoding")) {
                            hlen += rico_hpack_lit_named_ex(hpack + hlen, sizeof(hpack) - hlen, hname, hval);
                        }
                    }
                }
            }
            if (!eol) break;
            line = eol + 2;
        }
    }

    bool has_body = (body != NULL && body_len > 0);
    uint8_t hflags = has_body ? 0x04U : 0x05U;
    if (wpos + 9U + hlen + (has_body ? 9U + body_len : 0U) >= sizeof(wire)) {
#if !defined(_WIN32)
        if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
        close(sock);
        return RICO_PROBE_ERR_INVALID;
    }
    rico_h2_write_hdr(wire + wpos, (uint32_t)hlen, 0x01U, hflags, 1U);
    wpos += 9U;
    memcpy(wire + wpos, hpack, hlen);
    wpos += hlen;

    if (has_body) {
        rico_h2_write_hdr(wire + wpos, (uint32_t)body_len, 0x00U, 0x01U, 1U);
        wpos += 9U;
        memcpy(wire + wpos, body, body_len);
        wpos += body_len;
    }

    size_t sent = 0;
    while (sent < wpos) {
        int w;
#if !defined(_WIN32)
        w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, wire + sent, (int)(wpos - sent))
                                 : (int)send(sock, (const char *)(wire + sent), (int)(wpos - sent), RICO_SEND_FLAGS);
#else
        w = (int)send(sock, (const char *)(wire + sent), (int)(wpos - sent), RICO_SEND_FLAGS);
#endif
        if (w <= 0) break;
        sent += (size_t)w;
    }

    uint8_t rbuf[16384];
    size_t rtot = 0;
    char dec_hdrs[2048];
    dec_hdrs[0] = '\0';
    size_t dec_hdrs_len = 0;
    char data_body[RICO_PROBE_MAX_DATA_LEN];
    size_t data_body_len = 0;
    int status_code = 0;
    bool stream1_ended = false;
    size_t parse_pos = 0;

    while (!stream1_ended && rtot < sizeof(rbuf)) {
        int r;
#if !defined(_WIN32)
        r = (is_tls && tls.ssl) ? tls.fn_read(tls.ssl, rbuf + rtot, (int)(sizeof(rbuf) - rtot))
                                 : (int)recv(sock, (char *)(rbuf + rtot), (int)(sizeof(rbuf) - rtot), 0);
#else
        r = (int)recv(sock, (char *)(rbuf + rtot), (int)(sizeof(rbuf) - rtot), 0);
#endif
        if (r <= 0) break;
        rtot += (size_t)r;

        while (parse_pos + 9U <= rtot) {
            uint32_t flen = ((uint32_t)rbuf[parse_pos] << 16) | ((uint32_t)rbuf[parse_pos + 1] << 8) | (uint32_t)rbuf[parse_pos + 2];
            uint8_t ftype = rbuf[parse_pos + 3];
            uint8_t fflags = rbuf[parse_pos + 4];
            uint32_t sid = (((uint32_t)rbuf[parse_pos + 5] & 0x7fU) << 24) | ((uint32_t)rbuf[parse_pos + 6] << 16) |
                           ((uint32_t)rbuf[parse_pos + 7] << 8) | (uint32_t)rbuf[parse_pos + 8];
            if (parse_pos + 9U + flen > rtot) break;
            const uint8_t *fpay = rbuf + parse_pos + 9U;

            if (ftype == 0x04U && (fflags & 0x01U) == 0) {
                uint8_t ack[9];
                rico_h2_write_hdr(ack, 0U, 0x04U, 0x01U, 0U);
#if !defined(_WIN32)
                if (is_tls && tls.ssl) (void)tls.fn_write(tls.ssl, ack, sizeof(ack));
                else
#endif
                (void)send(sock, (const char *)ack, (int)sizeof(ack), RICO_SEND_FLAGS);
            } else if (ftype == 0x06U && (fflags & 0x01U) == 0 && flen == 8U) {
                uint8_t pack[17];
                rico_h2_write_hdr(pack, 8U, 0x06U, 0x01U, 0U);
                memcpy(pack + 9U, fpay, 8U);
#if !defined(_WIN32)
                if (is_tls && tls.ssl) (void)tls.fn_write(tls.ssl, pack, sizeof(pack));
                else
#endif
                (void)send(sock, (const char *)pack, (int)sizeof(pack), RICO_SEND_FLAGS);
            } else if ((ftype == 0x01U || ftype == 0x09U) && sid == 1U) {
                size_t pad = 0;
                size_t h_off = 0;
                if (ftype == 0x01U && (fflags & 0x08U) && flen > 0) {
                    pad = fpay[0];
                    h_off = 1U;
                }
                if (ftype == 0x01U && (fflags & 0x20U)) h_off += 5U;
                if (h_off + pad <= flen) {
                    int st = 0;
                    char tmp_h[1536];
                    size_t tmp_hl = 0;
                    if (rico_hpack_decode_headers_to_http1(fpay + h_off, flen - h_off - pad, &st,
                                                           tmp_h, sizeof(tmp_h), &tmp_hl) == RICO_PROBE_OK) {
                        if (st > 0) status_code = st;
                        if (tmp_hl > 0 && dec_hdrs_len + tmp_hl < sizeof(dec_hdrs)) {
                            memcpy(dec_hdrs + dec_hdrs_len, tmp_h, tmp_hl);
                            dec_hdrs_len += tmp_hl;
                            dec_hdrs[dec_hdrs_len] = '\0';
                        }
                    }
                }
                if (fflags & 0x01U) stream1_ended = true;
            } else if (ftype == 0x00U && sid == 1U) {
                size_t pad = 0;
                size_t d_off = 0;
                if ((fflags & 0x08U) && flen > 0) {
                    pad = fpay[0];
                    d_off = 1U;
                }
                if (d_off + pad <= flen) {
                    size_t pay_sz = flen - d_off - pad;
                    size_t room = (data_body_len < sizeof(data_body) - 1U) ? (sizeof(data_body) - 1U - data_body_len) : 0U;
                    size_t cpy = (pay_sz < room) ? pay_sz : room;
                    if (cpy > 0) {
                        memcpy(data_body + data_body_len, fpay + d_off, cpy);
                        data_body_len += cpy;
                        data_body[data_body_len] = '\0';
                    }
                }
                if (fflags & 0x01U) stream1_ended = true;
            } else if (ftype == 0x03U && sid == 1U) {
                stream1_ended = true;
            } else if (ftype == 0x07U) {
                stream1_ended = true;
            }
            parse_pos += 9U + flen;
        }
    }

    uint8_t goaway[17];
    rico_h2_write_hdr(goaway, 8U, 0x07U, 0x00U, 0U);
    memset(goaway + 9, 0, 8U);
#if !defined(_WIN32)
    if (is_tls && tls.ssl) {
        (void)tls.fn_write(tls.ssl, goaway, sizeof(goaway));
        rico_openssl_close(&tls);
    } else
#endif
    {
        (void)send(sock, (const char *)goaway, (int)sizeof(goaway), RICO_SEND_FLAGS);
    }
    close(sock);

    if (status_code <= 0) {
        out_resp->timeout_or_reset = true;
        return RICO_PROBE_ERR_FAILED;
    }

    out_resp->http_status = status_code;
    int top_n = snprintf(out_resp->resp_buf, sizeof(out_resp->resp_buf),
                         "HTTP/2 %d OK\r\n%s\r\n", status_code, dec_hdrs);
    if (top_n <= 0 || (size_t)top_n >= sizeof(out_resp->resp_buf)) {
        return RICO_PROBE_ERR_INVALID;
    }
    size_t room = sizeof(out_resp->resp_buf) - 1U - (size_t)top_n;
    size_t cpy = (data_body_len < room) ? data_body_len : room;
    if (cpy > 0) {
        memcpy(out_resp->resp_buf + top_n, data_body, cpy);
    }
    out_resp->resp_len = (size_t)top_n + cpy;
    out_resp->resp_buf[out_resp->resp_len] = '\0';
    (void)rico_codec_normalize_http1(out_resp->resp_buf, &out_resp->resp_len, sizeof(out_resp->resp_buf), false, true);
    return RICO_PROBE_OK;
}

static bool rico_parse_raw_http1_req(
    const char *http_req,
    size_t req_len,
    char *method_out, size_t method_cap,
    char *path_out, size_t path_cap,
    char *hdrs_out, size_t hdrs_cap,
    const char **body_ptr_out,
    size_t *body_len_out)
{
    if (!http_req || req_len == 0) return false;
    const char *sep = NULL;
    for (size_t i = 0; i + 3 < req_len; i++) {
        if (http_req[i] == '\r' && http_req[i + 1] == '\n' && http_req[i + 2] == '\r' && http_req[i + 3] == '\n') {
            sep = http_req + i;
            break;
        }
    }
    const char *eol1 = memchr(http_req, '\n', req_len);
    if (!eol1) return false;
    size_t l1_len = (size_t)(eol1 - http_req);
    if (l1_len > 0 && http_req[l1_len - 1] == '\r') l1_len--;

    const char *sp1 = memchr(http_req, ' ', l1_len);
    if (!sp1) return false;
    size_t mlen = (size_t)(sp1 - http_req);
    if (mlen == 0 || mlen >= method_cap) return false;
    memcpy(method_out, http_req, mlen);
    method_out[mlen] = '\0';

    const char *pstart = sp1 + 1;
    size_t rem1 = l1_len - mlen - 1U;
    const char *sp2 = memchr(pstart, ' ', rem1);
    size_t plen = sp2 ? (size_t)(sp2 - pstart) : rem1;
    if (plen == 0 || plen >= path_cap) return false;
    memcpy(path_out, pstart, plen);
    path_out[plen] = '\0';

    const char *hstart = eol1 + 1;
    size_t hlen = sep ? (size_t)(sep + 2 - hstart) : (req_len - (size_t)(hstart - http_req));
    if (hlen >= hdrs_cap) hlen = hdrs_cap - 1U;
    if (hlen > 0) memcpy(hdrs_out, hstart, hlen);
    hdrs_out[hlen] = '\0';

    if (sep && (size_t)(sep + 4 - http_req) <= req_len) {
        *body_ptr_out = sep + 4;
        *body_len_out = req_len - (size_t)(sep + 4 - http_req);
    } else {
        *body_ptr_out = NULL;
        *body_len_out = 0;
    }
    return true;
}

static bool rico_extract_location_header(const char *resp_buf, char *loc_out, size_t loc_cap) {
    if (!resp_buf || !loc_out || loc_cap == 0) return false;
    loc_out[0] = '\0';
    const char *sep = strstr(resp_buf, "\r\n\r\n");
    size_t hdr_len = sep ? (size_t)(sep - resp_buf) : strlen(resp_buf);
    const char *line = resp_buf;
    while (line < resp_buf + hdr_len) {
        const char *eol = strstr(line, "\r\n");
        if (!eol || eol > resp_buf + hdr_len) eol = resp_buf + hdr_len;
        size_t llen = (size_t)(eol - line);
        if (llen > 9U && rico_ci_prefix_local(line, "Location:", 9U)) {
            const char *v = line + 9U;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            size_t vlen = (size_t)(eol - v);
            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
            if (vlen > 0 && vlen < loc_cap) {
                memcpy(loc_out, v, vlen);
                loc_out[vlen] = '\0';
                return true;
            }
        }
        line = eol + 2;
    }
    return false;
}

static void rico_strip_sensitive_headers_for_cross_host(char *hdrs, size_t cap) {
    char clean[4096];
    size_t out_n = 0;
    const char *line = hdrs;
    while (*line) {
        const char *eol = strstr(line, "\r\n");
        size_t llen = eol ? (size_t)(eol - line) : strlen(line);
        if (llen > 0) {
            bool drop = (rico_ci_prefix_local(line, "authorization:", 14) ||
                         rico_ci_prefix_local(line, "cookie:", 7) ||
                         rico_ci_prefix_local(line, "host:", 5) ||
                         rico_ci_prefix_local(line, "content-length:", 15));
            if (!drop && out_n + llen + 2U < sizeof(clean)) {
                memcpy(clean + out_n, line, llen);
                out_n += llen;
                clean[out_n++] = '\r';
                clean[out_n++] = '\n';
            }
        }
        if (!eol) break;
        line = eol + 2;
    }
    clean[out_n] = '\0';
    snprintf(hdrs, cap, "%s", clean);
}

int rico_probe_http_exchange_opts(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    const rico_http_exchange_opts_t *opts,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    if (!out_resp || !http_req || req_len == 0) return RICO_PROBE_ERR_INVALID;
    rico_http_exchange_opts_t cfg;
    if (opts) {
        cfg = *opts;
    } else {
        memset(&cfg, 0, sizeof(cfg));
        cfg.decode_chunked = true;
        cfg.decode_gzip = true;
    }
    if (cfg.max_redirects == 0) cfg.max_redirects = 5U;
    if (cfg.max_redirects > 10U) cfg.max_redirects = 10U;

    char cur_host[256];
    snprintf(cur_host, sizeof(cur_host), "%s", (target_host && target_host[0]) ? target_host : "127.0.0.1");
    int cur_port = target_port > 0 ? target_port : (cfg.force_tls ? 443 : 80);
    bool cur_tls = cfg.force_tls || (cur_port == 443 || cur_port == 8443);

    char method[32] = {0};
    char path[1024] = {0};
    char hdrs[4096] = {0};
    const char *body_ptr = NULL;
    size_t body_len = 0;
    if (!rico_parse_raw_http1_req(http_req, req_len, method, sizeof(method), path, sizeof(path), hdrs, sizeof(hdrs), &body_ptr, &body_len)) {
        return RICO_PROBE_ERR_INVALID;
    }

    char body_copy[8192];
    if (body_ptr && body_len > 0) {
        if (body_len >= sizeof(body_copy)) return RICO_PROBE_ERR_INVALID;
        memcpy(body_copy, body_ptr, body_len);
        body_copy[body_len] = '\0';
    } else {
        body_copy[0] = '\0';
        body_len = 0;
    }

    int prev_in = s_in_opts_exchange;
    s_in_opts_exchange = 1;

    int rc = RICO_PROBE_ERR_FAILED;
    for (uint8_t hop = 0; hop <= cfg.max_redirects; hop++) {
        if (cfg.enable_http2 || cfg.force_h2c) {
            rc = rico_probe_http2_exchange(cur_host, cur_port, method, path, hdrs,
                                           body_len > 0 ? body_copy : NULL, body_len,
                                           cur_tls && !cfg.force_h2c, timeout_sec, out_resp);
        } else {
            char hop_req[12288];
            char extra_only[4096];
            size_t eo = 0;
            const char *hl = hdrs;
            while (*hl) {
                const char *eol = strstr(hl, "\r\n");
                size_t llen = eol ? (size_t)(eol - hl) : strlen(hl);
                if (llen > 0 &&
                    !rico_ci_prefix_local(hl, "host:", 5) &&
                    !rico_ci_prefix_local(hl, "connection:", 11) &&
                    !rico_ci_prefix_local(hl, "content-length:", 15)) {
                    if (eo + llen + 2U < sizeof(extra_only)) {
                        memcpy(extra_only + eo, hl, llen);
                        eo += llen;
                        extra_only[eo++] = '\r';
                        extra_only[eo++] = '\n';
                    }
                }
                if (!eol) break;
                hl = eol + 2;
            }
            extra_only[eo] = '\0';

            char host_line[300];
            if ((cur_tls && cur_port == 443) || (!cur_tls && cur_port == 80)) {
                snprintf(host_line, sizeof(host_line), "%s", cur_host);
            } else {
                snprintf(host_line, sizeof(host_line), "%s:%d", cur_host, cur_port);
            }
            int hn = 0;
            if (body_len > 0) {
                hn = snprintf(hop_req, sizeof(hop_req),
                              "%s %s HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %zu\r\nConnection: close\r\n\r\n",
                              method, path, host_line, extra_only, body_len);
            } else {
                hn = snprintf(hop_req, sizeof(hop_req),
                              "%s %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n",
                              method, path, host_line, extra_only);
            }
            if (hn <= 0 || (size_t)hn + body_len >= sizeof(hop_req)) {
                rc = RICO_PROBE_ERR_INVALID;
                break;
            }
            if (body_len > 0) memcpy(hop_req + hn, body_copy, body_len);
            size_t tot_hop = (size_t)hn + body_len;

            int prev_tls = s_force_tls_exchange;
            int prev_bind = s_suppress_http_binding;
            int prev_auth = s_suppress_auto_auth;
            if (cur_tls) s_force_tls_exchange = 1;
            if (cfg.suppress_auto_bind_and_auth) {
                s_suppress_http_binding = 1;
                s_suppress_auto_auth = 1;
            }
            rc = rico_probe_http_exchange_len(cur_host, cur_port, hop_req, tot_hop, timeout_sec, out_resp);
            s_force_tls_exchange = prev_tls;
            s_suppress_http_binding = prev_bind;
            s_suppress_auto_auth = prev_auth;
        }

        if (rc != RICO_PROBE_OK || !cfg.follow_redirects || hop == cfg.max_redirects) {
            break;
        }
        int st = out_resp->http_status;
        if (st != 301 && st != 302 && st != 303 && st != 307 && st != 308) {
            break;
        }
        char loc[1024];
        if (!rico_extract_location_header(out_resp->resp_buf, loc, sizeof(loc)) || !rico_http_token_is_safe(loc)) {
            break;
        }
        if (st == 301 || st == 302 || st == 303) {
            if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
                snprintf(method, sizeof(method), "GET");
                body_copy[0] = '\0';
                body_len = 0;
            }
        }
        if (strncmp(loc, "http://", 7) == 0 || strncmp(loc, "https://", 8) == 0) {
            bool new_tls = (strncmp(loc, "https://", 8) == 0);
            const char *hp = loc + (new_tls ? 8 : 7);
            const char *slash = strchr(hp, '/');
            size_t hplen = slash ? (size_t)(slash - hp) : strlen(hp);
            if (hplen == 0 || hplen >= 256U) break;
            char hostport[256];
            memcpy(hostport, hp, hplen);
            hostport[hplen] = '\0';
            char new_host[256] = {0};
            int new_port = new_tls ? 443 : 80;
            char *col = strrchr(hostport, ':');
            if (col && strchr(hostport, ']') == NULL) {
                *col = '\0';
                new_port = atoi(col + 1);
                if (new_port <= 0 || new_port > 65535 || new_port == 5432) break;
            }
            snprintf(new_host, sizeof(new_host), "%s", hostport);
            bool cross_host = (!rico_ci_eq_local(new_host, cur_host) || new_port != cur_port || new_tls != cur_tls);
            if (cross_host) {
                if (!cfg.allow_cross_host_redirect) break;
                rico_strip_sensitive_headers_for_cross_host(hdrs, sizeof(hdrs));
            }
            snprintf(cur_host, sizeof(cur_host), "%s", new_host);
            cur_port = new_port;
            cur_tls = new_tls;
            snprintf(path, sizeof(path), "%s", slash ? slash : "/");
        } else if (loc[0] == '/') {
            snprintf(path, sizeof(path), "%s", loc);
        } else {
            size_t llen = strlen(loc);
            if (llen > sizeof(path) - 2U) llen = sizeof(path) - 2U;
            path[0] = '/';
            memcpy(path + 1, loc, llen);
            path[1U + llen] = '\0';
        }
    }

    s_in_opts_exchange = prev_in;
    return rc;
}

int rico_probe_h2_security_audit(
    const char *target_host,
    int target_port,
    const char *path,
    bool force_tls,
    bool send_crlf_header,
    bool send_continuation_flood,
    uint32_t timeout_sec,
    rico_probe_h2_response_t *out_resp)
{
    if (!out_resp) return RICO_PROBE_ERR_INVALID;
    memset(out_resp, 0, sizeof(*out_resp));
    out_resp->grpc_status = -1;
    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = 80;
    if (target_port == 5432) return RICO_PROBE_ERR_INVALID;
    if (!path || path[0] == '\0') path = "/";
    if (!rico_http_token_is_safe(path)) return RICO_PROBE_ERR_INVALID;
    if (timeout_sec == 0) timeout_sec = 4U;

    ensure_winsock_initialized();

    bool is_tls = force_tls || (target_port == 443 || target_port == 8443);
    if (!force_tls && s_active_probe_ctx && s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        is_tls = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", is_tls);
    }

    bool conn_ok = false;
    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec, &conn_ok,
                                       out_resp->error_msg, sizeof(out_resp->error_msg));
    if (sock < 0 || !conn_ok) return RICO_PROBE_ERR_FAILED;
    out_resp->connected = true;

#if !defined(_WIN32)
    rico_openssl_conn_t tls;
    memset(&tls, 0, sizeof(tls));
    if (is_tls) {
        static const uint8_t k_alpn_h2[3] = { 2U, 'h', '2' };
        if (rico_openssl_open(sock, target_host, k_alpn_h2, sizeof(k_alpn_h2), &tls,
                              NULL, 0, NULL, 0,
                              out_resp->alpn_negotiated, sizeof(out_resp->alpn_negotiated)) != RICO_PROBE_OK) {
            close(sock);
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "TLS h2 ALPN handshake failed");
            return RICO_PROBE_ERR_FAILED;
        }
        out_resp->tls_established = true;
    } else {
        snprintf(out_resp->alpn_negotiated, sizeof(out_resp->alpn_negotiated), "h2c");
    }
#else
    if (is_tls) {
        close(sock);
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "TLS h2 ALPN unavailable in static/win32 build (fail-closed)");
        return RICO_PROBE_ERR_FAILED;
    }
    snprintf(out_resp->alpn_negotiated, sizeof(out_resp->alpn_negotiated), "h2c");
#endif

    static const char k_h2_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    uint8_t wire[8192];
    size_t wpos = 0;
    memcpy(wire + wpos, k_h2_preface, sizeof(k_h2_preface) - 1U);
    wpos += sizeof(k_h2_preface) - 1U;

    /* Empty client SETTINGS frame */
    rico_h2_write_hdr(wire + wpos, 0U, 0x04U, 0x00U, 0U);
    wpos += 9U;

    uint8_t hpack[1024];
    size_t hlen = 0;
    hpack[hlen++] = 0x82U; /* :method GET */
    hpack[hlen++] = is_tls ? 0x87U : 0x86U; /* :scheme https / http */
    hlen += rico_hpack_lit(hpack + hlen, sizeof(hpack) - hlen, 4U, path);

    char auth_val[192];
    snprintf(auth_val, sizeof(auth_val), "%s:%d", target_host, target_port);
    hlen += rico_hpack_lit(hpack + hlen, sizeof(hpack) - hlen, 1U, auth_val);

    if (send_crlf_header) {
        /* Raw HPACK literal header carrying illegal CR/LF smuggling sequence (RFC 9113 Section 8.2.1 violation) */
        hlen += rico_hpack_lit_named(hpack + hlen, sizeof(hpack) - hlen,
                                     "x-rico-smuggle", "ok\r\nX-Injected-Admin: true");
    }

    uint8_t hflags = send_continuation_flood ? 0x01U /* END_STREAM, NO END_HEADERS */ : 0x05U /* END_STREAM | END_HEADERS */;
    rico_h2_write_hdr(wire + wpos, (uint32_t)hlen, 0x01U, hflags, 1U);
    wpos += 9U;
    memcpy(wire + wpos, hpack, hlen);
    wpos += hlen;

    if (send_continuation_flood) {
        /* Emit 16 CONTINUATION frames (type 0x09) on stream 1 carrying repeated headers, final frame sets END_HEADERS (0x04) */
        uint8_t cblk[128];
        size_t clen = rico_hpack_lit_named(cblk, sizeof(cblk), "x-rico-pad", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        for (int cf = 0; cf < 16 && (wpos + 9U + clen) < sizeof(wire) - 32U; cf++) {
            uint8_t cflags = (cf == 15) ? 0x04U : 0x00U;
            rico_h2_write_hdr(wire + wpos, (uint32_t)clen, 0x09U, cflags, 1U);
            wpos += 9U;
            memcpy(wire + wpos, cblk, clen);
            wpos += clen;
        }
    }

    size_t sent = 0;
    while (sent < wpos) {
        int w;
#if !defined(_WIN32)
        w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, wire + sent, (int)(wpos - sent))
                                 : (int)send(sock, (const char *)(wire + sent), (int)(wpos - sent), RICO_SEND_FLAGS);
#else
        w = (int)send(sock, (const char *)(wire + sent), (int)(wpos - sent), RICO_SEND_FLAGS);
#endif
        if (w <= 0) break;
        sent += (size_t)w;
    }

    uint8_t rbuf[4096];
    size_t rtot = 0;
    while (rtot < sizeof(rbuf)) {
        int r;
#if !defined(_WIN32)
        r = (is_tls && tls.ssl) ? tls.fn_read(tls.ssl, rbuf + rtot, (int)(sizeof(rbuf) - rtot))
                                 : (int)recv(sock, (char *)(rbuf + rtot), (int)(sizeof(rbuf) - rtot), 0);
#else
        r = (int)recv(sock, (char *)(rbuf + rtot), (int)(sizeof(rbuf) - rtot), 0);
#endif
        if (r <= 0) break;
        rtot += (size_t)r;
        size_t fpos = 0;
        bool stream1_ended = false;
        while (fpos + 9U <= rtot) {
            uint32_t flen = ((uint32_t)rbuf[fpos] << 16) | ((uint32_t)rbuf[fpos + 1] << 8) | (uint32_t)rbuf[fpos + 2];
            uint8_t ftype = rbuf[fpos + 3];
            uint8_t fflags = rbuf[fpos + 4];
            uint32_t sid = (((uint32_t)rbuf[fpos + 5] & 0x7fU) << 24) | ((uint32_t)rbuf[fpos + 6] << 16) |
                           ((uint32_t)rbuf[fpos + 7] << 8) | (uint32_t)rbuf[fpos + 8];
            if (fpos + 9U + flen > rtot) break;
            if (ftype == 0x04U && (fflags & 0x01U) != 0) out_resp->h2_settings_acked = true;
            if (ftype == 0x01U && sid == 1U) {
                out_resp->response_headers_ok = true;
                rico_h2_parse_headers_block(rbuf + fpos + 9U, flen, out_resp);
                if (fflags & 0x01U) stream1_ended = true;
            } else if (ftype == 0x03U && sid == 1U) {
                out_resp->goaway_received = true;
                stream1_ended = true;
            } else if (ftype == 0x07U) {
                out_resp->goaway_received = true;
                stream1_ended = true;
            }
            fpos += 9U + flen;
        }
        if (stream1_ended) break;
    }

#if !defined(_WIN32)
    if (is_tls && tls.ssl) {
        rico_openssl_close(&tls);
    }
#endif
    close(sock);
    return RICO_PROBE_OK;
}

/* ============================================================================
 * 3-PHASE DIFFERENTIAL HTTP BOOLEAN/RESPONSE ORACLE ENGINE (A/B/C COMPARISON)
 * ============================================================================ */

static void rico_extract_http_body_metrics(
    const rico_probe_http_response_t *resp,
    size_t *body_len_out,
    uint64_t *body_hash_out,
    bool *is_echo_out)
{
    const char *bsep = strstr(resp->resp_buf, "\r\n\r\n");
    const char *body = bsep ? (bsep + 4) : "";
    size_t blen = (bsep && resp->resp_len >= (size_t)(body - resp->resp_buf))
                      ? (resp->resp_len - (size_t)(body - resp->resp_buf))
                      : 0;
    if (body_len_out) *body_len_out = blen;
    if (body_hash_out) *body_hash_out = rico_fnv1a64(body, blen);
    if (is_echo_out) {
        *is_echo_out = (body[0] != '\0' &&
                        strstr(body, "Hostname:") != NULL &&
                        strstr(body, "RemoteAddr:") != NULL &&
                        (strstr(body, "HTTP/1.") != NULL || strstr(body, "Host:") != NULL));
    }
}

int rico_probe_differential_http_audit(
    const char *target_host,
    int target_port,
    const char *base_req,
    size_t base_len,
    const char *true_req,
    size_t true_len,
    const char *false_req,
    size_t false_len,
    uint32_t timeout_sec,
    rico_probe_diff_result_t *out_res)
{
    if (!base_req || base_len == 0 || !true_req || true_len == 0 ||
        !false_req || false_len == 0 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->verdict, sizeof(out_res->verdict), "TARGET_UNREACHABLE");
    if (timeout_sec == 0) timeout_sec = 4U;

    rico_probe_http_response_t resp;
    bool is_echo = false;

    /* Phase 1: Baseline Request */
    memset(&resp, 0, sizeof(resp));
    int rc_base = rico_probe_http_exchange_len(target_host, target_port, base_req, base_len, timeout_sec, &resp);
    if (rc_base != RICO_PROBE_OK || !resp.connection_success) {
        if (!resp.connection_success) return RICO_PROBE_ERR_FAILED;
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
        return RICO_PROBE_OK;
    }
    out_res->base_status = resp.http_status;
    rico_extract_http_body_metrics(&resp, &out_res->base_body_len, &out_res->base_hash, &is_echo);
    rico_secure_wipe_internal(&resp, sizeof(resp));

    if (out_res->base_status <= 0) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
        return RICO_PROBE_OK;
    }
    if (out_res->base_status == 404) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "ENDPOINT_NOT_FOUND_404");
        return RICO_PROBE_OK;
    }
    if (out_res->base_status == 429) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RATE_LIMITED_429");
        return RICO_PROBE_OK;
    }
    if (out_res->base_status == 422) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "INVALID_ID_FORMAT_REJECTED_422");
        return RICO_PROBE_OK;
    }

    /* Phase 2: Logical TRUE Mutation Request */
    memset(&resp, 0, sizeof(resp));
    int rc_true = rico_probe_http_exchange_len(target_host, target_port, true_req, true_len, timeout_sec, &resp);
    if (rc_true != RICO_PROBE_OK || resp.timeout_or_reset || resp.http_status <= 0) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
        return RICO_PROBE_OK;
    }
    out_res->true_status = resp.http_status;
    bool true_echo = false;
    rico_extract_http_body_metrics(&resp, &out_res->true_body_len, &out_res->true_hash, &true_echo);
    rico_secure_wipe_internal(&resp, sizeof(resp));

    if (out_res->true_status == 404) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "ENDPOINT_NOT_FOUND_404");
        return RICO_PROBE_OK;
    }
    if (out_res->true_status == 429) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RATE_LIMITED_429");
        return RICO_PROBE_OK;
    }
    if (out_res->true_status == 422) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "INVALID_ID_FORMAT_REJECTED_422");
        return RICO_PROBE_OK;
    }
    if (out_res->true_status == 400 || out_res->true_status == 401 ||
        out_res->true_status == 403 || out_res->true_status == 405 || out_res->true_status == 406) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "WAF_OR_VALIDATION_BLOCKED");
        return RICO_PROBE_OK;
    }

    /* Phase 3: Logical FALSE / Contradiction Request */
    memset(&resp, 0, sizeof(resp));
    int rc_false = rico_probe_http_exchange_len(target_host, target_port, false_req, false_len, timeout_sec, &resp);
    if (rc_false != RICO_PROBE_OK || resp.timeout_or_reset || resp.http_status <= 0) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
        return RICO_PROBE_OK;
    }
    out_res->false_status = resp.http_status;
    rico_extract_http_body_metrics(&resp, &out_res->false_body_len, &out_res->false_hash, NULL);
    rico_secure_wipe_internal(&resp, sizeof(resp));

    if (out_res->false_status == 429) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RATE_LIMITED_429");
        return RICO_PROBE_OK;
    }
    if (is_echo || true_echo) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DIAGNOSTIC_ECHO_BACKEND_NO_ORACLE");
        return RICO_PROBE_OK;
    }

    size_t diff_bt = (out_res->true_body_len >= out_res->base_body_len)
                         ? (out_res->true_body_len - out_res->base_body_len)
                         : (out_res->base_body_len - out_res->true_body_len);
    size_t diff_tf = (out_res->true_body_len >= out_res->false_body_len)
                         ? (out_res->true_body_len - out_res->false_body_len)
                         : (out_res->false_body_len - out_res->true_body_len);

    out_res->true_matches_base = (out_res->true_status == out_res->base_status) &&
                                 (out_res->true_hash == out_res->base_hash ||
                                  (out_res->base_body_len > 0 && diff_bt <= 8U));
    out_res->false_diverges = (out_res->false_status != out_res->true_status) ||
                              (out_res->false_hash != out_res->true_hash && diff_tf > 8U);

    if (out_res->base_status >= 200 && out_res->base_status < 300 &&
        out_res->true_matches_base && out_res->false_diverges) {
        out_res->differential_confirmed = true;
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DIFFERENTIAL_BOOLEAN_ORACLE_CONFIRMED");
    } else if (out_res->true_status >= 500 || out_res->false_status >= 500) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "BACKEND_5XX_DIFFERENTIAL_ERROR");
    } else {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "NO_DIFFERENTIAL_BEHAVIOR_SAFE");
    }
    return RICO_PROBE_OK;
}

/* ============================================================================
 * LIVE JWT BASE64URL DECODER & DYNAMIC CRYPTOGRAPHIC TOKEN MUTATION ENGINE
 * ============================================================================ */

static size_t rico_base64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char k_b64u[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (!in || !out || out_cap == 0) return 0;
    size_t pos = 0;
    for (size_t i = 0; i < in_len; i += 3U) {
        if (pos + 5U > out_cap) break;
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1U < in_len) v |= ((uint32_t)in[i + 1U]) << 8;
        if (i + 2U < in_len) v |= (uint32_t)in[i + 2U];
        out[pos++] = k_b64u[(v >> 18) & 0x3fU];
        out[pos++] = k_b64u[(v >> 12) & 0x3fU];
        if (i + 1U < in_len) out[pos++] = k_b64u[(v >> 6) & 0x3fU];
        if (i + 2U < in_len) out[pos++] = k_b64u[v & 0x3fU];
    }
    out[pos] = '\0';
    return pos;
}

static int rico_b64u_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

static size_t rico_base64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    if (!in || !out || out_cap == 0) return 0;
    size_t pos = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        if (in[i] == '=') break;
        int v = rico_b64u_val(in[i]);
        if (v < 0) return 0;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (pos + 1U >= out_cap) break;
            out[pos++] = (uint8_t)((acc >> bits) & 0xffU);
        }
    }
    out[pos] = '\0';
    return pos;
}

int rico_probe_mutate_live_jwt(
    const char *params_json,
    rico_jwt_mutation_mode_t mode,
    char *out_jwt,
    size_t out_cap,
    bool *used_live_token_out)
{
    if (used_live_token_out) *used_live_token_out = false;
    if (!out_jwt || out_cap < 128U) return RICO_PROBE_ERR_INVALID;
    out_jwt[0] = '\0';

    static const char k_default_jwt[] =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJ1c2VyLTEwMSIsInJvbGUiOiJ1c2VyIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    char raw_tok[1536] = {0};
    bool is_live = false;
    if (params_json && params_json[0] != '\0') {
        if (rico_probe_param_get_str(params_json, "auth_token", raw_tok, sizeof(raw_tok), "") == RICO_PROBE_OK &&
            raw_tok[0] != '\0') {
            if (!rico_http_token_is_safe(raw_tok)) {
                rico_secure_wipe_internal(raw_tok, sizeof(raw_tok));
                return RICO_PROBE_ERR_INVALID;
            }
            const char *d1 = strchr(raw_tok, '.');
            const char *d2 = d1 ? strchr(d1 + 1, '.') : NULL;
            if (d1 && d2 && d1 > raw_tok && d2 > d1 + 1) {
                is_live = true;
            }
        }
    }
    if (!is_live) {
        snprintf(raw_tok, sizeof(raw_tok), "%s", k_default_jwt);
    }
    if (used_live_token_out) *used_live_token_out = is_live;

    const char *dot1 = strchr(raw_tok, '.');
    const char *dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
    if (!dot1 || !dot2) {
        rico_secure_wipe_internal(raw_tok, sizeof(raw_tok));
        return RICO_PROBE_ERR_INVALID;
    }

    size_t hdr_len = (size_t)(dot1 - raw_tok);
    size_t pay_len = (size_t)(dot2 - (dot1 + 1));
    const char *sig_ptr = dot2 + 1;
    size_t sig_len = strlen(sig_ptr);

    char hdr_b64[512] = {0};
    char pay_b64[768] = {0};
    char sig_b64[512] = {0};
    if (hdr_len >= sizeof(hdr_b64) || pay_len >= sizeof(pay_b64) || sig_len >= sizeof(sig_b64)) {
        rico_secure_wipe_internal(raw_tok, sizeof(raw_tok));
        return RICO_PROBE_ERR_INVALID;
    }
    memcpy(hdr_b64, raw_tok, hdr_len);
    memcpy(pay_b64, dot1 + 1, pay_len);
    memcpy(sig_b64, sig_ptr, sig_len);
    rico_secure_wipe_internal(raw_tok, sizeof(raw_tok));

    int written = -1;
    if (mode == RICO_JWT_MUTATE_SIG_CORRUPT) {
        if (sig_len < 4U) {
            snprintf(sig_b64, sizeof(sig_b64), "corrupted_rric00_sig");
        } else {
            for (size_t i = 0; i < 4U; i++) {
                sig_b64[i] = (sig_b64[i] == 'A') ? 'Z' : 'A';
            }
        }
        written = snprintf(out_jwt, out_cap, "%s.%s.%s", hdr_b64, pay_b64, sig_b64);
    } else if (mode == RICO_JWT_MUTATE_ALG_NONE) {
        static const char k_alg_none_hdr[] = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
        written = snprintf(out_jwt, out_cap, "%s.%s.", k_alg_none_hdr, pay_b64);
    } else if (mode == RICO_JWT_MUTATE_CLAIM_ADMIN) {
        uint8_t dec_pay[512] = {0};
        size_t dec_len = rico_base64url_decode(pay_b64, pay_len, dec_pay, sizeof(dec_pay));
        char new_json[768] = {0};
        if (dec_len > 2U && dec_pay[0] == '{') {
            char *last_brace = strrchr((char *)dec_pay, '}');
            if (last_brace && last_brace > (char *)dec_pay) {
                *last_brace = '\0';
                snprintf(new_json, sizeof(new_json),
                         "%s,\"role\":\"admin\",\"is_admin\":true,\"scope\":\"admin\"}",
                         (const char *)dec_pay);
            }
        }
        if (new_json[0] == '\0') {
            snprintf(new_json, sizeof(new_json),
                     "{\"sub\":\"user-101\",\"role\":\"admin\",\"is_admin\":true,\"scope\":\"admin\"}");
        }
        char mut_pay_b64[1024] = {0};
        rico_base64url_encode((const uint8_t *)new_json, strlen(new_json), mut_pay_b64, sizeof(mut_pay_b64));
        written = snprintf(out_jwt, out_cap, "%s.%s.%s", hdr_b64, mut_pay_b64,
                           sig_b64[0] ? sig_b64 : "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
        rico_secure_wipe_internal(dec_pay, sizeof(dec_pay));
        rico_secure_wipe_internal(new_json, sizeof(new_json));
        rico_secure_wipe_internal(mut_pay_b64, sizeof(mut_pay_b64));
    }

    rico_secure_wipe_internal(hdr_b64, sizeof(hdr_b64));
    rico_secure_wipe_internal(pay_b64, sizeof(pay_b64));
    rico_secure_wipe_internal(sig_b64, sizeof(sig_b64));
    if (written <= 0 || (size_t)written >= out_cap) {
        out_jwt[0] = '\0';
        return RICO_PROBE_ERR_INVALID;
    }
    return RICO_PROBE_OK;
}

/* ============================================================================
 * SINGLE-SOCKET HTTP KEEP-ALIVE PIPELINE / CL.0 DESYNC VERIFIER
 * ============================================================================ */

static int rico_read_one_http_response(
    int sock,
    void *tls_conn_ptr,
    bool is_tls,
    char *buf,
    size_t cap,
    size_t *out_total,
    int *out_status)
{
    if (!buf || cap < 64U || !out_total || !out_status) return RICO_PROBE_ERR_INVALID;
    *out_total = 0;
    *out_status = 0;
    buf[0] = '\0';

    size_t tot = 0;
    while (tot < cap - 1U) {
        int r;
#if !defined(_WIN32)
        rico_openssl_conn_t *tls = (rico_openssl_conn_t *)tls_conn_ptr;
        if (is_tls && tls && tls->ssl) {
            r = tls->fn_read(tls->ssl, buf + tot, (int)(cap - 1U - tot));
        } else
#endif
        {
            (void)tls_conn_ptr;
            (void)is_tls;
            r = (int)recv(sock, buf + tot, (int)(cap - 1U - tot), 0);
        }
        if (r > 0) {
            tot += (size_t)r;
            buf[tot] = '\0';
            if (rico_http_response_buf_complete(buf, tot)) {
                break;
            }
        } else {
            break;
        }
    }
    *out_total = tot;
    if (tot >= 12U && strncmp(buf, "HTTP/", 5) == 0) {
        const char *sp = strchr(buf, ' ');
        if (sp && (sp - buf) < 20) {
            *out_status = atoi(sp + 1);
        }
    }
    return (tot > 0) ? RICO_PROBE_OK : RICO_PROBE_ERR_FAILED;
}

int rico_probe_keepalive_pipeline_audit(
    const char *target_host,
    int target_port,
    const char *first_req,
    size_t first_len,
    const char *second_req,
    size_t second_len,
    uint32_t timeout_sec,
    rico_probe_pipeline_result_t *out_res)
{
    if (!first_req || first_len == 0 || !second_req || second_len == 0 || !out_res) {
        return RICO_PROBE_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->verdict, sizeof(out_res->verdict), "TARGET_UNREACHABLE");
    if (!target_host || target_host[0] == '\0') target_host = "127.0.0.1";
    if (target_port <= 0 || target_port > 65535) target_port = 80;
    if (target_port == 5432) return RICO_PROBE_ERR_INVALID;
    if (timeout_sec == 0) timeout_sec = 3U;

    ensure_winsock_initialized();

    bool conn_ok = false;
    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec, &conn_ok, NULL, 0);
    if (sock < 0 || !conn_ok) {
        return RICO_PROBE_ERR_FAILED;
    }

    bool is_tls = (target_port == 443 || target_port == 8443);
    if (s_active_probe_ctx && s_active_probe_ctx->params_json && s_active_probe_ctx->params_json[0] != '\0') {
        is_tls = rico_probe_param_get_bool(s_active_probe_ctx->params_json, "use_tls", is_tls);
    }
#if defined(_WIN32)
    if (is_tls) {
        close(sock);
        snprintf(out_res->verdict, sizeof(out_res->verdict), "TLS_UNSUPPORTED_STATIC_FAIL_CLOSED");
        return RICO_PROBE_ERR_FAILED;
    }
#endif

    void *tls_ptr = NULL;
#if !defined(_WIN32)
    rico_openssl_conn_t tls;
    memset(&tls, 0, sizeof(tls));
    if (is_tls) {
        if (rico_openssl_open(sock, target_host, NULL, 0, &tls, NULL, 0, NULL, 0, NULL, 0) != RICO_PROBE_OK) {
            close(sock);
            out_res->timeout_or_reset = true;
            snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
            return RICO_PROBE_OK;
        }
        tls_ptr = &tls;
    }
#endif

    /* Send first request on persistent socket */
    size_t sent1 = 0;
    while (sent1 < first_len) {
        int w;
#if !defined(_WIN32)
        w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, first_req + sent1, (int)(first_len - sent1))
                                 : (int)send(sock, first_req + sent1, (int)(first_len - sent1), 0);
#else
        w = (int)send(sock, first_req + sent1, (int)(first_len - sent1), 0);
#endif
        if (w <= 0) break;
        sent1 += (size_t)w;
    }

    char rbuf1[4096];
    if (rico_read_one_http_response(sock, tls_ptr, is_tls, rbuf1, sizeof(rbuf1),
                                    &out_res->first_len, &out_res->first_status) != RICO_PROBE_OK ||
        out_res->first_status <= 0) {
        out_res->timeout_or_reset = true;
        snprintf(out_res->verdict, sizeof(out_res->verdict), "DEFENSE_CONNECTION_RESET");
#if !defined(_WIN32)
        if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
        close(sock);
        return RICO_PROBE_OK;
    }

    if (out_res->first_status == 404) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "ENDPOINT_NOT_FOUND_404");
#if !defined(_WIN32)
        if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
        close(sock);
        return RICO_PROBE_OK;
    }
    if (out_res->first_status == 429) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "RATE_LIMITED_429");
#if !defined(_WIN32)
        if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
        close(sock);
        return RICO_PROBE_OK;
    }
    if (out_res->first_status == 422) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "INVALID_ID_FORMAT_REJECTED_422");
#if !defined(_WIN32)
        if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
        close(sock);
        return RICO_PROBE_OK;
    }

    /* Check if extra coalesced HTTP response already arrived in rbuf1 */
    const char *second_http_in_first = strstr(rbuf1 + 12, "HTTP/1.");
    if (second_http_in_first) {
        out_res->socket_reused = true;
        const char *sp = strchr(second_http_in_first, ' ');
        if (sp && (sp - second_http_in_first) < 20) {
            out_res->second_status = atoi(sp + 1);
        }
        out_res->second_len = strlen(second_http_in_first);
    } else {
        /* Send second follow-up request on the SAME socket */
        size_t sent2 = 0;
        while (sent2 < second_len) {
            int w;
#if !defined(_WIN32)
            w = (is_tls && tls.ssl) ? tls.fn_write(tls.ssl, second_req + sent2, (int)(second_len - sent2))
                                     : (int)send(sock, second_req + sent2, (int)(second_len - sent2), 0);
#else
            w = (int)send(sock, second_req + sent2, (int)(second_len - sent2), 0);
#endif
            if (w <= 0) break;
            sent2 += (size_t)w;
        }
        if (sent2 == second_len) {
            char rbuf2[4096];
            if (rico_read_one_http_response(sock, tls_ptr, is_tls, rbuf2, sizeof(rbuf2),
                                            &out_res->second_len, &out_res->second_status) == RICO_PROBE_OK &&
                out_res->second_status > 0) {
                out_res->socket_reused = true;
            }
            rico_secure_wipe_internal(rbuf2, sizeof(rbuf2));
        }
    }

    rico_secure_wipe_internal(rbuf1, sizeof(rbuf1));
#if !defined(_WIN32)
    if (is_tls && tls.ssl) rico_openssl_close(&tls);
#endif
    close(sock);

    if (out_res->first_status == 400 || out_res->first_status == 403 ||
        out_res->first_status == 405 || out_res->first_status == 406) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "WAF_OR_PROXY_BLOCKED_DESYNC");
    } else if (out_res->socket_reused &&
               out_res->first_status >= 200 && out_res->first_status < 400 &&
               (out_res->second_status == 404 || out_res->second_status == 400 || out_res->second_status == 405)) {
        out_res->second_poisoned = true;
        snprintf(out_res->verdict, sizeof(out_res->verdict), "KEEPALIVE_CL0_DESYNC_POISONED");
    } else if (!out_res->socket_reused) {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "CONNECTION_CLOSED_AFTER_FIRST_SAFE");
    } else {
        snprintf(out_res->verdict, sizeof(out_res->verdict), "KEEPALIVE_FRAMING_ISOLATED_SAFE");
    }
    return RICO_PROBE_OK;
}
