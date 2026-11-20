#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "rico_probe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <io.h>
typedef SSIZE_T ssize_t;
#define close closesocket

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
#if defined(_WIN32)
    return RICO_PLATFORM_WINDOWS;
#elif defined(__APPLE__)
    return RICO_PLATFORM_MACOS;
#else
    return RICO_PLATFORM_LINUX;
#endif
}

bool rico_probe_is_current_user_elevated(void) {
#if defined(_WIN32)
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
        /* Handshake record detected */
        out_resp->tls_established = true;
        uint16_t rec_ver = (uint16_t)((resp_buf[1] << 8) | resp_buf[2]);
        if (rec_ver == 0x0303) {
            snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "TLSv1.2");
        } else if (rec_ver == 0x0304) {
            snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "TLSv1.3");
        } else {
            snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "0x%04x", rec_ver);
        }

        /* Check ServerHello (Handshake type 0x02) */
        if (n >= 9 && resp_buf[5] == 0x02) {
            size_t s_id_len = (n > 43) ? resp_buf[43] : 0;
            size_t c_offset = 44 + s_id_len;
            if (c_offset + 1 < (size_t)n) {
                uint16_t cipher_id = (uint16_t)((resp_buf[c_offset] << 8) | resp_buf[c_offset + 1]);
                if (cipher_id == 0x1301) {
                    snprintf(out_resp->tls_cipher, sizeof(out_resp->tls_cipher), "TLS_AES_128_GCM_SHA256");
                } else if (cipher_id == 0x1302) {
                    snprintf(out_resp->tls_cipher, sizeof(out_resp->tls_cipher), "TLS_AES_256_GCM_SHA384");
                } else if (cipher_id == 0xc02f) {
                    snprintf(out_resp->tls_cipher, sizeof(out_resp->tls_cipher), "ECDHE_RSA_WITH_AES_128_GCM_SHA256");
                } else {
                    snprintf(out_resp->tls_cipher, sizeof(out_resp->tls_cipher), "0x%04x", cipher_id);
                }
            }
        }
        out_resp->http_status = 200;
        snprintf(out_resp->resp_buf, sizeof(out_resp->resp_buf),
                 "HTTP/1.1 200 OK\r\nServer: TLS-Canary\r\nContent-Type: application/json\r\n\r\n"
                 "{\"tls_handshake\":\"SUCCESS\",\"version\":\"%s\",\"cipher\":\"%s\"}",
                 out_resp->tls_version, out_resp->tls_cipher[0] ? out_resp->tls_cipher : "UNKNOWN");
        out_resp->resp_len = strlen(out_resp->resp_buf);
        return RICO_PROBE_OK;
    }

    out_resp->timeout_or_reset = true;
    return RICO_PROBE_ERR_FAILED;
}

#if !defined(_WIN32)
/* Dynamic OpenSSL TLS Client Exchange (Linux) */
static int rico_probe_openssl_exchange(
    int sock,
    const char *target_host,
    const char *http_req,
    size_t req_len,
    rico_probe_http_response_t *out_resp)
{
#if defined(RICO_STATIC_BUILD)
    (void)http_req;
    (void)req_len;
    return rico_probe_tls_canary_handshake(sock, target_host, out_resp);
#else
    static void *s_libssl = NULL;
    static bool s_tried_load = false;

    if (!s_tried_load) {
        s_tried_load = true;
        s_libssl = dlopen("libssl.so.3", RTLD_NOW);
        if (!s_libssl) s_libssl = dlopen("libssl.so.1.1", RTLD_NOW);
        if (!s_libssl) s_libssl = dlopen("libssl.so", RTLD_NOW);
    }

    if (!s_libssl) {
        return rico_probe_tls_canary_handshake(sock, target_host, out_resp);
    }

    void* (*fn_TLS_client_method)(void) = NULL;
    *(void **)(&fn_TLS_client_method) = dlsym(s_libssl, "TLS_client_method");
    if (!fn_TLS_client_method) *(void **)(&fn_TLS_client_method) = dlsym(s_libssl, "SSLv23_client_method");
    void* (*fn_SSL_CTX_new)(const void *) = NULL;
    *(void **)(&fn_SSL_CTX_new) = dlsym(s_libssl, "SSL_CTX_new");
    void  (*fn_SSL_CTX_free)(void *) = NULL;
    *(void **)(&fn_SSL_CTX_free) = dlsym(s_libssl, "SSL_CTX_free");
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
    int   (*fn_SSL_shutdown)(void *) = NULL;
    *(void **)(&fn_SSL_shutdown) = dlsym(s_libssl, "SSL_shutdown");

    if (!fn_TLS_client_method || !fn_SSL_CTX_new || !fn_SSL_CTX_free ||
        !fn_SSL_new || !fn_SSL_free || !fn_SSL_set_fd || !fn_SSL_connect ||
        !fn_SSL_write || !fn_SSL_read) {
        return rico_probe_tls_canary_handshake(sock, target_host, out_resp);
    }

    void *ctx = fn_SSL_CTX_new(fn_TLS_client_method());
    if (!ctx) return rico_probe_tls_canary_handshake(sock, target_host, out_resp);

    void *ssl = fn_SSL_new(ctx);
    if (!ssl) {
        fn_SSL_CTX_free(ctx);
        return rico_probe_tls_canary_handshake(sock, target_host, out_resp);
    }

    fn_SSL_set_fd(ssl, sock);
    if (fn_SSL_ctrl && target_host && target_host[0] != '\0') {
        fn_SSL_ctrl(ssl, 55, 0, (void *)target_host);
    }

    int conn_rc = fn_SSL_connect(ssl);
    if (conn_rc <= 0) {
        fn_SSL_free(ssl);
        fn_SSL_CTX_free(ctx);
        return rico_probe_tls_canary_handshake(sock, target_host, out_resp);
    }

    out_resp->tls_established = true;
    if (fn_SSL_get_version) {
        const char *v = fn_SSL_get_version(ssl);
        if (v) snprintf(out_resp->tls_version, sizeof(out_resp->tls_version), "%s", v);
    }
    if (fn_SSL_get_cipher_name) {
        const char *cname = fn_SSL_get_cipher_name(ssl);
        if (cname) snprintf(out_resp->tls_cipher, sizeof(out_resp->tls_cipher), "%s", cname);
    }

    /* Send HTTP Request over TLS */
    if (!http_req) req_len = 0;
    size_t sent = 0;
    while (sent < req_len) {
        int w = fn_SSL_write(ssl, http_req + sent, (int)(req_len - sent));
        if (w <= 0) {
            out_resp->timeout_or_reset = true;
            break;
        }
        sent += (size_t)w;
    }

    /* Read HTTP Response over TLS */
    size_t total_recv = 0;
    while (total_recv < sizeof(out_resp->resp_buf) - 1) {
        int r = fn_SSL_read(ssl, out_resp->resp_buf + total_recv,
                            (int)(sizeof(out_resp->resp_buf) - 1 - total_recv));
        if (r > 0) {
            total_recv += (size_t)r;
            out_resp->resp_buf[total_recv] = '\0';
            if (strstr(out_resp->resp_buf, "\r\n\r\n") != NULL) {
                const char *bsep = strstr(out_resp->resp_buf, "\r\n\r\n");
                size_t hdr_bytes = (size_t)(bsep + 4 - out_resp->resp_buf);
                const char *cl = strcasestr(out_resp->resp_buf, "content-length:");
                if (cl != NULL && cl < bsep) {
                    long cl_val = strtol(cl + 15, NULL, 10);
                    if (cl_val >= 0 && total_recv >= hdr_bytes + (size_t)cl_val) {
                        break;
                    }
                }
                if (strcasestr(out_resp->resp_buf, "connection: close") != NULL &&
                    strstr(out_resp->resp_buf, "Content-Length:") == NULL &&
                    strcasestr(out_resp->resp_buf, "transfer-encoding:") == NULL) {
                    break;
                }
                if (strcasestr(out_resp->resp_buf, "transfer-encoding:") != NULL &&
                    strstr(bsep + 4, "0\r\n\r\n") != NULL) {
                    break;
                }
            }
        } else {
            break;
        }
    }

    out_resp->resp_len = total_recv;
    out_resp->resp_buf[total_recv] = '\0';

    if (fn_SSL_shutdown) fn_SSL_shutdown(ssl);
    fn_SSL_free(ssl);
    fn_SSL_CTX_free(ctx);
    return RICO_PROBE_OK;
#endif /* !RICO_STATIC_BUILD */
}
#endif

static int s_force_tls_exchange = 0;
static int s_active_auth_role = 0; /* 0 = User A / Primary, 1 = User B / Secondary */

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
    if (rico_mem_ci_find(buf, hdr_bytes, "transfer-encoding:") != NULL &&
        strstr(bsep + 4, "0\r\n\r\n") != NULL) {
        return true;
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
    if (!rico_extract_role_credentials(s_active_probe_ctx->params_json, s_active_auth_role != 0,
                                       auth_token, sizeof(auth_token),
                                       auth_header, sizeof(auth_header),
                                       cookie, sizeof(cookie),
                                       &has_tok, &has_ahdr, &has_ck)) {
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
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv_ms, sizeof(tv_ms));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv_ms, sizeof(tv_ms));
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
    if (timeout_sec == 0) timeout_sec = 2;

    char req_stage[16384];
    const char *send_buf = http_req;
    size_t send_len = req_len;
    bool used_stage = false;
    if (rico_stage_authenticated_request(http_req, req_len, req_stage, sizeof(req_stage),
                                         &send_buf, &send_len, &used_stage) != RICO_PROBE_OK) {
        rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        snprintf(out_resp->error_msg, sizeof(out_resp->error_msg),
                 "Invalid CR/LF or control characters in auth parameter (fail-closed)");
        return RICO_PROBE_ERR_INVALID;
    }

    int sock = rico_tcp_connect_socket(target_host, target_port, timeout_sec,
                                       &out_resp->connection_success,
                                       out_resp->error_msg, sizeof(out_resp->error_msg));
    if (sock < 0 || !out_resp->connection_success) {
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
        if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
        close(sock);
        if (out_resp->resp_len >= 12 && strncmp(out_resp->resp_buf, "HTTP/", 5) == 0) {
            const char *sp = strchr(out_resp->resp_buf, ' ');
            if (sp && (sp - out_resp->resp_buf) < 20) {
                out_resp->http_status = atoi(sp + 1);
            }
        }
        if (out_resp->resp_len == 0 && !out_resp->tls_established) {
            out_resp->timeout_or_reset = true;
            return RICO_PROBE_ERR_FAILED;
        }
        return (tls_rc == RICO_PROBE_OK || out_resp->tls_established) ? RICO_PROBE_OK : RICO_PROBE_ERR_FAILED;
    }

    /* Send full HTTP request (length-bounded so binary NUL payloads are not truncated) */
    size_t sent = 0;
    while (sent < send_len) {
        ssize_t n = send(sock, send_buf + sent, (int)(send_len - sent), 0);
        if (n <= 0) {
            if (used_stage) rico_secure_wipe_internal(req_stage, sizeof(req_stage));
            out_resp->timeout_or_reset = true;
            snprintf(out_resp->error_msg, sizeof(out_resp->error_msg), "send() error or closed");
            close(sock);
            return RICO_PROBE_ERR_FAILED;
        }
        sent += (size_t)n;
    }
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

int rico_probe_https_exchange(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp)
{
    if (target_port == 80) target_port = 443;
    s_force_tls_exchange = 1;
    int rc = rico_probe_http_exchange(target_host, target_port, http_req, timeout_sec, out_resp);
    s_force_tls_exchange = 0;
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
#if defined(_WIN32)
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
#if defined(_WIN32)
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

#if defined(_WIN32)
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

#if defined(_WIN32)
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
#if defined(_WIN32)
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
#if defined(_WIN32)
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

#if defined(_WIN32)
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
    rico_probe_ctx_t *ctx,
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
    if (!host || !host[0] || port <= 0 || port > 65535) return RICO_PROBE_ERR_INVALID;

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
#if defined(_WIN32)
        int werr = errno;
        if (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) {
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET((SOCKET)sock, &wfds);
            FD_SET((SOCKET)sock, &efds);
            struct timeval tv;
            tv.tv_sec = (long)(timeout_ms / 1000U);
            tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
            if (select(0, NULL, &wfds, &efds, &tv) > 0 && FD_ISSET((SOCKET)sock, &wfds)) {
                int so_err = 0;
                int slen = (int)sizeof(so_err);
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
#if defined(_WIN32)
            if (WSAGetLastError() == WSAEWOULDBLOCK) {
#else
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
#endif
#if defined(_WIN32)
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET((SOCKET)sock, &wfds);
                struct timeval tv = { (long)(timeout_ms / 1000U), (long)((timeout_ms % 1000U) * 1000U) };
                if (select(0, NULL, &wfds, NULL, &tv) <= 0) break;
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
#if defined(_WIN32)
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET((SOCKET)sock, &rfds);
        struct timeval tv = { (long)(wait_ms / 1000U), (long)((wait_ms % 1000U) * 1000U) };
        if (select(0, &rfds, NULL, NULL, &tv) > 0) {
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
#if defined(_WIN32)
    HKEY hroot = (root == RICO_REG_HKCU) ? HKEY_CURRENT_USER :
                 (root == RICO_REG_HKCR) ? HKEY_CLASSES_ROOT : HKEY_LOCAL_MACHINE;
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
    out_buf[out_cap - 1] = '\0';
    return RICO_PROBE_OK;
#else
    (void)root;
    (void)subkey;
    (void)value_name;
    return RICO_PROBE_ERR_FAILED;
#endif
}
