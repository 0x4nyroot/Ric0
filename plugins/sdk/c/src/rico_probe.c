#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "rico_probe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#include <sys/time.h>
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
    uint32_t a, b, c, d, e, f, g, h, t1, t2, m[64];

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
        t1 = h + EP1(e) + CH(e, f, g) + K256[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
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

static uint64_t rico_get_monotonic_ms(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq;
    static int initialized = 0;
    if (!initialized) {
        QueryPerformanceFrequency(&freq);
        initialized = 1;
    }
    LARGE_INTEGER count;
    QueryPerformanceCounter(&count);
    return (uint64_t)((count.QuadPart * 1000) / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
#endif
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

int rico_probe_set_telemetry(rico_probe_ctx_t *ctx, const char *telemetry_json) {
    if (!ctx || !telemetry_json) return RICO_PROBE_ERR_INVALID;
    snprintf(ctx->telemetry_json, sizeof(ctx->telemetry_json), "%s", telemetry_json);
    return RICO_PROBE_OK;
}

int rico_probe_execute_lifecycle(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) {
        return RICO_PROBE_ERR_INVALID;
    }

    ctx->start_ms = rico_get_monotonic_ms();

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
            snprintf(ctx->message, sizeof(ctx->message), "Execution failed with status code %d", exec_rc);
        }
    }

    /* 3. Gather Evidence Phase */
    if (ctx->def->gather_evidence) {
        ctx->def->gather_evidence(ctx);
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

    ctx->end_ms = rico_get_monotonic_ms();
    ctx->duration_ms = (double)(ctx->end_ms >= ctx->start_ms ? (ctx->end_ms - ctx->start_ms) : 0);
    return RICO_PROBE_OK;
}

int rico_probe_format_result_json(const rico_probe_ctx_t *ctx, char *out_buf, size_t max_len) {
    if (!ctx || !out_buf || max_len == 0) {
        return RICO_PROBE_ERR_INVALID;
    }

    double now_sec = (double)time(NULL);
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
        }
        out_buf[copied++] = *val++;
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

    if (*val == '-' || (*val >= '0' && *val <= '9')) {
        char *endptr = NULL;
        long long num = strtoll(val, &endptr, 10);
        if (endptr != val) {
            return (int64_t)num;
        }
    }
    return default_val;
}

/* ============================================================================
 * STANDALONE PROBE MAIN ENTRYPOINT
 * ============================================================================ */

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
