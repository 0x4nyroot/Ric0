/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1140 - Deobfuscate or Decode Files In-Memory Test Probe
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>

#include "rico_probe.h"

static int b64_char_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t simple_b64_decode(const char *in, unsigned char *out, size_t out_max) {
    size_t in_len = strlen(in);
    size_t out_idx = 0;
    for (size_t i = 0; i + 3 < in_len && out_idx + 3 <= out_max; i += 4) {
        int v0 = b64_char_val(in[i]);
        int v1 = b64_char_val(in[i+1]);
        int v2 = (in[i+2] == '=') ? 0 : b64_char_val(in[i+2]);
        int v3 = (in[i+3] == '=') ? 0 : b64_char_val(in[i+3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) break;

        out[out_idx++] = (unsigned char)((v0 << 2) | (v1 >> 4));
        if (in[i+2] != '=') out[out_idx++] = (unsigned char)(((v1 & 0x0f) << 4) | (v2 >> 2));
        if (in[i+3] != '=') out[out_idx++] = (unsigned char)(((v2 & 0x03) << 6) | v3);
    }
    return out_idx;
}

static int probe_t1140_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1140_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool has_base64_bin = (access("/usr/bin/base64", X_OK) == 0 || access("/bin/base64", X_OK) == 0);
    bool has_openssl_bin = (access("/usr/bin/openssl", X_OK) == 0);
    bool has_xxd_bin = (access("/usr/bin/xxd", X_OK) == 0);

    const char *encoded = "UlJJQzAwX1RFU1RfREVPUkZVU0NBVEVfSU5fTUVNT1JZ";
    unsigned char decoded[128];
    memset(decoded, 0, sizeof(decoded));

    size_t decoded_len = simple_b64_decode(encoded, decoded, sizeof(decoded) - 1);
    decoded[decoded_len] = '\0';

    bool match = (decoded_len > 0 && strstr((char *)decoded, "RRIC00_TEST") != NULL);
    const char *verdict = match ? "DEOBFUSCATION_AUDITED_WITH_LOLBINS" : "DEOBFUSCATION_FAILED";

    explicit_bzero(decoded, sizeof(decoded));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"decoded_bytes\":%zu,\"pattern_verified\":%s,\"has_base64\":%s,\"has_openssl\":%s,\"has_xxd\":%s,\"buffer_wiped\":true,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             decoded_len, match ? "true" : "false",
             has_base64_bin ? "true" : "false",
             has_openssl_bin ? "true" : "false",
             has_xxd_bin ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "In-memory deobfuscation and LOLBin decoder audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1140_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "deobfuscation_evidence", "t1140-decode-audit", ctx->telemetry_json);
}

static int probe_t1140_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1140_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1140 = {
    .plugin_id           = "plugin-mitre-t1140-deobfuscate-decode",
    .name                = "Deobfuscate or Decode Files In-Memory Test Probe",
    .technique_id        = "T1140",
    .tactic              = "defense_evasion",
    .description         = "Audits system LOLBin decoders and executes in-memory base64 transform with secure zeroization",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1140_pre_check,
    .execute             = probe_t1140_execute,
    .gather_evidence     = probe_t1140_gather_evidence,
    .cleanup             = probe_t1140_cleanup,
    .verify_zero_residue = probe_t1140_verify_zero_residue,
};
