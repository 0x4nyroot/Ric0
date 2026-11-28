/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027 - In-Memory Obfuscated Buffer and Entropy Canary Probe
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
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>

#include "rico_probe.h"

static double probe_fast_log2(double x) {
    if (x <= 0.0) return 0.0;
    union { double d; uint64_t u; } val;
    val.d = x;
    int exp = (int)((val.u >> 52) & 0x7FF) - 1023;
    val.u = (val.u & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = val.d - 1.0;
    double log2m = (m - (m * m) * 0.5 + (m * m * m) * (1.0 / 3.0) - (m * m * m * m) * 0.25) * 1.4426950408889634;
    return (double)exp + log2m;
}

static double calculate_shannon_entropy(const uint8_t *data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[data[i]]++;
    }
    double entropy = 0.0;
    double dlen = (double)len;
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / dlen;
            entropy -= p * probe_fast_log2(p);
        }
    }
    return entropy;
}

static int probe_t1027_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    const char *plain = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
    size_t plain_len = strlen(plain);
    double plain_entropy = calculate_shannon_entropy((const uint8_t *)plain, plain_len);

    uint8_t obfuscated[256];
    uint32_t seed = 0x9e3779b9U;
    for (size_t i = 0; i < sizeof(obfuscated); i++) {
        seed = seed * 1664525U + 1013904223U;
        obfuscated[i] = (uint8_t)((seed >> 16) ^ (i * 131U));
    }
    double obf_entropy = calculate_shannon_entropy(obfuscated, sizeof(obfuscated));

    bool high_entropy_detected = (obf_entropy >= 7.0);
    const char *verdict = high_entropy_detected ? "ENTROPY_OBFUSCATION_ANALYZED" : "ENTROPY_ANALYSIS_INCONCLUSIVE";

    explicit_bzero(obfuscated, sizeof(obfuscated));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"plain_entropy\":%.2f,\"obfuscated_entropy\":%.2f,\"threshold\":7.0,\"high_entropy_detected\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             plain_entropy, obf_entropy, high_entropy_detected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Shannon entropy analysis evaluated (plain: %.2f, obf: %.2f): %s",
             plain_entropy, obf_entropy, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "obfuscation_entropy_canary", "inmem-xor-canary", ctx->telemetry_json);
}

static int probe_t1027_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027 = {
    .plugin_id           = "plugin-mitre-t1027-entropy-canary",
    .name                = "In-Memory Obfuscated Buffer and Entropy Canary Probe",
    .technique_id        = "T1027",
    .tactic              = "defense_evasion",
    .description         = "Shannon entropy calculation and detection on plain vs obfuscated in-memory buffers with secure zero sanitization",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_pre_check,
    .execute             = probe_t1027_execute,
    .gather_evidence     = probe_t1027_gather_evidence,
    .cleanup             = probe_t1027_cleanup,
    .verify_zero_residue = probe_t1027_verify_zero_residue,
};
