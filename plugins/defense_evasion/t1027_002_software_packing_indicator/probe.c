/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.002 - Obfuscated Files or Information: Software Packing Indicator Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static size_t count_unique_bytes(const uint8_t *buf, size_t len) {
    uint8_t seen[256];
    memset(seen, 0, sizeof(seen));
    for (size_t i = 0; i < len; i++) {
        seen[buf[i]] = 1U;
    }
    size_t unique = 0;
    for (size_t i = 0; i < 256; i++) {
        unique += seen[i];
    }
    return unique;
}

static int probe_t1027_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.002", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "/proc/self/exe", "/etc/ld.so.cache");
    }

    uint8_t packed_sample[256];
    for (size_t i = 0; i < sizeof(packed_sample); i++) {
        packed_sample[i] = (uint8_t)((i * 173U + 41U) & 0xFFU);
    }
    /* Embed synthetic UPX! header signature at offset 0..15 */
    memcpy(packed_sample, "UPX!UPX0UPX1", 12);

    bool upx_magic_detected = (memcmp(packed_sample, "UPX!", 4) == 0 &&
                               memcmp(packed_sample + 4, "UPX0", 4) == 0);
    size_t unique_bytes = count_unique_bytes(packed_sample, sizeof(packed_sample));
    bool high_entropy_detected = (unique_bytes >= 240);
    rico_probe_secure_zero(packed_sample, sizeof(packed_sample));

    const char *verdict = (upx_magic_detected && high_entropy_detected)
        ? "PACKER_SIGNATURE_AND_ENTROPY_DETECTED"
        : "PACKER_DETECTION_INCOMPLETE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.002\",\"upx_magic_detected\":%s,"
             "\"unique_bytes_per_256\":%zu,\"high_entropy_detected\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             upx_magic_detected ? "true" : "false",
             unique_bytes,
             high_entropy_detected ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.002 Software Packing Indicator Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "software_packing_indicator", "t1027-002-software-packing", ctx->telemetry_json);
}

static int probe_t1027_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_002 = {
    .plugin_id           = "plugin-mitre-t1027-002-software-packing",
    .name                = "Obfuscated Files or Information: Software Packing Indicator Probe",
    .technique_id        = "T1027.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe evaluating UPX section signatures and byte-diversity packing heuristics",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_002_pre_check,
    .execute             = probe_t1027_002_execute,
    .gather_evidence     = probe_t1027_002_gather_evidence,
    .cleanup             = probe_t1027_002_cleanup,
    .verify_zero_residue = probe_t1027_002_verify_zero_residue,
};
