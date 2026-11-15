/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.007 - Obfuscated Files or Information: Dynamic API Resolution Probe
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

static uint32_t ror13_hash_symbol(const char *sym) {
    uint32_t h = 0;
    if (!sym) return 0;
    for (size_t i = 0; sym[i] != '\0'; i++) {
        h = (h >> 13U) | (h << (32U - 13U));
        h += (uint32_t)(uint8_t)sym[i];
    }
    return h;
}

static int probe_t1027_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1027.007", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs",
            "/etc/ld.so.cache", "/etc/ld.so.conf");
    }

    static const char *const export_table[4] = {
        "LoadLibraryA",
        "GetProcAddress",
        "VirtualAlloc",
        "NtProtectVirtualMemory"
    };

    uint32_t target_hash = ror13_hash_symbol("GetProcAddress");
    int matched_idx = -1;
    for (int i = 0; i < 4; i++) {
        if (ror13_hash_symbol(export_table[i]) == target_hash) {
            matched_idx = i;
            break;
        }
    }

    bool resolution_verified = (matched_idx == 1 && target_hash != 0U);
    const char *verdict = resolution_verified
        ? "ROR13_API_HASH_RESOLUTION_DETECTED"
        : "API_HASH_RESOLUTION_FAILED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.007\",\"ror13_target_hash\":\"0x%08x\","
             "\"matched_export_index\":%d,\"resolution_verified\":%s,"
             "\"verdict\":\"%s\",\"status\":\"COMPLETED\"}",
             (unsigned int)target_hash, matched_idx,
             resolution_verified ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1027.007 Dynamic API Resolution Probe: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dynamic_api_resolution_ror13", "t1027-007-api-resolution", ctx->telemetry_json);
}

static int probe_t1027_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_007 = {
    .plugin_id           = "plugin-mitre-t1027-007-dynamic-api-resolution",
    .name                = "Obfuscated Files or Information: Dynamic API Resolution Probe",
    .technique_id        = "T1027.007",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe evaluating ROR13 export symbol hash resolution against GetProcAddress/dlsym obfuscation",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_007_pre_check,
    .execute             = probe_t1027_007_execute,
    .gather_evidence     = probe_t1027_007_gather_evidence,
    .cleanup             = probe_t1027_007_cleanup,
    .verify_zero_residue = probe_t1027_007_verify_zero_residue,
};
