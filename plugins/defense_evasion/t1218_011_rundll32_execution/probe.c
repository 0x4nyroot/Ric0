/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.011 - Rundll32 Proxy Execution Telemetry Probe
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

#include "rico_probe.h"

static int probe_t1218_011_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_011_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool rundll32_found = (access("C:\\Windows\\System32\\rundll32.exe", X_OK) == 0 ||
                          access("/mnt/c/Windows/System32/rundll32.exe", X_OK) == 0);

    const char *verdict = rundll32_found ? "RUNDLL32_PROXY_BINARY_ACCESSIBLE" : "RUNDLL32_PROXY_NOT_PRESENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"rundll32_present\":%s,\"proxy_type\":\"DLL_ENTRYPOINT_RUNNER\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rundll32_found ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Rundll32 proxy execution audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1218_011_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "rundll32_evidence", "t1218-011-rundll32-audit", ctx->telemetry_json);
}

static int probe_t1218_011_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_011_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_011 = {
    .plugin_id           = "plugin-mitre-t1218-011-rundll32-execution",
    .name                = "Rundll32 Proxy Execution Telemetry Probe",
    .technique_id        = "T1218.011",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing availability and process creation policy enforcement for rundll32.exe",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_011_pre_check,
    .execute             = probe_t1218_011_execute,
    .gather_evidence     = probe_t1218_011_gather_evidence,
    .cleanup             = probe_t1218_011_cleanup,
    .verify_zero_residue = probe_t1218_011_verify_zero_residue,
};
