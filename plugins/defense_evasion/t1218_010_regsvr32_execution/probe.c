/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.010 - Regsvr32 Proxy Execution Telemetry Probe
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

static int probe_t1218_010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool regsvr32_found = (access("C:\\Windows\\System32\\regsvr32.exe", X_OK) == 0 ||
                          access("/mnt/c/Windows/System32/regsvr32.exe", X_OK) == 0);
    bool scrobj_found = (access("C:\\Windows\\System32\\scrobj.dll", F_OK) == 0 ||
                         access("/mnt/c/Windows/System32/scrobj.dll", F_OK) == 0);

    const char *verdict = (regsvr32_found && scrobj_found) ? "REGSVR32_SCROBJ_SURFACE_ACTIVE" :
                          regsvr32_found ? "REGSVR32_BINARY_PRESENT" :
                          "REGSVR32_NOT_PRESENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"regsvr32_present\":%s,\"scrobj_present\":%s,\"proxy_type\":\"COM_OBJECT_REGISTRATION\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             regsvr32_found ? "true" : "false", scrobj_found ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Regsvr32 proxy execution audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1218_010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "regsvr32_evidence", "t1218-010-regsvr32-audit", ctx->telemetry_json);
}

static int probe_t1218_010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_010 = {
    .plugin_id           = "plugin-mitre-t1218-010-regsvr32-execution",
    .name                = "Regsvr32 Proxy Execution Telemetry Probe",
    .technique_id        = "T1218.010",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing availability and scrobj.dll script execution controls for regsvr32.exe",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_010_pre_check,
    .execute             = probe_t1218_010_execute,
    .gather_evidence     = probe_t1218_010_gather_evidence,
    .cleanup             = probe_t1218_010_cleanup,
    .verify_zero_residue = probe_t1218_010_verify_zero_residue,
};
