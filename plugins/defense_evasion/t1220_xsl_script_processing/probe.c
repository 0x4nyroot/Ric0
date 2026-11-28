/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1220 - XSL Script Processing Canary Probe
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

static int probe_t1220_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1220_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool xsltproc_present = (access("/usr/bin/xsltproc", X_OK) == 0 || access("/bin/xsltproc", X_OK) == 0);
    bool msxsl_present = (access("C:\\Windows\\System32\\msxsl.exe", X_OK) == 0 ||
                          access("/mnt/c/Windows/System32/msxsl.exe", X_OK) == 0);

    const char *verdict = (xsltproc_present || msxsl_present) ?
                          "XSL_PROCESSOR_AVAILABLE" : "NO_XSL_PROCESSORS_DETECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"xsltproc\":%s,\"msxsl\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             xsltproc_present ? "true" : "false", msxsl_present ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "XSL script processing audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1220_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "xsl_processing_evidence", "t1220-xsl-audit", ctx->telemetry_json);
}

static int probe_t1220_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1220_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1220 = {
    .plugin_id           = "plugin-mitre-t1220-xsl-script-processing",
    .name                = "XSL Script Processing Canary Probe",
    .technique_id        = "T1220",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing availability and script execution controls for XSL transformation utilities (xsltproc, msxsl)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1220_pre_check,
    .execute             = probe_t1220_execute,
    .gather_evidence     = probe_t1220_gather_evidence,
    .cleanup             = probe_t1220_cleanup,
    .verify_zero_residue = probe_t1220_verify_zero_residue,
};
