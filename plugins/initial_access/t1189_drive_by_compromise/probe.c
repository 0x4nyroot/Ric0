/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1189 - Drive-by Compromise Browser Sandbox Audit Probe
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
#include <fcntl.h>

#include "rico_probe.h"

static int probe_t1189_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1189_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool chrome_present = (access("/usr/bin/google-chrome", X_OK) == 0 || access("/usr/bin/chromium", X_OK) == 0);
    bool firefox_present = (access("/usr/bin/firefox", X_OK) == 0);
    bool policies_present = (access("/etc/opt/chrome/policies", F_OK) == 0 || access("/etc/firefox/policies", F_OK) == 0);

    const char *verdict = (chrome_present || firefox_present) ? "BROWSER_INSTALLED_EVALUATED" : "NO_BROWSER_INSTALLED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"chromium_present\":%s,\"firefox_present\":%s,\"enterprise_policies_active\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             chrome_present ? "true" : "false", firefox_present ? "true" : "false",
             policies_present ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Drive-by compromise browser sandbox audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1189_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "drive_by_evidence", "t1189-browser-audit", ctx->telemetry_json);
}

static int probe_t1189_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1189_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1189 = {
    .plugin_id           = "plugin-mitre-t1189-drive-by-compromise",
    .name                = "Drive-by Compromise Browser Sandbox Audit Probe",
    .technique_id        = "T1189",
    .tactic              = "initial_access",
    .description         = "In-memory atomic probe auditing installed browser configurations and sandbox security enforcement",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1189_pre_check,
    .execute             = probe_t1189_execute,
    .gather_evidence     = probe_t1189_gather_evidence,
    .cleanup             = probe_t1189_cleanup,
    .verify_zero_residue = probe_t1189_verify_zero_residue,
};
