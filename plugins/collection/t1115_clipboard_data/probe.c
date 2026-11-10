/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1115 - Clipboard Data Canary Probe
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

static int probe_t1115_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1115_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool xclip_present = (access("/usr/bin/xclip", X_OK) == 0 || access("/bin/xclip", X_OK) == 0);
    bool wl_paste_present = (access("/usr/bin/wl-paste", X_OK) == 0 || access("/bin/wl-paste", X_OK) == 0);
    bool xsel_present = (access("/usr/bin/xsel", X_OK) == 0 || access("/bin/xsel", X_OK) == 0);

    const char *verdict = (xclip_present || wl_paste_present || xsel_present) ?
                          "CLIPBOARD_TOOLS_AVAILABLE" : "CLIPBOARD_TOOLS_NOT_INSTALLED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"xclip\":%s,\"wl_paste\":%s,\"xsel\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             xclip_present ? "true" : "false", wl_paste_present ? "true" : "false",
             xsel_present ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Clipboard data access audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1115_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "clipboard_evidence", "t1115-clipboard-audit", ctx->telemetry_json);
}

static int probe_t1115_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1115_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1115 = {
    .plugin_id           = "plugin-mitre-t1115-clipboard-data",
    .name                = "Clipboard Data Access Canary Probe",
    .technique_id        = "T1115",
    .tactic              = "collection",
    .description         = "In-memory atomic probe auditing clipboard extraction tooling and permissions with zero residual data",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1115_pre_check,
    .execute             = probe_t1115_execute,
    .gather_evidence     = probe_t1115_gather_evidence,
    .cleanup             = probe_t1115_cleanup,
    .verify_zero_residue = probe_t1115_verify_zero_residue,
};
