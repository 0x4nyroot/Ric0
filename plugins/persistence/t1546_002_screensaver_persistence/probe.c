/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.002 - Screensaver Persistence Registry and Path Audit Probe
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
#include <sys/stat.h>
#include <sys/types.h>

#include "rico_probe.h"

static int probe_t1546_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool etc_xdg_protected = (access("/etc/xdg", W_OK) != 0);
    bool xscreensaver_protected = (access("/usr/bin/xscreensaver", W_OK) != 0);

    const char *verdict = (etc_xdg_protected && xscreensaver_protected) ?
                          "SCREENSAVER_CONFIG_WRITE_PROTECTED" : "SCREENSAVER_PATH_WRITABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"etc_xdg_write_protected\":%s,\"screensaver_binary_protected\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             etc_xdg_protected ? "true" : "false", xscreensaver_protected ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Screensaver persistence audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1546_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "screensaver_persistence_evidence", "screensaver-acl", ctx->telemetry_json);
}

static int probe_t1546_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_002 = {
    .plugin_id           = "plugin-mitre-t1546-002-screensaver-persistence",
    .name                = "Screensaver Persistence Registry and Path Audit Probe",
    .technique_id        = "T1546.002",
    .tactic              = "persistence",
    .description         = "In-memory atomic probe auditing screensaver executable configuration permissions and autostart paths",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_002_pre_check,
    .execute             = probe_t1546_002_execute,
    .gather_evidence     = probe_t1546_002_gather_evidence,
    .cleanup             = probe_t1546_002_cleanup,
    .verify_zero_residue = probe_t1546_002_verify_zero_residue,
};
