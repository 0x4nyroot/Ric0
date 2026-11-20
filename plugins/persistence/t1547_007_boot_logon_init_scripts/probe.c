/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.007 - Boot or Logon Autostart Execution: macOS Re-opened Applications Audit Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1547_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (macOS-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/Library/Preferences/com.apple.loginwindow.plist", &p1_exists, &p1_blocked);

    const char *home = getenv("HOME");
    char byhost_dir[512] = {0};
    int byhost_files = 0, byhost_writable = 0;
    bool tal_found = false;
    if (home && home[0] == '/') {
        snprintf(byhost_dir, sizeof(byhost_dir), "%s/Library/Preferences/ByHost", home);
        (void)rico_probe_scan_dir_directive(byhost_dir, "TALAppsToRelaunch", &byhost_files, &byhost_writable, &tal_found, NULL, 0);
    }

    const char *verdict = ((p1_exists && !p1_blocked)) ? "LOGINWINDOW_PLIST_WRITABLE" :
                          (tal_found ? "REOPEN_STATE_TAL_PLIST_ACTIVE" : "REOPENED_APPS_BOUNDARY_INTACT");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1547.007\","
             "\"byhost_files\":%d,\"byhost_writable\":%d,\"tal_plist_found\":%s,"
             "\"path1_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             byhost_files, byhost_writable, tal_found ? "true" : "false",
             rico_probe_path_status_str(st1), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.007 macOS Re-opened Applications audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1547.007 targets macOS Loginwindow Re-opened Applications");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1547_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "reopened_applications_audit", "t1547-007-reopened-apps", ctx->telemetry_json);
}

static int probe_t1547_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_007 = {
    .plugin_id           = "plugin-mitre-t1547-007-reopened-applications",
    .name                = "Boot or Logon Autostart Execution: Re-opened Applications Audit Probe",
    .technique_id        = "T1547.007",
    .tactic              = "persistence",
    .description         = "macOS-specific atomic probe auditing com.apple.loginwindow.plist and ~/Library/Preferences/ByHost TAL relaunch state",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_007_pre_check,
    .execute             = probe_t1547_007_execute,
    .gather_evidence     = probe_t1547_007_gather_evidence,
    .cleanup             = probe_t1547_007_cleanup,
    .verify_zero_residue = probe_t1547_007_verify_zero_residue,
};
