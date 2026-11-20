/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1647 - Plist File Modification Boundary Probe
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

static int probe_t1647_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1647_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/Library/Preferences", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/Library/LaunchDaemons", &p2_exists, &p2_blocked);

    int pref_files = 0, pref_writable = 0, daemon_files = 0, daemon_writable = 0;
    bool run_at_load = false;
    char first_match[128] = {0};
    (void)rico_probe_scan_dir_directive("/Library/Preferences", "bplist00", &pref_files, &pref_writable, NULL, NULL, 0);
    (void)rico_probe_scan_dir_directive("/Library/LaunchDaemons", "RunAtLoad", &daemon_files, &daemon_writable, &run_at_load, first_match, sizeof(first_match));

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || pref_writable > 0 || daemon_writable > 0)
        ? "MACOS_PLIST_DIR_WRITABLE_WEAKNESS"
        : "MACOS_PLIST_BOUNDARIES_HARDENED";

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1647\","
             "\"preferences_files\":%d,\"preferences_writable\":%d,"
             "\"launch_daemons_files\":%d,\"launch_daemons_writable\":%d,"
             "\"run_at_load_detected\":%s,\"first_match\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             pref_files, pref_writable, daemon_files, daemon_writable,
             run_at_load ? "true" : "false", first_match,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1647 macOS Plist boundary audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1647 macOS Plist Modification probe requires a macOS host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1647_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "plist_file_modification_audit", "t1647-plist-modification", ctx->telemetry_json);
}

static int probe_t1647_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1647_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1647 = {
    .plugin_id           = "plugin-mitre-t1647-plist-modification",
    .name                = "Plist File Modification Boundary Probe",
    .technique_id        = "T1647",
    .tactic              = "defense_evasion",
    .description         = "macOS-only atomic probe auditing /Library/Preferences and /Library/LaunchDaemons .plist write boundaries and RunAtLoad directives",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1647_pre_check,
    .execute             = probe_t1647_execute,
    .gather_evidence     = probe_t1647_gather_evidence,
    .cleanup             = probe_t1647_cleanup,
    .verify_zero_residue = probe_t1647_verify_zero_residue,
};
