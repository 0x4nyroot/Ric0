/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1037.005 - Boot or Logon Initialization Scripts: Startup Items Probe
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

static int probe_t1037_005_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1037_005_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    snprintf(ctx->message, sizeof(ctx->message),
             "T1037.005 Startup Items probe is scoped to Linux and macOS hosts");
    return RICO_PROBE_ERR_PRECHECK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/init.d", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/Library/StartupItems", &p2_exists, &p2_blocked);

    int initd_files = 0, initd_writable = 0;
    int mac_files = 0, mac_writable = 0;
    char first_writable[128] = {0};

    (void)rico_probe_scan_dir_directive("/etc/init.d", NULL, &initd_files, &initd_writable, NULL, first_writable, sizeof(first_writable));
    (void)rico_probe_scan_dir_directive("/Library/StartupItems", NULL, &mac_files, &mac_writable, NULL,
                                        first_writable[0] ? NULL : first_writable, first_writable[0] ? 0 : sizeof(first_writable));

    int total_writable = initd_writable + mac_writable;
    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || total_writable > 0)
        ? "STARTUP_ITEMS_WRITABLE_WEAKNESS"
        : "STARTUP_ITEMS_BOUNDARIES_HARDENED";

    char safe_writable[128] = {0};
    rico_probe_sanitize_json_ascii(first_writable, safe_writable, sizeof(safe_writable));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1037.005\",\"initd_entries\":%d,\"initd_writable\":%d,"
             "\"macos_startup_items_entries\":%d,\"macos_startup_items_writable\":%d,"
             "\"first_writable\":\"%s\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             initd_files, initd_writable, mac_files, mac_writable, safe_writable,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1037.005 Startup items audit (/etc/init.d=%d, writable=%d): %s",
             initd_files + mac_files, total_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1037_005_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "startup_items_persistence_audit", "t1037-005-startup-items", ctx->telemetry_json);
}

static int probe_t1037_005_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1037_005_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1037_005 = {
    .plugin_id           = "plugin-mitre-t1037-005-startup-items-linux",
    .name                = "Boot or Logon Initialization Scripts: Startup Items Probe",
    .technique_id        = "T1037.005",
    .tactic              = "persistence",
    .description         = "POSIX atomic probe auditing /etc/init.d and /Library/StartupItems directory and entry write permissions against startup item persistence",
    .version             = "1.0.0",
    .supported_platforms = (rico_probe_platform_t)(RICO_PLATFORM_LINUX | RICO_PLATFORM_MACOS),
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1037_005_pre_check,
    .execute             = probe_t1037_005_execute,
    .gather_evidence     = probe_t1037_005_gather_evidence,
    .cleanup             = probe_t1037_005_cleanup,
    .verify_zero_residue = probe_t1037_005_verify_zero_residue,
};
