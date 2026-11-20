/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.010 - Hijack Execution Flow: Services File Permissions Weakness Audit Probe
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

static int probe_t1574_010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    int drv_files = 0, drv_writable = 0;
    char first_w[128] = {0};
    (void)rico_probe_scan_dir_directive("C:\\Windows\\System32\\drivers", NULL, &drv_files, &drv_writable, NULL, first_w, sizeof(first_w));
    char safe_w[128] = {0};
    rico_probe_sanitize_json_ascii(first_w, safe_w, sizeof(safe_w));
    const char *verdict = (drv_writable > 0) ? "WINDOWS_DRIVER_BINARY_WRITABLE" : "WINDOWS_SERVICE_FILES_HARDENED";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.010\","
             "\"drivers_scanned\":%d,\"drivers_writable\":%d,\"first_writable\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             drv_files, drv_writable, safe_w, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.010 Windows service binary permissions audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/systemd/system", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/init.d", &p2_exists, &p2_blocked);

    int sd_files = 0, sd_writable = 0, initd_files = 0, initd_writable = 0, libsd_files = 0, libsd_writable = 0;
    char first_w[128] = {0};
    (void)rico_probe_scan_dir_directive("/etc/systemd/system", NULL, &sd_files, &sd_writable, NULL, first_w, sizeof(first_w));
    (void)rico_probe_scan_dir_directive("/etc/init.d", NULL, &initd_files, &initd_writable, NULL, NULL, 0);
    (void)rico_probe_scan_dir_directive("/lib/systemd/system", NULL, &libsd_files, &libsd_writable, NULL, NULL, 0);

    int total_writable = sd_writable + initd_writable + libsd_writable;
    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || total_writable > 0)
        ? "SERVICE_DEFINITION_WRITABLE_WEAKNESS"
        : "SERVICES_FILE_PERMISSIONS_HARDENED";

    char safe_w[128] = {0};
    rico_probe_sanitize_json_ascii(first_w, safe_w, sizeof(safe_w));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.010\",\"systemd_files\":%d,\"systemd_writable\":%d,"
             "\"initd_files\":%d,\"initd_writable\":%d,\"lib_systemd_files\":%d,\"lib_systemd_writable\":%d,"
             "\"first_writable\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sd_files, sd_writable, initd_files, initd_writable, libsd_files, libsd_writable,
             safe_w,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1574.010 Service permissions audit (scanned=%d, writable=%d): %s",
             sd_files + initd_files + libsd_files, total_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "services_file_permissions_audit", "t1574-010-services-file-permissions", ctx->telemetry_json);
}

static int probe_t1574_010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_010 = {
    .plugin_id           = "plugin-mitre-t1574-010-services-file-permissions",
    .name                = "Hijack Execution Flow: Services File Permissions Weakness Probe",
    .technique_id        = "T1574.010",
    .tactic              = "privilege_escalation",
    .description         = "Empirical probe scanning every service unit/script inside /etc/systemd/system, /lib/systemd/system, and /etc/init.d for writeability",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_010_pre_check,
    .execute             = probe_t1574_010_execute,
    .gather_evidence     = probe_t1574_010_gather_evidence,
    .cleanup             = probe_t1574_010_cleanup,
    .verify_zero_residue = probe_t1574_010_verify_zero_residue,
};
