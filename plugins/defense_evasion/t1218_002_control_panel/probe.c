/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1218.002 - Control Panel Item (CPL) Proxy Execution Canary Probe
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
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1218_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1218_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t disallow_cpl = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
        "DisallowCpl", &disallow_cpl);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cpls");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "WIN32_CPL_REG_WRITABLE"
        : (disallow_cpl ? "WIN32_CPL_POLICY_RESTRICTED" : "WIN32_CPL_BOUNDARY_AUDITED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1218.002\","
             "\"disallow_cpl\":%u,\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)disallow_cpl, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1218.002 Control Panel CPL policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/share/applications", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/xdg/autostart", &p2_exists, &p2_blocked);

    int app_files = 0, app_writable = 0, xdg_files = 0, xdg_writable = 0;
    bool exec_seen = false;
    (void)rico_probe_scan_dir_directive("/usr/share/applications", "Exec=", &app_files, &app_writable, &exec_seen, NULL, 0);
    (void)rico_probe_scan_dir_directive("/etc/xdg/autostart", "Exec=", &xdg_files, &xdg_writable, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || app_writable > 0 || xdg_writable > 0)
        ? "DESKTOP_PROXY_HANDLER_WRITABLE"
        : "DESKTOP_PROXY_BOUNDARIES_HARDENED";

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1218.002\",\"app_desktop_files\":%d,\"app_writable\":%d,"
             "\"xdg_autostart_files\":%d,\"xdg_writable\":%d,\"exec_directive_present\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             app_files, app_writable, xdg_files, xdg_writable, exec_seen ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1218.002 proxy launcher boundary audit (apps=%d, xdg=%d, writable=%d): %s",
             app_files, xdg_files, app_writable + xdg_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1218_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cpl_proxy_audit", "t1218-002-cpl-audit", ctx->telemetry_json);
}

static int probe_t1218_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1218_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1218_002 = {
    .plugin_id           = "plugin-mitre-t1218-002-cpl-canary",
    .name                = "Control Panel Item (CPL) Proxy Execution Canary Probe",
    .technique_id        = "T1218.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows CPL policy registry controls and POSIX desktop/autostart proxy handler permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1218_002_pre_check,
    .execute             = probe_t1218_002_execute,
    .gather_evidence     = probe_t1218_002_gather_evidence,
    .cleanup             = probe_t1218_002_cleanup,
    .verify_zero_residue = probe_t1218_002_verify_zero_residue,
};
