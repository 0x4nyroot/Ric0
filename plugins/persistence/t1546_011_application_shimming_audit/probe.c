/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.011 - Event Triggered Execution: Windows Application Shimming SDB Audit Probe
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

static int probe_t1546_011_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Windows-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_011_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Custom");
    int sdb_files = 0, sdb_writable = 0;
    (void)rico_probe_scan_dir_directive("C:\\Windows\\AppPatch\\Custom", NULL, &sdb_files, &sdb_writable, NULL, NULL, 0);
    const char *verdict = (reg_st == RICO_PATH_WRITABLE || sdb_writable > 0)
        ? "APPCOMPAT_SHIM_WRITABLE_EXPOSURE"
        : ((sdb_files > 0) ? "CUSTOM_SDB_SHIMS_PRESENT" : "APPLICATION_SHIM_BOUNDARIES_INTACT");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.011\","
             "\"custom_sdb_files\":%d,\"custom_sdb_writable\":%d,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sdb_files, sdb_writable, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.011 Windows Application Shimming audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1546.011 targets Windows AppCompat SDB shimming");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1546_011_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "application_shimming_audit", "t1546-011-app-shimming", ctx->telemetry_json);
}

static int probe_t1546_011_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_011_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_011 = {
    .plugin_id           = "plugin-mitre-t1546-011-app-shimming",
    .name                = "Event Triggered Execution: Application Shimming SDB Audit Probe",
    .technique_id        = "T1546.011",
    .tactic              = "persistence",
    .description         = "Windows-specific atomic probe auditing AppCompatFlags\\Custom SDB registry entries and AppPatch\\Custom file DAC boundaries",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_011_pre_check,
    .execute             = probe_t1546_011_execute,
    .gather_evidence     = probe_t1546_011_gather_evidence,
    .cleanup             = probe_t1546_011_cleanup,
    .verify_zero_residue = probe_t1546_011_verify_zero_residue,
};
