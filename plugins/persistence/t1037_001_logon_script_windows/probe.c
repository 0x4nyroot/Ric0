/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1037.001 - Boot or Logon Initialization Scripts: Logon Script Windows Probe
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

static int probe_t1037_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1037_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char raw_logon[256] = {0}, raw_userinit[256] = {0};
    char logon_script[256] = {0}, userinit_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKCU, "Environment", "UserInitMprLogonScript",
                                  raw_logon, sizeof(raw_logon));
    (void)rico_probe_read_reg_str(RICO_REG_HKLM,
                                  "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                                  "Userinit", raw_userinit, sizeof(raw_userinit));
    rico_probe_sanitize_json_ascii(raw_logon, logon_script, sizeof(logon_script));
    rico_probe_sanitize_json_ascii(raw_userinit, userinit_val, sizeof(userinit_val));

    rico_probe_path_status_t env_st = rico_probe_audit_reg_write(RICO_REG_HKCU, "Environment");

    bool gp_exists = false, gp_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(
        "C:\\Windows\\System32\\GroupPolicy\\User\\Scripts\\Logon", &gp_exists, &gp_blocked);

    const char *verdict;
    if (raw_logon[0] != '\0') {
        verdict = "USERINIT_MPR_LOGON_SCRIPT_PRESENT";
    } else if ((gp_exists && !gp_blocked)) {
        verdict = "GPO_LOGON_SCRIPT_DIR_WRITABLE";
    } else {
        verdict = "WINDOWS_LOGON_SCRIPT_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1037.001\","
             "\"userinit_mpr_logon_script\":\"%s\",\"winlogon_userinit\":\"%s\","
             "\"hkcu_env_writable\":%s,\"gp_logon_dir_status\":\"%s\","
             "\"gp_logon_dir_exists\":%s,\"gp_logon_dir_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             logon_script, userinit_val,
             (env_st == RICO_PATH_WRITABLE) ? "true" : "false",
             rico_probe_path_status_str(st1),
             gp_exists ? "true" : "false", gp_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1037.001 Windows logon script audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1037.001 Windows Logon Script probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1037_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "logon_script_windows_audit", "t1037-001-logon-script-win", ctx->telemetry_json);
}

static int probe_t1037_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1037_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1037_001 = {
    .plugin_id           = "plugin-mitre-t1037-001-logon-script-windows",
    .name                = "Boot or Logon Initialization Scripts: Logon Script Windows Probe",
    .technique_id        = "T1037.001",
    .tactic              = "persistence",
    .description         = "Windows-only atomic probe reading HKCU\\Environment\\UserInitMprLogonScript, Winlogon Userinit, and GPO Logon script directory write permissions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1037_001_pre_check,
    .execute             = probe_t1037_001_execute,
    .gather_evidence     = probe_t1037_001_gather_evidence,
    .cleanup             = probe_t1037_001_cleanup,
    .verify_zero_residue = probe_t1037_001_verify_zero_residue,
};
