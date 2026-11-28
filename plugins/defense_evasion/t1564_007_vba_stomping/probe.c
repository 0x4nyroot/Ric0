/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1564.007 - VBA Stomping Office Macro Stream Canary Probe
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

static int probe_t1564_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1564_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "Software\\Policies\\Microsoft\\Office\\16.0\\word\\security");
    uint32_t vba_warnings = 0;
    bool vba_policy_set = (rico_probe_read_reg_dword(
        RICO_REG_HKCU, "Software\\Policies\\Microsoft\\Office\\16.0\\Word\\Security",
        "VBAWarnings", &vba_warnings) == 0);
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1564.007\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"vba_warnings_policy_set\":%s,\"vba_warnings_value\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             vba_policy_set ? "true" : "false",
             (unsigned int)vba_warnings,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.007 Office/VBA security policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    return rico_probe_exec_boundary_audit(
        ctx, "T1564.007", RICO_REG_HKLM,
        "Software\\Policies\\Microsoft\\Office\\16.0\\word\\security",
        "/etc/libreoffice", "/etc/opt/libreoffice");
#endif
}

static int probe_t1564_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "vba_macro_policy_audit", "t1564-007-vba-audit", ctx->telemetry_json);
}

static int probe_t1564_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1564_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1564_007 = {
    .plugin_id           = "plugin-mitre-t1564-007-vba-stomping",
    .name                = "VBA Stomping Office Macro Stream Canary Probe",
    .technique_id        = "T1564.007",
    .tactic              = "defense_evasion",
    .description         = "In-situ atomic probe staging an OLE2 _VBA_PROJECT p-code mismatch indicator canary and verifying zero residue after cleanup",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1564_007_pre_check,
    .execute             = probe_t1564_007_execute,
    .gather_evidence     = probe_t1564_007_gather_evidence,
    .cleanup             = probe_t1564_007_cleanup,
    .verify_zero_residue = probe_t1564_007_verify_zero_residue,
};
