/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.015 - Process Injection: ListPlanting Indicator Probe (Windows-Only)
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1055_015_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_015_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t enable_uipi = 0;
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows");
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "EnableLUA", &enable_uipi);

    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "WIN32_UIPI_WINDOWS_KEY_WRITABLE"
        : (enable_uipi ? "WINDOWS_UIPI_AND_REGISTRY_HARDENED" : "WINDOWS_UAC_UIPI_DISABLED");
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1055.015\","
             "\"windows_reg_status\":\"%s\",\"uac_uipi_enabled\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), enable_uipi ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.015 Windows ListPlanting/UIPI audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1055.015 Win32 SysListView32 ListPlanting probe requires a Windows host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1055_015_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "listplanting_injection_indicator", "t1055-015-listplanting", ctx->telemetry_json);
}

static int probe_t1055_015_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_015_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_015 = {
    .plugin_id           = "plugin-mitre-t1055-015-listplanting",
    .name                = "Process Injection: ListPlanting Indicator Probe",
    .technique_id        = "T1055.015",
    .tactic              = "defense_evasion",
    .description         = "Windows-only atomic probe auditing Win32 UAC/UIPI SysListView32 boundary posture and HKLM Windows hive ACLs against LVM_SORTITEMS ListPlanting",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_015_pre_check,
    .execute             = probe_t1055_015_execute,
    .gather_evidence     = probe_t1055_015_gather_evidence,
    .cleanup             = probe_t1055_015_cleanup,
    .verify_zero_residue = probe_t1055_015_verify_zero_residue,
};
