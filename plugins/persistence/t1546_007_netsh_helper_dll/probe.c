/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.007 - Event Triggered Execution: Windows Netsh Helper DLL Boundary Probe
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

static int probe_t1546_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Windows-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\NetSh");
    char helper_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\NetSh", "ifmon", helper_val, sizeof(helper_val));
    const char *bins[] = { "netsh.exe" };
    char found_bin[256] = {0};
    bool netsh_present = (rico_probe_check_bin_in_path(bins, 1, found_bin, sizeof(found_bin)) == RICO_PROBE_OK);
    const char *verdict = (reg_st == RICO_PATH_WRITABLE) ? "NETSH_REG_WRITABLE_HIJACK_RISK" : "NETSH_HELPER_BOUNDARY_INTACT";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1546.007\","
             "\"netsh_present\":%s,\"ifmon_dll\":\"%s\",\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             netsh_present ? "true" : "false", helper_val,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.007 Windows Netsh Helper DLL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1546.007 targets Windows Netsh Helper DLL persistence");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1546_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "netsh_helper_dll_audit", "t1546-007-netsh-helper", ctx->telemetry_json);
}

static int probe_t1546_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_007 = {
    .plugin_id           = "plugin-mitre-t1546-007-netsh-helper",
    .name                = "Event Triggered Execution: Netsh Helper DLL Boundary Probe",
    .technique_id        = "T1546.007",
    .tactic              = "persistence",
    .description         = "Windows-specific atomic probe auditing HKLM\\SOFTWARE\\Microsoft\\NetSh helper DLL registration and write ACLs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_007_pre_check,
    .execute             = probe_t1546_007_execute,
    .gather_evidence     = probe_t1546_007_gather_evidence,
    .cleanup             = probe_t1546_007_cleanup,
    .verify_zero_residue = probe_t1546_007_verify_zero_residue,
};
