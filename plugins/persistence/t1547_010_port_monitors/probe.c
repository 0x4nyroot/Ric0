/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.010 - Boot or Logon Autostart Execution: Windows Print Port Monitors Audit Probe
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

static int probe_t1547_010_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (Windows-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_010_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors");
    char driver[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors\\Standard TCP/IP Port",
        "Driver", driver, sizeof(driver));
    uint32_t spooler_start = 0;
    bool spooler_ok = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Spooler",
        "Start", &spooler_start) == RICO_PROBE_OK);
    const char *verdict = (reg_st == RICO_PATH_WRITABLE) ? "PORT_MONITORS_REG_WRITABLE" : "PORT_MONITORS_BOUNDARY_INTACT";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.010\","
             "\"tcpip_mon_driver\":\"%s\",\"spooler_present\":%s,\"spooler_start\":%u,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             driver, spooler_ok ? "true" : "false", (unsigned int)spooler_start,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.010 Windows Print Port Monitors audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1547.010 targets Windows Print Spooler Port Monitors");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1547_010_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "port_monitors_audit", "t1547-010-port-monitors", ctx->telemetry_json);
}

static int probe_t1547_010_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_010_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_010 = {
    .plugin_id           = "plugin-mitre-t1547-010-port-monitors",
    .name                = "Boot or Logon Autostart Execution: Port Monitors Audit Probe",
    .technique_id        = "T1547.010",
    .tactic              = "persistence",
    .description         = "Windows-specific atomic probe auditing HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors registry ACLs and Spooler service state",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_010_pre_check,
    .execute             = probe_t1547_010_execute,
    .gather_evidence     = probe_t1547_010_gather_evidence,
    .cleanup             = probe_t1547_010_cleanup,
    .verify_zero_residue = probe_t1547_010_verify_zero_residue,
};
