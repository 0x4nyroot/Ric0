/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.006 - Indicator Blocking Auditd and Driver Blocklist Audit Probe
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

static int probe_t1562_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\CI\\Config");
    uint32_t blocklist_val = 0;
    bool blocklist_present = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        "VulnerableDriverBlocklistEnable", &blocklist_val) == 0);
    const char *verdict = rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1562.006\",\"reg_status\":\"%s\","
             "\"dacl_write_blocked\":%s,\"driver_blocklist_configured\":%s,"
             "\"driver_blocklist_value\":%u,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st),
             (reg_st != RICO_PATH_WRITABLE) ? "true" : "false",
             blocklist_present ? "true" : "false",
             (unsigned int)blocklist_val,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1562.006 Windows CI/blocklist DACL audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    return rico_probe_exec_boundary_audit(
        ctx, "T1562.006", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        "/etc/audit/auditd.conf", "/etc/audit/rules.d");
#endif
}

static int probe_t1562_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "indicator_blocking_audit", "t1562-006-indicator-audit", ctx->telemetry_json);
}

static int probe_t1562_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_006 = {
    .plugin_id           = "plugin-mitre-t1562-006-indicator-blocking",
    .name                = "Indicator Blocking Auditd and Driver Blocklist Audit Probe",
    .technique_id        = "T1562.006",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows VulnerableDriverBlocklistEnable and Linux /etc/audit/auditd.conf write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_006_pre_check,
    .execute             = probe_t1562_006_execute,
    .gather_evidence     = probe_t1562_006_gather_evidence,
    .cleanup             = probe_t1562_006_cleanup,
    .verify_zero_residue = probe_t1562_006_verify_zero_residue,
};
