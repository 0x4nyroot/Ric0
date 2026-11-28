/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1529 - System Shutdown or Reboot SysRq and Power Guardrail Probe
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

static int probe_t1529_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1529_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t shutdown_no_logon = 0;
    bool has_shut = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "shutdownwithoutlogon",
        &shutdown_no_logon) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
    const char *verdict = (has_shut && shutdown_no_logon == 0) ? "SHUTDOWN_WITHOUT_LOGON_BLOCKED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1529\","
             "\"shutdown_without_logon_present\":%s,\"shutdown_without_logon\":%u,"
             "\"system_policy_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_shut ? "true" : "false", (unsigned int)shutdown_no_logon,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1529 Windows shutdown policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sysrq-trigger", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/kernel/ctrl-alt-del", &p2_exists, &p2_blocked);

    int sysrq_mask = -1;
    int cad_val = -1;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/kernel/sysrq", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        sysrq_mask = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/kernel/ctrl-alt-del", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        cad_val = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1529\",\"sysrq_trigger_status\":\"%s\",\"ctrl_alt_del_status\":\"%s\","
             "\"kernel_sysrq_mask\":%d,\"ctrl_alt_del_val\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             sysrq_mask, cad_val,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1529 System shutdown/reboot SysRq guardrail audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1529_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "shutdown_reboot_guardrail_audit", "t1529-shutdown-audit", ctx->telemetry_json);
}

static int probe_t1529_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1529_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1529 = {
    .plugin_id           = "plugin-mitre-t1529-shutdown-reboot-audit",
    .name                = "System Shutdown or Reboot SysRq and Power Guardrail Probe",
    .technique_id        = "T1529",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing Linux /proc/sysrq-trigger + kernel.ctrl-alt-del write blocks and Windows shutdownwithoutlogon policy",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1529_pre_check,
    .execute             = probe_t1529_execute,
    .gather_evidence     = probe_t1529_gather_evidence,
    .cleanup             = probe_t1529_cleanup,
    .verify_zero_residue = probe_t1529_verify_zero_residue,
};
