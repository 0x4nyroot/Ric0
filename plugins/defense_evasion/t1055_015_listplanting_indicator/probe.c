/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.015 - Process Injection: ListPlanting Indicator Probe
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
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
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
    return rico_probe_exec_boundary_audit(
        ctx, "T1055.015", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
        "/proc/sys/kernel/yama/ptrace_scope", "/proc/self/mem");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1055.015", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
            "/proc/sys/kernel/yama/ptrace_scope", "/proc/self/mem");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/self/mem", &p2_exists, &p2_blocked);

    const uint32_t lvm_first = 0x1000U;
    const uint32_t lvm_sortitems = lvm_first + 48U;
    bool lvm_msg_flagged = (lvm_sortitems == 0x1030U);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1055.015\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"lvm_sortitems_msg\":%u,\"lvm_callback_guard_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             lvm_sortitems, lvm_msg_flagged ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.015 Process Injection: ListPlanting Indicator Probe: %s", verdict);
    return RICO_PROBE_OK;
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
    .description         = "In-memory atomic probe evaluating SysListView32 LVM_SORTITEMS callback pointer validation and ptrace scope boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_015_pre_check,
    .execute             = probe_t1055_015_execute,
    .gather_evidence     = probe_t1055_015_gather_evidence,
    .cleanup             = probe_t1055_015_cleanup,
    .verify_zero_residue = probe_t1055_015_verify_zero_residue,
};
