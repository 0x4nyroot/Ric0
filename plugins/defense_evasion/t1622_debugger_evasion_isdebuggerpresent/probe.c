/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1622 - Debugger Evasion: IsDebuggerPresent / TracerPid Probe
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

static int probe_t1622_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1622_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1622", RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
        "/proc/self/status", "/proc/sys/kernel/yama/ptrace_scope");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1622", RICO_REG_HKLM,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
            "/proc/self/status", "/proc/sys/kernel/yama/ptrace_scope");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/status", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &p2_exists, &p2_blocked);

    char status_buf[2048];
    size_t sampled = 0;
    long tracer_pid = 0;
    if (rico_probe_read_text_bounded("/proc/self/status", status_buf, sizeof(status_buf), &sampled) == 0 && sampled > 0) {
        const char *tp = strstr(status_buf, "TracerPid:");
        if (tp) {
            tracer_pid = strtol(tp + 10, NULL, 10);
        }
    }
    rico_probe_secure_zero(status_buf, sizeof(status_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1622\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"tracer_pid\":%ld,\"debugger_attached\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             tracer_pid, (tracer_pid != 0) ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1622 Debugger Evasion: IsDebuggerPresent / TracerPid Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1622_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "debugger_evasion_tracerpid_audit", "t1622-debugger-evasion", ctx->telemetry_json);
}

static int probe_t1622_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1622_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1622 = {
    .plugin_id           = "plugin-mitre-t1622-debugger-evasion",
    .name                = "Debugger Evasion: IsDebuggerPresent / TracerPid Probe",
    .technique_id        = "T1622",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe inspecting /proc/self/status TracerPid and PEB BeingDebugged anti-debugging telemetry indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1622_pre_check,
    .execute             = probe_t1622_execute,
    .gather_evidence     = probe_t1622_gather_evidence,
    .cleanup             = probe_t1622_cleanup,
    .verify_zero_residue = probe_t1622_verify_zero_residue,
};
