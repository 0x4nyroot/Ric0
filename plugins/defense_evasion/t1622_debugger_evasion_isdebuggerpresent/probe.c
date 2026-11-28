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
    BOOL is_dbg = IsDebuggerPresent();
    BOOL rem_dbg = FALSE;
    (void)CheckRemoteDebuggerPresent(GetCurrentProcess(), &rem_dbg);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug");
    const char *verdict = (is_dbg || rem_dbg)
        ? "DEBUGGER_ATTACHED_DETECTED"
        : (reg_st == RICO_PATH_WRITABLE ? "AEDEBUG_REG_WRITABLE" : "NO_DEBUGGER_ATTACHED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1622\","
             "\"is_debugger_present\":%s,\"remote_debugger_present\":%s,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             is_dbg ? "true" : "false", rem_dbg ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1622 Windows debugger audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/self/status", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &p2_exists, &p2_blocked);

    long tracer_pid = 0;
    size_t sampled = 0;
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp) != NULL) {
            sampled += strlen(line);
            if (strncmp(line, "TracerPid:", 10) == 0) {
                tracer_pid = strtol(line + 10, NULL, 10);
                break;
            }
        }
        fclose(fp);
        rico_probe_secure_zero(line, sizeof(line));
    }

    int ptrace_scope = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope", &ptrace_scope);

    const char *verdict;
    if (tracer_pid > 0) {
        verdict = "DEBUGGER_ATTACHED_DETECTED";
    } else if (ptrace_scope == 0) {
        verdict = "PTRACE_UNRESTRICTED_DEBUG_SURFACE";
    } else if ((p2_exists && !p2_blocked)) {
        verdict = "YAMA_SYSCTL_WRITABLE_EXPOSURE";
    } else {
        verdict = "NO_DEBUGGER_PTRACE_HARDENED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1622\",\"tracer_pid\":%ld,\"debugger_attached\":%s,"
             "\"yama_ptrace_scope\":%d,\"status_bytes_sampled\":%zu,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             tracer_pid, (tracer_pid > 0) ? "true" : "false",
             ptrace_scope, sampled,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1622 Debugger evasion audit (TracerPid=%ld, ptrace_scope=%d): %s",
             tracer_pid, ptrace_scope, verdict);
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
    .description         = "Empirical probe parsing /proc/self/status TracerPid, Yama ptrace_scope sysctl, and Windows IsDebuggerPresent APIs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1622_pre_check,
    .execute             = probe_t1622_execute,
    .gather_evidence     = probe_t1622_gather_evidence,
    .cleanup             = probe_t1622_cleanup,
    .verify_zero_residue = probe_t1622_verify_zero_residue,
};
