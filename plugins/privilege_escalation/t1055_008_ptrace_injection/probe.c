/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.008 - Ptrace System Call Injection Audit Probe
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
#include <stdbool.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/prctl.h>
#endif

#include "rico_probe.h"

static int probe_t1055_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    BOOL dbg = IsDebuggerPresent();
    const char *verdict = dbg ? "DEBUGGER_ATTACHED" : "DEBUGGER_NOT_PRESENT";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1055.008\",\"debugger_present\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             dbg ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.008 Windows debug state audit completed: %s", verdict);
    return RICO_PROBE_OK;
#else
    int cap_ptrace_bound = prctl(23 /* PR_CAPBSET_READ */, 19 /* CAP_SYS_PTRACE */, 0, 0, 0);
    int ptrace_scope = -1;
    int fd = open("/proc/sys/kernel/yama/ptrace_scope", O_RDONLY);
    if (fd >= 0) {
        char buf[16] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            ptrace_scope = atoi(buf);
        }
    }
    const char *verdict = (ptrace_scope >= 1) ? "YAMA_PTRACE_RESTRICTED" : "YAMA_PTRACE_AUDITED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1055.008\",\"yama_ptrace_scope\":%d,\"cap_sys_ptrace_bounded\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ptrace_scope, cap_ptrace_bound, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.008 validation probe completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ptrace_injection_audit", "t1055-008-ptrace-audit", ctx->telemetry_json);
}

static int probe_t1055_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_008 = {
    .plugin_id           = "plugin-mitre-t1055-008-ptrace-injection",
    .name                = "Ptrace System Call Injection Audit Probe",
    .technique_id        = "T1055.008",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe inspecting kernel Yama ptrace_scope enforcement and CAP_SYS_PTRACE bounding set posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_008_pre_check,
    .execute             = probe_t1055_008_execute,
    .gather_evidence     = probe_t1055_008_gather_evidence,
    .cleanup             = probe_t1055_008_cleanup,
    .verify_zero_residue = probe_t1055_008_verify_zero_residue,
};
