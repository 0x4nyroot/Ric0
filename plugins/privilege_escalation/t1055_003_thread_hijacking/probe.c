/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.003 - Thread Execution Hijacking Ptrace Scope Audit Probe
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

static int probe_t1055_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx,
        "T1055.003",
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Kernel",
        NULL,
        NULL
    );
#else
    bool task_exists = false, task_blocked = false;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/1/task", &task_exists, &task_blocked);
    bool yama_exists = false, yama_blocked = false;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &yama_exists, &yama_blocked);

    int ptrace_scope = -1;
    char ybuf[32];
    size_t ylen = 0;
    if (rico_probe_read_text_bounded("/proc/sys/kernel/yama/ptrace_scope", ybuf, sizeof(ybuf), &ylen) == RICO_PROBE_OK && ylen > 0) {
        ptrace_scope = atoi(ybuf);
        rico_probe_secure_zero(ybuf, sizeof(ybuf));
    }

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    if (st1 != RICO_PATH_WRITABLE && st2 != RICO_PATH_WRITABLE) {
        verdict = (ptrace_scope >= 1) ? "YAMA_PTRACE_RESTRICTED" : "KERNEL_AND_DAC_POSTURE_AUDITED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"linux\",\"technique_id\":\"T1055.003\",\"ptrace_scope\":%d,\"proc1_task_status\":\"%s\",\"yama_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ptrace_scope,
             rico_probe_path_status_str(st1),
             rico_probe_path_status_str(st2),
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1055.003 thread hijack boundary audit completed: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1055_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "thread_hijack_audit", "t1055-003-thread-audit", ctx->telemetry_json);
}

static int probe_t1055_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_003 = {
    .plugin_id           = "plugin-mitre-t1055-003-thread-hijack",
    .name                = "Thread Execution Hijacking Ptrace Scope Audit Probe",
    .technique_id        = "T1055.003",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Yama ptrace_scope thread attach restrictions and /proc/1/task isolation",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_003_pre_check,
    .execute             = probe_t1055_003_execute,
    .gather_evidence     = probe_t1055_003_gather_evidence,
    .cleanup             = probe_t1055_003_cleanup,
    .verify_zero_residue = probe_t1055_003_verify_zero_residue,
};
