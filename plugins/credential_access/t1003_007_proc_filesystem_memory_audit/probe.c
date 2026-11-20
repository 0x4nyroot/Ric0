/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.007 - OS Credential Dumping: /proc Filesystem Memory & Ptrace Scope Audit Probe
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
#if !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#endif

#include "rico_probe.h"

static int probe_t1003_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    snprintf(ctx->message, sizeof(ctx->message), "T1003.007 targets Linux /proc filesystem memory; unsupported on Windows");
    return RICO_PROBE_ERR_PRECHECK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/kernel/yama/ptrace_scope", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/1/mem", &p2_exists, &p2_blocked);

    int ptrace_scope = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope", &ptrace_scope);

    bool pid1_mem_readable = false;
    int mfd = open("/proc/1/mem", O_RDONLY);
    if (mfd >= 0) {
        pid1_mem_readable = true;
        close(mfd);
    }

    bool pid1_env_readable = false;
    int efd = open("/proc/1/environ", O_RDONLY);
    if (efd >= 0) {
        pid1_env_readable = true;
        close(efd);
    }

    const char *verdict;
    if (pid1_mem_readable || pid1_env_readable) {
        verdict = "PROC_PID1_MEMORY_READABLE_EXPOSURE";
    } else if (ptrace_scope == 0) {
        verdict = "YAMA_PTRACE_UNRESTRICTED_EXPOSURE";
    } else if ((p1_exists && !p1_blocked)) {
        verdict = "PTRACE_SYSCTL_WRITABLE_EXPOSURE";
    } else {
        verdict = "PROC_MEMORY_ACCESS_RESTRICTED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1003.007\",\"yama_ptrace_scope\":%d,"
             "\"pid1_mem_readable\":%s,\"pid1_environ_readable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ptrace_scope,
             pid1_mem_readable ? "true" : "false", pid1_env_readable ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1003.007 /proc memory audit (ptrace_scope=%d, pid1_mem=%s): %s",
             ptrace_scope, pid1_mem_readable ? "readable" : "blocked", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "proc_filesystem_memory_audit", "t1003-007-proc-mem", ctx->telemetry_json);
}

static int probe_t1003_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_007 = {
    .plugin_id           = "plugin-mitre-t1003-007-proc-filesystem-mem",
    .name                = "OS Credential Dumping: Proc Filesystem Memory Audit Probe",
    .technique_id        = "T1003.007",
    .tactic              = "credential_access",
    .description         = "Empirical Linux probe checking Yama ptrace_scope and testing read access boundaries against /proc/1/mem and /proc/1/environ",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_007_pre_check,
    .execute             = probe_t1003_007_execute,
    .gather_evidence     = probe_t1003_007_gather_evidence,
    .cleanup             = probe_t1003_007_cleanup,
    .verify_zero_residue = probe_t1003_007_verify_zero_residue,
};
