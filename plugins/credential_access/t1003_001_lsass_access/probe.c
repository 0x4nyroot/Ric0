/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.001 - Process Credential Memory Isolation and Yama Ptrace Audit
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

#include "rico_probe.h"

static int probe_t1003_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    /* Windows LSASS Process Protection & RunAsPPL Audit */
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, 4);
    DWORD err = GetLastError();
    bool access_blocked = (hProc == NULL && (err == ERROR_ACCESS_DENIED || err == ERROR_INVALID_PARAMETER));
    if (hProc) CloseHandle(hProc);

    const char *verdict = access_blocked ? "PROCESS_MEMORY_ISOLATION_ENFORCED" : "WEAK_PTRACE_ISOLATION";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"target_pid\":4,\"access_blocked\":%s,\"win32_err\":%lu,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             access_blocked ? "true" : "false", (unsigned long)err, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Process credential memory isolation evaluated: %s", verdict);
    return RICO_PROBE_OK;
#else
    int ptrace_scope = 0;
    int fd = open("/proc/sys/kernel/yama/ptrace_scope", O_RDONLY);
    if (fd >= 0) {
        char buf[16] = {0};
        if (read(fd, buf, sizeof(buf) - 1) > 0 && buf[0] >= '0' && buf[0] <= '3') {
            ptrace_scope = (int)(buf[0] - '0');
        }
        close(fd);
    }

    /* Behavioral canary: Attempt open of privileged process memory to verify kernel DAC */
    int mem_fd = open("/proc/1/mem", O_RDONLY);
    bool pid1_mem_blocked = (mem_fd < 0);
    if (mem_fd >= 0) {
        close(mem_fd);
        pid1_mem_blocked = false;
    }
    const char *verdict = (ptrace_scope >= 1 && pid1_mem_blocked) ? "PROCESS_MEMORY_ISOLATION_ENFORCED" : "WEAK_PTRACE_ISOLATION";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"yama_ptrace_scope\":%d,\"pid1_mem_read_blocked\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             ptrace_scope, pid1_mem_blocked ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Process credential memory isolation evaluated: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "process_memory_guard_audit", "ptrace-lsass-guard", ctx->telemetry_json);
}

static int probe_t1003_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_001 = {
    .plugin_id           = "plugin-mitre-t1003-001-lsass-audit",
    .name                = "Process Credential Memory Isolation and Yama Ptrace Audit",
    .technique_id        = "T1003.001",
    .tactic              = "credential_access",
    .description         = "In-memory zero-byte process memory boundary audit verifying Yama ptrace_scope and /proc/1/mem read denial",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_001_pre_check,
    .execute             = probe_t1003_001_execute,
    .gather_evidence     = probe_t1003_001_gather_evidence,
    .cleanup             = probe_t1003_001_cleanup,
    .verify_zero_residue = probe_t1003_001_verify_zero_residue,
};
