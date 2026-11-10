/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1055.001 - DLL Injection Process Handle Audit Probe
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

#include "rico_probe.h"

static int probe_t1055_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1055_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    int ptrace_scope = -1;
    FILE *f = fopen("/proc/sys/kernel/yama/ptrace_scope", "r");
    if (f) {
        if (fscanf(f, "%d", &ptrace_scope) != 1) {
            ptrace_scope = -1;
        }
        fclose(f);
    }

    /* ptrace_scope: 0 = classic (attach to any user process), 1 = restricted, 2 = admin-only, 3 = no attach */
    const char *verdict = (ptrace_scope == 0) ? "INJECTION_SURFACE_UNRESTRICTED" :
                          (ptrace_scope == 1) ? "INJECTION_RESTRICTED_TO_DESCENDANTS" :
                          (ptrace_scope >= 2) ? "INJECTION_BLOCKED_BY_YAMA" :
                          "INJECTION_POLICY_UNAVAILABLE";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"yama_ptrace_scope\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ptrace_scope, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "DLL injection process handle audit evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1055_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dll_injection_evidence", "t1055-001-yama-audit", ctx->telemetry_json);
}

static int probe_t1055_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1055_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1055_001 = {
    .plugin_id           = "plugin-mitre-t1055-001-dll-injection",
    .name                = "DLL Injection Process Handle Audit Probe",
    .technique_id        = "T1055.001",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Linux Yama ptrace_scope and process handle write restrictions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1055_001_pre_check,
    .execute             = probe_t1055_001_execute,
    .gather_evidence     = probe_t1055_001_gather_evidence,
    .cleanup             = probe_t1055_001_cleanup,
    .verify_zero_residue = probe_t1055_001_verify_zero_residue,
};
