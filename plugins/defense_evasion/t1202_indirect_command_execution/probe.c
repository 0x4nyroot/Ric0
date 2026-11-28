/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1202 - Indirect Command Execution Utility Posture Audit Probe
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

static int probe_t1202_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1202_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
struct stat st_env, st_xargs;
    bool env_safe = true;
    bool xargs_safe = true;
    if (stat("/usr/bin/env", &st_env) == 0) {
        env_safe = ((st_env.st_mode & (S_ISUID | S_ISGID)) == 0);
    }
    if (stat("/usr/bin/xargs", &st_xargs) == 0) {
        xargs_safe = ((st_xargs.st_mode & (S_ISUID | S_ISGID)) == 0);
    }
    const char *verdict = (env_safe && xargs_safe) ? "INDIRECT_UTILITIES_UNPRIVILEGED" : "DANGEROUS_GTFOBIN_SUID_DETECTED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"env_no_suid\":%s,\"xargs_no_suid\":%s,\"verdict\":\"%s\",\"status\":\"EVALUATED\"}",
             env_safe ? "true" : "false", xargs_safe ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Indirect command execution utility posture evaluated: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1202_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "indirect_exec_binary_audit", "env-xargs-suid-check", ctx->telemetry_json);
}

static int probe_t1202_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1202_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1202 = {
    .plugin_id           = "plugin-mitre-t1202-indirect-exec-audit",
    .name                = "Indirect Command Execution Utility Posture Audit Probe",
    .technique_id        = "T1202",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing SUID/SGID absence on indirect execution utilities (/usr/bin/env, /usr/bin/xargs)",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1202_pre_check,
    .execute             = probe_t1202_execute,
    .gather_evidence     = probe_t1202_gather_evidence,
    .cleanup             = probe_t1202_cleanup,
    .verify_zero_residue = probe_t1202_verify_zero_residue,
};
