/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1574.012 - Hijack Execution Flow: COR_PROFILER Environment Audit Probe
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

static int probe_t1574_012_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1574_012_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1574.012", RICO_REG_HKCU,
        "Environment",
        "/etc/environment", "/etc/profile");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1574.012", RICO_REG_HKCU,
            "Environment",
            "/etc/environment", "/etc/profile");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/environment", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/profile", &p2_exists, &p2_blocked);

    bool cor_env_active = (getenv("COR_ENABLE_PROFILING") != NULL ||
                           getenv("COR_PROFILER") != NULL ||
                           getenv("COR_PROFILER_PATH") != NULL ||
                           getenv("CORECLR_ENABLE_PROFILING") != NULL ||
                           getenv("CORECLR_PROFILER_PATH") != NULL ||
                           getenv("DOTNET_StartupHooks") != NULL);

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.012\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"cor_profiler_env_active\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             cor_env_active ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.012 Hijack Execution Flow: COR_PROFILER Environment Audit Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1574_012_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "cor_profiler_environment_audit", "t1574-012-cor-profiler", ctx->telemetry_json);
}

static int probe_t1574_012_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1574_012_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1574_012 = {
    .plugin_id           = "plugin-mitre-t1574-012-cor-profiler-env",
    .name                = "Hijack Execution Flow: COR_PROFILER Environment Audit Probe",
    .technique_id        = "T1574.012",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing CLR and CoreCLR profiler environment variables and global environment files against profiler DLL hijacking",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_012_pre_check,
    .execute             = probe_t1574_012_execute,
    .gather_evidence     = probe_t1574_012_gather_evidence,
    .cleanup             = probe_t1574_012_cleanup,
    .verify_zero_residue = probe_t1574_012_verify_zero_residue,
};
