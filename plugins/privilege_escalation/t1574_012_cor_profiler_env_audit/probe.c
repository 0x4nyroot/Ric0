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
#include <stdbool.h>

#include "rico_probe.h"

static bool t1574_012_has_active_profiler_env(void) {
    return (getenv("COR_ENABLE_PROFILING") != NULL ||
            getenv("COR_PROFILER") != NULL ||
            getenv("COR_PROFILER_PATH") != NULL ||
            getenv("CORECLR_ENABLE_PROFILING") != NULL ||
            getenv("CORECLR_PROFILER") != NULL ||
            getenv("CORECLR_PROFILER_PATH") != NULL ||
            getenv("DOTNET_StartupHooks") != NULL);
}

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

    bool cor_env_active = t1574_012_has_active_profiler_env();

#if defined(_WIN32)
    rico_probe_path_status_t hkcu_st = rico_probe_audit_reg_write(RICO_REG_HKCU, "Environment");
    rico_probe_path_status_t hklm_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment");

    char raw_cor[256] = {0}, raw_coreclr[256] = {0};
    char reg_cor_prof[256] = {0}, reg_coreclr_prof[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKCU, "Environment", "COR_PROFILER", raw_cor, sizeof(raw_cor));
    (void)rico_probe_read_reg_str(RICO_REG_HKCU, "Environment", "CORECLR_PROFILER_PATH", raw_coreclr, sizeof(raw_coreclr));
    rico_probe_sanitize_json_ascii(raw_cor, reg_cor_prof, sizeof(reg_cor_prof));
    rico_probe_sanitize_json_ascii(raw_coreclr, reg_coreclr_prof, sizeof(reg_coreclr_prof));

    bool reg_persisted = (raw_cor[0] != '\0' || raw_coreclr[0] != '\0');
    const char *verdict = (cor_env_active || reg_persisted)
        ? "COR_PROFILER_ACTIVE_OR_PERSISTED"
        : ((hklm_st == RICO_PATH_WRITABLE) ? "GLOBAL_ENV_REGISTRY_WRITABLE" : "COR_PROFILER_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1574.012\","
             "\"cor_profiler_env_active\":%s,\"registry_profiler_persisted\":%s,"
             "\"reg_cor_profiler\":\"%s\",\"reg_coreclr_profiler_path\":\"%s\","
             "\"hkcu_env_writable\":%s,\"hklm_env_writable\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cor_env_active ? "true" : "false", reg_persisted ? "true" : "false",
             reg_cor_prof, reg_coreclr_prof,
             (hkcu_st == RICO_PATH_WRITABLE) ? "true" : "false",
             (hklm_st == RICO_PATH_WRITABLE) ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.012 Windows COR_PROFILER audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/environment", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/profile", &p2_exists, &p2_blocked);

    static const char *const k_prof_tokens[] = {
        "COR_ENABLE_PROFILING", "COR_PROFILER", "CORECLR_ENABLE_PROFILING",
        "CORECLR_PROFILER_PATH", "DOTNET_StartupHooks"
    };
    bool env_file_match = false, prof_file_match = false, profd_match = false;
    char matched_tok[64] = {0};
    size_t b1 = 0, b2 = 0;
    (void)rico_probe_scan_file_tokens("/etc/environment", k_prof_tokens, 5, &env_file_match, &b1, matched_tok, sizeof(matched_tok));
    (void)rico_probe_scan_file_tokens("/etc/profile", k_prof_tokens, 5, &prof_file_match, &b2,
                                      matched_tok[0] ? NULL : matched_tok, matched_tok[0] ? 0 : sizeof(matched_tok));

    int profd_files = 0, profd_writable = 0;
    (void)rico_probe_scan_dir_directive("/etc/profile.d", "CORECLR_PROFILER", &profd_files, &profd_writable, &profd_match, NULL, 0);

    bool any_persisted = env_file_match || prof_file_match || profd_match;
    const char *verdict;
    if (cor_env_active || any_persisted) {
        verdict = "COR_PROFILER_ACTIVE_OR_PERSISTED";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || profd_writable > 0) {
        verdict = "GLOBAL_ENV_BOUNDARY_WRITABLE";
    } else {
        verdict = "COR_PROFILER_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1574.012\",\"cor_profiler_env_active\":%s,"
             "\"etc_environment_profiler_match\":%s,\"etc_profile_profiler_match\":%s,"
             "\"profile_d_files\":%d,\"profile_d_writable\":%d,\"profile_d_profiler_match\":%s,"
             "\"matched_token\":\"%s\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             cor_env_active ? "true" : "false",
             env_file_match ? "true" : "false", prof_file_match ? "true" : "false",
             profd_files, profd_writable, profd_match ? "true" : "false",
             matched_tok,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1574.012 COR_PROFILER environment & profile audit: %s", verdict);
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
    .description         = "In-memory atomic probe auditing .NET/CLR COR_PROFILER, CORECLR_PROFILER, and DOTNET_StartupHooks variables, global env scripts, and registry boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1574_012_pre_check,
    .execute             = probe_t1574_012_execute,
    .gather_evidence     = probe_t1574_012_gather_evidence,
    .cleanup             = probe_t1574_012_cleanup,
    .verify_zero_residue = probe_t1574_012_verify_zero_residue,
};
