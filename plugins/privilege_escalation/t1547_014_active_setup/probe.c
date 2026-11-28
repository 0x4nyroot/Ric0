/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.014 - Active Setup Installed Components Canary Probe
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

static int probe_t1547_014_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_014_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Active Setup\\Installed Components");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.014\","
             "\"active_setup_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.014 Windows Active Setup registry audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/profile.d", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/environment", &p2_exists, &p2_blocked);

    int prof_scripts = 0, prof_writable = 0;
    bool ld_preload_in_profile = false;
    (void)rico_probe_scan_dir_directive("/etc/profile.d", "LD_PRELOAD", &prof_scripts, &prof_writable, &ld_preload_in_profile, NULL, 0);

    static const char *const k_env_toks[] = { "LD_PRELOAD=", "PATH=" };
    bool env_tok = false;
    (void)rico_probe_scan_file_tokens("/etc/environment", k_env_toks, 2, &env_tok, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || prof_writable > 0)
        ? "LOGIN_PROFILE_OR_ENV_WRITABLE"
        : (ld_preload_in_profile ? "LD_PRELOAD_IN_PROFILE_D_DETECTED" : "LOGIN_PROFILE_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.014\",\"profile_d_scripts\":%d,\"profile_d_writable\":%d,"
             "\"ld_preload_in_profile_d\":%s,\"etc_environment_vars_present\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             prof_scripts, prof_writable, ld_preload_in_profile ? "true" : "false", env_tok ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1547.014 profile.d/environment boundary audit (scripts=%d, writable=%d): %s",
             prof_scripts, prof_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_014_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "active_setup_audit", "t1547-014-activesetup-audit", ctx->telemetry_json);
}

static int probe_t1547_014_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_014_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_014 = {
    .plugin_id           = "plugin-mitre-t1547-014-active-setup",
    .name                = "Active Setup Installed Components Canary Probe",
    .technique_id        = "T1547.014",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Windows Active Setup StubPath DACLs and POSIX /etc/profile.d + /etc/environment write protections",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_014_pre_check,
    .execute             = probe_t1547_014_execute,
    .gather_evidence     = probe_t1547_014_gather_evidence,
    .cleanup             = probe_t1547_014_cleanup,
    .verify_zero_residue = probe_t1547_014_verify_zero_residue,
};
