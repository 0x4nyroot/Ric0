/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1562.003 - Impair Command History Logging Audit Probe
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

static int probe_t1562_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1562_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/profile", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/bash.bashrc", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1562.003", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1562.003", verdict);
    return RICO_PROBE_OK;
#else
    const char *histctrl = getenv("HISTCONTROL");
    const char *histfile = getenv("HISTFILE");
    const char *histsize = getenv("HISTSIZE");
    bool histctrl_present = (histctrl != NULL && histctrl[0] != '\0');
    bool histfile_null = (histfile != NULL && strcmp(histfile, "/dev/null") == 0);
    bool histsize_zero = (histsize != NULL && strcmp(histsize, "0") == 0);
    bool history_impaired = (histfile_null || histsize_zero);

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/profile", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/bash.bashrc", &p2_exists, &p2_blocked);

    const char *hist_tok[] = { "HISTCONTROL", "HISTTIMEFORMAT", "readonly HISTFILE", "HISTSIZE" };
    bool profile_hist_policy = false, bashrc_hist_policy = false;
    size_t prof_bytes = 0, bash_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/profile", hist_tok, 4, &profile_hist_policy, &prof_bytes, NULL, 0);
    (void)rico_probe_scan_file_tokens("/etc/bash.bashrc", hist_tok, 4, &bashrc_hist_policy, &bash_bytes, NULL, 0);

    const char *verdict = history_impaired
                              ? "HISTORY_LOGGING_IMPAIRED_BY_ENV"
                              : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1152];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1562.003\",\"histcontrol_present\":%s,\"histfile_devnull\":%s,"
             "\"histsize_zero\":%s,\"history_env_impaired\":%s,\"profile_status\":\"%s\","
             "\"bashrc_status\":\"%s\",\"profile_hist_policy\":%s,\"bashrc_hist_policy\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             histctrl_present ? "true" : "false",
             histfile_null ? "true" : "false",
             histsize_zero ? "true" : "false",
             history_impaired ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             profile_hist_policy ? "true" : "false", bashrc_hist_policy ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1562.003 shell history logging audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1562_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "impair_history_audit", "t1562-003-history-audit", ctx->telemetry_json);
}

static int probe_t1562_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1562_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1562_003 = {
    .plugin_id           = "plugin-mitre-t1562-003-impair-history",
    .name                = "Impair Command History Logging Audit Probe",
    .technique_id        = "T1562.003",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing /etc/profile and /etc/bash.bashrc write protection and HISTCONTROL environment posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1562_003_pre_check,
    .execute             = probe_t1562_003_execute,
    .gather_evidence     = probe_t1562_003_gather_evidence,
    .cleanup             = probe_t1562_003_cleanup,
    .verify_zero_residue = probe_t1562_003_verify_zero_residue,
};
