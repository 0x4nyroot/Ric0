/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1548.004 - Elevated Execution with Prompt Polkit Action Audit Probe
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

static int probe_t1548_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1548_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t enable_lua = 1, consent_admin = 5, secure_desktop = 1;
    (void)rico_probe_read_reg_dword(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", &enable_lua);
    (void)rico_probe_read_reg_dword(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "ConsentPromptBehaviorAdmin", &consent_admin);
    (void)rico_probe_read_reg_dword(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "PromptOnSecureDesktop", &secure_desktop);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE)
        ? "WIN32_UAC_POLICY_REG_WRITABLE"
        : ((enable_lua == 0 || consent_admin == 0) ? "WIN32_UAC_PROMPT_BYPASS_RISK" : "WIN32_UAC_PROMPT_HARDENED");
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1548.004\","
             "\"enable_lua\":%u,\"consent_prompt_admin\":%u,\"prompt_on_secure_desktop\":%u,"
             "\"reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)enable_lua, (unsigned int)consent_admin, (unsigned int)secure_desktop,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1548.004 Windows UAC elevation prompt audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/usr/share/polkit-1/actions", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/polkit-1/localauthority", &p2_exists, &p2_blocked);

    int actions_files = 0, actions_writable = 0, rules_files = 0, rules_writable = 0;
    bool permissive_allow_any = false, nopass_rule = false;
    (void)rico_probe_scan_dir_directive("/usr/share/polkit-1/actions", "<allow_any>yes</allow_any>",
                                        &actions_files, &actions_writable, &permissive_allow_any, NULL, 0);
    (void)rico_probe_scan_dir_directive("/etc/polkit-1/rules.d", "polkit.Result.YES",
                                        &rules_files, &rules_writable, &nopass_rule, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || actions_writable > 0 || rules_writable > 0)
        ? "POLKIT_POLICY_OR_RULES_WRITABLE"
        : ((permissive_allow_any || nopass_rule) ? "POLKIT_PERMISSIVE_NO_PROMPT_RULE_FOUND" : "ELEVATED_PROMPT_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1548.004\",\"polkit_actions\":%d,\"polkit_actions_writable\":%d,"
             "\"polkit_rules\":%d,\"polkit_rules_writable\":%d,"
             "\"allow_any_yes_found\":%s,\"nopass_polkit_result_yes\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             actions_files, actions_writable, rules_files, rules_writable,
             permissive_allow_any ? "true" : "false", nopass_rule ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1548.004 Polkit/UAC elevation prompt audit (actions=%d, rules=%d): %s",
             actions_files, rules_files, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1548_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "elevated_prompt_audit", "t1548-004-prompt-audit", ctx->telemetry_json);
}

static int probe_t1548_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1548_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1548_004 = {
    .plugin_id           = "plugin-mitre-t1548-004-elevated-prompt",
    .name                = "Elevated Execution with Prompt Polkit Action Audit Probe",
    .technique_id        = "T1548.004",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing Polkit action definitions (/usr/share/polkit-1/actions) and elevation prompt policies",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1548_004_pre_check,
    .execute             = probe_t1548_004_execute,
    .gather_evidence     = probe_t1548_004_gather_evidence,
    .cleanup             = probe_t1548_004_cleanup,
    .verify_zero_residue = probe_t1548_004_verify_zero_residue,
};
