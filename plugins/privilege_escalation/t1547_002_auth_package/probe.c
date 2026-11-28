/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1547.002 - LSA Authentication Package and PAM Stack Audit Probe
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

static int probe_t1547_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1547_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t run_as_ppl = 0;
    (void)rico_probe_read_reg_dword(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "RunAsPPL", &run_as_ppl);
    char auth_pkgs[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "Authentication Packages", auth_pkgs, sizeof(auth_pkgs));
    char safe_pkgs[256] = {0};
    rico_probe_sanitize_json_ascii(auth_pkgs, safe_pkgs, sizeof(safe_pkgs));
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1547.002\","
             "\"run_as_ppl\":%u,\"auth_packages\":\"%s\",\"lsa_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)run_as_ppl, safe_pkgs, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.002 Windows LSA Authentication Packages audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/pam.d/common-auth", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.conf", &p2_exists, &p2_blocked);

    static const char *const k_pam_risk[] = { "pam_permit.so", "pam_exec.so", "nullok" };
    bool pam_risk_common = false, pam_risk_sys = false;
    char matched_tok[48] = {0};
    (void)rico_probe_scan_file_tokens("/etc/pam.d/common-auth", k_pam_risk, 3, &pam_risk_common, NULL, matched_tok, sizeof(matched_tok));
    (void)rico_probe_scan_file_tokens("/etc/pam.d/system-auth", k_pam_risk, 3, &pam_risk_sys, NULL,
                                      matched_tok[0] ? NULL : matched_tok, matched_tok[0] ? 0 : sizeof(matched_tok));

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
        ? "PAM_AUTH_CONFIG_WRITABLE"
        : ((pam_risk_common || pam_risk_sys) ? "PAM_PERMISSIVE_OR_EXEC_MODULE_DETECTED" : "AUTH_PACKAGE_BOUNDARIES_HARDENED");

    char safe_tok[48] = {0};
    rico_probe_sanitize_json_ascii(matched_tok, safe_tok, sizeof(safe_tok));
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1547.002\",\"pam_risk_token_found\":%s,\"matched_token\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (pam_risk_common || pam_risk_sys) ? "true" : "false", safe_tok,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1547.002 PAM/LSA auth package audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1547_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "auth_package_audit", "t1547-002-authpkg-audit", ctx->telemetry_json);
}

static int probe_t1547_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1547_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1547_002 = {
    .plugin_id           = "plugin-mitre-t1547-002-auth-package",
    .name                = "LSA Authentication Package and PAM Stack Audit Probe",
    .technique_id        = "T1547.002",
    .tactic              = "privilege_escalation",
    .description         = "In-memory atomic probe auditing LSA Authentication Packages registry key and Linux /etc/pam.d/common-auth write protection",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1547_002_pre_check,
    .execute             = probe_t1547_002_execute,
    .gather_evidence     = probe_t1547_002_gather_evidence,
    .cleanup             = probe_t1547_002_cleanup,
    .verify_zero_residue = probe_t1547_002_verify_zero_residue,
};
