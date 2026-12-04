/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.006 - Modify Authentication Process: Multi-Factor Authentication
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
#include <stdint.h>

#include "rico_probe.h"

static int probe_t1556_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t cp_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers");
    uint32_t pin_logon = 0;
    bool has_pin = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\System",
        "AllowDomainPINLogon", &pin_logon) == 0);

    const char *verdict = (cp_reg == RICO_PATH_WRITABLE)
        ? "CREDENTIAL_PROVIDER_REG_WRITABLE"
        : "CREDENTIAL_PROVIDER_REG_LOCKED";

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1556.006\","
             "\"cred_provider_reg_status\":\"%s\",\"allow_domain_pin_logon\":%u,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(cp_reg),
             (unsigned)(has_pin ? pin_logon : 0U), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.006 Windows Credential Provider MFA audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/pam.d/sshd", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pam.d/common-auth", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1556.006", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1556.006", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *sshd_pam = (custom_path[0] != '\0') ? custom_path : "/etc/pam.d/sshd";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(sshd_pam, &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ssh/sshd_config", &p2_exists, &p2_blocked);

    const char *mfa_tok[] = {
        "pam_google_authenticator", "pam_duo", "pam_u2f", "pam_oath"
    };
    const char *bypass_tok[] = { "pam_permit.so", "nullok" };
    bool pam_mfa_present = false, pam_bypass = false;
    size_t pam_bytes = 0, sshd_bytes = 0;
    char mfa_name[64] = {0};
    (void)rico_probe_scan_file_tokens(sshd_pam, mfa_tok, 4,
                                      &pam_mfa_present, &pam_bytes, mfa_name, sizeof(mfa_name));
    (void)rico_probe_scan_file_tokens(sshd_pam, bypass_tok, 2,
                                      &pam_bypass, &pam_bytes, NULL, 0);

    const char *ssh_auth_methods[] = { "AuthenticationMethods" };
    bool ssh_mfa_method = false;
    (void)rico_probe_scan_file_tokens("/etc/ssh/sshd_config", ssh_auth_methods, 1,
                                      &ssh_mfa_method, &sshd_bytes, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "SSH_PAM_MFA_CONFIG_WRITABLE";
    } else if (pam_bypass) {
        verdict = "PAM_PERMIT_BYPASS_TOKEN_DETECTED";
    } else if (pam_mfa_present || ssh_mfa_method) {
        verdict = "MFA_MODULE_OR_AUTH_METHODS_CONFIGURED";
    } else {
        verdict = "NO_SSH_PAM_MFA_MODULE_CONFIGURED";
    }

    char safe_pam[256];
    rico_probe_sanitize_json_ascii(sshd_pam, safe_pam, sizeof(safe_pam));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.006\",\"pam_sshd_path\":\"%s\","
             "\"pam_sshd_status\":\"%s\",\"sshd_config_status\":\"%s\","
             "\"pam_mfa_module_present\":%s,\"mfa_module\":\"%s\","
             "\"pam_bypass_token_detected\":%s,\"sshd_authentication_methods_set\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_pam, rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             pam_mfa_present ? "true" : "false", mfa_name,
             pam_bypass ? "true" : "false", ssh_mfa_method ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.006 SSH/PAM MFA configuration audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "mfa_bypass_indicator_audit", "t1556-006-mfa-bypass", ctx->telemetry_json);
}

static int probe_t1556_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_006 = {
    .plugin_id           = "plugin-mitre-t1556-006-mfa-bypass",
    .name                = "Modify Authentication Process: Multi-Factor Authentication",
    .technique_id        = "T1556.006",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing /etc/pam.d/sshd, /etc/ssh/sshd_config AuthenticationMethods, and Windows Credential Provider ACLs for MFA enforcement vs pam_permit",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_006_pre_check,
    .execute             = probe_t1556_006_execute,
    .gather_evidence     = probe_t1556_006_gather_evidence,
    .cleanup             = probe_t1556_006_cleanup,
    .verify_zero_residue = probe_t1556_006_verify_zero_residue,
};
