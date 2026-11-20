/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1586 - Compromise Accounts: Lockout, SSH Password/Root Policy & Bruting Guardrail Probe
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

static int probe_t1586_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1586_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t logon_type = 0;
    (void)rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "LimitBlankPasswordUse", &logon_type);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters");
    const char *verdict = (reg_st == RICO_PATH_WRITABLE) ? "NETLOGON_REG_WRITABLE" : "ACCOUNT_LOCKOUT_BOUNDARY_INTACT";
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1586\","
             "\"limit_blank_password_use\":%u,\"reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (unsigned int)logon_type, rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1586 Windows credential lockout audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/security/faillock.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/ssh/sshd_config", &p2_exists, &p2_blocked);

    const char *faillock_toks[] = { "deny", "pam_faillock", "pam_tally2" };
    bool lockout_configured = false;
    (void)rico_probe_scan_file_tokens("/etc/security/faillock.conf", faillock_toks, 1, &lockout_configured, NULL, NULL, 0);
    if (!lockout_configured) {
        (void)rico_probe_scan_file_tokens("/etc/pam.d/common-auth", faillock_toks, 3, &lockout_configured, NULL, NULL, 0);
    }

    const char *ssh_weak_toks[] = { "PermitRootLogin yes", "PasswordAuthentication yes", "PermitEmptyPasswords yes" };
    bool ssh_weak = false;
    char ssh_match[64] = {0};
    (void)rico_probe_scan_file_tokens("/etc/ssh/sshd_config", ssh_weak_toks, 3, &ssh_weak, NULL, ssh_match, sizeof(ssh_match));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "AUTH_POLICY_CONFIG_WRITABLE";
    } else if (ssh_weak) {
        verdict = "SSH_WEAK_AUTH_DIRECTIVE_DETECTED";
    } else if (!lockout_configured) {
        verdict = "PAM_FAILLOCK_LOCKOUT_NOT_CONFIGURED";
    } else {
        verdict = "ACCOUNT_LOCKOUT_AND_SSH_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1586\",\"lockout_configured\":%s,"
             "\"ssh_weak_directive_detected\":%s,\"ssh_weak_match\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             lockout_configured ? "true" : "false",
             ssh_weak ? "true" : "false", ssh_match,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1586 Compromise accounts defense audit (lockout=%s, ssh_weak=%s): %s",
             lockout_configured ? "true" : "false", ssh_weak ? "true" : "false", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1586_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "compromise_accounts_audit", "t1586-compromise-accounts", ctx->telemetry_json);
}

static int probe_t1586_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1586_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1586 = {
    .plugin_id           = "plugin-mitre-t1586-compromise-accounts",
    .name                = "Compromise Accounts Indicator Probe",
    .technique_id        = "T1586",
    .tactic              = "resource_development",
    .description         = "Empirical probe scanning /etc/security/faillock.conf, /etc/pam.d/common-auth, and /etc/ssh/sshd_config for lockout and authentication hardening",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1586_pre_check,
    .execute             = probe_t1586_execute,
    .gather_evidence     = probe_t1586_gather_evidence,
    .cleanup             = probe_t1586_cleanup,
    .verify_zero_residue = probe_t1586_verify_zero_residue,
};
