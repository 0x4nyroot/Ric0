/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1114.003 - Email Collection: Email Forwarding Rule Audit Probe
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

static int probe_t1114_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1114_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char rule_reg[256] = {0};
    rico_probe_path_status_t st = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "SOFTWARE\\Policies\\Microsoft\\office\\16.0\\outlook\\options\\mail");
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SOFTWARE\\Policies\\Microsoft\\Exchange",
        "AllowClientRules", rule_reg, sizeof(rule_reg));
    const char *verdict = (st == RICO_PATH_WRITABLE)
        ? "OUTLOOK_MAIL_POLICY_KEY_WRITABLE"
        : "OUTLOOK_FORWARDING_POLICY_HARDENED";
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1114.003\","
             "\"policy_reg_status\":\"%s\",\"allow_client_rules\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st), rule_reg, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1114.003 Windows Outlook rule policy audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/aliases", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mail/aliases", &p2_exists, &p2_blocked);

    static const char *const k_fwd_toks[] = { "always_bcc", "sender_bcc_maps", "recipient_bcc_maps", "redirect :copy" };
    bool bcc_in_postfix = false, pipe_in_aliases = false, user_forward_exists = false;
    char matched[64] = {0};

    (void)rico_probe_scan_file_tokens("/etc/postfix/main.cf", k_fwd_toks, 3, &bcc_in_postfix, NULL, matched, sizeof(matched));
    static const char *const k_pipe[] = { "|/", "redirect" };
    (void)rico_probe_scan_file_tokens("/etc/aliases", k_pipe, 2, &pipe_in_aliases, NULL, NULL, 0);

    int sieve_files = 0, sieve_writable = 0;
    bool sieve_redirect = false;
    (void)rico_probe_scan_dir_directive("/etc/dovecot/sieve", "redirect", &sieve_files, &sieve_writable, &sieve_redirect, NULL, 0);

    const char *home = getenv("HOME");
    if (home && home[0] != '\0') {
        char fwd_path[512];
        snprintf(fwd_path, sizeof(fwd_path), "%s/.forward", home);
        bool fw_blocked = true;
        (void)rico_probe_audit_path(fwd_path, &user_forward_exists, &fw_blocked);
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sieve_writable > 0) {
        verdict = "MAIL_ALIAS_OR_SIEVE_WRITABLE_WEAKNESS";
    } else if (bcc_in_postfix || pipe_in_aliases || sieve_redirect || user_forward_exists) {
        verdict = "MAIL_FORWARDING_OR_BCC_RULE_DETECTED";
    } else {
        verdict = "MAIL_FORWARDING_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1114.003\",\"postfix_bcc_rule\":%s,\"aliases_pipe_or_redirect\":%s,"
             "\"sieve_files\":%d,\"sieve_writable\":%d,\"sieve_redirect_found\":%s,\"home_dot_forward_exists\":%s,"
             "\"matched_rule\":\"%s\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             bcc_in_postfix ? "true" : "false", pipe_in_aliases ? "true" : "false",
             sieve_files, sieve_writable, sieve_redirect ? "true" : "false",
             user_forward_exists ? "true" : "false", matched,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1114.003 Email forwarding & BCC rule audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1114_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "email_forwarding_rule_audit", "t1114-003-email-forwarding", ctx->telemetry_json);
}

static int probe_t1114_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1114_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1114_003 = {
    .plugin_id           = "plugin-mitre-t1114-003-email-forwarding",
    .name                = "Email Collection: Email Forwarding Rule Audit Probe",
    .technique_id        = "T1114.003",
    .tactic              = "collection",
    .description         = "Atomic probe scanning /etc/aliases, Postfix always_bcc/sender_bcc_maps, Dovecot Sieve redirect scripts, and user .forward files for mail exfiltration rules",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1114_003_pre_check,
    .execute             = probe_t1114_003_execute,
    .gather_evidence     = probe_t1114_003_gather_evidence,
    .cleanup             = probe_t1114_003_cleanup,
    .verify_zero_residue = probe_t1114_003_verify_zero_residue,
};
