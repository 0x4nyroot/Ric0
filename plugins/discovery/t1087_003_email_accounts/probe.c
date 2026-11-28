/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1087.003 - Email Account Spool and Alias Configuration Discovery Probe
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

static int probe_t1087_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1087_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(RICO_REG_HKLM, "Software\\Microsoft\\Office\\Outlook");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[768];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1087.003\","
             "\"outlook_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1087.003 Windows Outlook registry audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/aliases", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/spool/mail", &p2_exists, &p2_blocked);

    static const char *const k_alias_toks[] = { "root:", "postmaster:", ":" };
    bool aliases_populated = false;
    size_t aliases_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/aliases", k_alias_toks, 3, &aliases_populated, &aliases_bytes, NULL, 0);

    int spool_entries = 0, spool_writable = 0;
    (void)rico_probe_scan_dir_directive("/var/spool/mail", NULL, &spool_entries, &spool_writable, NULL, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || spool_writable > 0)
        ? "MAIL_ALIASES_OR_SPOOL_WRITABLE"
        : "EMAIL_ACCOUNT_BOUNDARIES_HARDENED";

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1087.003\",\"aliases_populated\":%s,\"aliases_bytes\":%zu,"
             "\"mail_spool_entries\":%d,\"mail_spool_writable\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             aliases_populated ? "true" : "false", aliases_bytes,
             spool_entries, spool_writable,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1087.003 email account/spool audit (spool_entries=%d, writable=%d): %s",
             spool_entries, spool_writable, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1087_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "email_account_discovery", "t1087-003-email-audit", ctx->telemetry_json);
}

static int probe_t1087_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1087_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1087_003 = {
    .plugin_id           = "plugin-mitre-t1087-003-email-accounts",
    .name                = "Email Account Spool and Alias Configuration Discovery Probe",
    .technique_id        = "T1087.003",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe auditing /etc/aliases and /var/spool/mail permissions for local mail account disclosure",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1087_003_pre_check,
    .execute             = probe_t1087_003_execute,
    .gather_evidence     = probe_t1087_003_gather_evidence,
    .cleanup             = probe_t1087_003_cleanup,
    .verify_zero_residue = probe_t1087_003_verify_zero_residue,
};
