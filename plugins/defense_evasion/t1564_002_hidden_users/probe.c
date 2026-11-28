/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1564.002 - Hidden Users Display Manager and Registry Audit Probe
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

static int probe_t1564_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1564_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList");
    const char *verdict = rico_probe_reg_verdict(reg_st);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1564.002\","
             "\"special_accounts_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1564.002 Windows SpecialAccounts UserList audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/lib/AccountsService/users", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/lightdm/users.conf", &p2_exists, &p2_blocked);

    int uid0_count = 0, low_uid_shells = 0;
    FILE *fp = fopen("/etc/passwd", "r");
    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
            char *c1 = strchr(line, ':');
            if (!c1) continue;
            char *c2 = strchr(c1 + 1, ':');
            if (!c2) continue;
            long uid = strtol(c2 + 1, NULL, 10);
            if (uid == 0) uid0_count++;
            if (uid > 0 && uid < 1000 && (strstr(line, "/bin/bash") || strstr(line, "/bin/sh"))) {
                low_uid_shells++;
            }
        }
        fclose(fp);
    }

    int acct_files = 0, acct_writable = 0;
    bool system_account_hidden = false;
    (void)rico_probe_scan_dir_directive("/var/lib/AccountsService/users", "SystemAccount=true",
                                        &acct_files, &acct_writable, &system_account_hidden, NULL, 0);

    const char *verdict = (uid0_count > 1)
        ? "MULTIPLE_UID0_ACCOUNTS_DETECTED"
        : (((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || acct_writable > 0)
            ? "HIDDEN_USER_CONFIG_WRITABLE"
            : "HIDDEN_USER_BOUNDARIES_HARDENED");

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1564.002\",\"uid0_accounts\":%d,\"low_uid_interactive_shells\":%d,"
             "\"accountsservice_files\":%d,\"accountsservice_writable\":%d,\"hidden_system_account_flag\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             uid0_count, low_uid_shells, acct_files, acct_writable,
             system_account_hidden ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1564.002 hidden users audit (uid0=%d, low_uid_shells=%d): %s",
             uid0_count, low_uid_shells, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1564_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "hidden_users_audit", "t1564-002-hiddenuser-audit", ctx->telemetry_json);
}

static int probe_t1564_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1564_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1564_002 = {
    .plugin_id           = "plugin-mitre-t1564-002-hidden-users",
    .name                = "Hidden Users Display Manager and Registry Audit Probe",
    .technique_id        = "T1564.002",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing Windows Winlogon SpecialAccounts UserList and Linux AccountsService/LightDM hidden user configs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1564_002_pre_check,
    .execute             = probe_t1564_002_execute,
    .gather_evidence     = probe_t1564_002_gather_evidence,
    .cleanup             = probe_t1564_002_cleanup,
    .verify_zero_residue = probe_t1564_002_verify_zero_residue,
};
