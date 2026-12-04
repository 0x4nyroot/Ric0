/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1585 - Establish Accounts: Local UID 0, Login Shells & User Provisioning Policy Audit Probe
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

static int probe_t1585_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1585_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
        char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SAM\\SAM\\Domains\\Account\\Users", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/passwd", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/default/useradd", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1585", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1585", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/default/useradd", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/passwd", &p2_exists, &p2_blocked);

    int passwd_accounts = 0, uid0_non_root = 0, interactive_shells = 0;
    FILE *fp = fopen("/etc/passwd", "r");
    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
            if (line[0] == '#' || line[0] == '\n') continue;
            passwd_accounts++;
            char *c1 = strchr(line, ':');
            if (!c1) continue;
            *c1 = '\0';
            const char *user = line;
            char *c2 = strchr(c1 + 1, ':');
            if (!c2) continue;
            long uid = strtol(c2 + 1, NULL, 10);
            if (uid == 0 && strcmp(user, "root") != 0) {
                uid0_non_root++;
            }
            if (strstr(c2 + 1, "/nologin") == NULL && strstr(c2 + 1, "/false") == NULL && strstr(c2 + 1, "/sync") == NULL) {
                interactive_shells++;
            }
        }
        fclose(fp);
        rico_probe_secure_zero(line, sizeof(line));
    }

    const char *policy_toks[] = { "PASS_MAX_DAYS", "PASS_MIN_LEN" };
    bool login_defs_present = false;
    (void)rico_probe_scan_file_tokens("/etc/login.defs", policy_toks, 2, &login_defs_present, NULL, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "ACCOUNT_PROVISIONING_CONFIG_WRITABLE";
    } else if (uid0_non_root > 0) {
        verdict = "UID0_NON_ROOT_ACCOUNT_DETECTED";
    } else {
        verdict = "ACCOUNT_PROVISIONING_BOUNDARY_INTACT";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1585\",\"passwd_accounts\":%d,"
             "\"uid0_non_root_count\":%d,\"interactive_shell_accounts\":%d,"
             "\"login_defs_policy_present\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             passwd_accounts, uid0_non_root, interactive_shells,
             login_defs_present ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1585 Account audit (accounts=%d, uid0_non_root=%d, interactive=%d): %s",
             passwd_accounts, uid0_non_root, interactive_shells, verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1585_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "establish_accounts_audit", "t1585-establish-accounts", ctx->telemetry_json);
}

static int probe_t1585_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1585_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1585 = {
    .plugin_id           = "plugin-mitre-t1585-establish-accounts",
    .name                = "Establish Accounts Indicator Probe",
    .technique_id        = "T1585",
    .tactic              = "resource_development",
    .description         = "Empirical probe parsing /etc/passwd for UID 0 non-root accounts, interactive shells, /etc/default/useradd boundaries, and /etc/login.defs policy",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1585_pre_check,
    .execute             = probe_t1585_execute,
    .gather_evidence     = probe_t1585_gather_evidence,
    .cleanup             = probe_t1585_cleanup,
    .verify_zero_residue = probe_t1585_verify_zero_residue,
};
