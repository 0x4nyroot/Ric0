/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1003.003 - OS Credential Dumping: NTDS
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

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1003_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1003_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char raw_dit[384] = {0}, raw_log[384] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
        "DSA Database file", raw_dit, sizeof(raw_dit));
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
        "Database log files path", raw_log, sizeof(raw_log));

    const char *dit_path = (raw_dit[0] != '\0') ? raw_dit : "C:\\Windows\\NTDS\\ntds.dit";
    bool dit_exists = false, dit_blocked = true;
    rico_probe_path_status_t st_dit = rico_probe_audit_path(dit_path, &dit_exists, &dit_blocked);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters");

    const char *verdict;
    if ((dit_exists && !dit_blocked) || reg_st == RICO_PATH_WRITABLE) {
        verdict = "NTDS_DIT_OR_REGISTRY_EXPOSED";
    } else if (dit_exists) {
        verdict = "NTDS_DIT_PRESENT_ACL_HARDENED";
    } else {
        verdict = "NTDS_DIT_NOT_DEPLOYED";
    }

    char safe_dit[384], safe_log[384];
    rico_probe_sanitize_json_ascii(dit_path, safe_dit, sizeof(safe_dit));
    rico_probe_sanitize_json_ascii(raw_log, safe_log, sizeof(safe_log));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1003.003\","
             "\"dsa_database_file\":\"%s\",\"db_log_path\":\"%s\","
             "\"ntds_dit_status\":\"%s\",\"ntds_dit_exists\":%s,"
             "\"ntds_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dit, safe_log, rico_probe_path_status_str(st_dit),
             dit_exists ? "true" : "false",
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.003 NTDS.dit access audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/lib/samba/private/sam.ldb", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/shadow", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1003.003", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1003.003", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *db_path = (custom_path[0] != '\0') ? custom_path : "/var/lib/samba/private/sam.ldb";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(db_path, &p1_exists, &p1_blocked);
    bool db_readable = (access(db_path, R_OK) == 0);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/var/lib/samba/private/secrets.tdb", &p2_exists, &p2_blocked);
    bool secrets_readable = (access("/var/lib/samba/private/secrets.tdb", R_OK) == 0);

    const char *smb_tokens[] = { "active directory domain controller", "ntds", "ldaps" };
    bool smb_matched = false;
    size_t smb_bytes = 0;
    char smb_tok[64] = {0};
    (void)rico_probe_scan_file_tokens("/etc/samba/smb.conf", smb_tokens, 3,
                                      &smb_matched, &smb_bytes, smb_tok, sizeof(smb_tok));

    const char *verdict;
    if ((p1_exists && db_readable && geteuid() != 0) ||
        (p2_exists && secrets_readable && geteuid() != 0)) {
        verdict = "DIRECTORY_CREDENTIAL_STORE_READABLE";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "DIRECTORY_STORE_WRITABLE";
    } else if (p1_exists || p2_exists) {
        verdict = "SAMBA_AD_STORE_ACL_HARDENED";
    } else {
        verdict = "NTDS_SAMBA_STORE_ABSENT";
    }

    char safe_db[256];
    rico_probe_sanitize_json_ascii(db_path, safe_db, sizeof(safe_db));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1003.003\",\"db_path\":\"%s\","
             "\"db_status\":\"%s\",\"db_exists\":%s,\"db_readable\":%s,"
             "\"secrets_tdb_status\":\"%s\",\"secrets_tdb_exists\":%s,\"secrets_tdb_readable\":%s,"
             "\"smb_ad_role_detected\":%s,\"smb_bytes_scanned\":%zu,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_db, rico_probe_path_status_str(st1),
             p1_exists ? "true" : "false", db_readable ? "true" : "false",
             rico_probe_path_status_str(st2),
             p2_exists ? "true" : "false", secrets_readable ? "true" : "false",
             smb_matched ? "true" : "false", smb_bytes, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1003.003 NTDS / Samba sam.ldb audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1003_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ntds_dit_access_audit", "t1003-003-ntds-dit", ctx->telemetry_json);
}

static int probe_t1003_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1003_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1003_003 = {
    .plugin_id           = "plugin-mitre-t1003-003-ntds-dit-access",
    .name                = "OS Credential Dumping: NTDS",
    .technique_id        = "T1003.003",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows NTDS.dit DSA database path/ACL and POSIX Samba AD sam.ldb/secrets.tdb read/write protections",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1003_003_pre_check,
    .execute             = probe_t1003_003_execute,
    .gather_evidence     = probe_t1003_003_gather_evidence,
    .cleanup             = probe_t1003_003_cleanup,
    .verify_zero_residue = probe_t1003_003_verify_zero_residue,
};
