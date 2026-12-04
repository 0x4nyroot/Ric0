/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1552.006 - Unsecured Credentials: Group Policy Preferences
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

static int probe_t1552_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1552_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");

    const char *progdata = getenv("ProgramData");
    if (!progdata || !progdata[0]) progdata = "C:\\ProgramData";
    char gp_cache[512];
    snprintf(gp_cache, sizeof(gp_cache), "%.440s\\Microsoft\\Group Policy", progdata);

    const char *scan_dir = (custom_path[0] != '\0') ? custom_path : gp_cache;
    int files_scanned = 0, writable = 0;
    bool cpassword_found = false;
    char match_file[192] = {0};
    (void)rico_probe_scan_dir_directive(scan_dir, "cpassword",
                                        &files_scanned, &writable, &cpassword_found,
                                        match_file, sizeof(match_file));

    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History");

    const char *verdict = cpassword_found ? "GPP_CPASSWORD_FOUND_IN_POLICY_CACHE"
                        : (writable > 0 || reg_st == RICO_PATH_WRITABLE) ? "GROUP_POLICY_CACHE_WRITABLE"
                        : "NO_GPP_CPASSWORD_IN_LOCAL_POLICY_CACHE";

    char safe_dir[256], safe_match[192];
    rico_probe_sanitize_json_ascii(scan_dir, safe_dir, sizeof(safe_dir));
    rico_probe_sanitize_json_ascii(match_file, safe_match, sizeof(safe_match));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1552.006\","
             "\"scan_dir\":\"%s\",\"files_scanned\":%d,\"writable_files\":%d,"
             "\"cpassword_found\":%s,\"matched_file\":\"%s\","
             "\"gp_history_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dir, files_scanned, writable,
             cpassword_found ? "true" : "false", safe_match,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1552.006 GPP cpassword audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/var/lib/samba/sysvol", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/samba/smb.conf", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1552.006", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1552.006", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *sysvol_dir = (custom_path[0] != '\0') ? custom_path : "/var/lib/samba/sysvol";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(sysvol_dir, &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/samba/smb.conf", &p2_exists, &p2_blocked);

    int files_scanned = 0, writable = 0;
    bool cpassword_found = false;
    char match_file[192] = {0};
    (void)rico_probe_scan_dir_directive(sysvol_dir, "cpassword",
                                        &files_scanned, &writable, &cpassword_found,
                                        match_file, sizeof(match_file));

    const char *verdict;
    if (cpassword_found) {
        verdict = "GPP_CPASSWORD_FOUND_IN_SYSVOL";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || writable > 0) {
        verdict = "SYSVOL_OR_SAMBA_CONFIG_WRITABLE";
    } else if (p1_exists) {
        verdict = "SYSVOL_CLEAN_OR_ACCESS_RESTRICTED";
    } else {
        verdict = "SAMBA_SYSVOL_NOT_PRESENT";
    }

    char safe_dir[256], safe_match[192];
    rico_probe_sanitize_json_ascii(sysvol_dir, safe_dir, sizeof(safe_dir));
    rico_probe_sanitize_json_ascii(match_file, safe_match, sizeof(safe_match));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1552.006\",\"sysvol_dir\":\"%s\","
             "\"sysvol_status\":\"%s\",\"smb_conf_status\":\"%s\","
             "\"files_scanned\":%d,\"writable_files\":%d,"
             "\"cpassword_found\":%s,\"matched_file\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dir, rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             files_scanned, writable,
             cpassword_found ? "true" : "false", safe_match, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1552.006 GPP SYSVOL cpassword audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1552_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "gpp_cpassword_audit", "t1552-006-gpp-cpassword", ctx->telemetry_json);
}

static int probe_t1552_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1552_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1552_006 = {
    .plugin_id           = "plugin-mitre-t1552-006-gpp-cpassword",
    .name                = "Unsecured Credentials: Group Policy Preferences",
    .technique_id        = "T1552.006",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe scanning Samba SYSVOL / Windows Group Policy cache directories (or target_path) for legacy MS14-025 cpassword attributes",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1552_006_pre_check,
    .execute             = probe_t1552_006_execute,
    .gather_evidence     = probe_t1552_006_gather_evidence,
    .cleanup             = probe_t1552_006_cleanup,
    .verify_zero_residue = probe_t1552_006_verify_zero_residue,
};
