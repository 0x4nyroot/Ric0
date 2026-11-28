/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.001 - Modify Authentication Process: Domain Controller Authentication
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

static int probe_t1556_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char raw_auth_pkgs[256] = {0}, raw_notif_pkgs[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "Authentication Packages", raw_auth_pkgs, sizeof(raw_auth_pkgs));
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "Notification Packages", raw_notif_pkgs, sizeof(raw_notif_pkgs));

    uint32_t run_as_ppl = 0;
    bool has_ppl = (rico_probe_read_reg_dword(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "RunAsPPL", &run_as_ppl) == 0);

    rico_probe_path_status_t lsa_reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa");

    const char *verdict;
    if (lsa_reg_st == RICO_PATH_WRITABLE) {
        verdict = "LSA_AUTH_PACKAGE_REG_WRITABLE";
    } else if (has_ppl && run_as_ppl >= 1U) {
        verdict = "LSA_PACKAGES_HARDENED_WITH_RUNASPPL";
    } else {
        verdict = "LSA_PACKAGES_SYSTEM_ACL_PROTECTED";
    }

    char safe_auth[256], safe_notif[256];
    rico_probe_sanitize_json_ascii(raw_auth_pkgs, safe_auth, sizeof(safe_auth));
    rico_probe_sanitize_json_ascii(raw_notif_pkgs, safe_notif, sizeof(safe_notif));

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1556.001\","
             "\"auth_packages\":\"%s\",\"notification_packages\":\"%s\","
             "\"lsa_run_as_ppl\":%u,\"lsa_reg_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_auth, safe_notif,
             (unsigned)(has_ppl ? run_as_ppl : 0U),
             rico_probe_path_status_str(lsa_reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.001 LSA auth package audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/pam.d/common-password", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/lib/x86_64-linux-gnu/security", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1556.001", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1556.001", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *pam_path = (custom_path[0] != '\0') ? custom_path : "/etc/pam.d/common-auth";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(pam_path, &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/lib/x86_64-linux-gnu/security", &p2_exists, &p2_blocked);
    if (!p2_exists) {
        st2 = rico_probe_audit_path("/usr/lib64/security", &p2_exists, &p2_blocked);
    }

    const char *suspicious_tok[] = { "pam_permit.so", "nullok", "pam_exec.so" };
    bool weak_pam = false;
    size_t pam_bytes = 0;
    char matched[64] = {0};
    (void)rico_probe_scan_file_tokens(pam_path, suspicious_tok, 3,
                                      &weak_pam, &pam_bytes, matched, sizeof(matched));

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "PAM_CONFIG_OR_MODULE_DIR_WRITABLE";
    } else if (weak_pam) {
        verdict = "PAM_PERMISSIVE_OR_EXEC_MODULE_DETECTED";
    } else {
        verdict = "PAM_AUTH_PACKAGE_BOUNDARIES_HARDENED";
    }

    char safe_pam[256], safe_tok[64];
    rico_probe_sanitize_json_ascii(pam_path, safe_pam, sizeof(safe_pam));
    rico_probe_sanitize_json_ascii(matched, safe_tok, sizeof(safe_tok));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.001\",\"pam_config\":\"%s\","
             "\"pam_config_status\":\"%s\",\"pam_module_dir_status\":\"%s\","
             "\"pam_bytes_scanned\":%zu,\"anomalous_pam_directive\":%s,\"matched_token\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_pam, rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             pam_bytes, weak_pam ? "true" : "false", safe_tok, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.001 PAM / LSA authentication package audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dc_authentication_package_audit", "t1556-001-dc-auth-pkg", ctx->telemetry_json);
}

static int probe_t1556_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_001 = {
    .plugin_id           = "plugin-mitre-t1556-001-dc-auth-package",
    .name                = "Modify Authentication Process: Domain Controller Authentication",
    .technique_id        = "T1556.001",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows LSA Authentication/Notification Packages registry keys and POSIX PAM authentication configs/modules",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_001_pre_check,
    .execute             = probe_t1556_001_execute,
    .gather_evidence     = probe_t1556_001_gather_evidence,
    .cleanup             = probe_t1556_001_cleanup,
    .verify_zero_residue = probe_t1556_001_verify_zero_residue,
};
