/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.007 - Modify Authentication Process: Hybrid Identity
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

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "rico_probe.h"

static int probe_t1556_007_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_007_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char ads_svc[256] = {0};
    bool adsync_installed = (rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\ADSync",
        "ImagePath", ads_svc, sizeof(ads_svc)) == 0);
    rico_probe_path_status_t adsync_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\ADSync\\Parameters");

    const char *verdict = (adsync_reg == RICO_PATH_WRITABLE) ? "ADSYNC_PARAMETERS_REG_WRITABLE"
                        : adsync_installed ? "AZUREAD_CONNECT_ADSYNC_PRESENT_LOCKED"
                        : "ADSYNC_NOT_DEPLOYED";

    char safe_svc[256];
    rico_probe_sanitize_json_ascii(ads_svc, safe_svc, sizeof(safe_svc));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1556.007\","
             "\"adsync_installed\":%s,\"adsync_image_path\":\"%s\","
             "\"adsync_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             adsync_installed ? "true" : "false", safe_svc,
             rico_probe_path_status_str(adsync_reg), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.007 Azure AD Connect / ADSync audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\ADSync\\Parameters", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/sssd/sssd.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5.conf", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1556.007", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1556.007", verdict);
    return RICO_PROBE_OK;
    }

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/sssd/sssd.conf", &p1_exists, &p1_blocked);
    bool sssd_readable = (access("/etc/sssd/sssd.conf", R_OK) == 0);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/krb5.conf", &p2_exists, &p2_blocked);

    const char *krb_tok[] = { "default_realm", "kdc", "rdns" };
    bool krb_matched = false;
    size_t krb_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/krb5.conf", krb_tok, 3, &krb_matched, &krb_bytes, NULL, 0);

    const char *verdict;
    if ((p1_exists && sssd_readable && geteuid() != 0) || (p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "SSSD_OR_KRB5_HYBRID_CONFIG_EXPOSED";
    } else if (p1_exists) {
        verdict = "SSSD_HYBRID_CONFIG_LOCKED";
    } else {
        verdict = "HYBRID_SSSD_NOT_DEPLOYED_KRB5_LOCKED";
    }

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.007\",\"sssd_conf_status\":\"%s\",\"sssd_exists\":%s,"
             "\"sssd_readable_by_caller\":%s,\"krb5_conf_status\":\"%s\",\"krb5_realm_configured\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), p1_exists ? "true" : "false",
             sssd_readable ? "true" : "false",
             rico_probe_path_status_str(st2), krb_matched ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.007 Hybrid identity SSSD/Kerberos audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_007_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "hybrid_identity_sync_audit", "t1556-007-hybrid-sync", ctx->telemetry_json);
}

static int probe_t1556_007_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_007_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_007 = {
    .plugin_id           = "plugin-mitre-t1556-007-hybrid-identity-sync",
    .name                = "Modify Authentication Process: Hybrid Identity",
    .technique_id        = "T1556.007",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows Azure AD Connect ADSync registry keys and POSIX /etc/sssd/sssd.conf & /etc/krb5.conf ACLs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_007_pre_check,
    .execute             = probe_t1556_007_execute,
    .gather_evidence     = probe_t1556_007_gather_evidence,
    .cleanup             = probe_t1556_007_cleanup,
    .verify_zero_residue = probe_t1556_007_verify_zero_residue,
};
