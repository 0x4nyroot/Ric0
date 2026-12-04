/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1649 - Steal or Forge Authentication Certificates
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

static int probe_t1649_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1649_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char ca_name[128] = {0};
    bool certsvc_active = (rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration",
        "Active", ca_name, sizeof(ca_name)) == 0);

    rico_probe_path_status_t my_store_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\MY");
    rico_probe_path_status_t user_my_st = rico_probe_audit_reg_write(
        RICO_REG_HKCU, "Software\\Microsoft\\SystemCertificates\\MY");

    const char *verdict;
    if (my_store_st == RICO_PATH_WRITABLE) {
        verdict = "HKLM_SYSTEM_CERT_STORE_WRITABLE";
    } else if (certsvc_active) {
        verdict = "ADCS_CA_SERVICE_ACTIVE_STORE_LOCKED";
    } else {
        verdict = "PKI_CERT_STORE_ACL_HARDENED";
    }

    char safe_ca[128];
    rico_probe_sanitize_json_ascii(ca_name, safe_ca, sizeof(safe_ca));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1649\","
             "\"adcs_certsvc_active\":%s,\"ca_name\":\"%s\","
             "\"hklm_my_store_status\":\"%s\",\"hkcu_my_store_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             certsvc_active ? "true" : "false", safe_ca,
             rico_probe_path_status_str(my_store_st),
             rico_probe_path_status_str(user_my_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1649 PKI / ADCS certificate store audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\MY", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssl/private", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pki/tls/private", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1649", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1649", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *priv_dir = (custom_path[0] != '\0') ? custom_path : "/etc/ssl/private";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(priv_dir, &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/pki/tls/private", &p2_exists, &p2_blocked);

    int keys_scanned = 0, keys_writable = 0;
    bool priv_key_readable = false;
    char exposed_key[192] = {0};
    (void)rico_probe_scan_dir_directive(
        priv_dir, "PRIVATE KEY",
        &keys_scanned, &keys_writable, &priv_key_readable,
        exposed_key, sizeof(exposed_key));

    bool le_readable = (access("/etc/letsencrypt/live", R_OK | X_OK) == 0);

    const char *verdict;
    if ((priv_key_readable && geteuid() != 0) || (p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || keys_writable > 0) {
        verdict = "PRIVATE_KEY_READABLE_OR_STORE_WRITABLE";
    } else if (le_readable && geteuid() != 0) {
        verdict = "LETSENCRYPT_LIVE_DIR_TRAVERSABLE";
    } else {
        verdict = "PKI_PRIVATE_KEY_STORES_HARDENED";
    }

    char safe_dir[256], safe_key[192];
    rico_probe_sanitize_json_ascii(priv_dir, safe_dir, sizeof(safe_dir));
    rico_probe_sanitize_json_ascii(exposed_key, safe_key, sizeof(safe_key));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1649\",\"private_store_dir\":\"%s\","
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"files_scanned\":%d,\"files_writable\":%d,"
             "\"private_key_pem_readable\":%s,\"exposed_key_file\":\"%s\","
             "\"letsencrypt_live_readable\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_dir, rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             keys_scanned, keys_writable,
             priv_key_readable ? "true" : "false", safe_key,
             le_readable ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1649 PKI private key store audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1649_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "auth_certificate_store_audit", "t1649-auth-certificates", ctx->telemetry_json);
}

static int probe_t1649_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1649_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1649 = {
    .plugin_id           = "plugin-mitre-t1649-auth-certificates",
    .name                = "Steal or Forge Authentication Certificates",
    .technique_id        = "T1649",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing /etc/ssl/private, /etc/pki/tls/private, and Windows MY/CertSvc stores for readable PEM private keys or writable ACLs",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1649_pre_check,
    .execute             = probe_t1649_execute,
    .gather_evidence     = probe_t1649_gather_evidence,
    .cleanup             = probe_t1649_cleanup,
    .verify_zero_residue = probe_t1649_verify_zero_residue,
};
