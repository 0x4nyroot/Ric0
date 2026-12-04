/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1556.008 - Modify Authentication Process: Network Provider DLL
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

static int probe_t1556_008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1556_008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    char order[256] = {0};
    (void)rico_probe_read_reg_str(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order",
        "ProviderOrder", order, sizeof(order));
    rico_probe_path_status_t np_order_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order");
    rico_probe_path_status_t ias_reg = rico_probe_audit_reg_write(
        RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\IAS\\Parameters");

    const char *verdict = (np_order_reg == RICO_PATH_WRITABLE || ias_reg == RICO_PATH_WRITABLE)
        ? "NETWORK_PROVIDER_OR_IAS_REG_WRITABLE"
        : "NETWORK_PROVIDER_REGISTRY_HARDENED";

    char safe_order[256];
    rico_probe_sanitize_json_ascii(order, safe_order, sizeof(safe_order));

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1556.008\","
             "\"network_provider_order\":\"%s\",\"np_order_reg_status\":\"%s\","
             "\"ias_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_order, rico_probe_path_status_str(np_order_reg),
             rico_probe_path_status_str(ias_reg), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.008 Network Provider / IAS audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL)) {
            char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\IAS\\Parameters", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/freeradius/3.0/clients.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/tac_plus.conf", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1556.008", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1556.008", verdict);
    return RICO_PROBE_OK;
    }

    char custom_path[256] = {0};
    (void)rico_probe_param_get_str(ctx->params_json, "target_path", custom_path, sizeof(custom_path), "");
    const char *rad_path = (custom_path[0] != '\0') ? custom_path : "/etc/freeradius/3.0/clients.conf";

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path(rad_path, &p1_exists, &p1_blocked);
    if (!p1_exists && custom_path[0] == '\0') {
        rad_path = "/etc/raddb/clients.conf";
        st1 = rico_probe_audit_path(rad_path, &p1_exists, &p1_blocked);
    }

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/tac_plus.conf", &p2_exists, &p2_blocked);

    const char *secret_tok[] = { "testing123", "secret =", "key =", "chap-secrets" };
    bool weak_or_secret = false;
    size_t scanned = 0;
    char matched_tok[64] = {0};
    (void)rico_probe_scan_file_tokens(rad_path, secret_tok, 4,
                                      &weak_or_secret, &scanned, matched_tok, sizeof(matched_tok));
    bool readable_nonroot = (p1_exists && access(rad_path, R_OK) == 0 && geteuid() != 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "RADIUS_OR_TACACS_CONFIG_WRITABLE";
    } else if (readable_nonroot && weak_or_secret) {
        verdict = "WEAK_OR_READABLE_RADIUS_SECRET_FOUND";
    } else if (p1_exists || p2_exists) {
        verdict = "NETWORK_AUTH_SECRETS_ACL_HARDENED";
    } else {
        verdict = "RADIUS_TACACS_NOT_DEPLOYED";
    }

    char safe_rad[256];
    rico_probe_sanitize_json_ascii(rad_path, safe_rad, sizeof(safe_rad));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1556.008\",\"radius_clients_path\":\"%s\","
             "\"radius_status\":\"%s\",\"tac_plus_status\":\"%s\","
             "\"files_scanned_bytes\":%zu,\"secret_token_detected\":%s,\"matched_token\":\"%s\","
             "\"unprivileged_readable\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_rad, rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             scanned, weak_or_secret ? "true" : "false", matched_tok,
             readable_nonroot ? "true" : "false", verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1556.008 RADIUS/TACACS+ & Network Provider audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1556_008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "network_device_auth_secrets_audit", "t1556-008-net-auth-secrets", ctx->telemetry_json);
}

static int probe_t1556_008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1556_008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1556_008 = {
    .plugin_id           = "plugin-mitre-t1556-008-network-device-auth",
    .name                = "Modify Authentication Process: Network Provider / Device Auth Secrets",
    .technique_id        = "T1556.008",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Windows NetworkProvider\\Order / IAS registry ACLs and POSIX FreeRADIUS/TACACS+ client secret permissions",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1556_008_pre_check,
    .execute             = probe_t1556_008_execute,
    .gather_evidence     = probe_t1556_008_gather_evidence,
    .cleanup             = probe_t1556_008_cleanup,
    .verify_zero_residue = probe_t1556_008_verify_zero_residue,
};
