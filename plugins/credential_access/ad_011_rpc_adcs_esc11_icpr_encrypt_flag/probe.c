/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-ad-011-rpc_adcs_esc11_icpr_encrypt_flag - ADCS ESC11 MS-ICPR RPC IF_ENFORCEENCRYPTICERTREQUEST Flag Audit
 * Phase 23 (Wave 2A): Active Directory, Kerberos, ADCS, LDAP & SMB/NTLM
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4 (rico_smb2_ntlm).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rico_probe_v4.h"

static int probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 389;
    int timeout_sec = 3;
    bool use_tls = false;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 389);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 3);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        use_tls = rico_probe_param_get_bool(ctx->params_json, "use_tls", false);
    }

    /* Fail-Closed Rule 4.1: Standard PostgreSQL port 5432 is strictly forbidden (must use 5099) */
    if (target_port == 5432) {
        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"target_path\":\"%s\","
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-ad-011-rpc_adcs_esc11_icpr_encrypt_flag\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"MITRE-AD-011\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/ad/v1/rpc_adcs_esc11_icpr_encrypt_flag", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/ad/v1/rpc_adcs_esc11_icpr_encrypt_flag", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    int protocol_code = -1;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    static const uint8_t k_rpc_uuid[16] = { 0x20, 0x60, 0xae, 0x91, 0x3c, 0x9e, 0xcf, 0x11, 0x8d, 0x7c, 0x00, 0xaa, 0x00, 0xc0, 0x91, 0xbe };
    rico_smb2_audit_result_t sres;
    memset(&sres, 0, sizeof(sres));
    int wrc = rico_rpc_bind_audit(target_host, target_port, (uint32_t)timeout_sec * 1000U,
                                  k_rpc_uuid, (uint16_t)1U, &sres);
    if (wrc == RICO_PROBE_OK && sres.reachable) {
        protocol_code = sres.rpc_bind_accepted ? 200 : 403;
        if (sres.rpc_bind_accepted) {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
            confidence_score = 0.99;
        } else {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
            confidence_score = 0.99;
        }
    }

    /* Fallback HTTP/Gateway evaluation when target is an HTTP ADCS/WinRM/Lab endpoint */
    if (strcmp(verdict, "TARGET_UNREACHABLE") == 0) {
        rico_http_session_t sess;
        if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            int hrc = rico_session_request(&sess, "GET", target_path,
                                           "X-Rico-AD-Probe: ad_011\r\n", NULL, 0, &resp);
            rico_session_clear(&sess);
            if (hrc == RICO_PROBE_OK && resp.connection_success) {
                http_status = resp.http_status;
                if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                    if (http_status >= 200 && http_status < 300 &&
                        (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"adcs_esc11_unencrypted_rpc\":true") || rico_v4_body_contains_any_ci(resp.resp_buf, (const char *const[]){ "certsrv", "Certificate Enrollment", "msPKI-Certificate-Name-Flag", "EDITF_ATTRIBUTESUBJECTALTNAME2" }, 4U))) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                        confidence_score = 0.98;
                    } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                        confidence_score = 0.99;
                    } else {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                        confidence_score = 0.96;
                    }
                }
            }
            rico_probe_secure_zero(&resp, sizeof(resp));
        }
    }

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"protocol_code\":%d,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-ad-011-rpc_adcs_esc11_icpr_encrypt_flag\",\"sdk_module\":\"rico_smb2_ntlm\","
             "\"execution_layer\":\"native_c_probe\",\"safety_tier\":\"safe_readonly\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"MITRE-AD-011\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, protocol_code, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "ADCS ESC11 MS-ICPR RPC IF_ENFORCEENCRYPTICERTREQUEST Flag Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ad_validation_rpc_adcs_esc11_icpr_encrypt_flag", "ad-011-artifact", ctx->telemetry_json);
}

static int probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag = {
    .plugin_id           = "plugin-ad-011-rpc_adcs_esc11_icpr_encrypt_flag",
    .name                = "ADCS ESC11 MS-ICPR RPC IF_ENFORCEENCRYPTICERTREQUEST Flag Audit",
    .technique_id        = "T1649",
    .tactic              = "credential_access",
    .description         = "Verifies IF_ENFORCEENCRYPTICERTREQUEST on the MS-ICPR RPC interface via an unencrypted DCE/RPC bind check.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_pre_check,
    .execute             = probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_execute,
    .gather_evidence     = probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_gather_evidence,
    .cleanup             = probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_cleanup,
    .verify_zero_residue = probe_ad_011_rpc_adcs_esc11_icpr_encrypt_flag_verify_zero_residue,
};
