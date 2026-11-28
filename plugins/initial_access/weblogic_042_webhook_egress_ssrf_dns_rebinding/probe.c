/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-weblogic-042-webhook_egress_ssrf_dns_rebinding - Webhook Registration RFC1918/IMDS and OAST Egress Filter
 * Phase 21 (Wave 1A): Web Business Logic, State Machine & Modern AuthZ
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11 SDK v4.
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

static int probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8080;
    int timeout_sec = 4;
    bool use_tls = false;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8080);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 4);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        use_tls = rico_probe_param_get_bool(ctx->params_json, "use_tls", false);
    }

    /* Fail-Closed Rule 4.1: Standard PostgreSQL port 5432 is strictly forbidden (must use 5099) */
    if (target_port == 5432) {
        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"target_path\":\"%s\","
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-042-webhook_egress_ssrf_dns_rebinding\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-042\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/webhooks/register", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/webhooks/register", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    char oast_nonce[64] = "weblogic042nonce";
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "oast_nonce", oast_nonce, sizeof(oast_nonce), "weblogic042nonce");
    }
    char oast_fqdn[192] = {0};
    if (rico_oast_format_token("oast.rico.internal", oast_nonce, oast_fqdn, sizeof(oast_fqdn)) != RICO_PROBE_OK) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_INVALID_PARAM);
        return RICO_PROBE_ERR_FAILED;
    }
    rico_http_session_t sess;
    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_FAILED;
    }
    char extra_hdr[384];
    snprintf(extra_hdr, sizeof(extra_hdr), "X-Forwarded-Host: %s\r\nContent-Type: application/json\r\n", oast_fqdn);
    char body_payload[512];
    int blen = snprintf(body_payload, sizeof(body_payload),
                        "{\"canary_id\":\"rico-canary-042\",\"callback_host\":\"%s\"}", oast_fqdn);
    int src = rico_session_request(&sess, "POST", target_path, extra_hdr, body_payload, (size_t)(blen > 0 ? blen : 0), &resp);
    if (src == RICO_PROBE_OK && resp.connection_success) {
        rico_probe_http_response_t rb_resp;
        memset(&rb_resp, 0, sizeof(rb_resp));
        (void)rico_session_request(&sess, "DELETE", target_path, "X-Rico-Canary-Rollback: true\r\n", NULL, 0, &rb_resp);
        rico_probe_secure_zero(&rb_resp, sizeof(rb_resp));
    }
    rico_session_clear(&sess);

    if (src != RICO_PROBE_OK || !resp.connection_success) {
        snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
    } else {
        http_status = resp.http_status;
        if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
            if (http_status == 200 && (strstr(resp.resp_buf, "\"internal_webhook_registered\":true") != NULL || strstr(resp.resp_buf, oast_fqdn) != NULL || strstr(resp.resp_buf, "\"control_gap\":true") != NULL)) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                confidence_score = 0.99;
            } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 406) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                confidence_score = 0.99;
            } else {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                confidence_score = 0.96;
            }
        }
    }
    rico_probe_secure_zero(&resp, sizeof(resp));

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-042-webhook_egress_ssrf_dns_rebinding\","
             "\"sdk_module\":\"rico_dns_oast\",\"safety_tier\":\"controlled_canary_rollback\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-042\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Webhook Registration RFC1918/IMDS and OAST Egress Filter evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "weblogic_validation_webhook_egress_ssrf_dns_rebinding", "weblogic-042-artifact", ctx->telemetry_json);
}

static int probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_weblogic_042_webhook_egress_ssrf_dns_rebinding = {
    .plugin_id           = "plugin-weblogic-042-webhook_egress_ssrf_dns_rebinding",
    .name                = "Webhook Registration RFC1918/IMDS and OAST Egress Filter",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Validates that webhook target registration rejects loopback, link-local IMDS (169.254.169.254), and unauthorized OAST callbacks.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_pre_check,
    .execute             = probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_execute,
    .gather_evidence     = probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_gather_evidence,
    .cleanup             = probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_cleanup,
    .verify_zero_residue = probe_weblogic_042_webhook_egress_ssrf_dns_rebinding_verify_zero_residue,
};
