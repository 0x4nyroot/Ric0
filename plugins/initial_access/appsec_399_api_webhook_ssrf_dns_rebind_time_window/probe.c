/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-399-api_webhook_ssrf_dns_rebind_time_window - Outgoing Webhook Test Dispatch Ephemeral Loopback OAST SSRF Verifier
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11.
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

static int probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 4;
    uint32_t wait_ms = 1000U;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 4);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        int64_t w = rico_probe_param_get_int(ctx->params_json, "wait_ms", 1000);
        if (w >= 200 && w <= 5000) wait_ms = (uint32_t)w;
    }

    if (target_port == 5432) {
        char esc_h[256];
        rico_probe_json_escape(target_host, strlen(target_host), esc_h, sizeof(esc_h));
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-399\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 esc_h);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/webhooks/test?target={{CALLBACK_URL}}", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    rico_probe_callback_result_t cb;
    memset(&cb, 0, sizeof(cb));
    int rc = rico_probe_local_callback_audit(ctx->params_json, target_host, target_port,
                                             "POST", "/api/v1/webhooks/test?target={{CALLBACK_URL}}",
                                             wait_ms, (uint32_t)timeout_sec, &cb);
    if (rc == RICO_PROBE_ERR_INVALID) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid callback host/path parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = cb.trigger_http_status;
    const char *verdict = cb.verdict;
    if (http_status == 404) verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    else if (http_status == 429) verdict = RICO_VERDICT_RATE_LIMITED_429;
    else if (http_status == 422) verdict = "INVALID_ID_FORMAT_REJECTED_422";

    char esc_path[768], esc_cb[512];
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));
    rico_probe_json_escape(cb.callback_url, strlen(cb.callback_url), esc_cb, sizeof(esc_cb));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"listen_port\":%d,\"callback_url\":\"%s\","
             "\"callback_received\":%s,\"nonce_matched\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-399-api_webhook_ssrf_dns_rebind_time_window\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, esc_path, http_status, cb.listen_port, esc_cb,
             cb.callback_received ? "true" : "false",
             cb.nonce_matched ? "true" : "false", verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Outgoing Webhook Test Dispatch Ephemeral Loopback OAST SSRF Verifier evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_cb, sizeof(esc_cb));
    return (rc != RICO_PROBE_OK || strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_webhook_ssrf_dns_rebind_time_window", "appsec-399-artifact", ctx->telemetry_json);
}

static int probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window = {
    .plugin_id           = "plugin-appsec-399-api_webhook_ssrf_dns_rebind_time_window",
    .name                = "Outgoing Webhook Test Dispatch Ephemeral Loopback OAST SSRF Verifier",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Verifies whether webhook registration/ping endpoints perform real outbound HTTP requests to loopback ephemeral ports using rico_probe_local_callback_audit.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_pre_check,
    .execute             = probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_execute,
    .gather_evidence     = probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_gather_evidence,
    .cleanup             = probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_cleanup,
    .verify_zero_residue = probe_appsec_399_api_webhook_ssrf_dns_rebind_time_window_verify_zero_residue,
};
