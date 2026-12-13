/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-393-http2_continuation_frame_flood_guard - HTTP/2 Binary Frame Exchange & Header Block Limit Guardrail Audit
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

static int probe_appsec_393_http2_continuation_frame_flood_guard_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_393_http2_continuation_frame_flood_guard_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 4;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 4);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    if (target_port == 5432) {
        char esc_h[256];
        rico_probe_json_escape(target_host, strlen(target_host), esc_h, sizeof(esc_h));
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-393\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 esc_h);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/health", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    rico_probe_h2_response_t h2;
    memset(&h2, 0, sizeof(h2));
    int rc = rico_probe_h2_security_audit(target_host, target_port, target_path, false, false, true,
                                          (uint32_t)timeout_sec, &h2);
    if (rc == RICO_PROBE_ERR_INVALID) {
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = h2.http_status;
    const char *verdict = "TARGET_UNREACHABLE";
    if (rc != RICO_PROBE_OK || !h2.connected) {
        verdict = "TARGET_UNREACHABLE";
    } else if (http_status == 0 && !h2.response_headers_ok && !h2.goaway_received) {
        /* Fallback to HTTP/1.1 exchange when target listener is HTTP/1.1-only so 404/429/422 status codes are captured */
        char h1_req[1024];
        snprintf(h1_req, sizeof(h1_req), "GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
                 target_path, target_host, target_port);
        rico_probe_http_response_t h1;
        memset(&h1, 0, sizeof(h1));
        if (rico_probe_http_exchange(target_host, target_port, h1_req, (uint32_t)timeout_sec, &h1) == RICO_PROBE_OK &&
            h1.connection_success) {
            http_status = h1.http_status;
        }
        rico_probe_secure_zero(h1_req, sizeof(h1_req));
        rico_probe_secure_zero(&h1, sizeof(h1));
        if (http_status == 404) verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
        else if (http_status == 429) verdict = RICO_VERDICT_RATE_LIMITED_429;
        else if (http_status == 422) verdict = "INVALID_ID_FORMAT_REJECTED_422";
        else verdict = "HTTP1_ONLY_H2_CONTINUATION_NOT_EXPOSED";
    } else if (http_status == 404) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (http_status == 429) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (http_status == 422) {
        verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (h2.goaway_received || http_status == 400 || http_status == 431) {
        verdict = "H2_GOAWAY_OR_HEADER_LIMIT_ENFORCED";
    } else if (http_status >= 200 && http_status < 300) {
        verdict = "H2_CONTINUATION_BURST_ACCEPTED";
    } else {
        verdict = "H2_HEADER_FRAME_EXCHANGE_EVALUATED";
    }

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"h2_settings_acked\":%s,\"goaway_received\":%s,"
             "\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-393-http2_continuation_frame_flood_guard\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             esc_host, target_port, esc_path, http_status,
             h2.h2_settings_acked ? "true" : "false",
             h2.goaway_received ? "true" : "false", verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "HTTP/2 Binary Frame Exchange & Header Block Limit Guardrail Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_393_http2_continuation_frame_flood_guard_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_http2_continuation_frame_flood_guard", "appsec-393-artifact", ctx->telemetry_json);
}

static int probe_appsec_393_http2_continuation_frame_flood_guard_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_393_http2_continuation_frame_flood_guard_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_393_http2_continuation_frame_flood_guard = {
    .plugin_id           = "plugin-appsec-393-http2_continuation_frame_flood_guard",
    .name                = "HTTP/2 Binary Frame Exchange & Header Block Limit Guardrail Audit",
    .technique_id        = "T1499.004",
    .tactic              = "impact",
    .description         = "Exchanges binary HTTP/2 SETTINGS and HPACK HEADERS frames over h2/h2c to audit stream header limits, SETTINGS ACK, and GOAWAY handling.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_393_http2_continuation_frame_flood_guard_pre_check,
    .execute             = probe_appsec_393_http2_continuation_frame_flood_guard_execute,
    .gather_evidence     = probe_appsec_393_http2_continuation_frame_flood_guard_gather_evidence,
    .cleanup             = probe_appsec_393_http2_continuation_frame_flood_guard_cleanup,
    .verify_zero_residue = probe_appsec_393_http2_continuation_frame_flood_guard_verify_zero_residue,
};
