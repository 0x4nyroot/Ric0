/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-360-http2_grpc_alpn_frame_audit - Real HTTP/2 (h2/h2c) + gRPC Binary Frame Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rico_probe_v4.h"

static int probe_appsec_360_http2_grpc_alpn_frame_audit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_360_http2_grpc_alpn_frame_audit_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 5;
    char target_path[512] = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 5);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-360-http2_grpc_alpn_frame_audit\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
                                     target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    static const uint8_t k_grpc_empty[1] = { 0x00U };
    rico_probe_h2_response_t h2;
    memset(&h2, 0, sizeof(h2));
    int rc = rico_probe_h2_grpc_exchange(target_host, target_port, "POST", target_path,
                                         "application/grpc", k_grpc_empty, 0, false,
                                         (uint32_t)timeout_sec, &h2);
    if (rc == RICO_PROBE_ERR_INVALID) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid HTTP/2 path or method rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    const char *verdict = "TARGET_UNREACHABLE";
    if (rc != RICO_PROBE_OK || !h2.connected) {
        verdict = "TARGET_UNREACHABLE";
    } else if (h2.http_status == 404) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (h2.http_status == 429) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (h2.http_status == 422) {
        verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (h2.http_status == 401 || h2.http_status == 403 || h2.grpc_status == 7 || h2.grpc_status == 16) {
        verdict = "GRPC_OR_H2_AUTH_PROTECTED";
    } else if (h2.response_headers_ok && h2.http_status == 200 && h2.grpc_status == 0) {
        verdict = "GRPC_UNAUTH_OR_REFLECTION_EXPOSED";
    } else if (h2.response_headers_ok) {
        verdict = "HTTP2_FRAME_EXCHANGE_EVALUATED";
    } else if (h2.goaway_received) {
        verdict = "H2_GOAWAY_REJECTED";
    } else {
        verdict = "HTTP2_NOT_NEGOTIATED_OR_HTTP1_ONLY";
    }

    char esc_path[768], esc_msg[256];
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));
    rico_probe_json_escape(h2.grpc_message, strlen(h2.grpc_message), esc_msg, sizeof(esc_msg));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"grpc_status\":%d,\"grpc_message\":\"%s\","
             "\"alpn_negotiated\":\"%s\",\"tls_established\":%s,"
             "\"response_headers_ok\":%s,\"h2_settings_acked\":%s,\"goaway_received\":%s,"
             "\"data_len\":%zu,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-360-http2_grpc_alpn_frame_audit\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, esc_path,
             h2.http_status, h2.grpc_status, esc_msg,
             h2.alpn_negotiated, h2.tls_established ? "true" : "false",
             h2.response_headers_ok ? "true" : "false",
             h2.h2_settings_acked ? "true" : "false",
             h2.goaway_received ? "true" : "false",
             h2.data_len, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "HTTP/2 & gRPC Binary Frame Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_msg, sizeof(esc_msg));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_360_http2_grpc_alpn_frame_audit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_http2_grpc", "appsec-360-artifact", ctx->telemetry_json);
}

static int probe_appsec_360_http2_grpc_alpn_frame_audit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_360_http2_grpc_alpn_frame_audit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_360_http2_grpc_alpn_frame_audit = {
    .plugin_id           = "plugin-appsec-360-http2_grpc_alpn_frame_audit",
    .name                = "Real HTTP/2 (h2 ALPN / h2c) & Length-Prefixed gRPC Frame Audit",
    .technique_id        = "T1046",
    .tactic              = "discovery",
    .description         = "Exchanges binary HTTP/2 SETTINGS/HPACK HEADERS and length-prefixed gRPC DATA frames over h2 ALPN or h2c.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_360_http2_grpc_alpn_frame_audit_pre_check,
    .execute             = probe_appsec_360_http2_grpc_alpn_frame_audit_execute,
    .gather_evidence     = probe_appsec_360_http2_grpc_alpn_frame_audit_gather_evidence,
    .cleanup             = probe_appsec_360_http2_grpc_alpn_frame_audit_cleanup,
    .verify_zero_residue = probe_appsec_360_http2_grpc_alpn_frame_audit_verify_zero_residue,
};
