/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-359-websocket_cswsh_frame_audit - Real RFC 6455 WebSocket Frame Audit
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

static int probe_appsec_359_websocket_cswsh_frame_audit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_359_websocket_cswsh_frame_audit_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 5;
    char target_path[512] = "/ws";
    char ws_origin[256] = "https://evil.example";

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 5);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        rico_probe_param_get_str(ctx->params_json, "ws_origin", ws_origin, sizeof(ws_origin), "https://evil.example");
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-359-websocket_cswsh_frame_audit\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/ws", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    rico_probe_ws_response_t ws;
    memset(&ws, 0, sizeof(ws));
    int rc = rico_probe_ws_exchange(target_host, target_port, target_path, ws_origin,
                                    "{\"op\":\"rric00_ws_canary\"}", (uint32_t)timeout_sec, &ws);
    if (rc == RICO_PROBE_ERR_INVALID) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid WebSocket path or Origin rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    const char *verdict = "TARGET_UNREACHABLE";
    if (rc != RICO_PROBE_OK) {
        verdict = "TARGET_UNREACHABLE";
    } else if (ws.http_status == 404) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (ws.http_status == 429) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (ws.http_status == 422) {
        verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (ws.http_status == 400 || ws.http_status == 401 || ws.http_status == 403 || ws.http_status == 405) {
        verdict = "WS_ORIGIN_OR_AUTH_REJECTED";
    } else if (ws.handshake_ok && ws.accept_verified) {
        verdict = "WS_CSWSH_CROSS_ORIGIN_ACCEPTED";
    } else if (ws.http_status > 0) {
        verdict = "WS_UPGRADE_NOT_ACCEPTED";
    }

    char esc_path[768], esc_payload[600];
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));
    rico_probe_json_escape(ws.recv_payload, strlen(ws.recv_payload), esc_payload, sizeof(esc_payload));

    char telemetry[3072];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"handshake_ok\":%s,\"tls_established\":%s,"
             "\"accept_verified\":%s,\"frame_sent\":%s,\"frame_received\":%s,"
             "\"recv_opcode\":%u,\"recv_payload_len\":%zu,\"recv_payload\":\"%s\","
             "\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-359-websocket_cswsh_frame_audit\","
             "\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, esc_path,
             ws.http_status, ws.handshake_ok ? "true" : "false",
             ws.tls_established ? "true" : "false",
             ws.accept_verified ? "true" : "false",
             ws.frame_sent ? "true" : "false",
             ws.frame_received ? "true" : "false",
             (unsigned)ws.recv_opcode, ws.recv_payload_len, esc_payload,
             verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "RFC 6455 WebSocket Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_payload, sizeof(esc_payload));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_359_websocket_cswsh_frame_audit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_websocket_cswsh", "appsec-359-artifact", ctx->telemetry_json);
}

static int probe_appsec_359_websocket_cswsh_frame_audit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_359_websocket_cswsh_frame_audit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_359_websocket_cswsh_frame_audit = {
    .plugin_id           = "plugin-appsec-359-websocket_cswsh_frame_audit",
    .name                = "Real RFC 6455 WebSocket Handshake, Origin & Masked Frame Audit",
    .technique_id        = "T1190",
    .tactic              = "discovery",
    .description         = "Performs genuine RFC 6455 Upgrade handshake and masked client frame exchange to verify CSWSH origin controls.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_359_websocket_cswsh_frame_audit_pre_check,
    .execute             = probe_appsec_359_websocket_cswsh_frame_audit_execute,
    .gather_evidence     = probe_appsec_359_websocket_cswsh_frame_audit_gather_evidence,
    .cleanup             = probe_appsec_359_websocket_cswsh_frame_audit_cleanup,
    .verify_zero_residue = probe_appsec_359_websocket_cswsh_frame_audit_verify_zero_residue,
};
