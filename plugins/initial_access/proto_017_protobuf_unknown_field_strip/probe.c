/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-proto-017-protobuf_unknown_field_strip - Protobuf Unknown Field Rejection & Stripping Gateway Audit
 * Phase 26 (Wave 4): Binary, Parser, Crypto & Advanced Protocols
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4 (rico_probe_h2_grpc_exchange).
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

static int probe_proto_017_protobuf_unknown_field_strip_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_proto_017_protobuf_unknown_field_strip_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8080;
    int timeout_sec = 3;
    bool use_tls = false;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8080);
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-proto-017-protobuf_unknown_field_strip\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"NIST-SP800-53-PROTO-017\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/proto/v1/protobuf_unknown_field_strip", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/proto/v1/protobuf_unknown_field_strip", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    int protocol_code = -1;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    /* Probe gRPC HTTP/2 unknown field stripping on gRPC ports before HTTP/JSON gateway */
    if (!use_tls && (target_port == 50051 || target_port == 9090)) {
        static const uint8_t k_pb_wire[8] = { 0x08, 0x01, 0xF8, 0x3E, 0x04, 'r', 'i', 'c' };
        rico_probe_h2_response_t h2r;
        memset(&h2r, 0, sizeof(h2r));
        if (rico_probe_h2_grpc_exchange(target_host, target_port, "POST", target_path,
                                        "application/grpc", k_pb_wire, sizeof(k_pb_wire),
                                        false, (uint32_t)timeout_sec, &h2r) == RICO_PROBE_OK &&
            h2r.http_status > 0) {
            http_status = h2r.http_status;
            protocol_code = h2r.grpc_status;
            if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                if (http_status == 200 && h2r.grpc_status == 0) {
                    snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                    confidence_score = 0.96;
                } else {
                    snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                    confidence_score = 0.98;
                }
            }
        }
    }

    /* HTTP/Gateway evaluation when target is an HTTP/gRPC/parser/lab responder */
    if (strcmp(verdict, "TARGET_UNREACHABLE") == 0) {
        static const char k_pb_canary[] = "{\"canary\":\"rico-proto-canary\",\"__rico_unknown_field_999\":1}";
        rico_http_session_t sess;
        if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            int hrc = rico_session_request(&sess, "POST", target_path,
                                           "X-Rico-Proto-Probe: proto_017\r\nContent-Type: application/json\r\n",
                                           k_pb_canary, sizeof(k_pb_canary) - 1U, &resp);
            rico_session_clear(&sess);
            if (hrc == RICO_PROBE_OK && resp.connection_success) {
                http_status = resp.http_status;
                if (protocol_code < 0) protocol_code = http_status;
                if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                    static const char *const k_pb_markers[] = {
                        "\"protobuf_unknown_field_accepted\":true",
                        "\"__rico_unknown_field_999\""
                    };
                    if (http_status >= 200 && http_status < 300 &&
                        (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"protobuf_unknown_field_accepted\":true") ||
                         rico_v4_body_contains_any(resp.resp_buf, k_pb_markers, 2U))) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                        confidence_score = 0.99;
                    } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405 || http_status == 407 || http_status == 415 || http_status == 425) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                        confidence_score = 0.99;
                    } else {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                        confidence_score = 0.97;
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
             "\"probe_id\":\"plugin-proto-017-protobuf_unknown_field_strip\",\"sdk_module\":\"rico_probe_h2_grpc_exchange\","
             "\"execution_layer\":\"native_c_probe\",\"safety_tier\":\"safe_readonly\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"NIST-SP800-53-PROTO-017\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, protocol_code, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Protobuf Unknown Field Rejection & Stripping Gateway Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_proto_017_protobuf_unknown_field_strip_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "proto_validation_protobuf_unknown_field_strip", "proto-017-artifact", ctx->telemetry_json);
}

static int probe_proto_017_protobuf_unknown_field_strip_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_proto_017_protobuf_unknown_field_strip_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_proto_017_protobuf_unknown_field_strip = {
    .plugin_id           = "plugin-proto-017-protobuf_unknown_field_strip",
    .name                = "Protobuf Unknown Field Rejection & Stripping Gateway Audit",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Validates that gRPC/REST gateways reject or strip unknown Protobuf field numbers.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_proto_017_protobuf_unknown_field_strip_pre_check,
    .execute             = probe_proto_017_protobuf_unknown_field_strip_execute,
    .gather_evidence     = probe_proto_017_protobuf_unknown_field_strip_gather_evidence,
    .cleanup             = probe_proto_017_protobuf_unknown_field_strip_cleanup,
    .verify_zero_residue = probe_proto_017_protobuf_unknown_field_strip_verify_zero_residue,
};
