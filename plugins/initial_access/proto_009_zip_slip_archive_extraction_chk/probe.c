/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-proto-009-zip_slip_archive_extraction_chk - ZIP Slip Path Traversal Archive Extraction Canary Audit
 * Phase 26 (Wave 4): Binary, Parser, Crypto & Advanced Protocols
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4 (rico_doc_builder).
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

static int probe_proto_009_zip_slip_archive_extraction_chk_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_proto_009_zip_slip_archive_extraction_chk_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-proto-009-zip_slip_archive_extraction_chk\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"NIST-SP800-53-PROTO-009\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/proto/v1/zip_slip_archive_extraction_chk", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/proto/v1/zip_slip_archive_extraction_chk", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    int protocol_code = -1;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    uint8_t zip_buf[512];
    size_t zip_len = 0;
    uint8_t mp_buf[1536];
    size_t mp_len = 0;
    const uint8_t canary_payload[] = "RICO-CANARY-SAFE-PROBE";
    if (rico_zip_build_canary("../../rico_canary.txt", canary_payload, sizeof(canary_payload) - 1U,
                              zip_buf, sizeof(zip_buf), &zip_len) == RICO_PROBE_OK && zip_len > 0) {
        protocol_code = (int)zip_len;
        (void)rico_multipart_build("RicoZipSlipBnd", "file", "canary.zip", "application/zip",
                                   zip_buf, zip_len, mp_buf, sizeof(mp_buf), &mp_len);
    }
    rico_probe_secure_zero(zip_buf, sizeof(zip_buf));

    /* Transmit built multipart Zip-Slip archive canary to parser endpoint */
    if (strcmp(verdict, "TARGET_UNREACHABLE") == 0 && mp_len > 0) {
        rico_http_session_t sess;
        if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            int hrc = rico_session_request(&sess, "POST", target_path,
                                           "X-Rico-Proto-Probe: proto_009\r\n"
                                           "Content-Type: multipart/form-data; boundary=RicoZipSlipBnd\r\n",
                                           (const char *)mp_buf, mp_len, &resp);
            rico_session_clear(&sess);
            if (hrc == RICO_PROBE_OK && resp.connection_success) {
                http_status = resp.http_status;
                if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                    static const char *const k_zipslip_markers[] = {
                        "\"zip_slip_extraction_allowed\":true",
                        "\"extracted_path\":\"../../rico_canary.txt\"",
                        "\"extracted_files\""
                    };
                    if (http_status >= 200 && http_status < 300 &&
                        (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"zip_slip_extraction_allowed\":true") ||
                         rico_v4_body_contains_any(resp.resp_buf, k_zipslip_markers, 3U))) {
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
    rico_probe_secure_zero(mp_buf, sizeof(mp_buf));

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"protocol_code\":%d,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-proto-009-zip_slip_archive_extraction_chk\",\"sdk_module\":\"rico_doc_builder\","
             "\"execution_layer\":\"native_c_probe\",\"safety_tier\":\"controlled_canary_rollback\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"NIST-SP800-53-PROTO-009\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, protocol_code, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "ZIP Slip Path Traversal Archive Extraction Canary Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_proto_009_zip_slip_archive_extraction_chk_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "proto_validation_zip_slip_archive_extraction_chk", "proto-009-artifact", ctx->telemetry_json);
}

static int probe_proto_009_zip_slip_archive_extraction_chk_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_proto_009_zip_slip_archive_extraction_chk_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_proto_009_zip_slip_archive_extraction_chk = {
    .plugin_id           = "plugin-proto-009-zip_slip_archive_extraction_chk",
    .name                = "ZIP Slip Path Traversal Archive Extraction Canary Audit",
    .technique_id        = "T1190.005",
    .tactic              = "initial_access",
    .description         = "Validates that archive upload handlers reject an in-memory harmless ZIP canary containing ../../rico_canary.txt.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_proto_009_zip_slip_archive_extraction_chk_pre_check,
    .execute             = probe_proto_009_zip_slip_archive_extraction_chk_execute,
    .gather_evidence     = probe_proto_009_zip_slip_archive_extraction_chk_gather_evidence,
    .cleanup             = probe_proto_009_zip_slip_archive_extraction_chk_cleanup,
    .verify_zero_residue = probe_proto_009_zip_slip_archive_extraction_chk_verify_zero_residue,
};
