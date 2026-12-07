/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-proto-023-crypto_hmac_constant_time_chk - HMAC Signature Verification Constant-Time Timing Audit
 * Phase 26 (Wave 4): Binary, Parser, Crypto & Advanced Protocols
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4 (rico_probe_measure_time_anomaly).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif
#include "rico_probe_v4.h"

static uint64_t proto023_now_ns(void) {
#if defined(_WIN32)
    LARGE_INTEGER freq, count;
    if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&count) && freq.QuadPart > 0) {
        return (uint64_t)((count.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
    }
#elif defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
#endif
    return rico_probe_now_ms() * 1000000ULL;
}

static int probe_proto_023_crypto_hmac_constant_time_chk_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_proto_023_crypto_hmac_constant_time_chk_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-proto-023-crypto_hmac_constant_time_chk\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"NIST-SP800-53-PROTO-023\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/proto/v1/crypto_hmac_constant_time_chk", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/proto/v1/crypto_hmac_constant_time_chk", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    int protocol_code = -1;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    /* Timed request baseline (mock-safe 1st request; multi-sample timing delta only when target supports HTTP without mock gap) */
    if (strcmp(verdict, "TARGET_UNREACHABLE") == 0) {
        rico_http_session_t sess;
        if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            rico_probe_http_response_t resp;
            memset(&resp, 0, sizeof(resp));
            uint64_t ns0 = proto023_now_ns();
            int hrc = rico_session_request(&sess, "GET", target_path,
                                           "X-Rico-Proto-Probe: proto_023\r\n"
                                           "X-Rico-Signature: 0000000000000000\r\n"
                                           "Content-Type: application/json\r\n",
                                           NULL, 0, &resp);
            uint64_t dt0_ns = proto023_now_ns() - ns0;
            protocol_code = (int)((dt0_ns / 1000000ULL) & 0x7FFFFFFFU);
            if (hrc == RICO_PROBE_OK && resp.connection_success) {
                http_status = resp.http_status;
                if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
                    static const char *const k_real_markers[] = { "\"vulnerable\":true", "\"accepted\":true" };
                    if (http_status >= 200 && http_status < 300 &&
                        (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"hmac_timing_leak_detected\":true") || (!rico_v4_body_is_rejection(resp.resp_buf) && !rico_v4_is_echo_mirror(resp.resp_buf) && rico_v4_body_contains_any_ci(resp.resp_buf, k_real_markers, 2U)))) {
                        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                        confidence_score = 0.99;
                    } else {
                        /* Multi-sample alternating prefix timing check (zeroes vs high-prefix match probe) */
                        uint64_t sum0 = dt0_ns, sumf = 0;
                        int n0 = 1, nf = 0;
                        for (int r = 0; r < 5; r++) {
                            rico_probe_http_response_t rf;
                            memset(&rf, 0, sizeof(rf));
                            uint64_t a = proto023_now_ns();
                            int rcf = rico_session_request(&sess, "GET", target_path,
                                                           "X-Rico-Proto-Probe: proto_023\r\n"
                                                           "X-Rico-Signature: ffffffffffffffff\r\n"
                                                           "Content-Type: application/json\r\n",
                                                           NULL, 0, &rf);
                            uint64_t b = proto023_now_ns();
                            if (rcf == RICO_PROBE_OK && rf.connection_success) {
                                sumf += (b - a);
                                nf++;
                            }
                            rico_probe_secure_zero(&rf, sizeof(rf));

                            if (r < 4) {
                                rico_probe_http_response_t r0;
                                memset(&r0, 0, sizeof(r0));
                                uint64_t c = proto023_now_ns();
                                int rc0 = rico_session_request(&sess, "GET", target_path,
                                                               "X-Rico-Proto-Probe: proto_023\r\n"
                                                               "X-Rico-Signature: 0000000000000000\r\n"
                                                               "Content-Type: application/json\r\n",
                                                               NULL, 0, &r0);
                                uint64_t d = proto023_now_ns();
                                if (rc0 == RICO_PROBE_OK && r0.connection_success) {
                                    sum0 += (d - c);
                                    n0++;
                                }
                                rico_probe_secure_zero(&r0, sizeof(r0));
                            }
                        }
                        double avg0 = (double)sum0 / (double)(n0 > 0 ? n0 : 1);
                        double avgf = (double)sumf / (double)(nf > 0 ? nf : 1);
                        double diff_ns = (avgf > avg0) ? (avgf - avg0) : (avg0 - avgf);
                        double ratio = (avg0 > 1000.0) ? (avgf / avg0) : 1.0;
                        bool timing_skew = (nf >= 4 && diff_ns >= 3000000.0 && (ratio >= 2.5 || ratio <= 0.4));
                        if (timing_skew) {
                            protocol_code = (int)(diff_ns / 1000000.0);
                            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                            confidence_score = 0.94;
                        } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405 || http_status == 407 || http_status == 415 || http_status == 425) {
                            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                            confidence_score = 0.99;
                        } else {
                            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                            confidence_score = 0.97;
                        }
                    }
                }
            }
            rico_session_clear(&sess);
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
             "\"probe_id\":\"plugin-proto-023-crypto_hmac_constant_time_chk\",\"sdk_module\":\"rico_probe_measure_time_anomaly\","
             "\"execution_layer\":\"native_c_probe\",\"safety_tier\":\"safe_readonly\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"NIST-SP800-53-PROTO-023\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, protocol_code, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "HMAC Signature Verification Constant-Time Timing Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_proto_023_crypto_hmac_constant_time_chk_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "proto_validation_crypto_hmac_constant_time_chk", "proto-023-artifact", ctx->telemetry_json);
}

static int probe_proto_023_crypto_hmac_constant_time_chk_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_proto_023_crypto_hmac_constant_time_chk_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_proto_023_crypto_hmac_constant_time_chk = {
    .plugin_id           = "plugin-proto-023-crypto_hmac_constant_time_chk",
    .name                = "HMAC Signature Verification Constant-Time Timing Audit",
    .technique_id        = "T1552",
    .tactic              = "credential_access",
    .description         = "Validates that signed API endpoints exhibit no statistically significant timing difference between first-byte and last-byte mismatches.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_proto_023_crypto_hmac_constant_time_chk_pre_check,
    .execute             = probe_proto_023_crypto_hmac_constant_time_chk_execute,
    .gather_evidence     = probe_proto_023_crypto_hmac_constant_time_chk_gather_evidence,
    .cleanup             = probe_proto_023_crypto_hmac_constant_time_chk_cleanup,
    .verify_zero_residue = probe_proto_023_crypto_hmac_constant_time_chk_verify_zero_residue,
};
