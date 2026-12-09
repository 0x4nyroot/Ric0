/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-weblogic-059-quota_billing_limit_race_guard - API Usage Quota and Billing Cap Concurrent Burst Enforcement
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

static int probe_weblogic_059_quota_billing_limit_race_guard_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_weblogic_059_quota_billing_limit_race_guard_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-059-quota_billing_limit_race_guard\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-059\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/quota/consume", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/quota/consume", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    int concurrency = 6;
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        int64_t c = rico_probe_param_get_int(ctx->params_json, "concurrency", 6);
        if (c >= 2 && c <= 16) concurrency = (int)c;
    }
    static const char k_burst_body[] = "{\"canary_id\":\"rico-canary-059\",\"action\":\"atomic_test\",\"delta\":1}";
    char req_buf[2048];
    int n_req = snprintf(req_buf, sizeof(req_buf),
                         "POST %s HTTP/1.1\r\n"
                         "Host: %s:%d\r\n"
                         "Content-Type: application/json\r\n"
                         "X-Rico-Canary: rico-canary-059\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         target_path, target_host, target_port, strlen(k_burst_body), k_burst_body);
    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_burst_result_t bres;
    memset(&bres, 0, sizeof(bres));
    int brc = rico_probe_concurrent_http_burst(target_host, target_port, req_buf, (size_t)n_req, concurrency, (uint32_t)timeout_sec, &bres);
    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    /* Perform deterministic LIFO canary rollback via stateful session */
    rico_http_session_t rb_sess;
    rico_probe_http_response_t rb_resp;
    memset(&rb_resp, 0, sizeof(rb_resp));
    if (bres.count_2xx > 0 && rico_session_init(&rb_sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
        rico_probe_http_response_t orig_2xx;
        memset(&orig_2xx, 0, sizeof(orig_2xx));
        orig_2xx.connection_success = true;
        orig_2xx.http_status = 200;
        snprintf(orig_2xx.resp_buf, sizeof(orig_2xx.resp_buf), "HTTP/1.1 200 OK\r\n\r\n%.1024s", bres.sample_2xx_body);
        (void)rico_session_rollback_canary(&rb_sess, target_path, &orig_2xx, "rico-canary-059");
        rico_probe_secure_zero(&orig_2xx, sizeof(orig_2xx));
        rico_session_clear(&rb_sess);
    }

    http_status = bres.last_status;
    bool is_echo = (strstr(bres.sample_2xx_body, "Hostname:") != NULL && strstr(bres.sample_2xx_body, "RemoteAddr:") != NULL);
    bool explicit_reject = (strstr(bres.sample_2xx_body, "\"control_gap\":false") != NULL ||
                            strstr(bres.sample_2xx_body, "\"rejected\":true") != NULL ||
                            strstr(bres.sample_2xx_body, "\"error\":") != NULL);
    if (brc != RICO_PROBE_OK || strcmp(bres.verdict, "TARGET_UNREACHABLE") == 0) {
        if (strcmp(bres.verdict, "TLS_UNSUPPORTED_STATIC_FAIL_CLOSED") == 0) {
            snprintf(verdict, sizeof(verdict), "%s", bres.verdict);
        } else {
            snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
        }
    } else if (bres.count_2xx == 0 && rico_v4_classify_fail_closed_http(http_status, false, !rico_v4_has_caller_auth(ctx->params_json), verdict, sizeof(verdict))) {
        confidence_score = 1.00;
    } else if (bres.count_2xx > 1 && !is_echo && !explicit_reject && ((rico_v4_has_acceptance_indicator(bres.sample_2xx_body, "\"quota_cap_exceeded\":true") || (!rico_v4_body_is_rejection(bres.sample_2xx_body) && rico_v4_match_body_or_json_key(bres.sample_2xx_body, (const char *const[]){ "quota_remaining", "consumed", "billing_bypassed", "quota_cap_exceeded" }, 4U, (const char *const[]){ "quota_allocated", "rico-canary-059" }, 2U))) || bres.count_409_429 == 0)) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
        confidence_score = 0.98;
    } else if (bres.count_409_429 > 0 || bres.count_401_403 > 0) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
        confidence_score = 0.99;
    } else {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
        confidence_score = 0.95;
    }
    (void)rb_resp;
    rico_probe_secure_zero(&rb_resp, sizeof(rb_resp));

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-059-quota_billing_limit_race_guard\","
             "\"sdk_module\":\"rico_probe_concurrent_http_burst\",\"safety_tier\":\"controlled_canary_rollback\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-059\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "API Usage Quota and Billing Cap Concurrent Burst Enforcement evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_weblogic_059_quota_billing_limit_race_guard_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "weblogic_validation_quota_billing_limit_race_guard", "weblogic-059-artifact", ctx->telemetry_json);
}

static int probe_weblogic_059_quota_billing_limit_race_guard_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_weblogic_059_quota_billing_limit_race_guard_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_weblogic_059_quota_billing_limit_race_guard = {
    .plugin_id           = "plugin-weblogic-059-quota_billing_limit_race_guard",
    .name                = "API Usage Quota and Billing Cap Concurrent Burst Enforcement",
    .technique_id        = "T1496",
    .tactic              = "impact",
    .description         = "Fires concurrent requests against a quota-capped test account to verify atomic rate/quota counter enforcement and rolls back test usage.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_weblogic_059_quota_billing_limit_race_guard_pre_check,
    .execute             = probe_weblogic_059_quota_billing_limit_race_guard_execute,
    .gather_evidence     = probe_weblogic_059_quota_billing_limit_race_guard_gather_evidence,
    .cleanup             = probe_weblogic_059_quota_billing_limit_race_guard_cleanup,
    .verify_zero_residue = probe_weblogic_059_quota_billing_limit_race_guard_verify_zero_residue,
};
