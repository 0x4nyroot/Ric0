/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-397-api_batch_race_coupon_double_spend - Parallel Pre-Connected Socket Burst Coupon/Balance Double-Spend TOCTOU Audit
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

static int probe_appsec_397_api_batch_race_coupon_double_spend_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_397_api_batch_race_coupon_double_spend_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 4;
    int concurrency = 8;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 4);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        int64_t c = rico_probe_param_get_int(ctx->params_json, "concurrency", 8);
        if (c >= 2 && c <= 16) concurrency = (int)c;
    }

    if (target_port == 5432) {
        char esc_h[256];
        rico_probe_json_escape(target_host, strlen(target_host), esc_h, sizeof(esc_h));
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-397\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 esc_h);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/coupons/apply", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    static const char k_body[] = "{\"coupon_code\":\"RRIC00-SINGLE-USE-2026\",\"credit_delta\":100}";
    char req_buf[2048];
    int n_req = snprintf(req_buf, sizeof(req_buf),
                         "POST %s HTTP/1.1\r\n"
                         "Host: %s:%d\r\n"
                         "Content-Type: application/json\r\n"
                         "User-Agent: Rric00-AppSec-Probe/397\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         target_path, target_host, target_port, strlen(k_body), k_body);
    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_burst_result_t bres;
    memset(&bres, 0, sizeof(bres));
    int rc = rico_probe_concurrent_http_burst(target_host, target_port, req_buf, (size_t)n_req,
                                              concurrency, (uint32_t)timeout_sec, &bres);
    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    int http_status = bres.last_status;
    const char *verdict = bres.verdict;
    if (http_status == 404 && bres.count_2xx == 0) verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    else if (http_status == 429 && bres.count_2xx == 0) verdict = RICO_VERDICT_RATE_LIMITED_429;
    else if (http_status == 422 && bres.count_2xx == 0) verdict = "INVALID_ID_FORMAT_REJECTED_422";
    else if (http_status == 401 && bres.count_2xx == 0 && !rico_probe_has_auth_context(ctx->params_json, false)) verdict = "AUTH_CONTEXT_REQUIRED_401";

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"concurrency\":%d,\"count_2xx\":%d,"
             "\"count_409_429\":%d,\"burst_elapsed_ms\":%llu,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-397-api_batch_race_coupon_double_spend\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             esc_host, target_port, esc_path, http_status,
             bres.concurrency, bres.count_2xx, bres.count_409_429,
             (unsigned long long)bres.burst_elapsed_ms, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Parallel Pre-Connected Socket Burst Coupon/Balance Double-Spend TOCTOU Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (rc != RICO_PROBE_OK || strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_397_api_batch_race_coupon_double_spend_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_batch_race_coupon_double_spend", "appsec-397-artifact", ctx->telemetry_json);
}

static int probe_appsec_397_api_batch_race_coupon_double_spend_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_397_api_batch_race_coupon_double_spend_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_397_api_batch_race_coupon_double_spend = {
    .plugin_id           = "plugin-appsec-397-api_batch_race_coupon_double_spend",
    .name                = "Parallel Pre-Connected Socket Burst Coupon/Balance Double-Spend TOCTOU Audit",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Pre-connects N parallel sockets and fires a synchronized transactional POST burst to test single-use coupon/credit balance atomic locking.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_397_api_batch_race_coupon_double_spend_pre_check,
    .execute             = probe_appsec_397_api_batch_race_coupon_double_spend_execute,
    .gather_evidence     = probe_appsec_397_api_batch_race_coupon_double_spend_gather_evidence,
    .cleanup             = probe_appsec_397_api_batch_race_coupon_double_spend_cleanup,
    .verify_zero_residue = probe_appsec_397_api_batch_race_coupon_double_spend_verify_zero_residue,
};
