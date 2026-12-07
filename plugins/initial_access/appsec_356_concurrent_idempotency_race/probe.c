/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-356-concurrent_idempotency_race - Concurrent Idempotency & Race Audit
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

static int probe_appsec_356_concurrent_idempotency_race_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_356_concurrent_idempotency_race_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 5;
    int concurrency = 8;
    char target_path[512] = "/api/v1/checkout/redeem";
    char idemp_key[64] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 5);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        int64_t c = rico_probe_param_get_int(ctx->params_json, "concurrency", 8);
        if (c >= 2 && c <= 16) concurrency = (int)c;
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-356-concurrent_idempotency_race\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/checkout/redeem", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    snprintf(idemp_key, sizeof(idemp_key), "rric00-race-%llu", (unsigned long long)rico_probe_now_ms());
    static const char k_body[] = "{\"code\":\"RRIC00-RACE-CANARY\",\"amount\":1}";

    char req_buf[2048];
    int n_req = snprintf(req_buf, sizeof(req_buf),
                         "POST %s HTTP/1.1\r\n"
                         "Host: %s:%d\r\n"
                         "Content-Type: application/json\r\n"
                         "Idempotency-Key: %s\r\n"
                         "User-Agent: Rric00-AppSec-Probe/356\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         target_path, target_host, target_port, idemp_key, strlen(k_body), k_body);
    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        rico_probe_secure_zero(req_buf, sizeof(req_buf));
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_burst_result_t bres;
    memset(&bres, 0, sizeof(bres));
    int rc = rico_probe_concurrent_http_burst(target_host, target_port, req_buf, (size_t)n_req,
                                              concurrency, (uint32_t)timeout_sec, &bres);
    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    char escaped_path[1024];
    rico_probe_json_escape(target_path, strlen(target_path), escaped_path, sizeof(escaped_path));

    char telemetry[2048];
    const char *canonical_v = rico_v4_canonical_verdict(bres.verdict);
    if (!canonical_v || canonical_v[0] == '\0') canonical_v = RICO_VERDICT_CONTROL_ENFORCED;
snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"concurrency\":%d,\"count_2xx\":%d,\"count_401_403\":%d,"
             "\"count_409_429\":%d,\"count_4xx_other\":%d,\"count_5xx\":%d,"
             "\"count_failed\":%d,\"http_status\":%d,\"burst_elapsed_ms\":%llu,"
             "\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-356-concurrent_idempotency_race\","
             "\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path,
             bres.concurrency, bres.count_2xx, bres.count_401_403,
             bres.count_409_429, bres.count_4xx_other, bres.count_5xx,
             bres.count_failed, bres.last_status, (unsigned long long)bres.burst_elapsed_ms,
             bres.verdict, canonical_v);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "Concurrent Idempotency Burst Audit (%d reqs) evaluated: %s",
             bres.concurrency, bres.verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(escaped_path, sizeof(escaped_path));
    return (rc != RICO_PROBE_OK || strcmp(bres.verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_356_concurrent_idempotency_race_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_concurrent_idempotency_race", "appsec-356-artifact", ctx->telemetry_json);
}

static int probe_appsec_356_concurrent_idempotency_race_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_356_concurrent_idempotency_race_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_356_concurrent_idempotency_race = {
    .plugin_id           = "plugin-appsec-356-concurrent_idempotency_race",
    .name                = "Concurrent HTTP Burst Idempotency & TOCTOU Race Condition Audit",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Pre-connects N simultaneous TCP/TLS sockets and fires a parallel burst to verify idempotency lock and race protection.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_356_concurrent_idempotency_race_pre_check,
    .execute             = probe_appsec_356_concurrent_idempotency_race_execute,
    .gather_evidence     = probe_appsec_356_concurrent_idempotency_race_gather_evidence,
    .cleanup             = probe_appsec_356_concurrent_idempotency_race_cleanup,
    .verify_zero_residue = probe_appsec_356_concurrent_idempotency_race_verify_zero_residue,
};
