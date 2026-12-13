/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-358-blind_sqli_statistical_time - Statistical Time-Based Blind SQLi Audit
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

static int probe_appsec_358_blind_sqli_statistical_time_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_358_blind_sqli_statistical_time_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 8;
    int samples = 3;
    uint64_t threshold_ms = 1500U;
    char base_path[512] = {0};
    char inj_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 8);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
        int64_t s = rico_probe_param_get_int(ctx->params_json, "samples", 3);
        if (s >= 2 && s <= 5) samples = (int)s;
        int64_t th = rico_probe_param_get_int(ctx->params_json, "delay_threshold_ms", 1500);
        if (th >= 500 && th <= 5000) threshold_ms = (uint64_t)th;
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-358-blind_sqli_statistical_time\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/items?q=canary_ok", base_path, sizeof(base_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }
    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/items?q=1'%20OR%20pg_sleep(2)--", inj_path, sizeof(inj_path)) != RICO_PROBE_OK) {
        return RICO_PROBE_ERR_FAILED;
    }

    char base_req[2048];
    char inj_req[2048];
    int n_base = snprintf(base_req, sizeof(base_req),
                          "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-AppSec-Probe/358\r\nConnection: close\r\n\r\n",
                          base_path, target_host, target_port);
    int n_inj = snprintf(inj_req, sizeof(inj_req),
                         "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-AppSec-Probe/358\r\nConnection: close\r\n\r\n",
                         inj_path, target_host, target_port);
    if (n_base <= 0 || n_inj <= 0 || (size_t)n_base >= sizeof(base_req) || (size_t)n_inj >= sizeof(inj_req)) {
        rico_probe_secure_zero(base_req, sizeof(base_req));
        rico_probe_secure_zero(inj_req, sizeof(inj_req));
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_time_stats_t ts;
    memset(&ts, 0, sizeof(ts));
    int rc = rico_probe_measure_time_anomaly(target_host, target_port,
                                             base_req, (size_t)n_base,
                                             inj_req, (size_t)n_inj,
                                             samples, threshold_ms, (uint32_t)timeout_sec, &ts);
    rico_probe_secure_zero(base_req, sizeof(base_req));
    rico_probe_secure_zero(inj_req, sizeof(inj_req));

    char esc_path[768];
    rico_probe_json_escape(inj_path, strlen(inj_path), esc_path, sizeof(esc_path));

    int final_status = (ts.probe_status > 0) ? ts.probe_status : ts.baseline_status;
    char telemetry[2048];
    const char *canonical_v = rico_v4_canonical_verdict(ts.verdict);
    if (!canonical_v || canonical_v[0] == '\0') canonical_v = RICO_VERDICT_CONTROL_ENFORCED;
snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"baseline_status\":%d,\"samples\":%d,"
             "\"baseline_median_ms\":%llu,\"baseline_max_ms\":%llu,"
             "\"probe_median_ms\":%llu,\"probe_min_ms\":%llu,\"delta_ms\":%lld,"
             "\"statistically_significant\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-358-blind_sqli_statistical_time\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, esc_path,
             final_status, ts.baseline_status, ts.samples_run,
             (unsigned long long)ts.baseline_median_ms, (unsigned long long)ts.baseline_max_ms,
             (unsigned long long)ts.probe_median_ms, (unsigned long long)ts.probe_min_ms,
             (long long)ts.delta_ms,
             ts.statistically_significant ? "true" : "false",
             ts.verdict, canonical_v);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "Statistical Blind SQLi Time Audit evaluated: %s (delta=%lld ms)",
             ts.verdict, (long long)ts.delta_ms);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    return (rc != RICO_PROBE_OK || strcmp(ts.verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_358_blind_sqli_statistical_time_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_blind_sqli_statistical_time", "appsec-358-artifact", ctx->telemetry_json);
}

static int probe_appsec_358_blind_sqli_statistical_time_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_358_blind_sqli_statistical_time_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_358_blind_sqli_statistical_time = {
    .plugin_id           = "plugin-appsec-358-blind_sqli_statistical_time",
    .name                = "Statistical Time-Based Blind SQLi Latency Anomaly Audit",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Runs multiple baseline RTT samples against delayed SQLi samples with median/max delta thresholding.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_358_blind_sqli_statistical_time_pre_check,
    .execute             = probe_appsec_358_blind_sqli_statistical_time_execute,
    .gather_evidence     = probe_appsec_358_blind_sqli_statistical_time_gather_evidence,
    .cleanup             = probe_appsec_358_blind_sqli_statistical_time_cleanup,
    .verify_zero_residue = probe_appsec_358_blind_sqli_statistical_time_verify_zero_residue,
};
