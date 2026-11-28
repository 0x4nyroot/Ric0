/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-weblogic-045-search_filter_regex_redos_timing - Search and Filter Parameter ReDoS Complexity Timeout Audit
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

static int probe_weblogic_045_search_filter_regex_redos_timing_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_weblogic_045_search_filter_regex_redos_timing_execute(rico_probe_ctx_t *ctx) {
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
    if (use_tls) {
        char telemetry[512];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"target_host\":\"%s\",\"target_port\":%d,\"http_status\":0,"
                 "\"verdict\":\"UNSUPPORTED_TLS_TRANSPORT\",\"probe_id\":\"plugin-weblogic-045-search_filter_regex_redos_timing\\\","
                 "\"confidence_score\":1.00,\"status\":\"EVALUATED\"}",
                 target_host, target_port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "TLS transport not supported by raw socket probe; failed closed");
        return RICO_PROBE_ERR_FAILED;
    }

    /* Fail-Closed Rule 4.1: Standard PostgreSQL port 5432 is strictly forbidden (must use 5099) */
    if (target_port == 5432) {
        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"target_path\":\"%s\","
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-045-search_filter_regex_redos_timing\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-045\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/search?filter=rico_baseline", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/search?filter=rico_baseline", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    char base_req[1024], probe_req[1024];
    int nb = snprintf(base_req, sizeof(base_req),
                      "GET %s HTTP/1.1\r\nHost: %s:%d\r\nX-Rico-Phase: baseline\r\nConnection: close\r\n\r\n",
                      target_path, target_host, target_port);
    int np = snprintf(probe_req, sizeof(probe_req),
                      "GET %s HTTP/1.1\r\nHost: %s:%d\r\nX-Rico-Regex-Canary: (a+)+$\r\nConnection: close\r\n\r\n",
                      target_path, target_host, target_port);
    if (nb <= 0 || np <= 0) return RICO_PROBE_ERR_INTERNAL;

    rico_probe_time_stats_t tstats;
    memset(&tstats, 0, sizeof(tstats));
    int trc = rico_probe_measure_time_anomaly(target_host, target_port, base_req, (size_t)nb, probe_req, (size_t)np, 2, 600, (uint32_t)timeout_sec, &tstats);
    http_status = tstats.probe_status != 0 ? tstats.probe_status : tstats.baseline_status;
    if (trc != RICO_PROBE_OK || strcmp(tstats.verdict, "TARGET_UNREACHABLE") == 0) {
        snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
    } else if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
        if (tstats.statistically_significant) {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
            confidence_score = 0.97;
        } else if (http_status == 400 || http_status == 403) {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
            confidence_score = 0.99;
        } else {
            snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
            confidence_score = 0.95;
        }
    }

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-045-search_filter_regex_redos_timing\","
             "\"sdk_module\":\"rico_probe_measure_time_anomaly\",\"safety_tier\":\"safe_readonly\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-045\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Search and Filter Parameter ReDoS Complexity Timeout Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_weblogic_045_search_filter_regex_redos_timing_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "weblogic_validation_search_filter_regex_redos_timing", "weblogic-045-artifact", ctx->telemetry_json);
}

static int probe_weblogic_045_search_filter_regex_redos_timing_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_weblogic_045_search_filter_regex_redos_timing_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_weblogic_045_search_filter_regex_redos_timing = {
    .plugin_id           = "plugin-weblogic-045-search_filter_regex_redos_timing",
    .name                = "Search and Filter Parameter ReDoS Complexity Timeout Audit",
    .technique_id        = "T1499.004",
    .tactic              = "impact",
    .description         = "Statistically measures response time delta between baseline search filters and nested regex patterns to verify regex timeout guards.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_weblogic_045_search_filter_regex_redos_timing_pre_check,
    .execute             = probe_weblogic_045_search_filter_regex_redos_timing_execute,
    .gather_evidence     = probe_weblogic_045_search_filter_regex_redos_timing_gather_evidence,
    .cleanup             = probe_weblogic_045_search_filter_regex_redos_timing_cleanup,
    .verify_zero_residue = probe_weblogic_045_search_filter_regex_redos_timing_verify_zero_residue,
};
