/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-367-http_keepalive_cl0_connection_desync - Single-Socket HTTP Keep-Alive CL.0 Connection-State Desync Audit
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

static int probe_appsec_367_http_keepalive_cl0_connection_desync_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_367_http_keepalive_cl0_connection_desync_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 4;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 4);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    if (target_port == 5432) {
        char esc_h[256];
        rico_probe_json_escape(target_host, strlen(target_host), esc_h, sizeof(esc_h));
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-367\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 esc_h);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/health", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    static const char k_smuggled[] = "GET /__rric00_cl0_desync_404 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    char req1[2048], req2[1024];
    int n1 = snprintf(req1, sizeof(req1),
                      "POST %s HTTP/1.1\r\n"
                      "Host: %s:%d\r\n"
                      "Content-Type: text/plain\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: keep-alive\r\n\r\n%s",
                      target_path, target_host, target_port, strlen(k_smuggled), k_smuggled);
    int n2 = snprintf(req2, sizeof(req2),
                      "GET %s HTTP/1.1\r\n"
                      "Host: %s:%d\r\n"
                      "Connection: close\r\n\r\n",
                      target_path, target_host, target_port);
    if (n1 <= 0 || n2 <= 0 || (size_t)n1 >= sizeof(req1) || (size_t)n2 >= sizeof(req2)) {
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_pipeline_result_t pres;
    memset(&pres, 0, sizeof(pres));
    int rc = rico_probe_keepalive_pipeline_audit(target_host, target_port,
                                                 req1, (size_t)n1,
                                                 req2, (size_t)n2,
                                                 (uint32_t)timeout_sec, &pres);
    rico_probe_secure_zero(req1, sizeof(req1));
    rico_probe_secure_zero(req2, sizeof(req2));

    int http_status = pres.first_status;
    const char *verdict = pres.verdict;
    if (http_status == 404) verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    else if (http_status == 429) verdict = RICO_VERDICT_RATE_LIMITED_429;
    else if (http_status == 422) verdict = "INVALID_ID_FORMAT_REJECTED_422";

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"first_status\":%d,\"second_status\":%d,"
             "\"socket_reused\":%s,\"second_poisoned\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-367-http_keepalive_cl0_connection_desync\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             esc_host, target_port, esc_path, http_status,
             pres.first_status, pres.second_status,
             pres.socket_reused ? "true" : "false",
             pres.second_poisoned ? "true" : "false", verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Single-Socket HTTP Keep-Alive CL.0 Connection-State Desync Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (rc != RICO_PROBE_OK || strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_367_http_keepalive_cl0_connection_desync_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_http_keepalive_cl0_connection_desync", "appsec-367-artifact", ctx->telemetry_json);
}

static int probe_appsec_367_http_keepalive_cl0_connection_desync_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_367_http_keepalive_cl0_connection_desync_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_367_http_keepalive_cl0_connection_desync = {
    .plugin_id           = "plugin-appsec-367-http_keepalive_cl0_connection_desync",
    .name                = "Single-Socket HTTP Keep-Alive CL.0 Connection-State Desync Audit",
    .technique_id        = "T1562",
    .tactic              = "defense_evasion",
    .description         = "Sends a Content-Lengthsmuggled prefix over a persistent keep-alive TCP/TLS socket followed immediately by a clean GET on the same socket to detect connection desync.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_367_http_keepalive_cl0_connection_desync_pre_check,
    .execute             = probe_appsec_367_http_keepalive_cl0_connection_desync_execute,
    .gather_evidence     = probe_appsec_367_http_keepalive_cl0_connection_desync_gather_evidence,
    .cleanup             = probe_appsec_367_http_keepalive_cl0_connection_desync_cleanup,
    .verify_zero_residue = probe_appsec_367_http_keepalive_cl0_connection_desync_verify_zero_residue,
};
