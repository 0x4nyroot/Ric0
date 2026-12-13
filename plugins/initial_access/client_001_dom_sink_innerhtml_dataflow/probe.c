/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-client-001-dom_sink_innerhtml_dataflow - DOM XSS Source-to-innerHTML/outerHTML Sink Dataflow Audit
 * Phase 22 (Wave 1B): Client-Side, SPA, DOM, PostMessage & CSP
 * Adhering strictly to GEMINI.md: Zero target dependency, zero residue, pure C11 SDK v4.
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

static int probe_client_001_dom_sink_innerhtml_dataflow_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_client_001_dom_sink_innerhtml_dataflow_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-client-001-dom_sink_innerhtml_dataflow\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-CLIENT-001\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    rico_http_session_t sess;
    if (rico_session_init(&sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) != RICO_PROBE_OK) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_INVALID_PARAM);
        return RICO_PROBE_ERR_FAILED;
    }
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "auth_token", sess.auth_bearer, sizeof(sess.auth_bearer), "");
        char cookie_in[256] = {0};
        if (rico_probe_param_get_str(ctx->params_json, "cookie", cookie_in, sizeof(cookie_in), "") == RICO_PROBE_OK && cookie_in[0] != '\0') {
            (void)rico_session_set_cookie_header(&sess, cookie_in);
        }
    }

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int src = rico_session_request(&sess, "GET", target_path, "Accept: text/html,application/javascript\r\n", NULL, 0, &resp);

    bool bundle_gap = false;
    if (src == RICO_PROBE_OK && resp.connection_success && resp.http_status >= 200 && resp.http_status < 400 &&
        !rico_v4_has_dom_sink_dataflow(resp.resp_buf)) {
        const char *hbody = rico_v4_http_body(resp.resp_buf);
        const char *sc = hbody;
        int checked = 0;
        while (sc && checked < 2 && (sc = strstr(sc, "<script")) != NULL) {
            const char *tag_end = strchr(sc, '>');
            if (!tag_end) break;
            const char *src_attr = strstr(sc, "src=");
            if (src_attr && src_attr < tag_end) {
                char quote = src_attr[4];
                if (quote == '"' || quote == '\'') {
                    const char *u_start = src_attr + 5;
                    const char *u_end = strchr(u_start, quote);
                    if (u_end && u_end < tag_end && u_start[0] == '/' && u_start[1] != '/') {
                        size_t ulen = (size_t)(u_end - u_start);
                        if (ulen > 1 && ulen < 512) {
                            char js_path[512];
                            memcpy(js_path, u_start, ulen);
                            js_path[ulen] = '\0';
                            rico_probe_http_response_t js_resp;
                            memset(&js_resp, 0, sizeof(js_resp));
                            if (rico_session_request(&sess, "GET", js_path, "Accept: application/javascript\r\n", NULL, 0, &js_resp) == RICO_PROBE_OK &&
                                js_resp.connection_success && js_resp.http_status >= 200 && js_resp.http_status < 300 &&
                                rico_v4_has_dom_sink_dataflow(js_resp.resp_buf)) {
                                bundle_gap = true;
                            }
                            rico_probe_secure_zero(&js_resp, sizeof(js_resp));
                            checked++;
                        }
                    }
                }
            }
            sc = tag_end + 1;
        }
    }
    rico_session_clear(&sess);

    if (src != RICO_PROBE_OK || !resp.connection_success) {
        snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
    } else {
        http_status = resp.http_status;
        if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
            if (http_status >= 200 && http_status < 400 &&
                (bundle_gap ||
                 rico_v4_has_acceptance_indicator(resp.resp_buf, "\"dom_sink_innerhtml\":true") ||
                 (!rico_v4_body_is_rejection(resp.resp_buf) && !rico_v4_is_echo_mirror(resp.resp_buf) && rico_v4_has_dom_sink_dataflow(resp.resp_buf)))) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                confidence_score = 0.98;
            } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                confidence_score = 0.99;
            } else {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                confidence_score = 0.96;
            }
        }
    }
    rico_probe_secure_zero(&resp, sizeof(resp));

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-client-001-dom_sink_innerhtml_dataflow\","
             "\"execution_layer\":\"cp_dom_sidecar\",\"safety_tier\":\"safe_readonly\","
             "\"zero_target_dependency\":true,\"confidence_score\":%.2f,"
             "\"remediation_ref\":\"OWASP-ASVS-v4.0-CLIENT-001\",\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "DOM XSS Source-to-innerHTML/outerHTML Sink Dataflow Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_client_001_dom_sink_innerhtml_dataflow_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "client_validation_dom_sink_innerhtml_dataflow", "client-001-artifact", ctx->telemetry_json);
}

static int probe_client_001_dom_sink_innerhtml_dataflow_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_client_001_dom_sink_innerhtml_dataflow_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_client_001_dom_sink_innerhtml_dataflow = {
    .plugin_id           = "plugin-client-001-dom_sink_innerhtml_dataflow",
    .name                = "DOM XSS Source-to-innerHTML/outerHTML Sink Dataflow Audit",
    .technique_id        = "T1189",
    .tactic              = "initial_access",
    .description         = "Tracks dataflow from location.* and URLSearchParams sources into innerHTML, outerHTML, and insertAdjacentHTML DOM sinks.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_client_001_dom_sink_innerhtml_dataflow_pre_check,
    .execute             = probe_client_001_dom_sink_innerhtml_dataflow_execute,
    .gather_evidence     = probe_client_001_dom_sink_innerhtml_dataflow_gather_evidence,
    .cleanup             = probe_client_001_dom_sink_innerhtml_dataflow_cleanup,
    .verify_zero_residue = probe_client_001_dom_sink_innerhtml_dataflow_verify_zero_residue,
};
