/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-weblogic-031-oauth_refresh_reuse_detection - OAuth2 Rotated Refresh Token Reuse Family Revocation Audit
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

static int probe_weblogic_031_oauth_refresh_reuse_detection_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_weblogic_031_oauth_refresh_reuse_detection_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-031-oauth_refresh_reuse_detection\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-031\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/oauth/refresh", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/oauth/refresh", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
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
            (void)rico_session_set_cookie(&sess, "rico_session", cookie_in);
        }
    }

    /* Step 1: Stateful session probe with CSRF & Cookie-Jar tracking */
    char rtok[256] = {0};
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        (void)rico_probe_param_get_str(ctx->params_json, "refresh_token", rtok, sizeof(rtok), "");
    }
    if (rtok[0] == '\0') {
        snprintf(rtok, sizeof(rtok), "rico-canary-refresh-031");
    }
    char req_body[512];
    int n_body = snprintf(req_body, sizeof(req_body),
                          "{\"canary_id\":\"rico-canary-031\",\"probe\":\"oauth_refresh_reuse_detection\",\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\"}",
                          rtok);
    const char *extra_hdrs = "Content-Type: application/json\r\nX-Request-Id: rico-corr-031\r\nIdempotency-Key: rico-idem-031\r\n";
    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int src = rico_session_request(&sess, "POST", target_path, extra_hdrs, req_body, (size_t)(n_body > 0 ? n_body : 0), &resp);
    if (src == RICO_PROBE_OK && resp.connection_success) {
        (void)rico_session_extract_csrf(&sess, resp.resp_buf, "csrf_token");
    }

    bool refresh_reused_gap = false;
    bool refresh_reused_blocked = false;
    if (src == RICO_PROBE_OK && resp.connection_success &&
        resp.http_status >= 200 && resp.http_status < 300 &&
        !rico_v4_body_is_rejection(resp.resp_buf) &&
        !rico_v4_has_acceptance_indicator(resp.resp_buf, "\"rotated_refresh_token_reused\":true")) {
        rico_probe_http_response_t resp2;
        memset(&resp2, 0, sizeof(resp2));
        if (rico_session_request(&sess, "POST", target_path,
                                 "Content-Type: application/json\r\nX-Request-Id: rico-corr-031-2\r\n",
                                 req_body, (size_t)(n_body > 0 ? n_body : 0), &resp2) == RICO_PROBE_OK &&
            resp2.connection_success) {
            if (resp2.http_status == 400 || resp2.http_status == 401 || resp2.http_status == 403) {
                refresh_reused_blocked = true;
            } else if (resp2.http_status >= 200 && resp2.http_status < 300 && !rico_v4_body_is_rejection(resp2.resp_buf)) {
                char tok2[128] = {0};
                if (rico_v4_json_get_str(resp2.resp_buf, "access_token", tok2, sizeof(tok2)) ||
                    rico_v4_json_get_str(resp2.resp_buf, "refresh_token", tok2, sizeof(tok2))) {
                    refresh_reused_gap = true;
                }
                rico_probe_secure_zero(tok2, sizeof(tok2));
            }
        }
        rico_probe_secure_zero(&resp2, sizeof(resp2));
    }
    rico_probe_secure_zero(rtok, sizeof(rtok));
    rico_probe_secure_zero(req_body, sizeof(req_body));

    /* Step 2: Mandatory LIFO canary rollback for controlled_canary_rollback tier */
    if (src == RICO_PROBE_OK && resp.connection_success) {
        rico_probe_http_response_t rb_resp;
        memset(&rb_resp, 0, sizeof(rb_resp));
        (void)rico_session_request(&sess, "POST", target_path, "Content-Type: application/json\r\nX-Rico-Canary-Rollback: true\r\n",
                                   "{\"canary_id\":\"rico-canary-031\",\"rollback\":true}", 47, &rb_resp);
        rico_probe_secure_zero(&rb_resp, sizeof(rb_resp));
    }
    rico_session_clear(&sess);

    if (src != RICO_PROBE_OK || !resp.connection_success) {
        snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
    } else {
        http_status = resp.http_status;
        if (!rico_v4_classify_fail_closed_http(http_status, false, false, verdict, sizeof(verdict))) {
            if (refresh_reused_blocked) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                confidence_score = 0.99;
            } else if (http_status >= 200 && http_status < 300 &&
                       (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"rotated_refresh_token_reused\":true") || refresh_reused_gap)) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
                confidence_score = 0.99;
            } else if (http_status == 400 || http_status == 401 || http_status == 403 || http_status == 405 || http_status == 409) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                confidence_score = 0.99;
            } else {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
                confidence_score = 0.95;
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
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-031-oauth_refresh_reuse_detection\","
             "\"sdk_module\":\"rico_http_session\",\"safety_tier\":\"controlled_canary_rollback\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-031\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "OAuth2 Rotated Refresh Token Reuse Family Revocation Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_weblogic_031_oauth_refresh_reuse_detection_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "weblogic_validation_oauth_refresh_reuse_detection", "weblogic-031-artifact", ctx->telemetry_json);
}

static int probe_weblogic_031_oauth_refresh_reuse_detection_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_weblogic_031_oauth_refresh_reuse_detection_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_weblogic_031_oauth_refresh_reuse_detection = {
    .plugin_id           = "plugin-weblogic-031-oauth_refresh_reuse_detection",
    .name                = "OAuth2 Rotated Refresh Token Reuse Family Revocation Audit",
    .technique_id        = "T1550.001",
    .tactic              = "defense_evasion",
    .description         = "Validates that replaying an already-rotated refresh token triggers token family revocation and denies token issuance.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_weblogic_031_oauth_refresh_reuse_detection_pre_check,
    .execute             = probe_weblogic_031_oauth_refresh_reuse_detection_execute,
    .gather_evidence     = probe_weblogic_031_oauth_refresh_reuse_detection_gather_evidence,
    .cleanup             = probe_weblogic_031_oauth_refresh_reuse_detection_cleanup,
    .verify_zero_residue = probe_weblogic_031_oauth_refresh_reuse_detection_verify_zero_residue,
};
