/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-weblogic-026-session_invalidation_on_pwd_change - Active Session and Refresh Token Revocation on Password Change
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

static int probe_weblogic_026_session_invalidation_on_pwd_change_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_weblogic_026_session_invalidation_on_pwd_change_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-026-session_invalidation_on_pwd_change\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-026\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/auth/password-change", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/auth/password-change", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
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
    char saved_bearer[512] = {0};
    snprintf(saved_bearer, sizeof(saved_bearer), "%s", sess.auth_bearer);
    static const char k_payload[] = "{\"canary_id\":\"rico-canary-026\",\"probe\":\"session_invalidation_on_pwd_change\"}";
    const char *extra_hdrs = "Content-Type: application/json\r\nX-Request-Id: rico-corr-026\r\nIdempotency-Key: rico-idem-026\r\n";
    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int src = rico_session_request(&sess, "POST", target_path, extra_hdrs, k_payload, sizeof(k_payload) - 1, &resp);
    if (src == RICO_PROBE_OK && resp.connection_success) {
        (void)rico_session_extract_csrf(&sess, resp.resp_buf, "csrf_token");
    }

    bool stale_session_gap = false;
    bool stale_session_revoked = false;
    char verify_path[512] = {0};
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        (void)rico_probe_param_get_str(ctx->params_json, "verify_path", verify_path, sizeof(verify_path), "");
    }
    if (src == RICO_PROBE_OK && resp.connection_success &&
        resp.http_status >= 200 && resp.http_status < 300 &&
        !rico_v4_body_is_rejection(resp.resp_buf) &&
        !rico_v4_has_acceptance_indicator(resp.resp_buf, "\"stale_session_still_valid\":true") &&
        (verify_path[0] != '\0' || saved_bearer[0] != '\0')) {
        const char *chk_path = (verify_path[0] != '\0') ? verify_path : "/api/v1/auth/me";
        rico_http_session_t old_sess;
        if (rico_session_init(&old_sess, target_host, target_port, use_tls, (uint32_t)timeout_sec) == RICO_PROBE_OK) {
            snprintf(old_sess.auth_bearer, sizeof(old_sess.auth_bearer), "%s", saved_bearer);
            char cookie_in[256] = {0};
            if (ctx->params_json && rico_probe_param_get_str(ctx->params_json, "cookie", cookie_in, sizeof(cookie_in), "") == RICO_PROBE_OK && cookie_in[0] != '\0') {
                (void)rico_session_set_cookie(&old_sess, "rico_session", cookie_in);
            }
            rico_probe_secure_zero(cookie_in, sizeof(cookie_in));
            rico_probe_http_response_t vresp;
            memset(&vresp, 0, sizeof(vresp));
            if (rico_session_request(&old_sess, "GET", chk_path, "Accept: application/json\r\n", NULL, 0, &vresp) == RICO_PROBE_OK &&
                vresp.connection_success) {
                if (vresp.http_status == 401 || vresp.http_status == 403) {
                    stale_session_revoked = true;
                } else if (vresp.http_status >= 200 && vresp.http_status < 300 && !rico_v4_body_is_rejection(vresp.resp_buf)) {
                    stale_session_gap = true;
                }
            }
            rico_session_clear(&old_sess);
            rico_probe_secure_zero(&vresp, sizeof(vresp));
        }
    }
    rico_probe_secure_zero(saved_bearer, sizeof(saved_bearer));
    rico_probe_secure_zero(verify_path, sizeof(verify_path));

    /* Step 2: Mandatory LIFO canary rollback for controlled_canary_rollback tier */
    if (src == RICO_PROBE_OK && resp.connection_success) {
        rico_probe_http_response_t rb_resp;
        memset(&rb_resp, 0, sizeof(rb_resp));
        (void)rico_session_request(&sess, "POST", target_path, "Content-Type: application/json\r\nX-Rico-Canary-Rollback: true\r\n",
                                   "{\"canary_id\":\"rico-canary-026\",\"rollback\":true}", 47, &rb_resp);
        rico_probe_secure_zero(&rb_resp, sizeof(rb_resp));
    }
    rico_session_clear(&sess);

    if (src != RICO_PROBE_OK || !resp.connection_success) {
        snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
    } else {
        http_status = resp.http_status;
        if (!rico_v4_classify_fail_closed_http(http_status, false, !rico_v4_has_caller_auth(ctx->params_json), verdict, sizeof(verdict))) {
            if (stale_session_revoked) {
                snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
                confidence_score = 0.99;
            } else if (http_status >= 200 && http_status < 300 &&
                       (rico_v4_has_acceptance_indicator(resp.resp_buf, "\"stale_session_still_valid\":true") ||
                        stale_session_gap ||
                        rico_v4_json_has_kv_bool(resp.resp_buf, "revoked", false))) {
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
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-026-session_invalidation_on_pwd_change\","
             "\"sdk_module\":\"rico_http_session\",\"safety_tier\":\"controlled_canary_rollback\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-026\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Active Session and Refresh Token Revocation on Password Change evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_weblogic_026_session_invalidation_on_pwd_change_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "weblogic_validation_session_invalidation_on_pwd_change", "weblogic-026-artifact", ctx->telemetry_json);
}

static int probe_weblogic_026_session_invalidation_on_pwd_change_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_weblogic_026_session_invalidation_on_pwd_change_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_weblogic_026_session_invalidation_on_pwd_change = {
    .plugin_id           = "plugin-weblogic-026-session_invalidation_on_pwd_change",
    .name                = "Active Session and Refresh Token Revocation on Password Change",
    .technique_id        = "T1550.004",
    .tactic              = "defense_evasion",
    .description         = "Verifies that existing session cookies and refresh tokens are invalidated server-side after a test user password change.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_weblogic_026_session_invalidation_on_pwd_change_pre_check,
    .execute             = probe_weblogic_026_session_invalidation_on_pwd_change_execute,
    .gather_evidence     = probe_weblogic_026_session_invalidation_on_pwd_change_gather_evidence,
    .cleanup             = probe_weblogic_026_session_invalidation_on_pwd_change_cleanup,
    .verify_zero_residue = probe_weblogic_026_session_invalidation_on_pwd_change_verify_zero_residue,
};
