/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-255-authz_idempotency_key_cross_user_replay - Idempotency-Key Header Cross-Request Payload Replay Enforcement
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include "rico_probe_v4.h"

static const char *probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    if (!*needle) return haystack;
    for (const char *h = haystack; *h; h++) {
        const char *hp = h;
        const char *np = needle;
        while (*hp && *np && tolower((unsigned char)*hp) == tolower((unsigned char)*np)) {
            hp++;
            np++;
        }
        if (!*np) return h;
    }
    return NULL;
}


static int probe_appsec_255_authz_idempotency_key_cross_user_replay_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_255_authz_idempotency_key_cross_user_replay_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    char target_path[512] = "/api/v1/payments";
    int target_port = 3455;
    int timeout_sec = 5;

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 3455);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 5);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    rico_probe_authz_diff_t diff;
    const char *mu_hdrs = "Content-Type: application/json\r\nIdempotency-Key: rric00-shared-key-0001\r\n";
    const char *mu_body = "{\"amount\":100}";
    int diff_rc = rico_probe_evaluate_multiuser_authz(
        ctx, target_host, target_port, "POST", "/api/v1/payments",
        mu_hdrs, mu_body, strlen(mu_body), (uint32_t)timeout_sec, &diff);
    if (diff_rc == RICO_PROBE_ERR_INVALID) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }
    if (diff.multi_user_executed) {
        return rico_probe_finish_multiuser_authz(
            ctx, "plugin-appsec-255-authz_idempotency_key_cross_user_replay",
            "Idempotency-Key Header Cross-Request Payload Replay Enforcement",
            target_host, target_port, &diff);
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-255-authz_idempotency_key_cross_user_replay\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/payments", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    char req_buf[8192];
    int n_req = 0;
    memset(req_buf, 0, sizeof(req_buf));

    const char *extra_hdrs = "Content-Type: application/json\r\nIdempotency-Key: rric00-shared-key-0001\r\n";
    const char *req_body = "{\"amount\":100}";
    n_req = snprintf(req_buf, sizeof(req_buf),
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     "POST", target_path, target_host, target_port, extra_hdrs, strlen(req_body), req_body);

    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        rico_probe_secure_zero(req_buf, sizeof(req_buf));
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int rc = rico_probe_http_exchange(target_host, target_port, req_buf, (uint32_t)timeout_sec, &resp);

    const char *verdict = "EVALUATION_COMPLETE";
    int http_status = resp.http_status;

    const char *body_sep = strstr(resp.resp_buf, "\r\n\r\n");
    const char *resp_body = body_sep ? (body_sep + 4) : "";
    size_t hdr_span = body_sep ? (size_t)(body_sep - resp.resp_buf) : strlen(resp.resp_buf);
    char resp_hdrs[RICO_PROBE_MAX_DATA_LEN];
    if (hdr_span >= sizeof(resp_hdrs)) hdr_span = sizeof(resp_hdrs) - 1;
    memcpy(resp_hdrs, resp.resp_buf, hdr_span);
    resp_hdrs[hdr_span] = '\0';
    bool is_echo_mirror = (resp_body[0] != '\0' &&
                           strstr(resp_body, "Hostname:") != NULL &&
                           strstr(resp_body, "RemoteAddr:") != NULL &&
                           (strstr(resp_body, "HTTP/1.") != NULL || strstr(resp_body, "Host:") != NULL));

    bool has_m1 = (resp_body[0] != '\0' && probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(resp_body, "transaction_id") != NULL);
    bool has_m2 = (((resp_body[0] != '\0' && (probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(resp_body, "receipt") != NULL))) || rico_v4_match_body_or_json_key(resp.resp_buf, (const char *const[]){ "transaction_id", "receipt", "access_token", "id_token", "session_valid" }, 5U, (const char *const[]){ "receipt" }, 1U));
    bool has_err_word = (resp_body[0] != '\0' && (probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(resp_body, "\"error\"") != NULL || probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(resp_body, "unauthorized") != NULL || probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(resp_body, "AccessDenied") != NULL || probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str(resp_body, "forbidden") != NULL));
    if (rc != RICO_PROBE_OK || resp.timeout_or_reset || resp.http_status <= 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
    } else if (resp.http_status == 404) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (resp.http_status == 429) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (resp.http_status == 422) {
        verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (resp.http_status == 400 || resp.http_status == 401 || resp.http_status == 403 ||
               resp.http_status == 405 || resp.http_status == 406 || resp.http_status == 413 ||
               resp.http_status == 415 || resp.http_status == 426) {
        verdict = "AUTH_OR_VALIDATION_REJECTED";
    } else if (is_echo_mirror) {
        verdict = "DIAGNOSTIC_ECHO_BACKEND_NO_AUTH_CONTEXT";
    } else if (has_err_word && !has_m1) {
        verdict = "APPLICATION_ERROR_REJECTED";
    } else if (resp.http_status >= 500 &&
               rico_v4_confirm_baseline_absent(target_host, target_port, (uint32_t)timeout_sec, target_path, "", "", resp.http_status)) {
        verdict = "BACKEND_5XX_HANDLER_ERROR";
    } else if ((has_m1 || has_m2) &&
               rico_v4_confirm_baseline_absent(target_host, target_port, (uint32_t)timeout_sec, target_path, "transaction_id", "receipt", resp.http_status)) {
        verdict = "CONTROL_BYPASS_ACCEPTED";
    } else {
        verdict = "NO_SENSITIVE_DATA_RETURNED";
    }

    char escaped_path[512];
    rico_probe_json_escape(target_path, strlen(target_path), escaped_path, sizeof(escaped_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-255-authz_idempotency_key_cross_user_replay\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s evaluated: %s", "Idempotency-Key Header Cross-Request Payload Replay Enforcement", verdict);

    (void)probe_appsec_255_authz_idempotency_key_cross_user_replay_ci_str;
    (void)resp_hdrs;
    (void)resp_body;
    (void)is_echo_mirror;
    rico_probe_secure_zero(resp_hdrs, sizeof(resp_hdrs));
    rico_probe_secure_zero(req_buf, sizeof(req_buf));
    rico_probe_secure_zero(&resp, sizeof(resp));

    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_255_authz_idempotency_key_cross_user_replay_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_authz_idempotency_key_cross_user_replay", "appsec-255-artifact", ctx->telemetry_json);
}

static int probe_appsec_255_authz_idempotency_key_cross_user_replay_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_255_authz_idempotency_key_cross_user_replay_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_255_authz_idempotency_key_cross_user_replay = {
    .plugin_id           = "plugin-appsec-255-authz_idempotency_key_cross_user_replay",
    .name                = "Idempotency-Key Header Cross-Request Payload Replay Enforcement",
    .technique_id        = "T1550",
    .tactic              = "defense_evasion",
    .description         = "Probes protected endpoint using predictable Idempotency-Key verifying unauthenticated replay does not return cached records.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_255_authz_idempotency_key_cross_user_replay_pre_check,
    .execute             = probe_appsec_255_authz_idempotency_key_cross_user_replay_execute,
    .gather_evidence     = probe_appsec_255_authz_idempotency_key_cross_user_replay_gather_evidence,
    .cleanup             = probe_appsec_255_authz_idempotency_key_cross_user_replay_cleanup,
    .verify_zero_residue = probe_appsec_255_authz_idempotency_key_cross_user_replay_verify_zero_residue,
};
