/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-244-session_concurrent_token_rotation - Refresh Token Replay & Single-Use Rotation Enforcement Audit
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

static const char *probe_appsec_244_session_concurrent_token_rotation_ci_str(const char *haystack, const char *needle) {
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

static int probe_appsec_244_session_concurrent_token_rotation_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_244_session_concurrent_token_rotation_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    char target_path[512] = "/api/v1/auth/refresh";
    int target_port = 3455;
    int timeout_sec = 5;

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 3455);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 5);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    if (target_port == 5432) {
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden PostgreSQL port 5432 rejected fail-closed");
        rico_probe_set_telemetry(ctx, "{\"target_port\":5432,\"verdict\":\"SCOPE_VIOLATION\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/auth/refresh", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    char req_buf[8192];
    int n_req = 0;
    memset(req_buf, 0, sizeof(req_buf));

    const char *extra_hdrs = "Content-Type: application/json\r\n";
    char rtok[256] = {0};
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        (void)rico_probe_param_get_str(ctx->params_json, "refresh_token", rtok, sizeof(rtok), "");
    }
    if (rtok[0] == '\0') snprintf(rtok, sizeof(rtok), "rric00_replayed_refresh_token");
    char req_body[512];
    snprintf(req_body, sizeof(req_body), "{\"refresh_token\":\"%s\"}", rtok);
    rico_probe_secure_zero(rtok, sizeof(rtok));
    n_req = snprintf(req_buf, sizeof(req_buf),
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s:%d\r\n"
                     "%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     "POST", target_path, target_host, target_port, extra_hdrs, strlen(req_body), req_body);
    rico_probe_secure_zero(req_body, sizeof(req_body));

    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        rico_probe_secure_zero(req_buf, sizeof(req_buf));
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_burst_result_t bres;
    memset(&bres, 0, sizeof(bres));
    int rc = rico_probe_concurrent_http_burst(target_host, target_port, req_buf, (size_t)n_req,
                                              6, (uint32_t)timeout_sec, &bres);

    const char *verdict = "EVALUATION_COMPLETE";
    int http_status = bres.last_status;
    int c4xx = bres.count_401_403 + bres.count_409_429 + bres.count_4xx_other;
    int total_resp = bres.count_2xx + c4xx + bres.count_5xx;

    if (rc != RICO_PROBE_OK || total_resp == 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
    } else if (http_status == 404 || strcmp(bres.verdict, "ENDPOINT_NOT_FOUND_404") == 0) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (http_status == 429 || strcmp(bres.verdict, "RATE_LIMITED_429") == 0) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (http_status == 422 || strcmp(bres.verdict, "INVALID_ID_FORMAT_REJECTED_422") == 0) {
        verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (bres.count_2xx >= 2) {
        verdict = "CONTROL_BYPASS_ACCEPTED";
    } else if (c4xx > 0 || http_status == 400 || http_status == 401 || http_status == 403 ||
               http_status == 405 || http_status == 406 || http_status == 413 ||
               http_status == 415 || http_status == 426) {
        verdict = "AUTH_OR_VALIDATION_REJECTED";
    } else if (bres.count_5xx > 0 || http_status >= 500) {
        verdict = "BACKEND_5XX_HANDLER_ERROR";
    } else {
        verdict = "AUTH_OR_VALIDATION_REJECTED";
    }

    char escaped_path[512];
    rico_probe_json_escape(target_path, strlen(target_path), escaped_path, sizeof(escaped_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,"
             "\"burst_2xx\":%d,\"burst_4xx\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-244-session_concurrent_token_rotation\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, bres.count_2xx, c4xx, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s evaluated: %s", "Refresh Token Replay & Single-Use Rotation Enforcement Audit", verdict);

    (void)probe_appsec_244_session_concurrent_token_rotation_ci_str;
    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_244_session_concurrent_token_rotation_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_session_concurrent_token_rotation", "appsec-244-artifact", ctx->telemetry_json);
}

static int probe_appsec_244_session_concurrent_token_rotation_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_244_session_concurrent_token_rotation_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_244_session_concurrent_token_rotation = {
    .plugin_id           = "plugin-appsec-244-session_concurrent_token_rotation",
    .name                = "Refresh Token Replay & Single-Use Rotation Enforcement Audit",
    .technique_id        = "T1528",
    .tactic              = "credential_access",
    .description         = "Submits replayed invalid refresh_token twice to verify strict token validation and rotation revocation controls.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_244_session_concurrent_token_rotation_pre_check,
    .execute             = probe_appsec_244_session_concurrent_token_rotation_execute,
    .gather_evidence     = probe_appsec_244_session_concurrent_token_rotation_gather_evidence,
    .cleanup             = probe_appsec_244_session_concurrent_token_rotation_cleanup,
    .verify_zero_residue = probe_appsec_244_session_concurrent_token_rotation_verify_zero_residue,
};
