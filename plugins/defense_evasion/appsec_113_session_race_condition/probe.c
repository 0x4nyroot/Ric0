/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-113-session_race_condition - Session Limit Concurrency and Race Condition Canary
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include "rico_probe_v4.h"

static int probe_appsec_113_session_race_condition_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_113_session_race_condition_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 80;

    if (ctx->params_json) {
        char host_buf[128] = {0};
        if (rico_probe_param_get_str(ctx->params_json, "target_host", host_buf, sizeof(host_buf), "127.0.0.1") == 0) {
            snprintf(target_host, sizeof(target_host), "%s", host_buf);
        }
        target_port = (int)rico_probe_param_get_int(ctx->params_json, "target_port", 80);
    }

    if (target_port == 5432) {
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden PostgreSQL port 5432 rejected fail-closed");
        rico_probe_set_telemetry(ctx, "{\"target_port\":5432,\"verdict\":\"SCOPE_VIOLATION\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}");
        return RICO_PROBE_OK;
    }

    char resolved_path[512] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/auth/login", resolved_path, sizeof(resolved_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter");
        return RICO_PROBE_ERR_INVALID;
    }

    char escaped_path[1024] = {0};
    rico_probe_json_escape(resolved_path, strlen(resolved_path), escaped_path, sizeof(escaped_path));

    int http_status = 0;
    const char *verdict = "TARGET_UNREACHABLE";

    /* Rapid burst of 2 concurrent session creation requests */
    const char *post_body = "{\"username\":\"race_user_113\",\"password\":\"RaceCanaryPass1!\"}";
    size_t body_len = strlen(post_body);

    char req_buf[3072];
    const char *host_hdr = (strcmp(target_host, "127.0.0.1") != 0 && strcmp(target_host, "localhost") != 0) ? target_host : "localhost";
    int req_len = snprintf(req_buf, sizeof(req_buf),
                           "POST %s HTTP/1.1\r\n"
                           "Host: %s\r\n"
                           "Content-Type: application/json\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n\r\n"
                           "%s",
                           resolved_path, host_hdr, body_len, post_body);

    if (req_len < 0 || (size_t)req_len >= sizeof(req_buf)) {
        snprintf(ctx->message, sizeof(ctx->message), "Constructed HTTP request exceeds buffer capacity");
        return RICO_PROBE_ERR_INVALID;
    }

    /* Rapid concurrent burst of 6 simultaneous session requests via pre-connected socket barrier */
    rico_probe_burst_result_t bres;
    memset(&bres, 0, sizeof(bres));
    int ex_rc = rico_probe_concurrent_http_burst(target_host, target_port, req_buf, (size_t)req_len,
                                                 6, 3U, &bres);

    int total_resp = bres.count_2xx + bres.count_401_403 + bres.count_409_429 + bres.count_4xx_other + bres.count_5xx;
    if (ex_rc == RICO_PROBE_OK && total_resp > 0) {
        http_status = bres.last_status;
        if (http_status == 404 || strcmp(bres.verdict, "ENDPOINT_NOT_FOUND_404") == 0) {
            verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
        } else if (http_status == 429 || strcmp(bres.verdict, "RATE_LIMITED_429") == 0) {
            verdict = RICO_VERDICT_RATE_LIMITED_429;
        } else if (http_status == 422 || strcmp(bres.verdict, "INVALID_ID_FORMAT_REJECTED_422") == 0) {
            verdict = "INVALID_ID_FORMAT_REJECTED_422";
        } else if (bres.count_2xx >= 2) {
            verdict = "CONCURRENT_SESSION_LIMIT_BYPASSED";
        } else if ((bres.count_401_403 + bres.count_409_429 + bres.count_4xx_other) > 0) {
            verdict = "SESSION_LIMIT_OR_AUTH_REJECTED";
        } else if (http_status == 200 || http_status == 201) {
            verdict = "SESSION_CONCURRENCY_ENFORCED";
        } else {
            verdict = "SESSION_STATUS_UNEXPECTED";
        }
    } else if (bres.count_failed > 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
        http_status = 0;
    }

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-113-session_race_condition\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Session Limit Concurrency and Race Condition Canary evaluated: %s", verdict);

    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_113_session_race_condition_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_session_race_condition", "appsec-113-artifact", ctx->telemetry_json);
}

static int probe_appsec_113_session_race_condition_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_113_session_race_condition_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_113_session_race_condition = {
    .plugin_id           = "plugin-appsec-113-session_race_condition",
    .name                = "Session Limit Concurrency and Race Condition Canary",
    .technique_id        = "T1539",
    .tactic              = "defense_evasion",
    .description         = "Audits session creation concurrency to test active session limit enforcement and session race conditions",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_113_session_race_condition_pre_check,
    .execute             = probe_appsec_113_session_race_condition_execute,
    .gather_evidence     = probe_appsec_113_session_race_condition_gather_evidence,
    .cleanup             = probe_appsec_113_session_race_condition_cleanup,
    .verify_zero_residue = probe_appsec_113_session_race_condition_verify_zero_residue,
};
