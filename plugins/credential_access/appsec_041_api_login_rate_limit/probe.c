/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-041-api_login_rate_limit - API Login 10-Burst Synthetic Rate-Limiting Canary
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

static int probe_appsec_041_api_login_rate_limit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_041_api_login_rate_limit_execute(rico_probe_ctx_t *ctx) {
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

        int throttled = 0;
    int connected_bursts = 0;
    int not_found_count = 0;
    for (int i = 0; i < 10; i++) {
        char body[128];
        int body_len = snprintf(body, sizeof(body), "{\"username\":\"canary_%d\",\"password\":\"test\"}", i);
        char req[1280];
        snprintf(req, sizeof(req),
                 "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                 resolved_path, target_host, body_len, body);

        rico_probe_http_response_t resp;


        memset(&resp, 0, sizeof(resp));
        int ex_rc = rico_probe_http_exchange(target_host, target_port, req, 2, &resp);
        if (ex_rc != RICO_PROBE_OK || !resp.connection_success) {
            break;
        }
        connected_bursts++;
        int code = resp.http_status;
        if (i == 0) http_status = code;
        if (code == 404) not_found_count++;

        if (code == 429 || strstr(resp.resp_buf, "429 Too Many Requests") || strstr(resp.resp_buf, "Retry-After") || strstr(resp.resp_buf, "captcha")) {
            throttled = 1;
            http_status = 429;
            break;
        }
    }

    if (connected_bursts > 0) {
        if (throttled) {
            verdict = "RATE_LIMIT_THROTTLED_429";
        } else if (not_found_count == connected_bursts) {
            verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
        } else if (http_status == 422) {
            verdict = "INVALID_ID_FORMAT_REJECTED_422";
        } else {
            verdict = "NO_RATE_LIMIT_DETECTED";
        }
    }
    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-041-api_login_rate_limit\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "API Login 10-Burst Synthetic Rate-Limiting Canary evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_041_api_login_rate_limit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_login_rate_limit", "appsec-041-artifact", ctx->telemetry_json);
}

static int probe_appsec_041_api_login_rate_limit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_041_api_login_rate_limit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_041_api_login_rate_limit = {
    .plugin_id           = "plugin-appsec-041-api_login_rate_limit",
    .name                = "API Login 10-Burst Synthetic Rate-Limiting Canary",
    .technique_id        = "T1110",
    .tactic              = "credential_access",
    .description         = "Measures login endpoint throttling response under a synthetic burst of 10 rapid authentication attempts",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_041_api_login_rate_limit_pre_check,
    .execute             = probe_appsec_041_api_login_rate_limit_execute,
    .gather_evidence     = probe_appsec_041_api_login_rate_limit_gather_evidence,
    .cleanup             = probe_appsec_041_api_login_rate_limit_cleanup,
    .verify_zero_residue = probe_appsec_041_api_login_rate_limit_verify_zero_residue,
};
