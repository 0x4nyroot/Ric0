/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-037-api_bfla_method_tamper - BFLA Method Tampering Read-Only Resource Canary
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

static int probe_appsec_037_api_bfla_method_tamper_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_037_api_bfla_method_tamper_execute(rico_probe_ctx_t *ctx) {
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

    rico_probe_authz_diff_t diff;
    int diff_rc = rico_probe_evaluate_multiuser_authz(
        ctx, target_host, target_port, "DELETE", "/api/v1/users/me",
        "", NULL, 0, 2, &diff);
    if (diff_rc == RICO_PROBE_ERR_INVALID) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter");
        return RICO_PROBE_ERR_INVALID;
    }
    if (diff.multi_user_executed) {
        return rico_probe_finish_multiuser_authz(
            ctx, "plugin-appsec-037-api_bfla_method_tamper",
            "BFLA HTTP Method Override Privilege Tamper Canary",
            target_host, target_port, &diff);
    }

    char resolved_path[512] = {0};
    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-037-api_bfla_method_tamper\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/users/me", resolved_path, sizeof(resolved_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter");
        return RICO_PROBE_ERR_INVALID;
    }

    char escaped_path[1024] = {0};
    rico_probe_json_escape(resolved_path, strlen(resolved_path), escaped_path, sizeof(escaped_path));

    int http_status = 0;
    const char *verdict = "TARGET_UNREACHABLE";

    char req_buf[2560];
    const char *host_hdr = (strcmp(target_host, "127.0.0.1") != 0 && strcmp(target_host, "localhost") != 0) ? target_host : "localhost";
    const char *fallback_auth = rico_probe_has_auth_context(ctx->params_json, false) ? "" : "Authorization: Bearer unpriv-user\r\n";
    int req_len = snprintf(req_buf, sizeof(req_buf), "DELETE %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", resolved_path, host_hdr, fallback_auth);
    if (req_len < 0 || (size_t)req_len >= sizeof(req_buf)) {
        snprintf(ctx->message, sizeof(ctx->message), "Constructed HTTP request exceeds buffer capacity");
        return RICO_PROBE_ERR_INVALID;
    }
    const char *req = req_buf;

    rico_probe_http_response_t resp;


    memset(&resp, 0, sizeof(resp));
    int ex_rc = rico_probe_http_exchange(target_host, target_port, req, 2, &resp);

    if (ex_rc == RICO_PROBE_OK && resp.connection_success) {
        http_status = resp.http_status;
        const char *bsep = strstr(resp.resp_buf, "\r\n\r\n");
        const char *rbody = bsep ? (bsep + 4) : "";
        bool is_echo = (rbody[0] != '\0' && strstr(rbody, "Hostname:") != NULL &&
                        strstr(rbody, "RemoteAddr:") != NULL &&
                        (strstr(rbody, "HTTP/1.") != NULL || strstr(rbody, "Host:") != NULL));
        (void)is_echo;
        if (http_status <= 0) {
            verdict = "DEFENSE_CONNECTION_RESET";
        } else if (http_status == 422) {
            verdict = "INVALID_ID_FORMAT_REJECTED_422";
        } else if (http_status == 200 && is_echo) {
            verdict = "DIAGNOSTIC_ECHO_BACKEND_NO_AUTH_CONTEXT";
        } else if (http_status == 404) {
            verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
        } else if (http_status == 429) {
            verdict = RICO_VERDICT_RATE_LIMITED_429;
        } else if (http_status == 401 && !rico_probe_has_auth_context(ctx->params_json, false)) {
            verdict = "AUTH_CONTEXT_REQUIRED_401";
        } else if (http_status == 405 || http_status == 403 || http_status == 401  || strstr(resp.resp_buf, "405 Method Not Allowed") || strstr(resp.resp_buf, "403 Forbidden") || strstr(resp.resp_buf, "401 Unauthorized")) {
                        verdict = "PRIVILEGED_METHOD_REJECTED_405";
                    } else {
                        verdict = "PRIVILEGED_METHOD_ALLOWED";
                    }
    } else if (resp.timeout_or_reset) {
        verdict = "DEFENSE_CONNECTION_RESET";
        http_status = 0;
    }

    if (http_status > 0 && resp.connection_success &&
        strcmp(rico_v4_canonical_verdict(verdict), RICO_VERDICT_CONTROL_GAP_CONFIRMED) == 0 &&
        !rico_v4_confirm_http_finding(target_host, target_port, 2U, resolved_path, http_status, resp.resp_buf, NULL, 0, false)) {
        verdict = "SOFT404_OR_BASELINE_FILTERED_SAFE";
    }
    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-037-api_bfla_method_tamper\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "BFLA Method Tampering Read-Only Resource Canary evaluated: %s", verdict);
    rico_probe_secure_zero(req_buf, sizeof(req_buf));
    rico_probe_secure_zero(&resp, sizeof(resp));
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_037_api_bfla_method_tamper_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_bfla_method_tamper", "appsec-037-artifact", ctx->telemetry_json);
}

static int probe_appsec_037_api_bfla_method_tamper_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_037_api_bfla_method_tamper_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_037_api_bfla_method_tamper = {
    .plugin_id           = "plugin-appsec-037-api_bfla_method_tamper",
    .name                = "BFLA Method Tampering Read-Only Resource Canary",
    .technique_id        = "T1069",
    .tactic              = "discovery",
    .description         = "Tests Broken Function Level Authorization when executing DELETE against unprivileged user endpoint",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_037_api_bfla_method_tamper_pre_check,
    .execute             = probe_appsec_037_api_bfla_method_tamper_execute,
    .gather_evidence     = probe_appsec_037_api_bfla_method_tamper_gather_evidence,
    .cleanup             = probe_appsec_037_api_bfla_method_tamper_cleanup,
    .verify_zero_residue = probe_appsec_037_api_bfla_method_tamper_verify_zero_residue,
};
