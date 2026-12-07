/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-084-grpc_h2c_cleartext - gRPC Cleartext HTTP/2 (h2c) Prior Knowledge Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include "rico_probe_v4.h"

static int probe_appsec_084_grpc_h2c_cleartext_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_084_grpc_h2c_cleartext_execute(rico_probe_ctx_t *ctx) {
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
    if (rico_probe_resolve_http_path(ctx->params_json, "/", resolved_path, sizeof(resolved_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter");
        return RICO_PROBE_ERR_INVALID;
    }

    char escaped_path[1024] = {0};
    rico_probe_json_escape(resolved_path, strlen(resolved_path), escaped_path, sizeof(escaped_path));

    int http_status = 0;
    const char *verdict = "TARGET_UNREACHABLE";

    const char *req = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int ex_rc = rico_probe_http_exchange(target_host, target_port, req, 2, &resp);

    if (ex_rc == RICO_PROBE_OK && resp.connection_success) {
        http_status = resp.http_status;
        if (http_status <= 0) {
            verdict = "DEFENSE_CONNECTION_RESET";
        } else if (http_status == 404) {
            verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
        } else if (http_status == 429) {
            verdict = RICO_VERDICT_RATE_LIMITED_429;
        } else if (http_status == 422) {
            verdict = "INVALID_ID_FORMAT_REJECTED_422";
        } else if (http_status == 400 || http_status == 426 || http_status == 505 || strstr(resp.resp_buf, "400 Bad Request") || strstr(resp.resp_buf, "426 Upgrade Required")) {
            verdict = "H2C_CLEARTEXT_REJECTED";
        } else if (resp.resp_len > 0 && strstr(resp.resp_buf, "SETTINGS")) {
            verdict = "H2C_CLEARTEXT_EXPOSED";
        } else {
            verdict = "H2C_UNEXPECTED_RESPONSE";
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
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-084-grpc_h2c_cleartext\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "gRPC Cleartext HTTP/2 (h2c) Prior Knowledge Audit evaluated: %s", verdict);
    rico_probe_secure_zero(&resp, sizeof(resp));
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_084_grpc_h2c_cleartext_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_grpc_h2c_cleartext", "appsec-084-artifact", ctx->telemetry_json);
}

static int probe_appsec_084_grpc_h2c_cleartext_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_084_grpc_h2c_cleartext_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_084_grpc_h2c_cleartext = {
    .plugin_id           = "plugin-appsec-084-grpc_h2c_cleartext",
    .name                = "gRPC Cleartext HTTP/2 (h2c) Prior Knowledge Audit",
    .technique_id        = "T1592",
    .tactic              = "discovery",
    .description         = "Audits gRPC endpoints ensuring cleartext HTTP/2 without TLS (h2c) is rejected",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_084_grpc_h2c_cleartext_pre_check,
    .execute             = probe_appsec_084_grpc_h2c_cleartext_execute,
    .gather_evidence     = probe_appsec_084_grpc_h2c_cleartext_gather_evidence,
    .cleanup             = probe_appsec_084_grpc_h2c_cleartext_cleanup,
    .verify_zero_residue = probe_appsec_084_grpc_h2c_cleartext_verify_zero_residue,
};
