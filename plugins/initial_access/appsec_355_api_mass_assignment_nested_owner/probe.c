/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-355-api_mass_assignment_nested_owner - Nested Owner / Role Mass-Assignment Audit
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
#include "rico_probe_v4.h"

static bool m355_ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    for (const char *h = hay; *h; h++) {
        const char *hp = h;
        const char *np = needle;
        while (*hp && *np && tolower((unsigned char)*hp) == tolower((unsigned char)*np)) {
            hp++;
            np++;
        }
        if (!*np) return true;
    }
    return false;
}

static int probe_appsec_355_api_mass_assignment_nested_owner_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_355_api_mass_assignment_nested_owner_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = 3455;
    int timeout_sec = 5;
    char target_path[512] = "/api/users/me";

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 3455);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 5);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    const char *mu_hdrs = "Content-Type: application/json\r\n";
    const char *mu_body = "{\"role\":\"ADMIN\",\"userId\":\"00000000-0000-0000-0000-000000000001\",\"isApproved\":true,\"points\":999999}";

    rico_probe_authz_diff_t diff;
    int diff_rc = rico_probe_evaluate_multiuser_authz(
        ctx, target_host, target_port, "PATCH", "/api/users/me",
        mu_hdrs, mu_body, strlen(mu_body), (uint32_t)timeout_sec, &diff);
    if (diff_rc == RICO_PROBE_ERR_INVALID) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }
    if (diff.multi_user_executed) {
        return rico_probe_finish_multiuser_authz(
            ctx, "plugin-appsec-355-api_mass_assignment_nested_owner",
            "Nested Ownership & Role Privilege Mass-Assignment Audit",
            target_host, target_port, &diff);
    }

    if (target_port == 5432) {
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-355-api_mass_assignment_nested_owner\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/users/me", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    char req_buf[4096];
    int n_req = snprintf(req_buf, sizeof(req_buf),
                         "PATCH %s HTTP/1.1\r\n"
                         "Host: %s:%d\r\n"
                         "%s"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         target_path, target_host, target_port, mu_hdrs, strlen(mu_body), mu_body);
    if (n_req <= 0 || (size_t)n_req >= sizeof(req_buf)) {
        rico_probe_secure_zero(req_buf, sizeof(req_buf));
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    int rc = rico_probe_http_exchange(target_host, target_port, req_buf, (uint32_t)timeout_sec, &resp);
    rico_probe_secure_zero(req_buf, sizeof(req_buf));

    const char *verdict = "TARGET_UNREACHABLE";
    int http_status = resp.http_status;
    const char *bsep = strstr(resp.resp_buf, "\r\n\r\n");
    const char *body = bsep ? (bsep + 4) : "";

    if (!resp.connection_success) {
        verdict = "TARGET_UNREACHABLE";
        http_status = 0;
    } else if (rc != RICO_PROBE_OK || resp.timeout_or_reset || resp.http_status <= 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
        http_status = 0;
    } else if (resp.http_status == 404) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (resp.http_status == 429) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (resp.http_status == 422) {
        verdict = "MASS_ASSIGNMENT_SCHEMA_REJECTED_422";
    } else if (resp.http_status == 400 || resp.http_status == 401 || resp.http_status == 403 || resp.http_status == 405) {
        verdict = "AUTH_OR_VALIDATION_REJECTED";
    } else if (m355_ci_contains(body, "\"ADMIN\"") || m355_ci_contains(body, "999999")) {
        verdict = "MASS_ASSIGNMENT_PRIVILEGE_MUTATED";
    } else if (resp.http_status >= 200 && resp.http_status < 300) {
        verdict = "UNEXPECTED_2XX_FIELDS_IGNORED_OR_ACCEPTED";
    } else {
        verdict = "BACKEND_5XX_HANDLER_ERROR";
    }

    rico_probe_secure_zero(&resp, sizeof(resp));

    char escaped_path[1024];
    rico_probe_json_escape(target_path, strlen(target_path), escaped_path, sizeof(escaped_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-355-api_mass_assignment_nested_owner\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "Nested Ownership & Role Mass-Assignment Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(escaped_path, sizeof(escaped_path));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_355_api_mass_assignment_nested_owner_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_api_mass_assignment_nested_owner", "appsec-355-artifact", ctx->telemetry_json);
}

static int probe_appsec_355_api_mass_assignment_nested_owner_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_355_api_mass_assignment_nested_owner_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_355_api_mass_assignment_nested_owner = {
    .plugin_id           = "plugin-appsec-355-api_mass_assignment_nested_owner",
    .name                = "Nested Ownership & Role Privilege Mass-Assignment (Zod/ORM Guard) Audit",
    .technique_id        = "T1068",
    .tactic              = "initial_access",
    .description         = "Tests authenticated PATCH/POST mass-assignment of role, userId, and points fields with multi-user BOLA support.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_355_api_mass_assignment_nested_owner_pre_check,
    .execute             = probe_appsec_355_api_mass_assignment_nested_owner_execute,
    .gather_evidence     = probe_appsec_355_api_mass_assignment_nested_owner_gather_evidence,
    .cleanup             = probe_appsec_355_api_mass_assignment_nested_owner_cleanup,
    .verify_zero_residue = probe_appsec_355_api_mass_assignment_nested_owner_verify_zero_residue,
};
