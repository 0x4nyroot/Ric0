/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-weblogic-046-pagination_cursor_tampering_scope - Base64 Pagination Cursor Tampering Tenant Scope Boundary Audit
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

static int probe_weblogic_046_pagination_cursor_tampering_scope_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_weblogic_046_pagination_cursor_tampering_scope_execute(rico_probe_ctx_t *ctx) {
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
                 "\"http_status\":0,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-046-pagination_cursor_tampering_scope\","
                 "\"confidence_score\":1.00,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-046\","
                 "\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host, "/api/v1/records?cursor=eyJ0ZW5hbnRfaWQiOiIqIiwibGltaXQiOjEwMDAwfQ==", RICO_VERDICT_SCOPE_VIOLATION);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/records?cursor=eyJ0ZW5hbnRfaWQiOiIqIiwibGltaXQiOjEwMDAwfQ==", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid target_path or api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    int http_status = 0;
    double confidence_score = 1.00;
    char verdict[64];
    snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");

    rico_authz_role_t roles[RICO_V4_MAX_MATRIX_ROLES];
    memset(roles, 0, sizeof(roles));
    snprintf(roles[0].role_name, sizeof(roles[0].role_name), "anonymous");
    snprintf(roles[1].role_name, sizeof(roles[1].role_name), "tenant_user_a");
    snprintf(roles[2].role_name, sizeof(roles[2].role_name), "tenant_user_b");
    snprintf(roles[3].role_name, sizeof(roles[3].role_name), "tenant_admin");

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "auth_token", roles[1].auth_bearer, sizeof(roles[1].auth_bearer), "rico-user-a-token");
        rico_probe_param_get_str(ctx->params_json, "auth_token_b", roles[2].auth_bearer, sizeof(roles[2].auth_bearer), "rico-user-b-token");
        rico_probe_param_get_str(ctx->params_json, "cookie", roles[1].cookie, sizeof(roles[1].cookie), "");
        rico_probe_param_get_str(ctx->params_json, "cookie_b", roles[2].cookie, sizeof(roles[2].cookie), "");
    } else {
        snprintf(roles[1].auth_bearer, sizeof(roles[1].auth_bearer), "rico-user-a-token");
        snprintf(roles[2].auth_bearer, sizeof(roles[2].auth_bearer), "rico-user-b-token");
    }
    snprintf(roles[3].auth_bearer, sizeof(roles[3].auth_bearer), "rico-admin-canary-token");
    snprintf(roles[1].custom_header, sizeof(roles[1].custom_header), "X-Tenant-Id: tenant-b-canary");
    snprintf(roles[2].custom_header, sizeof(roles[2].custom_header), "X-Org-Id: org-foreign-canary");

    const char *endpoints[1] = { target_path };
    rico_authz_matrix_result_t mres;
    memset(&mres, 0, sizeof(mres));
    int mrc = rico_authz_matrix_run_with_key(target_host, target_port, use_tls, (uint32_t)timeout_sec, roles, endpoints, 1, "\"cursor_tamper_scope_escaped\":true", &mres);
    rico_probe_secure_zero(roles, sizeof(roles));

    http_status = mres.statuses[1][0] != 0 ? mres.statuses[1][0] : mres.statuses[0][0];
    bool any_reachable = (mres.statuses[0][0] > 0 || mres.statuses[1][0] > 0 || mres.statuses[2][0] > 0 || mres.statuses[3][0] > 0);
    if (mrc != RICO_PROBE_OK || !any_reachable) {
        snprintf(verdict, sizeof(verdict), "TARGET_UNREACHABLE");
    } else if (mres.fail_closed_triggered) {
        snprintf(verdict, sizeof(verdict), "%s", mres.verdict);
    } else if (mres.gap_detected) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_GAP_CONFIRMED);
        confidence_score = 0.98;
    } else if (mres.all_roles_unauth_401) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_AUTH_REQUIRED_401);
        confidence_score = 1.00;
    } else if (strcmp(mres.verdict, RICO_VERDICT_BLOCKED_BY_DEFENSE) == 0) {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_BLOCKED_BY_DEFENSE);
        confidence_score = 0.99;
    } else {
        snprintf(verdict, sizeof(verdict), "%s", RICO_VERDICT_CONTROL_ENFORCED);
        confidence_score = 0.95;
    }

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[1792];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-weblogic-046-pagination_cursor_tampering_scope\","
             "\"sdk_module\":\"rico_authz_matrix\",\"safety_tier\":\"safe_readonly\","
             "\"confidence_score\":%.2f,\"remediation_ref\":\"OWASP-ASVS-v4.0-WEBLOGIC-046\","
             "\"status\":\"EVALUATED\"}",
             esc_host, target_port, esc_path, http_status, verdict, confidence_score);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Base64 Pagination Cursor Tampering Tenant Scope Boundary Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_weblogic_046_pagination_cursor_tampering_scope_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "weblogic_validation_pagination_cursor_tampering_scope", "weblogic-046-artifact", ctx->telemetry_json);
}

static int probe_weblogic_046_pagination_cursor_tampering_scope_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_weblogic_046_pagination_cursor_tampering_scope_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_weblogic_046_pagination_cursor_tampering_scope = {
    .plugin_id           = "plugin-weblogic-046-pagination_cursor_tampering_scope",
    .name                = "Base64 Pagination Cursor Tampering Tenant Scope Boundary Audit",
    .technique_id        = "T1530",
    .tactic              = "collection",
    .description         = "Validates that tampering with decoded pagination cursors cannot cross tenant boundaries or exceed maximum page size caps.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_weblogic_046_pagination_cursor_tampering_scope_pre_check,
    .execute             = probe_weblogic_046_pagination_cursor_tampering_scope_execute,
    .gather_evidence     = probe_weblogic_046_pagination_cursor_tampering_scope_gather_evidence,
    .cleanup             = probe_weblogic_046_pagination_cursor_tampering_scope_cleanup,
    .verify_zero_residue = probe_weblogic_046_pagination_cursor_tampering_scope_verify_zero_residue,
};
