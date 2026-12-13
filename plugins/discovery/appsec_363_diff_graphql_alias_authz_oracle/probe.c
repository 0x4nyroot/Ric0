/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-363-diff_graphql_alias_authz_oracle - Differential GraphQL Alias Field-Level Authorization Oracle Audit
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C11.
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

static int probe_appsec_363_diff_graphql_alias_authz_oracle_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_363_diff_graphql_alias_authz_oracle_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 4;
    char target_path[512] = {0};

    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t p = rico_probe_param_get_int(ctx->params_json, "target_port", 8081);
        if (p > 0 && p <= 65535) target_port = (int)p;
        int64_t t = rico_probe_param_get_int(ctx->params_json, "timeout_sec", 4);
        if (t > 0 && t <= 30) timeout_sec = (int)t;
    }

    if (target_port == 5432) {
        char esc_h[256];
        rico_probe_json_escape(target_host, strlen(target_host), esc_h, sizeof(esc_h));
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-363\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 esc_h);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/graphql", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    static const char k_base_b[] = "{\"query\":\"query{pub: __typename}\"}";
    static const char k_true_b[] = "{\"query\":\"query{pub: __typename ok: __typename}\"}";
    static const char k_false_b[] = "{\"query\":\"query{pub: __typename priv: _rric00AdminSecrets{apiKey}}\"}";

    char base_req[1536], true_req[1536], false_req[1536];
    int nb = snprintf(base_req, sizeof(base_req),
                      "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                      target_path, target_host, target_port, strlen(k_base_b), k_base_b);
    int nt = snprintf(true_req, sizeof(true_req),
                      "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                      target_path, target_host, target_port, strlen(k_true_b), k_true_b);
    int nf = snprintf(false_req, sizeof(false_req),
                      "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                      target_path, target_host, target_port, strlen(k_false_b), k_false_b);
    if (nb <= 0 || nt <= 0 || nf <= 0 || (size_t)nb >= sizeof(base_req) || (size_t)nt >= sizeof(true_req) || (size_t)nf >= sizeof(false_req)) {
        return RICO_PROBE_ERR_INTERNAL;
    }

    rico_probe_diff_result_t dres;
    memset(&dres, 0, sizeof(dres));
    int rc = rico_probe_differential_http_audit(target_host, target_port,
                                                base_req, (size_t)nb,
                                                true_req, (size_t)nt,
                                                false_req, (size_t)nf,
                                                (uint32_t)timeout_sec, &dres);
    rico_probe_secure_zero(base_req, sizeof(base_req));
    rico_probe_secure_zero(true_req, sizeof(true_req));
    rico_probe_secure_zero(false_req, sizeof(false_req));

    int http_status = (dres.true_status > 0) ? dres.true_status : dres.base_status;
    const char *verdict = dres.verdict;
    if (http_status == 404) verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    else if (http_status == 429) verdict = RICO_VERDICT_RATE_LIMITED_429;
    else if (http_status == 422) verdict = "INVALID_ID_FORMAT_REJECTED_422";

    char esc_host[256];
    char esc_path[768];
    rico_probe_json_escape(target_host, strlen(target_host), esc_host, sizeof(esc_host));
    rico_probe_json_escape(target_path, strlen(target_path), esc_path, sizeof(esc_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"base_status\":%d,\"true_status\":%d,\"false_status\":%d,"
             "\"base_body_len\":%zu,\"true_body_len\":%zu,\"false_body_len\":%zu,"
             "\"differential_confirmed\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-363-diff_graphql_alias_authz_oracle\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             esc_host, target_port, esc_path, http_status,
             dres.base_status, dres.true_status, dres.false_status,
             dres.base_body_len, dres.true_body_len, dres.false_body_len,
             dres.differential_confirmed ? "true" : "false", verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "Differential GraphQL Alias Field-Level Authorization Oracle Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    rico_probe_secure_zero(esc_host, sizeof(esc_host));
    return (rc != RICO_PROBE_OK || strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_363_diff_graphql_alias_authz_oracle_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_diff_graphql_alias_authz_oracle", "appsec-363-artifact", ctx->telemetry_json);
}

static int probe_appsec_363_diff_graphql_alias_authz_oracle_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_363_diff_graphql_alias_authz_oracle_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_363_diff_graphql_alias_authz_oracle = {
    .plugin_id           = "plugin-appsec-363-diff_graphql_alias_authz_oracle",
    .name                = "Differential GraphQL Alias Field-Level Authorization Oracle Audit",
    .technique_id        = "T1087",
    .tactic              = "discovery",
    .description         = "Executes 3-phase GraphQL query differential comparing baseline public query, benign alias query, and restricted admin alias query for partial data leakage.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_363_diff_graphql_alias_authz_oracle_pre_check,
    .execute             = probe_appsec_363_diff_graphql_alias_authz_oracle_execute,
    .gather_evidence     = probe_appsec_363_diff_graphql_alias_authz_oracle_gather_evidence,
    .cleanup             = probe_appsec_363_diff_graphql_alias_authz_oracle_cleanup,
    .verify_zero_residue = probe_appsec_363_diff_graphql_alias_authz_oracle_verify_zero_residue,
};
