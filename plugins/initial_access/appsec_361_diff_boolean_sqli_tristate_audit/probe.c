/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-361-diff_boolean_sqli_tristate_audit - 3-Phase Differential Boolean Blind SQLi (Base/True/False) Hash Oracle Audit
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

static int probe_appsec_361_diff_boolean_sqli_tristate_audit_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_361_diff_boolean_sqli_tristate_audit_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    char target_host[128] = "127.0.0.1";
    int target_port = 8081;
    int timeout_sec = 4;
    char base_path[512] = {0};
    char true_path[640] = {0};
    char false_path[640] = {0};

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
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-361\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 esc_h);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/items?q=canary1", base_path, sizeof(base_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }
    if (strchr(base_path, '=') != NULL) {
        int tn = snprintf(true_path, sizeof(true_path), "%s'%s", base_path, "%20AND%20'1'%3D'1");
        int fn = snprintf(false_path, sizeof(false_path), "%s'%s", base_path, "%20AND%20'1'%3D'2");
        if (tn <= 0 || fn <= 0 || (size_t)tn >= sizeof(true_path) || (size_t)fn >= sizeof(false_path)) {
            return RICO_PROBE_ERR_INTERNAL;
        }
    } else {
        int tn = snprintf(true_path, sizeof(true_path), "%s?q=canary1'%%20AND%%20'1'%%3D'1", base_path);
        int fn = snprintf(false_path, sizeof(false_path), "%s?q=canary1'%%20AND%%20'1'%%3D'2", base_path);
        if (tn <= 0 || fn <= 0 || (size_t)tn >= sizeof(true_path) || (size_t)fn >= sizeof(false_path)) {
            return RICO_PROBE_ERR_INTERNAL;
        }
    }

    char base_req[1536], true_req[1536], false_req[1536];
    int nb = snprintf(base_req, sizeof(base_req), "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-AppSec-Probe/361\r\nConnection: close\r\n\r\n", base_path, target_host, target_port);
    int nt = snprintf(true_req, sizeof(true_req), "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-AppSec-Probe/361\r\nConnection: close\r\n\r\n", true_path, target_host, target_port);
    int nf = snprintf(false_req, sizeof(false_req), "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-AppSec-Probe/361\r\nConnection: close\r\n\r\n", false_path, target_host, target_port);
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

    char esc_path[768];
    rico_probe_json_escape(base_path, strlen(base_path), esc_path, sizeof(esc_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"http_status\":%d,\"base_status\":%d,\"true_status\":%d,\"false_status\":%d,"
             "\"base_body_len\":%zu,\"true_body_len\":%zu,\"false_body_len\":%zu,"
             "\"differential_confirmed\":%s,\"verdict\":\"%s\","
             "\"probe_id\":\"plugin-appsec-361-diff_boolean_sqli_tristate_audit\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, esc_path, http_status,
             dres.base_status, dres.true_status, dres.false_status,
             dres.base_body_len, dres.true_body_len, dres.false_body_len,
             dres.differential_confirmed ? "true" : "false", verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "3-Phase Differential Boolean Blind SQLi (Base/True/False) Hash Oracle Audit evaluated: %s", verdict);
    rico_probe_secure_zero(telemetry, sizeof(telemetry));
    rico_probe_secure_zero(esc_path, sizeof(esc_path));
    return (rc != RICO_PROBE_OK || strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_361_diff_boolean_sqli_tristate_audit_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_diff_boolean_sqli_tristate_audit", "appsec-361-artifact", ctx->telemetry_json);
}

static int probe_appsec_361_diff_boolean_sqli_tristate_audit_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_361_diff_boolean_sqli_tristate_audit_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_361_diff_boolean_sqli_tristate_audit = {
    .plugin_id           = "plugin-appsec-361-diff_boolean_sqli_tristate_audit",
    .name                = "3-Phase Differential Boolean Blind SQLi (Base/True/False) Hash Oracle Audit",
    .technique_id        = "T1190",
    .tactic              = "initial_access",
    .description         = "Executes 3-phase differential HTTP comparison (baseline, logical-true AND 1=1, logical-false AND 1=2) measuring FNV-1a64 body hash and length divergence.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_361_diff_boolean_sqli_tristate_audit_pre_check,
    .execute             = probe_appsec_361_diff_boolean_sqli_tristate_audit_execute,
    .gather_evidence     = probe_appsec_361_diff_boolean_sqli_tristate_audit_gather_evidence,
    .cleanup             = probe_appsec_361_diff_boolean_sqli_tristate_audit_cleanup,
    .verify_zero_residue = probe_appsec_361_diff_boolean_sqli_tristate_audit_verify_zero_residue,
};
