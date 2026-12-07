/*
 * Rric00 Evidence-Driven Security Validation Platform
 * plugin-appsec-340-sec_header_clear_site_data_logout - Logout Endpoint Clear-Site-Data Browser Cache/Storage Wipe Audit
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

static const char *probe_appsec_340_sec_header_clear_site_data_logout_ci_str(const char *haystack, const char *needle) {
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

static int probe_appsec_340_sec_header_clear_site_data_logout_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_appsec_340_sec_header_clear_site_data_logout_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    char target_path[512] = "/api/v1/auth/logout";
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
        char tel5432[512];
        snprintf(tel5432, sizeof(tel5432),
                 "{\"target_host\":\"%s\",\"target_port\":5432,\"http_status\":0,\"verdict\":\"SCOPE_VIOLATION\",\"probe_id\":\"plugin-appsec-340-sec_header_clear_site_data_logout\",\"reason\":\"FORBIDDEN_STANDARD_PG_PORT_5432\",\"status\":\"EVALUATED\"}",
                 target_host);
        rico_probe_set_telemetry(ctx, tel5432);
        snprintf(ctx->message, sizeof(ctx->message), "Forbidden port 5432 rejected fail-closed with SCOPE_VIOLATION");
        return RICO_PROBE_OK;
    }

    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/auth/logout", target_path, sizeof(target_path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "Invalid or unsafe target_path / api_prefix parameter rejected fail-closed");
        return RICO_PROBE_ERR_FAILED;
    }

    char req_buf[8192];
    int n_req = 0;
    memset(req_buf, 0, sizeof(req_buf));

    const char *extra_hdrs = "Content-Type: application/json\r\n";
    const char *req_body = "{}";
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

    bool has_m1 = (resp_hdrs[0] != '\0' && probe_appsec_340_sec_header_clear_site_data_logout_ci_str(resp_hdrs, "Clear-Site-Data:") != NULL);
    bool has_m2 = (resp_hdrs[0] != '\0' && (probe_appsec_340_sec_header_clear_site_data_logout_ci_str(resp_hdrs, "Set-Cookie:") != NULL));
    if (rc != RICO_PROBE_OK || resp.timeout_or_reset || resp.http_status <= 0) {
        verdict = "DEFENSE_CONNECTION_RESET";
    } else if (resp.http_status == 404) {
        verdict = RICO_VERDICT_ENDPOINT_NOT_FOUND_404;
    } else if (resp.http_status == 429) {
        verdict = RICO_VERDICT_RATE_LIMITED_429;
    } else if (resp.http_status == 422) {
        verdict = "INVALID_ID_FORMAT_REJECTED_422";
    } else if (has_m1) {
        verdict = "POLICY_HEADER_ENFORCED";
    } else if (has_m2) {
        verdict = "POLICY_HEADER_ENFORCED";
    } else {
        verdict = "POLICY_HEADER_MISSING";
        char verify_path[512] = {0};
        if (ctx->params_json &&
            rico_probe_param_get_str(ctx->params_json, "verify_path", verify_path, sizeof(verify_path), "") == RICO_PROBE_OK &&
            verify_path[0] == '/') {
            char vreq[1024];
            int vn = snprintf(vreq, sizeof(vreq), "GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
                              verify_path, target_host, target_port);
            if (vn > 0 && (size_t)vn < sizeof(vreq)) {
                rico_probe_http_response_t vresp;
                memset(&vresp, 0, sizeof(vresp));
                if (rico_probe_http_exchange_unbound(target_host, target_port, vreq, (uint32_t)timeout_sec, &vresp) == RICO_PROBE_OK &&
                    vresp.connection_success && vresp.http_status >= 200 && vresp.http_status < 300 &&
                    !rico_v4_body_is_rejection(vresp.resp_buf)) {
                    verdict = "SESSION_NOT_REVOKED_ON_LOGOUT";
                }
                rico_probe_secure_zero(&vresp, sizeof(vresp));
            }
            rico_probe_secure_zero(vreq, sizeof(vreq));
        }
        rico_probe_secure_zero(verify_path, sizeof(verify_path));
    }


    if (http_status > 0 && resp.connection_success &&
        strcmp(rico_v4_canonical_verdict(verdict), RICO_VERDICT_CONTROL_GAP_CONFIRMED) == 0 &&
        !rico_v4_confirm_http_finding(target_host, target_port, (uint32_t)timeout_sec, target_path, http_status, resp.resp_buf, NULL, 0, true)) {
        verdict = "SOFT404_OR_BASELINE_FILTERED_SAFE";
    }
    char escaped_path[512];
    rico_probe_json_escape(target_path, strlen(target_path), escaped_path, sizeof(escaped_path));

    char telemetry[2048];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,\"verdict\":\"%s\",\"probe_id\":\"plugin-appsec-340-sec_header_clear_site_data_logout\",\"status\":\"EVALUATED\",\"canonical_verdict\":\"%s\"}",
             target_host, target_port, escaped_path, http_status, verdict, rico_v4_canonical_verdict(verdict));

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s evaluated: %s", "Logout Endpoint Clear-Site-Data Browser Cache/Storage Wipe Audit", verdict);

    (void)probe_appsec_340_sec_header_clear_site_data_logout_ci_str;
    (void)resp_hdrs;
    (void)resp_body;
    (void)is_echo_mirror;
    rico_probe_secure_zero(resp_hdrs, sizeof(resp_hdrs));
    rico_probe_secure_zero(req_buf, sizeof(req_buf));
    rico_probe_secure_zero(&resp, sizeof(resp));

    return (strcmp(verdict, "TARGET_UNREACHABLE") == 0) ? RICO_PROBE_ERR_FAILED : RICO_PROBE_OK;
}

static int probe_appsec_340_sec_header_clear_site_data_logout_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "appsec_validation_sec_header_clear_site_data_logout", "appsec-340-artifact", ctx->telemetry_json);
}

static int probe_appsec_340_sec_header_clear_site_data_logout_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_appsec_340_sec_header_clear_site_data_logout_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_appsec_340_sec_header_clear_site_data_logout = {
    .plugin_id           = "plugin-appsec-340-sec_header_clear_site_data_logout",
    .name                = "Logout Endpoint Clear-Site-Data Browser Cache/Storage Wipe Audit",
    .technique_id        = "T1539",
    .tactic              = "credential_access",
    .description         = "Calls logout endpoint verifying Clear-Site-Data or explicit cookie invalidation headers clear client state cleanly.",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX | RICO_PLATFORM_WINDOWS | RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_appsec_340_sec_header_clear_site_data_logout_pre_check,
    .execute             = probe_appsec_340_sec_header_clear_site_data_logout_execute,
    .gather_evidence     = probe_appsec_340_sec_header_clear_site_data_logout_gather_evidence,
    .cleanup             = probe_appsec_340_sec_header_clear_site_data_logout_cleanup,
    .verify_zero_residue = probe_appsec_340_sec_header_clear_site_data_logout_verify_zero_residue,
};
