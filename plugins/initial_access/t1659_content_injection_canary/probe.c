/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1659 - Content Injection: Subresource Integrity & CSP Transit Audit Probe
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdbool.h>

#include "rico_probe.h"

static const char *t1659_stristr(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return NULL;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return p;
    }
    return NULL;
}

static int probe_t1659_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1659_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 80;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 80);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nginx/nginx.conf", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/hosts", &p2_exists, &p2_blocked);

        static const char *const k_csp[] = { "Content-Security-Policy", "sub_filter" };
        bool csp_in_nginx = false;
        (void)rico_probe_scan_file_tokens("/etc/nginx/nginx.conf", k_csp, 2, &csp_in_nginx, NULL, NULL, 0);

        const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
            ? "TRANSIT_OR_WEB_PROXY_CONFIG_WRITABLE"
            : (csp_in_nginx ? "LOCAL_WEB_CSP_POLICY_PRESENT" : "NO_LIVE_TARGET_LOCAL_WEB_CONFIG_AUDITED");

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1659\",\"live_probe_attempted\":false,"
                 "\"nginx_csp_configured\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 csp_in_nginx ? "true" : "false",
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1659 local web/hosts transit boundary audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1659 invalid HTTP target path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char req[512];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: Rric00-SRI-CSP-Audit/3.0\r\n"
             "Connection: close\r\n\r\n",
             path, host, port);

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    (void)rico_probe_http_exchange(host, port, req, 3, &resp);

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
    rico_probe_sanitize_json_ascii(path, safe_path, sizeof(safe_path));

    if (!resp.connection_success) {
        char telemetry[512];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1659\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1659 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&resp, sizeof(resp));
        return RICO_PROBE_ERR_FAILED;
    }

    int status = resp.http_status;
    bool has_csp = (t1659_stristr(resp.resp_buf, "content-security-policy:") != NULL);
    int external_scripts = 0, unverified_scripts = 0, http_cleartext_scripts = 0;

    const char *body = strstr(resp.resp_buf, "\r\n\r\n");
    if (body) {
        const char *cur = body;
        while ((cur = t1659_stristr(cur, "<script")) != NULL) {
            const char *tag_end = strchr(cur, '>');
            if (!tag_end) break;
            size_t tlen = (size_t)(tag_end - cur);
            if (tlen > 511) tlen = 511;
            char tag[512];
            memcpy(tag, cur, tlen);
            tag[tlen] = '\0';
            if (t1659_stristr(tag, "src=") != NULL) {
                external_scripts++;
                if (t1659_stristr(tag, "http://") != NULL) {
                    http_cleartext_scripts++;
                }
                if (t1659_stristr(tag, "integrity=") == NULL) {
                    unverified_scripts++;
                }
            }
            cur = tag_end + 1;
        }
    }
    rico_probe_secure_zero(&resp, sizeof(resp));

    const char *verdict;
    if (status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (http_cleartext_scripts > 0 || unverified_scripts > 0) {
        verdict = "UNVERIFIED_EXTERNAL_SCRIPT_MISSING_SRI";
    } else if (has_csp) {
        verdict = "CSP_AND_SCRIPT_INTEGRITY_ENFORCED";
    } else {
        verdict = "CONTENT_SECURITY_POLICY_HEADER_MISSING";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1659\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,"
             "\"has_csp_header\":%s,\"external_scripts\":%d,\"cleartext_http_scripts\":%d,"
             "\"scripts_missing_sri\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, status,
             has_csp ? "true" : "false", external_scripts, http_cleartext_scripts, unverified_scripts, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1659 HTTP CSP/SRI inspection %.48s:%d%.48s (status=%d, csp=%s): %.64s",
             safe_host, port, safe_path, status, has_csp ? "yes" : "no", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1659_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "content_injection_sri_canary", "t1659-content-injection", ctx->telemetry_json);
}

static int probe_t1659_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1659_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1659 = {
    .plugin_id           = "plugin-mitre-t1659-content-injection",
    .name                = "Content Injection: Subresource Integrity & Transit Script Canary Probe",
    .technique_id        = "T1659",
    .tactic              = "initial_access",
    .description         = "Atomic HTTP probe inspecting live responses for Content-Security-Policy and <script> Subresource Integrity (SRI) attributes or auditing local reverse-proxy posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1659_pre_check,
    .execute             = probe_t1659_execute,
    .gather_evidence     = probe_t1659_gather_evidence,
    .cleanup             = probe_t1659_cleanup,
    .verify_zero_residue = probe_t1659_verify_zero_residue,
};
