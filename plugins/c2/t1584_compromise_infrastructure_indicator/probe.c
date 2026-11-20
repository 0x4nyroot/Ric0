/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1584 - Compromise Infrastructure Indicator Probe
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
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1584_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1584_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nginx/nginx.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/haproxy/haproxy.cfg", &p2_exists, &p2_blocked);

    int sites_files = 0, sites_writable = 0;
    bool proxy_pass_found = false;
    (void)rico_probe_scan_dir_directive("/etc/nginx/sites-enabled", "proxy_pass", &sites_files, &sites_writable, &proxy_pass_found, NULL, 0);

    bool webroot_exists = false, webroot_blocked = true;
    (void)rico_probe_audit_path("/var/www/html", &webroot_exists, &webroot_blocked);

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));

    bool live_attempted = false, live_ok = false, proxy_hdr_seen = false;
    int http_status = 0;
    if (port_explicit) {
        char path[256] = {0};
        if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
            snprintf(ctx->message, sizeof(ctx->message), "T1584 invalid HTTP target path");
            return RICO_PROBE_ERR_PRECHECK;
        }
        rico_probe_sanitize_json_ascii(path, safe_path, sizeof(safe_path));

        live_attempted = true;
        char req[768];
        snprintf(req, sizeof(req), "HEAD %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);
        rico_probe_http_response_t resp;
        memset(&resp, 0, sizeof(resp));
        (void)rico_probe_http_exchange(host, port, req, 2, &resp);
        live_ok = resp.connection_success;
        http_status = resp.http_status;
        proxy_hdr_seen = (strstr(resp.resp_buf, "Via:") != NULL ||
                          strstr(resp.resp_buf, "X-Forwarded") != NULL ||
                          strstr(resp.resp_buf, "X-Proxy") != NULL);
        rico_probe_secure_zero(&resp, sizeof(resp));
        if (!live_ok) {
            char telemetry[768];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1584\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"target_reachable\":false,"
                     "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_host, port, safe_path);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1584 target %s:%d unreachable", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || sites_writable > 0 || (webroot_exists && !webroot_blocked)) {
        verdict = "PROXY_OR_WEBROOT_WRITABLE_EXPOSURE";
    } else if (live_ok && http_status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (live_ok && http_status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (proxy_hdr_seen) {
        verdict = "PROXY_RELAY_HEADERS_OBSERVED";
    } else {
        verdict = "RELAY_INFRASTRUCTURE_BOUNDARIES_HARDENED";
    }

    char telemetry[1408];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1584\",\"nginx_sites_files\":%d,\"nginx_sites_writable\":%d,"
             "\"nginx_proxy_pass_present\":%s,\"webroot_writable\":%s,"
             "\"live_probe_attempted\":%s,\"target_host\":\"%s\",\"target_path\":\"%s\",\"target_reachable\":%s,\"http_status\":%d,\"proxy_header_seen\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             sites_files, sites_writable,
             proxy_pass_found ? "true" : "false", (webroot_exists && !webroot_blocked) ? "true" : "false",
             live_attempted ? "true" : "false", safe_host, safe_path, live_ok ? "true" : "false", http_status,
             proxy_hdr_seen ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1584 reverse-proxy/relay infrastructure audit (nginx_sites=%d): %s", sites_files, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1584_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "compromise_infrastructure_indicator", "t1584-compromise-infra", ctx->telemetry_json);
}

static int probe_t1584_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1584_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1584 = {
    .plugin_id           = "plugin-mitre-t1584-compromise-infrastructure",
    .name                = "Compromise Infrastructure Indicator Probe",
    .technique_id        = "T1584",
    .tactic              = "resource_development",
    .description         = "Atomic probe auditing nginx/haproxy proxy configurations, webroot writeability, and optional HTTP relay headers against compromised infrastructure indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1584_pre_check,
    .execute             = probe_t1584_execute,
    .gather_evidence     = probe_t1584_gather_evidence,
    .cleanup             = probe_t1584_cleanup,
    .verify_zero_residue = probe_t1584_verify_zero_residue,
};
