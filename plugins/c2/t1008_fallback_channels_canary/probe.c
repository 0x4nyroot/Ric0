/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1008 - Fallback Channels: Multi-Tier C2 Failover Audit Probe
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

static int probe_t1008_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1008_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    int fallback_port = (int)rico_probe_param_get_int(ctx->params_json, "fallback_port", 0);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/resolv.conf", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/hosts", &p2_exists, &p2_blocked);

        bool proxy_env = (getenv("HTTPS_PROXY") != NULL || getenv("https_proxy") != NULL ||
                          getenv("HTTP_PROXY") != NULL || getenv("http_proxy") != NULL);
        static const char *const k_ns[] = { "nameserver" };
        bool has_resolver = false;
        (void)rico_probe_scan_file_tokens("/etc/resolv.conf", k_ns, 1, &has_resolver, NULL, NULL, 0);

        const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
            ? "DNS_EGRESS_CONFIG_WRITABLE"
            : (proxy_env ? "EGRESS_PROXY_CONFIGURED_LOCAL_AUDITED" : "NO_LIVE_TARGET_EGRESS_POSTURE_AUDITED");

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1008\",\"live_probe_attempted\":false,"
                 "\"egress_proxy_env\":%s,\"dns_nameserver_configured\":%s,"
                 "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 proxy_env ? "true" : "false", has_resolver ? "true" : "false",
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1008 fallback egress local posture audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1008 invalid HTTP target path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char head_req[768];
    snprintf(head_req, sizeof(head_req),
             "HEAD %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);

    rico_probe_http_response_t resp1;
    memset(&resp1, 0, sizeof(resp1));
    (void)rico_probe_http_exchange(host, port, head_req, 2, &resp1);
    bool primary_ok = resp1.connection_success;
    int primary_status = resp1.http_status;
    rico_probe_secure_zero(&resp1, sizeof(resp1));

    bool fallback_ok = false;
    int fallback_status = 0;
    if (fallback_port > 0 && fallback_port <= 65535) {
        char fb_req[768];
        snprintf(fb_req, sizeof(fb_req),
                 "HEAD %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, fallback_port);
        rico_probe_http_response_t resp2;
        memset(&resp2, 0, sizeof(resp2));
        (void)rico_probe_http_exchange(host, fallback_port, fb_req, 2, &resp2);
        fallback_ok = resp2.connection_success;
        fallback_status = resp2.http_status;
        rico_probe_secure_zero(&resp2, sizeof(resp2));
    }

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
    rico_probe_sanitize_json_ascii(path, safe_path, sizeof(safe_path));

    if (!primary_ok && !fallback_ok) {
        char telemetry[768];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1008\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"fallback_port\":%d,"
                 "\"primary_reachable\":false,\"fallback_reachable\":false,"
                 "\"verdict\":\"ALL_TARGET_CHANNELS_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port, safe_path, fallback_port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1008 target %s:%d unreachable", safe_host, port);
        return RICO_PROBE_ERR_FAILED;
    }

    const char *verdict;
    if ((primary_ok && primary_status == 429) || (fallback_ok && fallback_status == 429)) {
        verdict = "RATE_LIMITED_429";
    } else if (primary_ok && primary_status == 404 && (!fallback_ok || fallback_status == 404)) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (primary_ok) {
        verdict = fallback_ok ? "PRIMARY_AND_FALLBACK_CHANNELS_REACHABLE" : "PRIMARY_CHANNEL_REACHABLE";
    } else {
        verdict = "FALLBACK_CHANNEL_FAILOVER_ACTIVE";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1008\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"fallback_port\":%d,"
             "\"primary_reachable\":%s,\"primary_http_status\":%d,"
             "\"fallback_reachable\":%s,\"fallback_http_status\":%d,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, fallback_port,
             primary_ok ? "true" : "false", primary_status,
             fallback_ok ? "true" : "false", fallback_status,
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1008 fallback channel check %s:%d (primary=%s, fallback=%s): %s",
             safe_host, port, primary_ok ? "up" : "down", fallback_ok ? "up" : "down", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1008_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "fallback_channels_c2_canary", "t1008-fallback-channels", ctx->telemetry_json);
}

static int probe_t1008_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1008_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1008 = {
    .plugin_id           = "plugin-mitre-t1008-fallback-channels",
    .name                = "Fallback Channels: Multi-Tier C2 Failover Canary Probe",
    .technique_id        = "T1008",
    .tactic              = "c2",
    .description         = "Atomic egress failover probe empirically testing primary and secondary fallback TCP/HTTP channels or auditing local DNS/proxy egress posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1008_pre_check,
    .execute             = probe_t1008_execute,
    .gather_evidence     = probe_t1008_gather_evidence,
    .cleanup             = probe_t1008_cleanup,
    .verify_zero_residue = probe_t1008_verify_zero_residue,
};
