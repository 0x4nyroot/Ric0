/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1102.002 - Web Service: Bidirectional Communication C2 Probe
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

static int probe_t1102_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1102_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/ssl/certs/ca-certificates.crt", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/resolv.conf", &p2_exists, &p2_blocked);

        static const char *const k_clients[] = { "curl", "wget", "python3" };
        char client_path[128] = {0};
        bool client_found = (rico_probe_check_bin_in_path(k_clients, 3, client_path, sizeof(client_path)) == RICO_PROBE_OK);

        const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
            ? "TLS_CA_OR_RESOLVER_WRITABLE"
            : "NO_LIVE_TARGET_BIDIRECTIONAL_EGRESS_AUDITED";

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1102.002\",\"live_probe_attempted\":false,"
                 "\"http_client_in_path\":%s,\"client_path\":\"%s\","
                 "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 client_found ? "true" : "false", client_path,
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1102.002 local TLS/resolver posture audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/api/v1/health", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1102.002 invalid HTTP path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char get_req[512];
    snprintf(get_req, sizeof(get_req),
             "GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
             path, host, port);
    rico_probe_http_response_t get_resp;
    memset(&get_resp, 0, sizeof(get_resp));
    (void)rico_probe_http_exchange(host, port, get_req, 3, &get_resp);

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
    rico_probe_sanitize_json_ascii(path, safe_path, sizeof(safe_path));

    if (!get_resp.connection_success) {
        char telemetry[512];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1102.002\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1102.002 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&get_resp, sizeof(get_resp));
        return RICO_PROBE_ERR_FAILED;
    }

    static const char *k_body = "{\"canary\":\"t1102_002_bidirectional\"}";
    char post_req[640];
    snprintf(post_req, sizeof(post_req),
             "POST %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             path, host, port, strlen(k_body), k_body);
    rico_probe_http_response_t post_resp;
    memset(&post_resp, 0, sizeof(post_resp));
    (void)rico_probe_http_exchange(host, port, post_req, 3, &post_resp);

    int get_st = get_resp.http_status;
    int post_st = post_resp.http_status;
    rico_probe_secure_zero(&get_resp, sizeof(get_resp));
    rico_probe_secure_zero(&post_resp, sizeof(post_resp));

    const char *verdict;
    if (get_st == 404 || post_st == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (get_st == 429 || post_st == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (get_st == 403 || post_st == 403 || post_st == 405) {
        verdict = "BIDIRECTIONAL_CHANNEL_RESTRICTED";
    } else if (get_st >= 200 && get_st < 300 && post_st >= 200 && post_st < 300) {
        verdict = "BIDIRECTIONAL_GET_POST_ALLOWED";
    } else {
        verdict = "BIDIRECTIONAL_EXCHANGE_OBSERVED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1102.002\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\","
             "\"get_http_status\":%d,\"post_http_status\":%d,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, get_st, post_st, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1102.002 bidirectional HTTP test %.48s:%d%.48s (GET=%d, POST=%d): %.64s",
             safe_host, port, safe_path, get_st, post_st, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1102_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "bidirectional_web_service_c2_audit", "t1102-002-bidirectional-c2", ctx->telemetry_json);
}

static int probe_t1102_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1102_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1102_002 = {
    .plugin_id           = "plugin-mitre-t1102-002-bidirectional-web-c2",
    .name                = "Web Service: Bidirectional Communication C2 Probe",
    .technique_id        = "T1102.002",
    .tactic              = "c2",
    .description         = "Atomic HTTP probe testing bidirectional GET/POST web channel exchange against target endpoints or auditing local TLS/CA/resolver egress posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1102_002_pre_check,
    .execute             = probe_t1102_002_execute,
    .gather_evidence     = probe_t1102_002_gather_evidence,
    .cleanup             = probe_t1102_002_cleanup,
    .verify_zero_residue = probe_t1102_002_verify_zero_residue,
};
