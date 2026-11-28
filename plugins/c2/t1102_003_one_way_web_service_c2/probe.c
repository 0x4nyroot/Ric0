/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1102.003 - Web Service: One-Way Communication C2 Probe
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

static int probe_t1102_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1102_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/resolv.conf", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/nsswitch.conf", &p2_exists, &p2_blocked);

        static const char *const k_nss[] = { "dns", "mdns" };
        bool dns_nss = false;
        (void)rico_probe_scan_file_tokens("/etc/nsswitch.conf", k_nss, 2, &dns_nss, NULL, NULL, 0);

        const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
            ? "RESOLVER_OR_NSSWITCH_WRITABLE"
            : "NO_LIVE_TARGET_ONE_WAY_EGRESS_AUDITED";

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1102.003\",\"live_probe_attempted\":false,"
                 "\"nsswitch_dns_enabled\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 dns_nss ? "true" : "false",
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1102.003 local one-way web feed posture audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1102.003 invalid HTTP path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    static const char *k_body = "{\"event\":\"t1102_003_webhook_probe\"}";
    char post_req[640];
    snprintf(post_req, sizeof(post_req),
             "POST %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             path, host, port, strlen(k_body), k_body);

    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    (void)rico_probe_http_exchange(host, port, post_req, 3, &resp);

    char safe_host[128] = {0};
    char safe_path[256] = {0};
    rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
    rico_probe_sanitize_json_ascii(path, safe_path, sizeof(safe_path));

    if (!resp.connection_success) {
        char telemetry[512];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1102.003\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1102.003 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&resp, sizeof(resp));
        return RICO_PROBE_ERR_FAILED;
    }

    int status = resp.http_status;
    size_t resp_len = resp.resp_len;
    rico_probe_secure_zero(&resp, sizeof(resp));

    const char *verdict;
    if (status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (status == 403 || status == 405) {
        verdict = "ONE_WAY_WEBHOOK_BLOCKED";
    } else if (status >= 200 && status < 300) {
        verdict = "ONE_WAY_WEBHOOK_CHANNEL_OPEN";
    } else {
        verdict = "ONE_WAY_WEBHOOK_RESPONSE_OBSERVED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1102.003\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,"
             "\"response_bytes\":%zu,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, status, resp_len, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1102.003 one-way web feed probe %.48s:%d%.48s (status=%d): %.64s",
             safe_host, port, safe_path, status, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1102_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "one_way_web_service_c2_audit", "t1102-003-one-way-c2", ctx->telemetry_json);
}

static int probe_t1102_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1102_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1102_003 = {
    .plugin_id           = "plugin-mitre-t1102-003-one-way-web-c2",
    .name                = "Web Service: One-Way Communication C2 Probe",
    .technique_id        = "T1102.003",
    .tactic              = "c2",
    .description         = "Atomic HTTP probe testing one-way webhook/feed POST channel reachability or auditing local resolver/nsswitch egress posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1102_003_pre_check,
    .execute             = probe_t1102_003_execute,
    .gather_evidence     = probe_t1102_003_gather_evidence,
    .cleanup             = probe_t1102_003_cleanup,
    .verify_zero_residue = probe_t1102_003_verify_zero_residue,
};
