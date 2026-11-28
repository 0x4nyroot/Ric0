/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1102.001 - Web Service: Dead Drop Resolver Inspection Probe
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

static int probe_t1102_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1102_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 80;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 80);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/resolv.conf", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/hosts", &p2_exists, &p2_blocked);

        bool proxy_env = (getenv("HTTPS_PROXY") != NULL || getenv("ALL_PROXY") != NULL);
        const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
            ? "DNS_RESOLVER_FILES_WRITABLE"
            : (proxy_env ? "EGRESS_PROXY_CONFIGURED_LOCAL_AUDITED" : "NO_LIVE_TARGET_LOCAL_RESOLVER_AUDITED");

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1102.001\",\"live_probe_attempted\":false,"
                 "\"proxy_env_present\":%s,\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 proxy_env ? "true" : "false",
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1102.001 local dead-drop egress posture audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1102.001 invalid HTTP path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char req[512];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: Rric00-DDR-Audit/3.0\r\n"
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
                 "{\"technique_id\":\"T1102.001\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1102.001 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&resp, sizeof(resp));
        return RICO_PROBE_ERR_FAILED;
    }

    int status = resp.http_status;
    size_t resp_len = resp.resp_len;
    bool ddr_marker = (strstr(resp.resp_buf, "RICO_DDR_BEGIN") != NULL ||
                       strstr(resp.resp_buf, "<!--") != NULL);
    rico_probe_secure_zero(&resp, sizeof(resp));

    const char *verdict;
    if (status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (status == 403 || status == 406) {
        verdict = "DEAD_DROP_EGRESS_BLOCKED_BY_PROXY_WAF";
    } else if (ddr_marker) {
        verdict = "DEAD_DROP_DELIMITER_MARKER_OBSERVED";
    } else if (status >= 200 && status < 400) {
        verdict = "WEB_SERVICE_CONTENT_FETCHED_CLEAN";
    } else {
        verdict = "WEB_SERVICE_RESPONSE_OBSERVED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1102.001\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,"
             "\"response_bytes\":%zu,\"ddr_marker_detected\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, status, resp_len, ddr_marker ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1102.001 HTTP dead-drop inspection %.48s:%d%.48s (status=%d, bytes=%zu): %.64s",
             safe_host, port, safe_path, status, resp_len, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1102_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dead_drop_resolver_canary", "t1102-001-dead-drop", ctx->telemetry_json);
}

static int probe_t1102_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1102_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1102_001 = {
    .plugin_id           = "plugin-mitre-t1102-001-dead-drop-resolver",
    .name                = "Web Service: Dead Drop Resolver Canary Probe",
    .technique_id        = "T1102.001",
    .tactic              = "c2",
    .description         = "Atomic HTTP probe inspecting live web responses for embedded dead-drop resolver markers/HTML comments or auditing local resolver/proxy egress boundaries",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1102_001_pre_check,
    .execute             = probe_t1102_001_execute,
    .gather_evidence     = probe_t1102_001_gather_evidence,
    .cleanup             = probe_t1102_001_cleanup,
    .verify_zero_residue = probe_t1102_001_verify_zero_residue,
};
