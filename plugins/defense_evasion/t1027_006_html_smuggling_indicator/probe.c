/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1027.006 - Obfuscated Files or Information: HTML Smuggling Indicator Probe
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

static const char *t1027_006_stristr(const char *hay, const char *needle) {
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

static int probe_t1027_006_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1027_006_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 80;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 80);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/mailcap", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mime.types", &p2_exists, &p2_blocked);

        int www_files = 0, www_writable = 0;
        bool www_smuggle = false;
        (void)rico_probe_scan_dir_directive("/var/www/html", "createObjectURL",
                                            &www_files, &www_writable, &www_smuggle, NULL, 0);

        const char *verdict;
        if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || www_writable > 0) {
            verdict = "MIME_OR_WEBROOT_WRITABLE_EXPOSURE";
        } else if (www_smuggle) {
            verdict = "LOCAL_WEBROOT_BLOB_SMUGGLING_API_DETECTED";
        } else {
            verdict = "NO_LIVE_TARGET_HTML_MIME_BOUNDARIES_AUDITED";
        }

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1027.006\",\"live_probe_attempted\":false,"
                 "\"www_files_scanned\":%d,\"www_writable\":%d,\"www_create_object_url_found\":%s,"
                 "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 www_files, www_writable, www_smuggle ? "true" : "false",
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1027.006 local MIME/webroot smuggling audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1027.006 invalid HTTP path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char req[512];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Rric00-HTMLSmuggling-Audit/3.0\r\nConnection: close\r\n\r\n",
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
                 "{\"technique_id\":\"T1027.006\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1027.006 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&resp, sizeof(resp));
        return RICO_PROBE_ERR_FAILED;
    }

    int status = resp.http_status;
    bool has_nosniff = (t1027_006_stristr(resp.resp_buf, "x-content-type-options: nosniff") != NULL);
    bool has_csp = (t1027_006_stristr(resp.resp_buf, "content-security-policy:") != NULL);

    int markers = 0;
    const char *body = strstr(resp.resp_buf, "\r\n\r\n");
    if (body) {
        if (strstr(body, "atob(") != NULL) markers++;
        if (strstr(body, "Uint8Array") != NULL) markers++;
        if (strstr(body, "new Blob(") != NULL) markers++;
        if (strstr(body, "createObjectURL(") != NULL) markers++;
    }
    rico_probe_secure_zero(&resp, sizeof(resp));

    const char *verdict;
    if (status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (markers >= 2) {
        verdict = "HTML_SMUGGLING_BLOB_PRIMITIVES_DETECTED";
    } else if (has_nosniff && has_csp) {
        verdict = "HTML_SMUGGLING_DEFENSE_HEADERS_PRESENT";
    } else {
        verdict = "HTML_RESPONSE_MISSING_NOSNIFF_OR_CSP";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1027.006\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,"
             "\"smuggling_markers_matched\":%d,\"has_nosniff\":%s,\"has_csp\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, status, markers,
             has_nosniff ? "true" : "false", has_csp ? "true" : "false", verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1027.006 HTTP HTML smuggling audit %.48s:%d%.48s (status=%d, markers=%d): %.64s",
             safe_host, port, safe_path, status, markers, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1027_006_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "html_smuggling_indicator", "t1027-006-html-smuggling", ctx->telemetry_json);
}

static int probe_t1027_006_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1027_006_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1027_006 = {
    .plugin_id           = "plugin-mitre-t1027-006-html-smuggling",
    .name                = "Obfuscated Files or Information: HTML Smuggling Indicator Probe",
    .technique_id        = "T1027.006",
    .tactic              = "defense_evasion",
    .description         = "Atomic HTTP & MIME boundary probe inspecting live responses for Blob/atob/createObjectURL smuggling chains and nosniff/CSP defenses, or auditing /var/www/html and mailcap ACLs",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1027_006_pre_check,
    .execute             = probe_t1027_006_execute,
    .gather_evidence     = probe_t1027_006_gather_evidence,
    .cleanup             = probe_t1027_006_cleanup,
    .verify_zero_residue = probe_t1027_006_verify_zero_residue,
};
