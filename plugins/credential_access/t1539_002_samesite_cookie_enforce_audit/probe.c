/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1539.002 - Steal Web Session Cookie: SameSite Lax/Strict Enforce Audit Probe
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

static const char *t1539_002_stristr(const char *hay, const char *needle) {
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

static void t1539_002_inspect_samesite(const char *resp, int *total_out, int *enforced_out, int *none_out, int *missing_out) {
    *total_out = 0;
    *enforced_out = 0;
    *none_out = 0;
    *missing_out = 0;
    if (!resp) return;

    const char *hdr_end = strstr(resp, "\r\n\r\n");
    const char *cur = resp;
    while (cur && (!hdr_end || cur < hdr_end)) {
        const char *sc = t1539_002_stristr(cur, "set-cookie:");
        if (!sc || (hdr_end && sc >= hdr_end)) break;
        const char *eol = strstr(sc, "\r\n");
        size_t line_len = eol ? (size_t)(eol - sc) : strlen(sc);
        if (line_len > 511) line_len = 511;
        char line[512];
        memcpy(line, sc, line_len);
        line[line_len] = '\0';

        (*total_out)++;
        if (t1539_002_stristr(line, "samesite=strict") != NULL ||
            t1539_002_stristr(line, "samesite=lax") != NULL) {
            (*enforced_out)++;
        } else if (t1539_002_stristr(line, "samesite=none") != NULL) {
            (*none_out)++;
        } else {
            (*missing_out)++;
        }
        rico_probe_secure_zero(line, sizeof(line));
        cur = eol ? (eol + 2) : NULL;
    }
}

static int probe_t1539_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1539_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char host[128] = {0};
    int port = 80;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 80);

    if (!port_explicit) {
        bool p1_exists = false, p1_blocked = true;
        rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nginx/nginx.conf", &p1_exists, &p1_blocked);
        bool p2_exists = false, p2_blocked = true;
        rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/apache2/conf-enabled/security.conf", &p2_exists, &p2_blocked);

        static const char *const k_toks[] = { "SameSite=Strict", "SameSite=Lax", "SameSite" };
        bool ngx_ss = false, apa_ss = false;
        (void)rico_probe_scan_file_tokens("/etc/nginx/nginx.conf", k_toks, 3, &ngx_ss, NULL, NULL, 0);
        (void)rico_probe_scan_file_tokens("/etc/apache2/conf-enabled/security.conf", k_toks, 3, &apa_ss, NULL, NULL, 0);

        const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked))
            ? "WEB_CONFIG_BOUNDARY_WRITABLE"
            : ((ngx_ss || apa_ss) ? "LOCAL_WEB_SAMESITE_POLICY_PRESENT" : "NO_LIVE_TARGET_LOCAL_WEB_CONFIG_AUDITED");

        char telemetry[1024];
        snprintf(telemetry, sizeof(telemetry),
                 "{\"technique_id\":\"T1539.002\",\"live_probe_attempted\":false,"
                 "\"nginx_samesite_policy\":%s,\"apache_samesite_policy\":%s,"
                 "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
                 "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
                 "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
                 ngx_ss ? "true" : "false", apa_ss ? "true" : "false",
                 rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
                 p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
                 p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
                 verdict);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1539.002 local web SameSite config audit: %s", verdict);
        return RICO_PROBE_OK;
    }

    char path[256] = {0};
    if (rico_probe_resolve_http_path(ctx->params_json, "/", path, sizeof(path)) != RICO_PROBE_OK) {
        snprintf(ctx->message, sizeof(ctx->message), "T1539.002 invalid HTTP target path");
        return RICO_PROBE_ERR_PRECHECK;
    }

    char req[512];
    snprintf(req, sizeof(req),
             "GET %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: Rric00-SameSite-Audit/3.0\r\n"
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
                 "{\"technique_id\":\"T1539.002\",\"live_probe_attempted\":true,"
                 "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                 "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                 safe_host, port);
        rico_probe_set_telemetry(ctx, telemetry);
        snprintf(ctx->message, sizeof(ctx->message), "T1539.002 target %s:%d unreachable", safe_host, port);
        rico_probe_secure_zero(&resp, sizeof(resp));
        return RICO_PROBE_ERR_FAILED;
    }

    int total = 0, enforced = 0, none_cnt = 0, missing = 0;
    t1539_002_inspect_samesite(resp.resp_buf, &total, &enforced, &none_cnt, &missing);
    int status = resp.http_status;
    rico_probe_secure_zero(&resp, sizeof(resp));

    const char *verdict;
    if (status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (total == 0) {
        verdict = "NO_SET_COOKIE_IN_RESPONSE";
    } else if (none_cnt > 0 || missing > 0) {
        verdict = "SAMESITE_STRICT_OR_LAX_MISSING";
    } else {
        verdict = "SAMESITE_COOKIE_ENFORCED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1539.002\",\"live_probe_attempted\":true,\"target_reachable\":true,"
             "\"target_host\":\"%s\",\"target_port\":%d,\"target_path\":\"%s\",\"http_status\":%d,"
             "\"set_cookie_count\":%d,\"samesite_enforced_count\":%d,\"samesite_none_count\":%d,\"samesite_missing_count\":%d,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_host, port, safe_path, status, total, enforced, none_cnt, missing, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message),
             "T1539.002 live SameSite audit %.48s:%d%.48s (status=%d, cookies=%d, enforced=%d): %.48s",
             safe_host, port, safe_path, status, total, enforced, verdict);
    return RICO_PROBE_OK;
}

static int probe_t1539_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "samesite_cookie_enforce_audit", "t1539-002-samesite-cookie", ctx->telemetry_json);
}

static int probe_t1539_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1539_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1539_002 = {
    .plugin_id           = "plugin-mitre-t1539-002-samesite-cookie",
    .name                = "Steal Web Session Cookie: SameSite Lax/Strict Enforce Audit Probe",
    .technique_id        = "T1539.002",
    .tactic              = "credential_access",
    .description         = "Atomic HTTP header probe inspecting live Set-Cookie responses for SameSite=Strict/Lax enforcement or auditing local web server cookie directives",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1539_002_pre_check,
    .execute             = probe_t1539_002_execute,
    .gather_evidence     = probe_t1539_002_gather_evidence,
    .cleanup             = probe_t1539_002_cleanup,
    .verify_zero_residue = probe_t1539_002_verify_zero_residue,
};
