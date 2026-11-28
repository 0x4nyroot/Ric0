/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1114.002 - Email Collection: Remote Email Collection Boundary Probe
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

static int probe_t1114_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1114_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/dovecot/dovecot.conf", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/postfix/main.cf", &p2_exists, &p2_blocked);

    static const char *const k_plain_imap[] = { "disable_plaintext_auth = no", "ssl = no" };
    bool dovecot_plain = false;
    (void)rico_probe_scan_file_tokens("/etc/dovecot/dovecot.conf", k_plain_imap, 2, &dovecot_plain, NULL, NULL, 0);

    int dovecot_confd_files = 0, dovecot_confd_writable = 0;
    bool confd_plain = false;
    (void)rico_probe_scan_dir_directive("/etc/dovecot/conf.d", "disable_plaintext_auth = no",
                                        &dovecot_confd_files, &dovecot_confd_writable, &confd_plain, NULL, 0);

    char host[128] = {0};
    int port = 443;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 443);

    bool live_attempted = false, live_reachable = false;
    int http_status = 0;
    if (port_explicit) {
        live_attempted = true;
        char path[256] = {0};
        if (rico_probe_resolve_http_path(ctx->params_json, "/EWS/Exchange.asmx", path, sizeof(path)) != RICO_PROBE_OK) {
            snprintf(ctx->message, sizeof(ctx->message), "T1114.002 invalid HTTP path");
            return RICO_PROBE_ERR_PRECHECK;
        }
        char req[512];
        snprintf(req, sizeof(req), "OPTIONS %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", path, host, port);
        rico_probe_http_response_t resp;
        memset(&resp, 0, sizeof(resp));
        (void)rico_probe_http_exchange(host, port, req, 2, &resp);
        live_reachable = resp.connection_success;
        http_status = resp.http_status;
        rico_probe_secure_zero(&resp, sizeof(resp));
        if (!live_reachable) {
            char safe_host[128] = {0};
            rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1114.002\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_host, port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1114.002 target %s:%d unreachable", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if (dovecot_plain || confd_plain) {
        verdict = "DOVECOT_PLAINTEXT_AUTH_ENABLED";
    } else if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || dovecot_confd_writable > 0) {
        verdict = "MAIL_SERVER_CONFIG_WRITABLE";
    } else if (http_status == 404) {
        verdict = "ENDPOINT_NOT_FOUND_404";
    } else if (http_status == 429) {
        verdict = "RATE_LIMITED_429";
    } else if (live_reachable && (http_status == 401 || http_status == 403)) {
        verdict = "REMOTE_EWS_ENDPOINT_AUTH_ENFORCED";
    } else if (live_reachable && http_status == 200) {
        verdict = "REMOTE_EWS_OPTIONS_UNAUTH_RESPONSE";
    } else {
        verdict = "REMOTE_EMAIL_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1114.002\",\"dovecot_plaintext_auth\":%s,\"confd_files\":%d,\"confd_writable\":%d,"
             "\"live_probe_attempted\":%s,\"target_reachable\":%s,\"http_status\":%d,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             (dovecot_plain || confd_plain) ? "true" : "false", dovecot_confd_files, dovecot_confd_writable,
             live_attempted ? "true" : "false", live_reachable ? "true" : "false", http_status,
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1114.002 remote email boundary audit: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1114_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "remote_email_collection_audit", "t1114-002-remote-email", ctx->telemetry_json);
}

static int probe_t1114_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1114_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1114_002 = {
    .plugin_id           = "plugin-mitre-t1114-002-remote-email",
    .name                = "Email Collection: Remote Email Collection Boundary Probe",
    .technique_id        = "T1114.002",
    .tactic              = "collection",
    .description         = "Atomic probe auditing Dovecot/Postfix plaintext auth configuration boundaries and optional live EWS/HTTP endpoint auth posture",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1114_002_pre_check,
    .execute             = probe_t1114_002_execute,
    .gather_evidence     = probe_t1114_002_gather_evidence,
    .cleanup             = probe_t1114_002_cleanup,
    .verify_zero_residue = probe_t1114_002_verify_zero_residue,
};
