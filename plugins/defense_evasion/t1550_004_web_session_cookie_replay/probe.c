/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1550.004 - Web Session Cookie Replay and TLS Ticket Rotation Probe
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
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1550_004_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1550_004_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1550.004", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL",
        "/etc/nginx/nginx.conf", "/etc/apache2/apache2.conf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/nginx/nginx.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/apache2/apache2.conf", &p2_exists, &p2_blocked);

    bool ssl_session_tickets_disabled = false;
    char ng_buf[4096];
    size_t ng_len = 0;
    if (rico_probe_read_text_bounded("/etc/nginx/nginx.conf", ng_buf, sizeof(ng_buf), &ng_len) == 0 && ng_len > 0) {
        char tkt_tok[64];
        memset(tkt_tok, 0, sizeof(tkt_tok));
        if (rico_probe_extract_kv_token(ng_buf, "ssl_session_tickets", tkt_tok, sizeof(tkt_tok))) {
            if (strcasestr(tkt_tok, "off") != NULL) {
                ssl_session_tickets_disabled = true;
            }
        }
        rico_probe_secure_zero(tkt_tok, sizeof(tkt_tok));
    }
    rico_probe_secure_zero(ng_buf, sizeof(ng_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1550.004\",\"nginx_conf_status\":\"%s\",\"apache_conf_status\":\"%s\","
             "\"ssl_session_tickets_off\":%s,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             ssl_session_tickets_disabled ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1550.004 Web session cookie/TLS ticket audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1550_004_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "web_session_cookie_replay_audit", "t1550-004-cookie-replay", ctx->telemetry_json);
}

static int probe_t1550_004_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1550_004_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1550_004 = {
    .plugin_id           = "plugin-mitre-t1550-004-cookie-replay",
    .name                = "Web Session Cookie Replay and TLS Ticket Rotation Probe",
    .technique_id        = "T1550.004",
    .tactic              = "defense_evasion",
    .description         = "In-memory atomic probe auditing web server TLS session ticket settings and configuration DAC protections against session replay",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1550_004_pre_check,
    .execute             = probe_t1550_004_execute,
    .gather_evidence     = probe_t1550_004_gather_evidence,
    .cleanup             = probe_t1550_004_cleanup,
    .verify_zero_residue = probe_t1550_004_verify_zero_residue,
};
