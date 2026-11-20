/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1534 - Internal Spearphishing Local Mail Relay and Alias Boundary Probe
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

static int probe_t1534_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1534_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/aliases", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/mailname", &p2_exists, &p2_blocked);

    static const char *const k_alias_toks[] = { "postmaster", "root:" };
    bool alias_present = false;
    size_t alias_bytes = 0;
    (void)rico_probe_scan_file_tokens("/etc/aliases", k_alias_toks, 2, &alias_present, &alias_bytes, NULL, 0);

    static const char *const k_open_relay[] = { "0.0.0.0/0", "permit_mynetworks", "smtpd_relay_restrictions" };
    bool postfix_open_net = false;
    (void)rico_probe_scan_file_tokens("/etc/postfix/main.cf", k_open_relay, 1, &postfix_open_net, NULL, NULL, 0);

    char host[128] = {0};
    int port = 25;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 25);

    bool smtp_attempted = false, smtp_reachable = false, smtp_banner_220 = false;
    if (port_explicit) {
        static const char k_ehlo[] = "EHLO rric00.audit.local\r\nQUIT\r\n";
        char rbuf[512] = {0};
        size_t rlen = 0;
        smtp_attempted = true;
        (void)rico_probe_tcp_exchange(host, port, 1500, k_ehlo, strlen(k_ehlo), &smtp_reachable, rbuf, sizeof(rbuf), &rlen);
        smtp_banner_220 = (strncmp(rbuf, "220", 3) == 0 || strstr(rbuf, "ESMTP") != NULL);
        rico_probe_secure_zero(rbuf, sizeof(rbuf));
        if (!smtp_reachable) {
            char safe_host[128] = {0};
            rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1534\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"SMTP_TARGET_UNREACHABLE\",\"status\":\"FAILED\"}",
                     safe_host, port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1534 SMTP target %s:%d unreachable", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "MAIL_ALIAS_CONFIG_WRITABLE_WEAKNESS";
    } else if (postfix_open_net) {
        verdict = "POSTFIX_OPEN_MYNETWORKS_EXPOSURE";
    } else if (smtp_banner_220) {
        verdict = "SMTP_RELAY_BANNER_REACHABLE";
    } else {
        verdict = "MAIL_RELAY_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1534\",\"aliases_present\":%s,\"aliases_bytes\":%zu,"
             "\"postfix_open_mynetworks\":%s,\"smtp_attempted\":%s,\"smtp_reachable\":%s,\"smtp_banner_detected\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             alias_present ? "true" : "false", alias_bytes,
             postfix_open_net ? "true" : "false",
             smtp_attempted ? "true" : "false", smtp_reachable ? "true" : "false", smtp_banner_220 ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1534 Internal Spearphishing & Mail Relay Audit: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1534_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "internal_spearphishing_audit", "t1534-internal-spearphishing", ctx->telemetry_json);
}

static int probe_t1534_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1534_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1534 = {
    .plugin_id           = "plugin-mitre-t1534-internal-spearphishing",
    .name                = "Internal Spearphishing Local Mail Relay and Alias Boundary Probe",
    .technique_id        = "T1534",
    .tactic              = "lateral_movement",
    .description         = "Atomic probe auditing /etc/aliases, Postfix relay mynetworks policy, and optional SMTP TCP EHLO relay banner reachability",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1534_pre_check,
    .execute             = probe_t1534_execute,
    .gather_evidence     = probe_t1534_gather_evidence,
    .cleanup             = probe_t1534_cleanup,
    .verify_zero_residue = probe_t1534_verify_zero_residue,
};
