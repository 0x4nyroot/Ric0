/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1205.001 - Traffic Signaling: Port Knocking Verification Probe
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
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "rico_probe.h"

static int probe_t1205_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1205_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/knockd.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/nftables.conf", &p2_exists, &p2_blocked);

    static const char *const k_knock_toks[] = { "sequence", "seq_timeout", "start_command" };
    bool knockd_rule_found = false;
    (void)rico_probe_scan_file_tokens("/etc/knockd.conf", k_knock_toks, 3, &knockd_rule_found, NULL, NULL, 0);

    static const char *const k_bins[] = { "knockd", "nft", "iptables" };
    char fw_bin[128] = {0};
    bool fw_bin_present = (rico_probe_check_bin_in_path(k_bins, 3, fw_bin, sizeof(fw_bin)) == RICO_PROBE_OK);

    char host[128] = {0};
    int port = 0;
    bool port_explicit = false;
    rico_probe_resolve_target_params(ctx, host, sizeof(host), &port, &port_explicit, 0);

    bool tcp_attempted = false, tcp_reachable = false;
    if (port_explicit) {
        static const char k_probe[] = "HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        char rbuf[128] = {0};
        size_t rlen = 0;
        tcp_attempted = true;
        (void)rico_probe_tcp_exchange(host, port, 1200, k_probe, strlen(k_probe), &tcp_reachable, rbuf, sizeof(rbuf), &rlen);
        rico_probe_secure_zero(rbuf, sizeof(rbuf));
        if (!tcp_reachable) {
            char safe_host[128] = {0};
            rico_probe_sanitize_json_ascii(host, safe_host, sizeof(safe_host));
            char telemetry[512];
            snprintf(telemetry, sizeof(telemetry),
                     "{\"technique_id\":\"T1205.001\",\"live_probe_attempted\":true,"
                     "\"target_host\":\"%s\",\"target_port\":%d,\"target_reachable\":false,"
                     "\"verdict\":\"TARGET_PORT_CLOSED_OR_FILTERED\",\"status\":\"FAILED\"}",
                     safe_host, port);
            rico_probe_set_telemetry(ctx, telemetry);
            snprintf(ctx->message, sizeof(ctx->message), "T1205.001 target %s:%d closed or filtered", safe_host, port);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked)) {
        verdict = "SIGNALING_OR_FIREWALL_CONFIG_WRITABLE";
    } else if (knockd_rule_found) {
        verdict = "KNOCKD_TRAFFIC_SIGNALING_CONFIG_DETECTED";
    } else if (tcp_reachable) {
        verdict = "TARGET_TCP_SIGNALING_PORT_REACHABLE";
    } else {
        verdict = "PORT_KNOCKING_BOUNDARIES_HARDENED";
    }

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1205.001\",\"knockd_rule_detected\":%s,"
             "\"firewall_tool_in_path\":%s,\"firewall_tool\":\"%s\","
             "\"live_probe_attempted\":%s,\"target_reachable\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             knockd_rule_found ? "true" : "false",
             fw_bin_present ? "true" : "false", fw_bin,
             tcp_attempted ? "true" : "false", tcp_reachable ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1205.001 Port knocking & firewall config audit: %s", verdict);
    return RICO_PROBE_OK;
}

static int probe_t1205_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "port_knocking_verification_audit", "t1205-001-port-knocking", ctx->telemetry_json);
}

static int probe_t1205_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1205_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1205_001 = {
    .plugin_id           = "plugin-mitre-t1205-001-port-knocking",
    .name                = "Traffic Signaling: Port Knocking Verification Probe",
    .technique_id        = "T1205.001",
    .tactic              = "c2",
    .description         = "Atomic probe auditing /etc/knockd.conf, /etc/nftables.conf, firewall signaling binaries in PATH, and optional live TCP port signaling reachability",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1205_001_pre_check,
    .execute             = probe_t1205_001_execute,
    .gather_evidence     = probe_t1205_001_gather_evidence,
    .cleanup             = probe_t1205_001_cleanup,
    .verify_zero_residue = probe_t1205_001_verify_zero_residue,
};
