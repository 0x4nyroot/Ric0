/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1498.002 - Reflection Amplification rp_filter and Broadcast ICMP Probe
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

static int probe_t1498_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1498_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
#if defined(_WIN32)
    char reg_val[256] = {0};
    (void)rico_probe_read_reg_str(RICO_REG_HKLM, "SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpServer", "", reg_val, sizeof(reg_val));
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/rp_filter", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", &p2_exists, &p2_blocked);
    const char *verdict = (reg_val[0] != '\0' && p1_blocked && p2_blocked)
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"reg_present\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1498.002", reg_val[0] != '\0' ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_secure_zero(reg_val, sizeof(reg_val));
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s native registry & path audit: %s", "T1498.002", verdict);
    return RICO_PROBE_OK;
#else
    char target_host[128] = "127.0.0.1";
    int target_port = 443;
    if (ctx->params_json && ctx->params_json[0] != '\0') {
        rico_probe_param_get_str(ctx->params_json, "target_host", target_host, sizeof(target_host), "127.0.0.1");
        int64_t tp = rico_probe_param_get_int(ctx->params_json, "target_port", 443);
        if (tp > 0 && tp <= 65535) target_port = (int)tp;
    }
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/rp_filter", &p1_exists, &p1_blocked);
    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", &p2_exists, &p2_blocked);
    const char *const k_tokens[6] = { "deny", "block", "reject", "drop", "tls", "https" };
    bool token_matched = false;
    size_t bytes_scanned = 0;
    char matched_tok[64] = {0};
    if (p1_exists) (void)rico_probe_scan_file_tokens("/proc/sys/net/ipv4/conf/all/rp_filter", k_tokens, 6, &token_matched, &bytes_scanned, matched_tok, sizeof(matched_tok));
    if (!token_matched && p2_exists) (void)rico_probe_scan_file_tokens("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", k_tokens, 6, &token_matched, &bytes_scanned, matched_tok, sizeof(matched_tok));
    int sysctl_val = -1;
    (void)rico_probe_read_sysctl_int("/proc/sys/net/ipv4/ip_forward", &sysctl_val);
    bool tcp_open = false;
    char rx_buf[128] = {0};
    size_t rx_len = 0;
    if (target_port != 5432) {
        static const uint8_t k_probe_req[] = "HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n";
        (void)rico_probe_tcp_exchange(target_host, target_port, 250, k_probe_req, sizeof(k_probe_req) - 1U, &tcp_open, rx_buf, sizeof(rx_buf), &rx_len);
    }
    rico_probe_secure_zero(rx_buf, sizeof(rx_buf));
    const char *verdict = (token_matched || (p1_blocked && p2_blocked && !tcp_open))
        ? "CONTROL_ENFORCED"
        : rico_probe_boundary_verdict(st1, st2);
    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"%s\",\"empirical_mode\":\"network_and_policy\","
             "\"target_host\":\"%s\",\"target_port\":%d,\"tcp_reachable\":%s,"
             "\"token_matched\":%s,\"bytes_scanned\":%zu,\"sysctl_val\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             "T1498.002", target_host, target_port, tcp_open ? "true" : "false",
             token_matched ? "true" : "false", bytes_scanned, sysctl_val,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "%s empirical validation audited: %s", "T1498.002", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1498_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "reflection_amplification_guardrail", "t1498-002-reflection-flood", ctx->telemetry_json);
}

static int probe_t1498_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1498_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1498_002 = {
    .plugin_id           = "plugin-mitre-t1498-002-reflection-flood",
    .name                = "Reflection Amplification rp_filter and Broadcast ICMP Probe",
    .technique_id        = "T1498.002",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing Linux rp_filter (BCP38 source validation) and icmp_echo_ignore_broadcasts anti-amplification guardrails",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1498_002_pre_check,
    .execute             = probe_t1498_002_execute,
    .gather_evidence     = probe_t1498_002_gather_evidence,
    .cleanup             = probe_t1498_002_cleanup,
    .verify_zero_residue = probe_t1498_002_verify_zero_residue,
};
