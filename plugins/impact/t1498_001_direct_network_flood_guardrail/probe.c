/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1498.001 - Direct Network Flood Netdev Backlog andICMP Rate Limit Probe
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

static int probe_t1498_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1498_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1498.001", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "/proc/sys/net/core/netdev_max_backlog", "/proc/sys/net/ipv4/icmp_ratelimit");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/core/netdev_max_backlog", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/icmp_ratelimit", &p2_exists, &p2_blocked);

    int netdev_backlog = 0;
    int icmp_ratelimit = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/core/netdev_max_backlog", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        netdev_backlog = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/icmp_ratelimit", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        icmp_ratelimit = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1498.001\",\"netdev_max_backlog\":%d,\"icmp_ratelimit\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             netdev_backlog, icmp_ratelimit,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1498.001 Direct network flood backlog/icmp_ratelimit audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1498_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "direct_network_flood_guardrail", "t1498-001-direct-flood", ctx->telemetry_json);
}

static int probe_t1498_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1498_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1498_001 = {
    .plugin_id           = "plugin-mitre-t1498-001-direct-net-flood",
    .name                = "Direct Network Flood Netdev Backlog and ICMP Rate Limit Probe",
    .technique_id        = "T1498.001",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing Linux net.core.netdev_max_backlog and net.ipv4.icmp_ratelimit direct flood guardrails",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1498_001_pre_check,
    .execute             = probe_t1498_001_execute,
    .gather_evidence     = probe_t1498_001_gather_evidence,
    .cleanup             = probe_t1498_001_cleanup,
    .verify_zero_residue = probe_t1498_001_verify_zero_residue,
};
