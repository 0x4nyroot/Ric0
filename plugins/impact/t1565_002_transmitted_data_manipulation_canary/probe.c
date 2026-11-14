/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1565.002 - Transmitted Data Manipulation IP Forwarding and NAT Probe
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

static int probe_t1565_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1565_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    uint32_t ip_router = 0;
    bool has_router = (rico_probe_read_reg_dword(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "IPEnableRouter",
        &ip_router) == 0);
    rico_probe_path_status_t reg_st = rico_probe_audit_reg_write(
        RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters");
    const char *verdict = (has_router && ip_router == 0) ? "IP_FORWARDING_DISABLED" : rico_probe_reg_verdict(reg_st);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"windows\",\"technique_id\":\"T1565.002\","
             "\"ip_enable_router_present\":%s,\"ip_enable_router_val\":%u,"
             "\"tcpip_reg_status\":\"%s\",\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             has_router ? "true" : "false", (unsigned int)ip_router,
             rico_probe_path_status_str(reg_st), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1565.002 Windows IP forwarding / MITM transit audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/ip_forward", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/send_redirects", &p2_exists, &p2_blocked);

    int ip_forward = 0;
    int send_redirects = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/ip_forward", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        ip_forward = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/conf/all/send_redirects", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        send_redirects = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    const char *verdict = (ip_forward == 0 && send_redirects == 0)
        ? "TRANSIT_ROUTING_RESTRICTED"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1565.002\",\"ipv4_ip_forward\":%d,\"ipv4_send_redirects\":%d,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             ip_forward, send_redirects,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1565.002 Transmitted data ip_forward/send_redirects audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1565_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "transmitted_data_integrity_audit", "t1565-002-transmitted-data", ctx->telemetry_json);
}

static int probe_t1565_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1565_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1565_002 = {
    .plugin_id           = "plugin-mitre-t1565-002-transmitted-data-integrity",
    .name                = "Transmitted Data Manipulation IP Forwarding and NAT Probe",
    .technique_id        = "T1565.002",
    .tactic              = "impact",
    .description         = "In-memory atomic probe auditing Windows IPEnableRouter and Linux ip_forward + send_redirects sysctls against host-level packet interception",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1565_002_pre_check,
    .execute             = probe_t1565_002_execute,
    .gather_evidence     = probe_t1565_002_gather_evidence,
    .cleanup             = probe_t1565_002_cleanup,
    .verify_zero_residue = probe_t1565_002_verify_zero_residue,
};
