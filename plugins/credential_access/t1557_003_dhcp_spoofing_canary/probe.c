/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1557.003 - DHCP Spoofing and ICMP Redirect Acceptance Audit Probe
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

static int probe_t1557_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1557_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1557.003", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Dhcp\\Parameters",
        "/etc/dhcp/dhclient.conf", "/proc/sys/net/ipv4/conf/all/accept_redirects");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/dhcp/dhclient.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/accept_redirects", &p2_exists, &p2_blocked);

    int accept_redirects = -1;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/conf/all/accept_redirects", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        accept_redirects = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    bool udp_67_dhcp_server = false;
    char udp_buf[4096];
    size_t udp_len = 0;
    if (rico_probe_read_text_bounded("/proc/net/udp", udp_buf, sizeof(udp_buf), &udp_len) == 0 && udp_len > 0) {
        if (strstr(udp_buf, ":0043 ") != NULL) udp_67_dhcp_server = true;
    }
    rico_probe_secure_zero(udp_buf, sizeof(udp_buf));

    const char *verdict = (accept_redirects == 0)
        ? "REDIRECTS_DISABLED_HARDENED"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1557.003\",\"dhclient_status\":\"%s\",\"accept_redirects_status\":\"%s\","
             "\"ipv4_accept_redirects\":%d,\"udp_67_dhcpd_active\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             accept_redirects, udp_67_dhcp_server ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1557.003 DHCP spoofing / route redirect audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1557_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "dhcp_spoofing_redirect_audit", "t1557-003-dhcp-spoofing", ctx->telemetry_json);
}

static int probe_t1557_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1557_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1557_003 = {
    .plugin_id           = "plugin-mitre-t1557-003-dhcp-spoofing",
    .name                = "DHCP Spoofing and ICMP Redirect Acceptance Audit Probe",
    .technique_id        = "T1557.003",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing /etc/dhcp/dhclient.conf boundaries, UDP port 67 listeners, and net.ipv4.conf.all.accept_redirects sysctl",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1557_003_pre_check,
    .execute             = probe_t1557_003_execute,
    .gather_evidence     = probe_t1557_003_gather_evidence,
    .cleanup             = probe_t1557_003_cleanup,
    .verify_zero_residue = probe_t1557_003_verify_zero_residue,
};
