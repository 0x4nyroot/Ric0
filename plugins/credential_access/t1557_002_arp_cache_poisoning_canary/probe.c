/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1557.002 - ARP Cache Poisoning Sysctl and Neighbor Table Audit Probe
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

static int probe_t1557_002_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1557_002_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1557.002", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "/proc/sys/net/ipv4/conf/all/arp_ignore", "/proc/sys/net/ipv4/conf/all/arp_announce");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/arp_ignore", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/proc/sys/net/ipv4/conf/all/arp_announce", &p2_exists, &p2_blocked);

    int arp_ignore = 0;
    int arp_announce = 0;
    char s_buf[32];
    size_t s_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/conf/all/arp_ignore", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        arp_ignore = atoi(s_buf);
    }
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/conf/all/arp_announce", s_buf, sizeof(s_buf), &s_len) == 0 && s_len > 0) {
        arp_announce = atoi(s_buf);
    }
    rico_probe_secure_zero(s_buf, sizeof(s_buf));

    int arp_entries = 0;
    char arp_buf[4096];
    size_t arp_len = 0;
    if (rico_probe_read_text_bounded("/proc/net/arp", arp_buf, sizeof(arp_buf), &arp_len) == 0 && arp_len > 0) {
        int line_no = 0;
        const char *p = arp_buf;
        while (p && *p) {
            const char *nl = strchr(p, '\n');
            if (line_no > 0 && *p != '\0' && *p != '\n') arp_entries++;
            line_no++;
            p = nl ? (nl + 1) : NULL;
        }
    }
    rico_probe_secure_zero(arp_buf, sizeof(arp_buf));

    const char *verdict = (arp_ignore >= 1 && arp_announce >= 2)
        ? "ARP_FLUX_HARDENED"
        : rico_probe_boundary_verdict(st1, st2);

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1557.002\",\"arp_ignore\":%d,\"arp_announce\":%d,"
             "\"proc_net_arp_entries\":%d,\"path1_exists\":%s,\"path1_write_blocked\":%s,"
             "\"path2_exists\":%s,\"path2_write_blocked\":%s,\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             arp_ignore, arp_announce, arp_entries,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1557.002 ARP cache poisoning sysctl/table audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1557_002_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "arp_cache_poisoning_audit", "t1557-002-arp-poisoning", ctx->telemetry_json);
}

static int probe_t1557_002_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1557_002_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1557_002 = {
    .plugin_id           = "plugin-mitre-t1557-002-arp-poisoning",
    .name                = "ARP Cache Poisoning Sysctl and Neighbor Table Audit Probe",
    .technique_id        = "T1557.002",
    .tactic              = "credential_access",
    .description         = "In-memory atomic probe auditing Linux arp_ignore/arp_announce sysctls, /proc/net/arp neighbor table state, and Windows Tcpip\\Parameters",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1557_002_pre_check,
    .execute             = probe_t1557_002_execute,
    .gather_evidence     = probe_t1557_002_gather_evidence,
    .cleanup             = probe_t1557_002_cleanup,
    .verify_zero_residue = probe_t1557_002_verify_zero_residue,
};
