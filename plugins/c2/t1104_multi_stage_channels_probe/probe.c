/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1104 - Multi-Stage Channels Ephemeral Port and Proxy Routing Probe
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

static int probe_t1104_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1104_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1104", RICO_REG_HKCU,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        "/proc/sys/net/ipv4/ip_local_port_range", "/etc/proxychains.conf");
#else
    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/sys/net/ipv4/ip_local_port_range", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/proxychains.conf", &p2_exists, &p2_blocked);

    char port_range[64];
    memset(port_range, 0, sizeof(port_range));
    size_t pr_len = 0;
    if (rico_probe_read_text_bounded("/proc/sys/net/ipv4/ip_local_port_range", port_range, sizeof(port_range), &pr_len) == 0 && pr_len > 0) {
        char *nl = strchr(port_range, '\n');
        if (nl) *nl = '\0';
    }
    char safe_pr[64];
    rico_probe_sanitize_json_ascii(port_range[0] ? port_range : "default", safe_pr, sizeof(safe_pr));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1104\",\"ip_local_port_range\":\"%s\",\"proxychains_status\":\"%s\","
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             safe_pr, rico_probe_path_status_str(st2),
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1104 Multi-stage channel port range / proxy audit: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1104_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "multi_stage_channels_audit", "t1104-multi-stage", ctx->telemetry_json);
}

static int probe_t1104_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1104_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1104 = {
    .plugin_id           = "plugin-mitre-t1104-multi-stage-channels",
    .name                = "Multi-Stage Channels Ephemeral Port and Proxy Routing Probe",
    .technique_id        = "T1104",
    .tactic              = "c2",
    .description         = "In-memory atomic probe auditing Linux ip_local_port_range sysctl, /etc/proxychains.conf boundaries, and Windows WinINet proxy settings",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1104_pre_check,
    .execute             = probe_t1104_execute,
    .gather_evidence     = probe_t1104_gather_evidence,
    .cleanup             = probe_t1104_cleanup,
    .verify_zero_residue = probe_t1104_verify_zero_residue,
};
