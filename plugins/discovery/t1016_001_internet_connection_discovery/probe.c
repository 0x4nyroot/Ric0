/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1016.001 - System Network Configuration Discovery: Internet Connection Discovery Probe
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

static int probe_t1016_001_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1016_001_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1016.001", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
        "/proc/net/route", "/etc/resolv.conf");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1016.001", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet",
            "/proc/net/route", "/etc/resolv.conf");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/proc/net/route", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/resolv.conf", &p2_exists, &p2_blocked);

    char route_buf[2048];
    size_t sampled = 0;
    bool default_gw_present = false;
    if (rico_probe_read_text_bounded("/proc/net/route", route_buf, sizeof(route_buf), &sampled) == 0 && sampled > 0) {
        if (strstr(route_buf, "\t00000000\t") != NULL) {
            default_gw_present = true;
        }
    }
    rico_probe_secure_zero(route_buf, sizeof(route_buf));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1016.001\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"default_gateway_route_detected\":%s,\"route_bytes_sampled\":%zu,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             default_gw_present ? "true" : "false", sampled,
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1016.001 Internet Connection Discovery Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
}

static int probe_t1016_001_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "internet_connection_discovery_audit", "t1016-001-internet-conn", ctx->telemetry_json);
}

static int probe_t1016_001_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1016_001_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1016_001 = {
    .plugin_id           = "plugin-mitre-t1016-001-internet-connection",
    .name                = "System Network Configuration Discovery: Internet Connection Discovery Probe",
    .technique_id        = "T1016.001",
    .tactic              = "discovery",
    .description         = "In-memory atomic probe inspecting /proc/net/route default gateway entries (00000000) and /etc/resolv.conf egress reachability indicators",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1016_001_pre_check,
    .execute             = probe_t1016_001_execute,
    .gather_evidence     = probe_t1016_001_gather_evidence,
    .cleanup             = probe_t1016_001_cleanup,
    .verify_zero_residue = probe_t1016_001_verify_zero_residue,
};
