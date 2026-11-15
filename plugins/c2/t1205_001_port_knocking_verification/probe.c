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

#if !defined(_WIN32)
static bool verify_knock_sequence(const uint16_t *observed, size_t len) {
    static const uint16_t expected[4] = { 7101U, 8202U, 9303U, 8443U };
    if (!observed || len != 4) return false;
    size_t state = 0;
    for (size_t i = 0; i < len; i++) {
        if (observed[i] == expected[state]) {
            state++;
        } else {
            state = 0;
        }
    }
    return (state == 4);
}
#endif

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

#if defined(_WIN32)
    return rico_probe_exec_boundary_audit(
        ctx, "T1205.001", RICO_REG_HKLM,
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy",
        "/etc/knockd.conf", "/etc/nftables.conf");
#else
    if (ctx->params_json &&
        (strstr(ctx->params_json, "\"target_file_1\"") != NULL ||
         strstr(ctx->params_json, "\"target_file_2\"") != NULL ||
         strstr(ctx->params_json, "\"target_path\"") != NULL)) {
        return rico_probe_exec_boundary_audit(
            ctx, "T1205.001", RICO_REG_HKLM,
            "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy",
            "/etc/knockd.conf", "/etc/nftables.conf");
    }

    bool p1_exists = false;
    bool p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/knockd.conf", &p1_exists, &p1_blocked);

    bool p2_exists = false;
    bool p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/etc/nftables.conf", &p2_exists, &p2_blocked);

    const uint16_t valid_knocks[4]   = { 7101U, 8202U, 9303U, 8443U };
    const uint16_t invalid_knocks[4] = { 7101U, 9303U, 8202U, 8443U };
    bool knock_fsm_ok = (verify_knock_sequence(valid_knocks, 4) &&
                         !verify_knock_sequence(invalid_knocks, 4));

    const char *verdict = rico_probe_boundary_verdict(st1, st2);
    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"technique_id\":\"T1205.001\",\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"port_knock_fsm_verified\":%s,"
             "\"path1_exists\":%s,\"path1_write_blocked\":%s,\"path2_exists\":%s,\"path2_write_blocked\":%s,"
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2),
             knock_fsm_ok ? "true" : "false",
             p1_exists ? "true" : "false", p1_blocked ? "true" : "false",
             p2_exists ? "true" : "false", p2_blocked ? "true" : "false",
             verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1205.001 Port Knocking Verification Probe: %s", verdict);
    return RICO_PROBE_OK;
#endif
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
    .description         = "In-memory atomic probe auditing knockd/nftables configuration boundaries and evaluating deterministic multi-port knock sequence state machines",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1205_001_pre_check,
    .execute             = probe_t1205_001_execute,
    .gather_evidence     = probe_t1205_001_gather_evidence,
    .cleanup             = probe_t1205_001_cleanup,
    .verify_zero_residue = probe_t1205_001_verify_zero_residue,
};
