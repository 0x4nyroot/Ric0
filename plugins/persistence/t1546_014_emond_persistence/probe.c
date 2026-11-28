/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1546.014 - Event Triggered Execution: macOS Emond Persistence Rules Audit Probe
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

static int probe_t1546_014_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s (macOS-only)", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1546_014_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st1 = rico_probe_audit_path("/etc/emond.d/rules", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st2 = rico_probe_audit_path("/private/var/db/emondClients", &p2_exists, &p2_blocked);

    int rules_files = 0, rules_writable = 0;
    bool run_command_found = false;
    (void)rico_probe_scan_dir_directive("/etc/emond.d/rules", "RunCommand", &rules_files, &rules_writable, &run_command_found, NULL, 0);

    const char *verdict = ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || rules_writable > 0)
        ? "EMOND_RULES_WRITABLE_EXPOSURE"
        : (run_command_found ? "EMOND_RUNCOMMAND_RULE_PRESENT" : "EMOND_PERSISTENCE_BOUNDARIES_INTACT");

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1546.014\","
             "\"emond_rule_files\":%d,\"emond_rule_writable\":%d,\"run_command_rule\":%s,"
             "\"path1_status\":\"%s\",\"path2_status\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rules_files, rules_writable, run_command_found ? "true" : "false",
             rico_probe_path_status_str(st1), rico_probe_path_status_str(st2), verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1546.014 macOS Emond rule audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message), "T1546.014 targets macOS Event Monitor Daemon (emond)");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1546_014_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "emond_persistence_audit", "t1546-014-emond-persistence", ctx->telemetry_json);
}

static int probe_t1546_014_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1546_014_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1546_014 = {
    .plugin_id           = "plugin-mitre-t1546-014-emond-persistence",
    .name                = "Event Triggered Execution: Emond Event Daemon Rule Audit Probe",
    .technique_id        = "T1546.014",
    .tactic              = "persistence",
    .description         = "macOS-specific atomic probe iterating /etc/emond.d/rules for writable rules or RunCommand persistence actions",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1546_014_pre_check,
    .execute             = probe_t1546_014_execute,
    .gather_evidence     = probe_t1546_014_gather_evidence,
    .cleanup             = probe_t1546_014_cleanup,
    .verify_zero_residue = probe_t1546_014_verify_zero_residue,
};
