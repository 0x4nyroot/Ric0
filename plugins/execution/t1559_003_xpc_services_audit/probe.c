/*
 * Rric00 Evidence-Driven Security Validation Platform
 * T1559.003 - Inter-Process Communication: XPC Services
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

static int probe_t1559_003_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int probe_t1559_003_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

#if defined(__APPLE__)
    bool p1_exists = false, p1_blocked = true;
    rico_probe_path_status_t st_sys_daemons = rico_probe_audit_path(
        "/Library/LaunchDaemons", &p1_exists, &p1_blocked);

    bool p2_exists = false, p2_blocked = true;
    rico_probe_path_status_t st_priv_helpers = rico_probe_audit_path(
        "/Library/PrivilegedHelperTools", &p2_exists, &p2_blocked);

    int daemon_files = 0, daemon_writable = 0;
    bool mach_services_found = false;
    char first_mach[192] = {0};
    (void)rico_probe_scan_dir_directive(
        "/Library/LaunchDaemons", "MachServices",
        &daemon_files, &daemon_writable, &mach_services_found,
        first_mach, sizeof(first_mach));

    int agent_files = 0, agent_writable = 0;
    bool agent_mach_found = false;
    (void)rico_probe_scan_dir_directive(
        "/Library/LaunchAgents", "MachServices",
        &agent_files, &agent_writable, &agent_mach_found, NULL, 0);

    const char *verdict;
    if ((p1_exists && !p1_blocked) || (p2_exists && !p2_blocked) || daemon_writable > 0 || agent_writable > 0) {
        verdict = "XPC_DAEMON_OR_HELPER_WRITABLE";
    } else if (mach_services_found || agent_mach_found) {
        verdict = "XPC_MACH_SERVICES_PRESENT_ACL_LOCKED";
    } else {
        verdict = "XPC_SERVICE_BOUNDARIES_HARDENED";
    }

    char safe_match[192];
    rico_probe_sanitize_json_ascii(first_mach, safe_match, sizeof(safe_match));

    char telemetry[1280];
    snprintf(telemetry, sizeof(telemetry),
             "{\"target_os\":\"macos\",\"technique_id\":\"T1559.003\","
             "\"launch_daemons_status\":\"%s\",\"priv_helpers_status\":\"%s\","
             "\"daemon_plists_scanned\":%d,\"daemon_plists_writable\":%d,"
             "\"agent_plists_scanned\":%d,\"agent_plists_writable\":%d,"
             "\"mach_services_detected\":%s,\"first_mach_service_plist\":\"%s\","
             "\"verdict\":\"%s\",\"status\":\"AUDITED\"}",
             rico_probe_path_status_str(st_sys_daemons),
             rico_probe_path_status_str(st_priv_helpers),
             daemon_files, daemon_writable,
             agent_files, agent_writable,
             (mach_services_found || agent_mach_found) ? "true" : "false",
             safe_match, verdict);
    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "T1559.003 macOS XPC services audit: %s", verdict);
    return RICO_PROBE_OK;
#else
    snprintf(ctx->message, sizeof(ctx->message),
             "T1559.003 macOS XPC services probe requires a macOS host");
    return RICO_PROBE_ERR_PRECHECK;
#endif
}

static int probe_t1559_003_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "ipc_xpc_service_audit", "t1559-003-xpc-services", ctx->telemetry_json);
}

static int probe_t1559_003_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

static int probe_t1559_003_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

const rico_probe_def_t g_probe_t1559_003 = {
    .plugin_id           = "plugin-mitre-t1559-003-xpc-services",
    .name                = "Inter-Process Communication: XPC Services",
    .technique_id        = "T1559.003",
    .tactic              = "execution",
    .description         = "macOS-only atomic probe auditing /Library/LaunchDaemons, /Library/PrivilegedHelperTools, and MachServices XPC daemon plist permissions",
    .version             = "1.1.0",
    .supported_platforms = RICO_PLATFORM_MACOS,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_t1559_003_pre_check,
    .execute             = probe_t1559_003_execute,
    .gather_evidence     = probe_t1559_003_gather_evidence,
    .cleanup             = probe_t1559_003_cleanup,
    .verify_zero_residue = probe_t1559_003_verify_zero_residue,
};
